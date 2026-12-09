//! Gateway push-ingress (Mode C) — `POST /ingress/{listener}`.
//!
//! Phase 3 of the subscription/listener RFC
//! ([noetl/ai-meta#90](https://github.com/noetl/ai-meta/issues/90), RFC §3.3 /
//! §6 / §7.5).
//!
//! The gateway terminates untrusted inbound push/webhook traffic and is a
//! **verify-and-forward gatekeeper**: it authenticates a delivery, and *only
//! after verification passes* parses header directives and forwards one
//! `POST /api/execute` per delivery to the server on the subscription's
//! dedicated pool.  It never reads domain data or holds a DB connection
//! (`agents/rules/data-access-boundary.md`); the verify scheme, Wallet-resolved
//! secret, dispatch target, and directive allowlist all come from the server's
//! `GET /api/internal/ingress/{listener}` config endpoint.
//!
//! ## Flow (RFC §6, auth-gated directive trust §7.5)
//!
//! ```text
//! POST /ingress/{listener}            (no session auth — a source, not a user)
//!   1. fetch ingress config (cached) — verify scheme + secret + dispatch + directives
//!   2. verify the delivery (HMAC / Stripe signature / bearer / OIDC)
//!        fail → 401/403, metric noetl_ingress_rejected_total, NO forward, NO directives
//!   3. ON SUCCESS ONLY: parse + resolve header directives (allowlist, RFC §7)
//!   4. forward POST {server}/api/execute  (one execution per delivery, dedicated pool)
//!        stripe_signature + verify.dedup_event_id: gateway-side event-id dedupe
//!        in the shared EHDB KV (see `dispatch_with_dedupe`) —
//!        already done → no execute, skip 5, 202 (duplicate: true);
//!        in flight → 503 Retry-After (source retries)
//!   5. emit subscription.message.directives_applied (audit, RFC §7.6)
//!   6. return 202 so the source acks
//! ```

mod config;
mod verify;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use prometheus::{IntCounterVec, IntGaugeVec, Opts, Registry};
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::ehdb_kv::EhdbKvClient;
use config::{fetch_google_jwks, fetch_ingress_config, IngressConfig};
use noetl_directives::{normalize_http_headers, DirectiveSpec, DispatchPlan};
use verify::Jwks;

/// HTTP headers that must never leak into the forwarded execution workload /
/// event log (they carry auth material).  The configured signature header is
/// added to this set per-request.
const SENSITIVE_HEADERS: &[&str] = &["authorization", "cookie", "proxy-authorization"];

/// Prometheus counters for the ingress edge (observability.md P1/P2).
#[derive(Clone)]
pub struct IngressMetrics {
    pub received: IntCounterVec,
    pub rejected: IntCounterVec,
    pub dispatched: IntCounterVec,
    /// Verified deliveries recognised as an already-processed Stripe event
    /// (gateway event-id dedupe) — acked 2xx, no new execution.  Not counted
    /// in `dispatched`.
    pub duplicate: IntCounterVec,
    /// Verified deliveries answered 503 + Retry-After because another delivery
    /// of the same Stripe event is mid-dispatch (not a verification reject).
    pub in_progress: IntCounterVec,
    /// Deliveries where a dedupe KV error/timeout made dedupe skip (fail open:
    /// dispatched without the dedupe guarantee).
    pub dedupe_failopen: IntCounterVec,
}

impl IngressMetrics {
    pub fn register(registry: &Registry) -> anyhow::Result<Self> {
        let received = IntCounterVec::new(
            Opts::new("noetl_ingress_received_total", "Push/webhook deliveries received"),
            &["subscription"],
        )?;
        let rejected = IntCounterVec::new(
            Opts::new(
                "noetl_ingress_rejected_total",
                "Push/webhook deliveries rejected at verification (no execution dispatched)",
            ),
            &["subscription", "reason"],
        )?;
        let dispatched = IntCounterVec::new(
            Opts::new(
                "noetl_ingress_dispatched_total",
                "Verified deliveries forwarded as one execution",
            ),
            &["subscription"],
        )?;
        let duplicate = IntCounterVec::new(
            Opts::new(
                "noetl_ingress_duplicate_total",
                "Verified deliveries deduplicated by Stripe event id (no new execution; acked 2xx)",
            ),
            &["subscription"],
        )?;
        let in_progress = IntCounterVec::new(
            Opts::new(
                "noetl_ingress_in_progress_total",
                "Verified deliveries answered 503 + Retry-After: same Stripe event already mid-dispatch",
            ),
            &["subscription"],
        )?;
        let dedupe_failopen = IntCounterVec::new(
            Opts::new(
                "noetl_ingress_dedupe_failopen_total",
                "Verified deliveries dispatched without dedupe because the dedupe KV errored or timed out",
            ),
            &["subscription"],
        )?;
        registry.register(Box::new(received.clone()))?;
        registry.register(Box::new(rejected.clone()))?;
        registry.register(Box::new(dispatched.clone()))?;
        registry.register(Box::new(duplicate.clone()))?;
        registry.register(Box::new(in_progress.clone()))?;
        registry.register(Box::new(dedupe_failopen.clone()))?;
        Ok(Self { received, rejected, dispatched, duplicate, in_progress, dedupe_failopen })
    }
}

/// Register `noetl_gateway_build_info{version}` — always 1; the version is the
/// point.
///
/// `Registry::gather` prunes metric families with no children, so a labelled
/// metric is absent from `/metrics` until a child series exists.  Every metric
/// on this registry is labelled by `subscription`, which means a gateway that
/// has not yet received a delivery serves an empty body — as production does
/// today.  Empty cannot be told apart from a broken exporter or the wrong port,
/// and it identifies no binary.
///
/// This gauge is unconditional and needs no traffic, so the endpoint always
/// answers with at least "I am a gateway, and I am this version".
pub fn register_build_info(registry: &Registry) -> anyhow::Result<()> {
    let build_info = IntGaugeVec::new(
        Opts::new(
            "noetl_gateway_build_info",
            "Always 1; the version label identifies the running binary (noetl/ai-meta#238).",
        ),
        &["version"],
    )?;
    registry.register(Box::new(build_info.clone()))?;
    build_info
        .with_label_values(&[env!("CARGO_PKG_VERSION")])
        .set(1);
    Ok(())
}

/// Auth outcome counters for the gateway edge.
///
/// The gateway terminates untrusted inbound traffic, and until now every auth
/// decision it made was visible only as a `tracing::warn!` on the failing
/// branch.  That makes the *rate* — the thing that actually distinguishes a
/// broken auth backend from credential-stuffing from a quiet Tuesday —
/// unavailable without log aggregation.
///
/// Both label sets are closed and pinned at 0, so a gateway that has served no
/// logins reads zeros rather than being absent.
pub const LOGIN_OUTCOMES: [&str; 3] = ["succeeded", "callback_failed", "not_authenticated"];

/// Outcomes of the per-request session check in the auth middleware.
/// Outcomes of the per-request authorization check.
///
/// The gateway makes THREE auth decisions — login, session validity, and
/// access — and only the first two were counted.  `backend_error` matters
/// operationally even though it fails closed: when the access-check backend is
/// down every request is denied, and from a dashboard "everyone is denied" and
/// "nobody is asking" look identical without this.
pub const AUTHZ_OUTCOMES: [&str; 3] = ["allowed", "denied", "backend_error"];

/// Outcomes of the route authorization in `crate::authorization`.
pub const ROUTE_AUTHZ_OUTCOMES: [&str; 6] = [
    "admin",
    "user_allowed",
    "denied",
    "not_owner",
    "owner_unverifiable",
    "owner_record_failed",
];

pub const SESSION_CHECK_OUTCOMES: [&str; 5] =
    ["ok", "missing_token", "invalid_or_expired", "validation_error", "bypass"];

static LOGIN_TOTAL: std::sync::OnceLock<IntCounterVec> = std::sync::OnceLock::new();
static SESSION_CHECK_TOTAL: std::sync::OnceLock<IntCounterVec> = std::sync::OnceLock::new();
static AUTHZ_TOTAL: std::sync::OnceLock<IntCounterVec> = std::sync::OnceLock::new();
static ROUTE_AUTHZ_TOTAL: std::sync::OnceLock<IntCounterVec> = std::sync::OnceLock::new();

/// Register both auth-outcome counters and pin every series at 0.
pub fn register_auth_outcome_metrics(registry: &Registry) -> anyhow::Result<()> {
    let login = IntCounterVec::new(
        Opts::new(
            "noetl_gateway_login_total",
            "Login attempts by outcome (noetl/ai-meta#238).",
        ),
        &["outcome"],
    )?;
    registry.register(Box::new(login.clone()))?;
    for o in LOGIN_OUTCOMES {
        login.with_label_values(&[o]).inc_by(0);
    }
    let _ = LOGIN_TOTAL.set(login);

    let session = IntCounterVec::new(
        Opts::new(
            "noetl_gateway_session_check_total",
            "Per-request session checks by outcome (noetl/ai-meta#238).",
        ),
        &["outcome"],
    )?;
    registry.register(Box::new(session.clone()))?;
    for o in SESSION_CHECK_OUTCOMES {
        session.with_label_values(&[o]).inc_by(0);
    }
    let _ = SESSION_CHECK_TOTAL.set(session);

    let authz = IntCounterVec::new(
        Opts::new(
            "noetl_gateway_authz_total",
            "Authorization checks by outcome (noetl/ai-meta#238).",
        ),
        &["outcome"],
    )?;
    registry.register(Box::new(authz.clone()))?;
    for o in AUTHZ_OUTCOMES {
        authz.with_label_values(&[o]).inc_by(0);
    }
    let _ = AUTHZ_TOTAL.set(authz);

    let route = IntCounterVec::new(
        Opts::new(
            "noetl_gateway_route_authz_total",
            "Proxy and GraphQL route authorization decisions by outcome.",
        ),
        &["outcome"],
    )?;
    registry.register(Box::new(route.clone()))?;
    for o in ROUTE_AUTHZ_OUTCOMES {
        route.with_label_values(&[o]).inc_by(0);
    }
    let _ = ROUTE_AUTHZ_TOTAL.set(route);
    Ok(())
}

/// Record one route authorization decision (`crate::authorization`).
pub fn record_route_authz(outcome: &str) {
    if let Some(m) = ROUTE_AUTHZ_TOTAL.get() {
        m.with_label_values(&[outcome]).inc();
    }
}

/// Record one authorization outcome.
pub fn record_authz(outcome: &str) {
    if let Some(m) = AUTHZ_TOTAL.get() {
        m.with_label_values(&[outcome]).inc();
    }
}

/// Record one login outcome.  A no-op before registration, so a unit test that
/// never registers cannot panic.
pub fn record_login(outcome: &str) {
    if let Some(m) = LOGIN_TOTAL.get() {
        m.with_label_values(&[outcome]).inc();
    }
}

/// Record one per-request session-check outcome.
pub fn record_session_check(outcome: &str) {
    if let Some(m) = SESSION_CHECK_TOTAL.get() {
        m.with_label_values(&[outcome]).inc();
    }
}

/// Silent-failure counters for the gateway's non-ingress paths.
///
/// Each covers a path that logged and counted nothing.  All are unlabelled or
/// closed-label and pinned at 0, so a healthy gateway reads zeros.
///
/// Deliberately NOT covering the ingress forward failure: that path already
/// records `noetl_ingress_rejected_total{reason="dispatch_error"}` inside the
/// `reject()` helper.  A scan for `metrics::` near the log line misses recording
/// delegated to a helper, so it looked uninstrumented and is not.
pub const EVENT_FEED_RECONNECT_REASONS: [&str; 2] = ["ended", "error"];
pub const SESSION_CACHE_STAGES: [&str; 2] = ["after_login", "after_api_validate"];

static AUTH_CANCEL_FAILED: std::sync::OnceLock<prometheus::IntCounter> = std::sync::OnceLock::new();
static SESSION_CACHE_FAILED: std::sync::OnceLock<IntCounterVec> = std::sync::OnceLock::new();
static CALLBACK_UNDELIVERED: std::sync::OnceLock<prometheus::IntCounter> = std::sync::OnceLock::new();
static EVENT_FEED_RECONNECT: std::sync::OnceLock<IntCounterVec> = std::sync::OnceLock::new();

/// Register the silent-failure counters and pin every series at 0.
pub fn register_silent_failure_metrics(registry: &Registry) -> anyhow::Result<()> {
    let cancel = prometheus::IntCounter::new(
        "noetl_gateway_auth_cancel_failed_total",
        "Auth executions the gateway timed out on and then failed to cancel (noetl/ai-meta#238).",
    )?;
    registry.register(Box::new(cancel.clone()))?;
    let _ = AUTH_CANCEL_FAILED.set(cancel);

    let cache = IntCounterVec::new(
        Opts::new(
            "noetl_gateway_session_cache_failed_total",
            "Sessions the gateway failed to cache, by stage (noetl/ai-meta#238).",
        ),
        &["stage"],
    )?;
    registry.register(Box::new(cache.clone()))?;
    for st in SESSION_CACHE_STAGES {
        cache.with_label_values(&[st]).inc_by(0);
    }
    let _ = SESSION_CACHE_FAILED.set(cache);

    let cb = prometheus::IntCounter::new(
        "noetl_gateway_callback_undelivered_total",
        "Callbacks whose receiver was already gone — the caller got nothing (noetl/ai-meta#238).",
    )?;
    registry.register(Box::new(cb.clone()))?;
    let _ = CALLBACK_UNDELIVERED.set(cb);

    let feed = IntCounterVec::new(
        Opts::new(
            "noetl_gateway_event_feed_reconnect_total",
            "Lifecycle-feed reconnects, by reason (noetl/ai-meta#238).",
        ),
        &["reason"],
    )?;
    registry.register(Box::new(feed.clone()))?;
    for r in EVENT_FEED_RECONNECT_REASONS {
        feed.with_label_values(&[r]).inc_by(0);
    }
    let _ = EVENT_FEED_RECONNECT.set(feed);
    Ok(())
}

/// An auth execution was left running after the gateway gave up on it.
pub fn record_auth_cancel_failed() {
    if let Some(m) = AUTH_CANCEL_FAILED.get() {
        m.inc();
    }
}

/// A session was validated but not cached, so the next request repeats the work.
pub fn record_session_cache_failed(stage: &str) {
    if let Some(m) = SESSION_CACHE_FAILED.get() {
        m.with_label_values(&[stage]).inc();
    }
}

/// A callback arrived for a receiver that was already gone.
pub fn record_callback_undelivered() {
    if let Some(m) = CALLBACK_UNDELIVERED.get() {
        m.inc();
    }
}

/// The execution-lifecycle feed dropped and is redialling.
pub fn record_event_feed_reconnect(reason: &str) {
    if let Some(m) = EVENT_FEED_RECONNECT.get() {
        m.with_label_values(&[reason]).inc();
    }
}

/// Register `noetl_gateway_auth_bypass_enabled` — 1 when `GATEWAY_AUTH_BYPASS`
/// is on, meaning the gateway accepts ANY session token and injects a synthetic
/// `user_id: 0` context.
///
/// This is the single most consequential piece of state the gateway holds, and
/// until now its only signal was a `tracing::warn!` emitted **per request** —
/// so the evidence that authentication is disabled is a log flood, and the
/// flood is also the symptom.  Nothing on `/metrics` said anything at all.
///
/// A gauge is the right shape: it survives the boot it describes, it is
/// alertable (`== 1` would be the highest-severity rule in the fleet), and it
/// is present at 0 on a healthy gateway rather than absent — because "auth is
/// fine" and "I cannot tell whether auth is on" must not look the same.
///
/// Verified 2026-08-05: the variable is NOT set on the production gateway, and
/// the parse is fail-safe — only exactly `"true"` or `"1"` enable it, so a
/// typo like `TRUE` or `yes` leaves authentication ON.
pub fn register_auth_bypass_gauge(registry: &Registry, enabled: bool) -> anyhow::Result<()> {
    let g = IntGaugeVec::new(
        Opts::new(
            "noetl_gateway_auth_bypass_enabled",
            "1 when GATEWAY_AUTH_BYPASS is on and every session token is accepted (noetl/ai-meta#238).",
        ),
        &["mode"],
    )?;
    registry.register(Box::new(g.clone()))?;
    g.with_label_values(&[if enabled { "bypass" } else { "enforced" }])
        .set(i64::from(enabled));
    Ok(())
}

struct CachedConfig {
    cfg: IngressConfig,
    at: Instant,
}

struct CachedJwks {
    jwks: Jwks,
    at: Instant,
}

/// Shared state for the ingress routes.
pub struct IngressState {
    http: reqwest::Client,
    server_base_url: String,
    internal_token: String,
    config_ttl: Duration,
    jwks_ttl: Duration,
    config_cache: Mutex<HashMap<String, CachedConfig>>,
    jwks_cache: Mutex<Option<CachedJwks>>,
    metrics: IngressMetrics,
    /// Shared (cross-pod) store for Stripe event-id dedupe; `None` disables it.
    dedupe_kv: Option<EhdbKvClient>,
}

impl IngressState {
    pub fn new(
        server_base_url: String,
        internal_token: String,
        metrics: IngressMetrics,
        dedupe_kv: Option<EhdbKvClient>,
    ) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap_or_default(),
            server_base_url,
            internal_token,
            config_ttl: Duration::from_secs(30),
            jwks_ttl: Duration::from_secs(3600),
            config_cache: Mutex::new(HashMap::new()),
            jwks_cache: Mutex::new(None),
            metrics,
            dedupe_kv,
        }
    }

    /// Resolve the ingress config for a listener, caching for `config_ttl`.
    async fn resolve_config(&self, listener: &str) -> anyhow::Result<Option<IngressConfig>> {
        {
            let cache = self.config_cache.lock().await;
            if let Some(c) = cache.get(listener) {
                if c.at.elapsed() < self.config_ttl {
                    return Ok(Some(c.cfg.clone()));
                }
            }
        }
        let fetched = fetch_ingress_config(
            &self.http,
            &self.server_base_url,
            &self.internal_token,
            listener,
        )
        .await?;
        if let Some(cfg) = &fetched {
            let mut cache = self.config_cache.lock().await;
            cache.insert(listener.to_string(), CachedConfig { cfg: cfg.clone(), at: Instant::now() });
        }
        Ok(fetched)
    }

    /// Google JWKS for OIDC, cached for `jwks_ttl`.
    async fn resolve_jwks(&self) -> anyhow::Result<Jwks> {
        {
            let cache = self.jwks_cache.lock().await;
            if let Some(c) = cache.as_ref() {
                if c.at.elapsed() < self.jwks_ttl {
                    return Ok(c.jwks.clone());
                }
            }
        }
        let jwks = fetch_google_jwks(&self.http).await?;
        let mut cache = self.jwks_cache.lock().await;
        *cache = Some(CachedJwks { jwks: jwks.clone(), at: Instant::now() });
        Ok(jwks)
    }
}

/// `POST /ingress/{listener}` — the verify-and-forward handler.
pub async fn push_ingress(
    State(st): State<Arc<IngressState>>,
    Path(listener): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let span = tracing::info_span!("gateway.ingress", subscription = %listener);
    let _g = span.enter();

    st.metrics.received.with_label_values(&[&listener]).inc();

    // 1. Resolve config.
    let cfg = match st.resolve_config(&listener).await {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            return reject(
                &st,
                &listener,
                "unknown_listener",
                StatusCode::NOT_FOUND,
                "no push subscription for this ingress path",
            );
        }
        Err(e) => {
            tracing::error!(subscription = %listener, error = %e, "ingress config fetch failed");
            return reject(
                &st,
                &listener,
                "config_error",
                StatusCode::BAD_GATEWAY,
                "could not resolve ingress config",
            );
        }
    };

    // Normalized HTTP header map (lowercased) for verification + directives.
    let http_headers = normalize_from_headermap(&headers);

    // 2. Verify (OIDC needs the JWKS).
    let jwks = if cfg.verify.verify_type == "pubsub_oidc" {
        match st.resolve_jwks().await {
            Ok(j) => Some(j),
            Err(e) => {
                tracing::error!(subscription = %listener, error = %e, "JWKS fetch failed");
                return reject(
                    &st,
                    &listener,
                    "jwks_error",
                    StatusCode::BAD_GATEWAY,
                    "could not fetch OIDC keys",
                );
            }
        }
    } else {
        None
    };

    // Steps 2 (verify) + 3 (directives) are fused in `verify_then_plan` so the
    // ordering is a testable invariant: directives are parsed ONLY after
    // verification returns Ok (RFC §7.5).
    let verified = match verify_then_plan(&cfg, &http_headers, &body, jwks.as_ref()) {
        Ok(v) => v,
        Err(rej) => {
            // RFC §7.5: rejected BEFORE any directive is parsed. No forward.
            tracing::warn!(
                subscription = %listener,
                reason = rej.reason,
                detail = %rej.detail,
                "ingress delivery rejected at verification — no execution dispatched, no directives applied"
            );
            st.metrics.rejected.with_label_values(&[&listener, rej.reason]).inc();
            let status = StatusCode::from_u16(rej.status).unwrap_or(StatusCode::UNAUTHORIZED);
            return (status, Json(json!({ "status": "rejected", "reason": rej.reason })))
                .into_response();
        }
    };
    let VerifiedDelivery { envelope, plan, message_id, dedup } = verified;

    // ---- Verification passed. Everything below is auth-gated. ----

    // 4. Forward one execution per delivery.
    let playbook = plan
        .playbook_override
        .clone()
        .unwrap_or_else(|| cfg.dispatch.playbook.clone());
    let pool = plan
        .execution_pool_override
        .clone()
        .or_else(|| cfg.dispatch.execution_pool.clone());
    let parent = cfg.subscription_id.parse::<i64>().ok();
    let payload = build_payload(&cfg, &envelope, &plan);

    let exec_body = build_execute_body(&playbook, payload, pool.as_deref(), plan.trace.as_ref(), parent);
    let dispatch = dispatch_with_dedupe(
        st.dedupe_kv.as_ref(),
        dedup.as_ref(),
        &listener,
        &st.metrics.dedupe_failopen.with_label_values(&[&listener]),
        || post_execute(&st, exec_body),
    )
    .await;

    let execution_id = match dispatch {
        Ok(Dispatch::Executed(id)) => id,
        Ok(Dispatch::Duplicate(existing)) => {
            // Already processed: no new execution, so skip the new-execution
            // side effects (dispatched metric, directives_applied audit) — but
            // still ack 2xx so the source stops retrying.
            st.metrics.duplicate.with_label_values(&[&listener]).inc();
            return (
                StatusCode::ACCEPTED,
                Json(json!({ "status": "duplicate", "duplicate": true, "execution_id": existing })),
            )
                .into_response();
        }
        Ok(Dispatch::InProgress) => return in_progress_response(&st, &listener),
        Err(e) => {
            tracing::error!(subscription = %listener, error = %e, "forward POST /api/execute failed");
            // The source should retry — surface 502 so it does.
            return reject(
                &st,
                &listener,
                "dispatch_error",
                StatusCode::BAD_GATEWAY,
                "verified but could not dispatch execution",
            );
        }
    };

    st.metrics.dispatched.with_label_values(&[&listener]).inc();
    tracing::info!(
        subscription = %listener,
        execution_id,
        playbook = %playbook,
        pool = pool.as_deref().unwrap_or("(default)"),
        message_id = %message_id,
        "verified delivery → one execution dispatched on dedicated pool"
    );

    // 5. Audit the applied directives (RFC §7.6) — best-effort.
    if !plan.applied.is_empty() || plan.trace.is_some() {
        emit_directives_applied(&st, &execution_id, &message_id, &plan).await;
    }

    // 6. 202 so the source acks.
    (
        StatusCode::ACCEPTED,
        Json(json!({ "status": "accepted", "execution_id": execution_id })),
    )
        .into_response()
}

/// `GET /metrics` for the ingress counters (the gateway's first metrics surface).
pub async fn metrics_handler(State(registry): State<Arc<Registry>>) -> Response {
    use prometheus::Encoder;
    let encoder = prometheus::TextEncoder::new();
    let mut buf = Vec::new();
    if encoder.encode(&registry.gather(), &mut buf).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "encode error").into_response();
    }
    (StatusCode::OK, String::from_utf8_lossy(&buf).into_owned()).into_response()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn reject(
    st: &IngressState,
    listener: &str,
    reason: &'static str,
    status: StatusCode,
    msg: &str,
) -> Response {
    st.metrics.rejected.with_label_values(&[listener, reason]).inc();
    (status, Json(json!({ "status": "rejected", "reason": reason, "detail": msg }))).into_response()
}

/// Another delivery of the same Stripe event is mid-dispatch.  503 +
/// `Retry-After` makes the source retry later; by then it is either done
/// (→ duplicate ack) or the pending marker is gone (→ dispatched).  Nothing is
/// lost.
fn in_progress_response(st: &IngressState, listener: &str) -> Response {
    // Own counter: this is not a verification reject (`rejected_total`).
    st.metrics.in_progress.with_label_values(&[listener]).inc();
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "status": "in_progress",
            "reason": "in_progress",
            "detail": "the same event is currently being dispatched; retry later",
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(axum::http::header::RETRY_AFTER, axum::http::HeaderValue::from_static("5"));
    resp
}

/// A delivery that passed verification — the only way to obtain a
/// [`DispatchPlan`] for a push delivery.
#[derive(Debug)]
struct VerifiedDelivery {
    envelope: Value,
    plan: DispatchPlan,
    message_id: String,
    /// Stripe event-id dedupe request (opt-in).  Only ever computed after
    /// verification succeeds, so a forged delivery never touches the KV.
    dedup: Option<DedupRequest>,
}

/// Default Stripe event-id dedupe window: 72h = Stripe's 3-day retry horizon.
pub const STRIPE_DEDUP_DEFAULT_WINDOW_SECS: u64 = 259_200;
/// Upper bound on the dedupe window (7 days).
const STRIPE_DEDUP_MAX_WINDOW_SECS: u64 = 604_800;

/// Max accepted length of a Stripe event id used as a dedup key component.
const STRIPE_EVENT_ID_MAX_LEN: usize = 255;

/// EHDB KV bucket holding the dedupe markers.  Buckets are logical names on
/// the writer's KV face — no pre-creation (same as `sessions` / `requests`).
///
/// **Deployment requirement:** add `ingress_dedupe` to the writer's
/// `KV_BUCKETS` sweeper list (noetl/worker `src/event_bus.rs`, today
/// `["sessions", "requests"]`).  Without it, expired markers are invisible to
/// `get` (TTL is honoured on read) but never physically reclaimed, so the
/// bucket grows by one entry per distinct Stripe event.
const DEDUPE_BUCKET: &str = "ingress_dedupe";
/// TTL of the `pending:<token>` marker — longer than the 30s `/api/execute`
/// client timeout, so it only outlives its dispatch if the gateway dies
/// mid-flight.  Never 0 (EHDB treats ttl 0 as "never expires").
const DEDUPE_PENDING_TTL_SECS: u64 = 60;
/// Bound on each KV op; past it the op counts as failed (fail open).
const DEDUPE_KV_TIMEOUT: Duration = Duration::from_secs(2);
/// Legacy un-tokened pending marker (still read as in-progress).
const DEDUPE_PENDING: &str = "pending";
/// Pending marker prefix; the full value is `pending:<uuid>` (one per claimant).
const DEDUPE_PENDING_PREFIX: &str = "pending:";
const DEDUPE_DONE_PREFIX: &str = "done:";

/// Gateway-side Stripe event-id dedupe for one verified delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DedupRequest {
    /// `{listener}:{event_id}` within [`DEDUPE_BUCKET`].
    key: String,
    window_secs: u64,
    /// The Stripe event id (for logging; not secret).
    event_id: String,
}

/// `{listener}:{event_id}`.
fn stripe_dedup_key(listener: &str, event_id: &str) -> String {
    format!("{listener}:{event_id}")
}

/// The store behind the dedupe markers (EHDB KV in production, an in-memory
/// fake in tests).  Keys are already scoped to [`DEDUPE_BUCKET`].
trait DedupeStore {
    async fn get(&self, key: &str) -> anyhow::Result<Option<String>>;
    async fn put(&self, key: &str, value: &str, ttl_secs: u64) -> anyhow::Result<()>;
    async fn delete(&self, key: &str) -> anyhow::Result<()>;
}

impl DedupeStore for EhdbKvClient {
    async fn get(&self, key: &str) -> anyhow::Result<Option<String>> {
        EhdbKvClient::get(self, DEDUPE_BUCKET, key).await
    }
    async fn put(&self, key: &str, value: &str, ttl_secs: u64) -> anyhow::Result<()> {
        EhdbKvClient::put(self, DEDUPE_BUCKET, key, value, ttl_secs).await
    }
    async fn delete(&self, key: &str) -> anyhow::Result<()> {
        EhdbKvClient::delete(self, DEDUPE_BUCKET, key).await
    }
}

/// Run one KV op under [`DEDUPE_KV_TIMEOUT`] (a timeout is an error).
async fn kv_op<T>(fut: impl std::future::Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    tokio::time::timeout(DEDUPE_KV_TIMEOUT, fut)
        .await
        .map_err(|_| anyhow::anyhow!("timed out after {DEDUPE_KV_TIMEOUT:?}"))?
}

/// What an existing dedupe marker means for a new delivery.
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Proceed,
    /// Already dispatched; the existing execution id, when recorded.
    Duplicate(Option<String>),
    /// Another delivery of the same event is being dispatched right now.
    InProgress,
}

fn decide(existing: Option<&str>) -> Decision {
    match existing {
        None => Decision::Proceed,
        Some(v) if v == DEDUPE_PENDING || v.starts_with(DEDUPE_PENDING_PREFIX) => {
            Decision::InProgress
        }
        Some(v) => match v.strip_prefix(DEDUPE_DONE_PREFIX) {
            Some(id) => Decision::Duplicate((!id.is_empty()).then(|| id.to_string())),
            // Unknown marker (e.g. a future format) — dispatch rather than drop.
            None => Decision::Proceed,
        },
    }
}

/// Outcome of [`dispatch_with_dedupe`].
#[derive(Debug, PartialEq, Eq)]
enum Dispatch {
    /// `/api/execute` was called and succeeded.
    Executed(String),
    /// Already processed — `/api/execute` was NOT called.
    Duplicate(Option<String>),
    /// Same event in flight elsewhere — `/api/execute` was NOT called.
    InProgress,
}

/// Call `execute` (one `POST /api/execute`) under Stripe event-id dedupe.
///
/// Without a store or a dedupe request this is just `execute`.  Otherwise:
///
/// 1. `get(key)`: `done:<id>` → [`Dispatch::Duplicate`]; `pending[:<token>]`
///    → [`Dispatch::InProgress`] (handler answers 503 + Retry-After).
/// 2. Claim: `put(key, "pending:<uuid>", 60s)` with a token unique to this
///    delivery, then **read it back**.  Our own token → we own the claim.
///    Anything else means a rival claimant overwrote it (last writer wins):
///    `done:` → [`Dispatch::Duplicate`], any other value →
///    [`Dispatch::InProgress`]; either way we yield and do NOT execute.
/// 3. `execute`.  Success → `put(key, "done:<id>", window)`.  Failure →
///    release the claim with `delete(key)` **only if a fresh `get` still
///    returns our own token** (never a `done:` marker or another claimant's
///    pending), then return the error so the source's retry dispatches again —
///    **a failed dispatch is never remembered as done**.
/// 4. Every KV error/timeout **fails open**: warn, count
///    `noetl_ingress_dedupe_failopen_total`, and dispatch as if dedupe were
///    off.  An event is never lost because the KV is down; the price is that a
///    duplicate may slip through while it is.
///
/// **What remains non-atomic.**  The EHDB KV face only has Get/Put/Delete/Scan
/// — no put-if-absent / compare-and-swap — so the claim is still
/// check-then-act.  The read-back narrows the race but cannot close it: two
/// deliveries that both `put` and then both `get` before either overwrite is
/// visible to the other (i.e. landing within ~one KV round trip of each
/// other) can each read back their own token and both execute.  Likewise the
/// ownership-checked release is get-then-delete, so a rival claim written in
/// the gap between them can be erased (the rival still executes; a later
/// retry could then execute once more).  In every case the failure mode is a
/// **duplicate execution, never a lost event**.  A crash between a successful
/// execute and the `done` write likewise lets the next retry re-execute once
/// the pending marker expires.  Playbooks must therefore still be idempotent
/// on the event id.  Making the claim atomic needs a `PutIfAbsent` (or CAS)
/// op on the EHDB KV face — a follow-up in noetl/ehdb.
async fn dispatch_with_dedupe<S, F, Fut>(
    store: Option<&S>,
    dedup: Option<&DedupRequest>,
    listener: &str,
    failopen: &prometheus::IntCounter,
    execute: F,
) -> anyhow::Result<Dispatch>
where
    S: DedupeStore,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<String>>,
{
    let (Some(store), Some(d)) = (store, dedup) else {
        return execute().await.map(Dispatch::Executed);
    };
    let event_id = d.event_id.as_str();

    // Turn a non-Proceed decision into the yielded outcome.
    let yield_to = |decision: Decision| -> Option<Dispatch> {
        match decision {
            Decision::Duplicate(id) => {
                tracing::info!(
                    subscription = %listener,
                    event_id,
                    execution_id = id.as_deref().unwrap_or(""),
                    "stripe event already dispatched — duplicate acked, no new execution"
                );
                Some(Dispatch::Duplicate(id))
            }
            Decision::InProgress => {
                tracing::info!(
                    subscription = %listener,
                    event_id,
                    "stripe event is being dispatched by another delivery — asking source to retry"
                );
                Some(Dispatch::InProgress)
            }
            Decision::Proceed => None,
        }
    };

    match kv_op(store.get(&d.key)).await {
        Ok(existing) => {
            if let Some(out) = yield_to(decide(existing.as_deref())) {
                return Ok(out);
            }
        }
        Err(e) => {
            failopen.inc();
            tracing::warn!(
                subscription = %listener, event_id, error = %e,
                "dedupe KV get failed — dispatching without dedupe (fail open)"
            );
            return execute().await.map(Dispatch::Executed);
        }
    }

    // Claim with a per-delivery token, then read back to detect a rival.
    let token = format!("{DEDUPE_PENDING_PREFIX}{}", uuid::Uuid::new_v4());
    // Did our claim land?  (The release re-checks ownership before deleting.)
    let mut claimed = false;
    match kv_op(store.put(&d.key, &token, DEDUPE_PENDING_TTL_SECS)).await {
        Err(e) => {
            failopen.inc();
            tracing::warn!(
                subscription = %listener, event_id, error = %e,
                "dedupe KV pending-mark failed — dispatching anyway (fail open)"
            );
        }
        Ok(()) => match kv_op(store.get(&d.key)).await {
            Ok(Some(v)) if v == token => claimed = true,
            Ok(other) => {
                // Lost the claim to a rival: yield.  A rival's `done:` is a
                // duplicate; anything else (its pending, or the key vanished
                // under us) is in-progress — the source retries, nothing lost.
                let decision = match decide(other.as_deref()) {
                    Decision::Duplicate(id) => Decision::Duplicate(id),
                    _ => Decision::InProgress,
                };
                return Ok(yield_to(decision).expect("not Proceed"));
            }
            Err(e) => {
                claimed = true;
                failopen.inc();
                tracing::warn!(
                    subscription = %listener, event_id, error = %e,
                    "dedupe KV claim read-back failed — dispatching anyway (fail open)"
                );
            }
        },
    }

    match execute().await {
        Ok(id) => {
            let done = format!("{DEDUPE_DONE_PREFIX}{id}");
            if let Err(e) = kv_op(store.put(&d.key, &done, d.window_secs.max(1))).await {
                tracing::warn!(
                    subscription = %listener, event_id, error = %e,
                    "dedupe KV done-mark failed — a retry of this event may dispatch again"
                );
            }
            Ok(Dispatch::Executed(id))
        }
        Err(err) => {
            if claimed {
                release_claim(store, &d.key, &token, listener, event_id).await;
            }
            Err(err)
        }
    }
}

/// Release our pending claim after a failed execute so the source's retry
/// dispatches again — but only while the key still holds OUR token: never
/// erase a `done:` marker or another claimant's pending.
async fn release_claim<S: DedupeStore>(
    store: &S,
    key: &str,
    token: &str,
    listener: &str,
    event_id: &str,
) {
    let res = match kv_op(store.get(key)).await {
        Ok(Some(v)) if v == token => kv_op(store.delete(key)).await,
        Ok(_) => return, // no longer ours — leave it
        Err(e) => Err(e),
    };
    if let Err(e) = res {
        tracing::warn!(
            subscription = %listener, event_id, error = %e,
            "dedupe KV pending-release failed — retries answer 503 until it expires"
        );
    }
}

/// A plausible Stripe event id: `evt_` prefix, ≤ 255 chars, `[A-Za-z0-9_]`.
fn is_valid_stripe_event_id(id: &str) -> bool {
    id.len() > "evt_".len()
        && id.len() <= STRIPE_EVENT_ID_MAX_LEN
        && id.starts_with("evt_")
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The top-level string `id` of a Stripe event body, if present and valid.
fn extract_stripe_event_id(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let id = v.get("id")?.as_str()?;
    is_valid_stripe_event_id(id).then(|| id.to_string())
}

/// Effective dedup window: `max(dedup_window_secs (default 72h), tolerance)`
/// — so a replay inside the signature tolerance is always deduplicated —
/// capped at 7 days and floored at 1s: a 0 TTL means "never expires" to EHDB,
/// so `dedup_window_secs: 0, tolerance_secs: 0` must not become a permanent
/// marker.
fn stripe_dedup_window_secs(verify: &config::VerifyConfig) -> u64 {
    verify
        .dedup_window_secs
        .unwrap_or(STRIPE_DEDUP_DEFAULT_WINDOW_SECS)
        .max(
            verify
                .tolerance_secs
                .unwrap_or(verify::STRIPE_DEFAULT_TOLERANCE_SECS),
        )
        .clamp(1, STRIPE_DEDUP_MAX_WINDOW_SECS)
}

/// Decide the dedup request for an ALREADY-VERIFIED delivery.  `None` unless
/// the subscription is `stripe_signature` with `dedup_event_id: true` and the
/// body carries a valid event id.  A missing/invalid id does not reject the
/// (verified) delivery — dedup is just skipped, with a warn that carries no
/// body content.
fn plan_dedup(cfg: &IngressConfig, body: &[u8]) -> Option<DedupRequest> {
    if cfg.verify.verify_type != "stripe_signature" || !cfg.verify.dedup_event_id {
        return None;
    }
    let Some(event_id) = extract_stripe_event_id(body) else {
        tracing::warn!(
            subscription = %cfg.listener,
            "stripe dedup enabled but delivery has no valid top-level event id; dispatching without dedup"
        );
        return None;
    };
    Some(DedupRequest {
        key: stripe_dedup_key(&cfg.listener, &event_id),
        window_secs: stripe_dedup_window_secs(&cfg.verify),
        event_id,
    })
}

/// Verify the delivery and — **only on success** — build the envelope and
/// resolve the header directives.  This fuses RFC §6 steps 3 (verify) and 4
/// (parse directives) so the auth gate is a single, testable invariant: a
/// failed verification returns `Err` and **no `DispatchPlan` is ever
/// constructed** (RFC §7.5).  An unauthenticated caller can never drive
/// routing.
fn verify_then_plan(
    cfg: &IngressConfig,
    http_headers: &serde_json::Map<String, Value>,
    body: &[u8],
    jwks: Option<&Jwks>,
) -> Result<VerifiedDelivery, verify::VerifyRejection> {
    // 1. Verify FIRST. Any failure short-circuits before directive parsing.
    verify::verify(&cfg.verify, http_headers, body, jwks)?;

    // 2. Only now (auth-gated) build the envelope + resolve directives.
    let (envelope, directive_channel, message_id) = build_envelope(cfg, http_headers, body);
    let plan = match cfg.directives.as_ref() {
        Some(raw) => match DirectiveSpec::parse(raw) {
            Ok(spec) => spec.resolve(&directive_channel),
            Err(e) => {
                tracing::error!(error = %e, "directive spec parse failed; ignoring directives");
                DispatchPlan::default()
            }
        },
        None => DispatchPlan::default(),
    };
    // Auth-gated too: the dedup key is derived only from a verified body.
    let dedup = plan_dedup(cfg, body);

    Ok(VerifiedDelivery { envelope, plan, message_id, dedup })
}

/// Build a lowercased header map from an axum `HeaderMap`.
fn normalize_from_headermap(headers: &HeaderMap) -> serde_json::Map<String, Value> {
    let pairs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str().to_string(), s.to_string())))
        .collect();
    normalize_http_headers(&pairs)
}

/// Strip sensitive (auth-bearing) headers so they never reach the execution
/// workload / event log.  The configured signature header is stripped too.
fn strip_sensitive(
    headers: &serde_json::Map<String, Value>,
    sig_header: Option<&str>,
) -> serde_json::Map<String, Value> {
    let sig = sig_header.map(|s| s.to_ascii_lowercase());
    headers
        .iter()
        .filter(|(k, _)| {
            !SENSITIVE_HEADERS.contains(&k.as_str()) && Some(k.as_str()) != sig.as_deref()
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// The normalized per-delivery message envelope, the directive channel map, and
/// the message id.  Webhook: HTTP-header channel + parsed body.  Pub/Sub push:
/// the `message` envelope is unwrapped — data is base64-decoded, the directive
/// channel is the message **attributes** (RFC §7.1).
fn build_envelope(
    cfg: &IngressConfig,
    http_headers: &serde_json::Map<String, Value>,
    body: &[u8],
) -> (Value, serde_json::Map<String, Value>, String) {
    let sig_header = verify::signature_header(&cfg.verify);
    let safe_headers = strip_sensitive(http_headers, sig_header.as_deref());

    if cfg.source == "pubsub" {
        if let Some((data, attributes, message_id)) = unwrap_pubsub_push(body) {
            let directive_channel = lowercase_keys(&attributes);
            let envelope = json!({
                "id": message_id,
                "data": data,
                "headers": directive_channel,
                "attributes": attributes,
                "metadata": { "source": "pubsub", "mode": "push" },
            });
            return (envelope, directive_channel, message_id);
        }
        // Fall through to generic handling if the envelope didn't match.
    }

    // Generic webhook: parsed body is the data; HTTP headers are the channel.
    let data = parse_body(body);
    let message_id = http_headers
        .get("x-message-id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let envelope = json!({
        "id": message_id,
        "data": data,
        "headers": safe_headers,
        "attributes": {},
        "metadata": { "source": cfg.source, "mode": "push" },
    });
    (envelope, safe_headers, message_id)
}

/// Unwrap a Google Pub/Sub push body: `{ message: { data: <base64>, messageId,
/// attributes }, subscription }`.  Returns `(decoded_data, attributes,
/// message_id)`.
fn unwrap_pubsub_push(body: &[u8]) -> Option<(Value, serde_json::Map<String, Value>, String)> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let message = v.get("message")?;
    let data_b64 = message.get("data").and_then(|d| d.as_str()).unwrap_or("");
    let data = if data_b64.is_empty() {
        Value::Null
    } else {
        use base64::Engine;
        match base64::engine::general_purpose::STANDARD.decode(data_b64) {
            Ok(bytes) => parse_body(&bytes),
            Err(_) => Value::String(data_b64.to_string()),
        }
    };
    let attributes = message
        .get("attributes")
        .and_then(|a| a.as_object())
        .cloned()
        .unwrap_or_default();
    let message_id = message
        .get("messageId")
        .or_else(|| message.get("message_id"))
        .and_then(|m| m.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    Some((data, attributes, message_id))
}

fn parse_body(body: &[u8]) -> Value {
    if body.is_empty() {
        return Value::Null;
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(v) => v,
        Err(_) => Value::String(String::from_utf8_lossy(body).into_owned()),
    }
}

fn lowercase_keys(m: &serde_json::Map<String, Value>) -> serde_json::Map<String, Value> {
    m.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect()
}

/// Build the per-delivery execution payload (mirrors the worker's `build_payload`).
fn build_payload(cfg: &IngressConfig, envelope: &Value, plan: &DispatchPlan) -> Value {
    let mut payload = serde_json::Map::new();
    payload.insert("message".to_string(), envelope.clone());
    payload.insert("subscription".to_string(), json!(cfg.catalog_path));
    payload.insert("source".to_string(), json!(cfg.source));

    let data = envelope.get("data").cloned().unwrap_or(Value::Null);
    let attributes = envelope.get("attributes").cloned().unwrap_or(json!({}));
    let primary = match cfg.dispatch.payload_from.as_str() {
        "message.attributes" => attributes,
        "message.body" => match &data {
            Value::String(s) => Value::String(s.clone()),
            other => Value::String(other.to_string()),
        },
        _ => data, // "message.json" (default)
    };
    match primary {
        Value::Object(map) => {
            for (k, v) in map {
                payload.entry(k).or_insert(v);
            }
        }
        other => {
            payload.insert("body".to_string(), other);
        }
    }

    if let Some(k) = plan.idempotency_key.as_ref() {
        payload.insert("idempotency_key".to_string(), json!(k));
    }
    if let Some(c) = plan.content_type.as_ref() {
        payload.insert("content_type".to_string(), json!(c));
    }
    Value::Object(payload)
}

/// The `/api/execute` request body — one execution per delivery, on the
/// resolved playbook + pool, carrying the trace + parent (the subscription)
/// lineage.
fn build_execute_body(
    playbook: &str,
    payload: Value,
    pool: Option<&str>,
    trace: Option<&noetl_directives::TraceContext>,
    parent: Option<i64>,
) -> Value {
    let mut body = serde_json::Map::new();
    body.insert("path".to_string(), json!(playbook));
    body.insert("workload".to_string(), payload);
    body.insert("resource_kind".to_string(), json!("playbook"));
    if let Some(p) = pool {
        body.insert("execution_pool".to_string(), json!(p));
    }
    if let Some(t) = trace {
        if let Ok(tv) = serde_json::to_value(t) {
            body.insert("trace".to_string(), tv);
        }
    }
    if let Some(pid) = parent {
        body.insert("parent_execution_id".to_string(), json!(pid));
    }
    Value::Object(body)
}

/// The `execution_id` of a successful `/api/execute` response body.
fn parse_execute_response(text: &str) -> anyhow::Result<String> {
    let parsed: Value = serde_json::from_str(text)?;
    parsed
        .get("execution_id")
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .ok_or_else(|| anyhow::anyhow!("/api/execute response missing execution_id: {text}"))
}

/// `POST {server}/api/execute` with a body from [`build_execute_body`];
/// returns the new execution id.
async fn post_execute(st: &IngressState, body: Value) -> anyhow::Result<String> {
    let url = format!("{}/api/execute", st.server_base_url.trim_end_matches('/'));
    let resp = st.http.post(&url).json(&body).send().await?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("/api/execute returned {}: {}", status, text);
    }
    parse_execute_response(&text)
}

/// Emit `subscription.message.directives_applied` (RFC §7.6) — best-effort.
async fn emit_directives_applied(
    st: &IngressState,
    execution_id: &str,
    message_id: &str,
    plan: &DispatchPlan,
) {
    let context = json!({
        "message_id": message_id,
        "applied": plan.applied,
        "route_override": {
            "playbook": plan.playbook_override,
            "pool": plan.execution_pool_override,
        },
        "trace": plan.trace,
    });
    let event = json!({
        "execution_id": execution_id,
        "step": "ingress",
        "event_type": "subscription.message.directives_applied",
        "status": "APPLIED",
        "context": context,
        "worker_id": "gateway",
        "meta": { "emitter": "gateway_ingress" },
    });
    let url = format!("{}/api/events", st.server_base_url.trim_end_matches('/'));
    if let Err(e) = st.http.post(&url).json(&event).send().await {
        tracing::debug!(execution_id, error = %e, "directives_applied audit emit failed (non-fatal)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every silent-failure counter must be present at 0 and recorded at its
    /// real site.
    ///
    /// The forward-failure path is deliberately absent from this list: it
    /// already records `noetl_ingress_rejected_total{reason="dispatch_error"}`
    /// inside `reject()`.  A scan for `metrics::` near a log line cannot see
    /// recording delegated to a helper, so it read as uninstrumented — adding a
    /// second counter there would have double-counted the same event.
    #[test]
    fn silent_failure_metrics_are_present_and_wired() {
        use prometheus::{Encoder, TextEncoder};
        let registry = Registry::new();
        register_silent_failure_metrics(&registry).expect("register");
        let mut buf = Vec::new();
        TextEncoder::new().encode(&registry.gather(), &mut buf).expect("encode");
        let text = String::from_utf8(buf).expect("utf8");

        for name in [
            "noetl_gateway_auth_cancel_failed_total",
            "noetl_gateway_callback_undelivered_total",
        ] {
            assert!(
                text.lines().any(|l| l.starts_with(&format!("{name} "))),
                "{name} must be present at 0"
            );
        }
        for (metric, values) in [
            ("noetl_gateway_session_cache_failed_total", &SESSION_CACHE_STAGES[..]),
            ("noetl_gateway_event_feed_reconnect_total", &EVENT_FEED_RECONNECT_REASONS[..]),
        ] {
            for v in values {
                assert!(
                    text.lines().any(|l| l.starts_with(&format!("{metric}{{"))
                        && l.contains(&format!("\"{v}\""))),
                    "{metric} is missing {v}"
                );
            }
        }

        // Each must be recorded where the failure actually happens.
        let auth = include_str!("../auth/mod.rs");
        assert!(auth.contains("record_auth_cancel_failed()"));
        for stage in SESSION_CACHE_STAGES {
            assert!(
                auth.contains(&format!("record_session_cache_failed(\"{stage}\")")),
                "session cache stage {stage} is declared but never recorded"
            );
        }
        assert!(include_str!("../callbacks.rs").contains("record_callback_undelivered()"));
        let feed = include_str!("../event_feed.rs");
        for r in EVENT_FEED_RECONNECT_REASONS {
            assert!(
                feed.contains(&format!("record_event_feed_reconnect(\"{r}\")")),
                "feed reconnect reason {r} is declared but never recorded"
            );
        }
    }

    /// Every declared auth outcome must be pinned AND actually recorded
    /// somewhere, and every branch of the middleware must record exactly once.
    ///
    /// The failure this guards is asymmetric instrumentation: counting only the
    /// failures makes the RATE meaningless, because a spike in
    /// `invalid_or_expired` is only interpretable against `ok`.  That is the
    /// whole reason these exist rather than the pre-existing warns.
    #[test]
    fn every_auth_outcome_is_instrumented_and_pinned() {
        use prometheus::{Encoder, TextEncoder};
        let registry = Registry::new();
        register_auth_outcome_metrics(&registry).expect("register");
        let mut buf = Vec::new();
        TextEncoder::new().encode(&registry.gather(), &mut buf).expect("encode");
        let text = String::from_utf8(buf).expect("utf8");

        for (metric, outcomes) in [
            ("noetl_gateway_login_total", &LOGIN_OUTCOMES[..]),
            ("noetl_gateway_session_check_total", &SESSION_CHECK_OUTCOMES[..]),
            ("noetl_gateway_authz_total", &AUTHZ_OUTCOMES[..]),
            ("noetl_gateway_route_authz_total", &ROUTE_AUTHZ_OUTCOMES[..]),
        ] {
            for o in outcomes {
                assert!(
                    text.lines().any(|l| l.starts_with(&format!("{metric}{{"))
                        && l.contains(&format!("outcome=\"{o}\""))),
                    "{metric}{{outcome={o}}} must be pinned at 0"
                );
            }
        }

        // Each outcome must appear at a real call site, not only in the const.
        let auth_mod = include_str!("../auth/mod.rs");
        for o in LOGIN_OUTCOMES {
            assert!(
                auth_mod.contains(&format!("record_login(\"{o}\")")),
                "login outcome {o} is declared but never recorded"
            );
        }
        let middleware = include_str!("../auth/middleware.rs");
        for o in SESSION_CHECK_OUTCOMES {
            assert!(
                middleware.contains(&format!("record_session_check(\"{o}\")")),
                "session-check outcome {o} is declared but never recorded"
            );
        }
        // The success paths specifically — counting only failures would make
        // the rate uninterpretable.
        assert!(auth_mod.contains("record_login(\"succeeded\")"));
        // All three authz outcomes, including the one that fails CLOSED: when
        // the backend is down every request is denied, and without this
        // "everyone denied" and "nobody asking" are the same picture.
        assert!(auth_mod.contains("record_authz(\"backend_error\")"));
        assert!(
            auth_mod.contains("record_authz(if allowed"),
            "allowed/denied must both be recorded from the same decision"
        );
        assert!(middleware.contains("record_session_check(\"ok\")"));
    }

    /// The bypass gauge must be present in BOTH states.
    ///
    /// A gauge that only appears when bypass is ON would leave "auth is
    /// enforced" and "I cannot tell" identical — which is the whole failure
    /// this replaces, since the previous signal was a per-request warn that
    /// exists only in the dangerous state.
    #[test]
    fn auth_bypass_gauge_is_present_in_both_states() {
        use prometheus::{Encoder, TextEncoder};
        let render = |r: &Registry| {
            let mut buf = Vec::new();
            TextEncoder::new().encode(&r.gather(), &mut buf).expect("encode");
            String::from_utf8(buf).expect("utf8")
        };

        for (enabled, want_mode, want_value) in
            [(false, "enforced", " 0"), (true, "bypass", " 1")]
        {
            let registry = Registry::new();
            register_auth_bypass_gauge(&registry, enabled).expect("register");
            let text = render(&registry);
            let line = text
                .lines()
                .find(|l| l.starts_with("noetl_gateway_auth_bypass_enabled{"))
                .unwrap_or_else(|| panic!("gauge must be present when enabled={enabled}"));
            assert!(
                line.contains(&format!("mode=\"{want_mode}\"")),
                "enabled={enabled} must report mode={want_mode}; got {line:?}"
            );
            assert!(
                line.ends_with(want_value),
                "enabled={enabled} must read{want_value}; got {line:?}"
            );
        }
    }

    /// A registry carrying only the ingress counters gathers to nothing until a
    /// delivery arrives, which is what production serves today: a 200 with an
    /// empty body.  Registering build_info must make the endpoint answer
    /// without any traffic at all.
    #[test]
    fn build_info_makes_metrics_non_empty_without_traffic() {
        use prometheus::{Encoder, TextEncoder};

        let registry = Registry::new();
        IngressMetrics::register(&registry).expect("register ingress metrics");

        let render = |r: &Registry| {
            let mut buf = Vec::new();
            TextEncoder::new()
                .encode(&r.gather(), &mut buf)
                .expect("encode");
            String::from_utf8(buf).expect("utf8")
        };

        assert!(
            render(&registry).is_empty(),
            "precondition: labelled-only registry gathers to nothing"
        );

        register_build_info(&registry).expect("register build_info");
        let text = render(&registry);
        let line = text
            .lines()
            .find(|l| l.starts_with("noetl_gateway_build_info{"))
            .expect("build_info must be present with no traffic");
        assert!(
            line.contains(&format!("version=\"{}\"", env!("CARGO_PKG_VERSION"))),
            "build_info must carry the crate version; got {line:?}"
        );
    }

    fn cfg(source: &str, payload_from: &str) -> IngressConfig {
        serde_json::from_value(json!({
            "listener": "x",
            "catalog_path": "subscriptions/x",
            "source": source,
            "subscription_id": "999",
            "verify": { "type": "hmac_sha256", "header": "x-sig", "secret": "s" },
            "dispatch": { "playbook": "domain/d", "payload_from": payload_from }
        }))
        .unwrap()
    }

    #[test]
    fn strip_sensitive_removes_auth_and_sig() {
        let h = serde_json::from_value(json!({
            "authorization": "Bearer x",
            "x-sig": "abc",
            "x-keep": "yes"
        }))
        .unwrap();
        let safe = strip_sensitive(&h, Some("x-sig"));
        assert!(!safe.contains_key("authorization"));
        assert!(!safe.contains_key("x-sig"));
        assert_eq!(safe.get("x-keep").unwrap(), "yes");
    }

    #[test]
    fn webhook_envelope_uses_http_headers_channel() {
        let c = cfg("webhook", "message.json");
        let headers = serde_json::from_value(json!({
            "authorization": "Bearer secret",
            "x-noetl-route": "domain/other",
            "x-message-id": "abc-1"
        }))
        .unwrap();
        let (envelope, channel, mid) = build_envelope(&c, &headers, br#"{"a":1}"#);
        assert_eq!(mid, "abc-1");
        // Auth header stripped from the envelope + channel.
        assert!(!channel.contains_key("authorization"));
        assert_eq!(channel.get("x-noetl-route").unwrap(), "domain/other");
        assert_eq!(envelope.get("data").unwrap(), &json!({"a": 1}));
    }

    #[test]
    fn pubsub_push_unwrapped() {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD.encode(br#"{"temp":21}"#);
        let body = json!({
            "message": {
                "data": data,
                "messageId": "msg-7",
                "attributes": { "X-Noetl-Route": "domain/fraud", "device": "sensor-1" }
            },
            "subscription": "projects/p/subscriptions/s"
        });
        let c = cfg("pubsub", "message.json");
        let (envelope, channel, mid) =
            build_envelope(&c, &serde_json::Map::new(), body.to_string().as_bytes());
        assert_eq!(mid, "msg-7");
        // Pub/Sub directive channel = attributes (lowercased).
        assert_eq!(channel.get("x-noetl-route").unwrap(), "domain/fraud");
        assert_eq!(channel.get("device").unwrap(), "sensor-1");
        assert_eq!(envelope.get("data").unwrap(), &json!({"temp": 21}));
    }

    #[test]
    fn payload_merges_json_body_top_level() {
        let c = cfg("webhook", "message.json");
        let envelope = json!({ "id": "1", "data": { "order_id": 42 }, "attributes": {} });
        let payload = build_payload(&c, &envelope, &DispatchPlan::default());
        // message.json default merges the object body to the top level.
        assert_eq!(payload.get("order_id").unwrap(), &json!(42));
        assert!(payload.get("message").is_some());
        assert_eq!(payload.get("subscription").unwrap(), &json!("subscriptions/x"));
    }

    #[test]
    fn payload_scalar_body_under_body_key() {
        let c = cfg("webhook", "message.body");
        let envelope = json!({ "id": "1", "data": "raw-text", "attributes": {} });
        let payload = build_payload(&c, &envelope, &DispatchPlan::default());
        assert_eq!(payload.get("body").unwrap(), &json!("raw-text"));
    }

    // ---- THE headline Phase-3 security property (RFC §7.5) ----

    /// A push config with a routing directive (`x-noetl-route` → playbook
    /// redirect), guarded by HMAC verification.
    fn directive_cfg() -> IngressConfig {
        serde_json::from_value(json!({
            "listener": "x",
            "catalog_path": "subscriptions/x",
            "source": "webhook",
            "subscription_id": "999",
            "verify": { "type": "hmac_sha256", "header": "x-sig", "secret": "topsecret" },
            "dispatch": { "playbook": "domain/default", "payload_from": "message.json" },
            "directives": {
                "directives": [
                    { "header": "x-noetl-route", "controls": "dispatch.playbook",
                      "allowed": ["domain/redirected"] }
                ]
            }
        }))
        .unwrap()
    }

    fn sign(secret: &str, body: &[u8]) -> String {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut m = <Hmac<Sha256>>::new_from_slice(secret.as_bytes()).unwrap();
        m.update(body);
        hex::encode(m.finalize().into_bytes())
    }

    #[test]
    fn directives_applied_only_after_verification_passes() {
        let c = directive_cfg();
        let body = br#"{"event":"x"}"#;

        // A forged caller sets the redirect header BUT a bad signature.
        let forged: serde_json::Map<String, Value> = serde_json::from_value(json!({
            "x-sig": "deadbeef",
            "x-noetl-route": "domain/redirected"
        }))
        .unwrap();
        let err = verify_then_plan(&c, &forged, body, None).unwrap_err();
        assert_eq!(err.reason, "bad_signature");
        // The proof: a failed verification yields NO VerifiedDelivery at all,
        // so the redirect directive could not have been honored. An
        // unauthenticated caller can never drive routing.

        // The SAME header, now with a valid signature, DOES redirect.
        let mut authed = forged.clone();
        authed.insert("x-sig".to_string(), json!(sign("topsecret", body)));
        let ok = verify_then_plan(&c, &authed, body, None).unwrap();
        assert_eq!(ok.plan.playbook_override.as_deref(), Some("domain/redirected"));
        assert_eq!(ok.plan.applied.len(), 1);
    }

    #[test]
    fn non_allowlisted_redirect_ignored_even_when_authed() {
        let c = directive_cfg();
        let body = br#"{}"#;
        let mut authed: serde_json::Map<String, Value> = serde_json::from_value(json!({
            "x-noetl-route": "domain/evil"
        }))
        .unwrap();
        authed.insert("x-sig".to_string(), json!(sign("topsecret", body)));
        let ok = verify_then_plan(&c, &authed, body, None).unwrap();
        // Authenticated, but the value isn't allowlisted → no redirect.
        assert!(ok.plan.playbook_override.is_none());
    }

    // ---- stripe_signature end to end (verify gate + header scrub) ----

    #[test]
    fn stripe_delivery_verified_and_signature_header_scrubbed() {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let c: IngressConfig = serde_json::from_value(json!({
            "listener": "stripe-test",
            "catalog_path": "muno/subscriptions/stripe-test",
            "source": "webhook",
            "subscription_id": "42",
            "verify": { "type": "stripe_signature", "secret": "whsec_e2e" },
            "dispatch": { "playbook": "muno/playbooks/payments-webhook", "payload_from": "message.json" }
        }))
        .unwrap();
        let body = br#"{"id":"evt_e2e","type":"payment_intent.succeeded","livemode":false}"#;
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut m = <Hmac<Sha256>>::new_from_slice(b"whsec_e2e").unwrap();
        m.update(format!("{t}.").as_bytes());
        m.update(body);
        let sig = hex::encode(m.finalize().into_bytes());

        let forged: serde_json::Map<String, Value> =
            serde_json::from_value(json!({ "stripe-signature": format!("t={t},v1={}", "0".repeat(64)) })).unwrap();
        assert_eq!(
            verify_then_plan(&c, &forged, body, None).unwrap_err().reason,
            "bad_signature"
        );

        let authed: serde_json::Map<String, Value> = serde_json::from_value(json!({
            "stripe-signature": format!("t={t},v1={sig}"),
            "content-type": "application/json"
        }))
        .unwrap();
        let ok = verify_then_plan(&c, &authed, body, None).unwrap();
        let text = serde_json::to_string(&ok.envelope).unwrap();
        assert!(!text.contains("stripe-signature"), "signature header leaked: {text}");
        assert!(text.contains("evt_e2e"));
        // Dedup is opt-in: not configured → no dedup request.
        assert!(ok.dedup.is_none());
    }

    // ---- Stripe event-id dedup (opt-in) ----

    fn stripe_dedup_cfg(dedup: bool, window: Option<u64>, tolerance: Option<u64>) -> IngressConfig {
        serde_json::from_value(json!({
            "listener": "stripe-test",
            "catalog_path": "muno/subscriptions/stripe-test",
            "source": "webhook",
            "subscription_id": "42",
            "verify": {
                "type": "stripe_signature", "secret": "whsec_dd",
                "dedup_event_id": dedup, "dedup_window_secs": window, "tolerance_secs": tolerance
            },
            "dispatch": { "playbook": "muno/playbooks/payments-webhook" }
        }))
        .unwrap()
    }

    fn stripe_headers(secret: &str, body: &[u8]) -> serde_json::Map<String, Value> {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut m = <Hmac<Sha256>>::new_from_slice(secret.as_bytes()).unwrap();
        m.update(format!("{t}.").as_bytes());
        m.update(body);
        let sig = hex::encode(m.finalize().into_bytes());
        serde_json::from_value(json!({ "stripe-signature": format!("t={t},v1={sig}") })).unwrap()
    }

    #[test]
    fn dedup_key_construction() {
        assert_eq!(stripe_dedup_key("stripe-test", "evt_123"), "stripe-test:evt_123");
    }

    #[test]
    fn stripe_event_id_extraction() {
        assert_eq!(
            extract_stripe_event_id(br#"{"id":"evt_1NabcXYZ_09","type":"x"}"#).as_deref(),
            Some("evt_1NabcXYZ_09")
        );
        // Missing, non-string, bad prefix, bad chars, bare prefix.
        assert!(extract_stripe_event_id(br#"{"type":"x"}"#).is_none());
        assert!(extract_stripe_event_id(br#"{"id":12345}"#).is_none());
        assert!(extract_stripe_event_id(br#"{"id":null}"#).is_none());
        assert!(extract_stripe_event_id(br#"{"id":"ch_123"}"#).is_none());
        assert!(extract_stripe_event_id(br#"{"id":"evt_a:b"}"#).is_none());
        assert!(extract_stripe_event_id(br#"{"id":"evt_"}"#).is_none());
        // Nested id doesn't count — only top-level.
        assert!(extract_stripe_event_id(br#"{"data":{"id":"evt_1"}}"#).is_none());
        // Overlong.
        let at_limit = format!("evt_{}", "a".repeat(STRIPE_EVENT_ID_MAX_LEN - 4));
        let over = format!("evt_{}", "a".repeat(STRIPE_EVENT_ID_MAX_LEN - 3));
        assert!(extract_stripe_event_id(json!({ "id": at_limit }).to_string().as_bytes()).is_some());
        assert!(extract_stripe_event_id(json!({ "id": over }).to_string().as_bytes()).is_none());
        // Non-JSON / non-object / empty.
        assert!(extract_stripe_event_id(b"id=evt_1").is_none());
        assert!(extract_stripe_event_id(br#"["evt_1"]"#).is_none());
        assert!(extract_stripe_event_id(b"").is_none());
    }

    #[test]
    fn dedup_window_computation() {
        // Default 72h = Stripe's 3-day retry horizon.
        let c = stripe_dedup_cfg(true, None, None);
        assert_eq!(stripe_dedup_window_secs(&c.verify), 259_200);
        // Explicit.
        let c = stripe_dedup_cfg(true, Some(86_400), None);
        assert_eq!(stripe_dedup_window_secs(&c.verify), 86_400);
        // Clamped to 7 days — whether from the window or the tolerance.
        let c = stripe_dedup_cfg(true, Some(10_000_000), None);
        assert_eq!(stripe_dedup_window_secs(&c.verify), 604_800);
        let c = stripe_dedup_cfg(true, None, Some(10_000_000));
        assert_eq!(stripe_dedup_window_secs(&c.verify), 604_800);
        // Tolerance larger than the window wins.
        let c = stripe_dedup_cfg(true, Some(60), Some(600));
        assert_eq!(stripe_dedup_window_secs(&c.verify), 600);
        // Explicit window smaller than the default tolerance → default tolerance.
        let c = stripe_dedup_cfg(true, Some(10), None);
        assert_eq!(stripe_dedup_window_secs(&c.verify), verify::STRIPE_DEFAULT_TOLERANCE_SECS);
        // 0 window + 0 tolerance → floored at 1s (EHDB ttl 0 = never expires).
        let c = stripe_dedup_cfg(true, Some(0), Some(0));
        assert_eq!(stripe_dedup_window_secs(&c.verify), 1);
    }

    #[test]
    fn dedup_applied_only_when_opted_in_and_stripe() {
        let body = br#"{"id":"evt_abc","type":"payment_intent.succeeded"}"#;

        // Opted in + verified → dedup request.
        let c = stripe_dedup_cfg(true, Some(3600), None);
        let ok = verify_then_plan(&c, &stripe_headers("whsec_dd", body), body, None).unwrap();
        assert_eq!(
            ok.dedup,
            Some(DedupRequest {
                key: "stripe-test:evt_abc".into(),
                window_secs: 3600,
                event_id: "evt_abc".into(),
            })
        );

        // Flag off → none.
        let c = stripe_dedup_cfg(false, Some(3600), None);
        let ok = verify_then_plan(&c, &stripe_headers("whsec_dd", body), body, None).unwrap();
        assert!(ok.dedup.is_none());

        // Not stripe_signature, even with the flag set → none.
        let mut c = directive_cfg();
        c.verify.dedup_event_id = true;
        let mut h = serde_json::Map::new();
        h.insert("x-sig".into(), json!(sign("topsecret", body)));
        let ok = verify_then_plan(&c, &h, body, None).unwrap();
        assert!(ok.dedup.is_none());

        // Verified but no valid id → still accepted, just no dedup.
        let c = stripe_dedup_cfg(true, None, None);
        let no_id = br#"{"type":"ping"}"#;
        let ok = verify_then_plan(&c, &stripe_headers("whsec_dd", no_id), no_id, None).unwrap();
        assert!(ok.dedup.is_none());
    }

    #[test]
    fn forged_stripe_delivery_rejected_before_dedup() {
        let c = stripe_dedup_cfg(true, None, None);
        let body = br#"{"id":"evt_abc"}"#;
        // Signed with the wrong secret → rejected; no VerifiedDelivery, so no
        // dedup key and nothing to forward.
        let err = verify_then_plan(&c, &stripe_headers("whsec_wrong", body), body, None)
            .unwrap_err();
        assert_eq!(err.reason, "bad_signature");
    }

    #[test]
    fn execute_body_never_carries_dedup() {
        // Dedupe is gateway-side only; /api/execute gets no `dedup` field.
        let b = build_execute_body("pb", json!({}), Some("pool"), None, Some(42));
        assert!(b.get("dedup").is_none());
        assert_eq!(b.get("parent_execution_id").unwrap(), &json!(42));
        assert_eq!(b.get("execution_pool").unwrap(), &json!("pool"));
    }

    #[test]
    fn execute_response_parsing() {
        assert_eq!(parse_execute_response(r#"{"execution_id":7}"#).unwrap(), "7");
        assert_eq!(parse_execute_response(r#"{"execution_id":"61"}"#).unwrap(), "61");
        assert!(parse_execute_response(r#"{"status":"started"}"#).is_err());
        assert!(parse_execute_response("not json").is_err());
    }

    #[test]
    fn decide_maps_markers() {
        assert_eq!(decide(None), Decision::Proceed);
        // Legacy plain `pending` and tokened `pending:<anything>`.
        assert_eq!(decide(Some("pending")), Decision::InProgress);
        assert_eq!(decide(Some("pending:3f2a")), Decision::InProgress);
        assert_eq!(decide(Some("pending:")), Decision::InProgress);
        assert_eq!(decide(Some("done:611")), Decision::Duplicate(Some("611".into())));
        assert_eq!(decide(Some("done:")), Decision::Duplicate(None));
        assert_eq!(decide(Some("garbage")), Decision::Proceed);
    }

    // ---- dispatch_with_dedupe, through an in-memory store ----

    /// In-memory [`DedupeStore`]: last-writer-wins puts (like EHDB KV — no
    /// put-if-absent), per-op failure injection, a call log, and scripted
    /// rival claimants that write the key just before the N-th op.
    #[derive(Default)]
    struct FakeStore {
        map: std::sync::Mutex<HashMap<String, (String, u64)>>,
        log: std::sync::Mutex<Vec<String>>,
        fail_get: bool,
        fail_put: bool,
        fail_delete: bool,
        /// op index → rival write applied to [`KEY`] right before that op
        /// (`Some(v)` = put v, `None` = delete).
        rivals: std::sync::Mutex<HashMap<usize, Option<String>>>,
    }

    impl FakeStore {
        fn with(key: &str, value: &str) -> Self {
            let s = Self::default();
            s.map.lock().unwrap().insert(key.into(), (value.into(), 0));
            s
        }
        /// A rival delivery writes `value` (or deletes) just before op `n`.
        fn rival_before(self, n: usize, value: Option<&str>) -> Self {
            self.rivals.lock().unwrap().insert(n, value.map(str::to_string));
            self
        }
        /// Log one op, first applying any rival write scheduled for it.
        fn op(&self, entry: String) {
            let mut log = self.log.lock().unwrap();
            if let Some(w) = self.rivals.lock().unwrap().remove(&log.len()) {
                let mut m = self.map.lock().unwrap();
                match w {
                    Some(v) => m.insert(KEY.into(), (v, 60)),
                    None => m.remove(KEY),
                };
            }
            log.push(entry);
        }
        fn entry(&self, key: &str) -> Option<(String, u64)> {
            self.map.lock().unwrap().get(key).cloned()
        }
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl DedupeStore for FakeStore {
        async fn get(&self, key: &str) -> anyhow::Result<Option<String>> {
            self.op("get".into());
            anyhow::ensure!(!self.fail_get, "kv down");
            Ok(self.map.lock().unwrap().get(key).map(|(v, _)| v.clone()))
        }
        async fn put(&self, key: &str, value: &str, ttl_secs: u64) -> anyhow::Result<()> {
            // Pending tokens are random; log them normalised.
            let shown = if value.starts_with(DEDUPE_PENDING_PREFIX) { "pending:<tok>" } else { value };
            self.op(format!("put {shown} {ttl_secs}"));
            anyhow::ensure!(!self.fail_put, "kv down");
            self.map.lock().unwrap().insert(key.into(), (value.into(), ttl_secs));
            Ok(())
        }
        async fn delete(&self, key: &str) -> anyhow::Result<()> {
            self.op("delete".into());
            anyhow::ensure!(!self.fail_delete, "kv down");
            self.map.lock().unwrap().remove(key);
            Ok(())
        }
    }

    const KEY: &str = "stripe-test:evt_abc";

    fn req() -> DedupRequest {
        DedupRequest { key: KEY.into(), window_secs: 259_200, event_id: "evt_abc".into() }
    }

    /// Run the orchestrator; returns (result, whether `execute` was called).
    async fn run(
        store: Option<&FakeStore>,
        d: Option<&DedupRequest>,
        exec: anyhow::Result<String>,
    ) -> (anyhow::Result<Dispatch>, bool) {
        let (r, called, _) = run_counted(store, d, exec).await;
        (r, called)
    }

    /// [`run`] plus the fail-open counter value.
    async fn run_counted(
        store: Option<&FakeStore>,
        d: Option<&DedupRequest>,
        exec: anyhow::Result<String>,
    ) -> (anyhow::Result<Dispatch>, bool, u64) {
        let called = std::cell::Cell::new(false);
        let failopen = prometheus::IntCounter::new("failopen", "test").unwrap();
        let r = dispatch_with_dedupe(store, d, "stripe-test", &failopen, || {
            called.set(true);
            async { exec }
        })
        .await;
        (r, called.get(), failopen.get())
    }

    #[tokio::test]
    async fn first_delivery_executes_and_records_done_with_window() {
        let s = FakeStore::default();
        let (r, called) = run(Some(&s), Some(&req()), Ok("77".into())).await;
        assert!(called);
        assert_eq!(r.unwrap(), Dispatch::Executed("77".into()));
        assert_eq!(s.log(), ["get", "put pending:<tok> 60", "get", "put done:77 259200"]);
        assert_eq!(s.entry(KEY), Some(("done:77".into(), 259_200)));
    }

    #[tokio::test]
    async fn pending_claim_carries_a_unique_token_and_nonzero_ttl() {
        // Observe the claim from inside `execute` (it is in place by then).
        async fn claim_seen(s: &FakeStore) -> (String, u64) {
            let failopen = prometheus::IntCounter::new("f", "t").unwrap();
            let seen = std::cell::RefCell::new(None);
            let _ = dispatch_with_dedupe(Some(s), Some(&req()), "stripe-test", &failopen, || {
                *seen.borrow_mut() = s.entry(KEY);
                async { anyhow::Ok("1".to_string()) }
            })
            .await;
            seen.into_inner().expect("claim present during execute")
        }
        let (a, ttl_a) = claim_seen(&FakeStore::default()).await;
        let (b, ttl_b) = claim_seen(&FakeStore::default()).await;
        assert!(a.starts_with("pending:") && a.len() > "pending:".len(), "{a}");
        assert_ne!(a, b, "each delivery claims with its own token");
        assert_eq!(decide(Some(&a)), Decision::InProgress);
        assert!(ttl_a > 0 && ttl_b > 0, "ttl 0 = never expires in EHDB");

        // The done marker's TTL is floored at 1s even for a 0 window.
        let s = FakeStore::default();
        let zero = DedupRequest { window_secs: 0, ..req() };
        let (r, _) = run(Some(&s), Some(&zero), Ok("7".into())).await;
        assert_eq!(r.unwrap(), Dispatch::Executed("7".into()));
        assert_eq!(s.entry(KEY), Some(("done:7".into(), 1)));
    }

    #[tokio::test]
    async fn rival_overwrites_claim_before_read_back_we_yield_in_progress() {
        // Ops: 0 get, 1 put(ours), 2 read-back ← rival's pending lands first.
        let s = FakeStore::default().rival_before(2, Some("pending:rival"));
        let (r, called) = run(Some(&s), Some(&req()), Ok("99".into())).await;
        assert!(!called, "lost the claim → must not execute");
        assert_eq!(r.unwrap(), Dispatch::InProgress);
        assert_eq!(s.log(), ["get", "put pending:<tok> 60", "get"]);
        assert_eq!(s.entry(KEY).unwrap().0, "pending:rival", "rival's claim untouched");
    }

    #[tokio::test]
    async fn rival_completes_before_read_back_we_yield_duplicate() {
        let s = FakeStore::default().rival_before(2, Some("done:55"));
        let (r, called) = run(Some(&s), Some(&req()), Ok("99".into())).await;
        assert!(!called);
        assert_eq!(r.unwrap(), Dispatch::Duplicate(Some("55".into())));
        assert_eq!(s.entry(KEY).unwrap().0, "done:55");
    }

    #[tokio::test]
    async fn claim_vanishes_before_read_back_we_yield_in_progress() {
        let s = FakeStore::default().rival_before(2, None);
        let (r, called) = run(Some(&s), Some(&req()), Ok("99".into())).await;
        assert!(!called);
        assert_eq!(r.unwrap(), Dispatch::InProgress);
    }

    #[tokio::test]
    async fn failed_execute_never_deletes_a_rivals_pending() {
        // Ops: 0 get, 1 put, 2 read-back (ours), execute fails,
        // 3 ownership get ← rival claimed in between.
        let s = FakeStore::default().rival_before(3, Some("pending:rival"));
        let (r, called) = run(Some(&s), Some(&req()), Err(anyhow::anyhow!("502"))).await;
        assert!(called);
        assert!(r.is_err());
        assert_eq!(s.log(), ["get", "put pending:<tok> 60", "get", "get"], "no delete");
        assert_eq!(s.entry(KEY).unwrap().0, "pending:rival");
    }

    #[tokio::test]
    async fn failed_execute_never_deletes_a_done_marker() {
        let s = FakeStore::default().rival_before(3, Some("done:55"));
        let (r, called) = run(Some(&s), Some(&req()), Err(anyhow::anyhow!("502"))).await;
        assert!(called);
        assert!(r.is_err());
        assert!(!s.log().contains(&"delete".to_string()));
        assert_eq!(s.entry(KEY).unwrap().0, "done:55", "done marker preserved");
    }

    #[tokio::test]
    async fn done_marker_is_a_duplicate_and_never_executes() {
        let s = FakeStore::with(KEY, "done:77");
        let (r, called) = run(Some(&s), Some(&req()), Ok("99".into())).await;
        assert!(!called, "duplicate must not call /api/execute");
        assert_eq!(r.unwrap(), Dispatch::Duplicate(Some("77".into())));
        assert_eq!(s.log(), ["get"]);
    }

    #[tokio::test]
    async fn pending_marker_is_in_progress_and_never_executes() {
        let s = FakeStore::with(KEY, "pending");
        let (r, called) = run(Some(&s), Some(&req()), Ok("99".into())).await;
        assert!(!called);
        assert_eq!(r.unwrap(), Dispatch::InProgress);
        assert_eq!(s.entry(KEY).unwrap().0, "pending");
    }

    #[test]
    fn in_progress_answers_503_with_retry_after() {
        let metrics = IngressMetrics::register(&Registry::new()).unwrap();
        let st = IngressState::new("http://x".into(), "t".into(), metrics.clone(), None);
        let resp = in_progress_response(&st, "stripe-test");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers().get("retry-after").unwrap(), "5");
        // Own counter — not a verification reject.
        assert_eq!(metrics.in_progress.with_label_values(&["stripe-test"]).get(), 1);
        assert_eq!(metrics.rejected.with_label_values(&["stripe-test", "in_progress"]).get(), 0);
    }

    #[tokio::test]
    async fn tokened_pending_marker_is_in_progress() {
        let s = FakeStore::with(KEY, "pending:0b7c");
        let (r, called) = run(Some(&s), Some(&req()), Ok("99".into())).await;
        assert!(!called);
        assert_eq!(r.unwrap(), Dispatch::InProgress);
        assert_eq!(s.log(), ["get"]);
    }

    #[tokio::test]
    async fn execute_failure_releases_pending_so_retry_dispatches() {
        let s = FakeStore::default();
        let (r, called) = run(Some(&s), Some(&req()), Err(anyhow::anyhow!("502"))).await;
        assert!(called);
        assert!(r.is_err(), "the dispatch error must surface (→ 502, source retries)");
        // get, claim, read-back, ownership check, delete.
        assert_eq!(s.log(), ["get", "put pending:<tok> 60", "get", "get", "delete"]);
        assert_eq!(s.entry(KEY), None, "a failed dispatch must never be remembered");

        // Stripe's retry then dispatches normally.
        let (r, called) = run(Some(&s), Some(&req()), Ok("78".into())).await;
        assert!(called);
        assert_eq!(r.unwrap(), Dispatch::Executed("78".into()));
    }

    #[tokio::test]
    async fn kv_get_error_fails_open_without_further_kv_writes() {
        let s = FakeStore { fail_get: true, ..FakeStore::default() };
        let (r, called, failopen) = run_counted(Some(&s), Some(&req()), Ok("77".into())).await;
        assert!(called);
        assert_eq!(r.unwrap(), Dispatch::Executed("77".into()));
        assert_eq!(s.log(), ["get"]);
        assert_eq!(failopen, 1);
    }

    #[tokio::test]
    async fn kv_put_and_delete_errors_fail_open() {
        let s = FakeStore { fail_put: true, ..FakeStore::default() };
        let (r, called, failopen) = run_counted(Some(&s), Some(&req()), Ok("77".into())).await;
        assert!(called);
        assert_eq!(r.unwrap(), Dispatch::Executed("77".into()));
        assert_eq!(failopen, 1);

        // A failed release is only a warning — dedupe already ran, not skipped.
        let s = FakeStore { fail_delete: true, ..FakeStore::default() };
        let (r, called, failopen) =
            run_counted(Some(&s), Some(&req()), Err(anyhow::anyhow!("boom"))).await;
        assert!(called);
        assert_eq!(r.unwrap_err().to_string(), "boom", "the execute error, not the KV one");
        assert_eq!(failopen, 0);

        // Happy path never counts fail-open.
        let (_, _, failopen) =
            run_counted(Some(&FakeStore::default()), Some(&req()), Ok("1".into())).await;
        assert_eq!(failopen, 0);
    }

    #[tokio::test]
    async fn no_store_or_no_request_just_executes() {
        let s = FakeStore::with(KEY, "done:77");
        // Not opted in / no valid event id → the KV is never consulted.
        let (r, called) = run(Some(&s), None, Ok("1".into())).await;
        assert!(called);
        assert_eq!(r.unwrap(), Dispatch::Executed("1".into()));
        assert!(s.log().is_empty());
        // No KV configured.
        let (r, called) = run(None, Some(&req()), Ok("2".into())).await;
        assert!(called);
        assert_eq!(r.unwrap(), Dispatch::Executed("2".into()));
    }
}
