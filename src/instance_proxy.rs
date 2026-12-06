//! Public passthrough for NoETL **instance** routes (build plan item 9, noetl/ai-meta#544):
//! register, discover and hand off between NoETL instances through the gateway, so an
//! instance outside the cluster (a laptop, an edge box, another cluster) can reach the control
//! plane with `noetl instance … --server https://<gateway>`.
//!
//! `POST /api/instances/{register,deregister,discover,enroll,inbox,tasks/submit,tasks/result,tasks/status}`
//! → the server's identical path.
//!
//! * **Off unless `GATEWAY_INSTANCE_PROXY=on`.** Unset, nothing is mounted.
//! * **No gateway auth, by design.** These requests are not users: each body is an ML-DSA-87
//!   signed envelope that the server verifies (signature, trust or enrollment, audience,
//!   clock skew, one-time nonce). The gateway adds nothing an attacker could use and forwards
//!   no credentials: only `content-type` reaches the server. Cookies, `authorization` and
//!   `x-*` headers are dropped.
//! * **Exactly these eight routes, POST only.** The operator routes
//!   (`/api/runtime/instances*`: listing, minting enrollment tokens, revoking) are never
//!   exposed here; they stay behind the server's internal-token gate.
//! * **Rate-limited** per client IP and in total, per rolling hour
//!   (`GATEWAY_INSTANCE_IP_PER_HOUR`, default 3600; `GATEWAY_INSTANCE_TOTAL_PER_HOUR`,
//!   default 60000), with the same trusted client-IP header (`GATEWAY_CLIENT_IP_HEADER`) as
//!   guest sessions. One instance heartbeating and long-polling uses about 400 requests an hour.
//!   - The **per-IP** limit is charged up front, for every request that reaches the handler.
//!     IPv4 addresses are keyed by the full address, IPv6 by their /64 prefix (one site or
//!     host usually owns a whole /64, so rotating through it buys no fresh buckets).
//!   - Each key holds fixed-size state (about 260 bytes): 61 one-minute sub-window counters in
//!     a ring, so memory does not grow with the limit. A request is admitted if the sum over
//!     the current minute and the 60 before it is below the limit. That span always covers the
//!     last full hour, so no key is ever admitted more than the limit within any 60 minutes.
//!     The approximation is conservative by at most one sub-window: a hit keeps counting for
//!     between 60 and 61 minutes. `Retry-After` is the time until the oldest counted minute
//!     leaves the span.
//!   - At most 20 000 keys are tracked. Idle keys (nothing counted any more) are swept at
//!     most once per 30 s. If the table is still full, a new key is **not** refused: the
//!     least-recently-seen tenth of the keys is evicted (at most once per 30 s; in between,
//!     the single least-recently-seen key). An attacker churning through keys therefore
//!     cannot lock new instances out, and an evicted key only loses its own count, which the
//!     total limit still backstops.
//!   - All limiter time is monotonic (seconds since the proxy started), so wall-clock steps
//!     cannot stall sweeps or stretch windows.
//!   - The **total** limit is *reserved* up front, atomically: a request is admitted only if
//!     completed plus in-flight requests are below the total (else 429 before anything is
//!     forwarded), so the total can never be exceeded, even under concurrency. The
//!     reservation is *committed* (charged) only when the server answered with a status
//!     below 400 and that answer is relayed; otherwise it is released. Junk, unsigned,
//!     unauthenticated or otherwise rejected requests (4xx), upstream failures (5xx),
//!     unreachable or oversized upstream responses and cancelled requests never use up the
//!     shared total, so one source cannot lock every instance out by spraying garbage; its own
//!     per-IP limit bounds it instead.
//!   - **Client IP.** With `GATEWAY_CLIENT_IP_HEADER` set, the gateway must only be
//!     reachable through a trusted proxy that sets or overwrites that header; otherwise a
//!     client picks its own per-IP bucket. The value (last list entry, as for guest sessions)
//!     is used only if it parses as an IP address (then keyed as above); anything else falls back
//!     to the socket peer. Unset, every caller behind a proxy shares the proxy's socket-peer
//!     bucket (a startup warning says so).
//! * Bodies over 2 MiB are refused (413) before anything is sent (a task result may be 1 MiB,
//!   plus the envelope), counted as the body streams in (with or without `content-length`). The whole
//!   body must arrive within 15 s (else 408 `request_timeout`); other read failures are 400
//!   `bad_request_body`. The upstream timeout is 35 s, above the server's 25 s inbox long-poll.
//! * Upstream responses over 4 MiB are not relayed (502 `upstream_too_large`); the body is
//!   streamed with a hard cap, never buffered unbounded. Upstream 5xx bodies never reach the
//!   public: the status passes through with a generic `{"error":"upstream_error"}` (a short
//!   body prefix is logged). 2xx and 4xx bodies pass through unchanged. Of the upstream
//!   headers only `content-type` is relayed; the gateway adds `cache-control: no-store` and
//!   `x-content-type-options: nosniff`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, Request, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS},
        HeaderMap, HeaderName, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use futures::StreamExt;
use serde_json::json;

use crate::guest::client_ip;

pub const ENABLE_ENV: &str = "GATEWAY_INSTANCE_PROXY";
pub const MAX_BODY: usize = 2 * 1024 * 1024;
/// Hard cap on an upstream response body relayed to the public (502 beyond it).
pub const MAX_UPSTREAM_BODY: usize = 4 * 1024 * 1024;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(35);
/// Deadline for receiving the whole request body (slow-body clients get 408).
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// The rate-limit window, as for guest sessions.
const WINDOW_SECS: u64 = 3600;
/// Hard cap on per-IP limiter keys tracked at once.
const MAX_IP_KEYS: usize = 20_000;
/// Idle per-IP keys are swept (and a tenth of a full table evicted) at most this often.
const PRUNE_EVERY_SECS: u64 = 30;
/// Length of one per-IP sub-window.
const SUB_SECS: u64 = 60;
/// Per-IP sub-windows summed: the current one plus the 60 before it, so the summed span always
/// covers the last full `WINDOW_SECS` (see the module doc).
const SUBS: u64 = WINDOW_SECS / SUB_SECS + 1;
/// When the key table is full, this fraction (1/n) of it is evicted at once.
const EVICT_DIVISOR: usize = 10;

/// The instance routes the gateway passes through. Nothing else under `/api/instances`.
pub const ROUTES: [&str; 8] = [
    "register",
    "deregister",
    "discover",
    "enroll",
    "inbox",
    "tasks/submit",
    "tasks/result",
    "tasks/status",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceProxyConfig {
    pub per_ip: usize,
    pub total: usize,
    pub ip_header: Option<HeaderName>,
}

impl InstanceProxyConfig {
    /// `None` unless `GATEWAY_INSTANCE_PROXY` is `on`/`true`/`1`.
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<Self>> {
        let on = get(ENABLE_ENV)
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        match on.as_str() {
            "on" | "true" | "1" => {}
            "" | "off" | "false" | "0" => return Ok(None),
            other => anyhow::bail!("{ENABLE_ENV}={other:?}: expected on|off"),
        }
        let num = |k: &str, d: usize| -> anyhow::Result<usize> {
            match get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
                None => Ok(d),
                Some(v) => v.parse().map_err(|e| anyhow::anyhow!("{k}={v:?}: {e}")),
            }
        };
        let ip_header = match get("GATEWAY_CLIENT_IP_HEADER")
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
        {
            None => None,
            Some(h) => Some(
                HeaderName::try_from(h.as_str()).map_err(|e| anyhow::anyhow!("GATEWAY_CLIENT_IP_HEADER={h:?}: {e}"))?,
            ),
        };
        Ok(Some(Self {
            per_ip: num("GATEWAY_INSTANCE_IP_PER_HOUR", 3600)?,
            total: num("GATEWAY_INSTANCE_TOTAL_PER_HOUR", 60000)?,
            ip_header,
        }))
    }
}

pub struct InstanceProxy {
    config: InstanceProxyConfig,
    base_url: String,
    client: reqwest::Client,
    /// Per-IP limits (charged up front).
    per_ip: Mutex<IpWindow>,
    /// Accepted forwards in the current window, for the total limit (see the module doc).
    total: Mutex<TotalWindow>,
    /// Deadline for receiving the whole request body (`BODY_READ_TIMEOUT` by default).
    body_read_timeout: Duration,
    /// Origin of the monotonic limiter clock (see [`InstanceProxy::now`]).
    epoch: Instant,
}

/// The `inst:all` rolling-window counter. A slot is *reserved* at admission (in-flight
/// reservations count against the limit, so the total can never be exceeded) and later either
/// *committed* (charged, timestamped) or *released* (no charge).
#[derive(Default)]
struct TotalWindow {
    /// Commit timestamps within the window.
    hits: VecDeque<u64>,
    /// Reserved, not yet committed or released.
    in_flight: usize,
}

impl TotalWindow {
    fn prune(&mut self, now: u64) {
        while self.hits.front().is_some_and(|&t| t + WINDOW_SECS <= now) {
            self.hits.pop_front();
        }
    }

    /// Reserve one slot if `completed + in_flight < limit`, else `Err(seconds to wait)`.
    fn reserve(&mut self, limit: usize, now: u64) -> Result<(), u64> {
        self.prune(now);
        if self.hits.len() + self.in_flight >= limit {
            if self.hits.len() >= limit {
                // Full of committed hits (or limit 0): wait for the oldest to expire.
                let oldest = self.hits.front().copied().unwrap_or(now);
                return Err((oldest + WINDOW_SECS).saturating_sub(now).max(1));
            }
            // Only in-flight requests are in the way; they settle within seconds.
            return Err(1);
        }
        self.in_flight += 1;
        Ok(())
    }

    fn release(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    fn commit(&mut self, now: u64) {
        self.release();
        self.prune(now);
        self.hits.push_back(now);
    }
}

/// One per-IP key: a ring of `SUBS` sub-window counters (fixed size, see the module doc).
struct IpState {
    /// Admitted requests per sub-window, indexed by `sub-window number % SUBS`.
    counts: [u32; SUBS as usize],
    /// The newest sub-window number the ring has been advanced to.
    head: u64,
    /// When this key last made a request, for least-recently-seen eviction.
    last_seen: u64,
}

impl IpState {
    fn new(now: u64) -> Self {
        Self {
            counts: [0; SUBS as usize],
            head: now / SUB_SECS,
            last_seen: now,
        }
    }

    fn slot(sub: u64) -> usize {
        (sub % SUBS) as usize
    }

    /// Move the ring to `now`'s sub-window, zeroing the sub-windows that left the span.
    fn advance(&mut self, now: u64) {
        let sub = now / SUB_SECS;
        if sub <= self.head {
            return;
        }
        if sub - self.head >= SUBS {
            self.counts = [0; SUBS as usize];
        } else {
            for s in self.head + 1..=sub {
                self.counts[Self::slot(s)] = 0;
            }
        }
        self.head = sub;
    }

    /// Admitted requests within the span (call [`IpState::advance`] first).
    fn sum(&self) -> u64 {
        self.counts.iter().map(|&c| u64::from(c)).sum()
    }

    /// Seconds until the oldest non-empty sub-window leaves the span.
    fn retry_after(&self, now: u64) -> u64 {
        let first = self.head.saturating_sub(SUBS - 1);
        let oldest = (first..=self.head)
            .find(|&s| self.counts[Self::slot(s)] > 0)
            .unwrap_or(self.head);
        ((oldest + SUBS) * SUB_SECS).saturating_sub(now).max(1)
    }

    /// Nothing counted any more: every sub-window it touched has left the span.
    fn is_idle(&self, now: u64) -> bool {
        now / SUB_SECS >= self.head + SUBS
    }
}

/// Per-IP sub-window counters with a bounded key table (see the module doc).
struct IpWindow {
    keys: HashMap<String, IpState>,
    max_keys: usize,
    /// When idle keys were last swept (`None`: never).
    last_prune: Option<u64>,
    /// When a tenth of a full table was last evicted (`None`: never).
    last_bulk_evict: Option<u64>,
}

fn due(last: Option<u64>, now: u64) -> bool {
    last.is_none_or(|t| now >= t + PRUNE_EVERY_SECS)
}

impl IpWindow {
    fn new(max_keys: usize) -> Self {
        Self {
            keys: HashMap::new(),
            max_keys,
            last_prune: None,
            last_bulk_evict: None,
        }
    }

    /// Drop idle keys, at most once per `PRUNE_EVERY_SECS` (one bounded pass over the table).
    fn sweep(&mut self, now: u64) {
        if due(self.last_prune, now) {
            self.keys.retain(|_, s| !s.is_idle(now));
            self.last_prune = Some(now);
        }
    }

    /// Make room for one new key when the table is full: evict the least-recently-seen tenth
    /// (at most once per `PRUNE_EVERY_SECS`), otherwise the single least-recently-seen key.
    fn make_room(&mut self, now: u64) {
        if self.keys.len() < self.max_keys {
            return;
        }
        let victims: Vec<String> = if due(self.last_bulk_evict, now) {
            self.last_bulk_evict = Some(now);
            let mut by_age: Vec<(u64, &String)> = self.keys.iter().map(|(k, s)| (s.last_seen, k)).collect();
            let n = (self.max_keys / EVICT_DIVISOR).clamp(1, by_age.len());
            by_age.select_nth_unstable_by_key(n - 1, |e| e.0);
            by_age[..n].iter().map(|(_, k)| (*k).clone()).collect()
        } else {
            self.keys
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(k, _)| k.clone())
                .into_iter()
                .collect()
        };
        for k in victims {
            self.keys.remove(&k);
        }
    }

    /// Charge one hit to `key`, or `Err(seconds to wait)`. A new key is always tracked
    /// (evicting others if the table is full); only its own count can refuse it.
    fn admit(&mut self, key: &str, limit: usize, now: u64) -> Result<(), u64> {
        if limit == 0 {
            // Refuses everything; nothing worth storing.
            return Err(WINDOW_SECS);
        }
        self.sweep(now);
        if !self.keys.contains_key(key) {
            self.make_room(now);
            self.keys.insert(key.to_string(), IpState::new(now));
        }
        let st = self.keys.get_mut(key).expect("just ensured");
        st.last_seen = now;
        st.advance(now);
        if st.sum() >= limit as u64 {
            return Err(st.retry_after(now));
        }
        let c = &mut st.counts[IpState::slot(st.head)];
        *c = c.saturating_add(1);
        Ok(())
    }
}

/// A reserved total slot. Dropped without [`TotalReservation::commit`] (rejected, failed or
/// cancelled request), it is released without charging the total.
struct TotalReservation<'a> {
    total: &'a Mutex<TotalWindow>,
    committed: bool,
}

impl TotalReservation<'_> {
    fn commit(mut self, now: u64) {
        self.committed = true;
        self.total.lock().unwrap_or_else(|e| e.into_inner()).commit(now);
    }
}

impl Drop for TotalReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.total.lock().unwrap_or_else(|e| e.into_inner()).release();
        }
    }
}

impl InstanceProxy {
    pub fn new(config: InstanceProxyConfig, base_url: &str) -> anyhow::Result<Arc<Self>> {
        let client = reqwest::Client::builder()
            .timeout(UPSTREAM_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        if config.ip_header.is_none() {
            tracing::warn!(
                "Instance proxy: GATEWAY_CLIENT_IP_HEADER is unset, so the per-IP limit keys on the \
                 socket peer. Behind a proxy or load balancer every caller shares that one bucket; \
                 set it to the header your trusted proxy sets/overwrites with the client IP."
            );
        }
        Ok(Arc::new(Self {
            config,
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
            per_ip: Mutex::new(IpWindow::new(MAX_IP_KEYS)),
            total: Mutex::new(TotalWindow::default()),
            body_read_timeout: BODY_READ_TIMEOUT,
            epoch: Instant::now(),
        }))
    }

    /// Monotonic limiter time: whole seconds since the proxy was created.
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    /// Up front: reserve a total slot (refused when completed + in-flight already reach the
    /// total); then charge the per-IP limit. A per-IP refusal releases the reservation.
    fn admit(&self, ip: &str, now: u64) -> Result<TotalReservation<'_>, u64> {
        self.total
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reserve(self.config.total, now)?;
        let reservation = TotalReservation {
            total: &self.total,
            committed: false,
        };
        self.per_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .admit(ip, self.config.per_ip, now)?;
        Ok(reservation)
    }
}

/// The eight public routes. Merge into the app only when enabled.
pub fn routes(state: Arc<InstanceProxy>) -> Router {
    let mut r = Router::new();
    for route in ROUTES {
        r = r.route(
            &format!("/api/instances/{route}"),
            post(move |s: State<Arc<InstanceProxy>>, req: Request| forward(s, req, route)),
        );
    }
    r.with_state(state)
}

fn json_err(status: StatusCode, error: &str) -> Response {
    (
        status,
        [(CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        axum::Json(json!({ "error": error })),
    )
        .into_response()
}

/// The per-IP limiter key: the same entry `guest::client_ip` picks from the trusted header,
/// but only if it parses as an IP address; anything else falls back to the socket peer, so
/// arbitrary header strings cannot mint unbounded distinct keys. See [`ip_key`].
pub(crate) fn limiter_ip(ip_header: Option<&HeaderName>, headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    match client_ip(ip_header, headers, peer).parse::<IpAddr>() {
        Ok(ip) => ip_key(ip),
        Err(_) => peer.map(|p| ip_key(p.ip())).unwrap_or_else(|| "unknown".into()),
    }
}

/// IPv4 (including IPv4-mapped IPv6): the full address. IPv6: its /64 prefix.
fn ip_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => format!("{}/64", Ipv6Addr::from(u128::from(v6) & !(u64::MAX as u128))),
        },
    }
}

/// The only request header that reaches the server.
pub(crate) fn forwarded_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    let ct = incoming
        .get(CONTENT_TYPE)
        .cloned()
        .unwrap_or(HeaderValue::from_static("application/json"));
    out.insert(CONTENT_TYPE, ct);
    out
}

/// The request body, at most `MAX_BODY` bytes, read within `deadline`:
/// 413 `payload_too_large` over the limit (counted as it streams, chunked or not), 408 `request_timeout`
/// when the client is too slow, 400 `bad_request_body` for any other read failure.
async fn read_body(body: Body, deadline: Duration) -> Result<Bytes, Response> {
    let too_large = || json_err(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
    let read = async {
        let mut stream = body.into_data_stream();
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| json_err(StatusCode::BAD_REQUEST, "bad_request_body"))?;
            if buf.len() + chunk.len() > MAX_BODY {
                return Err(too_large());
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(buf))
    };
    match tokio::time::timeout(deadline, read).await {
        Ok(r) => r,
        Err(_) => Err(json_err(StatusCode::REQUEST_TIMEOUT, "request_timeout")),
    }
}

async fn forward(State(s): State<Arc<InstanceProxy>>, req: Request, route: &'static str) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let (parts, body) = req.into_parts();
    let ip = limiter_ip(s.config.ip_header.as_ref(), &parts.headers, peer);
    let reservation = match s.admit(&ip, s.now()) {
        Ok(r) => r,
        Err(wait) => {
            let mut r = json_err(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
            if let Ok(v) = HeaderValue::from_str(&wait.to_string()) {
                r.headers_mut().insert(RETRY_AFTER, v);
            }
            return r;
        }
    };
    let body = match read_body(body, s.body_read_timeout).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let res = match s
        .client
        .post(format!("{}/api/instances/{route}", s.base_url))
        .headers(forwarded_headers(&parts.headers))
        .body(body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(route, error = %e, "instance proxy: upstream unreachable");
            return json_err(StatusCode::BAD_GATEWAY, "upstream_unreachable");
        }
    };
    let status = StatusCode::from_u16(res.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out = Response::builder()
        .status(status)
        .header(CACHE_CONTROL, "no-store")
        .header(X_CONTENT_TYPE_OPTIONS, "nosniff");
    if let Some(v) = res
        .headers()
        .get(CONTENT_TYPE.as_str())
        .and_then(|v| HeaderValue::from_bytes(v.as_bytes()).ok())
    {
        out = out.header(CONTENT_TYPE, v);
    }
    let b = match read_upstream(res).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if status.is_server_error() {
        // Never relay server internals to the public; log a short prefix, no headers.
        let prefix: String = String::from_utf8_lossy(&b).chars().take(200).collect();
        tracing::warn!(route, status = status.as_u16(), body_prefix = %prefix, "instance proxy: upstream error");
        return json_err(status, "upstream_error");
    }
    match out.body(Body::from(b)) {
        Ok(r) => {
            // Charge the total only for an accepted (< 400) answer that is being relayed;
            // every other path drops the reservation, which releases it.
            if status.as_u16() < 400 {
                reservation.commit(s.now());
            }
            r
        }
        Err(_) => json_err(StatusCode::BAD_GATEWAY, "bad_upstream_response"),
    }
}

/// The upstream body, at most `MAX_UPSTREAM_BODY` bytes: 502 `upstream_too_large` beyond it
/// (refused up front when `content-length` already says so), 502 `upstream_read_failed` when
/// the read fails.
async fn read_upstream(mut res: reqwest::Response) -> Result<Bytes, Response> {
    let too_large = || json_err(StatusCode::BAD_GATEWAY, "upstream_too_large");
    if res.content_length().is_some_and(|n| n > MAX_UPSTREAM_BODY as u64) {
        return Err(too_large());
    }
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match res.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() + chunk.len() > MAX_UPSTREAM_BODY {
                    return Err(too_large());
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(Bytes::from(buf)),
            Err(_) => return Err(json_err(StatusCode::BAD_GATEWAY, "upstream_read_failed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;
    use axum::routing::any;
    use std::collections::HashMap;

    fn cfg(pairs: &[(&str, &str)]) -> anyhow::Result<Option<InstanceProxyConfig>> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        InstanceProxyConfig::from_lookup(|k| m.get(k).cloned())
    }

    #[test]
    fn off_by_default_and_parses_limits() {
        assert_eq!(cfg(&[]).unwrap(), None);
        assert_eq!(cfg(&[(ENABLE_ENV, "off")]).unwrap(), None);
        assert!(cfg(&[(ENABLE_ENV, "yes please")]).is_err());
        let c = cfg(&[(ENABLE_ENV, "on")]).unwrap().unwrap();
        assert_eq!((c.per_ip, c.total), (3600, 60000));
        let c = cfg(&[
            (ENABLE_ENV, "1"),
            ("GATEWAY_INSTANCE_IP_PER_HOUR", "7"),
            ("GATEWAY_INSTANCE_TOTAL_PER_HOUR", "9"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!((c.per_ip, c.total), (7, 9));
    }

    async fn mock() -> String {
        async fn echo(method: Method, uri: axum::http::Uri, h: HeaderMap, body: Bytes) -> Response {
            let names: Vec<String> = h.keys().map(|k| k.to_string()).collect();
            (
                StatusCode::ACCEPTED,
                axum::Json(json!({"method": method.as_str(), "path": uri.path(), "headers": names, "len": body.len()})),
            )
                .into_response()
        }
        let app = Router::new().route("/{*rest}", any(echo));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    async fn serve(app: Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap()
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn forwards_the_eight_routes_unchanged_and_nothing_else() {
        let up = mock().await;
        let c = InstanceProxyConfig {
            per_ip: 1000,
            total: 1000,
            ip_header: None,
        };
        let app = routes(InstanceProxy::new(c, &up).unwrap())
            .merge(Router::new().route("/api/{*path}", any(|| async { (StatusCode::NOT_FOUND, "not here") })));
        let gw = serve(app).await;
        let http = reqwest::Client::new();
        for r in ROUTES {
            let res = http
                .post(format!("{gw}/api/instances/{r}"))
                .header("authorization", "Bearer x")
                .header("cookie", "a=b")
                .header("x-session-token", "t")
                .json(&json!({"alg": "ML-DSA-87", "payload": "{}"}))
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), 202, "{r}: upstream status passes through");
            let v: serde_json::Value = res.json().await.unwrap();
            assert_eq!(v["path"], format!("/api/instances/{r}"));
            assert_eq!(v["method"], "POST");
            let hs: Vec<&str> = v["headers"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|h| h.as_str())
                .collect();
            assert!(hs.contains(&"content-type"), "{hs:?}");
            assert!(
                !hs.iter()
                    .any(|h| *h == "authorization" || *h == "cookie" || h.starts_with("x-")),
                "{hs:?}"
            );
        }
        // The operator routes are never exposed, nor anything else under /api/instances.
        for p in [
            "/api/runtime/instances",
            "/api/runtime/instances/enrollments",
            "/api/instances/other",
        ] {
            assert_eq!(http.post(format!("{gw}{p}")).send().await.unwrap().status(), 404, "{p}");
        }
        assert_eq!(
            http.get(format!("{gw}/api/instances/discover"))
                .send()
                .await
                .unwrap()
                .status(),
            405
        );
        let big = vec![b'a'; MAX_BODY + 1];
        assert_eq!(
            http.post(format!("{gw}/api/instances/register"))
                .body(big)
                .send()
                .await
                .unwrap()
                .status(),
            413
        );
    }

    #[tokio::test]
    async fn rate_limited_and_unreachable() {
        let up = mock().await;
        let c = InstanceProxyConfig {
            per_ip: 2,
            total: 100,
            ip_header: Some(HeaderName::from_static("cf-connecting-ip")),
        };
        let gw = serve(routes(InstanceProxy::new(c, &up).unwrap())).await;
        let http = reqwest::Client::new();
        let call = |ip: &'static str| {
            http.post(format!("{gw}/api/instances/discover"))
                .header("cf-connecting-ip", ip)
                .body("{}")
                .send()
        };
        assert_eq!(call("1.1.1.1").await.unwrap().status(), 202);
        assert_eq!(call("1.1.1.1").await.unwrap().status(), 202);
        let r = call("1.1.1.1").await.unwrap();
        assert_eq!(r.status(), 429);
        assert!(r.headers().get("retry-after").is_some());
        assert_eq!(call("2.2.2.2").await.unwrap().status(), 202);

        let c = InstanceProxyConfig {
            per_ip: 10,
            total: 10,
            ip_header: None,
        };
        // A port that was just free: reserve it, then release it so nothing listens there.
        let dead = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let gw = serve(routes(InstanceProxy::new(c, &format!("http://{dead}")).unwrap())).await;
        let r = reqwest::Client::new()
            .post(format!("{gw}/api/instances/register"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 502);
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["error"], "upstream_unreachable");
    }

    /// An upstream whose behavior depends on the instance route; records every path+query hit.
    async fn scripted() -> (String, Arc<Mutex<Vec<String>>>) {
        async fn h(State(hits): State<Arc<Mutex<Vec<String>>>>, uri: axum::http::Uri, body: Bytes) -> Response {
            hits.lock().unwrap().push(uri.to_string());
            let json_ct = [(CONTENT_TYPE, "application/json")];
            match uri.path() {
                "/api/instances/register" => {
                    (StatusCode::UNAUTHORIZED, json_ct, r#"{"error":"bad_signature"}"#).into_response()
                }
                "/api/instances/inbox" => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("x-internal", "db-host-7")],
                    format!("panic at secret_internals.rs: {}", "x".repeat(1000)),
                )
                    .into_response(),
                "/api/instances/enroll" => (
                    StatusCode::FOUND,
                    [
                        ("location", "/api/instances/discover"),
                        ("set-cookie", "sid=upstream; Path=/"),
                        ("keep-alive", "timeout=5"),
                        ("proxy-authenticate", "Basic"),
                        ("x-internal", "db-host-7"),
                        ("content-type", "application/json"),
                    ],
                    r#"{"moved":true}"#,
                )
                    .into_response(),
                // Over the cap with a content-length.
                "/api/instances/tasks/status" => vec![b'a'; MAX_UPSTREAM_BODY + 1].into_response(),
                // Over the cap, chunked (no content-length).
                "/api/instances/tasks/result" => {
                    let chunks = (0..(MAX_UPSTREAM_BODY / 65536 + 1))
                        .map(|_| Ok::<_, std::io::Error>(Bytes::from(vec![b'a'; 65536])));
                    Body::from_stream(futures::stream::iter(chunks)).into_response()
                }
                _ => (
                    StatusCode::OK,
                    axum::Json(json!({"path": uri.path(), "query": uri.query(), "len": body.len()})),
                )
                    .into_response(),
            }
        }
        let hits = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().route("/{*rest}", any(h)).with_state(hits.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), hits)
    }

    fn open(per_ip: usize, total: usize) -> InstanceProxyConfig {
        InstanceProxyConfig {
            per_ip,
            total,
            ip_header: Some(HeaderName::from_static("cf-connecting-ip")),
        }
    }

    fn no_redirects() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn response_headers_dropped_and_redirects_not_followed() {
        let (up, hits) = scripted().await;
        let gw = serve(routes(InstanceProxy::new(open(100, 100), &up).unwrap())).await;
        let r = no_redirects()
            .post(format!("{gw}/api/instances/enroll"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 302, "3xx relayed, not followed");
        for h in [
            "location",
            "set-cookie",
            "keep-alive",
            "proxy-authenticate",
            "x-internal",
        ] {
            assert!(r.headers().get(h).is_none(), "{h} must be dropped");
        }
        assert_eq!(r.headers()["content-type"], "application/json");
        assert_eq!(r.headers()["cache-control"], "no-store");
        assert_eq!(r.headers()["x-content-type-options"], "nosniff");
        // Exactly the gateway's own allowlist (plus what hyper adds for framing).
        let mut names: Vec<&str> = r.headers().keys().map(|k| k.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "cache-control",
                "content-length",
                "content-type",
                "date",
                "x-content-type-options"
            ]
        );
        assert_eq!(r.text().await.unwrap(), r#"{"moved":true}"#);
        assert_eq!(*hits.lock().unwrap(), vec!["/api/instances/enroll".to_string()]);
    }

    #[tokio::test]
    async fn query_not_forwarded_and_only_exact_paths_match() {
        let (up, hits) = scripted().await;
        let gw = serve(routes(InstanceProxy::new(open(100, 100), &up).unwrap())).await;
        let http = no_redirects();
        let r = http
            .post(format!("{gw}/api/instances/discover?audience=x&debug=1"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["path"], "/api/instances/discover");
        assert_eq!(v["query"], serde_json::Value::Null);
        // Sent over a raw socket: an HTTP client would normalize dot segments before sending.
        for p in [
            "/api/instances/register/",
            "/api/instances/tasks%2Fsubmit",
            "/api/instances/%2e%2e/runtime/instances",
            "/api/instances/tasks/%2e%2e/register",
            "/api/instances/tasks/../register",
            "/api/instances/%2E%2E%2Fruntime%2Finstances",
            "/api/runtime/instances",
            "/api/runtime/instances/enrollments",
        ] {
            assert_eq!(raw_post_status(&gw, p).await, 404, "{p}");
        }
        // Only the one exact-path request reached upstream, and without its query string.
        assert_eq!(*hits.lock().unwrap(), vec!["/api/instances/discover".to_string()]);
    }

    /// POST `path` verbatim (no client-side normalization); the response status code.
    async fn raw_post_status(base: &str, path: &str) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = base.trim_start_matches("http://");
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
             Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let head = String::from_utf8_lossy(&out);
        head.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    #[tokio::test]
    async fn rejected_requests_charge_per_ip_but_not_total() {
        let (up, _) = scripted().await;
        let gw = serve(routes(InstanceProxy::new(open(3, 2), &up).unwrap())).await;
        let http = reqwest::Client::new();
        let call = |route: &'static str, ip: &'static str| {
            http.post(format!("{gw}/api/instances/{route}"))
                .header("cf-connecting-ip", ip)
                .body("{}")
                .send()
        };
        // Junk from one source: the server answers 401 (body passes through unchanged).
        for _ in 0..3 {
            let r = call("register", "9.9.9.9").await.unwrap();
            assert_eq!(r.status(), 401);
            assert_eq!(r.text().await.unwrap(), r#"{"error":"bad_signature"}"#);
        }
        // Its own per-IP bucket is spent ...
        assert_eq!(call("register", "9.9.9.9").await.unwrap().status(), 429);
        // ... but the shared total (2) is untouched: two accepted requests still fit.
        assert_eq!(call("discover", "1.1.1.1").await.unwrap().status(), 200);
        assert_eq!(call("discover", "2.2.2.2").await.unwrap().status(), 200);
        // Now the total is exhausted for everyone, checked before forwarding.
        let r = call("discover", "3.3.3.3").await.unwrap();
        assert_eq!(r.status(), 429);
        assert!(r.headers().get("retry-after").is_some());
    }

    #[tokio::test]
    async fn upstream_5xx_sanitized_and_oversized_responses_refused() {
        let (up, _) = scripted().await;
        let gw = serve(routes(InstanceProxy::new(open(100, 100), &up).unwrap())).await;
        let http = reqwest::Client::new();
        let r = http
            .post(format!("{gw}/api/instances/inbox"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 500);
        assert!(r.headers().get("x-internal").is_none());
        assert_eq!(r.text().await.unwrap(), r#"{"error":"upstream_error"}"#);
        for route in ["tasks/status", "tasks/result"] {
            let r = http
                .post(format!("{gw}/api/instances/{route}"))
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 502, "{route}");
            let v: serde_json::Value = r.json().await.unwrap();
            assert_eq!(v["error"], "upstream_too_large", "{route}");
        }
    }

    /// Many requests admitted at once against an upstream that blocks until released: at most
    /// `total` get through, the rest are refused up front (the old check-then-charge let every
    /// one of them through).
    #[tokio::test]
    async fn concurrent_requests_never_exceed_the_total() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        const TOTAL: usize = 3;
        const N: usize = 20;
        #[derive(Clone)]
        struct Up {
            gate: Arc<tokio::sync::Semaphore>,
            hits: Arc<AtomicUsize>,
        }
        async fn blocking(State(u): State<Up>) -> Response {
            u.hits.fetch_add(1, SeqCst);
            u.gate.acquire().await.unwrap().forget();
            (StatusCode::OK, "{}").into_response()
        }
        let up = Up {
            gate: Arc::new(tokio::sync::Semaphore::new(0)),
            hits: Arc::new(AtomicUsize::new(0)),
        };
        let upstream = serve(Router::new().route("/{*rest}", any(blocking)).with_state(up.clone())).await;
        let gw = serve(routes(InstanceProxy::new(open(1000, TOTAL), &upstream).unwrap())).await;
        let http = reqwest::Client::new();
        let refused = Arc::new(AtomicUsize::new(0));
        let tasks: Vec<_> = (0..N)
            .map(|i| {
                let (http, gw, refused) = (http.clone(), gw.clone(), refused.clone());
                tokio::spawn(async move {
                    let status = http
                        .post(format!("{gw}/api/instances/discover"))
                        .header("cf-connecting-ip", format!("10.1.0.{i}"))
                        .body("{}")
                        .send()
                        .await
                        .unwrap()
                        .status();
                    if status == 429 {
                        refused.fetch_add(1, SeqCst);
                    }
                    status
                })
            })
            .collect();
        // Every request is either parked at the upstream or already refused.
        tokio::time::timeout(Duration::from_secs(10), async {
            while up.hits.load(SeqCst) + refused.load(SeqCst) < N {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all requests settle at the upstream or the limiter");
        up.gate.add_permits(N);
        let mut ok = 0;
        for t in tasks {
            match t.await.unwrap().as_u16() {
                200 => ok += 1,
                429 => {}
                other => panic!("unexpected status {other}"),
            }
        }
        assert_eq!(ok, TOTAL, "at most the total is accepted");
        assert_eq!(up.hits.load(SeqCst), TOTAL, "nothing beyond the total reached upstream");
        assert_eq!(refused.load(SeqCst), N - TOTAL);
    }

    fn chunked(sizes: &[usize]) -> Body {
        let chunks: Vec<Result<Bytes, std::io::Error>> =
            sizes.iter().map(|&n| Ok(Bytes::from(vec![b'a'; n]))).collect();
        Body::from_stream(futures::stream::iter(chunks))
    }

    #[tokio::test]
    async fn chunked_request_body_limit() {
        let chunk = 64 * 1024;
        let n = MAX_BODY / chunk;
        // Exactly 2 MiB without a content-length is accepted.
        let d = BODY_READ_TIMEOUT;
        let b = read_body(chunked(&vec![chunk; n]), d).await.unwrap();
        assert_eq!(b.len(), MAX_BODY);
        // One byte more is 413.
        let mut sizes = vec![chunk; n];
        sizes.push(1);
        assert_eq!(read_body(chunked(&sizes), d).await.unwrap_err().status(), 413);
        // A broken stream is 400, not 413.
        let broken = Body::from_stream(futures::stream::iter(vec![
            Ok(Bytes::from_static(b"{")),
            Err(std::io::Error::other("reset")),
        ]));
        assert_eq!(read_body(broken, d).await.unwrap_err().status(), 400);
    }

    /// A client that declares a body, sends part of it and stalls gets 408 once the
    /// (shortened) deadline passes, and its reservation does not charge the total.
    #[tokio::test]
    async fn stalled_request_body_times_out_with_408() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (up, hits) = scripted().await;
        let mut proxy = InstanceProxy::new(open(100, 1), &up).unwrap();
        Arc::get_mut(&mut proxy).unwrap().body_read_timeout = Duration::from_millis(200);
        let gw = serve(routes(proxy.clone())).await;
        let addr = gw.trim_start_matches("http://");
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /api/instances/register HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
             Content-Length: 100\r\n\r\n{{\"partial\":"
        );
        s.write_all(head.as_bytes()).await.unwrap();
        // Read until the status line is in; the client keeps the connection open and stalls.
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        tokio::time::timeout(Duration::from_secs(5), async {
            while !out.windows(2).any(|w| w == b"\r\n") {
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0, "connection closed before a response");
                out.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .expect("a response well before the client gives up");
        let line = String::from_utf8_lossy(&out);
        assert!(line.starts_with("HTTP/1.1 408"), "{line}");
        assert!(hits.lock().unwrap().is_empty(), "nothing forwarded");
        let t = proxy.total.lock().unwrap();
        assert_eq!((t.hits.len(), t.in_flight), (0, 0), "reservation released");
    }

    #[tokio::test]
    async fn upstream_5xx_unreachable_and_too_large_do_not_charge_the_total() {
        let (up, _) = scripted().await;
        let proxy = InstanceProxy::new(open(100, 1), &up).unwrap();
        let gw = serve(routes(proxy.clone())).await;
        let http = reqwest::Client::new();
        let call = |route: &'static str| http.post(format!("{gw}/api/instances/{route}")).body("{}").send();
        for _ in 0..3 {
            assert_eq!(call("inbox").await.unwrap().status(), 500);
            assert_eq!(call("tasks/status").await.unwrap().status(), 502);
        }
        {
            let t = proxy.total.lock().unwrap();
            assert_eq!((t.hits.len(), t.in_flight), (0, 0));
        }
        // The single slot is still there; one accepted request uses it up.
        assert_eq!(call("discover").await.unwrap().status(), 200);
        assert_eq!(call("discover").await.unwrap().status(), 429);

        let dead = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let proxy = InstanceProxy::new(open(100, 1), &format!("http://{dead}")).unwrap();
        let gw = serve(routes(proxy.clone())).await;
        for _ in 0..3 {
            let r = http
                .post(format!("{gw}/api/instances/register"))
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 502, "unreachable, never 429");
        }
        let t = proxy.total.lock().unwrap();
        assert_eq!((t.hits.len(), t.in_flight), (0, 0));
    }

    #[test]
    fn total_window_reserves_commits_and_releases() {
        let mut w = TotalWindow::default();
        assert!(w.reserve(2, 100).is_ok());
        assert!(w.reserve(2, 100).is_ok());
        // Two in flight: the third is refused even though nothing is committed yet.
        assert_eq!(w.reserve(2, 100), Err(1));
        w.release();
        assert!(w.reserve(2, 100).is_ok(), "a released slot is free again");
        w.commit(100);
        w.commit(110);
        assert_eq!((w.hits.len(), w.in_flight), (2, 0));
        // Full of committed hits: wait for the oldest to expire.
        assert_eq!(w.reserve(2, 120), Err(WINDOW_SECS - 20));
        assert!(w.reserve(2, 100 + WINDOW_SECS).is_ok(), "oldest expired");
        assert_eq!(w.hits.len(), 1);
        // limit 0 refuses everything for a full window.
        assert_eq!(TotalWindow::default().reserve(0, 5), Err(WINDOW_SECS));
    }

    #[test]
    fn limiter_ip_only_trusts_parseable_addresses() {
        let h = HeaderName::from_static("cf-connecting-ip");
        let peer: SocketAddr = "10.0.0.7:5555".parse().unwrap();
        let with = |v: &str| {
            let mut m = HeaderMap::new();
            m.insert(h.clone(), HeaderValue::from_str(v).unwrap());
            limiter_ip(Some(&h), &m, Some(peer))
        };
        assert_eq!(with("203.0.113.9"), "203.0.113.9");
        assert_eq!(with("2001:DB8:0:0::1"), "2001:db8::/64", "IPv6 keyed by /64");
        assert_eq!(with("::ffff:203.0.113.9"), "203.0.113.9", "IPv4-mapped is IPv4");
        assert_eq!(
            with("spoof, 198.51.100.4"),
            "198.51.100.4",
            "last entry, as guest::client_ip"
        );
        assert_eq!(with("not-an-ip"), "10.0.0.7");
        assert_eq!(with("1.1.1.1, garbage-123"), "10.0.0.7");
        assert_eq!(limiter_ip(Some(&h), &HeaderMap::new(), Some(peer)), "10.0.0.7");
        assert_eq!(limiter_ip(None, &HeaderMap::new(), None), "unknown");
    }

    #[test]
    fn ipv6_collapses_to_its_64() {
        let k = |s: &str| ip_key(s.parse().unwrap());
        assert_eq!(k("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2::/64");
        assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff:ffff:ffff:ffff"));
        assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:3::1"), "next /64 is another key");
        assert_eq!(k("198.51.100.4"), "198.51.100.4");
        assert_ne!(k("198.51.100.4"), k("198.51.100.5"), "IPv4 keyed by full address");
    }

    #[tokio::test]
    async fn ipv6_addresses_in_one_64_share_a_bucket() {
        let (up, _) = scripted().await;
        let gw = serve(routes(InstanceProxy::new(open(2, 100), &up).unwrap())).await;
        let http = reqwest::Client::new();
        let call = |ip: &'static str| {
            http.post(format!("{gw}/api/instances/discover"))
                .header("cf-connecting-ip", ip)
                .body("{}")
                .send()
        };
        assert_eq!(call("2001:db8:0:1::1").await.unwrap().status(), 200);
        assert_eq!(call("2001:db8:0:1::2").await.unwrap().status(), 200);
        assert_eq!(call("2001:db8:0:1:dead:beef::9").await.unwrap().status(), 429);
        assert_eq!(call("2001:db8:0:2::1").await.unwrap().status(), 200);
    }

    #[test]
    fn full_ip_table_evicts_least_recently_seen_instead_of_refusing() {
        let mut w = IpWindow::new(20);
        for i in 0..20u64 {
            assert!(w.admit(&format!("k{i}"), 5, i).is_ok());
        }
        assert!(w.admit("k0", 5, 25).is_ok(), "k0 is now the most recently seen");
        // Full: the new key is admitted; the least-recently-seen tenth (k1, k2) goes.
        assert!(w.admit("new1", 5, 26).is_ok());
        assert_eq!(w.keys.len(), 19);
        assert!(!w.keys.contains_key("k1") && !w.keys.contains_key("k2"));
        assert!(w.keys.contains_key("k0") && w.keys.contains_key("k3"));
        assert!(w.admit("new2", 5, 27).is_ok(), "room left by the bulk eviction");
        assert_eq!(w.keys.len(), 20);
        // Full again within 30 s of the bulk eviction: only the single oldest (k3) goes.
        assert!(w.admit("new3", 5, 28).is_ok());
        assert_eq!(w.keys.len(), 20);
        assert!(!w.keys.contains_key("k3") && w.keys.contains_key("k4"));
        // 30 s later another bulk eviction is due (k4, k5).
        assert!(w.admit("new4", 5, 26 + PRUNE_EVERY_SECS).is_ok());
        assert_eq!(w.keys.len(), 19);
        assert!(!w.keys.contains_key("k4") && !w.keys.contains_key("k5"));
        // Known keys keep their counts; limit 0 refuses without storing anything.
        assert_eq!(w.admit("z", 0, 60), Err(WINDOW_SECS));
        assert!(!w.keys.contains_key("z"));
    }

    #[test]
    fn ip_window_sweeps_idle_keys_at_most_every_30s() {
        let mut w = IpWindow::new(100);
        assert!(w.admit("a", 5, 0).is_ok());
        assert!(w.admit("b", 5, 10 * SUB_SECS).is_ok());
        // "a" (sub-window 0) is idle once sub-window SUBS begins; "b" still counts.
        let t = SUBS * SUB_SECS;
        assert!(w.admit("c", 5, t).is_ok());
        assert!(!w.keys.contains_key("a") && w.keys.contains_key("b"));
        // "b" goes idle at sub-window 10 + SUBS; the next due sweep drops it.
        let t2 = (10 + SUBS) * SUB_SECS;
        assert!(w.admit("c", 5, t2).is_ok());
        assert_eq!(w.last_prune, Some(t2));
        assert!(!w.keys.contains_key("b"));
        assert!(w.admit("d", 5, t2 + 5).is_ok());
        assert_eq!(w.last_prune, Some(t2), "no sweep within 30 s");
    }

    #[test]
    fn ip_window_ring_limits_per_key_and_rolls_over() {
        let mut w = IpWindow::new(MAX_IP_KEYS);
        assert!(w.admit("a", 2, 10).is_ok()); // sub-window 0
        assert!(w.admit("a", 2, 130).is_ok()); // sub-window 2
                                               // Full: retry once sub-window 0 leaves the span (SUBS sub-windows later).
        assert_eq!(w.admit("a", 2, 140), Err(SUBS * SUB_SECS - 140));
        assert!(w.admit("b", 2, 140).is_ok(), "other keys are not affected");
        assert_eq!(w.admit("a", 2, SUBS * SUB_SECS - 1), Err(1));
        // Sub-window 0 rolled out; sub-window 2 still counts.
        assert!(w.admit("a", 2, SUBS * SUB_SECS).is_ok());
        assert_eq!(w.admit("a", 2, SUBS * SUB_SECS), Err(2 * SUB_SECS));
        // After a gap longer than the ring, everything is gone.
        let later = 10 * WINDOW_SECS;
        assert!(w.admit("a", 2, later).is_ok());
        assert!(w.admit("a", 2, later).is_ok());
        assert!(w.admit("a", 2, later).is_err());
        assert!(std::mem::size_of::<IpState>() <= 300, "fixed size per key");
    }

    /// The ring never admits more than the limit within any 60 minutes, and is conservative
    /// by at most one sub-window: over a long run it still admits the limit about once per
    /// 61 minutes.
    #[test]
    fn ip_window_ring_never_exceeds_the_limit_in_any_hour() {
        const LIMIT: usize = 7;
        let mut w = IpWindow::new(10);
        let mut admitted = Vec::new();
        let end = 10 * WINDOW_SECS;
        for t in (0..end).step_by(13) {
            if w.admit("a", LIMIT, t).is_ok() {
                admitted.push(t);
            }
        }
        for (i, &t) in admitted.iter().enumerate() {
            let in_hour = admitted[i..].iter().take_while(|&&u| u < t + WINDOW_SECS).count();
            assert!(in_hour <= LIMIT, "{in_hour} admitted in the hour from {t}");
        }
        let periods = end / (SUBS * SUB_SECS);
        assert!(admitted.len() >= LIMIT * periods as usize, "{}", admitted.len());
    }

    #[tokio::test]
    async fn full_ip_table_still_admits_a_new_address() {
        let (up, _) = scripted().await;
        let mut proxy = InstanceProxy::new(open(100, 100), &up).unwrap();
        Arc::get_mut(&mut proxy).unwrap().per_ip = Mutex::new(IpWindow::new(2));
        let gw = serve(routes(proxy.clone())).await;
        let http = reqwest::Client::new();
        for ip in ["1.1.1.1", "2.2.2.2", "3.3.3.3"] {
            let r = http
                .post(format!("{gw}/api/instances/discover"))
                .header("cf-connecting-ip", ip)
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200, "{ip}");
        }
        let w = proxy.per_ip.lock().unwrap();
        assert!(w.keys.contains_key("3.3.3.3") && w.keys.len() <= 2);
    }

    #[tokio::test]
    async fn spoofed_unparsable_header_falls_back_to_peer() {
        let (up, _) = scripted().await;
        let gw = serve(routes(InstanceProxy::new(open(1, 100), &up).unwrap())).await;
        let http = reqwest::Client::new();
        let call = |ip: &'static str| {
            http.post(format!("{gw}/api/instances/discover"))
                .header("cf-connecting-ip", ip)
                .body("{}")
                .send()
        };
        assert_eq!(call("junk-1").await.unwrap().status(), 200);
        // A fresh junk string does not get a fresh bucket: it shares the peer's.
        assert_eq!(call("junk-2").await.unwrap().status(), 429);
        assert_eq!(
            call("127.0.0.1").await.unwrap().status(),
            429,
            "same bucket as the peer"
        );
    }
}
