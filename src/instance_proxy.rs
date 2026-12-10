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
//! * **The limits below are best-effort, per pod.** They are in-process: a distributed
//!   attacker with many source IPs (or /64s) can always use up per-pod caps, and every pod
//!   counts on its own. A public deployment **must** also have edge protection in front
//!   (CDN/WAF/load-balancer rate limiting and connection limits). What the gateway does
//!   guarantee: no single source, or small number of sources, does disproportionate damage,
//!   and memory stays within an explicit budget (see **Concurrency**).
//! * **Rate-limited** per client IP and in total, per rolling hour
//!   (`GATEWAY_INSTANCE_IP_PER_HOUR`, default 3600; `GATEWAY_INSTANCE_TOTAL_PER_HOUR`,
//!   default 60000), with the same trusted client-IP header (`GATEWAY_CLIENT_IP_HEADER`) as
//!   guest sessions. One instance heartbeating and long-polling uses about 400 requests an hour.
//!   - **Order.** Per-IP rate check → in-flight permits → read the body → reserve a total
//!     slot → forward → relay. Each step that refuses answers 429 (or 408/413/400 for the
//!     body) without charging the later ones, and every permit, in-flight count and
//!     reservation is held by an RAII guard. A guard is released on every exit path,
//!     including when the client disconnects and the handler future is dropped.
//!   - The **per-IP** limit is charged up front, for every request that also gets its
//!     in-flight permits. IPv4 addresses are keyed by the full address, IPv6 by their /64 prefix (one site or
//!     host usually owns a whole /64, so rotating through it buys no fresh buckets).
//!   - Each key holds fixed-size state (about 260 bytes): 61 one-minute sub-window counters in
//!     a ring, so memory does not grow with the limit. A request is admitted if the sum over
//!     the current minute and the 60 before it is below the limit. That span always covers the
//!     last full hour, so no key is ever admitted more than the limit within any 60 minutes.
//!     The approximation is conservative by at most one sub-window: a hit keeps counting for
//!     between 60 and 61 minutes. `Retry-After` is the time until the oldest counted minute
//!     leaves the span.
//!   - At most 20 000 keys are tracked. Idle keys (nothing counted any more) are swept at
//!     most once per 30 s. If the table is still full, a new key is **not** refused: a tenth
//!     of the keys is evicted in one pass, so the O(n) pass is paid once per ~2 000 new keys.
//!     Victims are the keys with the lowest count in the current hour, then the least
//!     recently seen: heavy hitters keep their history (and stay limited) while an attacker
//!     churns through cold keys, and new instances are never locked out. An evicted key
//!     only loses its own (low) count, which the total limit still backstops.
//!   - All limiter time is monotonic (seconds since the proxy started), so wall-clock steps
//!     cannot stall sweeps or stretch windows.
//!   - **Concurrency.** At most `GATEWAY_INSTANCE_MAX_INFLIGHT` (default 128) requests are
//!     handled at once in total and at most `GATEWAY_INSTANCE_IP_MAX_INFLIGHT` (default 4)
//!     per key (counted in the per-IP state, which is never swept or evicted while a request
//!     is in flight). Past either cap the request gets 429 with `Retry-After: 1`, and nothing
//!     is charged, not even the per-IP rate. Both must be positive integers; a bad value or
//!     0 fails startup (as does a per-IP or total limit of 0).
//!   - **Memory budget.** Each permit buffers at most a 2 MiB request plus a 4 MiB
//!     response, and growth by doubling can double the capacity held, so budget up to 12 MiB per
//!     permit: `GATEWAY_INSTANCE_MAX_INFLIGHT` × 12 MiB (about 1.5 GiB at the default 128),
//!     one key at most 4 × 12 MiB = 48 MiB. Buffered responses are not counted after the
//!     handler returns. Size the global cap from
//!     the pod's memory limit (budget ÷ 12 MiB, e.g. 512 MiB → 42) rather than relying on the
//!     hourly limits. Filling every permit takes at least global ÷ per-key distinct keys (32
//!     at the defaults), each burning 10 hits of its own quota per stalled body (see below).
//!   - The **total** limit is *reserved* atomically once the body has arrived, right before
//!     forwarding. A slow or stalled body therefore never holds a total slot (only its
//!     in-flight permits). A request is admitted only if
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
//!   body must arrive within 5 s (else 408 `request_timeout`); other read failures are 400
//!   `bad_request_body`. Any body failure (408, 413, 400) charges the source 10 extra per-IP
//!   hits (never past its limit), so a slow-loris source burns its own quota within a few
//!   dozen attempts instead of holding permits all hour. The upstream timeout is 35 s, above the server's 25 s inbox long-poll.
//! * Upstream responses over 4 MiB are not relayed (502 `upstream_too_large`); the body is
//!   streamed with a hard cap, never buffered unbounded. Upstream 5xx bodies never reach the
//!   public: the status passes through with a generic `{"error":"upstream_error"}`. Such a
//!   body is never read, and only the status and route are logged (no upstream content in
//!   the log). Redirects are never followed: an upstream 3xx becomes 502
//!   `upstream_redirect` (not charged to the total). 2xx and 4xx bodies pass through unchanged. Of the upstream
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
/// Deadline for receiving the whole request body (slow-body clients get 408). Signed
/// envelopes are small; a legitimate client sends one well within this.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Extra per-IP hits charged when the request body fails (408, 413, 400), so a source that
/// stalls or sends garbage bodies burns its own hourly quota quickly.
const BODY_FAILURE_PENALTY: u32 = 10;
/// The rate-limit window, as for guest sessions.
const WINDOW_SECS: u64 = 3600;
/// Hard cap on per-IP limiter keys tracked at once.
const MAX_IP_KEYS: usize = 20_000;
/// Idle per-IP keys are swept at most this often.
const PRUNE_EVERY_SECS: u64 = 30;
/// Length of one per-IP sub-window.
const SUB_SECS: u64 = 60;
/// Per-IP sub-windows summed: the current one plus the 60 before it, so the summed span always
/// covers the last full `WINDOW_SECS` (see the module doc).
const SUBS: u64 = WINDOW_SECS / SUB_SECS + 1;
/// When the key table is full, this fraction (1/n) of it is evicted at once.
const EVICT_DIVISOR: usize = 10;
/// Default for requests handled at once, all keys together (429 beyond it;
/// `GATEWAY_INSTANCE_MAX_INFLIGHT`).
const DEFAULT_MAX_IN_FLIGHT: usize = 128;
/// Default for requests handled at once per per-IP key (429 beyond it;
/// `GATEWAY_INSTANCE_IP_MAX_INFLIGHT`).
const DEFAULT_IP_MAX_IN_FLIGHT: u32 = 4;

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
    /// Requests handled at once, all keys together.
    pub max_in_flight: usize,
    /// Requests handled at once per per-IP key.
    pub ip_max_in_flight: u32,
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
        // A positive integer, or the default when unset. 0 would silently refuse everything,
        // so it fails startup like any other bad value.
        let num = |k: &str, d: usize| -> anyhow::Result<usize> {
            match get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
                None => Ok(d),
                Some(v) => match v.parse::<usize>() {
                    Ok(0) => anyhow::bail!("{k}={v:?}: must be at least 1"),
                    Ok(n) => Ok(n),
                    Err(e) => anyhow::bail!("{k}={v:?}: {e}"),
                },
            }
        };
        let max_in_flight = num("GATEWAY_INSTANCE_MAX_INFLIGHT", DEFAULT_MAX_IN_FLIGHT)?;
        if max_in_flight > tokio::sync::Semaphore::MAX_PERMITS {
            anyhow::bail!("GATEWAY_INSTANCE_MAX_INFLIGHT={max_in_flight}: too large");
        }
        let ip_max_in_flight = u32::try_from(num(
            "GATEWAY_INSTANCE_IP_MAX_INFLIGHT",
            DEFAULT_IP_MAX_IN_FLIGHT as usize,
        )?)
        .map_err(|e| anyhow::anyhow!("GATEWAY_INSTANCE_IP_MAX_INFLIGHT: {e}"))?;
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
            max_in_flight,
            ip_max_in_flight,
        }))
    }
}

pub struct InstanceProxy {
    config: InstanceProxyConfig,
    base_url: String,
    client: reqwest::Client,
    /// Per-IP limits (charged up front) and per-IP in-flight counts.
    per_ip: Mutex<IpWindow>,
    /// Accepted forwards in the current window, for the total limit (see the module doc).
    total: Mutex<TotalWindow>,
    /// Deadline for receiving the whole request body (`BODY_READ_TIMEOUT` by default).
    body_read_timeout: Duration,
    /// Origin of the monotonic limiter clock (see [`InstanceProxy::now`]).
    epoch: Instant,
    /// The global in-flight permits (`config.max_in_flight`).
    slots: tokio::sync::Semaphore,
}

/// The `inst:all` rolling-window counter. A slot is *reserved* right before forwarding (in-flight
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
    /// Requests from this key being handled right now (at most the per-key in-flight cap).
    in_flight: u32,
}

impl IpState {
    fn new(now: u64) -> Self {
        Self {
            counts: [0; SUBS as usize],
            head: now / SUB_SECS,
            last_seen: now,
            in_flight: 0,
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

    /// Admitted requests within `now`'s span, without advancing the ring.
    fn count_at(&self, now: u64) -> u64 {
        let first = (now / SUB_SECS).max(self.head).saturating_sub(SUBS - 1);
        (first..=self.head).map(|s| u64::from(self.counts[Self::slot(s)])).sum()
    }

    /// Nothing in flight and nothing counted any more (every sub-window it touched has left
    /// the span).
    fn is_idle(&self, now: u64) -> bool {
        self.in_flight == 0 && now / SUB_SECS >= self.head + SUBS
    }
}

/// Per-IP sub-window counters with a bounded key table (see the module doc).
struct IpWindow {
    keys: HashMap<String, IpState>,
    max_keys: usize,
    /// Requests one key may have in flight at once.
    max_in_flight: u32,
    /// When idle keys were last swept (`None`: never).
    last_prune: Option<u64>,
    /// Eviction passes over the table so far (to pin their amortized cost in tests).
    #[cfg(test)]
    evict_passes: usize,
}

fn due(last: Option<u64>, now: u64) -> bool {
    last.is_none_or(|t| now >= t + PRUNE_EVERY_SECS)
}

impl IpWindow {
    fn new(max_keys: usize) -> Self {
        Self {
            keys: HashMap::new(),
            max_keys,
            max_in_flight: DEFAULT_IP_MAX_IN_FLIGHT,
            last_prune: None,
            #[cfg(test)]
            evict_passes: 0,
        }
    }

    /// Drop idle keys, at most once per `PRUNE_EVERY_SECS` (one bounded pass over the table).
    fn sweep(&mut self, now: u64) {
        if due(self.last_prune, now) {
            self.keys.retain(|_, s| !s.is_idle(now));
            self.last_prune = Some(now);
        }
    }

    /// Make room for new keys when the table is full: evict a tenth of it in one O(n) pass,
    /// so the pass is amortized over the next `max_keys / EVICT_DIVISOR` new keys. Victims
    /// are the keys with the lowest count in the current span, then the least recently seen,
    /// so heavy hitters keep their rate history and only cold or low-count keys are dropped.
    /// Keys with requests in flight are never evicted. If every key has one (at most the
    /// global in-flight cap can), the table briefly grows past `max_keys` by that much.
    fn make_room(&mut self, now: u64) {
        if self.keys.len() < self.max_keys {
            return;
        }
        #[cfg(test)]
        {
            self.evict_passes += 1;
        }
        let mut cands: Vec<(u64, u64, &String)> = self
            .keys
            .iter()
            .filter(|(_, s)| s.in_flight == 0)
            .map(|(k, s)| (s.count_at(now), s.last_seen, k))
            .collect();
        let n = (self.max_keys / EVICT_DIVISOR).max(1).min(cands.len());
        if n == 0 {
            return;
        }
        cands.select_nth_unstable_by_key(n - 1, |&(count, seen, _)| (count, seen));
        let victims: Vec<String> = cands[..n].iter().map(|(_, _, k)| (*k).clone()).collect();
        for k in victims {
            self.keys.remove(&k);
        }
    }

    /// Start a request from `key`: check its rate (`Err(seconds until a slot frees)`), then
    /// its in-flight cap, then `acquire` (the global permit), the last two `Err(1)`. Only if
    /// all pass is the hit charged and the key's in-flight count raised; pair with
    /// [`IpWindow::finish`]. A new key is always tracked (evicting others if the table is
    /// full); only its own state can refuse it.
    fn start<T>(&mut self, key: &str, limit: usize, now: u64, acquire: impl FnOnce() -> Option<T>) -> Result<T, u64> {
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
        if st.in_flight >= self.max_in_flight {
            return Err(1);
        }
        let started = acquire().ok_or(1u64)?;
        let c = &mut st.counts[IpState::slot(st.head)];
        *c = c.saturating_add(1);
        st.in_flight += 1;
        Ok(started)
    }

    /// Charge `key` up to `extra` more hits in the current sub-window, never past `limit`
    /// in the span. Unknown keys are ignored (an admitted request's key is never evicted).
    fn penalize(&mut self, key: &str, extra: u32, limit: usize, now: u64) {
        if let Some(st) = self.keys.get_mut(key) {
            st.advance(now);
            let room = (limit as u64).saturating_sub(st.sum());
            let add = u32::try_from(room.min(u64::from(extra))).unwrap_or(extra);
            let c = &mut st.counts[IpState::slot(st.head)];
            *c = c.saturating_add(add);
        }
    }

    /// A request from `key` that [`IpWindow::start`] admitted is done.
    fn finish(&mut self, key: &str) {
        if let Some(st) = self.keys.get_mut(key) {
            st.in_flight = st.in_flight.saturating_sub(1);
        }
    }

    /// Charge one hit and finish it at once (the rate limit alone, for tests).
    #[cfg(test)]
    fn admit(&mut self, key: &str, limit: usize, now: u64) -> Result<(), u64> {
        self.start(key, limit, now, || Some(()))?;
        self.finish(key);
        Ok(())
    }
}

/// A request's in-flight permits: one of the global permits and one of its key's. Both are returned on drop, on every exit path.
struct InFlight<'a> {
    _global: tokio::sync::SemaphorePermit<'a>,
    per_ip: &'a Mutex<IpWindow>,
    key: String,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.per_ip.lock().unwrap_or_else(|e| e.into_inner()).finish(&self.key);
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
        let mut per_ip = IpWindow::new(MAX_IP_KEYS);
        per_ip.max_in_flight = config.ip_max_in_flight;
        let slots = tokio::sync::Semaphore::new(config.max_in_flight.min(tokio::sync::Semaphore::MAX_PERMITS));
        Ok(Arc::new(Self {
            config,
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
            per_ip: Mutex::new(per_ip),
            total: Mutex::new(TotalWindow::default()),
            body_read_timeout: BODY_READ_TIMEOUT,
            epoch: Instant::now(),
            slots,
        }))
    }

    /// Monotonic limiter time: whole seconds since the proxy was created.
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    /// Up front: the per-IP rate, then the key's and the global in-flight permits, all under
    /// the per-IP lock (`try_acquire` never blocks). Nothing is charged unless all pass.
    fn admit(&self, ip: &str, now: u64) -> Result<InFlight<'_>, u64> {
        let global =
            self.per_ip
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .start(ip, self.config.per_ip, now, || self.slots.try_acquire().ok())?;
        Ok(InFlight {
            _global: global,
            per_ip: &self.per_ip,
            key: ip.to_string(),
        })
    }

    /// Right before forwarding: reserve a total slot (refused when completed + in-flight
    /// already reach the total).
    fn reserve_total(&self, now: u64) -> Result<TotalReservation<'_>, u64> {
        self.total
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reserve(self.config.total, now)?;
        Ok(TotalReservation {
            total: &self.total,
            committed: false,
        })
    }
}

/// The instance routes for the app, given the parsed config (`None`: off) and whether the
/// gateway runs in scoped-app mode: empty when off or scoped (with a warning for the latter),
/// else the eight public routes with no gateway auth layered on. `main` merges the result.
pub fn routes_for(config: Option<InstanceProxyConfig>, scoped: bool, base_url: &str) -> anyhow::Result<Router> {
    Ok(match config {
        None => Router::new(),
        Some(_) if scoped => {
            tracing::warn!("{ENABLE_ENV}=on is ignored in scoped-app mode: instance routes are not mounted");
            Router::new()
        }
        Some(c) => {
            tracing::info!(
                per_ip_per_hour = c.per_ip,
                total_per_hour = c.total,
                max_in_flight = c.max_in_flight,
                ip_max_in_flight = c.ip_max_in_flight,
                "Instance proxy ON: POST /api/instances/{{register,deregister,discover,enroll,inbox,tasks/*}}"
            );
            routes(InstanceProxy::new(c, base_url)?)
        }
    })
}

/// The eight public routes (see [`routes_for`]).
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

/// 429 `rate_limited` with `Retry-After: wait`.
fn rate_limited(wait: u64) -> Response {
    let mut r = json_err(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    if let Ok(v) = HeaderValue::from_str(&wait.to_string()) {
        r.headers_mut().insert(RETRY_AFTER, v);
    }
    r
}

async fn forward(State(s): State<Arc<InstanceProxy>>, req: Request, route: &'static str) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let (parts, body) = req.into_parts();
    let ip = limiter_ip(s.config.ip_header.as_ref(), &parts.headers, peer);
    // Held (and released on drop) until the response is built, whatever the exit path.
    let _in_flight = match s.admit(&ip, s.now()) {
        Ok(p) => p,
        Err(wait) => return rate_limited(wait),
    };
    let body = match read_body(body, s.body_read_timeout).await {
        Ok(b) => b,
        Err(r) => {
            // Stalling or broken bodies cost the source extra hits (see the module doc).
            s.per_ip.lock().unwrap_or_else(|e| e.into_inner()).penalize(
                &ip,
                BODY_FAILURE_PENALTY,
                s.config.per_ip,
                s.now(),
            );
            return r;
        }
    };
    let reservation = match s.reserve_total(s.now()) {
        Ok(r) => r,
        Err(wait) => return rate_limited(wait),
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
    if status.is_server_error() {
        // Never relay server internals to the public, and never copy them into the log
        // (stack details, log injection): status and route only. The body is not read.
        tracing::warn!(route, status = status.as_u16(), "instance proxy: upstream error");
        return json_err(status, "upstream_error");
    }
    if status.is_redirection() {
        // Redirects are not followed and `location` is not relayed, so a 3xx is useless to
        // the caller: a bad gateway answer that does not charge the total.
        tracing::warn!(route, status = status.as_u16(), "instance proxy: upstream redirect");
        return json_err(StatusCode::BAD_GATEWAY, "upstream_redirect");
    }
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

    /// The caps the tests' proxies run with (the defaults, see [`open`]).
    const MAX_IN_FLIGHT: usize = DEFAULT_MAX_IN_FLIGHT;
    const MAX_IP_IN_FLIGHT: u32 = DEFAULT_IP_MAX_IN_FLIGHT;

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

    #[test]
    fn parses_in_flight_caps_strictly() {
        let c = cfg(&[(ENABLE_ENV, "on")]).unwrap().unwrap();
        assert_eq!((c.max_in_flight, c.ip_max_in_flight), (128, 4), "defaults");
        let c = cfg(&[
            (ENABLE_ENV, "on"),
            ("GATEWAY_INSTANCE_MAX_INFLIGHT", " 64 "),
            ("GATEWAY_INSTANCE_IP_MAX_INFLIGHT", "2"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!((c.max_in_flight, c.ip_max_in_flight), (64, 2));
        assert_eq!(
            cfg(&[(ENABLE_ENV, "on"), ("GATEWAY_INSTANCE_MAX_INFLIGHT", "")])
                .unwrap()
                .unwrap()
                .max_in_flight,
            128,
            "empty means unset"
        );
        for k in [
            "GATEWAY_INSTANCE_MAX_INFLIGHT",
            "GATEWAY_INSTANCE_IP_MAX_INFLIGHT",
            "GATEWAY_INSTANCE_IP_PER_HOUR",
            "GATEWAY_INSTANCE_TOTAL_PER_HOUR",
        ] {
            for bad in ["0", "-1", "4x", "1.5", "lots"] {
                assert!(
                    cfg(&[(ENABLE_ENV, "on"), (k, bad)]).is_err(),
                    "{k}={bad} must fail startup"
                );
            }
        }
        assert!(cfg(&[(ENABLE_ENV, "on"), ("GATEWAY_INSTANCE_IP_MAX_INFLIGHT", "4294967296")]).is_err());
        assert!(cfg(&[
            (ENABLE_ENV, "on"),
            ("GATEWAY_INSTANCE_MAX_INFLIGHT", &usize::MAX.to_string())
        ])
        .is_err());
    }

    /// The configured caps are what the proxy enforces.
    #[tokio::test]
    async fn configured_in_flight_caps_are_applied() {
        let mut c = open(100, 100);
        c.max_in_flight = 3;
        c.ip_max_in_flight = 2;
        let p = InstanceProxy::new(c, UNREACHABLE).unwrap();
        assert_eq!(p.slots.available_permits(), 3);
        let a = p.admit("1.1.1.1", 0).unwrap();
        let b = p.admit("1.1.1.1", 0).unwrap();
        assert_eq!(p.admit("1.1.1.1", 0).err(), Some(1), "per-key cap 2");
        let d = p.admit("2.2.2.2", 0).unwrap();
        assert_eq!(p.admit("3.3.3.3", 0).err(), Some(1), "global cap 3");
        drop((a, b, d));
        assert_eq!(p.slots.available_permits(), 3);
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

    /// Where connecting is refused at once: port 1 on loopback. It has no listener on a normal
    /// macOS or Linux host and is never handed out as an ephemeral port, so (unlike a
    /// bound-then-released port) no concurrently running test can take it.
    const UNREACHABLE: &str = "http://127.0.0.1:1";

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
            ip_header: None,
            ..open(1000, 1000)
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
        let c = open(2, 100);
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
            ip_header: None,
            ..open(10, 10)
        };
        let gw = serve(routes(InstanceProxy::new(c, UNREACHABLE).unwrap())).await;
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
                    StatusCode::OK,
                    [
                        ("location", "/api/instances/discover"),
                        ("set-cookie", "sid=upstream; Path=/"),
                        ("keep-alive", "timeout=5"),
                        ("proxy-authenticate", "Basic"),
                        ("x-internal", "db-host-7"),
                        ("content-type", "application/json"),
                    ],
                    r#"{"enrolled":true}"#,
                )
                    .into_response(),
                "/api/instances/deregister" => (
                    StatusCode::FOUND,
                    [("location", "/api/instances/discover")],
                    r#"{"moved":true}"#,
                )
                    .into_response(),
                // A 5xx whose body never ends: it must not be read.
                "/api/instances/tasks/submit" => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Body::from_stream(futures::stream::repeat_with(|| {
                        Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; 65536]))
                    })),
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
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            ip_max_in_flight: DEFAULT_IP_MAX_IN_FLIGHT,
        }
    }

    fn no_redirects() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn upstream_response_headers_dropped() {
        let (up, hits) = scripted().await;
        let gw = serve(routes(InstanceProxy::new(open(100, 100), &up).unwrap())).await;
        let r = no_redirects()
            .post(format!("{gw}/api/instances/enroll"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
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
        assert_eq!(r.text().await.unwrap(), r#"{"enrolled":true}"#);
        assert_eq!(*hits.lock().unwrap(), vec!["/api/instances/enroll".to_string()]);
    }

    /// An upstream 3xx is neither followed nor relayed: 502 `upstream_redirect`, no
    /// `location`, and the total reservation is released, not charged.
    #[tokio::test]
    async fn upstream_redirect_is_502_and_not_charged() {
        let (up, hits) = scripted().await;
        let proxy = InstanceProxy::new(open(100, 1), &up).unwrap();
        let gw = serve(routes(proxy.clone())).await;
        let http = no_redirects();
        for _ in 0..3 {
            let r = http
                .post(format!("{gw}/api/instances/deregister"))
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 502);
            assert!(r.headers().get("location").is_none());
            let v: serde_json::Value = r.json().await.unwrap();
            assert_eq!(v["error"], "upstream_redirect");
        }
        assert_eq!(total_state(&proxy), (0, 0), "redirects do not charge the total");
        assert_eq!(hits.lock().unwrap().len(), 3, "each went upstream once, none followed");
        // The single total slot is still free.
        let r = http
            .post(format!("{gw}/api/instances/discover"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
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
        // A 5xx body is never read, even if it never ends.
        let r = tokio::time::timeout(
            Duration::from_secs(10),
            http.post(format!("{gw}/api/instances/tasks/submit")).body("{}").send(),
        )
        .await
        .expect("answered without reading the whole 5xx body")
        .unwrap();
        assert_eq!(r.status(), 503);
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

    /// The router assembly `main` uses: off by default and in scoped-app mode nothing is
    /// mounted (404); on, a plain POST with no auth header reaches the server.
    #[tokio::test]
    async fn routes_for_mounts_only_when_on_and_not_scoped() {
        let (up, hits) = scripted().await;
        let http = reqwest::Client::new();
        let status = |router: Router| {
            let http = http.clone();
            async move {
                let gw = serve(router).await;
                http.post(format!("{gw}/api/instances/discover"))
                    .header("content-type", "application/json")
                    .body("{}")
                    .send()
                    .await
                    .unwrap()
                    .status()
            }
        };
        let off = routes_for(cfg(&[]).unwrap(), false, &up).unwrap();
        assert_eq!(status(off).await, 404, "off by default");
        let on = || cfg(&[(ENABLE_ENV, "on")]).unwrap();
        assert_eq!(
            status(routes_for(on(), true, &up).unwrap()).await,
            404,
            "scoped: not mounted"
        );
        assert!(hits.lock().unwrap().is_empty());
        assert_eq!(
            status(routes_for(on(), false, &up).unwrap()).await,
            200,
            "on: no auth header needed"
        );
        assert_eq!(*hits.lock().unwrap(), vec!["/api/instances/discover".to_string()]);
    }

    /// A log sink for one test thread.
    #[derive(Clone, Default)]
    struct LogCapture(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogCapture {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// An upstream 5xx is logged with its status and route only: none of its body (or
    /// headers) reaches the log.
    #[tokio::test]
    async fn upstream_5xx_body_is_not_logged() {
        let (up, _) = scripted().await;
        let proxy = InstanceProxy::new(open(100, 100), &up).unwrap();
        let logs = LogCapture::default();
        let sink = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || sink.clone())
            .finish();
        // Thread-local: the test runtime is single-threaded, so `forward` logs here.
        let _guard = tracing::subscriber::set_default(subscriber);
        let req = Request::builder()
            .method("POST")
            .uri("/api/instances/inbox")
            .body(Body::from("{}"))
            .unwrap();
        let r = forward(State(proxy), req, "inbox").await;
        assert_eq!(r.status(), 500);
        let out = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("instance proxy: upstream error"), "{out}");
        assert!(out.contains("status=500") && out.contains("route=\"inbox\""), "{out}");
        for leak in ["panic", "secret_internals", "xxxx", "db-host-7"] {
            assert!(!out.contains(leak), "{leak} leaked into the log: {out}");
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

    /// Open a connection that sends a POST from `ip` declaring a 100-byte body, sends only
    /// part of it and stalls.
    async fn stalled(gw: &str, ip: &str) -> tokio::net::TcpStream {
        use tokio::io::AsyncWriteExt;
        let addr = gw.trim_start_matches("http://");
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /api/instances/register HTTP/1.1\r\nHost: {addr}\r\ncf-connecting-ip: {ip}\r\n\
             Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{{\"partial\":"
        );
        s.write_all(head.as_bytes()).await.unwrap();
        s
    }

    /// Requests from `key` currently holding in-flight permits.
    fn ip_in_flight(p: &InstanceProxy, key: &str) -> u32 {
        let w = p.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        w.keys.get(key).map_or(0, |s| s.in_flight)
    }

    /// Per-IP hits charged to `key` within the span.
    fn ip_charged(p: &InstanceProxy, key: &str) -> u64 {
        let w = p.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        w.keys.get(key).map_or(0, |s| s.sum())
    }

    /// (committed, reserved) total slots.
    fn total_state(p: &InstanceProxy) -> (usize, usize) {
        let t = p.total.lock().unwrap_or_else(|e| e.into_inner());
        (t.hits.len(), t.in_flight)
    }

    async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting until {what}"));
    }

    /// A client that declares a body, sends part of it and stalls holds its in-flight
    /// permits but no total slot while stalled, and gets 408 once the (shortened) deadline
    /// passes, releasing everything.
    #[tokio::test]
    async fn stalled_request_body_times_out_with_408() {
        use tokio::io::AsyncReadExt;
        let (up, hits) = scripted().await;
        let mut proxy = InstanceProxy::new(open(100, 1), &up).unwrap();
        Arc::get_mut(&mut proxy).unwrap().body_read_timeout = Duration::from_millis(1500);
        let gw = serve(routes(proxy.clone())).await;
        let mut s = stalled(&gw, "7.7.7.7").await;
        wait_until("the stalled request is admitted", || {
            ip_in_flight(&proxy, "7.7.7.7") == 1
        })
        .await;
        // While stalled: permits held, no total slot reserved ...
        assert_eq!(proxy.slots.available_permits(), MAX_IN_FLIGHT - 1);
        assert_eq!(
            total_state(&proxy),
            (0, 0),
            "no total reservation while the body stalls"
        );
        // ... so the single total slot is still free for a real request.
        let r = reqwest::Client::new()
            .post(format!("{gw}/api/instances/discover"))
            .header("cf-connecting-ip", "8.8.8.8")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(ip_in_flight(&proxy, "7.7.7.7"), 1, "still stalled");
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
        assert_eq!(
            *hits.lock().unwrap(),
            vec!["/api/instances/discover".to_string()],
            "the stalled request was never forwarded"
        );
        assert_eq!(total_state(&proxy), (1, 0), "only the accepted request was charged");
        assert_eq!(
            ip_charged(&proxy, "7.7.7.7"),
            1 + u64::from(BODY_FAILURE_PENALTY),
            "the 408 costs the stalling source extra hits"
        );
        assert_eq!(ip_charged(&proxy, "8.8.8.8"), 1);
        assert_eq!(ip_in_flight(&proxy, "7.7.7.7"), 0);
        assert_eq!(proxy.slots.available_permits(), MAX_IN_FLIGHT, "permits released");
    }

    /// One key can hold at most MAX_IP_IN_FLIGHT requests at once; the next gets 429 without
    /// being charged, while other keys are still admitted. Disconnecting releases the permits.
    #[tokio::test]
    async fn per_ip_in_flight_cap_refuses_one_more_stalled_body() {
        let (up, _) = scripted().await;
        let proxy = InstanceProxy::new(open(100, 100), &up).unwrap();
        let gw = serve(routes(proxy.clone())).await;
        let mut conns = Vec::new();
        for _ in 0..MAX_IP_IN_FLIGHT {
            conns.push(stalled(&gw, "6.6.6.6").await);
        }
        wait_until("the stalled bodies are admitted", || {
            ip_in_flight(&proxy, "6.6.6.6") == MAX_IP_IN_FLIGHT
        })
        .await;
        let http = reqwest::Client::new();
        let call = |ip: &'static str| {
            http.post(format!("{gw}/api/instances/discover"))
                .header("cf-connecting-ip", ip)
                .body("{}")
                .send()
        };
        let r = call("6.6.6.6").await.unwrap();
        assert_eq!(r.status(), 429);
        assert_eq!(r.headers()["retry-after"], "1");
        assert_eq!(
            ip_charged(&proxy, "6.6.6.6"),
            u64::from(MAX_IP_IN_FLIGHT),
            "the refused one is not charged"
        );
        assert_eq!(
            call("6.6.6.7").await.unwrap().status(),
            200,
            "other keys still admitted"
        );
        assert_eq!(total_state(&proxy), (1, 0), "stalled bodies hold no total slot");
        drop(conns);
        wait_until("disconnects release the permits", || {
            ip_in_flight(&proxy, "6.6.6.6") == 0 && proxy.slots.available_permits() == MAX_IN_FLIGHT
        })
        .await;
        assert_eq!(call("6.6.6.6").await.unwrap().status(), 200);
    }

    /// With every global permit taken, a request gets 429 `Retry-After: 1` and nothing is
    /// charged; once permits free up it is admitted.
    #[tokio::test]
    async fn global_in_flight_cap_refuses_without_charging() {
        let (up, _) = scripted().await;
        let proxy = InstanceProxy::new(open(100, 100), &up).unwrap();
        let gw = serve(routes(proxy.clone())).await;
        let http = reqwest::Client::new();
        let call = || {
            http.post(format!("{gw}/api/instances/discover"))
                .header("cf-connecting-ip", "5.5.5.5")
                .body("{}")
                .send()
        };
        let held = proxy.slots.try_acquire_many(MAX_IN_FLIGHT as u32).unwrap();
        let r = call().await.unwrap();
        assert_eq!(r.status(), 429);
        assert_eq!(r.headers()["retry-after"], "1");
        assert_eq!((ip_charged(&proxy, "5.5.5.5"), ip_in_flight(&proxy, "5.5.5.5")), (0, 0));
        assert_eq!(total_state(&proxy), (0, 0));
        drop(held);
        assert_eq!(call().await.unwrap().status(), 200);
        assert_eq!(ip_charged(&proxy, "5.5.5.5"), 1);
    }

    /// A request aborted mid-upstream-call (its task dropped) releases its in-flight permits
    /// and its total reservation, without charging the total.
    #[tokio::test]
    async fn aborted_request_releases_permits_and_reservation() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        async fn park(State(hits): State<Arc<AtomicUsize>>) -> Response {
            hits.fetch_add(1, SeqCst);
            std::future::pending::<Response>().await
        }
        let hits = Arc::new(AtomicUsize::new(0));
        let upstream = serve(Router::new().route("/{*rest}", any(park)).with_state(hits.clone())).await;
        let proxy = InstanceProxy::new(open(100, 100), &upstream).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/api/instances/discover")
            .header("cf-connecting-ip", "4.4.4.4")
            .body(Body::from("{}"))
            .unwrap();
        let task = tokio::spawn(forward(State(proxy.clone()), req, "discover"));
        wait_until("the request is parked upstream", || hits.load(SeqCst) == 1).await;
        assert_eq!(proxy.slots.available_permits(), MAX_IN_FLIGHT - 1);
        assert_eq!(ip_in_flight(&proxy, "4.4.4.4"), 1);
        assert_eq!(total_state(&proxy), (0, 1), "reserved while upstream works");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(proxy.slots.available_permits(), MAX_IN_FLIGHT);
        assert_eq!(ip_in_flight(&proxy, "4.4.4.4"), 0);
        assert_eq!(total_state(&proxy), (0, 0), "released, not charged");
    }

    fn poison<T>(m: &Mutex<T>) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = m.lock().unwrap();
            panic!("poisoning the lock on purpose");
        }));
        assert!(m.is_poisoned());
    }

    /// A panic while a limiter lock was held does not take the proxy down: both limiters
    /// keep working (and keep limiting) on the recovered state.
    #[tokio::test]
    async fn poisoned_limiter_locks_are_recovered() {
        let (up, _) = scripted().await;
        let proxy = InstanceProxy::new(open(2, 3), &up).unwrap();
        poison(&proxy.per_ip);
        poison(&proxy.total);
        let gw = serve(routes(proxy.clone())).await;
        let http = reqwest::Client::new();
        let call = |ip: &'static str| {
            http.post(format!("{gw}/api/instances/discover"))
                .header("cf-connecting-ip", ip)
                .body("{}")
                .send()
        };
        assert_eq!(call("3.3.3.3").await.unwrap().status(), 200);
        assert_eq!(call("3.3.3.3").await.unwrap().status(), 200);
        assert_eq!(call("3.3.3.3").await.unwrap().status(), 429, "per-IP still enforced");
        assert_eq!(call("3.3.3.4").await.unwrap().status(), 200);
        assert_eq!(call("3.3.3.5").await.unwrap().status(), 429, "total still enforced");
        assert_eq!(total_state(&proxy), (3, 0));
        assert_eq!(ip_in_flight(&proxy, "3.3.3.3"), 0);
        assert_eq!(proxy.slots.available_permits(), MAX_IN_FLIGHT);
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

        let proxy = InstanceProxy::new(open(100, 1), UNREACHABLE).unwrap();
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
        assert_eq!(w.evict_passes, 1);
        // Full again: another tenth goes at once (no cooldown).
        assert!(w.admit("new3", 5, 28).is_ok());
        assert_eq!((w.keys.len(), w.evict_passes), (19, 2));
        assert!(!w.keys.contains_key("k3") && !w.keys.contains_key("k4"));
        assert!(w.keys.contains_key("k0") && w.keys.contains_key("k5"));
        // Known keys keep their counts; limit 0 refuses without storing anything.
        assert_eq!(w.admit("z", 0, 60), Err(WINDOW_SECS));
        assert!(!w.keys.contains_key("z"));
    }

    /// The body-failure penalty adds hits to the current span, capped at the limit, and only
    /// to keys already tracked.
    #[test]
    fn body_failure_penalty_is_capped_by_the_limit() {
        let mut w = IpWindow::new(10);
        assert!(w.admit("a", 100, 0).is_ok());
        w.penalize("a", BODY_FAILURE_PENALTY, 100, 0);
        assert_eq!(w.keys["a"].sum(), 1 + u64::from(BODY_FAILURE_PENALTY));
        assert!(w.admit("b", 5, 0).is_ok());
        w.penalize("b", BODY_FAILURE_PENALTY, 5, 0);
        assert_eq!(w.keys["b"].sum(), 5, "capped at the limit");
        assert!(w.admit("b", 5, 0).is_err(), "and now limited");
        w.penalize("unknown", BODY_FAILURE_PENALTY, 5, 0);
        assert!(!w.keys.contains_key("unknown"));
    }

    /// Churning through many new keys pays one O(n) eviction pass per tenth of the table,
    /// not one per new key.
    #[test]
    fn eviction_passes_are_amortized_under_key_churn() {
        const MAX: usize = 1000;
        const INSERTS: usize = 50_000;
        let mut w = IpWindow::new(MAX);
        for i in 0..INSERTS {
            assert!(w.admit(&format!("c{i}"), 5, 100).is_ok());
            assert!(w.keys.len() <= MAX);
        }
        let per_pass = MAX / EVICT_DIVISOR;
        let expected = (INSERTS - MAX).div_ceil(per_pass);
        assert_eq!(w.evict_passes, expected, "one pass per {per_pass} new keys");
    }

    /// A heavy hitter keeps its count while thousands of cold keys churn through the table,
    /// so it stays limited instead of getting a fresh allowance.
    #[test]
    fn heavy_key_survives_churn_and_stays_limited() {
        const LIMIT: usize = 5;
        let mut w = IpWindow::new(100);
        for _ in 0..LIMIT {
            assert!(w.admit("heavy", LIMIT, 0).is_ok());
        }
        assert!(w.admit("heavy", LIMIT, 0).is_err());
        // Churn: each new key is seen once, all more recently than the heavy key.
        for i in 0..10_000u64 {
            assert!(w.admit(&format!("churn{i}"), LIMIT, 1 + i / 1000).is_ok());
        }
        assert!(w.evict_passes > 100, "the table was really churned");
        assert!(w.keys.contains_key("heavy"), "heavy key evicted");
        assert!(w.admit("heavy", LIMIT, 20).is_err(), "still limited after churn");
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
