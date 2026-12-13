//! `GET /events/executions/{execution_id}`: a live, owner-checked stream of ONE execution's
//! lifecycle, with step results (noetl/gui#15).
//!
//! The global `/events` stream routes by a caller-chosen `client_id` through the request store
//! and carries status only. This route is scoped to a single execution and authorized on the
//! resource itself, so it can carry `result`.
//!
//! **Auth** (in the handler; the route is mounted public because a browser `EventSource`
//! cannot set headers): the token is `?session_token=`, else `Authorization: Bearer`,
//! `X-Session-Token` or the `session_token` cookie, resolved exactly as `auth_middleware` does
//! ([`crate::auth::middleware::resolve_user`]). An admin ([`Policy::is_admin`]) may watch any
//! execution; anyone else only one [`ExecutionOwners::is_owner`] says they (or their guest
//! session) started. Every refusal is a plain JSON response before the stream starts, because
//! `EventSource` does not retry a non-200:
//!
//! | status | when |
//! |---|---|
//! | 400 | the id is not a positive decimal `i64` |
//! | 401 | missing or invalid session |
//! | 404 | not owned, or unknown — indistinguishable on purpose |
//! | 503 | the session cannot be verified (session backend failed), or ownership cannot be verified (no owner store, or it failed) |
//! | 429 | over [`MAX_STREAMS_PER_SESSION`] or [`MAX_STREAMS_PER_POD`] |
//!
//! **Frames** (`event: playbook/state`, `id: <event_id>` when known): a JSON-RPC notification
//! `playbook/state` with `{execution_id, event_id, event_type, step_name, status, at, result,
//! result_truncated, error}`, built by [`build_frame`]. Only `step.exit` and the terminal
//! `playbook.completed|failed|cancelled` are forwarded. `result` is passed through for
//! `step.exit` and `playbook.completed` only, and dropped (`result_truncated: true`) above
//! [`MAX_RESULT_BYTES`]; `error` is capped at [`MAX_ERROR_BYTES`]. The event's `context`,
//! `meta` and `worker_id` are never forwarded. After a terminal frame the stream sends
//! `stream/end` and closes; the client must then `close()` its `EventSource`. `ping`
//! notifications keep the connection alive; a stream lives at most [`MAX_STREAM_LIFETIME`].
//!
//! **Routing**: every pod reads the whole EHDB feed, and [`crate::event_feed`] hands every
//! payload to [`ExecutionStreams::publish`] — an in-memory map, no KV scan. A bounded per-pod
//! cache of each execution's latest `step.exit` and terminal frame is replayed on subscribe,
//! which closes the finish-before-connect race and makes a reconnect to any pod work.

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::auth::middleware::{resolve_user, session_token_from_headers, ResolveError};
use crate::auth::AuthState;
use crate::authorization::{ExecutionOwners, Policy};
use crate::connection_hub::JsonRpcMessage;
use crate::playbook_state::{first_id, first_string, STEP_NAME_KEYS};

/// Frames buffered per subscriber (frames are `Arc`-shared); past this, non-terminal frames
/// are dropped.
pub const CHANNEL_CAPACITY: usize = 16;
/// Concurrent streams per session token, per pod.
pub const MAX_STREAMS_PER_SESSION: usize = 8;
/// Concurrent streams per pod.
pub const MAX_STREAMS_PER_POD: usize = 1024;
/// Largest serialized `result` forwarded; larger ones become `null` + `result_truncated`.
pub const MAX_RESULT_BYTES: usize = 64 * 1024;
/// Largest `error` text forwarded (truncated on a char boundary).
pub const MAX_ERROR_BYTES: usize = 2 * 1024;
/// Executions kept in the recent-frame cache.
pub const RECENT_CAPACITY: usize = 512;
/// How long a cached execution stays replayable.
pub const RECENT_TTL: Duration = Duration::from_secs(10 * 60);
/// A stream is closed after this long, terminal or not; the client falls back to polling.
pub const MAX_STREAM_LIFETIME: Duration = Duration::from_secs(30 * 60);
/// Total serialized bytes kept in the recent-frame cache; the oldest executions are evicted
/// past this.
pub const RECENT_BYTES_BUDGET: usize = 32 * 1024 * 1024;
/// Largest `event_id`, `step_name`, `status` and `at` string forwarded (char-boundary cut).
pub const MAX_FIELD_BYTES: usize = 256;
/// Total serialized bytes queued across all subscriber channels on this pod; past this,
/// non-terminal frames are dropped for the subscriber (a terminal detaches it).
pub const QUEUED_BYTES_BUDGET: usize = 64 * 1024 * 1024;
/// Event ids remembered per stream for de-duplication.
const SEEN_IDS: usize = 128;

const STATE_METHOD: &str = "playbook/state";
const END_METHOD: &str = "stream/end";

/// One client-facing `playbook/state` frame for one execution, serialized once and shared by
/// the cache and every subscriber.
#[derive(Debug, Clone)]
pub struct Frame {
    pub execution_id: String,
    pub event_id: Option<String>,
    pub terminal: bool,
    /// The serialized JSON-RPC notification (the SSE `data`).
    pub data: Arc<str>,
}

impl Frame {
    /// The notification as JSON (tests).
    #[cfg(test)]
    pub fn value(&self) -> Value {
        serde_json::from_str(&self.data).unwrap()
    }
}

/// An `io::Write` that only counts, failing once more than `limit` bytes are written, so a
/// huge value is never buffered just to learn it is too big.
struct CountingWriter {
    written: usize,
    limit: usize,
}

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.written += buf.len();
        if self.written > self.limit {
            return Err(std::io::Error::other("over limit"));
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `true` when `v` serializes to at most `limit` bytes.
fn fits(v: &Value, limit: usize) -> bool {
    serde_json::to_writer(&mut CountingWriter { written: 0, limit }, v).is_ok()
}

/// `s` cut to [`MAX_FIELD_BYTES`] on a char boundary.
fn capped(s: String) -> String {
    if s.len() <= MAX_FIELD_BYTES {
        s
    } else {
        truncate_utf8(&s, MAX_FIELD_BYTES).to_string()
    }
}

/// The forwarded event types, with the underscore spellings of the terminal ones normalized.
fn normalize_event_type(raw: &str) -> Option<&'static str> {
    match raw {
        "step.exit" => Some("step.exit"),
        "playbook.completed" | "playbook_completed" => Some("playbook.completed"),
        "playbook.failed" | "playbook_failed" => Some("playbook.failed"),
        "playbook.cancelled" | "playbook_cancelled" => Some("playbook.cancelled"),
        _ => None,
    }
}

fn default_status(event_type: &str) -> &'static str {
    match event_type {
        "playbook.completed" => "completed",
        "playbook.failed" => "failed",
        "playbook.cancelled" => "cancelled",
        _ => "running",
    }
}

/// `s` cut to at most `max` bytes without splitting a character.
fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// `(result, result_truncated)`: the payload's `result`, or `null` when it is absent or its
/// serialization exceeds [`MAX_RESULT_BYTES`]. Never partial JSON.
fn capped_result(result: Option<&Value>) -> (Value, bool) {
    match result {
        None | Some(Value::Null) => (Value::Null, false),
        Some(v) if fits(v, MAX_RESULT_BYTES) => (v.clone(), false),
        Some(_) => (Value::Null, true),
    }
}

/// The payload's error text: a string, or an object's `message` string; capped.
fn error_text(error: Option<&Value>) -> Value {
    let text = match error {
        Some(Value::String(s)) => s.as_str(),
        Some(Value::Object(o)) => match o.get("message") {
            Some(Value::String(s)) => s.as_str(),
            _ => return Value::Null,
        },
        _ => return Value::Null,
    };
    if text.trim().is_empty() {
        return Value::Null;
    }
    Value::String(truncate_utf8(text, MAX_ERROR_BYTES).to_string())
}

/// An id that can go on an SSE `id:` line (axum panics on CR, LF or NUL).
fn sse_safe(id: String) -> Option<String> {
    (!id.contains(['\r', '\n', '\0'])).then_some(id)
}

/// The stream frame for one feed payload, or `None` when the event is not forwarded.
///
/// Builds the params from an allowlist, so nothing else in the payload (notably `context`,
/// `meta`, `worker_id`) can reach a client.
pub fn build_frame(payload: &Value) -> Option<Frame> {
    let event_type = normalize_event_type(&first_string(payload, &["event_type", "type", "name"])?)?;
    let execution_id =
        first_id(payload, &["execution_id", "executionId"]).filter(|id| crate::authorization::execution_id(id))?;
    let event_id = first_id(payload, &["event_id", "eventId"]).and_then(sse_safe).map(capped);
    let step_name = first_string(payload, STEP_NAME_KEYS).map(capped);
    let status = capped(first_string(payload, &["status"]).unwrap_or_else(|| default_status(event_type).to_string()));
    let at = capped(
        first_string(payload, &["at", "timestamp", "created_at", "createdAt"])
            .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
    );
    let (result, result_truncated) = match event_type {
        "step.exit" | "playbook.completed" => capped_result(payload.get("result")),
        _ => (Value::Null, false),
    };
    let error = error_text(payload.get("error"));

    let message = JsonRpcMessage::notification(
        STATE_METHOD,
        json!({
            "execution_id": execution_id,
            "event_id": event_id,
            "event_type": event_type,
            "step_name": step_name,
            "status": status,
            "at": at,
            "result": result,
            "result_truncated": result_truncated,
            "error": error,
        }),
    );
    let data: Arc<str> = serde_json::to_string(&message).ok()?.into();
    Some(Frame {
        execution_id,
        event_id,
        terminal: event_type != "step.exit",
        data,
    })
}

/// The terminal frame handed to a subscriber detached because that frame did not fit (full
/// channel or queued-bytes budget); its stream sends it after draining the channel.
pub type AttachedTerminal = Arc<Mutex<Option<Arc<Frame>>>>;

fn take_attached(attached: &AttachedTerminal) -> Option<Arc<Frame>> {
    attached.lock().unwrap_or_else(|e| e.into_inner()).take()
}

struct Subscriber {
    id: u64,
    tx: mpsc::Sender<Arc<Frame>>,
    attached: AttachedTerminal,
}

impl Subscriber {
    /// Hand `frame` to the subscriber directly; the caller then detaches it.
    fn attach(&self, frame: &Arc<Frame>) {
        *self.attached.lock().unwrap_or_else(|e| e.into_inner()) = Some(frame.clone());
    }
}

/// The limit slot held by one stream; released exactly once (expiry or guard drop).
struct Slot {
    session: String,
}

struct Recent {
    step_exit: Option<Arc<Frame>>,
    terminal: Option<Arc<Frame>>,
    touched: Instant,
}

impl Recent {
    fn bytes(&self) -> usize {
        self.step_exit.iter().chain(self.terminal.iter()).map(|f| f.data.len()).sum()
    }

    fn snapshot(&self) -> Vec<Arc<Frame>> {
        self.step_exit.iter().chain(self.terminal.iter()).cloned().collect()
    }
}

#[derive(Default)]
struct Inner {
    subscribers: HashMap<String, Vec<Subscriber>>,
    recent: HashMap<String, Recent>,
    per_session: HashMap<String, usize>,
    slots: HashMap<u64, Slot>,
    recent_bytes: usize,
    total: usize,
    next_id: u64,
}

impl Inner {
    /// Make room for one more cached execution: drop expired entries, then the oldest.
    fn evict_for_insert(&mut self, now: Instant) {
        if self.recent.len() < RECENT_CAPACITY {
            return;
        }
        self.recent.retain(|_, r| now.duration_since(r.touched) < RECENT_TTL);
        self.recent_bytes = self.recent.values().map(Recent::bytes).sum();
        while self.recent.len() >= RECENT_CAPACITY {
            if !self.evict_oldest() {
                break;
            }
        }
    }

    /// Drop the least recently touched execution; `false` when the cache is empty.
    fn evict_oldest(&mut self) -> bool {
        let Some(oldest) = self.recent.iter().min_by_key(|(_, r)| r.touched).map(|(k, _)| k.clone()) else {
            return false;
        };
        if let Some(r) = self.recent.remove(&oldest) {
            self.recent_bytes = self.recent_bytes.saturating_sub(r.bytes());
        }
        true
    }

    /// The cached entry for `execution_id`, if present and not expired.
    fn live_recent(&mut self, execution_id: &str, now: Instant) -> Option<&Recent> {
        if self
            .recent
            .get(execution_id)
            .is_some_and(|r| now.duration_since(r.touched) >= RECENT_TTL)
        {
            if let Some(r) = self.recent.remove(execution_id) {
                self.recent_bytes = self.recent_bytes.saturating_sub(r.bytes());
            }
        }
        self.recent.get(execution_id)
    }
}

/// A refused subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overloaded {
    Session,
    Pod,
}

/// The per-pod registry of execution subscribers and the recent-frame cache.
pub struct ExecutionStreams {
    inner: Mutex<Inner>,
    /// Bytes currently sitting in subscriber channels (see [`QUEUED_BYTES_BUDGET`]).
    queued: Arc<AtomicUsize>,
    queued_budget: usize,
}

impl Default for ExecutionStreams {
    fn default() -> Self {
        Self {
            inner: Mutex::default(),
            queued: Arc::default(),
            queued_budget: QUEUED_BYTES_BUDGET,
        }
    }
}

/// The receiving end of one subscriber's channel. Keeps the pod-wide queued-bytes count in
/// step: dequeued frames are subtracted, and frames still queued when it is drained (expiry)
/// or dropped are subtracted and freed.
pub struct FrameRx {
    rx: Arc<Mutex<mpsc::Receiver<Arc<Frame>>>>,
    queued: Arc<AtomicUsize>,
}

impl FrameRx {
    fn lock(&self) -> MutexGuard<'_, mpsc::Receiver<Arc<Frame>>> {
        self.rx.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn dequeued(&self, frame: &Frame) {
        self.queued.fetch_sub(frame.data.len(), Ordering::SeqCst);
    }

    /// The next frame; `None` once the channel is closed and empty.
    pub async fn recv(&mut self) -> Option<Arc<Frame>> {
        let frame = std::future::poll_fn(|cx| self.lock().poll_recv(cx)).await;
        if let Some(f) = &frame {
            self.dequeued(f);
        }
        frame
    }

    pub fn try_recv(&mut self) -> Result<Arc<Frame>, mpsc::error::TryRecvError> {
        let frame = self.lock().try_recv();
        if let Ok(f) = &frame {
            self.dequeued(f);
        }
        frame
    }

    /// A second handle on the same channel, for [`Self::drain`] from the expiry timer.
    fn handle(&self) -> Self {
        Self {
            rx: self.rx.clone(),
            queued: self.queued.clone(),
        }
    }

    /// Close the channel and free every queued frame.
    fn drain(&self) {
        let mut rx = self.lock();
        rx.close();
        while let Ok(f) = rx.try_recv() {
            self.dequeued(&f);
        }
    }
}

impl Drop for FrameRx {
    fn drop(&mut self) {
        // Only the last handle frees the queue; the expiry timer's handle drains explicitly.
        if Arc::strong_count(&self.rx) == 1 {
            self.drain();
        }
    }
}

/// A live subscription: the cached snapshot to send first, then the live channel.
pub struct Subscription {
    pub snapshot: Vec<Arc<Frame>>,
    pub rx: FrameRx,
    pub guard: SubscriberGuard,
    /// Set when the lifetime timer detached this subscriber.
    pub expired: Arc<AtomicBool>,
    /// The terminal frame that detached this subscriber because it did not fit its channel.
    pub attached: AttachedTerminal,
}

/// Releases the subscriber and its limit slots when the stream is dropped (client gone,
/// stream ended or expired).
pub struct SubscriberGuard {
    streams: Arc<ExecutionStreams>,
    execution_id: String,
    id: u64,
    timer: Option<tokio::task::AbortHandle>,
}

impl Drop for SubscriberGuard {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
        self.streams.release(&self.execution_id, self.id);
    }
}

impl ExecutionStreams {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a subscriber for `execution_id` on behalf of `session`, then take the cached
    /// snapshot, both under one lock: every frame published afterwards goes to the channel,
    /// so nothing falls between snapshot and live.
    pub fn subscribe(self: &Arc<Self>, execution_id: &str, session: &str) -> Result<Subscription, Overloaded> {
        let mut inner = self.lock();
        if inner.total >= MAX_STREAMS_PER_POD {
            return Err(Overloaded::Pod);
        }
        if inner.per_session.get(session).copied().unwrap_or(0) >= MAX_STREAMS_PER_SESSION {
            return Err(Overloaded::Session);
        }
        inner.total += 1;
        *inner.per_session.entry(session.to_string()).or_default() += 1;
        inner.next_id += 1;
        let id = inner.next_id;
        inner.slots.insert(id, Slot { session: session.to_string() });
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let attached = AttachedTerminal::default();
        inner
            .subscribers
            .entry(execution_id.to_string())
            .or_default()
            .push(Subscriber {
                id,
                tx,
                attached: attached.clone(),
            });
        let snapshot = inner
            .live_recent(execution_id, Instant::now())
            .map(Recent::snapshot)
            .unwrap_or_default();
        drop(inner);
        Ok(Subscription {
            snapshot,
            rx: FrameRx {
                rx: Arc::new(Mutex::new(rx)),
                queued: self.queued.clone(),
            },
            guard: SubscriberGuard {
                streams: self.clone(),
                execution_id: execution_id.to_string(),
                id,
                timer: None,
            },
            expired: Arc::new(AtomicBool::new(false)),
            attached,
        })
    }

    /// Enforce the lifetime cap independently of whether the body is polled: after
    /// `lifetime` the subscriber is detached (its channel closes) and its limit slot is
    /// released, and its queued frames are freed. Call right after [`Self::subscribe`],
    /// before any frame is sent.
    pub fn arm_expiry(self: &Arc<Self>, subscription: &mut Subscription, lifetime: Duration) {
        let streams = self.clone();
        let execution_id = subscription.guard.execution_id.clone();
        let id = subscription.guard.id;
        let expired = subscription.expired.clone();
        let rx = subscription.rx.handle();
        let task = tokio::spawn(async move {
            tokio::time::sleep(lifetime).await;
            expired.store(true, Ordering::SeqCst);
            streams.release(&execution_id, id);
            rx.drain();
        });
        subscription.guard.timer = Some(task.abort_handle());
    }

    /// Detach subscriber `id` and release its limit slot. Idempotent.
    fn release(&self, execution_id: &str, id: u64) {
        let mut inner = self.lock();
        if let Some(subs) = inner.subscribers.get_mut(execution_id) {
            subs.retain(|s| s.id != id);
            if subs.is_empty() {
                inner.subscribers.remove(execution_id);
            }
        }
        let Some(slot) = inner.slots.remove(&id) else {
            return;
        };
        if let Some(n) = inner.per_session.get_mut(&slot.session) {
            *n -= 1;
            if *n == 0 {
                inner.per_session.remove(&slot.session);
            }
        }
        inner.total = inner.total.saturating_sub(1);
    }

    /// Cache `frame` and deliver it to this pod's subscribers of its execution.
    ///
    /// A frame whose `event_id` equals the cached one of the same kind is a replay (feed
    /// reconnect) and is ignored. A full channel (or the pod's queued-bytes budget) drops a
    /// non-terminal frame; a terminal frame that does not fit is attached to the subscriber,
    /// which is then detached: its stream drains the channel, then sends that frame and
    /// `stream/end`, independent of the evictable cache. The attached frame is the cache's
    /// `Arc`, not a queued copy, so it is not counted in the queued bytes.
    pub fn publish(&self, frame: Frame) {
        let frame = Arc::new(frame);
        let mut inner = self.lock();
        let now = Instant::now();
        if !inner.recent.contains_key(&frame.execution_id) {
            inner.evict_for_insert(now);
        }
        let recent = inner.recent.entry(frame.execution_id.clone()).or_insert(Recent {
            step_exit: None,
            terminal: None,
            touched: now,
        });
        let slot = if frame.terminal {
            &mut recent.terminal
        } else {
            &mut recent.step_exit
        };
        if frame.event_id.is_some() && slot.as_ref().is_some_and(|f| f.event_id == frame.event_id) {
            return;
        }
        let old = slot.replace(frame.clone()).map_or(0, |f| f.data.len());
        recent.touched = now;
        inner.recent_bytes = inner.recent_bytes.saturating_sub(old) + frame.data.len();
        while inner.recent_bytes > RECENT_BYTES_BUDGET && inner.recent.len() > 1 {
            inner.evict_oldest();
        }

        let Some(subs) = inner.subscribers.get_mut(&frame.execution_id) else {
            return;
        };
        let len = frame.data.len();
        let queued = &self.queued;
        let budget = self.queued_budget;
        subs.retain(|s| {
            if queued.load(Ordering::SeqCst) + len > budget {
                tracing::debug!(execution_id = %frame.execution_id, terminal = frame.terminal, "queued-bytes budget exhausted");
                if frame.terminal {
                    s.attach(&frame);
                    return false;
                }
                return true;
            }
            // Counted before sending so a fast receiver cannot subtract it first.
            queued.fetch_add(len, Ordering::SeqCst);
            match s.tx.try_send(frame.clone()) {
                Ok(()) => true,
                Err(e) => {
                    queued.fetch_sub(len, Ordering::SeqCst);
                    match e {
                        mpsc::error::TrySendError::Full(_) => {
                            tracing::debug!(execution_id = %frame.execution_id, terminal = frame.terminal, "execution stream full");
                            if frame.terminal {
                                s.attach(&frame);
                                return false;
                            }
                            true
                        }
                        mpsc::error::TrySendError::Closed(_) => false,
                    }
                }
            }
        });
        if subs.is_empty() {
            inner.subscribers.remove(&frame.execution_id);
        }
    }

    /// The cached terminal frame of `execution_id`, if any.
    pub fn cached_terminal(&self, execution_id: &str) -> Option<Arc<Frame>> {
        self.lock()
            .live_recent(execution_id, Instant::now())
            .and_then(|r| r.terminal.clone())
    }

    /// Live subscribers on this pod, across all executions.
    pub fn subscriber_count(&self) -> usize {
        self.lock().subscribers.values().map(Vec::len).sum()
    }

    /// Executions with at least one subscriber (registry entries).
    pub fn execution_count(&self) -> usize {
        self.lock().subscribers.len()
    }

    /// Executions in the recent-frame cache.
    pub fn cached_count(&self) -> usize {
        self.lock().recent.len()
    }

    /// Serialized bytes held by the recent-frame cache.
    pub fn cached_bytes(&self) -> usize {
        self.lock().recent_bytes
    }

    /// Serialized bytes currently queued in subscriber channels.
    pub fn queued_bytes(&self) -> usize {
        self.queued.load(Ordering::SeqCst)
    }

    /// Streams counted against the limits (equals live streams once all guards drop).
    pub fn open_streams(&self) -> usize {
        self.lock().total
    }
}

/// State for [`stream_handler`].
pub struct ExecutionStreamState {
    pub auth: Arc<AuthState>,
    pub policy: Arc<Policy>,
    /// `None`: ownership cannot be verified, so only admins may stream.
    pub owners: Option<Arc<ExecutionOwners>>,
    pub streams: Arc<ExecutionStreams>,
    pub heartbeat_interval_secs: u64,
    /// Lifetime cap per stream (normally [`MAX_STREAM_LIFETIME`]).
    pub max_lifetime: Duration,
}

#[derive(Debug, Default, Deserialize)]
pub struct StreamParams {
    pub session_token: Option<String>,
    /// Resume point, like the `Last-Event-ID` header (the header wins).
    pub after: Option<String>,
}

fn harden(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

fn refuse(status: StatusCode, message: &str) -> Response {
    harden((status, Json(json!({ "error": message }))).into_response())
}

/// `GET /events/executions/{execution_id}` — see the module docs for the contract.
pub async fn stream_handler(
    State(state): State<Arc<ExecutionStreamState>>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<StreamParams>, QueryRejection>,
    request: Request,
) -> Response {
    let Ok(Path(execution_id)) = path else {
        return refuse(StatusCode::BAD_REQUEST, "invalid execution id");
    };
    let Ok(Query(params)) = query else {
        return refuse(StatusCode::BAD_REQUEST, "invalid query");
    };
    if !crate::authorization::execution_id(&execution_id) {
        return refuse(StatusCode::BAD_REQUEST, "invalid execution id");
    }
    let headers = request.headers();
    // An empty query token is ignored BEFORE falling back to headers and cookie.
    let non_empty = |t: &&str| !t.trim().is_empty();
    let token = params
        .session_token
        .as_deref()
        .filter(non_empty)
        .or_else(|| session_token_from_headers(headers).filter(non_empty));
    let Some(token) = token else {
        crate::ingress::record_session_check("missing_token");
        return refuse(StatusCode::UNAUTHORIZED, "missing authentication token");
    };
    let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let user = match resolve_user(&state.auth, token, headers, peer).await {
        Ok(user) => user,
        Err(ResolveError::Invalid) => return refuse(StatusCode::UNAUTHORIZED, "invalid or expired session"),
        Err(ResolveError::Backend(e)) => {
            tracing::error!(execution_id = %execution_id, "execution stream session check failed: {e:?}");
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "session cannot be verified");
        }
    };

    if !state.policy.is_admin(&user) {
        let Some(owners) = state.owners.as_ref() else {
            crate::ingress::record_route_authz("stream_owner_store_missing");
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "execution ownership cannot be verified",
            );
        };
        match owners.is_owner(&execution_id, &user).await {
            Ok(true) => crate::ingress::record_route_authz("stream_owner"),
            Ok(false) => {
                crate::ingress::record_route_authz("stream_not_owner");
                return refuse(StatusCode::NOT_FOUND, "execution not found");
            }
            Err(e) => {
                crate::ingress::record_route_authz("stream_owner_check_failed");
                tracing::error!(execution_id = %execution_id, "execution owner check failed: {e}");
                return refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "execution ownership cannot be verified",
                );
            }
        }
    }

    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or(params.after)
        .filter(|id| !id.trim().is_empty())
        .and_then(sse_safe)
        .map(capped);

    let mut subscription = match state.streams.subscribe(&execution_id, &user.session_token) {
        Ok(s) => s,
        Err(limit) => {
            tracing::warn!(execution_id = %execution_id, ?limit, "execution stream refused: over limit");
            let mut response = refuse(StatusCode::TOO_MANY_REQUESTS, "too many execution streams");
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
            return response;
        }
    };

    // The lifetime timer runs from here, before the snapshot is sent, whether or not the body
    // is ever polled.
    state.streams.arm_expiry(&mut subscription, state.max_lifetime);

    let heartbeat = Duration::from_secs(state.heartbeat_interval_secs.max(1));
    let stream = event_stream(
        subscription,
        state.streams.clone(),
        execution_id,
        heartbeat,
        last_event_id,
    );
    let mut response = harden(Sse::new(stream).into_response());
    response
        .headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

fn sse_event(message: &JsonRpcMessage) -> Result<Event, Infallible> {
    let data = serde_json::to_string(message).unwrap_or_default();
    Ok(Event::default()
        .event(message.method.as_deref().unwrap_or("message"))
        .data(data))
}

/// A cached frame as an SSE event: its pre-serialized data, no re-encoding.
fn frame_event(frame: &Frame) -> Result<Event, Infallible> {
    let event = Event::default().event(STATE_METHOD).data(&*frame.data);
    Ok(match frame.event_id.as_deref() {
        Some(id) => event.id(id),
        None => event,
    })
}

fn end_event(execution_id: &str, reason: &str) -> Result<Event, Infallible> {
    sse_event(&JsonRpcMessage::notification(
        END_METHOD,
        json!({ "execution_id": execution_id, "reason": reason }),
    ))
}

/// Bounded memory of delivered event ids; frames without an id are always delivered.
#[derive(Default)]
struct SeenIds {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl SeenIds {
    fn seeded(last_event_id: Option<String>) -> Self {
        let mut seen = Self::default();
        if let Some(id) = last_event_id {
            seen.set.insert(id.clone());
            seen.order.push_back(id);
        }
        seen
    }

    /// `true` when `frame` has not been delivered yet.
    fn first_time(&mut self, frame: &Frame) -> bool {
        let Some(id) = frame.event_id.as_ref() else {
            return true;
        };
        if !self.set.insert(id.clone()) {
            return false;
        }
        self.order.push_back(id.clone());
        if self.order.len() > SEEN_IDS {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

enum Next {
    Frame(Option<Arc<Frame>>),
    Ping,
}

/// The SSE body: snapshot, then live frames and pings, until a terminal frame (followed by
/// `stream/end {reason: "terminal"}`), expiry (`stream/end {reason: "expired"}`; the lifetime
/// timer is armed by the handler, see [`ExecutionStreams::arm_expiry`]), or the client going
/// away (which drops the guard). `last_event_id` seeds de-duplication: a frame with that id is
/// not re-sent, but a matching terminal still ends the stream.
pub fn event_stream(
    subscription: Subscription,
    streams: Arc<ExecutionStreams>,
    execution_id: String,
    heartbeat: Duration,
    last_event_id: Option<String>,
) -> impl Stream<Item = Result<Event, Infallible>> + Send {
    async_stream::stream! {
        let Subscription { snapshot, mut rx, guard, expired, attached } = subscription;
        let _guard = guard;
        let mut seen = SeenIds::seeded(last_event_id);
        for frame in snapshot {
            if seen.first_time(&frame) {
                yield frame_event(&frame);
            }
            if frame.terminal {
                yield end_event(&execution_id, "terminal");
                return;
            }
        }

        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + heartbeat, heartbeat);
        loop {
            let next = tokio::select! {
                frame = rx.recv() => Next::Frame(frame),
                _ = ticker.tick() => Next::Ping,
            };
            match next {
                Next::Frame(Some(frame)) => {
                    if seen.first_time(&frame) {
                        yield frame_event(&frame);
                    }
                    if frame.terminal {
                        yield end_event(&execution_id, "terminal");
                        return;
                    }
                }
                // Detached: by the lifetime timer, or by the registry because a terminal frame
                // did not fit, in which case that attached frame is sent (the cached terminal
                // is only a fallback).
                Next::Frame(None) => {
                    if expired.load(Ordering::SeqCst) {
                        yield end_event(&execution_id, "expired");
                    } else if let Some(frame) =
                        take_attached(&attached).or_else(|| streams.cached_terminal(&execution_id))
                    {
                        if seen.first_time(&frame) {
                            yield frame_event(&frame);
                        }
                        yield end_event(&execution_id, "terminal");
                    }
                    return;
                }
                Next::Ping => yield sse_event(&JsonRpcMessage::notification("ping", json!({}))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(event_type: &str, execution_id: Value, event_id: Value) -> Value {
        json!({
            "event_type": event_type,
            "execution_id": execution_id,
            "event_id": event_id,
            "node_name": "fetch",
            "status": "COMPLETED",
            "created_at": "2026-12-12T10:00:00Z",
            "result": {"output": {"data": "hello"}},
            "context": {"api_key": "secret"},
            "meta": {"trace": "x"},
            "worker_id": "worker-1",
        })
    }

    fn params(frame: &Frame) -> Value {
        frame.value()["params"].clone()
    }

    #[test]
    fn numeric_and_string_ids_build_the_same_frame() {
        let a = build_frame(&payload("step.exit", json!(42), json!(7))).unwrap();
        let b = build_frame(&payload("step.exit", json!("42"), json!("7"))).unwrap();
        assert_eq!(a.execution_id, "42");
        assert_eq!(a.event_id.as_deref(), Some("7"));
        assert_eq!(params(&a), params(&b));
        assert_eq!(params(&a)["execution_id"], "42");
        assert_eq!(params(&a)["event_id"], "7");
        assert_eq!(params(&a)["step_name"], "fetch");
        assert_eq!(params(&a)["at"], "2026-12-12T10:00:00Z");
        assert_eq!(a.value()["method"], "playbook/state");
        assert!(!a.terminal);
    }

    #[test]
    fn result_passes_through_for_step_exit_and_completed_only() {
        for t in ["step.exit", "playbook.completed"] {
            let f = build_frame(&payload(t, json!(1), json!(1))).unwrap();
            assert_eq!(params(&f)["result"], json!({"output": {"data": "hello"}}), "{t}");
            assert_eq!(params(&f)["result_truncated"], false);
        }
        for t in ["playbook.failed", "playbook.cancelled"] {
            let f = build_frame(&payload(t, json!(1), json!(1))).unwrap();
            assert!(params(&f)["result"].is_null(), "{t}");
            assert_eq!(params(&f)["result_truncated"], false);
            assert!(f.terminal);
        }
    }

    #[test]
    fn an_oversized_result_is_dropped_not_cut() {
        let mut p = payload("step.exit", json!(1), json!(1));
        p["result"] = json!({"blob": "x".repeat(MAX_RESULT_BYTES)});
        let f = build_frame(&p).unwrap();
        assert!(params(&f)["result"].is_null());
        assert_eq!(params(&f)["result_truncated"], true);
        // Just under the cap still passes.
        p["result"] = json!("y".repeat(MAX_RESULT_BYTES - 2));
        let f = build_frame(&p).unwrap();
        assert_eq!(params(&f)["result_truncated"], false);
        assert!(params(&f)["result"].is_string());
    }

    #[test]
    fn context_meta_and_worker_id_are_never_forwarded() {
        for t in [
            "step.exit",
            "playbook.completed",
            "playbook.failed",
            "playbook_cancelled",
        ] {
            let f = build_frame(&payload(t, json!(1), json!(1))).unwrap();
            let p = params(&f);
            let mut keys: Vec<&str> = p.as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                [
                    "at",
                    "error",
                    "event_id",
                    "event_type",
                    "execution_id",
                    "result",
                    "result_truncated",
                    "status",
                    "step_name"
                ]
            );
            let wire = f.data.to_string();
            for leak in ["secret", "api_key", "worker-1", "trace"] {
                assert!(!wire.contains(leak), "{leak} leaked in {wire}");
            }
        }
    }

    #[test]
    fn error_text_is_capped_on_a_char_boundary() {
        let mut p = payload("playbook.failed", json!(1), json!(1));
        p["error"] = json!("é".repeat(MAX_ERROR_BYTES));
        let f = build_frame(&p).unwrap();
        let pv = params(&f);
        let e = pv["error"].as_str().unwrap();
        assert!(e.len() <= MAX_ERROR_BYTES && e.len() > MAX_ERROR_BYTES - 2);
        assert!(e.chars().all(|c| c == 'é'));

        p["error"] = json!({"message": "boom", "context": {"api_key": "secret"}});
        assert_eq!(params(&build_frame(&p).unwrap())["error"], "boom");
        p["error"] = json!({"code": 1});
        assert!(params(&build_frame(&p).unwrap())["error"].is_null());
        p.as_object_mut().unwrap().remove("error");
        assert!(params(&build_frame(&p).unwrap())["error"].is_null());
    }

    #[test]
    fn underscore_terminal_spellings_are_normalized() {
        for (raw, dotted, status) in [
            ("playbook_completed", "playbook.completed", "completed"),
            ("playbook_failed", "playbook.failed", "failed"),
            ("playbook_cancelled", "playbook.cancelled", "cancelled"),
        ] {
            let f = build_frame(&json!({"event_type": raw, "execution_id": 5})).unwrap();
            assert_eq!(params(&f)["event_type"], dotted);
            assert_eq!(params(&f)["status"], status);
            assert!(params(&f)["event_id"].is_null());
            assert!(f.terminal);
        }
    }

    #[test]
    fn other_events_and_bad_ids_are_not_forwarded() {
        for t in ["step.enter", "calendar.event.touched", "command.issued", "step_exit"] {
            assert!(
                build_frame(&json!({"event_type": t, "execution_id": 5})).is_none(),
                "{t}"
            );
        }
        for id in [
            json!(0),
            json!(-1),
            json!("abc"),
            json!(1.5),
            json!(null),
            json!("1\n2"),
        ] {
            assert!(
                build_frame(&json!({"event_type": "step.exit", "execution_id": id})).is_none(),
                "{id}"
            );
        }
        // An event id that cannot go on an SSE id line is dropped, not forwarded.
        let f = build_frame(&json!({"event_type": "step.exit", "execution_id": 5, "event_id": "a\nb"})).unwrap();
        assert!(f.event_id.is_none());
    }

    #[test]
    fn the_cache_is_bounded() {
        let streams = ExecutionStreams::new();
        for i in 1..=600 {
            streams
                .publish(build_frame(&json!({"event_type": "step.exit", "execution_id": i, "event_id": i})).unwrap());
        }
        assert!(streams.cached_count() <= RECENT_CAPACITY);
        // The newest survive; the oldest were evicted.
        let streams = Arc::new(streams);
        let sub = streams.subscribe("600", "s").unwrap();
        assert_eq!(sub.snapshot.len(), 1);
        let sub_old = streams.subscribe("1", "s").unwrap();
        assert!(sub_old.snapshot.is_empty());
    }

    #[test]
    fn limits_are_enforced_and_released() {
        let streams = Arc::new(ExecutionStreams::new());
        let held: Vec<_> = (0..MAX_STREAMS_PER_SESSION)
            .map(|_| streams.subscribe("1", "tok").unwrap())
            .collect();
        assert_eq!(streams.subscribe("2", "tok").err(), Some(Overloaded::Session));
        let other = streams.subscribe("2", "other").unwrap();
        drop(held);
        drop(other);
        assert_eq!(streams.open_streams(), 0);
        assert_eq!(streams.subscriber_count(), 0);
        assert_eq!(streams.execution_count(), 0);
        assert!(streams.subscribe("2", "tok").is_ok());
    }

    #[test]
    fn a_replayed_event_id_is_not_fanned_out_twice() {
        let streams = Arc::new(ExecutionStreams::new());
        let mut sub = streams.subscribe("9", "s").unwrap();
        let f = build_frame(&json!({"event_type": "step.exit", "execution_id": 9, "event_id": 1})).unwrap();
        streams.publish(f.clone());
        streams.publish(f);
        assert!(sub.rx.try_recv().is_ok());
        assert!(sub.rx.try_recv().is_err());
    }

    #[test]
    fn a_full_channel_drops_progress_but_detaches_on_terminal() {
        let streams = Arc::new(ExecutionStreams::new());
        let mut sub = streams.subscribe("9", "s").unwrap();
        for i in 0..(CHANNEL_CAPACITY + 10) {
            streams
                .publish(build_frame(&json!({"event_type": "step.exit", "execution_id": 9, "event_id": i})).unwrap());
        }
        assert_eq!(streams.subscriber_count(), 1, "progress overflow keeps the subscriber");
        streams.publish(build_frame(&json!({"event_type": "playbook.completed", "execution_id": 9})).unwrap());
        assert_eq!(
            streams.subscriber_count(),
            0,
            "a terminal on a full channel detaches it"
        );
        let mut n = 0;
        while sub.rx.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, CHANNEL_CAPACITY);
        assert!(streams.cached_terminal("9").is_some(), "the stream can still send it");
        drop(sub);
        assert_eq!(streams.open_streams(), 0);
    }

    #[test]
    fn short_fields_are_capped_on_a_char_boundary() {
        let long = "é".repeat(MAX_FIELD_BYTES);
        let f = build_frame(&json!({
            "event_type": "step.exit", "execution_id": 1, "event_id": long,
            "node_name": long, "status": long, "at": long,
        }))
        .unwrap();
        for key in ["event_id", "step_name", "status", "at"] {
            let v = params(&f)[key].as_str().unwrap().to_string();
            assert!(v.len() <= MAX_FIELD_BYTES && v.len() > MAX_FIELD_BYTES - 2, "{key}");
            assert!(v.chars().all(|c| c == 'é'), "{key}");
        }
        assert_eq!(f.event_id.as_deref().map(str::len), params(&f)["event_id"].as_str().map(str::len));
    }

    #[test]
    fn the_size_check_stops_counting_past_the_limit() {
        assert!(fits(&json!("abc"), 5));
        assert!(!fits(&json!("abcd"), 5));
        assert!(!fits(&json!({"x": "y".repeat(10_000)}), 100));
    }

    #[test]
    fn the_cache_has_a_byte_budget() {
        let streams = ExecutionStreams::new();
        let blob = "z".repeat(MAX_RESULT_BYTES - 100);
        for i in 1..=RECENT_CAPACITY {
            streams.publish(
                build_frame(&json!({"event_type": "step.exit", "execution_id": i, "event_id": i, "result": blob}))
                    .unwrap(),
            );
        }
        assert!(streams.cached_bytes() <= RECENT_BYTES_BUDGET);
        assert!(streams.cached_count() < RECENT_CAPACITY, "evicted by bytes, not count");
        let streams = Arc::new(streams);
        let newest = RECENT_CAPACITY.to_string();
        assert_eq!(streams.subscribe(&newest, "s").unwrap().snapshot.len(), 1);
        assert!(streams.subscribe("1", "s").unwrap().snapshot.is_empty());
    }

    #[test]
    fn frames_are_serialized_once_and_shared() {
        let streams = Arc::new(ExecutionStreams::new());
        let mut a = streams.subscribe("3", "s1").unwrap();
        let mut b = streams.subscribe("3", "s2").unwrap();
        streams.publish(build_frame(&json!({"event_type": "step.exit", "execution_id": 3, "event_id": 1})).unwrap());
        let fa = a.rx.try_recv().unwrap();
        let fb = b.rx.try_recv().unwrap();
        assert!(Arc::ptr_eq(&fa, &fb));
        let cached = streams.subscribe("3", "s3").unwrap().snapshot;
        assert!(Arc::ptr_eq(&fa.data, &cached[0].data));
    }

    fn step(execution_id: u64, event_id: usize) -> Frame {
        build_frame(&json!({"event_type": "step.exit", "execution_id": execution_id, "event_id": event_id})).unwrap()
    }

    #[test]
    fn queued_bytes_are_counted_and_released() {
        let streams = Arc::new(ExecutionStreams::new());
        let mut sub = streams.subscribe("5", "s").unwrap();
        streams.publish(step(5, 1));
        streams.publish(step(5, 2));
        let one = sub.rx.try_recv().unwrap();
        assert_eq!(streams.queued_bytes(), step(5, 2).data.len());
        drop(sub);
        assert_eq!(streams.queued_bytes(), 0, "dropping the receiver frees queued frames");
        drop(one);
    }

    #[test]
    fn over_the_pod_budget_progress_is_dropped_and_a_terminal_detaches() {
        let len = step(6, 1).data.len();
        let streams = Arc::new(ExecutionStreams {
            queued_budget: 2 * len,
            ..ExecutionStreams::default()
        });
        let mut sub = streams.subscribe("6", "s").unwrap();
        for i in 1..=5 {
            streams.publish(step(6, i));
        }
        assert_eq!(streams.queued_bytes(), 2 * len);
        assert_eq!(streams.subscriber_count(), 1, "progress over budget keeps the subscriber");
        streams.publish(build_frame(&json!({"event_type": "playbook.completed", "execution_id": 6})).unwrap());
        assert_eq!(streams.subscriber_count(), 0, "a terminal over budget detaches");
        let mut n = 0;
        while sub.rx.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, 2);
        assert_eq!(streams.queued_bytes(), 0);
    }

    /// The SSE body of `sub` as text (the stream must end on its own).
    async fn body_text(sub: Subscription, streams: &Arc<ExecutionStreams>, execution_id: &str) -> String {
        let stream = event_stream(sub, streams.clone(), execution_id.to_string(), Duration::from_secs(60), None);
        let body = Sse::new(stream).into_response().into_body();
        let bytes = tokio::time::timeout(Duration::from_secs(5), axum::body::to_bytes(body, usize::MAX))
            .await
            .expect("the stream ends")
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// A terminal that meets a full channel is attached to the subscriber, so the stream still
    /// ends with it and `stream/end` after the cache has lost it.
    #[tokio::test]
    async fn a_detached_stream_sends_its_attached_terminal_after_cache_eviction() {
        let streams = Arc::new(ExecutionStreams::new());
        let sub = streams.subscribe("11", "s").unwrap();
        for i in 0..(CHANNEL_CAPACITY + 3) {
            streams.publish(step(11, i));
        }
        streams.publish(
            build_frame(&json!({"event_type": "playbook.failed", "execution_id": 11, "event_id": "t"})).unwrap(),
        );
        assert_eq!(streams.subscriber_count(), 0, "detached");
        assert!(sub.attached.lock().unwrap().as_ref().is_some_and(|f| f.terminal));
        // Push the execution out of the cache.
        for i in 1000..(1000 + RECENT_CAPACITY as u64 + 5) {
            streams.publish(step(i, 1));
        }
        assert!(streams.cached_terminal("11").is_none(), "evicted from the cache");

        let text = body_text(sub, &streams, "11").await;
        assert_eq!(text.matches("event: playbook/state").count(), CHANNEL_CAPACITY + 1, "{text}");
        let terminal = text.find("\"event_type\":\"playbook.failed\"").expect("attached terminal sent");
        let end = text.find("event: stream/end").expect("stream/end sent");
        assert!(terminal < end && text[end..].contains("\"reason\":\"terminal\""), "{text}");
        assert_eq!(streams.queued_bytes(), 0);
    }

    /// The same for a terminal stopped by the pod's queued-bytes budget.
    #[tokio::test]
    async fn a_terminal_over_the_budget_is_attached() {
        let len = step(12, 1).data.len();
        let streams = Arc::new(ExecutionStreams {
            queued_budget: len,
            ..ExecutionStreams::default()
        });
        let sub = streams.subscribe("12", "s").unwrap();
        streams.publish(step(12, 1));
        streams.publish(build_frame(&json!({"event_type": "playbook.completed", "execution_id": 12})).unwrap());
        assert_eq!(streams.subscriber_count(), 0);
        assert_eq!(streams.queued_bytes(), len, "the attached frame is not counted");
        streams.lock().recent.clear();
        let text = body_text(sub, &streams, "12").await;
        assert!(text.contains("\"event_type\":\"playbook.completed\""), "{text}");
        assert!(text.contains("event: stream/end"), "{text}");
        assert_eq!(streams.queued_bytes(), 0);
    }

    #[tokio::test]
    async fn expiry_frees_queued_frames_without_the_body_being_polled() {
        let streams = Arc::new(ExecutionStreams::new());
        let mut sub = streams.subscribe("7", "s").unwrap();
        streams.publish(step(7, 1));
        assert!(streams.queued_bytes() > 0);
        streams.arm_expiry(&mut sub, Duration::from_millis(10));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(streams.queued_bytes(), 0);
        assert!(sub.rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn expiry_releases_the_slot_once() {
        let streams = Arc::new(ExecutionStreams::new());
        let mut sub = streams.subscribe("4", "s").unwrap();
        streams.arm_expiry(&mut sub, Duration::from_millis(20));
        assert!(sub.rx.recv().await.is_none(), "detached at expiry");
        assert!(sub.expired.load(Ordering::SeqCst));
        assert_eq!(streams.open_streams(), 0);
        let other = streams.subscribe("4", "s").unwrap();
        drop(sub); // the guard's release is a no-op now
        assert_eq!(streams.open_streams(), 1);
        drop(other);
        assert_eq!(streams.open_streams(), 0);
    }
}
