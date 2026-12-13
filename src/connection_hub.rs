//! Connection hub for managing client SSE and WebSocket connections.
//!
//! Supports multiple clients per session (multiple browser tabs) and
//! routes playbook callback results to the appropriate client.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, RwLock};

/// JSON-RPC 2.0 compatible message format (MCP-compatible)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcMessage {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl JsonRpcMessage {
    /// Create a notification (no id, no response expected)
    pub fn notification(method: &str, params: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: Some(method.to_string()),
            params: Some(params),
            result: None,
            error: None,
        }
    }

    /// Create a response with result
    pub fn response(id: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: Some(id),
            method: None,
            params: None,
            result: Some(result),
            error: None,
        }
    }

    /// Create an error response
    pub fn error_response(
        id: Option<serde_json::Value>,
        code: i32,
        message: &str,
        data: Option<serde_json::Value>,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            method: None,
            params: None,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.to_string(),
                data,
            }),
        }
    }
}

/// Error codes (JSON-RPC 2.0 standard + custom)
pub mod error_codes {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;
    // Custom codes
    pub const PLAYBOOK_FAILED: i32 = -32000;
    pub const TIMEOUT: i32 = -32001;
    pub const UNAUTHORIZED: i32 = -32002;
    pub const PERMISSION_DENIED: i32 = -32003;
}

/// Messages buffered per `/events` SSE client (the most a channel may have; larger requested
/// capacities are clamped). Past this, droppable messages (progress, non-terminal
/// `playbook/state`, `ping`) are dropped; others are held per connection (see
/// [`MAX_PENDING_PER_CLIENT`]) and flushed as the client reads.
pub const SSE_CHANNEL_CAPACITY: usize = 256;
/// Undroppable messages (terminal `playbook/state`, `playbook/result`, responses) accepted per
/// SSE connection beyond its channel's capacity: a message is reported delivered only while
/// the connection's undelivered messages (queued in its channel plus held) number fewer than
/// the channel capacity plus this. Past that the message is not delivered (a callback keeps
/// its request) but kept (see [`MAX_KEPT_PER_CLIENT`]), and the connection is told to end so
/// the client reconnects and gets everything carried over, unless the backlog is messages
/// carried over from its previous connection that the client is still reading.
pub const MAX_PENDING_PER_CLIENT: usize = 16;
/// Undroppable messages kept (held, reported not delivered) per SSE connection past the
/// accepted ones, e.g. the result right after the terminal state that overflowed; past this
/// they are not kept.
pub const MAX_KEPT_PER_CLIENT: usize = 16;
/// Most undelivered messages carried over per client_id between connections: a connection
/// never has more undroppable messages undelivered (a full channel, [`MAX_PENDING_PER_CLIENT`]
/// accepted beyond it and [`MAX_KEPT_PER_CLIENT`] kept), so the truncation to this only ever
/// guards against a bug.
pub const MAX_CARRY_PER_CLIENT: usize = SSE_CHANNEL_CAPACITY + MAX_PENDING_PER_CLIENT + MAX_KEPT_PER_CLIENT;
/// Most concurrent `/events` connections per session token; past this `/events` answers 429.
pub const MAX_SSE_CONNECTIONS_PER_SESSION: usize = 16;
/// Most concurrent `/events` connections per pod; past this `/events` answers 429.
pub const MAX_SSE_CONNECTIONS: usize = 4096;
/// `Retry-After` (seconds) of a 429 from `/events` when a connection limit is reached.
pub const SSE_LIMIT_RETRY_AFTER_SECS: u64 = 5;
/// Most client_ids with carried-over messages; past this the oldest entry is evicted.
pub const MAX_CARRY_CLIENTS: usize = 1024;
/// How long carried-over messages wait for the client to reconnect.
pub const CARRY_TTL: Duration = Duration::from_secs(600);

/// SSE sender channel (bounded, [`SSE_CHANNEL_CAPACITY`])
pub type SseSender = mpsc::Sender<JsonRpcMessage>;

/// `true` for messages that may be dropped when a client falls behind: `ping`,
/// `playbook/progress`, and `playbook/state` other than a terminal (`playbook.completed` /
/// `playbook.failed` / `playbook.cancelled`, either spelling).
pub fn is_droppable(message: &JsonRpcMessage) -> bool {
    match message.method.as_deref() {
        Some("ping") | Some("playbook/progress") => true,
        Some("playbook/state") => !message
            .params
            .as_ref()
            .and_then(|p| p.get("event_type"))
            .and_then(|t| t.as_str())
            .is_some_and(|t| {
                matches!(
                    t,
                    "playbook.completed"
                        | "playbook_completed"
                        | "playbook.failed"
                        | "playbook_failed"
                        | "playbook.cancelled"
                        | "playbook_cancelled"
                )
            }),
        _ => false,
    }
}

/// WebSocket sender channel (Phase 2)
pub type WsSender = mpsc::UnboundedSender<JsonRpcMessage>;

/// Connection type enum
#[derive(Debug, Clone)]
pub enum ConnectionType {
    Sse(SseSender),
    #[allow(dead_code)]
    WebSocket(WsSender),
}

/// Client connection info
#[derive(Debug, Clone)]
pub struct ClientConnection {
    pub client_id: String,
    pub session_token: String,
    pub connection: ConnectionType,
    pub connected_at: chrono::DateTime<chrono::Utc>,
    /// Unique per connection (monotonic in the hub), so a stale connection's cleanup never
    /// removes a newer connection that reused its client_id.
    pub generation: u64,
}

/// The receiving end of an `/events` connection's channel, shared by its stream and the hub,
/// so the hub can take what is still queued when the connection ends or is taken over (one
/// FIFO across generations: nothing is delivered twice or out of order).
#[derive(Clone)]
pub struct SseReceiver {
    rx: Arc<std::sync::Mutex<mpsc::Receiver<JsonRpcMessage>>>,
}

impl SseReceiver {
    fn new(rx: mpsc::Receiver<JsonRpcMessage>) -> Self {
        Self { rx: Arc::new(std::sync::Mutex::new(rx)) }
    }

    /// The lock is never held across an await or while taking another lock, so taking it
    /// under the hub's state lock cannot deadlock.
    fn lock(&self) -> std::sync::MutexGuard<'_, mpsc::Receiver<JsonRpcMessage>> {
        self.rx.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn poll_recv(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<JsonRpcMessage>> {
        self.lock().poll_recv(cx)
    }

    pub async fn recv(&self) -> Option<JsonRpcMessage> {
        std::future::poll_fn(|cx| self.poll_recv(cx)).await
    }

    pub fn try_recv(&self) -> Result<JsonRpcMessage, mpsc::error::TryRecvError> {
        self.lock().try_recv()
    }

    /// Stop accepting messages (what is queued can still be taken).
    pub fn close(&self) {
        self.lock().close();
    }

    /// Close the channel and take everything still queued, in order.
    fn drain(&self) -> VecDeque<JsonRpcMessage> {
        let mut rx = self.lock();
        rx.close();
        let mut out = VecDeque::new();
        while let Ok(message) = rx.try_recv() {
            out.push_back(message);
        }
        out
    }
}

/// What an SSE stream needs from its registration.
pub struct SseRegistration {
    /// The client_id this connection was registered under: the requested one, or a fresh
    /// one when the requested id belongs to another session.
    pub client_id: String,
    pub generation: u64,
    /// Turns `true` (or closes) when this connection must end: its held messages overflowed,
    /// or a newer connection took over its client_id.
    pub closed: watch::Receiver<bool>,
    pub rx: SseReceiver,
}

/// Per-connection delivery state of one SSE connection generation.
struct SseConn {
    generation: u64,
    session_token: String,
    sender: SseSender,
    rx: SseReceiver,
    /// Undroppable messages waiting for room in the channel, in order (before init, droppable
    /// ones too).
    held: VecDeque<JsonRpcMessage>,
    /// Messages carried over into `held` at registration (they go out right after init).
    carried: usize,
    /// Messages put into the channel so far, init included.
    sent: usize,
    /// The undelivered limit was hit; the stream is ending, and later sends report not
    /// delivered (undroppable ones are still kept while there is room).
    overflowed: bool,
    /// Until the init message is sent, everything is held so init goes out first.
    awaiting_init: bool,
    close: watch::Sender<bool>,
}

impl SseConn {
    /// Everything undroppable this connection has not delivered, in order: what is still in
    /// its channel (the channel is closed), then what is held. Inits are left out.
    fn take_undelivered(&mut self) -> VecDeque<JsonRpcMessage> {
        let mut out = self.rx.drain();
        out.append(&mut self.held);
        out.retain(|m| !is_init(m) && !is_droppable(m));
        out
    }
}

/// Undelivered messages of a client's ended connection, waiting for the same session to
/// reconnect with the same client_id.
struct Carry {
    at: Instant,
    session_token: String,
    messages: VecDeque<JsonRpcMessage>,
}

#[derive(Default)]
struct SseBook {
    /// client_id -> state of its current SSE connection.
    conns: HashMap<String, SseConn>,
    /// client_id -> carried-over messages (bounded by [`MAX_CARRY_CLIENTS`] / [`CARRY_TTL`]).
    carry: HashMap<String, Carry>,
}

impl SseBook {
    /// Live carry-over of `client_id` stored by another session: the id is not theirs.
    fn carried_for_other(&self, client_id: &str, session_token: &str) -> bool {
        self.carry
            .get(client_id)
            .is_some_and(|c| c.at.elapsed() < CARRY_TTL && c.session_token != session_token)
    }

    /// Take `client_id`'s carry-over if `session_token` stored it; another session's is left
    /// to expire.
    fn take_carry(&mut self, client_id: &str, session_token: &str) -> VecDeque<JsonRpcMessage> {
        if self.carried_for_other(client_id, session_token) {
            return VecDeque::new();
        }
        match self.carry.remove(client_id) {
            Some(c) if c.at.elapsed() < CARRY_TTL => c.messages,
            _ => VecDeque::new(),
        }
    }

    fn put_carry(&mut self, client_id: &str, session_token: &str, mut messages: VecDeque<JsonRpcMessage>) {
        if let Some(older) = self.carry.remove(client_id).filter(|c| c.at.elapsed() < CARRY_TTL) {
            if older.session_token == session_token {
                let mut older = older.messages;
                older.append(&mut messages);
                messages = older;
            } else {
                // Not reachable through `register_sse` (an id is never shared across sessions);
                // keep the other session's messages rather than mixing them.
                tracing::warn!(client_id = short(client_id), "SSE carry-over belongs to another session; kept it");
                self.carry.insert(client_id.to_string(), older);
                return;
            }
        }
        if messages.is_empty() {
            return;
        }
        truncate_oldest(client_id, &mut messages, MAX_CARRY_PER_CLIENT);
        self.carry.retain(|_, c| c.at.elapsed() < CARRY_TTL);
        while self.carry.len() >= MAX_CARRY_CLIENTS {
            let Some(oldest) = self.carry.iter().min_by_key(|(_, c)| c.at).map(|(k, _)| k.clone()) else {
                break;
            };
            tracing::warn!(client_id = short(&oldest), "SSE carry-over store full; evicted the oldest client");
            self.carry.remove(&oldest);
        }
        self.carry.insert(
            client_id.to_string(),
            Carry { at: Instant::now(), session_token: session_token.to_string(), messages },
        );
    }
}

/// The `/events` init response (it carries `clientId`): never carried over, since the next
/// connection sends its own.
fn is_init(message: &JsonRpcMessage) -> bool {
    message.result.as_ref().is_some_and(|r| r.get("clientId").is_some())
}

fn truncate_oldest(client_id: &str, messages: &mut VecDeque<JsonRpcMessage>, max: usize) {
    if messages.len() > max {
        let excess = messages.len() - max;
        messages.drain(..excess);
        tracing::warn!(client_id = short(client_id), dropped = excess, "SSE carry-over too large; dropped the oldest");
    }
}

fn short(id: &str) -> &str {
    &id[..8.min(id.len())]
}

/// Which `/events` connection limit refused a new connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseLimit {
    /// [`MAX_SSE_CONNECTIONS_PER_SESSION`]
    Session,
    /// [`MAX_SSE_CONNECTIONS`]
    Pod,
}

#[derive(Default)]
struct SlotCounts {
    total: usize,
    per_session: HashMap<String, usize>,
}

/// Concurrent `/events` connection counts, per session and per pod.
struct SseSlots {
    per_session: usize,
    total: usize,
    counts: std::sync::Mutex<SlotCounts>,
}

impl SseSlots {
    fn new(per_session: usize, total: usize) -> Self {
        Self { per_session, total, counts: std::sync::Mutex::default() }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SlotCounts> {
        self.counts.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// One counted `/events` connection; the count is released when this is dropped (when the
/// connection's stream ends and unregisters, or when the handler bails out before streaming).
pub struct SseSlot {
    slots: Arc<SseSlots>,
    session_token: String,
}

impl Drop for SseSlot {
    fn drop(&mut self) {
        let mut counts = self.slots.lock();
        counts.total = counts.total.saturating_sub(1);
        if let Some(n) = counts.per_session.get_mut(&self.session_token) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.per_session.remove(&self.session_token);
            }
        }
    }
}

/// Connection hub for managing client connections
#[derive(Clone)]
pub struct ConnectionHub {
    /// All connections: client_id -> connection
    connections: Arc<RwLock<HashMap<String, ClientConnection>>>,
    /// Session to clients mapping (one session can have multiple clients/tabs)
    session_clients: Arc<RwLock<HashMap<String, HashSet<String>>>>,
    next_generation: Arc<AtomicU64>,
    /// SSE delivery state per connection generation, plus the carry-over store. Locked
    /// after (never while awaiting) the async locks above.
    sse: Arc<std::sync::Mutex<SseBook>>,
    /// Concurrent `/events` connection limits.
    slots: Arc<SseSlots>,
}

/// Outcome of flushing a connection's held messages into its channel.
enum Flush {
    /// Nothing is held any more.
    Empty,
    /// Messages are still held (the channel is full, or init has not gone out yet).
    Backlog,
    /// The connection's channel is closed (held messages stay, to be carried over).
    Closed,
}

impl SseConn {
    /// Messages in the channel not yet read by the client (init and droppable ones included).
    fn queued(&self) -> usize {
        self.sender.max_capacity() - self.sender.capacity()
    }

    /// Undroppable messages not yet delivered: queued in the channel (counted whatever they
    /// are, so this never undercounts) plus held. What a disconnect would carry over is never
    /// more than this.
    fn undelivered(&self) -> usize {
        self.queued() + self.held.iter().filter(|m| !is_droppable(m) && !is_init(m)).count()
    }

    /// The client has not read all the messages carried over from its previous connection.
    fn reading_carry(&self) -> bool {
        let read = self.sent.saturating_sub(self.queued());
        self.carried > 0 && read <= self.carried
    }

    /// Put `message` into the channel, counting it (the error hands the message back, as
    /// `mpsc::Sender::try_send` does).
    #[allow(clippy::result_large_err)]
    fn try_send(&mut self, message: JsonRpcMessage) -> Result<(), mpsc::error::TrySendError<JsonRpcMessage>> {
        self.sender.try_send(message)?;
        self.sent += 1;
        Ok(())
    }

    /// Move held messages into the channel while it has room, in order. Until init is sent
    /// everything stays held.
    fn flush(&mut self) -> Flush {
        if self.awaiting_init {
            return Flush::Backlog;
        }
        while let Some(message) = self.held.pop_front() {
            match self.try_send(message) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(message)) => {
                    self.held.push_front(message);
                    return Flush::Backlog;
                }
                Err(mpsc::error::TrySendError::Closed(message)) => {
                    self.held.push_front(message);
                    return Flush::Closed;
                }
            }
        }
        Flush::Empty
    }

    /// Send `message` on this connection (see [`ConnectionHub::send_sse`]) and say what became
    /// of it.
    fn send(&mut self, client_id: &str, message: JsonRpcMessage) -> SseSend {
        let droppable = is_droppable(&message);
        if self.overflowed && droppable {
            return SseSend::Refused;
        }
        let message = match self.flush() {
            Flush::Closed => return SseSend::Refused,
            Flush::Backlog => message,
            Flush::Empty if self.overflowed => message,
            Flush::Empty => match self.try_send(message) {
                Ok(()) => return SseSend::Delivered,
                Err(mpsc::error::TrySendError::Closed(_)) => return SseSend::Refused,
                Err(mpsc::error::TrySendError::Full(message)) => message,
            },
        };
        if droppable {
            if !self.awaiting_init || self.held.len() >= self.carried + MAX_PENDING_PER_CLIENT {
                tracing::debug!(client_id = short(client_id), "SSE client channel full; dropped a droppable message");
                return SseSend::Refused;
            }
            self.held.push_back(message);
            return SseSend::Delivered;
        }
        if self.held.len() >= self.carried + MAX_PENDING_PER_CLIENT {
            // Droppable messages held before init give way to an undroppable one.
            self.held.retain(|m| !is_droppable(m));
        }
        let undelivered = self.undelivered();
        let accept_limit = self.sender.max_capacity() + MAX_PENDING_PER_CLIENT;
        if !self.overflowed && undelivered < accept_limit {
            self.held.push_back(message);
            return SseSend::Delivered;
        }
        let outcome = if undelivered < MAX_CARRY_PER_CLIENT {
            // Never evict a held terminal state or result, nor lose this one: keep it in order;
            // it is delivered when the client catches up, or carried over.
            self.held.push_back(message);
            SseSend::Kept
        } else {
            tracing::warn!(client_id = short(client_id), "SSE client too far behind; an undroppable message was not kept");
            SseSend::Refused
        };
        if !self.overflowed && !self.reading_carry() {
            self.overflowed = true;
            self.close.send_replace(true);
            tracing::warn!(
                client_id = short(client_id),
                "SSE client too far behind; disconnecting it so it reconnects"
            );
        }
        outcome
    }
}

/// What became of a message sent to an SSE connection.
#[derive(Debug, PartialEq, Eq)]
enum SseSend {
    /// In the channel, or held within the accepted bound: reported delivered.
    Delivered,
    /// Not delivered, but held (in order) so it is delivered on catch-up or carried over.
    Kept,
    /// Not delivered and not kept (dropped, closed channel, or past the carry bound).
    Refused,
}

impl ConnectionHub {
    pub fn new() -> Self {
        Self::with_sse_limits(MAX_SSE_CONNECTIONS_PER_SESSION, MAX_SSE_CONNECTIONS)
    }

    /// A hub allowing `per_session` concurrent `/events` connections per session token and
    /// `total` per pod.
    pub fn with_sse_limits(per_session: usize, total: usize) -> Self {
        Self {
            connections: Arc::new(RwLock::new(HashMap::new())),
            session_clients: Arc::new(RwLock::new(HashMap::new())),
            next_generation: Arc::new(AtomicU64::new(1)),
            sse: Arc::default(),
            slots: Arc::new(SseSlots::new(per_session, total)),
        }
    }

    /// Count a new `/events` connection of `session_token`, or say which limit refuses it.
    /// Take the slot before opening the stream and keep it for the stream's life.
    pub fn acquire_sse_slot(&self, session_token: &str) -> Result<SseSlot, SseLimit> {
        let mut counts = self.slots.lock();
        if counts.total >= self.slots.total {
            return Err(SseLimit::Pod);
        }
        let n = counts.per_session.get(session_token).copied().unwrap_or(0);
        if n >= self.slots.per_session {
            return Err(SseLimit::Session);
        }
        counts.total += 1;
        counts.per_session.insert(session_token.to_string(), n + 1);
        Ok(SseSlot { slots: self.slots.clone(), session_token: session_token.to_string() })
    }

    /// Counted `/events` connections: (this session's, the pod's) (tests and diagnostics).
    pub fn sse_slot_counts(&self, session_token: &str) -> (usize, usize) {
        let counts = self.slots.lock();
        (counts.per_session.get(session_token).copied().unwrap_or(0), counts.total)
    }

    fn lock_sse(&self) -> std::sync::MutexGuard<'_, SseBook> {
        self.sse.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Deliver the held messages of `client_id`'s connection `generation` that now fit; called
    /// by the SSE stream as it reads (and on its heartbeat).
    pub fn flush_pending(&self, client_id: &str, generation: u64) {
        let mut book = self.lock_sse();
        if let Some(conn) = book.conns.get_mut(client_id).filter(|c| c.generation == generation) {
            conn.flush();
        }
    }

    /// Did `client_id`'s current connection overflow its held messages? (Its stream has been
    /// told to end; the client reconnects.)
    pub fn is_overflowed(&self, client_id: &str) -> bool {
        self.lock_sse().conns.get(client_id).is_some_and(|c| c.overflowed)
    }

    /// Messages held for `client_id`'s current connection (tests and diagnostics).
    pub fn pending_count(&self, client_id: &str) -> usize {
        self.lock_sse().conns.get(client_id).map_or(0, |c| c.held.len())
    }

    /// Messages carried over for `client_id`'s next connection (tests and diagnostics).
    pub fn carry_count(&self, client_id: &str) -> usize {
        self.lock_sse().carry.get(client_id).map_or(0, |c| c.messages.len())
    }

    /// Send to a bounded SSE channel without waiting. Held messages go first, so order is
    /// kept. Until init is sent every message is held (droppable ones only up to
    /// [`MAX_PENDING_PER_CLIENT`] past the carry-over, and an undroppable message arriving
    /// there drops them). When there is no room in the channel, a droppable message is dropped
    /// (`false`). An undroppable one is held: reported delivered (`true`) while the
    /// connection's undelivered messages number fewer than its channel capacity plus
    /// [`MAX_PENDING_PER_CLIENT`]; past that reported not delivered (`false`, a callback keeps
    /// its request) but still kept, in order, while they number fewer than
    /// [`MAX_CARRY_PER_CLIENT`], so a disconnect carries all of them over. Hitting the limit
    /// ends the connection (the client reconnects and gets everything carried over), except
    /// while the client is still reading what was carried over from its previous connection:
    /// ending it then would only make it start over. Call with the connections lock held, so
    /// an unregister cannot race the hold.
    fn send_sse(&self, client_id: &str, generation: u64, message: JsonRpcMessage) -> bool {
        let mut book = self.lock_sse();
        let Some(conn) = book.conns.get_mut(client_id).filter(|c| c.generation == generation) else {
            return false;
        };
        conn.send(client_id, message) == SseSend::Delivered
    }

    /// Send `first` then `second` on `client_id`'s connection `generation` as one pair, under
    /// one hold of the SSE lock (call with the connections lock held, as [`Self::send_sse`]):
    /// no reconnect, takeover or flush can come between them, and `second` never overtakes
    /// `first`. Delivered (`true`) only if both are. When `first` is not delivered `second`
    /// is not reported delivered either: it is kept right behind `first` when `first` was
    /// kept (and there is room for both within [`MAX_CARRY_PER_CLIENT`]; else neither is
    /// kept), and not kept at all when `first` was not.
    fn send_sse_pair(&self, client_id: &str, generation: u64, first: JsonRpcMessage, second: JsonRpcMessage) -> bool {
        let mut book = self.lock_sse();
        let Some(conn) = book.conns.get_mut(client_id).filter(|c| c.generation == generation) else {
            return false;
        };
        match conn.send(client_id, first) {
            SseSend::Delivered => conn.send(client_id, second) == SseSend::Delivered,
            SseSend::Refused => false,
            SseSend::Kept if is_droppable(&second) => false,
            SseSend::Kept => {
                if conn.undelivered() < MAX_CARRY_PER_CLIENT {
                    conn.held.push_back(second);
                } else {
                    // No room for both: keep neither. `first` is the last held message (just
                    // kept).
                    conn.held.pop_back();
                    tracing::warn!(client_id = short(client_id), "SSE client too far behind; a message pair was not kept");
                }
                false
            }
        }
    }

    /// Register a new SSE connection with a channel of `capacity`, under `requested` client_id
    /// when this session may use it, else under a fresh one (see
    /// [`SseRegistration::client_id`]). A client_id is bound to the session that uses it: one
    /// whose live connection or carried-over messages belong to another session is never
    /// taken over, so that session's connection and messages are left alone.
    ///
    /// Messages sent to the connection are held until [`Self::send_init`]; then come the
    /// messages carried over from this session's previous connection with the client_id,
    /// then the rest. A live connection of the same session with the same client_id is told
    /// to end, and what it has not delivered (still in its channel, then held) moves here
    /// first, in order.
    pub async fn register_sse(&self, requested: Option<String>, session_token: String, capacity: usize) -> SseRegistration {
        // The undelivered bound (see `send_sse`) fits `MAX_CARRY_PER_CLIENT` only up to this.
        let capacity = capacity.clamp(1, SSE_CHANNEL_CAPACITY);
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let (close, closed) = watch::channel(false);
        let (sender, rx) = mpsc::channel(capacity);
        let rx = SseReceiver::new(rx);
        let mut connections = self.connections.write().await;
        let client_id = {
            let mut book = self.lock_sse();
            let claimable = |id: &String| {
                connections.get(id).is_none_or(|c| c.session_token == session_token)
                    && !book.carried_for_other(id, &session_token)
            };
            let client_id = match requested {
                Some(id) if claimable(&id) => id,
                Some(id) => {
                    let fresh = uuid::Uuid::new_v4().to_string();
                    tracing::warn!(
                        requested = short(&id),
                        assigned = short(&fresh),
                        "SSE client_id belongs to another session; assigned a fresh one"
                    );
                    fresh
                }
                None => uuid::Uuid::new_v4().to_string(),
            };
            let mut held = book.take_carry(&client_id, &session_token);
            if let Some(mut old) = book.conns.remove(&client_id) {
                old.close.send_replace(true);
                held.append(&mut old.take_undelivered());
            }
            truncate_oldest(&client_id, &mut held, MAX_CARRY_PER_CLIENT);
            let carried = held.len();
            book.conns.insert(
                client_id.clone(),
                SseConn {
                    generation,
                    session_token: session_token.clone(),
                    sender: sender.clone(),
                    rx: rx.clone(),
                    held,
                    carried,
                    sent: 0,
                    overflowed: false,
                    awaiting_init: true,
                    close,
                },
            );
            client_id
        };
        let connection = ClientConnection {
            client_id: client_id.clone(),
            session_token: session_token.clone(),
            connection: ConnectionType::Sse(sender),
            connected_at: chrono::Utc::now(),
            generation,
        };
        let replaced = connections.insert(client_id.clone(), connection);
        self.add_to_session(&client_id, &session_token, replaced).await;
        drop(connections);

        tracing::info!(
            "SSE connection registered: client_id={}, session={}, generation={}",
            short(&client_id),
            short(&session_token),
            generation
        );
        SseRegistration { client_id, generation, closed, rx }
    }

    /// Send the init message first on connection `generation`, then release what was held.
    pub async fn send_init(&self, client_id: &str, generation: u64, init: JsonRpcMessage) -> bool {
        let mut book = self.lock_sse();
        let Some(conn) = book.conns.get_mut(client_id).filter(|c| c.generation == generation) else {
            return false;
        };
        conn.awaiting_init = false;
        let sent = match conn.try_send(init) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(init)) => {
                conn.held.push_front(init);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        };
        conn.flush();
        sent
    }

    async fn add_to_session(&self, client_id: &str, session_token: &str, replaced: Option<ClientConnection>) {
        let mut session_clients = self.session_clients.write().await;
        if let Some(old) = replaced.filter(|old| old.session_token != session_token) {
            Self::remove_from_session(&mut session_clients, &old.session_token, client_id);
        }
        session_clients.entry(session_token.to_string()).or_default().insert(client_id.to_string());
    }

    fn remove_from_session(session_clients: &mut HashMap<String, HashSet<String>>, session_token: &str, client_id: &str) {
        if let Some(clients) = session_clients.get_mut(session_token) {
            clients.remove(client_id);
            if clients.is_empty() {
                session_clients.remove(session_token);
            }
        }
    }

    /// Register a new WebSocket connection (Phase 2)
    #[allow(dead_code)]
    pub async fn register_ws(&self, client_id: String, session_token: String, sender: WsSender) -> u64 {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let connection = ClientConnection {
            client_id: client_id.clone(),
            session_token: session_token.clone(),
            connection: ConnectionType::WebSocket(sender),
            connected_at: chrono::Utc::now(),
            generation,
        };

        let mut connections = self.connections.write().await;
        {
            let mut book = self.lock_sse();
            if let Some(mut old) = book.conns.remove(&client_id) {
                old.close.send_replace(true);
                let undelivered = old.take_undelivered();
                book.put_carry(&client_id, &old.session_token, undelivered);
            }
        }
        let replaced = connections.insert(client_id.clone(), connection);
        self.add_to_session(&client_id, &session_token, replaced).await;

        tracing::info!(
            "WebSocket connection registered: client_id={}, session={}",
            short(&client_id),
            short(&session_token)
        );
        generation
    }

    /// Unregister connection `generation` of `client_id` (on disconnect); a newer connection
    /// with the same client_id is left alone (it already took everything this one had not
    /// delivered when it took over). What this connection has not delivered (still in its
    /// channel, then held), if undroppable, is carried over to the same session's next
    /// connection with this client_id.
    pub async fn unregister_connection(&self, client_id: &str, generation: u64) {
        let mut connections = self.connections.write().await;
        let current = connections.get(client_id).is_some_and(|c| c.generation == generation);
        {
            let mut book = self.lock_sse();
            if book.conns.get(client_id).is_some_and(|c| c.generation == generation) {
                if let Some(mut conn) = book.conns.remove(client_id) {
                    let undelivered = conn.take_undelivered();
                    book.put_carry(client_id, &conn.session_token, undelivered);
                }
            }
        }
        if !current {
            return;
        }
        if let Some(conn) = connections.remove(client_id) {
            let mut session_clients = self.session_clients.write().await;
            Self::remove_from_session(&mut session_clients, &conn.session_token, client_id);
            tracing::info!(
                "Connection unregistered: client_id={}, session={}, generation={}",
                short(client_id),
                short(&conn.session_token),
                generation
            );
        }
    }

    /// Send message to specific client
    pub async fn send_to_client(&self, client_id: &str, message: JsonRpcMessage) -> anyhow::Result<bool> {
        self.send_checked(client_id, None, message).await
    }

    /// Send a pending request's message to `client_id` only if its connection belongs to
    /// `session_token` (the session that made the request). An empty `session_token` (a
    /// request recorded before sessions were stored) skips the check. A connection of another
    /// session is treated as absent (`false`), so a callback keeps its request.
    pub async fn send_to_client_for_session(&self, client_id: &str, session_token: &str, message: JsonRpcMessage) -> bool {
        let expected = Some(session_token).filter(|t| !t.is_empty());
        self.send_checked(client_id, expected, message).await.unwrap_or(false)
    }

    /// Send a pending request's `first` then `second` (the callback's terminal
    /// `playbook/state` then its `playbook/result`) to `client_id` as one pair, with the session
    /// check of [`Self::send_to_client_for_session`]. Delivered (`true`) only if both are; on
    /// an SSE connection both go to the same connection generation in order (see
    /// [`Self::send_sse_pair`]), so `second` is never delivered ahead of, or without, `first`.
    pub async fn send_pair_to_client_for_session(
        &self,
        client_id: &str,
        session_token: &str,
        first: JsonRpcMessage,
        second: JsonRpcMessage,
    ) -> bool {
        let connections = self.connections.read().await;
        let Some(conn) = connections.get(client_id) else {
            return false;
        };
        if !session_token.is_empty() && session_token != conn.session_token {
            tracing::debug!(
                client_id = short(client_id),
                "client_id is connected by another session; not delivering the request's messages"
            );
            return false;
        }
        match &conn.connection {
            ConnectionType::Sse(_) => self.send_sse_pair(client_id, conn.generation, first, second),
            ConnectionType::WebSocket(sender) => sender.send(first).is_ok() && sender.send(second).is_ok(),
        }
    }

    async fn send_checked(&self, client_id: &str, session_token: Option<&str>, message: JsonRpcMessage) -> anyhow::Result<bool> {
        let connections = self.connections.read().await;
        if let Some(conn) = connections.get(client_id) {
            if session_token.is_some_and(|t| t != conn.session_token) {
                tracing::debug!(
                    client_id = short(client_id),
                    "client_id is connected by another session; not delivering the request's message"
                );
                return Ok(false);
            }
            match &conn.connection {
                ConnectionType::Sse(_) => {
                    if self.send_sse(client_id, conn.generation, message) {
                        tracing::debug!("Message sent to client: {}", short(client_id));
                        return Ok(true);
                    }
                }
                ConnectionType::WebSocket(sender) => {
                    if sender.send(message).is_ok() {
                        tracing::debug!("Message sent to client: {}", short(client_id));
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Send message to all clients of a session
    #[allow(dead_code)]
    pub async fn send_to_session(&self, session_token: &str, message: JsonRpcMessage) -> anyhow::Result<usize> {
        let session_clients = self.session_clients.read().await;
        let clients = match session_clients.get(session_token) {
            Some(c) => c.clone(),
            None => return Ok(0),
        };
        drop(session_clients);

        let mut sent = 0;
        for client_id in clients {
            if self.send_to_client(&client_id, message.clone()).await? {
                sent += 1;
            }
        }
        Ok(sent)
    }

    /// Check if client is connected
    pub async fn is_connected(&self, client_id: &str) -> bool {
        self.connections.read().await.contains_key(client_id)
    }

    /// Get all client_ids for a session
    #[allow(dead_code)]
    pub async fn get_session_clients(&self, session_token: &str) -> Vec<String> {
        self.session_clients
            .read()
            .await
            .get(session_token)
            .map(|c| c.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Get total connection count
    pub async fn connection_count(&self) -> usize {
        self.connections.read().await.len()
    }

    /// Broadcast ping to all connections (for keepalive)
    pub async fn broadcast_ping(&self) {
        let message = JsonRpcMessage::notification("ping", serde_json::json!({}));
        let connections = self.connections.read().await;

        for (client_id, conn) in connections.iter() {
            let result = match &conn.connection {
                ConnectionType::Sse(sender) => {
                    // Skip a connection whose init has not gone out (init must be first) or
                    // that has held messages; a full channel also skips: the client is
                    // behind, not idle. The ping is counted with the connection's sends.
                    let mut book = self.lock_sse();
                    let sent = match book.conns.get_mut(client_id).filter(|c| c.generation == conn.generation) {
                        Some(c) if c.awaiting_init || !c.held.is_empty() => Ok(()),
                        Some(c) => c.try_send(message.clone()),
                        None => sender.try_send(message.clone()),
                    };
                    !matches!(sent, Err(mpsc::error::TrySendError::Closed(_)))
                }
                ConnectionType::WebSocket(sender) => sender.send(message.clone()).is_ok(),
            };
            if !result {
                tracing::debug!("Ping failed for client: {}", short(client_id));
            }
        }
    }
}

impl Default for ConnectionHub {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn state(execution_id: &str, event_type: &str) -> JsonRpcMessage {
        JsonRpcMessage::notification(
            "playbook/state",
            json!({"execution_id": execution_id, "event_type": event_type}),
        )
    }

    fn init() -> JsonRpcMessage {
        JsonRpcMessage::response(json!(1), json!({"init": true}))
    }

    fn event_type(message: &JsonRpcMessage) -> Option<String> {
        message.params.as_ref()?.get("event_type")?.as_str().map(str::to_string)
    }

    fn execution_id(message: &JsonRpcMessage) -> Option<String> {
        message.params.as_ref()?.get("execution_id")?.as_str().map(str::to_string)
    }

    fn result(execution_id: &str) -> JsonRpcMessage {
        JsonRpcMessage::notification("playbook/result", json!({"executionId": execution_id}))
    }

    /// Register `client` for `session` and send its init; the init is consumed from the channel.
    async fn connect_as(hub: &ConnectionHub, client: &str, session: &str, capacity: usize) -> SseRegistration {
        let reg = hub.register_sse(Some(client.into()), session.into(), capacity).await;
        assert!(hub.send_init(&reg.client_id, reg.generation, init()).await);
        assert_eq!(reg.rx.recv().await.unwrap().id, Some(json!(1)), "init goes first");
        hub.flush_pending(&reg.client_id, reg.generation);
        reg
    }

    async fn connect(hub: &ConnectionHub, capacity: usize) -> SseRegistration {
        connect_as(hub, "client-1", "session", capacity).await
    }

    async fn hub_with_client(capacity: usize) -> (ConnectionHub, SseRegistration) {
        let hub = ConnectionHub::new();
        let reg = connect(&hub, capacity).await;
        (hub, reg)
    }

    /// Fill a capacity-1 channel with `first`, then hold `n` terminals.
    async fn fill_with(hub: &ConnectionHub, first: JsonRpcMessage, n: usize) {
        assert!(hub.send_to_client("client-1", first).await.unwrap());
        for i in 0..n {
            assert!(hub.send_to_client("client-1", state(&i.to_string(), "playbook.completed")).await.unwrap());
        }
    }

    /// Fill a capacity-1 channel with progress, then hold `n` terminals.
    async fn fill(hub: &ConnectionHub, n: usize) {
        fill_with(hub, state("p", "step.exit"), n).await;
    }

    /// Everything queued on `rx` now: "init", or the execution id.
    fn queued(rx: &SseReceiver) -> Vec<String> {
        let mut got = Vec::new();
        while let Ok(m) = rx.try_recv() {
            got.push(if is_init(&m) || m.id.is_some() {
                "init".into()
            } else {
                execution_id(&m).or_else(|| m.params.as_ref()?.get("executionId")?.as_str().map(str::to_string)).unwrap()
            });
        }
        got
    }

    #[test]
    fn terminal_states_and_results_are_not_droppable() {
        assert!(is_droppable(&state("1", "step.exit")));
        assert!(is_droppable(&JsonRpcMessage::notification("ping", json!({}))));
        assert!(is_droppable(&JsonRpcMessage::notification("playbook/progress", json!({}))));
        for t in ["playbook.completed", "playbook_failed", "playbook.cancelled"] {
            assert!(!is_droppable(&state("1", t)), "{t}");
        }
        assert!(!is_droppable(&JsonRpcMessage::notification("playbook/result", json!({}))));
        assert!(!is_droppable(&JsonRpcMessage::response(json!(1), json!({}))));
    }

    /// A full channel drops progress but holds a terminal, which is delivered, in order, once
    /// the client reads.
    #[tokio::test]
    async fn a_full_channel_drops_progress_and_holds_terminals() {
        let (hub, reg) = hub_with_client(2).await;
        let (rx, generation) = (&reg.rx, reg.generation);
        assert!(hub.send_to_client("client-1", state("1", "step.exit")).await.unwrap());
        assert!(hub.send_to_client("client-1", state("1", "step.exit")).await.unwrap());
        assert!(!hub.send_to_client("client-1", state("1", "step.exit")).await.unwrap(), "dropped");
        assert!(hub.send_to_client("client-1", state("1", "playbook.completed")).await.unwrap());
        assert_eq!(hub.pending_count("client-1"), 1);
        // With a backlog, later progress is dropped and later terminals queue behind it.
        assert!(!hub.send_to_client("client-1", state("2", "step.exit")).await.unwrap());
        assert!(hub.send_to_client("client-1", state("2", "playbook.failed")).await.unwrap());
        assert_eq!(hub.pending_count("client-1"), 2);

        let mut got = Vec::new();
        while got.len() < 4 {
            let message = rx.recv().await.unwrap();
            got.push(event_type(&message).unwrap());
            hub.flush_pending("client-1", generation);
        }
        assert_eq!(got, ["step.exit", "step.exit", "playbook.completed", "playbook.failed"]);
        assert_eq!(hub.pending_count("client-1"), 0);
    }

    /// Overflow signals the stream to end at once, reports the overflowing message (and any
    /// later one) not delivered, evicts nothing already held, and keeps the overflowing
    /// message and later undroppable ones (bounded, so all fit the carry-over); later
    /// droppable ones are dropped.
    #[tokio::test]
    async fn overflow_ends_the_connection_and_keeps_held_messages() {
        let hub = ConnectionHub::new();
        let mut reg = connect(&hub, 1).await;
        fill(&hub, MAX_PENDING_PER_CLIENT).await;
        assert!(!*reg.closed.borrow());
        assert!(!hub.send_to_client("client-1", state("x", "playbook.completed")).await.unwrap(),
            "the overflowing message is not delivered");
        tokio::time::timeout(Duration::from_secs(1), reg.closed.wait_for(|c| *c))
            .await
            .expect("the stream is told to end promptly")
            .unwrap();
        assert!(hub.is_overflowed("client-1"));
        assert_eq!(hub.pending_count("client-1"), MAX_PENDING_PER_CLIENT + 1, "nothing evicted, x kept");
        assert!(!hub.send_to_client("client-1", result("y")).await.unwrap());
        assert_eq!(hub.pending_count("client-1"), MAX_PENDING_PER_CLIENT + 2, "y kept too");
        assert!(!hub.send_to_client("client-1", state("p", "step.exit")).await.unwrap());
        assert_eq!(hub.pending_count("client-1"), MAX_PENDING_PER_CLIENT + 2, "droppable not kept");
        for i in 0..MAX_CARRY_PER_CLIENT {
            assert!(!hub.send_to_client("client-1", result(&format!("k{i}"))).await.unwrap());
        }
        // The channel's one message counts too: channel + held never pass the carry-over cap.
        assert_eq!(hub.pending_count("client-1"), MAX_CARRY_PER_CLIENT - 1, "bounded");
        reg.rx.close();
        hub.unregister_connection("client-1", reg.generation).await;
        assert_eq!(hub.carry_count("client-1"), MAX_CARRY_PER_CLIENT - 1, "everything kept is carried over");
    }

    /// A playbook/result right after the message that overflowed (e.g. the callback's
    /// synthetic terminal state) is kept and survives the reconnect, in order.
    #[tokio::test]
    async fn a_result_after_the_overflowing_state_survives_reconnect() {
        let hub = ConnectionHub::new();
        let reg = connect(&hub, 1).await;
        fill(&hub, MAX_PENDING_PER_CLIENT).await;
        assert!(!hub.send_to_client("client-1", state("e", "playbook.completed")).await.unwrap());
        assert!(!hub.send_to_client("client-1", result("e")).await.unwrap());
        reg.rx.close();
        hub.unregister_connection("client-1", reg.generation).await;

        let back = connect(&hub, SSE_CHANNEL_CAPACITY).await;
        let mut want: Vec<String> = (0..MAX_PENDING_PER_CLIENT).map(|i| i.to_string()).collect();
        want.extend(["e".to_string(), "e".to_string()]);
        let got: Vec<_> = std::iter::from_fn(|| back.rx.try_recv().ok()).collect();
        assert_eq!(got.last().unwrap().method.as_deref(), Some("playbook/result"));
        let ids: Vec<_> = got
            .iter()
            .map(|m| execution_id(m).or_else(|| m.params.as_ref()?.get("executionId")?.as_str().map(str::to_string)).unwrap())
            .collect();
        assert_eq!(ids, want);
    }

    /// Read everything from `reg` (flushing held messages in as it goes) until `n` messages
    /// arrived; returns their execution ids.
    async fn read_n(hub: &ConnectionHub, reg: &SseRegistration, n: usize) -> Vec<String> {
        let mut got = Vec::new();
        while got.len() < n {
            let m = tokio::time::timeout(Duration::from_secs(1), reg.rx.recv()).await.unwrap().unwrap();
            got.push(execution_id(&m).or_else(|| m.params.as_ref()?.get("executionId")?.as_str().map(str::to_string)).unwrap());
            hub.flush_pending(&reg.client_id, reg.generation);
        }
        got
    }

    /// Send `prefix0`, `prefix1`, ... until `n` were sent; returns how many were reported
    /// delivered.
    async fn send_n(hub: &ConnectionHub, prefix: &str, n: usize) -> usize {
        let mut delivered = 0;
        for i in 0..n {
            if hub.send_to_client("client-1", state(&format!("{prefix}{i}"), "playbook.completed")).await.unwrap() {
                delivered += 1;
            }
        }
        delivered
    }

    /// A reconnect with a large carry-over does not enlarge what later connections accept:
    /// once the carry-over has been read, channel + held messages are bounded as on any
    /// connection, so a second disconnect carries over everything accepted (and kept) and
    /// drops nothing.
    #[tokio::test]
    async fn a_large_carry_over_does_not_raise_the_bound() {
        let hub = ConnectionHub::new();
        let reg = connect(&hub, SSE_CHANNEL_CAPACITY).await;
        let accepted = send_n(&hub, "a", MAX_CARRY_PER_CLIENT + 10).await;
        assert_eq!(accepted, SSE_CHANNEL_CAPACITY + MAX_PENDING_PER_CLIENT);
        reg.rx.close();
        hub.unregister_connection("client-1", reg.generation).await;
        assert_eq!(hub.carry_count("client-1"), MAX_CARRY_PER_CLIENT, "accepted and kept");

        let mut reg = connect(&hub, SSE_CHANNEL_CAPACITY).await;
        // Behind a full carry-over there is no room, but the connection does not end: the
        // client is reading what was carried over.
        assert!(!hub.send_to_client("client-1", state("late", "playbook.completed")).await.unwrap());
        assert!(!*reg.closed.borrow() && !hub.is_overflowed("client-1"));
        let want: Vec<String> = (0..MAX_CARRY_PER_CLIENT).map(|i| format!("a{i}")).collect();
        assert_eq!(read_n(&hub, &reg, MAX_CARRY_PER_CLIENT).await, want);
        assert!(reg.rx.try_recv().is_err(), "the unkept message is not delivered");

        // Carry-over read: the bound is the ordinary one again.
        let accepted = send_n(&hub, "b", 2 * MAX_CARRY_PER_CLIENT).await;
        assert_eq!(accepted, SSE_CHANNEL_CAPACITY + MAX_PENDING_PER_CLIENT, "no more accepted than can be carried");
        reg.closed.wait_for(|c| *c).await.unwrap();
        reg.rx.close();
        hub.unregister_connection("client-1", reg.generation).await;
        assert_eq!(hub.carry_count("client-1"), MAX_CARRY_PER_CLIENT);

        let reg = connect(&hub, SSE_CHANNEL_CAPACITY).await;
        let want: Vec<String> = (0..MAX_CARRY_PER_CLIENT).map(|i| format!("b{i}")).collect();
        assert_eq!(read_n(&hub, &reg, MAX_CARRY_PER_CLIENT).await, want, "nothing lost, in order");
    }

    /// A message arriving while the client still reads a carry-over past the bound is kept
    /// (reported not delivered) without ending the connection, and delivered after the
    /// carry-over.
    #[tokio::test]
    async fn a_message_behind_a_carry_over_is_kept_without_ending_the_connection() {
        let hub = ConnectionHub::new();
        let reg = connect(&hub, 1).await;
        fill_with(&hub, state("left", "playbook.failed"), MAX_PENDING_PER_CLIENT).await;
        assert!(!hub.send_to_client("client-1", state("x", "playbook.completed")).await.unwrap());
        reg.rx.close();
        hub.unregister_connection("client-1", reg.generation).await;

        let reg = connect(&hub, 1).await;
        assert!(!hub.send_to_client("client-1", result("n")).await.unwrap(), "no room yet");
        assert!(!*reg.closed.borrow() && !hub.is_overflowed("client-1"), "the connection stays");
        let mut want = vec!["left".to_string()];
        want.extend((0..MAX_PENDING_PER_CLIENT).map(|i| i.to_string()));
        want.extend(["x".to_string(), "n".to_string()]);
        assert_eq!(read_n(&hub, &reg, want.len()).await, want);
        assert!(hub.send_to_client("client-1", result("m")).await.unwrap());
        assert_eq!(queued(&reg.rx), ["m"]);
    }

    /// The held (and channel-leftover) messages of an overflowed connection are delivered,
    /// in order and right after init, when the client reconnects with the same client_id; the
    /// new connection is not overflowed.
    #[tokio::test]
    async fn held_messages_survive_overflow_and_reconnect() {
        let hub = ConnectionHub::new();
        let reg = connect(&hub, 1).await;
        fill_with(&hub, state("left", "playbook.failed"), MAX_PENDING_PER_CLIENT).await;
        assert!(!hub.send_to_client("client-1", state("x", "playbook.completed")).await.unwrap());
        // The stream ends: its channel is closed, and the hub takes what is still queued.
        reg.rx.close();
        hub.unregister_connection("client-1", reg.generation).await;
        assert!(!hub.is_connected("client-1").await);
        assert_eq!(hub.carry_count("client-1"), MAX_PENDING_PER_CLIENT + 2, "channel leftover + held + x");

        let reg = hub.register_sse(Some("client-1".into()), "session".into(), SSE_CHANNEL_CAPACITY).await;
        assert_eq!(reg.client_id, "client-1");
        assert_eq!(hub.carry_count("client-1"), 0);
        assert!(!hub.is_overflowed("client-1"), "a reconnect is not overflowed");
        // Sent before init: held behind the carry-over.
        assert!(hub.send_to_client("client-1", state("new", "playbook.completed")).await.unwrap());
        assert!(reg.rx.try_recv().is_err(), "nothing before init");
        assert!(hub.send_init("client-1", reg.generation, init()).await);

        let mut want = vec!["init".to_string(), "left".to_string()];
        want.extend((0..MAX_PENDING_PER_CLIENT).map(|i| i.to_string()));
        want.push("x".into());
        want.push("new".into());
        assert_eq!(queued(&reg.rx), want);
        assert!(hub.send_to_client("client-1", state("z", "playbook.completed")).await.unwrap());
    }

    /// A reconnect with the same client_id while the old connection is live ends the old one
    /// and takes what it had not delivered at that moment (channel first, then held); the old
    /// connection's late cleanup leaves the new one alone and delivers nothing twice.
    #[tokio::test]
    async fn a_stale_generation_never_removes_a_newer_connection() {
        let hub = ConnectionHub::new();
        let mut old = connect(&hub, 1).await;
        fill_with(&hub, state("left", "playbook.failed"), 2).await;

        let new = hub.register_sse(Some("client-1".into()), "session".into(), SSE_CHANNEL_CAPACITY).await;
        assert_eq!(new.client_id, "client-1");
        assert_ne!(new.generation, old.generation);
        old.closed.wait_for(|c| *c).await.unwrap();
        assert!(old.rx.try_recv().is_err(), "the old channel was drained at takeover");
        assert!(hub.send_init("client-1", new.generation, init()).await);

        // The old stream's deferred cleanup runs late.
        old.rx.close();
        hub.unregister_connection("client-1", old.generation).await;
        assert!(hub.is_connected("client-1").await, "newer connection kept");
        assert_eq!(hub.get_session_clients("session").await, ["client-1"]);
        assert_eq!(hub.carry_count("client-1"), 0);
        assert!(hub.send_to_client("client-1", state("after", "playbook.completed")).await.unwrap());

        assert_eq!(queued(&new.rx), ["init", "left", "0", "1", "after"]);

        hub.unregister_connection("client-1", new.generation).await;
        assert!(!hub.is_connected("client-1").await);
        assert!(hub.get_session_clients("session").await.is_empty());
    }

    /// Takeover keeps the SPA's order: a terminal state still queued in the old channel
    /// arrives before the result that was held behind it, then anything sent during the new
    /// connection's handshake; nothing reaches the old connection afterwards.
    #[tokio::test]
    async fn takeover_delivers_queued_state_before_held_result() {
        let hub = ConnectionHub::new();
        let old = connect(&hub, 1).await;
        assert!(hub.send_to_client("client-1", state("e1", "playbook.completed")).await.unwrap());
        assert!(hub.send_to_client("client-1", result("e1")).await.unwrap());
        assert_eq!(hub.pending_count("client-1"), 1, "the result is held behind the queued state");

        let new = hub.register_sse(Some("client-1".into()), "session".into(), SSE_CHANNEL_CAPACITY).await;
        assert!(hub.send_to_client("client-1", result("e2")).await.unwrap());
        assert!(new.rx.try_recv().is_err(), "nothing before init");
        assert!(hub.send_init("client-1", new.generation, init()).await);

        let got: Vec<_> = std::iter::from_fn(|| new.rx.try_recv().ok()).collect();
        let kinds: Vec<_> = got.iter().map(|m| m.method.clone().unwrap_or_else(|| "init".into())).collect();
        assert_eq!(kinds, ["init", "playbook/state", "playbook/result", "playbook/result"]);
        assert_eq!(event_type(&got[1]).as_deref(), Some("playbook.completed"));
        assert_eq!(got[2].params.as_ref().unwrap()["executionId"], "e1");
        assert_eq!(got[3].params.as_ref().unwrap()["executionId"], "e2");

        assert!(old.rx.try_recv().is_err(), "nothing left for the old connection");
        hub.unregister_connection("client-1", old.generation).await;
        assert!(new.rx.try_recv().is_err(), "the old cleanup re-delivers nothing");
        assert_eq!(hub.carry_count("client-1"), 0);
    }

    /// Until init is sent, everything is held, even with nothing carried over.
    #[tokio::test]
    async fn everything_is_held_until_init() {
        let hub = ConnectionHub::new();
        let reg = hub.register_sse(None, "session".into(), SSE_CHANNEL_CAPACITY).await;
        let id = reg.client_id.clone();
        assert!(hub.send_to_client(&id, state("a", "step.exit")).await.unwrap());
        assert!(hub.send_to_client(&id, state("b", "playbook.completed")).await.unwrap());
        hub.broadcast_ping().await;
        assert!(reg.rx.try_recv().is_err(), "nothing before init");
        assert!(hub.send_init(&id, reg.generation, init()).await);
        assert_eq!(queued(&reg.rx), ["init", "a", "b"]);
    }

    /// Another session asking for a live client_id gets a fresh one and none of its
    /// messages; the owner's connection and held messages are untouched.
    #[tokio::test]
    async fn another_session_cannot_take_over_a_live_client_id() {
        let hub = ConnectionHub::new();
        let victim = connect(&hub, 1).await;
        fill_with(&hub, state("v0", "playbook.completed"), 1).await;

        let other = connect_as(&hub, "client-1", "other", SSE_CHANNEL_CAPACITY).await;
        assert_ne!(other.client_id, "client-1", "a fresh client_id");
        assert!(other.rx.try_recv().is_err(), "none of the victim's messages");
        assert!(!*victim.closed.borrow(), "the victim's stream is not ended");
        assert_eq!(hub.pending_count("client-1"), 1, "the victim's held message stays");
        assert_eq!(hub.get_session_clients("session").await, ["client-1"]);
        assert_eq!(hub.get_session_clients("other").await, std::slice::from_ref(&other.client_id));

        assert!(hub.send_to_client("client-1", state("v1", "playbook.completed")).await.unwrap());
        let mut got = Vec::new();
        while got.len() < 3 {
            got.push(execution_id(&victim.rx.recv().await.unwrap()).unwrap());
            hub.flush_pending("client-1", victim.generation);
        }
        assert_eq!(got, ["v0", "0", "v1"]);
        assert!(other.rx.try_recv().is_err());
    }

    /// Another session reconnecting with a disconnected client_id gets a fresh one, not its
    /// carry-over, which stays for the owner's reconnection.
    #[tokio::test]
    async fn another_session_does_not_get_carry_over() {
        let hub = ConnectionHub::new();
        let victim = connect(&hub, 1).await;
        assert!(hub.send_to_client("client-1", state("v", "playbook.completed")).await.unwrap());
        victim.rx.close();
        hub.unregister_connection("client-1", victim.generation).await;
        assert_eq!(hub.carry_count("client-1"), 1);

        let other = connect_as(&hub, "client-1", "other", SSE_CHANNEL_CAPACITY).await;
        assert_ne!(other.client_id, "client-1");
        assert!(other.rx.try_recv().is_err(), "no carry-over for another session");
        assert_eq!(hub.carry_count("client-1"), 1, "left for the owner");

        let back = hub.register_sse(Some("client-1".into()), "session".into(), SSE_CHANNEL_CAPACITY).await;
        assert_eq!(back.client_id, "client-1");
        assert!(hub.send_init("client-1", back.generation, init()).await);
        assert_eq!(queued(&back.rx), ["init", "v"]);
    }

    /// Unregister without anything undelivered leaves no carry-over; a closed channel
    /// reports not delivered.
    #[tokio::test]
    async fn clean_unregister_and_closed_channels() {
        let (hub, reg) = hub_with_client(1).await;
        hub.unregister_connection("client-1", reg.generation).await;
        assert_eq!(hub.carry_count("client-1"), 0);
        assert!(!hub.send_to_client("client-1", state("1", "playbook.completed")).await.unwrap());

        let (hub, reg) = hub_with_client(1).await;
        reg.rx.close();
        assert!(!hub.send_to_client("client-1", state("1", "playbook.completed")).await.unwrap());
        assert_eq!(hub.pending_count("client-1"), 0);
    }

    /// The carry-over store is bounded per client and in client count, and expires.
    #[test]
    fn carry_over_store_is_bounded_and_expires() {
        let mut book = SseBook::default();
        let many: VecDeque<_> = (0..MAX_CARRY_PER_CLIENT + 5).map(|i| state(&i.to_string(), "playbook.completed")).collect();
        book.put_carry("big", "s", many);
        assert!(book.take_carry("big", "other").is_empty(), "only the storing session takes it");
        let kept = book.take_carry("big", "s");
        assert_eq!(kept.len(), MAX_CARRY_PER_CLIENT);
        assert_eq!(execution_id(&kept[0]).unwrap(), "5", "the oldest are dropped");

        for i in 0..MAX_CARRY_CLIENTS + 3 {
            book.put_carry(&format!("c{i}"), "s", VecDeque::from([state("1", "playbook.completed")]));
        }
        assert_eq!(book.carry.len(), MAX_CARRY_CLIENTS);
        assert!(!book.carry.contains_key("c0"), "the oldest client is evicted");
        assert!(book.carry.contains_key(&format!("c{}", MAX_CARRY_CLIENTS + 2)));

        book.carry.get_mut("c10").unwrap().at = Instant::now() - CARRY_TTL - Duration::from_secs(1);
        assert!(book.take_carry("c10", "s").is_empty(), "expired");
        book.carry.get_mut("c11").unwrap().at = Instant::now() - CARRY_TTL - Duration::from_secs(1);
        book.put_carry("fresh", "s", VecDeque::from([state("1", "playbook.completed")]));
        assert!(!book.carry.contains_key("c11"), "expired entries are pruned on insert");
    }

    /// The overflowing message is carried over, after everything before it, when the same
    /// session takes over the client_id while the overflowed connection is still live.
    #[tokio::test]
    async fn the_overflowing_message_survives_a_takeover() {
        let hub = ConnectionHub::new();
        let _old = connect(&hub, 1).await;
        fill_with(&hub, state("left", "playbook.failed"), MAX_PENDING_PER_CLIENT).await;
        assert!(!hub.send_to_client("client-1", result("x")).await.unwrap(), "reported not delivered");

        let new = hub.register_sse(Some("client-1".into()), "session".into(), SSE_CHANNEL_CAPACITY).await;
        assert_eq!(new.client_id, "client-1");
        assert!(hub.send_init("client-1", new.generation, init()).await);
        let mut want = vec!["init".to_string(), "left".to_string()];
        want.extend((0..MAX_PENDING_PER_CLIENT).map(|i| i.to_string()));
        want.push("x".into());
        assert_eq!(queued(&new.rx), want);
    }

    /// Before init, droppable messages never push a connection over its hold cap: an
    /// undroppable message arriving at the cap drops the held droppable ones instead.
    #[tokio::test]
    async fn droppable_messages_before_init_do_not_overflow() {
        let hub = ConnectionHub::new();
        let reg = hub.register_sse(None, "session".into(), SSE_CHANNEL_CAPACITY).await;
        let id = reg.client_id.clone();
        for i in 0..MAX_PENDING_PER_CLIENT {
            assert!(hub.send_to_client(&id, state(&format!("p{i}"), "step.exit")).await.unwrap());
        }
        assert!(!hub.send_to_client(&id, state("extra", "step.exit")).await.unwrap(), "droppable at the cap");
        assert!(hub.send_to_client(&id, state("t", "playbook.completed")).await.unwrap());
        assert!(!hub.is_overflowed(&id));
        assert!(hub.send_init(&id, reg.generation, init()).await);
        assert_eq!(queued(&reg.rx), ["init", "t"]);
    }

    /// A pending request's message reaches the client_id only on a connection of the session
    /// that made the request; an empty recorded session (legacy record) skips the check.
    #[tokio::test]
    async fn delivery_for_a_session_skips_another_sessions_connection() {
        let hub = ConnectionHub::new();
        let reg = connect_as(&hub, "client-1", "thief", SSE_CHANNEL_CAPACITY).await;
        assert!(!hub.send_to_client_for_session("client-1", "victim", result("e1")).await, "treated as absent");
        assert!(reg.rx.try_recv().is_err(), "nothing reaches the other session");
        assert!(hub.send_to_client_for_session("client-1", "thief", result("e2")).await);
        assert!(hub.send_to_client_for_session("client-1", "", result("e3")).await, "legacy record");
        assert_eq!(queued(&reg.rx), ["e2", "e3"]);
        assert!(!hub.send_to_client_for_session("nobody", "thief", result("e4")).await);
    }

    async fn pair(hub: &ConnectionHub, id: &str) -> bool {
        hub.send_pair_to_client_for_session("client-1", "session", state(id, "playbook.completed"), result(id)).await
    }

    /// A pair both delivered reports `true`, state then result.
    #[tokio::test]
    async fn a_delivered_pair_goes_in_order() {
        let (hub, reg) = hub_with_client(SSE_CHANNEL_CAPACITY).await;
        assert!(pair(&hub, "e").await);
        let got: Vec<_> = std::iter::from_fn(|| reg.rx.try_recv().ok()).collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].method.as_deref(), Some("playbook/state"));
        assert_eq!(got[1].method.as_deref(), Some("playbook/result"));
        assert!(!hub.send_pair_to_client_for_session("client-1", "other", state("o", "playbook.completed"), result("o")).await,
            "another session's connection counts as absent");
        assert!(reg.rx.try_recv().is_err());
    }

    /// A pair whose state is kept but not delivered (it overflows) is not delivered; its result
    /// is kept right behind the state and both are carried over, in order.
    #[tokio::test]
    async fn a_pair_whose_state_is_kept_keeps_the_result_behind_it() {
        let hub = ConnectionHub::new();
        let reg = connect(&hub, 1).await;
        fill(&hub, MAX_PENDING_PER_CLIENT).await;
        assert!(!pair(&hub, "e").await);
        assert!(hub.is_overflowed("client-1"));
        assert_eq!(hub.pending_count("client-1"), MAX_PENDING_PER_CLIENT + 2);
        reg.rx.close();
        hub.unregister_connection("client-1", reg.generation).await;

        let back = connect(&hub, SSE_CHANNEL_CAPACITY).await;
        let got: Vec<_> = std::iter::from_fn(|| back.rx.try_recv().ok()).collect();
        let n = got.len();
        assert_eq!(n, MAX_PENDING_PER_CLIENT + 2);
        assert_eq!(got[n - 2].method.as_deref(), Some("playbook/state"));
        assert_eq!(execution_id(&got[n - 2]).as_deref(), Some("e"));
        assert_eq!(got[n - 1].method.as_deref(), Some("playbook/result"));
    }

    /// Fill a capacity-1 connection until its undelivered messages number `MAX_CARRY_PER_CLIENT
    /// - room` (overflowing it on the way).
    async fn fill_to_room(hub: &ConnectionHub, room: usize) {
        fill(hub, MAX_PENDING_PER_CLIENT).await;
        // Channel 1 + held.
        while 1 + hub.pending_count("client-1") < MAX_CARRY_PER_CLIENT - room {
            assert!(!hub.send_to_client("client-1", result("k")).await.unwrap());
        }
        assert_eq!(1 + hub.pending_count("client-1"), MAX_CARRY_PER_CLIENT - room);
    }

    /// A pair whose state is refused (the carry bound is reached) is not delivered and its
    /// result is not kept either; with room for the state only, neither is kept.
    #[tokio::test]
    async fn a_pair_without_room_keeps_neither() {
        for room in [0, 1] {
            let hub = ConnectionHub::new();
            let reg = connect(&hub, 1).await;
            fill_to_room(&hub, room).await;
            let before = hub.pending_count("client-1");
            assert!(!pair(&hub, "e").await, "room {room}");
            assert_eq!(hub.pending_count("client-1"), before, "room {room}: neither kept");
            reg.rx.close();
            hub.unregister_connection("client-1", reg.generation).await;
            let back = connect(&hub, SSE_CHANNEL_CAPACITY).await;
            let got = queued(&back.rx);
            assert!(!got.contains(&"e".to_string()), "room {room}: {got:?}");
        }
        // With room for both, both are kept.
        let hub = ConnectionHub::new();
        let _reg = connect(&hub, 1).await;
        fill_to_room(&hub, 2).await;
        let before = hub.pending_count("client-1");
        assert!(!pair(&hub, "e").await);
        assert_eq!(hub.pending_count("client-1"), before + 2);
    }

    /// A pair whose state is delivered (accepted) but whose result overflows reports not
    /// delivered; the result is kept behind the state, as a single send would.
    #[tokio::test]
    async fn a_pair_whose_result_overflows_is_not_delivered() {
        let hub = ConnectionHub::new();
        let _reg = connect(&hub, 1).await;
        fill(&hub, MAX_PENDING_PER_CLIENT - 1).await;
        assert!(!pair(&hub, "e").await);
        assert!(hub.is_overflowed("client-1"));
        assert_eq!(hub.pending_count("client-1"), MAX_PENDING_PER_CLIENT + 1, "state and result held");
    }

    /// `/events` connections are limited per session and per pod; dropping a slot frees it.
    #[test]
    fn sse_slots_are_limited_per_session_and_pod() {
        let hub = ConnectionHub::with_sse_limits(2, 3);
        let a1 = hub.acquire_sse_slot("a").unwrap();
        let a2 = hub.acquire_sse_slot("a").unwrap();
        assert_eq!(hub.acquire_sse_slot("a").err(), Some(SseLimit::Session));
        let b1 = hub.acquire_sse_slot("b").unwrap();
        assert_eq!(hub.acquire_sse_slot("c").err(), Some(SseLimit::Pod));
        assert_eq!(hub.sse_slot_counts("a"), (2, 3));
        drop(a1);
        assert_eq!(hub.sse_slot_counts("a"), (1, 2));
        let a3 = hub.acquire_sse_slot("a").unwrap();
        drop((a2, a3, b1));
        assert_eq!(hub.sse_slot_counts("a"), (0, 0));
        assert!(hub.slots.lock().per_session.is_empty(), "no entries left behind");

        let hub = ConnectionHub::new();
        let slots: Vec<_> = (0..MAX_SSE_CONNECTIONS_PER_SESSION).map(|_| hub.acquire_sse_slot("s").unwrap()).collect();
        assert_eq!(hub.acquire_sse_slot("s").err(), Some(SseLimit::Session));
        assert!(hub.acquire_sse_slot("t").is_ok());
        drop(slots);
    }

    /// A ping to a full channel is skipped, not queued.
    #[tokio::test]
    async fn broadcast_ping_skips_a_full_channel() {
        let (hub, reg) = hub_with_client(1).await;
        hub.send_to_client("client-1", state("1", "step.exit")).await.unwrap();
        hub.broadcast_ping().await;
        assert_eq!(hub.pending_count("client-1"), 0);
        assert_eq!(event_type(&reg.rx.recv().await.unwrap()).as_deref(), Some("step.exit"));
        assert!(reg.rx.try_recv().is_err());
    }
}
