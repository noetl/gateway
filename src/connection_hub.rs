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

/// Messages buffered per `/events` SSE client. Past this, droppable messages (progress,
/// non-terminal `playbook/state`, `ping`) are dropped; others are held per connection (see
/// [`MAX_PENDING_PER_CLIENT`]) and flushed as the client reads.
pub const SSE_CHANNEL_CAPACITY: usize = 256;
/// New undroppable messages (terminal `playbook/state`, `playbook/result`, responses) held per
/// SSE connection while its channel is full. Past this, the connection is told to end (held
/// messages are kept and carried over to the client's reconnection) and the message that
/// overflowed is reported not delivered.
pub const MAX_PENDING_PER_CLIENT: usize = 16;
/// Most undelivered messages carried over per client_id between connections; past this the
/// oldest are dropped (only a client that never reads gets here).
pub const MAX_CARRY_PER_CLIENT: usize = SSE_CHANNEL_CAPACITY + MAX_PENDING_PER_CLIENT;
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

/// What an SSE stream needs from its registration.
pub struct SseRegistration {
    pub generation: u64,
    /// Turns `true` (or closes) when this connection must end: its held messages overflowed,
    /// or a newer connection took over its client_id.
    pub closed: watch::Receiver<bool>,
}

/// Per-connection delivery state of one SSE connection generation.
struct SseConn {
    generation: u64,
    /// Undroppable messages waiting for room in the channel, in order.
    held: VecDeque<JsonRpcMessage>,
    /// Hold limit: [`MAX_PENDING_PER_CLIENT`] plus whatever was carried over into `held`.
    cap: usize,
    /// The held limit was hit; sends report not delivered and the stream is ending.
    overflowed: bool,
    /// Until the init message is sent, everything is held so init goes out first.
    awaiting_init: bool,
    close: watch::Sender<bool>,
}

/// Undelivered messages of a client's ended connection, waiting for it to reconnect.
struct Carry {
    at: Instant,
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
    fn take_carry(&mut self, client_id: &str) -> VecDeque<JsonRpcMessage> {
        match self.carry.remove(client_id) {
            Some(c) if c.at.elapsed() < CARRY_TTL => c.messages,
            _ => VecDeque::new(),
        }
    }

    fn put_carry(&mut self, client_id: &str, mut messages: VecDeque<JsonRpcMessage>) {
        if let Some(mut older) = self.carry.remove(client_id).filter(|c| c.at.elapsed() < CARRY_TTL) {
            older.messages.append(&mut messages);
            messages = older.messages;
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
        self.carry.insert(client_id.to_string(), Carry { at: Instant::now(), messages });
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
    /// Move held messages into `sender` while it has room, in order.
    fn flush(&mut self, sender: &SseSender) -> Flush {
        if self.awaiting_init {
            return if self.held.is_empty() { Flush::Empty } else { Flush::Backlog };
        }
        while let Some(message) = self.held.pop_front() {
            match sender.try_send(message) {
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
}

impl ConnectionHub {
    pub fn new() -> Self {
        Self {
            connections: Arc::new(RwLock::new(HashMap::new())),
            session_clients: Arc::new(RwLock::new(HashMap::new())),
            next_generation: Arc::new(AtomicU64::new(1)),
            sse: Arc::default(),
        }
    }

    fn lock_sse(&self) -> std::sync::MutexGuard<'_, SseBook> {
        self.sse.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Deliver the held messages of `client_id`'s connection `generation` that now fit; called
    /// by the SSE stream as it reads (and on its heartbeat).
    pub fn flush_pending(&self, client_id: &str, generation: u64, sender: &SseSender) {
        let mut book = self.lock_sse();
        if let Some(conn) = book.conns.get_mut(client_id).filter(|c| c.generation == generation) {
            conn.flush(sender);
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
    /// kept. When there is no room, a droppable message is dropped (`false`); any other is
    /// held (`true`) up to the connection's cap. Hitting the cap ends the connection (held
    /// messages are kept for the reconnection) and reports `false`, so a callback keeps its
    /// request. Call with the connections lock held, so an unregister cannot race the hold.
    fn send_sse(&self, client_id: &str, generation: u64, sender: &SseSender, message: JsonRpcMessage) -> bool {
        let mut book = self.lock_sse();
        let Some(conn) = book.conns.get_mut(client_id).filter(|c| c.generation == generation) else {
            return false;
        };
        if conn.overflowed {
            return false;
        }
        let message = match conn.flush(sender) {
            Flush::Closed => return false,
            Flush::Backlog => message,
            Flush::Empty => match sender.try_send(message) {
                Ok(()) => return true,
                Err(mpsc::error::TrySendError::Closed(_)) => return false,
                Err(mpsc::error::TrySendError::Full(message)) => message,
            },
        };
        if is_droppable(&message) {
            tracing::debug!(client_id = short(client_id), "SSE client channel full; dropped a droppable message");
            return false;
        }
        if conn.held.len() >= conn.cap {
            // Never evict a held terminal state or result: end the connection, keep what is
            // held for its reconnection, and report this message not delivered.
            conn.overflowed = true;
            conn.close.send_replace(true);
            tracing::warn!(
                client_id = short(client_id),
                "SSE client too far behind; disconnecting it so it reconnects"
            );
            return false;
        }
        conn.held.push_back(message);
        true
    }

    /// Register a new SSE connection. Messages sent to it are held until [`Self::send_init`];
    /// then come messages carried over from the client's previous connection, then the rest.
    /// A live connection with the same client_id is told to end and its held messages move
    /// to this one.
    pub async fn register_sse(&self, client_id: String, session_token: String, sender: SseSender) -> SseRegistration {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let (close, closed) = watch::channel(false);
        let mut connections = self.connections.write().await;
        {
            let mut book = self.lock_sse();
            let mut held = book.take_carry(&client_id);
            if let Some(mut old) = book.conns.remove(&client_id) {
                old.close.send_replace(true);
                held.append(&mut old.held);
            }
            truncate_oldest(&client_id, &mut held, MAX_CARRY_PER_CLIENT);
            let cap = MAX_PENDING_PER_CLIENT + held.len();
            book.conns.insert(
                client_id.clone(),
                SseConn { generation, held, cap, overflowed: false, awaiting_init: true, close },
            );
        }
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
        SseRegistration { generation, closed }
    }

    /// Send the init message first on connection `generation`, then release what was held.
    pub async fn send_init(&self, client_id: &str, generation: u64, init: JsonRpcMessage) -> bool {
        let connections = self.connections.read().await;
        let Some(ConnectionType::Sse(sender)) =
            connections.get(client_id).filter(|c| c.generation == generation).map(|c| &c.connection)
        else {
            return false;
        };
        let mut book = self.lock_sse();
        let Some(conn) = book.conns.get_mut(client_id).filter(|c| c.generation == generation) else {
            return false;
        };
        conn.awaiting_init = false;
        let sent = match sender.try_send(init) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(init)) => {
                conn.held.push_front(init);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        };
        conn.flush(sender);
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
        if let Some(old) = self.lock_sse().conns.remove(&client_id) {
            old.close.send_replace(true);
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
    /// with the same client_id is left alone. `leftovers` are the messages still in its
    /// channel: they and its held messages, if undroppable, are carried over to the client's
    /// next connection (or appended to its newer live connection).
    pub async fn unregister_connection(&self, client_id: &str, generation: u64, leftovers: Vec<JsonRpcMessage>) {
        let mut connections = self.connections.write().await;
        let mut undelivered: VecDeque<JsonRpcMessage> =
            leftovers.into_iter().filter(|m| !is_droppable(m) && !is_init(m)).collect();
        let current = connections.get(client_id).is_some_and(|c| c.generation == generation);
        {
            let mut book = self.lock_sse();
            if book.conns.get(client_id).is_some_and(|c| c.generation == generation) {
                if let Some(conn) = book.conns.remove(client_id) {
                    undelivered.extend(conn.held.into_iter().filter(|m| !is_init(m)));
                }
                book.put_carry(client_id, undelivered);
            } else if !undelivered.is_empty() {
                // Replaced by a newer connection, which already took this one's held messages.
                let live = connections.get(client_id).and_then(|c| match &c.connection {
                    ConnectionType::Sse(sender) => Some((c.generation, sender)),
                    ConnectionType::WebSocket(_) => None,
                });
                match live.and_then(|(g, s)| book.conns.get_mut(client_id).filter(|c| c.generation == g).map(|c| (c, s))) {
                    Some((conn, sender)) => {
                        conn.held.append(&mut undelivered);
                        truncate_oldest(client_id, &mut conn.held, MAX_CARRY_PER_CLIENT);
                        conn.cap = conn.cap.max(conn.held.len());
                        conn.flush(sender);
                    }
                    None => book.put_carry(client_id, undelivered),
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
        let connections = self.connections.read().await;
        if let Some(conn) = connections.get(client_id) {
            match &conn.connection {
                ConnectionType::Sse(sender) => {
                    if self.send_sse(client_id, conn.generation, sender, message) {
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
                    // behind, not idle.
                    let busy = self.lock_sse().conns.get(client_id).is_some_and(|c| c.awaiting_init || !c.held.is_empty());
                    busy || !matches!(sender.try_send(message.clone()), Err(mpsc::error::TrySendError::Closed(_)))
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

    /// Register `client-1` and send its init; the init is consumed from the channel.
    async fn connect(
        hub: &ConnectionHub,
        capacity: usize,
    ) -> (mpsc::Receiver<JsonRpcMessage>, SseSender, SseRegistration) {
        let (tx, mut rx) = mpsc::channel(capacity);
        let reg = hub.register_sse("client-1".into(), "session".into(), tx.clone()).await;
        assert!(hub.send_init("client-1", reg.generation, init()).await);
        assert_eq!(rx.recv().await.unwrap().id, Some(json!(1)), "init goes first");
        hub.flush_pending("client-1", reg.generation, &tx);
        (rx, tx, reg)
    }

    async fn hub_with_client(capacity: usize) -> (ConnectionHub, mpsc::Receiver<JsonRpcMessage>, SseSender, u64) {
        let hub = ConnectionHub::new();
        let (rx, tx, reg) = connect(&hub, capacity).await;
        (hub, rx, tx, reg.generation)
    }

    /// Fill a capacity-1 channel with progress, then hold `n` terminals.
    async fn fill(hub: &ConnectionHub, n: usize) {
        assert!(hub.send_to_client("client-1", state("p", "step.exit")).await.unwrap());
        for i in 0..n {
            assert!(hub.send_to_client("client-1", state(&i.to_string(), "playbook.completed")).await.unwrap());
        }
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
        let (hub, mut rx, tx, generation) = hub_with_client(2).await;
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
            hub.flush_pending("client-1", generation, &tx);
        }
        assert_eq!(got, ["step.exit", "step.exit", "playbook.completed", "playbook.failed"]);
        assert_eq!(hub.pending_count("client-1"), 0);
    }

    /// Overflow signals the stream to end at once, reports the overflowing message (and any
    /// later one) not delivered, and evicts nothing already held.
    #[tokio::test]
    async fn overflow_ends_the_connection_and_keeps_held_messages() {
        let hub = ConnectionHub::new();
        let (_rx, _tx, mut reg) = connect(&hub, 1).await;
        fill(&hub, MAX_PENDING_PER_CLIENT).await;
        assert!(!*reg.closed.borrow());
        assert!(!hub.send_to_client("client-1", state("x", "playbook.completed")).await.unwrap(),
            "the overflowing message is not delivered");
        tokio::time::timeout(Duration::from_secs(1), reg.closed.wait_for(|c| *c))
            .await
            .expect("the stream is told to end promptly")
            .unwrap();
        assert!(hub.is_overflowed("client-1"));
        assert_eq!(hub.pending_count("client-1"), MAX_PENDING_PER_CLIENT, "nothing evicted");
        assert!(!hub.send_to_client("client-1", state("y", "playbook.completed")).await.unwrap());
    }

    /// The held (and channel-leftover) messages of an overflowed connection are delivered,
    /// in order and right after init, when the client reconnects with the same client_id; the
    /// new connection is not overflowed.
    #[tokio::test]
    async fn held_messages_survive_overflow_and_reconnect() {
        let hub = ConnectionHub::new();
        let (_rx, _tx, reg) = connect(&hub, 1).await;
        fill(&hub, MAX_PENDING_PER_CLIENT).await;
        assert!(!hub.send_to_client("client-1", state("x", "playbook.completed")).await.unwrap());
        let leftover = state("left", "playbook.failed");
        hub.unregister_connection("client-1", reg.generation, vec![state("p", "step.exit"), leftover]).await;
        assert!(!hub.is_connected("client-1").await);
        assert_eq!(hub.carry_count("client-1"), MAX_PENDING_PER_CLIENT + 1, "droppable leftovers are not kept");

        let (tx, mut rx) = mpsc::channel(SSE_CHANNEL_CAPACITY);
        let reg = hub.register_sse("client-1".into(), "session".into(), tx).await;
        assert_eq!(hub.carry_count("client-1"), 0);
        assert!(!hub.is_overflowed("client-1"), "a reconnect is not overflowed");
        // Sent before init: held behind the carry-over.
        assert!(hub.send_to_client("client-1", state("new", "playbook.completed")).await.unwrap());
        assert!(rx.try_recv().is_err(), "nothing before init");
        assert!(hub.send_init("client-1", reg.generation, init()).await);

        assert_eq!(rx.recv().await.unwrap().id, Some(json!(1)), "init first");
        let mut got = Vec::new();
        while let Ok(m) = rx.try_recv() {
            got.push(execution_id(&m).unwrap());
        }
        let mut want = vec!["left".to_string()];
        want.extend((0..MAX_PENDING_PER_CLIENT).map(|i| i.to_string()));
        want.push("new".into());
        assert_eq!(got, want);
        assert!(hub.send_to_client("client-1", state("z", "playbook.completed")).await.unwrap());
    }

    /// A reconnect with the same client_id while the old connection is live ends the old one,
    /// takes its held messages, and the old connection's late cleanup leaves it alone.
    #[tokio::test]
    async fn a_stale_generation_never_removes_a_newer_connection() {
        let hub = ConnectionHub::new();
        let (_old_rx, _old_tx, mut old) = connect(&hub, 1).await;
        fill(&hub, 2).await;

        let (tx, mut rx) = mpsc::channel(SSE_CHANNEL_CAPACITY);
        let new = hub.register_sse("client-1".into(), "session".into(), tx.clone()).await;
        assert_ne!(new.generation, old.generation);
        old.closed.wait_for(|c| *c).await.unwrap();
        assert!(hub.send_init("client-1", new.generation, init()).await);

        // The old stream's deferred cleanup runs late, with a leftover from its channel.
        hub.unregister_connection("client-1", old.generation, vec![state("left", "playbook.failed")]).await;
        assert!(hub.is_connected("client-1").await, "newer connection kept");
        assert_eq!(hub.get_session_clients("session").await, ["client-1"]);
        assert!(hub.send_to_client("client-1", state("after", "playbook.completed")).await.unwrap());

        let mut got = Vec::new();
        while let Ok(m) = rx.try_recv() {
            got.push(if m.id.is_some() { "init".into() } else { execution_id(&m).unwrap() });
        }
        assert_eq!(got, ["init", "0", "1", "left", "after"]);

        hub.unregister_connection("client-1", new.generation, vec![]).await;
        assert!(!hub.is_connected("client-1").await);
        assert!(hub.get_session_clients("session").await.is_empty());
    }

    /// Unregister without anything undelivered leaves no carry-over; a closed channel
    /// reports not delivered.
    #[tokio::test]
    async fn clean_unregister_and_closed_channels() {
        let (hub, rx, _tx, generation) = hub_with_client(1).await;
        hub.unregister_connection("client-1", generation, vec![]).await;
        assert_eq!(hub.carry_count("client-1"), 0);
        assert!(!hub.send_to_client("client-1", state("1", "playbook.completed")).await.unwrap());
        drop(rx);

        let (hub, rx, _tx, _) = hub_with_client(1).await;
        drop(rx);
        assert!(!hub.send_to_client("client-1", state("1", "playbook.completed")).await.unwrap());
        assert_eq!(hub.pending_count("client-1"), 0);
    }

    /// The carry-over store is bounded per client and in client count, and expires.
    #[test]
    fn carry_over_store_is_bounded_and_expires() {
        let mut book = SseBook::default();
        let many: VecDeque<_> = (0..MAX_CARRY_PER_CLIENT + 5).map(|i| state(&i.to_string(), "playbook.completed")).collect();
        book.put_carry("big", many);
        let kept = book.take_carry("big");
        assert_eq!(kept.len(), MAX_CARRY_PER_CLIENT);
        assert_eq!(execution_id(&kept[0]).unwrap(), "5", "the oldest are dropped");

        for i in 0..MAX_CARRY_CLIENTS + 3 {
            book.put_carry(&format!("c{i}"), VecDeque::from([state("1", "playbook.completed")]));
        }
        assert_eq!(book.carry.len(), MAX_CARRY_CLIENTS);
        assert!(!book.carry.contains_key("c0"), "the oldest client is evicted");
        assert!(book.carry.contains_key(&format!("c{}", MAX_CARRY_CLIENTS + 2)));

        book.carry.get_mut("c10").unwrap().at = Instant::now() - CARRY_TTL - Duration::from_secs(1);
        assert!(book.take_carry("c10").is_empty(), "expired");
        book.carry.get_mut("c11").unwrap().at = Instant::now() - CARRY_TTL - Duration::from_secs(1);
        book.put_carry("fresh", VecDeque::from([state("1", "playbook.completed")]));
        assert!(!book.carry.contains_key("c11"), "expired entries are pruned on insert");
    }

    /// A ping to a full channel is skipped, not queued.
    #[tokio::test]
    async fn broadcast_ping_skips_a_full_channel() {
        let (hub, mut rx, _tx, _) = hub_with_client(1).await;
        hub.send_to_client("client-1", state("1", "step.exit")).await.unwrap();
        hub.broadcast_ping().await;
        assert_eq!(hub.pending_count("client-1"), 0);
        assert_eq!(event_type(&rx.recv().await.unwrap()).as_deref(), Some("step.exit"));
        assert!(rx.try_recv().is_err());
    }
}
