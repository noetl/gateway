//! Connection hub for managing client SSE and WebSocket connections.
//!
//! Supports multiple clients per session (multiple browser tabs) and
//! routes playbook callback results to the appropriate client.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};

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
/// non-terminal `playbook/state`, `ping`) are dropped; others are held per client (see
/// [`MAX_PENDING_PER_CLIENT`]) and flushed as the client reads.
pub const SSE_CHANNEL_CAPACITY: usize = 256;
/// Undroppable messages (terminal `playbook/state`, `playbook/result`, responses) held per SSE
/// client while its channel is full; past this, the client is disconnected (never an
/// undroppable message evicted) and reconnects.
pub const MAX_PENDING_PER_CLIENT: usize = 16;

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
}

/// Connection hub for managing client connections
#[derive(Clone)]
pub struct ConnectionHub {
    /// All connections: client_id -> connection
    connections: Arc<RwLock<HashMap<String, ClientConnection>>>,
    /// Session to clients mapping (one session can have multiple clients/tabs)
    session_clients: Arc<RwLock<HashMap<String, HashSet<String>>>>,
    /// Undroppable messages waiting for room in an SSE client's full channel, at most
    /// [`MAX_PENDING_PER_CLIENT`] per client; removed on unregister.
    pending: Arc<std::sync::Mutex<HashMap<String, VecDeque<JsonRpcMessage>>>>,
    /// SSE clients whose held-message cap overflowed: they are disconnected (their stream
    /// ends once it polls again) so they reconnect instead of silently losing a terminal
    /// state or playbook/result. Removed on unregister.
    overflowed: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

/// Outcome of flushing a client's pending messages into its channel.
enum Flush {
    /// Nothing is pending any more.
    Empty,
    /// Messages are still pending (the channel is full).
    Backlog,
    /// The client's channel is closed.
    Closed,
}

impl ConnectionHub {
    pub fn new() -> Self {
        Self {
            connections: Arc::new(RwLock::new(HashMap::new())),
            session_clients: Arc::new(RwLock::new(HashMap::new())),
            pending: Arc::default(),
            overflowed: Arc::default(),
        }
    }

    fn lock_pending(&self) -> std::sync::MutexGuard<'_, HashMap<String, VecDeque<JsonRpcMessage>>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Move `client_id`'s pending messages into `sender` while it has room, in order.
    fn flush_locked(
        pending: &mut HashMap<String, VecDeque<JsonRpcMessage>>,
        client_id: &str,
        sender: &SseSender,
    ) -> Flush {
        let Some(queue) = pending.get_mut(client_id) else {
            return Flush::Empty;
        };
        while let Some(message) = queue.pop_front() {
            match sender.try_send(message) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(message)) => {
                    queue.push_front(message);
                    return Flush::Backlog;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    pending.remove(client_id);
                    return Flush::Closed;
                }
            }
        }
        pending.remove(client_id);
        Flush::Empty
    }

    /// Deliver `client_id`'s pending messages that now fit; called by the SSE stream as it
    /// reads (and on its heartbeat).
    pub fn flush_pending(&self, client_id: &str, sender: &SseSender) {
        let mut pending = self.lock_pending();
        if pending.contains_key(client_id) {
            Self::flush_locked(&mut pending, client_id, sender);
        }
    }

    /// Was client_id disconnected because its held messages overflowed? Its SSE stream
    /// ends when it next checks, and the client reconnects.
    pub fn is_overflowed(&self, client_id: &str) -> bool {
        self.overflowed.lock().unwrap_or_else(|e| e.into_inner()).contains(client_id)
    }

    /// Messages held for `client_id` (tests and diagnostics).
    pub fn pending_count(&self, client_id: &str) -> usize {
        self.lock_pending().get(client_id).map_or(0, VecDeque::len)
    }

    /// Send to a bounded SSE channel without waiting. Pending messages go first, so order is
    /// kept. When there is no room, a droppable message is dropped (`false`); any other is held
    /// for the client (`true`). Call with the connections lock held, so an unregister cannot
    /// race the hold.
    fn send_sse(&self, client_id: &str, sender: &SseSender, message: JsonRpcMessage) -> bool {
        let mut pending = self.lock_pending();
        if self.is_overflowed(client_id) {
            return false;
        }
        let message = match Self::flush_locked(&mut pending, client_id, sender) {
            Flush::Closed => return false,
            Flush::Backlog => message,
            Flush::Empty => match sender.try_send(message) {
                Ok(()) => return true,
                Err(mpsc::error::TrySendError::Closed(_)) => return false,
                Err(mpsc::error::TrySendError::Full(message)) => message,
            },
        };
        let short = &client_id[..8.min(client_id.len())];
        if is_droppable(&message) {
            tracing::debug!(client_id = short, "SSE client channel full; dropped a droppable message");
            return false;
        }
        let queue = pending.entry(client_id.to_string()).or_default();
        queue.push_back(message);
        if queue.len() > MAX_PENDING_PER_CLIENT {
            // Never evict a held terminal state or result: drop the whole held queue and
            // disconnect the client. Sends now report false, so a callback keeps its
            // request for the client's reconnection instead of recording it as delivered.
            pending.remove(client_id);
            self.overflowed.lock().unwrap_or_else(|e| e.into_inner()).insert(client_id.to_string());
            tracing::warn!(
                client_id = short,
                "SSE client too far behind; disconnecting it so it reconnects"
            );
            return false;
        }
        true
    }

    /// Register a new SSE connection
    pub async fn register_sse(&self, client_id: String, session_token: String, sender: SseSender) {
        let connection = ClientConnection {
            client_id: client_id.clone(),
            session_token: session_token.clone(),
            connection: ConnectionType::Sse(sender),
            connected_at: chrono::Utc::now(),
        };

        // Add to connections map
        self.connections.write().await.insert(client_id.clone(), connection);

        // Add to session -> clients mapping
        self.session_clients
            .write()
            .await
            .entry(session_token.clone())
            .or_insert_with(HashSet::new)
            .insert(client_id.clone());

        tracing::info!(
            "SSE connection registered: client_id={}, session={}",
            &client_id[..8.min(client_id.len())],
            &session_token[..8.min(session_token.len())]
        );
    }

    /// Register a new WebSocket connection (Phase 2)
    #[allow(dead_code)]
    pub async fn register_ws(&self, client_id: String, session_token: String, sender: WsSender) {
        let connection = ClientConnection {
            client_id: client_id.clone(),
            session_token: session_token.clone(),
            connection: ConnectionType::WebSocket(sender),
            connected_at: chrono::Utc::now(),
        };

        self.connections.write().await.insert(client_id.clone(), connection);
        self.session_clients
            .write()
            .await
            .entry(session_token.clone())
            .or_insert_with(HashSet::new)
            .insert(client_id.clone());

        tracing::info!(
            "WebSocket connection registered: client_id={}, session={}",
            &client_id[..8.min(client_id.len())],
            &session_token[..8.min(session_token.len())]
        );
    }

    /// Unregister a connection (on disconnect)
    pub async fn unregister(&self, client_id: &str) {
        let mut connections = self.connections.write().await;
        self.lock_pending().remove(client_id);
        self.overflowed.lock().unwrap_or_else(|e| e.into_inner()).remove(client_id);
        if let Some(conn) = connections.remove(client_id) {
            // Remove from session mapping
            let mut session_clients = self.session_clients.write().await;
            if let Some(clients) = session_clients.get_mut(&conn.session_token) {
                clients.remove(client_id);
                if clients.is_empty() {
                    session_clients.remove(&conn.session_token);
                }
            }

            tracing::info!(
                "Connection unregistered: client_id={}, session={}",
                &client_id[..8.min(client_id.len())],
                &conn.session_token[..8.min(conn.session_token.len())]
            );
        }
    }

    /// Send message to specific client
    pub async fn send_to_client(&self, client_id: &str, message: JsonRpcMessage) -> anyhow::Result<bool> {
        let connections = self.connections.read().await;
        if let Some(conn) = connections.get(client_id) {
            match &conn.connection {
                ConnectionType::Sse(sender) => {
                    if self.send_sse(client_id, sender, message) {
                        tracing::debug!("Message sent to client: {}", &client_id[..8.min(client_id.len())]);
                        return Ok(true);
                    }
                }
                ConnectionType::WebSocket(sender) => {
                    if sender.send(message).is_ok() {
                        tracing::debug!("Message sent to client: {}", &client_id[..8.min(client_id.len())]);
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
                // A full channel skips the ping: the client is behind, not idle.
                ConnectionType::Sse(sender) => {
                    !matches!(sender.try_send(message.clone()), Err(mpsc::error::TrySendError::Closed(_)))
                }
                ConnectionType::WebSocket(sender) => sender.send(message.clone()).is_ok(),
            };
            if !result {
                tracing::debug!("Ping failed for client: {}", &client_id[..8.min(client_id.len())]);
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

    fn event_type(message: &JsonRpcMessage) -> Option<String> {
        message.params.as_ref()?.get("event_type")?.as_str().map(str::to_string)
    }

    async fn hub_with_client(capacity: usize) -> (ConnectionHub, mpsc::Receiver<JsonRpcMessage>, SseSender) {
        let hub = ConnectionHub::new();
        let (tx, rx) = mpsc::channel(capacity);
        hub.register_sse("client-1".into(), "session".into(), tx.clone()).await;
        (hub, rx, tx)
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
    /// the client reads; memory per client stays bounded.
    #[tokio::test]
    async fn a_full_channel_drops_progress_and_holds_terminals() {
        let (hub, mut rx, tx) = hub_with_client(2).await;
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
            hub.flush_pending("client-1", &tx);
        }
        assert_eq!(got, ["step.exit", "step.exit", "playbook.completed", "playbook.failed"]);
        assert_eq!(hub.pending_count("client-1"), 0);

        // Bounded: the held queue never exceeds its cap.
        for i in 0..(MAX_PENDING_PER_CLIENT + 10) {
            hub.send_to_client("client-1", state(&i.to_string(), "playbook.completed")).await.unwrap();
        }
        assert!(hub.is_overflowed("client-1"), "overflow disconnects the client");
        assert_eq!(hub.pending_count("client-1"), 0, "held messages are released with the client");
        assert!(!hub.send_to_client("client-1", state("9", "playbook.completed")).await.unwrap(),
            "an overflowed client reports not delivered");
        hub.unregister("client-1").await;
        assert!(!hub.is_overflowed("client-1"));
    }

    /// Held messages are released on unregister, and a closed channel holds nothing.
    #[tokio::test]
    async fn held_messages_are_cleaned_up() {
        let (hub, rx, _tx) = hub_with_client(1).await;
        hub.send_to_client("client-1", state("1", "step.exit")).await.unwrap();
        hub.send_to_client("client-1", state("1", "playbook.completed")).await.unwrap();
        assert_eq!(hub.pending_count("client-1"), 1);
        hub.unregister("client-1").await;
        assert_eq!(hub.pending_count("client-1"), 0);
        assert!(!hub.send_to_client("client-1", state("1", "playbook.completed")).await.unwrap());

        let (hub, rx2, _tx) = hub_with_client(1).await;
        drop((rx, rx2));
        assert!(!hub.send_to_client("client-1", state("1", "playbook.completed")).await.unwrap());
        assert_eq!(hub.pending_count("client-1"), 0);
    }

    /// A ping to a full channel is skipped, not queued.
    #[tokio::test]
    async fn broadcast_ping_skips_a_full_channel() {
        let (hub, mut rx, _tx) = hub_with_client(1).await;
        hub.send_to_client("client-1", state("1", "step.exit")).await.unwrap();
        hub.broadcast_ping().await;
        assert_eq!(hub.pending_count("client-1"), 0);
        assert_eq!(event_type(&rx.recv().await.unwrap()).as_deref(), Some("step.exit"));
        assert!(rx.try_recv().is_err());
    }
}
