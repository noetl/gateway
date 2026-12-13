//! Server-Sent Events (SSE) endpoint for real-time playbook callbacks.
//!
//! Clients connect to GET /events with their session token to receive
//! playbook execution results in real-time via SSE.

use axum::{
    extract::{Query, State},
    response::{
        sse::{Event, Sse},
        IntoResponse,
    },
};
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use crate::connection_hub::{
    ConnectionHub, JsonRpcMessage, SseLimit, SseReceiver, SseRegistration, SseSlot, MAX_SSE_CONNECTIONS,
    MAX_SSE_CONNECTIONS_PER_SESSION, SSE_CHANNEL_CAPACITY, SSE_LIMIT_RETRY_AFTER_SECS,
};
use crate::request_store::{PendingRequest, RequestStore};
use crate::session_cache::SessionCache;

/// SSE connection query parameters
#[derive(Debug, Deserialize)]
pub struct SseParams {
    /// Session token for authentication
    pub session_token: String,
    /// Optional client_id for reconnection
    pub client_id: Option<String>,
}

/// SSE app state
pub struct SseState {
    pub connection_hub: Arc<ConnectionHub>,
    pub request_store: Arc<RequestStore>,
    pub session_cache: Arc<SessionCache>,
    pub heartbeat_interval_secs: u64,
    /// Guest sessions (`crate::guest`); `None` when guest mode is off.
    pub guests: Option<Arc<crate::guest::GuestSessions>>,
}

/// Initialization response data
#[derive(Serialize)]
struct InitResponse {
    #[serde(rename = "protocolVersion")]
    protocol_version: String,
    #[serde(rename = "serverInfo")]
    server_info: ServerInfo,
    #[serde(rename = "clientId")]
    client_id: String,
    capabilities: Capabilities,
    #[serde(rename = "pendingRequests", skip_serializing_if = "Option::is_none")]
    pending_requests: Option<Vec<PendingRequestInfo>>,
}

#[derive(Serialize)]
struct ServerInfo {
    name: String,
    version: String,
}

#[derive(Serialize)]
struct Capabilities {
    playbooks: bool,
    callbacks: bool,
    subscriptions: bool,
    #[serde(rename = "playbookState")]
    playbook_state: bool,
}

#[derive(Serialize)]
struct PendingRequestInfo {
    #[serde(rename = "requestId")]
    request_id: String,
    #[serde(rename = "executionId")]
    execution_id: String,
    #[serde(rename = "playbookPath")]
    playbook_path: String,
}

/// SSE endpoint handler
///
/// GET /events?session_token=xxx&client_id=yyy
///
/// Returns Server-Sent Events stream with JSON-RPC 2.0 messages
pub async fn sse_handler(
    State(state): State<Arc<SseState>>,
    Query(params): Query<SseParams>,
) -> axum::response::Response {
    use axum::response::IntoResponse;

    // Validate session token: a guest token (guest mode only) locally, any
    // other against the session cache.
    let guest = state
        .guests
        .as_ref()
        .filter(|_| params.session_token.starts_with(crate::guest::TOKEN_PREFIX))
        .map(|g| g.verify(&params.session_token).is_some());
    let caller = match guest {
        Some(true) => Some("guest".to_string()),
        Some(false) => None,
        None => match state.session_cache.get(&params.session_token).await {
            Some(s) if s.is_active => Some(s.email),
            _ => None,
        },
    };
    let caller = match caller {
        Some(c) => c,
        None => {
            // Return error as SSE event then close
            let error_msg = JsonRpcMessage::error_response(
                None,
                crate::connection_hub::error_codes::UNAUTHORIZED,
                "Invalid or expired session",
                None,
            );
            let event = Event::default()
                .event("error")
                .data(serde_json::to_string(&error_msg).unwrap_or_default());

            let error_stream = futures::stream::once(async move { Ok::<_, Infallible>(event) });
            return Sse::new(error_stream)
                .keep_alive(axum::response::sse::KeepAlive::new())
                .into_response();
        }
    };

    // Count the connection against the per-session and per-pod limits before opening the
    // stream; the slot is released when the stream ends.
    let slot = match state.connection_hub.acquire_sse_slot(&params.session_token) {
        Ok(slot) => slot,
        Err(limit) => return too_many_connections(limit),
    };

    // Register the connection on a bounded channel (see `ConnectionHub::send_to_client` for
    // the overflow policy), one generation per connection. The requested client_id is reused
    // only if it is not another session's; otherwise the hub assigns a fresh one, which the
    // init message returns (see `ConnectionHub::register_sse`).
    let registration = state
        .connection_hub
        .register_sse(params.client_id, params.session_token.clone(), SSE_CHANNEL_CAPACITY)
        .await;
    let client_id = registration.client_id.clone();
    let generation = registration.generation;
    // From here on the connection is unregistered if this handler is dropped (the client went
    // away) before its stream takes over, so its messages are carried over, not held forever.
    let guard = ConnectionGuard::new(state.connection_hub.clone(), &registration, slot);

    // Pending requests of this session for reconnection recovery (another session's requests
    // under the same client_id are not shown). The request store is always EHDB-backed now,
    // so there is no is-it-connected branch to take.
    let pending_requests = {
        let requests = pending_for_session(state.request_store.get_by_client(&client_id).await, &params.session_token);
        if requests.is_empty() {
            None
        } else {
            Some(
                requests
                    .into_iter()
                    .map(|(request_id, req)| PendingRequestInfo {
                        request_id,
                        execution_id: req.execution_id,
                        playbook_path: req.playbook_path,
                    })
                    .collect(),
            )
        }
    };

    // Send initialization message
    let init_response = InitResponse {
        protocol_version: "2024-11-05".to_string(),
        server_info: ServerInfo {
            name: "noetl-gateway".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        },
        client_id: client_id.clone(),
        capabilities: Capabilities {
            playbooks: true,
            callbacks: true,
            subscriptions: false,
            playbook_state: true,
        },
        pending_requests,
    };

    let init_msg = JsonRpcMessage::response(
        serde_json::json!(1),
        serde_json::to_value(init_response).unwrap_or_default(),
    );

    // Init goes out first; messages carried over from the client's previous connection, and
    // anything sent since registration, follow in order.
    let _ = state.connection_hub.send_init(&client_id, generation, init_msg).await;

    tracing::info!(
        "SSE connection established: client_id={}, user={}",
        &client_id[..8.min(client_id.len())],
        caller
    );

    let stream = EventsStream::with_guard(guard, registration, Duration::from_secs(state.heartbeat_interval_secs));

    Sse::new(stream)
        .keep_alive(
            axum::response::sse::KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ping"),
        )
        .into_response()
}

/// 429 with `Retry-After` for a `/events` connection over a limit.
fn too_many_connections(limit: SseLimit) -> axum::response::Response {
    let (scope, max) = match limit {
        SseLimit::Session => ("session", MAX_SSE_CONNECTIONS_PER_SESSION),
        SseLimit::Pod => ("pod", MAX_SSE_CONNECTIONS),
    };
    tracing::warn!(scope, max, "/events connection limit reached; answered 429");
    (
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        [(axum::http::header::RETRY_AFTER, SSE_LIMIT_RETRY_AFTER_SECS.to_string())],
        axum::Json(serde_json::json!({
            "error": format!("too many /events connections for this {scope} (max {max})"),
        })),
    )
        .into_response()
}

/// The pending requests recorded by `session_token`.
fn pending_for_session(requests: Vec<(String, PendingRequest)>, session_token: &str) -> Vec<(String, PendingRequest)> {
    requests.into_iter().filter(|(_, r)| r.session_token == session_token).collect()
}

fn to_event(message: &JsonRpcMessage) -> Event {
    let event_type = message.method.as_deref().unwrap_or("message");
    let data = serde_json::to_string(message).unwrap_or_default();
    Event::default().event(event_type).data(data)
}

/// Owns one registered `/events` connection generation (and its slot) until the end: on drop
/// it closes the connection's channel and unregisters exactly that generation; the hub (which
/// shares the receiver) carries over whatever was still queued or held, so nothing
/// undroppable is lost. The slot is released once the unregister has run. Created right after
/// registration, so a handler dropped before its stream exists cleans up too; the stream then
/// takes it over.
struct ConnectionGuard {
    hub: Arc<ConnectionHub>,
    client_id: String,
    generation: u64,
    rx: SseReceiver,
    slot: Option<SseSlot>,
}

impl ConnectionGuard {
    fn new(hub: Arc<ConnectionHub>, registration: &SseRegistration, slot: SseSlot) -> Self {
        Self {
            hub,
            client_id: registration.client_id.clone(),
            generation: registration.generation,
            rx: registration.rx.clone(),
            slot: Some(slot),
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        // New sends now fail (a callback keeps its request); what is queued stays for the hub.
        self.rx.close();
        let hub = self.hub.clone();
        let client_id = std::mem::take(&mut self.client_id);
        let generation = self.generation;
        let slot = self.slot.take();
        tokio::spawn(async move {
            hub.unregister_connection(&client_id, generation).await;
            drop(slot);
            tracing::info!(
                "SSE connection closed: client_id={}, generation={}",
                &client_id[..8.min(client_id.len())],
                generation
            );
        });
    }
}

/// The `/events` body: messages from the connection's channel plus a heartbeat (both flush
/// held messages in as room frees up). It ends as soon as the hub signals this connection to
/// close (held-message overflow, or a newer connection with the same client_id), so the
/// client reconnects. Its [`ConnectionGuard`] unregisters the connection when it is dropped.
/// When a newer connection takes over, the hub drains this channel at that moment, so nothing
/// is delivered twice.
struct EventsStream {
    guard: ConnectionGuard,
    heartbeat: tokio::time::Interval,
    closed: Pin<Box<dyn Future<Output = ()> + Send>>,
    ended: bool,
}

impl EventsStream {
    #[cfg(test)]
    fn new(hub: Arc<ConnectionHub>, registration: SseRegistration, heartbeat: Duration, slot: SseSlot) -> Self {
        let guard = ConnectionGuard::new(hub, &registration, slot);
        Self::with_guard(guard, registration, heartbeat)
    }

    /// The stream of `registration`, taking over its `guard`.
    fn with_guard(guard: ConnectionGuard, registration: SseRegistration, heartbeat: Duration) -> Self {
        let mut signal = registration.closed;
        Self {
            guard,
            heartbeat: tokio::time::interval(heartbeat),
            // Ends on `true`, or when the hub drops the sender (connection replaced/removed).
            closed: Box::pin(async move {
                let _ = signal.wait_for(|closed| *closed).await;
            }),
            ended: false,
        }
    }
}

impl Stream for EventsStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        if this.closed.as_mut().poll(cx).is_ready() {
            this.ended = true;
            return Poll::Ready(None);
        }
        let guard = &this.guard;
        match guard.rx.poll_recv(cx) {
            Poll::Ready(Some(message)) => {
                // The read freed a slot: move held messages in.
                guard.hub.flush_pending(&guard.client_id, guard.generation);
                return Poll::Ready(Some(Ok(to_event(&message))));
            }
            Poll::Ready(None) => {
                this.ended = true;
                return Poll::Ready(None);
            }
            Poll::Pending => {}
        }
        if this.heartbeat.poll_tick(cx).is_ready() {
            // Also flushes messages held after the client had already drained the channel.
            guard.hub.flush_pending(&guard.client_id, guard.generation);
            let ping = JsonRpcMessage::notification("ping", serde_json::json!({}));
            return Poll::Ready(Some(Ok(to_event(&ping))));
        }
        Poll::Pending
    }
}

/// Worker callback request (received from playbooks)
#[derive(Debug, Deserialize)]
pub struct WorkerCallback {
    pub request_id: String,
    #[serde(default)]
    pub execution_id: Option<String>,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default)]
    pub data: serde_json::Value,
    #[serde(default)]
    pub error: Option<WorkerCallbackError>,
}

fn default_status() -> String {
    "COMPLETED".to_string()
}

#[derive(Debug, Deserialize, Serialize)]
pub struct WorkerCallbackError {
    pub code: Option<i32>,
    pub message: String,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

/// Internal callback handler
///
/// POST /api/internal/callback
///
/// Receives playbook results from workers and routes to connected clients
pub async fn callback_handler(
    State(state): State<Arc<SseState>>,
    axum::Json(callback): axum::Json<WorkerCallback>,
) -> impl IntoResponse {
    tracing::info!(
        "Callback received: request_id={}, status={}",
        &callback.request_id[..8.min(callback.request_id.len())],
        callback.status
    );

    // Look up the pending request
    let pending_request = match state.request_store.get(&callback.request_id).await {
        Some(req) => req,
        None => {
            tracing::warn!(
                "Callback for unknown request_id: {}",
                &callback.request_id[..8.min(callback.request_id.len())]
            );
            return (
                axum::http::StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({"error": "Request not found"})),
            );
        }
    };

    // The SPA's ``waitForExecutionCompletion(executionId)`` (see
    // ``noetl/travel/src/api/noetlClient.ts``) resolves on a
    // ``playbook/state`` notification whose ``event_type`` is
    // ``playbook.completed`` / ``playbook.failed`` and whose
    // ``execution_id`` matches.  That signal is also produced by the
    // ``playbook_state.rs`` NATS listener when noetl publishes the
    // matching lifecycle event on ``noetl.events.>``.
    //
    // The two signals race.  In production the HTTP callback POST
    // from the worker consistently arrives first — by ~270ms in the
    // 2026-05-27 itinerary-planner SPA-hang incident.  Because
    // ``request_store.remove(&callback.request_id)`` runs at the end
    // of this handler, the entry that the NATS listener needs in
    // order to call ``request_store.get_by_execution(...)`` is gone
    // by the time the lifecycle event arrives.  Result: the SPA
    // hangs at ``Muno is planning…`` forever even though the worker
    // succeeded.
    //
    // Fix: when the callback fires, also emit a synthetic
    // ``playbook/state`` notification carrying the same
    // ``execution_id`` + completion status.  The NATS-derived state
    // event (when it eventually arrives) is then redundant; the
    // SPA's lifecycle map keys by ``execution_id`` and a second
    // delivery is a no-op (see ``handlePlaybookState`` early-return
    // when ``pending`` is missing).
    let resolved_execution_id = callback
        .execution_id
        .clone()
        .unwrap_or_else(|| pending_request.execution_id.clone());
    let failed = callback.status == "FAILED" || callback.error.is_some();
    let state_event_type = if failed { "playbook.failed" } else { "playbook.completed" };
    let state_status = if failed { "failed" } else { "completed" };
    let state_message = JsonRpcMessage::notification(
        "playbook/state",
        serde_json::json!({
            "execution_id": resolved_execution_id,
            "event_type": state_event_type,
            "step_name": serde_json::Value::Null,
            "status": state_status,
            "at": chrono::Utc::now().to_rfc3339(),
        }),
    );

    // Build the JSON-RPC notification
    let message = if failed {
        let error = callback.error.unwrap_or(WorkerCallbackError {
            code: Some(crate::connection_hub::error_codes::PLAYBOOK_FAILED),
            message: "Playbook execution failed".to_string(),
            data: None,
        });

        JsonRpcMessage::notification(
            "playbook/result",
            serde_json::json!({
                "requestId": callback.request_id,
                "executionId": resolved_execution_id,
                "status": "FAILED",
                "error": {
                    "code": error.code.unwrap_or(crate::connection_hub::error_codes::PLAYBOOK_FAILED),
                    "message": error.message,
                    "data": error.data
                }
            }),
        )
    } else {
        JsonRpcMessage::notification(
            "playbook/result",
            serde_json::json!({
                "requestId": callback.request_id,
                "executionId": resolved_execution_id,
                "status": callback.status,
                "data": callback.data
            }),
        )
    };

    // Emit the synthetic lifecycle notification first so the SPA's
    // ``waitForExecutionCompletion(executionId)`` resolves before
    // the ``playbook/result`` arrives.  Order matters in the SPA:
    // ``handlePlaybookState`` flips the chat out of the
    // ``"Muno is planning…"`` state, and ``handlePlaybookResult``
    // then attaches the widget envelope.
    // Both go as one pair to one connection of the session that made the request (see
    // `ConnectionHub::send_pair_to_client_for_session`; another session holding the client_id
    // counts as the client being absent): the result is never delivered ahead of, or without,
    // the state, and the callback counts as delivered only if both were. Otherwise the request
    // is kept so the client's reconnect (or the event feed) can still route it.
    let sent = state
        .connection_hub
        .send_pair_to_client_for_session(
            &pending_request.client_id,
            &pending_request.session_token,
            state_message,
            message,
        )
        .await;
    if !sent {
        // Client not registered, its channel is closed, or it is too far behind. The SPA's
        // waitForExecutionCompletion(executionId) may not resolve until it reconnects. This
        // is the fingerprint to grep for in post-incident triage.
        tracing::info!(
            "Synthetic playbook/state + playbook/result NOT delivered: \
             request_id={}, execution_id={}, client_id={}, event_type={}",
            &callback.request_id[..8.min(callback.request_id.len())],
            &resolved_execution_id[..8.min(resolved_execution_id.len())],
            &pending_request.client_id[..8.min(pending_request.client_id.len())],
            state_event_type,
        );
    }

    if sent {
        tracing::info!(
            "Callback delivered to client: request_id={}, client_id={}",
            &callback.request_id[..8.min(callback.request_id.len())],
            &pending_request.client_id[..8.min(pending_request.client_id.len())]
        );
    } else {
        tracing::warn!(
            "Client not connected for callback: request_id={}, client_id={}",
            &callback.request_id[..8.min(callback.request_id.len())],
            &pending_request.client_id[..8.min(pending_request.client_id.len())]
        );
        // Don't remove the request - client might reconnect
        return (
            axum::http::StatusCode::ACCEPTED,
            axum::Json(serde_json::json!({"status": "queued", "clientDisconnected": true})),
        );
    }

    // Remove the request from store
    let _ = state.request_store.remove(&callback.request_id).await;

    (
        axum::http::StatusCode::OK,
        axum::Json(serde_json::json!({"status": "delivered"})),
    )
}

/// Progress notification handler (optional)
///
/// POST /api/internal/progress
///
/// Receives progress updates from workers
pub async fn progress_handler(
    State(state): State<Arc<SseState>>,
    axum::Json(progress): axum::Json<ProgressUpdate>,
) -> impl IntoResponse {
    // Look up the pending request
    let pending_request = match state.request_store.get(&progress.request_id).await {
        Some(req) => req,
        None => {
            return (
                axum::http::StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({"error": "Request not found"})),
            );
        }
    };

    // Build progress notification
    let message = JsonRpcMessage::notification(
        "playbook/progress",
        serde_json::json!({
            "requestId": progress.request_id,
            "executionId": progress.execution_id.unwrap_or(pending_request.execution_id),
            "step": progress.step,
            "message": progress.message,
            "progress": progress.progress
        }),
    );

    // Send to client
    let _ = state
        .connection_hub
        .send_to_client_for_session(&pending_request.client_id, &pending_request.session_token, message)
        .await;

    (
        axum::http::StatusCode::OK,
        axum::Json(serde_json::json!({"status": "sent"})),
    )
}

#[derive(Debug, Deserialize)]
pub struct ProgressUpdate {
    pub request_id: String,
    #[serde(default)]
    pub execution_id: Option<String>,
    #[serde(default)]
    pub step: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub progress: Option<f32>,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::connection_hub::MAX_PENDING_PER_CLIENT;
    use futures::StreamExt;
    use serde_json::json;

    fn terminal(id: &str) -> JsonRpcMessage {
        JsonRpcMessage::notification("playbook/state", json!({"execution_id": id, "event_type": "playbook.completed"}))
    }

    /// Overflow ends the `/events` body at once (no heartbeat wait); dropping it hands the
    /// held messages and the channel's undelivered ones to the client's next connection.
    #[tokio::test]
    async fn overflow_ends_the_events_stream_and_carries_messages_over() {
        let hub = Arc::new(ConnectionHub::new());
        let reg = hub.register_sse(Some("c".into()), "s".into(), 1).await;
        let generation = reg.generation;
        let init = JsonRpcMessage::response(json!(1), json!({"clientId": "c"}));
        assert!(hub.send_init("c", generation, init).await);
        let slot = hub.acquire_sse_slot("s").unwrap();
        let mut stream = EventsStream::new(hub.clone(), reg, Duration::from_secs(3600), slot);

        // The channel holds init; then MAX held, then the overflowing one.
        for i in 0..MAX_PENDING_PER_CLIENT {
            assert!(hub.send_to_client("c", terminal(&i.to_string())).await.unwrap());
        }
        assert!(!hub.send_to_client("c", terminal("x")).await.unwrap());

        let next = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("ends promptly");
        assert!(next.is_none(), "the stream ends instead of yielding");
        drop(stream);
        for _ in 0..100 {
            if !hub.is_connected("c").await {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!hub.is_connected("c").await);
        // The held ones and the overflowing one are carried over; the stale init left in the
        // channel is not.
        assert_eq!(hub.carry_count("c"), MAX_PENDING_PER_CLIENT + 1);
        for _ in 0..100 {
            if hub.sse_slot_counts("s") == (0, 0) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(hub.sse_slot_counts("s"), (0, 0), "the slot is released after unregister");
    }

    /// When a newer connection takes over, the old `/events` body ends and its late drop
    /// delivers nothing twice.
    #[tokio::test]
    async fn a_taken_over_events_stream_ends_without_redelivering() {
        let hub = Arc::new(ConnectionHub::new());
        let old = hub.register_sse(Some("c".into()), "s".into(), 2).await;
        assert!(hub.send_init("c", old.generation, JsonRpcMessage::response(json!(1), json!({"clientId": "c"}))).await);
        assert!(hub.send_to_client("c", terminal("t")).await.unwrap());
        let slot = hub.acquire_sse_slot("s").unwrap();
        let mut stream = EventsStream::new(hub.clone(), old, Duration::from_secs(3600), slot);

        let new =hub.register_sse(Some("c".into()), "s".into(), SSE_CHANNEL_CAPACITY).await;
        assert!(hub.send_init("c", new.generation, JsonRpcMessage::response(json!(1), json!({"clientId": "c"}))).await);
        let next = tokio::time::timeout(Duration::from_secs(1), stream.next()).await.expect("ends promptly");
        assert!(next.is_none());
        drop(stream);
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(hub.is_connected("c").await, "the newer connection stays");
        let got: Vec<_> = std::iter::from_fn(|| new.rx.try_recv().ok()).collect();
        assert_eq!(got.len(), 2, "init, then the terminal once: {got:?}");
        assert_eq!(got[1].params.as_ref().unwrap()["execution_id"], "t");
        assert_eq!(hub.carry_count("c"), 0);
    }

    /// A handler dropped after registering but before its stream exists (here: while the
    /// pending-request lookup hangs) unregisters its connection: what was sent to it is
    /// carried over, not held for a stream that never comes, and the slot is released.
    #[tokio::test]
    async fn a_handler_dropped_before_streaming_unregisters() {
        let guests = Arc::new(crate::guest::test_sessions(&["p"]));
        let (token, _, _) = guests.mint_at(crate::guest::now_secs());
        // A KV that accepts connections and never answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kv = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut socks = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                socks.push(sock);
            }
        });
        let hub = Arc::new(ConnectionHub::new());
        let state = sse_state(hub.clone(), &kv, Some(guests));
        let mut handler = Box::pin(sse_handler(
            State(state),
            Query(SseParams { session_token: token.clone(), client_id: Some("c".into()) }),
        ));
        assert!(tokio::time::timeout(Duration::from_millis(200), &mut handler).await.is_err(), "stuck in the lookup");
        assert!(hub.is_connected("c").await);
        assert_eq!(hub.sse_slot_counts(&token), (1, 1));
        assert!(hub.send_to_client("c", terminal("t")).await.unwrap(), "held until init");

        drop(handler);
        for _ in 0..100 {
            if hub.sse_slot_counts(&token) == (0, 0) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!hub.is_connected("c").await, "unregistered");
        assert_eq!(hub.sse_slot_counts(&token), (0, 0), "slot released");
        assert_eq!(hub.carry_count("c"), 1, "the undelivered message is carried over");
        assert!(!hub.send_to_client("c", terminal("u")).await.unwrap(), "no longer reported delivered");
    }

    /// A callback whose synthetic terminal state overflows the connection keeps its request
    /// (202), and both the state and the result are carried over to the reconnection.
    #[tokio::test]
    async fn a_callback_overflowing_on_its_state_keeps_the_result() {
        let (kv, deleted) = mock_kv(vec![("r".into(), pending("c", "s", "e1"))]).await;
        let hub = Arc::new(ConnectionHub::new());
        let reg = hub.register_sse(Some("c".into()), "s".into(), 1).await;
        assert!(hub.send_init("c", reg.generation, JsonRpcMessage::response(json!(1), json!({"clientId": "c"}))).await);
        for i in 0..MAX_PENDING_PER_CLIENT {
            assert!(hub.send_to_client("c", terminal(&i.to_string())).await.unwrap());
        }
        let state = sse_state(hub.clone(), &kv, None);
        assert_eq!(callback(&state, "r").await, axum::http::StatusCode::ACCEPTED);
        assert!(deleted.lock().unwrap().is_empty(), "the request is kept");
        reg.rx.close();
        hub.unregister_connection("c", reg.generation).await;
        assert_eq!(hub.carry_count("c"), MAX_PENDING_PER_CLIENT + 2);

        let back = hub.register_sse(Some("c".into()), "s".into(), SSE_CHANNEL_CAPACITY).await;
        assert!(hub.send_init("c", back.generation, JsonRpcMessage::response(json!(1), json!({"clientId": "c"}))).await);
        let got: Vec<_> = std::iter::from_fn(|| back.rx.try_recv().ok()).collect();
        assert_eq!(got.len(), 1 + MAX_PENDING_PER_CLIENT + 2);
        let state_msg = &got[got.len() - 2];
        assert_eq!(state_msg.method.as_deref(), Some("playbook/state"));
        assert_eq!(state_msg.params.as_ref().unwrap()["execution_id"], "e1");
        let result_msg = got.last().unwrap();
        assert_eq!(result_msg.method.as_deref(), Some("playbook/result"));
        assert_eq!(result_msg.params.as_ref().unwrap()["executionId"], "e1");
    }

    /// The Codex round-9 race: the synthetic terminal state is not delivered (the connection is
    /// at its carry bound, so it is not even kept) and the connection is then drained and
    /// replaced. The result must not be delivered without (or ahead of) its state: the
    /// callback answers 202, the request is kept, and neither message of the pair reaches the
    /// client. A retried callback on the new connection then delivers both, in order (200).
    #[tokio::test]
    async fn a_callback_whose_state_is_not_delivered_never_delivers_its_result() {
        use crate::connection_hub::MAX_CARRY_PER_CLIENT;
        let (kv, deleted) = mock_kv(vec![("r".into(), pending("c", "s", "e1"))]).await;
        let hub = Arc::new(ConnectionHub::new());
        let reg = hub.register_sse(Some("c".into()), "s".into(), 1).await;
        assert!(hub.send_init("c", reg.generation, JsonRpcMessage::response(json!(1), json!({"clientId": "c"}))).await);
        // Channel (init) + held reach the carry bound: nothing more is kept.
        while 1 + hub.pending_count("c") < MAX_CARRY_PER_CLIENT {
            let _ = hub.send_to_client("c", terminal("k")).await.unwrap();
        }
        let state = sse_state(hub.clone(), &kv, None);
        assert_eq!(callback(&state, "r").await, axum::http::StatusCode::ACCEPTED);
        assert!(deleted.lock().unwrap().is_empty(), "the request is kept");

        // The connection drains and is replaced: nothing of e1 comes out of either.
        let mut got: Vec<_> = std::iter::from_fn(|| reg.rx.try_recv().ok()).collect();
        let back = hub.register_sse(Some("c".into()), "s".into(), SSE_CHANNEL_CAPACITY).await;
        assert!(hub.send_init("c", back.generation, JsonRpcMessage::response(json!(1), json!({"clientId": "c"}))).await);
        // Read everything carried over, letting held messages into the channel as it empties.
        loop {
            hub.flush_pending("c", back.generation);
            let Ok(m) = back.rx.try_recv() else { break };
            got.push(m);
        }
        assert_eq!(hub.pending_count("c"), 0);
        let of_e1 = |m: &JsonRpcMessage| {
            let p = m.params.as_ref();
            p.and_then(|p| p.get("execution_id").or(p.get("executionId"))).and_then(|v| v.as_str()) == Some("e1")
        };
        assert!(!got.iter().any(of_e1), "no part of the pair was delivered");

        // A retry (the request is still there) delivers the pair, state first.
        assert_eq!(callback(&state, "r").await, axum::http::StatusCode::OK);
        assert_eq!(deleted.lock().unwrap().as_slice(), ["r".to_string()]);
        let pair: Vec<_> = std::iter::from_fn(|| back.rx.try_recv().ok()).filter(of_e1).collect();
        assert_eq!(pair.len(), 2);
        assert_eq!(pair[0].method.as_deref(), Some("playbook/state"));
        assert_eq!(pair[1].method.as_deref(), Some("playbook/result"));
    }

    /// A mock EHDB KV face over `entries` (key -> value, any bucket): `Get` and `Scan` answer
    /// from it, `Delete` removes and records the key, everything else answers ok. Returns the
    /// address and the deleted keys.
    pub(crate) async fn mock_kv(
        entries: Vec<(String, String)>,
    ) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let store = Arc::new(std::sync::Mutex::new(entries));
        let deleted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let seen = deleted.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (store, seen) = (store.clone(), seen.clone());
                tokio::spawn(async move {
                    loop {
                        let mut len = [0u8; 4];
                        if sock.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
                        if sock.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        let req: serde_json::Value = serde_json::from_slice(&buf).unwrap_or_default();
                        let reply = {
                            let mut store = store.lock().unwrap();
                            if let Some(key) = req["Get"]["key"].as_str() {
                                match store.iter().find(|(k, _)| k == key) {
                                    Some((_, v)) => json!({"ok": true, "value": v}),
                                    None => json!({"ok": true}),
                                }
                            } else if req.get("Scan").is_some() {
                                json!({"ok": true, "entries": *store})
                            } else if let Some(key) = req["Delete"]["key"].as_str() {
                                store.retain(|(k, _)| k != key);
                                seen.lock().unwrap().push(key.to_string());
                                json!({"ok": true})
                            } else {
                                json!({"ok": true})
                            }
                        };
                        let body = serde_json::to_vec(&reply).unwrap();
                        let _ = sock.write_all(&(body.len() as u32).to_be_bytes()).await;
                        let _ = sock.write_all(&body).await;
                    }
                });
            }
        });
        (addr, deleted)
    }

    pub(crate) fn pending(client_id: &str, session: &str, execution_id: &str) -> String {
        serde_json::to_string(&PendingRequest {
            client_id: client_id.into(),
            session_token: session.into(),
            execution_id: execution_id.into(),
            playbook_path: "p".into(),
            created_at: 0,
        })
        .unwrap()
    }

    fn sse_state(hub: Arc<ConnectionHub>, kv: &str, guests: Option<Arc<crate::guest::GuestSessions>>) -> Arc<SseState> {
        Arc::new(SseState {
            connection_hub: hub,
            request_store: Arc::new(RequestStore::new("requests".into(), 300, kv)),
            session_cache: Arc::new(SessionCache::new("sessions".into(), 300, kv)),
            heartbeat_interval_secs: 3600,
            guests,
        })
    }

    async fn callback(state: &Arc<SseState>, request_id: &str) -> axum::http::StatusCode {
        let body = WorkerCallback {
            request_id: request_id.into(),
            execution_id: None,
            status: "COMPLETED".into(),
            data: json!({"ok": true}),
            error: None,
        };
        callback_handler(State(state.clone()), axum::Json(body)).await.into_response().status()
    }

    /// A callback reaches the request's client_id only on a connection of the session that
    /// made the request: another session's connection counts as absent (202, the request is
    /// kept). A legacy request (no recorded session) is still delivered.
    #[tokio::test]
    async fn callbacks_are_delivered_only_to_the_requesting_session() {
        let (kv, deleted) = mock_kv(vec![
            ("r-victim".into(), pending("c", "victim", "e1")),
            ("r-mine".into(), pending("c", "thief", "e2")),
            ("r-legacy".into(), pending("c", "", "e3")),
        ])
        .await;
        let hub = Arc::new(ConnectionHub::new());
        let reg = hub.register_sse(Some("c".into()), "thief".into(), SSE_CHANNEL_CAPACITY).await;
        assert!(hub.send_init("c", reg.generation, JsonRpcMessage::response(json!(1), json!({"clientId": "c"}))).await);
        let _ = reg.rx.try_recv();
        let state = sse_state(hub.clone(), &kv, None);

        assert_eq!(callback(&state, "r-victim").await, axum::http::StatusCode::ACCEPTED);
        assert!(reg.rx.try_recv().is_err(), "nothing reaches the other session");
        assert!(deleted.lock().unwrap().is_empty(), "the victim's request is kept");

        assert_eq!(callback(&state, "r-mine").await, axum::http::StatusCode::OK);
        assert_eq!(callback(&state, "r-legacy").await, axum::http::StatusCode::OK);
        let got: Vec<_> = std::iter::from_fn(|| reg.rx.try_recv().ok())
            .filter(|m| m.method.as_deref() == Some("playbook/result"))
            .map(|m| m.params.unwrap()["executionId"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(got, ["e2", "e3"]);
        assert_eq!(*deleted.lock().unwrap(), ["r-mine", "r-legacy"]);
    }

    /// Progress goes only to a connection of the requesting session.
    #[tokio::test]
    async fn progress_is_delivered_only_to_the_requesting_session() {
        let (kv, _) = mock_kv(vec![("r".into(), pending("c", "victim", "e1"))]).await;
        let hub = Arc::new(ConnectionHub::new());
        let reg = hub.register_sse(Some("c".into()), "thief".into(), SSE_CHANNEL_CAPACITY).await;
        assert!(hub.send_init("c", reg.generation, JsonRpcMessage::response(json!(1), json!({"clientId": "c"}))).await);
        let _ = reg.rx.try_recv();
        let state = sse_state(hub, &kv, None);
        let update = ProgressUpdate { request_id: "r".into(), execution_id: None, step: None, message: None, progress: Some(0.5) };
        let _ = progress_handler(State(state), axum::Json(update)).await.into_response();
        assert!(reg.rx.try_recv().is_err());
    }

    /// Past the per-session `/events` limit the handler answers 429 with `Retry-After`
    /// before opening a stream; a freed slot lets the next connection in.
    #[tokio::test]
    async fn events_over_the_session_limit_get_429() {
        let guests = Arc::new(crate::guest::test_sessions(&["p"]));
        let (token, _, _) = guests.mint_at(crate::guest::now_secs());
        let hub = Arc::new(ConnectionHub::with_sse_limits(1, 10));
        let (kv, _) = mock_kv(Vec::new()).await;
        let state = sse_state(hub.clone(), &kv, Some(guests));
        let params = || Query(SseParams { session_token: token.clone(), client_id: None });

        let held = hub.acquire_sse_slot(&token).unwrap();
        let resp = sse_handler(State(state.clone()), params()).await;
        assert_eq!(resp.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(resp.headers()[axum::http::header::RETRY_AFTER], SSE_LIMIT_RETRY_AFTER_SECS.to_string());
        assert_eq!(hub.connection_count().await, 0, "no connection registered");
        assert_eq!(hub.sse_slot_counts(&token), (1, 1));

        drop(held);
        let resp = sse_handler(State(state), params()).await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert_eq!(hub.sse_slot_counts(&token), (1, 1), "the open stream holds its slot");
        drop(resp);
        for _ in 0..100 {
            if hub.sse_slot_counts(&token) == (0, 0) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(hub.sse_slot_counts(&token), (0, 0), "released when the stream ends");
        assert_eq!(hub.connection_count().await, 0);
    }

    /// Past the per-pod `/events` limit the handler answers 429 too.
    #[tokio::test]
    async fn events_over_the_pod_limit_get_429() {
        let guests = Arc::new(crate::guest::test_sessions(&["p"]));
        let (token, _, _) = guests.mint_at(crate::guest::now_secs());
        let hub = Arc::new(ConnectionHub::with_sse_limits(10, 1));
        let (kv, _) = mock_kv(Vec::new()).await;
        let state = sse_state(hub.clone(), &kv, Some(guests));
        let _other = hub.acquire_sse_slot("someone-else").unwrap();
        let resp = sse_handler(State(state), Query(SseParams { session_token: token, client_id: None })).await;
        assert_eq!(resp.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(axum::http::header::RETRY_AFTER));
    }

    /// Pending-request recovery lists only the caller's session's requests.
    #[test]
    fn pending_requests_are_filtered_by_session() {
        let req = |session: &str| PendingRequest {
            client_id: "c".into(),
            session_token: session.into(),
            execution_id: "e".into(),
            playbook_path: "p".into(),
            created_at: 0,
        };
        let kept = pending_for_session(vec![("r1".into(), req("mine")), ("r2".into(), req("theirs"))], "mine");
        assert_eq!(kept.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["r1"]);
    }
}
