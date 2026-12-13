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
use crate::connection_hub::{ConnectionHub, JsonRpcMessage, SseReceiver, SseRegistration, SSE_CHANNEL_CAPACITY};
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

    let stream = EventsStream::new(
        state.connection_hub.clone(),
        registration,
        Duration::from_secs(state.heartbeat_interval_secs),
    );

    Sse::new(stream)
        .keep_alive(
            axum::response::sse::KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ping"),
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

/// The `/events` body: messages from the connection's channel plus a heartbeat (both flush
/// held messages in as room frees up). It ends as soon as the hub signals this connection to
/// close (held-message overflow, or a newer connection with the same client_id), so the
/// client reconnects. On drop it closes its channel and unregisters exactly its own
/// connection generation; the hub (which shares the receiver) carries over whatever was still
/// queued, so nothing undroppable is lost. When a newer connection takes over, the hub drains
/// this channel at that moment, so nothing is delivered twice.
struct EventsStream {
    hub: Arc<ConnectionHub>,
    client_id: String,
    generation: u64,
    rx: SseReceiver,
    heartbeat: tokio::time::Interval,
    closed: Pin<Box<dyn Future<Output = ()> + Send>>,
    ended: bool,
}

impl EventsStream {
    fn new(hub: Arc<ConnectionHub>, registration: SseRegistration, heartbeat: Duration) -> Self {
        let mut signal = registration.closed;
        Self {
            hub,
            client_id: registration.client_id,
            generation: registration.generation,
            rx: registration.rx,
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
        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(message)) => {
                // The read freed a slot: move held messages in.
                this.hub.flush_pending(&this.client_id, this.generation);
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
            this.hub.flush_pending(&this.client_id, this.generation);
            let ping = JsonRpcMessage::notification("ping", serde_json::json!({}));
            return Poll::Ready(Some(Ok(to_event(&ping))));
        }
        Poll::Pending
    }
}

impl Drop for EventsStream {
    fn drop(&mut self) {
        // New sends now fail (a callback keeps its request); what is queued stays for the hub.
        self.rx.close();
        let hub = self.hub.clone();
        let client_id = std::mem::take(&mut self.client_id);
        let generation = self.generation;
        tokio::spawn(async move {
            hub.unregister_connection(&client_id, generation).await;
            tracing::info!(
                "SSE connection closed: client_id={}, generation={}",
                &client_id[..8.min(client_id.len())],
                generation
            );
        });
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
    let state_sent = state
        .connection_hub
        .send_to_client(&pending_request.client_id, state_message)
        .await
        .unwrap_or(false);
    if state_sent {
        tracing::info!(
            "Synthetic playbook/state delivered: request_id={}, execution_id={}, event_type={}",
            &callback.request_id[..8.min(callback.request_id.len())],
            &resolved_execution_id[..8.min(resolved_execution_id.len())],
            state_event_type,
        );
    } else {
        // Client not registered or its mpsc sender is already closed.
        // The SPA's waitForExecutionCompletion(executionId) will never
        // resolve for this execution — the browser will hang at
        // "Muno is planning…" until the 15 s SSE-drop grace fires.
        // This is the fingerprint to grep for in post-incident triage.
        tracing::info!(
            "Synthetic playbook/state NOT delivered (client absent): \
             request_id={}, execution_id={}, client_id={}, event_type={}",
            &callback.request_id[..8.min(callback.request_id.len())],
            &resolved_execution_id[..8.min(resolved_execution_id.len())],
            &pending_request.client_id[..8.min(pending_request.client_id.len())],
            state_event_type,
        );
    }

    // Send to client
    let sent = state
        .connection_hub
        .send_to_client(&pending_request.client_id, message)
        .await
        .unwrap_or(false);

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
        .send_to_client(&pending_request.client_id, message)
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
mod tests {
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
        let mut stream = EventsStream::new(hub.clone(), reg, Duration::from_secs(3600));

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
        // The held ones are carried over; the stale init left in the channel is not.
        assert_eq!(hub.carry_count("c"), MAX_PENDING_PER_CLIENT);
    }

    /// When a newer connection takes over, the old `/events` body ends and its late drop
    /// delivers nothing twice.
    #[tokio::test]
    async fn a_taken_over_events_stream_ends_without_redelivering() {
        let hub = Arc::new(ConnectionHub::new());
        let old = hub.register_sse(Some("c".into()), "s".into(), 2).await;
        assert!(hub.send_init("c", old.generation, JsonRpcMessage::response(json!(1), json!({"clientId": "c"}))).await);
        assert!(hub.send_to_client("c", terminal("t")).await.unwrap());
        let mut stream = EventsStream::new(hub.clone(), old, Duration::from_secs(3600));

        let new = hub.register_sse(Some("c".into()), "s".into(), SSE_CHANNEL_CAPACITY).await;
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
