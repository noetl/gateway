//! **L1 T3 — the EHDB events feed as the gateway's lifecycle source.**
//!
//! The gateway forwards execution-lifecycle events to SPA clients over SSE.
//!
//! **This is the only source.** It was written as the EHDB-sourced twin of a
//! core-NATS subscribe on `noetl.events.>`, selectable via `NOETL_EVENT_SOURCE`
//! so cutover and rollback were a flag flip. T5 deleted NATS
//! (noetl/ai-meta#194), and `main.rs` now starts this listener
//! **unconditionally** once `NOETL_EVENT_FEED_ADDR` is non-empty — there is no
//! mode branch and no other path.
//!
//! Consequences worth knowing before editing:
//!
//! - `NOETL_EVENT_SOURCE` is **read by nothing**. It is still set to `ehdb` on
//!   the prod Deployment, where it has no effect.
//! - The `EventSourceMode` enum that used to sit here is **gone**
//!   (noetl/ai-meta#243). It was unreachable — `from_env_value` was called only
//!   from this file's own tests — and its catch-all `_ => Nats` was the
//!   gateway's last dead-default, laundering unset / typo / stale into a
//!   transport that no longer exists. Hardening a parser nothing calls would
//!   have been theatre; the honest fix for unreachable code is to remove it.
//!   `the_feed_listener_has_no_mode_branch` keeps it from coming back.
//!
//! ⚠ The disposition note here previously pointed at noetl/ai-meta#242. That
//! issue is closed and is about metric recorders with no callers — a different
//! finding of the same family, but not this one. Corrected rather than left as a
//! dangling reference to a closed issue.
//!
//! **Why a hand-rolled SSE reader instead of depending on `ehdb-feed`.** The
//! gateway is a thin HTTP edge; pulling in the feed crate would drag the whole
//! L0 engine — the durable log, its substrate, Arrow — into a process that only
//! ever *reads a socket*. The wire format is deliberately minimal and is
//! documented as a stable contract in `ehdb-feed/src/sse.rs`:
//!
//! ```text
//! GET /feed?shard=0&cursor=0        (or Last-Event-ID: <sort_key> on reconnect)
//! -> Content-Type: text/event-stream
//!    id: 1
//!    data: {"global_sequence":1,...}
//! ```
//!
//! So this reads it directly. [`parse_sse_frame`] pins the parse, and the
//! resume contract below pins the reconnect behaviour.
//!
//! **Resume is the real upgrade over NATS here.** A core NATS subscriber sees
//! only what is published while it is connected — a gateway restart silently
//! loses every event in the gap, which is why an SPA can hang on
//! `Muno is planning…` after a redeploy. The feed cursor makes reconnect exact:
//! the reader remembers the last `id:` it saw and resumes from it, so the gap is
//! replayed rather than lost.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};

use crate::connection_hub::{ConnectionHub, JsonRpcMessage};
use crate::execution_stream::ExecutionStreams;
use crate::request_store::RequestStore;

/// One parsed SSE frame: the feed cursor and the event payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedFrame {
    pub id: Option<u64>,
    pub data: String,
}

/// Parse one SSE frame (the lines between blank-line separators).
///
/// Multi-line `data:` fields are joined with `\n` per the SSE spec. A frame with
/// no `data:` is not an event (it may be a comment/keepalive) and yields `None`.
pub fn parse_sse_frame(frame: &str) -> Option<FeedFrame> {
    let mut id = None;
    let mut data_lines: Vec<&str> = Vec::new();
    for line in frame.lines() {
        // A leading colon is an SSE comment — the keepalive shape.
        if line.starts_with(':') {
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "id" => id = value.trim().parse::<u64>().ok(),
            "data" => data_lines.push(value),
            _ => {}
        }
    }
    if data_lines.is_empty() {
        return None;
    }
    Some(FeedFrame {
        id,
        data: data_lines.join("\n"),
    })
}

/// The record the feed carries. Only `payload` matters to the gateway — it is
/// the same `to_stream_json()` body the server publishes to NATS, so the
/// downstream [`crate::playbook_state::build_state_message`] path is identical
/// on both transports.
fn payload_from_record(data: &str) -> Option<Value> {
    let record: Value = serde_json::from_str(data).ok()?;
    // `payload` is a JSON *string* holding the event object.
    match record.get("payload") {
        Some(Value::String(s)) => serde_json::from_str(s).ok(),
        Some(v @ Value::Object(_)) => Some(v.clone()),
        _ => None,
    }
}

/// Start the EHDB-sourced lifecycle listener. Reconnects forever with backoff,
/// resuming from the last cursor it saw.
pub async fn start_ehdb_feed_listener(
    feed_addr: &str,
    execution_streams: Arc<ExecutionStreams>,
    request_store: Arc<RequestStore>,
    connection_hub: Arc<ConnectionHub>,
) -> anyhow::Result<()> {
    let addr = feed_addr.to_string();
    tracing::info!(%addr, "Subscribing to execution lifecycle events on the EHDB feed");
    let legacy = spawn_legacy_delivery(request_store, connection_hub);
    tokio::spawn(async move {
        // The resume cursor survives reconnects — that is the whole point.
        let mut cursor: u64 = 0;
        let mut backoff = Duration::from_millis(250);
        loop {
            match run_feed_connection(&addr, &mut cursor, &execution_streams, &legacy).await {
                Ok(()) => {
                    crate::ingress::record_event_feed_reconnect("ended");
                    tracing::warn!(%addr, cursor, "EHDB lifecycle feed ended; reconnecting");
                    backoff = Duration::from_millis(250);
                }
                Err(error) => {
                    crate::ingress::record_event_feed_reconnect("error");
                    tracing::warn!(%addr, cursor, %error, "EHDB lifecycle feed error; reconnecting");
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    });
    Ok(())
}

/// Messages queued for the legacy `/events` route; past this, non-terminal ones are dropped.
pub const LEGACY_QUEUE_CAPACITY: usize = 256;
/// Executions whose terminal message is held while the legacy queue is full (latest terminal
/// per execution); past this, the oldest is evicted.
pub const PENDING_TERMINAL_CAPACITY: usize = 4096;
/// The delivery task also checks for pending terminals this often, as a backstop to the notify.
const PENDING_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
/// At most one "dropped" warning per this interval.
const DROP_WARN_INTERVAL: Duration = Duration::from_secs(10);

/// Terminal messages that found the legacy queue full: the latest per execution, in arrival
/// order, bounded by [`PENDING_TERMINAL_CAPACITY`].
#[derive(Default)]
struct PendingTerminals {
    by_execution: HashMap<String, (u64, JsonRpcMessage)>,
    /// `(execution_id, seq)`; entries whose seq no longer matches `by_execution` are stale.
    order: VecDeque<(String, u64)>,
    next_seq: u64,
}

impl PendingTerminals {
    /// Hold `message` as `execution_id`'s pending terminal; returns how many were evicted.
    fn push(&mut self, execution_id: String, message: JsonRpcMessage, capacity: usize) -> u64 {
        self.next_seq += 1;
        let seq = self.next_seq;
        self.by_execution.insert(execution_id.clone(), (seq, message));
        self.order.push_back((execution_id, seq));
        let mut evicted = 0;
        while self.by_execution.len() > capacity {
            let Some((id, seq)) = self.order.pop_front() else {
                break;
            };
            if self.by_execution.get(&id).is_some_and(|(s, _)| *s == seq) {
                self.by_execution.remove(&id);
                evicted += 1;
            }
        }
        // Repeated terminals for one execution leave stale order entries; keep them bounded.
        if self.order.len() > 2 * capacity.max(1) {
            let live = &self.by_execution;
            self.order
                .retain(|(id, seq)| live.get(id).is_some_and(|(s, _)| s == seq));
        }
        evicted
    }

    /// Take every pending terminal, oldest first.
    fn drain(&mut self) -> Vec<(String, JsonRpcMessage)> {
        let mut out = Vec::with_capacity(self.by_execution.len());
        for (id, seq) in self.order.drain(..) {
            if self.by_execution.get(&id).is_some_and(|(s, _)| *s == seq) {
                if let Some((_, message)) = self.by_execution.remove(&id) {
                    out.push((id, message));
                }
            }
        }
        self.by_execution.clear();
        out
    }
}

/// The legacy `/events` hand-off: compact `(execution_id, message)` pairs, built before
/// queueing so the queue never holds full payloads (with `result`). The feed loop never waits
/// on it: a non-terminal message that finds the queue full is dropped, and a terminal one is
/// held in [`PendingTerminals`] for the delivery task, which is woken by `notify`.
pub struct LegacyQueue {
    tx: mpsc::Sender<(String, JsonRpcMessage)>,
    hub: Arc<ConnectionHub>,
    pending: Arc<Mutex<PendingTerminals>>,
    pending_capacity: usize,
    notify: Arc<Notify>,
    dropped: AtomicU64,
    evicted: AtomicU64,
    last_warn: Mutex<Option<Instant>>,
}

impl LegacyQueue {
    fn new(tx: mpsc::Sender<(String, JsonRpcMessage)>, hub: Arc<ConnectionHub>) -> Self {
        Self {
            tx,
            hub,
            pending: Arc::default(),
            pending_capacity: PENDING_TERMINAL_CAPACITY,
            notify: Arc::new(Notify::new()),
            dropped: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            last_warn: Mutex::new(None),
        }
    }

    fn lock_pending(&self) -> std::sync::MutexGuard<'_, PendingTerminals> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue the client message for `payload`, if it has one and this pod has `/events`
    /// clients. Never waits for room: non-terminal messages are dropped when the queue is
    /// full; terminal ones go to the pending-terminal store and wake the delivery task.
    async fn enqueue(&self, payload: &Value) {
        if self.hub.connection_count().await == 0 {
            return;
        }
        // `None` for the subject-derived id: the EHDB feed carries no subject tail, and the
        // payload's `execution_id` is the reliable source anyway.
        let Some(message) = crate::playbook_state::build_state_message(None, payload) else {
            return;
        };
        let Some(execution_id) = message
            .params
            .as_ref()
            .and_then(|params| params.get("execution_id"))
            .and_then(|value| value.as_str())
            .map(ToString::to_string)
        else {
            return;
        };
        match self.tx.try_send((execution_id, message)) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full((execution_id, message))) => {
                if is_terminal(payload) {
                    let evicted = self.lock_pending().push(execution_id, message, self.pending_capacity);
                    self.notify.notify_one();
                    if evicted > 0 {
                        self.evicted.fetch_add(evicted, Ordering::Relaxed);
                        self.warn_drops();
                    }
                } else {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    self.warn_drops();
                }
            }
        }
    }

    /// Warn at most once per [`DROP_WARN_INTERVAL`] with the counts since the last warning.
    fn warn_drops(&self) {
        let mut last = self.last_warn.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if last.is_none_or(|t| now.duration_since(t) >= DROP_WARN_INTERVAL) {
            *last = Some(now);
            let dropped = self.dropped.swap(0, Ordering::Relaxed);
            let evicted = self.evicted.swap(0, Ordering::Relaxed);
            tracing::warn!(
                dropped,
                evicted_terminals = evicted,
                "legacy /events delivery queue full; dropped lifecycle events"
            );
        }
    }
}

/// `playbook.completed` / `playbook.failed` (either spelling).
fn is_terminal(payload: &Value) -> bool {
    payload
        .get("event_type")
        .or_else(|| payload.get("type"))
        .and_then(Value::as_str)
        .is_some_and(|t| {
            matches!(
                t,
                "playbook.completed" | "playbook_completed" | "playbook.failed" | "playbook_failed"
            )
        })
}

/// Start the task that performs legacy request-store delivery, so its KV scan never blocks
/// the feed loop or [`ExecutionStreams::publish`].
fn spawn_legacy_delivery(request_store: Arc<RequestStore>, connection_hub: Arc<ConnectionHub>) -> LegacyQueue {
    let (tx, rx) = mpsc::channel::<(String, JsonRpcMessage)>(LEGACY_QUEUE_CAPACITY);
    let queue = LegacyQueue::new(tx, connection_hub.clone());
    let pending = queue.pending.clone();
    let notify = queue.notify.clone();
    tokio::spawn(run_legacy_delivery(rx, pending, notify, move |execution_id, message| {
        let request_store = request_store.clone();
        let hub = connection_hub.clone();
        async move { deliver_legacy(&execution_id, message, &request_store, &hub).await }
    }));
    queue
}

/// The legacy delivery loop: after each queued message, and whenever woken (notify, or every
/// [`PENDING_FLUSH_INTERVAL`]), deliver every pending terminal. Ends when the queue closes.
async fn run_legacy_delivery<F, Fut>(
    mut rx: mpsc::Receiver<(String, JsonRpcMessage)>,
    pending: Arc<Mutex<PendingTerminals>>,
    notify: Arc<Notify>,
    deliver: F,
) where
    F: Fn(String, JsonRpcMessage) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    loop {
        let open = tokio::select! {
            item = rx.recv() => match item {
                Some((execution_id, message)) => {
                    deliver(execution_id, message).await;
                    true
                }
                None => false,
            },
            _ = notify.notified() => true,
            _ = tokio::time::sleep(PENDING_FLUSH_INTERVAL) => true,
        };
        let terminals = pending.lock().unwrap_or_else(|e| e.into_inner()).drain();
        for (execution_id, message) in terminals {
            deliver(execution_id, message).await;
        }
        if !open {
            return;
        }
    }
}

/// One connection's lifetime: request the feed from `cursor`, then forward
/// frames until the socket ends. Advances `cursor` as frames arrive so a
/// reconnect resumes exactly.
async fn run_feed_connection(
    addr: &str,
    cursor: &mut u64,
    execution_streams: &ExecutionStreams,
    legacy: &LegacyQueue,
) -> anyhow::Result<()> {
    let mut sock = TcpStream::connect(addr).await?;
    sock.set_nodelay(true)?;
    // `Last-Event-ID` is the reconnect form; the writer gives it precedence over
    // the query cursor, and sending both is what the wire contract expects.
    let req = format!(
        "GET /feed?shard=0&cursor={c} HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\
         Last-Event-ID: {c}\r\nConnection: keep-alive\r\n\r\n",
        c = *cursor
    );
    sock.write_all(req.as_bytes()).await?;
    sock.flush().await?;

    let mut reader = BufReader::new(sock);
    let mut line = String::new();
    let mut frame = String::new();
    let mut in_body = false;

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(()); // clean EOF — reconnect
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);

        if !in_body {
            // Skip the HTTP response head; the blank line ends it.
            if trimmed.is_empty() {
                in_body = true;
            }
            continue;
        }

        if !trimmed.is_empty() {
            frame.push_str(trimmed);
            frame.push('\n');
            continue;
        }

        // Blank line — frame complete.
        if let Some(parsed) = parse_sse_frame(&frame) {
            if let Some(id) = parsed.id {
                *cursor = id;
            }
            if let Some(payload) = payload_from_record(&parsed.data) {
                forward(payload, execution_streams, legacy).await;
            }
        }
        frame.clear();
    }
}

/// Forward one event payload: first to the per-execution streams
/// ([`crate::execution_stream`], in-memory, independent of the request store),
/// then to whichever `/events` clients are waiting on its execution — the same
/// routing the NATS path performed, deliberately sharing `build_state_message`
/// so both transports produce identical client messages.
///
/// The legacy delivery is handed to a bounded queue drained by its own task, so the KV scan
/// never blocks this loop; see [`LegacyQueue::enqueue`] for the drop policy.
async fn forward(payload: Value, execution_streams: &ExecutionStreams, legacy: &LegacyQueue) {
    if let Some(frame) = crate::execution_stream::build_frame(&payload) {
        execution_streams.publish(frame);
    }
    legacy.enqueue(&payload).await;
}

/// Deliver one prebuilt message to the `/events` clients waiting on its execution.
async fn deliver_legacy(
    execution_id: &str,
    message: JsonRpcMessage,
    request_store: &Arc<RequestStore>,
    connection_hub: &Arc<ConnectionHub>,
) {
    // The request-bucket scan below is per event; with no `/events` client on THIS pod there
    // is nobody to deliver to (this also keeps a cursor-0 replay from becoming a scan storm).
    if connection_hub.connection_count().await == 0 {
        return;
    }
    for (_, pending) in request_store.get_by_execution(execution_id).await {
        // Only to a connection of the session that made the request.
        let _ = connection_hub
            .send_to_client_for_session(&pending.client_id, &pending.session_token, message.clone())
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The listener has exactly one source, and no env var selects it.
    ///
    /// This replaces `mode_defaults_to_nats_and_falls_back_safely`, which
    /// asserted that an unrecognised `NOETL_EVENT_SOURCE` fell back to `nats` —
    /// a property that stopped being a safety net when T5 deleted NATS, and that
    /// was being asserted about a function nothing called.
    ///
    /// Guards the replacement invariant by COUNTING, so reintroducing a mode
    /// branch fails here rather than passing silently: `start_ehdb_feed_listener`
    /// must remain the only entry point, gated on an address rather than a mode.
    #[test]
    fn the_feed_listener_has_no_mode_branch() {
        // Scan only the NON-TEST half of the file.
        //
        // `include_str!` pulls in this test too, so a guard that searches the
        // whole file matches its own text: first on the identifier in the doc
        // comment, then — after that was "fixed" — on the needle written into the
        // assertion itself. Two self-matches in a row is the lesson: a guard must
        // search code it does not itself contain.
        let src = include_str!("event_feed.rs");
        let code = src
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("this file has a test module; the split marker must exist");
        assert!(
            !code.contains("enum EventSourceMode"),
            "the dead mode enum is back; if a second source is genuinely needed it \
             needs a strict parser (noetl/ai-meta#243), not a catch-all"
        );
        assert!(
            !code.contains("_ => Self::Nats"),
            "a catch-all fallback to a transport deleted at T5 is back \
             (noetl/ai-meta#243)"
        );
        let main_src = include_str!("main.rs");
        assert!(
            main_src.contains("start_ehdb_feed_listener"),
            "the listener must still be started"
        );
        assert!(
            !main_src.contains("NOETL_EVENT_SOURCE"),
            "NOETL_EVENT_SOURCE must stay unread — it is set on the prod \
             Deployment and has no effect (noetl/ai-meta#243)"
        );

        // Positive control: the comment-stripping filter must not be what makes
        // the assertions above pass. If this fails, the filter ate real code and
        // the guard is measuring nothing.
        assert!(
            code.contains("start_ehdb_feed_listener"),
            "the code filter removed real code — the guard above is vacuous"
        );
    }

    #[test]
    fn parses_the_documented_frame_shape() {
        let f = parse_sse_frame("id: 7\ndata: {\"global_sequence\":7}\n").unwrap();
        assert_eq!(f.id, Some(7));
        assert_eq!(f.data, "{\"global_sequence\":7}");
    }

    #[test]
    fn joins_multiline_data_and_ignores_comments() {
        let f = parse_sse_frame(": keepalive\nid: 3\ndata: line1\ndata: line2\n").unwrap();
        assert_eq!(f.id, Some(3));
        assert_eq!(f.data, "line1\nline2");
    }

    #[test]
    fn a_frame_without_data_is_not_an_event() {
        // A bare keepalive must not be mistaken for an event.
        assert!(parse_sse_frame(": keepalive\n").is_none());
        assert!(parse_sse_frame("id: 9\n").is_none());
    }

    /// The record wraps the event as a JSON *string* in `payload` — the shape
    /// the server publishes. Getting this wrong would silently forward nothing.
    #[test]
    fn extracts_the_event_object_from_the_record_payload() {
        let record = serde_json::json!({
            "global_sequence": 12,
            "execution_id": "7",
            "payload": "{\"event_type\":\"step.exit\",\"execution_id\":\"7\"}"
        })
        .to_string();
        let payload = payload_from_record(&record).unwrap();
        assert_eq!(payload["event_type"], "step.exit");
        assert_eq!(payload["execution_id"], "7");
    }

    #[test]
    fn tolerates_a_record_whose_payload_is_already_an_object() {
        let record = serde_json::json!({
            "payload": {"event_type": "playbook.completed", "execution_id": "9"}
        })
        .to_string();
        let payload = payload_from_record(&record).unwrap();
        assert_eq!(payload["event_type"], "playbook.completed");
    }

    #[test]
    fn a_malformed_record_yields_no_payload_rather_than_panicking() {
        assert!(payload_from_record("not json").is_none());
        assert!(payload_from_record("{}").is_none());
        assert!(payload_from_record(r#"{"payload": 5}"#).is_none());
    }

    /// A legacy queue over a hub with one connected `/events` client (or none).
    async fn legacy_queue(
        capacity: usize,
        connected: bool,
    ) -> (LegacyQueue, mpsc::Receiver<(String, JsonRpcMessage)>) {
        let hub = Arc::new(ConnectionHub::new());
        if connected {
            // The hub keeps the channel open (it shares the receiver).
            hub.register_sse(Some("c1".into()), "tok".into(), crate::connection_hub::SSE_CHANNEL_CAPACITY).await;
        }
        let (tx, rx) = mpsc::channel(capacity);
        (LegacyQueue::new(tx, hub), rx)
    }

    /// Every payload feeds the per-execution streams first, then a compact message (no
    /// `result`) is queued for the legacy route.
    #[tokio::test]
    async fn forward_feeds_execution_streams_before_the_legacy_route() {
        let streams = Arc::new(ExecutionStreams::new());
        let (legacy, mut legacy_rx) = legacy_queue(LEGACY_QUEUE_CAPACITY, true).await;
        let mut sub = streams.subscribe("77", "tok").unwrap();
        let event = serde_json::json!({
            "event_type": "step.exit", "execution_id": 77, "event_id": 5,
            "node_name": "fetch", "result": {"data": "big"}, "context": {"k": "secret"},
        });
        forward(event.clone(), &streams, &legacy).await;
        let frame = sub.rx.try_recv().expect("delivered to the execution stream");
        assert_eq!(frame.execution_id, "77");
        assert_eq!(frame.value()["params"]["result"], serde_json::json!({"data": "big"}));
        let (id, message) = legacy_rx.try_recv().expect("queued for the legacy route");
        assert_eq!(id, "77");
        let wire = serde_json::to_string(&message).unwrap();
        assert!(wire.contains("playbook/state") || wire.contains("step.exit"), "{wire}");
        assert!(!wire.contains("big") && !wire.contains("secret"), "compact, no result: {wire}");

        let done = serde_json::json!({"event_type": "playbook_completed", "execution_id": 77});
        forward(done, &streams, &legacy).await;
        assert!(streams.cached_terminal("77").is_some());
    }

    /// With no `/events` client on this pod nothing is queued.
    #[tokio::test]
    async fn nothing_is_queued_without_legacy_clients() {
        let streams = Arc::new(ExecutionStreams::new());
        let (legacy, mut legacy_rx) = legacy_queue(4, false).await;
        forward(
            serde_json::json!({"event_type": "step.exit", "execution_id": 79}),
            &streams,
            &legacy,
        )
        .await;
        assert!(legacy_rx.try_recv().is_err());
    }

    fn event_type(message: &JsonRpcMessage) -> String {
        message.params.as_ref().unwrap()["event_type"].as_str().unwrap().to_string()
    }

    /// A terminal event that finds the legacy queue full is held as pending, without the feed
    /// loop waiting, and the delivery task is woken.
    #[tokio::test]
    async fn a_terminal_event_on_a_full_queue_is_held_without_waiting() {
        let streams = Arc::new(ExecutionStreams::new());
        let (legacy, _legacy_rx) = legacy_queue(1, true).await;
        let step = serde_json::json!({"event_type": "step.exit", "execution_id": 80});
        forward(step.clone(), &streams, &legacy).await;
        forward(step, &streams, &legacy).await;
        let done = serde_json::json!({"event_type": "playbook.failed", "execution_id": 80});
        tokio::time::timeout(Duration::from_millis(100), forward(done, &streams, &legacy))
            .await
            .expect("the feed loop never waits on legacy delivery");
        // The progress drop was counted and reported (the warning resets the counters).
        assert!(legacy.last_warn.lock().unwrap().is_some());
        assert_eq!(legacy.evicted.load(Ordering::Relaxed), 0);
        let pending = legacy.lock_pending().drain();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, "80");
        assert_eq!(event_type(&pending[0].1), "playbook.failed");
        // The notify permit is stored for the delivery task.
        tokio::time::timeout(Duration::from_millis(100), legacy.notify.notified())
            .await
            .expect("delivery task woken");
    }

    /// The delivery task delivers a pending terminal when notified, even with the queue
    /// stalled behind it, and after each queued message.
    #[tokio::test]
    async fn the_delivery_task_flushes_pending_terminals() {
        let hub = Arc::new(ConnectionHub::new());
        let (tx, rx) = mpsc::channel(1);
        let legacy = LegacyQueue::new(tx.clone(), hub);
        let delivered = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let sink = delivered.clone();
        let task = tokio::spawn(run_legacy_delivery(
            rx,
            legacy.pending.clone(),
            legacy.notify.clone(),
            move |id, message| {
                let sink = sink.clone();
                async move { sink.lock().unwrap().push((id, event_type(&message))) }
            },
        ));
        let terminal = |id: &str| {
            crate::playbook_state::build_state_message(
                None,
                &serde_json::json!({"event_type": "playbook.completed", "execution_id": id}),
            )
            .unwrap()
        };
        let evicted = legacy.lock_pending().push("81".into(), terminal("81"), 8);
        assert_eq!(evicted, 0);
        legacy.notify.notify_one();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(*delivered.lock().unwrap(), [("81".to_string(), "playbook.completed".to_string())]);

        let step = crate::playbook_state::build_state_message(
            None,
            &serde_json::json!({"event_type": "step.exit", "execution_id": "82"}),
        )
        .unwrap();
        legacy.lock_pending().push("83".into(), terminal("83"), 8);
        tx.send(("82".into(), step)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let got: Vec<String> = delivered.lock().unwrap().iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(got, ["81", "82", "83"]);
        drop((tx, legacy));
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("ends when the queue closes")
            .unwrap();
    }

    /// The pending store keeps the latest terminal per execution and evicts the oldest
    /// execution only past its capacity.
    #[test]
    fn pending_terminals_are_latest_per_execution_and_bounded() {
        let msg = |t: &str| JsonRpcMessage::notification("playbook/state", serde_json::json!({"event_type": t}));
        let mut pending = PendingTerminals::default();
        assert_eq!(pending.push("a".into(), msg("playbook.completed"), 2), 0);
        assert_eq!(pending.push("a".into(), msg("playbook.failed"), 2), 0);
        assert_eq!(pending.push("b".into(), msg("playbook.completed"), 2), 0);
        assert_eq!(pending.push("c".into(), msg("playbook.completed"), 2), 1, "a evicted");
        let drained = pending.drain();
        let ids: Vec<&str> = drained.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, ["b", "c"]);
        assert!(pending.drain().is_empty());

        // Repeated terminals for one execution keep one entry and a bounded order queue.
        for _ in 0..100 {
            pending.push("x".into(), msg("playbook.completed"), 4);
        }
        assert!(pending.order.len() <= 8);
        let drained = pending.drain();
        assert_eq!(drained.len(), 1);
        assert_eq!(event_type(&drained[0].1), "playbook.completed");
    }

    /// Legacy delivery reaches a request's client_id only on a connection of the session that
    /// made the request; a legacy record (no session) is still delivered.
    #[tokio::test]
    async fn legacy_delivery_skips_another_sessions_connection() {
        use crate::sse::tests::{mock_kv, pending};
        let (kv, _) = mock_kv(vec![
            ("r1".into(), pending("c", "victim", "90")),
            ("r2".into(), pending("c", "", "91")),
        ])
        .await;
        let store = Arc::new(RequestStore::new("requests".into(), 300, &kv));
        let hub = Arc::new(ConnectionHub::new());
        let reg = hub.register_sse(Some("c".into()), "thief".into(), crate::connection_hub::SSE_CHANNEL_CAPACITY).await;
        let init = JsonRpcMessage::response(serde_json::json!(1), serde_json::json!({"clientId": "c"}));
        assert!(hub.send_init("c", reg.generation, init).await);
        let _ = reg.rx.try_recv();
        let terminal = |id: &str| {
            crate::playbook_state::build_state_message(
                None,
                &serde_json::json!({"event_type": "playbook.completed", "execution_id": id}),
            )
            .unwrap()
        };

        deliver_legacy("90", terminal("90"), &store, &hub).await;
        assert!(reg.rx.try_recv().is_err(), "nothing reaches the other session");
        deliver_legacy("91", terminal("91"), &store, &hub).await;
        let got = reg.rx.try_recv().expect("legacy record delivered");
        assert_eq!(got.params.unwrap()["execution_id"], "91");
    }

    /// A stalled legacy route (full queue) never blocks the execution streams.
    #[tokio::test]
    async fn a_full_legacy_queue_drops_without_blocking_the_streams() {
        let streams = Arc::new(ExecutionStreams::new());
        let (legacy, _legacy_rx) = legacy_queue(1, true).await;
        let mut sub = streams.subscribe("78", "tok").unwrap();
        for i in 0..5 {
            forward(
                serde_json::json!({"event_type": "step.exit", "execution_id": 78, "event_id": i}),
                &streams,
                &legacy,
            )
            .await;
        }
        assert_eq!(legacy.tx.capacity(), 0);
        let mut n = 0;
        while sub.rx.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, 5, "every frame still reached the execution stream");
    }

    /// Both transports must produce the same client message for the same event,
    /// or a cutover would change what the SPA sees.
    #[test]
    fn ehdb_and_nats_paths_build_identical_client_messages() {
        let event = serde_json::json!({
            "event_type": "step.exit",
            "execution_id": "12345",
            "step_name": "plan",
        });
        // EHDB path: no subject, identity from the payload.
        let via_ehdb = crate::playbook_state::build_state_message(None, &event);
        // NATS path: a subject-derived id is available but the payload wins.
        let via_nats = crate::playbook_state::build_state_message(Some("12345"), &event);
        assert!(via_ehdb.is_some());

        // `at` is stamped at build time, so the two calls differ by microseconds.
        // The property under test is that the CONTENT matches, not the clock.
        let strip_at = |m: crate::connection_hub::JsonRpcMessage| {
            let mut v = serde_json::to_value(m).unwrap();
            if let Some(params) = v.get_mut("params").and_then(|p| p.as_object_mut()) {
                params.remove("at");
            }
            v
        };
        assert_eq!(strip_at(via_ehdb.unwrap()), strip_at(via_nats.unwrap()));
    }
}
