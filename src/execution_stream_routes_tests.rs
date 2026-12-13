//! End to end for `GET /events/executions/{execution_id}` (`crate::execution_stream`): the real
//! handler and auth resolver on a bound server, sessions served from a mock EHDB KV face, and
//! frames published through the same registry the feed reader uses.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{routing::get, Router};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::auth::types::UserContext;
use crate::auth::AuthState;
use crate::authorization::{ExecutionOwners, Policy};
use crate::callbacks::CallbackManager;
use crate::execution_stream::{build_frame, ExecutionStreamState, ExecutionStreams, MAX_STREAMS_PER_SESSION};
use crate::guest::GuestSessions;
use crate::noetl_client::NoetlClient;
use crate::session_cache::{CachedSession, SessionCache};

const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";
const ADMIN: &str = "tok-admin";

fn session(token: &str, user_id: i64, roles: &[&str]) -> CachedSession {
    CachedSession {
        session_token: token.into(),
        user_id,
        email: format!("user{user_id}@example.invalid"),
        display_name: "User".into(),
        expires_at: "2099-01-01T00:00:00Z".into(),
        is_active: true,
        roles: roles.iter().map(|r| r.to_string()).collect(),
        auth0_sub: None,
    }
}

/// A mock EHDB KV face: `Get` answers from `sessions` (by key), every other op answers ok.
async fn mock_kv(sessions: Vec<CachedSession>) -> String {
    let values: Arc<HashMap<String, String>> = Arc::new(
        sessions
            .into_iter()
            .map(|s| (s.session_token.clone(), serde_json::to_string(&s).unwrap()))
            .collect(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let values = values.clone();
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
                    let req: Value = serde_json::from_slice(&buf).unwrap_or(Value::Null);
                    let reply = match req["Get"]["key"].as_str().and_then(|k| values.get(k)) {
                        Some(v) => json!({"ok": true, "value": v}),
                        None => json!({"ok": true}),
                    };
                    let body = serde_json::to_vec(&reply).unwrap();
                    let _ = sock.write_all(&(body.len() as u32).to_be_bytes()).await;
                    let _ = sock.write_all(&body).await;
                }
            });
        }
    });
    addr
}

struct Gateway {
    url: String,
    streams: Arc<ExecutionStreams>,
    owners: Arc<ExecutionOwners>,
    guests: Arc<GuestSessions>,
}

/// The stream route as `main` mounts it. `with_owners: false` models a missing owner store.
async fn gateway(with_owners: bool) -> Gateway {
    gateway_with(with_owners, Duration::from_secs(60)).await
}

async fn gateway_with(with_owners: bool, max_lifetime: Duration) -> Gateway {
    let kv = mock_kv(vec![
        session(ALICE, 1, &[]),
        session(BOB, 2, &[]),
        session(ADMIN, 99, &["admin"]),
    ])
    .await;
    let guests = Arc::new(crate::guest::test_sessions(&["site/concierge/turn"]));
    let auth = Arc::new(AuthState {
        noetl: Arc::new(NoetlClient::new("http://127.0.0.1:9".into())),
        callbacks: Arc::new(CallbackManager::new(None)),
        playbook_config: Default::default(),
        session_cache: Arc::new(SessionCache::new("sessions".into(), 300, &kv)),
        guests: Some(guests.clone()),
    });
    let owners = Arc::new(ExecutionOwners::in_memory());
    let streams = Arc::new(ExecutionStreams::new());
    let state = Arc::new(ExecutionStreamState {
        auth,
        policy: Arc::new(Policy::from_env(Some(&guests.config))),
        owners: with_owners.then(|| owners.clone()),
        streams: streams.clone(),
        heartbeat_interval_secs: 1,
        max_lifetime,
    });
    let app = Router::new()
        .route(
            "/events/executions/{execution_id}",
            get(crate::execution_stream::stream_handler),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap()
    });
    Gateway {
        url: format!("http://{addr}"),
        streams,
        owners,
        guests,
    }
}

fn user(user_id: i64) -> UserContext {
    UserContext {
        user_id,
        email: String::new(),
        display_name: String::new(),
        session_token: String::new(),
        auth0_sub: None,
        roles: Vec::new(),
        guest: None,
    }
}

fn guest_user(gid: &str) -> UserContext {
    UserContext {
        user_id: 0,
        guest: Some(crate::guest::Guest {
            id: gid.into(),
            ip: "192.0.2.1".into(),
        }),
        ..user(0)
    }
}

async fn open(gw: &Gateway, id: &str, token: Option<&str>) -> reqwest::Response {
    let url = match token {
        Some(t) => format!("{}/events/executions/{id}?session_token={t}", gw.url),
        None => format!("{}/events/executions/{id}", gw.url),
    };
    reqwest::get(url).await.unwrap()
}

async fn status(gw: &Gateway, id: &str, token: Option<&str>) -> u16 {
    open(gw, id, token).await.status().as_u16()
}

#[derive(Debug)]
struct SseFrame {
    event: String,
    id: Option<String>,
    data: Value,
}

/// Read SSE frames until the server ends the stream; panics after `limit`.
async fn read_to_end(mut resp: reqwest::Response, limit: Duration) -> Vec<SseFrame> {
    let mut text = String::new();
    tokio::time::timeout(limit, async {
        while let Some(chunk) = resp.chunk().await.unwrap() {
            text.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    })
    .await
    .expect("the stream must end on its own");
    text.split("\n\n")
        .filter(|f| !f.trim().is_empty())
        .filter_map(|f| {
            let (mut event, mut id, mut data) = (String::new(), None, None);
            for line in f.lines() {
                if let Some(v) = line.strip_prefix("event: ") {
                    event = v.to_string();
                } else if let Some(v) = line.strip_prefix("id: ") {
                    id = Some(v.to_string());
                } else if let Some(v) = line.strip_prefix("data: ") {
                    data = serde_json::from_str(v).ok();
                }
            }
            Some(SseFrame { event, id, data: data? })
        })
        .collect()
}

fn publish(gw: &Gateway, payload: Value) {
    gw.streams.publish(build_frame(&payload).expect("forwarded event"));
}

/// Poll `cond` for up to 5 s.
async fn eventually(cond: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cond()
}

#[tokio::test]
async fn a_missing_or_bad_session_is_401_json() {
    let gw = gateway(true).await;
    let resp = open(&gw, "42", None).await;
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    assert_eq!(resp.headers()["referrer-policy"], "no-referrer");
    assert!(resp.json::<Value>().await.unwrap()["error"].is_string());

    let valid = gw.guests.mint_at(crate::guest::now_secs()).0;
    let (signed, _) = valid.rsplit_once('.').unwrap();
    let expired = gw.guests.mint_at(0).0;
    for bad in [format!("{signed}.AAAA"), expired, "ng1.x.y".to_string()] {
        assert_eq!(status(&gw, "42", Some(&bad)).await, 401, "{bad}");
    }
    // An empty query token falls through to the (absent) headers.
    assert_eq!(status(&gw, "42", Some("")).await, 401);
    assert!(gw.streams.open_streams() == 0);
}

#[tokio::test]
async fn a_malformed_execution_id_is_400() {
    let gw = gateway(true).await;
    for id in ["0", "-1", "abc", "42abc", "99999999999999999999", "4%2F2", "%20"] {
        let resp = open(&gw, id, Some(ADMIN)).await;
        assert_eq!(resp.status(), 400, "{id}");
        assert_eq!(resp.headers()["cache-control"], "no-store");
    }
}

#[tokio::test]
async fn an_admin_may_stream_any_execution() {
    let gw = gateway(true).await;
    let resp = open(&gw, "4242", Some(ADMIN)).await;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    assert_eq!(resp.headers()["cache-control"], "no-store");
    assert_eq!(resp.headers()["referrer-policy"], "no-referrer");
    // Header and cookie forms are accepted too.
    let via_bearer = reqwest::Client::new()
        .get(format!("{}/events/executions/4242", gw.url))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(via_bearer.status(), 200);
    let via_cookie = reqwest::Client::new()
        .get(format!("{}/events/executions/4242", gw.url))
        .header("cookie", format!("theme=dark; session_token={ADMIN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(via_cookie.status(), 200);
}

#[tokio::test]
async fn only_the_owner_may_stream_and_others_see_404() {
    let gw = gateway(true).await;
    gw.owners.record("500", &user(1)).await.unwrap();
    assert_eq!(status(&gw, "500", Some(ALICE)).await, 200);
    let resp = open(&gw, "500", Some(BOB)).await;
    assert_eq!(resp.status(), 404);
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({"error": "execution not found"})
    );
    // An unknown execution looks the same.
    assert_eq!(status(&gw, "501", Some(ALICE)).await, 404);
}

#[tokio::test]
async fn a_guest_streams_only_its_own_execution() {
    let gw = gateway(true).await;
    let (me, gid, _) = gw.guests.mint_at(crate::guest::now_secs());
    let (other, _, _) = gw.guests.mint_at(crate::guest::now_secs());
    gw.owners.record("600", &guest_user(&gid)).await.unwrap();
    assert_eq!(status(&gw, "600", Some(&me)).await, 200);
    assert_eq!(status(&gw, "600", Some(&other)).await, 404);
    // A guest never inherits a user's execution, nor admin.
    gw.owners.record("601", &user(1)).await.unwrap();
    assert_eq!(status(&gw, "601", Some(&me)).await, 404);
}

#[tokio::test]
async fn without_an_owner_store_non_admins_get_503() {
    let gw = gateway(false).await;
    let resp = open(&gw, "700", Some(ALICE)).await;
    assert_eq!(resp.status(), 503);
    assert!(resp.json::<Value>().await.unwrap()["error"].is_string());
    assert_eq!(status(&gw, "700", Some(ADMIN)).await, 200);
}

#[tokio::test]
async fn over_the_per_session_limit_is_429() {
    let gw = gateway(true).await;
    let mut held = Vec::new();
    for _ in 0..MAX_STREAMS_PER_SESSION {
        let resp = open(&gw, "800", Some(ADMIN)).await;
        assert_eq!(resp.status(), 200);
        held.push(resp);
    }
    let resp = open(&gw, "801", Some(ADMIN)).await;
    assert_eq!(resp.status(), 429);
    assert!(resp.headers().contains_key("retry-after"));
    // Another session is unaffected.
    gw.owners.record("802", &user(1)).await.unwrap();
    assert_eq!(status(&gw, "802", Some(ALICE)).await, 200);
    drop(held);
}

#[tokio::test]
async fn step_results_then_completion_then_stream_end() {
    let gw = gateway(true).await;
    gw.owners.record("900", &user(1)).await.unwrap();
    let resp = open(&gw, "900", Some(ALICE)).await;
    assert_eq!(resp.status(), 200);
    publish(
        &gw,
        json!({"event_type": "step.exit", "execution_id": 900, "event_id": 11, "node_name": "fetch",
               "result": {"data": "step"}, "context": {"secret": "s"}}),
    );
    publish(
        &gw,
        json!({"event_type": "playbook.completed", "execution_id": 900, "event_id": 12,
               "result": {"data": "final"}, "worker_id": "w-1"}),
    );
    let frames: Vec<SseFrame> = read_to_end(resp, Duration::from_secs(5))
        .await
        .into_iter()
        .filter(|f| f.event != "ping")
        .collect();
    assert_eq!(frames.len(), 3, "{frames:?}");
    assert_eq!(frames[0].event, "playbook/state");
    assert_eq!(frames[0].id.as_deref(), Some("11"));
    let p0 = &frames[0].data["params"];
    assert_eq!(p0["execution_id"], "900");
    assert_eq!(p0["event_type"], "step.exit");
    assert_eq!(p0["step_name"], "fetch");
    assert_eq!(p0["result"], json!({"data": "step"}));
    assert_eq!(frames[1].id.as_deref(), Some("12"));
    assert_eq!(frames[1].data["params"]["result"], json!({"data": "final"}));
    assert_eq!(frames[1].data["params"]["status"], "completed");
    assert_eq!(frames[2].event, "stream/end");
    assert_eq!(frames[2].data["method"], "stream/end");
    assert_eq!(
        frames[2].data["params"],
        json!({"execution_id": "900", "reason": "terminal"})
    );
    for f in &frames {
        let wire = f.data.to_string();
        assert!(!wire.contains("secret") && !wire.contains("w-1"), "{wire}");
    }
    assert!(eventually(|| gw.streams.open_streams() == 0).await);
}

#[tokio::test]
async fn a_run_that_finished_before_connect_is_replayed_then_ended() {
    let gw = gateway(true).await;
    gw.owners.record("910", &user(1)).await.unwrap();
    publish(
        &gw,
        json!({"event_type": "step.exit", "execution_id": "910", "event_id": "1", "result": {"data": 1}}),
    );
    publish(
        &gw,
        json!({"event_type": "playbook_failed", "execution_id": 910, "event_id": 2, "error": "boom",
               "result": {"data": "hidden"}}),
    );
    let resp = open(&gw, "910", Some(ALICE)).await;
    assert_eq!(resp.status(), 200);
    let frames = read_to_end(resp, Duration::from_secs(5)).await;
    let kinds: Vec<&str> = frames.iter().map(|f| f.event.as_str()).collect();
    assert_eq!(kinds, ["playbook/state", "playbook/state", "stream/end"]);
    assert_eq!(frames[0].data["params"]["event_type"], "step.exit");
    let terminal = &frames[1].data["params"];
    assert_eq!(terminal["event_type"], "playbook.failed");
    assert_eq!(terminal["error"], "boom");
    assert!(terminal["result"].is_null());
    assert!(eventually(|| gw.streams.open_streams() == 0).await);
}

#[tokio::test]
async fn a_dropped_client_is_removed_from_the_registry() {
    let gw = gateway(true).await;
    let resp = open(&gw, "920", Some(ADMIN)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(gw.streams.subscriber_count(), 1);
    assert_eq!(gw.streams.execution_count(), 1);
    drop(resp);
    // The server notices on its next write (the 1 s heartbeat) and drops the stream.
    assert!(eventually(|| gw.streams.open_streams() == 0).await);
    assert_eq!(gw.streams.subscriber_count(), 0);
    assert_eq!(
        gw.streams.execution_count(),
        0,
        "the registry entry is removed when empty"
    );
}

fn req(gw: &Gateway, path_and_query: &str) -> reqwest::RequestBuilder {
    reqwest::Client::new().get(format!("{}{path_and_query}", gw.url))
}

#[tokio::test]
async fn an_empty_query_token_falls_back_to_the_cookie() {
    let gw = gateway(true).await;
    let (me, gid, _) = gw.guests.mint_at(crate::guest::now_secs());
    gw.owners.record("1000", &guest_user(&gid)).await.unwrap();
    let resp = req(&gw,"/events/executions/1000?session_token=")
        .header("cookie", format!("session_token={me}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let resp = req(&gw,"/events/executions/1000?session_token=%20")
        .bearer_auth(&me)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn a_session_backend_failure_is_a_generic_503() {
    // An unknown non-guest token misses the cache and reaches the (unreachable) auth backend.
    let gw = gateway(true).await;
    let resp = open(&gw, "1100", Some("tok-unknown")).await;
    assert_eq!(resp.status(), 503);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({"error": "session cannot be verified"})
    );
}

#[tokio::test]
async fn a_malformed_owner_record_is_503_not_404() {
    let gw = gateway(true).await;
    gw.owners.insert_raw("1200", "{garbage").await;
    let resp = open(&gw, "1200", Some(ALICE)).await;
    assert_eq!(resp.status(), 503);
    assert_eq!(gw.streams.open_streams(), 0);
}

#[tokio::test]
async fn extractor_rejections_are_hardened_json_400() {
    let gw = gateway(true).await;
    for path in [
        "/events/executions/%FF",
        "/events/executions/42?session_token=a&session_token=b",
    ] {
        let resp = req(&gw,path).send().await.unwrap();
        assert_eq!(resp.status(), 400, "{path}");
        assert_eq!(resp.headers()["cache-control"], "no-store");
        assert_eq!(resp.headers()["referrer-policy"], "no-referrer");
        assert!(resp.json::<Value>().await.unwrap()["error"].is_string(), "{path}");
    }
}

#[tokio::test]
async fn last_event_id_skips_delivered_frames_but_still_ends() {
    let gw = gateway(true).await;
    gw.owners.record("1300", &user(1)).await.unwrap();
    publish(&gw, json!({"event_type": "step.exit", "execution_id": 1300, "event_id": 1}));
    publish(&gw, json!({"event_type": "playbook.completed", "execution_id": 1300, "event_id": 2}));

    // Already saw the terminal: no state frame, just the end.
    let resp = req(&gw,"/events/executions/1300")
        .bearer_auth(ALICE)
        .header("last-event-id", "2")
        .send()
        .await
        .unwrap();
    let frames = read_to_end(resp, Duration::from_secs(5)).await;
    let kinds: Vec<&str> = frames.iter().map(|f| f.event.as_str()).collect();
    assert_eq!(kinds, ["playbook/state", "stream/end"], "{frames:?}");
    assert_eq!(frames[0].id.as_deref(), Some("1"));

    // `?after=` works the same way.
    let resp = req(&gw,"/events/executions/1300?after=1").bearer_auth(ALICE).send().await.unwrap();
    let frames = read_to_end(resp, Duration::from_secs(5)).await;
    let ids: Vec<Option<&str>> = frames.iter().map(|f| f.id.as_deref()).collect();
    assert_eq!(ids, [Some("2"), None]);
    assert!(eventually(|| gw.streams.open_streams() == 0).await);
}

#[tokio::test]
async fn the_lifetime_cap_does_not_depend_on_body_polling() {
    let gw = gateway_with(true, Duration::from_millis(300)).await;
    let resp = open(&gw, "1400", Some(ADMIN)).await;
    assert_eq!(resp.status(), 200);
    // Nobody reads the body, yet the slot is released at expiry.
    assert!(eventually(|| gw.streams.open_streams() == 0).await);
    assert_eq!(gw.streams.subscriber_count(), 0);
    let frames = read_to_end(resp, Duration::from_secs(5)).await;
    let end = frames.last().expect("an end frame");
    assert_eq!(end.event, "stream/end");
    assert_eq!(end.data["params"], json!({"execution_id": "1400", "reason": "expired"}));
}
