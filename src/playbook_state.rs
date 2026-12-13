//! Execution-lifecycle message construction for gateway SSE clients.
//!
//! The NATS listener that used to live here is gone (noetl/ai-meta#212); the
//! EHDB feed reader in [`crate::event_feed`] took its place. What remains is
//! [`build_state_message`], which **both** transports always shared — it is the
//! one place a lifecycle event becomes a client-facing `playbook/state` frame,
//! and it is on the live path.

use futures::{FutureExt, StreamExt};
use serde_json::Value;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use crate::connection_hub::{ConnectionHub, JsonRpcMessage};
use crate::request_store::RequestStore;

const FORWARDED_EVENT_TYPES: &[&str] = &[
    "step.exit",
    "playbook.completed",
    "playbook.failed",
    "calendar.event.touched",
];

pub fn build_state_message(subject_execution_id: Option<&str>, payload: &Value) -> Option<JsonRpcMessage> {
    let event_type = first_string(payload, &["event_type", "type", "name"])?;
    if !FORWARDED_EVENT_TYPES.contains(&event_type.as_str()) {
        return None;
    }

    // Only the explicit execution-id keys accept numbers; the generic `id` stays string-only.
    let execution_id = first_id(payload, &["execution_id", "executionId"])
        .or_else(|| first_string(payload, &["id"]))
        .or_else(|| subject_execution_id.map(ToString::to_string))?;
    let step_name = first_string(payload, STEP_NAME_KEYS);
    let status = first_string(payload, &["status"]).unwrap_or_else(|| status_from_event_type(&event_type).to_string());
    let at = first_string(payload, &["at", "timestamp", "created_at", "createdAt"])
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());

    Some(JsonRpcMessage::notification(
        "playbook/state",
        serde_json::json!({
            "execution_id": execution_id,
            "event_type": event_type,
            "step_name": step_name,
            "status": status,
            "at": at,
        }),
    ))
}

/// Payload keys a step name may arrive under; the server's `to_stream_json` uses `node_name`.
pub(crate) const STEP_NAME_KEYS: &[&str] = &["step_name", "stepName", "node_name", "nodeName", "step"];

/// The first of `keys` holding an id, as a string. The server's `to_stream_json` emits
/// `execution_id` (and `event_id`) as JSON integers; older producers send strings. Accepts a
/// non-blank string or an integral number; floats, booleans and objects are not ids.
pub(crate) fn first_id(payload: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| match payload.get(*key)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        _ => None,
    })
}

pub(crate) fn first_string(payload: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = payload.get(*key).and_then(|value| value.as_str()) {
            if !value.trim().is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn status_from_event_type(event_type: &str) -> &'static str {
    match event_type {
        "playbook.failed" => "failed",
        "playbook.completed" => "completed",
        _ => "running",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: ``build_state_message`` must produce a valid
    /// ``playbook/state`` frame for a synthetic ``playbook.completed``
    /// envelope — the shape noetl publishes on ``noetl.events.*``.
    ///
    /// This test exercises the parser and forwarder without requiring a live
    /// NATS connection so the regression coverage stays tight even in CI
    /// environments with no broker.
    #[test]
    fn builds_playbook_completed_state_message_from_synthetic_envelope() {
        let payload = serde_json::json!({
            "event_type": "playbook.completed",
            "execution_id": "635758340626186455",
            "status": "completed",
            "at": "2026-05-27T15:00:00Z",
        });

        let msg = build_state_message(None, &payload).expect("should build state message for playbook.completed");

        assert_eq!(msg.method.as_deref(), Some("playbook/state"));
        let params = msg.params.expect("params present");
        assert_eq!(params["execution_id"], "635758340626186455");
        assert_eq!(params["event_type"], "playbook.completed");
        assert_eq!(params["status"], "completed");
        assert_eq!(params["at"], "2026-05-27T15:00:00Z");
        // step_name is absent in this envelope; must be present as JSON null
        // (serde_json::json! serialises Option::None as null).
        assert!(params["step_name"].is_null());
    }

    #[test]
    fn builds_playbook_failed_state_message_from_synthetic_envelope() {
        let payload = serde_json::json!({
            "event_type": "playbook.failed",
            "execution_id": "999000111222333444",
            "at": "2026-05-27T15:01:00Z",
        });

        let msg = build_state_message(None, &payload).expect("should build state message for playbook.failed");

        let params = msg.params.expect("params present");
        assert_eq!(params["execution_id"], "999000111222333444");
        assert_eq!(params["status"], "failed");
    }

    #[test]
    fn build_state_message_falls_back_to_subject_execution_id_when_payload_has_none() {
        // The payload lacks ``execution_id``; the subject-derived id is the
        // fallback.  This mirrors the code path hit when noetl publishes a
        // lean ``step.exit`` event without an explicit execution_id field.
        let payload = serde_json::json!({
            "event_type": "step.exit",
            "step_name": "some_step",
            "status": "completed",
            "at": "2026-05-27T15:02:00Z",
        });

        let msg = build_state_message(Some("fallback-exec-id"), &payload)
            .expect("should build state message with fallback exec id");

        let params = msg.params.expect("params present");
        assert_eq!(params["execution_id"], "fallback-exec-id");
    }

    /// Regression (noetl/gui#15): the server's `to_stream_json` emits `execution_id` as a
    /// JSON integer and the step under `node_name`. A string-only extractor dropped every
    /// real feed event, so feed-driven `playbook/state` on `/events` never fired.
    #[test]
    fn builds_a_state_message_from_a_numeric_execution_id_and_node_name() {
        let payload = serde_json::json!({
            "event_type": "step.exit",
            "execution_id": 635758340626186455_i64,
            "node_name": "fetch",
            "status": "COMPLETED",
            "created_at": "2026-12-12T10:00:00Z",
        });
        let params = build_state_message(None, &payload).expect("numeric id builds").params.unwrap();
        assert_eq!(params["execution_id"], "635758340626186455");
        assert_eq!(params["step_name"], "fetch");
        assert_eq!(params["at"], "2026-12-12T10:00:00Z");
    }

    #[test]
    fn numeric_and_string_ids_build_identical_frames() {
        let numeric = serde_json::json!({"event_type": "playbook.completed", "execution_id": 42, "at": "t"});
        let string = serde_json::json!({"event_type": "playbook.completed", "execution_id": "42", "at": "t"});
        let a = serde_json::to_value(build_state_message(None, &numeric).unwrap()).unwrap();
        let b = serde_json::to_value(build_state_message(None, &string).unwrap()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn first_id_accepts_strings_and_integers_only() {
        let v = serde_json::json!({"s": "7", "n": 8, "u": u64::MAX, "f": 1.5, "b": true, "blank": " ", "o": {}});
        assert_eq!(first_id(&v, &["s"]).as_deref(), Some("7"));
        assert_eq!(first_id(&v, &["n"]).as_deref(), Some("8"));
        assert_eq!(first_id(&v, &["u"]), Some(u64::MAX.to_string()));
        for k in ["f", "b", "blank", "o", "missing"] {
            assert!(first_id(&v, &[k]).is_none(), "{k}");
        }
        // Falls through to the next key, like `first_string`.
        assert_eq!(first_id(&v, &["f", "n"]).as_deref(), Some("8"));
    }

    /// The generic `id` fallback is string-only: a numeric `id` (e.g. an event row id) is
    /// never mistaken for an execution id.
    #[test]
    fn the_id_fallback_accepts_strings_only() {
        let numeric = serde_json::json!({"event_type": "playbook.completed", "id": 5});
        assert!(build_state_message(None, &numeric).is_none());
        let p = build_state_message(Some("subj"), &numeric).unwrap().params.unwrap();
        assert_eq!(p["execution_id"], "subj");
        let string = serde_json::json!({"event_type": "playbook.completed", "id": "6"});
        assert_eq!(build_state_message(None, &string).unwrap().params.unwrap()["execution_id"], "6");
    }

    /// The legacy `/events` frame shape is unchanged: no result, error or event id leak in.
    #[test]
    fn the_legacy_frame_carries_no_result_or_context() {
        let payload = serde_json::json!({
            "event_type": "step.exit", "execution_id": 9, "result": {"x": 1},
            "context": {"secret": "s"}, "meta": {}, "worker_id": "w", "error": "e", "event_id": 3,
        });
        let params = build_state_message(None, &payload).unwrap().params.unwrap();
        let mut keys: Vec<&str> = params.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["at", "event_type", "execution_id", "status", "step_name"]);
    }
}
