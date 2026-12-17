//! `GET /api/runtime/contract`: the machine-readable description of what THIS gateway process
//! serves and how a client authenticates and is authorized.
//!
//! The body is built from a small description of the running configuration ([`Surfaces`]):
//! which mode the gateway is in and which opt-in surfaces are mounted. Route lists therefore
//! list only routes that are really mounted, and the opt-in surfaces appear only when they are
//! on. Everything that existed before this module (the top-level keys `routes`, `proxy_contract`,
//! `cli_operation_mapping`, `execution_contract`, `agent_contract`, the optional `auth0`
//! block, and the value shapes of each) is unchanged; new information is additive only.
//!
//! The contract carries no secrets: only which surfaces are on and the optional, already public
//! `auth0` client metadata.

use std::sync::Arc;

use axum::{extract::State, routing::get, Json, Router};
use serde_json::{json, Value};

/// Bumped whenever the body gains or changes fields.
pub const CONTRACT_VERSION: &str = "2026-12-16";

/// Public route of the per-execution stream (`crate::execution_stream`).
const EXECUTION_STREAM_ROUTE: &str = "GET /events/executions/{execution_id}?session_token=...";

/// What the running gateway has mounted. `main` fills this in from the same values that
/// decide which routers it merges. In scoped-app mode only `scoped_app` matters: every other
/// flag is ignored, because `main` mounts none of those surfaces in that mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Surfaces {
    /// `GATEWAY_SCOPED_APPS_FILE` is configured: an isolated user-facing surface.
    pub scoped_app: bool,
    /// Guest mode (`GATEWAY_GUEST_PLAYBOOKS`).
    pub guest_sessions: bool,
    /// Auth providers (`GATEWAY_AUTH_PROVIDERS`).
    pub auth_providers: bool,
    /// `NOETL_INTERNAL_API_TOKEN` is set. Unset, `POST /ingress/{listener}` is mounted but 503.
    pub push_ingress: bool,
    /// `GATEWAY_MCP_PROXY=true`.
    pub mcp_proxy: bool,
    /// `GATEWAY_AGENTS_PROXY=true`.
    pub agents_proxy: bool,
    /// `GATEWAY_PUBLIC_DSL` is on.
    pub public_dsl: bool,
    /// `GATEWAY_INSTANCE_PROXY` is on.
    pub instance_proxy: bool,
    /// `GATEWAY_AUTH_BYPASS` (dev mode) is on: any token is accepted and treated as admin.
    pub auth_bypass: bool,
}

/// The four public DSL routes (see `crate::dsl_public::routes`).
const PUBLIC_DSL_ROUTES: [&str; 4] = [
    "GET /noetl/api/dsl/version",
    "GET /noetl/api/dsl/schema",
    "GET /noetl/api/dsl/tools",
    "POST /noetl/api/dsl/validate",
];

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

impl Surfaces {
    fn standard(&self) -> bool {
        !self.scoped_app
    }

    fn guest(&self) -> bool {
        self.standard() && self.guest_sessions
    }

    fn providers(&self) -> bool {
        self.standard() && self.auth_providers
    }

    fn mcp(&self) -> bool {
        self.standard() && self.mcp_proxy
    }

    fn agents(&self) -> bool {
        self.standard() && self.agents_proxy
    }

    fn dsl(&self) -> bool {
        self.standard() && self.public_dsl
    }

    fn instances(&self) -> bool {
        self.standard() && self.instance_proxy
    }

    /// Routes mounted without gateway session auth.
    fn public_routes(&self) -> Vec<String> {
        if self.scoped_app {
            return strings(&[
                "GET /health",
                "GET /api/runtime/contract",
                "POST /api/auth/login",
                "POST /api/auth/validate",
                "POST /api/auth/check-access",
                "POST /api/auth/logout",
                "POST /api/internal/callback",
                "GET /metrics",
            ]);
        }
        let mut routes = strings(&[
            "GET /health",
            "GET /api/runtime/contract",
            "POST /api/auth/login",
            "POST /api/auth/validate",
            "POST /api/auth/check-access",
            "POST /api/internal/callback",
            "POST /api/internal/callback/async",
            "POST /api/internal/progress",
            "GET /events?session_token=...",
            EXECUTION_STREAM_ROUTE,
            "POST /api/auth/logout",
            "GET /sharding/preview",
            "GET /metrics",
        ]);
        if self.guest() {
            routes.push("POST /api/auth/guest".into());
        }
        if self.providers() {
            routes.push("POST /api/auth/providers/{provider}/{action}".into());
        }
        if self.push_ingress {
            routes.push("POST /ingress/{listener}".into());
        }
        if self.dsl() {
            routes.extend(PUBLIC_DSL_ROUTES.iter().map(|r| r.to_string()));
        }
        if self.instances() {
            routes.extend(
                crate::instance_proxy::ROUTES
                    .iter()
                    .map(|r| format!("POST /api/instances/{r}")),
            );
        }
        routes
    }

    /// Routes behind the gateway's session auth middleware.
    fn protected_routes(&self) -> Vec<String> {
        if self.scoped_app {
            return strings(&["POST /api/scoped/{action}", "POST /api/scoped/{action}/result"]);
        }
        let mut routes = strings(&["ANY /noetl/{*path}", "POST /graphql", "GET /graphql"]);
        if self.mcp() {
            routes.extend(strings(&["POST /noetl/mcp", "POST /noetl/mcp/{*server}"]));
        }
        if self.agents() {
            routes.extend(strings(&[
                "GET /noetl/agents",
                "GET /noetl/agents/cards/{*path}",
                "POST /noetl/agents/send",
                "GET /noetl/agents/tasks/{id}",
            ]));
        }
        routes
    }

    /// Mounted but answering 503 until configured.
    fn unconfigured_routes(&self) -> Vec<String> {
        if self.standard() && !self.push_ingress {
            vec!["POST /ingress/{listener}".into()]
        } else {
            Vec::new()
        }
    }

    fn mode(&self) -> &'static str {
        if self.scoped_app {
            "scoped_app"
        } else {
            "standard"
        }
    }

    fn surfaces_block(&self) -> Value {
        let push_ingress = if !self.standard() {
            "not_mounted"
        } else if self.push_ingress {
            "enabled"
        } else {
            "unconfigured"
        };
        json!({
            "noetl_proxy": self.standard(),
            "graphql": self.standard(),
            "sse": self.standard(),
            "push_ingress": push_ingress,
            "guest_sessions": self.guest(),
            "auth_providers": self.providers(),
            "mcp_proxy": self.mcp(),
            "agents_proxy": self.agents(),
            "public_dsl": self.dsl(),
            "instance_proxy": self.instances(),
            "scoped_apps": self.scoped_app,
        })
    }

    /// Dev auth bypass is only ever mounted in standard mode (scoped apps refuse to start with it).
    fn bypass(&self) -> bool {
        self.standard() && self.auth_bypass
    }

    fn authentication(&self) -> Value {
        let mut auth = json!({
            "required": true,
            "accepted_headers": [
                "Authorization: Bearer <session_token>",
                "x-session-token: <session_token>"
            ],
            "accepted_cookies": ["session_token"],
            "middleware": "auth_middleware"
        });
        if self.bypass() {
            auth["auth_bypass"] = json!(true);
            auth["auth_bypass_note"] = json!(
                "GATEWAY_AUTH_BYPASS is on (development mode): any token, even an empty one, is accepted as a session and treated as admin. A guest token still never reaches admin."
            );
        }
        auth
    }

    /// Who may do what on `/noetl/*` (`crate::authorization`). Standard mode only.
    fn authorization(&self) -> Value {
        let mut block = json!({
            "enforced_by": "authorization policy, after authentication",
            "admin": "Sessions whose user holds the 'admin' role have full /noetl/* proxy access (forwarded as-is).",
            "non_admin": "Regular users and guest sessions are deny-by-default on /noetl/*: 403 {\"error\":\"not authorized\"}, except the owner-only routes below.",
            "non_admin_allowed_routes": [
                "GET /noetl/executions/{id}",
                "POST /noetl/executions/{id}/cancel"
            ],
            "owner_only": "The two routes above are forwarded only for an execution the same session user (or guest) started; otherwise 404 'execution not found', the same as a missing one. 503 when ownership cannot be verified.",
            "non_admin_cli_operations": {
                "exec": "403",
                "status": "403",
                "detail": "owner-only",
                "events": "403",
                "cancel": "owner-only",
                "catalog_list": "403",
                "catalog_register": "403",
                "agent_catalog_list": "403",
                "query": "403"
            },
            "graphql": "Admin sessions keep every mutation; other sessions may start only playbooks on their allowlist through executePlaybook."
        });
        if self.bypass() {
            block["auth_bypass"] = json!(
                "GATEWAY_AUTH_BYPASS is on: every non-guest session is treated as admin, so the non_admin restrictions below do not apply to it."
            );
        }
        let mut opt_in = serde_json::Map::new();
        if self.mcp() {
            opt_in.insert(
                "/noetl/mcp".into(),
                json!("Mounted (GATEWAY_MCP_PROXY): any authenticated session; for non-admin sessions tools/list is filtered and tools/call is authorized per user, as for executePlaybook. Only POST is served on these paths; other methods answer 405 for every session."),
            );
        }
        if self.agents() {
            opt_in.insert(
                "/noetl/agents/*".into(),
                json!("Mounted (GATEWAY_AGENTS_PROXY): any authenticated session; non-admin sessions reach only agents whose playbook they may start (404 otherwise); callbacks are admin-only. Only the listed methods are served on these paths; other methods answer 405 for every session."),
            );
        }
        if !opt_in.is_empty() {
            block["opt_in_routes"] = Value::Object(opt_in);
        }
        block
    }

    /// `GET /events/executions/{execution_id}` (`crate::execution_stream`). Standard mode only.
    fn execution_stream(&self) -> Value {
        use crate::execution_stream as es;
        let mut block = json!({
            "route": EXECUTION_STREAM_ROUTE,
            "transport": "text/event-stream (SSE); JSON-RPC 2.0 notifications in data",
            "authentication": {
                "in_handler": true,
                "accepted": [
                    "query: session_token=<session_token>",
                    "Authorization: Bearer <session_token>",
                    "x-session-token: <session_token>",
                    "cookie: session_token"
                ],
                "precedence": "Checked in the order listed. A ?session_token= that is absent, empty or whitespace-only is ignored and the headers are checked instead; any other ?session_token= is used as sent. The header sources are tried in this order: the first Authorization header, only if its value starts with the case-sensitive prefix \"Bearer \" (the token is the text after that prefix); otherwise the first X-Session-Token header, if its value is visible ASCII; otherwise the session_token cookie in the first Cookie header, if that header is visible ASCII. An Authorization header whose value does not start with \"Bearer \" is skipped (for example Basic, a lowercase bearer, or a bare \"Bearer\"). HTTP/1 removes trailing spaces and tabs from header values, so \"Authorization: Bearer \" with an empty token arrives as \"Bearer\" and is skipped the same way. Once a header or cookie source is selected, the later sources are not consulted: if the selected value is empty or whitespace-only (for example an empty X-Session-Token, or \"session_token=\" with an empty value), the request is rejected with 401. If no source supplies a token, the request is rejected with 401.",
                "note": "Resolved exactly as auth_middleware does (guest tokens in guest mode, the session cache, then the auth backend). The query form exists because a browser EventSource cannot set headers."
            },
            "authorization": {
                "admin": "May stream any execution.",
                "non_admin": "Regular users and guest sessions may stream only an execution the same user (or guest) started; otherwise 404, the same as a missing one."
            },
            "errors": {
                "400": "execution_id is not a positive decimal integer, or the path/query is malformed",
                "401": "missing or invalid session",
                "404": "execution not found (not owned or unknown)",
                "429": "too many concurrent streams (per session or per pod); carries Retry-After (seconds)",
                "503": "the session or execution ownership cannot be verified (backend unavailable or malformed owner record); details are logged, not returned"
            },
            "error_body": "{\"error\": \"<message>\"}, sent as a plain JSON response before any stream starts",
            "response_headers": ["Cache-Control: no-store", "Referrer-Policy: no-referrer"],
            "events": {
                "playbook/state": {
                    "sse_id": "event_id, when known",
                    "params": ["execution_id", "event_id", "event_type", "step_name", "status", "at", "result", "result_truncated", "error"],
                    "event_types": ["step.exit", "playbook.completed", "playbook.failed", "playbook.cancelled"],
                    "ids": "execution_id and event_id are strings (event_id may be null)",
                    "result": "The event's result for step.exit and playbook.completed; null for playbook.failed and playbook.cancelled. Larger than max_result_bytes when serialized: null with result_truncated true.",
                    "error": "Error text, truncated to max_error_bytes; null when absent.",
                    "never_forwarded": ["context", "meta", "worker_id"]
                },
                "stream/end": {
                    "params": ["execution_id", "reason"],
                    "reasons": {
                        "terminal": "Sent after a terminal playbook/state (or when Last-Event-ID already names it).",
                        "expired": "The stream reached max_lifetime_secs; reconnect or poll."
                    },
                    "note": "The stream closes after it. Clients must close their EventSource."
                },
                "ping": "Heartbeat notification."
            },
            "replay": "On connect, the pod's cached latest step.exit and terminal frame for the execution are sent first; when the execution is already terminal the stream then ends.",
            "resume": "The Last-Event-ID header (or ?after=<event_id>; the header wins) seeds de-duplication: frames with that event_id are not re-sent. If it names the cached terminal frame, only stream/end is sent.",
            "limits": {
                "channel_capacity": es::CHANNEL_CAPACITY,
                "max_field_bytes": es::MAX_FIELD_BYTES,
                "recent_cache_bytes": es::RECENT_BYTES_BUDGET,
                "max_streams_per_session_per_pod": es::MAX_STREAMS_PER_SESSION,
                "max_streams_per_pod": es::MAX_STREAMS_PER_POD,
                "max_result_bytes": es::MAX_RESULT_BYTES,
                "max_error_bytes": es::MAX_ERROR_BYTES,
                "max_lifetime_secs": es::MAX_STREAM_LIFETIME.as_secs(),
                "recent_cache_executions": es::RECENT_CAPACITY,
                "recent_cache_ttl_secs": es::RECENT_TTL.as_secs(),
                "queued_bytes_budget_per_pod": es::QUEUED_BYTES_BUDGET,
                "overflow": "Non-terminal frames are dropped when a client's channel is full or the pod's queued_bytes_budget_per_pod is reached. A terminal frame that does not fit (full channel or over budget) detaches the client: its stream drains the frames already queued, then sends that terminal frame and stream/end {reason: terminal}."
            }
        });
        if self.bypass() {
            block["auth_bypass"] = json!("GATEWAY_AUTH_BYPASS is on: every non-guest token is treated as admin here too.");
        }
        block
    }

    fn proxy_contract(&self) -> Value {
        let mut proxy = json!({
            "incoming_prefix": "/noetl/",
            "upstream_prefix": "/api/",
            "supported_methods": ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
            "authentication": self.authentication(),
            "forwarded_request_headers": [
                "Content-Type",
                "Accept",
                "x-* custom headers"
            ],
            "forwarded_response_headers": [
                "Content-Type",
                "Content-Length",
                "x-* custom headers"
            ]
        });
        proxy["mounted"] = json!(self.standard());
        if self.standard() {
            proxy["authorization"] = self.authorization();
        }
        if self.dsl() {
            proxy["public_exceptions"] = json!([{
                "routes": PUBLIC_DSL_ROUTES,
                "authentication": "none",
                "credentials_forwarded": false,
                "rate_limited": "per client IP and in total, per hour",
                "note": "GATEWAY_PUBLIC_DSL is on: these four routes are served without a session. Every other /noetl/* path still requires authentication."
            }]);
        }
        proxy
    }
}

/// The contract body for `surfaces`; `auth0` is the optional metadata block.
pub fn build(surfaces: &Surfaces, auth0: Option<Value>) -> Value {
    let mut routes = json!({
        "public": surfaces.public_routes(),
        "protected": surfaces.protected_routes(),
    });
    let unconfigured = surfaces.unconfigured_routes();
    if !unconfigured.is_empty() {
        routes["unconfigured"] = json!(unconfigured);
    }
    let mut body = json!({
        "gateway_version": env!("CARGO_PKG_VERSION"),
        "contract_version": CONTRACT_VERSION,
        "mode": surfaces.mode(),
        "summary": "Gateway authenticates clients and forwards canonical NoETL API calls. Agent and MCP activity is executed by NoETL playbooks/workers, not by Gateway.",
        "surfaces": surfaces.surfaces_block(),
        "routes": routes,
        "proxy_contract": surfaces.proxy_contract(),
        "cli_operation_mapping": {
            "exec": "/noetl/execute",
            "status": "/noetl/executions/{id}/status",
            "detail": "/noetl/executions/{id}",
            "events": "/noetl/executions/{id}/events",
            "cancel": "/noetl/executions/{id}/cancel",
            "catalog_list": "/noetl/catalog/list",
            "agent_catalog_list": "/noetl/catalog/agents/list",
            "catalog_register": "/noetl/catalog/register",
            "query": "/noetl/postgres/execute"
        },
        "direct_api_contract": {
            "served_by_gateway": false,
            "note": "Paths on the NoETL server's own API, used by the CLI in direct API mode. The gateway serves the same operations at cli_operation_mapping (/noetl/* maps to /api/*)."
        },
        "direct_api_operation_mapping": {
            "exec": "/api/execute",
            "status": "/api/executions/{id}/status",
            "detail": "/api/executions/{id}",
            "events": "/api/executions/{id}/events",
            "cancel": "/api/executions/{id}/cancel",
            "catalog_list": "/api/catalog/list",
            "agent_catalog_list": "/api/catalog/agents/list",
            "catalog_register": "/api/catalog/register",
            "query": "/api/postgres/execute"
        },
        "execution_contract": {
            "start": {
                "method": "POST",
                "path": "/noetl/execute",
                "body": "{ path|catalog_id, workload, resource_kind: \"playbook\"|\"agent\" }"
            },
            "status": {
                "method": "GET",
                "path": "/noetl/executions/{id}/status"
            },
            "detail": {
                "method": "GET",
                "path": "/noetl/executions/{id}"
            },
            "events": {
                "method": "GET",
                "path": "/noetl/executions/{id}/events"
            },
            "cancel": {
                "method": "POST",
                "path": "/noetl/executions/{id}/cancel"
            }
        },
        "agent_contract": {
            "model": "agent-as-playbook",
            "discovery": "/noetl/catalog/agents/list",
            "invocation": "/noetl/execute",
            "state": "/noetl/executions/{id}",
            "mcp": "MCP servers are reached by NoETL worker tool execution, so activity is captured in NoETL command/event/execution state."
        }
    });

    if surfaces.standard() {
        body["execution_stream"] = surfaces.execution_stream();
    }

    // Optional `auth0` block, consumed by `noetl context init --from-gateway <url>`.
    if let Some(auth0) = auth0 {
        if let Value::Object(ref mut obj) = body {
            obj.insert("auth0".to_string(), auth0);
        }
    }
    body
}

async fn handler(State(surfaces): State<Arc<Surfaces>>) -> Json<Value> {
    Json(build(&surfaces, crate::build_auth0_runtime_block()))
}

/// `GET /api/runtime/contract` (public). Merge into the app in every mode.
pub fn routes(surfaces: Arc<Surfaces>) -> Router {
    Router::new()
        .route("/api/runtime/contract", get(handler))
        .with_state(surfaces)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::net::SocketAddr;

    use axum::http::Method;
    use serde_json::json;

    use crate::auth::types::UserContext;
    use crate::authorization::{Policy, ProxyAccess};

    fn standard() -> Surfaces {
        Surfaces::default()
    }

    fn everything() -> Surfaces {
        Surfaces {
            scoped_app: false,
            guest_sessions: true,
            auth_providers: true,
            push_ingress: true,
            mcp_proxy: true,
            agents_proxy: true,
            public_dsl: true,
            instance_proxy: true,
            auth_bypass: false,
        }
    }

    fn scoped() -> Surfaces {
        // Every other flag set: scoped-app mode must ignore all of them.
        Surfaces {
            scoped_app: true,
            ..everything()
        }
    }

    fn strs(v: &Value) -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    }

    fn public(v: &Value) -> Vec<String> {
        strs(&v["routes"]["public"])
    }

    fn protected(v: &Value) -> Vec<String> {
        strs(&v["routes"]["protected"])
    }

    fn all_routes(v: &Value) -> Vec<String> {
        let mut r = public(v);
        r.extend(protected(v));
        r
    }

    fn no_dupes(routes: &[String]) {
        let set: BTreeSet<_> = routes.iter().collect();
        assert_eq!(set.len(), routes.len(), "duplicate route in {routes:?}");
    }

    /// The pre-2026-12-11 body's shape that existing consumers read (noetl/cli
    /// `context init --from-gateway` and others): every one of these must survive unchanged.
    #[test]
    fn existing_keys_and_values_are_unchanged() {
        for s in [standard(), everything(), scoped()] {
            let v = build(&s, None);
            for key in [
                "gateway_version",
                "contract_version",
                "summary",
                "routes",
                "proxy_contract",
                "cli_operation_mapping",
                "execution_contract",
                "agent_contract",
            ] {
                assert!(v.get(key).is_some(), "{key} missing for {s:?}");
            }
            assert_eq!(v["gateway_version"], env!("CARGO_PKG_VERSION"));
            assert!(v["routes"]["public"].is_array() && v["routes"]["protected"].is_array());

            let p = &v["proxy_contract"];
            assert_eq!(p["incoming_prefix"], "/noetl/");
            assert_eq!(p["upstream_prefix"], "/api/");
            assert_eq!(
                p["supported_methods"],
                json!(["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
            );
            assert_eq!(p["authentication"]["required"], true);
            assert_eq!(
                p["authentication"]["accepted_headers"],
                json!([
                    "Authorization: Bearer <session_token>",
                    "x-session-token: <session_token>"
                ])
            );
            assert_eq!(p["authentication"]["middleware"], "auth_middleware");
            assert_eq!(
                p["forwarded_request_headers"],
                json!(["Content-Type", "Accept", "x-* custom headers"])
            );
            assert_eq!(
                p["forwarded_response_headers"],
                json!(["Content-Type", "Content-Length", "x-* custom headers"])
            );

            assert_eq!(
                v["cli_operation_mapping"],
                json!({
                    "exec": "/noetl/execute",
                    "status": "/noetl/executions/{id}/status",
                    "detail": "/noetl/executions/{id}",
                    "events": "/noetl/executions/{id}/events",
                    "cancel": "/noetl/executions/{id}/cancel",
                    "catalog_list": "/noetl/catalog/list",
                    "agent_catalog_list": "/noetl/catalog/agents/list",
                    "catalog_register": "/noetl/catalog/register",
                    "query": "/noetl/postgres/execute"
                })
            );
            assert_eq!(v["execution_contract"]["start"]["path"], "/noetl/execute");
            assert_eq!(v["execution_contract"]["start"]["method"], "POST");
            assert_eq!(
                v["execution_contract"]["status"]["path"],
                "/noetl/executions/{id}/status"
            );
            assert_eq!(v["execution_contract"]["detail"]["path"], "/noetl/executions/{id}");
            assert_eq!(
                v["execution_contract"]["events"]["path"],
                "/noetl/executions/{id}/events"
            );
            assert_eq!(v["execution_contract"]["cancel"]["method"], "POST");
            assert_eq!(v["agent_contract"]["model"], "agent-as-playbook");
            assert_eq!(v["agent_contract"]["discovery"], "/noetl/catalog/agents/list");
            assert_eq!(v["agent_contract"]["invocation"], "/noetl/execute");
            assert_eq!(v["agent_contract"]["state"], "/noetl/executions/{id}");
            assert!(v["agent_contract"]["mcp"].is_string());
        }
    }

    #[test]
    fn contract_version_is_bumped() {
        assert_eq!(build(&standard(), None)["contract_version"], "2026-12-16");
    }

    /// The per-execution stream (noetl/gui#15) is advertised in standard mode, with its auth,
    /// error codes and limits taken from `crate::execution_stream` itself.
    #[test]
    fn the_execution_stream_is_documented_in_standard_mode_only() {
        use crate::execution_stream as es;
        let v = build(&standard(), None);
        assert!(public(&v).contains(&EXECUTION_STREAM_ROUTE.to_string()));
        assert!(!protected(&v).iter().any(|r| r.contains("/events/executions")));
        let s = &v["execution_stream"];
        assert_eq!(s["route"], EXECUTION_STREAM_ROUTE);
        let errors: BTreeSet<&str> = s["errors"].as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(errors, BTreeSet::from(["400", "401", "404", "429", "503"]));
        assert!(s["authorization"]["admin"].as_str().unwrap().contains("any execution"));
        assert!(s["authorization"]["non_admin"].as_str().unwrap().contains("404"));
        assert!(s["authentication"]["accepted"]
            .as_array()
            .unwrap()
            .contains(&json!("query: session_token=<session_token>")));
        assert_eq!(
            s["events"]["playbook/state"]["never_forwarded"],
            json!(["context", "meta", "worker_id"])
        );
        let limits = &s["limits"];
        assert_eq!(limits["max_streams_per_session_per_pod"], es::MAX_STREAMS_PER_SESSION);
        assert_eq!(limits["max_streams_per_pod"], es::MAX_STREAMS_PER_POD);
        assert_eq!(limits["channel_capacity"], es::CHANNEL_CAPACITY);
        assert_eq!(limits["max_result_bytes"], es::MAX_RESULT_BYTES);
        assert_eq!(limits["max_error_bytes"], es::MAX_ERROR_BYTES);
        assert_eq!(limits["max_lifetime_secs"], es::MAX_STREAM_LIFETIME.as_secs());
        assert_eq!(limits["max_field_bytes"], es::MAX_FIELD_BYTES);
        assert_eq!(limits["recent_cache_bytes"], es::RECENT_BYTES_BUDGET);
        let accepted: Vec<&str> = s["authentication"]["accepted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(accepted[0].starts_with("query") && accepted[1].starts_with("Authorization"));
        assert!(accepted[2].starts_with("x-session-token") && accepted[3].starts_with("cookie"));
        assert!(s["errors"]["429"].as_str().unwrap().contains("Retry-After"));
        let reasons: BTreeSet<&str> = s["events"]["stream/end"]["reasons"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(reasons, BTreeSet::from(["expired", "terminal"]));
        assert!(s["resume"].as_str().unwrap().contains("Last-Event-ID"));
        assert!(s.get("auth_bypass").is_none());

        let bypass = build(&Surfaces { auth_bypass: true, ..standard() }, None);
        assert!(bypass["execution_stream"]["auth_bypass"].is_string());

        let scoped = build(&scoped(), None);
        assert!(scoped.get("execution_stream").is_none());
    }

    #[test]
    fn default_standard_mode_lists_every_mounted_route() {
        let v = build(&standard(), None);
        assert_eq!(v["mode"], "standard");
        // The nine public routes and three protected routes the contract always had stay.
        let public = public(&v);
        for r in [
            "GET /health",
            "GET /api/runtime/contract",
            "POST /api/auth/login",
            "POST /api/auth/validate",
            "POST /api/auth/check-access",
            "POST /api/internal/callback",
            "POST /api/internal/callback/async",
            "POST /api/internal/progress",
            "GET /events?session_token=...",
        ] {
            assert!(public.contains(&r.to_string()), "{r} missing from {public:?}");
        }
        assert_eq!(protected(&v), ["ANY /noetl/{*path}", "POST /graphql", "GET /graphql"]);
        // Mounted in standard mode but missing from the old contract.
        for r in [
            "POST /api/auth/logout",
            "GET /sharding/preview",
            "GET /metrics",
            EXECUTION_STREAM_ROUTE,
        ] {
            assert!(public.contains(&r.to_string()), "{r} missing from {public:?}");
        }
        // Nothing opt-in is advertised by default.
        for r in all_routes(&v) {
            assert!(
                !r.contains("/api/auth/guest")
                    && !r.contains("/api/auth/providers")
                    && !r.contains("/api/instances")
                    && !r.contains("/noetl/mcp")
                    && !r.contains("/noetl/agents")
                    && !r.contains("/noetl/api/dsl")
                    && !r.contains("/api/scoped")
                    && !r.contains("/ingress/"),
                "{r} is not mounted by default"
            );
        }
        no_dupes(&all_routes(&v));
        // Push ingress without NOETL_INTERNAL_API_TOKEN is mounted but answers 503.
        assert_eq!(v["routes"]["unconfigured"], json!(["POST /ingress/{listener}"]));
        assert_eq!(v["surfaces"]["push_ingress"], "unconfigured");
        assert_eq!(v["surfaces"]["noetl_proxy"], true);
        assert_eq!(v["surfaces"]["graphql"], true);
        assert_eq!(v["surfaces"]["sse"], true);
        for off in [
            "guest_sessions",
            "auth_providers",
            "mcp_proxy",
            "agents_proxy",
            "public_dsl",
            "instance_proxy",
            "scoped_apps",
        ] {
            assert_eq!(v["surfaces"][off], false, "{off}");
        }
        assert!(v["proxy_contract"].get("public_exceptions").is_none());
        assert!(v["proxy_contract"]["authorization"].get("opt_in_routes").is_none());
    }

    #[test]
    fn push_ingress_is_listed_only_when_configured() {
        let v = build(
            &Surfaces {
                push_ingress: true,
                ..standard()
            },
            None,
        );
        assert!(public(&v).contains(&"POST /ingress/{listener}".to_string()));
        assert!(v["routes"].get("unconfigured").is_none());
        assert_eq!(v["surfaces"]["push_ingress"], "enabled");
    }

    #[test]
    fn authentication_lists_the_session_cookie_and_keeps_the_headers() {
        let v = build(&standard(), None);
        let a = &v["proxy_contract"]["authentication"];
        assert_eq!(a["accepted_cookies"], json!(["session_token"]));
        assert_eq!(a["accepted_headers"].as_array().unwrap().len(), 2);
        assert_eq!(a["required"], true);
        assert_eq!(v["proxy_contract"]["mounted"], true);
    }

    #[test]
    fn authorization_documents_the_admin_and_deny_by_default_roles() {
        let v = build(&standard(), None);
        let a = &v["proxy_contract"]["authorization"];
        assert!(a["admin"].as_str().unwrap().contains("full /noetl/*"));
        assert!(a["non_admin"].as_str().unwrap().contains("403"));
        assert_eq!(
            a["non_admin_allowed_routes"],
            json!(["GET /noetl/executions/{id}", "POST /noetl/executions/{id}/cancel"])
        );
        assert!(a["owner_only"].as_str().unwrap().contains("404"));
        assert!(a["graphql"].as_str().unwrap().contains("executePlaybook"));
    }

    fn user_ctx(roles: &[&str], guest: bool) -> UserContext {
        UserContext {
            user_id: if guest { 0 } else { 7 },
            email: "user@example.invalid".into(),
            display_name: "User".into(),
            session_token: "synthetic".into(),
            auth0_sub: None,
            roles: roles.iter().map(|r| r.to_string()).collect(),
            guest: guest.then(|| crate::guest::Guest {
                id: "guest-1".into(),
                ip: "192.0.2.1".into(),
            }),
        }
    }

    /// The contract's authorization claims are checked against the real policy, not
    /// restated: a change to `crate::authorization` that is not reflected here fails this test.
    #[test]
    fn authorization_claims_match_the_real_policy() {
        let v = build(&standard(), None);
        let a = &v["proxy_contract"]["authorization"];
        let policy = Policy::default();
        let user = user_ctx(&[], false);
        let guest = user_ctx(&[], true);
        let admin = user_ctx(&["admin"], false);

        // Every CLI operation, with the method the CLI uses.
        let methods = [
            ("exec", Method::POST),
            ("status", Method::GET),
            ("detail", Method::GET),
            ("events", Method::GET),
            ("cancel", Method::POST),
            ("catalog_list", Method::GET),
            ("agent_catalog_list", Method::GET),
            ("catalog_register", Method::POST),
            ("query", Method::POST),
        ];
        let mapping = v["cli_operation_mapping"].as_object().unwrap();
        assert_eq!(mapping.len(), methods.len());
        let claims = a["non_admin_cli_operations"].as_object().unwrap();
        assert_eq!(claims.len(), methods.len());
        for (op, method) in methods {
            let path = mapping[op]
                .as_str()
                .unwrap()
                .strip_prefix("/noetl/")
                .unwrap()
                .replace("{id}", "42");
            assert_eq!(
                policy.proxy_access(&admin, &method, &path),
                ProxyAccess::Granted,
                "admin {op}"
            );
            for who in [&user, &guest] {
                let actual = match policy.proxy_access(who, &method, &path) {
                    ProxyAccess::Denied => "403",
                    ProxyAccess::OwnerOnly(id) => {
                        assert_eq!(id, "42");
                        "owner-only"
                    }
                    ProxyAccess::Granted => panic!("{op} must not be granted to a non-admin"),
                };
                assert_eq!(claims[op], actual, "{op}");
            }
        }
        // And the allowed-routes list is exactly the owner-only set.
        for r in strs(&a["non_admin_allowed_routes"]) {
            let (m, p) = r.split_once(' ').unwrap();
            let method = Method::from_bytes(m.as_bytes()).unwrap();
            let path = p.strip_prefix("/noetl/").unwrap().replace("{id}", "42");
            assert!(
                matches!(policy.proxy_access(&user, &method, &path), ProxyAccess::OwnerOnly(_)),
                "{r}"
            );
        }
        // Writes and sub-resources of an execution stay denied.
        for (m, p) in [
            (Method::DELETE, "executions/42"),
            (Method::GET, "executions/42/status"),
            (Method::GET, "mcp"),
            (Method::GET, "agents"),
        ] {
            assert_eq!(policy.proxy_access(&user, &m, p), ProxyAccess::Denied, "{m} {p}");
        }
    }

    #[test]
    fn direct_api_mapping_mirrors_the_cli_mapping() {
        let v = build(&standard(), None);
        let cli = v["cli_operation_mapping"].as_object().unwrap();
        let direct = v["direct_api_operation_mapping"].as_object().unwrap();
        assert_eq!(cli.keys().collect::<Vec<_>>(), direct.keys().collect::<Vec<_>>());
        for (op, path) in cli {
            let expected = path.as_str().unwrap().replacen("/noetl/", "/api/", 1);
            assert_eq!(direct[op], expected, "{op}");
        }
        assert_eq!(direct["exec"], "/api/execute");
        assert_eq!(direct["query"], "/api/postgres/execute");
        assert_eq!(v["direct_api_contract"]["served_by_gateway"], false);
    }

    #[test]
    fn opt_in_flags_add_only_their_own_routes() {
        let base = all_routes(&build(&standard(), None));

        let guest = build(
            &Surfaces {
                guest_sessions: true,
                ..standard()
            },
            None,
        );
        assert!(public(&guest).contains(&"POST /api/auth/guest".to_string()));
        assert_eq!(guest["surfaces"]["guest_sessions"], true);

        let providers = build(
            &Surfaces {
                auth_providers: true,
                ..standard()
            },
            None,
        );
        assert!(public(&providers).contains(&"POST /api/auth/providers/{provider}/{action}".to_string()));
        assert_eq!(providers["surfaces"]["auth_providers"], true);

        let mcp = build(
            &Surfaces {
                mcp_proxy: true,
                ..standard()
            },
            None,
        );
        assert_eq!(protected(&mcp)[3..], ["POST /noetl/mcp", "POST /noetl/mcp/{*server}"]);
        assert!(mcp["proxy_contract"]["authorization"]["opt_in_routes"]["/noetl/mcp"].is_string());
        assert!(mcp["proxy_contract"]["authorization"]["opt_in_routes"]
            .get("/noetl/agents/*")
            .is_none());

        let agents = build(
            &Surfaces {
                agents_proxy: true,
                ..standard()
            },
            None,
        );
        assert_eq!(
            protected(&agents)[3..],
            [
                "GET /noetl/agents",
                "GET /noetl/agents/cards/{*path}",
                "POST /noetl/agents/send",
                "GET /noetl/agents/tasks/{id}"
            ]
        );
        assert!(agents["proxy_contract"]["authorization"]["opt_in_routes"]["/noetl/agents/*"].is_string());

        let dsl = build(
            &Surfaces {
                public_dsl: true,
                ..standard()
            },
            None,
        );
        let dsl_public: Vec<String> = public(&dsl)
            .into_iter()
            .filter(|r| r.contains("/noetl/api/dsl/"))
            .collect();
        assert_eq!(dsl_public, PUBLIC_DSL_ROUTES);
        assert_eq!(dsl["surfaces"]["public_dsl"], true);

        let inst = build(
            &Surfaces {
                instance_proxy: true,
                ..standard()
            },
            None,
        );
        let inst_routes: Vec<String> = public(&inst)
            .into_iter()
            .filter(|r| r.contains("/api/instances/"))
            .collect();
        assert_eq!(inst_routes.len(), 8);
        assert!(inst_routes.iter().all(|r| r.starts_with("POST /api/instances/")));
        assert!(inst_routes.contains(&"POST /api/instances/tasks/submit".to_string()));
        assert!(
            inst_routes.iter().all(|r| !r.contains("/runtime/")),
            "operator routes are never exposed"
        );
        assert_eq!(inst["surfaces"]["instance_proxy"], true);

        // Each flag only adds routes: nothing the default advertises goes away.
        for v in [&guest, &providers, &mcp, &agents, &dsl, &inst] {
            let now = all_routes(v);
            no_dupes(&now);
            assert!(base.iter().all(|r| now.contains(r)));
        }
    }

    #[test]
    fn the_public_dsl_exception_appears_only_when_enabled() {
        let off = build(&standard(), None);
        assert!(off["proxy_contract"].get("public_exceptions").is_none());
        // Instance routes etc. do not create it either.
        let other = build(
            &Surfaces {
                instance_proxy: true,
                mcp_proxy: true,
                ..standard()
            },
            None,
        );
        assert!(other["proxy_contract"].get("public_exceptions").is_none());

        let on = build(
            &Surfaces {
                public_dsl: true,
                ..standard()
            },
            None,
        );
        let ex = on["proxy_contract"]["public_exceptions"].as_array().unwrap();
        assert_eq!(ex.len(), 1);
        assert_eq!(ex[0]["authentication"], "none");
        assert_eq!(ex[0]["credentials_forwarded"], false);
        assert_eq!(ex[0]["routes"], json!(PUBLIC_DSL_ROUTES));
        // The generic proxy keeps requiring authentication.
        assert_eq!(on["proxy_contract"]["authentication"]["required"], true);
    }

    #[test]
    fn everything_on_has_no_duplicates_and_every_surface_flag_set() {
        let v = build(&everything(), None);
        no_dupes(&all_routes(&v));
        assert_eq!(v["mode"], "standard");
        for (k, val) in v["surfaces"].as_object().unwrap() {
            match k.as_str() {
                "scoped_apps" => assert_eq!(val, false),
                "push_ingress" => assert_eq!(val, "enabled"),
                _ => assert_eq!(val, true, "{k}"),
            }
        }
    }

    #[test]
    fn scoped_app_mode_lists_only_the_scoped_surface() {
        // The surfaces are ignored in scoped-app mode, whatever else is set.
        assert_eq!(
            build(&scoped(), None)["routes"],
            build(
                &Surfaces {
                    scoped_app: true,
                    ..Surfaces::default()
                },
                None
            )["routes"]
        );
        let v = build(&scoped(), None);
        assert_eq!(v["mode"], "scoped_app");
        assert_eq!(
            public(&v),
            [
                "GET /health",
                "GET /api/runtime/contract",
                "POST /api/auth/login",
                "POST /api/auth/validate",
                "POST /api/auth/check-access",
                "POST /api/auth/logout",
                "POST /api/internal/callback",
                "GET /metrics",
            ]
        );
        assert_eq!(
            protected(&v),
            ["POST /api/scoped/{action}", "POST /api/scoped/{action}/result"]
        );
        for r in all_routes(&v) {
            assert!(
                !r.contains("/noetl/")
                    && !r.contains("graphql")
                    && !r.contains("/events")
                    && !r.contains("/ingress/")
                    && !r.contains("/api/instances")
                    && !r.contains("/api/internal/callback/async")
                    && !r.contains("/api/internal/progress")
                    && !r.contains("/sharding")
                    && !r.contains("/api/auth/guest")
                    && !r.contains("/api/auth/providers"),
                "{r} is not mounted in scoped-app mode"
            );
        }
        assert!(v["routes"].get("unconfigured").is_none());
        let s = &v["surfaces"];
        assert_eq!(s["scoped_apps"], true);
        assert_eq!(s["push_ingress"], "not_mounted");
        for off in [
            "noetl_proxy",
            "graphql",
            "sse",
            "guest_sessions",
            "auth_providers",
            "mcp_proxy",
            "agents_proxy",
            "public_dsl",
            "instance_proxy",
        ] {
            assert_eq!(s[off], false, "{off}");
        }
        // The proxy block keeps its shape for consumers but says it is not mounted, and
        // carries no authorization or public exceptions for routes that do not exist.
        let p = &v["proxy_contract"];
        assert_eq!(p["mounted"], false);
        assert!(p.get("authorization").is_none());
        assert!(p.get("public_exceptions").is_none());
        assert_eq!(p["authentication"]["accepted_cookies"], json!(["session_token"]));
    }

    #[test]
    fn dev_auth_bypass_is_reported_only_when_on_and_never_in_scoped_mode() {
        let off = build(&standard(), None);
        assert!(off["proxy_contract"]["authentication"].get("auth_bypass").is_none());
        assert!(off["proxy_contract"]["authorization"].get("auth_bypass").is_none());

        let on = build(
            &Surfaces {
                auth_bypass: true,
                ..standard()
            },
            None,
        );
        assert_eq!(on["proxy_contract"]["authentication"]["auth_bypass"], true);
        assert!(on["proxy_contract"]["authorization"]["auth_bypass"]
            .as_str()
            .unwrap()
            .contains("admin"));
        // The documented shape is otherwise unchanged.
        assert_eq!(on["proxy_contract"]["authentication"]["required"], true);

        // Scoped apps refuse to start with the bypass on, so the flag is ignored there.
        let scoped = build(
            &Surfaces {
                auth_bypass: true,
                ..scoped()
            },
            None,
        );
        assert!(scoped["proxy_contract"]["authentication"].get("auth_bypass").is_none());
    }

    /// Every `.route("PATH"` literal in the non-test code of `file`.
    fn mounted_paths(file: &str) -> BTreeSet<String> {
        let code = file.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        let mut out = BTreeSet::new();
        for (i, _) in code.match_indices(".route(") {
            let rest = code[i + ".route(".len()..].trim_start();
            if let Some(rest) = rest.strip_prefix('"') {
                out.insert(rest[..rest.find('"').unwrap()].to_string());
            }
        }
        out
    }

    /// `(METHOD, path)` for every `.route("path", get(..).post(..))` literal in the non-test code of
    /// `file`: the method calls between this route and the next builder call.
    fn mounted_methods(file: &str) -> BTreeSet<(String, String)> {
        let code = file.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        let mut out = BTreeSet::new();
        for (i, _) in code.match_indices(".route(") {
            let rest = code[i + ".route(".len()..].trim_start();
            let Some(rest) = rest.strip_prefix('"') else { continue };
            let end = rest.find('"').unwrap();
            let (path, after) = (&rest[..end], &rest[end..]);
            let stop = [".route(", ".with_state", ".route_layer", ".layer(", ";"]
                .iter()
                .filter_map(|m| after.find(m))
                .min()
                .unwrap_or(after.len());
            for m in ["get", "post", "put", "delete", "patch", "options"] {
                if after[..stop].contains(&format!("{m}(")) {
                    out.insert((m.to_ascii_uppercase(), path.to_string()));
                }
            }
        }
        out
    }

    /// The `.merge(router)` names of the two branches of `let app = if let Some(state) = scoped { .. } else { .. }`.
    fn merged_routers(main_src: &str) -> (BTreeSet<String>, BTreeSet<String>) {
        let app = main_src
            .split("let app = if let Some(state) = scoped {")
            .nth(1)
            .unwrap();
        let app = app.split(".layer(cors)").next().unwrap();
        let (scoped_branch, standard_branch) = app.split_once("} else {").unwrap();
        let names = |branch: &str| -> BTreeSet<String> {
            branch
                .split(".merge(")
                .skip(1)
                .map(|t| {
                    t.chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
                        .collect()
                })
                .collect()
        };
        (names(scoped_branch), names(standard_branch))
    }

    fn advertised_paths(v: &Value) -> BTreeSet<String> {
        all_routes(v)
            .into_iter()
            .map(|r| {
                let path = r.split_once(' ').unwrap().1;
                path.split('?').next().unwrap().to_string()
            })
            .collect()
    }

    /// Drift guard against the router assembly itself. `main` cannot be built in a test (it needs
    /// live KV and NoETL), so this reads its source: every route literal `main.rs` and
    /// `scoped_apps.rs` mount must be advertised by some mode, and every advertised path
    /// that is not built from a router in another module must be mounted in `main.rs` or
    /// `scoped_apps.rs`. Adding, renaming or removing a route without updating the contract
    /// fails here.
    #[test]
    fn every_mounted_route_literal_is_advertised_and_vice_versa() {
        let main_src = include_str!("main.rs");
        let scoped_src = include_str!("scoped_apps.rs");
        let mounted: BTreeSet<String> = mounted_paths(main_src)
            .union(&mounted_paths(scoped_src))
            .cloned()
            .collect();

        let mut advertised = advertised_paths(&build(&everything(), None));
        advertised.extend(advertised_paths(&build(&scoped(), None)));

        // Mounted somewhere in the source but missing from the contract.
        let unadvertised: Vec<_> = mounted.difference(&advertised).collect();
        assert!(
            unadvertised.is_empty(),
            "mounted but not in the contract: {unadvertised:?}"
        );

        // In the contract but not mounted by a literal in main.rs / scoped_apps.rs. These come
        // from this module's own route, or from the dsl/instance routers (probed over HTTP below).
        let elsewhere = |p: &str| {
            p == "/api/runtime/contract" || p.starts_with("/noetl/api/dsl/") || p.starts_with("/api/instances/")
        };
        let unmounted: Vec<_> = advertised
            .iter()
            .filter(|p| !mounted.contains(*p) && !elsewhere(p))
            .collect();
        assert!(unmounted.is_empty(), "advertised but not mounted: {unmounted:?}");
    }

    /// The router sets each mode merges, pinned. A router added to (or dropped from) a branch of
    /// `main` fails here until the contract's route lists for that mode are reviewed.
    #[test]
    fn each_mode_merges_exactly_the_routers_the_contract_describes() {
        let (scoped, standard) = merged_routers(include_str!("main.rs"));
        let want = |names: &[&str]| -> BTreeSet<String> { names.iter().map(|s| s.to_string()).collect() };
        assert_eq!(
            scoped,
            want(&[
                "public_routes",
                "contract_routes",
                "metrics_routes",
                "scoped_apps::routes"
            ])
        );
        assert_eq!(
            standard,
            want(&[
                "public_routes",
                "contract_routes",
                "guest_routes",
                "provider_routes",
                "sharding_diagnostic_routes",
                "sse_routes",
                "ingress_routes",
                "metrics_routes",
                "graphql_routes",
                "dsl_public_routes",
                "instance_routes",
                "proxy_routes",
            ])
        );
    }

    /// Methods, not just paths: every advertised `METHOD path` served from `main.rs` or
    /// `scoped_apps.rs` is mounted with that method there.
    #[test]
    fn advertised_methods_match_the_mounted_methods() {
        let mut mounted = mounted_methods(include_str!("main.rs"));
        mounted.extend(mounted_methods(include_str!("scoped_apps.rs")));
        let mut checked = 0;
        for v in [build(&everything(), None), build(&scoped(), None)] {
            for r in all_routes(&v) {
                let (method, path) = r.split_once(' ').unwrap();
                let path = path.split('?').next().unwrap();
                let elsewhere = path == "/api/runtime/contract"
                    || path.starts_with("/noetl/api/dsl/")
                    || path.starts_with("/api/instances/");
                if method == "ANY" || elsewhere {
                    continue;
                }
                assert!(
                    mounted.contains(&(method.to_string(), path.to_string())),
                    "{r}: not mounted with that method"
                );
                checked += 1;
            }
        }
        assert!(checked > 25, "only {checked} routes checked");
        // The scan sees methods: a different method on the same path is not mounted.
        assert!(!mounted.contains(&("POST".to_string(), "/sharding/preview".to_string())));
        assert!(mounted.contains(&("GET".to_string(), "/graphql".to_string())));
        assert!(mounted.contains(&("POST".to_string(), "/graphql".to_string())));
    }

    #[test]
    fn auth0_block_is_passed_through_only_when_present() {
        assert!(build(&standard(), None).get("auth0").is_none());
        let v = build(&standard(), Some(json!({"domain": "acme.auth0.com"})));
        assert_eq!(v["auth0"], json!({"domain": "acme.auth0.com"}));
        let v = build(&scoped(), Some(json!({"domain": "acme.auth0.com"})));
        assert_eq!(v["auth0"]["domain"], "acme.auth0.com");
    }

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

    /// GET /api/runtime/contract over HTTP, unauthenticated, in each mode.
    #[tokio::test]
    async fn the_route_serves_the_contract_without_auth() {
        for (surfaces, mode) in [
            (standard(), "standard"),
            (everything(), "standard"),
            (scoped(), "scoped_app"),
        ] {
            let gw = serve(routes(Arc::new(surfaces.clone()))).await;
            let res = reqwest::get(format!("{gw}/api/runtime/contract")).await.unwrap();
            assert_eq!(res.status(), 200);
            assert!(res.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("application/json"));
            let v: Value = res.json().await.unwrap();
            assert_eq!(v["mode"], mode);
            assert_eq!(v["contract_version"], CONTRACT_VERSION);
            assert_eq!(v["routes"]["public"], json!(public(&build(&surfaces, None))));
            // Read-only: other methods are not routed.
            let post = reqwest::Client::new()
                .post(format!("{gw}/api/runtime/contract"))
                .send()
                .await
                .unwrap();
            assert_eq!(post.status(), 405);
        }
    }

    /// Drift guard: every opt-in route the contract advertises is really served by the
    /// router that mounts it (an unreachable upstream answers 502, an unmounted route
    /// 404 and a wrong method 405).
    #[tokio::test]
    async fn advertised_opt_in_routes_exist_on_the_real_routers() {
        let v = build(
            &Surfaces {
                public_dsl: true,
                instance_proxy: true,
                ..standard()
            },
            None,
        );

        let dsl_cfg = crate::dsl_public::DslPublicConfig {
            per_ip: 1000,
            total: 1000,
            ip_header: None,
        };
        let dsl = serve(crate::dsl_public::routes(
            crate::dsl_public::DslPublic::new(dsl_cfg, "http://127.0.0.1:9").unwrap(),
        ))
        .await;
        let inst_cfg = crate::instance_proxy::InstanceProxyConfig::from_lookup(|k| {
            (k == crate::instance_proxy::ENABLE_ENV).then(|| "on".to_string())
        })
        .unwrap();
        let inst = serve(crate::instance_proxy::routes_for(inst_cfg, false, "http://127.0.0.1:9").unwrap()).await;

        let http = reqwest::Client::new();
        let mut probed = 0;
        for r in public(&v) {
            let (m, p) = r.split_once(' ').unwrap();
            let base = if p.starts_with("/noetl/api/dsl/") {
                &dsl
            } else if p.starts_with("/api/instances/") {
                &inst
            } else {
                continue;
            };
            let method = Method::from_bytes(m.as_bytes()).unwrap();
            let res = http
                .request(method, format!("{base}{p}"))
                .body("{}")
                .send()
                .await
                .unwrap();
            assert!(
                res.status() != 404 && res.status() != 405,
                "{r}: the contract advertises it but the router answers {}",
                res.status()
            );
            probed += 1;
        }
        assert_eq!(probed, 4 + 8);

        // And the reverse for the instance proxy: the router serves exactly the eight advertised paths.
        let res = http
            .post(format!("{inst}/api/instances/not-a-route"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 404);
        let res = http
            .post(format!("{inst}/api/runtime/instances"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 404);
    }
}
