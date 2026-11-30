//! NoETL client for authentication and playbook execution.
//!
//! This module provides the HTTP client for communicating with the NoETL server.
//! Most API calls should go through the proxy route (/noetl/*) which forwards
//! authenticated requests directly to NoETL. This client is primarily used for
//! authentication playbooks and legacy executePlaybook mutation.

use anyhow::Context;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug)]
pub struct NoetlClient {
    base_url: String,
    http: reqwest::Client,
}

#[derive(Debug, Clone)]
pub struct ValidatedSession {
    pub user_id: i64,
    pub email: String,
    pub display_name: String,
    pub expires_at: String,
    pub roles: Vec<String>,
    pub auth0_sub: Option<String>,
}

impl NoetlClient {
    pub fn new(base_url: String) -> Self {
        Self {
            base_url,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .build()
                .unwrap_or_default(),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Register (or renew) this gateway in the server's D8 runtime registry.
    ///
    /// noetl/ai-meta#455 P2 — the `Gateway` kind. Before this the gateway identified
    /// itself to the server in no way at all: `discover(Gateway)` was permanently empty,
    /// so the registry could describe every component except the one in front of them.
    ///
    /// Returns the lease TTL the server granted, in seconds. ⭐ Read from the response
    /// rather than configured here: a TTL duplicated on both sides is a representation
    /// that drifts the moment one of them changes, and the heartbeat interval derived from
    /// a stale copy would silently expire the lease it was meant to renew.
    pub async fn register_runtime(
        &self,
        kind: &str,
        id: &str,
        contract: &str,
    ) -> anyhow::Result<u64> {
        let url = format!("{}/api/runtime/register", self.base_url.trim_end_matches('/'));
        let res = self
            .http
            .post(&url)
            .json(&serde_json::json!({ "kind": kind, "id": id, "contract": contract }))
            .send()
            .await
            .context("register_runtime: send")?;
        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow::anyhow!("register_runtime: {} - {}", status, body));
        }
        let ttl = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("ttl_secs").and_then(|t| t.as_u64()))
            .ok_or_else(|| {
                // ⚠ Not defaulted. A missing TTL means the response is not the shape this
                // expects, and inventing one would pick a heartbeat interval unrelated to
                // the lease actually granted.
                anyhow::anyhow!("register_runtime: response carried no ttl_secs: {body}")
            })?;
        Ok(ttl)
    }

    /// Execute a playbook by path.
    /// POST /api/execute with { path, workload, resource_kind }
    pub async fn execute_playbook(&self, path: &str, args: serde_json::Value) -> anyhow::Result<ExecutionResponse> {
        self.execute_catalog_entry(path, args, "playbook").await
    }

    /// Execute an executable catalog entry by path.
    /// Supported resource kinds include "playbook" and "agent".
    pub async fn execute_catalog_entry(
        &self,
        path: &str,
        args: serde_json::Value,
        resource_kind: &str,
    ) -> anyhow::Result<ExecutionResponse> {
        let url = format!("{}/api/execute", self.base_url.trim_end_matches('/'));
        let payload = ExecuteCatalogEntryRequest::new(path, args, resource_kind);

        let res = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .context("execute_catalog_entry: send")?;

        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "Execute catalog entry failed (resource_kind={}): {} - {}",
                resource_kind,
                status,
                body
            ));
        }

        let parsed: ExecutionResponse = serde_json::from_str(&body).context("parse execution response")?;
        Ok(parsed)
    }

    /// Rerun an execution with optional workload overrides.
    /// POST /api/executions/{id}/rerun with { workload, resource_kind }
    pub async fn rerun_execution(
        &self,
        execution_id: &str,
        args: serde_json::Value,
    ) -> anyhow::Result<ExecutionResponse> {
        let url = format!(
            "{}/api/executions/{}/rerun",
            self.base_url.trim_end_matches('/'),
            execution_id
        );
        let payload = serde_json::json!({
            "workload": args,
            "resource_kind": "playbook"
        });

        let res = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .context("rerun_execution: send")?;

        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow::anyhow!("Rerun execution failed: {} - {}", status, body));
        }

        let parsed: ExecutionResponse = serde_json::from_str(&body).context("parse rerun response")?;
        Ok(parsed)
    }

    /// Get execution status (used by auth module for login/validate playbooks).
    /// GET /api/executions/{id}/status
    pub async fn get_playbook_status(&self, execution_id: &str) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/api/executions/{}/status",
            self.base_url.trim_end_matches('/'),
            execution_id
        );

        let res = self.http.get(&url).send().await.context("get_playbook_status: send")?;

        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow::anyhow!("Get playbook status failed: {} - {}", status, body));
        }

        let parsed: serde_json::Value = serde_json::from_str(&body).context("parse status json")?;
        Ok(parsed)
    }

    /// Cancel a running execution and its children.
    /// POST /api/executions/{id}/cancel with { reason, cascade }
    pub async fn cancel_execution(&self, execution_id: &str, reason: &str) -> anyhow::Result<()> {
        let url = format!(
            "{}/api/executions/{}/cancel",
            self.base_url.trim_end_matches('/'),
            execution_id
        );
        let payload = serde_json::json!({
            "reason": reason,
            "cascade": true,
        });

        let res = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .context("cancel_execution: send")?;

        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow::anyhow!("Cancel execution failed: {} - {}", status, body));
        }

        Ok(())
    }

    /// Generic API call for proxy support.
    /// This allows the GraphQL schema to provide a proxyRequest mutation.
    pub async fn api_call(
        &self,
        method: &str,
        endpoint: &str,
        body: Option<serde_json::Value>,
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!("{}{}", self.base_url.trim_end_matches('/'), endpoint);

        let mut req = match method.to_uppercase().as_str() {
            "GET" => self.http.get(&url),
            "POST" => self.http.post(&url),
            "PUT" => self.http.put(&url),
            "DELETE" => self.http.delete(&url),
            "PATCH" => self.http.patch(&url),
            _ => return Err(anyhow::anyhow!("Unsupported HTTP method: {}", method)),
        };

        if let Some(body) = body {
            req = req.json(&body);
        }

        let res = req.send().await.context("api_call: send")?;

        let status = res.status();
        let body = res.text().await.unwrap_or_default();

        if !status.is_success() {
            return Err(anyhow::anyhow!("API call failed: {} - {}", status, body));
        }

        // Try to parse as JSON, fall back to wrapping string in JSON
        serde_json::from_str(&body).or_else(|_| Ok(serde_json::json!({ "data": body })))
    }

    /// Validate session token via dedicated NoETL auth API.
    /// This is used as cache-miss fallback for gateway auth validation.
    pub async fn validate_session_via_api(
        &self,
        session_token: &str,
        credential: &str,
    ) -> anyhow::Result<Option<ValidatedSession>> {
        let url = format!("{}/api/auth/session/validate", self.base_url.trim_end_matches('/'));
        let payload = serde_json::json!({
            "session_token": session_token,
            "credential": credential,
        });

        let res = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .context("validate_session_via_api: send")?;

        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "Validate session API request failed: {} - {}",
                status,
                body
            ));
        }

        let parsed: AuthSessionValidateResponse =
            serde_json::from_str(&body).context("validate_session_via_api: parse response")?;

        if parsed.status != "ok" {
            let message = parsed
                .error
                .unwrap_or_else(|| "unknown auth session validation error".to_string());
            return Err(anyhow::anyhow!("Validate session API error: {}", message));
        }

        if !parsed.valid {
            return Ok(None);
        }

        let user = parsed
            .user
            .ok_or_else(|| anyhow::anyhow!("validate_session_via_api: missing user payload"))?;

        Ok(Some(ValidatedSession {
            user_id: user.user_id,
            email: user.email,
            display_name: user.display_name,
            expires_at: parsed.expires_at.unwrap_or_default(),
            roles: user.roles,
            auth0_sub: user.auth0_id.filter(|s| !s.trim().is_empty()),
        }))
    }

    /// Authenticate an Auth0 token synchronously via the server's in-process
    /// auth fast-path (`POST /api/auth/login`), bypassing the multi-hop
    /// off-server drive (noetl/ai-meta#167).
    ///
    /// Returns the callback-shaped `(status, data)` pair the gateway login
    /// handler already knows how to parse: `status` is `"success"` (then
    /// `data.status == "authenticated"`) or `"error"` (then `data.error`
    /// carries the reason) — identical to the `/api/internal/callback` body the
    /// `auth0_login` playbook posts, so both paths feed the same tail logic.
    pub async fn login_via_api(
        &self,
        auth0_token: &str,
        auth0_domain: &str,
        client_ip: &str,
        credential: &str,
    ) -> anyhow::Result<(String, serde_json::Value)> {
        let url = format!("{}/api/auth/login", self.base_url.trim_end_matches('/'));
        let payload = serde_json::json!({
            "auth0_token": auth0_token,
            "auth0_domain": auth0_domain,
            "client_ip": client_ip,
            "credential": credential,
        });

        let res = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .context("login_via_api: send")?;

        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow::anyhow!("Login API request failed: {} - {}", status, body));
        }

        let parsed: serde_json::Value =
            serde_json::from_str(&body).context("login_via_api: parse response")?;
        let callback_status = parsed
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("error")
            .to_string();
        let data = parsed.get("data").cloned().unwrap_or(serde_json::Value::Null);
        Ok((callback_status, data))
    }

    /// Mint a session for an identity an auth-provider playbook verified
    /// (`POST /api/auth/provider-session`, gateway auth providers). Sends the
    /// gateway's `NOETL_AUTH_MINT_KEY` as `X-NoETL-Auth-Mint`. Returns the same
    /// `(status, data)` pair as [`Self::login_via_api`], for `finish_login`.
    pub async fn mint_provider_session(
        &self,
        mint_key: &str,
        body: serde_json::Value,
    ) -> anyhow::Result<(String, serde_json::Value)> {
        let url = format!("{}/api/auth/provider-session", self.base_url.trim_end_matches('/'));
        let res = self
            .http
            .post(&url)
            .header("x-noetl-auth-mint", mint_key)
            .json(&body)
            .send()
            .await
            .context("mint_provider_session: send")?;
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow::anyhow!("Provider session request failed: {status}"));
        }
        let parsed: serde_json::Value = serde_json::from_str(&text).context("mint_provider_session: parse")?;
        let callback_status = parsed.get("status").and_then(|v| v.as_str()).unwrap_or("error").to_string();
        let data = parsed.get("data").cloned().unwrap_or(serde_json::Value::Null);
        Ok((callback_status, data))
    }

    /// End a session (`POST /api/auth/logout`).
    pub async fn logout(&self, session_token: &str, credential: &str) -> anyhow::Result<()> {
        let url = format!("{}/api/auth/logout", self.base_url.trim_end_matches('/'));
        let res = self
            .http
            .post(&url)
            .json(&serde_json::json!({ "session_token": session_token, "credential": credential }))
            .send()
            .await
            .context("logout: send")?;
        let status = res.status();
        let parsed: serde_json::Value = res.json().await.unwrap_or_default();
        if !status.is_success() || parsed.get("status").and_then(|v| v.as_str()) != Some("ok") {
            return Err(anyhow::anyhow!("Logout failed: {status}"));
        }
        Ok(())
    }

    /// Authorize a user for a playbook synchronously via the server's in-process
    /// authz fast-path (`POST /api/auth/check-playbook-access`), bypassing the
    /// multi-hop off-server `check_playbook_access` drive that the pre-turn gate
    /// runs today (noetl/ai-meta#168).
    ///
    /// Returns the callback-shaped `(status, data)` pair the gateway
    /// `check_access` handler already knows how to parse: `status` is
    /// `"success"` with `data` = `{allowed, user?, message}` (the grant/deny
    /// decision), or `"error"` with `data.error` on an auth-DB lookup failure —
    /// identical to the `/api/internal/callback` body the `check_playbook_access`
    /// playbook posts, so both paths feed the same decision tail.
    pub async fn check_access_via_api(
        &self,
        session_token: &str,
        playbook_path: &str,
        action: &str,
        credential: &str,
    ) -> anyhow::Result<(String, serde_json::Value)> {
        let url = format!(
            "{}/api/auth/check-playbook-access",
            self.base_url.trim_end_matches('/')
        );
        let payload = serde_json::json!({
            "session_token": session_token,
            "playbook_path": playbook_path,
            "action": action,
            "credential": credential,
        });

        let res = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .context("check_access_via_api: send")?;

        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow::anyhow!(
                "Check access API request failed: {} - {}",
                status,
                body
            ));
        }

        let parsed: serde_json::Value =
            serde_json::from_str(&body).context("check_access_via_api: parse response")?;
        let callback_status = parsed
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("error")
            .to_string();
        let data = parsed.get("data").cloned().unwrap_or(serde_json::Value::Null);
        Ok((callback_status, data))
    }
}

// Response types

#[derive(Debug, Serialize, Clone)]
struct ExecuteCatalogEntryRequest {
    path: String,
    workload: serde_json::Value,
    resource_kind: String,
}

impl ExecuteCatalogEntryRequest {
    fn new(path: &str, workload: serde_json::Value, resource_kind: &str) -> Self {
        Self {
            path: path.to_string(),
            workload,
            resource_kind: resource_kind.to_string(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
struct AuthSessionValidateResponse {
    status: String,
    valid: bool,
    user: Option<AuthSessionValidateUser>,
    expires_at: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
struct AuthSessionValidateUser {
    user_id: i64,
    email: String,
    display_name: String,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    auth0_id: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ExecutionResponse {
    pub execution_id: String,
    pub name: Option<String>,
    pub status: Option<String>,
    pub path: Option<String>,
    pub resource_kind: Option<String>,
}

#[cfg(test)]
mod user_id_i64_tests {
    use super::*;
    use serde_json::json;

    const ABOVE_I32_MAX: i64 = 2_147_483_648;

    #[test]
    fn auth_session_validate_user_deserializes_user_id_above_i32_max() {
        let parsed: AuthSessionValidateResponse = serde_json::from_value(json!({
            "status": "ok",
            "valid": true,
            "expires_at": "2026-11-30 00:00:00+00",
            "user": {
                "user_id": ABOVE_I32_MAX,
                "email": "user546@example.com",
                "display_name": "User 546",
                "roles": [],
                "auth0_id": "auth0|2147483648"
            }
        }))
        .unwrap();
        assert!(parsed.valid);
        let user = parsed.user.expect("user payload");
        assert_eq!(user.user_id, ABOVE_I32_MAX);
        assert_eq!(user.auth0_id.as_deref(), Some("auth0|2147483648"));
    }
}
