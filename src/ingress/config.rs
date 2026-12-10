//! Push-ingress config — the verify + dispatch + directive spec the gateway
//! fetches from the server's `GET /api/internal/ingress/{listener}` endpoint
//! (noetl/ai-meta#90 Phase 3, RFC §6).
//!
//! The gateway holds **no** DB connection (data-access-boundary.md); it learns
//! a subscription's verify scheme, the Wallet-resolved verify secret, the
//! dispatch target, and the directive allowlist by calling the server (gated by
//! the shared internal service-account token).  Results are cached briefly so a
//! burst of deliveries to the same listener resolves config once.

use serde::Deserialize;

/// Verify config (mirror of the server's `VerifyConfig`).
///
/// `Debug` is implemented by hand so `secret` (the Wallet-resolved verify
/// secret) is never printed, even if a config ends up in a `{:?}` log line.
#[derive(Clone, Deserialize)]
pub struct VerifyConfig {
    #[serde(rename = "type")]
    pub verify_type: String,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub service_account: Option<String>,
    /// `stripe_signature` only: max |now - t| in seconds (default 300).
    #[serde(default)]
    pub tolerance_secs: Option<u64>,
    /// `stripe_signature` only, opt-in (default `false`): dedupe deliveries by
    /// the Stripe event id (top-level `id`, `evt_…`).  When set, the gateway
    /// records each verified event in its shared EHDB KV store (bucket
    /// `ingress_dedupe`, key `{listener}:{event_id}`) once `/api/execute`
    /// succeeds, and acks a later delivery of the same event with 2xx without
    /// starting a second execution.  Best-effort and fail-open — see
    /// `dispatch_with_dedupe` in `ingress/mod.rs`.
    ///
    /// The server must pass this through (noetl/server ingress config endpoint
    /// and catalog validation) for it to take effect; when the server does not
    /// send it, it defaults to `false` and behaviour is unchanged.
    #[serde(default)]
    pub dedup_event_id: bool,
    /// `stripe_signature` + `dedup_event_id` only: dedup window in seconds.
    /// Default 259200 (72h) — Stripe's 3-day retry horizon.  The effective
    /// window is never shorter than `tolerance_secs` (so a replay inside the
    /// signature tolerance is always caught) and is capped at 604800 (7 days).
    /// Same server pass-through requirement as `dedup_event_id`.
    #[serde(default)]
    pub dedup_window_secs: Option<u64>,
}

impl std::fmt::Debug for VerifyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyConfig")
            .field("verify_type", &self.verify_type)
            .field("header", &self.header)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("audience", &self.audience)
            .field("service_account", &self.service_account)
            .field("tolerance_secs", &self.tolerance_secs)
            .field("dedup_event_id", &self.dedup_event_id)
            .field("dedup_window_secs", &self.dedup_window_secs)
            .finish()
    }
}

/// Dispatch config (mirror of the server's `DispatchConfig`).
#[derive(Debug, Clone, Deserialize)]
pub struct DispatchConfig {
    pub playbook: String,
    #[serde(default = "default_payload_from")]
    pub payload_from: String,
    #[serde(default)]
    pub execution_pool: Option<String>,
}

fn default_payload_from() -> String {
    "message.json".to_string()
}

fn default_source() -> String {
    "webhook".to_string()
}

/// The full ingress config returned by the server.
#[derive(Debug, Clone, Deserialize)]
pub struct IngressConfig {
    pub listener: String,
    pub catalog_path: String,
    /// Source backend (`webhook` | `pubsub`) — selects the Pub/Sub-push
    /// envelope unwrap vs. generic-webhook body handling.
    #[serde(default = "default_source")]
    pub source: String,
    pub subscription_id: String,
    pub verify: VerifyConfig,
    pub dispatch: DispatchConfig,
    /// Raw `spec.headers` directive allowlist — parsed by the gateway's own
    /// directive engine and applied ONLY after verification (RFC §7.5).
    #[serde(default)]
    pub directives: Option<serde_json::Value>,
}

/// Fetch the ingress config for a listener from the server.  Returns
/// `Ok(None)` when the server reports no such push subscription (404), so the
/// handler can answer 404 without treating it as an error.
pub async fn fetch_ingress_config(
    http: &reqwest::Client,
    server_base_url: &str,
    internal_token: &str,
    listener: &str,
) -> anyhow::Result<Option<IngressConfig>> {
    let url = format!(
        "{}/api/internal/ingress/{}",
        server_base_url.trim_end_matches('/'),
        urlencoding_segment(listener)
    );
    let resp = http
        .get(&url)
        .bearer_auth(internal_token)
        .send()
        .await?;

    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let body = resp.text().await.unwrap_or_default();
    parse_ingress_config(status, &body)
}

/// Turn the server's response into a config.  Pure (no HTTP) so it can be
/// unit-tested.
///
/// The response body carries the Wallet-resolved `verify.secret`, so errors
/// must NEVER embed the body or serde's error text (serde_json's `Display` can
/// echo string values, e.g. `invalid type: string "whsec_…"`).  Errors report
/// only the HTTP status, the body length, and — for parse failures — serde's
/// error category and line/column.
fn parse_ingress_config(
    status: reqwest::StatusCode,
    body: &str,
) -> anyhow::Result<Option<IngressConfig>> {
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        anyhow::bail!(
            "ingress config fetch failed: server returned {} (body: {} bytes, redacted)",
            status,
            body.len()
        );
    }
    let cfg: IngressConfig = serde_json::from_str(body).map_err(|e| {
        anyhow::anyhow!(
            "parse ingress config: invalid ingress config JSON ({:?} error at line {} column {}; status {}, body: {} bytes, redacted)",
            e.classify(),
            e.line(),
            e.column(),
            status,
            body.len()
        )
    })?;
    Ok(Some(cfg))
}

/// Google's public OIDC signing keys endpoint (for `pubsub_oidc` verification).
pub const GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";

/// Fetch Google's JWKS for OIDC verification.
pub async fn fetch_google_jwks(http: &reqwest::Client) -> anyhow::Result<super::verify::Jwks> {
    let jwks: super::verify::Jwks = http
        .get(GOOGLE_JWKS_URL)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(jwks)
}

/// Minimal path-segment percent-encoding for the listener (it is a single path
/// segment; subscriptions use simple slugs, but encode `/` and spaces defensively).
fn urlencoding_segment(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => c.to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_ingress_config() {
        let cfg: IngressConfig = serde_json::from_str(
            r#"{
              "listener": "stripe",
              "catalog_path": "subscriptions/stripe",
              "subscription_id": "12345",
              "verify": { "type": "hmac_sha256", "header": "stripe-signature", "secret": "whsec" },
              "dispatch": { "playbook": "domain/handle", "payload_from": "message.body", "execution_pool": "subscription" },
              "directives": { "directives": [] }
            }"#,
        )
        .unwrap();
        assert_eq!(cfg.verify.verify_type, "hmac_sha256");
        assert_eq!(cfg.dispatch.execution_pool.as_deref(), Some("subscription"));
        assert!(cfg.directives.is_some());
    }

    #[test]
    fn payload_from_defaults() {
        let cfg: IngressConfig = serde_json::from_str(
            r#"{"listener":"x","catalog_path":"p","subscription_id":"1",
                "verify":{"type":"bearer","secret":"t"},
                "dispatch":{"playbook":"d"}}"#,
        )
        .unwrap();
        assert_eq!(cfg.dispatch.payload_from, "message.json");
        assert!(cfg.directives.is_none());
        // Dedup is opt-in: absent from the server response → off.
        assert!(!cfg.verify.dedup_event_id);
        assert!(cfg.verify.dedup_window_secs.is_none());
    }

    #[test]
    fn parses_stripe_dedup_fields() {
        let cfg: IngressConfig = serde_json::from_str(
            r#"{"listener":"x","catalog_path":"p","subscription_id":"1",
                "verify":{"type":"stripe_signature","secret":"whsec",
                          "dedup_event_id":true,"dedup_window_secs":259200},
                "dispatch":{"playbook":"d"}}"#,
        )
        .unwrap();
        assert!(cfg.verify.dedup_event_id);
        assert_eq!(cfg.verify.dedup_window_secs, Some(259200));
    }

    const SECRET: &str = "whsec_SUPERSECRET";

    fn assert_redacted(e: &anyhow::Error, status: &str) {
        for rendered in [format!("{e}"), format!("{e:#}"), format!("{e:?}")] {
            assert!(!rendered.contains("SUPERSECRET"), "secret leaked: {rendered}");
            assert!(rendered.contains(status), "status missing: {rendered}");
        }
    }

    #[test]
    fn non_2xx_error_does_not_leak_body() {
        let body = format!(r#"{{"verify":{{"type":"hmac_sha256","secret":"{SECRET}"}}}}"#);
        let e = parse_ingress_config(reqwest::StatusCode::INTERNAL_SERVER_ERROR, &body).unwrap_err();
        assert_redacted(&e, "500");
        assert!(format!("{e}").contains(&format!("{} bytes", body.len())));
    }

    #[test]
    fn not_found_is_none() {
        assert!(parse_ingress_config(reqwest::StatusCode::NOT_FOUND, "nope").unwrap().is_none());
    }

    #[test]
    fn malformed_json_error_does_not_leak_body() {
        // Truncated JSON (syntax/EOF error) containing the secret.
        let body = format!(r#"{{"listener":"x","verify":{{"type":"hmac_sha256","secret":"{SECRET}""#);
        let e = parse_ingress_config(reqwest::StatusCode::OK, &body).unwrap_err();
        assert_redacted(&e, "200");
    }

    #[test]
    fn schema_mismatch_error_does_not_leak_body() {
        // Secret placed where serde expects a u64: serde_json's own Display
        // echoes it (`invalid type: string "whsec_…"`).
        let body = format!(
            r#"{{"listener":"x","catalog_path":"p","subscription_id":"1",
                "verify":{{"type":"stripe_signature","secret":"{SECRET}","tolerance_secs":"{SECRET}"}},
                "dispatch":{{"playbook":"d"}}}}"#
        );
        let raw = serde_json::from_str::<IngressConfig>(&body).unwrap_err().to_string();
        assert!(raw.contains(SECRET), "precondition: serde echoes the value: {raw}");
        let e = parse_ingress_config(reqwest::StatusCode::OK, &body).unwrap_err();
        assert_redacted(&e, "200");
    }

    #[test]
    fn ok_parses() {
        let body = r#"{"listener":"x","catalog_path":"p","subscription_id":"1",
            "verify":{"type":"bearer","secret":"t"},"dispatch":{"playbook":"d"}}"#;
        let cfg = parse_ingress_config(reqwest::StatusCode::OK, body).unwrap().unwrap();
        assert_eq!(cfg.verify.secret.as_deref(), Some("t"));
    }

    #[test]
    fn verify_config_debug_redacts_secret() {
        let body = format!(
            r#"{{"listener":"x","catalog_path":"p","subscription_id":"1",
                "verify":{{"type":"hmac_sha256","header":"x-sig","secret":"{SECRET}"}},
                "dispatch":{{"playbook":"d"}}}}"#
        );
        let cfg = parse_ingress_config(reqwest::StatusCode::OK, &body).unwrap().unwrap();
        for rendered in [format!("{:?}", cfg.verify), format!("{cfg:?}"), format!("{cfg:#?}")] {
            assert!(!rendered.contains("SUPERSECRET"), "secret leaked: {rendered}");
            assert!(rendered.contains("<redacted>"), "{rendered}");
            assert!(rendered.contains("x-sig"), "{rendered}");
        }
    }

    #[test]
    fn verify_config_debug_shows_dedup_fields_and_still_redacts() {
        let body = format!(
            r#"{{"listener":"x","catalog_path":"p","subscription_id":"1",
                "verify":{{"type":"stripe_signature","secret":"{SECRET}",
                          "dedup_event_id":true,"dedup_window_secs":3600}},
                "dispatch":{{"playbook":"d"}}}}"#
        );
        let cfg = parse_ingress_config(reqwest::StatusCode::OK, &body).unwrap().unwrap();
        let rendered = format!("{:?}", cfg.verify);
        assert!(!rendered.contains("SUPERSECRET"), "secret leaked: {rendered}");
        assert!(rendered.contains("dedup_event_id: true"), "{rendered}");
        assert!(rendered.contains("dedup_window_secs: Some(3600)"), "{rendered}");
    }

    #[test]
    fn segment_encoding() {
        assert_eq!(urlencoding_segment("stripe-events"), "stripe-events");
        assert_eq!(urlencoding_segment("a/b"), "a%2Fb");
    }
}
