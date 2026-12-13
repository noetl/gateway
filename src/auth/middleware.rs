use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::net::SocketAddr;
use std::sync::Arc;

use super::types::UserContext;
use super::{AuthError, AuthState};

/// Check if auth bypass is enabled (for development/testing)
pub fn is_auth_bypass_enabled() -> bool {
    std::env::var("GATEWAY_AUTH_BYPASS")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false)
}

/// Why a session token did not resolve to a user.
#[derive(Debug)]
pub(crate) enum ResolveError {
    /// Unknown, invalid or expired token: 401.
    Invalid,
    /// The session backend could not answer; carries the backend's own error.
    Backend(AuthError),
}

/// Resolve `token` to the caller's [`UserContext`], exactly as [`auth_middleware`] does: a
/// guest token (guest mode only) is verified locally and wins over dev bypass; dev bypass
/// accepts any other token; everything else goes through the session cache, then the auth
/// backend.
///
/// Shared by the middleware and by routes that authenticate in the handler
/// (`crate::execution_stream`), so there is exactly one resolver.
pub(crate) async fn resolve_user(
    state: &AuthState,
    token: &str,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Result<UserContext, ResolveError> {
    // A guest token (guest mode only) is verified here, never against the
    // session cache or the NoETL auth API. It wins over dev bypass, so a guest
    // stays a guest everywhere.
    if let Some(guests) = state.guests.as_ref().filter(|_| token.starts_with(crate::guest::TOKEN_PREFIX)) {
        let Some(id) = guests.verify(token) else {
            crate::ingress::record_session_check("guest_invalid");
            tracing::debug!("Invalid or expired guest token");
            return Err(ResolveError::Invalid);
        };
        let ip = guests.client_ip(headers, peer);
        crate::ingress::record_session_check("guest");
        return Ok(UserContext {
            user_id: 0,
            email: String::new(),
            display_name: "Guest".to_string(),
            session_token: token.to_string(),
            auth0_sub: None,
            roles: Vec::new(),
            guest: Some(crate::guest::Guest { id, ip }),
        });
    }

    // Development mode: bypass validation but still require a token
    if is_auth_bypass_enabled() {
        crate::ingress::record_session_check("bypass");
        tracing::warn!("AUTH BYPASS ENABLED - skipping session validation (dev mode)");
        return Ok(UserContext {
            user_id: 0,
            email: "dev@localhost".to_string(),
            display_name: "Dev User".to_string(),
            session_token: token.to_string(),
            auth0_sub: None,
            roles: Vec::new(),
            guest: None,
        });
    }

    let session = super::resolve_session_cache_or_db(state, token).await.map_err(|e| {
        crate::ingress::record_session_check("validation_error");
        tracing::error!("Session validation failed: {:?}", e);
        ResolveError::Backend(e)
    })?;

    let Some(cached) = session else {
        crate::ingress::record_session_check("invalid_or_expired");
        tracing::warn!("Invalid or expired session token");
        return Err(ResolveError::Invalid);
    };

    crate::ingress::record_session_check("ok");
    let user_context = UserContext {
        user_id: cached.user_id,
        email: cached.email,
        display_name: cached.display_name,
        session_token: token.to_string(),
        auth0_sub: cached.auth0_sub,
        roles: cached.roles,
        guest: None,
    };
    tracing::info!("Authenticated user: {} ({})", user_context.email, user_context.user_id);
    Ok(user_context)
}

/// Middleware to validate session token and inject user context
// `Result<Response, Response>` is axum's own middleware shape: the error arm IS a
// response, which is why it is as large as the ok arm. Boxing it, as clippy
// suggests, would mean `Result<Response, Box<Response>>` -- breaking the idiom and
// forcing an unbox at every call site to save 128 bytes on a path that already
// allocates a response body. Scoped here rather than allow-listed in the workflow,
// so a DIFFERENT oversized Err still fails the gate (noetl/ai-meta#398).
#[allow(clippy::result_large_err)]
pub async fn auth_middleware(
    State(state): State<Arc<AuthState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, Response> {
    // Extract session token from Authorization header or cookie
    let Some(token) = session_token_from_headers(request.headers()).map(str::to_string) else {
        crate::ingress::record_session_check("missing_token");
        tracing::warn!("No session token provided");
        return Err((StatusCode::UNAUTHORIZED, "Missing authentication token").into_response());
    };

    let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let user_context = match resolve_user(state.as_ref(), &token, request.headers(), peer).await {
        Ok(user) => user,
        Err(ResolveError::Invalid) => {
            return Err((StatusCode::UNAUTHORIZED, "Invalid or expired session").into_response());
        }
        Err(ResolveError::Backend(e)) => return Err(e.into_response()),
    };

    // Inject user context into request extensions
    request.extensions_mut().insert(user_context);

    // Continue to next middleware/handler
    Ok(next.run(request).await)
}

/// Extract the session token from request headers: `Authorization: Bearer`, then
/// `X-Session-Token`, then the `session_token` cookie.
pub(crate) fn session_token_from_headers(headers: &HeaderMap) -> Option<&str> {
    // Try Authorization header first: "Bearer <token>"
    if let Some(auth_header) = headers.get("authorization") {
        if let Ok(auth_str) = auth_header.to_str() {
            if let Some(token) = auth_str.strip_prefix("Bearer ") {
                return Some(token);
            }
        }
    }

    // Try X-Session-Token header
    if let Some(session_header) = headers.get("x-session-token") {
        if let Ok(token) = session_header.to_str() {
            return Some(token);
        }
    }

    // Try Cookie header: "session_token=<token>"
    session_token_cookie(headers)
}

/// The `session_token` cookie, if present.
pub(crate) fn session_token_cookie(headers: &HeaderMap) -> Option<&str> {
    let cookie_str = headers.get("cookie")?.to_str().ok()?;
    cookie_str.split(';').find_map(|cookie| {
        let (name, value) = cookie.trim().split_once('=')?;
        (name == "session_token").then_some(value)
    })
}
