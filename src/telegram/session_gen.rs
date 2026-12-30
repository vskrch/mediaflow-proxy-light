//! HTTP endpoints that implement the Telegram login flow the web UI drives:
//!
//!   POST /proxy/telegram/session/start    — send login code (phone) or
//!                                           finalise bot auth
//!   POST /proxy/telegram/session/verify   — exchange SMS code for a session
//!   POST /proxy/telegram/session/2fa      — submit cloud-password when 2FA is on
//!   POST /proxy/telegram/session/cancel   — abort a pending phone flow
//!
//! The multi-step phone flow is stored in a process-local `DashMap` keyed by
//! an opaque random `session_id`; each entry holds the live grammers `Client`
//! and the in-flight `LoginToken` (or `PasswordToken` after 2FA is triggered).
//! Entries are reaped after [`SESSION_TTL_SECS`].
//!
//! On success the endpoints return a Telethon-compatible `StringSession`
//! ("1" + base64url(dc_id | ipv4 | port_be | auth_key_256)), the same format
//! the legacy `parse_telethon_session` already consumes — so users can paste
//! the output straight into `APP__TELEGRAM__SESSION_STRING`.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use actix_web::HttpRequest;
use actix_web::{web, HttpResponse};
use base64::{engine::general_purpose, Engine};
use dashmap::DashMap;
use grammers_client::session::Session;
use grammers_client::types::{LoginToken, PasswordToken};
use grammers_client::{Client, Config, SignInError};
use grammers_tl_types as tl;
use rand::RngCore;
use serde::Deserialize;
use tracing::{info, warn};

// Errors are emitted as bare HttpResponse JSON bodies with a `detail` field so
// they match the web UI's error handler (which mirrors FastAPI's
// `HTTPException(detail=…)` shape — `data.detail || fallback`).

const SESSION_TTL_SECS: u64 = 600; // 10 minutes
const TELEGRAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const TELEGRAM_CALL_TIMEOUT: Duration = Duration::from_secs(20);
const GC_INTERVAL_SECS: u64 = 30;

// ---------------------------------------------------------------------------
// Pending-session store
// ---------------------------------------------------------------------------

struct PendingSession<C = Arc<Client>, L = LoginToken> {
    client: C,
    api_id: i32,
    api_hash: String,
    login_token: Option<L>,
    password_token: Option<PasswordToken>,
    created_at: Instant,
}

fn pending_map() -> &'static DashMap<String, PendingSession> {
    static M: OnceLock<DashMap<String, PendingSession>> = OnceLock::new();
    M.get_or_init(DashMap::new)
}

fn session_expired(created_at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(created_at) >= Duration::from_secs(SESSION_TTL_SECS)
}

fn gc_expired() {
    let now = Instant::now();
    pending_map().retain(|_, s| !session_expired(s.created_at, now));
}

/// Ensure the background cleanup task is running once. It reaps expired
/// pending logins even when no new HTTP request arrives.
fn ensure_gc_task() {
    static GC_STARTED: OnceLock<()> = OnceLock::new();
    if GC_STARTED.set(()).is_err() {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(GC_INTERVAL_SECS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            gc_expired();
        }
    });
}

fn new_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct SessionStartRequest {
    api_id: i32,
    api_hash: String,
    /// "phone" or "bot".
    auth_type: String,
    phone: Option<String>,
    bot_token: Option<String>,
}

#[derive(Deserialize)]
pub struct SessionVerifyRequest {
    session_id: String,
    code: String,
}

#[derive(Deserialize)]
pub struct Session2FaRequest {
    session_id: String,
    password: String,
}

#[derive(Deserialize)]
pub struct SessionCancelRequest {
    session_id: String,
}

// ---------------------------------------------------------------------------
// Session-string encoder
// ---------------------------------------------------------------------------

/// Encode the authenticated client's session as a Telethon
/// [`StringSession`](https://docs.telethon.dev/en/latest/modules/sessions.html#module-telethon.sessions.string).
///
/// Layout: `'1' | base64url( dc_id u8 | ipv4 4B | port u16 BE | auth_key 256B )`
fn export_telethon_string(client: &Client) -> Option<String> {
    let session = client.session();
    let user = session.get_user()?;
    let dc_id = user.dc;
    let dc = session.get_dcs().into_iter().find(|d| d.id == dc_id)?;
    let auth_key = session.dc_auth_key(dc_id)?;

    // grammers stores the IPv4 as `i32::from_le_bytes(octets)` (see
    // Session::insert_dc) — inverting with `to_le_bytes` recovers the
    // dotted-octet order used by Telethon.
    let ipv4 = dc.ipv4?;
    let octets = ipv4.to_le_bytes();
    let port = dc.port as u16;

    let mut buf = Vec::with_capacity(263);
    buf.push(dc_id as u8);
    buf.extend_from_slice(&octets);
    buf.extend_from_slice(&port.to_be_bytes());
    buf.extend_from_slice(&auth_key);

    Some(format!(
        "1{}",
        general_purpose::URL_SAFE_NO_PAD.encode(&buf)
    ))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn build_client(api_id: i32, api_hash: &str) -> Result<Arc<Client>, String> {
    let connect = Client::connect(Config {
        session: Session::new(),
        api_id,
        api_hash: api_hash.to_string(),
        params: crate::telegram::session::client_params()?,
    });
    match tokio::time::timeout(TELEGRAM_CONNECT_TIMEOUT, connect).await {
        Ok(result) => result.map(Arc::new).map_err(|e| format!("{e}")),
        Err(_) => Err("Client::connect timed out".to_string()),
    }
}

async fn request_password_token(client: &Client) -> Result<PasswordToken, String> {
    let result = tokio::time::timeout(
        TELEGRAM_CALL_TIMEOUT,
        client.invoke(&tl::functions::account::GetPassword {}),
    )
    .await
    .map_err(|_| "Telegram request timed out".to_string())?
    .map_err(|e| format!("{e}"))?;
    let password: tl::types::account::Password = result.into();
    Ok(PasswordToken::new(password))
}

fn bad_request(msg: impl Into<String>) -> HttpResponse {
    HttpResponse::BadRequest().json(serde_json::json!({ "detail": msg.into() }))
}

fn not_found(msg: impl Into<String>) -> HttpResponse {
    HttpResponse::NotFound().json(serde_json::json!({ "detail": msg.into() }))
}

fn internal_error(msg: impl Into<String>) -> HttpResponse {
    HttpResponse::InternalServerError().json(serde_json::json!({ "detail": msg.into() }))
}

/// Map Telegram RPC error text to a user-friendly 400 detail.
fn friendly_rpc_error(context: &str, err: &dyn std::fmt::Display) -> HttpResponse {
    let text = err.to_string();
    let upper = text.to_uppercase();
    let detail = if upper.contains("PHONE_NUMBER_INVALID") {
        "Invalid phone number format. Use international format (e.g. +1234567890).".to_string()
    } else if upper.contains("PHONE_NUMBER_BANNED") {
        "This phone number is banned from Telegram.".to_string()
    } else if upper.contains("FLOOD") {
        "Too many attempts. Wait before retrying.".to_string()
    } else {
        format!("{context}: {text}")
    };
    warn!("telegram session-gen error [{context}]: {text}");
    bad_request(detail)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub async fn session_start_handler(req: web::Json<SessionStartRequest>) -> HttpResponse {
    ensure_gc_task();
    gc_expired();

    if req.api_id <= 0 || req.api_hash.is_empty() {
        return bad_request("api_id and api_hash are required");
    }

    let client = match build_client(req.api_id, &req.api_hash).await {
        Ok(c) => c,
        Err(e) => return internal_error(format!("Client::connect: {e}")),
    };

    match req.auth_type.as_str() {
        "bot" => {
            let token = req.bot_token.as_deref().unwrap_or("").trim().to_string();
            if token.is_empty() {
                return bad_request("bot_token is required for bot authentication");
            }

            let bot_result =
                tokio::time::timeout(TELEGRAM_CALL_TIMEOUT, client.bot_sign_in(&token)).await;
            match bot_result {
                Err(_) => friendly_rpc_error("Bot authentication timed out", &"timeout"),
                Ok(Err(e)) => friendly_rpc_error("Bot authentication failed", &e),
                Ok(Ok(_user)) => {
                    let session_string = match export_telethon_string(&client) {
                        Some(s) => s,
                        None => {
                            return internal_error("Signed in but could not export session string")
                        }
                    };
                    info!("Telegram bot session generated (api_id={})", req.api_id);
                    HttpResponse::Ok().json(serde_json::json!({
                        "success":      true,
                        "step":         "complete",
                        "session_string": session_string,
                        "api_id":       req.api_id,
                        "api_hash":     req.api_hash,
                    }))
                }
            }
        }

        "phone" => {
            let phone = req.phone.as_deref().unwrap_or("").trim().to_string();
            if phone.is_empty() {
                return bad_request("phone is required for phone authentication");
            }

            let login_token = match tokio::time::timeout(
                TELEGRAM_CALL_TIMEOUT,
                client.request_login_code(&phone),
            )
            .await
            {
                Ok(Ok(t)) => t,
                Ok(Err(e)) => return friendly_rpc_error("Failed to send login code", &e),
                Err(_) => return friendly_rpc_error("Failed to send login code", &"timeout"),
            };

            let session_id = new_session_id();
            pending_map().insert(
                session_id.clone(),
                PendingSession {
                    client,
                    api_id: req.api_id,
                    api_hash: req.api_hash.clone(),
                    login_token: Some(login_token),
                    password_token: None,
                    created_at: Instant::now(),
                },
            );

            info!("Telegram login code sent (session_id={})", &session_id[..8]);
            HttpResponse::Ok().json(serde_json::json!({
                "success":    true,
                "session_id": session_id,
                "step":       "code_sent",
                "message":    "Verification code sent to your Telegram app",
            }))
        }

        other => bad_request(format!(
            "Unknown auth_type '{other}'; must be 'phone' or 'bot'"
        )),
    }
}

pub async fn session_verify_handler(req: web::Json<SessionVerifyRequest>) -> HttpResponse {
    verify_code(&req, pending_map(), async |client, token, code| {
        client.sign_in(token, code).await?;
        Ok(export_telethon_string(client))
    })
    .await
}

// Keep the RPC boundary injectable so retries exercise the real session store
// and state transitions without a live Telegram connection.
async fn verify_code<C, L>(
    req: &SessionVerifyRequest,
    sessions: &DashMap<String, PendingSession<C, L>>,
    sign_in: impl AsyncFnOnce(&C, &L, &str) -> Result<Option<String>, SignInError>,
) -> HttpResponse {
    // Take the pending session out so only one verify can run at a time per id.
    let mut pending = match sessions.remove(&req.session_id) {
        Some((_, p)) if !session_expired(p.created_at, Instant::now()) => p,
        _ => {
            return not_found("Session not found or expired. Please start again.");
        }
    };

    let token = match pending.login_token.take() {
        Some(t) => t,
        None => {
            // Put the (now token-less) pending back so the user can submit
            // a 2FA password instead of being forced to restart.
            sessions.insert(req.session_id.clone(), pending);
            return bad_request(
                "No code to verify on this session. If 2FA is required, submit the password step instead.",
            );
        }
    };

    let sign_result = tokio::time::timeout(
        TELEGRAM_CALL_TIMEOUT,
        sign_in(&pending.client, &token, &req.code),
    )
    .await;
    match sign_result {
        Err(_) => {
            // Keep the login open; the user can retry the code.
            pending.login_token = Some(token);
            sessions.insert(req.session_id.clone(), pending);
            friendly_rpc_error("Sign-in timed out", &"timeout")
        }
        Ok(Ok(exported)) => {
            let session_string = match exported {
                Some(s) => s,
                None => return internal_error("Signed in but could not export session string"),
            };
            info!(
                "Telegram phone session generated (api_id={})",
                pending.api_id
            );
            HttpResponse::Ok().json(serde_json::json!({
                "success":        true,
                "step":           "complete",
                "session_string": session_string,
                "api_id":         pending.api_id,
                "api_hash":       pending.api_hash,
            }))
        }
        Ok(Err(SignInError::PasswordRequired(pwd_token))) => {
            let hint = pwd_token.hint().map(|s| s.to_string());
            // Put the session back so the 2FA step can pick it up.
            pending.password_token = Some(pwd_token);
            pending.created_at = Instant::now(); // reset TTL
            let session_id = req.session_id.clone();
            sessions.insert(session_id.clone(), pending);

            // UI (static/url_generator.html line ~2986) switches on
            // `data.step === "2fa_required"` — keep the string exact.
            HttpResponse::Ok().json(serde_json::json!({
                "success":    true,
                "step":       "2fa_required",
                "session_id": session_id,
                "hint":       hint,
                "message":    "Two-factor password required",
            }))
        }
        Ok(Err(SignInError::InvalidCode)) => {
            // Put the session back so the user can retry the code.
            pending.login_token = Some(token);
            pending.created_at = Instant::now();
            sessions.insert(req.session_id.clone(), pending);
            bad_request("Invalid verification code")
        }
        Ok(Err(SignInError::SignUpRequired { .. })) => bad_request(
            "This phone number has no Telegram account. Sign up via the official app first.",
        ),
        Ok(Err(e)) => {
            // A transport error or flood wait need not invalidate the code.
            // Keep the original expiry so repeated RPC failures cannot extend it.
            pending.login_token = Some(token);
            sessions.insert(req.session_id.clone(), pending);
            friendly_rpc_error("Sign-in failed", &e)
        }
    }
}

pub async fn session_2fa_handler(req: web::Json<Session2FaRequest>) -> HttpResponse {
    let (_key, mut pending) = match pending_map().remove(&req.session_id) {
        Some(p) => p,
        None => return not_found("Session not found or expired. Please start again."),
    };

    let pwd_token = match pending.password_token.take() {
        Some(t) => t,
        None => {
            if pending.login_token.is_some() {
                // Code step has not been verified yet; keep the session open.
                pending.created_at = Instant::now();
                pending_map().insert(req.session_id.clone(), pending);
                return bad_request(
                    "No 2FA challenge pending on this session; verify a code first.",
                );
            }
            match request_password_token(&pending.client).await {
                Ok(token) => token,
                Err(e) => {
                    pending.created_at = Instant::now();
                    pending_map().insert(req.session_id.clone(), pending);
                    return friendly_rpc_error("Could not refresh 2FA challenge", &e);
                }
            }
        }
    };

    let check_result = tokio::time::timeout(
        TELEGRAM_CALL_TIMEOUT,
        pending
            .client
            .check_password(pwd_token, req.password.as_bytes()),
    )
    .await;

    match check_result {
        Err(_) => {
            pending.password_token = request_password_token(&pending.client).await.ok();
            pending.created_at = Instant::now();
            pending_map().insert(req.session_id.clone(), pending);
            internal_error("2FA password check timed out. Please try again.")
        }
        Ok(Ok(_user)) => {
            let session_string = match export_telethon_string(&pending.client) {
                Some(s) => s,
                None => return internal_error("Signed in but could not export session string"),
            };
            info!(
                "Telegram phone+2FA session generated (api_id={})",
                pending.api_id
            );
            HttpResponse::Ok().json(serde_json::json!({
                "success":        true,
                "step":           "complete",
                "session_string": session_string,
                "api_id":         pending.api_id,
                "api_hash":       pending.api_hash,
            }))
        }
        Ok(Err(SignInError::InvalidPassword)) => {
            // Keep the login open with a fresh password token so the user can retry.
            pending.password_token = request_password_token(&pending.client).await.ok();
            pending.created_at = Instant::now();
            pending_map().insert(req.session_id.clone(), pending);
            bad_request("Invalid 2FA password. Please try again.")
        }
        Ok(Err(e)) => {
            // Preserve the login for transient failures too when possible.
            pending.password_token = request_password_token(&pending.client).await.ok();
            pending.created_at = Instant::now();
            pending_map().insert(req.session_id.clone(), pending);
            friendly_rpc_error("2FA password check failed", &e)
        }
    }
}

/// Accept the cancel `session_id` from either the query string or a JSON body.
fn extract_cancel_session_id(query_string: &str, body: &[u8]) -> Option<String> {
    if let Ok(query) = web::Query::<SessionCancelRequest>::from_query(query_string) {
        if !query.session_id.is_empty() {
            return Some(query.session_id.clone());
        }
    }
    if !body.is_empty() {
        if let Ok(parsed) = serde_json::from_slice::<SessionCancelRequest>(body) {
            if !parsed.session_id.is_empty() {
                return Some(parsed.session_id);
            }
        }
    }
    None
}

pub async fn session_cancel_handler(req: HttpRequest, body: web::Bytes) -> HttpResponse {
    let Some(session_id) = extract_cancel_session_id(req.query_string(), &body) else {
        return bad_request("session_id is required (query or JSON body)");
    };
    // Simply drop the pending session; grammers' Client teardown happens on
    // Arc::drop since nothing else holds a reference.
    let removed = pending_map().remove(&session_id).is_some();
    HttpResponse::Ok().json(serde_json::json!({
        "success": true,
        "cancelled": removed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transient_sign_in_failure_keeps_the_same_code_and_expiry() {
        let req = SessionVerifyRequest {
            session_id: "login".into(),
            code: "12345".into(),
        };
        let created_at = Instant::now() - Duration::from_secs(30);
        let sessions = DashMap::new();
        sessions.insert(
            req.session_id.clone(),
            PendingSession {
                client: (),
                api_id: 1,
                api_hash: String::new(),
                login_token: Some(42),
                password_token: None,
                created_at,
            },
        );
        let failed = verify_code(&req, &sessions, async |_, _, _| {
            Err(SignInError::Other(
                grammers_client::InvocationError::Dropped,
            ))
        })
        .await;
        assert_eq!(failed.status(), 400);
        assert_eq!(
            sessions.get(&req.session_id).unwrap().created_at,
            created_at
        );
        let retried = verify_code(&req, &sessions, async |_, token, code| {
            assert_eq!(*token, 42);
            assert_eq!(code, "12345");
            Ok(Some("fixture".into()))
        })
        .await;
        assert_eq!(retried.status(), 200);
        assert!(sessions.is_empty());
    }

    #[test]
    fn test_cancel_accepts_query_or_body() {
        assert_eq!(
            extract_cancel_session_id("session_id=abc", b""),
            Some("abc".to_string())
        );
        assert_eq!(
            extract_cancel_session_id("", br#"{"session_id":"xyz"}"#),
            Some("xyz".to_string())
        );
        assert_eq!(extract_cancel_session_id("", b""), None);
        assert_eq!(
            extract_cancel_session_id("session_id=", br#"{"session_id":"frombody"}"#),
            Some("frombody".to_string())
        );
    }

    #[test]
    fn test_session_expiry_predicate() {
        let now = Instant::now();
        assert!(!session_expired(now, now));
        assert!(session_expired(
            now - Duration::from_secs(SESSION_TTL_SECS + 1),
            now
        ));
        assert!(session_expired(
            now - Duration::from_secs(SESSION_TTL_SECS),
            now
        ));
    }
}
