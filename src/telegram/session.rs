//! Telegram session manager.
//!
//! Wraps a `grammers_client::Client` singleton initialized from a Telethon-format
//! session string stored in `APP__TELEGRAM__SESSION_STRING`.
//!
//! On the first request that requires Telegram access the client is connected
//! lazily and cached for the lifetime of the process.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use tokio::sync::{Mutex, RwLock};

#[cfg(feature = "telegram")]
use {
    crate::telegram::media_ref::is_valid_dc_id,
    actix_web::web::Bytes,
    async_stream::stream,
    base64::{engine::general_purpose, Engine},
    futures::Stream,
    grammers_client::session::Session,
    grammers_client::InvocationError,
    grammers_client::{Client, Config, InitParams},
    grammers_tl_types as tl,
    std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    std::time::Duration,
    tracing::{debug, info, warn},
};

use crate::{config::TelegramConfig, error::AppError};

/// Bound for establishing a fresh MTProto connection.
#[cfg(feature = "telegram")]
const TELEGRAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Bound for a single RPC call (lookups, control calls).
#[cfg(feature = "telegram")]
const TELEGRAM_CALL_TIMEOUT: Duration = Duration::from_secs(8);
/// Bound for a single chunk download on an active stream.
#[cfg(feature = "telegram")]
const TELEGRAM_STREAM_CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Parameters shared by every MTProto client.
///
/// grammers must not sleep through flood waits by itself: the sleep would hit
/// our call timeout and look like a dead connection. Nor may it reconnect: it
/// would resend the request at once, without limit, each time a server drops it.
#[cfg(feature = "telegram")]
pub(crate) fn client_params() -> Result<InitParams, String> {
    Ok(InitParams {
        catch_up: false,
        proxy_url: require_proxy_under_warp(
            crate::warp::is_enabled(),
            crate::warp::telegram_proxy_url(),
        )?,
        flood_sleep_threshold: 0,
        reconnection_policy: &grammers_client::NoReconnect,
        ..Default::default()
    })
}

/// With WARP on, a client without a proxy would connect directly: refuse it.
#[cfg(feature = "telegram")]
fn require_proxy_under_warp(warp: bool, proxy: Option<String>) -> Result<Option<String>, String> {
    if warp && proxy.is_none() {
        return Err("WARP is on but its proxy is unavailable; refusing to connect".into());
    }
    Ok(proxy)
}

/// Longest flood wait an already-running stream sits out before giving up.
#[cfg(feature = "telegram")]
fn stream_flood_delay(err: &InvocationError) -> Option<Duration> {
    match err {
        InvocationError::Rpc(rpc) if rpc.code == 420 => {
            let secs = u64::from(rpc.value.unwrap_or(1));
            (secs <= 60).then(|| Duration::from_secs(secs))
        }
        _ => None,
    }
}

/// Reconnects allowed between two successfully downloaded chunks.
#[cfg(feature = "telegram")]
#[derive(Default)]
struct ReconnectBudget(u32);

#[cfg(feature = "telegram")]
impl ReconnectBudget {
    const MAX: u32 = 6;

    fn take(&mut self) -> bool {
        if self.0 >= Self::MAX {
            return false;
        }
        self.0 += 1;
        true
    }

    fn progress(&mut self) {
        self.0 = 0;
    }
}

/// Run a lookup; on a dead connection reset it and try exactly once more.
#[cfg(feature = "telegram")]
async fn retry_once_on_io<T, Op, OpFut, Reset, ResetFut>(
    mut op: Op,
    reset: Reset,
) -> Result<T, TelegramLookupError>
where
    Op: FnMut() -> OpFut,
    OpFut: std::future::Future<Output = Result<Result<T, InvocationError>, TelegramLookupError>>,
    Reset: FnOnce() -> ResetFut,
    ResetFut: std::future::Future<Output = ()>,
{
    let err = match op().await? {
        Ok(value) => return Ok(value),
        Err(e) if is_io_invocation(&e) => e,
        Err(e) => return Err(classify_invocation_error(e)),
    };
    warn!("Telegram lookup IO failure; resetting client and retrying once: {err}");
    reset().await;
    op().await?.map_err(classify_invocation_error)
}

/// Return the cached value or connect. The lock is never held while connecting.
#[cfg(feature = "telegram")]
async fn get_or_connect<T, Fut>(
    slot: &Mutex<Option<Arc<T>>>,
    connect: impl FnOnce() -> Fut,
) -> Result<Arc<T>, String>
where
    Fut: std::future::Future<Output = Result<T, String>>,
{
    if let Some(ref existing) = *slot.lock().await {
        return Ok(Arc::clone(existing));
    }
    let fresh = Arc::new(connect().await?);
    // Another request may have connected while we were dialing; reuse it.
    Ok(Arc::clone(slot.lock().await.get_or_insert(fresh)))
}

/// Classified Telegram lookup failure. The HTTP handler maps these to the
/// observable status codes (flood wait 503 + Retry-After, private 403,
/// not found 404, network/API 502).
#[cfg(feature = "telegram")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelegramLookupError {
    FloodWait { seconds: u64 },
    Forbidden(String),
    NotFound(String),
    Network(String),
    Api(String),
}

#[cfg(feature = "telegram")]
impl TelegramLookupError {
    pub fn message(&self) -> String {
        match self {
            Self::FloodWait { seconds } => {
                format!("Telegram flood wait: retry after {seconds} seconds")
            }
            Self::Forbidden(msg) => format!("Telegram access denied: {msg}"),
            Self::NotFound(msg) => format!("Telegram media not found: {msg}"),
            Self::Network(msg) => format!("Telegram network error: {msg}"),
            Self::Api(msg) => format!("Telegram API error: {msg}"),
        }
    }

    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::FloodWait { seconds } => Some(*seconds),
            _ => None,
        }
    }
}

/// Classify a Telegram RPC error by code/name/value.
#[cfg(feature = "telegram")]
pub fn classify_rpc_error(code: i32, name: &str, value: Option<u32>) -> TelegramLookupError {
    let upper = name.to_ascii_uppercase();
    if code == 420 || upper.contains("FLOOD") {
        return TelegramLookupError::FloodWait {
            seconds: value.unwrap_or(1) as u64,
        };
    }
    if code == 403
        || upper.contains("CHANNEL_PRIVATE")
        || upper.contains("CHAT_PRIVATE")
        || upper.contains("CHANNEL_FORBIDDEN")
        || upper.contains("USER_BANNED")
    {
        return TelegramLookupError::Forbidden(name.to_string());
    }
    let not_found = code == 404
        || upper.contains("MESSAGE_ID_INVALID")
        || upper.contains("MSG_ID_INVALID")
        || upper.contains("CHAT_ID_INVALID")
        || upper.contains("CHANNEL_INVALID")
        || upper.contains("PEER_ID_INVALID")
        || upper.contains("USERNAME_NOT_OCCUPIED")
        || upper.contains("USERNAME_INVALID");
    if not_found {
        return TelegramLookupError::NotFound(name.to_string());
    }
    TelegramLookupError::Api(format!("{name} (code {code})"))
}

#[cfg(feature = "telegram")]
pub fn classify_invocation_error(err: InvocationError) -> TelegramLookupError {
    match err {
        InvocationError::Rpc(rpc) => classify_rpc_error(rpc.code, &rpc.name, rpc.value),
        InvocationError::Dropped => {
            TelegramLookupError::Network("request cancelled or timed out".to_string())
        }
        InvocationError::Read(e) => TelegramLookupError::Network(e.to_string()),
    }
}

#[cfg(feature = "telegram")]
fn is_io_invocation(err: &InvocationError) -> bool {
    matches!(err, InvocationError::Read(_) | InvocationError::Dropped)
}

/// Run one grammers future with a timeout, mapping elapsed to `Dropped` so
/// callers treat it as a dead connection.
#[cfg(feature = "telegram")]
async fn with_telegram_timeout<F, T>(limit: Duration, fut: F) -> Result<T, InvocationError>
where
    F: std::future::Future<Output = Result<T, InvocationError>>,
{
    match tokio::time::timeout(limit, fut).await {
        Ok(result) => result,
        Err(_) => Err(InvocationError::Dropped),
    }
}

/// Convert a `-100…` supergroup/channel chat id to its bare channel id.
pub fn channel_id_from_negative_chat(id: i64) -> Option<i64> {
    if id >= 0 {
        return None;
    }
    let abs = id.checked_abs()?;
    if abs > 1_000_000_000_000 {
        Some(abs - 1_000_000_000_000)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Global singleton
// ---------------------------------------------------------------------------

/// Lazily-initialized Telegram client, protected by a Tokio `Mutex` so that
/// only one init attempt runs at a time.
static CLIENT: OnceLock<Arc<Mutex<Option<Arc<Client>>>>> = OnceLock::new();

#[cfg(feature = "telegram")]
fn client_mutex() -> Arc<Mutex<Option<Arc<Client>>>> {
    CLIENT.get_or_init(|| Arc::new(Mutex::new(None))).clone()
}

/// In-memory cache: channel_id (without the -100 prefix) → access_hash.
/// Populated lazily from `messages.GetDialogs` on first channel access.
#[cfg(feature = "telegram")]
static CHANNEL_CACHE: OnceLock<Arc<RwLock<HashMap<i64, i64>>>> = OnceLock::new();

#[cfg(feature = "telegram")]
fn channel_cache() -> Arc<RwLock<HashMap<i64, i64>>> {
    CHANNEL_CACHE
        .get_or_init(|| Arc::new(RwLock::new(HashMap::new())))
        .clone()
}

/// Scan the user's recent dialogs and populate the channel access_hash cache.
/// Returns the access_hash for `target_channel_id` if found, otherwise `None`.
#[cfg(feature = "telegram")]
async fn fetch_and_cache_channel_hashes(
    client: &Client,
    target_channel_id: i64,
) -> Result<Option<i64>, InvocationError> {
    let result = with_telegram_timeout(
        TELEGRAM_CALL_TIMEOUT,
        client.invoke(&tl::functions::messages::GetDialogs {
            exclude_pinned: false,
            folder_id: None,
            offset_date: 0,
            offset_id: 0,
            offset_peer: tl::enums::InputPeer::Empty,
            limit: 200,
            hash: 0,
        }),
    )
    .await?;

    let chats: &[tl::enums::Chat] = match &result {
        tl::enums::messages::Dialogs::Dialogs(d) => &d.chats,
        tl::enums::messages::Dialogs::Slice(d) => &d.chats,
        tl::enums::messages::Dialogs::NotModified(_) => return Ok(None),
    };

    let cache = channel_cache();
    let mut write = cache.write().await;
    let mut found = None;

    for chat in chats {
        if let tl::enums::Chat::Channel(ch) = chat {
            if let Some(hash) = ch.access_hash {
                write.insert(ch.id, hash);
                if ch.id == target_channel_id {
                    found = Some(hash);
                }
            }
        }
    }

    Ok(found)
}

/// Resolve the access_hash for a channel ID.
/// Checks the in-memory cache first; falls back to a dialog scan on cache miss.
#[cfg(feature = "telegram")]
async fn resolve_channel_access_hash(
    client: &Client,
    channel_id: i64,
) -> Result<Option<i64>, InvocationError> {
    // Fast path: cache hit
    {
        let cache = channel_cache();
        let read = cache.read().await;
        if let Some(&hash) = read.get(&channel_id) {
            return Ok(Some(hash));
        }
    }
    // Cache miss: scan dialogs and populate cache
    fetch_and_cache_channel_hashes(client, channel_id).await
}

// ---------------------------------------------------------------------------
// Session initialisation
// ---------------------------------------------------------------------------

/// Parse a Telethon `StringSession` string into `(dc_id, SocketAddr, auth_key_256)`.
///
/// Format: `'1'` + base64url( BE u8 dc_id | BE 4-byte IPv4 | BE u16 port | 256-byte auth_key )
#[cfg(feature = "telegram")]
pub fn parse_telethon_session(s: &str) -> Option<(i32, SocketAddr, [u8; 256])> {
    if !s.starts_with('1') {
        return None;
    }
    let b64 = &s[1..];
    let data = general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .or_else(|_| general_purpose::URL_SAFE.decode(b64))
        .ok()?;

    // Telethon StringSession layouts:
    //   IPv4: 1 (dc_id) + 4 (ip) + 2 (port) + 256 (auth_key) = 263
    //   IPv6: 1 (dc_id) + 16 (ip) + 2 (port) + 256 (auth_key) = 275
    match data.len() {
        263 => {
            let dc_id = data[0] as i32;
            if !is_valid_dc_id(dc_id) {
                return None;
            }
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            let mut auth_key = [0u8; 256];
            auth_key.copy_from_slice(&data[7..263]);
            let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
            Some((dc_id, addr, auth_key))
        }
        275 => {
            let dc_id = data[0] as i32;
            if !is_valid_dc_id(dc_id) {
                return None;
            }
            let ip_bytes: [u8; 16] = data[1..17].try_into().ok()?;
            let ip = Ipv6Addr::from(ip_bytes);
            let port = u16::from_be_bytes([data[17], data[18]]);
            let mut auth_key = [0u8; 256];
            auth_key.copy_from_slice(&data[19..275]);
            let addr = SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0));
            Some((dc_id, addr, auth_key))
        }
        _ => None,
    }
}

/// Create a grammers `Client` from a Telethon session string.
#[cfg(feature = "telegram")]
async fn init_client(cfg: &TelegramConfig) -> Result<Client, String> {
    let (dc_id, addr, auth_key) = parse_telethon_session(&cfg.session_string)
        .ok_or_else(|| "Invalid or unsupported session string format".to_string())?;

    info!("Initialising Telegram client (DC {}, {})", dc_id, addr);

    let session = Session::new();
    session.insert_dc(dc_id, addr, auth_key);

    // Tell grammers which DC to connect to initially. Without this it defaults
    // to DC 2 and generates a brand-new (unauthorised) auth key there. By
    // setting a placeholder user with the correct DC, grammers picks up the
    // Telethon auth key we just inserted and connects to the right DC.
    // The user_id value doesn't matter for file downloads; we use 0.
    session.set_user(0, dc_id, false);

    let connect = Client::connect(Config {
        session,
        api_id: cfg.api_id,
        api_hash: cfg.api_hash.clone(),
        params: client_params()?,
    });
    let client = tokio::time::timeout(TELEGRAM_CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| "Client::connect timed out".to_string())?
        .map_err(|e| format!("Client::connect failed: {}", e))?;

    info!("Telegram client connected.");
    Ok(client)
}

/// Return the shared `Arc<Client>`, initialising it on the first call.
#[cfg(feature = "telegram")]
pub async fn get_or_init_client(cfg: &TelegramConfig) -> Result<Arc<Client>, String> {
    get_or_connect(&client_mutex(), || init_client(cfg)).await
}

/// Drop the cached client so the next `get_or_init_client` call creates a fresh one.
///
/// Called after unrecoverable DC connection failures so that a new auth key
/// negotiation is forced on the next request.
#[cfg(feature = "telegram")]
pub async fn reset_client() {
    let mtx = client_mutex();
    let mut guard = mtx.lock().await;
    if guard.is_some() {
        warn!("Resetting Telegram client singleton due to unrecoverable DC connection failure");
        *guard = None;
    }
}

// ---------------------------------------------------------------------------
// File-reference refresh helpers
// ---------------------------------------------------------------------------

/// Resolve a chat_id string to a Telegram `InputPeer`.
///
/// Accepts:
/// - `"@username"` or `"username"` — resolved via `contacts.ResolveUsername`
/// - `"-100XXXXXXXXXX"` — supergroup / channel
/// - `"-XXXXXXX"` — legacy group chat
/// - Positive integer string — user ID
#[cfg(feature = "telegram")]
pub async fn resolve_peer_from_str(
    client: &Client,
    chat_id: &str,
) -> Result<Option<tl::enums::InputPeer>, InvocationError> {
    let stripped = chat_id.trim().trim_start_matches('@');

    // Try numeric parse first
    if let Ok(id) = stripped.parse::<i64>() {
        if id < 0 {
            if let Some(channel_id) = channel_id_from_negative_chat(id) {
                let access_hash = resolve_channel_access_hash(client, channel_id)
                    .await?
                    .unwrap_or(0);
                return Ok(Some(tl::enums::InputPeer::Channel(
                    tl::types::InputPeerChannel {
                        channel_id,
                        access_hash,
                    },
                )));
            }
            let Some(abs) = id.checked_abs() else {
                return Ok(None);
            };
            return Ok(Some(tl::enums::InputPeer::Chat(tl::types::InputPeerChat {
                chat_id: abs,
            })));
        }
        return Ok(Some(tl::enums::InputPeer::User(tl::types::InputPeerUser {
            user_id: id,
            access_hash: 0,
        })));
    }

    // Username resolution
    let result = with_telegram_timeout(
        TELEGRAM_CALL_TIMEOUT,
        client.invoke(&tl::functions::contacts::ResolveUsername {
            username: stripped.to_string(),
        }),
    )
    .await?;

    let tl::enums::contacts::ResolvedPeer::Peer(resolved) = result;

    let peer = match resolved.peer {
        tl::enums::Peer::User(p) => {
            let access_hash = resolved
                .users
                .iter()
                .find_map(|u| match u {
                    tl::enums::User::User(u) if u.id == p.user_id => u.access_hash,
                    _ => None,
                })
                .unwrap_or(0);
            tl::enums::InputPeer::User(tl::types::InputPeerUser {
                user_id: p.user_id,
                access_hash,
            })
        }
        tl::enums::Peer::Channel(p) => {
            let access_hash = resolved
                .chats
                .iter()
                .find_map(|c| match c {
                    tl::enums::Chat::Channel(c) if c.id == p.channel_id => c.access_hash,
                    _ => None,
                })
                .unwrap_or(0);
            tl::enums::InputPeer::Channel(tl::types::InputPeerChannel {
                channel_id: p.channel_id,
                access_hash,
            })
        }
        tl::enums::Peer::Chat(p) => {
            tl::enums::InputPeer::Chat(tl::types::InputPeerChat { chat_id: p.chat_id })
        }
    };
    Ok(Some(peer))
}

/// Fresh file location obtained from the user's own MTProto session.
/// All fields come from the same `Document` object so they're consistent.
#[cfg(feature = "telegram")]
pub struct FreshFileLocation {
    pub document_id: i64,
    pub access_hash: i64,
    pub file_reference: Vec<u8>,
    pub dc_id: i32,
    pub file_size: u64,
    pub mime_type: String,
    pub file_name: Option<String>,
    pub duration: Option<f64>,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

/// Build a `FreshFileLocation` from a TL `Document`, including filename and
/// video/audio duration metadata when present.
#[cfg(feature = "telegram")]
fn fresh_location_from_document(doc: &tl::types::Document) -> FreshFileLocation {
    let mut file_name = None;
    let mut duration = None;
    let mut width = None;
    let mut height = None;
    for attr in &doc.attributes {
        match attr {
            tl::enums::DocumentAttribute::Filename(f) => {
                file_name = Some(f.file_name.clone());
            }
            tl::enums::DocumentAttribute::Video(v) => {
                if v.duration.is_finite() && v.duration >= 0.0 {
                    duration = Some(v.duration);
                }
                if v.w > 0 {
                    width = Some(v.w as u32);
                }
                if v.h > 0 {
                    height = Some(v.h as u32);
                }
            }
            tl::enums::DocumentAttribute::Audio(a) => {
                if duration.is_none() && a.duration >= 0 {
                    duration = Some(a.duration as f64);
                }
            }
            _ => {}
        }
    }
    FreshFileLocation {
        document_id: doc.id,
        file_reference: doc.file_reference.clone(),
        access_hash: doc.access_hash,
        dc_id: doc.dc_id,
        file_size: doc.size.max(0) as u64,
        mime_type: doc.mime_type.clone(),
        file_name,
        duration,
        width,
        height,
    }
}

/// Extract a full `FreshFileLocation` for `document_id` from a `messages::Messages` result.
/// Returns ALL fields from the found document, not just file_reference, because:
/// - `access_hash` in a Bot API file_id is bot-session-specific (won't work for user MTProto)
/// - `dc_id` from the message document is authoritative
#[cfg(feature = "telegram")]
fn extract_doc_info_from_msgs(
    result: &tl::enums::messages::Messages,
    document_id: i64,
) -> Option<FreshFileLocation> {
    let messages: &[tl::enums::Message] = match result {
        tl::enums::messages::Messages::Messages(m) => &m.messages,
        tl::enums::messages::Messages::Slice(m) => &m.messages,
        tl::enums::messages::Messages::ChannelMessages(m) => &m.messages,
        tl::enums::messages::Messages::NotModified(_) => return None,
    };

    for msg in messages {
        if let tl::enums::Message::Message(m) = msg {
            if let Some(tl::enums::MessageMedia::Document(md)) = &m.media {
                if let Some(tl::enums::Document::Document(doc)) = &md.document {
                    if doc.id == document_id {
                        return Some(fresh_location_from_document(doc));
                    }
                }
            }
        }
    }
    None
}

/// Extract a `FreshFileLocation` for the first document found in a `messages::Messages` result.
/// Used when resolving by message_id (no document_id filter needed).
#[cfg(feature = "telegram")]
fn extract_file_location_from_msgs(
    result: &tl::enums::messages::Messages,
) -> Option<FreshFileLocation> {
    let messages: &[tl::enums::Message] = match result {
        tl::enums::messages::Messages::Messages(m) => &m.messages,
        tl::enums::messages::Messages::Slice(m) => &m.messages,
        tl::enums::messages::Messages::ChannelMessages(m) => &m.messages,
        tl::enums::messages::Messages::NotModified(_) => return None,
    };

    for msg in messages {
        if let tl::enums::Message::Message(m) = msg {
            if let Some(tl::enums::MessageMedia::Document(md)) = &m.media {
                if let Some(tl::enums::Document::Document(doc)) = &md.document {
                    return Some(fresh_location_from_document(doc));
                }
            }
        }
    }
    None
}

/// Obtain a fresh file location by fetching a specific message from Telegram.
///
/// Used when message_id is known — fetches the exact message and extracts
/// the first document from it.
#[cfg(feature = "telegram")]
pub async fn get_location_from_message_id(
    cfg: &TelegramConfig,
    chat_id: &str,
    message_id: i32,
) -> Result<Option<FreshFileLocation>, TelegramLookupError> {
    let loc = retry_once_on_io(
        || async {
            let client = connected_client(cfg).await?;
            Ok(lookup_location_once(&client, chat_id, message_id).await)
        },
        reset_client,
    )
    .await?;
    if let Some(ref l) = loc {
        info!(
            "Got fresh file location via GetMessages (message_id={}): doc_id={} dc={}",
            message_id, l.document_id, l.dc_id
        );
    } else {
        warn!(
            "No document found in message_id={} chat={}",
            message_id, chat_id
        );
    }
    Ok(loc)
}

#[cfg(feature = "telegram")]
async fn connected_client(cfg: &TelegramConfig) -> Result<Arc<Client>, TelegramLookupError> {
    get_or_init_client(cfg)
        .await
        .map_err(|e| TelegramLookupError::Network(format!("Telegram connect failed: {e}")))
}

#[cfg(feature = "telegram")]
async fn lookup_location_once(
    client: &Client,
    chat_id: &str,
    message_id: i32,
) -> Result<Option<FreshFileLocation>, InvocationError> {
    let Some(peer) = resolve_peer_from_str(client, chat_id).await? else {
        return Ok(None);
    };

    let input_msg = tl::enums::InputMessage::Id(tl::types::InputMessageId { id: message_id });

    let result = match &peer {
        tl::enums::InputPeer::Channel(ch) => {
            with_telegram_timeout(
                TELEGRAM_CALL_TIMEOUT,
                client.invoke(&tl::functions::channels::GetMessages {
                    channel: tl::enums::InputChannel::Channel(tl::types::InputChannel {
                        channel_id: ch.channel_id,
                        access_hash: ch.access_hash,
                    }),
                    id: vec![input_msg],
                }),
            )
            .await?
        }
        _ => {
            with_telegram_timeout(
                TELEGRAM_CALL_TIMEOUT,
                client.invoke(&tl::functions::messages::GetMessages {
                    id: vec![input_msg],
                }),
            )
            .await?
        }
    };

    Ok(extract_file_location_from_msgs(&result))
}

/// Obtain fresh document info (file_reference, access_hash, dc_id, etc.) by scanning chat history.
///
/// Strategy:
/// 1. If `message_id` is provided, try `messages.GetMessages` first (fast path).
/// 2. Fall back to scanning up to `scan_limit` messages via `messages.GetHistory`.
///
/// Returns `Ok(None)` only when Telegram responded but no matching document exists.
#[cfg(feature = "telegram")]
pub async fn get_fresh_document_info(
    cfg: &TelegramConfig,
    chat_id: &str,
    document_id: i64,
    message_id: Option<i32>,
    scan_limit: usize,
) -> Result<Option<FreshFileLocation>, TelegramLookupError> {
    retry_once_on_io(
        || async {
            let client = connected_client(cfg).await?;
            Ok(lookup_document_once(&client, chat_id, document_id, message_id, scan_limit).await)
        },
        reset_client,
    )
    .await
}

#[cfg(feature = "telegram")]
async fn lookup_document_once(
    client: &Client,
    chat_id: &str,
    document_id: i64,
    message_id: Option<i32>,
    scan_limit: usize,
) -> Result<Option<FreshFileLocation>, InvocationError> {
    let Some(peer) = resolve_peer_from_str(client, chat_id).await? else {
        return Ok(None);
    };

    // Fast path: direct lookup if we have the message_id (channel-aware)
    if let Some(mid) = message_id {
        let input_msg = tl::enums::InputMessage::Id(tl::types::InputMessageId { id: mid });
        let fast_result = match &peer {
            tl::enums::InputPeer::Channel(ch) => {
                with_telegram_timeout(
                    TELEGRAM_CALL_TIMEOUT,
                    client.invoke(&tl::functions::channels::GetMessages {
                        channel: tl::enums::InputChannel::Channel(tl::types::InputChannel {
                            channel_id: ch.channel_id,
                            access_hash: ch.access_hash,
                        }),
                        id: vec![input_msg],
                    }),
                )
                .await?
            }
            _ => {
                with_telegram_timeout(
                    TELEGRAM_CALL_TIMEOUT,
                    client.invoke(&tl::functions::messages::GetMessages {
                        id: vec![input_msg],
                    }),
                )
                .await?
            }
        };
        if let Some(info) = extract_doc_info_from_msgs(&fast_result, document_id) {
            info!(
                "Got fresh doc info via GetMessages (message_id={}): dc={}, doc_id={}",
                mid, info.dc_id, info.document_id,
            );
            return Ok(Some(info));
        }
    }

    // Scan history in batches of 100
    let batch = 100i32;
    let max_batches = scan_limit.div_ceil(100);
    let mut offset_id = 0i32;

    'outer: for batch_idx in 0..max_batches {
        let result = with_telegram_timeout(
            TELEGRAM_CALL_TIMEOUT,
            client.invoke(&tl::functions::messages::GetHistory {
                peer: peer.clone(),
                offset_id,
                offset_date: 0,
                add_offset: 0,
                limit: batch,
                max_id: 0,
                min_id: 0,
                hash: 0,
            }),
        )
        .await?;

        if let Some(info) = extract_doc_info_from_msgs(&result, document_id) {
            info!(
                "Got fresh doc info via history scan (batch {}): dc={}, access_hash={}, doc_id={}",
                batch_idx, info.dc_id, info.access_hash, info.document_id,
            );
            return Ok(Some(info));
        }

        // Determine offset for next page
        let messages: &[tl::enums::Message] = match &result {
            tl::enums::messages::Messages::Messages(m) => &m.messages,
            tl::enums::messages::Messages::Slice(m) => &m.messages,
            tl::enums::messages::Messages::ChannelMessages(m) => &m.messages,
            tl::enums::messages::Messages::NotModified(_) => break 'outer,
        };

        if messages.len() < batch as usize {
            break 'outer; // no more messages
        }

        // offset_id = smallest message id in this batch
        offset_id = messages
            .iter()
            .filter_map(|m| match m {
                tl::enums::Message::Message(m) => Some(m.id),
                _ => None,
            })
            .min()
            .unwrap_or(0);

        if offset_id == 0 {
            break 'outer;
        }
    }

    warn!(
        "document_id {} not found in {} messages of chat {}",
        document_id, scan_limit, chat_id
    );
    Ok(None)
}

// ---------------------------------------------------------------------------
// Streaming helpers
// ---------------------------------------------------------------------------

/// Minimum chunk alignment required by `upload.GetFile` (4 KiB).
#[cfg(feature = "telegram")]
const MIN_CHUNK: i32 = 4 * 1024;
/// Maximum chunk size accepted by `upload.GetFile` (512 KiB).
#[cfg(feature = "telegram")]
const MAX_CHUNK: i32 = 512 * 1024;

/// Round `n` up to the nearest multiple of `align`.
#[cfg(feature = "telegram")]
fn align_up(n: i32, align: i32) -> i32 {
    ((n + align - 1) / align) * align
}

/// Fetch a single aligned chunk from Telegram, with in-place reconnect on IO failures.
///
/// Returns `Ok(None)` on clean EOF (empty bytes from server).
#[cfg(feature = "telegram")]
async fn fetch_chunk(
    client: &mut Arc<Client>,
    cfg: &crate::config::TelegramConfig,
    location: &tl::enums::InputFileLocation,
    dc_id: i32,
    home_dc_id: i32,
    chunk_offset: u64,
    budget: &mut ReconnectBudget,
) -> Result<Option<Vec<u8>>, AppError> {
    let mut flood_waits = 0u32;

    loop {
        debug!(
            "tg fetch: dc={} offset={} limit={}",
            dc_id, chunk_offset, MAX_CHUNK
        );

        let request = tl::functions::upload::GetFile {
            precise: false,
            cdn_supported: false,
            location: location.clone(),
            offset: chunk_offset as i64,
            limit: MAX_CHUNK,
        };

        // When the file is on the home DC, invoke directly — auth.exportAuthorization
        // to the same DC is rejected by Telegram with DC_ID_INVALID.
        // For foreign DCs, invoke_in_dc handles auth export automatically.
        // Guard the DC id before grammers indexes its fixed DC address table.
        let r = if !is_valid_dc_id(dc_id) {
            Err(grammers_client::InvocationError::Rpc(
                tl::types::RpcError {
                    error_code: 400,
                    error_message: "DC_ID_INVALID".to_string(),
                }
                .into(),
            ))
        } else if dc_id == home_dc_id {
            match with_telegram_timeout(TELEGRAM_STREAM_CALL_TIMEOUT, client.invoke(&request)).await
            {
                Err(grammers_client::InvocationError::Read(_)) => {
                    Err(grammers_client::InvocationError::Dropped)
                }
                other => other,
            }
        } else {
            match with_telegram_timeout(
                TELEGRAM_STREAM_CALL_TIMEOUT,
                client.invoke_in_dc(&request, dc_id),
            )
            .await
            {
                Err(grammers_client::InvocationError::Read(_)) => {
                    Err(grammers_client::InvocationError::Dropped)
                }
                other => other,
            }
        };

        if let Some(delay) = r.as_ref().err().and_then(stream_flood_delay) {
            if flood_waits < 3 {
                flood_waits += 1;
                tokio::time::sleep(delay).await;
                continue;
            }
        }

        let is_io_err = matches!(
            &r,
            Err(grammers_client::InvocationError::Read(_))
                | Err(grammers_client::InvocationError::Dropped)
        );

        if is_io_err {
            if !budget.take() {
                return Err(AppError::Telegram(format!(
                    "Too many DC reconnects ({}) at offset {}",
                    ReconnectBudget::MAX,
                    chunk_offset
                )));
            }
            warn!(
                "Telegram DC{} IO disconnect at offset {}; reconnecting ({}/{})",
                dc_id,
                chunk_offset,
                budget.0,
                ReconnectBudget::MAX
            );
            reset_client().await;
            tokio::time::sleep(tokio::time::Duration::from_millis(1500)).await;
            *client = get_or_init_client(cfg)
                .await
                .map_err(|e| AppError::Telegram(format!("Reconnect failed: {}", e)))?;
            info!(
                "Telegram reconnected (dc{}); retrying offset {}",
                dc_id, chunk_offset
            );
            continue; // retry same chunk with fresh client
        }

        return match r {
            Ok(tl::enums::upload::File::File(f)) => {
                debug!(
                    "tg fetch: dc={} offset={} got {} bytes",
                    dc_id,
                    chunk_offset,
                    f.bytes.len()
                );
                if f.bytes.is_empty() {
                    Ok(None)
                } else {
                    // Progress: a successful chunk resets the reconnect budget.
                    budget.progress();
                    Ok(Some(f.bytes))
                }
            }
            Ok(tl::enums::upload::File::CdnRedirect(_)) => {
                Err(AppError::Telegram("CDN redirect not supported".into()))
            }
            Err(e) => Err(AppError::Telegram(e.to_string())),
        };
    }
}

/// Stream bytes `[start, end]` (both inclusive) from a Telegram document.
///
/// Sequential fetch using aligned MAX_CHUNK requests.
/// ECONNABORTED / "read 0 bytes" (common on Android): the broken client is
/// replaced in-place via `fetch_chunk` and the same chunk is retried — the
/// HTTP body keeps flowing without the player seeing a failure or having to
/// restart from scratch.
#[cfg(feature = "telegram")]
pub async fn stream_document_range(
    client: Arc<Client>,
    cfg: crate::config::TelegramConfig,
    location: tl::enums::InputFileLocation,
    dc_id: i32,
    start: u64,
    end: u64,
) -> impl Stream<Item = Result<Bytes, AppError>> {
    let aligned_start = (start / MAX_CHUNK as u64) * MAX_CHUNK as u64;
    let home_dc_id = parse_telethon_session(&cfg.session_string)
        .map(|(id, _, _)| id)
        .unwrap_or(-1);
    debug!(
        "tg stream: start={} end={} total={} aligned_start={} dc={} home_dc={}",
        start,
        end,
        end - start + 1,
        aligned_start,
        dc_id,
        home_dc_id,
    );

    stream! {
        let mut current_client = client;
        let mut chunk_offset = aligned_start;
        let mut bytes_emitted: u64 = 0;
        let total_needed = end - start + 1;
        let mut budget = ReconnectBudget::default();

        loop {
            if bytes_emitted >= total_needed {
                debug!("tg stream: done, emitted={} needed={}", bytes_emitted, total_needed);
                break;
            }

            match fetch_chunk(&mut current_client, &cfg, &location, dc_id, home_dc_id, chunk_offset, &mut budget).await {
                Err(e) => {
                    warn!("Telegram fetch error at offset {}: {}", chunk_offset, e);
                    yield Err(e);
                    break;
                }
                Ok(None) => {
                    debug!("tg stream: EOF at offset={} emitted={}", chunk_offset, bytes_emitted);
                    break;
                }
                Ok(Some(raw_bytes)) => {
                    let chunk_len = raw_bytes.len() as u64;
                    let eof = (chunk_len as i32) < MAX_CHUNK;

                    let chunk_file_start = chunk_offset;
                    let chunk_file_end   = chunk_offset + chunk_len - 1;

                    let slice_start = start.max(chunk_file_start);
                    let slice_end   = end.min(chunk_file_end);

                    if slice_start <= slice_end {
                        let from = (slice_start - chunk_file_start) as usize;
                        let to   = (slice_end   - chunk_file_start + 1) as usize;
                        let payload = Bytes::copy_from_slice(&raw_bytes[from..to]);
                        bytes_emitted += payload.len() as u64;
                        debug!("tg stream: yield {} bytes (offset={} slice={}..{} emitted={})",
                            payload.len(), chunk_offset, slice_start, slice_end, bytes_emitted);
                        yield Ok(payload);
                    } else {
                        debug!("tg stream: skip chunk offset={} (no overlap with {}-{})", chunk_offset, start, end);
                    }

                    chunk_offset += chunk_len;

                    if eof || chunk_offset > end {
                        break;
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Legacy session-manager struct (kept for /status handler)
// ---------------------------------------------------------------------------

pub struct TelegramSessionManager {
    pub session_file: String,
    pub is_connected: bool,
}

impl TelegramSessionManager {
    pub fn new(session_file: impl Into<String>) -> Self {
        Self {
            session_file: session_file.into(),
            is_connected: false,
        }
    }

    pub fn is_authorized(&self) -> bool {
        // Check if the global client is initialised
        CLIENT
            .get()
            .and_then(|m| m.try_lock().ok())
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// True when the supplied config has telegram.api_id / api_hash /
    /// session_string filled in (the three fields required before the
    /// manager will ever attempt to connect).  Used by the /status handler
    /// to distinguish "disabled" (never configured) from "not_connected"
    /// (configured but hasn't been asked to connect yet / auth invalid).
    pub fn is_configured(cfg: &crate::config::TelegramConfig) -> bool {
        cfg.api_id > 0 && !cfg.api_hash.is_empty() && !cfg.session_string.is_empty()
    }
}

static MANAGER: OnceLock<Arc<tokio::sync::RwLock<TelegramSessionManager>>> = OnceLock::new();

pub fn get_manager() -> Arc<tokio::sync::RwLock<TelegramSessionManager>> {
    MANAGER
        .get_or_init(|| {
            Arc::new(tokio::sync::RwLock::new(TelegramSessionManager::new(
                "telegram.session",
            )))
        })
        .clone()
}

#[cfg(all(test, feature = "telegram"))]
mod tests {
    use super::*;

    fn session_with_dc(dc_id: u8) -> String {
        let mut data = vec![0u8; 263];
        data[0] = dc_id;
        data[1] = 149;
        data[2] = 154;
        data[3] = 175;
        data[4] = 53;
        data[5] = 0x01;
        data[6] = 0xBB;
        data[7] = 0x42;
        format!("1{}", general_purpose::URL_SAFE_NO_PAD.encode(&data))
    }

    #[test]
    fn test_parse_telethon_session_dc_id_bounds() {
        for dc in 1u8..=5 {
            let parsed =
                parse_telethon_session(&session_with_dc(dc)).expect("valid dc should parse");
            assert_eq!(parsed.0, dc as i32);
        }
        // Telethon stores dc_id in one unsigned byte; 255 is the closest
        // representable value to -1 and must also be rejected.
        for dc in [0u8, 6, 99, 255] {
            assert!(
                parse_telethon_session(&session_with_dc(dc)).is_none(),
                "dc {} must be rejected",
                dc
            );
        }
    }

    #[test]
    fn test_parse_telethon_session_ipv6_and_odd_lengths() {
        let mut data = vec![0u8; 275];
        data[0] = 2;
        let ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).octets();
        data[1..17].copy_from_slice(&ip);
        data[17] = 0x01;
        data[18] = 0xbb;
        data[19] = 0x42;
        let s = format!("1{}", general_purpose::URL_SAFE_NO_PAD.encode(&data));
        let (dc, addr, key) = parse_telethon_session(&s).expect("ipv6 session should parse");
        assert_eq!(dc, 2);
        assert_eq!(addr.port(), 443);
        assert!(addr.is_ipv6(), "must not misread IPv6 as IPv4");
        assert_eq!(key[0], 0x42);

        for bad_len in [262usize, 264, 274, 276] {
            let mut bad = vec![0u8; bad_len];
            bad[0] = 2;
            let s = format!("1{}", general_purpose::URL_SAFE_NO_PAD.encode(&bad));
            assert!(parse_telethon_session(&s).is_none(), "len {bad_len}");
        }
    }

    #[test]
    fn test_private_channel_id_mapping() {
        assert_eq!(
            channel_id_from_negative_chat(-1001234567890),
            Some(1234567890)
        );
        assert_eq!(channel_id_from_negative_chat(-1000000000001), Some(1));
        assert_eq!(channel_id_from_negative_chat(-1234567890), None);
        assert_eq!(channel_id_from_negative_chat(1234567890), None);
        assert_eq!(channel_id_from_negative_chat(i64::MIN), None);
    }

    #[test]
    fn test_classify_rpc_errors() {
        assert_eq!(
            classify_rpc_error(420, "FLOOD_WAIT", Some(31)),
            TelegramLookupError::FloodWait { seconds: 31 }
        );
        assert_eq!(
            classify_rpc_error(400, "FLOOD_PREMIUM_WAIT", Some(5)),
            TelegramLookupError::FloodWait { seconds: 5 }
        );
        assert!(matches!(
            classify_rpc_error(403, "CHANNEL_PRIVATE", None),
            TelegramLookupError::Forbidden(_)
        ));
        assert!(matches!(
            classify_rpc_error(400, "MESSAGE_ID_INVALID", None),
            TelegramLookupError::NotFound(_)
        ));
        assert!(matches!(
            classify_rpc_error(400, "CHAT_ID_INVALID", None),
            TelegramLookupError::NotFound(_)
        ));
        assert!(matches!(
            classify_rpc_error(500, "INTERNAL", None),
            TelegramLookupError::Api(_)
        ));

        let dropped = classify_invocation_error(grammers_client::InvocationError::Dropped);
        assert!(matches!(dropped, TelegramLookupError::Network(_)));
        let io = classify_invocation_error(grammers_client::InvocationError::Read(
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "dead").into(),
        ));
        assert!(matches!(io, TelegramLookupError::Network(_)));
        let flood = classify_invocation_error(invocation_from_rpc(420, "FLOOD_WAIT_9"));
        assert_eq!(flood, TelegramLookupError::FloodWait { seconds: 9 });
        let private = classify_invocation_error(invocation_from_rpc(403, "CHANNEL_PRIVATE"));
        assert!(matches!(private, TelegramLookupError::Forbidden(_)));
    }

    fn invocation_from_rpc(code: i32, message: &str) -> grammers_client::InvocationError {
        grammers_client::InvocationError::Rpc(
            tl::types::RpcError {
                error_code: code,
                error_message: message.to_string(),
            }
            .into(),
        )
    }

    #[test]
    fn test_flood_waits_are_not_slept_inside_grammers() {
        assert_eq!(client_params().map(|p| p.flood_sleep_threshold), Ok(0));
        assert_eq!(
            stream_flood_delay(&invocation_from_rpc(420, "FLOOD_WAIT_9")),
            Some(Duration::from_secs(9))
        );
        assert_eq!(
            stream_flood_delay(&invocation_from_rpc(420, "FLOOD_WAIT_600")),
            None
        );
    }

    #[test]
    fn test_warp_without_a_proxy_is_refused() {
        assert!(require_proxy_under_warp(true, None).is_err());
        let url = Some("socks5://127.0.0.1:1".to_string());
        assert_eq!(require_proxy_under_warp(true, url.clone()), Ok(url));
        assert_eq!(require_proxy_under_warp(false, None), Ok(None));
    }

    #[test]
    fn test_reconnect_budget_resets_after_progress() {
        let mut budget = ReconnectBudget::default();
        for _ in 0..ReconnectBudget::MAX {
            assert!(budget.take());
        }
        assert!(!budget.take());
        budget.progress();
        assert!(budget.take());
    }

    #[tokio::test]
    async fn test_lookup_resets_and_retries_once_on_dead_connection() {
        use std::cell::Cell;
        let (calls, resets) = (Cell::new(0), Cell::new(0));
        let ok = retry_once_on_io(
            || {
                calls.set(calls.get() + 1);
                let first = calls.get() == 1;
                async move {
                    Ok(if first {
                        Err(InvocationError::Dropped)
                    } else {
                        Ok(7)
                    })
                }
            },
            || async { resets.set(resets.get() + 1) },
        )
        .await;
        assert_eq!((ok, calls.get(), resets.get()), (Ok(7), 2, 1));

        calls.set(0);
        let dead: Result<u8, _> = retry_once_on_io(
            || {
                calls.set(calls.get() + 1);
                async { Ok(Err(InvocationError::Dropped)) }
            },
            || async {},
        )
        .await;
        assert!(matches!(dead, Err(TelegramLookupError::Network(_))));
        assert_eq!(calls.get(), 2);
    }

    #[tokio::test]
    async fn test_connect_does_not_hold_the_shared_lock() {
        let slot: Arc<Mutex<Option<Arc<u8>>>> = Arc::default();
        let (release, gate) = tokio::sync::oneshot::channel::<()>();
        let slot2 = Arc::clone(&slot);
        let task = tokio::spawn(async move {
            get_or_connect(&slot2, || async {
                let _ = gate.await;
                Ok(1u8)
            })
            .await
        });
        tokio::task::yield_now().await;
        assert!(slot.try_lock().is_ok(), "lock held while dialing");
        let _ = release.send(());
        assert_eq!(task.await.ok().and_then(Result::ok).as_deref(), Some(&1));
    }

    #[tokio::test]
    async fn test_telegram_call_timeout_fires() {
        let fut = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok::<_, InvocationError>(1u8)
        };
        let r = with_telegram_timeout(Duration::from_millis(20), fut).await;
        assert!(matches!(r, Err(InvocationError::Dropped)));
    }
}
