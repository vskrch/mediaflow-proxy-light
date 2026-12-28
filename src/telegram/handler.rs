//! Telegram MTProto proxy route handlers.
//!
//! Routes (registered under `/proxy/telegram`):
//! - `GET  /proxy/telegram/stream`             — stream Telegram media by file_id
//! - `HEAD /proxy/telegram/stream`             — same, no body
//! - `GET  /proxy/telegram/stream/{filename}`  — same, cosmetic filename variant
//! - `HEAD /proxy/telegram/stream/{filename}`  — same, no body
//! - `GET  /proxy/telegram/info`               — get metadata
//! - `GET  /proxy/telegram/status`             — session status

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use actix_web::{
    body::SizedStream,
    http::StatusCode,
    web::{self, Bytes},
    HttpRequest, HttpResponse, ResponseError,
};
use futures::stream;
use futures::StreamExt;

use crate::{
    config::{Config, TelegramConfig},
    error::{AppError, AppResult},
    metrics::AppMetrics,
    telegram::{
        media_ref::{
            decode_file_id, parse_telegram_url, DecodedFileId, TelegramChat, TelegramMediaRef,
        },
        session::{
            get_fresh_document_info, get_location_from_message_id, get_manager, get_or_init_client,
            FreshFileLocation, TelegramLookupError,
        },
    },
};

// ---------------------------------------------------------------------------
// Query parsing / reference resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub(crate) struct TelegramRefParams {
    pub url: Option<String>,
    pub chat_id: Option<String>,
    pub message_id: Option<i32>,
    pub document_id: Option<i64>,
    pub file_id: Option<String>,
    pub file_size: Option<u64>,
    pub filename: Option<String>,
}

impl TelegramRefParams {
    fn from_query(query: &HashMap<String, String>) -> Self {
        Self {
            url: query.get("d").or_else(|| query.get("url")).cloned(),
            chat_id: query.get("chat_id").cloned(),
            message_id: query.get("message_id").and_then(|v| v.parse().ok()),
            document_id: query.get("document_id").and_then(|v| v.parse().ok()),
            file_id: query.get("file_id").cloned(),
            file_size: query.get("file_size").and_then(|v| v.parse().ok()),
            filename: query.get("filename").cloned(),
        }
    }
}

/// Turn a parsed `TelegramChat` into the `chat_id` string understood by the
/// peer resolver (`-100…` for private channels, username for public ones).
pub(crate) fn chat_id_string(chat: &TelegramChat) -> AppResult<String> {
    Ok(match chat {
        // The -100 prefix is an offset of 10^12, not text: ids shorter than
        // ten digits would otherwise read as a legacy group.
        TelegramChat::Id(id) if *id > 0 => 1_000_000_000_000_i64
            .checked_add(*id)
            .map(|marked| (-marked).to_string())
            .ok_or_else(|| AppError::BadRequest("Telegram chat id out of range".into()))?,
        TelegramChat::Id(id) => id.to_string(),
        TelegramChat::Username(u) => u.clone(),
    })
}

/// Apply a `d`/`url` t.me reference to the query parameters, keeping explicit
/// query params as the higher priority when both are present.
pub(crate) fn apply_url_reference(params: &mut TelegramRefParams) -> AppResult<()> {
    let Some(url) = params.url.clone() else {
        return Ok(());
    };
    match parse_telegram_url(&url) {
        Some(TelegramMediaRef::Message { chat, message_id }) => {
            if params.chat_id.is_none() {
                params.chat_id = Some(chat_id_string(&chat)?);
            }
            if params.message_id.is_none() {
                let id = i32::try_from(message_id)
                    .map_err(|_| AppError::BadRequest("Telegram message id out of range".into()))?;
                params.message_id = Some(id);
            }
            Ok(())
        }
        Some(TelegramMediaRef::FileId(fid)) => {
            if params.file_id.is_none() {
                params.file_id = Some(fid);
            }
            Ok(())
        }
        None => Err(AppError::BadRequest("Cannot parse Telegram URL".into())),
    }
}

enum ResolvedMedia {
    Fresh(FreshFileLocation),
    FileIdDirect {
        decoded: DecodedFileId,
        file_size: Option<u64>,
    },
}

enum ResolveFailure {
    BadRequest(String),
    Lookup(TelegramLookupError),
}

impl ResolveFailure {
    fn into_response(self) -> HttpResponse {
        match self {
            Self::BadRequest(msg) => AppError::BadRequest(msg).error_response(),
            Self::Lookup(err) => lookup_error_response(&err),
        }
    }
}

fn lookup_error_response(err: &TelegramLookupError) -> HttpResponse {
    let status = match err {
        TelegramLookupError::FloodWait { .. } => StatusCode::SERVICE_UNAVAILABLE,
        TelegramLookupError::Forbidden(_) => StatusCode::FORBIDDEN,
        TelegramLookupError::NotFound(_) => StatusCode::NOT_FOUND,
        TelegramLookupError::Network(_) | TelegramLookupError::Api(_) => StatusCode::BAD_GATEWAY,
    };
    let mut response = HttpResponse::build(status);
    if let Some(secs) = err.retry_after() {
        response.insert_header(("retry-after", secs.to_string()));
    }
    response.json(serde_json::json!({ "error": err.message() }))
}

/// Resolve all documented reference forms to a fresh file location (or a
/// directly decoded Bot API file id).
async fn resolve_media(
    cfg: &TelegramConfig,
    params: &TelegramRefParams,
    require_file_size_for_file_id: bool,
) -> Result<ResolvedMedia, ResolveFailure> {
    if let (Some(chat_id), Some(msg_id)) = (&params.chat_id, params.message_id) {
        let loc = get_location_from_message_id(cfg, chat_id, msg_id)
            .await
            .map_err(ResolveFailure::Lookup)?;
        return match loc {
            Some(loc) => Ok(ResolvedMedia::Fresh(loc)),
            None => Err(ResolveFailure::Lookup(TelegramLookupError::NotFound(
                format!("No document found in message_id={msg_id} chat={chat_id}"),
            ))),
        };
    }

    if let (Some(chat_id), Some(doc_id)) = (&params.chat_id, params.document_id) {
        let loc = get_fresh_document_info(cfg, chat_id, doc_id, None, 200)
            .await
            .map_err(ResolveFailure::Lookup)?;
        return match loc {
            Some(loc) => Ok(ResolvedMedia::Fresh(loc)),
            None => Err(ResolveFailure::Lookup(TelegramLookupError::NotFound(
                format!("document_id={doc_id} not found in chat={chat_id}"),
            ))),
        };
    }

    if let (Some(chat_id), Some(fid)) = (&params.chat_id, &params.file_id) {
        let decoded = decode_file_id(fid)
            .ok_or_else(|| ResolveFailure::BadRequest("Cannot decode file_id".into()))?;
        let loc = get_fresh_document_info(cfg, chat_id, decoded.id, None, 200)
            .await
            .map_err(ResolveFailure::Lookup)?;
        if let Some(loc) = loc {
            return Ok(ResolvedMedia::Fresh(loc));
        }
        let fs = match params.file_size {
            Some(fs) if fs > 0 => Some(fs),
            None if !require_file_size_for_file_id => None,
            _ => {
                return Err(ResolveFailure::BadRequest(
                    "document not found in chat history and file_size not provided \
                     for file_id fallback"
                        .into(),
                ))
            }
        };
        tracing::warn!(
            "Could not find document_id={} in chat history; falling back to file_id embedded values",
            decoded.id
        );
        return Ok(ResolvedMedia::FileIdDirect {
            decoded,
            file_size: fs,
        });
    }

    if let Some(fid) = &params.file_id {
        let decoded = decode_file_id(fid)
            .ok_or_else(|| ResolveFailure::BadRequest("Cannot decode file_id".into()))?;
        if require_file_size_for_file_id {
            match params.file_size {
                Some(fs) if fs > 0 => {}
                Some(_) => return Err(ResolveFailure::BadRequest("file_size must be > 0".into())),
                None => {
                    return Err(ResolveFailure::BadRequest(
                        "file_size is required when using file_id without chat_id".into(),
                    ))
                }
            }
        } else if params.file_size == Some(0) {
            return Err(ResolveFailure::BadRequest("file_size must be > 0".into()));
        }
        return Ok(ResolvedMedia::FileIdDirect {
            decoded,
            file_size: params.file_size,
        });
    }

    Err(ResolveFailure::BadRequest(
        "No resolvable parameters provided. Supported modes: \
         (1) d/url=<t.me URL>, \
         (2) chat_id + message_id, \
         (3) chat_id + document_id, \
         (4) chat_id + file_id, \
         (5) file_id + file_size"
            .into(),
    ))
}

// ---------------------------------------------------------------------------
// Stream handler (GET + HEAD)
// ---------------------------------------------------------------------------

/// Stream or probe a Telegram document.
pub async fn telegram_stream_handler(
    req: HttpRequest,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics.telegram_requests.fetch_add(1, Ordering::Relaxed);
    let is_head = req.method() == actix_web::http::Method::HEAD;

    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();
    let mut params = TelegramRefParams::from_query(&query);
    apply_url_reference(&mut params)?;

    let tg_cfg = &config.telegram;
    if tg_cfg.api_id == 0 || tg_cfg.api_hash.is_empty() || tg_cfg.session_string.is_empty() {
        return Err(AppError::Telegram(
            "Telegram not configured. Set APP__TELEGRAM__API_ID, \
             APP__TELEGRAM__API_HASH and APP__TELEGRAM__SESSION_STRING."
                .into(),
        ));
    }

    use crate::proxy::stream::ResponseStream;
    use crate::telegram::session::stream_document_range;
    use grammers_tl_types as tl;

    let resolved = match resolve_media(tg_cfg, &params, true).await {
        Ok(resolved) => resolved,
        Err(failure) => return Ok(failure.into_response()),
    };

    let (doc_id, access_hash, file_reference, dc_id, file_size, mime_opt, fname_opt) =
        match resolved {
            ResolvedMedia::Fresh(loc) => (
                loc.document_id,
                loc.access_hash,
                loc.file_reference,
                loc.dc_id,
                loc.file_size,
                Some(loc.mime_type),
                loc.file_name,
            ),
            ResolvedMedia::FileIdDirect { decoded, file_size } => (
                decoded.id,
                decoded.access_hash,
                decoded.file_reference,
                decoded.dc_id,
                file_size.unwrap_or(0),
                None,
                None,
            ),
        };

    let client = get_or_init_client(tg_cfg)
        .await
        .map_err(|e| AppError::Telegram(format!("Telegram connect failed: {}", e)))?;

    let location = tl::enums::InputFileLocation::InputDocumentFileLocation(
        tl::types::InputDocumentFileLocation {
            id: doc_id,
            access_hash,
            file_reference,
            thumb_size: String::new(),
        },
    );

    let path_filename = req.match_info().get("filename").unwrap_or("stream.mkv");
    let effective_filename = fname_opt
        .as_deref()
        .or(params.filename.as_deref())
        .unwrap_or(path_filename);
    let mime = mime_opt.unwrap_or_else(|| {
        mime_guess::from_path(effective_filename)
            .first_or_octet_stream()
            .to_string()
    });

    let range_header = req
        .headers()
        .get("range")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    match parse_range(range_header.as_deref(), file_size) {
        RangeParse::Unsatisfiable => Ok(HttpResponse::build(StatusCode::RANGE_NOT_SATISFIABLE)
            .insert_header(("content-range", format!("bytes */{file_size}")))
            .insert_header(("accept-ranges", "bytes"))
            .insert_header(("content-length", "0"))
            .finish()),
        RangeParse::Full => {
            let content_length = file_size;
            let mut response = HttpResponse::Ok();
            response.insert_header(("content-type", mime.as_str()));
            response.insert_header(("accept-ranges", "bytes"));
            response.insert_header(("content-length", content_length.to_string()));

            if file_size == 0 || is_head {
                let empty = Box::pin(stream::empty::<Result<Bytes, std::io::Error>>());
                return Ok(response
                    .no_chunking(content_length)
                    .body(SizedStream::new(content_length, empty)));
            }

            let end = file_size - 1;
            let byte_stream =
                stream_document_range(client, tg_cfg.clone(), location, dc_id, 0, end).await;
            let metrics_clone = Arc::clone(&metrics);
            let byte_stream = byte_stream.map(move |chunk| {
                if let Ok(ref b) = chunk {
                    metrics_clone.add_bytes_out(b.len() as u64);
                }
                chunk
            });
            let response_stream = ResponseStream::new(byte_stream);
            Ok(response
                .no_chunking(content_length)
                .body(SizedStream::new(content_length, response_stream)))
        }
        RangeParse::Partial { start, end } => {
            let content_length = end - start + 1;
            let mut response = HttpResponse::build(StatusCode::PARTIAL_CONTENT);
            response.insert_header(("content-type", mime.as_str()));
            response.insert_header(("accept-ranges", "bytes"));
            response.insert_header(("content-length", content_length.to_string()));
            response.insert_header((
                "content-range",
                format!("bytes {}-{}/{}", start, end, file_size),
            ));

            if is_head {
                let empty = Box::pin(stream::empty::<Result<Bytes, std::io::Error>>());
                return Ok(response
                    .no_chunking(content_length)
                    .body(SizedStream::new(content_length, empty)));
            }

            let byte_stream =
                stream_document_range(client, tg_cfg.clone(), location, dc_id, start, end).await;
            let metrics_clone = Arc::clone(&metrics);
            let byte_stream = byte_stream.map(move |chunk| {
                if let Ok(ref b) = chunk {
                    metrics_clone.add_bytes_out(b.len() as u64);
                }
                chunk
            });
            let response_stream = ResponseStream::new(byte_stream);
            Ok(response
                .no_chunking(content_length)
                .body(SizedStream::new(content_length, response_stream)))
        }
    }
}

// ---------------------------------------------------------------------------
// Info handler
// ---------------------------------------------------------------------------

pub(crate) fn duration_to_json(duration: Option<f64>) -> serde_json::Value {
    match duration {
        Some(d) if d.is_finite() && d.fract() == 0.0 => serde_json::json!(d as u64),
        Some(d) if d.is_finite() => serde_json::json!(d),
        _ => serde_json::Value::Null,
    }
}

fn info_json_from_location(loc: &FreshFileLocation) -> serde_json::Value {
    serde_json::json!({
        "file_size": loc.file_size,
        "mime_type": loc.mime_type,
        "file_name": loc.file_name,
        "duration": duration_to_json(loc.duration),
        "width": loc.width,
        "height": loc.height,
        "dc_id": loc.dc_id,
    })
}

fn info_json_from_direct(
    decoded: &DecodedFileId,
    file_size: Option<u64>,
    filename: Option<&str>,
) -> serde_json::Value {
    let mime = filename
        .map(|f| mime_guess::from_path(f).first_or_octet_stream().to_string())
        .unwrap_or_else(|| "application/octet-stream".to_string());
    serde_json::json!({
        "file_size": file_size,
        "mime_type": mime,
        "file_name": filename,
        "duration": serde_json::Value::Null,
        "dc_id": decoded.dc_id,
    })
}

pub async fn telegram_info_handler(
    req: HttpRequest,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();
    let mut params = TelegramRefParams::from_query(&query);
    apply_url_reference(&mut params)?;

    let tg_cfg = &config.telegram;
    if tg_cfg.api_id == 0 || tg_cfg.api_hash.is_empty() || tg_cfg.session_string.is_empty() {
        return Err(AppError::Telegram(
            "Telegram not configured. Set APP__TELEGRAM__API_ID, \
             APP__TELEGRAM__API_HASH and APP__TELEGRAM__SESSION_STRING."
                .into(),
        ));
    }

    let resolved = match resolve_media(tg_cfg, &params, false).await {
        Ok(resolved) => resolved,
        Err(failure) => return Ok(failure.into_response()),
    };

    let body = match resolved {
        ResolvedMedia::Fresh(loc) => info_json_from_location(&loc),
        ResolvedMedia::FileIdDirect { decoded, file_size } => {
            info_json_from_direct(&decoded, file_size, params.filename.as_deref())
        }
    };
    Ok(HttpResponse::Ok().json(body))
}

// ---------------------------------------------------------------------------
// Status handler
// ---------------------------------------------------------------------------

pub async fn telegram_status_handler(config: web::Data<Arc<Config>>) -> AppResult<HttpResponse> {
    let manager = get_manager();
    let mgr = manager.read().await;

    // The web UI's status widget (static/url_generator.html) switches on a
    // string `status` field: "connected" / "ready" / "disabled" /
    // "not_connected".  Emit both the legacy boolean + the string shape so
    // older callers still work.
    let configured =
        crate::telegram::session::TelegramSessionManager::is_configured(&config.telegram);
    let connected = mgr.is_authorized();
    let status = if !configured {
        "disabled"
    } else if connected {
        "connected"
    } else {
        "not_connected"
    };

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "status": status,
        "connected": connected,
        "configured": configured,
        "session_file": mgr.session_file,
    })))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RangeParse {
    Full,
    Partial { start: u64, end: u64 },
    Unsatisfiable,
}

/// Parse an HTTP `Range: bytes=start-end` header.
///
/// Returns `Unsatisfiable` (HTTP 416) for a range starting at or past EOF and
/// for `bytes=-0`. A header that is not a single valid byte range is ignored.
fn parse_range(header: Option<&str>, file_size: u64) -> RangeParse {
    let Some((start_str, end_str)) = header
        .and_then(|h| h.trim().strip_prefix("bytes="))
        .and_then(|spec| spec.split_once('-'))
    else {
        return RangeParse::Full;
    };
    let (start_str, end_str) = (start_str.trim(), end_str.trim());

    if start_str.is_empty() {
        // Suffix-range: "bytes=-N" means last N bytes.
        return match end_str.parse::<u64>() {
            Err(_) => RangeParse::Full,
            Ok(n) if n == 0 || file_size == 0 => RangeParse::Unsatisfiable,
            Ok(n) => RangeParse::Partial {
                start: file_size - n.min(file_size),
                end: file_size - 1,
            },
        };
    }

    let Ok(start) = start_str.parse::<u64>() else {
        return RangeParse::Full;
    };
    let end = match end_str {
        "" => u64::MAX,
        e => match e.parse::<u64>() {
            Ok(e) if e >= start => e,
            _ => return RangeParse::Full,
        },
    };
    if start >= file_size {
        return RangeParse::Unsatisfiable;
    }
    RangeParse::Partial {
        start,
        end: end.min(file_size - 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(query: &[(&str, &str)]) -> TelegramRefParams {
        let map: HashMap<String, String> = query
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        TelegramRefParams::from_query(&map)
    }

    #[test]
    fn test_private_url_maps_to_minus_100_chat() {
        let mut p = params(&[("d", "https://t.me/c/1234567890/42")]);
        apply_url_reference(&mut p).unwrap();
        assert_eq!(p.chat_id.as_deref(), Some("-1001234567890"));
        assert_eq!(p.message_id, Some(42));
    }

    #[test]
    fn private_channel_ids_of_any_length_resolve_to_that_channel() {
        for channel in [123_456_789_i64, 1_234_567_890] {
            let mut p = params(&[("d", &format!("https://t.me/c/{channel}/5"))]);
            apply_url_reference(&mut p).unwrap();
            let chat: i64 = p.chat_id.unwrap().parse().unwrap();
            assert_eq!(
                crate::telegram::session::channel_id_from_negative_chat(chat),
                Some(channel)
            );
        }
    }

    #[test]
    fn oversized_private_channel_id_is_refused() {
        let mut p = params(&[("d", &format!("https://t.me/c/{}/5", i64::MAX))]);
        assert!(matches!(
            apply_url_reference(&mut p),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn test_forum_url_uses_last_message_id() {
        let mut p = params(&[("url", "https://t.me/c/1234567890/7/678")]);
        apply_url_reference(&mut p).unwrap();
        assert_eq!(p.chat_id.as_deref(), Some("-1001234567890"));
        assert_eq!(p.message_id, Some(678));
    }

    #[test]
    fn test_range_parser_satisfiable_and_416_cases() {
        assert_eq!(parse_range(None, 1000), RangeParse::Full);
        assert_eq!(
            parse_range(Some("bytes=0-0"), 1000),
            RangeParse::Partial { start: 0, end: 0 }
        );
        assert_eq!(
            parse_range(Some("bytes=5-9"), 1000),
            RangeParse::Partial { start: 5, end: 9 }
        );
        assert_eq!(
            parse_range(Some("bytes=990-"), 1000),
            RangeParse::Partial {
                start: 990,
                end: 999
            }
        );
        assert_eq!(
            parse_range(Some("bytes=-10"), 1000),
            RangeParse::Partial {
                start: 990,
                end: 999
            }
        );
        // Start at or past EOF must be unsatisfiable, never full 206.
        assert_eq!(
            parse_range(Some("bytes=1000-"), 1000),
            RangeParse::Unsatisfiable
        );
        assert_eq!(
            parse_range(Some("bytes=1001-2000"), 1000),
            RangeParse::Unsatisfiable
        );
        assert_eq!(
            parse_range(Some("bytes=-0"), 1000),
            RangeParse::Unsatisfiable
        );
        // Not a single valid byte range: ignored.
        assert_eq!(parse_range(Some("bytes=10-5"), 1000), RangeParse::Full);
        assert_eq!(parse_range(Some("bytes=garbage"), 1000), RangeParse::Full);
        assert_eq!(parse_range(Some("bytes=0-1,5-6"), 1000), RangeParse::Full);
        assert_eq!(parse_range(Some("bytes=0-"), 0), RangeParse::Unsatisfiable);
        assert_eq!(parse_range(None, 0), RangeParse::Full);
    }

    #[test]
    fn test_lookup_error_response_statuses() {
        let flood = lookup_error_response(&TelegramLookupError::FloodWait { seconds: 31 });
        assert_eq!(flood.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            flood
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("31")
        );
        let private =
            lookup_error_response(&TelegramLookupError::Forbidden("CHANNEL_PRIVATE".into()));
        assert_eq!(private.status(), StatusCode::FORBIDDEN);
        let missing = lookup_error_response(&TelegramLookupError::NotFound("gone".into()));
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let network = lookup_error_response(&TelegramLookupError::Network("dead".into()));
        assert_eq!(network.status(), StatusCode::BAD_GATEWAY);
        let api = lookup_error_response(&TelegramLookupError::Api("oops".into()));
        assert_eq!(api.status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn test_info_json_contains_documented_fields() {
        let loc = FreshFileLocation {
            document_id: 1,
            access_hash: 2,
            file_reference: vec![1, 2],
            dc_id: 4,
            file_size: 734003200,
            mime_type: "video/mp4".into(),
            file_name: Some("movie.mp4".into()),
            duration: Some(5400.0),
            width: Some(1920),
            height: Some(1080),
        };
        let v = info_json_from_location(&loc);
        assert_eq!(v["file_size"], 734003200u64);
        assert_eq!(v["mime_type"], "video/mp4");
        assert_eq!(v["file_name"], "movie.mp4");
        assert_eq!(v["duration"], 5400u64);
        assert_eq!(v["width"], 1920);
        assert_eq!(v["height"], 1080);

        let loc2 = FreshFileLocation {
            duration: Some(12.5),
            ..loc
        };
        assert_eq!(duration_to_json(loc2.duration), serde_json::json!(12.5));
    }

    #[test]
    fn test_reference_forms_are_parsed() {
        let p = params(&[("chat_id", "-1001"), ("message_id", "42")]);
        assert_eq!(p.chat_id.as_deref(), Some("-1001"));
        assert_eq!(p.message_id, Some(42));

        let p = params(&[("chat_id", "@chan"), ("document_id", "99")]);
        assert_eq!(p.document_id, Some(99));

        let p = params(&[("chat_id", "-1001"), ("file_id", "abc")]);
        assert_eq!(p.file_id.as_deref(), Some("abc"));

        let p = params(&[("file_id", "abc"), ("file_size", "123")]);
        assert_eq!(p.file_size, Some(123));

        let mut p = params(&[("d", "https://t.me/chan/55")]);
        apply_url_reference(&mut p).unwrap();
        assert_eq!(p.chat_id.as_deref(), Some("chan"));
        assert_eq!(p.message_id, Some(55));
    }
}
