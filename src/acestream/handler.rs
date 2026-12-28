//! Acestream proxy route handlers.
//!
//! Routes (registered under `/proxy/acestream`):
//! - `GET  /proxy/acestream/manifest.m3u8` — initiate session, fetch & rewrite HLS manifest
//! - `HEAD /proxy/acestream/manifest.m3u8` — same, no body
//! - `GET  /proxy/acestream/stream`         — raw MPEG-TS stream
//! - `HEAD /proxy/acestream/stream`         — same, no body
//! - `GET  /proxy/acestream/segment.{ext}`  — individual TS/fMP4 segment proxy
//! - `GET  /proxy/acestream/status`         — session registry status
//!
//! The Acestream engine must be running locally on `acestream_port` (default 6878).
//! On first request, the handler performs a session initiation call:
//!   GET /ace/manifest.m3u8?format=json&pid=<uuid>&id=<infohash>
//! to obtain the `playback_url` (containing the engine's `access_token`).
//! Subsequent manifest/segment fetches use that URL directly.

use std::collections::HashMap;
use std::sync::Arc;

use actix_web::{web, HttpRequest, HttpResponse};
use futures::{Stream, StreamExt};
use reqwest::header::HeaderMap;

use crate::{
    auth::encryption::ProxyData,
    config::Config,
    error::{AppError, AppResult},
    proxy::stream::StreamManager,
    utils::child_url::{request_headers_from_proxy_data, ChildUrl},
    utils::url::public_proxy_base_url,
};

use super::session::{AcestreamSession, AcestreamSessionManager};

// ---------------------------------------------------------------------------
// Viewer guard
// ---------------------------------------------------------------------------

/// Counts one viewer for as long as it lives, including while the upstream
/// request is still being opened.
struct Viewer {
    manager: AcestreamSessionManager,
    session: AcestreamSession,
}

impl Viewer {
    fn new(manager: &AcestreamSessionManager, session: AcestreamSession) -> Self {
        manager.increment_client(&session);
        Self {
            manager: manager.clone(),
            session,
        }
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        self.manager.release_client(&self.session);
    }
}

// ---------------------------------------------------------------------------
// Manifest handler
// ---------------------------------------------------------------------------

pub async fn acestream_manifest_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
    session_mgr: web::Data<AcestreamSessionManager>,
) -> AppResult<HttpResponse> {
    let is_head = req.method() == actix_web::http::Method::HEAD;

    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    let infohash = query
        .get("id")
        .or_else(|| query.get("infohash"))
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing id/infohash param".into()))?;

    let content_id = query.get("id").cloned();
    let engine_host = &config.acestream.host;
    let engine_port = config.acestream.port;
    let engine_token = config.acestream.access_token.as_deref();

    let base_url = public_proxy_base_url(&req, &config.server.path);
    let child_url = ChildUrl::new(&base_url, &config.auth.api_password, &proxy_data);
    let pass_headers = request_headers_from_proxy_data(&proxy_data);

    tracing::info!("Acestream manifest: infohash={infohash}");

    // Get or create engine session (with access_token)
    let session = session_mgr
        .get_or_create(
            engine_host,
            engine_port,
            &infohash,
            content_id.as_deref(),
            engine_token,
        )
        .await
        .map_err(|e| {
            tracing::warn!("Acestream session init failed: {e}");
            AppError::Acestream(format!("Session init failed: {e}"))
        })?;

    if is_head {
        return Ok(HttpResponse::Ok()
            .content_type("application/vnd.apple.mpegurl")
            .insert_header(("accept-ranges", "none"))
            .finish());
    }

    let raw = fetch_manifest_with_retry(
        &stream_manager,
        &session_mgr,
        engine_host,
        engine_port,
        &infohash,
        content_id.as_deref(),
        engine_token,
        session,
    )
    .await?;

    let manifest_text = String::from_utf8_lossy(&raw);
    let rewritten =
        rewrite_acestream_manifest(&manifest_text, &child_url, &infohash, &pass_headers);
    Ok(HttpResponse::Ok()
        .content_type("application/vnd.apple.mpegurl")
        .insert_header(("cache-control", "no-cache, no-store"))
        .body(rewritten))
}

// ---------------------------------------------------------------------------
// Stream handler (raw MPEG-TS)
// ---------------------------------------------------------------------------

pub async fn acestream_stream_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
    session_mgr: web::Data<AcestreamSessionManager>,
) -> AppResult<HttpResponse> {
    let is_head = req.method() == actix_web::http::Method::HEAD;

    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    let infohash = query
        .get("id")
        .or_else(|| query.get("infohash"))
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing id/infohash param".into()))?;

    let content_id = query.get("id").cloned();
    let engine_host = &config.acestream.host;
    let engine_port = config.acestream.port;
    let engine_token = config.acestream.access_token.as_deref();

    tracing::info!("Acestream stream: infohash={infohash}");

    let session = session_mgr
        .get_or_create(
            engine_host,
            engine_port,
            &infohash,
            content_id.as_deref(),
            engine_token,
        )
        .await
        .map_err(|e| {
            tracing::warn!("Acestream session init failed: {e}");
            AppError::Acestream(format!("Session init failed: {e}"))
        })?;

    // In free mode the engine only supports HLS (getstream → 500).
    // Return the HLS manifest so the player can still play.
    if session.is_free_mode {
        tracing::info!("Acestream free mode: serving HLS manifest from stream endpoint");

        if is_head {
            return Ok(HttpResponse::Ok()
                .content_type("application/vnd.apple.mpegurl")
                .insert_header(("cache-control", "no-cache, no-store"))
                .finish());
        }

        let base_url = public_proxy_base_url(&req, &config.server.path);
        let child_url = ChildUrl::new(&base_url, &config.auth.api_password, &proxy_data);
        let pass_headers = request_headers_from_proxy_data(&proxy_data);

        let raw = fetch_manifest_with_retry(
            &stream_manager,
            &session_mgr,
            engine_host,
            engine_port,
            &infohash,
            content_id.as_deref(),
            engine_token,
            session,
        )
        .await?;

        let manifest_text = String::from_utf8_lossy(&raw);
        let rewritten =
            rewrite_acestream_manifest(&manifest_text, &child_url, &infohash, &pass_headers);

        return Ok(HttpResponse::Ok()
            .content_type("application/vnd.apple.mpegurl")
            .insert_header(("cache-control", "no-cache, no-store"))
            .body(rewritten));
    }

    if is_head {
        return Ok(HttpResponse::Ok().content_type("video/mp2t").finish());
    }

    // Premium mode: open getstream, recreating the session once on failure.
    let (viewer, raw_stream) = open_ts_with_retry(
        &session_mgr,
        engine_host,
        engine_port,
        &infohash,
        content_id.as_deref(),
        engine_token,
        session,
    )
    .await?;

    // The guard lives in the stream, so it is released when the response ends
    // or the client leaves.
    let stream = raw_stream.map(move |r| {
        let _keep = &viewer;
        r.map_err(AppError::Acestream)
    });
    let response_stream = crate::proxy::stream::ResponseStream::new(stream);

    Ok(HttpResponse::Ok()
        .content_type("video/mp2t")
        .insert_header(("cache-control", "no-cache, no-store"))
        .streaming(response_stream))
}

/// Fetch the engine's HLS manifest, recreating the session once on failure.
/// The fetch counts as a viewer: an engine that is still prebuffering may
/// answer only after the grace time.
#[allow(clippy::too_many_arguments)]
async fn fetch_manifest_with_retry(
    stream_manager: &StreamManager,
    session_mgr: &AcestreamSessionManager,
    engine_host: &str,
    engine_port: u16,
    infohash: &str,
    content_id: Option<&str>,
    engine_token: Option<&str>,
    session: AcestreamSession,
) -> AppResult<bytes::Bytes> {
    let viewer = Viewer::new(session_mgr, session);
    let url = viewer.session.playback_url.clone();
    if let Ok(raw) = stream_manager.fetch_bytes(url, HeaderMap::new()).await {
        return Ok(raw);
    }
    tracing::warn!("Acestream manifest fetch from {engine_host} failed; recreating session once");
    session_mgr.invalidate_session(&viewer.session);
    drop(viewer);
    let new_session = session_mgr
        .get_or_create(engine_host, engine_port, infohash, content_id, engine_token)
        .await
        .map_err(|e| AppError::Acestream(format!("Session reinit failed: {e}")))?;
    let viewer = Viewer::new(session_mgr, new_session);
    let url = viewer.session.playback_url.clone();
    stream_manager
        .fetch_bytes(url, HeaderMap::new())
        .await
        .map_err(|_| AppError::Acestream("Manifest fetch failed".into()))
}

async fn open_ts_with_retry(
    session_mgr: &AcestreamSessionManager,
    engine_host: &str,
    engine_port: u16,
    infohash: &str,
    content_id: Option<&str>,
    engine_token: Option<&str>,
    session: AcestreamSession,
) -> AppResult<(Viewer, impl Stream<Item = Result<bytes::Bytes, String>>)> {
    let ts_url = playback_to_getstream(
        &session.playback_url,
        engine_host,
        engine_port,
        infohash,
        content_id,
        &session.pid,
    );
    let viewer = Viewer::new(session_mgr, session);
    match session_mgr.open_ts_stream(&ts_url).await {
        Ok(stream) => Ok((viewer, stream)),
        Err(first_err) => {
            tracing::warn!("Acestream getstream failed ({first_err}); recreating session once");
            session_mgr.invalidate_session(&viewer.session);
            drop(viewer);
            let new_session = session_mgr
                .get_or_create(engine_host, engine_port, infohash, content_id, engine_token)
                .await
                .map_err(|e| AppError::Acestream(format!("Session reinit failed: {e}")))?;
            let ts_url = playback_to_getstream(
                &new_session.playback_url,
                engine_host,
                engine_port,
                infohash,
                content_id,
                &new_session.pid,
            );
            let viewer = Viewer::new(session_mgr, new_session);
            match session_mgr.open_ts_stream(&ts_url).await {
                Ok(stream) => Ok((viewer, stream)),
                Err(e) => {
                    session_mgr.invalidate_session(&viewer.session);
                    Err(AppError::Acestream(format!(
                        "Engine stream request failed: {e}"
                    )))
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Segment handler
// ---------------------------------------------------------------------------

pub async fn acestream_segment_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    _config: web::Data<Arc<Config>>,
    session_mgr: web::Data<AcestreamSessionManager>,
) -> AppResult<HttpResponse> {
    let is_head = req.method() == actix_web::http::Method::HEAD;
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    if let Some(infohash) = query.get("infohash").or_else(|| query.get("id")) {
        session_mgr.touch_session(infohash);
    }

    let segment_url = query
        .get("d")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing d (segment URL) param".into()))?;

    let mime = if segment_url.contains(".m4s") || segment_url.contains(".mp4") {
        "video/mp4"
    } else {
        "video/mp2t"
    };

    let (status, headers, stream) = stream_manager
        .create_stream(segment_url, HeaderMap::new(), is_head)
        .await
        .map_err(|_| AppError::Acestream("Segment fetch failed".into()))?;
    let code = actix_web::http::StatusCode::from_u16(status.as_u16())
        .ok()
        .filter(|c| c.is_success())
        .ok_or_else(|| {
            AppError::Acestream(format!("Segment fetch returned HTTP {}", status.as_u16()))
        })?;
    let length = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());

    let mut resp = HttpResponse::build(code);
    resp.content_type(mime);
    match stream {
        Some(stream) => {
            if let Some(len) = length {
                resp.no_chunking(len);
            }
            Ok(resp.streaming(crate::proxy::stream::ResponseStream::new(stream)))
        }
        None => Ok(match length {
            // A sized empty stream keeps the upstream Content-Length on HEAD.
            Some(len) => {
                resp.no_chunking(len);
                resp.streaming(futures::stream::empty::<Result<bytes::Bytes, AppError>>())
            }
            None => resp.finish(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Status handler
// ---------------------------------------------------------------------------

pub async fn acestream_status_handler(
    config: web::Data<Arc<Config>>,
    session_mgr: web::Data<AcestreamSessionManager>,
) -> AppResult<HttpResponse> {
    let sessions = session_mgr.list_sessions();
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "enabled": true,
        "engine_host": config.acestream.host,
        "engine_port": config.acestream.port,
        "engine_url": format!("http://{}:{}/", config.acestream.host, config.acestream.port),
        "session_count": sessions.len(),
        "sessions": sessions,
    })))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build a `getstream` URL from session parameters.
///
/// Mirrors the Python proxy's approach: always include the content identifier
/// (`id` or `infohash`) and `pid` explicitly.  The acestream engine needs the
/// content identifier to locate the active stream; relying only on `pid` or
/// `access_token` from the playback_url query string is not universally
/// supported across engine versions.
///
/// If the engine's `playback_url` carries an `access_token` (premium mode), it
/// is forwarded so that those engines can still authenticate the request.
fn playback_to_getstream(
    playback_url: &str,
    engine_host: &str,
    engine_port: u16,
    infohash: &str,
    content_id: Option<&str>,
    pid: &str,
) -> String {
    // Choose id= vs infohash= to match what was used during session init.
    let (id_key, id_val) = match content_id {
        Some(cid) => ("id", cid),
        None => {
            if infohash.len() == 40 && infohash.chars().all(|c| c.is_ascii_hexdigit()) {
                ("infohash", infohash)
            } else {
                ("id", infohash)
            }
        }
    };

    let mut url = format!(
        "http://{engine_host}:{engine_port}/ace/getstream?{id_key}={}&pid={pid}",
        urlencoding::encode(id_val)
    );

    // Forward access_token from the engine's playback_url if present
    // (required by premium / some Android builds).
    if let Some(token) = extract_query_param(playback_url, "access_token") {
        url.push_str(&format!("&access_token={token}"));
    }

    url
}

/// Extract a single query parameter value from a URL string.
fn extract_query_param<'a>(url: &'a str, key: &str) -> Option<&'a str> {
    let qs = url.split_once('?')?.1;
    for part in qs.split('&') {
        if let Some(eq) = part.find('=') {
            if &part[..eq] == key {
                return Some(&part[eq + 1..]);
            }
        }
    }
    None
}

fn rewrite_acestream_manifest(
    manifest: &str,
    child_url: &ChildUrl,
    infohash: &str,
    headers: &HashMap<String, String>,
) -> String {
    let mut out = String::with_capacity(manifest.len() + 512);
    let mut query_params = HashMap::new();
    query_params.insert("infohash".to_string(), infohash.to_string());

    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            let segment_url = child_url.build_or_plain(
                "/proxy/acestream/segment.ts",
                trimmed,
                &query_params,
                headers,
            );
            out.push_str(&segment_url);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acestream::session::tests::MockEngine;
    use crate::auth::{encryption::EncryptionHandler, middleware::AuthMiddleware};
    use actix_web::{test as web_test, App};

    fn child_url(password: &str, exp: Option<u64>, ip: Option<&str>) -> ChildUrl {
        let proxy_data = ProxyData {
            destination: String::new(),
            query_params: None,
            request_headers: Some(serde_json::json!({"Referer": "https://site.example/"})),
            response_headers: None,
            exp,
            ip: ip.map(str::to_string),
        };
        ChildUrl::new("https://proxy.example/prefix", password, &proxy_data)
    }

    #[actix_web::test]
    async fn encrypted_links_reach_segments_and_dead_playback_url_is_recreated_once() {
        let engine = MockEngine::start(std::time::Duration::ZERO).await;
        let mut config = Config::from_env().expect("config");
        config.acestream.host = "127.0.0.1".into();
        config.acestream.port = engine.port;
        config.auth.api_password = "secret".into();
        config.server.path = String::new();
        let config = Arc::new(config);
        let manager = AcestreamSessionManager::new();

        let app = web_test::init_service(
            App::new()
                .app_data(web::Data::new(StreamManager::new(config.proxy.clone())))
                .app_data(web::Data::new(config.clone()))
                .app_data(web::Data::new(manager.clone()))
                .wrap(AuthMiddleware::new("secret".into()))
                .service(
                    web::scope("/proxy/acestream")
                        .route("/manifest.m3u8", web::get().to(acestream_manifest_handler))
                        .route("/segment.ts", web::get().to(acestream_segment_handler))
                        .route("/segment.ts", web::head().to(acestream_segment_handler))
                        .route("/status", web::get().to(acestream_status_handler)),
                ),
        )
        .await;

        let req = web_test::TestRequest::get()
            .uri("/proxy/acestream/manifest.m3u8?id=abc&api_password=secret")
            .to_request();
        let resp = web_test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(engine.count_start(), 2, "one re-creation");
        let body = String::from_utf8(web_test::read_body(resp).await.to_vec()).unwrap();
        let link = body.lines().find(|l| l.starts_with("http")).unwrap();
        let path = &link[link.find("/_token_").unwrap()..];

        let req = web_test::TestRequest::get().uri(path).to_request();
        let resp = web_test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(&web_test::read_body(resp).await[..], b"segment-bytes");

        let req = web_test::TestRequest::default()
            .method(actix_web::http::Method::HEAD)
            .uri(path)
            .to_request();
        let resp = web_test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
        use actix_web::body::{BodySize, MessageBody};
        assert_eq!(resp.response().body().size(), BodySize::Sized(13));

        let req = web_test::TestRequest::get()
            .uri("/proxy/acestream/status?api_password=secret")
            .to_request();
        let status: serde_json::Value = web_test::call_and_read_body_json(&app, req).await;
        assert_eq!(status["sessions"][0]["infohash"], "abc");
    }

    /// An engine that prebuffers for longer than the grace time must not have
    /// the session it is preparing stopped under it.
    #[actix_web::test]
    async fn slow_first_manifest_keeps_its_session() {
        for (route, id) in [("manifest.m3u8", "abc"), ("stream", "prem")] {
            let engine = MockEngine::start(std::time::Duration::from_millis(900)).await;
            let mut config = Config::from_env().expect("config");
            config.acestream.host = "127.0.0.1".into();
            config.acestream.port = engine.port;
            config.auth.api_password = String::new();
            let config = Arc::new(config);
            let manager = AcestreamSessionManager::with_limits(
                std::time::Duration::from_millis(300),
                std::time::Duration::from_secs(30),
            );
            manager.spawn_reaper();
            let app = web_test::init_service(
                App::new()
                    .app_data(web::Data::new(StreamManager::new(config.proxy.clone())))
                    .app_data(web::Data::new(config.clone()))
                    .app_data(web::Data::new(manager.clone()))
                    .wrap(AuthMiddleware::new(String::new()))
                    .route("/manifest.m3u8", web::get().to(acestream_manifest_handler))
                    .route("/stream", web::get().to(acestream_stream_handler)),
            )
            .await;
            let req = web_test::TestRequest::get()
                .uri(&format!("/{route}?id={id}"))
                .to_request();
            let resp = web_test::call_service(&app, req).await;
            assert_eq!(resp.status(), 200, "{route}");
            let sessions = manager.list_sessions();
            assert_eq!(sessions.len(), 1, "{route}: reaped while being fetched");
            assert_eq!(sessions[0]["client_count"], 0, "{route}");
        }
    }

    #[test]
    fn acestream_children_inherit_restrictions_and_hide_password() {
        let builder = child_url("secret", Some(4_102_444_800), Some("203.0.113.7"));
        let headers = HashMap::new();
        let manifest = "#EXTM3U\n#EXTINF:4,\nhttps://engine.example/seg.ts\n";
        let out = rewrite_acestream_manifest(manifest, &builder, "abc123", &headers);
        let again = rewrite_acestream_manifest(manifest, &builder, "abc123", &headers);
        assert_eq!(out, again);
        assert!(!out.contains("secret"));
        assert!(!out.contains("api_password="));
        let link = out
            .lines()
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .unwrap();
        assert!(link.starts_with("https://proxy.example/prefix/_token_"));
        assert!(link.ends_with("/proxy/acestream/segment.ts"));
        let (_, rest) = link.split_once("/_token_").unwrap();
        let end = rest.find('/').unwrap_or(rest.len());
        let pd = EncryptionHandler::new(b"secret")
            .unwrap()
            .decrypt(&rest[..end], Some("203.0.113.7"))
            .unwrap();
        assert_eq!(pd.destination, "https://engine.example/seg.ts");
        assert_eq!(pd.exp, Some(4_102_444_800));
        assert_eq!(pd.ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(
            pd.query_params.as_ref().and_then(|q| q.get("infohash")),
            Some(&serde_json::json!("abc123"))
        );
    }

    #[test]
    fn acestream_plain_children_keep_query_format() {
        let builder = child_url("", None, None);
        let manifest = "#EXTM3U\n#EXTINF:4,\nhttps://engine.example/seg.ts\n";
        let out = rewrite_acestream_manifest(manifest, &builder, "abc123", &HashMap::new());
        assert!(!out.contains("/_token_"));
        assert!(!out.contains("api_password"));
        assert!(out.contains(
            "https://proxy.example/prefix/proxy/acestream/segment.ts?d=https%3A%2F%2Fengine.example%2Fseg.ts&infohash=abc123"
        ), "unexpected plain manifest:\n{out}");
    }
}
