//! Transcoding route handlers.
//!
//! Routes (registered under `/proxy/transcode`):
//! - `GET /proxy/transcode`               — transcode an HTTP(S) URL and stream fMP4/TS
//! - `GET /proxy/transcode/playlist.m3u8` — HLS VOD playlist (MPEG-TS segments)
//! - `GET /proxy/transcode/segment.ts`    — one fixed-length MPEG-TS HLS segment

use std::collections::HashMap;
use std::sync::Arc;

use actix_web::{http::StatusCode, web, HttpRequest, HttpResponse};

use crate::{
    auth::encryption::ProxyData,
    config::Config,
    error::{AppError, AppResult},
    proxy::stream::{ResponseStream, StreamManager},
    transcode::pipeline::{
        check_ffmpeg_input, probe_duration, stream_transcode_url, OutputFormat, TranscodeOptions,
        TranscodeSettings,
    },
    utils::child_url::{request_headers_from_proxy_data, ChildUrl},
    utils::url::public_proxy_base_url,
};

/// Fixed HLS segment length in seconds.
const TRANSCODE_SEGMENT_SECS: u64 = 6;
const TRANSCODE_SEGMENT_MS: u64 = TRANSCODE_SEGMENT_SECS * 1000;
const MAX_TRANSCODE_SEGMENTS: u64 = 100_000;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn check_enabled(enabled: bool) -> AppResult<()> {
    if enabled {
        Ok(())
    } else {
        Err(AppError::NotFound("Transcoding is disabled".into()))
    }
}

fn ensure_enabled(config: &Config) -> AppResult<()> {
    check_enabled(config.transcode.enabled)
}

fn settings_from_config(config: &Config) -> TranscodeSettings {
    TranscodeSettings::from(&config.transcode)
}

fn parse_query(req: &HttpRequest) -> HashMap<String, String> {
    web::Query::<HashMap<String, String>>::from_query(req.query_string())
        .map(|q| q.into_inner())
        .unwrap_or_default()
}

fn collect_h_headers(query: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = query
        .iter()
        .filter_map(|(k, v)| {
            let name = k.strip_prefix("h_").or_else(|| k.strip_prefix("H_"))?;
            Some((name.to_string(), v.clone()))
        })
        .collect();
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    headers
}

fn merged_request_headers(
    query: &HashMap<String, String>,
    pass_headers: &HashMap<String, String>,
) -> Vec<(String, String)> {
    let mut merged = pass_headers.clone();
    for (k, v) in query {
        if let Some(name) = k.strip_prefix("h_").or_else(|| k.strip_prefix("H_")) {
            merged.entry(name.to_string()).or_insert_with(|| v.clone());
        }
    }
    let mut headers: Vec<(String, String)> = merged.into_iter().collect();
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    headers
}

fn host_only(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "input".to_string())
}

fn validate_source_url(source_url: &str) -> AppResult<()> {
    check_ffmpeg_input(source_url, crate::warp::is_enabled())
}

// ---------------------------------------------------------------------------
// GET /proxy/transcode
// ---------------------------------------------------------------------------

/// Transcode an upstream HTTP(S) URL and stream the output.
pub async fn transcode_handler(
    req: HttpRequest,
    _stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    ensure_enabled(&config)?;
    let query = parse_query(&req);

    let source_url = query
        .get("d")
        .or_else(|| query.get("url"))
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing d (source URL) param".into()))?;
    validate_source_url(&source_url)?;

    let start_time: Option<f64> = query
        .get("start")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v: &f64| v.is_finite() && *v >= 0.0);
    let output_ts = query
        .get("ts")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);
    let request_headers = collect_h_headers(&query);

    let opts = TranscodeOptions {
        input_format: None,
        start_time,
        output_format: if output_ts {
            OutputFormat::MpegTs
        } else {
            OutputFormat::FragmentedMp4
        },
    };
    let content_type = if output_ts { "video/mp2t" } else { "video/mp4" };
    if req.method() == actix_web::http::Method::HEAD {
        return Ok(HttpResponse::Ok()
            .content_type(content_type)
            .insert_header(("cache-control", "no-cache"))
            .finish());
    }

    let settings = settings_from_config(&config);
    tracing::info!("Transcode request for host {}", host_only(&source_url));

    let stream = stream_transcode_url(&source_url, opts, request_headers, &settings, None).await?;
    let response_stream = ResponseStream::new(stream);
    Ok(HttpResponse::Ok()
        .content_type(content_type)
        .insert_header(("cache-control", "no-cache"))
        .streaming(response_stream))
}

// ---------------------------------------------------------------------------
// GET /proxy/transcode/playlist.m3u8 (and /hls/playlist alias)
// ---------------------------------------------------------------------------

fn unknown_duration_response() -> HttpResponse {
    HttpResponse::build(StatusCode::UNPROCESSABLE_ENTITY)
        .insert_header(("cache-control", "no-store"))
        .json(serde_json::json!({
            "error": "Cannot build an HLS playlist for an unknown-duration stream. \
                      Use /proxy/transcode directly for live or unknown-duration sources."
        }))
}

/// Return an HLS VOD playlist for a transcoded stream.
pub async fn transcode_hls_playlist_handler(
    req: HttpRequest,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    ensure_enabled(&config)?;
    let query = parse_query(&req);

    let source_url = query
        .get("d")
        .or_else(|| query.get("url"))
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing d param".into()))?;
    validate_source_url(&source_url)?;

    let base_url = public_proxy_base_url(&req, &config.server.path);
    let child_url = ChildUrl::new(&base_url, &config.auth.api_password, &proxy_data);
    let pass_headers = request_headers_from_proxy_data(&proxy_data);
    let probe_headers = merged_request_headers(&query, &pass_headers);

    tracing::info!("Transcode HLS playlist for host {}", host_only(&source_url));

    let duration = match probe_duration(&source_url, &probe_headers).await {
        Some(duration) => duration,
        None => return Ok(unknown_duration_response()),
    };

    let playlist = build_transcode_playlist(&source_url, duration, &child_url, &pass_headers);
    if req.method() == actix_web::http::Method::HEAD {
        return Ok(HttpResponse::Ok()
            .content_type("application/vnd.apple.mpegurl")
            .insert_header(("cache-control", "no-cache, no-store"))
            .finish());
    }
    Ok(HttpResponse::Ok()
        .content_type("application/vnd.apple.mpegurl")
        .insert_header(("cache-control", "no-cache, no-store"))
        .body(playlist))
}

fn build_transcode_playlist(
    source_url: &str,
    duration_secs: f64,
    child_url: &ChildUrl,
    pass_headers: &HashMap<String, String>,
) -> String {
    let total_ms = if duration_secs.is_finite() && duration_secs > 0.0 {
        let ms = (duration_secs * 1000.0).ceil();
        if ms >= u64::MAX as f64 {
            u64::MAX
        } else {
            ms as u64
        }
    } else {
        0
    };
    let segment_count = total_ms
        .div_ceil(TRANSCODE_SEGMENT_MS)
        .clamp(1, MAX_TRANSCODE_SEGMENTS);

    let mut out = String::new();
    out.push_str("#EXTM3U\n");
    out.push_str("#EXT-X-VERSION:3\n");
    out.push_str(&format!("#EXT-X-TARGETDURATION:{TRANSCODE_SEGMENT_SECS}\n"));
    out.push_str("#EXT-X-MEDIA-SEQUENCE:0\n");
    out.push_str("#EXT-X-PLAYLIST-TYPE:VOD\n");

    for index in 0..segment_count {
        let start_ms = index.saturating_mul(TRANSCODE_SEGMENT_MS);
        let end_ms = start_ms
            .saturating_add(TRANSCODE_SEGMENT_MS)
            .min(total_ms.max(start_ms.saturating_add(1)));
        let segment_secs = end_ms.saturating_sub(start_ms) as f64 / 1000.0;

        let mut query_params = HashMap::new();
        query_params.insert("start_ms".to_string(), start_ms.to_string());
        query_params.insert("end_ms".to_string(), end_ms.to_string());
        let segment_url = child_url.build_or_plain(
            "/proxy/transcode/segment.ts",
            source_url,
            &query_params,
            pass_headers,
        );
        out.push_str(&format!("#EXTINF:{segment_secs:.3},\n{segment_url}\n"));
    }
    out.push_str("#EXT-X-ENDLIST\n");
    out
}

// ---------------------------------------------------------------------------
// GET /proxy/transcode/segment.ts (and /hls/segment alias)
// ---------------------------------------------------------------------------

/// Serve one fixed-length MPEG-TS HLS segment for a transcoded stream.
pub async fn transcode_hls_segment_handler(
    req: HttpRequest,
    _stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    ensure_enabled(&config)?;
    let query = parse_query(&req);

    let source_url = query
        .get("d")
        .or_else(|| query.get("url"))
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing d param".into()))?;
    validate_source_url(&source_url)?;

    let start_ms: f64 = query
        .get("start_ms")
        .and_then(|v| v.parse().ok())
        .filter(|v: &f64| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0);
    let end_ms: Option<f64> = query
        .get("end_ms")
        .and_then(|v| v.parse().ok())
        .filter(|v: &f64| v.is_finite());

    let duration = match end_ms {
        Some(end) if end > start_ms => Some((end - start_ms) / 1000.0),
        Some(_) => {
            return Err(AppError::BadRequest(
                "end_ms must be greater than start_ms".into(),
            ))
        }
        None => None,
    };

    let request_headers = collect_h_headers(&query);
    let opts = TranscodeOptions {
        input_format: None,
        start_time: Some(start_ms / 1000.0),
        output_format: OutputFormat::MpegTs,
    };

    if req.method() == actix_web::http::Method::HEAD {
        return Ok(HttpResponse::Ok()
            .content_type("video/mp2t")
            .insert_header(("cache-control", "no-cache"))
            .finish());
    }

    tracing::debug!(
        "Transcode segment host={} start_ms={}",
        host_only(&source_url),
        start_ms
    );
    let settings = settings_from_config(&config);
    let stream =
        stream_transcode_url(&source_url, opts, request_headers, &settings, duration).await?;
    let response_stream = ResponseStream::new(stream);
    Ok(HttpResponse::Ok()
        .content_type("video/mp2t")
        .insert_header(("cache-control", "no-cache"))
        .streaming(response_stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::encryption::EncryptionHandler;

    fn extract_urls(playlist: &str) -> Vec<String> {
        let mut urls = Vec::new();
        for line in playlist.lines() {
            if let Some(start) = line.find("URI=\"") {
                let rest = &line[start + 5..];
                if let Some(end) = rest.find('"') {
                    urls.push(rest[..end].to_string());
                }
            } else if !line.starts_with('#') && !line.trim().is_empty() {
                urls.push(line.trim().to_string());
            }
        }
        urls
    }

    fn proxy_data() -> ProxyData {
        ProxyData {
            destination: String::new(),
            query_params: None,
            request_headers: Some(serde_json::json!({"Referer": "https://site.example/"})),
            response_headers: None,
            exp: Some(4_102_444_800),
            ip: Some("203.0.113.7".to_string()),
        }
    }

    #[test]
    fn transcode_playlist_is_fixed_length_mpeg_ts_with_seek_params() {
        let data = proxy_data();
        let child_url = ChildUrl::new("https://proxy.example/prefix", "secret", &data);
        let headers = request_headers_from_proxy_data(&data);
        let playlist = build_transcode_playlist(
            "https://cdn.example.com/source.mkv",
            12.5,
            &child_url,
            &headers,
        );

        assert!(!playlist.contains("secret"));
        assert!(!playlist.contains("api_password="));
        assert!(!playlist.contains("#EXT-X-MAP"), "MPEG-TS HLS needs no MAP");
        assert!(playlist.contains("#EXT-X-TARGETDURATION:6"));
        assert!(playlist.contains("#EXTINF:6.000,"));
        assert_eq!(playlist.matches("#EXTINF:6.000,").count(), 2);
        assert!(playlist.contains("#EXTINF:0.500,"));
        assert!(playlist.contains("#EXT-X-ENDLIST"));

        let urls = extract_urls(&playlist);
        assert_eq!(urls.len(), 3);
        let expected_ranges = [(0u64, 6000u64), (6000, 12000), (12000, 12500)];
        for (url, (start, end)) in urls.iter().zip(expected_ranges) {
            assert!(url.starts_with("https://proxy.example/prefix/_token_"));
            assert!(url.ends_with("/proxy/transcode/segment.ts"));
            let (_, rest) = url.split_once("/_token_").unwrap();
            let token_end = rest.find('/').unwrap_or(rest.len());
            let pd = EncryptionHandler::new(b"secret")
                .unwrap()
                .decrypt(&rest[..token_end], Some("203.0.113.7"))
                .unwrap();
            assert_eq!(pd.destination, "https://cdn.example.com/source.mkv");
            assert_eq!(pd.exp, Some(4_102_444_800));
            assert_eq!(pd.ip.as_deref(), Some("203.0.113.7"));
            assert_eq!(
                pd.request_headers,
                Some(serde_json::json!({"Referer": "https://site.example/"}))
            );
            let qp = pd.query_params.unwrap();
            assert_eq!(qp["start_ms"], start.to_string());
            assert_eq!(qp["end_ms"], end.to_string());
        }
    }

    #[test]
    fn transcode_playlist_plain_children_use_query_params() {
        let data = ProxyData {
            destination: String::new(),
            query_params: None,
            request_headers: None,
            response_headers: None,
            exp: None,
            ip: None,
        };
        let child_url = ChildUrl::new("http://proxy:8888", "", &data);
        let playlist = build_transcode_playlist(
            "https://cdn.example.com/source.mkv",
            7.0,
            &child_url,
            &HashMap::new(),
        );
        assert!(!playlist.contains("/_token_"));
        assert!(!playlist.contains("api_password"));
        let urls = extract_urls(&playlist);
        assert_eq!(urls.len(), 2);
        assert!(urls[0].starts_with(
            "http://proxy:8888/proxy/transcode/segment.ts?d=https%3A%2F%2Fcdn.example.com%2Fsource.mkv&"
        ));
        assert!(urls[0].contains("start_ms=0"));
        assert!(urls[0].contains("end_ms=6000"));
        assert!(urls[1].contains("start_ms=6000"));
        assert!(urls[1].contains("end_ms=7000"));
    }

    #[test]
    fn unknown_duration_response_is_422_pointing_to_direct_transcode() {
        let resp = unknown_duration_response();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[actix_web::test]
    async fn routes_refuse_disabled_bad_input_and_unknown_duration() {
        use actix_web::{test as web_test, App};
        for (enabled, source, expected) in [
            (false, "http://127.0.0.1:1/a", [404, 404, 404]),
            (true, "file:///etc/passwd", [400, 400, 400]),
            // Nothing listens there, so no duration can be probed.
            (true, "http://127.0.0.1:1/a", [200, 422, 200]),
        ] {
            let mut config = Config::from_env().expect("config");
            config.transcode.enabled = enabled;
            config.auth.api_password = String::new();
            let proxy = config.proxy.clone();
            let app = web_test::init_service(
                App::new()
                    .app_data(web::Data::new(StreamManager::new(proxy)))
                    .app_data(web::Data::new(Arc::new(config)))
                    .wrap(crate::auth::middleware::AuthMiddleware::new(String::new()))
                    .route("/t", web::head().to(transcode_handler))
                    .route("/p", web::head().to(transcode_hls_playlist_handler))
                    .route("/s", web::head().to(transcode_hls_segment_handler)),
            )
            .await;
            for (path, status) in ["/t", "/p", "/s"].into_iter().zip(expected) {
                let req = web_test::TestRequest::default()
                    .method(actix_web::http::Method::HEAD)
                    .uri(&format!("{path}?d={}", urlencoding::encode(source)))
                    .to_request();
                let resp = web_test::call_service(&app, req).await;
                assert_eq!(resp.status().as_u16(), status, "{path} {source}");
            }
        }
    }

    #[test]
    fn disabled_transcode_is_refused() {
        let err = check_enabled(false).expect_err("disabled must be refused");
        assert!(matches!(err, AppError::NotFound(_)));
        assert!(check_enabled(true).is_ok());
    }
}
