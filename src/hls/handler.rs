/// Actix-web route handlers for HLS endpoints.
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use actix_web::http::header::{HeaderName as ActixHeaderName, HeaderValue as ActixHeaderValue};
use actix_web::http::{Method, StatusCode};
use actix_web::{web, HttpRequest, HttpResponse};
use bytes::Bytes;
use futures::StreamExt;
use reqwest::header::{
    HeaderMap as ReqHeaderMap, HeaderName as ReqHeaderName, HeaderValue as ReqHeaderValue,
};

use crate::{
    auth::encryption::ProxyData,
    config::Config,
    error::AppResult,
    hls::manifest::{
        has_byte_range, is_iptv_playlist, parse_skip_ranges, ManifestOptions, ManifestProcessor,
        ProxyParams,
    },
    hls::prebuffer::HlsPrebuffer,
    metrics::AppMetrics,
    proxy::stream::StreamManager,
    utils::base64_url::decode_base64_url,
    utils::url::public_proxy_base_url,
};

/// Maximum manifest body size accepted from upstream (10 MiB).
const MAX_MANIFEST_BYTES: usize = 10 * 1024 * 1024;
/// Channel lists of large IPTV providers are far bigger than any playlist of
/// segments.
pub(crate) const MAX_CHANNEL_LIST_BYTES: usize = 128 * 1024 * 1024;

/// Extract passthrough params from `proxy_data`:
/// - configured `api_password`
/// - `h_*` request headers (with `accept-encoding` dropped)
/// - inherited `exp` and `ip` restrictions
fn extract_proxy_params(proxy_data: &ProxyData, config: &Config) -> ProxyParams {
    let api_password = config.auth.api_password.clone();

    let pass_headers = proxy_data
        .request_headers
        .as_ref()
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| {
                    let bare = k.strip_prefix("h_").unwrap_or(k);
                    if bare.eq_ignore_ascii_case("accept-encoding") {
                        return None;
                    }
                    v.as_str().map(|s| (k.clone(), s.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();

    let mut params = ProxyParams::new(&api_password, pass_headers);
    params.exp = proxy_data.exp;
    params.ip = proxy_data.ip.clone();
    params
}

fn host_only(raw_url: &str) -> String {
    url::Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "unknown host".to_string())
}

fn decode_destination(raw: &str) -> String {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else {
        decode_base64_url(raw).unwrap_or_else(|| raw.to_string())
    }
}

fn is_playlist_body(content: &[u8]) -> bool {
    let content = content.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(content);
    let text = String::from_utf8_lossy(content);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        return line.starts_with("#EXTM3U");
    }
    false
}

fn bool_param(query: &HashMap<String, String>, key: &str) -> bool {
    query
        .get(key)
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false)
}

fn collect_response_headers(
    proxy_data: &ProxyData,
    query: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    if let Some(obj) = proxy_data
        .response_headers
        .as_ref()
        .and_then(|v| v.as_object())
    {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                if !s.is_empty() {
                    headers.insert(k.clone(), s.to_string());
                }
            }
        }
    }
    for (k, v) in query {
        if let Some(name) = k.strip_prefix("r_") {
            if !name.is_empty() && !v.is_empty() {
                headers.insert(name.to_string(), v.clone());
            }
        }
    }
    headers
}

fn collect_propagate_headers(query: &HashMap<String, String>) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    for (k, v) in query {
        if let Some(name) = k.strip_prefix("rp_") {
            if !name.is_empty() && !v.is_empty() {
                headers.insert(name.to_string(), v.clone());
            }
        }
    }
    headers
}

fn collect_remove_headers(query: &HashMap<String, String>) -> Vec<String> {
    query
        .get("x_headers")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn build_options(
    req: &HttpRequest,
    query: &HashMap<String, String>,
    proxy_data: &ProxyData,
) -> ManifestOptions {
    let start_offset = query
        .get("start_offset")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite());
    let force_start_offset = start_offset.is_some();
    let skip = query
        .get("skip")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let skip_ranges = skip.as_deref().map(parse_skip_ranges).unwrap_or_default();
    let path = req.path();
    let key_only_path = path.contains("/key_proxy/");

    ManifestOptions {
        key_only_proxy: bool_param(query, "key_only_proxy") || key_only_path,
        no_proxy: bool_param(query, "no_proxy"),
        force_playlist_proxy: bool_param(query, "force_playlist_proxy"),
        skip_ranges,
        skip,
        start_offset,
        force_start_offset,
        key_url: query.get("key_url").cloned().filter(|v| !v.is_empty()),
        max_res: bool_param(query, "max_res"),
        resolution: query
            .get("resolution")
            .cloned()
            .filter(|v| !v.trim().is_empty()),
        response_headers: collect_response_headers(proxy_data, query),
        propagate_headers: collect_propagate_headers(query),
        remove_headers: collect_remove_headers(query),
    }
}

fn headers_from_pass_headers(pass_headers: &HashMap<String, String>) -> ReqHeaderMap {
    let mut headers = ReqHeaderMap::new();
    for (k, v) in pass_headers {
        let bare = k.strip_prefix("h_").unwrap_or(k);
        if bare.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        if let (Ok(name), Ok(value)) = (ReqHeaderName::from_str(k), ReqHeaderValue::from_str(v)) {
            headers.insert(name, value);
        }
    }
    headers
}

fn apply_options_to_response(resp: &mut HttpResponse, opts: &ManifestOptions) {
    for name in &opts.remove_headers {
        if let Ok(header_name) = ActixHeaderName::from_str(name.trim()) {
            resp.headers_mut().remove(header_name);
        }
    }
    for (k, v) in &opts.response_headers {
        if let (Ok(name), Ok(value)) = (ActixHeaderName::from_str(k), ActixHeaderValue::from_str(v))
        {
            resp.headers_mut().insert(name, value);
        }
    }
}

enum ManifestFetchError {
    Failed,
    UpstreamStatus {
        status: StatusCode,
        retry_after: Option<ActixHeaderValue>,
        content_range: Option<ActixHeaderValue>,
        cookies: Vec<ActixHeaderValue>,
    },
}

struct FetchedManifest {
    body: Vec<u8>,
    final_url: String,
}

async fn fetch_manifest(
    stream_manager: &StreamManager,
    url: &str,
    headers: ReqHeaderMap,
    body_timeout: Duration,
) -> Result<FetchedManifest, ManifestFetchError> {
    // `forward_request` passes statuses through but does not apply the
    // per-host limit itself.
    let _permit = stream_manager
        .acquire_host_permit(url)
        .await
        .map_err(|_| ManifestFetchError::Failed)?;
    let response = stream_manager
        .forward_request(reqwest::Method::GET, url.to_string(), headers, Bytes::new())
        .await
        .map_err(|_| ManifestFetchError::Failed)?;

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED
        || status == reqwest::StatusCode::PROXY_AUTHENTICATION_REQUIRED
    {
        return Err(ManifestFetchError::Failed);
    }
    if status.is_client_error() {
        let headers = response.headers();
        let retry_after = headers
            .get("retry-after")
            .and_then(|v| ActixHeaderValue::from_bytes(v.as_bytes()).ok());
        let content_range = headers
            .get("content-range")
            .and_then(|v| ActixHeaderValue::from_bytes(v.as_bytes()).ok());
        let cookies = headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| ActixHeaderValue::from_bytes(v.as_bytes()).ok())
            .collect();
        return Err(ManifestFetchError::UpstreamStatus {
            status: StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            retry_after,
            content_range,
            cookies,
        });
    }
    if !status.is_success() {
        return Err(ManifestFetchError::Failed);
    }

    let final_url = response.url().to_string();
    let mut stream = response.bytes_stream();
    let body = tokio::time::timeout(body_timeout, async {
        let mut buf: Vec<u8> = Vec::new();
        let mut limit = MAX_MANIFEST_BYTES;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| ManifestFetchError::Failed)?;
            let size = buf.len().saturating_add(chunk.len());
            if size > limit && is_iptv_playlist(buf.get(..64 * 1024).unwrap_or(&buf)) {
                limit = MAX_CHANNEL_LIST_BYTES;
            }
            if size > limit {
                return Err(ManifestFetchError::Failed);
            }
            buf.extend_from_slice(&chunk);
        }
        Ok::<Vec<u8>, ManifestFetchError>(buf)
    })
    .await
    .map_err(|_| ManifestFetchError::Failed)??;

    Ok(FetchedManifest { body, final_url })
}

fn manifest_error_response(opts: &ManifestOptions, err: ManifestFetchError) -> HttpResponse {
    let (mut builder, message) = match err {
        ManifestFetchError::Failed => (
            HttpResponse::BadGateway(),
            "Upstream manifest request failed",
        ),
        ManifestFetchError::UpstreamStatus {
            status,
            retry_after,
            content_range,
            cookies,
        } => {
            let mut builder = HttpResponse::build(status);
            if let Some(value) = retry_after {
                builder.insert_header(("retry-after", value));
            }
            if let Some(value) = content_range {
                builder.insert_header(("content-range", value));
            }
            for cookie in cookies {
                builder.append_header(("set-cookie", cookie));
            }
            (builder, "Upstream rejected the manifest request")
        }
    };
    let mut response = builder.json(serde_json::json!({ "error": message }));
    apply_options_to_response(&mut response, opts);
    // Set last so `r_cache-control` cannot make an error cacheable.
    response.headers_mut().insert(
        actix_web::http::header::CACHE_CONTROL,
        ActixHeaderValue::from_static("no-store"),
    );
    response
}

// ---------------------------------------------------------------------------
// Route: GET /proxy/hls/manifest
// ---------------------------------------------------------------------------

/// Fetch an upstream M3U8 playlist, rewrite URLs, and return the modified content.
pub async fn hls_manifest_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    hls_prebuffer: web::Data<HlsPrebuffer>,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics.hls_requests.fetch_add(1, Ordering::Relaxed);
    let requested_manifest_url = decode_destination(&proxy_data.destination);
    if requested_manifest_url.is_empty() {
        return Err(crate::error::AppError::BadRequest(
            "Missing destination URL".into(),
        ));
    }
    let proxy_base = public_proxy_base_url(&req, &config.server.path);
    let base_params = extract_proxy_params(&proxy_data, &config);

    let query_params: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    let opts = build_options(&req, &query_params, &proxy_data);
    let request_headers = headers_from_pass_headers(&base_params.pass_headers);

    let fetched = match fetch_manifest(
        &stream_manager,
        &requested_manifest_url,
        request_headers,
        Duration::from_secs(config.proxy.body_read_timeout),
    )
    .await
    {
        Ok(fetched) => fetched,
        Err(err) => {
            tracing::warn!(
                "HLS manifest fetch failed for host {}",
                host_only(&requested_manifest_url)
            );
            return Ok(manifest_error_response(&opts, err));
        }
    };

    if !is_playlist_body(&fetched.body) {
        tracing::warn!(
            "HLS upstream body is not a playlist for host {}",
            host_only(&requested_manifest_url)
        );
        return Ok(manifest_error_response(&opts, ManifestFetchError::Failed));
    }

    let params = base_params.with_playlist_url(&fetched.final_url);
    let processor = ManifestProcessor::new(&proxy_base, params.clone(), opts.clone());

    // Register the full segment list for prefetching only when appropriate.
    if req.method() == Method::GET
        && !opts.no_proxy
        && !opts.key_only_proxy
        && !opts.force_playlist_proxy
        && !has_byte_range(&fetched.body)
        && !is_iptv_playlist(&fetched.body)
    {
        let segment_urls = ManifestProcessor::playable_segment_urls(
            &fetched.body,
            &fetched.final_url,
            &opts.skip_ranges,
        );
        if !segment_urls.is_empty() {
            let live_window = ManifestProcessor::live_window(&fetched.body);
            hls_prebuffer
                .register_playlist_with_meta(
                    &fetched.final_url,
                    segment_urls,
                    params.pass_headers.clone(),
                    live_window,
                )
                .await;
        }
    }

    let processed = processor.process_bytes(&fetched.body, &fetched.final_url);
    metrics.add_bytes_out(processed.len() as u64);
    let mut resp = HttpResponse::Ok()
        .content_type("application/vnd.apple.mpegurl")
        .insert_header(("cache-control", "no-cache, no-store"))
        .body(processed);
    apply_options_to_response(&mut resp, &opts);
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Route: GET /proxy/hls/playlist  (alias / sub-playlist endpoint)
// ---------------------------------------------------------------------------

/// Same logic as `hls_manifest_handler` — used for sub-playlist fetches.
pub async fn hls_playlist_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    hls_prebuffer: web::Data<HlsPrebuffer>,
) -> AppResult<HttpResponse> {
    hls_manifest_handler(
        req,
        stream_manager,
        proxy_data,
        config,
        metrics,
        hls_prebuffer,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::encryption::EncryptionHandler,
        auth::middleware::AuthMiddleware,
        config::{
            AcestreamConfig, AuthConfig, Config, DrmConfig, EpgConfig, ExtractorConfig, HlsConfig,
            MpdConfig, ProxyConfig, RedisConfig, ServerConfig, TelegramConfig, TranscodeConfig,
        },
    };
    use actix_web::{test, App};
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{sleep, Duration, Instant};

    fn test_config() -> Arc<Config> {
        Arc::new(Config {
            server: ServerConfig {
                host: "127.0.0.1".to_string(),
                port: 8080,
                workers: 1,
                path: String::new(),
            },
            proxy: ProxyConfig {
                connect_timeout: 5,
                buffer_size: 8192,
                follow_redirects: true,
                proxy_url: None,
                all_proxy: false,
                transport_routes: HashMap::new(),
                request_timeout_factor: 2,
                max_concurrent_per_host: 0,
                pool_idle_timeout: 5,
                pool_max_idle_per_host: 5,
                body_read_timeout: 5,
            },
            auth: AuthConfig {
                api_password: "secret".to_string(),
            },
            hls: HlsConfig {
                prebuffer_segments: 2,
                prebuffer_cache_size: 10,
                segment_cache_ttl: 60,
                inactivity_timeout: 60,
            },
            mpd: MpdConfig::default(),
            drm: DrmConfig::default(),
            redis: RedisConfig::default(),
            telegram: TelegramConfig::default(),
            acestream: AcestreamConfig::default(),
            transcode: TranscodeConfig::default(),
            epg: EpgConfig::default(),
            extractor: ExtractorConfig::default(),
            forward: crate::config::ForwardConfig::default(),
            warp: crate::config::WarpConfig::default(),
            log_level: "info".to_string(),
        })
    }

    async fn start_redirect_playlist_server() -> (String, String, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let requested_manifest_url = format!("{base_url}/origin/manifest.m3u8");
        let effective_manifest_url = format!("{base_url}/edge/live/manifest.m3u8");

        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let effective_manifest_url = effective_manifest_url.clone();
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");

                    let (status, headers, body) = match path {
                        "/origin/manifest.m3u8" => (
                            "302 Found",
                            format!("Location: {effective_manifest_url}\r\nConnection: close\r\n"),
                            Vec::new(),
                        ),
                        "/edge/live/manifest.m3u8" => (
                            "200 OK",
                            "Content-Type: application/vnd.apple.mpegurl\r\nConnection: close\r\n"
                                .to_string(),
                            b"#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:6.0,\nsegments/seg001.ts\n#EXT-X-ENDLIST\n"
                                .to_vec(),
                        ),
                        "/edge/live/segments/seg001.ts" => (
                            "200 OK",
                            "Content-Type: video/mp2t\r\nConnection: close\r\n".to_string(),
                            b"segment-001".to_vec(),
                        ),
                        _ => (
                            "404 Not Found",
                            "Content-Type: text/plain\r\nConnection: close\r\n".to_string(),
                            b"not found".to_vec(),
                        ),
                    };

                    let response = format!(
                        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    if !body.is_empty() {
                        let _ = socket.write_all(&body).await;
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });

        (
            requested_manifest_url,
            format!("{base_url}/edge/live/manifest.m3u8"),
            format!("{base_url}/edge/live/segments/seg001.ts"),
        )
    }

    async fn wait_for_prefetch_registration(prebuffer: &HlsPrebuffer, playlist_url: &str) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if prebuffer.queue_snapshot(playlist_url).await.is_some() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for prebuffer registration for {playlist_url}"
            );
            sleep(Duration::from_millis(20)).await;
        }
    }

    async fn wait_for_cached_segment(prebuffer: &HlsPrebuffer, segment_url: &str) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if prebuffer
                .get_cached_segment(segment_url, &HashMap::new())
                .await
                .is_some()
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for cached segment {segment_url}"
            );
            sleep(Duration::from_millis(20)).await;
        }
    }

    fn extract_token_from_url(url: &str) -> &str {
        let (_, rest) = url
            .split_once("/_token_")
            .unwrap_or_else(|| panic!("expected tokenized URL, got: {url}"));
        let end = rest.find('/').unwrap_or(rest.len());
        &rest[..end]
    }

    #[actix_web::test]
    async fn manifest_handler_uses_effective_manifest_url_for_rewrite_and_prebuffer() {
        let (requested_manifest_url, effective_manifest_url, effective_segment_url) =
            start_redirect_playlist_server().await;
        let config = test_config();
        let stream_manager = web::Data::new(StreamManager::new(config.proxy.clone()));
        let metrics = web::Data::new(AppMetrics::new());
        let prebuffer = web::Data::new(HlsPrebuffer::new(crate::hls::prebuffer::PrebufferConfig {
            segments_ahead: 1,
            max_prefetchers: 10,
            inactivity_timeout: Duration::from_secs(60),
            segment_cache_ttl: Duration::from_secs(60),
        }));

        let app = test::init_service(
            App::new()
                .app_data(stream_manager.clone())
                .app_data(web::Data::new(config.clone()))
                .app_data(metrics)
                .app_data(prebuffer.clone())
                .wrap(AuthMiddleware::new("secret".into()))
                .service(
                    web::scope("/proxy/hls")
                        .route("/manifest.m3u8", web::get().to(hls_manifest_handler)),
                ),
        )
        .await;

        let req = test::TestRequest::get()
            .uri(&format!(
                "/proxy/hls/manifest.m3u8?api_password=secret&d={}",
                urlencoding::encode(&requested_manifest_url)
            ))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);

        let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
        let segment_proxy_url = body
            .lines()
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .expect("expected segment line in playlist");
        assert!(segment_proxy_url.starts_with("http://"));
        assert!(segment_proxy_url.contains("/_token_"));
        assert!(segment_proxy_url.ends_with("/proxy/hls/segment.ts"));

        let token = extract_token_from_url(segment_proxy_url);
        let pd = EncryptionHandler::new(b"secret")
            .unwrap()
            .decrypt(token, None)
            .unwrap();
        assert_eq!(pd.destination, effective_segment_url);
        assert_eq!(
            pd.query_params
                .as_ref()
                .and_then(|v| v.get("playlist_url"))
                .and_then(|v| v.as_str()),
            Some(effective_manifest_url.as_str())
        );

        wait_for_prefetch_registration(&prebuffer, &effective_manifest_url).await;
        wait_for_cached_segment(&prebuffer, &effective_segment_url).await;
        assert_eq!(
            prebuffer.queue_snapshot(&requested_manifest_url).await,
            None
        );
    }

    #[actix_web::test]
    async fn extract_proxy_params_inherits_exp_ip_and_headers() {
        let config = test_config();
        let proxy_data = ProxyData {
            destination: "https://cdn.example.com/live.m3u8".to_string(),
            query_params: None,
            request_headers: Some(serde_json::json!({"Referer": "https://site.example/"})),
            response_headers: None,
            exp: Some(4_102_444_800),
            ip: Some("203.0.113.7".to_string()),
        };
        let params = extract_proxy_params(&proxy_data, &config);
        assert_eq!(params.api_password, "secret");
        assert_eq!(params.exp, Some(4_102_444_800));
        assert_eq!(params.ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(
            params.pass_headers.get("Referer").map(String::as_str),
            Some("https://site.example/")
        );
    }

    async fn start_byterange_playlist_server() -> (String, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let manifest_url = format!("{base_url}/range.m3u8");

        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let body = if path == "/range.m3u8" {
                        b"#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXT-X-BYTERANGE:100@0\n#EXTINF:6.0,\nall.ts\n#EXT-X-BYTERANGE:100@100\n#EXTINF:6.0,\nall.ts\n#EXT-X-ENDLIST\n".to_vec()
                    } else {
                        b"range-segment".to_vec()
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apple.mpegurl\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        (manifest_url, format!("{base_url}/all.ts"))
    }

    #[actix_web::test]
    async fn byte_range_playlist_is_not_registered_for_prefetch() {
        let (manifest_url, segment_url) = start_byterange_playlist_server().await;
        let config = test_config();
        let stream_manager = web::Data::new(StreamManager::new(config.proxy.clone()));
        let metrics = web::Data::new(AppMetrics::new());
        let prebuffer = web::Data::new(HlsPrebuffer::new(crate::hls::prebuffer::PrebufferConfig {
            segments_ahead: 1,
            max_prefetchers: 10,
            inactivity_timeout: Duration::from_secs(60),
            segment_cache_ttl: Duration::from_secs(60),
        }));

        let app = test::init_service(
            App::new()
                .app_data(stream_manager.clone())
                .app_data(web::Data::new(config.clone()))
                .app_data(metrics)
                .app_data(prebuffer.clone())
                .wrap(AuthMiddleware::new("secret".into()))
                .service(
                    web::scope("/proxy/hls")
                        .route("/manifest.m3u8", web::get().to(hls_manifest_handler)),
                ),
        )
        .await;

        let req = test::TestRequest::get()
            .uri(&format!(
                "/proxy/hls/manifest.m3u8?api_password=secret&d={}",
                urlencoding::encode(&manifest_url)
            ))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
        let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
        assert!(body.contains("/_token_"));

        sleep(Duration::from_millis(150)).await;
        assert_eq!(prebuffer.queue_snapshot(&manifest_url).await, None);
        assert_eq!(prebuffer.active_count(), 0);
        assert!(prebuffer
            .get_cached_segment(&segment_url, &HashMap::new())
            .await
            .is_none());
    }
}
