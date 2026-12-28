//! Actix-web route handlers for the Xtream Codes (XC) API proxy.
//!
//! Routes are registered at the root scope (not under `/proxy`) so that
//! any IPTV player pointing at this server just works.
//!
//! Registered in `main.rs` under the `xtream` feature flag.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use actix_web::{
    body::SizedStream,
    guard,
    web::{self, Bytes},
    HttpRequest, HttpResponse,
};
use futures::{stream, StreamExt};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::str::FromStr;
use urlencoding::encode as url_encode;

use crate::{
    config::Config,
    error::{AppError, AppResult},
    metrics::AppMetrics,
    proxy::stream::{ResponseStream, StreamManager},
    xtream::{
        auth::{parse_username_with_upstream, verify_xc_api_password, XcCredentials},
        proxy::{build_upstream_url, forward_api_request, proxy_base_url, sanitize_upstream_error},
    },
};

/// Same bound as `StreamManager::create_stream` uses for streaming bodies.
const MAX_PERMIT_HOLD: std::time::Duration = std::time::Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Helper: extract upstream headers from client request
// ---------------------------------------------------------------------------

fn pass_through_headers(req: &HttpRequest) -> HeaderMap {
    const PASS: &[&str] = &["range", "if-range", "if-modified-since", "if-none-match"];
    let mut headers = HeaderMap::new();
    for name in PASS {
        if let Some(v) = req.headers().get(*name) {
            if let (Ok(n), Ok(val)) = (
                HeaderName::from_str(name),
                HeaderValue::try_from(v.as_bytes()),
            ) {
                headers.insert(n, val);
            }
        }
    }
    headers
}

/// Sorted, so that the same request always gives the same upstream URL.
fn query_map(req: &HttpRequest) -> BTreeMap<String, String> {
    web::Query::<BTreeMap<String, String>>::from_query(req.query_string())
        .map(|q| q.into_inner())
        .unwrap_or_default()
}

fn safe_upstream_host(upstream_base: &str) -> String {
    url::Url::parse(upstream_base)
        .ok()
        .and_then(|u| {
            let host = u.host_str()?.to_string();
            Some(match u.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
        })
        .unwrap_or_else(|| "unknown host".to_string())
}

fn verify_creds(username: &str, config: &Config) -> AppResult<XcCredentials> {
    let creds = parse_username_with_upstream(username)?;
    verify_xc_api_password(creds.api_password.as_deref(), &config.auth.api_password)?;
    Ok(creds)
}

/// Route components arrive percent-decoded. Encode the characters that would
/// otherwise change the shape of the upstream URL.
fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for c in segment.chars() {
        match c {
            '%' => out.push_str("%25"),
            '/' => out.push_str("%2F"),
            '\\' => out.push_str("%5C"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            _ => out.push(c),
        }
    }
    // A segment of only dots would be resolved as a path step.
    if out == "." || out == ".." {
        return out.replace('.', "%252E");
    }
    out
}

/// Build a relative XC stream path from route components.
fn variant_path(
    kind: &str,
    actual_username: &str,
    password: &str,
    stream_id: &str,
    ext: Option<&str>,
) -> String {
    match ext.filter(|e| !e.is_empty()) {
        Some(ext) => format!("{kind}/{actual_username}/{password}/{stream_id}.{ext}"),
        None => format!("{kind}/{actual_username}/{password}/{stream_id}"),
    }
    .trim_start_matches('/')
    .to_string()
}

fn series_episode_path(
    actual_username: &str,
    password: &str,
    stream_id: &str,
    season: &str,
    episode: &str,
    ext: &str,
) -> String {
    format!("series/{actual_username}/{password}/{stream_id}/{season}/{episode}.{ext}")
}

fn timeshift_path(
    actual_username: &str,
    password: &str,
    duration: &str,
    start: &str,
    stream_id: &str,
    ext: &str,
) -> String {
    format!("timeshift/{actual_username}/{password}/{duration}/{start}/{stream_id}.{ext}")
}

fn map_upstream_status(status: u16) -> u16 {
    if status == 401 || status == 407 || status >= 500 {
        502
    } else {
        status
    }
}

fn hls_redirect(
    req: &HttpRequest,
    config: &Config,
    upstream_url: &str,
    api_password: Option<&str>,
) -> HttpResponse {
    let mediaflow_base = proxy_base_url(req, &config.server.path);
    let mut hls_params = format!("d={}", url_encode(upstream_url));
    if let Some(pwd) = api_password {
        hls_params.push_str(&format!("&api_password={}", url_encode(pwd)));
    }
    let redirect_url = format!("{mediaflow_base}/proxy/hls/manifest?{hls_params}");
    HttpResponse::Found()
        .insert_header(("location", redirect_url))
        .finish()
}

// ---------------------------------------------------------------------------
// /player_api.php
// ---------------------------------------------------------------------------

pub async fn player_api_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    let query = query_map(&req);

    let username = query
        .get("username")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing username".into()))?;
    let password = query
        .get("password")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing password".into()))?;
    let action = query.get("action").cloned();

    let creds = verify_creds(&username, &config)?;

    // Forward query params with real username.
    let mut params: Vec<(String, String)> = vec![
        ("username".into(), creds.actual_username.clone()),
        ("password".into(), password),
    ];
    if let Some(act) = action {
        params.push(("action".into(), act));
    }
    for (k, v) in &query {
        if !["username", "password", "action", "api_password"].contains(&k.as_str()) {
            params.push((k.clone(), v.clone()));
        }
    }
    let qs = build_query_string(&params);
    let upstream_url = format!("{}player_api.php?{qs}", creds.upstream_base);

    tracing::info!(
        "XC player_api.php: upstream={}",
        safe_upstream_host(&creds.upstream_base)
    );

    let (body, content_type) = forward_api_request(
        &upstream_url,
        &req,
        &stream_manager,
        &creds.upstream_base,
        &creds.actual_username,
        creds.api_password.as_deref(),
        &config.server.path,
    )
    .await?;

    Ok(HttpResponse::Ok().content_type(content_type).body(body))
}

// ---------------------------------------------------------------------------
// /xmltv.php
// ---------------------------------------------------------------------------

pub async fn xmltv_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    let query = query_map(&req);

    let username = query
        .get("username")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing username".into()))?;
    let password = query
        .get("password")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing password".into()))?;

    let creds = verify_creds(&username, &config)?;

    let mut params: Vec<(String, String)> = vec![
        ("username".into(), creds.actual_username.clone()),
        ("password".into(), password),
    ];
    for (k, v) in &query {
        if !["username", "password", "api_password"].contains(&k.as_str()) {
            params.push((k.clone(), v.clone()));
        }
    }
    let qs = build_query_string(&params);
    let upstream_url = format!("{}xmltv.php?{qs}", creds.upstream_base);

    tracing::info!(
        "XC xmltv.php: upstream={}",
        safe_upstream_host(&creds.upstream_base)
    );

    let host = safe_upstream_host(&creds.upstream_base);
    let raw = stream_manager
        .fetch_bytes(upstream_url.clone(), HeaderMap::new())
        .await
        .map_err(|e| sanitize_upstream_error(e, &upstream_url, &host))?;

    Ok(HttpResponse::Ok()
        .content_type("application/xml; charset=utf-8")
        .body(raw))
}

// ---------------------------------------------------------------------------
// /get.php  →  redirect to HLS manifest proxy
// ---------------------------------------------------------------------------

pub async fn get_playlist_handler(
    req: HttpRequest,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    let query = query_map(&req);

    let username = query
        .get("username")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing username".into()))?;
    let password = query
        .get("password")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing password".into()))?;
    let output_type = query
        .get("type")
        .cloned()
        .unwrap_or_else(|| "m3u_plus".into());
    let output = query.get("output").cloned().unwrap_or_else(|| "ts".into());

    let creds = verify_creds(&username, &config)?;

    let mut params: Vec<(String, String)> = vec![
        ("username".into(), creds.actual_username.clone()),
        ("password".into(), password),
        ("type".into(), output_type),
        ("output".into(), output),
    ];
    for (k, v) in &query {
        if !["username", "password", "type", "output", "api_password"].contains(&k.as_str()) {
            params.push((k.clone(), v.clone()));
        }
    }
    let qs = build_query_string(&params);
    let upstream_url = format!("{}get.php?{qs}", creds.upstream_base);

    Ok(hls_redirect(
        &req,
        &config,
        &upstream_url,
        creds.api_password.as_deref(),
    ))
}

// ---------------------------------------------------------------------------
// /panel_api.php
// ---------------------------------------------------------------------------

pub async fn panel_api_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    let query = query_map(&req);

    let username = query
        .get("username")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing username".into()))?;
    let password = query
        .get("password")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing password".into()))?;

    let creds = verify_creds(&username, &config)?;

    let mut params: Vec<(String, String)> = vec![
        ("username".into(), creds.actual_username.clone()),
        ("password".into(), password),
    ];
    for (k, v) in &query {
        if !["username", "password", "api_password"].contains(&k.as_str()) {
            params.push((k.clone(), v.clone()));
        }
    }
    let qs = build_query_string(&params);
    let upstream_url = format!("{}panel_api.php?{qs}", creds.upstream_base);

    tracing::info!(
        "XC panel_api.php: upstream={}",
        safe_upstream_host(&creds.upstream_base)
    );

    let (body, content_type) = forward_api_request(
        &upstream_url,
        &req,
        &stream_manager,
        &creds.upstream_base,
        &creds.actual_username,
        creds.api_password.as_deref(),
        &config.server.path,
    )
    .await?;

    Ok(HttpResponse::Ok().content_type(content_type).body(body))
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// Register every Xtream Codes route. Call this after all other scopes: the
/// short `/{username}/{password}/{stream_id}` forms are a catch-all.
pub fn configure_routes(cfg: &mut web::ServiceConfig) {
    macro_rules! get_head {
        ($path:expr, $handler:ident) => {
            cfg.route($path, web::get().to($handler))
                .route($path, web::head().to($handler));
        };
    }
    macro_rules! catch_all {
        ($path:expr, $handler:ident) => {
            cfg.route(
                $path,
                web::get()
                    .guard(guard::fn_guard(not_internal_prefix))
                    .to($handler),
            )
            .route(
                $path,
                web::head()
                    .guard(guard::fn_guard(not_internal_prefix))
                    .to($handler),
            );
        };
    }

    cfg.route("/player_api.php", web::get().to(player_api_handler))
        .route("/xmltv.php", web::get().to(xmltv_handler))
        .route("/get.php", web::get().to(get_playlist_handler))
        .route("/panel_api.php", web::get().to(panel_api_handler));

    get_head!(
        "/live/{username}/{password}/{stream_id}.{ext}",
        live_stream_handler
    );
    get_head!(
        "/live/{username}/{password}/{stream_id}",
        live_stream_no_ext_handler
    );
    get_head!(
        "/movie/{username}/{password}/{stream_id}.{ext}",
        movie_stream_handler
    );
    get_head!(
        "/movie/{username}/{password}/{stream_id}",
        movie_stream_no_ext_handler
    );
    get_head!(
        "/series/{username}/{password}/{stream_id}/{season}/{episode}.{ext}",
        series_stream_handler
    );
    get_head!(
        "/series/{username}/{password}/{stream_id}.{ext}",
        series_short_stream_handler
    );
    get_head!(
        "/series/{username}/{password}/{stream_id}",
        series_short_no_ext_handler
    );
    get_head!(
        "/timeshift/{username}/{password}/{duration}/{start}/{stream_id}.{ext}",
        timeshift_stream_handler
    );
    get_head!("/streaming/timeshift.php", streaming_timeshift_handler);
    get_head!("/hls/{token}/{stream_id}.{ext}", hls_token_stream_handler);
    get_head!("/hls/{username}/_panel/{path:.*}", hls_panel_link_handler);
    get_head!(
        "/hls/{username}/{password}/{stream_id}.{ext}",
        hls_stream_handler
    );
    get_head!(
        "/hls/{username}/{password}/{stream_id}",
        hls_stream_no_ext_handler
    );
    get_head!(
        "/hlsr/{token}/{username}/{password}/{channel_id}/{start}/{end}/index.m3u8",
        hlsr_stream_handler
    );
    catch_all!(
        "/{username}/{password}/{stream_id}.{ext}",
        short_stream_with_ext_handler
    );
    catch_all!("/{username}/{password}/{stream_id}", short_stream_handler);
}

/// Keeps the short-stream catch-all away from internal scope prefixes.
fn not_internal_prefix(ctx: &guard::GuardContext<'_>) -> bool {
    let first_seg = ctx
        .head()
        .uri
        .path()
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    !matches!(
        first_seg,
        "proxy"
            | "extractor"
            | "playlist"
            | "speedtest"
            | "health"
            | "metrics"
            | "hls"
            | "streaming"
    )
}

// ---------------------------------------------------------------------------
// Stream route handlers
// ---------------------------------------------------------------------------

/// Common tail of every path-based stream route: check the packed username,
/// build the upstream path and either redirect (HLS playlists) or relay.
async fn serve_stream(
    req: &HttpRequest,
    stream_manager: &StreamManager,
    config: &Config,
    metrics: &Arc<AppMetrics>,
    username: &str,
    upstream_path: impl FnOnce(&str) -> String,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics
        .proxy_stream_requests
        .fetch_add(1, Ordering::Relaxed);

    let creds = verify_creds(username, config)?;
    let stream_path = upstream_path(&encode_segment(&creds.actual_username));
    let upstream_url = build_upstream_url(&creds.upstream_base, &stream_path);

    tracing::info!(
        "XC stream: upstream={}",
        safe_upstream_host(&creds.upstream_base)
    );

    // A raw playlist would hand upstream URLs to the player.
    if stream_path.ends_with(".m3u8") || stream_path.ends_with(".m3u") {
        return Ok(hls_redirect(
            req,
            config,
            &upstream_url,
            creds.api_password.as_deref(),
        ));
    }

    proxy_stream_response(&upstream_url, req, stream_manager, metrics).await
}

pub async fn live_stream_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id, ext) = path.into_inner();
    let [password, stream_id, ext] = [password, stream_id, ext].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| variant_path("live", user, &password, &stream_id, Some(&ext)),
    )
    .await
}

pub async fn live_stream_no_ext_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id) = path.into_inner();
    let [password, stream_id] = [password, stream_id].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| variant_path("live", user, &password, &stream_id, None),
    )
    .await
}

pub async fn movie_stream_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id, ext) = path.into_inner();
    let [password, stream_id, ext] = [password, stream_id, ext].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| variant_path("movie", user, &password, &stream_id, Some(&ext)),
    )
    .await
}

pub async fn movie_stream_no_ext_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id) = path.into_inner();
    let [password, stream_id] = [password, stream_id].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| variant_path("movie", user, &password, &stream_id, None),
    )
    .await
}

pub async fn series_stream_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String, String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id, season, episode, ext) = path.into_inner();
    let [password, stream_id, season, episode, ext] =
        [password, stream_id, season, episode, ext].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| series_episode_path(user, &password, &stream_id, &season, &episode, &ext),
    )
    .await
}

pub async fn series_short_stream_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id, ext) = path.into_inner();
    let [password, stream_id, ext] = [password, stream_id, ext].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| variant_path("series", user, &password, &stream_id, Some(&ext)),
    )
    .await
}

pub async fn series_short_no_ext_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id) = path.into_inner();
    let [password, stream_id] = [password, stream_id].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| variant_path("series", user, &password, &stream_id, None),
    )
    .await
}

pub async fn timeshift_stream_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String, String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, duration, start, stream_id, ext) = path.into_inner();
    let [password, duration, start, stream_id, ext] =
        [password, duration, start, stream_id, ext].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| timeshift_path(user, &password, &duration, &start, &stream_id, &ext),
    )
    .await
}

/// `/hls/{username}/{password}/{stream_id}.{ext}`
pub async fn hls_stream_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id, ext) = path.into_inner();
    let [password, stream_id, ext] = [password, stream_id, ext].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| variant_path("hls", user, &password, &stream_id, Some(&ext)),
    )
    .await
}

pub async fn hls_stream_no_ext_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id) = path.into_inner();
    let [password, stream_id] = [password, stream_id].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| variant_path("hls", user, &password, &stream_id, None),
    )
    .await
}

/// `/hls/{token}/{stream_id}.{ext}` where the token is a packed XC username.
pub async fn hls_token_stream_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, stream_id, ext) = path.into_inner();
    let [stream_id, ext] = [stream_id, ext].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| format!("hls/{user}/{stream_id}.{ext}"),
    )
    .await
}

/// `/hls/{username}/_panel/{path}`: a `/hls/{path}` link the panel gave out,
/// which names no user of its own (see `rewrite_urls_for_api`).
pub async fn hls_panel_link_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String)>,
) -> AppResult<HttpResponse> {
    let (username, path) = path.into_inner();
    let path: Vec<String> = path.split('/').map(encode_segment).collect();
    serve_stream(&req, &stream_manager, &config, &metrics, &username, |_| {
        format!("hls/{}", path.join("/"))
    })
    .await
}

/// `/hlsr/{token}/{username}/{password}/{channel_id}/{start}/{end}/index.m3u8`
pub async fn hlsr_stream_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String, String, String, String)>,
) -> AppResult<HttpResponse> {
    let (token, username, password, channel_id, start, end) = path.into_inner();
    let [token, password, channel_id, start, end] =
        [token, password, channel_id, start, end].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| format!("hlsr/{token}/{user}/{password}/{channel_id}/{start}/{end}/index.m3u8"),
    )
    .await
}

/// Short form `/{username}/{password}/{stream_id}`.
pub async fn short_stream_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id) = path.into_inner();
    let [password, stream_id] = [password, stream_id].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| variant_path("", user, &password, &stream_id, None),
    )
    .await
}

pub async fn short_stream_with_ext_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    path: web::Path<(String, String, String, String)>,
) -> AppResult<HttpResponse> {
    let (username, password, stream_id, ext) = path.into_inner();
    let [password, stream_id, ext] = [password, stream_id, ext].map(|s| encode_segment(&s));
    serve_stream(
        &req,
        &stream_manager,
        &config,
        &metrics,
        &username,
        |user| variant_path("", user, &password, &stream_id, Some(&ext)),
    )
    .await
}

/// `/streaming/timeshift.php?username=…&password=…&stream=…&start=…&duration=…`
pub async fn streaming_timeshift_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics
        .proxy_stream_requests
        .fetch_add(1, Ordering::Relaxed);

    let query = query_map(&req);
    let username = query
        .get("username")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing username".into()))?;
    let password = query
        .get("password")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing password".into()))?;
    let creds = verify_creds(&username, &config)?;

    let mut params: Vec<(String, String)> = vec![
        ("username".into(), creds.actual_username.clone()),
        ("password".into(), password),
    ];
    for (k, v) in &query {
        if !["username", "password", "api_password"].contains(&k.as_str()) {
            params.push((k.clone(), v.clone()));
        }
    }
    let qs = build_query_string(&params);
    let upstream_url = format!("{}streaming/timeshift.php?{qs}", creds.upstream_base);

    tracing::info!(
        "XC streaming/timeshift.php: upstream={}",
        safe_upstream_host(&creds.upstream_base)
    );

    proxy_stream_response(&upstream_url, &req, &stream_manager, &metrics).await
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

async fn proxy_stream_response(
    upstream_url: &str,
    req: &HttpRequest,
    stream_manager: &StreamManager,
    metrics: &Arc<AppMetrics>,
) -> AppResult<HttpResponse> {
    let headers = pass_through_headers(req);
    let is_head = req.method() == actix_web::http::Method::HEAD;
    let method = if is_head {
        reqwest::Method::HEAD
    } else {
        reqwest::Method::GET
    };

    // The per-host slot is taken before dispatching (XC panels limit
    // connections). Errors name the host only: the URL carries credentials.
    let sanitize = |e| sanitize_upstream_error(e, upstream_url, &safe_upstream_host(upstream_url));
    let permit = stream_manager
        .acquire_host_permit(upstream_url)
        .await
        .map_err(sanitize)?;
    let upstream = stream_manager
        .forward_request(method, upstream_url.to_string(), headers, Bytes::new())
        .await
        .map_err(sanitize)?;

    let upstream_status = upstream.status().as_u16();
    let mapped_status = map_upstream_status(upstream_status);
    let upstream_headers = upstream.headers().clone();

    let mut resp = HttpResponse::build(
        actix_web::http::StatusCode::from_u16(mapped_status)
            .unwrap_or(actix_web::http::StatusCode::BAD_GATEWAY),
    );

    for (name, value) in upstream_headers.iter() {
        let n = name.as_str();
        if matches!(
            n,
            "content-type"
                | "accept-ranges"
                | "content-range"
                | "last-modified"
                | "etag"
                | "retry-after"
        ) {
            if let Ok(v) = actix_web::http::header::HeaderValue::from_bytes(value.as_bytes()) {
                resp.insert_header((n, v));
            }
        } else if n == "set-cookie" {
            if let Ok(v) = actix_web::http::header::HeaderValue::from_bytes(value.as_bytes()) {
                resp.append_header(("set-cookie", v));
            }
        }
    }

    let content_length = upstream_headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());

    if is_head {
        let empty_stream = Box::pin(stream::empty::<Result<Bytes, std::io::Error>>());
        match content_length {
            Some(content_length) => Ok(resp
                .no_chunking(content_length)
                .body(SizedStream::new(content_length, empty_stream))),
            None => Ok(resp.streaming(empty_stream)),
        }
    } else {
        // As in `create_stream`: the slot is held by the body for a bounded
        // time so that endless live streams cannot exhaust the host.
        let done_tx = permit.map(|permit| {
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(MAX_PERMIT_HOLD, done_rx).await;
                drop(permit);
            });
            done_tx
        });
        let metrics_clone = Arc::clone(metrics);
        let stream = upstream.bytes_stream().map(move |chunk| {
            let _keep = &done_tx;
            let chunk =
                chunk.map_err(|e| AppError::Proxy(format!("Stream error: {}", e.without_url())));
            if let Ok(ref bytes) = chunk {
                metrics_clone.add_bytes_out(bytes.len() as u64);
            }
            chunk
        });
        let response_stream = ResponseStream::new(stream);
        if let Some(content_length) = content_length.filter(|&n| n > 0) {
            Ok(resp
                .no_chunking(content_length)
                .body(SizedStream::new(content_length, response_stream)))
        } else {
            Ok(resp.streaming(response_stream))
        }
    }
}

fn build_query_string(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ProxyConfig, ProxyRouteConfig};
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn e1_path_segments_keep_the_upstream_url_shape() {
        assert_eq!(encode_segment("p#a?s/s%41"), "p%23a%3Fs%2Fs%2541");
        assert_eq!(encode_segment("2024-01-01:10-00"), "2024-01-01:10-00");
        let path = variant_path(
            "live",
            &encode_segment("u"),
            &encode_segment(".."),
            "7",
            None,
        );
        let url = url::Url::parse(&build_upstream_url("http://panel.example", &path)).unwrap();
        assert!(url.path().starts_with("/live/u/") && url.path().ends_with("/7"));
    }

    fn test_proxy_config() -> ProxyConfig {
        ProxyConfig {
            connect_timeout: 5,
            buffer_size: 8192,
            follow_redirects: true,
            proxy_url: None,
            all_proxy: false,
            transport_routes: HashMap::<String, ProxyRouteConfig>::new(),
            request_timeout_factor: 8,
            max_concurrent_per_host: 0,
            pool_idle_timeout: 5,
            pool_max_idle_per_host: 5,
            body_read_timeout: 5,
        }
    }

    async fn spawn_upstream() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let response = if path == "/head" {
                        concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: video/mp2t\r\n",
                            "Content-Length: 12345\r\n",
                            "Connection: close\r\n\r\n"
                        )
                        .to_string()
                    } else if path == "/head-no-length" {
                        concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: video/mp2t\r\n",
                            "Connection: close\r\n\r\n"
                        )
                        .to_string()
                    } else if path == "/missing" {
                        concat!(
                            "HTTP/1.1 404 Not Found\r\n",
                            "Content-Type: text/plain\r\n",
                            "Content-Length: 0\r\n",
                            "Connection: close\r\n\r\n"
                        )
                        .to_string()
                    } else if path == "/unauthorized" {
                        concat!(
                            "HTTP/1.1 401 Unauthorized\r\n",
                            "Content-Length: 0\r\n",
                            "Connection: close\r\n\r\n"
                        )
                        .to_string()
                    } else if path == "/range-not-satisfiable" {
                        concat!(
                            "HTTP/1.1 416 Range Not Satisfiable\r\n",
                            "Content-Range: bytes */20\r\n",
                            "Content-Length: 0\r\n",
                            "Connection: close\r\n\r\n"
                        )
                        .to_string()
                    } else if path == "/too-many" {
                        concat!(
                            "HTTP/1.1 429 Too Many Requests\r\n",
                            "Retry-After: 7\r\n",
                            "Content-Length: 0\r\n",
                            "Connection: close\r\n\r\n"
                        )
                        .to_string()
                    } else {
                        concat!(
                            "HTTP/1.1 206 Partial Content\r\n",
                            "Content-Type: video/mp2t\r\n",
                            "Accept-Ranges: bytes\r\n",
                            "Content-Range: bytes 0-4/20\r\n",
                            "Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
                            "ETag: \"abc123\"\r\n",
                            "Content-Length: 5\r\n",
                            "Connection: close\r\n\r\n",
                            "hello"
                        )
                        .to_string()
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[actix_web::test]
    async fn proxy_stream_response_streams_body_and_forwards_headers() {
        let base_url = spawn_upstream().await;
        let manager = StreamManager::new(test_proxy_config());
        let metrics = AppMetrics::new();
        let req = actix_web::test::TestRequest::get()
            .uri("/")
            .to_http_request();

        let resp = proxy_stream_response(&format!("{base_url}/stream"), &req, &manager, &metrics)
            .await
            .unwrap();

        assert_eq!(resp.status(), actix_web::http::StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.headers().get("content-type").unwrap(), "video/mp2t");
        assert_eq!(resp.headers().get("accept-ranges").unwrap(), "bytes");
        assert_eq!(resp.headers().get("content-range").unwrap(), "bytes 0-4/20");
        assert_eq!(
            resp.headers().get("last-modified").unwrap(),
            "Wed, 21 Oct 2015 07:28:00 GMT"
        );
        assert_eq!(resp.headers().get("etag").unwrap(), "\"abc123\"");
        assert_eq!(resp.headers().get("content-length").unwrap(), "5");

        let body = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
        assert_eq!(&body[..], b"hello");
        assert_eq!(metrics.bytes_out.load(Ordering::Relaxed), 5);
    }

    #[actix_web::test]
    async fn proxy_stream_response_head_skips_body_and_keeps_content_length() {
        let base_url = spawn_upstream().await;
        let manager = StreamManager::new(test_proxy_config());
        let metrics = AppMetrics::new();
        let req = actix_web::test::TestRequest::with_uri("/")
            .method(actix_web::http::Method::HEAD)
            .to_http_request();

        let resp = proxy_stream_response(&format!("{base_url}/head"), &req, &manager, &metrics)
            .await
            .unwrap();

        assert_eq!(resp.status(), actix_web::http::StatusCode::OK);
        assert_eq!(resp.headers().get("content-type").unwrap(), "video/mp2t");
        assert_eq!(resp.headers().get("content-length").unwrap(), "12345");

        let body = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
        assert!(body.is_empty());
        assert_eq!(metrics.bytes_out.load(Ordering::Relaxed), 0);
    }

    #[actix_web::test]
    async fn proxy_stream_response_head_without_content_length_omits_length() {
        let base_url = spawn_upstream().await;
        let manager = StreamManager::new(test_proxy_config());
        let metrics = AppMetrics::new();
        let req = actix_web::test::TestRequest::with_uri("/")
            .method(actix_web::http::Method::HEAD)
            .to_http_request();

        let resp = proxy_stream_response(
            &format!("{base_url}/head-no-length"),
            &req,
            &manager,
            &metrics,
        )
        .await
        .unwrap();

        assert_eq!(resp.status(), actix_web::http::StatusCode::OK);
        assert_eq!(resp.headers().get("content-type").unwrap(), "video/mp2t");
        assert!(
            resp.headers().get("content-length").is_none(),
            "HEAD without upstream content-length must not claim length 0"
        );

        let body = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
        assert!(body.is_empty());
        assert_eq!(metrics.bytes_out.load(Ordering::Relaxed), 0);
    }

    #[actix_web::test]
    async fn e1_xtream_preserves_4xx_and_maps_401_and_5xx() {
        let base_url = spawn_upstream().await;
        let manager = StreamManager::new(test_proxy_config());
        let metrics = AppMetrics::new();
        let req = actix_web::test::TestRequest::get()
            .uri("/")
            .to_http_request();

        let missing =
            proxy_stream_response(&format!("{base_url}/missing"), &req, &manager, &metrics)
                .await
                .unwrap();
        assert_eq!(missing.status(), actix_web::http::StatusCode::NOT_FOUND);

        let unauthorized = proxy_stream_response(
            &format!("{base_url}/unauthorized"),
            &req,
            &manager,
            &metrics,
        )
        .await
        .unwrap();
        assert_eq!(
            unauthorized.status(),
            actix_web::http::StatusCode::BAD_GATEWAY
        );

        let range = proxy_stream_response(
            &format!("{base_url}/range-not-satisfiable"),
            &req,
            &manager,
            &metrics,
        )
        .await
        .unwrap();
        assert_eq!(
            range.status(),
            actix_web::http::StatusCode::RANGE_NOT_SATISFIABLE
        );
        assert_eq!(range.headers().get("content-range").unwrap(), "bytes */20");

        let too_many =
            proxy_stream_response(&format!("{base_url}/too-many"), &req, &manager, &metrics)
                .await
                .unwrap();
        assert_eq!(
            too_many.status(),
            actix_web::http::StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(too_many.headers().get("retry-after").unwrap(), "7");
    }

    #[test]
    fn e1_xtream_paths_cover_all_route_shapes() {
        assert_eq!(
            variant_path("live", "alice", "pw", "1", Some("ts")),
            "live/alice/pw/1.ts"
        );
        assert_eq!(
            variant_path("movie", "alice", "pw", "2", None),
            "movie/alice/pw/2"
        );
        assert_eq!(
            variant_path("series", "alice", "pw", "3", Some("mp4")),
            "series/alice/pw/3.mp4"
        );
        assert_eq!(
            variant_path("", "alice", "pw", "4", Some("mkv")),
            "alice/pw/4.mkv"
        );
        assert_eq!(
            series_episode_path("alice", "pw", "3", "1", "2", "mp4"),
            "series/alice/pw/3/1/2.mp4"
        );
        assert_eq!(
            timeshift_path("alice", "pw", "60", "2024-01-01", "5", "ts"),
            "timeshift/alice/pw/60/2024-01-01/5.ts"
        );
        assert_eq!(map_upstream_status(404), 404);
        assert_eq!(map_upstream_status(410), 410);
        assert_eq!(map_upstream_status(403), 403);
        assert_eq!(map_upstream_status(429), 429);
        assert_eq!(map_upstream_status(416), 416);
        assert_eq!(map_upstream_status(401), 502);
        assert_eq!(map_upstream_status(407), 502);
        assert_eq!(map_upstream_status(500), 502);
    }

    /// Upstream that answers every request with its request line as the body.
    async fn spawn_echo() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let line = request.lines().next().unwrap_or("");
                    let body = line.trim_end_matches(" HTTP/1.1");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    fn open_config() -> Arc<Config> {
        Arc::new(
            serde_json::from_value(serde_json::json!({
                "server": {"host": "127.0.0.1", "port": 8888, "workers": 1, "path": ""},
                "proxy": test_proxy_config_json(),
                "auth": {"api_password": ""},
            }))
            .unwrap(),
        )
    }

    fn test_proxy_config_json() -> serde_json::Value {
        serde_json::json!({
            "connect_timeout": 5,
            "buffer_size": 8192,
            "follow_redirects": true,
            "all_proxy": false,
            "transport_routes": {},
        })
    }

    #[actix_web::test]
    async fn e1_xtream_routes_reach_the_matching_upstream_path() {
        let base = spawn_echo().await;
        let user = crate::xtream::auth::encode_username_token(&base, "alice", None);
        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(web::Data::new(StreamManager::new(test_proxy_config())))
                .app_data(web::Data::new(open_config()))
                .app_data(web::Data::new(AppMetrics::new()))
                .configure(configure_routes),
        )
        .await;

        let cases = [
            ("/live/U/pw/1.ts", "/live/alice/pw/1.ts"),
            ("/live/U/pw/1", "/live/alice/pw/1"),
            ("/movie/U/pw/2.mp4", "/movie/alice/pw/2.mp4"),
            ("/movie/U/pw/2", "/movie/alice/pw/2"),
            ("/series/U/pw/3.mkv", "/series/alice/pw/3.mkv"),
            ("/series/U/pw/3", "/series/alice/pw/3"),
            ("/series/U/pw/3/1/2.mp4", "/series/alice/pw/3/1/2.mp4"),
            ("/U/pw/4", "/alice/pw/4"),
            ("/U/pw/4.ts", "/alice/pw/4.ts"),
            (
                "/timeshift/U/pw/60/2024-01-01/5.ts",
                "/timeshift/alice/pw/60/2024-01-01/5.ts",
            ),
            (
                "/streaming/timeshift.php?username=U&password=pw&stream=5&duration=60",
                "/streaming/timeshift.php?username=alice&password=pw&duration=60&stream=5",
            ),
            ("/hls/U/6.ts", "/hls/alice/6.ts"),
            ("/hls/U/pw/6.ts", "/hls/alice/pw/6.ts"),
            ("/hls/U/pw/6", "/hls/alice/pw/6"),
        ];
        for (path, upstream) in cases {
            for method in [actix_web::http::Method::GET, actix_web::http::Method::HEAD] {
                let req = actix_web::test::TestRequest::with_uri(&path.replace('U', &user))
                    .method(method.clone())
                    .to_request();
                let resp = actix_web::test::call_service(&app, req).await;
                assert_eq!(resp.status(), 200, "{method} {path}");
                if method == actix_web::http::Method::GET {
                    let body = actix_web::test::read_body(resp).await;
                    assert_eq!(
                        String::from_utf8_lossy(&body),
                        format!("GET {upstream}"),
                        "{path}"
                    );
                }
            }
        }

        // Playlists are handed to the HLS proxy instead of being relayed raw.
        for (path, upstream) in [
            ("/live/U/pw/1.m3u8", "live/alice/pw/1.m3u8"),
            ("/U/pw/4.m3u8", "alice/pw/4.m3u8"),
            ("/hls/U/6.m3u8", "hls/alice/6.m3u8"),
            (
                "/hlsr/tok/U/pw/7/0/10/index.m3u8",
                "hlsr/tok/alice/pw/7/0/10/index.m3u8",
            ),
        ] {
            let req =
                actix_web::test::TestRequest::with_uri(&path.replace('U', &user)).to_request();
            let resp = actix_web::test::call_service(&app, req).await;
            assert_eq!(resp.status(), 302, "{path}");
            let location = resp.headers().get("location").unwrap().to_str().unwrap();
            let expected = url_encode(&format!("{base}/{upstream}")).into_owned();
            assert!(
                location.ends_with(&format!("d={expected}")),
                "{path}: {location}"
            );
        }
    }

    #[actix_web::test]
    async fn e1_connection_failure_does_not_expose_upstream_credentials() {
        let manager = StreamManager::new(test_proxy_config());
        let metrics = AppMetrics::new();
        let req = actix_web::test::TestRequest::get().to_http_request();
        // Port 1 refuses the connection.
        let err = proxy_stream_response(
            "http://127.0.0.1:1/live/alice/s3cret/1.ts",
            &req,
            &manager,
            &metrics,
        )
        .await
        .expect_err("must fail");
        let text = err.to_string();
        assert!(
            !text.contains("s3cret") && !text.contains("alice"),
            "{text}"
        );
    }
}
