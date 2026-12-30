//! Actix-web route handlers for DASH/MPD proxy endpoints.
//!
//! Routes (registered under `/proxy/mpd` in `main.rs`):
//! - `GET /manifest` — fetch MPD, convert to HLS master manifest
//! - `GET /playlist`  — fetch MPD, build HLS media playlist for a specific profile
//! - `GET /segment`   — proxy a DASH media segment (fMP4)
//! - `GET /segment.{ext}` — same as above with explicit extension
//! - `GET /init`      — proxy a DASH init segment (EXT-X-MAP)

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use actix_web::{web, HttpRequest, HttpResponse};
use dashmap::DashMap;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sha2::{Digest, Sha256};

use crate::{
    auth::encryption::ProxyData,
    cache::local::LocalCache,
    config::Config,
    error::{AppError, AppResult},
    metrics::AppMetrics,
    mpd::{
        parser::{parse_mpd, MpdDocument},
        processor::{
            build_hls_master, build_hls_media_playlist, link_bytes, parse_mpd_document_filtered,
            parse_sidx_fragments, parse_skip_ranges, select_profile_indices, MpdProfile,
            MpdProxyParams, MpdSegment, ParsedMpd,
        },
        segment::UrlBudget,
        timeline::parse_duration,
    },
    proxy::stream::StreamManager,
    utils::base64_url::decode_base64_url,
    utils::url::public_proxy_base_url,
};

// ---------------------------------------------------------------------------
// One-time warning for the unsupported remux_to_ts option
// ---------------------------------------------------------------------------

/// Emit the single WARN for `remux_to_ts` (unsupported: output stays fMP4).
pub fn warn_remux_unsupported_once() {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "remux_to_ts is not supported by this build; serving valid fMP4 HLS (EXT-X-MAP) instead"
        );
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn host_only(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_else(|| "<upstream>".to_string())
}

/// Build a HeaderMap from the `h_*` pass-headers in ProxyData.
fn build_request_headers(proxy_data: &ProxyData) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(map) = proxy_data
        .request_headers
        .as_ref()
        .and_then(|v| v.as_object())
    {
        for (k, v) in map {
            if let Some(val_str) = v.as_str() {
                if let (Ok(name), Ok(value)) =
                    (HeaderName::from_str(k), HeaderValue::from_str(val_str))
                {
                    headers.insert(name, value);
                }
            }
        }
    }
    headers
}

fn effective_destination(proxy_data: &ProxyData) -> AppResult<String> {
    let raw = proxy_data.destination.trim();
    if raw.is_empty() {
        return Err(AppError::BadRequest("Missing destination URL".into()));
    }
    let decoded = decode_base64_url(raw).unwrap_or_else(|| raw.to_string());
    if decoded.trim().is_empty() {
        return Err(AppError::BadRequest("Missing destination URL".into()));
    }
    Ok(decoded)
}

fn validate_hex_key_list(value: &str, name: &str, require_kid_len: bool) -> AppResult<()> {
    let mut seen = false;
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        seen = true;
        let cleaned = part.replace('-', "");
        if cleaned.is_empty()
            || cleaned.len() % 2 != 0
            || !cleaned.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(AppError::BadRequest(format!("Invalid {name} hex")));
        }
        let decoded = hex::decode(&cleaned)
            .map_err(|_| AppError::BadRequest(format!("Invalid {name} hex")))?;
        let valid_len = if require_kid_len {
            decoded.len() == 16
        } else {
            decoded.len() == 16 || decoded.len() == 32
        };
        if !valid_len {
            return Err(AppError::BadRequest(format!("Invalid {name} length")));
        }
    }
    if !seen {
        return Err(AppError::BadRequest(format!("Invalid {name} hex")));
    }
    Ok(())
}

fn build_proxy_params(
    proxy_data: &ProxyData,
    query: &HashMap<String, String>,
    config: &Config,
) -> AppResult<MpdProxyParams> {
    let pass_headers: HashMap<String, String> = proxy_data
        .request_headers
        .as_ref()
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();

    // Support combined kid:key,kid:key format passed as a single key= param.
    let mut key_id_opt = query
        .get("key_id")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let mut key_opt = query
        .get("key")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    if key_id_opt.is_none() {
        if let Some(k) = key_opt.clone() {
            if k.contains(':') {
                let pairs: Vec<&str> = k.split(',').collect();
                let mut ids = Vec::new();
                let mut keys = Vec::new();
                let mut all_pairs = !pairs.is_empty();
                for pair in &pairs {
                    if let Some((kid, key)) = pair.split_once(':') {
                        ids.push(kid.trim());
                        keys.push(key.trim());
                    } else {
                        all_pairs = false;
                        break;
                    }
                }
                if all_pairs {
                    key_id_opt = Some(ids.join(","));
                    key_opt = Some(keys.join(","));
                }
            }
        }
    }
    if key_opt.is_some() && key_id_opt.is_none() {
        return Err(AppError::BadRequest("key requires key_id".to_string()));
    }
    if let Some(kid) = key_id_opt.as_deref() {
        validate_hex_key_list(kid, "key_id", true)?;
    }
    if let Some(key) = key_opt.as_deref() {
        validate_hex_key_list(key, "key", false)?;
    }

    let mut response_headers: HashMap<String, String> = proxy_data
        .response_headers
        .as_ref()
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    for (k, v) in query {
        if let Some(stripped) = k.strip_prefix("r_") {
            response_headers
                .entry(stripped.to_string())
                .or_insert_with(|| v.clone());
        }
    }

    let x_headers: Vec<String> = query
        .get("x_headers")
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let remux_to_ts = query
        .get("remux_to_ts")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(config.mpd.remux_to_ts);
    if remux_to_ts {
        warn_remux_unsupported_once();
    }

    Ok(MpdProxyParams {
        api_password: config.auth.api_password.clone(),
        profile_id: query.get("profile_id").cloned(),
        pass_headers,
        key_id: key_id_opt,
        key: key_opt,
        resolution: query.get("resolution").cloned(),
        skip: query.get("skip").cloned(),
        start_offset: query
            .get("start_offset")
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite()),
        remux_to_ts,
        response_headers,
        x_headers,
        exp: proxy_data.exp,
        ip: proxy_data.ip.clone(),
    })
}

fn apply_response_overrides(mut resp: HttpResponse, params: &MpdProxyParams) -> HttpResponse {
    use actix_web::http::header::{HeaderName as ActixHeaderName, HeaderValue as ActixHeaderValue};
    for name in &params.x_headers {
        if let Ok(header_name) = ActixHeaderName::from_str(name) {
            resp.headers_mut().remove(&header_name);
        }
    }
    let mut headers: Vec<(&String, &String)> = params.response_headers.iter().collect();
    headers.sort_by(|a, b| a.0.cmp(b.0));
    for (key, value) in headers {
        if let (Ok(header_name), Ok(header_value)) = (
            ActixHeaderName::from_str(key),
            ActixHeaderValue::from_str(value),
        ) {
            resp.headers_mut().insert(header_name, header_value);
        }
    }
    resp
}

fn headers_cache_hash(headers: &HeaderMap) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (name, value) in headers {
        parts.push(format!(
            "{}:{}",
            name.as_str(),
            String::from_utf8_lossy(value.as_bytes())
        ));
    }
    parts.sort();
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize())
}

// ---------------------------------------------------------------------------
// Manifest cache envelope (per-entry expiry + post-redirect final URL)
// ---------------------------------------------------------------------------

const ENVELOPE_MAGIC: &[u8; 4] = b"MFM1";

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn encode_mpd_envelope(bytes: &bytes::Bytes, final_url: &str, ttl_ms: u64) -> bytes::Bytes {
    let url_bytes = final_url.as_bytes();
    let mut out = Vec::with_capacity(28 + url_bytes.len() + bytes.len());
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.extend_from_slice(&now_unix_ms().to_be_bytes());
    out.extend_from_slice(&ttl_ms.to_be_bytes());
    out.extend_from_slice(&(url_bytes.len().min(u32::MAX as usize) as u32).to_be_bytes());
    out.extend_from_slice(url_bytes);
    out.extend_from_slice(bytes);
    bytes::Bytes::from(out)
}

fn decode_mpd_envelope(raw: &bytes::Bytes) -> Option<(bytes::Bytes, String)> {
    if raw.len() < 28 {
        return None;
    }
    if &raw[..4] != ENVELOPE_MAGIC {
        return None;
    }
    let mut fetched_bytes = [0u8; 8];
    fetched_bytes.copy_from_slice(&raw[4..12]);
    let fetched_ms = u64::from_be_bytes(fetched_bytes);
    let mut ttl_bytes = [0u8; 8];
    ttl_bytes.copy_from_slice(&raw[12..20]);
    let ttl_ms = u64::from_be_bytes(ttl_bytes);
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&raw[20..24]);
    let url_len = u32::from_be_bytes(len_bytes) as usize;
    let url_start = 24usize;
    let url_end = url_start.checked_add(url_len)?;
    if url_end > raw.len() {
        return None;
    }
    let now = now_unix_ms();
    if now >= fetched_ms.saturating_add(ttl_ms) {
        return None;
    }
    let final_url = String::from_utf8(raw[url_start..url_end].to_vec()).ok()?;
    let bytes = bytes::Bytes::copy_from_slice(&raw[url_end..]);
    Some((bytes, final_url))
}

fn mpd_cache_ttl_ms(bytes: &bytes::Bytes) -> u64 {
    match parse_mpd(bytes) {
        Ok(doc) => {
            let is_live = doc
                .stream_type
                .as_deref()
                .map(|t| t.eq_ignore_ascii_case("dynamic"))
                .unwrap_or(false);
            if is_live {
                let min_update = doc
                    .minimum_update_period
                    .as_deref()
                    .map(parse_duration)
                    .filter(|v| v.is_finite() && *v >= 0.0);
                let ttl_sec = min_update.map(|v| v.min(2.0)).unwrap_or(2.0);
                (ttl_sec * 1000.0).round() as u64
            } else {
                30_000
            }
        }
        Err(_) => 30_000,
    }
}

const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

/// Fetch an MPD document, cached by URL + request headers with per-kind TTL.
async fn fetch_mpd_cached(
    sm: &StreamManager,
    cache: &LocalCache,
    url: &str,
    headers: HeaderMap,
) -> AppResult<(bytes::Bytes, String)> {
    let cache_key = format!("mpd|{}|{}", url, headers_cache_hash(&headers));
    if let Some(cached) = cache.get(&cache_key).await {
        if let Some((bytes, final_url)) = decode_mpd_envelope(&cached) {
            return Ok((bytes, final_url));
        }
    }
    let (fetched, final_url) = sm
        .fetch_manifest(url.to_string(), headers, MAX_MANIFEST_BYTES)
        .await
        .inspect_err(|_| {
            tracing::warn!("Failed to fetch MPD from {}", host_only(url));
        })?;
    let ttl_ms = mpd_cache_ttl_ms(&fetched);
    cache
        .set(cache_key, encode_mpd_envelope(&fetched, &final_url, ttl_ms))
        .await;
    Ok((fetched, final_url))
}

// ---------------------------------------------------------------------------
// Init segment cache
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CachedInit {
    bytes: bytes::Bytes,
    expires_at: Instant,
}

const MAX_CACHED_INIT_BYTES: usize = 1024 * 1024;

static INIT_CACHE: LazyLock<DashMap<String, CachedInit>> = LazyLock::new(DashMap::new);

async fn fetch_init_cached(
    sm: &StreamManager,
    url: &str,
    range: Option<&str>,
    headers: HeaderMap,
    ttl_secs: u64,
) -> AppResult<bytes::Bytes> {
    let key = format!(
        "init|{}|{}|{}",
        url,
        range.unwrap_or(""),
        headers_cache_hash(&headers)
    );
    if ttl_secs > 0 {
        let cached = INIT_CACHE.get(&key).map(|entry| {
            let expired = Instant::now() >= entry.expires_at;
            (entry.bytes.clone(), expired)
        });
        if let Some((bytes, false)) = cached {
            return Ok(bytes);
        }
    }
    let bytes = fetch_with_range(sm, url, range, headers).await?;
    // Only real init segments are kept, so the cache stays small.
    if ttl_secs > 0 && bytes.len() <= MAX_CACHED_INIT_BYTES {
        let now = Instant::now();
        INIT_CACHE.retain(|_, entry| entry.expires_at > now);
        if INIT_CACHE.len() >= 128 {
            INIT_CACHE.clear();
        }
        INIT_CACHE.insert(
            key,
            CachedInit {
                bytes: bytes.clone(),
                expires_at: Instant::now() + Duration::from_secs(ttl_secs),
            },
        );
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// SegmentBase SIDX expansion
// ---------------------------------------------------------------------------

async fn expand_segment_base_segments(
    profile: &mut MpdProfile,
    sm: &StreamManager,
    headers: HeaderMap,
    urls: &mut UrlBudget,
) {
    if profile.segments.len() != 1 || urls.exceeded() {
        return;
    }

    let seg = &profile.segments[0];
    let index_range = match seg.index_range.as_deref().filter(|r| !r.is_empty()) {
        Some(r) => r.to_string(),
        None => return,
    };
    let media_url = seg.media.clone();
    let init_range = seg.init_range.clone();

    let index_range_start: u64 = index_range
        .split('-')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    match fetch_with_range(sm, &media_url, Some(&index_range), headers).await {
        Ok(sidx_bytes) => {
            let fragments = parse_sidx_fragments(&sidx_bytes, index_range_start);

            if fragments.is_empty() {
                tracing::warn!(
                    "SIDX parse returned no fragments for {}, keeping single-segment fallback",
                    host_only(&media_url)
                );
                return;
            }

            // Every fragment repeats the file's links: count before copying.
            let each = link_bytes(profile, &profile.segments[0]);
            if !urls.charge(each.saturating_mul(fragments.len())) {
                return;
            }

            let new_segments: Vec<MpdSegment> = fragments
                .iter()
                .enumerate()
                .map(|(i, frag)| MpdSegment {
                    media: media_url.clone(),
                    number: (i + 1) as u64,
                    extinf: frag.duration_timescale as f64 / frag.timescale.max(1) as f64,
                    time: None,
                    duration_mpd_timescale: None,
                    start_unix: None,
                    program_date_time: None,
                    media_range: Some(format!("{}-{}", frag.start, frag.end)),
                    init_range: init_range.clone(),
                    index_range: None,
                })
                .collect();

            tracing::info!(
                "SegmentBase SIDX expanded {} fragments from {}",
                new_segments.len(),
                host_only(&media_url),
            );

            profile.segments = new_segments;
        }
        Err(e) => {
            tracing::warn!(
                "SIDX fetch failed for {} ({index_range}): {e} — keeping single-segment fallback",
                host_only(&media_url)
            );
        }
    }
}

/// Parse the MPD with segments for `profile_id` and its counterparts in every
/// other period, returning their indices.
fn parse_for_profile(
    doc: &MpdDocument,
    mpd_url: &str,
    profile_id: &str,
) -> (ParsedMpd, Vec<usize>) {
    let outline = parse_mpd_document_filtered(doc, mpd_url, &|_, _| false);
    let wanted: Vec<(usize, &str)> = select_profile_indices(&outline, profile_id)
        .into_iter()
        .filter_map(|i| outline.profiles.get(i))
        .map(|p| (p.period_index, p.id.as_str()))
        .collect();
    let parsed =
        parse_mpd_document_filtered(doc, mpd_url, &|period, id| wanted.contains(&(period, id)));
    let selected = select_profile_indices(&parsed, profile_id);
    (parsed, selected)
}

// ---------------------------------------------------------------------------
// GET /proxy/mpd/manifest
// ---------------------------------------------------------------------------

/// Fetch the upstream MPD, parse it, and return an HLS master manifest.
pub async fn mpd_manifest_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    mpd_cache: web::Data<LocalCache>,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics.mpd_requests.fetch_add(1, Ordering::Relaxed);
    let destination = effective_destination(&proxy_data)?;
    let proxy_base = public_proxy_base_url(&req, &config.server.path);
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    let params = build_proxy_params(&proxy_data, &query, &config)?;
    let request_headers = build_request_headers(&proxy_data);

    let (mpd_bytes, final_url) =
        fetch_mpd_cached(&stream_manager, &mpd_cache, &destination, request_headers).await?;

    let doc =
        parse_mpd(&mpd_bytes).map_err(|e| AppError::Mpd(format!("Failed to parse MPD: {e}")))?;

    // The master lists profiles only; segments are not needed.
    let parsed = parse_mpd_document_filtered(&doc, &final_url, &|_, _| false);
    parsed.urls.check().map_err(AppError::Mpd)?;
    // Links lead back to the requested address: where it redirects to may
    // expire, and the pass headers were meant for it.
    let hls = build_hls_master(&parsed, &proxy_base, &destination, &params);

    metrics.add_bytes_out(hls.len() as u64);
    let resp = HttpResponse::Ok()
        .content_type("application/vnd.apple.mpegurl")
        .insert_header(("cache-control", "no-cache, no-store"))
        .body(hls);
    Ok(apply_response_overrides(resp, &params))
}

// ---------------------------------------------------------------------------
// GET /proxy/mpd/playlist
// ---------------------------------------------------------------------------

/// Fetch the upstream MPD, parse segments for `profile_id`, and return an HLS
/// media playlist.
pub async fn mpd_playlist_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
    mpd_cache: web::Data<LocalCache>,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics.mpd_requests.fetch_add(1, Ordering::Relaxed);
    let destination = effective_destination(&proxy_data)?;
    let proxy_base = public_proxy_base_url(&req, &config.server.path);
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    let profile_id = query
        .get("profile_id")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing profile_id".into()))?;

    let params = build_proxy_params(&proxy_data, &query, &config)?;
    let request_headers = build_request_headers(&proxy_data);

    let (mpd_bytes, final_url) = fetch_mpd_cached(
        &stream_manager,
        &mpd_cache,
        &destination,
        request_headers.clone(),
    )
    .await?;

    let doc =
        parse_mpd(&mpd_bytes).map_err(|e| AppError::Mpd(format!("Failed to parse MPD: {e}")))?;

    let (mut parsed, selected) = parse_for_profile(&doc, &final_url, &profile_id);
    if selected.is_empty() {
        return Err(AppError::NotFound(format!(
            "Profile {profile_id} not found in MPD"
        )));
    }

    // For SegmentBase profiles with a SIDX index range, expand the single large-file
    // segment into per-fragment segments so seeking works without re-downloading from
    // the start of the file.
    for &idx in &selected {
        if let Some(profile_mut) = parsed.profiles.get_mut(idx) {
            expand_segment_base_segments(
                profile_mut,
                &stream_manager,
                request_headers.clone(),
                &mut parsed.urls,
            )
            .await;
        }
    }
    parsed.urls.check().map_err(AppError::Mpd)?;

    let matching: Vec<&MpdProfile> = selected
        .iter()
        .filter_map(|&idx| parsed.profiles.get(idx))
        .collect();

    if matching.is_empty() {
        return Err(AppError::NotFound(format!(
            "Profile {profile_id} not found in MPD"
        )));
    }

    let skip_ranges = params
        .skip
        .as_deref()
        .map(parse_skip_ranges)
        .unwrap_or_default();
    let start_offset = params.start_offset;

    let hls = build_hls_media_playlist(
        &parsed,
        &matching,
        &proxy_base,
        &format!("{destination}|{}", headers_cache_hash(&request_headers)),
        &params,
        &skip_ranges,
        start_offset,
        config.mpd.live_playlist_depth,
    );

    metrics.add_bytes_out(hls.len() as u64);
    let resp = HttpResponse::Ok()
        .content_type("application/vnd.apple.mpegurl")
        .insert_header(("cache-control", "no-cache, no-store"))
        .body(hls);
    Ok(apply_response_overrides(resp, &params))
}

// ---------------------------------------------------------------------------
// GET /proxy/mpd/segment  &  /proxy/mpd/segment.{ext}
// ---------------------------------------------------------------------------

/// Proxy a DASH media segment.
pub async fn mpd_segment_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics.mpd_requests.fetch_add(1, Ordering::Relaxed);
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    let init_url = query
        .get("init_url")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing init_url".into()))?;
    let segment_url = query
        .get("segment_url")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing segment_url".into()))?;
    let mime_type = query
        .get("mime_type")
        .cloned()
        .unwrap_or_else(|| "video/mp4".to_string());
    let use_map = query
        .get("use_map")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    let _is_live = query
        .get("is_live")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    let segment_range = query
        .get("segment_range")
        .filter(|v| !v.is_empty())
        .cloned();

    let params = build_proxy_params(&proxy_data, &query, &config)?;
    let request_headers = build_request_headers(&proxy_data);

    let key_id = params.key_id.clone();
    let key_val = params.key.clone();
    let has_drm_keys = key_id.is_some() && key_val.is_some();

    // Fetch the init segment only when needed: DRM always needs it for tenc/senc
    // state, and non-DRM concatenation needs it when use_map is false.
    let needs_init = has_drm_keys || (!use_map && !init_url.is_empty());
    let init_bytes = if needs_init {
        init_bytes_or_default(
            fetch_init_cached(
                &stream_manager,
                &init_url,
                query.get("init_range").map(String::as_str),
                request_headers.clone(),
                config.mpd.live_init_cache_ttl,
            )
            .await,
            has_drm_keys,
        )?
    } else {
        bytes::Bytes::new()
    };

    // -----------------------------------------------------------------------
    // DRM + SegmentBase: stream-decrypt the large media file
    // -----------------------------------------------------------------------
    #[cfg(feature = "drm")]
    if let (Some(ref kid), Some(ref k)) = (&key_id, &key_val) {
        if let Some(ref range) = segment_range {
            let kid_owned = kid.clone();
            let k_owned = k.clone();
            let range_owned = range.clone();
            let sm = stream_manager.clone();
            let seg_url = segment_url.clone();
            let req_hdrs = request_headers.clone();
            let use_map_val = use_map;
            let init_owned = init_bytes.clone();

            let out_stream = async_stream::stream! {
                use futures::StreamExt as _;
                let mut stream_headers = req_hdrs;
                let range_val = format!("bytes={}", range_owned);
                if let Ok(v) = HeaderValue::from_str(&range_val) {
                    stream_headers.insert(reqwest::header::RANGE, v);
                }
                let raw_stream = match sm.create_stream(seg_url, stream_headers, false).await {
                    Ok((status, _, Some(s))) if range_satisfied(status, &range_owned) => s,
                    Ok((status, _, Some(_))) => {
                        yield Err(AppError::Proxy(format!("CDN returned {status} for a byte range")));
                        return;
                    }
                    Ok((_, _, None)) => {
                        yield Err(AppError::Proxy("CDN returned empty body".to_string()));
                        return;
                    }
                    Err(e) => { yield Err(e); return; }
                };
                let decrypted = crate::drm::cenc::decrypt_segment_streaming(
                    init_owned, raw_stream, kid_owned, k_owned, !use_map_val,
                );
                let mut pinned = std::pin::pin!(decrypted);
                while let Some(item) = pinned.next().await {
                    yield item;
                }
            };

            let resp = HttpResponse::Ok()
                .content_type(mime_type_to_content_type(&mime_type))
                .force_close()
                .streaming(Box::pin(out_stream));
            return Ok(apply_response_overrides(resp, &params));
        }
    }

    // -----------------------------------------------------------------------
    // Non-DRM byte-range SegmentBase: stream instead of buffering
    // -----------------------------------------------------------------------
    if !has_drm_keys {
        if let Some(ref range) = segment_range {
            use futures::StreamExt as _;
            let mut stream_headers = request_headers.clone();
            let range_val = format!("bytes={}", range);
            if let Ok(v) = HeaderValue::from_str(&range_val) {
                stream_headers.insert(reqwest::header::RANGE, v);
            }
            let (status, _, upstream) = stream_manager
                .create_stream(segment_url.clone(), stream_headers, false)
                .await?;
            if !range_satisfied(status, range) {
                return Err(AppError::Upstream(format!(
                    "CDN returned {status} for a byte range"
                )));
            }
            let Some(upstream) = upstream else {
                return Err(AppError::Proxy("CDN returned empty body".to_string()));
            };
            let prepend_init = if use_map { None } else { Some(init_bytes) };
            let out_stream = async_stream::stream! {
                if let Some(init) = prepend_init {
                    if !init.is_empty() {
                        yield Ok(init);
                    }
                }
                let mut pinned = std::pin::pin!(upstream);
                while let Some(item) = pinned.next().await {
                    yield item;
                }
            };
            let resp = HttpResponse::Ok()
                .content_type(mime_type_to_content_type(&mime_type))
                .streaming(Box::pin(out_stream));
            return Ok(apply_response_overrides(resp, &params));
        }
    }

    // -----------------------------------------------------------------------
    // Non-streaming path: buffer the segment then decrypt / concatenate.
    // -----------------------------------------------------------------------
    let segment_bytes = fetch_with_range(
        &stream_manager,
        &segment_url,
        segment_range.as_deref(),
        request_headers.clone(),
    )
    .await?;

    #[cfg(feature = "drm")]
    if let (Some(ref kid), Some(ref k)) = (&key_id, &key_val) {
        let decrypted =
            crate::drm::cenc::decrypt_segment(&init_bytes, &segment_bytes, kid, k, !use_map)
                .map_err(AppError::Drm)?;
        metrics.add_bytes_out(decrypted.len() as u64);
        let resp = HttpResponse::Ok()
            .content_type(mime_type_to_content_type(&mime_type))
            .body(bytes::Bytes::from(decrypted));
        return Ok(apply_response_overrides(resp, &params));
    }

    // Non-DRM path
    let body: bytes::Bytes = if use_map || init_bytes.is_empty() {
        segment_bytes
    } else {
        let mut combined = bytes::BytesMut::with_capacity(init_bytes.len() + segment_bytes.len());
        combined.extend_from_slice(&init_bytes);
        combined.extend_from_slice(&segment_bytes);
        combined.freeze()
    };

    let content_type = mime_type_to_content_type(&mime_type);
    metrics.add_bytes_out(body.len() as u64);
    let resp = HttpResponse::Ok().content_type(content_type).body(body);
    Ok(apply_response_overrides(resp, &params))
}

// ---------------------------------------------------------------------------
// GET /proxy/mpd/init
// ---------------------------------------------------------------------------

/// Proxy a DASH initialization segment (EXT-X-MAP).
pub async fn mpd_init_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
    metrics: web::Data<Arc<AppMetrics>>,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics.mpd_requests.fetch_add(1, Ordering::Relaxed);
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    let init_url = query
        .get("init_url")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing init_url".into()))?;
    let mime_type = query
        .get("mime_type")
        .cloned()
        .unwrap_or_else(|| "video/mp4".to_string());

    let params = build_proxy_params(&proxy_data, &query, &config)?;
    let request_headers = build_request_headers(&proxy_data);

    let raw_init = fetch_init_cached(
        &stream_manager,
        &init_url,
        query.get("init_range").map(String::as_str),
        request_headers,
        config.mpd.live_init_cache_ttl,
    )
    .await?;

    let key_id = params.key_id.clone();
    let key_val = params.key.clone();

    #[cfg(feature = "drm")]
    let init_bytes: bytes::Bytes = if let (Some(ref kid), Some(ref k)) = (&key_id, &key_val) {
        let processed =
            crate::drm::cenc::process_drm_init_segment(&raw_init, kid, k).map_err(AppError::Drm)?;
        bytes::Bytes::from(processed)
    } else {
        raw_init
    };

    #[cfg(not(feature = "drm"))]
    let init_bytes: bytes::Bytes = {
        let _ = (&key_id, &key_val);
        raw_init
    };

    let content_type = mime_type_to_content_type(&mime_type);

    metrics.add_bytes_out(init_bytes.len() as u64);
    let resp = HttpResponse::Ok()
        .content_type(content_type)
        .insert_header(("cache-control", "no-cache"))
        .body(init_bytes);
    Ok(apply_response_overrides(resp, &params))
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Largest init/index range read into memory (media ranges are streamed).
const MAX_RANGED_FETCH_BYTES: u64 = 32 * 1024 * 1024;
const RANGED_FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// Fetch a resource, optionally restricted to a byte range via `Range` header.
async fn fetch_with_range(
    sm: &StreamManager,
    url: &str,
    range: Option<&str>,
    mut headers: HeaderMap,
) -> AppResult<bytes::Bytes> {
    let Some(range) = range.filter(|r| !r.is_empty()) else {
        return sm.fetch_bytes(url.to_string(), headers).await;
    };
    let (start, end) = range
        .split_once('-')
        .and_then(|(a, b)| Some((a.trim().parse::<u64>().ok()?, b.trim().parse::<u64>().ok()?)))
        .filter(|(a, b)| a <= b && b - a < MAX_RANGED_FETCH_BYTES)
        .ok_or_else(|| AppError::BadRequest("Invalid byte range".into()))?;
    if let Ok(v) = HeaderValue::from_str(&format!("bytes={start}-{end}")) {
        headers.insert(reqwest::header::RANGE, v);
    }
    let mut response = sm.make_request(url.to_string(), headers).await?;
    // An origin that ignores the range sends the whole file from byte 0: read
    // only as far as needed instead of loading a film into memory.
    let skip = if response.status() == reqwest::StatusCode::PARTIAL_CONTENT {
        0
    } else {
        start
    };
    if skip > MAX_RANGED_FETCH_BYTES {
        return Err(AppError::Upstream(
            "CDN ignored the requested byte range".to_string(),
        ));
    }
    let skip = skip as usize;
    let wanted = skip + (end - start + 1) as usize;
    let read = async {
        let mut body = bytes::BytesMut::new();
        while body.len() < wanted {
            match response.chunk().await {
                Ok(Some(chunk)) => body.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(e) => {
                    return Err(AppError::Proxy(format!(
                        "Failed to read upstream body: {}",
                        e.without_url()
                    )))
                }
            }
        }
        Ok(body.freeze())
    };
    let body = tokio::time::timeout(RANGED_FETCH_TIMEOUT, read)
        .await
        .map_err(|_| AppError::Proxy("Upstream body timed out".to_string()))??;
    if body.len() <= skip {
        return Err(AppError::Upstream(
            "CDN returned no data for a byte range".to_string(),
        ));
    }
    Ok(body.slice(skip..body.len().min(wanted)))
}

/// A 200 is only usable for a range that starts at the first byte; otherwise
/// the upstream ignored the range and would send the wrong bytes.
fn range_satisfied(status: reqwest::StatusCode, range: &str) -> bool {
    status == reqwest::StatusCode::PARTIAL_CONTENT
        || (status.is_success() && range.starts_with("0-"))
}

fn init_bytes_or_default(
    result: AppResult<bytes::Bytes>,
    has_drm_keys: bool,
) -> AppResult<bytes::Bytes> {
    match result {
        Ok(bytes) => Ok(bytes),
        Err(e) if has_drm_keys => Err(e),
        Err(_) => Ok(bytes::Bytes::new()),
    }
}

/// Map a DASH MIME type to an HTTP content-type string.
fn mime_type_to_content_type(mime_type: &str) -> &'static str {
    if mime_type.contains("mp2t") || mime_type.contains("mpeg-ts") {
        "video/mp2t"
    } else {
        "video/mp4"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_fetch_success_is_preserved() {
        let bytes = bytes::Bytes::from_static(b"init");
        let result = init_bytes_or_default(Ok(bytes.clone()), true).unwrap();
        assert_eq!(result, bytes);
    }

    #[test]
    fn init_fetch_failure_returns_error_with_drm_keys() {
        let result = init_bytes_or_default(Err(AppError::Proxy("upstream down".into())), true);
        assert!(matches!(result, Err(AppError::Proxy(_))));
    }

    #[test]
    fn init_fetch_failure_defaults_empty_without_drm_keys() {
        let result =
            init_bytes_or_default(Err(AppError::Proxy("upstream down".into())), false).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn envelope_roundtrip_and_expiry() {
        let body = bytes::Bytes::from_static(b"<MPD/>");
        let envelope = encode_mpd_envelope(&body, "https://cdn/x.mpd", 60_000);
        let (decoded, final_url) = decode_mpd_envelope(&envelope).expect("valid envelope");
        assert_eq!(decoded, body);
        assert_eq!(final_url, "https://cdn/x.mpd");

        let expired = encode_mpd_envelope(&body, "https://cdn/x.mpd", 0);
        assert!(decode_mpd_envelope(&expired).is_none());
    }

    #[test]
    fn cache_hash_separates_headers() {
        let mut a = HeaderMap::new();
        a.insert("authorization", HeaderValue::from_static("one"));
        let mut b = HeaderMap::new();
        b.insert("authorization", HeaderValue::from_static("two"));
        assert_ne!(headers_cache_hash(&a), headers_cache_hash(&b));
        assert_eq!(headers_cache_hash(&a), headers_cache_hash(&a));
    }

    #[test]
    fn key_validation_rejects_bad_input() {
        assert!(validate_hex_key_list("a1a2a3a4a5a6a7a8a9aaabacadaeafb0", "key_id", true).is_ok());
        assert!(validate_hex_key_list("zz", "key", false).is_err());
        assert!(validate_hex_key_list("abc", "key", false).is_err());
        assert!(validate_hex_key_list("0011", "key", false).is_err());
    }

    #[test]
    fn skip_ranges_parse_documented_syntax() {
        let ranges = parse_skip_ranges("0-90, 1750.5-1800");
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0].start, 0.0);
        assert_eq!(ranges[0].end, 90.0);
        assert_eq!(ranges[1].start, 1750.5);
        assert_eq!(ranges[1].end, 1800.0);
        assert!(parse_skip_ranges("bad, 5-2, , -1-3").is_empty());
    }
}
