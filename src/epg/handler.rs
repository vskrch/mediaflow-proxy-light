//! EPG Proxy — fetch and cache XMLTV/EPG data from upstream sources.
//!
//! Route: `GET /proxy/epg?d=<url>&api_password=<key>`
//!
//! Compatible with Channels DVR, Plex, Emby, and all XMLTV-based EPG clients.

use actix_web::dev::Decompress;
use actix_web::error::PayloadError;
use actix_web::http::header::ContentEncoding;
use actix_web::{web, HttpRequest, HttpResponse};
use bytes::Bytes;
use futures::StreamExt;
use moka::future::Cache;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::{
    auth::encryption::ProxyData,
    config::Config,
    error::{AppError, AppResult},
    proxy::stream::StreamManager,
    utils::base64_url::decode_base64_url,
};

/// Total byte budget for cached (decompressed) EPG bodies.
pub const EPG_CACHE_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum compressed EPG response accepted from upstream.
const MAX_EPG_FETCH_BYTES: usize = 128 * 1024 * 1024;
/// Maximum decompressed EPG body size.
const MAX_EPG_DECOMPRESSED_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone)]
struct CachedEpg {
    body: Bytes,
    inserted: Instant,
}

/// In-memory byte-bounded EPG cache with age checked per request.
#[derive(Clone)]
pub struct EpgCache {
    inner: Cache<String, CachedEpg>,
}

impl EpgCache {
    pub fn new() -> Self {
        let inner = Cache::builder()
            .max_capacity(EPG_CACHE_MAX_BYTES)
            .weigher(|_key: &String, value: &CachedEpg| -> u32 {
                value.body.len().min(u32::MAX as usize) as u32
            })
            .build();
        Self { inner }
    }

    async fn get(&self, key: &str, ttl: u64) -> Option<Bytes> {
        if ttl == 0 {
            return None;
        }
        let entry = self.inner.get(key).await?;
        if entry.inserted.elapsed() < Duration::from_secs(ttl) {
            Some(entry.body)
        } else {
            // Kept: a request with a longer TTL may still use it.
            None
        }
    }

    async fn set(&self, key: String, body: Bytes) {
        if body.len() > EPG_CACHE_MAX_BYTES as usize {
            return;
        }
        self.inner
            .insert(
                key,
                CachedEpg {
                    body,
                    inserted: Instant::now(),
                },
            )
            .await;
        // Evict now; left alone, the cache overshoots its bound for a while.
        self.inner.run_pending_tasks().await;
    }
}

impl Default for EpgCache {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn epg_proxy_handler(
    req: HttpRequest,
    proxy_data: Option<web::ReqData<ProxyData>>,
    stream_manager: web::Data<StreamManager>,
    config: web::Data<Arc<Config>>,
    epg_cache: web::Data<EpgCache>,
) -> AppResult<HttpResponse> {
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    // --- Resolve destination URL -----------------------------------------
    // The middleware's value keeps a literal `+`; form decoding does not.
    let raw_dest = proxy_data
        .as_ref()
        .map(|data| data.destination.clone())
        .filter(|d| !d.is_empty())
        .or_else(|| query.get("d").cloned())
        .ok_or_else(|| AppError::BadRequest("Missing 'd' (destination URL) parameter".into()))?;

    let destination = if raw_dest.starts_with("http://") || raw_dest.starts_with("https://") {
        raw_dest.clone()
    } else {
        // Try base64 decode
        decode_base64_url(&raw_dest).ok_or_else(|| {
            AppError::BadRequest("Invalid destination URL or base64 encoding".into())
        })?
    };

    if !destination.starts_with("http://") && !destination.starts_with("https://") {
        return Err(AppError::BadRequest(
            "Destination must be an http:// or https:// URL".into(),
        ));
    }

    // --- Cache TTL --------------------------------------------------------
    // Per-request override via `cache_ttl` param; 0 disables caching. A global
    // TTL of 0 disables it for everyone.
    let effective_ttl: u64 = match config.epg.cache_ttl {
        0 => 0,
        global => query
            .get("cache_ttl")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(global),
    };

    // --- Build upstream request headers from h_<name> params -------------
    let mut upstream_headers = HeaderMap::new();
    for (key, value) in &query {
        let header_name = key
            .strip_prefix("h_")
            .filter(|name| !name.eq_ignore_ascii_case("accept-encoding"));
        if let Some(header_name) = header_name {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_str(header_name),
                HeaderValue::from_str(value),
            ) {
                upstream_headers.insert(name, val);
            }
        }
    }

    // --- Cache key --------------------------------------------------------
    let cache_key = epg_cache_key(&destination, &upstream_headers);
    let host = host_only(&destination);

    // --- Cache read -------------------------------------------------------
    if effective_ttl > 0 {
        if let Some(cached) = epg_cache.get(&cache_key, effective_ttl).await {
            tracing::debug!("[epg_proxy] Cache HIT: {host}");
            return Ok(build_response(cached, "HIT", effective_ttl));
        }
    }

    // --- Upstream fetch ---------------------------------------------------
    tracing::info!("[epg_proxy] Fetching EPG from host {host}");

    let raw = fetch_epg_bytes(
        &stream_manager,
        &destination,
        upstream_headers,
        Duration::from_secs(config.proxy.body_read_timeout),
    )
    .await?;

    let body = if raw.starts_with(&[0x1f, 0x8b]) {
        gunzip(raw, MAX_EPG_DECOMPRESSED_BYTES)
            .await
            .ok_or_else(|| AppError::Upstream(format!("Invalid gzip EPG from host {host}")))?
    } else {
        raw
    };

    // Store in cache only when caching is enabled and the body looks like XMLTV.
    if effective_ttl > 0 && looks_like_xmltv(&body) {
        epg_cache.set(cache_key, body.clone()).await;
        tracing::info!(
            "[epg_proxy] Cached {} bytes from host {} (TTL={}s)",
            body.len(),
            host,
            effective_ttl
        );
    }

    Ok(build_response(body, "MISS", effective_ttl))
}

async fn fetch_epg_bytes(
    stream_manager: &StreamManager,
    url: &str,
    headers: HeaderMap,
    body_timeout: Duration,
) -> AppResult<Bytes> {
    let host = host_only(url);
    let _permit = stream_manager
        .acquire_host_permit(url)
        .await
        .map_err(|_| AppError::Upstream(format!("Too many concurrent requests to {host}")))?;
    let response = stream_manager
        .forward_request(reqwest::Method::GET, url.to_string(), headers, Bytes::new())
        .await
        .map_err(|_| AppError::Upstream(format!("Failed to fetch EPG from host {host}")))?;
    if !response.status().is_success() {
        return Err(AppError::Upstream(format!(
            "EPG host {host} returned status {}",
            response.status().as_u16()
        )));
    }
    let expected = response
        .content_length()
        .unwrap_or(0)
        .min(MAX_EPG_FETCH_BYTES as u64) as usize;
    let mut stream = response.bytes_stream();
    let body = tokio::time::timeout(body_timeout, async {
        let mut buf: Vec<u8> = Vec::with_capacity(expected);
        while let Some(chunk) = stream.next().await {
            let chunk = chunk
                .map_err(|_| AppError::Upstream(format!("Failed to read EPG from host {host}")))?;
            if buf.len().saturating_add(chunk.len()) > MAX_EPG_FETCH_BYTES {
                return Err(AppError::Upstream(format!(
                    "EPG from host {host} is too large"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok::<Vec<u8>, AppError>(buf)
    })
    .await
    .map_err(|_| AppError::Proxy(format!("EPG fetch from host {host} timed out")))??;
    Ok(exact_bytes(body))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn build_response(body: Bytes, cache_status: &str, ttl: u64) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("application/xml; charset=utf-8")
        .insert_header(("X-EPG-Cache", cache_status))
        .insert_header(("Cache-Control", format!("public, max-age={ttl}")))
        .body(body)
}

fn host_only(raw_url: &str) -> String {
    url::Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "unknown host".to_string())
}

fn epg_cache_key(destination: &str, headers: &HeaderMap) -> String {
    let mut pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_ascii_lowercase(),
                value.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    pairs.sort();

    let mut material = String::from(destination);
    material.push('|');
    for (name, value) in pairs {
        material.push_str(&urlencoding::encode(&name));
        material.push('=');
        material.push_str(&urlencoding::encode(&value));
        material.push('|');
    }
    let digest = Sha256::digest(material.as_bytes());
    format!("{destination}|{}", hex::encode(digest))
}

/// Inflate a gzip guide with actix's decoder (the upstream client leaves raw
/// bytes alone). `None` if it is invalid or larger than `limit`.
async fn gunzip(raw: Bytes, limit: usize) -> Option<Bytes> {
    // Small input pieces bound how far one decoding step can expand.
    let pieces = (0..raw.len()).step_by(4096).map(move |start| {
        let end = start.saturating_add(4096).min(raw.len());
        Ok::<_, PayloadError>(raw.slice(start..end))
    });
    let mut decoder = Decompress::new(futures::stream::iter(pieces), ContentEncoding::Gzip);
    let mut out = Vec::new();
    while let Some(chunk) = decoder.next().await {
        let chunk = chunk.ok()?;
        if out.len().saturating_add(chunk.len()) > limit {
            return None;
        }
        out.extend_from_slice(&chunk);
    }
    Some(exact_bytes(out))
}

/// A growing buffer can hold twice its content; cached bodies must not.
fn exact_bytes(mut body: Vec<u8>) -> Bytes {
    body.shrink_to_fit();
    Bytes::from(body)
}

fn looks_like_xmltv(body: &[u8]) -> bool {
    // Only the prologue matters; do not copy a whole guide to check it.
    let head = body.get(..64 * 1024).unwrap_or(body);
    let text = String::from_utf8_lossy(head);
    let mut rest = text.trim_start_matches('\u{feff}').trim_start();
    if rest.starts_with("<?xml") {
        if let Some(end) = rest.find("?>") {
            rest = rest.get(end + 2..).unwrap_or("").trim_start();
        } else {
            return false;
        }
    }
    loop {
        let terminator = if rest.starts_with("<!--") {
            "-->"
        } else if rest.starts_with("<!DOCTYPE") {
            ">"
        } else {
            break;
        };
        let Some((_, after)) = rest.split_once(terminator) else {
            return false;
        };
        rest = after.trim_start();
    }
    let Some(after) = rest.strip_prefix("<tv") else {
        return false;
    };
    match after.chars().next() {
        None => true,
        Some(c) => c.is_whitespace() || c == '>' || c == '/',
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cache_stays_within_its_byte_budget() {
        let cache = EpgCache::new();
        let body = Bytes::from(vec![b'x'; 20 * 1024 * 1024]);
        for index in 0..5 {
            cache.set(format!("guide-{index}"), body.clone()).await;
        }
        cache.inner.run_pending_tasks().await;
        assert!(cache.inner.weighted_size() <= EPG_CACHE_MAX_BYTES);
    }

    #[test]
    fn xmltv_detection_skips_prologue_and_rejects_html() {
        assert!(looks_like_xmltv(b"<tv><channel id=\"1\"/></tv>"));
        assert!(looks_like_xmltv(
            b"\xef\xbb\xbf<?xml version=\"1.0\"?>\n<!DOCTYPE tv SYSTEM \"xmltv.dtd\">\n<!-- x -->\n<tv></tv>"
        ));
        assert!(!looks_like_xmltv(b"<!DOCTYPE html><html></html>"));
        assert!(!looks_like_xmltv(b""));
    }
}
