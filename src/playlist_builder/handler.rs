//! Playlist builder handlers.
//!
//! - `GET /playlist/builder?url=<m3u_url>&api_password=...` (also accepts `d=`)
//!   Fetches one M3U/M3U8 playlist, rewrites its stream URLs to route through
//!   this MediaFlow proxy, and returns the rewritten content.
//! - `GET /playlist/playlist?d=[sort:][no_proxy:]URL;URL…`
//!   Merges several playlists under one `#EXTM3U`, optionally sorting channels
//!   or leaving a list's URLs untouched.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use actix_web::{web, HttpRequest, HttpResponse};
use bytes::Bytes;
use futures::StreamExt;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use crate::{
    auth::encryption::ProxyData,
    config::Config,
    error::{AppError, AppResult},
    proxy::stream::StreamManager,
    utils::base64_url::decode_base64_url,
    utils::child_url::{request_headers_from_proxy_data, ChildUrl},
    utils::url::public_proxy_base_url,
};

const MAX_PLAYLIST_BYTES: usize = 128 * 1024 * 1024;
/// Limits for one merge request.
const MAX_MERGED_LISTS: usize = 32;
const MAX_MERGED_BYTES: usize = 128 * 1024 * 1024;

fn decode_playlist_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    if let Ok(decoded) = urlencoding::decode(trimmed) {
        if decoded.starts_with("http://") || decoded.starts_with("https://") {
            return decoded.into_owned();
        }
    }
    decode_base64_url(trimmed).unwrap_or_else(|| trimmed.to_string())
}

fn host_only(raw_url: &str) -> String {
    url::Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "unknown host".to_string())
}

fn build_upstream_headers(base_headers: &HashMap<String, String>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (k, v) in base_headers {
        let bare = k.strip_prefix("h_").unwrap_or(k);
        if bare.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        if let (Ok(name), Ok(value)) = (HeaderName::from_str(bare), HeaderValue::from_str(v)) {
            headers.insert(name, value);
        }
    }
    headers
}

async fn fetch_playlist_bytes(
    stream_manager: &StreamManager,
    url: &str,
    headers: HeaderMap,
    body_timeout: Duration,
) -> AppResult<Vec<u8>> {
    let host = host_only(url);
    let _permit = stream_manager
        .acquire_host_permit(url)
        .await
        .map_err(|_| AppError::Upstream(format!("Too many concurrent requests to {host}")))?;
    let response = stream_manager
        .forward_request(reqwest::Method::GET, url.to_string(), headers, Bytes::new())
        .await
        .map_err(|_| AppError::Upstream(format!("Failed to fetch playlist from {host}")))?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        return Err(AppError::Upstream(format!(
            "Upstream playlist host {host} returned {status}"
        )));
    }
    let expected = response
        .content_length()
        .unwrap_or(0)
        .min(MAX_PLAYLIST_BYTES as u64) as usize;
    let mut stream = response.bytes_stream();
    let body = tokio::time::timeout(body_timeout, async {
        let mut buf: Vec<u8> = Vec::with_capacity(expected);
        while let Some(chunk) = stream.next().await {
            let chunk = chunk
                .map_err(|_| AppError::Upstream(format!("Failed reading playlist from {host}")))?;
            if buf.len().saturating_add(chunk.len()) > MAX_PLAYLIST_BYTES {
                return Err(AppError::Upstream(format!(
                    "Playlist from {host} is too large"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok::<Vec<u8>, AppError>(buf)
    })
    .await
    .map_err(|_| AppError::Proxy(format!("Playlist fetch from {host} timed out")))??;
    Ok(body)
}

fn resolve_builder_url(
    query: &HashMap<String, String>,
    proxy_data: &ProxyData,
) -> AppResult<String> {
    // The middleware's value (`d`, else `url`, or an encrypted link's
    // destination) keeps a literal `+`, which form decoding turns into a space.
    [
        Some(&proxy_data.destination),
        query.get("url"),
        query.get("d"),
    ]
    .into_iter()
    .flatten()
    .find(|v| !v.trim().is_empty())
    .map(|v| decode_playlist_url(v))
    .ok_or_else(|| AppError::BadRequest("Missing url param".into()))
}

pub async fn playlist_builder_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    let m3u_url = resolve_builder_url(&query, &proxy_data)?;
    if !m3u_url.starts_with("http://") && !m3u_url.starts_with("https://") {
        return Err(AppError::BadRequest(
            "Playlist URL must be http:// or https://".into(),
        ));
    }

    let base_url = public_proxy_base_url(&req, &config.server.path);
    let child_url = ChildUrl::new(&base_url, &config.auth.api_password, &proxy_data);
    let base_headers = filter_base_headers(request_headers_from_proxy_data(&proxy_data));
    let upstream_headers = build_upstream_headers(&base_headers);

    tracing::info!("Playlist builder: fetching {}", host_only(&m3u_url));

    let raw = fetch_playlist_bytes(
        &stream_manager,
        &m3u_url,
        upstream_headers,
        Duration::from_secs(config.proxy.body_read_timeout),
    )
    .await?;

    let content = String::from_utf8_lossy(&raw);
    let rewritten = rewrite_m3u(&content, &child_url, &base_headers);

    Ok(HttpResponse::Ok()
        .content_type("application/x-mpegurl; charset=utf-8")
        .insert_header(("cache-control", "no-cache, no-store"))
        .body(rewritten))
}

#[derive(Debug, Clone)]
struct PlaylistDefinition {
    url: String,
    sort: bool,
    no_proxy: bool,
}

fn parse_playlist_definitions(raw: &str) -> Vec<PlaylistDefinition> {
    let mut definitions = Vec::new();
    for part in raw.split(';') {
        let mut rest = part.trim();
        if rest.is_empty() {
            continue;
        }
        let mut sort = false;
        let mut no_proxy = false;
        loop {
            if let Some(after) = rest.strip_prefix("sort:") {
                sort = true;
                rest = after;
            } else if let Some(after) = rest.strip_prefix("no_proxy:") {
                no_proxy = true;
                rest = after;
            } else {
                break;
            }
        }
        let url = decode_playlist_url(rest);
        if url.starts_with("http://") || url.starts_with("https://") {
            definitions.push(PlaylistDefinition {
                url,
                sort,
                no_proxy,
            });
        }
    }
    definitions
}

pub async fn playlist_playlist_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    let raw_d = [Some(&proxy_data.destination), query.get("d")]
        .into_iter()
        .flatten()
        .find(|v| !v.trim().is_empty())
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing d param".into()))?;
    let definitions = parse_playlist_definitions(&raw_d);
    if definitions.len() > MAX_MERGED_LISTS {
        return Err(AppError::BadRequest("Too many playlists".into()));
    }
    if definitions.is_empty() {
        return Err(AppError::BadRequest(
            "No valid playlist URLs in d param".into(),
        ));
    }

    let base_url = public_proxy_base_url(&req, &config.server.path);
    let child_url = ChildUrl::new(&base_url, &config.auth.api_password, &proxy_data);
    let base_headers = filter_base_headers(request_headers_from_proxy_data(&proxy_data));

    let mut rewritten = Vec::with_capacity(definitions.len());
    let mut total_bytes = 0usize;
    for definition in definitions {
        tracing::info!("Playlist builder: fetching {}", host_only(&definition.url));
        let upstream_headers = build_upstream_headers(&base_headers);
        let raw = fetch_playlist_bytes(
            &stream_manager,
            &definition.url,
            upstream_headers,
            Duration::from_secs(config.proxy.body_read_timeout),
        )
        .await?;
        total_bytes = total_bytes.saturating_add(raw.len());
        if total_bytes > MAX_MERGED_BYTES {
            return Err(AppError::Upstream("Merged playlists are too large".into()));
        }
        let content = String::from_utf8_lossy(&raw);
        rewritten.push(rewrite_m3u_with_options(
            &content,
            &child_url,
            &base_headers,
            definition.no_proxy,
            definition.sort,
        ));
    }

    let merged = merge_rewritten_playlists(rewritten);
    Ok(HttpResponse::Ok()
        .content_type("application/x-mpegurl; charset=utf-8")
        .insert_header(("cache-control", "no-cache, no-store"))
        .body(merged))
}

fn filter_base_headers(headers: HashMap<String, String>) -> HashMap<String, String> {
    headers
        .into_iter()
        .filter(|(k, _)| {
            let bare = k.strip_prefix("h_").unwrap_or(k);
            !bare.eq_ignore_ascii_case("accept-encoding")
        })
        .collect()
}

// ---------------------------------------------------------------------------
// M3U rewriting
// ---------------------------------------------------------------------------

fn rewrite_m3u(
    content: &str,
    child_url: &ChildUrl,
    base_headers: &HashMap<String, String>,
) -> String {
    rewrite_m3u_with_options(content, child_url, base_headers, false, false)
}

fn normalize_header_name(name: &str) -> String {
    let trimmed = name.trim();
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "referrer" | "referer" => "Referer".to_string(),
        _ => lower,
    }
}

fn set_header(map: &mut HashMap<String, String>, name: &str, value: &str) {
    let normalized = normalize_header_name(name);
    map.retain(|existing, _| {
        !existing.eq_ignore_ascii_case(&normalized) && !existing.eq_ignore_ascii_case(name.trim())
    });
    map.insert(normalized, value.trim().to_string());
}

fn merge_headers(
    base_headers: &HashMap<String, String>,
    current_headers: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut headers = base_headers.clone();
    for (k, v) in current_headers {
        headers.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
        headers.insert(k.clone(), v.clone());
    }
    headers
}

fn rewrite_m3u_with_options(
    content: &str,
    child_url: &ChildUrl,
    base_headers: &HashMap<String, String>,
    no_proxy: bool,
    sort_channels_enabled: bool,
) -> String {
    let mut out = String::with_capacity(content.len() + 1024);
    let mut current_headers: HashMap<String, String> = HashMap::new();
    let mut current_kodi: HashMap<String, String> = HashMap::new();

    for line in content.trim_start_matches('\u{feff}').lines() {
        let logical = line.trim();

        if logical.starts_with("#EXTVLCOPT:") {
            out.push_str(line);
            out.push('\n');
            if let Some(opt) = logical.strip_prefix("#EXTVLCOPT:") {
                if let Some((k, v)) = opt.split_once('=') {
                    let k = k.trim();
                    let v = v.trim();
                    if k.eq_ignore_ascii_case("http-header") {
                        if let Some((hk, hv)) = v.split_once(':') {
                            set_header(&mut current_headers, hk.trim(), hv.trim());
                        }
                    } else if let Some(hname) = k.strip_prefix("http-") {
                        let header_name = if hname.eq_ignore_ascii_case("referrer")
                            || hname.eq_ignore_ascii_case("referer")
                        {
                            "Referer"
                        } else {
                            hname
                        };
                        set_header(&mut current_headers, header_name, v);
                    }
                }
            }
            continue;
        }

        if logical.starts_with("#EXTHTTP:") {
            out.push_str(line);
            out.push('\n');
            if let Some(json_str) = logical.strip_prefix("#EXTHTTP:") {
                if let Ok(serde_json::Value::Object(map)) = serde_json::from_str(json_str) {
                    let mut parsed = HashMap::new();
                    for (k, v) in map {
                        if let Some(s) = v.as_str() {
                            set_header(&mut parsed, &k, s);
                        }
                    }
                    current_headers = parsed;
                }
            }
            continue;
        }

        if logical.starts_with("#KODIPROP:") {
            out.push_str(line);
            out.push('\n');
            if let Some(prop) = logical.strip_prefix("#KODIPROP:") {
                if let Some((k, v)) = prop.split_once('=') {
                    current_kodi.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            continue;
        }

        // Pass-through all non-URL lines unchanged.
        if logical.is_empty() || logical.starts_with('#') {
            out.push_str(line);
            out.push('\n');
            continue;
        }

        // Rewrite stream URL (or leave alone for a no_proxy list).
        if logical.starts_with("http://") || logical.starts_with("https://") {
            let rewritten_url = if no_proxy {
                logical.to_string()
            } else {
                let headers = merge_headers(base_headers, &current_headers);
                rewrite_stream_url(logical, child_url, &headers, &current_kodi)
            };
            out.push_str(&rewritten_url);
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
        // Headers and Kodi properties never carry over to the next channel.
        current_headers.clear();
        current_kodi.clear();
    }

    if sort_channels_enabled {
        sort_channels(&out)
    } else {
        out
    }
}

fn kodi_clearkey_query(kodi: &HashMap<String, String>) -> HashMap<String, String> {
    let mut query = HashMap::new();
    let Some(raw) = kodi.get("inputstream.adaptive.license_key") else {
        return query;
    };
    if let Some(license_type) = kodi.get("inputstream.adaptive.license_type") {
        let lower = license_type.trim().to_ascii_lowercase();
        if !lower.is_empty() && !lower.contains("clear") {
            return query;
        }
    }
    let trimmed = raw.trim().trim_matches('"');
    let mut key_ids = Vec::new();
    let mut keys = Vec::new();
    for pair in trimmed.split(',') {
        let pair = pair.trim();
        let Some((kid, key)) = pair.split_once(':') else {
            return HashMap::new();
        };
        let kid = kid.trim().trim_matches('"');
        let key = key.trim().trim_matches('"');
        if kid.is_empty()
            || key.is_empty()
            || kid.contains('/')
            || key.contains('/')
            || !kid.bytes().all(|b| b.is_ascii_hexdigit())
            || !key.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return HashMap::new();
        }
        key_ids.push(kid.to_string());
        keys.push(key.to_string());
    }
    if key_ids.is_empty() {
        return query;
    }
    query.insert("key_id".to_string(), key_ids.join(","));
    query.insert("key".to_string(), keys.join(","));
    query
}

fn rewrite_stream_url(
    url: &str,
    child_url: &ChildUrl,
    headers: &HashMap<String, String>,
    kodi: &HashMap<String, String>,
) -> String {
    // Skip pluto.tv — already CDN, no rewrite needed.
    if url.contains("pluto.tv") {
        return url.to_string();
    }

    let empty = HashMap::new();

    // vavoo.to → HLS manifest proxy.
    if url.contains("vavoo.to") {
        return child_url.build_or_plain("/proxy/hls/manifest", url, &empty, headers);
    }

    // M3U8 streams → HLS manifest proxy.
    if url.contains(".m3u8") || url.contains("m3u8") {
        return child_url.build_or_plain("/proxy/hls/manifest", url, &empty, headers);
    }

    // MPD streams → MPD manifest proxy (with ClearKey params when present).
    if url.ends_with(".mpd") || url.contains(".mpd?") {
        let query = kodi_clearkey_query(kodi);
        return child_url.build_or_plain("/proxy/mpd/manifest", url, &query, headers);
    }

    // Generic stream → raw stream proxy.
    child_url.build_or_plain("/proxy/stream", url, &empty, headers)
}

// ---------------------------------------------------------------------------
// Channel sorting and merging
// ---------------------------------------------------------------------------

fn extinf_channel_name(line: &str) -> String {
    let rest = line.strip_prefix("#EXTINF:").unwrap_or(line);
    let mut in_quotes = false;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => return rest[idx + 1..].trim().to_string(),
            _ => {}
        }
    }
    rest.trim().to_string()
}

/// Order channels by name. A channel is every line up to and including its URL,
/// so `#KODIPROP`/`#EXTVLCOPT` lines written before `#EXTINF` move with it.
fn sort_channels(body: &str) -> String {
    let mut header = String::new();
    let mut pending: Vec<&str> = Vec::new();
    let mut name = String::new();
    let mut blocks: Vec<(String, Vec<&str>)> = Vec::new();

    for line in body.lines() {
        let logical = line.trim();
        if logical.starts_with("#EXTM3U") {
            header.push_str(line);
            header.push('\n');
            continue;
        }
        pending.push(line);
        if logical.starts_with("#EXTINF:") {
            name = extinf_channel_name(logical).to_lowercase();
        } else if !logical.is_empty() && !logical.starts_with('#') {
            blocks.push((std::mem::take(&mut name), std::mem::take(&mut pending)));
        }
    }
    blocks.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = header;
    for line in blocks
        .into_iter()
        .flat_map(|(_, lines)| lines)
        .chain(pending)
    {
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn merge_rewritten_playlists(playlists: Vec<String>) -> String {
    let mut header = "#EXTM3U".to_string();
    let mut out = String::new();
    let mut header_set = false;
    for body in playlists {
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("#EXTM3U") {
                if !header_set {
                    header = trimmed.to_string();
                    header_set = true;
                }
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    format!("{header}\n{out}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::encryption::EncryptionHandler;

    fn proxy_data(exp: Option<u64>, ip: Option<&str>) -> ProxyData {
        ProxyData {
            destination: String::new(),
            query_params: None,
            request_headers: Some(serde_json::json!({"Referer": "https://site.example/"})),
            response_headers: None,
            exp,
            ip: ip.map(str::to_string),
        }
    }

    fn token_data(url: &str, password: &str, ip: Option<&str>) -> ProxyData {
        let (_, rest) = url.split_once("/_token_").expect("expected token URL");
        let end = rest.find('/').unwrap_or(rest.len());
        EncryptionHandler::new(password.as_bytes())
            .unwrap()
            .decrypt(&rest[..end], ip)
            .unwrap()
    }

    #[test]
    fn builder_children_are_tokens_with_inherited_restrictions_and_headers() {
        let data = proxy_data(Some(4_102_444_800), Some("203.0.113.7"));
        let builder = ChildUrl::new("https://proxy.example/prefix", "secret", &data);
        let base_headers = request_headers_from_proxy_data(&data);
        let content = concat!(
            "#EXTM3U\n",
            "#EXTINF:-1,One\n",
            "https://cdn.example.com/live/index.m3u8\n",
            "#EXTVLCOPT:http-user-agent=Player/1\n",
            "#EXTINF:-1,Two\n",
            "https://provider.example/video.mpd\n",
            "#EXTINF:-1,Three\n",
            "https://plain.example/file.ts\n",
            "#EXTINF:-1,Four\n",
            "https://vavoo.to/live.m3u8\n",
        );

        let out = rewrite_m3u(content, &builder, &base_headers);
        assert!(!out.contains("secret"));
        assert!(!out.contains("api_password="));
        let links: Vec<&str> = out
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        assert_eq!(links.len(), 4);
        for link in &links {
            assert!(link.starts_with("https://proxy.example/prefix/_token_"));
            assert_eq!(
                token_data(link, "secret", Some("203.0.113.7")).exp,
                Some(4_102_444_800)
            );
        }
        let m3u8 = token_data(links[0], "secret", Some("203.0.113.7"));
        assert_eq!(m3u8.destination, "https://cdn.example.com/live/index.m3u8");
        assert_eq!(
            m3u8.request_headers,
            Some(serde_json::json!({"Referer": "https://site.example/"}))
        );
        let mpd = token_data(links[1], "secret", Some("203.0.113.7"));
        assert_eq!(mpd.destination, "https://provider.example/video.mpd");
        assert!(links[1].ends_with("/proxy/mpd/manifest"));
        assert_eq!(
            mpd.request_headers,
            Some(serde_json::json!({"Referer": "https://site.example/", "user-agent": "Player/1"}))
        );
        let stream = token_data(links[2], "secret", Some("203.0.113.7"));
        assert_eq!(stream.destination, "https://plain.example/file.ts");
        assert!(links[2].ends_with("/proxy/stream"));
        assert_eq!(
            stream.request_headers,
            Some(serde_json::json!({"Referer": "https://site.example/"}))
        );
    }

    #[test]
    fn builder_plain_children_do_not_include_password() {
        let data = ProxyData {
            destination: String::new(),
            query_params: None,
            request_headers: None,
            response_headers: None,
            exp: None,
            ip: None,
        };
        let builder = ChildUrl::new("http://proxy:8888", "", &data);
        let out = rewrite_m3u(
            "#EXTM3U\nhttps://cdn.example.com/live/index.m3u8\n",
            &builder,
            &HashMap::new(),
        );
        assert!(out.contains(
            "http://proxy:8888/proxy/hls/manifest?d=https%3A%2F%2Fcdn.example.com%2Flive%2Findex.m3u8"
        ), "unexpected plain playlist:\n{out}");
        assert!(!out.contains("/_token_"));
        assert!(!out.contains("api_password"));
    }

    #[test]
    fn builder_maps_referrer_and_clearkey_and_clears_headers_between_channels() {
        let data = ProxyData {
            destination: String::new(),
            query_params: None,
            request_headers: None,
            response_headers: None,
            exp: None,
            ip: None,
        };
        let builder = ChildUrl::new("http://proxy:8888", "", &data);
        let content = concat!(
            "#EXTM3U\n",
            "#EXTINF:-1,ClearKey\n",
            "#EXTVLCOPT:http-referrer=https://ref.example/\n",
            "#KODIPROP:inputstream.adaptive.license_type=clearkey\n",
            "#KODIPROP:inputstream.adaptive.license_key=a1a2a3a4a5a6a7a8a9aaabacadaeafb0:c0c1c2c3c4c5c6c7c8c9cacbcccdcecf\n",
            "https://cdn.example.com/video.mpd\n",
            "#EXTINF:-1,Next\n",
            "#EXTVLCOPT:http-user-agent=Player/2\n",
            "rtmp://other.example/live\n",
            "#EXTINF:-1,Third\n",
            "https://cdn.example.com/plain.ts\n",
        );
        let out = rewrite_m3u(content, &builder, &HashMap::new());
        let links: Vec<&str> = out
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        assert_eq!(links.len(), 3);
        assert!(links[0].contains("/proxy/mpd/manifest?"));
        assert!(links[0].contains("key_id=a1a2a3a4a5a6a7a8a9aaabacadaeafb0"));
        assert!(links[0].contains("key=c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"));
        assert!(links[0].contains("h_Referer=https%3A%2F%2Fref.example%2F"));
        assert!(!links[0].contains("h_referrer"));
        // rtmp line is left alone, but its accumulated headers are dropped.
        assert_eq!(links[1], "rtmp://other.example/live");
        assert!(
            !links[2].contains("user-agent") && !links[2].contains("Player"),
            "headers carried over to next channel: {}",
            links[2]
        );
    }

    #[test]
    fn parse_definitions_handles_prefixes_and_encoding() {
        let defs = parse_playlist_definitions(
            "sort:https%3A%2F%2Fa.example%2Flist.m3u;no_proxy:https://b.example/list.m3u",
        );
        assert_eq!(defs.len(), 2);
        assert!(defs[0].sort && !defs[0].no_proxy);
        assert_eq!(defs[0].url, "https://a.example/list.m3u");
        assert!(!defs[1].sort && defs[1].no_proxy);
    }

    #[test]
    fn sort_and_merge_playlists_by_channel_name() {
        let data = ProxyData {
            destination: String::new(),
            query_params: None,
            request_headers: None,
            response_headers: None,
            exp: None,
            ip: None,
        };
        let builder = ChildUrl::new("http://proxy:8888", "", &data);
        let first = rewrite_m3u_with_options(
            "#EXTM3U\n#EXTINF:-1,Zeta\nhttp://a.example/z.m3u8\n#EXTINF:-1,Alpha\nhttp://a.example/a.m3u8\n",
            &builder,
            &HashMap::new(),
            false,
            true,
        );
        let second = rewrite_m3u_with_options(
            "#EXTM3U\n#EXTINF:-1,Beta\nhttp://b.example/b.ts\n",
            &builder,
            &HashMap::new(),
            true,
            false,
        );
        let merged = merge_rewritten_playlists(vec![first, second]);
        assert_eq!(merged.matches("#EXTM3U").count(), 1);
        let alpha = merged.find("Alpha").unwrap();
        let zeta = merged.find("Zeta").unwrap();
        assert!(alpha < zeta, "channels not sorted:\n{merged}");
        assert!(
            merged.contains("/proxy/hls/manifest?d=http%3A%2F%2Fa.example%2Fa.m3u8"),
            "{merged}"
        );
        assert!(merged.contains("http://b.example/b.ts"), "{merged}");
    }
}
