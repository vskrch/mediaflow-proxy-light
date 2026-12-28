use actix_web::{
    body::SizedStream,
    http::StatusCode,
    web::{self, Bytes},
    HttpRequest, HttpResponse,
};
use futures::{stream, StreamExt};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::boxed::Box;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

use serde::Deserialize;

use crate::{
    auth::{encryption::ProxyData, EncryptionHandler},
    config::ForwardConfig,
    error::{AppError, AppResult},
    metrics::AppMetrics,
    models::request::{GenerateUrlRequest, SUPPORTED_REQUEST_HEADERS, SUPPORTED_RESPONSE_HEADERS},
    proxy::stream::{ResponseStream, StreamManager},
    utils::base64_url::{decode_base64_url, encode_url_to_base64, is_base64_url},
    utils::query::parse_query_pairs,
};

/// RAII guard: increments active_connections on creation, decrements on drop.
struct ConnectionGuard(Arc<AppMetrics>);
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.connection_close();
    }
}

pub(crate) fn upstream_status_becomes_502(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::UNAUTHORIZED
        || status == reqwest::StatusCode::PROXY_AUTHENTICATION_REQUIRED
        || status.is_server_error()
}

async fn handle_proxy_request(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    metrics: web::Data<Arc<AppMetrics>>,
    is_head: bool,
    destination_override: Option<String>,
) -> AppResult<HttpResponse> {
    // Track active connection for the lifetime of this request
    metrics.connection_open();
    let _conn_guard = ConnectionGuard(Arc::clone(&metrics));

    let destination = destination_override
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| proxy_data.destination.clone());

    if destination.is_empty() {
        return Err(AppError::BadRequest(
            "Missing destination URL. Provide `d=<url>` query param or an encrypted token.".into(),
        ));
    }

    // Prepare headers
    let mut request_headers = HeaderMap::new();

    // Add supported headers from original request
    for &header_name in SUPPORTED_REQUEST_HEADERS {
        if let Some(value) = req.headers().get(header_name) {
            request_headers.insert(
                HeaderName::from_str(header_name)
                    .map_err(|e| AppError::Internal(format!("Invalid header name: {}", e)))?,
                HeaderValue::try_from(value.as_bytes())
                    .map_err(|e| AppError::Internal(format!("Invalid header value: {}", e)))?,
            );
        }
    }

    // Add custom headers from proxy data
    if let Some(custom_headers) = &proxy_data.request_headers {
        for (key, value) in custom_headers
            .as_object()
            .unwrap_or(&serde_json::Map::new())
        {
            if let Some(value_str) = value.as_str() {
                request_headers.insert(
                    HeaderName::from_str(key)
                        .map_err(|e| AppError::Internal(format!("Invalid header name: {}", e)))?,
                    HeaderValue::from_str(value_str)
                        .map_err(|e| AppError::Internal(format!("Invalid header value: {}", e)))?,
                );
            }
        }
    }

    // Response headers to strip from the proxied response (`x_headers`).
    let query_pairs = parse_query_pairs(req.query_string());
    let remove_headers: HashSet<String> = query_pairs
        .iter()
        .filter(|(k, _)| k == "x_headers")
        .flat_map(|(_, v)| v.split(','))
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    let drop_content_length = remove_headers.contains("content-length");

    let filename_hint = query_pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "filename")
        .map(|(_, v)| v.clone())
        .or_else(|| {
            if proxy_data.destination.is_empty() {
                None
            } else {
                req.match_info()
                    .get("filename")
                    .filter(|f| !f.is_empty())
                    .map(str::to_string)
            }
        });

    let method = if is_head {
        reqwest::Method::HEAD
    } else {
        reqwest::Method::GET
    };

    // Create the stream — also get the upstream status code so we can mirror it.
    // Upstream 4xx statuses are relayed (except 401/407 which become 502), while
    // 5xx and connection failures map to 502.
    let (upstream_status, upstream_headers, stream_opt) = stream_manager
        .create_stream_passthrough(destination, request_headers, method)
        .await?;

    if upstream_status_becomes_502(upstream_status) {
        return Err(AppError::Upstream(format!(
            "Upstream returned error status: {upstream_status}"
        )));
    }

    tracing::debug!(
        "Upstream status: {}, header count: {}",
        upstream_status,
        upstream_headers.len()
    );

    let content_length = upstream_headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());

    // Mirror the upstream status code (200 OK, 206, or relayed 4xx).
    let mut response = HttpResponse::build(
        actix_web::http::StatusCode::from_u16(upstream_status.as_u16())
            .unwrap_or(actix_web::http::StatusCode::OK),
    );

    // Add supported headers from upstream response
    for &header_name in SUPPORTED_RESPONSE_HEADERS {
        if header_name == "content-length" || header_name == "set-cookie" {
            continue;
        }
        if remove_headers.contains(header_name) {
            continue;
        }
        if let Some(value) = upstream_headers.get(header_name) {
            if let Ok(converted_value) =
                actix_web::http::header::HeaderValue::from_str(value.to_str().unwrap_or_default())
            {
                response.insert_header((header_name, converted_value));
            }
        }
    }

    // Preserve every Set-Cookie header, not just one.
    if !remove_headers.contains("set-cookie") {
        for value in upstream_headers.get_all("set-cookie") {
            if let Ok(converted) =
                actix_web::http::header::HeaderValue::from_bytes(value.as_bytes())
            {
                response.append_header(("set-cookie", converted));
            }
        }
    }

    // Add custom response headers from proxy data
    if let Some(custom_headers) = &proxy_data.response_headers {
        for (key, value) in custom_headers
            .as_object()
            .unwrap_or(&serde_json::Map::new())
        {
            if remove_headers.contains(&key.to_ascii_lowercase()) {
                continue;
            }
            if let Some(value_str) = value.as_str() {
                response.insert_header((
                    actix_web::http::header::HeaderName::from_str(key)
                        .map_err(|e| AppError::Internal(format!("Invalid header name: {}", e)))?,
                    actix_web::http::header::HeaderValue::from_str(value_str)
                        .map_err(|e| AppError::Internal(format!("Invalid header value: {}", e)))?,
                ));
            }
        }
    }

    if !remove_headers.contains("content-disposition") {
        if let Some(fname) = filename_hint {
            let base_name = fname.rsplit('/').next().unwrap_or(&fname);
            let safe: String = base_name
                .chars()
                .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
                .collect();
            if !safe.is_empty() {
                if let Ok(val) = actix_web::http::header::HeaderValue::from_str(&format!(
                    "inline; filename=\"{safe}\""
                )) {
                    response.insert_header(("content-disposition", val));
                }
            }
        }
    }

    if is_head {
        let empty_stream = Box::pin(stream::empty::<Result<Bytes, std::io::Error>>());
        if drop_content_length {
            Ok(response.streaming(empty_stream))
        } else if let Some(length) = content_length {
            Ok(response
                .no_chunking(length)
                .body(SizedStream::new(length, empty_stream)))
        } else {
            Ok(response.streaming(empty_stream))
        }
    } else if let Some(stream) = stream_opt {
        // Wrap stream to count bytes served for metrics
        let metrics_clone = Arc::clone(&metrics);
        let counted_stream = stream_manager
            .stream_with_progress(stream)
            .map(move |chunk| {
                if let Ok(ref bytes) = chunk {
                    metrics_clone.add_bytes_out(bytes.len() as u64);
                }
                chunk
            });
        let response_stream = ResponseStream::new(counted_stream);
        if !drop_content_length {
            if let Some(length) = content_length.filter(|&n| n > 0) {
                return Ok(response
                    .no_chunking(length)
                    .body(SizedStream::new(length, response_stream)));
            }
        }
        Ok(response.streaming(response_stream))
    } else {
        Err(AppError::Internal("Stream not available".to_string()))
    }
}

/// Resolve the effective destination URL for a proxy stream request.
///
/// Priority:
/// 1. `proxy_data.destination` (from encrypted token or `d=` query param) — used as-is.
/// 2. `d=` query param is a base64url-encoded URL — decode and use it.
/// 3. `{filename}` path segment is a base64url-encoded URL — decode and use it.
fn resolve_stream_destination(req: &HttpRequest, proxy_data: &ProxyData) -> Option<String> {
    // Already set by token or plain d= param.
    if !proxy_data.destination.is_empty() {
        // The destination might itself be a base64-encoded URL (Aiostreams passes d=<b64>).
        let decoded = decode_base64_url(&proxy_data.destination);
        return Some(decoded.unwrap_or_else(|| proxy_data.destination.clone()));
    }

    // Try the {filename:.*} path segment as a base64url-encoded destination URL.
    if let Some(filename) = req.match_info().get("filename") {
        if !filename.is_empty() {
            if let Some(decoded) = decode_base64_url(filename) {
                return Some(decoded);
            }
        }
    }

    None
}

pub async fn proxy_stream_get(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    metrics: web::Data<Arc<AppMetrics>>,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics
        .proxy_stream_requests
        .fetch_add(1, Ordering::Relaxed);
    let destination = resolve_stream_destination(&req, &proxy_data);
    handle_proxy_request(req, stream_manager, proxy_data, metrics, false, destination).await
}

pub async fn proxy_stream_head(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    metrics: web::Data<Arc<AppMetrics>>,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics
        .proxy_stream_requests
        .fetch_add(1, Ordering::Relaxed);
    let destination = resolve_stream_destination(&req, &proxy_data);
    handle_proxy_request(req, stream_manager, proxy_data, metrics, true, destination).await
}

// Headers that must not be forwarded upstream (they'd leak the caller's IP).
const IP_DISCLOSURE_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-real-ip",
    "x-client-ip",
    "true-client-ip",
    "forwarded",
    "cf-connecting-ip",
    "x-original-forwarded-for",
    "x-cluster-client-ip",
];

// Hop-by-hop headers that must not be propagated to/from the upstream.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

// Headers that callers must not inject via h_* params — they enable host-header
// injection, HTTP request smuggling, or break reqwest's own framing logic.
const BLOCKED_REQUEST_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "content-encoding",
];

fn normalize_forward_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_blocked_hostname(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "ip6-localhost"
        || host == "ip6-loopback"
}

fn ipv4_is_non_public(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 TEST-NET-1
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 TEST-NET-3
        || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 192.88.99.0/24 6to4 relay
        || o[0] >= 240 // 240.0.0.0/4 reserved (incl. broadcast)
}

fn ipv6_is_non_public(v6: Ipv6Addr) -> bool {
    let o = v6.octets();
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return true;
    }
    // fc00::/7 unique local
    if (o[0] & 0xfe) == 0xfc {
        return true;
    }
    // fe80::/10 link-local and fec0::/10 deprecated site-local
    if o[0] == 0xfe && (o[1] & 0xc0) == 0x80 {
        return true;
    }
    if o[0] == 0xfe && (o[1] & 0xc0) == 0xc0 {
        return true;
    }
    // 2001:db8::/32 documentation
    if o[0] == 0x20 && o[1] == 0x01 && o[2] == 0x0d && o[3] == 0xb8 {
        return true;
    }
    // 2001::/32 Teredo
    if o[0] == 0x20 && o[1] == 0x01 && o[2] == 0x00 && o[3] == 0x00 {
        return true;
    }
    // IPv4-mapped ::ffff:0:0/96
    if o[..10].iter().all(|b| *b == 0) && o[10] == 0xff && o[11] == 0xff {
        return ipv4_is_non_public(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // IPv4-compatible ::/96
    if o[..12].iter().all(|b| *b == 0) {
        return ipv4_is_non_public(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // NAT64 64:ff9b::/96
    if o[0] == 0x00
        && o[1] == 0x64
        && o[2] == 0xff
        && o[3] == 0x9b
        && o[4..12].iter().all(|b| *b == 0)
    {
        return ipv4_is_non_public(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // 64:ff9b:1::/48 local-use NAT64
    if o[..6] == [0x00, 0x64, 0xff, 0x9b, 0x00, 0x01] {
        return true;
    }
    // 6to4 2002::/16 embeds IPv4 in bytes 2..6
    if o[0] == 0x20 && o[1] == 0x02 {
        return ipv4_is_non_public(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    false
}

pub(crate) fn ip_is_non_public(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => ipv4_is_non_public(*v4),
        IpAddr::V6(v6) => ipv6_is_non_public(*v6),
    }
}

async fn check_forward_destination(url: &str, cfg: &ForwardConfig) -> AppResult<()> {
    let parsed =
        Url::parse(url).map_err(|_| AppError::BadRequest("Invalid destination URL".to_string()))?;

    // Only allow http(s) — blocks file://, ftp://, gopher://, etc.
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(AppError::BadRequest(format!(
            "Invalid URL scheme '{scheme}'. Only http and https are allowed."
        )));
    }

    let raw_hostname = parsed.host_str().unwrap_or("");
    let hostname = normalize_forward_host(raw_hostname);
    if hostname.is_empty() {
        return Err(AppError::BadRequest(
            "Invalid destination URL: no hostname".into(),
        ));
    }

    // Denylist check
    let denied: HashSet<String> = cfg
        .denied_hosts
        .iter()
        .map(|h| normalize_forward_host(h))
        .collect();
    if denied.contains(&hostname) {
        return Err(AppError::Forbidden(format!("Host '{hostname}' is denied")));
    }

    // Allowlist check. Hosts explicitly listed by the operator are allowed
    // through the private-address guard (tests and operator-controlled mocks).
    let allowlist: HashSet<String> = cfg
        .allowed_hosts
        .iter()
        .map(|h| normalize_forward_host(h))
        .collect();
    if !allowlist.is_empty() {
        if !allowlist.contains(&hostname) {
            return Err(AppError::Forbidden(format!(
                "Host '{hostname}' is not in forward_allowed_hosts"
            )));
        }
        return Ok(());
    }

    if is_blocked_hostname(&hostname) {
        return Err(AppError::Forbidden(
            "Forwarding to localhost is not allowed".into(),
        ));
    }

    // Block private/loopback/link-local IP literals, including IPv4 embedded in IPv6.
    if let Ok(addr) = hostname.parse::<IpAddr>() {
        if ip_is_non_public(&addr) {
            return Err(AppError::Forbidden(
                "Forwarding to private/loopback addresses is not allowed".into(),
            ));
        }
        return Ok(());
    }

    // With WARP on, names are resolved at the far end of the tunnel. Looking
    // them up here would reveal the destination outside the tunnel, and a
    // private answer could only point into the tunnel's own network.
    if crate::warp::is_enabled() {
        return Ok(());
    }

    // Resolve hostnames and reject any resolution containing a non-public address.
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addrs = tokio::net::lookup_host((hostname.as_str(), port))
        .await
        .map_err(|_| AppError::Forbidden(format!("Could not resolve host '{hostname}'")))?;
    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        if ip_is_non_public(&addr.ip()) {
            return Err(AppError::Forbidden(
                "Forwarding to private/loopback addresses is not allowed".into(),
            ));
        }
    }
    if !saw_any {
        return Err(AppError::Forbidden(format!(
            "Could not resolve host '{hostname}'"
        )));
    }

    Ok(())
}

/// Read a response body, giving up as soon as it exceeds `limit` bytes.
async fn read_capped_body(mut upstream: reqwest::Response, limit: usize) -> AppResult<Bytes> {
    let mut body = bytes::BytesMut::new();
    while let Some(chunk) = upstream.chunk().await.map_err(|e| {
        AppError::Proxy(format!("Failed to read upstream body: {}", e.without_url()))
    })? {
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(AppError::Proxy("Upstream response too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

fn check_forward_body_limit(length: usize, limit: usize) -> AppResult<()> {
    if length > limit {
        return Err(AppError::PayloadTooLarge(format!(
            "Request body too large: {length} bytes exceeds limit of {limit} bytes"
        )));
    }
    Ok(())
}

pub async fn proxy_forward(
    req: HttpRequest,
    body: Bytes,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    forward_cfg: web::Data<ForwardConfig>,
) -> AppResult<HttpResponse> {
    let destination = if !proxy_data.destination.is_empty() {
        decode_base64_url(&proxy_data.destination).unwrap_or_else(|| proxy_data.destination.clone())
    } else {
        return Err(AppError::BadRequest(
            "Missing destination URL. Provide `d=<url>` query param or an encrypted token.".into(),
        ));
    };

    check_forward_body_limit(body.len(), forward_cfg.max_request_body_bytes)?;

    // Substitute {mediaflow_ip} with MediaFlow's own public IP so debrid services
    // receive a consistent ip= parameter that matches the TCP source IP.
    const IP_PLACEHOLDER: &str = "{mediaflow_ip}";
    let effective_public_ip = crate::warp::effective_public_ip(&forward_cfg.public_ip);
    let (destination, body) = if let Some(ref public_ip) = effective_public_ip {
        let new_dest = if destination.contains(IP_PLACEHOLDER) {
            destination.replace(IP_PLACEHOLDER, public_ip)
        } else {
            destination
        };
        let new_body = if !body.is_empty()
            && body
                .windows(IP_PLACEHOLDER.len())
                .any(|w| w == IP_PLACEHOLDER.as_bytes())
        {
            // Binary-safe byte-level replacement — no UTF-8 conversion that could
            // corrupt multipart or other binary payloads.
            let needle = IP_PLACEHOLDER.as_bytes();
            let replacement = public_ip.as_bytes();
            let mut out: Vec<u8> = Vec::with_capacity(body.len());
            let mut i = 0;
            while i < body.len() {
                if body[i..].starts_with(needle) {
                    out.extend_from_slice(replacement);
                    i += needle.len();
                } else {
                    out.push(body[i]);
                    i += 1;
                }
            }
            Bytes::from(out)
        } else {
            body
        };
        (new_dest, new_body)
    } else {
        (destination, body)
    };

    // Build outbound headers from proxy_data (h_* params), stripping IP-disclosure ones.
    let mut request_headers = HeaderMap::new();
    if let Some(custom_headers) = &proxy_data.request_headers {
        for (key, value) in custom_headers
            .as_object()
            .unwrap_or(&serde_json::Map::new())
        {
            let key_lower = key.to_lowercase();
            if IP_DISCLOSURE_HEADERS.contains(&key_lower.as_str()) {
                continue;
            }
            if HOP_BY_HOP_HEADERS.contains(&key_lower.as_str()) {
                continue;
            }
            if BLOCKED_REQUEST_HEADERS.contains(&key_lower.as_str()) {
                continue;
            }
            if let Some(value_str) = value.as_str() {
                if let (Ok(name), Ok(val)) =
                    (HeaderName::from_str(key), HeaderValue::from_str(value_str))
                {
                    request_headers.insert(name, val);
                }
            }
        }
    }

    let mut method = reqwest::Method::from_bytes(req.method().as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);
    let follow_redirects = stream_manager.follow_redirects();
    let mut current_url = destination;
    let mut current_body = body;
    let mut redirects = 0usize;

    let upstream = loop {
        check_forward_destination(&current_url, &forward_cfg).await?;
        let response = stream_manager
            .forward_request_no_redirect(
                method.clone(),
                current_url.clone(),
                request_headers.clone(),
                current_body.clone(),
                forward_cfg.allowed_hosts.is_empty(),
            )
            .await?;
        let status = response.status();
        let is_redirect = matches!(
            status,
            reqwest::StatusCode::MOVED_PERMANENTLY
                | reqwest::StatusCode::FOUND
                | reqwest::StatusCode::SEE_OTHER
                | reqwest::StatusCode::TEMPORARY_REDIRECT
                | reqwest::StatusCode::PERMANENT_REDIRECT
        );
        if !follow_redirects || !is_redirect {
            break response;
        }
        let Some(location) = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
        else {
            break response;
        };
        if redirects >= 10 {
            return Err(AppError::Proxy("Too many redirects".to_string()));
        }
        let base = Url::parse(&current_url)
            .map_err(|_| AppError::BadRequest("Invalid redirect base URL".to_string()))?;
        let next = base
            .join(location)
            .map_err(|_| AppError::BadRequest("Invalid redirect location".to_string()))?;
        redirects += 1;
        // Never carry credentials to another origin.
        if next.origin() != base.origin() {
            for name in ["authorization", "cookie", "cookie2", "www-authenticate"] {
                request_headers.remove(name);
            }
        }
        if (status == reqwest::StatusCode::SEE_OTHER && method != reqwest::Method::HEAD)
            || ((status == reqwest::StatusCode::MOVED_PERMANENTLY
                || status == reqwest::StatusCode::FOUND)
                && method == reqwest::Method::POST)
        {
            method = reqwest::Method::GET;
            current_body = Bytes::new();
            request_headers.remove(reqwest::header::CONTENT_TYPE);
            request_headers.remove(reqwest::header::CONTENT_LENGTH);
        }
        current_url = next.to_string();
    };

    let upstream_status = StatusCode::from_u16(upstream.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    let upstream_headers = upstream.headers().clone();

    // Read body with size cap and timeout
    let resp_bytes = tokio::time::timeout(
        std::time::Duration::from_secs(forward_cfg.response_body_timeout_secs),
        read_capped_body(upstream, forward_cfg.max_response_body_bytes),
    )
    .await
    .map_err(|_| AppError::Proxy("Upstream response body timed out".into()))??;

    let mut response = HttpResponse::build(upstream_status);

    // Forward upstream headers, skipping hop-by-hop and duplicate Set-Cookie
    let mut set_cookies = Vec::new();
    for (k, v) in &upstream_headers {
        let k_lower = k.as_str().to_lowercase();
        if HOP_BY_HOP_HEADERS.contains(&k_lower.as_str()) {
            continue;
        }
        if k_lower == "set-cookie" {
            if let Ok(converted) = actix_web::http::header::HeaderValue::from_bytes(v.as_bytes()) {
                set_cookies.push(converted);
            }
            continue;
        }
        if let Ok(converted) = actix_web::http::header::HeaderValue::from_bytes(v.as_bytes()) {
            response.insert_header((k.as_str(), converted));
        }
    }
    for cookie in set_cookies {
        response.append_header(("set-cookie", cookie));
    }

    // Apply response header overrides from proxy_data (r_* params)
    if let Some(custom_headers) = &proxy_data.response_headers {
        for (key, value) in custom_headers
            .as_object()
            .unwrap_or(&serde_json::Map::new())
        {
            if let Some(value_str) = value.as_str() {
                response.insert_header((key.as_str(), value_str));
            }
        }
    }

    Ok(response.body(resp_bytes))
}

/// Shared URL-building logic used by generate_url and generate_encrypted_or_encoded_url.
///
/// Encrypted tokens use Python's path format: `{base}/_token_{token}{endpoint_path}`.
/// Unencrypted tokens use flat query params matching Python's encode_mediaflow_proxy_url.
/// When `base64_encode_destination` is true and no `api_password` is provided, the
/// destination URL is base64url-encoded and embedded in the URL path instead of `d=`.
#[allow(clippy::too_many_arguments)]
pub fn build_proxy_url(
    mediaflow_proxy_url: &str,
    endpoint: Option<&str>,
    destination_url: &str,
    query_params: &HashMap<String, String>,
    request_headers: &HashMap<String, String>,
    response_headers: &HashMap<String, String>,
    propagate_response_headers: &HashMap<String, String>,
    remove_response_headers: &[String],
    stream_transformer: Option<&str>,
    filename: Option<&str>,
    api_password: Option<&str>,
    expiration: Option<u64>,
    ip: Option<&str>,
    base64_encode_destination: bool,
) -> AppResult<String> {
    let base = mediaflow_proxy_url.trim_end_matches('/');
    let endpoint_path = endpoint
        .filter(|ep| !ep.is_empty())
        .map(|ep| format!("/{}", ep.trim_start_matches('/')))
        .unwrap_or_default();

    let normalized_request_headers = normalize_header_map(request_headers, &["h_"]);
    let normalized_response_headers = normalize_header_map(response_headers, &["r_"]);

    // Build the effective query-param map carried by the URL/token. Options
    // that used to be dropped from encrypted tokens are folded in here so
    // they survive the round trip through the middleware.
    let mut effective_query = query_params.clone();
    for (k, v) in normalize_header_map(propagate_response_headers, &["rp_"]) {
        if !v.is_empty() {
            effective_query.insert(format!("rp_{k}"), v);
        }
    }
    if !remove_response_headers.is_empty() {
        effective_query.insert("x_headers".to_string(), remove_response_headers.join(","));
    }
    if let Some(transformer) = stream_transformer.filter(|t| !t.is_empty()) {
        effective_query.insert("transformer".to_string(), transformer.to_string());
    }
    if let Some(fname) = filename.filter(|f| !f.is_empty()) {
        effective_query.insert("filename".to_string(), fname.to_string());
    }
    if base64_encode_destination {
        effective_query.insert("base64_encode_destination".to_string(), "true".to_string());
    }

    let endpoint_bears_filename = endpoint_takes_filename(&endpoint_path);

    if let Some(password) = api_password.filter(|p| !p.is_empty()) {
        let handler = EncryptionHandler::new(password.as_bytes()).map_err(|e| {
            AppError::Internal(format!("Failed to create encryption handler: {}", e))
        })?;

        let token_destination = if base64_encode_destination {
            encode_url_to_base64(destination_url)
        } else {
            destination_url.to_string()
        };

        let proxy_data = ProxyData {
            destination: token_destination,
            query_params: Some(sorted_json_object(&effective_query)),
            request_headers: Some(sorted_json_object(&normalized_request_headers)),
            response_headers: Some(sorted_json_object(&normalized_response_headers)),
            exp: expiration.map(|e| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    .saturating_add(e)
            }),
            ip: ip.map(|s| s.to_string()),
        };

        let token = handler.encrypt_deterministic(&proxy_data)?;

        // Preserve the complete externally visible proxy base URL, including
        // path prefixes used by reverse proxies/CDNs.
        let mut url = format!("{}/_token_{}{}", base, token, endpoint_path);
        if endpoint_bears_filename {
            if let Some(fname) = filename.filter(|f| !f.is_empty()) {
                url = format!("{}/{}", url, urlencoding::encode(fname));
            }
        }
        Ok(url)
    } else {
        // Unencrypted: flat query params matching Python's encode_mediaflow_proxy_url.
        let mut url = format!("{}{}", base, endpoint_path);
        let mut params: Vec<(String, String)> = Vec::new();

        if base64_encode_destination {
            let b64 = encode_url_to_base64(destination_url);
            if endpoint_path == "/proxy/stream" {
                url = format!("{}/{}", url, b64);
            } else {
                params.push(("d".to_string(), b64));
            }
        } else {
            params.push(("d".to_string(), destination_url.to_string()));
            if endpoint_bears_filename {
                if let Some(fname) = filename.filter(|f| !f.is_empty()) {
                    url = format!("{}/{}", url, urlencoding::encode(fname));
                }
            }
        }

        for (k, v) in sorted_pairs(&effective_query) {
            if !v.is_empty() {
                params.push((k, v));
            }
        }

        for (k, v) in sorted_pairs(&normalized_request_headers) {
            if v.is_empty() {
                continue;
            }
            let k_lower = k.to_lowercase();
            if SUPPORTED_REQUEST_HEADERS.contains(&k_lower.as_str()) {
                continue;
            }
            params.push((format!("h_{}", k), v));
        }

        for (k, v) in sorted_pairs(&normalized_response_headers) {
            if v.is_empty() {
                continue;
            }
            params.push((format!("r_{}", k), v));
        }

        if params.is_empty() {
            Ok(url)
        } else {
            let qs = params
                .iter()
                .map(|(k, v)| format!("{}={}", k, urlencoding::encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            Ok(format!("{}?{}", url, qs))
        }
    }
}

fn endpoint_takes_filename(endpoint_path: &str) -> bool {
    endpoint_path.trim_end_matches('/') == "/proxy/stream"
}

fn strip_prefix_ci<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let bytes = value.as_bytes();
    let prefix_bytes = prefix.as_bytes();
    if bytes.len() >= prefix_bytes.len()
        && bytes[..prefix_bytes.len()].eq_ignore_ascii_case(prefix_bytes)
    {
        Some(&value[prefix_bytes.len()..])
    } else {
        None
    }
}

fn normalize_header_map(
    headers: &HashMap<String, String>,
    prefixes_to_strip: &[&str],
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    // Sorted, so that `X` and `h_X` given together always resolve the same way.
    for (k, v) in sorted_pairs(headers) {
        if v.is_empty() {
            continue;
        }
        let mut key = k.trim().to_string();
        for prefix in prefixes_to_strip {
            if let Some(rest) = strip_prefix_ci(&key, prefix) {
                if !rest.is_empty() {
                    key = rest.to_string();
                }
                break;
            }
        }
        if !key.is_empty() {
            out.insert(key, v);
        }
    }
    out
}

fn sorted_pairs(map: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> =
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    pairs
}

fn sorted_json_object(map: &HashMap<String, String>) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    for (k, v) in sorted_pairs(map) {
        out.insert(k, serde_json::Value::String(v));
    }
    serde_json::Value::Object(out)
}

pub async fn generate_url(req: web::Json<GenerateUrlRequest>) -> AppResult<HttpResponse> {
    let url = build_proxy_url(
        &req.mediaflow_proxy_url,
        req.endpoint.as_deref(),
        &req.destination_url,
        &req.query_params,
        &req.request_headers,
        &req.response_headers,
        &req.propagate_response_headers,
        &req.remove_response_headers,
        req.stream_transformer.as_deref(),
        req.filename.as_deref(),
        req.api_password.as_deref(),
        req.expiration,
        req.ip.as_deref(),
        req.base64_encode_destination,
    )?;
    Ok(HttpResponse::Ok().json(serde_json::json!({ "url": url })))
}

// Mirrors Python's IP_LOOKUP_SERVICES — tried in order; first success wins.
const IP_LOOKUP_SERVICES: &[(&str, &str)] = &[
    ("https://api.ipify.org?format=json", "ip"),
    ("https://ipinfo.io/json", "ip"),
    ("https://httpbin.org/ip", "origin"),
];

pub async fn get_public_ip(
    stream_manager: web::Data<StreamManager>,
    forward_cfg: web::Data<ForwardConfig>,
) -> AppResult<HttpResponse> {
    if let Some(ref ip) = forward_cfg.public_ip {
        if !ip.is_empty() || !crate::warp::is_enabled() {
            return Ok(HttpResponse::Ok().json(serde_json::json!({ "ip": ip })));
        }
    }
    if crate::warp::is_enabled() {
        return match crate::warp::current_exit_ip() {
            Some(ip) => Ok(HttpResponse::Ok().json(serde_json::json!({ "ip": ip }))),
            None => Err(AppError::Upstream(
                "WARP tunnel is not connected; exit IP is unknown".to_string(),
            )),
        };
    }
    for (url, key) in IP_LOOKUP_SERVICES {
        match stream_manager
            .make_request((*url).to_string(), HeaderMap::new())
            .await
        {
            Ok(resp) => match resp.json::<serde_json::Value>().await {
                Ok(data) => {
                    if let Some(ip) = data.get(*key).and_then(|v| v.as_str()) {
                        let ip = ip.trim();
                        if !ip.is_empty() {
                            return Ok(HttpResponse::Ok().json(serde_json::json!({ "ip": ip })));
                        }
                    }
                    tracing::warn!("IP lookup {} returned no '{}' field", url, key);
                }
                Err(e) => tracing::warn!("IP lookup {} body parse failed: {}", url, e),
            },
            Err(e) => tracing::warn!("IP lookup {} request failed: {}", url, e),
        }
    }

    Err(AppError::Upstream(
        "Failed to retrieve public IP from all services".to_string(),
    ))
}

// Deprecated alias — same logic as generate_url. Returns both `url` and
// `encoded_url` so callers using either documented field name work.
pub async fn generate_encrypted_or_encoded_url(
    req: web::Json<GenerateUrlRequest>,
) -> AppResult<HttpResponse> {
    let url = build_proxy_url(
        &req.mediaflow_proxy_url,
        req.endpoint.as_deref(),
        &req.destination_url,
        &req.query_params,
        &req.request_headers,
        &req.response_headers,
        &req.propagate_response_headers,
        &req.remove_response_headers,
        req.stream_transformer.as_deref(),
        req.filename.as_deref(),
        req.api_password.as_deref(),
        req.expiration,
        req.ip.as_deref(),
        req.base64_encode_destination,
    )?;
    Ok(HttpResponse::Ok().json(serde_json::json!({ "url": url, "encoded_url": url })))
}

// ---------------------------------------------------------------------------
// Multiple-URL generation
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
pub struct MultiUrlRequestItem {
    pub endpoint: Option<String>,
    pub destination_url: String,
    #[serde(default)]
    pub query_params: HashMap<String, String>,
    #[serde(default)]
    pub request_headers: HashMap<String, String>,
    #[serde(default)]
    pub response_headers: HashMap<String, String>,
    #[serde(default)]
    pub propagate_response_headers: HashMap<String, String>,
    #[serde(default)]
    pub remove_response_headers: Vec<String>,
    pub stream_transformer: Option<String>,
    pub filename: Option<String>,
    #[serde(default)]
    pub base64_encode_destination: bool,
}

#[derive(Debug, serde::Deserialize)]
pub struct GenerateMultiUrlRequest {
    pub mediaflow_proxy_url: String,
    pub api_password: Option<String>,
    pub expiration: Option<u64>,
    pub ip: Option<String>,
    pub urls: Vec<MultiUrlRequestItem>,
}

pub async fn generate_urls(req: web::Json<GenerateMultiUrlRequest>) -> AppResult<HttpResponse> {
    let effective_password = req.api_password.as_deref().filter(|p| !p.is_empty());
    let mut encoded: Vec<String> = Vec::with_capacity(req.urls.len());

    for item in &req.urls {
        let url = build_proxy_url(
            &req.mediaflow_proxy_url,
            item.endpoint.as_deref(),
            &item.destination_url,
            &item.query_params,
            &item.request_headers,
            &item.response_headers,
            &item.propagate_response_headers,
            &item.remove_response_headers,
            item.stream_transformer.as_deref(),
            item.filename.as_deref(),
            effective_password,
            req.expiration,
            req.ip.as_deref(),
            item.base64_encode_destination,
        )?;
        encoded.push(url);
    }

    Ok(HttpResponse::Ok().json(serde_json::json!({ "urls": encoded })))
}

// ---------------------------------------------------------------------------
// Base64 utilities
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct Base64Query {
    pub url: Option<String>,
    pub encoded_url: Option<String>,
    pub d: Option<String>,
}

pub async fn base64_encode(req: HttpRequest) -> HttpResponse {
    let pairs = parse_query_pairs(req.query_string());
    let url = match pairs
        .iter()
        .find(|(k, _)| k == "url")
        .map(|(_, v)| v.as_str())
    {
        Some(u) => u,
        None => {
            return HttpResponse::BadRequest()
                .json(serde_json::json!({"error": "missing `url` query param"}))
        }
    };
    let encoded = encode_url_to_base64(url);
    HttpResponse::Ok().json(serde_json::json!({"encoded_url": encoded, "original_url": url}))
}

pub async fn base64_decode(req: HttpRequest) -> HttpResponse {
    let pairs = parse_query_pairs(req.query_string());
    let enc = match pairs
        .iter()
        .find(|(k, _)| k == "encoded_url")
        .map(|(_, v)| v.as_str())
    {
        Some(e) => e,
        None => {
            return HttpResponse::BadRequest()
                .json(serde_json::json!({"error": "missing `encoded_url` query param"}))
        }
    };
    match decode_base64_url(enc) {
        Some(decoded) => {
            HttpResponse::Ok().json(serde_json::json!({"decoded_url": decoded, "encoded_url": enc}))
        }
        None => HttpResponse::BadRequest().json(serde_json::json!({"error": "invalid base64 URL"})),
    }
}

pub async fn base64_check(req: HttpRequest) -> HttpResponse {
    let pairs = parse_query_pairs(req.query_string());
    let value = pairs
        .iter()
        .find(|(k, _)| k == "url")
        .or_else(|| pairs.iter().find(|(k, _)| k == "d"))
        .or_else(|| pairs.iter().find(|(k, _)| k == "encoded_url"))
        .map(|(_, v)| v.as_str());
    let url = match value {
        Some(u) => u,
        None => {
            return HttpResponse::BadRequest()
                .json(serde_json::json!({"error": "missing `url` query param"}))
        }
    };
    let is_b64 = is_base64_url(url);
    let mut result = serde_json::json!({"url": url, "is_base64": is_b64});
    if is_b64 {
        if let Some(decoded) = decode_base64_url(url) {
            result["decoded_url"] = serde_json::Value::String(decoded);
        }
    }
    HttpResponse::Ok().json(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ForwardConfig;

    fn forward_cfg() -> ForwardConfig {
        ForwardConfig::default()
    }

    #[tokio::test]
    async fn forward_blocks_non_public_destinations_and_embedded_ipv4() {
        let cfg = forward_cfg();
        let blocked = [
            "http://localhost/",
            "http://localhost./",
            "http://api.localhost/",
            "http://api.localhost./",
            "http://127.0.0.1/",
            "http://10.1.2.3/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://100.127.255.254/",
            "http://169.254.169.254/latest/meta-data",
            "http://0.0.0.0/",
            "http://224.0.0.1/",
            "http://240.0.0.1/",
            "http://255.255.255.255/",
            "http://192.0.2.1/",
            "http://[::1]/",
            "http://[::]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://[ff02::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::127.0.0.1]/",
            "http://[64:ff9b::127.0.0.1]/",
            "http://[64:ff9b::10.1.2.3]/",
            "http://[64:ff9b:1::1]/",
            "http://[2002:7f00:1::]/",
            "http://[2002:0a00:0001::]/",
            "http://[2001:db8::1]/",
        ];
        for url in blocked {
            let result = check_forward_destination(url, &cfg).await;
            assert!(
                matches!(result, Err(AppError::Forbidden(_))),
                "{url} must be refused, got {result:?}"
            );
        }

        for url in [
            "http://8.8.8.8/",
            "https://1.1.1.1/",
            "http://[2001:4860:4860::8888]/",
            "http://[::ffff:8.8.8.8]/",
            "http://[64:ff9b::8.8.8.8]/",
            "http://[2002:0808:0808::]/",
        ] {
            assert!(
                check_forward_destination(url, &cfg).await.is_ok(),
                "{url} should be allowed"
            );
        }
    }

    #[tokio::test]
    async fn forward_allowed_hosts_bypass_private_guard_and_scheme_is_checked() {
        let cfg = ForwardConfig {
            allowed_hosts: vec!["localhost".to_string(), "127.0.0.1".to_string()],
            ..ForwardConfig::default()
        };
        assert!(check_forward_destination("http://localhost:8080/", &cfg)
            .await
            .is_ok());
        assert!(check_forward_destination("http://127.0.0.1:9999/", &cfg)
            .await
            .is_ok());
        assert!(matches!(
            check_forward_destination("file:///etc/passwd", &cfg).await,
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            check_forward_destination("http://other.example/", &cfg).await,
            Err(AppError::Forbidden(_))
        ));
    }

    #[test]
    fn forward_body_limit_returns_413() {
        assert!(check_forward_body_limit(50 * 1024 * 1024, 50 * 1024 * 1024).is_ok());
        let err = check_forward_body_limit(50 * 1024 * 1024 + 1, 50 * 1024 * 1024)
            .expect_err("over limit must fail");
        use actix_web::ResponseError;
        assert_eq!(err.error_response().status().as_u16(), 413);
    }

    #[test]
    fn stream_status_mapping_matches_contract() {
        for status in [401, 407, 500, 502, 503] {
            assert!(upstream_status_becomes_502(
                reqwest::StatusCode::from_u16(status).unwrap()
            ));
        }
        for status in [400, 403, 404, 410, 416, 429] {
            assert!(!upstream_status_becomes_502(
                reqwest::StatusCode::from_u16(status).unwrap()
            ));
        }
    }

    fn token_data(url: &str, password: &str) -> ProxyData {
        let (_, rest) = url.split_once("/_token_").expect("token path");
        let end = rest.find('/').unwrap_or(rest.len());
        EncryptionHandler::new(password.as_bytes())
            .unwrap()
            .decrypt(&rest[..end], None)
            .unwrap()
    }

    #[test]
    fn generated_encrypted_url_carries_every_option_and_is_stable() {
        let mut query = HashMap::new();
        query.insert("zeta".to_string(), "2".to_string());
        query.insert("alpha".to_string(), "1".to_string());
        let mut req_h = HashMap::new();
        req_h.insert("h_Referer".to_string(), "https://site.example/".to_string());
        req_h.insert("Authorization".to_string(), "Bearer tok".to_string());
        let mut resp_h = HashMap::new();
        resp_h.insert("r_X-Added".to_string(), "yes".to_string());
        let mut prop_h = HashMap::new();
        prop_h.insert("rp_Cache-Control".to_string(), "no-cache".to_string());

        let args = || {
            (
                "https://proxy.example",
                Some("/proxy/stream"),
                "https://cdn.example/x.m3u8",
                &query,
                &req_h,
                &resp_h,
                &prop_h,
            )
        };
        let (base, endpoint, dest, q, rh, rsh, ph) = args();
        let first = build_proxy_url(
            base,
            endpoint,
            dest,
            q,
            rh,
            rsh,
            ph,
            &["X-Remove".to_string()],
            Some("tsfix"),
            Some("movie.m3u8"),
            Some("secret"),
            None,
            None,
            false,
        )
        .unwrap();
        let second = build_proxy_url(
            base,
            endpoint,
            dest,
            q,
            rh,
            rsh,
            ph,
            &["X-Remove".to_string()],
            Some("tsfix"),
            Some("movie.m3u8"),
            Some("secret"),
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(first, second);
        assert!(first.ends_with("/proxy/stream/movie.m3u8"), "{first}");
        let pd = token_data(&first, "secret");
        assert_eq!(pd.destination, dest);
        let req_headers = pd.request_headers.unwrap();
        assert_eq!(req_headers["Referer"], "https://site.example/");
        assert_eq!(req_headers["Authorization"], "Bearer tok");
        assert!(req_headers.get("h_Referer").is_none());
        let resp_headers = pd.response_headers.unwrap();
        assert_eq!(resp_headers["X-Added"], "yes");
        let qp = pd.query_params.unwrap();
        assert_eq!(qp["alpha"], "1");
        assert_eq!(qp["rp_Cache-Control"], "no-cache");
        assert_eq!(qp["x_headers"], "X-Remove");
        assert_eq!(qp["transformer"], "tsfix");
        assert_eq!(qp["filename"], "movie.m3u8");
    }

    #[test]
    fn generated_url_base64_flag_and_filename_rules() {
        let empty = HashMap::new();
        let encrypted = build_proxy_url(
            "https://proxy.example",
            Some("/proxy/hls/manifest.m3u8"),
            "https://cdn.example/x.m3u8",
            &empty,
            &empty,
            &empty,
            &empty,
            &[],
            None,
            Some("name.m3u8"),
            Some("secret"),
            None,
            None,
            true,
        )
        .unwrap();
        assert!(
            !encrypted.contains("/manifest.m3u8/name.m3u8"),
            "{encrypted}"
        );
        let pd = token_data(&encrypted, "secret");
        assert_eq!(
            pd.destination,
            encode_url_to_base64("https://cdn.example/x.m3u8")
        );
        let qp = pd.query_params.unwrap();
        assert_eq!(qp["base64_encode_destination"], "true");
        assert_eq!(qp["filename"], "name.m3u8");

        // Plain URLs keep every parameter in a stable order.
        let mut q = HashMap::new();
        for i in 0..6 {
            q.insert(format!("p{i}"), format!("v{i}"));
        }
        let mut h = HashMap::new();
        for i in 0..6 {
            h.insert(format!("X-H{i}"), format!("hv{i}"));
        }
        h.insert("h_Referer".to_string(), "https://site.example/".to_string());
        let plain = build_proxy_url(
            "https://proxy.example",
            Some("/proxy/stream"),
            "https://cdn.example/x.mp4",
            &q,
            &h,
            &empty,
            &empty,
            &[],
            None,
            Some("x.mp4"),
            None,
            None,
            None,
            false,
        )
        .unwrap();
        let plain2 = build_proxy_url(
            "https://proxy.example",
            Some("/proxy/stream"),
            "https://cdn.example/x.mp4",
            &q,
            &h,
            &empty,
            &empty,
            &[],
            None,
            Some("x.mp4"),
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(plain, plain2);
        assert!(plain.contains("h_Referer="), "{plain}");
        assert!(!plain.contains("h_h_"), "{plain}");
    }

    /// Loopback upstream: answers by path and records every request head.
    async fn mock_upstream() -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                    let (status, extra, body) = match path.as_str() {
                        "/cross" => (
                            "302 Found",
                            format!("Location: http://localhost:{}/end\r\n", addr.port()),
                            "",
                        ),
                        "/private" => ("302 Found", "Location: http://10.0.0.1/\r\n".into(), ""),
                        "/limited" => ("429 Too Many Requests", "Retry-After: 7\r\n".into(), ""),
                        "/range" => (
                            "416 Range Not Satisfiable",
                            "Content-Range: bytes */10\r\n".into(),
                            "",
                        ),
                        "/denied" => ("401 Unauthorized", String::new(), ""),
                        "/broken" => ("503 Service Unavailable", String::new(), ""),
                        "/cookies" => (
                            "200 OK",
                            "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n".into(),
                            "body",
                        ),
                        "/end" => ("200 OK", String::new(), "done"),
                        _ => ("404 Not Found", String::new(), "gone"),
                    };
                    let length = if head.starts_with("HEAD ") {
                        1234
                    } else {
                        body.len()
                    };
                    let body = if head.starts_with("HEAD ") { "" } else { body };
                    log.lock().unwrap().push(head);
                    let response = format!(
                        "HTTP/1.1 {status}\r\n{extra}Content-Length: {length}\r\nConnection: close\r\n\r\n{body}"
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        (addr, seen)
    }

    fn proxy_config() -> crate::config::ProxyConfig {
        crate::config::ProxyConfig {
            connect_timeout: 5,
            buffer_size: 8192,
            follow_redirects: true,
            proxy_url: None,
            all_proxy: false,
            transport_routes: HashMap::new(),
            request_timeout_factor: 4,
            max_concurrent_per_host: 10,
            pool_idle_timeout: 5,
            pool_max_idle_per_host: 1,
            body_read_timeout: 5,
        }
    }

    macro_rules! test_app {
        ($forward:expr) => {
            actix_web::test::init_service(
                actix_web::App::new()
                    .wrap(crate::auth::middleware::AuthMiddleware::new(String::new()))
                    .app_data(web::Data::new(StreamManager::new(proxy_config())))
                    .app_data(web::Data::new($forward))
                    .app_data(web::Data::new(AppMetrics::new()))
                    .route("/proxy/forward", web::get().to(proxy_forward))
                    .route("/proxy/stream", web::get().to(proxy_stream_get))
                    .route("/proxy/stream", web::head().to(proxy_stream_head))
                    .route("/base64/check", web::get().to(base64_check)),
            )
            .await
        };
    }

    #[actix_web::test]
    async fn stream_relays_status_cookies_and_head_length() {
        let (addr, _) = mock_upstream().await;
        let app = test_app!(forward_cfg());
        let uri = |path: &str| format!("/proxy/stream?d=http://{addr}{path}");
        for (path, status, header) in [
            ("/missing", 404, None),
            ("/limited", 429, Some(("retry-after", "7"))),
            ("/range", 416, Some(("content-range", "bytes */10"))),
            ("/denied", 502, None),
            ("/broken", 502, None),
        ] {
            let req = actix_web::test::TestRequest::get()
                .uri(&uri(path))
                .to_request();
            let resp = actix_web::test::call_service(&app, req).await;
            assert_eq!(resp.status().as_u16(), status, "{path}");
            if let Some((name, value)) = header {
                assert_eq!(resp.headers().get(name).unwrap(), value, "{path}");
            }
        }

        let req = actix_web::test::TestRequest::get()
            .uri(&uri("/cookies"))
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        let cookies: Vec<_> = resp.headers().get_all("set-cookie").collect();
        assert_eq!(cookies, ["a=1", "b=2"]);

        let req = actix_web::test::TestRequest::default()
            .method(actix_web::http::Method::HEAD)
            .uri(&uri("/end"))
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        use actix_web::body::{BodySize, MessageBody};
        assert_eq!(resp.response().body().size(), BodySize::Sized(1234));
    }

    #[actix_web::test]
    async fn forward_checks_every_hop_and_drops_credentials_across_origins() {
        let (addr, seen) = mock_upstream().await;
        let allowed = ForwardConfig {
            allowed_hosts: vec!["127.0.0.1".to_string(), "localhost".to_string()],
            ..ForwardConfig::default()
        };
        let app = test_app!(allowed);
        let req = actix_web::test::TestRequest::get()
            .uri(&format!(
                "/proxy/forward?d=http://{addr}/cross&h_authorization=Bearer+tok&h_cookie=s%3D1&h_x-keep=1"
            ))
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            let first = seen[0].to_lowercase();
            let second = seen[1].to_lowercase();
            assert!(first.contains("authorization: bearer tok"), "{first}");
            assert!(!second.contains("authorization:"), "{second}");
            assert!(!second.contains("cookie:"), "{second}");
            assert!(second.contains("x-keep: 1"), "{second}");
        }

        // The hop target is not on the list, so it must never be contacted.
        let req = actix_web::test::TestRequest::get()
            .uri(&format!("/proxy/forward?d=http://{addr}/private"))
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 403);
    }

    #[actix_web::test]
    async fn forward_stops_reading_a_response_over_the_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // An endless body: only a reader that stops at the limit can answer.
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
                    let _ = socket.write_all(head).await;
                    while socket.write_all(&[b'x'; 4096]).await.is_ok() {}
                });
            }
        });
        let app = test_app!(ForwardConfig {
            allowed_hosts: vec!["127.0.0.1".to_string()],
            max_response_body_bytes: 100_000,
            ..ForwardConfig::default()
        });
        let req = actix_web::test::TestRequest::get()
            .uri(&format!("/proxy/forward?d=http://{addr}/endless"))
            .to_request();
        let call = actix_web::test::call_service(&app, req);
        let resp = tokio::time::timeout(std::time::Duration::from_secs(20), call)
            .await
            .expect("must stop at the limit");
        assert_eq!(resp.status().as_u16(), 502);
    }

    #[actix_web::test]
    async fn base64_check_accepts_url_safe_unpadded_input() {
        let app = test_app!(forward_cfg());
        let encoded = encode_url_to_base64("https://example.com/a?x=>>>&y=???");
        assert!(encoded.contains(['-', '_']), "{encoded}");
        let req = actix_web::test::TestRequest::get()
            .uri(&format!("/base64/check?url={encoded}"))
            .to_request();
        let body: serde_json::Value = actix_web::test::call_and_read_body_json(&app, req).await;
        assert_eq!(body["is_base64"], true, "{body}");
    }
}
