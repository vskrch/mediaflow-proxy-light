//! Xtream Codes upstream forwarding and URL rewriting.
//!
//! `forward_api_request` fetches an upstream XC API URL (player_api.php,
//! panel_api.php, etc.), rewrites all stream URLs in the JSON response to
//! route through *this* MediaFlow instance, and returns the response.

use actix_web::HttpRequest;
use reqwest::header::HeaderMap;

use crate::{
    error::{AppError, AppResult},
    proxy::stream::StreamManager,
    utils::url::public_proxy_base_url,
    xtream::auth::encode_username_token,
};

fn upstream_host(upstream_url: &str) -> String {
    url::Url::parse(upstream_url)
        .ok()
        .and_then(|url| {
            url.host_str().map(|host| match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            })
        })
        .unwrap_or_else(|| "unknown host".to_string())
}

pub(crate) fn sanitize_upstream_error(err: AppError, upstream_url: &str, host: &str) -> AppError {
    let sanitize = |message: String| {
        let without_url = message.replace(upstream_url, host);
        redact_urls(&without_url, host)
    };
    match err {
        AppError::Proxy(message) => AppError::Proxy(sanitize(message)),
        AppError::Upstream(message) => AppError::Upstream(sanitize(message)),
        other => other,
    }
}

/// Remove URL-shaped tokens (reqwest errors embed the full request URL)
/// so credentials in the upstream URL never leak into logs or responses.
fn redact_urls(message: &str, host: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    loop {
        let next = match (rest.find("http://"), rest.find("https://")) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(start) = next else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '"' | '\''))
            .unwrap_or(after.len());
        out.push_str(host);
        rest = &after[end..];
    }
    out
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Forward an XC API request to upstream and rewrite stream URLs.
pub async fn forward_api_request(
    upstream_url: &str,
    req: &HttpRequest,
    stream_manager: &StreamManager,
    upstream_base: &str,
    actual_username: &str,
    api_password: Option<&str>,
    public_path: &str,
) -> AppResult<(Vec<u8>, String)> {
    let upstream_host = upstream_host(upstream_url);
    let raw = stream_manager
        .fetch_bytes(upstream_url.to_string(), HeaderMap::new())
        .await
        .map_err(|e| {
            let e = sanitize_upstream_error(e, upstream_url, &upstream_host);
            tracing::warn!("XC upstream error for {upstream_host}: {e}");
            e
        })?;

    let content_type = "application/json; charset=utf-8".to_string();

    let body_str = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(_) => return Ok((raw.to_vec(), content_type)),
    };

    // Only rewrite JSON bodies.
    let mediaflow_base = proxy_base_url(req, public_path);
    let rewritten = rewrite_urls_for_api(
        body_str,
        upstream_base,
        &mediaflow_base,
        actual_username,
        api_password,
    );

    Ok((rewritten.into_bytes(), content_type))
}

/// Get the public-facing base URL of this MediaFlow instance.
pub fn proxy_base_url(req: &HttpRequest, public_path: &str) -> String {
    public_proxy_base_url(req, public_path)
}

// ---------------------------------------------------------------------------
// URL rewriting
// ---------------------------------------------------------------------------

fn rewrite_strings(value: &mut serde_json::Value, rewrite: &impl Fn(&mut String)) {
    match value {
        serde_json::Value::Object(map) => {
            for child in map.values_mut() {
                rewrite_strings(child, rewrite);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                rewrite_strings(child, rewrite);
            }
        }
        serde_json::Value::String(text) => rewrite(text),
        _ => {}
    }
}

/// Rewrite all upstream stream URLs in an XC API JSON response so that they
/// route through this MediaFlow proxy, and replace the `username` field so
/// that subsequent player API calls are also routed correctly.
pub fn rewrite_urls_for_api(
    content: &str,
    upstream_base: &str,
    mediaflow_base: &str,
    actual_username: &str,
    api_password: Option<&str>,
) -> String {
    let Ok(mut body) = serde_json::from_str::<serde_json::Value>(content) else {
        return content.to_owned();
    };
    let upstream_origin = upstream_base.trim_end_matches('/');
    let encoded_username = encode_username_token(upstream_base, actual_username, api_password);
    if let Some(username) = body.pointer_mut("/user_info/username") {
        if username.as_str() == Some(actual_username) {
            *username = serde_json::Value::String(encoded_username.clone());
        }
    }
    // Some panels omit their port in stream links.
    let host_only = upstream_origin
        .rsplit_once(':')
        .filter(|(_, port)| port.parse::<u16>().is_ok())
        .map(|(host, _)| host);
    let user_slash = format!("/{actual_username}/");
    let token_slash = format!("/{encoded_username}/");
    rewrite_strings(&mut body, &|text| {
        let Some(path) = text
            .strip_prefix(upstream_origin)
            .or_else(|| text.strip_prefix(host_only?))
        else {
            return;
        };
        if !path.is_empty() && !path.starts_with(['/', '?', '#']) {
            return;
        }
        let path = path.replacen(&user_slash, &token_slash, 1);
        if let Some(panel) = path.strip_prefix("/hls/") {
            if !panel.starts_with(&token_slash[1..]) {
                *text = format!("{mediaflow_base}/hls/{encoded_username}/_panel/{panel}");
                return;
            }
        }
        *text = format!("{mediaflow_base}{path}");
    });
    body.to_string()
}

// ---------------------------------------------------------------------------
// Stream proxy helper
// ---------------------------------------------------------------------------

/// Proxy a raw upstream stream (live, VOD, series, timeshift) to the client.
/// Returns `(response_headers, body_bytes)`.
pub async fn proxy_upstream_stream(
    upstream_url: &str,
    request_headers: HeaderMap,
    stream_manager: &StreamManager,
) -> AppResult<(reqwest::header::HeaderMap, bytes::Bytes)> {
    let upstream_host = upstream_host(upstream_url);
    let response = stream_manager
        .make_request(upstream_url.to_string(), request_headers)
        .await
        .map_err(|e| sanitize_upstream_error(e, upstream_url, &upstream_host))?;

    let headers = response.headers().clone();
    let body = response.bytes().await.map_err(|e| {
        let e = e.without_url();
        AppError::Proxy(format!(
            "Failed to read upstream stream: {}",
            redact_urls(&e.to_string(), &upstream_host)
        ))
    })?;

    Ok((headers, body))
}

// ---------------------------------------------------------------------------
// Build upstream URL helpers
// ---------------------------------------------------------------------------

/// Construct a full upstream URL by joining a base URL with a relative path.
pub fn build_upstream_url(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    let path = path.trim_start_matches('/');
    format!("{base}/{path}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_host_strips_credentials_path_and_query() {
        assert_eq!(
            upstream_host(
                "http://user:pass@panel.example:8080/player_api.php?username=u&password=p"
            ),
            "panel.example:8080"
        );
        assert_eq!(upstream_host("not a url"), "unknown host");
    }

    #[test]
    fn sanitized_error_does_not_contain_upstream_url_or_credentials() {
        let upstream_url =
            "http://user:secret@panel.example/player_api.php?username=u&password=secret";
        let err = AppError::Proxy(format!(
            "Failed to connect to upstream: error sending request for url ({upstream_url})"
        ));
        let sanitized = sanitize_upstream_error(err, upstream_url, "panel.example");
        let text = sanitized.to_string();
        assert!(!text.contains("secret"));
        assert!(!text.contains("username"));
        assert!(!text.contains("http://"));
        assert!(text.contains("panel.example"));
    }
}
