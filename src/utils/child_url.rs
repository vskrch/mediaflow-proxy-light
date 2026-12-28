//! Build child proxy URLs (playlist entries, segments, keys, ...).
//!
//! When an `api_password` is configured, child links use deterministic
//! encrypted tokens that inherit the incoming request's `exp`, `ip` and
//! pass-through headers instead of exposing the password in the URL. Without
//! a configured password, links use the plain query-string format expected by
//! unauthenticated servers.

use std::collections::HashMap;

use crate::{
    auth::encryption::{EncryptionHandler, ProxyData},
    error::{AppError, AppResult},
    models::request::SUPPORTED_REQUEST_HEADERS,
};

/// Reusable builder for proxy URLs minted from one playlist request.
///
/// Holds the encryption handler so it is constructed once per playlist rather
/// than once per rewritten link.
#[derive(Clone)]
pub struct ChildUrl {
    proxy_base: String,
    api_password_configured: bool,
    encryption_handler: Option<EncryptionHandler>,
    exp: Option<u64>,
    ip: Option<String>,
}

impl ChildUrl {
    /// Build from the configured `api_password` and the incoming request's
    /// `ProxyData` (used to inherit `exp` and `ip`).
    pub fn new(proxy_base: &str, api_password: &str, proxy_data: &ProxyData) -> Self {
        Self::from_restrictions(
            proxy_base,
            api_password,
            proxy_data.exp,
            proxy_data.ip.clone(),
        )
    }

    /// Build from explicit restrictions (used by HLS where `ProxyParams`
    /// already carries `exp` and `ip`).
    pub fn from_restrictions(
        proxy_base: &str,
        api_password: &str,
        exp: Option<u64>,
        ip: Option<String>,
    ) -> Self {
        let api_password_configured = !api_password.is_empty();
        let encryption_handler = if api_password_configured {
            EncryptionHandler::new(api_password.as_bytes()).ok()
        } else {
            None
        };

        Self {
            proxy_base: proxy_base.trim_end_matches('/').to_string(),
            api_password_configured,
            encryption_handler,
            exp,
            ip,
        }
    }

    /// True when child URLs are minted as encrypted `/_token_...` links.
    pub fn is_tokenized(&self) -> bool {
        self.api_password_configured
    }

    /// Build a child URL for `endpoint` pointing at `destination`.
    pub fn build(
        &self,
        endpoint: &str,
        destination: &str,
        query_params: &HashMap<String, String>,
        request_headers: &HashMap<String, String>,
    ) -> AppResult<String> {
        let endpoint_path = normalize_endpoint(endpoint);

        if self.api_password_configured {
            let handler = self.encryption_handler.as_ref().ok_or_else(|| {
                AppError::Internal("Failed to initialize child URL encryption handler".to_string())
            })?;
            let normalized_headers = normalized_request_headers(request_headers);
            let proxy_data = ProxyData {
                destination: destination.to_string(),
                query_params: Some(sorted_value_map(query_params)),
                request_headers: Some(sorted_value_map(&normalized_headers)),
                response_headers: None,
                exp: self.exp,
                ip: self.ip.clone(),
            };
            let token = handler.encrypt_deterministic(&proxy_data)?;
            return Ok(format!(
                "{}/_token_{}{}",
                self.proxy_base, token, endpoint_path
            ));
        }

        Ok(self.build_plain(&endpoint_path, destination, query_params, request_headers))
    }

    /// Like [`build`](Self::build), but falls back to the plain query URL if
    /// token generation fails, so request data can never cause a panic.
    pub fn build_or_plain(
        &self,
        endpoint: &str,
        destination: &str,
        query_params: &HashMap<String, String>,
        request_headers: &HashMap<String, String>,
    ) -> String {
        match self.build(endpoint, destination, query_params, request_headers) {
            Ok(url) => url,
            Err(e) => {
                tracing::warn!("Failed to build token child URL: {e}");
                let endpoint_path = normalize_endpoint(endpoint);
                self.build_plain(&endpoint_path, destination, query_params, request_headers)
            }
        }
    }

    fn build_plain(
        &self,
        endpoint_path: &str,
        destination: &str,
        query_params: &HashMap<String, String>,
        request_headers: &HashMap<String, String>,
    ) -> String {
        let url = format!("{}{}", self.proxy_base, endpoint_path);
        let mut params: Vec<(String, String)> = vec![("d".to_string(), destination.to_string())];

        for (k, v) in sorted_pairs(query_params) {
            if !v.is_empty() {
                params.push((k, v));
            }
        }

        let normalized_headers = normalized_request_headers(request_headers);
        for (k, v) in sorted_pairs(&normalized_headers) {
            if v.is_empty() {
                continue;
            }
            let k_lower = k.to_lowercase();
            if SUPPORTED_REQUEST_HEADERS.contains(&k_lower.as_str()) {
                continue;
            }
            params.push((format!("h_{}", k), v));
        }

        let qs = params
            .iter()
            .map(|(k, v)| format!("{}={}", k, urlencoding::encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        format!("{}?{}", url, qs)
    }
}

/// Extract pass-through request headers from a decrypted `ProxyData`.
pub fn request_headers_from_proxy_data(proxy_data: &ProxyData) -> HashMap<String, String> {
    proxy_data
        .request_headers
        .as_ref()
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn normalize_endpoint(endpoint: &str) -> String {
    if endpoint.is_empty() {
        String::new()
    } else if endpoint.starts_with('/') {
        endpoint.to_string()
    } else {
        format!("/{}", endpoint)
    }
}

fn normalized_request_headers(headers: &HashMap<String, String>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    // Sorted, so that `X` and `h_X` given together always resolve the same way.
    for (k, v) in sorted_pairs(headers) {
        let lower = k.to_lowercase();
        let bare = if let Some(stripped) = lower.strip_prefix("h_") {
            // Keep the original casing of the header name after `h_`.
            if k.len() >= 2 && k[..2].eq_ignore_ascii_case("h_") {
                k[2..].to_string()
            } else {
                stripped.to_string()
            }
        } else {
            k.clone()
        };
        if !bare.is_empty() {
            out.insert(bare, v);
        }
    }
    out
}

fn sorted_pairs(map: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> =
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs
}

fn sorted_value_map(map: &HashMap<String, String>) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    for (k, v) in sorted_pairs(map) {
        out.insert(k, serde_json::Value::String(v));
    }
    serde_json::Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy_data() -> ProxyData {
        ProxyData {
            destination: "https://cdn.example.com/master.m3u8".to_string(),
            query_params: None,
            request_headers: None,
            response_headers: None,
            exp: Some(4_102_444_800),
            ip: Some("203.0.113.7".to_string()),
        }
    }

    fn decrypt(url: &str, password: &str) -> ProxyData {
        let (_, rest) = url.split_once("/_token_").expect("expected token URL");
        let end = rest.find('/').unwrap_or(rest.len());
        EncryptionHandler::new(password.as_bytes())
            .unwrap()
            .decrypt(&rest[..end], Some("203.0.113.7"))
            .unwrap()
    }

    #[test]
    fn token_url_inherits_restrictions_headers_and_is_stable() {
        let data = proxy_data();
        let builder = ChildUrl::new("https://proxy.example/prefix", "secret", &data);
        let mut query = HashMap::new();
        query.insert(
            "playlist_url".to_string(),
            "https://cdn.example.com/live.m3u8".to_string(),
        );
        query.insert("b".to_string(), "2".to_string());
        query.insert("a".to_string(), "1".to_string());
        let mut headers = HashMap::new();
        headers.insert("Referer".to_string(), "https://site.example/".to_string());

        let first = builder
            .build(
                "/proxy/hls/segment.ts",
                "https://cdn.example.com/seg.ts",
                &query,
                &headers,
            )
            .unwrap();
        let second = builder
            .build(
                "/proxy/hls/segment.ts",
                "https://cdn.example.com/seg.ts",
                &query,
                &headers,
            )
            .unwrap();

        assert_eq!(first, second);
        assert!(!first.contains("secret"));
        assert!(first.starts_with("https://proxy.example/prefix/_token_"));
        assert!(first.ends_with("/proxy/hls/segment.ts"));

        let pd = decrypt(&first, "secret");
        assert_eq!(pd.destination, "https://cdn.example.com/seg.ts");
        assert_eq!(pd.exp, Some(4_102_444_800));
        assert_eq!(pd.ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(
            pd.request_headers,
            Some(serde_json::json!({"Referer": "https://site.example/"}))
        );
        let qp = pd.query_params.unwrap();
        let keys: Vec<&str> = qp.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["a", "b", "playlist_url"]);
    }

    #[test]
    fn plain_url_parameter_order_is_stable_and_h_prefix_is_not_doubled() {
        let data = proxy_data();
        let builder = ChildUrl::new("https://proxy.example/", "", &data);
        let mut query = HashMap::new();
        for i in 0..8 {
            query.insert(format!("q{i}"), format!("v{i}"));
        }
        let mut headers = HashMap::new();
        for i in 0..8 {
            headers.insert(format!("X-H{i}"), format!("hv{i}"));
        }
        headers.insert("h_Referer".to_string(), "https://site.example/".to_string());
        let first = builder
            .build(
                "/proxy/hls/segment.ts",
                "https://cdn.example.com/s.ts",
                &query,
                &headers,
            )
            .unwrap();
        let second = builder
            .build(
                "/proxy/hls/segment.ts",
                "https://cdn.example.com/s.ts",
                &query,
                &headers,
            )
            .unwrap();
        assert_eq!(first, second);
        assert!(first.contains("h_X-H0="), "{first}");
        assert!(first.contains("h_Referer="), "{first}");
        assert!(!first.contains("h_h_"), "{first}");
        let query_part = first.split('?').nth(1).unwrap();
        let keys: Vec<&str> = query_part
            .split('&')
            .filter_map(|p| p.split_once('=').map(|(k, _)| k))
            .collect();
        assert_eq!(keys[0], "d");
        let mut sorted_query: Vec<&str> = keys[1..9].to_vec();
        let observed = sorted_query.clone();
        sorted_query.sort();
        assert_eq!(observed, sorted_query, "query params stable");
    }

    #[test]
    fn plain_url_matches_query_format_without_token() {
        let data = ProxyData {
            exp: None,
            ip: None,
            ..proxy_data()
        };
        let builder = ChildUrl::new("https://proxy.example/prefix/", "", &data);
        let mut query = HashMap::new();
        query.insert(
            "playlist_url".to_string(),
            "https://cdn.example.com/live.m3u8".to_string(),
        );
        let mut headers = HashMap::new();
        headers.insert("Referer".to_string(), "https://site.example/".to_string());
        headers.insert("Range".to_string(), "bytes=0-1".to_string());

        let url = builder
            .build(
                "/proxy/hls/segment.ts",
                "https://cdn.example.com/seg.ts",
                &query,
                &headers,
            )
            .unwrap();

        assert_eq!(
            url,
            "https://proxy.example/prefix/proxy/hls/segment.ts?d=https%3A%2F%2Fcdn.example.com%2Fseg.ts&playlist_url=https%3A%2F%2Fcdn.example.com%2Flive.m3u8&h_Referer=https%3A%2F%2Fsite.example%2F"
        );
        assert!(!url.contains("/_token_"));
        assert!(!url.contains("api_password"));
    }
}
