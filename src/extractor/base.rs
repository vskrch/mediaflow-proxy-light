//! Base extractor trait and shared types.

use dashmap::DashMap;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rquest_util::Emulation;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::OnceLock;
use tokio::time::Duration;

use crate::config::{ProxyConfig, ProxyRouter};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Result returned by every extractor.
#[derive(Debug, Clone)]
pub struct ExtractorResult {
    /// The final (direct) media URL.
    pub destination_url: String,
    /// HTTP headers needed when fetching `destination_url`.
    pub request_headers: HashMap<String, String>,
    /// Which MediaFlow endpoint should proxy this URL.
    /// One of `"proxy_stream_endpoint"` or `"hls_manifest_proxy"`.
    pub mediaflow_endpoint: &'static str,
}

/// Extra parameters that can be passed from the HTTP query string.
#[derive(Debug, Default, Clone)]
pub struct ExtraParams {
    pub raw: HashMap<String, String>,
}

// ---------------------------------------------------------------------------
// Extractor trait
// ---------------------------------------------------------------------------

#[async_trait::async_trait]
pub trait Extractor: Send + Sync {
    /// The canonical host name (e.g. `"Streamtape"`).
    fn host_name(&self) -> &'static str;

    /// Extract the final URL from `url`.
    async fn extract(
        &self,
        url: &str,
        extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError>;
}

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ExtractorError {
    #[error("Extractor error: {0}")]
    Extract(String),

    #[error("HTTP error {status}: {message}")]
    Http { status: u16, message: String },

    #[error("Network error: {0}")]
    Network(String),
}

impl ExtractorError {
    pub fn extract(msg: impl Into<String>) -> Self {
        ExtractorError::Extract(msg.into())
    }
}

// ---------------------------------------------------------------------------
// Route resolution
// ---------------------------------------------------------------------------

/// Resolved transport settings for one destination URL.
#[derive(Debug, Clone)]
pub struct ResolvedRoute {
    pub proxy_url: Option<String>,
    pub verify_ssl: bool,
}

/// Resolves transport routes per destination URL and caches the constructed
/// HTTP clients.  A route that requires a proxy but has no usable proxy URL,
/// or whose proxy URL cannot be parsed, is an error — never a direct connect.
#[derive(Clone)]
pub struct RouteResolver {
    router: ProxyRouter,
    default_proxy: Option<String>,
    all_proxy: bool,
}

impl RouteResolver {
    /// Legacy behaviour used by `get_extractor(..., proxy_url, ...)`.
    pub fn from_proxy_url(proxy_url: Option<String>) -> Self {
        let default_proxy = proxy_url.filter(|p| !p.is_empty());
        let all_proxy = default_proxy.is_some();
        Self {
            router: ProxyRouter::new(default_proxy.clone(), all_proxy, HashMap::new()),
            default_proxy,
            all_proxy,
        }
    }

    /// Full transport-route behaviour from the server's `[proxy]` config.
    pub fn from_config(config: &ProxyConfig) -> Self {
        Self {
            router: ProxyRouter::from_config(config),
            default_proxy: config.proxy_url.clone().filter(|p| !p.is_empty()),
            all_proxy: config.all_proxy,
        }
    }

    pub fn resolve(&self, url: &str) -> Result<ResolvedRoute, ExtractorError> {
        let parsed =
            url::Url::parse(url).map_err(|_| ExtractorError::extract("invalid destination URL"))?;
        let route = self.router.get_proxy_config(parsed.as_str());
        let (proxy_url, verify_ssl, require_proxy) = match route {
            Some(rc) => {
                let (proxy_url, require_proxy) = if rc.proxy {
                    let p = rc
                        .proxy_url
                        .clone()
                        .filter(|u| !u.is_empty())
                        .or_else(|| self.default_proxy.clone())
                        .filter(|u| !u.is_empty());
                    (p, true)
                } else {
                    (None, false)
                };
                (proxy_url, rc.verify_ssl, require_proxy)
            }
            None => {
                if self.all_proxy {
                    (self.default_proxy.clone(), true, true)
                } else {
                    (None, true, false)
                }
            }
        };

        if require_proxy && proxy_url.is_none() {
            return Err(ExtractorError::extract(
                "proxy route requires a proxy URL, but none is configured",
            ));
        }

        Ok(ResolvedRoute {
            proxy_url,
            verify_ssl,
        })
    }

    pub fn reqwest_client_for(&self, url: &str) -> Result<reqwest::Client, ExtractorError> {
        let route = self.resolve(url)?;
        let key = client_key(route.proxy_url.as_deref(), route.verify_ssl, "reqwest");
        static CACHE: OnceLock<DashMap<String, reqwest::Client>> = OnceLock::new();
        let cache = CACHE.get_or_init(DashMap::new);
        if let Some(c) = cache.get(&key) {
            return Ok(c.clone());
        }
        let client = build_reqwest_client_inner(route.proxy_url.as_deref(), route.verify_ssl)?;
        cache.insert(key, client.clone());
        Ok(client)
    }

    pub fn chrome_client_for(&self, url: &str) -> Result<rquest::Client, ExtractorError> {
        let route = self.resolve(url)?;
        let key = client_key(route.proxy_url.as_deref(), route.verify_ssl, "rquest");
        static CACHE: OnceLock<DashMap<String, rquest::Client>> = OnceLock::new();
        let cache = CACHE.get_or_init(DashMap::new);
        if let Some(c) = cache.get(&key) {
            return Ok(c.clone());
        }
        let client = build_chrome_client_inner(route.proxy_url.as_deref(), route.verify_ssl)?;
        cache.insert(key, client.clone());
        Ok(client)
    }
}

fn client_key(proxy_url: Option<&str>, verify_ssl: bool, kind: &str) -> String {
    format!("{kind}|{verify_ssl}|{}", proxy_url.unwrap_or(""))
}

fn build_reqwest_client_inner(
    proxy_url: Option<&str>,
    verify_ssl: bool,
) -> Result<reqwest::Client, ExtractorError> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::limited(5))
        .pool_max_idle_per_host(20)
        .pool_idle_timeout(Duration::from_secs(90))
        .user_agent(DEFAULT_UA);

    if let Some(url) = proxy_url {
        let proxy = reqwest::Proxy::all(url)
            .map_err(|_| ExtractorError::extract("invalid proxy URL for route"))?;
        builder = builder.proxy(proxy);
    }
    if !verify_ssl {
        builder = builder.danger_accept_invalid_certs(true);
    }

    builder
        .build()
        .map_err(|e| ExtractorError::extract(format!("failed to build HTTP client: {e}")))
}

fn build_chrome_client_inner(
    proxy_url: Option<&str>,
    verify_ssl: bool,
) -> Result<rquest::Client, ExtractorError> {
    let mut builder = rquest::Client::builder()
        .emulation(Emulation::Chrome133)
        .timeout(Duration::from_secs(30))
        .redirect(rquest::redirect::Policy::limited(5));

    if let Some(url) = proxy_url {
        let proxy = rquest::Proxy::all(url)
            .map_err(|_| ExtractorError::extract("invalid proxy URL for route"))?;
        builder = builder.proxy(proxy);
    }
    if !verify_ssl {
        builder = builder.cert_verification(false);
    }

    builder
        .build()
        .map_err(|e| ExtractorError::extract(format!("failed to build browser client: {e}")))
}

pub(crate) fn headers_to_reqwest(headers: &HashMap<String, String>) -> HeaderMap {
    let mut hm = HeaderMap::new();
    for (k, v) in headers {
        if let (Ok(n), Ok(val)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
            hm.insert(n, val);
        }
    }
    hm
}

pub(crate) fn headers_to_rquest(headers: &HashMap<String, String>) -> rquest::header::HeaderMap {
    let mut hm = rquest::header::HeaderMap::new();
    for (k, v) in headers {
        if let (Ok(n), Ok(val)) = (
            rquest::header::HeaderName::from_str(k),
            rquest::header::HeaderValue::from_str(v),
        ) {
            hm.insert(n, val);
        }
    }
    hm
}

const DEFAULT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

// ---------------------------------------------------------------------------
// BaseExtractor helper struct (shared HTTP client logic)
// ---------------------------------------------------------------------------

pub struct BaseExtractor {
    pub base_headers: HashMap<String, String>,
    /// Headers explicitly supplied by the caller (`h_*`), lower-cased names.
    pub request_headers: HashMap<String, String>,
    pub mediaflow_endpoint: &'static str,
    resolver: RouteResolver,
}

impl BaseExtractor {
    pub fn new(request_headers: HashMap<String, String>, proxy_url: Option<String>) -> Self {
        Self::with_resolver(request_headers, RouteResolver::from_proxy_url(proxy_url))
    }

    pub fn with_resolver(
        request_headers: HashMap<String, String>,
        resolver: RouteResolver,
    ) -> Self {
        let mut user = HashMap::new();
        for (k, v) in request_headers {
            user.insert(k.to_lowercase(), v);
        }

        let mut base_headers = HashMap::new();
        base_headers.insert("user-agent".to_string(), DEFAULT_UA.to_string());
        base_headers.extend(user.clone());

        Self {
            base_headers,
            request_headers: user,
            mediaflow_endpoint: "proxy_stream_endpoint",
            resolver,
        }
    }

    /// Get the outbound reqwest client for `url`, resolving its transport route.
    pub fn reqwest_client_for(&self, url: &str) -> Result<reqwest::Client, ExtractorError> {
        self.resolver.reqwest_client_for(url)
    }

    /// Get the outbound Chrome-impersonating client for `url`.
    pub fn chrome_client_for(&self, url: &str) -> Result<rquest::Client, ExtractorError> {
        self.resolver.chrome_client_for(url)
    }

    /// Fetch a clean direct client (used by local Byparr calls only; callers
    /// must refuse Byparr while WARP is enabled).
    pub fn build_direct_client(
        &self,
        timeout_secs: u64,
    ) -> Result<reqwest::Client, ExtractorError> {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .user_agent(DEFAULT_UA)
            .build()
            .map_err(|e| ExtractorError::extract(format!("failed to build direct client: {e}")))
    }

    /// Merge base headers, extractor defaults and caller-supplied headers.
    /// Caller-supplied headers always win and header names are lower-cased.
    pub fn merged_headers(
        &self,
        extra: Option<&HashMap<String, String>>,
    ) -> HashMap<String, String> {
        let mut merged = self.base_headers.clone();
        if let Some(extra) = extra {
            for (k, v) in extra {
                let key = k.to_lowercase();
                if !self.request_headers.contains_key(&key) {
                    merged.insert(key, v.clone());
                }
            }
        }
        for (k, v) in &self.request_headers {
            merged.insert(k.clone(), v.clone());
        }
        merged
    }

    /// Build result request headers from defaults that caller headers may override.
    pub fn headers_with_defaults(&self, defaults: &[(&str, &str)]) -> HashMap<String, String> {
        let mut headers = self.base_headers.clone();
        for (k, v) in defaults {
            let key = k.to_lowercase();
            if !self.request_headers.contains_key(&key) {
                headers.insert(key, (*v).to_string());
            }
        }
        for (k, v) in &self.request_headers {
            headers.insert(k.clone(), v.clone());
        }
        headers
    }

    /// Make an HTTP POST request with a JSON body and return the response body as a string.
    pub async fn post_json_text(
        &self,
        url: &str,
        body: serde_json::Value,
        extra_headers: Option<HashMap<String, String>>,
    ) -> Result<(String, String), ExtractorError> {
        let client = self.reqwest_client_for(url)?;
        let hm = headers_to_reqwest(&self.merged_headers(extra_headers.as_ref()));

        let resp = client
            .post(url)
            .headers(hm)
            .json(&body)
            .send()
            .await
            .map_err(|e| ExtractorError::Network(e.without_url().to_string()))?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(ExtractorError::Http {
                status,
                message: format!("HTTP {status}"),
            });
        }

        let final_url = resp.url().to_string();
        let text = resp
            .text()
            .await
            .map_err(|e| ExtractorError::Network(e.without_url().to_string()))?;
        Ok((text, final_url))
    }

    /// Make an HTTP GET request and return the response body as a string.
    pub async fn get_text(
        &self,
        url: &str,
        extra_headers: Option<HashMap<String, String>>,
    ) -> Result<(String, String), ExtractorError> {
        let client = self.reqwest_client_for(url)?;
        let hm = headers_to_reqwest(&self.merged_headers(extra_headers.as_ref()));

        let resp = client
            .get(url)
            .headers(hm)
            .send()
            .await
            .map_err(|e| ExtractorError::Network(e.without_url().to_string()))?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(ExtractorError::Http {
                status,
                message: format!("HTTP {status}"),
            });
        }

        let final_url = resp.url().to_string();
        let text = resp
            .text()
            .await
            .map_err(|e| ExtractorError::Network(e.without_url().to_string()))?;
        Ok((text, final_url))
    }
}

/// Replace every URL inside an error message with its host, for logs and
/// error responses (paths and query strings can carry tokens).
pub fn redact_urls(message: &str) -> String {
    message
        .split(' ')
        .map(|word| {
            if word.contains("://") {
                url_host_for_log(word.trim_matches(['(', ')', '"', '\'']))
            } else {
                word.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// URL helper
// ---------------------------------------------------------------------------

/// Resolve a possibly relative / protocol-relative URL against a page URL.
pub fn resolve_against(page_url: &str, found: &str) -> String {
    crate::utils::url::resolve_url(page_url, found.trim())
}

/// Extract only the host[:port] part of a URL for safe logging.
pub fn url_host_for_log(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_else(|| "unknown host".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_uses_matching_route_and_verify_ssl_per_host() {
        let mut routes = HashMap::new();
        routes.insert(
            "all://*.example.test".to_string(),
            crate::config::ProxyRouteConfig {
                proxy: true,
                proxy_url: Some("http://127.0.0.1:9999".to_string()),
                verify_ssl: false,
            },
        );
        routes.insert(
            "all://other.test".to_string(),
            crate::config::ProxyRouteConfig {
                proxy: false,
                proxy_url: None,
                verify_ssl: false,
            },
        );
        let cfg = ProxyConfig {
            connect_timeout: 5,
            buffer_size: 8192,
            follow_redirects: true,
            proxy_url: Some("http://127.0.0.1:8888".to_string()),
            all_proxy: false,
            transport_routes: routes,
            request_timeout_factor: 8,
            max_concurrent_per_host: 0,
            pool_idle_timeout: 5,
            pool_max_idle_per_host: 5,
            body_read_timeout: 5,
        };
        let resolver = RouteResolver::from_config(&cfg);

        let a = resolver.resolve("https://cdn.example.test/page").unwrap();
        assert_eq!(a.proxy_url.as_deref(), Some("http://127.0.0.1:9999"));
        assert!(!a.verify_ssl);

        let b = resolver.resolve("https://other.test/page").unwrap();
        assert_eq!(b.proxy_url, None);
        assert!(!b.verify_ssl);

        let c = resolver.resolve("https://unmatched.test/page").unwrap();
        assert_eq!(c.proxy_url, None);
        assert!(c.verify_ssl);
    }

    #[test]
    fn invalid_proxy_url_is_error_not_direct() {
        let mut routes = HashMap::new();
        routes.insert(
            "all://broken.test".to_string(),
            crate::config::ProxyRouteConfig {
                proxy: true,
                proxy_url: Some("not a valid proxy".to_string()),
                verify_ssl: true,
            },
        );
        let cfg = ProxyConfig {
            connect_timeout: 5,
            buffer_size: 8192,
            follow_redirects: true,
            proxy_url: None,
            all_proxy: false,
            transport_routes: routes,
            request_timeout_factor: 8,
            max_concurrent_per_host: 0,
            pool_idle_timeout: 5,
            pool_max_idle_per_host: 5,
            body_read_timeout: 5,
        };
        let resolver = RouteResolver::from_config(&cfg);
        let err = resolver
            .reqwest_client_for("http://broken.test/page")
            .expect_err("invalid proxy URL must error");
        assert!(err.to_string().to_lowercase().contains("proxy"));
    }

    #[test]
    fn caller_headers_override_extractor_defaults_case_insensitively() {
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), "CustomUA".to_string());
        headers.insert("h_Referer".to_string(), "https://ref.example/".to_string());
        let base = BaseExtractor::new(headers, None);
        let mut extra = HashMap::new();
        extra.insert("user-agent".to_string(), "ExtractorUA".to_string());
        extra.insert(
            "referer".to_string(),
            "https://default.example/".to_string(),
        );
        let merged = base.merged_headers(Some(&extra));
        assert_eq!(
            merged.get("user-agent").map(String::as_str),
            Some("CustomUA")
        );
        assert_eq!(
            merged.get("h_referer").map(String::as_str),
            Some("https://ref.example/")
        );
        // The literal `h_` prefix is only stripped by the HTTP handler; base
        // keeps user-provided names lower-cased.
        let defaults = base.headers_with_defaults(&[("user-agent", "Other"), ("referer", "Page")]);
        assert_eq!(
            defaults.get("user-agent").map(String::as_str),
            Some("CustomUA")
        );
        assert_eq!(defaults.get("referer").map(String::as_str), Some("Page"));
    }

    #[test]
    fn e8_error_messages_name_hosts_only() {
        assert_eq!(
            redact_urls("cannot parse URL: https://site.example/w/1?token=abc"),
            "cannot parse URL: site.example"
        );
    }

    #[test]
    fn relative_and_protocol_relative_urls_resolve_against_page() {
        assert_eq!(
            resolve_against("https://site.example/watch/1", "//cdn.example/x.m3u8"),
            "https://cdn.example/x.m3u8"
        );
        assert_eq!(
            resolve_against("https://site.example/watch/1", "embed/x.m3u8"),
            "https://site.example/watch/embed/x.m3u8"
        );
        assert_eq!(
            resolve_against("https://site.example/watch/1", "/embed/x.m3u8"),
            "https://site.example/embed/x.m3u8"
        );
    }
}
