use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::extractor::base::{
    headers_to_rquest, resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError,
    ExtractorResult, RouteResolver,
};

const DOOD_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";

fn pass_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(/pass_md5/[^'"<>\s]+)"#).unwrap())
}
fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"token=([^&\s'"]+)"#).unwrap())
}
fn js_redirect_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:window\.location|location\.href)\s*=\s*['"]https?://([^/'"]+)"#).unwrap()
    })
}

pub struct DoodStreamExtractor {
    pub base: BaseExtractor,
    /// Optional Byparr service URL for Cloudflare/Turnstile bypass.
    byparr_url: Option<String>,
    byparr_timeout: u64,
}

impl DoodStreamExtractor {
    pub fn new(
        request_headers: HashMap<String, String>,
        proxy_url: Option<String>,
        byparr_url: Option<String>,
        byparr_timeout: u64,
    ) -> Self {
        Self::new_with_resolver(
            request_headers,
            RouteResolver::from_proxy_url(proxy_url),
            byparr_url,
            byparr_timeout,
        )
    }

    pub fn new_with_resolver(
        request_headers: HashMap<String, String>,
        resolver: RouteResolver,
        byparr_url: Option<String>,
        byparr_timeout: u64,
    ) -> Self {
        Self {
            base: BaseExtractor::with_resolver(request_headers, resolver),
            byparr_url,
            byparr_timeout,
        }
    }

    async fn chrome_get(
        &self,
        url: &str,
        headers: rquest::header::HeaderMap,
    ) -> Result<(String, String), ExtractorError> {
        let client = self.base.chrome_client_for(url)?;
        let resp = client
            .get(url)
            .headers(headers)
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

    async fn parse_embed_html(
        &self,
        html: &str,
        base_url: &str,
        ua: &str,
    ) -> Result<ExtractorResult, ExtractorError> {
        let pass_path = pass_re()
            .find(html)
            .ok_or_else(|| ExtractorError::extract("Doodstream: pass_md5 path not found"))?
            .as_str();
        let pass_url = format!("{base_url}{pass_path}");

        let referer = format!("{base_url}/");
        let defaults = HashMap::from([
            ("user-agent".to_string(), ua.to_string()),
            ("referer".to_string(), referer.clone()),
        ]);
        let fetch_hm = headers_to_rquest(&self.base.merged_headers(Some(&defaults)));

        let (base_stream, pass_final_url) = self.chrome_get(&pass_url, fetch_hm).await?;
        let base_stream = base_stream.trim().to_string();

        if base_stream.is_empty() || base_stream.contains("RELOAD") {
            return Err(ExtractorError::extract(
                "Doodstream: pass_md5 endpoint returned no stream URL \
                 (captcha session may have expired).",
            ));
        }

        // CloudFlare R2 storage URLs are self-contained — no salt/token needed.
        if base_stream.to_lowercase().contains("cloudflarestorage.") {
            let result_headers = self
                .base
                .headers_with_defaults(&[("user-agent", ua), ("referer", referer.as_str())]);
            return Ok(ExtractorResult {
                destination_url: resolve_against(&pass_final_url, &base_stream),
                request_headers: result_headers,
                mediaflow_endpoint: "proxy_stream_endpoint",
            });
        }

        let token = token_re()
            .captures(html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| ExtractorError::extract("Doodstream: token not found in embed HTML"))?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let final_stream_url = format!("{base_stream}123456789?token={token}&expiry={now}");
        let final_stream_url = resolve_against(&pass_final_url, &final_stream_url);

        let result_headers = self
            .base
            .headers_with_defaults(&[("user-agent", ua), ("referer", referer.as_str())]);

        Ok(ExtractorResult {
            destination_url: final_stream_url,
            request_headers: result_headers,
            mediaflow_endpoint: "proxy_stream_endpoint",
        })
    }

    async fn extract_via_byparr(
        &self,
        embed_url: &str,
        video_id: &str,
    ) -> Result<ExtractorResult, ExtractorError> {
        let byparr_url = self
            .byparr_url
            .as_deref()
            .ok_or_else(|| ExtractorError::extract("Doodstream: Byparr URL is not configured"))?;
        let byparr_endpoint = format!("{}/v1", byparr_url.trim_end_matches('/'));
        let payload = serde_json::json!({
            "cmd": "request.get",
            "url": embed_url,
            "maxTimeout": self.byparr_timeout.saturating_mul(1000),
        });

        // Byparr typically runs on the local network and must not be sent
        // through the configured outbound proxy routes. WARP mode refuses it.
        let client = self
            .base
            .build_direct_client(self.byparr_timeout.saturating_add(15))?;
        let resp = client
            .post(&byparr_endpoint)
            .json(&payload)
            .send()
            .await
            .map_err(|e| ExtractorError::Network(e.without_url().to_string()))?;

        let status = resp.status().as_u16();
        if status != 200 {
            return Err(ExtractorError::extract(format!("Byparr HTTP {status}")));
        }

        let data: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ExtractorError::extract(format!("Byparr: JSON parse error: {e}")))?;

        if data.get("status").and_then(|s| s.as_str()) != Some("ok") {
            return Err(ExtractorError::extract(format!(
                "Byparr: {}",
                data.get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown error")
            )));
        }

        let solution = &data["solution"];
        let final_url_str = solution
            .get("url")
            .and_then(|u| u.as_str())
            .unwrap_or(embed_url);
        let final_url = if final_url_str.starts_with("http") {
            final_url_str
        } else {
            embed_url
        };
        let base_url = base_from_url(final_url);
        let html = solution
            .get("response")
            .and_then(|r| r.as_str())
            .unwrap_or("");
        let ua = solution
            .get("userAgent")
            .and_then(|u| u.as_str())
            .unwrap_or(DOOD_UA);

        if html.contains("pass_md5") {
            return self.parse_embed_html(html, &base_url, ua).await;
        }

        // Try cookie reuse with Chrome client
        let raw_cookies = solution.get("cookies").and_then(|c| c.as_array());
        if let Some(cookies) = raw_cookies {
            if !cookies.is_empty() {
                let cf_domain = cookies
                    .iter()
                    .find(|c| c.get("name").and_then(|n| n.as_str()) == Some("cf_clearance"))
                    .and_then(|c| c.get("domain").and_then(|d| d.as_str()))
                    .map(|d| d.trim_start_matches('.').to_string())
                    .unwrap_or_else(|| "playmogo.com".to_string());

                let retry_url = format!("https://{cf_domain}/e/{video_id}");
                let cookie_header: String = cookies
                    .iter()
                    .filter_map(|c| {
                        let name = c.get("name")?.as_str()?;
                        let value = c.get("value")?.as_str()?;
                        Some(format!("{name}={value}"))
                    })
                    .collect::<Vec<_>>()
                    .join("; ");

                let mut defaults = HashMap::from([
                    ("user-agent".to_string(), ua.to_string()),
                    ("referer".to_string(), format!("https://{cf_domain}/")),
                ]);
                if !cookie_header.is_empty() {
                    defaults.insert("cookie".to_string(), cookie_header);
                }
                let hm = headers_to_rquest(&self.base.merged_headers(Some(&defaults)));

                if let Ok((retry_html, retry_final)) = self.chrome_get(&retry_url, hm).await {
                    if retry_html.contains("pass_md5") {
                        let retry_base = base_from_url(&retry_final);
                        return self.parse_embed_html(&retry_html, &retry_base, ua).await;
                    }
                }
            }
        }

        // Fall back to Chrome impersonation
        self.extract_via_chrome(embed_url, video_id).await
    }

    async fn extract_via_chrome(
        &self,
        url: &str,
        video_id: &str,
    ) -> Result<ExtractorResult, ExtractorError> {
        let embed_url = embed_url_from_raw(url, video_id);
        let origin_host = url_host(url);

        let referer = format!("https://{origin_host}/");
        let defaults = HashMap::from([
            ("user-agent".to_string(), DOOD_UA.to_string()),
            ("referer".to_string(), referer),
        ]);
        let hm = headers_to_rquest(&self.base.merged_headers(Some(&defaults)));

        let (mut html, mut final_url) = self.chrome_get(&embed_url, hm.clone()).await?;

        // Some pages embed a JS redirect instead of a real HTTP redirect.
        if let Some(cap) = js_redirect_re().captures(&html) {
            if let Some(m) = cap.get(1) {
                let redirected_host = m.as_str();
                let redirect_url = format!("https://{redirected_host}/e/{video_id}");
                tracing::debug!("JS redirect detected for host {}", redirected_host);
                let defaults2 = HashMap::from([
                    ("user-agent".to_string(), DOOD_UA.to_string()),
                    ("referer".to_string(), format!("https://{redirected_host}/")),
                ]);
                let hm2 = headers_to_rquest(&self.base.merged_headers(Some(&defaults2)));
                if let Ok((h, u)) = self.chrome_get(&redirect_url, hm2).await {
                    html = h;
                    final_url = u;
                }
            }
        }

        let base_url = base_from_url(&final_url);

        if !html.contains("pass_md5") {
            if html.contains("turnstile") || html.contains("captcha_l") {
                return Err(ExtractorError::extract(
                    "Doodstream: site is serving a Turnstile CAPTCHA that requires \
                     browser interaction — cannot be bypassed automatically from this \
                     network location. Try a residential IP or a VPN/proxy.",
                ));
            }
            return Err(ExtractorError::extract(format!(
                "Doodstream: pass_md5 not found in embed HTML (final URL: {final_url})"
            )));
        }

        self.parse_embed_html(&html, &base_url, DOOD_UA).await
    }
}

#[async_trait]
impl Extractor for DoodStreamExtractor {
    fn host_name(&self) -> &'static str {
        "Doodstream"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let video_id = url
            .trim_end_matches('/')
            .split('/')
            .next_back()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExtractorError::extract("Doodstream: invalid URL — no video ID"))?;

        let embed_url = embed_url_from_raw(url, video_id);

        if self.byparr_url.is_some() {
            refuse_byparr_in_warp(crate::warp::is_enabled())?;
            match self.extract_via_byparr(&embed_url, video_id).await {
                Ok(result) => return Ok(result),
                Err(_) => {
                    tracing::warn!("Doodstream: Byparr failed; falling back to browser extraction");
                }
            }
        }

        self.extract_via_chrome(url, video_id).await
    }
}

fn url_host(url: &str) -> &str {
    url.trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("dood.to")
}

fn embed_url_from_raw(url: &str, video_id: &str) -> String {
    if url.contains("/e/") {
        return url.to_string();
    }
    let host = url_host(url);
    format!("https://{host}/e/{video_id}")
}

/// Byparr fetches pages from outside this process, bypassing WARP.
fn refuse_byparr_in_warp(warp_enabled: bool) -> Result<(), ExtractorError> {
    if warp_enabled {
        return Err(ExtractorError::extract(
            "Doodstream: Byparr is refused while WARP is enabled",
        ));
    }
    Ok(())
}

fn base_from_url(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            return match parsed.port() {
                Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
                None => format!("{}://{host}", parsed.scheme()),
            };
        }
    }
    let stripped = url
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let host = stripped.split('/').next().unwrap_or("playmogo.com");
    format!("https://{host}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_server(
        hits: Option<Arc<AtomicUsize>>,
        handler: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let hits = hits.clone();
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();
                    if let Some(h) = hits {
                        h.fetch_add(1, Ordering::SeqCst);
                    }
                    // Every page fetch must carry the caller's `h_*` headers.
                    let caller = request.to_ascii_lowercase().contains("x-caller: yes");
                    let (status, body) = if path.starts_with("/v1") || caller {
                        handler(&path)
                    } else {
                        (403, "missing caller header".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        format!("http://127.0.0.1:{}", addr.port())
    }

    #[test]
    fn e7_byparr_is_refused_in_warp_mode() {
        assert!(refuse_byparr_in_warp(true).is_err());
        assert!(refuse_byparr_in_warp(false).is_ok());
    }

    #[tokio::test]
    async fn e7_doodstream_byparr_uses_direct_client_and_falls_back() {
        let byparr_hits = Arc::new(AtomicUsize::new(0));
        let byparr = spawn_server(Some(Arc::clone(&byparr_hits)), |_| {
            (500, "byparr down".to_string())
        })
        .await;
        let page = spawn_server(None, |path| {
            if path.starts_with("/pass_md5/") {
                (200, "https://cdn.example/video/".to_string())
            } else {
                (
                    200,
                    r#"<script>var x="/pass_md5/xyz"; var q="?token=abc&expiry=";</script>"#
                        .to_string(),
                )
            }
        })
        .await;
        // Page is on localhost; Byparr is on 127.0.0.1 and has a broken
        // outbound proxy route that must NOT be used for the Byparr call.
        let page_url = page.replace("127.0.0.1", "localhost");
        let byparr_url = byparr.clone();

        let mut routes = HashMap::new();
        routes.insert(
            "all://127.0.0.1*".to_string(),
            crate::config::ProxyRouteConfig {
                proxy: true,
                proxy_url: Some("http://127.0.0.1:1".to_string()),
                verify_ssl: true,
            },
        );
        let cfg = crate::config::ProxyConfig {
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
        let extractor = DoodStreamExtractor::new_with_resolver(
            HashMap::from([("X-Caller".to_string(), "yes".to_string())]),
            resolver,
            Some(byparr_url),
            5,
        );
        let result = extractor
            .extract(&format!("{page_url}/e/abc"), &ExtraParams::default())
            .await
            .expect("fallback browser path should succeed");
        assert_eq!(
            byparr_hits.load(Ordering::SeqCst),
            1,
            "Byparr must be called directly"
        );
        assert_eq!(result.mediaflow_endpoint, "proxy_stream_endpoint");
    }
}
