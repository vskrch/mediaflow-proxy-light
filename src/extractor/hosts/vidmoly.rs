use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError, ExtractorResult,
    RouteResolver,
};

fn embed_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"/embed-([a-zA-Z0-9]+)\.html").unwrap())
}

fn sources_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"sources\s*:\s*\[\s*\{\s*file\s*:\s*['"]([^'"]+)"#).unwrap())
}

pub struct VidmolyExtractor(pub BaseExtractor);

impl VidmolyExtractor {
    pub fn new(request_headers: HashMap<String, String>, proxy_url: Option<String>) -> Self {
        Self::new_with_resolver(request_headers, RouteResolver::from_proxy_url(proxy_url))
    }

    pub fn new_with_resolver(
        request_headers: HashMap<String, String>,
        resolver: RouteResolver,
    ) -> Self {
        Self(BaseExtractor::with_resolver(request_headers, resolver))
    }
}

#[async_trait]
impl Extractor for VidmolyExtractor {
    fn host_name(&self) -> &'static str {
        "Vidmoly"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let embed_id = embed_id_re()
            .captures(url)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| ExtractorError::extract("Vidmoly: embed ID not found in URL"))?;

        let mut defaults = HashMap::new();
        defaults.insert(
            "user-agent".to_string(),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/120 Safari/537.36"
                .to_string(),
        );
        defaults.insert(
            "accept".to_string(),
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
                .to_string(),
        );
        defaults.insert("accept-language".to_string(), "en-US,en;q=0.5".to_string());
        defaults.insert("connection".to_string(), "keep-alive".to_string());
        defaults.insert("referer".to_string(), url.to_string());
        defaults.insert(
            "cookie".to_string(),
            format!("cf_turnstile_demo_pass_{embed_id}=1"),
        );
        defaults.insert("sec-fetch-dest".to_string(), "document".to_string());
        defaults.insert("sec-fetch-mode".to_string(), "navigate".to_string());
        defaults.insert("sec-fetch-site".to_string(), "same-origin".to_string());
        let headers = self.0.merged_headers(Some(&defaults));

        let (html, final_url) = self.0.get_text(url, Some(headers.clone())).await?;

        let raw_master_url = sources_re()
            .captures(&html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| ExtractorError::extract("Vidmoly: stream URL not found"))?;

        let master_url = resolve_against(&final_url, &raw_master_url);
        // Anything can be joined to the page URL; a media link has a path or name.
        if !master_url.starts_with("http") || !raw_master_url.contains(['/', '.']) {
            let preview: String = master_url.chars().take(120).collect();
            return Err(ExtractorError::extract(format!(
                "Vidmoly: unexpected stream URL: {preview}"
            )));
        }

        Ok(ExtractorResult {
            destination_url: master_url,
            request_headers: headers,
            mediaflow_endpoint: "hls_manifest_proxy",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn e2_vidmoly_unexpected_long_multibyte_source_errors_without_panic() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let filler = "é".repeat(200);
            let body = format!("sources: [{{file: 'data:{filler}'}}]");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        });
        let url = format!("http://{addr}/embed-abc123.html");
        let extractor = VidmolyExtractor::new(HashMap::new(), None);
        let result = extractor.extract(&url, &ExtraParams::default()).await;
        let err = result
            .expect_err("long non-http source must error")
            .to_string();
        assert!(err.contains("unexpected stream URL"), "{err}");
    }
}
