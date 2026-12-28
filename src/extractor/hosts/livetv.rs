//! LiveTV extractor — supports M3U8 and MPD streams via player API.
use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError, ExtractorResult,
    RouteResolver,
};

fn source_m3u8_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"source:\s*['"]([^'"]*\.m3u8[^'"]*)['"]"#).unwrap())
}
fn any_m3u8_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"['"]?(https?://[^'">\s]*\.m3u8(?:\?[^'">\s]*)?)['"]?"#).unwrap()
    })
}
fn mpd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"['"]?(https?://[^'">\s]*\.mpd(?:\?[^'">\s]*)?)['"]?"#).unwrap())
}

pub struct LiveTVExtractor(pub BaseExtractor);

impl LiveTVExtractor {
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
impl Extractor for LiveTVExtractor {
    fn host_name(&self) -> &'static str {
        "LiveTV"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let origin = url.split('/').take(3).collect::<Vec<_>>().join("/");
        let referer = format!("{origin}/");

        let headers = self
            .0
            .headers_with_defaults(&[("referer", referer.as_str())]);

        let (html, final_url) = self.0.get_text(url, Some(headers.clone())).await?;

        if let Some(cap) = source_m3u8_re().captures(&html) {
            return Ok(ExtractorResult {
                destination_url: resolve_against(&final_url, &cap[1]),
                request_headers: headers,
                mediaflow_endpoint: "hls_manifest_proxy",
            });
        }

        if let Some(cap) = any_m3u8_re().captures(&html) {
            return Ok(ExtractorResult {
                destination_url: resolve_against(&final_url, &cap[1]),
                request_headers: headers,
                mediaflow_endpoint: "hls_manifest_proxy",
            });
        }

        if let Some(cap) = mpd_re().captures(&html) {
            return Ok(ExtractorResult {
                destination_url: resolve_against(&final_url, &cap[1]),
                request_headers: headers,
                mediaflow_endpoint: "mpd_manifest_proxy",
            });
        }

        Err(ExtractorError::extract("LiveTV: stream URL not found"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn serve_once(body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn e3_livetv_dash_uses_mpd_manifest_proxy_endpoint() {
        let base = serve_once("player({source: 'https://cdn.example/live.mpd'})").await;
        let extractor = LiveTVExtractor::new(HashMap::new(), None);
        let result = extractor
            .extract(&format!("{base}/watch"), &ExtraParams::default())
            .await
            .unwrap();
        assert_eq!(result.mediaflow_endpoint, "mpd_manifest_proxy");
    }

    #[tokio::test]
    async fn e4_livetv_resolves_protocol_relative_and_relative_source() {
        let base = serve_once("player({source: '//cdn.example/live.m3u8'})").await;
        let extractor = LiveTVExtractor::new(HashMap::new(), None);
        let result = extractor
            .extract(&format!("{base}/watch"), &ExtraParams::default())
            .await
            .unwrap();
        assert_eq!(result.destination_url, "http://cdn.example/live.m3u8");

        let base2 = serve_once("player({source: 'hls/live.m3u8'})").await;
        let result2 = extractor
            .extract(&format!("{base2}/watch/page"), &ExtraParams::default())
            .await
            .unwrap();
        assert_eq!(
            result2.destination_url,
            format!("{base2}/watch/hls/live.m3u8")
        );
    }
}
