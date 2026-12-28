use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError, ExtractorResult,
    RouteResolver,
};

fn urlplay_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?:urlPlay|data-hash)\s*=\s*['"]([^'"]+)"#).unwrap())
}
fn m3u8_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"https?://[^\s'"]+\.m3u8[^\s'"]*"#).unwrap())
}

pub struct TurboVidPlayExtractor(pub BaseExtractor);

impl TurboVidPlayExtractor {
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
impl Extractor for TurboVidPlayExtractor {
    fn host_name(&self) -> &'static str {
        "TurboVidPlay"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let (html, final_url) = self.0.get_text(url, None).await?;

        let media_url = urlplay_re()
            .captures(&html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .ok_or_else(|| ExtractorError::extract("TurboVidPlay: media URL not found"))?;

        let origin = final_url.split('/').take(3).collect::<Vec<_>>().join("/");
        let media_url = resolve_against(&final_url, media_url);

        let mut h = HashMap::new();
        h.insert("referer".to_string(), url.to_string());

        let (playlist, playlist_final_url) = self.0.get_text(&media_url, Some(h)).await?;

        let real_m3u8 = m3u8_re()
            .find(&playlist)
            .map(|m| resolve_against(&playlist_final_url, m.as_str()))
            .ok_or_else(|| {
                ExtractorError::extract("TurboVidPlay: m3u8 URL not found in playlist")
            })?;

        let headers = self.0.headers_with_defaults(&[("origin", origin.as_str())]);

        Ok(ExtractorResult {
            destination_url: real_m3u8,
            request_headers: headers,
            mediaflow_endpoint: "hls_manifest_proxy",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e9_turbovidplay_keeps_signed_query() {
        let playlist = "#EXTM3U\nhttps://cdn.example/v/index.m3u8?token=a1&e=2\n";
        assert_eq!(
            m3u8_re().find(playlist).map(|m| m.as_str()),
            Some("https://cdn.example/v/index.m3u8?token=a1&e=2")
        );
    }
}
