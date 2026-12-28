use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError, ExtractorResult,
    RouteResolver,
};
use crate::extractor::packed::unpack_packed_js;

fn iframe_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"<iframe[^>]+src=["']([^"']+)["']"#).unwrap())
}
fn m3u8_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(https?://[^"'\s]+\.m3u8[^"'\s]*)"#).unwrap())
}

pub struct StreamWishExtractor(pub BaseExtractor);

impl StreamWishExtractor {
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
impl Extractor for StreamWishExtractor {
    fn host_name(&self) -> &'static str {
        "StreamWish"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let origin = url.split('/').take(3).collect::<Vec<_>>().join("/");
        let referer = self
            .0
            .base_headers
            .get("referer")
            .cloned()
            .unwrap_or_else(|| format!("{origin}/"));

        let mut h = HashMap::new();
        h.insert("referer".to_string(), referer.clone());

        let (html, final_url) = self.0.get_text(url, Some(h.clone())).await?;

        // Check for iframe redirect.
        let (html, iframe_url) = if let Some(cap) = iframe_re().captures(&html) {
            let iframe_src = resolve_against(&final_url, &cap[1]);
            let (inner, u) = self.0.get_text(&iframe_src, Some(h.clone())).await?;
            (inner, u)
        } else {
            (html, final_url)
        };

        // Try to extract m3u8 directly.
        let final_url_str = if let Some(cap) = m3u8_re().captures(&html) {
            resolve_against(&iframe_url, &cap[1])
        } else if html.contains("eval(function(p,a,c,k,e,d)") {
            let unpacked = unpack_packed_js(&html)
                .ok_or_else(|| ExtractorError::extract("StreamWish: unpack failed"))?;
            let found = m3u8_re().captures(&unpacked).ok_or_else(|| {
                ExtractorError::extract("StreamWish: m3u8 not found in unpacked JS")
            })?;
            resolve_against(&iframe_url, &found[1])
        } else {
            return Err(ExtractorError::extract("StreamWish: m3u8 not found"));
        };

        let parsed_referer = url.split('/').take(3).collect::<Vec<_>>().join("/");
        let headers = self.0.headers_with_defaults(&[
            ("referer", referer.as_str()),
            ("origin", parsed_referer.as_str()),
        ]);

        Ok(ExtractorResult {
            destination_url: final_url_str,
            request_headers: headers,
            mediaflow_endpoint: "hls_manifest_proxy",
        })
    }
}
