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
fn packed_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)eval\(function\(p,a,c,k,e,[dr]\).*?\.split\('\|'\).*?\)\)").unwrap()
    })
}
fn src_m3u8_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"var\s+src\s*=\s*["']([^"']*\.m3u8[^"']*)["']"#).unwrap())
}
fn generic_m3u8_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"["'](https?://[^"']*\.m3u8[^"']*)["']"#).unwrap())
}

pub struct SportsonlineExtractor(pub BaseExtractor);

impl SportsonlineExtractor {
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
impl Extractor for SportsonlineExtractor {
    fn host_name(&self) -> &'static str {
        "Sportsonline"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let (html, final_url) = self.0.get_text(url, None).await?;

        // Find first iframe.
        let iframe_url = iframe_re()
            .captures(&html)
            .and_then(|c| c.get(1))
            .map(|m| resolve_against(&final_url, m.as_str()))
            .ok_or_else(|| ExtractorError::extract("Sportsonline: iframe not found"))?;

        let origin = url_origin(&final_url);
        let iframe_origin = url_origin(&iframe_url);

        let mut h = HashMap::new();
        h.insert("referer".to_string(), format!("{origin}/"));
        h.insert("origin".to_string(), origin.clone());

        let (iframe_html, iframe_final_url) = self.0.get_text(&iframe_url, Some(h)).await?;

        // Find packed eval blocks.
        let packed_blocks: Vec<&str> = packed_re()
            .find_iter(&iframe_html)
            .map(|m| m.as_str())
            .collect();

        let search_block = if packed_blocks.len() >= 2 {
            packed_blocks[1]
        } else if !packed_blocks.is_empty() {
            packed_blocks[0]
        } else {
            &iframe_html
        };

        let unpacked = unpack_packed_js(search_block).unwrap_or_else(|| search_block.to_string());

        let m3u8_url = src_m3u8_re()
            .captures(&unpacked)
            .and_then(|c| c.get(1))
            .or_else(|| generic_m3u8_re().captures(&unpacked).and_then(|c| c.get(1)))
            .map(|m| resolve_against(&iframe_final_url, m.as_str()))
            .ok_or_else(|| ExtractorError::extract("Sportsonline: m3u8 URL not found"))?;

        let referer = format!("{iframe_origin}/");
        let headers = self.0.headers_with_defaults(&[
            ("referer", referer.as_str()),
            ("origin", iframe_origin.as_str()),
        ]);

        Ok(ExtractorResult {
            destination_url: m3u8_url,
            request_headers: headers,
            mediaflow_endpoint: "hls_manifest_proxy",
        })
    }
}

fn url_origin(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .map(|u| match u.port() {
            Some(port) => format!("{}://{}:{}", u.scheme(), u.host_str().unwrap_or(""), port),
            None => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
        })
        .unwrap_or_else(|| url.split('/').take(3).collect::<Vec<_>>().join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e9_sportsonline_packed_regex_handles_nested_calls() {
        let html = "eval(function(p,a,c,k,e,d){return p}('x=f(g(1));file:\"0.m3u8\"',62,1,'0'.split('|'),0,{}))";
        let matched = packed_re().find(html).expect("packed block").as_str();
        assert!(matched.ends_with("))"), "truncated: {matched}");
        let unpacked = unpack_packed_js(matched).expect("unpack");
        assert!(unpacked.contains("f(g(1))"), "{unpacked}");
    }
}
