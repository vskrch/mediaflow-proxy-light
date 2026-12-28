//! Mixdrop extractor — uses P,A,C,K,E,D eval unpacker.
use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError, ExtractorResult,
    RouteResolver,
};
use crate::extractor::packed::unpack_packed_js;

fn wurl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"MDCore\.wurl\s*=\s*"(.*?)""#).unwrap())
}

pub struct MixdropExtractor(pub BaseExtractor);

impl MixdropExtractor {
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
impl Extractor for MixdropExtractor {
    fn host_name(&self) -> &'static str {
        "Mixdrop"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let url = normalize_mixdrop_url(url);

        let mut extra_headers = HashMap::new();
        extra_headers.insert("accept-language".to_string(), "en-US,en;q=0.5".to_string());

        let (html, final_url) = self.0.get_text(&url, Some(extra_headers)).await?;

        let video_url = if let Some(cap) = wurl_re().captures(&html) {
            cap[1].to_string()
        } else {
            let unpacked = unpack_packed_js(&html)
                .ok_or_else(|| ExtractorError::extract("Mixdrop: could not unpack JS"))?;
            wurl_re()
                .captures(&unpacked)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string())
                .ok_or_else(|| ExtractorError::extract("Mixdrop: wurl not found"))?
        };

        let final_url = resolve_against(&final_url, &video_url);
        let headers = self.0.headers_with_defaults(&[("referer", url.as_str())]);

        Ok(ExtractorResult {
            destination_url: final_url,
            request_headers: headers,
            mediaflow_endpoint: "proxy_stream_endpoint",
        })
    }
}

/// For `.club` URLs, rewrite the host to `.ps` and strip a trailing `/2`
/// path segment without touching ids that merely start with `2` or the rest
/// of the URL.
fn normalize_mixdrop_url(input: &str) -> String {
    let Ok(mut parsed) = url::Url::parse(input) else {
        return input.to_string();
    };
    let Some(stem) = parsed.host_str().and_then(|h| h.strip_suffix(".club")) else {
        return input.to_string();
    };
    let new_host = format!("{stem}.ps");
    let _ = parsed.set_host(Some(&new_host));
    if let Some(path) = parsed.path().strip_suffix("/2").map(str::to_string) {
        parsed.set_path(&path);
    }
    parsed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e9_mixdrop_rewrites_host_only_and_strips_trailing_2() {
        assert_eq!(
            normalize_mixdrop_url("https://mixdrop.club/e/2abc"),
            "https://mixdrop.ps/e/2abc"
        );
        assert_eq!(
            normalize_mixdrop_url("https://mixdrop.club/e/abc/2"),
            "https://mixdrop.ps/e/abc"
        );
        // "club" in path/query must not be replaced.
        assert_eq!(
            normalize_mixdrop_url("https://mixdrop.ps/e/club/1"),
            "https://mixdrop.ps/e/club/1"
        );
    }
}
