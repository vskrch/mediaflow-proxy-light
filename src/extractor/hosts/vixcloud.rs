use async_trait::async_trait;
use regex::Regex;
use scraper::{Html, Selector};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError, ExtractorResult,
    RouteResolver,
};

fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"'token':\s*'(\w+)'").unwrap())
}
fn expires_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"'expires':\s*'(\d+)'").unwrap())
}
fn url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"url:\s*'([^']+)'").unwrap())
}
fn fhd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"window\.canPlayFHD\s*=\s*true").unwrap())
}

pub struct VixCloudExtractor(pub BaseExtractor);

impl VixCloudExtractor {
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
impl Extractor for VixCloudExtractor {
    fn host_name(&self) -> &'static str {
        "VixCloud"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let (html, final_page_url) = if url.contains("/movie") || url.contains("/tv") {
            let marker = if url.contains("/movie") {
                "/movie"
            } else {
                "/tv"
            };
            let (site_url, rest) = url
                .split_once(marker)
                .map(|(s, r)| (s.to_string(), format!("{marker}{r}")))
                .ok_or_else(|| ExtractorError::extract("VixCloud: cannot split movie/tv URL"))?;

            let api_url = format!("{site_url}/api{rest}");
            let (api_body, _) = self.0.get_text(&api_url, None).await?;
            let api_json: Value = serde_json::from_str(&api_body).map_err(|e| {
                ExtractorError::extract(format!("VixCloud: /api response not JSON: {e}"))
            })?;
            let src = api_json
                .get("src")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ExtractorError::extract("VixCloud: /api response missing 'src'"))?;

            let player_url = resolve_against(&format!("{site_url}/"), src);
            let mut headers = HashMap::new();
            headers.insert("referer".to_string(), format!("{site_url}/"));
            headers.insert("origin".to_string(), site_url.clone());
            self.0.get_text(&player_url, Some(headers)).await?
        } else {
            self.0.get_text(url, None).await?
        };

        let doc = Html::parse_document(&html);
        let script_sel = Selector::parse("body > script").unwrap();

        let script_text = doc
            .select(&script_sel)
            .next()
            .map(|el| el.text().collect::<String>())
            .ok_or_else(|| ExtractorError::extract("VixCloud: script not found"))?;

        let token = token_re()
            .captures(&script_text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .ok_or_else(|| ExtractorError::extract("VixCloud: token not found"))?;

        let expires = expires_re()
            .captures(&script_text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .ok_or_else(|| ExtractorError::extract("VixCloud: expires not found"))?;

        let server_url_raw = url_re()
            .captures(&script_text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .ok_or_else(|| ExtractorError::extract("VixCloud: server URL not found"))?;
        let server_url = resolve_against(&final_page_url, server_url_raw);

        let mut final_url = if server_url.contains("?b=1") {
            format!("{server_url}&token={token}&expires={expires}")
        } else {
            format!("{server_url}?token={token}&expires={expires}")
        };

        if fhd_re().is_match(&script_text) {
            final_url.push_str("&h=1");
        }

        let headers = self.0.headers_with_defaults(&[("referer", url)]);

        Ok(ExtractorResult {
            destination_url: final_url,
            request_headers: headers,
            mediaflow_endpoint: "hls_manifest_proxy",
        })
    }
}
