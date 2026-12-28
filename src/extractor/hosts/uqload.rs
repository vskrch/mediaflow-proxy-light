use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    headers_to_rquest, resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError,
    ExtractorResult, RouteResolver,
};

fn sources_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"sources:\s*\[\s*["']([^"']+)["']"#).unwrap())
}

pub struct UqloadExtractor {
    pub base: BaseExtractor,
}

impl UqloadExtractor {
    pub fn new(request_headers: HashMap<String, String>, proxy_url: Option<String>) -> Self {
        Self::new_with_resolver(request_headers, RouteResolver::from_proxy_url(proxy_url))
    }

    pub fn new_with_resolver(
        request_headers: HashMap<String, String>,
        resolver: RouteResolver,
    ) -> Self {
        Self {
            base: BaseExtractor::with_resolver(request_headers, resolver),
        }
    }
}

#[async_trait]
impl Extractor for UqloadExtractor {
    fn host_name(&self) -> &'static str {
        "Uqload"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let defaults = HashMap::from([(
            "user-agent".to_string(),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
                .to_string(),
        )]);
        let hm = headers_to_rquest(&self.base.merged_headers(Some(&defaults)));
        let client = self.base.chrome_client_for(url)?;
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
        let html = resp
            .text()
            .await
            .map_err(|e| ExtractorError::Network(e.without_url().to_string()))?;

        let video_url = sources_re()
            .captures(&html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| ExtractorError::extract("Uqload: video URL not found"))?;

        // Use the final URL after redirects for the referer origin
        let origin = final_url.split('/').take(3).collect::<Vec<_>>().join("/");
        let referer = format!("{origin}/");
        let headers = self
            .base
            .headers_with_defaults(&[("referer", referer.as_str())]);

        Ok(ExtractorResult {
            destination_url: resolve_against(&final_url, &video_url),
            request_headers: headers,
            mediaflow_endpoint: "proxy_stream_endpoint",
        })
    }
}
