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
    RE.get_or_init(|| Regex::new(r#"sources:\s*\[\{file:\s*["'](?P<url>[^"']+)"#).unwrap())
}

pub struct LuluStreamExtractor {
    pub base: BaseExtractor,
}

impl LuluStreamExtractor {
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
impl Extractor for LuluStreamExtractor {
    fn host_name(&self) -> &'static str {
        "LuluStream"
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

        let page_final_url = resp.url().to_string();
        let html = resp
            .text()
            .await
            .map_err(|e| ExtractorError::Network(e.without_url().to_string()))?;

        let found_url = sources_re()
            .captures(&html)
            .and_then(|c| c.name("url"))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| ExtractorError::extract("LuluStream: source URL not found"))?;

        let headers = self.base.headers_with_defaults(&[("referer", url)]);

        Ok(ExtractorResult {
            destination_url: resolve_against(&page_final_url, &found_url),
            request_headers: headers,
            mediaflow_endpoint: "hls_manifest_proxy",
        })
    }
}
