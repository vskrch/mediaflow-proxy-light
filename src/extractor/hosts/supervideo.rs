use async_trait::async_trait;
use regex::Regex;
use scraper::{Html, Selector};
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    headers_to_rquest, resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError,
    ExtractorResult, RouteResolver,
};
use crate::extractor::packed::unpack_packed_js;

fn file_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"file:"([^"]+)""#).unwrap())
}

pub struct SupervideoExtractor {
    pub base: BaseExtractor,
}

impl SupervideoExtractor {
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
}

#[async_trait]
impl Extractor for SupervideoExtractor {
    fn host_name(&self) -> &'static str {
        "Supervideo"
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

        let (html, final_page_url) = self.chrome_get(url, hm).await?;

        let doc = Html::parse_document(&html);
        let sel = Selector::parse("script").unwrap();

        for script in doc.select(&sel) {
            let text = script.text().collect::<String>();
            if text.is_empty() {
                continue;
            }

            let search_in = if text.contains("eval(function(p,a,c,k,e,d)") {
                unpack_packed_js(&text).unwrap_or_else(|| text.clone())
            } else {
                text.clone()
            };

            if let Some(cap) = file_re().captures(&search_in) {
                let extracted = &cap[1];
                let final_url = resolve_against(&final_page_url, extracted);

                let headers = self.base.headers_with_defaults(&[("referer", url)]);

                return Ok(ExtractorResult {
                    destination_url: final_url,
                    request_headers: headers,
                    mediaflow_endpoint: "hls_manifest_proxy",
                });
            }
        }

        Err(ExtractorError::extract("Supervideo: file URL not found"))
    }
}
