//! Extractor for vidfast.pro (movies and TV).
//!
//! URL formats:
//!   https://vidfast.pro/movie/{tmdb_id}
//!   https://vidfast.pro/tv/{tmdb_id}/{season}/{episode}
//!
//! Extraction flow:
//!   1. Parse TMDB ID from the URL path.
//!   2. GET https://ythd.org/embed/{tmdb_id}  →  grab the first data-hash.
//!      (Hashes are time-limited: cloudnestra.com only accepts a hash returned
//!      by the most-recent ythd.org page load.)
//!   3. GET https://cloudnestra.com/rcp/{hash} (Referer: ythd.org)
//!      →  grab the /prorcp/{hash} from the inline iframe src.
//!   4. GET https://cloudnestra.com/prorcp/{prorcp_hash}
//!      →  parse the Playerjs `file:` value (HLS master URL with {v1} CDN placeholder).
//!   5. Substitute {v1} with cloudnestra.com and return the resolved HLS URL.

use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::extractor::base::{
    headers_to_rquest, resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError,
    ExtractorResult, RouteResolver,
};

fn hash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"data-hash="([^"]+)""#).unwrap())
}
fn prorcp_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"src:\s*'/prorcp/([^']+)'").unwrap())
}
fn file_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"file:\s*"([^"]+)""#).unwrap())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VidFastTarget {
    Movie(String),
    Tv {
        id: String,
        season: String,
        episode: String,
    },
}

pub(crate) fn parse_target(url: &str) -> Result<VidFastTarget, ExtractorError> {
    let parsed = url::Url::parse(url)
        .map_err(|e| ExtractorError::extract(format!("VidFast: invalid URL: {e}")))?;
    let segments: Vec<&str> = parsed
        .path()
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    match segments.as_slice() {
        ["movie", id, ..] if !id.is_empty() => Ok(VidFastTarget::Movie((*id).to_string())),
        ["tv", id, season, episode, ..]
            if !id.is_empty() && !season.is_empty() && !episode.is_empty() =>
        {
            Ok(VidFastTarget::Tv {
                id: (*id).to_string(),
                season: (*season).to_string(),
                episode: (*episode).to_string(),
            })
        }
        _ => Err(ExtractorError::extract(format!(
            "VidFast: cannot parse TMDB ID from URL: {url}"
        ))),
    }
}

pub(crate) fn ythd_embed_url(target: &VidFastTarget) -> String {
    match target {
        VidFastTarget::Movie(id) => format!("https://ythd.org/embed/{id}"),
        VidFastTarget::Tv {
            id,
            season,
            episode,
        } => format!("https://ythd.org/embed/{id}/{season}/{episode}"),
    }
}

pub struct VidFastExtractor {
    base: BaseExtractor,
}

impl VidFastExtractor {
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

    fn make_headers(&self, extra: &[(&str, &str)]) -> rquest::header::HeaderMap {
        let defaults: HashMap<String, String> = extra
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        headers_to_rquest(&self.base.merged_headers(Some(&defaults)))
    }

    async fn chrome_get(
        &self,
        url: &str,
        headers: rquest::header::HeaderMap,
    ) -> Result<String, ExtractorError> {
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

        resp.text()
            .await
            .map_err(|e| ExtractorError::Network(e.without_url().to_string()))
    }
}

#[async_trait]
impl Extractor for VidFastExtractor {
    fn host_name(&self) -> &'static str {
        "VidFast"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let target = parse_target(url)?;
        let ythd_url = ythd_embed_url(&target);

        let ythd_html = self.chrome_get(&ythd_url, self.make_headers(&[])).await?;

        let data_hash = hash_re()
            .captures(&ythd_html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_owned())
            .ok_or_else(|| ExtractorError::extract("VidFast: no data-hash on ythd.org page"))?;

        let rcp_url = format!("https://cloudnestra.com/rcp/{data_hash}");
        let rcp_html = self
            .chrome_get(&rcp_url, self.make_headers(&[("referer", &ythd_url)]))
            .await?;

        let prorcp_hash = prorcp_re()
            .captures(&rcp_html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_owned())
            .ok_or_else(|| ExtractorError::extract("VidFast: /prorcp/ hash not found"))?;

        let prorcp_url = format!("https://cloudnestra.com/prorcp/{prorcp_hash}");
        let prorcp_html = self
            .chrome_get(&prorcp_url, self.make_headers(&[("referer", &rcp_url)]))
            .await?;

        let full_file = file_re()
            .captures(&prorcp_html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .ok_or_else(|| ExtractorError::extract("VidFast: Playerjs file URL not found"))?;

        let first_url = full_file.split(" or ").next().unwrap_or("").trim();
        let substituted = first_url.replace("{v1}", "cloudnestra.com");
        let stream_url = resolve_against(&prorcp_url, &substituted);

        if !stream_url.starts_with("https://") {
            let preview: String = stream_url.chars().take(120).collect();
            return Err(ExtractorError::extract(format!(
                "VidFast: unexpected stream URL: {preview}"
            )));
        }

        let result_headers = self
            .base
            .headers_with_defaults(&[("referer", "https://cloudnestra.com/")]);

        Ok(ExtractorResult {
            destination_url: stream_url,
            request_headers: result_headers,
            mediaflow_endpoint: "hls_manifest_proxy",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e3_vidfast_tv_honours_season_and_episode() {
        let target = parse_target("https://vidfast.pro/tv/1234/3/7").unwrap();
        assert_eq!(
            target,
            VidFastTarget::Tv {
                id: "1234".into(),
                season: "3".into(),
                episode: "7".into()
            }
        );
        assert_eq!(ythd_embed_url(&target), "https://ythd.org/embed/1234/3/7");
        let movie = parse_target("https://vidfast.pro/movie/987").unwrap();
        assert_eq!(movie, VidFastTarget::Movie("987".into()));
        assert_eq!(ythd_embed_url(&movie), "https://ythd.org/embed/987");
    }
}
