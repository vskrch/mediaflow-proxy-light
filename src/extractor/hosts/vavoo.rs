//! Vavoo extractor — resolves vavoo.to links via the Vavoo auth API.
use async_trait::async_trait;

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use crate::extractor::base::{
    headers_to_reqwest, resolve_against, BaseExtractor, ExtraParams, Extractor, ExtractorError,
    ExtractorResult, RouteResolver,
};

const API_UA: &str = "okhttp/4.11.0";
const RESOLVE_UA: &str = "MediaHubMX/2";
const AUTH_TOKEN: &str = "ldCvE092e7gER0rVIajfsXIvRhwlrAzP6_1oEJ4q6HH89QHt24v6NNL_jQJO219hiLOXF2hqEfsUuEWitEIGN4EaHHEHb7Cd7gojc5SQYRFzU3XWo_kMeryAUbcwWnQrnf0-";

pub struct VavooExtractor(pub BaseExtractor);

impl VavooExtractor {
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
impl Extractor for VavooExtractor {
    fn host_name(&self) -> &'static str {
        "Vavoo"
    }

    async fn extract(
        &self,
        url: &str,
        _extra: &ExtraParams,
    ) -> Result<ExtractorResult, ExtractorError> {
        let uuid = Uuid::new_v4().to_string().replace('-', "");
        let unique_id: String = uuid.chars().take(16).collect();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        // Full ping body matching the Python extractor — omitting any field causes
        // lokke.app to reject the request or return a non-JSON response.
        let ping_body = serde_json::json!({
            "token": AUTH_TOKEN,
            "reason": "app-blur",
            "locale": "de",
            "theme": "dark",
            "metadata": {
                "device": {
                    "type": "Handset",
                    "brand": "google",
                    "model": "Nexus",
                    "name": "21081111RG",
                    "uniqueId": unique_id
                },
                "os": { "name": "android", "version": "7.1.2", "abis": ["arm64-v8a"], "host": "android" },
                "app": {
                    "platform": "android",
                    "version": "1.1.0",
                    "buildId": "97215000",
                    "engine": "hbc85",
                    "signatures": ["6e8a975e3cbf07d5de823a760d4c2547f86c1403105020adee5de67ac510999e"],
                    "installer": "com.android.vending"
                },
                "version": { "package": "app.lokke.main", "binary": "1.1.0", "js": "1.1.0" },
                "platform": {
                    "isAndroid": true,
                    "isIOS": false,
                    "isTV": false,
                    "isWeb": false,
                    "isMobile": true,
                    "isWebTV": false,
                    "isElectron": false
                }
            },
            "appFocusTime": 0,
            "playerActive": false,
            "playDuration": 0,
            "devMode": true,
            "hasAddon": true,
            "castConnected": false,
            "package": "app.lokke.main",
            "version": "1.1.0",
            "process": "app",
            "firstAppStart": now_ms - 86400000u64,
            "lastAppStart": now_ms,
            "ipLocation": null,
            "adblockEnabled": false,
            "proxy": {
                "supported": ["ss", "openvpn"],
                "engine": "openvpn",
                "ssVersion": 1,
                "enabled": false,
                "autoServer": true,
                "id": "fi-hel"
            },
            "iap": { "supported": true }
        });

        // Note: no explicit accept-encoding header — reqwest handles gzip automatically
        // via the `gzip` Cargo feature on the reqwest dependency.
        let ping_url = "https://www.lokke.app/api/app/ping";
        let ping_defaults = HashMap::from([
            ("user-agent".to_string(), API_UA.to_string()),
            ("accept".to_string(), "application/json".to_string()),
            (
                "content-type".to_string(),
                "application/json; charset=utf-8".to_string(),
            ),
        ]);
        let auth_resp = self
            .0
            .reqwest_client_for(ping_url)?
            .post(ping_url)
            .headers(headers_to_reqwest(
                &self.0.merged_headers(Some(&ping_defaults)),
            ))
            .json(&ping_body)
            .send()
            .await
            .map_err(|e| ExtractorError::Network(e.without_url().to_string()))?;

        let auth_data: serde_json::Value = auth_resp
            .json()
            .await
            .map_err(|e| ExtractorError::extract(format!("Vavoo: auth parse error: {e}")))?;

        // Python extractor uses "addonSig", not "signature".
        let signature = auth_data["addonSig"].as_str().ok_or_else(|| {
            ExtractorError::extract(format!(
                "Vavoo: addonSig not found in auth response: {auth_data}"
            ))
        })?;

        // Resolve the Vavoo URL via mediahubmx-resolve.json (matching Python extractor).
        let resolve_body = serde_json::json!({
            "language": "de",
            "region": "AT",
            "url": url,
            "clientVersion": "3.0.2",
        });

        let resolve_url = "https://vavoo.to/mediahubmx-resolve.json";
        let resolve_defaults = HashMap::from([
            ("user-agent".to_string(), RESOLVE_UA.to_string()),
            ("accept".to_string(), "application/json".to_string()),
            (
                "content-type".to_string(),
                "application/json; charset=utf-8".to_string(),
            ),
            ("mediahubmx-signature".to_string(), signature.to_string()),
        ]);
        let resolve_resp = self
            .0
            .reqwest_client_for(resolve_url)?
            .post(resolve_url)
            .headers(headers_to_reqwest(
                &self.0.merged_headers(Some(&resolve_defaults)),
            ))
            .json(&resolve_body)
            .send()
            .await
            .map_err(|e| ExtractorError::Network(e.without_url().to_string()))?;

        let resolve_data: serde_json::Value = resolve_resp
            .json()
            .await
            .map_err(|e| ExtractorError::extract(format!("Vavoo: resolve parse error: {e}")))?;

        // Response can be a JSON array or object
        let final_url = if let Some(arr) = resolve_data.as_array() {
            arr.first()
                .and_then(|v| v["url"].as_str())
                .map(String::from)
        } else {
            resolve_data["url"]
                .as_str()
                .or_else(|| resolve_data["data"]["url"].as_str())
                .map(String::from)
        }
        .ok_or_else(|| {
            ExtractorError::extract(format!(
                "Vavoo: no URL found in resolve response: {resolve_data}"
            ))
        })?;

        let headers = self.0.headers_with_defaults(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            ),
            ("referer", "https://vavoo.to"),
            ("origin", "https://vavoo.to"),
            ("x-easyproxy-disable-ssl", "1"),
        ]);
        let final_url = resolve_against("https://vavoo.to/", &final_url);

        // If the resolved URL is an HLS manifest, route it through hls_manifest_proxy
        // so segment URLs inside the playlist get rewritten.  Raw TS streams go
        // through the stream proxy as-is.
        let endpoint = {
            let lower = final_url.to_lowercase();
            if lower.contains(".m3u8") || lower.contains(".m3u") || lower.contains(".m3u_plus") {
                "hls_manifest_proxy"
            } else {
                "proxy_stream_endpoint"
            }
        };

        Ok(ExtractorResult {
            destination_url: final_url,
            request_headers: headers,
            mediaflow_endpoint: endpoint,
        })
    }
}
