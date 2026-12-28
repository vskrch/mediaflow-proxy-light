//! Route handler for `GET /extractor/video`.
//!
//! Query params:
//! - `host`            — extractor key (e.g. `"VixCloud"`)
//! - `d`               — source page URL to extract from (alias: `url`, plain or base64)
//! - `redirect_stream` — if `"true"`, return 302 redirect to the proxy endpoint
//! - `api_password`    — (validated by middleware)
//! - `h_*`             — extra request headers forwarded to the extractor
//! - `r_*`, `no_proxy`, `max_res`, `x_headers` — forwarded to the redirect
//! - `extra_params`    — JSON object expanded into extractor extra params

use std::collections::HashMap;
use std::sync::Arc;

use actix_web::{web, HttpRequest, HttpResponse};

use crate::{
    auth::encryption::{EncryptionHandler, ProxyData},
    config::Config,
    error::{AppError, AppResult},
    extractor::{
        base::{redact_urls, ExtraParams, Extractor, RouteResolver},
        factory::get_extractor_with_resolver,
    },
    utils::{base64_url::decode_base64_url, url::public_proxy_base_url},
};

/// Build a deterministic, sorted JSON object from a string map.
fn sorted_json_map(map: &HashMap<String, String>) -> serde_json::Value {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let mut out = serde_json::Map::new();
    for k in keys {
        if let Some(v) = map.get(k) {
            out.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
    }
    serde_json::Value::Object(out)
}

fn build_redirect_url(
    proxy_base: &str,
    proxy_path: &str,
    destination_url: &str,
    request_headers: &HashMap<String, String>,
    response_headers: &HashMap<String, String>,
    query_params: &HashMap<String, String>,
    api_password: &str,
    exp: Option<u64>,
    ip: Option<String>,
) -> AppResult<String> {
    if api_password.is_empty() {
        let mut tail: Vec<(String, String)> = Vec::new();
        for (k, v) in query_params {
            if !v.is_empty() {
                tail.push((k.clone(), v.clone()));
            }
        }
        for (name, value) in response_headers {
            if !value.is_empty() {
                tail.push((format!("r_{name}"), value.clone()));
            }
        }
        for (name, value) in request_headers {
            if !value.is_empty() {
                tail.push((format!("h_{name}"), value.clone()));
            }
        }
        tail.sort_by(|a, b| a.0.cmp(&b.0));
        let mut params = vec![format!("d={}", urlencoding::encode(destination_url))];
        for (k, v) in tail {
            params.push(format!(
                "{}={}",
                urlencoding::encode(&k),
                urlencoding::encode(&v)
            ));
        }
        return Ok(format!("{proxy_base}{proxy_path}?{}", params.join("&")));
    }

    let handler = EncryptionHandler::new(api_password.as_bytes())?;
    let request_headers_value = if request_headers.is_empty() {
        None
    } else {
        Some(sorted_json_map(request_headers))
    };
    let response_headers_value = if response_headers.is_empty() {
        None
    } else {
        Some(sorted_json_map(response_headers))
    };
    let query_params_value = if query_params.is_empty() {
        None
    } else {
        Some(sorted_json_map(query_params))
    };
    let proxy_data = ProxyData {
        destination: destination_url.to_string(),
        query_params: query_params_value,
        request_headers: request_headers_value,
        response_headers: response_headers_value,
        exp,
        ip,
    };
    let token = handler.encrypt_deterministic(&proxy_data)?;
    Ok(format!("{proxy_base}/_token_{token}{proxy_path}"))
}

fn parse_request_headers(query: &HashMap<String, String>) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    for (k, v) in query {
        let lower = k.to_lowercase();
        if let Some(name) = lower.strip_prefix("h_") {
            if !name.is_empty() {
                headers.insert(name.to_string(), v.clone());
            }
        }
    }
    headers
}

fn parse_response_headers(query: &HashMap<String, String>) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    for (k, v) in query {
        let lower = k.to_lowercase();
        if let Some(name) = lower.strip_prefix("r_") {
            if !name.is_empty() {
                headers.insert(name.to_string(), v.clone());
            }
        }
    }
    headers
}

fn collect_forwarded_query_params(query: &HashMap<String, String>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (k, v) in query {
        let lower = k.to_lowercase();
        if matches!(lower.as_str(), "no_proxy" | "max_res" | "x_headers") {
            out.insert(lower, v.clone());
        }
    }
    out
}

fn build_extra_params(query: &HashMap<String, String>) -> ExtraParams {
    let mut raw = HashMap::new();

    // Expand MongoDB-style JSON `extra_params` first so explicit query params win.
    if let Some((_, raw_json)) = query
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("extra_params"))
    {
        if let Ok(serde_json::Value::Object(obj)) =
            serde_json::from_str::<serde_json::Value>(raw_json)
        {
            for (k, v) in obj {
                let value = match v {
                    serde_json::Value::String(s) => s,
                    other => other.to_string(),
                };
                raw.insert(k, value);
            }
        }
    }

    for (k, v) in query {
        let lower = k.to_lowercase();
        let reserved = matches!(
            lower.as_str(),
            "host"
                | "url"
                | "d"
                | "api_password"
                | "redirect_stream"
                | "extra_params"
                | "no_proxy"
                | "max_res"
                | "x_headers"
        ) || lower.starts_with("h_")
            || lower.starts_with("r_");
        if !reserved {
            raw.insert(k.clone(), v.clone());
        }
    }

    ExtraParams { raw }
}

fn decode_source_url(raw: &str) -> String {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else {
        decode_base64_url(raw).unwrap_or_else(|| raw.to_string())
    }
}

struct ExtractorRequest {
    host: String,
    url: String,
    redirect_stream: bool,
    request_headers: HashMap<String, String>,
    response_headers: HashMap<String, String>,
    forwarded_query: HashMap<String, String>,
    extra: ExtraParams,
}

fn parse_extractor_request(query: &HashMap<String, String>) -> AppResult<ExtractorRequest> {
    let host = query
        .get("host")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing host param".into()))?;

    // Accept "d" (Python/canonical convention) or "url" as the source page URL.
    let raw_url = query
        .get("d")
        .or_else(|| query.get("url"))
        .cloned()
        .ok_or_else(|| AppError::BadRequest("Missing url/d param".into()))?;
    let url = decode_source_url(&raw_url);

    let redirect_stream = query
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("redirect_stream"))
        .map(|(_, v)| v == "true" || v == "1")
        .unwrap_or(false);

    Ok(ExtractorRequest {
        host,
        url,
        redirect_stream,
        request_headers: parse_request_headers(query),
        response_headers: parse_response_headers(query),
        forwarded_query: collect_forwarded_query_params(query),
        extra: build_extra_params(query),
    })
}

fn lookup_extractor(
    host: &str,
    request_headers: HashMap<String, String>,
    resolver: RouteResolver,
    byparr_url: Option<String>,
    byparr_timeout: u64,
) -> AppResult<Box<dyn Extractor>> {
    get_extractor_with_resolver(host, request_headers, resolver, byparr_url, byparr_timeout)
        .map_err(|_| AppError::BadRequest(format!("Unsupported extractor host: {host}")))
}

pub async fn extractor_video_handler(
    req: HttpRequest,
    proxy_data: web::ReqData<ProxyData>,
    config: web::Data<Arc<Config>>,
) -> AppResult<HttpResponse> {
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();

    let parsed = parse_extractor_request(&query)?;
    let host = parsed.host;
    let url = parsed.url;
    let page_host = crate::extractor::base::url_host_for_log(&url);

    let resolver = RouteResolver::from_config(&config.proxy);

    let extractor = lookup_extractor(
        &host,
        parsed.request_headers.clone(),
        resolver,
        config.extractor.byparr_url.clone(),
        config.extractor.byparr_timeout,
    )?;

    tracing::info!("Extractor: host={host}, page_host={page_host}");

    let result = extractor.extract(&url, &parsed.extra).await.map_err(|e| {
        let error = redact_urls(&e.to_string());
        tracing::error!("Extractor error: host={host}, page_host={page_host}, error={error}");
        AppError::Extractor(error)
    })?;

    if parsed.redirect_stream {
        // Map extractor endpoint to the corresponding proxy path.
        let proxy_path = match result.mediaflow_endpoint {
            "hls_manifest_proxy" => "/proxy/hls/manifest.m3u8",
            "hls_key_proxy" => "/proxy/hls/key_proxy/manifest.m3u8",
            "mpd_manifest_proxy" => "/proxy/mpd/manifest.m3u8",
            _ => "/proxy/stream", // proxy_stream_endpoint + fallback
        };

        let redirect_url = build_redirect_url(
            &public_proxy_base_url(&req, &config.server.path),
            proxy_path,
            &result.destination_url,
            &result.request_headers,
            &parsed.response_headers,
            &parsed.forwarded_query,
            &config.auth.api_password,
            proxy_data.exp,
            proxy_data.ip.clone(),
        )?;

        tracing::info!("Extractor redirect: host={host}, proxy_path={proxy_path}");

        return Ok(HttpResponse::Found()
            .append_header(("Location", redirect_url))
            .finish());
    }

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "destination_url": result.destination_url,
        "request_headers": result.request_headers,
        "mediaflow_endpoint": result.mediaflow_endpoint,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers() -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert(
            "Referer".to_string(),
            "https://site.example/watch".to_string(),
        );
        headers
    }

    #[test]
    fn redirect_url_encrypts_destination_and_headers() {
        let base = "https://proxy.example.test/mediaflow";
        let proxy_path = "/proxy/hls/manifest.m3u8";
        let destination = "https://cdn.example.test/video.m3u8";
        let url = build_redirect_url(
            base,
            proxy_path,
            destination,
            &headers(),
            &HashMap::new(),
            &HashMap::new(),
            "super-secret",
            Some(4_102_444_800),
            Some("1.2.3.4".to_string()),
        )
        .unwrap();

        assert!(url.starts_with(&format!("{base}/_token_")));
        assert!(url.ends_with(proxy_path));
        assert!(!url.contains("super-secret"));
        assert!(!url.contains(destination));
        assert!(!url.contains('?'));

        let after_marker = url.split_once("/_token_").unwrap().1;
        let token = after_marker.strip_suffix(proxy_path).unwrap();
        let handler = EncryptionHandler::new(b"super-secret").unwrap();
        let pd = handler.decrypt(token, Some("1.2.3.4")).unwrap();
        assert_eq!(pd.destination, destination);
        assert_eq!(pd.query_params, None);
        assert_eq!(pd.response_headers, None);
        assert_eq!(pd.exp, Some(4_102_444_800));
        assert_eq!(pd.ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(
            pd.request_headers.unwrap()["Referer"],
            "https://site.example/watch"
        );
    }

    #[test]
    fn redirect_url_plain_without_password() {
        let base = "https://proxy.example.test/mediaflow";
        let proxy_path = "/proxy/stream";
        let destination = "https://cdn.example.test/video.mp4";
        let url = build_redirect_url(
            base,
            proxy_path,
            destination,
            &headers(),
            &HashMap::new(),
            &HashMap::new(),
            "",
            None,
            None,
        )
        .unwrap();

        let expected = format!(
            "{base}{proxy_path}?d={}&h_Referer={}",
            urlencoding::encode(destination),
            urlencoding::encode("https://site.example/watch"),
        );
        assert_eq!(url, expected);
        assert!(!url.contains("api_password"));
        assert!(!url.contains("/_token_"));
    }

    #[test]
    fn e8_redirect_url_is_deterministic_and_carries_options() {
        let mut response_headers = HashMap::new();
        response_headers.insert("x-frame-options".to_string(), "DENY".to_string());
        let mut forwarded = HashMap::new();
        forwarded.insert("no_proxy".to_string(), "true".to_string());
        forwarded.insert("max_res".to_string(), "true".to_string());
        forwarded.insert("x_headers".to_string(), "set-cookie".to_string());

        let first = build_redirect_url(
            "https://proxy.example",
            "/proxy/hls/manifest.m3u8",
            "https://cdn.example/x.m3u8",
            &headers(),
            &response_headers,
            &forwarded,
            "secret",
            Some(4_102_444_800),
            None,
        )
        .unwrap();
        let second = build_redirect_url(
            "https://proxy.example",
            "/proxy/hls/manifest.m3u8",
            "https://cdn.example/x.m3u8",
            &headers(),
            &response_headers,
            &forwarded,
            "secret",
            Some(4_102_444_800),
            None,
        )
        .unwrap();
        assert_eq!(first, second, "encrypted redirect URL must be stable");

        let token = first
            .split_once("/_token_")
            .unwrap()
            .1
            .split('/')
            .next()
            .unwrap();
        let pd = EncryptionHandler::new(b"secret")
            .unwrap()
            .decrypt(token, None)
            .unwrap();
        let qp = pd.query_params.as_ref().expect("query params");
        assert_eq!(qp["no_proxy"], "true");
        assert_eq!(qp["max_res"], "true");
        assert_eq!(qp["x_headers"], "set-cookie");
        assert_eq!(pd.response_headers.unwrap()["x-frame-options"], "DENY");

        let plain_first = build_redirect_url(
            "https://proxy.example",
            "/proxy/stream",
            "https://cdn.example/x.mp4",
            &headers(),
            &response_headers,
            &forwarded,
            "",
            None,
            None,
        )
        .unwrap();
        let plain_second = build_redirect_url(
            "https://proxy.example",
            "/proxy/stream",
            "https://cdn.example/x.mp4",
            &headers(),
            &response_headers,
            &forwarded,
            "",
            None,
            None,
        )
        .unwrap();
        assert_eq!(plain_first, plain_second);
        assert!(plain_first.contains("no_proxy=true"));
        assert!(plain_first.contains("max_res=true"));
        assert!(plain_first.contains("x_headers=set-cookie"));
        assert!(plain_first.contains("r_x-frame-options=DENY"));
    }

    #[test]
    fn e8_base64_destination_is_decoded() {
        let original = "https://site.example/watch?x=1&y=2";
        let encoded = crate::utils::base64_url::encode_url_to_base64(original);
        assert_eq!(decode_source_url(&encoded), original);
        assert_eq!(decode_source_url(original), original);
    }

    #[test]
    fn e5_headers_are_case_insensitive_and_extra_params_expand() {
        let mut query = HashMap::new();
        query.insert("host".to_string(), "City".to_string());
        query.insert("d".to_string(), "https://site.example/movie".to_string());
        query.insert("H_User-Agent".to_string(), "CustomUA".to_string());
        query.insert("h_Referer".to_string(), "https://ref.example/".to_string());
        query.insert(
            "extra_params".to_string(),
            r#"{"season":2,"episode":3}"#.to_string(),
        );
        query.insert("no_proxy".to_string(), "true".to_string());
        query.insert("r_x-test".to_string(), "yes".to_string());

        let parsed = parse_extractor_request(&query).unwrap();
        assert_eq!(
            parsed.request_headers.get("user-agent").map(String::as_str),
            Some("CustomUA")
        );
        assert_eq!(
            parsed.request_headers.get("referer").map(String::as_str),
            Some("https://ref.example/")
        );
        assert_eq!(
            parsed.extra.raw.get("season").map(String::as_str),
            Some("2")
        );
        assert_eq!(
            parsed.extra.raw.get("episode").map(String::as_str),
            Some("3")
        );
        assert_eq!(
            parsed.forwarded_query.get("no_proxy").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            parsed.response_headers.get("x-test").map(String::as_str),
            Some("yes")
        );
    }

    #[test]
    fn e8_unknown_host_is_bad_request() {
        let err = lookup_extractor(
            "not-a-host",
            HashMap::new(),
            RouteResolver::from_proxy_url(None),
            None,
            60,
        )
        .err()
        .expect("unknown host must fail");
        assert!(matches!(err, AppError::BadRequest(_)), "{err:?}");
    }
}
