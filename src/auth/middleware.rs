use actix_web::HttpMessage;
use actix_web::{
    body::EitherBody,
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    Error,
};
use futures::future::LocalBoxFuture;
use serde_json::Value;
use std::future::{ready, Ready};
use std::rc::Rc;
use std::sync::Arc;

use crate::auth::encryption::{EncryptionHandler, ProxyData};
use crate::error::AppError;
use crate::utils::base64_url::decode_base64_url;
use crate::utils::query::{decode_query_value, parse_query_pairs};

const OPEN_ENDPOINTS: &[&str] = &[
    "/proxy/generate_url",
    // URL-generation handlers authenticate via `api_password` in the JSON body,
    // not the query string, so the middleware must let these through untouched.
    "/generate_url",
    "/generate_urls",
    "/generate_encrypted_or_encoded_url",
    "/health",
    // Public Web UI navigation paths (static pages / redirects; no secrets).
    "/speedtest",
    "/url-generator",
];

/// Static web UI assets are public — they contain no secrets. Only paths that
/// actually resolve to an embedded asset are exempt; arbitrary URLs with an
/// asset-like extension (e.g. `/proxy/acestream/segment.png`) must still auth.
fn is_static_asset(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    #[cfg(feature = "web-ui")]
    if let Some(asset_path) = path.strip_prefix('/') {
        return crate::web_ui::handler::StaticAssets::get(asset_path).is_some();
    }
    false
}

#[derive(Clone)]
pub struct AuthMiddleware {
    encryption_handler: Option<Arc<EncryptionHandler>>,
    api_password: String,
}

impl AuthMiddleware {
    pub fn new(api_password: String) -> Self {
        let encryption_handler = if !api_password.is_empty() {
            Some(Arc::new(
                EncryptionHandler::new(api_password.as_bytes())
                    .expect("Failed to create encryption handler"),
            ))
        } else {
            None
        };

        Self {
            encryption_handler,
            api_password,
        }
    }

    fn extract_query_params(query_string: &str) -> serde_json::Map<String, Value> {
        let mut params = serde_json::Map::new();
        for pair in query_string.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                if !key.is_empty() && !value.is_empty() {
                    let key = urlencoding::decode(key)
                        .unwrap_or_else(|_| key.into())
                        .into_owned();
                    let value = decode_query_value(&key, value);
                    params.insert(key, Value::String(value));
                }
            }
        }
        params
    }
}

/// Re-encode the request query string with canonical form/space decoding so
/// downstream handlers see `+` as space except in `d`/`url` (where it stays
/// `+`) regardless of whether they parse the raw query string themselves.
fn canonicalize_request_query(req: &mut ServiceRequest) {
    let query_string = req.query_string().to_owned();
    if query_string.is_empty() {
        return;
    }
    let qs = parse_query_pairs(&query_string)
        .into_iter()
        .map(|(k, v)| format!("{}={}", urlencoding::encode(&k), urlencoding::encode(&v)))
        .collect::<Vec<_>>()
        .join("&");
    let base_path = req.path().to_owned();
    let new_pq = if qs.is_empty() {
        base_path
    } else {
        format!("{}?{}", base_path, qs)
    };
    if let Ok(new_uri) = new_pq.parse::<actix_web::http::Uri>() {
        req.head_mut().uri = new_uri.clone();
        req.match_info_mut().get_mut().update(&new_uri);
    }
}

/// Decode a base64-encoded destination carried in a token or query param so
/// handlers always receive a plain URL.
fn normalize_proxy_destination(proxy_data: &mut ProxyData) {
    if proxy_data.destination.is_empty() {
        return;
    }
    if proxy_data.destination.starts_with("http://")
        || proxy_data.destination.starts_with("https://")
    {
        return;
    }
    if let Some(decoded) = decode_base64_url(&proxy_data.destination) {
        proxy_data.destination = decoded;
    }
}

#[cfg(feature = "xtream")]
fn decode_path_segment(segment: &str) -> String {
    urlencoding::decode(segment)
        .unwrap_or_else(|_| segment.into())
        .into_owned()
}

/// Pick the Xtream `username` field from the decoded request path/query.
/// Returns `None` when the request is not one of the Xtream routes.
#[cfg(feature = "xtream")]
fn xtream_username(path: &str, query_params: &serde_json::Map<String, Value>) -> Option<String> {
    const API_PATHS: &[&str] = &[
        "/player_api.php",
        "/xmltv.php",
        "/get.php",
        "/panel_api.php",
        "/streaming/timeshift.php",
    ];
    if API_PATHS.contains(&path) {
        return query_params
            .get("username")
            .and_then(|v| v.as_str())
            .map(str::to_string);
    }

    let trimmed = path.strip_prefix('/')?;
    let segments: Vec<&str> = trimmed.split('/').collect();

    if segments.len() >= 3 && matches!(segments[0], "live" | "movie" | "series" | "timeshift") {
        return Some(decode_path_segment(segments[1]));
    }

    // `/hls/{user}/{id}.{ext}`, `/hls/{user}/{pass}/{id}` and
    // `/hls/{user}/_panel/{the panel's own path}`
    if segments[0] == "hls"
        && (matches!(segments.len(), 3 | 4) || segments.get(2) == Some(&"_panel"))
    {
        return Some(decode_path_segment(segments[1]));
    }
    // `/hlsr/{token}/{user}/{pass}/{channel}/{start}/{end}/index.m3u8`
    if segments[0] == "hlsr" && segments.len() == 8 {
        return Some(decode_path_segment(segments[2]));
    }

    if segments.len() == 3 {
        return Some(decode_path_segment(segments[0]));
    }

    None
}

#[cfg(feature = "xtream")]
fn is_xtream_authenticated(
    path: &str,
    query_params: &serde_json::Map<String, Value>,
    api_password: &str,
) -> bool {
    let Some(username) = xtream_username(path, query_params) else {
        return false;
    };
    let Ok(creds) = crate::xtream::auth::parse_username_with_upstream(&username) else {
        return false;
    };
    crate::xtream::auth::verify_xc_api_password(creds.api_password.as_deref(), api_password).is_ok()
}

impl<S, B> Transform<S, ServiceRequest> for AuthMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = AuthMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(AuthMiddlewareService {
            service: Rc::new(service),
            encryption_handler: self.encryption_handler.clone(),
            api_password: self.api_password.clone(),
        }))
    }
}

pub struct AuthMiddlewareService<S> {
    service: Rc<S>,
    encryption_handler: Option<Arc<EncryptionHandler>>,
    api_password: String,
}

impl<S, B> Service<ServiceRequest> for AuthMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, mut req: ServiceRequest) -> Self::Future {
        let service = self.service.clone();
        let verdict = authorize(
            &mut req,
            self.encryption_handler.as_deref(),
            &self.api_password,
        );
        Box::pin(async move {
            match verdict {
                Ok(()) => Ok(service.call(req).await?.map_into_left_body()),
                // A response, not an `Err`: the access log and CORS middleware
                // around this one skip errors.
                Err(e) => Ok(req.error_response(e).map_into_right_body()),
            }
        })
    }
}

/// Check the caller and fill in the request's `ProxyData`; `Err` refuses it.
fn authorize(
    req: &mut ServiceRequest,
    encryption_handler: Option<&EncryptionHandler>,
    api_password: &str,
) -> Result<(), Error> {
    // No-auth mode: operator hasn't set `APP__AUTH__API_PASSWORD`.
    // Don't silently pass through — handlers extract ReqData<ProxyData>
    // and hard-500 with a cryptic "Missing expected request extension
    // data" message if we don't populate it here.
    if api_password.is_empty() {
        let has_path_token = req.path().starts_with("/_token_");
        let query_string = req.query_string().to_owned();
        let query_params = AuthMiddleware::extract_query_params(&query_string);

        // If the caller sent an encrypted token (path- or query-style),
        // they expect auth but the server has none configured. Surface
        // that as an explicit, actionable 401 so the operator spots the
        // misconfig from the response body instead of chasing silent
        // 500s caused by missing ProxyData in the handler extractor.
        if has_path_token || query_params.contains_key("token") {
            return Err(AppError::Auth(
                "Server has no api_password configured but request carries an \
                 encrypted token. Set APP__AUTH__API_PASSWORD on the server to \
                 the same value used to mint the token."
                    .to_string(),
            )
            .into());
        }

        // Populate ProxyData from query params (d=, h_*, r_*) so
        // handlers have a valid destination / header map to work with.
        let mut proxy_data = build_proxy_data_from_query(&query_params);
        normalize_proxy_destination(&mut proxy_data);
        req.extensions_mut().insert(proxy_data);
        canonicalize_request_query(req);
        return Ok(());
    }

    // Check for Python-style path token: /_token_{encrypted_token}/endpoint
    let path = req.path().to_owned();
    if let Some(after_marker) = path.strip_prefix("/_token_") {
        if let Some(handler) = encryption_handler {
            let (token, remaining_path) = match after_marker.find('/') {
                Some(pos) => (&after_marker[..pos], &after_marker[pos..]),
                None => (after_marker, "/"),
            };

            let client_ip = req
                .connection_info()
                .realip_remote_addr()
                .map(|s| s.to_string());
            let mut proxy_data = handler
                .decrypt(token, client_ip.as_deref())
                .map_err(Error::from)?;
            normalize_proxy_destination(&mut proxy_data);

            // Rewrite the URI: strip the /_token_ prefix and reconstruct the
            // query string from the decrypted ProxyData so every handler can
            // read d=, host=, h_*, r_* etc. from req.query_string() as normal.
            let existing_qs = req.query_string().to_owned();
            let qs = build_query_from_proxy_data(&proxy_data, &existing_qs);
            let new_pq = if qs.is_empty() {
                remaining_path.to_string()
            } else {
                format!("{}?{}", remaining_path, qs)
            };
            let new_uri: actix_web::http::Uri = new_pq.parse().map_err(|_| {
                Error::from(AppError::Internal(
                    "Failed to rewrite request URI after token extraction".to_string(),
                ))
            })?;
            // Update the HTTP head URI (read by HttpRequest::path() in handlers)
            req.head_mut().uri = new_uri.clone();
            // Update the routing path (read by ServiceRequest::path() for scope
            // prefix matching — this is a separate field from the head URI and
            // must be kept in sync, otherwise web::scope("/proxy") won't match
            // after the rewrite).
            req.match_info_mut().get_mut().update(&new_uri);

            req.extensions_mut().insert(proxy_data);
            return Ok(());
        }
    }

    // Check if path is in open endpoints or is a static web UI asset
    if OPEN_ENDPOINTS.iter().any(|p| req.path() == *p) || is_static_asset(req.path()) {
        return Ok(());
    }

    let query_string = req.query_string().to_owned();
    let query_params = AuthMiddleware::extract_query_params(&query_string);

    // Check for query-param token (?token=...)
    // Successful decryption proves knowledge of api_password — the AES key is
    // derived from it, so a wrong key yields a padding error or non-JSON garbage.
    if let Some(token) = query_params.get("token").and_then(|v| v.as_str()) {
        if let Some(handler) = encryption_handler {
            let client_ip = req
                .connection_info()
                .realip_remote_addr()
                .map(|s| s.to_string());
            let mut proxy_data = handler
                .decrypt(token, client_ip.as_deref())
                .map_err(Error::from)?;
            normalize_proxy_destination(&mut proxy_data);

            // Rewrite the query string: replace ?token=... with the decrypted params
            // so handlers read d=, host=, h_* etc. from req.query_string() as normal.
            let qs = build_query_from_proxy_data(&proxy_data, "");
            let base_path = req.path().to_owned();
            let new_pq = if qs.is_empty() {
                base_path
            } else {
                format!("{}?{}", base_path, qs)
            };
            if let Ok(new_uri) = new_pq.parse::<actix_web::http::Uri>() {
                req.head_mut().uri = new_uri.clone();
                req.match_info_mut().get_mut().update(&new_uri);
            }

            req.extensions_mut().insert(proxy_data);
            return Ok(());
        }
    }

    // Check for direct API password
    if let Some(password) = query_params.get("api_password").and_then(|v| v.as_str()) {
        if password == api_password {
            let mut proxy_data = build_proxy_data_from_query(&query_params);
            normalize_proxy_destination(&mut proxy_data);
            req.extensions_mut().insert(proxy_data);
            canonicalize_request_query(req);
            return Ok(());
        }
    }

    // Xtream Codes clients carry the MediaFlow password inside the
    // packed username instead of an `api_password` query param. Verify
    // it here (fail closed) before rejecting the request.
    #[cfg(feature = "xtream")]
    {
        let path = req.match_info().as_str().to_owned();
        if is_xtream_authenticated(&path, &query_params, api_password) {
            let mut proxy_data = build_proxy_data_from_query(&query_params);
            normalize_proxy_destination(&mut proxy_data);
            req.extensions_mut().insert(proxy_data);
            canonicalize_request_query(req);
            return Ok(());
        }
    }

    Err(AppError::Auth("Invalid or missing authentication".to_string()).into())
}

/// Build `ProxyData` from direct query-string params (`d=` or `url=` for the
/// destination, `h_*` for request headers, `r_*` for response headers).
///
/// Used by both the direct-api_password branch and the no-auth passthrough
/// branch of the middleware. Endpoints like /proxy/mpd/segment have no `d=`
/// param, so destination falls back to an empty string rather than panicking
/// — `ReqData<ProxyData>` extraction never fails.
fn build_proxy_data_from_query(query_params: &serde_json::Map<String, Value>) -> ProxyData {
    let destination = query_params
        .get("d")
        .or_else(|| query_params.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let mut request_headers = serde_json::Map::new();
    let mut response_headers = serde_json::Map::new();
    for (k, v) in query_params {
        if let Some(stripped) = k.strip_prefix("h_") {
            request_headers.insert(stripped.to_string(), v.clone());
        } else if let Some(stripped) = k.strip_prefix("r_") {
            response_headers.insert(stripped.to_string(), v.clone());
        }
    }

    ProxyData {
        destination,
        query_params: Some(Value::Object(query_params.clone())),
        request_headers: Some(Value::Object(request_headers)),
        response_headers: Some(Value::Object(response_headers)),
        exp: None,
        ip: None,
    }
}

/// Reconstruct a query string from a decrypted `ProxyData` so every handler
/// can read `d=`, `host=`, `h_*`, `r_*` etc. from `req.query_string()` as if
/// the params had never been encrypted.
///
/// - `existing_qs`: any query params already in the URL (other than `token=`
///   and `api_password=`) are preserved, unless the token supplies the same
///   name: the link's own values cannot be overridden by the caller.
fn build_query_from_proxy_data(proxy_data: &ProxyData, existing_qs: &str) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();

    // Destination URL → d=
    if !proxy_data.destination.is_empty() {
        pairs.push(("d".to_string(), proxy_data.destination.clone()));
    }

    // Extra query params (e.g. host=, redirect_stream=, key_only_proxy=)
    if let Some(Value::Object(qp)) = &proxy_data.query_params {
        let mut entries: Vec<(&String, &Value)> = qp.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        for (k, v) in entries {
            if let Some(s) = v.as_str() {
                pairs.push((k.clone(), s.to_string()));
            }
        }
    }

    // Request headers → h_<name>=
    if let Some(Value::Object(rh)) = &proxy_data.request_headers {
        let mut entries: Vec<(&String, &Value)> = rh.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        for (k, v) in entries {
            if let Some(s) = v.as_str() {
                pairs.push((format!("h_{k}"), s.to_string()));
            }
        }
    }

    // Response headers → r_<name>=
    if let Some(Value::Object(rh)) = &proxy_data.response_headers {
        let mut entries: Vec<(&String, &Value)> = rh.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        for (k, v) in entries {
            if let Some(s) = v.as_str() {
                pairs.push((format!("r_{k}"), s.to_string()));
            }
        }
    }

    // Keep the caller's other query params (but never re-add the token itself).
    let own: std::collections::HashSet<String> = pairs.iter().map(|(k, _)| k.clone()).collect();
    let mut merged: Vec<(String, String)> = parse_query_pairs(existing_qs)
        .into_iter()
        .filter(|(k, _)| k != "token" && k != "api_password" && !own.contains(k))
        .collect();
    merged.append(&mut pairs);

    merged
        .iter()
        .map(|(k, v)| format!("{}={}", urlencoding::encode(k), urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_values_cannot_be_overridden_and_keys_stay_encoded() {
        let token = ProxyData {
            destination: "https://example.com/a".to_string(),
            query_params: None,
            request_headers: None,
            response_headers: None,
            exp: None,
            ip: None,
        };
        let qs = build_query_from_proxy_data(
            &token,
            "d=https://evil.example/&x%26d%3Dhttps://evil.example/=1&seq=2&api_password=p",
        );
        let pairs = parse_query_pairs(&qs);
        let destinations: Vec<&str> = pairs
            .iter()
            .filter(|(k, _)| k == "d")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(destinations, ["https://example.com/a"], "{qs}");
        assert!(pairs.iter().any(|(k, v)| k == "seq" && v == "2"), "{qs}");
        assert!(!qs.contains("api_password"), "{qs}");
    }

    #[test]
    fn test_extract_query_params_plus_rules() {
        let q = AuthMiddleware::extract_query_params(
            "h_Authorization=Bearer+tok&api_password=a+b&d=abc+def&url=xyz+123&d2=raw%2Bplus",
        );
        assert_eq!(q["h_Authorization"], "Bearer tok");
        assert_eq!(q["api_password"], "a b");
        assert_eq!(q["d"], "abc+def");
        assert_eq!(q["url"], "xyz+123");
        assert_eq!(q["d2"], "raw+plus");
    }

    #[test]
    fn base64_destination_is_decoded_for_handlers_but_keeps_plain() {
        let encoded = crate::utils::base64_url::encode_url_to_base64("https://example.com/x.m3u8");
        let mut pd = ProxyData {
            destination: encoded,
            query_params: None,
            request_headers: None,
            response_headers: None,
            exp: None,
            ip: None,
        };
        normalize_proxy_destination(&mut pd);
        assert_eq!(pd.destination, "https://example.com/x.m3u8");

        let mut plain = ProxyData {
            destination: "https://example.com/y.m3u8".to_string(),
            ..pd
        };
        normalize_proxy_destination(&mut plain);
        assert_eq!(plain.destination, "https://example.com/y.m3u8");
    }

    #[test]
    fn test_is_static_asset_only_embedded_files() {
        assert!(is_static_asset("/"));
        #[cfg(feature = "web-ui")]
        {
            assert!(is_static_asset("/index.html"));
            assert!(is_static_asset("/logo.png"));
        }
        assert!(!is_static_asset("/proxy/acestream/segment.png"));
        assert!(!is_static_asset("/proxy/telegram/stream/x.png"));
        assert!(!is_static_asset("/live/u/p/1.js"));
        assert!(!is_static_asset("/missing.png"));
    }

    #[cfg(feature = "xtream")]
    mod xtream_tests {
        use super::*;

        fn query(qs: &str) -> serde_json::Map<String, Value> {
            AuthMiddleware::extract_query_params(qs)
        }

        fn packed_username(password: Option<&str>) -> String {
            crate::xtream::auth::encode_username_token("http://upstream.example", "alice", password)
        }

        #[test]
        fn test_xtream_good_password_api_query() {
            let username = packed_username(Some("secret"));
            let qs = format!(
                "username={}&password=xcpass",
                urlencoding::encode(&username)
            );
            assert!(is_xtream_authenticated(
                "/player_api.php",
                &query(&qs),
                "secret"
            ));
        }

        #[test]
        fn test_xtream_good_password_stream_paths() {
            let username = packed_username(Some("secret"));
            for path in [
                format!("/live/{username}/xcpass/1.ts"),
                format!("/movie/{username}/xcpass/1.mp4"),
                format!("/series/{username}/xcpass/1"),
                format!("/timeshift/{username}/xcpass/60/1/1.ts"),
                format!("/{username}/xcpass/1.ts"),
                format!("/hls/{username}/1.m3u8"),
                format!("/hls/{username}/xcpass/1.m3u8"),
                format!("/hlsr/tok/{username}/xcpass/7/100/200/index.m3u8"),
            ] {
                assert!(!is_xtream_authenticated(&path, &query(""), "other"));
                assert!(
                    is_xtream_authenticated(&path, &query(""), "secret"),
                    "expected Xtream auth for {path}"
                );
            }
        }

        #[test]
        fn test_xtream_percent_encoded_segment() {
            let username = packed_username(Some("secret"));
            let encoded = format!("%{:02X}{}", username.as_bytes()[0], &username[1..]);
            let path = format!("/live/{encoded}/xcpass/1.ts");
            assert!(is_xtream_authenticated(&path, &query(""), "secret"));
        }

        #[test]
        fn test_xtream_wrong_password_rejected() {
            let username = packed_username(Some("secret"));
            let qs = format!("username={}", urlencoding::encode(&username));
            assert!(!is_xtream_authenticated(
                "/player_api.php",
                &query(&qs),
                "different"
            ));
            let path = format!("/live/{username}/xcpass/1.ts");
            assert!(!is_xtream_authenticated(&path, &query(""), "different"));
        }

        #[test]
        fn test_xtream_missing_password_rejected() {
            let username = packed_username(None);
            let qs = format!("username={}", urlencoding::encode(&username));
            assert!(!is_xtream_authenticated(
                "/player_api.php",
                &query(&qs),
                "secret"
            ));
            assert!(!is_xtream_authenticated(
                "/player_api.php",
                &query(""),
                "secret"
            ));
        }

        #[test]
        fn test_xtream_non_xtream_paths_rejected() {
            let username = packed_username(Some("secret"));
            let qs = format!("username={}", urlencoding::encode(&username));
            assert!(!is_xtream_authenticated(
                "/proxy/stream",
                &query(&qs),
                "secret"
            ));
            assert!(!is_xtream_authenticated("/", &query(&qs), "secret"));
            assert!(!is_xtream_authenticated("/proxy/x/y", &query(""), "secret"));
            assert!(!is_xtream_authenticated(
                "/%70roxy/x/y",
                &query(""),
                "secret"
            ));
        }
    }
}
