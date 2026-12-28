/// HLS segment proxy handler.
///
/// Routes `GET /proxy/hls/segment.{ext}` to the upstream origin, optionally
/// serving a prefetched copy from cache.
use actix_web::http::header::{HeaderName as ActixHeaderName, HeaderValue as ActixHeaderValue};
use actix_web::http::Method;
use actix_web::{
    body::SizedStream,
    web::{self, Bytes},
    HttpRequest, HttpResponse,
};
use futures::stream;
use reqwest::header::{
    HeaderMap as ReqHeaderMap, HeaderName as ReqHeaderName, HeaderValue as ReqHeaderValue,
};
use std::collections::HashMap;
use std::str::FromStr;

use crate::{
    auth::encryption::ProxyData,
    error::{AppError, AppResult},
    hls::manifest::segment_content_type_for_url,
    hls::prebuffer::HlsPrebuffer,
    proxy::{handler::upstream_status_becomes_502, stream::StreamManager},
    utils::base64_url::decode_base64_url,
};

fn decode_destination(raw: &str) -> String {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else {
        decode_base64_url(raw).unwrap_or_else(|| raw.to_string())
    }
}

fn collect_response_headers(
    proxy_data: &ProxyData,
    query: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    if let Some(obj) = proxy_data
        .response_headers
        .as_ref()
        .and_then(|v| v.as_object())
    {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                if !s.is_empty() {
                    headers.insert(k.clone(), s.to_string());
                }
            }
        }
    }
    for (k, v) in query {
        if let Some(name) = k.strip_prefix("r_") {
            if !name.is_empty() && !v.is_empty() {
                headers.insert(name.to_string(), v.clone());
            }
        }
    }
    headers
}

fn collect_remove_headers(query: &HashMap<String, String>) -> Vec<String> {
    query
        .get("x_headers")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn apply_response_options(
    resp: &mut HttpResponse,
    response_headers: &HashMap<String, String>,
    remove_headers: &[String],
) {
    for name in remove_headers {
        if let Ok(header_name) = ActixHeaderName::from_str(name.trim()) {
            resp.headers_mut().remove(header_name);
        }
    }
    for (k, v) in response_headers {
        if let (Ok(name), Ok(value)) = (ActixHeaderName::from_str(k), ActixHeaderValue::from_str(v))
        {
            resp.headers_mut().insert(name, value);
        }
    }
}

/// `GET /proxy/hls/segment.{ext}` — proxy an HLS segment to the client.
///
/// The destination URL is carried in `proxy_data.destination` (set by the
/// auth middleware after decrypting the `d` query parameter or `token`).
pub async fn hls_segment_handler(
    req: HttpRequest,
    stream_manager: web::Data<StreamManager>,
    proxy_data: web::ReqData<ProxyData>,
    metrics: web::Data<std::sync::Arc<crate::metrics::AppMetrics>>,
    hls_prebuffer: web::Data<HlsPrebuffer>,
) -> AppResult<HttpResponse> {
    metrics.inc_request();
    metrics
        .hls_requests
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let query: HashMap<String, String> =
        web::Query::<HashMap<String, String>>::from_query(req.query_string())
            .map(|q| q.into_inner())
            .unwrap_or_default();
    let playlist_url = query.get("playlist_url").cloned();
    let has_range = req.headers().contains_key("range");
    let is_head = req.method() == Method::HEAD;
    let destination = decode_destination(&proxy_data.destination);
    if destination.is_empty() {
        return Err(AppError::BadRequest("Missing destination URL".into()));
    }

    let response_headers = collect_response_headers(&proxy_data, &query);
    let remove_headers = collect_remove_headers(&query);

    let pass_headers = proxy_data
        .request_headers
        .as_ref()
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| {
                    let bare = k.strip_prefix("h_").unwrap_or(k);
                    if bare.eq_ignore_ascii_case("accept-encoding") {
                        return None;
                    }
                    v.as_str().map(|s| (k.clone(), s.to_string()))
                })
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();

    let mut request_headers = ReqHeaderMap::new();
    // Forward the `Range` header so players can seek within segments
    if let Some(range) = req.headers().get("range") {
        request_headers.insert(
            ReqHeaderName::from_static("range"),
            ReqHeaderValue::try_from(range.as_bytes())
                .map_err(|e| AppError::Internal(format!("Invalid Range header: {}", e)))?,
        );
    }

    // Merge custom request headers from proxy data (h_* params)
    for (k, v) in &pass_headers {
        let bare = k.strip_prefix("h_").unwrap_or(k);
        if bare.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        if let (Ok(name), Ok(value)) = (ReqHeaderName::from_str(k), ReqHeaderValue::from_str(v)) {
            request_headers.insert(name, value);
        }
    }

    // Upstream errors can quote the full URL; report the host only.
    let host = url::Url::parse(&destination)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "unknown host".to_string());
    let failed = |_| AppError::Upstream(format!("Failed to fetch segment from {host}"));
    let refused =
        |status| AppError::Upstream(format!("Segment host {host} returned status {status}"));

    // HEAD: issue an upstream HEAD and return headers only (never download body).
    if is_head {
        let _permit = stream_manager
            .acquire_host_permit(&destination)
            .await
            .map_err(failed)?;
        let response = stream_manager
            .forward_request(
                reqwest::Method::HEAD,
                destination.clone(),
                request_headers,
                Bytes::new(),
            )
            .await
            .map_err(failed)?;
        let status = response.status();
        if upstream_status_becomes_502(status) {
            return Err(refused(status));
        }
        let upstream_headers = response.headers().clone();
        let mut resp = HttpResponse::build(
            actix_web::http::StatusCode::from_u16(status.as_u16())
                .unwrap_or(actix_web::http::StatusCode::OK),
        );
        let content_type = upstream_headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .unwrap_or_else(|| segment_content_type_for_url(&destination).to_string());
        if let Ok(value) = ActixHeaderValue::from_str(&content_type) {
            resp.insert_header(("content-type", value));
        }
        for header_name in [
            "content-length",
            "content-range",
            "accept-ranges",
            "cache-control",
        ] {
            if let Some(v) = upstream_headers.get(header_name) {
                if let Ok(val) = ActixHeaderValue::from_str(v.to_str().unwrap_or_default()) {
                    resp.insert_header((header_name, val));
                }
            }
        }
        resp.force_close();
        let content_length: u64 = upstream_headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let mut response = if content_length > 0 {
            let empty = Box::pin(stream::empty::<Result<Bytes, std::io::Error>>());
            resp.no_chunking(content_length)
                .body(SizedStream::new(content_length, empty))
        } else {
            resp.body(Bytes::new())
        };
        apply_response_options(&mut response, &response_headers, &remove_headers);
        return Ok(response);
    }

    if let Some(playlist_url) = &playlist_url {
        hls_prebuffer
            .on_segment_request(playlist_url, &pass_headers, &destination)
            .await;
    }

    if !has_range {
        if let Some(cached) = hls_prebuffer
            .get_cached_segment_with_meta(&destination, &pass_headers)
            .await
        {
            metrics.add_bytes_out(cached.bytes.len() as u64);
            let content_len = cached.bytes.len();
            let content_type = cached
                .content_type
                .unwrap_or_else(|| segment_content_type_for_url(&destination).to_string());
            let mut response = HttpResponse::Ok()
                .content_type(content_type)
                .insert_header(("cache-control", "no-cache"))
                .insert_header((
                    actix_web::http::header::CONTENT_LENGTH,
                    content_len.to_string(),
                ))
                .force_close()
                .no_chunking(content_len as u64)
                .body(cached.bytes);
            apply_response_options(&mut response, &response_headers, &remove_headers);
            return Ok(response);
        }
    }

    let (upstream_status, upstream_headers, stream_opt) = stream_manager
        .create_stream_passthrough(destination.clone(), request_headers, reqwest::Method::GET)
        .await
        .map_err(failed)?;
    if upstream_status_becomes_502(upstream_status) {
        return Err(refused(upstream_status));
    }

    // Mirror the upstream status (200 or 206 Partial Content)
    let mut resp = HttpResponse::build(
        actix_web::http::StatusCode::from_u16(upstream_status.as_u16())
            .unwrap_or(actix_web::http::StatusCode::OK),
    );

    let content_type = upstream_headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| segment_content_type_for_url(&destination).to_string());
    if let Ok(value) = ActixHeaderValue::from_str(&content_type) {
        resp.insert_header(("content-type", value));
    }

    // Forward content-length, content-range, accept-ranges, cache-control
    for header_name in [
        "content-length",
        "content-range",
        "accept-ranges",
        "cache-control",
    ] {
        if let Some(v) = upstream_headers.get(header_name) {
            if let Ok(val) = ActixHeaderValue::from_str(v.to_str().unwrap_or_default()) {
                resp.insert_header((header_name, val));
            }
        }
    }

    let content_length: u64 = upstream_headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);

    // Tell actix-web to close the TCP connection after this response.
    resp.force_close();

    let mut response = match stream_opt {
        Some(stream) => {
            use futures::StreamExt;
            let metrics_clone = std::sync::Arc::clone(&metrics);
            let stream_with_progress = stream_manager.stream_with_progress(stream).map(
                move |chunk: Result<actix_web::web::Bytes, crate::error::AppError>| {
                    if let Ok(ref b) = chunk {
                        metrics_clone.add_bytes_out(b.len() as u64);
                    }
                    chunk
                },
            );
            let response_stream = crate::proxy::stream::ResponseStream::new(stream_with_progress);
            if content_length > 0 {
                resp.no_chunking(content_length)
                    .body(SizedStream::new(content_length, response_stream))
            } else {
                resp.streaming(response_stream)
            }
        }
        None => {
            let empty = Box::pin(stream::empty::<Result<Bytes, std::io::Error>>());
            resp.no_chunking(content_length)
                .body(SizedStream::new(content_length, empty))
        }
    };
    apply_response_options(&mut response, &response_headers, &remove_headers);
    Ok(response)
}
