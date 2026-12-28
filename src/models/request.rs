use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Serialize, Deserialize)]
pub struct ProxyRequest {
    pub destination: String,
    #[serde(default)]
    pub query_params: HashMap<String, String>,
    #[serde(default)]
    pub request_headers: HashMap<String, String>,
    #[serde(default)]
    pub response_headers: HashMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GenerateUrlRequest {
    pub mediaflow_proxy_url: String,
    pub endpoint: Option<String>,
    pub destination_url: String,
    #[serde(default)]
    pub query_params: HashMap<String, String>,
    #[serde(default)]
    pub request_headers: HashMap<String, String>,
    #[serde(default)]
    pub response_headers: HashMap<String, String>,
    /// Headers propagated to HLS/DASH segments (rp_ prefix). Mirrors Python's propagate_response_headers.
    #[serde(default)]
    pub propagate_response_headers: HashMap<String, String>,
    /// Response header names to strip (x_headers param). Mirrors Python's remove_response_headers.
    #[serde(default)]
    pub remove_response_headers: Vec<String>,
    pub stream_transformer: Option<String>,
    pub filename: Option<String>,
    pub expiration: Option<u64>,
    pub ip: Option<String>,
    pub api_password: Option<String>,
    /// When true, base64url-encode the destination URL and embed it in the proxy URL path
    /// instead of using a `d=` query parameter. Mirrors Python's `base64_encode_destination`.
    #[serde(default)]
    pub base64_encode_destination: bool,
}

pub const SUPPORTED_RESPONSE_HEADERS: &[&str] = &[
    "accept-ranges",
    "content-type",
    "content-length",
    "content-range",
    "connection",
    "transfer-encoding",
    "last-modified",
    "etag",
    "cache-control",
    "expires",
    "retry-after",
];

pub const SUPPORTED_REQUEST_HEADERS: &[&str] = &["range", "if-range"];
