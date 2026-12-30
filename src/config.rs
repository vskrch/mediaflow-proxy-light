use config::{Map, Value};
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use tracing::warn;
use url::Url;

#[derive(Debug, Deserialize, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub workers: usize,
    /// Public URL path prefix for generated URLs behind a reverse proxy.
    ///
    /// Empty string means no prefix. Non-empty values are normalized to start
    /// with `/` and not end with `/`, e.g. `/mediaflow` or `/api/v1`.
    /// Values containing whitespace, control characters, or URL delimiters are
    /// rejected during configuration loading.
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
pub struct ProxyRouteConfig {
    #[serde(default)]
    pub proxy: bool,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default = "default_verify_ssl")]
    pub verify_ssl: bool,
}

fn default_verify_ssl() -> bool {
    true
}

// ── ProxyConfig defaults ────────────────────────────────────────────────────
//
// These apply to omitted TOML keys so older config files keep working.
fn default_request_timeout_factor() -> u64 {
    8
}
fn default_max_concurrent_per_host() -> usize {
    10
}
fn default_pool_idle_timeout() -> u64 {
    90
}
fn default_pool_max_idle_per_host() -> usize {
    100
}
fn default_body_read_timeout() -> u64 {
    60
}

#[derive(Debug, Deserialize, Clone)]
pub struct ProxyConfig {
    /// TCP handshake timeout (seconds) for a new upstream connection.
    pub connect_timeout: u64,

    /// Chunk buffer size used by the streaming pipeline.
    pub buffer_size: usize,

    /// Whether reqwest should follow 3xx redirects.
    pub follow_redirects: bool,

    /// Optional default upstream HTTP/HTTPS/SOCKS proxy URL.
    #[serde(default)]
    pub proxy_url: Option<String>,

    /// If true, route all upstream traffic through `proxy_url`.
    #[serde(default)]
    pub all_proxy: bool,

    /// Per-pattern transport overrides (proxy, SSL verification).
    #[serde(default)]
    pub transport_routes: HashMap<String, ProxyRouteConfig>,

    // ── Tunables (all have sensible defaults) ─────────────────────────────
    /// Multiplier applied to `connect_timeout` to derive the full request
    /// timeout (covers pool-wait + connect + TLS + response headers).
    ///
    /// Default: `8` → request timeout = connect_timeout × 8.
    #[serde(default = "default_request_timeout_factor")]
    pub request_timeout_factor: u64,

    /// Maximum concurrent in-flight upstream requests per origin host.
    /// Matches aiohttp's `limit_per_host=10` default; set to 0 to disable.
    /// Capping here forces HTTP/1.1 keep-alive reuse for bursty traffic
    /// and dramatically reduces per-request latency.
    ///
    /// Default: `10`.
    #[serde(default = "default_max_concurrent_per_host")]
    pub max_concurrent_per_host: usize,

    /// Seconds an idle upstream connection is kept in the pool before eviction.
    ///
    /// Default: `90`.
    #[serde(default = "default_pool_idle_timeout")]
    pub pool_idle_timeout: u64,

    /// Maximum idle upstream connections retained per host per worker.
    ///
    /// Default: `100`.
    #[serde(default = "default_pool_max_idle_per_host")]
    pub pool_max_idle_per_host: usize,

    /// Timeout (seconds) applied to fully reading a small in-memory body
    /// via `fetch_bytes()` (used for manifests, playlists, EPG data).
    ///
    /// Default: `60`.
    #[serde(default = "default_body_read_timeout")]
    pub body_read_timeout: u64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AuthConfig {
    pub api_password: String,
}

// ---------------------------------------------------------------------------
// HLS config
// ---------------------------------------------------------------------------

fn default_hls_prebuffer_segments() -> usize {
    5
}
fn default_hls_prebuffer_cache_size() -> usize {
    50
}
fn default_hls_segment_cache_ttl() -> u64 {
    300
}
fn default_hls_inactivity_timeout() -> u64 {
    60
}

#[derive(Debug, Deserialize, Clone)]
pub struct HlsConfig {
    /// Number of segments to pre-fetch ahead of playback position.
    #[serde(default = "default_hls_prebuffer_segments")]
    pub prebuffer_segments: usize,
    /// Maximum number of playlist prefetcher instances held in memory.
    #[serde(default = "default_hls_prebuffer_cache_size")]
    pub prebuffer_cache_size: usize,
    /// TTL in seconds for cached HLS segments.
    #[serde(default = "default_hls_segment_cache_ttl")]
    pub segment_cache_ttl: u64,
    /// Seconds of inactivity before a playlist prefetcher is evicted.
    #[serde(default = "default_hls_inactivity_timeout")]
    pub inactivity_timeout: u64,
}

impl Default for HlsConfig {
    fn default() -> Self {
        Self {
            prebuffer_segments: default_hls_prebuffer_segments(),
            prebuffer_cache_size: default_hls_prebuffer_cache_size(),
            segment_cache_ttl: default_hls_segment_cache_ttl(),
            inactivity_timeout: default_hls_inactivity_timeout(),
        }
    }
}

// ---------------------------------------------------------------------------
// MPD / DASH config
// ---------------------------------------------------------------------------

fn default_mpd_live_playlist_depth() -> usize {
    8
}
fn default_mpd_live_init_cache_ttl() -> u64 {
    60
}
fn default_mpd_remux_to_ts() -> bool {
    false
}

#[derive(Debug, Deserialize, Clone)]
pub struct MpdConfig {
    /// Number of segments to include in a live DASH → HLS media playlist.
    #[serde(default = "default_mpd_live_playlist_depth")]
    pub live_playlist_depth: usize,
    /// TTL in seconds for cached MPD init segments.
    #[serde(default = "default_mpd_live_init_cache_ttl")]
    pub live_init_cache_ttl: u64,
    /// When true, remux DASH segments to MPEG-TS instead of fMP4.
    #[serde(default = "default_mpd_remux_to_ts")]
    pub remux_to_ts: bool,
}

impl Default for MpdConfig {
    fn default() -> Self {
        Self {
            live_playlist_depth: default_mpd_live_playlist_depth(),
            live_init_cache_ttl: default_mpd_live_init_cache_ttl(),
            remux_to_ts: default_mpd_remux_to_ts(),
        }
    }
}

// ---------------------------------------------------------------------------
// DRM config
// ---------------------------------------------------------------------------

fn default_drm_key_cache_ttl() -> u64 {
    3600
}

#[derive(Debug, Deserialize, Clone)]
pub struct DrmConfig {
    /// TTL in seconds for cached ClearKey keys.
    #[serde(default = "default_drm_key_cache_ttl")]
    pub key_cache_ttl: u64,
}

impl Default for DrmConfig {
    fn default() -> Self {
        Self {
            key_cache_ttl: default_drm_key_cache_ttl(),
        }
    }
}

// ---------------------------------------------------------------------------
// Redis config
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Clone, Default)]
pub struct RedisConfig {
    /// Redis connection URL. Empty string disables Redis (falls back to local cache).
    #[serde(default)]
    pub url: String,
    /// Namespace prefix for all cache keys.
    #[serde(default)]
    pub cache_namespace: String,
}

impl RedisConfig {
    pub fn is_enabled(&self) -> bool {
        !self.url.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Telegram config
// ---------------------------------------------------------------------------

fn default_telegram_max_connections() -> usize {
    8
}

#[derive(Debug, Deserialize, Clone)]
pub struct TelegramConfig {
    /// Telegram API app ID.
    #[serde(default)]
    pub api_id: i32,
    /// Telegram API app hash.
    #[serde(default)]
    pub api_hash: String,
    /// Serialized session string (from grammers-client).
    #[serde(default)]
    pub session_string: String,
    /// Maximum parallel DC connections for chunk downloads.
    #[serde(default = "default_telegram_max_connections")]
    pub max_connections: usize,
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            api_id: 0,
            api_hash: String::new(),
            session_string: String::new(),
            max_connections: default_telegram_max_connections(),
        }
    }
}

// ---------------------------------------------------------------------------
// Acestream config
// ---------------------------------------------------------------------------

fn default_acestream_host() -> String {
    "localhost".to_string()
}
fn default_acestream_port() -> u16 {
    6878
}
fn default_acestream_buffer_size() -> usize {
    4 * 1024 * 1024 // 4 MB
}

#[derive(Debug, Deserialize, Clone)]
pub struct AcestreamConfig {
    /// Hostname of the local Acestream engine.
    #[serde(default = "default_acestream_host")]
    pub host: String,
    /// Port of the local Acestream engine.
    #[serde(default = "default_acestream_port")]
    pub port: u16,
    /// Internal buffer size in bytes for MPEG-TS fan-out.
    #[serde(default = "default_acestream_buffer_size")]
    pub buffer_size: usize,
    /// Static access token for the Acestream engine HTTP API (engine API key).
    /// Required on some Android builds that lock the HTTP API behind a token.
    #[serde(default)]
    pub access_token: Option<String>,
}

impl Default for AcestreamConfig {
    fn default() -> Self {
        Self {
            host: default_acestream_host(),
            port: default_acestream_port(),
            buffer_size: default_acestream_buffer_size(),
            access_token: None,
        }
    }
}

// ---------------------------------------------------------------------------
// EPG config
// ---------------------------------------------------------------------------

fn default_epg_cache_ttl() -> u64 {
    3600
}

#[derive(Debug, Deserialize, Clone)]
pub struct EpgConfig {
    /// TTL in seconds for cached EPG/XMLTV data. Default: 3600 (1 hour).
    /// Set to 0 to disable caching entirely.
    #[serde(default = "default_epg_cache_ttl")]
    pub cache_ttl: u64,
}

impl Default for EpgConfig {
    fn default() -> Self {
        Self {
            cache_ttl: default_epg_cache_ttl(),
        }
    }
}

// ---------------------------------------------------------------------------
// Transcode config
// ---------------------------------------------------------------------------

fn default_transcode_enabled() -> bool {
    true
}
fn default_transcode_prefer_gpu() -> bool {
    true
}
fn default_transcode_video_bitrate() -> String {
    "4M".to_string()
}
fn default_transcode_audio_bitrate() -> u32 {
    192_000
}

#[derive(Debug, Deserialize, Clone)]
pub struct TranscodeConfig {
    /// Enable on-the-fly transcoding endpoints.
    #[serde(default = "default_transcode_enabled")]
    pub enabled: bool,
    /// Prefer hardware-accelerated encoders when available.
    #[serde(default = "default_transcode_prefer_gpu")]
    pub prefer_gpu: bool,
    /// Target video bitrate string passed to ffmpeg (e.g. "4M").
    #[serde(default = "default_transcode_video_bitrate")]
    pub video_bitrate: String,
    /// Target audio bitrate in bits per second.
    #[serde(default = "default_transcode_audio_bitrate")]
    pub audio_bitrate: u32,
}

impl Default for TranscodeConfig {
    fn default() -> Self {
        Self {
            enabled: default_transcode_enabled(),
            prefer_gpu: default_transcode_prefer_gpu(),
            video_bitrate: default_transcode_video_bitrate(),
            audio_bitrate: default_transcode_audio_bitrate(),
        }
    }
}

// ---------------------------------------------------------------------------
// Extractor config
// ---------------------------------------------------------------------------

fn default_byparr_timeout() -> u64 {
    60
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct ExtractorConfig {
    /// Byparr service URL for Cloudflare bypass (FlareSolverr-compatible API).
    /// Example: http://localhost:8192
    #[serde(default)]
    pub byparr_url: Option<String>,
    /// Timeout in seconds for Byparr requests.
    #[serde(default = "default_byparr_timeout")]
    pub byparr_timeout: u64,
}

// ---------------------------------------------------------------------------
// WARP config
// ---------------------------------------------------------------------------

fn default_warp_binary() -> String {
    "usque".to_string()
}
fn default_warp_transport() -> String {
    "auto".to_string()
}
fn default_warp_startup_wait() -> u64 {
    20
}
fn default_warp_probe_url() -> String {
    "https://www.cloudflare.com/cdn-cgi/trace".to_string()
}
fn default_warp_probe_interval() -> u64 {
    60
}

fn de_lenient_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct StringVisitor;

    impl serde::de::Visitor<'_> for StringVisitor {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a string, number or boolean")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<String, E> {
            Ok(value.to_string())
        }

        fn visit_string<E: serde::de::Error>(self, value: String) -> Result<String, E> {
            Ok(value)
        }

        fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<String, E> {
            Ok(value.to_string())
        }

        fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<String, E> {
            Ok(value.to_string())
        }

        fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<String, E> {
            Ok(value.to_string())
        }

        fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<String, E> {
            Ok(value.to_string())
        }
    }

    deserializer.deserialize_any(StringVisitor)
}

#[derive(Clone, Deserialize)]
pub struct WarpConfig {
    /// Enable the embedded userspace WARP tunnel (usque supervisor).
    #[serde(default)]
    pub enabled: bool,
    /// Path or name on PATH of the usque binary.
    #[serde(
        default = "default_warp_binary",
        deserialize_with = "de_lenient_string"
    )]
    pub binary: String,
    /// Loopback SOCKS5 port. 0 picks a free port once at startup.
    #[serde(default)]
    pub port: u16,
    /// Pinned usque identity JSON, or base64 of it. Secret.
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub config: String,
    /// Cloudflare Zero Trust team JWT for registration. Secret.
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub team_token: String,
    /// Directory for the auto-registered identity. Empty = private OS temp dir.
    #[serde(default, deserialize_with = "de_lenient_string")]
    pub state_dir: String,
    /// Transport mode: auto, quic or http2.
    #[serde(
        default = "default_warp_transport",
        deserialize_with = "de_lenient_string"
    )]
    pub transport: String,
    /// Seconds to hold back listening while the first connection comes up.
    #[serde(default = "default_warp_startup_wait")]
    pub startup_wait: u64,
    /// URL probed through the tunnel for health/exit information.
    #[serde(
        default = "default_warp_probe_url",
        deserialize_with = "de_lenient_string"
    )]
    pub probe_url: String,
    /// Seconds between health probes (minimum 1).
    #[serde(default = "default_warp_probe_interval")]
    pub probe_interval: u64,
}

impl Default for WarpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            binary: default_warp_binary(),
            port: 0,
            config: String::new(),
            team_token: String::new(),
            state_dir: String::new(),
            transport: default_warp_transport(),
            startup_wait: default_warp_startup_wait(),
            probe_url: default_warp_probe_url(),
            probe_interval: default_warp_probe_interval(),
        }
    }
}

impl fmt::Debug for WarpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret = |value: &str| if value.is_empty() { "[unset]" } else { "[set]" };
        f.debug_struct("WarpConfig")
            .field("enabled", &self.enabled)
            .field("binary", &self.binary)
            .field("port", &self.port)
            .field("config", &secret(&self.config))
            .field("team_token", &secret(&self.team_token))
            .field("state_dir", &self.state_dir)
            .field("transport", &self.transport)
            .field("startup_wait", &self.startup_wait)
            .field("probe_url", &self.probe_url)
            .field("probe_interval", &self.probe_interval)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Forward config
// ---------------------------------------------------------------------------

fn default_forward_max_request_body_bytes() -> usize {
    50 * 1024 * 1024 // 50 MB — allows NZB/torrent file uploads
}

fn default_forward_max_response_body_bytes() -> usize {
    10 * 1024 * 1024 // 10 MB — API JSON responses
}

fn default_forward_response_body_timeout_secs() -> u64 {
    30
}

#[derive(Debug, Deserialize, Clone)]
pub struct ForwardConfig {
    /// Optional allowlist of hostnames. Empty = allow any host.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Extra denied hostnames (in addition to automatic private-IP guard).
    #[serde(default)]
    pub denied_hosts: Vec<String>,
    /// Maximum incoming request body (upload) size in bytes. Default 50 MB.
    #[serde(default = "default_forward_max_request_body_bytes")]
    pub max_request_body_bytes: usize,
    /// Maximum upstream response body size in bytes. Default 10 MB.
    /// Legacy config key `max_body_bytes` is accepted as an alias.
    #[serde(
        default = "default_forward_max_response_body_bytes",
        alias = "max_body_bytes"
    )]
    pub max_response_body_bytes: usize,
    /// Timeout in seconds for reading the upstream response body. Default 30 s.
    #[serde(default = "default_forward_response_body_timeout_secs")]
    pub response_body_timeout_secs: u64,
    /// MediaFlow's own public IP. When set, substitutes `{mediaflow_ip}` in
    /// forwarded request URLs and bodies so debrid services receive a consistent
    /// `ip=` parameter matching the TCP source IP. Auto-detected at startup if unset.
    #[serde(default)]
    pub public_ip: Option<String>,
}

impl Default for ForwardConfig {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            denied_hosts: Vec::new(),
            max_request_body_bytes: default_forward_max_request_body_bytes(),
            max_response_body_bytes: default_forward_max_response_body_bytes(),
            response_body_timeout_secs: default_forward_response_body_timeout_secs(),
            public_ip: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Root config
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub proxy: ProxyConfig,
    pub auth: AuthConfig,
    #[serde(default)]
    pub hls: HlsConfig,
    #[serde(default)]
    pub mpd: MpdConfig,
    #[serde(default)]
    pub drm: DrmConfig,
    #[serde(default)]
    pub redis: RedisConfig,
    #[serde(default)]
    pub telegram: TelegramConfig,
    #[serde(default)]
    pub acestream: AcestreamConfig,
    #[serde(default)]
    pub transcode: TranscodeConfig,
    #[serde(default)]
    pub epg: EpgConfig,
    #[serde(default)]
    pub extractor: ExtractorConfig,
    #[serde(default)]
    pub forward: ForwardConfig,
    #[serde(default)]
    pub warp: WarpConfig,
    /// Log filter directive (e.g. "debug", "info", "mediaflow_proxy_light=debug,info").
    /// Overrides the RUST_LOG env var when set.
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

fn default_log_level() -> String {
    "info,actix_http::h1=off".to_string()
}

// ---------------------------------------------------------------------------
// Proxy routing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ProxyRoute {
    pub pattern: Regex,
    pub config: ProxyRouteConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteSpecificity {
    /// 0 = bare `*` fallback, 1 = wildcard host, 2 = exact host.
    host_kind: u8,
    /// Number of literal (non-wildcard) host characters.
    host_weight: usize,
    /// Length of the path part, so a path route beats its bare host.
    path_weight: usize,
    /// 0 = `all://`, 1 = scheme-specific (`http://` / `https://`).
    scheme_specific: u8,
}

fn route_specificity(raw: &str) -> RouteSpecificity {
    let (scheme_specific, host_part) = if let Some(rest) = raw.strip_prefix("all://") {
        (0, rest)
    } else if let Some((_, rest)) = raw.split_once("://") {
        (1, rest)
    } else {
        (0, raw)
    };
    let (host_pattern, path) = host_part.split_once('/').unwrap_or((host_part, ""));
    let path_weight = if host_part.contains('/') {
        path.len() + 1
    } else {
        0
    };

    let has_star = host_pattern.contains('*');
    let host_kind = if !has_star {
        2
    } else if host_pattern == "*" {
        0
    } else {
        1
    };
    let host_weight = if has_star {
        host_pattern.chars().filter(|c| *c != '*').count()
    } else {
        host_pattern.chars().count()
    };

    RouteSpecificity {
        host_kind,
        host_weight,
        path_weight,
        scheme_specific,
    }
}

fn compile_route_pattern(raw: &str) -> Result<Regex, regex::Error> {
    let (scheme_regex, rest) = if let Some(rest) = raw.strip_prefix("all://") {
        ("(http|https)://".to_string(), rest)
    } else if let Some((scheme, rest)) = raw.split_once("://") {
        (format!("{}://", regex::escape(scheme)), rest)
    } else {
        (String::new(), raw)
    };

    let has_path = rest.contains('/');
    let mut body = String::new();
    for ch in rest.chars() {
        match ch {
            '*' => body.push_str("[^/]*"),
            _ => body.push_str(&regex::escape(&ch.to_string())),
        }
    }
    let mut pattern = format!("^{}{}", scheme_regex, body);
    // Exact host patterns must not match a longer hostname that merely shares
    // a prefix (e.g. `https://example.com` vs `https://example.com.evil`).
    if !has_path && rest != "*" && !rest.ends_with('*') {
        pattern.push_str("(?:[:/?#]|$)");
    }
    Regex::new(&pattern)
}

#[derive(Debug, Clone)]
pub struct ProxyRouter {
    default_proxy: Option<String>,
    all_proxy: bool,
    routes: Vec<(ProxyRoute, RouteSpecificity, String)>,
}

impl ProxyRouter {
    pub fn new(
        default_proxy: Option<String>,
        all_proxy: bool,
        routes_config: HashMap<String, ProxyRouteConfig>,
    ) -> Self {
        let mut routes = Vec::new();

        for (pattern, config) in routes_config {
            let specificity = route_specificity(&pattern);
            match compile_route_pattern(&pattern) {
                Ok(regex) => routes.push((
                    ProxyRoute {
                        pattern: regex,
                        config,
                    },
                    specificity,
                    pattern,
                )),
                Err(e) => {
                    tracing::error!("Invalid route pattern '{}': {}", pattern, e);
                }
            }
        }

        // Most specific first: exact host, then longer wildcard, then bare `*`.
        // At equal host specificity a scheme-specific pattern beats `all://`.
        // The original pattern is the final tie-break so ordering is total and
        // deterministic regardless of HashMap iteration order.
        routes.sort_by(|a, b| {
            b.1.host_kind
                .cmp(&a.1.host_kind)
                .then_with(|| b.1.host_weight.cmp(&a.1.host_weight))
                .then_with(|| b.1.scheme_specific.cmp(&a.1.scheme_specific))
                .then_with(|| b.1.path_weight.cmp(&a.1.path_weight))
                .then_with(|| a.2.cmp(&b.2))
        });

        Self {
            default_proxy: default_proxy.filter(|p| !p.trim().is_empty()),
            all_proxy,
            routes,
        }
    }

    pub fn from_config(config: &ProxyConfig) -> Self {
        Self::new(
            config.proxy_url.clone(),
            config.all_proxy,
            config.transport_routes.clone(),
        )
    }

    pub fn get_proxy_config(&self, url: &str) -> Option<ProxyRouteConfig> {
        match Url::parse(url) {
            Ok(parsed_url) => {
                let url_str = parsed_url.as_str();

                for (route, _, _) in &self.routes {
                    if route.pattern.is_match(url_str) {
                        let mut config = route.config.clone();
                        if config.proxy
                            && config
                                .proxy_url
                                .as_deref()
                                .map(|u| u.trim().is_empty())
                                .unwrap_or(true)
                        {
                            config.proxy_url = self.default_proxy.clone();
                        }
                        return Some(config);
                    }
                }

                if self.all_proxy {
                    return Some(ProxyRouteConfig {
                        proxy: true,
                        proxy_url: self.default_proxy.clone(),
                        verify_ssl: true,
                    });
                }
            }
            Err(e) => {
                tracing::error!("Failed to parse URL: {}", e);
            }
        }

        None
    }

    pub fn default_proxy(&self) -> &Option<String> {
        &self.default_proxy
    }

    pub fn all_proxy(&self) -> bool {
        self.all_proxy
    }
}

/// Whether `proxy_url` is set but nothing sends traffic through it. Releases
/// before this one used it for everything even with `all_proxy` off.
pub fn proxy_url_is_unused(config: &ProxyConfig) -> bool {
    config
        .proxy_url
        .as_deref()
        .is_some_and(|url| !url.trim().is_empty())
        && !config.all_proxy
        && !config
            .transport_routes
            .values()
            .any(|route| route.proxy && route.proxy_url.as_deref().is_none_or(str::is_empty))
}

/// Validate proxy routing invariants at startup. A route that opts into a
/// proxy must have a proxy URL either on the route itself or as the global
/// default; it must never silently fall back to a direct connection.
pub fn validate_proxy_config(config: &ProxyConfig) -> Result<(), config::ConfigError> {
    let default_present = config
        .proxy_url
        .as_deref()
        .map(|u| !u.trim().is_empty())
        .unwrap_or(false);

    if config.all_proxy && !default_present {
        return Err(config::ConfigError::Message(
            "proxy.all_proxy is true but proxy.proxy_url is not set".to_string(),
        ));
    }

    // `Proxy::all` takes any scheme, and connects directly for unknown ones.
    let usable = |url: &str| {
        let scheme = url::Url::parse(url).map(|u| u.scheme().to_string());
        let known = ["http", "https", "socks4", "socks4a", "socks5", "socks5h"];
        url.trim().is_empty()
            || (scheme.is_ok_and(|s| known.contains(&s.as_str()))
                && reqwest::Proxy::all(url).is_ok())
    };
    if !config.proxy_url.as_deref().map(usable).unwrap_or(true) {
        return Err(config::ConfigError::Message(
            "proxy.proxy_url is not a usable proxy URL".to_string(),
        ));
    }

    let mut patterns: Vec<&String> = config.transport_routes.keys().collect();
    patterns.sort();
    for pattern in patterns {
        let route = &config.transport_routes[pattern];
        let route_url_present = route
            .proxy_url
            .as_deref()
            .map(|u| !u.trim().is_empty())
            .unwrap_or(false);
        if route.proxy && !route.proxy_url.as_deref().map(usable).unwrap_or(true) {
            return Err(config::ConfigError::Message(format!(
                "proxy.transport_routes['{pattern}'] has a proxy_url that is not usable"
            )));
        }
        if route.proxy && !route_url_present && !default_present {
            return Err(config::ConfigError::Message(format!(
                "proxy.transport_routes['{pattern}'] has proxy=true but no proxy_url, \
                 and proxy.proxy_url is not set"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Config loading
// ---------------------------------------------------------------------------

impl Config {
    pub fn from_env() -> Result<Self, config::ConfigError> {
        let mut builder = config::Config::builder()
            // Server
            .set_default("server.host", "127.0.0.1")?
            .set_default("server.port", 8888)?
            .set_default("server.workers", 4)?
            .set_default("server.path", "")?
            // Proxy
            .set_default("proxy.connect_timeout", 30)?
            .set_default("proxy.buffer_size", 262144)?
            .set_default("proxy.follow_redirects", true)?
            .set_default("proxy.all_proxy", false)?
            .set_default("proxy.transport_routes", HashMap::<String, Value>::new())?
            // Auth
            .set_default("auth.api_password", "changeme")?
            // HLS
            .set_default("hls.prebuffer_segments", 5)?
            .set_default("hls.prebuffer_cache_size", 50)?
            .set_default("hls.segment_cache_ttl", 300)?
            .set_default("hls.inactivity_timeout", 60)?
            // MPD
            .set_default("mpd.live_playlist_depth", 8)?
            .set_default("mpd.live_init_cache_ttl", 60)?
            .set_default("mpd.remux_to_ts", false)?
            // DRM
            .set_default("drm.key_cache_ttl", 3600)?
            // Redis
            .set_default("redis.url", "")?
            .set_default("redis.cache_namespace", "")?
            // Telegram
            .set_default("telegram.api_id", 0)?
            .set_default("telegram.api_hash", "")?
            .set_default("telegram.session_string", "")?
            .set_default("telegram.max_connections", 8)?
            // Acestream
            .set_default("acestream.host", "localhost")?
            .set_default("acestream.port", 6878)?
            .set_default("acestream.buffer_size", 4194304)?
            .set_default("acestream.access_token", Option::<String>::None)?
            // Transcode
            .set_default("transcode.enabled", true)?
            .set_default("transcode.prefer_gpu", true)?
            .set_default("transcode.video_bitrate", "4M")?
            .set_default("transcode.audio_bitrate", 192000)?
            // EPG
            .set_default("epg.cache_ttl", 3600)?
            // Extractor
            .set_default("extractor.byparr_timeout", 60)?
            // WARP
            .set_default("warp.enabled", false)?
            .set_default("warp.binary", "usque")?
            .set_default("warp.port", 0)?
            .set_default("warp.config", "")?
            .set_default("warp.team_token", "")?
            .set_default("warp.state_dir", "")?
            .set_default("warp.transport", "auto")?
            .set_default("warp.startup_wait", 20)?
            .set_default("warp.probe_url", "https://www.cloudflare.com/cdn-cgi/trace")?
            .set_default("warp.probe_interval", 60)?;

        if let Ok(config_path) = std::env::var("CONFIG_PATH") {
            let path = Path::new(&config_path);
            if path.exists() {
                builder = builder.add_source(config::File::with_name(&config_path));
            } else {
                warn!("Config file not found at {}", config_path);
            }
        }

        builder = builder.add_source(
            config::Environment::with_prefix("APP")
                .separator("__")
                .try_parsing(true),
        );

        // The environment source uses try_parsing, which turns all-digit values
        // into integers and lower-case true/false into booleans. Every String
        // option must stay a verbatim string, so override them with the raw
        // environment value.
        const RAW_STRING_ENV_KEYS: &[(&str, &str)] = &[
            ("APP__SERVER__HOST", "server.host"),
            ("APP__SERVER__PATH", "server.path"),
            ("APP__AUTH__API_PASSWORD", "auth.api_password"),
            ("APP__PROXY__PROXY_URL", "proxy.proxy_url"),
            ("APP__REDIS__URL", "redis.url"),
            ("APP__REDIS__CACHE_NAMESPACE", "redis.cache_namespace"),
            ("APP__TELEGRAM__API_HASH", "telegram.api_hash"),
            ("APP__TELEGRAM__SESSION_STRING", "telegram.session_string"),
            ("APP__ACESTREAM__HOST", "acestream.host"),
            ("APP__ACESTREAM__ACCESS_TOKEN", "acestream.access_token"),
            ("APP__TRANSCODE__VIDEO_BITRATE", "transcode.video_bitrate"),
            ("APP__EXTRACTOR__BYPARR_URL", "extractor.byparr_url"),
            ("APP__FORWARD__PUBLIC_IP", "forward.public_ip"),
            ("APP__LOG_LEVEL", "log_level"),
            ("APP__WARP__BINARY", "warp.binary"),
            ("APP__WARP__CONFIG", "warp.config"),
            ("APP__WARP__TEAM_TOKEN", "warp.team_token"),
            ("APP__WARP__STATE_DIR", "warp.state_dir"),
            ("APP__WARP__TRANSPORT", "warp.transport"),
            ("APP__WARP__PROBE_URL", "warp.probe_url"),
        ];
        for (env_key, field) in RAW_STRING_ENV_KEYS {
            if let Ok(raw) = std::env::var(env_key) {
                builder = builder.set_override(*field, Value::from(raw))?;
            }
        }

        // Forward host lists accept a comma-separated string or a JSON array.
        for (env_key, field) in [
            ("APP__FORWARD__ALLOWED_HOSTS", "forward.allowed_hosts"),
            ("APP__FORWARD__DENIED_HOSTS", "forward.denied_hosts"),
        ] {
            if let Ok(raw) = std::env::var(env_key) {
                let list = parse_string_list_env(env_key, &raw)?;
                let values: Vec<Value> = list.into_iter().map(Value::from).collect();
                builder = builder.set_override(field, Value::from(values))?;
            }
        }

        // app.json style `APP__SERVER__PORT=$PORT` / `${PORT}` substitution.
        if let Ok(raw_port) = std::env::var("APP__SERVER__PORT") {
            let trimmed = raw_port.trim();
            if trimmed == "$PORT" || trimmed == "${PORT}" {
                let port_value = std::env::var("PORT").map_err(|_| {
                    config::ConfigError::Message(format!(
                        "APP__SERVER__PORT is '{trimmed}' but the PORT environment variable is not set"
                    ))
                })?;
                let port = port_value.trim().parse::<u16>().map_err(|_| {
                    config::ConfigError::Message(format!(
                        "APP__SERVER__PORT is '{trimmed}' but PORT='{port_value}' is not a valid port (0-65535)"
                    ))
                })?;
                builder = builder.set_override("server.port", Value::from(port as i64))?;
            }
        }

        if let Ok(routes_json) = std::env::var("APP__PROXY__TRANSPORT_ROUTES") {
            match serde_json::from_str::<HashMap<String, ProxyRouteConfig>>(&routes_json) {
                Ok(routes) => {
                    let routes_map = routes
                        .into_iter()
                        .map(|(k, v)| {
                            let mut inner_map = Map::new();
                            inner_map.insert("proxy".into(), Value::from(v.proxy));
                            if let Some(url) = v.proxy_url {
                                inner_map.insert("proxy_url".into(), Value::from(url));
                            }
                            inner_map.insert("verify_ssl".into(), Value::from(v.verify_ssl));
                            (k, Value::from(inner_map))
                        })
                        .collect::<Map<String, Value>>();

                    builder =
                        builder.set_override("proxy.transport_routes", Value::from(routes_map))?;
                }
                Err(e) => {
                    return Err(config::ConfigError::Message(format!(
                        "Failed to parse TRANSPORT_ROUTES: {}",
                        e
                    )));
                }
            }
        }

        let config = builder.build()?;
        let mut config: Self = config.try_deserialize()?;
        if config.server.workers == 0 {
            return Err(config::ConfigError::Message(
                "server.workers must be greater than zero".into(),
            ));
        }
        config.server.path = normalize_server_path(&config.server.path)?;
        config.warp.probe_interval = config.warp.probe_interval.max(1);
        // WARP replaces every proxy setting with its own, so there is nothing
        // of the operator's left to validate.
        if !config.warp.enabled {
            validate_proxy_config(&config.proxy)?;
        }
        Ok(config)
    }
}

fn parse_string_list_env(name: &str, raw: &str) -> Result<Vec<String>, config::ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let parsed: Vec<String> = serde_json::from_str(trimmed).map_err(|e| {
            config::ConfigError::Message(format!(
                "{name} must be a comma-separated list or a JSON array of strings: {e}"
            ))
        })?;
        return Ok(parsed
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect());
    }
    Ok(trimmed
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect())
}

/// Resolve the effective tracing filter: an empty or whitespace-only RUST_LOG
/// behaves as if it were unset and falls back to the configured log level.
pub fn resolve_log_filter(rust_log: Option<&str>, fallback: &str) -> String {
    match rust_log {
        Some(value) if !value.trim().is_empty() => value.to_string(),
        _ => fallback.to_string(),
    }
}

/// Whether a configured password is missing/one of the public placeholder
/// values that must never protect a live server.
pub fn is_placeholder_password(password: &str) -> bool {
    matches!(password, "changeme" | "your-password")
}

/// Generate a random alphanumeric startup password.
pub fn generate_random_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
        .collect()
}

/// If the configured password is a placeholder (including the built-in
/// default `changeme`), return a fresh random password to use for this run.
/// An explicitly empty password means no-auth mode and returns `None`.
pub fn startup_password_replacement(configured: &str) -> Option<String> {
    if is_placeholder_password(configured) {
        Some(generate_random_password())
    } else {
        None
    }
}

fn normalize_server_path(path: &str) -> Result<String, config::ConfigError> {
    if path
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || path.contains(['?', '#', '\\'])
    {
        return Err(config::ConfigError::Message(
            "server.path must be empty or a URL path prefix like /mediaflow/prefix".to_string(),
        ));
    }

    let collapsed = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    if collapsed.is_empty() {
        return Ok(String::new());
    }

    let normalized = format!("/{}", collapsed.join("/"));
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::{normalize_server_path, Config, WarpConfig};

    #[test]
    fn normalize_server_path_collapses_repeated_slashes() {
        assert_eq!(
            normalize_server_path("/foo//bar///baz").unwrap(),
            "/foo/bar/baz"
        );
        assert_eq!(normalize_server_path("////").unwrap(), "");
    }

    #[test]
    fn normalize_server_path_rejects_whitespace() {
        assert!(normalize_server_path(" /mediaflow ").is_err());
    }

    #[test]
    fn warp_env_strings_load_verbatim_and_defaults_apply() {
        const CHILD_MARKER: &str = "MEDIAFLOW_CONFIG_WARP_ENV_CHILD";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let exe = std::env::current_exe().unwrap();
            let status = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "--nocapture",
                    "config::tests::warp_env_strings_load_verbatim_and_defaults_apply",
                ])
                .env(CHILD_MARKER, "1")
                .status()
                .unwrap();
            assert!(status.success(), "env child test failed");
            return;
        }
        const KEYS: [&str; 12] = [
            "CONFIG_PATH",
            "APP__WARP__ENABLED",
            "APP__WARP__BINARY",
            "APP__WARP__PORT",
            "APP__WARP__CONFIG",
            "APP__WARP__TEAM_TOKEN",
            "APP__WARP__STATE_DIR",
            "APP__WARP__TRANSPORT",
            "APP__WARP__STARTUP_WAIT",
            "APP__WARP__PROBE_URL",
            "APP__WARP__PROBE_INTERVAL",
            "APP__PROXY__PROXY_URL",
        ];
        let saved: Vec<(&str, Option<String>)> =
            KEYS.iter().map(|k| (*k, std::env::var(k).ok())).collect();
        for key in KEYS {
            std::env::remove_var(key);
        }

        // Defaults
        let cfg = Config::from_env().unwrap();
        assert!(!cfg.warp.enabled);
        assert_eq!(cfg.warp.binary, "usque");
        assert_eq!(cfg.warp.port, 0);
        assert!(cfg.warp.config.is_empty());
        assert!(cfg.warp.team_token.is_empty());
        assert!(cfg.warp.state_dir.is_empty());
        assert_eq!(cfg.warp.transport, "auto");
        assert_eq!(cfg.warp.startup_wait, 20);
        assert_eq!(
            cfg.warp.probe_url,
            "https://www.cloudflare.com/cdn-cgi/trace"
        );
        assert_eq!(cfg.warp.probe_interval, 60);

        // Raw JSON identity and all-digit token must stay strings.
        let raw_json = r#"{"private_key":"12345","endpoint_v4":"162.159.192.1:2408","endpoint_pub_key":"pub","id":"7","access_token":"99999","ipv4":"172.16.0.2","ipv6":"fd01::2"}"#;
        std::env::set_var("APP__WARP__CONFIG", raw_json);
        std::env::set_var("APP__WARP__TEAM_TOKEN", "0012345");
        std::env::set_var("APP__WARP__ENABLED", "true");
        std::env::set_var("APP__WARP__PROBE_INTERVAL", "0");
        let cfg = Config::from_env().unwrap();
        assert!(cfg.warp.enabled);
        assert_eq!(cfg.warp.config, raw_json);
        assert_eq!(cfg.warp.team_token, "0012345");
        assert_eq!(cfg.warp.probe_interval, 1);

        // Purely numeric/padded-looking values remain exact strings.
        std::env::set_var("APP__WARP__CONFIG", "1234");
        std::env::set_var("APP__WARP__TEAM_TOKEN", "0007");
        std::env::set_var("APP__WARP__TRANSPORT", "quic");
        let cfg = Config::from_env().unwrap();
        assert_eq!(cfg.warp.config, "1234");
        assert_eq!(cfg.warp.team_token, "0007");
        assert_eq!(cfg.warp.transport, "quic");

        for (key, value) in saved {
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }

    #[test]
    fn warp_debug_hides_secret_values() {
        let cfg = WarpConfig {
            config: "secret-config".to_string(),
            team_token: "secret-token".to_string(),
            ..WarpConfig::default()
        };
        let formatted = format!("{cfg:?}");
        assert!(!formatted.contains("secret-config"));
        assert!(!formatted.contains("secret-token"));
        assert_eq!(formatted.matches("[set]").count(), 2);
    }
    #[test]
    fn placeholder_passwords_are_replaced_but_explicit_empty_is_no_auth() {
        for placeholder in ["changeme", "your-password"] {
            let generated = super::startup_password_replacement(placeholder)
                .expect("placeholder must be replaced");
            assert_eq!(generated.len(), 32);
            assert!(!super::is_placeholder_password(&generated));
            assert_ne!(
                generated,
                super::startup_password_replacement(placeholder).unwrap()
            );
        }
        assert!(super::startup_password_replacement("").is_none());
        assert!(super::startup_password_replacement("my-own-secret").is_none());
    }

    #[test]
    fn empty_rust_log_uses_fallback() {
        assert_eq!(super::resolve_log_filter(Some(""), "info"), "info");
        assert_eq!(super::resolve_log_filter(Some("   "), "info"), "info");
        assert_eq!(super::resolve_log_filter(None, "info"), "info");
        assert_eq!(super::resolve_log_filter(Some("debug"), "info"), "debug");
    }

    #[test]
    fn transport_routes_most_specific_wins_and_is_deterministic() {
        use super::{ProxyRouteConfig, ProxyRouter};
        use std::collections::HashMap;

        let cfg = |verify_ssl: bool, proxy_url: &str| ProxyRouteConfig {
            proxy: true,
            proxy_url: Some(proxy_url.to_string()),
            verify_ssl,
        };
        let mut routes = HashMap::new();
        routes.insert("all://*.example.com".to_string(), cfg(true, "http://wild"));
        routes.insert(
            "https://*.example.com".to_string(),
            cfg(false, "http://httpswild"),
        );
        routes.insert(
            "https://music.example.com".to_string(),
            cfg(true, "http://exact"),
        );
        routes.insert(
            "all://*.cdn.example.com".to_string(),
            cfg(false, "http://longwild"),
        );
        routes.insert("*".to_string(), cfg(true, "http://fallback"));

        let router = ProxyRouter::new(None, false, routes);
        assert_eq!(
            router
                .get_proxy_config("https://music.example.com/a")
                .unwrap()
                .proxy_url
                .as_deref(),
            Some("http://exact")
        );
        assert_eq!(
            router
                .get_proxy_config("http://music.example.com/a")
                .unwrap()
                .proxy_url
                .as_deref(),
            Some("http://wild")
        );
        assert_eq!(
            router
                .get_proxy_config("https://video.cdn.example.com/a")
                .unwrap()
                .proxy_url
                .as_deref(),
            Some("http://longwild")
        );
        assert_eq!(
            router
                .get_proxy_config("https://video.example.com/a")
                .unwrap()
                .proxy_url
                .as_deref(),
            Some("http://httpswild")
        );
        assert_eq!(
            router
                .get_proxy_config("https://other.test/a")
                .unwrap()
                .proxy_url
                .as_deref(),
            Some("http://fallback")
        );
    }

    #[test]
    fn all_proxy_false_keeps_default_proxy_for_opted_in_routes_only() {
        use super::{ProxyConfig, ProxyRouteConfig, ProxyRouter};
        use std::collections::HashMap;
        let mut routes = HashMap::new();
        routes.insert(
            "all://*.via-default.test".to_string(),
            ProxyRouteConfig {
                proxy: true,
                proxy_url: None,
                verify_ssl: true,
            },
        );
        routes.insert(
            "all://direct.test".to_string(),
            ProxyRouteConfig {
                proxy: false,
                proxy_url: None,
                verify_ssl: true,
            },
        );
        let router = ProxyRouter::new(Some("http://proxy.test:8080".to_string()), false, routes);
        assert!(router.get_proxy_config("https://ordinary.test/x").is_none());
        let via = router
            .get_proxy_config("https://cdn.via-default.test/x")
            .unwrap();
        assert!(via.proxy);
        assert_eq!(via.proxy_url.as_deref(), Some("http://proxy.test:8080"));
        let direct = router.get_proxy_config("https://direct.test/x").unwrap();
        assert!(!direct.proxy);
        assert_eq!(direct.proxy_url, None);

        // But Config::from_env validates routes that opt in with no URL.
        let bad = ProxyConfig {
            connect_timeout: 30,
            buffer_size: 1,
            follow_redirects: true,
            proxy_url: None,
            all_proxy: false,
            transport_routes: {
                let mut m = std::collections::HashMap::new();
                m.insert(
                    "all://broken.test".to_string(),
                    ProxyRouteConfig {
                        proxy: true,
                        proxy_url: None,
                        verify_ssl: true,
                    },
                );
                m
            },
            request_timeout_factor: 8,
            max_concurrent_per_host: 10,
            pool_idle_timeout: 90,
            pool_max_idle_per_host: 100,
            body_read_timeout: 60,
        };
        let mut set = bad.clone();
        set.proxy_url = Some("http://proxy.test:8080".to_string());
        assert!(!super::proxy_url_is_unused(&set), "a route uses it");
        set.transport_routes.clear();
        assert!(super::proxy_url_is_unused(&set));
        set.all_proxy = true;
        assert!(!super::proxy_url_is_unused(&set));

        let err = super::validate_proxy_config(&bad)
            .expect_err("broken route must be rejected")
            .to_string();
        assert!(err.contains("all://broken.test"), "{err}");
    }

    #[test]
    fn env_strings_are_verbatim_lists_parse_and_port_substitutes() {
        const CHILD_MARKER: &str = "MEDIAFLOW_CONFIG_ENV_A6_CHILD";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let exe = std::env::current_exe().unwrap();
            let status = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "--nocapture",
                    "config::tests::env_strings_are_verbatim_lists_parse_and_port_substitutes",
                ])
                .env(CHILD_MARKER, "1")
                .status()
                .unwrap();
            assert!(status.success(), "env child test failed");
            return;
        }
        for (k, _) in std::env::vars() {
            if k.starts_with("APP__") || k == "CONFIG_PATH" || k == "PORT" {
                std::env::remove_var(k);
            }
        }
        std::env::set_var("APP__AUTH__API_PASSWORD", "00123");
        std::env::set_var("APP__ACESTREAM__HOST", "true");
        std::env::set_var("APP__EXTRACTOR__BYPARR_URL", "true");
        std::env::set_var("APP__FORWARD__ALLOWED_HOSTS", "a.test, b.test");
        std::env::set_var("APP__SERVER__PORT", "${PORT}");
        std::env::set_var("PORT", "9123");

        let cfg = Config::from_env().unwrap();
        assert_eq!(cfg.auth.api_password, "00123");
        assert_eq!(cfg.acestream.host, "true");
        assert_eq!(cfg.extractor.byparr_url.as_deref(), Some("true"));
        assert_eq!(cfg.forward.allowed_hosts, vec!["a.test", "b.test"]);
        assert_eq!(cfg.server.port, 9123);

        std::env::set_var("APP__FORWARD__ALLOWED_HOSTS", r#"["x.test","y.test"]"#);
        std::env::set_var("APP__SERVER__PORT", "$PORT");
        std::env::set_var("PORT", "9124");
        let cfg = Config::from_env().unwrap();
        assert_eq!(cfg.forward.allowed_hosts, vec!["x.test", "y.test"]);
        assert_eq!(cfg.server.port, 9124);

        // WARP supplies the proxy for every route, so a route without one of
        // its own is only an error when WARP is off.
        std::env::set_var(
            "APP__PROXY__TRANSPORT_ROUTES",
            r#"{"all://a.test":{"proxy":true}}"#,
        );
        assert!(Config::from_env().is_err());
        std::env::set_var("APP__WARP__ENABLED", "true");
        Config::from_env().unwrap();
        std::env::remove_var("APP__WARP__ENABLED");
        std::env::remove_var("APP__PROXY__TRANSPORT_ROUTES");

        // Explicit empty password is preserved as no-auth marker.
        std::env::set_var("APP__AUTH__API_PASSWORD", "");
        let cfg = Config::from_env().unwrap();
        assert_eq!(cfg.auth.api_password, "");

        // Missing or invalid PORT is a clear startup error.
        std::env::remove_var("PORT");
        let err = Config::from_env().unwrap_err().to_string();
        assert!(err.contains("PORT"), "{err}");
        std::env::set_var("PORT", "not-a-port");
        let err = Config::from_env().unwrap_err().to_string();
        assert!(err.contains("not a valid port"), "{err}");
    }

    #[test]
    fn transport_route_with_a_path_beats_the_bare_host() {
        use super::{ProxyRouteConfig, ProxyRouter};
        let route = |verify_ssl| ProxyRouteConfig {
            proxy: false,
            proxy_url: None,
            verify_ssl,
        };
        let routes = std::collections::HashMap::from([
            ("all://example.com".to_string(), route(true)),
            ("all://example.com/live".to_string(), route(false)),
        ]);
        let router = ProxyRouter::new(None, false, routes);
        let get = |url| router.get_proxy_config(url).unwrap().verify_ssl;
        assert!(!get("https://example.com/live/1.ts"));
        assert!(get("https://example.com/vod/1.ts"));
    }

    #[test]
    fn unusable_proxy_urls_are_startup_errors() {
        let mut proxy = super::ProxyConfig {
            connect_timeout: 30,
            buffer_size: 1,
            follow_redirects: true,
            proxy_url: Some("not a proxy url".to_string()),
            all_proxy: true,
            transport_routes: Default::default(),
            request_timeout_factor: 8,
            max_concurrent_per_host: 10,
            pool_idle_timeout: 90,
            pool_max_idle_per_host: 100,
            body_read_timeout: 60,
        };
        assert!(super::validate_proxy_config(&proxy).is_err());
        proxy.proxy_url = Some("socks5h://127.0.0.1:1080".to_string());
        assert!(super::validate_proxy_config(&proxy).is_ok());
        proxy.transport_routes.insert(
            "all://a.test".to_string(),
            super::ProxyRouteConfig {
                proxy: true,
                proxy_url: Some("not a proxy url".to_string()),
                verify_ssl: true,
            },
        );
        let error = super::validate_proxy_config(&proxy)
            .unwrap_err()
            .to_string();
        assert!(error.contains("all://a.test"), "{error}");
    }
}
