//! Cloudflare WARP supervision and egress enforcement.
//!
//! When enabled, the process supervises a `usque` userspace WARP client that
//! exposes a loopback SOCKS5 proxy, and routes all outbound HTTP(S) traffic
//! through it. If the tunnel is down, outbound requests fail closed.

mod gate;
pub mod supervisor;

use crate::config::{Config, WarpConfig};
use actix_web::HttpResponse;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::watch;

pub const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
pub const TRACE_IP_URL: &str = "https://1.1.1.1/cdn-cgi/trace";

// ---------------------------------------------------------------------------
// Shared process-wide state
// ---------------------------------------------------------------------------

static WARP_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Port of the egress gate, the only proxy the application ever sees.
static GATE_PORT: AtomicU16 = AtomicU16::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum WarpState {
    #[default]
    Disabled,
    Registering,
    Connecting,
    Connected,
    Reconnecting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpStatus {
    pub enabled: bool,
    pub state: WarpState,
    pub transport: Option<String>,
    pub exit_ip: Option<String>,
    pub colo: Option<String>,
    pub connected_since: Option<u64>,
    pub restarts: u64,
    pub last_error: Option<String>,
}

impl Default for WarpStatus {
    fn default() -> Self {
        Self {
            enabled: false,
            state: WarpState::Disabled,
            transport: None,
            exit_ip: None,
            colo: None,
            connected_since: None,
            restarts: 0,
            last_error: None,
        }
    }
}

static STATUS_TX: LazyLock<watch::Sender<WarpStatus>> =
    LazyLock::new(|| watch::channel(WarpStatus::default()).0);

pub fn subscribe_status() -> watch::Receiver<WarpStatus> {
    STATUS_TX.subscribe()
}

pub fn current_status() -> WarpStatus {
    STATUS_TX.borrow().clone()
}

pub fn update_status<F: FnOnce(&mut WarpStatus)>(f: F) {
    STATUS_TX.send_modify(f);
}

pub fn is_enabled() -> bool {
    WARP_ACTIVE.load(Ordering::Acquire)
}

pub fn current_port() -> Option<u16> {
    if !is_enabled() {
        return None;
    }
    let port = GATE_PORT.load(Ordering::Acquire);
    (port != 0).then_some(port)
}

/// SOCKS URL suitable for grammers (socks5 scheme, loopback IP).
pub fn telegram_proxy_url() -> Option<String> {
    current_port().map(|port| format!("socks5://127.0.0.1:{port}"))
}

/// Effective public IP for forwarded requests. A configured value wins; when
/// WARP is enabled and no IP is configured, use the live WARP exit IP.
pub fn effective_public_ip(configured: &Option<String>) -> Option<String> {
    if let Some(value) = configured {
        if !value.is_empty() {
            return Some(value.clone());
        }
    }
    if is_enabled() {
        return current_exit_ip();
    }
    configured.clone()
}

pub fn current_exit_ip() -> Option<String> {
    if !is_enabled() {
        return None;
    }
    current_status().exit_ip
}

pub async fn status_handler() -> HttpResponse {
    HttpResponse::Ok().json(current_status())
}

/// Pick a free loopback port once for the process lifetime, never the server's
/// own listening port.
pub(crate) fn allocate_free_port(exclude: u16) -> Result<u16, String> {
    let mut last_error: Option<String> = None;
    for _ in 0..32 {
        match std::net::TcpListener::bind(("127.0.0.1", 0)) {
            Ok(listener) => match listener.local_addr() {
                Ok(addr) => {
                    let port = addr.port();
                    drop(listener);
                    if port != 0 && port != exclude {
                        return Ok(port);
                    }
                }
                Err(e) => last_error = Some(e.to_string()),
            },
            Err(e) => last_error = Some(e.to_string()),
        }
    }
    Err(match last_error {
        Some(e) => format!("failed to allocate a free loopback port for WARP: {e}"),
        None => "failed to allocate a free loopback port for WARP".to_string(),
    })
}

/// Enforce WARP egress routing on config, environment and per-route settings.
/// No-op when WARP is disabled. Returns an error only for fatal startup issues.
pub fn try_apply_egress(cfg: &mut Config) -> Result<(), String> {
    if !cfg.warp.enabled {
        WARP_ACTIVE.store(false, Ordering::Release);
        GATE_PORT.store(0, Ordering::Release);
        update_status(|s| *s = WarpStatus::default());
        return Ok(());
    }

    validate_warp_port(&cfg.warp, cfg.server.port)?;
    // Bound before usque's port is picked, so the two can never collide.
    let listener = gate::bind(&[cfg.server.port, cfg.warp.port])?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("failed to bind the WARP egress gate: {e}"))?
        .port();
    if cfg.warp.port == 0 {
        cfg.warp.port = allocate_free_port(cfg.server.port)?;
    }
    gate::serve(listener, cfg.warp.port, subscribe_status())?;
    GATE_PORT.store(port, Ordering::Release);
    WARP_ACTIVE.store(true, Ordering::Release);
    let url = format!("socks5h://127.0.0.1:{port}");

    let mut overridden = false;
    if let Some(existing) = cfg.proxy.proxy_url.as_deref() {
        if !existing.is_empty() && existing != url {
            overridden = true;
        }
    }
    for route in cfg.proxy.transport_routes.values() {
        if let Some(existing) = route.proxy_url.as_deref() {
            if !existing.is_empty() && existing != url {
                overridden = true;
            }
        }
    }
    for key in [
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
    ] {
        if let Ok(existing) = std::env::var(key) {
            if !existing.is_empty() && existing != url {
                overridden = true;
            }
        }
    }

    for key in [
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
    ] {
        std::env::set_var(key, &url);
    }
    for key in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
        std::env::remove_var(key);
    }

    cfg.proxy.proxy_url = Some(url.clone());
    cfg.proxy.all_proxy = true;
    for route in cfg.proxy.transport_routes.values_mut() {
        route.proxy = true;
        route.proxy_url = Some(url.clone());
    }

    if overridden {
        tracing::warn!(
            "WARP is enabled: overriding configured proxy settings so all outbound traffic uses the WARP SOCKS5 proxy"
        );
    }

    update_status(|s| {
        *s = WarpStatus {
            enabled: true,
            state: WarpState::Registering,
            ..WarpStatus::default()
        };
    });
    Ok(())
}

/// Backwards-compatible infallible wrapper; the binary calls `try_apply_egress`
/// so startup failures are reported fatally.
pub fn apply_egress(cfg: &mut Config) {
    if let Err(e) = try_apply_egress(cfg) {
        tracing::error!("WARP egress setup failed: {e}");
    }
}

// ---------------------------------------------------------------------------
// Startup validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PreparedWarp {
    pub transport: TransportMode,
    pub pinned_identity: Option<String>,
}

pub fn prepare_config(warp: &WarpConfig) -> Result<PreparedWarp, String> {
    if !warp.enabled {
        return Ok(PreparedWarp {
            transport: TransportMode::Auto,
            pinned_identity: None,
        });
    }
    let transport = TransportMode::parse(&warp.transport)
        .map_err(|e| format!("invalid WARP transport: {e}"))?;
    resolve_binary(&warp.binary).map_err(|e| format!("WARP binary '{}': {e}", warp.binary))?;
    let pinned_identity = if !warp.config.trim().is_empty() {
        Some(
            decode_identity(&warp.config)
                .map_err(|e| format!("invalid WARP pinned identity: {e}"))?,
        )
    } else {
        None
    };
    Ok(PreparedWarp {
        transport,
        pinned_identity,
    })
}

pub fn validate_config(warp: &WarpConfig) -> Result<(), String> {
    prepare_config(warp).map(|_| ())
}

/// Pure password policy check for WARP mode.
pub fn validate_api_password(password: &str) -> Result<(), String> {
    let trimmed = password.trim();
    if trimmed.is_empty() || trimmed == "changeme" || trimmed == "your-password" {
        return Err(
            "WARP mode needs APP__AUTH__API_PASSWORD set to a secret of your own: an open proxy \
             on a shared WARP address gets abused and blocked"
                .to_string(),
        );
    }
    Ok(())
}

/// Pure configured-port conflict check for WARP mode.
pub fn validate_warp_port(warp: &WarpConfig, server_port: u16) -> Result<(), String> {
    if warp.enabled && warp.port != 0 && warp.port == server_port {
        return Err(format!(
            "warp.port ({}) must differ from server.port ({server_port})",
            warp.port
        ));
    }
    Ok(())
}

pub fn resolve_binary(binary: &str) -> Result<PathBuf, String> {
    if binary.is_empty() {
        return Err("binary path is empty".to_string());
    }
    let check = |path: &Path| -> Result<(), String> {
        let meta = std::fs::metadata(path).map_err(|_| "not found".to_string())?;
        if !meta.is_file() {
            return Err("not a regular file".to_string());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                return Err("not executable".to_string());
            }
        }
        Ok(())
    };

    let direct = Path::new(binary);
    if direct.components().count() > 1 || direct.is_absolute() {
        check(direct)?;
        return Ok(direct.to_path_buf());
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(binary);
            if std::fs::metadata(&candidate)
                .map(|m| m.is_file())
                .unwrap_or(false)
            {
                check(&candidate)?;
                return Ok(candidate);
            }
        }
    }
    Err("not found on PATH".to_string())
}

// ---------------------------------------------------------------------------
// Trace parsing and probing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TraceInfo {
    pub warp: Option<String>,
    pub ip: Option<String>,
    pub colo: Option<String>,
}

impl TraceInfo {
    pub fn warp_on(&self) -> bool {
        matches!(self.warp.as_deref(), Some("on") | Some("plus"))
    }

    pub fn exit_ip(&self) -> Option<String> {
        self.ip
            .as_deref()
            .map(str::trim)
            .filter(|ip| !ip.is_empty())
            .map(str::to_string)
    }
}

pub fn parse_trace(body: &str) -> TraceInfo {
    let mut info = TraceInfo::default();
    for line in body.lines() {
        let line = line.trim_end_matches('\r').trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "warp" => info.warp = Some(value.to_string()),
            "ip" => info.ip = Some(value.to_string()),
            "colo" => info.colo = Some(value.to_string()),
            _ => {}
        }
    }
    info
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeFailure {
    WarpOff(String),
    Other(String),
}

impl ProbeFailure {
    pub fn is_warp_off(&self) -> bool {
        matches!(self, ProbeFailure::WarpOff(_))
    }

    pub fn message(&self) -> &str {
        match self {
            ProbeFailure::WarpOff(msg) | ProbeFailure::Other(msg) => msg,
        }
    }
}

impl fmt::Display for ProbeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

pub async fn probe_once_detailed(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> Result<TraceInfo, ProbeFailure> {
    let request = async {
        let response = client
            .get(url)
            .send()
            .await
            .map_err(|e| ProbeFailure::Other(format!("probe request failed: {e}")))?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(ProbeFailure::Other(format!(
                "probe returned HTTP {}",
                response.status()
            )));
        }
        let body = response
            .text()
            .await
            .map_err(|e| ProbeFailure::Other(format!("probe body read failed: {e}")))?;
        let info = parse_trace(&body);
        if !info.warp_on() {
            let msg = format!(
                "probe response is not through WARP (warp={})",
                info.warp.as_deref().unwrap_or("missing")
            );
            return Err(if info.warp.as_deref() == Some("off") {
                ProbeFailure::WarpOff(msg)
            } else {
                ProbeFailure::Other(msg)
            });
        }
        Ok(info)
    };

    match tokio::time::timeout(timeout, request).await {
        Ok(result) => result,
        Err(_) => Err(ProbeFailure::Other("probe timed out".to_string())),
    }
}

pub async fn probe_once(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> Result<TraceInfo, String> {
    probe_once_detailed(client, url, timeout)
        .await
        .map_err(|e| e.message().to_string())
}

/// Probe `probe_url`; when it fails for any reason other than an explicit
/// `warp=off`, retry the 1.1.1.1 trace before counting the failure.
pub async fn probe_with_second_opinion(
    client: &reqwest::Client,
    probe_url: &str,
    fallback_url: &str,
    timeout: Duration,
) -> Result<TraceInfo, ProbeFailure> {
    match probe_once_detailed(client, probe_url, timeout).await {
        Ok(info) => Ok(info),
        Err(ProbeFailure::WarpOff(msg)) => Err(ProbeFailure::WarpOff(msg)),
        Err(ProbeFailure::Other(first)) => {
            match probe_once_detailed(client, fallback_url, timeout).await {
                Ok(info) => Ok(info),
                Err(second) => Err(ProbeFailure::Other(format!(
                    "{first}; second opinion failed: {}",
                    second.message()
                ))),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Status helpers for connected/probe transitions
// ---------------------------------------------------------------------------

/// Build the status published immediately after a successful connect, using
/// the probe's own IP before the IPv4 lookup refines it.
pub fn connection_status(
    transport: &str,
    probe: &TraceInfo,
    connected_since: u64,
    restarts: u64,
) -> WarpStatus {
    WarpStatus {
        enabled: true,
        state: WarpState::Connected,
        transport: Some(transport.to_string()),
        exit_ip: probe.exit_ip(),
        colo: probe.colo.clone(),
        connected_since: Some(connected_since),
        restarts,
        last_error: None,
    }
}

pub fn probe_changed(previous: &TraceInfo, current: &TraceInfo) -> bool {
    previous.ip != current.ip || previous.colo != current.colo
}

pub fn update_colo_from_probe(status: &mut WarpStatus, probe: &TraceInfo) {
    status.colo = probe.colo.clone();
}

// ---------------------------------------------------------------------------
// Identity decoding / validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WarpIdentity {
    pub private_key: String,
    pub endpoint_v4: String,
    pub endpoint_pub_key: String,
    pub id: String,
    pub access_token: String,
    pub ipv4: String,
    pub ipv6: String,
}

impl WarpIdentity {
    pub fn secret_values(&self) -> Vec<String> {
        let mut secrets = Vec::new();
        for value in [&self.private_key, &self.access_token] {
            if !value.is_empty() {
                secrets.push(value.clone());
            }
        }
        secrets
    }
}

pub fn parse_identity_json(text: &str) -> Result<WarpIdentity, String> {
    let identity: WarpIdentity =
        serde_json::from_str(text).map_err(|e| format!("invalid usque identity JSON: {e}"))?;
    let fields = [
        ("private_key", &identity.private_key),
        ("endpoint_v4", &identity.endpoint_v4),
        ("endpoint_pub_key", &identity.endpoint_pub_key),
        ("id", &identity.id),
        ("access_token", &identity.access_token),
        ("ipv4", &identity.ipv4),
        ("ipv6", &identity.ipv6),
    ];
    for (name, value) in fields {
        if value.trim().is_empty() {
            return Err(format!("usque identity has empty field '{name}'"));
        }
    }
    Ok(identity)
}

/// Decode a pinned identity from raw JSON or base64 (standard/url-safe,
/// padded/unpadded, whitespace tolerated). Returns the validated JSON text.
pub fn decode_identity(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("identity is empty".to_string());
    }

    if trimmed.starts_with('{') {
        parse_identity_json(trimmed)?;
        return Ok(trimmed.to_string());
    }

    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let mut decoded_bytes: Option<Vec<u8>> = None;
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&compact) {
            decoded_bytes = Some(bytes);
            break;
        }
    }
    let bytes = decoded_bytes.ok_or_else(|| "identity is neither JSON nor base64".to_string())?;
    let text = String::from_utf8(bytes).map_err(|_| "base64 identity is not UTF-8".to_string())?;
    let trimmed_decoded = text.trim();
    parse_identity_json(trimmed_decoded)?;
    Ok(trimmed_decoded.to_string())
}

pub fn redact_secrets(text: &str, secrets: &[String]) -> String {
    let mut ordered: Vec<&String> = secrets.iter().filter(|s| !s.is_empty()).collect();
    ordered.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut out = text.to_string();
    for secret in ordered {
        if out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), "[redacted]");
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Transport selection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Quic,
    Http2,
    QuicV6,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Quic => "quic",
            Transport::Http2 => "http2",
            Transport::QuicV6 => "quic-ipv6",
        }
    }

    pub fn socks_args(self) -> &'static [&'static str] {
        match self {
            Transport::Quic => &[],
            Transport::Http2 => &["--http2"],
            Transport::QuicV6 => &["-6"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    Auto,
    Quic,
    Http2,
}

impl TransportMode {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(TransportMode::Auto),
            "quic" => Ok(TransportMode::Quic),
            "http2" => Ok(TransportMode::Http2),
            other => Err(format!(
                "unknown WARP transport '{other}' (expected auto, quic or http2)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TransportMode::Auto => "auto",
            TransportMode::Quic => "quic",
            TransportMode::Http2 => "http2",
        }
    }
}

/// Auto order is quic, http2, quic-over-IPv6, rotating so the last transport
/// that worked is tried first after a loss.
pub fn transport_order(mode: TransportMode, last_good: Option<Transport>) -> Vec<Transport> {
    match mode {
        TransportMode::Quic => vec![Transport::Quic],
        TransportMode::Http2 => vec![Transport::Http2],
        TransportMode::Auto => {
            let base = [Transport::Quic, Transport::Http2, Transport::QuicV6];
            match last_good.and_then(|t| base.iter().position(|b| *b == t)) {
                Some(index) => {
                    let mut order = Vec::with_capacity(base.len());
                    order.extend_from_slice(&base[index..]);
                    order.extend_from_slice(&base[..index]);
                    order
                }
                None => base.to_vec(),
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransportSelector {
    mode: TransportMode,
    last_good: Option<Transport>,
    index: usize,
    short_loss_streak: u32,
}

impl TransportSelector {
    pub fn new(mode: TransportMode) -> Self {
        Self {
            mode,
            last_good: None,
            index: 0,
            short_loss_streak: 0,
        }
    }

    pub fn next_transport(&mut self) -> Transport {
        let order = transport_order(self.mode, self.last_good);
        let transport = order[self.index % order.len()];
        self.index = self.index.wrapping_add(1);
        transport
    }

    pub fn mark_success(&mut self, transport: Transport) {
        self.last_good = Some(transport);
        self.index = 0;
    }

    /// Record how long the last connection lived. In auto mode, two consecutive
    /// short-lived (<120 s) connections steer the next attempt to the transport
    /// following the last good one; a connection lasting >=120 s clears the count.
    pub fn note_connection_ended(&mut self, lived: Duration) {
        if self.mode != TransportMode::Auto || self.last_good.is_none() {
            self.index = 0;
            return;
        }
        if lived >= Duration::from_secs(120) {
            self.short_loss_streak = 0;
            self.index = 0;
            return;
        }
        self.short_loss_streak = self.short_loss_streak.saturating_add(1);
        self.index = usize::from(self.short_loss_streak >= 2);
    }

    pub fn last_good(&self) -> Option<Transport> {
        self.last_good
    }
}

// ---------------------------------------------------------------------------
// Backoff with +/-20% jitter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Backoff {
    base_ms: u64,
    max_ms: u64,
    next_ms: u64,
}

impl Backoff {
    pub fn new(base: Duration, max: Duration) -> Self {
        let base_ms = base.as_millis().max(1) as u64;
        let max_ms = max.as_millis().max(base_ms as u128) as u64;
        Self {
            base_ms,
            max_ms,
            next_ms: base_ms,
        }
    }

    pub fn tunnel() -> Self {
        Self::new(Duration::from_secs(1), Duration::from_secs(60))
    }

    pub fn registration() -> Self {
        Self::new(Duration::from_secs(2), Duration::from_secs(300))
    }

    pub fn registration_rate_limited() -> Self {
        Self::new(
            Duration::from_secs(15 * 60),
            Duration::from_secs(6 * 60 * 60),
        )
    }

    pub fn reset(&mut self) {
        self.next_ms = self.base_ms;
    }

    pub fn next_delay(&mut self) -> Duration {
        self.next_delay_with(rand_unit())
    }

    /// `rand01` is in [0.0, 1.0]; deterministic entry point for tests.
    pub fn next_delay_with(&mut self, rand01: f64) -> Duration {
        let unit = if rand01.is_nan() {
            0.5
        } else {
            rand01.clamp(0.0, 1.0)
        };
        let factor = 0.8 + 0.4 * unit;
        let current = self.next_ms;
        self.next_ms = self.next_ms.saturating_mul(2).min(self.max_ms);
        let ms = ((current as f64) * factor).round().max(1.0) as u64;
        Duration::from_millis(ms)
    }
}

fn rand_unit() -> f64 {
    use rand::Rng as _;
    rand::rng().random::<f64>()
}

// ---------------------------------------------------------------------------
// Filesystem helpers
// ---------------------------------------------------------------------------

pub fn state_dir_path(warp: &WarpConfig) -> PathBuf {
    if warp.state_dir.is_empty() {
        std::env::temp_dir().join("mediaflow-proxy-light-warp")
    } else {
        PathBuf::from(&warp.state_dir)
    }
}

pub fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "state_dir is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn write_private_file(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    static COUNTER: AtomicU16 = AtomicU16::new(0);
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    let tmp = parent.join(format!(
        ".warp-tmp-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

pub(crate) fn set_file_private_mode(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDirResolution {
    pub dir: PathBuf,
    pub used_fallback: bool,
}

fn create_fresh_private_dir(temp_root: &Path) -> std::io::Result<PathBuf> {
    use rand::Rng as _;
    let mut last_error: Option<std::io::Error> = None;
    for _ in 0..16 {
        let suffix = rand::rng().random::<u64>();
        let path = temp_root.join(format!("mediaflow-proxy-warp-{suffix:016x}"));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&path) {
            Ok(()) => {
                ensure_private_dir(&path)?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(e);
            }
            Err(e) => {
                last_error = Some(e);
                break;
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not create a fresh temporary state directory",
        )
    }))
}

/// Resolve a usable private state directory: configured (or default temp
/// location) first, then a fresh exclusively-created 0700 directory under
/// `temp_root`.
pub fn resolve_state_dir_once(
    configured: &str,
    temp_root: &Path,
) -> Result<StateDirResolution, String> {
    let primary = if configured.is_empty() {
        temp_root.join("mediaflow-proxy-light-warp")
    } else {
        PathBuf::from(configured)
    };
    match ensure_private_dir(&primary) {
        Ok(()) => Ok(StateDirResolution {
            dir: primary,
            used_fallback: false,
        }),
        Err(primary_err) => match create_fresh_private_dir(temp_root) {
            Ok(dir) => Ok(StateDirResolution {
                dir,
                used_fallback: true,
            }),
            Err(fallback_err) => Err(format!(
                "state directory '{}' unusable ({primary_err}); temporary fallback failed ({fallback_err})",
                primary.display()
            )),
        },
    }
}

pub const LAST_REGISTRATION_FILE: &str = "last_registration";
pub const REGISTRATION_REPLACEMENT_INTERVAL_SECS: u64 = 24 * 60 * 60;

pub fn read_last_registration_secs(dir: &Path) -> Option<u64> {
    let raw = std::fs::read_to_string(dir.join(LAST_REGISTRATION_FILE)).ok()?;
    raw.trim().parse::<u64>().ok()
}

/// Replacement is allowed only when the stored timestamp is at least 24 h old.
/// Missing, unreadable, invalid, or future timestamps count as "just registered".
pub fn replacement_registration_allowed(dir: &Path, now_unix: u64) -> bool {
    matches!(
        read_last_registration_secs(dir),
        Some(timestamp)
            if timestamp <= now_unix
                && now_unix.saturating_sub(timestamp) >= REGISTRATION_REPLACEMENT_INTERVAL_SECS
    )
}

pub fn write_last_registration(dir: &Path, now_unix: u64) -> std::io::Result<()> {
    write_private_file(&dir.join(LAST_REGISTRATION_FILE), &format!("{now_unix}\n"))
}

pub fn register_output_is_rate_limited(output: &str) -> bool {
    output
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| token == "429" || token == "403")
}

/// Fetch the IPv4 exit IP from 1.1.1.1 through the tunnel, if possible.
pub async fn fetch_trace_ip(client: &reqwest::Client) -> Option<String> {
    let request = async {
        let response = client.get(TRACE_IP_URL).send().await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        let body = response.text().await.ok()?;
        let info = parse_trace(&body);
        let ip = info.ip?;
        ip.parse::<Ipv4Addr>().ok().map(|_| ip)
    };
    tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .ok()
        .flatten()
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const GOOD_IDENTITY: &str = r#"{
      "private_key": "priv-secret-value",
      "endpoint_v4": "162.159.192.1:2408",
      "endpoint_pub_key": "pub-key",
      "id": "identity-id",
      "access_token": "access-secret-value",
      "ipv4": "172.16.0.2",
      "ipv6": "fd01::2"
    }"#;

    #[test]
    fn trace_parsing_on_plus_off_junk_crlf() {
        let on = parse_trace("ip=1.2.3.4\ncolo=SJC\nwarp=on\n");
        assert!(on.warp_on());
        assert_eq!(on.ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(on.colo.as_deref(), Some("SJC"));

        let plus = parse_trace("warp=plus\r\nip=5.6.7.8\r\ncolo=LAX\r\n");
        assert!(plus.warp_on());
        assert_eq!(plus.ip.as_deref(), Some("5.6.7.8"));
        assert_eq!(plus.colo.as_deref(), Some("LAX"));

        let off = parse_trace("warp=off\nip=9.9.9.9\n");
        assert!(!off.warp_on());

        let junk = parse_trace("not a trace line\n=value\nkey=\r\nwarp\n");
        assert!(!junk.warp_on());
        assert!(junk.ip.is_none());
    }

    #[test]
    fn identity_decode_raw_and_base64_variants() {
        let raw = decode_identity(GOOD_IDENTITY).unwrap();
        assert!(raw.contains("priv-secret-value"));

        let standard = STANDARD.encode(GOOD_IDENTITY.as_bytes());
        assert_eq!(decode_identity(&standard).unwrap(), GOOD_IDENTITY.trim());

        let standard_nopad = STANDARD_NO_PAD.encode(GOOD_IDENTITY.as_bytes());
        assert_eq!(
            decode_identity(&standard_nopad).unwrap(),
            GOOD_IDENTITY.trim()
        );

        let url_safe = URL_SAFE.encode(GOOD_IDENTITY.as_bytes());
        assert_eq!(decode_identity(&url_safe).unwrap(), GOOD_IDENTITY.trim());

        let url_safe_nopad = URL_SAFE_NO_PAD.encode(GOOD_IDENTITY.as_bytes());
        assert_eq!(
            decode_identity(&url_safe_nopad).unwrap(),
            GOOD_IDENTITY.trim()
        );

        let with_ws = format!(
            "  {}  \n",
            url_safe_nopad
                .as_bytes()
                .chunks(8)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join(" \n")
        );
        assert_eq!(decode_identity(&with_ws).unwrap(), GOOD_IDENTITY.trim());
    }

    #[test]
    fn identity_decode_rejects_missing_field_and_garbage() {
        let missing = r#"{"private_key":"x","endpoint_v4":"y","endpoint_pub_key":"z","id":"i","access_token":"a","ipv4":"1.1.1.1"}"#;
        assert!(decode_identity(missing).is_err());
        let empty = GOOD_IDENTITY.replace("access-secret-value", "");
        assert!(decode_identity(&empty).is_err());
        assert!(decode_identity("not base64 or json !!!").is_err());
        assert!(decode_identity("").is_err());
    }

    #[test]
    fn transport_order_and_last_good_first() {
        assert_eq!(
            transport_order(TransportMode::Auto, None),
            vec![Transport::Quic, Transport::Http2, Transport::QuicV6]
        );
        assert_eq!(
            transport_order(TransportMode::Auto, Some(Transport::Http2)),
            vec![Transport::Http2, Transport::QuicV6, Transport::Quic]
        );
        assert_eq!(
            transport_order(TransportMode::Auto, Some(Transport::QuicV6)),
            vec![Transport::QuicV6, Transport::Quic, Transport::Http2]
        );
        assert_eq!(
            transport_order(TransportMode::Quic, Some(Transport::Http2)),
            vec![Transport::Quic]
        );
        assert_eq!(
            transport_order(TransportMode::Http2, None),
            vec![Transport::Http2]
        );

        let mut selector = TransportSelector::new(TransportMode::Auto);
        assert_eq!(selector.next_transport(), Transport::Quic);
        assert_eq!(selector.next_transport(), Transport::Http2);
        selector.mark_success(Transport::Http2);
        assert_eq!(selector.next_transport(), Transport::Http2);
        assert_eq!(selector.next_transport(), Transport::QuicV6);
        assert_eq!(selector.next_transport(), Transport::Quic);

        assert!(TransportMode::parse("auto").is_ok());
        assert!(TransportMode::parse("quic").is_ok());
        assert!(TransportMode::parse("http2").is_ok());
        assert!(TransportMode::parse("bogus").is_err());
    }

    #[test]
    fn backoff_bounds_and_reset() {
        let mut tunnel = Backoff::tunnel();
        assert_eq!(tunnel.next_delay_with(0.0), Duration::from_millis(800));
        tunnel.reset();
        assert_eq!(tunnel.next_delay_with(0.5), Duration::from_millis(1000));
        tunnel.reset();
        assert_eq!(tunnel.next_delay_with(1.0), Duration::from_millis(1200));

        let mut reg = Backoff::registration();
        let mut last = Duration::ZERO;
        for _ in 0..20 {
            let lo = reg.next_delay_with(0.0);
            let hi = {
                let mut clone = reg.clone();
                clone.next_delay_with(1.0)
            };
            assert!(lo >= Duration::from_millis(1600));
            assert!(hi <= Duration::from_millis(360_000));
            last = hi;
            let _ = reg.next_delay_with(0.5);
        }
        assert!(last <= Duration::from_secs(360));
    }

    #[test]
    fn debug_and_log_redaction() {
        let cfg = WarpConfig {
            enabled: true,
            config: "super-secret-config".to_string(),
            team_token: "super-secret-token".to_string(),
            ..WarpConfig::default()
        };
        let debug = format!("{:?}", cfg);
        assert!(!debug.contains("super-secret-config"));
        assert!(!debug.contains("super-secret-token"));
        assert!(debug.contains("[set]"));

        let empty = WarpConfig::default();
        let debug_empty = format!("{:?}", empty);
        assert!(debug_empty.contains("[unset]"));

        let identity = parse_identity_json(GOOD_IDENTITY).unwrap();
        let secrets = identity.secret_values();
        let line = "error priv-secret-value and access-secret-value leaked";
        let redacted = redact_secrets(line, &secrets);
        assert!(!redacted.contains("priv-secret-value"));
        assert!(!redacted.contains("access-secret-value"));
        assert!(redacted.contains("[redacted]"));
    }

    #[test]
    fn config_debug_redacts_secrets() {
        let cfg = WarpConfig {
            config: "raw-json-secret".into(),
            team_token: "jwt-secret".into(),
            ..WarpConfig::default()
        };
        let s = format!("{cfg:?}");
        assert!(!s.contains("raw-json-secret"));
        assert!(!s.contains("jwt-secret"));
        assert!(s.contains("[set]"));
    }

    #[tokio::test]
    async fn probe_rejects_warp_off() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = socket.read(&mut buf).await;
            let body = "warp=off\nip=1.2.3.4\ncolo=LAX\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let result = probe_once(
            &client,
            &format!("http://{addr}/cdn-cgi/trace"),
            Duration::from_secs(10),
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        let err = result.expect_err("warp=off must be rejected");
        assert!(err.contains("off"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn env_clients_without_explicit_proxy_use_all_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const CHILD_MARKER: &str = "MEDIAFLOW_WARP_ALL_PROXY_CHILD";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let exe = std::env::current_exe().unwrap();
            let status = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "--nocapture",
                    "warp::tests::env_clients_without_explicit_proxy_use_all_proxy",
                ])
                .env(CHILD_MARKER, "1")
                .status()
                .unwrap();
            assert!(status.success(), "ALL_PROXY child test failed");
            return;
        }

        let keys = [
            "ALL_PROXY",
            "all_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
        ];
        let saved: Vec<(&str, Option<String>)> =
            keys.iter().map(|k| (*k, std::env::var(k).ok())).collect();
        for key in keys {
            std::env::remove_var(key);
        }

        async fn expect_socks_greeting<F>(listener: tokio::net::TcpListener, run: F) -> Vec<u8>
        where
            F: std::future::Future<Output = ()>,
        {
            let server = async {
                let (mut socket, _) =
                    tokio::time::timeout(Duration::from_secs(15), listener.accept())
                        .await
                        .expect("client did not connect to ALL_PROXY")
                        .unwrap();
                let mut head = [0u8; 2];
                tokio::time::timeout(Duration::from_secs(15), socket.read_exact(&mut head))
                    .await
                    .expect("SOCKS greeting timeout")
                    .unwrap();
                let n = head[1] as usize;
                let mut methods = vec![0u8; n];
                if n > 0 {
                    socket.read_exact(&mut methods).await.unwrap();
                }
                // No acceptable auth methods: client fails cleanly after greeting.
                let _ = socket.write_all(&[0x05, 0xff]).await;
                let mut greeting = vec![head[0], head[1]];
                greeting.extend_from_slice(&methods);
                greeting
            };
            tokio::join!(server, run).0
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        std::env::set_var("ALL_PROXY", format!("socks5h://127.0.0.1:{}", addr.port()));
        let greeting = expect_socks_greeting(listener, async {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap();
            let _ = client
                .get("http://warp-all-proxy-test.invalid/")
                .send()
                .await;
        })
        .await;
        assert_eq!(greeting[0], 0x05, "reqwest did not send SOCKS5 greeting");
        assert!(greeting[1] >= 1);

        #[cfg(feature = "extractors")]
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            std::env::set_var("ALL_PROXY", format!("socks5h://127.0.0.1:{}", addr.port()));
            let greeting = expect_socks_greeting(listener, async {
                let client = rquest::Client::builder()
                    .timeout(Duration::from_secs(10))
                    .build()
                    .unwrap();
                let _ = client
                    .get("http://warp-all-proxy-test.invalid/")
                    .send()
                    .await;
            })
            .await;
            assert_eq!(greeting[0], 0x05, "rquest did not send SOCKS5 greeting");
            assert!(greeting[1] >= 1);
        }

        for (key, value) in saved {
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }

    #[test]
    fn apply_egress_overrides_proxies_and_routes() {
        const CHILD_MARKER: &str = "MEDIAFLOW_WARP_EGRESS_CHILD";
        if std::env::var_os(CHILD_MARKER).is_none() {
            let exe = std::env::current_exe().unwrap();
            let status = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "--nocapture",
                    "warp::tests::apply_egress_overrides_proxies_and_routes",
                ])
                .env(CHILD_MARKER, "1")
                .status()
                .unwrap();
            assert!(status.success(), "apply_egress child test failed");
            return;
        }

        const ENV_KEYS: [&str; 10] = [
            "ALL_PROXY",
            "all_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
            "REQUEST_METHOD",
            "CONFIG_PATH",
        ];
        let saved: Vec<(&str, Option<String>)> = ENV_KEYS
            .iter()
            .map(|k| (*k, std::env::var(k).ok()))
            .collect();
        for key in ENV_KEYS {
            std::env::remove_var(key);
        }
        std::env::set_var("HTTP_PROXY", "http://old-proxy:3128");
        std::env::set_var("NO_PROXY", "localhost");
        std::env::set_var("REQUEST_METHOD", "GET");

        let toml = r#"
[server]
host = "127.0.0.1"
port = 8888
workers = 1

[proxy]
connect_timeout = 5
buffer_size = 1024
follow_redirects = true
proxy_url = "http://old-proxy:8080"
all_proxy = false

[proxy.transport_routes."all://*.example.com"]
proxy = false
proxy_url = "socks5://other:1080"
verify_ssl = false

[auth]
api_password = "test"

[warp]
enabled = true
port = 0
"#;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, toml).unwrap();
        std::env::set_var("CONFIG_PATH", &path);

        let mut cfg = Config::from_env().unwrap();
        apply_egress(&mut cfg);

        // Everything points at the gate, never at usque's own port.
        let port = current_port().unwrap();
        assert_ne!(cfg.warp.port, 0);
        assert_ne!(port, cfg.warp.port);
        assert_ne!(port, cfg.server.port);
        let expected = format!("socks5h://127.0.0.1:{port}");
        for key in [
            "ALL_PROXY",
            "all_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
        ] {
            assert_eq!(std::env::var(key).unwrap(), expected, "env {key}");
        }
        assert!(std::env::var("NO_PROXY").is_err());
        assert!(std::env::var("no_proxy").is_err());
        assert!(std::env::var("REQUEST_METHOD").is_err());
        assert_eq!(cfg.proxy.proxy_url.as_deref(), Some(expected.as_str()));
        assert!(cfg.proxy.all_proxy);
        let route = cfg
            .proxy
            .transport_routes
            .get("all://*.example.com")
            .unwrap();
        assert!(route.proxy);
        assert_eq!(route.proxy_url.as_deref(), Some(expected.as_str()));
        assert!(!route.verify_ssl);
        assert_eq!(
            telegram_proxy_url().as_deref(),
            Some(format!("socks5://127.0.0.1:{port}").as_str())
        );
        assert!(is_enabled());

        // Reset process globals and restore env.
        let mut disabled = cfg.clone();
        disabled.warp.enabled = false;
        apply_egress(&mut disabled);
        assert!(!is_enabled());
        assert!(telegram_proxy_url().is_none());
        for (key, value) in saved {
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }

    #[test]
    fn password_policy_for_warp_mode() {
        assert!(validate_api_password("").is_err());
        assert!(validate_api_password("   ").is_err());
        assert!(validate_api_password(" changeme ").is_err());
        assert!(validate_api_password("your-password").is_err());
        assert!(validate_api_password("my-own-strong-secret").is_ok());
    }

    #[test]
    fn warp_port_conflict_and_free_port() {
        let mut warp = WarpConfig {
            enabled: true,
            port: 8888,
            ..WarpConfig::default()
        };
        assert!(validate_warp_port(&warp, 8888).is_err());
        assert!(validate_warp_port(&warp, 9999).is_ok());
        warp.port = 0;
        assert!(validate_warp_port(&warp, 8888).is_ok());
        warp.enabled = false;
        warp.port = 8888;
        assert!(validate_warp_port(&warp, 8888).is_ok());

        let port = allocate_free_port(1).unwrap();
        assert_ne!(port, 0);
        assert_ne!(port, 1);
    }

    #[test]
    fn transport_selector_steers_after_two_short_losses() {
        let mut selector = TransportSelector::new(TransportMode::Auto);
        assert_eq!(selector.next_transport(), Transport::Quic);
        selector.mark_success(Transport::Quic);

        // First short loss still starts with the last good transport.
        selector.note_connection_ended(Duration::from_secs(30));
        assert_eq!(selector.next_transport(), Transport::Quic);
        selector.mark_success(Transport::Quic);

        // Second consecutive short loss steers to the following transport.
        selector.note_connection_ended(Duration::from_secs(30));
        assert_eq!(selector.next_transport(), Transport::Http2);
        selector.mark_success(Transport::Http2);

        // A long-lived connection clears the streak.
        selector.note_connection_ended(Duration::from_secs(120));
        assert_eq!(selector.next_transport(), Transport::Http2);
        selector.mark_success(Transport::Http2);
        selector.note_connection_ended(Duration::from_secs(10));
        assert_eq!(selector.next_transport(), Transport::Http2);

        // Pinned modes never rotate away from their transport.
        let mut pinned = TransportSelector::new(TransportMode::Http2);
        assert_eq!(pinned.next_transport(), Transport::Http2);
        pinned.mark_success(Transport::Http2);
        pinned.note_connection_ended(Duration::from_secs(1));
        pinned.note_connection_ended(Duration::from_secs(1));
        assert_eq!(pinned.next_transport(), Transport::Http2);
    }

    #[test]
    fn rate_limited_output_and_last_registration_restraint() {
        assert!(register_output_is_rate_limited(
            "HTTP/1.1 429 Too Many Requests"
        ));
        assert!(register_output_is_rate_limited("status: 403 forbidden"));
        assert!(register_output_is_rate_limited("error=429"));
        assert!(!register_output_is_rate_limited("exit status 1"));
        assert!(!register_output_is_rate_limited("error 14290"));

        let dir = tempfile::tempdir().unwrap();
        assert!(!replacement_registration_allowed(dir.path(), 1_000_000));
        write_last_registration(dir.path(), 1_000_000).unwrap();
        assert_eq!(read_last_registration_secs(dir.path()), Some(1_000_000));
        assert!(!replacement_registration_allowed(
            dir.path(),
            1_000_000 + REGISTRATION_REPLACEMENT_INTERVAL_SECS - 1
        ));
        assert!(replacement_registration_allowed(
            dir.path(),
            1_000_000 + REGISTRATION_REPLACEMENT_INTERVAL_SECS
        ));

        // Future timestamp counts as just registered.
        write_last_registration(dir.path(), 2_000_000).unwrap();
        assert!(!replacement_registration_allowed(dir.path(), 1_500_000));

        // Unreadable/garbage timestamp counts as just registered.
        std::fs::write(dir.path().join(LAST_REGISTRATION_FILE), "garbage").unwrap();
        assert!(!replacement_registration_allowed(dir.path(), 1_500_000));
    }

    #[tokio::test]
    async fn probe_second_opinion_only_skips_on_warp_off() {
        async fn spawn_server(
            status: u16,
            body: &'static str,
            count: Arc<std::sync::atomic::AtomicUsize>,
        ) -> String {
            use std::sync::atomic::Ordering as AtomicOrdering;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = [0u8; 512];
                    let _ = socket.read(&mut buf).await;
                    count.fetch_add(1, AtomicOrdering::SeqCst);
                    let reason = if status == 200 { "OK" } else { "ERR" };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            });
            format!("http://{addr}/cdn-cgi/trace")
        }

        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Probe site down, second opinion healthy -> success.
        let primary_count = Arc::new(AtomicUsize::new(0));
        let fallback_count = Arc::new(AtomicUsize::new(0));
        let primary = spawn_server(500, "nope", Arc::clone(&primary_count)).await;
        let fallback = spawn_server(
            200,
            "warp=on\nip=1.2.3.4\ncolo=LAX\n",
            Arc::clone(&fallback_count),
        )
        .await;
        let info = probe_with_second_opinion(&client, &primary, &fallback, Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(info.exit_ip().as_deref(), Some("1.2.3.4"));
        assert_eq!(fallback_count.load(AtomicOrdering::SeqCst), 1);

        // Explicit warp=off on probe_url must not consult the second opinion.
        let off_count = Arc::new(AtomicUsize::new(0));
        let fallback_unused_count = Arc::new(AtomicUsize::new(0));
        let off = spawn_server(
            200,
            "warp=off\nip=1.2.3.4\ncolo=LAX\n",
            Arc::clone(&off_count),
        )
        .await;
        let fallback_unused = spawn_server(
            200,
            "warp=on\nip=5.6.7.8\ncolo=SJC\n",
            Arc::clone(&fallback_unused_count),
        )
        .await;
        let err =
            probe_with_second_opinion(&client, &off, &fallback_unused, Duration::from_secs(10))
                .await
                .unwrap_err();
        assert!(err.is_warp_off());
        assert_eq!(fallback_unused_count.load(AtomicOrdering::SeqCst), 0);

        // Both failing counts as a failure.
        let both_a = Arc::new(AtomicUsize::new(0));
        let both_b = Arc::new(AtomicUsize::new(0));
        let a = spawn_server(500, "nope", Arc::clone(&both_a)).await;
        let b = spawn_server(500, "nope", Arc::clone(&both_b)).await;
        let err = probe_with_second_opinion(&client, &a, &b, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert!(!err.is_warp_off());
        assert_eq!(both_a.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(both_b.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn connected_status_publishes_probe_ip_and_tracks_probe_changes() {
        let probe = parse_trace("warp=on\nip=1.2.3.4\ncolo=LAX\n");
        let status = connection_status("quic", &probe, 1234, 2);
        assert_eq!(status.state, WarpState::Connected);
        assert_eq!(status.exit_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(status.colo.as_deref(), Some("LAX"));
        assert_eq!(status.connected_since, Some(1234));
        assert_eq!(status.restarts, 2);

        let same = probe.clone();
        assert!(!probe_changed(&probe, &same));

        let changed_colo = parse_trace("warp=on\nip=1.2.3.4\ncolo=SJC\n");
        assert!(probe_changed(&probe, &changed_colo));
        let changed_ip = parse_trace("warp=on\nip=5.6.7.8\ncolo=SJC\n");
        assert!(probe_changed(&probe, &changed_ip));

        let mut status = status;
        update_colo_from_probe(&mut status, &changed_ip);
        assert_eq!(status.colo.as_deref(), Some("SJC"));
    }

    #[test]
    fn state_dir_falls_back_to_fresh_private_temp_dir() {
        let root = tempfile::tempdir().unwrap();
        let temp_root = root.path().join("tmp");
        std::fs::create_dir_all(&temp_root).unwrap();
        let unusable = root.path().join("not-a-dir");
        std::fs::write(&unusable, "x").unwrap();

        let res = resolve_state_dir_once(unusable.to_str().unwrap(), &temp_root).unwrap();
        assert!(res.used_fallback);
        assert!(res.dir.starts_with(&temp_root));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&res.dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }

        let res2 = resolve_state_dir_once(unusable.to_str().unwrap(), &temp_root).unwrap();
        assert_ne!(res2.dir, res.dir);

        let good = root.path().join("good");
        let res3 = resolve_state_dir_once(good.to_str().unwrap(), &temp_root).unwrap();
        assert!(!res3.used_fallback);
        assert_eq!(res3.dir, good);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&good).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }

        // Both primary and temp fallback unusable -> error.
        let bad_temp = root.path().join("temp-file");
        std::fs::write(&bad_temp, "x").unwrap();
        assert!(resolve_state_dir_once(unusable.to_str().unwrap(), &bad_temp).is_err());
    }
}
