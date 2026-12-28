//! Long-running `usque` supervisor task.

use super::{
    allocate_free_port, connection_status, decode_identity, parse_identity_json, probe_changed,
    probe_with_second_opinion, redact_secrets, register_output_is_rate_limited,
    replacement_registration_allowed, resolve_binary, resolve_state_dir_once, subscribe_status,
    update_colo_from_probe, update_status, write_last_registration, write_private_file, Backoff,
    PreparedWarp, ProbeFailure, TraceInfo, Transport, TransportSelector, WarpState, WarpStatus,
    TRACE_IP_URL,
};
use crate::config::WarpConfig;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const STARTUP_PROBE_WINDOW: Duration = Duration::from_secs(15);
const STARTUP_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const REGISTER_TIMEOUT: Duration = Duration::from_secs(30);
const HEALTHY_RESET: Duration = Duration::from_secs(60);
const REREGISTER_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const RATE_LIMIT_MIN_DELAY: Duration = Duration::from_secs(15 * 60);

static CONNECTION_GEN: AtomicU64 = AtomicU64::new(0);
static LOOKUP_GEN: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
struct IdentityState {
    path: PathBuf,
    text: String,
    pinned: bool,
}

struct SpawnedTunnel {
    child: Child,
    last_lines: Arc<Mutex<VecDeque<String>>>,
    pumps: Vec<JoinHandle<()>>,
}

enum AttemptOutcome {
    Connected {
        probe: TraceInfo,
        tunnel: Box<SpawnedTunnel>,
    },
    Failed {
        error: String,
        last_lines: Vec<String>,
    },
}

struct TunnelEnd {
    reason: String,
    last_lines: Vec<String>,
}

struct RegisterFailure {
    message: String,
    rate_limited: bool,
}

/// Spawn the supervisor task and return a status watch receiver.
pub fn start_supervisor(cfg: WarpConfig) -> watch::Receiver<WarpStatus> {
    match super::prepare_config(&cfg) {
        Ok(prepared) => start_supervisor_with_prepared(cfg, prepared),
        Err(e) => {
            let rx = subscribe_status();
            update_status(|s| {
                *s = WarpStatus {
                    enabled: cfg.enabled,
                    state: WarpState::Reconnecting,
                    last_error: Some(e),
                    ..WarpStatus::default()
                };
            });
            rx
        }
    }
}

/// Spawn the supervisor using values already parsed/validated in main.
pub fn start_supervisor_with_prepared(
    cfg: WarpConfig,
    prepared: PreparedWarp,
) -> watch::Receiver<WarpStatus> {
    let rx = subscribe_status();
    if !cfg.enabled {
        update_status(|s| *s = WarpStatus::default());
        return rx;
    }
    update_status(|s| {
        *s = WarpStatus {
            enabled: true,
            state: WarpState::Registering,
            ..WarpStatus::default()
        };
    });
    tokio::spawn(supervisor_loop(cfg, prepared));
    rx
}

/// Wait until the supervisor reaches `connected`, or until timeout elapses.
pub async fn wait_for_connected(rx: &mut watch::Receiver<WarpStatus>, timeout: Duration) -> bool {
    if rx.borrow().state == WarpState::Connected {
        return true;
    }
    if timeout.is_zero() {
        return false;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                return rx.borrow().state == WarpState::Connected;
            }
            changed = rx.changed() => {
                if changed.is_err() {
                    return false;
                }
                if rx.borrow_and_update().state == WarpState::Connected {
                    return true;
                }
            }
        }
    }
}

async fn supervisor_loop(cfg: WarpConfig, prepared: PreparedWarp) {
    let port = if cfg.port == 0 {
        let mut backoff = Backoff::tunnel();
        loop {
            match allocate_free_port(0) {
                Ok(port) => break port,
                Err(e) => {
                    update_status(|s| s.last_error = Some(e.clone()));
                    tracing::error!("WARP: {e}");
                    tokio::time::sleep(backoff.next_delay()).await;
                }
            }
        }
    } else {
        cfg.port
    };
    let socks_url = format!("socks5h://127.0.0.1:{port}");

    let mut probe_backoff = Backoff::tunnel();
    let probe_client = loop {
        match build_probe_client(&socks_url) {
            Ok(client) => break client,
            Err(e) => {
                let msg = redact_secrets(&format!("failed to build probe client: {e}"), &[]);
                update_status(|s| s.last_error = Some(msg.clone()));
                tracing::warn!("WARP: {msg}");
                tokio::time::sleep(probe_backoff.next_delay()).await;
            }
        }
    };

    let mut storage_backoff = Backoff::tunnel();
    let mut fallback_warned = false;
    let (state_dir, mut identity) = loop {
        let resolved = match resolve_state_dir_once(&cfg.state_dir, &std::env::temp_dir()) {
            Ok(resolved) => resolved,
            Err(e) => {
                let msg = redact_secrets(&format!("state directory unavailable: {e}"), &[]);
                update_status(|s| s.last_error = Some(msg.clone()));
                tracing::warn!("WARP: {msg}; retrying");
                tokio::time::sleep(storage_backoff.next_delay()).await;
                continue;
            }
        };
        if resolved.used_fallback && !cfg.state_dir.is_empty() && !fallback_warned {
            tracing::warn!(
                "WARP: configured state_dir '{}' is not usable; using a temporary directory instead — the WARP identity will not survive a restart",
                cfg.state_dir
            );
            fallback_warned = true;
        }
        if let Some(pinned) = prepared.pinned_identity.as_deref() {
            let path = resolved.dir.join("pinned.json");
            match write_private_file(&path, pinned) {
                Ok(()) => {
                    break (
                        resolved.dir,
                        Some(IdentityState {
                            path,
                            text: pinned.to_string(),
                            pinned: true,
                        }),
                    );
                }
                Err(e) => {
                    let msg = format!("failed to write pinned identity file: {e}");
                    update_status(|s| s.last_error = Some(msg.clone()));
                    tracing::warn!("WARP: {msg}; retrying");
                    tokio::time::sleep(storage_backoff.next_delay()).await;
                    continue;
                }
            }
        } else {
            let existing = load_auto_identity(&resolved.dir);
            break (resolved.dir, existing);
        }
    };

    let mut secrets = Arc::new(build_secrets(
        &cfg,
        identity.as_ref().map(|i| i.text.as_str()),
    ));

    let mut selector = TransportSelector::new(prepared.transport);
    let mut tunnel_backoff = Backoff::tunnel();
    let mut register_backoff = Backoff::registration();
    let mut rate_limited_backoff = Backoff::registration_rate_limited();
    let mut consecutive_failures: u64 = 0;
    let mut last_replacement_attempt: Option<Instant> = None;
    let mut revoked_warned = false;
    let mut restarts: u64 = 0;
    let mut last_logged_state = WarpState::Disabled;
    let mut last_logged_transport: Option<String> = None;

    loop {
        if identity.is_none() {
            if last_logged_state != WarpState::Registering {
                update_status(|s| {
                    s.state = WarpState::Registering;
                    s.transport = None;
                    s.exit_ip = None;
                    s.colo = None;
                    s.connected_since = None;
                });
                tracing::info!("WARP: registering an identity");
                last_logged_state = WarpState::Registering;
                last_logged_transport = None;
            }
            match register_identity(&cfg, &state_dir, &secrets).await {
                Ok(new_identity) => {
                    tracing::info!("WARP: identity registered");
                    secrets = Arc::new(build_secrets(&cfg, Some(&new_identity.text)));
                    identity = Some(new_identity);
                    register_backoff.reset();
                    rate_limited_backoff.reset();
                    consecutive_failures = 0;
                    revoked_warned = false;
                    update_status(|s| s.last_error = None);
                    record_registration(&state_dir);
                    warn_auto_identity_not_persistent();
                }
                Err(failure) => {
                    let msg = redact_secrets(
                        &format!("registration failed: {}", failure.message),
                        &secrets,
                    );
                    update_status(|s| s.last_error = Some(msg.clone()));
                    tracing::warn!("WARP: {msg}");
                    let delay = registration_failure_delay(
                        failure.rate_limited,
                        &mut register_backoff,
                        &mut rate_limited_backoff,
                    );
                    tracing::debug!("WARP: next registration attempt in {delay:?}");
                    tokio::time::sleep(delay).await;
                    continue;
                }
            }
        }

        let Some(ident) = identity.clone() else {
            continue;
        };
        let transport = selector.next_transport();

        update_status(|s| {
            s.state = WarpState::Connecting;
            s.transport = Some(transport.as_str().to_string());
            s.exit_ip = None;
            s.colo = None;
            s.connected_since = None;
        });
        if last_logged_state != WarpState::Connecting
            || last_logged_transport.as_deref() != Some(transport.as_str())
        {
            tracing::info!("WARP: connecting (transport={})", transport.as_str());
            last_logged_state = WarpState::Connecting;
            last_logged_transport = Some(transport.as_str().to_string());
        }

        match run_tunnel_attempt(
            &cfg,
            &ident.path,
            transport,
            port,
            &probe_client,
            Arc::clone(&secrets),
        )
        .await
        {
            AttemptOutcome::Connected { probe, tunnel } => {
                selector.mark_success(transport);
                consecutive_failures = 0;
                revoked_warned = false;

                let connected_since = unix_now();
                let generation = CONNECTION_GEN.fetch_add(1, Ordering::AcqRel) + 1;
                let status =
                    connection_status(transport.as_str(), &probe, connected_since, restarts);
                update_status(|s| *s = status.clone());
                last_logged_state = WarpState::Connected;
                last_logged_transport = Some(transport.as_str().to_string());
                tracing::info!(
                    "WARP: connected (transport={}, colo={}, exit_ip={})",
                    transport.as_str(),
                    probe.colo.as_deref().unwrap_or("unknown"),
                    probe.exit_ip().as_deref().unwrap_or("unknown")
                );
                spawn_exit_ip_lookup(probe_client.clone(), probe.exit_ip(), generation);

                let healthy_start = Instant::now();
                let end = monitor_tunnel(
                    &cfg,
                    transport,
                    *tunnel,
                    &probe_client,
                    Arc::clone(&secrets),
                    probe,
                    generation,
                )
                .await;
                let lived = healthy_start.elapsed();
                selector.note_connection_ended(lived);
                if lived >= HEALTHY_RESET {
                    tunnel_backoff.reset();
                }
                CONNECTION_GEN.fetch_add(1, Ordering::AcqRel);
                restarts = restarts.saturating_add(1);
                let reason = redact_secrets(&end.reason, &secrets);
                update_status(|s| {
                    s.state = WarpState::Reconnecting;
                    s.exit_ip = None;
                    s.colo = None;
                    s.connected_since = None;
                    s.restarts = restarts;
                    s.last_error = Some(reason.clone());
                });
                if last_logged_state != WarpState::Reconnecting {
                    tracing::info!("WARP: reconnecting");
                    last_logged_state = WarpState::Reconnecting;
                    last_logged_transport = None;
                }
                tracing::warn!("WARP: tunnel lost on {}: {}", transport.as_str(), reason);
                log_last_lines(&end.last_lines);
                let delay = tunnel_backoff.next_delay();
                tracing::debug!("WARP: next tunnel attempt in {delay:?}");
                tokio::time::sleep(delay).await;
            }
            AttemptOutcome::Failed { error, last_lines } => {
                let msg = redact_secrets(&error, &secrets);
                update_status(|s| s.last_error = Some(msg.clone()));
                tracing::warn!(
                    "WARP: tunnel attempt failed on {}: {}",
                    transport.as_str(),
                    msg
                );
                log_last_lines(&last_lines);
                consecutive_failures = consecutive_failures.saturating_add(1);

                if consecutive_failures >= 6 {
                    if ident.pinned {
                        if !revoked_warned {
                            tracing::error!(
                                "WARP: pinned identity has failed 6 consecutive tunnel attempts; it may be revoked or invalid"
                            );
                            revoked_warned = true;
                        }
                    } else if last_replacement_attempt
                        .is_none_or(|t| t.elapsed() >= REREGISTER_INTERVAL)
                        && replacement_registration_allowed(&state_dir, unix_now())
                    {
                        last_replacement_attempt = Some(Instant::now());
                        if last_logged_state != WarpState::Registering {
                            update_status(|s| {
                                s.state = WarpState::Registering;
                                s.transport = None;
                            });
                            tracing::info!("WARP: registering a replacement identity");
                            last_logged_state = WarpState::Registering;
                            last_logged_transport = None;
                        }
                        match register_identity(&cfg, &state_dir, &secrets).await {
                            Ok(new_identity) => {
                                tracing::info!("WARP: replacement identity registered");
                                secrets = Arc::new(build_secrets(&cfg, Some(&new_identity.text)));
                                identity = Some(new_identity);
                                consecutive_failures = 0;
                                revoked_warned = false;
                                tunnel_backoff.reset();
                                register_backoff.reset();
                                rate_limited_backoff.reset();
                                update_status(|s| s.last_error = None);
                                record_registration(&state_dir);
                                warn_auto_identity_not_persistent();
                                continue;
                            }
                            Err(failure) => {
                                let emsg = redact_secrets(
                                    &format!(
                                        "replacement registration failed, keeping existing identity: {}",
                                        failure.message
                                    ),
                                    &secrets,
                                );
                                update_status(|s| s.last_error = Some(emsg.clone()));
                                tracing::warn!("WARP: {emsg}");
                            }
                        }
                    }
                }

                let delay = tunnel_backoff.next_delay();
                tracing::debug!("WARP: next tunnel attempt in {delay:?}");
                tokio::time::sleep(delay).await;
            }
        }
    }
}

fn registration_failure_delay(
    rate_limited: bool,
    normal: &mut Backoff,
    rate_limited_backoff: &mut Backoff,
) -> Duration {
    if rate_limited {
        rate_limited_backoff.next_delay().max(RATE_LIMIT_MIN_DELAY)
    } else {
        normal.next_delay()
    }
}

fn record_registration(state_dir: &Path) {
    if let Err(e) = write_last_registration(state_dir, unix_now()) {
        tracing::warn!("WARP: could not record last registration time: {e}");
    }
}

fn warn_auto_identity_not_persistent() {
    tracing::warn!(
        "WARP: auto-registered identity is lost if the state directory is not persistent (Heroku wipes it at least daily), and every restart then creates a new WARP device; pin it with APP__WARP__CONFIG to keep the same identity"
    );
}

fn spawn_exit_ip_lookup(client: reqwest::Client, fallback_ip: Option<String>, generation: u64) {
    let lookup_generation = LOOKUP_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    tokio::spawn(async move {
        let looked_up = super::fetch_trace_ip(&client).await;
        let Some(exit_ip) = looked_up.or(fallback_ip) else {
            return;
        };
        update_status(|s| {
            if CONNECTION_GEN.load(Ordering::Acquire) == generation
                && LOOKUP_GEN.load(Ordering::Acquire) == lookup_generation
                && s.state == WarpState::Connected
            {
                s.exit_ip = Some(exit_ip);
            }
        });
    });
}

fn build_probe_client(socks_url: &str) -> Result<reqwest::Client, String> {
    let proxy = reqwest::Proxy::all(socks_url).map_err(|e| format!("invalid proxy URL: {e}"))?;
    reqwest::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0)
        .connect_timeout(STARTUP_PROBE_TIMEOUT)
        .build()
        .map_err(|e| format!("client build failed: {e}"))
}

fn configure_child_env(cmd: &mut Command) {
    cmd.env_clear();
    for key in ["PATH", "HOME", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd.env("GOMEMLIMIT", "96MiB");
}

fn build_secrets(cfg: &WarpConfig, identity_text: Option<&str>) -> Vec<String> {
    let mut secrets = Vec::new();
    if !cfg.team_token.is_empty() {
        secrets.push(cfg.team_token.clone());
    }
    if let Some(text) = identity_text {
        if let Ok(identity) = parse_identity_json(text) {
            secrets.extend(identity.secret_values());
        }
    }
    if !cfg.config.trim().is_empty() {
        if let Ok(text) = decode_identity(&cfg.config) {
            if let Ok(identity) = parse_identity_json(&text) {
                secrets.extend(identity.secret_values());
            }
        }
    }
    secrets.retain(|s| !s.is_empty());
    secrets.sort();
    secrets.dedup();
    secrets
}

fn load_auto_identity(state_dir: &Path) -> Option<IdentityState> {
    let path = state_dir.join("config.json");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        let trimmed = raw.trim();
        if parse_identity_json(trimmed).is_ok() {
            return Some(IdentityState {
                path,
                text: trimmed.to_string(),
                pinned: false,
            });
        }
        tracing::debug!("WARP: ignoring unparseable auto-registered identity file");
    }
    None
}

fn next_register_temp(dir: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(".register-{}-{n}.json", std::process::id()));
        if !path.exists() {
            return path;
        }
    }
}

fn captured_lines(capture: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    capture
        .lock()
        .map(|lines| lines.clone())
        .unwrap_or_default()
}

fn register_failure(message: String, captured: &[String]) -> RegisterFailure {
    RegisterFailure {
        message,
        rate_limited: register_output_is_rate_limited(&captured.join("\n")),
    }
}

async fn register_identity(
    cfg: &WarpConfig,
    dir: &Path,
    secrets: &[String],
) -> Result<IdentityState, RegisterFailure> {
    let binary = match resolve_binary(&cfg.binary) {
        Ok(binary) => binary,
        Err(e) => {
            return Err(RegisterFailure {
                message: e,
                rate_limited: false,
            })
        }
    };
    let temp = next_register_temp(dir);
    let final_path = dir.join("config.json");

    let mut cmd = Command::new(binary);
    cmd.arg("-c").arg(&temp).arg("register").arg("-a");
    if !cfg.team_token.is_empty() {
        cmd.arg("--jwt").arg(&cfg.team_token);
    }
    cmd.kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_child_env(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(RegisterFailure {
                message: format!("failed to spawn usque register: {e}"),
                rate_limited: false,
            });
        }
    };
    let last_lines = Arc::new(Mutex::new(VecDeque::new()));
    let capture = Arc::new(Mutex::new(Vec::new()));
    let secrets_arc = Arc::new(secrets.to_vec());
    let mut pumps = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        pumps.push(tokio::spawn(pump_lines(
            stdout,
            "register stdout",
            Arc::clone(&last_lines),
            Arc::clone(&secrets_arc),
            Some(Arc::clone(&capture)),
        )));
    }
    if let Some(stderr) = child.stderr.take() {
        pumps.push(tokio::spawn(pump_lines(
            stderr,
            "register stderr",
            Arc::clone(&last_lines),
            Arc::clone(&secrets_arc),
            Some(Arc::clone(&capture)),
        )));
    }

    let wait_result = tokio::time::timeout(REGISTER_TIMEOUT, child.wait()).await;
    let status = match wait_result {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => {
            terminate_child(&mut child).await;
            finish_pumps(&mut pumps).await;
            let lines = last_lines_snapshot(&last_lines);
            log_last_lines(&lines);
            let _ = std::fs::remove_file(&temp);
            return Err(register_failure(
                format!("usque register wait failed: {e}"),
                &captured_lines(&capture),
            ));
        }
        Err(_) => {
            terminate_child(&mut child).await;
            finish_pumps(&mut pumps).await;
            let lines = last_lines_snapshot(&last_lines);
            log_last_lines(&lines);
            let _ = std::fs::remove_file(&temp);
            return Err(register_failure(
                "usque register timed out after 30 s".to_string(),
                &captured_lines(&capture),
            ));
        }
    };
    finish_pumps(&mut pumps).await;
    let lines = last_lines_snapshot(&last_lines);
    let captured = captured_lines(&capture);
    if !status.success() {
        log_last_lines(&lines);
        let tail = lines.join(" | ");
        let _ = std::fs::remove_file(&temp);
        let message = if tail.is_empty() {
            format!("usque register exited with status {status}")
        } else {
            format!("usque register exited with status {status}: {tail}")
        };
        return Err(register_failure(message, &captured));
    }

    let text = match std::fs::read_to_string(&temp) {
        Ok(text) => text.trim().to_string(),
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(register_failure(
                format!("failed to read registered identity: {e}"),
                &captured,
            ));
        }
    };
    if let Err(e) = parse_identity_json(&text) {
        let _ = std::fs::remove_file(&temp);
        return Err(register_failure(
            format!("registered identity is invalid: {e}"),
            &captured,
        ));
    }
    if let Err(e) = super::set_file_private_mode(&temp) {
        tracing::debug!("WARP: could not set registered identity permissions: {e}");
    }
    if let Err(e) = std::fs::rename(&temp, &final_path) {
        let _ = std::fs::remove_file(&temp);
        return Err(register_failure(
            format!("failed to install registered identity: {e}"),
            &captured,
        ));
    }
    Ok(IdentityState {
        path: final_path,
        text,
        pinned: false,
    })
}

fn log_last_lines(lines: &[String]) {
    if !lines.is_empty() {
        tracing::warn!("WARP: last usque output:\n{}", lines.join("\n"));
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn last_lines_snapshot(queue: &Arc<Mutex<VecDeque<String>>>) -> Vec<String> {
    queue
        .lock()
        .map(|q| q.iter().cloned().collect())
        .unwrap_or_default()
}

async fn terminate_child(child: &mut Child) {
    match child.try_wait() {
        Ok(Some(_)) => {}
        _ => {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

async fn finish_pumps(pumps: &mut [JoinHandle<()>]) {
    for handle in pumps.iter_mut() {
        if tokio::time::timeout(Duration::from_millis(150), &mut *handle)
            .await
            .is_err()
        {
            handle.abort();
        }
    }
}

async fn pump_lines<R>(
    reader: R,
    stream: &'static str,
    last_lines: Arc<Mutex<VecDeque<String>>>,
    secrets: Arc<Vec<String>>,
    capture: Option<Arc<Mutex<Vec<String>>>>,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) => break,
            Ok(_) => {
                let raw = String::from_utf8_lossy(&buf);
                let line = raw.trim_end_matches(['\r', '\n']);
                let redacted = redact_secrets(line, &secrets);
                tracing::debug!(stream, "usque: {}", redacted);
                if let Some(capture) = &capture {
                    if let Ok(mut captured) = capture.lock() {
                        if captured.len() < 500 {
                            captured.push(redacted.clone());
                        }
                    }
                }
                if let Ok(mut queue) = last_lines.lock() {
                    queue.push_back(redacted);
                    while queue.len() > 5 {
                        queue.pop_front();
                    }
                }
            }
            Err(e) => {
                tracing::debug!(stream, "usque output read error: {e}");
                break;
            }
        }
    }
}

async fn spawn_tunnel(
    cfg: &WarpConfig,
    identity_path: &Path,
    transport: Transport,
    port: u16,
    secrets: Arc<Vec<String>>,
) -> Result<SpawnedTunnel, String> {
    let binary = resolve_binary(&cfg.binary)?;
    let mut cmd = Command::new(binary);
    cmd.arg("-c")
        .arg(identity_path)
        .arg("socks")
        .arg("-b")
        .arg("127.0.0.1")
        .arg("-p")
        .arg(port.to_string())
        .arg("--always-reconnect")
        .arg("-r")
        .arg("3s");
    for arg in transport.socks_args() {
        cmd.arg(arg);
    }
    cmd.arg("-d").arg("1.1.1.1").arg("-d").arg("9.9.9.9");
    cmd.kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_child_env(&mut cmd);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn usque socks: {e}"))?;
    let last_lines = Arc::new(Mutex::new(VecDeque::new()));
    let mut pumps = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        pumps.push(tokio::spawn(pump_lines(
            stdout,
            "stdout",
            Arc::clone(&last_lines),
            Arc::clone(&secrets),
            None,
        )));
    }
    if let Some(stderr) = child.stderr.take() {
        pumps.push(tokio::spawn(pump_lines(
            stderr,
            "stderr",
            Arc::clone(&last_lines),
            Arc::clone(&secrets),
            None,
        )));
    }
    Ok(SpawnedTunnel {
        child,
        last_lines,
        pumps,
    })
}

enum StartupRace {
    Exited(std::io::Result<ExitStatus>),
    Probed(Result<TraceInfo, String>),
}

async fn run_tunnel_attempt(
    cfg: &WarpConfig,
    identity_path: &Path,
    transport: Transport,
    port: u16,
    probe_client: &reqwest::Client,
    secrets: Arc<Vec<String>>,
) -> AttemptOutcome {
    let SpawnedTunnel {
        mut child,
        last_lines,
        mut pumps,
    } = match spawn_tunnel(cfg, identity_path, transport, port, secrets).await {
        Ok(tunnel) => tunnel,
        Err(error) => {
            return AttemptOutcome::Failed {
                error,
                last_lines: Vec::new(),
            }
        }
    };

    let deadline = Instant::now() + STARTUP_PROBE_WINDOW;
    let mut last_error = String::from("no probe completed");

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let probe_timeout = STARTUP_PROBE_TIMEOUT.min(remaining);
        let race = {
            let probe = async {
                let fut = probe_with_second_opinion(
                    probe_client,
                    &cfg.probe_url,
                    TRACE_IP_URL,
                    probe_timeout,
                );
                match tokio::time::timeout(remaining, fut).await {
                    Ok(Ok(info)) => Ok(info),
                    Ok(Err(e)) => Err(e.message().to_string()),
                    Err(_) => Err("probe timed out".to_string()),
                }
            };
            tokio::select! {
                status = child.wait() => StartupRace::Exited(status),
                result = probe => StartupRace::Probed(result),
            }
        };

        match race {
            StartupRace::Exited(status) => {
                finish_pumps(&mut pumps).await;
                let lines = last_lines_snapshot(&last_lines);
                let status_str = match status {
                    Ok(status) => status.to_string(),
                    Err(e) => format!("wait error: {e}"),
                };
                return AttemptOutcome::Failed {
                    error: format!("usque exited before the tunnel was up ({status_str})"),
                    last_lines: lines,
                };
            }
            StartupRace::Probed(Ok(probe)) => {
                return AttemptOutcome::Connected {
                    probe,
                    tunnel: Box::new(SpawnedTunnel {
                        child,
                        last_lines,
                        pumps,
                    }),
                };
            }
            StartupRace::Probed(Err(e)) => {
                last_error = e;
            }
        }

        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let sleep_for = Duration::from_secs(1).min(deadline.saturating_duration_since(now));
        let exit_status = tokio::select! {
            status = child.wait() => Some(status),
            _ = tokio::time::sleep(sleep_for) => None,
        };
        if let Some(status) = exit_status {
            finish_pumps(&mut pumps).await;
            let lines = last_lines_snapshot(&last_lines);
            let status_str = match status {
                Ok(status) => status.to_string(),
                Err(e) => format!("wait error: {e}"),
            };
            return AttemptOutcome::Failed {
                error: format!("usque exited before the tunnel was up ({status_str})"),
                last_lines: lines,
            };
        }
    }

    terminate_child(&mut child).await;
    finish_pumps(&mut pumps).await;
    let lines = last_lines_snapshot(&last_lines);
    AttemptOutcome::Failed {
        error: format!(
            "tunnel did not come up within {} s: {last_error}",
            STARTUP_PROBE_WINDOW.as_secs()
        ),
        last_lines: lines,
    }
}

enum MonitorRace {
    Exited(std::io::Result<ExitStatus>),
    Probed(Result<TraceInfo, ProbeFailure>),
}

async fn monitor_tunnel(
    cfg: &WarpConfig,
    _transport: Transport,
    tunnel: SpawnedTunnel,
    probe_client: &reqwest::Client,
    secrets: Arc<Vec<String>>,
    initial_probe: TraceInfo,
    generation: u64,
) -> TunnelEnd {
    let SpawnedTunnel {
        mut child,
        last_lines,
        mut pumps,
    } = tunnel;
    let mut failures: u32 = 0;
    let mut previous_probe = initial_probe;

    loop {
        let delay = if failures == 0 {
            Duration::from_secs(cfg.probe_interval.max(1))
        } else {
            Duration::from_secs(5)
        };
        let exit_status = tokio::select! {
            status = child.wait() => Some(status),
            _ = tokio::time::sleep(delay) => None,
        };
        if let Some(status) = exit_status {
            finish_pumps(&mut pumps).await;
            let lines = last_lines_snapshot(&last_lines);
            let status_str = match status {
                Ok(status) => status.to_string(),
                Err(e) => format!("wait error: {e}"),
            };
            return TunnelEnd {
                reason: format!("usque socks process exited ({status_str})"),
                last_lines: lines,
            };
        }

        let race = {
            let probe = probe_with_second_opinion(
                probe_client,
                &cfg.probe_url,
                TRACE_IP_URL,
                HEALTH_PROBE_TIMEOUT,
            );
            tokio::select! {
                status = child.wait() => MonitorRace::Exited(status),
                result = probe => MonitorRace::Probed(result),
            }
        };

        match race {
            MonitorRace::Exited(status) => {
                finish_pumps(&mut pumps).await;
                let lines = last_lines_snapshot(&last_lines);
                let status_str = match status {
                    Ok(status) => status.to_string(),
                    Err(e) => format!("wait error: {e}"),
                };
                return TunnelEnd {
                    reason: format!("usque socks process exited ({status_str})"),
                    last_lines: lines,
                };
            }
            MonitorRace::Probed(Ok(info)) => {
                if failures > 0 {
                    tracing::info!("WARP: health probe recovered");
                }
                failures = 0;
                if probe_changed(&previous_probe, &info) {
                    previous_probe = info.clone();
                    let current = info.clone();
                    let fallback_ip = info.exit_ip();
                    update_status(|s| {
                        if s.state == WarpState::Connected {
                            update_colo_from_probe(s, &current);
                            s.last_error = None;
                        }
                    });
                    spawn_exit_ip_lookup(probe_client.clone(), fallback_ip, generation);
                } else {
                    update_status(|s| {
                        if s.state == WarpState::Connected {
                            s.last_error = None;
                        }
                    });
                }
            }
            MonitorRace::Probed(Err(e)) => {
                failures = failures.saturating_add(1);
                let err_msg = e.message().to_string();
                let msg =
                    redact_secrets(&format!("probe failed ({failures}/3): {err_msg}"), &secrets);
                if failures == 1 {
                    tracing::warn!("WARP: {msg}");
                } else {
                    tracing::debug!("WARP: {msg}");
                }
                update_status(|s| {
                    if s.state == WarpState::Connected {
                        s.last_error = Some(msg);
                    }
                });
                if failures >= 3 {
                    terminate_child(&mut child).await;
                    finish_pumps(&mut pumps).await;
                    let lines = last_lines_snapshot(&last_lines);
                    return TunnelEnd {
                        reason: format!("3 consecutive health probes failed ({err_msg})"),
                        last_lines: lines,
                    };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limited_registration_waits_at_least_15_minutes() {
        let mut normal = Backoff::registration();
        let mut limited = Backoff::registration_rate_limited();
        for _ in 0..8 {
            let delay = registration_failure_delay(true, &mut normal, &mut limited);
            assert!(
                delay >= RATE_LIMIT_MIN_DELAY,
                "rate-limited delay too short: {delay:?}"
            );
            assert!(delay <= Duration::from_secs(6 * 3600 + 2 * 3600));
        }
        let mut normal = Backoff::registration();
        let mut limited = Backoff::registration_rate_limited();
        let delay = registration_failure_delay(false, &mut normal, &mut limited);
        assert!(delay <= Duration::from_secs(3));
    }
}
