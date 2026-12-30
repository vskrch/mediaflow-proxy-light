use actix_web::HttpServer;
use tracing_subscriber::{fmt::format::FmtSpan, layer::SubscriberExt, util::SubscriberInitExt};

mod app;
mod auth;
mod cache;
mod config;
mod error;
mod metrics;
mod models;
mod proxy;
mod utils;
mod warp;

#[cfg(feature = "hls")]
mod hls;
// Handler tests that need modules only the binary has (EPG).
#[cfg(all(test, feature = "hls"))]
#[path = "hls/lane_tests.rs"]
mod lane_tests;

#[cfg(feature = "mpd")]
mod mpd;

#[cfg(feature = "drm")]
mod drm;

#[cfg(feature = "xtream")]
mod xtream;

#[cfg(feature = "extractors")]
mod extractor;

#[cfg(feature = "acestream")]
mod acestream;

#[cfg(feature = "transcode")]
mod transcode;

#[cfg(feature = "telegram")]
mod telegram;

#[cfg(feature = "ffi")]
mod ffi;

mod epg;
mod playlist_builder;
mod speedtest;

#[cfg(feature = "web-ui")]
mod web_ui;

use config::Config;

/// Listen for stop signals from now on.  Resolves to whether the server should
/// stop gracefully, with the same mapping as actix: SIGTERM is graceful.
#[cfg(unix)]
fn stop_signal() -> std::io::Result<impl std::future::Future<Output = bool>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut int = signal(SignalKind::interrupt())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut quit = signal(SignalKind::quit())?;
    Ok(async move {
        tokio::select! {
            _ = int.recv() => false,
            _ = term.recv() => true,
            _ = quit.recv() => false,
        }
    })
}

#[cfg(not(unix))]
fn stop_signal() -> std::io::Result<impl std::future::Future<Output = bool>> {
    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    Ok(async move {
        ctrl_c.recv().await;
        false
    })
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Load config first so log_level from APP__LOG_LEVEL is available.
    let mut config = Config::from_env()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;

    // RUST_LOG takes precedence; an empty RUST_LOG behaves as if unset.
    let log_filter =
        config::resolve_log_filter(std::env::var("RUST_LOG").ok().as_deref(), &config.log_level);

    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(log_filter))
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(true)
                .with_thread_ids(false)
                .with_thread_names(false)
                .with_file(false)
                .with_line_number(false)
                .with_span_events(FmtSpan::NONE),
        )
        .try_init()
        .expect("Failed to initialize logging");

    // Loud warning when no API password is configured — silent no-auth mode is
    // the most common footgun: any token-bearing request returns a cryptic 500
    // rather than streaming, and operators chase ghosts.
    if config.auth.api_password.is_empty() && !config.warp.enabled {
        tracing::warn!(
            "APP__AUTH__API_PASSWORD is not set — server is running in no-auth mode. \
             Requests that carry an encrypted `?token=...` (or `/_token_/...` path) \
             will be rejected with an explanatory 401, and callers must use direct \
             `?d=<url>&h_*=...` mode. Set APP__AUTH__API_PASSWORD to enable \
             token-based auth."
        );
    }

    if config::proxy_url_is_unused(&config.proxy) && !config.warp.enabled {
        tracing::warn!(
            "APP__PROXY__PROXY_URL is set but not used: upstream servers see this \
             server's own IP address. Set APP__PROXY__ALL_PROXY=true to send all \
             traffic through the proxy, or enable it for single hosts with \
             transport routes."
        );
    }

    // Validate permanent WARP misconfiguration before any client is built.
    let warp_prepared = match warp::prepare_config(&config.warp) {
        Ok(prepared) => prepared,
        Err(msg) => {
            eprintln!("WARP configuration error: {msg}");
            std::process::exit(1);
        }
    };
    if config.warp.enabled {
        if let Err(msg) = warp::validate_api_password(&config.auth.api_password) {
            eprintln!("WARP configuration error: {msg}");
            std::process::exit(1);
        }
        if let Err(msg) = warp::validate_warp_port(&config.warp, config.server.port) {
            eprintln!("WARP configuration error: {msg}");
            std::process::exit(1);
        }
    }
    if let Err(msg) = warp::try_apply_egress(&mut config) {
        eprintln!("WARP configuration error: {msg}");
        std::process::exit(1);
    }
    // With WARP, stop signals are ours from before usque exists until the end:
    // leaving `main` is what kills the child.
    let mut stop = if config.warp.enabled {
        Some(Box::pin(stop_signal()?))
    } else {
        None
    };
    let warp_status_rx = if config.warp.enabled {
        Some(warp::supervisor::start_supervisor_with_prepared(
            config.warp.clone(),
            warp_prepared,
        ))
    } else {
        None
    };

    // Never run with the built-in placeholder password. Generate a random one
    // for this process and print it once at WARN with instructions.
    if let Some(generated) = config::startup_password_replacement(&config.auth.api_password) {
        tracing::warn!(
            "APP__AUTH__API_PASSWORD is not set or uses a well-known placeholder; \
             generated a random password for this run: {generated}. \
             To set a permanent password, start with APP__AUTH__API_PASSWORD=<your-password>"
        );
        config.auth.api_password = generated;
    }

    // Resolve MediaFlow's public IP for {mediaflow_ip} placeholder substitution.
    // Use configured value if present; otherwise auto-detect via ipify/checkip.
    // With WARP enabled the exit IP is tracked live by the supervisor instead.
    let mut forward_cfg = config.forward.clone();
    if forward_cfg.public_ip.is_none() && !config.warp.enabled {
        let ip_detect_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .ok();
        if let Some(client) = ip_detect_client {
            'detect: for url in &["https://api.ipify.org", "https://checkip.amazonaws.com"] {
                if let Ok(resp) = client.get(*url).send().await {
                    if let Ok(text) = resp.text().await {
                        let ip = text.trim().to_string();
                        if !ip.is_empty() {
                            tracing::info!("Detected public IP: {ip}");
                            forward_cfg.public_ip = Some(ip);
                            break 'detect;
                        }
                    }
                }
            }
        }
    }
    // Built once: every worker shares the same caches and sessions.
    let state = app::AppState::new(&config, forward_cfg);

    // Hold back listening while the first WARP connection comes up, but always
    // bind regardless (fail closed if the tunnel is not ready).
    if let Some(mut rx) = warp_status_rx {
        let wait = std::time::Duration::from_secs(config.warp.startup_wait);
        if !wait.is_zero() {
            let connected = tokio::select! {
                _ = async {
                    match stop.as_mut() {
                        Some(stop) => stop.await,
                        None => std::future::pending().await,
                    }
                } => return Ok(()),
                connected = warp::supervisor::wait_for_connected(&mut rx, wait) => connected,
            };
            if !connected {
                tracing::warn!(
                    "WARP did not connect within {} s; starting to listen in fail-closed mode",
                    wait.as_secs()
                );
            }
        }
    }

    tracing::info!(
        "Starting MediaFlow Proxy Light on {}:{}",
        config.server.host,
        config.server.port
    );

    let mut http_server =
        HttpServer::new(move || app::build_app(&state)).workers(config.server.workers);
    if stop.is_some() {
        http_server = http_server.disable_signals();
    }
    let server = http_server
        .bind((config.server.host.as_str(), config.server.port))?
        .run();
    // A signal that arrived since the wait ended is still pending in `stop`.
    if let Some(stop) = stop {
        let handle = server.handle();
        tokio::spawn(async move {
            let graceful = stop.await;
            handle.stop(graceful).await;
        });
    }
    server.await
}
