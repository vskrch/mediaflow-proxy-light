//! C FFI bridge for embedding MediaFlow Proxy in iOS apps.
//!
//! Feature-gated behind `ffi`. Exposes a C-compatible API that Swift can call
//! via a bridging header (`include/mediaflow_ffi.h` is the documented contract).
//! Each running `MediaflowServer` owns a `tokio` runtime on a dedicated
//! background thread.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use actix_web::HttpServer;
use tokio::sync::oneshot;

use crate::app::{build_app, AppState};
use crate::config::{is_placeholder_password, Config};

#[cfg(test)]
mod tests;

/// How long `stop` lets in-flight requests finish before dropping them.
const STOP_GRACE_SECS: u64 = 2;

// ---------------------------------------------------------------------------
// Log callback
// ---------------------------------------------------------------------------

type LogCallbackFn = unsafe extern "C" fn(*const c_char, *mut c_void);

struct LogCallbackState {
    cb: LogCallbackFn,
    userdata: *mut c_void,
}

// SAFETY: The caller is responsible for ensuring userdata lifetime and thread safety.
unsafe impl Send for LogCallbackState {}

static LOG_CALLBACK: Mutex<Option<LogCallbackState>> = Mutex::new(None);

/// Deliver one bridge lifecycle message to the registered callback.
///
/// The lock is held during the call so that, once the callback has been cleared
/// or replaced, the old `userdata` is never used again.
fn fire_log(line: &str) {
    let guard = LOG_CALLBACK.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(ref state) = *guard {
        if let Ok(cstr) = CString::new(line) {
            // SAFETY: `cb` and `userdata` were registered together by the caller,
            // and `cstr` outlives the call.
            unsafe { (state.cb)(cstr.as_ptr(), state.userdata) };
        }
    }
}

// ---------------------------------------------------------------------------
// C-compatible types
// ---------------------------------------------------------------------------

/// Status codes returned by FFI functions.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaflowStatus {
    Ok = 0,
    ErrConfig = 1,
    ErrBind = 2,
    ErrAlreadyRunning = 3,
    ErrNotRunning = 4,
    ErrInternal = 5,
}

/// Configuration passed from Swift/ObjC into `mediaflow_server_create`.
/// All string pointers must remain valid until `mediaflow_server_create` returns.
#[repr(C)]
pub struct MediaflowConfig {
    /// Bind host, e.g. `"127.0.0.1"`. NULL → `"127.0.0.1"`.
    pub host: *const c_char,
    /// Bind port. 0 → let OS choose.
    pub port: u16,
    /// API password string. NULL or empty → no auth.
    pub api_password: *const c_char,
    /// Ignored: the bridge always uses the in-memory cache.
    pub redis_url: *const c_char,
    /// Reserved, ignored.
    pub config_json: *const c_char,
}

// ---------------------------------------------------------------------------
// Server handle
// ---------------------------------------------------------------------------

/// Opaque server handle returned to the caller.
pub struct MediaflowServer {
    /// Settings and the running server. Held for the whole of start and stop,
    /// which serialises them.
    state: Mutex<HandleState>,
    // Outside the lock so that status queries never block.
    is_running: Arc<AtomicBool>,
    actual_port: AtomicU16,
}

struct HandleState {
    host: String,
    port: u16,
    api_password: String,
    running: Option<Running>,
}

struct Running {
    shutdown: oneshot::Sender<()>,
    thread: JoinHandle<()>,
}

type StartError = (MediaflowStatus, String);

/// The proxy configuration for a bridge server: environment defaults with the
/// handle's host, port and password.
fn build_config(host: &str, port: u16, api_password: &str) -> Result<Config, StartError> {
    let mut cfg =
        Config::from_env().map_err(|e| (MediaflowStatus::ErrConfig, format!("config: {e}")))?;

    if cfg.warp.enabled {
        return Err((
            MediaflowStatus::ErrConfig,
            "WARP is enabled, but the FFI bridge cannot run the WARP supervisor; \
             refusing to start so that no traffic bypasses WARP"
                .to_string(),
        ));
    }
    if is_placeholder_password(api_password) {
        return Err((
            MediaflowStatus::ErrConfig,
            "api_password is a well-known placeholder; pass your own, or NULL/\"\" for no auth"
                .to_string(),
        ));
    }

    cfg.server.host = host.to_string();
    cfg.server.port = port;
    cfg.auth.api_password = api_password.to_string();
    Ok(cfg)
}

/// Run the server until `shutdown` fires, then return with the port released.
async fn serve(
    cfg: Config,
    ready: mpsc::SyncSender<Result<u16, StartError>>,
    shutdown: oneshot::Receiver<()>,
    is_running: Arc<AtomicBool>,
) {
    let state = AppState::new(&cfg, cfg.forward.clone());
    let server = HttpServer::new(move || build_app(&state))
        // actix panics on zero workers, which would abort the host app.
        .workers(cfg.server.workers.max(1))
        // The host application owns the process signals.
        .disable_signals()
        .shutdown_timeout(STOP_GRACE_SECS)
        .bind((cfg.server.host.as_str(), cfg.server.port));

    let server = match server {
        Ok(s) => s,
        Err(e) => {
            let _ = ready.send(Err((MediaflowStatus::ErrBind, format!("bind: {e}"))));
            return;
        }
    };
    let port = server
        .addrs()
        .first()
        .map(|a| a.port())
        .unwrap_or(cfg.server.port);

    let server = server.run();
    let handle = server.handle();
    tokio::pin!(server);

    is_running.store(true, Ordering::SeqCst);
    let _ = ready.send(Ok(port));

    tokio::select! {
        _ = &mut server => {
            is_running.store(false, Ordering::SeqCst);
            fire_log("[ffi] Server exited unexpectedly");
        }
        // The server must be polled while it stops, or `stop` does nothing.
        _ = shutdown => {
            let _ = tokio::join!(handle.stop(true), &mut server);
            is_running.store(false, Ordering::SeqCst);
        }
    }
}

impl MediaflowServer {
    fn state(&self) -> MutexGuard<'_, HandleState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn running(&self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }

    fn port(&self) -> u16 {
        if self.running() {
            self.actual_port.load(Ordering::SeqCst)
        } else {
            0
        }
    }

    fn start(&self) -> Result<(String, u16), StartError> {
        let mut state = self.state();
        if let Some(previous) = state.running.take() {
            if self.running() {
                state.running = Some(previous);
                return Err((
                    MediaflowStatus::ErrAlreadyRunning,
                    "server is already running".to_string(),
                ));
            }
            // It exited on its own; reap the thread.
            let _ = previous.thread.join();
        }

        let cfg = build_config(&state.host, state.port, &state.api_password)?;
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (shutdown, shutdown_rx) = oneshot::channel();
        let is_running = Arc::clone(&self.is_running);

        let thread = std::thread::Builder::new()
            .name("mediaflow-server".to_string())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build();
                match runtime {
                    Ok(rt) => {
                        rt.block_on(serve(cfg, ready_tx, shutdown_rx, is_running));
                        // Do not let a stuck DNS lookup hold up `stop`.
                        rt.shutdown_timeout(Duration::from_secs(1));
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err((
                            MediaflowStatus::ErrInternal,
                            format!("tokio runtime: {e}"),
                        )));
                    }
                }
            })
            .map_err(|e| (MediaflowStatus::ErrInternal, format!("thread: {e}")))?;

        match ready_rx.recv() {
            Ok(Ok(port)) => {
                self.actual_port.store(port, Ordering::SeqCst);
                state.running = Some(Running { shutdown, thread });
                Ok((state.host.clone(), port))
            }
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                let _ = thread.join();
                Err((MediaflowStatus::ErrInternal, "channel closed".to_string()))
            }
        }
    }

    /// Stop the server and wait until its port is free.
    fn stop(&self) -> MediaflowStatus {
        let mut state = self.state();
        let Some(running) = state.running.take() else {
            return MediaflowStatus::ErrNotRunning;
        };
        let was_running = self.running();
        let _ = running.shutdown.send(());
        let joined = running.thread.join();
        self.is_running.store(false, Ordering::SeqCst);
        match (was_running, joined) {
            (_, Err(_)) => MediaflowStatus::ErrInternal,
            (false, Ok(())) => MediaflowStatus::ErrNotRunning,
            (true, Ok(())) => MediaflowStatus::Ok,
        }
    }
}

// ---------------------------------------------------------------------------
// FFI functions
// ---------------------------------------------------------------------------

/// Create a new server handle.
///
/// Returns a heap-allocated `MediaflowServer` pointer, or NULL if `cfg` is NULL
/// or holds a string that is not UTF-8.
/// The caller must eventually pass the pointer to `mediaflow_server_destroy`.
///
/// # Safety
///
/// `cfg` must be NULL or point to a valid `MediaflowConfig` whose `host` and
/// `api_password` are each NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_server_create(
    cfg: *const MediaflowConfig,
) -> *mut MediaflowServer {
    let Some(cfg) = cfg.as_ref() else {
        fire_log("[ffi] mediaflow_server_create: null config");
        return std::ptr::null_mut();
    };

    let string = |ptr: *const c_char, default: &str| {
        if ptr.is_null() {
            Some(default.to_string())
        } else {
            CStr::from_ptr(ptr).to_str().ok().map(str::to_string)
        }
    };
    // An unreadable password must not silently become "no auth".
    let (Some(host), Some(api_password)) =
        (string(cfg.host, "127.0.0.1"), string(cfg.api_password, ""))
    else {
        fire_log("[ffi] mediaflow_server_create: invalid UTF-8 in host or api_password");
        return std::ptr::null_mut();
    };

    Box::into_raw(Box::new(MediaflowServer {
        state: Mutex::new(HandleState {
            host,
            port: cfg.port,
            api_password,
            running: None,
        }),
        is_running: Arc::new(AtomicBool::new(false)),
        actual_port: AtomicU16::new(0),
    }))
}

/// Start the proxy server on a background thread.
///
/// Blocks until the server is bound and ready to accept connections.
/// Returns `MediaflowStatus::Ok` on success.
///
/// # Safety
///
/// `srv` must be NULL or a live handle from `mediaflow_server_create`.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_server_start(srv: *mut MediaflowServer) -> MediaflowStatus {
    let Some(server) = srv.as_ref() else {
        return MediaflowStatus::ErrConfig;
    };
    // Logged after `start` has released the handle lock.
    match server.start() {
        Ok((host, port)) => {
            fire_log(&format!("[ffi] Server listening on {host}:{port}"));
            MediaflowStatus::Ok
        }
        Err((status, message)) => {
            fire_log(&format!("[ffi] Start failed: {message}"));
            status
        }
    }
}

/// Stop the server. Returns once the port has been released.
///
/// # Safety
///
/// `srv` must be NULL or a live handle from `mediaflow_server_create`.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_server_stop(srv: *mut MediaflowServer) -> MediaflowStatus {
    let Some(server) = srv.as_ref() else {
        return MediaflowStatus::ErrConfig;
    };
    let status = server.stop();
    if status == MediaflowStatus::Ok {
        fire_log("[ffi] Server stopped");
    }
    status
}

/// Stop the server if it is running, then free the handle.
///
/// # Safety
///
/// `srv` must be NULL or a live handle from `mediaflow_server_create` that no
/// other thread is using. It is invalid after this call.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_server_destroy(srv: *mut MediaflowServer) {
    if !srv.is_null() {
        let _ = mediaflow_server_stop(srv);
        drop(Box::from_raw(srv));
    }
}

/// Returns `true` if the server is currently running.
///
/// # Safety
///
/// `srv` must be NULL or a live handle from `mediaflow_server_create`.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_server_is_running(srv: *const MediaflowServer) -> bool {
    srv.as_ref().is_some_and(MediaflowServer::running)
}

/// Returns the bound port (useful when `port` was 0), or 0 when not running.
///
/// # Safety
///
/// `srv` must be NULL or a live handle from `mediaflow_server_create`.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_server_port(srv: *const MediaflowServer) -> u16 {
    srv.as_ref().map_or(0, MediaflowServer::port)
}

/// Set a callback for the bridge's lifecycle messages. Pass NULL to clear.
///
/// # Safety
///
/// `cb` must be safe to call from any thread with `userdata`, which must stay
/// valid until the callback is cleared or replaced. `cb` must not call any
/// `mediaflow_*` function.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_set_log_callback(
    cb: Option<LogCallbackFn>,
    userdata: *mut c_void,
) {
    let mut guard = LOG_CALLBACK.lock().unwrap_or_else(PoisonError::into_inner);
    *guard = cb.map(|f| LogCallbackState { cb: f, userdata });
}

/// Returns the base proxy URL as a heap-allocated C string, or NULL when the
/// server is not running.
///
/// Caller must pass the returned pointer to `mediaflow_free_string`.
///
/// # Safety
///
/// `srv` must be NULL or a live handle from `mediaflow_server_create`.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_get_proxy_url(srv: *const MediaflowServer) -> *mut c_char {
    let Some(server) = srv.as_ref() else {
        return std::ptr::null_mut();
    };
    let state = server.state();
    let port = server.port();
    if port == 0 {
        return std::ptr::null_mut();
    }
    let url = format!("http://{}:{port}", state.host);
    CString::new(url).map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Free a C string previously returned by an FFI function.
///
/// # Safety
///
/// `ptr` must be NULL or a string returned by this library and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

/// Persist the handle's host, port and password as JSON to the given file path.
///
/// # Safety
///
/// `srv` must be NULL or a live handle from `mediaflow_server_create`, and
/// `path` NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_save_config(
    srv: *const MediaflowServer,
    path: *const c_char,
) -> MediaflowStatus {
    let Some(server) = srv.as_ref() else {
        return MediaflowStatus::ErrConfig;
    };
    if path.is_null() {
        return MediaflowStatus::ErrConfig;
    }
    let Ok(path) = CStr::from_ptr(path).to_str() else {
        return MediaflowStatus::ErrConfig;
    };

    let json = {
        let state = server.state();
        serde_json::json!({
            "host": state.host,
            "port": state.port,
            "api_password": state.api_password,
        })
    };

    match std::fs::write(path, json.to_string()) {
        Ok(_) => MediaflowStatus::Ok,
        Err(e) => {
            fire_log(&format!("[ffi] save_config failed: {e}"));
            MediaflowStatus::ErrInternal
        }
    }
}

/// Load a JSON config snapshot into a stopped server handle.
///
/// # Safety
///
/// `srv` must be NULL or a live handle from `mediaflow_server_create`, and
/// `path` NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn mediaflow_load_config(
    srv: *mut MediaflowServer,
    path: *const c_char,
) -> MediaflowStatus {
    let Some(server) = srv.as_ref() else {
        return MediaflowStatus::ErrConfig;
    };
    if path.is_null() {
        return MediaflowStatus::ErrConfig;
    }
    let Ok(path) = CStr::from_ptr(path).to_str() else {
        return MediaflowStatus::ErrConfig;
    };

    // The lock is held until the values are applied, so a concurrent start
    // cannot slip in between.
    let mut state = server.state();
    if server.running() {
        return MediaflowStatus::ErrAlreadyRunning;
    }

    let parsed: Result<serde_json::Value, _> = match std::fs::read_to_string(path) {
        Ok(data) => serde_json::from_str(&data),
        Err(e) => {
            drop(state);
            fire_log(&format!("[ffi] load_config read failed: {e}"));
            return MediaflowStatus::ErrInternal;
        }
    };
    let v = match parsed {
        Ok(v) => v,
        Err(e) => {
            drop(state);
            fire_log(&format!("[ffi] load_config parse failed: {e}"));
            return MediaflowStatus::ErrConfig;
        }
    };

    let port = match v["port"].as_u64().map(u16::try_from) {
        Some(Ok(port)) => Some(port),
        Some(Err(_)) => return MediaflowStatus::ErrConfig,
        None => None,
    };
    if let Some(port) = port {
        state.port = port;
    }
    if let Some(host) = v["host"].as_str() {
        state.host = host.to_string();
    }
    if let Some(password) = v["api_password"].as_str() {
        state.api_password = password.to_string();
    }

    MediaflowStatus::Ok
}
