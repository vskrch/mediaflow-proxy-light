//! Lifecycle tests through the C API.
//!
//! The bridge reads the process environment, which other unit tests mutate, so
//! each test runs in a child copy of the test binary with a clean environment.

use super::*;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};

const CHILD_MARKER: &str = "MEDIAFLOW_FFI_TEST_CHILD";
const PASSWORD: &str = "ffi-secret";

/// Returns true in the child, which should run the test body.
fn in_child(name: &str, env: &[(&str, &str)]) -> bool {
    if std::env::var_os(CHILD_MARKER).is_some() {
        return true;
    }
    let module = module_path!().split_once("::").map_or("", |(_, m)| m);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child.args(["--exact", "--nocapture", &format!("{module}::{name}")]);
    for (key, _) in std::env::vars() {
        let upper = key.to_ascii_uppercase();
        if key.starts_with("APP__")
            || upper.ends_with("_PROXY")
            || key == "CONFIG_PATH"
            || key == "PORT"
        {
            child.env_remove(key);
        }
    }
    child.env(CHILD_MARKER, "1").envs(env.iter().copied());
    let output = child.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "child test {name} failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

struct Server(*mut MediaflowServer);

// SAFETY: every bridge function used from several threads is thread-safe.
unsafe impl Sync for Server {}

impl Server {
    fn new(port: u16, password: Option<&str>) -> Self {
        let password = password.map(|p| CString::new(p).unwrap());
        let config = MediaflowConfig {
            host: std::ptr::null(),
            port,
            api_password: password.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            redis_url: std::ptr::null(),
            config_json: std::ptr::null(),
        };
        let handle = unsafe { mediaflow_server_create(&config) };
        assert!(!handle.is_null());
        Server(handle)
    }

    fn start(&self) -> MediaflowStatus {
        unsafe { mediaflow_server_start(self.0) }
    }

    fn stop(&self) -> MediaflowStatus {
        unsafe { mediaflow_server_stop(self.0) }
    }

    fn port(&self) -> u16 {
        unsafe { mediaflow_server_port(self.0) }
    }

    fn running(&self) -> bool {
        unsafe { mediaflow_server_is_running(self.0) }
    }

    fn url(&self) -> Option<String> {
        let ptr = unsafe { mediaflow_get_proxy_url(self.0) };
        if ptr.is_null() {
            return None;
        }
        let url = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { mediaflow_free_string(ptr) };
        Some(url)
    }

    fn load(&self, path: &std::path::Path) -> MediaflowStatus {
        let path = CString::new(path.to_str().unwrap()).unwrap();
        unsafe { mediaflow_load_config(self.0, path.as_ptr()) }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        unsafe { mediaflow_server_destroy(self.0) };
    }
}

fn connect(port: u16) -> std::io::Result<TcpStream> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(20))?;
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    Ok(stream)
}

/// GET `path`, returning the status code and the raw response.
fn get(port: u16, path: &str) -> (u16, String) {
    let mut stream = connect(port).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let response = String::from_utf8_lossy(&response).into_owned();
    let status = response.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, response)
}

/// A mock upstream answering every request with `body`.  With `hold`, it sends
/// the body as the start of a much longer one and keeps the connection open.
fn upstream(content_type: &'static str, body: &'static str, hold: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                let length = if hold { 1_000_000 } else { body.len() };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n\
                     Content-Length: {length}\r\nConnection: close\r\n\r\n{body}"
                );
                if hold {
                    std::thread::sleep(Duration::from_secs(60));
                }
            });
        }
    });
    url
}

fn assert_port_free(port: u16) {
    assert!(connect(port).is_err(), "port {port} still accepts");
    TcpListener::bind(("127.0.0.1", port)).expect("port must be free");
}

#[test]
fn serves_the_same_routes_as_the_binary() {
    let env = [("APP__FORWARD__PUBLIC_IP", "203.0.113.7")];
    if !in_child("serves_the_same_routes_as_the_binary", &env) {
        return;
    }
    let server = Server::new(0, None);
    assert_eq!(server.start(), MediaflowStatus::Ok);
    let port = server.port();
    assert_eq!(server.url().unwrap(), format!("http://127.0.0.1:{port}"));

    assert_eq!(get(port, "/health").0, 200);

    let (status, response) = get(port, "/proxy/ip");
    assert_eq!(status, 200, "{response}");
    assert!(response.contains("203.0.113.7"), "{response}");

    let origin = upstream("text/plain", "from-upstream", false);
    let (status, response) = get(port, &format!("/proxy/stream?d={origin}/file"));
    assert_eq!(status, 200, "{response}");
    assert!(response.contains("from-upstream"), "{response}");

    #[cfg(feature = "hls")]
    {
        let origin = upstream(
            "application/vnd.apple.mpegurl",
            "#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:6,\nseg0.ts\n#EXT-X-ENDLIST\n",
            false,
        );
        let (status, response) = get(
            port,
            &format!("/proxy/hls/manifest.m3u8?d={origin}/index.m3u8"),
        );
        assert_eq!(status, 200, "{response}");
        assert!(response.contains("/proxy/hls/segment"), "{response}");
    }

    assert_eq!(get(port, "/metrics").0, 200);
}

#[test]
fn no_password_means_no_auth() {
    // The environment's password must not apply either.
    let env = [("APP__AUTH__API_PASSWORD", "from-env")];
    if !in_child("no_password_means_no_auth", &env) {
        return;
    }
    for password in [None, Some("")] {
        let server = Server::new(0, password);
        assert_eq!(server.start(), MediaflowStatus::Ok);
        let origin = upstream("text/plain", "open", false);
        let (status, response) = get(server.port(), &format!("/proxy/stream?d={origin}/f"));
        assert_eq!(status, 200, "{response}");
    }
}

#[test]
fn password_is_enforced_and_placeholders_are_refused() {
    if !in_child("password_is_enforced_and_placeholders_are_refused", &[]) {
        return;
    }
    let server = Server::new(0, Some(PASSWORD));
    assert_eq!(server.start(), MediaflowStatus::Ok);
    let origin = upstream("text/plain", "secret-body", false);
    let path = format!("/proxy/stream?d={origin}/f");
    assert_eq!(get(server.port(), &path).0, 401);
    assert_eq!(
        get(server.port(), &format!("{path}&api_password=wrong")).0,
        401
    );
    assert_eq!(
        get(server.port(), &format!("{path}&api_password={PASSWORD}")).0,
        200
    );

    for placeholder in ["changeme", "your-password"] {
        let server = Server::new(0, Some(placeholder));
        assert_eq!(server.start(), MediaflowStatus::ErrConfig);
        assert!(!server.running());
    }
}

#[test]
fn stop_frees_the_port_and_restart_works() {
    if !in_child("stop_frees_the_port_and_restart_works", &[]) {
        return;
    }
    let first = Server::new(0, None);
    assert_eq!(first.stop(), MediaflowStatus::ErrNotRunning);
    assert_eq!(first.start(), MediaflowStatus::Ok);
    let port = first.port();
    assert_eq!(get(port, "/health").0, 200);
    assert_eq!(first.stop(), MediaflowStatus::Ok);
    assert!(!first.running());
    assert_eq!(first.port(), 0);
    assert_eq!(first.url(), None);
    assert_port_free(port);
    assert_eq!(first.stop(), MediaflowStatus::ErrNotRunning);
    drop(first);

    let server = Server::new(port, None);
    for _ in 0..3 {
        assert_eq!(server.start(), MediaflowStatus::Ok);
        assert_eq!(server.port(), port);
        assert_eq!(get(port, "/health").0, 200);
        assert_eq!(server.stop(), MediaflowStatus::Ok);
        assert_port_free(port);
    }

    // Destroying a running server stops it too.
    assert_eq!(server.start(), MediaflowStatus::Ok);
    drop(server);
    assert_port_free(port);
}

#[test]
fn stop_cuts_off_a_stream_in_progress() {
    if !in_child("stop_cuts_off_a_stream_in_progress", &[]) {
        return;
    }
    let server = Server::new(0, None);
    assert_eq!(server.start(), MediaflowStatus::Ok);
    let port = server.port();
    let origin = upstream("video/mp2t", "first-bytes", true);
    let mut client = connect(port).unwrap();
    write!(
        client,
        "GET /proxy/stream?d={origin}/live HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    )
    .unwrap();
    let mut head = [0u8; 16];
    client.read_exact(&mut head).unwrap();

    let started = std::time::Instant::now();
    assert_eq!(server.stop(), MediaflowStatus::Ok);
    assert!(started.elapsed() < Duration::from_secs(20));
    let mut rest = Vec::new();
    // Closed or reset, but not left open until the read times out.
    if let Err(e) = client.read_to_end(&mut rest) {
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{e}");
    }
    assert_port_free(port);
}

#[test]
fn double_start_is_refused() {
    if !in_child("double_start_is_refused", &[]) {
        return;
    }
    for _ in 0..5 {
        let server = Server::new(0, None);
        let server = &server;
        let mut results = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..4)
                .map(|_| scope.spawn(move || server.start()))
                .collect();
            threads
                .into_iter()
                .map(|t| t.join().unwrap() as i32)
                .collect::<Vec<_>>()
        });
        results.sort_unstable();
        assert_eq!(results, [0, 3, 3, 3]);
        assert!(server.running());
        assert_eq!(server.start(), MediaflowStatus::ErrAlreadyRunning);
        assert_eq!(server.stop(), MediaflowStatus::Ok);
    }
}

#[test]
fn load_config_is_refused_while_running() {
    if !in_child("load_config_is_refused_while_running", &[]) {
        return;
    }
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), r#"{"api_password":"loaded"}"#).unwrap();

    let server = Server::new(0, None);
    assert_eq!(server.start(), MediaflowStatus::Ok);
    assert_eq!(server.load(file.path()), MediaflowStatus::ErrAlreadyRunning);
    assert_eq!(server.stop(), MediaflowStatus::Ok);

    assert_eq!(server.load(file.path()), MediaflowStatus::Ok);
    assert_eq!(server.start(), MediaflowStatus::Ok);
    assert_eq!(get(server.port(), "/proxy/ip").0, 401);
    assert_eq!(server.stop(), MediaflowStatus::Ok);

    std::fs::write(file.path(), r#"{"host":"0.0.0.0","port":70000}"#).unwrap();
    assert_eq!(server.load(file.path()), MediaflowStatus::ErrConfig);
    assert_eq!(unsafe { (*server.0).state() }.host, "127.0.0.1");
}

#[test]
fn warp_is_refused() {
    if !in_child("warp_is_refused", &[("APP__WARP__ENABLED", "true")]) {
        return;
    }
    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    unsafe extern "C" fn record(line: *const c_char, _: *mut c_void) {
        let line = CStr::from_ptr(line).to_string_lossy().into_owned();
        LINES.lock().unwrap().push(line);
    }
    unsafe { mediaflow_set_log_callback(Some(record), std::ptr::null_mut()) };

    let server = Server::new(0, Some(PASSWORD));
    assert_eq!(server.start(), MediaflowStatus::ErrConfig);
    assert!(!server.running());
    let lines = LINES.lock().unwrap();
    assert!(lines.iter().any(|l| l.contains("WARP")), "{lines:?}");
}
