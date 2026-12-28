//! Black-box acceptance tests for WARP mode (`APP__WARP__ENABLED=true`).
//!
//! The real binary supervises a fake `usque` (`tests/support/fake_usque.py`)
//! and talks to a mock upstream that records whether a connection came through
//! the tunnel or around it.  See `tests/support/mod.rs`.
//!
//! Needs `python3`; no network access, no real usque, no Docker.
//!
//! Run:  cargo test --test warp_mode
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use base64::Engine;
use serde_json::{json, Value};
use support::*;

fn b64(data: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn read_json(path: &std::path::Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn argv(event: &Value) -> Vec<String> {
    let args = event["argv"].as_array().unwrap();
    args.iter()
        .map(|a| a.as_str().unwrap().to_string())
        .collect()
}

/// Command lines of all `usque … socks …` runs.
fn socks_argv(w: &World) -> Vec<Vec<String>> {
    let starts = w.events("start");
    starts
        .iter()
        .filter(|e| e["command"] == "socks")
        .map(argv)
        .collect()
}

fn has_pair(args: &[String], flag: &str, value: &str) -> bool {
    args.windows(2).any(|p| p[0] == flag && p[1] == value)
}

fn assert_never_prompted(w: &World) {
    for call in w.events("register") {
        assert_eq!(
            call["prompted"], false,
            "register must accept the terms and get a fresh path, else it waits for input: {call}"
        );
    }
}

fn tunnel_port_is_open(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

/// One request for every kind of outbound caller: (label, request, upstream path).
fn every_outbound_caller(w: &World, s: &Server, tag: &str) -> Vec<(&'static str, String, String)> {
    let forward = format!("http://canary.localhost:{}/{tag}-fwd/echo", w.mock.canary);
    let named = format!("http://{NAMED_HOST}/{tag}-named/video.bin");
    let plain = |label, path, key, upstream: String| {
        let url = w.url(&upstream);
        (label, s.query(path, &[(key, &url)]), upstream)
    };
    let extractor = |label, host, upstream: String| {
        let url = w.url(&upstream);
        let query = s.query("/extractor/video", &[("host", host), ("d", &url)]);
        (label, query, upstream)
    };
    vec![
        plain(
            "stream",
            "/proxy/stream",
            "d",
            format!("/{tag}-stream/video.bin"),
        ),
        (
            "stream by name",
            s.query("/proxy/stream", &[("d", &named)]),
            format!("/{tag}-named/video.bin"),
        ),
        plain(
            "redirect",
            "/proxy/stream",
            "d",
            format!("/{tag}-redirect/redirect"),
        ),
        plain(
            "HLS manifest",
            "/proxy/hls/manifest.m3u8",
            "d",
            format!("/{tag}-hls/live.m3u8"),
        ),
        plain(
            "HLS segment",
            "/proxy/hls/segment.ts",
            "d",
            format!("/{tag}-segment/seg9.ts"),
        ),
        plain(
            "DASH manifest",
            "/proxy/mpd/manifest.m3u8",
            "d",
            format!("/{tag}-mpd/manifest.mpd"),
        ),
        plain("EPG", "/proxy/epg", "d", format!("/{tag}-epg/epg.xml")),
        plain(
            "playlist builder",
            "/playlist/builder",
            "url",
            format!("/{tag}-list/list.m3u"),
        ),
        (
            "forward",
            s.query("/proxy/forward", &[("d", &forward)]),
            format!("/{tag}-fwd/echo"),
        ),
        extractor(
            "extractor (plain client)",
            "Vidoza",
            format!("/{tag}-vidoza/page.html"),
        ),
        extractor(
            "extractor (browser client)",
            "Doodstream",
            format!("/{tag}-dood/e/echo"),
        ),
    ]
}

fn run_parallel(
    s: &Server,
    calls: Vec<(&'static str, String, String)>,
) -> Vec<(&'static str, String, Resp)> {
    std::thread::scope(|scope| {
        let running: Vec<_> = calls
            .into_iter()
            .map(|(label, query, upstream)| scope.spawn(move || (label, upstream, s.raw(&query))))
            .collect();
        running.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

/// All outbound callers work and use the tunnel.
fn assert_everything_uses_the_tunnel(w: &World, s: &Server, tag: &str) {
    for (label, upstream, resp) in run_parallel(s, every_outbound_caller(w, s, tag)) {
        assert!(
            w.mock.tunnel_saw(&upstream),
            "{label}: upstream was not reached through the tunnel (status {}): {}",
            resp.status,
            resp.text()
        );
        // The mock has no real Doodstream page, so that one ends in an error.
        if label != "extractor (browser client)" {
            assert_eq!(resp.status, 200, "{label}: {}", resp.text());
        }
    }
    for segment in ["seg0.ts", "seg1.ts", "seg2.ts"] {
        let path = format!("/{tag}-hls/{segment}");
        eventually(
            &format!("prefetch of {path} through the tunnel"),
            15,
            || w.mock.tunnel_saw(&path).then_some(()),
        );
    }
    w.mock.assert_no_leak();
}

/// Media URLs of a playlist as a player sees them.
fn media_uris(playlist: &str) -> Vec<String> {
    playlist
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// All outbound callers fail, and nothing reaches the upstream on any path.
fn assert_everything_fails_closed(w: &World, s: &Server, tag: &str) {
    for (label, upstream, resp) in run_parallel(s, every_outbound_caller(w, s, tag)) {
        assert!(
            resp.status >= 400,
            "{label} must fail with WARP down, got {}: {}",
            resp.status,
            resp.text()
        );
        let hits = w.mock.hits();
        assert!(
            !hits.iter().any(|h| h.path.contains(&upstream)),
            "{label}: the upstream was reached with WARP down"
        );
    }
    w.mock.assert_no_leak();
}

// ===========================================================================
// The fake itself (independent of the server; must always pass)
// ===========================================================================

fn socks_connect(port: u16, host: &str, target_port: u16) -> std::io::Result<(TcpStream, u8)> {
    let mut conn = TcpStream::connect(("127.0.0.1", port))?;
    conn.set_read_timeout(Some(Duration::from_secs(5)))?;
    conn.write_all(&[5, 1, 0])?;
    let mut hello = [0u8; 2];
    conn.read_exact(&mut hello)?;
    assert_eq!(hello, [5, 0]);
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&target_port.to_be_bytes());
    conn.write_all(&request)?;
    let mut reply = [0u8; 10];
    conn.read_exact(&mut reply)?;
    Ok((conn, reply[1]))
}

#[test]
fn fake_usque_registers_and_serves_socks() {
    let w = World::new();
    let config = w.path("identity.json");
    let usque = |args: &[&str]| {
        let mut cmd = std::process::Command::new(&w.usque);
        cmd.env_clear()
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .arg("-c")
            .arg(&config)
            .args(args);
        cmd
    };

    // register: writes a complete identity; would prompt for a used path.
    assert!(usque(&["register", "-a", "--jwt", "T"])
        .status()
        .unwrap()
        .success());
    let first = read_json(&config);
    assert_eq!(first, w.events("registered")[0]["identity"]);
    assert_eq!(w.events("register")[0]["jwt"], json!(["T"]));
    assert!(!usque(&["register", "-a"]).status().unwrap().success());
    assert_eq!(w.events("register")[1]["prompted"], true);
    assert_eq!(read_json(&config), first);

    // socks: domain targets, remapping, refusal, a dead tunnel, exit status.
    let port = free_port();
    let port_arg = port.to_string();
    let args = ["socks", "-b", "127.0.0.1", "-p", &port_arg, "--http2"];
    let mut child = usque(&args).env("MARK", "1").spawn().unwrap();
    eventually("the fake listens", 10, || {
        tunnel_port_is_open(port).then_some(())
    });
    assert_eq!(w.last_socks()["identity"], first);
    assert_eq!(w.transports(), ["http2"]);
    assert_eq!(w.events("start")[2]["env"]["MARK"], "1");

    let (mut conn, reply) = socks_connect(port, NAMED_HOST, 80).unwrap();
    assert_eq!(reply, 0);
    conn.write_all(b"GET /x/echo HTTP/1.1\r\n\r\n").unwrap();
    let mut answer = [0u8; 15];
    conn.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"HTTP/1.1 200 OK");
    assert!(w.mock.tunnel_saw("/x/echo"));
    let seen = w.events("connect").pop().unwrap();
    assert_eq!(
        (&seen["host"], &seen["port"]),
        (&json!(NAMED_HOST), &json!(80))
    );

    assert_ne!(socks_connect(port, "example.com", 443).unwrap().1, 0);
    w.tunnel("refuse");
    assert_ne!(socks_connect(port, NAMED_HOST, 80).unwrap().1, 0);
    w.tunnel("hang");
    assert!(
        socks_connect(port, NAMED_HOST, 80).is_err(),
        "no answer expected"
    );
    w.mock.assert_no_leak();

    w.exit_tunnel(0);
    let status = eventually("the fake exits on request", 10, || {
        child.try_wait().unwrap()
    });
    assert_eq!(status.code(), Some(0));
}

/// The leak detectors must detect: a direct request and one through "another
/// proxy" are both recorded.
#[test]
fn mock_upstream_tells_direct_from_tunnelled_connections() {
    let w = World::new();
    w.mock.assert_no_leak();
    assert_eq!(http_get(&w.url("/a/video.bin")).body, video());
    assert_eq!(
        w.mock.leaks().iter().map(|h| h.via).collect::<Vec<_>>(),
        [Via::Canary; 2]
    );
}

// ===========================================================================
// Disabled mode: unchanged (must already pass without the feature)
// ===========================================================================

#[test]
fn disabled_by_default_streams_directly_and_never_starts_usque() {
    let w = World::new();
    let s = w
        .plain_server()
        .env("APP__FORWARD__PUBLIC_IP", "192.0.2.10")
        .env("APP__WARP__BINARY", w.usque.to_str().unwrap())
        .listening();
    s.assert_streams(&w.url("/d/video.bin"));
    s.assert_streams(&w.url("/d/redirect"));
    let manifest = s.get("/proxy/hls/manifest.m3u8", &[("d", &w.url("/d/live.m3u8"))]);
    assert_eq!(manifest.status, 200);
    let segments = media_uris(&manifest.text());
    assert_eq!(segments.len(), 3);
    assert_eq!(http_get(&segments[1]).text(), "segment seg1.ts");
    let ip = s.get("/proxy/ip", &[]);
    assert_eq!(ip.json(), json!({"ip": "192.0.2.10"}));
    assert!(w.mock.hits().iter().all(|h| h.via == Via::Canary));
    s.terminate();
    s.wait_exit("the server stops on SIGTERM", 40);
    assert_eq!(w.events("start"), Vec::<Value>::new());
}

#[test]
fn disabled_mode_ignores_broken_warp_settings_and_keeps_other_proxies() {
    let w = World::new();
    let s = w
        .plain_server()
        .env("APP__FORWARD__PUBLIC_IP", "192.0.2.10")
        .env("APP__WARP__ENABLED", "false")
        .env("APP__WARP__BINARY", "/nonexistent/usque")
        .env("APP__WARP__CONFIG", "{broken")
        .env("APP__WARP__TRANSPORT", "carrier-pigeon")
        .env(
            "APP__PROXY__PROXY_URL",
            &format!("http://127.0.0.1:{}", w.mock.trap),
        )
        .env("APP__PROXY__ALL_PROXY", "true")
        .listening();
    s.assert_streams(&w.url("/d/video.bin"));
    assert!(w
        .mock
        .hits()
        .iter()
        .any(|h| h.via == Via::Trap && h.path.ends_with("/d/video.bin")));
    assert!(w.mock.hits().iter().all(|h| h.via == Via::Trap));
}

#[test]
fn disabled_mode_reports_disabled_status() {
    let w = World::new();
    let s = w
        .plain_server()
        .env("APP__FORWARD__PUBLIC_IP", "192.0.2.10")
        .listening();
    let status = s.status();
    assert_eq!(status["enabled"], false);
    assert_eq!(status["state"], "disabled");
    assert!(matches!(s.raw("/warp/status").status, 401 | 403));
}

// ===========================================================================
// Happy path and identity
// ===========================================================================

#[test]
fn zero_config_registers_connects_and_streams_through_the_tunnel() {
    let w = World::new();
    let s = w.server().listening();
    // With a working network the server only starts listening once it is ready.
    assert_eq!(s.status()["state"], "connected");

    assert_everything_uses_the_tunnel(&w, &s, "up");
    s.assert_streams(&w.url("/a/video.bin"));
    s.assert_streams(&w.url("/a/redirect"));
    s.assert_streams(&w.url("/a/redirect-named"));
    assert!(w.mock.tunnel_saw("/a/video.bin"));

    // A player gets the segments through the rewritten playlist.
    let manifest = s.get("/proxy/hls/manifest.m3u8", &[("d", &w.url("/a/live.m3u8"))]);
    let segments = media_uris(&manifest.text());
    assert_eq!(segments.len(), 3);
    for (n, uri) in segments.iter().enumerate() {
        assert_eq!(http_get(uri).text(), format!("segment seg{n}.ts"));
    }

    // Names are resolved behind the tunnel, not by the host.
    let named = |port: u16| {
        let connects = w.events("connect");
        connects
            .iter()
            .any(|e| e["host"] == NAMED_HOST && e["port"] == port && e["atyp"] == 3)
    };
    assert!(
        named(80),
        "the SOCKS server must be asked for the name itself"
    );
    s.assert_stream_fails(&format!("https://{NAMED_HOST}/a/video.bin"));
    assert!(named(443), "https must use the tunnel as well");

    // Registration: once, on a fresh path, without a team token.
    let registrations = w.events("register");
    assert_eq!(registrations.len(), 1);
    assert_eq!(registrations[0]["jwt"], Value::Null);
    assert_never_prompted(&w);

    // The identity is saved privately and is the one the tunnel uses.
    let saved = read_json(&w.state_file());
    assert_eq!(saved, w.events("registered")[0]["identity"]);
    assert_eq!(mode_of(&w.state_file()), 0o600);
    let tunnel = w.last_socks();
    assert_eq!(tunnel["identity"], saved);
    assert_eq!(
        tunnel["config_mode"].as_u64().unwrap() & 0o077,
        0,
        "the config usque reads holds the private key"
    );

    // How the tunnel was started: loopback only, automatic port, QUIC first.
    assert_eq!(tunnel["bind"], "127.0.0.1");
    assert_ne!(tunnel["port"], 0);
    assert_eq!(tunnel["always_reconnect"], true);
    let runs = socks_argv(&w);
    assert_eq!(runs.len(), 1, "one tunnel process is enough: {runs:?}");
    assert!(!runs[0].contains(&"--http2".to_string()));
    w.mock.assert_no_leak();
}

#[test]
fn works_with_only_the_enable_switch_and_no_state_dir() {
    let w = World::new();
    let s = w.server().unset("APP__WARP__STATE_DIR").connected();
    s.assert_streams(&w.url("/a/video.bin"));
    w.mock.assert_no_leak();
}

/// Compose files and Heroku pass unset optional settings as empty strings.
#[test]
fn empty_optional_settings_count_as_unset() {
    let w = World::new();
    let s = w
        .server()
        .env("APP__WARP__CONFIG", "")
        .env("APP__WARP__TEAM_TOKEN", "")
        .connected();
    s.assert_streams(&w.url("/a/video.bin"));
    let registrations = w.events("register");
    assert_eq!(registrations.len(), 1);
    assert_eq!(registrations[0]["jwt"], Value::Null);
}

#[test]
fn restart_reuses_the_saved_identity() {
    let w = World::new();
    let first = w.server().connected();
    first.terminate();
    first.wait_exit("the first server stops", 40);
    let saved = read_json(&w.state_file());

    let second = w.server().connected();
    second.assert_streams(&w.url("/a/video.bin"));
    assert_eq!(
        w.events("register").len(),
        1,
        "no second device registration"
    );
    let tunnels = w.events("socks");
    assert_eq!(tunnels.len(), 2);
    assert_eq!(tunnels[1]["identity"], saved);
    assert_eq!(read_json(&w.state_file()), saved);
}

#[test]
fn pinned_identity_is_used_without_registration() {
    for encoding in ["raw", "pretty", "base64"] {
        let w = World::new();
        // A valid saved identity is there too; the pinned one wins.
        std::fs::create_dir_all(w.state_file().parent().unwrap()).unwrap();
        std::fs::write(w.state_file(), identity("saved").to_string()).unwrap();
        let pinned = identity("pinned");
        let value = match encoding {
            "raw" => pinned.to_string(),
            "pretty" => serde_json::to_string_pretty(&pinned).unwrap() + "\n",
            _ => b64(pinned.to_string()),
        };
        let s = w.server().env("APP__WARP__CONFIG", &value).connected();
        s.assert_streams(&w.url("/a/video.bin"));
        assert_eq!(
            w.events("register").len(),
            0,
            "{encoding}: must not register"
        );
        let tunnel = w.last_socks();
        for field in ["private_key", "access_token", "id", "endpoint_pub_key"] {
            assert_eq!(
                tunnel["identity"][field], pinned[field],
                "{encoding}: {field}"
            );
        }
        assert_eq!(tunnel["config_mode"].as_u64().unwrap() & 0o077, 0);
        w.mock.assert_no_leak();
    }
}

/// `base64 config.json` on Linux wraps its output at 76 columns.
#[test]
fn pinned_identity_accepts_line_wrapped_base64() {
    let w = World::new();
    let pinned = identity("pinned");
    let encoded = b64(serde_json::to_string_pretty(&pinned).unwrap());
    let wrapped: String = encoded
        .as_bytes()
        .chunks(76)
        .map(|line| String::from_utf8_lossy(line) + "\n")
        .collect();
    let s = w.server().env("APP__WARP__CONFIG", &wrapped).connected();
    s.assert_streams(&w.url("/a/video.bin"));
    assert_eq!(w.events("register").len(), 0);
    assert_eq!(
        w.last_socks()["identity"]["private_key"],
        pinned["private_key"]
    );
}

#[test]
fn team_token_is_passed_to_registration_only() {
    let w = World::new();
    let token = format!("eyJhbGciOiJub25lIn0.{}.sig", uuid::Uuid::new_v4());
    let s = w.server().env("APP__WARP__TEAM_TOKEN", &token).connected();
    s.assert_streams(&w.url("/a/video.bin"));
    let registrations = w.events("register");
    assert_eq!(registrations.len(), 1);
    assert_eq!(registrations[0]["jwt"], json!([token]));
    assert_never_prompted(&w);
    for run in socks_argv(&w) {
        assert!(!run.iter().any(|a| a.contains(&token)));
    }
    assert!(!s.log().contains(&token));
    assert!(!s.status().to_string().contains(&token));
}

#[test]
fn failed_registration_is_retried_with_backoff_until_it_works() {
    let w = World::new();
    // A network error, then a cut-off file with exit status 0, then success.
    w.set("register", json!(["fail", "garbage", "ok"]));
    let s = w.server().env("APP__WARP__STARTUP_WAIT", "0").listening();
    let early = s.status();
    assert_eq!(early["state"], "registering");
    assert_eq!(early["enabled"], true);
    s.assert_stream_fails(&w.url("/early/video.bin"));

    s.wait_state("connected", 40);
    s.assert_streams(&w.url("/a/video.bin"));
    let calls = w.events("register");
    assert_eq!(calls.len(), 3);
    assert_never_prompted(&w);
    let times: Vec<f64> = calls.iter().map(|c| c["t"].as_f64().unwrap()).collect();
    let gaps = [times[1] - times[0], times[2] - times[1]];
    assert!(
        (1.0..5.0).contains(&gaps[0]) && gaps[1] > gaps[0] && gaps[1] < 15.0,
        "expected a doubling backoff from about 2s, got {gaps:?}"
    );
    assert_eq!(
        read_json(&w.state_file()),
        w.events("registered")[0]["identity"]
    );
    w.mock.assert_no_leak();
}

/// Asking again soon after a refusal is how an address gets blocked for good.
#[test]
fn refused_registration_is_not_repeated_soon() {
    std::thread::scope(|scope| {
        for refusal in ["429 Too Many Requests", "403 Forbidden"] {
            scope.spawn(move || {
                let w = World::new();
                w.set("register", json!([refusal, "ok"]));
                let s = w.server().env("APP__WARP__STARTUP_WAIT", "0").listening();
                eventually("the refused registration", 20, || {
                    s.status();
                    (!w.events("exit").is_empty()).then_some(())
                });
                // Ordinary failures are retried after about 2s and 4s; the wait
                // here is at least 15 minutes.  Watch well beyond the former.
                let watch_until = Instant::now() + Duration::from_secs(20);
                while Instant::now() < watch_until {
                    assert_eq!(
                        w.events("register").len(),
                        1,
                        "registered again soon after {refusal}"
                    );
                    std::thread::sleep(Duration::from_millis(200));
                }
                let status = s.status();
                assert_ne!(status["state"], "connected");
                assert_ne!(status["last_error"], Value::Null, "{refusal} is reported");
                assert_eq!(s.raw("/health").status, 200);
                s.assert_stream_fails(&w.url("/a/video.bin"));
                w.mock.assert_no_leak();
            });
        }
    });
}

#[test]
fn failing_tunnels_never_cause_new_registrations_even_across_restarts() {
    let w = World::new();
    w.tunnel("exit:1");
    for (run, attempts) in [(1, 5), (2, 8)] {
        let s = w.server().env("APP__WARP__STARTUP_WAIT", "0").listening();
        s.status();
        eventually("more tunnel attempts", 60, || {
            (w.events("socks").len() >= attempts).then_some(())
        });
        s.terminate();
        s.wait_exit("the server stops", 40);
        assert_eq!(w.events("register").len(), 1, "after run {run}");
    }
    let tunnels = w.events("socks");
    assert!(tunnels
        .iter()
        .all(|t| t["identity"] == tunnels[0]["identity"]));
}

#[test]
fn corrupt_saved_identity_is_replaced() {
    let mut keyless = identity("keyless");
    keyless["private_key"] = json!("");
    let whole = identity("cut").to_string();
    let broken: [(&str, String); 5] = [
        ("empty file", String::new()),
        ("cut off", whole[..whole.len() / 2].into()),
        ("empty object", "{}".into()),
        ("not an object", "null".into()),
        ("empty private key", keyless.to_string()),
    ];
    std::thread::scope(|scope| {
        for (label, content) in &broken {
            scope.spawn(move || {
                let w = World::new();
                std::fs::create_dir_all(w.state_file().parent().unwrap()).unwrap();
                std::fs::write(w.state_file(), content).unwrap();
                let s = w.server().connected();
                s.assert_streams(&w.url("/a/video.bin"));
                assert_eq!(w.events("register").len(), 1, "{label}");
                assert_never_prompted(&w);
                let fresh = &w.events("registered")[0]["identity"];
                assert_eq!(&read_json(&w.state_file()), fresh, "{label}");
                assert_eq!(&w.last_socks()["identity"], fresh, "{label}");
                assert_eq!(mode_of(&w.state_file()), 0o600, "{label}");
            });
        }
    });
}

// ===========================================================================
// Transports and startup
// ===========================================================================

/// Blocked UDP: the QUIC tunnel process runs and its port is open, but nothing
/// ever gets through.
#[test]
fn blocked_udp_falls_back_to_http2() {
    let w = World::new();
    w.set(
        "tunnel",
        json!({"quic": "hang", "http2": "ok", "quic6": "hang"}),
    );
    let s = w.server().env("APP__WARP__STARTUP_WAIT", "1").listening();
    s.wait_state("connecting", 10);
    let status = s.wait_state("connected", 45);
    assert_eq!(status["transport"], "http2");
    s.assert_streams(&w.url("/a/video.bin"));

    let tunnels = w.events("socks");
    assert_eq!(w.transports(), ["quic", "http2"]);
    let tried = tunnels[1]["t"].as_f64().unwrap() - tunnels[0]["t"].as_f64().unwrap();
    assert!(
        (5.0..25.0).contains(&tried),
        "QUIC gets up to 15s to come up, had {tried:.1}s"
    );
    let first = tunnels[0]["pid"].as_u64().unwrap() as u32;
    assert!(!is_running(first), "the unusable QUIC tunnel must be gone");
    w.mock.assert_no_leak();
}

#[test]
fn auto_transport_tries_quic_then_http2_then_quic_over_ipv6() {
    let w = World::new();
    w.set(
        "tunnel",
        json!({"quic": "exit:1", "http2": "exit:0", "quic6": "ok"}),
    );
    let s = w.server().connected();
    s.assert_streams(&w.url("/a/video.bin"));
    assert_eq!(w.transports(), ["quic", "http2", "quic6"]);
}

#[test]
fn fixed_transport_never_uses_the_other_one() {
    let w = World::new();
    let s = w.server().env("APP__WARP__TRANSPORT", "http2").connected();
    assert_eq!(s.status()["transport"], "http2");
    assert_eq!(w.transports(), ["http2"]);
    drop(s);

    let w = World::new();
    w.set(
        "tunnel",
        json!({"quic": "exit:1", "http2": "ok", "quic6": "exit:1"}),
    );
    let _s = w
        .server()
        .env("APP__WARP__TRANSPORT", "quic")
        .env("APP__WARP__STARTUP_WAIT", "0")
        .listening();
    eventually("three attempts", 40, || {
        (w.transports().len() >= 3).then_some(())
    });
    assert!(!w.transports().contains(&"http2".to_string()));
}

#[test]
fn a_tunnel_that_keeps_dying_is_restarted_with_growing_pauses() {
    let w = World::new();
    w.tunnel("exit:0");
    let s = w
        .server()
        .env("APP__WARP__TRANSPORT", "quic")
        .env("APP__WARP__STARTUP_WAIT", "0")
        .listening();
    assert_ne!(s.status()["state"], "connected");
    let times = eventually("five attempts", 60, || {
        let tunnels = w.events("socks");
        (tunnels.len() >= 5).then(|| {
            tunnels
                .iter()
                .map(|t| t["t"].as_f64().unwrap())
                .collect::<Vec<_>>()
        })
    });
    let gaps: Vec<f64> = times.windows(2).map(|p| p[1] - p[0]).collect();
    assert!((0.3..5.0).contains(&gaps[0]), "first pause: {gaps:?}");
    assert!(
        gaps[3] >= 1.5 * gaps[0] && gaps[3] < 30.0,
        "pauses must grow: {gaps:?}"
    );
    assert_ne!(s.status()["state"], "connected");
    assert_eq!(s.raw("/health").status, 200);
    assert_eq!(w.events("register").len(), 1, "the identity is still good");
}

#[test]
fn listens_after_startup_wait_although_warp_is_down() {
    let w = World::new();
    w.tunnel("hang");
    let s = w.server().env("APP__WARP__STARTUP_WAIT", "3").spawn();
    eventually("a tunnel is attempted", 15, || {
        w.events("listening").pop().map(drop)
    });
    s.wait_listening(20);
    let waited = s.spawned.elapsed();
    assert!(
        waited >= Duration::from_millis(2900),
        "must wait STARTUP_WAIT for the first connection, waited {waited:?}"
    );
    assert_eq!(s.raw("/health").status, 200, "/health is public");
    let status = s.status();
    assert_eq!(status["enabled"], true);
    assert_eq!(status["state"], "connecting");
    assert_eq!(status["connected_since"], Value::Null);
    assert_eq!(status["exit_ip"], Value::Null);
    s.assert_stream_fails(&w.url("/a/video.bin"));
    let ip = s.get("/proxy/ip", &[]);
    assert!(ip.status >= 400, "no exit IP is known: {}", ip.text());
    w.mock.assert_no_leak();
}

/// Answers of captive portals and of a host that is not on WARP.
const NOT_WARP: [&str; 6] = [
    "",
    "fl=1\nip=203.0.113.9\ncolo=TST\nwarp=off\n",
    "<html><body>Log in to the Wi-Fi: warp=on</body></html>",
    "fl=1\nip=203.0.113.9\nnotwarp=on\n",
    "fl=1\nip=203.0.113.9\nuag=warp=on\nwarp=off\n",
    "fl=1\nip=203.0.113.9\nwarp=online\n",
];

#[test]
fn only_warp_on_or_plus_counts_as_connected() {
    let w = World::new();
    w.mock.set_trace(NOT_WARP[0]);
    let s = w.server().env("APP__WARP__STARTUP_WAIT", "0").listening();
    for body in NOT_WARP {
        w.mock.set_trace(body);
        let seen = w.mock.probes();
        eventually("two more probes", 40, || {
            assert_ne!(
                s.status()["state"],
                "connected",
                "accepted as WARP: {body:?}"
            );
            (w.mock.probes() >= seen + 2).then_some(())
        });
        assert_ne!(
            s.status()["state"],
            "connected",
            "accepted as WARP: {body:?}"
        );
    }
    w.mock.set_trace(&trace("plus", "198.51.100.99"));
    let status = s.wait_state("connected", 60);
    assert_eq!(status["exit_ip"], "198.51.100.99");
    w.mock.assert_no_leak();
}

/// Only WARP-authenticated traffic may be routed: a SOCKS port that works but
/// is not on WARP is as good as down.
#[test]
fn requests_fail_while_the_tunnel_is_not_on_warp() {
    let w = World::new();
    w.mock.set_trace(&trace("off", "203.0.113.9"));
    let s = w.server().env("APP__WARP__STARTUP_WAIT", "0").listening();
    assert_ne!(s.status()["state"], "connected");
    eventually("a probe", 20, || (w.mock.probes() >= 1).then_some(()));
    s.assert_stream_fails(&w.url("/a/video.bin"));
    assert!(!w.mock.tunnel_saw("/a/video.bin"));
    w.mock.assert_no_leak();
}

// ===========================================================================
// Outages
// ===========================================================================

#[test]
fn refusing_tunnel_fails_closed_and_recovers() {
    let w = World::new();
    let s = w.server().connected();
    assert_everything_uses_the_tunnel(&w, &s, "before");

    w.tunnel("refuse");
    assert_everything_fails_closed(&w, &s, "down");
    s.wait_not_connected(45);
    assert_everything_fails_closed(&w, &s, "reported");
    assert_eq!(s.raw("/health").status, 200);

    w.tunnel("ok");
    let status = s.wait_state("connected", 75);
    assert!(status["restarts"].as_u64().unwrap() >= 1, "{status}");
    assert_everything_uses_the_tunnel(&w, &s, "after");
    assert_eq!(w.events("register").len(), 1);
}

#[test]
fn dead_tunnel_process_fails_closed_and_recovers() {
    let w = World::new();
    let s = w.server().connected();
    assert_everything_uses_the_tunnel(&w, &s, "before");

    w.tunnel("exit:1");
    eventually("the tunnel process is gone", 10, || {
        (!w.events("exit").is_empty()).then_some(())
    });
    assert_everything_fails_closed(&w, &s, "down");
    let ip = s.get("/proxy/ip", &[]);
    assert!(
        ip.status >= 400 || ip.json() == json!({"ip": EXIT_IP}),
        "{}",
        ip.text()
    );
    w.mock.assert_no_leak();
    assert_eq!(s.raw("/health").status, 200);

    w.tunnel("ok");
    s.wait_state("connected", 60);
    assert_everything_uses_the_tunnel(&w, &s, "after");
}

/// Packets silently dropped, as after a network change: pooled connections are
/// stuck, new ones never complete.
#[test]
fn stalled_tunnel_fails_closed_and_resumes() {
    let w = World::new();
    let s = w.server().connected();
    s.assert_streams(&w.url("/before/video.bin"));

    w.tunnel("hang");
    s.assert_stream_fails(&w.url("/down/video.bin"));
    let manifest = s.get(
        "/proxy/hls/manifest.m3u8",
        &[("d", &w.url("/down/live.m3u8"))],
    );
    assert!(manifest.status >= 400, "{}", manifest.text());
    w.mock.assert_no_leak();

    w.tunnel("ok");
    eventually("streaming works again", 60, || {
        let resp = s.get("/proxy/stream", &[("d", &w.url("/after/video.bin"))]);
        (resp.status == 200 && resp.body == video()).then_some(())
    });
    s.wait_state("connected", 45);
    w.mock.assert_no_leak();
}

#[test]
fn other_proxies_routes_and_no_proxy_open_no_way_out() {
    let w = World::new();
    let trap = format!("http://127.0.0.1:{}", w.mock.trap);
    let routes = json!({
        "http://127.0.0.1*": {"proxy": false},
        "all://canary.localhost*": {"proxy": true, "proxy_url": trap},
        "all://media.warp.invalid": {"proxy": false, "verify_ssl": false},
    });
    let s = w
        .server()
        .env("APP__PROXY__PROXY_URL", &trap)
        .env("APP__PROXY__ALL_PROXY", "true")
        .env("APP__PROXY__TRANSPORT_ROUTES", &routes.to_string())
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        // Keeps a server that honours NO_PROXY from asking the internet.
        .env("APP__FORWARD__PUBLIC_IP", "192.0.2.10")
        .connected();
    assert_everything_uses_the_tunnel(&w, &s, "up");
    w.tunnel("exit:1");
    eventually("the tunnel process is gone", 10, || {
        (!w.events("exit").is_empty()).then_some(())
    });
    assert_everything_fails_closed(&w, &s, "down");
}

#[test]
fn any_exit_of_the_tunnel_process_is_handled_at_once() {
    let w = World::new();
    let s = w.server().connected();
    for (round, how) in ["SIGKILL", "status 0", "status 1"].iter().enumerate() {
        let ip = format!("198.51.100.{}", 20 + round);
        w.mock.set_trace(&trace("on", &ip));
        let before = w.events("socks").len();
        let restarts = s.status()["restarts"].as_u64().unwrap();
        match *how {
            "SIGKILL" => w.kill_tunnel(),
            "status 0" => w.exit_tunnel(0),
            _ => w.exit_tunnel(1),
        }
        eventually(&format!("a new tunnel after {how}"), 15, || {
            (w.events("socks").len() > before).then_some(())
        });
        let status = eventually(&format!("a counted restart after {how}"), 30, || {
            let status = s.status();
            (status["state"] == "connected" && status["restarts"].as_u64() > Some(restarts))
                .then_some(status)
        });
        s.assert_streams(&w.url(&format!("/round{round}/video.bin")));
        // The new connection may have a new address; stale ones break debrid links.
        assert_eq!(status["exit_ip"], ip, "after {how}");
        assert_eq!(s.get("/proxy/ip", &[]).json(), json!({ "ip": ip }));
    }
    assert_eq!(w.events("register").len(), 1);
    w.mock.assert_no_leak();
}

#[test]
fn usque_missing_at_runtime_is_survived() {
    let w = World::new();
    let s = w.server().connected();
    std::fs::remove_file(&w.usque).unwrap();
    w.kill_tunnel();
    s.wait_not_connected(20);
    s.assert_stream_fails(&w.url("/down/video.bin"));
    assert_eq!(s.raw("/health").status, 200);
    assert!(s.exited().is_none(), "not fatal once running");
    w.mock.assert_no_leak();

    w.install_usque();
    s.wait_state("connected", 60);
    s.assert_streams(&w.url("/a/video.bin"));
    w.mock.assert_no_leak();
}

#[test]
fn losing_the_tunnel_mid_stream_ends_the_response() {
    let w = World::new();
    let s = w.server().connected();
    let request = s.query("/proxy/stream", &[("d", &w.url("/a/endless"))]);
    let url = format!("http://127.0.0.1:{}{request}", s.port);
    runtime().block_on(async {
        let mut resp = client().get(url).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut received = 0;
        while received < 100_000 {
            received += resp.chunk().await.unwrap().expect("stream goes on").len();
        }
        w.kill_tunnel();
        let end = async { while let Ok(Some(_)) = resp.chunk().await {} };
        tokio::time::timeout(Duration::from_secs(15), end)
            .await
            .expect("the client must not be left hanging");
    });
    w.mock.assert_no_leak();
    s.wait_state("connected", 45);
    s.assert_streams(&w.url("/a/video.bin"));
}

#[test]
fn three_failed_probes_in_a_row_restart_the_tunnel_but_two_do_not() {
    let w = World::new();
    let s = w.server().connected();
    let off = trace("off", "203.0.113.9");
    let started = w.events("socks").len();
    let restarts = s.status()["restarts"].as_u64().unwrap();

    let seen = w.mock.probes();
    w.mock.next_probes(2, &off);
    eventually("two failed and three good probes", 45, || {
        (w.mock.probes() >= seen + 5).then_some(())
    });
    assert_eq!(
        w.events("socks").len(),
        started,
        "two failures are tolerated; probes at {:?}, tunnel exits {:?}",
        w.mock.probe_times(),
        w.events("exit")
    );
    let status = s.wait_state("connected", 10);
    assert_eq!(status["restarts"], restarts);

    let seen = w.mock.probes();
    w.mock.set_trace(&off);
    eventually("the tunnel is restarted", 60, || {
        (w.events("socks").len() > started).then_some(())
    });
    let failed = w.mock.probes() - seen;
    assert!(failed >= 3, "restarted after only {failed} failed probes");
    w.mock.set_trace(&trace("on", EXIT_IP));
    let status = s.wait_state("connected", 60);
    assert!(status["restarts"].as_u64().unwrap() > restarts);
}

/// Probing is traffic towards Cloudflare; by default it is once a minute.
#[test]
fn default_probe_interval_is_one_minute() {
    let w = World::new();
    let s = w.server().unset("APP__WARP__PROBE_INTERVAL").connected();
    let (seen, since) = (w.mock.probes(), Instant::now());
    eventually("the next probe", 90, || {
        (w.mock.probes() > seen).then_some(())
    });
    let pause = since.elapsed().as_secs_f64();
    assert!(
        (45.0..80.0).contains(&pause),
        "probed after {pause:.0}s instead of about 60s"
    );
    assert_eq!(s.status()["state"], "connected");
}

// ===========================================================================
// Good manners towards upstreams, with and without WARP
// ===========================================================================

fn in_both_modes(check: impl Fn(&World, &Server)) {
    let w = World::new();
    let direct = w
        .plain_server()
        .env("APP__FORWARD__PUBLIC_IP", "192.0.2.10")
        .listening();
    check(&w, &direct);
    drop(direct);

    let w = World::new();
    let s = w.server().connected();
    check(&w, &s);
    w.mock.assert_no_leak();
}

#[test]
fn redirect_loops_end_after_at_most_ten_redirects() {
    in_both_modes(|w, s| {
        s.assert_streams(&w.url("/chain/hop-4"));
        for (n, endpoint) in [
            "/proxy/stream",
            "/proxy/hls/segment.ts",
            "/proxy/epg",
            "/proxy/hls/manifest.m3u8",
        ]
        .iter()
        .enumerate()
        {
            let path = format!("/l{n}/loop");
            let resp = s.get(endpoint, &[("d", &w.url(&path))]);
            assert!(resp.status >= 400, "{endpoint}: {}", resp.status);
            let hits = w.mock.hits();
            let requests = hits.iter().filter(|h| h.path.ends_with(&path)).count();
            assert!(
                (1..=11).contains(&requests),
                "{endpoint}: the upstream got {requests} requests from one redirect loop"
            );
        }
    });
}

/// Segments that are byte ranges of one file: fetching "the segment" without
/// the range downloads the whole file, once per segment.
#[test]
fn byterange_playlists_never_cause_whole_file_downloads() {
    in_both_modes(|w, s| {
        let load = |path: &str| {
            let resp = s.get("/proxy/hls/manifest.m3u8", &[("d", &w.url(path))]);
            assert_eq!(resp.status, 200);
            media_uris(&resp.text())
        };
        let uris = load("/r/ranges.m3u8");
        assert_eq!(uris.len(), 3);
        // Prefetching for a playlist loaded later is done, so any prefetch for
        // the first one has been sent long before.
        load("/later/live.m3u8");
        eventually("prefetch of the later playlist", 15, || {
            let hits = w.mock.hits();
            hits.iter()
                .any(|h| h.path.ends_with("/later/seg2.ts"))
                .then_some(())
        });
        let whole_file = || {
            let hits = w.mock.hits();
            hits.into_iter()
                .filter(|h| h.path.ends_with("/r/video.bin") && h.range.is_none())
                .count()
        };
        assert_eq!(whole_file(), 0, "loading the playlist fetched whole files");

        // What the player asks for still works, range by range.
        let part = http_get_range(&uris[0], Some("bytes=1000-50999"));
        assert_eq!(part.status, 206);
        assert!(part.body == video()[1000..51_000]);
        assert_eq!(whole_file(), 0);
    });
}

// ===========================================================================
// Fatal misconfiguration
// ===========================================================================

#[test]
fn misconfiguration_stops_the_server_with_a_clear_message() {
    let marker = "LEAKMARK1234567890";
    let cut = format!("{{\"private_key\": \"{marker}");
    let cases: Vec<(&str, &str, String, &str)> = vec![
        (
            "missing binary",
            "APP__WARP__BINARY",
            "/nonexistent/bin/usque".into(),
            "usque",
        ),
        (
            "transport",
            "APP__WARP__TRANSPORT",
            "carrier-pigeon".into(),
            "transport",
        ),
        ("cut-off JSON", "APP__WARP__CONFIG", cut.clone(), "config"),
        (
            "base64 of cut-off JSON",
            "APP__WARP__CONFIG",
            b64(&cut),
            "config",
        ),
        (
            "neither JSON nor base64",
            "APP__WARP__CONFIG",
            format!("%% {marker} %%"),
            "config",
        ),
    ];
    let encoded_cut = &b64(&cut);
    std::thread::scope(|scope| {
        for (label, var, value, mention) in &cases {
            scope.spawn(move || {
                let w = World::new();
                let s = w.server().env(var, value).spawn();
                let status = s.wait_exit(&format!("{label}: the server refuses to start"), 20);
                assert!(!status.success(), "{label}: exit status must not be 0");
                let log = s.log();
                let lower = log.to_lowercase();
                assert!(
                    lower.contains("warp") && lower.contains(mention),
                    "{label}: the message must name the setting: {log}"
                );
                for secret in [marker, encoded_cut, &w.password] {
                    assert!(
                        !log.contains(secret),
                        "{label}: the message shows a secret: {log}"
                    );
                }
                assert!(w.events("start").is_empty(), "{label}: usque was started");
                w.mock.assert_no_leak();
            });
        }
    });
}

/// An open proxy on a shared WARP address would be abused and get blocked.
#[test]
fn warp_mode_refuses_missing_and_well_known_passwords() {
    let example = concat!(env!("CARGO_MANIFEST_DIR"), "/config-example.toml");
    let cases = [
        ("empty", Some(""), None),
        ("unset", None, None),
        ("the built-in default", Some("changeme"), None),
        ("the documented example", Some("your-password"), None),
        ("the example config file", None, Some(example)),
    ];
    std::thread::scope(|scope| {
        for (label, password, config) in cases {
            scope.spawn(move || {
                let w = World::new();
                let mut launch = w.server().unset("APP__AUTH__API_PASSWORD");
                if let Some(password) = password {
                    launch = launch.env("APP__AUTH__API_PASSWORD", password);
                }
                if let Some(config) = config {
                    launch = launch.env("CONFIG_PATH", config);
                }
                let s = launch.spawn();
                let status = s.wait_exit(&format!("{label}: the server refuses to start"), 20);
                assert!(!status.success(), "{label}: exit status must not be 0");
                let log = s.log().to_lowercase();
                assert!(
                    log.contains("api_password") && log.contains("warp"),
                    "{label}: the message must name the setting and why: {log}"
                );
                assert!(w.events("start").is_empty(), "{label}: usque was started");
            });
        }
    });
}

/// Without WARP the old behaviour stays.
#[test]
fn disabled_mode_still_starts_without_a_password_of_its_own() {
    for password in [None, Some(""), Some("changeme")] {
        let w = World::new();
        let mut launch = w
            .plain_server()
            .env("APP__FORWARD__PUBLIC_IP", "192.0.2.10")
            .unset("APP__AUTH__API_PASSWORD");
        if let Some(password) = password {
            launch = launch.env("APP__AUTH__API_PASSWORD", password);
        }
        launch.listening();
    }
}

// ===========================================================================
// Status, secrets, addresses, ports
// ===========================================================================

#[test]
fn status_needs_the_api_password_and_reports_the_connection() {
    let w = World::new();
    let s = w.server().connected();
    for denied in [
        "/warp/status",
        "/warp/status?api_password=",
        "/warp/status?api_password=wrong",
    ] {
        let resp = s.raw(denied);
        assert!(
            matches!(resp.status, 401 | 403),
            "{denied}: {}",
            resp.status
        );
        assert!(!resp.text().contains(EXIT_IP) && !resp.text().contains("connected"));
    }
    assert_eq!(s.raw("/health").status, 200);

    let status = s.status();
    for key in [
        "enabled",
        "state",
        "transport",
        "exit_ip",
        "colo",
        "connected_since",
        "restarts",
        "last_error",
    ] {
        assert!(status.get(key).is_some(), "missing `{key}` in {status}");
    }
    assert_eq!(status["enabled"], true);
    assert_eq!(status["state"], "connected");
    assert_eq!(status["transport"], "quic");
    assert_eq!(status["exit_ip"], EXIT_IP);
    assert_eq!(status["colo"], COLO);
    assert_ne!(status["connected_since"], Value::Null);
    assert_eq!(status["restarts"], 0);
}

#[test]
fn proxy_ip_is_the_exit_ip_without_a_lookup() {
    let w = World::new();
    let s = w.server().connected();
    assert_eq!(s.get("/proxy/ip", &[]).json(), json!({"ip": EXIT_IP}));
    w.mock.assert_no_leak();
}

/// `/proxy/forward` replaces `{mediaflow_ip}` with the address upstreams see.
#[test]
fn forward_placeholder_is_the_exit_ip() {
    let w = World::new();
    let s = w.server().connected();
    let url = format!("http://{NAMED_HOST}/f/echo?ip={{mediaflow_ip}}");
    assert_eq!(s.get("/proxy/forward", &[("d", &url)]).status, 200);
    assert!(
        w.mock.tunnel_saw(&format!("/f/echo?ip={EXIT_IP}")),
        "upstream saw {:?}",
        w.mock.hits()
    );
}

#[test]
fn warp_secrets_stay_out_of_logs_status_and_the_child_environment() {
    let w = World::new();
    w.set("noisy", json!(true)); // usque prints every secret it was given
    w.set("register", json!(["fail", "ok"]));
    let token = format!("team-{}", uuid::Uuid::new_v4());
    let s = w
        .server()
        .env("APP__WARP__TEAM_TOKEN", &token)
        .env("APP__LOG_LEVEL", "debug,actix_http::h1=off")
        .env("APP__WARP__STARTUP_WAIT", "0")
        .listening();
    let mut statuses = String::new();
    let mut observe = |s: &Server| statuses += &s.status().to_string();
    eventually("the failed registration", 15, || {
        observe(&s);
        (!w.events("exit").is_empty()).then_some(())
    });
    observe(&s);
    s.wait_state("connected", 60);
    observe(&s);
    let tunnels = w.events("socks").len();
    w.tunnel("exit:1"); // the last line usque prints now holds the private key
    eventually("the tunnel failed to start twice", 30, || {
        observe(&s);
        (w.events("socks").len() >= tunnels + 2).then_some(())
    });
    observe(&s);

    let identity = w.events("registered")[0]["identity"].clone();
    let private_key = identity["private_key"].as_str().unwrap();
    let access_token = identity["access_token"].as_str().unwrap();
    let log = s.log();
    for (name, secret) in [
        ("private_key", private_key),
        ("access_token", access_token),
        ("team token", &token),
    ] {
        assert!(!log.contains(secret), "{name} is in the log");
        assert!(!statuses.contains(secret), "{name} is in the status");
    }
    assert_child_environment_is_clean(&w, &[&token, private_key, access_token]);
}

#[test]
fn pinned_identity_stays_out_of_logs_status_and_the_child_environment() {
    let w = World::new();
    let pinned = identity("pinned");
    let encoded = b64(pinned.to_string());
    let s = w
        .server()
        .env("APP__WARP__CONFIG", &encoded)
        .env("APP__LOG_LEVEL", "debug,actix_http::h1=off")
        .connected();
    let secrets = [
        encoded.as_str(),
        pinned["private_key"].as_str().unwrap(),
        pinned["access_token"].as_str().unwrap(),
    ];
    let (log, status) = (s.log(), s.status().to_string());
    for secret in secrets {
        assert!(!log.contains(secret) && !status.contains(secret));
    }
    assert_child_environment_is_clean(&w, &secrets);
    for run in socks_argv(&w) {
        assert!(!secrets
            .iter()
            .any(|secret| run.iter().any(|a| a.contains(secret))));
    }
}

fn assert_child_environment_is_clean(w: &World, secrets: &[&str]) {
    let starts = w.events("start");
    assert!(!starts.is_empty());
    for start in starts {
        for (name, value) in start["env"].as_object().unwrap() {
            let upper = name.to_uppercase();
            assert!(!upper.ends_with("_PROXY"), "{name} reaches usque");
            assert!(
                !["PASSWORD", "TOKEN", "WARP__CONFIG"]
                    .iter()
                    .any(|w| upper.contains(w)),
                "{name} reaches usque"
            );
            let value = value.as_str().unwrap();
            for secret in secrets.iter().chain([&w.password.as_str()]) {
                assert!(!value.contains(secret), "a secret reaches usque in {name}");
            }
        }
    }
}

/// Clients send the password in the query string, so request logging counts.
#[test]
fn api_password_never_appears_in_the_log() {
    let w = World::new();
    let s = w.server().connected();
    s.assert_streams(&w.url("/a/video.bin"));
    w.tunnel("refuse");
    s.assert_stream_fails(&w.url("/b/video.bin"));
    s.get("/proxy/hls/manifest.m3u8", &[("d", &w.url("/b/live.m3u8"))]);
    assert!(!s.status().to_string().contains(&w.password));
    let log = s.log();
    let line = log.lines().find(|l| l.contains(&w.password));
    assert_eq!(line, None, "the API password is in the log");
}

#[test]
fn a_configured_port_is_used_for_every_start() {
    let w = World::new();
    let port = free_port();
    let s = w
        .server()
        .env("APP__WARP__PORT", &port.to_string())
        .connected();
    w.kill_tunnel();
    eventually("a second tunnel", 15, || {
        (w.events("socks").len() >= 2).then_some(())
    });
    s.wait_state("connected", 45);
    for run in socks_argv(&w) {
        assert!(has_pair(&run, "-p", &port.to_string()), "{run:?}");
        assert!(has_pair(&run, "-b", "127.0.0.1"), "{run:?}");
    }
    s.assert_streams(&w.url("/a/video.bin"));
}

// ===========================================================================
// Shutdown
// ===========================================================================

fn assert_no_tunnel_left(w: &World) {
    for tunnel in w.events("socks") {
        let pid = tunnel["pid"].as_u64().unwrap() as u32;
        eventually("the tunnel process is gone", 5, || {
            (!is_running(pid)).then_some(())
        });
        let port = tunnel["port"].as_u64().unwrap() as u16;
        assert!(!tunnel_port_is_open(port), "port {port} is still open");
    }
}

#[test]
fn sigterm_stops_the_server_and_the_tunnel() {
    // Also with a tunnel process that does not react to SIGTERM.
    for stubborn in [false, true] {
        let w = World::new();
        w.set("ignore_sigterm", json!(stubborn));
        let s = w.server().connected();
        s.assert_streams(&w.url("/a/video.bin"));
        s.terminate();
        s.wait_exit("the server stops on SIGTERM", 40);
        assert_no_tunnel_left(&w);
        assert!(!s.is_listening());
        assert_eq!(
            read_json(&w.state_file()),
            w.events("registered")[0]["identity"]
        );
    }
}

/// A platform may stop the dyno while it still waits for the first connection.
#[test]
fn sigterm_during_the_startup_wait_leaves_nothing_behind() {
    let w = World::new();
    w.tunnel("hang");
    let s = w.server().env("APP__WARP__STARTUP_WAIT", "120").spawn();
    eventually("a tunnel is attempted", 15, || {
        w.events("listening").pop().map(drop)
    });
    assert!(!s.is_listening(), "still waiting for WARP");
    let asked = Instant::now();
    s.terminate();
    s.wait_exit("the server stops while starting up", 20);
    assert!(asked.elapsed() < Duration::from_secs(20));
    assert_no_tunnel_left(&w);
}

// ===========================================================================
// Heroku image
// ===========================================================================

#[test]
fn heroku_image_installs_verified_usque_and_enables_warp() {
    const MODULE: &str = "github.com/Diniboy1123/usque";
    // The commit of the v5.0.0 tag.
    const COMMIT: &str = "671805cc9fd54748ace416710c886d556fb33bd0";
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/Dockerfile.heroku");
    let source: String = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| match l.trim_end().strip_suffix('\\') {
            Some(continued) => format!("{continued} "),
            None => format!("{l}\n"),
        })
        .collect();
    let lines: Vec<&str> = source
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    assert!(source.contains("usque"), "usque is not installed");

    // Built from source at the pinned commit, never a prebuilt download.
    assert!(
        !source.contains("releases/download"),
        "a prebuilt release is downloaded"
    );
    for l in lines.iter().filter(|l| l.contains("usque")) {
        let fetches = ["curl", "wget", "http://", "https://", "git clone"];
        assert!(
            !fetches.iter().any(|f| l.contains(f)),
            "usque is fetched outside the Go module system: {l}"
        );
    }
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("ADD") && l.contains("://")),
        "a file is downloaded with ADD"
    );
    let mentions = source.matches(MODULE).count();
    let pinned = source
        .split_whitespace()
        .filter(|word| word.trim_end_matches(';') == format!("{MODULE}@{COMMIT}"))
        .count();
    assert!(mentions > 0, "{MODULE} is not built");
    assert_eq!(pinned, mentions, "every fetch of usque must name {COMMIT}");

    // Go's checksum database must stay on.
    for off in [
        "GONOSUMDB",
        "GONOSUMCHECK",
        "GOSUMDB",
        "GOPRIVATE",
        "GOINSECURE",
        "-insecure",
    ] {
        assert!(!source.contains(off), "{off} weakens module verification");
    }

    let stages: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].starts_with("FROM"))
        .collect();
    let go_install = |l: &&str| {
        l.starts_with("RUN")
            && l.contains("go install")
            && l.contains(&format!("{MODULE}@{COMMIT}"))
    };
    let install = lines.iter().position(go_install);
    let install = install.expect("no `go install` of usque at the pinned commit");
    let go_start = *stages.iter().rfind(|&&i| i < install).unwrap();
    let go_end = *stages
        .iter()
        .find(|&&i| i > install)
        .expect("usque must be built in a stage of its own");
    let words: Vec<&str> = lines[go_start].split_whitespace().collect();
    let tag = words[1].strip_prefix("golang:").unwrap_or("");
    let version = tag.split('-').next().unwrap();
    let exact = version.split('.').count() == 3
        && version
            .split('.')
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    assert!(
        exact,
        "the Go stage needs an exact golang version: {}",
        lines[go_start]
    );
    assert!(
        words.len() == 4 && words[2].eq_ignore_ascii_case("as"),
        "the Go stage needs a name: {}",
        lines[go_start]
    );
    let name = words[3];

    let last_stage = lines.iter().rposition(|l| l.starts_with("FROM")).unwrap();
    let runtime = &lines[last_stage..];
    assert!(
        runtime.iter().any(|l| l.contains("usque")),
        "usque is missing in the runtime stage"
    );
    // The binary in the image is the one that stage built.
    let copy = runtime.iter().find_map(|l| {
        let words: Vec<&str> = l.split_whitespace().collect();
        match words[..] {
            ["COPY", from, source, target]
                if from == format!("--from={name}") && target.ends_with("/usque") =>
            {
                Some(source)
            }
            _ => None,
        }
    });
    let built = copy.expect("the runtime stage must copy usque from the Go stage");
    assert!(
        built == "/go/bin/usque"
            || lines[go_start..go_end]
                .iter()
                .any(|l| l.contains(&format!("/go/bin/usque {built}"))),
        "{built} is not the result of `go install`"
    );
    let replaced = runtime
        .iter()
        .any(|l| l.starts_with("RUN") && l.contains("usque"));
    assert!(
        !replaced,
        "the runtime stage changes usque after copying it"
    );
    let enabled = runtime.iter().filter(|l| l.starts_with("ENV")).any(|l| {
        l.contains("APP__WARP__ENABLED=true") || l.contains("APP__WARP__ENABLED=\"true\"")
    });
    assert!(enabled, "WARP must be on by default in the Heroku image");
    for secret in ["APP__WARP__CONFIG=", "APP__WARP__TEAM_TOKEN="] {
        assert!(!source.contains(secret), "{secret} is baked into the image");
    }
    let cmd = lines.iter().rfind(|l| l.starts_with("CMD")).unwrap();
    assert!(
        cmd.contains("PORT") && cmd.contains("exec"),
        "the server must get $PORT and SIGTERM: {cmd}"
    );
}
