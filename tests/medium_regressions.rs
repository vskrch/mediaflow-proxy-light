//! Oracle regression tests for review findings (6), (7) and (11).
//!
//! Run: cargo test --test medium_regressions

use std::process::Command;

use mediaflow_proxy_light::config::Config;

#[cfg(feature = "xtream")]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
#[cfg(feature = "xtream")]
use mediaflow_proxy_light::xtream::auth::{encode_username_token, parse_username_with_upstream};
#[cfg(feature = "xtream")]
use mediaflow_proxy_light::xtream::proxy::rewrite_urls_for_api;
#[cfg(feature = "xtream")]
use serde_json::{json, Value};

// ===========================================================================
// (6) XC API rewrite handles formatted JSON and preserves unrelated fields
// ===========================================================================

#[cfg(feature = "xtream")]
#[test]
fn xc_api_rewrite_handles_formatted_json_and_preserves_unrelated_fields() {
    const UPSTREAM: &str = "http://panel.example:8080/";
    const MEDIAFLOW: &str = "https://media.example/mf";
    const USER: &str = "alice";
    const API_PASSWORD: &str = "pw123";

    let token = encode_username_token(UPSTREAM, USER, Some(API_PASSWORD));

    // Pretty-printed JSON: whitespace after `:` must not stop the username
    // rewrite, escaped slashes are valid JSON, and unknown fields must survive
    // with their values (including strings containing the username segment).
    let body = r#"{
  "user_info": {
    "username": "alice",
    "password": "secret",
    "auth": 1,
    "status": "Active",
    "is_trial": "0",
    "active_cons": "1",
    "max_connections": "2"
  },
  "server_info": {
    "url": "panel.example",
    "port": "8080",
    "https_port": "8443",
    "server_protocol": "http",
    "timezone": "Europe/Paris"
  },
  "streams": [
    "http://panel.example:8080/live/alice/pw123/7.ts",
    "http:\/\/panel.example:8080\/movie\/alice\/pw123\/8.mp4"
  ],
  "hls": "http://panel.example:8080/live/alice/pw123/9.m3u8",
  "message": "Welcome /alice/ to the panel",
  "external_icon": "https://cdn.example/static/alice/icon.png",
  "owner": "alice",
  "ids": [1, 2, 3],
  "active": true,
  "empty": null
}"#;

    let rewritten = rewrite_urls_for_api(body, UPSTREAM, MEDIAFLOW, USER, Some(API_PASSWORD));
    let value: Value = serde_json::from_str(&rewritten)
        .unwrap_or_else(|e| panic!("rewritten body must remain valid JSON: {e}\n{rewritten}"));

    // The player-facing username field is rewritten to the packed token.
    assert_eq!(value["user_info"]["username"], json!(token));

    // All other user/server fields are preserved verbatim.
    assert_eq!(value["user_info"]["password"], json!("secret"));
    assert_eq!(value["user_info"]["auth"], json!(1));
    assert_eq!(value["user_info"]["status"], json!("Active"));
    assert_eq!(value["user_info"]["is_trial"], json!("0"));
    assert_eq!(value["user_info"]["active_cons"], json!("1"));
    assert_eq!(value["user_info"]["max_connections"], json!("2"));
    assert_eq!(
        value["server_info"],
        json!({
            "url": "panel.example",
            "port": "8080",
            "https_port": "8443",
            "server_protocol": "http",
            "timezone": "Europe/Paris"
        })
    );

    // Stream URLs are routed through MediaFlow with the packed username.
    assert_eq!(
        value["streams"][0],
        json!(format!("{MEDIAFLOW}/live/{token}/pw123/7.ts"))
    );
    assert_eq!(
        value["streams"][1],
        json!(format!("{MEDIAFLOW}/movie/{token}/pw123/8.mp4"))
    );
    assert_eq!(
        value["hls"],
        json!(format!("{MEDIAFLOW}/live/{token}/pw123/9.m3u8"))
    );

    // Unrelated fields, even ones containing `/<username>/` or hostnames,
    // must not be rewritten as if they were stream URLs.
    assert_eq!(value["message"], json!("Welcome /alice/ to the panel"));
    assert_eq!(
        value["external_icon"],
        json!("https://cdn.example/static/alice/icon.png")
    );
    assert_eq!(value["owner"], json!("alice"));
    assert_eq!(value["ids"], json!([1, 2, 3]));
    assert_eq!(value["active"], json!(true));
    assert_eq!(value["empty"], json!(null));
}

// ===========================================================================
// (7) XC username encode/parse roundtrip edge cases
// ===========================================================================

#[cfg(feature = "xtream")]
fn assert_credentials(
    token: &str,
    expected_base: &str,
    expected_username: &str,
    expected_password: Option<&str>,
) {
    let creds = parse_username_with_upstream(token)
        .unwrap_or_else(|e| panic!("token {token} failed to parse: {e}"));
    assert_eq!(creds.upstream_base, expected_base, "token {token}");
    assert_eq!(creds.actual_username, expected_username, "token {token}");
    assert_eq!(
        creds.api_password.as_deref(),
        expected_password,
        "token {token}"
    );
}

#[cfg(feature = "xtream")]
fn assert_roundtrip(base: &str, username: &str, password: Option<&str>) {
    let token = encode_username_token(base, username, password);
    let expected_base = format!("{base}/");
    assert_credentials(&token, &expected_base, username, password);
}

#[cfg(feature = "xtream")]
#[test]
fn xc_username_roundtrip_numeric_short_username_without_port_and_password() {
    for username in ["7", "42", "12345"] {
        assert_roundtrip("http://panel.example", username, Some("s3cret"));
    }
}

#[cfg(feature = "xtream")]
#[test]
fn xc_username_roundtrip_and_parse_keep_explicit_port_cases() {
    for (base, username, password) in [
        ("http://panel.example:8080", "alice", Some("s3cret")),
        ("http://panel.example:8080", "12345", Some("s3cret")),
        ("http://panel.example:8080", "alice", None),
        ("http://panel.example:8080", "12345", None),
        ("https://panel.example:8443", "42", Some("s3cret")),
        ("http://panel.example", "alice", Some("s3cret")),
        ("http://panel.example", "12345", None),
    ] {
        assert_roundtrip(base, username, password);
    }

    // Existing base64 new-format tokens with an explicit port keep parsing.
    for (combined, username, password) in [
        ("http://panel.example:8080:alice", "alice", None),
        (
            "http://panel.example:8080:alice:s3cret",
            "alice",
            Some("s3cret"),
        ),
        (
            "http://panel.example:8080:12345:s3cret",
            "12345",
            Some("s3cret"),
        ),
        ("http://panel.example:8080:12345", "12345", None),
    ] {
        let token = URL_SAFE_NO_PAD.encode(combined);
        assert_credentials(&token, "http://panel.example:8080/", username, password);
    }
}

// ===========================================================================
// (11) Config::from_env rejects zero workers gracefully
// ===========================================================================

const CONFIG_CHILD_ENV: &str = "MEDIUM_REGRESSIONS_CONFIG_CHILD";

#[test]
fn config_from_env_rejects_zero_workers() {
    let mut cmd = Command::new(std::env::current_exe().expect("current test executable"));
    cmd.args([
        "--exact",
        "config_zero_workers_child",
        "--nocapture",
        "--test-threads=1",
    ]);
    // The child gets a clean APP__ environment so this cannot race with (or
    // be affected by) environment reads in other tests.
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_uppercase();
        if upper.starts_with("APP__")
            || matches!(upper.as_str(), "CONFIG_PATH" | "PORT" | CONFIG_CHILD_ENV)
        {
            cmd.env_remove(&name);
        }
    }
    cmd.env(CONFIG_CHILD_ENV, "1")
        .env("APP__SERVER__WORKERS", "0");

    let output = cmd.output().expect("spawn isolated config child");
    assert!(
        output.status.success(),
        "isolated Config::from_env check failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn config_zero_workers_child() {
    if std::env::var_os(CONFIG_CHILD_ENV).is_none() {
        return;
    }

    let err = match Config::from_env() {
        Ok(cfg) => panic!(
            "Config::from_env() accepted APP__SERVER__WORKERS=0 (workers={})",
            cfg.server.workers
        ),
        Err(err) => err.to_string(),
    };
    assert!(
        err.to_lowercase().contains("worker"),
        "zero-worker error should identify server.workers, got: {err}"
    );

    // A non-zero worker count must still be accepted.
    std::env::set_var("APP__SERVER__WORKERS", "2");
    let cfg = Config::from_env().expect("Config::from_env() must accept workers=2");
    assert_eq!(cfg.server.workers, 2);
}
