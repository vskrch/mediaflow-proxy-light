//! Speed test provider implementations.

use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

use crate::proxy::stream::StreamManager;

// ---------------------------------------------------------------------------
// Common types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedTestConfig {
    pub test_duration_secs: u32,
    /// Location name → test file URL.
    pub test_urls: HashMap<String, String>,
    pub user_info: Option<UserInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub ip: Option<String>,
    pub isp: Option<String>,
    pub country: Option<String>,
}

// ---------------------------------------------------------------------------
// Real-Debrid
// ---------------------------------------------------------------------------

pub fn real_debrid_config() -> SpeedTestConfig {
    let mut rng = rand::rng();
    let r: f64 = rng.random();

    let base_urls: &[(&str, &str)] = &[
        (
            "AMS",
            "https://45.download.real-debrid.com/speedtest/testDefault.rar/",
        ),
        (
            "RBX",
            "https://rbx.download.real-debrid.com/speedtest/test.rar/",
        ),
        (
            "LON1",
            "https://lon1.download.real-debrid.com/speedtest/test.rar/",
        ),
        (
            "HKG1",
            "https://hkg1.download.real-debrid.com/speedtest/test.rar/",
        ),
        (
            "SGP1",
            "https://sgp1.download.real-debrid.com/speedtest/test.rar/",
        ),
        (
            "SGPO1",
            "https://sgpo1.download.real-debrid.com/speedtest/test.rar/",
        ),
        (
            "TYO1",
            "https://tyo1.download.real-debrid.com/speedtest/test.rar/",
        ),
        (
            "LAX1",
            "https://lax1.download.real-debrid.com/speedtest/test.rar/",
        ),
        (
            "TLV1",
            "https://tlv1.download.real-debrid.com/speedtest/test.rar/",
        ),
        (
            "MUM1",
            "https://mum1.download.real-debrid.com/speedtest/test.rar/",
        ),
        (
            "JKT1",
            "https://jkt1.download.real-debrid.com/speedtest/test.rar/",
        ),
        (
            "Cloudflare",
            "https://45.download.real-debrid.cloud/speedtest/testCloudflare.rar/",
        ),
    ];

    let test_urls: HashMap<String, String> = base_urls
        .iter()
        .map(|(name, base)| (name.to_string(), format!("{base}{r:.16}")))
        .collect();

    SpeedTestConfig {
        test_duration_secs: 10,
        test_urls,
        user_info: None,
    }
}

// ---------------------------------------------------------------------------
// AllDebrid
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AllDebridResponse {
    status: String,
    data: Option<AllDebridData>,
}

#[derive(Debug, Deserialize)]
struct AllDebridData {
    ip: Option<String>,
    isp: Option<String>,
    country: Option<String>,
    servers: Vec<AllDebridServer>,
}

#[derive(Debug, Deserialize)]
struct AllDebridServer {
    name: String,
    url: String,
}

const ALL_DEBRID_SPEEDTEST_URL: &str = "https://alldebrid.com/internalapi/v4/speedtest";

/// Build a provider client without proxy routes (kept for direct/library use).
/// The HTTP handler uses [`all_debrid_config_with_stream_manager`] so the call
/// follows the configured transport routes and timeouts.
pub async fn all_debrid_config(api_key: &str) -> Result<SpeedTestConfig, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| format!("AllDebrid client error: {e}"))?;
    all_debrid_config_with_client(
        api_key,
        &client,
        ALL_DEBRID_SPEEDTEST_URL,
        Duration::from_secs(15),
    )
    .await
}

/// Provider call using the shared StreamManager client so proxy/route
/// settings (proxy_url, transport_routes, verify_ssl, WARP egress) apply.
pub async fn all_debrid_config_with_stream_manager(
    api_key: &str,
    stream_manager: &StreamManager,
    timeout: Duration,
) -> Result<SpeedTestConfig, String> {
    let client = stream_manager
        .client_for_url(ALL_DEBRID_SPEEDTEST_URL)
        .map_err(|e| format!("AllDebrid client error: {e}"))?;
    all_debrid_config_with_client(api_key, &client, ALL_DEBRID_SPEEDTEST_URL, timeout).await
}

async fn all_debrid_config_with_client(
    api_key: &str,
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> Result<SpeedTestConfig, String> {
    let resp = client
        .get(url)
        .timeout(timeout)
        .header("user-agent", "MediaFlowProxy/1.0")
        .query(&[
            ("agent", "service"),
            ("version", "1.0-363869a7"),
            ("apikey", api_key),
        ])
        .send()
        .await
        .map_err(|e| format!("AllDebrid request failed: {}", e.without_url()))?;

    let data: AllDebridResponse = resp
        .json()
        .await
        .map_err(|e| format!("AllDebrid JSON parse error: {}", e.without_url()))?;

    if data.status != "success" {
        return Err("AllDebrid API returned non-success status".into());
    }

    let inner = data.data.ok_or("AllDebrid: empty data")?;

    let mut rng = rand::rng();
    let r: f64 = rng.random::<f64>() + 1.0;
    let rand_str = format!("{r:.24}").replace('.', "");

    let test_urls: HashMap<String, String> = inner
        .servers
        .iter()
        .map(|s| (s.name.clone(), format!("{}/speedtest/{}", s.url, rand_str)))
        .collect();

    let user_info = UserInfo {
        ip: inner.ip,
        isp: inner.isp,
        country: inner.country,
    };

    Ok(SpeedTestConfig {
        test_duration_secs: 10,
        test_urls,
        user_info: Some(user_info),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn all_debrid_provider_call_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                // Never reply.
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
        let client = reqwest::Client::builder().build().unwrap();
        let started = std::time::Instant::now();
        let result = all_debrid_config_with_client(
            "test-key",
            &client,
            &format!("http://{addr}/speedtest"),
            Duration::from_millis(200),
        )
        .await;
        assert!(result.is_err(), "stalled provider call must fail");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "provider call did not honour timeout: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn all_debrid_provider_call_goes_through_the_configured_proxy() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
                let _ = socket
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let manager = StreamManager::new(crate::config::ProxyConfig {
            connect_timeout: 5,
            buffer_size: 8192,
            follow_redirects: true,
            proxy_url: Some(format!("http://{addr}")),
            all_proxy: true,
            transport_routes: HashMap::new(),
            request_timeout_factor: 4,
            max_concurrent_per_host: 10,
            pool_idle_timeout: 5,
            pool_max_idle_per_host: 1,
            body_read_timeout: 5,
        });
        let result =
            all_debrid_config_with_stream_manager("key", &manager, Duration::from_secs(3)).await;
        assert!(result.is_err());
        let head = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .expect("the proxy was not used")
            .unwrap();
        assert!(head.starts_with("CONNECT alldebrid.com:443"), "{head}");
    }
}
