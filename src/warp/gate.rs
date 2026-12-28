//! Loopback relay between the application and usque's SOCKS5 port.
//!
//! usque listens as soon as it starts, long before the tunnel is known to be on
//! WARP.  Everything except the supervisor's probe therefore connects to this
//! gate, which relays only while the published state is `Connected`.

use super::{WarpState, WarpStatus};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{watch, Semaphore};

const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);
const RELAY_BUFFER: usize = 32 * 1024;
/// Connections relayed at once; further ones are closed, which caps the
/// descriptors and buffer memory (two buffers each) the gate can use.
const MAX_RELAYS: usize = 1024;

/// Bind the gate on a free loopback port that is none of `exclude`.
pub(crate) fn bind(exclude: &[u16]) -> Result<TcpListener, String> {
    let fail = |e: std::io::Error| format!("failed to bind the WARP egress gate: {e}");
    // Rejected listeners stay open so the OS cannot hand out their port again.
    let mut rejected = Vec::new();
    loop {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(fail)?;
        let port = listener.local_addr().map_err(fail)?.port();
        if !exclude.contains(&port) {
            listener.set_nonblocking(true).map_err(fail)?;
            return Ok(listener);
        }
        rejected.push(listener);
    }
}

/// Serve the gate for the rest of the process on its own small runtime.
pub(crate) fn serve(
    listener: TcpListener,
    upstream_port: u16,
    status: watch::Receiver<WarpStatus>,
) -> Result<(), String> {
    serve_limited(listener, upstream_port, status, MAX_RELAYS)
}

fn serve_limited(
    listener: TcpListener,
    upstream_port: u16,
    status: watch::Receiver<WarpStatus>,
    limit: usize,
) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("failed to start the WARP egress gate: {e}");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("warp-gate")
        .enable_all()
        .build()
        .map_err(fail)?;
    let registered = {
        let _guard = runtime.enter();
        tokio::net::TcpListener::from_std(listener)
    };
    match registered {
        Ok(listener) => {
            runtime.spawn(accept_loop(listener, upstream_port, status, limit));
            // Never dropped: the port must stay bound while the process lives.
            std::mem::forget(runtime);
            Ok(())
        }
        Err(e) => {
            runtime.shutdown_background();
            Err(fail(e))
        }
    }
}

async fn accept_loop(
    listener: tokio::net::TcpListener,
    upstream_port: u16,
    status: watch::Receiver<WarpStatus>,
    limit: usize,
) {
    let slots = Arc::new(Semaphore::new(limit));
    loop {
        let client = match listener.accept().await {
            Ok((client, _)) => client,
            Err(e) => {
                tracing::warn!("WARP: egress gate accept failed: {e}");
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                continue;
            }
        };
        let (state, restarts) = {
            let current = status.borrow();
            (current.state, current.restarts)
        };
        if state != WarpState::Connected {
            continue;
        }
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            tracing::debug!("WARP: egress gate is full, closing a connection");
            continue;
        };
        let relay = relay(client, upstream_port, status.clone(), restarts);
        tokio::spawn(async move {
            relay.await;
            drop(slot);
        });
    }
}

/// Relay one connection until it ends or the tunnel it was opened on is lost.
async fn relay(
    mut client: TcpStream,
    upstream_port: u16,
    mut status: watch::Receiver<WarpStatus>,
    restarts: u64,
) {
    // `restarts` also catches a loss and reconnect seen as one notification.
    let lost = async move {
        let _ = status
            .wait_for(|s| s.state != WarpState::Connected || s.restarts != restarts)
            .await;
    };
    let copy = async move {
        let mut upstream = TcpStream::connect((Ipv4Addr::LOCALHOST, upstream_port)).await?;
        client.set_nodelay(true)?;
        upstream.set_nodelay(true)?;
        tokio::io::copy_bidirectional_with_sizes(
            &mut client,
            &mut upstream,
            RELAY_BUFFER,
            RELAY_BUFFER,
        )
        .await
    };
    tokio::select! {
        biased;
        _ = lost => {}
        _ = copy => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const PATIENCE: Duration = Duration::from_secs(20);

    fn status(state: WarpState, restarts: u64) -> WarpStatus {
        WarpStatus {
            enabled: true,
            state,
            restarts,
            ..WarpStatus::default()
        }
    }

    /// A gate in front of a plain listener, with its own status channel.
    async fn gate(state: WarpState) -> (u16, tokio::net::TcpListener, watch::Sender<WarpStatus>) {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tx, rx) = watch::channel(status(state, 0));
        let listener = bind(&[]).unwrap();
        let port = listener.local_addr().unwrap().port();
        serve(listener, upstream.local_addr().unwrap().port(), rx).unwrap();
        (port, upstream, tx)
    }

    async fn open(port: u16, upstream: &tokio::net::TcpListener) -> (TcpStream, TcpStream) {
        let client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (server, _) = tokio::time::timeout(PATIENCE, upstream.accept())
            .await
            .expect("the gate did not connect upstream")
            .unwrap();
        (client, server)
    }

    async fn expect_bytes(from: &mut TcpStream, expected: &[u8]) {
        let mut got = vec![0; expected.len()];
        tokio::time::timeout(PATIENCE, from.read_exact(&mut got))
            .await
            .expect("no bytes relayed")
            .unwrap();
        assert_eq!(got, expected);
    }

    async fn expect_end(conn: &mut TcpStream) {
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(PATIENCE, conn.read(&mut byte))
            .await
            .expect("the connection was left open");
        assert!(matches!(read, Ok(0) | Err(_)), "unexpected data");
    }

    #[tokio::test]
    async fn gate_is_closed_unless_connected() {
        for state in [
            WarpState::Disabled,
            WarpState::Registering,
            WarpState::Connecting,
            WarpState::Reconnecting,
        ] {
            let (port, upstream, _tx) = gate(state).await;
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            expect_end(&mut client).await;
            let reached = tokio::time::timeout(Duration::from_millis(100), upstream.accept()).await;
            assert!(reached.is_err(), "{state:?} reached usque");
        }
    }

    #[tokio::test]
    async fn gate_relays_both_ways_when_connected() {
        let (port, upstream, tx) = gate(WarpState::Connected).await;
        let (mut client, mut server) = open(port, &upstream).await;
        client.write_all(b"ping").await.unwrap();
        expect_bytes(&mut server, b"ping").await;
        // A failed health probe alone is not a loss.
        tx.send_modify(|s| s.last_error = Some("probe failed (1/3)".into()));
        server.write_all(b"pong").await.unwrap();
        expect_bytes(&mut client, b"pong").await;
    }

    #[tokio::test]
    async fn gate_drops_connections_when_the_tunnel_is_lost() {
        // The second case is a loss already over when the gate gets to look.
        for after in [
            status(WarpState::Reconnecting, 1),
            status(WarpState::Connected, 1),
        ] {
            let (port, upstream, tx) = gate(WarpState::Connected).await;
            let (mut client, mut server) = open(port, &upstream).await;
            client.write_all(b"ping").await.unwrap();
            expect_bytes(&mut server, b"ping").await;
            tx.send_replace(after);
            expect_end(&mut client).await;
            expect_end(&mut server).await;
        }
    }

    #[tokio::test]
    async fn gate_bounds_relayed_connections() {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_tx, rx) = watch::channel(status(WarpState::Connected, 0));
        let listener = bind(&[]).unwrap();
        let port = listener.local_addr().unwrap().port();
        serve_limited(listener, upstream.local_addr().unwrap().port(), rx, 1).unwrap();

        let (mut client, mut server) = open(port, &upstream).await;
        let mut extra = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        expect_end(&mut extra).await;

        // A finished relay frees its slot; the gate may need a moment to see it.
        client.shutdown().await.unwrap();
        expect_end(&mut server).await;
        drop(server);
        expect_end(&mut client).await;
        let reused = tokio::time::timeout(PATIENCE, async {
            loop {
                let _client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let accepted = upstream.accept();
                if tokio::time::timeout(Duration::from_millis(200), accepted)
                    .await
                    .is_ok()
                {
                    break;
                }
            }
        });
        reused.await.expect("the slot was never freed");
    }

    #[tokio::test]
    async fn gate_propagates_half_close() {
        let (port, upstream, _tx) = gate(WarpState::Connected).await;
        let (mut client, mut server) = open(port, &upstream).await;
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        expect_bytes(&mut server, b"request").await;
        expect_end(&mut server).await;
        server.write_all(b"response").await.unwrap();
        server.shutdown().await.unwrap();
        expect_bytes(&mut client, b"response").await;
        expect_end(&mut client).await;
    }
}
