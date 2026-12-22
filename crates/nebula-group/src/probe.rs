//! HTTP/HTTPS unified-delay health prober routed through any [`Outbound`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use http::Uri;
use nebula_config::TlsConfig;
use nebula_core::{Network, Outbound, SessionMetadata, TargetAddr};
use nebula_transport::wrap_tls;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

/// Measures round-trip HTTP `HEAD` latency in milliseconds through `outbound`.
///
/// Returns `None` if dialing, TLS handshake, HTTP exchange, or timeout fails.
pub async fn probe_outbound_http_delay(
    outbound: &Arc<dyn Outbound>,
    url: &str,
    wait: Duration,
) -> Option<u64> {
    let uri: Uri = url.parse().ok()?;
    let is_https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return None,
    };
    let host = uri.host()?.trim_matches(['[', ']']).to_string();
    let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });
    let path = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

    let target = format!("{host}:{port}").parse::<TargetAddr>().ok()?;
    let meta = SessionMetadata::new(
        "health-probe",
        "internal",
        Network::Tcp,
        "127.0.0.1:0".parse().unwrap(),
        target.clone(),
    );

    let req = format!("HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");

    let work = async {
        let base = outbound.dial_tcp(&target, &meta).await.ok()?;
        let mut stream = if is_https {
            let tls_cfg = TlsConfig {
                enabled: true,
                server_name: Some(host.clone()),
                ..TlsConfig::default()
            };
            wrap_tls(base, &tls_cfg, &host).await.ok()?
        } else {
            base
        };

        // Measure unified HTTP RTT excluding TCP/TLS handshake setup overhead.
        let started = Instant::now();
        stream.write_all(req.as_bytes()).await.ok()?;
        stream.flush().await.ok()?;
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 || !buf[..n].starts_with(b"HTTP/") {
            return None;
        }
        Some(started.elapsed().as_millis().max(1) as u64)
    };

    timeout(wait, work).await.ok().flatten()
}
