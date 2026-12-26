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
/// Validates HTTP status code against `200..=399` by default.
pub async fn probe_outbound_http_delay(
    outbound: &Arc<dyn Outbound>,
    url: &str,
    wait: Duration,
) -> Option<u64> {
    probe_outbound_http_delay_with_status(outbound, url, wait, None).await
}

/// Measures round-trip HTTP `HEAD` latency validating status against an optional
/// Clash `expected-status` expression (e.g. `"204"` or `"200/301-302"`).
pub async fn probe_outbound_http_delay_with_status(
    outbound: &Arc<dyn Outbound>,
    url: &str,
    wait: Duration,
    expected_status: Option<&str>,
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
        let mut buf = [0u8; 128];
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = stream.read(&mut buf[filled..]).await.ok()?;
            if n == 0 {
                break;
            }
            filled += n;
            if buf[..filled].contains(&b'\n') {
                break;
            }
        }
        if filled < 12 || !buf[..filled].starts_with(b"HTTP/") {
            return None;
        }
        let line = std::str::from_utf8(&buf[..filled]).ok()?;
        let status: u16 = line.split_whitespace().nth(1)?.parse().ok()?;
        if !status_matches(status, expected_status) {
            return None;
        }
        Some(started.elapsed().as_millis().max(1) as u64)
    };

    timeout(wait, work).await.ok().flatten()
}

fn status_matches(code: u16, spec: Option<&str>) -> bool {
    let Some(spec) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return (200..=399).contains(&code);
    };
    for part in spec.split('/') {
        let p = part.trim();
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                && (lo..=hi).contains(&code)
            {
                return true;
            }
        } else if let Ok(exact) = p.parse::<u16>()
            && exact == code
        {
            return true;
        }
    }
    false
}
