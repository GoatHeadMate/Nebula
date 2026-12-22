//! Composable TCP/TLS/WS/HTTPUpgrade/gRPC transport stack for Nebula.

#![forbid(unsafe_code)]

pub mod dialer;
pub mod grpc;
pub mod httpupgrade;
pub mod tls;
pub mod ws;

use nebula_config::{TlsConfig, TransportConfig};
use nebula_core::{ProxyStream, Result, SessionMetadata, TargetAddr};

pub use dialer::{Dialer, DirectDialer, OutboundDialer, bind_udp_socket};
pub use grpc::{GrpcProxyStream, connect_grpc, encode_grpc_bytes_frame};
pub use httpupgrade::{PrefixedStream, connect_httpupgrade};
pub use tls::{build_client_config, wrap_tls, wrap_tls_with_config};
pub use ws::{WsProxyStream, connect_ws};

/// Connects a composed transport stream: `dialer -> TLS -> WS/HTTPUpgrade/gRPC`.
pub async fn connect_stream(
    dialer: &dyn Dialer,
    server: &TargetAddr,
    meta: &SessionMetadata,
    tls_cfg: &TlsConfig,
    transport_cfg: &TransportConfig,
) -> Result<ProxyStream> {
    let base = dialer.dial_tcp(server, meta).await?;
    let host = server.host.to_string();
    let sni = tls_cfg.server_name.as_deref().unwrap_or(&host);
    let secured = wrap_tls(base, tls_cfg, sni).await?;

    match transport_cfg {
        TransportConfig::Tcp => Ok(secured),
        TransportConfig::Ws { path, headers } => {
            let ws_host = headers
                .get("Host")
                .or_else(|| headers.get("host"))
                .map(String::as_str)
                .unwrap_or(sni);
            connect_ws(secured, ws_host, path, headers).await
        }
        TransportConfig::HttpUpgrade { path, host: h } => {
            connect_httpupgrade(secured, h.as_deref().unwrap_or(sni), path).await
        }
        TransportConfig::Grpc { service_name } => connect_grpc(secured, sni, service_name).await,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use bytes::Bytes;
    use futures::{SinkExt, StreamExt};
    use http::{Response, StatusCode};
    use nebula_core::Network;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;

    use super::*;

    fn test_meta(dst: &TargetAddr) -> SessionMetadata {
        SessionMetadata::new(
            "test",
            "test",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            dst.clone(),
        )
    }

    #[tokio::test]
    async fn direct_dialer_and_ws_echo() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            while let Some(Ok(msg)) = ws.next().await {
                if msg.is_binary() {
                    ws.send(msg).await.unwrap();
                }
            }
        });

        let dialer = DirectDialer::new(None, None, None, true, Duration::from_secs(3));
        let target = TargetAddr::from_socket_addr(addr);
        let mut stream = connect_stream(
            &dialer,
            &target,
            &test_meta(&target),
            &TlsConfig::default(),
            &TransportConfig::Ws {
                path: "/ws".into(),
                headers: HashMap::new(),
            },
        )
        .await
        .unwrap();

        stream.write_all(b"nebula-ws-echo").await.unwrap();
        let mut buf = [0u8; 14];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"nebula-ws-echo");
    }

    #[tokio::test]
    async fn httpupgrade_echo_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = tcp.read(&mut req).await.unwrap();
            tcp.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = [0u8; 64];
            let n = tcp.read(&mut buf).await.unwrap();
            tcp.write_all(&buf[..n]).await.unwrap();
        });

        let dialer = DirectDialer::new(None, None, None, false, Duration::from_secs(3));
        let target = TargetAddr::from_socket_addr(addr);
        let mut stream = connect_stream(
            &dialer,
            &target,
            &test_meta(&target),
            &TlsConfig::default(),
            &TransportConfig::HttpUpgrade {
                path: "/up".into(),
                host: Some("localhost".into()),
            },
        )
        .await
        .unwrap();

        stream.write_all(b"upgrade-ok").await.unwrap();
        let mut buf = [0u8; 10];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"upgrade-ok");
    }

    #[tokio::test]
    async fn grpc_h2_echo_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(tcp).await.unwrap();
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    while let Some(Ok(chunk)) = body.data().await {
                        let len = chunk.len();
                        let _ = body.flow_control().release_capacity(len);
                        if send.send_data(chunk, false).is_err() {
                            break;
                        }
                    }
                    let _ = send.send_data(Bytes::new(), true);
                });
            }
        });

        let dialer = DirectDialer::new(None, None, None, false, Duration::from_secs(3));
        let target = TargetAddr::from_socket_addr(addr);
        let mut stream = connect_stream(
            &dialer,
            &target,
            &test_meta(&target),
            &TlsConfig::default(),
            &TransportConfig::Grpc {
                service_name: "nebula.tunnel".into(),
            },
        )
        .await
        .unwrap();

        stream.write_all(b"grpc-stream-payload").await.unwrap();
        let mut buf = [0u8; 19];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"grpc-stream-payload");
    }
}
