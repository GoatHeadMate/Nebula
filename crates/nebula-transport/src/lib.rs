//! Composable TCP/TLS/WS/HTTPUpgrade/gRPC transport stack for Nebula.

#![forbid(unsafe_code)]

pub mod dialer;
pub mod grpc;
pub mod httpupgrade;
pub mod reality;
pub mod smux;
pub mod tls;
pub mod ws;

use nebula_config::{TlsConfig, TransportConfig};
use nebula_core::{ProxyStream, Result, SessionMetadata, TargetAddr};

pub use dialer::{
    Dialer, DirectDialer, LateOutboundDialer, OutboundDialer, OutboundMapSlot, bind_udp_socket,
    bind_udp_socket_for,
};
pub use grpc::{GrpcProxyStream, connect_grpc, encode_grpc_bytes_frame};
pub use httpupgrade::{PrefixedStream, connect_httpupgrade};
pub use reality::{
    RealityClientConfig, RealityServerConfig, RealityStream, accept_reality, connect_reality,
};
pub use smux::{SmuxConfig, SmuxSession, SmuxStream};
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
        TransportConfig::Ws {
            path,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            let ws_host = headers
                .get("Host")
                .or_else(|| headers.get("host"))
                .map(String::as_str)
                .unwrap_or(sni);
            let _ = (max_early_data, early_data_header_name);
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
                max_early_data: 0,
                early_data_header_name: None,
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
            // Let the client finish reading before closing the mock socket.
            let _ = tcp.read(&mut buf).await;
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
        use std::sync::Arc;

        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::TlsAcceptor;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(nebula_dns::ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_tls));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut conn = h2::server::handshake(tls).await.unwrap();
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
            &TlsConfig {
                enabled: true,
                server_name: Some("localhost".into()),
                insecure: true,
                alpn: vec!["h2".into()],
                ..TlsConfig::default()
            },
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

    #[tokio::test]
    async fn reality_handshake_data_and_reject_bad_credentials() {
        let srv_secret_bytes = [7u8; 32];
        let srv_secret = x25519_dalek::StaticSecret::from(srv_secret_bytes);
        let srv_pub = x25519_dalek::PublicKey::from(&srv_secret);
        let srv_cfg = RealityServerConfig {
            private_key: srv_secret_bytes,
            short_ids: vec![vec![0x01, 0x02, 0x03, 0x04]],
            max_time_diff_secs: 120,
        };

        let (c_io, s_io) = tokio::io::duplex(65536);
        let srv_cfg_ok = srv_cfg.clone();
        let srv_task = tokio::spawn(async move {
            let mut s = accept_reality(Box::new(s_io), &srv_cfg_ok).await.unwrap();
            let mut buf = vec![0u8; 40_000];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.flush().await.unwrap();
        });

        let cli_cfg = RealityClientConfig {
            public_key: srv_pub.to_bytes(),
            short_id: vec![0x01, 0x02, 0x03, 0x04],
            server_name: "cdn.example.com".into(),
        };
        let mut c = connect_reality(Box::new(c_io), &cli_cfg).await.unwrap();
        let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        c.write_all(&payload).await.unwrap();
        c.flush().await.unwrap();
        let mut echoed = vec![0u8; 40_000];
        c.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        srv_task.await.unwrap();

        // Reject wrong short_id
        let (c2, s2) = tokio::io::duplex(4096);
        let bad_srv = tokio::spawn(async move { accept_reality(Box::new(s2), &srv_cfg).await });
        let bad_cli = RealityClientConfig {
            public_key: srv_pub.to_bytes(),
            short_id: vec![0xDE, 0xAD, 0xBE, 0xEF],
            server_name: "cdn.example.com".into(),
        };
        let bad_cli_task =
            tokio::spawn(async move { connect_reality(Box::new(c2), &bad_cli).await });
        assert!(bad_srv.await.unwrap().is_err());
        let _ = bad_cli_task.await;
    }

    #[tokio::test]
    async fn direct_dialer_reuses_resolved_ips_with_fallback() {
        // Bind strictly on 127.0.0.1 so [::1]:port fails and forces multi-IP fallback.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&b).await.unwrap();
        });

        let dialer = DirectDialer::new(None, None, None, false, Duration::from_secs(5));
        // Unresolvable .invalid domain proves DirectDialer used meta.resolved_ips without DNS.
        let dst = TargetAddr::from_domain("cached-route.invalid", ok_addr.port());
        let mut meta = test_meta(&dst);
        meta.resolved_ips = vec![
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        ];
        let mut stream = dialer.dial_tcp(&dst, &meta).await.unwrap();
        stream.write_all(b"pong").await.unwrap();
        let mut got = [0u8; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong");
        drop(stream);
        srv.await.unwrap();
    }
}
