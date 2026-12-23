//! Inbound protocol listeners for Nebula (Mixed, SOCKS5, HTTP, Tunnel, DNS, TProxy, Redirect).

#![deny(unsafe_code)]

pub mod dns_in;
pub mod handler;
pub mod http;
pub mod mixed;
pub mod socks5;
pub mod tproxy;
pub mod tunnel;

pub use dns_in::DnsInbound;
pub use handler::SessionHandler;
pub use http::{HttpInbound, handle_http_stream, handle_http_stream_with_buf};
pub use mixed::MixedInbound;
pub use socks5::{Socks5Inbound, handle_socks5_stream, handle_socks5_stream_with_buf};
pub use tproxy::{
    RedirectInbound, TproxyInbound, TproxyUdpPacketConn, TproxyUdpReplyFn,
    generate_tproxy_nftables, parse_orig_dst_v4, parse_orig_dst_v6,
};
pub use tunnel::TunnelInbound;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use nebula_core::{PacketConn, ProxyStream, Result, SessionMetadata};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_util::sync::CancellationToken;

    use super::*;

    struct EchoTargetHandler;

    #[async_trait]
    impl SessionHandler for EchoTargetHandler {
        async fn handle_tcp(&self, mut stream: ProxyStream, meta: SessionMetadata) -> Result<()> {
            let reply = format!("DST={}|", meta.dst);
            stream.write_all(reply.as_bytes()).await?;
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await?;
            stream.write_all(&buf[..n]).await?;
            // Keep the mock peer open until the client has consumed the echo.
            let _ = stream.read(&mut buf).await;
            Ok(())
        }

        async fn handle_udp(
            &self,
            _client: Box<dyn PacketConn>,
            _meta: SessionMetadata,
        ) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn mixed_inbound_serves_both_socks5_and_http_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let mixed = MixedInbound::new(
            "mixed".into(),
            addr,
            vec![],
            true,
            Arc::new(EchoTargetHandler),
        );
        let c2 = cancel.clone();
        tokio::spawn(async move {
            let _ = mixed.serve(listener, c2).await;
        });

        // 1. SOCKS5 CONNECT to example.com:443
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut choice = [0u8; 2];
        s.read_exact(&mut choice).await.unwrap();
        assert_eq!(choice, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x03, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&443u16.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        s.write_all(b"hi").await.unwrap();
        let mut out = [0u8; 22];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"DST=example.com:443|hi");

        // 2. HTTP CONNECT to rust-lang.org:443 on the exact same port!
        let mut h = TcpStream::connect(addr).await.unwrap();
        h.write_all(b"CONNECT rust-lang.org:443 HTTP/1.1\r\nHost: rust-lang.org:443\r\n\r\n")
            .await
            .unwrap();
        let mut header = [0u8; b"HTTP/1.1 200 Connection Established\r\n\r\n".len()];
        h.read_exact(&mut header).await.unwrap();
        assert_eq!(&header, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        h.write_all(b"ok").await.unwrap();
        let mut hout = [0u8; b"DST=rust-lang.org:443|ok".len()];
        h.read_exact(&mut hout).await.unwrap();
        assert_eq!(&hout, b"DST=rust-lang.org:443|ok");

        cancel.cancel();
    }

    #[test]
    fn tproxy_nftables_generator_contains_expected_rules() {
        let nft = generate_tproxy_nftables(7893, 255, 100);
        assert!(nft.contains("tproxy ip to 127.0.0.1:7893"));
        assert!(nft.contains("198.18.0.0/15"));
        assert!(nft.contains("meta mark 0xff return"));
        assert!(nft.contains("table 100"));
    }

    #[tokio::test]
    async fn tproxy_orig_dst_parsers_and_udp_packet_conn() {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

        use bytes::Bytes;
        use nebula_core::{Packet, TargetAddr};

        // IPv4 sockaddr_in layout: family(2), port BE(2), addr(4), zero(8)
        let mut raw_v4 = [0u8; 16];
        raw_v4[0..2].copy_from_slice(&2u16.to_ne_bytes());
        raw_v4[2..4].copy_from_slice(&5353u16.to_be_bytes());
        raw_v4[4..8].copy_from_slice(&[203, 0, 113, 9]);
        assert_eq!(
            parse_orig_dst_v4(&raw_v4),
            Some(SocketAddr::new(Ipv4Addr::new(203, 0, 113, 9).into(), 5353))
        );

        // IPv6 sockaddr_in6 layout: family(2), port BE(2), flowinfo(4), addr(16), scope(4)
        let mut raw_v6 = [0u8; 28];
        raw_v6[0..2].copy_from_slice(&10u16.to_ne_bytes());
        raw_v6[2..4].copy_from_slice(&443u16.to_be_bytes());
        let v6_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 42);
        raw_v6[8..24].copy_from_slice(&v6_ip.octets());
        assert_eq!(
            parse_orig_dst_v6(&raw_v6),
            Some(SocketAddr::new(v6_ip.into(), 443))
        );

        // TproxyUdpPacketConn bidirectional test without CAP_NET_ADMIN
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let cap_cb = Arc::clone(&captured);
        let reply_fn: TproxyUdpReplyFn = Arc::new(move |orig, cli, data| {
            cap_cb.lock().unwrap().push((orig, cli, data));
            Ok(())
        });
        let client_addr: SocketAddr = "198.19.0.2:40001".parse().unwrap();
        let orig_dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let pc = TproxyUdpPacketConn::new(client_addr, rx, reply_fn);
        tx.send(Packet {
            src: Some(TargetAddr::from_socket_addr(client_addr)),
            dst: TargetAddr::from_socket_addr(orig_dst),
            payload: Bytes::from_static(b"q"),
        })
        .await
        .unwrap();
        let pkt = pc.recv_packet().await.unwrap();
        assert_eq!(&pkt.payload[..], b"q");
        pc.send_packet(Packet {
            src: Some(TargetAddr::from_socket_addr(orig_dst)),
            dst: TargetAddr::from_socket_addr(client_addr),
            payload: Bytes::from_static(b"a"),
        })
        .await
        .unwrap();
        let sent = captured.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, orig_dst);
        assert_eq!(sent[0].1, client_addr);
        assert_eq!(&sent[0].2[..], b"a");
    }

    #[tokio::test]
    async fn fragmented_connect_preserves_pipelined_payload() {
        let (mut client, server) = tokio::io::duplex(4096);
        let mut header = b"CONNECT example.org:443 HTTP/1.1\r\nX-Pad: ".to_vec();
        header.resize(1022, b'x');
        header.extend_from_slice(b"\r\n\r\npayload");
        client.write_all(&header).await.unwrap();
        client.shutdown().await.unwrap();
        handle_http_stream(
            Box::new(server),
            "127.0.0.1:1234".parse().unwrap(),
            "http",
            &[],
            Arc::new(EchoTargetHandler),
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert!(buf.ends_with(b"\r\n\r\nDST=example.org:443|payload"));
    }

    #[tokio::test]
    async fn fragmented_and_authenticated_connect_use_native_tcp_fast_path() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingHandler {
            native_calls: AtomicUsize,
            boxed_calls: AtomicUsize,
        }
        #[async_trait]
        impl SessionHandler for CountingHandler {
            async fn handle_tcp_native(
                &self,
                mut stream: tokio::net::TcpStream,
                _meta: SessionMetadata,
            ) -> Result<()> {
                self.native_calls.fetch_add(1, Ordering::SeqCst);
                let mut b = [0u8; 4];
                if stream.read_exact(&mut b).await.is_ok() {
                    let _ = stream.write_all(&b).await;
                }
                Ok(())
            }
            async fn handle_tcp(
                &self,
                mut stream: ProxyStream,
                _meta: SessionMetadata,
            ) -> Result<()> {
                self.boxed_calls.fetch_add(1, Ordering::SeqCst);
                let mut b = [0u8; 4];
                if stream.read_exact(&mut b).await.is_ok() {
                    let _ = stream.write_all(&b).await;
                }
                Ok(())
            }
            async fn handle_udp(
                &self,
                _client: Box<dyn PacketConn>,
                _meta: SessionMetadata,
            ) -> Result<()> {
                Ok(())
            }
        }

        let counter = Arc::new(CountingHandler {
            native_calls: AtomicUsize::new(0),
            boxed_calls: AtomicUsize::new(0),
        });
        let users = vec![nebula_config::UserCredential {
            username: "u".into(),
            password: "p".into(),
        }];

        // 1. Standalone HttpInbound with auth + fragmented CONNECT header -> native fast path.
        let h_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h_addr = h_listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let http_in = HttpInbound::new(
            "http".into(),
            h_addr,
            users.clone(),
            Arc::clone(&counter) as Arc<dyn SessionHandler>,
        );
        let c1 = cancel.clone();
        tokio::spawn(async move {
            let _ = http_in.serve(h_listener, c1).await;
        });
        let mut hc = TcpStream::connect(h_addr).await.unwrap();
        hc.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        hc.write_all(b"Proxy-Authorization: Basic dTpw\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; b"HTTP/1.1 200 Connection Established\r\n\r\n".len()];
        hc.read_exact(&mut resp).await.unwrap();
        hc.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        hc.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");

        // 2. Standalone Socks5Inbound with auth -> native fast path.
        let s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s_addr = s_listener.local_addr().unwrap();
        let s5_in = Socks5Inbound::new(
            "s5".into(),
            s_addr,
            users,
            false,
            Arc::clone(&counter) as Arc<dyn SessionHandler>,
        );
        let c2 = cancel.clone();
        tokio::spawn(async move {
            let _ = s5_in.serve(s_listener, c2).await;
        });
        let mut sc = TcpStream::connect(s_addr).await.unwrap();
        sc.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut ch = [0u8; 2];
        sc.read_exact(&mut ch).await.unwrap();
        assert_eq!(ch, [0x05, 0x02]);
        sc.write_all(&[0x01, 0x01, b'u', 0x01, b'p']).await.unwrap();
        let mut ar = [0u8; 2];
        sc.read_exact(&mut ar).await.unwrap();
        assert_eq!(ar, [0x01, 0x00]);
        sc.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        sc.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        sc.write_all(b"pong").await.unwrap();
        sc.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"pong");

        assert_eq!(counter.native_calls.load(Ordering::SeqCst), 2);
        assert_eq!(counter.boxed_calls.load(Ordering::SeqCst), 0);
        cancel.cancel();
    }
}
