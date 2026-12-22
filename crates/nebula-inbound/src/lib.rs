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
pub use http::{HttpInbound, handle_http_stream};
pub use mixed::MixedInbound;
pub use socks5::{Socks5Inbound, handle_socks5_stream};
pub use tproxy::{RedirectInbound, TproxyInbound, generate_tproxy_nftables};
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
        let mut resp_buf = [0u8; 64];
        let n = h.read(&mut resp_buf).await.unwrap();
        let header_end = resp_buf[..n]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP 200 header end")
            + 4;
        assert!(
            String::from_utf8_lossy(&resp_buf[..header_end]).contains("200 Connection Established")
        );
        let mut hout = resp_buf[header_end..n].to_vec();
        h.write_all(b"ok").await.unwrap();
        h.read_to_end(&mut hout).await.unwrap();
        assert_eq!(hout, b"DST=rust-lang.org:443|ok");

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
}
