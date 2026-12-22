//! HTTP CONNECT upstream proxy outbound with optional Basic auth, TLS, and `dialer_proxy`.

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use bytes::BytesMut;
use nebula_config::TlsConfig;
use nebula_core::{
    NebulaError, Outbound, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_transport::{Dialer, PrefixedStream, wrap_tls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Upstream HTTP CONNECT proxy outbound.
pub struct HttpOutbound {
    tag: String,
    server: TargetAddr,
    auth_header: Option<String>,
    tls: TlsConfig,
    dialer: Arc<dyn Dialer>,
}

impl HttpOutbound {
    /// Creates a new HTTP CONNECT outbound.
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        username: Option<String>,
        password: Option<String>,
        tls: TlsConfig,
        dialer: Arc<dyn Dialer>,
    ) -> Self {
        let auth_header = match (username, password) {
            (Some(u), Some(p)) => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                Some(format!("Basic {encoded}"))
            }
            (Some(u), None) => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{u}:"));
                Some(format!("Basic {encoded}"))
            }
            _ => None,
        };
        Self {
            tag: tag.into(),
            server,
            auth_header,
            tls,
            dialer,
        }
    }
}

#[async_trait]
impl Outbound for HttpOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "http"
    }

    fn supports_udp(&self) -> bool {
        false
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        let base = self.dialer.dial_tcp(&self.server, meta).await?;
        let sni = self.server.host.to_string();
        let mut stream = wrap_tls(base, &self.tls, &sni).await?;

        let mut req =
            format!("CONNECT {dst} HTTP/1.1\r\nHost: {dst}\r\nProxy-Connection: keep-alive\r\n");
        if let Some(auth) = &self.auth_header {
            req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut buf = BytesMut::with_capacity(512);
        let mut tmp = [0u8; 512];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 8192 {
                return Err(NebulaError::Protocol(
                    "HTTP CONNECT response too large".into(),
                ));
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(NebulaError::Closed("EOF during HTTP CONNECT".into()));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let status = std::str::from_utf8(&buf[..header_end])
            .map_err(|_| NebulaError::Protocol("non-UTF8 HTTP CONNECT response".into()))?
            .lines()
            .next()
            .unwrap_or("");
        if !status.contains(" 200 ") && !status.ends_with(" 200") {
            return Err(NebulaError::Protocol(format!(
                "HTTP CONNECT rejected: {status}"
            )));
        }

        let leftover = buf.split_off(header_end);
        Ok(Box::new(PrefixedStream::new(stream, leftover)))
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        Err(NebulaError::Unsupported(
            "HTTP CONNECT outbound does not support UDP".into(),
        ))
    }
}
