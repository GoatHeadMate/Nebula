//! Pure-Rust SSH2 `direct-tcpip` outbound powered by `russh` supporting password or key auth
//! and `dialer_proxy` chaining.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use nebula_core::{
    NebulaError, Outbound, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_transport::Dialer;
use russh::client;
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::keys::load_secret_key;

/// Pure-Rust SSH2 tunnel outbound (`direct-tcpip`) with pooled session reuse.
pub struct SshOutbound {
    tag: String,
    server: TargetAddr,
    user: String,
    password: Option<String>,
    private_key_path: Option<PathBuf>,
    cached_key: Option<PrivateKeyWithHashAlg>,
    dialer: Arc<dyn Dialer>,
    session: tokio::sync::Mutex<Option<Arc<client::Handle<AcceptAllHostKey>>>>,
}

impl SshOutbound {
    /// Creates a new SSH outbound.
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        user: String,
        password: Option<String>,
        private_key_path: Option<PathBuf>,
        dialer: Arc<dyn Dialer>,
    ) -> Self {
        let cached_key = private_key_path.as_ref().and_then(|kp| {
            let key = load_secret_key(kp, password.as_deref()).ok()?;
            PrivateKeyWithHashAlg::new(Arc::new(key), None).ok()
        });
        Self {
            tag: tag.into(),
            server,
            user,
            password,
            private_key_path,
            cached_key,
            dialer,
            session: tokio::sync::Mutex::new(None),
        }
    }

    async fn acquire_handle(
        &self,
        meta: &SessionMetadata,
    ) -> Result<Arc<client::Handle<AcceptAllHostKey>>> {
        let mut guard = self.session.lock().await;
        if let Some(h) = guard.as_ref()
            && !h.is_closed()
        {
            return Ok(Arc::clone(h));
        }

        let base = self.dialer.dial_tcp(&self.server, meta).await?;
        let cfg = client::Config {
            inactivity_timeout: Some(std::time::Duration::from_secs(60)),
            keepalive_interval: Some(std::time::Duration::from_secs(15)),
            ..Default::default()
        };
        let mut handle = client::connect_stream(Arc::new(cfg), base, AcceptAllHostKey)
            .await
            .map_err(|e| NebulaError::Protocol(format!("SSH handshake failed: {e}")))?;

        let authenticated = if let Some(key) = self.cached_key.clone() {
            handle
                .authenticate_publickey(&self.user, key)
                .await
                .map_err(|e| NebulaError::Auth(format!("SSH key auth failed: {e}")))?
        } else if let Some(key_path) = &self.private_key_path {
            let key = load_secret_key(key_path, self.password.as_deref())
                .map_err(|e| NebulaError::Auth(format!("failed to load SSH key: {e}")))?;
            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), None)
                .map_err(|e| NebulaError::Auth(format!("SSH key algorithm error: {e}")))?;
            handle
                .authenticate_publickey(&self.user, key_with_alg)
                .await
                .map_err(|e| NebulaError::Auth(format!("SSH key auth failed: {e}")))?
        } else if let Some(pw) = &self.password {
            handle
                .authenticate_password(&self.user, pw)
                .await
                .map_err(|e| NebulaError::Auth(format!("SSH password auth failed: {e}")))?
        } else {
            return Err(NebulaError::Auth(
                "SSH outbound requires password or private_key_path".into(),
            ));
        };

        if !authenticated {
            return Err(NebulaError::Auth("SSH authentication rejected".into()));
        }
        let shared = Arc::new(handle);
        *guard = Some(Arc::clone(&shared));
        Ok(shared)
    }
}

struct SshChannelStream {
    inner: russh::ChannelStream<client::Msg>,
    _handle: Arc<client::Handle<AcceptAllHostKey>>,
}

impl tokio::io::AsyncRead for SshChannelStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for SshChannelStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct AcceptAllHostKey;

#[async_trait]
impl client::Handler for AcceptAllHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::ssh_key::PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(true)
    }
}

#[async_trait]
impl Outbound for SshOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "ssh"
    }

    fn supports_udp(&self) -> bool {
        false
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        let handle = self.acquire_handle(meta).await?;
        let host_str = dst.host.to_string();
        let channel = handle
            .channel_open_direct_tcpip(
                host_str,
                u32::from(dst.port),
                meta.src_addr.ip().to_string(),
                u32::from(meta.src_addr.port()),
            )
            .await
            .map_err(|e| NebulaError::Protocol(format!("SSH direct-tcpip failed: {e}")))?;

        Ok(Box::new(SshChannelStream {
            inner: channel.into_stream(),
            _handle: handle,
        }))
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        Err(NebulaError::Unsupported(
            "SSH outbound does not support UDP".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nebula_core::Network;
    use nebula_transport::DirectDialer;
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::rand_core::OsRng;
    use russh::server::{Auth, Msg, Server as _, Session};
    use russh::{Channel, ChannelId};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Clone)]
    struct EchoSshServer;

    impl russh::server::Server for EchoSshServer {
        type Handler = EchoSshHandler;

        fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
            EchoSshHandler
        }
    }

    struct EchoSshHandler;

    #[async_trait]
    impl russh::server::Handler for EchoSshHandler {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> std::result::Result<Auth, Self::Error> {
            if user == "nebula" && password == "ssh-secret" {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::Reject {
                    proceed_with_methods: None,
                })
            }
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<Msg>,
            _host_to_connect: &str,
            _port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            _session: &mut Session,
        ) -> std::result::Result<bool, Self::Error> {
            tokio::spawn(async move {
                let mut stream = channel.into_stream();
                let mut buf = [0u8; 256];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = stream.write_all(&buf[..n]).await;
                }
            });
            Ok(true)
        }

        async fn data(
            &mut self,
            _channel: ChannelId,
            _data: &[u8],
            _session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn ssh_password_auth_direct_tcpip_echo() {
        let host_key = PrivateKey::random(&mut OsRng, russh::keys::Algorithm::Ed25519).unwrap();
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let mut server = EchoSshServer;
            let _ = server.run_on_socket(cfg, &listener).await;
        });

        let dialer = Arc::new(DirectDialer::new(
            None,
            None,
            None,
            false,
            Duration::from_secs(3),
        ));
        let ob = SshOutbound::new(
            "ssh",
            TargetAddr::from_socket_addr(addr),
            "nebula".into(),
            Some("ssh-secret".into()),
            None,
            dialer,
        );
        let dst = TargetAddr::from_domain("example.com", 443);
        let meta = SessionMetadata::new(
            "t",
            "t",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            dst.clone(),
        );
        let mut s = ob.dial_tcp(&dst, &meta).await.unwrap();
        s.write_all(b"ssh-direct-tcpip").await.unwrap();
        let mut buf = [0u8; 16];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ssh-direct-tcpip");
        srv.abort();
    }
}
