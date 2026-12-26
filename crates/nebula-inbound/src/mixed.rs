//! Combined SOCKS5 + HTTP mixed inbound listener sharing a single port.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::BytesMut;
use nebula_config::UserCredential;
use nebula_core::{Inbound, Result};
use std::pin::Pin;
use std::task::{Poll, ready};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::handler::SessionHandler;
use crate::http::{HttpStart, handle_http_tcp_with_initial_data};
use crate::socks5::handle_socks5_tcp_with_buf;

enum Initial {
    Socks(BytesMut),
    Http(HttpStart),
}

// The 2 KiB read buffer exists only during poll_read. Keeping it in the spawned
// async block would charge every long-lived mixed connection for the handshake.
async fn read_initial(
    stream: &mut (impl AsyncRead + Unpin),
    users: &[UserCredential],
) -> Result<Initial> {
    std::future::poll_fn(|cx| {
        let mut storage = [0u8; 2048];
        let mut buf = ReadBuf::new(&mut storage);
        ready!(Pin::new(&mut *stream).poll_read(cx, &mut buf))?;
        let bytes = buf.filled();
        Poll::Ready(match bytes.first() {
            None => Err(nebula_core::NebulaError::Closed(
                "EOF reading mixed proxy prefix".into(),
            )),
            Some(5) => Ok(Initial::Socks(BytesMut::from(bytes))),
            _ => HttpStart::parse(bytes, users).map(Initial::Http),
        })
    })
    .await
}

/// Single-port inbound that auto-detects SOCKS5 (leading `0x05`) vs HTTP proxy traffic.
pub struct MixedInbound {
    tag: Arc<str>,
    listen: SocketAddr,
    users: Arc<[UserCredential]>,
    udp: bool,
    handler: Arc<dyn SessionHandler>,
}

impl MixedInbound {
    /// Creates a new mixed SOCKS5 + HTTP inbound.
    pub fn new(
        tag: String,
        listen: SocketAddr,
        users: Vec<UserCredential>,
        udp: bool,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag: Arc::from(tag),
            listen,
            users: Arc::from(users),
            udp,
            handler,
        }
    }

    /// Serves mixed connections on an already-bound [`TcpListener`].
    pub async fn serve(&self, listener: TcpListener, cancel: CancellationToken) -> Result<()> {
        let local_ip = listener.local_addr()?.ip();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut stream, peer)) = res else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let tag = Arc::clone(&self.tag);
                    let users = Arc::clone(&self.users);
                    let udp = self.udp;
                    let handler = Arc::clone(&self.handler);
                    tokio::spawn(async move {
                        let Ok(Ok(initial)) = timeout(Duration::from_secs(5), read_initial(&mut stream, &users)).await else {
                            return;
                        };
                        match initial {
                            Initial::Socks(buf) => {
                                let _ = handle_socks5_tcp_with_buf(
                                    stream, buf, peer, local_ip, tag, &users, udp, handler,
                                ).await;
                            }
                            Initial::Http(start) => {
                                let _ = handle_http_tcp_with_initial_data(
                                    stream, start, peer, tag, &users, handler,
                                ).await;
                            }
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Inbound for MixedInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "mixed"
    }

    async fn start(&self, cancel: CancellationToken) -> Result<()> {
        let listener = TcpListener::bind(self.listen).await?;
        self.serve(listener, cancel).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mixed_prefix_preserves_early_data_and_requires_authentication() {
        let request = b"CONNECT test.local:443 HTTP/1.1\r\n\r\n\x16\x03\x01";
        let mut input = &request[..];
        let first = read_initial(&mut input, &[]);
        assert!(std::mem::size_of_val(&first) < 2048);
        let Initial::Http(HttpStart::Connect(target, tail)) = first.await.unwrap() else {
            panic!()
        };
        assert_eq!(target.to_string(), "test.local:443");
        assert_eq!(&tail[..], b"\x16\x03\x01");

        let users = [UserCredential {
            username: "u".into(),
            password: "p".into(),
        }];
        let Initial::Http(HttpStart::Buffered(buf)) =
            read_initial(&mut &request[..], &users).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(&buf[..], request);

        let fragment = b"CONNECT test.local:443 HTTP/1.1\r\n\r";
        let Initial::Http(HttpStart::Buffered(buf)) =
            read_initial(&mut &fragment[..], &[]).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(&buf[..], fragment);
        let greeting = b"\x05\x01\x00";
        let Initial::Socks(buf) = read_initial(&mut &greeting[..], &[]).await.unwrap() else {
            panic!()
        };
        assert_eq!(&buf[..], greeting);
    }
}
