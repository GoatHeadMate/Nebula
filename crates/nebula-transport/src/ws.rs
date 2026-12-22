//! WebSocket stream transport adapter implementing `AsyncRead + AsyncWrite`.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use futures::{Sink, Stream};
use http::Request;
use nebula_core::{NebulaError, ProxyStream, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{WebSocketStream, client_async};

/// Adapts a binary WebSocket stream into a continuous async byte stream.
pub struct WsProxyStream<S> {
    ws: WebSocketStream<S>,
    read_buf: BytesMut,
    pending_write: Option<Bytes>,
}

impl<S> WsProxyStream<S> {
    /// Wraps an already upgraded `WebSocketStream`.
    pub fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: BytesMut::new(),
            pending_write: None,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsProxyStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    self.read_buf.extend_from_slice(&data);
                }
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    self.read_buf.extend_from_slice(text.as_bytes());
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)))) => {
                    continue;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsProxyStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending_write.is_none() {
            self.pending_write = Some(Bytes::copy_from_slice(buf));
        }
        if let Poll::Ready(Err(e)) = Pin::new(&mut self.ws).poll_ready(cx) {
            return Poll::Ready(Err(io::Error::other(e.to_string())));
        }
        let payload = self.pending_write.take().unwrap();
        let len = payload.len();
        if let Err(e) = Pin::new(&mut self.ws).start_send(Message::Binary(payload)) {
            return Poll::Ready(Err(io::Error::other(e.to_string())));
        }
        let _ = Pin::new(&mut self.ws).poll_flush(cx);
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

/// Upgrades an existing stream to WebSocket and returns a [`ProxyStream`].
pub async fn connect_ws(
    stream: ProxyStream,
    host: &str,
    path: &str,
    headers: &HashMap<String, String>,
) -> Result<ProxyStream> {
    let normalized_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let uri = format!("ws://{host}{normalized_path}");
    let mut req: Request<()> = uri
        .as_str()
        .into_client_request()
        .map_err(|e| NebulaError::Protocol(format!("invalid WS request URI '{uri}': {e}")))?;
    for (k, v) in headers {
        let name = http::header::HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| NebulaError::Config(format!("invalid WS header name '{k}': {e}")))?;
        let val = http::header::HeaderValue::from_str(v)
            .map_err(|e| NebulaError::Config(format!("invalid WS header value '{v}': {e}")))?;
        req.headers_mut().insert(name, val);
    }

    let (ws, _resp) = client_async(req, stream)
        .await
        .map_err(|e| NebulaError::Protocol(format!("WebSocket upgrade failed: {e}")))?;
    Ok(Box::new(WsProxyStream::new(ws)))
}
