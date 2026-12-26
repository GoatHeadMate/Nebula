//! WebSocket stream transport adapter implementing `AsyncRead + AsyncWrite`.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use futures::{Sink, Stream};
use http::Request;
use nebula_core::{NebulaError, ProxyStream, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{WebSocketStream, client_async_with_config};

/// Adapts a binary WebSocket stream into a continuous async byte stream.
pub struct WsProxyStream<S> {
    ws: WebSocketStream<S>,
    read_chunk: Bytes,
}

impl<S> WsProxyStream<S> {
    /// Wraps an already upgraded `WebSocketStream`.
    pub fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_chunk: Bytes::new(),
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
            if !self.read_chunk.is_empty() {
                let n = buf.remaining().min(self.read_chunk.len());
                buf.put_slice(&self.read_chunk[..n]);
                self.read_chunk.advance(n);
                if self.read_chunk.is_empty() {
                    self.read_chunk = Bytes::new();
                }
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    let n = buf.remaining().min(data.len());
                    buf.put_slice(&data[..n]);
                    if n < data.len() {
                        self.read_chunk = data.slice(n..);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    let bytes = Bytes::from(text);
                    let n = buf.remaining().min(bytes.len());
                    buf.put_slice(&bytes[..n]);
                    if n < bytes.len() {
                        self.read_chunk = bytes.slice(n..);
                    }
                    return Poll::Ready(Ok(()));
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
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match Pin::new(&mut self.ws).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Pending => return Poll::Pending,
        }
        let chunk_len = buf.len().min(64 * 1024);
        let payload = Bytes::copy_from_slice(&buf[..chunk_len]);
        if let Err(e) = Pin::new(&mut self.ws).start_send(Message::Binary(payload)) {
            return Poll::Ready(Err(io::Error::other(e.to_string())));
        }
        if let Poll::Ready(Err(e)) = Pin::new(&mut self.ws).poll_flush(cx) {
            return Poll::Ready(Err(io::Error::other(e.to_string())));
        }
        Poll::Ready(Ok(chunk_len))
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

    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(4 * 1024 * 1024);
    ws_cfg.max_frame_size = Some(1024 * 1024);
    ws_cfg.max_write_buffer_size = 512 * 1024;
    let (ws, _resp) = client_async_with_config(req, stream, Some(ws_cfg))
        .await
        .map_err(|e| NebulaError::Protocol(format!("WebSocket upgrade failed: {e}")))?;
    Ok(Box::new(WsProxyStream::new(ws)))
}
