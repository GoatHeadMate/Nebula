//! gRPC HTTP/2 (`Gun` / `Tun`) stream transport adapter.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use http::Request;
use nebula_core::{NebulaError, ProxyStream, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Adapts a bidirectional HTTP/2 gRPC stream using standard 5-byte gRPC + protobuf field-1 framing.
pub struct GrpcProxyStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    raw_in: BytesMut,
    decoded_in: BytesMut,
}

impl GrpcProxyStream {
    fn drain_grpc_frames(&mut self) -> io::Result<()> {
        while self.raw_in.len() >= 5 {
            let compressed = self.raw_in[0];
            if compressed != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "compressed gRPC frames unsupported",
                ));
            }
            let msg_len = u32::from_be_bytes([
                self.raw_in[1],
                self.raw_in[2],
                self.raw_in[3],
                self.raw_in[4],
            ]) as usize;
            if self.raw_in.len() < 5 + msg_len {
                break;
            }
            self.raw_in.advance(5);
            let msg = self.raw_in.split_to(msg_len);
            if msg.is_empty() {
                continue;
            }
            // Decode protobuf field 1 (wire type 2 = length-delimited, tag byte 0x0A).
            let mut pos = 0usize;
            while pos < msg.len() {
                let tag = msg[pos];
                pos += 1;
                let (len, consumed) = decode_varint(&msg[pos..])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                pos += consumed;
                let len = len as usize;
                if pos + len > msg.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf bytes field",
                    ));
                }
                if tag == 0x0A {
                    self.decoded_in.extend_from_slice(&msg[pos..pos + len]);
                }
                pos += len;
            }
        }
        Ok(())
    }
}

impl AsyncRead for GrpcProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.decoded_in.is_empty() {
                let n = buf.remaining().min(self.decoded_in.len());
                buf.put_slice(&self.decoded_in[..n]);
                self.decoded_in.advance(n);
                return Poll::Ready(Ok(()));
            }

            if let Poll::Ready(item) = self.recv.poll_data(cx) {
                match item {
                    Some(Ok(chunk)) => {
                        let len = chunk.len();
                        let _ = self.recv.flow_control().release_capacity(len);
                        self.raw_in.extend_from_slice(&chunk);
                        if let Err(e) = self.drain_grpc_frames() {
                            return Poll::Ready(Err(e));
                        }
                        continue;
                    }
                    Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
                    None => return Poll::Ready(Ok(())),
                }
            } else {
                return Poll::Pending;
            }
        }
    }
}

impl AsyncWrite for GrpcProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max_chunk = buf.len().min(64 * 1024);
        // Reserve H2 flow-control capacity matching the framed payload length.
        let need = max_chunk + 10;
        self.send.reserve_capacity(need);
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                let take = cap.saturating_sub(10).min(max_chunk);
                if take == 0 {
                    return Poll::Pending;
                }
                let frame = encode_grpc_bytes_frame(&buf[..take]);
                self.send
                    .send_data(frame, false)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC H2 send stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

/// Opens a gRPC streaming tunnel (`POST /{service_name}/Tun`) over an established stream.
pub async fn connect_grpc(
    stream: ProxyStream,
    host: &str,
    service_name: &str,
) -> Result<ProxyStream> {
    let (mut client, conn) = h2::client::handshake(stream)
        .await
        .map_err(|e| NebulaError::Protocol(format!("gRPC H2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let svc = service_name.trim_matches('/');
    let uri = format!("https://{host}/{svc}/Tun");
    let req = Request::builder()
        .method(http::Method::POST)
        .uri(&uri)
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header(http::header::TE, "trailers")
        .body(())
        .map_err(|e| NebulaError::Protocol(format!("invalid gRPC request: {e}")))?;

    let (resp_fut, send) = client
        .send_request(req, false)
        .map_err(|e| NebulaError::Protocol(format!("gRPC send_request failed: {e}")))?;
    let resp = resp_fut
        .await
        .map_err(|e| NebulaError::Protocol(format!("gRPC response failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(NebulaError::Protocol(format!(
            "gRPC server returned status {}",
            resp.status()
        )));
    }
    let recv = resp.into_body();
    Ok(Box::new(GrpcProxyStream {
        send,
        recv,
        raw_in: BytesMut::new(),
        decoded_in: BytesMut::new(),
    }))
}

/// Encodes a byte slice as a gRPC 5-byte framed protobuf `message Hunk { bytes data = 1; }`.
pub fn encode_grpc_bytes_frame(payload: &[u8]) -> Bytes {
    let mut proto = Vec::with_capacity(1 + 5 + payload.len());
    proto.push(0x0A);
    encode_varint(payload.len() as u64, &mut proto);
    proto.extend_from_slice(payload);

    let mut frame = Vec::with_capacity(5 + proto.len());
    frame.push(0x00);
    frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    frame.extend_from_slice(&proto);
    Bytes::from(frame)
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn decode_varint(buf: &[u8]) -> std::result::Result<(u64, usize), &'static str> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, i + 1));
        }
        shift += 7;
        if shift >= 64 {
            return Err("protobuf varint overflow");
        }
    }
    Err("truncated protobuf varint")
}
