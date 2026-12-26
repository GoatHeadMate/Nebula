//! gRPC HTTP/2 (`Gun` / `Tun`) stream transport adapter.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::Request;
use nebula_core::{NebulaError, ProxyStream, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_GRPC_MSG_LEN: usize = 1024 * 1024; // 1 MiB
const MAX_GRPC_DECODED_BUF: usize = 256 * 1024;

/// Adapts a bidirectional HTTP/2 gRPC stream using standard 5-byte gRPC + protobuf field-1 framing.
pub struct GrpcProxyStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    raw_in: BytesMut,
    decoded_in: BytesMut,
    unreleased_cap: usize,
}

fn parse_grpc_header(raw: &[u8]) -> io::Result<Option<usize>> {
    if raw.len() < 5 {
        return Ok(None);
    }
    let compressed = raw[0];
    if compressed != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "compressed gRPC frames unsupported",
        ));
    }
    let msg_len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    if msg_len > MAX_GRPC_MSG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "gRPC frame exceeds 1 MiB limit",
        ));
    }
    if raw.len() < 5 + msg_len {
        return Ok(None);
    }
    Ok(Some(msg_len))
}

impl GrpcProxyStream {
    fn drain_grpc_frames(&mut self) -> io::Result<()> {
        while let Some(msg_len) = parse_grpc_header(&self.raw_in)? {
            self.raw_in.advance(5);
            let msg = self.raw_in.split_to(msg_len);
            if msg.is_empty() {
                continue;
            }
            // Decode protobuf field 1 (wire type 2 = length-delimited, tag byte 0x0A).
            let mut pos = 0usize;
            while pos < msg.len() {
                let (tag, tc) = decode_varint(&msg[pos..])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                pos += tc;
                let wire_type = tag & 0x07;
                match wire_type {
                    0 => {
                        let (_, vc) = decode_varint(&msg[pos..])
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        pos += vc;
                    }
                    1 => {
                        pos = pos.checked_add(8).filter(|&e| e <= msg.len()).ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "truncated protobuf fixed64")
                        })?;
                    }
                    2 => {
                        let (len, consumed) = decode_varint(&msg[pos..])
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        pos += consumed;
                        let field_len = usize::try_from(len).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "protobuf length overflow")
                        })?;
                        let end = pos
                            .checked_add(field_len)
                            .filter(|&e| e <= msg.len())
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "truncated protobuf bytes field",
                                )
                            })?;
                        if tag == 0x0A {
                            self.decoded_in.extend_from_slice(&msg[pos..end]);
                        }
                        pos = end;
                    }
                    5 => {
                        pos = pos.checked_add(4).filter(|&e| e <= msg.len()).ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "truncated protobuf fixed32")
                        })?;
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unsupported protobuf wire type",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn release_flow_cap_if_ready(&mut self) {
        if self.unreleased_cap > 0
            && self.raw_in.len() + self.decoded_in.len() <= MAX_GRPC_DECODED_BUF
        {
            let _ = self.recv.flow_control().release_capacity(self.unreleased_cap);
            self.unreleased_cap = 0;
        }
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
                if self.decoded_in.is_empty() && self.decoded_in.capacity() > 64 * 1024 {
                    self.decoded_in = BytesMut::new();
                }
                self.release_flow_cap_if_ready();
                return Poll::Ready(Ok(()));
            }
            if self.raw_in.is_empty() && self.raw_in.capacity() > 64 * 1024 {
                self.raw_in = BytesMut::new();
            }
            self.release_flow_cap_if_ready();

            if let Poll::Ready(item) = self.recv.poll_data(cx) {
                match item {
                    Some(Ok(chunk)) => {
                        self.unreleased_cap += chunk.len();
                        self.raw_in.extend_from_slice(&chunk);
                        if let Err(e) = self.drain_grpc_frames() {
                            return Poll::Ready(Err(e));
                        }
                        self.release_flow_cap_if_ready();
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
                    // Request strictly larger capacity so H2 registers a waker instead of stalling.
                    self.send.reserve_capacity(cap + need);
                    cx.waker().wake_by_ref();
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
        unreleased_cap: 0,
    }))
}

/// Encodes a byte slice as a gRPC 5-byte framed protobuf `message Hunk { bytes data = 1; }`.
pub fn encode_grpc_bytes_frame(payload: &[u8]) -> Bytes {
    let mut vlen_buf = [0u8; 10];
    let vlen_n = encode_varint_arr(payload.len() as u64, &mut vlen_buf);
    let proto_len = 1 + vlen_n + payload.len();
    let mut frame = BytesMut::with_capacity(5 + proto_len);
    frame.put_u8(0x00);
    frame.put_u32(proto_len as u32);
    frame.put_u8(0x0A);
    frame.put_slice(&vlen_buf[..vlen_n]);
    frame.put_slice(payload);
    frame.freeze()
}

fn encode_varint_arr(mut v: u64, out: &mut [u8; 10]) -> usize {
    let mut i = 0;
    while v >= 0x80 {
        out[i] = ((v as u8) & 0x7F) | 0x80;
        v >>= 7;
        i += 1;
    }
    out[i] = v as u8;
    i + 1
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_oversized_frame_rejected() {
        let mut frame = [0u8; 5];
        frame[1..5].copy_from_slice(&((MAX_GRPC_MSG_LEN as u32) + 1).to_be_bytes());
        assert!(parse_grpc_header(&frame).is_err());

        let mut ok_hdr = [0u8; 5];
        ok_hdr[1..5].copy_from_slice(&16u32.to_be_bytes());
        assert_eq!(parse_grpc_header(&ok_hdr).unwrap(), None);
    }
}
