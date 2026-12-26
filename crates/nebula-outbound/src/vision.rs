//! `xtls-rprx-vision` padding and Direct-mode zero-copy transition stream wrapper.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BufMut, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const CMD_CONTINUE: u8 = 0x00;
const CMD_END: u8 = 0x01;
const CMD_DIRECT: u8 = 0x02;

/// Wraps a VLESS TCP stream implementing `xtls-rprx-vision` padding and Direct copy transition.
pub struct VisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    write_uuid_sent: bool,
    write_direct: bool,
    read_uuid_skipped: bool,
    read_direct: bool,
    raw_in: BytesMut,
    plain_in: BytesMut,
    write_buf: BytesMut,
    read_remaining_content: usize,
    read_remaining_padding: usize,
    read_pending_cmd: Option<u8>,
    write_packets_filtered: u8,
    saw_tls_handshake: bool,
}

impl<S> VisionStream<S> {
    /// Creates a new client-side `VisionStream`.
    pub fn new_client(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            write_uuid_sent: false,
            write_direct: false,
            read_uuid_skipped: false,
            read_direct: false,
            raw_in: BytesMut::with_capacity(8192),
            plain_in: BytesMut::with_capacity(8192),
            write_buf: BytesMut::new(),
            read_remaining_content: 0,
            read_remaining_padding: 0,
            read_pending_cmd: None,
            write_packets_filtered: 0,
            saw_tls_handshake: false,
        }
    }

    /// Returns `true` if outgoing writes have transitioned to Direct mode.
    pub fn is_write_direct(&self) -> bool {
        self.write_direct
    }

    /// Returns `true` if incoming reads have transitioned to Direct mode.
    pub fn is_read_direct(&self) -> bool {
        self.read_direct
    }

    fn drain_read_frames(&mut self) -> io::Result<()> {
        if !self.read_uuid_skipped {
            if self.raw_in.len() < 16 {
                return Ok(());
            }
            if self.raw_in[..16] != self.uuid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VLESS Vision response UUID mismatch",
                ));
            }
            self.raw_in.advance(16);
            self.read_uuid_skipped = true;
        }

        loop {
            if self.read_direct {
                if !self.raw_in.is_empty() {
                    self.plain_in.extend_from_slice(&self.raw_in);
                    self.raw_in.clear();
                }
                break;
            }

            if self.read_remaining_content > 0 {
                let take = self.read_remaining_content.min(self.raw_in.len());
                if take == 0 {
                    break;
                }
                self.plain_in.extend_from_slice(&self.raw_in[..take]);
                self.raw_in.advance(take);
                self.read_remaining_content -= take;
                if self.read_remaining_content == 0
                    && self.read_remaining_padding == 0
                    && let Some(cmd) = self.read_pending_cmd.take()
                {
                    match cmd {
                        CMD_DIRECT | CMD_END => self.read_direct = true,
                        _ => {}
                    }
                }
                continue;
            }

            if self.read_remaining_padding > 0 {
                let skip = self.read_remaining_padding.min(self.raw_in.len());
                if skip == 0 {
                    break;
                }
                self.raw_in.advance(skip);
                self.read_remaining_padding -= skip;
                if self.read_remaining_padding == 0
                    && let Some(cmd) = self.read_pending_cmd.take()
                {
                    match cmd {
                        CMD_DIRECT | CMD_END => self.read_direct = true,
                        _ => {}
                    }
                }
                continue;
            }

            if self.raw_in.len() < 5 {
                break;
            }
            let cmd = self.raw_in[0];
            let content_len = u16::from_be_bytes([self.raw_in[1], self.raw_in[2]]) as usize;
            let padding_len = u16::from_be_bytes([self.raw_in[3], self.raw_in[4]]) as usize;
            self.raw_in.advance(5);
            self.read_remaining_content = content_len;
            self.read_remaining_padding = padding_len;
            self.read_pending_cmd = Some(cmd);

            if content_len == 0 && padding_len == 0 {
                self.read_pending_cmd = None;
                if cmd == CMD_DIRECT || cmd == CMD_END {
                    self.read_direct = true;
                }
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.plain_in.is_empty() {
                let n = buf.remaining().min(self.plain_in.len());
                buf.put_slice(&self.plain_in[..n]);
                self.plain_in.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.read_direct && self.raw_in.is_empty() {
                if self.raw_in.capacity() > 0 {
                    self.raw_in = BytesMut::new();
                }
                if self.plain_in.capacity() > 0 {
                    self.plain_in = BytesMut::new();
                }
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            self.drain_read_frames()?;
            if !self.plain_in.is_empty() {
                continue;
            }

            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    self.raw_in.extend_from_slice(rbuf.filled());
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(w)) => this.write_buf.advance(w),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if this.write_direct {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let content_len = buf.len().min(u16::MAX as usize);
        let chunk = &buf[..content_len];
        // Track TLS handshake records before transitioning to Direct mode on TLS 1.3 AppData;
        // emit CMD_END after 8 non-TLS packets so non-TLS protocols stop paying padding overhead.
        if chunk.len() >= 3 && chunk[0] == 0x16 && chunk[1] == 0x03 {
            this.saw_tls_handshake = true;
        }
        let is_tls_app_data =
            chunk.len() >= 3 && chunk[0] == 0x17 && chunk[1] == 0x03 && chunk[2] == 0x03;
        this.write_packets_filtered = this.write_packets_filtered.saturating_add(1);
        let cmd = if is_tls_app_data && this.saw_tls_handshake {
            CMD_DIRECT
        } else if !this.saw_tls_handshake && this.write_packets_filtered >= 8 {
            CMD_END
        } else if is_tls_app_data {
            CMD_DIRECT
        } else {
            CMD_CONTINUE
        };

        let pad_len = if cmd == CMD_DIRECT {
            (rand::random::<u8>() % 32) as usize
        } else if cmd == CMD_END {
            0
        } else {
            (rand::random::<u8>() % 64) as usize + 16
        };

        if !this.write_uuid_sent {
            this.write_buf.extend_from_slice(&this.uuid);
            this.write_uuid_sent = true;
        }
        this.write_buf.put_u8(cmd);
        this.write_buf
            .extend_from_slice(&(content_len as u16).to_be_bytes());
        this.write_buf
            .extend_from_slice(&(pad_len as u16).to_be_bytes());
        this.write_buf.extend_from_slice(chunk);
        if pad_len > 0 {
            let start = this.write_buf.len();
            this.write_buf.resize(start + pad_len, 0);
            rand::thread_rng().fill_bytes(&mut this.write_buf[start..]);
        }

        if cmd == CMD_DIRECT || cmd == CMD_END {
            this.write_direct = true;
        }

        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(w)) => this.write_buf.advance(w),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(content_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(w)) => this.write_buf.advance(w),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}
