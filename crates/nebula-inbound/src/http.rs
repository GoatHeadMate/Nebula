//! HTTP CONNECT tunnel and HTTP/1.x forward proxy inbound.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use bytes::BytesMut;
use nebula_config::UserCredential;
use nebula_core::{
    AsyncStream, Inbound, NebulaError, Network, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_transport::PrefixedStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::handler::SessionHandler;

/// Handles a single accepted HTTP proxy client stream (CONNECT or plain forward proxy).
pub async fn handle_http_stream(
    stream: ProxyStream,
    peer: SocketAddr,
    tag: &str,
    users: &[UserCredential],
    handler: Arc<dyn SessionHandler>,
) -> Result<()> {
    handle_http_stream_with_buf(
        stream,
        BytesMut::with_capacity(512),
        peer,
        Arc::from(tag),
        users,
        handler,
    )
    .await
}

/// Own only the parsed destination and any early tunnel bytes across awaits.
pub(super) enum HttpStart {
    Connect(TargetAddr, BytesMut),
    Buffered(BytesMut),
}

impl HttpStart {
    pub(super) fn parse(initial: &[u8], users: &[UserCredential]) -> Result<Self> {
        if users.is_empty()
            && let Some(end) = initial.windows(4).position(|w| w == b"\r\n\r\n")
            && let Some(line_end) = initial[..end + 2].windows(2).position(|w| w == b"\r\n")
            && let Ok(line) = std::str::from_utf8(&initial[..line_end])
        {
            let mut parts = line.split_whitespace();
            if let (Some(method), Some(target)) = (parts.next(), parts.next())
                && method.eq_ignore_ascii_case("CONNECT")
            {
                return Ok(Self::Connect(
                    target.parse()?,
                    BytesMut::from(&initial[end + 4..]),
                ));
            }
        }
        let mut buf = BytesMut::with_capacity(initial.len().max(512));
        buf.extend_from_slice(initial);
        Ok(Self::Buffered(buf))
    }
}

/// Native TCP handler for callers with an initial HTTP prefix.
pub async fn handle_http_tcp_with_initial(
    stream: tokio::net::TcpStream,
    initial: &[u8],
    peer: SocketAddr,
    tag: Arc<str>,
    users: &[UserCredential],
    handler: Arc<dyn SessionHandler>,
) -> Result<()> {
    let start = HttpStart::parse(initial, users)?;
    handle_http_tcp_with_initial_data(stream, start, peer, tag, users, handler).await
}

pub(super) async fn handle_http_tcp_with_initial_data(
    mut stream: tokio::net::TcpStream,
    start: HttpStart,
    peer: SocketAddr,
    tag: Arc<str>,
    users: &[UserCredential],
    handler: Arc<dyn SessionHandler>,
) -> Result<()> {
    match start {
        HttpStart::Connect(dst, tail) => {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            let meta = SessionMetadata::new(tag, "http", Network::Tcp, peer, dst);
            if tail.is_empty() {
                return handler.handle_tcp_native(stream, meta).await;
            }
            let wrapped = Box::new(PrefixedStream::new(Box::new(stream), tail));
            handler.handle_tcp(wrapped, meta).await
        }
        HttpStart::Buffered(buf) => {
            handle_http_tcp_with_buf(stream, buf, peer, tag, users, handler).await
        }
    }
}

/// Native `TcpStream` HTTP proxy parser keeping fragmented and authenticated `CONNECT`
/// requests (with no leftover pipelined bytes) on `handle_tcp_native`.
pub async fn handle_http_tcp_with_buf(
    mut stream: tokio::net::TcpStream,
    mut buf: BytesMut,
    peer: SocketAddr,
    tag: Arc<str>,
    users: &[UserCredential],
    handler: Arc<dyn SessionHandler>,
) -> Result<()> {
    let mut scan_from = 0;
    let header_end = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Some(pos) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<usize, NebulaError>(scan_from + pos + 4);
            }
            if buf.len() > 16 * 1024 {
                return Err(NebulaError::Protocol("HTTP proxy header too large".into()));
            }
            scan_from = buf.len().saturating_sub(3);
            let n = (&mut stream).take(1024).read_buf(&mut buf).await?;
            if n == 0 {
                return Err(NebulaError::Closed("EOF reading HTTP proxy header".into()));
            }
        }
    })
    .await
    .map_err(|_| NebulaError::Timeout("HTTP proxy header read timeout".into()))??;

    let (header, leftover) = buf.split_at(header_end);

    if users.is_empty()
        && let Some(line_end) = header.windows(2).position(|w| w == b"\r\n")
        && let Ok(req_line) = std::str::from_utf8(&header[..line_end])
    {
        let mut parts = req_line.split_whitespace();
        if let (Some(method), Some(target_raw)) = (parts.next(), parts.next())
            && method.eq_ignore_ascii_case("CONNECT")
        {
            let dst: TargetAddr = target_raw.parse()?;
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            stream.flush().await?;
            let meta = SessionMetadata::new(tag, "http", Network::Tcp, peer, dst);
            if leftover.is_empty() {
                drop(buf);
                return handler.handle_tcp_native(stream, meta).await;
            }
            let wrapped: ProxyStream = Box::new(PrefixedStream::new(
                Box::new(stream),
                buf.split_off(header_end),
            ));
            return handler.handle_tcp(wrapped, meta).await;
        }
    }

    let head = std::str::from_utf8(header)
        .map_err(|_| NebulaError::Protocol("non-UTF8 HTTP proxy header".into()))?;
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| NebulaError::Protocol("empty HTTP proxy request".into()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| NebulaError::Protocol("missing HTTP method".into()))?;
    let target_raw = parts
        .next()
        .ok_or_else(|| NebulaError::Protocol("missing HTTP target".into()))?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    if !users.is_empty() {
        let auth_val = lines
            .clone()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("proxy-authorization"))
            .map(|(_, v)| v.trim());
        let authorized = auth_val.is_some_and(|val| verify_basic_auth(val, users));
        if !authorized {
            stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Nebula\"\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            stream.flush().await?;
            return Err(NebulaError::Auth("HTTP proxy authentication failed".into()));
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let dst: TargetAddr = target_raw.parse()?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        stream.flush().await?;
        let meta = SessionMetadata::new(tag, "http", Network::Tcp, peer, dst);
        if leftover.is_empty() {
            drop(buf);
            return handler.handle_tcp_native(stream, meta).await;
        }
        let wrapped: ProxyStream = Box::new(PrefixedStream::new(
            Box::new(stream),
            buf.split_off(header_end),
        ));
        return handler.handle_tcp(wrapped, meta).await;
    }

    // Plain HTTP forward proxy: rewrite absolute-form URI to origin-form.
    let (dst, origin_path) = parse_forward_target(target_raw, head)?;
    let mut rewritten = BytesMut::with_capacity(head.len() + leftover.len());
    rewritten.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
    for line in head.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, _)) = line.split_once(':')
            && (k.trim().eq_ignore_ascii_case("proxy-connection")
                || k.trim().eq_ignore_ascii_case("proxy-authorization"))
        {
            continue;
        }
        rewritten.extend_from_slice(line.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"\r\n");
    rewritten.extend_from_slice(leftover);
    drop(buf);

    let wrapped: ProxyStream = Box::new(PrefixedStream::new(Box::new(stream), rewritten));
    let meta = SessionMetadata::new(tag, "http", Network::Tcp, peer, dst);
    handler.handle_tcp(wrapped, meta).await
}

/// Zero-allocation fast path for HTTP CONNECT when the full header arrived in the initial read.
pub async fn handle_http_stream_with_initial<S: AsyncStream>(
    mut stream: S,
    initial: &[u8],
    peer: SocketAddr,
    tag: Arc<str>,
    users: &[UserCredential],
    handler: Arc<dyn SessionHandler>,
) -> Result<()> {
    if users.is_empty()
        && let Some(pos) = initial.windows(4).position(|w| w == b"\r\n\r\n")
    {
        let header_end = pos + 4;
        let header = &initial[..header_end];
        if let Some(line_end) = header.windows(2).position(|w| w == b"\r\n")
            && let Ok(req_line) = std::str::from_utf8(&header[..line_end])
        {
            let mut parts = req_line.split_whitespace();
            if let (Some(method), Some(target_raw)) = (parts.next(), parts.next())
                && method.eq_ignore_ascii_case("CONNECT")
            {
                let dst: TargetAddr = target_raw.parse()?;
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let wrapped: ProxyStream = if header_end == initial.len() {
                    Box::new(stream)
                } else {
                    Box::new(PrefixedStream::new(
                        Box::new(stream),
                        BytesMut::from(&initial[header_end..]),
                    ))
                };
                let meta = SessionMetadata::new(tag, "http", Network::Tcp, peer, dst);
                return handler.handle_tcp(wrapped, meta).await;
            }
        }
    }
    let mut buf = BytesMut::with_capacity(initial.len().max(512));
    buf.extend_from_slice(initial);
    handle_http_stream_with_buf(stream, buf, peer, tag, users, handler).await
}

/// Handles an HTTP proxy client stream starting from any pre-read bytes in `buf`,
/// avoiding an outer `PeekStream` wrapper and duplicate header buffer allocation.
pub async fn handle_http_stream_with_buf<S: AsyncStream>(
    mut stream: S,
    mut buf: BytesMut,
    peer: SocketAddr,
    tag: Arc<str>,
    users: &[UserCredential],
    handler: Arc<dyn SessionHandler>,
) -> Result<()> {
    let mut scan_from = 0;
    let header_end = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Some(pos) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<usize, NebulaError>(scan_from + pos + 4);
            }
            if buf.len() > 16 * 1024 {
                return Err(NebulaError::Protocol("HTTP proxy header too large".into()));
            }
            // Only the last three bytes can start a delimiter crossing a read.
            scan_from = buf.len().saturating_sub(3);
            let n = (&mut stream).take(1024).read_buf(&mut buf).await?;
            if n == 0 {
                return Err(NebulaError::Closed("EOF reading HTTP proxy header".into()));
            }
        }
    })
    .await
    .map_err(|_| NebulaError::Timeout("HTTP proxy header read timeout".into()))??;

    let (header, leftover) = buf.split_at(header_end);

    // Fast path for unauthenticated CONNECT: validate UTF-8 only on the request line.
    if users.is_empty()
        && let Some(line_end) = header.windows(2).position(|w| w == b"\r\n")
        && let Ok(req_line) = std::str::from_utf8(&header[..line_end])
    {
        let mut parts = req_line.split_whitespace();
        if let (Some(method), Some(target_raw)) = (parts.next(), parts.next())
            && method.eq_ignore_ascii_case("CONNECT")
        {
            let dst: TargetAddr = target_raw.parse()?;
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            stream.flush().await?;
            let wrapped: ProxyStream = if leftover.is_empty() {
                drop(buf);
                Box::new(stream)
            } else {
                Box::new(PrefixedStream::new(
                    Box::new(stream),
                    buf.split_off(header_end),
                ))
            };
            let meta = SessionMetadata::new(tag, "http", Network::Tcp, peer, dst);
            return handler.handle_tcp(wrapped, meta).await;
        }
    }

    let head = std::str::from_utf8(header)
        .map_err(|_| NebulaError::Protocol("non-UTF8 HTTP proxy header".into()))?;

    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| NebulaError::Protocol("empty HTTP proxy request".into()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| NebulaError::Protocol("missing HTTP method".into()))?;
    let target_raw = parts
        .next()
        .ok_or_else(|| NebulaError::Protocol("missing HTTP target".into()))?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    // Check optional Basic Proxy-Authorization
    if !users.is_empty() {
        let auth_val = lines
            .clone()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("proxy-authorization"))
            .map(|(_, v)| v.trim());
        let authorized = auth_val.is_some_and(|val| verify_basic_auth(val, users));
        if !authorized {
            stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Nebula\"\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            stream.flush().await?;
            return Err(NebulaError::Auth("HTTP proxy authentication failed".into()));
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let dst: TargetAddr = target_raw.parse()?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        stream.flush().await?;
        let wrapped: ProxyStream = if leftover.is_empty() {
            drop(buf);
            Box::new(stream)
        } else {
            Box::new(PrefixedStream::new(
                Box::new(stream),
                buf.split_off(header_end),
            ))
        };
        let meta = SessionMetadata::new(tag, "http", Network::Tcp, peer, dst);
        return handler.handle_tcp(wrapped, meta).await;
    }

    // Plain HTTP forward proxy: rewrite absolute-form URI to origin-form.
    let (dst, origin_path) = parse_forward_target(target_raw, head)?;
    let mut rewritten = BytesMut::with_capacity(head.len() + leftover.len());
    rewritten.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
    for line in head.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, _)) = line.split_once(':')
            && (k.trim().eq_ignore_ascii_case("proxy-connection")
                || k.trim().eq_ignore_ascii_case("proxy-authorization"))
        {
            continue;
        }
        rewritten.extend_from_slice(line.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"\r\n");
    rewritten.extend_from_slice(leftover);
    drop(buf);

    let wrapped: ProxyStream = Box::new(PrefixedStream::new(Box::new(stream), rewritten));
    let meta = SessionMetadata::new(tag, "http", Network::Tcp, peer, dst);
    handler.handle_tcp(wrapped, meta).await
}

fn verify_basic_auth(header_val: &str, users: &[UserCredential]) -> bool {
    let Some(b64) = header_val
        .strip_prefix("Basic ")
        .or_else(|| header_val.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(pair) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let Some((user, pass)) = pair.split_once(':') else {
        return false;
    };
    users
        .iter()
        .any(|c| c.username == user && c.password == pass)
}

fn parse_forward_target(target_raw: &str, head: &str) -> Result<(TargetAddr, String)> {
    if let Some(rest) = target_raw
        .strip_prefix("http://")
        .or_else(|| target_raw.strip_prefix("HTTP://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let dst = if authority.contains(':') && !authority.ends_with(']') {
            authority.parse::<TargetAddr>()?
        } else {
            TargetAddr::from_domain(authority.trim_matches(['[', ']']), 80)
        };
        return Ok((dst, path.to_string()));
    }

    // Fallback to Host header if client sent origin-form URI directly.
    let host_val = head
        .split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim())
        .ok_or_else(|| NebulaError::Protocol("missing Host header in HTTP request".into()))?;
    let dst = if host_val.contains(':') && !host_val.ends_with(']') {
        host_val.parse::<TargetAddr>()?
    } else {
        TargetAddr::from_domain(host_val.trim_matches(['[', ']']), 80)
    };
    Ok((dst, target_raw.to_string()))
}

/// Standalone HTTP proxy inbound listener.
pub struct HttpInbound {
    tag: Arc<str>,
    listen: SocketAddr,
    users: Arc<[UserCredential]>,
    handler: Arc<dyn SessionHandler>,
}

impl HttpInbound {
    /// Creates a new HTTP proxy inbound.
    pub fn new(
        tag: String,
        listen: SocketAddr,
        users: Vec<UserCredential>,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag: Arc::from(tag),
            listen,
            users: Arc::from(users),
            handler,
        }
    }

    /// Serves HTTP proxy connections on an already-bound [`TcpListener`].
    pub async fn serve(&self, listener: TcpListener, cancel: CancellationToken) -> Result<()> {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((stream, peer)) = res else {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let tag = Arc::clone(&self.tag);
                    let users = Arc::clone(&self.users);
                    let handler = Arc::clone(&self.handler);
                    tokio::spawn(async move {
                        let _ = handle_http_tcp_with_buf(
                            stream,
                            BytesMut::with_capacity(512),
                            peer,
                            tag,
                            &users,
                            handler,
                        )
                        .await;
                    });
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Inbound for HttpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "http"
    }

    async fn start(&self, cancel: CancellationToken) -> Result<()> {
        let listener = TcpListener::bind(self.listen).await?;
        self.serve(listener, cancel).await
    }
}
