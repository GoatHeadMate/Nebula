//! Userspace `smoltcp` `any_ip` L3-to-L4 TCP/UDP transparent proxy stack for TUN devices.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use nebula_core::{
    NebulaError, Network, Packet, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_inbound::SessionHandler;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr,
    TcpPacket, UdpPacket, UdpRepr,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::device::PacketTransport;

struct TunVirtDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

struct RxTok(Vec<u8>);
impl RxToken for RxTok {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TxTok<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for TxTok<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for TunVirtDevice {
    type RxToken<'a>
        = RxTok
    where
        Self: 'a;
    type TxToken<'a>
        = TxTok<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((RxTok(pkt), TxTok(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TxTok(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct AcceptedTcpBridge {
    handle: SocketHandle,
    from_handler: mpsc::Receiver<Vec<u8>>,
    to_handler: mpsc::Sender<Vec<u8>>,
    pending_tx: BytesMut,
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    eof_sent: bool,
}

/// Runs the userspace `any_ip` TCP/UDP TUN stack over `transport` until `cancel` triggers.
pub async fn run_tun_stack(
    tag: String,
    transport: Arc<dyn PacketTransport>,
    mtu: u16,
    handler: Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut device = TunVirtDevice {
        mtu: usize::from(mtu.max(576)),
        rx_queue: VecDeque::new(),
        tx_queue: VecDeque::new(),
    };
    let mut iface = Interface::new(
        IfaceConfig::new(HardwareAddress::Ip),
        &mut device,
        SmolInstant::now(),
    );
    let gw_v4 = Ipv4Addr::new(198, 18, 0, 1);
    let gw_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(gw_v4), 0));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(gw_v6), 0));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(gw_v4);
    let _ = iface.routes_mut().add_default_ipv6_route(gw_v6);

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_bridges: Vec<AcceptedTcpBridge> = Vec::new();
    let mut active_tcp_flows: HashMap<(SocketAddr, SocketAddr), SocketHandle> = HashMap::new();
    let mut udp_sessions: HashMap<SocketAddr, (mpsc::Sender<Packet>, Instant)> = HashMap::new();
    let (udp_out_tx, mut udp_out_rx) = mpsc::channel::<(SocketAddr, Packet)>(256);

    let mut tick = tokio::time::interval(Duration::from_millis(5));
    let mut udp_gc_tick = tokio::time::interval(Duration::from_secs(10));
    let io_notify = Arc::new(tokio::sync::Notify::new());
    let rx_backpressure = Arc::new(AtomicBool::new(false));
    let mut rx_scratch = vec![0u8; 16 * 1024];
    const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = io_notify.notified() => {}
            _ = tick.tick() => {}
            _ = udp_gc_tick.tick() => {
                let now = Instant::now();
                udp_sessions.retain(|_, (tx, last_seen)| {
                    !tx.is_closed() && now.duration_since(*last_seen) < UDP_IDLE_TIMEOUT
                });
            }
            pkt_res = transport.recv_packet() => {
                let Ok(pkt) = pkt_res else { break };
                if let Some((src, dst, payload)) = parse_udp_packet(&pkt) {
                    let now = Instant::now();
                    let entry = udp_sessions.entry(src).or_insert_with(|| {
                        let (in_tx, in_rx) = mpsc::channel(64);
                        let pc = Box::new(TunUdpPacketConn {
                            client_addr: src,
                            rx: tokio::sync::Mutex::new(in_rx),
                            out_tx: udp_out_tx.clone(),
                        });
                        let meta = SessionMetadata::new(
                            &tag,
                            "tun",
                            Network::Udp,
                            src,
                            TargetAddr::from_socket_addr(dst),
                        );
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let _ = h.handle_udp(pc, meta).await;
                        });
                        (in_tx, now)
                    });
                    entry.1 = now;
                    let _ = entry.0.try_send(Packet {
                        src: Some(TargetAddr::from_socket_addr(src)),
                        dst: TargetAddr::from_socket_addr(dst),
                        payload: Bytes::from(payload),
                    });
                    continue;
                }

                // Dynamically open a listening smoltcp TCP socket on new SYN packets.
                if let Some((src, dst, is_syn)) = parse_tcp_tuple(&pkt) {
                    if is_syn && !active_tcp_flows.contains_key(&(src, dst)) {
                        let rx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 65535]);
                        let tx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 65535]);
                        let mut tcp = smol_tcp::Socket::new(rx_buf, tx_buf);
                        if tcp.listen((IpAddress::from(dst.ip()), dst.port())).is_ok() {
                            let handle = sockets.add(tcp);
                            active_tcp_flows.insert((src, dst), handle);
                            let (app_tx, app_from) = mpsc::channel(64);
                            let (to_app, app_rx) = mpsc::channel(64);
                            tcp_bridges.push(AcceptedTcpBridge {
                                handle,
                                from_handler: app_from,
                                to_handler: to_app,
                                pending_tx: BytesMut::new(),
                                src_addr: src,
                                dst_addr: dst,
                                eof_sent: false,
                            });
                            let stream: ProxyStream = Box::new(TunChannelStream {
                                tx: app_tx,
                                rx: app_rx,
                                io_notify: Arc::clone(&io_notify),
                                rx_backpressure: Arc::clone(&rx_backpressure),
                                read_buf: BytesMut::new(),
                                reserve_fut: std::sync::Mutex::new(None),
                            });
                            let meta = SessionMetadata::new(
                                &tag,
                                "tun",
                                Network::Tcp,
                                src,
                                TargetAddr::from_socket_addr(dst),
                            );
                            let h = Arc::clone(&handler);
                            tokio::spawn(async move {
                                let _ = h.handle_tcp(stream, meta).await;
                            });
                        }
                    }
                    device.rx_queue.push_back(pkt);
                }
            }
            Some((client_addr, reply_pkt)) = udp_out_rx.recv() => {
                if let Some(src_ip) = reply_pkt.src.and_then(|s| s.as_ip().map(|ip| SocketAddr::new(ip, s.port)))
                    && let Some(raw) = build_udp_ip_packet(src_ip, client_addr, &reply_pkt.payload)
                {
                    let _ = transport.send_packet(&raw).await;
                }
            }
        }

        // Pump handler -> smoltcp TCP sockets (contiguous BytesMut avoids VecDeque collect copies)
        for b in &mut tcp_bridges {
            while let Ok(chunk) = b.from_handler.try_recv() {
                b.pending_tx.extend_from_slice(&chunk);
            }
            let s = sockets.get_mut::<smol_tcp::Socket>(b.handle);
            if s.can_send() && !b.pending_tx.is_empty() {
                if let Ok(sent) = s.send_slice(&b.pending_tx) {
                    b.pending_tx.advance(sent);
                }
            }
        }

        let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);

        // Pump smoltcp TCP sockets -> handler with lossless try_reserve backpressure
        let mut to_remove = Vec::new();
        let mut drained_rx = false;
        for (idx, b) in tcp_bridges.iter_mut().enumerate() {
            let s = sockets.get_mut::<smol_tcp::Socket>(b.handle);
            while s.can_recv() {
                let Ok(permit) = b.to_handler.try_reserve() else {
                    rx_backpressure.store(true, Ordering::Release);
                    break;
                };
                match s.recv_slice(&mut rx_scratch) {
                    Ok(n) if n > 0 => {
                        permit.send(rx_scratch[..n].to_vec());
                        drained_rx = true;
                    }
                    _ => break,
                }
            }
            if !s.is_active() && b.eof_sent {
                to_remove.push(idx);
            } else if matches!(
                s.state(),
                smol_tcp::State::Closed | smol_tcp::State::TimeWait
            ) {
                b.eof_sent = true;
            }
        }
        for idx in to_remove.into_iter().rev() {
            let removed = tcp_bridges.swap_remove(idx);
            active_tcp_flows.remove(&(removed.src_addr, removed.dst_addr));
            sockets.remove(removed.handle);
        }

        if drained_rx {
            let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);
        }

        // Flush smoltcp TX IP packets back to TUN transport
        while let Some(ip_pkt) = device.tx_queue.pop_front() {
            let _ = transport.send_packet(&ip_pkt).await;
        }
    }

    Ok(())
}

struct TunUdpPacketConn {
    client_addr: SocketAddr,
    rx: tokio::sync::Mutex<mpsc::Receiver<Packet>>,
    out_tx: mpsc::Sender<(SocketAddr, Packet)>,
}

#[async_trait]
impl PacketConn for TunUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| NebulaError::Closed("TUN UDP session closed".into()))
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        self.out_tx
            .send((self.client_addr, packet))
            .await
            .map_err(|_| NebulaError::Closed("TUN UDP stack closed".into()))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.client_addr)
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

type PermitFuture = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    mpsc::OwnedPermit<Vec<u8>>,
                    mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

struct TunChannelStream {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    io_notify: Arc<tokio::sync::Notify>,
    rx_backpressure: Arc<AtomicBool>,
    read_buf: BytesMut,
    reserve_fut: std::sync::Mutex<Option<PermitFuture>>,
}

impl AsyncRead for TunChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = buf.remaining().min(self.read_buf.len());
            buf.put_slice(&self.read_buf[..n]);
            let _ = self.read_buf.split_to(n);
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                if self.rx_backpressure.load(Ordering::Relaxed)
                    && self.rx_backpressure.swap(false, Ordering::AcqRel)
                {
                    self.io_notify.notify_one();
                }
                let n = buf.remaining().min(chunk.len());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf.extend_from_slice(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TunChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Ok(permit) = this.tx.clone().try_reserve_owned() {
            permit.send(buf.to_vec());
            this.io_notify.notify_one();
            return Poll::Ready(Ok(buf.len()));
        }
        if this.tx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN tx channel closed",
            )));
        }
        let mut guard = this.reserve_fut.lock().unwrap_or_else(|e| e.into_inner());
        let tx_clone = this.tx.clone();
        let fut = guard.get_or_insert_with(|| Box::pin(tx_clone.reserve_owned()));
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                *guard = None;
                permit.send(buf.to_vec());
                this.io_notify.notify_one();
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(_)) => {
                *guard = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TUN tx channel closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn parse_tcp_tuple(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, bool)> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            let src = SocketAddr::new(IpAddr::V4(ip.src_addr()), tcp.src_port());
            let dst = SocketAddr::new(IpAddr::V4(ip.dst_addr()), tcp.dst_port());
            Some((src, dst, tcp.syn() && !tcp.ack()))
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            let src = SocketAddr::new(IpAddr::V6(ip.src_addr()), tcp.src_port());
            let dst = SocketAddr::new(IpAddr::V6(ip.dst_addr()), tcp.dst_port());
            Some((src, dst, tcp.syn() && !tcp.ack()))
        }
        _ => None,
    }
}

fn parse_udp_packet(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Udp {
                return None;
            }
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            let src = SocketAddr::new(IpAddr::V4(ip.src_addr()), udp.src_port());
            let dst = SocketAddr::new(IpAddr::V4(ip.dst_addr()), udp.dst_port());
            Some((src, dst, udp.payload().to_vec()))
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Udp {
                return None;
            }
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            let src = SocketAddr::new(IpAddr::V6(ip.src_addr()), udp.src_port());
            let dst = SocketAddr::new(IpAddr::V6(ip.dst_addr()), udp.dst_port());
            Some((src, dst, udp.payload().to_vec()))
        }
        _ => None,
    }
}

fn build_udp_ip_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let checksums = ChecksumCapabilities::default();
    let udp_repr = UdpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
    };
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let ip_repr = Ipv4Repr {
                src_addr: s4,
                dst_addr: d4,
                next_header: IpProtocol::Udp,
                payload_len: udp_repr.header_len() + payload.len(),
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + udp_repr.header_len() + payload.len()];
            let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &checksums);
            let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::from(s4),
                &IpAddress::from(d4),
                payload.len(),
                |out| out.copy_from_slice(payload),
                &checksums,
            );
            Some(buf)
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let ip_repr = Ipv6Repr {
                src_addr: s6,
                dst_addr: d6,
                next_header: IpProtocol::Udp,
                payload_len: udp_repr.header_len() + payload.len(),
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + udp_repr.header_len() + payload.len()];
            let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt);
            let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::from(s6),
                &IpAddress::from(d6),
                payload.len(),
                |out| out.copy_from_slice(payload),
                &checksums,
            );
            Some(buf)
        }
        _ => None,
    }
}
