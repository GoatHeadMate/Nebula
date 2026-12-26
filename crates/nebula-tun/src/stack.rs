//! Userspace `smoltcp` `any_ip` L3-to-L4 TCP/UDP transparent proxy stack for TUN devices.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use nebula_core::{
    BudgetDirection, BudgetWaitFuture, ByteBudget, ByteBudgetObserver, ByteLease, NebulaError,
    Network, Packet, PacketConn, ProxyStream, ReserveOutcome, Result, ScopedByteBudget,
    SessionMetadata, TargetAddr,
};
use nebula_inbound::SessionHandler;
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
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

const PKT_POOL_CAP: usize = 256;
const RX_BATCH_SIZE: usize = 64;
const IDLE_SLEEP: Duration = Duration::from_secs(3600);
const MIN_TCP_SOCKET_BUF: usize = 16 * 1024;
const MID_TCP_SOCKET_BUF: usize = 32 * 1024;
const HALF_OPEN_TCP_SOCKET_BUF: usize = 16 * 1024;

/// Preset buffer sizing tiers for the userspace TUN stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunBufferProfile {
    /// Prioritizes minimal RAM usage (64 KiB base per direction).
    LowMemory,
    /// Balanced throughput and concurrency (128 KiB base per direction).
    Balanced,
    /// Prioritizes high-BDP single-flow throughput (512 KiB base per direction).
    HighBdp,
}

impl TunBufferProfile {
    /// Returns the preferred per-direction TCP socket buffer size under low concurrency.
    pub const fn base_socket_buf_bytes(self) -> usize {
        match self {
            Self::LowMemory => 64 * 1024,
            Self::Balanced => 128 * 1024,
            Self::HighBdp => 512 * 1024,
        }
    }
}

/// Resource limits and buffer sizing policy for [`run_tun_stack_with_config`].
#[derive(Debug, Clone, Copy)]
pub struct TunStackConfig {
    /// Global budget for all active smoltcp TCP RX+TX socket buffers combined.
    pub max_buffer_budget_bytes: usize,
    /// Preferred per-direction TCP socket buffer size under low concurrency.
    pub base_tcp_socket_buf_bytes: usize,
    /// Global byte budget covering queued channel payloads and `pending_tx` buffers.
    pub max_total_queue_bytes: usize,
    /// Per-connection byte budget covering queued channel payloads and `pending_tx`.
    pub max_conn_queue_bytes: usize,
    /// Maximum number of concurrent half-open (`Listen`/`SynReceived`) TCP flows.
    pub max_half_open_tcp: usize,
    /// Maximum time a half-open flow may wait for handshake completion before reaping.
    pub half_open_timeout: Duration,
    /// Per-connection internal channel capacity between the stack and session handler.
    pub chan_cap: usize,
}

impl TunStackConfig {
    /// Constructs a configuration starting from the given [`TunBufferProfile`].
    pub fn with_profile(profile: TunBufferProfile) -> Self {
        Self {
            base_tcp_socket_buf_bytes: profile.base_socket_buf_bytes(),
            ..Self::default()
        }
    }
}

impl Default for TunStackConfig {
    fn default() -> Self {
        Self {
            max_buffer_budget_bytes: 128 * 1024 * 1024,
            base_tcp_socket_buf_bytes: TunBufferProfile::Balanced.base_socket_buf_bytes(),
            max_total_queue_bytes: 64 * 1024 * 1024,
            max_conn_queue_bytes: 512 * 1024,
            max_half_open_tcp: 512,
            half_open_timeout: Duration::from_secs(10),
            chan_cap: 32,
        }
    }
}

/// Live observability counters exported by [`run_tun_stack_with_config`].
#[derive(Debug, Default)]
pub struct TunStackMetrics {
    /// Total bytes currently allocated for smoltcp TCP RX+TX socket buffers.
    pub allocated_tcp_buffer_bytes: AtomicUsize,
    /// Number of active tracked TCP flows (half-open + established + closing).
    pub active_tcp_flows: AtomicUsize,
    /// Number of TCP flows still in `Listen` or `SynReceived`.
    pub half_open_tcp_flows: AtomicUsize,
    /// Number of established TCP flows whose session handler has been spawned.
    pub established_tcp_flows: AtomicUsize,
    /// Number of TCP flows currently tracked in the timer wheel/set.
    pub active_timer_flows: AtomicUsize,
    /// Number of TCP flows in closing/teardown states (`FinWait*`, `Closing`, `LastAck`, `TimeWait`).
    pub closing_tcp_flows: AtomicUsize,
    /// Count of half-open TCP flows reaped due to `half_open_timeout`.
    pub expired_half_open_tcp: AtomicU64,
    /// Current bytes held in internal TUN channels and `pending_tx` buffers.
    pub queued_bytes: AtomicUsize,
    /// High-water mark of `queued_bytes`.
    pub peak_queued_bytes: AtomicUsize,
    /// Count of times RX draining paused due to channel or byte-budget backpressure.
    pub backpressure_events: AtomicU64,
    /// Count of SYNs dropped due to global buffer budget exhaustion.
    pub rejected_syn_budget: AtomicU64,
    /// Count of SYNs dropped due to half-open connection limit.
    pub rejected_syn_half_open: AtomicU64,
    /// Count of UDP packets dropped because the per-flow channel was full.
    pub udp_dropped_packets: AtomicU64,
}

impl TunStackMetrics {
    /// Returns a zero-initialized metrics collector.
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn add_queued(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = self.queued_bytes.fetch_add(bytes, Ordering::AcqRel) + bytes;
        let mut peak = self.peak_queued_bytes.load(Ordering::Relaxed);
        while now > peak {
            match self.peak_queued_bytes.compare_exchange_weak(
                peak,
                now,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
    }

    #[inline]
    fn sub_queued(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowPhase {
    HalfOpen,
    Established,
    Closing,
}

#[inline]
fn choose_socket_buf(cfg: &TunStackConfig, allocated: usize) -> Option<usize> {
    let budget = cfg.max_buffer_budget_bytes;
    let base = cfg.base_tcp_socket_buf_bytes.max(MIN_TCP_SOCKET_BUF);
    let desired = if allocated * 2 < budget {
        base
    } else if allocated * 8 < budget * 7 {
        base.min(MID_TCP_SOCKET_BUF)
    } else {
        base.min(HALF_OPEN_TCP_SOCKET_BUF)
    };
    let pair_bytes = desired.saturating_mul(2);
    if allocated.saturating_add(pair_bytes) <= budget {
        Some(desired)
    } else if allocated.saturating_add(MIN_TCP_SOCKET_BUF * 2) <= budget {
        Some(MIN_TCP_SOCKET_BUF)
    } else {
        None
    }
}

struct TunVirtDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    rx_spares: Option<Vec<Vec<u8>>>,
    tx_queue: VecDeque<Vec<u8>>,
    pkt_pool: Vec<Vec<u8>>,
}

impl TunVirtDevice {
    fn recycle(&mut self, buf: Vec<u8>) {
        if self.pkt_pool.len() < PKT_POOL_CAP && buf.capacity() >= self.mtu {
            self.pkt_pool.push(buf);
        }
    }
}

// Retain at most one batch of ordinary MTU packets (128 KiB total).
// Jumbo packets and transports that already transfer ownership bypass the pool.
fn recycle_rx(spares: Option<&mut Vec<Vec<u8>>>, mut pkt: Vec<u8>) {
    if let Some(pool) = spares
        && pool.len() < RX_BATCH_SIZE
        && pkt.capacity() <= 2048
    {
        pkt.clear();
        pool.push(pkt);
    }
}

struct RxTok<'a>(Vec<u8>, Option<&'a mut Vec<Vec<u8>>>);
impl RxToken for RxTok<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let result = f(&self.0);
        recycle_rx(self.1, self.0);
        result
    }
}

struct TxTok<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    pkt_pool: &'a mut Vec<Vec<u8>>,
    mtu: usize,
}
impl<'a> TxToken for TxTok<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self
            .pkt_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu.max(len)));
        buf.resize(len, 0);
        let res = f(&mut buf);
        self.tx_queue.push_back(buf);
        res
    }
}

impl Device for TunVirtDevice {
    type RxToken<'a>
        = RxTok<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = TxTok<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            RxTok(pkt, self.rx_spares.as_mut()),
            TxTok {
                tx_queue: &mut self.tx_queue,
                pkt_pool: &mut self.pkt_pool,
                mtu: self.mtu,
            },
        ))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TxTok {
            tx_queue: &mut self.tx_queue,
            pkt_pool: &mut self.pkt_pool,
            mtu: self.mtu,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct TunBudgetObserver {
    metrics: Arc<TunStackMetrics>,
    has_rx_waiters: Arc<AtomicBool>,
    rx_budget_woken: Arc<AtomicBool>,
    io_notify: Arc<tokio::sync::Notify>,
}

impl ByteBudgetObserver for TunBudgetObserver {
    #[inline]
    fn on_reserve(&self, bytes: usize) {
        self.metrics.add_queued(bytes);
    }

    #[inline]
    fn on_release(&self, bytes: usize) {
        self.metrics.sub_queued(bytes);
    }

    #[inline]
    fn on_released_wake(&self, _dir: BudgetDirection) {
        if self.has_rx_waiters.load(Ordering::SeqCst) {
            self.rx_budget_woken.store(true, Ordering::Release);
            self.io_notify.notify_one();
        }
    }
}

struct PendingChunk {
    data: Bytes,
    lease: ByteLease,
}

enum TxMsg {
    Data(Bytes, ByteLease),
    Shutdown,
}

struct AcceptedTcpBridge {
    handle: SocketHandle,
    from_handler: Option<mpsc::Receiver<TxMsg>>,
    to_handler: Option<mpsc::Sender<(Bytes, ByteLease)>>,
    pending_tx: VecDeque<PendingChunk>,
    pending_tx_bytes: usize,
    max_pending_tx: usize,
    sock_buf_bytes: usize,
    phase: FlowPhase,
    created_at: Instant,
    handler_spawned: bool,
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    handler_shutdown: bool,
    budget: Arc<ScopedByteBudget>,
    tx_queued: Arc<AtomicBool>,
    rx_queued: Arc<AtomicBool>,
    rx_backpressure: Arc<AtomicBool>,
    in_rx_wait_queue: bool,
    timer_idx: Option<usize>,
    bridge_gen: u64,
    visited_gen: u64,
}

#[inline]
fn timer_set_insert(
    id: usize,
    bridges: &mut [Option<AcceptedTcpBridge>],
    timer_ids: &mut Vec<(usize, u64)>,
    metrics: &TunStackMetrics,
) {
    if let Some(b) = bridges.get_mut(id).and_then(Option::as_mut)
        && b.timer_idx.is_none()
    {
        let idx = timer_ids.len();
        timer_ids.push((id, b.bridge_gen));
        b.timer_idx = Some(idx);
        metrics
            .active_timer_flows
            .store(timer_ids.len(), Ordering::Relaxed);
    }
}

#[inline]
fn timer_set_remove(
    id: usize,
    bridges: &mut [Option<AcceptedTcpBridge>],
    timer_ids: &mut Vec<(usize, u64)>,
    metrics: &TunStackMetrics,
) {
    let idx = {
        let Some(b) = bridges.get_mut(id).and_then(Option::as_mut) else {
            return;
        };
        let Some(idx) = b.timer_idx.take() else {
            return;
        };
        idx
    };
    timer_ids.swap_remove(idx);
    if idx < timer_ids.len() {
        let (swapped_id, swapped_gen) = timer_ids[idx];
        if let Some(swapped) = bridges.get_mut(swapped_id).and_then(Option::as_mut)
            && swapped.bridge_gen == swapped_gen
        {
            swapped.timer_idx = Some(idx);
        }
    }
    metrics
        .active_timer_flows
        .store(timer_ids.len(), Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn spawn_bridge_handler(
    id: usize,
    bridge: &mut AcceptedTcpBridge,
    tag_shared: &Arc<str>,
    handler: &Arc<dyn SessionHandler>,
    stack_cfg: &TunStackConfig,
    metrics: &Arc<TunStackMetrics>,
    ready_tx: &Arc<std::sync::Mutex<Vec<usize>>>,
    ready_rx: &Arc<std::sync::Mutex<Vec<usize>>>,
    io_notify: &Arc<tokio::sync::Notify>,
) {
    if bridge.handler_spawned {
        return;
    }
    let chan_cap = stack_cfg.chan_cap.max(4);
    let (app_tx, app_from) = mpsc::channel(chan_cap);
    let (to_app, app_rx) = mpsc::channel(chan_cap);
    bridge.from_handler = Some(app_from);
    bridge.to_handler = Some(to_app);
    bridge.handler_spawned = true;

    let stream: ProxyStream = Box::new(TunChannelStream {
        bridge_id: id,
        tx: app_tx,
        rx: app_rx,
        ready_tx: Arc::clone(ready_tx),
        ready_rx: Arc::clone(ready_rx),
        tx_queued: Arc::clone(&bridge.tx_queued),
        rx_queued: Arc::clone(&bridge.rx_queued),
        rx_backpressure: Arc::clone(&bridge.rx_backpressure),
        budget: Arc::clone(&bridge.budget),
        metrics: Arc::clone(metrics),
        io_notify: Arc::clone(io_notify),
        read_buf: Bytes::new(),
        read_lease: None,
        reserve_fut: std::sync::Mutex::new(None),
        budget_wait_fut: None,
        shutdown_sent: false,
    });
    let meta = SessionMetadata::new(
        Arc::clone(tag_shared),
        "tun",
        Network::Tcp,
        bridge.src_addr,
        TargetAddr::from_socket_addr(bridge.dst_addr),
    );
    let h = Arc::clone(handler);
    tokio::spawn(async move {
        let _ = h.handle_tcp(stream, meta).await;
    });
}

fn transition_phase(
    bridge: &mut AcceptedTcpBridge,
    state: smol_tcp::State,
    metrics: &TunStackMetrics,
) {
    match (bridge.phase, state) {
        (FlowPhase::HalfOpen, smol_tcp::State::Listen | smol_tcp::State::SynReceived) => {}
        (FlowPhase::HalfOpen, smol_tcp::State::Established | smol_tcp::State::CloseWait) => {
            bridge.phase = FlowPhase::Established;
            metrics.half_open_tcp_flows.fetch_sub(1, Ordering::Relaxed);
            metrics
                .established_tcp_flows
                .fetch_add(1, Ordering::Relaxed);
        }
        (FlowPhase::HalfOpen, _) => {
            bridge.phase = FlowPhase::Closing;
            metrics.half_open_tcp_flows.fetch_sub(1, Ordering::Relaxed);
            metrics.closing_tcp_flows.fetch_add(1, Ordering::Relaxed);
        }
        (
            FlowPhase::Established,
            smol_tcp::State::FinWait1
            | smol_tcp::State::FinWait2
            | smol_tcp::State::Closing
            | smol_tcp::State::LastAck
            | smol_tcp::State::TimeWait
            | smol_tcp::State::Closed,
        ) => {
            bridge.phase = FlowPhase::Closing;
            metrics
                .established_tcp_flows
                .fetch_sub(1, Ordering::Relaxed);
            metrics.closing_tcp_flows.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
}

/// Runs the userspace `any_ip` TCP/UDP TUN stack over `transport` until `cancel` triggers.
pub async fn run_tun_stack(
    tag: String,
    transport: Arc<dyn PacketTransport>,
    mtu: u16,
    handler: Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) -> Result<()> {
    run_tun_stack_with_config(
        tag,
        transport,
        mtu,
        handler,
        cancel,
        TunStackConfig::default(),
        Arc::new(TunStackMetrics::new()),
    )
    .await
}

/// Runs the userspace `any_ip` TCP/UDP TUN stack with explicit resource limits and metrics.
pub async fn run_tun_stack_with_config(
    tag: String,
    transport: Arc<dyn PacketTransport>,
    mtu: u16,
    handler: Arc<dyn SessionHandler>,
    cancel: CancellationToken,
    stack_cfg: TunStackConfig,
    metrics: Arc<TunStackMetrics>,
) -> Result<()> {
    let tag_shared: Arc<str> = Arc::from(tag);
    let mut device = TunVirtDevice {
        mtu: usize::from(mtu.max(576)),
        rx_queue: VecDeque::new(),
        rx_spares: transport
            .reuses_rx_buffers()
            .then(|| Vec::with_capacity(RX_BATCH_SIZE)),
        tx_queue: VecDeque::new(),
        pkt_pool: Vec::with_capacity(64),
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
    let mut tcp_bridges: Vec<Option<AcceptedTcpBridge>> = Vec::new();
    let mut free_ids: Vec<usize> = Vec::new();
    let mut active_tcp_flows: HashMap<(SocketAddr, SocketAddr), usize> = HashMap::new();
    let mut udp_sessions: HashMap<(SocketAddr, SocketAddr), (mpsc::Sender<Packet>, Instant)> =
        HashMap::new();
    let (udp_out_tx, mut udp_out_rx) = mpsc::channel::<(SocketAddr, Packet)>(256);

    let ready_tx: Arc<std::sync::Mutex<Vec<usize>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let ready_rx: Arc<std::sync::Mutex<Vec<usize>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let io_notify = Arc::new(tokio::sync::Notify::new());
    let has_rx_waiters = Arc::new(AtomicBool::new(false));
    let rx_budget_woken = Arc::new(AtomicBool::new(false));
    let global_budget = ByteBudget::with_observer(
        stack_cfg.max_total_queue_bytes,
        Arc::new(TunBudgetObserver {
            metrics: Arc::clone(&metrics),
            has_rx_waiters: Arc::clone(&has_rx_waiters),
            rx_budget_woken: Arc::clone(&rx_budget_woken),
            io_notify: Arc::clone(&io_notify),
        }),
    );

    let mut rx_batch: Vec<Vec<u8>> = Vec::with_capacity(RX_BATCH_SIZE);
    let mut active_ids: Vec<usize> = Vec::with_capacity(RX_BATCH_SIZE);
    let mut pending_tx_ids: Vec<usize> = Vec::new();
    let mut rx_budget_waiters: VecDeque<(usize, u64)> = VecDeque::new();
    let mut half_open_queue: VecDeque<(Instant, usize)> = VecDeque::new();
    let mut timer_ids: Vec<(usize, u64)> = Vec::new();
    let mut next_bridge_gen: u64 = 1;
    let mut to_remove: Vec<usize> = Vec::new();
    let mut rx_slab = BytesMut::with_capacity(64 * 1024);
    let mut visit_gen = 0u64;

    let mut smol_timer = std::pin::pin!(tokio::time::sleep(IDLE_SLEEP));
    let mut smol_timer_armed = false;
    let gc_period = stack_cfg
        .half_open_timeout
        .min(Duration::from_secs(1))
        .max(Duration::from_millis(20));
    let mut gc_tick = tokio::time::interval(gc_period);
    let mut last_udp_gc = Instant::now();
    const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

    loop {
        rx_batch.clear();
        let mut timer_fired = false;
        let mut gc_fired = false;

        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = io_notify.notified() => {}
            _ = &mut smol_timer, if smol_timer_armed => {
                timer_fired = true;
            }
            _ = gc_tick.tick() => {
                gc_fired = true;
            }
            pkt_res = async {
                match &mut device.rx_spares {
                    Some(spares) => transport.recv_packets_reusing(&mut rx_batch, RX_BATCH_SIZE, spares).await,
                    None => transport.recv_packets(&mut rx_batch, RX_BATCH_SIZE).await,
                }
            } => {
                if let Err(err) = pkt_res {
                    if cancel.is_cancelled() || matches!(err, NebulaError::Closed(_)) {
                        break;
                    }
                    return Err(err);
                }
            }
            Some((client_addr, reply_pkt)) = udp_out_rx.recv() => {
                if let Some(src_ip) = reply_pkt.src.and_then(|s| s.as_ip().map(|ip| SocketAddr::new(ip, s.port)))
                    && let Some(raw) = build_udp_ip_packet(src_ip, client_addr, &reply_pkt.payload)
                {
                    let _ = transport.send_packet_owned(raw).await;
                }
                for _ in 0..63 {
                    let Ok((c2, r2)) = udp_out_rx.try_recv() else { break };
                    if let Some(src_ip) = r2.src.and_then(|s| s.as_ip().map(|ip| SocketAddr::new(ip, s.port)))
                        && let Some(raw) = build_udp_ip_packet(src_ip, c2, &r2.payload)
                    {
                        let _ = transport.send_packet_owned(raw).await;
                    }
                }
            }
        }

        visit_gen = visit_gen.wrapping_add(1);
        active_ids.clear();

        let mark_active = |id: usize,
                           bridges: &mut [Option<AcceptedTcpBridge>],
                           out: &mut Vec<usize>,
                           vgen: u64| {
            if let Some(b) = bridges.get_mut(id).and_then(Option::as_mut)
                && b.visited_gen != vgen
            {
                b.visited_gen = vgen;
                out.push(id);
            }
        };

        // 1. Ingest batched RX IP packets (UDP routed by 4-tuple `(src, dst)`).
        for pkt in rx_batch.drain(..) {
            if let Some((src, dst, payload)) = parse_udp_packet(&pkt) {
                recycle_rx(device.rx_spares.as_mut(), pkt);
                let now = Instant::now();
                let key = (src, dst);
                let packet = Packet {
                    src: Some(TargetAddr::from_socket_addr(src)),
                    dst: TargetAddr::from_socket_addr(dst),
                    payload: Bytes::from(payload),
                };
                if let Some((tx, last_seen)) = udp_sessions.get_mut(&key) {
                    *last_seen = now;
                    match tx.try_send(packet) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            metrics.udp_dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(mpsc::error::TrySendError::Closed(pkt_back)) => {
                            // Immediately recreate session if the previous UDP handler exited.
                            let (in_tx, in_rx) = mpsc::channel(64);
                            let pc = Box::new(TunUdpPacketConn {
                                client_addr: src,
                                rx: tokio::sync::Mutex::new(in_rx),
                                out_tx: udp_out_tx.clone(),
                            });
                            let meta = SessionMetadata::new(
                                Arc::clone(&tag_shared),
                                "tun",
                                Network::Udp,
                                src,
                                TargetAddr::from_socket_addr(dst),
                            );
                            let h = Arc::clone(&handler);
                            tokio::spawn(async move {
                                let _ = h.handle_udp(pc, meta).await;
                            });
                            if in_tx.try_send(pkt_back).is_err() {
                                metrics.udp_dropped_packets.fetch_add(1, Ordering::Relaxed);
                            }
                            udp_sessions.insert(key, (in_tx, now));
                        }
                    }
                } else {
                    const MAX_TUN_UDP_SESSIONS: usize = 4096;
                    if udp_sessions.len() >= MAX_TUN_UDP_SESSIONS {
                        metrics.udp_dropped_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let (in_tx, in_rx) = mpsc::channel(64);
                    let pc = Box::new(TunUdpPacketConn {
                        client_addr: src,
                        rx: tokio::sync::Mutex::new(in_rx),
                        out_tx: udp_out_tx.clone(),
                    });
                    let meta = SessionMetadata::new(
                        Arc::clone(&tag_shared),
                        "tun",
                        Network::Udp,
                        src,
                        TargetAddr::from_socket_addr(dst),
                    );
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let _ = h.handle_udp(pc, meta).await;
                    });
                    if in_tx.try_send(packet).is_err() {
                        metrics.udp_dropped_packets.fetch_add(1, Ordering::Relaxed);
                    }
                    udp_sessions.insert(key, (in_tx, now));
                }
                continue;
            }

            if let Some((src, dst, is_syn)) = parse_tcp_tuple(&pkt) {
                let flow_key = (src, dst);
                if let Some(&id) = active_tcp_flows.get(&flow_key) {
                    mark_active(id, &mut tcp_bridges, &mut active_ids, visit_gen);
                    device.rx_queue.push_back(pkt);
                } else if is_syn {
                    let half_open = metrics.half_open_tcp_flows.load(Ordering::Relaxed);
                    if half_open >= stack_cfg.max_half_open_tcp {
                        metrics
                            .rejected_syn_half_open
                            .fetch_add(1, Ordering::Relaxed);
                        recycle_rx(device.rx_spares.as_mut(), pkt);
                        continue;
                    }
                    let allocated = metrics.allocated_tcp_buffer_bytes.load(Ordering::Relaxed);
                    let Some(per_dir_buf) = choose_socket_buf(&stack_cfg, allocated) else {
                        metrics.rejected_syn_budget.fetch_add(1, Ordering::Relaxed);
                        recycle_rx(device.rx_spares.as_mut(), pkt);
                        continue;
                    };
                    let rx_buf = smol_tcp::SocketBuffer::new(vec![0u8; per_dir_buf]);
                    let tx_buf = smol_tcp::SocketBuffer::new(vec![0u8; per_dir_buf]);
                    let mut tcp = smol_tcp::Socket::new(rx_buf, tx_buf);
                    tcp.set_nagle_enabled(false);
                    tcp.set_ack_delay(None);
                    tcp.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
                    tcp.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                    if tcp.listen((IpAddress::from(dst.ip()), dst.port())).is_ok() {
                        let sock_buf_bytes = per_dir_buf.saturating_mul(2);
                        metrics
                            .allocated_tcp_buffer_bytes
                            .fetch_add(sock_buf_bytes, Ordering::Relaxed);
                        metrics.active_tcp_flows.fetch_add(1, Ordering::Relaxed);
                        metrics.half_open_tcp_flows.fetch_add(1, Ordering::Relaxed);

                        let handle = sockets.add(tcp);
                        let created_at = Instant::now();
                        let bridge_gen = next_bridge_gen;
                        next_bridge_gen = next_bridge_gen.wrapping_add(1).max(1);
                        let bridge = AcceptedTcpBridge {
                            handle,
                            from_handler: None,
                            to_handler: None,
                            pending_tx: VecDeque::new(),
                            pending_tx_bytes: 0,
                            max_pending_tx: per_dir_buf.min(stack_cfg.max_conn_queue_bytes),
                            sock_buf_bytes,
                            phase: FlowPhase::HalfOpen,
                            created_at,
                            handler_spawned: false,
                            src_addr: src,
                            dst_addr: dst,
                            handler_shutdown: false,
                            budget: global_budget.scope(stack_cfg.max_conn_queue_bytes),
                            tx_queued: Arc::new(AtomicBool::new(false)),
                            rx_queued: Arc::new(AtomicBool::new(false)),
                            rx_backpressure: Arc::new(AtomicBool::new(false)),
                            in_rx_wait_queue: false,
                            timer_idx: None,
                            bridge_gen,
                            visited_gen: visit_gen,
                        };
                        let id = if let Some(slot) = free_ids.pop() {
                            tcp_bridges[slot] = Some(bridge);
                            slot
                        } else {
                            let slot = tcp_bridges.len();
                            tcp_bridges.push(Some(bridge));
                            slot
                        };
                        half_open_queue.push_back((created_at, id));
                        timer_set_insert(id, &mut tcp_bridges, &mut timer_ids, &metrics);
                        active_tcp_flows.insert(flow_key, id);
                        active_ids.push(id);
                        device.rx_queue.push_back(pkt);
                    } else {
                        recycle_rx(device.rx_spares.as_mut(), pkt);
                    }
                } else {
                    recycle_rx(device.rx_spares.as_mut(), pkt);
                }
            } else {
                recycle_rx(device.rx_spares.as_mut(), pkt);
            }
        }

        // 2. Collect bridges woken by handler writes, shutdowns, drops, or RX backpressure release.
        {
            let mut q = ready_tx.lock().unwrap_or_else(|e| e.into_inner());
            for id in q.drain(..) {
                if let Some(b) = tcp_bridges.get(id).and_then(Option::as_ref) {
                    b.tx_queued.store(false, Ordering::Release);
                }
                mark_active(id, &mut tcp_bridges, &mut active_ids, visit_gen);
            }
        }
        {
            let mut q = ready_rx.lock().unwrap_or_else(|e| e.into_inner());
            for id in q.drain(..) {
                if let Some(b) = tcp_bridges.get(id).and_then(Option::as_ref) {
                    b.rx_queued.store(false, Ordering::Release);
                }
                mark_active(id, &mut tcp_bridges, &mut active_ids, visit_gen);
            }
        }
        for id in pending_tx_ids.drain(..) {
            mark_active(id, &mut tcp_bridges, &mut active_ids, visit_gen);
        }
        // Wake ONLY connections queued on RX budget backpressure (no O(N) flow scan).
        if rx_budget_woken.swap(false, Ordering::AcqRel) {
            let n = rx_budget_waiters.len();
            for _ in 0..n {
                let Some((id, bgen)) = rx_budget_waiters.pop_front() else {
                    break;
                };
                if let Some(b) = tcp_bridges.get_mut(id).and_then(Option::as_mut)
                    && b.bridge_gen == bgen
                {
                    if b.budget.available_for(BudgetDirection::Rx) > 0 {
                        b.in_rx_wait_queue = false;
                        b.rx_backpressure.store(false, Ordering::Release);
                        mark_active(id, &mut tcp_bridges, &mut active_ids, visit_gen);
                    } else {
                        rx_budget_waiters.push_back((id, bgen));
                    }
                }
            }
            if rx_budget_waiters.is_empty() {
                has_rx_waiters.store(false, Ordering::Release);
            }
        }
        // On smoltcp timer fire, wake ONLY connections currently in the timer set.
        if timer_fired {
            for &(id, bgen) in &timer_ids {
                if let Some(b) = tcp_bridges.get(id).and_then(Option::as_ref)
                    && b.bridge_gen == bgen
                {
                    mark_active(id, &mut tcp_bridges, &mut active_ids, visit_gen);
                }
            }
        }

        if gc_fired {
            let now = Instant::now();
            if now.duration_since(last_udp_gc) >= Duration::from_secs(10) {
                last_udp_gc = now;
                udp_sessions.retain(|_, (tx, last_seen)| {
                    !tx.is_closed() && now.duration_since(*last_seen) < UDP_IDLE_TIMEOUT
                });
            }
            // Pop expired half-open flows strictly in creation-time order (O(expired), not O(N)).
            while let Some(&(created_at, id)) = half_open_queue.front() {
                let Some(b) = tcp_bridges.get(id).and_then(Option::as_ref) else {
                    half_open_queue.pop_front();
                    continue;
                };
                if b.phase != FlowPhase::HalfOpen || b.created_at != created_at {
                    half_open_queue.pop_front();
                    continue;
                }
                if now.duration_since(created_at) >= stack_cfg.half_open_timeout {
                    half_open_queue.pop_front();
                    mark_active(id, &mut tcp_bridges, &mut active_ids, visit_gen);
                } else {
                    break;
                }
            }
        }

        // 3. Pump handler -> smoltcp TCP sockets up to per-connection max_pending_tx (zero intermediate copy).
        for &id in &active_ids {
            let Some(b) = tcp_bridges[id].as_mut() else {
                continue;
            };
            if let Some(from_handler) = b.from_handler.as_mut() {
                while !b.handler_shutdown && b.pending_tx_bytes < b.max_pending_tx {
                    match from_handler.try_recv() {
                        Ok(TxMsg::Data(chunk, lease)) => {
                            b.pending_tx_bytes += chunk.len();
                            b.pending_tx.push_back(PendingChunk { data: chunk, lease });
                        }
                        Ok(TxMsg::Shutdown) | Err(mpsc::error::TryRecvError::Disconnected) => {
                            b.handler_shutdown = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }
            }
            let s = sockets.get_mut::<smol_tcp::Socket>(b.handle);
            transition_phase(b, s.state(), &metrics);
            while s.can_send()
                && let Some(front) = b.pending_tx.front_mut()
            {
                match s.send_slice(&front.data) {
                    Ok(0) | Err(_) => break,
                    Ok(sent) => {
                        front.data.advance(sent);
                        front.lease.release(sent);
                        b.pending_tx_bytes -= sent;
                        if front.data.is_empty() {
                            b.pending_tx.pop_front();
                        }
                    }
                }
            }
            if b.handler_shutdown && b.pending_tx.is_empty() && s.may_send() {
                s.close();
            }
        }

        let now_smol = SmolInstant::now();
        let _ = iface.poll(now_smol, &mut device, &mut sockets);

        // 4. After poll advances ACKs/window/state, spawn handlers for newly established flows,
        //    send remaining pending TX, drain RX with byte-budget backpressure, and reap closed/expired flows.
        let mut need_repoll = false;
        let now_gc = Instant::now();
        to_remove.clear();
        for &id in &active_ids {
            let Some(b) = tcp_bridges[id].as_mut() else {
                continue;
            };
            let s = sockets.get_mut::<smol_tcp::Socket>(b.handle);
            let st = s.state();
            transition_phase(b, st, &metrics);
            // A valid SYN transitions Listen -> SynReceived on the first iface.poll().
            // Immediately reap zombie Listen sockets so they can never hijack a later SYN.
            if b.phase == FlowPhase::HalfOpen && st == smol_tcp::State::Listen {
                s.abort();
                to_remove.push(id);
                continue;
            }
            if b.phase == FlowPhase::HalfOpen
                && now_gc.duration_since(b.created_at) >= stack_cfg.half_open_timeout
            {
                s.abort();
                metrics
                    .expired_half_open_tcp
                    .fetch_add(1, Ordering::Relaxed);
                to_remove.push(id);
                continue;
            }
            if b.phase == FlowPhase::Established && !b.handler_spawned {
                spawn_bridge_handler(
                    id,
                    b,
                    &tag_shared,
                    &handler,
                    &stack_cfg,
                    &metrics,
                    &ready_tx,
                    &ready_rx,
                    &io_notify,
                );
            }
            while s.can_send()
                && let Some(front) = b.pending_tx.front_mut()
            {
                match s.send_slice(&front.data) {
                    Ok(0) | Err(_) => break,
                    Ok(sent) => {
                        front.data.advance(sent);
                        front.lease.release(sent);
                        b.pending_tx_bytes -= sent;
                        if front.data.is_empty() {
                            b.pending_tx.pop_front();
                        }
                        need_repoll = true;
                    }
                }
            }
            if b.handler_spawned && b.handler_shutdown && b.pending_tx.is_empty() && s.may_send() {
                s.close();
                need_repoll = true;
            }
            if !b.pending_tx.is_empty()
                || b.from_handler
                    .as_ref()
                    .is_some_and(|rx| !b.handler_shutdown && !rx.is_empty())
            {
                pending_tx_ids.push(id);
            }

            if let Some(to_handler) = b.to_handler.as_ref() {
                while s.can_recv() {
                    let Ok(permit) = to_handler.try_reserve() else {
                        b.rx_backpressure.store(true, Ordering::Release);
                        // The handler could have drained a slot before the flag
                        // was published. Recheck it before parking this bridge.
                        if to_handler.capacity() > 0 && !to_handler.is_closed() {
                            continue;
                        }
                        metrics.backpressure_events.fetch_add(1, Ordering::Relaxed);
                        break;
                    };
                    let mut paused_reason: Option<bool> = None; // Some(true)=global, Some(false)=conn
                    let pulled = s.recv(|buf| {
                        if buf.is_empty() {
                            return (0, None);
                        }
                        match b
                            .budget
                            .try_reserve_up_to_dir(BudgetDirection::Rx, buf.len())
                        {
                            ReserveOutcome::Reserved(lease) => {
                                let n = lease.len();
                                let chunk = if n <= 4096 {
                                    Bytes::copy_from_slice(&buf[..n])
                                } else {
                                    if rx_slab.capacity() < n {
                                        rx_slab.reserve(n.max(64 * 1024));
                                    }
                                    rx_slab.extend_from_slice(&buf[..n]);
                                    rx_slab.split().freeze()
                                };
                                (n, Some((chunk, lease)))
                            }
                            ReserveOutcome::ConnFull => {
                                paused_reason = Some(false);
                                (0, None)
                            }
                            ReserveOutcome::GlobalFull => {
                                paused_reason = Some(true);
                                (0, None)
                            }
                        }
                    });
                    if paused_reason.is_some() {
                        drop(permit);
                        b.rx_backpressure.store(true, Ordering::Release);
                        if !b.in_rx_wait_queue {
                            b.in_rx_wait_queue = true;
                            rx_budget_waiters.push_back((id, b.bridge_gen));
                            has_rx_waiters.store(true, Ordering::SeqCst);
                        }
                        // Cover a release between the failed reservation and
                        // publishing the waiter to the budget observer.
                        if b.budget.available_for(BudgetDirection::Rx) > 0 {
                            rx_budget_woken.store(true, Ordering::Release);
                            io_notify.notify_one();
                        }
                        metrics.backpressure_events.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    match pulled {
                        Ok(Some((chunk, lease))) => {
                            permit.send((chunk, lease));
                            need_repoll = true;
                        }
                        _ => {
                            drop(permit);
                            break;
                        }
                    }
                }
                if matches!(
                    s.state(),
                    smol_tcp::State::CloseWait
                        | smol_tcp::State::Closing
                        | smol_tcp::State::LastAck
                        | smol_tcp::State::TimeWait
                        | smol_tcp::State::Closed
                ) && !s.can_recv()
                {
                    b.to_handler = None;
                }
            }

            let needs_timer = !matches!(s.state(), smol_tcp::State::Established)
                || !b.pending_tx.is_empty()
                || s.send_queue() > 0
                || s.recv_queue() > 0;
            let removing = matches!(s.state(), smol_tcp::State::Closed)
                || (matches!(s.state(), smol_tcp::State::TimeWait)
                    && b.to_handler.is_none()
                    && (!b.handler_spawned || b.handler_shutdown));
            if removing {
                to_remove.push(id);
            } else if needs_timer {
                timer_set_insert(id, &mut tcp_bridges, &mut timer_ids, &metrics);
            } else {
                timer_set_remove(id, &mut tcp_bridges, &mut timer_ids, &metrics);
            }
        }

        for id in to_remove.drain(..) {
            timer_set_remove(id, &mut tcp_bridges, &mut timer_ids, &metrics);
            if let Some(mut removed) = tcp_bridges[id].take() {
                active_tcp_flows.remove(&(removed.src_addr, removed.dst_addr));
                sockets.remove(removed.handle);
                removed.pending_tx.clear();
                removed.pending_tx_bytes = 0;
                removed.from_handler = None;
                removed.to_handler = None;
                metrics
                    .allocated_tcp_buffer_bytes
                    .fetch_sub(removed.sock_buf_bytes, Ordering::Relaxed);
                metrics.active_tcp_flows.fetch_sub(1, Ordering::Relaxed);
                match removed.phase {
                    FlowPhase::HalfOpen => {
                        metrics.half_open_tcp_flows.fetch_sub(1, Ordering::Relaxed);
                    }
                    FlowPhase::Established => {
                        metrics
                            .established_tcp_flows
                            .fetch_sub(1, Ordering::Relaxed);
                    }
                    FlowPhase::Closing => {
                        metrics.closing_tcp_flows.fetch_sub(1, Ordering::Relaxed);
                    }
                }
                free_ids.push(id);
            }
        }

        // 5. Flush smoltcp TX IP packets and drain full `poll_egress` bursts (up to 64 segments)
        //    because `Interface::poll()` emits at most one TCP segment per socket per call.
        if need_repoll {
            let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);
        }
        let mut egress_rounds = 0usize;
        loop {
            while let Some(ip_pkt) = device.tx_queue.pop_front() {
                if let Ok(Some(reusable)) = transport.send_packet_owned(ip_pkt).await {
                    device.recycle(reusable);
                }
            }
            if egress_rounds >= 64
                || iface.poll_egress(SmolInstant::now(), &mut device, &mut sockets)
                    == PollResult::None
            {
                break;
            }
            egress_rounds += 1;
        }

        // 6. Arm dynamic timer strictly when smoltcp schedules a positive delay.
        if let Some(d) = iface.poll_delay(SmolInstant::now(), &sockets) {
            let dur = Duration::from_micros(d.total_micros().max(1));
            smol_timer.as_mut().reset(tokio::time::Instant::now() + dur);
            smol_timer_armed = true;
        } else {
            smol_timer_armed = false;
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
                Output = std::result::Result<mpsc::OwnedPermit<TxMsg>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

// Avoid cloning the channel sender on every successful write. Only a full
// channel needs an owned permit that can be held across polls.
enum TxPermit<'a> {
    Borrowed(mpsc::Permit<'a, TxMsg>),
    Owned(mpsc::OwnedPermit<TxMsg>),
}

impl TxPermit<'_> {
    fn send(self, msg: TxMsg) {
        match self {
            Self::Borrowed(p) => p.send(msg),
            Self::Owned(p) => {
                p.send(msg);
            }
        }
    }
}

fn poll_tx_permit<'a>(
    tx: &'a mpsc::Sender<TxMsg>,
    pending: &mut Option<PermitFuture>,
    cx: &mut Context<'_>,
) -> Poll<Option<TxPermit<'a>>> {
    if pending.is_none() {
        match tx.try_reserve() {
            Ok(p) => return Poll::Ready(Some(TxPermit::Borrowed(p))),
            Err(mpsc::error::TrySendError::Closed(_)) => return Poll::Ready(None),
            Err(mpsc::error::TrySendError::Full(_)) => {}
        }
    }
    let fut = pending.get_or_insert_with(|| Box::pin(tx.clone().reserve_owned()));
    let result = std::task::ready!(fut.as_mut().poll(cx));
    *pending = None;
    Poll::Ready(result.ok().map(TxPermit::Owned))
}

struct TunChannelStream {
    bridge_id: usize,
    tx: mpsc::Sender<TxMsg>,
    rx: mpsc::Receiver<(Bytes, ByteLease)>,
    ready_tx: Arc<std::sync::Mutex<Vec<usize>>>,
    ready_rx: Arc<std::sync::Mutex<Vec<usize>>>,
    tx_queued: Arc<AtomicBool>,
    rx_queued: Arc<AtomicBool>,
    rx_backpressure: Arc<AtomicBool>,
    budget: Arc<ScopedByteBudget>,
    metrics: Arc<TunStackMetrics>,
    io_notify: Arc<tokio::sync::Notify>,
    read_buf: Bytes,
    read_lease: Option<ByteLease>,
    reserve_fut: std::sync::Mutex<Option<PermitFuture>>,
    budget_wait_fut: Option<BudgetWaitFuture>,
    shutdown_sent: bool,
}

impl TunChannelStream {
    #[inline]
    fn wake_tx(&self) {
        if !self.tx_queued.swap(true, Ordering::AcqRel) {
            self.ready_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(self.bridge_id);
            self.io_notify.notify_one();
        }
    }

    #[inline]
    fn wake_rx(&self) {
        if !self.rx_queued.swap(true, Ordering::AcqRel) {
            self.ready_rx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(self.bridge_id);
            self.io_notify.notify_one();
        }
    }
}

impl Drop for TunChannelStream {
    fn drop(&mut self) {
        self.read_buf = Bytes::new();
        self.read_lease = None;
        while self.rx.try_recv().is_ok() {}
        if !self.shutdown_sent {
            self.wake_tx();
        }
    }
}

impl AsyncRead for TunChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        // Coalesce only already queued fragments. Bound the work per poll and
        // never wait for another chunk after returning any bytes to the caller.
        const MAX_RX_CHUNKS: usize = 16;
        let mut consumed: Option<ByteLease> = None;
        for _ in 0..MAX_RX_CHUNKS {
            let (mut chunk, mut lease) = if let Some(lease) = self.read_lease.take() {
                (std::mem::take(&mut self.read_buf), lease)
            } else {
                if buf.filled().len() != before && self.rx.is_empty() {
                    break;
                }
                match self.rx.poll_recv(cx) {
                    Poll::Ready(Some(item)) => item,
                    Poll::Ready(None) => break,
                    Poll::Pending if buf.filled().len() == before => return Poll::Pending,
                    Poll::Pending => break,
                }
            };
            let n = buf.remaining().min(chunk.len());
            buf.put_slice(&chunk[..n]);
            if n < chunk.len() {
                chunk.advance(n);
                self.read_lease = Some(lease.split_to(chunk.len()));
                self.read_buf = chunk;
            }
            // All chunks belong to this connection's RX queue. Return their
            // credit with one pair of atomic updates and one wakeup.
            if let Some(total) = &mut consumed {
                total.merge(lease);
            } else {
                consumed = Some(lease);
            }
            if buf.remaining() == 0 {
                break;
            }
        }
        drop(consumed);
        if buf.filled().len() != before
            && self.rx_backpressure.load(Ordering::Acquire)
            && self.rx_backpressure.swap(false, Ordering::AcqRel)
        {
            self.wake_rx();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TunChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // With &mut self the permit future is exclusively accessible. The mutex
        // only supplies Sync for the boxed future stored between polls.
        let pending = this
            .reserve_fut
            .get_mut()
            .unwrap_or_else(|e| e.into_inner());
        let Some(permit) = std::task::ready!(poll_tx_permit(&this.tx, pending, cx)) else {
            this.budget_wait_fut = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN tx channel closed",
            )));
        };
        let dir = BudgetDirection::Tx;
        // The permit is dropped on Pending, so a stalled budget never pins a slot.
        loop {
            let outcome = if let Some(waiter) = this.budget_wait_fut.as_mut() {
                let outcome = std::task::ready!(waiter.poll_reserve(cx, buf.len()));
                this.budget_wait_fut = None;
                outcome
            } else {
                this.budget.try_reserve_up_to_dir(dir, buf.len())
            };
            let waiter = match outcome {
                ReserveOutcome::Reserved(lease) => {
                    let n = lease.len();
                    permit.send(TxMsg::Data(Bytes::copy_from_slice(&buf[..n]), lease));
                    this.wake_tx();
                    return Poll::Ready(Ok(n));
                }
                ReserveOutcome::ConnFull => this.budget.wait_conn(dir, buf.len()),
                ReserveOutcome::GlobalFull => this.budget.wait_global(dir, buf.len()),
            };
            this.metrics
                .backpressure_events
                .fetch_add(1, Ordering::Relaxed);
            this.budget_wait_fut = Some(waiter);
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        // A pending write can be cancelled in favour of shutdown.
        this.budget_wait_fut = None;
        let pending = this
            .reserve_fut
            .get_mut()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(permit) = std::task::ready!(poll_tx_permit(&this.tx, pending, cx)) {
            permit.send(TxMsg::Shutdown);
            this.wake_tx();
        }
        this.shutdown_sent = true;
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
            Some((src, dst, tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin()))
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            let src = SocketAddr::new(IpAddr::V6(ip.src_addr()), tcp.src_port());
            let dst = SocketAddr::new(IpAddr::V6(ip.dst_addr()), tcp.dst_port());
            Some((src, dst, tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin()))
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

#[cfg(test)]
mod budget_tests {
    use super::*;
    use std::task::{Wake, Waker};
    #[derive(Default)]
    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn stream(budget: Arc<ScopedByteBudget>) -> (TunChannelStream, mpsc::Receiver<TxMsg>) {
        let (tx, out) = mpsc::channel(4);
        (
            TunChannelStream {
                bridge_id: 0,
                tx,
                rx: mpsc::channel(4).1,
                ready_tx: Default::default(),
                ready_rx: Default::default(),
                tx_queued: Default::default(),
                rx_queued: Default::default(),
                rx_backpressure: Default::default(),
                budget,
                metrics: Default::default(),
                io_notify: Default::default(),
                read_buf: Bytes::new(),
                read_lease: None,
                reserve_fut: Default::default(),
                budget_wait_fut: Default::default(),
                shutdown_sent: false,
            },
            out,
        )
    }
    fn reserve(b: &Arc<ScopedByteBudget>, dir: BudgetDirection, n: usize) -> ByteLease {
        let ReserveOutcome::Reserved(l) = b.try_reserve_up_to_dir(dir, n) else {
            panic!()
        };
        assert_eq!(l.len(), n);
        l
    }
    fn attempt(s: &mut TunChannelStream, w: &Arc<Counter>, n: usize) -> Poll<io::Result<usize>> {
        let wk = Waker::from(w.clone());
        Pin::new(s).poll_write(&mut Context::from_waker(&wk), &[1u8; 10][..n])
    }
    #[test]
    fn rx_recycling_is_bounded_and_discards_jumbo_buffers() {
        let mut pool = Vec::new();
        recycle_rx(Some(&mut pool), Vec::with_capacity(4096));
        assert!(pool.is_empty());
        for _ in 0..RX_BATCH_SIZE + 1 {
            let token = RxTok(vec![7; 1500], Some(&mut pool));
            assert_eq!(token.consume(|bytes| bytes.len()), 1500);
        }
        assert_eq!(pool.len(), RX_BATCH_SIZE);
        assert!(pool.iter().all(Vec::is_empty));
    }
    fn check_tx_handoff(want: usize, refill: bool) {
        use BudgetDirection::{Rx, Tx};
        let g = ByteBudget::new(100);
        let (a, b, c, d) = (g.scope(40), g.scope(40), g.scope(40), g.scope(40));
        // Fill the global TX cap of 75 across three connections.
        let mut held = reserve(&a, Tx, 30);
        let _d = reserve(&d, Tx, 30);
        let _btx = reserve(&b, Tx, 15);
        let _brx = reserve(&b, Rx, if want == 6 { 10 } else { 20 });
        let (mut s1, _out1) = stream(b.clone());
        let (mut s2, _out2) = stream(c.clone());
        let w1 = Arc::new(Counter::default());
        let w2 = Arc::new(Counter::default());
        assert!(attempt(&mut s1, &w1, want).is_pending());
        assert!(attempt(&mut s2, &w2, 10).is_pending());
        held.release(10);
        assert_eq!(w1.0.load(Ordering::SeqCst), 1);
        assert_eq!(w2.0.load(Ordering::SeqCst), 0);
        let _added = refill.then(|| reserve(&b, Rx, 5));
        let first = attempt(&mut s1, &w1, want);
        let avail = c.available_for(Tx);
        let wakes = w2.0.load(Ordering::SeqCst);
        assert_eq!(wakes, 1, "second task was not notified");
        let probe = attempt(&mut s2, &w2, 10);
        assert!(matches!(probe, Poll::Ready(Ok(n)) if n == avail && n > 0));
        if refill {
            assert!(first.is_pending());
        } else {
            assert!(matches!(first, Poll::Ready(Ok(n)) if n + avail == 10));
        }
    }
    #[test]
    fn smaller_first_write() {
        check_tx_handoff(6, false);
    }
    #[test]
    fn first_write_locally_capped() {
        check_tx_handoff(10, false);
    }
    #[test]
    fn first_connection_fills_while_waiting() {
        check_tx_handoff(10, true);
    }

    #[test]
    fn full_write_does_not_wake_an_extra_waiter() {
        use BudgetDirection::Tx;
        let budget = ByteBudget::new(100);
        let mut held = reserve(&budget.scope(100), Tx, 75);
        let (mut a, out_a) = stream(budget.scope(100));
        let (mut b, _out_b) = stream(budget.scope(100));
        let wa = Arc::new(Counter::default());
        let wb = Arc::new(Counter::default());
        assert!(attempt(&mut a, &wa, 10).is_pending());
        assert!(attempt(&mut b, &wb, 10).is_pending());
        held.release(10);
        assert!(matches!(attempt(&mut a, &wa, 10), Poll::Ready(Ok(10))));
        assert_eq!(wb.0.load(Ordering::SeqCst), 0);
        drop(out_a);
        assert_eq!(wb.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn channel_backpressure_resumes_without_retaining_permits() {
        let budget = ByteBudget::new(100);
        let (mut writer, mut out) = stream(budget.scope(100));
        let wake = Arc::new(Counter::default());
        for _ in 0..4 {
            assert!(matches!(
                attempt(&mut writer, &wake, 10),
                Poll::Ready(Ok(10))
            ));
        }
        assert!(attempt(&mut writer, &wake, 10).is_pending());
        assert_eq!(budget.used(), 40);
        drop(out.try_recv().unwrap());
        assert_eq!(wake.0.load(Ordering::SeqCst), 1);
        assert!(matches!(
            attempt(&mut writer, &wake, 10),
            Poll::Ready(Ok(10))
        ));
        assert_eq!(budget.used(), 40);
        drop(out);
        assert_eq!(budget.used(), 0);
        assert!(matches!(
            attempt(&mut writer, &wake, 10),
            Poll::Ready(Err(_))
        ));
    }

    #[tokio::test]
    async fn reads_merge_queued_fragments_and_charge_only_unread_bytes() {
        use tokio::io::AsyncReadExt;
        let global = ByteBudget::new(128);
        let budget = global.scope(128);
        let (mut reader, _out) = stream(budget.clone());
        let (tx, rx) = mpsc::channel(32);
        reader.rx = rx;
        for payload in [b"abc", b"def", b"ghi"] {
            tx.try_send((
                Bytes::from_static(payload),
                reserve(&budget, BudgetDirection::Rx, 3),
            ))
            .unwrap();
        }
        reader.rx_backpressure.store(true, Ordering::Release);
        let mut buf = [0; 7];
        assert_eq!(reader.read(&mut []).await.unwrap(), 0);
        assert_eq!(global.used(), 9);
        assert_eq!(reader.read(&mut buf).await.unwrap(), 7);
        assert_eq!(&buf, b"abcdefg");
        assert_eq!(global.used(), 2);
        assert_eq!(reader.ready_rx.lock().unwrap().as_slice(), &[0]);
        // No EOF and no new chunk. The partial tail must still return immediately.
        let mut pending = std::pin::pin!(reader.read(&mut buf));
        assert!(matches!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(2))
        ));
        assert_eq!(&buf[..2], b"hi");
        assert_eq!(global.used(), 0);
        for _ in 0..20 {
            tx.try_send((
                Bytes::from_static(b"x"),
                reserve(&budget, BudgetDirection::Rx, 1),
            ))
            .unwrap();
        }
        drop(tx);
        let mut buf = [0; 32];
        assert_eq!(reader.read(&mut buf).await.unwrap(), 16);
        assert_eq!(reader.read(&mut buf).await.unwrap(), 4);
        assert_eq!(reader.read(&mut buf).await.unwrap(), 0);
        assert_eq!(global.used(), 0);
    }
}
