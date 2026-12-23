//! Repeatable event-driven userspace TUN `smoltcp` TCP throughput benchmark
//! with full receiver byte-count verification.
//! Run with: `cargo run --release -p nebula-tun --example tun_bench`

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use nebula_core::{PacketConn, ProxyStream, Result, SessionMetadata};
use nebula_inbound::SessionHandler;
use nebula_tun::{
    ChannelTunTransport, PacketTransport, TunStackConfig, TunStackMetrics, run_tun_stack,
    run_tun_stack_with_config,
};
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

struct TestDev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}
struct R(Vec<u8>);
impl RxToken for R {
    fn consume<O, F: FnOnce(&[u8]) -> O>(self, f: F) -> O {
        f(&self.0)
    }
}
struct T<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for T<'a> {
    fn consume<O, F: FnOnce(&mut [u8]) -> O>(self, len: usize, f: F) -> O {
        let mut b = vec![0u8; len];
        let o = f(&mut b);
        self.0.push_back(b);
        o
    }
}
impl Device for TestDev {
    type RxToken<'a> = R;
    type TxToken<'a> = T<'a>;
    fn receive(&mut self, _: SmolInstant) -> Option<(R, T<'_>)> {
        Some((R(self.rx.pop_front()?), T(&mut self.tx)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<T<'_>> {
        Some(T(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1500;
        c
    }
}

struct SinkHandler {
    received: Arc<AtomicUsize>,
    done: Arc<Notify>,
    target: usize,
}
#[async_trait]
impl SessionHandler for SinkHandler {
    async fn handle_tcp(&self, mut s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let prev = self.received.fetch_add(n, Ordering::AcqRel);
            if prev + n >= self.target {
                self.done.notify_one();
            }
        }
        Ok(())
    }
    async fn handle_udp(&self, _c: Box<dyn PacketConn>, _meta: SessionMetadata) -> Result<()> {
        Ok(())
    }
}

async fn run_case(label: &str, flows: usize, bytes_per_flow: usize, sock_buf: usize) {
    let total_bytes = flows * bytes_per_flow;
    let received = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(Notify::new());
    let (stack_dev, client_dev) = ChannelTunTransport::pair(256);
    let cancel = CancellationToken::new();
    let srv = tokio::spawn(run_tun_stack(
        "tun-bench".into(),
        stack_dev,
        1500,
        Arc::new(SinkHandler {
            received: Arc::clone(&received),
            done: Arc::clone(&done),
            target: total_bytes,
        }),
        cancel.clone(),
    ));

    let mut dev = TestDev {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut iface = Interface::new(
        IfaceConfig::new(HardwareAddress::Ip),
        &mut dev,
        SmolInstant::now(),
    );
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut handles = Vec::with_capacity(flows);
    let mut sent = vec![0usize; flows];
    for i in 0..flows {
        let mut tcp = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0u8; sock_buf]),
            smol_tcp::SocketBuffer::new(vec![0u8; sock_buf]),
        );
        tcp.connect(
            iface.context(),
            (IpAddress::v4(93, 184, 216, 34), 80),
            50020 + i as u16,
        )
        .unwrap();
        handles.push(sockets.add(tcp));
    }

    let chunk = vec![0x42u8; 64 * 1024];
    let t0 = Instant::now();
    loop {
        let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        for (i, &h) in handles.iter().enumerate() {
            let ts = sockets.get_mut::<smol_tcp::Socket>(h);
            while ts.can_send() && sent[i] < bytes_per_flow {
                let n = (bytes_per_flow - sent[i]).min(chunk.len());
                match ts.send_slice(&chunk[..n]) {
                    Ok(0) | Err(_) => break,
                    Ok(w) => sent[i] += w,
                }
            }
        }
        let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        while iface.poll_egress(SmolInstant::now(), &mut dev, &mut sockets)
            == PollResult::SocketStateChanged
        {}
        while let Some(pkt) = dev.tx.pop_front() {
            client_dev.send_packet_owned(pkt).await.unwrap();
        }

        let all_sent = sent.iter().all(|&s| s >= bytes_per_flow);
        let all_acked = handles
            .iter()
            .all(|&h| sockets.get::<smol_tcp::Socket>(h).send_queue() == 0);
        let rx_now = received.load(Ordering::Acquire);
        if all_sent && all_acked && rx_now >= total_bytes {
            break;
        }
        if t0.elapsed() > Duration::from_secs(20) {
            break;
        }

        let wait_dur = iface
            .poll_delay(SmolInstant::now(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()).min(Duration::from_millis(2)))
            .unwrap_or(Duration::from_millis(2));

        tokio::select! {
            _ = done.notified() => {}
            res = client_dev.recv_packet() => {
                if let Ok(pkt) = res {
                    dev.rx.push_back(pkt);
                    while let Some(more) = client_dev.try_recv_packet() {
                        dev.rx.push_back(more);
                    }
                }
            }
            _ = tokio::time::sleep(wait_dur) => {}
        }
    }

    let elapsed = t0.elapsed();
    let got = received.load(Ordering::Acquire);
    cancel.cancel();
    let _ = srv.await;
    assert_eq!(
        got, total_bytes,
        "{label}: expected {total_bytes} bytes, received {got}"
    );
    let mib = got as f64 / (1024.0 * 1024.0);
    println!(
        "{label:<28} {:>6.1} ({mib:.2} MiB in {:.1}ms)",
        mib / elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1000.0
    );
}

struct EchoHandler;
#[async_trait]
impl SessionHandler for EchoHandler {
    async fn handle_tcp(&self, mut s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if s.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        Ok(())
    }
    async fn handle_udp(&self, _c: Box<dyn PacketConn>, _meta: SessionMetadata) -> Result<()> {
        Ok(())
    }
}

async fn run_echo_case(label: &str, total_bytes: usize, sock_buf: usize) {
    let (stack_dev, client_dev) = ChannelTunTransport::pair(256);
    let cancel = CancellationToken::new();
    let srv = tokio::spawn(run_tun_stack(
        "tun-echo".into(),
        stack_dev,
        1500,
        Arc::new(EchoHandler),
        cancel.clone(),
    ));

    let mut dev = TestDev {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut iface = Interface::new(
        IfaceConfig::new(HardwareAddress::Ip),
        &mut dev,
        SmolInstant::now(),
    );
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp = smol_tcp::Socket::new(
        smol_tcp::SocketBuffer::new(vec![0u8; sock_buf]),
        smol_tcp::SocketBuffer::new(vec![0u8; sock_buf]),
    );
    tcp.set_nagle_enabled(false);
    tcp.set_ack_delay(None);
    tcp.connect(
        iface.context(),
        (IpAddress::v4(93, 184, 216, 34), 80),
        50060,
    )
    .unwrap();
    let th = sockets.add(tcp);

    let chunk = vec![0x5Au8; 64 * 1024];
    let mut recv_buf = vec![0u8; 64 * 1024];
    let mut sent = 0usize;
    let mut echoed = 0usize;
    let t0 = Instant::now();
    loop {
        let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        let ts = sockets.get_mut::<smol_tcp::Socket>(th);
        while ts.can_send() && sent < total_bytes {
            let n = (total_bytes - sent).min(chunk.len());
            match ts.send_slice(&chunk[..n]) {
                Ok(0) | Err(_) => break,
                Ok(w) => sent += w,
            }
        }
        while ts.can_recv() {
            match ts.recv_slice(&mut recv_buf) {
                Ok(0) | Err(_) => break,
                Ok(r) => echoed += r,
            }
        }
        while iface.poll_egress(SmolInstant::now(), &mut dev, &mut sockets)
            == PollResult::SocketStateChanged
        {}
        while let Some(pkt) = dev.tx.pop_front() {
            client_dev.send_packet_owned(pkt).await.unwrap();
        }
        if echoed >= total_bytes || t0.elapsed() > Duration::from_secs(20) {
            break;
        }
        let wait_dur = iface
            .poll_delay(SmolInstant::now(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()).min(Duration::from_millis(2)))
            .unwrap_or(Duration::from_millis(2));
        tokio::select! {
            res = client_dev.recv_packet() => {
                if let Ok(pkt) = res {
                    dev.rx.push_back(pkt);
                    while let Some(more) = client_dev.try_recv_packet() {
                        dev.rx.push_back(more);
                    }
                }
            }
            _ = tokio::time::sleep(wait_dur) => {}
        }
    }
    let elapsed = t0.elapsed();
    cancel.cancel();
    let _ = srv.await;
    assert_eq!(
        echoed, total_bytes,
        "{label}: expected {total_bytes} echoed bytes, got {echoed}"
    );
    let mib = echoed as f64 / (1024.0 * 1024.0);
    println!(
        "{label:<28} {:>6.1} ({mib:.2} MiB in {:.1}ms)",
        mib / elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1000.0
    );
}

async fn run_ab_buffer_case(label: &str, per_dir_buf: usize, total_bytes: usize, rtt_ms: u64) {
    let received = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(Notify::new());
    let (stack_dev, client_dev) = ChannelTunTransport::pair(512);
    let cancel = CancellationToken::new();
    let cfg = TunStackConfig {
        base_tcp_socket_buf_bytes: per_dir_buf,
        max_buffer_budget_bytes: 128 * 1024 * 1024,
        ..TunStackConfig::default()
    };
    let srv = tokio::spawn(run_tun_stack_with_config(
        "tun-ab".into(),
        stack_dev,
        1500,
        Arc::new(SinkHandler {
            received: Arc::clone(&received),
            done: Arc::clone(&done),
            target: total_bytes,
        }),
        cancel.clone(),
        cfg,
        Arc::new(TunStackMetrics::new()),
    ));

    let mut dev = TestDev {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut iface = Interface::new(
        IfaceConfig::new(HardwareAddress::Ip),
        &mut dev,
        SmolInstant::now(),
    );
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp = smol_tcp::Socket::new(
        smol_tcp::SocketBuffer::new(vec![0u8; per_dir_buf]),
        smol_tcp::SocketBuffer::new(vec![0u8; per_dir_buf]),
    );
    tcp.connect(
        iface.context(),
        (IpAddress::v4(93, 184, 216, 34), 80),
        50080,
    )
    .unwrap();
    let th = sockets.add(tcp);

    let one_way = Duration::from_millis(rtt_ms / 2);
    let mut delay_in: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
    let mut delay_out: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();

    let chunk = vec![0x42u8; 64 * 1024];
    let mut sent = 0usize;
    let t0 = Instant::now();
    loop {
        let now = Instant::now();
        if rtt_ms > 0 {
            while let Some((due, _)) = delay_in.front() {
                if *due <= now {
                    dev.rx.push_back(delay_in.pop_front().unwrap().1);
                } else {
                    break;
                }
            }
            while let Some((due, _)) = delay_out.front() {
                if *due <= now {
                    let (_, p) = delay_out.pop_front().unwrap();
                    client_dev.send_packet_owned(p).await.unwrap();
                } else {
                    break;
                }
            }
        }

        let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        let ts = sockets.get_mut::<smol_tcp::Socket>(th);
        while ts.can_send() && sent < total_bytes {
            let n = (total_bytes - sent).min(chunk.len());
            match ts.send_slice(&chunk[..n]) {
                Ok(0) | Err(_) => break,
                Ok(w) => sent += w,
            }
        }
        let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        while iface.poll_egress(SmolInstant::now(), &mut dev, &mut sockets)
            == PollResult::SocketStateChanged
        {}
        while let Some(pkt) = dev.tx.pop_front() {
            if rtt_ms > 0 {
                delay_out.push_back((Instant::now() + one_way, pkt));
            } else {
                client_dev.send_packet_owned(pkt).await.unwrap();
            }
        }

        let rx_now = received.load(Ordering::Acquire);
        if sent >= total_bytes
            && sockets.get::<smol_tcp::Socket>(th).send_queue() == 0
            && rx_now >= total_bytes
        {
            break;
        }
        if t0.elapsed() > Duration::from_secs(20) {
            break;
        }

        let mut wait_dur = iface
            .poll_delay(SmolInstant::now(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()).min(Duration::from_millis(2)))
            .unwrap_or(Duration::from_millis(2));
        if rtt_ms > 0 {
            if let Some((due, _)) = delay_in.front() {
                wait_dur = wait_dur.min(due.saturating_duration_since(Instant::now()));
            }
            if let Some((due, _)) = delay_out.front() {
                wait_dur = wait_dur.min(due.saturating_duration_since(Instant::now()));
            }
        }

        tokio::select! {
            _ = done.notified() => {}
            res = client_dev.recv_packet() => {
                if let Ok(pkt) = res {
                    if rtt_ms > 0 {
                        delay_in.push_back((Instant::now() + one_way, pkt));
                        while let Some(more) = client_dev.try_recv_packet() {
                            delay_in.push_back((Instant::now() + one_way, more));
                        }
                    } else {
                        dev.rx.push_back(pkt);
                        while let Some(more) = client_dev.try_recv_packet() {
                            dev.rx.push_back(more);
                        }
                    }
                }
            }
            _ = tokio::time::sleep(wait_dur) => {}
        }
    }

    let elapsed = t0.elapsed();
    let got = received.load(Ordering::Acquire);
    cancel.cancel();
    let _ = srv.await;
    assert_eq!(
        got, total_bytes,
        "{label}: got {got}, expected {total_bytes}"
    );
    let mib = got as f64 / (1024.0 * 1024.0);
    println!(
        "{label:<28} {:>6.1} ({mib:.2} MiB in {:.1}ms)",
        mib / elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1000.0
    );
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let train_mode = std::env::args().any(|a| a == "--train");
    if train_mode {
        run_case("tun_train_2flow_3m_mib_s", 2, 1536 * 1024, 49152).await;
        run_case("tun_train_3flow_3m_mib_s", 3, 1024 * 1024, 98304).await;
        run_echo_case("tun_train_echo_2m_mib_s", 2 * 1024 * 1024, 49152).await;
        run_ab_buffer_case("tun_train_96k_0rtt_mib_s", 96 * 1024, 32 * 1024 * 1024, 0).await;
        return;
    }
    run_case("tun_smoltcp_1flow_4m_mib_s", 1, 4 * 1024 * 1024, 65535).await;
    run_case("tun_smoltcp_4flow_8m_mib_s", 4, 2 * 1024 * 1024, 65535).await;
    run_echo_case("tun_smoltcp_echo_4m_mib_s", 4 * 1024 * 1024, 65535).await;
    for kb in [32usize, 64, 128, 256] {
        run_ab_buffer_case(
            &format!("tun_sust_{kb}k_0rtt_mib_s"),
            kb * 1024,
            128 * 1024 * 1024,
            0,
        )
        .await;
    }
    for kb in [32usize, 64, 128, 256, 512, 1024] {
        run_ab_buffer_case(
            &format!("tun_rtt20ms_{kb}k_4m_mib_s"),
            kb * 1024,
            4 * 1024 * 1024,
            20,
        )
        .await;
    }
    for kb in [128usize, 256, 512, 1024] {
        run_ab_buffer_case(
            &format!("tun_rtt50ms_{kb}k_4m_mib_s"),
            kb * 1024,
            4 * 1024 * 1024,
            50,
        )
        .await;
    }
}
