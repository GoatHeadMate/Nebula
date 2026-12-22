//! Repeatable userspace TUN `smoltcp` TCP throughput benchmark.
//! Run with: `cargo run --release -p nebula-tun --example tun_bench`

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use nebula_core::{PacketConn, ProxyStream, Result, SessionMetadata};
use nebula_inbound::SessionHandler;
use nebula_tun::{ChannelTunTransport, PacketTransport, run_tun_stack};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::AsyncReadExt;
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

struct SinkHandler;
#[async_trait]
impl SessionHandler for SinkHandler {
    async fn handle_tcp(&self, mut s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
        Ok(())
    }
    async fn handle_udp(&self, _c: Box<dyn PacketConn>, _meta: SessionMetadata) -> Result<()> {
        Ok(())
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let total_bytes: usize = 4 * 1024 * 1024;
    let (stack_dev, client_dev) = ChannelTunTransport::pair(256);
    let cancel = CancellationToken::new();
    let srv = tokio::spawn(run_tun_stack(
        "tun-bench".into(),
        stack_dev,
        1500,
        Arc::new(SinkHandler),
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
        smol_tcp::SocketBuffer::new(vec![0u8; 65535]),
        smol_tcp::SocketBuffer::new(vec![0u8; 65535]),
    );
    tcp.connect(
        iface.context(),
        (IpAddress::v4(93, 184, 216, 34), 80),
        50020,
    )
    .unwrap();
    let th = sockets.add(tcp);

    let chunk = vec![0x42u8; 32 * 1024];
    let mut sent = 0usize;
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
        let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
        while let Some(pkt) = dev.tx.pop_front() {
            client_dev.send_packet(&pkt).await.unwrap();
        }
        while let Ok(Ok(pkt)) =
            tokio::time::timeout(Duration::from_micros(200), client_dev.recv_packet()).await
        {
            dev.rx.push_back(pkt);
        }
        if sent >= total_bytes {
            let ts = sockets.get_mut::<smol_tcp::Socket>(th);
            if ts.send_queue() == 0 {
                break;
            }
        }
        if t0.elapsed() > Duration::from_secs(15) {
            break;
        }
    }
    let elapsed = t0.elapsed();
    cancel.cancel();
    let _ = srv.await;
    let mib = sent as f64 / (1024.0 * 1024.0);
    println!(
        "tun_smoltcp_tcp_mib_s        {:.1} ({mib:.2} MiB in {:.1}ms)",
        mib / elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1000.0
    );
}
