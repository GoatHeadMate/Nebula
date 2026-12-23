//! Core primitives and abstractions for the Nebula proxy kernel.

#![forbid(unsafe_code)]

pub mod address;
pub mod buffer;
pub mod error;
pub mod metadata;
pub mod stream;
pub mod tracker;
pub mod traits;
pub mod udp_pool;

pub use address::{Host, Network, TargetAddr, normalize_domain, normalize_domain_cow};
pub use buffer::{
    BufferPoolMetrics, BufferPoolSnapshot, ByteBudget, ByteBudgetObserver, ByteLease, PooledUdpBuf,
    ReserveOutcome, ScopedByteBudget, ScratchGuard, TieredBufGuard, TieredBufPool,
    UDP_MAX_PACKET_SIZE, UdpBufPool, UdpMetrics, checkout_scratch,
};
pub use error::{NebulaError, Result};
pub use metadata::{
    ConnId, ProcessInfo, ResolveStrategy, SessionMetadata, SharedStr, SniffProtocol, SniffResult,
};
pub use stream::{
    AsyncStream, CountingStream, Packet, PacketConn, ProxyStream, copy_bidirectional_counted,
    copy_bidirectional_refs,
};
pub use tracker::{
    ConnEvent, ConnTracker, ConnectionSnapshot, TrackedConnection, TrafficSnapshot, TrafficStats,
};
pub use traits::{DnsResolver, Inbound, Outbound};

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use bytes::BytesMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::sync::CancellationToken;

    use super::*;

    #[tokio::test]
    async fn target_addr_parse_display_and_socks5_roundtrip() {
        let cases = [
            TargetAddr::from_socket_addr(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                443,
            )),
            TargetAddr::from_socket_addr(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                8443,
            )),
            TargetAddr::from_domain("Example.COM.", 8080),
        ];

        for addr in cases {
            let parsed: TargetAddr = addr.to_string().parse().expect("parse display");
            assert_eq!(parsed, addr);

            let mut buf = BytesMut::new();
            addr.encode_socks5(&mut buf).expect("encode socks5");
            let mut cursor = Cursor::new(buf.freeze());
            let decoded = TargetAddr::decode_socks5(&mut cursor)
                .await
                .expect("decode socks5");
            assert_eq!(decoded, addr);
        }
    }

    #[test]
    fn session_metadata_effective_fields() {
        let fake_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10));
        let real_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let mut meta = SessionMetadata::new(
            "mixed-in",
            "mixed",
            Network::Tcp,
            "127.0.0.1:50000".parse().unwrap(),
            TargetAddr::from_socket_addr(SocketAddr::new(fake_ip, 443)),
        );
        assert_eq!(meta.effective_domain(), None);
        assert_eq!(meta.effective_ip(), Some(fake_ip));

        meta.fake_ip = Some(fake_ip);
        meta.fake_ip_domain = Some("fake.example.com".into());
        assert_eq!(meta.effective_domain(), Some("fake.example.com"));
        assert_eq!(meta.effective_ip(), None);

        meta.sniff = Some(SniffResult {
            protocol: SniffProtocol::Tls,
            host: Some("sniffed.example.com".into()),
            alpn: Some("h2".into()),
        });
        meta.resolved_ip = Some(real_ip);
        assert_eq!(meta.effective_domain(), Some("sniffed.example.com"));
        assert_eq!(meta.effective_ip(), Some(real_ip));
        assert_eq!(
            meta.effective_target(),
            TargetAddr::from_domain("sniffed.example.com", 443)
        );
    }

    #[tokio::test]
    async fn counting_stream_and_bidirectional_copy() {
        let (client_end, client_peer) = tokio::io::duplex(4096);
        let (upstream_peer, upstream_end) = tokio::io::duplex(4096);
        let stats = Arc::new(TrafficStats::new());
        let up = Arc::new(AtomicU64::new(0));
        let down = Arc::new(AtomicU64::new(0));
        let cancel = CancellationToken::new();

        let stats_clone = Arc::clone(&stats);
        let up_clone = Arc::clone(&up);
        let down_clone = Arc::clone(&down);
        let relay = tokio::spawn(async move {
            copy_bidirectional_counted(
                client_peer,
                upstream_peer,
                Duration::from_secs(5),
                up_clone,
                down_clone,
                Some(stats_clone),
                cancel,
            )
            .await
        });

        let mut c = client_end;
        let mut u = upstream_end;
        let req = b"hello nebula";
        let resp = b"world response payload";

        c.write_all(req).await.unwrap();
        c.shutdown().await.unwrap();
        let mut got_req = Vec::new();
        u.read_to_end(&mut got_req).await.unwrap();
        assert_eq!(got_req, req);

        u.write_all(resp).await.unwrap();
        u.shutdown().await.unwrap();
        let mut got_resp = Vec::new();
        c.read_to_end(&mut got_resp).await.unwrap();
        assert_eq!(got_resp, resp);

        let (sent, recv) = relay.await.unwrap().unwrap();
        assert_eq!(sent, req.len() as u64);
        assert_eq!(recv, resp.len() as u64);
        assert_eq!(up.load(Ordering::Relaxed), req.len() as u64);
        assert_eq!(down.load(Ordering::Relaxed), resp.len() as u64);
        let snap = stats.snapshot();
        assert_eq!(snap.upload_total, req.len() as u64);
        assert_eq!(snap.download_total, resp.len() as u64);
    }

    #[tokio::test]
    async fn conn_tracker_lifecycle_and_events() {
        let tracker = ConnTracker::new(16);
        let mut rx = tracker.subscribe_events();
        let meta = SessionMetadata::new(
            "socks-in",
            "socks5",
            Network::Tcp,
            "127.0.0.1:41000".parse().unwrap(),
            TargetAddr::from_domain("example.com", 443),
        );
        let tracked = tracker.register(meta);
        assert_eq!(tracker.active_count(), 1);
        assert!(matches!(rx.recv().await.unwrap(), ConnEvent::Opened(_)));

        tracked.upload_bytes.store(128, Ordering::Relaxed);
        tracked.download_bytes.store(512, Ordering::Relaxed);
        assert!(tracker.close(tracked.id));
        assert!(tracked.is_cancelled());

        let closed = tracker.unregister(tracked.id).expect("unregister existing");
        assert_eq!(closed.upload_bytes, 128);
        assert_eq!(closed.download_bytes, 512);
        assert_eq!(tracker.active_count(), 0);
        assert!(matches!(
            rx.recv().await.unwrap(),
            ConnEvent::Closed {
                upload_bytes: 128,
                download_bytes: 512,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn scoped_tracking_cleans_up_aborted_relay() {
        let tracker = Arc::new(ConnTracker::default());
        let mut events = tracker.subscribe_events();
        let owner = tracker.clone();
        let relay = tokio::spawn(async move {
            let _guard = owner.track(SessionMetadata::new(
                "in",
                "mixed",
                Network::Udp,
                "127.0.0.1:1234".parse().unwrap(),
                "127.0.0.1:53".parse().unwrap(),
            ));
            std::future::pending::<()>().await;
        });
        assert!(matches!(events.recv().await.unwrap(), ConnEvent::Opened(_)));
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        assert_eq!(tracker.active_count(), 0);
        assert_eq!(tracker.stats().snapshot().active_connections, 0);
        assert!(matches!(
            events.try_recv().unwrap(),
            ConnEvent::Closed { .. }
        ));
    }

    #[tokio::test]
    async fn cancellation_interrupts_blocked_write() {
        let (mut c, a) = tokio::io::duplex(128);
        let (b, mut u) = tokio::io::duplex(1);
        let cancel = CancellationToken::new();
        let relay = tokio::spawn(copy_bidirectional_counted(
            a,
            b,
            Duration::from_secs(60),
            Arc::default(),
            Arc::default(),
            None,
            cancel.clone(),
        ));
        c.write_all(&[1; 128]).await.unwrap();
        assert_eq!(u.read_u8().await.unwrap(), 1);
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(NebulaError::Closed(_))));
    }

    #[tokio::test]
    async fn blocked_reads_still_time_out() {
        let (_client, a) = tokio::io::duplex(8);
        let (b, _server) = tokio::io::duplex(8);
        let relay = copy_bidirectional_counted(
            a,
            b,
            Duration::from_millis(20),
            Arc::default(),
            Arc::default(),
            None,
            CancellationToken::new(),
        );
        let result = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap();
        assert!(matches!(result, Err(NebulaError::Timeout(_))));
    }

    #[tokio::test]
    async fn unidirectional_download_survives_past_idle_timeout() {
        let (mut client, a) = tokio::io::duplex(4096);
        let (b, mut server) = tokio::io::duplex(4096);
        let relay = tokio::spawn(copy_bidirectional_counted(
            a,
            b,
            Duration::from_millis(120),
            Arc::default(),
            Arc::default(),
            None,
            CancellationToken::new(),
        ));

        let sender = tokio::spawn(async move {
            for i in 0u8..16 {
                server.write_all(&[i; 1024]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            server.shutdown().await.unwrap();
        });

        let mut got = Vec::with_capacity(16 * 1024);
        client.read_to_end(&mut got).await.unwrap();
        client.shutdown().await.unwrap();
        sender.await.unwrap();
        let (sent, recv) = relay.await.unwrap().unwrap();
        assert_eq!(got.len(), 16 * 1024);
        assert_eq!(sent, 0);
        assert_eq!(recv, 16 * 1024);
    }

    #[tokio::test]
    async fn unidirectional_upload_survives_past_idle_timeout() {
        let (mut client, a) = tokio::io::duplex(4096);
        let (b, mut server) = tokio::io::duplex(4096);
        let relay = tokio::spawn(copy_bidirectional_counted(
            a,
            b,
            Duration::from_millis(120),
            Arc::default(),
            Arc::default(),
            None,
            CancellationToken::new(),
        ));

        let sender = tokio::spawn(async move {
            for i in 0u8..16 {
                client.write_all(&[i; 1024]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            client.shutdown().await.unwrap();
        });

        let mut got = Vec::with_capacity(16 * 1024);
        server.read_to_end(&mut got).await.unwrap();
        server.shutdown().await.unwrap();
        sender.await.unwrap();
        let (sent, recv) = relay.await.unwrap().unwrap();
        assert_eq!(got.len(), 16 * 1024);
        assert_eq!(sent, 16 * 1024);
        assert_eq!(recv, 0);
    }

    #[tokio::test]
    async fn half_close_download_survives_past_idle_timeout() {
        let (mut client, a) = tokio::io::duplex(4096);
        let (b, mut server) = tokio::io::duplex(4096);
        let relay = tokio::spawn(copy_bidirectional_counted(
            a,
            b,
            Duration::from_millis(120),
            Arc::default(),
            Arc::default(),
            None,
            CancellationToken::new(),
        ));

        let srv = tokio::spawn(async move {
            let mut req = Vec::new();
            server.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"GET /stream");
            for i in 0u8..12 {
                server.write_all(&[i; 1024]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            server.shutdown().await.unwrap();
        });

        client.write_all(b"GET /stream").await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::with_capacity(12 * 1024);
        client.read_to_end(&mut got).await.unwrap();
        srv.await.unwrap();
        let (sent, recv) = relay.await.unwrap().unwrap();
        assert_eq!(got.len(), 12 * 1024);
        assert_eq!(sent, 11);
        assert_eq!(recv, 12 * 1024);
    }

    #[tokio::test]
    async fn blocked_write_times_out_while_other_direction_active() {
        let (mut client, a) = tokio::io::duplex(4096);
        let (b, mut server) = tokio::io::duplex(16);
        let relay = tokio::spawn(copy_bidirectional_counted(
            a,
            b,
            Duration::from_millis(100),
            Arc::default(),
            Arc::default(),
            None,
            CancellationToken::new(),
        ));

        let trickle = tokio::spawn(async move {
            for _ in 0..25 {
                if server.write_all(&[0x42]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        client.write_all(&[0x55; 128]).await.unwrap();
        let drain = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok(n) = client.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        });

        let result = tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(NebulaError::Timeout(_))), "{result:?}");

        trickle.abort();
        drain.abort();
    }

    #[tokio::test]
    async fn sustained_full_speed_yield_then_brief_pause_does_not_timeout() {
        let (mut client, a) = tokio::io::duplex(256 * 1024);
        let (b, mut server) = tokio::io::duplex(256 * 1024);
        let relay = tokio::spawn(copy_bidirectional_counted(
            a,
            b,
            Duration::from_millis(180),
            Arc::default(),
            Arc::default(),
            None,
            CancellationToken::new(),
        ));

        let sender = tokio::spawn(async move {
            let chunk = vec![0xABu8; 64 * 1024];
            let mut sent = 0u64;
            let start = tokio::time::Instant::now();
            while start.elapsed() < Duration::from_millis(260) {
                server.write_all(&chunk).await.unwrap();
                sent += chunk.len() as u64;
            }
            tokio::time::sleep(Duration::from_millis(90)).await;
            server.write_all(b"END!").await.unwrap();
            sent += 4;
            server.shutdown().await.unwrap();
            sent
        });

        let mut received = 0u64;
        let mut tail = [0u8; 4];
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = client.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received += n as u64;
            if n >= 4 {
                tail.copy_from_slice(&buf[n - 4..n]);
            }
        }
        client.shutdown().await.unwrap();
        let expected = sender.await.unwrap();
        let (up, down) = relay.await.unwrap().unwrap();
        assert_eq!(up, 0);
        assert_eq!(down, expected);
        assert_eq!(received, expected);
        assert_eq!(&tail, b"END!");
    }

    #[test]
    fn udp_buf_pool_reuses_buffers_in_steady_state() {
        let pool = UdpBufPool::new(4);
        for _ in 0..1000 {
            let mut buf = pool.checkout();
            buf[0] = 0x42;
            assert_eq!(buf.len(), UDP_MAX_PACKET_SIZE);
        }
        assert_eq!(pool.allocations(), 1);
        assert_eq!(pool.reuses(), 999);
        assert_eq!(pool.cached_len(), 1);

        let metrics = UdpMetrics::new();
        metrics.record_latency_us(100);
        metrics.record_latency_us(140);
        metrics.record_drop();
        let (pkts, drops, min_u, max_u, jitter_u) = metrics.snapshot();
        assert_eq!((pkts, drops, min_u, max_u), (2, 1, 100, 140));
        assert!(jitter_u > 0);
    }
}
