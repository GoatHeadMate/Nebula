//! Built-in UDP and TCP DNS server backed by [`NebulaDnsResolver`].

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use nebula_core::{DnsResolver, NebulaError, Result, normalize_domain_cow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

use crate::engine::NebulaDnsResolver;

/// Built-in DNS server answering `A`/`AAAA` (with optional Fake-IP) and forwarding other qtypes.
pub struct DnsServer {
    resolver: Arc<ArcSwap<NebulaDnsResolver>>,
    listen: SocketAddr,
    enable_tcp: bool,
}

impl DnsServer {
    /// Creates a new DNS server bound to `listen`.
    pub fn new(resolver: Arc<NebulaDnsResolver>, listen: SocketAddr, enable_tcp: bool) -> Self {
        Self::from_shared(Arc::new(ArcSwap::from(resolver)), listen, enable_tcp)
    }

    /// Creates a hot-reloadable DNS server sharing an [`ArcSwap<NebulaDnsResolver>`].
    pub fn from_shared(
        resolver: Arc<ArcSwap<NebulaDnsResolver>>,
        listen: SocketAddr,
        enable_tcp: bool,
    ) -> Self {
        Self {
            resolver,
            listen,
            enable_tcp,
        }
    }

    /// Runs the UDP (and optional TCP) DNS server until `cancel` is triggered.
    pub async fn run(&self, cancel: CancellationToken) -> Result<()> {
        let udp = Arc::new(UdpSocket::bind(self.listen).await?);
        let tcp = if self.enable_tcp {
            Some(TcpListener::bind(self.listen).await?)
        } else {
            None
        };
        self.serve_sockets(udp, tcp, cancel).await
    }

    /// Serves DNS traffic on already-bound sockets (useful for ephemeral port tests).
    pub async fn serve_sockets(
        &self,
        udp: Arc<UdpSocket>,
        tcp: Option<TcpListener>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let resolver_udp = Arc::clone(&self.resolver);
        let cancel_udp = cancel.clone();
        let udp_sem = Arc::new(tokio::sync::Semaphore::new(1024));
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = cancel_udp.cancelled() => break,
                    res = udp.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else {
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&udp_sem).try_acquire_owned() else {
                            continue;
                        };
                        let query = buf[..n].to_vec();
                        let resolver = resolver_udp.load_full();
                        let sock = Arc::clone(&udp);
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Ok(reply) = handle_dns_query(&resolver, &query).await {
                                let _ = sock.send_to(&reply, peer).await;
                            }
                        });
                    }
                }
            }
        });

        let tcp_task = tcp.map(|listener| {
            let resolver_tcp = Arc::clone(&self.resolver);
            let cancel_tcp = cancel.clone();
            let tcp_sem = Arc::new(tokio::sync::Semaphore::new(256));
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_tcp.cancelled() => break,
                        res = listener.accept() => {
                            let Ok((stream, _)) = res else {
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                                continue;
                            };
                            let Ok(permit) = Arc::clone(&tcp_sem).try_acquire_owned() else {
                                drop(stream);
                                continue;
                            };
                            let resolver_slot = Arc::clone(&resolver_tcp);
                            let conn_cancel = cancel_tcp.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = handle_tcp_conn(resolver_slot, stream, conn_cancel).await;
                            });
                        }
                    }
                }
            })
        });

        let _ = udp_task.await;
        if let Some(t) = tcp_task {
            let _ = t.await;
        }
        Ok(())
    }
}

async fn handle_tcp_conn(
    resolver_slot: Arc<ArcSwap<NebulaDnsResolver>>,
    mut stream: TcpStream,
    cancel: CancellationToken,
) -> Result<()> {
    const MAX_TCP_DNS_QUERY_LEN: usize = 16_384;
    const TCP_DNS_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    let _ = stream.set_nodelay(true);
    let mut len_buf = [0u8; 2];
    let mut query = Vec::with_capacity(512);
    loop {
        let read_len = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = tokio::time::timeout(TCP_DNS_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)) => res,
        };
        match read_len {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Ok(()),
        }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if !(12..=MAX_TCP_DNS_QUERY_LEN).contains(&qlen) {
            return Err(NebulaError::Dns(format!("invalid TCP DNS query length: {qlen}")));
        }
        query.resize(qlen, 0);
        let read_body = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = tokio::time::timeout(TCP_DNS_IDLE_TIMEOUT, stream.read_exact(&mut query)) => res,
        };
        match read_body {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Ok(()),
        }

        // Load the live resolver snapshot per query so long-lived TCP connections pick up reloads.
        let resolver = resolver_slot.load_full();
        let reply = handle_dns_query(&resolver, &query).await?;
        let rlen = u16::try_from(reply.len())
            .map_err(|_| NebulaError::Dns("DNS reply exceeds 65535 bytes".into()))?;
        let write_res = tokio::time::timeout(TCP_DNS_IDLE_TIMEOUT, async {
            stream.write_all(&rlen.to_be_bytes()).await?;
            stream.write_all(&reply).await?;
            stream.flush().await
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Ok(()),
        }
    }
}

/// Processes a single wire-format DNS query and returns a wire-format DNS response.
pub async fn handle_dns_query(
    resolver: &Arc<NebulaDnsResolver>,
    query_wire: &[u8],
) -> Result<Vec<u8>> {
    let req = Message::from_vec(query_wire)
        .map_err(|e| NebulaError::Dns(format!("malformed DNS query: {e}")))?;
    let Some(question) = req.queries().first() else {
        return resolver.exchange_raw(query_wire).await;
    };

    let qtype = question.query_type();
    if qtype != RecordType::A && qtype != RecordType::AAAA {
        return resolver.exchange_raw(query_wire).await;
    }

    let raw_name = question.name().to_utf8();
    let domain = normalize_domain_cow(&raw_name);
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(req.op_code());
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    resp.add_query(question.clone());

    // 0. Respect global ipv6 = false for AAAA queries.
    if qtype == RecordType::AAAA && !resolver.ipv6_enabled() {
        resp.set_response_code(ResponseCode::NoError);
        return resp
            .to_vec()
            .map_err(|e| NebulaError::Dns(format!("encode empty AAAA reply: {e}")));
    }

    // 1. Static hosts always win.
    if let Some(host_ips) = resolver.lookup_host(&domain) {
        for ip in host_ips {
            push_ip_answer(&mut resp, question.name().clone(), ip, 60, qtype);
        }
        return resp
            .to_vec()
            .map_err(|e| NebulaError::Dns(format!("encode DNS reply: {e}")));
    }

    // 2. Fake-IP allocation if enabled and not skipped by this resolver snapshot.
    let pool = resolver.fake_ip_pool();
    if pool.is_enabled() && !resolver.should_skip_fake_ip(&domain) {
        let synthetic = match qtype {
            RecordType::A => pool.allocate_v4_unchecked(&domain).map(IpAddr::V4),
            RecordType::AAAA => pool.allocate_v6_unchecked(&domain).map(IpAddr::V6),
            _ => None,
        };
        if let Some(ip) = synthetic {
            push_ip_answer(&mut resp, question.name().clone(), ip, 1, qtype);
            return resp
                .to_vec()
                .map_err(|e| NebulaError::Dns(format!("encode Fake-IP reply: {e}")));
        }
    }

    // 3. Normal upstream resolution with caching, SWR, and real TTL.
    match resolver.resolve_record_shared(&domain, qtype).await {
        Ok((ips, ttl)) => {
            for &ip in ips.iter() {
                push_ip_answer(&mut resp, question.name().clone(), ip, ttl, qtype);
            }
            resp.set_response_code(ResponseCode::NoError);
        }
        Err(_) => {
            resp.set_response_code(ResponseCode::ServFail);
        }
    }

    resp.to_vec()
        .map_err(|e| NebulaError::Dns(format!("encode DNS reply: {e}")))
}

fn push_ip_answer(
    resp: &mut Message,
    name: hickory_proto::rr::Name,
    ip: IpAddr,
    ttl: u32,
    qtype: RecordType,
) {
    match (qtype, ip) {
        (RecordType::A, IpAddr::V4(v4)) => {
            resp.add_answer(Record::from_rdata(name, ttl, RData::A(A(v4))));
        }
        (RecordType::AAAA, IpAddr::V6(v6)) => {
            resp.add_answer(Record::from_rdata(name, ttl, RData::AAAA(AAAA(v6))));
        }
        _ => {}
    }
}
