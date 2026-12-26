//! Pure-Rust WireGuard (Noise_IKpsk2 + ChaCha20-Poly1305 + 64-bit anti-replay window)
//! paired with a userspace `smoltcp` TCP/UDP IP stack requiring zero root privileges.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use blake2::{Blake2s256, Digest};
use bytes::{Bytes, BytesMut};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hmac::{Mac, SimpleHmac};
use ipnet::IpNet;
use nebula_core::{
    NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_transport::DirectDialer;
use parking_lot::Mutex;
use rand::RngCore;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::socket::udp as smol_udp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacBlake2s = SimpleHmac<Blake2s256>;

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";
const WG_MSG_INITIATION: u8 = 1;
const WG_MSG_RESPONSE: u8 = 2;
const WG_MSG_TRANSPORT: u8 = 4;

fn blake2s_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    Digest::update(&mut h, data);
    h.finalize().into()
}

fn blake2s_mac16(key: &[u8], data: &[u8]) -> [u8; 16] {
    use blake2::Blake2sMac;
    use blake2::digest::Mac as BlakeMac;
    use blake2::digest::consts::U16;
    let mut mac = <Blake2sMac<U16> as BlakeMac>::new_from_slice(key).expect("blake2s mac key");
    BlakeMac::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}

fn hmac_b2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacBlake2s as Mac>::new_from_slice(key).expect("hmac key");
    Mac::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_b2s(key, input);
    let t1 = hmac_b2s(&prk, &[0x01]);
    let mut in2 = [0u8; 33];
    in2[..32].copy_from_slice(&t1);
    in2[32] = 0x02;
    let t2 = hmac_b2s(&prk, &in2);
    (t1, t2)
}

fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac_b2s(key, input);
    let t1 = hmac_b2s(&prk, &[0x01]);
    let mut in2 = [0u8; 33];
    in2[..32].copy_from_slice(&t1);
    in2[32] = 0x02;
    let t2 = hmac_b2s(&prk, &in2);
    let mut in3 = [0u8; 33];
    in3[..32].copy_from_slice(&t2);
    in3[32] = 0x03;
    let t3 = hmac_b2s(&prk, &in3);
    (t1, t2, t3)
}

fn mix_hash(h: &mut [u8; 32], data: &[u8]) {
    let mut buf = Vec::with_capacity(32 + data.len());
    buf.extend_from_slice(h);
    buf.extend_from_slice(data);
    *h = blake2s_hash(&buf);
}

fn aead_seal(key: &[u8; 32], counter: u64, pt: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| NebulaError::Protocol("invalid WG key".into()))?
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: pt, aad })
        .map_err(|_| NebulaError::Protocol("WG AEAD seal failed".into()))
}

fn aead_open(key: &[u8; 32], counter: u64, ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| NebulaError::Protocol("invalid WG key".into()))?
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: ct, aad })
        .map_err(|_| NebulaError::Auth("WG AEAD open failed".into()))
}

fn tai64n_now() -> [u8; 12] {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs().wrapping_add(0x4000_0000_0000_000a);
    let nanos = d.subsec_nanos();
    let mut out = [0u8; 12];
    out[0..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

fn mac1_key(peer_pub: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(WG_LABEL_MAC1.len() + 32);
    buf.extend_from_slice(WG_LABEL_MAC1);
    buf.extend_from_slice(peer_pub);
    blake2s_hash(&buf)
}

/// 64-bit sliding anti-replay window per RFC 6479 / WireGuard specification.
#[derive(Debug, Default)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    /// Returns `true` if `counter` would be accepted without mutating the window.
    ///
    /// Call [`Self::record`] only *after* AEAD authentication succeeds.
    pub fn check(&self, counter: u64) -> bool {
        if self.highest == 0 && self.bitmap == 0 {
            return true;
        }
        if counter > self.highest {
            true
        } else {
            let diff = self.highest - counter;
            if diff >= 64 {
                return false;
            }
            (self.bitmap & (1u64 << diff)) == 0
        }
    }

    /// Records an authenticated `counter` into the sliding window.
    pub fn record(&mut self, counter: u64) {
        if self.highest == 0 && self.bitmap == 0 {
            self.highest = counter;
            self.bitmap = 1;
            return;
        }
        if counter > self.highest {
            let diff = counter - self.highest;
            if diff >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << diff) | 1;
            }
            self.highest = counter;
        } else {
            let diff = self.highest - counter;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }

    /// Returns `true` if `counter` is fresh and records it.
    pub fn check_and_record(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        self.record(counter);
        true
    }
}

/// Established WireGuard symmetric transport session.
pub struct WireGuardSession {
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    remote_index: u32,
    reserved: [u8; 3],
    send_counter: AtomicU64,
    replay: Mutex<ReplayWindow>,
}

impl WireGuardSession {
    fn new(send_key: [u8; 32], recv_key: [u8; 32], remote_index: u32, reserved: [u8; 3]) -> Self {
        Self {
            send_cipher: ChaCha20Poly1305::new_from_slice(&send_key).expect("32-byte WG key"),
            recv_cipher: ChaCha20Poly1305::new_from_slice(&recv_key).expect("32-byte WG key"),
            remote_index,
            reserved,
            send_counter: AtomicU64::new(0),
            replay: Mutex::new(ReplayWindow::default()),
        }
    }

    /// Encrypts a raw IP packet into a WireGuard Type-4 Transport Data frame.
    pub fn seal_packet(&self, ip_packet: &[u8]) -> Result<Vec<u8>> {
        let counter = self.send_counter.fetch_add(1, Ordering::Relaxed);
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        let ct = self
            .send_cipher
            .encrypt(Nonce::from_slice(&nonce), ip_packet)
            .map_err(|_| NebulaError::Protocol("WG AEAD seal failed".into()))?;
        let mut out = Vec::with_capacity(16 + ct.len());
        out.push(WG_MSG_TRANSPORT);
        out.extend_from_slice(&self.reserved);
        out.extend_from_slice(&self.remote_index.to_le_bytes());
        out.extend_from_slice(&counter.to_le_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts and replay-checks a WireGuard Type-4 Transport Data frame.
    ///
    /// Mutates the replay window *only* after Poly1305 authentication succeeds so a
    /// spoofed packet with `counter = u64::MAX` cannot kill the tunnel.
    pub fn open_packet(&self, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() < 32 || frame[0] != WG_MSG_TRANSPORT {
            return Err(NebulaError::Protocol("invalid WG transport packet".into()));
        }
        let counter = u64::from_le_bytes(frame[8..16].try_into().unwrap());
        if !self.replay.lock().check(counter) {
            return Err(NebulaError::Auth("WG replayed transport packet".into()));
        }
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        let pt = self
            .recv_cipher
            .decrypt(Nonce::from_slice(&nonce), &frame[16..])
            .map_err(|_| NebulaError::Auth("WG AEAD open failed".into()))?;
        if !self.replay.lock().check_and_record(counter) {
            return Err(NebulaError::Auth("WG replayed transport packet".into()));
        }
        Ok(pt)
    }
}

/// Pending initiator Noise_IKpsk2 state awaiting Type-2 response.
pub struct InitiatorState {
    chaining_key: [u8; 32],
    hash: [u8; 32],
    eph_secret: StaticSecret,
    static_secret: StaticSecret,
    psk: [u8; 32],
    reserved: [u8; 3],
}

/// Builds a 148-byte WireGuard Type-1 `HandshakeInitiation` message.
pub fn create_handshake_initiation(
    static_priv: [u8; 32],
    peer_pub: [u8; 32],
    psk: [u8; 32],
    sender_index: u32,
    reserved: [u8; 3],
) -> Result<(Vec<u8>, InitiatorState)> {
    let static_secret = StaticSecret::from(static_priv);
    let static_pub = PublicKey::from(&static_secret);
    let peer_pk = PublicKey::from(peer_pub);

    let mut ck = blake2s_hash(WG_CONSTRUCTION);
    let mut h = ck;
    mix_hash(&mut h, WG_IDENTIFIER);
    mix_hash(&mut h, peer_pk.as_bytes());

    let mut eph_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_bytes);
    let eph_secret = StaticSecret::from(eph_bytes);
    let eph_pub = PublicKey::from(&eph_secret);

    mix_hash(&mut h, eph_pub.as_bytes());
    ck = hmac_b2s(&hmac_b2s(&ck, eph_pub.as_bytes()), &[0x01]);

    let es = eph_secret.diffie_hellman(&peer_pk);
    let (ck_next, k1) = kdf2(&ck, es.as_bytes());
    ck = ck_next;
    let enc_static = aead_seal(&k1, 0, static_pub.as_bytes(), &h)?;
    mix_hash(&mut h, &enc_static);

    let ss = static_secret.diffie_hellman(&peer_pk);
    let (ck_next, k2) = kdf2(&ck, ss.as_bytes());
    ck = ck_next;
    let ts = tai64n_now();
    let enc_ts = aead_seal(&k2, 0, &ts, &h)?;
    mix_hash(&mut h, &enc_ts);

    let mut msg = Vec::with_capacity(148);
    msg.push(WG_MSG_INITIATION);
    msg.extend_from_slice(&reserved);
    msg.extend_from_slice(&sender_index.to_le_bytes());
    msg.extend_from_slice(eph_pub.as_bytes());
    msg.extend_from_slice(&enc_static);
    msg.extend_from_slice(&enc_ts);

    let mac1 = blake2s_mac16(&mac1_key(&peer_pub), &msg);
    msg.extend_from_slice(&mac1);
    msg.extend_from_slice(&[0u8; 16]); // mac2

    Ok((
        msg,
        InitiatorState {
            chaining_key: ck,
            hash: h,
            eph_secret,
            static_secret,
            psk,
            reserved,
        },
    ))
}

/// Processes a 92-byte WireGuard Type-2 `HandshakeResponse` completing the session.
pub fn consume_handshake_response(state: InitiatorState, resp: &[u8]) -> Result<WireGuardSession> {
    if resp.len() != 92 || resp[0] != WG_MSG_RESPONSE {
        return Err(NebulaError::Auth("invalid WG handshake response".into()));
    }
    let remote_index = u32::from_le_bytes(resp[4..8].try_into().unwrap());
    let resp_eph_bytes: [u8; 32] = resp[12..44].try_into().unwrap();
    let resp_eph = PublicKey::from(resp_eph_bytes);
    let enc_empty = &resp[44..60];

    let mut ck = state.chaining_key;
    let mut h = state.hash;
    mix_hash(&mut h, &resp_eph_bytes);
    ck = hmac_b2s(&hmac_b2s(&ck, &resp_eph_bytes), &[0x01]);

    let ee = state.eph_secret.diffie_hellman(&resp_eph);
    ck = hmac_b2s(&hmac_b2s(&ck, ee.as_bytes()), &[0x01]);

    let se = state.static_secret.diffie_hellman(&resp_eph);
    ck = hmac_b2s(&hmac_b2s(&ck, se.as_bytes()), &[0x01]);

    let (ck_next, tau, k) = kdf3(&ck, &state.psk);
    ck = ck_next;
    mix_hash(&mut h, &tau);

    let empty = aead_open(&k, 0, enc_empty, &h)?;
    if !empty.is_empty() {
        return Err(NebulaError::Auth("WG response payload not empty".into()));
    }
    mix_hash(&mut h, enc_empty);

    let (send_key, recv_key) = kdf2(&ck, &[]);
    Ok(WireGuardSession::new(
        send_key,
        recv_key,
        remote_index,
        state.reserved,
    ))
}

/// Server-side helper accepting a Type-1 initiation and producing Type-2 response + session.
pub fn respond_handshake(
    server_priv: [u8; 32],
    psk: [u8; 32],
    server_index: u32,
    init: &[u8],
) -> Result<(Vec<u8>, WireGuardSession)> {
    if init.len() != 148 || init[0] != WG_MSG_INITIATION {
        return Err(NebulaError::Auth("invalid WG handshake initiation".into()));
    }
    let reserved: [u8; 3] = init[1..4].try_into().unwrap();
    let sender_index = u32::from_le_bytes(init[4..8].try_into().unwrap());
    let init_eph_bytes: [u8; 32] = init[8..40].try_into().unwrap();
    let enc_static = &init[40..88];
    let enc_ts = &init[88..116];

    let server_secret = StaticSecret::from(server_priv);
    let server_pub = PublicKey::from(&server_secret);
    let init_eph = PublicKey::from(init_eph_bytes);

    let mut ck = blake2s_hash(WG_CONSTRUCTION);
    let mut h = ck;
    mix_hash(&mut h, WG_IDENTIFIER);
    mix_hash(&mut h, server_pub.as_bytes());
    mix_hash(&mut h, &init_eph_bytes);
    ck = hmac_b2s(&hmac_b2s(&ck, &init_eph_bytes), &[0x01]);

    let es = server_secret.diffie_hellman(&init_eph);
    let (ck_next, k1) = kdf2(&ck, es.as_bytes());
    ck = ck_next;
    let init_static_bytes: [u8; 32] = aead_open(&k1, 0, enc_static, &h)?
        .try_into()
        .map_err(|_| NebulaError::Auth("bad WG static pubkey length".into()))?;
    mix_hash(&mut h, enc_static);
    let init_static = PublicKey::from(init_static_bytes);

    let ss = server_secret.diffie_hellman(&init_static);
    let (ck_next, k2) = kdf2(&ck, ss.as_bytes());
    ck = ck_next;
    let _ts = aead_open(&k2, 0, enc_ts, &h)?;
    mix_hash(&mut h, enc_ts);

    let mut srv_eph_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut srv_eph_bytes);
    let srv_eph_secret = StaticSecret::from(srv_eph_bytes);
    let srv_eph_pub = PublicKey::from(&srv_eph_secret);

    mix_hash(&mut h, srv_eph_pub.as_bytes());
    ck = hmac_b2s(&hmac_b2s(&ck, srv_eph_pub.as_bytes()), &[0x01]);

    let ee = srv_eph_secret.diffie_hellman(&init_eph);
    ck = hmac_b2s(&hmac_b2s(&ck, ee.as_bytes()), &[0x01]);

    let se = srv_eph_secret.diffie_hellman(&init_static);
    ck = hmac_b2s(&hmac_b2s(&ck, se.as_bytes()), &[0x01]);

    let (ck_next, tau, k) = kdf3(&ck, &psk);
    ck = ck_next;
    mix_hash(&mut h, &tau);

    let enc_empty = aead_seal(&k, 0, &[], &h)?;
    mix_hash(&mut h, &enc_empty);

    let mut resp = Vec::with_capacity(92);
    resp.push(WG_MSG_RESPONSE);
    resp.extend_from_slice(&reserved);
    resp.extend_from_slice(&server_index.to_le_bytes());
    resp.extend_from_slice(&sender_index.to_le_bytes());
    resp.extend_from_slice(srv_eph_pub.as_bytes());
    resp.extend_from_slice(&enc_empty);
    let mac1 = blake2s_mac16(&mac1_key(&init_static_bytes), &resp);
    resp.extend_from_slice(&mac1);
    resp.extend_from_slice(&[0u8; 16]);

    // Responder receives on first key, sends on second key.
    let (recv_key, send_key) = kdf2(&ck, &[]);
    Ok((
        resp,
        WireGuardSession::new(send_key, recv_key, sender_index, reserved),
    ))
}

/// Pure-Rust userspace `smoltcp` virtual IP device (`Medium::Ip`).
pub struct VirtualIpDevice {
    mtu: usize,
    pub rx_queue: VecDeque<Vec<u8>>,
    pub tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    /// Creates a new virtual IP device.
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

pub struct VirtRxToken(Vec<u8>);

impl RxToken for VirtRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct VirtTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VirtTxToken<'a> {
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

impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VirtRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VirtRxToken(pkt), VirtTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

type TcpPair = (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>);
type UdpPair = (
    mpsc::Sender<(IpEndpoint, Vec<u8>)>,
    mpsc::Receiver<(IpEndpoint, Vec<u8>)>,
);

enum StackCmd {
    OpenTcp {
        dst: IpEndpoint,
        ready: oneshot::Sender<Result<TcpPair>>,
    },
    OpenUdp {
        ready: oneshot::Sender<Result<UdpPair>>,
    },
}

struct WireGuardRuntime {
    cmd_tx: mpsc::Sender<StackCmd>,
}

/// Pure-Rust WireGuard outbound backed by Noise_IKpsk2 and userspace `smoltcp`.
pub struct WireGuardOutbound {
    tag: String,
    server: TargetAddr,
    private_key: [u8; 32],
    public_key: [u8; 32],
    preshared_key: [u8; 32],
    addresses: Vec<IpNet>,
    mtu: u16,
    reserved: [u8; 3],
    udp: bool,
    dialer: DirectDialer,
    runtime: tokio::sync::Mutex<Option<Arc<WireGuardRuntime>>>,
}

impl WireGuardOutbound {
    /// Creates a new WireGuard outbound parsing base64 keys.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        private_key_b64: &str,
        public_key_b64: &str,
        preshared_key_b64: Option<&str>,
        addresses: Vec<IpNet>,
        mtu: u16,
        reserved: [u8; 3],
        udp: bool,
        dialer: DirectDialer,
    ) -> Result<Self> {
        let private_key = decode_key32(private_key_b64, "private_key")?;
        let public_key = decode_key32(public_key_b64, "public_key")?;
        let preshared_key = match preshared_key_b64 {
            Some(s) if !s.trim().is_empty() => decode_key32(s, "preshared_key")?,
            _ => [0u8; 32],
        };
        Ok(Self {
            tag: tag.into(),
            server,
            private_key,
            public_key,
            preshared_key,
            addresses,
            mtu,
            reserved,
            udp,
            dialer,
            runtime: tokio::sync::Mutex::new(None),
        })
    }

    async fn ensure_runtime(&self) -> Result<Arc<WireGuardRuntime>> {
        let mut guard = self.runtime.lock().await;
        if let Some(rt) = guard.as_ref()
            && !rt.cmd_tx.is_closed()
        {
            return Ok(Arc::clone(rt));
        }

        let peer_addr = self
            .dialer
            .resolve_target(&self.server)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| NebulaError::Dns(format!("no address for {}", self.server)))?;
        let std_sock = self.dialer.bind_std_udp_for(peer_addr)?;
        let sock = Arc::new(UdpSocket::from_std(std_sock)?);
        sock.connect(peer_addr).await?;

        let (init_msg, init_state) = create_handshake_initiation(
            self.private_key,
            self.public_key,
            self.preshared_key,
            rand::random::<u32>(),
            self.reserved,
        )?;
        sock.send(&init_msg).await?;

        let mut resp_buf = [0u8; 128];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let n = loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(NebulaError::Timeout("WireGuard handshake timed out".into()));
            }
            let step = (deadline - now).min(Duration::from_millis(500));
            match tokio::time::timeout(step, sock.recv(&mut resp_buf)).await {
                Ok(res) => break res?,
                Err(_) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(NebulaError::Timeout("WireGuard handshake timed out".into()));
                    }
                    let _ = sock.send(&init_msg).await;
                }
            }
        };
        let session = Arc::new(consume_handshake_response(init_state, &resp_buf[..n])?);

        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let addrs = if self.addresses.is_empty() {
            vec!["10.0.0.2/24".parse().unwrap()]
        } else {
            self.addresses.clone()
        };
        let mtu = self.mtu as usize;
        tokio::spawn(run_smoltcp_pump(sock, session, addrs, mtu, cmd_rx));

        let rt = Arc::new(WireGuardRuntime { cmd_tx });
        *guard = Some(Arc::clone(&rt));
        Ok(rt)
    }
}

#[async_trait]
impl Outbound for WireGuardOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "wireguard"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, _meta: &SessionMetadata) -> Result<ProxyStream> {
        let rt = self.ensure_runtime().await?;
        let ip = match dst.as_ip() {
            Some(ip) => ip,
            None => {
                let dom = dst
                    .as_domain()
                    .ok_or_else(|| NebulaError::Protocol("missing target host".into()))?;
                tokio::net::lookup_host((dom, dst.port))
                    .await?
                    .next()
                    .ok_or_else(|| NebulaError::Dns(format!("no IP for {dom}")))?
                    .ip()
            }
        };
        let (tx, rx) = oneshot::channel();
        rt.cmd_tx
            .send(StackCmd::OpenTcp {
                dst: IpEndpoint::new(IpAddress::from(ip), dst.port),
                ready: tx,
            })
            .await
            .map_err(|_| NebulaError::Closed("WireGuard stack stopped".into()))?;
        let (to_stack, from_stack) = rx
            .await
            .map_err(|_| NebulaError::Closed("WireGuard dial dropped".into()))??;
        Ok(Box::new(ChannelStream {
            tx: to_stack,
            rx: from_stack,
            read_buf: BytesMut::new(),
            reserve_fut: std::sync::Mutex::new(None),
        }))
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on WireGuard outbound".into(),
            ));
        }
        let rt = self.ensure_runtime().await?;
        let (tx, rx) = oneshot::channel();
        rt.cmd_tx
            .send(StackCmd::OpenUdp { ready: tx })
            .await
            .map_err(|_| NebulaError::Closed("WireGuard stack stopped".into()))?;
        let (to_stack, from_stack) = rx
            .await
            .map_err(|_| NebulaError::Closed("WireGuard UDP open dropped".into()))??;
        Ok(Box::new(WgUdpPacketConn {
            tx: to_stack,
            rx: tokio::sync::Mutex::new(from_stack),
        }))
    }
}

struct TcpBridge {
    handle: smoltcp::iface::SocketHandle,
    from_app: mpsc::Receiver<Vec<u8>>,
    to_app: Option<mpsc::Sender<Vec<u8>>>,
    pending_tx: VecDeque<u8>,
}

struct UdpBridge {
    handle: smoltcp::iface::SocketHandle,
    from_app: mpsc::Receiver<(IpEndpoint, Vec<u8>)>,
    to_app: mpsc::Sender<(IpEndpoint, Vec<u8>)>,
}

async fn run_smoltcp_pump(
    sock: Arc<UdpSocket>,
    session: Arc<WireGuardSession>,
    addrs: Vec<IpNet>,
    mtu: usize,
    mut cmd_rx: mpsc::Receiver<StackCmd>,
) {
    let mut device = VirtualIpDevice::new(mtu);
    let mut iface = Interface::new(
        IfaceConfig::new(HardwareAddress::Ip),
        &mut device,
        SmolInstant::now(),
    );
    iface.update_ip_addrs(|ip_addrs| {
        for net in &addrs {
            let cidr = match net {
                IpNet::V4(v4) => IpCidr::new(IpAddress::from(v4.addr()), v4.prefix_len()),
                IpNet::V6(v6) => IpCidr::new(IpAddress::from(v6.addr()), v6.prefix_len()),
            };
            let _ = ip_addrs.push(cidr);
        }
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Addr::new(0, 0, 0, 1));
    if addrs.iter().any(|n| matches!(n, IpNet::V6(_))) {
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1));
    }

    const MAX_PENDING_TX_PER_SOCKET: usize = 128 * 1024;
    const MAX_ACTIVE_SOCKETS: usize = 512;
    const MAX_DEV_QUEUE: usize = 2048;

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_bridges: Vec<TcpBridge> = Vec::new();
    let mut udp_bridges: Vec<UdpBridge> = Vec::new();
    let mut next_ephemeral: u16 = 40_000;
    let mut udp_buf = vec![0u8; 65535];
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = tick.tick() => {}
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    StackCmd::OpenTcp { dst, ready } => {
                        if tcp_bridges.len() + udp_bridges.len() >= MAX_ACTIVE_SOCKETS {
                            let _ = ready.send(Err(NebulaError::Protocol("WireGuard socket limit reached".into())));
                            continue;
                        }
                        let rx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 65535]);
                        let tx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 65535]);
                        let mut tcp = smol_tcp::Socket::new(rx_buf, tx_buf);
                        tcp.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
                        tcp.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                        let local_port = next_ephemeral;
                        next_ephemeral = next_ephemeral.wrapping_add(1).max(40_000);
                        if let Err(e) = tcp.connect(iface.context(), dst, local_port) {
                            let _ = ready.send(Err(NebulaError::Protocol(format!("smoltcp connect: {e:?}"))));
                            continue;
                        }
                        let handle = sockets.add(tcp);
                        let (app_tx, from_app) = mpsc::channel(64);
                        let (to_app, app_rx) = mpsc::channel(64);
                        tcp_bridges.push(TcpBridge {
                            handle,
                            from_app,
                            to_app: Some(to_app),
                            pending_tx: VecDeque::new(),
                        });
                        let _ = ready.send(Ok((app_tx, app_rx)));
                    }
                    StackCmd::OpenUdp { ready } => {
                        if tcp_bridges.len() + udp_bridges.len() >= MAX_ACTIVE_SOCKETS {
                            let _ = ready.send(Err(NebulaError::Protocol("WireGuard socket limit reached".into())));
                            continue;
                        }
                        let rx_buf = smol_udp::PacketBuffer::new(vec![smol_udp::PacketMetadata::EMPTY; 32], vec![0u8; 65535]);
                        let tx_buf = smol_udp::PacketBuffer::new(vec![smol_udp::PacketMetadata::EMPTY; 32], vec![0u8; 65535]);
                        let mut udp = smol_udp::Socket::new(rx_buf, tx_buf);
                        let local_port = next_ephemeral;
                        next_ephemeral = next_ephemeral.wrapping_add(1).max(40_000);
                        let _ = udp.bind(local_port);
                        let handle = sockets.add(udp);
                        let (app_tx, from_app) = mpsc::channel(64);
                        let (to_app, app_rx) = mpsc::channel(64);
                        udp_bridges.push(UdpBridge {
                            handle,
                            from_app,
                            to_app,
                        });
                        let _ = ready.send(Ok((app_tx, app_rx)));
                    }
                }
            }
            res = sock.recv(&mut udp_buf) => {
                if let Ok(n) = res
                    && device.rx_queue.len() < MAX_DEV_QUEUE
                    && let Ok(ip_pkt) = session.open_packet(&udp_buf[..n])
                {
                    device.rx_queue.push_back(ip_pkt);
                }
            }
        }

        // Pump application -> smoltcp (bounded pending_tx + zero-copy as_slices)
        for tb in &mut tcp_bridges {
            while tb.pending_tx.len() < MAX_PENDING_TX_PER_SOCKET {
                match tb.from_app.try_recv() {
                    Ok(chunk) => tb.pending_tx.extend(chunk),
                    Err(_) => break,
                }
            }
            let sock_tcp = sockets.get_mut::<smol_tcp::Socket>(tb.handle);
            while sock_tcp.can_send() && !tb.pending_tx.is_empty() {
                let (front, _) = tb.pending_tx.as_slices();
                match sock_tcp.send_slice(front) {
                    Ok(0) | Err(_) => break,
                    Ok(sent) => {
                        tb.pending_tx.drain(..sent);
                    }
                }
            }
        }
        for ub in &mut udp_bridges {
            let sock_udp = sockets.get_mut::<smol_udp::Socket>(ub.handle);
            while let Ok((dst, data)) = ub.from_app.try_recv() {
                let _ = sock_udp.send_slice(&data, dst);
            }
        }

        // Poll smoltcp state machine
        let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);

        // Drain smoltcp -> application without ever dropping TCP bytes.
        for tb in &mut tcp_bridges {
            let sock_tcp = sockets.get_mut::<smol_tcp::Socket>(tb.handle);
            if let Some(ref tx) = tb.to_app {
                while sock_tcp.can_recv() {
                    let Ok(permit) = tx.try_reserve() else {
                        break;
                    };
                    let mut tmp = vec![0u8; 8192];
                    match sock_tcp.recv_slice(&mut tmp) {
                        Ok(n) if n > 0 => {
                            tmp.truncate(n);
                            permit.send(tmp);
                        }
                        _ => break,
                    }
                }
            }
            if !sock_tcp.may_recv() && !sock_tcp.can_recv() {
                tb.to_app = None;
            }
        }
        for ub in &mut udp_bridges {
            let sock_udp = sockets.get_mut::<smol_udp::Socket>(ub.handle);
            while let Ok((data, meta)) = sock_udp.recv() {
                let _ = ub.to_app.try_send((meta.endpoint, data.to_vec()));
            }
        }

        // Encrypt & transmit outbound IP packets over WireGuard UDP
        while let Some(ip_pkt) = device.tx_queue.pop_front() {
            if let Ok(wg_frame) = session.seal_packet(&ip_pkt) {
                let _ = sock.send(&wg_frame).await;
            }
        }

        // Reap closed TCP & UDP sockets to prevent SocketSet and bridge leaks.
        tcp_bridges.retain(|tb| {
            let rx_gone = tb.to_app.as_ref().is_none_or(mpsc::Sender::is_closed);
            let app_dropped = rx_gone && tb.from_app.is_closed();
            let sock_tcp = sockets.get_mut::<smol_tcp::Socket>(tb.handle);
            let done = sock_tcp.state() == smol_tcp::State::Closed;
            if app_dropped && !done {
                sock_tcp.abort();
                sockets.remove(tb.handle);
                return false;
            }
            if app_dropped && done {
                sockets.remove(tb.handle);
                false
            } else {
                true
            }
        });
        udp_bridges.retain(|ub| {
            if ub.to_app.is_closed() && ub.from_app.is_closed() {
                sockets.remove(ub.handle);
                false
            } else {
                true
            }
        });
    }
}

type WgPermitFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = std::result::Result<
                    mpsc::OwnedPermit<Vec<u8>>,
                    mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

struct ChannelStream {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    read_buf: BytesMut,
    reserve_fut: std::sync::Mutex<Option<WgPermitFuture>>,
}

impl AsyncRead for ChannelStream {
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

impl AsyncWrite for ChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.tx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WireGuard stream closed",
            )));
        }
        let len = buf.len();
        if let Ok(permit) = this.tx.clone().try_reserve_owned() {
            permit.send(buf.to_vec());
            return Poll::Ready(Ok(len));
        }
        let mut guard = this.reserve_fut.lock().unwrap_or_else(|e| e.into_inner());
        let tx_clone = this.tx.clone();
        let fut = guard.get_or_insert_with(|| Box::pin(tx_clone.reserve_owned()));
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                *guard = None;
                permit.send(buf.to_vec());
                Poll::Ready(Ok(len))
            }
            Poll::Ready(Err(_)) => {
                *guard = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "WireGuard stream closed",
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

struct WgUdpPacketConn {
    tx: mpsc::Sender<(IpEndpoint, Vec<u8>)>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(IpEndpoint, Vec<u8>)>>,
}

#[async_trait]
impl PacketConn for WgUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let (ep, data) = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| NebulaError::Closed("WireGuard UDP closed".into()))?;
        let ip: IpAddr = ep.addr.into();
        let src = TargetAddr::from_socket_addr(SocketAddr::new(ip, ep.port));
        Ok(Packet {
            src: Some(src.clone()),
            dst: src,
            payload: Bytes::from(data),
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let ip = packet
            .dst
            .as_ip()
            .ok_or_else(|| NebulaError::Unsupported("WireGuard UDP requires IP target".into()))?;
        let ep = IpEndpoint::new(IpAddress::from(ip), packet.dst.port);
        self.tx
            .send((ep, packet.payload.to_vec()))
            .await
            .map_err(|_| NebulaError::Closed("WireGuard UDP stack stopped".into()))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

fn decode_key32(b64: &str, name: &str) -> Result<[u8; 32]> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| NebulaError::Config(format!("invalid WireGuard base64 {name}: {e}")))?;
    raw.try_into()
        .map_err(|_| NebulaError::Config(format!("WireGuard {name} must decode to 32 bytes")))
}

#[cfg(test)]
mod tests {
    use nebula_core::Network;

    use super::*;

    #[test]
    fn replay_window_blocks_duplicates_and_old_packets() {
        let mut w = ReplayWindow::default();
        assert!(w.check_and_record(100));
        assert!(!w.check_and_record(100));
        assert!(w.check_and_record(99));
        assert!(!w.check_and_record(99));
        assert!(!w.check_and_record(10)); // too old (> 64 behind)
        assert!(w.check_and_record(200));
        assert!(!w.check_and_record(100));
    }

    #[tokio::test]
    async fn wireguard_noise_ikpsk2_and_smoltcp_udp_tcp_loopback() {
        let cli_priv = [1u8; 32];
        let cli_pub = PublicKey::from(&StaticSecret::from(cli_priv));
        let srv_priv = [2u8; 32];
        let srv_pub = PublicKey::from(&StaticSecret::from(srv_priv));
        let psk = [3u8; 32];
        let reserved = [0x11, 0x22, 0x33];

        // 1. Handshake + transport roundtrip with reserved bytes & PSK
        let (init, istate) =
            create_handshake_initiation(cli_priv, srv_pub.to_bytes(), psk, 42, reserved).unwrap();
        assert_eq!(&init[1..4], &reserved);
        let (resp, srv_sess) = respond_handshake(srv_priv, psk, 99, &init).unwrap();
        assert_eq!(&resp[1..4], &reserved);
        let cli_sess = consume_handshake_response(istate, &resp).unwrap();

        let sealed = cli_sess.seal_packet(b"ip-packet-payload").unwrap();
        assert_eq!(&sealed[1..4], &reserved);
        assert_eq!(srv_sess.open_packet(&sealed).unwrap(), b"ip-packet-payload");
        assert!(
            srv_sess.open_packet(&sealed).is_err(),
            "replay must be rejected"
        );

        // 2. Full userspace smoltcp UDP echo over live encrypted WireGuard loopback socket
        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let peer_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let (n, peer) = srv_sock.recv_from(&mut buf).await.unwrap();
            let (resp, sess) = respond_handshake(srv_priv, psk, 77, &buf[..n]).unwrap();
            srv_sock.send_to(&resp, peer).await.unwrap();

            // Run responder smoltcp stack echoing UDP port 9999
            let mut dev = VirtualIpDevice::new(1420);
            let mut iface = Interface::new(
                IfaceConfig::new(HardwareAddress::Ip),
                &mut dev,
                SmolInstant::now(),
            );
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24));
            });
            let mut socks = SocketSet::new(vec![]);
            let mut udp = smol_udp::Socket::new(
                smol_udp::PacketBuffer::new(
                    vec![smol_udp::PacketMetadata::EMPTY; 8],
                    vec![0u8; 4096],
                ),
                smol_udp::PacketBuffer::new(
                    vec![smol_udp::PacketMetadata::EMPTY; 8],
                    vec![0u8; 4096],
                ),
            );
            udp.bind(9999).unwrap();
            let uhandle = socks.add(udp);
            let mut tick = tokio::time::interval(Duration::from_millis(5));
            for _ in 0..400 {
                tokio::select! {
                    _ = tick.tick() => {}
                    r = srv_sock.recv_from(&mut buf) => {
                        if let Ok((m, _)) = r && let Ok(ip) = sess.open_packet(&buf[..m]) {
                            dev.rx_queue.push_back(ip);
                        }
                    }
                }
                let _ = iface.poll(SmolInstant::now(), &mut dev, &mut socks);
                let s = socks.get_mut::<smol_udp::Socket>(uhandle);
                if let Ok((data, meta)) = s.recv() {
                    let payload = data.to_vec();
                    let _ = s.send_slice(&payload, meta.endpoint);
                }
                let _ = iface.poll(SmolInstant::now(), &mut dev, &mut socks);
                while let Some(ip_out) = dev.tx_queue.pop_front() {
                    if let Ok(fr) = sess.seal_packet(&ip_out) {
                        let _ = srv_sock.send_to(&fr, peer).await;
                    }
                }
            }
        });

        let ob = WireGuardOutbound::new(
            "wg",
            TargetAddr::from_socket_addr(srv_addr),
            &base64::engine::general_purpose::STANDARD.encode(cli_priv),
            &base64::engine::general_purpose::STANDARD.encode(srv_pub.to_bytes()),
            Some(&base64::engine::general_purpose::STANDARD.encode(psk)),
            vec!["10.0.0.2/24".parse().unwrap()],
            1420,
            reserved,
            true,
            DirectDialer::new(None, None, None, false, Duration::from_secs(3)),
        )
        .unwrap();
        let _ = cli_pub;
        let dst = TargetAddr::from_socket_addr("10.0.0.1:9999".parse().unwrap());
        let meta = SessionMetadata::new(
            "t",
            "t",
            Network::Udp,
            "127.0.0.1:40000".parse().unwrap(),
            dst.clone(),
        );
        let pc = ob.dial_udp(&dst, &meta).await.unwrap();
        pc.send_packet(Packet {
            src: None,
            dst,
            payload: Bytes::from_static(b"wg-smoltcp-udp"),
        })
        .await
        .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), pc.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got.payload[..], b"wg-smoltcp-udp");
        peer_task.abort();
    }

    #[test]
    fn replay_window_pre_auth_max_counter_does_not_kill_window() {
        let mut rw = ReplayWindow::default();
        assert!(rw.check(u64::MAX));
        // Spoofed packet failed AEAD so `record` is NOT called.
        assert!(rw.check(1));
        rw.record(1);
        assert!(!rw.check(1));
        assert!(rw.check(2));
    }
}
