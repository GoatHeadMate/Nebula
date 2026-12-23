#!/usr/bin/env python3
"""Side-by-side Windows/loopback benchmark comparing Nebula vs mihomo.

Requires the compiled `proto_bench_server` example (Release) and both executables.
Runs alternating Nebula / mihomo trials and reports medians honestly.
"""
import argparse
import ctypes as ct
import http.client
import json
import os
import secrets
import socket
import statistics as st
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

IP = "127.0.0.1"
SS_PASS = "bench-ss-password-2026"
VMESS_UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
DEFAULT_MIHOMO = r"C:\Program Files\Clash Verge\verge-mihomo.exe"
DEFAULT_NEBULA = "target/release/nebula.exe"
DEFAULT_SERVER = "target/release/examples/proto_bench_server.exe"


class ProcMem(ct.Structure):
    _fields_ = [
        ("cb", ct.c_uint32),
        ("faults", ct.c_uint32),
        ("peak_ws", ct.c_size_t),
        ("ws", ct.c_size_t),
        ("q1", ct.c_size_t),
        ("q2", ct.c_size_t),
        ("q3", ct.c_size_t),
        ("q4", ct.c_size_t),
        ("pagefile", ct.c_size_t),
        ("peak_pagefile", ct.c_size_t),
        ("private", ct.c_size_t),
    ]


def get_mem_mib(proc):
    m = ProcMem()
    m.cb = ct.sizeof(m)
    ok = ct.windll.psapi.GetProcessMemoryInfo(
        ct.c_void_p(int(proc._handle)), ct.byref(m), ct.sizeof(m)
    )
    assert ok, "GetProcessMemoryInfo failed"
    return round(m.ws / 1048576.0, 2), round(m.private / 1048576.0, 2)


def get_cpu_secs(proc):
    f = [ct.c_uint64() for _ in range(4)]
    ok = ct.windll.kernel32.GetProcessTimes(
        ct.c_void_p(int(proc._handle)), *[ct.byref(x) for x in f]
    )
    assert ok, "GetProcessTimes failed"
    return (f[2].value + f[3].value) / 1e7


def free_port(udp=False):
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind((IP, 0))
        return s.getsockname()[1]


def wait_port(port, proc, timeout_s=15.0):
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early with code {proc.returncode}")
        try:
            with socket.create_connection((IP, port), timeout=0.2):
                time.sleep(0.25)
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"timeout waiting for port {port}")


def start_bench_server(server_exe):
    p = subprocess.Popen(
        [str(server_exe)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    line = p.stdout.readline().strip()
    if not line:
        err = p.stderr.read()
        p.terminate()
        raise RuntimeError(f"proto_bench_server failed to start: {err}")
    addrs = json.loads(line)
    return p, addrs


def make_nebula_cfg(
    port,
    api_port,
    api_secret,
    dns_port,
    addrs,
    mode_tag="direct",
    rules_count=0,
    dns_enabled=False,
):
    ss_host, ss_port = addrs["ss"].split(":")
    vm_host, vm_port = addrs["vmess"].split(":")
    rules = [f"domain_suffix:never{i}.test -> reject" for i in range(rules_count)]
    rules.append(f"match_all -> {mode_tag}")
    dns_block = f"""
[dns]
enabled = {"true" if dns_enabled else "false"}
listen = "{IP}:{dns_port}"
enable_tcp = true
default_upstreams = ["mock"]
min_ttl = 600
max_ttl = 600
[dns.hosts]
"bench.test" = ["127.0.0.1"]
[[dns.upstreams]]
tag = "mock"
type = "tcp"
address = "{addrs['dns_tcp']}"
"""
    return (
        "rules = "
        + json.dumps(rules)
        + f"""
[kernel]
mode = "rule"
find_process_mode = "off"
ipv6 = false
max_connections = 0
[sniffer]
enabled = false
[api]
enabled = {"true" if api_port else "false"}
listen = "{IP}:{api_port or 0}"
secret = "{api_secret}"
[[inbounds]]
type = "mixed"
tag = "local"
listen = "{IP}:{port}"
udp = true
[[outbounds]]
type = "direct"
tag = "direct"
[[outbounds]]
type = "reject"
tag = "reject"
[[outbounds]]
type = "shadowsocks"
tag = "ss"
server = "{ss_host}"
port = {ss_port}
method = "aes-256-gcm"
password = "{SS_PASS}"
[[outbounds]]
type = "vmess"
tag = "vmess"
server = "{vm_host}"
port = {vm_port}
uuid = "{VMESS_UUID}"
cipher = "aes-128-gcm"
"""
        + dns_block
    )


def make_mihomo_cfg(
    port,
    api_port,
    api_secret,
    dns_port,
    addrs,
    mode_tag="DIRECT",
    rules_count=0,
    dns_enabled=False,
):
    ss_host, ss_port = addrs["ss"].split(":")
    vm_host, vm_port = addrs["vmess"].split(":")
    rule_lines = "".join(
        f"  - DOMAIN-SUFFIX,never{i}.test,REJECT\n" for i in range(rules_count)
    )
    rule_lines += f"  - MATCH,{mode_tag}\n"
    api_block = (
        f'external-controller: "{IP}:{api_port}"\nsecret: "{api_secret}"\n'
        if api_port
        else ""
    )
    dns_block = (
        f"""dns:
  enable: true
  listen: {IP}:{dns_port}
  ipv6: false
  use-hosts: true
  nameserver:
    - tcp://{addrs['dns_tcp']}
"""
        if dns_enabled
        else "dns:\n  enable: false\n  use-hosts: true\n"
    )
    return f"""mixed-port: {port}
allow-lan: false
bind-address: {IP}
log-level: silent
mode: rule
ipv6: false
find-process-mode: off
hosts:
  bench.test: 127.0.0.1
{api_block}sniffer:
  enable: false
{dns_block}proxies:
  - name: ss
    type: ss
    server: {ss_host}
    port: {ss_port}
    cipher: aes-256-gcm
    password: "{SS_PASS}"
  - name: vmess
    type: vmess
    server: {vm_host}
    port: {vm_port}
    uuid: {VMESS_UUID}
    alterId: 0
    cipher: aes-128-gcm
    global-padding: false
    authenticated-length: false
rules:
{rule_lines}"""


def launch_kernel(kind, exe, td, cfg_text, port):
    env = dict(os.environ, RUST_LOG="off")
    if kind == "Nebula":
        cfg_path = Path(td) / "bench.toml"
        cfg_path.write_text(cfg_text, encoding="utf-8")
        cmd = [str(exe), "run", "-c", str(cfg_path)]
    else:
        cfg_path = Path(td) / "config.yaml"
        cfg_path.write_text(cfg_text, encoding="utf-8")
        cmd = [str(exe), "-d", td, "-f", str(cfg_path)]
    log_path = Path(td) / f"{kind}.log"
    log_f = open(log_path, "w+b")
    p = subprocess.Popen(
        cmd,
        cwd=td,
        stdout=log_f,
        stderr=subprocess.STDOUT,
        env=env,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        wait_port(port, p)
    except Exception:
        log_f.seek(0)
        print(f"[{kind}] startup failed log:\n{log_f.read()[-1500:].decode('utf-8', 'replace')}")
        p.terminate()
        p.wait(5)
        log_f.close()
        raise
    return p, log_f, cfg_path


def http_connect(port, target):
    s = socket.create_connection((IP, port), timeout=10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        b = s.recv(1024)
        if not b:
            s.close()
            raise EOFError("CONNECT EOF")
        resp += b
    if not resp.startswith(b"HTTP/1.1 200"):
        s.close()
        raise AssertionError(f"bad CONNECT resp: {resp!r}")
    return s


def socks5_connect(port, target_host, target_port):
    s = socket.create_connection((IP, port), timeout=10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise AssertionError("SOCKS5 greeting failed")
    ip_bytes = socket.inet_aton(target_host)
    s.sendall(b"\x05\x01\x00\x01" + ip_bytes + struct.pack("!H", target_port))
    rep = b""
    while len(rep) < 10:
        b = s.recv(10 - len(rep))
        if not b:
            s.close()
            raise EOFError("SOCKS5 reply EOF")
        rep += b
    if rep[1] != 0:
        s.close()
        raise AssertionError(f"SOCKS5 connect error {rep[1]}")
    return s


def pct(samples, p):
    s = sorted(samples)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * p))))
    return round(s[idx], 1)


def bench_connect_latency(port, target, count=200):
    for _ in range(20):
        with http_connect(port, target) as s:
            s.sendall(b"P")
            assert s.recv(1) == b"P"
    samples = []
    for _ in range(count):
        t0 = time.perf_counter()
        with http_connect(port, target) as s:
            s.sendall(b"P")
            assert s.recv(1) == b"P"
        samples.append((time.perf_counter() - t0) * 1e6)
    return {
        "p50_us": pct(samples, 0.50),
        "p95_us": pct(samples, 0.95),
        "p99_us": pct(samples, 0.99),
    }


def bench_socks5_cps(port, target_host, target_port, count=300, workers=8):
    def one(_):
        with socks5_connect(port, target_host, target_port) as s:
            s.sendall(b"P")
            assert s.recv(1) == b"P"

    with ThreadPoolExecutor(workers) as pool:
        list(pool.map(one, range(16)))
        t0 = time.perf_counter()
        list(pool.map(one, range(count)))
        dt = time.perf_counter() - t0
    return round(count / dt, 1)


def bench_sustained_download(port, target, proc, streams, duration_s):
    timing = {"t0": 0.0, "c0": 0.0, "end": 0.0}

    def start_clock():
        timing["c0"] = get_cpu_secs(proc)
        timing["t0"] = time.perf_counter()
        timing["end"] = timing["t0"] + duration_s

    gate = threading.Barrier(streams, timeout=60, action=start_clock)
    totals = [0] * streams

    def worker(idx):
        buf = bytearray(256 * 1024)
        with http_connect(port, target) as s:
            s.settimeout(10.0)
            # Exclude TCP/CONNECT handshake time: clock starts once every stream is ready.
            gate.wait()
            s.sendall(b"F")
            n_total = 0
            while time.perf_counter() < timing["end"]:
                try:
                    n = s.recv_into(buf)
                except OSError:
                    if time.perf_counter() >= timing["end"]:
                        break
                    raise
                if not n:
                    if time.perf_counter() >= timing["end"]:
                        break
                    raise EOFError(f"stream {idx} closed early after {n_total} bytes")
                n_total += n
            totals[idx] = n_total

    with ThreadPoolExecutor(streams) as pool:
        jobs = [pool.submit(worker, i) for i in range(streams)]
        for j in jobs:
            j.result()
        dt = time.perf_counter() - timing["t0"]
        cpu_dt = get_cpu_secs(proc) - timing["c0"]
    gib = sum(totals) / (1024.0 ** 3)
    mib_s = (sum(totals) / 1048576.0) / max(dt, 1e-6)
    cpu_per_gib = cpu_dt / max(gib, 1e-6)
    return {"mib_s": round(mib_s, 1), "cpu_s_per_gib": round(cpu_per_gib, 3), "bytes": sum(totals)}


def bench_idle_conns(port, target, proc, n_conns=1000):
    ws0, priv0 = get_mem_mib(proc)
    socks = []
    try:
        for _ in range(n_conns):
            s = http_connect(port, target)
            s.sendall(b"I")
            socks.append(s)
        time.sleep(0.5)
        ws1, priv1 = get_mem_mib(proc)
        return {"base_ws_mib": ws0, "base_priv_mib": priv0, "ws_mib": ws1, "priv_mib": priv1}
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass


def bench_dns_cache(dns_port, count=2000):
    pkt = struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in ("cached", "bench", "test"):
        pkt += bytes([len(label)]) + label.encode()
    pkt += b"\x00\x00\x01\x00\x01"
    framed = struct.pack("!H", len(pkt)) + pkt

    def tcp_query(sock):
        sock.sendall(framed)
        hdr = b""
        while len(hdr) < 2:
            b = sock.recv(2 - len(hdr))
            if not b:
                raise EOFError("DNS TCP len EOF")
            hdr += b
        rlen = struct.unpack("!H", hdr)[0]
        resp = b""
        while len(resp) < rlen:
            b = sock.recv(rlen - len(resp))
            if not b:
                raise EOFError("DNS TCP body EOF")
            resp += b
        assert resp[:2] == b"\x12\x34"

    # Prime cache once
    with socket.create_connection((IP, dns_port), timeout=5.0) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        tcp_query(s)

    samples = []
    t_start = time.perf_counter()
    s = socket.create_connection((IP, dns_port), timeout=5.0)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        for _ in range(count):
            t0 = time.perf_counter()
            try:
                tcp_query(s)
            except (EOFError, ConnectionResetError, BrokenPipeError):
                s.close()
                s = socket.create_connection((IP, dns_port), timeout=5.0)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                tcp_query(s)
            samples.append((time.perf_counter() - t0) * 1e6)
    finally:
        s.close()
    dt = time.perf_counter() - t_start
    return {
        "qps": round(count / dt, 1),
        "p50_us": pct(samples, 0.50),
        "p95_us": pct(samples, 0.95),
    }


def bench_hot_reloads(kind, api_port, api_secret, cfg_path, cfg_text, proc, total=1000):
    checkpoints = [0, 100, 300, 500, total]
    samples = {"0": list(get_mem_mib(proc))}
    conn = http.client.HTTPConnection(IP, api_port, timeout=15)
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_secret}"}
    if kind == "Nebula":
        body = json.dumps({"raw": cfg_text, "format": "toml"}).encode()
        method, path = "POST", "/v1/config/reload"
    else:
        body = json.dumps({"path": str(cfg_path)}).encode()
        method, path = "PUT", "/configs?force=true"
    try:
        for i in range(1, total + 1):
            conn.request(method, path, body, headers=headers)
            r = conn.getresponse()
            r.read()
            if r.status not in (200, 204):
                raise AssertionError(f"{kind} reload {i} failed HTTP {r.status}")
            if i in checkpoints:
                samples[str(i)] = list(get_mem_mib(proc))
        time.sleep(1.0)
        samples["idle"] = list(get_mem_mib(proc))
    finally:
        conn.close()
    return samples


def run_trial(kind, exe, addrs, duration_s, quick, safe_mode=False):
    plain_host, plain_port_s = addrs["plain"].split(":")
    plain_port = int(plain_port_s)
    out = {}

    # 1. Core direct suite
    port = free_port()
    with tempfile.TemporaryDirectory() as td:
        cfg = (
            make_nebula_cfg(port, 0, "", 0, addrs, "direct")
            if kind == "Nebula"
            else make_mihomo_cfg(port, 0, "", 0, addrs, "DIRECT")
        )
        p, log_f, _ = launch_kernel(kind, exe, td, cfg, port)
        try:
            out["connect_lat"] = bench_connect_latency(
                port, addrs["plain"], 60 if (quick or safe_mode) else 300
            )
            out["socks5_cps"] = bench_socks5_cps(
                port, plain_host, plain_port, 60 if (quick or safe_mode) else 400
            )
            out["dl_1"] = bench_sustained_download(port, addrs["plain"], p, 1, duration_s)
            if safe_mode:
                out["dl_4"] = bench_sustained_download(port, addrs["plain"], p, 4, duration_s)
                idle_n = 100
            else:
                out["dl_16"] = bench_sustained_download(
                    port, addrs["plain"], p, 4 if quick else 16, duration_s
                )
                out["dl_128"] = bench_sustained_download(
                    port, addrs["plain"], p, 8 if quick else 128, duration_s
                )
                idle_n = 100 if quick else 1000
            idle_res = bench_idle_conns(port, addrs["plain"], p, idle_n)
            out["idle_conns"] = {"count": idle_n, **idle_res}
        finally:
            p.terminate()
            p.wait(5)
            log_f.close()

    # 2. DNS cache hit QPS/latency (DNS over TCP)
    port = free_port()
    dns_port = free_port(udp=False)
    with tempfile.TemporaryDirectory() as td:
        cfg = (
            make_nebula_cfg(port, 0, "", dns_port, addrs, "direct", dns_enabled=True)
            if kind == "Nebula"
            else make_mihomo_cfg(port, 0, "", dns_port, addrs, "DIRECT", dns_enabled=True)
        )
        p, log_f, _ = launch_kernel(kind, exe, td, cfg, port)
        try:
            out["dns_cache"] = bench_dns_cache(dns_port, 500 if quick else 3000)
        finally:
            p.terminate()
            p.wait(5)
            log_f.close()

    # 3. 100k routing rules lookup latency & memory (domain target exercises DOMAIN-SUFFIX!)
    rules_n = 10_000 if quick else 100_000
    port = free_port()
    with tempfile.TemporaryDirectory() as td:
        cfg = (
            make_nebula_cfg(port, 0, "", 0, addrs, "direct", rules_count=rules_n)
            if kind == "Nebula"
            else make_mihomo_cfg(port, 0, "", 0, addrs, "DIRECT", rules_count=rules_n)
        )
        p, log_f, _ = launch_kernel(kind, exe, td, cfg, port)
        try:
            ws, priv = get_mem_mib(p)
            domain_target = f"bench.test:{plain_port}"
            lat = bench_connect_latency(port, domain_target, 60 if quick else 200)
            out["rules_100k"] = {
                "rules": rules_n,
                "target": domain_target,
                "ws_mib": ws,
                "priv_mib": priv,
                **lat,
            }
        finally:
            p.terminate()
            p.wait(5)
            log_f.close()

    # 4. Shadowsocks AES-256-GCM sustained download
    port = free_port()
    with tempfile.TemporaryDirectory() as td:
        cfg = (
            make_nebula_cfg(port, 0, "", 0, addrs, "ss")
            if kind == "Nebula"
            else make_mihomo_cfg(port, 0, "", 0, addrs, "ss")
        )
        p, log_f, _ = launch_kernel(kind, exe, td, cfg, port)
        try:
            out["ss_aes256"] = bench_sustained_download(port, addrs["plain"], p, 1, duration_s)
        finally:
            p.terminate()
            p.wait(5)
            log_f.close()

    # 5. VMess AEAD AES-128-GCM sustained download
    port = free_port()
    with tempfile.TemporaryDirectory() as td:
        cfg = (
            make_nebula_cfg(port, 0, "", 0, addrs, "vmess")
            if kind == "Nebula"
            else make_mihomo_cfg(port, 0, "", 0, addrs, "vmess")
        )
        p, log_f, _ = launch_kernel(kind, exe, td, cfg, port)
        try:
            out["vmess_aes128"] = bench_sustained_download(port, addrs["plain"], p, 1, duration_s)
        finally:
            p.terminate()
            p.wait(5)
            log_f.close()

    return out


def run_reloads_only(kind, exe, addrs, total):
    port = free_port()
    api_port = free_port()
    secret = secrets.token_hex(12)
    with tempfile.TemporaryDirectory() as td:
        cfg = (
            make_nebula_cfg(port, api_port, secret, 0, addrs, "direct")
            if kind == "Nebula"
            else make_mihomo_cfg(port, api_port, secret, 0, addrs, "DIRECT")
        )
        p, log_f, cfg_path = launch_kernel(kind, exe, td, cfg, port)
        try:
            return bench_hot_reloads(kind, api_port, secret, cfg_path, cfg, p, total=total)
        finally:
            p.terminate()
            p.wait(5)
            log_f.close()


def med(values):
    return round(st.median(values), 3)


def summarize(trials):
    def agg(key, field):
        return med([t[key][field] for t in trials])

    out = {
        "connect_lat": {
            f: agg("connect_lat", f) for f in ("p50_us", "p95_us", "p99_us")
        },
        "socks5_cps": med([t["socks5_cps"] for t in trials]),
        "dl_1": {f: agg("dl_1", f) for f in ("mib_s", "cpu_s_per_gib")},
        "idle_conns": {
            f: agg("idle_conns", f) for f in ("count", "ws_mib", "priv_mib")
        },
        "dns_cache": {f: agg("dns_cache", f) for f in ("qps", "p50_us", "p95_us")},
        "rules_100k": {
            f: agg("rules_100k", f) for f in ("rules", "ws_mib", "priv_mib", "p50_us", "p95_us")
        },
        "ss_aes256": {f: agg("ss_aes256", f) for f in ("mib_s", "cpu_s_per_gib")},
        "vmess_aes128": {f: agg("vmess_aes128", f) for f in ("mib_s", "cpu_s_per_gib")},
    }
    for key in ("dl_4", "dl_16", "dl_128"):
        if all(key in t for t in trials):
            out[key] = {f: agg(key, f) for f in ("mib_s", "cpu_s_per_gib")}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nebula", default=DEFAULT_NEBULA)
    ap.add_argument("--mihomo", default=DEFAULT_MIHOMO)
    ap.add_argument("--server", default=DEFAULT_SERVER)
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--duration", type=float, default=3.0)
    ap.add_argument("--reloads", type=int, default=100)
    ap.add_argument("--retries", type=int, default=0)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument(
        "--allow-high-concurrency",
        action="store_true",
        help="Opt into 16/128-stream & 1000-conn stress tests (unsafe on Windows hosts with flaky WFP drivers).",
    )
    ap.add_argument("--output", default="benchmarks/results_round5.json")
    args = ap.parse_args()

    safe_mode = sys.platform == "win32" and not args.allow_high_concurrency
    if safe_mode:
        print(
            "[SAFETY] Windows detected without --allow-high-concurrency: "
            "capping downloads to <=4 streams and idle conns to 100 to protect host NETIO.SYS.",
            flush=True,
        )

    neb_exe = Path(args.nebula).resolve()
    mih_exe = Path(args.mihomo).resolve()
    srv_exe = Path(args.server).resolve()
    assert neb_exe.exists(), f"missing nebula: {neb_exe}"
    assert mih_exe.exists(), f"missing mihomo: {mih_exe}"
    assert srv_exe.exists(), f"missing server: {srv_exe}"

    if args.quick:
        args.runs = min(args.runs, 1)
        args.duration = min(args.duration, 1.5)
        args.reloads = min(args.reloads, 100)

    srv_p, addrs = start_bench_server(srv_exe)
    try:
        trials = {"Nebula": [], "mihomo": []}
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        for r in range(args.runs):
            order = ("Nebula", "mihomo") if r % 2 == 0 else ("mihomo", "Nebula")
            for kind in order:
                exe = neb_exe if kind == "Nebula" else mih_exe
                print(f"[run {r + 1}/{args.runs}] {kind} ...", flush=True)
                last_err = None
                for attempt in range(max(0, args.retries) + 1):
                    try:
                        res = run_trial(kind, exe, addrs, args.duration, args.quick, safe_mode=safe_mode)
                        trials[kind].append(res)
                        print(f"  {kind}: {json.dumps(res)}", flush=True)
                        last_err = None
                        break
                    except (
                        OSError,
                        EOFError,
                        AssertionError,
                        TimeoutError,
                        threading.BrokenBarrierError,
                    ) as e:
                        last_err = e
                        if attempt < args.retries:
                            print(f"  [retry {attempt + 1}] {kind} transient error: {e!r}", flush=True)
                            time.sleep(2.0)
                if last_err is not None:
                    raise last_err
                out_path.write_text(json.dumps({"partial": True, "raw": trials}, indent=2), encoding="utf-8")
                time.sleep(1.0)

        reloads = {}
        for kind, exe in (("Nebula", neb_exe), ("mihomo", mih_exe)):
            print(f"[reloads {args.reloads}] {kind} ...", flush=True)
            reloads[kind] = run_reloads_only(kind, exe, addrs, args.reloads)
            print(f"  {kind} reloads: {json.dumps(reloads[kind])}", flush=True)

        result = {
            "meta": {
                "runs": args.runs,
                "duration_s": args.duration,
                "reloads": args.reloads,
                "quick": args.quick,
                "nebula": str(neb_exe),
                "mihomo": str(mih_exe),
            },
            "median": {k: summarize(v) for k, v in trials.items()},
            "reloads": reloads,
            "raw": trials,
        }
        out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"Saved results to {out_path}")
        print(json.dumps(result["median"], indent=2))
    finally:
        srv_p.terminate()
        srv_p.wait(5)


if __name__ == "__main__":
    main()
