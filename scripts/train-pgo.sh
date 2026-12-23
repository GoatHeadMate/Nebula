#!/usr/bin/env bash
set -euo pipefail

# Mixed PGO training workload for Nebula (Linux / WSL2).
# Uses distinct training inputs (rules, domains, payload sizes, ports) separate from
# the validation suite run by scripts/compare-builds.py.

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <bin-dir> <pgo-raw-dir>" >&2
  exit 1
fi

BIN_DIR="$1"
PGO_RAW_DIR="$2"
mkdir -p "$PGO_RAW_DIR"

export LLVM_PROFILE_FILE="${PGO_RAW_DIR}/nebula-%p-%m.profraw"

echo "[train-pgo] Training directory: $BIN_DIR"
echo "[train-pgo] Profile output:     $PGO_RAW_DIR"

# 1. Core runtime benchmarks (TCP relay, HTTP CONNECT, contention)
if [[ -x "$BIN_DIR/examples/perf_suite" ]]; then
  echo "[train-pgo] -> perf_suite"
  "$BIN_DIR/examples/perf_suite" >/dev/null
fi

# 2. Router + tracker + in-memory relay + DNS cache hits
if [[ -x "$BIN_DIR/examples/hot_paths" ]]; then
  echo "[train-pgo] -> hot_paths"
  "$BIN_DIR/examples/hot_paths" >/dev/null
fi

# 3. TUN userspace smoltcp TCP stack
if [[ -x "$BIN_DIR/examples/tun_bench" ]]; then
  echo "[train-pgo] -> tun_bench"
  "$BIN_DIR/examples/tun_bench" >/dev/null
fi

# 4. AEAD micro-benches + end-to-end SS (AES-256-GCM) & VMess (AES-128-GCM)
if [[ -x "$BIN_DIR/examples/crypto_bench" ]]; then
  echo "[train-pgo] -> crypto_bench (training size: 128 MiB)"
  CRYPTO_BENCH_MIB=128 "$BIN_DIR/examples/crypto_bench" >/dev/null
fi

# 5. Real `nebula` binary: CLI check/explain + live loopback HTTP CONNECT & SOCKS5 & API reload
if [[ -x "$BIN_DIR/nebula" ]]; then
  echo "[train-pgo] -> nebula CLI check/explain/live proxy training"
  TMP_CFG="$(mktemp /tmp/nebula-pgo-cfg.XXXXXX.toml)"
  trap 'rm -f "$TMP_CFG"' EXIT

  python3 - "$BIN_DIR/nebula" "$TMP_CFG" <<'PY'
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time

nebula_bin, cfg_path = sys.argv[1], sys.argv[2]

def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

mixed_port = free_port()
api_port = free_port()
echo_port = free_port()

# Distinct training rule set (different domain suffixes from validation benchmarks).
rules = [f'  "domain_suffix:train-{i}.internal -> direct",' for i in range(600)]
rules.append('  "ip_cidr:127.0.0.0/8 -> direct",')
rules.append('  "match_all -> direct",')
cfg = "\n".join([
    'rules = [',
    *rules,
    ']',
    '',
    '[kernel]',
    'mode = "rule"',
    'ipv6 = false',
    'find_process_mode = "off"',
    'default_outbound = "direct"',
    '',
    '[logging]',
    'level = "error"',
    '',
    '[api]',
    'enabled = true',
    f'listen = "127.0.0.1:{api_port}"',
    'secret = "pgo-train-secret"',
    '',
    '[sniffer]',
    'enabled = false',
    '',
    '[dns]',
    'enabled = false',
    '',
    '[[inbounds]]',
    'tag = "mixed-train"',
    'type = "mixed"',
    f'listen = "127.0.0.1:{mixed_port}"',
    '',
    '[[outbounds]]',
    'tag = "direct"',
    'type = "direct"',
    '',
])
with open(cfg_path, "w", encoding="utf-8") as f:
    f.write(cfg)

subprocess.run([nebula_bin, "check", "--config", cfg_path], check=True, stdout=subprocess.DEVNULL)
for dom in ["svc.train-5.internal:443", "api.train-420.internal:80", "other.example.net:443"]:
    subprocess.run(
        [nebula_bin, "explain", "--config", cfg_path, dom],
        check=True,
        stdout=subprocess.DEVNULL,
    )

# Start local TCP echo server in this process.
stop_evt = threading.Event()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", echo_port))
srv.listen(64)
srv.settimeout(0.2)

def echo_worker(conn):
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()

def accept_loop():
    while not stop_evt.is_set():
        try:
            c, _ = srv.accept()
            threading.Thread(target=echo_worker, args=(c,), daemon=True).start()
        except socket.timeout:
            continue
        except OSError:
            break

t_srv = threading.Thread(target=accept_loop, daemon=True)
t_srv.start()

proc = subprocess.Popen(
    [nebula_bin, "run", "--config", cfg_path],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    env=os.environ.copy(),
)
try:
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", mixed_port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.05)

    # HTTP CONNECT short connections + payload transfers
    payload = b"P" * 32768
    for _ in range(120):
        with socket.create_connection(("127.0.0.1", mixed_port), timeout=2.0) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode())
            resp = s.recv(1024)
            if b"200" not in resp:
                raise RuntimeError(f"bad CONNECT resp: {resp!r}")
            s.sendall(payload)
            got = 0
            while got < len(payload):
                chunk = s.recv(65536)
                if not chunk:
                    break
                got += len(chunk)

    # SOCKS5 connections
    for _ in range(60):
        with socket.create_connection(("127.0.0.1", mixed_port), timeout=2.0) as s:
            s.sendall(b"\x05\x01\x00")
            assert s.recv(2) == b"\x05\x00"
            ip_b = socket.inet_aton("127.0.0.1")
            s.sendall(b"\x05\x01\x00\x01" + ip_b + echo_port.to_bytes(2, "big"))
            rep = s.recv(10)
            assert rep[:2] == b"\x05\x00"
            s.sendall(b"socks-pgo-ping")
            assert s.recv(64) == b"socks-pgo-ping"

    # Trigger 10 hot reloads via controller API
    reload_body = json.dumps({"raw": cfg, "format": "toml"})
    for _ in range(10):
        conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=3.0)
        conn.request(
            "POST",
            "/v1/config/reload",
            body=reload_body,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer pgo-train-secret",
            },
        )
        r = conn.getresponse()
        body = r.read()
        if r.status != 200:
            raise RuntimeError(f"reload failed: HTTP {r.status} {body!r}")
        conn.close()
finally:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)
    stop_evt.set()
    srv.close()
PY
fi

RAW_COUNT="$(find "$PGO_RAW_DIR" -name '*.profraw' | wc -l)"
echo "[train-pgo] Collected $RAW_COUNT .profraw files in $PGO_RAW_DIR"
