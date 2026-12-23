#!/usr/bin/env bash
set -euo pipefail

# Mixed PGO training workload for Nebula (Linux / WSL2).
# Uses distinct training inputs separate from the validation suite, isolates profraw
# files per stage, shuts down `nebula` gracefully via SIGINT (asserting exit code 0),
# and verifies non-empty profraw files exist for every stage.

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <bin-dir> <pgo-raw-dir>" >&2
  exit 1
fi

BIN_DIR="$1"
PGO_RAW_DIR="$2"
mkdir -p "$PGO_RAW_DIR"

require_non_empty_profraw() {
  local stage_dir="$1"
  local count=0
  local total_bytes=0
  while IFS= read -r -d '' f; do
    local sz
    sz="$(stat -c%s "$f")"
    if [[ "$sz" -gt 0 ]]; then
      count=$((count + 1))
      total_bytes=$((total_bytes + sz))
    fi
  done < <(find "$stage_dir" -name '*.profraw' -print0)
  if [[ "$count" -eq 0 || "$total_bytes" -eq 0 ]]; then
    echo "[train-pgo] ERROR: no non-empty .profraw generated in $stage_dir" >&2
    exit 1
  fi
  echo "[train-pgo]   -> captured $count non-empty profraw file(s), ${total_bytes} bytes"
}

run_stage() {
  local name="$1"
  shift
  local sdir="${PGO_RAW_DIR}/stage-${name}"
  rm -rf "$sdir"
  mkdir -p "$sdir"
  echo "[train-pgo] -> stage ${name}"
  LLVM_PROFILE_FILE="${sdir}/nebula-%p-%m.profraw" "$@"
  require_non_empty_profraw "$sdir"
}

# 1. Disjoint micro-benchmarks (router, tracker, relay, DNS cache, TUN, crypto)
if [[ -x "$BIN_DIR/examples/hot_paths" ]]; then
  run_stage "hot_paths" "$BIN_DIR/examples/hot_paths" --train >/dev/null
fi
if [[ -x "$BIN_DIR/examples/tun_bench" ]]; then
  run_stage "tun_bench" "$BIN_DIR/examples/tun_bench" --train >/dev/null
fi
if [[ -x "$BIN_DIR/examples/crypto_bench" ]]; then
  run_stage "crypto_bench" "$BIN_DIR/examples/crypto_bench" --train >/dev/null
fi

# 2. Real `nebula` binary: Mixed + HTTP + SOCKS5 + DNS + hot reload + CLI check/explain
if [[ -x "$BIN_DIR/nebula" ]]; then
  sdir="${PGO_RAW_DIR}/stage-nebula"
  rm -rf "$sdir"
  mkdir -p "$sdir"
  TMP_CFG="$(mktemp /tmp/nebula-pgo-cfg.XXXXXX.toml)"
  trap 'rm -f "$TMP_CFG"' EXIT

  echo "[train-pgo] -> stage nebula (live proxy + graceful SIGINT)"
  LLVM_PROFILE_FILE="${sdir}/nebula-%p-%m.profraw" python3 - "$BIN_DIR/nebula" "$TMP_CFG" <<'PY'
import http.client
import json
import os
import signal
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
http_port = free_port()
socks_port = free_port()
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
    '[[inbounds]]',
    'tag = "http-train"',
    'type = "http"',
    f'listen = "127.0.0.1:{http_port}"',
    '',
    '[[inbounds]]',
    'tag = "socks-train"',
    'type = "socks5"',
    f'listen = "127.0.0.1:{socks_port}"',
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

threading.Thread(target=accept_loop, daemon=True).start()

proc = subprocess.Popen(
    [nebula_bin, "run", "--config", cfg_path],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    env=os.environ.copy(),
)
exit_code = None
try:
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", mixed_port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.05)

    def run_http_connect(port, count, payload_size, pad_header=False):
        payload = b"P" * payload_size
        extra = ("X-Pad: " + ("a" * 900) + "\r\n") if pad_header else ""
        for _ in range(count):
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                hdr = f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n{extra}\r\n".encode()
                if pad_header:
                    s.sendall(hdr[:40])
                    time.sleep(0.001)
                    s.sendall(hdr[40:])
                else:
                    s.sendall(hdr)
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
                assert got == len(payload)

    def run_socks5_connect(port, count):
        ip_b = socket.inet_aton("127.0.0.1")
        for _ in range(count):
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.sendall(b"\x05\x01\x00")
                assert s.recv(2) == b"\x05\x00"
                s.sendall(b"\x05\x01\x00\x01" + ip_b + echo_port.to_bytes(2, "big"))
                rep = s.recv(10)
                assert rep[:2] == b"\x05\x00"
                s.sendall(b"socks-pgo-ping")
                assert s.recv(64) == b"socks-pgo-ping"

    # MixedInbound: normal + fragmented >512B HTTP CONNECT + SOCKS5 + bulk relay
    run_http_connect(mixed_port, 120, 65536, pad_header=False)
    run_http_connect(mixed_port, 20, 8192, pad_header=True)
    run_socks5_connect(mixed_port, 60)

    # Standalone HttpInbound & Socks5Inbound
    run_http_connect(http_port, 40, 16384, pad_header=True)
    run_socks5_connect(socks_port, 40)

    # Trigger 12 hot reloads via real POST /v1/config/reload endpoint
    reload_body = json.dumps({"raw": cfg, "format": "toml"})
    for _ in range(12):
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
    # Graceful SIGINT so LLVM writes complete .profraw files on exit.
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            exit_code = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            exit_code = proc.wait(timeout=3)
    else:
        exit_code = proc.returncode
    stop_evt.set()
    srv.close()

if exit_code != 0:
    raise RuntimeError(f"nebula did not exit cleanly on SIGINT: exit_code={exit_code}")
PY
  require_non_empty_profraw "$sdir"
fi

TOTAL_RAW="$(find "$PGO_RAW_DIR" -name '*.profraw' | wc -l)"
echo "[train-pgo] Total non-empty stages collected: $TOTAL_RAW .profraw files"
