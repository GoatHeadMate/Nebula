#!/usr/bin/env python3
"""
4-way build matrix comparison for Nebula on Linux / WSL2:
  A: System allocator + Release
  B: mimalloc + Release
  C: System allocator + Release + PGO (coverage-gated!)
  D: mimalloc + Release + PGO (coverage-gated!)

Uses explicit `--target <host>`, 1 discarded warmup per variant, 7 timed rounds in
deterministic randomized interleaved order, 5 RSS runs per variant, reports median /
max / CV%, and stores full raw samples + PGO coverage counts in report.json.
"""

import argparse
import http.client
import json
import os
import random
import re
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

VARIANTS = [
    ("A_system", "System + Release", False, False),
    ("B_mimalloc", "mimalloc + Release", True, False),
    ("C_system_pgo", "System + Release + PGO", False, True),
    ("D_mimalloc_pgo", "mimalloc + Release + PGO", True, True),
]

REQUIRED_COVERAGE_FNS = [
    "handle_tcp_native",
    "copy_bidirectional_tcp",
    "dial_tcp_native",
    "handle_socks5_tcp_with_buf",
    "handle_http_tcp_with_initial",
    "reload_config",
]


def run(cmd, env=None, capture=False, cwd=None):
    return subprocess.run(
        cmd,
        env=env,
        cwd=cwd,
        check=True,
        text=True,
        capture_output=capture,
    )


def detect_host_target() -> str:
    out = run(["rustc", "-vV"], capture=True).stdout
    for line in out.splitlines():
        if line.startswith("host:"):
            return line.split(":", 1)[1].strip()
    raise RuntimeError("Could not detect rustc host target")


def collect_pgo_coverage(out_dir: Path, tag: str) -> dict:
    profdata = out_dir / f"merged-{tag}.profdata"
    if not profdata.exists():
        return {}
    sysroot = Path(run(["rustc", "--print", "sysroot"], capture=True).stdout.strip())
    tool = next(sysroot.rglob("llvm-profdata"), None)
    if tool is None:
        return {}
    cov = {}
    for name in REQUIRED_COVERAGE_FNS:
        r = run([str(tool), "show", "--counts", f"--function={name}", str(profdata)], capture=True)
        vals = [int(n) for line in r.stdout.splitlines() if "Block counts:" in line for n in re.findall(r"\d+", line)]
        cov[name] = {
            "nonzero": sum(v > 0 for v in vals),
            "total": len(vals),
            "max": max(vals, default=0),
        }
    return cov


def build_variant(
    repo_root: Path,
    base_target: Path,
    matrix_dir: Path,
    host_target: str,
    key: str,
    use_mimalloc: bool,
    use_pgo: bool,
):
    out_dir = matrix_dir / key
    out_examples = out_dir / "examples"
    out_examples.mkdir(parents=True, exist_ok=True)
    if use_pgo:
        cmd = [
            "bash",
            str(repo_root / "scripts" / "build-pgo-linux.sh"),
            "--out-dir",
            str(out_dir),
            "--target-dir",
            str(base_target),
        ]
        if use_mimalloc:
            cmd.append("--mimalloc")
        run(cmd, cwd=repo_root)
        return

    tag = "mimalloc" if use_mimalloc else "system"
    target_dir = Path(f"{base_target}-plain-{tag}")
    feat_args = ["--features", "mimalloc"] if use_mimalloc else []
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    print(f"[matrix] Building {key} (target={host_target}) into {target_dir}...", flush=True)
    run(["cargo", "build", "--release", "--target", host_target, "-p", "nebula-cli", "--bin", "nebula", *feat_args], env=env, cwd=repo_root)
    run(["cargo", "build", "--release", "--target", host_target, "-p", "nebula-runtime", "--example", "perf_suite", "--example", "hot_paths", *feat_args], env=env, cwd=repo_root)
    run(["cargo", "build", "--release", "--target", host_target, "-p", "nebula-tun", "--example", "tun_bench", *feat_args], env=env, cwd=repo_root)
    run(["cargo", "build", "--release", "--target", host_target, "-p", "nebula-outbound", "--example", "crypto_bench", *feat_args], env=env, cwd=repo_root)

    rel = target_dir / host_target / "release"
    shutil.copy2(rel / "nebula", out_dir / "nebula")
    for ex in ["perf_suite", "hot_paths", "tun_bench", "crypto_bench"]:
        shutil.copy2(rel / "examples" / ex, out_examples / ex)


def parse_kv_metrics(output: str) -> dict:
    m = {}
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        for pat, k50, k95 in [
            (r"^connect_raw\.total_ttfb_us\s+p50=([\d.]+)\s+p95=([\d.]+)", "connect_p50_us", "connect_p95_us"),
            (r"^connect_tls_sniff\.ttfb_us\s+p50=([\d.]+)\s+p95=([\d.]+)", "sniff_p50_us", "sniff_p95_us"),
            (r"^connect_live_dns\.ttfb_us\s+p50=([\d.]+)\s+p95=([\d.]+)", "live_dns_p50_us", "live_dns_p95_us"),
        ]:
            hit = re.match(pat, line)
            if hit:
                m[k50] = float(hit.group(1))
                m[k95] = float(hit.group(2))
        for pat, key in [
            (r"^loopback_1conn_mib_s\s+([\d.]+)", "tcp_1s_mib_s"),
            (r"^loopback_4conn_mib_s\s+([\d.]+)", "tcp_4s_mib_s"),
            (r"^mem_relay_512m_mib_s\s+([\d.]+)", "mem_relay_mib_s"),
            (r"^contention_8t_track_ns_op\s+([\d.]+)", "track_8t_ns"),
            (r"^tracker ns/pair\s+([\d.]+)", "tracker_pair_ns"),
            (r"^rules=10000 api\.svc9999\.test:443 ns/session\s+([\d.]+)", "rules_10k_hit_ns"),
            (r"^dns_cache_hit qps\s+([\d.]+)", "dns_cache_hit_qps"),
            (r"^tun_smoltcp_1flow_4m_mib_s\s+([\d.]+)", "tun_1f_mib_s"),
            (r"^tun_smoltcp_4flow_8m_mib_s\s+([\d.]+)", "tun_4f_mib_s"),
            (r"^tun_sust_128k_0rtt_mib_s\s+([\d.]+)", "tun_128k_0rtt_mib_s"),
            (r"^ring_aes128_gcm_rt_mib_s\s+([\d.]+)", "ring_aes128_mib_s"),
            (r"^ring_aes256_gcm_rt_mib_s\s+([\d.]+)", "ring_aes256_mib_s"),
            (r"^inmem_ss_aes256_gcm_mib_s\s+([\d.]+)", "inmem_ss_mib_s"),
            (r"^inmem_vmess_aes128_gcm_mib_s\s+([\d.]+)", "inmem_vmess_mib_s"),
            (r"^loopback_ss_aes256_gcm_mib_s\s+([\d.]+)", "loopback_ss_mib_s"),
            (r"^loopback_vmess_aes128_gcm_mib_s\s+([\d.]+)", "loopback_vmess_mib_s"),
        ]:
            hit = re.match(pat, line)
            if hit:
                m[key] = float(hit.group(1))
        cpu_hit = re.search(
            r"^(loopback_1conn_mib_s|loopback_4conn_mib_s|inmem_ss_aes256_gcm_mib_s|inmem_vmess_aes128_gcm_mib_s|loopback_ss_aes256_gcm_mib_s|loopback_vmess_aes128_gcm_mib_s).*cpu_s_per_gib=([\d.]+)",
            line,
        )
        if cpu_hit:
            label = cpu_hit.group(1)
            if label == "loopback_1conn_mib_s":
                ckey = "tcp_1s_cpu_s_gib"
            elif label == "loopback_4conn_mib_s":
                ckey = "tcp_4s_cpu_s_gib"
            elif label.startswith("inmem_ss_"):
                ckey = "inmem_ss_cpu_s_gib"
            elif label.startswith("inmem_vmess_"):
                ckey = "inmem_vmess_cpu_s_gib"
            elif label.startswith("loopback_ss_"):
                ckey = "loopback_ss_cpu_s_gib"
            else:
                ckey = "loopback_vmess_cpu_s_gib"
            m[ckey] = float(cpu_hit.group(2))
    return m


def read_proc_rss_mib(pid: int):
    rss = hwm = 0.0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) / 1024.0
                elif line.startswith("VmHWM:"):
                    hwm = int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return rss, hwm


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def measure_nebula_rss(nebula_bin: Path, reloads: int = 50) -> dict:
    mixed_port = free_port()
    api_port = free_port()
    cfg_text = "\n".join([
        'rules = ["match_all -> direct"]',
        "",
        "[kernel]",
        'mode = "rule"',
        "ipv6 = false",
        'find_process_mode = "off"',
        'default_outbound = "direct"',
        "",
        "[logging]",
        'level = "error"',
        "",
        "[api]",
        "enabled = true",
        f'listen = "127.0.0.1:{api_port}"',
        'secret = "matrix-secret"',
        "",
        "[sniffer]",
        "enabled = false",
        "",
        "[dns]",
        "enabled = false",
        "",
        "[[inbounds]]",
        'tag = "mixed-in"',
        'type = "mixed"',
        f'listen = "127.0.0.1:{mixed_port}"',
        "",
        "[[outbounds]]",
        'tag = "direct"',
        'type = "direct"',
        "",
    ])
    with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False, encoding="utf-8") as tf:
        cfg_path = tf.name
        tf.write(cfg_text)

    proc = subprocess.Popen(
        [str(nebula_bin), "run", "--config", cfg_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", api_port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        time.sleep(0.2)
        idle_rss, idle_hwm = read_proc_rss_mib(proc.pid)

        reload_body = json.dumps({"raw": cfg_text, "format": "toml"})
        for _ in range(reloads):
            conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=3.0)
            conn.request(
                "POST",
                "/v1/config/reload",
                body=reload_body,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer matrix-secret",
                },
            )
            r = conn.getresponse()
            body = r.read()
            if r.status != 200:
                raise RuntimeError(f"reload failed: HTTP {r.status} {body!r}")
            conn.close()
        time.sleep(0.2)
        post_rss, peak_hwm = read_proc_rss_mib(proc.pid)
        return {
            "nebula_idle_rss_mib": round(idle_rss, 2),
            "nebula_post50_rss_mib": round(post_rss, 2),
            "nebula_peak_rss_mib": round(max(idle_hwm, peak_hwm), 2),
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        try:
            os.unlink(cfg_path)
        except OSError:
            pass


def run_bench_once(out_dir: Path) -> dict:
    examples = out_dir / "examples"
    merged = {}
    for name, env_extra in [
        ("perf_suite", {}),
        ("hot_paths", {}),
        ("tun_bench", {}),
        ("crypto_bench", {"CRYPTO_BENCH_MIB": "512"}),
    ]:
        env = os.environ.copy()
        env.update(env_extra)
        res = run([str(examples / name)], env=env, capture=True)
        merged.update(parse_kv_metrics(res.stdout))
    return merged


def summarize(vs: list) -> dict:
    med = statistics.median(vs)
    mean = statistics.mean(vs)
    cv = (statistics.stdev(vs) / mean * 100.0) if len(vs) > 1 and mean > 0 else 0.0
    return {
        "median": round(med, 3),
        "max": round(max(vs), 3),
        "cv_pct": round(cv, 1),
    }


def format_markdown(results: dict) -> str:
    metrics = [
        ("connect_p50_us", "CONNECT P50 (µs)"),
        ("connect_p95_us", "CONNECT P95 (µs)"),
        ("sniff_p50_us", "TLS sniff TTFB P50 (µs)"),
        ("live_dns_p50_us", "Live DNS TTFB P50 (µs)"),
        ("tcp_1s_mib_s", "TCP 1-stream (MiB/s)"),
        ("tcp_1s_cpu_s_gib", "TCP 1-stream CPU (s/GiB)"),
        ("tcp_4s_mib_s", "TCP 4-stream (MiB/s)"),
        ("tcp_4s_cpu_s_gib", "TCP 4-stream CPU (s/GiB)"),
        ("mem_relay_mib_s", "Mem relay (MiB/s)"),
        ("tracker_pair_ns", "Tracker pair (ns)"),
        ("track_8t_ns", "8T Tracker (ns/op)"),
        ("rules_10k_hit_ns", "10k rules hit (ns)"),
        ("dns_cache_hit_qps", "DNS cache hit (QPS)"),
        ("tun_1f_mib_s", "TUN 1-flow (MiB/s)"),
        ("tun_4f_mib_s", "TUN 4-flow (MiB/s)"),
        ("tun_128k_0rtt_mib_s", "TUN 128K 0RTT (MiB/s)"),
        ("ring_aes128_mib_s", "ring AES-128-GCM (MiB/s)"),
        ("ring_aes256_mib_s", "ring AES-256-GCM (MiB/s)"),
        ("inmem_ss_mib_s", "In-mem SS AES-256-GCM (MiB/s)"),
        ("inmem_ss_cpu_s_gib", "In-mem SS CPU (s/GiB)"),
        ("inmem_vmess_mib_s", "In-mem VMess AES-128-GCM (MiB/s)"),
        ("inmem_vmess_cpu_s_gib", "In-mem VMess CPU (s/GiB)"),
        ("loopback_ss_mib_s", "TCP Loopback SS AES-256-GCM (MiB/s)"),
        ("loopback_ss_cpu_s_gib", "TCP Loopback SS CPU (s/GiB)"),
        ("loopback_vmess_mib_s", "TCP Loopback VMess AES-128-GCM (MiB/s)"),
        ("loopback_vmess_cpu_s_gib", "TCP Loopback VMess CPU (s/GiB)"),
        ("nebula_idle_rss_mib", "nebula idle RSS med5 (MiB)"),
        ("nebula_post50_rss_mib", "nebula post-50-reload RSS med5 (MiB)"),
        ("nebula_peak_rss_mib", "nebula peak RSS med5 (MiB)"),
    ]
    headers = ["Metric"] + [f"{label} (med / CV%)" for _, label, _, _ in VARIANTS]
    lines = ["| " + " | ".join(headers) + " |", "|---|" + "---:|" * len(VARIANTS)]
    for key, label in metrics:
        row = [label]
        for vkey, _, _, _ in VARIANTS:
            stat = results.get(vkey, {}).get("stats", {}).get(key)
            row.append("-" if stat is None else f"{stat['median']} / {stat['cv_pct']}%")
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--matrix-dir", default="/home/ubuntu/.cache/nebula-r8-matrix")
    parser.add_argument("--target-dir", default=os.environ.get("CARGO_TARGET_DIR", "/home/ubuntu/.cache/nebula-target"))
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--rss-runs", type=int, default=5)
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    matrix_dir = Path(args.matrix_dir)
    base_target = Path(args.target_dir)
    host_target = detect_host_target()
    matrix_dir.mkdir(parents=True, exist_ok=True)

    if not args.skip_build:
        for key, _label, use_mimalloc, use_pgo in VARIANTS:
            build_variant(repo_root, base_target, matrix_dir, host_target, key, use_mimalloc, use_pgo)

    # 1 discarded warmup per variant.
    for key, _label, _m, _p in VARIANTS:
        print(f"[warmup] {key}", flush=True)
        run_bench_once(matrix_dir / key)

    raw_bench = {key: {} for key, _, _, _ in VARIANTS}
    raw_rss = {key: {"nebula_idle_rss_mib": [], "nebula_post50_rss_mib": [], "nebula_peak_rss_mib": []} for key, _, _, _ in VARIANTS}

    rng = random.Random(42)
    keys = [key for key, _, _, _ in VARIANTS]
    for r in range(args.runs):
        order = keys[:]
        rng.shuffle(order)
        print(f"[round {r + 1}/{args.runs}] order={order}", flush=True)
        for key in order:
            data = run_bench_once(matrix_dir / key)
            for k, v in data.items():
                raw_bench[key].setdefault(k, []).append(v)

    for r in range(args.rss_runs):
        order = keys[:]
        rng.shuffle(order)
        print(f"[rss round {r + 1}/{args.rss_runs}] order={order}", flush=True)
        for key in order:
            rss = measure_nebula_rss(matrix_dir / key / "nebula", reloads=50)
            for k, v in rss.items():
                raw_rss[key][k].append(v)

    results = {}
    for key, _label, use_mimalloc, use_pgo in VARIANTS:
        stats = {k: summarize(vs) for k, vs in raw_bench[key].items()}
        for k, vs in raw_rss[key].items():
            stats[k] = summarize(vs)
        cov = {}
        if use_pgo:
            cov = collect_pgo_coverage(matrix_dir / key, "mimalloc" if use_mimalloc else "system")
        results[key] = {
            "stats": stats,
            "raw_bench": raw_bench[key],
            "raw_rss": raw_rss[key],
            "pgo_coverage": cov,
        }

    report_path = matrix_dir / "report.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print("\n" + format_markdown(results) + f"\n\nSaved JSON report to {report_path}")


if __name__ == "__main__":
    main()
