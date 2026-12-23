#!/usr/bin/env bash
set -euo pipefail

# Automated 3-stage Linux PGO build script for Nebula.
# - Passes explicit --target <host> so build scripts/proc-macros are NOT instrumented.
# - Uses isolated per-stage profraw directories and graceful SIGINT shutdown.
# - Fails immediately if any critical proxy function lacks non-zero profile coverage.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

USE_MIMALLOC=0
OUT_DIR="/home/ubuntu/.cache/nebula-pgo-out"
BASE_TARGET_DIR="${CARGO_TARGET_DIR:-/home/ubuntu/.cache/nebula-target}"
EXISTING_PROFDATA=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mimalloc)
      USE_MIMALLOC=1
      shift
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --target-dir)
      BASE_TARGET_DIR="$2"
      shift 2
      ;;
    --profdata)
      EXISTING_PROFDATA="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

HOST_TARGET="$(rustc -vV | awk '/^host:/ {print $2}')"
SYSROOT="$(rustc --print sysroot)"
LLVM_PROFDATA="$(find "$SYSROOT" -name llvm-profdata | head -n 1 || true)"
if [[ -z "$LLVM_PROFDATA" ]]; then
  echo "llvm-profdata not found. Run: rustup component add llvm-tools-preview" >&2
  exit 1
fi

FEATURES_ARGS=()
VARIANT_TAG="system"
if [[ "$USE_MIMALLOC" -eq 1 ]]; then
  FEATURES_ARGS=(--features mimalloc)
  VARIANT_TAG="mimalloc"
fi

PGO_RAW_DIR="${OUT_DIR}/profraw-${VARIANT_TAG}"
MERGED_PROFDATA="${EXISTING_PROFDATA:-${OUT_DIR}/merged-${VARIANT_TAG}.profdata}"
INST_TARGET="${BASE_TARGET_DIR}-pgo-inst-${VARIANT_TAG}"
USE_TARGET="${BASE_TARGET_DIR}-pgo-use-${VARIANT_TAG}"

mkdir -p "$OUT_DIR/examples"
cd "$REPO_ROOT"

verify_coverage() {
  local profdata="$1"
  echo "[build-pgo] Verifying key proxy function coverage in $profdata..."
  python3 - "$LLVM_PROFDATA" "$profdata" <<'PY'
import re
import subprocess
import sys

tool, profdata = sys.argv[1], sys.argv[2]
required = [
    "handle_tcp_native",
    "copy_bidirectional_tcp",
    "dial_tcp_native",
    "handle_socks5_tcp_with_buf",
    "handle_http_tcp_with_initial",
    "reload_config",
]
missing = []
for name in required:
    r = subprocess.run(
        [tool, "show", "--counts", f"--function={name}", profdata],
        capture_output=True,
        text=True,
        check=True,
    )
    vals = [int(n) for line in r.stdout.splitlines() if "Block counts:" in line for n in re.findall(r"\d+", line)]
    nonzero = sum(v > 0 for v in vals)
    max_v = max(vals, default=0)
    print(f"  coverage {name:<30} nonzero={nonzero}/{len(vals)} max={max_v}")
    if nonzero == 0:
        missing.append(name)
if missing:
    print(f"[build-pgo] ERROR: zero PGO coverage for key functions: {missing}", file=sys.stderr)
    sys.exit(1)
PY
}

if [[ -z "$EXISTING_PROFDATA" ]]; then
  echo "[build-pgo] Stage 1/3: Building instrumented binaries (${VARIANT_TAG}, target=${HOST_TARGET})..."
  rm -rf "$PGO_RAW_DIR"
  mkdir -p "$PGO_RAW_DIR"
  RUSTFLAGS="-Cprofile-generate=${PGO_RAW_DIR}" CARGO_TARGET_DIR="$INST_TARGET" \
    cargo build --release --target "$HOST_TARGET" -p nebula-cli --bin nebula "${FEATURES_ARGS[@]}"
  RUSTFLAGS="-Cprofile-generate=${PGO_RAW_DIR}" CARGO_TARGET_DIR="$INST_TARGET" \
    cargo build --release --target "$HOST_TARGET" -p nebula-runtime --example perf_suite --example hot_paths "${FEATURES_ARGS[@]}"
  RUSTFLAGS="-Cprofile-generate=${PGO_RAW_DIR}" CARGO_TARGET_DIR="$INST_TARGET" \
    cargo build --release --target "$HOST_TARGET" -p nebula-tun --example tun_bench "${FEATURES_ARGS[@]}"
  RUSTFLAGS="-Cprofile-generate=${PGO_RAW_DIR}" CARGO_TARGET_DIR="$INST_TARGET" \
    cargo build --release --target "$HOST_TARGET" -p nebula-outbound --example crypto_bench "${FEATURES_ARGS[@]}"

  echo "[build-pgo] Stage 2/3: Running isolated training workload..."
  bash "$SCRIPT_DIR/train-pgo.sh" "$INST_TARGET/${HOST_TARGET}/release" "$PGO_RAW_DIR"

  echo "[build-pgo] Merging profiles with $LLVM_PROFDATA..."
  mapfile -d '' PROFRAW_FILES < <(find "$PGO_RAW_DIR" -name '*.profraw' -size +0c -print0)
  if [[ "${#PROFRAW_FILES[@]}" -eq 0 ]]; then
    echo "[build-pgo] ERROR: no non-empty .profraw files found under $PGO_RAW_DIR" >&2
    exit 1
  fi
  "$LLVM_PROFDATA" merge -o "$MERGED_PROFDATA" "${PROFRAW_FILES[@]}"
  verify_coverage "$MERGED_PROFDATA"
else
  echo "[build-pgo] Reusing existing profdata: $MERGED_PROFDATA"
  verify_coverage "$MERGED_PROFDATA"
fi

echo "[build-pgo] Stage 3/3: Building PGO-optimized binaries (${VARIANT_TAG}, target=${HOST_TARGET})..."
RUSTFLAGS="-Cprofile-use=${MERGED_PROFDATA} -Cllvm-args=-pgo-warn-missing-function" CARGO_TARGET_DIR="$USE_TARGET" \
  cargo build --release --target "$HOST_TARGET" -p nebula-cli --bin nebula "${FEATURES_ARGS[@]}"
RUSTFLAGS="-Cprofile-use=${MERGED_PROFDATA} -Cllvm-args=-pgo-warn-missing-function" CARGO_TARGET_DIR="$USE_TARGET" \
  cargo build --release --target "$HOST_TARGET" -p nebula-runtime --example perf_suite --example hot_paths "${FEATURES_ARGS[@]}"
RUSTFLAGS="-Cprofile-use=${MERGED_PROFDATA} -Cllvm-args=-pgo-warn-missing-function" CARGO_TARGET_DIR="$USE_TARGET" \
  cargo build --release --target "$HOST_TARGET" -p nebula-tun --example tun_bench "${FEATURES_ARGS[@]}"
RUSTFLAGS="-Cprofile-use=${MERGED_PROFDATA} -Cllvm-args=-pgo-warn-missing-function" CARGO_TARGET_DIR="$USE_TARGET" \
  cargo build --release --target "$HOST_TARGET" -p nebula-outbound --example crypto_bench "${FEATURES_ARGS[@]}"

cp "$USE_TARGET/${HOST_TARGET}/release/nebula" "$OUT_DIR/nebula"
cp "$USE_TARGET/${HOST_TARGET}/release/examples/perf_suite" "$OUT_DIR/examples/perf_suite"
cp "$USE_TARGET/${HOST_TARGET}/release/examples/hot_paths" "$OUT_DIR/examples/hot_paths"
cp "$USE_TARGET/${HOST_TARGET}/release/examples/tun_bench" "$OUT_DIR/examples/tun_bench"
cp "$USE_TARGET/${HOST_TARGET}/release/examples/crypto_bench" "$OUT_DIR/examples/crypto_bench"

echo "[build-pgo] Done! Saved PGO (${VARIANT_TAG}) artifacts to $OUT_DIR"
