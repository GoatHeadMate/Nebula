#!/usr/bin/env bash
set -euo pipefail

# Automated 3-stage Linux PGO build script for Nebula.
# Usage:
#   scripts/build-pgo-linux.sh [--mimalloc] [--out-dir /path/to/out] [--target-dir /path/to/target] [--profdata /path/to/merged.profdata]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

USE_MIMALLOC=0
OUT_DIR="/tmp/nebula-pgo-out"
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

if [[ -z "$EXISTING_PROFDATA" ]]; then
  echo "[build-pgo] Stage 1/3: Building instrumented binaries (${VARIANT_TAG})..."
  rm -rf "$PGO_RAW_DIR"
  mkdir -p "$PGO_RAW_DIR"
  RUSTFLAGS="-Cprofile-generate=${PGO_RAW_DIR}" CARGO_TARGET_DIR="$INST_TARGET" \
    cargo build --release -p nebula-cli --bin nebula "${FEATURES_ARGS[@]}"
  RUSTFLAGS="-Cprofile-generate=${PGO_RAW_DIR}" CARGO_TARGET_DIR="$INST_TARGET" \
    cargo build --release -p nebula-runtime --example perf_suite --example hot_paths "${FEATURES_ARGS[@]}"
  RUSTFLAGS="-Cprofile-generate=${PGO_RAW_DIR}" CARGO_TARGET_DIR="$INST_TARGET" \
    cargo build --release -p nebula-tun --example tun_bench "${FEATURES_ARGS[@]}"
  RUSTFLAGS="-Cprofile-generate=${PGO_RAW_DIR}" CARGO_TARGET_DIR="$INST_TARGET" \
    cargo build --release -p nebula-outbound --example crypto_bench "${FEATURES_ARGS[@]}"

  echo "[build-pgo] Stage 2/3: Running training workload..."
  bash "$SCRIPT_DIR/train-pgo.sh" "$INST_TARGET/release" "$PGO_RAW_DIR"

  echo "[build-pgo] Merging profiles with $LLVM_PROFDATA..."
  "$LLVM_PROFDATA" merge -o "$MERGED_PROFDATA" "$PGO_RAW_DIR"/*.profraw
else
  echo "[build-pgo] Reusing existing profdata: $MERGED_PROFDATA"
fi

echo "[build-pgo] Stage 3/3: Building PGO-optimized binaries (${VARIANT_TAG})..."
RUSTFLAGS="-Cprofile-use=${MERGED_PROFDATA} -Cllvm-args=-pgo-warn-missing-function" CARGO_TARGET_DIR="$USE_TARGET" \
  cargo build --release -p nebula-cli --bin nebula "${FEATURES_ARGS[@]}"
RUSTFLAGS="-Cprofile-use=${MERGED_PROFDATA} -Cllvm-args=-pgo-warn-missing-function" CARGO_TARGET_DIR="$USE_TARGET" \
  cargo build --release -p nebula-runtime --example perf_suite --example hot_paths "${FEATURES_ARGS[@]}"
RUSTFLAGS="-Cprofile-use=${MERGED_PROFDATA} -Cllvm-args=-pgo-warn-missing-function" CARGO_TARGET_DIR="$USE_TARGET" \
  cargo build --release -p nebula-tun --example tun_bench "${FEATURES_ARGS[@]}"
RUSTFLAGS="-Cprofile-use=${MERGED_PROFDATA} -Cllvm-args=-pgo-warn-missing-function" CARGO_TARGET_DIR="$USE_TARGET" \
  cargo build --release -p nebula-outbound --example crypto_bench "${FEATURES_ARGS[@]}"

cp "$USE_TARGET/release/nebula" "$OUT_DIR/nebula"
cp "$USE_TARGET/release/examples/perf_suite" "$OUT_DIR/examples/perf_suite"
cp "$USE_TARGET/release/examples/hot_paths" "$OUT_DIR/examples/hot_paths"
cp "$USE_TARGET/release/examples/tun_bench" "$OUT_DIR/examples/tun_bench"
cp "$USE_TARGET/release/examples/crypto_bench" "$OUT_DIR/examples/crypto_bench"

echo "[build-pgo] Done! Saved PGO (${VARIANT_TAG}) artifacts to $OUT_DIR"
