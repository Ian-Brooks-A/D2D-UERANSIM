#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$ROOT_DIR/build"

mkdir -p "$BUILD_DIR"

cd "$BUILD_DIR"
cmake .. >/dev/null
JOBS=1
if command -v nproc >/dev/null 2>&1; then
  JOBS="$(nproc)"
else
  # Portable fallback.
  if command -v getconf >/dev/null 2>&1; then
    JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
  fi
fi

make -j"$JOBS" nas-prose-test

./nas-prose-test
