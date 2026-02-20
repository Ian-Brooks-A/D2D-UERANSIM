#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$ROOT_DIR/build"

mkdir -p "$BUILD_DIR"

cd "$BUILD_DIR"
cmake .. >/dev/null
make -j"$(nproc)" nas-prose-test

./nas-prose-test
