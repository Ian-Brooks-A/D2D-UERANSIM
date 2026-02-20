#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$ROOT_DIR/build-ninja"

mkdir -p "$BUILD_DIR"

cd "$BUILD_DIR"

CCACHE_BIN="$(command -v ccache || true)"
CMAKE_LAUNCHER_ARGS=""
if [ -n "$CCACHE_BIN" ]; then
  CMAKE_LAUNCHER_ARGS="-DCMAKE_CXX_COMPILER_LAUNCHER=$CCACHE_BIN -DCMAKE_C_COMPILER_LAUNCHER=$CCACHE_BIN"
fi

cmake -G Ninja $CMAKE_LAUNCHER_ARGS \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  .. >/dev/null

ninja prose-task-smoke-test
./prose-task-smoke-test
