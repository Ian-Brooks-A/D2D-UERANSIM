#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
BUILD=build-ninja

mkdir -p "$BUILD"
cd "$BUILD"

CCACHE_BIN="$(command -v ccache || true)"
CMAKE_LAUNCHER_ARGS=""
if [ -n "$CCACHE_BIN" ]; then
  CMAKE_LAUNCHER_ARGS="-DCMAKE_CXX_COMPILER_LAUNCHER=$CCACHE_BIN -DCMAKE_C_COMPILER_LAUNCHER=$CCACHE_BIN"
fi

cmake -G Ninja $CMAKE_LAUNCHER_ARGS \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  .. >/dev/null

ninja direct-comm-repeat-sessions-test
./direct-comm-repeat-sessions-test
