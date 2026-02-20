#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$ROOT_DIR:$PATH"
cd "$ROOT_DIR"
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

ninja direct-comm-service-hooks-test
./direct-comm-service-hooks-test
