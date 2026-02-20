#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
BUILD=build-ninja

mkdir -p "$BUILD"
cd "$BUILD"
cmake -G Ninja \
  -DCMAKE_CXX_COMPILER_LAUNCHER=ccache \
  -DCMAKE_C_COMPILER_LAUNCHER=ccache \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  .. >/dev/null

ninja direct-comm-repeat-sessions-test
./direct-comm-repeat-sessions-test
