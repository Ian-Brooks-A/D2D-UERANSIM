#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="$ROOT_DIR/build"

echo "=== pc5-restricted-disc-test ==="
cmake --build "$BUILD" --target pc5-restricted-disc-test -j"$(nproc)" 2>&1 | tail -3
"$BUILD/pc5-restricted-disc-test"
echo "RESTRICTED_DISC_OK"
