#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
BUILD=build-ninja
if [ ! -f "$BUILD/pc5-event-test" ]; then
  echo "FAIL: $BUILD/pc5-event-test not found. Run cmake+ninja first." >&2
  exit 1
fi
"$BUILD/pc5-event-test"
