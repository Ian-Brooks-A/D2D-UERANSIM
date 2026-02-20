#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Stable verification wrapper for the ProSe CP relay flow fast gate.
# - Runs the existing fast suite
# - Captures logs
# - Greps for common failure signatures

LOG_DIR="${LOG_DIR:-$ROOT_DIR/build/verify}"
mkdir -p "$LOG_DIR"

TS="$(date +%Y%m%d_%H%M%S)"
LOG_FILE="$LOG_DIR/cp_relay_fast_${TS}.log"

cd "$ROOT_DIR"

# Keep stdout stable for CI/ops but also persist a log for postmortem.
./test_all_fast.sh 2>&1 | tee "$LOG_FILE"

# Success markers (keep these conservative / low-churn).
grep -q "ALL_FAST_OK" "$LOG_FILE"

# Failure signatures (generic + ProSe/PC5 log patterns).
# Note: avoid matching benign strings like "ProSe".
if grep -nE "\\[(fatal|error)\\]|\\b(ASSERT|Assertion|assertion failed)\\b|Segmentation fault|core dumped|AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|terminate called|std::(bad_alloc|exception)|\\bFAIL\\b" "$LOG_FILE"; then
  echo "VERIFY_CP_RELAY_FAST: FAIL (see $LOG_FILE)" >&2
  exit 2
fi

echo "VERIFY_CP_RELAY_FAST_OK ($LOG_FILE)"
