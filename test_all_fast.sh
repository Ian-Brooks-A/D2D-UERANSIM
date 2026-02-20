#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Fast gates only: compile + small unit/micro integration tests.

# Provide local ccache shim (repo-root ./ccache) for environments without ccache installed.
export PATH="$ROOT_DIR:$PATH"

"$ROOT_DIR/test_prose_nas.sh"
"$ROOT_DIR/test_pc5_pdu.sh"
"$ROOT_DIR/test_pc5_udp_mock.sh"
"$ROOT_DIR/test_prose_task_smoke.sh"
"$ROOT_DIR/test_pc5_event.sh"
"$ROOT_DIR/test_pc5_security.sh"
"$ROOT_DIR/test_relay_kdf.sh"
"$ROOT_DIR/test_relay_e2e.sh"
"$ROOT_DIR/test_pc5_restricted_disc.sh"
"$ROOT_DIR/test_direct_comm_pdu.sh"
"$ROOT_DIR/test_direct_comm_e2e.sh"
"$ROOT_DIR/test_direct_comm_replay_window.sh"
"$ROOT_DIR/test_direct_comm_keystore.sh"
"$ROOT_DIR/test_direct_comm_service_hooks.sh"
"$ROOT_DIR/test_direct_comm_timeout.sh"
"$ROOT_DIR/test_direct_comm_repeat_sessions.sh"
"$ROOT_DIR/test_direct_comm_observability.sh"
"$ROOT_DIR/test_pc5_policy.sh"
"$ROOT_DIR/test_dcr_security.sh"

echo "ALL_FAST_OK"
