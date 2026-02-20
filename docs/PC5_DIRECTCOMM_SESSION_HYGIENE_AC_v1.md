# PC5 DirectComm Session Hygiene (Timers / Teardown / Resource Rules) — Spec + Acceptance Criteria v1

| Field    | Value |
|----------|-------|
| Document | PC5_DIRECTCOMM_SESSION_HYGIENE_AC_v1 |
| Status   | DRAFT |
| Date     | 2026-02-20 |
| Spec Ref | 3GPP TS 33.503 V18.0.0 (PC5 direct communication security — clause 6.2; research subset) |
| Code Ref | `~/d2d/UERANSIM/src/ue/prose/pc5_direct_comm_flow.*`, `~/d2d/UERANSIM/src/lib/pc5/direct_comm_pdu.*` |

---

## 1. Scope

This document defines **PC5-only** session hygiene requirements for the **unicast direct communication** control-plane flow:

- Initiator: `DCR_U → SMC → SMC_COMP → DCA → ESTABLISHED → DATA_XFER`
- Responder: `handle DCR_U → send SMC → handle SMC_COMP → send DCA → ESTABLISHED → DATA_XFER`

It specifies:

- Session **state lifetime** and terminal-state behavior
- Deterministic **timers** and **retransmission** limits for: `SMC`, `SMC_COMP`, `DCA`, and `DATA_XFER`
- **ABORT** semantics (send/receive) and when to ignore vs. clear
- Cleanup rules for in-memory state, keys, anti-replay window, and per-session resources
- Idempotency rules when starting/restarting sessions with the same peer
- A deterministic test matrix suitable for `./test_all_fast.sh`

Constraints / non-goals:

- **PC5-only**, local/mock only; **NO PC3** and no NF calls
- Timers MUST be testable without wall-clock sleeping (injectable clock / explicit tick)
- This document does not define crypto details beyond “keys exist”; refer to other PC5 direct-comm security docs for KDF/MIC/ENC

---

## 2. Definitions and Session Identity

### 2.1 Session identity

A “DirectComm session” for hygiene purposes is keyed by:

- `(localL2Id, peerL2Id, txnId)` plus the local role (`INITIATOR`/`RESPONDER`).

AC-HYG-ID-01: For inbound PDUs, a session match MUST require at least `(srcL2Id,dstL2Id,txnId)` consistency with the local context (direction-aware). PDUs that do not match the active session MUST be ignored or rejected per state rules, but MUST NOT corrupt the active session.

### 2.2 Deterministic time base

AC-HYG-CLOCK-01: Session timers MUST be driven by a deterministic time source usable by unit tests. Acceptable options:

- Provide an explicit `tick(nowMs)` API that advances the engine, or
- Inject a clock interface into the engine/context.

AC-HYG-CLOCK-02: Unit/e2e tests MUST NOT rely on `sleep()` for timer expiry.

---

## 3. State Lifetime and Terminal States

### 3.1 Normal lifetime

AC-HYG-LIFE-01: A session begins when:

- Initiator calls `start()` and enters `WAIT_SMC`, OR
- Responder accepts an inbound `DCR_U` and enters `WAIT_SMC_COMP` after sending `SMC`.

AC-HYG-LIFE-02: A session is considered **established** only in `ESTABLISHED` state.

### 3.2 Terminal states

Define terminal states:

- `REJECTED`: protocol-level reject (remote `DCJ` or local reject due to policy/security/validation)
- `FAILED`: local timeout/retransmit exhaustion/internal error
- `IDLE`: no active session

AC-HYG-TERM-01: When entering `REJECTED` or `FAILED`, the session MUST transition to `IDLE` after cleanup (see §6) OR remain in terminal state for at most `T_TERM_HOLD_MS` solely for observability/tests; it MUST NOT keep key material resident beyond this hold.

AC-HYG-TERM-02: Terminal transitions MUST be idempotent (double-cleanup must be safe).

---

## 4. Timers and Retransmission Rules

### 4.1 Configurable timer parameters

Define the following config parameters (repo-local; names are suggestions):

- `T_WAIT_SMC_MS` — initiator waiting for inbound `SMC`
- `T_WAIT_SMC_COMP_MS` — responder waiting for inbound `SMC_COMP`
- `T_WAIT_DCA_MS` — initiator waiting for inbound `DCA`
- `T_DATA_IDLE_MS` — established session idle timeout without valid `DATA_XFER`
- `N_RTX_MAX` — maximum retransmissions per step (integer ≥ 0)
- `T_RTX_MS` — retransmission interval (integer > 0)
- `T_TERM_HOLD_MS` — optional terminal hold (default 0)

Recommended test-friendly defaults (may be overridden by tests):

- `T_WAIT_*_MS = 200`
- `T_RTX_MS = 50`
- `N_RTX_MAX = 2` (original send + 2 retries)
- `T_DATA_IDLE_MS = 500`
- `T_TERM_HOLD_MS = 0`

AC-HYG-TMR-01: All timer values MUST be treated as milliseconds and MUST be validated (no negative / overflow; zero behavior defined explicitly).

### 4.2 Timer arming points

AC-HYG-TMR-ARM-01 (Initiator): On sending `DCR_U` and entering `WAIT_SMC`, the engine MUST arm `T_WAIT_SMC_MS`.

AC-HYG-TMR-ARM-02 (Responder): On sending `SMC` and entering `WAIT_SMC_COMP`, the engine MUST arm `T_WAIT_SMC_COMP_MS`.

AC-HYG-TMR-ARM-03 (Initiator): On sending `SMC_COMP` and entering `WAIT_DCA`, the engine MUST arm `T_WAIT_DCA_MS`.

AC-HYG-TMR-ARM-04 (Both): On entering `ESTABLISHED`, the engine MUST arm `T_DATA_IDLE_MS`.

AC-HYG-TMR-ARM-05: (Re-)arming a timer for a state MUST reset the elapsed time for that state.

### 4.3 Retransmission mechanics

Retransmission applies to the “last outbound handshake/control PDU” in each waiting state:

- In `WAIT_SMC`: initiator retransmits `DCR_U`
- In `WAIT_SMC_COMP`: responder retransmits `SMC`
- In `WAIT_DCA`: initiator retransmits `SMC_COMP`
- In `ESTABLISHED`: optional keepalive behavior is OUT OF SCOPE; do not retransmit `DATA_XFER` for hygiene purposes (data reliability is not defined here)

AC-HYG-RTX-01: Each waiting state MUST track `rtxCount` for its associated outbound PDU.

AC-HYG-RTX-02: If `T_RTX_MS` elapses with no valid progression, the engine MUST re-emit the associated outbound PDU (byte-equivalent encoding) and increment `rtxCount`.

AC-HYG-RTX-03: If `rtxCount > N_RTX_MAX`, the engine MUST fail the session with `FAILED` and cause `INTERNAL_ERROR` (or a repo-local timeout cause if added), then cleanup.

AC-HYG-RTX-04: Retransmission MUST NOT regenerate fresh nonces/keys. The retransmitted PDU MUST carry the same session identifiers and the same nonce fields as the original send for that step.

AC-HYG-RTX-05: If the expected inbound message arrives after one or more retransmissions, the engine MUST accept it and progress normally; it MUST NOT treat late arrival as replay solely due to retransmission.

### 4.4 DATA idle timer

AC-HYG-DATA-01: In `ESTABLISHED`, each successfully validated inbound or outbound `DATA_XFER` MUST reset `T_DATA_IDLE_MS`.

AC-HYG-DATA-02: If `T_DATA_IDLE_MS` expires with no valid `DATA_XFER` activity, the engine MUST locally ABORT (see §5) and cleanup.

---

## 5. ABORT Semantics

The PDU library defines `ABORT (0x2F)` with `cause`.

### 5.1 Local ABORT triggers

AC-HYG-ABT-LOCAL-01: On any local timeout / retransmission exhaustion in `WAIT_*` states, the engine MUST send `ABORT` to the peer (best effort) and then cleanup.

AC-HYG-ABT-LOCAL-02: On `T_DATA_IDLE_MS` expiry in `ESTABLISHED`, the engine MUST send `ABORT` and then cleanup.

AC-HYG-ABT-LOCAL-03: If the engine detects an unrecoverable internal error after a session has started (e.g., missing key material), it MUST send `ABORT` (if peer is known) and then cleanup.

### 5.2 Receiving ABORT

AC-HYG-ABT-RX-01: When an `ABORT` is received that matches the active session identity (§2.1), the engine MUST immediately cleanup (keys/state) and enter terminal state (`FAILED` or `REJECTED` is implementation-defined), then return to `IDLE`.

AC-HYG-ABT-RX-02: If an `ABORT` is received for an unknown/non-active session, it MUST be ignored (no new session created; no state changes) and MUST NOT crash.

### 5.3 ABORT idempotency

AC-HYG-ABT-IDEM-01: Receiving multiple `ABORT`s for the same session (including after cleanup) MUST be safe and MUST not resurrect session state.

---

## 6. Cleanup Rules (Memory / Keys / Anti-Replay)

Cleanup MUST occur when leaving an active session, regardless of reason (reject, abort, timeout, internal failure).

AC-HYG-CLN-01: Cleanup MUST zero/clear and/or release all session key material:

- `kPreInt`, `kSess`, `kInt` (and any future derived keys such as `K_enc`)

AC-HYG-CLN-02: Cleanup MUST clear session nonces (`nonceI`, `nonceR`) and negotiated algorithm selections.

AC-HYG-CLN-03: Cleanup MUST reset anti-replay state (`antiReplay.reset()`), rx/tx seq trackers, and any cached lastRxData.

AC-HYG-CLN-04: Cleanup MUST reset step/state to `IDLE`, and MUST reset all timers and retransmission counters.

AC-HYG-CLN-05: After cleanup, subsequent PDUs from the old session (late arrivals) MUST be ignored or rejected without reusing old keys.

---

## 7. Idempotency and Repeated Sessions

### 7.1 Re-start while active

AC-HYG-IDEM-START-01: If `start()` is invoked while a session is not `IDLE`, one of the following MUST happen deterministically:

- (Preferred) The engine returns `false` with no side effects, OR
- The engine aborts the existing session (send `ABORT` best-effort, cleanup), then starts a new session.

The chosen behavior MUST be consistent and covered by tests.

### 7.2 Duplicate inbound DCR_U / handshake messages

AC-HYG-IDEM-RX-01: If a responder in `WAIT_SMC_COMP` receives a duplicate `DCR_U` for the same `(srcL2Id,dstL2Id,txnId)` (caused by initiator retransmission), it MUST re-send the exact same `SMC` (same nonceR and selected algs) and MUST NOT create a second session context.

AC-HYG-IDEM-RX-02: If an initiator in `WAIT_SMC` receives a duplicate `SMC` for the same session (caused by responder retransmission), it MUST re-send the exact same `SMC_COMP` (same result/selected algs, derived keys unchanged).

AC-HYG-IDEM-RX-03: If an initiator in `WAIT_DCA` receives a duplicate `DCA`, it MUST treat it as a no-op (remain established) and MUST NOT reset or re-derive keys.

---

## 8. Observability (Test Hooks)

AC-HYG-OBS-01: The engine MUST expose enough observable state to assert hygiene behavior in tests, e.g.:

- current step/state
- last outbound PDU (or a callback capturing outbound PDUs)
- retransmission counters
- timestamps/elapsed for active timers (or a derived “expired” signal)

AC-HYG-OBS-02: Observability MUST NOT leak key bytes into logs/events by default (test code may inspect memory objects directly).

---

## 9. Acceptance Test Matrix (Deterministic)

All tests MUST be runnable via:

- `cd ~/d2d/UERANSIM && ./test_all_fast.sh`

Suggested unit tests (new file): `~/d2d/UERANSIM/src/tests/direct_comm_session_hygiene_test.cpp`

### 9.1 Timer + retransmission tests

1) `DirectCommHygiene_Initiator_WaitSmc_RetransmitDcrU_ThenFail()`
- Setup initiator engine; call `start()`; advance time by `k*(T_RTX_MS)` without inbound `SMC`.
- Assert `DCR_U` re-emitted exactly `N_RTX_MAX` times, then session goes terminal and cleans up.

2) `DirectCommHygiene_Responder_WaitSmcComp_RetransmitSmc_ThenFail()`
- Setup responder; feed `DCR_U`; capture initial `SMC`.
- Advance time; assert `SMC` retransmissions; assert abort + cleanup on exhaustion.

3) `DirectCommHygiene_Initiator_WaitDca_RetransmitSmcComp_ThenFail()`
- Drive initiator through receiving `SMC`, sending `SMC_COMP`, entering `WAIT_DCA`.
- Advance time; assert `SMC_COMP` retransmissions; then abort + cleanup.

### 9.2 ABORT semantics tests

4) `DirectCommHygiene_RxAbort_ClearsKeysAndState()`
- Establish session (or partially progress), then inject matching `ABORT`.
- Assert immediate cleanup: state `IDLE`, keys cleared, antiReplay reset.

5) `DirectCommHygiene_RxAbort_UnknownSession_Ignored()`
- Engine in `IDLE`; inject `ABORT` with random ids.
- Assert no state change.

### 9.3 DATA idle timer tests

6) `DirectCommHygiene_DataIdle_Expires_SendsAbort_AndCleansUp()`
- Establish session; advance time past `T_DATA_IDLE_MS` with no valid `DATA_XFER`.
- Assert local abort (outbound ABORT captured) + cleanup.

7) `DirectCommHygiene_DataActivity_ResetsIdleTimer()`
- Establish session; send/receive valid `DATA_XFER`; advance to just-before expiry; assert still established.

### 9.4 Idempotency tests

8) `DirectCommHygiene_DuplicateDcrU_Responder_ReSendsSameSmc()`
- Responder receives `DCR_U` twice; assert second time emits an `SMC` identical to the first (nonceR stable).

9) `DirectCommHygiene_DuplicateSmc_Initiator_ReSendsSameSmcComp()`
- Initiator in `WAIT_SMC`; feed the same `SMC` twice; assert the emitted `SMC_COMP` is identical.

10) `DirectCommHygiene_StartWhileActive_DeterministicBehavior()`
- Initiator starts session, then calls `start()` again; assert chosen policy (reject second start OR abort+restart) deterministically.

### 9.5 E2E test suggestions (optional extension)

- Extend `direct_comm_e2e_test.cpp` with:
  - `DirectCommE2E_Timeout_TriggersAbort_BothSidesCleanup()` using a fake clock and a harness delivering PDUs.
  - `DirectCommE2E_RepeatedSessions_NoStateLeak()` run back-to-back sessions and assert new nonces/txnId and no reuse of old keys.

---

## 10. Definition of Done (DoD)

AC-HYG-DOD-01: Implementations MUST satisfy all AC items in this document and add the proposed deterministic tests (or equivalent coverage) such that `./test_all_fast.sh` passes.

AC-HYG-DOD-02: No new code path may introduce any PC3 dependency.
