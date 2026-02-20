# PC5 DirectComm Security — End-to-End Scenario (2 UEs, PC5-only) — Spec + Acceptance Criteria v1

| Field    | Value |
|----------|-------|
| Document | PC5_E2E_SCENARIO_AC_v1 |
| Status   | DRAFT |
| Date     | 2026-02-20 |
| Scope    | PC5-only; local/mock only; **NO PC3** |
| Spec Ref | 3GPP TS 33.503 V18.0.0 (PC5 direct communication security — clause 6.2; research subset) |
| Code Ref | `~/d2d/UERANSIM/src/ue/prose/pc5_direct_comm_flow.*`, `~/d2d/UERANSIM/src/lib/pc5/direct_comm_pdu.*`, `~/d2d/UERANSIM/src/ue/prose/direct_comm_keystore.*`, `~/d2d/UERANSIM/src/ue/prose/pc5_mock.*` |

---

## 1. Purpose

Define **one deterministic end-to-end scenario** that exercises the full **PC5-only unicast direct-comm security stack** between **two UEs** (Initiator + Responder) using **strictly local/mock security material**.

This scenario is intended to be the *single* end-to-end story that ties together:

- Session start trigger and state progression
- Security policy negotiation (capabilities + selection)
- Key selection via KNRP keystore (local configuration)
- Signalling integrity protection (default **MIC-32**; optional **MIC-128**)
- Anti-replay behavior (seqNum monotonic + duplicate/old reject)
- DATA_XFER protection (AES-CTR + MIC) **once available**
- Session teardown / timeout hygiene (cleanup of state/keys/windows)
- Optional L2ID privacy mode (pseudonymous L2 IDs)

Non-goals / constraints:

- **NO PC3**: no NF calls, no network retrieval of key material, no UDM/PCF/NEF/ProSe NF dependencies.
- Deterministic execution: tests must be runnable in CI-like local runs.

---

## 2. Actors, Transport, and Deterministic Environment

### 2.1 Actors

- **UE-I** (Initiator)
  - role: `INITIATOR`
  - nominal L2 ID: `L2I = 1001`
- **UE-R** (Responder)
  - role: `RESPONDER`
  - nominal L2 ID: `L2R = 2002`

Both share the same logical application identifier:

- `appId = "pc5.direct"` (or repo-local equivalent used by the PC5 mock)

Both execute within one process test binary (preferred) or within one host using loopback UDP sockets.

### 2.2 Transport

Use the repo-local **PC5 UDP mock** (`pc5_mock`) over `127.0.0.1`.

- UE-I bound port: `portI = 43100`
- UE-R bound port: `portR = 43101`

AC-E2E-TR-01: The E2E scenario MUST not require any non-loopback networking.

### 2.3 Session identity

Use deterministic identifiers:

- `txnId = 7`
- Initial `seqNum` is deterministic per implementation (commonly 1 for first outbound PDU)

AC-E2E-ID-01: All PDUs MUST carry consistent `(srcL2Id, dstL2Id, txnId)` for the session.

---

## 3. Local/Mock Security Material (KNRP Keystore)

### 3.1 KNRP material shape

Each UE selects a master key `kNrProSe` using a **KNRP keystore** lookup:

Lookup tuple:

- `(peerL2Id, knrpId, appId)`

Where:

- `knrpId = "knrp-1"`
- `peerL2Id = 2002` for UE-I lookup, `peerL2Id = 1001` for UE-R lookup
- `appId = "pc5.direct"`

Recommended deterministic test master key (hex, 32 bytes):

- `kNrProSe = 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF`

AC-E2E-KS-01: For the scenario to start, both UEs MUST successfully resolve `kNrProSe` from the KNRP keystore (no PC3).

AC-E2E-KS-02: Keystore lookup MUST be deterministic and MUST prefer exact `peerL2Id` entries over wildcard entries.

### 3.2 Failure behavior (guardrail)

AC-E2E-KS-NEG-01: If keystore lookup fails, the session MUST NOT proceed into protected signalling. The engine MUST reject (DCJ/ABORT as appropriate) and MUST cleanup.

---

## 4. Security Policy Negotiation (Capabilities → Selection)

Both UEs have a configured PC5 security policy (local config, no PC3).

Minimum required negotiated properties:

- Integrity algorithm for signalling:
  - Default: **MIC-32**
  - Optional: **MIC-128** (only if implemented)
- Replay protection: enabled
- Data protection (for `DATA_XFER`):
  - Integrity required
  - Confidentiality optional until implemented (then required by policy toggle)

AC-E2E-POL-01: Policy negotiation MUST result in a single selected signalling integrity mode (MIC-32 by default).

AC-E2E-POL-02: If both sides support MIC-128 and policy prefers it, MIC-128 MUST be selected; otherwise MIC-32 MUST be selected.

AC-E2E-POL-NEG-01: If the negotiated intersection is empty (e.g., one side requires MIC-128 but the other only supports MIC-32), the session MUST be rejected with a deterministic cause and MUST cleanup.

---

## 5. End-to-End Scenario: Happy Path (Protected Signalling → Established → DATA_XFER)

### 5.1 Start trigger

Initiator triggers a unicast direct-comm session:

- API-level trigger is implementation-defined (e.g., `DirectCommFlowEngine::start()`)
- First outbound PDU: `DCR_U` (Initiator → Responder)

AC-E2E-START-01: Calling start MUST produce a syntactically valid `DCR_U` PDU with correct session identifiers.

### 5.2 Handshake progression

Expected message sequence:

1. UE-I → UE-R: `DCR_U`
2. UE-R → UE-I: `SMC`
3. UE-I → UE-R: `SMC_COMP`
4. UE-R → UE-I: `DCA`

AC-E2E-FLOW-01: Both UEs MUST reach `ESTABLISHED` after the sequence above completes.

### 5.3 Signalling protection requirements

For all handshake/control PDUs (`DCR_U`, `SMC`, `SMC_COMP`, `DCA`):

- Compute and verify MIC over the canonical PDU form
- Default MIC length: 32-bit (MIC-32)
- Optional MIC-128 if negotiated

AC-E2E-MIC-01: Each receiver MUST verify MIC before accepting a PDU as valid for state progression.

AC-E2E-MIC-NEG-01: If a MIC check fails, the receiver MUST reject deterministically (DCJ/ABORT) and MUST NOT advance state.

### 5.4 Anti-replay requirements (signalling + data)

- seqNum MUST be monotonic per direction within the session.

AC-E2E-RPL-01: A duplicate PDU with the same `(src,dst,txnId,seqNum)` received within an active session MUST be rejected as replay (or ignored) and MUST NOT advance state.

AC-E2E-RPL-02: An old `seqNum` below the current replay window MUST be rejected.

---

## 6. DATA_XFER Protection (AES-CTR + MIC) — Conditional

Once `DATA_XFER` security is implemented (see `PC5_DIRECTCOMM_DATA_SEC_AC_v1.md`), the E2E scenario MUST include at least one protected payload exchange.

### 6.1 Required data exchange

After `ESTABLISHED`:

- UE-I sends `DATA_XFER("PING")`
- UE-R responds with `DATA_XFER("ACK")`

AC-E2E-DATA-01: `DATA_XFER` MUST be integrity protected (MIC required).

AC-E2E-DATA-02 (when confidentiality is enabled by policy): `DATA_XFER` payload MUST be encrypted using AES-CTR and MUST decrypt correctly on the peer.

AC-E2E-DATA-NEG-01: Tampering with ciphertext or MIC MUST cause reject/drop and MUST NOT surface plaintext.

Note: If confidentiality is not yet implemented, this scenario still MUST run, but the test MUST explicitly assert the current behavior (e.g., integrity-only) and mark confidentiality assertions as skipped/conditional.

---

## 7. Teardown / Timeout Hygiene (Deterministic)

The session must be cleaned up on timeout or explicit abort.

AC-E2E-HYG-01: After a session terminates (ABORT, reject, timeout), all session key material and nonces MUST be cleared from memory (see `PC5_DIRECTCOMM_SESSION_HYGIENE_AC_v1.md`).

AC-E2E-HYG-02: After cleanup, late/duplicate PDUs from the old session MUST NOT resurrect state and MUST be rejected/ignored safely.

AC-E2E-HYG-03: The E2E harness MUST be able to deterministically drive timeouts without `sleep()` (injectable clock or explicit tick).

---

## 8. Optional: L2ID Privacy Mode (Pseudonymous L2 IDs)

If implemented, L2ID privacy mode provides per-session pseudonymous identifiers while preserving UDP routing in the mock.

AC-E2E-PRIV-01 (optional): When enabled, the `srcL2Id/dstL2Id` exposed on the air PDU SHOULD be pseudonymous and MUST remain consistent for the session.

AC-E2E-PRIV-02 (optional): Internally, the engine MUST map pseudonymous IDs to the stable peer identity for keystore lookup and policy decisions.

AC-E2E-PRIV-NEG-01 (optional): If a peer sends a PDU with an unknown/unmapped pseudonymous ID, the receiver MUST reject/ignore without crashing.

---

## 9. Test Harness Shape and Required Assertions

### 9.1 Harness type

This scenario MUST be covered by an **integration/e2e test** that runs fully locally.

Preferred shape (already aligned with repo patterns):

- A single C++ test binary that instantiates two `DirectCommFlowEngine`s and exchanges PDUs via UDP mock sockets.

### 9.2 Minimum event/assertion checklist

The harness MUST assert at minimum:

- (Start) UE-I produced `DCR_U`
- (Negotiation) Negotiated integrity algorithm is deterministic (MIC-32 default; MIC-128 when enabled and negotiated)
- (Keystore) Both sides resolved `kNrProSe` via KNRP keystore (no PC3)
- (Protection) MIC verification gates state transitions
- (Replay) Duplicate/old seqNum is rejected (at least one injected replay)
- (Established) Both sides reach `ESTABLISHED`
- (Data) At least one `DATA_XFER` is exchanged and validated (integrity always; encryption when available)
- (Teardown) A timeout/abort path clears state and prevents late-PDU resurrection

AC-E2E-HAR-01: Tests MUST be deterministic and must not depend on wall-clock sleeps.

---

## 10. Single Verify Command

All required pieces for this E2E scenario are considered verified when the repo fast gate passes:

```bash
cd ~/d2d/UERANSIM && ./test_all_fast.sh
```

---

## 11. Traceability (Suggested Mapping to Existing Tests)

This scenario is expected to be exercised by a combination of the following fast-gate tests:

- `direct-comm-e2e-test` (happy path + basic negative cases)
- `direct_comm_keystore_test` (KNRP keystore lookup + failure modes)
- `pc5-policy-test` (policy negotiation / reject causes)
- `test_direct_comm_replay_window.sh` / replay window unit tests (anti-replay)
- `test_direct_comm_timeout.sh` / session hygiene tests (teardown + cleanup)
- `pc5-directcomm-data-sec` tests (when encryption/MIC for DATA_XFER is enabled)

AC-E2E-TRACE-01: If any one of the above becomes the *sole* carrier of a required property, it MUST be explicitly referenced from that test’s doc and kept in `./test_all_fast.sh`.
