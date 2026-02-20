# PC5 Direct Communication — Sliding Replay Window (seqNum) Spec/AC v1

Last updated: 2026-02-19
Scope lock: **PC5-only UDP mock** (UERANSIM direct communication). **Local/mock only; NO PC3**.

This document specifies the anti-replay mechanism for PC5 direct communication PDUs that carry a per-sender monotonically increasing `seqNum`.

---

## 1) Goal

Provide deterministic, per-sender **sliding-window anti-replay**:

- Accept **in-order** packets.
- Accept **out-of-order** packets **within a configured window**, once.
- Reject **duplicates**.
- Reject **too-old** packets (left of window).
- Reset tracking on a **new session**.

This is intended to be RFC-style “sliding bitmap” behavior (e.g., SRTP / IPsec anti-replay style), adapted to PC5 direct comm.

---

## 2) Definitions

### 2.1 Sequence number

- `seqNum` is an unsigned integer carried in the protected portion of the direct-comm PDU (exact placement is defined by the PDU spec).
- `seqNum` is compared using normal integer ordering (no wrap handling in v1 unless otherwise specified by implementation constraints). If wrap can occur, treat it as **new session** (see reset rules) or reject with `SEQ_NUM_WRAP_UNSUPPORTED`.

### 2.2 Sender identity tuple (anti-replay key)

Replay tracking MUST be scoped by the tuple:

- `ReplayKey := (sessionId, senderL2Id)`

Where:

- `sessionId` is the direct-comm session identifier for the security association context. Acceptable concrete choices:
  - `txnId` from the handshake that created the session, or
  - a derived `dcSessionId` allocated when DCA is accepted.
- `senderL2Id` is the **source PC5 L2 ID** used on the UDP mock (post any L2-ID privacy mapping).

Rationale: the same peer may run multiple sessions; the same session may see both directions. We want per-session, per-sender ordering.

### 2.3 Window size parameter

- Configuration parameter: `replayWindowSizeW` (integer).
- Semantics: maximum number of most-recent sequence numbers tracked per `ReplayKey`.
- Constraints:
  - MUST be `W >= 1`.
  - RECOMMENDED defaults:
    - `W = 64` (fits in one `uint64_t` bitmap), or
    - `W = 128/256` if a wider window is desired.

Implementation note: a generic implementation may store the bitmap as a `std::vector<uint64_t>` sized `ceil(W/64)`.

---

## 3) State per ReplayKey

For each `ReplayKey = (sessionId, senderL2Id)`, maintain:

- `maxAccepted` (integer): highest sequence number accepted so far.
- `bitmap` (W bits): marks which sequence numbers in the current window have been accepted.
  - Bit index `0` corresponds to `maxAccepted`.
  - Bit index `d` corresponds to `maxAccepted - d`.
  - Therefore, `bitmap[d] = 1` means `seqNum = maxAccepted - d` has been accepted.
- `initialized` (bool): whether any packet has been accepted for this ReplayKey.

Window range at any moment (when initialized):

- Right edge: `maxAccepted`
- Left edge (inclusive): `maxAccepted - (W - 1)`

---

## 4) Bitmap sliding semantics (RFC-style)

Let incoming packet have `s = seqNum`.

### 4.1 First-seen (uninitialized)

If `initialized == false`:

- ACCEPT.
- Set `initialized = true`.
- Set `maxAccepted = s`.
- Clear `bitmap` then set `bitmap[0] = 1`.

### 4.2 In-order / ahead-of-window (s > maxAccepted)

If `s > maxAccepted`:

- Let `delta = s - maxAccepted`.
- Slide bitmap left by `delta` (toward older):
  - If `delta >= W`: clear entire bitmap.
  - Else: `bitmap = (bitmap << delta)` with zeros shifted in (conceptually; implement across words).
- Set `maxAccepted = s`.
- Set `bitmap[0] = 1`.
- ACCEPT.

### 4.3 Out-of-order, within window (maxAccepted - (W-1) <= s < maxAccepted)

If `s < maxAccepted`:

- Let `d = maxAccepted - s`.
- If `d >= W`: then it is **too old** (see 4.4).
- Else:
  - If `bitmap[d] == 1`: REJECT as **duplicate**.
  - Else: set `bitmap[d] = 1` and ACCEPT.

### 4.4 Too-old (left of window)

If `initialized == true` and `s <= maxAccepted - W`:

- REJECT as **too old**.

### 4.5 Equality (s == maxAccepted)

This is a special case of out-of-order (`d=0`):

- If `bitmap[0] == 1` (it will be), REJECT as **duplicate**.

---

## 5) Acceptance Criteria (AC)

### AC-1 Window parameter

- A configurable `replayWindowSizeW` exists for direct-comm anti-replay.
- The implementation enforces `W >= 1` (invalid config must fail fast with a clear error).

### AC-2 Per-sender identity tuple

- Replay state is keyed by `(sessionId, senderL2Id)`.
- Different sessions MUST NOT share replay history.
- A bidirectional session maintains separate replay states for each sender direction.

### AC-3 Deterministic accept/reject rules

For each received PDU carrying `seqNum` under an active session:

- First packet for a `(sessionId, senderL2Id)` is ACCEPT (first-seen).
- In-order or ahead-of-window (`s > maxAccepted`) is ACCEPT and advances window.
- Out-of-order but within current window is ACCEPT **once**.
- Any duplicate within window is REJECT.
- Any `seqNum` left of window is REJECT as too-old.

### AC-4 Reset rules (new session)

On **new session establishment** (i.e., creation of a new `sessionId` / txn):

- The receiver MUST create fresh replay state for that `(sessionId, senderL2Id)`.
- No state from any previous sessionId may influence acceptance.

On **session teardown** (ABORT / timeout):

- Replay state for that session SHOULD be deleted to avoid unbounded memory growth.

### AC-5 Required error causes

When rejecting due to replay protection, the receiver MUST provide a deterministic cause code in logs/events and (if a reject PDU is defined for the specific message type) in the reject message.

Required causes:

- `REPLAY_DUPLICATE`: `seqNum` already seen within current window.
- `REPLAY_TOO_OLD`: `seqNum` is older than `maxAccepted - (W - 1)`.
- `REPLAY_INVALID_WINDOW_CONFIG`: configuration invalid (e.g., W < 1) — fail fast.
- `REPLAY_SEQNUM_WRAP_UNSUPPORTED` (optional but RECOMMENDED if `seqNum` can wrap): wrap detected/possible and not supported in v1.

Mapping note: If existing code uses different enums (e.g., `DirectCommRejectCause::...`), these names can be mapped 1:1.

---

## 6) Reference pseudocode

```c++
// State per (sessionId, senderL2Id)
struct ReplayWindow {
  bool initialized;
  uint64_t maxAccepted;
  std::vector<uint64_t> bits; // size = ceil(W/64)
};

bool testBit(const ReplayWindow& w, uint64_t d);
void setBit(ReplayWindow& w, uint64_t d);
void clearAll(ReplayWindow& w);
void shiftLeft(ReplayWindow& w, uint64_t delta, uint64_t W);

ReplayResult onSeq(ReplayWindow& w, uint64_t s, uint64_t W) {
  if (W < 1) return {REJECT, REPLAY_INVALID_WINDOW_CONFIG};

  if (!w.initialized) {
    w.initialized = true;
    w.maxAccepted = s;
    clearAll(w);
    setBit(w, 0);
    return {ACCEPT, OK};
  }

  if (s > w.maxAccepted) {
    uint64_t delta = s - w.maxAccepted;
    if (delta >= W) clearAll(w);
    else shiftLeft(w, delta, W);
    w.maxAccepted = s;
    setBit(w, 0);
    return {ACCEPT, OK};
  }

  uint64_t d = w.maxAccepted - s; // s <= maxAccepted
  if (d >= W) return {REJECT, REPLAY_TOO_OLD};
  if (testBit(w, d)) return {REJECT, REPLAY_DUPLICATE};
  setBit(w, d);
  return {ACCEPT, OK};
}
```

---

## 7) Deterministic unit-test scenarios

All scenarios below are deterministic and MUST be implemented as unit tests against the replay-window logic (no network required). Assume `W = 8` unless otherwise stated.

### Test Scenario 1 — out-of-order in-window + duplicate + too-old

Config: `W = 8`.

Input sequence (in arrival order) and expected result:

1. `s=100` → ACCEPT (first-seen). `maxAccepted=100`. Window covers `[93..100]`.
2. `s=101` → ACCEPT (advance). `maxAccepted=101`. Window `[94..101]`.
3. `s=99`  → ACCEPT (out-of-order within window; first-seen for 99).
4. `s=99`  → REJECT (`REPLAY_DUPLICATE`).
5. `s=94`  → ACCEPT (within window; first-seen for 94).
6. `s=93`  → REJECT (`REPLAY_TOO_OLD`) because left edge is `101-(8-1)=94`.

Expected accepted set after step 6: `{101,100,99,94}`.

### Test Scenario 2 — large jump clears bitmap + within-new-window checks

Config: `W = 8`.

Input sequence and expected result:

1. `s=10`  → ACCEPT (first-seen). `maxAccepted=10`. Window `[3..10]`.
2. `s=12`  → ACCEPT (advance by 2). Window `[5..12]`.
3. `s=11`  → ACCEPT (out-of-order within window).
4. `s=25`  → ACCEPT (delta=13 >= W => bitmap cleared, window resets). New window `[18..25]`.
5. `s=19`  → ACCEPT (within new window).
6. `s=12`  → REJECT (`REPLAY_TOO_OLD`) (12 < 18).
7. `s=25`  → REJECT (`REPLAY_DUPLICATE`) (already accepted at step 4).

Expected accepted set: `{10,12,11,25,19}`.

(Optionally add variant: `W=64` with sequences around boundary offsets 63/64.)

---

## 8) Verify

- Unit tests MUST run under the existing fast gate:
  - `cd ~/d2d/UERANSIM && ./test_all_fast.sh`

No PC3/NF dependencies are permitted for these tests.
