# PC5 Discovery Security — Acceptance Criteria v1

| Field        | Value                                    |
|--------------|------------------------------------------|
| Document     | PC5_DISC_SEC_AC_v1                       |
| Status       | DRAFT                                    |
| Date         | 2026-02-19                               |
| Spec Ref     | 3GPP TS 33.503 V18.0.0 (clauses 6.1, A.6) |
| Code Ref     | `~/d2d/UERANSIM/src/ue/prose/pc5_mock.*`, `pc5_udp_mock.*`, `pc5_security_test.cpp` |

---

## 1. Scope

This document defines acceptance criteria for PC5 discovery message integrity protection
and anti-replay on the UERANSIM D2D research branch. It covers:

- Canonical MIC input byte layout (aligned with TS 33.503 Annex A.6)
- Anti-replay window sizing and per-source counter rules
- Negative test cases for MIC and replay rejection

Out of scope: PC3 key retrieval, DDNMF interactions, confidentiality (A.7), scrambling (DUSK).
All keys are pre-provisioned / mock material.

---

## 2. Reference Architecture

```
Announcing UE                          Monitoring UE
  ┌──────────┐    PC5 (UDP mock)     ┌──────────┐
  │ Pc5Udp   │ ──── discovery ────▶  │ Pc5Udp   │
  │ Announcer│     message + MIC     │ Monitor  │
  └──────────┘                       └──────────┘
       │                                   │
  ComputePc5Mic32()                  VerifyPc5Mic32()
       │                              + anti-replay
  Pre-provisioned                    + time-window
  Discovery Key                      check
```

---

## 3. Canonical MIC Input Byte Layout

### 3.1 TS 33.503 A.6 Reference (Normative)

Per TS 33.503 clause A.6, the MIC for a discovery message is computed via a KDF with:

| Parameter | Value | Length |
|-----------|-------|--------|
| FC        | 0x89  | 1 byte |
| P0        | UTC-based counter (seconds granularity) | 4 bytes |
| L0        | 0x00 0x04 | 2 bytes |
| P1        | Discovery message (MIC field zeroed) | variable |
| L1        | length of P1 | 2 bytes |

Key: Discovery Key (open discovery) or DUIK (restricted discovery).
Output: MIC = 32 least-significant bits of KDF output.

### 3.2 Mock Implementation Mapping

Our research mock uses FNV-1a keyed hash (not HMAC-SHA-256 KDF) for rapid prototyping.
The canonical input byte order fed into the hash MUST be:

```
MIC_input = Key || version(1B) || msgType(1B) || ueId(4B,BE) || utcCounter(4B,BE) || appId(varlen) || payload(varlen)
```

Byte layout detail:

| Offset | Field        | Size     | Encoding         | Notes                              |
|--------|-------------|----------|------------------|------------------------------------|
| 0      | Key         | K bytes  | raw octets       | Pre-provisioned discovery key      |
| K      | version     | 1 byte   | uint8            | Protocol version (currently 0x01)  |
| K+1    | msgType     | 1 byte   | uint8            | ANNOUNCE=1, QUERY=2, RESPONSE=3    |
| K+2    | ueId        | 4 bytes  | uint32 big-endian| Source UE identifier (RPAE ID analog) |
| K+6    | utcCounter  | 4 bytes  | uint32 big-endian| UTC-based counter (seconds)        |
| K+10   | appId       | N bytes  | UTF-8 raw        | ProSe Application Code analog      |
| K+10+N | payload     | M bytes  | raw octets       | Discovery payload                  |

### 3.3 Mapping to TS 33.503 Concepts

| TS 33.503 Concept          | Mock Field       | Notes                                      |
|-----------------------------|------------------|--------------------------------------------|
| Discovery Key / DUIK        | `key`            | Pre-provisioned OctetString                |
| ProSe Application Code      | `appId`          | UTF-8 string, analogous to code bytes      |
| UTC-based counter            | `utcCounter`     | uint32, seconds since epoch                |
| RPAE ID (source identity)    | `ueId`           | uint32, unique per announcing UE           |
| Discovery message (MIC=0)   | version+msgType+ueId+utcCounter+appId+payload | All fields except MIC |

### 3.4 Implementation Reference

In `pc5_mock.cpp`, `ComputePc5Mic32()` feeds bytes in this exact order:

```cpp
// 1. Feed key bytes
for (i : key) → fnv1aFeed(h, key[i])
// 2. Feed version (1 byte)
fnv1aFeed(h, msg.version)
// 3. Feed msgType (1 byte)
fnv1aFeed(h, msg.msgType)
// 4. Feed ueId (4 bytes, big-endian)
fnv1aFeedU32(h, msg.ueId)
// 5. Feed utcCounter (4 bytes, big-endian)
fnv1aFeedU32(h, msg.utcCounter)
// 6. Feed appId (variable, raw UTF-8)
for (c : msg.appId) → fnv1aFeed(h, c)
// 7. Feed payload (variable, raw octets)
for (i : msg.payload) → fnv1aFeed(h, payload[i])
```

AC-MIC-01: The byte feed order MUST NOT change without updating this document and all tests.

---

## 4. Anti-Replay Protection

### 4.1 Time Window (MAX_OFFSET analog)

Per TS 33.503 clause 6.1.3.1 steps 4-5 and 10:
- The announcing UE includes a UTC-based counter (seconds granularity) in the message.
- The monitoring UE rejects messages where `|utcCounter - localUTC| > MAX_OFFSET`.

Implementation in `Pc5UdpMonitor`:

| Parameter         | Config Field       | Default | Recommended |
|-------------------|--------------------|---------|-------------|
| MAX_OFFSET (sec)  | `m_timeWindowSec`  | 0 (off) | 60          |

AC-REPLAY-01: When `timeWindowSec > 0`, any message with
`abs(msg.utcCounter - now_utc_seconds) > timeWindowSec` MUST be rejected
(increment `m_rejected`, do NOT emit event).

AC-REPLAY-02: When `timeWindowSec == 0`, time-window checking is disabled
(all UTC counter values accepted, only per-source counter rules apply).

### 4.2 Per-Source Counter Rules

Per TS 33.503, the UTC-based counter provides freshness. Our implementation enforces
strict monotonicity per source to prevent replay of captured messages.

Replay key: `(ueId, appId, msgType)` — this tuple uniquely identifies a discovery stream.
This is analogous to per-(src, keyId) tracking where:
- `src` = ueId (source UE identity)
- `keyId` = appId + msgType (identifies the discovery key context)

| Rule | Description | Spec Basis |
|------|-------------|------------|
| R1   | Maintain `lastSeenCounter` map keyed by `"ueId:appId:msgType"` | TS 33.503 §6.1.2 replay protection |
| R2   | Accept message only if `msg.utcCounter > lastSeenCounter[key]` | Strict monotonic increase |
| R3   | On accept, update `lastSeenCounter[key] = msg.utcCounter` | Track high-water mark |
| R4   | If `msg.utcCounter <= lastSeenCounter[key]`, reject (replay) | Prevents exact and older replays |
| R5   | First message from a new (src, keyId) is always accepted | No prior state = no replay |

AC-REPLAY-03: The anti-replay map MUST be keyed by the tuple `(ueId, appId, msgType)`.
Different ueIds with the same utcCounter MUST be accepted independently.

AC-REPLAY-04: For a given replay key, a message with `utcCounter == lastSeen` MUST be
rejected (duplicate). A message with `utcCounter < lastSeen` MUST also be rejected (stale).

AC-REPLAY-05: The anti-replay check MUST occur AFTER MIC verification passes.
A message with invalid MIC is rejected at the MIC stage, not the replay stage.

### 4.3 Verification Order

The monitoring UE processes incoming messages in this order:

```
1. Decode binary → Pc5MockMessage        (reject malformed)
2. AppId filter                           (skip non-matching)
3. MIC verification (VerifyPc5Mic32)      (reject bad MIC → m_rejected++)
4. Time-window check                      (reject stale/future → m_rejected++)
5. Anti-replay per-(src,keyId) counter    (reject duplicate → m_rejected++)
6. Accept → m_received++, emit event
```

AC-ORDER-01: The verification pipeline MUST follow the order above.
MIC check before replay check prevents an attacker from poisoning the
replay counter map with forged messages.

---

## 5. Wire Format

The on-wire binary encoding (network byte order):

```
Offset  Field          Size     Type
──────  ─────          ────     ────
[0]     version        1B       uint8
[1]     msgType        1B       uint8
[2..5]  ueId           4B       uint32 BE
[6..13] timestampMs    8B       uint64 BE
[14..17] utcCounter    4B       uint32 BE
[18..19] appIdLen      2B       uint16 BE
[20..20+N-1] appId     NB       UTF-8
[20+N..20+N+1] payloadLen 2B   uint16 BE
[20+N+2..20+N+1+M] payload MB  raw
[last 4] mic32         4B       uint32 BE
```

Minimum frame size: 26 bytes (empty appId + empty payload).

AC-WIRE-01: Frames shorter than 26 bytes MUST be silently dropped by the decoder.

AC-WIRE-02: If `currentIndex != totalSize` after decoding all fields, the frame
MUST be rejected (trailing garbage).


## 6. Negative Test Cases

All negative tests are implemented or required in `pc5_security_test.cpp`.

### 6.1 MIC Rejection Tests

| Test ID   | Description                                      | Expected Result        | Status   |
|-----------|--------------------------------------------------|------------------------|----------|
| NEG-MIC-01 | Tampered payload: change payload after MIC calc  | `VerifyPc5Mic32` → false | ✅ Implemented (Test 2) |
| NEG-MIC-02 | Wrong key: verify with different key             | `VerifyPc5Mic32` → false | ✅ Implemented (Test 2) |
| NEG-MIC-03 | Bad MIC over UDP: set `mic32 = 0xDEADBEEF`      | `rejectedCount++`, not accepted | ✅ Implemented (Test 4) |
| NEG-MIC-04 | Tampered ueId: change ueId after MIC calc        | `VerifyPc5Mic32` → false | 🔲 TODO |
| NEG-MIC-05 | Tampered appId: change appId after MIC calc      | `VerifyPc5Mic32` → false | 🔲 TODO |
| NEG-MIC-06 | Tampered utcCounter: change counter after MIC    | `VerifyPc5Mic32` → false | 🔲 TODO |
| NEG-MIC-07 | Zero-length key: empty key should produce different MIC | MIC mismatch with normal key | 🔲 TODO |
| NEG-MIC-08 | MIC = 0x00000000 (forged zero): must fail unless coincidental | `VerifyPc5Mic32` → false | 🔲 TODO |

### 6.2 Anti-Replay Rejection Tests

| Test ID     | Description                                        | Expected Result          | Status   |
|-------------|---------------------------------------------------|--------------------------|----------|
| NEG-RPL-01  | Duplicate utcCounter from same (ueId,appId,msgType) | Rejected at replay stage | ✅ Implemented (Test 5) |
| NEG-RPL-02  | Older utcCounter (counter goes backward)           | Rejected at replay stage | ✅ Implemented (Test 5) |
| NEG-RPL-03  | Same utcCounter from different ueId                | ACCEPTED (independent streams) | 🔲 TODO |
| NEG-RPL-04  | Same utcCounter, same ueId, different msgType      | ACCEPTED (different replay key) | 🔲 TODO |

### 6.3 Time-Window Rejection Tests

| Test ID     | Description                                        | Expected Result          | Status   |
|-------------|---------------------------------------------------|--------------------------|----------|
| NEG-TW-01   | utcCounter 1000s in the past (window=60s)          | Rejected (stale)         | ✅ Implemented (Test 6) |
| NEG-TW-02   | utcCounter 1000s in the future (window=60s)        | Rejected (future)        | ✅ Implemented (Test 6) |
| NEG-TW-03   | utcCounter exactly at window boundary (±60s)       | Edge: accepted at boundary | 🔲 TODO |
| NEG-TW-04   | utcCounter 1s beyond window boundary               | Rejected                 | 🔲 TODO |
| NEG-TW-05   | timeWindowSec=0 disables check, stale msg accepted | Accepted                 | 🔲 TODO |

### 6.4 Wire Format Rejection Tests

| Test ID     | Description                                        | Expected Result          | Status   |
|-------------|---------------------------------------------------|--------------------------|----------|
| NEG-WF-01   | Frame < 26 bytes                                   | Decode returns nullopt   | 🔲 TODO |
| NEG-WF-02   | Trailing garbage bytes after valid frame            | Decode returns nullopt   | 🔲 TODO |
| NEG-WF-03   | appIdLen exceeds remaining buffer                   | Decode returns nullopt   | 🔲 TODO |
| NEG-WF-04   | payloadLen exceeds remaining buffer                 | Decode returns nullopt   | 🔲 TODO |

---

## 7. Acceptance Criteria Summary

### MUST (blocking for v1 sign-off)

| ID          | Criterion                                                                 |
|-------------|---------------------------------------------------------------------------|
| AC-MIC-01   | MIC byte feed order matches §3.2 layout; any change requires doc update   |
| AC-REPLAY-01| Time-window rejects `abs(delta) > timeWindowSec`                          |
| AC-REPLAY-03| Replay map keyed by `(ueId, appId, msgType)` tuple                        |
| AC-REPLAY-04| Duplicate and stale utcCounter rejected for same replay key               |
| AC-REPLAY-05| MIC check occurs before replay check                                      |
| AC-ORDER-01 | Verification pipeline: decode → filter → MIC → time → replay → accept    |
| AC-WIRE-01  | Frames < 26 bytes silently dropped                                        |
| AC-WIRE-02  | Trailing bytes after decode → reject                                      |

### SHOULD (recommended for v2)

| ID          | Criterion                                                                 |
|-------------|---------------------------------------------------------------------------|
| AC-MIC-S01  | Migrate from FNV-1a to HMAC-SHA-256 KDF per TS 33.503 A.6 (FC=0x89)      |
| AC-MIC-S02  | Transmit only 4 LSB of utcCounter on wire per TS 33.503 §6.1.3.1 step 5  |
| AC-RPL-S01  | Implement sliding window (bitmap) instead of strict monotonic counter     |
| AC-RPL-S02  | Periodic purge of stale entries from `m_lastSeenCounter` map              |
| AC-KEY-S01  | Support per-appCode key rotation (keyId field in wire format)             |

### MAY (future consideration)

| ID          | Criterion                                                                 |
|-------------|---------------------------------------------------------------------------|
| AC-CONF-M01 | Add message-specific confidentiality per TS 33.503 A.7 (DUCK-based)      |
| AC-SCRM-M01 | Add scrambling protection per TS 33.303 (DUSK-based)                      |
| AC-MATCH-M01| Implement Match Report flow for network-side MIC verification             |

---

## 8. Gap Analysis: Mock vs TS 33.503

| Aspect                  | TS 33.503 Normative              | Current Mock                    | Gap    |
|-------------------------|----------------------------------|---------------------------------|--------|
| MIC algorithm           | HMAC-SHA-256 KDF (FC=0x89)       | FNV-1a keyed hash               | HIGH   |
| MIC input structure     | FC‖P0(UTC)‖L0‖P1(msg,MIC=0)‖L1  | key‖version‖msgType‖ueId‖utcCounter‖appId‖payload | MEDIUM |
| UTC counter on wire     | 4 LSB bits only                  | Full 32-bit utcCounter          | LOW    |
| Key provisioning        | Via 5G DDNMF (PC3)              | Pre-provisioned / hardcoded     | Expected (PC5-only scope) |
| Time sync               | CURRENT_TIME + MAX_OFFSET        | System clock + configurable window | OK   |
| Replay protection       | UTC freshness + Match Report     | Per-source monotonic counter    | OK (stricter) |
| Confidentiality         | DUCK + ciphering (A.7)           | Not implemented                 | N/A (out of scope) |

---

## 9. Test Execution

Existing tests can be run with:

```bash
cd ~/d2d/UERANSIM
./test_pc5_security.sh
```

Expected output for current implementation:

```
  Test 1 (MIC roundtrip): PASS
  Test 2 (MIC tamper detect): PASS
  Test 3 (valid MIC over UDP): PASS
  Test 4 (bad MIC rejected): PASS
  Test 5 (anti-replay): PASS
  Test 6 (time window): PASS
OK
```

---

*End of PC5_DISC_SEC_AC_v1.md*
