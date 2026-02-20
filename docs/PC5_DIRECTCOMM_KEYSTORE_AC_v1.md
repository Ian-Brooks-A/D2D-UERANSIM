# PC5 Direct Communication — Local/Mock KNRP Keystore + Lookup Rules — Acceptance Criteria v1

| Field    | Value |
|----------|-------|
| Document | PC5_DIRECTCOMM_KEYSTORE_AC_v1 |
| Status   | DRAFT |
| Date     | 2026-02-19 |
| Scope    | PC5-only direct communication (NO PC3) |
| Spec Ref | TS 33.503 (6.2 security intent; research subset) |
| Code Ref | `~/d2d/UERANSIM/src/ue/prose/` (direct comm flow) |

---

## 1. Scope and Constraints

This document defines an implementable **local/mock KNRP keystore** specification and acceptance criteria for **PC5 unicast direct communication**.

Constraints (MUST HOLD):
- **PC5-only**: keys are used only for PC5 direct communication security (control PDUs and later DATA_XFER).
- **Local/mock only**: keys are provisioned via **UE YAML config** and/or in-memory test fixtures.
- **NO PC3**: no network retrieval, no NF calls, no HTTP, no SBI.

Out of scope:
- Any PC3-based key provisioning or refresh procedures.
- Any interoperability claim with a commercial ProSe stack.

---

## 2. Problem Statement

Direct communication PDUs carry `knrpId` (KNRP-ID). Each UE must map `(peerL2Id, knrpId, appId)` to a **32-byte KNRP master key** (called `K_NR_ProSe` in the current direct-comm KDF code paths).

The keystore must:
- be deterministic and testable,
- support per-peer keys,
- support a **wildcard peer match** fallback,
- surface **explicit failure causes** that map to direct-comm reject causes (`DCJ_*`) where applicable.

---

## 3. Data Model — `prose.knrp[]` (YAML)

### 3.1 Top-level Placement

The UE YAML configuration contains a `prose:` block.

```yaml
prose:
  enabled: true

  # Optional scoping identifier for applications (string). If omitted, treated as "default".
  appId: "dc-app-1"

  # Local/mock KNRP keystore entries
  knrp:
    - id: "knrp-001"
      key: "465B5CE8B199B49FAA5F0A2EE238A6BC465B5CE8B199B49FAA5F0A2EE238A6BC"  # 32 bytes hex
      peerId: 2
      appId: "dc-app-1"

    - id: "knrp-default"
      key: "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"  # 32 bytes hex
      peerId: 0            # 0 == wildcard
      appId: "default"    # optional
```

### 3.2 Entry Fields (Normative)

Each `prose.knrp[]` entry is a record:

- `id` (string, REQUIRED)
  - The KNRP identifier placed into PC5 PDUs as `knrpId`.
  - Matching is **case-sensitive** and exact.

- `key` (string, REQUIRED)
  - Hex string of exactly **32 bytes** (64 hex characters) representing the KNRP master key.
  - Accepted forms:
    - `"AABB..."` (plain hex)
    - `"0xAABB..."` (optional `0x` prefix)
  - Whitespace is NOT allowed.

- `peerId` (u32, REQUIRED)
  - The peer PC5 Layer-2 ID that this key is associated with.
  - Special value: `peerId: 0` means **wildcard** (matches any peer).

- `appId` (string, OPTIONAL)
  - Allows scoping the key to a ProSe application context.
  - If absent, treated as `"default"`.

### 3.3 Normalization Rules

AC-KS-NORM-01: The keystore loader MUST normalize:
- `key` by stripping an optional leading `0x`.
- `appId` missing -> `"default"`.

AC-KS-NORM-02: The loader MUST reject an entry if:
- `id` is missing/empty,
- `peerId` missing,
- `key` length is not 32 bytes (after hex decode),
- `key` contains non-hex characters.

Failure classification for config load errors is defined in §6.

---

## 4. Lookup API (Conceptual)

Implementations (UE runtime + tests) MUST be able to perform the following logical operation:

```text
LookupKnrp(peerL2Id, knrpId, appId) -> (keyBytes[32] | error)
```

Where:
- `peerL2Id` is the remote UE L2 ID for the session.
- `knrpId` is taken from the received DCR-U / SMC and/or local context.
- `appId` is resolved from UE config or caller (tests). If the caller does not pass an appId, it is `"default"`.

---

## 5. Lookup Precedence and Matching

### 5.1 Precedence (Normative)

The keystore MUST apply the following matching precedence for `(peerL2Id, knrpId, appId)`:

1) **Exact peer match**:
   - Find an entry with:
     - `entry.peerId == peerL2Id`
     - `entry.id == knrpId`
     - `entry.appId == appId` (after normalization)

2) **Wildcard peer fallback**:
   - If (1) not found, find an entry with:
     - `entry.peerId == 0` (wildcard)
     - `entry.id == knrpId`
     - `entry.appId == appId`

3) Not found:
   - Return `KEY_NOT_FOUND`.

AC-KS-LOOKUP-01: Exact peer match MUST win even if a wildcard entry exists for the same `(knrpId, appId)`.

### 5.2 Duplicate Resolution Rules

Duplicates can occur when config mistakenly contains multiple entries matching the same lookup key.

AC-KS-DUP-01: For duplicates with the same `(peerId, id, appId)`, the loader MUST treat this as a configuration error and fail validation.

Rationale: deterministic selection is critical for security tests; silently picking “first” is fragile.

### 5.3 AppId Matching

AC-KS-APP-01: `appId` comparison MUST be exact after normalization (`missing => "default"`).

NOTE: This card requires peer wildcarding only. It does NOT define wildcard matching for appId.

---

## 6. Failure Causes and Mapping to DCJ Causes

This keystore spec defines internal failure classes and their mapping to PC5 direct-comm reject causes (`pc5::DirectCommRejectCause`) where applicable.

### 6.1 Runtime Lookup Failures (during session)

| Failure class | When | Direct Comm action | DCJ cause mapping |
|---|---|---|---|
| `KEY_NOT_FOUND` | Lookup yields no matching entry | Responder rejects DCR-U (or initiator aborts on SMC) | `DCJ_CAUSE_KEY_NOT_FOUND` |
| `CONFIG_INVALID_KEY_LEN` | Key entry decodes but is not 32 bytes | Treat as local config error, do not attempt to proceed | `DCJ_CAUSE_INTERNAL_ERROR` |
| `CONFIG_DUPLICATE_ENTRY` | Multiple entries match same (peerId,id,appId) | Treat as local config error | `DCJ_CAUSE_INTERNAL_ERROR` |

AC-KS-CAUSE-01: When responder cannot find KNRP for an incoming DCR-U, it MUST respond with `DCJ` and `cause=DCJ_CAUSE_KEY_NOT_FOUND`.

AC-KS-CAUSE-02: When an internal/config error prevents key use (invalid decode/duplicate), direct comm MUST fail with `DCJ_CAUSE_INTERNAL_ERROR` (or local abort if responder cannot send).

### 6.2 PDU-Level Errors (not keystore errors)

The following are NOT keystore failures but commonly co-occur:

- Missing/empty `knrpId` in received PDU => `DCJ_CAUSE_MALFORMED_PDU`.
- `knrpId` mismatch vs expected ongoing transaction context => `DCJ_CAUSE_UNEXPECTED_STATE` (or local abort) depending on state machine rules.

---

## 7. Acceptance Criteria Checklist

### 7.1 YAML Parsing / Validation

- AC-KS-PARSE-01: UE config parser accepts `prose.knrp[]` with fields `(id,key,peerId,appId?)`.
- AC-KS-PARSE-02: `key` hex decoding supports optional `0x` prefix.
- AC-KS-PARSE-03: Missing `appId` in an entry is normalized to `"default"`.
- AC-KS-PARSE-04: Invalid `key` (non-hex, wrong length) causes config validation to fail.
- AC-KS-PARSE-05: Duplicate entries for `(peerId,id,appId)` cause config validation to fail.

### 7.2 Lookup Semantics

- AC-KS-LOOKUP-02: Lookup uses precedence: exact peer match then wildcard peer match.
- AC-KS-LOOKUP-03: Lookup is stable/deterministic: given the same keystore and inputs, always returns the same key.
- AC-KS-LOOKUP-04: AppId must match exactly (after normalization); no appId wildcard.

### 7.3 Direct Comm Cause Wiring (where applicable)

- AC-KS-WIRE-01: On responder DCR-U handling, missing key MUST produce `DCJ_CAUSE_KEY_NOT_FOUND`.
- AC-KS-WIRE-02: Internal/config keystore failure MUST produce `DCJ_CAUSE_INTERNAL_ERROR`.

---

## 8. Minimum Unit Test Matrix (Local/Mock Only)

The following tests define the minimum coverage expected for PC5-DIRECTCOMM-KEYSTORE.

### 8.1 Keystore Parse/Validate Tests

1) **TEST-KS-PARSE-OK-EXACT**
   - Config: one entry with valid 32B hex.
   - Expect: parser success; entry present.

2) **TEST-KS-PARSE-OK-0X**
   - Config: `key` includes `0x` prefix.
   - Expect: success; decoded bytes match expected.

3) **TEST-KS-PARSE-FAIL-LEN**
   - Config: `key` decodes to 16 bytes.
   - Expect: validation failure.

4) **TEST-KS-PARSE-FAIL-NONHEX**
   - Config: `key: "GG"...`.
   - Expect: validation failure.

5) **TEST-KS-PARSE-FAIL-DUP**
   - Config: two entries same `(peerId,id,appId)`.
   - Expect: validation failure.

### 8.2 Lookup Tests (Precedence)

6) **TEST-KS-LOOKUP-EXACT-WINS**
   - Entries:
     - `(peerId=2, id=k1, appId=default)` => keyA
     - `(peerId=0, id=k1, appId=default)` => keyB
   - Lookup `(peerL2Id=2, knrpId=k1, appId=default)` returns keyA.

7) **TEST-KS-LOOKUP-WILDCARD-FALLBACK**
   - Entries:
     - `(peerId=0, id=k1, appId=default)` => keyB
   - Lookup `(peerL2Id=99, knrpId=k1, appId=default)` returns keyB.

8) **TEST-KS-LOOKUP-NOT-FOUND**
   - Empty keystore (or different id/appId).
   - Lookup returns `KEY_NOT_FOUND`.

9) **TEST-KS-LOOKUP-APPID-MISMATCH**
   - Entry uses `appId=dc-app-1` only.
   - Lookup with `appId=default` returns not found.

### 8.3 Wiring / Cause Mapping (Direct Comm Flow)

10) **TEST-DC-KEYSTORE-CAUSE-KEYNOTFOUND**
   - Scenario: responder receives DCR-U with unknown `knrpId`.
   - Expect: responder sends `DCJ` with `cause=DCJ_CAUSE_KEY_NOT_FOUND`.

11) **TEST-DC-KEYSTORE-CAUSE-INTERNAL**
   - Scenario: responder keystore is present but invalid (inject fixture failure / duplicate) and direct comm attempts lookup.
   - Expect: responder fails with `DCJ_CAUSE_INTERNAL_ERROR` (or local abort if cannot send).

---

## 9. Notes / Non-Goals

- This keystore spec is intentionally narrow: it exists to make PC5 direct comm security deterministic in an offline test environment.
- It is compatible with later extensions (rotation, validity windows, per-alg keys), but those are not required for this card.
