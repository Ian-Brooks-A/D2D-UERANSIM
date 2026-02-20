# PC5 DirectComm MIC-128 Option (Negotiation + Canonicalization + Vectors) — Spec + Acceptance Criteria v1

| Field    | Value |
|----------|-------|
| Document | PC5_DIRECTCOMM_MIC128_AC_v1 |
| Status   | DRAFT |
| Date     | 2026-02-20 |
| Spec Ref | 3GPP TS 33.503 V18.0.0 (PC5 direct communication security — clause 6.2; research subset) |
| Code Ref | `~/d2d/UERANSIM/src/lib/pc5/direct_comm_pdu.*`, `~/d2d/UERANSIM/src/lib/crypt/direct_comm_kdf.*`, `~/d2d/UERANSIM/src/ue/prose/pc5_direct_comm_flow.*` |

---

## 1. Scope

This document specifies how to add and verify a **MIC-128** option for **PC5 unicast Direct Communication** messages in this repo.

It covers:

- MIC algorithm: **HMAC-SHA256 truncated to 128 bits** (MIC-128)
- Canonicalization: exact **bytes-to-authenticate** for every DirectComm PDU type
- Negotiation behavior: how MIC-128 is advertised/selected and how mismatches are rejected
- Fixed test vectors (MIC-32 + MIC-128)
- Reject causes and negative test matrix

Constraints / non-goals:

- **PC5-only**. **Local/mock keys only. NO PC3** retrieval.
- This is a repo-local interoperability profile for deterministic testing; not a claim of commercial interop.

---

## 2. Terminology and Existing Baseline

- DirectComm PDUs are encoded as:
  - Common header (18 bytes)
  - Followed by TLV IEs: `Type(1B) || Length(2B, BE) || Value(L bytes)`

- Existing code computes a MIC-32 for DirectComm via HMAC-SHA256 (see `ComputeMic32()` in `direct_comm_kdf.cpp`) using a canonical input that is **not** the raw encoded PDU; it is a deterministic reconstruction of:
  - header fields
  - followed by TLVs in the same order as the encoder
  - excluding the MIC TLV itself

This document extends that approach to **MIC-128**.

---

## 3. Algorithms and IDs (repo-local)

### 3.1 Integrity algorithm IDs

Define/standardize the following integrity algorithm identifiers used in:

- `DCR_U.INT_ALG_LIST` (offered list)
- `SMC.SELECTED_INT` (selected algorithm)

Integrity algorithms:

- `0x00` = `INT_NULL` (no MIC)
- `0x01` = `INT_HMAC_SHA256_MIC32` (HMAC-SHA256, truncation to 32 bits)
- `0x02` = `INT_HMAC_SHA256_MIC128` (HMAC-SHA256, truncation to 128 bits)

AC-ALG-01: When MIC protection is enabled, the MIC primitive MUST be HMAC-SHA256.

AC-ALG-02: MIC-32 MUST be `HMAC[0..3]` (left-most 4 bytes).

AC-ALG-03: MIC-128 MUST be `HMAC[0..15]` (left-most 16 bytes).

Rationale: This aligns MIC-128 truncation with the repo’s existing MIC-32 behavior (which takes the first 4 bytes).

### 3.2 MIC IE encoding

Current DirectComm PDU schema contains `MIC32 (tag 0x0E)`.

Define an additional IE tag:

- `MIC128` IE tag = `0x0F` (value length = 16)

AC-ENC-01: If `SELECTED_INT==INT_HMAC_SHA256_MIC32`, sender MUST encode `MIC32` IE (tag `0x0E`, length `4`).

AC-ENC-02: If `SELECTED_INT==INT_HMAC_SHA256_MIC128`, sender MUST encode `MIC128` IE (tag `0x0F`, length `16`).

AC-ENC-03: Receiver MUST reject PDUs where the MIC IE tag does not match `SELECTED_INT`.

---

## 4. Negotiation Behavior

Negotiation is performed during the DirectComm handshake:

- Initiator sends `DCR_U` with:
  - `INT_ALG_LIST` (supported integrity alg IDs)
  - `INT_REQUIRED` (0/1)
- Responder replies with `SMC` with:
  - `SELECTED_INT`

### 4.1 Selection rules

AC-NEG-01: Responder MUST choose `SELECTED_INT` as the most preferred algorithm in the **intersection** of:

- initiator’s `INT_ALG_LIST`
- responder’s locally supported algorithms
- responder’s policy constraints

Preference order (strongest-first):

1. `INT_HMAC_SHA256_MIC128 (0x02)`
2. `INT_HMAC_SHA256_MIC32  (0x01)`
3. `INT_NULL              (0x00)`

AC-NEG-02: If `INT_REQUIRED==1` then `SELECTED_INT` MUST NOT be `INT_NULL`.

AC-NEG-03: If there is no valid intersection that satisfies `INT_REQUIRED` and local policy, responder MUST reject with `DCJ_CAUSE_POLICY_MISMATCH_INT` or `DCJ_CAUSE_REQUIRED_INT` (see §7).

### 4.2 Configuration knob (micTruncBits vs alg ID)

The repo has an existing config knob `micTruncBits` in `pc5_direct_comm_flow.hpp`.

This document standardizes on **algorithm IDs** for negotiation:

- MIC length is implied by `SELECTED_INT` (MIC32 vs MIC128)
- Local config MAY still limit what can be offered/accepted

AC-NEG-04: A UE configured to require MIC-128 MUST offer `0x02` in `INT_ALG_LIST` and MUST reject any session where the final `SELECTED_INT != 0x02`.

---

## 5. Canonicalization (Bytes-to-Authenticate)

### 5.1 Overview

For any DirectComm PDU, define `bytesToAuthenticate` as the following deterministic concatenation:

1) Common header fields in network byte order:

- `version` (1B)
- `msgType` (1B)
- `srcL2Id` (4B, BE)
- `dstL2Id` (4B, BE)
- `txnId`   (4B, BE)
- `seqNum`  (4B, BE)

2) Followed by the message-type-specific IEs, serialized as TLVs **in the exact same order as the encoder**, excluding any MIC IE.

AC-CANON-01: Implementations MUST build `bytesToAuthenticate` using the field/TLV order specified below. Any deviation MUST cause MIC mismatch and fail verification.

AC-CANON-02: When verifying, the receiver MUST reconstruct `bytesToAuthenticate` from the decoded PDU fields (not by reusing raw bytes), to ensure deterministic behavior even if unknown/unordered IEs are rejected.

### 5.2 Message-specific TLV order (normative)

For each `msgType`, append TLVs in this order (TLV = `Type(1B)||Len(2B,BE)||Value`):

- `DCR_U (0x20)`:
  1. `KNRP_ID`      (0x01) string
  2. `NONCE_I`      (0x02) 16B
  3. `INT_ALG_LIST` (0x03) octets
  4. `ENC_ALG_LIST` (0x04) octets
  5. `INT_REQUIRED` (0x05) 1B
  6. `ENC_REQUIRED` (0x06) 1B
  7. `USER_INFO`    (0x07) string

- `SMC (0x21)`:
  1. `NONCE_R`      (0x08) 16B
  2. `SELECTED_INT` (0x09) 1B
  3. `SELECTED_ENC` (0x0A) 1B
  4. `KNRP_ID`      (0x01) string

- `SMC_COMP (0x22)`:
  1. `RESULT`       (0x0B) 1B

- `DCA (0x23)`:
  - (no IEs)

- `DCJ (0x24)`:
  1. `CAUSE`        (0x0C) 1B

- `DATA_XFER (0x25)`:
  1. `DATA_PAYLOAD` (0x0D) octets (plaintext or ciphertext depending on selected ENC)

- `ABORT (0x2F)`:
  1. `CAUSE`        (0x0C) 1B

AC-CANON-03: The MIC MUST cover the TLV triplets (tag + length + value) exactly as constructed above.

---

## 6. MIC Computation

Let:

- `K_int` be the session integrity key (HKDF-SHA256 derived; see `DeriveKInt()`), or `K_pre_int` in pre-nonce stages if the implementation uses a pre-integrity key.
- `T = HMAC-SHA256(K_int, bytesToAuthenticate)`

Then:

- MIC-32  = `T[0..3]`
- MIC-128 = `T[0..15]`

AC-MIC-01: HMAC key MUST NOT be empty. An empty key MUST be treated as an internal error (do not accept a MIC computed under an empty key).

AC-MIC-02: Verification MUST compare the full MIC length for the selected algorithm (4 bytes for MIC32; 16 bytes for MIC128).

---

## 7. Reject Causes (DirectCommRejectCause mapping)

The following reject behaviors MUST be implemented (or validated in tests) for MIC-128 option support.

### 7.1 Negotiation / policy rejects

AC-REJ-NEG-01: If `INT_REQUIRED==1` and no non-NULL integrity algorithm can be selected, responder MUST reject with `DCJ_CAUSE_REQUIRED_INT`.

AC-REJ-NEG-02: If `SELECTED_INT` is not contained in the initiator’s `INT_ALG_LIST`, receiver MUST reject with `DCJ_CAUSE_POLICY_MISMATCH_INT`.

AC-REJ-NEG-03: If the peer selects MIC-128 but local configuration does not support MIC-128, receiver MUST reject with `DCJ_CAUSE_POLICY_MISMATCH_INT` (or `DCJ_CAUSE_INTERNAL_ERROR` if treated as a bug).

### 7.2 MIC rejects

AC-REJ-MIC-01: If a MIC-protected PDU is received without the required MIC IE, receiver MUST reject with `DCJ_CAUSE_MIC_FAILURE`.

AC-REJ-MIC-02: If the MIC IE tag/length does not match the negotiated integrity algorithm (e.g., MIC32 present when MIC128 expected, or length != 16), receiver MUST reject with `DCJ_CAUSE_MALFORMED_PDU` or `DCJ_CAUSE_MIC_FAILURE`.

AC-REJ-MIC-03: If MIC verification fails, receiver MUST reject with `DCJ_CAUSE_MIC_FAILURE` and MUST NOT transition to ESTABLISHED.

---

## 8. Fixed Test Vectors

These vectors are **repo-local** and are defined purely by the canonicalization rules in §5 and truncation rules in §6.

### 8.1 Vector A — DCR_U

Parameters:

- `K_int` (32 bytes):
  - hex: `404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f`
- PDU fields:
  - version = `0x01`
  - msgType = `0x20` (DCR_U)
  - srcL2Id = `0x11223344`
  - dstL2Id = `0x55667788`
  - txnId   = `0xA1A2A3A4`
  - seqNum  = `0x00000001`
  - KNRP_ID = ASCII `"knrp-test"`
  - NONCE_I = `000102030405060708090a0b0c0d0e0f`
  - INT_ALG_LIST = `02 01`
  - ENC_ALG_LIST = `00`
  - INT_REQUIRED = `01`
  - ENC_REQUIRED = `00`
  - USER_INFO = ASCII `"alice"`

Canonical `bytesToAuthenticate` (hex):

```
01201122334455667788a1a2a3a400000001
01 0009 6b6e72702d74657374
02 0010 000102030405060708090a0b0c0d0e0f
03 0002 0201
04 0001 00
05 0001 01
06 0001 00
07 0005 616c696365
```

Expected results:

- HMAC-SHA256:
  - `da4e79dcbc301636983c903a4b062463a8e5aaec9cddc87c4e82b4d3775fb68c`
- MIC-32 (first 4 bytes):
  - `da4e79dc`
- MIC-128 (first 16 bytes):
  - `da4e79dcbc301636983c903a4b062463`

AC-VEC-A-01: Computing MIC-128 over Vector A MUST match the expected MIC-128.

### 8.2 Vector B — DATA_XFER

Parameters:

- `K_int` (same as Vector A)
- PDU fields:
  - version = `0x01`
  - msgType = `0x25` (DATA_XFER)
  - srcL2Id = `0x11223344`
  - dstL2Id = `0x55667788`
  - txnId   = `0xA1A2A3A4`
  - seqNum  = `0x00000002`
  - DATA_PAYLOAD = ASCII `"hello-pc5"`

Canonical `bytesToAuthenticate` (hex):

```
01251122334455667788a1a2a3a400000002
0d 0009 68656c6c6f2d706335
```

Expected results:

- HMAC-SHA256:
  - `80b050d41f18d3cd1e0697b81b37679b45d7c170c78294ff2509fa694ccb40fb`
- MIC-32:
  - `80b050d4`
- MIC-128:
  - `80b050d41f18d3cd1e0697b81b37679b`

AC-VEC-B-01: Computing MIC-128 over Vector B MUST match the expected MIC-128.

---

## 9. Negative Test Matrix (must reject)

The following cases MUST be covered by unit and/or e2e tests.

### 9.1 Negotiation negatives

NT-NEG-01: Initiator sets `INT_REQUIRED=1` but offers only `INT_NULL` → responder rejects with `DCJ_CAUSE_REQUIRED_INT`.

NT-NEG-02: Responder selects `SELECTED_INT=0x02` but initiator did not offer `0x02` → initiator rejects with `DCJ_CAUSE_POLICY_MISMATCH_INT`.

### 9.2 MIC encoding negatives

NT-MIC-01: `SELECTED_INT=MIC128` but peer sends `MIC32` IE → reject `DCJ_CAUSE_MIC_FAILURE` (or `MALFORMED_PDU`).

NT-MIC-02: `SELECTED_INT=MIC128` but `MIC128` length != 16 → reject `DCJ_CAUSE_MALFORMED_PDU`.

NT-MIC-03: `INT_REQUIRED=1` and PDU missing MIC IE entirely → reject `DCJ_CAUSE_MIC_FAILURE`.

### 9.3 MIC correctness negatives

NT-MIC-04: Flip one bit in header (e.g., `seqNum`) while keeping MIC unchanged → reject `DCJ_CAUSE_MIC_FAILURE`.

NT-MIC-05: Flip one bit in any TLV value (e.g., NONCE_I) while keeping MIC unchanged → reject `DCJ_CAUSE_MIC_FAILURE`.

NT-MIC-06: Reorder TLVs on the wire in a way that still decodes (if decoder allows) → MUST reject as malformed OR MUST lead to MIC mismatch and reject.

### 9.4 Parser / structural negatives

NT-PDU-01: Duplicate MIC IE (two MIC128 TLVs) → reject as malformed.

NT-PDU-02: Unknown MIC tag while integrity required → reject.

---

## 10. Acceptance Criteria Summary (Checklist)

- [ ] AC-ALG-01..03 implemented: algorithm IDs + truncation semantics
- [ ] AC-ENC-01..03 implemented: MIC128 IE encoding/decoding rules
- [ ] AC-NEG-01..04 implemented: negotiation/selection/reject behavior
- [ ] AC-CANON-01..03 implemented: canonicalization and coverage
- [ ] AC-MIC-01..02 implemented: HMAC computation + length-aware verify
- [ ] AC-REJ-* implemented: correct reject causes for mismatches
- [ ] AC-VEC-A-01 and AC-VEC-B-01: deterministic vectors pass
- [ ] NT-* negative tests present and passing
