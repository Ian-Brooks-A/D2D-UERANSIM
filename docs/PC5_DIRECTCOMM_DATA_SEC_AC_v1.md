# PC5 DirectComm DATA_XFER Security (Integrity + Encryption) — Spec + Acceptance Criteria v1

| Field    | Value |
|----------|-------|
| Document | PC5_DIRECTCOMM_DATA_SEC_AC_v1 |
| Status   | DRAFT |
| Date     | 2026-02-19 |
| Spec Ref | 3GPP TS 33.503 V18.0.0 (PC5 direct communication security — clause 6.2; research subset) |
| Code Ref | `~/d2d/UERANSIM/src/ue/prose/pc5_direct_comm_flow.*`, `~/d2d/UERANSIM/src/lib/crypt/direct_comm_kdf.*`, `~/d2d/UERANSIM/src/lib/pc5/direct_comm_pdu.*` |

---

## 1. Scope

This document defines an implementable **PC5-only** security profile for **Direct Communication DATA_XFER** messages carried on the repo’s existing UDP mock.

It specifies:

- Integrity protection using a MIC with truncation **32 bits** (MIC-32) or **128 bits** (MIC-128)
- Optional payload encryption using **AES-128 in CTR mode (AES-CTR)**
- A concrete, deterministic **key derivation** profile (HKDF-SHA256) consistent with existing repo KDF style
- A concrete **IV/nonce format** for AES-CTR
- **Negotiation + policy constraints** and required reject causes
- **Acceptance criteria** and a **negative test matrix**

Constraints / non-goals:

- **PC5-only**, offline, local/mock provisioned keys only (**NO PC3**) 
- Interop with commercial stacks is not claimed; this is a research subset focused on deterministic tests
- The UDP mock does not provide confidentiality/integrity; the protections defined here are end-to-end at the PDU level

---

## 2. Message and Field Coverage

### 2.1 Protected message

This profile applies to DirectComm message type:

- `DATA_XFER (0x25)`

### 2.2 Integrity scope (what the MIC covers)

AC-DATA-MIC-SCOPE-01: The MIC MUST authenticate the **entire serialized DATA_XFER PDU**, excluding the MIC IE itself (MIC field treated as all-zeros for the MIC computation), including:

- Common header: `version,msgType,srcL2Id,dstL2Id,txnId,seqNum`
- All DATA_XFER IEs (including ciphertext/plaintext payload)
- Any security-related IEs present (e.g., selected alg IDs if encoded)

AC-DATA-MIC-SCOPE-02: If encryption is enabled, MIC computation MUST cover the **ciphertext** payload bytes (encrypt-then-MAC).

Rationale: Encrypt-then-MAC is robust and simple to test; it also prevents chosen-ciphertext malleability issues.

### 2.3 Encryption scope

AC-DATA-ENC-SCOPE-01: When encryption is enabled, only the `DATA_PAYLOAD` bytes are encrypted; headers and other IEs remain in cleartext.

---

## 3. Algorithms and Identifiers

### 3.1 Algorithm IDs (repo-local)

The direct-comm policy negotiation already exchanges `INT_ALG_LIST` and `ENC_ALG_LIST` and selects one per session.

Define the following IDs for DATA_XFER protection:

Integrity algorithms (`selectedIntAlg`):

- `0x00` = `INT_NULL` (no MIC)
- `0x01` = `INT_HMAC_SHA256_TRUNC` (MIC derived from HMAC-SHA256 and truncated per `micTruncBits` policy)

Encryption algorithms (`selectedEncAlg`):

- `0x00` = `ENC_NULL` (no encryption)
- `0x01` = `ENC_AES_128_CTR` (AES-128 CTR mode)

AC-DATA-ALG-01: If `selectedEncAlg==0x01`, the AES key length MUST be 128 bits.

AC-DATA-ALG-02: If `selectedIntAlg==0x01`, MIC MUST be computed as in §6 and truncated to **32** or **128** bits only.

### 3.2 MIC truncation policy

The repo’s `DirectCommPolicy` includes `micTruncBits`.

AC-DATA-MIC-TRUNC-01: `micTruncBits` MUST be either `32` or `128`.

AC-DATA-MIC-TRUNC-02: If a node is configured with any other value, it MUST fail fast (config validation) or reject the session with an internal error before sending protected DATA_XFER.

---

## 4. Key Material and Derivations (PC5-only / local-only)

### 4.1 Provisioned root

DirectComm uses a pre-provisioned (mock) master key:

- `K_NR_ProSe` (32 bytes)
- A local string identifier `knrpId`

No PC3 retrieval is allowed.

AC-DATA-KEY-ROOT-01: Implementations MUST NOT fetch or derive `K_NR_ProSe` via any network call.

### 4.2 Existing session KDF (already in repo)

This document assumes the existing KDF hierarchy (HKDF-SHA256) used by the direct-comm handshake:

- `K_sess = HKDF-SHA256(salt=K_NR_ProSe, ikm=("PC5-DC"||knrpId||nonceI||nonceR), info="K_sess", L=32)`
- `K_int  = HKDF-SHA256(salt=K_sess,      ikm="INT",                           info="K_int",  L=32)`

### 4.3 DATA_XFER encryption key

Define the session encryption key:

- `K_enc = HKDF-SHA256(salt=K_sess, ikm="ENC", info="K_enc", L=16)`

AC-DATA-KDF-ENC-01: `K_enc` MUST be derived exactly as above and MUST be 16 bytes.

AC-DATA-KDF-ENC-02: `K_enc` MUST only be considered valid after both `nonceI` and `nonceR` are known and `K_sess` is established (i.e., in ESTABLISHED state).

---

## 5. AES-CTR IV / Nonce Format

### 5.1 IV definition (normative for this repo)

For each DATA_XFER PDU, define a 16-byte AES-CTR initial counter block (IV) as:

- `IV = txnId(4B, big-endian) || seqNum(4B, big-endian) || 0x00 * 8`

Where `txnId` and `seqNum` are the fields from the DirectComm common header.

AC-DATA-IV-01: Sender and receiver MUST construct the IV exactly as above.

AC-DATA-IV-02: `seqNum` MUST be strictly increasing per sender within a session (see replay rules in §7). This ensures IV uniqueness for a fixed `(K_enc, txnId)`.

### 5.2 AES-CTR counter semantics

AC-DATA-IV-CTR-01: AES-CTR MUST treat the IV as a 128-bit big-endian counter block that is incremented by 1 per 16-byte block (standard CTR semantics).

Implementation note: Using OpenSSL EVP CTR or an equivalent library is acceptable as long as the produced ciphertext matches deterministic vectors.

---

## 6. Integrity (MIC-32 / MIC-128)

### 6.1 MIC algorithm

Define the MIC base primitive:

- `T = HMAC-SHA256(K_int, bytesToAuthenticate)`

Truncation:

- MIC-32  = last 4 bytes of `T` (least-significant 32 bits)
- MIC-128 = last 16 bytes of `T` (least-significant 128 bits)

AC-DATA-MIC-ALG-01: MIC MUST be computed using HMAC-SHA256 with key `K_int`.

AC-DATA-MIC-ALG-02: MIC truncation MUST use the **least-significant** bits (i.e., tail bytes) consistently:

- 32-bit: `T[28..31]`
- 128-bit: `T[16..31]`

### 6.2 Canonicalization: bytesToAuthenticate

Let `PDU_bytes` be the canonical serialization of the DATA_XFER PDU.

AC-DATA-MIC-CANON-01: For MIC computation/verification, the MIC IE MUST be serialized as present but all zeros (length per selected truncation), and the MIC computation MUST exclude any outer UDP framing.

AC-DATA-MIC-CANON-02: The MIC MUST be computed over the **post-encryption** bytes (if encryption enabled).

### 6.3 MIC encoding

Because the current PDU schema contains `MIC32`, this document defines a forward-compatible encoding rule:

- If `micTruncBits==32`, encode `MIC32` IE (4 bytes) and set `pdu.mic32`.
- If `micTruncBits==128`, encode a new IE `MIC128` (16 bytes). (Recommended IE tag: `0x0F`.)

AC-DATA-MIC-ENC-01: `micTruncBits==128` MUST NOT silently downshift to MIC-32; it MUST either:

- Encode MIC-128 and verify it, or
- Reject configuration/session as unsupported.

---

## 7. Anti-Replay and Ordering (seqNum)

DirectComm uses `seqNum` in the common header.

AC-DATA-REPLAY-01: Receiver MUST reject a DATA_XFER whose `seqNum` has been seen already for the tuple `(txnId, srcL2Id)`.

AC-DATA-REPLAY-02: At minimum (strict mode), receiver MUST require `seqNum > lastSeenSeqNum` per `(txnId, srcL2Id)`.

NOTE: A future card (`PC5-DIRECTCOMM-REPLAY-WINDOW`) may extend this to a sliding-window bitmap; this document remains valid under both strict and windowed replay protection.

AC-DATA-ORDER-VERIFY-01: Verification order MUST be:

1) Decode / structural validation
2) Anti-replay pre-check (optional optimization)
3) Decrypt payload (if enabled)
4) MIC verification (if enabled)
5) Anti-replay state update (only after full validation)

Rationale: Prevents replay state from being advanced by unauthenticated traffic.

---

## 8. Negotiation and Policy Constraints

### 8.1 Session negotiation impact

The handshake (DCR-U/SMC/SMC-COMP/DCA) negotiates:

- `selectedIntAlg`
- `selectedEncAlg`

AC-DATA-NEG-01: DATA_XFER sender MUST apply integrity/encryption exactly as negotiated for the session.

AC-DATA-NEG-02: Receiver MUST enforce that incoming DATA_XFER is consistent with the negotiated algorithms; if it is not, it MUST reject the PDU.

### 8.2 Required vs optional protections

Local policy includes:

- `intRequired`, `encRequired`
- `allowNullIntegrity`, `allowNullEncryption`

AC-DATA-POLICY-01: If `intRequired=true`, then `selectedIntAlg` MUST NOT be `INT_NULL`; otherwise the handshake MUST be rejected (existing cause `DCJ_CAUSE_REQUIRED_INT`).

AC-DATA-POLICY-02: If `encRequired=true`, then `selectedEncAlg` MUST NOT be `ENC_NULL`; otherwise the handshake MUST be rejected (existing cause `DCJ_CAUSE_REQUIRED_ENC`).

AC-DATA-POLICY-03: If encryption is negotiated as NULL but local policy forbids NULL encryption (`allowNullEncryption=false`), handshake MUST be rejected.

### 8.3 micTruncBits coordination

The current PDU set does not explicitly negotiate MIC truncation.

Repo constraint (normative for this subset):

- `micTruncBits` MUST be configured identically on both peers for a given test run.

AC-DATA-POLICY-MICTRUNC-01: If a receiver expects MIC-128 but receives MIC-32 (or vice-versa), it MUST reject with `DCJ_CAUSE_MIC_FAILURE` or `DCJ_CAUSE_POLICY_MISMATCH_INT`.

---

## 9. Error Causes and Required Logging

When DATA_XFER validation fails, the implementation MUST surface a stable cause.

Recommended mapping:

- Malformed TLV / missing required IE → `DCJ_CAUSE_MALFORMED_PDU`
- Key missing (no KNRP / no K_sess / no K_int/K_enc when required) → `DCJ_CAUSE_KEY_NOT_FOUND`
- MIC mismatch → `DCJ_CAUSE_MIC_FAILURE`
- Replay detected → `DCJ_CAUSE_REPLAY_DETECTED`

AC-DATA-LOG-01: On DATA_XFER rejection, log at least:

- `(srcL2Id,dstL2Id,txnId,seqNum)`
- selected algorithms
- `micTruncBits`
- reject cause

---

## 10. Acceptance Criteria (Checklist)

### 10.1 Encryption

- AC-DATA-ENC-01: If `selectedEncAlg==ENC_AES_128_CTR`, sender MUST encrypt `DATA_PAYLOAD` with AES-128-CTR using `K_enc` and `IV=txnId||seqNum||0^64`.
- AC-DATA-ENC-02: Receiver MUST decrypt using the same `K_enc` and IV derivation.
- AC-DATA-ENC-03: With encryption enabled, plaintext payload MUST NOT appear on the wire (UDP payload bytes) except as ciphertext.

### 10.2 Integrity

- AC-DATA-MIC-01: If `selectedIntAlg==INT_HMAC_SHA256_TRUNC`, sender MUST include MIC (32 or 128 bits) and receiver MUST verify it.
- AC-DATA-MIC-02: If `selectedIntAlg==INT_NULL`, MIC MUST be omitted/zero and verification skipped.
- AC-DATA-MIC-03: MIC verification MUST fail if any authenticated byte (header or ciphertext payload) is modified.

### 10.3 Combined protection

- AC-DATA-COMBO-01: When both encryption and integrity are enabled, implementation MUST use encrypt-then-MAC (MIC over ciphertext).

### 10.4 Replay

- AC-DATA-REPLAY-03: Duplicate `seqNum` for same `(txnId,srcL2Id)` MUST be rejected.

---

## 11. Test Plan (Offline / Deterministic)

All tests MUST be runnable without network key retrieval.

### 11.1 Fixed-vector unit tests

TEST-DATA-KDF-ENC-01:

- Inputs: fixed `K_sess` (32B)
- Assert: `K_enc` (16B) equals expected bytes

TEST-DATA-AES-CTR-01:

- Inputs: `K_enc` (16B), `txnId`, `seqNum`, plaintext payload
- Compute: ciphertext with IV=`txnId||seqNum||0^64`
- Assert: ciphertext equals expected bytes

TEST-DATA-MIC-32-01:

- Inputs: `K_int` (32B), canonical DATA_XFER bytes with MIC field zero (4B)
- Assert: MIC-32 equals expected

TEST-DATA-MIC-128-01:

- Inputs: `K_int` (32B), canonical DATA_XFER bytes with MIC field zero (16B)
- Assert: MIC-128 equals expected

### 11.2 Encode/decode + protect/unprotect roundtrip

TEST-DATA-E2E-01:

- Build DATA_XFER with encryption+integrity enabled
- Encode and decode
- Receiver decrypts payload and verifies MIC
- Assert: decrypted payload equals original

### 11.3 Negative test matrix (must reject)

Implementations MUST include negative cases covering at least:

- NEG-DATA-01 (tamper ciphertext): flip 1 bit in `DATA_PAYLOAD` → MIC failure
- NEG-DATA-02 (tamper header): change `seqNum` or `txnId` → MIC failure (and/or replay failure)
- NEG-DATA-03 (wrong IV): receiver uses wrong IV derivation → decrypt garbage and MIC failure
- NEG-DATA-04 (wrong K_int): receiver selects wrong KNRP / wrong session → MIC failure
- NEG-DATA-05 (wrong K_enc): receiver selects wrong session enc key → MIC failure
- NEG-DATA-06 (replay): deliver the same PDU twice → second rejected as replay
- NEG-DATA-07 (MIC trunc mismatch): sender uses MIC-32 but receiver expects MIC-128 → reject
- NEG-DATA-08 (enc required but NULL): if policy requires encryption, ensure handshake rejects before DATA stage
- NEG-DATA-09 (int required but NULL): if policy requires integrity, ensure handshake rejects before DATA stage
- NEG-DATA-10 (missing keys): configured `intRequired/encRequired` but keystore lacks KNRP → reject with KEY_NOT_FOUND

AC-DATA-TEST-NEG-01: Each negative case MUST assert both:

- rejection occurs
- correct reject cause (or stable failure class) is reported

---

## 12. Notes / Non-Goals

- This profile intentionally uses deterministic KDF inputs and a simple IV derivation to enable stable testing.
- Security note: AES-CTR requires IV uniqueness per key; this is satisfied only if `seqNum` uniqueness is enforced.
- MIC-128 support may require a PDU schema extension (new IE) if the current code only carries MIC32.
