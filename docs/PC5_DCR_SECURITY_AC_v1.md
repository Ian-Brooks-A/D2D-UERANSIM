# PC5 DCR Security (Privacy + Integrity) — Acceptance Criteria v1

| Field    | Value |
|----------|-------|
| Document | PC5_DCR_SECURITY_AC_v1 |
| Status   | DRAFT |
| Date     | 2026-02-19 |
| Spec Ref | 3GPP TS 33.503 V18.0.0 (clauses 6.3.5.2, 6.3.5.3, Annex A.5, Annex A.9) |
| Code Ref | `~/d2d/UERANSIM/src/ue/prose/` (PC5 relay/direct-comm control PDUs + security hooks) |

---

## 1. Scope

This document defines implementable acceptance criteria and a test plan for protecting the
Direct Communication Request (DCR) message used during UE-to-Network relay establishment,
within this repo's constraints:

- PC5-only transport (existing UDP mock)
- Local/mock pre-provisioned security material only
- NO PC3 retrieval / no online key fetch

It covers two protections mandated by TS 33.503 clause 6.3.5:

- Privacy protection of `UP-PRUK ID/CP-PRUK ID` and `RSC` in DCR (TS 33.503 6.3.5.2 + A.5)
- Integrity protection of the DCR (MIC-32) when DUIK is provisioned (TS 33.503 6.3.5.3 + A.9)

Out of scope:
- Full 3GPP TS 33.220 Annex B KDF bit-level encoding compliance (we use a documented approximation)
- Any NF integration (PKMF/DDNMF/PAnF) beyond local/mock stores

---

## 2. DCR Fields Covered by Protection

### 2.1 Protected Fields (Normative intent)

Per TS 33.503 6.3.5.2, the following DCR IEs MUST be privacy protected when restricted discovery
security parameters are present:

- `RSC` (Relay Service Code)
- `UP-PRUK ID` or `CP-PRUK ID`

Per TS 33.503 6.3.5.3, the *entire DCR message* MUST be integrity protected (MIC-32) when DUIK is
present; the MIC calculation uses the DCR message with the MIC field set to all zeros.

### 2.2 NAI Format Handling (UP-PRUK ID / CP-PRUK ID)

TS 33.503 notes that if the PRUK ID is in NAI format, encryption/decryption is performed on the
`username` part only.

AC-DCR-PRIV-NAI-01: If `prukId` contains a single '@' and both sides implement NAI handling, then:
- Encrypt/decrypt only the substring before '@' (username)
- Keep the substring from '@' to end (realm) as cleartext

AC-DCR-PRIV-NAI-02: If `prukId` does not match the simple NAI pattern, treat the whole `prukId`
string/bytes as the encryptable identifier.

Rationale: This keeps the acceptance criteria implementable in a PC5-only research subset while
preserving the privacy property intended by TS 33.503.

---

## 3. Key Material Assumptions (PC5-only / Local-only)

The implementation MUST NOT retrieve any key via PC3. All key material is local/mock.

### 3.1 Required Materials

For a given DCR, the UE may be provisioned with:

- `DUCK` (Discovery User Confidentiality Key) (preferred)
- `DUSK` (Discovery User Scrambling Key) (fallback when DUCK absent)
- `DUIK` (Discovery User Integrity Key)
- `keyId` (an implementation-defined identifier for the above material; used for selection/rotation)
- `utcCounter` (UTC-based counter, 32-bit)

AC-DCR-KEY-01: `DUCK`, `DUSK`, and `DUIK` MUST be treated as 256-bit (32-byte) keys in the mock.

AC-DCR-KEY-02: Key selection MUST follow TS 33.503 6.3.5.2/6.3.5.3:
- For privacy: `KDCR = DUCK` if present else `KDCR = DUSK` if present else privacy protection skipped
- For integrity: `KINT = DUIK` if present else integrity protection skipped

AC-DCR-KEY-03: The sender and receiver MUST select the same key material for a given DCR.
If `keyId` is present in the PDU, it MUST be used to select keys from the local/mock store.

---

## 4. Privacy Protection (TS 33.503 6.3.5.2 / Annex A.5)

### 4.1 Normative Algorithm Summary

Per TS 33.503 6.3.5.2:

1) Select `KDCR` (DUCK preferred, else DUSK; else skip).
2) Compute `Keystream = DCR confidentiality keystream` using `KDCR`, `utcCounter`, and `RSC`
   as per Annex A.5.
3) XOR keystream bits with `RSC || prukId` (RSC first, then the PRUK identifier bytes).

### 4.2 KDF Input (Annex A.5)

Annex A.5 defines inputs for the KDF (as specified in TS 33.220 Annex B):

- `FC = 0x88`
- `P0 = utcCounter`
- `L0 = 0x00 0x04`
- `P1 = RSC`
- `L1 = 0x00 0x03` (RSC length)

and:

- Input key = selected `KDCR`
- Output keystream length L = `len(RSC) + len(UP-PRUK ID)` (or username part if NAI)

### 4.3 Research-Subset KDF Approximation (Documented)

Because TS 33.220 Annex B encoding is not implemented in this repo, we define a deterministic,
self-contained approximation:

- `KDF(key, info) = HKDF-SHA256(key, salt="", info=info, outLenBytes)`
- `info = FC(1B) || utcCounter(4B,BE) || L0(2B=0x0004) || rscBytes || L1(2B=uint16 BE)`

AC-DCR-PRIV-KDF-01: The repo MUST implement a deterministic function that produces the same
keystream for the same `(KDCR, utcCounter, RSC)` inputs.

AC-DCR-PRIV-KDF-02: The keystream length MUST equal `len(rscBytes) + len(prukIdEncPartBytes)`.

NOTE: This is a research approximation; it is NOT claimed to be bit-exact TS 33.220 Annex B.

### 4.4 Encrypt/Decrypt Transform

Let:

- `rscPlain = rscBytes` (length Lr)
- `idPlain = prukIdEncPartBytes` (length Li)
- `keystream = KDF(..., outLen=Lr+Li)`

Encryption:

- `rscEnc = rscPlain XOR keystream[0:Lr]`
- `idEnc  = idPlain  XOR keystream[Lr:Lr+Li]`

Decryption is identical (XOR is involutive).

AC-DCR-PRIV-XOR-01: The first keystream segment MUST apply to RSC, the remaining segment to
`UP-PRUK ID/CP-PRUK ID` (username part if NAI).

### 4.5 Receiver RSC Match Check

Per TS 33.503 6.3.5.2: after decrypt, the relay verifies that the RSC matches the one it sent in
(discovery) and aborts PC5 direct link establishment if mismatch.

AC-DCR-RSC-01: The relay MUST compare decrypted `RSC` against its locally stored `expectedRsc`.
If mismatch, it MUST reject/abort the establishment (do not proceed to later states).

---

## 5. Integrity Protection (TS 33.503 6.3.5.3 / Annex A.9)

### 5.1 Normative Algorithm Summary

Per TS 33.503 6.3.5.3:

1) If `DUIK` exists, set `KINT = DUIK`, else skip integrity.
2) Calculate MIC using `KINT`, `utcCounter`, and the DCR message (MIC field all zeros)
   as described in Annex A.9.
3) Set MIC IE to the calculated MIC.

### 5.2 MIC-32 KDF Input (Annex A.9)

Annex A.9 defines inputs for the MIC calculation (via TS 33.220 Annex B KDF):

- `FC = 0x8B`
- `P0 = utcCounter`
- `L0 = 0x00 0x04`
- `P1 = DCR message with MIC field all zeros`
- `L1 = len(P1)`

Output:
- `MIC = 32 least significant bits of KDF output`

### 5.3 MIC Input Canonicalization Rules

AC-DCR-MIC-CANON-01: The MIC MUST be computed over the serialized DCR message where:
- All fields are serialized in stable wire order
- The MIC field bytes are present but set to `0x00 0x00 0x00 0x00` for MIC computation

AC-DCR-MIC-CANON-02: Privacy protection MUST be applied first; MIC computation MUST cover the
post-privacy-protection DCR bytes (i.e., MIC authenticates the encrypted RSC/PRUK-ID fields).

Rationale: Matches TS 33.503 6.3.5.3 statement that integrity is performed after privacy.

### 5.4 Research-Subset MIC KDF Approximation (Documented)

We use the same repo-wide KDF approximation as for other PC5 MICs:

- `KDF(key, info) = HKDF-SHA256(key, salt="", info=info, outLen=32)`
- `info = FC(1B) || utcCounter(4B,BE) || L0(2B=0x0004) || dcrBytesWithZeroMic || L1(2B=uint16 BE)`
- `MIC-32 = least-significant 32 bits of KDF output` (i.e., last 4 bytes)

AC-DCR-MIC-ALG-01: Given fixed vectors for `(DUIK, utcCounter, DCR-bytes-with-zero-mic)`, the
MIC-32 output MUST match expected test vectors.

---

## 6. Anti-Replay Semantics (PC5-only)

TS 33.503 uses a UTC-based counter for freshness; this repo enforces replay protection
consistently with the discovery anti-replay model.

### 6.1 Time Window

AC-DCR-REPLAY-WINDOW-01: If a time window is configured (MAX_OFFSET analog), the relay MUST
reject DCR where `abs(dcr.utcCounter - localNowUtcCounter) > timeWindowSec`.

### 6.2 Per-Peer Counter Tracking

AC-DCR-REPLAY-CTR-01: The relay MUST maintain `lastSeenUtcCounter` per replay key.
Recommended replay key for DCR: `(remoteL2Id, keyId)`.

AC-DCR-REPLAY-CTR-02: DCR is accepted only if `utcCounter > lastSeenUtcCounter[replayKey]`.
If `utcCounter <= lastSeenUtcCounter[replayKey]`, reject as replay.

AC-DCR-REPLAY-ORDER-01: Verification order MUST be:

1) Decode / basic structural validation
2) Privacy decrypt (if enabled)
3) RSC match check
4) MIC verification (if enabled)
5) Time-window check
6) Anti-replay counter check

Reasoning: MIC verification after decrypt ensures the receiver authenticates the privacy-protected
content; replay state is updated only on fully-validated DCR.

---

## 7. Error Causes and Required Logging

AC-DCR-ERR-01: The implementation MUST surface a stable reject/abort cause for each failure class:

- `CAUSE_MALFORMED_PDU` (decode/length/TLV issues)
- `CAUSE_KEY_NOT_FOUND` (missing DUCK/DUSK/DUIK for required protection)
- `CAUSE_RSC_MISMATCH` (decrypted RSC != expectedRsc)
- `CAUSE_MIC_FAILURE` (MIC mismatch)
- `CAUSE_TIME_WINDOW` (utcCounter outside window)
- `CAUSE_REPLAY_DETECTED` (utcCounter <= lastSeen)

AC-DCR-LOG-01: On rejection, log at least:
- peer identity (remoteL2Id)
- `keyId` (if present)
- `utcCounter`
- reject cause

---

## 8. Acceptance Criteria Checklist

### 8.1 Privacy Protection (A.5)

- AC-DCR-PRIV-01: When `DUCK` is configured, DCR MUST encrypt `RSC` and `PRUK ID` using DUCK.
- AC-DCR-PRIV-02: When `DUCK` absent but `DUSK` present, DCR MUST encrypt using DUSK.
- AC-DCR-PRIV-03: When neither DUCK nor DUSK present, privacy protection MUST be skipped and
  the PDU MUST carry plaintext RSC/PRUK-ID (research behavior per 6.3.5.2 step 1).
- AC-DCR-PRIV-04: Receiver MUST decrypt using the same key selection logic.
- AC-DCR-PRIV-05: Relay MUST abort if decrypted RSC does not equal expected discovery RSC.

### 8.2 Integrity Protection (A.9)

- AC-DCR-MIC-01: When `DUIK` is present, sender MUST compute MIC-32 with MIC field zeroed.
- AC-DCR-MIC-02: Receiver MUST recompute MIC-32 and reject if mismatch.
- AC-DCR-MIC-03: When `DUIK` is absent, MIC MUST be omitted or set to zero and verification
  skipped (consistent with 6.3.5.3 step 1).

### 8.3 Replay Protection

- AC-DCR-REPLAY-01: Reject stale/future DCR when time window enabled.
- AC-DCR-REPLAY-02: Reject duplicate or older utcCounter per replay key.

---

## 9. Test Plan (Local/Mock Only)

All tests MUST be runnable offline and deterministically.

### 9.1 Unit Tests (KDF/MIC vectors)

- TEST-DCR-KDF-01: Fixed-vector test for A.5 keystream generation:
  - Inputs: KDCR (32B), utcCounter (u32), RSC (3B)
  - Assert: keystream bytes match expected

- TEST-DCR-MIC-01: Fixed-vector test for A.9 MIC-32:
  - Inputs: DUIK (32B), utcCounter (u32), DCR-bytes-with-zero-mic
  - Assert: MIC-32 equals expected

### 9.2 Encode/Decode Roundtrip

- TEST-DCR-PDU-01: Build a DCR PDU with privacy+MIC enabled, encode, decode, verify:
  - Decrypt yields original RSC/PRUK-ID
  - MIC verifies

### 9.3 Negative Cases

- TEST-DCR-NEG-01: Tamper 1 byte of encrypted PRUK-ID => MIC failure
- TEST-DCR-NEG-02: Wrong keyId (receiver selects wrong key) => MIC failure and/or garbage decrypt
- TEST-DCR-NEG-03: RSC mismatch (after decrypt) => reject with CAUSE_RSC_MISMATCH
- TEST-DCR-NEG-04: Replay: send same DCR twice => second rejected (CAUSE_REPLAY_DETECTED)
- TEST-DCR-NEG-05: Time window: utcCounter outside window => rejected (CAUSE_TIME_WINDOW)

### 9.4 Integration Smoke

- TEST-DCR-E2E-01: 2-UE PC5-only flow reaches "DCR accepted" state with security enabled
  (privacy + MIC + anti-replay) and emits readable logs.

---

## 10. Notes / Non-Goals

- This document describes a research implementation profile.
  It is designed for deterministic testing and alignment with TS 33.503 intent, not for claiming
  interoperability with commercial 5G ProSe stacks.
