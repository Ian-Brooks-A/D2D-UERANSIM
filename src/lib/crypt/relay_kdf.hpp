//
// Relay KDF + protection for ProSe control-plane relay messages.
// HKDF-SHA256 derivations per TS 33.503 / TS 33.536 style.
// HMAC-SHA256 truncated MIC + anti-replay counter.
//

#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <utils/octet_string.hpp>

namespace crypto::relay
{

// ── HKDF-SHA256 (RFC 5869) ──────────────────────────────────────────────

// HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
OctetString HkdfExtract(const OctetString &salt, const OctetString &ikm);

// HKDF-Expand: OKM = T(1) || T(2) || ... truncated to length bytes
OctetString HkdfExpand(const OctetString &prk, const OctetString &info, int length);

// Full HKDF: Extract then Expand
OctetString Hkdf(const OctetString &salt, const OctetString &ikm, const OctetString &info, int length);

// ── Relay key derivations (TS 33.503 inspired) ─────────────────────────

// Derive K_relay from K_NR_ProSe (master key) + relay service code.
// K_relay = HKDF(salt=K_NR_ProSe, ikm="RELAY-CP" || relayServiceCode, info="K_relay", len=32)
OctetString DeriveKRelay(const OctetString &kNrProSe, const std::string &relayServiceCode);

// Derive K_relay_enc (encryption key) from K_relay.
OctetString DeriveKRelayEnc(const OctetString &kRelay);

// Derive K_relay_int (integrity key) from K_relay.
OctetString DeriveKRelayInt(const OctetString &kRelay);

// ── MIC for relay control messages ──────────────────────────────────────

// Compute 4-byte MIC over relay control message fields using HMAC-SHA256 truncated to 32 bits.
// Input to HMAC: msgType(1) || srcId(4) || dstId(4) || counter(4) || payload
uint32_t ComputeRelayMic(const OctetString &kRelayInt, uint8_t msgType,
                         uint32_t srcId, uint32_t dstId, uint32_t counter,
                         const OctetString &payload);

// Verify MIC. Returns true if computed MIC matches expected.
bool VerifyRelayMic(const OctetString &kRelayInt, uint8_t msgType,
                    uint32_t srcId, uint32_t dstId, uint32_t counter,
                    const OctetString &payload, uint32_t expectedMic);

// ── DCR privacy + integrity (TS 33.503 Annex A.5 / Annex A.9 style) ───

OctetString DeriveDcrPrivacyKeystreamA5(const OctetString &duik, uint32_t utcCounter,
                                        const std::string &relayServiceCode, int length);

OctetString ApplyDcrPrivacyXor(const OctetString &input, const OctetString &keystream);

uint32_t ComputeDcrMic32A9(const OctetString &duik, uint8_t keyId, uint8_t msgType,
                           uint32_t srcId, uint32_t dstId, uint32_t counter,
                           uint32_t utcCounter, const std::string &relayServiceCode,
                           const OctetString &protectedPrivacyFields);

bool VerifyDcrMic32A9(const OctetString &duik, uint8_t keyId, uint8_t msgType,
                      uint32_t srcId, uint32_t dstId, uint32_t counter,
                      uint32_t utcCounter, const std::string &relayServiceCode,
                      const OctetString &protectedPrivacyFields,
                      uint32_t expectedMic);

// ── Anti-replay tracker ─────────────────────────────────────────────────

class RelayAntiReplay
{
  public:
    // Accept a message from (srcId, dstId) with given counter.
    // Returns true if accepted (counter is strictly greater than last seen).
    // Returns false if replayed or stale.
    bool accept(uint32_t srcId, uint32_t dstId, uint32_t counter);

    // Reset all state.
    void reset();

  private:
    // Key: (srcId << 32) | dstId -> last accepted counter
    std::unordered_map<uint64_t, uint32_t> m_lastCounter;
};

} // namespace crypto::relay
