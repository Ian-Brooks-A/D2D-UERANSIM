//
// Restricted discovery confidentiality + integrity (TS 33.503 6.1.3.2 / Annex A.7).
// DUCK-based keystream for encrypting discovery payload fields.
// DUIK-based MIC (HMAC-SHA256 truncated to 32 bits).
//

#pragma once

#include <cstdint>
#include <string>
#include <utils/octet_string.hpp>

namespace crypto::disc
{

// ── DDNMF mock security material per appId ──────────────────────────────

struct DiscRestrictedMaterial
{
    std::string appId;
    OctetString duik;      // 256-bit Discovery User Integrity Key
    OctetString duck;      // 128-bit Discovery User Confidentiality Key
    uint8_t duckKeyId{0};  // Key identifier for DUCK (allows key rotation)
};

// ── DUCK keystream generation (Annex A.7 style) ─────────────────────────

// Generate a keystream block from DUCK for encrypting discovery payload fields.
// Uses HMAC-SHA256(DUCK, utcCounter(4B) || duckKeyId(1B) || "DISC-ENC") truncated
// to `length` bytes. Max 32 bytes per call.
OctetString GenerateDuckKeystream(const OctetString &duck, uint32_t utcCounter,
                                  uint8_t duckKeyId, int length);

// ── Encrypt / decrypt discovery payload fields ──────────────────────────

// Apply encrypted_bits_mask: XOR keystream with payload bytes at positions
// where the mask bit is 1. Mask is a bitmask over payload byte indices
// (bit 0 = byte 0, bit 1 = byte 1, ...). Bits beyond payload length are ignored.
// Same function for encrypt and decrypt (XOR is self-inverse).
OctetString ApplyEncryptedBitsMask(const OctetString &payload,
                                   const OctetString &keystream,
                                   uint32_t encryptedBitsMask);

// Convenience: generate keystream and apply mask in one call.
OctetString EncryptDecryptPayload(const OctetString &duck, uint32_t utcCounter,
                                  uint8_t duckKeyId, const OctetString &payload,
                                  uint32_t encryptedBitsMask);

// ── DUIK-based MIC (restricted discovery) ───────────────────────────────

// Compute MIC-32 for restricted discovery using DUIK instead of Discovery Key.
// HMAC-SHA256(DUIK, version(1B) || msgType(1B) || ueId(4B) || utcCounter(4B)
//             || duckKeyId(1B) || encryptedBitsMask(4B) || appId(var) || payload(var))
// Truncated to first 4 bytes.
uint32_t ComputeRestrictedMic32(const OctetString &duik, uint8_t version,
                                uint8_t msgType, uint32_t ueId,
                                uint32_t utcCounter, uint8_t duckKeyId,
                                uint32_t encryptedBitsMask,
                                const std::string &appId,
                                const OctetString &payload);

// Verify restricted MIC-32.
bool VerifyRestrictedMic32(const OctetString &duik, uint8_t version,
                           uint8_t msgType, uint32_t ueId,
                           uint32_t utcCounter, uint8_t duckKeyId,
                           uint32_t encryptedBitsMask,
                           const std::string &appId,
                           const OctetString &payload,
                           uint32_t expectedMic);

} // namespace crypto::disc
