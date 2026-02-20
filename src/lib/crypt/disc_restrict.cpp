//
// Restricted discovery confidentiality + integrity implementation.
// TS 33.503 6.1.3.2 / Annex A.7 style.
//

#include "disc_restrict.hpp"
#include "crypt.hpp"

namespace crypto::disc
{

static void appendU32BE(OctetString &s, uint32_t v)
{
    s.appendOctet(static_cast<uint8_t>((v >> 24) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 16) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 8) & 0xFF));
    s.appendOctet(static_cast<uint8_t>(v & 0xFF));
}

// ── DUCK keystream generation ───────────────────────────────────────────

OctetString GenerateDuckKeystream(const OctetString &duck, uint32_t utcCounter,
                                  uint8_t duckKeyId, int length)
{
    if (length <= 0 || length > 32)
        return OctetString();
    if (duck.length() == 0)
        return OctetString::FromSpare(length);

    // Input = utcCounter(4B,BE) || duckKeyId(1B) || "DISC-ENC"
    OctetString input;
    appendU32BE(input, utcCounter);
    input.appendOctet(duckKeyId);
    const char *tag = "DISC-ENC";
    for (int i = 0; tag[i]; i++)
        input.appendOctet(static_cast<uint8_t>(tag[i]));

    auto full = crypto::HmacSha256(duck, input);
    return full.subCopy(0, length);
}

// ── Encrypted bits mask application ─────────────────────────────────────

OctetString ApplyEncryptedBitsMask(const OctetString &payload,
                                   const OctetString &keystream,
                                   uint32_t encryptedBitsMask)
{
    OctetString result;
    int len = payload.length();
    for (int i = 0; i < len; i++)
    {
        uint8_t pb = payload.data()[i];
        if ((encryptedBitsMask & (1u << i)) && i < keystream.length())
            pb ^= keystream.data()[i];
        result.appendOctet(pb);
    }
    return result;
}

// ── Convenience encrypt/decrypt ─────────────────────────────────────────

OctetString EncryptDecryptPayload(const OctetString &duck, uint32_t utcCounter,
                                  uint8_t duckKeyId, const OctetString &payload,
                                  uint32_t encryptedBitsMask)
{
    auto ks = GenerateDuckKeystream(duck, utcCounter, duckKeyId, payload.length());
    return ApplyEncryptedBitsMask(payload, ks, encryptedBitsMask);
}

// ── DUIK-based MIC ──────────────────────────────────────────────────────

uint32_t ComputeRestrictedMic32(const OctetString &duik, uint8_t version,
                                uint8_t msgType, uint32_t ueId,
                                uint32_t utcCounter, uint8_t duckKeyId,
                                uint32_t encryptedBitsMask,
                                const std::string &appId,
                                const OctetString &payload)
{
    if (duik.length() == 0)
        return 0;

    OctetString input;
    input.appendOctet(version);
    input.appendOctet(msgType);
    appendU32BE(input, ueId);
    appendU32BE(input, utcCounter);
    input.appendOctet(duckKeyId);
    appendU32BE(input, encryptedBitsMask);
    for (char c : appId)
        input.appendOctet(static_cast<uint8_t>(c));
    input.append(payload);

    auto mac = crypto::HmacSha256(duik, input);

    return (static_cast<uint32_t>(mac.data()[0]) << 24) |
           (static_cast<uint32_t>(mac.data()[1]) << 16) |
           (static_cast<uint32_t>(mac.data()[2]) << 8) |
           (static_cast<uint32_t>(mac.data()[3]));
}

bool VerifyRestrictedMic32(const OctetString &duik, uint8_t version,
                           uint8_t msgType, uint32_t ueId,
                           uint32_t utcCounter, uint8_t duckKeyId,
                           uint32_t encryptedBitsMask,
                           const std::string &appId,
                           const OctetString &payload,
                           uint32_t expectedMic)
{
    return ComputeRestrictedMic32(duik, version, msgType, ueId, utcCounter,
                                  duckKeyId, encryptedBitsMask, appId, payload) == expectedMic;
}

} // namespace crypto::disc
