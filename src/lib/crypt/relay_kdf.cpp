//
// Relay KDF + protection implementation.
// HKDF-SHA256 per RFC 5869, relay key derivations per TS 33.503 style.
//

#include "relay_kdf.hpp"
#include "crypt.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace crypto::relay
{

// ── HKDF-SHA256 (RFC 5869) ──────────────────────────────────────────────

OctetString HkdfExtract(const OctetString &salt, const OctetString &ikm)
{
    // PRK = HMAC-SHA256(salt, ikm)
    // If salt is empty, use a string of HashLen zeros per RFC 5869 §2.2
    if (salt.length() == 0)
    {
        OctetString zeroSalt = OctetString::FromSpare(32);
        return crypto::HmacSha256(zeroSalt, ikm);
    }
    return crypto::HmacSha256(salt, ikm);
}

OctetString HkdfExpand(const OctetString &prk, const OctetString &info, int length)
{
    if (length <= 0 || length > 255 * 32)
        throw std::runtime_error("HkdfExpand: invalid output length");

    int n = (length + 31) / 32; // ceil(L / HashLen)
    OctetString okm;
    OctetString tPrev; // T(0) = empty

    for (int i = 1; i <= n; i++)
    {
        OctetString input;
        input.append(tPrev);
        input.append(info);
        input.appendOctet(static_cast<uint8_t>(i));

        tPrev = crypto::HmacSha256(prk, input);
        okm.append(tPrev);
    }

    return okm.subCopy(0, length);
}

OctetString Hkdf(const OctetString &salt, const OctetString &ikm, const OctetString &info, int length)
{
    auto prk = HkdfExtract(salt, ikm);
    return HkdfExpand(prk, info, length);
}

// ── Relay key derivations ───────────────────────────────────────────────

OctetString DeriveKRelay(const OctetString &kNrProSe, const std::string &relayServiceCode)
{
    // IKM = "RELAY-CP" || relayServiceCode
    OctetString ikm;
    const char *prefix = "RELAY-CP";
    for (int i = 0; prefix[i]; i++)
        ikm.appendOctet(static_cast<uint8_t>(prefix[i]));
    for (char c : relayServiceCode)
        ikm.appendOctet(static_cast<uint8_t>(c));

    OctetString info = OctetString::FromAscii("K_relay");
    return Hkdf(kNrProSe, ikm, info, 32);
}

OctetString DeriveKRelayEnc(const OctetString &kRelay)
{
    OctetString info = OctetString::FromAscii("K_relay_enc");
    return HkdfExpand(kRelay, info, 16);
}

OctetString DeriveKRelayInt(const OctetString &kRelay)
{
    OctetString info = OctetString::FromAscii("K_relay_int");
    return HkdfExpand(kRelay, info, 32);
}

// ── MIC ─────────────────────────────────────────────────────────────────

static void appendU32BE(OctetString &s, uint32_t v)
{
    s.appendOctet(static_cast<uint8_t>((v >> 24) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 16) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 8) & 0xFF));
    s.appendOctet(static_cast<uint8_t>(v & 0xFF));
}

static void appendU16BE(OctetString &s, uint16_t v)
{
    s.appendOctet(static_cast<uint8_t>((v >> 8) & 0xFF));
    s.appendOctet(static_cast<uint8_t>(v & 0xFF));
}

uint32_t ComputeRelayMic(const OctetString &kRelayInt, uint8_t msgType,
                         uint32_t srcId, uint32_t dstId, uint32_t counter,
                         const OctetString &payload)
{
    // Build HMAC input: msgType(1) || srcId(4) || dstId(4) || counter(4) || payload
    OctetString input;
    input.appendOctet(msgType);
    appendU32BE(input, srcId);
    appendU32BE(input, dstId);
    appendU32BE(input, counter);
    input.append(payload);

    auto mac = crypto::HmacSha256(kRelayInt, input);

    // Truncate to first 4 bytes (32-bit MIC)
    return (static_cast<uint32_t>(mac.data()[0]) << 24) |
           (static_cast<uint32_t>(mac.data()[1]) << 16) |
           (static_cast<uint32_t>(mac.data()[2]) << 8) |
           (static_cast<uint32_t>(mac.data()[3]));
}

bool VerifyRelayMic(const OctetString &kRelayInt, uint8_t msgType,
                    uint32_t srcId, uint32_t dstId, uint32_t counter,
                    const OctetString &payload, uint32_t expectedMic)
{
    return ComputeRelayMic(kRelayInt, msgType, srcId, dstId, counter, payload) == expectedMic;
}

// ── DCR privacy + integrity (A.5 / A.9 style) ──────────────────────────

OctetString DeriveDcrPrivacyKeystreamA5(const OctetString &duik, uint32_t utcCounter,
                                        const std::string &relayServiceCode, int length)
{
    if (length <= 0 || length > 32)
        return OctetString();
    if (duik.length() == 0)
        return OctetString::FromSpare(length);

    OctetString input;
    appendU32BE(input, utcCounter);
    appendU16BE(input, static_cast<uint16_t>(std::min<size_t>(relayServiceCode.size(), 0xFFFF)));
    for (char c : relayServiceCode)
        input.appendOctet(static_cast<uint8_t>(c));
    const char *tag = "DCR-PRIV-A5";
    for (int i = 0; tag[i]; i++)
        input.appendOctet(static_cast<uint8_t>(tag[i]));

    auto full = crypto::HmacSha256(duik, input);
    return full.subCopy(0, length);
}

OctetString ApplyDcrPrivacyXor(const OctetString &input, const OctetString &keystream)
{
    OctetString out;
    for (int i = 0; i < input.length(); i++)
    {
        uint8_t v = input.data()[i];
        if (i < keystream.length())
            v ^= keystream.data()[i];
        out.appendOctet(v);
    }
    return out;
}

uint32_t ComputeDcrMic32A9(const OctetString &duik, uint8_t keyId, uint8_t msgType,
                           uint32_t srcId, uint32_t dstId, uint32_t counter,
                           uint32_t utcCounter, const std::string &relayServiceCode,
                           const OctetString &protectedPrivacyFields)
{
    if (duik.length() == 0)
        return 0;

    OctetString input;
    input.appendOctet(keyId);
    input.appendOctet(msgType);
    appendU32BE(input, srcId);
    appendU32BE(input, dstId);
    appendU32BE(input, counter);
    appendU32BE(input, utcCounter);
    appendU16BE(input, static_cast<uint16_t>(std::min<size_t>(relayServiceCode.size(), 0xFFFF)));
    for (char c : relayServiceCode)
        input.appendOctet(static_cast<uint8_t>(c));
    input.append(protectedPrivacyFields);

    auto mac = crypto::HmacSha256(duik, input);
    return (static_cast<uint32_t>(mac.data()[0]) << 24) |
           (static_cast<uint32_t>(mac.data()[1]) << 16) |
           (static_cast<uint32_t>(mac.data()[2]) << 8) |
           (static_cast<uint32_t>(mac.data()[3]));
}

bool VerifyDcrMic32A9(const OctetString &duik, uint8_t keyId, uint8_t msgType,
                      uint32_t srcId, uint32_t dstId, uint32_t counter,
                      uint32_t utcCounter, const std::string &relayServiceCode,
                      const OctetString &protectedPrivacyFields,
                      uint32_t expectedMic)
{
    return ComputeDcrMic32A9(duik, keyId, msgType, srcId, dstId, counter,
                             utcCounter, relayServiceCode, protectedPrivacyFields) == expectedMic;
}

// ── Anti-replay ─────────────────────────────────────────────────────────

bool RelayAntiReplay::accept(uint32_t srcId, uint32_t dstId, uint32_t counter)
{
    uint64_t key = (static_cast<uint64_t>(srcId) << 32) | static_cast<uint64_t>(dstId);
    auto it = m_lastCounter.find(key);
    if (it != m_lastCounter.end())
    {
        if (counter <= it->second)
            return false; // replayed or stale
        it->second = counter;
    }
    else
    {
        m_lastCounter[key] = counter;
    }
    return true;
}

void RelayAntiReplay::reset()
{
    m_lastCounter.clear();
}

} // namespace crypto::relay
