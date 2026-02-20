#include "pc5_mock.hpp"

#include <lib/crypt/crypt.hpp>

namespace nr::ue::prose
{

static void appendU16(OctetString &s, uint16_t v)
{
    s.appendOctet(static_cast<uint8_t>((v >> 8) & 0xFF));
    s.appendOctet(static_cast<uint8_t>(v & 0xFF));
}

static void appendU32(OctetString &s, uint32_t v)
{
    s.appendOctet(static_cast<uint8_t>((v >> 24) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 16) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 8) & 0xFF));
    s.appendOctet(static_cast<uint8_t>(v & 0xFF));
}

static void appendU64(OctetString &s, uint64_t v)
{
    for (int i = 7; i >= 0; --i)
        s.appendOctet(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}

static bool readU16(const OctetView &v, uint16_t &out)
{
    if (v.currentIndex() + 2 > v.totalSize())
        return false;
    out = (static_cast<uint16_t>(v.readI()) << 8) | static_cast<uint16_t>(v.readI());
    return true;
}

static bool readU32(const OctetView &v, uint32_t &out)
{
    if (v.currentIndex() + 4 > v.totalSize())
        return false;
    out = (static_cast<uint32_t>(v.readI()) << 24) | (static_cast<uint32_t>(v.readI()) << 16) |
          (static_cast<uint32_t>(v.readI()) << 8) | static_cast<uint32_t>(v.readI());
    return true;
}

static bool readU64(const OctetView &v, uint64_t &out)
{
    if (v.currentIndex() + 8 > v.totalSize())
        return false;
    out = 0;
    for (int i = 0; i < 8; ++i)
        out = (out << 8) | static_cast<uint64_t>(v.readI());
    return true;
}

bool EncodePc5MockMessage(const Pc5MockMessage &msg, OctetString &out)
{
    if (msg.appId.size() > 0xFFFF)
        return false;
    if (msg.payload.length() > 0xFFFF)
        return false;

    out.appendOctet(msg.version);
    out.appendOctet(static_cast<uint8_t>(msg.msgType));
    appendU32(out, msg.ueId);
    appendU64(out, msg.timestampMs);
    appendU32(out, msg.utcCounter);

    // Restricted discovery fields
    uint8_t flags = 0;
    if (msg.encrypted)
        flags |= 0x01;
    out.appendOctet(flags);
    out.appendOctet(msg.duckKeyId);
    appendU32(out, msg.encryptedBitsMask);

    appendU16(out, static_cast<uint16_t>(msg.appId.size()));
    for (char c : msg.appId)
        out.appendOctet(static_cast<uint8_t>(c));

    appendU16(out, static_cast<uint16_t>(msg.payload.length()));
    out.append(msg.payload);

    appendU32(out, msg.mic32);

    return true;
}

std::optional<Pc5MockMessage> DecodePc5MockMessage(const OctetView &in)
{
    Pc5MockMessage m;

    // Minimum: 1+1+4+8+4 + 1(flags)+1(duckKeyId)+4(mask) + 2(appLen) + 2(payloadLen) + 4(mic32) = 32
    if (in.totalSize() < 32)
        return std::nullopt;

    m.version = static_cast<uint8_t>(in.readI());
    m.msgType = static_cast<Pc5MsgType>(static_cast<uint8_t>(in.readI()));

    if (!readU32(in, m.ueId))
        return std::nullopt;
    if (!readU64(in, m.timestampMs))
        return std::nullopt;
    if (!readU32(in, m.utcCounter))
        return std::nullopt;

    // Restricted discovery fields
    if (in.currentIndex() + 2 > in.totalSize())
        return std::nullopt;
    uint8_t flags = static_cast<uint8_t>(in.readI());
    m.encrypted = (flags & 0x01) != 0;
    m.duckKeyId = static_cast<uint8_t>(in.readI());
    if (!readU32(in, m.encryptedBitsMask))
        return std::nullopt;

    uint16_t appLen = 0;
    if (!readU16(in, appLen))
        return std::nullopt;
    if (in.currentIndex() + appLen > in.totalSize())
        return std::nullopt;

    m.appId = in.readUtf8String(appLen);

    uint16_t payloadLen = 0;
    if (!readU16(in, payloadLen))
        return std::nullopt;
    if (in.currentIndex() + payloadLen > in.totalSize())
        return std::nullopt;

    m.payload = in.readOctetString(payloadLen);

    if (!readU32(in, m.mic32))
        return std::nullopt;

    if (in.currentIndex() != in.totalSize())
        return std::nullopt;

    return m;
}

static void appendU32BE(OctetString &s, uint32_t v)
{
    s.appendOctet(static_cast<uint8_t>((v >> 24) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 16) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 8) & 0xFF));
    s.appendOctet(static_cast<uint8_t>(v & 0xFF));
}

uint32_t ComputePc5Mic32(const OctetString &key, const Pc5MockMessage &msg)
{
    // HMAC-SHA256-128: build canonical input per AC v1 §3.2, then truncate to 4 bytes.
    // Input = version(1B) || msgType(1B) || ueId(4B,BE) || utcCounter(4B,BE) || appId(var) || payload(var)
    // Empty key is invalid for HMAC — return 0 to guarantee mismatch.
    if (key.length() == 0)
        return 0;

    OctetString input;
    input.appendOctet(msg.version);
    input.appendOctet(static_cast<uint8_t>(msg.msgType));
    appendU32BE(input, msg.ueId);
    appendU32BE(input, msg.utcCounter);
    for (char c : msg.appId)
        input.appendOctet(static_cast<uint8_t>(c));
    input.append(msg.payload);

    auto mac = crypto::HmacSha256(key, input);

    // Truncate to first 4 bytes (MIC-32)
    return (static_cast<uint32_t>(mac.data()[0]) << 24) |
           (static_cast<uint32_t>(mac.data()[1]) << 16) |
           (static_cast<uint32_t>(mac.data()[2]) << 8) |
           (static_cast<uint32_t>(mac.data()[3]));
}

bool VerifyPc5Mic32(const OctetString &key, const Pc5MockMessage &msg)
{
    return ComputePc5Mic32(key, msg) == msg.mic32;
}

} // namespace nr::ue::prose
