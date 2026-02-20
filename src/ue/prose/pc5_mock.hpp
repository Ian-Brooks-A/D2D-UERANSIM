#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include <utils/octet_string.hpp>
#include <utils/octet_view.hpp>

namespace nr::ue::prose
{

enum class Pc5MsgType : uint8_t
{
    ANNOUNCE = 1,
    QUERY = 2,
    RESPONSE = 3,
};

struct Pc5MockMessage
{
    uint8_t version{1};
    Pc5MsgType msgType{Pc5MsgType::ANNOUNCE};
    uint32_t ueId{0};
    uint64_t timestampMs{0};
    std::string appId{};
    OctetString payload{};
    uint32_t utcCounter{0};
    uint32_t mic32{0};

    // Restricted discovery fields (TS 33.503 6.1.3.2)
    bool encrypted{false};           // true = payload encrypted with DUCK keystream
    uint8_t duckKeyId{0};            // DUCK key identifier (for key rotation)
    uint32_t encryptedBitsMask{0};   // bitmask: bit i=1 means payload byte i is encrypted
};

// Binary format (network byte order for integers):
// [0]    version (u8)
// [1]    msgType (u8)
// [2..5] ueId (u32)
// [6..13] timestampMs (u64)
// [14..17] utcCounter (u32)
// [18]   flags (u8): bit0 = encrypted
// [19]   duckKeyId (u8)
// [20..23] encryptedBitsMask (u32)
// [24..25] appIdLen (u16)
// [..] appId bytes (UTF-8)
// [..] payloadLen (u16)
// [..] payload bytes
// [last 4] mic32 (u32)

bool EncodePc5MockMessage(const Pc5MockMessage &msg, OctetString &out);
std::optional<Pc5MockMessage> DecodePc5MockMessage(const OctetView &in);

// Compute MIC-32 (HMAC-SHA256 truncated to 4 bytes) over message fields.
// Canonical input: version(1B) || msgType(1B) || ueId(4B,BE) || utcCounter(4B,BE) || appId(var) || payload(var)
uint32_t ComputePc5Mic32(const OctetString &key, const Pc5MockMessage &msg);

// Verify MIC-32 on a decoded message. Returns true if mic32 matches.
bool VerifyPc5Mic32(const OctetString &key, const Pc5MockMessage &msg);

} // namespace nr::ue::prose
