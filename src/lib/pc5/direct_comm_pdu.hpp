//
// PC5 Unicast Direct Communication PDU encode/decode.
// Message types per D2D_TASK.md spec (TS 33.503 6.2 / TS 33.536 5.3 research subset).
// TLV encoding: Type(1B) Length(2B,BE) Value(LenB).
//

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <utils/octet_string.hpp>

namespace pc5
{

// ── Message type enum (0x20-0x2F reserved for direct comm) ──────────────

enum class DirectCommMsgType : uint8_t
{
    DCR_U     = 0x20, // DirectCommRequest (Unicast)
    SMC       = 0x21, // DirectSecurityModeCommand
    SMC_COMP  = 0x22, // DirectSecurityModeComplete
    DCA       = 0x23, // DirectCommAccept
    DCJ       = 0x24, // DirectCommReject
    DATA_XFER = 0x25, // DataTransfer
    ABORT     = 0x2F, // Abort (any direction)
};

enum class DirectCommRejectCause : uint8_t
{
    DCJ_CAUSE_MALFORMED_PDU = 1,
    DCJ_CAUSE_UNEXPECTED_STATE = 2,
    DCJ_CAUSE_POLICY_MISMATCH_INT = 3,
    DCJ_CAUSE_POLICY_MISMATCH_ENC = 4,
    DCJ_CAUSE_REQUIRED_INT = 5,
    DCJ_CAUSE_REQUIRED_ENC = 6,
    DCJ_CAUSE_MIC_FAILURE = 7,
    DCJ_CAUSE_REPLAY_DETECTED = 8,
    DCJ_CAUSE_KEY_NOT_FOUND = 9,
    DCJ_CAUSE_INTERNAL_ERROR = 10,
    DCJ_CAUSE_TIMEOUT = 11,
};

// ── TLV IE type tags ────────────────────────────────────────────────────

enum class IeTag : uint8_t
{
    KNRP_ID        = 0x01,
    NONCE_I        = 0x02,
    INT_ALG_LIST   = 0x03,
    ENC_ALG_LIST   = 0x04,
    INT_REQUIRED   = 0x05,
    ENC_REQUIRED   = 0x06,
    USER_INFO      = 0x07,
    NONCE_R        = 0x08,
    SELECTED_INT   = 0x09,
    SELECTED_ENC   = 0x0A,
    RESULT         = 0x0B,
    CAUSE          = 0x0C,
    DATA_PAYLOAD   = 0x0D,
    MIC32          = 0x0E,
    MIC128         = 0x0F,
};

// ── PDU struct ──────────────────────────────────────────────────────────

struct DirectCommPdu
{
    // Common header (18 bytes)
    uint8_t version{1};
    DirectCommMsgType msgType{DirectCommMsgType::DCR_U};
    uint32_t srcL2Id{0};
    uint32_t dstL2Id{0};
    uint32_t txnId{0};
    uint32_t seqNum{0};

    // DCR-U fields
    std::string knrpId{};
    OctetString nonceI{};                // 16B
    std::vector<uint8_t> intAlgList{};
    std::vector<uint8_t> encAlgList{};
    uint8_t intRequired{0};
    uint8_t encRequired{0};
    std::string userInfo{};

    // SMC fields
    OctetString nonceR{};                // 16B
    uint8_t selectedIntAlg{0};
    uint8_t selectedEncAlg{0};
    // knrpId reused from DCR-U fields

    // SMC-COMP fields
    uint8_t result{0};                   // 0=OK, 1=FAIL

    // DCJ / ABORT fields
    uint8_t cause{0};

    // DATA_XFER fields
    OctetString data{};

    // MIC (all messages)
    // Exactly one of these should be present on the wire when integrity != INT_NULL.
    bool mic32Present{false};
    bool mic128Present{false};
    uint32_t mic32{0};
    OctetString mic128{}; // 16B
};

// Encode PDU to binary. Returns true on success.
bool EncodeDirectCommPdu(const DirectCommPdu &pdu, OctetString &out);

// Decode PDU from binary. Returns nullopt on failure (truncated, missing required IEs).
std::optional<DirectCommPdu> DecodeDirectCommPdu(const uint8_t *data, int len);

} // namespace pc5
