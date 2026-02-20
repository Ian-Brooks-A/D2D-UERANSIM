//
// PC5 Unicast Direct Communication PDU encode/decode.
// TLV encoding: Type(1B) Length(2B,BE) Value(LenB).
//

#include "direct_comm_pdu.hpp"

#include <cstring>

namespace pc5
{

// ── Helpers ─────────────────────────────────────────────────────────────

static void putU8(OctetString &s, uint8_t v) { s.appendOctet(v); }

static void putU16(OctetString &s, uint16_t v)
{
    s.appendOctet(static_cast<uint8_t>((v >> 8) & 0xFF));
    s.appendOctet(static_cast<uint8_t>(v & 0xFF));
}

static void putU32(OctetString &s, uint32_t v)
{
    s.appendOctet(static_cast<uint8_t>((v >> 24) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 16) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 8) & 0xFF));
    s.appendOctet(static_cast<uint8_t>(v & 0xFF));
}

static uint32_t getU32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static uint16_t getU16(const uint8_t *p)
{
    return (uint16_t(p[0]) << 8) | uint16_t(p[1]);
}

// Write a TLV: tag(1B) + length(2B,BE) + value
static void writeTlv(OctetString &s, IeTag tag, const uint8_t *val, uint16_t len)
{
    putU8(s, static_cast<uint8_t>(tag));
    putU16(s, len);
    for (uint16_t i = 0; i < len; i++)
        s.appendOctet(val[i]);
}

static void writeTlvU8(OctetString &s, IeTag tag, uint8_t v)
{
    writeTlv(s, tag, &v, 1);
}

static void writeTlvU32(OctetString &s, IeTag tag, uint32_t v)
{
    uint8_t buf[4];
    buf[0] = (v >> 24) & 0xFF;
    buf[1] = (v >> 16) & 0xFF;
    buf[2] = (v >> 8) & 0xFF;
    buf[3] = v & 0xFF;
    writeTlv(s, tag, buf, 4);
}

static void writeTlvStr(OctetString &s, IeTag tag, const std::string &str)
{
    writeTlv(s, tag, reinterpret_cast<const uint8_t *>(str.data()),
             static_cast<uint16_t>(str.size()));
}

static void writeTlvOctet(OctetString &s, IeTag tag, const OctetString &oct)
{
    writeTlv(s, tag, oct.data(), static_cast<uint16_t>(oct.length()));
}

static void writeTlvVecU8(OctetString &s, IeTag tag, const std::vector<uint8_t> &vec)
{
    writeTlv(s, tag, vec.data(), static_cast<uint16_t>(vec.size()));
}

// ── Common header size ──────────────────────────────────────────────────

static constexpr int COMMON_HDR_SIZE = 18; // version(1)+msgType(1)+srcL2Id(4)+dstL2Id(4)+txnId(4)+seqNum(4)

// ── Encode ──────────────────────────────────────────────────────────────

static void encodeHeader(const DirectCommPdu &pdu, OctetString &out)
{
    putU8(out, pdu.version);
    putU8(out, static_cast<uint8_t>(pdu.msgType));
    putU32(out, pdu.srcL2Id);
    putU32(out, pdu.dstL2Id);
    putU32(out, pdu.txnId);
    putU32(out, pdu.seqNum);
}

bool EncodeDirectCommPdu(const DirectCommPdu &pdu, OctetString &out)
{
    encodeHeader(pdu, out);

    switch (pdu.msgType)
    {
    case DirectCommMsgType::DCR_U:
        writeTlvStr(out, IeTag::KNRP_ID, pdu.knrpId);
        writeTlvOctet(out, IeTag::NONCE_I, pdu.nonceI);
        writeTlvVecU8(out, IeTag::INT_ALG_LIST, pdu.intAlgList);
        writeTlvVecU8(out, IeTag::ENC_ALG_LIST, pdu.encAlgList);
        writeTlvU8(out, IeTag::INT_REQUIRED, pdu.intRequired);
        writeTlvU8(out, IeTag::ENC_REQUIRED, pdu.encRequired);
        writeTlvStr(out, IeTag::USER_INFO, pdu.userInfo);
        break;

    case DirectCommMsgType::SMC:
        writeTlvOctet(out, IeTag::NONCE_R, pdu.nonceR);
        writeTlvU8(out, IeTag::SELECTED_INT, pdu.selectedIntAlg);
        writeTlvU8(out, IeTag::SELECTED_ENC, pdu.selectedEncAlg);
        writeTlvStr(out, IeTag::KNRP_ID, pdu.knrpId);
        break;

    case DirectCommMsgType::SMC_COMP:
        writeTlvU8(out, IeTag::RESULT, pdu.result);
        break;

    case DirectCommMsgType::DCA:
        // No additional IEs required
        break;

    case DirectCommMsgType::DCJ:
        writeTlvU8(out, IeTag::CAUSE, pdu.cause);
        break;

    case DirectCommMsgType::DATA_XFER:
        writeTlvOctet(out, IeTag::DATA_PAYLOAD, pdu.data);
        break;

    case DirectCommMsgType::ABORT:
        writeTlvU8(out, IeTag::CAUSE, pdu.cause);
        break;

    default:
        return false;
    }

    // MIC is always last TLV
    if (pdu.mic128Present || pdu.mic128.length() == 16)
    {
        writeTlvOctet(out, IeTag::MIC128, pdu.mic128);
    }
    else
    {
        writeTlvU32(out, IeTag::MIC32, pdu.mic32);
    }
    return true;
}

// ── Decode ──────────────────────────────────────────────────────────────

std::optional<DirectCommPdu> DecodeDirectCommPdu(const uint8_t *data, int len)
{
    if (len < COMMON_HDR_SIZE)
        return std::nullopt;

    DirectCommPdu pdu;
    int pos = 0;

    pdu.version = data[pos++];
    pdu.msgType = static_cast<DirectCommMsgType>(data[pos++]);
    pdu.srcL2Id = getU32(data + pos); pos += 4;
    pdu.dstL2Id = getU32(data + pos); pos += 4;
    pdu.txnId   = getU32(data + pos); pos += 4;
    pdu.seqNum  = getU32(data + pos); pos += 4;

    // Track which IEs we've seen (for duplicate rejection)
    bool seen[256] = {};

    // Parse TLVs
    while (pos < len)
    {
        if (pos + 3 > len) // need at least tag(1) + len(2)
            return std::nullopt;

        uint8_t tag = data[pos++];
        uint16_t tlvLen = getU16(data + pos); pos += 2;

        if (pos + tlvLen > len) // value would exceed buffer
            return std::nullopt;

        // Duplicate IE rejection
        if (seen[tag])
            return std::nullopt;
        seen[tag] = true;

        const uint8_t *val = data + pos;
        pos += tlvLen;

        switch (static_cast<IeTag>(tag))
        {
        case IeTag::KNRP_ID:
            pdu.knrpId = std::string(reinterpret_cast<const char *>(val), tlvLen);
            break;
        case IeTag::NONCE_I:
            pdu.nonceI = OctetString::FromArray(val, tlvLen);
            break;
        case IeTag::INT_ALG_LIST:
            pdu.intAlgList.assign(val, val + tlvLen);
            break;
        case IeTag::ENC_ALG_LIST:
            pdu.encAlgList.assign(val, val + tlvLen);
            break;
        case IeTag::INT_REQUIRED:
            if (tlvLen != 1) return std::nullopt;
            pdu.intRequired = val[0];
            break;
        case IeTag::ENC_REQUIRED:
            if (tlvLen != 1) return std::nullopt;
            pdu.encRequired = val[0];
            break;
        case IeTag::USER_INFO:
            pdu.userInfo = std::string(reinterpret_cast<const char *>(val), tlvLen);
            break;
        case IeTag::NONCE_R:
            pdu.nonceR = OctetString::FromArray(val, tlvLen);
            break;
        case IeTag::SELECTED_INT:
            if (tlvLen != 1) return std::nullopt;
            pdu.selectedIntAlg = val[0];
            break;
        case IeTag::SELECTED_ENC:
            if (tlvLen != 1) return std::nullopt;
            pdu.selectedEncAlg = val[0];
            break;
        case IeTag::RESULT:
            if (tlvLen != 1) return std::nullopt;
            pdu.result = val[0];
            break;
        case IeTag::CAUSE:
            if (tlvLen != 1) return std::nullopt;
            pdu.cause = val[0];
            break;
        case IeTag::DATA_PAYLOAD:
            pdu.data = OctetString::FromArray(val, tlvLen);
            break;
        case IeTag::MIC32:
            if (tlvLen != 4) return std::nullopt;
            pdu.mic32Present = true;
            pdu.mic32 = getU32(val);
            break;
        case IeTag::MIC128:
            if (tlvLen != 16) return std::nullopt;
            pdu.mic128Present = true;
            pdu.mic128 = OctetString::FromArray(val, tlvLen);
            break;
        default:
            // Unknown IE: tolerate (skip)
            break;
        }
    }

    // MIC structural sanity: at most one MIC IE.
    if (pdu.mic32Present && pdu.mic128Present)
        return std::nullopt;

    // Validate required IEs per message type
    switch (pdu.msgType)
    {
    case DirectCommMsgType::DCR_U:
        if (!seen[static_cast<uint8_t>(IeTag::KNRP_ID)])   return std::nullopt;
        if (!seen[static_cast<uint8_t>(IeTag::NONCE_I)])    return std::nullopt;
        if (!seen[static_cast<uint8_t>(IeTag::INT_ALG_LIST)]) return std::nullopt;
        if (!seen[static_cast<uint8_t>(IeTag::ENC_ALG_LIST)]) return std::nullopt;
        if (!seen[static_cast<uint8_t>(IeTag::INT_REQUIRED)]) return std::nullopt;
        if (!seen[static_cast<uint8_t>(IeTag::ENC_REQUIRED)]) return std::nullopt;
        if (!seen[static_cast<uint8_t>(IeTag::USER_INFO)])  return std::nullopt;
        break;

    case DirectCommMsgType::SMC:
        if (!seen[static_cast<uint8_t>(IeTag::NONCE_R)])      return std::nullopt;
        if (!seen[static_cast<uint8_t>(IeTag::SELECTED_INT)])  return std::nullopt;
        if (!seen[static_cast<uint8_t>(IeTag::SELECTED_ENC)])  return std::nullopt;
        if (!seen[static_cast<uint8_t>(IeTag::KNRP_ID)])      return std::nullopt;
        break;

    case DirectCommMsgType::SMC_COMP:
        if (!seen[static_cast<uint8_t>(IeTag::RESULT)]) return std::nullopt;
        break;

    case DirectCommMsgType::DCA:
        // No required IEs beyond header + MIC
        break;

    case DirectCommMsgType::DCJ:
        if (!seen[static_cast<uint8_t>(IeTag::CAUSE)]) return std::nullopt;
        break;

    case DirectCommMsgType::DATA_XFER:
        if (!seen[static_cast<uint8_t>(IeTag::DATA_PAYLOAD)]) return std::nullopt;
        break;

    case DirectCommMsgType::ABORT:
        if (!seen[static_cast<uint8_t>(IeTag::CAUSE)]) return std::nullopt;
        break;

    default:
        return std::nullopt;
    }

    return pdu;
}

} // namespace pc5
