#include "direct_comm_kdf.hpp"

#include <lib/crypt/crypt.hpp>
#include <lib/crypt/relay_kdf.hpp>

namespace crypto::pc5::direct
{

static OctetString ascii(const std::string &s)
{
    return OctetString::FromArray(reinterpret_cast<const uint8_t *>(s.data()), s.size());
}

OctetString DeriveKPreInt(const OctetString &kNrProSe, const std::string &knrpId)
{
    OctetString ikm;
    ikm.append(ascii("PC5-DC-PRE"));
    ikm.append(ascii(knrpId));
    return crypto::relay::Hkdf(kNrProSe, ikm, ascii("K_pre_int"), 32);
}

OctetString DeriveKSess(const OctetString &kNrProSe, const std::string &knrpId,
                        const OctetString &nonceI, const OctetString &nonceR)
{
    OctetString ikm;
    ikm.append(ascii("PC5-DC"));
    ikm.append(ascii(knrpId));
    ikm.append(nonceI);
    ikm.append(nonceR);
    return crypto::relay::Hkdf(kNrProSe, ikm, ascii("K_sess"), 32);
}

OctetString DeriveKInt(const OctetString &kSess)
{
    return crypto::relay::Hkdf(kSess, ascii("INT"), ascii("K_int"), 32);
}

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

static void writeTlv(OctetString &s, ::pc5::IeTag tag, const uint8_t *val, uint16_t len)
{
    putU8(s, static_cast<uint8_t>(tag));
    putU16(s, len);
    if (len == 0)
        return;
    for (uint16_t i = 0; i < len; i++)
        s.appendOctet(val[i]);
}

static void writeTlvU8(OctetString &s, ::pc5::IeTag tag, uint8_t v)
{
    writeTlv(s, tag, &v, 1);
}

static void writeTlvStr(OctetString &s, ::pc5::IeTag tag, const std::string &str)
{
    writeTlv(s, tag, reinterpret_cast<const uint8_t *>(str.data()), static_cast<uint16_t>(str.size()));
}

static void writeTlvOctet(OctetString &s, ::pc5::IeTag tag, const OctetString &oct)
{
    writeTlv(s, tag, oct.data(), static_cast<uint16_t>(oct.length()));
}

static void writeTlvVecU8(OctetString &s, ::pc5::IeTag tag, const std::vector<uint8_t> &vec)
{
    if (vec.empty())
    {
        writeTlv(s, tag, nullptr, 0);
        return;
    }
    writeTlv(s, tag, vec.data(), static_cast<uint16_t>(vec.size()));
}

static OctetString BuildMicInput(const ::pc5::DirectCommPdu &pdu)
{
    OctetString input;

    // Header
    putU8(input, pdu.version);
    putU8(input, static_cast<uint8_t>(pdu.msgType));
    putU32(input, pdu.srcL2Id);
    putU32(input, pdu.dstL2Id);
    putU32(input, pdu.txnId);
    putU32(input, pdu.seqNum);

    // IEs (same order as encoder), excluding MIC
    switch (pdu.msgType)
    {
    case ::pc5::DirectCommMsgType::DCR_U:
        writeTlvStr(input, ::pc5::IeTag::KNRP_ID, pdu.knrpId);
        writeTlvOctet(input, ::pc5::IeTag::NONCE_I, pdu.nonceI);
        writeTlvVecU8(input, ::pc5::IeTag::INT_ALG_LIST, pdu.intAlgList);
        writeTlvVecU8(input, ::pc5::IeTag::ENC_ALG_LIST, pdu.encAlgList);
        writeTlvU8(input, ::pc5::IeTag::INT_REQUIRED, pdu.intRequired);
        writeTlvU8(input, ::pc5::IeTag::ENC_REQUIRED, pdu.encRequired);
        writeTlvStr(input, ::pc5::IeTag::USER_INFO, pdu.userInfo);
        break;

    case ::pc5::DirectCommMsgType::SMC:
        writeTlvOctet(input, ::pc5::IeTag::NONCE_R, pdu.nonceR);
        writeTlvU8(input, ::pc5::IeTag::SELECTED_INT, pdu.selectedIntAlg);
        writeTlvU8(input, ::pc5::IeTag::SELECTED_ENC, pdu.selectedEncAlg);
        writeTlvStr(input, ::pc5::IeTag::KNRP_ID, pdu.knrpId);
        break;

    case ::pc5::DirectCommMsgType::SMC_COMP:
        writeTlvU8(input, ::pc5::IeTag::RESULT, pdu.result);
        break;

    case ::pc5::DirectCommMsgType::DCA:
        break;

    case ::pc5::DirectCommMsgType::DCJ:
        writeTlvU8(input, ::pc5::IeTag::CAUSE, pdu.cause);
        break;

    case ::pc5::DirectCommMsgType::DATA_XFER:
        writeTlvOctet(input, ::pc5::IeTag::DATA_PAYLOAD, pdu.data);
        break;

    case ::pc5::DirectCommMsgType::ABORT:
        writeTlvU8(input, ::pc5::IeTag::CAUSE, pdu.cause);
        break;

    default:
        // Unknown type -> empty, caller treats as failure.
        break;
    }

    return input;
}

uint32_t ComputeMic32(const OctetString &kInt, const ::pc5::DirectCommPdu &pdu)
{
    if (kInt.length() == 0)
        return 0;

    OctetString input = BuildMicInput(pdu);
    if (input.length() == 0)
        return 0;

    auto mac = crypto::HmacSha256(kInt, input);

    return (static_cast<uint32_t>(mac.data()[0]) << 24) |
           (static_cast<uint32_t>(mac.data()[1]) << 16) |
           (static_cast<uint32_t>(mac.data()[2]) << 8) |
           (static_cast<uint32_t>(mac.data()[3]));
}

OctetString ComputeMic128(const OctetString &kInt, const ::pc5::DirectCommPdu &pdu)
{
    if (kInt.length() == 0)
        return {};

    OctetString input = BuildMicInput(pdu);
    if (input.length() == 0)
        return {};

    auto mac = crypto::HmacSha256(kInt, input);
    return OctetString::FromArray(mac.data(), 16);
}

bool VerifyMic32(const OctetString &kInt, const ::pc5::DirectCommPdu &pdu)
{
    if (!pdu.mic32Present)
        return false;
    return ComputeMic32(kInt, pdu) == pdu.mic32;
}

bool VerifyMic128(const OctetString &kInt, const ::pc5::DirectCommPdu &pdu)
{
    if (!pdu.mic128Present || pdu.mic128.length() != 16)
        return false;
    auto mic = ComputeMic128(kInt, pdu);
    return mic.length() == 16 && mic == pdu.mic128;
}

bool VerifyMic(const OctetString &kInt, const ::pc5::DirectCommPdu &pdu, uint8_t intAlgId)
{
    // repo-local IDs: 0x00 NULL, 0x01 MIC32, 0x02 MIC128
    if (intAlgId == 0x00)
        return true;

    if (intAlgId == 0x01)
        return VerifyMic32(kInt, pdu);

    if (intAlgId == 0x02)
        return VerifyMic128(kInt, pdu);

    return false;
}

bool SignPdu(const OctetString &kInt, ::pc5::DirectCommPdu &pdu, uint8_t intAlgId)
{
    // Enforce non-empty key when MIC required.
    if (intAlgId != 0x00 && kInt.length() == 0)
        return false;

    pdu.mic32Present = false;
    pdu.mic128Present = false;
    pdu.mic128 = {};
    pdu.mic32 = 0;

    if (intAlgId == 0x00)
        return true;

    if (intAlgId == 0x01)
    {
        pdu.mic32Present = true;
        pdu.mic32 = ComputeMic32(kInt, pdu);
        return true;
    }

    if (intAlgId == 0x02)
    {
        pdu.mic128Present = true;
        pdu.mic128 = ComputeMic128(kInt, pdu);
        return pdu.mic128.length() == 16;
    }

    return false;
}

} // namespace crypto::pc5::direct
