#include "relay_flow.hpp"

#include <chrono>
#include <cstring>

#include <utils/random.hpp>

namespace nr::ue::prose
{

// ── Step name ───────────────────────────────────────────────────────────

const char *RelayStepName(RelayStep s)
{
    switch (s)
    {
    case RelayStep::IDLE:          return "IDLE";
    case RelayStep::DISCOVERY:     return "DISCOVERY";
    case RelayStep::AUTH_REQUEST:  return "AUTH_REQUEST";
    case RelayStep::AUTH_RESPONSE: return "AUTH_RESPONSE";
    case RelayStep::SECURED:       return "SECURED";
    case RelayStep::ESTABLISHED:   return "ESTABLISHED";
    case RelayStep::FAILED:        return "FAILED";
    default:                       return "UNKNOWN";
    }
}

// ── PDU encode/decode ───────────────────────────────────────────────────

static void putU8(OctetString &s, uint8_t v) { s.appendOctet(v); }

static void putU32(OctetString &s, uint32_t v)
{
    s.appendOctet(static_cast<uint8_t>((v >> 24) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 16) & 0xFF));
    s.appendOctet(static_cast<uint8_t>((v >> 8) & 0xFF));
    s.appendOctet(static_cast<uint8_t>(v & 0xFF));
}

static void putU16(OctetString &s, uint16_t v)
{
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

bool EncodeRelaySignalPdu(const RelaySignalPdu &pdu, OctetString &out)
{
    // Format: msgType(1) | srcUeId(4) | dstUeId(4) | counter(4) |
    //         svcCodeLen(2) | svcCode(...) | keyId(1) | utcCounter(4) |
    //         nonceLen(2) | nonce(...) | mic(4)
    putU8(out, static_cast<uint8_t>(pdu.relayMsgType));
    putU32(out, pdu.srcUeId);
    putU32(out, pdu.dstUeId);
    putU32(out, pdu.counter);

    if (pdu.relayServiceCode.size() > 0xFFFF)
        return false;
    putU16(out, static_cast<uint16_t>(pdu.relayServiceCode.size()));
    for (char c : pdu.relayServiceCode)
        out.appendOctet(static_cast<uint8_t>(c));

    putU8(out, pdu.keyId);
    putU32(out, pdu.utcCounter);

    int nonceLen = pdu.nonce.length();
    if (nonceLen > 0xFFFF)
        return false;
    putU16(out, static_cast<uint16_t>(nonceLen));
    out.append(pdu.nonce);

    putU32(out, pdu.mic);
    return true;
}

bool DecodeRelaySignalPdu(const uint8_t *data, int len, RelaySignalPdu &out)
{
    // Minimum: 1+4+4+4+2+1+4+2+4 = 26 (empty svc + empty nonce)
    if (len < 26)
        return false;

    int pos = 0;
    out.relayMsgType = static_cast<RelayMsgType>(data[pos++]);
    // Reject unknown message types early
    if (out.relayMsgType != RelayMsgType::DIRECT_COMM_REQUEST &&
        out.relayMsgType != RelayMsgType::DIRECT_COMM_ACCEPT &&
        out.relayMsgType != RelayMsgType::RELAY_ANNOUNCE)
        return false;
    out.srcUeId = getU32(data + pos); pos += 4;
    out.dstUeId = getU32(data + pos); pos += 4;
    out.counter = getU32(data + pos); pos += 4;

    if (pos + 2 > len) return false;
    uint16_t svcLen = getU16(data + pos); pos += 2;
    if (pos + svcLen > len) return false;
    out.relayServiceCode = std::string(reinterpret_cast<const char *>(data + pos), svcLen);
    pos += svcLen;

    if (pos + 1 + 4 > len) return false;
    out.keyId = data[pos++];
    out.utcCounter = getU32(data + pos); pos += 4;

    if (pos + 2 > len) return false;
    uint16_t nonceLen = getU16(data + pos); pos += 2;
    if (pos + nonceLen > len) return false;
    out.nonce = OctetString::FromArray(data + pos, nonceLen);
    pos += nonceLen;

    if (pos + 4 > len) return false;
    out.mic = getU32(data + pos); pos += 4;

    return pos == len;
}

// ── Helpers ─────────────────────────────────────────────────────────────

static uint64_t nowMs()
{
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

// ── RelayFlowEngine ─────────────────────────────────────────────────────

RelayFlowEngine::RelayFlowEngine(RelayUeContext &&ctx) : m_ctx(std::move(ctx))
{
}

RelayStep RelayFlowEngine::currentStep() const
{
    std::lock_guard<std::mutex> lk(m_mtx);
    return m_ctx.step;
}

const RelayUeContext &RelayFlowEngine::context() const
{
    return m_ctx;
}

std::vector<RelayStepTransition> RelayFlowEngine::transitions() const
{
    std::lock_guard<std::mutex> lk(m_mtx);
    return m_ctx.transitions;
}

void RelayFlowEngine::transition(RelayStep to)
{
    RelayStepTransition t;
    t.ueId = m_ctx.ueId;
    t.from = m_ctx.step;
    t.to = to;
    t.timestampMs = nowMs();
    m_ctx.transitions.push_back(t);
    m_ctx.step = to;
}

OctetString RelayFlowEngine::generateNonce()
{
    OctetString n;
    for (int i = 0; i < 16; i++)
        n.appendOctet(static_cast<uint8_t>(rand() & 0xFF));
    return n;
}

void RelayFlowEngine::deriveKeys()
{
    m_ctx.kRelay = crypto::relay::DeriveKRelay(m_ctx.kNrProSe, m_ctx.relayServiceCode);
    m_ctx.kRelayEnc = crypto::relay::DeriveKRelayEnc(m_ctx.kRelay);
    m_ctx.kRelayInt = crypto::relay::DeriveKRelayInt(m_ctx.kRelay);
}

// ── Relay UE: start announce (IDLE -> DISCOVERY) ────────────────────────

bool RelayFlowEngine::startAnnounce(RelaySignalPdu &outPdu)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    if (m_ctx.step != RelayStep::IDLE)
        return false;
    if (!m_ctx.isRelay)
        return false;

    m_ctx.localNonce = generateNonce();

    outPdu.relayMsgType = RelayMsgType::RELAY_ANNOUNCE;
    outPdu.srcUeId = m_ctx.ueId;
    outPdu.dstUeId = 0; // broadcast
    outPdu.counter = ++m_ctx.txCounter;
    outPdu.relayServiceCode = m_ctx.relayServiceCode;
    outPdu.keyId = 0;
    outPdu.utcCounter = 0;
    outPdu.nonce = m_ctx.localNonce.copy();
    outPdu.mic = 0; // announce is unsigned

    transition(RelayStep::DISCOVERY);
    return true;
}

// ── Remote UE: handle announce (IDLE -> DISCOVERY) ──────────────────────

bool RelayFlowEngine::handleAnnounce(const RelaySignalPdu &announce)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    if (m_ctx.step != RelayStep::IDLE)
        return false;
    if (m_ctx.isRelay)
        return false;
    if (announce.relayMsgType != RelayMsgType::RELAY_ANNOUNCE)
        return false;
    if (announce.nonce.length() != 16)
        return false;

    m_ctx.peerUeId = announce.srcUeId;
    m_ctx.peerNonce = announce.nonce.copy();
    m_ctx.relayServiceCode = announce.relayServiceCode;

    transition(RelayStep::DISCOVERY);
    return true;
}

// ── Remote UE: send DirectCommRequest (DISCOVERY -> AUTH_REQUEST) ───────

bool RelayFlowEngine::sendDirectCommRequest(RelaySignalPdu &outReq)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    if (m_ctx.step != RelayStep::DISCOVERY)
        return false;
    if (m_ctx.isRelay)
        return false;

    // Derive keys before sending request (need kRelayInt for MIC)
    deriveKeys();

    m_ctx.localNonce = generateNonce();

    outReq.relayMsgType = RelayMsgType::DIRECT_COMM_REQUEST;
    outReq.srcUeId = m_ctx.ueId;
    outReq.dstUeId = m_ctx.peerUeId;
    outReq.counter = ++m_ctx.txCounter;
    outReq.relayServiceCode = m_ctx.relayServiceCode;
    outReq.keyId = m_ctx.dUikKeyId;
    outReq.utcCounter = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());

    OctetString privacyPlain = m_ctx.localNonce.copy();
    if (m_ctx.dUik.length() > 0)
    {
        auto ks = crypto::relay::DeriveDcrPrivacyKeystreamA5(m_ctx.dUik, outReq.utcCounter,
                                                              outReq.relayServiceCode, privacyPlain.length());
        outReq.nonce = crypto::relay::ApplyDcrPrivacyXor(privacyPlain, ks);
    }
    else
    {
        outReq.nonce = privacyPlain.copy();
    }

    // Compute MIC over protected privacy fields
    OctetString micPayload;
    micPayload.append(outReq.nonce);
    micPayload.append(m_ctx.peerNonce);
    if (m_ctx.dUik.length() > 0)
    {
        outReq.mic = crypto::relay::ComputeDcrMic32A9(
            m_ctx.dUik, outReq.keyId, static_cast<uint8_t>(outReq.relayMsgType),
            outReq.srcUeId, outReq.dstUeId, outReq.counter, outReq.utcCounter,
            outReq.relayServiceCode, micPayload);
    }
    else
    {
        outReq.mic = crypto::relay::ComputeRelayMic(
            m_ctx.kRelayInt,
            static_cast<uint8_t>(outReq.relayMsgType),
            outReq.srcUeId, outReq.dstUeId, outReq.counter,
            micPayload);
    }

    transition(RelayStep::AUTH_REQUEST);
    return true;
}

// ── Relay UE: handle DirectCommRequest (DISCOVERY -> AUTH_RESPONSE) ─────

bool RelayFlowEngine::handleDirectCommRequest(const RelaySignalPdu &req, RelaySignalPdu &outAccept)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    if (m_ctx.step != RelayStep::DISCOVERY)
        return false;
    if (!m_ctx.isRelay)
        return false;
    if (req.relayMsgType != RelayMsgType::DIRECT_COMM_REQUEST)
        return false;
    if (req.nonce.length() != 16)
        return false;
    if (m_ctx.localNonce.length() != 16)
        return false;

    m_ctx.peerUeId = req.srcUeId;

    // Derive keys
    deriveKeys();

    // Verify incoming MIC
    OctetString micPayload;
    micPayload.append(req.nonce);
    micPayload.append(m_ctx.localNonce);

    if (m_ctx.dUik.length() > 0)
    {
        if (req.keyId != m_ctx.dUikKeyId)
        {
            transition(RelayStep::FAILED);
            return false;
        }
        if (!crypto::relay::VerifyDcrMic32A9(
                m_ctx.dUik, req.keyId, static_cast<uint8_t>(req.relayMsgType),
                req.srcUeId, req.dstUeId, req.counter, req.utcCounter,
                req.relayServiceCode, micPayload, req.mic))
        {
            transition(RelayStep::FAILED);
            return false;
        }

        auto ks = crypto::relay::DeriveDcrPrivacyKeystreamA5(m_ctx.dUik, req.utcCounter,
                                                              req.relayServiceCode, req.nonce.length());
        m_ctx.peerNonce = crypto::relay::ApplyDcrPrivacyXor(req.nonce, ks);
    }
    else
    {
        if (!crypto::relay::VerifyRelayMic(
                m_ctx.kRelayInt,
                static_cast<uint8_t>(req.relayMsgType),
                req.srcUeId, req.dstUeId, req.counter,
                micPayload, req.mic))
        {
            transition(RelayStep::FAILED);
            return false;
        }
        m_ctx.peerNonce = req.nonce.copy();
    }

    // Anti-replay
    if (!m_ctx.antiReplay.accept(req.srcUeId, req.dstUeId, req.counter))
    {
        transition(RelayStep::FAILED);
        return false;
    }

    transition(RelayStep::AUTH_RESPONSE);

    // Build accept
    outAccept.relayMsgType = RelayMsgType::DIRECT_COMM_ACCEPT;
    outAccept.srcUeId = m_ctx.ueId;
    outAccept.dstUeId = m_ctx.peerUeId;
    outAccept.counter = ++m_ctx.txCounter;
    outAccept.relayServiceCode = m_ctx.relayServiceCode;
    outAccept.keyId = m_ctx.dUikKeyId;
    outAccept.utcCounter = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());

    OctetString acceptPrivacyPlain = m_ctx.localNonce.copy();
    if (m_ctx.dUik.length() > 0)
    {
        auto ks = crypto::relay::DeriveDcrPrivacyKeystreamA5(m_ctx.dUik, outAccept.utcCounter,
                                                              outAccept.relayServiceCode, acceptPrivacyPlain.length());
        outAccept.nonce = crypto::relay::ApplyDcrPrivacyXor(acceptPrivacyPlain, ks);
    }
    else
    {
        outAccept.nonce = acceptPrivacyPlain.copy();
    }

    OctetString acceptMicPayload;
    acceptMicPayload.append(outAccept.nonce);
    acceptMicPayload.append(m_ctx.peerNonce);
    if (m_ctx.dUik.length() > 0)
    {
        outAccept.mic = crypto::relay::ComputeDcrMic32A9(
            m_ctx.dUik, outAccept.keyId, static_cast<uint8_t>(outAccept.relayMsgType),
            outAccept.srcUeId, outAccept.dstUeId, outAccept.counter, outAccept.utcCounter,
            outAccept.relayServiceCode, acceptMicPayload);
    }
    else
    {
        outAccept.mic = crypto::relay::ComputeRelayMic(
            m_ctx.kRelayInt,
            static_cast<uint8_t>(outAccept.relayMsgType),
            outAccept.srcUeId, outAccept.dstUeId, outAccept.counter,
            acceptMicPayload);
    }

    // Relay side is now secured and established
    transition(RelayStep::SECURED);
    transition(RelayStep::ESTABLISHED);
    return true;
}

// ── Remote UE: handle DirectCommAccept (AUTH_REQUEST -> ESTABLISHED) ────

bool RelayFlowEngine::handleDirectCommAccept(const RelaySignalPdu &accept)
{
    std::lock_guard<std::mutex> lk(m_mtx);
    if (m_ctx.step != RelayStep::AUTH_REQUEST)
        return false;
    if (m_ctx.isRelay)
        return false;
    if (accept.relayMsgType != RelayMsgType::DIRECT_COMM_ACCEPT)
        return false;
    if (accept.nonce.length() != 16)
        return false;
    if (m_ctx.localNonce.length() != 16)
        return false;

    // Verify MIC
    OctetString micPayload;
    micPayload.append(accept.nonce);
    micPayload.append(m_ctx.localNonce);
    if (m_ctx.dUik.length() > 0)
    {
        if (accept.keyId != m_ctx.dUikKeyId)
        {
            transition(RelayStep::FAILED);
            return false;
        }
        if (!crypto::relay::VerifyDcrMic32A9(
                m_ctx.dUik, accept.keyId, static_cast<uint8_t>(accept.relayMsgType),
                accept.srcUeId, accept.dstUeId, accept.counter, accept.utcCounter,
                accept.relayServiceCode, micPayload, accept.mic))
        {
            transition(RelayStep::FAILED);
            return false;
        }
    }
    else
    {
        if (!crypto::relay::VerifyRelayMic(
                m_ctx.kRelayInt,
                static_cast<uint8_t>(accept.relayMsgType),
                accept.srcUeId, accept.dstUeId, accept.counter,
                micPayload, accept.mic))
        {
            transition(RelayStep::FAILED);
            return false;
        }
    }

    // Anti-replay
    if (!m_ctx.antiReplay.accept(accept.srcUeId, accept.dstUeId, accept.counter))
    {
        transition(RelayStep::FAILED);
        return false;
    }

    if (m_ctx.dUik.length() > 0)
    {
        auto ks = crypto::relay::DeriveDcrPrivacyKeystreamA5(m_ctx.dUik, accept.utcCounter,
                                                              accept.relayServiceCode, accept.nonce.length());
        m_ctx.peerNonce = crypto::relay::ApplyDcrPrivacyXor(accept.nonce, ks);
    }
    else
    {
        m_ctx.peerNonce = accept.nonce.copy();
    }

    transition(RelayStep::SECURED);
    transition(RelayStep::ESTABLISHED);
    return true;
}

} // namespace nr::ue::prose
