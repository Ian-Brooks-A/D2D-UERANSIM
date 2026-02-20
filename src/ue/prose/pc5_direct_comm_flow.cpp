#include "pc5_direct_comm_flow.hpp"

#include <chrono>
#include <random>

#include <lib/crypt/direct_comm_kdf.hpp>

namespace nr::ue::prose
{

const char *DirectCommStepName(DirectCommStep s)
{
    switch (s)
    {
    case DirectCommStep::IDLE: return "IDLE";
    case DirectCommStep::WAIT_DCR: return "WAIT_DCR";
    case DirectCommStep::WAIT_SMC: return "WAIT_SMC";
    case DirectCommStep::WAIT_SMC_COMP: return "WAIT_SMC_COMP";
    case DirectCommStep::WAIT_DCA: return "WAIT_DCA";
    case DirectCommStep::ESTABLISHED: return "ESTABLISHED";
    case DirectCommStep::REJECTED: return "REJECTED";
    case DirectCommStep::FAILED: return "FAILED";
    default: return "?";
    }
}

static bool containsAlg(const std::vector<uint8_t> &list, uint8_t alg)
{
    for (auto v : list)
        if (v == alg)
            return true;
    return false;
}

DirectCommPolicyDecision NegotiatePc5Policy(const DirectCommPolicy &local, const DirectCommPolicy &remoteOffer)
{
    DirectCommPolicyDecision d;

    bool intFound = false;
    for (auto alg : remoteOffer.intAlgList)
    {
        if (containsAlg(local.intAlgList, alg))
        {
            d.selectedIntAlg = alg;
            intFound = true;
            break;
        }
    }

    if (!intFound)
    {
        if (local.intRequired || remoteOffer.intRequired)
        {
            d.rejectCause = DirectCommCause::DCJ_CAUSE_POLICY_MISMATCH_INT;
            return d;
        }

        if (!local.allowNullIntegrity)
        {
            d.rejectCause = DirectCommCause::DCJ_CAUSE_POLICY_MISMATCH_INT;
            return d;
        }
        d.selectedIntAlg = INT_NULL;
    }

    bool encFound = false;
    for (auto alg : remoteOffer.encAlgList)
    {
        if (containsAlg(local.encAlgList, alg))
        {
            d.selectedEncAlg = alg;
            encFound = true;
            break;
        }
    }

    if (!encFound)
    {
        if (local.encRequired || remoteOffer.encRequired)
        {
            d.rejectCause = DirectCommCause::DCJ_CAUSE_POLICY_MISMATCH_ENC;
            return d;
        }

        if (!local.allowNullEncryption)
        {
            d.rejectCause = DirectCommCause::DCJ_CAUSE_POLICY_MISMATCH_ENC;
            return d;
        }
        d.selectedEncAlg = ENC_NULL;
    }

    if ((local.intRequired || remoteOffer.intRequired) && d.selectedIntAlg == INT_NULL)
    {
        d.rejectCause = DirectCommCause::DCJ_CAUSE_REQUIRED_INT;
        return d;
    }

    if ((local.encRequired || remoteOffer.encRequired) && d.selectedEncAlg == ENC_NULL)
    {
        d.rejectCause = DirectCommCause::DCJ_CAUSE_REQUIRED_ENC;
        return d;
    }

    d.ok = true;
    return d;
}

bool DirectCommAntiReplay::accept(uint32_t txnId, uint32_t senderL2Id, uint32_t seqNum)
{
    auto &e = m_state[keyOf(txnId, senderL2Id)];
    const uint16_t w = (m_window == 0 ? 1 : (m_window > 64 ? 64 : m_window));

    if (!e.initialized)
    {
        e.initialized = true;
        e.maxSeq = seqNum;
        e.bitmap = 1ULL;
        return true;
    }

    if (seqNum > e.maxSeq)
    {
        const uint32_t shift = seqNum - e.maxSeq;
        if (shift >= w)
            e.bitmap = 1ULL;
        else
            e.bitmap = (e.bitmap << shift) | 1ULL;
        e.maxSeq = seqNum;
        return true;
    }

    const uint32_t delta = e.maxSeq - seqNum;
    if (delta >= w)
        return false;

    const uint64_t bit = (1ULL << delta);
    if ((e.bitmap & bit) != 0)
        return false;

    e.bitmap |= bit;
    return true;
}

DirectCommFlowEngine::DirectCommFlowEngine(DirectCommContext &&ctx) : m_ctx(std::move(ctx))
{
    if (m_ctx.role == DirectCommRole::INITIATOR)
        m_ctx.step = DirectCommStep::IDLE;
    else
        m_ctx.step = DirectCommStep::WAIT_DCR;

    m_ctx.kPreInt = crypto::pc5::direct::DeriveKPreInt(m_ctx.kNrProSe, m_ctx.knrpId);
    m_ctx.antiReplay.setWindow(m_ctx.policy.replayWindow);

    const uint64_t t0 = nowMs();
    m_ctx.stepEnterMs = t0;
    m_ctx.lastActivityMs = t0;
}

DirectCommStep DirectCommFlowEngine::currentStep() const
{
    std::lock_guard<std::mutex> lk(m_mtx);
    return m_ctx.step;
}

const DirectCommContext &DirectCommFlowEngine::context() const
{
    return m_ctx;
}

uint64_t DirectCommFlowEngine::nowMs() const
{
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

void DirectCommFlowEngine::clearSessionState()
{
    // Clear derived/ephemeral session material and in-memory state.
    m_ctx.nonceI = {};
    m_ctx.nonceR = {};
    m_ctx.selectedIntAlg = 0;
    m_ctx.selectedEncAlg = 0;
    m_ctx.kSess = {};
    m_ctx.kInt = {};
    m_ctx.lastRxData = {};
    m_ctx.txSeq = 1;
    m_ctx.rxLastSeq = 0;
    m_ctx.antiReplay.reset();

    // Per-session pseudonymous L2 IDs must not be reused across sessions.
    m_ctx.sessionLocalL2Id = 0;
    m_ctx.sessionPeerL2Id = 0;
    m_ctx.sessionPeerKnown = false;
}

void DirectCommFlowEngine::resetToInitial(uint64_t tNow)
{
    clearSessionState();

    if (m_ctx.role == DirectCommRole::INITIATOR)
        transition(tNow, DirectCommStep::IDLE);
    else
        transition(tNow, DirectCommStep::WAIT_DCR);

    m_ctx.lastActivityMs = tNow;
}

void DirectCommFlowEngine::transition(uint64_t tNow, DirectCommStep to)
{
    DirectCommStep from = m_ctx.step;
    m_ctx.step = to;
    m_ctx.stepEnterMs = tNow;
    m_ctx.transitions.push_back({from, to});
}

OctetString DirectCommFlowEngine::generateNonce16()
{
    OctetString n = OctetString::FromSpare(16);

    static thread_local std::mt19937 rng(
        static_cast<uint32_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count()));

    for (int i = 0; i < 16; ++i)
        n.data()[i] = static_cast<uint8_t>(rng() & 0xFF);

    return n;
}

static uint32_t generatePseudoL2Id(uint32_t avoidA, uint32_t avoidB)
{
    static thread_local std::mt19937 rng(
        static_cast<uint32_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count()));

    // Keep it non-zero and try to avoid colliding with stable IDs (best-effort).
    for (int i = 0; i < 32; ++i)
    {
        uint32_t v = (static_cast<uint32_t>(rng()) << 16) ^ static_cast<uint32_t>(rng());
        if (v == 0 || v == avoidA || v == avoidB)
            continue;
        return v;
    }

    // Fallback: deterministic-but-nonzero.
    uint32_t v = avoidA ^ 0xA5A5A5A5u;
    if (v == 0 || v == avoidA || v == avoidB)
        v ^= 0x5A5A5A5Au;
    return v == 0 ? 1u : v;
}

void DirectCommFlowEngine::abort()
{
    std::lock_guard<std::mutex> lk(m_mtx);
    resetToInitial(nowMs());
}

bool DirectCommFlowEngine::tick(uint64_t tNow, pc5::DirectCommPdu *outResp)
{
    std::lock_guard<std::mutex> lk(m_mtx);

    const uint64_t elapsed = (tNow >= m_ctx.stepEnterMs) ? (tNow - m_ctx.stepEnterMs) : 0;

    bool expired = false;
    if (m_ctx.step == DirectCommStep::WAIT_SMC || m_ctx.step == DirectCommStep::WAIT_SMC_COMP ||
        m_ctx.step == DirectCommStep::WAIT_DCA)
    {
        expired = (elapsed > m_ctx.policy.handshakeStepTimeoutMs);
        if (expired)
            m_ctx.lastFailCause = static_cast<uint8_t>(DirectCommCause::DCJ_CAUSE_TIMEOUT);
    }
    else if (m_ctx.step == DirectCommStep::ESTABLISHED)
    {
        const uint64_t idle = (tNow >= m_ctx.lastActivityMs) ? (tNow - m_ctx.lastActivityMs) : 0;
        expired = (idle > m_ctx.policy.establishedIdleTimeoutMs);
        if (expired)
            m_ctx.lastFailCause = static_cast<uint8_t>(DirectCommCause::DCJ_CAUSE_TIMEOUT);
    }

    if (!expired)
        return false;

    if (outResp)
    {
        pc5::DirectCommPdu a;
        makeAbort(m_ctx.lastFailCause, a);
        *outResp = std::move(a);
    }

    transition(tNow, DirectCommStep::FAILED);
    resetToInitial(tNow);
    return true;
}

bool DirectCommFlowEngine::tick(pc5::DirectCommPdu *outResp)
{
    return tick(nowMs(), outResp);
}

bool DirectCommFlowEngine::start(pc5::DirectCommPdu &out)
{
    return start(nowMs(), out);
}

bool DirectCommFlowEngine::start(uint64_t tNow, pc5::DirectCommPdu &out)
{
    std::lock_guard<std::mutex> lk(m_mtx);

    if (m_ctx.role != DirectCommRole::INITIATOR)
        return false;
    if (m_ctx.step != DirectCommStep::IDLE)
        return false;

    // Ensure previous material is not reused.
    clearSessionState();

    if (m_ctx.enablePseudonymousL2Ids)
    {
        m_ctx.sessionLocalL2Id = generatePseudoL2Id(m_ctx.localL2Id, m_ctx.peerL2Id);
        m_ctx.sessionPeerKnown = false;
        m_ctx.sessionPeerL2Id = 0;
    }

    m_ctx.nonceI = generateNonce16();

    pc5::DirectCommPdu pdu;
    pdu.version = 1;
    pdu.msgType = pc5::DirectCommMsgType::DCR_U;
    pdu.srcL2Id = m_ctx.enablePseudonymousL2Ids ? m_ctx.sessionLocalL2Id : m_ctx.localL2Id;
    // Initiator may not know peer's pseudonymous L2 ID yet. Use stable peer ID for first contact.
    pdu.dstL2Id = m_ctx.peerL2Id;
    pdu.txnId = m_ctx.txnId;
    pdu.seqNum = m_ctx.txSeq++;

    pdu.knrpId = m_ctx.knrpId;
    pdu.nonceI = m_ctx.nonceI.copy();
    pdu.intAlgList = m_ctx.policy.intAlgList;
    pdu.encAlgList = m_ctx.policy.encAlgList;
    pdu.intRequired = m_ctx.policy.intRequired ? 1 : 0;
    pdu.encRequired = m_ctx.policy.encRequired ? 1 : 0;
    pdu.userInfo = "ueransim-direct-comm";

    pdu.mic32 = crypto::pc5::direct::ComputeMic32(m_ctx.kPreInt, pdu);

    out = std::move(pdu);
    transition(tNow, DirectCommStep::WAIT_SMC);
    m_ctx.lastActivityMs = tNow;
    return true;
}

bool DirectCommFlowEngine::makeReject(DirectCommCause cause, pc5::DirectCommPdu &out)
{
    pc5::DirectCommPdu pdu;
    pdu.version = 1;
    pdu.msgType = pc5::DirectCommMsgType::DCJ;
    pdu.srcL2Id = m_ctx.enablePseudonymousL2Ids ? (m_ctx.sessionLocalL2Id != 0 ? m_ctx.sessionLocalL2Id : m_ctx.localL2Id)
                                                 : m_ctx.localL2Id;
    pdu.dstL2Id = m_ctx.enablePseudonymousL2Ids ? (m_ctx.sessionPeerKnown ? m_ctx.sessionPeerL2Id : m_ctx.peerL2Id)
                                                 : m_ctx.peerL2Id;
    pdu.txnId = m_ctx.txnId;
    pdu.seqNum = m_ctx.txSeq++;
    pdu.cause = static_cast<uint8_t>(cause);

    const OctetString &key = (m_ctx.kInt.length() > 0) ? m_ctx.kInt : m_ctx.kPreInt;
    pdu.mic32 = crypto::pc5::direct::ComputeMic32(key, pdu);

    out = std::move(pdu);
    // Caller does the transition with an explicit time.
    return true;
}

bool DirectCommFlowEngine::makeAbort(uint8_t cause, pc5::DirectCommPdu &out)
{
    pc5::DirectCommPdu pdu;
    pdu.version = 1;
    pdu.msgType = pc5::DirectCommMsgType::ABORT;
    pdu.srcL2Id = m_ctx.enablePseudonymousL2Ids ? (m_ctx.sessionLocalL2Id != 0 ? m_ctx.sessionLocalL2Id : m_ctx.localL2Id)
                                                 : m_ctx.localL2Id;
    pdu.dstL2Id = m_ctx.enablePseudonymousL2Ids ? (m_ctx.sessionPeerKnown ? m_ctx.sessionPeerL2Id : m_ctx.peerL2Id)
                                                 : m_ctx.peerL2Id;
    pdu.txnId = m_ctx.txnId;
    pdu.seqNum = m_ctx.txSeq++;
    pdu.cause = cause;

    const OctetString &key = (m_ctx.kInt.length() > 0) ? m_ctx.kInt : m_ctx.kPreInt;
    // ABORT is control-plane; sign if possible.
    pdu.mic32 = crypto::pc5::direct::ComputeMic32(key, pdu);

    out = std::move(pdu);
    return true;
}

bool DirectCommFlowEngine::handleIncoming(const pc5::DirectCommPdu &in, pc5::DirectCommPdu *outResp)
{
    return handleIncoming(nowMs(), in, outResp);
}

bool DirectCommFlowEngine::handleIncoming(uint64_t tNow, const pc5::DirectCommPdu &in, pc5::DirectCommPdu *outResp)
{
    std::lock_guard<std::mutex> lk(m_mtx);

    uint32_t expectedDst = 0;
    if (!m_ctx.enablePseudonymousL2Ids)
        expectedDst = m_ctx.localL2Id;
    else if (m_ctx.role == DirectCommRole::RESPONDER && m_ctx.step == DirectCommStep::WAIT_DCR)
        expectedDst = m_ctx.localL2Id; // first contact targets the stable L2 ID
    else
        expectedDst = (m_ctx.sessionLocalL2Id != 0) ? m_ctx.sessionLocalL2Id : m_ctx.localL2Id;

    if (in.dstL2Id != expectedDst)
        return false;

    if (in.txnId != m_ctx.txnId)
        return false;

    // Always honor ABORT for this (dst,txn) by clearing state/keys.
    if (in.msgType == pc5::DirectCommMsgType::ABORT)
    {
        const OctetString &key = (m_ctx.kInt.length() > 0) ? m_ctx.kInt : m_ctx.kPreInt;
        (void)crypto::pc5::direct::VerifyMic32(key, in);

        m_ctx.lastFailCause = in.cause;
        transition(tNow, DirectCommStep::FAILED);
        resetToInitial(tNow);
        return true;
    }

    if (!m_ctx.antiReplay.accept(in.txnId, in.srcL2Id, in.seqNum))
    {
        if (outResp)
        {
            pc5::DirectCommPdu rej;
            makeReject(DirectCommCause::DCJ_CAUSE_REPLAY_DETECTED, rej);
            *outResp = std::move(rej);
        }
        transition(tNow, DirectCommStep::REJECTED);
        resetToInitial(tNow);
        return false;
    }

    const OctetString *micKey = nullptr;
    if (in.msgType == pc5::DirectCommMsgType::DCR_U || in.msgType == pc5::DirectCommMsgType::SMC)
        micKey = &m_ctx.kPreInt;
    else
        micKey = (m_ctx.kInt.length() > 0) ? &m_ctx.kInt : &m_ctx.kPreInt;

    if (!crypto::pc5::direct::VerifyMic32(*micKey, in))
    {
        if (outResp)
        {
            pc5::DirectCommPdu rej;
            makeReject(DirectCommCause::DCJ_CAUSE_MIC_FAILURE, rej);
            *outResp = std::move(rej);
        }
        transition(tNow, DirectCommStep::REJECTED);
        resetToInitial(tNow);
        return false;
    }

    m_ctx.lastActivityMs = tNow;

    if (m_ctx.role == DirectCommRole::INITIATOR)
        return handleAsInitiator(tNow, in, outResp);
    return handleAsResponder(tNow, in, outResp);
}

bool DirectCommFlowEngine::handleAsInitiator(uint64_t tNow, const pc5::DirectCommPdu &in, pc5::DirectCommPdu *outResp)
{
    switch (m_ctx.step)
    {
    case DirectCommStep::WAIT_SMC: {
        if (in.msgType != pc5::DirectCommMsgType::SMC)
        {
            if (outResp)
            {
                pc5::DirectCommPdu rej;
                makeReject(DirectCommCause::DCJ_CAUSE_UNEXPECTED_STATE, rej);
                *outResp = std::move(rej);
            }
            transition(tNow, DirectCommStep::REJECTED);
            clearSessionState();
            return false;
        }

        if (in.knrpId != m_ctx.knrpId)
        {
            if (outResp)
            {
                pc5::DirectCommPdu rej;
                makeReject(DirectCommCause::DCJ_CAUSE_KEY_NOT_FOUND, rej);
                *outResp = std::move(rej);
            }
            transition(tNow, DirectCommStep::REJECTED);
            clearSessionState();
            return false;
        }

        if (!containsAlg(m_ctx.policy.intAlgList, in.selectedIntAlg) || !containsAlg(m_ctx.policy.encAlgList, in.selectedEncAlg))
        {
            if (outResp)
            {
                pc5::DirectCommPdu rej;
                makeReject(DirectCommCause::DCJ_CAUSE_POLICY_MISMATCH_INT, rej);
                *outResp = std::move(rej);
            }
            transition(tNow, DirectCommStep::REJECTED);
            clearSessionState();
            return false;
        }

        if ((m_ctx.policy.intRequired && in.selectedIntAlg == INT_NULL) ||
            (m_ctx.policy.encRequired && in.selectedEncAlg == ENC_NULL))
        {
            if (outResp)
            {
                pc5::DirectCommPdu rej;
                makeReject(in.selectedIntAlg == INT_NULL ? DirectCommCause::DCJ_CAUSE_REQUIRED_INT
                                                         : DirectCommCause::DCJ_CAUSE_REQUIRED_ENC,
                           rej);
                *outResp = std::move(rej);
            }
            transition(tNow, DirectCommStep::REJECTED);
            clearSessionState();
            return false;
        }

        m_ctx.nonceR = in.nonceR.copy();
        m_ctx.selectedIntAlg = in.selectedIntAlg;
        m_ctx.selectedEncAlg = in.selectedEncAlg;

        m_ctx.kSess = crypto::pc5::direct::DeriveKSess(m_ctx.kNrProSe, m_ctx.knrpId, m_ctx.nonceI, m_ctx.nonceR);
        m_ctx.kInt = crypto::pc5::direct::DeriveKInt(m_ctx.kSess);

        if (outResp)
        {
            pc5::DirectCommPdu comp;
            comp.version = 1;
            comp.msgType = pc5::DirectCommMsgType::SMC_COMP;
            comp.srcL2Id = m_ctx.localL2Id;
            comp.dstL2Id = m_ctx.peerL2Id;
            comp.txnId = m_ctx.txnId;
            comp.seqNum = m_ctx.txSeq++;
            comp.result = 0;
            comp.mic32 = crypto::pc5::direct::ComputeMic32(m_ctx.kInt, comp);
            *outResp = std::move(comp);
        }

        transition(tNow, DirectCommStep::WAIT_DCA);
        return true;
    }

    case DirectCommStep::WAIT_DCA:
        if (in.msgType != pc5::DirectCommMsgType::DCA)
        {
            if (outResp)
            {
                pc5::DirectCommPdu rej;
                makeReject(DirectCommCause::DCJ_CAUSE_UNEXPECTED_STATE, rej);
                *outResp = std::move(rej);
            }
            transition(tNow, DirectCommStep::REJECTED);
            clearSessionState();
            return false;
        }
        transition(tNow, DirectCommStep::ESTABLISHED);
        return true;

    case DirectCommStep::ESTABLISHED:
        if (in.msgType == pc5::DirectCommMsgType::DATA_XFER)
        {
            m_ctx.lastRxData = in.data.copy();
            return true;
        }
        return false;

    default:
        return false;
    }
}

bool DirectCommFlowEngine::handleAsResponder(uint64_t tNow, const pc5::DirectCommPdu &in, pc5::DirectCommPdu *outResp)
{
    switch (m_ctx.step)
    {
    case DirectCommStep::WAIT_DCR: {
        if (in.msgType != pc5::DirectCommMsgType::DCR_U)
        {
            if (outResp)
            {
                pc5::DirectCommPdu rej;
                makeReject(DirectCommCause::DCJ_CAUSE_UNEXPECTED_STATE, rej);
                *outResp = std::move(rej);
            }
            transition(tNow, DirectCommStep::REJECTED);
            clearSessionState();
            return false;
        }

        if (in.knrpId != m_ctx.knrpId)
        {
            if (outResp)
            {
                pc5::DirectCommPdu rej;
                makeReject(DirectCommCause::DCJ_CAUSE_KEY_NOT_FOUND, rej);
                *outResp = std::move(rej);
            }
            transition(tNow, DirectCommStep::REJECTED);
            clearSessionState();
            return false;
        }

        DirectCommPolicy remoteOffer;
        remoteOffer.intAlgList = in.intAlgList;
        remoteOffer.encAlgList = in.encAlgList;
        remoteOffer.intRequired = (in.intRequired != 0);
        remoteOffer.encRequired = (in.encRequired != 0);
        remoteOffer.allowNullIntegrity = true;
        remoteOffer.allowNullEncryption = true;

        auto decision = NegotiatePc5Policy(m_ctx.policy, remoteOffer);
        if (!decision.ok)
        {
            if (outResp)
            {
                pc5::DirectCommPdu rej;
                makeReject(decision.rejectCause, rej);
                *outResp = std::move(rej);
            }
            transition(tNow, DirectCommStep::REJECTED);
            clearSessionState();
            return false;
        }

        m_ctx.nonceI = in.nonceI.copy();
        m_ctx.selectedIntAlg = decision.selectedIntAlg;
        m_ctx.selectedEncAlg = decision.selectedEncAlg;

        if (m_ctx.enablePseudonymousL2Ids)
        {
            // Learn peer's on-air L2 ID from first inbound message.
            m_ctx.sessionPeerL2Id = in.srcL2Id;
            m_ctx.sessionPeerKnown = true;
            // Choose a fresh pseudonymous local L2 ID for this session.
            m_ctx.sessionLocalL2Id = generatePseudoL2Id(m_ctx.localL2Id, m_ctx.peerL2Id);
        }

        m_ctx.nonceR = generateNonce16();

        m_ctx.kSess = crypto::pc5::direct::DeriveKSess(m_ctx.kNrProSe, m_ctx.knrpId, m_ctx.nonceI, m_ctx.nonceR);
        m_ctx.kInt = crypto::pc5::direct::DeriveKInt(m_ctx.kSess);

        if (outResp)
        {
            pc5::DirectCommPdu smc;
            smc.version = 1;
            smc.msgType = pc5::DirectCommMsgType::SMC;
            smc.srcL2Id = m_ctx.enablePseudonymousL2Ids ? (m_ctx.sessionLocalL2Id != 0 ? m_ctx.sessionLocalL2Id : m_ctx.localL2Id)
                                                          : m_ctx.localL2Id;
            smc.dstL2Id = m_ctx.enablePseudonymousL2Ids ? (m_ctx.sessionPeerKnown ? m_ctx.sessionPeerL2Id : m_ctx.peerL2Id)
                                                          : m_ctx.peerL2Id;
            smc.txnId = m_ctx.txnId;
            smc.seqNum = m_ctx.txSeq++;
            smc.nonceR = m_ctx.nonceR.copy();
            smc.selectedIntAlg = m_ctx.selectedIntAlg;
            smc.selectedEncAlg = m_ctx.selectedEncAlg;
            smc.knrpId = m_ctx.knrpId;
            smc.mic32 = crypto::pc5::direct::ComputeMic32(m_ctx.kPreInt, smc);
            *outResp = std::move(smc);
        }

        transition(tNow, DirectCommStep::WAIT_SMC_COMP);
        return true;
    }

    case DirectCommStep::WAIT_SMC_COMP:
        if (in.msgType != pc5::DirectCommMsgType::SMC_COMP)
        {
            if (outResp)
            {
                pc5::DirectCommPdu rej;
                makeReject(DirectCommCause::DCJ_CAUSE_UNEXPECTED_STATE, rej);
                *outResp = std::move(rej);
            }
            transition(tNow, DirectCommStep::REJECTED);
            clearSessionState();
            return false;
        }

        if (in.result != 0)
        {
            if (outResp)
            {
                pc5::DirectCommPdu rej;
                makeReject(DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR, rej);
                *outResp = std::move(rej);
            }
            transition(tNow, DirectCommStep::REJECTED);
            clearSessionState();
            return false;
        }

        if (outResp)
        {
            pc5::DirectCommPdu acc;
            acc.version = 1;
            acc.msgType = pc5::DirectCommMsgType::DCA;
            acc.srcL2Id = m_ctx.localL2Id;
            acc.dstL2Id = m_ctx.peerL2Id;
            acc.txnId = m_ctx.txnId;
            acc.seqNum = m_ctx.txSeq++;
            acc.mic32 = crypto::pc5::direct::ComputeMic32(m_ctx.kInt, acc);
            *outResp = std::move(acc);
        }

        transition(tNow, DirectCommStep::ESTABLISHED);
        return true;

    case DirectCommStep::ESTABLISHED:
        if (in.msgType == pc5::DirectCommMsgType::DATA_XFER)
        {
            m_ctx.lastRxData = in.data.copy();

            if (outResp)
            {
                pc5::DirectCommPdu resp;
                resp.version = 1;
                resp.msgType = pc5::DirectCommMsgType::DATA_XFER;
                resp.srcL2Id = m_ctx.localL2Id;
                resp.dstL2Id = m_ctx.peerL2Id;
                resp.txnId = m_ctx.txnId;
                resp.seqNum = m_ctx.txSeq++;
                resp.data = OctetString::FromAscii("ACK");
                resp.mic32 = crypto::pc5::direct::ComputeMic32(m_ctx.kInt, resp);
                *outResp = std::move(resp);
            }
            return true;
        }
        return false;

    default:
        return false;
    }
}

bool DirectCommFlowEngine::makeDataTransfer(const OctetString &data, pc5::DirectCommPdu &out)
{
    std::lock_guard<std::mutex> lk(m_mtx);

    if (m_ctx.step != DirectCommStep::ESTABLISHED)
        return false;

    pc5::DirectCommPdu pdu;
    pdu.version = 1;
    pdu.msgType = pc5::DirectCommMsgType::DATA_XFER;
    pdu.srcL2Id = m_ctx.localL2Id;
    pdu.dstL2Id = m_ctx.peerL2Id;
    pdu.txnId = m_ctx.txnId;
    pdu.seqNum = m_ctx.txSeq++;
    pdu.data = data.copy();

    if (m_ctx.selectedIntAlg != INT_NULL)
        pdu.mic32 = crypto::pc5::direct::ComputeMic32(m_ctx.kInt, pdu);
    else
        pdu.mic32 = 0;

    out = std::move(pdu);
    return true;
}

} // namespace nr::ue::prose
