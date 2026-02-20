#include <cassert>
#include <cstdio>

#include <lib/crypt/direct_comm_kdf.hpp>
#include <ue/prose/pc5_direct_comm_flow.hpp>

using namespace nr::ue::prose;

static DirectCommContext makeCtx(DirectCommRole role, uint32_t local, uint32_t peer)
{
    DirectCommContext ctx;
    ctx.role = role;
    ctx.localL2Id = local;
    ctx.peerL2Id = peer;
    ctx.txnId = 1;
    ctx.knrpId = "knrp-default";
    ctx.kNrProSe = OctetString::FromAscii("00112233445566778899aabbccddeeff");
    ctx.policy.handshakeStepTimeoutMs = 1000;
    ctx.policy.establishedIdleTimeoutMs = 1000;
    return ctx;
}

static void doHandshake(uint64_t t0, DirectCommFlowEngine &initiator, DirectCommFlowEngine &responder)
{
    pc5::DirectCommPdu dcr;
    assert(initiator.start(t0, dcr));

    pc5::DirectCommPdu smc;
    assert(responder.handleIncoming(t0 + 1, dcr, &smc));

    pc5::DirectCommPdu comp;
    assert(initiator.handleIncoming(t0 + 2, smc, &comp));

    pc5::DirectCommPdu dca;
    assert(responder.handleIncoming(t0 + 3, comp, &dca));

    assert(initiator.handleIncoming(t0 + 4, dca, nullptr));

    assert(initiator.currentStep() == DirectCommStep::ESTABLISHED);
    assert(responder.currentStep() == DirectCommStep::ESTABLISHED);
    assert(initiator.context().kInt.length() > 0);
    assert(responder.context().kInt.length() > 0);
}

int main()
{
    DirectCommFlowEngine initiator{makeCtx(DirectCommRole::INITIATOR, 0x1111, 0x2222)};
    DirectCommFlowEngine responder{makeCtx(DirectCommRole::RESPONDER, 0x2222, 0x1111)};

    // Session #1
    doHandshake(0, initiator, responder);

    // Send ABORT from initiator to responder; both should wipe keys/state.
    pc5::DirectCommPdu abortPdu;
    abortPdu.version = 1;
    abortPdu.msgType = pc5::DirectCommMsgType::ABORT;
    abortPdu.srcL2Id = initiator.context().localL2Id;
    abortPdu.dstL2Id = initiator.context().peerL2Id;
    abortPdu.txnId = initiator.context().txnId;
    abortPdu.seqNum = 1000; // higher than any prior
    abortPdu.cause = static_cast<uint8_t>(DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR);
    abortPdu.mic32Present = true;
    abortPdu.mic32 = crypto::pc5::direct::ComputeMic32(initiator.context().kInt, abortPdu);

    assert(responder.handleIncoming(10, abortPdu, nullptr));
    assert(responder.currentStep() == DirectCommStep::WAIT_DCR);
    assert(responder.context().kSess.length() == 0);
    assert(responder.context().kInt.length() == 0);

    initiator.abort();
    assert(initiator.currentStep() == DirectCommStep::IDLE);
    assert(initiator.context().kSess.length() == 0);
    assert(initiator.context().kInt.length() == 0);

    // Session #2 (same txnId, fresh state)
    doHandshake(100, initiator, responder);

    std::printf("direct_comm_repeat_sessions_test: PASS\n");
    return 0;
}
