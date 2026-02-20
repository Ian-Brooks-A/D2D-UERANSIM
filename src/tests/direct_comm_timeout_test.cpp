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
    ctx.policy.handshakeStepTimeoutMs = 10;
    ctx.policy.establishedIdleTimeoutMs = 10;
    return ctx;
}

int main()
{
    // Initiator: timeout in WAIT_SMC triggers ABORT + reset + key wipe
    {
        DirectCommFlowEngine initiator{makeCtx(DirectCommRole::INITIATOR, 0x1111, 0x2222)};

        pc5::DirectCommPdu dcr;
        assert(initiator.start(0 /*now*/, dcr));
        assert(initiator.currentStep() == DirectCommStep::WAIT_SMC);

        pc5::DirectCommPdu out;
        bool fired = initiator.tick(11 /*now*/, &out);
        assert(fired);
        assert(out.msgType == pc5::DirectCommMsgType::ABORT);
        assert(initiator.currentStep() == DirectCommStep::IDLE);
        assert(initiator.context().kSess.length() == 0);
        assert(initiator.context().kInt.length() == 0);
        assert(initiator.context().nonceI.length() == 0);
        assert(initiator.context().nonceR.length() == 0);
    }

    // Responder: timeout in WAIT_SMC_COMP triggers ABORT + reset + key wipe
    {
        DirectCommFlowEngine initiator{makeCtx(DirectCommRole::INITIATOR, 0x1111, 0x2222)};
        DirectCommFlowEngine responder{makeCtx(DirectCommRole::RESPONDER, 0x2222, 0x1111)};

        pc5::DirectCommPdu dcr;
        assert(initiator.start(0 /*now*/, dcr));

        pc5::DirectCommPdu smc;
        assert(responder.handleIncoming(0 /*now*/, dcr, &smc));
        assert(responder.currentStep() == DirectCommStep::WAIT_SMC_COMP);

        pc5::DirectCommPdu out;
        bool fired = responder.tick(11 /*now*/, &out);
        assert(fired);
        assert(out.msgType == pc5::DirectCommMsgType::ABORT);
        assert(responder.currentStep() == DirectCommStep::WAIT_DCR);
        assert(responder.context().kSess.length() == 0);
        assert(responder.context().kInt.length() == 0);
        assert(responder.context().nonceI.length() == 0);
        assert(responder.context().nonceR.length() == 0);
    }

    std::printf("direct_comm_timeout_test: PASS\n");
    return 0;
}
