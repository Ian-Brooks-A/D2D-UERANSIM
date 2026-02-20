#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <vector>

#include <lib/pc5/direct_comm_pdu.hpp>
#include <ue/prose/pc5_direct_comm_flow.hpp>
#include <utils/octet_string.hpp>

using namespace nr::ue::prose;

static void fail(const char *msg)
{
    std::fprintf(stderr, "FAIL: %s\n", msg);
    std::exit(1);
}

static OctetString testMasterKey()
{
    return OctetString::FromHex("00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF");
}

static DirectCommContext makeCtx(DirectCommRole role, uint32_t local, uint32_t peer)
{
    DirectCommContext ctx;
    ctx.role = role;
    ctx.localL2Id = local;
    ctx.peerL2Id = peer;
    ctx.txnId = 7;
    ctx.knrpId = "knrp-1";
    ctx.kNrProSe = testMasterKey();
    return ctx;
}

struct EvExpect
{
    DirectCommEventType type;
    DirectCommStep from;
    DirectCommStep to;
    DirectCommCause cause;
};

static void assertEventStream(const std::vector<DirectCommEvent> &evs, const std::vector<EvExpect> &exp)
{
    if (evs.size() != exp.size())
    {
        std::fprintf(stderr, "FAIL: event count mismatch (got %zu, expected %zu)\n", evs.size(), exp.size());
        for (size_t i = 0; i < evs.size(); ++i)
        {
            std::fprintf(stderr, "  got[%zu]: %s\n", i, DirectCommEventTypeName(evs[i].type));
        }
        std::exit(1);
    }

    for (size_t i = 0; i < exp.size(); ++i)
    {
        if (evs[i].type != exp[i].type)
        {
            std::fprintf(stderr, "FAIL: event[%zu] type mismatch (got %s, expected %s)\n",
                         i, DirectCommEventTypeName(evs[i].type), DirectCommEventTypeName(exp[i].type));
            std::exit(1);
        }

        if (evs[i].type == DirectCommEventType::STEP_TRANSITION)
        {
            if (evs[i].from != exp[i].from || evs[i].to != exp[i].to)
            {
                std::fprintf(stderr, "FAIL: event[%zu] transition mismatch (got %s->%s, expected %s->%s)\n",
                             i, DirectCommStepName(evs[i].from), DirectCommStepName(evs[i].to),
                             DirectCommStepName(exp[i].from), DirectCommStepName(exp[i].to));
                std::exit(1);
            }
        }

        if (evs[i].type == DirectCommEventType::REJECT)
        {
            if (evs[i].rejectCause != exp[i].cause)
                fail("reject cause mismatch");
        }
    }
}

static void testHappyPathEventStream()
{
    DirectCommFlowEngine initiator{makeCtx(DirectCommRole::INITIATOR, 1001, 2002)};
    DirectCommFlowEngine responder{makeCtx(DirectCommRole::RESPONDER, 2002, 1001)};

    const uint64_t t0 = 1000;

    // DCR-U
    pc5::DirectCommPdu dcr;
    assert(initiator.start(t0, dcr));

    // SMC
    pc5::DirectCommPdu smc;
    assert(responder.handleIncoming(t0 + 1, dcr, &smc));
    assert(smc.msgType == pc5::DirectCommMsgType::SMC);

    // SMC-COMP
    pc5::DirectCommPdu comp;
    assert(initiator.handleIncoming(t0 + 2, smc, &comp));
    assert(comp.msgType == pc5::DirectCommMsgType::SMC_COMP);

    // DCA
    pc5::DirectCommPdu dca;
    assert(responder.handleIncoming(t0 + 3, comp, &dca));
    assert(dca.msgType == pc5::DirectCommMsgType::DCA);

    // Complete
    assert(initiator.handleIncoming(t0 + 4, dca, nullptr));

    assert(initiator.currentStep() == DirectCommStep::ESTABLISHED);
    assert(responder.currentStep() == DirectCommStep::ESTABLISHED);

    // DATA (I -> R) then ACK (R -> I)
    pc5::DirectCommPdu data;
    assert(initiator.makeDataTransfer(OctetString::FromAscii("PING"), data));

    pc5::DirectCommPdu ack;
    assert(responder.handleIncoming(t0 + 10, data, &ack));
    assert(ack.msgType == pc5::DirectCommMsgType::DATA_XFER);

    assert(initiator.handleIncoming(t0 + 11, ack, nullptr));

    // Drain and assert deterministic event streams.
    auto evI = initiator.drainEvents();
    auto evR = responder.drainEvents();

    // Initiator expected.
    assertEventStream(evI,
                      {
                          {DirectCommEventType::SESSION_START, DirectCommStep::IDLE, DirectCommStep::IDLE, DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR},
                          {DirectCommEventType::STEP_TRANSITION, DirectCommStep::IDLE, DirectCommStep::WAIT_SMC, DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR},
                          {DirectCommEventType::STEP_TRANSITION, DirectCommStep::WAIT_SMC, DirectCommStep::WAIT_DCA, DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR},
                          {DirectCommEventType::STEP_TRANSITION, DirectCommStep::WAIT_DCA, DirectCommStep::ESTABLISHED, DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR},
                          {DirectCommEventType::FIRST_DATA_TX, DirectCommStep::IDLE, DirectCommStep::IDLE, DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR},
                          {DirectCommEventType::FIRST_DATA_RX, DirectCommStep::IDLE, DirectCommStep::IDLE, DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR},
                      });

    // Responder expected.
    assertEventStream(evR,
                      {
                          {DirectCommEventType::STEP_TRANSITION, DirectCommStep::WAIT_DCR, DirectCommStep::WAIT_SMC_COMP, DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR},
                          {DirectCommEventType::STEP_TRANSITION, DirectCommStep::WAIT_SMC_COMP, DirectCommStep::ESTABLISHED, DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR},
                          {DirectCommEventType::FIRST_DATA_RX, DirectCommStep::IDLE, DirectCommStep::IDLE, DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR},
                          {DirectCommEventType::FIRST_DATA_TX, DirectCommStep::IDLE, DirectCommStep::IDLE, DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR},
                      });

    std::printf("  Happy path event stream: PASS\n");
}

static void testRejectCauseEvent()
{
    DirectCommFlowEngine responder{makeCtx(DirectCommRole::RESPONDER, 2, 1)};

    pc5::DirectCommPdu bogus;
    bogus.version = 1;
    bogus.msgType = pc5::DirectCommMsgType::SMC_COMP; // wrong order for WAIT_DCR
    bogus.srcL2Id = 1;
    bogus.dstL2Id = 2;
    bogus.txnId = 7;
    bogus.seqNum = 1;

    pc5::DirectCommPdu out;
    bool ok = responder.handleIncoming(100, bogus, &out);
    (void)ok;

    auto ev = responder.drainEvents();
    // First transition to REJECTED is also emitted; we only assert that at least one REJECT exists with the expected cause.
    bool found = false;
    for (auto &e : ev)
    {
        if (e.type == DirectCommEventType::REJECT && e.rejectCause == DirectCommCause::DCJ_CAUSE_UNEXPECTED_STATE)
        {
            found = true;
            break;
        }
    }
    if (!found)
        fail("expected REJECT event with DCJ_CAUSE_UNEXPECTED_STATE");

    std::printf("  Reject cause event: PASS\n");
}

int main()
{
    testHappyPathEventStream();
    testRejectCauseEvent();

    std::printf("OK\n");
    return 0;
}
