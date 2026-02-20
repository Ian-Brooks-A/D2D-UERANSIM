#include <cassert>
#include <chrono>
#include <cstdio>
#include <utility>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <lib/crypt/direct_comm_kdf.hpp>
#include <lib/pc5/direct_comm_pdu.hpp>
#include <ue/prose/pc5_direct_comm_flow.hpp>
#include <ue/prose/pc5_mock.hpp>
#include <utils/octet_view.hpp>

using namespace nr::ue::prose;

static int makeBoundUdp(uint16_t port)
{
    int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(s >= 0);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    int ok = ::bind(s, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
    assert(ok == 0);
    return s;
}

static void sendPc5(int sock, uint16_t dstPort, uint32_t ueId, const OctetString &payload)
{
    Pc5MockMessage m;
    m.version = 1;
    m.msgType = Pc5MsgType::ANNOUNCE;
    m.ueId = ueId;
    m.timestampMs = 0;
    m.utcCounter = 0;
    m.appId = "pc5.direct";
    m.payload = payload.copy();
    m.mic32 = 0;

    OctetString encoded;
    bool ok = EncodePc5MockMessage(m, encoded);
    assert(ok);

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(dstPort);
    dst.sin_addr.s_addr = inet_addr("127.0.0.1");

    ssize_t sent = ::sendto(sock, encoded.data(), encoded.length(), 0,
                            reinterpret_cast<sockaddr *>(&dst), sizeof(dst));
    assert(sent == encoded.length());
}

static bool recvPc5(int sock, Pc5MockMessage &out, int timeoutMs)
{
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(sock, &rfds);

    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

    int r = ::select(sock + 1, &rfds, nullptr, nullptr, &tv);
    if (r <= 0)
        return false;

    uint8_t buf[2048];
    ssize_t n = ::recvfrom(sock, buf, sizeof(buf), 0, nullptr, nullptr);
    if (n <= 0)
        return false;

    OctetString os = OctetString::FromArray(buf, static_cast<size_t>(n));
    OctetView v{os};
    auto dec = DecodePc5MockMessage(v);
    if (!dec.has_value())
        return false;

    out = std::move(*dec);
    return true;
}

static OctetString encodePdu(const pc5::DirectCommPdu &pdu)
{
    OctetString out;
    bool ok = pc5::EncodeDirectCommPdu(pdu, out);
    assert(ok);
    return out;
}

static pc5::DirectCommPdu decodePdu(const OctetString &payload)
{
    auto pduOpt = pc5::DecodeDirectCommPdu(payload.data(), static_cast<int>(payload.length()));
    assert(pduOpt.has_value());
    return std::move(pduOpt.value());
}

static OctetString testMasterKey()
{
    return OctetString::FromHex("00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF");
}

static void testHappyPathUdp()
{
    const uint16_t portI = 43100;
    const uint16_t portR = 43101;

    int sockI = makeBoundUdp(portI);
    int sockR = makeBoundUdp(portR);

    DirectCommContext ctxI;
    ctxI.role = DirectCommRole::INITIATOR;
    ctxI.localL2Id = 1001;
    ctxI.peerL2Id = 2002;
    ctxI.txnId = 7;
    ctxI.knrpId = "knrp-1";
    ctxI.kNrProSe = testMasterKey();

    DirectCommContext ctxR;
    ctxR.role = DirectCommRole::RESPONDER;
    ctxR.localL2Id = 2002;
    ctxR.peerL2Id = 1001;
    ctxR.txnId = 7;
    ctxR.knrpId = "knrp-1";
    ctxR.kNrProSe = testMasterKey();

    DirectCommFlowEngine initiator{std::move(ctxI)};
    DirectCommFlowEngine responder{std::move(ctxR)};

    // DCR-U (I -> R)
    pc5::DirectCommPdu dcr;
    assert(initiator.start(dcr));
    sendPc5(sockI, portR, 1001, encodePdu(dcr));

    // SMC (R -> I)
    Pc5MockMessage m;
    assert(recvPc5(sockR, m, 500));
    auto in1 = decodePdu(m.payload);
    pc5::DirectCommPdu smc;
    assert(responder.handleIncoming(in1, &smc));
    assert(smc.msgType == pc5::DirectCommMsgType::SMC);
    sendPc5(sockR, portI, 2002, encodePdu(smc));

    // SMC-COMP (I -> R)
    assert(recvPc5(sockI, m, 500));
    auto in2 = decodePdu(m.payload);
    pc5::DirectCommPdu comp;
    assert(initiator.handleIncoming(in2, &comp));
    assert(comp.msgType == pc5::DirectCommMsgType::SMC_COMP);
    sendPc5(sockI, portR, 1001, encodePdu(comp));

    // DCA (R -> I)
    assert(recvPc5(sockR, m, 500));
    auto in3 = decodePdu(m.payload);
    pc5::DirectCommPdu dca;
    assert(responder.handleIncoming(in3, &dca));
    assert(dca.msgType == pc5::DirectCommMsgType::DCA);
    sendPc5(sockR, portI, 2002, encodePdu(dca));

    assert(recvPc5(sockI, m, 500));
    auto in4 = decodePdu(m.payload);
    assert(initiator.handleIncoming(in4, nullptr));

    assert(initiator.currentStep() == DirectCommStep::ESTABLISHED);
    assert(responder.currentStep() == DirectCommStep::ESTABLISHED);

    // DATA_XFER (I -> R) and ACK (R -> I)
    pc5::DirectCommPdu data;
    assert(initiator.makeDataTransfer(OctetString::FromAscii("PING"), data));
    sendPc5(sockI, portR, 1001, encodePdu(data));

    assert(recvPc5(sockR, m, 500));
    auto in5 = decodePdu(m.payload);
    pc5::DirectCommPdu ack;
    assert(responder.handleIncoming(in5, &ack));
    assert(ack.msgType == pc5::DirectCommMsgType::DATA_XFER);
    sendPc5(sockR, portI, 2002, encodePdu(ack));

    assert(recvPc5(sockI, m, 500));
    auto in6 = decodePdu(m.payload);
    assert(initiator.handleIncoming(in6, nullptr));

    assert(initiator.context().lastRxData.toHexString() == OctetString::FromAscii("ACK").toHexString());

    ::close(sockI);
    ::close(sockR);

    printf("  Happy path UDP + DATA_XFER: PASS\n");
}

static void testWrongOrderReject()
{
    DirectCommContext ctxR;
    ctxR.role = DirectCommRole::RESPONDER;
    ctxR.localL2Id = 2;
    ctxR.peerL2Id = 1;
    ctxR.txnId = 1;
    ctxR.knrpId = "knrp";
    ctxR.kNrProSe = testMasterKey();

    DirectCommFlowEngine responder{std::move(ctxR)};

    pc5::DirectCommPdu bogus;
    bogus.version = 1;
    bogus.msgType = pc5::DirectCommMsgType::SMC_COMP;
    bogus.srcL2Id = 1;
    bogus.dstL2Id = 2;
    bogus.txnId = 1;
    bogus.seqNum = 1;
    bogus.result = 0;

    // Sign with pre-int so MIC passes and we exercise wrong-order path.
    OctetString kPre = crypto::pc5::direct::DeriveKPreInt(testMasterKey(), "knrp");
    bogus.mic32Present = true;
    bogus.mic32 = crypto::pc5::direct::ComputeMic32(kPre, bogus);

    pc5::DirectCommPdu out;
    bool ok = responder.handleIncoming(bogus, &out);
    assert(!ok);
    assert(out.msgType == pc5::DirectCommMsgType::DCJ);
    assert(out.cause == static_cast<uint8_t>(DirectCommCause::DCJ_CAUSE_UNEXPECTED_STATE));
    assert(responder.currentStep() == DirectCommStep::REJECTED);

    printf("  Negative wrong-order: PASS\n");
}

static void testMicFailureReject()
{
    DirectCommContext ctxI;
    ctxI.role = DirectCommRole::INITIATOR;
    ctxI.localL2Id = 10;
    ctxI.peerL2Id = 20;
    ctxI.txnId = 3;
    ctxI.knrpId = "knrp";
    ctxI.kNrProSe = testMasterKey();

    DirectCommContext ctxR;
    ctxR.role = DirectCommRole::RESPONDER;
    ctxR.localL2Id = 20;
    ctxR.peerL2Id = 10;
    ctxR.txnId = 3;
    ctxR.knrpId = "knrp";
    ctxR.kNrProSe = testMasterKey();

    DirectCommFlowEngine initiator{std::move(ctxI)};
    DirectCommFlowEngine responder{std::move(ctxR)};

    pc5::DirectCommPdu dcr;
    assert(initiator.start(dcr));

    pc5::DirectCommPdu smc;
    assert(responder.handleIncoming(dcr, &smc));
    assert(smc.msgType == pc5::DirectCommMsgType::SMC);

    pc5::DirectCommPdu comp;
    assert(initiator.handleIncoming(smc, &comp));
    assert(comp.msgType == pc5::DirectCommMsgType::SMC_COMP);

    // Tamper MIC
    comp.mic32 ^= 0x01020304;

    pc5::DirectCommPdu out;
    bool ok = responder.handleIncoming(comp, &out);
    assert(!ok);
    assert(out.msgType == pc5::DirectCommMsgType::DCJ);
    assert(out.cause == static_cast<uint8_t>(DirectCommCause::DCJ_CAUSE_MIC_FAILURE));
    assert(responder.currentStep() == DirectCommStep::REJECTED);

    printf("  Negative MIC failure: PASS\n");
}

static void testMic128HandshakeAndTamperReject()
{
    DirectCommContext ctxI;
    ctxI.role = DirectCommRole::INITIATOR;
    ctxI.localL2Id = 10;
    ctxI.peerL2Id = 20;
    ctxI.txnId = 30;
    ctxI.knrpId = "knrp";
    ctxI.kNrProSe = testMasterKey();
    ctxI.policy.micTruncBits = 128;

    DirectCommContext ctxR;
    ctxR.role = DirectCommRole::RESPONDER;
    ctxR.localL2Id = 20;
    ctxR.peerL2Id = 10;
    ctxR.txnId = 30;
    ctxR.knrpId = "knrp";
    ctxR.kNrProSe = testMasterKey();
    ctxR.policy.micTruncBits = 128;

    DirectCommFlowEngine initiator{std::move(ctxI)};
    DirectCommFlowEngine responder{std::move(ctxR)};

    pc5::DirectCommPdu dcr;
    assert(initiator.start(dcr));
    assert(dcr.mic128Present);

    pc5::DirectCommPdu smc;
    assert(responder.handleIncoming(dcr, &smc));
    assert(smc.msgType == pc5::DirectCommMsgType::SMC);
    assert(smc.selectedIntAlg == INT_HMAC_SHA256_MIC128);
    assert(smc.mic128Present);

    pc5::DirectCommPdu comp;
    assert(initiator.handleIncoming(smc, &comp));
    assert(comp.msgType == pc5::DirectCommMsgType::SMC_COMP);
    assert(comp.mic128Present);

    // Tamper MIC-128
    comp.mic128.data()[0] ^= 0x01;

    pc5::DirectCommPdu out;
    bool ok = responder.handleIncoming(comp, &out);
    assert(!ok);
    assert(out.msgType == pc5::DirectCommMsgType::DCJ);
    assert(out.cause == static_cast<uint8_t>(DirectCommCause::DCJ_CAUSE_MIC_FAILURE));

    printf("  MIC-128 handshake tamper -> MIC_FAILURE: PASS\n");
}

static void testMic128WrongTagReject()
{
    DirectCommContext ctxI;
    ctxI.role = DirectCommRole::INITIATOR;
    ctxI.localL2Id = 1;
    ctxI.peerL2Id = 2;
    ctxI.txnId = 55;
    ctxI.knrpId = "knrp";
    ctxI.kNrProSe = testMasterKey();
    ctxI.policy.micTruncBits = 128;

    DirectCommContext ctxR;
    ctxR.role = DirectCommRole::RESPONDER;
    ctxR.localL2Id = 2;
    ctxR.peerL2Id = 1;
    ctxR.txnId = 55;
    ctxR.knrpId = "knrp";
    ctxR.kNrProSe = testMasterKey();
    ctxR.policy.micTruncBits = 128;

    DirectCommFlowEngine initiator{std::move(ctxI)};
    DirectCommFlowEngine responder{std::move(ctxR)};

    pc5::DirectCommPdu dcr, smc, comp;
    assert(initiator.start(dcr));
    assert(responder.handleIncoming(dcr, &smc));
    assert(initiator.handleIncoming(smc, &comp));

    // Replace MIC128 with MIC32 (wrong tag for selected alg).
    comp.mic128Present = false;
    comp.mic128 = {};
    comp.mic32Present = true;
    comp.mic32 = crypto::pc5::direct::ComputeMic32(responder.context().kInt, comp);

    pc5::DirectCommPdu out;
    bool ok = responder.handleIncoming(comp, &out);
    assert(!ok);
    assert(out.msgType == pc5::DirectCommMsgType::DCJ);
    assert(out.cause == static_cast<uint8_t>(DirectCommCause::DCJ_CAUSE_MIC_FAILURE));

    printf("  MIC-128 wrong MIC tag (MIC32) -> MIC_FAILURE: PASS\n");
}

static void testDuplicateDataReplayRejected()
{
    DirectCommContext ctxI;
    ctxI.role = DirectCommRole::INITIATOR;
    ctxI.localL2Id = 101;
    ctxI.peerL2Id = 202;
    ctxI.txnId = 77;
    ctxI.knrpId = "knrp";
    ctxI.kNrProSe = testMasterKey();

    DirectCommContext ctxR;
    ctxR.role = DirectCommRole::RESPONDER;
    ctxR.localL2Id = 202;
    ctxR.peerL2Id = 101;
    ctxR.txnId = 77;
    ctxR.knrpId = "knrp";
    ctxR.kNrProSe = testMasterKey();

    DirectCommFlowEngine initiator{std::move(ctxI)};
    DirectCommFlowEngine responder{std::move(ctxR)};

    // Complete handshake.
    pc5::DirectCommPdu dcr, smc, comp, dca;
    assert(initiator.start(dcr));
    assert(responder.handleIncoming(dcr, &smc));
    assert(initiator.handleIncoming(smc, &comp));
    assert(responder.handleIncoming(comp, &dca));
    assert(initiator.handleIncoming(dca, nullptr));

    assert(initiator.currentStep() == DirectCommStep::ESTABLISHED);
    assert(responder.currentStep() == DirectCommStep::ESTABLISHED);

    pc5::DirectCommPdu data;
    assert(initiator.makeDataTransfer(OctetString::FromAscii("HELLO"), data));

    pc5::DirectCommPdu ack;
    assert(responder.handleIncoming(data, &ack));
    assert(ack.msgType == pc5::DirectCommMsgType::DATA_XFER);

    // Replay exact duplicate packet (same seqNum/MIC): must be rejected.
    assert(!responder.handleIncoming(data, nullptr));

    printf("  Duplicate DATA_XFER replay rejected: PASS\n");
}

static void testPolicyMismatchReject()
{
    DirectCommContext ctxI;
    ctxI.role = DirectCommRole::INITIATOR;
    ctxI.localL2Id = 1;
    ctxI.peerL2Id = 2;
    ctxI.txnId = 4;
    ctxI.knrpId = "knrp";
    ctxI.kNrProSe = testMasterKey();
    ctxI.policy.intAlgList = {9};

    DirectCommContext ctxR;
    ctxR.role = DirectCommRole::RESPONDER;
    ctxR.localL2Id = 2;
    ctxR.peerL2Id = 1;
    ctxR.txnId = 4;
    ctxR.knrpId = "knrp";
    ctxR.kNrProSe = testMasterKey();
    ctxR.policy.intAlgList = {1};

    DirectCommFlowEngine initiator{std::move(ctxI)};
    DirectCommFlowEngine responder{std::move(ctxR)};

    pc5::DirectCommPdu dcr;
    assert(initiator.start(dcr));

    pc5::DirectCommPdu out;
    bool ok = responder.handleIncoming(dcr, &out);
    assert(!ok);
    assert(out.msgType == pc5::DirectCommMsgType::DCJ);
    assert(out.cause == static_cast<uint8_t>(DirectCommCause::DCJ_CAUSE_POLICY_MISMATCH_INT));
    assert(responder.currentStep() == DirectCommStep::REJECTED);

    printf("  Negative policy mismatch -> REJECT: PASS\n");
}

int main()
{
    testHappyPathUdp();
    testWrongOrderReject();
    testMicFailureReject();
    testMic128HandshakeAndTamperReject();
    testMic128WrongTagReject();
    testDuplicateDataReplayRejected();
    testPolicyMismatchReject();

    printf("OK\n");
    return 0;
}
