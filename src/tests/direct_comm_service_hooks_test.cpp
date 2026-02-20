#include <cassert>
#include <cstdio>
#include <utility>

#include <lib/crypt/direct_comm_kdf.hpp>
#include <ue/prose/direct_comm_keystore.hpp>
#include <ue/prose/pc5_direct_comm_flow.hpp>

using namespace nr::ue::prose;

static OctetString mk32(const std::string &hex)
{
    auto k = OctetString::FromHex(hex);
    assert(k.length() == 32);
    return k;
}

static void testResponderUsesKeystoreForInboundDcrU()
{
    // Keystore contains only a wildcard entry for the peer.
    KnrpMaterial m;
    m.wildcardPeer = true;
    m.peerL2Id = 0;
    m.knrpId = "knrp-ks";
    m.appId = "default";
    m.kNrProSe = mk32("00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF");

    DirectCommKnrpKeystore store{{m}};

    DirectCommContext ctxR;
    ctxR.role = DirectCommRole::RESPONDER;
    ctxR.localL2Id = 2002;
    ctxR.peerL2Id = 1001;
    ctxR.txnId = 9;
    ctxR.appId = "default";
    ctxR.knrpKeystore = &store;
    ctxR.knrpId = "(unset)";
    ctxR.kNrProSe = {}; // force keystore path

    DirectCommFlowEngine responder{std::move(ctxR)};

    pc5::DirectCommPdu dcr;
    dcr.version = 1;
    dcr.msgType = pc5::DirectCommMsgType::DCR_U;
    dcr.srcL2Id = 1001;
    dcr.dstL2Id = 2002;
    dcr.txnId = 9;
    dcr.seqNum = 1;
    dcr.knrpId = "knrp-ks";
    dcr.nonceI = OctetString::FromSpare(16);
    for (int i = 0; i < 16; ++i)
        dcr.nonceI.data()[i] = static_cast<uint8_t>(i);
    dcr.intAlgList = {0x01};
    dcr.encAlgList = {0x00};
    dcr.intRequired = 1;
    dcr.encRequired = 0;
    dcr.userInfo = "u";

    // DCR_U is unsigned in this subset; responder will respond with SMC signed by K_pre_int.
    pc5::DirectCommPdu smc;
    bool ok = responder.handleIncoming(dcr, &smc);
    assert(ok);
    assert(smc.msgType == pc5::DirectCommMsgType::SMC);
    assert(responder.context().knrpId == "knrp-ks");
    assert(responder.context().kNrProSe.length() == 32);

    OctetString kPre = crypto::pc5::direct::DeriveKPreInt(m.kNrProSe, "knrp-ks");
    assert(crypto::pc5::direct::VerifyMic32(kPre, smc));

    std::printf("  Responder keystore hook: PASS\n");
}

static void testResponderRejectsWhenKeystoreMissing()
{
    DirectCommKnrpKeystore empty;

    DirectCommContext ctxR;
    ctxR.role = DirectCommRole::RESPONDER;
    ctxR.localL2Id = 2;
    ctxR.peerL2Id = 1;
    ctxR.txnId = 1;
    ctxR.knrpKeystore = &empty;
    ctxR.kNrProSe = {};

    DirectCommFlowEngine responder{std::move(ctxR)};

    pc5::DirectCommPdu dcr;
    dcr.version = 1;
    dcr.msgType = pc5::DirectCommMsgType::DCR_U;
    dcr.srcL2Id = 1;
    dcr.dstL2Id = 2;
    dcr.txnId = 1;
    dcr.seqNum = 1;
    dcr.knrpId = "missing";
    dcr.nonceI = OctetString::FromSpare(16);

    pc5::DirectCommPdu out;
    bool ok = responder.handleIncoming(dcr, &out);
    assert(!ok);
    assert(out.msgType == pc5::DirectCommMsgType::DCJ);
    assert(out.cause == static_cast<uint8_t>(pc5::DirectCommRejectCause::DCJ_CAUSE_KEY_NOT_FOUND));

    std::printf("  Responder keystore missing => KEY_NOT_FOUND: PASS\n");
}

int main()
{
    testResponderUsesKeystoreForInboundDcrU();
    testResponderRejectsWhenKeystoreMissing();
    std::puts("direct_comm_service_hooks_test: PASS");
    return 0;
}
