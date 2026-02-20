#include <cassert>
#include <cstdio>

#include <ue/prose/relay_flow.hpp>

using namespace nr::ue::prose;

static OctetString kMaster()
{
    return OctetString::FromHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
}

static OctetString kDuik()
{
    return OctetString::FromHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
}

static void setupPair(RelayFlowEngine &relay, RelayFlowEngine &remote, RelaySignalPdu &announce, RelaySignalPdu &req)
{
    assert(relay.startAnnounce(announce));
    assert(remote.handleAnnounce(announce));
    assert(remote.sendDirectCommRequest(req));
}

static void testRoundtrip()
{
    RelayUeContext relayCtx;
    relayCtx.ueId = 100;
    relayCtx.isRelay = true;
    relayCtx.relayServiceCode = "svc-dcr-sec";
    relayCtx.kNrProSe = kMaster();
    relayCtx.dUik = kDuik();
    relayCtx.dUikKeyId = 7;

    RelayUeContext remoteCtx;
    remoteCtx.ueId = 200;
    remoteCtx.isRelay = false;
    remoteCtx.relayServiceCode = "svc-dcr-sec";
    remoteCtx.kNrProSe = kMaster();
    remoteCtx.dUik = kDuik();
    remoteCtx.dUikKeyId = 7;

    RelayFlowEngine relay(std::move(relayCtx));
    RelayFlowEngine remote(std::move(remoteCtx));

    RelaySignalPdu announce, req, accept;
    setupPair(relay, remote, announce, req);
    assert(req.keyId == 7);
    assert(req.utcCounter != 0);

    assert(relay.handleDirectCommRequest(req, accept));
    assert(remote.handleDirectCommAccept(accept));
    assert(remote.currentStep() == RelayStep::ESTABLISHED);
    assert(relay.currentStep() == RelayStep::ESTABLISHED);

    printf("  roundtrip: PASS\n");
}

static void testTamper()
{
    RelayUeContext relayCtx;
    relayCtx.ueId = 101;
    relayCtx.isRelay = true;
    relayCtx.relayServiceCode = "svc-dcr-sec";
    relayCtx.kNrProSe = kMaster();
    relayCtx.dUik = kDuik();
    relayCtx.dUikKeyId = 7;

    RelayUeContext remoteCtx;
    remoteCtx.ueId = 201;
    remoteCtx.isRelay = false;
    remoteCtx.relayServiceCode = "svc-dcr-sec";
    remoteCtx.kNrProSe = kMaster();
    remoteCtx.dUik = kDuik();
    remoteCtx.dUikKeyId = 7;

    RelayFlowEngine relay(std::move(relayCtx));
    RelayFlowEngine remote(std::move(remoteCtx));

    RelaySignalPdu announce, req, accept;
    setupPair(relay, remote, announce, req);
    req.nonce.data()[0] ^= 0x01;
    assert(!relay.handleDirectCommRequest(req, accept));

    printf("  tamper: PASS\n");
}

static void testWrongKeyId()
{
    RelayUeContext relayCtx;
    relayCtx.ueId = 102;
    relayCtx.isRelay = true;
    relayCtx.relayServiceCode = "svc-dcr-sec";
    relayCtx.kNrProSe = kMaster();
    relayCtx.dUik = kDuik();
    relayCtx.dUikKeyId = 9;

    RelayUeContext remoteCtx;
    remoteCtx.ueId = 202;
    remoteCtx.isRelay = false;
    remoteCtx.relayServiceCode = "svc-dcr-sec";
    remoteCtx.kNrProSe = kMaster();
    remoteCtx.dUik = kDuik();
    remoteCtx.dUikKeyId = 7;

    RelayFlowEngine relay(std::move(relayCtx));
    RelayFlowEngine remote(std::move(remoteCtx));

    RelaySignalPdu announce, req, accept;
    setupPair(relay, remote, announce, req);
    assert(!relay.handleDirectCommRequest(req, accept));

    printf("  wrong keyId: PASS\n");
}

static void testReplay()
{
    // DCR MIC can still be valid for a replayed frame, so anti-replay must reject by counter.
    crypto::relay::RelayAntiReplay ar;

    RelaySignalPdu req;
    req.relayMsgType = RelayMsgType::DIRECT_COMM_REQUEST;
    req.srcUeId = 203;
    req.dstUeId = 103;
    req.counter = 5;
    req.relayServiceCode = "svc-dcr-sec";
    req.keyId = 7;
    req.utcCounter = 0x01020304;
    req.nonce = OctetString::FromHex("68d6e8da3c244e6fd2820d326c7e40a4");
    req.mic = crypto::relay::ComputeDcrMic32A9(kDuik(), req.keyId, static_cast<uint8_t>(req.relayMsgType),
                                               req.srcUeId, req.dstUeId, req.counter,
                                               req.utcCounter, req.relayServiceCode, req.nonce);

    assert(crypto::relay::VerifyDcrMic32A9(kDuik(), req.keyId, static_cast<uint8_t>(req.relayMsgType),
                                           req.srcUeId, req.dstUeId, req.counter,
                                           req.utcCounter, req.relayServiceCode, req.nonce, req.mic));

    assert(ar.accept(req.srcUeId, req.dstUeId, req.counter));
    assert(!ar.accept(req.srcUeId, req.dstUeId, req.counter));

    printf("  replay: PASS\n");
}

int main()
{
    testRoundtrip();
    testTamper();
    testWrongKeyId();
    testReplay();
    printf("OK\n");
    return 0;
}
