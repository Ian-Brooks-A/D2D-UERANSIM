// 2-UE PC5-only relay E2E test.
// Drives RelayFlowEngine for Relay UE and Remote UE through the full
// IDLE -> DISCOVERY -> AUTH -> SECURED -> ESTABLISHED flow.
// Asserts step transitions, MIC integrity, key derivation, and anti-replay.
// No PC3 networking; all material locally provisioned/mock.

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>

#include <ue/prose/relay_flow.hpp>

using namespace nr::ue::prose;
using namespace crypto::relay;

static OctetString mockMasterKey()
{
    return OctetString::FromHex(
        "aabbccdd11223344aabbccdd11223344aabbccdd11223344aabbccdd11223344");
}

// ── Helper: assert step name ────────────────────────────────────────────

static void assertStep(const RelayFlowEngine &eng, RelayStep expected, const char *label)
{
    RelayStep actual = eng.currentStep();
    if (actual != expected)
    {
        fprintf(stderr, "FAIL [%s]: expected step %s, got %s\n",
                label, RelayStepName(expected), RelayStepName(actual));
        assert(false);
    }
}

// ── Helper: format keyId (first 8 bytes of kRelay as hex) ───────────────

static std::string keyIdHex(const OctetString &kRelay)
{
    if (kRelay.length() == 0)
        return "(none)";
    char buf[20];
    int n = kRelay.length() < 8 ? kRelay.length() : 8;
    for (int i = 0; i < n; i++)
        snprintf(buf + i * 2, 3, "%02x", kRelay.data()[i]);
    buf[n * 2] = '\0';
    return std::string(buf);
}

// ── Helper: print transitions + keyId ───────────────────────────────────

static void printTransitions(const char *label, const RelayFlowEngine &eng)
{
    auto ts = eng.transitions();
    std::string kid = keyIdHex(eng.context().kRelay);
    printf("    [%s] keyId=%s transitions (%zu):", label, kid.c_str(), ts.size());
    for (auto &t : ts)
        printf(" %s->%s(@%lums)", RelayStepName(t.from), RelayStepName(t.to),
               (unsigned long)(t.timestampMs % 100000));
    printf("\n");
}

// ── Test 1: Full happy-path relay flow ──────────────────────────────────

static void testHappyPath()
{
    // Setup: both UEs share the same master key and relay service code
    RelayUeContext relayCtx;
    relayCtx.ueId = 100;
    relayCtx.isRelay = true;
    relayCtx.relayServiceCode = "relay-svc-e2e";
    relayCtx.kNrProSe = mockMasterKey();

    RelayUeContext remoteCtx;
    remoteCtx.ueId = 200;
    remoteCtx.isRelay = false;
    remoteCtx.relayServiceCode = "relay-svc-e2e";
    remoteCtx.kNrProSe = mockMasterKey();

    RelayFlowEngine relay(std::move(relayCtx));
    RelayFlowEngine remote(std::move(remoteCtx));

    // Both start IDLE
    assertStep(relay, RelayStep::IDLE, "relay-init");
    assertStep(remote, RelayStep::IDLE, "remote-init");

    // Step 1: Relay announces
    RelaySignalPdu announcePdu;
    assert(relay.startAnnounce(announcePdu));
    assertStep(relay, RelayStep::DISCOVERY, "relay-after-announce");
    assert(announcePdu.relayMsgType == RelayMsgType::RELAY_ANNOUNCE);
    assert(announcePdu.srcUeId == 100);

    // Encode/decode the announce PDU (simulate PC5 transport)
    OctetString announceBuf;
    assert(EncodeRelaySignalPdu(announcePdu, announceBuf));
    RelaySignalPdu decodedAnnounce;
    assert(DecodeRelaySignalPdu(announceBuf.data(), announceBuf.length(), decodedAnnounce));
    assert(decodedAnnounce.srcUeId == 100);

    // Step 2: Remote receives announce
    assert(remote.handleAnnounce(decodedAnnounce));
    assertStep(remote, RelayStep::DISCOVERY, "remote-after-announce");

    // Step 3: Remote sends DirectCommRequest
    RelaySignalPdu reqPdu;
    assert(remote.sendDirectCommRequest(reqPdu));
    assertStep(remote, RelayStep::AUTH_REQUEST, "remote-after-req");
    assert(reqPdu.relayMsgType == RelayMsgType::DIRECT_COMM_REQUEST);
    assert(reqPdu.mic != 0);

    // Encode/decode request
    OctetString reqBuf;
    assert(EncodeRelaySignalPdu(reqPdu, reqBuf));
    RelaySignalPdu decodedReq;
    assert(DecodeRelaySignalPdu(reqBuf.data(), reqBuf.length(), decodedReq));

    // Step 4: Relay handles request, produces accept
    RelaySignalPdu acceptPdu;
    assert(relay.handleDirectCommRequest(decodedReq, acceptPdu));
    assertStep(relay, RelayStep::ESTABLISHED, "relay-after-accept");
    assert(acceptPdu.relayMsgType == RelayMsgType::DIRECT_COMM_ACCEPT);
    assert(acceptPdu.mic != 0);

    // Encode/decode accept
    OctetString acceptBuf;
    assert(EncodeRelaySignalPdu(acceptPdu, acceptBuf));
    RelaySignalPdu decodedAccept;
    assert(DecodeRelaySignalPdu(acceptBuf.data(), acceptBuf.length(), decodedAccept));

    // Step 5: Remote handles accept
    assert(remote.handleDirectCommAccept(decodedAccept));
    assertStep(remote, RelayStep::ESTABLISHED, "remote-established");

    // Verify both sides derived the same keys
    assert(relay.context().kRelay.length() == 32);
    assert(remote.context().kRelay.length() == 32);
    assert(memcmp(relay.context().kRelay.data(),
                  remote.context().kRelay.data(), 32) == 0);
    assert(memcmp(relay.context().kRelayInt.data(),
                  remote.context().kRelayInt.data(), 32) == 0);
    assert(memcmp(relay.context().kRelayEnc.data(),
                  remote.context().kRelayEnc.data(), 16) == 0);

    // Verify step transitions
    auto relayTs = relay.transitions();
    auto remoteTs = remote.transitions();

    // Relay: IDLE->DISCOVERY, DISCOVERY->AUTH_RESPONSE, AUTH_RESPONSE->SECURED, SECURED->ESTABLISHED
    assert(relayTs.size() == 4);
    assert(relayTs[0].from == RelayStep::IDLE && relayTs[0].to == RelayStep::DISCOVERY);
    assert(relayTs[1].from == RelayStep::DISCOVERY && relayTs[1].to == RelayStep::AUTH_RESPONSE);
    assert(relayTs[2].from == RelayStep::AUTH_RESPONSE && relayTs[2].to == RelayStep::SECURED);
    assert(relayTs[3].from == RelayStep::SECURED && relayTs[3].to == RelayStep::ESTABLISHED);

    // Remote: IDLE->DISCOVERY, DISCOVERY->AUTH_REQUEST, AUTH_REQUEST->SECURED, SECURED->ESTABLISHED
    assert(remoteTs.size() == 4);
    assert(remoteTs[0].from == RelayStep::IDLE && remoteTs[0].to == RelayStep::DISCOVERY);
    assert(remoteTs[1].from == RelayStep::DISCOVERY && remoteTs[1].to == RelayStep::AUTH_REQUEST);
    assert(remoteTs[2].from == RelayStep::AUTH_REQUEST && remoteTs[2].to == RelayStep::SECURED);
    assert(remoteTs[3].from == RelayStep::SECURED && remoteTs[3].to == RelayStep::ESTABLISHED);

    // All transitions have valid timestamps
    for (auto &t : relayTs)
        assert(t.timestampMs > 0);
    for (auto &t : remoteTs)
        assert(t.timestampMs > 0);

    printTransitions("Relay", relay);
    printTransitions("Remote", remote);

    printf("  Test 1 (happy path relay flow): PASS\n");
}

// ── Test 2: MIC tamper detection ────────────────────────────────────────

static void testMicTamper()
{
    RelayUeContext relayCtx;
    relayCtx.ueId = 101;
    relayCtx.isRelay = true;
    relayCtx.relayServiceCode = "relay-svc-mic";
    relayCtx.kNrProSe = mockMasterKey();

    RelayUeContext remoteCtx;
    remoteCtx.ueId = 201;
    remoteCtx.isRelay = false;
    remoteCtx.relayServiceCode = "relay-svc-mic";
    remoteCtx.kNrProSe = mockMasterKey();

    RelayFlowEngine relay(std::move(relayCtx));
    RelayFlowEngine remote(std::move(remoteCtx));

    RelaySignalPdu announcePdu;
    assert(relay.startAnnounce(announcePdu));
    assert(remote.handleAnnounce(announcePdu));

    RelaySignalPdu reqPdu;
    assert(remote.sendDirectCommRequest(reqPdu));

    // Tamper with MIC
    reqPdu.mic ^= 0xDEADBEEF;

    RelaySignalPdu acceptPdu;
    bool ok = relay.handleDirectCommRequest(reqPdu, acceptPdu);
    assert(!ok);
    assertStep(relay, RelayStep::FAILED, "relay-mic-tamper");

    printf("  Test 2 (MIC tamper detection): PASS\n");
}

// ── Test 3: Wrong master key ────────────────────────────────────────────

static void testWrongKey()
{
    RelayUeContext relayCtx;
    relayCtx.ueId = 102;
    relayCtx.isRelay = true;
    relayCtx.relayServiceCode = "relay-svc-key";
    relayCtx.kNrProSe = mockMasterKey();

    RelayUeContext remoteCtx;
    remoteCtx.ueId = 202;
    remoteCtx.isRelay = false;
    remoteCtx.relayServiceCode = "relay-svc-key";
    // Different master key!
    remoteCtx.kNrProSe = OctetString::FromHex(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    RelayFlowEngine relay(std::move(relayCtx));
    RelayFlowEngine remote(std::move(remoteCtx));

    RelaySignalPdu announcePdu;
    assert(relay.startAnnounce(announcePdu));
    assert(remote.handleAnnounce(announcePdu));

    RelaySignalPdu reqPdu;
    assert(remote.sendDirectCommRequest(reqPdu));

    RelaySignalPdu acceptPdu;
    bool ok = relay.handleDirectCommRequest(reqPdu, acceptPdu);
    assert(!ok);
    assertStep(relay, RelayStep::FAILED, "relay-wrong-key");

    printf("  Test 3 (wrong master key rejected): PASS\n");
}

// ── Test 4: PDU encode/decode roundtrip ─────────────────────────────────

static void testPduRoundtrip()
{
    RelaySignalPdu pdu;
    pdu.relayMsgType = RelayMsgType::DIRECT_COMM_REQUEST;
    pdu.srcUeId = 42;
    pdu.dstUeId = 99;
    pdu.counter = 7;
    pdu.relayServiceCode = "test-svc";
    pdu.nonce = OctetString::FromHex("0102030405060708090a0b0c0d0e0f10");
    pdu.mic = 0xCAFEBEEF;

    OctetString buf;
    assert(EncodeRelaySignalPdu(pdu, buf));

    RelaySignalPdu decoded;
    assert(DecodeRelaySignalPdu(buf.data(), buf.length(), decoded));

    assert(decoded.relayMsgType == pdu.relayMsgType);
    assert(decoded.srcUeId == 42);
    assert(decoded.dstUeId == 99);
    assert(decoded.counter == 7);
    assert(decoded.relayServiceCode == "test-svc");
    assert(decoded.nonce.length() == 16);
    assert(decoded.mic == 0xCAFEBEEF);

    printf("  Test 4 (PDU encode/decode roundtrip): PASS\n");
}

// ── Test 5: Role enforcement ────────────────────────────────────────────

static void testRoleEnforcement()
{
    // Remote UE cannot startAnnounce
    RelayUeContext remoteCtx;
    remoteCtx.ueId = 300;
    remoteCtx.isRelay = false;
    remoteCtx.kNrProSe = mockMasterKey();

    RelayFlowEngine remote(std::move(remoteCtx));
    RelaySignalPdu pdu;
    assert(!remote.startAnnounce(pdu));

    // Relay UE cannot sendDirectCommRequest
    RelayUeContext relayCtx;
    relayCtx.ueId = 301;
    relayCtx.isRelay = true;
    relayCtx.kNrProSe = mockMasterKey();

    RelayFlowEngine relay(std::move(relayCtx));
    RelaySignalPdu announce;
    assert(relay.startAnnounce(announce));
    RelaySignalPdu req;
    assert(!relay.sendDirectCommRequest(req));

    printf("  Test 5 (role enforcement): PASS\n");
}

// ── Test 6: Step ordering enforcement ───────────────────────────────────

static void testStepOrdering()
{
    RelayUeContext ctx;
    ctx.ueId = 400;
    ctx.isRelay = false;
    ctx.kNrProSe = mockMasterKey();

    RelayFlowEngine remote(std::move(ctx));

    // Cannot send request before discovery
    RelaySignalPdu req;
    assert(!remote.sendDirectCommRequest(req));

    // Cannot handle accept before auth_request
    RelaySignalPdu fakeAccept;
    fakeAccept.relayMsgType = RelayMsgType::DIRECT_COMM_ACCEPT;
    assert(!remote.handleDirectCommAccept(fakeAccept));

    printf("  Test 6 (step ordering enforcement): PASS\n");
}

// ── Test 7: Anti-replay at relay flow level ─────────────────────────────

static void testAntiReplay()
{
    RelayUeContext relayCtx;
    relayCtx.ueId = 500;
    relayCtx.isRelay = true;
    relayCtx.relayServiceCode = "relay-svc-ar";
    relayCtx.kNrProSe = mockMasterKey();

    RelayUeContext remoteCtx;
    remoteCtx.ueId = 600;
    remoteCtx.isRelay = false;
    remoteCtx.relayServiceCode = "relay-svc-ar";
    remoteCtx.kNrProSe = mockMasterKey();

    RelayFlowEngine relay(std::move(relayCtx));
    RelayFlowEngine remote(std::move(remoteCtx));

    RelaySignalPdu announcePdu;
    assert(relay.startAnnounce(announcePdu));
    assert(remote.handleAnnounce(announcePdu));

    RelaySignalPdu reqPdu;
    assert(remote.sendDirectCommRequest(reqPdu));

    // First attempt succeeds
    RelaySignalPdu acceptPdu;
    assert(relay.handleDirectCommRequest(reqPdu, acceptPdu));
    assertStep(relay, RelayStep::ESTABLISHED, "relay-ar-established");

    // After ESTABLISHED, relay cannot handle another request (wrong state)
    RelaySignalPdu accept2;
    bool ok = relay.handleDirectCommRequest(reqPdu, accept2);
    assert(!ok); // relay is ESTABLISHED, not DISCOVERY

    // Remote also cannot re-send request (wrong state)
    RelaySignalPdu req2;
    ok = remote.sendDirectCommRequest(req2);
    assert(!ok); // remote is AUTH_REQUEST, not DISCOVERY

    printTransitions("Relay-AR", relay);
    printf("  Test 7 (anti-replay / no re-entry after ESTABLISHED): PASS\n");
}

// ── Test 8: Accept MIC tamper (remote side rejects) ─────────────────────

static void testAcceptMicTamper()
{
    RelayUeContext relayCtx;
    relayCtx.ueId = 700;
    relayCtx.isRelay = true;
    relayCtx.relayServiceCode = "relay-svc-amt";
    relayCtx.kNrProSe = mockMasterKey();

    RelayUeContext remoteCtx;
    remoteCtx.ueId = 800;
    remoteCtx.isRelay = false;
    remoteCtx.relayServiceCode = "relay-svc-amt";
    remoteCtx.kNrProSe = mockMasterKey();

    RelayFlowEngine relay(std::move(relayCtx));
    RelayFlowEngine remote(std::move(remoteCtx));

    RelaySignalPdu announcePdu;
    assert(relay.startAnnounce(announcePdu));
    assert(remote.handleAnnounce(announcePdu));

    RelaySignalPdu reqPdu;
    assert(remote.sendDirectCommRequest(reqPdu));

    RelaySignalPdu acceptPdu;
    assert(relay.handleDirectCommRequest(reqPdu, acceptPdu));

    // Tamper with accept MIC
    acceptPdu.mic ^= 0x12345678;

    bool ok = remote.handleDirectCommAccept(acceptPdu);
    assert(!ok);
    assertStep(remote, RelayStep::FAILED, "remote-accept-mic-tamper");

    printTransitions("Remote-AMT", remote);
    printf("  Test 8 (accept MIC tamper rejected by remote): PASS\n");
}

// ── Test 9: keyId logged and non-zero after establishment ───────────────

static void testKeyIdLogged()
{
    RelayUeContext relayCtx;
    relayCtx.ueId = 900;
    relayCtx.isRelay = true;
    relayCtx.relayServiceCode = "relay-svc-kid";
    relayCtx.kNrProSe = mockMasterKey();

    RelayUeContext remoteCtx;
    remoteCtx.ueId = 1000;
    remoteCtx.isRelay = false;
    remoteCtx.relayServiceCode = "relay-svc-kid";
    remoteCtx.kNrProSe = mockMasterKey();

    RelayFlowEngine relay(std::move(relayCtx));
    RelayFlowEngine remote(std::move(remoteCtx));

    // Before flow: no keys
    assert(relay.context().kRelay.length() == 0);
    assert(remote.context().kRelay.length() == 0);

    // Run full flow
    RelaySignalPdu announcePdu, reqPdu, acceptPdu;
    assert(relay.startAnnounce(announcePdu));
    assert(remote.handleAnnounce(announcePdu));
    assert(remote.sendDirectCommRequest(reqPdu));
    assert(relay.handleDirectCommRequest(reqPdu, acceptPdu));
    assert(remote.handleDirectCommAccept(acceptPdu));

    // After flow: keys present and matching
    std::string relayKid = keyIdHex(relay.context().kRelay);
    std::string remoteKid = keyIdHex(remote.context().kRelay);
    assert(relayKid == remoteKid);
    assert(relayKid != "(none)");
    assert(relayKid.size() == 16); // 8 bytes = 16 hex chars

    printTransitions("Relay-KID", relay);
    printTransitions("Remote-KID", remote);
    printf("    keyId match: %s\n", relayKid.c_str());
    printf("  Test 9 (keyId logged and matching): PASS\n");
}

// ── Test 10: Malformed PDU decode rejects bad lengths / trailing bytes ──

static void testMalformedDecode()
{
    // Too short
    uint8_t shortBuf[5] = {0};
    RelaySignalPdu out;
    assert(!DecodeRelaySignalPdu(shortBuf, (int)sizeof(shortBuf), out));

    // svcLen exceeds remaining
    {
        OctetString b;
        // msgType + src + dst + ctr
        b.appendOctet((uint8_t)RelayMsgType::RELAY_ANNOUNCE);
        for (int i = 0; i < 12; i++) b.appendOctet(0x00);
        // svcLen = 0x0010 but provide 1 byte
        b.appendOctet(0x00);
        b.appendOctet(0x10);
        b.appendOctet('x');
        assert(!DecodeRelaySignalPdu(b.data(), b.length(), out));
    }

    // nonceLen exceeds remaining
    {
        OctetString b;
        b.appendOctet((uint8_t)RelayMsgType::RELAY_ANNOUNCE);
        for (int i = 0; i < 12; i++) b.appendOctet(0x00);
        // svcLen=0
        b.appendOctet(0x00);
        b.appendOctet(0x00);
        // nonceLen = 0x0010 but provide 1 byte
        b.appendOctet(0x00);
        b.appendOctet(0x10);
        b.appendOctet(0xAA);
        assert(!DecodeRelaySignalPdu(b.data(), b.length(), out));
    }

    // Trailing bytes should fail (pos != len)
    {
        RelaySignalPdu pdu;
        pdu.relayMsgType = RelayMsgType::DIRECT_COMM_REQUEST;
        pdu.srcUeId = 1;
        pdu.dstUeId = 2;
        pdu.counter = 3;
        pdu.relayServiceCode = "svc";
        pdu.nonce = OctetString::FromHex("0102030405060708090a0b0c0d0e0f10");
        pdu.mic = 0x01020304;
        OctetString b;
        assert(EncodeRelaySignalPdu(pdu, b));
        b.appendOctet(0xFF);
        assert(!DecodeRelaySignalPdu(b.data(), b.length(), out));
    }

    // Unknown message type should fail
    {
        RelaySignalPdu pdu;
        pdu.relayMsgType = (RelayMsgType)0x99;
        pdu.srcUeId = 1;
        pdu.dstUeId = 2;
        pdu.counter = 3;
        pdu.relayServiceCode = "svc";
        pdu.nonce = OctetString::FromHex("0102030405060708090a0b0c0d0e0f10");
        pdu.mic = 0;
        OctetString b;
        // Encode writes raw msgType even if unknown (caller bug), decoder must reject
        assert(EncodeRelaySignalPdu(pdu, b));
        assert(!DecodeRelaySignalPdu(b.data(), b.length(), out));
    }

    printf("  Test 10 (malformed decode rejected): PASS\n");
}

// ── Test 11: Nonce length enforcement in flow handlers ─────────────────

static void testNonceLenEnforcement()
{
    RelayUeContext relayCtx;
    relayCtx.ueId = 1100;
    relayCtx.isRelay = true;
    relayCtx.relayServiceCode = "relay-svc-nonce";
    relayCtx.kNrProSe = mockMasterKey();

    RelayUeContext remoteCtx;
    remoteCtx.ueId = 1200;
    remoteCtx.isRelay = false;
    remoteCtx.relayServiceCode = "relay-svc-nonce";
    remoteCtx.kNrProSe = mockMasterKey();

    RelayFlowEngine relay(std::move(relayCtx));
    RelayFlowEngine remote(std::move(remoteCtx));

    RelaySignalPdu announce;
    assert(relay.startAnnounce(announce));

    // Break announce nonce length
    announce.nonce = OctetString::FromHex("0102");
    assert(!remote.handleAnnounce(announce));

    printf("  Test 11 (nonce length enforcement): PASS\n");
}

// ── main ────────────────────────────────────────────────────────────────

int main()
{
    testHappyPath();
    testMicTamper();
    testWrongKey();
    testPduRoundtrip();
    testRoleEnforcement();
    testStepOrdering();
    testAntiReplay();
    testAcceptMicTamper();
    testKeyIdLogged();
    testMalformedDecode();
    testNonceLenEnforcement();

    printf("OK\n");
    return 0;
}
