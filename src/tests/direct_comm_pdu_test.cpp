// PC5 Direct Communication PDU encode/decode tests.
// Covers: roundtrip (all msg types), missing IE rejection,
//         unknown IE tolerance, truncated PDU rejection.

#include <cassert>
#include <cstdio>
#include <cstring>

#include <lib/pc5/direct_comm_pdu.hpp>

using namespace pc5;

// ── Helper: build a 16-byte mock nonce ──────────────────────────────────

static OctetString mockNonce(uint8_t seed)
{
    OctetString n;
    for (int i = 0; i < 16; i++)
        n.appendOctet(static_cast<uint8_t>(seed + i));
    return n;
}

// ── Test 1: DCR-U roundtrip ─────────────────────────────────────────────

static void testDcrURoundtrip()
{
    DirectCommPdu pdu;
    pdu.version = 1;
    pdu.msgType = DirectCommMsgType::DCR_U;
    pdu.srcL2Id = 0x11223344;
    pdu.dstL2Id = 0x55667788;
    pdu.txnId = 0xAABBCCDD;
    pdu.seqNum = 1;
    pdu.knrpId = "knrp-001";
    pdu.nonceI = mockNonce(0x10);
    pdu.intAlgList = {0x01, 0x02};
    pdu.encAlgList = {0x10};
    pdu.intRequired = 1;
    pdu.encRequired = 0;
    pdu.userInfo = "initiator-app-id";
    pdu.mic32 = 0xDEADBEEF;

    OctetString buf;
    assert(EncodeDirectCommPdu(pdu, buf));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(dec.has_value());

    assert(dec->version == 1);
    assert(dec->msgType == DirectCommMsgType::DCR_U);
    assert(dec->srcL2Id == 0x11223344);
    assert(dec->dstL2Id == 0x55667788);
    assert(dec->txnId == 0xAABBCCDD);
    assert(dec->seqNum == 1);
    assert(dec->knrpId == "knrp-001");
    assert(dec->nonceI.length() == 16);
    assert(memcmp(dec->nonceI.data(), pdu.nonceI.data(), 16) == 0);
    assert(dec->intAlgList.size() == 2);
    assert(dec->intAlgList[0] == 0x01 && dec->intAlgList[1] == 0x02);
    assert(dec->encAlgList.size() == 1 && dec->encAlgList[0] == 0x10);
    assert(dec->intRequired == 1);
    assert(dec->encRequired == 0);
    assert(dec->userInfo == "initiator-app-id");
    assert(dec->mic32 == 0xDEADBEEF);

    printf("  Test 1 (DCR-U roundtrip): PASS\n");
}

// ── Test 2: SMC roundtrip ───────────────────────────────────────────────

static void testSmcRoundtrip()
{
    DirectCommPdu pdu;
    pdu.msgType = DirectCommMsgType::SMC;
    pdu.srcL2Id = 100;
    pdu.dstL2Id = 200;
    pdu.txnId = 42;
    pdu.seqNum = 2;
    pdu.nonceR = mockNonce(0x20);
    pdu.selectedIntAlg = 0x01;
    pdu.selectedEncAlg = 0x10;
    pdu.knrpId = "knrp-001";
    pdu.mic32 = 0xCAFEBABE;

    OctetString buf;
    assert(EncodeDirectCommPdu(pdu, buf));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(dec.has_value());
    assert(dec->msgType == DirectCommMsgType::SMC);
    assert(dec->nonceR.length() == 16);
    assert(memcmp(dec->nonceR.data(), pdu.nonceR.data(), 16) == 0);
    assert(dec->selectedIntAlg == 0x01);
    assert(dec->selectedEncAlg == 0x10);
    assert(dec->knrpId == "knrp-001");
    assert(dec->mic32 == 0xCAFEBABE);

    printf("  Test 2 (SMC roundtrip): PASS\n");
}

// ── Test 3: SMC-COMP roundtrip ──────────────────────────────────────────

static void testSmcCompRoundtrip()
{
    DirectCommPdu pdu;
    pdu.msgType = DirectCommMsgType::SMC_COMP;
    pdu.srcL2Id = 200;
    pdu.dstL2Id = 100;
    pdu.txnId = 42;
    pdu.seqNum = 3;
    pdu.result = 0;
    pdu.mic32 = 0x12345678;

    OctetString buf;
    assert(EncodeDirectCommPdu(pdu, buf));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(dec.has_value());
    assert(dec->msgType == DirectCommMsgType::SMC_COMP);
    assert(dec->result == 0);
    assert(dec->mic32 == 0x12345678);

    printf("  Test 3 (SMC-COMP roundtrip): PASS\n");
}

// ── Test 4: DCA roundtrip ───────────────────────────────────────────────

static void testDcaRoundtrip()
{
    DirectCommPdu pdu;
    pdu.msgType = DirectCommMsgType::DCA;
    pdu.srcL2Id = 100;
    pdu.dstL2Id = 200;
    pdu.txnId = 42;
    pdu.seqNum = 4;
    pdu.mic32 = 0xABCD0000;

    OctetString buf;
    assert(EncodeDirectCommPdu(pdu, buf));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(dec.has_value());
    assert(dec->msgType == DirectCommMsgType::DCA);
    assert(dec->srcL2Id == 100);
    assert(dec->dstL2Id == 200);
    assert(dec->mic32 == 0xABCD0000);

    printf("  Test 4 (DCA roundtrip): PASS\n");
}

// ── Test 5: DCJ roundtrip ───────────────────────────────────────────────

static void testDcjRoundtrip()
{
    DirectCommPdu pdu;
    pdu.msgType = DirectCommMsgType::DCJ;
    pdu.srcL2Id = 100;
    pdu.dstL2Id = 200;
    pdu.txnId = 42;
    pdu.seqNum = 2;
    pdu.cause = 0x04; // POLICY_MISMATCH
    pdu.mic32 = 0;

    OctetString buf;
    assert(EncodeDirectCommPdu(pdu, buf));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(dec.has_value());
    assert(dec->msgType == DirectCommMsgType::DCJ);
    assert(dec->cause == 0x04);

    printf("  Test 5 (DCJ roundtrip): PASS\n");
}

// ── Test 6: DATA_XFER roundtrip ─────────────────────────────────────────

static void testDataXferRoundtrip()
{
    DirectCommPdu pdu;
    pdu.msgType = DirectCommMsgType::DATA_XFER;
    pdu.srcL2Id = 200;
    pdu.dstL2Id = 100;
    pdu.txnId = 42;
    pdu.seqNum = 10;
    pdu.data = OctetString::FromHex("48656c6c6f"); // "Hello"
    pdu.mic32 = 0x99887766;

    OctetString buf;
    assert(EncodeDirectCommPdu(pdu, buf));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(dec.has_value());
    assert(dec->msgType == DirectCommMsgType::DATA_XFER);
    assert(dec->data.length() == 5);
    assert(memcmp(dec->data.data(), pdu.data.data(), 5) == 0);
    assert(dec->mic32 == 0x99887766);

    printf("  Test 6 (DATA_XFER roundtrip): PASS\n");
}

// ── Test 7: ABORT roundtrip ─────────────────────────────────────────────

static void testAbortRoundtrip()
{
    DirectCommPdu pdu;
    pdu.msgType = DirectCommMsgType::ABORT;
    pdu.srcL2Id = 200;
    pdu.dstL2Id = 100;
    pdu.txnId = 42;
    pdu.seqNum = 5;
    pdu.cause = 0x01; // TIMEOUT
    pdu.mic32 = 0;

    OctetString buf;
    assert(EncodeDirectCommPdu(pdu, buf));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(dec.has_value());
    assert(dec->msgType == DirectCommMsgType::ABORT);
    assert(dec->cause == 0x01);

    printf("  Test 7 (ABORT roundtrip): PASS\n");
}

// ── Test 8: Missing IE rejection (DCR-U without nonceI) ────────────────

static void testMissingIeRejection()
{
    // Manually build a DCR-U missing NONCE_I
    OctetString buf;
    // Common header
    buf.appendOctet(1); // version
    buf.appendOctet(static_cast<uint8_t>(DirectCommMsgType::DCR_U));
    buf.appendOctet4(uint32_t(1)); // srcL2Id
    buf.appendOctet4(uint32_t(2)); // dstL2Id
    buf.appendOctet4(uint32_t(3)); // txnId
    buf.appendOctet4(uint32_t(1)); // seqNum

    // KNRP_ID TLV (tag=0x01)
    buf.appendOctet(0x01); buf.appendOctet2(uint16_t(4));
    buf.appendOctet('t'); buf.appendOctet('e'); buf.appendOctet('s'); buf.appendOctet('t');

    // Skip NONCE_I intentionally!

    // INT_ALG_LIST (tag=0x03)
    buf.appendOctet(0x03); buf.appendOctet2(uint16_t(1)); buf.appendOctet(0x01);
    // ENC_ALG_LIST (tag=0x04)
    buf.appendOctet(0x04); buf.appendOctet2(uint16_t(1)); buf.appendOctet(0x10);
    // INT_REQUIRED (tag=0x05)
    buf.appendOctet(0x05); buf.appendOctet2(uint16_t(1)); buf.appendOctet(1);
    // ENC_REQUIRED (tag=0x06)
    buf.appendOctet(0x06); buf.appendOctet2(uint16_t(1)); buf.appendOctet(0);
    // USER_INFO (tag=0x07)
    buf.appendOctet(0x07); buf.appendOctet2(uint16_t(2));
    buf.appendOctet('m'); buf.appendOctet('e');
    // MIC32 (tag=0x0E)
    buf.appendOctet(0x0E); buf.appendOctet2(uint16_t(4));
    buf.appendOctet4(uint32_t(0));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(!dec.has_value());

    printf("  Test 8 (missing IE rejection - DCR-U no nonceI): PASS\n");
}

// ── Test 9: Missing IE rejection (SMC without nonceR) ───────────────────

static void testMissingIeSmcNoNonceR()
{
    OctetString buf;
    buf.appendOctet(1);
    buf.appendOctet(static_cast<uint8_t>(DirectCommMsgType::SMC));
    buf.appendOctet4(uint32_t(1));
    buf.appendOctet4(uint32_t(2));
    buf.appendOctet4(uint32_t(3));
    buf.appendOctet4(uint32_t(1));

    // SELECTED_INT (tag=0x09)
    buf.appendOctet(0x09); buf.appendOctet2(uint16_t(1)); buf.appendOctet(0x01);
    // SELECTED_ENC (tag=0x0A)
    buf.appendOctet(0x0A); buf.appendOctet2(uint16_t(1)); buf.appendOctet(0x10);
    // KNRP_ID (tag=0x01)
    buf.appendOctet(0x01); buf.appendOctet2(uint16_t(1)); buf.appendOctet('k');
    // MIC32
    buf.appendOctet(0x0E); buf.appendOctet2(uint16_t(4));
    buf.appendOctet4(uint32_t(0));

    // Missing NONCE_R -> should fail
    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(!dec.has_value());

    printf("  Test 9 (missing IE rejection - SMC no nonceR): PASS\n");
}

// ── Test 10: Missing IE rejection (SMC_COMP without result) ─────────────

static void testMissingIeSmcCompNoResult()
{
    OctetString buf;
    buf.appendOctet(1);
    buf.appendOctet(static_cast<uint8_t>(DirectCommMsgType::SMC_COMP));
    buf.appendOctet4(uint32_t(1));
    buf.appendOctet4(uint32_t(2));
    buf.appendOctet4(uint32_t(3));
    buf.appendOctet4(uint32_t(1));

    // Only MIC, no RESULT
    buf.appendOctet(0x0E); buf.appendOctet2(uint16_t(4));
    buf.appendOctet4(uint32_t(0));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(!dec.has_value());

    printf("  Test 10 (missing IE rejection - SMC_COMP no result): PASS\n");
}

// ── Test 11: Unknown IE tolerance ───────────────────────────────────────

static void testUnknownIeTolerance()
{
    // Build a valid DCA, then inject an unknown IE (tag=0xFE) before MIC
    DirectCommPdu pdu;
    pdu.msgType = DirectCommMsgType::DCA;
    pdu.srcL2Id = 10;
    pdu.dstL2Id = 20;
    pdu.txnId = 99;
    pdu.seqNum = 7;
    pdu.mic32 = 0x11111111;

    // Encode normally first to get header
    OctetString buf;
    // Header
    buf.appendOctet(1);
    buf.appendOctet(static_cast<uint8_t>(DirectCommMsgType::DCA));
    buf.appendOctet4(uint32_t(10));
    buf.appendOctet4(uint32_t(20));
    buf.appendOctet4(uint32_t(99));
    buf.appendOctet4(uint32_t(7));

    // Unknown IE: tag=0xFE, len=3, value={0xAA, 0xBB, 0xCC}
    buf.appendOctet(0xFE);
    buf.appendOctet2(uint16_t(3));
    buf.appendOctet(0xAA); buf.appendOctet(0xBB); buf.appendOctet(0xCC);

    // MIC32
    buf.appendOctet(0x0E); buf.appendOctet2(uint16_t(4));
    buf.appendOctet4(uint32_t(0x11111111));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(dec.has_value());
    assert(dec->msgType == DirectCommMsgType::DCA);
    assert(dec->srcL2Id == 10);
    assert(dec->dstL2Id == 20);
    assert(dec->mic32 == 0x11111111);

    printf("  Test 11 (unknown IE tolerance): PASS\n");
}

// ── Test 12: Unknown IE tolerance on DCR-U (all required present) ───────

static void testUnknownIeToleranceDcrU()
{
    DirectCommPdu pdu;
    pdu.msgType = DirectCommMsgType::DCR_U;
    pdu.srcL2Id = 1; pdu.dstL2Id = 2; pdu.txnId = 3; pdu.seqNum = 1;
    pdu.knrpId = "k1";
    pdu.nonceI = mockNonce(0x30);
    pdu.intAlgList = {0x01};
    pdu.encAlgList = {0x10};
    pdu.intRequired = 1;
    pdu.encRequired = 0;
    pdu.userInfo = "u";
    pdu.mic32 = 0;

    OctetString buf;
    assert(EncodeDirectCommPdu(pdu, buf));

    // Insert unknown IE before the MIC TLV (last 7 bytes: tag+len+4B value)
    OctetString modified;
    int micTlvStart = buf.length() - 7; // MIC TLV is 1+2+4 = 7 bytes
    for (int i = 0; i < micTlvStart; i++)
        modified.appendOctet(buf.data()[i]);

    // Unknown IE
    modified.appendOctet(0xFD);
    modified.appendOctet2(uint16_t(2));
    modified.appendOctet(0x77); modified.appendOctet(0x88);

    // Append original MIC TLV
    for (int i = micTlvStart; i < buf.length(); i++)
        modified.appendOctet(buf.data()[i]);

    auto dec = DecodeDirectCommPdu(modified.data(), modified.length());
    assert(dec.has_value());
    assert(dec->knrpId == "k1");
    assert(dec->nonceI.length() == 16);

    printf("  Test 12 (unknown IE tolerance on DCR-U): PASS\n");
}

// ── Test 13: Truncated PDU (shorter than common header) ─────────────────

static void testTruncatedPdu()
{
    uint8_t tiny[] = {1, 0x20, 0, 0, 0, 1};
    auto dec = DecodeDirectCommPdu(tiny, sizeof(tiny));
    assert(!dec.has_value());

    // Empty
    auto dec2 = DecodeDirectCommPdu(nullptr, 0);
    assert(!dec2.has_value());

    printf("  Test 13 (truncated PDU rejection): PASS\n");
}

// ── Test 14: Truncated TLV (length exceeds buffer) ──────────────────────

static void testTruncatedTlv()
{
    OctetString buf;
    buf.appendOctet(1);
    buf.appendOctet(static_cast<uint8_t>(DirectCommMsgType::DCA));
    buf.appendOctet4(uint32_t(1));
    buf.appendOctet4(uint32_t(2));
    buf.appendOctet4(uint32_t(3));
    buf.appendOctet4(uint32_t(1));

    // TLV with length claiming 100 bytes but only 2 available
    buf.appendOctet(0x0E);
    buf.appendOctet2(uint16_t(100));
    buf.appendOctet(0x00); buf.appendOctet(0x00);

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(!dec.has_value());

    printf("  Test 14 (truncated TLV rejection): PASS\n");
}

// ── Test 15: Duplicate IE rejection ─────────────────────────────────────

static void testDuplicateIeRejection()
{
    OctetString buf;
    buf.appendOctet(1);
    buf.appendOctet(static_cast<uint8_t>(DirectCommMsgType::DCJ));
    buf.appendOctet4(uint32_t(1));
    buf.appendOctet4(uint32_t(2));
    buf.appendOctet4(uint32_t(3));
    buf.appendOctet4(uint32_t(1));

    // CAUSE twice
    buf.appendOctet(0x0C); buf.appendOctet2(uint16_t(1)); buf.appendOctet(0x04);
    buf.appendOctet(0x0C); buf.appendOctet2(uint16_t(1)); buf.appendOctet(0x05);

    // MIC
    buf.appendOctet(0x0E); buf.appendOctet2(uint16_t(4));
    buf.appendOctet4(uint32_t(0));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(!dec.has_value());

    printf("  Test 15 (duplicate IE rejection): PASS\n");
}

// ── main ────────────────────────────────────────────────────────────────

int main()
{
    testDcrURoundtrip();
    testSmcRoundtrip();
    testSmcCompRoundtrip();
    testDcaRoundtrip();
    testDcjRoundtrip();
    testDataXferRoundtrip();
    testAbortRoundtrip();
    testMissingIeRejection();
    testMissingIeSmcNoNonceR();
    testMissingIeSmcCompNoResult();
    testUnknownIeTolerance();
    testUnknownIeToleranceDcrU();
    testTruncatedPdu();
    testTruncatedTlv();
    testDuplicateIeRejection();

    printf("OK\n");
    return 0;
}
