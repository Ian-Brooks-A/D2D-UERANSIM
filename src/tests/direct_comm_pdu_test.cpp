// PC5 Direct Communication PDU encode/decode tests.
// Covers: roundtrip (all msg types), missing IE rejection,
//         unknown IE tolerance, truncated PDU rejection.

#include <cassert>
#include <cstdio>
#include <cstring>

#include <lib/pc5/direct_comm_pdu.hpp>
#include <lib/crypt/direct_comm_kdf.hpp>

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

// ── Test 16: MIC-128 roundtrip ─────────────────────────────────────────

static void testMic128Roundtrip()
{
    DirectCommPdu pdu;
    pdu.msgType = DirectCommMsgType::DCA;
    pdu.srcL2Id = 1;
    pdu.dstL2Id = 2;
    pdu.txnId = 3;
    pdu.seqNum = 4;

    pdu.mic128Present = true;
    pdu.mic128 = OctetString::FromHex("000102030405060708090a0b0c0d0e0f");

    OctetString buf;
    assert(EncodeDirectCommPdu(pdu, buf));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(dec.has_value());
    assert(dec->mic128Present);
    assert(dec->mic128.length() == 16);
    assert(memcmp(dec->mic128.data(), pdu.mic128.data(), 16) == 0);

    printf("  Test 16 (MIC-128 roundtrip): PASS\n");
}

// ── Test 17: Reject if both MIC32 and MIC128 are present ───────────────

static void testBothMicRejected()
{
    OctetString buf;
    buf.appendOctet(1);
    buf.appendOctet(static_cast<uint8_t>(DirectCommMsgType::DCA));
    buf.appendOctet4(uint32_t(1));
    buf.appendOctet4(uint32_t(2));
    buf.appendOctet4(uint32_t(3));
    buf.appendOctet4(uint32_t(4));

    // MIC32
    buf.appendOctet(0x0E); buf.appendOctet2(uint16_t(4));
    buf.appendOctet4(uint32_t(0x01020304));

    // MIC128
    buf.appendOctet(0x0F); buf.appendOctet2(uint16_t(16));
    for (int i = 0; i < 16; i++) buf.appendOctet(uint8_t(i));

    auto dec = DecodeDirectCommPdu(buf.data(), buf.length());
    assert(!dec.has_value());

    printf("  Test 17 (both MIC32+MIC128 reject): PASS\n");
}

// ── Test 18/19/20: MIC vectors (fixed) + negative cases ─────────────────

static void testMicVectors()
{
    // Vector A — DCR_U
    OctetString kInt = OctetString::FromHex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");

    DirectCommPdu dcr;
    dcr.version = 0x01;
    dcr.msgType = DirectCommMsgType::DCR_U;
    dcr.srcL2Id = 0x11223344;
    dcr.dstL2Id = 0x55667788;
    dcr.txnId = 0xA1A2A3A4;
    dcr.seqNum = 0x00000001;
    dcr.knrpId = "knrp-test";
    dcr.nonceI = OctetString::FromHex("000102030405060708090a0b0c0d0e0f");
    dcr.intAlgList = {0x02, 0x01};
    dcr.encAlgList = {0x00};
    dcr.intRequired = 0x01;
    dcr.encRequired = 0x00;
    dcr.userInfo = "alice";

    uint32_t mic32A = crypto::pc5::direct::ComputeMic32(kInt, dcr);
    assert(mic32A == 0xDA4E79DC);

    OctetString mic128A = crypto::pc5::direct::ComputeMic128(kInt, dcr);
    assert(mic128A == OctetString::FromHex("da4e79dcbc301636983c903a4b062463"));

    // Vector B — DATA_XFER
    DirectCommPdu data;
    data.version = 0x01;
    data.msgType = DirectCommMsgType::DATA_XFER;
    data.srcL2Id = 0x11223344;
    data.dstL2Id = 0x55667788;
    data.txnId = 0xA1A2A3A4;
    data.seqNum = 0x00000002;
    data.data = OctetString::FromAscii("hello-pc5");

    uint32_t mic32B = crypto::pc5::direct::ComputeMic32(kInt, data);
    assert(mic32B == 0x80B050D4);

    OctetString mic128B = crypto::pc5::direct::ComputeMic128(kInt, data);
    assert(mic128B == OctetString::FromHex("80b050d41f18d3cd1e0697b81b37679b"));

    printf("  Test 18 (MIC vectors A/B MIC32+MIC128): PASS\n");
}

static void testMicTamperNegative()
{
    OctetString kInt = OctetString::FromHex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");

    DirectCommPdu pdu;
    pdu.version = 0x01;
    pdu.msgType = DirectCommMsgType::DATA_XFER;
    pdu.srcL2Id = 0x11223344;
    pdu.dstL2Id = 0x55667788;
    pdu.txnId = 0xA1A2A3A4;
    pdu.seqNum = 0x00000002;
    pdu.data = OctetString::FromAscii("hello-pc5");

    // Sign with MIC-128.
    assert(crypto::pc5::direct::SignPdu(kInt, pdu, 0x02));

    // Tamper: flip seqNum but keep MIC unchanged.
    DirectCommPdu tampered = pdu;
    tampered.seqNum ^= 1;

    assert(!crypto::pc5::direct::VerifyMic(kInt, tampered, 0x02));

    printf("  Test 19 (MIC-128 tamper negative): PASS\n");
}

static void testMicWrongKeyNegative()
{
    OctetString kInt = OctetString::FromHex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
    OctetString wrong = OctetString::FromHex("0000000000000000000000000000000000000000000000000000000000000000");

    DirectCommPdu pdu;
    pdu.version = 0x01;
    pdu.msgType = DirectCommMsgType::DCR_U;
    pdu.srcL2Id = 0x11223344;
    pdu.dstL2Id = 0x55667788;
    pdu.txnId = 0xA1A2A3A4;
    pdu.seqNum = 0x00000001;
    pdu.knrpId = "knrp-test";
    pdu.nonceI = OctetString::FromHex("000102030405060708090a0b0c0d0e0f");
    pdu.intAlgList = {0x02, 0x01};
    pdu.encAlgList = {0x00};
    pdu.intRequired = 0x01;
    pdu.encRequired = 0x00;
    pdu.userInfo = "alice";

    assert(crypto::pc5::direct::SignPdu(kInt, pdu, 0x02));
    assert(!crypto::pc5::direct::VerifyMic(wrong, pdu, 0x02));

    printf("  Test 20 (MIC-128 wrong-key negative): PASS\n");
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
    testMic128Roundtrip();
    testBothMicRejected();
    testMicVectors();
    testMicTamperNegative();
    testMicWrongKeyNegative();

    printf("OK\n");
    return 0;
}
