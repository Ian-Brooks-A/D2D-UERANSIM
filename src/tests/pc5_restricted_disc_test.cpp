// PC5 restricted discovery security tests (TS 33.503 6.1.3.2 / Annex A.7).
// Tests: DUCK encrypt/decrypt roundtrip, wrong DUCK rejection,
//        DUIK MIC vs Discovery Key MIC, encrypted_bits_mask, wire format.

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <string>

#include <lib/crypt/disc_restrict.hpp>
#include <ue/prose/pc5_mock.hpp>

using namespace nr::ue::prose;
using namespace crypto::disc;

// ── Helpers ─────────────────────────────────────────────────────────────

static OctetString testDuik()
{
    return OctetString::FromHex("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF");
}

static OctetString testDuck()
{
    return OctetString::FromHex("AABBCCDDEEFF00112233445566778899");
}

static OctetString wrongDuck()
{
    return OctetString::FromHex("DEADBEEFDEADBEEFDEADBEEFDEADBEEF");
}

static OctetString testDiscoveryKey()
{
    return OctetString::FromAscii("open-discovery-key");
}

static Pc5MockMessage makeRestrictedMsg(uint32_t ueId, const std::string &appId,
                                         uint32_t utcCounter, uint8_t duckKeyId,
                                         uint32_t mask, const OctetString &payload)
{
    Pc5MockMessage msg;
    msg.version = 1;
    msg.msgType = Pc5MsgType::ANNOUNCE;
    msg.ueId = ueId;
    msg.timestampMs = static_cast<uint64_t>(utcCounter) * 1000;
    msg.appId = appId;
    msg.utcCounter = utcCounter;
    msg.encrypted = true;
    msg.duckKeyId = duckKeyId;
    msg.encryptedBitsMask = mask;

    // Encrypt payload with DUCK
    msg.payload = EncryptDecryptPayload(testDuck(), utcCounter, duckKeyId, payload, mask);

    // Compute DUIK-based MIC over the encrypted payload
    msg.mic32 = ComputeRestrictedMic32(testDuik(), msg.version,
                                        static_cast<uint8_t>(msg.msgType),
                                        msg.ueId, msg.utcCounter, msg.duckKeyId,
                                        msg.encryptedBitsMask, msg.appId, msg.payload);
    return msg;
}

static OctetString encodeMsg(const Pc5MockMessage &msg)
{
    OctetString out;
    bool ok = EncodePc5MockMessage(msg, out);
    assert(ok);
    return out;
}

int main()
{
    // === Test 1: DUCK encrypt/decrypt roundtrip ===
    {
        OctetString plaintext = OctetString::FromHex("DEADBEEFCAFE");
        uint32_t utcCounter = 1700000;
        uint8_t duckKeyId = 1;
        uint32_t mask = 0x3F; // all 6 bytes encrypted

        OctetString encrypted = EncryptDecryptPayload(testDuck(), utcCounter, duckKeyId, plaintext, mask);
        // Encrypted should differ from plaintext
        assert(encrypted != plaintext);

        // Decrypt with same DUCK -> recovers plaintext
        OctetString decrypted = EncryptDecryptPayload(testDuck(), utcCounter, duckKeyId, encrypted, mask);
        assert(decrypted == plaintext);

        printf("  Test 1 (DUCK encrypt/decrypt roundtrip): PASS\n");
    }

    // === Test 2: Wrong DUCK produces wrong decryption ===
    {
        OctetString plaintext = OctetString::FromHex("DEADBEEFCAFE");
        uint32_t utcCounter = 1700000;
        uint8_t duckKeyId = 1;
        uint32_t mask = 0x3F;

        OctetString encrypted = EncryptDecryptPayload(testDuck(), utcCounter, duckKeyId, plaintext, mask);

        // Decrypt with wrong DUCK -> does NOT recover plaintext
        OctetString badDecrypt = EncryptDecryptPayload(wrongDuck(), utcCounter, duckKeyId, encrypted, mask);
        assert(badDecrypt != plaintext);

        printf("  Test 2 (wrong DUCK rejection): PASS\n");
    }

    // === Test 3: DUIK MIC differs from Discovery Key MIC ===
    {
        Pc5MockMessage msg;
        msg.version = 1;
        msg.msgType = Pc5MsgType::ANNOUNCE;
        msg.ueId = 42;
        msg.utcCounter = 1700000;
        msg.appId = "restrict.app";
        msg.payload = OctetString::FromHex("AABB");
        msg.duckKeyId = 1;
        msg.encryptedBitsMask = 0x03;

        uint32_t duikMic = ComputeRestrictedMic32(testDuik(), msg.version,
                                                   static_cast<uint8_t>(msg.msgType),
                                                   msg.ueId, msg.utcCounter, msg.duckKeyId,
                                                   msg.encryptedBitsMask, msg.appId, msg.payload);

        // Open discovery MIC uses different key and different input format
        uint32_t openMic = ComputePc5Mic32(testDiscoveryKey(), msg);

        // They must differ (different keys, different input construction)
        assert(duikMic != openMic);

        // Verify DUIK MIC
        assert(VerifyRestrictedMic32(testDuik(), msg.version,
                                      static_cast<uint8_t>(msg.msgType),
                                      msg.ueId, msg.utcCounter, msg.duckKeyId,
                                      msg.encryptedBitsMask, msg.appId, msg.payload, duikMic));

        // Wrong DUIK fails verification
        OctetString wrongDuik = OctetString::FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
        assert(!VerifyRestrictedMic32(wrongDuik, msg.version,
                                       static_cast<uint8_t>(msg.msgType),
                                       msg.ueId, msg.utcCounter, msg.duckKeyId,
                                       msg.encryptedBitsMask, msg.appId, msg.payload, duikMic));

        printf("  Test 3 (DUIK MIC vs Discovery Key MIC): PASS\n");
    }

    // === Test 4: encrypted_bits_mask partial encryption ===
    {
        OctetString plaintext = OctetString::FromHex("AABBCCDD");
        uint32_t utcCounter = 2000000;
        uint8_t duckKeyId = 0;
        // Only encrypt bytes 0 and 2 (mask = 0b0101 = 0x05)
        uint32_t mask = 0x05;

        OctetString encrypted = EncryptDecryptPayload(testDuck(), utcCounter, duckKeyId, plaintext, mask);

        // Bytes 1 and 3 should remain unchanged
        assert(encrypted.data()[1] == plaintext.data()[1]); // 0xBB
        assert(encrypted.data()[3] == plaintext.data()[3]); // 0xDD

        // Bytes 0 and 2 should be different (XORed with keystream)
        auto ks = GenerateDuckKeystream(testDuck(), utcCounter, duckKeyId, 4);
        assert(encrypted.data()[0] == (plaintext.data()[0] ^ ks.data()[0]));
        assert(encrypted.data()[2] == (plaintext.data()[2] ^ ks.data()[2]));

        // Roundtrip still works
        OctetString decrypted = EncryptDecryptPayload(testDuck(), utcCounter, duckKeyId, encrypted, mask);
        assert(decrypted == plaintext);

        printf("  Test 4 (encrypted_bits_mask partial): PASS\n");
    }

    // === Test 5: Full restricted announce/monitor roundtrip (encode/decode) ===
    {
        OctetString plainPayload = OctetString::FromHex("CAFEBABE");
        uint32_t utcCounter = 3000000;
        uint8_t duckKeyId = 2;
        uint32_t mask = 0x0F; // all 4 bytes

        auto msg = makeRestrictedMsg(100, "restrict.app", utcCounter, duckKeyId, mask, plainPayload);

        // Encode
        OctetString encoded = encodeMsg(msg);

        // Decode
        OctetView view{encoded};
        auto decoded = DecodePc5MockMessage(view);
        assert(decoded.has_value());
        assert(decoded->encrypted == true);
        assert(decoded->duckKeyId == duckKeyId);
        assert(decoded->encryptedBitsMask == mask);
        assert(decoded->ueId == 100);
        assert(decoded->appId == "restrict.app");

        // Verify DUIK MIC on decoded message
        assert(VerifyRestrictedMic32(testDuik(), decoded->version,
                                      static_cast<uint8_t>(decoded->msgType),
                                      decoded->ueId, decoded->utcCounter, decoded->duckKeyId,
                                      decoded->encryptedBitsMask, decoded->appId, decoded->payload,
                                      decoded->mic32));

        // Decrypt payload with correct DUCK
        OctetString recovered = EncryptDecryptPayload(testDuck(), decoded->utcCounter,
                                                       decoded->duckKeyId, decoded->payload,
                                                       decoded->encryptedBitsMask);
        assert(recovered == plainPayload);

        printf("  Test 5 (full restricted roundtrip): PASS\n");
    }

    // === Test 6: Wrong DUCK decryption + wrong DUIK MIC rejection ===
    {
        OctetString plainPayload = OctetString::FromHex("1234ABCD");
        uint32_t utcCounter = 4000000;
        uint8_t duckKeyId = 3;
        uint32_t mask = 0x0F;

        auto msg = makeRestrictedMsg(200, "restrict.app", utcCounter, duckKeyId, mask, plainPayload);
        OctetString encoded = encodeMsg(msg);

        OctetView view{encoded};
        auto decoded = DecodePc5MockMessage(view);
        assert(decoded.has_value());

        // Wrong DUCK -> decryption fails (wrong plaintext)
        OctetString badDecrypt = EncryptDecryptPayload(wrongDuck(), decoded->utcCounter,
                                                        decoded->duckKeyId, decoded->payload,
                                                        decoded->encryptedBitsMask);
        assert(badDecrypt != plainPayload);

        // Wrong DUIK -> MIC verification fails
        OctetString wrongDuik = OctetString::FromHex("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert(!VerifyRestrictedMic32(wrongDuik, decoded->version,
                                       static_cast<uint8_t>(decoded->msgType),
                                       decoded->ueId, decoded->utcCounter, decoded->duckKeyId,
                                       decoded->encryptedBitsMask, decoded->appId, decoded->payload,
                                       decoded->mic32));

        printf("  Test 6 (wrong DUCK/DUIK rejection): PASS\n");
    }

    // === Test 7: mask=0 means no encryption (cleartext passthrough) ===
    {
        OctetString plaintext = OctetString::FromHex("AABBCCDD");
        uint32_t utcCounter = 5000000;
        uint8_t duckKeyId = 0;
        uint32_t mask = 0x00; // no bytes encrypted

        OctetString result = EncryptDecryptPayload(testDuck(), utcCounter, duckKeyId, plaintext, mask);
        assert(result == plaintext);

        printf("  Test 7 (mask=0 cleartext passthrough): PASS\n");
    }

    // === Test 8: Empty DUIK returns MIC=0 ===
    {
        OctetString emptyDuik;
        uint32_t mic = ComputeRestrictedMic32(emptyDuik, 1, 1, 42, 1000, 0, 0x0F, "app",
                                               OctetString::FromHex("AABB"));
        assert(mic == 0);

        printf("  Test 8 (empty DUIK returns 0): PASS\n");
    }

    // === Test 9: Different duckKeyId produces different keystream ===
    {
        OctetString plaintext = OctetString::FromHex("AABBCCDD");
        uint32_t utcCounter = 6000000;
        uint32_t mask = 0x0F;

        OctetString enc1 = EncryptDecryptPayload(testDuck(), utcCounter, 0, plaintext, mask);
        OctetString enc2 = EncryptDecryptPayload(testDuck(), utcCounter, 1, plaintext, mask);
        // Different duckKeyId -> different ciphertext
        assert(enc1 != enc2);

        printf("  Test 9 (different duckKeyId -> different keystream): PASS\n");
    }

    // === Test 10: Different utcCounter produces different keystream ===
    {
        OctetString plaintext = OctetString::FromHex("AABBCCDD");
        uint8_t duckKeyId = 0;
        uint32_t mask = 0x0F;

        OctetString enc1 = EncryptDecryptPayload(testDuck(), 7000000, duckKeyId, plaintext, mask);
        OctetString enc2 = EncryptDecryptPayload(testDuck(), 7000001, duckKeyId, plaintext, mask);
        assert(enc1 != enc2);

        printf("  Test 10 (different utcCounter -> different keystream): PASS\n");
    }

    // === Test 11: DUIK MIC covers duckKeyId and encryptedBitsMask ===
    {
        OctetString payload = OctetString::FromHex("AABB");
        uint32_t mic1 = ComputeRestrictedMic32(testDuik(), 1, 1, 42, 1000, 0, 0x03, "app", payload);
        uint32_t mic2 = ComputeRestrictedMic32(testDuik(), 1, 1, 42, 1000, 1, 0x03, "app", payload);
        uint32_t mic3 = ComputeRestrictedMic32(testDuik(), 1, 1, 42, 1000, 0, 0x01, "app", payload);
        // All three must differ
        assert(mic1 != mic2);
        assert(mic1 != mic3);
        assert(mic2 != mic3);

        printf("  Test 11 (MIC covers duckKeyId + mask): PASS\n");
    }

    printf("OK\n");
    return 0;
}
