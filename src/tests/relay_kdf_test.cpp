// Relay KDF + protection tests: HKDF-SHA256 vector tests, MIC verify/reject, anti-replay.
// Covers: HKDF RFC 5869 test vectors, relay key derivation determinism,
//         MIC computation + tamper detection, anti-replay counter logic.

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>

#include <lib/crypt/relay_kdf.hpp>

using namespace crypto::relay;

// ── Helper ──────────────────────────────────────────────────────────────

static void assertHex(const OctetString &actual, const char *expectedHex, const char *label)
{
    OctetString expected = OctetString::FromHex(expectedHex);
    if (actual.length() != expected.length() ||
        memcmp(actual.data(), expected.data(), actual.length()) != 0)
    {
        fprintf(stderr, "FAIL %s\n  expected: %s\n  actual:   ", label, expectedHex);
        for (int i = 0; i < actual.length(); i++)
            fprintf(stderr, "%02x", actual.data()[i]);
        fprintf(stderr, "\n");
        assert(false);
    }
}

// ── Test 1: HKDF-SHA256 RFC 5869 Test Case 1 ───────────────────────────
// IKM  = 0x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b (22 octets)
// salt = 0x000102030405060708090a0b0c (13 octets)
// info = 0xf0f1f2f3f4f5f6f7f8f9 (10 octets)
// L    = 42
// PRK  = 0x077709362c2e32df0ddc3f0dc47bba63 90b6c73bb50f9c3122ec844ad7c2b3e5
// OKM  = 0x3cb25f25faacd57a90434f64d0362f2a 2d2d0a90cf1a5a4c5db02d56ecc4c5bf
//          34007208d5b887185865

static void testHkdfRfc5869Case1()
{
    OctetString ikm  = OctetString::FromHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    OctetString salt = OctetString::FromHex("000102030405060708090a0b0c");
    OctetString info = OctetString::FromHex("f0f1f2f3f4f5f6f7f8f9");

    auto prk = HkdfExtract(salt, ikm);
    assertHex(prk, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
              "HKDF-Extract PRK (case 1)");

    auto okm = HkdfExpand(prk, info, 42);
    assertHex(okm, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
              "HKDF-Expand OKM (case 1)");

    printf("  Test 1 (HKDF RFC5869 case 1): PASS\n");
}

// ── Test 2: HKDF-SHA256 RFC 5869 Test Case 2 ───────────────────────────
// Longer inputs
static void testHkdfRfc5869Case2()
{
    OctetString ikm = OctetString::FromHex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
        "404142434445464748494a4b4c4d4e4f");
    OctetString salt = OctetString::FromHex(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
    OctetString info = OctetString::FromHex(
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
        "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");

    auto prk = HkdfExtract(salt, ikm);
    assertHex(prk, "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
              "HKDF-Extract PRK (case 2)");

    auto okm = HkdfExpand(prk, info, 82);
    assertHex(okm,
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87",
        "HKDF-Expand OKM (case 2)");

    printf("  Test 2 (HKDF RFC5869 case 2): PASS\n");
}

// ── Test 3: HKDF with empty salt (RFC 5869 Test Case 3) ────────────────
static void testHkdfRfc5869Case3()
{
    OctetString ikm  = OctetString::FromHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    OctetString salt; // empty
    OctetString info; // empty

    auto prk = HkdfExtract(salt, ikm);
    assertHex(prk, "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
              "HKDF-Extract PRK (case 3)");

    auto okm = HkdfExpand(prk, info, 42);
    assertHex(okm, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
              "HKDF-Expand OKM (case 3)");

    printf("  Test 3 (HKDF empty salt): PASS\n");
}

// ── Test 4: Relay key derivation determinism ────────────────────────────
static void testRelayKeyDerivation()
{
    OctetString kNrProSe = OctetString::FromHex(
        "aabbccdd11223344aabbccdd11223344aabbccdd11223344aabbccdd11223344");

    auto kRelay1 = DeriveKRelay(kNrProSe, "service-001");
    auto kRelay2 = DeriveKRelay(kNrProSe, "service-001");
    assert(kRelay1.length() == 32);
    assert(memcmp(kRelay1.data(), kRelay2.data(), 32) == 0);

    // Different service code -> different key
    auto kRelay3 = DeriveKRelay(kNrProSe, "service-002");
    assert(memcmp(kRelay1.data(), kRelay3.data(), 32) != 0);

    // Sub-key derivation
    auto kEnc = DeriveKRelayEnc(kRelay1);
    auto kInt = DeriveKRelayInt(kRelay1);
    assert(kEnc.length() == 16);
    assert(kInt.length() == 32);

    // Enc and Int keys must differ
    // (kEnc is 16 bytes, kInt is 32 bytes, compare first 16)
    assert(memcmp(kEnc.data(), kInt.data(), 16) != 0);

    // Deterministic
    auto kEnc2 = DeriveKRelayEnc(kRelay1);
    assert(memcmp(kEnc.data(), kEnc2.data(), 16) == 0);

    printf("  Test 4 (relay key derivation determinism): PASS\n");
}

// ── Test 5: MIC computation + verification ──────────────────────────────
static void testRelayMic()
{
    OctetString kInt = OctetString::FromHex(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    OctetString payload = OctetString::FromHex("deadbeef01020304");

    uint32_t mic = ComputeRelayMic(kInt, 0x01, 100, 200, 1, payload);

    // Verify succeeds with correct params
    assert(VerifyRelayMic(kInt, 0x01, 100, 200, 1, payload, mic));

    // Same inputs -> same MIC (deterministic)
    uint32_t mic2 = ComputeRelayMic(kInt, 0x01, 100, 200, 1, payload);
    assert(mic == mic2);

    printf("  Test 5 (MIC computation): PASS\n");
}

// ── Test 6: MIC reject tests (tamper detection) ─────────────────────────
static void testRelayMicReject()
{
    OctetString kInt = OctetString::FromHex(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    OctetString payload = OctetString::FromHex("deadbeef01020304");

    uint32_t mic = ComputeRelayMic(kInt, 0x01, 100, 200, 1, payload);

    // Wrong msgType
    assert(!VerifyRelayMic(kInt, 0x02, 100, 200, 1, payload, mic));

    // Wrong srcId
    assert(!VerifyRelayMic(kInt, 0x01, 101, 200, 1, payload, mic));

    // Wrong dstId
    assert(!VerifyRelayMic(kInt, 0x01, 100, 201, 1, payload, mic));

    // Wrong counter
    assert(!VerifyRelayMic(kInt, 0x01, 100, 200, 2, payload, mic));

    // Tampered payload
    OctetString badPayload = OctetString::FromHex("deadbeef01020305");
    assert(!VerifyRelayMic(kInt, 0x01, 100, 200, 1, badPayload, mic));

    // Wrong key
    OctetString wrongKey = OctetString::FromHex(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    assert(!VerifyRelayMic(wrongKey, 0x01, 100, 200, 1, payload, mic));

    // Wrong MIC value
    assert(!VerifyRelayMic(kInt, 0x01, 100, 200, 1, payload, mic ^ 1));

    // Empty payload
    OctetString emptyPayload;
    uint32_t micEmpty = ComputeRelayMic(kInt, 0x01, 100, 200, 1, emptyPayload);
    assert(micEmpty != mic); // different from non-empty
    assert(VerifyRelayMic(kInt, 0x01, 100, 200, 1, emptyPayload, micEmpty));

    printf("  Test 6 (MIC reject / tamper detect): PASS\n");
}

// ── Test 7: Anti-replay tracker ─────────────────────────────────────────
static void testAntiReplay()
{
    RelayAntiReplay ar;

    // First message accepted
    assert(ar.accept(1, 2, 100));

    // Same counter rejected
    assert(!ar.accept(1, 2, 100));

    // Lower counter rejected
    assert(!ar.accept(1, 2, 99));

    // Higher counter accepted
    assert(ar.accept(1, 2, 101));

    // Different src/dst pair: independent tracking
    assert(ar.accept(3, 4, 50));
    assert(!ar.accept(3, 4, 50));
    assert(ar.accept(3, 4, 51));

    // Original pair still tracks correctly
    assert(!ar.accept(1, 2, 101));
    assert(ar.accept(1, 2, 200));

    // Counter 0 accepted for new pair
    assert(ar.accept(5, 6, 0));
    // Counter 0 again rejected
    assert(!ar.accept(5, 6, 0));
    // Counter 1 accepted
    assert(ar.accept(5, 6, 1));

    // Reset clears all state
    ar.reset();
    assert(ar.accept(1, 2, 1)); // previously would need >200

    printf("  Test 7 (anti-replay tracker): PASS\n");
}

// ── Test 8: End-to-end KDF -> MIC -> verify flow ────────────────────────
static void testDcrA5A9FixedVectors()
{
    OctetString duik = OctetString::FromHex(
        "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
    const uint32_t utcCounter = 0x01020304;
    const std::string svc = "svc-dcr-sec";

    auto ks = DeriveDcrPrivacyKeystreamA5(duik, utcCounter, svc, 16);
    assertHex(ks, "68c7cae9787128185a1ba789a0a3ae5b", "A.5 keystream fixed vector");

    OctetString nonce = OctetString::FromHex("00112233445566778899aabbccddeeff");
    auto protectedNonce = ApplyDcrPrivacyXor(nonce, ks);
    assertHex(protectedNonce, "68d6e8da3c244e6fd2820d326c7e40a4", "A.5 XOR protected field");

    uint32_t mic = ComputeDcrMic32A9(duik, 7, 0x10, 200, 100, 1, utcCounter, svc, protectedNonce);
    assert(mic == 0x7ADF9EFBu);
    assert(VerifyDcrMic32A9(duik, 7, 0x10, 200, 100, 1, utcCounter, svc, protectedNonce, mic));
    assert(!VerifyDcrMic32A9(duik, 8, 0x10, 200, 100, 1, utcCounter, svc, protectedNonce, mic));

    printf("  Test 8 (DCR A.5/A.9 fixed vectors): PASS\n");
}

// ── Test 9: End-to-end KDF -> MIC -> verify flow ────────────────────────
static void testEndToEnd()
{
    OctetString masterKey = OctetString::FromHex(
        "deadbeefcafebabe1122334455667788deadbeefcafebabe1122334455667788");

    auto kRelay = DeriveKRelay(masterKey, "relay-svc-42");
    auto kInt = DeriveKRelayInt(kRelay);

    OctetString payload = OctetString::FromHex("aabbccdd");
    RelayAntiReplay ar;

    // Simulate message sequence
    for (uint32_t counter = 1; counter <= 5; counter++)
    {
        uint32_t mic = ComputeRelayMic(kInt, 0x01, 10, 20, counter, payload);
        assert(VerifyRelayMic(kInt, 0x01, 10, 20, counter, payload, mic));
        assert(ar.accept(10, 20, counter));
    }

    // Replay of counter=3 rejected
    uint32_t mic3 = ComputeRelayMic(kInt, 0x01, 10, 20, 3, payload);
    assert(VerifyRelayMic(kInt, 0x01, 10, 20, 3, payload, mic3)); // MIC still valid
    assert(!ar.accept(10, 20, 3)); // but anti-replay rejects

    printf("  Test 8 (end-to-end KDF->MIC->anti-replay): PASS\n");
}

int main()
{
    testHkdfRfc5869Case1();
    testHkdfRfc5869Case2();
    testHkdfRfc5869Case3();
    testRelayKeyDerivation();
    testRelayMic();
    testRelayMicReject();
    testAntiReplay();
    testDcrA5A9FixedVectors();
    testEndToEnd();

    printf("OK\n");
    return 0;
}
