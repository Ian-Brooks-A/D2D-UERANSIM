// NAS ProSe message encode/decode roundtrip tests.
// Covers all 5 non-standard research ProSe message types.

#include <cassert>
#include <cstdio>
#include <cstdlib>

#include <lib/nas/encode.hpp>
#include <lib/nas/msg.hpp>

static void appendBytes(OctetString &s, std::initializer_list<int> bytes)
{
    for (int b : bytes)
        s.appendOctet(b & 0xFF);
}

static OctetString makePayload(std::initializer_list<int> bytes)
{
    OctetString s;
    appendBytes(s, bytes);
    return s;
}

static nas::IEPayloadContainer makeContainer(std::initializer_list<int> bytes)
{
    return nas::IEPayloadContainer{makePayload(bytes)};
}

static nas::IE5gsMobileIdentity makeImsi()
{
    // Use IMEISV (16 digits, even length) to avoid BCD padding issues
    nas::IE5gsMobileIdentity id;
    id.type = nas::EIdentityType::IMEISV;
    id.value = "1234567890123456";
    return id;
}

static void assertIdentityRoundtrip(const nas::IE5gsMobileIdentity &out, const nas::IE5gsMobileIdentity &in, const char *msg)
{
    if (out.type != in.type)
    {
        fprintf(stderr, "FAIL: %s type mismatch\n", msg);
        exit(1);
    }
    if (out.value.find(in.value) != 0)
    {
        fprintf(stderr, "FAIL: %s\n  expected prefix: %s\n  got: %s\n", msg, in.value.c_str(), out.value.c_str());
        exit(1);
    }
}

static void assertEq(const std::string &a, const std::string &b, const char *msg)
{
    if (a != b)
    {
        fprintf(stderr, "FAIL: %s\n  expected: %s\n  got:      %s\n", msg, b.c_str(), a.c_str());
        exit(1);
    }
}

// Test 1: ProSeNasTransport roundtrip
static void testProSeNasTransport()
{
    nas::ProSeNasTransport in;
    in.payloadContainerType = nas::IEPayloadContainerType{nas::EPayloadContainerType::N1_SM_INFORMATION};
    in.payloadContainer = makeContainer({0xde, 0xad, 0xbe, 0xef});

    OctetString aiData;
    appendBytes(aiData, {0xaa, 0xbb});
    in.additionalInformation.emplace(std::move(aiData));

    OctetString encoded;
    nas::EncodeNasMessage(in, encoded);
    OctetView view{encoded};
    auto decoded = nas::DecodeNasMessage(view);

    auto *out = dynamic_cast<nas::ProSeNasTransport *>(decoded.get());
    assert(out != nullptr);
    assert(out->messageType == nas::EMessageType::PROSE_NAS_TRANSPORT);
    assertEq(out->payloadContainer.data.toHexString(), in.payloadContainer.data.toHexString(), "transport payload");
    assert(out->additionalInformation.has_value());
    printf("  ProSeNasTransport: OK\n");
}

// Test 2: ProSeDiscoveryRequest roundtrip
static void testProSeDiscoveryRequest()
{
    nas::ProSeDiscoveryRequest in;
    in.payloadContainerType = nas::IEPayloadContainerType{nas::EPayloadContainerType::N1_SM_INFORMATION};
    in.payloadContainer = makeContainer({0x01, 0x02, 0x03});
    in.mobileIdentity = makeImsi();

    OctetString encoded;
    nas::EncodeNasMessage(in, encoded);
    OctetView view{encoded};
    auto decoded = nas::DecodeNasMessage(view);

    auto *out = dynamic_cast<nas::ProSeDiscoveryRequest *>(decoded.get());
    assert(out != nullptr);
    assert(out->messageType == nas::EMessageType::PROSE_DISCOVERY_REQUEST);
    assertEq(out->payloadContainer.data.toHexString(), in.payloadContainer.data.toHexString(), "disc req payload");
    assertIdentityRoundtrip(out->mobileIdentity, in.mobileIdentity, "disc req identity");
    printf("  ProSeDiscoveryRequest: OK\n");
}

// Test 3: ProSeDiscoveryResponse roundtrip
static void testProSeDiscoveryResponse()
{
    nas::ProSeDiscoveryResponse in;
    in.payloadContainerType = nas::IEPayloadContainerType{nas::EPayloadContainerType::N1_SM_INFORMATION};
    in.payloadContainer = makeContainer({0xCA, 0xFE});

    // Set optional mmCause
    in.mmCause.emplace(nas::IE5gMmCause(nas::EMmCause::IMPLICITY_DEREGISTERED));

    OctetString encoded;
    nas::EncodeNasMessage(in, encoded);
    OctetView view{encoded};
    auto decoded = nas::DecodeNasMessage(view);

    auto *out = dynamic_cast<nas::ProSeDiscoveryResponse *>(decoded.get());
    assert(out != nullptr);
    assert(out->messageType == nas::EMessageType::PROSE_DISCOVERY_RESPONSE);
    assertEq(out->payloadContainer.data.toHexString(), in.payloadContainer.data.toHexString(), "disc resp payload");
    assert(out->mmCause.has_value());
    assert(out->mmCause->value == nas::EMmCause::IMPLICITY_DEREGISTERED);
    printf("  ProSeDiscoveryResponse: OK\n");
}

// Test 4: ProSeDirectCommRequest roundtrip
static void testProSeDirectCommRequest()
{
    nas::ProSeDirectCommRequest in;
    in.payloadContainerType = nas::IEPayloadContainerType{nas::EPayloadContainerType::N1_SM_INFORMATION};
    in.payloadContainer = makeContainer({0x10, 0x20, 0x30, 0x40});
    in.mobileIdentity = makeImsi();

    OctetString aiData;
    appendBytes(aiData, {0xFF});
    in.additionalInformation.emplace(std::move(aiData));

    OctetString encoded;
    nas::EncodeNasMessage(in, encoded);
    OctetView view{encoded};
    auto decoded = nas::DecodeNasMessage(view);

    auto *out = dynamic_cast<nas::ProSeDirectCommRequest *>(decoded.get());
    assert(out != nullptr);
    assert(out->messageType == nas::EMessageType::PROSE_DIRECT_COMM_REQUEST);
    assertEq(out->payloadContainer.data.toHexString(), in.payloadContainer.data.toHexString(), "comm req payload");
    assertIdentityRoundtrip(out->mobileIdentity, in.mobileIdentity, "comm req identity");
    assert(out->additionalInformation.has_value());
    printf("  ProSeDirectCommRequest: OK\n");
}

// Test 5: ProSeDirectCommAccept roundtrip
static void testProSeDirectCommAccept()
{
    nas::ProSeDirectCommAccept in;
    in.payloadContainerType = nas::IEPayloadContainerType{nas::EPayloadContainerType::N1_SM_INFORMATION};
    in.payloadContainer = makeContainer({0xAB, 0xCD});

    OctetString encoded;
    nas::EncodeNasMessage(in, encoded);
    OctetView view{encoded};
    auto decoded = nas::DecodeNasMessage(view);

    auto *out = dynamic_cast<nas::ProSeDirectCommAccept *>(decoded.get());
    assert(out != nullptr);
    assert(out->messageType == nas::EMessageType::PROSE_DIRECT_COMM_ACCEPT);
    assertEq(out->payloadContainer.data.toHexString(), in.payloadContainer.data.toHexString(), "comm accept payload");
    assert(!out->mmCause.has_value()); // not set
    printf("  ProSeDirectCommAccept: OK\n");
}

int main()
{
    testProSeNasTransport();
    testProSeDiscoveryRequest();
    testProSeDiscoveryResponse();
    testProSeDirectCommRequest();
    testProSeDirectCommAccept();
    printf("OK\n");
    return 0;
}
