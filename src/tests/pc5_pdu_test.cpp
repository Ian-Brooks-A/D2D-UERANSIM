#include <cassert>
#include <iostream>

#include <ue/prose/pc5_mock.hpp>

static void appendBytes(OctetString &s, std::initializer_list<int> bytes)
{
    for (int b : bytes)
        s.appendOctet(b & 0xFF);
}

int main()
{
    nr::ue::prose::Pc5MockMessage in;
    in.version = 1;
    in.msgType = nr::ue::prose::Pc5MsgType::ANNOUNCE;
    in.ueId = 0x11223344;
    in.timestampMs = 1700000000123ULL;
    in.appId = "test.app";
    in.utcCounter = static_cast<uint32_t>(in.timestampMs / 1000);

    OctetString payload;
    appendBytes(payload, {0xde, 0xad, 0xbe, 0xef});
    in.payload = std::move(payload);

    // Compute MIC with a test key
    OctetString key = OctetString::FromAscii("test-discovery-key");
    in.mic32 = nr::ue::prose::ComputePc5Mic32(key, in);

    OctetString encoded;
    bool ok = nr::ue::prose::EncodePc5MockMessage(in, encoded);
    assert(ok);

    OctetView view{encoded};
    auto decodedOpt = nr::ue::prose::DecodePc5MockMessage(view);
    assert(decodedOpt.has_value());

    assert(decodedOpt->version == in.version);
    assert(static_cast<int>(decodedOpt->msgType) == static_cast<int>(in.msgType));
    assert(decodedOpt->ueId == in.ueId);
    assert(decodedOpt->timestampMs == in.timestampMs);
    assert(decodedOpt->appId == in.appId);
    assert(decodedOpt->payload.toHexString() == in.payload.toHexString());
    assert(decodedOpt->utcCounter == in.utcCounter);
    assert(decodedOpt->mic32 == in.mic32);

    // Verify MIC passes on decoded message
    assert(nr::ue::prose::VerifyPc5Mic32(key, *decodedOpt));

    // Corrupt: truncated
    OctetString truncated = encoded.subCopy(0, encoded.length() - 1);
    OctetView view2{truncated};
    auto bad = nr::ue::prose::DecodePc5MockMessage(view2);
    assert(!bad.has_value());

    std::cout << "OK\n";
    return 0;
}
