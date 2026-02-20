// PC5 discovery security tests: HMAC-SHA256-128 MIC, anti-replay, time-window.
// Implements all test cases from PC5_DISC_SEC_AC_v1.md.

#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <ue/prose/pc5_mock.hpp>
#include <ue/prose/pc5_udp_mock.hpp>

using namespace nr::ue::prose;

static OctetString testKey()
{
    return OctetString::FromAscii("test-discovery-key");
}

static Pc5MockMessage makeTestMsg(uint32_t ueId, const std::string &appId, uint32_t utcCounter)
{
    Pc5MockMessage msg;
    msg.version = 1;
    msg.msgType = Pc5MsgType::ANNOUNCE;
    msg.ueId = ueId;
    msg.timestampMs = static_cast<uint64_t>(utcCounter) * 1000;
    msg.appId = appId;
    msg.payload = OctetString::FromHex("AABB");
    msg.utcCounter = utcCounter;
    msg.mic32 = ComputePc5Mic32(testKey(), msg);
    return msg;
}

static Pc5MockMessage makeTestMsgWithKey(const OctetString &key, uint32_t ueId, const std::string &appId,
                                          uint32_t utcCounter, Pc5MsgType msgType = Pc5MsgType::ANNOUNCE)
{
    Pc5MockMessage msg;
    msg.version = 1;
    msg.msgType = msgType;
    msg.ueId = ueId;
    msg.timestampMs = static_cast<uint64_t>(utcCounter) * 1000;
    msg.appId = appId;
    msg.payload = OctetString::FromHex("AABB");
    msg.utcCounter = utcCounter;
    msg.mic32 = ComputePc5Mic32(key, msg);
    return msg;
}

static OctetString encodeMsg(const Pc5MockMessage &msg)
{
    OctetString out;
    bool ok = EncodePc5MockMessage(msg, out);
    assert(ok);
    return out;
}

static bool sendRaw(const OctetString &encoded, uint16_t port)
{
    int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return false;

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    dst.sin_addr.s_addr = inet_addr("127.0.0.1");

    ssize_t sent = ::sendto(s, encoded.data(), encoded.length(), 0,
                            reinterpret_cast<sockaddr *>(&dst), sizeof(dst));
    ::close(s);
    return sent == encoded.length();
}

static uint32_t nowUtcSec()
{
    return static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

int main()
{
    // === Test 1: MIC roundtrip encode/decode ===
    {
        auto msg = makeTestMsg(42, "sec.app", 1700000);
        OctetString encoded = encodeMsg(msg);

        OctetView view{encoded};
        auto decoded = DecodePc5MockMessage(view);
        assert(decoded.has_value());
        assert(decoded->utcCounter == msg.utcCounter);
        assert(decoded->mic32 == msg.mic32);
        assert(VerifyPc5Mic32(testKey(), *decoded));
        printf("  Test 1 (MIC roundtrip): PASS\n");
    }

    // === Test 2: MIC fails for tampered payload + wrong key ===
    {
        auto msg = makeTestMsg(42, "sec.app", 1700000);
        OctetString encoded = encodeMsg(msg);

        OctetView view{encoded};
        auto decoded = DecodePc5MockMessage(view);
        assert(decoded.has_value());

        // NEG-MIC-01: tampered payload
        decoded->payload = OctetString::FromHex("FFFF");
        assert(!VerifyPc5Mic32(testKey(), *decoded));

        // NEG-MIC-02: wrong key
        auto msg2 = makeTestMsg(42, "sec.app", 1700000);
        OctetString wrongKey = OctetString::FromAscii("wrong-key");
        assert(!VerifyPc5Mic32(wrongKey, msg2));
        printf("  Test 2 (MIC tamper detect): PASS\n");
    }

    // === Test 2b: Fixed HMAC-SHA256-128 test vectors ===
    {
        // TV1: known key + ANNOUNCE
        OctetString tvKey = OctetString::FromHex("0123456789ABCDEF0123456789ABCDEF");
        Pc5MockMessage tv1;
        tv1.version = 1;
        tv1.msgType = Pc5MsgType::ANNOUNCE;
        tv1.ueId = 0x00000042;
        tv1.utcCounter = 0x0019BFCC;
        tv1.appId = "prose.test.app";
        tv1.payload = OctetString::FromHex("DEADBEEF");
        tv1.timestampMs = static_cast<uint64_t>(tv1.utcCounter) * 1000;
        assert(ComputePc5Mic32(tvKey, tv1) == 0xDE7C7D7B);

        // TV2: different key, same message
        OctetString tvKey2 = OctetString::FromHex("FEDCBA9876543210FEDCBA9876543210");
        assert(ComputePc5Mic32(tvKey2, tv1) == 0xAF7755C5);

        // TV3: QUERY, minimal fields
        Pc5MockMessage tv3;
        tv3.version = 1;
        tv3.msgType = Pc5MsgType::QUERY;
        tv3.ueId = 1;
        tv3.utcCounter = 1;
        tv3.appId = "a";
        tv3.payload = OctetString();
        tv3.timestampMs = 1000;
        assert(ComputePc5Mic32(tvKey, tv3) == 0xF3FD7176);

        printf("  Test 2b (fixed HMAC-SHA256-128 vectors): PASS\n");
    }

    // === Test 2c: NEG-MIC-04..08 negative MIC tests ===
    {
        OctetString key = OctetString::FromHex("0123456789ABCDEF0123456789ABCDEF");

        // Helper lambda to build the base message fresh each time
        auto makeBase = [&]() {
            Pc5MockMessage m;
            m.version = 1;
            m.msgType = Pc5MsgType::ANNOUNCE;
            m.ueId = 0x00000042;
            m.utcCounter = 0x0019BFCC;
            m.appId = "prose.test.app";
            m.payload = OctetString::FromHex("DEADBEEF");
            m.timestampMs = static_cast<uint64_t>(m.utcCounter) * 1000;
            m.mic32 = ComputePc5Mic32(key, m);
            return m;
        };

        uint32_t baseMic = makeBase().mic32;

        // NEG-MIC-04: tampered ueId
        {
            auto m = makeBase();
            m.ueId = 0x00000043;
            assert(!VerifyPc5Mic32(key, m));
        }

        // NEG-MIC-05: tampered appId
        {
            auto m = makeBase();
            m.appId = "prose.test.apx";
            assert(!VerifyPc5Mic32(key, m));
        }

        // NEG-MIC-06: tampered utcCounter
        {
            auto m = makeBase();
            m.utcCounter = 0x0019BFCD;
            assert(!VerifyPc5Mic32(key, m));
        }

        // NEG-MIC-07: empty key produces different MIC (returns 0)
        {
            OctetString emptyKey;
            auto m = makeBase();
            uint32_t micEmpty = ComputePc5Mic32(emptyKey, m);
            assert(micEmpty == 0);
            assert(micEmpty != baseMic);
        }

        // NEG-MIC-08: forged zero MIC must fail verification
        {
            auto m = makeBase();
            m.mic32 = 0x00000000;
            assert(!VerifyPc5Mic32(key, m));
        }

        printf("  Test 2c (NEG-MIC-04..08 negative MIC): PASS\n");
    }

    // === Test 3: Valid MIC accepted over UDP ===
    {
        const uint16_t port = 41200;
        OctetString key = testKey();

        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", port}, "sec.app", key.copy());
        monitor.start();
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        auto msg = makeTestMsg(10, "sec.app", 2000000);
        OctetString encoded = encodeMsg(msg);
        assert(sendRaw(encoded, port));

        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        assert(monitor.receivedCount() == 1);
        assert(monitor.rejectedCount() == 0);

        std::vector<Pc5DiscoveryEvent> events;
        monitor.drainEvents(events);
        assert(events.size() == 1);
        assert(events[0].ueId == 10);

        monitor.stop();
        printf("  Test 3 (valid MIC over UDP): PASS\n");
    }

    // === Test 4: Bad MIC rejected over UDP (NEG-MIC-03) ===
    {
        const uint16_t port = 41201;
        OctetString key = testKey();

        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", port}, "sec.app", key.copy());
        monitor.start();
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        auto msg = makeTestMsg(10, "sec.app", 3000000);
        msg.mic32 = 0xDEADBEEF; // wrong MIC
        OctetString encoded = encodeMsg(msg);
        assert(sendRaw(encoded, port));

        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        assert(monitor.receivedCount() == 0);
        assert(monitor.rejectedCount() == 1);

        monitor.stop();
        printf("  Test 4 (bad MIC rejected): PASS\n");
    }

    // === Test 5: Anti-replay rejects duplicate utcCounter (NEG-RPL-01, NEG-RPL-02) ===
    {
        const uint16_t port = 41202;
        OctetString key = testKey();

        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", port}, "sec.app", key.copy());
        monitor.start();
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        auto msg1 = makeTestMsg(20, "sec.app", 5000000);
        assert(sendRaw(encodeMsg(msg1), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 1);
        assert(monitor.rejectedCount() == 0);

        // Duplicate utcCounter -> rejected (NEG-RPL-01)
        auto msg2 = makeTestMsg(20, "sec.app", 5000000);
        assert(sendRaw(encodeMsg(msg2), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 1);
        assert(monitor.rejectedCount() == 1);

        // Higher utcCounter -> accepted
        auto msg3 = makeTestMsg(20, "sec.app", 5000001);
        assert(sendRaw(encodeMsg(msg3), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 2);
        assert(monitor.rejectedCount() == 1);

        monitor.stop();
        printf("  Test 5 (anti-replay): PASS\n");
    }

    // === Test 6: Time window rejects stale/future utcCounter (NEG-TW-01, NEG-TW-02) ===
    {
        const uint16_t port = 41203;
        OctetString key = testKey();

        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", port}, "sec.app", key.copy(), 60);
        monitor.start();
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        uint32_t now = nowUtcSec();

        // Within window -> accepted
        auto msg1 = makeTestMsg(30, "sec.app", now);
        assert(sendRaw(encodeMsg(msg1), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 1);
        assert(monitor.rejectedCount() == 0);

        // 1000s in the past -> rejected (NEG-TW-01)
        auto msg2 = makeTestMsg(31, "sec.app", now - 1000);
        assert(sendRaw(encodeMsg(msg2), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 1);
        assert(monitor.rejectedCount() == 1);

        // 1000s in the future -> rejected (NEG-TW-02)
        auto msg3 = makeTestMsg(32, "sec.app", now + 1000);
        assert(sendRaw(encodeMsg(msg3), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 1);
        assert(monitor.rejectedCount() == 2);

        monitor.stop();
        printf("  Test 6 (time window): PASS\n");
    }

    // === Test 7: NEG-RPL-03 same utcCounter from different ueId -> both accepted ===
    {
        const uint16_t port = 41204;
        OctetString key = testKey();

        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", port}, "sec.app", key.copy());
        monitor.start();
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        // ueId=100, utcCounter=6000000
        auto msg1 = makeTestMsg(100, "sec.app", 6000000);
        assert(sendRaw(encodeMsg(msg1), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 1);

        // ueId=101, same utcCounter -> accepted (independent streams)
        auto msg2 = makeTestMsg(101, "sec.app", 6000000);
        assert(sendRaw(encodeMsg(msg2), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 2);
        assert(monitor.rejectedCount() == 0);

        monitor.stop();
        printf("  Test 7 (NEG-RPL-03 different ueId same counter): PASS\n");
    }

    // === Test 8: NEG-RPL-04 same utcCounter, same ueId, different msgType -> accepted ===
    {
        const uint16_t port = 41205;
        OctetString key = testKey();

        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", port}, "", key.copy());
        monitor.start();
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        // ANNOUNCE from ueId=200
        auto msg1 = makeTestMsgWithKey(key, 200, "sec.app", 7000000, Pc5MsgType::ANNOUNCE);
        assert(sendRaw(encodeMsg(msg1), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 1);

        // QUERY from same ueId, same utcCounter -> accepted (different replay key)
        auto msg2 = makeTestMsgWithKey(key, 200, "sec.app", 7000000, Pc5MsgType::QUERY);
        assert(sendRaw(encodeMsg(msg2), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 2);
        assert(monitor.rejectedCount() == 0);

        monitor.stop();
        printf("  Test 8 (NEG-RPL-04 different msgType same counter): PASS\n");
    }

    // === Test 9: NEG-TW-03/04 time window boundary tests ===
    {
        const uint16_t port = 41206;
        OctetString key = testKey();

        // Use 120s window with margins to avoid race from elapsed test time
        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", port}, "sec.app", key.copy(), 120);
        monitor.start();
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        uint32_t now = nowUtcSec();

        // NEG-TW-03: within boundary (now - 115) -> accepted (margin for elapsed time)
        auto msg1 = makeTestMsg(40, "sec.app", now - 115);
        assert(sendRaw(encodeMsg(msg1), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 1);
        assert(monitor.rejectedCount() == 0);

        // NEG-TW-04: clearly beyond boundary (now - 125) -> rejected
        auto msg2 = makeTestMsg(41, "sec.app", now - 125);
        assert(sendRaw(encodeMsg(msg2), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 1);
        assert(monitor.rejectedCount() == 1);

        // Future within boundary: now + 115 -> accepted
        auto msg3 = makeTestMsg(42, "sec.app", now + 115);
        assert(sendRaw(encodeMsg(msg3), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 2);
        assert(monitor.rejectedCount() == 1);

        // Future beyond boundary: now + 125 -> rejected
        auto msg4 = makeTestMsg(43, "sec.app", now + 125);
        assert(sendRaw(encodeMsg(msg4), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 2);
        assert(monitor.rejectedCount() == 2);

        monitor.stop();
        printf("  Test 9 (NEG-TW-03/04 boundary): PASS\n");
    }

    // === Test 10: NEG-TW-05 timeWindowSec=0 disables check ===
    {
        const uint16_t port = 41207;
        OctetString key = testKey();

        // timeWindowSec=0 -> no time check
        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", port}, "sec.app", key.copy(), 0);
        monitor.start();
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        // Very old counter should still be accepted
        auto msg1 = makeTestMsg(50, "sec.app", 1000);
        assert(sendRaw(encodeMsg(msg1), port));
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(monitor.receivedCount() == 1);
        assert(monitor.rejectedCount() == 0);

        monitor.stop();
        printf("  Test 10 (NEG-TW-05 window disabled): PASS\n");
    }

    // === Test 11: Wire format rejection tests (NEG-WF-01..04) ===
    {
        // NEG-WF-01: frame < 32 bytes (updated for restricted discovery fields)
        {
            OctetString tiny;
            for (int i = 0; i < 31; i++)
                tiny.appendOctet(0);
            OctetView v{tiny};
            assert(!DecodePc5MockMessage(v).has_value());
        }

        // NEG-WF-02: trailing garbage after valid frame
        {
            auto msg = makeTestMsg(60, "x", 8000000);
            OctetString encoded = encodeMsg(msg);
            encoded.appendOctet(0xFF); // trailing garbage
            OctetView v{encoded};
            assert(!DecodePc5MockMessage(v).has_value());
        }

        // NEG-WF-03: appIdLen exceeds remaining buffer
        {
            auto msg = makeTestMsg(61, "ab", 8000001);
            OctetString encoded = encodeMsg(msg);
            // Wire: [0]ver [1]type [2..5]ueId [6..13]ts [14..17]utc [18]flags [19]duckKeyId [20..23]mask [24..25]appIdLen
            uint8_t *raw = encoded.data();
            raw[24] = 0xFF;
            raw[25] = 0xFF; // appIdLen = 65535
            OctetView v{encoded};
            assert(!DecodePc5MockMessage(v).has_value());
        }

        // NEG-WF-04: payloadLen exceeds remaining buffer
        {
            auto msg = makeTestMsg(62, "", 8000002);
            OctetString encoded = encodeMsg(msg);
            // appIdLen=0 so payloadLen is at offset 26-27
            uint8_t *raw = encoded.data();
            raw[26] = 0xFF;
            raw[27] = 0xFF; // payloadLen = 65535
            OctetView v{encoded};
            assert(!DecodePc5MockMessage(v).has_value());
        }

        printf("  Test 11 (NEG-WF-01..04 wire format): PASS\n");
    }

    printf("OK\n");
    return 0;
}
