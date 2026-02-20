// Step4-4: PC5 discovery event pipeline micro-integration test.
// Verifies that Pc5UdpMonitor produces structured Pc5DiscoveryEvent entries
// when it receives matching announces, and that ProSeTask drains them.

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <vector>

#include <ue/prose/pc5_mock.hpp>
#include <ue/prose/pc5_udp_mock.hpp>

using namespace nr::ue::prose;

static void assertEq(int a, int b, const char *msg)
{
    if (a != b)
    {
        fprintf(stderr, "FAIL: %s (expected %d, got %d)\n", msg, b, a);
        exit(1);
    }
}

int main()
{
    // --- Test 1: Monitor drainEvents produces structured events ---
    {
        const uint16_t testPort = 41100;
        const std::string appId = "test.event.app";

        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", testPort}, appId);
        monitor.start();

        // Small delay for bind
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        Pc5UdpAnnouncer announcer("127.0.0.1", testPort, 42, appId);

        OctetString payload = OctetString::FromHex("AABB");

        // Send 3 announces
        for (int i = 0; i < 3; i++)
        {
            bool ok = announcer.sendOnce(payload);
            if (!ok)
            {
                fprintf(stderr, "FAIL: sendOnce failed at i=%d\n", i);
                return 1;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
        }

        // Wait for monitor to process
        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        assertEq(monitor.receivedCount(), 3, "receivedCount should be 3");

        std::vector<Pc5DiscoveryEvent> events;
        int drained = monitor.drainEvents(events);

        assertEq(drained, 3, "drainEvents should return 3");
        assertEq(static_cast<int>(events.size()), 3, "events vector size should be 3");

        // Verify event content
        for (int i = 0; i < 3; i++)
        {
            if (events[i].ueId != 42)
            {
                fprintf(stderr, "FAIL: event[%d].ueId expected 42, got %u\n", i, events[i].ueId);
                return 1;
            }
            if (events[i].appId != appId)
            {
                fprintf(stderr, "FAIL: event[%d].appId expected %s, got %s\n", i, appId.c_str(), events[i].appId.c_str());
                return 1;
            }
            if (events[i].msgType != Pc5MsgType::ANNOUNCE)
            {
                fprintf(stderr, "FAIL: event[%d].msgType not ANNOUNCE\n", i);
                return 1;
            }
            if (events[i].timestampMs == 0)
            {
                fprintf(stderr, "FAIL: event[%d].timestampMs is 0\n", i);
                return 1;
            }
        }

        // After drain, queue should be empty
        std::vector<Pc5DiscoveryEvent> empty;
        int drained2 = monitor.drainEvents(empty);
        assertEq(drained2, 0, "second drain should return 0");
        assertEq(static_cast<int>(empty.size()), 0, "second drain vector should be empty");

        monitor.stop();
    }

    // --- Test 2: Mismatched appId should NOT produce events ---
    {
        const uint16_t testPort = 41101;
        const std::string filterApp = "wanted.app";
        const std::string otherApp = "other.app";

        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", testPort}, filterApp);
        monitor.start();
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        Pc5UdpAnnouncer announcer("127.0.0.1", testPort, 99, otherApp);
        OctetString payload = OctetString::FromHex("FF");
        announcer.sendOnce(payload);
        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        assertEq(monitor.receivedCount(), 0, "mismatched appId: receivedCount should be 0");

        std::vector<Pc5DiscoveryEvent> events;
        monitor.drainEvents(events);
        assertEq(static_cast<int>(events.size()), 0, "mismatched appId: events should be empty");

        monitor.stop();
    }

    // --- Test 3: Multiple drains accumulate correctly ---
    {
        const uint16_t testPort = 41102;
        const std::string appId = "drain.test";

        Pc5UdpMonitor monitor(Pc5UdpEndpoint{"127.0.0.1", testPort}, appId);
        monitor.start();
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        Pc5UdpAnnouncer announcer("127.0.0.1", testPort, 7, appId);
        OctetString payload = OctetString::FromHex("00");

        // Send 2, drain, send 1 more, drain again
        announcer.sendOnce(payload);
        announcer.sendOnce(payload);
        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        std::vector<Pc5DiscoveryEvent> batch1;
        int d1 = monitor.drainEvents(batch1);
        assertEq(d1, 2, "batch1 drain should be 2");

        announcer.sendOnce(payload);
        std::this_thread::sleep_for(std::chrono::milliseconds(300));

        std::vector<Pc5DiscoveryEvent> batch2;
        int d2 = monitor.drainEvents(batch2);
        assertEq(d2, 1, "batch2 drain should be 1");

        monitor.stop();
    }

    printf("OK\n");
    return 0;
}
