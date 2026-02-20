#include <cassert>
#include <chrono>
#include <iostream>
#include <thread>

#include <ue/prose/pc5_udp_mock.hpp>

static void sleepMs(int ms)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

int main()
{
    using namespace nr::ue::prose;

    const uint16_t port = 39999;

    // 1) announce -> receive
    {
        Pc5UdpMonitor mon{{"127.0.0.1", port}, "test.app"};
        mon.start();

        // Give the monitor thread time to bind.
        sleepMs(50);

        Pc5UdpAnnouncer ann{"127.0.0.1", port, 1, "test.app"};
        OctetString payload = OctetString::FromHex("deadbeef");

        // Send a few times to avoid races on first receive.
        for (int i = 0; i < 5 && mon.receivedCount() < 1; ++i)
        {
            assert(ann.sendOnce(payload));
            sleepMs(20);
        }

        for (int i = 0; i < 20 && mon.receivedCount() < 1; ++i)
            sleepMs(50);

        mon.stop();
        assert(mon.receivedCount() >= 1);
    }

    // 2) appId filter
    {
        Pc5UdpMonitor mon{{"127.0.0.1", port}, "only.this"};
        mon.start();

        Pc5UdpAnnouncer ann{"127.0.0.1", port, 2, "other.app"};
        OctetString payload = OctetString::FromHex("010203");
        assert(ann.sendOnce(payload));

        sleepMs(300);
        mon.stop();
        assert(mon.receivedCount() == 0);
    }

    // 3) timeout (no traffic)
    {
        Pc5UdpMonitor mon{{"127.0.0.1", port}, "test.app"};
        mon.start();
        sleepMs(300);
        mon.stop();
        assert(mon.receivedCount() == 0);
    }

    std::cout << "OK\n";
    return 0;
}
