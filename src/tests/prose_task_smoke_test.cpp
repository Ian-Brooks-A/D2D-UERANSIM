#include <chrono>
#include <iostream>
#include <thread>

#include <ue/prose/task.hpp>
#include <ue/types.hpp>
#include <utils/logger.hpp>

int main()
{
    nr::ue::UeConfig cfg{};
    cfg.prefixLogger = false;
    cfg.prose.enabled = true;
    cfg.prose.discoveryEnabled = true;
    cfg.prose.directCommunicationEnabled = false;
    cfg.prose.proseAppId = std::string{"test.app"};
    cfg.prose.pc5MockPort = 39999;
    cfg.prose.pc5MockAnnounceEnabled = true;
    cfg.prose.pc5MockAnnounceIntervalMs = 200;

    LogBase lb{"/tmp/ueransim-prose-smoke.log"};

    nr::ue::TaskBase base{};
    base.config = &cfg;
    base.logBase = &lb;

    nr::ue::ProSeTask task{&base};

    std::thread th([&task]() { task.start(); });

    std::this_thread::sleep_for(std::chrono::milliseconds(900));

    // Expect at least one loopback receive when announce is enabled.
    int rx = task.pc5MockReceivedCount();

    task.quit();
    th.join();

    if (rx < 1)
    {
        std::cerr << "expected pc5 receive count >= 1, got " << rx << "\n";
        return 1;
    }

    std::cout << "OK\n";
    return 0;
}
