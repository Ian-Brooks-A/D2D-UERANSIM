//
// This file is a part of UERANSIM project.
// Copyright (c) 2023 ALI GUNGOR.
//
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

#include <ue/prose/pc5_udp_mock.hpp>
#include <utils/logger.hpp>
#include <utils/nts.hpp>

namespace nr::ue
{

struct TaskBase;

namespace prose
{
class Pc5UdpAnnouncer;
class Pc5UdpMonitor;
}

class ProSeTask : public NtsTask
{
  private:
    TaskBase *m_base;
    std::unique_ptr<Logger> m_logger;

    std::unique_ptr<prose::Pc5UdpMonitor> m_pc5Monitor;
    std::unique_ptr<prose::Pc5UdpAnnouncer> m_pc5Announcer;

    uint64_t m_nextAnnounceMs{0};
    std::atomic<int> m_pc5RxCount{0};

    mutable std::mutex m_eventsMtx;
    std::vector<prose::Pc5DiscoveryEvent> m_pc5Events;

  public:
    explicit ProSeTask(TaskBase *base);
    ~ProSeTask() override;

    int pc5MockReceivedCount() const;

    // Return a snapshot of all accumulated discovery events.
    std::vector<prose::Pc5DiscoveryEvent> pc5Events() const;

  protected:
    void onStart() override;
    void onLoop() override;
    void onQuit() override;
};

} // namespace nr::ue
