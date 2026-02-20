#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <ue/prose/pc5_mock.hpp>

namespace nr::ue::prose
{

struct Pc5UdpEndpoint
{
    std::string bindIp{"127.0.0.1"};
    uint16_t port{0};
};

// A structured discovery event produced when monitor receives a matching announce.
struct Pc5DiscoveryEvent
{
    uint32_t ueId{0};
    std::string appId{};
    uint64_t timestampMs{0};
    Pc5MsgType msgType{Pc5MsgType::ANNOUNCE};
};

class Pc5UdpMonitor
{
  public:
    Pc5UdpMonitor(Pc5UdpEndpoint ep, std::string appIdFilter);
    Pc5UdpMonitor(Pc5UdpEndpoint ep, std::string appIdFilter, OctetString securityKey);
    Pc5UdpMonitor(Pc5UdpEndpoint ep, std::string appIdFilter, OctetString securityKey, uint32_t timeWindowSec);
    ~Pc5UdpMonitor();

    void start();
    void stop();

    int receivedCount() const;
    int rejectedCount() const;

    // Drain all pending events into `out`. Returns number drained.
    int drainEvents(std::vector<Pc5DiscoveryEvent> &out);

  private:
    void run();

  private:
    Pc5UdpEndpoint m_ep;
    std::string m_appIdFilter;
    OctetString m_securityKey;
    uint32_t m_timeWindowSec{0}; // 0 = no time window check

    std::atomic<bool> m_running{false};
    std::atomic<int> m_received{0};
    std::atomic<int> m_rejected{0};
    std::thread m_thread;

    int m_sock{-1};

    std::mutex m_eventMtx;
    std::vector<Pc5DiscoveryEvent> m_pendingEvents;

    // Anti-replay: key = "ueId:appId:msgType", value = last seen utcCounter
    std::unordered_map<std::string, uint32_t> m_lastSeenCounter;
};

class Pc5UdpAnnouncer
{
  public:
    Pc5UdpAnnouncer(std::string dstIp, uint16_t dstPort, uint32_t ueId, std::string appId);
    Pc5UdpAnnouncer(std::string dstIp, uint16_t dstPort, uint32_t ueId, std::string appId, OctetString securityKey);
    ~Pc5UdpAnnouncer();

    bool sendOnce(const OctetString &payload);

  private:
    std::string m_dstIp;
    uint16_t m_dstPort;
    uint32_t m_ueId;
    std::string m_appId;
    OctetString m_securityKey;

    int m_sock{-1};
};

} // namespace nr::ue::prose
