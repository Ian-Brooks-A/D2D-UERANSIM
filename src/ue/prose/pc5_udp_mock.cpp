#include "pc5_udp_mock.hpp"

#include <chrono>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

namespace nr::ue::prose
{

static uint64_t nowMs()
{
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

static int makeUdpSocket()
{
    int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    return s;
}

Pc5UdpMonitor::Pc5UdpMonitor(Pc5UdpEndpoint ep, std::string appIdFilter)
    : m_ep(std::move(ep)), m_appIdFilter(std::move(appIdFilter))
{
}

Pc5UdpMonitor::Pc5UdpMonitor(Pc5UdpEndpoint ep, std::string appIdFilter, OctetString securityKey)
    : m_ep(std::move(ep)), m_appIdFilter(std::move(appIdFilter)), m_securityKey(std::move(securityKey))
{
}

Pc5UdpMonitor::Pc5UdpMonitor(Pc5UdpEndpoint ep, std::string appIdFilter, OctetString securityKey,
                               uint32_t timeWindowSec)
    : m_ep(std::move(ep)), m_appIdFilter(std::move(appIdFilter)), m_securityKey(std::move(securityKey)),
      m_timeWindowSec(timeWindowSec)
{
}

Pc5UdpMonitor::~Pc5UdpMonitor()
{
    stop();
}

void Pc5UdpMonitor::start()
{
    if (m_running.exchange(true))
        return;

    m_thread = std::thread([this]() { run(); });
}

void Pc5UdpMonitor::stop()
{
    if (!m_running.exchange(false))
        return;

    if (m_sock >= 0)
    {
        ::close(m_sock);
        m_sock = -1;
    }

    if (m_thread.joinable())
        m_thread.join();
}

int Pc5UdpMonitor::receivedCount() const
{
    return m_received.load();
}

int Pc5UdpMonitor::rejectedCount() const
{
    return m_rejected.load();
}

void Pc5UdpMonitor::run()
{
    m_sock = makeUdpSocket();
    if (m_sock < 0)
        return;

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(m_ep.port);
    addr.sin_addr.s_addr = inet_addr(m_ep.bindIp.c_str());

    if (::bind(m_sock, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
        return;

    while (m_running.load())
    {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(m_sock, &rfds);

        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 200 * 1000; // 200ms

        int r = ::select(m_sock + 1, &rfds, nullptr, nullptr, &tv);
        if (r <= 0)
            continue;

        uint8_t buf[2048];
        sockaddr_in src{};
        socklen_t srclen = sizeof(src);
        ssize_t n = ::recvfrom(m_sock, buf, sizeof(buf), 0, reinterpret_cast<sockaddr *>(&src), &srclen);
        if (n <= 0)
            continue;

        OctetString os = OctetString::FromArray(buf, static_cast<size_t>(n));
        OctetView v{os};
        auto msgOpt = DecodePc5MockMessage(v);
        if (!msgOpt.has_value())
            continue;

        if (!m_appIdFilter.empty() && msgOpt->appId != m_appIdFilter)
            continue;

        // MIC verification (only when security key is configured)
        if (m_securityKey.length() > 0)
        {
            if (!VerifyPc5Mic32(m_securityKey, *msgOpt))
            {
                m_rejected.fetch_add(1);
                continue;
            }

            // Time window check: reject if utcCounter is too far from current UTC
            if (m_timeWindowSec > 0)
            {
                using namespace std::chrono;
                uint32_t nowUtc = static_cast<uint32_t>(
                    duration_cast<seconds>(system_clock::now().time_since_epoch()).count());
                uint32_t diff = (msgOpt->utcCounter > nowUtc) ? (msgOpt->utcCounter - nowUtc)
                                                               : (nowUtc - msgOpt->utcCounter);
                if (diff > m_timeWindowSec)
                {
                    m_rejected.fetch_add(1);
                    continue;
                }
            }

            // Anti-replay check per (ueId, appId, msgType)
            std::string replayKey = std::to_string(msgOpt->ueId) + ":" + msgOpt->appId + ":" +
                                    std::to_string(static_cast<int>(msgOpt->msgType));
            {
                std::lock_guard<std::mutex> lk(m_eventMtx);
                auto it = m_lastSeenCounter.find(replayKey);
                if (it != m_lastSeenCounter.end() && msgOpt->utcCounter <= it->second)
                {
                    m_rejected.fetch_add(1);
                    continue;
                }
                m_lastSeenCounter[replayKey] = msgOpt->utcCounter;
            }
        }

        m_received.fetch_add(1);

        // Push structured event
        {
            Pc5DiscoveryEvent evt;
            evt.ueId = msgOpt->ueId;
            evt.appId = msgOpt->appId;
            evt.timestampMs = msgOpt->timestampMs;
            evt.msgType = msgOpt->msgType;

            std::lock_guard<std::mutex> lk(m_eventMtx);
            m_pendingEvents.push_back(std::move(evt));
        }
    }
}

int Pc5UdpMonitor::drainEvents(std::vector<Pc5DiscoveryEvent> &out)
{
    std::lock_guard<std::mutex> lk(m_eventMtx);
    int count = static_cast<int>(m_pendingEvents.size());
    for (auto &e : m_pendingEvents)
        out.push_back(std::move(e));
    m_pendingEvents.clear();
    return count;
}

Pc5UdpAnnouncer::Pc5UdpAnnouncer(std::string dstIp, uint16_t dstPort, uint32_t ueId, std::string appId)
    : m_dstIp(std::move(dstIp)), m_dstPort(dstPort), m_ueId(ueId), m_appId(std::move(appId))
{
    m_sock = makeUdpSocket();
}

Pc5UdpAnnouncer::Pc5UdpAnnouncer(std::string dstIp, uint16_t dstPort, uint32_t ueId, std::string appId,
                                   OctetString securityKey)
    : m_dstIp(std::move(dstIp)), m_dstPort(dstPort), m_ueId(ueId), m_appId(std::move(appId)),
      m_securityKey(std::move(securityKey))
{
    m_sock = makeUdpSocket();
}

Pc5UdpAnnouncer::~Pc5UdpAnnouncer()
{
    if (m_sock >= 0)
        ::close(m_sock);
    m_sock = -1;
}

bool Pc5UdpAnnouncer::sendOnce(const OctetString &payload)
{
    if (m_sock < 0)
        return false;

    Pc5MockMessage msg;
    msg.version = 1;
    msg.msgType = Pc5MsgType::ANNOUNCE;
    msg.ueId = m_ueId;
    msg.timestampMs = nowMs();
    msg.appId = m_appId;
    msg.payload = payload.copy();
    msg.utcCounter = static_cast<uint32_t>(msg.timestampMs / 1000);

    if (m_securityKey.length() > 0)
        msg.mic32 = ComputePc5Mic32(m_securityKey, msg);

    OctetString encoded;
    if (!EncodePc5MockMessage(msg, encoded))
        return false;

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(m_dstPort);
    dst.sin_addr.s_addr = inet_addr(m_dstIp.c_str());

    ssize_t sent = ::sendto(m_sock, encoded.data(), encoded.length(), 0, reinterpret_cast<sockaddr *>(&dst), sizeof(dst));
    return sent == encoded.length();
}

} // namespace nr::ue::prose
