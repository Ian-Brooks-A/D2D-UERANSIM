//
// This file is a part of UERANSIM project.
// Copyright (c) 2023 ALI GUNGOR.
//
// See README, LICENSE, and CONTRIBUTING files for licensing details.
//

#include "task.hpp"

#include <chrono>

#include <ue/prose/pc5_udp_mock.hpp>
#include <ue/types.hpp>
#include <utils/common.hpp>

namespace nr::ue
{

static uint64_t nowMs()
{
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

ProSeTask::ProSeTask(TaskBase *base) : m_base(base)
{
    if (m_base && m_base->logBase && m_base->config)
        m_logger = m_base->logBase->makeUniqueLogger(m_base->config->getLoggerPrefix() + "prose");
}

ProSeTask::~ProSeTask() = default;

int ProSeTask::pc5MockReceivedCount() const
{
    return m_pc5RxCount.load();
}

std::vector<prose::Pc5DiscoveryEvent> ProSeTask::pc5Events() const
{
    std::lock_guard<std::mutex> lk(m_eventsMtx);
    return m_pc5Events;
}

void ProSeTask::onStart()
{
    if (!m_base || !m_base->config)
        return;

    if (!m_base->config->prose.enabled)
        return;

    if (m_logger)
    {
        m_logger->info("ProSe enabled (discovery=%s, directCommunication=%s)",
                       m_base->config->prose.discoveryEnabled ? "true" : "false",
                       m_base->config->prose.directCommunicationEnabled ? "true" : "false");
    }

    // PC5 discovery mock (UDP). Only enabled when discovery is enabled.
    if (m_base->config->prose.discoveryEnabled)
    {
        const uint16_t port = m_base->config->prose.pc5MockPort;
        std::string appId = m_base->config->prose.proseAppId.value_or("test.app");

        m_pc5Monitor = std::make_unique<prose::Pc5UdpMonitor>(prose::Pc5UdpEndpoint{"127.0.0.1", port}, appId);
        m_pc5Monitor->start();

        if (m_base->config->prose.pc5MockAnnounceEnabled)
        {
            m_pc5Announcer = std::make_unique<prose::Pc5UdpAnnouncer>("127.0.0.1", port, 1, appId);
            m_nextAnnounceMs = nowMs() + 200;
        }

        if (m_logger)
            m_logger->info("PC5 UDP mock started (bind=127.0.0.1:%u, appId=%s, announce=%s, intervalMs=%d)",
                           port, appId.c_str(),
                           m_base->config->prose.pc5MockAnnounceEnabled ? "true" : "false",
                           m_base->config->prose.pc5MockAnnounceIntervalMs);
    }
}

void ProSeTask::onLoop()
{
    if (!m_base || !m_base->config)
    {
        utils::Sleep(200);
        return;
    }

    if (!m_base->config->prose.enabled || !m_base->config->prose.discoveryEnabled)
    {
        utils::Sleep(500);
        return;
    }

    // Snapshot receive count for testing/telemetry.
    if (m_pc5Monitor)
    {
        m_pc5RxCount.store(m_pc5Monitor->receivedCount());

        // Drain structured events from monitor into our accumulator.
        std::vector<prose::Pc5DiscoveryEvent> batch;
        int drained = m_pc5Monitor->drainEvents(batch);
        if (drained > 0)
        {
            std::lock_guard<std::mutex> lk(m_eventsMtx);
            for (auto &e : batch)
                m_pc5Events.push_back(std::move(e));
        }
    }

    // Periodic announce (mock)
    if (m_pc5Announcer)
    {
        uint64_t t = nowMs();
        if (t >= m_nextAnnounceMs)
        {
            OctetString payload = OctetString::FromHex("010203");
            (void)m_pc5Announcer->sendOnce(payload);
            int interval = m_base->config->prose.pc5MockAnnounceIntervalMs;
            if (interval < 50)
                interval = 50;
            m_nextAnnounceMs = t + static_cast<uint64_t>(interval);
        }
    }

    utils::Sleep(50);
}

void ProSeTask::onQuit()
{
    if (m_pc5Monitor)
        m_pc5Monitor->stop();

    m_pc5Announcer.reset();
    m_pc5Monitor.reset();
}

} // namespace nr::ue
