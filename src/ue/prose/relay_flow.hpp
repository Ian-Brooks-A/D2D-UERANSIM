#pragma once

// 2-UE PC5-only control-plane relay skeleton flow.
// Remote UE <-> Relay UE over PC5 mock (UDP loopback).
// Steps: IDLE -> DISCOVERY -> AUTH_REQUEST -> AUTH_RESPONSE -> SECURED -> ESTABLISHED
// No PC3 networking; all material locally provisioned/mock.

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include <lib/crypt/relay_kdf.hpp>
#include <ue/prose/pc5_mock.hpp>
#include <utils/octet_string.hpp>

namespace nr::ue::prose
{

// ── Relay flow step enum ────────────────────────────────────────────────

enum class RelayStep : uint8_t
{
    IDLE = 0,
    DISCOVERY = 1,        // Relay announces; Remote discovers
    AUTH_REQUEST = 2,     // Remote sends DirectCommRequest over PC5
    AUTH_RESPONSE = 3,    // Relay responds with DirectCommAccept + MIC
    SECURED = 4,          // Both sides derive relay keys, verify MIC
    ESTABLISHED = 5,      // Relay link established
    FAILED = 0xFF,
};

const char *RelayStepName(RelayStep s);

// ── Relay signaling message types (PC5 overlay) ─────────────────────────

enum class RelayMsgType : uint8_t
{
    DIRECT_COMM_REQUEST = 0x10,
    DIRECT_COMM_ACCEPT  = 0x11,
    RELAY_ANNOUNCE      = 0x12,
};

// ── Relay signaling PDU (binary over PC5 mock payload) ──────────────────

struct RelaySignalPdu
{
    RelayMsgType relayMsgType{RelayMsgType::RELAY_ANNOUNCE};
    uint32_t srcUeId{0};
    uint32_t dstUeId{0};
    uint32_t counter{0};
    std::string relayServiceCode{};
    OctetString nonce{};       // 16-byte random nonce for key agreement (privacy-protected for DCR)

    // TS 33.503 6.3.5 DCR security (PC5-only, local/mock DUIK)
    uint8_t keyId{0};          // DUIK identifier
    uint32_t utcCounter{0};    // UTC counter for A.5/A.9 input

    uint32_t mic{0};           // MIC-32 (A.9 when DUIK present, relay-MIC fallback otherwise)
};

bool EncodeRelaySignalPdu(const RelaySignalPdu &pdu, OctetString &out);
bool DecodeRelaySignalPdu(const uint8_t *data, int len, RelaySignalPdu &out);

// ── Step transition log entry ───────────────────────────────────────────

struct RelayStepTransition
{
    uint32_t ueId;
    RelayStep from;
    RelayStep to;
    uint64_t timestampMs;
};

// ── Relay UE context (one per UE participating in relay) ────────────────

struct RelayUeContext
{
    uint32_t ueId{0};
    bool isRelay{false};       // true = Relay UE, false = Remote UE
    std::string relayServiceCode{"relay-svc-default"};

    // Pre-provisioned master key (K_NR_ProSe mock)
    OctetString kNrProSe{};

    // Pre-provisioned DUIK material for DCR privacy/integrity (TS 33.503 6.3.5)
    OctetString dUik{};
    uint8_t dUikKeyId{1};

    // Derived keys (populated during SECURED step)
    OctetString kRelay{};
    OctetString kRelayEnc{};
    OctetString kRelayInt{};

    // Flow state
    RelayStep step{RelayStep::IDLE};
    uint32_t peerUeId{0};
    uint32_t txCounter{0};

    // Nonces exchanged
    OctetString localNonce{};
    OctetString peerNonce{};

    // Anti-replay
    crypto::relay::RelayAntiReplay antiReplay{};

    // Step transition log
    std::vector<RelayStepTransition> transitions{};
};

// ── Relay flow engine (drives the state machine for one UE) ─────────────

class RelayFlowEngine
{
  public:
    explicit RelayFlowEngine(RelayUeContext &&ctx);

    // Get current step
    RelayStep currentStep() const;

    // Get context (read-only)
    const RelayUeContext &context() const;

    // Get step transitions log
    std::vector<RelayStepTransition> transitions() const;

    // --- Relay UE side ---

    // Step IDLE -> DISCOVERY: produce an announce PDU
    bool startAnnounce(RelaySignalPdu &outPdu);

    // Step DISCOVERY -> AUTH_RESPONSE: process incoming DirectCommRequest, produce Accept
    bool handleDirectCommRequest(const RelaySignalPdu &req, RelaySignalPdu &outAccept);

    // --- Remote UE side ---

    // Step IDLE -> DISCOVERY: process received announce
    bool handleAnnounce(const RelaySignalPdu &announce);

    // Step DISCOVERY -> AUTH_REQUEST: produce DirectCommRequest PDU
    bool sendDirectCommRequest(RelaySignalPdu &outReq);

    // Step AUTH_REQUEST -> SECURED -> ESTABLISHED: process DirectCommAccept
    bool handleDirectCommAccept(const RelaySignalPdu &accept);

  private:
    void transition(RelayStep to);
    OctetString generateNonce();
    void deriveKeys();

    mutable std::mutex m_mtx;
    RelayUeContext m_ctx;
};

} // namespace nr::ue::prose
