#pragma once

// PC5 unicast direct communication (control-plane) state machines.
// Initiator: DCR-U -> SMC -> SMC-COMP -> DCA -> ESTABLISHED -> DATA
// Responder: handle DCR-U -> send SMC -> handle SMC-COMP -> send DCA -> ESTABLISHED -> DATA
// Research subset inspired by TS 33.503 6.2.

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include <lib/pc5/direct_comm_pdu.hpp>
#include <ue/prose/direct_comm_keystore.hpp>
#include <utils/octet_string.hpp>

namespace nr::ue::prose
{

enum class DirectCommStep : uint8_t
{
    IDLE = 0,
    WAIT_DCR = 1,
    WAIT_SMC = 2,
    WAIT_SMC_COMP = 3,
    WAIT_DCA = 4,
    ESTABLISHED = 5,
    REJECTED = 0xFE,
    FAILED = 0xFF,
};

const char *DirectCommStepName(DirectCommStep s);

enum class DirectCommRole : uint8_t
{
    INITIATOR = 0,
    RESPONDER = 1,
};

using DirectCommCause = pc5::DirectCommRejectCause;

constexpr uint8_t INT_NULL = 0x00;
constexpr uint8_t INT_HMAC_SHA256_MIC32 = 0x01;
constexpr uint8_t INT_HMAC_SHA256_MIC128 = 0x02;
constexpr uint8_t ENC_NULL = 0x00;

struct DirectCommPolicy
{
    std::vector<uint8_t> intAlgList{INT_HMAC_SHA256_MIC32};
    std::vector<uint8_t> encAlgList{0x00};
    bool intRequired{true};
    bool encRequired{false};

    // Resource/session hygiene
    // - handshakeStepTimeoutMs: max time allowed in each handshake wait state
    //   (WAIT_SMC/WAIT_SMC_COMP/WAIT_DCA).
    // - establishedIdleTimeoutMs: max idle time in ESTABLISHED without any accepted inbound.
    uint32_t handshakeStepTimeoutMs{1000};
    uint32_t establishedIdleTimeoutMs{5000};

    uint16_t replayWindow{64};
    bool allowNullIntegrity{false};
    bool allowNullEncryption{true};
    uint16_t micTruncBits{32};
};

struct DirectCommPolicyDecision
{
    bool ok{false};
    uint8_t selectedIntAlg{INT_NULL};
    uint8_t selectedEncAlg{ENC_NULL};
    DirectCommCause rejectCause{DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR};
};

DirectCommPolicyDecision NegotiatePc5Policy(const DirectCommPolicy &local, const DirectCommPolicy &remoteOffer);

struct DirectCommStepTransition
{
    DirectCommStep from;
    DirectCommStep to;
};

enum class DirectCommEventType : uint8_t
{
    SESSION_START = 0,
    STEP_TRANSITION = 1,
    REJECT = 2,
    FIRST_DATA_TX = 3,
    FIRST_DATA_RX = 4,
};

const char *DirectCommEventTypeName(DirectCommEventType t);

struct DirectCommEvent
{
    DirectCommEventType type{DirectCommEventType::STEP_TRANSITION};

    // Optional fields depending on type.
    DirectCommStep from{DirectCommStep::IDLE};
    DirectCommStep to{DirectCommStep::IDLE};

    DirectCommCause rejectCause{DirectCommCause::DCJ_CAUSE_INTERNAL_ERROR};

    DirectCommRole role{DirectCommRole::INITIATOR};
    uint32_t localL2Id{0};
    uint32_t peerL2Id{0};
    uint32_t txnId{0};
};


class DirectCommAntiReplay
{
  public:
    explicit DirectCommAntiReplay(uint16_t window = 64) : m_window(window == 0 ? 1 : (window > 64 ? 64 : window)) {}

    void setWindow(uint16_t window) { m_window = (window == 0 ? 1 : (window > 64 ? 64 : window)); }
    void reset() { m_state.clear(); }

    // Per (txnId, senderL2Id) replay tracker with sliding bitmap window.
    // - Accepts new highest seqNum and out-of-order in-window once.
    // - Rejects duplicates and too-old messages.
    bool accept(uint32_t txnId, uint32_t senderL2Id, uint32_t seqNum);

  private:
    struct Entry
    {
        uint32_t maxSeq{0};
        uint64_t bitmap{0};
        bool initialized{false};
    };

    static uint64_t keyOf(uint32_t txnId, uint32_t senderL2Id)
    {
        return (static_cast<uint64_t>(txnId) << 32) | static_cast<uint64_t>(senderL2Id);
    }

  private:
    uint16_t m_window{64};
    std::unordered_map<uint64_t, Entry> m_state;
};

struct DirectCommContext
{
    DirectCommRole role{DirectCommRole::INITIATOR};

    // Stable (long-lived) L2 identifiers for the UE and peer.
    // When enablePseudonymousL2Ids is true, the protocol PDUs may use per-session pseudonymous values
    // to reduce linkability, while the stable IDs remain the internal identity.
    uint32_t localL2Id{0};
    uint32_t peerL2Id{0};

    // Optional: per-session pseudonymous (on-air) L2 IDs.
    // - sessionLocalL2Id: chosen locally when a session starts/accepts.
    // - sessionPeerL2Id: learned from first inbound (peer's srcL2Id).
    // Default is OFF to preserve existing behavior/tests.
    bool enablePseudonymousL2Ids{false};
    uint32_t sessionLocalL2Id{0};
    uint32_t sessionPeerL2Id{0};
    bool sessionPeerKnown{false};

    uint32_t txnId{1};

    // ProSe application context (used for KNRP keystore lookup).
    // If empty, treated as "default".
    std::string appId{"default"};

    // Root key selection for this session.
    // - If kNrProSe is pre-provisioned directly in the context, it is used as-is.
    // - Otherwise, if knrpKeystore is provided, the engine will lookup K_NR_ProSe using
    //   (peerL2Id, knrpId, appId) when starting/accepting a session.
    const DirectCommKnrpKeystore *knrpKeystore{nullptr};

    std::string knrpId{"knrp-default"};
    OctetString kNrProSe{}; // 32B pre-provisioned master key (mock)

    DirectCommPolicy policy{};

    // Current state
    DirectCommStep step{DirectCommStep::IDLE};
    uint32_t txSeq{1};
    uint32_t rxLastSeq{0};

    // Deterministic timeouts / hygiene
    uint64_t stepEnterMs{0};
    uint64_t lastActivityMs{0};
    uint8_t lastFailCause{0};

    // Negotiated
    OctetString nonceI{};
    OctetString nonceR{};
    uint8_t selectedIntAlg{0};
    uint8_t selectedEncAlg{0};

    // Derived integrity keys
    OctetString kPreInt{};
    OctetString kSess{};
    OctetString kInt{};

    // Last received data (for tests)
    OctetString lastRxData{};

    // (removed duplicate observability fields)

    // Anti-replay (seqNum) per (txnId,senderL2Id)
    DirectCommAntiReplay antiReplay{};

    std::vector<DirectCommStepTransition> transitions{};

    // Deterministic observability hooks for tests/integration.
    std::vector<DirectCommEvent> events{};
    bool emittedFirstDataTx{false};
    bool emittedFirstDataRx{false};
};

class DirectCommFlowEngine
{
  public:
    explicit DirectCommFlowEngine(DirectCommContext &&ctx);

    DirectCommStep currentStep() const;
    const DirectCommContext &context() const;

    // Drain (move out) accumulated deterministic events.
    std::vector<DirectCommEvent> drainEvents();

    // Hygiene: abort must always clear session state/derived keys.
    // Resets to IDLE (initiator) or WAIT_DCR (responder).
    void abort();

    // Deterministic timeout driver.
    // If a timeout triggers, the engine transitions to FAILED, emits an ABORT (optional),
    // clears derived keys/state, and resets to IDLE/WAIT_DCR.
    // Returns true if a timeout was triggered.
    bool tick(uint64_t nowMs, pc5::DirectCommPdu *outResp);

    // Convenience wrapper using steady_clock.
    bool tick(pc5::DirectCommPdu *outResp);

    // Initiator: create DCR-U and move to WAIT_SMC.
    bool start(pc5::DirectCommPdu &out);
    bool start(uint64_t nowMs, pc5::DirectCommPdu &out);

    // Drive state machine on incoming PDU. Returns true if accepted.
    // If an outgoing response is needed, it is written to outResp.
    // If no response is needed, outResp is left unchanged.
    bool handleIncoming(const pc5::DirectCommPdu &in, pc5::DirectCommPdu *outResp);
    bool handleIncoming(uint64_t nowMs, const pc5::DirectCommPdu &in, pc5::DirectCommPdu *outResp);

    // ESTABLISHED: create DATA_XFER.
    bool makeDataTransfer(const OctetString &data, pc5::DirectCommPdu &out);

  private:
    uint64_t nowMs() const;
    void clearSessionState();
    void resetToInitial(uint64_t nowMs);

    void transition(uint64_t nowMs, DirectCommStep to);
    OctetString generateNonce16();

    // Ensure K_NR_ProSe is available for (peerL2Id,knrpId,appId) and update derived K_pre_int.
    // Returns false and sets outCause on failure.
    bool ensureRootKey(uint32_t peerL2Id, const std::string &knrpId, DirectCommCause &outCause);

    void emitReject(DirectCommCause cause);
    bool makeReject(DirectCommCause cause, pc5::DirectCommPdu &out);
    bool makeAbort(uint8_t cause, pc5::DirectCommPdu &out);

    bool handleAsInitiator(uint64_t nowMs, const pc5::DirectCommPdu &in, pc5::DirectCommPdu *outResp);
    bool handleAsResponder(uint64_t nowMs, const pc5::DirectCommPdu &in, pc5::DirectCommPdu *outResp);

  private:
    mutable std::mutex m_mtx;
    DirectCommContext m_ctx;
};

} // namespace nr::ue::prose
