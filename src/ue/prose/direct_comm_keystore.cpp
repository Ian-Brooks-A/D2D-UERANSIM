#include "direct_comm_keystore.hpp"

#include <stdexcept>

#include <yaml-cpp/yaml.h>

#include <utils/yaml_utils.hpp>

namespace nr::ue::prose
{

static KnrpMaterial ParseOneKnrpMaterial(const YAML::Node &node)
{
    yaml::AssertHasFields(node, {"knrpId", "appId", "kNrProSe"});

    KnrpMaterial m;
    m.knrpId = yaml::GetString(node, "knrpId", 1, 256);
    m.appId = yaml::GetString(node, "appId", 1, 256);
    m.kNrProSe = OctetString::FromHex(yaml::GetString(node, "kNrProSe", 2, 512));

    if (!yaml::HasField(node, "peerL2Id"))
    {
        m.wildcardPeer = true;
        m.peerL2Id = 0;
        return m;
    }

    auto peerNode = node["peerL2Id"];
    if (!peerNode || !peerNode.IsScalar())
        throw std::runtime_error("prose.knrp[].peerL2Id must be scalar");

    const std::string peerRaw = peerNode.as<std::string>();
    if (peerRaw == "*")
    {
        m.wildcardPeer = true;
        m.peerL2Id = 0;
        return m;
    }

    long long peerVal{};
    try
    {
        peerVal = std::stoll(peerRaw);
    }
    catch (...)
    {
        throw std::runtime_error("prose.knrp[].peerL2Id must be integer or '*' ");
    }

    if (peerVal < 0 || peerVal > 0xFFFFFFFFLL)
        throw std::runtime_error("prose.knrp[].peerL2Id out of range [0..4294967295]");

    m.wildcardPeer = false;
    m.peerL2Id = static_cast<uint32_t>(peerVal);
    return m;
}

std::vector<KnrpMaterial> ParseKnrpMaterialsFromYaml(const YAML::Node &proseNode)
{
    std::vector<KnrpMaterial> out;

    if (!yaml::HasField(proseNode, "knrp"))
        return out;

    auto seq = yaml::GetSequence(proseNode, "knrp");
    out.reserve(seq.size());
    for (auto &n : seq)
        out.push_back(ParseOneKnrpMaterial(n));

    return out;
}

DirectCommKnrpKeystore::DirectCommKnrpKeystore(std::vector<KnrpMaterial> materials) : m_materials(std::move(materials))
{
}

size_t DirectCommKnrpKeystore::size() const
{
    return m_materials.size();
}

KnrpLookupResult DirectCommKnrpKeystore::lookup(uint32_t peerL2Id, const std::string &knrpId,
                                                const std::string &appId) const
{
    if (m_materials.empty())
        return {nullptr, KnrpLookupFailure::EMPTY_KEYSTORE};

    std::vector<const KnrpMaterial *> peerMatches;
    peerMatches.reserve(m_materials.size());

    for (auto &m : m_materials)
    {
        if (m.wildcardPeer || m.peerL2Id == peerL2Id)
            peerMatches.push_back(&m);
    }

    if (peerMatches.empty())
        return {nullptr, KnrpLookupFailure::PEER_L2_ID_NOT_FOUND};

    std::vector<const KnrpMaterial *> knrpMatches;
    knrpMatches.reserve(peerMatches.size());
    for (auto *m : peerMatches)
    {
        if (m->knrpId == knrpId)
            knrpMatches.push_back(m);
    }

    if (knrpMatches.empty())
        return {nullptr, KnrpLookupFailure::KNRP_ID_NOT_FOUND};

    const KnrpMaterial *wildcardHit = nullptr;
    for (auto *m : knrpMatches)
    {
        if (m->appId != appId)
            continue;

        if (!m->wildcardPeer)
            return {m, KnrpLookupFailure::NONE};

        if (wildcardHit == nullptr)
            wildcardHit = m;
    }

    if (wildcardHit)
        return {wildcardHit, KnrpLookupFailure::NONE};

    return {nullptr, KnrpLookupFailure::APP_ID_NOT_FOUND};
}

} // namespace nr::ue::prose
