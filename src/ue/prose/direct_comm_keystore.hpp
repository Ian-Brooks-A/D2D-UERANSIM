#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <ue/types.hpp>

namespace YAML
{
class Node;
}

namespace nr::ue::prose
{

using KnrpMaterial = UeProseKnrpMaterial;

std::vector<KnrpMaterial> ParseKnrpMaterialsFromYaml(const YAML::Node &proseNode);

enum class KnrpLookupFailure : uint8_t
{
    NONE = 0,
    EMPTY_KEYSTORE,
    PEER_L2_ID_NOT_FOUND,
    KNRP_ID_NOT_FOUND,
    APP_ID_NOT_FOUND,
};

struct KnrpLookupResult
{
    const KnrpMaterial *material{nullptr};
    KnrpLookupFailure failure{KnrpLookupFailure::NONE};

    [[nodiscard]] bool ok() const { return material != nullptr; }
};

class DirectCommKnrpKeystore
{
  public:
    DirectCommKnrpKeystore() = default;
    explicit DirectCommKnrpKeystore(std::vector<KnrpMaterial> materials);

    [[nodiscard]] size_t size() const;
    [[nodiscard]] KnrpLookupResult lookup(uint32_t peerL2Id, const std::string &knrpId, const std::string &appId) const;

  private:
    std::vector<KnrpMaterial> m_materials;
};

} // namespace nr::ue::prose
