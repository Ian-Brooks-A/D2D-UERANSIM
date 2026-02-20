#include <cassert>
#include <iostream>
#include <utility>

#include <yaml-cpp/yaml.h>

#include <ue/prose/direct_comm_keystore.hpp>

using namespace nr::ue::prose;

static void testYamlParseAndWildcard()
{
    const auto y = YAML::Load(R"(
prose:
  knrp:
    - peerL2Id: "*"
      knrpId: knrp-1
      appId: app.a
      kNrProSe: "00112233"
    - peerL2Id: 2002
      knrpId: knrp-1
      appId: app.a
      kNrProSe: "aabbccdd"
)");

    auto materials = ParseKnrpMaterialsFromYaml(y["prose"]);
    assert(materials.size() == 2);
    assert(materials[0].wildcardPeer);
    assert(materials[0].peerL2Id == 0);
    assert(materials[1].wildcardPeer == false);
    assert(materials[1].peerL2Id == 2002);
}

static void testLookupFailuresAndPriority()
{
    std::vector<KnrpMaterial> materials;

    DirectCommKnrpKeystore emptyStore{};
    auto rEmpty = emptyStore.lookup(1, "k", "a");
    assert(!rEmpty.ok());
    assert(rEmpty.failure == KnrpLookupFailure::EMPTY_KEYSTORE);

    KnrpMaterial wildcard;
    wildcard.wildcardPeer = true;
    wildcard.knrpId = "knrp-x";
    wildcard.appId = "app-x";
    wildcard.kNrProSe = OctetString::FromHex("0102");

    KnrpMaterial exact;
    exact.wildcardPeer = false;
    exact.peerL2Id = 42;
    exact.knrpId = "knrp-x";
    exact.appId = "app-x";
    exact.kNrProSe = OctetString::FromHex("9999");

    materials.push_back(std::move(wildcard));
    materials.push_back(std::move(exact));

    DirectCommKnrpKeystore store{std::move(materials)};

    auto rPeer = store.lookup(99, "other-knrp", "app-x");
    assert(!rPeer.ok());
    assert(rPeer.failure == KnrpLookupFailure::KNRP_ID_NOT_FOUND);

    auto rKnrp = store.lookup(42, "knrp-x", "other-app");
    assert(!rKnrp.ok());
    assert(rKnrp.failure == KnrpLookupFailure::APP_ID_NOT_FOUND);

    auto rOkExact = store.lookup(42, "knrp-x", "app-x");
    assert(rOkExact.ok());
    assert(rOkExact.material != nullptr);
    assert(!rOkExact.material->wildcardPeer); // exact peer wins over wildcard

    auto rOkWildcard = store.lookup(777, "knrp-x", "app-x");
    assert(rOkWildcard.ok());
    assert(rOkWildcard.material != nullptr);
    assert(rOkWildcard.material->wildcardPeer);
}

static void testPeerNotFoundCause()
{
    KnrpMaterial only;
    only.wildcardPeer = false;
    only.peerL2Id = 10;
    only.knrpId = "knrp";
    only.appId = "app";
    only.kNrProSe = OctetString::FromHex("aaaa");

    std::vector<KnrpMaterial> materials;
    materials.push_back(std::move(only));
    DirectCommKnrpKeystore store{std::move(materials)};
    auto r = store.lookup(11, "knrp", "app");
    assert(!r.ok());
    assert(r.failure == KnrpLookupFailure::PEER_L2_ID_NOT_FOUND);
}

int main()
{
    testYamlParseAndWildcard();
    testLookupFailuresAndPriority();
    testPeerNotFoundCause();
    std::cout << "direct_comm_keystore_test: PASS\n";
    return 0;
}
