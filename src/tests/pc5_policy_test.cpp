#include <cassert>
#include <cstdio>

#include <ue/prose/pc5_direct_comm_flow.hpp>

using namespace nr::ue::prose;

static void testHappyPathFirstIntersection()
{
    DirectCommPolicy local;
    local.intAlgList = {0x02, 0x01};
    local.encAlgList = {0x10};
    local.intRequired = true;
    local.encRequired = false;

    DirectCommPolicy remote;
    remote.intAlgList = {0x01, 0x02};
    remote.encAlgList = {0x11, 0x10};
    remote.intRequired = true;
    remote.encRequired = false;

    auto d = NegotiatePc5Policy(local, remote);
    assert(d.ok);
    assert(d.selectedIntAlg == 0x02); // prefer strongest (MIC-128) in intersection
    assert(d.selectedEncAlg == 0x10);

    printf("  happy-path first-intersection: PASS\n");
}

static void testMismatchIntegrityRequired()
{
    DirectCommPolicy local;
    local.intAlgList = {0x01};
    local.encAlgList = {0x10};
    local.intRequired = true;

    DirectCommPolicy remote;
    remote.intAlgList = {0x02};
    remote.encAlgList = {0x10};
    remote.intRequired = false;

    auto d = NegotiatePc5Policy(local, remote);
    assert(!d.ok);
    assert(d.rejectCause == DirectCommCause::DCJ_CAUSE_POLICY_MISMATCH_INT);

    printf("  mismatch integrity required -> POLICY_MISMATCH_INT: PASS\n");
}

static void testRequiredIntEnforcement()
{
    DirectCommPolicy local;
    local.intAlgList = {INT_NULL};
    local.allowNullIntegrity = true;
    local.intRequired = false;

    DirectCommPolicy remote;
    remote.intAlgList = {INT_NULL};
    remote.allowNullIntegrity = true;
    remote.intRequired = true;

    auto d = NegotiatePc5Policy(local, remote);
    assert(!d.ok);
    assert(d.rejectCause == DirectCommCause::DCJ_CAUSE_REQUIRED_INT ||
           d.rejectCause == DirectCommCause::DCJ_CAUSE_POLICY_MISMATCH_INT);

    printf("  required-int enforcement: PASS\n");
}

static void testRequiredEncEnforcement()
{
    DirectCommPolicy local;
    local.intAlgList = {0x01};
    local.encAlgList = {ENC_NULL};
    local.allowNullEncryption = true;
    local.encRequired = false;

    DirectCommPolicy remote;
    remote.intAlgList = {0x01};
    remote.encAlgList = {ENC_NULL};
    remote.allowNullEncryption = true;
    remote.encRequired = true;

    auto d = NegotiatePc5Policy(local, remote);
    assert(!d.ok);
    assert(d.rejectCause == DirectCommCause::DCJ_CAUSE_REQUIRED_ENC ||
           d.rejectCause == DirectCommCause::DCJ_CAUSE_POLICY_MISMATCH_ENC);

    printf("  required-enc enforcement: PASS\n");
}

int main()
{
    testHappyPathFirstIntersection();
    testMismatchIntegrityRequired();
    testRequiredIntEnforcement();
    testRequiredEncEnforcement();
    printf("OK\n");
    return 0;
}
