#include <cassert>
#include <cstdio>

#include <ue/prose/pc5_direct_comm_flow.hpp>

using namespace nr::ue::prose;

static void testSlidingWindowBasics()
{
    DirectCommAntiReplay ar{8};

    // First observation accepted.
    assert(ar.accept(11, 1001, 10));

    // New high accepted.
    assert(ar.accept(11, 1001, 12));

    // Out-of-order in-window accepted once.
    assert(ar.accept(11, 1001, 11));

    // Duplicate rejected.
    assert(!ar.accept(11, 1001, 11));

    // Too old (delta == window) rejected.
    assert(!ar.accept(11, 1001, 4));

    printf("  sliding window / duplicate / too-old: PASS\n");
}

static void testPerTxnSenderIsolation()
{
    DirectCommAntiReplay ar{8};

    assert(ar.accept(1, 1001, 5));
    assert(!ar.accept(1, 1001, 5));

    // Different sender with same txn tracked independently.
    assert(ar.accept(1, 2002, 5));

    // Different txn with same sender tracked independently.
    assert(ar.accept(2, 1001, 5));

    printf("  per (txnId,sender) isolation: PASS\n");
}

int main()
{
    testSlidingWindowBasics();
    testPerTxnSenderIsolation();
    printf("OK\n");
    return 0;
}
