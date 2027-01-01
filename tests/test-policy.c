#include "magnus_policy.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <string.h>

static magnus_client_ip_t
ip(const char *text)
{
    struct in_addr address;
    assert(inet_pton(AF_INET, text, &address) == 1);
    return magnus_client_ip_from_v4(address);
}

/* The IPv6 half of the same key lives in tests/test-ipv6-identity.c
 * (cycle2231), beside the rest of the IPv6 identity contract. */

int main(void)
{
    magnus_client_ip_t no_ip = {0};
    {
        magnus_cluster_t hc = {0};
        magnus_cluster_init(&hc, 1, 1000, MAGNUS_LB_ROUND_ROBIN);
        assert(magnus_cluster_add(&hc, "127.0.0.1", 8080, 1) == 0);
        magnus_cluster_result(&hc, 0, false, 100);
        magnus_cluster_result(&hc, 0, true, 1099);
        assert(!hc.endpoints[0].healthy && hc.endpoints[0].failures == 1);
        assert(magnus_cluster_select(&hc, 1099, NULL, no_ip) == -1);
        assert(magnus_cluster_select(&hc, 1100, NULL, no_ip) == 0);
        magnus_cluster_result(&hc, 0, true, 1100);
        assert(hc.endpoints[0].healthy && hc.endpoints[0].failures == 0);
    }
    magnus_cluster_t cluster;
    magnus_rate_limit_t rate;
    int first;
    magnus_cluster_init(&cluster, 2, 1000, MAGNUS_LB_ROUND_ROBIN);
    assert(magnus_cluster_add(&cluster, "127.0.0.1", 8001, 2) == 0);
    assert(magnus_cluster_add(&cluster, "127.0.0.1", 8002, 1) == 0);
    assert(magnus_cluster_select(&cluster, 0, NULL, no_ip) == 0);
    assert(magnus_cluster_select(&cluster, 0, NULL, no_ip) == 1);
    assert(magnus_cluster_select(&cluster, 0, NULL, no_ip) == 0);
    first = magnus_cluster_select(&cluster, 0, "session-a", no_ip);
    assert(first == magnus_cluster_select(&cluster, 0, "session-a", no_ip));
    magnus_cluster_result(&cluster, (size_t) first, false, 100);
    magnus_cluster_result(&cluster, (size_t) first, false, 100);
    assert(!cluster.endpoints[first].healthy);
    assert(magnus_cluster_select(&cluster, 200, "session-a", no_ip) != first);
    assert(magnus_cluster_select(&cluster, 1200, "session-a", no_ip) == first);
    magnus_rate_init(&rate, 2.0, 2.0, 0);
    assert(magnus_rate_allow(&rate, 0));
    assert(magnus_rate_allow(&rate, 0));
    assert(!magnus_rate_allow(&rate, 0));
    assert(magnus_rate_allow(&rate, 500));

    magnus_rate_init(&rate, 4.0, 1.0, 990);
    assert(magnus_rate_allow(&rate, 990));
    assert(!magnus_rate_allow(&rate, 1000));
    assert(!magnus_rate_allow(&rate, 1239));
    assert(magnus_rate_retry_seconds(&rate) == 1);
    assert(magnus_rate_allow(&rate, 1240));
    magnus_rate_init(&rate, 0.25, 1.0, 0);
    assert(magnus_rate_allow(&rate, 0));
    assert(!magnus_rate_allow(&rate, 999));
    assert(magnus_rate_retry_seconds(&rate) == 4);
    assert(!magnus_rate_allow(&rate, 1000));
    assert(magnus_rate_retry_seconds(&rate) == 3);
    /* RT-188: the smallest usable bucket refills in two seconds. */
    magnus_rate_init(&rate, 0.5, 1.0, 0);
    assert(magnus_rate_retry_seconds(&rate) == 0);
    assert(magnus_rate_allow(&rate, 0));
    assert(!magnus_rate_allow(&rate, 0));
    assert(magnus_rate_retry_seconds(&rate) == 2);
    assert(!magnus_rate_allow(&rate, 1000));
    assert(magnus_rate_retry_seconds(&rate) == 1);
    assert(magnus_rate_allow(&rate, 2000));
    magnus_rate_init(&rate, 1e-100, 1.0, 0);
    assert(magnus_rate_allow(&rate, 0));
    assert(magnus_rate_retry_seconds(&rate) == UINT32_MAX);

    /* Cycle0831: `now_ms` must be monotonic, and a backwards reading
     * must not refill the bucket. The refill subtraction is on uint64_t,
     * so before this cycle a now_ms *behind* updated_ms wrapped to
     * ~1.8e19 ms of "elapsed" time and granted a full burst on every
     * single call -- i.e. a wall-clock NTP step backwards switched
     * ingress rate limiting off for every client in magnus.c's shared
     * table at once. src/magnus.c now feeds this a CLOCK_MONOTONIC
     * millisecond (magnus_now_ms()), and magnus_rate_allow() floors
     * the elapsed term at 0 regardless; this asserts the floor, since
     * the clock change itself is invisible to any test on a host whose
     * clock never steps.
     *
     * Drained at t = 2 h, then the clock is stepped back one hour:
     * every call from inside that stepped-back window must stay refused
     * exactly as if no time had passed, and forward progress must
     * resume normally -- not as a one-hour catch-up credit -- once the
     * reading passes 2 h again. */
    {
        const uint64_t two_hours_ms = 2ULL * 3600ULL * 1000ULL;
        const uint64_t one_hour_ms = 3600ULL * 1000ULL;
        magnus_rate_limit_t stepped;
        int call;
        magnus_rate_init(&stepped, 1.0, 2.0, two_hours_ms);
        assert(magnus_rate_allow(&stepped, two_hours_ms));
        assert(magnus_rate_allow(&stepped, two_hours_ms));
        assert(!magnus_rate_allow(&stepped, two_hours_ms));
        for (call = 0; call < 8; call++)
            assert(!magnus_rate_allow(&stepped, two_hours_ms - one_hour_ms));
        /* and the bucket is still intact afterwards: one token per
         * second at rate 1.0, so 1000 ms past the last *forward*
         * reading grants exactly one request and no more -- the
         * stepped-back hour must not have been banked. */
        assert(magnus_rate_allow(&stepped, two_hours_ms + 1000));
        assert(!magnus_rate_allow(&stepped, two_hours_ms + 1000));
    }

    /* sticky selection: an in-range, available preferred index is returned
     * directly and does not disturb the round-robin weight ledger. */
    {
        magnus_cluster_t sticky;
        int a;
        int b;
        magnus_cluster_init(&sticky, 3, 1000, MAGNUS_LB_ROUND_ROBIN);
        assert(magnus_cluster_add(&sticky, "127.0.0.1", 9001, 1) == 0);
        assert(magnus_cluster_add(&sticky, "127.0.0.1", 9002, 1) == 0);
        assert(magnus_cluster_select_sticky(&sticky, 0, 1, no_ip) == 1);
        assert(magnus_cluster_select_sticky(&sticky, 0, 1, no_ip) == 1);
        assert(magnus_cluster_select_sticky(&sticky, 0, 0, no_ip) == 0);
        /* out of range: falls back to plain round robin instead of erroring */
        assert(magnus_cluster_select_sticky(&sticky, 0, 99, no_ip) >= 0);
        /* preferred endpoint down (3 strikes): falls back to the other one */
        magnus_cluster_result(&sticky, 1, false, 100);
        magnus_cluster_result(&sticky, 1, false, 100);
        magnus_cluster_result(&sticky, 1, false, 100);
        assert(!sticky.endpoints[1].healthy);
        a = magnus_cluster_select_sticky(&sticky, 200, 1, no_ip);
        assert(a == 0);
        /* once its cooldown passes, the preferred endpoint is honored again */
        b = magnus_cluster_select_sticky(&sticky, 2000, 1, no_ip);
        assert(b == 1);
    }

    /* MAGNUS_LB_LEAST_CONN (roadmap 2e-1): always picks the endpoint with
     * the fewest active_requests, ties broken by lowest index -- entirely
     * independent of the weighted round-robin ledger (never consulted by
     * this policy at all). */
    {
        magnus_cluster_t lc;
        magnus_cluster_init(&lc, 3, 1000, MAGNUS_LB_LEAST_CONN);
        assert(magnus_cluster_add(&lc, "127.0.0.1", 9101, 1) == 0);
        assert(magnus_cluster_add(&lc, "127.0.0.1", 9102, 1) == 0);
        assert(magnus_cluster_add(&lc, "127.0.0.1", 9103, 1) == 0);
        /* all tied at 0 -> lowest index wins */
        assert(magnus_cluster_select(&lc, 0, NULL, no_ip) == 0);
        magnus_cluster_endpoint_begin(&lc, 0);
        magnus_cluster_endpoint_begin(&lc, 0);
        magnus_cluster_endpoint_begin(&lc, 1);
        /* 0 has 2 in flight, 1 has 1, 2 has 0 -> 2 wins */
        assert(magnus_cluster_select(&lc, 0, NULL, no_ip) == 2);
        magnus_cluster_endpoint_begin(&lc, 2);
        /* now 0=2, 1=1, 2=1 -> lowest index among the tied pair (1) wins */
        assert(magnus_cluster_select(&lc, 0, NULL, no_ip) == 1);
        magnus_cluster_endpoint_end(&lc, 0);
        magnus_cluster_endpoint_end(&lc, 0);
        /* end() on an already-0 count never underflows */
        magnus_cluster_endpoint_end(&lc, 0);
        assert(lc.endpoints[0].active_requests == 0);
        /* now 0=0, 1=1, 2=1 -> 0 wins again */
        assert(magnus_cluster_select(&lc, 0, NULL, no_ip) == 0);
        /* an unhealthy endpoint is skipped regardless of its own count */
        magnus_cluster_result(&lc, 0, false, 100);
        magnus_cluster_result(&lc, 0, false, 100);
        magnus_cluster_result(&lc, 0, false, 100);
        assert(!lc.endpoints[0].healthy);
        assert(magnus_cluster_select(&lc, 200, NULL, no_ip) != 0);
        /* an explicit affinity_key still always wins over the policy */
        {
            int by_key = magnus_cluster_select(&lc, 200, "sticky-token", no_ip);
            assert(by_key == magnus_cluster_select(&lc, 200, "sticky-token",
                                                    no_ip));
        }
    }

    /* MAGNUS_LB_IP_HASH (roadmap 2e-1): the same client IP always maps to
     * the same endpoint, deterministically, with no affinity_key at all;
     * two different IPs are not guaranteed (or expected) to land on
     * different endpoints, only to each be internally consistent. */
    {
        magnus_cluster_t ih;
        magnus_client_ip_t client_a = ip("10.0.0.5");
        magnus_client_ip_t client_b = ip("10.0.0.6");
        int a1, a2, b1;
        magnus_cluster_init(&ih, 3, 1000, MAGNUS_LB_IP_HASH);
        assert(magnus_cluster_add(&ih, "127.0.0.1", 9201, 1) == 0);
        assert(magnus_cluster_add(&ih, "127.0.0.1", 9202, 1) == 0);
        assert(magnus_cluster_add(&ih, "127.0.0.1", 9203, 1) == 0);
        a1 = magnus_cluster_select(&ih, 0, NULL, client_a);
        a2 = magnus_cluster_select(&ih, 0, NULL, client_a);
        assert(a1 == a2);
        b1 = magnus_cluster_select(&ih, 0, NULL, client_b);
        assert(b1 >= 0);
        /* an affinity_key, if one is somehow also presented, still wins
         * over ip_hash -- the cookie mechanism and ip_hash are two
         * different stickiness sources, but the cookie is always the
         * more specific/explicit one. */
        assert(magnus_cluster_select(&ih, 0, "explicit-cookie", client_a)
               == magnus_cluster_select(&ih, 0, "explicit-cookie", client_a));
        /* removing client_a's own winning endpoint only remaps client_a,
         * not client_b, if client_b's own winner is a different endpoint
         * (the whole point of rendezvous over plain modulo hashing). */
        {
            int before_b = b1;
            magnus_cluster_result(&ih, (size_t) a1, false, 100);
            magnus_cluster_result(&ih, (size_t) a1, false, 100);
            magnus_cluster_result(&ih, (size_t) a1, false, 100);
            if (before_b != a1) {
                assert(magnus_cluster_select(&ih, 200, NULL, client_b)
                       == before_b);
            }
        }
    }

    /* RT-141: write-progress deadline tracker (magnus_write_budget_t). */
    {
        magnus_write_budget_t wb;
        const unsigned timeout_s = 2;
        const size_t min_rate = 8 * 1024;

        /* Uninitialized / cleared budget is never expired. */
        magnus_write_budget_clear(&wb);
        assert(!wb.active && !wb.blocked);
        assert(!magnus_write_budget_expired(&wb, 100000, timeout_s));

        /* Complete stall expires at exact timeout_s * 1000, never earlier. */
        magnus_write_budget_block(&wb, 1000, timeout_s);
        assert(wb.active && wb.blocked);
        assert(!magnus_write_budget_expired(&wb, 2999, timeout_s));
        assert(magnus_write_budget_expired(&wb, 3000, timeout_s));

        /* Backwards monotonic reading is floored defensively at 0 elapsed. */
        assert(!magnus_write_budget_expired(&wb, 500, timeout_s));

        /* Fast burst cannot bank stall time beyond timeout_s * 1000. */
        magnus_write_budget_clear(&wb);
        magnus_write_budget_progress(&wb, 1024 * 1024, 1000, timeout_s,
                                     min_rate);
        assert(wb.budget_ms == 2000);
        magnus_write_budget_block(&wb, 1000, timeout_s);
        assert(!magnus_write_budget_expired(&wb, 2999, timeout_s));
        assert(magnus_write_budget_expired(&wb, 3000, timeout_s));

        /* Slow trickle below floor (2 KiB/s = 0.25x of 8 KiB/s floor) burns
         * 750ms/s net from a 2000ms budget and expires at 2667ms. */
        magnus_write_budget_clear(&wb);
        magnus_write_budget_block(&wb, 0, timeout_s);
        magnus_write_budget_progress(&wb, 2048, 1000, timeout_s, min_rate);
        assert(wb.budget_ms == 1250);
        assert(!magnus_write_budget_expired(&wb, 2000, timeout_s));
        magnus_write_budget_progress(&wb, 2048, 2000, timeout_s, min_rate);
        assert(wb.budget_ms == 500);
        assert(!magnus_write_budget_expired(&wb, 2499, timeout_s));
        assert(magnus_write_budget_expired(&wb, 2500, timeout_s));

        /* Legitimate slow mobile rate (16 KiB/s = 2x floor) keeps budget
         * topped up indefinitely across arbitrarily long downloads. */
        magnus_write_budget_clear(&wb);
        magnus_write_budget_block(&wb, 0, timeout_s);
        for (uint64_t t = 500; t <= 20000; t += 500) {
            magnus_write_budget_progress(&wb, 8192, t, timeout_s, min_rate);
            assert(wb.budget_ms == 2000);
            assert(!magnus_write_budget_expired(&wb, t, timeout_s));
        }

        /* Unblock pauses charging during upstream waits without refilling
         * spent budget, so a trickler cannot reset credit across refills. */
        magnus_write_budget_clear(&wb);
        magnus_write_budget_block(&wb, 1000, timeout_s);
        magnus_write_budget_unblock(&wb, 2500);
        assert(!wb.blocked && wb.budget_ms == 500);
        assert(!magnus_write_budget_expired(&wb, 99999, timeout_s));
        magnus_write_budget_block(&wb, 50000, timeout_s);
        assert(!magnus_write_budget_expired(&wb, 50499, timeout_s));
        assert(magnus_write_budget_expired(&wb, 50500, timeout_s));

        /* Hot-reload tightening immediately caps effective deadline. */
        magnus_write_budget_clear(&wb);
        magnus_write_budget_block(&wb, 1000, 30);
        assert(!magnus_write_budget_expired(&wb, 4000, 30));
        assert(magnus_write_budget_expired(&wb, 4000, 2));

        /* Sub-millisecond byte remainder accumulates without losing small writes. */
        magnus_write_budget_clear(&wb);
        magnus_write_budget_block(&wb, 0, timeout_s);
        magnus_write_budget_unblock(&wb, 1000);
        assert(wb.budget_ms == 1000);
        for (int i = 0; i < 8192; i++) {
            magnus_write_budget_progress(&wb, 1, 1000, timeout_s, min_rate);
        }
        assert(wb.budget_ms == 2000);
    }

    return 0;
}
