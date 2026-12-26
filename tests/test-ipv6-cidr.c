/* cycle0031: IPv6 `source_cidr` / `trusted_proxies`, pinned at the unit
 * level.
 *
 * Why a file of its own. cycle2231 gave the engine a family-tagged
 * client identity (magnus_client_ip_t, src/magnus_ipaddr.h) and closed
 * the IPv6 half of the PROXY-protocol spoofing hole, but left both
 * *configuration* surfaces IPv4-only: magnus_route_parse_cidr() rejected
 * an IPv6 prefix outright, so `trusted_proxies` could not name an IPv6
 * balancer and `source_cidr=...; action=deny` could not be written for
 * an IPv6 source at all. That was one-sided -- an allow-list failed
 * closed, a deny-list was simply inert -- and cycle0031 closes it by
 * tagging the configured range too (magnus_cidr_t).
 *
 * tests/test-ipv6-identity.c is the sibling that owns the *identity*
 * (PROXY intake, forwarded hops, the AUTH view, the ip_hash key) and
 * tests/test-realip.c owns the IPv4 contract. This file owns exactly the
 * questions a family-tagged *range* introduces:
 *
 *   1. IPv4 invariance. Every IPv4 prefix still parses to the same bits
 *      and judges every IPv4 address identically to the pre-cycle0031
 *      mask comparison, proved against an independent reference
 *      implementation of that comparison rather than against itself.
 *   2. IPv6 parsing. Compressed/expanded/upper-case spellings of one
 *      range are one range; prefix bounds 0..128 inclusive with /129
 *      rejected; `::ffff:a.b.c.d/N` normalized to the IPv4 range it
 *      denotes; zone indices, brackets and every malformed spelling
 *      rejected as a configuration error rather than truncated into
 *      something that would then match the wrong clients.
 *   3. IPv6 matching, including every non-byte-aligned prefix length
 *      and the two neighbours either side of each boundary -- the
 *      partial-octet mask is where an off-by-one would silently widen a
 *      deny rule.
 *   4. Cross-family. No IPv4 range ever matches an IPv6 client (not
 *      `0.0.0.0/0`) and no IPv6 range ever matches an IPv4 one (not
 *      `::/0`), through `trusted_proxies` and through `source_cidr`
 *      alike.
 *   5. The two consumers end to end: a mixed-family trusted-proxy list,
 *      and a route whose `source_cidr` is an IPv6 prefix.
 *   6. A randomized differential loop over magnus_cidr_contains_v6()
 *      against a bit-at-a-time reference, because the fast path
 *      (memcmp + one masked octet) and the obvious path have to agree
 *      on all 129 prefix lengths, not just the ones spelled out above.
 */
#include "magnus_config.h"
#include "magnus_http.h"
#include "magnus_ipaddr.h"
#include "magnus_realip.h"
#include "magnus_route.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static magnus_client_ip_t
v4(const char *text)
{
    struct in_addr address;
    assert(inet_pton(AF_INET, text, &address) == 1);
    return magnus_client_ip_from_v4(address);
}

static magnus_client_ip_t
v6(const char *text)
{
    struct in6_addr address;
    assert(inet_pton(AF_INET6, text, &address) == 1);
    return magnus_client_ip_from_v6(&address);
}

static magnus_cidr_t
cidr(const char *text)
{
    magnus_cidr_t out;
    assert(magnus_route_parse_cidr(text, &out));
    return out;
}

/* The IPv4 containment test exactly as src/magnus_realip.c and
 * src/magnus_route.c each spelled it before cycle0031 unified them.
 * Kept here, independent of the implementation under test, so group 1
 * compares the new matcher against the old rule rather than against
 * itself. */
static bool
reference_v4_contains(struct in_addr network, unsigned prefix_length,
                      struct in_addr ip)
{
    uint32_t mask = prefix_length == 0
        ? 0 : htonl(0xFFFFFFFFu << (32 - prefix_length));
    return (ip.s_addr & mask) == (network.s_addr & mask);
}

/* The IPv6 containment test written the slow, obvious way: compare the
 * first `prefix_length` bits, one bit at a time, most significant
 * first. */
static bool
reference_v6_contains(const struct in6_addr *network, unsigned prefix_length,
                      const struct in6_addr *ip)
{
    for (unsigned bit = 0; bit < prefix_length; bit++) {
        unsigned byte = bit / 8;
        unsigned char selector = (unsigned char) (0x80u >> (bit % 8));
        if ((network->s6_addr[byte] & selector)
            != (ip->s6_addr[byte] & selector))
            return false;
    }
    return true;
}

/* A route carrying exactly one `source_cidr` condition, so a match is
 * unambiguously that condition's answer. */
static magnus_route_t
cidr_route(const char *spec)
{
    magnus_route_t route;
    char error[200];
    bool parsed = magnus_route_parse(spec, &route, error, sizeof(error));
    if (!parsed) {
        fprintf(stderr, "route '%s' unexpectedly rejected: %s\n", spec, error);
        abort();
    }
    return route;
}

static magnus_http_request_t
plain_request(void)
{
    magnus_http_request_t request;
    memset(&request, 0, sizeof(request));
    strcpy(request.method, "GET");
    strcpy(request.target, "/x");
    return request;
}

int
main(void)
{
    /* --- 1. IPv4 invariance ----------------------------------------
     * The whole point of family tagging is that the IPv4 half does not
     * move. Each prefix below is parsed through the new parser and then
     * judged against the pre-cycle0031 mask comparison for every probe
     * address, so a regression in either the parse (wrong network bits,
     * wrong prefix) or the match shows up as a disagreement. */
    {
        static const char *const prefixes[] = {
            "0.0.0.0/0", "10.0.0.0/8", "10.1.2.3/8", "127.0.0.1/32",
            "172.16.0.0/12", "192.168.1.0/24", "198.51.100.77/31",
            "203.0.113.0/23", "255.255.255.255/32", "9.9.9.0/24",
            "100.64.0.0/10", "192.0.2.128/25"
        };
        static const char *const probes[] = {
            "0.0.0.0", "10.0.0.1", "10.1.2.3", "10.255.255.255",
            "11.0.0.1", "127.0.0.1", "127.0.0.2", "172.16.0.1",
            "172.31.255.255", "172.32.0.0", "192.168.1.1", "192.168.2.1",
            "198.51.100.76", "198.51.100.77", "198.51.100.78",
            "203.0.113.5", "203.0.112.5", "203.0.114.5",
            "255.255.255.255", "9.9.9.9", "100.64.0.1", "100.128.0.1",
            "192.0.2.127", "192.0.2.128", "192.0.2.255"
        };
        for (size_t p = 0; p < sizeof(prefixes) / sizeof(prefixes[0]); p++) {
            magnus_cidr_t range = cidr(prefixes[p]);
            struct in_addr network;
            unsigned long prefix_length;
            char address_text[64];
            const char *slash = strchr(prefixes[p], '/');
            assert(slash != NULL);
            /* Re-derive the expected network/prefix straight from the
             * text, so the reference does not borrow the parser's
             * answer. */
            assert((size_t) (slash - prefixes[p]) < sizeof(address_text));
            memcpy(address_text, prefixes[p],
                   (size_t) (slash - prefixes[p]));
            address_text[slash - prefixes[p]] = '\0';
            assert(inet_pton(AF_INET, address_text, &network) == 1);
            prefix_length = strtoul(slash + 1, NULL, 10);

            assert(!range.is_ipv6);
            assert(range.prefix_length == prefix_length);
            assert(range.network.s_addr == network.s_addr);
            /* The unused half is zero, not stack garbage. */
            assert(memcmp(&range.network6, &in6addr_any,
                          sizeof(range.network6)) == 0);

            for (size_t q = 0; q < sizeof(probes) / sizeof(probes[0]); q++) {
                magnus_client_ip_t client = v4(probes[q]);
                bool expected = reference_v4_contains(
                    network, (unsigned) prefix_length, client.v4);
                assert(magnus_cidr_contains(&range, client) == expected);
                assert(magnus_cidr_contains_v4(&range, client.v4) == expected);
                assert(magnus_realip_is_trusted(&range, 1, client.v4)
                       == expected);
                assert(magnus_realip_is_trusted_client(&range, 1, client)
                       == expected);
            }
        }
    }

    /* --- 2. IPv6 parsing -------------------------------------------- */
    {
        magnus_cidr_t range;

        /* Spelling is not identity: compressed, fully expanded and
         * upper-case hex all name the same 16 bytes, so all three parse
         * to one range. */
        {
            magnus_cidr_t compressed = cidr("2001:db8::/32");
            magnus_cidr_t expanded =
                cidr("2001:0db8:0000:0000:0000:0000:0000:0000/32");
            magnus_cidr_t upper = cidr("2001:0DB8::/32");
            assert(compressed.is_ipv6 && compressed.prefix_length == 32);
            assert(memcmp(&compressed.network6, &expanded.network6,
                          sizeof(compressed.network6)) == 0);
            assert(memcmp(&compressed.network6, &upper.network6,
                          sizeof(compressed.network6)) == 0);
            assert(expanded.prefix_length == 32 && upper.prefix_length == 32);
            /* The unused IPv4 half stays zero. */
            assert(compressed.network.s_addr == 0);
        }

        /* Prefix-length boundaries: 0 and 128 are valid, 129 is not,
         * and neither is anything above it. */
        range = cidr("::/0");
        assert(range.is_ipv6 && range.prefix_length == 0);
        range = cidr("2001:db8::1/128");
        assert(range.is_ipv6 && range.prefix_length == 128);
        assert(!magnus_route_parse_cidr("2001:db8::/129", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/255", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/4294967296", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/18446744073709551616",
                                        &range));
        /* ...and the IPv4 bound is unchanged at 32, not widened to 128
         * by the shared grammar. */
        assert(!magnus_route_parse_cidr("10.0.0.0/33", &range));
        assert(!magnus_route_parse_cidr("10.0.0.0/128", &range));
        assert(magnus_route_parse_cidr("10.0.0.0/32", &range));

        /* The prefix grammar itself is shared and still strict: no
         * sign, no whitespace, no 0x, nothing trailing, nothing
         * missing. */
        assert(!magnus_route_parse_cidr("2001:db8::/+32", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/-0", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/-18446744073709551608",
                                        &range));
        assert(!magnus_route_parse_cidr("2001:db8::/ 32", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/0x20", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/32x", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/32 ", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/00", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/032", &range));
        assert(!magnus_route_parse_cidr("10.0.0.0/08", &range));
        assert(!magnus_route_parse_cidr("0.0.0.0/00", &range));
        assert(!magnus_route_parse_cidr("::ffff:10.0.0.0/096", &range));
        assert(!magnus_route_parse_cidr("2001:db8::/", &range));
        assert(!magnus_route_parse_cidr("2001:db8::", &range));
        assert(!magnus_route_parse_cidr("/32", &range));
        assert(!magnus_route_parse_cidr("", &range));
        assert(!magnus_route_parse_cidr("/", &range));

        /* A zone index is refused rather than stripped: a scope names a
         * local interface, not a range a remote client can be judged
         * against, and `fe80::1%eth0/64` silently becoming `fe80::1/64`
         * would be a different (and much wider) rule than the operator
         * wrote. */
        assert(!magnus_route_parse_cidr("fe80::1%eth0/128", &range));
        assert(!magnus_route_parse_cidr("fe80::1%25eth0/128", &range));
        assert(!magnus_route_parse_cidr("fe80::%1/64", &range));

        /* Malformed spellings are configuration errors, never a
         * truncated prefix. Every one of these would be a trust or deny
         * decision if it parsed to "whatever the leading bytes looked
         * like". */
        assert(!magnus_route_parse_cidr("[2001:db8::]/32", &range));
        assert(!magnus_route_parse_cidr("[2001:db8::]:443/32", &range));
        assert(!magnus_route_parse_cidr("2001:db8:::/32", &range));
        assert(!magnus_route_parse_cidr("2001:db8::zz/32", &range));
        assert(!magnus_route_parse_cidr("2001:db8::1::2/32", &range));
        assert(!magnus_route_parse_cidr("2001:db8::1 /64", &range));
        assert(!magnus_route_parse_cidr(" 2001:db8::1/64", &range));
        assert(!magnus_route_parse_cidr("2001:db8::10000/64", &range));
        assert(!magnus_route_parse_cidr("::1/32/64", &range));
        assert(!magnus_route_parse_cidr(":/0", &range));
        /* An address half at or past the 64-byte buffer is rejected on
         * length, not silently cut to fit. */
        {
            char overlong[96];
            memset(overlong, '0', sizeof(overlong));
            memcpy(overlong, "2001:db8::", 10);
            overlong[70] = '/';
            overlong[71] = '6';
            overlong[72] = '4';
            overlong[73] = '\0';
            assert(!magnus_route_parse_cidr(overlong, &range));
        }

        /* ::ffff:a.b.c.d/N normalizes to the IPv4 range it denotes --
         * the same unmapping magnus_client_ip_from_v6() applies to a
         * mapped *client*, so both sides of the comparison agree. */
        range = cidr("::ffff:10.0.0.0/104");
        assert(!range.is_ipv6 && range.prefix_length == 8);
        assert(range.network.s_addr == v4("10.0.0.0").v4.s_addr);
        range = cidr("::ffff:127.0.0.1/128");
        assert(!range.is_ipv6 && range.prefix_length == 32);
        assert(range.network.s_addr == v4("127.0.0.1").v4.s_addr);
        range = cidr("::ffff:0.0.0.0/96");
        assert(!range.is_ipv6 && range.prefix_length == 0);
        /* The dotted tail is not required -- ::ffff:0a00:0000 is the
         * same address -- and normalizes identically. */
        range = cidr("::ffff:0a00:0000/104");
        assert(!range.is_ipv6 && range.prefix_length == 8);
        assert(range.network.s_addr == v4("10.0.0.0").v4.s_addr);
        /* Shorter than /96 straddles the mapped boundary and has no
         * single-family meaning, so it is rejected rather than
         * guessed. */
        assert(!magnus_route_parse_cidr("::ffff:0:0/95", &range));
        assert(!magnus_route_parse_cidr("::ffff:10.0.0.0/64", &range));
        assert(!magnus_route_parse_cidr("::ffff:10.0.0.0/0", &range));
        /* The deprecated IPv4-compatible form (::a.b.c.d, RFC 4291
         * 4.2.1) is NOT unmapped -- matching magnus_client_ip_from_v6()
         * exactly, so no IPv4 allow-list gains a second spelling. It
         * stays an ordinary IPv6 range. */
        range = cidr("::10.0.0.0/104");
        assert(range.is_ipv6 && range.prefix_length == 104);
        assert(!magnus_cidr_contains(&range, v4("10.0.0.1")));
    }

    /* --- 3. IPv6 matching, every prefix boundary --------------------
     * The partial-octet mask is the part that can silently widen a deny
     * rule, so each boundary is checked with the address just inside
     * and just outside it. */
    {
        struct {
            const char *prefix;
            const char *inside;
            const char *outside;
        } cases[] = {
            /* /0 has no outside at all. */
            { "::/0", "2001:db8::1", NULL },
            { "::/0", "::", NULL },
            /* Single-bit boundary: 2000::/3 is the global unicast
             * block; 1fff:: differs in the third bit. */
            { "2000::/3", "2001:db8::1", "1fff::1" },
            { "2000::/3", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
              "4000::" },
            { "fe80::/10", "fe80::1", "fec0::1" },
            { "fe80::/10", "febf:ffff:ffff:ffff::1", "fe7f::1" },
            /* Byte-aligned. */
            { "2001:db8::/32", "2001:db8:ffff::1", "2001:db9::1" },
            { "2001:db8::/32", "2001:db8::", "2001:db7:ffff::1" },
            /* The /64 the rate limiter also keys on. */
            { "2001:db8:1:2::/64", "2001:db8:1:2:ffff:ffff:ffff:ffff",
              "2001:db8:1:3::1" },
            /* One bit past a byte boundary, in both directions. */
            { "2001:db8::/33", "2001:db8:7fff::1", "2001:db8:8000::1" },
            { "2001:db8:8000::/33", "2001:db8:ffff::1", "2001:db8:7fff::1" },
            { "2001:db8::/63", "2001:db8:0:1:ffff::1", "2001:db8:0:2::1" },
            { "2001:db8:0:0:0:0:0:0/65", "2001:db8::7fff:ffff:ffff:ffff",
              "2001:db8::8000:0:0:0" },
            /* The extremes. */
            { "2001:db8::1/127", "2001:db8::", "2001:db8::2" },
            { "2001:db8::1/127", "2001:db8::1", "2001:db8::3" },
            { "2001:db8::1/128", "2001:db8::1", "2001:db8::2" },
            { "2001:db8::1/128", "2001:db8::1", "2001:db8::" },
            { "::1/128", "::1", "::2" },
            { "::1/128", "::1", "::" },
            { "::/128", "::", "::1" }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            magnus_cidr_t range = cidr(cases[i].prefix);
            magnus_client_ip_t inside = v6(cases[i].inside);
            assert(range.is_ipv6);
            assert(inside.is_ipv6);
            assert(magnus_cidr_contains(&range, inside));
            assert(magnus_cidr_contains_v6(&range, &inside.v6));
            assert(reference_v6_contains(&range.network6, range.prefix_length,
                                         &inside.v6));
            if (cases[i].outside != NULL) {
                magnus_client_ip_t outside = v6(cases[i].outside);
                assert(outside.is_ipv6);
                assert(!magnus_cidr_contains(&range, outside));
                assert(!magnus_cidr_contains_v6(&range, &outside.v6));
                assert(!reference_v6_contains(&range.network6,
                                              range.prefix_length,
                                              &outside.v6));
            }
        }

        /* Host bits below the prefix are ignored rather than rejected,
         * exactly as they always have been for IPv4 (`10.1.2.3/8` is
         * `10.0.0.0/8`), so an operator writing an address instead of a
         * network gets the range they meant. */
        {
            magnus_cidr_t sloppy = cidr("2001:db8::1234/32");
            magnus_cidr_t exact = cidr("2001:db8::/32");
            magnus_client_ip_t probe = v6("2001:db8:aaaa::1");
            assert(magnus_cidr_contains(&sloppy, probe)
                   == magnus_cidr_contains(&exact, probe));
            assert(magnus_cidr_contains(&sloppy, probe));
        }
    }

    /* --- 4. Cross-family: never matches ----------------------------- */
    {
        magnus_cidr_t all_v4 = cidr("0.0.0.0/0");
        magnus_cidr_t all_v6 = cidr("::/0");
        magnus_client_ip_t client_v4 = v4("198.51.100.77");
        magnus_client_ip_t client_v6 = v6("2001:db8::1");
        magnus_client_ip_t loopback_v6 = v6("::1");
        magnus_client_ip_t unspecified_v6 = v6("::");

        assert(magnus_cidr_contains(&all_v4, client_v4));
        assert(!magnus_cidr_contains(&all_v4, client_v6));
        assert(!magnus_cidr_contains(&all_v4, loopback_v6));
        assert(!magnus_cidr_contains(&all_v4, unspecified_v6));
        assert(magnus_cidr_contains(&all_v6, client_v6));
        assert(magnus_cidr_contains(&all_v6, loopback_v6));
        assert(magnus_cidr_contains(&all_v6, unspecified_v6));
        assert(!magnus_cidr_contains(&all_v6, client_v4));
        assert(!magnus_cidr_contains(&all_v6, v4("0.0.0.0")));

        /* The typed accessors refuse the wrong family outright, which is
         * what keeps a consumer from reaching past the tag. */
        assert(!magnus_cidr_contains_v4(&all_v6, client_v4.v4));
        assert(!magnus_cidr_contains_v6(&all_v4, &client_v6.v6));

        /* An IPv6 *client* is never trusted by an IPv4 list, and an
         * IPv4 client is never trusted by an IPv6 one -- the
         * trusted-proxy surface asks the same question. */
        assert(!magnus_realip_is_trusted_client(&all_v4, 1, client_v6));
        assert(!magnus_realip_is_trusted_client(&all_v6, 1, client_v4));
        /* magnus_realip_is_trusted() is the IPv4-only entry point (the
         * accept-time peer and the forwarded-hop walk), so an IPv6
         * entry can never satisfy it. */
        assert(!magnus_realip_is_trusted(&all_v6, 1, client_v4.v4));
        assert(!magnus_realip_is_trusted(&all_v6, 1, v4("0.0.0.0").v4));

        /* A mapped client is the IPv4 client it denotes, so it is
         * judged by IPv4 ranges on both sides of the normalization. */
        {
            magnus_cidr_t ten = cidr("10.0.0.0/8");
            magnus_cidr_t mapped_ten = cidr("::ffff:10.0.0.0/104");
            magnus_client_ip_t mapped_client = v6("::ffff:10.1.2.3");
            assert(!mapped_client.is_ipv6);
            assert(magnus_cidr_contains(&ten, mapped_client));
            assert(magnus_cidr_contains(&mapped_ten, mapped_client));
            assert(magnus_cidr_contains(&mapped_ten, v4("10.1.2.3")));
            assert(!magnus_cidr_contains(&mapped_ten, v6("2001:db8::1")));
        }
    }

    /* --- 5. The two consumers --------------------------------------- */
    {
        /* A mixed-family trusted-proxy list: each entry answers for its
         * own family only, and the list as a whole is the union. */
        magnus_cidr_t trusted[3];
        assert(magnus_route_parse_cidr("127.0.0.1/32", &trusted[0]));
        assert(magnus_route_parse_cidr("2001:db8:ffff::/48", &trusted[1]));
        assert(magnus_route_parse_cidr("::ffff:10.0.0.0/104", &trusted[2]));

        assert(magnus_realip_is_trusted_client(trusted, 3, v4("127.0.0.1")));
        assert(magnus_realip_is_trusted_client(trusted, 3,
                                               v6("2001:db8:ffff::9")));
        /* The IPv6 balancer cycle2231 could not name is now nameable --
         * and an IPv6 client outside the prefix still is not trusted,
         * which is the half that matters. */
        assert(!magnus_realip_is_trusted_client(trusted, 3,
                                                v6("2001:db8:fffe::9")));
        assert(!magnus_realip_is_trusted_client(trusted, 3, v6("2001:db8::1")));
        /* The mapped entry normalized to 10.0.0.0/8 at parse time, so
         * it trusts the plain IPv4 client it denotes. */
        assert(magnus_realip_is_trusted_client(trusted, 3, v4("10.9.9.9")));
        assert(magnus_realip_is_trusted_client(trusted, 3,
                                               v6("::ffff:10.9.9.9")));
        assert(!magnus_realip_is_trusted_client(trusted, 3,
                                                v4("198.51.100.77")));
        assert(!magnus_realip_is_trusted_client(NULL, 0, v6("2001:db8::1")));
        assert(!magnus_realip_is_trusted_client(trusted, 0, v6("2001:db8::1")));
        /* The IPv4-only entry point sees only the IPv4 entries. */
        assert(magnus_realip_is_trusted(trusted, 3, v4("127.0.0.1").v4));
        assert(magnus_realip_is_trusted(trusted, 3, v4("10.9.9.9").v4));
        assert(!magnus_realip_is_trusted(trusted, 3, v4("198.51.100.77").v4));

        /* Full 16-slot mixed-family trusted_proxies capacity. */
        {
            static const char *const mixed16[MAGNUS_CONFIG_MAX_TRUSTED_PROXIES] = {
                "127.0.0.1/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                "100.64.0.0/10", "192.0.2.0/24", "::ffff:198.51.100.0/120",
                "::ffff:203.0.113.0/120",
                "2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:3::/48",
                "2001:db8:4::/48", "2001:db8:5::/48", "2001:db8:6::/48",
                "2001:db8:7::/48", "2001:db8:f::/48"
            };
            magnus_cidr_t full_list[MAGNUS_CONFIG_MAX_TRUSTED_PROXIES];
            for (size_t i = 0; i < MAGNUS_CONFIG_MAX_TRUSTED_PROXIES; i++)
                assert(magnus_route_parse_cidr(mixed16[i], &full_list[i]));
            assert(magnus_realip_is_trusted_client(full_list, 16, v4("127.0.0.1")));
            assert(magnus_realip_is_trusted_client(full_list, 16, v4("198.51.100.9")));
            assert(magnus_realip_is_trusted_client(full_list, 16, v6("2001:db8:1::1")));
            assert(magnus_realip_is_trusted_client(full_list, 16, v6("2001:db8:f::ffff")));
            assert(!magnus_realip_is_trusted_client(full_list, 16, v6("2001:db8:e::1")));
            assert(!magnus_realip_is_trusted_client(full_list, 16, v4("8.8.8.8")));
        }
    }
    {
        /* Route `source_cidr`: the deny rule cycle2231 could not
         * express. It fires for an IPv6 client inside the prefix, does
         * not fire outside it, and does not reach across families in
         * either direction. */
        magnus_http_request_t request = plain_request();
        magnus_route_t deny_v6 =
            cidr_route("source_cidr=2001:db8::/32; action=deny");
        magnus_route_t deny_v4 =
            cidr_route("source_cidr=127.0.0.0/8; action=deny");
        magnus_route_t deny_all_v6 =
            cidr_route("source_cidr=::/0; action=deny");
        magnus_route_t deny_host =
            cidr_route("source_cidr=2001:db8::1/128; action=deny");

        assert(deny_v6.conditions[0].kind == MAGNUS_ROUTE_MATCH_SOURCE_CIDR);
        assert(deny_v6.conditions[0].cidr.is_ipv6);
        assert(deny_v6.conditions[0].cidr.prefix_length == 32);

        assert(magnus_route_matches(&deny_v6, &request, v6("2001:db8::1")));
        assert(magnus_route_matches(&deny_v6, &request,
                                    v6("2001:db8:ffff::ffff")));
        assert(!magnus_route_matches(&deny_v6, &request, v6("2001:db9::1")));
        assert(!magnus_route_matches(&deny_v6, &request, v4("127.0.0.1")));
        assert(!magnus_route_matches(&deny_v6, &request, v4("0.0.0.0")));

        assert(magnus_route_matches(&deny_v4, &request, v4("127.0.0.9")));
        assert(!magnus_route_matches(&deny_v4, &request, v6("2001:db8::1")));

        assert(magnus_route_matches(&deny_all_v6, &request, v6("::1")));
        assert(!magnus_route_matches(&deny_all_v6, &request, v4("127.0.0.1")));

        assert(magnus_route_matches(&deny_host, &request, v6("2001:db8::1")));
        assert(!magnus_route_matches(&deny_host, &request, v6("2001:db8::2")));

        /* Combined with another condition, the AND still holds. */
        {
            magnus_route_t scoped = cidr_route(
                "path_prefix=/internal; source_cidr=2001:db8::/32;"
                " action=deny");
            magnus_http_request_t internal = plain_request();
            strcpy(internal.target, "/internal/x");
            assert(magnus_route_matches(&scoped, &internal,
                                        v6("2001:db8::1")));
            assert(!magnus_route_matches(&scoped, &request,
                                         v6("2001:db8::1")));
            assert(!magnus_route_matches(&scoped, &internal,
                                         v6("2001:db9::1")));
        }

        /* A malformed IPv6 prefix is a route parse error naming the
         * offending key, not a route with a quietly-truncated
         * condition. */
        {
            magnus_route_t route;
            char error[200];
            static const char *const bad[] = {
                "source_cidr=2001:db8::/129; action=deny",
                "source_cidr=2001:db8:::/32; action=deny",
                "source_cidr=[2001:db8::]/32; action=deny",
                "source_cidr=fe80::1%eth0/64; action=deny",
                "source_cidr=::ffff:10.0.0.0/95; action=deny",
                "source_cidr=2001:db8::/+32; action=deny",
                "source_cidr=2001:db8::; action=deny"
            };
            for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
                assert(!magnus_route_parse(bad[i], &route, error,
                                           sizeof(error)));
                assert(strstr(error, "source_cidr") != NULL);
            }
        }
    }

    /* --- 6. 2.45 cross red-team: residual CIDR prefix & address variants --- */
    {
        static const char *const bad_residual[] = {
            "2001:db8::/000",
            "2001:db8::/01",
            "2001:db8::/064",
            "2001:db8::/0128",
            "::/00",
            "0.0.0.0/00",
            "10.0.0.0/000",
            "10.0.0.0/01",
            "10.0.0.0/032",
            "10.0.0.0/4294967296",
            "2001:db8::/4294967296",
            "2001:db8::/18446744073709551616",
            "10.0.0.0/+0",
            "10.0.0.0/-0",
            "2001:db8::/+0",
            "2001:db8::/-0",
            "10.0.0.0/ 0",
            "10.0.0.0/\t0",
            "10.0.0.0/0\t",
            "10.0.0.0/0x0",
            "2001:db8::/0X20",
            "10.0.0.0/8/8",
            "010.0.0.0/8",
            "127.0.0.01/32",
            "10.1/16",
            "127.1/8",
            "2130706433/32",
            "0x7f.0.0.1/32",
            "127.0.0.1./32",
            "::ffff:010.0.0.0/104",
            "::ffff:127.0.0.1/0",
            "fe80::1%1/128",
            NULL
        };
        magnus_cidr_t parsed;
        for (size_t i = 0; bad_residual[i] != NULL; i++) {
            assert(!magnus_route_parse_cidr(bad_residual[i], &parsed));
        }
        /* Positive controls: canonical /0, /32, /96, /128, full-form mapped. */
        assert(magnus_route_parse_cidr("0.0.0.0/0", &parsed)
               && !parsed.is_ipv6 && parsed.prefix_length == 0);
        assert(magnus_route_parse_cidr("::/0", &parsed)
               && parsed.is_ipv6 && parsed.prefix_length == 0);
        assert(magnus_route_parse_cidr(
                   "0000:0000:0000:0000:0000:ffff:127.0.0.1/128", &parsed)
               && !parsed.is_ipv6 && parsed.prefix_length == 32);
    }

    /* --- 7. Randomized differential over all 129 prefix lengths ----- */
    {
        unsigned seed = 0x5eed0031u;
        unsigned long iterations = 200000;
        for (unsigned long i = 0; i < iterations; i++) {
            magnus_cidr_t range;
            struct in6_addr probe;
            unsigned prefix_length;
            bool expected;

            memset(&range, 0, sizeof(range));
            range.is_ipv6 = true;
            for (size_t b = 0; b < 16; b++) {
                seed = seed * 1103515245u + 12345u;
                range.network6.s6_addr[b] = (unsigned char) (seed >> 16);
                seed = seed * 1103515245u + 12345u;
                probe.s6_addr[b] = (unsigned char) (seed >> 16);
            }
            /* Half the iterations probe an address that shares a random
             * number of leading bits with the network, so the boundary
             * is actually exercised instead of almost always
             * disagreeing in the first octet. */
            seed = seed * 1103515245u + 12345u;
            if ((seed >> 16) & 1u) {
                unsigned shared = (unsigned) ((seed >> 17) % 129u);
                for (unsigned bit = 0; bit < shared; bit++) {
                    unsigned byte = bit / 8;
                    unsigned char selector =
                        (unsigned char) (0x80u >> (bit % 8));
                    probe.s6_addr[byte] = (unsigned char)
                        ((probe.s6_addr[byte] & (unsigned char) ~selector)
                         | (range.network6.s6_addr[byte] & selector));
                }
            }
            seed = seed * 1103515245u + 12345u;
            prefix_length = (unsigned) ((seed >> 16) % 129u);
            range.prefix_length = prefix_length;

            expected = reference_v6_contains(&range.network6, prefix_length,
                                             &probe);
            assert(magnus_cidr_contains_v6(&range, &probe) == expected);
            /* The dispatching entry point agrees, for every probe that
             * is a genuine IPv6 identity (a randomly-generated mapped
             * address would be unmapped to IPv4 and is skipped here --
             * group 4 covers that case deliberately). */
            if (!magnus_client_ip_v6_is_v4_mapped(&probe))
                assert(magnus_cidr_contains(&range,
                                            magnus_client_ip_from_v6(&probe))
                       == expected);
            /* ...and the same range never matches any IPv4 address. */
            assert(!magnus_cidr_contains_v4(&range, v4("10.1.2.3").v4));
        }
        printf("test-ipv6-cidr: %lu randomized prefix comparisons agree with "
               "the bit-at-a-time reference\n", iterations);
    }

    printf("test-ipv6-cidr: ok\n");
    return 0;
}
