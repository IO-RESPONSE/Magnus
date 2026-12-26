#ifndef MAGNUS_IPADDR_H
#define MAGNUS_IPADDR_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* One canonical client identity for the whole engine (cycle2231 IPv6
 * audit).
 *
 * Magnus binds IPv4 listeners only (every socket() in src/magnus.c is
 * AF_INET), so for most of its life the engine could carry a client as a
 * bare `struct in_addr` everywhere. That is no longer the whole truth:
 * a trusted L4 load balancer speaking the PROXY protocol may hand this
 * server an IPv6 client over an IPv4 connection (`PROXY TCP6 ...` /
 * v2 AF_INET6), and when it does, the 4-byte field cannot hold what the
 * preamble said. Before this type existed every such connection silently
 * kept the *balancer's* own IPv4 address as its client identity, which
 * made the balancer -- normally a configured `trusted_proxies` member --
 * look like the client:
 *
 *   - its `X-Forwarded-For` / `Forwarded` was then believed, so an IPv6
 *     client could forge `client_address` outright (the IPv4 half of
 *     this was closed in 2.42.0; the IPv6 half is what this type closes);
 *   - route `source_cidr=` conditions matched the balancer's address,
 *     so an internal-only allow-list admitted every IPv6 client;
 *   - every IPv6 client shared one rate-limit bucket (the balancer's),
 *     one `ip_hash` upstream, one access-log `client_ip=` and one AUTH
 *     view `client_address`.
 *
 * So the identity is family-tagged. `v4` is meaningful only when
 * `is_ipv6` is false; for an IPv6 identity it is deliberately left as
 * 0.0.0.0, which is *not* a usable fallback (0.0.0.0 matches a
 * `0.0.0.0/0` CIDR) -- every consumer is expected to branch on
 * `is_ipv6` rather than reach for `v4`, and the compiler enforces that
 * by making this a distinct type from `struct in_addr` at every API
 * boundary that takes a client identity.
 *
 * An IPv4-mapped IPv6 address (::ffff:a.b.c.d, RFC 4291 4.2.2) is NOT
 * an IPv6 identity here: magnus_client_ip_from_v6() unmaps it to the
 * IPv4 address it denotes, because a dual-stack balancer reports a
 * genuine IPv4 client in exactly that form, and an IPv4 client must get
 * the full IPv4 semantics (trusted_proxies, source_cidr, one bucket per
 * address) no matter which socket family the balancer accepted it on.
 * The deprecated IPv4-compatible form (::a.b.c.d) is deliberately NOT
 * unmapped: RFC 4291 4.2.1 deprecated it, nothing emits it, and
 * treating `::1.2.3.4` as 1.2.3.4 would hand a second spelling to every
 * IPv4 allow-list.
 *
 * cycle0031 extends the *configured* side to match (magnus_cidr_t
 * below): `trusted_proxies` and route `source_cidr=` now take IPv6
 * prefixes, so an IPv6 identity is no longer untrusted-and-unmatchable
 * by construction -- it is judged against IPv6 prefixes exactly the way
 * an IPv4 identity is judged against IPv4 ones. `v4` is still
 * meaningless for an IPv6 identity and no consumer may reach for it. */
typedef struct {
    bool is_ipv6;
    struct in_addr v4;
    struct in6_addr v6;
} magnus_client_ip_t;

static inline magnus_client_ip_t
magnus_client_ip_from_v4(struct in_addr v4)
{
    magnus_client_ip_t ip;
    memset(&ip, 0, sizeof(ip));
    ip.v4 = v4;
    return ip;
}

/* True for ::ffff:a.b.c.d (RFC 4291 4.2.2), the one IPv6 spelling of a
 * real IPv4 address this engine normalizes away. */
static inline bool
magnus_client_ip_v6_is_v4_mapped(const struct in6_addr *v6)
{
    static const unsigned char prefix[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF
    };
    return memcmp(v6->s6_addr, prefix, sizeof(prefix)) == 0;
}

/* Builds an identity from a 16-byte address, unmapping ::ffff:a.b.c.d
 * into a plain IPv4 identity (see the type comment above). */
static inline magnus_client_ip_t
magnus_client_ip_from_v6(const struct in6_addr *v6)
{
    magnus_client_ip_t ip;
    memset(&ip, 0, sizeof(ip));
    if (magnus_client_ip_v6_is_v4_mapped(v6)) {
        memcpy(&ip.v4, v6->s6_addr + 12, 4);
        return ip;
    }
    ip.is_ipv6 = true;
    ip.v6 = *v6;
    return ip;
}

static inline bool
magnus_client_ip_equal(const magnus_client_ip_t *a, const magnus_client_ip_t *b)
{
    if (a->is_ipv6 != b->is_ipv6) return false;
    if (a->is_ipv6)
        return memcmp(&a->v6, &b->v6, sizeof(a->v6)) == 0;
    return a->v4.s_addr == b->v4.s_addr;
}

/* Formats the identity for display and export -- the access log's
 * `client_ip=`, the AUTH view's `client_address`, and the
 * FastCGI/SCGI/uwsgi `REMOTE_ADDR`. An IPv6 identity is printed in
 * inet_ntop()'s canonical compressed lower-case form with no brackets
 * and no zone index (see magnus_ipaddr.h's note on zone indices in
 * src/magnus_realip.c: a scoped address never survives parsing in the
 * first place). `capacity` wants INET6_ADDRSTRLEN; a formatting failure
 * leaves an empty string rather than a stale or partial address.
 * Requires capacity >= 1. */
static inline void
magnus_client_ip_text(const magnus_client_ip_t *ip, char *out, size_t capacity)
{
    if (out == NULL || capacity == 0) return;
    out[0] = '\0';
    if (ip->is_ipv6) {
        if (inet_ntop(AF_INET6, &ip->v6, out, (socklen_t) capacity) == NULL)
            out[0] = '\0';
        return;
    }
    if (inet_ntop(AF_INET, &ip->v4, out, (socklen_t) capacity) == NULL)
        out[0] = '\0';
}

/* A configured address range: one `trusted_proxies` entry, or one route
 * `source_cidr=` condition's prefix (cycle0031).
 *
 * This lived in magnus_config.h as an IPv4-only
 * `{struct in_addr network; unsigned prefix_length;}` pair until
 * cycle0031. It moved here, next to magnus_client_ip_t, because the two
 * are halves of one question -- "is this client inside this range?" --
 * and because a family-tagged range has to be matched by a matcher that
 * knows about family-tagged *clients*. magnus_config.h includes this
 * header, so every previous user of the name still sees it.
 *
 * Family tagging is the whole point. cycle2231 gave the engine an
 * honest IPv6 client identity but left both configuration surfaces
 * IPv4-only, which was a one-sided fix: an allow-list failed closed
 * (good) but a `source_cidr=...; action=deny` rule could not be written
 * for IPv6 at all, and an IPv6 load balancer could not be named in
 * `trusted_proxies`. Now:
 *
 *   - `is_ipv6 == false` -- `network` and `prefix_length <= 32` are the
 *     range; `network6` is zero and unused. The match is the same
 *     htonl() mask comparison as before, bit for bit, so every existing
 *     IPv4 deployment judges identically.
 *   - `is_ipv6 == true` -- `network6` and `prefix_length <= 128` are the
 *     range; `network` is zero and unused.
 *
 * A range never matches an identity of the other family -- not
 * `0.0.0.0/0` against an IPv6 client, not `::/0` against an IPv4 one.
 * There is no address in common between the two families to be found
 * (the one IPv6 spelling of an IPv4 address, ::ffff:a.b.c.d, is
 * normalized away on *both* sides: magnus_client_ip_from_v6() unmaps
 * such a client, and magnus_route_parse_cidr() rewrites such a prefix
 * into the IPv4 prefix it denotes), so "no match" is the correct answer
 * rather than a conservative one.
 *
 * Every field is meaningful, so a magnus_cidr_t must be produced by
 * magnus_route_parse_cidr() (src/magnus_route.h) or zero-initialized --
 * never filled field by field, which is how an uninitialized `is_ipv6`
 * would decide a trust question. */
typedef struct {
    bool is_ipv6;
    struct in_addr network;
    struct in6_addr network6;
    unsigned prefix_length;
} magnus_cidr_t;

/* Does `cidr` contain the IPv4 address `ip`?
 *
 * An IPv6 range answers false: see magnus_cidr_t above on why a
 * cross-family comparison has no true answer to give. The IPv4 arm is
 * the identical mask comparison magnus_realip_is_trusted() and
 * MAGNUS_ROUTE_MATCH_SOURCE_CIDR each carried a copy of before
 * cycle0031 -- `prefix_length == 0` is special-cased because
 * `0xFFFFFFFFu << 32` is undefined behaviour, not 0. */
static inline bool
magnus_cidr_contains_v4(const magnus_cidr_t *cidr, struct in_addr ip)
{
    uint32_t mask;
    if (cidr->is_ipv6) return false;
    mask = cidr->prefix_length == 0
        ? 0 : htonl(0xFFFFFFFFu << (32 - cidr->prefix_length));
    return (ip.s_addr & mask) == (cidr->network.s_addr & mask);
}

/* Does `cidr` contain the IPv6 address `ip`?
 *
 * An IPv4 range answers false (magnus_cidr_t above). The comparison is
 * done on the wire bytes -- whole leading octets with memcmp(), then at
 * most one partial octet under a high-bit mask -- so it needs no byte
 * order reasoning and handles /0 and /128 without a special case
 * (prefix_length 0 compares nothing and holds; 128 compares all 16
 * bytes). Callers pass an address that already went through
 * magnus_client_ip_from_v6(), i.e. never a v4-mapped one. */
static inline bool
magnus_cidr_contains_v6(const magnus_cidr_t *cidr, const struct in6_addr *ip)
{
    unsigned whole_bytes;
    unsigned remainder_bits;
    unsigned char mask;

    if (!cidr->is_ipv6) return false;
    whole_bytes = cidr->prefix_length / 8;
    remainder_bits = cidr->prefix_length % 8;
    if (whole_bytes > 0
        && memcmp(ip->s6_addr, cidr->network6.s6_addr, whole_bytes) != 0)
        return false;
    if (remainder_bits == 0) return true;
    mask = (unsigned char) (0xFFu << (8 - remainder_bits));
    return (unsigned char) ((ip->s6_addr[whole_bytes]
                             ^ cidr->network6.s6_addr[whole_bytes]) & mask)
        == 0;
}

/* The one question the engine actually asks: is this *client* inside
 * this configured range? Dispatches on the identity's family, which is
 * the only correct way to read a magnus_cidr_t -- a consumer that
 * reached into `.network` itself would silently compare an IPv6
 * client's zeroed `v4` against an IPv4 prefix. */
static inline bool
magnus_cidr_contains(const magnus_cidr_t *cidr, magnus_client_ip_t ip)
{
    if (ip.is_ipv6) return magnus_cidr_contains_v6(cidr, &ip.v6);
    return magnus_cidr_contains_v4(cidr, ip.v4);
}

#endif
