#ifndef MAGNUS_IPADDR_H
#define MAGNUS_IPADDR_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* One canonical client identity for the whole engine (cycle2231 IPv6
 * audit).
 *
 * Magnus bound IPv4 listeners only (every socket() in src/magnus.c was
 * AF_INET), so for most of its life the engine could carry a client as a
 * bare `struct in_addr` everywhere. That is no longer the whole truth,
 * for two separate reasons now:
 *
 *   - a trusted L4 load balancer speaking the PROXY protocol may hand
 *     this server an IPv6 client over an IPv4 connection
 *     (`PROXY TCP6 ...` / v2 AF_INET6), and when it does, the 4-byte
 *     field cannot hold what the preamble said; and
 *   - cycle0831: the HTTP listener itself can now be bound to an IPv6
 *     address (`listen_address`, magnus_bind_addr_t below), so an IPv6
 *     client can arrive *directly* -- accept4() hands back an
 *     AF_INET6 sockaddr and there is no preamble involved at all.
 *
 * Both produce the same identity through this one type, which is the
 * point: nothing downstream of accept()/PROXY resolution has to know
 * which of the two it was. Before this type existed every such connection silently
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

/* A configured listener bind address (cycle0831: the direct IPv6
 * listener).
 *
 * Until this existed every listening socket in the engine was opened
 * `socket(AF_INET, ...)` and bound to INADDR_ANY, so an IPv6 client
 * could only ever reach Magnus through a dual-stack load balancer's
 * PROXY preamble -- the limitation docs/ARCHITECTURE.md recorded. The
 * HTTP listener now takes a bind address, and this is the parsed,
 * validated form of it.
 *
 * `is_ipv6 == false` -- `v4` is the address; `v6`/`v6only` are unused.
 * `is_ipv6 == true`  -- `v6` is the address and `v6only` is the
 *                       IPV6_V6ONLY value to set on the socket (see
 *                       below); `v4` is unused.
 *
 * The dual-stack policy is deliberately *explicit*, never inherited
 * from the host's net.ipv6.bindv6only sysctl: the same config must
 * produce the same listener on every box. magnus_bind_addr_parse()
 * takes the operator's choice and the socket setup always calls
 * setsockopt(IPV6_V6ONLY) with it, so a host that defaults either way
 * is overridden. The shipped default for a wildcard `::` is dual-stack
 * (v6only off), which makes one listener serve both families; an
 * IPv4 peer then arrives as ::ffff:a.b.c.d and
 * magnus_client_ip_from_v6() normalizes it back to the IPv4 identity it
 * denotes, so trusted_proxies/source_cidr/rate-limit/AUTH/access-log
 * all see exactly what they would have seen on the old AF_INET
 * listener. For a non-wildcard IPv6 address the flag changes no
 * routing (only the wildcard can accept the other family at all), but
 * it is still set, so the socket never presents a mapped peer on a
 * listener an operator scoped to one address.
 *
 * An IPv4-mapped bind address is normalized the same way a client
 * identity is: `::ffff:127.0.0.1` binds AF_INET 127.0.0.1, because that
 * is the address it denotes and a mapped listener would otherwise be a
 * second spelling of the IPv4 listener with different peer plumbing. */
typedef struct {
    bool is_ipv6;
    struct in_addr v4;
    struct in6_addr v6;
    bool v6only;
} magnus_bind_addr_t;

/* Parses one `listen_address` value. Accepts a bare IPv4 literal
 * ("0.0.0.0", "127.0.0.1"), a bare IPv6 literal ("::", "::1",
 * "2001:db8::1") and the bracketed IPv6 form ("[::1]") an operator is
 * most likely to paste out of a URL -- brackets select the IPv6 parse
 * only, so "[127.0.0.1]" is refused rather than quietly accepted.
 *
 * IPv4 is tried first and IPv6 second, the same order (and for the same
 * reason) magnus_route_parse_cidr() uses: inet_pton(AF_INET6) accepts
 * nothing that inet_pton(AF_INET) does, so the order only decides which
 * of the two diagnoses a malformed value, never which family a valid one
 * lands in. A zone index ("fe80::1%eth0") is refused outright -- nothing
 * in this engine carries a scope id, and silently dropping the "%eth0"
 * would bind a link-local address on whichever interface the kernel
 * picked. Returns false (leaving `*out` unspecified) on anything else,
 * including an empty string, so a bad value is a startup error rather
 * than a listener on an address nobody wrote. */
static inline bool
magnus_bind_addr_parse(const char *text, bool v6only, magnus_bind_addr_t *out)
{
    char buffer[64];
    const char *body = text;
    size_t length;
    bool bracketed = false;
    struct in6_addr parsed6;

    if (text == NULL || out == NULL || *text == '\0') return false;
    length = strlen(text);
    if (text[0] == '[') {
        if (length < 3 || text[length - 1] != ']') return false;
        body = text + 1;
        length -= 2;
        bracketed = true;
    }
    if (length == 0 || length >= sizeof(buffer)) return false;
    memcpy(buffer, body, length);
    buffer[length] = '\0';
    if (strchr(buffer, '%') != NULL) return false;

    memset(out, 0, sizeof(*out));
    if (!bracketed && inet_pton(AF_INET, buffer, &out->v4) == 1) return true;
    if (inet_pton(AF_INET6, buffer, &parsed6) != 1) return false;
    if (magnus_client_ip_v6_is_v4_mapped(&parsed6)) {
        /* ::ffff:a.b.c.d is the IPv4 address it denotes -- see the type
         * comment. Bind the IPv4 listener, not a mapped IPv6 one. */
        memset(out, 0, sizeof(*out));
        memcpy(&out->v4, parsed6.s6_addr + 12, 4);
        return true;
    }
    out->is_ipv6 = true;
    out->v6 = parsed6;
    out->v6only = v6only;
    return true;
}

/* Fills `*out` with the sockaddr to bind() and returns its length, or 0
 * if `bind` is malformed (which magnus_bind_addr_parse() cannot
 * produce). Port is in host byte order. */
static inline socklen_t
magnus_bind_addr_sockaddr(const magnus_bind_addr_t *bind, unsigned port,
                          struct sockaddr_storage *out)
{
    if (bind == NULL || out == NULL) return 0;
    memset(out, 0, sizeof(*out));
    if (bind->is_ipv6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *) out;
        v6->sin6_family = AF_INET6;
        v6->sin6_addr = bind->v6;
        v6->sin6_port = htons((uint16_t) port);
        return (socklen_t) sizeof(*v6);
    }
    {
        struct sockaddr_in *v4 = (struct sockaddr_in *) out;
        v4->sin_family = AF_INET;
        v4->sin_addr = bind->v4;
        v4->sin_port = htons((uint16_t) port);
        return (socklen_t) sizeof(*v4);
    }
}

/* Renders a bind address back for startup diagnostics. IPv6 is printed
 * bracketed, the form an operator can paste straight into a URL (and the
 * form `listen_address` itself accepts back). `capacity` wants
 * INET6_ADDRSTRLEN + 2; requires capacity >= 1. */
static inline void
magnus_bind_addr_text(const magnus_bind_addr_t *bind, char *out,
                      size_t capacity)
{
    char body[INET6_ADDRSTRLEN];
    if (out == NULL || capacity == 0) return;
    out[0] = '\0';
    body[0] = '\0';
    if (bind == NULL) return;
    if (bind->is_ipv6) {
        if (inet_ntop(AF_INET6, &bind->v6, body, sizeof(body)) == NULL)
            return;
        if (strlen(body) + 3 > capacity) return;
        out[0] = '[';
        memcpy(out + 1, body, strlen(body));
        out[strlen(body) + 1] = ']';
        out[strlen(body) + 2] = '\0';
        return;
    }
    if (inet_ntop(AF_INET, &bind->v4, body, sizeof(body)) == NULL) return;
    if (strlen(body) + 1 > capacity) return;
    memcpy(out, body, strlen(body) + 1);
}

/* The identity of a direct TCP peer accept4() just returned, from
 * whatever sockaddr family the listener produced (cycle0831).
 *
 * AF_INET6 goes through magnus_client_ip_from_v6(), so a dual-stack
 * listener's IPv4 peer (::ffff:a.b.c.d) becomes a plain IPv4 identity
 * and is judged by every IPv4 trusted_proxies/source_cidr rule exactly
 * as it was on the old AF_INET listener. Anything else -- AF_UNIX (the
 * admin/gate listeners, which pass NULL and never reach here) or a
 * truncated sockaddr -- yields the unspecified IPv4 identity 0.0.0.0,
 * matching the zeroed sin_addr those listeners carried before. */
static inline magnus_client_ip_t
magnus_client_ip_from_sockaddr(const struct sockaddr_storage *peer,
                               socklen_t length)
{
    if (peer != NULL && peer->ss_family == AF_INET
        && length >= (socklen_t) sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *) peer;
        return magnus_client_ip_from_v4(v4->sin_addr);
    }
    if (peer != NULL && peer->ss_family == AF_INET6
        && length >= (socklen_t) sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *) peer;
        return magnus_client_ip_from_v6(&v6->sin6_addr);
    }
    {
        struct in_addr unspecified;
        memset(&unspecified, 0, sizeof(unspecified));
        return magnus_client_ip_from_v4(unspecified);
    }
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
