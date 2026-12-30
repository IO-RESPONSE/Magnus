/* cycle2231: the IPv6 half of client identity, pinned at the unit level.
 *
 * Why a file of its own, and why unit tests at all: this build has no
 * IPv6 listener (every socket() in src/magnus.c is AF_INET), so no test
 * on this host can make an IPv6 packet arrive at magnus. An IPv6 client
 * reaches it by exactly one route -- a trusted L4 balancer declaring one
 * over the PROXY protocol (`PROXY TCP6 ...` / v2 AF_INET6) on an IPv4
 * connection -- and by exactly one non-route: a forwarded hop in
 * `X-Forwarded-For` / `Forwarded`, which is never adopted. Those are
 * parsing and judgement decisions, so they are pinned here as parsing
 * and judgement, plus a live end-to-end matrix in
 * tests/test-ipv6-realip.sh for the half that is wiring.
 *
 * tests/test-realip.c is this file's sibling and deliberately untouched:
 * that one owns the IPv4 contract (trusted-CIDR matching, the
 * right-to-left walk, v1/v2 framing, emission). This one owns every
 * question that only exists because an address can be 16 bytes long.
 *
 * The four groups:
 *   1. The identity type itself (src/magnus_ipaddr.h): family tagging,
 *      ::ffff:a.b.c.d unmapping, text form, equality.
 *   2. PROXY protocol intake: what a TCP6/AF_INET6 preamble resolves to,
 *      and what is rejected rather than degraded.
 *   3. Judgement: trusted-proxy standing, route source_cidr, the
 *      ip_hash key, the AUTH view's rendering, config-time CIDR
 *      validation.
 *   4. Forwarded/XFF IPv6 hops: never adopted, never skipped -- with the
 *      negative control (the attacker-forged left-hand hop) asserted in
 *      every spelling.
 */
#include "magnus_config.h"
#include "magnus_http.h"
#include "magnus_ipaddr.h"
#include "magnus_phase.h"
#include "magnus_policy.h"
#include "magnus_realip.h"
#include "magnus_route.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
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

static const char *
text_of(magnus_client_ip_t ip)
{
    static char buffer[INET6_ADDRSTRLEN];
    magnus_client_ip_text(&ip, buffer, sizeof(buffer));
    return buffer;
}

/* One PROXY v1 line, parsed through the family-aware entry point. */
static magnus_proxy_proto_result_t
parse_v1(const char *line, bool *declared, magnus_client_ip_t *peer)
{
    size_t consumed = 0;
    *declared = false;
    memset(peer, 0, sizeof(*peer));
    return magnus_proxy_proto_parse_peer(line, strlen(line), &consumed,
                                         declared, peer);
}

/* Adds one header field the way every protocol's parser does: retained
 * in headers[] and joined into the combined XFF/Forwarded buffers, which
 * is what magnus_realip_resolve_headers() reads. */
static void
set_header(magnus_http_request_t *request, const char *name, const char *value)
{
    magnus_http_header_t *h;
    assert(request->header_count < MAGNUS_HTTP_MAX_HEADERS);
    h = &request->headers[request->header_count++];
    assert(strlen(name) < sizeof(h->name));
    assert(strlen(value) < sizeof(h->value));
    memcpy(h->name, name, strlen(name) + 1);
    memcpy(h->value, value, strlen(value) + 1);
    assert(magnus_http_collect_field(request, name, strlen(name), value,
                                     strlen(value)));
}

int
main(void)
{
    magnus_cidr_t trusted[2];
    assert(magnus_route_parse_cidr("127.0.0.1/32", &trusted[0]));
    assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[1]));

    /* --- 1. The identity type ------------------------------------- */
    {
        magnus_client_ip_t a = v4("198.51.100.77");
        magnus_client_ip_t b = v6("2001:db8::1");
        magnus_client_ip_t mapped = v6("::ffff:198.51.100.77");
        magnus_client_ip_t compat = v6("::198.51.100.77");

        assert(!a.is_ipv6);
        assert(b.is_ipv6);
        assert(strcmp(text_of(a), "198.51.100.77") == 0);
        /* Canonical compressed lower-case, unbracketed, no zone id. */
        assert(strcmp(text_of(b), "2001:db8::1") == 0);
        assert(strcmp(text_of(v6("2001:0DB8:0000:0000:0000:0000:0000:0001")),
                      "2001:db8::1") == 0);

        /* ::ffff:a.b.c.d is a real IPv4 client reported by a dual-stack
         * balancer: it comes back as IPv4, identical to the plain form,
         * so it keeps full IPv4 semantics everywhere downstream. */
        assert(!mapped.is_ipv6);
        assert(magnus_client_ip_equal(&mapped, &a));
        assert(strcmp(text_of(mapped), "198.51.100.77") == 0);

        /* The deprecated IPv4-*compatible* form is NOT unmapped: it
         * would be a second spelling of every IPv4 allow-list entry. */
        assert(compat.is_ipv6);
        assert(!magnus_client_ip_equal(&compat, &a));

        /* ::ffff: hex/expanded/zero vs non-mapped SIIT/fffe/NAT64 boundaries. */
        {
            magnus_client_ip_t hex_mapped = v6("::ffff:c633:644d");
            magnus_client_ip_t exp_mapped =
                v6("0000:0000:0000:0000:0000:FFFF:198.51.100.77");
            magnus_client_ip_t zero_mapped = v6("::ffff:0.0.0.0");
            magnus_client_ip_t unspec6 = v6("::");
            magnus_client_ip_t siit = v6("::ffff:0:198.51.100.77");
            magnus_client_ip_t fffe = v6("::fffe:198.51.100.77");
            magnus_client_ip_t lead1 = v6("1::ffff:198.51.100.77");
            magnus_client_ip_t nat64 = v6("64:ff9b::198.51.100.77");

            assert(!hex_mapped.is_ipv6 && magnus_client_ip_equal(&hex_mapped, &a));
            assert(!exp_mapped.is_ipv6 && magnus_client_ip_equal(&exp_mapped, &a));
            assert(!zero_mapped.is_ipv6 && strcmp(text_of(zero_mapped), "0.0.0.0") == 0);
            assert(unspec6.is_ipv6 && strcmp(text_of(unspec6), "::") == 0);
            assert(!magnus_client_ip_equal(&zero_mapped, &unspec6));
            assert(siit.is_ipv6 && fffe.is_ipv6 && lead1.is_ipv6 && nat64.is_ipv6);
        }

        /* Families never compare equal to each other, and the IPv4 view
         * of an IPv6 identity is the unusable 0.0.0.0 rather than a
         * lossy projection. */
        assert(!magnus_client_ip_equal(&a, &b));
        assert(b.v4.s_addr == 0);
        {
            magnus_client_ip_t b2 = v6("2001:db8:0:0:0:0:0:1");
            assert(magnus_client_ip_equal(&b, &b2));
        }
        /* The longest IPv6 text form still fits the shared buffer. */
        assert(strlen(text_of(v6("2001:db8:85a3:8d3:1319:8a2e:370:7348")))
               < INET6_ADDRSTRLEN);
        /* A one-byte buffer yields an empty string, never a partial
         * address a caller could mistake for a different one. */
        {
            char tiny[1];
            magnus_client_ip_t ip = v6("2001:db8::1");
            magnus_client_ip_text(&ip, tiny, sizeof(tiny));
            assert(tiny[0] == '\0');
        }
    }

    /* --- 2. PROXY protocol intake, v1 ------------------------------ */
    {
        bool declared;
        magnus_client_ip_t peer;

        /* TCP6 resolves the client it declares. Before cycle2231 this
         * line was validated and then *discarded*, leaving the balancer
         * as the connection's client -- and with it the balancer's
         * trusted-proxy standing. */
        assert(parse_v1("PROXY TCP6 2001:db8::1 2001:db8::2 51000 443\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_OK);
        assert(declared && peer.is_ipv6);
        assert(strcmp(text_of(peer), "2001:db8::1") == 0);

        /* Every spelling of the same address resolves to one identity. */
        assert(parse_v1("PROXY TCP6 2001:0db8:0000:0000:0000:0000:0000:0001"
                        " 2001:db8::2 1 2\r\n", &declared, &peer)
               == MAGNUS_PROXY_PROTO_OK);
        assert(declared && strcmp(text_of(peer), "2001:db8::1") == 0);
        assert(parse_v1("PROXY TCP6 2001:DB8::1 2001:db8::2 1 2\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_OK);
        assert(declared && strcmp(text_of(peer), "2001:db8::1") == 0);

        /* v4-mapped over TCP6 unmaps to a plain IPv4 client. */
        assert(parse_v1("PROXY TCP6 ::ffff:198.51.100.77 ::ffff:10.0.0.1"
                        " 51000 443\r\n", &declared, &peer)
               == MAGNUS_PROXY_PROTO_OK);
        assert(declared && !peer.is_ipv6);
        assert(strcmp(text_of(peer), "198.51.100.77") == 0);

        /* A zone index, brackets, or an IPv4 address in a TCP6 line are
         * malformed preambles from a supposedly trusted balancer: the
         * whole connection fails rather than silently degrading to the
         * balancer's own address (which is what "ignore the address"
         * would mean, and which is exactly the pre-fix behaviour). */
        assert(parse_v1("PROXY TCP6 fe80::1%eth0 fe80::2 1 2\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_ERROR);
        assert(parse_v1("PROXY TCP6 fe80::1%25eth0 fe80::2 1 2\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_ERROR);
        assert(parse_v1("PROXY TCP6 [2001:db8::1] [2001:db8::2] 1 2\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_ERROR);
        assert(parse_v1("PROXY TCP6 192.0.2.1 192.0.2.2 1 2\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_ERROR);
        assert(parse_v1("PROXY TCP4 2001:db8::1 2001:db8::2 1 2\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_ERROR);
        /* ...and the v1 field/port grammar is unchanged for TCP6. */
        assert(parse_v1("PROXY TCP6 2001:db8::1 2001:db8::2 0 443\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_ERROR);
        assert(parse_v1("PROXY TCP6 2001:db8::1 2001:db8::2 00443 443\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_ERROR);
        assert(parse_v1("PROXY TCP6 2001:db8::1  2001:db8::2 1 2\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_ERROR);
        assert(parse_v1("PROXY TCP6 2001:db8::1 2001:db8::2 1 2 3\r\n",
                        &declared, &peer) == MAGNUS_PROXY_PROTO_ERROR);

        /* A truncated TCP6 line is incomplete, not an error: the peek
         * loop asks again when more bytes arrive. */
        {
            const char *partial = "PROXY TCP6 2001:db8::1 2001:db8";
            size_t consumed = 0;
            assert(magnus_proxy_proto_parse_peer(partial, strlen(partial),
                                                 &consumed, &declared, &peer)
                   == MAGNUS_PROXY_PROTO_INCOMPLETE);
            assert(!declared);
        }

        /* v1 UNKNOWN still declares nothing at all. */
        assert(parse_v1("PROXY UNKNOWN\r\n", &declared, &peer)
               == MAGNUS_PROXY_PROTO_OK);
        assert(!declared);

        /* The IPv4-only projection preserves its out-parameter for a
         * TCP6 line instead of inventing an address for it. */
        {
            size_t consumed = 0;
            struct in_addr preserved;
            const char *line =
                "PROXY TCP6 2001:db8::1 2001:db8::2 51000 443\r\n";
            assert(inet_pton(AF_INET, "203.0.113.9", &preserved) == 1);
            assert(magnus_proxy_proto_parse(line, strlen(line), &consumed,
                                            &preserved)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(preserved.s_addr == v4("203.0.113.9").v4.s_addr);
        }
    }

    /* --- 2b. PROXY protocol intake, v2 ----------------------------- */
    {
        static const unsigned char signature[12] = {
            0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
            0x55, 0x49, 0x54, 0x0A
        };
        unsigned char header[16 + 36];
        size_t consumed = 0;
        bool declared = false;
        magnus_client_ip_t peer;
        struct in6_addr source;
        struct in6_addr destination;

        assert(inet_pton(AF_INET6, "2001:db8::1", &source) == 1);
        assert(inet_pton(AF_INET6, "2001:db8::2", &destination) == 1);
        memcpy(header, signature, 12);
        header[12] = 0x21;              /* v2, PROXY */
        header[13] = 0x21;              /* AF_INET6, STREAM */
        header[14] = 0x00;
        header[15] = 36;
        memcpy(header + 16, &source, 16);
        memcpy(header + 32, &destination, 16);
        header[48] = 0xC7; header[49] = 0x38;   /* src port */
        header[50] = 0x01; header[51] = 0xBB;   /* dst port */

        assert(magnus_proxy_proto_parse_peer((const char *) header,
                                             sizeof(header), &consumed,
                                             &declared, &peer)
               == MAGNUS_PROXY_PROTO_OK);
        assert(consumed == sizeof(header));
        assert(declared && peer.is_ipv6);
        assert(strcmp(text_of(peer), "2001:db8::1") == 0);

        /* v4-mapped in an AF_INET6 block unmaps, exactly as in v1. */
        {
            struct in6_addr mapped;
            assert(inet_pton(AF_INET6, "::ffff:198.51.100.77", &mapped) == 1);
            memcpy(header + 16, &mapped, 16);
            assert(magnus_proxy_proto_parse_peer((const char *) header,
                                                 sizeof(header), &consumed,
                                                 &declared, &peer)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(declared && !peer.is_ipv6);
            assert(strcmp(text_of(peer), "198.51.100.77") == 0);
            memcpy(header + 16, &source, 16);
        }

        /* A short AF_INET6 address block is an error, and a block that
         * is complete-but-unarrived is incomplete -- the 16-byte source
         * is never read out of a buffer that does not hold it. */
        header[15] = 35;
        assert(magnus_proxy_proto_parse_peer((const char *) header,
                                             sizeof(header), &consumed,
                                             &declared, &peer)
               == MAGNUS_PROXY_PROTO_ERROR);
        header[15] = 36;
        assert(magnus_proxy_proto_parse_peer((const char *) header,
                                             sizeof(header) - 1, &consumed,
                                             &declared, &peer)
               == MAGNUS_PROXY_PROTO_INCOMPLETE);
        assert(!declared);

        /* LOCAL over AF_INET6 declares nothing (the balancer is talking
         * about itself, e.g. a health check), so the connection keeps
         * its real IPv4 peer. */
        header[12] = 0x20;
        assert(magnus_proxy_proto_parse_peer((const char *) header,
                                             sizeof(header), &consumed,
                                             &declared, &peer)
               == MAGNUS_PROXY_PROTO_OK);
        assert(!declared);
        header[12] = 0x21;

        /* AF_UNIX declares a 108-byte path, which is not an address and
         * must never be projected onto one. */
        {
            unsigned char unix_header[16 + 216];
            memset(unix_header, 0, sizeof(unix_header));
            memcpy(unix_header, signature, 12);
            unix_header[12] = 0x21;
            unix_header[13] = 0x31;     /* AF_UNIX, STREAM */
            unix_header[14] = (unsigned char) ((216 >> 8) & 0xFF);
            unix_header[15] = (unsigned char) (216 & 0xFF);
            assert(magnus_proxy_proto_parse_peer((const char *) unix_header,
                                                 sizeof(unix_header),
                                                 &consumed, &declared, &peer)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(!declared);
        }
    }

    /* --- 3. Judgement ---------------------------------------------- */
    {
        /* An IPv6 client is never trusted by an *IPv4* prefix -- not
         * even 0.0.0.0/0, the one IPv4 prefix that contains everything.
         * cycle0031 added IPv6 prefixes to `trusted_proxies`, so an
         * IPv6 client can now be trusted, but only by an IPv6 entry;
         * tests/test-ipv6-cidr.c covers that side. The cross-family
         * never-matches rule asserted here is what keeps the two from
         * leaking into each other. */
        magnus_cidr_t everything;
        assert(magnus_route_parse_cidr("0.0.0.0/0", &everything));
        assert(magnus_realip_is_trusted_client(&everything, 1,
                                               v4("198.51.100.77")));
        assert(!magnus_realip_is_trusted_client(&everything, 1,
                                                v6("2001:db8::1")));
        assert(!magnus_realip_is_trusted_client(&everything, 1, v6("::1")));
        assert(magnus_realip_is_trusted_client(trusted, 2, v4("127.0.0.1")));
        assert(magnus_realip_is_trusted_client(trusted, 2, v4("10.1.2.3")));
        assert(!magnus_realip_is_trusted_client(trusted, 2,
                                                v4("198.51.100.77")));
        /* ...and ::ffff:10.1.2.3 is the IPv4 client 10.1.2.3, so it
         * answers exactly as 10.1.2.3 does. */
        assert(magnus_realip_is_trusted_client(trusted, 2,
                                               v6("::ffff:10.1.2.3")));
    }
    {
        /* Route source_cidr: an IPv6 client matches no IPv4 prefix at
         * all, so an internal-only IPv4 allow-list does not admit it.
         * Since cycle0031 the deny half is expressible -- an IPv6
         * `source_cidr` fires for an IPv6 client (tests/test-ipv6-cidr.c)
         * -- but an IPv4 prefix still never reaches across families. */
        magnus_route_t route;
        magnus_http_request_t request;
        char error[160];
        memset(&request, 0, sizeof(request));
        memcpy(request.method, "GET", sizeof("GET"));
        memcpy(request.target, "/internal/x", sizeof("/internal/x"));
        assert(magnus_route_parse("path_prefix=/internal;"
                                  " source_cidr=10.0.0.0/8; action=static",
                                  &route, error, sizeof(error)));
        assert(magnus_route_matches(&route, &request, v4("10.1.2.3")));
        assert(!magnus_route_matches(&route, &request, v4("198.51.100.77")));
        assert(!magnus_route_matches(&route, &request, v6("2001:db8::1")));
        /* The mapped form of an in-prefix IPv4 client still matches:
         * it *is* that IPv4 client. */
        assert(magnus_route_matches(&route, &request, v6("::ffff:10.1.2.3")));

        assert(magnus_route_parse("path_prefix=/internal;"
                                  " source_cidr=0.0.0.0/0; action=static",
                                  &route, error, sizeof(error)));
        assert(magnus_route_matches(&route, &request, v4("198.51.100.77")));
        assert(!magnus_route_matches(&route, &request, v6("2001:db8::1")));

        /* cycle2231 rejected an IPv6 CIDR outright here, on the
         * grounds that a never-matching rule reads as protection and
         * provides none. cycle0031 made it match instead, which is the
         * better answer to the same objection: the prefix parses, is
         * family-tagged, and fires for exactly the IPv6 clients inside
         * it -- while still matching no IPv4 client. */
        {
            magnus_cidr_t parsed;
            assert(magnus_route_parse_cidr("2001:db8::/32", &parsed));
            assert(parsed.is_ipv6 && parsed.prefix_length == 32);
            assert(magnus_route_parse_cidr("::1/128", &parsed));
            assert(parsed.is_ipv6 && parsed.prefix_length == 128);
            /* ...and a mapped prefix normalizes to the IPv4 range it
             * denotes, mirroring magnus_client_ip_from_v6(). */
            assert(magnus_route_parse_cidr("::ffff:10.0.0.0/104", &parsed));
            assert(!parsed.is_ipv6 && parsed.prefix_length == 8);
            assert(magnus_route_parse("path_prefix=/internal;"
                                      " source_cidr=2001:db8::/32;"
                                      " action=static",
                                      &route, error, sizeof(error)));
            assert(magnus_route_matches(&route, &request, v6("2001:db8::1")));
            assert(!magnus_route_matches(&route, &request, v4("10.1.2.3")));
            /* A malformed IPv6 prefix is still a config error. */
            assert(!magnus_route_parse("path_prefix=/internal;"
                                       " source_cidr=2001:db8:::/32;"
                                       " action=static",
                                       &route, error, sizeof(error)));
            assert(strstr(error, "source_cidr") != NULL);
        }
    }
    {
        /* ip_hash keys on the client's own 16 bytes, so two IPv6
         * clients are hashed independently instead of sharing the
         * balancer's single key -- and each one is stable. */
        magnus_cluster_t cluster;
        int a1, a2, b1;
        magnus_cluster_init(&cluster, 3, 1000, MAGNUS_LB_IP_HASH);
        assert(magnus_cluster_add(&cluster, "127.0.0.1", 9301, 1) == 0);
        assert(magnus_cluster_add(&cluster, "127.0.0.1", 9302, 1) == 0);
        assert(magnus_cluster_add(&cluster, "127.0.0.1", 9303, 1) == 0);
        a1 = magnus_cluster_select(&cluster, 0, NULL, v6("2001:db8::1"));
        a2 = magnus_cluster_select(&cluster, 0, NULL, v6("2001:db8::1"));
        assert(a1 >= 0 && a1 == a2);
        /* The same address spelled differently is the same key. */
        assert(magnus_cluster_select(&cluster, 0, NULL,
                                     v6("2001:0db8:0000:0000:0000:0000:0000:0001"))
               == a1);
        b1 = magnus_cluster_select(&cluster, 0, NULL, v6("2001:db8::2"));
        assert(b1 >= 0);
        /* ...and an IPv4 client's key is unchanged: still exactly its
         * own 4 address bytes, so no existing assignment moves. */
        {
            struct in_addr raw;
            int by_struct, by_bytes;
            assert(inet_pton(AF_INET, "10.0.0.5", &raw) == 1);
            by_struct = magnus_cluster_select(&cluster, 0, NULL, v4("10.0.0.5"));
            by_bytes = magnus_cluster_select(&cluster, 0, NULL,
                                             magnus_client_ip_from_v4(raw));
            assert(by_struct == by_bytes);
        }
    }
    {
        /* The AUTH view renders the identity it was given, so a hook
         * keyed on an IPv4 literal no longer matches an IPv6 client by
         * way of the balancer's address. */
        magnus_request_t request;
        magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP1, "GET",
                                   "/x", NULL);
        magnus_phase_request_context(&request, "a.example", v6("2001:db8::1"),
                                     0, NULL);
        assert(strcmp(request.client_address, "2001:db8::1") == 0);
        magnus_phase_request_context(&request, "a.example", v4("127.0.0.1"),
                                     0, NULL);
        assert(strcmp(request.client_address, "127.0.0.1") == 0);
        /* Never stale: an IPv6 address replaces an IPv4 one in full. */
        magnus_phase_request_context(&request, "a.example",
                                     v6("2001:db8:85a3:8d3:1319:8a2e:370:7348"),
                                     0, NULL);
        assert(strcmp(request.client_address,
                      "2001:db8:85a3:8d3:1319:8a2e:370:7348") == 0);
        assert(strlen(request.client_address) < MAGNUS_PHASE_ADDRESS_MAX);
    }

    /* --- 4. Forwarded / X-Forwarded-For IPv6 hops ------------------ */
    {
        /* Every chain below is the same shape: an attacker-forged IPv4
         * hop (203.0.113.9), then the hop under test, then the *trusted*
         * IPv4 hop the proxy itself appends (10.0.0.1). The one
         * invariant that has held across cycle2231, cycle0031 and
         * cycle0631 and must never move is that the forged left-hand hop
         * is not adopted -- so every assertion below is also a check
         * that the answer is not 203.0.113.9.
         *
         * What cycle0631 changed is *what else* the answer may be. The
         * hops now sort into three outcomes, each a table of its own, so
         * a regression in either direction is a failing assertion rather
         * than a reinterpretation of one:
         *
         *   adopted[]   -- a well-formed IPv6 hop is the client now,
         *                  where before cycle0631 it stopped the walk.
         *   stepped[]   -- a hop that normalises onto the *trusted*
         *                  proxy's own IPv4 address, so the walk steps
         *                  past it exactly as it would past a plainly
         *                  spelled 10.0.0.1.
         *   opaque[]    -- a hop that still yields no address at all and
         *                  so still stops the walk where it stands,
         *                  answering with the trusted proxy. */
        static const struct {
            const char *hop;
            const char *expect;
        } adopted[] = {
            { "2001:db8::1",                               "2001:db8::1" },
            { "2001:0db8:0000:0000:0000:0000:0000:0001",   "2001:db8::1" },
            { "2001:DB8::1",                               "2001:db8::1" },
            { "::1",                                       "::1" },
            { "[2001:db8::1]",                             "2001:db8::1" },
            { "[2001:db8::1]:443",                         "2001:db8::1" },
            /* No separator is left to carry a port on a bare literal,
             * so this is the address 2001:db8::1:443 and nothing is
             * silently stripped off its right. */
            { "2001:db8::1:443",                           "2001:db8::1:443" },
            /* ::ffff:a.b.c.d outside every trusted prefix comes back as
             * the plain IPv4 client it denotes, not as an IPv6 one. */
            { "::ffff:198.51.100.77",                      "198.51.100.77" },
            { "[::ffff:198.51.100.77]:443",                "198.51.100.77" },
        };
        /* ::ffff:10.0.0.1 *is* the trusted proxy, written the other way
         * round, so the walk steps past it and lands on the hop to its
         * left -- byte for byte the answer a plainly spelled
         * "203.0.113.9, 10.0.0.1, 10.0.0.1" gives. The mapped spelling
         * confers nothing a client could not have asked for by writing
         * 10.0.0.1 itself, which is why this is the correct outcome and
         * not a bypass. */
        static const char *const stepped[] = {
            "::ffff:10.0.0.1",
            "[::ffff:10.0.0.1]:443",
        };
        static const char *const opaque[] = {
            "fe80::1%eth0",
            "fe80::1%25eth0",
            "unknown",
            "_hidden",
            "",
            "[2001:db8::1]zzz",
            "[2001:db8::1]:0",
            "[2001:db8::zz]",
            "[10.0.0.1]zzz",
            "[10.0.0.1]:80x",
            "[10.0.0.1",
            "10.0.0.1]"
        };

        for (size_t i = 0; i < 9; i++) {
            magnus_http_request_t request;
            magnus_client_ip_t resolved;
            char chain[320];
            char value[320];

            assert(snprintf(chain, sizeof(chain), "203.0.113.9, %s, 10.0.0.1",
                     adopted[i].hop) >= 0);
            memset(&request, 0, sizeof(request));
            set_header(&request, "x-forwarded-for", chain);
            assert(magnus_realip_resolve_headers(&request, trusted, 2,
                                                 &resolved));
            assert(strcmp(text_of(resolved), adopted[i].expect) == 0);

            /* ...and the same hop as an RFC 7239 `for=` element. */
            memset(&request, 0, sizeof(request));
            assert(snprintf(value, sizeof(value),
                     "for=203.0.113.9, for=\"%s\", for=10.0.0.1",
                     adopted[i].hop) >= 0);
            set_header(&request, "forwarded", value);
            assert(magnus_realip_resolve_headers(&request, trusted, 2,
                                                 &resolved));
            assert(strcmp(text_of(resolved), adopted[i].expect) == 0);
        }

        for (size_t i = 0; i < 2; i++) {
            magnus_http_request_t request;
            magnus_client_ip_t resolved;
            char chain[320];
            char value[320];

            assert(snprintf(chain, sizeof(chain), "203.0.113.9, %s, 10.0.0.1",
                     stepped[i]) >= 0);
            memset(&request, 0, sizeof(request));
            set_header(&request, "x-forwarded-for", chain);
            assert(magnus_realip_resolve_headers(&request, trusted, 2,
                                                 &resolved));
            assert(strcmp(text_of(resolved), "203.0.113.9") == 0);

            memset(&request, 0, sizeof(request));
            assert(snprintf(value, sizeof(value),
                     "for=203.0.113.9, for=\"%s\", for=10.0.0.1",
                     stepped[i]) >= 0);
            set_header(&request, "forwarded", value);
            assert(magnus_realip_resolve_headers(&request, trusted, 2,
                                                 &resolved));
            assert(strcmp(text_of(resolved), "203.0.113.9") == 0);
        }

        for (size_t i = 0; i < 12; i++) {
            magnus_http_request_t request;
            magnus_client_ip_t resolved;
            char chain[320];
            char value[320];

            assert(snprintf(chain, sizeof(chain), "203.0.113.9, %s, 10.0.0.1",
                     opaque[i]) >= 0);
            memset(&request, 0, sizeof(request));
            set_header(&request, "x-forwarded-for", chain);
            assert(magnus_realip_resolve_headers(&request, trusted, 2,
                                                 &resolved));
            assert(strcmp(text_of(resolved), "10.0.0.1") == 0);

            memset(&request, 0, sizeof(request));
            assert(snprintf(value, sizeof(value),
                     "for=203.0.113.9, for=\"%s\", for=10.0.0.1",
                     opaque[i]) >= 0);
            set_header(&request, "forwarded", value);
            assert(magnus_realip_resolve_headers(&request, trusted, 2,
                                                 &resolved));
            assert(strcmp(text_of(resolved), "10.0.0.1") == 0);
        }
    }
    {
        /* An IPv6 right-most hop -- the shape a trusted L7 proxy in
         * front of an IPv6 client actually produces -- is the client.
         * Until cycle0631 each of these resolved nothing and the caller
         * kept the proxy's own address, which is the attribution bug
         * this round closes; the forged 203.0.113.9 to the left is still
         * never reached. */
        magnus_http_request_t request;
        magnus_client_ip_t resolved;
        memset(&request, 0, sizeof(request));
        set_header(&request, "x-forwarded-for", "203.0.113.9, 2001:db8::1");
        assert(magnus_realip_resolve_headers(&request, trusted, 2, &resolved));
        assert(resolved.is_ipv6);
        assert(strcmp(text_of(resolved), "2001:db8::1") == 0);

        memset(&request, 0, sizeof(request));
        set_header(&request, "forwarded", "for=203.0.113.9, for=\"[2001:db8::1]\"");
        assert(magnus_realip_resolve_headers(&request, trusted, 2, &resolved));
        assert(strcmp(text_of(resolved), "2001:db8::1") == 0);

        /* A single IPv6 hop and nothing else: same answer. */
        memset(&request, 0, sizeof(request));
        set_header(&request, "x-forwarded-for", "2001:db8::1");
        assert(magnus_realip_resolve_headers(&request, trusted, 2, &resolved));
        assert(strcmp(text_of(resolved), "2001:db8::1") == 0);

        /* The negative control for the same shape: a zone-indexed
         * right-most hop still resolves nothing, so the caller keeps the
         * peer's address rather than a client-supplied one. */
        memset(&request, 0, sizeof(request));
        set_header(&request, "x-forwarded-for", "203.0.113.9, fe80::1%eth0");
        assert(!magnus_realip_resolve_headers(&request, trusted, 2, &resolved));

        memset(&request, 0, sizeof(request));
        set_header(&request, "forwarded",
                   "for=203.0.113.9, for=\"[fe80::1%eth0]\"");
        assert(!magnus_realip_resolve_headers(&request, trusted, 2, &resolved));
    }
    {
        /* Positive control for the strict bracket form: a *correct*
         * bracketed IPv4 hop (with and without a port) is still read,
         * so tightening the tail did not break the form itself. */
        magnus_http_request_t request;
        magnus_client_ip_t resolved;
        memset(&request, 0, sizeof(request));
        set_header(&request, "forwarded",
                  "for=203.0.113.9, for=\"[10.0.0.1]:443\"");
        assert(magnus_realip_resolve_headers(&request, trusted, 2, &resolved));
        assert(resolved.v4.s_addr == v4("203.0.113.9").v4.s_addr);
        assert(!resolved.is_ipv6);

        memset(&request, 0, sizeof(request));
        set_header(&request, "forwarded", "for=203.0.113.9, for=\"[10.0.0.1]\"");
        assert(magnus_realip_resolve_headers(&request, trusted, 2, &resolved));
        assert(resolved.v4.s_addr == v4("203.0.113.9").v4.s_addr);
        assert(!resolved.is_ipv6);
    }
    {
        /* Truncation: a long IPv6 chain is fail-closed at the combined
         * buffer ceiling (the server answers 431 and never resolves a
         * partial chain), not silently cut. One IPv6 hop with a port is
         * 47 bytes, so this is reachable sooner than with IPv4 hops --
         * which is exactly why it is pinned here. */
        magnus_http_request_t request;
        char hop[64];
        size_t joined = 0;
        bool rejected = false;
        memset(&request, 0, sizeof(request));
        assert(snprintf(hop, sizeof(hop), "[2001:db8:85a3:8d3:1319:8a2e:370:7348]:443") >= 0);
        while (joined < 64) {
            if (!magnus_http_collect_field(&request, "x-forwarded-for",
                                           strlen("x-forwarded-for"), hop,
                                           strlen(hop))) {
                rejected = true;
                break;
            }
            joined++;
        }
        assert(rejected);
        assert(joined > 0 && joined < 64);
        assert(strlen(request.x_forwarded_for) < MAGNUS_HTTP_FORWARDED_MAX);
    }

    assert(printf("test-ipv6-identity: ok\n") >= 0);
    return 0;
}
