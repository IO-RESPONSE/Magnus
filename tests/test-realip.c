#include "magnus_realip.h"
#include "magnus_config.h"
#include "magnus_http.h"
#include "magnus_route.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Adds one header field the way every protocol's own parser does
 * (cycle1031 H-2): retained in headers[] *and* joined into the request's
 * combined Cookie/X-Forwarded-For/Forwarded buffers, which is what
 * magnus_realip_resolve_headers() actually reads. Asserts the collection
 * succeeded, so a test case that would have been answered 431 in the
 * server fails loudly here instead of silently resolving against a
 * truncated chain -- use collect_header_overflows() below to assert that
 * rejection on purpose. */
static void
set_header(magnus_http_request_t *request, const char *name, const char *value)
{
    assert(request->header_count < MAGNUS_HTTP_MAX_HEADERS);
    magnus_http_header_t *h = &request->headers[request->header_count++];
    assert(strlen(name) < sizeof(h->name));
    assert(strlen(value) < sizeof(h->value));
    strcpy(h->name, name);
    strcpy(h->value, value);
    assert(magnus_http_collect_field(request, name, strlen(name), value,
                                     strlen(value)));
}

/* Like set_header(), but only for the combined buffers and without the
 * 191-byte headers[] slot or the success assertion -- for values longer
 * than a slot, and for asserting the fail-closed ceiling. */
static bool
collect_header(magnus_http_request_t *request, const char *name,
               const char *value)
{
    return magnus_http_collect_field(request, name, strlen(name), value,
                                     strlen(value));
}

int
main(void)
{
    /* --- 1. CIDR Matching --- */
    {
        magnus_cidr_t trusted[2];
        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0]));
        assert(magnus_route_parse_cidr("172.16.0.0/12", &trusted[1]));

        struct in_addr ip_in_10, ip_in_172, ip_outside;
        inet_pton(AF_INET, "10.1.2.3", &ip_in_10);
        inet_pton(AF_INET, "172.20.5.6", &ip_in_172);
        inet_pton(AF_INET, "192.168.1.1", &ip_outside);

        assert(magnus_realip_is_trusted(trusted, 2, ip_in_10));
        assert(magnus_realip_is_trusted(trusted, 2, ip_in_172));
        assert(!magnus_realip_is_trusted(trusted, 2, ip_outside));
        assert(!magnus_realip_is_trusted(NULL, 0, ip_in_10));
    }

    /* --- 2. X-Forwarded-For Resolution --- */
    {
        magnus_cidr_t trusted[2];
        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0]));
        assert(magnus_route_parse_cidr("127.0.0.1/32", &trusted[1]));

        magnus_http_request_t req;
        magnus_client_ip_t resolved;
        char ip_str[INET6_ADDRSTRLEN];

        /* Single untrusted hop */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.195");
        assert(magnus_realip_resolve_headers(&req, trusted, 2, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.195") == 0);

        /* Untrusted client, trusted proxy: walk right-to-left */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.195, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 2, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.195") == 0);

        /* Spoofing defense: spoofed 1.1.1.1, real client 203.0.113.195, LB 10.0.0.2 */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "1.1.1.1, 203.0.113.195, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 2, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.195") == 0);

        /* IP with port */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.50:443, 10.0.0.2:8080");
        assert(magnus_realip_resolve_headers(&req, trusted, 2, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.50") == 0);

        /* All trusted hops -> returns leftmost candidate */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "10.0.0.1, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 2, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "10.0.0.1") == 0);
    }

    /* --- 3. Forwarded (RFC 7239) Resolution --- */
    {
        magnus_cidr_t trusted[1];
        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0]));

        magnus_http_request_t req;
        magnus_client_ip_t resolved;
        char ip_str[INET6_ADDRSTRLEN];

        /* Plain Forwarded */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=198.51.100.17;proto=http;by=10.0.0.1, for=10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.17") == 0);

        /* Quoted Forwarded with port */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"198.51.100.22:1234\", for=\"10.0.0.5\"");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.22") == 0);

        /* Precedence: Forwarded wins over X-Forwarded-For */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=198.51.100.99");
        set_header(&req, "X-Forwarded-For", "203.0.113.88");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.99") == 0);
    }

    /* --- 3b. cycle1031 H-2: all occurrences, no 191-byte truncation, and
     * the explicit Forwarded-vs-XFF coexistence policy --- */
    {
        magnus_cidr_t trusted[1];
        magnus_http_request_t req;
        magnus_client_ip_t resolved;
        char ip_str[INET6_ADDRSTRLEN];
        char chain[MAGNUS_HTTP_FORWARDED_MAX * 2];
        size_t at;
        int hop;

        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0]));

        /* A second X-Forwarded-For field used to be invisible: resolution
         * saw only the first, so a client could append its own spoofed
         * field (or push the proxy-appended hops into one) and keep the
         * left-most, client-controlled hop as the resolved address. Both
         * fields are now one chain, walked right to left. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "1.1.1.1");
        set_header(&req, "X-Forwarded-For", "203.0.113.7, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.7") == 0);

        /* Same for Forwarded. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=1.1.1.1");
        set_header(&req, "Forwarded", "for=198.51.100.7, for=10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.7") == 0);

        /* A chain longer than a 191-byte headers[] slot: the real client
         * sits past byte 191, exactly where truncation used to drop it
         * and leave the spoofed left-most hop as the only candidate. */
        memset(&req, 0, sizeof(req));
        {
            int n = snprintf(chain, sizeof(chain), "1.1.1.1");
            assert(n > 0 && (size_t) n < sizeof(chain));
            at = (size_t) n;
            for (hop = 1; hop <= 24; hop++) {
                n = snprintf(chain + at, sizeof(chain) - at,
                             ", 10.0.0.%d", hop);
                assert(n > 0 && (size_t) n < sizeof(chain) - at);
                at += (size_t) n;
            }
            n = snprintf(chain + at, sizeof(chain) - at,
                         ", 203.0.113.251, 10.0.0.99");
            assert(n > 0 && (size_t) n < sizeof(chain) - at);
            at += (size_t) n;
        }
        assert(at > sizeof(req.headers[0].value));
        assert(at < MAGNUS_HTTP_FORWARDED_MAX);
        assert(collect_header(&req, "X-Forwarded-For", chain));
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.251") == 0);

        /* The combined buffer's own ceiling is fail-closed, not
         * truncating: collection refuses, and the protocols answer 431.
         * Guard every snprintf() write against remaining capacity so the
         * test itself cannot underflow `sizeof(chain) - at` when building
         * an over-ceiling chain. */
        memset(&req, 0, sizeof(req));
        {
            int n = snprintf(chain, sizeof(chain), "203.0.113.1");
            assert(n > 0 && (size_t) n < sizeof(chain));
            at = (size_t) n;
            for (hop = 0; hop < 80; hop++) {
                n = snprintf(chain + at, sizeof(chain) - at,
                             ", 203.0.113.%d", 2 + (hop % 250));
                assert(n > 0);
                if ((size_t) n >= sizeof(chain) - at) {
                    /* Stop before advancing past sizeof(chain); chain is
                     * already well past MAGNUS_HTTP_FORWARDED_MAX. */
                    chain[at] = '\0';
                    break;
                }
                at += (size_t) n;
            }
        }
        assert(at >= MAGNUS_HTTP_FORWARDED_MAX);
        assert(at < sizeof(chain));
        assert(!collect_header(&req, "X-Forwarded-For", chain));
        assert(req.x_forwarded_for[0] == '\0');
        assert(!collect_header(&req, "Forwarded", chain));
        assert(req.forwarded[0] == '\0');

        /* Exact ceiling regression (MAGNUS_HTTP_FORWARDED_MAX - 1 fits;
         * one byte more fails closed without mutating the prior chain). */
        {
            const char *tail = ", 198.51.100.77";
            size_t tail_len = strlen(tail);
            size_t pad_len = (MAGNUS_HTTP_FORWARDED_MAX - 1) - tail_len;
            char exact[MAGNUS_HTTP_FORWARDED_MAX + 1];

            memset(&req, 0, sizeof(req));
            memset(exact, ' ', pad_len);
            memcpy(exact + pad_len, tail, tail_len);
            exact[MAGNUS_HTTP_FORWARDED_MAX - 1] = '\0';
            assert(strlen(exact) == MAGNUS_HTTP_FORWARDED_MAX - 1);
            assert(collect_header(&req, "X-Forwarded-For", exact));
            assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
            magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
            assert(strcmp(ip_str, "198.51.100.77") == 0);
            /* Appending a second occurrence crosses the ceiling -> refused,
             * leaving the previously collected chain intact. */
            assert(!collect_header(&req, "X-Forwarded-For", "10.0.0.1"));
            assert(strlen(req.x_forwarded_for) == MAGNUS_HTTP_FORWARDED_MAX - 1);

            /* Single occurrence of exact length MAGNUS_HTTP_FORWARDED_MAX
             * (no room for NUL) must be rejected fail-closed. */
            memset(&req, 0, sizeof(req));
            exact[MAGNUS_HTTP_FORWARDED_MAX - 1] = ' ';
            exact[MAGNUS_HTTP_FORWARDED_MAX] = '\0';
            assert(strlen(exact) == MAGNUS_HTTP_FORWARDED_MAX);
            assert(!collect_header(&req, "X-Forwarded-For", exact));
            assert(req.x_forwarded_for[0] == '\0');
        }

        /* Coexistence policy (explicit): Forwarded wins outright whenever
         * it yields a hop, even when X-Forwarded-For disagrees -- a
         * disagreement is client-inducible and so is deliberately NOT an
         * error. See magnus_realip_resolve_headers()'s contract. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=198.51.100.42");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.42") == 0);

        /* Field order on the wire does not change that precedence. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        set_header(&req, "Forwarded", "for=198.51.100.42");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.42") == 0);

        /* Nor does spreading either header over several fields. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        set_header(&req, "Forwarded", "for=10.0.0.4");
        set_header(&req, "Forwarded", "for=198.51.100.42, for=10.0.0.5");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.42") == 0);

        /* CONTRACT CHANGE (cycle0231, replacing the cycle1031 fallback
         * this case used to pin): there is no fallback. A `Forwarded`
         * field that is present but yields no `for=` hop -- no `for=`
         * parameter at all, garbage -- resolves NOTHING, and
         * X-Forwarded-For is not read to cover for it.
         *
         * This shape resolved 203.0.113.66 before: the value a *client*
         * can write, adopted precisely because the trusted proxy's own
         * header came up empty. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "proto=https;by=10.0.0.1");
        set_header(&req, "X-Forwarded-For", "203.0.113.66, 10.0.0.2");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* cycle0631, the other half of the same story: the shape the
         * cycle0031 red team filed as residual risk 1 -- an IPv6 client
         * behind a Forwarded-emitting L7 proxy that does not strip the
         * client's X-Forwarded-For -- now resolves the client itself.
         * The assertion is deliberately both-sided: the IPv6 hop the
         * *proxy* wrote is adopted, and the IPv4 address the *client*
         * wrote in X-Forwarded-For is still never looked at. The
         * cycle0231 no-fallback rule is untouched; it simply has one
         * fewer case to fire on. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"[2001:db8::1]\"");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);
        assert(resolved.is_ipv6);

        /* Neither header present: nothing resolved, caller keeps the
         * direct peer. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Debug", "1");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* 2.41 red-team: the right-to-left XFF / Forwarded walk MUST stop
         * at any *unparseable* hop ("unknown", "_hidden", trailing
         * comma, missing for=, a zone index) instead of skipping past it
         * into attacker-spoofed left-hand hops.
         *
         * cycle0631 narrows what "unparseable" means -- a well-formed
         * IPv6 hop is now an address like any other and is judged, not
         * skipped and not fatal -- and leaves the rule itself exactly as
         * it was. The IPv6 cases that used to live here as
         * walk-stoppers have moved below, restated as *adoption* cases;
         * the zone-indexed spelling takes their place as the IPv6 shape
         * that still stops the walk. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.9, fe80::1%eth0");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.9, unknown");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.9,");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* A zone-indexed hop with a trusted hop banked to its right
         * still returns that banked hop: "stops the walk" never means
         * "throws the chain away". */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For",
                   "203.0.113.9, fe80::1%25eth0, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "10.0.0.2") == 0);

        /* cycle0631 ADOPTION, X-Forwarded-For side: a bare IPv6 hop --
         * the spelling nginx and friends actually write -- is the client
         * when it is the right-most untrusted hop, and the spoofed
         * 203.0.113.9 to its left is still never reached. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.9, 2001:db8::1");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);

        /* ...and the walk steps past a *trusted* IPv4 proxy to reach it,
         * which is the whole point: before cycle0631 this answered
         * 10.0.0.2, i.e. the request was attributed to the proxy. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.9, 2001:db8::1, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9, for=_hidden");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9, proto=https");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                   "for=203.0.113.9, for=\"[fe80::1%eth0]\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* cycle0631 ADOPTION, Forwarded side: the RFC 7239 bracketed
         * quoted form, as the right-most hop and from behind a trusted
         * IPv4 proxy. Both used to answer "nothing" and "10.0.0.2". */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9, for=\"[2001:db8::1]\"");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                   "for=203.0.113.9, for=\"[2001:db8::1]\", for=10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);

        /* Upper-case hex, a port, and the fully expanded spelling all
         * normalise to the same canonical identity. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"[2001:DB8::1]:443\"");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                   "for=\"[2001:0db8:0000:0000:0000:0000:0000:0001]\"");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);

        /* ::ffff:a.b.c.d is one address with two spellings, not two
         * identities: it comes back out as a plain IPv4 client, exactly
         * as on the PROXY-protocol path. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"[::ffff:198.51.100.7]\"");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.7") == 0);
        assert(!resolved.is_ipv6);

        /* The deprecated IPv4-compatible ::a.b.c.d form is deliberately
         * NOT unmapped (RFC 4291 4.2.1) -- it stays an IPv6 identity so
         * it cannot hand an IPv4 allow-list a second spelling. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"[::198.51.100.7]\"");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        assert(resolved.is_ipv6);
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.7") != 0);

        /* Bracket/port validation is unchanged and applies to both
         * families: a tail after `]`, and an out-of-range or
         * leading-zero port, are rejected rather than ignored. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"[2001:db8::1]zzz\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"[2001:db8::1]:0\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"[2001:db8::1]:65536\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"[2001:db8::1]:080\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* An unbracketed IPv6 inside `Forwarded` is still rejected: an
         * unquoted `for=` value must be all tchar and ':' is not one,
         * so RFC 7239's required bracketed-quoted spelling is the only
         * one this header accepts. (X-Forwarded-For, which has no such
         * grammar, does accept the bare form -- see above.) */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=2001:db8::1");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* A quoted-but-unbracketed IPv6 *is* accepted: the hop parser is
         * one parser for both headers, and it reads the bare form
         * wherever quoting already got the token through the field
         * grammar. That is deliberate leniency with no trust
         * consequence -- the spelling changes neither which addresses
         * exist nor which peers are believed, and a hop is only ever
         * read from a configured trusted proxy in the first place -- and
         * it is pinned here so the leniency is a decision rather than an
         * accident. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"2001:db8::1\"");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);

        /* 2.42 red-team: Forwarded quote-aware parsing, duplicate for=,
         * unbalanced/nested quotes, and strict 1..65535 port validation. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                   "by=\"a; for=203.0.113.9 \"; for=198.51.100.1");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.1") == 0);

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "by=\"x,for=203.0.113.9\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                   "for=203.0.113.9, x=\"a,for=10.0.0.1\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9; for=unknown");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9; for=198.51.100.1");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"203.0.113.9");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"\"203.0.113.9\"\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"203.0.113.9:0\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"203.0.113.9:65536\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"203.0.113.9:080\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9, for=\"unknown\"");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                   "for=\"203.0.113.9:65535\", for=\"10.0.0.1:1\"");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.9") == 0);

        /* 2.43 cross red-team: bracketed [ip]:port strict port bounds,
         * RFC 7239 parameter whitespace/token grammar, escape/backslash,
         * for= case sensitivity & mixed-case duplicates, split empty
         * Forwarded/XFF headers, and cross-header unclosed-quote smuggling. */
        {
            static const char *const bad_fwd[] = {
                "for=\"[203.0.113.9]:0\"",
                "for=\"[203.0.113.9]:65536\"",
                "for=\"[203.0.113.9]:080\"",
                "for=\"[203.0.113.9]:99999999\"",
                "for=203.0.113.9, for=\"[10.0.0.1]:0\"",
                "for=203.0.113.9, for =198.51.100.1; for=10.0.0.1",
                "for=203.0.113.9, for\t=198.51.100.1; for=10.0.0.1",
                "for=\t203.0.113.9",
                "for= 203.0.113.9",
                "for=203.0.113.9, by=a b; for=10.0.0.1",
                "for=203.0.113.9, by=a\tb; for=10.0.0.1",
                "by=\"a\\\"; for=203.0.113.9\"",
                "for=\"\\\"203.0.113.9\\\"\"",
                "for=\"\\2\\0\\3.\\0.\\1\\1\\3.\\9\"",
                "for=203.0.113.9; FOR=198.51.100.1",
                "FoR=203.0.113.9; fOr=unknown",
                "FOR=203.0.113.9; for=203.0.113.9",
                "for=203.0.113.9, ",
                /* 2.44 cross red-team: RFC 7239 unquoted parameter values
                 * must be strict RFC 9110 tokens (tchar only) -- reject
                 * delimiters (/:()@?[]<>{}) and non-ASCII/C1/UTF-8 NBSP. */
                "for=203.0.113.9, by=foo/bar; for=10.0.0.1",
                "for=203.0.113.9, by=foo(bar); for=10.0.0.1",
                "for=203.0.113.9, by=foo@bar; for=10.0.0.1",
                "for=203.0.113.9, by=foo?bar; for=10.0.0.1",
                "for=203.0.113.9, by=foo<bar>; for=10.0.0.1",
                "for=203.0.113.9, by=foo{bar}; for=10.0.0.1",
                "for=203.0.113.9, by=foo\xc2\xa0" "bar; for=10.0.0.1",
                "for=203.0.113.9, by=foo\x9b" "bar; for=10.0.0.1",
                "for=203.0.113.9, for=[10.0.0.1]:80",
                "for=203.0.113.9, for=10.0.0.1:8080",
                "for=203.0.113.9, by=a=b; for=10.0.0.1",
                "for=203.0.113.9, by=\"a\"b; for=10.0.0.1",
                "for=203.0.113.9, by/x=1; for=10.0.0.1",
                "for=\"[203.0.113.9]:\"",
                "for=\"[203.0.113.9]:+80\"",
                "for=\"[203.0.113.9]:-1\"",
                "for=\"[203.0.113.9]:80a\"",
                "for=\"[203.0.113.9]tail\"",
                NULL
            };
            for (size_t i = 0; bad_fwd[i] != NULL; i++) {
                memset(&req, 0, sizeof(req));
                set_header(&req, "Forwarded", bad_fwd[i]);
                assert(!magnus_realip_resolve_headers(&req, trusted, 1,
                                                      &resolved));
            }
        }
        /* Bracketed XFF invalid port fails closed too. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.9, [10.0.0.1]:65536");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* Positive controls: valid bracketed edge ports, escaped backslash
         * before closing quote, case-insensitive FOR=/FoR=, OWS around ;/, */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                   "for=\"[203.0.113.9]:65535\", for=\"[10.0.0.1]:1\"");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.9") == 0);

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "by=\"a\\\\\"; FOR=203.0.113.9;");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.9") == 0);

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                   "\tby=10.0.0.1\t;\tFoR=203.0.113.9\t,\tfOr=10.0.0.2\t");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.9") == 0);

        /* Split empty Forwarded / X-Forwarded-For occurrences fail closed
         * instead of being silently dropped. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9");
        set_header(&req, "Forwarded", "");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9");
        set_header(&req, "Forwarded", "");
        set_header(&req, "Forwarded", "for=10.0.0.1");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "10.0.0.1") == 0);

        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.9");
        set_header(&req, "X-Forwarded-For", "");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.9");
        set_header(&req, "X-Forwarded-For", "");
        set_header(&req, "X-Forwarded-For", "10.0.0.1");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "10.0.0.1") == 0);

        /* Cross-header unclosed-quote and trailing-backslash smuggling in
         * split Forwarded headers fail closed. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9, by=\"unclosed");
        set_header(&req, "Forwarded", "closed\"; for=10.0.0.1");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9, by=\"a\\");
        set_header(&req, "Forwarded", "\"; for=10.0.0.1");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
    }

    /* --- 3c. cycle0231: Forwarded present => X-Forwarded-For is never
     * read for client identification (fail-closed, no fallback) ---
     *
     * Transition note for operators: until 2.44.0 every shape in
     * `non_yielding[]` below resolved the X-Forwarded-For address
     * instead -- 18 distinct Forwarded inputs, measured on the
     * pre-change tree -- so a proxy emitting `Forwarded` without a
     * usable `for=` while passing the client's X-Forwarded-For through
     * handed the client its own `client_address`. All of them now
     * resolve nothing and the caller keeps the connection's base
     * identity. */
    {
        magnus_cidr_t trusted[1];
        magnus_http_request_t req;
        magnus_client_ip_t resolved;
        char ip_str[INET6_ADDRSTRLEN];

        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0]));

        /* Every `Forwarded` shape that does not yield a `for=` hop at
         * all. Each is paired with an X-Forwarded-For naming an address
         * a client could have written; none of them may be adopted.
         *
         * cycle0631 moved five entries out of this list -- the
         * well-formed IPv6 spellings, which now resolve the client they
         * name (section 3b) instead of resolving nothing. What is left
         * is what genuinely cannot be turned into a client identity. The
         * zone-indexed spellings replace them, since a scoped address
         * still cannot. */
        static const char *const non_yielding[] = {
            "proto=https;by=10.0.0.1",              /* no for= parameter */
            "for=2001:db8::1",                      /* bare IPv6: ':' not tchar */
            "for=\"[fe80::1%eth0]\"",               /* zone index */
            "for=\"[fe80::1%25eth0]\"",             /* percent-encoded zone */
            "for=\"[2001:db8::1]zzz\"",             /* v6 bracket tail garbage */
            "for=\"[2001:db8::1]:0\"",              /* v6 out-of-range port */
            "for=\"[2001:db8::zz]\"",               /* not hex */
            "for=_hidden",                          /* RFC 7239 obfuscated */
            "for=unknown",
            "for=\"203.0.113.1:0\"",                /* out-of-range port */
            "for=\"203.0.113.1:65536\"",
            "for=\"[203.0.113.1]zzz\"",             /* bracket tail garbage */
            "for=203.0.113.1; for=198.51.100.1",    /* duplicate for= */
            "for =203.0.113.1",                     /* non-token param name */
            "for= 203.0.113.1",                     /* OWS after '=' */
            "by=a b; for=203.0.113.1",              /* unquoted space in value */
            "for=203.0.113.1, ",                    /* trailing empty element */
            "zzzz",                                 /* outright garbage */
            "for=\"203.0.113.1",                    /* unbalanced quote */
            "by=\"a\\",                             /* trailing backslash */
        };
        for (size_t i = 0; i < sizeof(non_yielding) / sizeof(non_yielding[0]);
             i++) {
            memset(&req, 0, sizeof(req));
            set_header(&req, "Forwarded", non_yielding[i]);
            set_header(&req, "X-Forwarded-For", "203.0.113.66");
            assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

            /* Header order on the wire does not change it either. */
            memset(&req, 0, sizeof(req));
            set_header(&req, "X-Forwarded-For", "203.0.113.66");
            set_header(&req, "Forwarded", non_yielding[i]);
            assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

            /* Nor does an X-Forwarded-For chain whose right-most hops
             * are trusted -- the shape a real proxy appends. */
            memset(&req, 0, sizeof(req));
            set_header(&req, "Forwarded", non_yielding[i]);
            set_header(&req, "X-Forwarded-For", "203.0.113.66, 10.0.0.2");
            assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        }

        /* An empty or OWS-only `Forwarded:` field is still a `Forwarded`
         * field: presence is tracked by forwarded_seen, not by whether
         * the combined buffer ended up non-empty. (The server trims a
         * field's OWS before collecting it, so " \t " arrives here as
         * the empty string -- test-pentest.sh's RT-67 tab-only case.) */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "");
        set_header(&req, "Forwarded", "");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* A split Forwarded whose own empty element stops the walk does
         * not fall through to X-Forwarded-For either (the split-empty
         * cases above assert the no-XFF version of this). */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9");
        set_header(&req, "Forwarded", "");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* Same for the cross-header quote-smuggling shapes, which have
         * failed closed since cycle0031 and must keep doing so now that
         * the no-fallback rule covers the rest. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=203.0.113.9, by=\"unclosed");
        set_header(&req, "Forwarded", "closed\"; for=10.0.0.1");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* POSITIVE CONTROLS -- the tightening must not cost anything the
         * old contract actually got right. */

        /* A Forwarded that does yield a hop still wins outright, with a
         * disagreeing X-Forwarded-For present. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=198.51.100.42");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.42") == 0);

        /* An all-trusted Forwarded chain still returns a hop of its own
         * (the left-most trusted one, the walk having run out of chain
         * rather than hit an untrusted hop) rather than reaching for
         * X-Forwarded-For -- it *did* yield something, so nothing here
         * changes. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=10.0.0.4, for=10.0.0.5");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "10.0.0.4") == 0);

        /* A Forwarded that stops the walk at an unparseable hop but has
         * already banked a trusted IPv4 hop to its right still returns
         * that hop: "yields a hop" is what matters, not "walked the
         * whole chain". (Pre-cycle0631 this case was spelled with an
         * IPv6 middle hop, which now resolves on its own; a zone index
         * is the shape that still stops the walk.) */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                  "for=203.0.113.9, for=\"[fe80::1%eth0]\", for=10.0.0.2");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "10.0.0.2") == 0);

        /* cycle0631: and the same chain with a *well-formed* IPv6 middle
         * hop resolves that hop instead, stepping past the trusted
         * 10.0.0.2 to its right and still never reaching the spoofed
         * 203.0.113.9 to its left or the client's X-Forwarded-For. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                  "for=203.0.113.9, for=\"[2001:db8::1]\", for=10.0.0.2");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);

        /* X-Forwarded-For alone -- no Forwarded field anywhere on the
         * request -- is completely untouched by this change. That is
         * the overwhelmingly common deployment and the one that must
         * not move. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.66, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.66") == 0);

        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        set_header(&req, "X-Debug", "1");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.66") == 0);

        /* A header merely *named* like Forwarded does not suppress
         * X-Forwarded-For: only the `Forwarded` field itself counts. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-Proto", "https");
        set_header(&req, "Forwarded-For", "for=1.2.3.4");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.66") == 0);

        /* Field-name matching is case-insensitive, as every protocol's
         * parser already normalises: `FORWARDED:` suppresses too.
         * (Spelled with a zone-indexed hop since cycle0631 -- the IPv6
         * hop this used to carry now resolves, which would no longer
         * demonstrate suppression.) */
        memset(&req, 0, sizeof(req));
        set_header(&req, "FORWARDED", "for=\"[fe80::1%eth0]\"");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));

        /* ...and a case-varied `FORWARDED:` carrying a resolvable IPv6
         * hop resolves it, so the case-insensitivity is pinned in both
         * directions. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "FoRwArDeD", "for=\"[2001:db8::2]\"");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::2") == 0);
    }

    /* --- 3d. cycle0431: forwarded_unresolved observability ---
     *
     * Section 3c above fixes *what* the resolver answers for a
     * non-yielding `Forwarded`; this fixes what the engine *reports*
     * about it. The 2.45.0 transition silently takes a client address
     * away from a whole class of deployment (a proxy emitting
     * `Forwarded` with no usable `for=`, carrying the client in a
     * separate X-Forwarded-For), and 2.45.0 shipped no way for an
     * operator to tell whether their deployment is in that class --
     * filed as remaining risk 1 of the cycle0231 report. The counter
     * published as `magnus_forwarded_unresolved_total` on /metrics is
     * that way.
     *
     * Negative and positive controls both, since a counter that never
     * moves and a counter that always moves are equally useless:
     *   NEGATIVE (must count) -- every non-yielding `Forwarded` shape,
     *     including the present-but-empty field and the
     *     unbalanced-quote (`forwarded_invalid`) one, with and without
     *     an X-Forwarded-For beside it.
     *   POSITIVE (must NOT count) -- a `Forwarded` that resolves a hop,
     *     a request with no `Forwarded` field at all whose
     *     X-Forwarded-For resolves, and -- the case most easily got
     *     wrong -- one with no `Forwarded` field whose X-Forwarded-For
     *     resolves *nothing* either: an XFF-only deployment must read a
     *     flat zero however badly its XFF parses, or the counter stops
     *     meaning "the transition touched me".
     *
     * The third condition from the contract -- a trusted direct peer --
     * cannot be exercised here, because it is the *caller* that gates
     * on it (magnus_realip_headers_trusted() in src/magnus.c, and the
     * magnus_realip_is_trusted_client() check in
     * magnus_quic_http_dispatch()); an untrusted peer never reaches
     * this function at all. tests/test-forwarded-unresolved.sh covers
     * it end to end with a PROXY v1 preamble declaring an untrusted
     * source. */
    {
        magnus_cidr_t trusted[1];
        magnus_http_request_t req;
        magnus_client_ip_t resolved;
        char v6_str[INET6_ADDRSTRLEN];
        uint64_t before;
        bool unresolved;

        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0]));

        /* The same shapes section 3c enumerates, re-stated here so a
         * future edit to one list cannot quietly stop testing the
         * other, plus the empty-field case (expressed through
         * collect_header() since set_header() would too). */
        static const char *const counted[] = {
            "proto=https;by=10.0.0.1",
            "for=2001:db8::1",                     /* bare: ':' not tchar */
            "for=\"[fe80::1%eth0]\"",              /* zone index */
            "for=\"[2001:db8::1]:0\"",             /* v6 bad port */
            "for=_hidden",
            "for=unknown",
            "for=\"203.0.113.1:0\"",
            "for=203.0.113.1; for=198.51.100.1",
            "zzzz",
            "for=\"203.0.113.1",                   /* forwarded_invalid */
        };

        /* NEGATIVE: one count per request, with and without an XFF. */
        for (size_t index = 0; index < sizeof(counted) / sizeof(counted[0]);
             index++) {
            for (int with_xff = 0; with_xff < 2; with_xff++) {
                before = magnus_realip_forwarded_unresolved_total();
                memset(&req, 0, sizeof(req));
                unresolved = false;
                set_header(&req, "Forwarded", counted[index]);
                if (with_xff)
                    set_header(&req, "X-Forwarded-For", "203.0.113.66");
                assert(!magnus_realip_resolve_headers_observed(
                           &req, trusted, 1, &resolved, &unresolved));
                assert(unresolved);
                assert(magnus_realip_forwarded_unresolved_total()
                       == before + 1);
            }
        }

        /* NEGATIVE: a present-but-empty `Forwarded:` field counts too --
         * the counter's presence test is `forwarded_seen`, exactly the
         * one the suppression itself uses (section 3c), so the two can
         * never disagree about what "present" means. */
        before = magnus_realip_forwarded_unresolved_total();
        memset(&req, 0, sizeof(req));
        unresolved = false;
        assert(collect_header(&req, "Forwarded", ""));
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(!magnus_realip_resolve_headers_observed(&req, trusted, 1,
                                                       &resolved,
                                                       &unresolved));
        assert(unresolved);
        assert(magnus_realip_forwarded_unresolved_total() == before + 1);

        /* POSITIVE: a `Forwarded` that resolves a hop. */
        before = magnus_realip_forwarded_unresolved_total();
        memset(&req, 0, sizeof(req));
        unresolved = false;
        set_header(&req, "Forwarded", "for=198.51.100.42");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers_observed(&req, trusted, 1,
                                                      &resolved,
                                                      &unresolved));
        assert(!unresolved);
        assert(magnus_realip_forwarded_unresolved_total() == before);

        /* POSITIVE: ...including an all-trusted chain, which does
         * resolve (section 3b) and so is not the transition's
         * population. */
        before = magnus_realip_forwarded_unresolved_total();
        memset(&req, 0, sizeof(req));
        unresolved = false;
        set_header(&req, "Forwarded", "for=10.0.0.4");
        assert(magnus_realip_resolve_headers_observed(&req, trusted, 1,
                                                      &resolved,
                                                      &unresolved));
        assert(!unresolved);
        assert(magnus_realip_forwarded_unresolved_total() == before);

        /* POSITIVE (cycle0631, the headline change to this counter): a
         * well-formed IPv6 `for=` hop MUST NOT count any more. It was
         * the counter's single commonest member -- a perfectly good
         * field naming a perfectly real client that the old IPv4-only
         * return type could not carry -- and now resolves, so a
         * deployment that is purely IPv6-behind-an-L7-proxy reads a flat
         * zero instead of counting every request.
         *
         * Every spelling that resolves is checked, so a future narrowing
         * of the parser shows up here as a counter regression and not
         * only as an attribution one. */
        {
            static const char *const resolving_v6[] = {
                "for=\"[2001:db8::1]\"",
                "for=\"[2001:DB8::1]:443\"",
                "for=\"[2001:0db8:0000:0000:0000:0000:0000:0001]\"",
                "for=\"2001:db8::1\"",
                "for=203.0.113.9, for=\"[2001:db8::1]\"",
                "for=203.0.113.9, for=\"[2001:db8::1]\", for=10.0.0.2",
                "for=\"[::ffff:198.51.100.7]\"",
            };
            for (size_t index = 0;
                 index < sizeof(resolving_v6) / sizeof(resolving_v6[0]);
                 index++) {
                for (int with_xff = 0; with_xff < 2; with_xff++) {
                    before = magnus_realip_forwarded_unresolved_total();
                    memset(&req, 0, sizeof(req));
                    unresolved = false;
                    set_header(&req, "Forwarded", resolving_v6[index]);
                    if (with_xff)
                        set_header(&req, "X-Forwarded-For", "203.0.113.66");
                    assert(magnus_realip_resolve_headers_observed(
                               &req, trusted, 1, &resolved, &unresolved));
                    assert(!unresolved);
                    assert(magnus_realip_forwarded_unresolved_total()
                           == before);
                    /* And the client's own X-Forwarded-For is still
                     * never what got adopted. */
                    magnus_client_ip_text(&resolved, v6_str, sizeof(v6_str));
                    assert(strcmp(v6_str, "203.0.113.66") != 0);
                }
            }
        }

        /* POSITIVE: no `Forwarded` field at all -- the XFF-only
         * deployment, resolving. */
        before = magnus_realip_forwarded_unresolved_total();
        memset(&req, 0, sizeof(req));
        unresolved = false;
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers_observed(&req, trusted, 1,
                                                      &resolved,
                                                      &unresolved));
        assert(!unresolved);
        assert(magnus_realip_forwarded_unresolved_total() == before);

        /* POSITIVE: no `Forwarded` field at all, whatever the
         * X-Forwarded-For does -- garbage, a zone index, absent
         * entirely, or (since cycle0631) an IPv6 chain that now resolves
         * perfectly well. The counter must not move either way: it
         * reports on `Forwarded` suppression, never on "resolution
         * failed" and never on a successful XFF resolution. */
        {
            static const char *const xff_only[] = {
                "2001:db8::1",                 /* resolves since cycle0631 */
                "zzzz",
                "",
                "203.0.113.66, 2001:db8::1",   /* resolves since cycle0631 */
                "fe80::1%eth0",                /* still resolves nothing */
                "203.0.113.66, fe80::1%eth0",
            };
            for (size_t index = 0;
                 index < sizeof(xff_only) / sizeof(xff_only[0]); index++) {
                before = magnus_realip_forwarded_unresolved_total();
                memset(&req, 0, sizeof(req));
                unresolved = false;
                if (xff_only[index][0] != '\0')
                    set_header(&req, "X-Forwarded-For", xff_only[index]);
                (void) magnus_realip_resolve_headers_observed(
                    &req, trusted, 1, &resolved, &unresolved);
                assert(!unresolved);
                assert(magnus_realip_forwarded_unresolved_total() == before);
            }
        }

        /* The re-entry latch: HTTP/2 resolves the same stream more than
         * once by design (magnus_h2_dispatch() runs a headers pass and
         * an END_STREAM pass), so a second call carrying the same latch
         * must not count a second time -- while a fresh latch, i.e. the
         * next request, must. */
        before = magnus_realip_forwarded_unresolved_total();
        memset(&req, 0, sizeof(req));
        unresolved = false;
        set_header(&req, "Forwarded", "for=\"[fe80::1%eth0]\"");
        for (int pass = 0; pass < 3; pass++) {
            assert(!magnus_realip_resolve_headers_observed(
                       &req, trusted, 1, &resolved, &unresolved));
            assert(unresolved);
        }
        assert(magnus_realip_forwarded_unresolved_total() == before + 1);
        unresolved = false;
        assert(!magnus_realip_resolve_headers_observed(&req, trusted, 1,
                                                       &resolved,
                                                       &unresolved));
        assert(magnus_realip_forwarded_unresolved_total() == before + 2);

        /* A NULL latch asks for resolution without observation -- what
         * the fuzz driver passes -- and counts nothing. */
        before = magnus_realip_forwarded_unresolved_total();
        assert(!magnus_realip_resolve_headers_observed(&req, trusted, 1,
                                                       &resolved, NULL));
        assert(magnus_realip_forwarded_unresolved_total() == before);

        /* And the plain resolver stays side-effect-free, so every other
         * section of this file (and every other caller that only wants
         * an address) cannot move the counter by accident. */
        before = magnus_realip_forwarded_unresolved_total();
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        assert(magnus_realip_forwarded_unresolved_total() == before);
    }

    /* --- 3e. cycle0631: the trust boundary *behind* an adopted IPv6
     * hop ---
     *
     * Section 3b pins that an IPv6 hop can now be the client. This pins
     * the other half: an IPv6 hop is a full participant in the
     * right-to-left walk, so a configured IPv6 `trusted_proxies` prefix
     * makes one a *proxy* to be stepped past, and no amount of
     * cross-family prefix makes one trusted by accident.
     *
     * The chain shape under test throughout is the real one -- client,
     * then one or more proxies appending to the right -- with the IPv6
     * proxies named by prefix the way an operator actually writes them.
     */
    {
        magnus_cidr_t trusted[3];
        magnus_http_request_t req;
        magnus_client_ip_t resolved;
        char ip_str[INET6_ADDRSTRLEN];

        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0]));
        assert(magnus_route_parse_cidr("2001:db8:ffff::/48", &trusted[1]));
        assert(magnus_route_parse_cidr("fd00::/8", &trusted[2]));

        /* An IPv6 hop inside a configured IPv6 prefix is a proxy: the
         * walk steps past it and keeps going left. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For",
                   "203.0.113.9, 2001:db8:ffff::5");
        assert(magnus_realip_resolve_headers(&req, trusted, 3, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.9") == 0);

        /* Mixed-family chain, both proxies trusted, IPv6 client: the
         * engine walks past an IPv6 proxy and an IPv4 proxy alike and
         * lands on the client. This is the shape the round exists for. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For",
                   "2001:db8::1, 2001:db8:ffff::5, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 3, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);
        assert(resolved.is_ipv6);

        /* Same, through `Forwarded`. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded",
                   "for=\"[2001:db8::1]\", for=\"[2001:db8:ffff::5]\", "
                   "for=10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 3, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8::1") == 0);

        /* A chain of nothing but trusted hops still returns its
         * left-most one, IPv6 included -- the walk ran out of chain
         * rather than hitting an untrusted hop. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For",
                   "fd00::1, 2001:db8:ffff::5, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 3, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "fd00::1") == 0);

        /* An IPv6 hop just *outside* the trusted prefix is the client,
         * not a proxy: /48 means /48. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For",
                   "203.0.113.9, 2001:db8:fffe::5, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 3, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "2001:db8:fffe::5") == 0);

        /* ::ffff:a.b.c.d is judged as the IPv4 address it denotes, so a
         * dual-stack proxy's own address matches the IPv4 prefix the
         * operator configured for it and the walk steps past it. One
         * client, one identity, whichever spelling arrived. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For",
                   "203.0.113.9, ::ffff:10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 3, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.9") == 0);

        /* Cross-family trust never leaks, in either direction: a default
         * route in one family confers nothing in the other. */
        {
            magnus_cidr_t all_v4[1];
            magnus_cidr_t all_v6[1];

            assert(magnus_route_parse_cidr("0.0.0.0/0", &all_v4[0]));
            assert(magnus_route_parse_cidr("::/0", &all_v6[0]));

            /* `0.0.0.0/0` trusts every IPv4 hop, so a chain of them is
             * walked to its left-most -- but the IPv6 hop in the middle
             * is NOT trusted by it and is returned as the client. */
            memset(&req, 0, sizeof(req));
            set_header(&req, "X-Forwarded-For",
                       "203.0.113.9, 2001:db8::1, 10.0.0.2");
            assert(magnus_realip_resolve_headers(&req, all_v4, 1, &resolved));
            magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
            assert(strcmp(ip_str, "2001:db8::1") == 0);

            /* `::/0` trusts every IPv6 hop, and nothing else: the
             * right-most IPv4 hop is immediately the client. */
            memset(&req, 0, sizeof(req));
            set_header(&req, "X-Forwarded-For",
                       "203.0.113.9, 2001:db8::1, 10.0.0.2");
            assert(magnus_realip_resolve_headers(&req, all_v6, 1, &resolved));
            magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
            assert(strcmp(ip_str, "10.0.0.2") == 0);

            /* ...and with the IPv4 tail removed, `::/0` walks past the
             * IPv6 hop onto the IPv4 one to its left. */
            memset(&req, 0, sizeof(req));
            set_header(&req, "X-Forwarded-For", "203.0.113.9, 2001:db8::1");
            assert(magnus_realip_resolve_headers(&req, all_v6, 1, &resolved));
            magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
            assert(strcmp(ip_str, "203.0.113.9") == 0);

            /* The same question asked directly of the trust predicate
             * the walk now uses, so the family rule is pinned at the
             * primitive and not only through a chain. */
            {
                magnus_client_ip_t v6_client;
                struct in6_addr raw;
                assert(inet_pton(AF_INET6, "2001:db8::1", &raw) == 1);
                v6_client = magnus_client_ip_from_v6(&raw);
                assert(!magnus_realip_is_trusted_client(all_v4, 1, v6_client));
                assert(magnus_realip_is_trusted_client(all_v6, 1, v6_client));
                assert(magnus_realip_is_trusted_client(trusted, 3,
                           magnus_client_ip_from_v4(
                               (struct in_addr) { .s_addr = htonl(0x0A000002) })));
                assert(!magnus_realip_is_trusted_client(all_v6, 1,
                           magnus_client_ip_from_v4(
                               (struct in_addr) { .s_addr = htonl(0x0A000002) })));
            }
        }

        /* An IPv6 hop is never adopted when there is nothing trusted to
         * have handed it over -- i.e. with no trusted_proxies at all the
         * resolver is not even consulted by the engine, and asked
         * directly with an empty list it answers the right-most hop,
         * which is the proxy, never a left-hand one a client wrote.
         * (The real gate is the caller's; see
         * tests/test-ipv6-realip.sh and
         * tests/test-forwarded-unresolved.sh for the end-to-end form.) */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "2001:db8::1, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, NULL, 0, &resolved));
        magnus_client_ip_text(&resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "10.0.0.2") == 0);
    }

    /* --- 4. PROXY Protocol v1 (Text) --- */
    {
        size_t consumed = 0;
        struct in_addr src_ip = {0};
        char ip_str[INET_ADDRSTRLEN];
        magnus_proxy_proto_result_t res;

        const char *v1_valid = "PROXY TCP4 192.168.1.100 10.0.0.1 54321 80\r\nGET / HTTP/1.1\r\n";
        res = magnus_proxy_proto_parse(v1_valid, strlen(v1_valid), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_OK);
        assert(consumed == strlen("PROXY TCP4 192.168.1.100 10.0.0.1 54321 80\r\n"));
        inet_ntop(AF_INET, &src_ip, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "192.168.1.100") == 0);

        /* PROXY UNKNOWN */
        const char *v1_unknown = "PROXY UNKNOWN\r\n";
        consumed = 0;
        src_ip.s_addr = 0x12345678;
        res = magnus_proxy_proto_parse(v1_unknown, strlen(v1_unknown), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_OK);
        assert(consumed == strlen(v1_unknown));
        assert(src_ip.s_addr == 0x12345678);

        /* Incomplete v1 */
        const char *v1_inc = "PROXY TCP4 192.168.1.100";
        res = magnus_proxy_proto_parse(v1_inc, strlen(v1_inc), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_INCOMPLETE);

        /* Malformed v1: invalid IP */
        const char *v1_bad_ip = "PROXY TCP4 999.999.999.999 10.0.0.1 1 2\r\n";
        res = magnus_proxy_proto_parse(v1_bad_ip, strlen(v1_bad_ip), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_ERROR);

        /* Malformed v1: missing fields */
        const char *v1_missing = "PROXY TCP4 10.0.0.1 10.0.0.2\r\n";
        res = magnus_proxy_proto_parse(v1_missing, strlen(v1_missing), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_ERROR);

        /* Cycle 2310 cross-review hardening: reject negative-wrap and signed
         * port tokens in PROXY v1 headers. */
        const char *v1_neg_port =
            "PROXY TCP4 1.2.3.4 5.6.7.8 -18446744073709551536 80\r\n";
        res = magnus_proxy_proto_parse(v1_neg_port, strlen(v1_neg_port),
                                       &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_ERROR);

        const char *v1_plus_port =
            "PROXY TCP4 1.2.3.4 5.6.7.8 54321 +80\r\n";
        res = magnus_proxy_proto_parse(v1_plus_port, strlen(v1_plus_port),
                                       &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_ERROR);
    }

    /* --- 5. PROXY Protocol v2 (Binary) --- */
    {
        size_t consumed = 0;
        struct in_addr src_ip = {0};
        char ip_str[INET_ADDRSTRLEN];
        magnus_proxy_proto_result_t res;

        /* Valid v2 PROXY AF_INET STREAM */
        unsigned char v2_packet[28] = {
            0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
            0x21, /* ver 2, cmd PROXY */
            0x11, /* AF_INET, STREAM */
            0x00, 0x0C, /* length 12 */
            192, 168, 50, 75, /* src_ip: 192.168.50.75 */
            10, 0, 0, 1,      /* dst_ip: 10.0.0.1 */
            0x1F, 0x90,       /* src_port: 8080 */
            0x00, 0x50        /* dst_port: 80 */
        };

        res = magnus_proxy_proto_parse((const char *) v2_packet, sizeof(v2_packet), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_OK);
        assert(consumed == 28);
        inet_ntop(AF_INET, &src_ip, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "192.168.50.75") == 0);

        /* Valid v2 LOCAL */
        unsigned char v2_local[16] = {
            0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
            0x20, /* ver 2, cmd LOCAL */
            0x00, /* AF_UNSPEC */
            0x00, 0x00
        };
        src_ip.s_addr = 0x87654321;
        res = magnus_proxy_proto_parse((const char *) v2_local, sizeof(v2_local), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_OK);
        assert(consumed == 16);
        assert(src_ip.s_addr == 0x87654321);

        /* Incomplete v2 */
        res = magnus_proxy_proto_parse((const char *) v2_packet, 20, &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_INCOMPLETE);

        /* Malformed version */
        v2_packet[12] = 0x11; /* ver 1 */
        res = magnus_proxy_proto_parse((const char *) v2_packet, sizeof(v2_packet), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_ERROR);
    }

    /* --- 6. Non-PROXY Streams --- */
    {
        size_t consumed = 0;
        struct in_addr src_ip = {0};
        magnus_proxy_proto_result_t res;

        const char *http_get = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
        res = magnus_proxy_proto_parse(http_get, strlen(http_get), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_NOT_PROXY);

        const char *http_post = "POST /api HTTP/1.1\r\nHost: example.com\r\n\r\n";
        res = magnus_proxy_proto_parse(http_post, strlen(http_post), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_NOT_PROXY);

        const unsigned char tls_client_hello[] = { 0x16, 0x03, 0x01, 0x00, 0xA0 };
        res = magnus_proxy_proto_parse((const char *) tls_client_hello, sizeof(tls_client_hello), &consumed, &src_ip);
        assert(res == MAGNUS_PROXY_PROTO_NOT_PROXY);
    }

    /* --- 7. PROXY protocol emission (magnus_proxy_proto_build) --- */
    {
        struct in_addr src_ip, dst_ip;
        unsigned char out[MAGNUS_PROXY_PROTO_BUILD_MAX];
        size_t length;

        inet_pton(AF_INET, "203.0.113.7", &src_ip);
        inet_pton(AF_INET, "10.0.0.5", &dst_ip);

        /* OFF: nothing built, regardless of buffer size. */
        length = magnus_proxy_proto_build(MAGNUS_PROXY_PROTOCOL_OFF, src_ip,
                                          54321, dst_ip, 443, out, sizeof(out));
        assert(length == 0);

        /* v1: exact text format, host-order decimal ports. */
        length = magnus_proxy_proto_build(MAGNUS_PROXY_PROTOCOL_V1, src_ip,
                                          54321, dst_ip, 443, out, sizeof(out));
        assert(length > 0);
        assert(memcmp(out, "PROXY TCP4 203.0.113.7 10.0.0.5 54321 443\r\n",
                      length) == 0);
        assert(length == strlen("PROXY TCP4 203.0.113.7 10.0.0.5 54321 443\r\n"));

        /* v1: buffer too small to hold the formatted line is reported as
         * 0, not a silent truncation. */
        length = magnus_proxy_proto_build(MAGNUS_PROXY_PROTOCOL_V1, src_ip,
                                          54321, dst_ip, 443, out, 8);
        assert(length == 0);

        /* v2: exact 28-byte binary layout, and -- the real correctness
         * property that matters -- feeding it straight into this same
         * file's own magnus_proxy_proto_parse() recovers the same source
         * address, proving the emitter and the (already-shipped,
         * roadmap 2b) receiver actually agree on the wire format rather
         * than just looking plausible in isolation. */
        length = magnus_proxy_proto_build(MAGNUS_PROXY_PROTOCOL_V2, src_ip,
                                          54321, dst_ip, 443, out, sizeof(out));
        assert(length == 28);
        {
            static const unsigned char expected_prefix[16] = {
                0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
                0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0x00, 0x0C
            };
            assert(memcmp(out, expected_prefix, sizeof(expected_prefix)) == 0);
            assert(memcmp(out + 16, &src_ip, 4) == 0);
            assert(memcmp(out + 20, &dst_ip, 4) == 0);
            assert(out[24] == (54321 >> 8) && out[25] == (54321 & 0xFF));
            assert(out[26] == (443 >> 8) && out[27] == (443 & 0xFF));
        }
        {
            size_t consumed = 0;
            struct in_addr parsed_src = {0};
            magnus_proxy_proto_result_t res = magnus_proxy_proto_parse(
                (const char *) out, length, &consumed, &parsed_src);
            assert(res == MAGNUS_PROXY_PROTO_OK);
            assert(consumed == length);
            assert(parsed_src.s_addr == src_ip.s_addr);
        }

        /* v2: buffer too small for the fixed 28-byte layout is reported
         * as 0. */
        length = magnus_proxy_proto_build(MAGNUS_PROXY_PROTOCOL_V2, src_ip,
                                          54321, dst_ip, 443, out, 27);
        assert(length == 0);
    }

    /* Cycle 2320 red-team: PROXY v1 must reject embedded NUL and bare LF/CR
     * inside the line before the terminating CRLF. */
    {
        size_t consumed = 0;
        struct in_addr src = {0};
        const char v1_nul_tcp4[] = "PROXY TCP4 1.2.3.4 5.6.7.8 80 80\0junk\r\n";
        const char v1_nul_unk[] = "PROXY UNKNOWN\0junk\r\n";
        const char v1_barelf[] = "PROXY TCP4 1.2.3.4 5.6.7.8\n80 80\r\n";
        const char v1_barecr[] = "PROXY TCP4 1.2.3.4 5.6.7.8\r80 80\r\n";
        assert(magnus_proxy_proto_parse(v1_nul_tcp4, sizeof(v1_nul_tcp4) - 1,
                                        &consumed, &src)
               == MAGNUS_PROXY_PROTO_ERROR);
        assert(magnus_proxy_proto_parse(v1_nul_unk, sizeof(v1_nul_unk) - 1,
                                        &consumed, &src)
               == MAGNUS_PROXY_PROTO_ERROR);
        assert(magnus_proxy_proto_parse(v1_barelf, sizeof(v1_barelf) - 1,
                                        &consumed, &src)
               == MAGNUS_PROXY_PROTO_ERROR);
        assert(magnus_proxy_proto_parse(v1_barecr, sizeof(v1_barecr) - 1,
                                        &consumed, &src)
               == MAGNUS_PROXY_PROTO_ERROR);
    }

    /* Cycle 0431 cross red-team: PROXY v1 single-SP, no leading-zero ports,
     * TCP6 field validation, UNKNOWN optional opaque text, 107-byte boundary;
     * PROXY v2 transport nibble and per-family minimum addr_len bounds. */
    {
        size_t consumed = 0;
        struct in_addr src = {0};

        /* Reject double SP, trailing SP, leading-zero ports, malformed TCP6. */
        const char *bad_v1[] = {
            "PROXY  TCP4 1.2.3.4 5.6.7.8 80 80\r\n",
            "PROXY TCP4  1.2.3.4 5.6.7.8 80 80\r\n",
            "PROXY TCP4 1.2.3.4  5.6.7.8 80 80\r\n",
            "PROXY TCP4 1.2.3.4 5.6.7.8 80 80 \r\n",
            "PROXY TCP4 1.2.3.4 5.6.7.8 080 80\r\n",
            "PROXY TCP4 1.2.3.4 5.6.7.8 80 00080\r\n",
            "PROXY TCP4 1.2.3.4 5.6.7.8 0 80\r\n",
            "PROXY TCP4 1.2.3.4 5.6.7.8 65536 80\r\n",
            "PROXY TCP6 GARBAGE\r\n",
            "PROXY TCP6\r\n",
            "PROXY TCP6 2001:db8::1 not-v6 1234 443\r\n",
            "PROXY TCP6 2001:db8::1 2001:db8::2 01234 443\r\n",
            "PROXY TCP6 2001:db8::1 2001:db8::2 1234 443 extra\r\n",
            "PROXY  UNKNOWN\r\n",
            "PROXY UNKNOWNX\r\n",
            NULL
        };
        for (size_t i = 0; bad_v1[i] != NULL; i++) {
            assert(magnus_proxy_proto_parse(bad_v1[i], strlen(bad_v1[i]),
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);
        }

        /* Valid TCP6 and UNKNOWN with trailing text stay accepted. */
        {
            const char *v1_tcp6 =
                "PROXY TCP6 2001:db8::1 2001:db8::2 12345 443\r\n";
            src.s_addr = 0x11223344;
            assert(magnus_proxy_proto_parse(v1_tcp6, strlen(v1_tcp6),
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(consumed == strlen(v1_tcp6));
            assert(src.s_addr == 0x11223344);

            const char *v1_unk_extra = "PROXY UNKNOWN 1.2.3.4 5.6.7.8 1 2\r\n";
            assert(magnus_proxy_proto_parse(v1_unk_extra, strlen(v1_unk_extra),
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(consumed == strlen(v1_unk_extra));
        }

        /* Exact 107-byte v1 line fits; 108-byte line is rejected. */
        {
            char line107[108];
            char line108[109];
            memcpy(line107, "PROXY UNKNOWN ", 14);
            memset(line107 + 14, 'x', 91);
            line107[105] = '\r';
            line107[106] = '\n';
            line107[107] = '\0';
            assert(magnus_proxy_proto_parse(line107, 107, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(consumed == 107);

            memcpy(line108, "PROXY UNKNOWN ", 14);
            memset(line108 + 14, 'x', 92);
            line108[106] = '\r';
            line108[107] = '\n';
            line108[108] = '\0';
            assert(magnus_proxy_proto_parse(line108, 108, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);
        }

        /* PROXY v2: bad transport nibbles, short addr_len for AF_INET6/AF_UNIX,
         * valid AF_INET6 (36B) and AF_UNIX (216B), and 1024 vs 1025 cap. */
        {
            static const unsigned char v2_sig[12] = {
                0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
                0x55, 0x49, 0x54, 0x0A
            };
            unsigned char pkt[16 + 1025];
            memset(pkt, 0, sizeof(pkt));
            memcpy(pkt, v2_sig, 12);

            /* AF_INET with invalid transport nibble 0x0F -> ERROR */
            pkt[12] = 0x21; pkt[13] = 0x1F; pkt[14] = 0x00; pkt[15] = 12;
            assert(magnus_proxy_proto_parse((const char *) pkt, 28,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* AF_UNSPEC with non-zero proto 0x01 -> ERROR */
            pkt[12] = 0x21; pkt[13] = 0x01; pkt[14] = 0x00; pkt[15] = 0;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* AF_INET6 with addr_len 35 (< 36) -> ERROR; 36 -> OK */
            pkt[12] = 0x21; pkt[13] = 0x21; pkt[14] = 0x00; pkt[15] = 35;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 35,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);
            pkt[15] = 36;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 36,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(consumed == 52);

            /* AF_UNIX with addr_len 215 (< 216) -> ERROR; 216 -> OK */
            pkt[12] = 0x21; pkt[13] = 0x31; pkt[14] = 0x00; pkt[15] = 215;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 215,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);
            pkt[15] = 216;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 216,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(consumed == 232);

            /* addr_len 1024 with valid PP2_TYPE_NOOP TLV (3 + 1021 = 1024) -> OK;
             * addr_len 1023 with valid NOOP TLV (3 + 1020 = 1023) -> OK;
             * addr_len 1025 -> ERROR. */
            memset(pkt + 16, 0, 1025);
            pkt[12] = 0x20; pkt[13] = 0x00; pkt[14] = 0x03; pkt[15] = 0xFF; /* 1023 */
            pkt[16] = 0x04; pkt[17] = 0x03; pkt[18] = 0xFC; /* NOOP len 1020 */
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 1023,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(consumed == 1039);

            pkt[14] = 0x04; pkt[15] = 0x00; /* 1024 */
            pkt[16] = 0x04; pkt[17] = 0x03; pkt[18] = 0xFD; /* NOOP len 1021 */
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 1024,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(consumed == 1040);

            pkt[14] = 0x04; pkt[15] = 0x01; /* 1025 */
            pkt[16] = 0x04; pkt[17] = 0x03; pkt[18] = 0xFE; /* NOOP len 1022 */
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 1025,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);
        }

        /* Cycle 0631 cross red-team: PROXY v2 TLV framing boundaries, unknown
         * TLVs, SSL TLV subfields, address/TLV total-length mismatches,
         * v1/v2 mixing, and byte-by-byte partial reception. */
        {
            static const unsigned char v2_sig[12] = {
                0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
                0x55, 0x49, 0x54, 0x0A
            };
            unsigned char pkt[512];

            /* Truncated TLV headers (1B and 2B trailing) across families -> ERROR */
            memset(pkt, 0, sizeof(pkt));
            memcpy(pkt, v2_sig, 12);
            pkt[12] = 0x21; pkt[13] = 0x11; pkt[14] = 0x00; pkt[15] = 13;
            pkt[28] = 0x04;
            assert(magnus_proxy_proto_parse((const char *) pkt, 29, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);
            pkt[15] = 14;
            assert(magnus_proxy_proto_parse((const char *) pkt, 30, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* AF_UNSPEC (0B addr) with 1B/2B truncated TLV -> ERROR */
            pkt[13] = 0x00; pkt[15] = 1;
            assert(magnus_proxy_proto_parse((const char *) pkt, 17, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);
            pkt[15] = 2;
            assert(magnus_proxy_proto_parse((const char *) pkt, 18, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* AF_INET6 (36B addr) + 1B trailing -> ERROR; + 3B zero-len TLV -> OK */
            pkt[13] = 0x21; pkt[15] = 37;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 37, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);
            pkt[15] = 39; pkt[52] = 0x04; pkt[53] = 0x00; pkt[54] = 0x00;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 39, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(consumed == 55);

            /* AF_UNIX (216B addr) + 1B trailing -> ERROR */
            pkt[13] = 0x31; pkt[15] = 217;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 217, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* LOCAL with AF_INET family and addr_len < 12 -> ERROR */
            pkt[12] = 0x20; pkt[13] = 0x11; pkt[15] = 8;
            assert(magnus_proxy_proto_parse((const char *) pkt, 24, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* TLV length overflow (declared len > remaining, and 0xFFFF) -> ERROR */
            memset(pkt + 16, 0, 64);
            pkt[12] = 0x21; pkt[13] = 0x11; pkt[14] = 0x00; pkt[15] = 16;
            pkt[28] = 0x01; pkt[29] = 0x00; pkt[30] = 2; pkt[31] = 'h'; /* needs 5B, only 4B */
            assert(magnus_proxy_proto_parse((const char *) pkt, 32, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);
            pkt[29] = 0xFF; pkt[30] = 0xFF;
            assert(magnus_proxy_proto_parse((const char *) pkt, 32, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* Trailing 1B garbage after a valid TLV -> ERROR */
            pkt[15] = 16;
            pkt[28] = 0x04; pkt[29] = 0x00; pkt[30] = 0x00; pkt[31] = 0x99;
            assert(magnus_proxy_proto_parse((const char *) pkt, 32, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* Unknown TLV types (AWS 0xEA, custom 0xE0) with valid framing -> OK */
            memset(pkt + 16, 0, 64);
            pkt[12] = 0x21; pkt[13] = 0x11; pkt[14] = 0x00; pkt[15] = 12 + 7;
            pkt[16] = 203; pkt[17] = 0; pkt[18] = 113; pkt[19] = 9;
            pkt[28] = 0xEA; pkt[29] = 0x00; pkt[30] = 4; /* 4-byte unknown payload */
            pkt[31] = 'v'; pkt[32] = 'p'; pkt[33] = 'c'; pkt[34] = '1';
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 19, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);
            assert(consumed == 35);
            assert(ntohl(src.s_addr) == 0xCB007109u);

            /* PP2_TYPE_CRC32C (0x03): len==4 with valid Castagnoli CRC-32C
             * over [0..total_len) with the 4-byte checksum zeroed -> OK;
             * bad checksum, 1-bit flip in header/addr/TLV, duplicate CRC32C
             * TLV, and len==3/5 -> ERROR. */
            {
                /* Independent reference CRC-32C helper (RFC 3720 check value
                 * for "123456789" == 0xE3069283). */
                const unsigned char check_vec[9] = "123456789";
                uint32_t check_crc = 0xFFFFFFFFu;
                for (size_t i = 0; i < 9; i++) {
                    check_crc ^= check_vec[i];
                    for (int b = 0; b < 8; b++)
                        check_crc = (check_crc >> 1)
                            ^ (0x82F63B78u & (0u - (check_crc & 1u)));
                }
                assert((check_crc ^ 0xFFFFFFFFu) == 0xE3069283u);

                /* Build AF_INET + unknown TLV (0xEA "vpc1") + PP2_TYPE_CRC32C. */
                memset(pkt + 16, 0, 64);
                pkt[12] = 0x21; pkt[13] = 0x11;
                pkt[14] = 0x00; pkt[15] = 12 + 7 + 7;
                pkt[16] = 203; pkt[17] = 0; pkt[18] = 113; pkt[19] = 9;
                pkt[28] = 0xEA; pkt[29] = 0x00; pkt[30] = 4;
                pkt[31] = 'v'; pkt[32] = 'p'; pkt[33] = 'c'; pkt[34] = '1';
                pkt[35] = 0x03; pkt[36] = 0x00; pkt[37] = 4;
                pkt[38] = 0; pkt[39] = 0; pkt[40] = 0; pkt[41] = 0;
                size_t total = 16 + 12 + 7 + 7;
                uint32_t crc = 0xFFFFFFFFu;
                for (size_t i = 0; i < total; i++) {
                    crc ^= pkt[i];
                    for (int b = 0; b < 8; b++)
                        crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
                }
                crc ^= 0xFFFFFFFFu;
                pkt[38] = (unsigned char) ((crc >> 24) & 0xFF);
                pkt[39] = (unsigned char) ((crc >> 16) & 0xFF);
                pkt[40] = (unsigned char) ((crc >> 8) & 0xFF);
                pkt[41] = (unsigned char) (crc & 0xFF);
                assert(magnus_proxy_proto_parse((const char *) pkt, total,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_OK);
                assert(consumed == total);
                assert(ntohl(src.s_addr) == 0xCB007109u);

                /* Single-bit flip in checksum -> ERROR */
                pkt[41] ^= 0x01;
                assert(magnus_proxy_proto_parse((const char *) pkt, total,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);
                pkt[41] ^= 0x01;

                /* Single-bit flip in source IP -> ERROR */
                pkt[19] ^= 0x01;
                assert(magnus_proxy_proto_parse((const char *) pkt, total,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);
                pkt[19] ^= 0x01;

                /* Single-bit flip in sibling TLV payload -> ERROR */
                pkt[31] ^= 0x01;
                assert(magnus_proxy_proto_parse((const char *) pkt, total,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);
                pkt[31] ^= 0x01;

                /* Duplicate PP2_TYPE_CRC32C TLV -> ERROR */
                pkt[15] = 12 + 7 + 7;
                pkt[28] = 0x03; pkt[29] = 0x00; pkt[30] = 4;
                pkt[31] = 0; pkt[32] = 0; pkt[33] = 0; pkt[34] = 0;
                assert(magnus_proxy_proto_parse((const char *) pkt, total,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);

                /* Wrong CRC32C TLV lengths (3 and 5) -> ERROR */
                pkt[15] = 12 + 6;
                pkt[28] = 0x03; pkt[29] = 0x00; pkt[30] = 3;
                assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 18,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);
                pkt[15] = 12 + 8;
                pkt[28] = 0x03; pkt[29] = 0x00; pkt[30] = 5;
                assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 20,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);
            }

            /* PP2_TYPE_UNIQUE_ID (0x05): len==128 OK; len==129 ERROR */
            memset(pkt + 28, 0, 200);
            pkt[15] = (unsigned char) (12 + 3 + 128);
            pkt[28] = 0x05; pkt[29] = 0x00; pkt[30] = 128;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 12 + 3 + 128,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);
            pkt[15] = (unsigned char) (12 + 3 + 129);
            pkt[28] = 0x05; pkt[29] = 0x00; pkt[30] = 129;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 12 + 3 + 129,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* PP2_TYPE_SSL (0x20): len < 5 -> ERROR; len == 5 -> OK */
            for (unsigned ssl_len = 0; ssl_len < 5; ssl_len++) {
                memset(pkt + 28, 0, 32);
                pkt[15] = (unsigned char) (12 + 3 + ssl_len);
                pkt[28] = 0x20; pkt[29] = 0x00; pkt[30] = (unsigned char) ssl_len;
                assert(magnus_proxy_proto_parse((const char *) pkt,
                                                16 + 12 + 3 + ssl_len,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);
            }
            memset(pkt + 28, 0, 32);
            pkt[15] = 12 + 3 + 5;
            pkt[28] = 0x20; pkt[29] = 0x00; pkt[30] = 5; pkt[31] = 0x01;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 20, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_OK);

            /* PP2_TYPE_SSL with valid nested sub-TLVs (VERSION + CN) -> OK,
             * plus byte-by-byte partial reception with coalesced HTTP. */
            memset(pkt + 28, 0, 64);
            {
                /* SSL TLV: 5B header + VERSION(3+7="TLSv1.3") + CN(3+4="test") = 22B */
                unsigned char *t = pkt + 28;
                size_t ssl_body_len = 5 + (3 + 7) + (3 + 4);
                size_t hdr_len = 16 + 12 + 3 + ssl_body_len;
                pkt[14] = 0; pkt[15] = (unsigned char) (12 + 3 + ssl_body_len);
                t[0] = 0x20; t[1] = 0; t[2] = (unsigned char) ssl_body_len;
                t[3] = 0x07; /* client flags */
                /* verify = 0 */
                t[8] = 0x21; t[9] = 0; t[10] = 7; memcpy(t + 11, "TLSv1.3", 7);
                t[18] = 0x22; t[19] = 0; t[20] = 4; memcpy(t + 21, "test", 4);
                memcpy(pkt + hdr_len, "GET / HTTP/1.1\r\n", 16);

                for (size_t part = 0; part < hdr_len; part++) {
                    assert(magnus_proxy_proto_parse((const char *) pkt, part,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_INCOMPLETE);
                }
                assert(magnus_proxy_proto_parse((const char *) pkt, hdr_len + 16,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_OK);
                assert(consumed == hdr_len);
            }

            /* PP2_TYPE_SSL: truncated sub-TLV, sub-TLV overflow, nested 0x20 -> ERROR */
            memset(pkt + 28, 0, 32);
            pkt[15] = 12 + 3 + 6; /* 5B SSL + 1B truncated sub-TLV */
            pkt[28] = 0x20; pkt[29] = 0; pkt[30] = 6; pkt[31] = 0x01; pkt[36] = 0x21;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 21, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            pkt[15] = 12 + 3 + 9; /* sub-TLV declares len=50 inside 4B left */
            pkt[30] = 9; pkt[36] = 0x21; pkt[37] = 0; pkt[38] = 50;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 24, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            pkt[15] = 12 + 3 + 13; /* nested PP2_TYPE_SSL (0x20) inside SSL */
            pkt[30] = 13; pkt[36] = 0x20; pkt[37] = 0; pkt[38] = 5;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 28, &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* Cycle 1225 cross red-team: PP2_TYPE_CRC32C placement variants.
             * 1. PP2_TYPE_CRC32C (0x03) inside PP2_TYPE_SSL sub-TLVs must
             *    always fail closed (bogus checksum, wrong length, or even
             *    alongside a valid top-level CRC32C). */
            memset(pkt + 28, 0, 64);
            pkt[12] = 0x21; pkt[13] = 0x11; pkt[14] = 0;
            pkt[15] = 12 + 3 + 12; /* SSL(5 + CRC32C(3+4)) */
            pkt[28] = 0x20; pkt[29] = 0; pkt[30] = 12; pkt[31] = 0x01;
            pkt[36] = 0x03; pkt[37] = 0; pkt[38] = 4;
            pkt[39] = 0xDE; pkt[40] = 0xAD; pkt[41] = 0xBE; pkt[42] = 0xEF;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 12 + 15,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* Wrong-length 0x03 inside SSL sub-TLVs -> ERROR */
            pkt[15] = 12 + 3 + 10;
            pkt[30] = 10; pkt[36] = 0x03; pkt[37] = 0; pkt[38] = 2;
            assert(magnus_proxy_proto_parse((const char *) pkt, 16 + 12 + 13,
                                            &consumed, &src)
                   == MAGNUS_PROXY_PROTO_ERROR);

            /* 2. Top-level PP2_TYPE_CRC32C BEFORE PP2_TYPE_SSL -> OK when
             *    valid, ERROR on 1-bit flip inside trailing SSL sub-TLV. */
            {
                unsigned char *t = pkt + 28;
                size_t ssl_body = 5 + 3 + 7; /* client+verify + VERSION("TLSv1.3") */
                size_t total = 16 + 12 + 7 + (3 + ssl_body);
                memset(pkt + 16, 0, 64);
                pkt[12] = 0x21; pkt[13] = 0x11;
                pkt[14] = 0; pkt[15] = (unsigned char) (12 + 7 + 3 + ssl_body);
                pkt[16] = 198; pkt[17] = 51; pkt[18] = 100; pkt[19] = 42;
                t[0] = 0x03; t[1] = 0; t[2] = 4; /* CRC32C first */
                t[7] = 0x20; t[8] = 0; t[9] = (unsigned char) ssl_body;
                t[10] = 0x01;
                t[15] = 0x21; t[16] = 0; t[17] = 7; memcpy(t + 18, "TLSv1.3", 7);
                uint32_t crc = 0xFFFFFFFFu;
                for (size_t i = 0; i < total; i++) {
                    crc ^= pkt[i];
                    for (int b = 0; b < 8; b++)
                        crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
                }
                crc ^= 0xFFFFFFFFu;
                t[3] = (unsigned char) ((crc >> 24) & 0xFF);
                t[4] = (unsigned char) ((crc >> 16) & 0xFF);
                t[5] = (unsigned char) ((crc >> 8) & 0xFF);
                t[6] = (unsigned char) (crc & 0xFF);
                assert(magnus_proxy_proto_parse((const char *) pkt, total,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_OK);
                assert(consumed == total);
                assert(ntohl(src.s_addr) == 0xC633642Au);

                /* Bit flip in trailing SSL sub-TLV payload -> ERROR */
                pkt[total - 1] ^= 0x01;
                assert(magnus_proxy_proto_parse((const char *) pkt, total,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);
                pkt[total - 1] ^= 0x01;
            }

            /* 3. Valid top-level CRC32C on LOCAL (0x20) AF_UNSPEC -> OK;
             *    corrupted -> ERROR. */
            {
                size_t total = 16 + 7;
                memset(pkt + 16, 0, 16);
                pkt[12] = 0x20; pkt[13] = 0x00; pkt[14] = 0; pkt[15] = 7;
                pkt[16] = 0x03; pkt[17] = 0; pkt[18] = 4;
                uint32_t crc = 0xFFFFFFFFu;
                for (size_t i = 0; i < total; i++) {
                    crc ^= pkt[i];
                    for (int b = 0; b < 8; b++)
                        crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
                }
                crc ^= 0xFFFFFFFFu;
                pkt[19] = (unsigned char) ((crc >> 24) & 0xFF);
                pkt[20] = (unsigned char) ((crc >> 16) & 0xFF);
                pkt[21] = (unsigned char) ((crc >> 8) & 0xFF);
                pkt[22] = (unsigned char) (crc & 0xFF);
                assert(magnus_proxy_proto_parse((const char *) pkt, total,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_OK);
                pkt[22] ^= 0x01;
                assert(magnus_proxy_proto_parse((const char *) pkt, total,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);
            }

            /* 4. 2.37.0 sibling variants: CRC32C in the middle (ALPN -> CRC32C
             *    -> SSL -> NOOP), CRC32C-like bytes inside opaque TLVs (NOOP /
             *    UNIQUE_ID / unknown 0xEE), duplicate CRC32C separated by NOOP,
             *    nested 0x03 as 2nd SSL sub-TLV and inside 2nd SSL TLV, and
             *    LOCAL+AF_INET / AF_INET6 / max-1024B CRC32C boundary. */
            {
                unsigned char big[1048];
                memcpy(big, v2_sig, 12);

                /* 4a. ALPN(0x01) -> CRC32C(0x03) -> SSL(0x20) -> NOOP(0x04) */
                {
                    unsigned char tlvs[64];
                    size_t pos = 0;
                    tlvs[pos++] = 0x01; tlvs[pos++] = 0; tlvs[pos++] = 2;
                    tlvs[pos++] = 'h'; tlvs[pos++] = '2';
                    size_t crc_off = pos + 3;
                    tlvs[pos++] = 0x03; tlvs[pos++] = 0; tlvs[pos++] = 4;
                    tlvs[pos++] = 0; tlvs[pos++] = 0; tlvs[pos++] = 0; tlvs[pos++] = 0;
                    tlvs[pos++] = 0x20; tlvs[pos++] = 0; tlvs[pos++] = 5 + 3 + 2;
                    tlvs[pos++] = 0x01; tlvs[pos++] = 0; tlvs[pos++] = 0; tlvs[pos++] = 0; tlvs[pos++] = 0;
                    tlvs[pos++] = 0x21; tlvs[pos++] = 0; tlvs[pos++] = 2; tlvs[pos++] = '1'; tlvs[pos++] = '3';
                    /* NOOP carrying bytes that look like a CRC32C TLV */
                    tlvs[pos++] = 0x04; tlvs[pos++] = 0; tlvs[pos++] = 7;
                    tlvs[pos++] = 0x03; tlvs[pos++] = 0; tlvs[pos++] = 4;
                    tlvs[pos++] = 0xDE; tlvs[pos++] = 0xAD; tlvs[pos++] = 0xBE; tlvs[pos++] = 0xEF;

                    memset(big + 12, 0, 16);
                    big[12] = 0x21; big[13] = 0x11;
                    big[14] = (unsigned char) (((12 + pos) >> 8) & 0xFF);
                    big[15] = (unsigned char) ((12 + pos) & 0xFF);
                    big[16] = 198; big[17] = 51; big[18] = 100; big[19] = 9;
                    memcpy(big + 28, tlvs, pos);
                    size_t total = 28 + pos;
                    uint32_t crc = 0xFFFFFFFFu;
                    for (size_t i = 0; i < total; i++) {
                        crc ^= big[i];
                        for (int b = 0; b < 8; b++)
                            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
                    }
                    crc ^= 0xFFFFFFFFu;
                    big[28 + crc_off]     = (unsigned char) ((crc >> 24) & 0xFF);
                    big[28 + crc_off + 1] = (unsigned char) ((crc >> 16) & 0xFF);
                    big[28 + crc_off + 2] = (unsigned char) ((crc >> 8) & 0xFF);
                    big[28 + crc_off + 3] = (unsigned char) (crc & 0xFF);
                    assert(magnus_proxy_proto_parse((const char *) big, total,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_OK);
                    assert(consumed == total);
                    /* Flipping 1 bit inside trailing NOOP fails CRC32C */
                    big[total - 1] ^= 0x01;
                    assert(magnus_proxy_proto_parse((const char *) big, total,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_ERROR);
                    /* Flipping 1 bit inside leading ALPN fails CRC32C */
                    big[total - 1] ^= 0x01;
                    big[31] ^= 0x01;
                    assert(magnus_proxy_proto_parse((const char *) big, total,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_ERROR);
                }

                /* 4b. Duplicate CRC32C separated by NOOP -> ERROR */
                {
                    memset(big + 12, 0, 48);
                    big[12] = 0x21; big[13] = 0x11; big[15] = 12 + 7 + 4 + 7;
                    big[28] = 0x03; big[29] = 0; big[30] = 4;
                    big[35] = 0x04; big[36] = 0; big[37] = 1; big[38] = 0x00;
                    big[39] = 0x03; big[40] = 0; big[41] = 4;
                    assert(magnus_proxy_proto_parse((const char *) big, 16 + 12 + 18,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_ERROR);
                }

                /* 4c. Nested 0x03 as 2nd sub-TLV inside SSL -> ERROR */
                {
                    memset(big + 12, 0, 64);
                    big[12] = 0x21; big[13] = 0x11;
                    big[15] = 12 + 3 + (5 + 5 + 7);
                    big[28] = 0x20; big[29] = 0; big[30] = 5 + 5 + 7;
                    big[31] = 0x01;
                    big[36] = 0x21; big[37] = 0; big[38] = 2; big[39] = '1'; big[40] = '3';
                    big[41] = 0x03; big[42] = 0; big[43] = 4;
                    assert(magnus_proxy_proto_parse((const char *) big, 16 + 12 + 20,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_ERROR);
                }

                /* 4d. Clean 1st SSL TLV + 2nd SSL TLV containing nested 0x03 -> ERROR */
                {
                    memset(big + 12, 0, 64);
                    big[12] = 0x21; big[13] = 0x11;
                    big[15] = 12 + 8 + 15;
                    big[28] = 0x20; big[29] = 0; big[30] = 5; big[31] = 0x01;
                    big[36] = 0x20; big[37] = 0; big[38] = 12; big[39] = 0x01;
                    big[44] = 0x03; big[45] = 0; big[46] = 4;
                    assert(magnus_proxy_proto_parse((const char *) big, 16 + 12 + 23,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_ERROR);
                }

                /* 4e. Max addr_len=1024 (total_len=1040) with CRC32C at very end */
                {
                    memset(big + 12, 0, 1028);
                    big[12] = 0x21; big[13] = 0x11;
                    big[14] = (1024 >> 8) & 0xFF; big[15] = 1024 & 0xFF;
                    big[16] = 198; big[17] = 51; big[18] = 100; big[19] = 88;
                    /* 1024 - 12 (addr) - 7 (CRC32C) = 1005 bytes of NOOP (3 hdr + 1002 val) */
                    big[28] = 0x04;
                    big[29] = (1002 >> 8) & 0xFF; big[30] = 1002 & 0xFF;
                    big[28 + 1005] = 0x03; big[28 + 1006] = 0; big[28 + 1007] = 4;
                    uint32_t crc = 0xFFFFFFFFu;
                    for (size_t i = 0; i < 1040; i++) {
                        crc ^= big[i];
                        for (int b = 0; b < 8; b++)
                            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
                    }
                    crc ^= 0xFFFFFFFFu;
                    big[1036] = (unsigned char) ((crc >> 24) & 0xFF);
                    big[1037] = (unsigned char) ((crc >> 16) & 0xFF);
                    big[1038] = (unsigned char) ((crc >> 8) & 0xFF);
                    big[1039] = (unsigned char) (crc & 0xFF);
                    assert(magnus_proxy_proto_parse((const char *) big, 1040,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_OK);
                    assert(consumed == 1040);
                    assert(ntohl(src.s_addr) == 0xC6336458u);
                    big[1039] ^= 0x80;
                    assert(magnus_proxy_proto_parse((const char *) big, 1040,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_ERROR);
                }

                /* 4f. LOCAL (0x20) + AF_INET (0x11) with valid CRC32C preserves
                 *     out_src_ip; AF_INET6 (0x21 0x21) with CRC32C succeeds. */
                {
                    struct in_addr orig = { .s_addr = htonl(0x7F000001u) };
                    memset(big + 12, 0, 64);
                    big[12] = 0x20; big[13] = 0x11; big[15] = 12 + 7;
                    big[16] = 203; big[17] = 0; big[18] = 113; big[19] = 5;
                    big[28] = 0x03; big[29] = 0; big[30] = 4;
                    uint32_t crc = 0xFFFFFFFFu;
                    for (size_t i = 0; i < 35; i++) {
                        crc ^= big[i];
                        for (int b = 0; b < 8; b++)
                            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
                    }
                    crc ^= 0xFFFFFFFFu;
                    big[31] = (unsigned char) ((crc >> 24) & 0xFF);
                    big[32] = (unsigned char) ((crc >> 16) & 0xFF);
                    big[33] = (unsigned char) ((crc >> 8) & 0xFF);
                    big[34] = (unsigned char) (crc & 0xFF);
                    src = orig;
                    assert(magnus_proxy_proto_parse((const char *) big, 35,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_OK);
                    assert(src.s_addr == orig.s_addr);

                    memset(big + 12, 0, 64);
                    big[12] = 0x21; big[13] = 0x21; big[15] = 36 + 7;
                    big[52] = 0x03; big[53] = 0; big[54] = 4;
                    crc = 0xFFFFFFFFu;
                    for (size_t i = 0; i < 59; i++) {
                        crc ^= big[i];
                        for (int b = 0; b < 8; b++)
                            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
                    }
                    crc ^= 0xFFFFFFFFu;
                    big[55] = (unsigned char) ((crc >> 24) & 0xFF);
                    big[56] = (unsigned char) ((crc >> 16) & 0xFF);
                    big[57] = (unsigned char) ((crc >> 8) & 0xFF);
                    big[58] = (unsigned char) (crc & 0xFF);
                    assert(magnus_proxy_proto_parse((const char *) big, 59,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_OK);
                    big[58] ^= 0x01;
                    assert(magnus_proxy_proto_parse((const char *) big, 59,
                                                    &consumed, &src)
                           == MAGNUS_PROXY_PROTO_ERROR);
                }
            }

            /* v1/v2 mixing -> ERROR */
            {
                unsigned char mix1[32];
                memcpy(mix1, "PROXY ", 6);
                memcpy(mix1 + 6, v2_sig, 12);
                assert(magnus_proxy_proto_parse((const char *) mix1, 18,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);

                unsigned char mix2[64];
                memcpy(mix2, v2_sig, 12);
                memcpy(mix2 + 12, "TCP4 1.2.3.4 5.6.7.8 80 80\r\n", 28);
                assert(magnus_proxy_proto_parse((const char *) mix2, 40,
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_ERROR);
            }

            /* Byte-by-byte partial reception of v1 + coalesced HTTP */
            {
                const char *v1_full =
                    "PROXY TCP4 198.51.100.7 10.0.0.1 12345 443\r\nGET / HTTP/1.1\r\n";
                size_t v1_hdr = strlen("PROXY TCP4 198.51.100.7 10.0.0.1 12345 443\r\n");
                for (size_t part = 0; part < v1_hdr; part++) {
                    assert(magnus_proxy_proto_parse(v1_full, part, &consumed, &src)
                           == MAGNUS_PROXY_PROTO_INCOMPLETE);
                }
                assert(magnus_proxy_proto_parse(v1_full, strlen(v1_full),
                                                &consumed, &src)
                       == MAGNUS_PROXY_PROTO_OK);
                assert(consumed == v1_hdr);
            }
        }
    }

    /* 2.45 cross-verification: exhaustive 256-byte RFC 9110 tchar check and
     * residual Forwarded unquoted/quoted parameter boundary & XFF suppression. */
    {
        magnus_cidr_t trusted[1];
        magnus_http_request_t req;
        magnus_client_ip_t resolved;
        size_t tchar_count = 0;

        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0]));
        for (unsigned c = 0; c < 256; c++) {
            bool is_alnum = (c >= '0' && c <= '9')
                || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
            bool is_punct = (c != 0) && (strchr("!#$%&'*+-.^_`|~", (int) c) != NULL);
            bool expected = is_alnum || is_punct;
            assert(magnus_http_token_char((unsigned char) c) == expected);
            if (expected) tchar_count++;
        }
        assert(tchar_count == 77);

        static const char *const residual_bad[] = {
            "for=203.0.113.9, by=foo\\bar; for=10.0.0.1",
            "for=203.0.113.9, by=foo\\; for=10.0.0.1",
            "for=203.0.113.9, by=a\"b\"; for=10.0.0.1",
            "for=203.0.113.9, by=a:b; for=10.0.0.1",
            "for=203.0.113.9, by=a[b]; for=10.0.0.1",
            "for=203.0.113.9, by\\x=1; for=10.0.0.1",
            "for=203.0.113.9, \"for\"=10.0.0.1",
            "for=203.0.113.9, by=\"a\\\"b\"c; for=10.0.0.1",
            "for=203.0.113.9, by=\"a\\\x7f" "b\"; for=10.0.0.1",
            "for=203.0.113.9, by=\"a\\\x0b" "b\"; for=10.0.0.1",
            "for=203.0.113.9, by=a\x80" "b; for=10.0.0.1",
            "for=203.0.113.9, by=a\x9f" "b; for=10.0.0.1",
            "for=203.0.113.9, by=a\xff" "b; for=10.0.0.1",
            "for=203.0.113.9, by=a\xe2\x80\x8b" "b; for=10.0.0.1",
            "for=203.0.113.9, by=a\xe3\x80\x80" "b; for=10.0.0.1",
            "for=\"\"",
            NULL
        };
        for (size_t i = 0; residual_bad[i] != NULL; i++) {
            memset(&req, 0, sizeof(req));
            set_header(&req, "Forwarded", residual_bad[i]);
            set_header(&req, "X-Forwarded-For", "198.51.100.77");
            assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        }

        /* Mixed-case split Forwarded + XFF fails closed. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "FoRwArDeD", "for=203.0.113.9");
        set_header(&req, "FORWARDED", "");
        set_header(&req, "X-Forwarded-For", "198.51.100.77");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
    }

    printf("test-realip: ok\n");
    return 0;
}
