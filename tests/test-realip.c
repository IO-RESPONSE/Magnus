#include "magnus_realip.h"
#include "magnus_config.h"
#include "magnus_http.h"
#include "magnus_route.h"

#include <arpa/inet.h>
#include <assert.h>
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
        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0].network, &trusted[0].prefix_length));
        assert(magnus_route_parse_cidr("172.16.0.0/12", &trusted[1].network, &trusted[1].prefix_length));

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
        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0].network, &trusted[0].prefix_length));
        assert(magnus_route_parse_cidr("127.0.0.1/32", &trusted[1].network, &trusted[1].prefix_length));

        magnus_http_request_t req;
        struct in_addr resolved;
        char ip_str[INET_ADDRSTRLEN];

        /* Single untrusted hop */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.195");
        assert(magnus_realip_resolve_headers(&req, trusted, 2, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.195") == 0);

        /* Untrusted client, trusted proxy: walk right-to-left */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.195, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 2, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.195") == 0);

        /* Spoofing defense: spoofed 1.1.1.1, real client 203.0.113.195, LB 10.0.0.2 */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "1.1.1.1, 203.0.113.195, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 2, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.195") == 0);

        /* IP with port */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.50:443, 10.0.0.2:8080");
        assert(magnus_realip_resolve_headers(&req, trusted, 2, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.50") == 0);

        /* All trusted hops -> returns leftmost candidate */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "10.0.0.1, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 2, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "10.0.0.1") == 0);
    }

    /* --- 3. Forwarded (RFC 7239) Resolution --- */
    {
        magnus_cidr_t trusted[1];
        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0].network, &trusted[0].prefix_length));

        magnus_http_request_t req;
        struct in_addr resolved;
        char ip_str[INET_ADDRSTRLEN];

        /* Plain Forwarded */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=198.51.100.17;proto=http;by=10.0.0.1, for=10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.17") == 0);

        /* Quoted Forwarded with port */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"198.51.100.22:1234\", for=\"10.0.0.5\"");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.22") == 0);

        /* Precedence: Forwarded wins over X-Forwarded-For */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=198.51.100.99");
        set_header(&req, "X-Forwarded-For", "203.0.113.88");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.99") == 0);
    }

    /* --- 3b. cycle1031 H-2: all occurrences, no 191-byte truncation, and
     * the explicit Forwarded-vs-XFF coexistence policy --- */
    {
        magnus_cidr_t trusted[1];
        magnus_http_request_t req;
        struct in_addr resolved;
        char ip_str[INET_ADDRSTRLEN];
        char chain[MAGNUS_HTTP_FORWARDED_MAX * 2];
        size_t at;
        int hop;

        assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted[0].network,
                                       &trusted[0].prefix_length));

        /* A second X-Forwarded-For field used to be invisible: resolution
         * saw only the first, so a client could append its own spoofed
         * field (or push the proxy-appended hops into one) and keep the
         * left-most, client-controlled hop as the resolved address. Both
         * fields are now one chain, walked right to left. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "1.1.1.1");
        set_header(&req, "X-Forwarded-For", "203.0.113.7, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.7") == 0);

        /* Same for Forwarded. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=1.1.1.1");
        set_header(&req, "Forwarded", "for=198.51.100.7, for=10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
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
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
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
            inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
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
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.42") == 0);

        /* Field order on the wire does not change that precedence. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        set_header(&req, "Forwarded", "for=198.51.100.42");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.42") == 0);

        /* Nor does spreading either header over several fields. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        set_header(&req, "Forwarded", "for=10.0.0.4");
        set_header(&req, "Forwarded", "for=198.51.100.42, for=10.0.0.5");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "198.51.100.42") == 0);

        /* Fallback is only for a Forwarded that yields nothing parseable
         * at all (IPv6-only, no `for=`, garbage) -- then, and only then,
         * X-Forwarded-For is read. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "proto=https;by=10.0.0.1");
        set_header(&req, "X-Forwarded-For", "203.0.113.66, 10.0.0.2");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.66") == 0);

        memset(&req, 0, sizeof(req));
        set_header(&req, "Forwarded", "for=\"[2001:db8::1]\"");
        set_header(&req, "X-Forwarded-For", "203.0.113.66");
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.66") == 0);

        /* Neither header present: nothing resolved, caller keeps the
         * direct peer. */
        memset(&req, 0, sizeof(req));
        set_header(&req, "X-Debug", "1");
        assert(!magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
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

    printf("test-realip: ok\n");
    return 0;
}
