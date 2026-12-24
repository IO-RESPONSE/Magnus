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
        at = (size_t) snprintf(chain, sizeof(chain), "1.1.1.1");
        for (hop = 1; hop <= 24; hop++)
            at += (size_t) snprintf(chain + at, sizeof(chain) - at,
                                    ", 10.0.0.%d", hop);
        snprintf(chain + at, sizeof(chain) - at, ", 203.0.113.251, 10.0.0.99");
        assert(strlen(chain) > sizeof(req.headers[0].value));
        assert(collect_header(&req, "X-Forwarded-For", chain));
        assert(magnus_realip_resolve_headers(&req, trusted, 1, &resolved));
        inet_ntop(AF_INET, &resolved, ip_str, sizeof(ip_str));
        assert(strcmp(ip_str, "203.0.113.251") == 0);

        /* The combined buffer's own ceiling is fail-closed, not
         * truncating: collection refuses, and the protocols answer 431. */
        memset(&req, 0, sizeof(req));
        at = (size_t) snprintf(chain, sizeof(chain), "203.0.113.1");
        for (hop = 0; hop < 80; hop++)
            at += (size_t) snprintf(chain + at, sizeof(chain) - at,
                                    ", 203.0.113.%d", 2 + (hop % 250));
        assert(strlen(chain) >= MAGNUS_HTTP_FORWARDED_MAX);
        assert(!collect_header(&req, "X-Forwarded-For", chain));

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

    printf("test-realip: ok\n");
    return 0;
}
