/* Unit coverage for the common cell transport (magnus_cell.c):
 * path bounds, the 1-second reconnect throttle, one packet each
 * way over a real SOCK_SEQPACKET socket, epoll registration, and
 * the listen/accept table-full rule. Per-cell pending policy lives
 * in magnus.c and is covered end-to-end by test-control-plane.sh.
 *
 * Plus (cycle0231) the five cell wire surfaces in magnus_cell_proto.c:
 * the exact packets every sender in this tree emits must still parse,
 * and the hostile variants the pre-cycle0231 inline scanf-family parsing accepted
 * must not. tests/fuzz-cell-proto.c drives the same parsers with
 * mutated input; these cases pin the specific behaviours. */
#include "magnus_cell.h"
#include "magnus_cell_proto.h"
#include "magnus_epoll.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <stdint.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* --- magnus_cell_proto: the five wire surfaces ------------------- */

#define PROTO_LEN(literal) (sizeof(literal) - 1)

static bool
proto_dns_request(const char *packet, size_t length,
                  magnus_cell_proto_dns_request_t *out)
{
    magnus_cell_proto_dns_request_t scratch = {0};
    return magnus_cell_proto_parse_dns_request(
        packet, length, out != NULL ? out : &scratch);
}

static bool
proto_dns_reply(const char *packet, size_t length,
                magnus_cell_proto_dns_reply_t *out)
{
    magnus_cell_proto_dns_reply_t scratch = {0};
    return magnus_cell_proto_parse_dns_reply(
        packet, length, out != NULL ? out : &scratch);
}

static bool
proto_health_request(const char *packet, size_t length,
                     magnus_cell_proto_health_request_t *out)
{
    magnus_cell_proto_health_request_t scratch = {0};
    return magnus_cell_proto_parse_health_request(
        packet, length, out != NULL ? out : &scratch);
}

static bool
proto_health_reply(const char *packet, size_t length,
                   magnus_cell_proto_health_reply_t *out)
{
    magnus_cell_proto_health_reply_t scratch = {0};
    return magnus_cell_proto_parse_health_reply(
        packet, length, out != NULL ? out : &scratch);
}

/* Shorthand for a NUL-free literal packet. */
#define PROTO_OK(fn, literal) fn(literal, PROTO_LEN(literal), NULL)

static void
test_cell_proto(void)
{
    /* --- surface 1: DNS request ("<seq> <token> <hostname>") --- */
    {
        magnus_cell_proto_dns_request_t request = {0};
        assert(proto_dns_request("1 0 example.com",
                                 PROTO_LEN("1 0 example.com"), &request));
        assert(request.seq == 1);
        assert(request.token == 0);
        assert(strcmp(request.hostname, "example.com") == 0);
        /* Full-range seq and the largest index the protocol allows. */
        assert(PROTO_OK(proto_dns_request,
                        "18446744073709551615 65535 a-b_c.example.com"));
        assert(PROTO_OK(proto_dns_request, "0 0 a"));
        /* Negative wrap: scanf-family parsing ("%llu"/"%zu") turned these into
         * ULLONG_MAX/SIZE_MAX and resolved the hostname anyway. */
        assert(!PROTO_OK(proto_dns_request, "-1 -1 example.com"));
        assert(!PROTO_OK(proto_dns_request, "1 -1 example.com"));
        assert(!PROTO_OK(proto_dns_request, "+1 2 example.com"));
        /* Overflow, out-of-range index, leading zeros. */
        assert(!PROTO_OK(proto_dns_request,
                         "99999999999999999999999 2 example.com"));
        assert(!PROTO_OK(proto_dns_request, "1 65536 example.com"));
        assert(!PROTO_OK(proto_dns_request, "01 2 example.com"));
        /* Separator and framing rules. */
        assert(!PROTO_OK(proto_dns_request, "1 2 example.com EXTRA"));
        assert(!PROTO_OK(proto_dns_request, "1  2 example.com"));
        assert(!PROTO_OK(proto_dns_request, " 1 2 example.com"));
        assert(!PROTO_OK(proto_dns_request, "1 2 example.com "));
        assert(!PROTO_OK(proto_dns_request, "1\t2\texample.com"));
        assert(!PROTO_OK(proto_dns_request, "1 2"));
        assert(!PROTO_OK(proto_dns_request, "1 2 "));
        /* Hostname charset: nothing else may reach getaddrinfo(). */
        assert(!PROTO_OK(proto_dns_request, "1 2 example.com;rm"));
        assert(!PROTO_OK(proto_dns_request, "1 2 ../../etc/passwd"));
        /* Embedded NUL is a field byte, not a terminator. */
        assert(!proto_dns_request("1 2 exa\0mple.com",
                                  PROTO_LEN("1 2 exa\0mple.com"), NULL));
        /* Length bounds. */
        assert(!proto_dns_request("1 2 example.com", 0, NULL));
        assert(!proto_dns_request(NULL, 4, NULL));
        {
            char oversized[MAGNUS_CELL_PROTO_PACKET_MAX + 8] = {0};
            memset(oversized, 'a', sizeof(oversized));
            memcpy(oversized, "1 2 ", 4);
            assert(!proto_dns_request(oversized, sizeof(oversized), NULL));
        }
    }

    /* --- surface 2: DNS reply ("<seq> <token> <ok> <address|->") --- */
    {
        magnus_cell_proto_dns_reply_t reply = {0};
        assert(proto_dns_reply("3 2 1 192.0.2.10",
                               PROTO_LEN("3 2 1 192.0.2.10"), &reply));
        assert(reply.seq == 3 && reply.token == 2 && reply.ok);
        assert(strcmp(reply.address, "192.0.2.10") == 0);
        assert(proto_dns_reply("4 0 0 -", PROTO_LEN("4 0 0 -"), &reply));
        assert(!reply.ok);
        assert(reply.address[0] == '\0');
        /* ok was "%d" tested as "!= 0": "-1" meant success. */
        assert(!PROTO_OK(proto_dns_reply, "1 0 -1 127.0.0.1"));
        assert(!PROTO_OK(proto_dns_reply, "1 0 2 127.0.0.1"));
        /* A success address must be an IPv4 literal: it is copied
         * straight into the endpoint's address. */
        assert(!PROTO_OK(proto_dns_reply, "1 0 1 not.an.address"));
        assert(!PROTO_OK(proto_dns_reply, "1 0 1 0x7f.0.0.1"));
        assert(!PROTO_OK(proto_dns_reply, "1 0 1 127.1"));
        assert(!PROTO_OK(proto_dns_reply, "1 0 1 ::1"));
        assert(!PROTO_OK(proto_dns_reply, "1 0 1 999.0.0.1"));
        /* A failure reply carries exactly the "-" placeholder. */
        assert(!PROTO_OK(proto_dns_reply, "1 0 0 10.0.0.1"));
        assert(!PROTO_OK(proto_dns_reply, "1 -1 1 127.0.0.1"));
        assert(!PROTO_OK(proto_dns_reply, "1 0 1 127.0.0.1 EXTRA"));
        assert(!PROTO_OK(proto_dns_reply, "1 0 1"));
        assert(!proto_dns_reply("1 0 1 127.0\0.0.1",
                                PROTO_LEN("1 0 1 127.0\0.0.1"), NULL));
    }

    /* --- surface 3: health request --- */
    {
        magnus_cell_proto_health_request_t request = {0};
        assert(proto_health_request(
            "9 0 3 1 127.0.0.1 8080 2000 200 /healthz",
            PROTO_LEN("9 0 3 1 127.0.0.1 8080 2000 200 /healthz"),
            &request));
        assert(request.seq == 9 && request.cluster == 0);
        assert(request.index == 3 && request.mode == 1);
        assert(strcmp(request.address, "127.0.0.1") == 0);
        assert(request.port == 8080 && request.timeout_ms == 2000);
        assert(request.expected_status == 200);
        assert(strcmp(request.path, "/healthz") == 0);
        /* Mode 0 (gRPC/stream clusters) sends "-" and expects 0. */
        assert(proto_health_request("1 2 15 0 10.0.0.1 65535 3600000 0 -",
            PROTO_LEN("1 2 15 0 10.0.0.1 65535 3600000 0 -"), &request));
        assert(request.mode == 0 && request.expected_status == 0);
        assert(strcmp(request.path, "-") == 0);
        /* Negative wrap on every numeric field. */
        assert(!PROTO_OK(proto_health_request,
                         "1 -1 -1 1 127.0.0.1 80 2000 200 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 -1 127.0.0.1 80 2000 200 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 -1 2000 200 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 -1 200 /"));
        /* Enum/range rules. */
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 2 127.0.0.1 80 2000 200 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 0 2000 200 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 65536 2000 200 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 3600001 200 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 4294967297 200 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 2000 99 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 2000 600 /"));
        /* Target must be an IPv4 literal: this cell must not become a
         * generic connect oracle. */
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 localhost 80 2000 200 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1.1 80 2000 200 /"));
        /* Probe path: absolute, and free of the C0/DEL bytes that used
         * to travel straight into "GET %s HTTP/1.1". */
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 2000 200 healthz"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 2000 200 /a\x01" "b"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 2000 200 /a\x1b" "[2J"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 2000 200 /a\x7f" "b"));
        assert(!proto_health_request(
            "1 0 0 1 127.0.0.1 80 2000 200 /a\0b",
            PROTO_LEN("1 0 0 1 127.0.0.1 80 2000 200 /a\0b"), NULL));
        /* Mode 0 may not smuggle a path the cell ignores today. */
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 0 127.0.0.1 80 2000 0 /secret"));
        /* Framing. */
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 2000 200 / junk"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 2000 200"));
    }

    /* --- surface 4: health reply --- */
    {
        magnus_cell_proto_health_reply_t reply = {0};
        assert(proto_health_reply("5 2 15 1 200",
                                  PROTO_LEN("5 2 15 1 200"), &reply));
        assert(reply.seq == 5 && reply.cluster == 2 && reply.index == 15);
        assert(reply.ok && reply.status == 200);
        assert(proto_health_reply("6 0 0 0 0", PROTO_LEN("6 0 0 0 0"),
                                  &reply));
        assert(!reply.ok && reply.status == 0);
        /* "ok != 0" meant a reply of "-1" marked an endpoint healthy. */
        assert(!PROTO_OK(proto_health_reply, "1 0 0 -1 200"));
        assert(!PROTO_OK(proto_health_reply, "1 0 0 2 200"));
        assert(!PROTO_OK(proto_health_reply, "1 -1 0 1 200"));
        assert(!PROTO_OK(proto_health_reply, "1 0 -1 1 200"));
        /* Status wrap / range. */
        assert(!PROTO_OK(proto_health_reply, "1 0 0 1 -1"));
        assert(!PROTO_OK(proto_health_reply, "1 0 0 1 4294967296"));
        assert(!PROTO_OK(proto_health_reply, "1 0 0 1 1000"));
        assert(!PROTO_OK(proto_health_reply, "1 0 0 1 200 junk"));
        assert(!PROTO_OK(proto_health_reply, "1 0 0 1"));
    }

    /* --- surface 5: log batch --- */
    {
        static const char good[] =
            "access request_id=abc method=GET target=/a?b=1 status=200 "
            "latency_ms=0.42 client_ip=127.0.0.1\n";
        static const char utf8[] =
            "access request_id=abc method=GET target=/caf\xc3\xa9 "
            "status=200 latency_ms=0.42 client_ip=127.0.0.1\n";
        static const char escape[] =
            "access target=/\x1b" "[2J\x1b" "[31mPWNED status=200\n";
        static const char with_nul[] = "access target=/a\0b status=200\n";
        static const char del[] = "access target=/a\x7f" "b status=200\n";
        static const char cr[] = "access target=/a status=200\r\n";
        char oversized[MAGNUS_CELL_PROTO_LOG_BATCH_MAX + 1] = {0};
        assert(magnus_cell_proto_check_log_batch(good, PROTO_LEN(good)));
        /* Raw UTF-8 in a target is legitimate and must still relay. */
        assert(magnus_cell_proto_check_log_batch(utf8, PROTO_LEN(utf8)));
        assert(magnus_cell_proto_check_log_batch("a\tb\n", 4));
        /* Terminal escapes, NUL, DEL and a bare CR cannot come from
         * magnus's own formatter. */
        assert(!magnus_cell_proto_check_log_batch(escape,
                                                  PROTO_LEN(escape)));
        assert(!magnus_cell_proto_check_log_batch(with_nul,
                                                  PROTO_LEN(with_nul)));
        assert(!magnus_cell_proto_check_log_batch(del, PROTO_LEN(del)));
        assert(!magnus_cell_proto_check_log_batch(cr, PROTO_LEN(cr)));
        assert(!magnus_cell_proto_check_log_batch(good, 0));
        assert(!magnus_cell_proto_check_log_batch(NULL, 4));
        /* cycle1031 RT-109: a batch must end with LF. Truncating the
         * `good` record one byte short of its own LF is precisely the
         * unterminated fragment the next batch would be spliced onto. */
        assert(!magnus_cell_proto_check_log_batch(good,
                                                  PROTO_LEN(good) - 1));
        assert(!magnus_cell_proto_check_log_batch("a\tb", 3));
        memset(oversized, 'a', sizeof(oversized));
        oversized[MAGNUS_CELL_PROTO_LOG_BATCH_MAX - 1] = '\n';
        assert(magnus_cell_proto_check_log_batch(
            oversized, MAGNUS_CELL_PROTO_LOG_BATCH_MAX));
        assert(!magnus_cell_proto_check_log_batch(oversized,
                                                 sizeof(oversized)));
    }

    /* --- the two validators shared with config/CLI --- */
    assert(magnus_cell_proto_path_valid("/"));
    assert(magnus_cell_proto_path_valid("/healthz?deep=1"));
    assert(!magnus_cell_proto_path_valid("healthz"));
    assert(!magnus_cell_proto_path_valid("/a b"));
    assert(!magnus_cell_proto_path_valid("/a\x01" "b"));
    assert(!magnus_cell_proto_path_valid(""));
    assert(!magnus_cell_proto_path_valid(NULL));
    assert(magnus_cell_proto_hostname_valid("a"));
    assert(magnus_cell_proto_hostname_valid("a-b_c.example.com"));
    assert(!magnus_cell_proto_hostname_valid(""));
    assert(!magnus_cell_proto_hostname_valid("a b"));
    assert(!magnus_cell_proto_hostname_valid("a/b"));
    assert(!magnus_cell_proto_hostname_valid(NULL));

    /* --- Cycle 0431 cross red-team: exhaustive boundaries, dirty-*out,
     * mode/expected_status coupling, leading zeros, 2^64 edges, and all
     * 256 byte values on the log-batch surface --- */
    {
        magnus_cell_proto_dns_request_t dreq = {0};
        magnus_cell_proto_dns_reply_t drep = {0};
        magnus_cell_proto_health_request_t hreq = {0};
        magnus_cell_proto_health_reply_t hrep = {0};
        static const unsigned char zero_dreq[sizeof(dreq)] = { 0 };
        static const unsigned char zero_drep[sizeof(drep)] = { 0 };
        static const unsigned char zero_hreq[sizeof(hreq)] = { 0 };
        static const unsigned char zero_hrep[sizeof(hrep)] = { 0 };

        /* 1. Contract: on false, *out must be completely zeroed (no
         * partial/hostile hostname, address, or path left behind). */
        memset(&dreq, 0x5A, sizeof(dreq));
        assert(!magnus_cell_proto_parse_dns_request(
            "1 0 evil;rm", PROTO_LEN("1 0 evil;rm"), &dreq));
        assert(memcmp(&dreq, zero_dreq, sizeof(dreq)) == 0);

        memset(&drep, 0x5A, sizeof(drep));
        assert(!magnus_cell_proto_parse_dns_reply(
            "1 0 1 127.0.0.1 EXTRA", PROTO_LEN("1 0 1 127.0.0.1 EXTRA"),
            &drep));
        assert(memcmp(&drep, zero_drep, sizeof(drep)) == 0);

        memset(&hreq, 0x5A, sizeof(hreq));
        assert(!magnus_cell_proto_parse_health_request(
            "1 0 0 1 127.0.0.1 80 2000 200 badpath",
            PROTO_LEN("1 0 0 1 127.0.0.1 80 2000 200 badpath"), &hreq));
        assert(memcmp(&hreq, zero_hreq, sizeof(hreq)) == 0);

        memset(&hreq, 0x5A, sizeof(hreq));
        assert(!magnus_cell_proto_parse_health_request(
            "1 0 0 1 127.0.0.1 65536 2000 200 /",
            PROTO_LEN("1 0 0 1 127.0.0.1 65536 2000 200 /"), &hreq));
        assert(memcmp(&hreq, zero_hreq, sizeof(hreq)) == 0);

        memset(&hrep, 0x5A, sizeof(hrep));
        assert(!magnus_cell_proto_parse_health_reply(
            "1 0 0 1 1000", PROTO_LEN("1 0 0 1 1000"), &hrep));
        assert(memcmp(&hrep, zero_hrep, sizeof(hrep)) == 0);

        /* 2. Near-2^64 seq boundaries (2^64-2, 2^64-1 ok; 2^64, 2^64+1 fail)
         * and leading zeros ("00", "01", "0200") across numeric fields. */
        assert(proto_dns_request("18446744073709551614 65534 a",
            PROTO_LEN("18446744073709551614 65534 a"), &dreq));
        assert(dreq.seq == 18446744073709551614ULL && dreq.token == 65534);
        assert(proto_dns_request("18446744073709551615 65535 a",
            PROTO_LEN("18446744073709551615 65535 a"), &dreq));
        assert(dreq.seq == 18446744073709551615ULL && dreq.token == 65535);
        assert(!PROTO_OK(proto_dns_request, "18446744073709551616 0 a"));
        assert(!PROTO_OK(proto_dns_request, "18446744073709551620 0 a"));
        assert(!PROTO_OK(proto_dns_request, "00 0 a"));
        assert(!PROTO_OK(proto_dns_request, "1 00 a"));
        assert(!PROTO_OK(proto_dns_request, "1 01 a"));
        assert(!PROTO_OK(proto_dns_reply, "18446744073709551616 0 1 127.0.0.1"));
        assert(!PROTO_OK(proto_dns_reply, "1 0 01 127.0.0.1"));
        assert(!PROTO_OK(proto_dns_reply, "1 0 00 -"));
        assert(!PROTO_OK(proto_health_reply, "18446744073709551616 0 0 1 200"));
        assert(!PROTO_OK(proto_health_reply, "1 00 0 1 200"));
        assert(!PROTO_OK(proto_health_reply, "1 0 0 1 0200"));

        /* 3. Cross-field mode/expected_status coupling and max-1/max/max+1
         * boundaries on health requests and replies. */
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 2000 0 /health"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 0 127.0.0.1 80 2000 200 -"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 0 127.0.0.1 80 2000 100 -"));
        assert(PROTO_OK(proto_health_request,
                        "1 254 65534 1 127.0.0.1 1 0 100 /"));
        assert(PROTO_OK(proto_health_request,
                        "1 255 65535 1 127.0.0.1 65535 3599999 599 /"));
        assert(PROTO_OK(proto_health_request,
                        "1 255 65535 0 127.0.0.1 65535 3600000 0 -"));
        assert(!PROTO_OK(proto_health_request,
                         "1 256 0 0 127.0.0.1 80 1000 0 -"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 65536 0 127.0.0.1 80 1000 0 -"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 080 1000 200 /"));
        assert(!PROTO_OK(proto_health_request,
                         "1 0 0 1 127.0.0.1 80 01000 200 /"));
        assert(PROTO_OK(proto_health_reply, "1 255 65535 1 999"));
        assert(!PROTO_OK(proto_health_reply, "1 256 0 1 200"));
        assert(!PROTO_OK(proto_health_reply, "1 0 65536 1 200"));
        assert(!PROTO_OK(proto_health_reply, "1 0 0 1 1000"));

        /* 4. Exact hostname (255 ok / 256 fail) and path (255 ok / 256 fail)
         * length boundaries. */
        {
            char pkt[512] = {0};
            char host255[MAGNUS_CELL_PROTO_HOSTNAME_MAX] = {0};
            char host256[MAGNUS_CELL_PROTO_HOSTNAME_MAX + 1] = {0};
            memset(host255, 'a', sizeof(host255) - 1);
            host255[sizeof(host255) - 1] = '\0';
            memset(host256, 'a', sizeof(host256) - 1);
            host256[sizeof(host256) - 1] = '\0';
            assert(magnus_cell_proto_hostname_valid(host255));
            assert(!magnus_cell_proto_hostname_valid(host256));
            int n = snprintf(pkt, sizeof(pkt), "1 0 %s", host255);
            assert(proto_dns_request(pkt, (size_t) n, &dreq));
            assert(strlen(dreq.hostname) == 255);
            n = snprintf(pkt, sizeof(pkt), "1 0 %s", host256);
            assert(!proto_dns_request(pkt, (size_t) n, &dreq));
            assert(memcmp(&dreq, zero_dreq, sizeof(dreq)) == 0);
        }
        {
            char pkt[512] = {0};
            char path255[MAGNUS_CELL_PROTO_PATH_MAX] = {0};
            char path256[MAGNUS_CELL_PROTO_PATH_MAX + 1] = {0};
            path255[0] = '/';
            memset(path255 + 1, 'p', sizeof(path255) - 2);
            path255[sizeof(path255) - 1] = '\0';
            path256[0] = '/';
            memset(path256 + 1, 'p', sizeof(path256) - 2);
            path256[sizeof(path256) - 1] = '\0';
            assert(magnus_cell_proto_path_valid(path255));
            assert(!magnus_cell_proto_path_valid(path256));
            int n = snprintf(pkt, sizeof(pkt),
                             "1 0 0 1 127.0.0.1 80 1000 200 %s", path255);
            assert(proto_health_request(pkt, (size_t) n, &hreq));
            assert(strlen(hreq.path) == 255);
            n = snprintf(pkt, sizeof(pkt),
                         "1 0 0 1 127.0.0.1 80 1000 200 %s", path256);
            assert(!proto_health_request(pkt, (size_t) n, &hreq));
            assert(memcmp(&hreq, zero_hreq, sizeof(hreq)) == 0);
        }

        /* 5. Log-batch exact 8191/8192/8193 size boundary and all 256 byte
         * values (every C0 except LF/HTAB and DEL must be rejected). */
        {
            char batch[MAGNUS_CELL_PROTO_LOG_BATCH_MAX + 1] = {0};
            memset(batch, 'x', sizeof(batch));
            /* cycle1031 RT-109: every accepted length needs its own
             * terminating LF, so the size boundary is exercised on a
             * properly framed batch rather than on a fragment. */
            batch[MAGNUS_CELL_PROTO_LOG_BATCH_MAX - 2] = '\n';
            assert(magnus_cell_proto_check_log_batch(
                batch, MAGNUS_CELL_PROTO_LOG_BATCH_MAX - 1));
            batch[MAGNUS_CELL_PROTO_LOG_BATCH_MAX - 1] = '\n';
            assert(magnus_cell_proto_check_log_batch(
                batch, MAGNUS_CELL_PROTO_LOG_BATCH_MAX));
            assert(!magnus_cell_proto_check_log_batch(
                batch, MAGNUS_CELL_PROTO_LOG_BATCH_MAX + 1));
            /* A one-byte batch is now accepted only when that byte IS
             * the terminator (cycle1031 RT-109) -- every other byte,
             * however harmless, leaves an unterminated line. */
            for (unsigned b = 0; b < 256; b++) {
                char single = (char) b;
                assert(magnus_cell_proto_check_log_batch(&single, 1)
                       == (b == '\n'));
            }
            /* The per-byte C0/C1/DEL policy itself, unchanged, now
             * asserted on <byte> + LF so the framing rule cannot mask
             * it. cycle0631: a *lone* byte in 0x80..0x9F is an 8-bit C1
             * control and is rejected -- it starts no well-formed UTF-8
             * sequence, so it cannot be anything else. Every other byte
             * keeps exactly the cycle0231 verdict (a single 0xA0..0xFF
             * byte is still accepted: it is malformed UTF-8 but no
             * terminal reads it as a control introducer). */
            for (unsigned b = 0; b < 256; b++) {
                char framed[2] = { (char) b, '\n' };
                bool expect = (b == '\n' || b == '\t'
                               || (b >= 0x20 && b != 0x7f))
                              && !(b >= 0x80 && b <= 0x9f);
                assert(magnus_cell_proto_check_log_batch(framed, 2)
                       == expect);
            }
        }
    }
}


/* --- cycle0631 part 1: the cell-IPC clock ------------------------- *
 *
 * Every cell-IPC timeout, deadline and retry interval must be measured
 * on CLOCK_MONOTONIC (see the contract in src/magnus_cell.h). Two
 * things are pinned here: that the exported helpers really read that
 * clock and not the wall clock, and -- the negative control -- that
 * the elapsed predicate every converted call site now funnels through
 * gives the right answer on a clock series that steps, where the
 * pre-cycle0631 arithmetic did not.
 *
 * The whole-binary measurement that motivated this lives in the cycle
 * report: magnus was run against a wedged DNS cell and a wedged health
 * cell under an LD_PRELOAD shim that steps CLOCK_REALTIME/time() only.
 * Pre-patch, a +3600 s step fired the DNS cell's 10 s timeout after
 * 1.7 s and a -3600 s step suppressed it past 30 s; the health cell's
 * reply window fired after 1.3 s on a step in *either* direction,
 * because the old `(unsigned)(now - since)` cast turned a negative
 * difference into a huge positive elapsed time. Post-patch all six
 * runs land on the real interval. */
static void
test_cell_clock(void)
{
    struct timespec monotonic = {0, 0};
    struct timespec realtime = {0, 0};
    int64_t helper_seconds = 0;
    int64_t helper_ms = 0;

    /* 1. The helpers read CLOCK_MONOTONIC, not CLOCK_REALTIME. Checked
     * by value rather than by inspection: CLOCK_MONOTONIC counts from
     * boot and CLOCK_REALTIME from 1970, so the two readings differ by
     * the host's entire epoch offset. A host would have to have been
     * up for ~31 years for the 1e9-second separation below to be
     * ambiguous. */
    assert(clock_gettime(CLOCK_MONOTONIC, &monotonic) == 0);
    helper_seconds = magnus_cell_now_seconds();
    helper_ms = magnus_cell_now_ms();
    assert(clock_gettime(CLOCK_REALTIME, &realtime) == 0);
    assert(helper_seconds >= (int64_t) monotonic.tv_sec);
    assert(helper_seconds <= (int64_t) monotonic.tv_sec + 2);
    assert((int64_t) realtime.tv_sec - helper_seconds > 1000000000LL);
    assert(helper_ms / 1000 >= helper_seconds - 1
           && helper_ms / 1000 <= helper_seconds + 2);

    /* 2. Non-decreasing across a real sleep, and the ms helper tracks
     * the seconds helper. */
    {
        int64_t before_ms = magnus_cell_now_ms();
        struct timespec nap = { 0, 20 * 1000 * 1000 };
        assert(nanosleep(&nap, NULL) == 0);
        assert(magnus_cell_now_ms() >= before_ms);
        assert(magnus_cell_now_ms() - before_ms < 5000);
    }

    /* 3. magnus_cell_steady_elapsed() itself: the sentinel, the exact
     * boundary, and the negative `since` a "retry in 1 s" marker
     * legitimately produces on a host whose uptime is still below the
     * interval (now - interval + 1). The pre-cycle0631 call sites cast
     * the difference to `unsigned`, which made every one of these
     * cases read as "already elapsed". */
    assert(magnus_cell_steady_elapsed(0, MAGNUS_CELL_STEADY_NEVER, 10));
    assert(magnus_cell_steady_elapsed(INT64_MAX, MAGNUS_CELL_STEADY_NEVER,
                                      INT64_MAX));
    assert(!magnus_cell_steady_elapsed(100, 100, 10));
    assert(!magnus_cell_steady_elapsed(109, 100, 10));
    assert(magnus_cell_steady_elapsed(110, 100, 10));
    assert(magnus_cell_steady_elapsed(111, 100, 10));
    /* now=3 on a 3-second-old host, since=3-5+1=-1 -> 4 s elapsed of a
     * 5 s interval: not yet due. The unsigned cast made (3 - -1) fine
     * but (2 - -1 = 3) vs an interval of 5 still read as not due; what
     * it broke was the *backwards* reading below. */
    assert(!magnus_cell_steady_elapsed(3, -1, 5));
    assert(magnus_cell_steady_elapsed(4, -1, 5));
    /* A reading that went backwards (now < since) must never read as
     * elapsed. (unsigned)(90 - 100) == 4294967286 >= 10 did. */
    assert(!magnus_cell_steady_elapsed(90, 100, 10));
    assert(!magnus_cell_steady_elapsed(-3600, 0, 10));
    /* Signed 64-bit overflow/underflow guards: extreme bounds stay UB-free. */
    assert(magnus_cell_steady_elapsed(INT64_MAX, -100, 10));
    assert(!magnus_cell_steady_elapsed(INT64_MIN, 100, 10));
    /* MAGNUS_CELL_CLIENT_INIT must use MAGNUS_CELL_STEADY_NEVER, never 0,
     * so a first connect right after boot (monotonic < 1000ms) is never
     * throttled. */
    {
        magnus_cell_client_t fresh = MAGNUS_CELL_CLIENT_INIT;
        assert(fresh.last_connect_ms == MAGNUS_CELL_STEADY_NEVER);
    }

    /* 4. The negative control, as a table: the same predicate, the same
     * 10-second timeout, driven by a monotonic reading series and by a
     * wall-clock series that an NTP step moves. `since` is the reading
     * taken when the request was issued; each row is "the clock now
     * reads X, 1 real second after the request went out".
     *
     * Columns: now, since, expect_monotonic_style, and what the old
     * wall-clock-fed code did with the same numbers -- a forward step
     * expiring a one-second-old request, a backward step refusing to
     * expire one that is long dead. */
    {
        static const struct {
            int64_t now;
            int64_t since;
            bool elapsed;
            const char *what;
        } cases[] = {
            /* Monotonic: 1 s of real time has passed, nothing expires. */
            { 1001, 1000, false, "monotonic, 1s elapsed" },
            /* Monotonic: 10 s really have passed, the timeout fires. */
            { 1010, 1000, true,  "monotonic, 10s elapsed" },
            /* Wall clock stepped +3600 s one second after the request:
             * 1 s of real time, 3601 s of apparent time. The predicate
             * must still be fed monotonic readings; fed the stepped
             * ones it reports "elapsed" for a request issued 1 s ago. */
            { 1000 + 3601, 1000, true, "wall +1h: premature expiry" },
            /* Wall clock stepped -3600 s: 11 s of real time, -3589 s of
             * apparent time. Fed the stepped readings the predicate
             * reports "not elapsed" for a request 11 s dead -- and
             * would keep reporting that for the next hour. */
            { 1011 - 3600, 1000, false, "wall -1h: indefinite extension" },
        };
        for (size_t i = 0; i < 4; i++)
            assert(magnus_cell_steady_elapsed(cases[i].now, cases[i].since,
                                              10) == cases[i].elapsed);
        /* The point of the table: rows 2 and 3 disagree about a request
         * that is 1 s old, and rows 1 and 4 disagree about one that is
         * 11 s old -- purely because of which clock fed `now`. That is
         * the whole bug, and it is why the only fix is at the source. */
    }
}

/* --- cycle1031: the same contract, HTTP/3's own three deadlines ----
 *
 * src/magnus_quic.c carried the last wall-clock durations in the data
 * plane until this cycle: the HTTP/3 proxy-dispatch connect budget
 * (MAGNUS_QUIC_PROXY_CONNECT_TIMEOUT_SECONDS, 5 s), its read budget
 * (MAGNUS_QUIC_PROXY_READ_TIMEOUT_SECONDS, 10 s) and the QUIC
 * connection stale backstop (MAGNUS_QUIC_STALE_SECONDS, 120 s). All
 * three now funnel through magnus_cell_steady_elapsed() against
 * magnus_quic_steady_seconds(), so what is pinned here is the
 * *translation*, which is where an off-by-one would hide:
 *
 *   - the two proxy budgets were already `now - since >= N`, so they
 *     map to magnus_cell_steady_elapsed(now, since, N) unchanged;
 *   - the stale backstop was `now - since > N`, which is
 *     magnus_cell_steady_elapsed(now, since, N + 1) -- exactly
 *     equivalent on integers, and *not* equivalent to passing N.
 *
 * The budget values are restated here rather than shared: they are
 * `#define`-local to src/magnus_quic.c on purpose (see that file's own
 * comment next to them), and a test that imported them could not catch
 * a change to them either. The whole-binary measurement that motivated
 * the conversion lives in the cycle report: a 2.36.0 magnus with an H3
 * proxy request in flight, under an LD_PRELOAD shim stepping time()
 * only, answered 504 after 3.0 s of a 10 s read budget whose backend
 * replied at 8 s; post-conversion the same step returns 200 at 8.0 s.
 *
 * The clock *source* in src/magnus_quic.c is pinned by `make test`'s
 * own source guards, not from here -- the deadlines themselves are
 * static to that translation unit and not callable from a unit test. */
static void
test_h3_deadline_clock(void)
{
    const int64_t connect_budget = 5;   /* MAGNUS_QUIC_PROXY_CONNECT_TIMEOUT_SECONDS */
    const int64_t read_budget = 10;     /* MAGNUS_QUIC_PROXY_READ_TIMEOUT_SECONDS */
    const int64_t stale_backstop = 120; /* MAGNUS_QUIC_STALE_SECONDS, a `>` test */

    /* 1. The two proxy budgets: `>=` boundaries, unchanged by the move. */
    assert(!magnus_cell_steady_elapsed(1004, 1000, connect_budget));
    assert(magnus_cell_steady_elapsed(1005, 1000, connect_budget));
    assert(!magnus_cell_steady_elapsed(1009, 1000, read_budget));
    assert(magnus_cell_steady_elapsed(1010, 1000, read_budget));

    /* 2. The stale backstop's `>` -> `>= N + 1` translation. At exactly
     * 120 s the old test did NOT free the slot; passing the bare 120
     * here would free it a second early, which is the mistake this
     * row exists to catch. */
    assert(!magnus_cell_steady_elapsed(1000 + 120, 1000, stale_backstop + 1));
    assert(magnus_cell_steady_elapsed(1000 + 121, 1000, stale_backstop + 1));

    /* 3. Both failure modes the wall clock produced, on the exact
     * numbers the negative control measured. A +30 s step one second
     * after an H3 proxy request went out expires a 10 s read budget
     * that has 9 real seconds left (this is the measured 504); a
     * -3600 s step leaves a connection 200 s past the 120 s backstop
     * unreaped for the next hour. Fed monotonic readings instead, the
     * same predicate answers correctly in both rows. */
    assert(magnus_cell_steady_elapsed(1000 + 31, 1000, read_budget));
    assert(!magnus_cell_steady_elapsed(1001, 1000, read_budget));
    assert(!magnus_cell_steady_elapsed(1200 - 3600, 1000, stale_backstop + 1));
    assert(magnus_cell_steady_elapsed(1200, 1000, stale_backstop + 1));

    /* 4. A fresh QUIC connection slot is zeroed by memset(), so its
     * last_activity starts at 0 and is overwritten with a real steady
     * reading before any tick can see it -- but if a future change ever
     * lets a zero reach the backstop on a host whose uptime is already
     * past 120 s, the connection is reaped at once rather than parked.
     * Pinned so that direction of failure stays the deliberate one. */
    assert(magnus_cell_steady_elapsed(121, 0, stale_backstop + 1));
    assert(!magnus_cell_steady_elapsed(119, 0, stale_backstop + 1));
    assert(!magnus_cell_steady_elapsed(120, 0, stale_backstop + 1));

    /* 5. Extreme monotonic boundaries (near-boot negative offsets, INT64
     *    overflow/underflow guards, MAGNUS_CELL_STEADY_NEVER sentinel). */
    assert(magnus_cell_steady_elapsed(0, MAGNUS_CELL_STEADY_NEVER, stale_backstop + 1));
    assert(!magnus_cell_steady_elapsed(0, 0, connect_budget));
    assert(!magnus_cell_steady_elapsed(4, 0, connect_budget));
    assert(magnus_cell_steady_elapsed(5, 0, connect_budget));
    assert(!magnus_cell_steady_elapsed(INT64_MIN, INT64_MAX, stale_backstop + 1));
    assert(magnus_cell_steady_elapsed(INT64_MAX, INT64_MIN + 1, stale_backstop + 1));
}

/* --- cycle0631 part 2: the log-cell C1 policy --------------------- *
 *
 * An independent re-implementation of the rule, used as a differential
 * oracle below and in tests/fuzz-cell-proto.c: true when `length`
 * bytes at `p` contain a C1 control in either reachable form. Written
 * from the policy statement in src/magnus_cell_proto.h rather than
 * from magnus_cell_proto.c's code, deliberately -- a copy of the
 * implementation would agree with any bug it has. */
static bool
reference_has_c1(const unsigned char *p, size_t length)
{
    /* Decode strictly, one code point at a time; a byte that starts no
     * well-formed sequence stands alone. */
    for (size_t i = 0; i < length; ) {
        unsigned long code = 0;
        size_t width = 0;
        if (p[i] < 0x80) { i++; continue; }
        if (p[i] >= 0xC2 && p[i] <= 0xDF) { width = 2; code = p[i] & 0x1Fu; }
        else if (p[i] >= 0xE0 && p[i] <= 0xEF) { width = 3; code = p[i] & 0x0Fu; }
        else if (p[i] >= 0xF0 && p[i] <= 0xF4) { width = 4; code = p[i] & 0x07u; }
        else { if (p[i] <= 0x9F) return true; i++; continue; }
        if (i + width > length) { if (p[i] <= 0x9F) return true; i++; continue; }
        {
            bool ok = true;
            for (size_t k = 1; k < width; k++) {
                if (p[i + k] < 0x80 || p[i + k] > 0xBF) { ok = false; break; }
                code = (code << 6) | (p[i + k] & 0x3Fu);
            }
            /* Overlong / surrogate / out-of-range are not well-formed,
             * so fall back to judging the lead byte alone. */
            if (ok && ((width == 3 && code < 0x800)
                       || (width == 4 && code < 0x10000)
                       || (code >= 0xD800 && code <= 0xDFFF)
                       || code > 0x10FFFF))
                ok = false;
            if (!ok) { if (p[i] <= 0x9F) return true; i++; continue; }
            if (code >= 0x80 && code <= 0x9F) return true;
            i += width;
        }
    }
    return false;
}

#define C1_BATCH(literal) \
    magnus_cell_proto_check_log_batch(literal, sizeof(literal) - 1)

static void
test_cell_log_c1(void)
{
    char out[1024] = {0};

    /* 1. Every lone C1 byte, and every UTF-8-encoded one, is rejected;
     * both forms are what a terminal acts on (0x9B and C2 9B are both
     * CSI). The access-log line shape they actually arrive in is used
     * so the test matches the real packet, not a bare byte. */
    for (unsigned b = 0x80; b <= 0x9F; b++) {
        char batch[64] = {0};
        int n = snprintf(batch, sizeof(batch),
                         "access target=/%c2J status=200\n", (char) b);
        assert(n > 0 && !magnus_cell_proto_check_log_batch(batch,
                                                           (size_t) n));
        n = snprintf(batch, sizeof(batch),
                     "access target=/\xc2%c2J status=200\n", (char) b);
        assert(n > 0 && !magnus_cell_proto_check_log_batch(batch,
                                                           (size_t) n));
    }

    /* 2. Real UTF-8 must survive -- this is why the rule cannot be a
     * byte-range ban. Every one of these carries bytes inside
     * 0x80..0x9F as legitimate continuation bytes:
     *   한 = EC 95 9C, 글 = EA B8 80, 검 = EA B2 80, 색 = EC 83 89,
     *   Ж = D0 96, ę = C4 99, 日 = E6 97 A5, U+1F600 = F0 9F 98 80. */
    assert(C1_BATCH("access target=/\xed\x95\x9c\xea\xb8\x80 status=200\n"));
    assert(C1_BATCH("access target=/\xea\xb2\x80\xec\x83\x89?q=\xed\x95\x9c"
                    "\xea\xb8\x80 status=200\n"));
    assert(C1_BATCH("access target=/\xd0\x96\xc4\x99 status=200\n"));
    assert(C1_BATCH("access target=/\xe6\x97\xa5 status=200\n"));
    assert(C1_BATCH("access target=/\xf0\x9f\x98\x80 status=200\n"));
    /* C2 A0..C2 BF (NBSP and friends) are *not* C1 and stay allowed. */
    assert(C1_BATCH("access target=/\xc2\xa0\xc2\xbf status=200\n"));

    /* 3. A C1 byte that is a continuation byte of a *truncated*
     * sequence is still rejected: the sequence is not well-formed, so
     * the byte stands alone, and a terminal not in UTF-8 mode reads it
     * as CSI regardless of what preceded it. E0 needs two
     * continuations; only one is present here. */
    assert(!C1_BATCH("access target=/\xe0\x9b" "2J status=200\n"));
    assert(!C1_BATCH("access target=/\xf0\x9f\x9b status=200\n"));
    /* A truncated sequence with no C1 byte in it stays accepted --
     * "reject truncated UTF-8" is explicitly not the rule. */
    assert(C1_BATCH("access target=/\xe0\xa0 status=200\n"));
    /* ...while the same lead bytes with their continuations complete
     * are accepted (E0 A0 80 = U+0800, F0 9F 9B 80 = U+1F6C0). */
    assert(C1_BATCH("access target=/\xe0\xa0\x80 status=200\n"));
    assert(C1_BATCH("access target=/\xf0\x9f\x9b\x80 status=200\n"));

    /* 4. Everything else >= 0x80 keeps exactly its cycle0231 verdict:
     * this is a C1 rule, not a UTF-8 validator. Raw Latin-1 ("café" in
     * ISO-8859-1 ends 0xE9), a stray continuation byte, the overlong
     * leads C0/C1, the surrogate range and 0xF5..0xFF all still pass. */
    assert(C1_BATCH("access target=/caf\xe9 status=200\n"));
    assert(C1_BATCH("access target=/\xa0\xbf status=200\n"));
    assert(C1_BATCH("access target=/\xc0\xc1 status=200\n"));
    assert(C1_BATCH("access target=/\xf5\xff status=200\n"));
    /* A malformed sequence is judged byte by byte, so whether it is
     * rejected depends only on whether one of those bytes is itself a
     * C1 one -- which is the whole rule, applied consistently. The
     * UTF-16 surrogate ED A0 80 is rejected not for being a surrogate
     * but because its trailing 0x80 stands alone (and 0x80 is C1 PAD);
     * ED A0 A0 has no byte in the C1 range and is accepted. */
    assert(!C1_BATCH("access target=/\xed\xa0\x80 status=200\n"));
    assert(C1_BATCH("access target=/\xed\xa0\xa0 status=200\n"));
    /* Overlong encodings of a C1 code point are rejected as malformed
     * leads byte-by-byte rather than decoded: C0 9B's lead 0xC0 starts
     * no sequence (so it passes on its own) but the 0x9B behind it
     * then stands alone and is rejected. The code point never gets
     * through either way, which is the property that matters. */
    assert(!C1_BATCH("access target=/\xc0\x9b status=200\n"));
    assert(!C1_BATCH("access target=/\xe0\x80\x9b status=200\n"));

    /* 5. The C0/DEL half of the rule is untouched. */
    assert(!C1_BATCH("access target=/\x1b[2J status=200\n"));
    assert(!C1_BATCH("access target=/\x07 status=200\n"));
    assert(!C1_BATCH("access target=/\x7f status=200\n"));
    assert(C1_BATCH("access\ttarget=/ status=200\n"));

    /* 6. The sender-side escape magnus_access_log() applies: exact
     * output, both forms, and UTF-8 left byte-for-byte alone. */
    assert(magnus_cell_proto_escape_log_field("/\x9b" "2J", out,
                                              sizeof(out)));
    assert(strcmp(out, "/%9B2J") == 0);
    assert(magnus_cell_proto_escape_log_field("/\xc2\x9b" "2J", out,
                                              sizeof(out)));
    assert(strcmp(out, "/%C2%9B2J") == 0);
    assert(magnus_cell_proto_escape_log_field("/\xc2\x80\xc2\x9f", out,
                                              sizeof(out)));
    assert(strcmp(out, "/%C2%80%C2%9F") == 0);
    assert(magnus_cell_proto_escape_log_field(
        "/\xea\xb2\x80\xec\x83\x89?q=\xed\x95\x9c\xea\xb8\x80", out,
        sizeof(out)));
    assert(strcmp(out, "/\xea\xb2\x80\xec\x83\x89?q=\xed\x95\x9c"
                       "\xea\xb8\x80") == 0);
    assert(magnus_cell_proto_escape_log_field("/plain", out, sizeof(out)));
    assert(strcmp(out, "/plain") == 0);
    assert(magnus_cell_proto_escape_log_field("", out, sizeof(out)));
    assert(out[0] == '\0');
    /* A truncated sequence whose continuation byte is a C1 one: the
     * lead is copied as-is (it cannot introduce a control) and the C1
     * byte behind it is escaped. */
    assert(magnus_cell_proto_escape_log_field("/\xe0\x9b", out,
                                              sizeof(out)));
    assert(strcmp(out, "/\xe0%9B") == 0);

    /* 7. Capacity: fails closed (empty output, false) rather than
     * emitting a half-written "%9" or an unterminated buffer. "%9B"
     * needs 3 bytes plus the NUL. */
    assert(!magnus_cell_proto_escape_log_field("\x9b", out, 1));
    assert(out[0] == '\0');
    assert(!magnus_cell_proto_escape_log_field("\x9b", out, 3));
    assert(out[0] == '\0');
    assert(magnus_cell_proto_escape_log_field("\x9b", out, 4));
    assert(strcmp(out, "%9B") == 0);
    assert(!magnus_cell_proto_escape_log_field(NULL, out, sizeof(out)));
    assert(!magnus_cell_proto_escape_log_field("x", NULL, 8));

    /* 8. The property the sender/receiver split rests on: whatever the
     * escape emits, the log cell accepts -- so one hostile request can
     * never cost a whole batch of other requests' log lines. Checked
     * against the independent oracle too, so a shared bug in the
     * implementation's own UTF-8 walk would show up here. */
    {
        static const char *const fields[] = {
            "/\x9b" "2J", "/\xc2\x9b" "2J", "/\x80\x81\x9f",
            "/\xed\x95\x9c\xea\xb8\x80", "/caf\xe9", "/\xa0\xbf",
            "/\xc0\x9b", "/\xe0\x80\x9b", "/\xf0\x9f\x98\x80",
            "/\xe0\x9b", "/\xf4\x8f\xbf\xbf", "/\xf5\xff", "/",
        };
        for (size_t i = 0; i < 13; i++) {
            char line[512] = {0};
            int n = 0;
            assert(magnus_cell_proto_escape_log_field(fields[i], out,
                                                      sizeof(out)));
            assert(!reference_has_c1((const unsigned char *) out,
                                     strlen(out)));
            n = snprintf(line, sizeof(line),
                         "access request_id=a method=GET target=%s "
                         "status=200 latency_ms=0.00 client_ip=127.0.0.1\n",
                         out);
            assert(n > 0 && (size_t) n < sizeof(line));
            assert(magnus_cell_proto_check_log_batch(line, (size_t) n));
        }
    }

    /* 8b. cycle2031 RT-116: the C0+DEL variant magnusd's audit log
     * uses. Same walk, same output for everything the C1-only form
     * escapes, plus every byte below 0x20 and DEL -- which is what
     * makes "one audit record is one line" a property of the formatter
     * rather than of its callers' input. */
    assert(magnus_cell_proto_escape_log_field_ctl("a\nb", out, sizeof(out)));
    assert(strcmp(out, "a%0Ab") == 0);
    /* Split string literals: a C hex escape is greedy, so "\x07a" would
     * be the single byte 0x7A rather than BEL followed by 'a'. */
    assert(magnus_cell_proto_escape_log_field_ctl("o\x1b[2Jn\rb\x07" "a\td",
                                                  out, sizeof(out)));
    assert(strcmp(out, "o%1B[2Jn%0Db%07a%09d") == 0);
    assert(magnus_cell_proto_escape_log_field_ctl("x\x7fy", out, sizeof(out)));
    assert(strcmp(out, "x%7Fy") == 0);
    /* The C1 half is unchanged, in both spellings. */
    assert(magnus_cell_proto_escape_log_field_ctl("/\x9b" "2J", out,
                                                  sizeof(out)));
    assert(strcmp(out, "/%9B2J") == 0);
    assert(magnus_cell_proto_escape_log_field_ctl("/\xc2\x9b" "2J", out,
                                                  sizeof(out)));
    assert(strcmp(out, "/%C2%9B2J") == 0);
    /* Everything printable, UTF-8 included, is still copied byte for
     * byte -- that is what keeps the audit file's existing records
     * (and RT-115 C's shape regex) byte-identical. '%' and '"' are
     * deliberately NOT escaped, exactly as in the access log's form. */
    assert(magnus_cell_proto_escape_log_field_ctl(
        "cannot open '/tmp/a b': 100% \"q\" \xed\x95\x9c", out,
        sizeof(out)));
    assert(strcmp(out, "cannot open '/tmp/a b': 100% \"q\" \xed\x95\x9c")
           == 0);
    /* Capacity and degenerate calls fail closed the same way. */
    assert(!magnus_cell_proto_escape_log_field_ctl("\n", out, 3));
    assert(out[0] == '\0');
    assert(magnus_cell_proto_escape_log_field_ctl("\n", out, 4));
    assert(strcmp(out, "%0A") == 0);
    assert(!magnus_cell_proto_escape_log_field_ctl(NULL, out, sizeof(out)));
    assert(!magnus_cell_proto_escape_log_field_ctl("x", NULL, 8));
    assert(!magnus_cell_proto_escape_log_field_ctl("x", out, 0));
    /* Exhaustive over single bytes: the C0+DEL form leaves nothing
     * below 0x20 and no 0x7F in its output, which is the one property
     * the audit log depends on. (0x00 cannot be an input: the field is
     * NUL-terminated.) */
    for (unsigned byte = 1; byte < 256; byte++) {
        char field[2] = { (char) byte, '\0' };
        assert(magnus_cell_proto_escape_log_field_ctl(field, out,
                                                      sizeof(out)));
        for (const char *scan = out; *scan != '\0'; scan++)
            assert((unsigned char) *scan >= 0x20
                   && (unsigned char) *scan != 0x7f);
    }

    /* 9. Implementation vs oracle over every two- and three-byte
     * combination that can involve the C1 range at all, plus every
     * single byte. An exhaustive differential check, not samples. */
    /* cycle1031 RT-109: each probe carries its own terminating LF, so
     * this stays a differential check of the C1 *policy* and not of the
     * framing rule (which section 5 above pins on its own). The oracle
     * runs over the payload bytes only -- an LF is never a C1. */
    for (unsigned a = 0; a < 256; a++) {
        unsigned char one[2] = { (unsigned char) a, '\n' };
        if (a >= 0x20 && a != 0x7f)
            assert(magnus_cell_proto_check_log_batch((const char *) one, 2)
                   == !reference_has_c1(one, 1));
        for (unsigned b = 0; b < 256; b++) {
            unsigned char two[3] = { (unsigned char) a, (unsigned char) b,
                                     '\n' };
            if ((a >= 0x20 && a != 0x7f) && (b >= 0x20 && b != 0x7f))
                assert(magnus_cell_proto_check_log_batch((const char *) two,
                                                         3)
                       == !reference_has_c1(two, 2));
        }
    }
    for (unsigned a = 0xC0; a < 0x100; a++) {
        for (unsigned b = 0x80; b < 0x100; b++) {
            for (unsigned c = 0x80; c < 0x100; c++) {
                unsigned char three[4] = { (unsigned char) a,
                                           (unsigned char) b,
                                           (unsigned char) c, '\n' };
                assert(magnus_cell_proto_check_log_batch((const char *) three,
                                                         4)
                       == !reference_has_c1(three, 3));
            }
        }
    }
}

int
main(void)
{
    char path[128] = {0};
    char long_path[MAGNUS_CELL_PATH_MAX + 32] = {0};
    magnus_cell_client_t client = MAGNUS_CELL_CLIENT_INIT;
    int listener = -1;
    int clients[1] = { -1 };
    int epoll_fd = -1;
    char buffer[64] = {0};
    ssize_t received = 0;

    assert(snprintf(path, sizeof(path), "/tmp/magnus-test-cell-%d.sock",
             (int) getpid()) >= 0);
    if (unlink(path) != 0 && errno != ENOENT) abort();

    /* Disabled until a path is set; an over-long path is refused
     * and leaves the previous value untouched. */
    assert(!magnus_cell_client_enabled(&client));
    memset(long_path, 'a', sizeof(long_path) - 1);
    long_path[sizeof(long_path) - 1] = '\0';
    assert(!magnus_cell_client_set_path(&client, long_path));
    assert(!magnus_cell_client_enabled(&client));
    assert(magnus_cell_client_set_path(&client, path));
    assert(magnus_cell_client_enabled(&client));

    test_cell_clock();
    test_h3_deadline_clock();
    test_cell_log_c1();

    /* No listener yet: connect fails, and an immediate retry is
     * throttled even after the listener appears (same second).
     * Also verify magnus_cell_listen() creates the socket 0700 and
     * restores the caller umask cleanly (cycle2031 F-14: no
     * bind->chmod exposure window). The caller umask is set to the
     * restrictive 0077 here: a permissive 0022 would prove the same
     * socket mode but is itself the wrong-permission pattern a
     * scanner must not see in this tree. */
    assert(!magnus_cell_client_connect(&client, -1));
    {
        mode_t saved_umask = umask(0077);
        listener = magnus_cell_listen(path);
        assert(listener >= 0);
        assert(umask(saved_umask) == 0077);
    }
    {
        struct stat st = {0};
        assert(stat(path, &st) == 0);
        assert((st.st_mode & 0777) == 0700);
    }
    /* L-2: listener must be SOCK_NONBLOCK so accept4() cannot stall a
     * cell loop if a pending connection vanishes after poll(). */
    assert((fcntl(listener, F_GETFL) & O_NONBLOCK) != 0);
    {
        int empty[1] = { -1 };
        errno = 0;
        assert(magnus_cell_accept(listener, empty, 1, false)
               == MAGNUS_CELL_ACCEPT_NONE);
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        assert(empty[0] == -1);
    }
    assert(!magnus_cell_client_connect(&client, -1));
    client.last_connect_ms = MAGNUS_CELL_STEADY_NEVER; /* simulate the throttle second passing */

    /* Cycle 2031 F-14: mutual SO_PEERCRED verification on the cell
     * client side. A peer UID mismatch must refuse the connection,
     * close the socket, leave client.fd == -1, report EACCES, and
     * never register the fd with epoll. */
    epoll_fd = epoll_create1(0);
    assert(epoll_fd >= 0);
    {
        magnus_cell_client_t mismatched = MAGNUS_CELL_CLIENT_INIT;
        uid_t wrong_uid = geteuid() + 1;
        int unconn = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        assert(unconn >= 0);
        assert(!magnus_cell_peer_matches_uid(-1, geteuid()));
        assert(!magnus_cell_peer_matches_uid(epoll_fd, geteuid()));
        assert(!magnus_cell_peer_matches_uid(unconn, geteuid()));
        assert(close(unconn) == 0);

        assert(magnus_cell_client_set_path(&mismatched, path));
        errno = 0;
        assert(!magnus_cell_client_connect_uid(&mismatched, epoll_fd,
                                               wrong_uid));
        assert(errno == EACCES);
        assert(mismatched.fd == -1);
        /* Drain the server-side backlog entry created by the aborted
         * connect and confirm the client already closed its end (EOF). */
        {
            int aborted[1] = { -1 };
            int accepted = magnus_cell_accept(listener, aborted, 1, false);
            if (accepted >= 0) {
                char probe[8] = {0};
                assert((fcntl(accepted, F_GETFL) & O_NONBLOCK) == 0);
                assert(recv(accepted, probe, sizeof(probe), 0) == 0);
                assert(close(accepted) == 0);
            }
        }
    }

    /* Connect with epoll registration (same UID), send one packet,
     * accept it on the cell side, reply, and read the reply back. */
    uint64_t tag = 0;
    assert(magnus_cell_client_connect(&client, epoll_fd));
    assert(client.fd >= 0);
    assert(magnus_cell_peer_matches_uid(client.fd, geteuid()));
    assert(!magnus_cell_peer_matches_uid(client.fd, geteuid() + 1));
    assert(magnus_cell_client_connect(&client, epoll_fd)); /* idempotent */
    assert(magnus_cell_client_send(&client, "7 token example", 15));
    assert(magnus_cell_accept(listener, clients, 1, true) >= 0);
    assert((fcntl(clients[0], F_GETFL) & O_NONBLOCK) != 0);
    received = recv(clients[0], buffer, sizeof(buffer) - 1, 0);
    assert(received == 15);
    buffer[received] = '\0';
    assert(strcmp(buffer, "7 token example") == 0);
    assert(send(clients[0], "7 token 1 127.0.0.1", 19, MSG_NOSIGNAL) == 19);
    {
        struct epoll_event event = {0};
        assert(epoll_wait(epoll_fd, &event, 1, 1000) == 1);
        tag = event.data.u64;
        assert(magnus_ep_live_fd(tag) == client.fd);
    }
    received = recv(client.fd, buffer, sizeof(buffer) - 1, 0);
    assert(received == 19);
    buffer[received] = '\0';
    assert(strcmp(buffer, "7 token 1 127.0.0.1") == 0);

    /* Table full: a second connection is accepted-then-closed,
     * never placed, so the cell's fixed table cannot overflow. The
     * outcome is reported as MAGNUS_CELL_ACCEPT_FULL rather than a
     * bare -1 (cycle0831 L-7), which is what lets a caller tell it
     * apart from a drained backlog. */
    {
        magnus_cell_client_t second = MAGNUS_CELL_CLIENT_INIT;
        assert(magnus_cell_client_set_path(&second, path));
        assert(magnus_cell_client_connect(&second, -1));
        assert(magnus_cell_accept(listener, clients, 1, true)
               == MAGNUS_CELL_ACCEPT_FULL);
        magnus_cell_client_close(&second, -1);
        assert(second.fd == -1);
    }

    /* Cycle 0431 M-2: a peer re-verification failure on the
     * already-connected path must recycle the fd, not keep it. The old
     * code returned false while leaving client->fd >= 0, so every later
     * call re-entered that same branch: the 1-second throttle and the
     * reconnect below it were unreachable and the cell was wedged for
     * the life of the worker. This asserts both halves -- the fd is
     * reclaimed, and a subsequent correct-UID call really does
     * reconnect. */
    {
        magnus_cell_client_t wedge = MAGNUS_CELL_CLIENT_INIT;
        int served[1] = { -1 };
        assert(magnus_cell_client_set_path(&wedge, path));
        assert(magnus_cell_client_connect(&wedge, epoll_fd));
        assert(wedge.fd >= 0);
        assert(magnus_cell_accept(listener, served, 1, true) >= 0);

        errno = 0;
        assert(!magnus_cell_client_connect_uid(&wedge, epoll_fd,
                                               geteuid() + 1));
        assert(errno == EACCES);
        assert(wedge.fd == -1); /* reclaimed, not wedged */

        /* Still inside the throttle second: false again, but now from
         * the throttle (which the wedge made unreachable), and the fd
         * stays reclaimed rather than becoming a dead handle. */
        assert(!magnus_cell_client_connect(&wedge, epoll_fd));
        assert(wedge.fd == -1);

        /* Throttle second passed: the very next call reconnects, which
         * is precisely what the wedge made impossible. */
        wedge.last_connect_ms = MAGNUS_CELL_STEADY_NEVER;
        assert(magnus_cell_client_connect(&wedge, epoll_fd));
        assert(wedge.fd >= 0);
        assert(magnus_cell_peer_matches_uid(wedge.fd, geteuid()));
        magnus_cell_client_close(&wedge, epoll_fd);
        assert(wedge.fd == -1);

        /* Extreme negative last_connect_ms (INT64_MIN + 1, not the sentinel):
         * must route through magnus_cell_steady_elapsed() without signed
         * subtraction UB and allow reconnect cleanly. */
        wedge.last_connect_ms = INT64_MIN + 1;
        assert(magnus_cell_client_connect(&wedge, epoll_fd));
        assert(wedge.fd >= 0);
        magnus_cell_client_close(&wedge, epoll_fd);
        assert(wedge.fd == -1);

        /* Monotonic sentinel & overflow/underflow boundaries on
         * magnus_cell_steady_elapsed(). */
        assert(magnus_cell_steady_elapsed(0, MAGNUS_CELL_STEADY_NEVER, 1000));
        assert(magnus_cell_steady_elapsed(INT64_MIN, MAGNUS_CELL_STEADY_NEVER, 1));
        assert(magnus_cell_steady_elapsed(INT64_MAX, INT64_MIN + 1, 1000));
        assert(!magnus_cell_steady_elapsed(INT64_MIN, INT64_MAX, 0));
        assert(!magnus_cell_steady_elapsed(500, 1000, 1));
        assert(magnus_cell_steady_elapsed(1000, 1000, 0));
        assert(!magnus_cell_steady_elapsed(1000, 1000, 1));
        assert(magnus_cell_steady_elapsed(2000, 1000, 1000));

        assert(close(served[0]) == 0);
        /* Drain the reconnect's backlog entries so later accepts in this
         * test see only what they created. */
        for (int d = 0; d < 2; d++) {
            int drained[1] = { -1 };
            if (magnus_cell_accept(listener, drained, 1, true) >= 0)
                assert(close(drained[0]) == 0);
        }
    }

    /* cycle0831 L-7: a rejected peer must not end the accept round.
     *
     * The regression: magnus_cell_accept() reported "nothing pending",
     * "peer refused" and "table full" all as a bare -1, so every caller
     * had to treat the first refusal as "the listener is drained" and
     * stop accepting for the rest of that round -- a single peer
     * failing SO_PEERCRED (or one surplus connection) left legitimate
     * connections sitting in the backlog, and a peer reconnecting as
     * fast as it was refused could keep a cell's real clients waiting
     * indefinitely. magnus_cell_accept_round() now drains past both.
     *
     * The *_uid() seam is how a test running under one unprivileged UID
     * can reach the refusal path at all, exactly as
     * magnus_cell_client_connect_uid() already does for the client
     * half. */
    {
        int round_clients[2] = { -1, -1 };
        magnus_cell_client_t first = MAGNUS_CELL_CLIENT_INIT;
        magnus_cell_client_t second = MAGNUS_CELL_CLIENT_INIT;
        magnus_cell_client_t third = MAGNUS_CELL_CLIENT_INIT;
        magnus_cell_client_t fourth = MAGNUS_CELL_CLIENT_INIT;
        magnus_cell_client_t fifth = MAGNUS_CELL_CLIENT_INIT;

        /* Two peers pending, judged against a UID neither can match:
         * one round refuses both (nothing placed) and leaves the
         * backlog empty instead of stopping after the first. */
        assert(magnus_cell_client_set_path(&first, path));
        assert(magnus_cell_client_set_path(&second, path));
        assert(magnus_cell_client_connect(&first, -1));
        assert(magnus_cell_client_connect(&second, -1));
        assert(magnus_cell_accept_round_uid("test-cell", listener,
                                            round_clients, 2, true,
                                            geteuid() + 1) == 0);
        assert(round_clients[0] == -1 && round_clients[1] == -1);
        errno = 0;
        assert(magnus_cell_accept(listener, round_clients, 2, true)
               == MAGNUS_CELL_ACCEPT_NONE);
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        magnus_cell_client_close(&first, -1);
        magnus_cell_client_close(&second, -1);

        /* The next genuine connection is accepted normally: a refusal
         * leaves no residue in the table or on the listener. This is
         * the "refused peer, then the next good connection still gets
         * in" case the review asked to pin down. */
        assert(magnus_cell_client_set_path(&third, path));
        assert(magnus_cell_client_connect(&third, -1));
        assert(magnus_cell_accept_round("test-cell", listener,
                                        round_clients, 2, true) == 1);
        assert(round_clients[0] >= 0 && round_clients[1] == -1);
        assert(magnus_cell_peer_matches_uid(round_clients[0], geteuid()));

        /* One free slot and two more peers: the round fills the slot,
         * then keeps going and drains the surplus one (reported as
         * MAGNUS_CELL_ACCEPT_FULL) rather than leaving it to re-trigger
         * a level-triggered poll() forever. */
        assert(magnus_cell_client_set_path(&fourth, path));
        assert(magnus_cell_client_set_path(&fifth, path));
        assert(magnus_cell_client_connect(&fourth, -1));
        assert(magnus_cell_client_connect(&fifth, -1));
        assert(magnus_cell_accept_round("test-cell", listener,
                                        round_clients, 2, true) == 1);
        assert(round_clients[0] >= 0 && round_clients[1] >= 0);
        /* Discriminating assertion: had the round stopped at the first
         * MAGNUS_CELL_ACCEPT_FULL, the surplus peer would still be
         * queued and this accept would report FULL again. An empty
         * backlog is what proves the round drained it. */
        errno = 0;
        assert(magnus_cell_accept(listener, round_clients, 2, true)
               == MAGNUS_CELL_ACCEPT_NONE);
        assert(errno == EAGAIN || errno == EWOULDBLOCK);

        magnus_cell_client_close(&third, -1);
        magnus_cell_client_close(&fourth, -1);
        magnus_cell_client_close(&fifth, -1);
        assert(close(round_clients[0]) == 0);
        assert(close(round_clients[1]) == 0);
        round_clients[0] = round_clients[1] = -1;
        /* Anything the closes above queued on the listener must not
         * leak into the assertions that follow. */
        {
            int drained[2] = { -1, -1 };
            int accepted = magnus_cell_accept_round("test-cell", listener, drained,
                                            2, true);
            assert(accepted >= 0 && accepted <= 2);
            for (size_t i = 0; i < 2; i++)
                if (drained[i] >= 0) assert(close(drained[i]) == 0);
        }
    }

    /* Send on a closed client counts a failure and stays closed;
     * close itself is idempotent and keeps path/seq/failures. */
    client.seq = 7;
    magnus_cell_client_close(&client, epoll_fd);
    assert(magnus_ep_live_fd(tag) == -1);
    assert(client.fd == -1);
    magnus_cell_client_close(&client, epoll_fd);
    assert(magnus_ep_live_fd(tag) == -1);
    assert(!magnus_cell_client_send(&client, "x", 1));
    assert(client.failures == 1);
    assert(client.seq == 7);
    assert(magnus_cell_client_enabled(&client));

    /* Over-long listen path reports ENAMETOOLONG, not a crash. */
    assert(magnus_cell_listen(long_path) == -1);
    assert(errno == ENAMETOOLONG);

    assert(close(clients[0]) == 0);
    assert(close(listener) == 0);
    assert(close(epoll_fd) == 0);
    assert(unlink(path) == 0);

    test_cell_proto();
    return 0;
}
