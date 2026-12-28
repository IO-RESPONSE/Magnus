/* Mutation-based fuzz driver for the five honeycomb cell wire
 * surfaces (src/magnus_cell_proto.c): the DNS cell's request and
 * reply packets, the health cell's request and reply packets, and the
 * log cell's access-log batch. Every one of them is reachable by
 * anything with filesystem access to a cell socket, and until
 * cycle0231 every one of them was an inline sscanf() (or a verbatim
 * write()) inside magnusd.c / magnus.c with no way to drive it from a
 * test.
 *
 * Seeded and deterministic (fixed seed unless MAGNUS_FUZZ_SEED is
 * set); iteration count defaults to MAGNUS_FUZZ_ITERATIONS for fast
 * `make test` runs and can be raised via the MAGNUS_FUZZ_ITERATIONS
 * environment variable for long ASan+UBSan campaigns. Failure mode is
 * a crash, a sanitizer finding, or one of the invariant assertions
 * below -- the parsers themselves are total functions, so "no crash"
 * is the headline result. */

#include "magnus_cell_proto.h"

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAGNUS_FUZZ_ITERATIONS 200000
#define MAGNUS_FUZZ_MAX_PACKET 1024

/* Well-formed packets every sender in this tree actually emits, plus
 * the near misses that matter: negative/signed fields (the old
 * sscanf() wrapped those into huge unsigned values), excess trailing
 * tokens, missing fields, non-literal addresses and control bytes in
 * a probe path. */
static const char *const magnus_fuzz_dns_requests[] = {
    "1 0 example.com",
    "18446744073709551615 15 a-b_c.example.com",
    "0 0 a",
    "-1 -1 example.com",
    "+1 2 example.com",
    "1 2 example.com EXTRA",
    "1  2 example.com",
    " 1 2 example.com",
    "1 2 example.com ",
    "1 2 ",
    "1 2",
    "1 2 exa mple.com",
    "1 2 ../../etc/passwd",
    "1 2 example.com;rm",
    "1 65536 example.com",
    "99999999999999999999999 2 example.com",
    "",
};

static const char *const magnus_fuzz_dns_replies[] = {
    "1 0 1 127.0.0.1",
    "1 0 0 -",
    "18446744073709551615 15 1 255.255.255.255",
    "1 0 -1 127.0.0.1",
    "1 0 2 127.0.0.1",
    "1 0 1 not.an.address",
    "1 0 1 0x7f.0.0.1",
    "1 0 1 127.0.0.1.1",
    "1 0 1 127.1",
    "1 0 1 ::1",
    "1 0 0 10.0.0.1",
    "1 0 1 127.0.0.1 EXTRA",
    "1 -1 1 127.0.0.1",
    "1 0 1",
    "1 0 1 ",
    "",
};

static const char *const magnus_fuzz_health_requests[] = {
    "1 0 0 1 127.0.0.1 80 2000 200 /health",
    "1 0 0 0 127.0.0.1 80 2000 0 -",
    "7 2 15 0 10.0.0.1 65535 3600000 0 -",
    "1 0 0 1 127.0.0.1 80 2000 200 /",
    "1 -1 -1 1 127.0.0.1 80 2000 200 /",
    "1 0 0 2 127.0.0.1 80 2000 200 /",
    "1 0 0 1 127.0.0.1 0 2000 200 /",
    "1 0 0 1 127.0.0.1 65536 2000 200 /",
    "1 0 0 1 127.0.0.1 80 4294967297 200 /",
    "1 0 0 1 127.0.0.1 80 2000 99999 /",
    "1 0 0 1 127.0.0.1 80 2000 99 /",
    "1 0 0 1 localhost 80 2000 200 /",
    "1 0 0 1 127.0.0.1 80 2000 200 health",
    "1 0 0 1 127.0.0.1 80 2000 200 /a\x01" "b",
    "1 0 0 1 127.0.0.1 80 2000 200 /a\x7f" "b",
    "1 0 0 0 127.0.0.1 80 2000 0 /secret",
    "1 0 0 1 127.0.0.1 80 2000 200 / junk",
    "1 0 0 1 127.0.0.1 80 2000 200",
    "",
};

static const char *const magnus_fuzz_health_replies[] = {
    "1 0 0 1 200",
    "1 0 0 0 0",
    "18446744073709551615 2 15 1 599",
    "1 0 0 -1 200",
    "1 0 0 2 200",
    "1 -1 0 1 200",
    "1 0 0 1 -1",
    "1 0 0 1 4294967296",
    "1 0 0 1 1000",
    "1 0 0 1 200 junk",
    "1 0 0 1",
    "",
};

static const char *const magnus_fuzz_log_batches[] = {
    "access request_id=abc method=GET target=/ status=200 "
        "latency_ms=0.42 client_ip=127.0.0.1\n",
    "access request_id=abc method=GET target=/a?b=1 status=404 "
        "latency_ms=1.00 grpc_status=5 client_ip=10.0.0.1\n"
        "access request_id=def method=POST target=/x status=500 "
        "latency_ms=9.99 client_ip=10.0.0.2\n",
    "access target=/\x1b[2J\x1b[31mPWNED status=200\n",
    "access target=/\x07 status=200\n",
    /* cycle0631 C1 seeds: the bare 8-bit CSI, its well-formed UTF-8
     * encoding, legitimate Hangul/Kanji/emoji whose continuation bytes
     * sit inside 0x80..0x9F, a truncated sequence, raw Latin-1, and a
     * surrogate. Mutation walks the boundaries between them. */
    "access target=/\x9b[2J\x9b[31mPWNED status=200\n",
    "access target=/\xc2\x9b[2J status=200\n",
    "access target=/\xed\x95\x9c\xea\xb8\x80?q=\xe6\x97\xa5 status=200\n",
    "access target=/\xf0\x9f\x98\x80\xc2\xa0 status=200\n",
    "access target=/\xe0\x9b\xf0\x9f status=200\n",
    "access target=/caf\xe9\xa0\xc0\xf5 status=200\n",
    "access target=/\xed\xa0\x80 status=200\n",
    "\n",
    "",
};

/* cycle0631: an independent re-implementation of the C1 rule used as a
 * differential oracle for magnus_cell_proto_check_log_batch() and
 * magnus_cell_proto_escape_log_field(). Written from the policy
 * statement in src/magnus_cell_proto.h, not from the implementation --
 * the point is to disagree with it if either is wrong. The same oracle
 * is in tests/test-cell.c; keeping both is deliberate, since this
 * driver reaches inputs the pinned cases never will. */
static bool
magnus_fuzz_has_c1(const unsigned char *p, size_t length)
{
    for (size_t i = 0; i < length; ) {
        unsigned long code;
        size_t width;
        bool ok = true;
        if (p[i] < 0x80) { i++; continue; }
        if (p[i] >= 0xC2 && p[i] <= 0xDF) { width = 2; code = p[i] & 0x1Fu; }
        else if (p[i] >= 0xE0 && p[i] <= 0xEF) { width = 3; code = p[i] & 0x0Fu; }
        else if (p[i] >= 0xF0 && p[i] <= 0xF4) { width = 4; code = p[i] & 0x07u; }
        else { if (p[i] <= 0x9F) return true; i++; continue; }
        if (i + width > length) { if (p[i] <= 0x9F) return true; i++; continue; }
        for (size_t k = 1; k < width; k++) {
            if (p[i + k] < 0x80 || p[i + k] > 0xBF) { ok = false; break; }
            code = (code << 6) | (p[i + k] & 0x3Fu);
        }
        if (ok && ((width == 3 && code < 0x800)
                   || (width == 4 && code < 0x10000)
                   || (code >= 0xD800 && code <= 0xDFFF)
                   || code > 0x10FFFF))
            ok = false;
        if (!ok) { if (p[i] <= 0x9F) return true; i++; continue; }
        if (code >= 0x80 && code <= 0x9F) return true;
        i += width;
    }
    return false;
}

static uint32_t magnus_fuzz_state;

static uint32_t
magnus_fuzz_rand(void)
{
    magnus_fuzz_state ^= magnus_fuzz_state << 13;
    magnus_fuzz_state ^= magnus_fuzz_state >> 17;
    magnus_fuzz_state ^= magnus_fuzz_state << 5;
    return magnus_fuzz_state;
}

static void
magnus_fuzz_mutate(char *buffer, size_t *length, size_t capacity)
{
    unsigned operation = magnus_fuzz_rand() % 7;
    switch (operation) {
    case 0: /* flip a bit */
        if (*length > 0) {
            size_t index = magnus_fuzz_rand() % *length;
            buffer[index] ^= (char) (1u << (magnus_fuzz_rand() % 8));
        }
        break;
    case 1: /* insert a delimiter/sign/control byte that matters here */
        if (*length + 1 < capacity) {
            static const char interesting[] =
                " \t\r\n+-.:/0189\x00\x01\x1b\x7f";
            size_t index = magnus_fuzz_rand() % (*length + 1);
            memmove(buffer + index + 1, buffer + index, *length - index);
            buffer[index] = interesting[magnus_fuzz_rand()
                                        % (sizeof(interesting) - 1)];
            (*length)++;
        }
        break;
    case 2: /* insert random byte */
        if (*length + 1 < capacity) {
            size_t index = magnus_fuzz_rand() % (*length + 1);
            memmove(buffer + index + 1, buffer + index, *length - index);
            buffer[index] = (char) (magnus_fuzz_rand() % 256);
            (*length)++;
        }
        break;
    case 3: /* delete a byte */
        if (*length > 0) {
            size_t index = magnus_fuzz_rand() % *length;
            memmove(buffer + index, buffer + index + 1, *length - index - 1);
            (*length)--;
        }
        break;
    case 4: /* truncate */
        if (*length > 0) *length = magnus_fuzz_rand() % *length;
        break;
    case 5: /* duplicate */
        if (*length > 0 && *length * 2 < capacity) {
            memcpy(buffer + *length, buffer, *length);
            *length *= 2;
        }
        break;
    case 6: /* append a digit run, to push a field past its bound */
        if (*length + 4 < capacity) {
            for (unsigned i = 0; i < 4; i++)
                buffer[(*length)++] = (char) ('0' + (magnus_fuzz_rand() % 10));
        }
        break;
    default:
        break;
    }
}

/* Unlike the other fuzzers' pick helpers this one keeps the length
 * rather than NUL-terminating: the parsers take (buffer, length) and
 * an embedded NUL is exactly one of the inputs under test. */
static size_t
magnus_fuzz_pick(char *out, size_t capacity, const char *const *seeds,
                 size_t seed_count)
{
    const char *seed = seeds[magnus_fuzz_rand() % seed_count];
    size_t length = strlen(seed);
    unsigned mutations = magnus_fuzz_rand() % 6;

    if (length > capacity) length = capacity;
    memcpy(out, seed, length);
    for (unsigned m = 0; m < mutations; m++)
        magnus_fuzz_mutate(out, &length, capacity);
    if (length > capacity) length = capacity;
    return length;
}

int
main(void)
{
    const char *seed_env = getenv("MAGNUS_FUZZ_SEED");
    const char *iterations_env = getenv("MAGNUS_FUZZ_ITERATIONS");
    unsigned long iterations;
    unsigned long accepted = 0;

    magnus_fuzz_state = seed_env != NULL
        ? (uint32_t) strtoul(seed_env, NULL, 10) : 0x51ce0231u;
    if (magnus_fuzz_state == 0) magnus_fuzz_state = 1;
    iterations = iterations_env != NULL
        ? strtoul(iterations_env, NULL, 10) : MAGNUS_FUZZ_ITERATIONS;

    for (unsigned long iteration = 0; iteration < iterations; iteration++) {
        char packet[MAGNUS_FUZZ_MAX_PACKET];
        size_t length;

        /* DNS request. */
        length = magnus_fuzz_pick(packet, sizeof(packet),
                                  magnus_fuzz_dns_requests,
                                  sizeof(magnus_fuzz_dns_requests)
                                      / sizeof(magnus_fuzz_dns_requests[0]));
        {
            magnus_cell_proto_dns_request_t request;
            if (magnus_cell_proto_parse_dns_request(packet, length,
                                                    &request)) {
                accepted++;
                /* Accepted means: bounded index, NUL-terminated
                 * hostname inside its buffer, and a hostname the
                 * exported validator agrees with. */
                assert(request.token <= MAGNUS_CELL_PROTO_INDEX_MAX);
                assert(strlen(request.hostname)
                       < MAGNUS_CELL_PROTO_HOSTNAME_MAX);
                assert(magnus_cell_proto_hostname_valid(request.hostname));
            }
        }

        /* DNS reply. */
        length = magnus_fuzz_pick(packet, sizeof(packet),
                                  magnus_fuzz_dns_replies,
                                  sizeof(magnus_fuzz_dns_replies)
                                      / sizeof(magnus_fuzz_dns_replies[0]));
        {
            magnus_cell_proto_dns_reply_t reply;
            if (magnus_cell_proto_parse_dns_reply(packet, length, &reply)) {
                accepted++;
                assert(reply.token <= MAGNUS_CELL_PROTO_INDEX_MAX);
                assert(strlen(reply.address)
                       < MAGNUS_CELL_PROTO_ADDRESS_MAX);
                /* A failure reply never carries an address, and a
                 * success reply always carries a dotted-decimal one
                 * (which is what makes the caller's strcpy() into
                 * magnus_dns_result_t.address safe). */
                if (!reply.ok) assert(reply.address[0] == '\0');
                else assert(strlen(reply.address) >= 7);
            }
        }

        /* Health request. */
        length = magnus_fuzz_pick(
            packet, sizeof(packet), magnus_fuzz_health_requests,
            sizeof(magnus_fuzz_health_requests)
                / sizeof(magnus_fuzz_health_requests[0]));
        {
            magnus_cell_proto_health_request_t request;
            if (magnus_cell_proto_parse_health_request(packet, length,
                                                       &request)) {
                accepted++;
                assert(request.cluster <= MAGNUS_CELL_PROTO_CLUSTER_MAX);
                assert(request.index <= MAGNUS_CELL_PROTO_INDEX_MAX);
                assert(request.mode <= 1);
                assert(request.port >= 1 && request.port <= 65535);
                assert(request.timeout_ms <= MAGNUS_CELL_PROTO_TIMEOUT_MS_MAX);
                assert(request.expected_status == 0
                       || (request.expected_status >= 100
                           && request.expected_status <= 599));
                assert(strlen(request.address)
                       < MAGNUS_CELL_PROTO_ADDRESS_MAX);
                assert(strlen(request.path) < MAGNUS_CELL_PROTO_PATH_MAX);
                /* The probe path is interpolated into a request line,
                 * so an accepted mode-1 path must be safe there. */
                if (request.mode == 1)
                    assert(magnus_cell_proto_path_valid(request.path));
                else
                    assert(strcmp(request.path, "-") == 0);
            }
        }

        /* Health reply. */
        length = magnus_fuzz_pick(packet, sizeof(packet),
                                  magnus_fuzz_health_replies,
                                  sizeof(magnus_fuzz_health_replies)
                                      / sizeof(magnus_fuzz_health_replies[0]));
        {
            magnus_cell_proto_health_reply_t reply;
            if (magnus_cell_proto_parse_health_reply(packet, length,
                                                     &reply)) {
                accepted++;
                assert(reply.cluster <= MAGNUS_CELL_PROTO_CLUSTER_MAX);
                assert(reply.index <= MAGNUS_CELL_PROTO_INDEX_MAX);
                assert(reply.status <= 999);
            }
        }

        /* Log batch. */
        length = magnus_fuzz_pick(packet, sizeof(packet),
                                  magnus_fuzz_log_batches,
                                  sizeof(magnus_fuzz_log_batches)
                                      / sizeof(magnus_fuzz_log_batches[0]));
        if (magnus_cell_proto_check_log_batch(packet, length)) {
            accepted++;
            /* Accepted means no byte the cell must not relay. */
            assert(length > 0 && length <= MAGNUS_CELL_PROTO_LOG_BATCH_MAX);
            /* ...and (cycle1031 RT-109) a terminating LF, so the next
             * batch the cell relays cannot be spliced onto this one. */
            assert(packet[length - 1] == '\n');
            for (size_t i = 0; i < length; i++) {
                unsigned char byte = (unsigned char) packet[i];
                assert(byte == '\n' || byte == '\t'
                       || (byte >= 0x20 && byte != 0x7f));
            }
            /* ...and (cycle0631) nothing that decodes to a C1 control
             * in either of its two reachable forms. */
            assert(!magnus_fuzz_has_c1((const unsigned char *) packet,
                                       length));
        }
        /* The verdict must agree with the independent oracle in both
         * directions, not just on accepted packets: a batch rejected
         * for a C1 must really carry one, once the C0/DEL/size half of
         * the rule is accounted for. */
        {
            bool c0_clean = length > 0
                && length <= MAGNUS_CELL_PROTO_LOG_BATCH_MAX
                && packet[length - 1] == '\n';
            for (size_t i = 0; c0_clean && i < length; i++) {
                unsigned char byte = (unsigned char) packet[i];
                if (byte != '\n' && byte != '\t'
                    && (byte < 0x20 || byte == 0x7f))
                    c0_clean = false;
            }
            if (c0_clean)
                assert(magnus_cell_proto_check_log_batch(packet, length)
                       == !magnus_fuzz_has_c1(
                              (const unsigned char *) packet, length));
        }

        /* cycle0631: the sender-side escape, over the same mutated
         * bytes. Two invariants: its output never carries a C1 (the
         * oracle's verdict, so an escape that walked UTF-8 differently
         * from the checker would be caught), and -- for input the HTTP
         * layer could actually hand it, i.e. no NUL/C0/DEL -- the
         * batch it produces is one the log cell accepts. That is the
         * property the whole sender-escapes/receiver-rejects split
         * rests on: magnus's own batch must never be droppable. */
        {
            char field[MAGNUS_FUZZ_MAX_PACKET + 1];
            char escaped[3 * (MAGNUS_FUZZ_MAX_PACKET + 1) + 2];
            size_t field_length = 0;
            bool loggable = true;
            /* Take the packet up to its first NUL as a field value. */
            while (field_length < length && packet[field_length] != '\0')
                field_length++;
            memcpy(field, packet, field_length);
            field[field_length] = '\0';
            for (size_t i = 0; i < field_length; i++) {
                unsigned char byte = (unsigned char) field[i];
                if (byte < 0x20 || byte == 0x7f) loggable = false;
            }
            assert(magnus_cell_proto_escape_log_field(field, escaped,
                                                      sizeof(escaped)));
            assert(!magnus_fuzz_has_c1((const unsigned char *) escaped,
                                       strlen(escaped)));
            /* cycle2031 RT-116: the C0+DEL variant magnusd's audit log
             * uses needs no `loggable` guard at all -- that is the
             * whole point of it. Over the SAME mutated bytes, whatever
             * came in, the framed result must satisfy the log cell's
             * check, which is the "no control byte of either range"
             * property the audit record's one-line framing rests on. */
            {
                char audit[3 * (MAGNUS_FUZZ_MAX_PACKET + 1) + 2];
                size_t audit_length;
                assert(magnus_cell_proto_escape_log_field_ctl(
                    field, audit, sizeof(audit)));
                assert(!magnus_fuzz_has_c1((const unsigned char *) audit,
                                           strlen(audit)));
                audit_length = strlen(audit);
                for (size_t i = 0; i < audit_length; i++)
                    assert((unsigned char) audit[i] >= 0x20
                           && (unsigned char) audit[i] != 0x7f);
                audit[audit_length] = '\n';
                audit[audit_length + 1] = '\0';
                assert(magnus_cell_proto_check_log_batch(audit,
                                                         audit_length + 1));
            }
            if (loggable && escaped[0] != '\0') {
                /* cycle1031 RT-109: the batch magnus actually sends is
                 * the record plus its LF, so the "the sender's own
                 * batch is never droppable" invariant is checked on the
                 * framed form -- which is also what the new final-LF
                 * rule is about. */
                size_t escaped_length = strlen(escaped);
                escaped[escaped_length] = '\n';
                escaped[escaped_length + 1] = '\0';
                assert(magnus_cell_proto_check_log_batch(
                    escaped, escaped_length + 1));
            }
        }

        /* Every parser must also survive a degenerate call. */
        if ((iteration & 1023u) == 0) {
            magnus_cell_proto_dns_request_t dns_request;
            magnus_cell_proto_dns_reply_t dns_reply;
            magnus_cell_proto_health_request_t health_request;
            magnus_cell_proto_health_reply_t health_reply;
            assert(!magnus_cell_proto_parse_dns_request(NULL, 8,
                                                        &dns_request));
            assert(!magnus_cell_proto_parse_dns_reply(packet, 0, &dns_reply));
            assert(!magnus_cell_proto_parse_health_request(
                packet, MAGNUS_CELL_PROTO_PACKET_MAX + 1, &health_request));
            assert(!magnus_cell_proto_parse_health_reply(packet, 1,
                                                         &health_reply));
            assert(!magnus_cell_proto_check_log_batch(NULL, 1));
            assert(!magnus_cell_proto_check_log_batch(packet, 0));
            {
                char escaped[8];
                assert(!magnus_cell_proto_escape_log_field(NULL, escaped,
                                                           sizeof(escaped)));
                assert(!magnus_cell_proto_escape_log_field("x", NULL, 8));
                assert(!magnus_cell_proto_escape_log_field("x", escaped, 0));
                assert(!magnus_cell_proto_escape_log_field_ctl(
                    NULL, escaped, sizeof(escaped)));
                assert(!magnus_cell_proto_escape_log_field_ctl("x", NULL, 8));
                assert(!magnus_cell_proto_escape_log_field_ctl("x", escaped,
                                                               0));
            }
        }
    }

    printf("fuzz-cell-proto: %lu iterations, %lu accepted packets, no crash "
           "(seed=%u)\n", iterations, accepted, magnus_fuzz_state);
    return 0;
}
