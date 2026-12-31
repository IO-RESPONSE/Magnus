/* Pure cell-packet parsers -- see magnus_cell_proto.h for the wire
 * formats and the shared fail-closed rules this file implements. No
 * fds, no globals, no allocation, no side effects. */
#include "magnus_cell_proto.h"

#include <arpa/inet.h>
#include <limits.h>
#include <string.h>

/* Every wire struct the parsers below fill is smaller than one
 * packet, which is what lets magnus_cell_proto_begin() cap its
 * memset size at MAGNUS_CELL_PROTO_PACKET_MAX without ever
 * rejecting a real caller. */
_Static_assert(sizeof(magnus_cell_proto_dns_request_t)
                   <= MAGNUS_CELL_PROTO_PACKET_MAX,
               "dns request struct exceeds packet max");
_Static_assert(sizeof(magnus_cell_proto_dns_reply_t)
                   <= MAGNUS_CELL_PROTO_PACKET_MAX,
               "dns reply struct exceeds packet max");
_Static_assert(sizeof(magnus_cell_proto_health_request_t)
                   <= MAGNUS_CELL_PROTO_PACKET_MAX,
               "health request struct exceeds packet max");
_Static_assert(sizeof(magnus_cell_proto_health_reply_t)
                   <= MAGNUS_CELL_PROTO_PACKET_MAX,
               "health reply struct exceeds packet max");

/* Field walker. The packet is length-delimited, so a NUL byte is an
 * ordinary (always invalid) field byte rather than a terminator. */
/* Offset/length rather than cursor/limit pointers: every field access
 * is then guarded by an explicit `offset < length` comparison on
 * initialized integers, with no pointer arithmetic to prove in range. */
typedef struct {
    const char *buffer;
    size_t length;
    size_t offset;
    bool failed;
    bool separator_pending; /* last field was followed by a SP */
} magnus_cell_proto_scan_t;

static void
magnus_cell_proto_scan_init(magnus_cell_proto_scan_t *scan,
                            const char *buffer, size_t length)
{
    if (scan == NULL) return;
    scan->buffer = buffer;
    /* The bound is enforced here, at the point the length enters the
     * scan state, not only by magnus_cell_proto_begin() upstream:
     * a NULL buffer or an over-packet length scans as failed/empty
     * rather than being read, so every offset/cursor computation
     * below starts from length <= MAGNUS_CELL_PROTO_PACKET_MAX. */
    if (buffer == NULL || length > MAGNUS_CELL_PROTO_PACKET_MAX) {
        scan->length = 0;
        scan->failed = true;
    } else {
        scan->length = length;
        scan->failed = false;
    }
    scan->offset = 0;
    scan->separator_pending = false;
}

/* Yields the next SP-delimited field. An empty field (leading SP, two
 * SPs in a row, or a packet that ran out) fails the whole scan: once
 * `failed` is set every later call returns false, so callers can parse
 * straight through and check once at the end. */
static bool
magnus_cell_proto_field(magnus_cell_proto_scan_t *scan, const char **out,
                        size_t *out_length)
{
    size_t start = 0;
    size_t cursor = 0;
    if (scan == NULL || out == NULL || out_length == NULL) return false;
    *out = NULL;
    *out_length = 0;
    if (scan->failed || scan->buffer == NULL) {
        scan->failed = true;
        return false;
    }
    if (scan->length > MAGNUS_CELL_PROTO_PACKET_MAX
        || scan->offset > scan->length) {
        scan->failed = true;
        return false;
    }
    start = scan->offset;
    cursor = start;
    /* cursor only advances while cursor < length <= PACKET_MAX, so
     * cursor++ and the cursor + 1 separator step below are bounded
     * by a constant, and buffer[cursor] is always inside the packet. */
    while (cursor < scan->length) {
        if (scan->buffer[cursor] == ' ') break;
        cursor++;
    }
    if (cursor == start) {
        scan->failed = true;
        return false;
    }
    /* start < cursor <= length, so buffer + start is inside the packet
     * and cursor - start cannot underflow. */
    *out = scan->buffer + start;
    *out_length = cursor - start;
    if (cursor < scan->length) {
        scan->offset = cursor + 1; /* consume exactly one separator */
        scan->separator_pending = true;
    } else {
        scan->offset = cursor;
        scan->separator_pending = false;
    }
    return true;
}

/* True only when the last field consumed ended the packet: no excess
 * tokens and no trailing SP. */
static bool
magnus_cell_proto_scan_done(const magnus_cell_proto_scan_t *scan)
{
    return scan != NULL && !scan->failed && scan->buffer != NULL
           && scan->offset == scan->length && !scan->separator_pending;
}

/* Strict unsigned decimal: digits only, no sign, no leading zeros
 * (except "0" itself), no overflow, bounded by `max`. This is the
 * replacement for every sscanf() "%llu"/"%zu"/"%u" conversion on a
 * cell packet, each of which accepted a leading '-' or '+' (and
 * leading whitespace) and wrapped a negative value into the unsigned
 * result -- "-1" became ULLONG_MAX/SIZE_MAX/UINT_MAX. */
static bool
magnus_cell_proto_uint(const char *field, size_t length,
                       unsigned long long max, unsigned long long *out)
{
    unsigned long long value = 0;
    size_t i = 0;
    if (field == NULL || out == NULL) return false;
    *out = 0;
    if (length == 0 || length > 20) return false;
    if (length > 1 && field[0] == '0') return false;
    for (i = 0; i < length; i++) {
        unsigned char byte = (unsigned char) field[i];
        unsigned long long digit = 0;
        if (byte < '0' || byte > '9') return false;
        /* byte is in ['0', '9'] here, so the subtraction is in
         * [0, 9] and the widening cast is exact. */
        digit = (unsigned long long) (byte - '0');
        if (digit > 9ULL) return false;
        /* Overflow check with no subtraction and no multiplication
         * before the bound is proven: value*10+digit fits exactly when
         * value is below ULLONG_MAX/10, or equal to it with a digit no
         * larger than the final digit of ULLONG_MAX. This is what lets
         * callers pass max == ULLONG_MAX (the seq fields) safely. */
        if (value > ULLONG_MAX / 10ULL
            || (value == ULLONG_MAX / 10ULL
                && digit > ULLONG_MAX % 10ULL))
            return false;
        value = value * 10ULL + digit;
    }
    if (value > max) return false;
    *out = value;
    return true;
}

/* Copies a field out as a NUL-terminated string, rejecting a field
 * that does not fit or that contains a NUL byte of its own. */
static bool
magnus_cell_proto_copy(const char *field, size_t length, char *out,
                       size_t capacity)
{
    size_t i = 0;
    if (field == NULL || out == NULL || capacity == 0) return false;
    if (length == 0) return false;
    /* length < capacity dominates both the memcpy and the
     * out[length] terminator write below. */
    if (length >= capacity) return false;
    for (i = 0; i < length; i++)
        if (field[i] == '\0') return false;
    memcpy(out, field, length);
    out[length] = '\0';
    return true;
}

/* The hostname charset the DNS cell has always enforced before
 * handing anything to getaddrinfo(), moved here unchanged: letters,
 * digits, '-', '.', '_'. Enforced on the magnus side too now, so a
 * rogue cell cannot echo a token the core would log verbatim. */
bool
magnus_cell_proto_hostname_valid(const char *hostname)
{
    size_t length = 0;
    size_t i = 0;
    if (hostname == NULL || hostname[0] == '\0') return false;
    length = strlen(hostname);
    if (length >= MAGNUS_CELL_PROTO_HOSTNAME_MAX) return false;
    /* Index walk bounded by the checked length, not pointer
     * arithmetic a checker must relate back to the strlen. */
    for (i = 0; i < length; i++) {
        unsigned char byte = (unsigned char) hostname[i];
        bool alnum = (byte >= '0' && byte <= '9')
                     || (byte >= 'A' && byte <= 'Z')
                     || (byte >= 'a' && byte <= 'z');
        if (!alnum && byte != '-' && byte != '.' && byte != '_')
            return false;
    }
    return true;
}

/* An IPv4 literal, and only an IPv4 literal: inet_pton() rejects
 * "0x7f.1", "127.1", leading zeros and every hostname shape that
 * "%63s" used to wave through into magnus_cluster.endpoints[].address
 * (where a non-literal silently breaks every connect to that
 * endpoint) or into a connect() the health cell makes. */
static bool
magnus_cell_proto_address_valid(const char *address)
{
    struct in_addr parsed = {0};
    if (address == NULL) return false;
    return inet_pton(AF_INET, address, &parsed) == 1;
}

bool
magnus_cell_proto_path_valid(const char *path)
{
    size_t length = 0;
    size_t i = 0;
    if (path == NULL || path[0] != '/') return false;
    length = strlen(path);
    if (length >= MAGNUS_CELL_PROTO_PATH_MAX) return false;
    for (i = 0; i < length; i++) {
        unsigned char byte = (unsigned char) path[i];
        /* No SP (it would split the field and the probe's request
         * line), no C0 control and no DEL: the path is interpolated
         * straight into "GET %s HTTP/1.1\r\n", and a bare control byte
         * there is a malformed request target at best. SP/TAB/CR/LF
         * were already impossible via "%255s"; the other C0 bytes and
         * DEL were not, and went out on the wire unexamined. */
        if (byte <= 0x20 || byte == 0x7f) return false;
    }
    return true;
}

/* Shared preamble: a NULL argument or an out-of-range length is a
 * rejection, and *out is zeroed so a caller that ignores the return
 * value cannot read a half-filled struct. */
static bool
magnus_cell_proto_begin(const char *buffer, size_t length, void *out,
                        size_t out_size, size_t max_length,
                        magnus_cell_proto_scan_t *scan)
{
    if (out == NULL || scan == NULL || out_size == 0) return false;
    /* Cap the memset size at one packet: every real out struct is
     * statically asserted smaller above, so this only rejects a
     * caller passing a size no wire struct has. */
    if (out_size > MAGNUS_CELL_PROTO_PACKET_MAX) return false;
    memset(out, 0, out_size);
    memset(scan, 0, sizeof(*scan));
    if (buffer == NULL || length == 0 || length > max_length) return false;
    magnus_cell_proto_scan_init(scan, buffer, length);
    return true;
}

bool
magnus_cell_proto_parse_dns_request(const char *buffer, size_t length,
                                    magnus_cell_proto_dns_request_t *out)
{
    magnus_cell_proto_scan_t scan = {0};
    const char *field = NULL;
    size_t field_length = 0;
    unsigned long long seq = 0, token = 0;
    char hostname[MAGNUS_CELL_PROTO_HOSTNAME_MAX] = { 0 };

    if (!magnus_cell_proto_begin(buffer, length, out, sizeof(*out),
                                 MAGNUS_CELL_PROTO_PACKET_MAX, &scan))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length, ULLONG_MAX, &seq))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length,
                                   MAGNUS_CELL_PROTO_INDEX_MAX, &token))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_copy(field, field_length, hostname,
                                   sizeof(hostname))
        || !magnus_cell_proto_hostname_valid(hostname))
        return false;
    if (!magnus_cell_proto_scan_done(&scan))
        return false;
    /* Range re-proven at each cast/copy site: token was bounded by
     * MAGNUS_CELL_PROTO_INDEX_MAX inside magnus_cell_proto_uint(),
     * and the copy length is a named variable checked against the
     * destination field size before the + 1 terminator byte. */
    if (token > (unsigned long long) MAGNUS_CELL_PROTO_INDEX_MAX)
        return false;
    {
        size_t hostname_length = strnlen(hostname, sizeof(hostname) - 1);
        if (hostname_length >= sizeof(out->hostname)) return false;
        out->seq = seq;
        out->token = (size_t) token;
        memcpy(out->hostname, hostname, hostname_length + 1);
    }
    return true;
}

bool
magnus_cell_proto_parse_dns_reply(const char *buffer, size_t length,
                                  magnus_cell_proto_dns_reply_t *out)
{
    magnus_cell_proto_scan_t scan = {0};
    const char *field = NULL;
    size_t field_length = 0;
    unsigned long long seq = 0, token = 0, ok = 0;
    char address[MAGNUS_CELL_PROTO_ADDRESS_MAX] = { 0 };

    if (!magnus_cell_proto_begin(buffer, length, out, sizeof(*out),
                                 MAGNUS_CELL_PROTO_PACKET_MAX, &scan))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length, ULLONG_MAX, &seq))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length,
                                   MAGNUS_CELL_PROTO_INDEX_MAX, &token))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length, 1, &ok))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length))
        return false;
    if (ok != 0) {
        /* A success reply must carry a real IPv4 literal: this value
         * is copied straight into the endpoint's address. */
        if (!magnus_cell_proto_copy(field, field_length, address,
                                    sizeof(address))
            || !magnus_cell_proto_address_valid(address))
            return false;
    } else {
        /* A failure reply carries exactly the "-" placeholder the cell
         * sends, never a stray address nobody will look at. */
        if (field_length != 1 || field[0] != '-') return false;
        address[0] = '\0';
    }
    if (!magnus_cell_proto_scan_done(&scan)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    if (token > (unsigned long long) MAGNUS_CELL_PROTO_INDEX_MAX
        || ok > 1ULL) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    {
        size_t address_length = strnlen(address, sizeof(address) - 1);
        if (address_length >= sizeof(out->address)) {
            memset(out, 0, sizeof(*out));
            return false;
        }
        out->seq = seq;
        out->token = (size_t) token;
        out->ok = ok != 0;
        memcpy(out->address, address, address_length + 1);
    }
    return true;
}

bool
magnus_cell_proto_parse_health_request(const char *buffer, size_t length,
                                       magnus_cell_proto_health_request_t *out)
{
    magnus_cell_proto_scan_t scan = {0};
    const char *field = NULL;
    size_t field_length = 0;
    unsigned long long seq = 0, cluster = 0, index = 0, mode = 0;
    unsigned long long port = 0, timeout = 0, expected = 0;
    char address[MAGNUS_CELL_PROTO_ADDRESS_MAX] = { 0 };
    char path[MAGNUS_CELL_PROTO_PATH_MAX] = { 0 };

    if (!magnus_cell_proto_begin(buffer, length, out, sizeof(*out),
                                 MAGNUS_CELL_PROTO_PACKET_MAX, &scan))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length, ULLONG_MAX, &seq))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length,
                                   MAGNUS_CELL_PROTO_CLUSTER_MAX, &cluster))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length,
                                   MAGNUS_CELL_PROTO_INDEX_MAX, &index))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length, 1, &mode))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_copy(field, field_length, address,
                                   sizeof(address))
        || !magnus_cell_proto_address_valid(address))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length, 65535, &port)
        || port == 0)
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length,
                                   MAGNUS_CELL_PROTO_TIMEOUT_MS_MAX, &timeout))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length, 599, &expected))
        return false;
    /* Couple expected_status to mode: mode 0 (TCP connect) always sends 0
     * (never smuggling an HTTP status), while mode 1 (HTTP GET) must carry
     * a real 100..599 status (never 0, which would fail every real 200 OK
     * backend or match a bogus 000 status line). */
    if (mode == 0) {
        if (expected != 0) return false;
    } else {
        if (expected < 100) return false;
    }
    if (!magnus_cell_proto_field(&scan, &field, &field_length))
        return false;
    if (mode == 1) {
        if (!magnus_cell_proto_copy(field, field_length, path, sizeof(path))
            || !magnus_cell_proto_path_valid(path))
            return false;
    } else {
        /* Mode 0 (TCP connect) has no path and has always sent "-".
         * Accepting only that -- rather than any token, as before --
         * keeps a mode-0 request from smuggling a path the cell would
         * ignore today and some later version might not. */
        if (field_length != 1 || field[0] != '-') return false;
        path[0] = '-';
        path[1] = '\0';
    }
    if (!magnus_cell_proto_scan_done(&scan))
        return false;
    /* Every narrowing cast below is preceded by its own explicit
     * range check against the same bound magnus_cell_proto_uint()
     * enforced, so the proof sits at the cast site instead of
     * depending on tracing the max argument through the helper. */
    if (cluster > (unsigned long long) MAGNUS_CELL_PROTO_CLUSTER_MAX
        || index > (unsigned long long) MAGNUS_CELL_PROTO_INDEX_MAX
        || mode > 1ULL || port > 65535ULL
        || timeout > (unsigned long long) MAGNUS_CELL_PROTO_TIMEOUT_MS_MAX
        || expected > 599ULL)
        return false;
    {
        size_t address_length = strnlen(address, sizeof(address) - 1);
        size_t path_length = strnlen(path, sizeof(path) - 1);
        if (address_length >= sizeof(out->address)) return false;
        if (path_length >= sizeof(out->path)) return false;
        out->seq = seq;
        out->cluster = (unsigned) cluster;
        out->index = (size_t) index;
        out->mode = (unsigned) mode;
        memcpy(out->address, address, address_length + 1);
        out->port = (unsigned) port;
        out->timeout_ms = (unsigned) timeout;
        out->expected_status = (unsigned) expected;
        memcpy(out->path, path, path_length + 1);
    }
    return true;
}

bool
magnus_cell_proto_parse_health_reply(const char *buffer, size_t length,
                                     magnus_cell_proto_health_reply_t *out)
{
    magnus_cell_proto_scan_t scan = {0};
    const char *field = NULL;
    size_t field_length = 0;
    unsigned long long seq = 0, cluster = 0, index = 0, ok = 0, status = 0;

    if (!magnus_cell_proto_begin(buffer, length, out, sizeof(*out),
                                 MAGNUS_CELL_PROTO_PACKET_MAX, &scan))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length, ULLONG_MAX, &seq))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length,
                                   MAGNUS_CELL_PROTO_CLUSTER_MAX, &cluster))
        return false;
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length,
                                   MAGNUS_CELL_PROTO_INDEX_MAX, &index))
        return false;
    /* The old "%d ok" plus an "ok != 0" test meant "-1" (parsed as -1)
     * marked an endpoint healthy. Exactly "0" or "1" now. */
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length, 1, &ok))
        return false;
    /* The cell only ever reports a 3-digit HTTP status or 0. */
    if (!magnus_cell_proto_field(&scan, &field, &field_length)
        || !magnus_cell_proto_uint(field, field_length, 999, &status))
        return false;
    if (!magnus_cell_proto_scan_done(&scan)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    if (cluster > (unsigned long long) MAGNUS_CELL_PROTO_CLUSTER_MAX
        || index > (unsigned long long) MAGNUS_CELL_PROTO_INDEX_MAX
        || ok > 1ULL || status > 999ULL) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    out->seq = seq;
    out->cluster = (unsigned) cluster;
    out->index = (size_t) index;
    out->ok = ok != 0;
    out->status = (unsigned) status;
    return true;
}

/* Length of the well-formed UTF-8 sequence starting at `p` (2..4), or
 * 0 when `p` does not start one. RFC 3629 table 3-7 exactly: overlong
 * forms (C0/C1 leads, E0 80..9F, F0 80..8F), surrogates (ED A0..BF)
 * and anything above U+10FFFF (F4 90.., F5..FF) are all "not
 * well-formed", so their bytes are judged individually by the caller.
 * A sequence truncated by the end of the batch is not well-formed
 * either, which is the conservative answer: its continuation bytes
 * then stand on their own merits. */
static size_t
magnus_cell_proto_utf8_length(const unsigned char *p, size_t avail)
{
    unsigned char lead = 0;
    unsigned char low2 = 0x80, high2 = 0xBF;
    size_t need = 0;
    if (p == NULL || avail == 0) return 0;
    lead = p[0];

    if (lead >= 0xC2 && lead <= 0xDF) {
        need = 2;
    } else if (lead >= 0xE0 && lead <= 0xEF) {
        need = 3;
        if (lead == 0xE0) low2 = 0xA0;        /* no overlong 3-byte */
        else if (lead == 0xED) high2 = 0x9F;  /* no UTF-16 surrogate */
    } else if (lead >= 0xF0 && lead <= 0xF4) {
        need = 4;
        if (lead == 0xF0) low2 = 0x90;        /* no overlong 4-byte */
        else if (lead == 0xF4) high2 = 0x8F;  /* <= U+10FFFF */
    } else {
        return 0; /* 0x80..0xC1 (continuation or overlong), 0xF5..0xFF */
    }
    if (avail < need) return 0;
    if (avail < 2) return 0; /* need >= 2 above; p[1] proof is local */
    if (p[1] < low2 || p[1] > high2) return 0;
    for (size_t i = 2; i < need; i++) {
        if (i >= avail) return 0;
        if (p[i] < 0x80 || p[i] > 0xBF) return 0;
    }
    return need;
}

/* True when the sequence of `length` bytes at `p` decodes to a code
 * point in U+0080..U+009F -- the C1 control block. See the C1 policy
 * block comment in magnus_cell_proto.h. Two forms, both of which a
 * terminal or log viewer acts on:
 *   - length 1: a bare 0x80..0x9F byte (8-bit C1, what a terminal not
 *     in UTF-8 mode reads 0x9B as: CSI).
 *   - length 2: C2 80..C2 9F, the well-formed UTF-8 encoding of the
 *     same code points, which a terminal *in* UTF-8 mode decodes and
 *     acts on identically. */
static bool
magnus_cell_proto_is_c1(const unsigned char *p, size_t length)
{
    if (p == NULL) return false;
    if (length == 1) return p[0] >= 0x80 && p[0] <= 0x9F;
    if (length == 2) return p[0] == 0xC2 && p[1] >= 0x80 && p[1] <= 0x9F;
    return false;
}

bool
magnus_cell_proto_check_log_batch(const char *buffer, size_t length)
{
    const unsigned char *bytes = (const unsigned char *) buffer;
    size_t i = 0;
    if (buffer == NULL) return false;
    if (length == 0) return false;
    if (length > MAGNUS_CELL_PROTO_LOG_BATCH_MAX) return false;
    /* cycle1031 RT-109: an unterminated batch splices the next batch
     * onto its own last record -- see the final-LF block in
     * magnus_cell_proto.h for the forged line this produced. */
    if (buffer[length - 1] != '\n') return false;
    while (i < length) {
        unsigned char byte = bytes[i];
        size_t sequence = 0;
        if (byte < 0x80) {
            /* Unchanged since cycle0231: NUL and every C0 control but
             * LF and HTAB, plus DEL. */
            if (byte != '\n' && byte != '\t'
                && (byte < 0x20 || byte == 0x7f))
                return false;
            i++;
            continue;
        }
        /* cycle0631: the C1 rule. A byte >= 0x80 is still allowed --
         * real UTF-8 targets (Hangul, Kanji, Cyrillic) are made almost
         * entirely of bytes in 0x80..0xBF, so the 0x80..0x9F range
         * cannot be banned wholesale -- but it is now read in UTF-8
         * terms rather than byte terms, which is exactly what tells a
         * legitimate continuation byte from a lone C1 one. */
        /* i < length <= LOG_BATCH_MAX here, so length - i cannot
         * underflow and bytes + i stays inside the batch. */
        sequence = magnus_cell_proto_utf8_length(bytes + i, length - i);
        if (sequence > length - i) return false;
        if (sequence == 0) {
            /* Not the start of a well-formed sequence: this byte
             * stands alone, so a 0x80..0x9F here is an 8-bit C1
             * control and nothing else. Any other malformed byte
             * (a stray 0xA0..0xBF, 0xC0/0xC1, 0xF5..0xFF) is passed
             * through exactly as before -- it cannot introduce a
             * control sequence, and rejecting it would make this a
             * general UTF-8 validator and break the raw Latin-1 /
             * Shift-JIS targets that are logged today. */
            if (magnus_cell_proto_is_c1(bytes + i, 1)) return false;
            i++;
            continue;
        }
        if (magnus_cell_proto_is_c1(bytes + i, sequence)) return false;
        i += sequence; /* sequence <= length - i, checked above */
    }
    return true;
}

static bool
magnus_cell_proto_escape_walk(const char *in, char *out, size_t capacity,
                              bool escape_c0)
{
    static const char hex[] = "0123456789ABCDEF";
    const unsigned char *bytes = (const unsigned char *) in;
    size_t length = 0;
    size_t i = 0;
    size_t used = 0;

    if (in == NULL || out == NULL || capacity == 0) return false;
    out[0] = '\0';
    length = strlen(in);
    while (i < length) {
        size_t sequence = bytes[i] < 0x80
            ? 1 : magnus_cell_proto_utf8_length(bytes + i, length - i);
        size_t width = sequence == 0 ? 1 : sequence;
        /* width <= length - i dominates every bytes[i + k] access
         * and the i += width step below. */
        if (width > length - i) return false;
        /* Identical walk to magnus_cell_proto_check_log_batch(): whole
         * well-formed sequences are copied verbatim, a byte that
         * starts no sequence advances one. That is what makes the two
         * agree -- the escape writes only ASCII, so every byte after
         * it is re-read from the same position the checker would.
         *
         * cycle2031 RT-116: `escape_c0` adds the C0 half of the
         * checker's own rule (every byte below 0x20 plus DEL) to the
         * set that is escaped rather than copied. A C0 byte is always
         * width 1 -- it is below 0x80, so the ternary above took the
         * `1` arm without consulting magnus_cell_proto_utf8_length()
         * -- which is why one predicate can cover both halves. */
        if (magnus_cell_proto_is_c1(bytes + i, width)
            || (escape_c0 && width == 1
                && (bytes[i] < 0x20 || bytes[i] == 0x7f))) {
            for (size_t k = 0; k < width; k++) {
                if (capacity < 4) return false;
                if (used >= capacity - 3) return false;
                out[used] = '%';
                out[used + 1] = hex[(bytes[i + k] >> 4) & 0x0F];
                out[used + 2] = hex[bytes[i + k] & 0x0F];
                used += 3;
            }
        } else {
            if (width >= capacity) return false;
            if (used >= capacity - width) return false;
            memcpy(out + used, bytes + i, width);
            used += width; /* used + width < capacity, checked above */
        }
        i += width; /* width <= length - i, checked above */
    }
    if (used >= capacity) return false;
    out[used] = '\0';
    return true;
}

bool
magnus_cell_proto_escape_log_field(const char *in, char *out, size_t capacity)
{
    return magnus_cell_proto_escape_walk(in, out, capacity, false);
}

bool
magnus_cell_proto_escape_log_field_ctl(const char *in, char *out,
                                       size_t capacity)
{
    return magnus_cell_proto_escape_walk(in, out, capacity, true);
}
