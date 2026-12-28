/* magnus_cell_proto -- pure parsers for the honeycomb cell wire
 * packets (cycle0231).
 *
 * src/magnus_cell.c owns the transport (connect, listen, accept,
 * one packet in / one packet out over SOCK_SEQPACKET) and knows
 * nothing about what a packet says. Until this module existed the
 * other half -- turning the received bytes into fields -- lived as
 * inline sscanf() calls inside magnusd_dns_cell_main(),
 * magnus_dns_cell_readable(), magnusd_health_cell_main(),
 * magnus_health_cell_readable() and the log cell's verbatim
 * stderr write, each one tangled with the side effects it drives
 * (getaddrinfo, socket/connect, global cluster state, write()).
 * That made the five parsing surfaces -- every one of them reachable
 * by anything with filesystem access to a cell socket -- impossible
 * to fuzz or unit test in isolation.
 *
 * Everything here is a pure function of (buffer, length): no fds, no
 * globals, no allocation, no side effects. The caller keeps every
 * side effect and every piece of core state (which endpoint a token
 * names, whether a seq is still expected, how many clusters exist)
 * and re-checks the parsed indices against its own bounds; this
 * module enforces only what the protocol itself fixes.
 *
 * Shared rules, all fail-closed (reject, never repair):
 *   - Fields are separated by exactly one SP. No leading or trailing
 *     SP, no empty field, no TAB, no excess trailing tokens: the
 *     packet must end exactly where the last field ends. (sscanf()
 *     ignored anything past the last conversion, so "1 2 host JUNK"
 *     used to parse as a valid request.)
 *   - Integers are parsed by magnus_cell_proto_uint() below: ASCII
 *     digits only. No sign, no leading '+'/'-', no leading zeros, no
 *     whitespace, no overflow -- sscanf("%llu"/"%zu"/"%u") accepted
 *     "-1" and silently wrapped it to ULLONG_MAX/SIZE_MAX/UINT_MAX.
 *   - An embedded NUL is never a terminator here: the length is
 *     authoritative, so a NUL simply lands inside a field and every
 *     field rule (digits only / hostname charset / IPv4 literal /
 *     path charset) rejects it.
 *   - Boolean and enum fields must be exactly "0" or "1"; a reply's
 *     ok field is no longer "anything != 0 is success".
 */
#ifndef MAGNUS_CELL_PROTO_H
#define MAGNUS_CELL_PROTO_H

#include <stdbool.h>
#include <stddef.h>

/* Every cell packet any sender in this tree emits is well under this:
 * the DNS request/reply packets are built in 128/96-byte buffers and
 * the health request in a 640-byte one. The receive buffers are 512
 * (DNS cell), 768 (health cell) and 256 (both reply drains in
 * magnus.c), so this bound rejects nothing a peer legitimately sends
 * and caps the work a hostile one can ask for. */
#define MAGNUS_CELL_PROTO_PACKET_MAX 768

/* Both the DNS reply's resolved address and the health request's probe
 * target are IPv4 literals, validated with inet_pton(AF_INET) --
 * hence INET_ADDRSTRLEN, not the 63 bytes the old "%63s" allowed.
 * magnus_dns_result_t.address is itself char[16]. */
#define MAGNUS_CELL_PROTO_ADDRESS_MAX 16

/* Matches the old "%255s" plus NUL, and magnus_dns_endpoint_hostname /
 * magnus_health_check_path's own bounds. */
#define MAGNUS_CELL_PROTO_HOSTNAME_MAX 256
#define MAGNUS_CELL_PROTO_PATH_MAX 256

/* Protocol-level ceilings for the two index-shaped fields. The core
 * re-checks both against its own MAGNUS_MAX_UPSTREAMS /
 * MAGNUS_HEALTH_CELL_CLUSTERS (that is core state, not protocol), so
 * these only have to be loose enough never to reject a real sender
 * and tight enough that a wrapped "-1" can never get through. */
#define MAGNUS_CELL_PROTO_INDEX_MAX 65535u
#define MAGNUS_CELL_PROTO_CLUSTER_MAX 255u

/* magnus sends health_check_timeout_seconds * 1000, and both the
 * config key and the CLI flag bound that to 1..3600 s. */
#define MAGNUS_CELL_PROTO_TIMEOUT_MS_MAX 3600000u

/* The log cell's whole packet is an access-log batch; magnus builds it
 * in a buffer of exactly this size and the cell receives into one too. */
#define MAGNUS_CELL_PROTO_LOG_BATCH_MAX 8192

/* "<seq> <token> <hostname>" -- magnus -> DNS cell. */
typedef struct {
    unsigned long long seq;
    size_t token;                              /* endpoint index */
    char hostname[MAGNUS_CELL_PROTO_HOSTNAME_MAX];
} magnus_cell_proto_dns_request_t;

/* "<seq> <token> <ok> <address|->" -- DNS cell -> magnus. */
typedef struct {
    unsigned long long seq;
    size_t token;
    bool ok;
    /* Dotted-decimal IPv4, valid only when ok; "" otherwise. */
    char address[MAGNUS_CELL_PROTO_ADDRESS_MAX];
} magnus_cell_proto_dns_reply_t;

/* "<seq> <cluster> <index> <mode> <address> <port> <timeout_ms>
 *  <expected_status> <path>" -- magnus -> health cell. */
typedef struct {
    unsigned long long seq;
    unsigned cluster;
    size_t index;
    unsigned mode;                             /* 0 = TCP connect, 1 = HTTP */
    char address[MAGNUS_CELL_PROTO_ADDRESS_MAX];
    unsigned port;                             /* 1..65535 */
    unsigned timeout_ms;                       /* <= 3600000, 0 allowed */
    unsigned expected_status;                  /* 0 (mode 0) or 100..599 */
    /* mode 1: absolute path, no SP/C0/DEL. mode 0: exactly "-". */
    char path[MAGNUS_CELL_PROTO_PATH_MAX];
} magnus_cell_proto_health_request_t;

/* "<seq> <cluster> <index> <ok> <status>" -- health cell -> magnus. */
typedef struct {
    unsigned long long seq;
    unsigned cluster;
    size_t index;
    bool ok;
    unsigned status;                           /* 0..999 */
} magnus_cell_proto_health_reply_t;

/* Each returns true and fills *out only for a packet that satisfies
 * every rule above; on false *out is zeroed and the caller must drop
 * the packet (and, per each cell's own policy, freeze rather than
 * invent a result for it). `length` is the received byte count, never
 * a strlen: see the embedded-NUL rule. A NULL buffer or out, or
 * length 0 / > MAGNUS_CELL_PROTO_PACKET_MAX, is a rejection. */
bool magnus_cell_proto_parse_dns_request(const char *buffer, size_t length,
                                         magnus_cell_proto_dns_request_t *out);
bool magnus_cell_proto_parse_dns_reply(const char *buffer, size_t length,
                                       magnus_cell_proto_dns_reply_t *out);
bool magnus_cell_proto_parse_health_request(
    const char *buffer, size_t length,
    magnus_cell_proto_health_request_t *out);
bool magnus_cell_proto_parse_health_reply(
    const char *buffer, size_t length,
    magnus_cell_proto_health_reply_t *out);

/* The fifth surface: the log cell writes whatever it receives straight
 * to stderr, so a batch is a parsing surface even though it has no
 * fields. Accepts a non-empty batch of at most
 * MAGNUS_CELL_PROTO_LOG_BATCH_MAX bytes containing no NUL, no C0
 * control other than LF and HTAB, no DEL, (cycle0631) nothing that
 * decodes to a C1 control, and (cycle1031 RT-109) a final LF.
 *
 * --- why the final LF is part of the contract (cycle1031 RT-109) ----
 *
 * A batch is a stream of LF-terminated access-log records, and the log
 * cell relays it to stderr verbatim with no framing of its own. So a
 * batch whose last byte is not LF leaves an unterminated fragment on
 * the sink, and the very next batch -- from this peer or from any
 * other client the cell is serving -- is written immediately after it,
 * glued onto the same output line. Measured on 2.55.0 against
 * `magnusd --log-cell`, one rogue peer and one genuine worker:
 *
 *   access request_id=deadbeefdeadbeefaccess request_id=0123456789abc\
 *       def method=GET target=/admin/delete status=200 \
 *       latency_ms=1.00 client_ip=10.0.0.9
 *
 * i.e. the attacker chose the request_id prefix, the genuine
 * /admin/delete request lost its own line entirely, and nothing marks
 * either as damaged -- byte for byte the forged record cycle0631
 * RT-107 removed from the worker's own stderr path, reachable here
 * through the cell path instead (the path magnusd actually uses). A
 * log pipeline keyed on request_id sees an id that was never issued
 * and never sees the one that was.
 *
 * It is the same threat model this check already serves: a peer with
 * filesystem access to the socket and the cell's own UID, which is
 * what the NUL/escape-sequence rules above exist for. magnus's own
 * formatter cannot produce an unterminated batch (every record is
 * appended whole, LF included, and the buffer is only ever flushed at
 * a record boundary), so rejecting one costs no legitimate traffic and
 * fails closed on the rest.
 *
 * --- the C1 policy (cycle0631) -------------------------------------
 *
 * The C0 rule above left the C1 block, U+0080..U+009F, reachable, and
 * 0x9B there is CSI: a terminal or log viewer reading the cell's
 * stderr acts on it exactly as it acts on "ESC [", so a single byte in
 * a request target could rewrite earlier log lines, clear the screen
 * or set a window title. That byte *is* reachable from the network:
 * magnus_http_parse() rejects only bytes < 0x20 and 0x7f in a request
 * target, so `GET /<0x9B>2J HTTP/1.1` reaches magnus_access_log()
 * verbatim (measured, cycle0631) and so reaches this batch.
 *
 * Why the obvious fix is wrong. "Reject 0x80..0x9F" cannot be done at
 * the byte level: 0x80..0x9F is `10xxxxxx` with the high nibble 8 or
 * 9, i.e. precisely the lower half of UTF-8's continuation-byte range
 * 0x80..0xBF. Real text is made of those bytes -- "한" is EC 95 9C and
 * "글" is EA B8 80, so a byte-range ban would reject every Hangul,
 * Kanji and Cyrillic target this gateway logs today. That is not an
 * acceptable trade for a log-viewer hardening.
 *
 * Why it is nevertheless decidable. UTF-8 is a self-synchronising
 * prefix code: a continuation byte is well-formed *only* directly
 * after a lead byte that announces it, and no lead byte lies in
 * 0x80..0xBF. So walking the batch as UTF-8 separates the two cases
 * with no ambiguity at all -- 0x9C inside "EC 95 9C" is part of a
 * sequence; a 0x9B that starts no sequence is a lone 8-bit C1 control.
 *
 * The second form, which a pure byte-range rule would have missed
 * either way: U+0080..U+009F also has a *well-formed* UTF-8 encoding,
 * C2 80 .. C2 9F. A terminal in UTF-8 mode decodes C2 9B and acts on
 * it as CSI just as a legacy one acts on the bare 0x9B. Both forms are
 * therefore rejected, and nothing else is.
 *
 * What stays allowed, deliberately: malformed UTF-8 that cannot
 * introduce a control -- a stray 0xA0..0xBF continuation byte, the
 * overlong leads 0xC0/0xC1, 0xF5..0xFF, and a truncated or
 * surrogate sequence none of whose bytes is itself in 0x80..0x9F.
 * Rejecting those would turn this into a general UTF-8 validator and
 * would drop the raw Latin-1 / Shift-JIS targets a non-UTF-8 client
 * sends today, buying nothing: no terminal reads any of them as a
 * control introducer. The rule is "no C1 code point", not "valid
 * UTF-8".
 *
 * The corollary, stated because it surprises: a malformed sequence is
 * judged byte by byte, so one that *does* carry a 0x80..0x9F byte is
 * rejected for that byte alone. ED A0 80 (a UTF-16 surrogate) is
 * rejected because of its trailing 0x80, while ED A0 A0 is accepted;
 * E0 9B is rejected because E0 announces two continuation bytes, only
 * one arrived, and the 0x9B left over is then exactly the bare CSI a
 * non-UTF-8 terminal acts on. Both verdicts are the conservative
 * direction, which is the direction a log-relay check should err in.
 *
 * Both sides enforce it, with different jobs (the same split the rest
 * of this module uses):
 *   - Sender: magnus_access_log() runs every attacker-influenced field
 *     through magnus_cell_proto_escape_log_field() below, so magnus's
 *     own batch cannot contain a C1 in the first place. Escaping
 *     rather than dropping matters because one hostile request would
 *     otherwise cost up to an 8 KiB batch of *other* requests' log
 *     lines, and because it also covers the no-cell deployments
 *     (direct stderr / file) that this receiver check never sees.
 *   - Receiver (the log cell): rejects the whole batch, as it already
 *     does for C0/DEL. magnus's own formatter cannot produce a
 *     rejected batch, so a rejection still means a peer that is not
 *     magnus -- typically one injecting terminal escapes into whatever
 *     reads the cell's stderr. */
bool magnus_cell_proto_check_log_batch(const char *buffer, size_t length);

/* Copies the NUL-terminated `in` into `out` (capacity bytes, result
 * always NUL-terminated), percent-encoding every byte of every
 * sequence that would decode to a C1 control and nothing else: a lone
 * 0x9B becomes "%9B" and a well-formed C2 9B becomes "%C2%9B", while
 * "/검색?q=한글" is copied byte for byte. The walk is the same one
 * magnus_cell_proto_check_log_batch() performs, so its output is
 * guaranteed to satisfy that check (tests/fuzz-cell-proto.c asserts
 * exactly that over mutated input).
 *
 * Returns false, leaving `out` an empty string, when the result does
 * not fit; worst case is 3x the input, so a caller that sizes `out` at
 * 3 * strlen(in) + 1 never sees that. Pure: no globals, no
 * allocation. */
bool magnus_cell_proto_escape_log_field(const char *in, char *out,
                                        size_t capacity);

/* The same escape with the checker's C0 half folded in: every byte
 * below 0x20 and 0x7F (DEL) is percent-encoded as well, so the result
 * carries no control character of either range -- and, in particular,
 * no LF. Everything else is still copied byte for byte, '%' and '"'
 * included, so a field of printable ASCII (which is what every audit
 * detail in this tree is made of) comes out byte-identical.
 *
 * Two users, with different reasons for needing the wider set:
 *
 *   - magnusd's audit log (cycle2031 RT-116). The record is
 *     LF-framed, one line each, and its `detail` carries
 *     magnus_config_load()'s error text, which interpolates the
 *     config file's own `value` token and the operator's `--config`
 *     path. Neither is filtered for controls: a value may hold CR,
 *     HTAB, ESC or BEL (only LF is impossible there, because the
 *     parser splits on it), and a path may hold any byte but NUL and
 *     '/', LF included -- a filename with an embedded LF is legal on
 *     Linux, so `--config $'/tmp/a\nb'` put a literal newline in
 *     detail= and made one record read as two.
 *   - anything else that frames records with LF and quotes a field it
 *     does not control. magnus_access_log() does NOT need this one:
 *     its two quoted fields come off the HTTP request line, which the
 *     parser has already refused every C0 byte in, so escaping them
 *     with the C1-only form above keeps that path's output byte-for-
 *     byte what it has always been.
 *
 * Worst case is still 3x the input plus NUL (every byte escaped), and
 * the function is still pure. */
bool magnus_cell_proto_escape_log_field_ctl(const char *in, char *out,
                                            size_t capacity);

/* Exposed so magnus's own DNS-request sender can refuse a hostname this
 * module's parser would drop (a dropped request gets no reply, so the
 * core would otherwise wait out its cell timeout on every refresh).
 * True for a non-empty NUL-terminated hostname of letters, digits,
 * '-', '.' and '_' only -- the charset the DNS cell has always
 * required before calling getaddrinfo(). */
bool magnus_cell_proto_hostname_valid(const char *hostname);

/* Exposed for the two config/CLI validators that must agree with
 * parse_health_request()'s path rule (a health_check_path magnus would
 * accept but the cell rejects freezes every HTTP-mode probe silently).
 * True for a NUL-terminated absolute path of 1..MAGNUS_CELL_PROTO_
 * PATH_MAX-1 bytes with no SP, C0 control or DEL. */
bool magnus_cell_proto_path_valid(const char *path);

#endif /* MAGNUS_CELL_PROTO_H */
