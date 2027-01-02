#include "magnus_proxy.h"
#include "magnus_compression.h"
#include "magnus_http.h"
#include "magnus_strcopy.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* RT-164. Normalize only the wire field. Keep raw upstream axes for
 * cache admission. On overflow the conservative wire value is "*". */
static bool
magnus_proxy_vary(char *vary, bool add_encoding, char *out, size_t cap)
{
    size_t used = 0;
    bool encoding = add_encoding;
    char *state = NULL;
    if (vary == NULL || out == NULL || cap == 0) return false;
    out[0] = 0;
    for (char *token = strtok_r(vary, ", \t", &state); token != NULL;
         token = strtok_r(NULL, ", \t", &state)) {
        if (strcmp(token, "*") == 0) return magnus_strcopy(out, cap, "*");
        if (strcasecmp(token, "Accept-Encoding") == 0) {
            encoding = true;
            continue;
        }
        bool seen = false;
        for (const char *field = out; *field != 0; ) {
            size_t n = strcspn(field, ",");
            if (strlen(token) == n && strncasecmp(field, token, n) == 0) {
                seen = true;
                break;
            }
            field += n;
            if (*field == ',') field += 2;
        }
        if (seen) continue;
        int n = snprintf(out + used, cap - used, "%s%s", used ? ", " : "", token);
        if (n < 0 || (size_t)n >= cap - used) return false;
        used += (size_t)n;
    }
    return !encoding || magnus_strcopy(out + used, cap - used,
        used ? ", Accept-Encoding" : "Accept-Encoding");
}

static const char *const magnus_proxy_hop_by_hop_headers[] = {
    "connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "trailers", "transfer-encoding", "upgrade", NULL
};

/* RFC 9110 6.5.1's own enumeration of what a sender must never place in
 * a trailer section, as field names -- see magnus_proxy_trailer_relayable()
 * in magnus_proxy.h for why each category is here and what relaying one
 * would actually buy an attacker. The hop-by-hop list above is checked
 * separately and covers Trailer/Transfer-Encoding/Connection/TE/Upgrade/
 * the proxy-authentication pair, so none of those is repeated here. */
static const char *const magnus_proxy_forbidden_trailers[] = {
    /* Request identity belongs to Magnus, including in trailers. */
    "x-magnus-request-id",
    /* message framing */
    "content-length",
    /* routing */
    "host",
    /* request modifiers */
    "expect", "if-match", "if-modified-since", "if-none-match", "if-range",
    "if-unmodified-since", "max-forwards", "range",
    /* authentication */
    "authorization", "www-authenticate",
    /* content metadata */
    "content-encoding", "content-range", "content-type",
    /* response control data */
    "cache-control", "date", "expires", "location", "retry-after", "vary",
    "warning", "age", "proxy-connection", "content-location", "content-language",
    /* cookie state (RFC 6265 3: a recipient ignores these in a trailer
     * anyway, and a gateway that relays one is handing a client session
     * state the response's own header block never offered) */
    "cookie", "set-cookie", "set-cookie2",
    NULL
};

bool
magnus_proxy_is_hop_by_hop(const char *name)
{
    size_t index;
    for (index = 0; magnus_proxy_hop_by_hop_headers[index] != NULL; index++) {
        if (strcasecmp(name, magnus_proxy_hop_by_hop_headers[index]) == 0) {
            return true;
        }
    }
    return false;
}

bool
magnus_proxy_trailer_relayable(const char *name)
{
    size_t index;
    /* A pseudo-header never belongs in a trailer section on any
     * protocol (RFC 9113 8.1, RFC 9114 4.3). HTTP/1.1's own de-framer
     * rejects ':' in a field name before this is ever reached, but the
     * HTTP/2 upstream path (action=grpc) takes its trailers from the
     * peer's HPACK block instead, so the check belongs here, where both
     * share it. */
    if (name[0] == '\0' || name[0] == ':') return false;
    if (magnus_proxy_is_hop_by_hop(name)) return false;
    for (index = 0; magnus_proxy_forbidden_trailers[index] != NULL; index++) {
        if (strcasecmp(name, magnus_proxy_forbidden_trailers[index]) == 0)
            return false;
    }
    return true;
}

/* Appends an additional header field value onto a comma-separated
 * capture buffer (RFC 9110 5.3) instead of overwriting earlier values
 * (cycle1031 M-4). Sets *overflowed to true if a single value or the
 * merged list does not fit in dst_capacity, so callers fail closed
 * rather than truncating away a trailing no-store/private/Vary:*. */
/* True when a single Cache-Control header field value leaves a quoted-string
 * open at end-of-line. Checked per field before comma-merging so a second
 * Cache-Control header (e.g. `private, no-store, ext2="`) can never close an
 * earlier header's unterminated quote and swallow directives in between. */
static bool
magnus_proxy_has_unclosed_quote(const char *value, bool *no_transform)
{
    /* RT-180: inspect every directive before merging. Commas inside
     * quoted extension values do not start a new directive. */
    if (value == NULL || no_transform == NULL) return true;
    bool first = true;
    bool in_quotes = false;
    for (const char *p = value; *p != '\0'; p++) {
        if (!in_quotes && *p == ',') {
            first = true;
            continue;
        }
        if (first) {
            if (*p == ' ' || *p == '\t') continue;
            first = false;
            if (strncasecmp(p, "no-transform", 12) == 0
                && (p[12] == '\0' || p[12] == ',' || p[12] == '='
                    || p[12] == ' ' || p[12] == '\t'))
                *no_transform = true;
        }
        if (in_quotes) {
            if (*p == '\\' && p[1] != '\0') {
                p++;
                continue;
            }
            if (*p == '"') in_quotes = false;
        } else if (*p == '"') {
            in_quotes = true;
        }
    }
    return in_quotes;
}

static void
magnus_proxy_merge_header(char *dst, size_t dst_capacity, const char *value,
                          bool *overflowed)
{
    const char *start = value;
    const char *end;
    size_t value_length;

    if (*overflowed) return;
    while (*start == ' ' || *start == '\t') start++;
    end = start + strlen(start);
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
    value_length = (size_t) (end - start);
    if (value_length == 0) return;

    if (dst[0] == '\0') {
        if (value_length >= dst_capacity) {
            *overflowed = true;
            dst[0] = '\0';
            return;
        }
        memcpy(dst, start, value_length);
        dst[value_length] = '\0';
    } else {
        size_t current_length = strlen(dst);
        if (current_length + 2 + value_length >= dst_capacity) {
            *overflowed = true;
            return;
        }
        dst[current_length] = ',';
        dst[current_length + 1] = ' ';
        memcpy(dst + current_length + 2, start, value_length);
        dst[current_length + 2 + value_length] = '\0';
    }
}

static bool
magnus_proxy_header_has_token(const char *value, const char *token)
{
    size_t token_len = strlen(token);
    const char *p = value;

    while (*p != '\0') {
        const char *start;
        const char *end;
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (*p == '\0') break;
        start = p;
        while (*p != '\0' && *p != ',') p++;
        end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
        if ((size_t) (end - start) == token_len
            && strncasecmp(start, token, token_len) == 0)
            return true;
    }
    return false;
}

/* Reduces an upstream `Trailer:` field value (cycle0031 RT-146) to the
 * comma-separated list of names this gateway would actually relay, for
 * HTTP/1.1's own chunked response to announce verbatim. A name that is
 * not a valid token, is hop-by-hop/forbidden
 * (magnus_proxy_trailer_relayable()), or is listed as a connection
 * option by this same response's `Connection:` header is left out --
 * announcing a name the trailer relay will then drop is exactly the
 * mismatch RT-146 is about, read from the other end.
 *
 * RT-207: reject declarations exceeding 191 merged or normalized bytes,
 * eight relayable names or 63 bytes per name. Fail before sending headers.
 * Undeclared excess fields fail chunk decoding before the final chunk. */
static bool
magnus_proxy_filter_trailer_declaration(const char *raw,
                                        const char *connection_options,
                                        bool connection_options_overflow,
                                        char *out, size_t out_capacity)
{
    const char *p = raw;
    size_t total = 0;
    size_t count = 0;

    out[0] = '\0';
    if (connection_options_overflow) return true;
    while (*p != '\0') {
        char name[64];
        const char *start;
        const char *end;
        size_t length;

        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (*p == '\0') break;
        start = p;
        while (*p != '\0' && *p != ',') p++;
        end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
        length = (size_t) (end - start);
        if (length >= sizeof(name)) return false;
        memcpy(name, start, length);
        name[length] = '\0';
        for (size_t i = 0; i < length; i++) {
            if (!magnus_http_token_char((unsigned char) name[i])) {
                length = 0;
                break;
            }
        }
        if (length == 0) continue;
        if (!magnus_proxy_trailer_relayable(name)) continue;
        if (magnus_proxy_header_has_token(connection_options, name)) continue;
        if (total + (total ? 2 : 0) + length >= out_capacity
            || ++count > MAGNUS_PROXY_TRAILERS_MAX) {
            /* More names than the relay can carry
             * (MAGNUS_PROXY_TRAILERS_MAX) is the same situation as a
             * list that does not fit: announcing names this gateway
             * would then drop is the very mismatch RT-146 is about. */
            out[0] = '\0';
            return false;
        }
        if (total) {
            out[total++] = ',';
            out[total++] = ' ';
        }
        memcpy(out + total, name, length);
        total += length;
        out[total] = '\0';
    }
    return true;
}

static bool
magnus_proxy_parse_status_line(char *line, unsigned *status, char *reason,
                               size_t reason_capacity)
{
    char *space;
    char *reason_start;
    unsigned code;

    /* Cycle 2040, vulnerability 1-3 (the "additional observation" on
     * this same function): without an "HTTP/<digit>.<digit> " prefix
     * check (RFC 9112 2.3), any non-HTTP service whose first line
     * happened to contain a space followed by three digits -- an SSRF
     * target speaking SMTP, Redis, or anything else -- was promoted to
     * a well-formed HTTP/1.1 response and relayed to the client.
     * Requiring exact "HTTP/" DIGIT "." DIGIT SP also prevents C0/DEL
     * control bytes or arbitrary junk in the version token (e.g.
     * "HTTP/1\x01 200 OK") from being laundered into HTTP/1.1. Require
     * strictly 3 ASCII digits for the status code (rejecting signed/
     * wrapping/leading-space/trailing-junk tokens like "+200",
     * "-18446744073709551416", "200abc") and reject C0/DEL control
     * bytes in the reason phrase. */
    if (strncmp(line, "HTTP/", 5) != 0) return false;
    if (line[5] < '0' || line[5] > '9'
        || line[6] != '.'
        || line[7] < '0' || line[7] > '9'
        || line[8] != ' ')
        return false;

    space = line + 9;
    if (space[0] < '0' || space[0] > '9'
        || space[1] < '0' || space[1] > '9'
        || space[2] < '0' || space[2] > '9')
        return false;
    if (space[3] != '\0' && space[3] != ' ') return false;
    code = (unsigned) ((space[0] - '0') * 100
                       + (space[1] - '0') * 10
                       + (space[2] - '0'));
    if (code < 100 || code > 599) return false;

    reason_start = space + 3;
    while (*reason_start == ' ') reason_start++;
    for (const char *scan = reason_start; *scan != '\0'; scan++) {
        unsigned char c = (unsigned char) *scan;
        if ((c < 0x20 && c != '\t') || c == 0x7f) return false;
    }
    /* RT-154: strncpy() plus a hand-written terminator, guarded by a
     * separate capacity test. magnus_strcopy_trunc() takes the capacity
     * as its argument, tolerates a zero capacity itself, truncates at
     * the same byte and always terminates. */
    magnus_strcopy_trunc(reason, reason_capacity, reason_start);
    *status = code;
    return true;
}

/* RT-208: max counts the current request too. Invalid or overflowing
 * limits disable reuse, and repeated limits can only tighten the cap. */
static unsigned
magnus_proxy_keep_alive_limit(const char *value, unsigned limit)
{
    if (value == NULL) return 0;
    while (*value != '\0') {
        value += strspn(value, " \t,");
        if (strncasecmp(value, "max", 3) == 0
            && (value[3] == '\0' || strchr(" \t=,", value[3]) != NULL)) {
            value += 3;
            value += strspn(value, " \t");
            if (*value != '=') return 0;
            value++;
            value += strspn(value, " \t");
            if (!isdigit((unsigned char)*value)) return 0;
            unsigned n = 0;
            do {
                unsigned digit = (unsigned)(*value - '0');
                if (n > (UINT_MAX - digit) / 10U) return 0;
                n = n * 10U + digit;
                value++;
            } while (isdigit((unsigned char)*value));
            value += strspn(value, " \t");
            if (*value != '\0' && *value != ',') return 0;
            if (n < limit) limit = n;
        }
        value += strcspn(value, ",");
    }
    return limit;
}

int
magnus_proxy_sanitize_response_headers_ex(char *raw, size_t header_length,
                                       char *out, size_t out_capacity,
                                       const char *affinity_cookie_value,
                                       bool client_wants_close,
                                       size_t compressed_content_length,
                                       const char *compressed_content_encoding,
                                       magnus_proxy_response_info_t *info,
                                       size_t *out_cacheable_prefix_length,
                                       bool affinity_cookie_secure)
{
    magnus_http_header_lines_t lines;
    char *line;
    char reason[64] = "Upstream Response";
    unsigned status;
    int written;
    size_t total;
    bool content_length_seen = false;
    bool content_length_valid = true;
    bool transfer_encoding_seen = false;
    bool upstream_wants_close = false;
    bool upstream_wants_keep_alive = false;
    unsigned long content_length = 0;
    bool has_set_cookie = false;
    bool has_content_encoding = false;
    bool compressing = compressed_content_length != (size_t) -1;
    /* Roadmap 2a-10: the streaming-proxy-dispatch-compression, close-
     * delimited sentinel -- see this function's own doc comment. Still
     * `compressing` (so the upstream's own Content-Length line is
     * dropped, same as the whole-buffered compressed case), but the
     * real length can never be known ahead of time, so no Content-
     * Length is ever written, and (at the time this sentinel was
     * added) the client-facing Connection was forced to "close"
     * regardless of client_wants_close/has_content_length, since no
     * chunked response writer existed in this codebase yet. Superseded
     * by streaming_chunked below (roadmap 2a-14) for HTTP/1.1's own
     * proxy dispatch once that writer existed -- kept here, unused by
     * any current caller, only because h2/h3's own proxy-dispatch
     * streaming compression (2a-11/2a-12) still route through this
     * same close-delimited shape (chunked encoding is an HTTP/1.1-only
     * concept; h2/h3 never needed either sentinel's own Connection
     * handling in the first place, since both protocols already drop
     * the Connection header sanitize would otherwise append). */
    bool streaming_compressed = compressed_content_length == (size_t) -2;
    /* Roadmap 2a-14: the streaming-proxy-dispatch-compression, chunked-
     * encoded sentinel -- HTTP/1.1's own real Transfer-Encoding:
     * chunked writer (2a-13) applied to proxy dispatch. Also
     * `compressing` (drops the upstream's own Content-Length the same
     * way), but unlike streaming_compressed above, this emits
     * Transfer-Encoding: chunked instead of forcing Connection: close,
     * and keep_client_alive below is left to the ordinary
     * has_content_length-independent client_wants_close check just
     * like every non-streaming response already gets -- the whole
     * point of having a chunked writer at all. */
    bool streaming_chunked = compressed_content_length == (size_t) -3;
    char cache_control[sizeof(info->cache_control)] = "";
    char expires[sizeof(info->expires)] = "";
    char etag[sizeof(info->etag)] = "";
    char last_modified[sizeof(info->last_modified)] = "";
    char vary[sizeof(info->vary)] = "";
    char content_type[sizeof(info->content_type)] = "";
    char connection_options[sizeof(info->connection_options)] = "";
    char trailer_declaration[sizeof(info->trailer_declared)] = "";
    bool age_seen = false;
    uint64_t age = 0;
    bool cache_control_overflow = false;
    bool no_transform = false;
    bool vary_overflow = false;
    bool connection_options_overflow = false;
    bool trailer_declaration_overflow = false;

    /* Cycle 2040, vulnerability 1-3: header_length is the real boundary
     * now (it used to be ignored outright), and the block is split on
     * CRLF *sequences* only -- never on a bare CR or a bare LF, which
     * strtok_r(raw, "\r\n", ...) accepted as independent delimiters and
     * so laundered an injected byte inside an upstream header value into
     * a complete extra header field on the way out. Any such byte now
     * fails the whole response closed (-1, which every caller turns into
     * 502 Bad Gateway) rather than being relayed in any form. See
     * magnus_http_header_lines_t's own doc comment. */
    magnus_http_header_lines_init(&lines, raw, header_length, false);
    line = magnus_http_header_lines_next(&lines);
    if (line == NULL || !magnus_proxy_parse_status_line(line, &status, reason,
                                                         sizeof(reason))) {
        return -1;
    }

    if (info == NULL) return -1;
    info->location[0] = info->content_location[0] = 0;
    bool location_seen = false, content_location_seen = false;
    bool upstream_http_11 = strncmp(line, "HTTP/1.1 ", 9) == 0;
    bool upstream_http_10 = strncmp(line, "HTTP/1.0 ", 9) == 0;
    unsigned request_limit = UINT_MAX;
    /* RFC 9110 7.6.1: collect nominations before emitting or caching
     * earlier fields. Restore each split CR for the validation pass.
     * Refuse an incomplete list or a nominated framing length. */
    if (upstream_http_10) {
        magnus_http_header_lines_t scan = lines;
        while ((line = magnus_http_header_lines_next(&scan)) != NULL) {
            if (strncasecmp(line, "Connection:", 11) == 0)
                magnus_proxy_merge_header(connection_options,
                    sizeof(connection_options), line + 11,
                    &connection_options_overflow);
            char *end = line + strlen(line);
            if (end < scan.end) *end = '\r';
        }
        if (magnus_http_header_lines_malformed(&scan)
            || connection_options_overflow
            || magnus_proxy_header_has_token(connection_options, "content-length"))
            return -1;
    }
    bool chunked = upstream_http_11;
    written = snprintf(out, out_capacity, "HTTP/1.1 %u %s\r\n", status, reason);
    if (written < 0 || (size_t) written >= out_capacity) return -1;
    total = (size_t) written;
    size_t status_length = total;

    for (line = magnus_http_header_lines_next(&lines); line != NULL;
         line = magnus_http_header_lines_next(&lines)) {
        char *colon;
        char name[64];
        size_t name_length;
        char *value;

        if (line[0] == '\0') continue;
        colon = strchr(line, ':');
        if (colon == NULL) return -1;
        name_length = (size_t) (colon - line);
        if (name_length == 0 || name_length >= sizeof(name)) return -1;
        memcpy(name, line, name_length);
        name[name_length] = '\0';
        /* RFC 9110 5.1 / 5.5: reject whitespace or non-token bytes in header
         * field names (prevents "Transfer-Encoding : chunked" bypassing
         * hop-by-hop stripping, matching magnus_fastcgi/magnus_uwsgi) and
         * C0/DEL control bytes inside header values. */
        for (size_t i = 0; i < name_length; i++) {
            if (!magnus_http_token_char((unsigned char) name[i]))
                return -1;
        }

        value = colon + 1;
        while (*value == ' ' || *value == '\t') value++;
        for (const char *scan = value; *scan != '\0'; scan++) {
            unsigned char c = (unsigned char) *scan;
            if ((c < 0x20 && c != '\t') || c == 0x7f) return -1;
        }

        /* RT-187: keep origin IDs out of both the wire and cache prefix.
         * Each transport adds its own ID when submitting the response. */
        if (strcasecmp(name, "x-magnus-request-id") == 0) continue;

        /* Inspect Connection/Content-Length/Transfer-Encoding for framing
         * purposes even though (being hop-by-hop) none of them get
         * forwarded verbatim below -- what the client and the connection
         * pool actually see is decided from these facts, not by passing
         * the upstream's own header through. */
        if (strcasecmp(name, "connection") == 0) {
            /* cycle0031 RT-146: the whole option list is kept, not just
             * the one name that used to matter -- every field named
             * here is connection-specific (RFC 9110 7.6.1) and must be
             * dropped from the trailer section too, not only from the
             * header block. */
            if (!upstream_http_10)
                magnus_proxy_merge_header(connection_options,
                    sizeof(connection_options), value, &connection_options_overflow);
            if (magnus_proxy_header_has_token(value, "close"))
                upstream_wants_close = true;
            if (magnus_proxy_header_has_token(value, "keep-alive"))
                upstream_wants_keep_alive = true;
        } else if (upstream_http_10 && strcasecmp(name, "keep-alive") == 0) {
            request_limit = magnus_proxy_keep_alive_limit(value, request_limit);
        } else if (strcasecmp(name, "transfer-encoding") == 0) {
            if (transfer_encoding_seen || strncasecmp(value, "chunked", 7)
                || value[7 + strspn(value + 7, " \t")] != 0)
                chunked = false;
            transfer_encoding_seen = true;
        } else if (strcasecmp(name, "content-length") == 0) {
            char *end;
            unsigned long parsed;
            if (content_length_seen) {
                content_length_valid = false;
            } else {
                content_length_seen = true;
                for (const char *scan = value; *scan != '\0'; scan++)
                    if (!isdigit((unsigned char) *scan))
                        content_length_valid = false;
                if (content_length_valid) {
                    errno = 0;
                    parsed = strtoul(value, &end, 10);
                    if (errno != 0 || end == value || *end != '\0')
                        content_length_valid = false;
                    else
                        content_length = parsed;
                }
            }
        } else if (strcasecmp(name, "location") == 0) {
            if (location_seen || !magnus_strcopy(info->location, sizeof(info->location), value))
                info->location[0] = 0;
            location_seen = true;
            if (upstream_http_10
                && magnus_proxy_header_has_token(connection_options, name))
                continue;
        } else if (strcasecmp(name, "content-location") == 0) {
            if (content_location_seen || !magnus_strcopy(info->content_location, sizeof(info->content_location), value))
                info->content_location[0] = 0;
            content_location_seen = true;
            if (upstream_http_10
                && magnus_proxy_header_has_token(connection_options, name))
                continue;
        } else if (upstream_http_10
                   && magnus_proxy_header_has_token(connection_options, name)) {
            continue;
        } else if (strcasecmp(name, "set-cookie") == 0) {
            /* Presence alone matters for cacheability (see
             * magnus_proxy_response_info_t's own comment) -- the value
             * itself is still relayed to *this* client normally below,
             * just never stored in a shared cache entry other clients
             * would also receive it from. */
            has_set_cookie = true;
        } else if (!age_seen && strcasecmp(name, "age") == 0) {
            /* RFC 9111 section 5.1: only the first list member counts. */
            const char *scan = value;
            age_seen = true;
            while (*scan >= '0' && *scan <= '9') {
                unsigned digit = (unsigned)(*scan - '0');
                age = age > (UINT64_MAX - digit) / 10
                    ? UINT64_MAX : age * 10 + digit;
                scan++;
            }
            while (*scan == ' ' || *scan == '\t') scan++;
            if (*scan != '\0' && *scan != ',') age = 0;
        } else if (strcasecmp(name, "cache-control") == 0) {
            if (magnus_proxy_has_unclosed_quote(value, &no_transform)) {
                cache_control_overflow = true;
            } else {
                magnus_proxy_merge_header(cache_control, sizeof(cache_control),
                                          value, &cache_control_overflow);
            }
        } else if (strcasecmp(name, "expires") == 0) {
            magnus_strcopy_trunc(expires, sizeof(expires), value);
        } else if (strcasecmp(name, "etag") == 0) {
            magnus_strcopy_trunc(etag, sizeof(etag), value);
            /* RT-204. The origin's strong tag only validates its own bytes. */
            if (compressing && strncmp(value, "W/", 2) != 0) continue;
        } else if (strcasecmp(name, "last-modified") == 0) {
            magnus_strcopy_trunc(last_modified, sizeof(last_modified), value);
        } else if (strcasecmp(name, "vary") == 0) {
            magnus_proxy_merge_header(vary, sizeof(vary), value,
                                      &vary_overflow);
            continue;
        } else if (strcasecmp(name, "content-type") == 0) {
            magnus_strcopy_trunc(content_type, sizeof(content_type), value);
        } else if (strcasecmp(name, "trailer") == 0) {
            /* cycle0031 RT-146. `Trailer` is hop-by-hop, so the field
             * itself is dropped from the relayed header block a few
             * lines below like every other one; what is captured here
             * is its *content*, which HTTP/1.1's own chunked relay
             * re-announces after filtering (see
             * magnus_proxy_filter_trailer_declaration()). Merged rather
             * than overwritten so a response that split the list across
             * two `Trailer` fields (RFC 9110 5.3) announces both. */
            magnus_proxy_merge_header(trailer_declaration,
                                      sizeof(trailer_declaration), value,
                                      &trailer_declaration_overflow);
        } else if (strcasecmp(name, "content-encoding") == 0) {
            /* Presence alone matters (roadmap 2a-2) -- a response the
             * upstream already encoded itself is never eligible for a
             * second, magnus-applied encoding on top; the value itself
             * still passes through to the client below like any other
             * ordinary header, same reasoning as set-cookie above. */
            has_content_encoding = true;
        }

        if (magnus_proxy_is_hop_by_hop(name)) continue;
        /* Roadmap 2a-2: the upstream's own Content-Length line is
         * dropped here, not forwarded, when this call is building the
         * *compressed* response's own header block (compressing ==
         * true) -- the real, compressed length is written once, after
         * this loop, alongside Content-Encoding/Vary below, instead.
         * Forwarding both would be a duplicate Content-Length header,
         * which magnus_http_parse() (and every other well-behaved HTTP
         * parser) must reject. */
        if (compressing && strcasecmp(name, "content-length") == 0) continue;

        written = snprintf(out + total, out_capacity - total, "%s\r\n", line);
        if (written < 0 || (size_t) written >= out_capacity - total) return -1;
        total += (size_t) written;
    }

    /* A bare CR/LF anywhere in the block stops the loop above early --
     * reject the response outright instead of relaying the (necessarily
     * truncated, and possibly injection-bearing) part that did parse. */
    if (magnus_http_header_lines_malformed(&lines)) return -1;

    if (content_length_seen && !content_length_valid) return -1;

    size_t fields_end = total;
    char axes[128] = "";
    char wire_vary[288] = "";
    if (info == NULL) return -1;
    info->no_transform = no_transform || cache_control_overflow;
    bool can_encode = !info->no_transform && status == 200 && !has_content_encoding
        && content_length_seen && !transfer_encoding_seen
        && content_length >= MAGNUS_COMPRESSION_MIN_SIZE
        && magnus_content_type_compressible(content_type);
    if (vary_overflow || !magnus_strcopy(axes, sizeof(axes), vary)
        || !magnus_proxy_vary(axes, compressing || can_encode,
                              wire_vary, sizeof(wire_vary))) {
        vary_overflow = true;
        magnus_strcopy_trunc(wire_vary, sizeof(wire_vary), "*");
    }
    if (wire_vary[0] != 0) {
        written = snprintf(out + total, out_capacity - total, "Vary: %s\r\n", wire_vary);
        if (written < 0 || (size_t)written >= out_capacity - total) return -1;
        total += (size_t)written;
    }
    info->can_encode = can_encode;

    /* Everything above this point -- status line plus every pass-through
     * header field -- is what a cache entry may store; everything below
     * (the affinity Set-Cookie, then Connection/X-Magnus-Via) is specific
     * to *this* relay and must never be replayed to a different client
     * from a stored entry -- see this function's own doc comment on
     * out_cacheable_prefix_length. */
    if (out_cacheable_prefix_length != NULL) *out_cacheable_prefix_length = total;

    if (compressing && streaming_chunked) {
        written = snprintf(out + total, out_capacity - total,
                           "Content-Encoding: %s\r\n"
                           "Transfer-Encoding: chunked\r\n",
                           compressed_content_encoding);
        if (written < 0 || (size_t) written >= out_capacity - total) return -1;
        total += (size_t) written;
    } else if (compressing && streaming_compressed) {
        written = snprintf(out + total, out_capacity - total,
                           "Content-Encoding: %s\r\n",
                           compressed_content_encoding);
        if (written < 0 || (size_t) written >= out_capacity - total) return -1;
        total += (size_t) written;
    } else if (compressing) {
        written = snprintf(out + total, out_capacity - total,
                           "Content-Length: %zu\r\nContent-Encoding: %s\r\n",
                           compressed_content_length,
                           compressed_content_encoding);
        if (written < 0 || (size_t) written >= out_capacity - total) return -1;
        total += (size_t) written;
    }

    /* Keep Vary and coding/framing inside the bounded H2/H3 field
     * lists even when the origin supplied many optional fields. */
    if (total > fields_end && fields_end > status_length) {
        char generated[512] = {0};
        size_t n = total - fields_end;
        if (n > sizeof(generated) || total >= out_capacity) return -1;
        memcpy(generated, out + fields_end, n);
        memmove(out + status_length + n, out + status_length,
                fields_end - status_length);
        memcpy(out + status_length, generated, n);
    }

    if (affinity_cookie_value != NULL) {
        written = snprintf(out + total, out_capacity - total,
                           "Set-Cookie: " MAGNUS_AFFINITY_COOKIE_NAME
                           "=%s; Path=/; HttpOnly; SameSite=Lax%s\r\n",
                           affinity_cookie_value,
                           affinity_cookie_secure ? "; Secure" : "");
        if (written < 0 || (size_t) written >= out_capacity - total) return -1;
        total += (size_t) written;
    }

    /* RT-154: these two overflow fallbacks were strcpy() of a literal
     * into a 256-/128-byte local; the four header captures above were
     * strncpy() plus a hand-written terminator. All of them are
     * capacity-carrying copies now -- same truncation point, same
     * terminator, same bytes. */
    if (cache_control_overflow)
        magnus_strcopy_trunc(cache_control, sizeof(cache_control), "no-store");
    if (vary_overflow) magnus_strcopy_trunc(vary, sizeof(vary), "*");

    info->age = magnus_proxy_header_has_token(connection_options, "age") ? 0 : age;
    info->status = status;
    memcpy(info->connection_options, connection_options,
           sizeof(info->connection_options));
    info->connection_options_overflow = connection_options_overflow;
    if (trailer_declaration_overflow
        || !magnus_proxy_filter_trailer_declaration(
            trailer_declaration, connection_options,
            connection_options_overflow, info->trailer_declared,
            sizeof(info->trailer_declared))) return -1;
    info->chunked = transfer_encoding_seen && chunked && !content_length_seen;
    info->has_transfer_encoding = transfer_encoding_seen;
    info->cache_header_overflow = cache_control_overflow || vary_overflow;
    info->has_content_length = content_length_seen && !transfer_encoding_seen;
    info->content_length = info->has_content_length ? content_length : 0;
    /* RFC 9112 9.3 (cycle1831 RT-145): HTTP/1.1 persists by default unless
     * Connection: close is present; HTTP/1.0 closes by default unless
     * Connection: keep-alive is explicitly present (and Connection: close
     * is absent). Pooling a non-persistent HTTP/1.0 socket hands the next
     * request an fd the origin is already closing, racing
     * magnus_pool_checkout()'s MSG_PEEK probe. */
    info->request_limit = request_limit;
    info->upstream_poolable = info->has_content_length && request_limit > 1
        && !upstream_wants_close
        && (upstream_http_11
            || (upstream_http_10 && upstream_wants_keep_alive));
    /* Roadmap 2a-14: streaming_chunked never needs has_content_length
     * (chunked framing has no use for the upstream's own declared
     * length at all) and is never forced false the way streaming_
     * compressed's own close-delimited framing still is -- respecting
     * client_wants_close alone is the whole point of having a chunked
     * writer to fall back on instead of always closing. */
    info->keep_client_alive = streaming_chunked
        ? !client_wants_close
        : !client_wants_close && info->has_content_length
              && !streaming_compressed;
    info->has_set_cookie = has_set_cookie;
    /* RT-154: six strcpy() calls whose safety rested on each local
     * above being declared `char x[sizeof(info->x)]`. That equality
     * still holds, so none of these can truncate -- but the capacity is
     * now part of the call rather than something a reader (or a
     * checker) has to go and verify at the declaration. */
    magnus_strcopy_trunc(info->cache_control, sizeof(info->cache_control),
                         cache_control);
    magnus_strcopy_trunc(info->expires, sizeof(info->expires), expires);
    magnus_strcopy_trunc(info->etag, sizeof(info->etag), etag);
    magnus_strcopy_trunc(info->last_modified, sizeof(info->last_modified),
                         last_modified);
    magnus_strcopy_trunc(info->vary, sizeof(info->vary), vary);
    magnus_strcopy_trunc(info->content_type, sizeof(info->content_type),
                         content_type);
    info->has_content_encoding = has_content_encoding;

    written = snprintf(out + total, out_capacity - total,
                       "Connection: %s\r\nX-Magnus-Via: magnus-proxy/0.1\r\n\r\n",
                       info->keep_client_alive ? "keep-alive" : "close");
    if (written < 0 || (size_t) written >= out_capacity - total) return -1;
    total += (size_t) written;

    return (int) total;
}

int
magnus_proxy_sanitize_response_headers(bool client_tls, char *raw, size_t header_length,
                                       char *out, size_t out_capacity,
                                       const char *affinity_cookie_value,
                                       bool client_wants_close,
                                       size_t compressed_content_length,
                                       const char *compressed_content_encoding,
                                       magnus_proxy_response_info_t *info,
                                       size_t *out_cacheable_prefix_length)
{
    /* Transport form: client_tls is the affinity cookie's Secure
     * decision (see the _ex declaration in magnus_proxy.h for why that
     * is a transport decision, not a default either way). */
    return magnus_proxy_sanitize_response_headers_ex(
        raw, header_length, out, out_capacity, affinity_cookie_value,
        client_wants_close, compressed_content_length,
        compressed_content_encoding, info, out_cacheable_prefix_length,
        client_tls);
}

/* Extensions are consumed locally. Validate token and quoted-string
 * boundaries so a malformed size line cannot change the body boundary. */
static bool
chunk_extensions(const char *p)
{
    while (*p) {
        p += strspn(p, " \t");
        if (*p++ != ';') return false;
        p += strspn(p, " \t");
        if (!magnus_http_token_char((unsigned char) *p)) return false;
        while (magnus_http_token_char((unsigned char) *p)) p++;
        p += strspn(p, " \t");
        if (*p != '=') continue;
        p++;
        p += strspn(p, " \t");
        if (*p == '"') {
            p++;
            while (*p && *p != '"') {
                if (*p == '\\' && !*++p) return false;
                p++;
            }
            if (!*p++) return false;
        } else {
            if (!magnus_http_token_char((unsigned char) *p)) return false;
            while (magnus_http_token_char((unsigned char) *p)) p++;
        }
    }
    return true;
}

static bool
chunk_line(magnus_chunks_t *c)
{
    char *p = c->line;
    if (c->phase == CH_SIZE) {
        if (!isxdigit((unsigned char) *p)) return false;
        while (isxdigit((unsigned char) *p)) {
            size_t d = *p <= '9' ? *p - '0' : tolower(*p) - 'a' + 10;
            if (c->remaining > ((size_t) -1 - d) / 16) return false;
            c->remaining = c->remaining * 16 + d;
            p++;
        }
        if (!chunk_extensions(p)) return false;
        c->phase = c->remaining ? CH_DATA : CH_TRAILER;
    } else if (!*p) {
        c->phase = CH_DONE;
    } else {
        /* A trailer field line. Never merged into headers, cache
         * metadata or downstream framing -- a trailer arrives after
         * both have already been decided, which is the whole reason
         * magnus_proxy_trailer_relayable() refuses the names it does.
         * What survives that filter is captured here, in wire order, and
         * relayed as a trailer on the client leg by whichever protocol
         * writer owns it (cycle0031 RT-146; before it, only grpc-status
         * was kept and every other field -- grpc-message and any custom
         * trailing metadata included -- was silently dropped). */
        char *value;
        size_t value_length;
        while (magnus_http_token_char((unsigned char) *p)) p++;
        if (p == c->line || *p != ':') return false;
        *p++ = 0;
        value = p + strspn(p, " \t");
        value_length = strlen(value);
        while (value_length > 0 && (value[value_length - 1] == ' '
                                    || value[value_length - 1] == '\t'))
            value_length--;
        if (magnus_proxy_header_has_token(c->connection_options, c->line)
            || c->connection_options_overflow)
            return true;
        if (!strcasecmp(c->line, "grpc-status")) {
            /* Still validated strictly, and still fails the response
             * closed on anything but a single bare decimal run: this
             * value also feeds the access log and the per-code counter,
             * so an upstream that spells it creatively is a response
             * this gateway declines rather than one it reports
             * approximately. */
            if (c->grpc_status[0] || value_length == 0
                || value_length >= sizeof(c->grpc_status)
                || strspn(value, "0123456789") != value_length) return false;
            memcpy(c->grpc_status, value, value_length);
        } else if (!magnus_proxy_trailer_relayable(c->line)) {
            return true;
        }
        size_t name_length = strlen(c->line);
        if (c->trailer_count >= MAGNUS_PROXY_TRAILERS_MAX
            || name_length >= sizeof(c->trailers[0].name)) {
            c->trailer_overflow = true;
            return false;
        }
        magnus_http_header_t *stored = &c->trailers[c->trailer_count];
        if (value_length >= sizeof(stored->value)) {
            /* Longer than a field this gateway mirrors. Dropped rather
             * than truncated: half a trailing-metadata value is not a
             * smaller version of it, and `trailer_overflow` records
             * that the relayed section is not the whole one. */
            c->trailer_overflow = true;
            return true;
        }
        /* Lower-cased on the way in. HTTP/1.1 field names are
         * case-insensitive (RFC 9110 5.1), but HTTP/2 and HTTP/3
         * require lower case on the wire (RFC 9113 8.2.1), and the
         * client leg this trailer is relayed onto may be either -- so
         * normalizing once here is what lets one captured section serve
         * all three writers. */
        for (size_t i = 0; i < name_length; i++)
            stored->name[i] = (char) tolower((unsigned char) c->line[i]);
        stored->name[name_length] = '\0';
        memcpy(stored->value, value, value_length);
        stored->value[value_length] = '\0';
        stored->value_truncated = false;
        c->trailer_count++;
    }
    return true;
}

bool
magnus_chunks_read(magnus_chunks_t *c, char *data, size_t *length, bool *eof)
{
    size_t out = 0;
    if (!c->active) return true;
    for (size_t i = 0; i < *length;) {
        if (c->phase == CH_DATA) {
            size_t n = *length - i;
            if (n > c->remaining) n = c->remaining;
            memmove(data + out, data + i, n);
            i += n;
            out += n;
            c->remaining -= n;
            if (!c->remaining) c->phase = CH_CR;
            continue;
        }
        unsigned char ch = data[i++];
        if (c->phase == CH_DONE) return false;
        if (c->phase == CH_CR || c->phase == CH_LF) {
            if (ch != (c->phase == CH_CR ? '\r' : '\n')) return false;
            c->phase = c->phase == CH_CR ? CH_LF : CH_SIZE;
            continue;
        }
        if (c->phase == CH_TRAILER && ++c->trailer_bytes > 8192) return false;
        if (c->cr) {
            if (ch != '\n') return false;
            c->line[c->used] = 0;
            if (!chunk_line(c)) return false;
            c->used = 0;
            c->cr = false;
        } else if (ch == '\r') {
            c->cr = true;
        } else {
            if ((ch < 32 && ch != '\t') || ch == 127
                || c->used == sizeof(c->line) - 1) return false;
            c->line[c->used++] = (char) ch;
        }
    }
    *length = out;
    *eof = c->phase == CH_DONE;
    return true;
}

bool
magnus_chunks_start(magnus_chunks_t *c, magnus_proxy_response_info_t *info,
                    bool head, char *data, size_t *length, bool *eof)
{
    *c = (magnus_chunks_t) {0};
    if (info->has_transfer_encoding && (!info->chunked || info->status < 200
                                        || info->status == 204)) return false;
    if (head || info->status == 204 || info->status == 304) {
        info->upstream_poolable = false;
        *length = 0;
        return true;
    }
    if (info->has_content_length && *length > info->content_length)
        info->upstream_poolable = false;
    memcpy(c->connection_options, info->connection_options,
           sizeof(c->connection_options));
    c->connection_options_overflow = info->connection_options_overflow;
    c->active = info->chunked;
    return magnus_chunks_read(c, data, length, eof);
}
