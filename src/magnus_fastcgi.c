#include "magnus_fastcgi.h"

/* For MAGNUS_AFFINITY_COOKIE_NAME only (roadmap 5a-5) -- reused rather
 * than a second hardcoded copy of the cookie name, so a client that
 * bounces between action=proxy and action=fastcgi routes on the same
 * origin only ever sees one cookie name. */
#include "magnus_http.h"

#include "magnus_strcopy.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void
magnus_fastcgi_write_header(unsigned char *out, unsigned char type,
                            uint16_t request_id, size_t content_length)
{
    out[0] = MAGNUS_FASTCGI_VERSION;
    out[1] = type;
    out[2] = (unsigned char) (request_id >> 8);
    out[3] = (unsigned char) (request_id & 0xff);
    out[4] = (unsigned char) (content_length >> 8);
    out[5] = (unsigned char) (content_length & 0xff);
    out[6] = 0; /* padding length -- always 0, see this file's own header
                 * comment on why */
    out[7] = 0; /* reserved */
}

void
magnus_fastcgi_write_begin_request_body(unsigned char *out, uint16_t role,
                                        unsigned char flags)
{
    out[0] = (unsigned char) (role >> 8);
    out[1] = (unsigned char) (role & 0xff);
    out[2] = flags;
    out[3] = 0;
    out[4] = 0;
    out[5] = 0;
    out[6] = 0;
    out[7] = 0;
}

static size_t
magnus_fastcgi_encode_length(size_t length, unsigned char *out,
                             size_t out_capacity)
{
    if (out == NULL) return 0;
    if (length < 128) {
        if (out_capacity < 1) return 0;
        out[0] = (unsigned char) length;
        return 1;
    }
    /* FastCGI spec 3.4 4-byte form: high bit of the first byte set, the
     * remaining 31 bits (spread big-endian across all 4 bytes) carry the
     * real length. Reject anything above the 31-bit ceiling rather than
     * truncating the wire length. */
    if (length > 0x7fffffffUL || out_capacity < 4) return 0;
    out[0] = (unsigned char) (((length >> 24) & 0x7f) | 0x80);
    out[1] = (unsigned char) ((length >> 16) & 0xff);
    out[2] = (unsigned char) ((length >> 8) & 0xff);
    out[3] = (unsigned char) (length & 0xff);
    return 4;
}

size_t
magnus_fastcgi_encode_nv(const char *name, const char *value,
                         unsigned char *out, size_t out_capacity)
{
    size_t name_length = 0;
    size_t value_length = 0;
    size_t offset = 0;
    size_t written = 0;

    if (name == NULL || value == NULL || out == NULL) return 0;

    while (name[name_length] != '\0') name_length++;
    while (value[value_length] != '\0') value_length++;

    written = magnus_fastcgi_encode_length(name_length, out + offset,
                                           out_capacity - offset);
    if (written == 0 || written > out_capacity - offset) return 0;
    offset += written;

    written = magnus_fastcgi_encode_length(value_length, out + offset,
                                           out_capacity - offset);
    if (written == 0 || written > out_capacity - offset) return 0;
    offset += written;

    if (offset > out_capacity
        || out_capacity - offset < name_length
        || out_capacity - offset - name_length < value_length)
        return 0;
    if (name_length > 0) memcpy(out + offset, name, name_length);
    offset += name_length;
    if (value_length > 0) memcpy(out + offset, value, value_length);
    offset += value_length;

    return offset;
}

bool
magnus_fastcgi_read_header(const unsigned char *in, unsigned char *type,
                           uint16_t *request_id, size_t *content_length,
                           unsigned char *padding_length)
{
    if (in[0] != MAGNUS_FASTCGI_VERSION) return false;
    *type = in[1];
    *request_id = (uint16_t) ((in[2] << 8) | in[3]);
    *content_length = (size_t) ((in[4] << 8) | in[5]);
    *padding_length = in[6];
    return true;
}

/* memmem() is a GNU extension (magnus.c's own build already requests
 * _GNU_SOURCE, but this translation unit does not include magnus.c's
 * headers, so it is not guaranteed visible here) -- a tiny, direct
 * search is simpler than adding a feature-test-macro dependency just
 * for this one call. `needle_length` is always 2 or 4 in this file's
 * own two call sites below, never large enough for this naive scan to
 * matter. */
static const char *
magnus_fastcgi_memfind(const char *haystack, size_t haystack_length,
                       const char *needle, size_t needle_length)
{
    if (needle_length == 0 || haystack_length < needle_length) return NULL;
    for (size_t i = 0; i + needle_length <= haystack_length; i++) {
        if (memcmp(haystack + i, needle, needle_length) == 0)
            return haystack + i;
    }
    return NULL;
}

const char *
magnus_fastcgi_find_body(const char *data, size_t length,
                         size_t *header_text_length)
{
    const char *crlf = magnus_fastcgi_memfind(data, length, "\r\n\r\n", 4);
    const char *lf = magnus_fastcgi_memfind(data, length, "\n\n", 2);
    if (crlf != NULL && (lf == NULL || crlf <= lf)) {
        *header_text_length = (size_t) (crlf - data);
        return crlf + 4;
    }
    if (lf != NULL) {
        *header_text_length = (size_t) (lf - data);
        return lf + 2;
    }
    return NULL;
}

/* Cycle 1031 M-5: hop-by-hop headers a CGI/FastCGI/SCGI application
 * must never inject onto the gateway's HTTP/1.1 response (RFC 9110
 * 7.6.1). Transfer-Encoding is handled even more strictly below
 * (fail-closed -1 -> 502) because this translator always emits a
 * computed Content-Length over the raw buffered body and cannot
 * safely tell whether a Transfer-Encoding-bearing stdout was chunked. */
static bool
magnus_fastcgi_is_hop_by_hop(const char *name)
{
    static const char *const headers[] = {
        "connection", "keep-alive", "proxy-authenticate",
        "proxy-authorization", "proxy-connection", "te", "trailer",
        "trailers", "upgrade", NULL
    };
    for (size_t i = 0; headers[i] != NULL; i++) {
        if (strcasecmp(name, headers[i]) == 0) return true;
    }
    return false;
}

int
magnus_fastcgi_translate_headers_ex(const char *header_text,
                                 size_t header_text_length,
                                 size_t body_length, bool head_request,
                                 bool close_connection,
                                 const char *affinity_cookie_value,
                                 bool affinity_cookie_secure,
                                 const char *via,
                                 char *out, size_t out_capacity,
                                 unsigned *out_status)
{
    char scratch[8192];
    magnus_http_header_lines_t lines = {0};
    char *line = NULL;
    unsigned status = 200;
    char reason[64] = "OK";
    size_t total = 0;
    int written = 0;
    bool content_length_seen = false;
    size_t declared_content_length = 0;
    size_t response_content_length = body_length;

    if (header_text == NULL || via == NULL || out == NULL) return -1;
    if (header_text_length >= sizeof(scratch)) return -1;
    memcpy(scratch, header_text, header_text_length);
    scratch[header_text_length] = '\0';

    /* First pass: look for a Status: line (RFC 3875 6.3.3) and a
     * Location: header (RFC 3875 6.2.3), so the real status line can be
     * written first, in the conventional position, without mutating
     * scratch before the second pass. */
    {
        char probe[8192];
        magnus_http_header_lines_t probe_lines = {0};
        char *probe_line = NULL;
        bool status_seen = false;
        bool location_seen = false;
        memcpy(probe, scratch, header_text_length + 1);
        magnus_http_header_lines_init(&probe_lines, probe, header_text_length,
                                      true);
        for (probe_line = magnus_http_header_lines_next(&probe_lines);
             probe_line != NULL;
             probe_line = magnus_http_header_lines_next(&probe_lines)) {
            if (strncasecmp(probe_line, "status:", 7) == 0) {
                char *value = probe_line + 7;
                char *end = NULL;
                unsigned parsed = 0;
                /* RFC 3875 6.3.3: at most one Status header field; a second
                 * Status line (conflicting or malformed) fails closed. */
                if (status_seen) return -1;
                status_seen = true;
                while (*value == ' ' || *value == '\t') value++;
                if (value[0] < '0' || value[0] > '9'
                    || value[1] < '0' || value[1] > '9'
                    || value[2] < '0' || value[2] > '9')
                    return -1;
                end = value + 3;
                if (*end != '\0' && *end != ' ') return -1;
                parsed = (unsigned) ((value[0] - '0') * 100
                                     + (value[1] - '0') * 10
                                     + (value[2] - '0'));
                /* CGI/FastCGI/SCGI always emits a final HTTP response with
                 * Content-Length; interim 1xx / 101 status codes would
                 * desynchronize HTTP/1.1 framing. */
                if (parsed < 200 || parsed > 599) return -1;
                status = parsed;
                while (*end == ' ' || *end == '\t') end++;
                for (const char *scan = end; *scan != '\0'; scan++) {
                    unsigned char c = (unsigned char) *scan;
                    if ((c < 0x20 && c != '\t') || c == 0x7f) return -1;
                }
                /* RT-154: strncpy() plus a hand-written terminator,
                 * and a strcpy() of a literal, both replaced by
                 * capacity-carrying copies. magnus_strcopy_trunc()
                 * truncates at the same byte and terminates on its own,
                 * so the resulting reason phrase is identical. */
                if (*end != '\0') {
                    magnus_strcopy_trunc(reason, sizeof(reason), end);
                } else if (!magnus_strcopy(reason, sizeof(reason), "OK")) {
                    return -1;
                }
            } else if (strncasecmp(probe_line, "location:", 9) == 0) {
                /* RFC 3875 6.2.3 (RT-161): a non-empty Location header
                 * without an explicit Status header implies 302 Found. */
                const char *val = probe_line + 9;
                while (*val == ' ' || *val == '\t') val++;
                if (*val != '\0') location_seen = true;
            }
        }
        if (magnus_http_header_lines_malformed(&probe_lines)) return -1;
        if (!status_seen && location_seen) {
            status = 302;
            if (!magnus_strcopy(reason, sizeof(reason), "Found")) return -1;
        }
    }

    written = snprintf(out, out_capacity, "HTTP/1.1 %u %s\r\n", status, reason);
    if (written < 0 || (size_t) written >= out_capacity) return -1;
    total = (size_t) written;

    /* Cycle 2040, vulnerability 1-3: strtok_r(scratch, "\r\n", ...)
     * treated CR and LF as independent delimiters, so a bare CR inside
     * a value -- or a run of them -- became a field boundary and was
     * re-emitted below as a proper CRLF-terminated header of its own.
     * A bare LF stays a legitimate line terminator here (RFC 3875 4.1
     * defines CGI response headers in terms of NL, and
     * magnus_fastcgi_find_body() above already honors an "\n\n" block
     * terminator for the same reason), but it is now consumed *as* the
     * terminator exactly once, so no line handed back below can still
     * contain a CR or an LF to relay. A bare CR fails the response
     * closed. See magnus_http_header_lines_t's own doc comment. */
    magnus_http_header_lines_init(&lines, scratch, header_text_length, true);
    for (line = magnus_http_header_lines_next(&lines); line != NULL;
         line = magnus_http_header_lines_next(&lines)) {
        char *colon = NULL;
        size_t name_length = 0;
        char name[64];
        if (line[0] == '\0') continue;
        colon = strchr(line, ':');
        if (colon == NULL) return -1;
        name_length = (size_t) (colon - line);
        if (name_length == 0 || name_length >= sizeof(name)) return -1;
        memcpy(name, line, name_length);
        name[name_length] = '\0';
        /* Reject non-token bytes in field names (RFC 9110 5.6.2) so
         * "Transfer-Encoding : chunked" or "Transfer-Encoding\x0b: chunked"
         * cannot bypass the hop-by-hop/TE check below, and reject C0/DEL
         * control bytes inside field values. */
        for (size_t i = 0; i < name_length; i++) {
            if (!magnus_http_token_char((unsigned char) name[i])) return -1;
        }
        for (const char *scan = colon + 1; *scan != '\0'; scan++) {
            unsigned char c = (unsigned char) *scan;
            if ((c < 0x20 && c != '\t') || c == 0x7f) return -1;
        }
        if (strcasecmp(name, "transfer-encoding") == 0) return -1;
        /* RT-161: validate application Content-Length instead of silently
         * dropping it. Duplicate (identical or conflicting) or malformed
         * Content-Length fails closed (-1 -> 502). */
        if (strcasecmp(name, "content-length") == 0) {
            size_t parsed_cl = 0;
            if (content_length_seen) return -1;
            if (!magnus_http_parse_content_length(colon + 1, &parsed_cl))
                return -1;
            content_length_seen = true;
            declared_content_length = parsed_cl;
            continue;
        }
        if (strcasecmp(name, "status") == 0
            || magnus_fastcgi_is_hop_by_hop(name))
            continue;
        written = snprintf(out + total, out_capacity - total, "%s\r\n", line);
        if (written < 0 || (size_t) written >= out_capacity - total) return -1;
        total += (size_t) written;
    }
    if (magnus_http_header_lines_malformed(&lines)) return -1;

    /* RT-161: enforce declared Content-Length against the actual body
     * received. HEAD and 304 responses may legally declare a non-zero
     * representation Content-Length while omitting the message body
     * (RFC 9110 8.6); every other mismatch (truncation or excess bytes)
     * fails closed (-1 -> 502). */
    if (content_length_seen) {
        if (body_length == 0 && (head_request || status == 304)) {
            response_content_length = declared_content_length;
        } else if (declared_content_length != body_length) {
            return -1;
        }
    }

    written = snprintf(out + total, out_capacity - total,
                       "Content-Length: %zu\r\nConnection: %s\r\n"
                       "X-Magnus-Via: %s\r\n",
                       response_content_length,
                       close_connection ? "close" : "keep-alive",
                       via);
    if (written < 0 || (size_t) written >= out_capacity - total) return -1;
    total += (size_t) written;

    if (affinity_cookie_value != NULL) {
        written = snprintf(out + total, out_capacity - total,
                           "Set-Cookie: " MAGNUS_AFFINITY_COOKIE_NAME
                           "=%s; Path=/; HttpOnly; SameSite=Lax%s\r\n",
                           affinity_cookie_value,
                           affinity_cookie_secure ? "; Secure" : "");
        if (written < 0 || (size_t) written >= out_capacity - total) return -1;
        total += (size_t) written;
    }

    written = snprintf(out + total, out_capacity - total, "\r\n");
    if (written < 0 || (size_t) written >= out_capacity - total) return -1;
    total += (size_t) written;

    if (out_status != NULL) *out_status = status;
    return (int) total;
}

/* Transport form: client_tls is the affinity cookie's Secure decision
 * (a Secure cookie set over plain HTTP is dropped by browsers, and
 * omitting it on a TLS leg would leak the cookie to plaintext). In
 * magnus.c the judgment is `connection->tls != NULL`, the same
 * client-facing TLS leg test that sets the HTTPS CGI variable. */
int
magnus_fastcgi_translate_headers(bool client_tls, const char *header_text,
                                 size_t header_text_length,
                                 size_t body_length, bool head_request,
                                 bool close_connection,
                                 const char *affinity_cookie_value,
                                 const char *via,
                                 char *out, size_t out_capacity,
                                 unsigned *out_status)
{
    return magnus_fastcgi_translate_headers_ex(
        header_text, header_text_length, body_length, head_request,
        close_connection,
        affinity_cookie_value, client_tls, via, out, out_capacity,
        out_status);
}
