#include "magnus_uwsgi.h"

/* For MAGNUS_AFFINITY_COOKIE_NAME only -- reused rather than a second
 * hardcoded copy, same reasoning magnus_fastcgi.c's own identical
 * include already documents. */
#include "magnus_http.h"
#include "magnus_proxy.h"

#include "magnus_strcopy.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void
magnus_uwsgi_write_header(unsigned char *out, unsigned char modifier1,
                          size_t vars_block_size, unsigned char modifier2)
{
    out[0] = modifier1;
    out[1] = (unsigned char) (vars_block_size & 0xff);        /* LE low */
    out[2] = (unsigned char) ((vars_block_size >> 8) & 0xff); /* LE high */
    out[3] = modifier2;
}

size_t
magnus_uwsgi_encode_var(const char *name, const char *value,
                        unsigned char *out, size_t out_capacity)
{
    size_t name_length = strlen(name);
    size_t value_length = strlen(value);
    size_t total = 2 + name_length + 2 + value_length;

    if (name_length > 0xffff || value_length > 0xffff) return 0;
    if (total > out_capacity) return 0;

    out[0] = (unsigned char) (name_length & 0xff);
    out[1] = (unsigned char) ((name_length >> 8) & 0xff);
    memcpy(out + 2, name, name_length);
    out[2 + name_length] = (unsigned char) (value_length & 0xff);
    out[2 + name_length + 1] = (unsigned char) ((value_length >> 8) & 0xff);
    memcpy(out + 2 + name_length + 2, value, value_length);
    return total;
}

/* Cycle 1031 M-5: hop-by-hop headers a uWSGI application must never
 * inject onto the gateway's HTTP/1.1 response (RFC 9110 7.6.1).
 * Transfer-Encoding is validated and consumed separately. */
static bool
magnus_uwsgi_is_hop_by_hop(const char *name)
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
magnus_uwsgi_translate_headers_ex(const char *header_text,
                               size_t header_text_length,
                               size_t body_length, bool head_request,
                               bool close_connection,
                               const char *affinity_cookie_value,
                               bool affinity_cookie_secure,
                               char *out, size_t out_capacity,
                               unsigned *out_status)
{
    return magnus_uwsgi_translate_response(NULL, NULL, header_text,
        header_text_length, body_length, head_request, close_connection,
        affinity_cookie_value, affinity_cookie_secure, out, out_capacity,
        out_status);
}

int
magnus_uwsgi_translate_response(char *body, size_t *decoded,
                               const char *header_text,
                               size_t header_text_length,
                               size_t body_length, bool head_request,
                               bool close_connection,
                               const char *affinity_cookie_value,
                               bool affinity_cookie_secure,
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
    bool first_line_is_status = false;
    bool skipped_first = false;
    bool chunked = false;
    bool length_known = true;
    bool content_length_seen = false;
    size_t declared_content_length = 0;
    size_t response_content_length = body_length;

    if (header_text == NULL || out == NULL) return -1;
    if (header_text_length >= sizeof(scratch)) return -1;
    if (memchr(header_text, '\0', header_text_length) != NULL) return -1;
    memcpy(scratch, header_text, header_text_length);
    scratch[header_text_length] = '\0';

    /* A real uWSGI server's first response line is a genuine HTTP/1.x
     * status line ("HTTP/1.0 <status> [reason]" or "HTTP/1.1 <status>
     * [reason]"), never a CGI "Status:" line -- see this file's own
     * header comment for how this was confirmed against a real server,
     * not assumed. Only the *first* line is ever checked (unlike
     * magnus_fastcgi_translate_headers()'s own scan-anywhere "Status:"
     * search), since a real HTTP status line is only ever meaningful in
     * that position. When the first line begins with "HTTP/", any syntax
     * defect (unsupported HTTP version such as HTTP/9.9 or HTTP/2.0,
     * control bytes in the version token, non-3-digit/out-of-range
     * status code, or C0/DEL control bytes in the reason phrase) fails
     * closed (-1 -> 502) instead of silently dropping the line and
     * defaulting to 200 OK (RT-161). */
    if (header_text_length >= 5 && strncmp(scratch, "HTTP/", 5) == 0) {
        const char *p = NULL;
        unsigned parsed = 0;
        const char *end = NULL;
        const char *reason_start = NULL;
        const char *reason_end = NULL;
        size_t reason_len = 0;

        if (header_text_length < 12) return -1;
        if (scratch[5] != '1'
            || scratch[6] != '.'
            || (scratch[7] != '0' && scratch[7] != '1')
            || scratch[8] != ' ')
            return -1;
        p = scratch + 9;
        if (p[0] < '0' || p[0] > '9'
            || p[1] < '0' || p[1] > '9'
            || p[2] < '0' || p[2] > '9'
            || (p[3] != '\0' && p[3] != ' '
                && p[3] != '\r' && p[3] != '\n'))
            return -1;
        parsed = (unsigned) ((p[0] - '0') * 100
                             + (p[1] - '0') * 10
                             + (p[2] - '0'));
        /* uWSGI gateway always emits a final HTTP response with
         * Content-Length; interim 1xx / 101 status codes would desynchronize
         * HTTP/1.1 framing. */
        if (parsed < 200 || parsed > 599) return -1;
        status = parsed;
        first_line_is_status = true;
        end = p + 3;
        while (*end == ' ' || *end == '\t') end++;
        reason_start = end;
        reason_end = reason_start;
        while (*reason_end != '\0' && *reason_end != '\r'
               && *reason_end != '\n') {
            unsigned char c = (unsigned char) *reason_end;
            if ((c < 0x20 && c != '\t') || c == 0x7f) return -1;
            reason_end++;
        }
        reason_len = (size_t) (reason_end - reason_start);
        /* RT-154: the empty-reason default was a strcpy() of a literal
         * and the non-empty branch open-coded the same clamp-then-memcpy
         * magnus_strcopy_bounded() performs. Both now carry the
         * destination capacity in the call itself; the truncation point
         * and the terminator are unchanged. */
        if (reason_len == 0) {
            if (!magnus_strcopy(reason, sizeof(reason), "OK")) return -1;
        } else {
            magnus_strcopy_bounded(reason, sizeof(reason), reason_start,
                                   reason_len);
        }
    } else {
        /* RT-161: when no HTTP/1.x status line was sent, a non-empty
         * Location header defaults to 302 Found (RFC 3875 6.2.3),
         * matching FastCGI/SCGI. */
        char probe[8192];
        magnus_http_header_lines_t probe_lines = {0};
        char *probe_line = NULL;
        bool location_seen = false;
        memcpy(probe, scratch, header_text_length + 1);
        magnus_http_header_lines_init(&probe_lines, probe, header_text_length,
                                      true);
        for (probe_line = magnus_http_header_lines_next(&probe_lines);
             probe_line != NULL;
             probe_line = magnus_http_header_lines_next(&probe_lines)) {
            if (strncasecmp(probe_line, "location:", 9) == 0) {
                const char *val = probe_line + 9;
                while (*val == ' ' || *val == '\t') val++;
                if (*val != '\0') location_seen = true;
            }
        }
        if (magnus_http_header_lines_malformed(&probe_lines)) return -1;
        if (location_seen) {
            status = 302;
            if (!magnus_strcopy(reason, sizeof(reason), "Found")) return -1;
        }
    }

    written = snprintf(out, out_capacity, "HTTP/1.1 %u %s\r\n", status, reason);
    if (written < 0 || (size_t) written >= out_capacity) return -1;
    total = (size_t) written;

    /* Cycle 2040, vulnerability 1-3: the same strtok_r(scratch,
     * "\r\n", ...) response-header-injection laundering
     * magnus_fastcgi_translate_headers() documents in full -- a bare LF
     * (or CR) inside an upstream value used to be promoted to a field
     * boundary and re-emitted as a proper CRLF-terminated header. A
     * bare LF remains a valid terminator for this CGI-family gateway,
     * consumed exactly once; a bare CR fails the response closed. */
    magnus_http_header_lines_init(&lines, scratch, header_text_length, true);
    for (line = magnus_http_header_lines_next(&lines); line != NULL;
         line = magnus_http_header_lines_next(&lines)) {
        char *colon = NULL;
        size_t name_length = 0;
        char name[64];

        if (!skipped_first) {
            skipped_first = true;
            if (first_line_is_status) continue; /* already consumed above */
        }

        if (line[0] == '\0') continue;
        colon = strchr(line, ':');
        if (colon == NULL) return -1;
        name_length = (size_t) (colon - line);
        if (name_length == 0 || name_length >= sizeof(name)) return -1;
        memcpy(name, line, name_length);
        name[name_length] = '\0';
        for (size_t i = 0; i < name_length; i++) {
            if (!magnus_http_token_char((unsigned char) name[i])) return -1;
        }
        for (const char *scan = colon + 1; *scan != '\0'; scan++) {
            unsigned char c = (unsigned char) *scan;
            if ((c < 0x20 && c != '\t') || c == 0x7f) return -1;
        }
        if (strcasecmp(name, "transfer-encoding") == 0) {
            const char *value = colon + 1;
            if (chunked || body == NULL || decoded == NULL
                || !first_line_is_status || strncmp(scratch, "HTTP/1.1", 8) != 0
                || status == 204) return -1;
            while (*value == ' ' || *value == '\t') value++;
            if (strncasecmp(value, "chunked", 7) != 0) return -1;
            value += 7;
            while (*value == ' ' || *value == '\t') value++;
            if (*value != '\0') return -1;
            chunked = true;
            continue;
        }
        /* Reject a CGI-style Status: header when no HTTP/ status line was
         * sent rather than silently stripping it and promoting 403/500 to
         * 200 OK. */
        if (!first_line_is_status && strcasecmp(name, "status") == 0)
            return -1;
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
            || magnus_uwsgi_is_hop_by_hop(name))
            continue;
        written = snprintf(out + total, out_capacity - total, "%s\r\n", line);
        if (written < 0 || (size_t) written >= out_capacity - total) return -1;
        total += (size_t) written;
    }
    if (magnus_http_header_lines_malformed(&lines)) return -1;

    /* RT-201: validate the complete wire body before publishing a head.
     * Discard trailers and frame the compacted bytes with a fresh length. */
    if (chunked) {
        magnus_chunks_t chunks = { .phase = CH_SIZE, .active = true };
        bool complete = false;
        if (content_length_seen || body == NULL || decoded == NULL
            || (status == 304 && body_length != 0)) return -1;
        if (body_length != 0 || (!head_request && status != 304)) {
            if (!magnus_chunks_read(&chunks, body, &body_length, &complete)
                || !complete) return -1;
        } else {
            /* HEAD/304 metadata alone cannot establish representation size. */
            length_known = false;
        }
        response_content_length = body_length;
    }
    if (decoded != NULL) *decoded = body_length;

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

    if (length_known) {
        written = snprintf(out + total, out_capacity - total,
                           "Content-Length: %zu\r\n", response_content_length);
        if (written < 0 || (size_t) written >= out_capacity - total) return -1;
        total += (size_t) written;
    }
    written = snprintf(out + total, out_capacity - total,
                       "Connection: %s\r\nX-Magnus-Via: magnus-uwsgi/0.1\r\n",
                       close_connection ? "close" : "keep-alive");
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

/* Plaintext-transport form (no Secure); TLS callers use the _ex form
 * with affinity_cookie_secure=true, judged in magnus.c by
 * `connection->tls != NULL`. Note the uwsgi dispatch route currently
 * issues no affinity cookie at all (it passes NULL), so the flag is
 * wired through ready for the day it does, rather than affinity
 * issuance being invented here. */
int
magnus_uwsgi_translate_headers(const char *header_text,
                               size_t header_text_length,
                               size_t body_length, bool head_request,
                               bool close_connection,
                               const char *affinity_cookie_value,
                               char *out, size_t out_capacity,
                               unsigned *out_status)
{
    return magnus_uwsgi_translate_headers_ex(
        header_text, header_text_length, body_length, head_request,
        close_connection,
        affinity_cookie_value, false, out, out_capacity, out_status);
}
