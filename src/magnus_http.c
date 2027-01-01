#include "magnus_http.h"
#include <sys/stat.h>
#include <time.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static bool
magnus_ascii_alnum(unsigned char value)
{
    return (value >= '0' && value <= '9')
        || (value >= 'A' && value <= 'Z')
        || (value >= 'a' && value <= 'z');
}

static bool
magnus_ascii_digit(unsigned char value)
{
    return value >= '0' && value <= '9';
}

static bool
magnus_ascii_xdigit(unsigned char value)
{
    return (value >= '0' && value <= '9')
        || (value >= 'A' && value <= 'F')
        || (value >= 'a' && value <= 'f');
}

bool
magnus_http_token_char(unsigned char value)
{
    /* RFC 9110 5.6.2 tchar. The NUL byte has to be rejected *before* the
     * strchr() below ever sees it (cycle2231 R-1): strchr(set, 0) finds
     * the set's own terminating NUL and returns a non-NULL pointer, so
     * this predicate used to answer "yes, a token character" for 0x00 --
     * and it is the only check standing between a raw request byte and
     * both the HTTP/1.1 request method and every header field name
     * (magnus_http_parse() below). Pure ASCII checks also keep bytes
     * >= 0x80 rejected regardless of LC_CTYPE. */
    if (magnus_ascii_alnum(value)) return true;
    if (value == 0) return false;
    return strchr("!#$%&'*+-.^_`|~", value) != NULL;
}

static bool
magnus_token_character(unsigned char value)
{
    return magnus_http_token_char(value);
}

static bool
magnus_equal_ci(const char *left, size_t left_length, const char *right)
{
    if (right == NULL || (left == NULL && left_length > 0)) return false;
    if (left_length == 0) return right[0] == '\0';
    if (left == NULL || left_length >= SIZE_MAX) return false;
    /* left_length is the explicit bound for both operands: the right
     * operand must have its terminator exactly there, never scanned
     * past it, and strncasecmp never sees a NULL pointer. */
    return strnlen(right, left_length + 1) == left_length
        && strncasecmp(left, right, left_length) == 0;
}

/* RT-128: field names this gateway never relays to an upstream. See
 * magnus_proxy_field()'s own comment for what each group is and why.
 * Kept as one table rather than a chain of magnus_equal_ci() calls so
 * the policy is readable as a list and so H1/H2/H3 cannot drift: all
 * three protocols reach it through magnus_proxy_field(). */
static bool
magnus_proxy_field_blocked(const char *name, size_t n)
{
    static const char *const blocked[21] = {
        /* (1) hop-by-hop, RFC 9110 7.6.1 */
        "connection", "keep-alive", "proxy-authenticate",
        "proxy-authorization", "proxy-connection", "te", "trailer",
        "transfer-encoding", "upgrade",
        /* (2) written by the gateway itself on the upstream request */
        "accept-encoding", "content-length", "expect", "host",
        "x-magnus-request-id",
        /* (3) client-forgeable forwarding chain (distrusted on ingress by
         * magnus_realip.c, never emitted by this gateway) */
        "forwarded", "via", "x-forwarded-for", "x-forwarded-host",
        "x-forwarded-port", "x-forwarded-proto", "x-real-ip",
    };
    for (size_t i = 0; i < 21; i++)
        if (magnus_equal_ci(name, n, blocked[i])) return true;
    return false;
}

/* The conditional fields this cache cannot answer itself (RT-128 x
 * RT-130 merge): If-Match/If-Unmodified-Since carry 412 semantics and
 * If-Range a 206-or-200 choice, none storable under the primary-only
 * key. If-None-Match/If-Modified-Since are deliberately absent: the
 * cache answers those from the stored validators (304 on a fresh hit,
 * cache_client_match on revalidation), and on a miss they are simply
 * forwarded upstream. */
static bool
magnus_proxy_field_conditional(const char *name, size_t n)
{
    return magnus_equal_ci(name, n, "if-match")
        || magnus_equal_ci(name, n, "if-range")
        || magnus_equal_ci(name, n, "if-unmodified-since");
}

/* Length-delimited on both sides, unlike magnus_equal_ci() above, for
 * comparing a `Connection` connection-option token against a field name
 * already written into proxy_fields. */
static bool
magnus_equal_ci_n(const char *left, size_t left_length, const char *right,
                  size_t right_length)
{
    if ((left == NULL && left_length > 0)
        || (right == NULL && right_length > 0))
        return false;
    if (left_length != right_length) return false;
    if (left_length == 0) return true;
    if (left == NULL || right == NULL) return false;
    return strncasecmp(left, right, left_length) == 0;
}

/* Removes every "<name>: ...\r\n" line from `r->proxy_fields` whose field
 * name is `name`. Used only by magnus_http_proxy_finalize() below, for
 * the field names a request's own `Connection` header declares
 * connection-specific (RFC 9110 7.6.1). Rewrites in place; proxy_fields
 * stays a NUL-terminated CRLF-separated block either way. */
static void
magnus_proxy_drop_field(magnus_http_request_t *r, const char *name, size_t n)
{
    char *read_at = NULL;
    char *write_at = NULL;
    if (r == NULL || name == NULL || n == 0) return;
    /* The block must be NUL-terminated inside its own field; a block
     * with no terminator is not walked past the field boundary. */
    if (memchr(r->proxy_fields, '\0', sizeof(r->proxy_fields)) == NULL)
        return;
    read_at = r->proxy_fields;
    write_at = r->proxy_fields;
    while (*read_at != '\0') {
        size_t read_offset = (size_t) (read_at - r->proxy_fields);
        size_t write_offset = (size_t) (write_at - r->proxy_fields);
        size_t remaining = 0;
        char *line_end = NULL;
        char *colon = NULL;
        size_t line_length = 0;
        if (read_offset >= sizeof(r->proxy_fields)
            || write_offset > read_offset)
            break;
        remaining = sizeof(r->proxy_fields) - read_offset;
        if (remaining < 2) break;
        /* Bounded search only: never strstr/strlen past the field. */
        line_end = memmem(read_at, remaining, "\r\n", 2);
        if (line_end == NULL) break;
        if ((size_t) (line_end - read_at) > remaining - 2) break;
        line_length = (size_t) (line_end - read_at) + 2;
        if (line_length > remaining) break;
        colon = memchr(read_at, ':', line_length - 2);
        if (colon != NULL
            && magnus_equal_ci_n(read_at, (size_t) (colon - read_at), name, n)) {
            read_at += line_length;
            continue;
        }
        if (line_length > sizeof(r->proxy_fields) - write_offset) break;
        if (write_at != read_at) memmove(write_at, read_at, line_length);
        write_at += line_length;
        read_at += line_length;
    }
    if ((size_t) (write_at - r->proxy_fields) < sizeof(r->proxy_fields))
        *write_at = '\0';
}

void
magnus_http_proxy_finalize(magnus_http_request_t *r)
{
    size_t cursor = 0;
    const magnus_http_header_t *field = NULL;
    if (r == NULL || r->proxy_invalid) return;
    while ((field = magnus_http_header_next(r, "connection", &cursor))
           != NULL) {
        const char *p = NULL;
        /* A `Connection` value longer than the 191-byte retained slot
         * leaves an unknown tail of connection-option tokens invisible
         * here, i.e. header fields this gateway is required to strip
         * and cannot see. Drop the whole relayed block (and the cookie)
         * instead of refusing the request: nothing named in the unseen
         * tail can leak upstream, and a WebSocket upgrade whose
         * `upgrade` token sits before the cut still proceeds. Since
         * cycle0431 RT-135 that handshake DOES read proxy_fields (it
         * relays the same block every other proxied request does), so
         * the clearing above now applies to it as well: such an upgrade
         * reaches the upstream with the gateway-owned handshake fields
         * and no relayed client fields at all -- fail-closed, which is
         * the same answer the ordinary proxy path has always given a
         * request with an unreadable `Connection` value.
         * (RT-128 x RT-36/39 x RT-135.) */
        if (field->value_truncated) {
            r->cgi_forwarding_suppressed = true;
            r->proxy_fields[0] = '\0';
            r->proxy_cookie[0] = '\0';
            r->has_cookie = false;
            return;
        }
        {
            const char *value_end = field->value + sizeof(field->value);
            const char *nul = memchr(field->value, '\0', sizeof(field->value));
            if (nul == NULL) {
                r->cgi_forwarding_suppressed = true;
                r->proxy_fields[0] = '\0';
                r->proxy_cookie[0] = '\0';
                r->has_cookie = false;
                return;
            }
            value_end = nul;
            p = field->value;
            while (p < value_end) {
                const char *start = NULL;
                const char *end = NULL;
                while (p < value_end && (*p == ' ' || *p == '\t' || *p == ','))
                    p++;
                if (p >= value_end) break;
                start = p;
                while (p < value_end && *p != ',') p++;
                end = p;
                while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
                    end--;
                if (magnus_equal_ci(start, (size_t) (end - start), "x-forwarded-for")
                    || magnus_equal_ci(start, (size_t) (end - start), "x-forwarded-proto"))
                    r->cgi_forwarding_suppressed = true;
                if (end > start)
                    magnus_proxy_drop_field(r, start, (size_t) (end - start));
            }
        }
    }
}

/* RFC 9111 5.2.1. Without a reliable current_age comparison, fetch
 * from origin for every client age bound. Ignore commas in extensions. */
static bool
magnus_request_cache_bypass(const char *v, size_t len, bool *only)
{
    bool bypass = false;
    size_t i = 0;
    while (i < len) {
        while (i < len && (v[i] == ' ' || v[i] == '\t')) i++;
        size_t start = i;
        while (i < len && v[i] != ',' && v[i] != '='
               && v[i] != ' ' && v[i] != '\t') i++;
        if (magnus_equal_ci(v + start, i - start, "no-cache")
            || magnus_equal_ci(v + start, i - start, "no-store")
            || magnus_equal_ci(v + start, i - start, "max-age"))
            bypass = true;
        /* Scan the entire list even after a bypass directive. */
        if (only != NULL && magnus_equal_ci(v + start, i - start, "only-if-cached"))
            *only = true;
        bool quoted = false;
        while (i < len) {
            char c = v[i++];
            if (quoted && c == '\\' && i < len) i++;
            else if (c == '"') quoted = !quoted;
            else if (!quoted && c == ',') break;
        }
        if (quoted) return true;
    }
    return bypass;
}

bool
magnus_http_proxy_cache_bypass(const magnus_http_request_t *r)
{
    return r == NULL || r->request_cache_bypass || r->has_auth || r->has_cookie || r->has_type
        || r->proxy_invalid || r->has_conditional || r->has_range;
}

void
magnus_http_proxy_drop_client_conditional(magnus_http_request_t *r)
{
    /* Revalidation injects this proxy's own If-None-Match/
     * If-Modified-Since; the client's copies must not ride along, or
     * an upstream 304 answering the client's validator would be
     * credited to the stored entry. The client's question is kept
     * separately (cache_client_match) and answered from the entry. */
    magnus_proxy_drop_field(r, "if-none-match", 13);
    magnus_proxy_drop_field(r, "if-modified-since", 17);
}

void
magnus_http_proxy_drop_upgrade_fields(magnus_http_request_t *r)
{
    /* Cycle0431 RT-135 (F3): the WebSocket upgrade builder in
     * magnus_proxy_pick_and_start() writes the single validated 24-char
     * `Sec-WebSocket-Key` and a canonical `Sec-WebSocket-Version: 13`
     * itself -- those two are gateway-owned on that one path, the same
     * way `Host` and `Content-Length` are on every path -- so the
     * client's own copies must not also ride along in the relayed block.
     * They are not in magnus_proxy_field_blocked()'s gateway-owned class
     * because on any OTHER path they are ordinary request fields with
     * nothing to contradict: a request carrying `Sec-WebSocket-Key`
     * without the Upgrade/Connection tokens that make it a handshake is
     * a plain proxied request, and forward-by-default applies to it.
     * Same reasoning, and same mechanism, as
     * magnus_http_proxy_drop_client_conditional() above.
     *
     * `Upgrade` and `Connection` need no line here: both are already
     * hop-by-hop and were never in the block. */
    magnus_proxy_drop_field(r, "sec-websocket-key", 17);
    magnus_proxy_drop_field(r, "sec-websocket-version", 21);
}

/* ---- RT-135 (cycle0431): RFC 3875 HTTP_* request metavariables ------
 *
 * The CGI-family dispatch paths (action=fastcgi / action=scgi /
 * action=uwsgi) each build a metavariable block for their application
 * server. Through 2.72.0 that block carried REQUEST_METHOD, the script/
 * path pair, QUERY_STRING, REQUEST_URI, the SERVER_* set, REMOTE_ADDR,
 * CONTENT_LENGTH, CONTENT_TYPE, GATEWAY_INTERFACE and HTTPS -- and NOT
 * ONE request header field. Measured on the 2.72.0 baseline against a
 * capturing FastCGI/SCGI/uwsgi responder, a request carrying `Origin`,
 * `Cookie`, `Authorization`, `User-Agent`, `Accept-Language` and a
 * custom `X-Custom-Trace` reached the application with every one of them
 * absent: no HTTP_* metavariable of any kind existed. An application
 * behind the gateway could therefore not see its client's session, its
 * credential, its content negotiation or its tracing context -- the same
 * defect the reverse-proxy path had until RT-128 (cycle2031) replaced
 * its allowlist with forward-by-default, and the CGI-family analogue of
 * it.
 *
 * This is the shared translation. RFC 3875 4.1.18: a request header
 * field becomes `HTTP_` + the field name upper-cased with `-` mapped to
 * `_`, and 4.1.2/4.1.3 reserve CONTENT_LENGTH/CONTENT_TYPE as the two
 * prefix-free names, so those two are skipped here and emitted by each
 * caller from its own already-computed values.
 *
 * WHAT IT TRANSLATES -- `request->proxy_fields` plus
 * `request->proxy_cookie`, i.e. exactly the block RT-128's
 * magnus_proxy_field() already assembled for the reverse-proxy path, and
 * therefore exactly RT-128's forwarding policy and its four exception
 * classes, with no second opinion about any of it:
 *
 *   (1) hop-by-hop fields (RFC 9110 7.6.1) are already absent, including
 *       the ones a request's own `Connection` header named, which
 *       magnus_http_proxy_finalize() removed;
 *   (2) gateway-owned fields (`Host`, `Content-Length`, `Expect`,
 *       `Accept-Encoding`, `X-Magnus-Request-Id`) are already absent --
 *       SERVER_NAME/CONTENT_LENGTH carry what the gateway itself decided
 *       instead;
 *   (3) the client-forgeable forwarding chain (`Forwarded`, `Via`,
 *       `X-Forwarded-*`, `X-Real-IP`) is already absent, so an
 *       application cannot be handed the spoofed client address the
 *       ingress side (src/magnus_realip.c) declines to believe --
 *       REMOTE_ADDR remains the one answer to "who is the client";
 *   (4) `Authorization`, `Cookie` and `Content-Type` keep their RT-128
 *       treatment: a single, OWS-trimmed, control-byte-free credential;
 *       every `Cookie` occurrence joined with "; "; a single
 *       `Content-Type`.
 *
 * AUTHORIZATION IS FORWARDED, as HTTP_AUTHORIZATION. Stated here because
 * it is a policy choice, not a default: Apache's CGIPassAuth is off by
 * default and nginx forwards it only if a `fastcgi_param
 * HTTP_AUTHORIZATION` line says so, both on the reasoning that a *local*
 * script should not see credentials the server itself consumed. Magnus
 * consumes none -- MAGNUS_PHASE_AUTH registers no hook in a shipped
 * build (see docs/auth-phase.md), the `Authorization` header is relayed
 * verbatim on the reverse-proxy path, and an action=fastcgi route is a
 * dispatch target of the same gateway, not a local script directory. An
 * application that needs to authenticate its own client is the normal
 * case here, and the alternative -- silently withholding the credential
 * from one route kind while relaying it on another -- is the kind of
 * per-path divergence this codebase's "one place, every protocol" rule
 * exists to prevent. A malformed `Authorization` never reaches here at
 * all: magnus_http_auth_malformed() already answers 400 for every route
 * kind.
 *
 * DUPLICATE FIELDS ARE COMBINED, not repeated: RFC 3875 4.1.18 gives one
 * metavariable per field name, so several occurrences must become one
 * value. They are joined in wire order with ", " (RFC 9110 5.3's own
 * definition of combining a repeated field), except `Cookie`, which
 * arrives already joined with "; " in `proxy_cookie` (RFC 6265 5.4).
 * This is the one place the CGI-family block differs from the
 * reverse-proxy block, which relays duplicates as separate field lines
 * because on an HTTP upstream it can.
 *
 * A FIELD NAME THAT IS NOT [A-Za-z0-9-] IS DROPPED from this set. RFC
 * 9110 5.6.2 tchar also admits `_`, `.`, `$`, `^` and nine more, and
 * mapping those into a metavariable name is where CGI's own
 * dash-to-underscore folding becomes an injection: a client field named
 * `X_Custom_Trace` folds onto the identical `HTTP_X_CUSTOM_TRACE` as the
 * legitimate `X-Custom-Trace`, and which one an application then reads
 * is decided by header order rather than by anything either party meant.
 * nginx's `underscores_in_headers off` default drops such a field for
 * exactly this reason; Magnus drops it from the HTTP_* set only -- the
 * reverse-proxy path still relays it verbatim, where HTTP's own
 * namespace keeps the two apart and there is nothing to collide. */
static bool
magnus_cgi_meta_name_character(unsigned char value)
{
    return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z')
        || (value >= '0' && value <= '9') || value == '-';
}

size_t
magnus_http_cgi_meta_name(const char *field_name, size_t field_name_length,
                          char *out, size_t out_capacity)
{
    size_t i = 0;
    if (field_name == NULL || field_name_length == 0 || out == NULL)
        return 0;
    /* "HTTP_" (5) + name + NUL must fit: explicit upper bound. */
    if (out_capacity < 7 || field_name_length > out_capacity - 6)
        return 0;
    /* RT-173: never turn a client Proxy field into the outbound proxy
     * setting HTTP_PROXY (httpoxy), regardless of field name casing. */
    if (magnus_equal_ci(field_name, field_name_length, "proxy")) return 0;
    /* RT-202: reserve the entire CGI forwarding namespace, including
     * extensions that the HTTP reverse proxy does not recognize. */
    if (field_name_length >= 12
        && magnus_equal_ci(field_name, 12, "x-forwarded-")) return 0;
    /* CONTENT_LENGTH/CONTENT_TYPE are RFC 3875 4.1.2/4.1.3's prefix-free
     * names; each caller emits them from the value it already has (the
     * recomputed body length, the single validated Content-Type), so a
     * second HTTP_-prefixed copy here would be a contradicting duplicate. */
    if (magnus_equal_ci(field_name, field_name_length, "content-type")
        || magnus_equal_ci(field_name, field_name_length, "content-length"))
        return 0;
    if (out_capacity < 6) return 0;
    memcpy(out, "HTTP_", 5);
    for (i = 0; i < field_name_length; i++) {
        if (5 + i >= out_capacity - 1) return 0;
        unsigned char ch = (unsigned char) field_name[i];
        if (!magnus_cgi_meta_name_character(ch)) return 0;
        if (ch == '-') ch = '_';
        else if (ch >= 'a' && ch <= 'z') ch = (unsigned char) (ch - 'a' + 'A');
        out[5 + i] = (char) ch;
    }
    if (5 + field_name_length >= out_capacity) return 0;
    out[5 + field_name_length] = '\0';
    return 5 + field_name_length;
}

/* Walks `request->proxy_fields`, which magnus_proxy_field() built as a
 * NUL-terminated block of "Name: value\r\n" lines in wire order. `*cursor`
 * must start at 0. Returns false once the block is exhausted (or on a line
 * with no colon, which magnus_proxy_field() never writes). */
static bool
magnus_proxy_field_line(const magnus_http_request_t *request, size_t *cursor,
                        const char **name, size_t *name_length,
                        const char **value, size_t *value_length)
{
    const char *line = NULL;
    const char *line_end = NULL;
    const char *colon = NULL;
    if (request == NULL || cursor == NULL || name == NULL
        || name_length == NULL || value == NULL || value_length == NULL)
        return false;
    if (*cursor >= sizeof(request->proxy_fields)) return false;
    line = request->proxy_fields + *cursor;
    if (*line == '\0') return false;
    {
        size_t remaining = sizeof(request->proxy_fields) - *cursor;
        if (remaining < 2) return false;
        if (memchr(line, '\0', remaining) == NULL) return false;
        line_end = memmem(line, remaining, "\r\n", 2);
        if (line_end == NULL) return false;
        if ((size_t) (line_end - line) > remaining - 2) return false;
    }
    colon = memchr(line, ':', (size_t) (line_end - line));
    if (colon == NULL) return false;
    *name = line;
    *name_length = (size_t) (colon - line);
    *value = colon + 1;
    while (*value < line_end && (**value == ' ' || **value == '\t')) (*value)++;
    if (*value > line_end) return false;
    *value_length = (size_t) (line_end - *value);
    *cursor = (size_t) (line_end - request->proxy_fields) + 2;
    if (*cursor > sizeof(request->proxy_fields)) return false;
    return true;
}

bool
magnus_http_cgi_http_meta(const magnus_http_request_t *request,
                          magnus_http_cgi_meta_emit_fn emit, void *context)
{
    size_t cursor = 0;
    const char *name = NULL;
    size_t name_length = 0;
    const char *value = NULL;
    size_t value_length = 0;
    /* RT-196: request->proxy_fields carries verbatim field names up to
     * MAGNUS_HTTP_PROXY_FIELDS_MAX bytes (far beyond the 64-byte
     * headers[].name matching slot). Sizing meta_name to hold "HTTP_" (5)
     * + any field name proxy_fields can carry + NUL (1) ensures long
     * [A-Za-z0-9-]+ header names (including >= 67B and FastCGI 3.4's
     * >= 128B 4-byte nameLength form) are forwarded intact across FastCGI,
     * SCGI, and uWSGI instead of being silently dropped. */
    char meta_name[MAGNUS_HTTP_PROXY_FIELDS_MAX + 6] = {0};
    char combined[MAGNUS_HTTP_PROXY_FIELDS_MAX] = {0};

    _Static_assert(sizeof(meta_name) >= MAGNUS_HTTP_PROXY_FIELDS_MAX + 6,
                   "meta_name must fit HTTP_ + proxy_fields name + NUL");

    if (request == NULL || emit == NULL) return false;
    _Static_assert(sizeof(meta_name) >= sizeof(request->proxy_fields) + 6,
                   "meta_name must match request->proxy_fields capacity");
    /* Fail closed rather than translate half a block: proxy_invalid means
     * magnus_proxy_field() stopped assembling partway through, so what is
     * in proxy_fields is a prefix of the request's fields, not the
     * request's fields. Every caller is already gated on this at dispatch
     * (400); this is the backstop. */
    if (request->proxy_invalid) return false;
    while (magnus_proxy_field_line(request, &cursor, &name, &name_length,
                                   &value, &value_length)) {
        size_t combined_length = 0;
        size_t scan = 0;
        const char *other_name = NULL;
        size_t other_name_length = 0;
        const char *other_value = NULL;
        size_t other_value_length = 0;
        bool already_emitted = false;

        /* RT-196: fail closed if a field name is empty or exceeds
         * meta_name capacity, never conflating buffer overflow with the
         * intentional policy skips (Proxy, Content-Type/Length, non-
         * [A-Za-z0-9-] characters) that magnus_http_cgi_meta_name() == 0
         * signals below. */
        if (name_length == 0 || name_length > sizeof(meta_name) - 6)
            return false;
        meta_name[0] = '\0';
        combined[0] = '\0';

        if (magnus_http_cgi_meta_name(name, name_length, meta_name,
                                      sizeof(meta_name)) == 0)
            continue;
        /* One metavariable per field name: an occurrence whose name
         * already appeared earlier in the block was folded into that
         * earlier one's combined value below, so skip it here. O(n^2)
         * over at most MAGNUS_HTTP_MAX_HEADERS (48) lines. */
        while (scan < cursor
               && magnus_proxy_field_line(request, &scan, &other_name,
                                          &other_name_length, &other_value,
                                          &other_value_length)) {
            if (other_name == name) break;
            if (magnus_equal_ci_n(other_name, other_name_length, name,
                                  name_length)) {
                already_emitted = true;
                break;
            }
        }
        if (already_emitted) continue;

        scan = 0;
        while (magnus_proxy_field_line(request, &scan, &other_name,
                                       &other_name_length, &other_value,
                                       &other_value_length)) {
            size_t separator = combined_length == 0 ? 0 : 2;
            if (!magnus_equal_ci_n(other_name, other_name_length, name,
                                   name_length))
                continue;
            if (combined_length >= sizeof(combined)
                || separator > sizeof(combined) - 1 - combined_length
                || other_value_length
                       > sizeof(combined) - 1 - combined_length - separator)
                return false;
            if (separator != 0) {
                if (combined_length > sizeof(combined) - 3) return false;
                memcpy(combined + combined_length, ", ", 2);
                combined_length += 2;
            }
            if (other_value == NULL && other_value_length > 0) return false;
            if (other_value_length > sizeof(combined) - 1 - combined_length)
                return false;
            if (other_value_length > 0)
                memcpy(combined + combined_length, other_value,
                       other_value_length);
            combined_length += other_value_length;
        }
        if (combined_length >= sizeof(combined)) return false;
        combined[combined_length] = '\0';
        if (!emit(context, meta_name, combined)) return false;
    }
    /* `Cookie` lives in its own buffer (magnus_proxy_field() routes it
     * there so every occurrence survives the 191-byte header slot), and
     * it is already "; "-joined per RFC 6265 5.4 -- never ", "-joined
     * like the fields above. */
    if (request->has_cookie) {
        if (memchr(request->proxy_cookie, '\0',
                   sizeof(request->proxy_cookie)) == NULL)
            return false;
        if (!emit(context, "HTTP_COOKIE", request->proxy_cookie))
            return false;
    }
    return true;
}

/* RFC 9110 5.6.1 comma-separated token check within a single header value. */
static bool
magnus_list_has_token(const char *value, size_t value_length, const char *token)
{
    const char *p = value;
    const char *end = NULL;
    if (token == NULL || (value == NULL && value_length > 0)) return false;
    if (value == NULL || value_length == 0) return false;
    end = value + value_length;
    while (p < end) {
        const char *start = NULL;
        const char *tok_end = NULL;
        while (p < end && (*p == ' ' || *p == '\t' || *p == ',')) p++;
        if (p >= end) break;
        start = p;
        while (p < end && *p != ',') p++;
        tok_end = p;
        while (tok_end > start && (tok_end[-1] == ' ' || tok_end[-1] == '\t'))
            tok_end--;
        if (magnus_equal_ci(start, (size_t) (tok_end - start), token))
            return true;
    }
    return false;
}

/* ---- RT-128: request header forwarding (cycle2031) -----------------
 *
 * Through 2.69.0 this function was an *allowlist*: `Authorization`,
 * `Cookie` and `Content-Type` were relayed to the upstream, `Host` was
 * length-checked and re-emitted from the request's effective authority,
 * and every other request header field was silently dropped. Measured on
 * the 2.69.0 baseline, byte-exact against an echoing upstream, on all
 * three protocols (H1/H2/H3 identical):
 *
 *   forwarded : authorization, cookie, content-type  (+ host, rewritten)
 *   dropped   : accept, accept-language, accept-charset, range,
 *               if-none-match, if-modified-since, if-match,
 *               if-unmodified-since, if-range, user-agent, referer,
 *               origin, cache-control, pragma, and every x-* / vendor
 *               field a client or an application protocol defines
 *
 * So content negotiation (`Accept`, `Accept-Language`), partial
 * responses (`Range`) and conditional caching (`If-None-Match` /
 * `If-Modified-Since`) were all inert the moment a request was relayed
 * upstream, and no application behind the gateway could see who its
 * client was (`User-Agent`, `Referer`, `Origin`) or anything a custom
 * header carried. That is the defect RT-128 fixes: the default is now to
 * forward, with four named exception classes below.
 *
 * (1) HOP-BY-HOP (RFC 9110 7.6.1). The upstream leg is its own HTTP/1.1
 *     connection (magnus_proxy_build_request() and its h2/h3 twins), so a
 *     field that describes the *client's* connection has no meaning on it
 *     and several are outright framing hazards: `Connection`,
 *     `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`,
 *     `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`,
 *     `Upgrade`. RFC 9110 7.6.1 also makes every field name *listed in*
 *     `Connection` connection-specific; those are removed by
 *     magnus_http_proxy_finalize() below, which runs once the field
 *     section is complete (a `Connection` field can name a header that
 *     arrived before it, so this cannot be decided one field at a time).
 *
 * (2) GATEWAY-OWNED. Fields the gateway writes itself on the upstream
 *     request, where a relayed client copy would duplicate or contradict
 *     it: `Host` (the effective authority, already validated by
 *     magnus_http_set_authority()), `Content-Length` (recomputed from the
 *     body actually being relayed), `X-Magnus-Request-Id` (this
 *     gateway's own correlation id -- a client-supplied one must never
 *     reach an upstream looking like the gateway's), and `Expect`
 *     (RT-181: the gateway evaluates all `Expect` fields combined,
 *     rejects unsupported expectations with 417, and re-emits
 *     `Expect: 100-continue` explicitly on the upstream leg only when a
 *     proxied upload is actually awaiting origin confirmation before
 *     receiving the client body).
 *
 *     `Accept-Encoding` is in this class too, and that is the one
 *     deliberate narrowing of "forward by default". Magnus terminates
 *     content-coding negotiation itself: magnus_negotiate_encoding()
 *     reads the client's `Accept-Encoding` and
 *     src/magnus_compression.c compresses the *response* on the way
 *     back. Relaying it would let the upstream return an already-encoded
 *     body, and this reverse-proxy cache is keyed on
 *     (host, target) alone -- magnus_cache_normalize_key(), with no
 *     secondary key at all -- so an encoding-dependent body would be
 *     stored under a key that does not mention the encoding and replayed
 *     to clients that negotiated nothing. RT-164 depends on stripping
 *     this field for every upstream request. Only identity responses
 *     may enter the cache and each client negotiates its own coding.
 *
 * (3) CLIENT-FORGEABLE FORWARDING CHAIN. `Forwarded`, `Via`,
 *     `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Port`,
 *     `X-Forwarded-Proto`, `X-Real-IP`. Magnus already refuses to
 *     *trust* these on ingress unless the peer is a configured trusted
 *     proxy (src/magnus_realip.c), and it does not emit its own. Relaying
 *     a client-authored chain would hand the backend precisely the
 *     spoofed client address, scheme and authority the ingress side
 *     declines to believe -- and tests/test-pentest.sh's own cache
 *     poisoning group (`X-Forwarded-Host` isolation) depends on them not
 *     reaching the upstream. The 53rd-round decision to distrust them is
 *     therefore kept verbatim; RT-128 widens what is forwarded, not what
 *     is believed.
 *
 * (4) THE THREE FIELDS WITH THEIR OWN BRANCHES above -- `Authorization`
 *     (trimmed, single-occurrence, control-byte-free, cache-bypassing),
 *     `Cookie` (every occurrence joined with "; " into proxy_cookie) and
 *     `Content-Type` (single occurrence) -- keep their existing
 *     behaviour untouched. RT-128 changes nothing about them.
 *
 * SEMANTICS OF WHAT IS FORWARDED, pinned deliberately:
 *
 *   - Field names are emitted LOWERCASE. H2 and H3 deliver names already
 *     lowercased (RFC 9113 8.2.1 / RFC 9114 4.2), HTTP/1.1 delivers
 *     whatever case the client wrote, and this gateway's existing
 *     relayed fields all use one fixed spelling regardless of the
 *     client's. Lowercasing is the only choice that makes the upstream
 *     request byte-identical across H1/H2/H3 for the same logical
 *     request, which is this codebase's standing "one place, every
 *     protocol" rule for anything that reaches a backend.
 *   - Duplicate fields are relayed as separate occurrences in wire
 *     order, never joined (RFC 9110 5.3 lets a recipient combine them;
 *     doing so here would change `Set-Cookie`-shaped fields' meaning and
 *     is the upstream's decision, not the gateway's).
 *   - A field name that is not a token (RFC 9110 5.6.2), or a value
 *     carrying a CTL other than HTAB or a DEL, fails the request closed
 *     (proxy_invalid -> 400 on every protocol). obs-text (>= 0x80) is
 *     allowed, matching exactly what magnus_http_parse() accepts on the
 *     wire, so nothing the parser admits is rejected only here.
 *   - SIZE AND COUNT CEILINGS. The number of fields is already bounded
 *     by MAGNUS_HTTP_MAX_HEADERS (48, 431 past it); the forwarded block
 *     is bounded by sizeof(proxy_fields) (4 KiB) with `Cookie` getting
 *     its own 2 KiB proxy_cookie, and a block that does not fit fails
 *     closed with fields_overflow (431). H1 and H2 reserve the target
 *     budget separately from the 8 KiB relay and framing allowance.
 *     H3 sizes its outbound request from the measured fields.
 *
 * CACHE INTERACTION. `Range` and the five conditional request fields are
 * forwarded, and a request carrying any of them now bypasses the
 * reverse-proxy cache entirely (magnus_http_proxy_cache_bypass()): a 206
 * or 304 was never storable anyway (only 200 is stored), but a client's
 * own `If-None-Match` would otherwise collide with the conditional
 * headers this proxy injects itself when revalidating a stale entry --
 * two different questions sharing one header, whose single 304 answer
 * the revalidation path would read as "my stored entry is still good".
 */
void
magnus_proxy_field(magnus_http_request_t *r, const char *name, size_t n,
                   const char *v, size_t len)
{
    /* RFC 9110 5.5: "A field value does not include leading or trailing
     * whitespace" -- the same rule magnus_http_parse() already states and
     * applies to `Host`, applied here to every value this function
     * re-emits on an upstream socket.
     *
     * cycle0631 RT-108. Before this, the three protocols did not agree on
     * what an OWS-padded credential means, and HTTP/1.1 was the odd one
     * out in the only direction that reaches a backend. Measured, with
     * `authorization: Bearer sample` padded, against a byte-exact upstream:
     *
     *   HTTP/3  nghttp3 drops the field outright -> upstream sees NO
     *           authorization header at all (status 200, header absent).
     *   HTTP/2  nghttp2 rejects the request (400) or likewise drops the
     *           field -- never forwards it padded (tests RT-102).
     *   HTTP/1.1  magnus_http_parse() stripped LEADING OWS only, so the
     *           upstream received `Authorization: Bearer sample ` -- the
     *           trailing SP/HTAB intact, i.e. a credential whose bytes
     *           differ from the canonical form of the very same
     *           credential, on the one protocol that forwards it.
     *
     * That is a request-normalization split: the gateway and whatever sits
     * behind it can disagree on whether two requests carry the same
     * credential (an exact-match API-key allowlist, a per-credential rate
     * limit or auth cache keyed on the raw header, a second proxy in the
     * chain that does strip). Normalizing is the right answer rather than
     * a 400: unlike HTTP/2 and HTTP/3, where leading/trailing SP/HTAB in a
     * field value makes the request malformed, on HTTP/1.1 the OWS is
     * simply not part of the value, so a padded credential is a valid
     * request that must be understood, not refused.
     *
     * Placed in this function because all three protocols funnel through
     * it (magnus_http_parse(), magnus_h2_header_callback() in magnus.c and
     * magnus_quic_http_header() in magnus_quic.c), so one trim covers them
     * all -- this codebase's standing "one place, every protocol" rule for
     * the credential contract. Deliberately NOT done in magnus_http_parse()
     * itself: that would also relax `Content-Length: 5 `, which this
     * product refuses outright (400) as a smuggling-surface decision, and
     * trailing OWS is the only part of that refusal RFC 9110 would excuse.
     *
     * The OWS-only cases are unchanged: trimming leaves len == 0, which is
     * exactly the empty-value state magnus_http_has_credential() already
     * fails closed on, so `authorization: "   "` is still 400. */
    if (r == NULL) return;
    if (name == NULL || (v == NULL && len > 0) || len > (size_t) INT_MAX
        || n > (size_t) INT_MAX) {
        r->proxy_invalid = true;
        return;
    }
    if (v == NULL) v = "";
    if (name == NULL) name = "";
    while (len > 0 && (*v == ' ' || *v == '\t')) { v++; len--; }
    while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t')) len--;

    if (magnus_equal_ci(name, n, "authorization")) {
        bool has_non_ows = false;
        bool has_invalid = false;
        /* Single Authorization header must fit in proxy_fields (4096B minus
         * "Authorization: \r\n" + NUL) and contain only ASCII printable bytes
         * plus SP/HTAB: C0 controls (incl. NUL/VT/FF/CR/LF), DEL (0x7f), C1
         * controls (0x80..0x9f), and non-ASCII/Unicode whitespace (>= 0x80,
         * e.g. UTF-8 NBSP U+00A0 or ideographic space U+3000) fail closed. */
        if (len > sizeof(r->proxy_fields) - 18) {
            r->fields_overflow = true;
            has_invalid = true;
        }
        for (size_t i = 0; !has_invalid && i < len; i++) {
            unsigned char ch = (unsigned char) v[i];
            if ((ch < 0x20 && ch != '\t') || ch >= 0x7f) {
                has_invalid = true;
                break;
            }
            if (ch != ' ' && ch != '\t') has_non_ows = true;
        }
        /* Always track Authorization independently of an earlier unrelated
         * proxy_invalid (e.g. duplicate Content-Type before Authorization) so
         * header order never suppresses has_credential or cache bypass.
         * Duplicate Authorization headers, control/non-ASCII bytes, and
         * overlong values fail closed while preserving has_auth for cache
         * bypass. */
        if (r->has_auth || has_invalid) {
            r->proxy_invalid = true;
            r->auth_invalid = true;
        }
        r->has_auth = true;
        if (has_non_ows) r->auth_nonempty = true;
        if (r->proxy_invalid) return;
        {
            char *dst = r->proxy_fields;
            size_t cap = sizeof(r->proxy_fields);
            size_t used = strnlen(dst, cap);
            /* "Authorization: " (15) + value + CRLF (2) + NUL (1). */
            if (used >= cap || cap - used < 18
                || len > cap - used - 18 || len > (size_t) INT_MAX) {
                r->fields_overflow = true;
                r->proxy_invalid = true;
                return;
            }
            int k = snprintf(dst + used, cap - used, "Authorization: %.*s\r\n",
                             (int) len, v);
            if (k < 0 || (size_t) k >= cap - used) r->proxy_invalid = true;
        }
        return;
    }
    if (r->proxy_invalid) return;
    char *dst = r->proxy_fields;
    size_t cap = sizeof(r->proxy_fields);
    const char *prefix = NULL;
    const char *suffix = "\r\n";
    if (magnus_equal_ci(name, n, "cookie")) {
        dst = r->proxy_cookie;
        cap = sizeof(r->proxy_cookie);
        prefix = r->has_cookie ? "; " : "";
        suffix = "";
        r->has_cookie = true;
    } else if (magnus_equal_ci(name, n, "content-type")) {
        if (r->has_type) r->proxy_invalid = true;
        r->has_type = true;
        prefix = "Content-Type: ";
    } else {
        /* `Host` is rewritten by each protocol's own upstream request
         * builder from the request's effective authority, so the client's
         * own copy is never relayed -- only length-checked here, exactly
         * as before RT-128. */
        if (magnus_equal_ci(name, n, "host")) {
            if (len >= sizeof(r->host)) r->proxy_invalid = true;
            return;
        }
        if (magnus_proxy_field_blocked(name, n)) return;
        /* RFC 9110 7.6.2: change only the outgoing OPTIONS field.
         * Routing sees the original value. Retries reuse the same count.
         * Saturate at the supported hop limit while validating every digit. */
        char remaining[32] = {0};
        if (magnus_equal_ci(name, n, "max-forwards")
            && strcmp(r->method, "OPTIONS") == 0) {
            if (r->has_max_forwards || len == 0) {
                r->proxy_invalid = true;
                return;
            }
            r->has_max_forwards = true;
            unsigned long hops = 0;
            bool overflow = false;
            for (size_t i = 0; i < len; i++) {
                if (!magnus_ascii_digit((unsigned char) v[i])) {
                    r->proxy_invalid = true;
                    return;
                }
                unsigned long digit = (unsigned long) (v[i] - '0');
                if (hops > (ULONG_MAX - digit) / 10) overflow = true;
                else if (!overflow) hops = hops * 10 + digit;
            }
            if (hops == 0) {
                r->max_forwards_zero = true;
                return;
            }
            int count = snprintf(remaining, sizeof(remaining), "%lu",
                                 overflow ? ULONG_MAX : hops - 1);
            if (count < 0 || (size_t) count >= sizeof(remaining)) {
                r->proxy_invalid = true;
                return;
            }
            v = remaining;
            len = (size_t) count;
        }
        /* Noted here, at the one point every protocol funnels through,
         * rather than re-derived per protocol at dispatch: a request that
         * asks a question of its own about ranges or validators must not
         * be answered from -- or stored into -- a cache whose key is the
         * (host, target) primary key alone. See
         * magnus_http_proxy_cache_bypass(). */
        if (magnus_equal_ci(name, n, "cache-control"))
            r->request_cache_bypass |= magnus_request_cache_bypass(v, len, &r->only_if_cached);
        else if (magnus_equal_ci(name, n, "range")) r->has_range = true;
        else if (magnus_proxy_field_conditional(name, n))
            r->has_conditional = true;
        /* Generic relay. Defence in depth on both halves even though
         * every protocol's parser has already validated them (RFC 9110
         * 5.6.2 tchar names on H1, nghttp2/nghttp3 on H2/H3): this is the
         * single place a client-authored byte is re-emitted onto an
         * upstream socket, so nothing gets there unexamined. obs-text
         * (>= 0x80) is accepted, matching magnus_http_parse(). */
        if (n == 0) {
            r->proxy_invalid = true;
            return;
        }
        for (size_t i = 0; i < n; i++) {
            if (!magnus_token_character((unsigned char) name[i])) {
                r->proxy_invalid = true;
                return;
            }
        }
        for (size_t i = 0; i < len; i++) {
            unsigned char ch = (unsigned char) v[i];
            if ((ch < 0x20 && ch != '\t') || ch == 0x7f) {
                r->proxy_invalid = true;
                return;
            }
        }
        {
            size_t at = strnlen(dst, cap);
            size_t needed = 0;
            /* "<name>" ": " <value> CRLF, plus the NUL. Fails closed --
             * never relayed truncated -- when the block is full. */
            if (at >= cap
                || __builtin_add_overflow(n, (size_t) 2, &needed)
                || __builtin_add_overflow(needed, len, &needed)
                || __builtin_add_overflow(needed, (size_t) 2, &needed)
                || needed >= cap - at) {
                r->fields_overflow = true;
                r->proxy_invalid = true;
                return;
            }
            if (n > cap - 1 - at) {
                r->proxy_invalid = true;
                return;
            }
            for (size_t i = 0; i < n; i++) {
                unsigned char ch = (unsigned char) name[i];
                if (at + i >= cap - 1) {
                    r->proxy_invalid = true;
                    return;
                }
                dst[at + i] = (char) (ch >= 'A' && ch <= 'Z'
                                      ? ch - 'A' + 'a' : ch);
            }
            at += n;
            if (at > cap - 4 || len > cap - 4 - at) {
                r->proxy_invalid = true;
                return;
            }
            dst[at++] = ':';
            dst[at++] = ' ';
            if (len > cap - 3 - at) {
                r->proxy_invalid = true;
                return;
            }
            if (len > 0) memcpy(dst + at, v, len);
            at += len;
            if (at > cap - 3) {
                r->proxy_invalid = true;
                return;
            }
            dst[at++] = '\r';
            dst[at++] = '\n';
            dst[at] = '\0';
        }
        return;
    }
    size_t used = strnlen(dst, cap);
    size_t prefix_length = 0;
    size_t suffix_length = 0;
    if (prefix == NULL || suffix == NULL || used >= cap || len >= cap
        || len > (size_t) INT_MAX
        || (len > 0 && (memchr(v, 0, len) || memchr(v, '\r', len)
                        || memchr(v, '\n', len)))) {
        if (used >= cap || len >= cap) r->fields_overflow = true;
        r->proxy_invalid = true;
        return;
    }
    prefix_length = strnlen(prefix, 32);
    suffix_length = strnlen(suffix, 4);
    if (prefix_length >= 32 || suffix_length >= 4
        || prefix_length > cap - 1 - used
        || len > cap - 1 - used - prefix_length
        || suffix_length > cap - 1 - used - prefix_length - len) {
        r->fields_overflow = true;
        r->proxy_invalid = true;
        return;
    }
    int k = snprintf(dst + used, cap - used, "%s%.*s%s",
                     prefix, (int) len, v, suffix);
    if (k < 0 || (size_t) k >= cap - used) r->proxy_invalid = true;
}

bool
magnus_http_has_credential(const magnus_http_request_t *request)
{
    return request != NULL && request->has_auth && request->auth_nonempty
        && !request->auth_invalid;
}

/* Deliberately expressed as "has an Authorization header that is not a
 * credential" rather than by re-listing the defects: the two predicates
 * can then never drift apart, and the invariant the dispatchers rely on
 * (has_auth == has_credential || auth_malformed, never both) holds by
 * construction. A request with no Authorization at all is neither -- that
 * is the AUTH phase's business (has_credential == false), not a 400. */
bool
magnus_http_auth_malformed(const magnus_http_request_t *request)
{
    return request != NULL && request->has_auth
        && !magnus_http_has_credential(request);
}


/* Hex digit value, or -1 for any byte that is not one -- the single
 * place magnus_http_normalize_target() below decides whether a
 * percent-escape is well formed. */
static int
magnus_hex_value(unsigned char value)
{
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

bool
magnus_http_path_traversal_safe(const char *target)
{
    size_t path_length = 0;
    size_t index = 0;
    if (target == NULL || target[0] != '/') return false;
    path_length = strcspn(target, "?");
    if (memchr(target, '%', path_length) != NULL) return false;
    /* cycle1831 RT-124 (F2): a backslash too, for exactly the reason '%'
     * is here. Since RT-124, '\\' is a segment separator to
     * magnus_http_normalize_target() -- and therefore to route matching
     * and the cache key -- while this function's callers split a path on
     * '/' alone and hand the rest to openat(2) or to an application
     * server as SCRIPT_FILENAME. Without this line the two layers read
     * "/Assets\\logo.txt" differently: the matcher as "/Assets/logo.txt",
     * the file opener as a single component literally named
     * "Assets\\logo.txt". Refusing it keeps this function's own contract
     * -- a request that needs normalizing to be understood is a request
     * no filesystem-path synthesis should accept -- true for the
     * separator as well as for the escape. */
    if (memchr(target, '\\', path_length) != NULL) return false;
    while (index < path_length) {
        size_t segment_start = 0;
        size_t segment_length = 0;
        /* target[index] is always the '/' that opens this segment --
         * true on the first pass (target[0] == '/', checked above) and
         * on every later one (the inner scan below only ever stops on a
         * '/' or at path_length). */
        index++;
        segment_start = index;
        while (index < path_length && target[index] != '/') index++;
        segment_length = index - segment_start;
        if (segment_length == 0) {
            /* An empty segment is "//" *inside* the path -- rejected --
             * unless this is the path's single trailing '/', which is
             * an ordinary directory request. */
            if (index < path_length) return false;
            break;
        }
        if ((segment_length == 1 && target[segment_start] == '.')
            || (segment_length == 2
                && memcmp(target + segment_start, "..", 2) == 0))
            return false;
    }
    return true;
}

typedef struct {
    bool ambiguous_separator;
    bool crossed_mount;
} proxy_path_checks_t;

static bool
normalize_target(const char *target, char *out, size_t out_capacity,
                 proxy_path_checks_t *checks)
{
    char decoded[MAGNUS_HTTP_NORMALIZED_MAX] = {0};
    size_t decoded_length = 0;
    size_t path_length = 0;
    size_t query_length = 0;
    size_t index = 0;
    size_t used = 0;
    bool trailing_slash = false;

    if (target == NULL || out == NULL || out_capacity < 2
        || target[0] != '/')
        return false;

    /* cycle1831 RT-125 (F3) -- a raw '#' anywhere in the request target
     * makes the whole target un-normalizable, exactly like a malformed
     * percent-escape below.
     *
     * RFC 9112 3.2 writes origin-form as `absolute-path [ "?" query ]`
     * and RFC 3986 3.5 puts the fragment *outside* the URI a client puts
     * on the wire ("the fragment identifier is separated from the rest of
     * the URI prior to a dereference"), so a '#' that reaches a server at
     * all is a malformed request-target, not a construct with a meaning
     * to recover.
     *
     * Refusing rather than silently stripping, for three reasons:
     *
     *   - Stripping is a rewrite. The gateway would answer for a resource
     *     whose bytes the client never asked for, and the rewrite would
     *     have to be replicated in three independent places -- the cache
     *     key (src/magnus_cache.c), the upstream request line
     *     (magnus_proxy_pick_and_start()/magnus_http_literal_proxy_target())
     *     and the access log -- any one of which drifting back is this
     *     same defect again. One admission gate is one place.
     *   - Intermediaries disagree on what a raw '#' means (fragment
     *     start, a literal path byte, or something to percent-encode). A
     *     gateway that picks one reading and forwards the result hands
     *     the origin a path it may itself read the other way -- the same
     *     "no safe way to pick between Magnus's reading of such a target
     *     and the upstream's" this function already states for every
     *     other ambiguous target.
     *   - Measured on 2.68.0, the pre-fix behaviour was both halves of
     *     F3 at once: `GET /api/frag#secret` reached the upstream as the
     *     verbatim `/api/frag#secret`, and `/cache-x`, `/cache-x#a`,
     *     `/cache-x#b` each took their own cache slot -- unbounded cache
     *     busting from a byte that is not part of the resource's identity.
     *
     * Only a *raw* '#' is refused. `%23` is an ordinary percent-encoded
     * octet of path data (RFC 3986 2.1) and still decodes to '#' in pass
     * 1 below, so `/a%23b` stays the distinct, legitimate resource it
     * always was. The check therefore runs here, before decoding, and
     * scans the query string too -- `/a?q=1#f` is as malformed as
     * `/a#f`.
     *
     * Placed in this function because all three protocols funnel their
     * path-admission check through it (HTTP/1.1 magnus_dispatch_request(),
     * HTTP/2 magnus_h2_dispatch(), HTTP/3 magnus_quic_http_dispatch(), all
     * answering 400), and so do route matching (src/magnus_route.c) and
     * the cache key (magnus_cache_normalize_key()) -- one rule, every
     * protocol, every consumer. */
    if (strchr(target, '#') != NULL) return false;

    path_length = strcspn(target, "?");

    /* RT-184: RFC 3986 query = pchar / "/" / "?". Validate before
     * routing on every protocol, preserving escapes byte for byte. */
    for (const char *q = target + path_length; *q != 0; q++) {
        if (*q == '%') {
            if (!magnus_ascii_xdigit((unsigned char) q[1])
                || !magnus_ascii_xdigit((unsigned char) q[2])) return false;
            q += 2;
        } else if (!magnus_ascii_alnum((unsigned char) *q)
                   && strchr("-._~!$&'()*+,;=:@/?", *q) == NULL) {
            return false;
        }
    }

    /* Pass 1 -- single-pass percent-decoding. A malformed or truncated
     * escape, and any escape that decodes to a control character, DEL
     * or NUL, make the whole target un-normalizable: there is no
     * canonical path to compare routes against, so the caller answers
     * 400 rather than guessing. %2F deliberately *does* decode to a
     * real '/' here and therefore becomes a segment separator in pass
     * 2 -- the same reading nginx and every mainstream application
     * framework apply, which is exactly why a byte-prefix route match
     * on the raw target disagreed with them. Decoding runs strictly
     * once (never recursively), so double-encoded input such as
     * "/a/%252e%252e/x" decodes to "/a/%2e%2e/x" and is NOT collapsed
     * into a parent path in pass 2.
     *
     * A backslash folds to '/' here too (cycle1831 RT-124, defect F2),
     * in both spellings -- the raw byte and a %5C escape -- and only
     * inside the path, never in the query string. '\\' is not a pchar
     * at all in RFC 3986's path grammar, so a request-target carrying
     * one is already off-grammar; what matters is what the thing behind
     * the gateway does with it, and the mainstream answer is to read it
     * as a separator: the WHATWG URL standard folds it for every
     * "special" scheme (so browsers send it folded in the first place),
     * Windows/IIS-hosted origins treat it as the native one, and Java
     * servlet containers normalize it. Before this fold, matching read
     * "/\\admin" and "/x/..\\admin" as ordinary one-segment paths that
     * missed `path_prefix=/admin; action=deny` entirely while the origin
     * resolved both back to /admin -- measured on the 2.68.0 baseline as
     * a 200 from the upstream, on H1 and TLS/H2 alike. Folding here
     * rather than at each matcher is what keeps the three protocols and
     * the cache key on one reading, and it is deliberately the same
     * decision %2F already carries: a separator the origin will see as
     * a separator is a separator to the policy that guards it. The cost
     * is the mirror image of %2F's -- an origin that treats '\\' as
     * ordinary path *data* now shares one canonical form (and so one
     * cache key) with the slash spelling, which is the fail-closed
     * direction for a deny rule and the documented trade. */
    for (index = 0; index < path_length; index++) {
        unsigned char byte = (unsigned char) target[index];
        if (byte == '%') {
            int high = -1;
            int low = -1;
            if (path_length < 3 || index >= path_length - 2) return false;
            high = magnus_hex_value((unsigned char) target[index + 1]);
            low = magnus_hex_value((unsigned char) target[index + 2]);
            if (high < 0 || low < 0) return false;
            byte = (unsigned char) ((high << 4) | low);
            if (checks != NULL && byte == '/') checks->ambiguous_separator = true;
            index += 2;
        }
        if (checks != NULL && byte == '\\') checks->ambiguous_separator = true;
        if (byte < 0x20 || byte == 0x7f) return false;
        if (byte == '\\') byte = '/';
        if (decoded_length > sizeof(decoded) - 2) return false;
        decoded[decoded_length++] = (char) byte;
    }
    if (decoded_length >= sizeof(decoded)) return false;
    decoded[decoded_length] = '\0';
    if (decoded_length == 0 || decoded[0] != '/') return false;

    /* Pass 2 -- separator merging and "."/".." resolution, building the
     * result directly into `out` as "/seg/seg/...". `used` is always
     * the current length, never below 1 (the leading '/'). */
    trailing_slash = decoded_length > 1 && decoded[decoded_length - 1] == '/';
    out[0] = '/';
    used = 1;
    index = 0;
    while (index < decoded_length) {
        size_t segment_start = 0;
        size_t segment_length = 0;
        while (index < decoded_length && decoded[index] == '/') index++;
        segment_start = index;
        while (index < decoded_length && decoded[index] != '/') index++;
        segment_length = index - segment_start;
        if (segment_length == 0) break;
        if (segment_length == 1 && decoded[segment_start] == '.') {
            if (index == decoded_length) trailing_slash = true;
            continue;
        }
        if (segment_length == 2
            && memcmp(decoded + segment_start, "..", 2) == 0) {
            size_t scan = 0;
            if (index == decoded_length) trailing_slash = true;
            /* Nothing left to pop: the target reaches above the root.
             * Unlike a "." or an extra '/', this has no canonical
             * meaning to fall back on, so the whole target is
             * rejected -- nginx's own answer to "/../x" too. */
            if (used <= 1) return false;
            if (checks != NULL && used == 6 && memcmp(out, "/proxy", 6) == 0)
                checks->crossed_mount = true;
            scan = used;
            while (scan > 0 && out[scan - 1] != '/') scan--;
            used = scan > 1 ? scan - 1 : 1;
            continue;
        }
        if (used >= out_capacity) return false;
        if (used > 1) {
            if (used > out_capacity - 2) return false;
            out[used++] = '/';
        }
        if (segment_start > decoded_length
            || segment_length > decoded_length - segment_start)
            return false;
        if (used >= out_capacity
            || segment_length > out_capacity - 1 - used)
            return false;
        if (segment_length > 0)
            memcpy(out + used, decoded + segment_start, segment_length);
        used += segment_length;
    }
    /* A trailing '/' survives normalization ("/dir/" and "/dir" are not
     * the same request to an upstream), but never doubles the leading
     * one for a target that normalized down to the root itself. */
    if (trailing_slash && used > 1) {
        if (used > out_capacity - 2) return false;
        out[used++] = '/';
    }
    /* The query string rides along verbatim and undecoded: route
     * `query:<name>` matching reads it out of request->target itself,
     * and decoding it here would change what a `path_prefix` that
     * happens to extend past the '?' compares against. */
    query_length = strnlen(target + path_length, out_capacity);
    if (query_length >= out_capacity) return false;
    if (used >= out_capacity
        || query_length > out_capacity - 1 - used)
        return false;
    if (query_length > 0)
        memcpy(out + used, target + path_length, query_length);
    used += query_length;
    if (used >= out_capacity) return false;
    out[used] = '\0';
    return true;
}

bool
magnus_http_normalize_target(const char *target, char *out, size_t out_capacity)
{
    return normalize_target(target, out, out_capacity, NULL);
}

bool
magnus_http_target_is_canonical(const char *target)
{
    char normalized[MAGNUS_HTTP_NORMALIZED_MAX] = {0};

    if (target == NULL) return false;
    if (!magnus_http_normalize_target(target, normalized, sizeof(normalized)))
        return false;
    /* magnus_http_normalize_target() copies the query string through
     * verbatim from the same '?' onward in both strings, so a whole-string
     * comparison is exactly a comparison of the two PATH portions -- and
     * the raw path can never itself contain a '?' (strcspn() cut there).
     * A normalized path that gained a '?' from a decoded %3F therefore
     * differs from the raw one and is reported non-canonical, which is
     * what this function's callers need: see src/magnus_cache.h on the
     * 0x1F unit separator that exists only for such a key. */
    {
        size_t normalized_length = strnlen(normalized, sizeof(normalized));
        if (normalized_length >= sizeof(normalized)) return false;
        return strnlen(target, normalized_length + 1) == normalized_length
            && memcmp(normalized, target, normalized_length) == 0;
    }
}

/* RT-171. Keep conservative separator folding for ACLs and static
 * admission. Never send an ambiguous separator to an origin whose
 * decoder may disagree. Record it even in discarded segments. Only
 * the built-in mount strips a prefix and forbids popping that mount. */
bool
magnus_http_proxy_target(const char *target, bool explicit_route,
                         bool *selected, char *out, size_t capacity)
{
    static const char hex[] = "0123456789ABCDEF";
    char full[MAGNUS_HTTP_NORMALIZED_MAX] = {0};
    proxy_path_checks_t checks = {0};
    size_t used = 0;
    if (target == NULL || selected == NULL || out == NULL || capacity == 0)
        return false;
    if (!normalize_target(target, full, sizeof(full), &checks)) return false;
    const char *query = target + strcspn(target, "?");
    size_t query_length = strnlen(query, sizeof(full));
    size_t total = strnlen(full, sizeof(full));
    if (total >= sizeof(full) || query_length > total) return false;
    size_t length = total - query_length;
    const char *path = full;
    if (!explicit_route) {
        if (checks.crossed_mount) return false;
        if (length < 6 || memcmp(full, "/proxy", 6) != 0
            || (length > 6 && full[6] != '/')) {
            *selected = false;
            return true;
        }
        path = length == 6 ? "/" : full + 6;
        length = length == 6 ? 1 : length - 6;
    }
    if (checks.ambiguous_separator) return false;
    *selected = true;
    /* Escape decoded path data before appending the original query. */
    for (size_t i = 0; i < length; i++) {
        unsigned char c = 0;
        if (i >= sizeof(full)) return false;
        c = (unsigned char) path[i];
        if (c == ' ' || c == '?' || c == '#' || c == '%' || c == '\\'
            || c == '"' || c == '<' || c == '>' || c >= 128) {
            if (capacity < 4 || used >= capacity - 3) return false;
            out[used++] = '%';
            out[used++] = hex[c >> 4];
            out[used++] = hex[c & 15];
        } else {
            if (capacity < 2 || used >= capacity - 1) return false;
            out[used++] = (char) c;
        }
    }
    /* Query plus its NUL must fit in the remaining capacity. */
    if (used >= capacity || query_length > capacity - 1 - used)
        return false;
    memcpy(out + used, query, query_length + 1);
    return true;
}

bool
magnus_http_literal_proxy_target(const char *target, char *out, size_t capacity)
{
    bool selected = false;
    return magnus_http_proxy_target(target, false, &selected, out, capacity)
        && selected;
}

bool
magnus_http_pseudo_value_valid(const uint8_t *value, size_t length)
{
    if (value == NULL && length > 0) return false;
    for (size_t i = 0; i < length; i++) {
        if (value[i] <= 0x20 || value[i] == 0x7f) return false;
    }
    return true;
}

/* Strict RFC 9110 7.2 / RFC 3986 3.2.2-3.2.3 syntax validation for Host /
 * :authority values: accepts an empty value (H2/H3 fallback; HTTP/1.1 rejects
 * empty Host separately), an IPv6 bracketed literal "[...]" with optional
 * ":port", or a hostname/IPv4 token ([A-Za-z0-9.-_]+) with optional ":port"
 * (1..5 digits, 0..65535). Rejects userinfo '@', path '/', query '?',
 * fragment '#', backslash '\', invalid ports, and non-ASCII/control bytes. */
static bool
magnus_http_authority_syntax_valid(const uint8_t *value, size_t length)
{
    size_t pos = 0;

    if (length == 0) return true;
    if (value == NULL) return false;

    if (value[0] == '[') {
        size_t close_pos = 1;
        bool saw_colon = false;
        char ipv6_text[46] = {0};
        struct in6_addr parsed_v6 = {0};
        while (close_pos < length && value[close_pos] != ']') {
            unsigned char c = value[close_pos];
            if (c == ':') saw_colon = true;
            else if (!magnus_ascii_xdigit(c) && c != '.') return false;
            close_pos++;
        }
        if (close_pos >= length || close_pos <= 1 || !saw_colon) return false;
        if (close_pos - 1 > sizeof(ipv6_text) - 1) return false;
        memcpy(ipv6_text, value + 1, close_pos - 1);
        ipv6_text[close_pos - 1] = '\0';
        if (inet_pton(AF_INET6, ipv6_text, &parsed_v6) != 1) return false;
        pos = close_pos + 1;
    } else {
        while (pos < length && value[pos] != ':') {
            unsigned char c = value[pos];
            if (!(magnus_ascii_alnum(c) || c == '.' || c == '-' || c == '_'))
                return false;
            pos++;
        }
        if (pos == 0) return false;
    }

    if (pos == length) return true;
    if (value[pos] != ':') return false;
    pos++;
    if (pos >= length || length - pos > 5) return false;
    {
        unsigned long port = 0;
        for (; pos < length; pos++) {
            unsigned long digit = 0;
            if (!magnus_ascii_digit(value[pos])) return false;
            digit = (unsigned long) (value[pos] - '0');
            if (port > (65535UL - digit) / 10UL) return false;
            port = port * 10UL + digit;
        }
    }
    return true;
}

/* CONNECT requires an explicit port, including after bracketed IPv6. */
bool
magnus_http_connect_authority(const uint8_t *value, size_t length)
{
    return value != NULL && length > 0
        && magnus_http_authority_syntax_valid(value, length)
        && magnus_ascii_digit(value[length - 1])
        && memchr(value, ':', length) != NULL;
}

bool
magnus_http_method_allowed(const char *method)
{
    size_t length = 0;
    if (method == NULL) return false;
    length = strnlen(method, 8);
    if (length > 7) return false;
    return (length == 3 && memcmp(method, "GET", 3) == 0)
        || (length == 4 && memcmp(method, "HEAD", 4) == 0)
        || (length == 4 && memcmp(method, "POST", 4) == 0)
        || (length == 3 && memcmp(method, "PUT", 3) == 0)
        || (length == 6 && memcmp(method, "DELETE", 6) == 0)
        || (length == 5 && memcmp(method, "PATCH", 5) == 0)
        || (length == 7 && memcmp(method, "OPTIONS", 7) == 0);
}

/* Cycle1031 H-3 -- see magnus_http_set_authority()'s own contract in
 * src/magnus_http.h for every rule enforced here and why each one has to
 * be shared by all three protocols rather than re-decided per parser. */
bool
magnus_http_set_authority(magnus_http_request_t *request,
                          const uint8_t *value, size_t length,
                          bool is_pseudo)
{
    char candidate[256] = {0};

    if (request == NULL || (value == NULL && length > 0)) return false;
    if (length > sizeof(request->host) - 1
        || length > sizeof(candidate) - 1)
        return false;
    if (memchr(request->host, '\0', sizeof(request->host)) == NULL)
        return false;
    /* One byte-validity and RFC 9110 7.2 syntax rule for `Host` and
     * `:authority` alike: no SP, HTAB, CR, LF, NUL, C0 controls, DEL,
     * userinfo '@', path '/', query '?', fragment '#', or invalid port. */
    if (!magnus_http_pseudo_value_valid(value, length)) return false;
    if (!magnus_http_authority_syntax_valid(value, length)) return false;
    /* A repeat of either spelling is rejected before anything is stored,
     * so a duplicate can never overwrite the first occurrence either. */
    if (is_pseudo ? request->authority_seen : request->host_seen)
        return false;
    if (length > sizeof(candidate) - 1) return false;
    if (length > 0) memcpy(candidate, value, length);
    candidate[length] = '\0';

    /* Conflict check, in whichever order the two arrive. Reaching here
     * with the *other* spelling already seen means request->host holds
     * that other spelling's value (nothing else writes it), so comparing
     * against it is comparing against exactly its counterpart. An empty
     * value on either side is no authority at all and never conflicts. */
    if ((is_pseudo ? request->host_seen : request->authority_seen)
        && length > 0 && request->host[0] != '\0'
        && !magnus_equal_ci_n(candidate, length, request->host,
                              strnlen(request->host,
                                      sizeof(request->host))))
        return false;

    if (is_pseudo) {
        request->authority_seen = true;
        /* `:authority` wins over `host`, but only when it actually
         * carries a value -- an empty one must not wipe a `host` that
         * already filled this in. */
        if (length > 0) {
            if (length > sizeof(request->host) - 1) return false;
            memcpy(request->host, candidate, length + 1);
        }
    } else {
        request->host_seen = true;
        if (request->host[0] == '\0' && length > 0) {
            if (length > sizeof(request->host) - 1) return false;
            memcpy(request->host, candidate, length + 1);
        }
    }
    return true;
}

/* Joins one more occurrence of a repeated field onto `destination`,
 * separated from what is already there by `separator` -- RFC 9110 5.3's
 * own definition of a repeated field's single combined value. Returns
 * false (leaving `destination` exactly as it was) when the result would
 * not fit, or when the occurrence carries a NUL: a partial combination is
 * precisely the silent truncation magnus_http_collect_field() exists to
 * stop, so the caller fails the request instead. */
static bool
magnus_http_append_combined(char *destination, size_t capacity,
                            const char *separator, const char *value,
                            size_t value_length)
{
    size_t used = 0;
    size_t separator_length = 0;
    if (destination == NULL || separator == NULL || capacity == 0
        || (value == NULL && value_length > 0))
        return false;
    used = strnlen(destination, capacity);
    if (used >= capacity) return false;
    separator_length = used > 0 ? strnlen(separator, 16) : 0;
    if (separator_length >= 16) return false;
    if (value_length == 0) return true;
    if (memchr(value, 0, value_length) != NULL) return false;
    if (used >= capacity
        || separator_length > capacity - 1 - used
        || value_length > capacity - 1 - used - separator_length)
        return false;
    if (separator_length > 0)
        memcpy(destination + used, separator, separator_length);
    if (value_length > 0)
        memcpy(destination + used + separator_length, value, value_length);
    destination[used + separator_length + value_length] = '\0';
    return true;
}

/* True when a single Forwarded field value leaves a quoted-string open at
 * end-of-line or ends with an unescaped trailing backslash inside quotes.
 * Checked per occurrence before comma-merging so a second Forwarded header
 * cannot close an earlier header's unterminated quote or swallow a ", "
 * separator via a trailing backslash. */
static bool
magnus_http_forwarded_quote_unbalanced(const char *value, size_t value_length)
{
    bool in_quotes = false;
    if (value == NULL) return value_length > 0;
    for (size_t i = 0; i < value_length; i++) {
        if (in_quotes) {
            if (value[i] == '\\') {
                if (i + 1 >= value_length) return true;
                i++;
                continue;
            }
            if (value[i] == '"') in_quotes = false;
        } else if (value[i] == '"') {
            in_quotes = true;
        }
    }
    return in_quotes;
}

/* Joins one more occurrence of a comma-separated list field (Forwarded /
 * X-Forwarded-For) onto `destination`, preserving empty/OWS-only occurrences
 * as explicit empty list elements per RFC 9110 5.3 so a trailing or middle
 * empty header cannot be silently dropped before right-to-left hop walking.
 *
 * Cycle1831 exported it (it was static until then) for HTTP/3's Shadow
 * QPACK observer (magnus_quic_shadow_note_field(), src/magnus_quic.c),
 * which has to rebuild a split X-Forwarded-For chain in wire order --
 * including the empty elements standing in for fields libnghttp3 1.9.0
 * dropped before magnus_quic_http_recv_header() could see them -- into a
 * buffer of its own rather than into a magnus_http_request_t. Sharing
 * this one function is what keeps that reconstruction byte-identical to
 * the chain magnus_http_collect_field() builds on HTTP/1.1 and HTTP/2,
 * separator and overflow rule included. */
bool
magnus_http_append_list_field(char *destination, size_t capacity, bool *seen,
                              const char *value, size_t value_length)
{
    size_t used = 0;
    size_t separator_length = 0;
    if (destination == NULL || seen == NULL || capacity == 0
        || (value == NULL && value_length > 0))
        return false;
    used = strnlen(destination, capacity);
    if (used >= capacity) return false;
    separator_length = *seen ? 2 : 0;

    if (value_length > 0 && memchr(value, 0, value_length) != NULL)
        return false;
    if (!*seen && value_length == 0) {
        *seen = true;
        return true;
    }
    if (used >= capacity
        || separator_length > capacity - 1 - used
        || value_length > capacity - 1 - used - separator_length)
        return false;
    if (separator_length > 0) {
        if (separator_length != 2 || used > capacity - 3) return false;
        memcpy(destination + used, ", ", 2);
    }
    if (value_length > 0)
        memcpy(destination + used + separator_length, value, value_length);
    destination[used + separator_length + value_length] = '\0';
    *seen = true;
    return true;
}

bool
magnus_http_collect_field(magnus_http_request_t *request, const char *name,
                          size_t name_length, const char *value,
                          size_t value_length)
{
    if (request == NULL || (value == NULL && value_length > 0)
        || (name == NULL && name_length > 0))
        return false;
    if (magnus_equal_ci(name, name_length, "accept-encoding")) {
        if (value_length > 0 && memchr(value, 0, value_length) != NULL) return false;
        magnus_encoding_collect(&request->encoding_weights, value, value_length);
        return true;
    }
    if (magnus_equal_ci(name, name_length, "x-forwarded-for"))
        return magnus_http_append_list_field(request->x_forwarded_for,
                                             sizeof(request->x_forwarded_for),
                                             &request->xff_seen, value,
                                             value_length);
    if (magnus_equal_ci(name, name_length, "forwarded")) {
        if (magnus_http_forwarded_quote_unbalanced(value, value_length))
            request->forwarded_invalid = true;
        return magnus_http_append_list_field(request->forwarded,
                                             sizeof(request->forwarded),
                                             &request->forwarded_seen, value,
                                             value_length);
    }
    if (magnus_equal_ci(name, name_length, "cookie"))
        return magnus_http_append_combined(request->cookie,
                                           sizeof(request->cookie),
                                           "; ", value, value_length);
    return true;
}

bool
magnus_http_extract_cookie(const char *value, size_t value_length,
                           const char *name, char *out, size_t out_capacity)
{
    size_t name_length = 0;
    const char *cursor = value;
    const char *end = NULL;
    if (name == NULL || out == NULL || out_capacity == 0
        || (value == NULL && value_length > 0))
        return false;
    name_length = strnlen(name, 256);
    if (name_length >= 256) return false;
    if (value == NULL) return false;
    end = value + value_length;

    while (cursor < end) {
        const char *pair_end = memchr(cursor, ';', (size_t) (end - cursor));
        const char *stop = pair_end != NULL ? pair_end : end;
        const char *scan = cursor;
        const char *eq = NULL;
        while (scan < stop && (*scan == ' ' || *scan == '\t')) scan++;
        eq = memchr(scan, '=', (size_t) (stop - scan));
        if (eq != NULL && name_length > 0
            && (size_t) (eq - scan) == name_length
            && strncasecmp(scan, name, name_length) == 0) {
            const char *val_end = stop;
            while (val_end > eq + 1
                   && (val_end[-1] == ' ' || val_end[-1] == '\t'))
                val_end--;
            size_t token_length = (size_t) (val_end - (eq + 1));
            if (token_length > out_capacity - 1) return false;
            if (token_length > 0) memcpy(out, eq + 1, token_length);
            out[token_length] = '\0';
            return true;
        }
        cursor = pair_end != NULL ? pair_end + 1 : end;
    }
    return false;
}

/* Cycle 2040, vulnerability 1-3 -- see magnus_http_header_lines_t's own
 * doc comment in src/magnus_http.h for the response-header-injection
 * laundering this replaces strtok_r(block, "\r\n", ...) to stop. */
void
magnus_http_header_lines_init(magnus_http_header_lines_t *lines, char *block,
                              size_t length, bool allow_bare_lf)
{
    if (lines == NULL) return;
    lines->cursor = block;
    lines->end = block == NULL ? NULL : block + length;
    lines->allow_bare_lf = allow_bare_lf;
    lines->malformed = false;
}

char *
magnus_http_header_lines_next(magnus_http_header_lines_t *lines)
{
    char *start = NULL;
    char *scan = NULL;

    if (lines == NULL || lines->cursor == NULL || lines->end == NULL
        || lines->malformed || lines->cursor >= lines->end)
        return NULL;
    start = lines->cursor;

    for (scan = start; scan < lines->end; scan++) {
        if (*scan == '\0') {
            /* An embedded NUL inside a response header block would cause
             * every C-string consumer downstream (strchr, strlen, snprintf)
             * to silently truncate the line -- e.g. dropping ", no-store"
             * from Cache-Control or trailing digits from Content-Length. */
            lines->malformed = true;
            return NULL;
        }
        if (*scan == '\r') {
            /* Only a full CRLF ends a line. A CR that is not followed by
             * LF is a control byte inside a field, never a boundary. */
            if (scan + 1 < lines->end && scan[1] == '\n') {
                *scan = '\0';
                lines->cursor = scan + 2;
                return start;
            }
            lines->malformed = true;
            return NULL;
        }
        if (*scan == '\n') {
            if (!lines->allow_bare_lf) {
                lines->malformed = true;
                return NULL;
            }
            *scan = '\0';
            lines->cursor = scan + 1;
            return start;
        }
    }

    /* Unterminated final line: already NUL-terminated by the caller at
     * block[length] (a documented precondition) -- hand it back as the
     * last line rather than inventing a boundary or failing a block
     * whose last field simply stops at the blank-line separator. */
    lines->cursor = lines->end;
    return start;
}

bool
magnus_http_header_lines_malformed(const magnus_http_header_lines_t *lines)
{
    return lines == NULL || lines->malformed;
}

/* Bounded comparison against the fixed 8-byte method slot: never
 * strcmp() a fixed buffer whose terminator a scanner cannot prove. */
static bool
magnus_method_is(const magnus_http_request_t *request, const char *method,
                 size_t method_length)
{
    if (request == NULL || method == NULL || method_length == 0
        || method_length > sizeof(request->method) - 1)
        return false;
    return strnlen(request->method, sizeof(request->method)) == method_length
        && memcmp(request->method, method, method_length) == 0;
}

magnus_http_result_t
magnus_http_parse(const char *data, size_t length, magnus_http_request_t *request)
{
    const char *cursor = data;
    const char *end = NULL;
    const char *space = NULL;
    const char *line_end = NULL;
    size_t field_length = 0;
    /* cycle2231 RT-132: whether a `Transfer-Encoding` field was seen at
     * all, and whether the one that was seen was the single token
     * `chunked`. Latched rather than acted on in place, because the two
     * remaining refusals this header takes part in cannot be decided one
     * field at a time: Content-Length may arrive AFTER it (the CL+TE
     * smuggling pair), and the request line's own version is already
     * known but the method's body semantics are judged below with the
     * Content-Length rule they share. */
    bool te_seen = false;
    bool te_chunked = false;
    bool connect_authority = false;

    if (request == NULL) return MAGNUS_HTTP_BAD_REQUEST;
    memset(request, 0, sizeof(*request));
    if (data == NULL || length == 0) return MAGNUS_HTTP_BAD_REQUEST;
    end = data + length;
    line_end = memmem(cursor, (size_t) (end - cursor), "\r\n", 2);
    if (line_end == NULL) return MAGNUS_HTTP_BAD_REQUEST;
    space = memchr(cursor, ' ', (size_t) (line_end - cursor));
    if (space == NULL || space == cursor) return MAGNUS_HTTP_BAD_REQUEST;
    field_length = (size_t) (space - cursor);
    for (size_t i = 0; i < field_length; i++)
        if (!magnus_token_character((unsigned char) cursor[i]))
            return MAGNUS_HTTP_BAD_REQUEST;
    /* Validate the entire token before classifying it. All allowed methods
     * fit this field. As on H2/H3, overflow never enters routing, so a
     * method= condition cannot authorize an extension or match a truncation. */
    if (field_length > sizeof(request->method) - 1)
        return MAGNUS_HTTP_UNSUPPORTED_METHOD;
    memcpy(request->method, cursor, field_length);
    request->method[field_length] = '\0';

    cursor = space + 1;
    space = memchr(cursor, ' ', (size_t) (line_end - cursor));
    if (space == NULL || space == cursor)
        return MAGNUS_HTTP_BAD_REQUEST;
    field_length = (size_t) (space - cursor);
    if (field_length > sizeof(request->target) - 1)
        return MAGNUS_HTTP_URI_TOO_LONG;
    for (size_t i = 0; i < field_length; i++)
        if ((unsigned char) cursor[i] < 0x20 || cursor[i] == 0x7f)
            return MAGNUS_HTTP_BAD_REQUEST;
    memcpy(request->target, cursor, field_length);
    request->target[field_length] = '\0';

    if (request->target[0] != '/'
        && !(strcmp(request->method, "OPTIONS") == 0
             && strcmp(request->target, "*") == 0)) {
        request->absolute_http = strncasecmp(request->target, "http://", 7) == 0;
        request->absolute_https = strncasecmp(request->target, "https://", 8) == 0;
        connect_authority = strcmp(request->method, "CONNECT") == 0
            && magnus_http_connect_authority((const uint8_t *) request->target,
                                              field_length);
        if (!connect_authority && !request->absolute_http && !request->absolute_https)
            return MAGNUS_HTTP_BAD_REQUEST;
    }

    cursor = space + 1;
    if (cursor > line_end) return MAGNUS_HTTP_BAD_REQUEST;
    field_length = (size_t) (line_end - cursor);
    /* Extra spaces split the target, not an unsupported HTTP version. */
    if (memchr(cursor, ' ', field_length) != NULL) return MAGNUS_HTTP_BAD_REQUEST;
    if (field_length == 8 && memcmp(cursor, "HTTP/1.1", 8) == 0)
        request->http_11 = true;
    else if (!(field_length == 8 && memcmp(cursor, "HTTP/1.0", 8) == 0))
        return MAGNUS_HTTP_VERSION_UNSUPPORTED;
    /* RFC 9112 9.6: close wins across the entire Connection list,
     * including tokens split across separate field lines. */
    bool explicit_close = false;
    request->close_connection = !request->http_11;

    cursor = line_end + 2;
    while (cursor < end && !(cursor[0] == '\r' && cursor + 1 < end
                             && cursor[1] == '\n')) {
        const char *colon = NULL;
        const char *value = NULL;
        size_t name_length = 0;
        line_end = memmem(cursor, (size_t) (end - cursor), "\r\n", 2);
        if (line_end == NULL || line_end == cursor) return MAGNUS_HTTP_BAD_REQUEST;
        colon = memchr(cursor, ':', (size_t) (line_end - cursor));
        if (colon == NULL || colon == cursor) return MAGNUS_HTTP_BAD_REQUEST;
        name_length = (size_t) (colon - cursor);
        for (size_t i = 0; i < name_length; i++)
            if (!magnus_token_character((unsigned char) cursor[i]))
                return MAGNUS_HTTP_BAD_REQUEST;
        value = colon + 1;
        while (value < line_end && (*value == ' ' || *value == '\t')) value++;
        for (const char *scan = value; scan < line_end; scan++)
            if (((unsigned char) *scan < 0x20 && *scan != '\t') || *scan == 0x7f)
                return MAGNUS_HTTP_BAD_REQUEST;
        /* RFC 9110 5.5: "A field value does not include leading or
         * trailing whitespace." The leading half came off just above and
         * always has; `value_end` is where the trailing half comes off.
         *
         * cycle1031 RT-109, the sibling of cycle0631 RT-108's upstream
         * credential trim. RT-108 normalized the values magnus *re-emits*
         * (magnus_proxy_field()); the values magnus *decides on* -- the
         * per-field copies in request->headers[] and the combined
         * Cookie/XFF/Forwarded buffers -- still carried the trailing OWS,
         * and the route matcher compares them exactly. Measured on 2.55.0,
         * against the very rule magnus_route.h calls out as "the shape
         * that matters":
         *
         *   route = header:x-admin=1; action=deny
         *     `X-Admin: 1`     -> 403   (the rule fires)
         *     `X-Admin: 1 `    -> 200   (one trailing SP walks past it)
         *     `X-Admin: 1<TAB>`-> 200
         *   route = cookie:role=admin; action=deny
         *     `Cookie: role=admin`  -> 403
         *     `Cookie: role=admin ` -> 200
         *
         * The padded request is the *same request* to everything behind
         * the gateway -- the OWS is not part of the value, so the upstream
         * and the application framework both read `1` -- so an operator's
         * deny rule was evadable with a single space. Same split RT-108
         * described, on the side that denies rather than the side that
         * forwards.
         *
         * Deliberately NOT applied to the three fields parsed below from
         * `line_end`: `Content-Length: 5 ` stays a 400 (a smuggling-surface
         * refusal this product makes on purpose, see magnus_proxy_field()),
         * Connection does its own OWS-tolerant token walk, and
         * Transfer-Encoding is compared against its own untrimmed value
         * for the same reason Content-Length is (cycle2231 RT-132). Host
         * already trimmed its
         * own tail for magnus_http_set_authority()'s sake and now shares
         * this one. */
        const char *value_end = line_end;
        while (value_end > value
               && (value_end[-1] == ' ' || value_end[-1] == '\t'))
            value_end--;
        magnus_proxy_field(request, cursor, name_length, value,
                           (size_t) (line_end - value));
        if (request->fields_overflow) return MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE;
        /* Cycle1031 H-2: the whole value of Cookie/X-Forwarded-For/
         * Forwarded, every occurrence joined, independent of the
         * 191-byte slot below -- and fail closed rather than keep a
         * prefix when it no longer fits. */
        if (!magnus_http_collect_field(request, cursor, name_length, value,
                                       (size_t) (value_end - value)))
            return MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE;
        /* Cycle1031 H-2: a request with more fields than can be retained
         * is rejected, never served with the remainder invisible to
         * route matching. */
        if (request->header_count >= MAGNUS_HTTP_MAX_HEADERS
            || request->header_count >= 48)
            return MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE;
        {
            magnus_http_header_t *stored
                = &request->headers[request->header_count];
            size_t value_length = (size_t) (value_end - value);
            size_t stored_name_length = name_length < sizeof(stored->name) - 1
                ? name_length : sizeof(stored->name) - 1;
            size_t stored_value_length
                = value_length < sizeof(stored->value) - 1
                ? value_length : sizeof(stored->value) - 1;
            if (stored_name_length > sizeof(stored->name) - 1
                || stored_value_length > sizeof(stored->value) - 1)
                return MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE;
            if (stored_name_length > 0)
                memcpy(stored->name, cursor, stored_name_length);
            stored->name[stored_name_length] = '\0';
            if (stored_value_length > 0)
                memcpy(stored->value, value, stored_value_length);
            stored->value[stored_value_length] = '\0';
            stored->value_truncated = stored_value_length < value_length;
            request->header_count++;
        }
        if (magnus_equal_ci(cursor, name_length, "host")) {
            /* RFC 9110 5.5: a field's value includes neither leading nor
             * trailing OWS, so the parser -- not the value's consumers --
             * strips it. Leading OWS came off above; trailing OWS comes
             * off here, because magnus_http_set_authority() now rejects
             * whitespace *inside* an authority on every protocol and must
             * not see `Host: example.com ` as carrying any. */
            const char *host_end = value_end;
            if (host_end == value
                || !magnus_http_set_authority(request,
                                              (const uint8_t *) value,
                                              (size_t) (host_end - value),
                                              false))
                return MAGNUS_HTTP_BAD_REQUEST;
        }
        if (magnus_equal_ci(cursor, name_length, "connection")) {
            size_t value_length = (size_t) (line_end - value);
            if (magnus_list_has_token(value, value_length, "close")) {
                explicit_close = true;
                request->close_connection = true;
            } else if (!explicit_close && !request->http_11
                     && magnus_list_has_token(value, value_length,
                                              "keep-alive"))
                request->close_connection = false;
        }
        if (magnus_equal_ci(cursor, name_length, "content-length")) {
            size_t value_length = (size_t) (line_end - value);
            unsigned long parsed_length = 0;
            /* A second Content-Length (even if identical) and a value that
             * does not fit our digit budget are both rejected outright --
             * duplicate/ambiguous length headers are a request-smuggling
             * vector, not something to resolve by picking one. */
            if (request->has_content_length || value_length == 0
                || value_length > 18)
                return MAGNUS_HTTP_BAD_REQUEST;
            for (size_t i = 0; i < value_length; i++) {
                unsigned long digit = 0;
                if (!isdigit((unsigned char) value[i]))
                    return MAGNUS_HTTP_BAD_REQUEST;
                digit = (unsigned long) (value[i] - '0');
                if (__builtin_mul_overflow(parsed_length, 10UL,
                                           &parsed_length)
                    || __builtin_add_overflow(parsed_length, digit,
                                              &parsed_length))
                    return MAGNUS_HTTP_BAD_REQUEST;
            }
            request->content_length = parsed_length;
            request->has_content_length = true;
        }
        if (magnus_equal_ci(cursor, name_length, "transfer-encoding")) {
            /* cycle2231 RT-132. This branch used to `return
             * MAGNUS_HTTP_BAD_REQUEST` for ANY Transfer-Encoding at all,
             * which is what made a perfectly valid `Transfer-Encoding:
             * chunked` request body a 400 -- the defect RT-132 fixes.
             * What is accepted now is exactly one spelling, and
             * everything the old blanket refusal covered is still
             * refused:
             *
             *   - A SECOND Transfer-Encoding field, identical or not. Two
             *     framing declarations are a smuggling vector, not
             *     something to resolve by picking one -- the same
             *     judgement the Content-Length branch above already
             *     makes, for the same reason.
             *   - Any value that is not the single token `chunked`:
             *     `identity`, `gzip`, `gzip, chunked`, `chunked, chunked`,
             *     `chunked;q=1`, an empty value. RFC 9112 6.1 requires
             *     chunked to be the FINAL coding and this gateway
             *     implements no other one, so a stacked coding has no
             *     honest reading here; refusing beats decoding a prefix.
             *   - Trailing OWS (`chunked `), because the comparison runs
             *     against `line_end` rather than the OWS-trimmed
             *     `value_end` -- deliberately, and for the same reason
             *     `Content-Length: 5 ` stays a 400 above: padded framing
             *     headers are an obfuscation probe, and matching this
             *     product's existing strictness on the other framing
             *     header is worth more than tolerating a spelling no real
             *     client emits.
             *   - Every obfuscation that never reaches this branch at
             *     all, unchanged: `Transfer-Encoding : chunked` and
             *     `Transfer-Encoding\x0b: chunked` fail the field-name
             *     token check at the top of this loop, and a folded or
             *     CR-bearing field fails the CTL check beside it.
             *
             * The two refusals that need the whole field section --
             * CL+TE, and a method/version for which chunked content has
             * no defined semantics -- are made after the loop. */
            if (te_seen) return MAGNUS_HTTP_BAD_REQUEST;
            te_seen = true;
            if (!magnus_equal_ci(value, (size_t) (line_end - value), "chunked"))
                return MAGNUS_HTTP_BAD_REQUEST;
            te_chunked = true;
        }
        cursor = line_end + 2;
    }
    if (request->http_11 && !request->host_seen) return MAGNUS_HTTP_BAD_REQUEST;
    /* RFC 9112 3.2.2. This reverse proxy admits only a matching Host
     * (including explicit port). Route and relay using the URI authority. */
    if (request->absolute_http || request->absolute_https) {
        char *authority = request->target + (request->absolute_https ? 8 : 7);
        size_t n = strcspn(authority, "/?");
        char *suffix = authority + n;
        if (!n || !magnus_http_authority_syntax_valid((const unsigned char *) authority, n)
            || strlen(request->host) != n
            || strncasecmp(request->host, authority, n) != 0)
            return MAGNUS_HTTP_BAD_REQUEST;
        memcpy(request->host, authority, n);
        if (!*suffix && strcmp(request->method, "OPTIONS") == 0) {
            memcpy(request->target, "*", 2); /* "*" + NUL, length-based */
        } else {
            size_t prefix = *suffix == '/' ? 0 : 1;
            memmove(request->target + prefix, suffix, strlen(suffix) + 1);
            if (prefix) request->target[0] = '/';
        }
    }
    /* RFC 9110 9.3.1: a GET request carrying a non-zero Content-Length body
     * has no defined semantics and is a request-smuggling vector against
     * HTTP/1.0/keep-alive upstreams that ignore GET bodies and leave them
     * queued on pooled connections. Reject outright.
     *
     * Cycle2231 R-3: HEAD is rejected on exactly the same grounds, which
     * the GET-only form of this check left wide open. RFC 9110 9.3.2
     * defines HEAD as "identical to GET except that the server MUST NOT
     * send content", so content in a HEAD request has no defined
     * semantics either -- and an upstream that skips a GET body skips a
     * HEAD body for the very same reason. Demonstrated end to end before
     * this line existed: `HEAD /api/x` with `Content-Length: 53` whose
     * body was a complete second request left those bytes unread on the
     * pooled upstream socket, and the *next, unrelated* client's request
     * on that pooled connection reached the application server as the
     * attacker's smuggled request line. Content-Length: 0 still passes
     * (it frames no body at all), as do POST/PUT/PATCH/DELETE/OPTIONS,
     * for which a conformant HTTP/1.1 upstream must consume the content
     * it was given a length for. */
    if ((magnus_method_is(request, "GET", 3)
         || magnus_method_is(request, "HEAD", 4))
        && request->has_content_length && request->content_length > 0)
        return MAGNUS_HTTP_BAD_REQUEST;
    /* cycle2231 RT-132: the three Transfer-Encoding refusals that need the
     * complete field section (and the request line) to decide, which is
     * why they are here rather than in the branch above.
     *
     * (a) CL + TE, in either order. RFC 9112 6.1 says a message with both
     *     "ought to be handled as an error", and resolving it by
     *     preferring one is the canonical request-smuggling primitive:
     *     this gateway and the upstream behind it would frame two
     *     different requests out of the same bytes. Refused outright --
     *     the one guarantee the pre-RT-132 blanket refusal gave for free
     *     and that RT-132 keeps verbatim.
     *
     * (b) Chunked on an HTTP/1.0 request line. Chunked transfer coding
     *     was introduced by HTTP/1.1 and an HTTP/1.0 recipient has no
     *     definition for it, so a client that announces 1.0 and then
     *     frames its content with 1.1 machinery is either broken or
     *     probing for exactly the version-dependent framing split a
     *     downstream 1.0 hop would create. This gateway terminates the
     *     client connection itself, so refusing costs nothing a real 1.0
     *     client could want.
     *
     * (c) GET/HEAD with chunked content, for precisely the reasons the
     *     Content-Length rule immediately above gives -- RFC 9110
     *     9.3.1/9.3.2 leave the content with no defined semantics, and an
     *     upstream that skips it leaves the bytes queued on a pooled
     *     connection for the next client's request. Unlike
     *     `Content-Length: 0`, there is no "frames no content at all"
     *     spelling to carve out here: whether a chunked body is empty
     *     cannot be known without consuming the very bytes that would do
     *     the smuggling, so the refusal is unconditional. */
    if (te_seen && request->has_content_length) return MAGNUS_HTTP_BAD_REQUEST;
    if (te_seen && !request->http_11) return MAGNUS_HTTP_BAD_REQUEST;
    if (te_chunked
        && (magnus_method_is(request, "GET", 3)
            || magnus_method_is(request, "HEAD", 4)))
        return MAGNUS_HTTP_BAD_REQUEST;
    request->has_chunked_body = te_chunked;
    /* Affinity key read from the *combined* cookie value (cycle1031
     * H-2), so a client whose MAGNUS_AFFINITY pair sits in a second
     * `Cookie:` field, or past byte 191 of a long one, still lands on the
     * backend it is pinned to instead of silently losing its session. */
    if (request->cookie[0] != '\0'
        && memchr(request->cookie, '\0', sizeof(request->cookie)) != NULL) {
        bool affinity_found = magnus_http_extract_cookie(
            request->cookie,
            strnlen(request->cookie, sizeof(request->cookie)),
            MAGNUS_AFFINITY_COOKIE_NAME, request->affinity_key,
            sizeof(request->affinity_key));
        if (!affinity_found) request->affinity_key[0] = '\0';
    }
    /* A valid authority has no route. Reject before upgrades or relay. */
    if (connect_authority) return MAGNUS_HTTP_UNSUPPORTED_METHOD;
    request->head_only = magnus_method_is(request, "HEAD", 4);
    /* RT-128: the field section has ended, so the upstream-bound block
     * magnus_proxy_field() assembled can now have its `Connection`-named
     * fields stripped. HTTP/2 and HTTP/3 have no single parse function
     * to hang this off and call it from their dispatchers instead
     * (magnus_h2_dispatch(), magnus_quic_http_dispatch()). */
    magnus_http_proxy_finalize(request);
    return MAGNUS_HTTP_OK;
}

/* RT-137 / RT-181: combined `Expect` evaluation across all occurrences
 * and comma-separated members on H1/H2/H3 (RFC 9110 10.1.1 / 5.3). */
magnus_http_expect_t
magnus_http_expect_evaluate(const magnus_http_request_t *request)
{
    size_t cursor = 0;
    const magnus_http_header_t *field = NULL;
    bool seen = false;
    bool saw_continue = false;

    if (request == NULL) return MAGNUS_EXPECT_NONE;
    if (request->expect_invalid) return MAGNUS_EXPECT_UNSUPPORTED;

    while ((field = magnus_http_header_next(request, "expect", &cursor))
           != NULL) {
        const char *p = field->value;
        bool field_has_token = false;

        seen = true;
        if (field->value_truncated) return MAGNUS_EXPECT_UNSUPPORTED;

        for (;;) {
            const char *start = NULL;
            const char *end = NULL;
            size_t token_length = 0;

            while (*p == ' ' || *p == '\t') p++;
            start = p;
            while (*p != '\0' && *p != ',') p++;
            end = p;
            while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
            token_length = (size_t) (end - start);

            if (token_length == 0) return MAGNUS_EXPECT_UNSUPPORTED;
            if (!magnus_equal_ci(start, token_length, "100-continue"))
                return MAGNUS_EXPECT_UNSUPPORTED;

            field_has_token = true;
            saw_continue = true;
            if (*p == ',') {
                p++;
                continue;
            }
            break;
        }
        if (!field_has_token) return MAGNUS_EXPECT_UNSUPPORTED;
    }

    if (!seen) return MAGNUS_EXPECT_NONE;
    return saw_continue ? MAGNUS_EXPECT_CONTINUE : MAGNUS_EXPECT_UNSUPPORTED;
}

bool
magnus_http_expect_continue(const magnus_http_request_t *request)
{
    return magnus_http_expect_evaluate(request) == MAGNUS_EXPECT_CONTINUE;
}

const char *
magnus_http_header_find(const magnus_http_request_t *request, const char *name)
{
    size_t cursor = 0;
    const magnus_http_header_t *field
        = magnus_http_header_next(request, name, &cursor);
    return field != NULL ? field->value : NULL;
}

const magnus_http_header_t *
magnus_http_header_next(const magnus_http_request_t *request, const char *name,
                        size_t *cursor)
{
    size_t count = 0;
    if (request == NULL || cursor == NULL || name == NULL) return NULL;
    count = request->header_count > MAGNUS_HTTP_MAX_HEADERS
        ? MAGNUS_HTTP_MAX_HEADERS : request->header_count;
    {
        size_t name_length = strnlen(name, 64);
        if (name_length >= 64) return NULL;
        while (*cursor < count) {
            const magnus_http_header_t *field = &request->headers[(*cursor)++];
            size_t field_length = strnlen(field->name, sizeof(field->name));
            if (field_length < sizeof(field->name)
                && magnus_equal_ci_n(field->name, field_length, name,
                                     name_length))
                return field;
        }
    }
    return NULL;
}

/* ---- Byte ranges (RFC 9110 14, cycle2031 RT-129) ------------------ */

/* One run of DIGITs, saturating at LLONG_MAX instead of wrapping.
 * Returns false if there was no digit at all (the caller turns that into
 * a syntax error); *out is only written when it returns true, and
 * *saturated says the real value was larger than any representation this
 * server could ever have -- which every caller below treats as "past the
 * end", the one thing such a value can arithmetically mean. */
static bool
magnus_range_digits(const char **cursor, long long *out, bool *saturated)
{
    const char *p = NULL;
    long long value = 0;
    bool any = false;

    if (cursor == NULL || *cursor == NULL || out == NULL
        || saturated == NULL)
        return false;
    p = *cursor;
    *saturated = false;
    while (*p >= '0' && *p <= '9') {
        int digit = *p - '0';
        any = true;
        if (value > (LLONG_MAX - digit) / 10) {
            *saturated = true;
            value = LLONG_MAX;
        } else {
            value = value * 10 + digit;
        }
        p++;
    }
    *cursor = p;
    if (any) *out = value;
    return any;
}

static void
magnus_range_skip_ows(const char **cursor)
{
    if (cursor == NULL || *cursor == NULL) return;
    while (**cursor == ' ' || **cursor == '\t') (*cursor)++;
}

magnus_range_result_t
magnus_http_parse_range(const char *value, long long size,
                        long long *out_first, long long *out_last)
{
    const char *cursor = value;
    long long first = 0;
    long long last = 0;
    long long suffix_length = 0;
    bool is_suffix = false;
    bool has_last = false;
    bool first_saturated = false;
    bool last_saturated = false;

    if (out_first != NULL) *out_first = 0;
    if (out_last != NULL) *out_last = 0;
    if (value == NULL) return MAGNUS_RANGE_NONE;
    /* A negative size is not a representation this code can reason
     * about at all (it cannot come from a successful fstat() of a
     * regular file); refuse to range it rather than compute offsets
     * from it. */
    if (size < 0) return MAGNUS_RANGE_IGNORE;

    /* `Range = range-unit "=" range-set` (RFC 9110 14.2). Leading OWS is
     * field-value whitespace the HTTP/1.1 parser already trims and that
     * HPACK/QPACK never carry, tolerated here so this one function
     * behaves the same whatever fed it. There is deliberately no
     * tolerance for whitespace around the '=' itself: the grammar has
     * none there, and accepting it would be this server inventing a
     * spelling an origin behind it might read differently. */
    magnus_range_skip_ows(&cursor);
    if (cursor == NULL
        || !((cursor[0] == 'b' || cursor[0] == 'B')
             && (cursor[1] == 'y' || cursor[1] == 'Y')
             && (cursor[2] == 't' || cursor[2] == 'T')
             && (cursor[3] == 'e' || cursor[3] == 'E')
             && (cursor[4] == 's' || cursor[4] == 'S')))
        return MAGNUS_RANGE_IGNORE;
    cursor += 5;
    if (*cursor != '=') return MAGNUS_RANGE_IGNORE;
    cursor++;
    magnus_range_skip_ows(&cursor);

    if (*cursor == '-') {
        /* suffix-range: "-" suffix-length -- the LAST n bytes. */
        cursor++;
        if (!magnus_range_digits(&cursor, &suffix_length, &first_saturated))
            return MAGNUS_RANGE_IGNORE;
        is_suffix = true;
    } else {
        if (!magnus_range_digits(&cursor, &first, &first_saturated))
            return MAGNUS_RANGE_IGNORE;
        if (*cursor != '-') return MAGNUS_RANGE_IGNORE;
        cursor++;
        has_last = magnus_range_digits(&cursor, &last, &last_saturated);
    }
    magnus_range_skip_ows(&cursor);
    /* A comma here means a well-formed multi-range set. Magnus answers
     * it with the whole representation rather than multipart/byteranges
     * -- see MAGNUS_RANGE_MULTI's own comment in src/magnus_http.h. The
     * rest of the set is deliberately not validated: the answer is the
     * same whether or not it parses, and parsing it would only create a
     * second, weaker opinion about range syntax. */
    if (*cursor == ',') return MAGNUS_RANGE_MULTI;
    if (*cursor != '\0') return MAGNUS_RANGE_IGNORE;

    if (is_suffix) {
        /* "-0" asks for the last zero bytes: well-formed, and nothing
         * can satisfy it. */
        if (suffix_length == 0 || size == 0) return MAGNUS_RANGE_UNSATISFIABLE;
        if (first_saturated || suffix_length >= size) {
            first = 0;
        } else {
            first = size - suffix_length;
        }
        last = size - 1;
    } else {
        if (size == 0) return MAGNUS_RANGE_UNSATISFIABLE;
        if (first_saturated || first >= size) return MAGNUS_RANGE_UNSATISFIABLE;
        /* Checked against the value as written, before any clamping:
         * clamping only ever lowers last, and the only way clamping
         * could push it below first is first >= size, already refused. */
        if (has_last && !last_saturated && last < first)
            return MAGNUS_RANGE_IGNORE;
        if (!has_last || last_saturated || last >= size) last = size - 1;
    }
    if (out_first != NULL) *out_first = first;
    if (out_last != NULL) *out_last = last;
    return MAGNUS_RANGE_SINGLE;
}

static void
http_date(char out[32], time_t t)
{
    struct tm tm = {0};
    if (out == NULL) return;
    if (!gmtime_r(&t, &tm) ||
        !strftime(out, 32, "%a, %d %b %Y %H:%M:%S GMT", &tm))
        out[0] = 0;
}

void
magnus_file_validators(const struct stat *st, magnus_file_validators_t *v)
{
    if (st == NULL || v == NULL) return;
    time_t now = time(NULL);
    int etag_written = 0;
    http_date(v->date, now);
    http_date(v->modified, st->st_mtime > now ? now : st->st_mtime);
    /* Metadata, shared across content codings, only warrants a weak tag. */
    /* RT-154: the snprintf() return value used to be dropped. The
     * branch below is unreachable -- the longest tag this format can
     * produce is 3 ("W/\"") + four 16-digit hex fields + three '-' + one
     * '"' = 71 bytes plus a terminator, against etag[96] -- but it is
     * now stated rather than argued, and the fail-closed state is the
     * empty string, exactly the "no validator" value http_date() above
     * leaves on its own failure path. */
    etag_written = snprintf(v->etag, sizeof(v->etag),
             "W/\"%llx-%llx-%lx-%llx\"",
             (unsigned long long) st->st_ino, (unsigned long long) st->st_mtime,
             (unsigned long) st->st_mtim.tv_nsec, (unsigned long long) st->st_size);
    if (etag_written < 0 || (size_t) etag_written >= sizeof(v->etag))
        v->etag[0] = '\0';
    /* Cycle1831 RT-143: whether that date may be used as a STRONG
     * validator -- see magnus_file_validators_t. Strictly later, not
     * ">=": within the same second a write is still possible, and the
     * clamped branch above (an mtime in the future, i.e. a clock the
     * server does not control) can never qualify since it makes the two
     * equal. */
    v->modified_strong = now > st->st_mtime;
}

/* RFC 9110 5.6.7: RFC 850 uses a moving 50-year cutoff, whereas
 * strptime uses a fixed century pivot. Compare the entire UTC timestamp. */
static bool
condition_year(struct tm *date)
{
    time_t now = time(NULL);
    struct tm utc = {0};
    if (!date || now == (time_t)-1 || !gmtime_r(&now, &utc)
        || utc.tm_year < 0 || utc.tm_year > 8099) return false;
    int limit = utc.tm_year + 50;
    int year = limit / 100 * 100 + date->tm_year % 100;
    int clock_value = date->tm_hour * 3600 + date->tm_min * 60 + date->tm_sec;
    int current = utc.tm_hour * 3600 + utc.tm_min * 60 + utc.tm_sec;
    bool later = date->tm_mon > utc.tm_mon ||
        (date->tm_mon == utc.tm_mon && (date->tm_mday > utc.tm_mday ||
         (date->tm_mday == utc.tm_mday && clock_value > current)));
    date->tm_year = year > limit || (year == limit && later) ? year - 100 : year;
    return true;
}

/* Round-trip each HTTP-date to reject libc extensions (loose spacing,
 * short digits, case folding) and normalized calendar errors. A valid
 * future condition is compared with Last-Modified, without clamping. */
static bool
condition_date(const char *s, time_t *t)
{
    static const char *const formats[3] = {
        "%a, %d %b %Y %H:%M:%S GMT", "%A, %d-%b-%y %H:%M:%S GMT",
        "%a %b %e %H:%M:%S %Y"
    };
    if (!s || !t) return false;
    s += strspn(s, " \t");
    for (size_t i = 0; i < 3; i++) {
        struct tm tm = {0};
        char canonical[40] = {0};
        char *end = strptime(s, formats[i], &tm);
        if (!end || end[strspn(end, " \t")]) continue;
        if (i == 1 && !condition_year(&tm)) return false;
        bool leap = tm.tm_sec == 60;
        if (leap) {
            if (tm.tm_hour != 23 || tm.tm_min != 59) return false;
            tm.tm_sec = 59;
        }
        errno = 0;
        time_t value = timegm(&tm);
        if (value == (time_t)-1 && errno != 0) return false;
        if (leap) tm.tm_sec = 60;
        size_t n = strftime(canonical, sizeof(canonical), formats[i], &tm);
        if (!n || n != (size_t)(end - s) || memcmp(s, canonical, n) != 0)
            continue;
        if (leap) {
            errno = 0;
            value = timegm(&tm);
            if (value == (time_t)-1 && errno != 0) return false;
        }
        *t = value;
        return true;
    }
    return false;
}

/* Does `etag` appear in every `field` occurrence's entity-tag list?
 * Compare quoted opaque bytes (including embedded commas)
 * case-sensitively; never trust a partial tag from a truncated request
 * slot. A lone `*` matches whatever the representation's tag is (it asks
 * only that one exist), and only when it is the whole field value --
 * `*, "x"` is not a list, it is a syntax error.
 *
 * `strong` selects RFC 9110 8.8.3.2's strong comparison function over
 * 8.8.3.1's weak one: under it a `W/` prefix on EITHER side -- the
 * client's candidate or this server's own tag -- can never match, which
 * is what If-Match (13.1.1) and If-Range (13.1.5) both require and what
 * If-None-Match (13.1.2) must not do.
 *
 * Returns false for every value it cannot parse, which is "no match" and
 * NOT a verdict: each caller reads that in its own fail direction (a 200
 * for If-None-Match, a 412 for If-Match), because the direction is a
 * property of the field, not of the parser. */
static bool
etag_list_match(const magnus_http_request_t *request, const char *field,
                const char *etag, bool strong)
{
    size_t cursor = 0;
    const magnus_http_header_t *h = NULL;
    bool seen = false, match = false;
    bool server_weak = false;
    size_t etag_length = 0;
    if (request == NULL || field == NULL || etag == NULL) return false;
    server_weak = etag[0] == 'W' && etag[1] == '/';
    if (server_weak) etag += 2;
    etag_length = strnlen(etag, 1024);
    if (etag_length >= 1024) return false;
    while ((h = magnus_http_header_next(request, field, &cursor))) {
        const char *p = h->value;
        if (h->value_truncated) return false;
        if (memchr(h->value, '\0', sizeof(h->value)) == NULL) return false;
        p += strspn(p, " \t");
        if (*p == '*')
            return !seen && !p[1 + strspn(p + 1, " \t")] &&
                !magnus_http_header_next(request, field, &cursor);
        seen = true;
        while (*(p += strspn(p, ", \t"))) {
            bool weak = p[0] == 'W' && p[1] == '/';
            if (weak) p += 2;
            if (*p != '"') return false;
            const char *start = p++;
            while (*p != '"') {
                if ((unsigned char)*p < 0x21 || *p == 0x7f) return false;
                p++;
            }
            p++;
            size_t n = (size_t)(p - start);
            if (n > sizeof(h->value)) return false;
            if (!(strong && (weak || server_weak)) &&
                etag_length == n && n > 0
                && memcmp(start, etag, n) == 0) match = true;
            p += strspn(p, " \t");
            if (*p && *p != ',') return false;
        }
    }
    return seen && match;
}

/* RFC 9110 13.1.2/13.1.3. INM presence suppresses IMS even on a miss.
 * Repeated date lines form an invalid combined value, just like a
 * comma-separated list. Ignore the entire date condition in both cases. */
bool
magnus_not_modified(const magnus_http_request_t *request,
                    const char *etag, const char *modified)
{
    size_t cursor = 0;
    const magnus_http_header_t *h = NULL;
    if (request == NULL || etag == NULL || modified == NULL) return false;
    if (magnus_http_header_find(request, "if-none-match") != NULL)
        return etag_list_match(request, "if-none-match", etag, false);
    h = magnus_http_header_next(request, "if-modified-since", &cursor);
    time_t since = 0, last = 0;
    return h && !h->value_truncated && *modified &&
        memchr(h->value, 0, sizeof(h->value)) != NULL &&
        !magnus_http_header_next(request, "if-modified-since", &cursor) &&
        condition_date(h->value, &since) && condition_date(modified, &last) &&
        last <= since;
}

/* RFC 9110 13.1.4. A value that is not a single valid HTTP-date -- a
 * list of dates, an unparsable one, a second field line, one too long
 * for its slot -- MUST be ignored rather than treated as a failed
 * precondition, so this answers true (pass) for all of them, and also
 * for a representation that publishes no Last-Modified at all: there is
 * then nothing to compare and no basis for a 412. */
static bool
unmodified_since(const magnus_http_request_t *request, const char *modified)
{
    size_t cursor = 0;
    const magnus_http_header_t *h = NULL;
    time_t until = 0, last = 0;
    if (request == NULL || modified == NULL) return true;
    h = magnus_http_header_next(request, "if-unmodified-since", &cursor);
    if (h == NULL) return true;
    if (h->value_truncated
        || !memchr(h->value, 0, sizeof(h->value))
        || magnus_http_header_next(request, "if-unmodified-since", &cursor)
        || !*modified
        || !condition_date(h->value, &until)
        || !condition_date(modified, &last))
        return true;
    return last <= until;
}

magnus_precondition_t
magnus_evaluate_preconditions(const magnus_http_request_t *request,
                              const char *etag, const char *modified)
{
    bool safe = false, conditional_etag = false;
    if (request == NULL || etag == NULL || modified == NULL)
        return MAGNUS_PRECONDITION_PASS;
    /* 1. If-Match, and 2. If-Unmodified-Since only in its absence. */
    if (magnus_http_header_find(request, "if-match") != NULL) {
        if (!etag_list_match(request, "if-match", etag, true))
            return MAGNUS_PRECONDITION_FAILED;
    } else if (!unmodified_since(request, modified)) {
        return MAGNUS_PRECONDITION_FAILED;
    }
    /* 3. If-None-Match, and 4. If-Modified-Since only in its absence --
     * which is exactly magnus_not_modified(), unchanged. Step 4 is
     * defined for GET and HEAD alone, so a non-safe method consults it
     * only when an If-None-Match is actually present; a match there is
     * 412 rather than 304, since a 304 would tell a writer its write
     * succeeded. */
    safe = magnus_method_is(request, "GET", 3)
        || magnus_method_is(request, "HEAD", 4);
    conditional_etag = magnus_http_header_find(request, "if-none-match") != NULL;
    if ((safe || conditional_etag)
        && magnus_not_modified(request, etag, modified)) {
        return safe ? MAGNUS_PRECONDITION_NOT_MODIFIED
                    : MAGNUS_PRECONDITION_FAILED;
    }
    return MAGNUS_PRECONDITION_PASS;
}

bool
magnus_if_range_matches(const magnus_http_request_t *request,
                        const char *etag, const char *modified,
                        bool modified_strong)
{
    size_t cursor = 0;
    const magnus_http_header_t *h = NULL;
    const char *p = NULL;
    time_t given = 0, last = 0;
    if (request == NULL || etag == NULL || modified == NULL) return true;
    h = magnus_http_header_next(request, "if-range", &cursor);
    if (h == NULL) return true;
    if (h->value_truncated) return false;
    if (magnus_http_header_next(request, "if-range", &cursor) != NULL)
        return false;
    if (memchr(h->value, '\0', sizeof(h->value)) == NULL) return false;
    p = h->value + strspn(h->value, " \t");
    if (p > h->value + sizeof(h->value) - 1) return false;
    /* "A valid entity-tag can be distinguished from a valid HTTP-date by
     * examining the first two characters for a DQUOTE" (13.1.5). */
    if (*p == '"' || (p[0] == 'W' && p[1] == '/' && p[2] == '"')) {
        /* One validator, never a list, so etag_list_match()'s `*` and
         * comma handling would be wrong here -- an exact strong
         * comparison against the single tag given. */
        size_t n = strnlen(etag, 1024);
        size_t remaining = (size_t) ((h->value + sizeof(h->value)) - p);
        if (n >= 1024 || n > remaining) return false;
        if (*p == 'W' || (etag[0] == 'W' && etag[1] == '/')) return false;
        if (n > 0 && memcmp(p, etag, n) != 0) return false;
        if (n == 0) return false;
        p += n;
        if (p > h->value + sizeof(h->value) - 1) return false;
        p += strspn(p, " \t");
        return *p == '\0';
    }
    if (!modified_strong || !*modified) return false;
    return condition_date(p, &given) && condition_date(modified, &last)
        && given == last;
}

/* RFC 9110 15.4.5. Keep cache metadata only, regenerate Date and omit
 * entity framing. The stored 200 and its body remain untouched. */
size_t
magnus_cached_304(char *block, size_t length)
{
    static const char *const fields[6] = {
        "etag:", "last-modified:", "cache-control:", "expires:",
        "content-location:", "vary:"
    };
    char date[32] = {0}, prefix[96] = {0};
    int prefix_length = 0;
    size_t n = 0;
    size_t used = 0;
    if (block == NULL || length == 0) return 0;
    http_date(date, time(NULL));
    prefix_length = snprintf(prefix, sizeof(prefix),
                        "HTTP/1.1 304 Not Modified\r\nDate: %s\r\n", date);
    if (prefix_length < 0
        || (size_t) prefix_length >= sizeof(prefix))
        return 0;
    n = (size_t) prefix_length;
    for (size_t i = 0; i < length;) {
        char *end = memchr(block + i, '\n', length - i);
        if (!end) break;
        size_t len = (size_t)(end - (block + i)) + 1;
        if (i >= length || len > length - i || used > i
            || len > length - used)
            break;
        for (size_t j = 0; j < 6; j++) {
            size_t k = strnlen(fields[j], 32);
            if (k > 0 && k < 32 && len >= k
                && strncasecmp(block + i, fields[j], k) == 0) {
                if (len > length - used) break;
                memmove(block + used, block + i, len);
                used += len;
                break;
            }
        }
        i += len;
    }
    /* Contract (magnus_http.h): caller reserves 96 extra bytes past
     * `length`. Prove both halves here: prefix fits its 96-byte slot
     * and the retained block fits the original length, so the shift
     * destination ends at most at length + 96. */
    if (n > sizeof(prefix) - 1 || n > 96 || used > length) return 0;
    if (n > SIZE_MAX - used) return 0;
    if (used > 0) memmove(block + n, block, used);
    if (n > 0) memcpy(block, prefix, n);
    return n + used;
}

bool
magnus_http_parse_content_length(const char *value, size_t *out_length)
{
    const char *start = value;
    const char *end = NULL;
    size_t acc = 0;

    if (value == NULL || out_length == NULL) return false;
    while (*start == ' ' || *start == '\t') start++;
    end = start + strlen(start);
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
    if (start == end) return false;

    for (const char *p = start; p < end; p++) {
        unsigned char c = (unsigned char) *p;
        size_t digit = 0;
        if (c < '0' || c > '9') return false;
        digit = (size_t) (c - '0');
        if (acc > (SIZE_MAX - digit) / 10) return false;
        acc = acc * 10 + digit;
    }
    *out_length = acc;
    return true;
}
