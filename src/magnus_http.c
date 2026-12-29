#include "magnus_http.h"
#include <sys/stat.h>
#include <time.h>

#include <arpa/inet.h>
#include <ctype.h>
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
    return left_length == strlen(right)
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
    return left_length == right_length
        && strncasecmp(left, right, left_length) == 0;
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
        char *line_end = strstr(read_at, "\r\n");
        char *colon = memchr(read_at, ':',
                             line_end != NULL ? (size_t) (line_end - read_at)
                                              : strlen(read_at));
        size_t line_length = 0;
        if (line_end == NULL) break; /* never happens: every line is CRLF-terminated */
        if ((size_t) (line_end - read_at) > sizeof(r->proxy_fields) - 2)
            break;
        line_length = (size_t) (line_end - read_at) + 2;
        if (colon != NULL
            && magnus_equal_ci_n(read_at, (size_t) (colon - read_at), name, n)) {
            read_at += line_length;
            continue;
        }
        if (write_at != read_at) memmove(write_at, read_at, line_length);
        write_at += line_length;
        read_at += line_length;
    }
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
            r->proxy_fields[0] = '\0';
            r->proxy_cookie[0] = '\0';
            r->has_cookie = false;
            return;
        }
        p = field->value;
        while (*p != '\0') {
            const char *start = NULL;
            const char *end = NULL;
            while (*p == ' ' || *p == '\t' || *p == ',') p++;
            if (*p == '\0') break;
            start = p;
            while (*p != '\0' && *p != ',') p++;
            end = p;
            while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
            magnus_proxy_drop_field(r, start, (size_t) (end - start));
        }
    }
}

bool
magnus_http_proxy_cache_bypass(const magnus_http_request_t *r)
{
    return r == NULL || r->has_auth || r->has_cookie || r->has_type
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
    if (field_name_length >= out_capacity
        || sizeof("HTTP_") > out_capacity - field_name_length)
        return 0;
    /* CONTENT_LENGTH/CONTENT_TYPE are RFC 3875 4.1.2/4.1.3's prefix-free
     * names; each caller emits them from the value it already has (the
     * recomputed body length, the single validated Content-Type), so a
     * second HTTP_-prefixed copy here would be a contradicting duplicate. */
    if (magnus_equal_ci(field_name, field_name_length, "content-type")
        || magnus_equal_ci(field_name, field_name_length, "content-length"))
        return 0;
    memcpy(out, "HTTP_", 5);
    for (i = 0; i < field_name_length; i++) {
        unsigned char ch = (unsigned char) field_name[i];
        if (!magnus_cgi_meta_name_character(ch)) return 0;
        if (ch == '-') ch = '_';
        else if (ch >= 'a' && ch <= 'z') ch = (unsigned char) (ch - 'a' + 'A');
        out[5 + i] = (char) ch;
    }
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
    line_end = strstr(line, "\r\n");
    if (line_end == NULL) return false;
    colon = memchr(line, ':', (size_t) (line_end - line));
    if (colon == NULL) return false;
    *name = line;
    *name_length = (size_t) (colon - line);
    *value = colon + 1;
    while (*value < line_end && (**value == ' ' || **value == '\t')) (*value)++;
    *value_length = (size_t) (line_end - *value);
    *cursor = (size_t) (line_end - request->proxy_fields) + 2;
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
    if (request == NULL || emit == NULL) return false;
    /* Fail closed rather than translate half a block: proxy_invalid means
     * magnus_proxy_field() stopped assembling partway through, so what is
     * in proxy_fields is a prefix of the request's fields, not the
     * request's fields. Every caller is already gated on this at dispatch
     * (400); this is the backstop. */
    if (request->proxy_invalid) return false;
    while (magnus_proxy_field_line(request, &cursor, &name, &name_length,
                                   &value, &value_length)) {
        char meta_name[sizeof("HTTP_")
                       + sizeof(((magnus_http_header_t *) 0)->name)] = {0};
        char combined[sizeof(request->proxy_fields)] = {0};
        size_t combined_length = 0;
        size_t scan = 0;
        const char *other_name = NULL;
        size_t other_name_length = 0;
        const char *other_value = NULL;
        size_t other_value_length = 0;
        bool already_emitted = false;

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
            if (separator >= sizeof(combined)
                || other_value_length >= sizeof(combined) - separator
                || combined_length
                       >= sizeof(combined) - separator - other_value_length)
                return false;
            if (separator != 0) {
                memcpy(combined + combined_length, ", ", 2);
                combined_length += 2;
            }
            memcpy(combined + combined_length, other_value, other_value_length);
            combined_length += other_value_length;
        }
        combined[combined_length] = '\0';
        if (!emit(context, meta_name, combined)) return false;
    }
    /* `Cookie` lives in its own buffer (magnus_proxy_field() routes it
     * there so every occurrence survives the 191-byte header slot), and
     * it is already "; "-joined per RFC 6265 5.4 -- never ", "-joined
     * like the fields above. */
    if (request->has_cookie
        && !emit(context, "HTTP_COOKIE", request->proxy_cookie))
        return false;
    return true;
}

/* RFC 9110 5.6.1 comma-separated token check within a single header value. */
static bool
magnus_list_has_token(const char *value, size_t value_length, const char *token)
{
    const char *p = value;
    const char *end = NULL;
    if (token == NULL || (value == NULL && value_length > 0)) return false;
    end = value == NULL ? NULL : value + value_length;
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
 *     (request bodies are already buffered and interim responses are
 *     not relayed).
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
 *     to clients that negotiated nothing. That is exactly the coupling
 *     cycle1831 RT-125 (F4) closed from the response side
 *     (magnus_cache_vary_ok() refuses to store ANY response declaring a
 *     `Vary`), and its own comment names this request side as the thing
 *     that must not change underneath it. Keeping `Accept-Encoding` on
 *     the gateway keeps the stored body identity-coded by construction
 *     rather than by an upstream's good manners.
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
 *     closed to proxy_invalid -> 400 rather than being relayed
 *     truncated. 4 KiB + 2 KiB + the request line and gateway-owned
 *     fields stay inside the 8 KiB proxy_request buffers all three
 *     protocols build into, so a request that fits here always fits
 *     there.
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
        if (len >= sizeof(r->proxy_fields) - (sizeof("Authorization: \r\n") - 1)) {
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
            if (used >= cap || len >= cap) {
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
        /* Noted here, at the one point every protocol funnels through,
         * rather than re-derived per protocol at dispatch: a request that
         * asks a question of its own about ranges or validators must not
         * be answered from -- or stored into -- a cache whose key is the
         * (host, target) primary key alone. See
         * magnus_http_proxy_cache_bypass(). */
        if (magnus_equal_ci(name, n, "range")) r->has_range = true;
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
                r->proxy_invalid = true;
                return;
            }
            for (size_t i = 0; i < n; i++) {
                unsigned char ch = (unsigned char) name[i];
                dst[at + i] = (char) (ch >= 'A' && ch <= 'Z'
                                      ? ch - 'A' + 'a' : ch);
            }
            at += n;
            dst[at++] = ':';
            dst[at++] = ' ';
            memcpy(dst + at, v, len);
            at += len;
            dst[at++] = '\r';
            dst[at++] = '\n';
            dst[at] = '\0';
        }
        return;
    }
    size_t used = strnlen(dst, cap);
    if (used >= cap || len >= cap || memchr(v, 0, len) || memchr(v, '\r', len)
        || memchr(v, '\n', len)) {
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

bool
magnus_http_normalize_target(const char *target, char *out,
                             size_t out_capacity)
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
            index += 2;
        }
        if (byte < 0x20 || byte == 0x7f) return false;
        if (byte == '\\') byte = '/';
        if (decoded_length >= sizeof(decoded) - 1) return false;
        decoded[decoded_length++] = (char) byte;
    }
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
            scan = used;
            while (scan > 0 && out[scan - 1] != '/') scan--;
            used = scan > 1 ? scan - 1 : 1;
            continue;
        }
        if (used > 1) {
            if (used >= out_capacity - 1) return false;
            out[used++] = '/';
        }
        if (segment_length >= out_capacity
            || used >= out_capacity - segment_length)
            return false;
        memcpy(out + used, decoded + segment_start, segment_length);
        used += segment_length;
    }
    /* A trailing '/' survives normalization ("/dir/" and "/dir" are not
     * the same request to an upstream), but never doubles the leading
     * one for a target that normalized down to the root itself. */
    if (trailing_slash && used > 1) {
        if (used >= out_capacity - 1) return false;
        out[used++] = '/';
    }
    /* The query string rides along verbatim and undecoded: route
     * `query:<name>` matching reads it out of request->target itself,
     * and decoding it here would change what a `path_prefix` that
     * happens to extend past the '?' compares against. */
    query_length = strlen(target + path_length);
    if (query_length >= out_capacity || used >= out_capacity - query_length)
        return false;
    memcpy(out + used, target + path_length, query_length);
    used += query_length;
    out[used] = '\0';
    return true;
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
    return strcmp(normalized, target) == 0;
}

bool
magnus_http_literal_proxy_target(const char *target, char *out, size_t capacity)
{
    static const char hex[] = "0123456789ABCDEF";
    char full[MAGNUS_HTTP_NORMALIZED_MAX] = {0};
    char suffix[MAGNUS_HTTP_NORMALIZED_MAX] = {0};
    char remainder[MAGNUS_HTTP_NORMALIZED_MAX] = {0};
    const char *raw = NULL;
    const char *query = NULL;
    size_t query_length = 0;
    const char *suffix_source = NULL;
    size_t used = 0;
    /* target must actually carry the 6-byte "/proxy" mount before any
     * pointer arithmetic past it. */
    if (target == NULL || out == NULL || capacity == 0) return false;
    if (strlen(target) < 6 || strncmp(target, "/proxy", 6) != 0)
        return false;
    raw = target + 6;
    query = raw + strcspn(raw, "?");
    query_length = strlen(query);

    /* The remainder past the mount is normalized on its own, and
     * magnus_http_normalize_target() demands a leading '/' *before* its
     * own pass-1 backslash fold (cycle1831 RT-124) can turn one into
     * the separator it already is everywhere else in a path. So the
     * mount boundary's own separator is folded here, in the one place
     * that hands this function a path fragment rather than a whole
     * request target -- "/proxy\\foo" is "/proxy/foo", exactly as the
     * full normalization below already reads it. */
    if (*raw == '\0' || *raw == '?') {
        suffix_source = "/";
    } else if (*raw == '\\') {
        size_t raw_length = strlen(raw);
        if (raw_length >= sizeof(remainder)) return false;
        remainder[0] = '/';
        memcpy(remainder + 1, raw + 1, raw_length);  /* NUL included */
        suffix_source = remainder;
    } else {
        suffix_source = raw;
    }

    /* A pop across the mount point is invalid even if later segments
     * rebuild /proxy. Check the suffix independently before stripping
     * the mount from the canonical route subject. The query rides along
     * verbatim in both normalizations, so compare path parts only: a
     * bare "/proxy?x=1" has an empty remainder whose canonical forward
     * path is "/" plus the query, never an empty request-target. */
    if (!magnus_http_normalize_target(suffix_source, suffix, sizeof(suffix))
        || !magnus_http_normalize_target(target, full, sizeof(full))
        || strncmp(full, "/proxy", 6) != 0
        || (full[6] != '\0' && full[6] != '/' && full[6] != '?'))
        return false;
    const char *path = full[6] == '/' ? full + 6 : "/";
    if (full[6] == '/'
        && (strlen(path) < query_length || strlen(suffix) < query_length))
        return false;
    /* Both normalizations end with the verbatim query, so the path
     * length is what remains after subtracting it -- a decoded %3F in
     * the path is data, not the query delimiter, and must survive. */
    size_t length = full[6] == '/' ? strlen(path) - query_length : 1;
    size_t suffix_length = strlen(suffix) - (full[6] == '/' ? query_length : 0);
    if (length != suffix_length || memcmp(path, suffix, length) != 0)
        return false;

    /* Serialize path data safely. Only the original query is a query,
     * even if the decoded path itself contains a '?' or a '%'. The
     * backslash row of this table is unreachable since cycle1831
     * RT-124 made '\\' fold to '/' in pass 1 above -- a canonical path
     * no longer contains one -- and is kept because the invariant it
     * states is the point: no upstream may read a separator the route
     * decision never saw. */
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char) path[i];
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
    if (query_length >= capacity || used >= capacity - query_length)
        return false;
    memcpy(out + used, query, query_length + 1);
    return true;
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
        if (close_pos - 1 >= sizeof(ipv6_text)) return false;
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

bool
magnus_http_method_allowed(const char *method)
{
    if (method == NULL) return false;
    return strcmp(method, "GET") == 0
        || strcmp(method, "HEAD") == 0
        || strcmp(method, "POST") == 0
        || strcmp(method, "PUT") == 0
        || strcmp(method, "DELETE") == 0
        || strcmp(method, "PATCH") == 0
        || strcmp(method, "OPTIONS") == 0;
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
    if (length >= sizeof(request->host)) return false;
    /* One byte-validity and RFC 9110 7.2 syntax rule for `Host` and
     * `:authority` alike: no SP, HTAB, CR, LF, NUL, C0 controls, DEL,
     * userinfo '@', path '/', query '?', fragment '#', or invalid port. */
    if (!magnus_http_pseudo_value_valid(value, length)) return false;
    if (!magnus_http_authority_syntax_valid(value, length)) return false;
    /* A repeat of either spelling is rejected before anything is stored,
     * so a duplicate can never overwrite the first occurrence either. */
    if (is_pseudo ? request->authority_seen : request->host_seen)
        return false;
    if (length > 0) memcpy(candidate, value, length);
    candidate[length] = '\0';

    /* Conflict check, in whichever order the two arrive. Reaching here
     * with the *other* spelling already seen means request->host holds
     * that other spelling's value (nothing else writes it), so comparing
     * against it is comparing against exactly its counterpart. An empty
     * value on either side is no authority at all and never conflicts. */
    if ((is_pseudo ? request->host_seen : request->authority_seen)
        && length > 0 && request->host[0] != '\0'
        && strcasecmp(candidate, request->host) != 0)
        return false;

    if (is_pseudo) {
        request->authority_seen = true;
        /* `:authority` wins over `host`, but only when it actually
         * carries a value -- an empty one must not wipe a `host` that
         * already filled this in. */
        if (length > 0) memcpy(request->host, candidate, length + 1);
    } else {
        request->host_seen = true;
        if (request->host[0] == '\0' && length > 0)
            memcpy(request->host, candidate, length + 1);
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
    separator_length = used > 0 ? strlen(separator) : 0;
    if (value_length == 0) return true;
    if (memchr(value, 0, value_length) != NULL) return false;
    if (separator_length >= capacity || value_length >= capacity
        || used >= capacity - separator_length
        || used + separator_length >= capacity - value_length)
        return false;
    memcpy(destination + used, separator, separator_length);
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
    if (separator_length >= capacity || value_length >= capacity
        || used >= capacity - separator_length
        || used + separator_length >= capacity - value_length)
        return false;
    if (separator_length > 0) memcpy(destination + used, ", ", 2);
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
    name_length = strlen(name);
    end = value == NULL ? NULL : value + value_length;

    while (cursor < end) {
        const char *pair_end = memchr(cursor, ';', (size_t) (end - cursor));
        const char *stop = pair_end != NULL ? pair_end : end;
        const char *scan = cursor;
        const char *eq = NULL;
        while (scan < stop && (*scan == ' ' || *scan == '\t')) scan++;
        eq = memchr(scan, '=', (size_t) (stop - scan));
        if (eq != NULL && (size_t) (eq - scan) == name_length
            && strncasecmp(scan, name, name_length) == 0) {
            const char *val_end = stop;
            while (val_end > eq + 1
                   && (val_end[-1] == ' ' || val_end[-1] == '\t'))
                val_end--;
            size_t token_length = (size_t) (val_end - (eq + 1));
            if (token_length >= out_capacity) return false;
            memcpy(out, eq + 1, token_length);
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
    if (field_length >= sizeof(request->method))
        return MAGNUS_HTTP_UNSUPPORTED_METHOD;
    memcpy(request->method, cursor, field_length);

    cursor = space + 1;
    space = memchr(cursor, ' ', (size_t) (line_end - cursor));
    if (space == NULL || space == cursor || cursor[0] != '/')
        return MAGNUS_HTTP_BAD_REQUEST;
    field_length = (size_t) (space - cursor);
    if (field_length >= sizeof(request->target)) return MAGNUS_HTTP_URI_TOO_LONG;
    for (size_t i = 0; i < field_length; i++)
        if ((unsigned char) cursor[i] < 0x20 || cursor[i] == 0x7f)
            return MAGNUS_HTTP_BAD_REQUEST;
    memcpy(request->target, cursor, field_length);

    cursor = space + 1;
    field_length = (size_t) (line_end - cursor);
    if (field_length == 8 && memcmp(cursor, "HTTP/1.1", 8) == 0)
        request->http_11 = true;
    else if (!(field_length == 8 && memcmp(cursor, "HTTP/1.0", 8) == 0))
        return MAGNUS_HTTP_VERSION_UNSUPPORTED;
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
        if (request->header_count >= MAGNUS_HTTP_MAX_HEADERS)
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
            memcpy(stored->name, cursor, stored_name_length);
            stored->name[stored_name_length] = '\0';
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
            if (magnus_list_has_token(value, value_length, "close"))
                request->close_connection = true;
            else if (!request->http_11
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
    if ((strcmp(request->method, "GET") == 0
         || strcmp(request->method, "HEAD") == 0)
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
        && (strcmp(request->method, "GET") == 0
            || strcmp(request->method, "HEAD") == 0))
        return MAGNUS_HTTP_BAD_REQUEST;
    request->has_chunked_body = te_chunked;
    /* Affinity key read from the *combined* cookie value (cycle1031
     * H-2), so a client whose MAGNUS_AFFINITY pair sits in a second
     * `Cookie:` field, or past byte 191 of a long one, still lands on the
     * backend it is pinned to instead of silently losing its session. */
    if (request->cookie[0] != '\0')
        (void) magnus_http_extract_cookie(request->cookie,
                                          strlen(request->cookie),
                                          MAGNUS_AFFINITY_COOKIE_NAME,
                                          request->affinity_key,
                                          sizeof(request->affinity_key));
    request->head_only = strcmp(request->method, "HEAD") == 0;
    /* RT-128: the field section has ended, so the upstream-bound block
     * magnus_proxy_field() assembled can now have its `Connection`-named
     * fields stripped. HTTP/2 and HTTP/3 have no single parse function
     * to hang this off and call it from their dispatchers instead
     * (magnus_h2_dispatch(), magnus_quic_http_dispatch()). */
    magnus_http_proxy_finalize(request);
    return MAGNUS_HTTP_OK;
}

/* RT-137: ordinary request field on all three transports. */
bool
magnus_http_expect_continue(const magnus_http_request_t *request)
{
    const char *value = magnus_http_header_find(request, "expect");
    return value != NULL && strcasecmp(value, "100-continue") == 0;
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
    while (*cursor < count) {
        const magnus_http_header_t *field = &request->headers[(*cursor)++];
        if (strcasecmp(field->name, name) == 0) return field;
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
    if (strncasecmp(cursor, "bytes", 5) != 0) return MAGNUS_RANGE_IGNORE;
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
    time_t now = 0;
    if (st == NULL || v == NULL) return;
    now = time(NULL);
    http_date(v->date, now);
    http_date(v->modified, st->st_mtime > now ? now : st->st_mtime);
    /* Metadata, shared across content codings, only warrants a weak tag. */
    if (snprintf(v->etag, sizeof(v->etag), "W/\"%llx-%llx-%lx-%llx\"",
                 (unsigned long long) st->st_ino,
                 (unsigned long long) st->st_mtime,
                 (unsigned long) st->st_mtim.tv_nsec,
                 (unsigned long long) st->st_size) < 0)
        v->etag[0] = '\0';
    /* Cycle1831 RT-143: whether that date may be used as a STRONG
     * validator -- see magnus_file_validators_t. Strictly later, not
     * ">=": within the same second a write is still possible, and the
     * clamped branch above (an mtime in the future, i.e. a clock the
     * server does not control) can never qualify since it makes the two
     * equal. */
    v->modified_strong = now > st->st_mtime;
}

static bool
condition_date(const char *s, time_t *t)
{
    static const char *const formats[3] = {
        "%a, %d %b %Y %H:%M:%S GMT", "%A, %d-%b-%y %H:%M:%S GMT",
        "%a %b %e %H:%M:%S %Y"
    };
    if (s == NULL || t == NULL) return false;
    for (size_t i = 0; i < 3; i++) {
        struct tm tm = {0};
        char *end = strptime(s, formats[i], &tm);
        if (!end || end[strspn(end, " \t")]) continue;
        int day = tm.tm_mday;
        *t = timegm(&tm);
        return tm.tm_mday == day;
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
    if (request == NULL || field == NULL || etag == NULL) return false;
    server_weak = !strncmp(etag, "W/", 2);
    if (server_weak) etag += 2;
    while ((h = magnus_http_header_next(request, field, &cursor))) {
        const char *p = h->value;
        if (h->value_truncated) return false;
        p += strspn(p, " \t");
        if (*p == '*')
            return !seen && !p[1 + strspn(p + 1, " \t")] &&
                !magnus_http_header_next(request, field, &cursor);
        seen = true;
        while (*(p += strspn(p, ", \t"))) {
            bool weak = !strncmp(p, "W/", 2);
            if (weak) p += 2;
            if (*p != '"') return false;
            const char *start = p++;
            while (*p != '"') {
                if ((unsigned char)*p < 0x21 || *p == 0x7f) return false;
                p++;
            }
            p++;
            size_t n = (size_t)(p - start);
            if (!(strong && (weak || server_weak)) &&
                strlen(etag) == n && !memcmp(start, etag, n)) match = true;
            p += strspn(p, " \t");
            if (*p && *p != ',') return false;
        }
    }
    return seen && match;
}

/* RFC 9110 13.1.2/13.1.3. INM presence suppresses IMS even on a miss. */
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
    safe = !strcmp(request->method, "GET") || !strcmp(request->method, "HEAD");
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
    p = h->value + strspn(h->value, " \t");
    /* "A valid entity-tag can be distinguished from a valid HTTP-date by
     * examining the first two characters for a DQUOTE" (13.1.5). */
    if (*p == '"' || (!strncmp(p, "W/", 2) && p[2] == '"')) {
        /* One validator, never a list, so etag_list_match()'s `*` and
         * comma handling would be wrong here -- an exact strong
         * comparison against the single tag given. */
        size_t n = strlen(etag);
        if (*p == 'W' || !strncmp(etag, "W/", 2)) return false;
        if (strncmp(p, etag, n) != 0) return false;
        p += n + strspn(p + n, " \t");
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
    if (block == NULL) return 0;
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
        if (len > length - i || used > length - len) break;
        for (size_t j = 0; j < 6; j++) {
            size_t k = strlen(fields[j]);
            if (len >= k && !strncasecmp(block + i, fields[j], k)) {
                memmove(block + used, block + i, len);
                used += len;
                break;
            }
        }
        i += len;
    }
    if (n > SIZE_MAX - used) return 0;
    memmove(block + n, block, used);
    memcpy(block, prefix, n);
    return n + used;
}
