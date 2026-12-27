#include "magnus_http.h"

#include <arpa/inet.h>
#include <ctype.h>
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
    return left_length == strlen(right)
        && strncasecmp(left, right, left_length) == 0;
}

/* RFC 9110 5.6.1 comma-separated token check within a single header value. */
static bool
magnus_list_has_token(const char *value, size_t value_length, const char *token)
{
    const char *p = value;
    const char *end = value + value_length;
    while (p < end) {
        const char *start;
        const char *tok_end;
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
            size_t used = strlen(dst);
            if (len >= cap) {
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
    const char *prefix, *suffix = "\r\n";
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
        if (magnus_equal_ci(name, n, "host") && len >= sizeof(r->host))
            r->proxy_invalid = true;
        return;
    }
    size_t used = strlen(dst);
    if (len >= cap || memchr(v, 0, len) || memchr(v, '\r', len)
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
    size_t path_length;
    size_t index = 0;
    if (target == NULL || target[0] != '/') return false;
    path_length = strcspn(target, "?");
    if (memchr(target, '%', path_length) != NULL) return false;
    while (index < path_length) {
        size_t segment_start;
        size_t segment_length;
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
    char decoded[MAGNUS_HTTP_NORMALIZED_MAX];
    size_t decoded_length = 0;
    size_t path_length;
    size_t query_length;
    size_t index;
    size_t used;
    bool trailing_slash;

    if (target == NULL || out == NULL || out_capacity < 2
        || target[0] != '/')
        return false;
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
     * into a parent path in pass 2. */
    for (index = 0; index < path_length; index++) {
        unsigned char byte = (unsigned char) target[index];
        if (byte == '%') {
            int high;
            int low;
            if (index + 2 >= path_length) return false;
            high = magnus_hex_value((unsigned char) target[index + 1]);
            low = magnus_hex_value((unsigned char) target[index + 2]);
            if (high < 0 || low < 0) return false;
            byte = (unsigned char) ((high << 4) | low);
            index += 2;
        }
        if (byte < 0x20 || byte == 0x7f) return false;
        if (decoded_length + 1 >= sizeof(decoded)) return false;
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
        size_t segment_start;
        size_t segment_length;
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
            size_t scan;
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
            if (used + 1 >= out_capacity) return false;
            out[used++] = '/';
        }
        if (used + segment_length >= out_capacity) return false;
        memcpy(out + used, decoded + segment_start, segment_length);
        used += segment_length;
    }
    /* A trailing '/' survives normalization ("/dir/" and "/dir" are not
     * the same request to an upstream), but never doubles the leading
     * one for a target that normalized down to the root itself. */
    if (trailing_slash && used > 1) {
        if (used + 1 >= out_capacity) return false;
        out[used++] = '/';
    }
    /* The query string rides along verbatim and undecoded: route
     * `query:<name>` matching reads it out of request->target itself,
     * and decoding it here would change what a `path_prefix` that
     * happens to extend past the '?' compares against. */
    query_length = strlen(target + path_length);
    if (used + query_length >= out_capacity) return false;
    memcpy(out + used, target + path_length, query_length);
    used += query_length;
    out[used] = '\0';
    return true;
}

bool
magnus_http_literal_proxy_target(const char *target, char *out, size_t capacity)
{
    static const char hex[] = "0123456789ABCDEF";
    char full[MAGNUS_HTTP_NORMALIZED_MAX];
    char suffix[MAGNUS_HTTP_NORMALIZED_MAX];
    const char *raw = target + 6;
    const char *query = raw + strcspn(raw, "?");
    size_t query_length = strlen(query);
    size_t used = 0;

    /* A pop across the mount point is invalid even if later segments
     * rebuild /proxy. Check the suffix independently before stripping
     * the mount from the canonical route subject. The query rides along
     * verbatim in both normalizations, so compare path parts only: a
     * bare "/proxy?x=1" has an empty remainder whose canonical forward
     * path is "/" plus the query, never an empty request-target. */
    if (!magnus_http_normalize_target(*raw && *raw != '?' ? raw : "/",
                                      suffix, sizeof(suffix))
        || !magnus_http_normalize_target(target, full, sizeof(full))
        || strncmp(full, "/proxy", 6) != 0
        || (full[6] != '\0' && full[6] != '/' && full[6] != '?'))
        return false;
    const char *path = full[6] == '/' ? full + 6 : "/";
    /* Both normalizations end with the verbatim query, so the path
     * length is what remains after subtracting it -- a decoded %3F in
     * the path is data, not the query delimiter, and must survive. */
    size_t length = full[6] == '/' ? strlen(path) - query_length : 1;
    size_t suffix_length = strlen(suffix) - (full[6] == '/' ? query_length : 0);
    if (length != suffix_length || memcmp(path, suffix, length) != 0)
        return false;

    /* Serialize path data safely. Only the original query is a query,
     * even if the decoded path itself contains a '?' or a '%'; a
     * backslash is escaped too so no upstream can read it as a
     * separator the route decision never saw. */
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char) path[i];
        if (c == ' ' || c == '?' || c == '#' || c == '%' || c == '\\'
            || c == '"' || c == '<' || c == '>' || c >= 128) {
            if (used + 3 >= capacity) return false;
            out[used++] = '%';
            out[used++] = hex[c >> 4];
            out[used++] = hex[c & 15];
        } else {
            if (used + 1 >= capacity) return false;
            out[used++] = (char) c;
        }
    }
    if (used + query_length >= capacity) return false;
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

    if (value[0] == '[') {
        size_t close_pos = 1;
        bool saw_colon = false;
        char ipv6_text[46];
        struct in6_addr parsed_v6;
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
            if (!magnus_ascii_digit(value[pos])) return false;
            port = port * 10 + (unsigned long) (value[pos] - '0');
        }
        if (port > 65535) return false;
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
    char candidate[sizeof(request->host)];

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
    size_t used = strlen(destination);
    size_t separator_length = used > 0 ? strlen(separator) : 0;

    if (value_length == 0) return true;
    if (memchr(value, 0, value_length) != NULL) return false;
    if (used + separator_length + value_length >= capacity) return false;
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
    size_t used = strlen(destination);
    size_t separator_length = *seen ? 2 : 0;

    if (value_length > 0 && memchr(value, 0, value_length) != NULL)
        return false;
    if (!*seen && value_length == 0) {
        *seen = true;
        return true;
    }
    if (used + separator_length + value_length >= capacity) return false;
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
    if (request == NULL || (value == NULL && value_length > 0)) return false;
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
    size_t name_length = strlen(name);
    const char *cursor = value;
    const char *end = value + value_length;

    while (cursor < end) {
        const char *pair_end = memchr(cursor, ';', (size_t) (end - cursor));
        const char *stop = pair_end != NULL ? pair_end : end;
        const char *scan = cursor;
        const char *eq;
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
    lines->cursor = block;
    lines->end = block + length;
    lines->allow_bare_lf = allow_bare_lf;
    lines->malformed = false;
}

char *
magnus_http_header_lines_next(magnus_http_header_lines_t *lines)
{
    char *start = lines->cursor;
    char *scan;

    if (lines->malformed || start >= lines->end) return NULL;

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
    return lines->malformed;
}

magnus_http_result_t
magnus_http_parse(const char *data, size_t length, magnus_http_request_t *request)
{
    const char *cursor = data;
    const char *end = data + length;
    const char *space;
    const char *line_end;
    size_t field_length;

    memset(request, 0, sizeof(*request));
    line_end = memmem(cursor, (size_t) (end - cursor), "\r\n", 2);
    if (line_end == NULL) return MAGNUS_HTTP_BAD_REQUEST;
    space = memchr(cursor, ' ', (size_t) (line_end - cursor));
    if (space == NULL || space == cursor) return MAGNUS_HTTP_BAD_REQUEST;
    field_length = (size_t) (space - cursor);
    if (field_length >= sizeof(request->method)) return MAGNUS_HTTP_BAD_REQUEST;
    for (size_t i = 0; i < field_length; i++)
        if (!magnus_token_character((unsigned char) cursor[i]))
            return MAGNUS_HTTP_BAD_REQUEST;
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
        const char *colon;
        const char *value;
        size_t name_length;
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
         * Connection does its own OWS-tolerant token walk, and any
         * Transfer-Encoding is refused outright. Host already trimmed its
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
                if (!isdigit((unsigned char) value[i]))
                    return MAGNUS_HTTP_BAD_REQUEST;
                parsed_length = parsed_length * 10
                    + (unsigned long) (value[i] - '0');
            }
            request->content_length = parsed_length;
            request->has_content_length = true;
        }
        if (magnus_equal_ci(cursor, name_length, "transfer-encoding")) {
            /* Chunked request bodies are not implemented yet. Rejecting
             * any Transfer-Encoding outright (rather than only unknown
             * codings) also means a request can never carry both it and
             * Content-Length past this point -- one fewer smuggling
             * ambiguity to reason about. */
            return MAGNUS_HTTP_BAD_REQUEST;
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
    return MAGNUS_HTTP_OK;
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
    if (request == NULL || cursor == NULL) return NULL;
    while (*cursor < request->header_count) {
        const magnus_http_header_t *field = &request->headers[(*cursor)++];
        if (strcasecmp(field->name, name) == 0) return field;
    }
    return NULL;
}
