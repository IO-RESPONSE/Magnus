#include "magnus_realip.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static const char MAGNUS_PROXY_V1_SIG[] = "PROXY ";
static const unsigned char MAGNUS_PROXY_V2_SIG[] = {
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
};

bool
magnus_realip_is_trusted(const magnus_cidr_t *trusted, size_t count,
                         struct in_addr ip)
{
    if (trusted == NULL || count == 0) return false;
    for (size_t i = 0; i < count; i++) {
        /* An IPv6 entry in the list is skipped rather than compared:
         * magnus_cidr_contains_v4() answers false for one, which is the
         * whole of "a family mismatch never matches" at this level. The
         * IPv4 comparison itself is the same mask test this function
         * carried inline before cycle0031. */
        if (magnus_cidr_contains_v4(&trusted[i], ip)) return true;
    }
    return false;
}

bool
magnus_realip_is_trusted_client(const magnus_cidr_t *trusted, size_t count,
                                magnus_client_ip_t ip)
{
    if (trusted == NULL || count == 0) return false;
    for (size_t i = 0; i < count; i++)
        if (magnus_cidr_contains(&trusted[i], ip)) return true;
    return false;
}

/* Parses one forwarded-hop token into a family-tagged client identity.
 * Handles:
 *   "1.2.3.4"
 *   "\"1.2.3.4\"" (quoted)
 *   "1.2.3.4:8080" (with port)
 *   "\"1.2.3.4:8080\"" (quoted with port)
 *   "[1.2.3.4]:8080" (IPv4 in brackets with port)
 *   "\"[2001:db8::1]\"" (RFC 7239 IPv6 node identifier)
 *   "\"[2001:db8::1]:443\"" (IPv6 with port)
 *   "2001:db8::1" (bare IPv6, the X-Forwarded-For convention)
 *   "::ffff:1.2.3.4" / "[::ffff:1.2.3.4]" (unmapped to a plain IPv4
 *   identity, see magnus_client_ip_from_v6() in src/magnus_ipaddr.h)
 * Returns true on a successful parse and writes the identity, false
 * otherwise.
 *
 * cycle0631 widened the output from `struct in_addr` to
 * magnus_client_ip_t, which is what lets a *forwarded IPv6 hop* be
 * adopted as the client at all. Until then every IPv6 spelling returned
 * false here -- not because it was untrustworthy, but because the return
 * type had nowhere to put it -- and an IPv6 client behind a trusted L7
 * proxy was therefore attributed to the proxy. The trust boundary is
 * unchanged by that widening: the hop is still only ever *read* from a
 * peer already in `trusted_proxies` (the callers all gate on
 * magnus_realip_headers_trusted() first), and the walk below still
 * decides hop by hop whether each one is a proxy or the client.
 *
 * What still returns false -- and so still stops the right-to-left walk
 * where it stands, never "skips this hop":
 *   - any zone/scope index (`fe80::1%eth0`, `%25eth0`): a scoped address
 *     is meaningless off-link and must never become a client identity
 *     or a CIDR match (magnus_realip_parse_v6_literal() rejects '%'
 *     explicitly, ahead of inet_pton(), which rejects it too);
 *   - the deprecated IPv4-compatible `::1.2.3.4` form is *parsed* but
 *     deliberately stays an IPv6 identity rather than being unmapped
 *     (RFC 4291 4.2.1; see magnus_ipaddr.h) so it cannot hand an IPv4
 *     allow-list a second spelling;
 *   - "unknown", RFC 7239 obfuscated identifiers (`_hidden`), empty
 *     elements, and anything inet_pton() refuses in either family.
 *
 * One deliberate leniency, pinned by test-realip.c section 3b: the
 * bracket-less spelling is accepted wherever the field grammar one
 * level up already let the token through, so a quoted
 * `for="2001:db8::1"` resolves even though RFC 7239 asks for
 * `for="[2001:db8::1]"`. There is one hop parser for both header
 * fields and X-Forwarded-For genuinely does use the bare form, so
 * refusing it here would mean two parsers for no gain: a spelling
 * changes neither which addresses exist nor which peers are believed,
 * and a hop is only ever read from a configured trusted proxy. An
 * *unquoted* `for=2001:db8::1` is still refused, by the tchar rule on
 * unquoted parameter values one level up -- ':' is no tchar.
 *
 * Bracket and port validation is exactly what it was. cycle2231
 * tightened the bracket form: a "[1.2.3.4]" followed by anything other
 * than end-of-token or a :<digits> port is rejected instead of having
 * its tail ignored, so `[10.0.0.1]zzz` can no longer impersonate a
 * trusted-proxy hop and move the walk one element further left than a
 * strict parser would. "[2001:db8::1]zzz" is rejected by the same rule,
 * and `magnus_realip_valid_port()` is the same 1..65535 test for both
 * families.
 */
/* Strict decimal port validation (1..65535, ASCII digits only, no leading
 * zeros), shared by both bracketed `[ip]:port` and plain `ip:port` hops. */
static bool
magnus_realip_valid_port(const char *port_scan)
{
    unsigned long port = 0;
    size_t port_len = strlen(port_scan);

    if (port_len == 0 || port_len > 5 || port_scan[0] == '0')
        return false;
    while (*port_scan != '\0') {
        if (*port_scan < '0' || *port_scan > '9') return false;
        port = port * 10 + (unsigned long) (*port_scan - '0');
        port_scan++;
    }
    return port >= 1 && port <= 65535;
}

/* Parses a NUL-terminated IPv6 literal (already stripped of any quotes,
 * brackets and port) into a client identity.
 *
 * Zone indices are refused before inet_pton() ever sees the text, in
 * both the raw `%eth0` and the percent-encoded `%25eth0` spelling: a
 * link-local address is only meaningful on the interface it names, so
 * it can be neither a routable client identity nor a sensible
 * `trusted_proxies` / `source_cidr` match. glibc's inet_pton() rejects
 * a scope id as well, so this is belt-and-braces -- but it is the
 * boundary the contract above states, and stating it in code keeps it
 * true on a libc that is more permissive.
 *
 * ::ffff:a.b.c.d comes back out as a plain IPv4 identity
 * (magnus_client_ip_from_v6()), the same normalization the PROXY
 * protocol path has applied since cycle2231, so one client cannot hold
 * two identities depending on which spelling a proxy happened to
 * emit. */
static bool
magnus_realip_parse_v6_literal(const char *text, magnus_client_ip_t *out_ip)
{
    struct in6_addr v6 = {0};

    if (strchr(text, '%') != NULL) return false;
    if (inet_pton(AF_INET6, text, &v6) != 1) return false;
    *out_ip = magnus_client_ip_from_v6(&v6);
    return true;
}

static bool
magnus_parse_ip_token(const char *token, size_t token_len,
                      magnus_client_ip_t *out_ip)
{
    char buf[64] = {0};
    const char *start = token;
    const char *end = token + token_len;

    while (start < end && (*start == ' ' || *start == '\t'))
        start++;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
        end--;

    if (start >= end) return false;

    /* Accept at most one balanced outer double-quote pair (RFC 7239
     * quoted-string): reject unmatched, nested, or embedded quotes so
     * malformed or smuggled tokens fail closed instead of stripping
     * stray '"' characters from either end. */
    if (*start == '"' || end[-1] == '"') {
        if (*start != '"' || end[-1] != '"' || (end - start) < 2)
            return false;
        start++;
        end--;
        if (start >= end) return false;
    }
    if (memchr(start, '"', (size_t) (end - start)) != NULL)
        return false;

    size_t len = (size_t) (end - start);
    if (len >= sizeof(buf)) return false;
    memcpy(buf, start, len);
    buf[len] = '\0';

    /* Handle [ip] or [ip]:port -- nothing else may follow the bracket,
     * and the port obeys the exact same 1..65535 rule as plain ip:port.
     * This is both the IPv4 `[1.2.3.4]:8080` form and RFC 7239's own
     * IPv6 node identifier `"[2001:db8::1]:443"`; the bracket/port
     * validation runs first and identically for both, so a malformed
     * tail or port is rejected before either family is even attempted. */
    if (buf[0] == '[') {
        char *close_bracket = strchr(buf, ']');
        char *tail;
        struct in_addr v4;
        if (close_bracket == NULL) return false;
        *close_bracket = '\0';
        tail = close_bracket + 1;
        if (*tail != '\0') {
            if (*tail != ':') return false;
            if (!magnus_realip_valid_port(tail + 1)) return false;
        }
        if (inet_pton(AF_INET, buf + 1, &v4) == 1) {
            *out_ip = magnus_client_ip_from_v4(v4);
            return true;
        }
        return magnus_realip_parse_v6_literal(buf + 1, out_ip);
    }

    /* Handle ip:port (only if single colon and valid 1..65535 port) */
    char *colon = strchr(buf, ':');
    if (colon != NULL) {
        /* Two or more colons cannot be an `ip:port` at all, so the only
         * thing the token can be is a bare IPv6 literal -- the spelling
         * nginx and friends write into X-Forwarded-For (RFC 7239's
         * `Forwarded` requires the bracketed, quoted form instead, and
         * an unquoted `for=2001:db8::1` is rejected one level up by the
         * tchar check on unquoted parameter values, ':' not being a
         * tchar). A bare literal carries no port: there is no separator
         * left to distinguish one from the address's own groups, so
         * `2001:db8::1:443` is the address 2001:db8::1:443, exactly as
         * every other implementation reads it. */
        if (strchr(colon + 1, ':') != NULL)
            return magnus_realip_parse_v6_literal(buf, out_ip);
        if (!magnus_realip_valid_port(colon + 1)) return false;
        *colon = '\0';
    }

    {
        struct in_addr v4;
        if (inet_pton(AF_INET, buf, &v4) != 1) return false;
        *out_ip = magnus_client_ip_from_v4(v4);
        return true;
    }
}

/* Resolves Real IP from X-Forwarded-For header value, walking from right to left.
 *
 * cycle0631: the walk is identical, hop for hop and decision for
 * decision; only the *type* of a hop widened. An IPv4 hop is judged by
 * magnus_realip_is_trusted_client() against exactly the same IPv4 mask
 * comparison magnus_realip_is_trusted() ran before (both reach
 * magnus_cidr_contains_v4() for an IPv4 identity), so no existing
 * deployment's answer moves. An IPv6 hop that used to stop the walk is
 * now judged too: inside a configured IPv6 `trusted_proxies` prefix it
 * is a proxy and the walk continues left, outside every prefix it is
 * the client and is returned. */
static bool
magnus_realip_resolve_xff(const char *header_val,
                          const magnus_cidr_t *trusted, size_t count,
                          magnus_client_ip_t *out_real_ip)
{
    size_t len = strlen(header_val);
    const char *cursor = header_val + len;
    magnus_client_ip_t candidate = {0};
    bool found_candidate = false;

    memset(&candidate, 0, sizeof(candidate));

    while (cursor > header_val) {
        const char *token_end = cursor;
        while (cursor > header_val && cursor[-1] != ',') cursor--;
        const char *token_start = cursor;
        size_t token_len = (size_t) (token_end - token_start);

        magnus_client_ip_t parsed_ip = {0};
        if (!magnus_parse_ip_token(token_start, token_len, &parsed_ip)) {
            /* Fail closed at any unparseable hop ("unknown", a
             * zone-indexed literal, an empty trailing element):
             * continuing left would cross the trust boundary into
             * attacker-spoofed hops. */
            break;
        }
        if (!magnus_realip_is_trusted_client(trusted, count, parsed_ip)) {
            *out_real_ip = parsed_ip;
            return true;
        }
        candidate = parsed_ip;
        found_candidate = true;

        if (cursor > header_val && cursor[-1] == ',')
            cursor--;
    }

    if (found_candidate) {
        *out_real_ip = candidate;
        return true;
    }
    return false;
}

/* Resolves Real IP from Forwarded (RFC 7239) header value, walking from right
 * to left with quote-aware element/parameter splitting so commas or "for="
 * substrings inside quoted parameter values cannot spoof hops, and duplicate
 * "for=" parameters or unterminated quotes fail closed. */
static bool
magnus_realip_resolve_forwarded(const char *header_val,
                                const magnus_cidr_t *trusted, size_t count,
                                magnus_client_ip_t *out_real_ip)
{
    struct {
        const char *start;
        const char *end;
    } elements[256] = {0};
    size_t elem_count = 0;
    const char *p = header_val;
    const char *elem_start = header_val;
    bool in_quotes = false;
    magnus_client_ip_t candidate = {0};
    bool found_candidate = false;

    memset(&candidate, 0, sizeof(candidate));

    while (*p != '\0') {
        if (in_quotes) {
            if (*p == '\\') {
                p++;
                if (*p == '\0') return false; /* trailing backslash in quote */
                p++;
                continue;
            }
            if (*p == '"') in_quotes = false;
            p++;
            continue;
        }
        if (*p == '"') {
            in_quotes = true;
            p++;
            continue;
        }
        if (*p == ',') {
            if (elem_count >= 256)
                return false;
            elements[elem_count].start = elem_start;
            elements[elem_count].end = p;
            elem_count++;
            p++;
            elem_start = p;
            continue;
        }
        p++;
    }
    if (in_quotes) return false; /* unterminated quoted-string fails closed */
    if (elem_count >= 256)
        return false;
    elements[elem_count].start = elem_start;
    elements[elem_count].end = p;
    elem_count++;

    for (size_t idx = elem_count; idx-- > 0;) {
        const char *scan = elements[idx].start;
        const char *stop = elements[idx].end;
        const char *for_val = NULL;
        size_t for_len = 0;
        bool for_seen = false;
        bool elem_malformed = false;

        while (scan < stop) {
            const char *param_start = scan;
            const char *param_end;
            bool param_quotes = false;

            while (scan < stop) {
                if (param_quotes) {
                    if (*scan == '\\' && scan + 1 < stop) {
                        scan += 2;
                        continue;
                    }
                    if (*scan == '"') param_quotes = false;
                    scan++;
                    continue;
                }
                if (*scan == '"') {
                    param_quotes = true;
                    scan++;
                    continue;
                }
                if (*scan == ';') break;
                scan++;
            }
            param_end = scan;
            if (scan < stop && *scan == ';') scan++;

            while (param_start < param_end
                   && (*param_start == ' ' || *param_start == '\t'))
                param_start++;
            while (param_end > param_start
                   && (param_end[-1] == ' ' || param_end[-1] == '\t'))
                param_end--;
            if (param_start >= param_end) continue;

            const char *eq = NULL;
            for (const char *q = param_start; q < param_end; q++) {
                if (*q == '"') break;
                if (*q == '=') {
                    eq = q;
                    break;
                }
            }
            if (eq == NULL || eq == param_start) {
                elem_malformed = true;
                break;
            }

            const char *name_start = param_start;
            const char *name_end = eq;
            const char *val_start = eq + 1;
            const char *val_end = param_end;
            if (val_start >= val_end) {
                elem_malformed = true;
                break;
            }
            /* RFC 7239 section 4: forwarded-pair = token "=" value where
             * value = token / quoted-string, with no whitespace around '='.
             * Reject non-token parameter names (such as "for =..." or
             * "for\t=...") instead of silently skipping them as unknown
             * parameters, and enforce RFC 9110 tchar (magnus_http_token_char)
             * on unquoted values so delimiters (/:()@?[]<>{}) and non-ASCII
             * bytes (C1 controls / UTF-8 NBSP) cannot slip through. */
            for (const char *q = name_start; q < name_end; q++) {
                if (!magnus_http_token_char((unsigned char) *q)) {
                    elem_malformed = true;
                    break;
                }
            }
            if (elem_malformed) break;
            if (*val_start == '"') {
                const char *q = val_start + 1;
                while (q < val_end && *q != '"') {
                    unsigned char ch = (unsigned char) *q;
                    if ((ch < 0x20 && ch != '\t') || ch == 0x7f) {
                        elem_malformed = true;
                        break;
                    }
                    if (*q == '\\') {
                        if (q + 1 >= val_end) {
                            elem_malformed = true;
                            break;
                        }
                        unsigned char esc = (unsigned char) q[1];
                        if ((esc < 0x20 && esc != '\t') || esc == 0x7f) {
                            elem_malformed = true;
                            break;
                        }
                        q += 2;
                    } else {
                        q++;
                    }
                }
                if (elem_malformed || q >= val_end || *q != '"'
                    || q + 1 != val_end) {
                    elem_malformed = true;
                    break;
                }
            } else {
                for (const char *q = val_start; q < val_end; q++) {
                    if (!magnus_http_token_char((unsigned char) *q)) {
                        elem_malformed = true;
                        break;
                    }
                }
                if (elem_malformed) break;
            }

            if ((size_t) (name_end - name_start) == 3
                && strncasecmp(name_start, "for", 3) == 0) {
                if (for_seen) {
                    /* Ambiguous duplicate "for=" in one element fails closed. */
                    elem_malformed = true;
                    break;
                }
                for_seen = true;
                for_val = val_start;
                for_len = (size_t) (val_end - val_start);
            }
        }

        if (elem_malformed || !for_seen) {
            /* Stop walking left at any malformed Forwarded element or one
             * missing "for=" so attacker-supplied left-hand elements cannot
             * spoof client_address. */
            break;
        }

        magnus_client_ip_t parsed_ip = {0};
        if (!magnus_parse_ip_token(for_val, for_len, &parsed_ip)) {
            /* Stop walking left at any Forwarded element whose `for=`
             * does not parse into an address at all (obfuscated
             * "_hidden", "unknown", a zone-indexed IPv6 literal, or an
             * invalid port/quotes) so attacker-supplied left-hand
             * elements cannot spoof client_address. Since cycle0631 a
             * well-formed IPv6 `for="[2001:db8::1]"` parses, so it is
             * judged against `trusted` like any other hop instead of
             * ending the walk here. */
            break;
        }
        if (!magnus_realip_is_trusted_client(trusted, count, parsed_ip)) {
            *out_real_ip = parsed_ip;
            return true;
        }
        candidate = parsed_ip;
        found_candidate = true;
    }

    if (found_candidate) {
        *out_real_ip = candidate;
        return true;
    }
    return false;
}

bool
magnus_realip_resolve_headers(const magnus_http_request_t *request,
                              const magnus_cidr_t *trusted, size_t count,
                              magnus_client_ip_t *out_real_ip)
{
    /* Cycle1031 H-2: both chains are read from the request's own combined
     * buffers (magnus_http_collect_field()), never from
     * magnus_http_header_find(). That lookup answered with the *first*
     * occurrence's first 191 bytes, which got this exactly backwards for
     * a hop chain: the trustworthy end of X-Forwarded-For is its
     * right-hand side (each proxy appends), so truncating from the right
     * and ignoring later occurrences left the client-controlled left-hand
     * end as the only thing the right-to-left walk below could ever
     * reach. A second `X-Forwarded-For:` field -- which any client may
     * simply send, and which every proxy and framework downstream
     * combines with the first -- was invisible outright. */
    if (request->forwarded_invalid)
        return false;

    /* Cycle0231: `Forwarded` is not merely *preferred* over
     * X-Forwarded-For -- its mere presence takes X-Forwarded-For out of
     * client identification entirely, whether or not it parses and
     * whether or not it yields a hop. `forwarded_seen` (not the combined
     * buffer's emptiness) is the test, so a `Forwarded:` field whose
     * value is empty or OWS-only counts as present too.
     *
     * The fallback this replaces was the last way a client could still
     * get its own bytes adopted as `client_address` on a path that
     * speaks RFC 7239. A trusted L7 proxy that adds `Forwarded` but
     * leaves the client's own `X-Forwarded-For` in place is a real and
     * common configuration, and `Forwarded` fails to yield an IPv4 hop
     * for entirely ordinary reasons -- the commonest being an IPv6
     * client, whose `for="[2001:db8::1]"` this IPv4-only engine cannot
     * adopt (see the IPv6-hop note on magnus_realip_resolve_headers()).
     * The old contract answered that by reading X-Forwarded-For, which
     * in that configuration is whatever the client wrote: an IPv6
     * client could name any IPv4 address it liked as itself and be
     * believed, reaching `source_cidr` conditions, another tenant's
     * rate-limit bucket and the access log. Falling back was reaching
     * for a *less* trustworthy source precisely when the trustworthy
     * one came up empty, which is backwards.
     *
     * Failing closed here costs the case it is named for: a deployment
     * whose proxy emits `Forwarded` without any `for=` (`proto=`/`host=`
     * only, a shape nginx's own examples produce) and relies on a
     * separate X-Forwarded-For for the client now resolves nothing and
     * attributes the request to the proxy itself. That is a deliberate
     * behaviour change, not an oversight -- the operator's fix is to put
     * the client in the `Forwarded` field (`for=`) or to stop emitting
     * `Forwarded` at all, either of which states one authority rather
     * than two. An engine cannot tell that proxy's X-Forwarded-For from
     * a client's, so it cannot keep both the fallback and the
     * guarantee. */
    if (request->forwarded_seen)
        return request->forwarded[0] != '\0'
               && magnus_realip_resolve_forwarded(request->forwarded, trusted,
                                                  count, out_real_ip);

    if (request->x_forwarded_for[0] != '\0'
        && magnus_realip_resolve_xff(request->x_forwarded_for, trusted, count,
                                     out_real_ip))
        return true;

    return false;
}

/* cycle0431: see magnus_realip_resolve_headers_observed() in
 * src/magnus_realip.h for exactly which requests land here and why the
 * counter lives in this translation unit. Plain `uint64_t`, not atomic:
 * every increment happens on the single event-loop thread that owns the
 * request, the same way magnus_requests_total and
 * magnus_rate_limited_total in src/magnus.c already work. */
static uint64_t magnus_realip_forwarded_unresolved;

uint64_t
magnus_realip_forwarded_unresolved_total(void)
{
    return magnus_realip_forwarded_unresolved;
}

bool
magnus_realip_resolve_headers_observed(const magnus_http_request_t *request,
                                       const magnus_cidr_t *trusted,
                                       size_t count,
                                       magnus_client_ip_t *out_real_ip,
                                       bool *forwarded_unresolved)
{
    bool resolved = magnus_realip_resolve_headers(request, trusted, count,
                                                  out_real_ip);
    /* `request->forwarded_seen` is deliberately the same presence test
     * the resolver itself decides on, so the counter can never disagree
     * with the suppression it is reporting on: whatever shape of
     * `Forwarded` field made the resolver ignore X-Forwarded-For is the
     * shape this counts. The `!*forwarded_unresolved` guard is the
     * re-entry latch, not an optimisation -- HTTP/2 resolves the same
     * stream more than once by design. */
    if (forwarded_unresolved != NULL && !resolved && request != NULL
        && request->forwarded_seen && !*forwarded_unresolved) {
        *forwarded_unresolved = true;
        magnus_realip_forwarded_unresolved++;
    }
    return resolved;
}

/* Splits one strictly single-SP-delimited field out of a PROXY v1 body
 * (no leading SP, no double SP, no trailing SP or extra fields on `last`).
 * `end` is the body's explicit end (the zero-filled line buffer's
 * body_len offset in the caller): the scan is bounded by it in every
 * condition, so no element is read on the strength of a terminator a
 * checker cannot see from inside this helper (uninitialized-value
 * finding). The caller keeps line[body_len] == '\0', which is what
 * the token strings returned here terminate at. */
static char *
magnus_proxy_v1_field(char **cursor, const char *end, bool last)
{
    char *start = NULL;
    char *scan = NULL;
    if (cursor == NULL || *cursor == NULL || end == NULL) return NULL;
    start = *cursor;
    scan = start;
    if (scan >= end || *scan == '\0' || *scan == ' ') return NULL;
    while (scan < end && *scan != '\0' && *scan != ' ') scan++;
    if (last) {
        if (scan != end) return NULL;
        *cursor = scan;
        return start;
    }
    if (scan >= end || *scan != ' ') return NULL;
    *scan = '\0';
    *cursor = scan + 1;
    return start;
}

/* HAProxy PROXY protocol v1 section 2.1 port rule: decimal 1..65535 with no
 * sign and no leading zeros. */
static bool
magnus_proxy_v1_port(const char *token)
{
    unsigned long port = 0;
    size_t len = 0;
    if (token == NULL) return false;
    len = strlen(token);
    if (len == 0 || len > 5 || token[0] == '0') return false;
    for (size_t i = 0; i < len; i++) {
        if (token[i] < '0' || token[i] > '9') return false;
        port = port * 10 + (unsigned long) (token[i] - '0');
    }
    return port >= 1 && port <= 65535;
}

/* Standard Castagnoli CRC-32C (RFC 3720 / HAProxy PROXY protocol v2 section
 * 2.2.1): reflected polynomial 0x82F63B78, initial ~0, final XOR ~0. Check
 * value for ASCII "123456789" is 0xE3069283. */
static uint32_t
magnus_crc32c_update(uint32_t crc, const unsigned char *data, size_t len)
{
    if (len > 0 && data == NULL) return crc;
    for (size_t i = 0; i < len; i++) {
        /* Byte taken by memcpy into a zero-initialized local, the
         * same shape as every other peer-buffer read in this file:
         * `data` is a receive buffer of which only `len` bytes were
         * received, and no element of it is compared or consumed by
         * direct indexing (uninitialized-value finding). */
        unsigned char byte = 0;
        memcpy(&byte, data + i, 1);
        crc ^= byte;
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
        }
    }
    return crc;
}

/* Validates a HAProxy PROXY protocol v2 TLV block (section 2.2).
 * Each TLV is 1-byte type + 2-byte big-endian length + `length` value bytes.
 * Enforces exact consumption (no trailing 1..2 truncated header bytes and no
 * length overflowing the block), validates known fixed/structured TLVs
 * (at most one PP2_TYPE_CRC32C of exact length 4 whose value offset is
 * reported back for full-header CRC-32C verification, PP2_TYPE_UNIQUE_ID
 * <= 128 bytes, and PP2_TYPE_SSL >= 5 bytes for client+verify followed by
 * one non-recursive level of well-formed sub-TLVs), and skips unknown TLV
 * types per spec. */
static bool
magnus_proxy_v2_validate_tlvs(const unsigned char *tlvs, size_t len,
                              bool is_ssl_subtlv, bool *has_crc32c,
                              size_t *crc32c_val_offset)
{
    size_t offset = 0;

    if (len > 0 && tlvs == NULL) return false;
    while (offset < len) {
        uint8_t type = 0;
        uint16_t tlv_len = 0;
        /* TLV header taken by memcpy into a zero-initialized local
         * rather than by indexing the peer buffer directly, as in
         * magnus_crc32c_update() above. */
        unsigned char header[3] = {0, 0, 0};

        if (len - offset < 3) return false;
        memcpy(header, tlvs + offset, 3);
        type = header[0];
        tlv_len = (uint16_t) (((uint16_t) header[1] << 8)
                              | (uint16_t) header[2]);
        offset += 3;
        if (tlv_len > len - offset) return false;

        if (is_ssl_subtlv) {
            /* Nested PP2_TYPE_SSL (0x20) and top-level-only PP2_TYPE_CRC32C
             * (0x03) inside SSL sub-TLVs are invalid per HAProxy v2 spec 2.2:
             * a header checksum cannot live inside an SSL sub-TLV and must
             * never be silently skipped. */
            if (type == 0x20 || type == 0x03) return false;
        } else {
            if (type == 0x03) {
                /* PP2_TYPE_CRC32C: single 32-bit checksum (4 bytes). */
                if (tlv_len != 4) return false;
                if (has_crc32c != NULL) {
                    if (*has_crc32c) return false;
                    *has_crc32c = true;
                    if (crc32c_val_offset != NULL)
                        *crc32c_val_offset = offset;
                }
            } else if (type == 0x05) {
                /* PP2_TYPE_UNIQUE_ID: maximum 128 bytes per spec 2.2. */
                if (tlv_len > 128) return false;
            } else if (type == 0x20) {
                /* PP2_TYPE_SSL: 1-byte client bitmask + 4-byte verify +
                 * zero or more nested sub-TLVs. */
                if (tlv_len < 5) return false;
                if (!magnus_proxy_v2_validate_tlvs(tlvs + offset + 5,
                                                   (size_t) tlv_len - 5, true,
                                                   NULL, NULL))
                    return false;
            }
        }
        offset += tlv_len;
    }
    return true;
}

magnus_proxy_proto_result_t
magnus_proxy_proto_parse_peer(const char *buffer, size_t length,
                              size_t *out_consumed, bool *out_declared,
                              magnus_client_ip_t *out_peer)
{
    if (buffer == NULL || out_consumed == NULL || out_declared == NULL
        || out_peer == NULL)
        return MAGNUS_PROXY_PROTO_ERROR;
    *out_declared = false;
    *out_consumed = 0;
    /* *out_peer is defined on every exit, not only the declared
     * ones: a caller reading it after NOT_PROXY / INCOMPLETE /
     * ERROR / UNKNOWN / LOCAL sees the zero identity, never
     * whatever its own storage happened to hold (uninitialized-
     * value finding, one step past the old CRLF-scan site). The
     * declared paths below overwrite it whole. */
    memset(out_peer, 0, sizeof(*out_peer));
    if (length == 0) return MAGNUS_PROXY_PROTO_INCOMPLETE;

    bool could_be_v1 = (length < 6)
        ? (memcmp(buffer, MAGNUS_PROXY_V1_SIG, length) == 0)
        : (memcmp(buffer, MAGNUS_PROXY_V1_SIG, 6) == 0);

    bool could_be_v2 = (length < 12)
        ? (memcmp(buffer, MAGNUS_PROXY_V2_SIG, length) == 0)
        : (memcmp(buffer, MAGNUS_PROXY_V2_SIG, 12) == 0);

    if (!could_be_v1 && !could_be_v2) {
        return MAGNUS_PROXY_PROTO_NOT_PROXY;
    }

    if (could_be_v1) {
        if (length < 6) return MAGNUS_PROXY_PROTO_INCOMPLETE;

        /* Max PROXY v1 line length is 107 bytes including \r\n */
        size_t scan_limit = length < 107 ? length : 107;
        const char *crlf = NULL;
        /* memchr() scan instead of direct buffer[i] comparison: the
         * bytes are peer-supplied and only `length` of them were
         * received, so no element past the received prefix is ever
         * compared (uninitialized-value finding at the old test).
         * A CR not followed by LF resumes the scan after it. */
        if (scan_limit >= 2) {
            const char *scan = buffer;
            size_t remaining = scan_limit - 1;
            while (remaining > 0) {
                const char *cr = memchr(scan, '\r', remaining);
                if (cr == NULL) break;
                if (cr[1] == '\n') {
                    crlf = cr;
                    break;
                }
                remaining -= (size_t) (cr - scan) + 1;
                scan = cr + 1;
            }
        }

        if (crlf == NULL) {
            if (length >= 107) return MAGNUS_PROXY_PROTO_ERROR;
            return MAGNUS_PROXY_PROTO_INCOMPLETE;
        }

        size_t body_len = (size_t) (crlf - buffer);
        size_t line_len = body_len + 2;
        /* Zero-filled: every byte the field splitter and the
         * UNKNOWN comparison can look at is initialized, not only
         * the body_len bytes memcpy()ed below (Sparrow 27300:
         * uninitialized value compared at the field/UNKNOWN tests). */
        char line[108] = {0};
        /* Copy first, then screen the copy: the embedded-NUL /
         * bare-CR/LF rejection reads the zero-initialized line[]
         * rather than indexing the peer buffer directly, which is
         * the same uninitialized-value shape the memchr() CRLF scan
         * above removed -- left in this loop it would simply be
         * flagged at the next point of the same flow. Parse
         * strictly on single SP separators (no double/trailing SP,
         * no leading-zero ports, validated TCP6). body_len <= 105
         * (scan_limit <= 107, CRLF takes two), so the copy and
         * line[body_len] stay inside line[108]. */
        memcpy(line, buffer, body_len);
        line[body_len] = '\0';
        for (size_t i = 0; i < body_len; i++) {
            if (line[i] == '\0' || line[i] == '\r' || line[i] == '\n')
                return MAGNUS_PROXY_PROTO_ERROR;
        }

        /* Right after the verified "PROXY ": could_be_v1 proved the
         * first six bytes, so body_len >= 6 and cursor <= line +
         * body_len. Every comparison below carries its remaining-
         * length proof in the same condition instead of relying on
         * strncmp() stopping at a terminator. */
        if (body_len < 6) return MAGNUS_PROXY_PROTO_ERROR;
        char *cursor = line + 6;
        size_t remaining = body_len - 6;
        if (remaining >= 7 && memcmp(cursor, "UNKNOWN", 7) == 0
            && (remaining == 7 || cursor[7] == ' ')) {
            /* HAProxy v1 spec 2.1: UNKNOWN may carry optional opaque text
             * after a single SP up to CRLF (already screened for NUL/CR/LF). */
            *out_consumed = line_len;
            return MAGNUS_PROXY_PROTO_OK;
        }

        bool is_tcp4 = remaining >= 5
            && memcmp(cursor, "TCP4 ", 5) == 0;
        bool is_tcp6 = !is_tcp4 && remaining >= 5
            && memcmp(cursor, "TCP6 ", 5) == 0;
        if (!is_tcp4 && !is_tcp6) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }
        cursor += 5;

        char *token_src = magnus_proxy_v1_field(&cursor, line + body_len,
                                                false);
        char *token_dst = token_src != NULL
            ? magnus_proxy_v1_field(&cursor, line + body_len, false)
            : NULL;
        char *token_sport = token_dst != NULL
            ? magnus_proxy_v1_field(&cursor, line + body_len, false)
            : NULL;
        char *token_dport = token_sport != NULL
            ? magnus_proxy_v1_field(&cursor, line + body_len, true)
            : NULL;
        if (token_dport == NULL) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }
        if (!magnus_proxy_v1_port(token_sport)
            || !magnus_proxy_v1_port(token_dport)) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }

        if (is_tcp4) {
            struct in_addr src_addr = {0};
            struct in_addr dst_addr = {0};
            if (inet_pton(AF_INET, token_src, &src_addr) != 1
                || inet_pton(AF_INET, token_dst, &dst_addr) != 1) {
                return MAGNUS_PROXY_PROTO_ERROR;
            }
            *out_consumed = line_len;
            *out_declared = true;
            *out_peer = magnus_client_ip_from_v4(src_addr);
            return MAGNUS_PROXY_PROTO_OK;
        } else {
            struct in6_addr src_addr6 = {0};
            struct in6_addr dst_addr6 = {0};
            /* inet_pton(AF_INET6) accepts neither a zone index
             * ("fe80::1%eth0") nor brackets, both of which HAProxy's own
             * v1 grammar forbids too, so a scoped or bracketed address
             * here is a malformed preamble from a supposedly trusted
             * balancer and fails the whole connection rather than
             * silently degrading to the balancer's own address. */
            if (inet_pton(AF_INET6, token_src, &src_addr6) != 1
                || inet_pton(AF_INET6, token_dst, &dst_addr6) != 1) {
                return MAGNUS_PROXY_PROTO_ERROR;
            }
            *out_consumed = line_len;
            *out_declared = true;
            *out_peer = magnus_client_ip_from_v6(&src_addr6);
            return MAGNUS_PROXY_PROTO_OK;
        }
    }

    if (could_be_v2) {
        if (length < 16) return MAGNUS_PROXY_PROTO_INCOMPLETE;

        /* Fixed header taken by memcpy into a zero-initialized
         * local, not by indexing the peer buffer: length >= 16
         * above is the received-bytes proof, and header[] is what
         * the comparisons read (uninitialized-value finding, same
         * flow as the v1 scan). */
        unsigned char header[16] = {0};
        memcpy(header, buffer, 16);
        uint8_t ver_cmd = header[12];
        uint8_t fam_proto = header[13];
        uint16_t addr_len = (uint16_t) (((uint16_t) header[14] << 8)
                                        | (uint16_t) header[15]);

        if ((ver_cmd & 0xF0) != 0x20) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }
        if (addr_len > 1024) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }

        size_t total_len = 16 + addr_len;
        if (length < total_len) {
            return MAGNUS_PROXY_PROTO_INCOMPLETE;
        }

        uint8_t cmd = ver_cmd & 0x0F;
        if (cmd != 0x00 && cmd != 0x01) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }

        /* Enforce HAProxy v2 spec 2.1/2.2 family + transport nibbles,
         * per-family minimum address-block length, and exact TLV framing
         * across the remaining bytes (addr_len - base_addr_len) for both
         * PROXY (0x01) and LOCAL (0x00). */
        {
            uint8_t fam = fam_proto & 0xF0;
            uint8_t proto = fam_proto & 0x0F;
            size_t base_addr_len = 0;

            if (fam == 0x00) {
                if (proto != 0x00) return MAGNUS_PROXY_PROTO_ERROR;
                base_addr_len = 0;
            } else {
                if (proto != 0x01 && proto != 0x02)
                    return MAGNUS_PROXY_PROTO_ERROR;
                if (fam == 0x10) {
                    /* AF_INET: 4+4+2+2 = 12 bytes */
                    base_addr_len = 12;
                } else if (fam == 0x20) {
                    /* AF_INET6: 16+16+2+2 = 36 bytes */
                    base_addr_len = 36;
                } else if (fam == 0x30) {
                    /* AF_UNIX: 108+108 = 216 bytes */
                    base_addr_len = 216;
                } else {
                    return MAGNUS_PROXY_PROTO_ERROR;
                }
            }

            if (addr_len < base_addr_len) return MAGNUS_PROXY_PROTO_ERROR;
            {
                bool has_crc32c = false;
                size_t crc32c_val_offset = 0;
                if (!magnus_proxy_v2_validate_tlvs(
                        (const unsigned char *) buffer + 16 + base_addr_len,
                        (size_t) addr_len - base_addr_len, false,
                        &has_crc32c, &crc32c_val_offset))
                    return MAGNUS_PROXY_PROTO_ERROR;

                /* HAProxy PROXY protocol v2 section 2.2.1: when PP2_TYPE_CRC32C
                 * is present, compute Castagnoli CRC-32C over the entire header
                 * [0 .. total_len) with the 4-byte checksum value zeroed, and
                 * compare against the 32-bit big-endian value in the TLV. */
                if (has_crc32c) {
                    size_t crc_abs = 16 + base_addr_len + crc32c_val_offset;
                    const unsigned char *raw = (const unsigned char *) buffer;
                    static const unsigned char zeros[4] = { 0, 0, 0, 0 };
                    /* Stored checksum taken by memcpy into a
                     * zero-initialized local, as with the fixed
                     * header above; crc_abs + 4 <= total_len <=
                     * length is the TLV validation's proof. */
                    unsigned char stored[4] = {0, 0, 0, 0};
                    memcpy(stored, raw + crc_abs, 4);
                    uint32_t expected = ((uint32_t) stored[0] << 24)
                        | ((uint32_t) stored[1] << 16)
                        | ((uint32_t) stored[2] << 8)
                        | (uint32_t) stored[3];
                    uint32_t computed = 0xFFFFFFFFu;
                    computed = magnus_crc32c_update(computed, raw, crc_abs);
                    computed = magnus_crc32c_update(computed, zeros, 4);
                    computed = magnus_crc32c_update(computed,
                                                    raw + crc_abs + 4,
                                                    total_len - (crc_abs + 4));
                    computed ^= 0xFFFFFFFFu;
                    if (computed != expected)
                        return MAGNUS_PROXY_PROTO_ERROR;
                }
            }

            if (cmd == 0x01 && fam == 0x10) {
                /* Zero-initialized at declaration like the v1
                 * branch's addresses, not left for the memcpy to
                 * define (uninitialized-value finding). */
                struct in_addr src_addr = {0};
                memcpy(&src_addr, buffer + 16, 4);
                *out_declared = true;
                *out_peer = magnus_client_ip_from_v4(src_addr);
            } else if (cmd == 0x01 && fam == 0x20) {
                /* AF_INET6 PROXY: the 16 source bytes are the client,
                 * reported as an IPv6 identity (or unmapped back to IPv4
                 * for ::ffff:a.b.c.d). LOCAL (0x00), AF_UNSPEC (0x00
                 * family) and AF_UNIX (0x30) deliberately declare no IP
                 * source at all and leave *out_declared false. */
                struct in6_addr src_addr6 = {0};
                memcpy(&src_addr6, buffer + 16, 16);
                *out_declared = true;
                *out_peer = magnus_client_ip_from_v6(&src_addr6);
            }
            *out_consumed = total_len;
            return MAGNUS_PROXY_PROTO_OK;
        }
    }

    return MAGNUS_PROXY_PROTO_NOT_PROXY;
}

magnus_proxy_proto_result_t
magnus_proxy_proto_parse(const char *buffer, size_t length,
                         size_t *out_consumed, struct in_addr *out_src_ip)
{
    /* The IPv4 projection of magnus_proxy_proto_parse_peer() above, kept
     * as the narrow entry point for callers (and unit tests) that only
     * ever deal in IPv4: *out_src_ip is written exactly when the
     * preamble declared an IPv4 source, and preserved -- never
     * overwritten with a projection of something it cannot represent --
     * for an IPv6 source just as it already was for LOCAL/UNKNOWN. */
    bool declared = false;
    magnus_client_ip_t peer = {0};
    magnus_proxy_proto_result_t result
        = magnus_proxy_proto_parse_peer(buffer, length, out_consumed,
                                        &declared, &peer);
    if (result == MAGNUS_PROXY_PROTO_OK && declared && !peer.is_ipv6
        && out_src_ip != NULL)
        *out_src_ip = peer.v4;
    return result;
}

size_t
magnus_proxy_proto_build(magnus_proxy_protocol_mode_t mode,
                         struct in_addr src_addr, uint16_t src_port,
                         struct in_addr dst_addr, uint16_t dst_port,
                         unsigned char *out, size_t out_capacity)
{
    /* Emission stays IPv4-only on purpose (cycle2231 IPv6 audit): its one
     * caller is the L4 stream proxy (magnus_stream_connect(),
     * src/magnus.c), whose listener is an AF_INET socket and which reads
     * no inbound PROXY preamble of its own, so its peer is always a
     * direct IPv4 TCP peer. There is no code path by which an IPv6
     * client reaches this function, and a TCP6/AF_INET6 emitter would be
     * unreachable code; the HTTP listeners, which *can* carry an IPv6
     * client (from an inbound preamble, or -- since cycle0831 --
     * directly, on an IPv6 `listen_address` listener), do not emit
     * PROXY protocol. */
    if (out == NULL || out_capacity == 0) return 0;
    if (mode == MAGNUS_PROXY_PROTOCOL_V1) {
        /* "PROXY TCP4 " (11) + up to 15 + " " + up to 15 + " " + up to 5
         * + " " + up to 5 + "\r\n" (2) = 56 bytes worst case, well under
         * MAGNUS_PROXY_PROTO_BUILD_MAX. Ports are printed as plain host-
         * order decimal, exactly what "%u" already expects. */
        char src_text[INET_ADDRSTRLEN] = {0};
        char dst_text[INET_ADDRSTRLEN] = {0};
        int length = 0;
        if (inet_ntop(AF_INET, &src_addr, src_text, sizeof(src_text)) == NULL
            || inet_ntop(AF_INET, &dst_addr, dst_text, sizeof(dst_text)) == NULL)
            return 0;
        length = snprintf((char *) out, out_capacity,
                          "PROXY TCP4 %s %s %u %u\r\n",
                          src_text, dst_text, (unsigned) src_port,
                          (unsigned) dst_port);
        if (length <= 0 || (size_t) length >= out_capacity) return 0;
        return (size_t) length;
    }
    if (mode == MAGNUS_PROXY_PROTOCOL_V2) {
        /* Fixed 28-byte layout for TCP-over-IPv4 (RFC-less, but this is
         * the widely-implemented HAProxy PROXY protocol v2 spec): the
         * same 12-byte signature magnus_proxy_proto_parse() above
         * already recognizes on the receiving side, then version+command
         * (0x21 = v2, PROXY), address-family+transport (0x11 = AF_INET,
         * STREAM), a 2-byte big-endian address-block length (12), and
         * the address block itself (src addr, dst addr, src port, dst
         * port -- ports in network byte order on the wire, per spec,
         * hence the explicit htons() here even though this function's
         * own parameters are host order). */
        uint16_t src_port_be = htons(src_port);
        uint16_t dst_port_be = htons(dst_port);
        if (out_capacity < 28) return 0;
        memcpy(out, MAGNUS_PROXY_V2_SIG, 12);
        out[12] = 0x21;
        out[13] = 0x11;
        out[14] = 0x00;
        out[15] = 12;
        memcpy(out + 16, &src_addr, 4);
        memcpy(out + 20, &dst_addr, 4);
        memcpy(out + 24, &src_port_be, 2);
        memcpy(out + 26, &dst_port_be, 2);
        return 28;
    }
    return 0;
}
