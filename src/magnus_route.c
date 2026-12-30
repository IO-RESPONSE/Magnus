#include "magnus_route.h"

#include "magnus_strcopy.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static bool
magnus_route_equal_ci(const char *value, size_t value_length, const char *expected)
{
    if (expected == NULL || (value == NULL && value_length > 0))
        return false;
    return value_length == strlen(expected)
        && strncasecmp(value, expected, value_length) == 0;
}

/* Finds `name=value` within a `;`-separated header value (a Cookie header's
 * value, or a `?`-delimited query string with `&`-separated pairs -- same
 * shape either way once the leading `?` and any fragment/param-separator
 * quirks are normalized by the caller) and copies `value` into `out`.
 * Returns false if `name` is absent or its value does not fit `out`.
 *
 * `trim_ows` strips SP/HTAB from both ends of the name and of the value.
 *
 * cycle1031 RT-109, the cookie half of the trailing-OWS sibling sweep.
 * RFC 6265 4.2.1 writes the cookie-string as `cookie-pair *( ";" SP
 * cookie-pair )` and every real client and server parser tolerates OWS
 * around the `;`, so `role=admin ; x=1` and `role=admin; x=1` are the
 * same cookie jar to the application behind the gateway -- but this
 * function used to compare the raw bytes, so
 *
 *   route = cookie:role=admin; action=deny
 *     `Cookie: role=admin; x=1`   -> 403   (the rule fires)
 *     `Cookie: role=admin ; x=1`  -> 200   (one SP walks past it)
 *     `Cookie: role=admin<TAB>; x=1` -> 200
 *
 * (measured on 2.55.0). Trimming the field's own tail in
 * magnus_http_parse() cannot reach this: the OWS is in the *middle* of
 * the combined cookie value, and on HTTP/2 and HTTP/3 -- where padding a
 * field's edges is malformed but padding inside the value is perfectly
 * legal -- it is the only reachable spelling of the bypass. So the trim
 * belongs here, where it covers all three protocols at once.
 *
 * It also makes this function agree with magnus_http_extract_cookie()
 * (src/magnus_http.c), which has always trimmed the SP/HTAB around a
 * cookie value it extracts; the affinity cookie and a `cookie:`
 * condition can no longer read the same jar differently.
 *
 * Query strings deliberately do NOT trim (`trim_ows == false`): a space
 * in a query value is application-defined data, not RFC-sanctioned
 * syntactic padding, and folding `role=admin%20` and `role=admin` into
 * one would make an `action=allow` condition match a value the
 * application reads as different -- the bypass in the other direction. */
static bool
magnus_route_find_pair(const char *text, size_t text_length, char separator,
                       const char *name, char *out, size_t out_capacity,
                       bool trim_ows)
{
    size_t name_length = 0;
    const char *cursor = text;
    const char *end = NULL;
    if (text == NULL || name == NULL || out == NULL || out_capacity == 0)
        return false;
    if (text_length > (size_t) (INTPTR_MAX)) return false;
    name_length = strlen(name);
    end = text + text_length;

    while (cursor < end) {
        const char *pair_end = memchr(cursor, separator, (size_t) (end - cursor));
        const char *stop = pair_end != NULL ? pair_end : end;
        const char *scan = cursor;
        const char *eq = NULL;
        while (scan < stop
               && (*scan == ' ' || (trim_ows && *scan == '\t')))
            scan++;
        eq = memchr(scan, '=', (size_t) (stop - scan));
        if (eq != NULL) {
            const char *name_end = eq;
            const char *value_end = stop;
            if (trim_ows) {
                while (name_end > scan
                       && (name_end[-1] == ' ' || name_end[-1] == '\t'))
                    name_end--;
                while (value_end > eq + 1
                       && (value_end[-1] == ' ' || value_end[-1] == '\t'))
                    value_end--;
            }
            if ((size_t) (name_end - scan) == name_length
                && strncmp(scan, name, name_length) == 0) {
                const char *value = eq + 1;
                size_t value_length = 0;
                if (trim_ows)
                    while (value < value_end
                           && (*value == ' ' || *value == '\t'))
                        value++;
                value_length = (size_t) (value_end - value);
                if (value_length >= out_capacity) return false;
                memcpy(out, value, value_length);
                out[value_length] = '\0';
                return true;
            }
        }
        cursor = pair_end != NULL ? pair_end + 1 : end;
    }
    return false;
}

/* See magnus_route.h for why the accepted set is this narrow. Written
 * against explicit byte classes rather than isalnum()/isalpha() so the
 * answer cannot change with the process locale -- a route name is config
 * syntax, not text. */
bool
magnus_route_name_valid(const char *name)
{
    size_t index = 0;

    if (name == NULL || name[0] == '\0') return false;
    for (index = 0; name[index] != '\0'; index++) {
        unsigned char ch = (unsigned char) name[index];
        bool alphanumeric = (ch >= '0' && ch <= '9')
            || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
        if (index == 0) {
            if (!alphanumeric) return false;
            continue;
        }
        if (index >= MAGNUS_ROUTE_NAME_MAX - 1) return false;
        if (!alphanumeric && ch != '_' && ch != '-' && ch != '.')
            return false;
    }
    return true;
}

bool
magnus_route_parse_cidr(const char *text, magnus_cidr_t *out)
{
    char address[64] = {0};
    const char *slash = NULL;
    unsigned long prefix = 0;
    char *end = NULL;
    size_t address_length = 0;
    struct in6_addr parsed6 = {0};
    bool wrote_ipv6 = false;

    if (text == NULL || out == NULL) return false;
    memset(out, 0, sizeof(*out));
    slash = strchr(text, '/');
    if (slash == NULL) return false;
    address_length = (size_t) (slash - text);
    if (address_length == 0 || address_length >= sizeof(address)) return false;
    memcpy(address, text, address_length);
    address[address_length] = '\0';

    /* Which family the operator *wrote* is decided before either
     * inet_pton() runs, by the one character that appears in every IPv6
     * spelling and no IPv4 one. Deciding it this way (rather than
     * "try AF_INET, then AF_INET6") is what makes a mistyped IPv6
     * prefix a rejected IPv6 prefix instead of something that quietly
     * falls through to a second, differently-shaped parse. */
    wrote_ipv6 = strchr(address, ':') != NULL;

    /* The prefix grammar is shared and strict: a bare canonical decimal
     * integer (no sign, no whitespace, no 0x, no leading zero on multi-digit
     * lengths such as /00 or /032, nothing trailing). Only the upper bound
     * depends on the family. */
    if (slash[1] < '0' || slash[1] > '9') return false;
    if (slash[1] == '0' && slash[2] != '\0') return false;
    errno = 0;
    prefix = strtoul(slash + 1, &end, 10);
    if (errno != 0 || end == slash + 1 || *end != '\0') return false;

    if (!wrote_ipv6) {
        if (prefix > 32) return false;
        if (inet_pton(AF_INET, address, &out->network) != 1) return false;
        out->prefix_length = (unsigned) prefix;
        return true;
    }

    if (prefix > 128) return false;
    /* A zone index names a local interface, not a range a remote client
     * can be judged against; reject it here explicitly rather than
     * leaning on inet_pton() happening to refuse it. */
    if (strchr(address, '%') != NULL) return false;
    if (inet_pton(AF_INET6, address, &parsed6) != 1) return false;
    if (magnus_client_ip_v6_is_v4_mapped(&parsed6)) {
        /* ::ffff:a.b.c.d/N is the IPv4 range a.b.c.d/(N-96): the same
         * normalization magnus_client_ip_from_v6() applies to a mapped
         * *client*, so the two sides of the comparison agree. A prefix
         * shorter than /96 does not describe a range inside the mapped
         * space at all, so there is nothing to normalize it to. */
        if (prefix < 96) return false;
        memcpy(&out->network, parsed6.s6_addr + 12, sizeof(out->network));
        out->prefix_length = (unsigned) prefix - 96;
        return true;
    }
    out->is_ipv6 = true;
    out->network6 = parsed6;
    out->prefix_length = (unsigned) prefix;
    return true;
}

bool
magnus_route_parse(const char *value, magnus_route_t *out, char *error,
                   size_t error_capacity)
{
    /* 1024B matches `trusted_proxies` (`spec[1024]` in magnus_config.c and
     * magnus.c) and fits inside magnus_config_load()'s 1280B line buffer, so
     * a single-line route carrying up to MAGNUS_ROUTE_MAX_CONDITIONS (8)
     * full-length IPv6/mapped `source_cidr=` clauses plus `name=`/`root=`
     * parses identically from config files and CLI `--route`. */
    char buffer[1024] = {0};
    char *saveptr = NULL;
    char *token = NULL;
    bool action_seen = false;
    bool cache_seen = false;

    if (out == NULL || value == NULL) return false;
    memset(out, 0, sizeof(*out));
    if (strlen(value) >= sizeof(buffer)) {
        magnus_strfmt_trunc(error, error_capacity, "route spec too long");
        return false;
    }
    /* RT-154: every former strcpy() in this function sat below a
     * length check against the very destination it copied into (the
     * `>= sizeof(...)` tests that produce the "too long" errors). Those
     * checks stay -- they are what turns an over-long field into a
     * refusal with a message instead of a truncation -- and the copies
     * now carry the destination capacity themselves, so a checker can
     * see the bound without having to follow the check. */
    magnus_strcopy_trunc(buffer, sizeof(buffer), value);

    for (token = strtok_r(buffer, ";", &saveptr); token != NULL;
         token = strtok_r(NULL, ";", &saveptr)) {
        char *cursor = token;
        char *equals = NULL;
        char *colon = NULL;
        while (*cursor == ' ') cursor++;
        equals = strchr(cursor, '=');
        if (equals == NULL) {
            magnus_strfmt_trunc(error, error_capacity,
                                "expected 'key=value' or 'key:name=value', got '%s'",
                                cursor);
            return false;
        }
        colon = memchr(cursor, ':', (size_t) (equals - cursor));

        if (colon == NULL && strncmp(cursor, "action", (size_t) (equals - cursor)) == 0
            && (size_t) (equals - cursor) == 6) {
            char *action_value = equals + 1;
            if (action_seen) {
                magnus_strfmt_trunc(error, error_capacity,
                                    "duplicate 'action'");
                return false;
            }
            if (strcmp(action_value, "proxy") == 0)
                out->action = MAGNUS_ROUTE_ACTION_PROXY;
            else if (strcmp(action_value, "deny") == 0)
                out->action = MAGNUS_ROUTE_ACTION_DENY;
            else if (strcmp(action_value, "static") == 0)
                out->action = MAGNUS_ROUTE_ACTION_STATIC;
            else if (strcmp(action_value, "grpc") == 0)
                out->action = MAGNUS_ROUTE_ACTION_GRPC;
            else if (strcmp(action_value, "fastcgi") == 0)
                out->action = MAGNUS_ROUTE_ACTION_FASTCGI;
            else if (strcmp(action_value, "scgi") == 0)
                out->action = MAGNUS_ROUTE_ACTION_SCGI;
            else if (strcmp(action_value, "uwsgi") == 0)
                out->action = MAGNUS_ROUTE_ACTION_UWSGI;
            else {
                magnus_strfmt_trunc(error, error_capacity,
                                    "'action' must be proxy, deny, static, grpc, "
                                    "fastcgi, scgi, or uwsgi, got '%s'", action_value);
                return false;
            }
            action_seen = true;
            continue;
        }

        if (colon == NULL && strncmp(cursor, "cache", (size_t) (equals - cursor)) == 0
            && (size_t) (equals - cursor) == 5) {
            char *cache_value = equals + 1;
            if (cache_seen) {
                magnus_strfmt_trunc(error, error_capacity,
                                    "duplicate 'cache'");
                return false;
            }
            if (strcmp(cache_value, "on") == 0)
                out->cache_enabled = true;
            else if (strcmp(cache_value, "off") == 0)
                out->cache_enabled = false;
            else {
                magnus_strfmt_trunc(error, error_capacity,
                                    "'cache' must be on or off, got '%s'", cache_value);
                return false;
            }
            cache_seen = true;
            continue;
        }

        if (colon == NULL && strncmp(cursor, "root", (size_t) (equals - cursor)) == 0
            && (size_t) (equals - cursor) == 4) {
            char *root_value = equals + 1;
            size_t root_length = strlen(root_value);
            if (out->root_set) {
                magnus_strfmt_trunc(error, error_capacity, "duplicate 'root'");
                return false;
            }
            if (root_length == 0 || root_length >= sizeof(out->root)) {
                magnus_strfmt_trunc(error, error_capacity,
                                    "'root' path too long or empty");
                return false;
            }
            if (root_value[0] != '/') {
                magnus_strfmt_trunc(error, error_capacity,
                                    "'root' must be an absolute path");
                return false;
            }
            for (size_t i = 0; i < root_length; i++) {
                unsigned char ch = (unsigned char) root_value[i];
                if (ch < 0x20 || ch == 0x7f) {
                    magnus_strfmt_trunc(error, error_capacity,
                                        "'root' contains invalid control character");
                    return false;
                }
            }
            magnus_strcopy_trunc(out->root, sizeof(out->root), root_value);
            out->root_set = true;
            continue;
        }

        if (colon == NULL && strncmp(cursor, "name", (size_t) (equals - cursor)) == 0
            && (size_t) (equals - cursor) == 4) {
            char *name_value = equals + 1;
            if (out->name_set) {
                magnus_strfmt_trunc(error, error_capacity, "duplicate 'name'");
                return false;
            }
            /* Rejected, never silently truncated or sanitized: a route
             * whose identifier is not the one the operator wrote is worse
             * than a configuration that refuses to load. */
            if (!magnus_route_name_valid(name_value)) {
                magnus_strfmt_trunc(error, error_capacity,
                                    "'name' must be 1-%d chars of [A-Za-z0-9_.-] "
                                    "starting with a letter or digit, got '%s'",
                                    MAGNUS_ROUTE_NAME_MAX - 1, name_value);
                return false;
            }
            magnus_strcopy_trunc(out->name, sizeof(out->name), name_value);
            out->name_set = true;
            continue;
        }

        if (out->condition_count >= MAGNUS_ROUTE_MAX_CONDITIONS) {
            magnus_strfmt_trunc(error, error_capacity,
                                "too many conditions (max %d)",
                                MAGNUS_ROUTE_MAX_CONDITIONS);
            return false;
        }
        {
            magnus_route_condition_t *condition
                = &out->conditions[out->condition_count];
            char *key_end = colon != NULL ? colon : equals;
            size_t key_length = (size_t) (key_end - cursor);
            if (key_length > (size_t) INT_MAX) return false;
            char *field_value = equals + 1;
            size_t value_length = strlen(field_value);

            if (colon != NULL) {
                char *name = colon + 1;
                size_t name_length = (size_t) (equals - name);
                magnus_route_match_kind_t kind = MAGNUS_ROUTE_MATCH_HOST;
                if (magnus_route_equal_ci(cursor, key_length, "header"))
                    kind = MAGNUS_ROUTE_MATCH_HEADER;
                else if (magnus_route_equal_ci(cursor, key_length, "header_prefix"))
                    kind = MAGNUS_ROUTE_MATCH_HEADER_PREFIX;
                else if (magnus_route_equal_ci(cursor, key_length, "cookie"))
                    kind = MAGNUS_ROUTE_MATCH_COOKIE;
                else if (magnus_route_equal_ci(cursor, key_length, "query"))
                    kind = MAGNUS_ROUTE_MATCH_QUERY;
                else {
                    magnus_strfmt_trunc(error, error_capacity,
                                        "unrecognized condition '%.*s'",
                                        (int) key_length, cursor);
                    return false;
                }
                if (name_length == 0 || name_length >= sizeof(condition->key)
                    || value_length >= sizeof(condition->value)) {
                    magnus_strfmt_trunc(error, error_capacity,
                                        "'%.*s' name or value too long or empty",
                                        (int) key_length, cursor);
                    return false;
                }
                condition->kind = kind;
                memcpy(condition->key, name, name_length);
                condition->key[name_length] = '\0';
                magnus_strcopy_trunc(condition->value,
                                     sizeof(condition->value),
                                     field_value);
            } else if (magnus_route_equal_ci(cursor, key_length, "host")) {
                if (value_length == 0 || value_length >= sizeof(condition->value)) {
                    magnus_strfmt_trunc(error, error_capacity,
                                        "'host' value too long or empty");
                    return false;
                }
                condition->kind = MAGNUS_ROUTE_MATCH_HOST;
                magnus_strcopy_trunc(condition->value,
                                     sizeof(condition->value),
                                     field_value);
            } else if (magnus_route_equal_ci(cursor, key_length, "path_prefix")) {
                if (value_length == 0 || field_value[0] != '/'
                    || value_length >= sizeof(condition->value)) {
                    magnus_strfmt_trunc(error, error_capacity,
                                        "'path_prefix' must start with '/'");
                    return false;
                }
                condition->kind = MAGNUS_ROUTE_MATCH_PATH_PREFIX;
                magnus_strcopy_trunc(condition->value,
                                     sizeof(condition->value),
                                     field_value);
            } else if (magnus_route_equal_ci(cursor, key_length, "method")) {
                if (value_length == 0 || value_length >= sizeof(condition->value)) {
                    magnus_strfmt_trunc(error, error_capacity,
                                        "'method' value too long or empty");
                    return false;
                }
                condition->kind = MAGNUS_ROUTE_MATCH_METHOD;
                magnus_strcopy_trunc(condition->value,
                                     sizeof(condition->value),
                                     field_value);
            } else if (magnus_route_equal_ci(cursor, key_length, "source_cidr")) {
                if (!magnus_route_parse_cidr(field_value, &condition->cidr)) {
                    magnus_strfmt_trunc(error, error_capacity,
                                        "'source_cidr' must be a.b.c.d/0-32 or "
                                        "<ipv6>/0-128, got '%s'",
                                        field_value);
                    return false;
                }
                condition->kind = MAGNUS_ROUTE_MATCH_SOURCE_CIDR;
            } else {
                magnus_strfmt_trunc(error, error_capacity,
                                    "unrecognized condition '%.*s'",
                                    (int) key_length, cursor);
                return false;
            }
            out->condition_count++;
        }
    }

    if (!action_seen) {
        magnus_strfmt_trunc(error, error_capacity,
                            "route is missing 'action'");
        return false;
    }
    if (out->cache_enabled && out->action != MAGNUS_ROUTE_ACTION_PROXY) {
        magnus_strfmt_trunc(error, error_capacity,
                            "'cache=on' requires 'action=proxy'");
        return false;
    }
    if (out->root_set && out->action != MAGNUS_ROUTE_ACTION_STATIC) {
        magnus_strfmt_trunc(error, error_capacity,
                            "'root=' requires 'action=static'");
        return false;
    }
    return true;
}

/* Splits one authority into the length of its host part and its port,
 * with every trailing DNS root dot removed and the port reduced to a
 * number: `admin.internal.:8080`, `admin.internal..:08080` and
 * `admin.internal:8080` all come out as host "admin.internal" + port
 * 8080. *port_out is -1 when the authority names no port at all.
 *
 * Returns false for a port that is not a plain 0..65535 number. On the
 * request side magnus_http_authority_syntax_valid() has already
 * guaranteed that (anything else was answered 400 long before routing);
 * a *pattern* comes straight from the config file and reaches here
 * unvalidated, so a nonsense one simply matches nothing rather than
 * being compared against by some other reading. */
static bool
magnus_route_split_authority(const char *authority, size_t *host_length,
                             long *port_out)
{
    size_t host_end = 0;
    const char *port_text = NULL;

    if (authority == NULL || host_length == NULL || port_out == NULL)
        return false;
    host_end = strlen(authority);
    *host_length = 0;
    *port_out = -1;
    if (host_end > 0 && authority[0] == '[') {
        const char *close_bracket = strchr(authority, ']');
        if (close_bracket == NULL) return false;
        host_end = (size_t) (close_bracket - authority) + 1;
        if (authority[host_end] == ':')
            port_text = authority + host_end + 1;
        else if (authority[host_end] != '\0')
            return false;
    } else {
        const char *colon = strchr(authority, ':');
        if (colon != NULL) {
            host_end = (size_t) (colon - authority);
            port_text = colon + 1;
        }
    }
    /* *Every* trailing root dot, not just the first (cycle2231 R-2):
     * stripping exactly one left `Host: admin.internal..` walking past a
     * `route = host=admin.internal; action=deny` rule the same way
     * `Host: admin.internal.` did before 2.30.0 stripped that one. Never
     * strips the whole label away, so an all-dots authority stays a
     * non-empty string that matches nothing real. */
    while (host_end > 1 && authority[host_end - 1] == '.') host_end--;
    *host_length = host_end;
    if (port_text != NULL) {
        long port = 0;
        if (*port_text == '\0') return false;
        for (const char *scan = port_text; *scan != '\0'; scan++) {
            long digit = 0;
            if (!isdigit((unsigned char) *scan)) return false;
            digit = (long) (*scan - '0');
            if (port > (65535L - digit) / 10L) return false;
            port = port * 10L + digit;
        }
        *port_out = port;
    }
    return true;
}

/* True when `host_length` bytes of `authority` are a bracketed IPv6
 * literal this build can parse, with the 16 address bytes written to
 * `out`. magnus_http_authority_syntax_valid() already restricts the
 * inside of a bracket pair to hex digits, ':' and '.' (no zone id), so
 * anything bracketed is a candidate literal and inet_pton() is the whole
 * normalization. A *pattern* is unvalidated config text, so a
 * nonsense literal simply fails to parse and falls back to the textual
 * comparison, matching only its own spelling. */
static bool
magnus_route_parse_ipv6_literal(const char *authority, size_t host_length,
                                struct in6_addr *out)
{
    char text[46] = {0};

    if (authority == NULL || out == NULL) return false;
    if (host_length < 3 || authority[0] != '['
        || authority[host_length - 1] != ']')
        return false;
    if (host_length - 2 >= sizeof(text)) return false;
    memcpy(text, authority + 1, host_length - 2);
    text[host_length - 2] = '\0';
    return inet_pton(AF_INET6, text, out) == 1;
}

static bool
magnus_route_host_matches(const char *request_host, const char *pattern)
{
    size_t req_len = 0;
    size_t pat_len = 0;
    long req_port = -1;
    long pat_port = -1;
    struct in6_addr req_v6 = {0};
    struct in6_addr pat_v6 = {0};
    bool pat_is_v6 = false;

    if (request_host == NULL || pattern == NULL) return false;
    if (!magnus_route_split_authority(pattern, &pat_len, &pat_port))
        return false;
    if (!magnus_route_split_authority(request_host, &req_len, &req_port))
        return false;

    /* An IPv6 literal is compared as an *address*, not as text
     * (cycle2231 R-2): one address has many equally valid spellings, and
     * a purely textual match let `route = host=[2001:db8::1];
     * action=deny` be bypassed by `Host: [2001:0db8:0000:0000:0000:0000:
     * 0000:0001]` or `[2001:db8:0:0:0:0:0:1]` -- the very same address,
     * and the form a client library or an upstream is as likely to emit
     * as the short one. Both sides must parse; a pattern that is not a
     * literal at all falls through to the textual path below unchanged. */
    pat_is_v6 = magnus_route_parse_ipv6_literal(pattern, pat_len, &pat_v6);
    if (pat_is_v6) {
        if (!magnus_route_parse_ipv6_literal(request_host, req_len, &req_v6))
            return false;
        if (memcmp(&req_v6, &pat_v6, sizeof(req_v6)) != 0) return false;
        if (pat_port < 0) return true;
        return req_port == pat_port;
    }

    /* Host part: compared in one canonical form -- case-insensitive, no
     * port, no trailing root dots -- on both sides at once, so neither
     * side can be rewritten out from under the other. */
    if (req_len != pat_len
        || strncasecmp(request_host, pattern, req_len) != 0)
        return false;

    /* A pattern with no explicit port matches the host whatever port the
     * request claims, which is what keeps `host=admin.internal;
     * action=deny` from being bypassed by naming any port at all. A
     * pattern *with* a port matches that port numerically (cycle2231
     * R-2), so `:8080` and `:08080` are one rule rather than two -- this
     * branch used to be a single strcasecmp() of the raw strings, which
     * both `Host: port.internal.:8080` and `Host: port.internal:08080`
     * slipped past while every upstream and application framework read
     * them as the denied authority. */
    if (pat_port < 0) return true;
    return req_port == pat_port;
}

/* ASCII-only case-folded prefix comparison for MAGNUS_ROUTE_MATCH_PATH_PREFIX
 * on a deny-natured route (cycle1831 RT-124, defect F1). Deliberately not
 * strncasecmp(): that function's folding is locale-dependent, and a path
 * is bytes, not text in the process's locale -- a Turkish locale would
 * otherwise decide whether `/ADMIN` matches `path_prefix=/admin`. Only
 * 'A'..'Z' fold here; every byte >= 0x80 compares exactly, so no
 * multi-byte sequence is ever half-folded into a different path.
 *
 * Returns true when `prefix`'s whole length matches `subject`'s leading
 * bytes under that folding (a NUL in `subject` ends the comparison the
 * way strncmp()'s own does, since the fold maps NUL to NUL). */
static bool
magnus_route_path_prefix_equal_ci(const char *subject, const char *prefix,
                                  size_t prefix_length)
{
    if (subject == NULL || prefix == NULL) return false;
    for (size_t i = 0; i < prefix_length; i++) {
        unsigned char a = (unsigned char) subject[i];
        unsigned char b = (unsigned char) prefix[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char) (a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (unsigned char) (b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

/* `fold_path_case` is true only for a route whose action is
 * MAGNUS_ROUTE_ACTION_DENY -- see magnus_route_matches() below, which is
 * the single place that decides it. */
static bool
magnus_route_condition_matches(const magnus_route_condition_t *condition,
                               const magnus_http_request_t *request,
                               magnus_client_ip_t client_ip,
                               bool fold_path_case)
{
    if (condition == NULL || request == NULL) return false;
    switch (condition->kind) {
    case MAGNUS_ROUTE_MATCH_HOST:
        return magnus_route_host_matches(request->host, condition->value);
    case MAGNUS_ROUTE_MATCH_PATH_PREFIX: {
        /* Matched against the *normalized* target, not the raw bytes
         * the client sent (cycle1906 finding 1-2): `/%61dmin`,
         * `/./admin`, `//admin`, `/x/../admin` and `/admin%2fusers` all
         * reach an upstream or application framework as `/admin...`,
         * so a raw byte-prefix comparison let every one of them slip
         * past a configured `action=deny` while the thing actually
         * serving the request saw the protected path. The configured
         * prefix is normalized the same way, so a prefix written with
         * its own percent-escapes (`path_prefix=/a%20b`) still matches
         * the requests it always did -- the two sides are compared in
         * one canonical form rather than one of them being rewritten
         * out from under the other.
         *
         * Normalization failure (a malformed escape, a ".." above the
         * root) falls back to the raw comparison purely so this matcher
         * keeps working standalone, exactly as before, for
         * tests/fuzz-route.c and magnusctl's config validation. In the
         * server it is unreachable: every protocol's dispatch runs
         * magnus_http_normalize_target() as an admission check first
         * and answers 400 on failure, so no un-normalizable target ever
         * reaches route matching at all. */
        char normalized_target[MAGNUS_HTTP_NORMALIZED_MAX] = {0};
        char normalized_prefix[MAGNUS_HTTP_NORMALIZED_MAX] = {0};
        const char *subject = request->target;
        const char *prefix = condition->value;
        if (magnus_http_normalize_target(request->target, normalized_target,
                                         sizeof(normalized_target)))
            subject = normalized_target;
        if (magnus_http_normalize_target(condition->value, normalized_prefix,
                                         sizeof(normalized_prefix)))
            prefix = normalized_prefix;
        /* Case folding is asymmetric by action, and deliberately so
         * (cycle1831 RT-124, defect F1). A `path_prefix` on an
         * action=proxy/static/grpc/fastcgi/scgi/uwsgi route keeps the
         * exact, case-SENSITIVE comparison it always had: paths are
         * case-sensitive by RFC 3986 and by every POSIX origin, and an
         * operator who routes `/Assets` and `/assets` to two different
         * upstreams is expressing something real that a fold would
         * silently merge. A `path_prefix` on an action=deny route folds
         * ASCII case, because a deny rule is not a routing decision but
         * a *guard*, and a guard has to cover every spelling the thing
         * it guards will answer to. Measured on the 2.68.0 baseline:
         * with `route = path_prefix=/admin; action=deny` in front of a
         * proxy route, `/ADMIN`, `/Admin` and `/aDmIn` each walked past
         * the 403 and were relayed to the upstream (H1 and TLS/H2
         * alike, and cached on a `cache=on` route), where a
         * case-insensitive origin -- IIS, a macOS/Windows case-folding
         * filesystem, a framework router that lowercases -- serves them
         * as the protected /admin.
         *
         * The two directions of error are not symmetric, which is the
         * whole argument: folding a deny rule can only ever make it
         * cover MORE spellings (a `path_prefix=/Admin` deny now also
         * denies `/admin`), while not folding it lets a guard be
         * bypassed by the shift key. Widening a deny is fail-closed;
         * narrowing one is the bug. Nothing here reorders routes: the
         * table is still first-match-wins in file order, so a deny
         * placed after a route that matches the same request is still
         * unreachable -- the fold decides what a deny rule MEANS, never
         * when it is consulted. */
        return fold_path_case
            ? magnus_route_path_prefix_equal_ci(subject, prefix,
                                                strlen(prefix))
            : strncmp(subject, prefix, strlen(prefix)) == 0;
    }
    case MAGNUS_ROUTE_MATCH_METHOD:
        return strcasecmp(request->method, condition->value) == 0;
    /* Cycle1031 H-2: every occurrence of the named field is evaluated, not
     * just the first one magnus_http_header_find() used to answer with.
     * A route condition is frequently a security control (`header:x-admin=1;
     * action=deny`), and a client can always send the same field twice --
     * so matching occurrence #1 while the upstream combines or last-wins
     * all of them meant a single extra copy of the header walked straight
     * past the rule. A condition holds if ANY occurrence satisfies it,
     * which is the only reading that cannot be bypassed by adding one. */
    case MAGNUS_ROUTE_MATCH_HEADER: {
        const magnus_http_header_t *field = NULL;
        size_t cursor = 0;
        while ((field = magnus_http_header_next(request, condition->key,
                                                &cursor)) != NULL) {
            /* A truncated value can never be *proven* equal to anything:
             * a condition value is itself at most 191 bytes, so without
             * this a 191-byte condition would match the first 191 bytes
             * of a 300-byte field and let a longer value satisfy a rule
             * written for a shorter one. */
            if (field->value_truncated) continue;
            if (strcasecmp(field->value, condition->value) == 0) return true;
        }
        return false;
    }
    case MAGNUS_ROUTE_MATCH_HEADER_PREFIX: {
        const magnus_http_header_t *field = NULL;
        size_t cursor = 0;
        while ((field = magnus_http_header_next(request, condition->key,
                                                &cursor)) != NULL) {
            /* Unlike the exact match above, a prefix match stays sound on
             * a truncated value: the retained bytes really are the
             * field's leading bytes, and a condition longer than them
             * simply fails against the NUL. */
            if (strncasecmp(field->value, condition->value,
                            strlen(condition->value)) == 0)
                return true;
        }
        return false;
    }
    case MAGNUS_ROUTE_MATCH_COOKIE: {
        /* Read from the request's combined cookie value (every `Cookie:`
         * field joined with "; ", full length, no 191-byte cut), so
         * neither splitting cookies across fields -- which h2/h3 clients
         * do routinely -- nor pushing one past byte 191 of a long field
         * can hide a pair from a `cookie:` condition. */
        char actual[192] = {0};
        if (request->cookie[0] == '\0') return false;
        if (!magnus_route_find_pair(request->cookie, strlen(request->cookie),
                                    ';', condition->key, actual,
                                    sizeof(actual), true))
            return false;
        return strcmp(actual, condition->value) == 0;
    }
    case MAGNUS_ROUTE_MATCH_QUERY: {
        const char *question = strchr(request->target, '?');
        char actual[192] = {0};
        if (question == NULL) return false;
        question++;
        if (!magnus_route_find_pair(question, strlen(question), '&',
                                    condition->key, actual, sizeof(actual),
                                    false))
            return false;
        return strcmp(actual, condition->value) == 0;
    }
    case MAGNUS_ROUTE_MATCH_SOURCE_CIDR:
        /* One family-tagged comparison for both families, shared with
         * `trusted_proxies` (magnus_cidr_contains(), src/magnus_ipaddr.h).
         * A client never matches a prefix of the other family -- not an
         * IPv6 client against 0.0.0.0/0, not an IPv4 one against ::/0 --
         * see magnus_route_matches()' own header comment. */
        return magnus_cidr_contains(&condition->cidr, client_ip);
    default:
        return false;
    }
}

bool
magnus_route_matches(const magnus_route_t *route,
                     const magnus_http_request_t *request,
                     magnus_client_ip_t client_ip)
{
    /* The one place the deny-natured reading is decided, so every
     * protocol's dispatch inherits it from a single magnus_route_matches()
     * call (cycle1831 RT-124). */
    bool fold_path_case = false;
    size_t condition_count = 0;
    if (route == NULL || request == NULL) return false;
    fold_path_case = route->action == MAGNUS_ROUTE_ACTION_DENY;
    condition_count = route->condition_count > MAGNUS_ROUTE_MAX_CONDITIONS
        ? MAGNUS_ROUTE_MAX_CONDITIONS : route->condition_count;

    for (size_t i = 0; i < condition_count; i++)
        if (!magnus_route_condition_matches(&route->conditions[i], request,
                                            client_ip, fold_path_case))
            return false;
    return true;
}
