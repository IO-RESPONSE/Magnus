#include "magnus_route.h"
#include "magnus_http.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Adds one header field the way every protocol's own parser does
 * (cycle1031 H-2): retained in headers[] *and* joined into the request's
 * combined Cookie/X-Forwarded-For/Forwarded buffers, which is what
 * `cookie:` matching now reads. */
static void
set_header(magnus_http_request_t *request, const char *name, const char *value)
{
    magnus_http_header_t *h = &request->headers[request->header_count++];
    assert(request->header_count <= MAGNUS_HTTP_MAX_HEADERS);
    assert(strlen(name) < sizeof(h->name));
    strcpy(h->name, name);
    if (strlen(value) < sizeof(h->value)) {
        strcpy(h->value, value);
    } else {
        memcpy(h->value, value, sizeof(h->value) - 1);
        h->value[sizeof(h->value) - 1] = '\0';
        h->value_truncated = true;
    }
    assert(magnus_http_collect_field(request, name, strlen(name), value,
                                     strlen(value)));
}

int
main(void)
{
    magnus_route_t route;
    char error[128];
    magnus_http_request_t request;
    struct in_addr ip;

    /* --- parsing --- */

    assert(magnus_route_parse("action=proxy", &route, error, sizeof(error)));
    assert(route.condition_count == 0);
    assert(route.action == MAGNUS_ROUTE_ACTION_PROXY);

    assert(magnus_route_parse(
        "host=api.example.com; path_prefix=/v1; method=POST; action=proxy",
        &route, error, sizeof(error)));
    assert(route.condition_count == 3);
    assert(route.conditions[0].kind == MAGNUS_ROUTE_MATCH_HOST);
    assert(strcmp(route.conditions[0].value, "api.example.com") == 0);
    assert(route.conditions[1].kind == MAGNUS_ROUTE_MATCH_PATH_PREFIX);
    assert(route.conditions[2].kind == MAGNUS_ROUTE_MATCH_METHOD);

    assert(magnus_route_parse("header:X-Debug=1; action=deny", &route, error,
                              sizeof(error)));
    assert(route.conditions[0].kind == MAGNUS_ROUTE_MATCH_HEADER);
    assert(strcmp(route.conditions[0].key, "X-Debug") == 0);
    assert(strcmp(route.conditions[0].value, "1") == 0);

    assert(magnus_route_parse("cookie:session=abc; action=static", &route,
                              error, sizeof(error)));
    assert(route.conditions[0].kind == MAGNUS_ROUTE_MATCH_COOKIE);
    assert(route.action == MAGNUS_ROUTE_ACTION_STATIC);

    assert(magnus_route_parse("query:debug=1; action=proxy", &route, error,
                              sizeof(error)));
    assert(route.conditions[0].kind == MAGNUS_ROUTE_MATCH_QUERY);

    assert(magnus_route_parse("source_cidr=10.0.0.0/8; action=deny", &route,
                              error, sizeof(error)));
    assert(route.conditions[0].kind == MAGNUS_ROUTE_MATCH_SOURCE_CIDR);
    assert(route.conditions[0].cidr_prefix_length == 8);

    /* missing action */
    assert(!magnus_route_parse("host=a.com", &route, error, sizeof(error)));
    /* unrecognized action */
    assert(!magnus_route_parse("action=bogus", &route, error, sizeof(error)));
    /* duplicate action */
    assert(!magnus_route_parse("action=proxy; action=deny", &route, error,
                               sizeof(error)));
    /* unrecognized condition key */
    assert(!magnus_route_parse("bogus=1; action=proxy", &route, error,
                               sizeof(error)));
    /* path_prefix must start with / */
    assert(!magnus_route_parse("path_prefix=v1; action=proxy", &route, error,
                               sizeof(error)));
    /* malformed CIDR */
    assert(!magnus_route_parse("source_cidr=10.0.0.0; action=proxy", &route,
                               error, sizeof(error)));
    assert(!magnus_route_parse("source_cidr=10.0.0.0/33; action=proxy", &route,
                               error, sizeof(error)));
    /* not key=value at all */
    assert(!magnus_route_parse("nonsense; action=proxy", &route, error,
                               sizeof(error)));
    /* too many conditions */
    assert(!magnus_route_parse(
        "host=a;host=a;host=a;host=a;host=a;host=a;host=a;host=a;host=a;"
        "action=proxy", &route, error, sizeof(error)));

    /* --- matching --- */

    memset(&request, 0, sizeof(request));
    strcpy(request.method, "POST");
    strcpy(request.target, "/v1/widgets?debug=1");
    strcpy(request.host, "api.example.com");
    set_header(&request, "Cookie", "session=abc; other=x");
    set_header(&request, "X-Debug", "1");
    ip.s_addr = 0;
    inet_pton(AF_INET, "10.1.2.3", &ip);

    assert(magnus_route_parse(
        "host=api.example.com; path_prefix=/v1; method=POST; action=proxy",
        &route, error, sizeof(error)));
    assert(magnus_route_matches(&route, &request, ip));

    assert(magnus_route_parse("host=other.example.com; action=proxy", &route,
                              error, sizeof(error)));
    assert(!magnus_route_matches(&route, &request, ip));

    assert(magnus_route_parse("path_prefix=/v2; action=proxy", &route, error,
                              sizeof(error)));
    assert(!magnus_route_matches(&route, &request, ip));

    assert(magnus_route_parse("method=GET; action=proxy", &route, error,
                              sizeof(error)));
    assert(!magnus_route_matches(&route, &request, ip));

    assert(magnus_route_parse("header:X-Debug=1; action=deny", &route, error,
                              sizeof(error)));
    assert(magnus_route_matches(&route, &request, ip));
    assert(magnus_route_parse("header:X-Debug=0; action=deny", &route, error,
                              sizeof(error)));
    assert(!magnus_route_matches(&route, &request, ip));
    assert(magnus_route_parse("header:X-Missing=1; action=deny", &route,
                              error, sizeof(error)));
    assert(!magnus_route_matches(&route, &request, ip));

    assert(magnus_route_parse("cookie:session=abc; action=static", &route,
                              error, sizeof(error)));
    assert(magnus_route_matches(&route, &request, ip));
    assert(magnus_route_parse("cookie:session=wrong; action=static", &route,
                              error, sizeof(error)));
    assert(!magnus_route_matches(&route, &request, ip));
    assert(magnus_route_parse("cookie:missing=x; action=static", &route,
                              error, sizeof(error)));
    assert(!magnus_route_matches(&route, &request, ip));

    assert(magnus_route_parse("query:debug=1; action=proxy", &route, error,
                              sizeof(error)));
    assert(magnus_route_matches(&route, &request, ip));
    assert(magnus_route_parse("query:debug=0; action=proxy", &route, error,
                              sizeof(error)));
    assert(!magnus_route_matches(&route, &request, ip));

    assert(magnus_route_parse("source_cidr=10.0.0.0/8; action=deny", &route,
                              error, sizeof(error)));
    assert(magnus_route_matches(&route, &request, ip));
    assert(magnus_route_parse("source_cidr=192.168.0.0/16; action=deny",
                              &route, error, sizeof(error)));
    assert(!magnus_route_matches(&route, &request, ip));

    /* /prefix must not match a request path that merely contains it later
     * -- it is a *prefix* match, anchored at the start. */
    assert(magnus_route_parse("path_prefix=/v1/widgets; action=proxy", &route,
                              error, sizeof(error)));
    assert(magnus_route_matches(&route, &request, ip));
    strcpy(request.target, "/other/v1/widgets");
    assert(!magnus_route_matches(&route, &request, ip));

    /* cycle1906 finding 1-2: path_prefix matches the *normalized*
     * target, so none of the equivalent spellings an upstream or
     * application framework resolves back to the protected path can slip
     * past an action=deny any more. Every one of these used to miss the
     * prefix outright. */
    assert(magnus_route_parse("path_prefix=/admin; action=deny", &route,
                              error, sizeof(error)));
    strcpy(request.target, "/admin/users");
    assert(magnus_route_matches(&route, &request, ip));
    strcpy(request.target, "/%61dmin/users");          /* 'a' encoded */
    assert(magnus_route_matches(&route, &request, ip));
    strcpy(request.target, "/./admin/users");          /* "." segment */
    assert(magnus_route_matches(&route, &request, ip));
    strcpy(request.target, "//admin/users");           /* empty segment */
    assert(magnus_route_matches(&route, &request, ip));
    strcpy(request.target, "/x/../admin/users");       /* ".." segment */
    assert(magnus_route_matches(&route, &request, ip));
    strcpy(request.target, "/%2E/admin/users");        /* encoded "." */
    assert(magnus_route_matches(&route, &request, ip));
    strcpy(request.target, "/x/%2e%2e/admin/users");   /* encoded ".." */
    assert(magnus_route_matches(&route, &request, ip));
    /* An encoded separator counts as a separator, so a prefix written
     * with a trailing '/' still matches "/admin%2fusers". */
    assert(magnus_route_parse("path_prefix=/admin/; action=deny", &route,
                              error, sizeof(error)));
    strcpy(request.target, "/admin%2fusers");
    assert(magnus_route_matches(&route, &request, ip));
    /* ...and normalization never *invents* a match: a path that merely
     * shares a textual stem is still outside the prefix. */
    strcpy(request.target, "/administrator/users");
    assert(!magnus_route_matches(&route, &request, ip));
    strcpy(request.target, "/public/admin");
    assert(!magnus_route_matches(&route, &request, ip));

    /* The configured prefix is normalized too, so a prefix carrying its
     * own percent-escape matches the requests it names -- the two sides
     * are compared in one canonical form rather than one being rewritten
     * out from under the other. */
    assert(magnus_route_parse("path_prefix=/a%20b; action=deny", &route,
                              error, sizeof(error)));
    strcpy(request.target, "/a%20b/c");
    assert(magnus_route_matches(&route, &request, ip));
    strcpy(request.target, "/a b/c");
    assert(magnus_route_matches(&route, &request, ip));

    strcpy(request.target, "/v1/widgets?debug=1");
    strcpy(request.method, "POST");

    /* Case-insensitivity: host/method/header match case-insensitively
     * (HTTP convention); query does not (query values are opaque data,
     * not a protocol token). */
    strcpy(request.target, "/v1/widgets?debug=1");
    strcpy(request.host, "API.EXAMPLE.COM");
    assert(magnus_route_parse("host=api.example.com; action=proxy", &route,
                              error, sizeof(error)));
    assert(magnus_route_matches(&route, &request, ip));
    strcpy(request.method, "post");
    assert(magnus_route_parse("method=POST; action=proxy", &route, error,
                              sizeof(error)));
    assert(magnus_route_matches(&route, &request, ip));

    /* A route with zero conditions is a catch-all. */
    assert(magnus_route_parse("action=deny", &route, error, sizeof(error)));
    assert(magnus_route_matches(&route, &request, ip));

    /* cache=on (roadmap 2d-1): defaults off, opts in only alongside
     * action=proxy, order-independent with action=, rejected everywhere
     * else. */
    assert(magnus_route_parse("path_prefix=/; action=proxy", &route, error,
                              sizeof(error)));
    assert(!route.cache_enabled);
    assert(magnus_route_parse("path_prefix=/; action=proxy; cache=on",
                              &route, error, sizeof(error)));
    assert(route.cache_enabled);
    /* order-independent: cache= before action= too. */
    assert(magnus_route_parse("cache=on; path_prefix=/; action=proxy",
                              &route, error, sizeof(error)));
    assert(route.cache_enabled);
    assert(magnus_route_parse("path_prefix=/; action=proxy; cache=off",
                              &route, error, sizeof(error)));
    assert(!route.cache_enabled);
    assert(!magnus_route_parse("path_prefix=/; action=proxy; cache=maybe",
                               &route, error, sizeof(error)));
    assert(!magnus_route_parse(
        "path_prefix=/; action=proxy; cache=on; cache=on", &route, error,
        sizeof(error)));
    assert(!magnus_route_parse("path_prefix=/; action=static; cache=on",
                               &route, error, sizeof(error)));
    assert(!magnus_route_parse("path_prefix=/; action=deny; cache=on",
                               &route, error, sizeof(error)));
    assert(!magnus_route_parse("path_prefix=/; action=grpc; cache=on",
                               &route, error, sizeof(error)));

    /* root=<path> (roadmap 1b): only valid alongside action=static, same
     * "requires" pairing cache=on already established for action=proxy.
     * magnus_route_parse() itself never touches the filesystem (that
     * validation lives in magnus_config.c -- see tests/test-config.c),
     * so any non-empty value that fits the field parses here regardless
     * of whether it names a real directory. */
    assert(magnus_route_parse("path_prefix=/; action=static; root=/srv/alt",
                              &route, error, sizeof(error)));
    assert(route.root_set);
    assert(strcmp(route.root, "/srv/alt") == 0);
    /* order-independent: root= before action= too. */
    assert(magnus_route_parse("root=/srv/alt; path_prefix=/; action=static",
                              &route, error, sizeof(error)));
    assert(route.root_set);
    assert(strcmp(route.root, "/srv/alt") == 0);
    /* a route that never mentions root= leaves it unset/empty. */
    assert(magnus_route_parse("path_prefix=/; action=static", &route, error,
                              sizeof(error)));
    assert(!route.root_set);
    assert(route.root[0] == '\0');
    assert(!magnus_route_parse("path_prefix=/; action=proxy; root=/srv/alt",
                               &route, error, sizeof(error)));
    assert(!magnus_route_parse("path_prefix=/; action=deny; root=/srv/alt",
                               &route, error, sizeof(error)));
    assert(!magnus_route_parse("path_prefix=/; action=grpc; root=/srv/alt",
                               &route, error, sizeof(error)));
    assert(!magnus_route_parse("path_prefix=/; action=static; root=",
                               &route, error, sizeof(error)));
    assert(!magnus_route_parse(
        "path_prefix=/; action=static; root=/a; root=/b", &route, error,
        sizeof(error)));
    /* cache= and root= are independent modifiers -- combining a cache=on
     * (requires action=proxy) with a root= (requires action=static) on
     * the same route is rejected on whichever check runs first, not
     * silently accepted because each modifier individually "looks" set. */
    assert(!magnus_route_parse(
        "path_prefix=/; action=static; root=/srv/alt; cache=on", &route,
        error, sizeof(error)));


    /* --- cycle1031 H-2: route conditions evaluate EVERY occurrence of
     * the named field, and the combined cookie value --- */
    {
        char long_value[400];
        char pad_cookie[2048];
        size_t at;
        int i;

        /* A second copy of the field used to walk straight past a
         * condition built on the first: `header:x-admin=1; action=deny`
         * matched occurrence #1 only, while every upstream combines or
         * last-wins all of them. Any occurrence now satisfies it. */
        memset(&request, 0, sizeof(request));
        strcpy(request.method, "GET");
        strcpy(request.target, "/");
        set_header(&request, "X-Admin", "0");
        set_header(&request, "X-Admin", "1");
        assert(magnus_route_parse("header:X-Admin=1; action=deny", &route,
                                  error, sizeof(error)));
        assert(magnus_route_matches(&route, &request, ip));

        /* ... in either order, and case-insensitively on the name. */
        memset(&request, 0, sizeof(request));
        strcpy(request.method, "GET");
        strcpy(request.target, "/");
        set_header(&request, "x-admin", "1");
        set_header(&request, "X-Admin", "0");
        assert(magnus_route_matches(&route, &request, ip));

        /* A value that still disagrees in every occurrence does not
         * match -- "any occurrence" is not "any field". */
        memset(&request, 0, sizeof(request));
        strcpy(request.method, "GET");
        strcpy(request.target, "/");
        set_header(&request, "X-Admin", "0");
        set_header(&request, "X-Admin", "2");
        assert(!magnus_route_matches(&route, &request, ip));

        /* header_prefix likewise sees every occurrence (the gRPC
         * content-type shape this condition exists for). */
        memset(&request, 0, sizeof(request));
        strcpy(request.method, "POST");
        strcpy(request.target, "/");
        set_header(&request, "Content-Type", "text/plain");
        set_header(&request, "Content-Type", "application/grpc+proto");
        assert(magnus_route_parse(
            "header_prefix:content-type=application/grpc; action=grpc",
            &route, error, sizeof(error)));
        assert(magnus_route_matches(&route, &request, ip));

        /* An exact condition is never satisfied by a value that had to be
         * truncated into its 191-byte slot: a 191-byte condition would
         * otherwise match the first 191 bytes of a 400-byte field. A
         * prefix condition on the retained bytes still matches, which
         * stays sound. */
        memset(long_value, 'v', sizeof(long_value) - 1);
        long_value[sizeof(long_value) - 1] = '\0';
        memset(&request, 0, sizeof(request));
        strcpy(request.method, "GET");
        strcpy(request.target, "/");
        set_header(&request, "X-Long", long_value);
        assert(request.headers[0].value_truncated);
        {
            char condition[256];
            snprintf(condition, sizeof(condition),
                     "header:X-Long=%.*s; action=deny",
                     (int) (sizeof(request.headers[0].value) - 1), long_value);
            assert(magnus_route_parse(condition, &route, error,
                                      sizeof(error)));
            assert(!magnus_route_matches(&route, &request, ip));
        }
        assert(magnus_route_parse("header_prefix:X-Long=vvvvvvvv; action=deny",
                                  &route, error, sizeof(error)));
        assert(magnus_route_matches(&route, &request, ip));

        /* `cookie:` reads the combined value, so a pair in a second
         * `Cookie:` field -- routine on h2/h3, which split cookies --
         * is found, and so is one sitting past byte 191 of a long
         * field. */
        memset(&request, 0, sizeof(request));
        strcpy(request.method, "GET");
        strcpy(request.target, "/");
        set_header(&request, "Cookie", "a=1; b=2");
        set_header(&request, "Cookie", "role=admin");
        assert(magnus_route_parse("cookie:role=admin; action=deny", &route,
                                  error, sizeof(error)));
        assert(magnus_route_matches(&route, &request, ip));

        memset(&request, 0, sizeof(request));
        strcpy(request.method, "GET");
        strcpy(request.target, "/");
        at = (size_t) snprintf(pad_cookie, sizeof(pad_cookie), "p0=x");
        for (i = 1; i < 30; i++)
            at += (size_t) snprintf(pad_cookie + at, sizeof(pad_cookie) - at,
                                    "; p%d=xxxxxx", i);
        snprintf(pad_cookie + at, sizeof(pad_cookie) - at, "; role=admin");
        assert(strlen(pad_cookie) > sizeof(request.headers[0].value));
        set_header(&request, "Cookie", pad_cookie);
        assert(magnus_route_matches(&route, &request, ip));

        /* A request with no cookie at all still does not match. */
        memset(&request, 0, sizeof(request));
        strcpy(request.method, "GET");
        strcpy(request.target, "/");
        assert(!magnus_route_matches(&route, &request, ip));
    }

    /* --- Cycle 2031 pentest hardening: host= without port matches Host
     * carrying :port or a single trailing DNS root dot --- */
    {
        memset(&request, 0, sizeof(request));
        strcpy(request.method, "GET");
        strcpy(request.target, "/");
        assert(magnus_route_parse("host=admin.internal; action=deny", &route,
                                  error, sizeof(error)));
        strcpy(request.host, "admin.internal:80");
        assert(magnus_route_matches(&route, &request, ip));
        strcpy(request.host, "ADMIN.INTERNAL:8443");
        assert(magnus_route_matches(&route, &request, ip));
        strcpy(request.host, "admin.internal.");
        assert(magnus_route_matches(&route, &request, ip));
        strcpy(request.host, "other.internal:80");
        assert(!magnus_route_matches(&route, &request, ip));

        /* Explicit port in route still requires that exact port. */
        assert(magnus_route_parse("host=admin.internal:8443; action=deny",
                                  &route, error, sizeof(error)));
        strcpy(request.host, "admin.internal:8443");
        assert(magnus_route_matches(&route, &request, ip));
        strcpy(request.host, "admin.internal:80");
        assert(!magnus_route_matches(&route, &request, ip));
    }

    /* --- Cycle 2310 cross-review hardening: CIDR negative-wrap/signed/
     * space prefixes and malformed bracketed IPv6 host patterns --- */
    {
        struct in_addr net;
        unsigned prefix;
        assert(!magnus_route_parse_cidr("10.0.0.0/-18446744073709551608",
                                        &net, &prefix));
        assert(!magnus_route_parse_cidr("10.0.0.0/-0", &net, &prefix));
        assert(!magnus_route_parse_cidr("10.0.0.0/+8", &net, &prefix));
        assert(!magnus_route_parse_cidr("10.0.0.0/ 8", &net, &prefix));
        assert(!magnus_route_parse_cidr("10.0.0.0/0x8", &net, &prefix));
        assert(magnus_route_parse_cidr("10.0.0.0/8", &net, &prefix));
        assert(prefix == 8);

        /* Malformed bracketed IPv6 patterns must never silently ignore
         * trailing junk after ']' or match an unclosed '['. */
        memset(&request, 0, sizeof(request));
        strcpy(request.method, "GET");
        strcpy(request.target, "/");
        strcpy(request.host, "[2001:db8::1]");
        assert(magnus_route_parse("host=[2001:db8::1]garbage; action=deny",
                                  &route, error, sizeof(error)));
        assert(!magnus_route_matches(&route, &request, ip));

        assert(magnus_route_parse("host=[2001:db8::1; action=deny",
                                  &route, error, sizeof(error)));
        assert(!magnus_route_matches(&route, &request, ip));

        /* Cycle 2320 red-team: IPv4-mapped IPv6 canonical equivalence,
         * port-qualified IPv6 leading-zero normalization, and rejection of
         * trailing dot/empty-port IPv6 authority suffixes. */
        assert(magnus_route_parse("host=[::ffff:127.0.0.1]; action=deny",
                                  &route, error, sizeof(error)));
        strcpy(request.host, "[::ffff:7f00:1]");
        assert(magnus_route_matches(&route, &request, ip));
        strcpy(request.host, "[0:0:0:0:0:ffff:127.0.0.1]:8080");
        assert(magnus_route_matches(&route, &request, ip));
        strcpy(request.host, "[::ffff:127.0.0.1].");
        assert(!magnus_route_matches(&route, &request, ip));
        strcpy(request.host, "[::ffff:127.0.0.1]:");
        assert(!magnus_route_matches(&route, &request, ip));

        assert(magnus_route_parse("host=[2001:db8::1]:8080; action=deny",
                                  &route, error, sizeof(error)));
        strcpy(request.host, "[2001:0db8::0001]:08080");
        assert(magnus_route_matches(&route, &request, ip));
        strcpy(request.host, "[2001:0db8::0001]:9090");
        assert(!magnus_route_matches(&route, &request, ip));
    }

    return 0;
}
