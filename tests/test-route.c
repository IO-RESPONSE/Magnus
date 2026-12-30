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
    memcpy(h->name, name, strlen(name) + 1);
    if (strlen(value) < sizeof(h->value)) {
        memcpy(h->value, value, strlen(value) + 1);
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
    /* cycle2231: the matcher takes the family-tagged client identity
     * (src/magnus_ipaddr.h). cycle0031 tagged the *prefix* too, so the
     * IPv6 half of source_cidr parsing and matching lives in
     * tests/test-ipv6-cidr.c (with the cross-family and PROXY-intake
     * cases in tests/test-ipv6-identity.c); everything here is the IPv4
     * contract, unchanged. */
    struct in_addr raw_ip;
    magnus_client_ip_t ip;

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
    assert(!route.conditions[0].cidr.is_ipv6);
    assert(route.conditions[0].cidr.prefix_length == 8);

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
    memcpy(request.method, "POST", sizeof("POST"));
    memcpy(request.target, "/v1/widgets?debug=1", sizeof("/v1/widgets?debug=1"));
    memcpy(request.host, "api.example.com", sizeof("api.example.com"));
    set_header(&request, "Cookie", "session=abc; other=x");
    set_header(&request, "X-Debug", "1");
    raw_ip.s_addr = 0;
    inet_pton(AF_INET, "10.1.2.3", &raw_ip);
    ip = magnus_client_ip_from_v4(raw_ip);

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
    memcpy(request.target, "/other/v1/widgets", sizeof("/other/v1/widgets"));
    assert(!magnus_route_matches(&route, &request, ip));

    /* cycle1906 finding 1-2: path_prefix matches the *normalized*
     * target, so none of the equivalent spellings an upstream or
     * application framework resolves back to the protected path can slip
     * past an action=deny any more. Every one of these used to miss the
     * prefix outright. */
    assert(magnus_route_parse("path_prefix=/admin; action=deny", &route,
                              error, sizeof(error)));
    memcpy(request.target, "/admin/users", sizeof("/admin/users"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/%61dmin/users", sizeof("/%61dmin/users"));          /* 'a' encoded */
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/./admin/users", sizeof("/./admin/users"));          /* "." segment */
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "//admin/users", sizeof("//admin/users"));           /* empty segment */
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/x/../admin/users", sizeof("/x/../admin/users"));       /* ".." segment */
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/%2E/admin/users", sizeof("/%2E/admin/users"));        /* encoded "." */
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/x/%2e%2e/admin/users", sizeof("/x/%2e%2e/admin/users"));   /* encoded ".." */
    assert(magnus_route_matches(&route, &request, ip));
    /* An encoded separator counts as a separator, so a prefix written
     * with a trailing '/' still matches "/admin%2fusers". */
    assert(magnus_route_parse("path_prefix=/admin/; action=deny", &route,
                              error, sizeof(error)));
    memcpy(request.target, "/admin%2fusers", sizeof("/admin%2fusers"));
    assert(magnus_route_matches(&route, &request, ip));
    /* ...and normalization never *invents* a match: a path that merely
     * shares a textual stem is still outside the prefix. */
    memcpy(request.target, "/administrator/users", sizeof("/administrator/users"));
    assert(!magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/public/admin", sizeof("/public/admin"));
    assert(!magnus_route_matches(&route, &request, ip));

    /* cycle1831 RT-124 (F2): the backslash spellings an origin that
     * reads '\\' as a separator resolves back to the protected path --
     * raw byte and %5C alike, including one that only becomes a ".."
     * once folded. */
    assert(magnus_route_parse("path_prefix=/admin; action=deny", &route,
                              error, sizeof(error)));
    memcpy(request.target, "/\\admin/users", sizeof("/\\admin/users"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/%5cadmin/users", sizeof("/%5cadmin/users"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/%5Cadmin/users", sizeof("/%5Cadmin/users"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/x/..\\admin/users", sizeof("/x/..\\admin/users"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/.\\admin/users", sizeof("/.\\admin/users"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/admin\\users", sizeof("/admin\\users"));
    assert(magnus_route_matches(&route, &request, ip));
    /* ...and the fold never invents a match out of a neighbouring name. */
    memcpy(request.target, "/\\administrator/users", sizeof("/\\administrator/users"));
    assert(magnus_route_matches(&route, &request, ip));   /* prefix is /admin */
    memcpy(request.target, "/public\\admin", sizeof("/public\\admin"));
    assert(!magnus_route_matches(&route, &request, ip));
    /* A double-encoded backslash decodes strictly once and stays data. */
    memcpy(request.target, "/%255cadmin", sizeof("/%255cadmin"));
    assert(!magnus_route_matches(&route, &request, ip));

    /* cycle1831 RT-124 (F1): a deny-natured rule folds ASCII case, so
     * no spelling of the protected prefix walks past the guard -- while
     * every other action keeps the byte-exact, case-sensitive match
     * that legitimate case-sensitive proxy routing depends on. */
    memcpy(request.target, "/ADMIN/users", sizeof("/ADMIN/users"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/Admin/users", sizeof("/Admin/users"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/aDmIn/users", sizeof("/aDmIn/users"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/ADMIN", sizeof("/ADMIN"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/%41DMIN/users", sizeof("/%41DMIN/users"));             /* encoded 'A' */
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/x/..\\ADMIN/users", sizeof("/x/..\\ADMIN/users"));         /* F1 x F2 */
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/ADMIN%2Fusers", sizeof("/ADMIN%2Fusers"));
    assert(magnus_route_matches(&route, &request, ip));
    /* The widening is symmetric in the operator's own spelling: a deny
     * written in mixed case covers the lowercase request too. */
    assert(magnus_route_parse("path_prefix=/AdMiN; action=deny", &route,
                              error, sizeof(error)));
    memcpy(request.target, "/admin/users", sizeof("/admin/users"));
    assert(magnus_route_matches(&route, &request, ip));
    /* Folding widens a deny; it never makes it match an unrelated path. */
    memcpy(request.target, "/adminx", sizeof("/adminx"));
    assert(magnus_route_matches(&route, &request, ip));    /* still a prefix */
    memcpy(request.target, "/adm", sizeof("/adm"));
    assert(!magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/other/admin", sizeof("/other/admin"));
    assert(!magnus_route_matches(&route, &request, ip));

    /* Negative control -- the whole point of the asymmetry. Every
     * non-deny action keeps a case-SENSITIVE path_prefix, so an
     * operator routing /Assets and /assets to different places is not
     * silently merged. One route per action, since the flag is derived
     * from route->action alone. */
    {
        static const char *const actions[] = {
            "proxy", "static; root=/srv/alt", "grpc", "fastcgi", "scgi",
            "uwsgi",
        };
        for (size_t a = 0; a < 6; a++) {
            char spec[128];
            assert(snprintf(spec, sizeof(spec), "path_prefix=/Assets; action=%s",
                     actions[a]) >= 0);
            assert(magnus_route_parse(spec, &route, error, sizeof(error)));
            memcpy(request.target, "/Assets/logo.png", sizeof("/Assets/logo.png"));
            assert(magnus_route_matches(&route, &request, ip));
            memcpy(request.target, "/assets/logo.png", sizeof("/assets/logo.png"));
            assert(!magnus_route_matches(&route, &request, ip));
            memcpy(request.target, "/ASSETS/logo.png", sizeof("/ASSETS/logo.png"));
            assert(!magnus_route_matches(&route, &request, ip));
            /* ...but the backslash fold is NOT action-dependent: it is
             * normalization, shared by every action and every protocol. */
            memcpy(request.target, "/Assets\\logo.png", sizeof("/Assets\\logo.png"));
            assert(magnus_route_matches(&route, &request, ip));
        }
    }

    /* A deny rule's OTHER conditions are untouched by the path fold:
     * `query:` stays case-sensitive (opaque application data) even on a
     * deny route, exactly as documented. */
    assert(magnus_route_parse("query:tok=AbC; action=deny", &route, error,
                              sizeof(error)));
    memcpy(request.target, "/x?tok=AbC", sizeof("/x?tok=AbC"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/x?tok=abc", sizeof("/x?tok=abc"));
    assert(!magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/v1/widgets", sizeof("/v1/widgets"));

    /* The configured prefix is normalized too, so a prefix carrying its
     * own percent-escape matches the requests it names -- the two sides
     * are compared in one canonical form rather than one being rewritten
     * out from under the other. */
    assert(magnus_route_parse("path_prefix=/a%20b; action=deny", &route,
                              error, sizeof(error)));
    memcpy(request.target, "/a%20b/c", sizeof("/a%20b/c"));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.target, "/a b/c", sizeof("/a b/c"));
    assert(magnus_route_matches(&route, &request, ip));

    memcpy(request.target, "/v1/widgets?debug=1", sizeof("/v1/widgets?debug=1"));
    memcpy(request.method, "POST", sizeof("POST"));

    /* Case-insensitivity: host/method/header match case-insensitively
     * (HTTP convention); query does not (query values are opaque data,
     * not a protocol token). */
    memcpy(request.target, "/v1/widgets?debug=1", sizeof("/v1/widgets?debug=1"));
    memcpy(request.host, "API.EXAMPLE.COM", sizeof("API.EXAMPLE.COM"));
    assert(magnus_route_parse("host=api.example.com; action=proxy", &route,
                              error, sizeof(error)));
    assert(magnus_route_matches(&route, &request, ip));
    memcpy(request.method, "post", sizeof("post"));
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
    assert(!magnus_route_parse("path_prefix=/; action=static; root=rel/dir",
                               &route, error, sizeof(error)));
    assert(!magnus_route_parse("path_prefix=/; action=static; root=./alt",
                               &route, error, sizeof(error)));
    assert(!magnus_route_parse("path_prefix=/; action=static; root=../alt",
                               &route, error, sizeof(error)));
    assert(!magnus_route_parse("path_prefix=/; action=static; root=/srv/\x01alt",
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

    /* name=<identifier> (cycle2031 auth follow-up): the stable
     * matched-route identifier the shared AUTH view prefers over the
     * file-order index. Unlike cache=/root= it pairs with *every*
     * action -- it names the route, it does not describe what the route
     * does -- and unlike them it is validated as a character class
     * rather than as a path or an enum. Uniqueness across routes is not
     * visible to this parser and is checked by magnus_config.c
     * (tests/test-config.c). */
    assert(magnus_route_parse("path_prefix=/; action=static; name=edge",
                              &route, error, sizeof(error)));
    assert(route.name_set);
    assert(strcmp(route.name, "edge") == 0);
    /* order-independent, like every other modifier. */
    assert(magnus_route_parse("name=edge; path_prefix=/; action=static",
                              &route, error, sizeof(error)));
    assert(route.name_set);
    assert(strcmp(route.name, "edge") == 0);
    /* every action, and alongside the other modifiers. */
    assert(magnus_route_parse("action=proxy; cache=on; name=edge-api.v2",
                              &route, error, sizeof(error)));
    assert(strcmp(route.name, "edge-api.v2") == 0);
    assert(magnus_route_parse("action=deny; name=blocked_1", &route, error,
                              sizeof(error)));
    assert(strcmp(route.name, "blocked_1") == 0);
    assert(magnus_route_parse("action=static; root=/srv/alt; name=alt",
                              &route, error, sizeof(error)));
    assert(route.root_set && route.name_set);
    /* a route that never mentions name= leaves it unset/empty -- the
     * identifier then falls back to the index, which is exactly how every
     * configuration written before this modifier behaves. */
    assert(magnus_route_parse("path_prefix=/; action=static", &route, error,
                              sizeof(error)));
    assert(!route.name_set);
    assert(route.name[0] == '\0');
    /* Rejected, never truncated or sanitized: empty, a leading
     * non-alphanumeric, any byte outside [A-Za-z0-9_.-], a duplicate
     * name=, and one byte too long. */
    assert(!magnus_route_parse("action=static; name=", &route, error,
                               sizeof(error)));
    assert(!magnus_route_parse("action=static; name=-edge", &route, error,
                               sizeof(error)));
    assert(!magnus_route_parse("action=static; name=.edge", &route, error,
                               sizeof(error)));
    assert(!magnus_route_parse("action=static; name=_edge", &route, error,
                               sizeof(error)));
    assert(!magnus_route_parse("action=static; name=edge api", &route, error,
                               sizeof(error)));
    assert(!magnus_route_parse("action=static; name=edge/api", &route, error,
                               sizeof(error)));
    assert(!magnus_route_parse("action=static; name=edge\tapi", &route, error,
                               sizeof(error)));
    assert(!magnus_route_parse("action=static; name=edge\x01", &route, error,
                               sizeof(error)));
    assert(!magnus_route_parse("action=static; name=\xc3\xa9" "dge", &route,
                               error, sizeof(error)));
    assert(!magnus_route_parse("action=static; name=a; name=b", &route, error,
                               sizeof(error)));
    {
        char spec[256];
        char name[MAGNUS_ROUTE_NAME_MAX + 8];
        size_t at;
        for (at = 0; at < MAGNUS_ROUTE_NAME_MAX - 1; at++) name[at] = 'n';
        name[MAGNUS_ROUTE_NAME_MAX - 1] = '\0';
        assert(snprintf(spec, sizeof(spec), "action=static; name=%s", name) >= 0);
        assert(magnus_route_parse(spec, &route, error, sizeof(error)));
        assert(strlen(route.name) == MAGNUS_ROUTE_NAME_MAX - 1);
        name[MAGNUS_ROUTE_NAME_MAX - 1] = 'n';
        name[MAGNUS_ROUTE_NAME_MAX] = '\0';
        assert(snprintf(spec, sizeof(spec), "action=static; name=%s", name) >= 0);
        assert(!magnus_route_parse(spec, &route, error, sizeof(error)));
    }
    /* The validator itself, which magnus_config.c's duplicate check and
     * these cases share. */
    assert(magnus_route_name_valid("a"));
    assert(magnus_route_name_valid("0"));
    assert(magnus_route_name_valid("edge-api.v2_3"));
    assert(!magnus_route_name_valid(""));
    assert(!magnus_route_name_valid(NULL));
    assert(!magnus_route_name_valid("-a"));
    assert(!magnus_route_name_valid("a b"));
    assert(!magnus_route_name_valid("a=b"));
    assert(!magnus_route_name_valid("a;b"));
    /* Naming a route changes nothing about whether it matches. */
    assert(magnus_route_parse("path_prefix=/named; action=deny; name=n1",
                              &route, error, sizeof(error)));
    {
        magnus_http_request_t named_request;
        struct in_addr named_raw_ip;
        magnus_client_ip_t named_ip;
        memset(&named_request, 0, sizeof(named_request));
        named_raw_ip.s_addr = htonl(0x7f000001);
        named_ip = magnus_client_ip_from_v4(named_raw_ip);
        memcpy(named_request.method, "GET", sizeof("GET"));
        memcpy(named_request.target, "/named/x", sizeof("/named/x"));
        assert(magnus_route_matches(&route, &named_request, named_ip));
        memcpy(named_request.target, "/other/x", sizeof("/other/x"));
        assert(!magnus_route_matches(&route, &named_request, named_ip));
    }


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
        memcpy(request.method, "GET", sizeof("GET"));
        memcpy(request.target, "/", sizeof("/"));
        set_header(&request, "X-Admin", "0");
        set_header(&request, "X-Admin", "1");
        assert(magnus_route_parse("header:X-Admin=1; action=deny", &route,
                                  error, sizeof(error)));
        assert(magnus_route_matches(&route, &request, ip));

        /* ... in either order, and case-insensitively on the name. */
        memset(&request, 0, sizeof(request));
        memcpy(request.method, "GET", sizeof("GET"));
        memcpy(request.target, "/", sizeof("/"));
        set_header(&request, "x-admin", "1");
        set_header(&request, "X-Admin", "0");
        assert(magnus_route_matches(&route, &request, ip));

        /* A value that still disagrees in every occurrence does not
         * match -- "any occurrence" is not "any field". */
        memset(&request, 0, sizeof(request));
        memcpy(request.method, "GET", sizeof("GET"));
        memcpy(request.target, "/", sizeof("/"));
        set_header(&request, "X-Admin", "0");
        set_header(&request, "X-Admin", "2");
        assert(!magnus_route_matches(&route, &request, ip));

        /* header_prefix likewise sees every occurrence (the gRPC
         * content-type shape this condition exists for). */
        memset(&request, 0, sizeof(request));
        memcpy(request.method, "POST", sizeof("POST"));
        memcpy(request.target, "/", sizeof("/"));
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
        memcpy(request.method, "GET", sizeof("GET"));
        memcpy(request.target, "/", sizeof("/"));
        set_header(&request, "X-Long", long_value);
        assert(request.headers[0].value_truncated);
        {
            char condition[256];
            assert(snprintf(condition, sizeof(condition),
                     "header:X-Long=%.*s; action=deny",
                     (int) (sizeof(request.headers[0].value) - 1), long_value) >= 0);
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
        memcpy(request.method, "GET", sizeof("GET"));
        memcpy(request.target, "/", sizeof("/"));
        set_header(&request, "Cookie", "a=1; b=2");
        set_header(&request, "Cookie", "role=admin");
        assert(magnus_route_parse("cookie:role=admin; action=deny", &route,
                                  error, sizeof(error)));
        assert(magnus_route_matches(&route, &request, ip));

        memset(&request, 0, sizeof(request));
        memcpy(request.method, "GET", sizeof("GET"));
        memcpy(request.target, "/", sizeof("/"));
        at = (size_t) snprintf(pad_cookie, sizeof(pad_cookie), "p0=x");
        for (i = 1; i < 30; i++)
            at += (size_t) snprintf(pad_cookie + at, sizeof(pad_cookie) - at,
                                    "; p%d=xxxxxx", i);
        assert(snprintf(pad_cookie + at, sizeof(pad_cookie) - at, "; role=admin") >= 0);
        assert(strlen(pad_cookie) > sizeof(request.headers[0].value));
        set_header(&request, "Cookie", pad_cookie);
        assert(magnus_route_matches(&route, &request, ip));

        /* A request with no cookie at all still does not match. */
        memset(&request, 0, sizeof(request));
        memcpy(request.method, "GET", sizeof("GET"));
        memcpy(request.target, "/", sizeof("/"));
        assert(!magnus_route_matches(&route, &request, ip));
    }

    /* --- Cycle 2031 pentest hardening: host= without port matches Host
     * carrying :port or a single trailing DNS root dot --- */
    {
        memset(&request, 0, sizeof(request));
        memcpy(request.method, "GET", sizeof("GET"));
        memcpy(request.target, "/", sizeof("/"));
        assert(magnus_route_parse("host=admin.internal; action=deny", &route,
                                  error, sizeof(error)));
        memcpy(request.host, "admin.internal:80", sizeof("admin.internal:80"));
        assert(magnus_route_matches(&route, &request, ip));
        memcpy(request.host, "ADMIN.INTERNAL:8443", sizeof("ADMIN.INTERNAL:8443"));
        assert(magnus_route_matches(&route, &request, ip));
        memcpy(request.host, "admin.internal.", sizeof("admin.internal."));
        assert(magnus_route_matches(&route, &request, ip));
        memcpy(request.host, "other.internal:80", sizeof("other.internal:80"));
        assert(!magnus_route_matches(&route, &request, ip));

        /* Explicit port in route still requires that exact port. */
        assert(magnus_route_parse("host=admin.internal:8443; action=deny",
                                  &route, error, sizeof(error)));
        memcpy(request.host, "admin.internal:8443", sizeof("admin.internal:8443"));
        assert(magnus_route_matches(&route, &request, ip));
        memcpy(request.host, "admin.internal:80", sizeof("admin.internal:80"));
        assert(!magnus_route_matches(&route, &request, ip));
    }

    /* --- Cycle 2310 cross-review hardening: CIDR negative-wrap/signed/
     * space prefixes and malformed bracketed IPv6 host patterns --- */
    {
        /* cycle0031: the parser now fills a family-tagged magnus_cidr_t
         * (src/magnus_ipaddr.h) instead of a network/prefix pair. The
         * prefix *grammar* asserted here is unchanged and shared by
         * both families -- see tests/test-ipv6-cidr.c for the IPv6
         * side and for the proof that these same IPv4 inputs still
         * parse to the same bits. */
        magnus_cidr_t net;
        assert(!magnus_route_parse_cidr("10.0.0.0/-18446744073709551608",
                                        &net));
        assert(!magnus_route_parse_cidr("10.0.0.0/-0", &net));
        assert(!magnus_route_parse_cidr("10.0.0.0/+8", &net));
        assert(!magnus_route_parse_cidr("10.0.0.0/ 8", &net));
        assert(!magnus_route_parse_cidr("10.0.0.0/0x8", &net));
        assert(magnus_route_parse_cidr("10.0.0.0/8", &net));
        assert(!net.is_ipv6);
        assert(net.prefix_length == 8);

        /* Malformed bracketed IPv6 patterns must never silently ignore
         * trailing junk after ']' or match an unclosed '['. */
        memset(&request, 0, sizeof(request));
        memcpy(request.method, "GET", sizeof("GET"));
        memcpy(request.target, "/", sizeof("/"));
        memcpy(request.host, "[2001:db8::1]", sizeof("[2001:db8::1]"));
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
        memcpy(request.host, "[::ffff:7f00:1]", sizeof("[::ffff:7f00:1]"));
        assert(magnus_route_matches(&route, &request, ip));
        memcpy(request.host, "[0:0:0:0:0:ffff:127.0.0.1]:8080", sizeof("[0:0:0:0:0:ffff:127.0.0.1]:8080"));
        assert(magnus_route_matches(&route, &request, ip));
        memcpy(request.host, "[::ffff:127.0.0.1].", sizeof("[::ffff:127.0.0.1]."));
        assert(!magnus_route_matches(&route, &request, ip));
        memcpy(request.host, "[::ffff:127.0.0.1]:", sizeof("[::ffff:127.0.0.1]:"));
        assert(!magnus_route_matches(&route, &request, ip));

        assert(magnus_route_parse("host=[2001:db8::1]:8080; action=deny",
                                  &route, error, sizeof(error)));
        memcpy(request.host, "[2001:0db8::0001]:08080", sizeof("[2001:0db8::0001]:08080"));
        assert(magnus_route_matches(&route, &request, ip));
        memcpy(request.host, "[2001:0db8::0001]:9090", sizeof("[2001:0db8::0001]:9090"));
        assert(!magnus_route_matches(&route, &request, ip));
    }

    /* --- 2.46.0 cross red-team: route spec 1024B ceiling parity with
     * trusted_proxies (8 full-length mapped-IPv6 source_cidr conditions +
     * name + action, plus exact 1023B accepted / 1024B rejected boundary) --- */
    {
        char spec[1100];
        size_t off = 0;
        for (int i = 0; i < 8; i++) {
            off += (size_t) snprintf(
                spec + off, sizeof(spec) - off,
                "source_cidr=0000:0000:0000:0000:0000:ffff:198.51.100.%d/128; ",
                100 + i);
        }
        off += (size_t) snprintf(spec + off, sizeof(spec) - off,
                                 "name=long_ipv6_route_name; action=deny");
        assert(off > 512 && off < 1024);
        assert(magnus_route_parse(spec, &route, error, sizeof(error)));
        assert(route.condition_count == 8);
        assert(route.name_set
               && strcmp(route.name, "long_ipv6_route_name") == 0);
        assert(route.action == MAGNUS_ROUTE_ACTION_DENY);

        /* Exact 1023B accepted vs 1024B rejected boundary (using valid
         * padding spaces before `action=deny`). */
        memset(spec, ' ', 1023);
        memcpy(spec, "path_prefix=/a;", 15);
        memcpy(spec + 1023 - 11, "action=deny", 11);
        spec[1023] = '\0';
        assert(strlen(spec) == 1023);
        assert(magnus_route_parse(spec, &route, error, sizeof(error)));
        assert(route.condition_count == 1
               && route.action == MAGNUS_ROUTE_ACTION_DENY);

        memset(spec, ' ', 1024);
        memcpy(spec, "path_prefix=/a;", 15);
        memcpy(spec + 1024 - 11, "action=deny", 11);
        spec[1024] = '\0';
        assert(strlen(spec) == 1024);
        assert(!magnus_route_parse(spec, &route, error, sizeof(error)));
        assert(strstr(error, "too long") != NULL);
    }

    return 0;
}
