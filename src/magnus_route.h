#ifndef MAGNUS_ROUTE_H
#define MAGNUS_ROUTE_H

#include "magnus_http.h"
#include "magnus_ipaddr.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>

/* How many conditions a single route may combine (all ANDed together).
 * Generous for the compact single-line DSL magnus_route_parse() reads;
 * nothing about the matcher itself needs a higher bound. */
#define MAGNUS_ROUTE_MAX_CONDITIONS 8

/* Longest `name=` a route may carry, NUL included. 64 because the name is
 * an operator-chosen *identifier*, not a description: it is what a policy
 * hook keys on and what shows up in a report, so it wants to be short
 * enough to read at a glance and long enough to stay unambiguous across a
 * few hundred routes. */
#define MAGNUS_ROUTE_NAME_MAX 64

typedef enum {
    MAGNUS_ROUTE_MATCH_HOST,
    MAGNUS_ROUTE_MATCH_PATH_PREFIX,
    MAGNUS_ROUTE_MATCH_METHOD,
    MAGNUS_ROUTE_MATCH_HEADER,
    MAGNUS_ROUTE_MATCH_COOKIE,
    MAGNUS_ROUTE_MATCH_QUERY,
    MAGNUS_ROUTE_MATCH_SOURCE_CIDR,
    /* Like HEADER, but a case-insensitive *prefix* match on the header's
     * value rather than an exact one (roadmap 2c-4) -- added specifically
     * because HEADER's exact match cannot usefully express "route gRPC
     * traffic": a real gRPC request's content-type is "application/grpc"
     * with an optional codec suffix the client itself chooses
     * ("+proto"/"+json"/...), so a fixed exact value can never cover
     * every real request. `header_prefix:content-type=application/grpc`
     * matches all of them; not gRPC-specific in the matcher itself
     * (general prefix matching on any header), the way this codebase's
     * other conditions are never narrower than the mechanism actually
     * needs to be. */
    MAGNUS_ROUTE_MATCH_HEADER_PREFIX
} magnus_route_match_kind_t;

typedef struct {
    magnus_route_match_kind_t kind;
    /* Field name for HEADER/HEADER_PREFIX/COOKIE/QUERY (the header name,
     * cookie name, or query parameter name being matched); unused
     * otherwise. */
    char key[64];
    /* Expected value for HOST/PATH_PREFIX/METHOD/HEADER/HEADER_PREFIX/
     * COOKIE/QUERY; unused for SOURCE_CIDR. */
    char value[192];
    /* Parsed prefix for SOURCE_CIDR; unused otherwise. Already
     * validated by magnus_route_parse(), and family-tagged since
     * cycle0031 -- an IPv6 `source_cidr=2001:db8::/32` is stored here
     * exactly the way an IPv4 one is, and matched against the request's
     * own family-tagged client identity (src/magnus_ipaddr.h). */
    magnus_cidr_t cidr;
} magnus_route_condition_t;

typedef enum {
    MAGNUS_ROUTE_ACTION_PROXY,
    MAGNUS_ROUTE_ACTION_DENY,
    MAGNUS_ROUTE_ACTION_STATIC,
    /* gRPC (roadmap 2c-1): relays to an HTTP/2-native upstream (a real
     * gRPC server, which HTTP/1.1 cannot speak to at all -- no trailers)
     * rather than the ordinary action=proxy path's HTTP/1.x upstream.
     * Only ever dispatched for an h2 client stream; an HTTP/1.1 request
     * matching this action is answered with an explicit error instead of
     * silently falling through to proxy/static (see
     * magnus_dispatch_request()). */
    MAGNUS_ROUTE_ACTION_GRPC,
    /* FastCGI dispatch (roadmap 5a-1/5a-2): relays to a FastCGI
     * application server (PHP-FPM et al.) over its own binary record
     * protocol -- a categorically different upstream protocol from the
     * ordinary action=proxy path's raw HTTP/1.x relay, the same
     * reasoning action=grpc already established its own dedicated
     * cluster/dispatch machinery for. HTTP/1.1 only; any method, with
     * or without a request body (5a-2 lifted 5a-1's original GET-only,
     * no-body restriction -- see magnus_fastcgi_build_request()'s own
     * doc comment in magnus.c). */
    MAGNUS_ROUTE_ACTION_FASTCGI,
    /* SCGI dispatch (roadmap 5b-1): relays to an SCGI application
     * server over its own netstring-framed header block + raw-body
     * protocol -- a categorically different upstream protocol from
     * both action=proxy's raw HTTP/1.x relay and action=fastcgi's own
     * binary record framing, the same reasoning each of those already
     * established its own dedicated cluster/dispatch machinery for.
     * HTTP/1.1 only; any method, with or without a request body (SCGI
     * requires a CONTENT_LENGTH header on every request regardless, so
     * unlike action=fastcgi's own original 5a-1 GET-only first cut,
     * there is no natural narrower restriction to start from here --
     * see magnus_scgi_build_request()'s own doc comment in magnus.c). */
    MAGNUS_ROUTE_ACTION_SCGI,
    /* uwsgi dispatch (roadmap 5c-1): relays to a real uWSGI application
     * server over the "uwsgi" wire protocol -- a third categorically
     * different upstream protocol, same reasoning action=fastcgi/
     * action=scgi already established their own dedicated dispatch
     * machinery for. HTTP/1.1 only; any method, with or without a
     * request body, and connect/read timeout enforcement, both
     * included from this protocol's own first cut -- the same
     * deliberately wider-than-FastCGI's-original-5a-1 scope
     * action=scgi already chose, for the identical reasons. */
    MAGNUS_ROUTE_ACTION_UWSGI
} magnus_route_action_t;

typedef struct {
    magnus_route_condition_t conditions[MAGNUS_ROUTE_MAX_CONDITIONS];
    size_t condition_count;
    magnus_route_action_t action;
    /* Reverse-proxy response cache (roadmap 2d-1), opt-in per route via a
     * `cache=on` modifier -- parsed and validated (requires action=proxy)
     * by magnus_route_parse(), consumed by magnus_proxy_pick_and_start()/
     * magnus_h2_proxy_start() in magnus.c. Defaults to false (every route
     * that never mentions `cache=` at all): caching is never applied to a
     * proxy route automatically -- caching a route that assumes every
     * response is unique (session-bound APIs, mutating endpoints, etc.)
     * would be a correctness bug, not just a missed optimization, so it
     * requires a deliberate opt-in; see magnus_cache.h's own top comment
     * on why explicit opt-in matters here, not just convenience. */
    bool cache_enabled;
    /* Roadmap 1b: per-route document-root override, opt-in per route via
     * a `root=<path>` modifier -- parsed and validated (requires
     * action=static, the same "requires" pairing cache_enabled already
     * establishes for action=proxy) by magnus_route_parse(), consumed by
     * magnus_dispatch_request()/magnus_h2_dispatch()/
     * magnus_quic_http_dispatch() in magnus.c/magnus_quic.c: a matched
     * action=static route with root_set overrides the process's global
     * --root/`root=` document root for just that request, falling back
     * to the global root exactly as before whenever no route matches or
     * the matched one never set `root=`. Directory-existence validation
     * (like the global root's own) happens in magnus_config.c at parse
     * time, not here -- this parser stays filesystem-free on purpose
     * (tests/fuzz-route.c fuzzes it directly). `root` itself is only
     * meaningful when `root_set` is true; both are zero-valued (false /
     * empty string) for every route that never mentions `root=`. */
    bool root_set;
    char root[256];
    /* Optional stable identifier for this route, set by the `name=`
     * modifier (cycle2031 auth follow-up). `name` is only meaningful when
     * `name_set` is true; both are zero-valued (false / empty string) for
     * every route that never mentions `name=`, which is every route in
     * every configuration written before this modifier existed -- those
     * keep being identified by their position in the list, exactly as
     * before.
     *
     * What it is for: the matched-route identifier the shared AUTH request
     * view carries (magnus_request_t::route_name / ::route_index,
     * src/magnus_phase.h). Without a name, that identifier is the route's
     * index in file order, which changes the moment a route is inserted
     * above it -- so a policy keyed on "route 3" silently starts deciding
     * about a different route after an unrelated edit. A name does not
     * move. Routes are still *evaluated* in file order and first match
     * still wins; naming changes nothing about matching.
     *
     * Validated by magnus_route_parse(): 1..MAGNUS_ROUTE_NAME_MAX-1 bytes,
     * first byte alphanumeric, the rest alphanumeric or one of `_`, `-`,
     * `.`. Uniqueness across routes cannot be checked here (this parser
     * sees one route at a time) and is enforced by magnus_config.c's own
     * `route` handler, which refuses a configuration with two routes of
     * the same name. */
    bool name_set;
    char name[MAGNUS_ROUTE_NAME_MAX];
} magnus_route_t;

/* True iff `name` is a syntactically valid route name: 1..
 * MAGNUS_ROUTE_NAME_MAX-1 bytes, first byte [A-Za-z0-9], every further
 * byte [A-Za-z0-9_.-]. Exposed (rather than kept inside
 * magnus_route_parse()) so the duplicate-name check in magnus_config.c
 * and the unit tests validate against the one definition. Deliberately
 * narrow: a name reaching an operator's policy file, a log line and a
 * report should not be able to carry whitespace, a `;`/`=` that the route
 * DSL itself uses as a separator, a control byte, or a non-ASCII
 * look-alike. */
bool magnus_route_name_valid(const char *name);

/* Parses one `route = ...` config value into `out`: semicolon-separated
 * conditions (each `key=value`, or `key:subkey=value` for header/
 * header_prefix/cookie/query, which need a field name as well as an
 * expected value) plus exactly one `action=proxy|deny|static|grpc|fastcgi|scgi|uwsgi`, plus
 * an optional `cache=on|off` modifier (roadmap 2d-1; only valid alongside
 * `action=proxy` -- see magnus_route_t's own `cache_enabled` field),
 * an optional `root=<path>` modifier (roadmap 1b; only valid alongside
 * `action=static` -- see magnus_route_t's own `root`/`root_set` fields)
 * and/or an optional `name=<identifier>` modifier (cycle2031 auth
 * follow-up; valid with every action -- see magnus_route_t's own
 * `name`/`name_set` fields),
 * in any order, combinable up to MAGNUS_ROUTE_MAX_CONDITIONS. A route with
 * zero conditions is valid and matches every request -- a deliberate
 * catch-all, e.g. for a route whose only job is to be an explicit
 * default action.
 *
 * Recognized condition keys: host, path_prefix, method, header:<name>,
 * header_prefix:<name> (case-insensitive prefix match on the header's
 * value -- e.g. `header_prefix:content-type=application/grpc` matches
 * both "application/grpc" and "application/grpc+proto"), cookie:<name>,
 * query:<name>, source_cidr (value must be a.b.c.d/0-32 or an IPv6
 * prefix such as 2001:db8::/32 -- magnus_route_parse_cidr() below).
 *
 * Returns true on success with `out` fully populated. Returns false on
 * any malformed token, an unrecognized key, a value that overflows the
 * fixed field it would be stored in, more than MAGNUS_ROUTE_MAX_CONDITIONS
 * conditions, a missing/duplicate/invalid action, a duplicate/invalid
 * `cache=`, `cache=on` without `action=proxy`, a duplicate/empty/too-long
 * `root=`, `root=` without `action=static`, or a duplicate/syntactically
 * invalid `name=` (magnus_route_name_valid() above) -- writing a
 * human-readable reason into `error` (if non-NULL and error_capacity > 0)
 * in every failure case. A *duplicate* name across two routes is not
 * visible here and is rejected by magnus_config.c instead. */
bool magnus_route_parse(const char *value, magnus_route_t *out, char *error,
                        size_t error_capacity);

/* Parses one CIDR string into a family-tagged `magnus_cidr_t`
 * (src/magnus_ipaddr.h), zero-initializing `*out` first so no field is
 * ever left to chance. This is the sole validator behind both
 * `trusted_proxies`/`--trusted-proxies` and route `source_cidr=`.
 *
 * Accepted (cycle0031 added the second line; before it, an IPv6 prefix
 * was rejected outright and `source_cidr` deny rules simply could not
 * be written for IPv6 clients while `trusted_proxies` could not name an
 * IPv6 balancer):
 *
 *   a.b.c.d/0-32        -- IPv4, `is_ipv6 == false`. Bit for bit the
 *                          same parse as before: inet_pton(AF_INET) and
 *                          the same strtoul() prefix grammar, so no
 *                          existing configuration changes meaning.
 *   <ipv6>/0-128        -- IPv6, `is_ipv6 == true`. Any spelling
 *                          inet_pton(AF_INET6) accepts, which is to say
 *                          the compressed ("2001:db8::/32", "::/0",
 *                          "::1/128") and fully-expanded forms, in
 *                          either hex case. Stored as the 16 wire bytes,
 *                          so "2001:0DB8::" and "2001:db8::" are one
 *                          range and not two.
 *   ::ffff:a.b.c.d/N    -- IPv4-mapped (RFC 4291 4.2.2), N >= 96:
 *                          normalized to the IPv4 range it denotes,
 *                          a.b.c.d/(N-96). This mirrors
 *                          magnus_client_ip_from_v6(), which unmaps such
 *                          a *client* to plain IPv4: without the same
 *                          normalization here a `::ffff:10.0.0.0/104`
 *                          entry would parse and then match nothing at
 *                          all, since no client identity is ever
 *                          v4-mapped.
 *
 * Rejected, as a configuration error the operator sees at startup
 * ("invalid CIDR" / "'source_cidr' must be ...") rather than a value
 * that is silently truncated or silently unmatchable -- a
 * never-matching `action=deny` rule reads as protection and provides
 * none:
 *
 *   - no '/', an empty address half, an address half >= 64 bytes;
 *   - a prefix that is not a bare canonical decimal integer (`/+8`,
 *     `/0x8`, `/ 8`, `/-0`, `/00`, `/08`, `/032`, `/8x`, `/`), or is out
 *     of range for its family (`/33` on IPv4, `/129` on IPv6);
 *   - anything inet_pton() refuses: a bracketed `[2001:db8::]`, a
 *     trailing-garbage `2001:db8::zz`, `2001:db8:::1`, `10.0.0.1.5`;
 *   - a zone index (`fe80::1%eth0`, `fe80::1%25eth0`). A scope is a
 *     property of a local interface, not of a range a remote client can
 *     be judged against, and no client identity ever carries one
 *     (magnus_client_ip_text() never prints one); checked explicitly
 *     here rather than relying on inet_pton() refusing it;
 *   - an IPv4-mapped address with a prefix shorter than /96
 *     (`::ffff:0:0/95`), which would be a range straddling the boundary
 *     between the mapped space and the rest of IPv6 and so has no
 *     single-family meaning.
 *
 * Which family was written is decided by whether the address half
 * contains a ':' -- true of every IPv6 spelling and of no IPv4 one --
 * so an IPv6 typo is diagnosed as a bad IPv6 prefix rather than
 * silently retried as IPv4. */
bool magnus_route_parse_cidr(const char *text, magnus_cidr_t *out);

/* True if every one of `route`'s conditions matches `request` (vacuously
 * true if it has none). `client_ip` is the connection's peer address, used
 * for MAGNUS_ROUTE_MATCH_SOURCE_CIDR. HOST/METHOD/HEADER/HEADER_PREFIX/
 * COOKIE values are compared case-insensitively (HTTP header/method
 * conventions); QUERY is compared case-sensitively (query values are
 * opaque application data, not a protocol token). PATH_PREFIX is
 * case-sensitive on every action BUT action=deny, where it folds ASCII
 * case -- see the asymmetry paragraph below.
 *
 * PATH_PREFIX compares the *normalized* request target against the
 * normalized prefix -- percent-decoded, backslash folded to '/',
 * duplicate '/' merged, "."/".." resolved
 * (magnus_http_normalize_target(), src/magnus_http.h) -- so a route (an
 * `action=deny` above all) cannot be bypassed by sending an
 * equivalent-but-differently-spelled path that the upstream or
 * application framework resolves back to the protected one.
 *
 * PATH_PREFIX case semantics (cycle1831 RT-124, defect F1). The
 * comparison's case sensitivity is chosen per ACTION, not globally:
 *
 *   - action=proxy/static/grpc/fastcgi/scgi/uwsgi -- case-SENSITIVE,
 *     byte-exact, exactly as before. Paths are case-sensitive in RFC
 *     3986 and on every POSIX origin, and `path_prefix=/Assets` vs.
 *     `path_prefix=/assets` routed to two different upstreams is a
 *     distinction an operator is entitled to make.
 *   - action=deny -- ASCII case-INSENSITIVE
 *     (magnus_route_path_prefix_equal_ci(), src/magnus_route.c:
 *     locale-independent, 'A'..'Z' only, every byte >= 0x80 exact).
 *     A deny rule is a guard rather than a routing decision, and on the
 *     2.68.0 baseline `route = path_prefix=/admin; action=deny` was
 *     walked past by `/ADMIN`, `/Admin` and `/aDmIn` on H1 and TLS/H2
 *     alike -- relayed to the upstream (and cached, on a `cache=on`
 *     route) where a case-insensitive origin serves them as the
 *     protected /admin.
 *
 * The asymmetry is the point: folding a deny can only WIDEN what it
 * covers (`path_prefix=/Admin; action=deny` now denies `/admin` too),
 * which is fail-closed; not folding it lets the shift key bypass a
 * guard. The fold applies to the whole configured prefix, including any
 * tail past a '?' that a `path_prefix` happens to carry -- again the
 * widening direction. Nothing about route PRECEDENCE changes: the table
 * stays first-match-wins in file order, so a deny rule placed behind a
 * route that matches the same request is as unreachable as it ever was.
 *
 * HEADER/HEADER_PREFIX evaluate *every* occurrence of the named field
 * (magnus_http_header_next()) and hold if any one of them satisfies the
 * condition; COOKIE evaluates the request's combined cookie value, every
 * `Cookie:` field joined at full length. Both are cycle1031 H-2: matching
 * only the first occurrence's first 191 bytes made a condition --
 * `header:x-admin=1; action=deny` being the shape that matters -- evadable
 * by simply sending the field a second time, or splitting a cookie across
 * two fields, since everything downstream of the matcher combines them.
 * An exact HEADER comparison additionally refuses to match a value that
 * had to be truncated into its 191-byte slot (magnus_http_header_t::
 * value_truncated), so a 191-byte condition cannot be satisfied by the
 * first 191 bytes of a longer value.
 *
 * `client_ip` is the request's effective (real-IP-resolved) client
 * identity, family-tagged (src/magnus_ipaddr.h), and a `source_cidr=`
 * condition is a family-tagged prefix (magnus_route_parse_cidr()
 * above). The two are compared within one family and never across:
 * an IPv6 client matches an IPv6 `source_cidr` exactly as precisely as
 * an IPv4 client matches an IPv4 one, and matches no IPv4 prefix at all
 * -- not even `0.0.0.0/0` -- while an IPv4 client matches no IPv6
 * prefix, `::/0` included (magnus_cidr_contains()).
 *
 * Two bugs' worth of history sit behind that sentence. Before cycle2231
 * an IPv6 client arriving through a trusted L4 balancer was recorded as
 * the *balancer*, so `source_cidr=10.0.0.0/8; action=allow` on an
 * internal-only route matched the balancer's own address and admitted
 * every IPv6 client on the internet. cycle2231 fixed the identity but
 * left the grammar IPv4-only, so an `action=deny` rule could not be
 * written for an IPv6 source at all -- fail-closed for allow-lists,
 * silently inert for deny-lists. cycle0031 closed that second half by
 * tagging the prefix too; an IPv6 deny rule now fires in the engine and
 * no longer has to live on the balancer. */
bool magnus_route_matches(const magnus_route_t *route,
                          const magnus_http_request_t *request,
                          magnus_client_ip_t client_ip);

#endif
