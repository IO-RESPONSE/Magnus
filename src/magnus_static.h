#ifndef MAGNUS_STATIC_H
#define MAGNUS_STATIC_H

/* magnus.c's own static-file-serving and built-in-text-response
 * (/healthz, /metrics) primitives, exposed (not `static`) for
 * magnus_quic.c's HTTP/3 request dispatch (roadmap Phase 4b/4c) to
 * reuse directly -- the same reasoning magnus_h2.h's own comment gives
 * for why HTTP/2's request dispatch lives inline in magnus.c instead of
 * magnus_h2.c: deep access to these internals is unavoidable. QUIC
 * cannot follow that same pattern (HTTP/2 piggybacks on the *existing*
 * per-fd magnus_connection_t; a QUIC connection has no fd of its own --
 * see src/magnus_quic.h), so this header is the boundary instead: magnus.c
 * still *owns* path resolution/traversal safety, MIME typing, and metrics
 * text generation -- every protocol agrees on them by construction
 * rather than each maintaining its own copy, but magnus_quic.c calls
 * them across a real translation unit boundary rather than inline. */

#include <openssl/ssl.h>

#include "magnus_config.h"
#include "magnus_phase.h"
#include "magnus_policy.h"
#include "magnus_route.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

/* Document root fd (O_DIRECTORY), or -1 if no root is configured. */
extern int magnus_root_fd;

/* Resolves `target` (a request path, e.g. "/index.html", query string
 * and all -- see the .c definition for the exact traversal-safety
 * rules) against `root_override` if non-NULL, or magnus_root_fd
 * otherwise, and returns an open, read-only fd for it plus its
 * metadata, or -1 if it doesn't resolve to a regular file the chosen
 * root can safely serve. `root_override` (roadmap 1b: a matched
 * action=static route's own `root=<path>` -- src/magnus_route.h) is a
 * plain directory path, opened fresh (O_DIRECTORY) on every call rather
 * than cached the way magnus_root_fd is, since it is not known until a
 * route actually matches and this codebase has no per-route fd table to
 * keep one warm in; NULL means "no route-level override applies, use
 * the process's own global document root" exactly as before this
 * parameter existed. Caller owns the returned fd. */
int magnus_open_static(const char *target, struct stat *metadata,
                       const char *root_override);

/* MIME type for `path`, by extension; a safe generic default when the
 * extension is unrecognized or absent. Never fails. */
const char *magnus_content_type(const char *path);

/* True once --admin-socket/admin_socket is configured -- /metrics is
 * withdrawn from every *public* listener (the main TCP one already,
 * roadmap 1e-4; the QUIC one too, roadmap 4c) once this is set, same
 * access-control boundary applied consistently across protocols.
 * /healthz is unaffected -- it stays public on every listener
 * regardless, since that is what a load balancer on the public port
 * needs to reach. */
extern bool magnus_admin_enabled;

/* Shared buffer size for rendering /metrics across HTTP/1.1, HTTP/2,
 * and HTTP/3 (cycle2031 F-13): kept in magnus_static.h so magnus.c and
 * magnus_quic.c cannot drift out of sync if the budget changes. */
#define MAGNUS_METRICS_BUFFER 16384

/* Renders the current Prometheus text-format /metrics body into `out`
 * (NUL-terminated, truncated rather than overflowed if it doesn't
 * fit -- see the .c definition). The one place every protocol's own
 * /metrics response (HTTP/1.1, HTTP/2, HTTP/3) gets its numbers from,
 * so they cannot drift into reporting different counts for the same
 * process. */
void magnus_build_metrics(char *out, size_t out_capacity);

/* The plain upstream cluster `--upstream`/`upstream=` configures --
 * what a literal "/proxy" path prefix dispatches to on every protocol,
 * HTTP/3's own proxy dispatch (roadmap 4d) included, and also what a
 * matched `route` table entry's own action=proxy dispatches to (roadmap
 * 4f) -- there is only ever this one cluster; a route match decides
 * *whether* and *what path* to forward, never a different upstream of
 * its own (matching magnus_proxy_pick_and_start()'s identical h1/h2
 * behavior). `magnus_upstream_enabled` is `magnus_cluster.count > 0`,
 * kept as its own flag (not recomputed from the count each time) for
 * the same reason every other protocol's own dispatch already reads it
 * that way. */
extern magnus_cluster_t magnus_cluster;
extern bool magnus_upstream_enabled;

/* The `route` table (roadmap 4f for HTTP/3; host/path-prefix/method/
 * header/header_prefix/cookie/query/source-CIDR matching -- see
 * src/magnus_route.h) every protocol evaluates in file order, first
 * match wins, ahead of falling through to the literal "/proxy" prefix
 * and static-file dispatch. `magnus_route_count` entries are valid in
 * `magnus_routes[]`; the array itself is sized (MAGNUS_CONFIG_MAX_ROUTES,
 * src/magnus_config.h) only where it is actually defined, magnus.c --
 * declared here as an incomplete array type (valid C, just not
 * `sizeof`-able from this translation unit, which magnus_quic.c never
 * needs to do since it only ever indexes up to magnus_route_count). */
extern magnus_route_t magnus_routes[];
extern size_t magnus_route_count;

/* Roadmap 1e-6+ (dispatch generalization): the route-matching decision
 * magnus_dispatch_request() (HTTP/1.1) and magnus_h2_dispatch() (h2) each
 * used to run as their own separate, hand-copied ~25-line loop over
 * magnus_routes[] -- identical in every respect but syntax, since both
 * always evaluate the exact same magnus_route_t[] against the exact same
 * magnus_http_request_t shape (the "common internal request model" 1e-2's
 * own comment already established for the request side; this is that
 * same convergence applied to the routing *decision*). This struct plus
 * magnus_route_decide() below is that loop, deduplicated: one routing
 * decision both dispatch paths now call, so a future change to route-
 * matching precedence, a new action type, or the literal "/proxy"
 * prefix's own interaction with it never again needs to be kept in sync
 * by hand across two copies.
 *
 * Every route action this project has ever added is decided here
 * regardless of whether the calling protocol actually acts on it --
 * magnus_h2_dispatch() has no branch for action=fastcgi/scgi/uwsgi
 * (Phase 2 additions that arrived after 1e shipped, HTTP/1.1-only
 * capabilities to date) -- it simply never reads is_fastcgi_route/
 * is_scgi_route/is_uwsgi_route/their forward_path fields, exactly as if
 * this function did not compute them at all: a pre-existing gap this
 * refactor deliberately leaves exactly as it found it rather than
 * silently growing h2's own capabilities as a side effect of a pure
 * dispatch-decision extraction.
 *
 * Cross-review M-7 finished the job: magnus_quic_http_dispatch()
 * (Phase 4, HTTP/3) carried this identical loop a third time, in
 * magnus_quic.c, and 1e-6+ left it there because sharing the decision
 * meant exporting it across the magnus.c/magnus_quic.c translation-unit
 * boundary. That boundary is precisely what this header already is (see
 * its own top-of-file comment), so the struct now lives here and the
 * function is declared below -- HTTP/3 calls the same
 * magnus_route_decide() HTTP/1.1 and HTTP/2 do, and the three copies
 * are one. HTTP/3 reads is_grpc_route/is_fastcgi_route/is_scgi_route/
 * is_uwsgi_route exactly as it read its own former flags (it collapsed
 * the latter three into a single "CGI family" bool, which is just the
 * `||` of them) and, like h2, simply never reads the forward_path
 * fields of the actions it does not implement. */
typedef struct {
    bool is_proxy_route;
    bool is_grpc_route;
    bool is_fastcgi_route;
    bool is_scgi_route;
    bool is_uwsgi_route;
    bool route_denied;
    bool cache_route_enabled;
    /* Always non-NULL: parsed->target itself when no proxy route (literal
     * "/proxy" prefix or a matched action=proxy route) applies, so a
     * caller that only ever reads this field when is_proxy_route is true
     * never needs its own separate default. */
    char literal_target[MAGNUS_HTTP_NORMALIZED_MAX];
    const char *proxy_forward_path;
    const char *fastcgi_forward_path;
    const char *scgi_forward_path;
    const char *uwsgi_forward_path;
    /* NULL unless a matched action=static route also set `root=` --
     * roadmap 1b's per-route document-root override. */
    const char *static_route_root;
    /* Index into magnus_routes[] of the route that matched, or
     * MAGNUS_PHASE_ROUTE_NONE (-1) when none did. The matched-route
     * *identifier* the shared AUTH request view carries
     * (magnus_request_t::route_index, src/magnus_phase.h) -- the fallback
     * identifier, used whenever the matched route carries no `name=` of
     * its own: its position in the configured list, which is exactly the
     * order magnus_route_decide() evaluates them in and first-match-wins
     * over. See route_name just below for the preferred one.
     *
     * Stays MAGNUS_PHASE_ROUTE_NONE for the two non-list outcomes:
     * `skip_routing` (HTTP/1.1's admin channel) and the literal "/proxy"
     * mount prefix, which sets is_proxy_route ahead of the list without
     * any configured route matching. Both really are "no configured
     * route", and conflating either with route 0 would hand a policy
     * hook the wrong identifier in exactly the cases it is least able to
     * check. */
    int route_index;
    /* The matched route's `name=` (magnus_route_t::name), or NULL when
     * either no route matched or the matched one carries no name -- the
     * *preferred* half of the identifier pair above (cycle2031 auth
     * follow-up). A name is stable across config edits in a way an index
     * is not: inserting a route above a named one moves its index but not
     * its name, so a policy keyed on the name keeps deciding about the
     * same route. Points straight into magnus_routes[], which lives for
     * the life of the process, so no copy is needed here; the shared AUTH
     * view does copy it (magnus_request_t::route_name). */
    const char *route_name;
} magnus_route_decision_t;

/* `skip_routing` is the one caller-specific input: true only for
 * HTTP/1.1's admin channel (a plain, non-TLS Unix socket whose own file
 * permissions already gate access), which skips both the literal
 * "/proxy" prefix and the magnus_routes[] loop entirely; HTTP/2 and
 * HTTP/3 always pass false (neither protocol can ever be the admin
 * channel). Returns false only when the request is a literal "/proxy"
 * mount escape that magnus_http_literal_proxy_target() refuses
 * (cycle2124 F-1) -- every caller answers that with 400.
 *
 * Defined in magnus.c, not magnus_route.c: it reads magnus.c's own
 * magnus_routes[]/magnus_route_count/magnus_upstream_enabled globals,
 * and magnus_route.c is also linked into magnusd/magnusctl and five
 * unit/fuzz binaries that define none of them. */
bool magnus_route_decide(const magnus_http_request_t *parsed,
                         magnus_client_ip_t client_address, bool skip_routing,
                         magnus_route_decision_t *out);

/* Real IP (roadmap 2b), exposed here for the identical reason
 * magnus_routes[]/magnus_route_count just above are: config state
 * magnus.c owns and populates once at startup (magnus_apply_config()),
 * read (never written) by magnus_quic.c's own HTTP/3 dispatch --
 * magnus_realip_is_trusted()/magnus_realip_resolve_headers() themselves
 * already have real prototypes in src/magnus_realip.h, which
 * magnus_quic.c includes directly; only the trust-list data itself,
 * with no natural header of its own, needs exposing here.
 * `magnus_trusted_proxy_count` entries are valid in
 * `magnus_trusted_proxies[]`, sized (MAGNUS_CONFIG_MAX_TRUSTED_PROXIES,
 * src/magnus_config.h) only where it is actually defined, magnus.c. */
extern magnus_cidr_t magnus_trusted_proxies[];
extern size_t magnus_trusted_proxy_count;

/* Resolves cluster endpoint `index` (`magnus_cluster`'s own indexing)
 * to a connectable IPv4 address, or false if `index` is out of range or
 * the endpoint is a not-yet-resolved hostname (roadmap 1c) with no
 * address available yet. */
bool magnus_endpoint_sockaddr(size_t index, struct sockaddr_in *out);

/* The one epoll instance every fd in this process is registered
 * against -- an HTTP/3 proxy dispatch's own upstream connection fd
 * (roadmap 4d) included, despite the QUIC connection that owns it
 * having no fd of its own. Set once, early in main(), well before any
 * QUIC traffic can arrive. */
extern int magnus_global_epoll_fd;

/* Session affinity (roadmap 4h for HTTP/3): the MAGNUS_AFFINITY cookie
 * codec every protocol's own proxy dispatch shares -- decode a
 * returning client's cookie value into the cluster endpoint index it
 * names (false if absent/malformed, meaning "no sticky preference"),
 * or encode a fresh one naming the endpoint a request actually landed
 * on. `magnus_cluster_select_sticky()` (src/magnus_policy.h) and
 * `magnus_proxy_sanitize_response_headers()`'s own `affinity_key`
 * parameter (src/magnus_proxy.h, already the place every protocol's
 * proxy response emits the resulting Set-Cookie) are the other two
 * pieces of this same mechanism -- neither needed exposing here, both
 * already public. */
bool magnus_decode_affinity_cookie(const char *cookie, size_t *out_index);
void magnus_encode_affinity_cookie(char *out, size_t out_capacity,
                                   size_t endpoint_index);

/* Idle upstream connection pool (roadmap 4j for HTTP/3), keyed by
 * cluster endpoint -- one shared pool, not one per protocol, since it
 * is indexed by which *endpoint* a connection belongs to, never by
 * which client connection or protocol asked for it (the same reasoning
 * magnus_h2_proxy_connect_endpoint()'s own comment gives for reusing
 * this unmodified on the h2 side). `magnus_pool_checkout()` returns a
 * still-live, reusable fd for `endpoint_index` if one is idle (-1 if
 * not, meaning "open a fresh connection instead" exactly as if pooling
 * did not exist), also filling in how many requests that connection has
 * already served. `magnus_pool_checkin()` returns a finished
 * connection's fd to the idle pool if it still has budget left
 * (MAGNUS_POOL_MAX_REQUESTS_PER_CONNECTION, magnus.c-internal), or
 * simply closes it -- caller must have already cleared its own
 * *_upstream_owner[]/epoll registration for `fd` first, since idle
 * connections are deliberately not registered with epoll at all.
 * `out_tls` (roadmap 1a-2, TLS-upstream connection support) receives the
 * checked-out connection's live TLS session for a TLS upstream endpoint,
 * or NULL for a plain-TCP one; magnus_quic.c's own HTTP/3 proxy dispatch
 * always passes NULL here (that path is not TLS-upstream-aware in this
 * increment -- see docs/development-roadmap.md), which is safe: a TLS
 * slot is simply never handed to a NULL-out_tls caller (see
 * magnus_pool_checkout()'s own magnus.c-side comment for exactly what
 * happens to it instead). Passing a live SSL* into magnus_pool_checkin()
 * for an endpoint that is not itself TLS should never happen and is not
 * specially guarded against -- callers only ever pass back what
 * magnus_pool_checkout() itself handed them. */
int magnus_pool_checkout(size_t endpoint_index, unsigned *out_requests_served,
                         SSL **out_tls);
void magnus_pool_checkin(size_t endpoint_index, int fd,
                         unsigned requests_served, SSL *tls);

/* Shared operational state & helpers exposed for HTTP/3 parity
 * (magnus_quic.c): drain flag, shared per-client-IP rate-limit bucket,
 * request ID + access-log/metrics recording, and TLS-upstream I/O so
 * HTTP/3 enforces the exact same admission, observability, and TLS-
 * upstream rules as HTTP/1.1 and HTTP/2 without duplicating state. */
bool magnus_is_draining(void);
/* Admission check against the shared per-client-IP bucket table. The
 * clock is read *inside* (magnus_steady_seconds(), CLOCK_MONOTONIC) as
 * of cycle0831, so no caller can feed this one table a second timeline:
 * mixing a wall-clock second with a monotonic one here would make the
 * token bucket see an arbitrary elapsed time and refill to full burst,
 * i.e. switch rate limiting off.
 *
 * cycle2231: the bucket is keyed on the family-tagged client identity
 * (src/magnus_ipaddr.h). An IPv4 client keys on its own 4 bytes exactly
 * as before; an IPv6 client -- which this engine only ever sees through
 * a trusted L4 balancer's PROXY preamble -- keys on its /64 prefix
 * rather than its full 128 bits, because a single IPv6 host is normally
 * handed a whole /64 and can source a fresh address per request from
 * it: per-address buckets would both exempt it from rate limiting
 * outright and let it churn the bounded 1024-entry table, evicting
 * other clients' buckets. Before this, every IPv6 client shared the
 * balancer's single bucket, so one of them could exhaust the limit for
 * every client behind that balancer. */
bool magnus_rate_allow_client_steady(magnus_client_ip_t address);
/* cycle1031: the cycle0831 `magnus_rate_allow_client(addr, time_t now)`
 * shim that took and discarded a wall-clock `now` for HTTP/3's own two
 * call sites is gone -- src/magnus_quic.c is on the steady clock now
 * (see magnus_quic_steady_seconds() there), so every protocol calls the
 * one *_steady entry point above directly and no call site computes a
 * second this table never reads. */
void magnus_generate_request_id(char out[33]);
/* cycle0431: `forwarded_unresolved` is this request's own
 * magnus_realip_resolve_headers_observed() answer (src/magnus_realip.h) --
 * true when it carried a `Forwarded` field from a trusted peer that
 * resolved no hop. It only renders the access log's trailing
 * `forwarded_unresolved=1` field; the /metrics counter is incremented by
 * the resolver itself, so a caller that forgets to thread this through
 * loses a log field and never a count. */
void magnus_record_request_result(const char *request_id,
                                  magnus_client_ip_t client_address,
                                  const char *method, const char *target,
                                  unsigned status, double latency_ms,
                                  bool forwarded_unresolved);

SSL *magnus_upstream_tls_new(size_t endpoint_index, const char *address,
                             int fd);
int magnus_upstream_tls_handshake(int epoll_fd, int fd, SSL *tls);
ssize_t magnus_upstream_socket_read(int fd, SSL *tls, void *buffer,
                                    size_t length);
ssize_t magnus_upstream_socket_write(int fd, SSL *tls, const void *buffer,
                                     size_t length);

/* Upstream epoll event fatality predicate shared across every upstream
 * path (H1 proxy, WebSocket relay, H2 proxy, gRPC, FastCGI, SCGI,
 * uwsgi, and H3 proxy): EPOLLERR is always fatal, while EPOLLHUP is
 * fatal only once EPOLLIN is absent so buffered response bytes (e.g.
 * clean close-delimited SCGI/uwsgi/HTTP responses where the peer wrote
 * and immediately closed) are drained before treating hangup as error. */
static inline bool
magnus_upstream_event_fatal(uint32_t flags)
{
    return (flags & EPOLLERR) != 0
        || ((flags & EPOLLHUP) != 0 && (flags & EPOLLIN) == 0);
}

#endif
