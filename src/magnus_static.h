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
#include "magnus_http.h"
#include "magnus_phase.h"
#include "magnus_policy.h"
#include "magnus_route.h"

#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

/* Document root fd (O_DIRECTORY), or -1 if no root is configured. */
extern int magnus_root_fd;

/* RT-167: refuse directories explicitly. An implicit index would
 * serve a second URI without running the index URI's route/ACL checks.
 * The built-in H1 JSON endpoint "/" still takes precedence. */
#define MAGNUS_STATIC_DIRECTORY (-2)

/* RT-175: local resource/descriptor exhaustion (EMFILE/ENFILE/ENOMEM/
 * ENOBUFS, or an opened fd past MAGNUS_MAX_FDS) while opening a static
 * file or upstream/CGI socket. Kept distinct from -1 (404 Not Found for
 * static opens, 502 Bad Gateway for upstream connects) so H1/H2/H3
 * callers answer 503 Service Unavailable, charge 5xx instead of 4xx,
 * and avoid falsely tripping upstream passive health checks on local
 * fd exhaustion. */
#define MAGNUS_STATIC_UNAVAILABLE (-3)
#define MAGNUS_CONNECT_UNAVAILABLE (-2)

static inline bool
magnus_errno_resource_exhausted(int err)
{
    return err == EMFILE || err == ENFILE || err == ENOMEM || err == ENOBUFS;
}

/* Resolves `target` (a request path, e.g. "/index.html", query string
 * and all -- see the .c definition for the exact traversal-safety
 * rules) against `root_override` if non-NULL, or magnus_root_fd
 * otherwise, and returns an open, read-only fd for it plus its
 * metadata, MAGNUS_STATIC_DIRECTORY for a directory,
 * MAGNUS_STATIC_UNAVAILABLE on local fd/memory exhaustion (503), or -1
 * if it doesn't resolve to a regular file the chosen root can safely
 * serve (404). `root_override` (roadmap 1b: a matched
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
 * extension is unrecognized or absent. Never fails. `path` may be a full
 * request target -- the query string is not part of the resource's name
 * and is not read (cycle2031 RT-129). */
const char *magnus_content_type(const char *path);

/* cycle2031 RT-129: what this request's `Range` field means for a static
 * file of `size` bytes, for every protocol. Wraps
 * magnus_http_parse_range() (src/magnus_http.h, which owns the grammar
 * and the satisfiability arithmetic) with the three decisions that are
 * about the REQUEST rather than the range-set, and that HTTP/1.1,
 * HTTP/2 and HTTP/3 must therefore all take identically:
 *
 *   - Method. RFC 9110 14.2: GET is the only method this specification
 *     defines range handling for, so HEAD -- and anything else that ever
 *     reaches static dispatch -- ignores Range and gets the ordinary
 *     200 with the complete Content-Length. `head_only` is the caller's
 *     own already-computed HEAD flag, passed in rather than re-derived,
 *     so a protocol cannot disagree with itself about what it is
 *     answering.
 *
 *   - If-Range. RFC 9110 13.1.5 honours a Range only when the If-Range
 *     validator matches the selected representation. Cycle1831 RT-143
 *     made that an evaluation rather than a refusal: `validators` is the
 *     file's own published ETag/Last-Modified pair (NULL from a caller
 *     that publishes neither, which keeps the pre-RT-143 answer -- no
 *     validator can match, so the Range is ignored), and the verdict
 *     itself is magnus_if_range_matches() (src/magnus_http.h), which
 *     owns the strong-comparison rules and the reason an entity-tag
 *     If-Range against this server's own weak tag still cannot match.
 *     Answering 206 to a request whose If-Range we cannot evaluate would
 *     be the one genuinely unsafe reading: the client is saying "only
 *     send me a piece if it is still the same document", and we do not
 *     know whether it is.
 *
 *     Note what this decision is NOT: the four status-bearing
 *     preconditions (If-Match, If-Unmodified-Since, If-None-Match,
 *     If-Modified-Since) are decided by magnus_evaluate_preconditions()
 *     BEFORE this function is reached, because 13.2.2 orders them ahead
 *     of If-Range -- a failed If-Match is a 412 whatever the Range says,
 *     and a satisfied If-None-Match is a 304 even when the Range is
 *     unsatisfiable.
 *
 *   - Duplicate `Range` fields. Two Range fields on one request is an
 *     ambiguity, not a range-set, and resolving it by silently taking
 *     the first is how a gateway and its origin come to disagree about
 *     which bytes a response holds. Ignored (whole representation),
 *     fail-open to correctness rather than to a guess.
 *
 * `first`/`last` are inclusive offsets, written only for
 * MAGNUS_RANGE_SINGLE (and zeroed otherwise, so no caller can read a
 * stale offset). Defined in magnus.c for the same reason
 * magnus_route_decide() is -- magnus_quic.c reaches it across this
 * header, the other two protocols inline. */
magnus_range_result_t magnus_static_range(const magnus_http_request_t *parsed,
                                          bool head_only, long long size,
                                          const magnus_file_validators_t *validators,
                                          long long *first, long long *last);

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
    bool overrides_healthz;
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
 * names (false if absent/malformed/UNVERIFIABLE, meaning "no sticky
 * preference"), or encode a fresh one naming the endpoint a request
 * actually landed on.
 *
 * Cycle1231 RT-138: the value is `<index:2hex>-<nonce:16hex><mac:16hex>`
 * and the mac is keyed by a server secret, so a client can no longer pin
 * itself to a backend of its choosing by inventing a prefix. A value that
 * does not verify is ignored and the request load-balances normally --
 * never an error response. magnus.c's own magnus_decode_affinity_cookie()
 * doc comment carries the format, the threat it closes, the deliberate
 * lack of old-format compatibility, and the secret's validity scope
 * across restarts, rolling replacement and `--workers N`. `magnus_cluster_select_sticky()` (src/magnus_policy.h) and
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
/* RT-208: carry the lowest advertised max with the socket across
 * clients and protocols, including responses that omit Keep-Alive. */
#define MAGNUS_POOL_MAX_REQUESTS_PER_CONNECTION 100
int magnus_pool_checkout(size_t endpoint_index, unsigned *out_requests_served,
                         unsigned *out_limit,
                         SSL **out_tls);
void magnus_pool_checkin(size_t endpoint_index, int fd,
                         unsigned requests_served, unsigned limit, SSL *tls);

/* Shared operational state & helpers exposed for HTTP/3 parity
 * (magnus_quic.c): drain flag, shared per-client-IP rate-limit bucket,
 * request ID + access-log/metrics recording, and TLS-upstream I/O so
 * HTTP/3 enforces the exact same admission, observability, and TLS-
 * upstream rules as HTTP/1.1 and HTTP/2 without duplicating state. */
bool magnus_is_draining(void);
/* Admission check against the shared per-client-IP bucket table. The
 * clock is read *inside* (magnus_now_ms(), CLOCK_MONOTONIC) as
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
typedef struct {
    char seconds[11]; /* decimal uint32_t plus terminator, empty on success */
} magnus_retry_after_t;

bool magnus_rate_allow_client_steady(magnus_client_ip_t address,
                                     magnus_retry_after_t *retry);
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

/* RFC 9110 9.2.2 idempotency, as a reverse proxy needs it: whether
 * sending this method's request a second time can be assumed to leave
 * the origin in the same state as sending it once. GET/HEAD/PUT/DELETE/
 * OPTIONS/TRACE qualify; POST and PATCH do not, and neither does any
 * other spelling -- an unrecognized method token (including a lowercase
 * spelling of a known one) is treated as non-idempotent, which is the
 * only safe direction for a gateway that must decide whether to replay
 * a request it has already handed to an upstream. */
static inline bool
magnus_method_idempotent(const char *method)
{
    return strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0
        || strcmp(method, "PUT") == 0 || strcmp(method, "DELETE") == 0
        || strcmp(method, "OPTIONS") == 0 || strcmp(method, "TRACE") == 0;
}

/* Cycle2231 RT-133: may a failed proxy attempt be retried against
 * another endpoint, or must it end right here with a status of its own?
 * Shared by all three protocols' give-up paths (magnus_proxy_connect_
 * failed(), magnus_h2_proxy_connect_failed(), magnus_quic_proxy_fail())
 * so one rule covers H1/H2/H3 instead of three that drifted apart.
 *
 * `request_written` is the whole question. While it is false nothing of
 * this request has reached any upstream -- a refused connect(), a failed
 * TLS handshake, a selection that produced no endpoint -- and retrying
 * elsewhere is exactly what the attempt budget exists for, unchanged
 * from before RT-133. Once it is true the upstream has already been
 * handed (part of) the request, so a retry is a *replay*: the origin may
 * have acted on it, and this gateway cannot tell whether it did. Only
 * one shape of replay is provably harmless, and it is the one real
 * deployments actually need -- the stale pooled keep-alive race, where
 * the FIN this attempt just read was already queued by the origin's own
 * idle timeout before the request arrived, so the request was never
 * processed at all:
 *
 *   - pooled_connection: the attempt rode a connection out of
 *     magnus_upstream_pool (requests_served > 0 -- a pooled connection
 *     has by definition served at least one request already), not a
 *     freshly connected socket. A *fresh* connection that accepted the
 *     request and then closed with no response is a broken origin, not a
 *     race, and retrying it only doubles the client's wait.
 *   - request_replayable: the request block this gateway still holds is
 *     byte-for-byte what the failed attempt put on the wire, and sending
 *     it again is defined to be harmless -- an idempotent method
 *     (magnus_method_idempotent(), above) carrying no body. Bodyless is
 *     required, not merely convenient: H1 releases its per-attempt body
 *     buffer the moment the body is on the wire
 *     (magnus_handle_upstream()'s own free), so a replay there would
 *     resend the header block -- its Content-Length and all -- with no
 *     body behind it and hang the retried attempt for a full read
 *     timeout. The condition is uniform across protocols so the rule
 *     means the same thing on all three, even where one of them happens
 *     to still hold the body.
 *
 * Anything else ends immediately with its caller's own give-up status
 * and exactly one passive-health failure recorded for the endpoint that
 * failed -- never two, which is what a retry that cannot work used to
 * charge the cluster for one client request. */
static inline bool
magnus_proxy_retry_permitted(bool request_written, bool pooled_connection,
                             bool request_replayable)
{
    if (!request_written) return true;
    return pooled_connection && request_replayable;
}

/* Cycle1831 RT-145: true when a failed proxy attempt is a retryable
 * stale pooled keep-alive close -- a previously-used pooled socket
 * that closed before a single response byte arrived (and not a read
 * timeout). Because an origin closing an idle keep-alive socket at the
 * moment magnus checks it out is a routine TCP race rather than proof
 * that the endpoint is down, the caller defers charging passive health
 * (magnus_cluster_result(..., false)) and retries on a fresh TCP
 * connection instead of pulling another idle socket from the pool.
 * Without this, health_check_failure_threshold = 1 trips the circuit
 * breaker BEFORE the retry's magnus_cluster_select() runs, blackholing
 * a healthy single-endpoint cluster for the full cooldown and turning
 * a single keep-alive race into a burst of 502s. If the fresh retry
 * itself fails (or no endpoint is selectable), that attempt runs with
 * pooled_connection == false (or the fallback branch charges it) so a
 * genuinely dead endpoint still pays exactly one passive-health
 * failure. */
static inline bool
magnus_proxy_stale_pooled_retry(bool pooled_connection, bool is_timeout,
                                size_t header_accum, bool retry_permitted,
                                unsigned attempt, unsigned max_attempts)
{
    return pooled_connection && !is_timeout && header_accum == 0
        && retry_permitted && attempt < max_attempts;
}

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
