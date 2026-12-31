#ifndef MAGNUS_PHASE_H
#define MAGNUS_PHASE_H

#include "magnus_ipaddr.h"
#include "magnus_http.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Request-processing phases, in the exact order every protocol's
 * admission path runs them:
 *
 *     INGRESS -> ROUTE -> AUTH -> RESPONSE -> LOG
 *
 * INGRESS, ROUTE and RESPONSE are *blocking* phases -- a hook returning
 * non-zero stops the pipeline right there and the caller must answer
 * with its own protocol's blocked response (500 "phase error") instead
 * of dispatching (INGRESS/ROUTE) or submitting (RESPONSE) the response
 * it was about to. That is what magnus_phase_admit() /
 * magnus_phase_admit_once() below express, and it is the single
 * contract all three protocols share.
 *
 * RESPONSE is blocking but *late*: it runs at the one point in each
 * protocol where the response's status and headers are fully decided
 * and nothing has been handed to the wire (HTTP/1.1) or to
 * nghttp2/nghttp3 (HTTP/2, HTTP/3) yet -- cycle1631. Blocking it after
 * that point would be meaningless (the client has already seen the
 * head), so every protocol runs it through magnus_phase_admit_once(),
 * which both guarantees exactly one invocation per request and
 * remembers a block, so the blocked 500 that replaces the response
 * cannot re-enter the hook. RESPONSE used to be observational and
 * HTTP/1.1-only (2.26.0); promoting it was the whole point of
 * cycle1631.
 *
 * LOG alone is observational: the response is already committed by the
 * time it runs, so a hook's return value is deliberately ignored
 * (magnus_phase_notify() below).
 *
 * AUTH is the authentication/authorization-policy hook point, and the
 * one cycle1631's follow-up round added (2.39.0 shipped the pipeline
 * with it still only described here, as "the future AUTH/POLICY hook
 * point"). It is blocking, and it sits between ROUTE and *every*
 * dispatch branch -- static file, cache, reverse proxy, gRPC,
 * FastCGI/SCGI/uwsgi, WebSocket upgrade, /healthz, /metrics -- which is
 * the property that makes it an admission point rather than an
 * observation one: a hook that blocks here has provably stopped the
 * request before any upstream socket, pooled leg or cache lookup is
 * touched, on all three protocols (tests/test-auth-phase.sh pins that
 * with a hit-counting upstream).
 *
 * Authentication and policy share one phase deliberately rather than
 * getting an enumerator each: they are one decision ("may this request
 * proceed?") taken by hooks that must run in a defined order, and
 * magnus_phase_register()'s `priority` already orders them (an
 * authentication hook at a lower priority runs before a policy hook at
 * a higher one, with the first non-zero return winning). A second
 * enumerator would only add a second place for a protocol to forget to
 * call -- which is exactly the failure mode cross-review H-1 found
 * (magnus_phase_run() wired only into the HTTP/1.1 dispatcher, so
 * h2/h2c/h3 bypassed every registered hook 100% of the time).
 *
 * Nothing registers an AUTH hook in a shipped build, so the phase runs
 * zero hooks and admits unconditionally: default behaviour is unchanged
 * by its existence, on every protocol. The deny *path* is what had to
 * exist identically in all three dispatchers ahead of the Auth/Policy
 * cells, and it now does. */
typedef enum {
    MAGNUS_PHASE_INGRESS = 0,
    MAGNUS_PHASE_ROUTE,
    MAGNUS_PHASE_AUTH,
    MAGNUS_PHASE_RESPONSE,
    MAGNUS_PHASE_LOG,
    MAGNUS_PHASE_COUNT
} magnus_phase_t;

/* Which wire protocol a request arrived on. Recorded in the shared
 * request view so a single registered hook serves all three without
 * having to know anything about how each protocol's own dispatcher is
 * built. MAGNUS_PROTOCOL_HTTP2 covers both TLS+ALPN "h2" and cleartext
 * h2c -- they share one dispatcher (magnus_h2_dispatch()), so they are
 * never distinguishable (nor meaningfully different) at this layer. */
typedef enum {
    MAGNUS_PROTOCOL_HTTP1 = 0,
    MAGNUS_PROTOCOL_HTTP2,
    MAGNUS_PROTOCOL_HTTP3
} magnus_protocol_t;

/* Capacity of magnus_request_t::client_address below: INET6_ADDRSTRLEN,
 * which as of cycle2231 is no longer only headroom -- a client whose
 * address a trusted L4 balancer declared over the PROXY protocol as
 * IPv6 is shown here as its own IPv6 literal (compressed, lower-case,
 * unbracketed, no zone index), not as the balancer's IPv4 address. */
#define MAGNUS_PHASE_ADDRESS_MAX 46

/* magnus_request_t::route_index when no *configured* route matched.
 * Deliberately not 0, which is the first route's own index. */
#define MAGNUS_PHASE_ROUTE_NONE (-1)

/* magnus_request_t::route_name's size, matching magnus_route_t::name
 * (MAGNUS_ROUTE_NAME_MAX, src/magnus_route.h) exactly so a configured
 * name never truncates on its way into the view. Spelled as its own
 * constant rather than including magnus_route.h here: this header is
 * deliberately standalone (tests/test-phase.c and
 * tests/test-auth-profile.c compile against magnus_phase.c alone, with no
 * route machinery at all), and a mismatch is caught by the Makefile's own
 * source check rather than by a silent cut. */
#define MAGNUS_PHASE_ROUTE_NAME_MAX 64

/* The protocol-independent view of a request that every phase hook
 * sees. `method`/`path` are sized to match magnus_http_request_t's own
 * `method`/`target` fields exactly (src/magnus_http.h), which is what
 * lets all three protocols seed this from their own already-parsed
 * request without any protocol-specific conversion. */
typedef struct {
    char method[8];
    char path[MAGNUS_HTTP_TARGET_MAX + 1];
    char request_id[33];
    unsigned status;
    /* Bits 0..MAGNUS_PHASE_COUNT-1: this phase ran to completion (every
     * registered hook returned 0) -- set by magnus_phase_run().
     * Bits MAGNUS_PHASE_ATTEMPTED_SHIFT+0..+MAGNUS_PHASE_COUNT-1: this
     * phase was *attempted* through magnus_phase_admit_once(), whatever
     * the outcome. The two together are what makes that call idempotent
     * (see its own comment): "attempted but not completed" is exactly a
     * latched block, and must keep answering `false` without running a
     * single hook a second time. */
    uint32_t phases;
    magnus_protocol_t protocol;
    /* Whether this request carried an Authorization header, seeded from
     * the already-parsed request by magnus_phase_request_credential()
     * immediately before MAGNUS_PHASE_AUTH runs (and false everywhere
     * else, including at INGRESS -- headers are not all parsed yet on
     * every protocol at that point). Deliberately a bare presence bit
     * and not the credential itself: the view is copied per call and
     * passed to every registered hook, and a bearer token or Basic
     * credential sitting in it would be one stray log/trace hook away
     * from the access log. A hook that needs the value itself belongs
     * on the Auth cell's own request path, which gets the parsed
     * request -- see docs/auth-phase.md. */
    bool has_credential;
    /* The request's effective authority -- HTTP/1.1's `Host`, h2/h3's
     * `:authority` (magnus_http_request_t::host, which all three
     * protocols fill through the one magnus_http_set_authority()) --
     * seeded by magnus_phase_request_context() immediately before
     * MAGNUS_PHASE_AUTH runs, and an empty string everywhere else. Sized
     * to match magnus_http_request_t::host exactly, so nothing
     * truncates. A real Auth decision is host-scoped far more often than
     * it is path-scoped (one gateway, many tenants), which is why this
     * is in the shared view rather than left for each hook to re-derive
     * from a protocol-specific request it cannot see. */
    char host[256];
    /* The request's *effective* client address in presentation form --
     * i.e. after real-IP resolution (roadmap 2b), so a hook behind a
     * trusted proxy sees the true client rather than the proxy, exactly
     * as rate limiting and route `source_cidr=` matching already do.
     * Seeded by magnus_phase_request_context() alongside `host`; an
     * empty string everywhere else. */
    char client_address[MAGNUS_PHASE_ADDRESS_MAX];
    /* Which configured route matched, as an index into the process's
     * route list (magnus_routes[], file order -- the same order
     * magnus_route_decide() evaluates and first-match-wins over), or
     * MAGNUS_PHASE_ROUTE_NONE when no configured route matched at all.
     * The identifier a policy hook keys on: "this request matched
     * route 3" is stable across requests in a way host+path is not
     * (one route can match many paths, and the route is what carries
     * the action). Routes have no names yet, so the index *is* the
     * identifier; a `name=` route modifier would slot in here later
     * without changing a single call site.
     *
     * MAGNUS_PHASE_ROUTE_NONE also covers the two cases where routing
     * never consulted the list: HTTP/1.1's admin channel (which skips
     * routing entirely) and the literal "/proxy" mount prefix (which is
     * an unconditional proxy ahead of every configured route). Both are
     * genuinely "no configured route", not "route 0".
     *
     * Seeded by magnus_phase_request_context(); MAGNUS_PHASE_ROUTE_NONE
     * everywhere else, including after magnus_phase_request_begin(),
     * which is why that function writes it explicitly rather than
     * leaving the memset()'s zero (zero is a perfectly valid route
     * index -- the first one). */
    int route_index;
    /* The matched route's configured `name=`, or "" when either no route
     * matched or the matched one has no name (cycle2031 auth follow-up).
     *
     * The *preferred* spelling of the identifier `route_index` above
     * carries: a hook that keys on the name keeps deciding about the same
     * route when an unrelated route is inserted above it, where one keyed
     * on the index silently starts deciding about its neighbour. Index
     * remains the fallback, so a configuration that names no route at all
     * -- i.e. every configuration written before the modifier existed --
     * behaves exactly as it did. magnus_phase_route_identifier() below is
     * the "name first, index second" resolution in one place, for hooks
     * and reports that want a single string.
     *
     * Deliberately a copy rather than a pointer into magnus_routes[]:
     * the view is a plain value a hook may keep, and a dangling pointer
     * into reloaded config is not a failure mode worth inviting for 64
     * bytes. Seeded by magnus_phase_request_context(); "" everywhere
     * else. */
    char route_name[MAGNUS_PHASE_ROUTE_NAME_MAX];
    bool allow_relay_methods;
} magnus_request_t;

/* Where magnus_phase_admit_once()'s "attempted" bits start. 16 rather
 * than MAGNUS_PHASE_COUNT so the completion bits stay exactly where
 * they have always been (1 << MAGNUS_PHASE_*, asserted literally by
 * tests/test-phase.c) no matter how many phases are added later --
 * anything up to 16 phases fits without either half moving. */
#define MAGNUS_PHASE_ATTEMPTED_SHIFT 16

typedef int (*magnus_phase_handler_t)(magnus_request_t *request, void *data);

typedef struct {
    magnus_phase_t phase;
    int priority;
    const char *name;
    magnus_phase_handler_t handler;
    void *data;
} magnus_hook_t;

#define MAGNUS_MAX_HOOKS 64

typedef struct {
    magnus_hook_t hooks[MAGNUS_MAX_HOOKS];
    size_t count;
    /* Registration is complete before dispatch. Only AUTH and later
     * hooks can observe the host, printable peer and route snapshot.
     * Dispatchers may omit that snapshot when this is false. Keep
     * begin() fields (including path) and phase bookkeeping unconditional. */
    bool needs_context;
} magnus_phase_engine_t;

void magnus_phase_init(magnus_phase_engine_t *engine);
int magnus_phase_register(magnus_phase_engine_t *engine, magnus_phase_t phase,
                          int priority, const char *name,
                          magnus_phase_handler_t handler, void *data);
int magnus_phase_run(magnus_phase_engine_t *engine, magnus_phase_t phase,
                     magnus_request_t *request);

/* ---- Common admission/phase entry point, shared by HTTP/1.1, HTTP/2
 * (ALPN h2 and h2c) and HTTP/3 (cross-review H-1) ------------------- */

/* The one engine every protocol's dispatcher runs its phases against.
 * Lives here rather than as a `static` in magnus.c so HTTP/3's own
 * dispatcher (src/magnus_quic.c, a separate translation unit) reaches
 * it as an ordinary extern instead of carrying a second engine of its
 * own: a hook registered once at startup is seen by all three
 * protocols, by construction, and cannot be "wired up for H1 and
 * forgotten for h2/h3" again. */
extern magnus_phase_engine_t magnus_phase_engine;

/* Seeds `request` with the protocol-independent view of an
 * already-parsed request. `method`/`path` may be NULL or shorter than
 * their destinations (both are bounded-copied and always
 * NUL-terminated); `request_id` is NULL when the protocol has not
 * minted an id yet -- the registered INGRESS "request-trace" hook is
 * what mints it, exactly as it always has on HTTP/1.1 -- and otherwise
 * the id this protocol already stamped on the response, carried in so
 * hooks running on a later phase of the same request observe one id
 * rather than two. */
void magnus_phase_request_begin(magnus_request_t *request,
                                magnus_protocol_t protocol,
                                const char *method, const char *path,
                                const char *request_id);

/* Runs one *blocking* phase (INGRESS, ROUTE, AUTH) of the shared
 * engine. Returns true to continue dispatching, false if
 * a hook returned non-zero and the caller must answer with its
 * protocol's blocked response instead. Fails closed: a NULL `request`
 * or an out-of-range `phase` blocks rather than silently continuing,
 * matching magnus_phase_run()'s own -1 contract. */
bool magnus_phase_admit(magnus_phase_t phase, magnus_request_t *request);

/* Runs one *observational* phase (LOG) of the shared engine. Hook
 * return values are deliberately ignored here -- the response is
 * already committed by the time this runs, so there is nothing a
 * non-zero return could still block. */
void magnus_phase_notify(magnus_phase_t phase, magnus_request_t *request);

/* Records whether this request carried an Authorization header, for
 * the AUTH phase to decide on. Called by each protocol's dispatcher
 * from its own already-parsed request (magnus_http_request_t::has_auth,
 * which HTTP/1.1, HTTP/2 and HTTP/3 all fill the same way) immediately
 * before magnus_phase_admit(MAGNUS_PHASE_AUTH, ...) -- a separate call
 * rather than another magnus_phase_request_begin() parameter because
 * only the three AUTH call sites have it to give: the LOG-only call
 * sites (and INGRESS on HTTP/2, which runs before the header block is
 * complete) would all pass a meaningless `false`. */
void magnus_phase_request_credential(magnus_request_t *request,
                                     bool has_credential);

/* Records the three *decision inputs* an Auth hook needs beyond method
 * and path: the request's effective authority, its effective client
 * address, and which configured route matched. Called by each
 * protocol's dispatcher from its own already-parsed request and routing
 * decision, immediately before magnus_phase_admit(MAGNUS_PHASE_AUTH,
 * ...) -- one call site per protocol, right beside
 * magnus_phase_request_credential(), and for the same reason: only the
 * three AUTH call sites have all three values to give (the routing
 * decision does not exist yet at INGRESS, and the LOG-only call sites
 * would pass nothing useful).
 *
 * `host` may be NULL or shorter than its destination (bounded-copied
 * and always NUL-terminated, like method/path). `client_address` is the
 * family-tagged effective client identity (src/magnus_ipaddr.h),
 * formatted with inet_ntop() for the family it carries; a formatting
 * failure leaves the field empty rather than stale. A hook that keys on
 * the value must therefore be ready for an IPv6 literal, and one that
 * keys on an IPv4 literal no longer matches an IPv6 client by way of
 * the balancer's address. `route_index` is MAGNUS_PHASE_ROUTE_NONE
 * when no configured route matched, and `route_name` is the matched
 * route's `name=` or NULL when it has none (cycle2031 auth follow-up) --
 * the two together are the matched-route identifier, name preferred,
 * index as the fallback. `route_name` is a fourth parameter rather than
 * something this function derives from `route_index` on purpose: the
 * route table is magnus.c's own global, and magnus_phase.c compiles with
 * no route machinery linked in at all (tests/test-phase.c).
 *
 * What this deliberately does NOT carry: the `Authorization` value
 * itself, any `Cookie` value, and any other request header. The view is
 * copied into every registered hook on every phase, log and trace hooks
 * included, so a credential in it is one hook away from the access log
 * -- see magnus_request_t::has_credential and docs/auth-phase.md. */
void magnus_phase_request_context(magnus_request_t *request,
                                  const char *host,
                                  magnus_client_ip_t client_address,
                                  int route_index,
                                  const char *route_name);

/* Resolves the matched-route identifier a hook or a report should print:
 * the route's `name=` when it has one, otherwise `#<index>` in file
 * order, otherwise "-" when no configured route matched at all. One
 * place, so "name first, index second" cannot be spelled three different
 * ways by three callers. Writes into `out` (bounded, always
 * NUL-terminated) and returns it, or returns "-" when `out` is unusable.
 * `out` wants at least MAGNUS_PHASE_ROUTE_NAME_MAX bytes. */
const char *magnus_phase_route_identifier(const magnus_request_t *request,
                                          char *out, size_t capacity);

/* The response a *blocked* AUTH decision is answered with, resolved by
 * magnus_phase_denial() below from the status the hook asked for.
 * `status_text` is the same status as a string, because that is what
 * HTTP/2 and HTTP/3 put in :status; `reason` is HTTP/1.1's status-line
 * reason phrase. All three strings are static storage. */
typedef struct {
    unsigned status;
    const char *status_text;
    const char *reason;
    const char *body;
} magnus_phase_denial_t;

/* Resolves a blocked request into the denial response every protocol
 * answers it with -- the one place the mapping lives, so H1, h2/h2c and
 * h3 cannot drift into answering a denied request differently.
 *
 * A blocking hook opts into a status by setting request->status before
 * returning non-zero; anything outside the small supported set (and the
 * default, 0, i.e. a hook that sets nothing) resolves to the same 500
 * "phase error" every other blocking phase has always answered with, so
 * the pre-existing INGRESS/ROUTE contract is unchanged. The supported
 * set is deliberately short -- 401, 403, 404, 429, 503 -- because each
 * entry needs a reason phrase and body of its own and because these are
 * the verdicts an authentication/policy decision actually reaches:
 * "credential missing or bad" (401), "credential fine, not allowed"
 * (403), "existence itself withheld" (404), "over this principal's
 * budget" (429) and "policy backend unavailable, fail closed" (503).
 * `out` is always fully written; a NULL `request` resolves to the same
 * 500 as an unset status (fail closed, like every other entry point
 * here). */
void magnus_phase_denial(const magnus_request_t *request,
                         magnus_phase_denial_t *out);

/* magnus_phase_admit(), made idempotent per request: the first call for
 * a given `phase` on a given `request` runs the hooks exactly as
 * admit() does and records the outcome in request->phases; every later
 * call for that same phase/request returns that same answer without
 * running a single hook again.
 *
 * This is what MAGNUS_PHASE_RESPONSE is run through on all three
 * protocols (cycle1631), for two reasons that are really one:
 *
 *   - No double invocation. A response can be *re-decided* after
 *     RESPONSE has already run for it -- HTTP/1.1's
 *     magnus_prepare_file_response() falling back to
 *     magnus_prepare_response(), magnus_proxy_fail() synthesizing a
 *     status after an upstream's headers were already parsed, an h2/h3
 *     submit helper answering 500 after its own allocation failure. A
 *     stateful hook (which is the whole point of the future AUTH/POLICY
 *     one) must see one RESPONSE per request, not one per re-decision.
 *   - No infinite regress. A blocked RESPONSE is answered with a 500
 *     "phase error" response, which is itself a response submission and
 *     so reaches the very same call site again. The latch is what makes
 *     that second pass return the remembered `false` instead of calling
 *     the hook (which would block again, forever).
 *
 * Note that the latch lives *in* the request view, so it only spans
 * calls that share one magnus_request_t. Every protocol here rebuilds
 * that view per call rather than keeping one per request (method, path
 * and request-id are already connection/stream state), so each also
 * carries a `phase_response_done`/`phase_response_blocked` pair of its
 * own -- on the connection for HTTP/1.1, on the stream for HTTP/2 and
 * HTTP/3 -- and reaches this function through one gate per protocol.
 * The two layers are not redundant: this one is the engine's own
 * guarantee for any caller that does hold a single view across a
 * request, those are what extend it across the several async callbacks
 * that can re-decide one response.
 *
 * Fails closed on a malformed call exactly like magnus_phase_admit(). */
bool magnus_phase_admit_once(magnus_phase_t phase, magnus_request_t *request);

/* ---- Build profile (roadmap R4/R5, `make PROFILE=...`) ------------ */

/* What a build asserts about its own authentication posture. This is a
 * *build-time* property, not a config key, deliberately: "this binary
 * must never serve a request that no Auth hook has seen" is a property
 * of the artifact an operator ships, and a config file that can be
 * edited (or reloaded with a typo) on the box is the wrong place to
 * keep it. Selected with `make PROFILE=off|required` (see the Makefile),
 * which turns into -DMAGNUS_AUTH_PROFILE= on src/magnus.c alone -- the
 * only translation unit that reads it (main()'s startup check).
 *
 *   OFF       The profile every build before this one effectively had,
 *             and still the default: MAGNUS_PHASE_AUTH runs whatever
 *             hooks are registered -- zero, in a shipped build -- and
 *             zero hooks admit unconditionally. `make PROFILE=off` and
 *             the default `make` differ in nothing but the spelling;
 *             `off` exists so a deployment can state the choice rather
 *             than inherit it.
 *   REQUIRED  Fail closed at startup: a binary built this way refuses
 *             to serve at all unless at least one MAGNUS_PHASE_AUTH
 *             hook is registered by the time main() finishes
 *             registration. The failure this exists for is the silent
 *             one -- an Auth cell that was meant to register a hook and
 *             did not (a #ifdef that stopped matching, a registration
 *             whose return value was dropped) leaves a gateway that
 *             admits every request and looks completely healthy doing
 *             it. Refusing to boot is loud; 200s are not.
 *
 * Nothing here ever *disables* the phase: there is no profile in which
 * a registered AUTH hook is skipped. The profile constrains the build,
 * not the request path -- a request's cost is identical under both. */
typedef enum {
    MAGNUS_AUTH_PROFILE_OFF = 0,
    MAGNUS_AUTH_PROFILE_REQUIRED = 1
} magnus_auth_profile_t;

/* The profile this translation unit was compiled under. Undefined means
 * OFF, which is what keeps a plain `make` (and every out-of-tree build
 * that never heard of PROFILE) byte-for-byte the behaviour it had
 * before this existed. */
#ifndef MAGNUS_AUTH_PROFILE
#define MAGNUS_AUTH_PROFILE MAGNUS_AUTH_PROFILE_OFF
#endif

/* Human-readable profile name, for the one startup message a REQUIRED
 * build prints and for the refusal text. Never NULL. */
const char *magnus_phase_profile_name(magnus_auth_profile_t profile);

/* How many hooks `engine` has registered on `phase`. Zero for a NULL
 * engine or an out-of-range phase (the same fail-safe direction every
 * other entry point here takes: "no hooks" is what a REQUIRED build
 * refuses on). */
size_t magnus_phase_hook_count(const magnus_phase_engine_t *engine,
                               magnus_phase_t phase);

/* The startup gate itself: true when `engine` satisfies `profile`,
 * false when it does not and the process must refuse to start, with a
 * human-readable reason written into `error` (if non-NULL and
 * error_capacity > 0).
 *
 * Takes the profile as an argument rather than reading
 * MAGNUS_AUTH_PROFILE itself, so this function -- the whole policy --
 * is compiled exactly once into exactly one object regardless of how
 * any binary was built, and so tests/test-auth-profile.c can exercise
 * both profiles in one process. src/magnus.c's main() is the only
 * caller, and it passes MAGNUS_AUTH_PROFILE.
 *
 * Fails closed: a NULL engine under REQUIRED is a refusal, not a pass,
 * since an engine that does not exist has no AUTH hook either. */
bool magnus_phase_profile_check(magnus_auth_profile_t profile,
                                const magnus_phase_engine_t *engine,
                                char *error, size_t error_capacity);

#endif
