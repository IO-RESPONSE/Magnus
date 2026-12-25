#ifndef MAGNUS_PHASE_H
#define MAGNUS_PHASE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Request-processing phases, in the exact order every protocol's
 * admission path runs them:
 *
 *     INGRESS -> ROUTE -> (future AUTH/POLICY) -> RESPONSE -> LOG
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
 * The future AUTH/POLICY hook point slots in between ROUTE and
 * RESPONSE. It is deliberately not declared yet (nothing registers into
 * it, and an enumerator no hook can reach is just dead surface), but
 * because every protocol now funnels through the two entry points
 * below, adding it later is one enumerator plus one
 * magnus_phase_admit() call per protocol -- never another
 * per-protocol re-derivation of the pipeline itself, which is exactly
 * the failure mode cross-review H-1 found (magnus_phase_run() wired
 * only into the HTTP/1.1 dispatcher, so h2/h2c/h3 bypassed every
 * registered hook 100% of the time). */
typedef enum {
    MAGNUS_PHASE_INGRESS = 0,
    MAGNUS_PHASE_ROUTE,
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

/* The protocol-independent view of a request that every phase hook
 * sees. `method`/`path` are sized to match magnus_http_request_t's own
 * `method`/`target` fields exactly (src/magnus_http.h), which is what
 * lets all three protocols seed this from their own already-parsed
 * request without any protocol-specific conversion. */
typedef struct {
    char method[8];
    char path[256];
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

/* Runs one *blocking* phase (INGRESS, ROUTE, and the future AUTH one)
 * of the shared engine. Returns true to continue dispatching, false if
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

#endif
