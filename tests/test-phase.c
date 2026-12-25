/* Unit coverage for the phase engine and the common admission/phase
 * entry point every protocol dispatcher now funnels through
 * (cross-review H-1 / M-7).
 *
 * Scope: registration order + priority, blocking propagation, phase
 * separation, and the magnus_phase_request_begin()/magnus_phase_admit()/
 * magnus_phase_admit_once()/magnus_phase_notify() contract
 * src/magnus_phase.h documents. The
 * end-to-end "the same hook blocks identically on H1/h2/h2c/H3" check
 * lives in tests/test-phase-wiring.sh, which drives a real magnus built
 * with -DMAGNUS_PHASE_BLOCK_TEST -- this file deliberately links only
 * src/magnus_phase.c, so it can assert the engine's semantics without
 * any server, socket or config at all. */

#include "magnus_phase.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Every handler appends its own tag to this, so one strcmp() asserts
 * both "which hooks ran" and "in what order" at once. */
static char trace[256];
static size_t trace_length;

static void
trace_reset(void)
{
    trace[0] = '\0';
    trace_length = 0;
}

static int
tag_handler(magnus_request_t *request, void *data)
{
    const char *tag = data;
    size_t length = strlen(tag);
    (void) request;
    assert(trace_length + length + 1 < sizeof(trace));
    memcpy(trace + trace_length, tag, length + 1);
    trace_length += length;
    return 0;
}

/* Blocks, and records that it ran -- so a test can tell "the hook
 * blocked" apart from "the hook never ran at all". */
static int
block_handler(magnus_request_t *request, void *data)
{
    (void) tag_handler(request, data);
    return -1;
}

/* Blocks with a positive value, to pin down that magnus_phase_run()
 * propagates the hook's own return value verbatim rather than
 * normalizing it to -1. */
static int
block_positive_handler(magnus_request_t *request, void *data)
{
    (void) tag_handler(request, data);
    return 7;
}

static int
status_handler(magnus_request_t *request, void *data)
{
    (void) data;
    request->status = 418;
    return 0;
}

static int
never_handler(magnus_request_t *request, void *data)
{
    (void) request;
    (void) data;
    assert(0 && "hook ran on a phase it was not registered for");
    return 0;
}

int main(void)
{
    magnus_phase_engine_t engine;
    magnus_request_t request;

    /* ---- registration order and priority ------------------------- */

    /* Hooks are kept sorted by ascending priority regardless of the
     * order they are registered in, and equal priorities keep
     * registration order (the insertion loop only shifts a predecessor
     * whose priority is strictly greater). */
    magnus_phase_init(&engine);
    assert(engine.count == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 300, "c",
                                 tag_handler, (void *) "c") == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 100, "a",
                                 tag_handler, (void *) "a") == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 200, "b1",
                                 tag_handler, (void *) "b1") == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 200, "b2",
                                 tag_handler, (void *) "b2") == 0);
    assert(engine.count == 4);
    assert(strcmp(engine.hooks[0].name, "a") == 0);
    assert(strcmp(engine.hooks[1].name, "b1") == 0);
    assert(strcmp(engine.hooks[2].name, "b2") == 0);
    assert(strcmp(engine.hooks[3].name, "c") == 0);

    trace_reset();
    memset(&request, 0, sizeof(request));
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_INGRESS, &request) == 0);
    assert(strcmp(trace, "ab1b2c") == 0);
    assert(request.phases == (UINT32_C(1) << MAGNUS_PHASE_INGRESS));

    /* A negative priority sorts ahead of everything already registered. */
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, -1, "first",
                                 tag_handler, (void *) "0") == 0);
    assert(strcmp(engine.hooks[0].name, "first") == 0);
    trace_reset();
    memset(&request, 0, sizeof(request));
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_INGRESS, &request) == 0);
    assert(strcmp(trace, "0ab1b2c") == 0);

    /* ---- registration guards ------------------------------------- */

    assert(magnus_phase_register(NULL, MAGNUS_PHASE_INGRESS, 1, "x",
                                 tag_handler, NULL) == -1);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 1, NULL,
                                 tag_handler, NULL) == -1);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 1, "x",
                                 NULL, NULL) == -1);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_COUNT, 1, "x",
                                 tag_handler, NULL) == -1);

    /* The table is bounded: the 65th hook is refused, not written past
     * the end of hooks[]. */
    {
        magnus_phase_engine_t full;
        size_t index;
        magnus_phase_init(&full);
        for (index = 0; index < MAGNUS_MAX_HOOKS; index++) {
            assert(magnus_phase_register(&full, MAGNUS_PHASE_INGRESS,
                                         (int) index, "fill", tag_handler,
                                         (void *) "") == 0);
        }
        assert(full.count == MAGNUS_MAX_HOOKS);
        assert(magnus_phase_register(&full, MAGNUS_PHASE_INGRESS, 0, "over",
                                     tag_handler, (void *) "") == -1);
        assert(full.count == MAGNUS_MAX_HOOKS);
    }

    /* ---- phase separation ---------------------------------------- */

    /* A hook only ever runs for the phase it was registered on -- the
     * property the whole INGRESS -> ROUTE -> (AUTH) -> RESPONSE -> LOG
     * ordering rests on. never_handler() aborts if that is violated. */
    magnus_phase_init(&engine);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 10, "in",
                                 tag_handler, (void *) "I") == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_ROUTE, 10, "rt",
                                 tag_handler, (void *) "R") == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_RESPONSE, 10, "rs",
                                 never_handler, NULL) == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_LOG, 10, "lg",
                                 never_handler, NULL) == 0);

    trace_reset();
    memset(&request, 0, sizeof(request));
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_INGRESS, &request) == 0);
    assert(strcmp(trace, "I") == 0);
    assert(request.phases == (UINT32_C(1) << MAGNUS_PHASE_INGRESS));
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_ROUTE, &request) == 0);
    assert(strcmp(trace, "IR") == 0);
    assert(request.phases == ((UINT32_C(1) << MAGNUS_PHASE_INGRESS)
                              | (UINT32_C(1) << MAGNUS_PHASE_ROUTE)));

    /* An engine with no hooks at all runs every phase as an
     * unconditional "continue" -- what a freshly-initialized engine
     * (magnusctl, magnusd, unit tests) must mean. */
    magnus_phase_init(&engine);
    memset(&request, 0, sizeof(request));
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_INGRESS, &request) == 0);
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_ROUTE, &request) == 0);
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_RESPONSE, &request) == 0);
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_LOG, &request) == 0);

    /* ---- blocking propagation ------------------------------------ */

    /* The blocking hook's own return value comes back verbatim, every
     * hook ahead of it in the same phase has already run, and every hook
     * behind it does not run at all. The phase's completion bit is NOT
     * set -- a blocked phase never completed. */
    magnus_phase_init(&engine);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 100, "before",
                                 tag_handler, (void *) "before:") == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 200, "deny",
                                 block_handler, (void *) "deny:") == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 300, "after",
                                 never_handler, NULL) == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_ROUTE, 100, "route",
                                 tag_handler, (void *) "route:") == 0);

    trace_reset();
    memset(&request, 0, sizeof(request));
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_INGRESS, &request) == -1);
    assert(strcmp(trace, "before:deny:") == 0);
    assert(request.phases == 0);
    /* A blocked INGRESS does not implicitly block ROUTE: it is the
     * caller (each protocol's dispatcher) that must stop, which is
     * exactly what magnus_phase_admit()'s bool contract is for. */
    trace_reset();
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_ROUTE, &request) == 0);
    assert(strcmp(trace, "route:") == 0);

    /* A positive non-zero return blocks just as a negative one does, and
     * is propagated unchanged. */
    magnus_phase_init(&engine);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_ROUTE, 10, "deny+",
                                 block_positive_handler, (void *) "+") == 0);
    trace_reset();
    memset(&request, 0, sizeof(request));
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_ROUTE, &request) == 7);
    assert(strcmp(trace, "+") == 0);
    assert(request.phases == 0);

    /* magnus_phase_run() guards: fail closed (non-zero), never crash. */
    assert(magnus_phase_run(NULL, MAGNUS_PHASE_INGRESS, &request) == -1);
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_INGRESS, NULL) == -1);
    assert(magnus_phase_run(&engine, MAGNUS_PHASE_COUNT, &request) == -1);

    /* ---- magnus_phase_request_begin() ---------------------------- */

    /* Protocol recorded, fields bounded-copied, NULL request_id means
     * "not minted yet" (the INGRESS trace hook mints it). */
    memset(&request, 0xAA, sizeof(request));
    magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP2, "GET",
                               "/a/b?c=d", NULL);
    assert(request.protocol == MAGNUS_PROTOCOL_HTTP2);
    assert(strcmp(request.method, "GET") == 0);
    assert(strcmp(request.path, "/a/b?c=d") == 0);
    assert(request.request_id[0] == '\0');
    assert(request.status == 0);
    assert(request.phases == 0);

    /* A supplied request id is carried in verbatim -- this is what keeps
     * one id across h2's deferred second dispatch pass and across
     * HTTP/3's already-minted stream id. */
    magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP3, "HEAD",
                               "/healthz",
                               "0123456789abcdef0123456789abcdef");
    assert(request.protocol == MAGNUS_PROTOCOL_HTTP3);
    assert(strcmp(request.request_id,
                  "0123456789abcdef0123456789abcdef") == 0);

    /* NULL method/path are accepted and leave empty, NUL-terminated
     * strings rather than garbage. */
    magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP1, NULL, NULL,
                               NULL);
    assert(request.protocol == MAGNUS_PROTOCOL_HTTP1);
    assert(request.method[0] == '\0');
    assert(request.path[0] == '\0');

    /* Over-long inputs truncate to a NUL-terminated prefix instead of
     * overflowing (method[8]/path[256] are sized to match
     * magnus_http_request_t exactly, so in practice nothing truncates --
     * this pins the behaviour down anyway). */
    {
        char long_path[600];
        char long_method[32];
        memset(long_path, 'p', sizeof(long_path) - 1);
        long_path[sizeof(long_path) - 1] = '\0';
        memset(long_method, 'M', sizeof(long_method) - 1);
        long_method[sizeof(long_method) - 1] = '\0';
        magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP1,
                                   long_method, long_path, NULL);
        assert(strlen(request.method) == sizeof(request.method) - 1);
        assert(strlen(request.path) == sizeof(request.path) - 1);
    }

    /* NULL request must not crash. */
    magnus_phase_request_begin(NULL, MAGNUS_PROTOCOL_HTTP1, "GET", "/", NULL);

    /* ---- magnus_phase_admit() / magnus_phase_notify() ------------- */

    /* These run against the process-wide shared engine -- the whole
     * point of H-1: every protocol reaches the same one. */
    magnus_phase_init(&magnus_phase_engine);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_INGRESS,
                                 100, "ingress", tag_handler,
                                 (void *) "i") == 0);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_ROUTE,
                                 100, "route-deny", block_handler,
                                 (void *) "r") == 0);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_RESPONSE,
                                 100, "response", status_handler, NULL) == 0);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_LOG, 100,
                                 "log-deny", block_handler,
                                 (void *) "l") == 0);

    trace_reset();
    magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP1, "GET", "/x",
                               NULL);
    /* INGRESS admits ... */
    assert(magnus_phase_admit(MAGNUS_PHASE_INGRESS, &request));
    /* ... ROUTE blocks, which is what makes a dispatcher answer 500. */
    assert(!magnus_phase_admit(MAGNUS_PHASE_ROUTE, &request));
    assert(strcmp(trace, "ir") == 0);

    /* notify() ignores a non-zero return outright (the response is
     * already committed) and still lets the hook mutate the request. */
    trace_reset();
    request.status = 200;
    magnus_phase_notify(MAGNUS_PHASE_LOG, &request);
    assert(strcmp(trace, "l") == 0);
    assert(request.status == 200);
    magnus_phase_notify(MAGNUS_PHASE_RESPONSE, &request);
    assert(request.status == 418);

    /* ---- magnus_phase_admit_once() (cycle1631) -------------------- */

    /* The latch every protocol runs MAGNUS_PHASE_RESPONSE through. Two
     * properties, both load-bearing for the wiring in src/magnus.c and
     * src/magnus_quic.c:
     *
     *   1. Exactly one invocation per phase per request, however many
     *      times a response is re-decided.
     *   2. A block is *remembered*, so the 500 that replaces a blocked
     *      response cannot re-enter the hook and block forever. */
    magnus_phase_init(&magnus_phase_engine);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_RESPONSE,
                                 100, "response-once", tag_handler,
                                 (void *) "R") == 0);
    trace_reset();
    magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP2, "GET", "/a",
                               NULL);
    assert(magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE, &request));
    assert(strcmp(trace, "R") == 0);
    /* Three more calls: same answer, not one extra hook invocation. */
    assert(magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE, &request));
    assert(magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE, &request));
    assert(magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE, &request));
    assert(strcmp(trace, "R") == 0);
    /* The completion bit is still exactly where magnus_phase_run() put
     * it; the "attempted" bookkeeping lives in its own bit range and so
     * never collides with it. */
    assert((request.phases & (UINT32_C(1) << MAGNUS_PHASE_RESPONSE)) != 0);
    assert((request.phases
            & (UINT32_C(1) << (MAGNUS_PHASE_ATTEMPTED_SHIFT
                               + MAGNUS_PHASE_RESPONSE))) != 0);
    /* A different phase on the same request is untouched by the latch. */
    assert(magnus_phase_admit_once(MAGNUS_PHASE_INGRESS, &request));

    /* A blocked phase stays blocked, hook-free, for every later call. */
    magnus_phase_init(&magnus_phase_engine);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_RESPONSE,
                                 100, "response-deny", block_handler,
                                 (void *) "D") == 0);
    trace_reset();
    magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP3, "GET", "/b",
                               NULL);
    assert(!magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE, &request));
    assert(strcmp(trace, "D") == 0);
    assert(!magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE, &request));
    assert(!magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE, &request));
    assert(strcmp(trace, "D") == 0);
    /* Attempted, never completed -- which is exactly how the remembered
     * block is represented. */
    assert((request.phases & (UINT32_C(1) << MAGNUS_PHASE_RESPONSE)) == 0);
    assert((request.phases
            & (UINT32_C(1) << (MAGNUS_PHASE_ATTEMPTED_SHIFT
                               + MAGNUS_PHASE_RESPONSE))) != 0);

    /* Fails closed on a malformed call, like admit() -- and without
     * shifting by an out-of-range amount. */
    assert(!magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE, NULL));
    assert(!magnus_phase_admit_once(MAGNUS_PHASE_COUNT, &request));

    /* Restore the engine the rest of this block expects. */
    magnus_phase_init(&magnus_phase_engine);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_INGRESS,
                                 100, "ingress", tag_handler,
                                 (void *) "i") == 0);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_LOG, 100,
                                 "log-deny", block_handler,
                                 (void *) "l") == 0);
    memset(&request, 0, sizeof(request));

    /* admit() fails closed on a malformed call, so a future caller
     * mistake can never turn into "silently dispatched unchecked". */
    assert(!magnus_phase_admit(MAGNUS_PHASE_INGRESS, NULL));
    assert(!magnus_phase_admit(MAGNUS_PHASE_COUNT, &request));
    /* notify() must tolerate the same without crashing. */
    magnus_phase_notify(MAGNUS_PHASE_LOG, NULL);

    /* Leave the shared engine empty for anything that runs after this. */
    magnus_phase_init(&magnus_phase_engine);
    memset(&request, 0, sizeof(request));
    assert(magnus_phase_admit(MAGNUS_PHASE_INGRESS, &request));
    assert(magnus_phase_admit(MAGNUS_PHASE_ROUTE, &request));

    printf("test-phase: ok\n");
    return 0;
}
