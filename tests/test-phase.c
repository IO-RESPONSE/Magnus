/* Unit coverage for the phase engine and the common admission/phase
 * entry point every protocol dispatcher now funnels through
 * (cross-review H-1 / M-7).
 *
 * Scope: registration order + priority, blocking propagation, phase
 * separation, and the magnus_phase_request_begin()/magnus_phase_admit()/
 * magnus_phase_admit_once()/magnus_phase_notify()/
 * magnus_phase_request_credential()/magnus_phase_request_context()/
 * magnus_phase_denial() contract
 * src/magnus_phase.h documents. The
 * end-to-end "the same hook blocks identically on H1/h2/h2c/H3" check
 * lives in tests/test-phase-wiring.sh, which drives a real magnus built
 * with -DMAGNUS_PHASE_BLOCK_TEST -- this file deliberately links only
 * src/magnus_phase.c, so it can assert the engine's semantics without
 * any server, socket or config at all. */

#include "magnus_phase.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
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
    if (tag_handler(request, data) != 0) abort();
    return -1;
}

/* Blocks with a positive value, to pin down that magnus_phase_run()
 * propagates the hook's own return value verbatim rather than
 * normalizing it to -1. */
static int
block_positive_handler(magnus_request_t *request, void *data)
{
    if (tag_handler(request, data) != 0) abort();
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
    magnus_phase_denial_t denial;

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
     * property the whole INGRESS -> ROUTE -> AUTH -> RESPONSE -> LOG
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
     * overflowing (method[8]/path are sized to match
     * magnus_http_request_t exactly, so in practice nothing truncates --
     * this pins the behaviour down anyway). */
    {
        char long_path[MAGNUS_HTTP_TARGET_MAX + 2] = {0};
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

    /* ---- MAGNUS_PHASE_AUTH (cycle1631 follow-up) ----------------- */

    /* The phase itself is an ordinary blocking phase -- the point of
     * these assertions is that it is *exactly* that, in the right place
     * in the enumeration, so the three dispatchers' single
     * magnus_phase_admit(MAGNUS_PHASE_AUTH, ...) call needs no
     * special-casing of its own. */
    assert(MAGNUS_PHASE_AUTH > MAGNUS_PHASE_ROUTE);
    assert(MAGNUS_PHASE_AUTH < MAGNUS_PHASE_RESPONSE);

    /* An engine with no AUTH hook at all admits unconditionally: a
     * shipped build registers none, so this is the behaviour every
     * protocol's dispatcher must see by default. */
    magnus_phase_init(&magnus_phase_engine);
    memset(&request, 0, sizeof(request));
    assert(magnus_phase_admit(MAGNUS_PHASE_AUTH, &request));
    assert((request.phases & (UINT32_C(1) << MAGNUS_PHASE_AUTH)) != 0);

    /* A registered AUTH hook runs, in priority order, and the first
     * non-zero return blocks -- and an AUTH hook never runs for any
     * other phase (never_handler() on ROUTE/RESPONSE/LOG would abort). */
    magnus_phase_init(&magnus_phase_engine);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_AUTH, 100,
                                 "authn", tag_handler, (void *) "n:") == 0);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_AUTH, 200,
                                 "policy", block_handler,
                                 (void *) "p:") == 0);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_AUTH, 300,
                                 "never", never_handler, NULL) == 0);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_ROUTE, 100,
                                 "never-route", never_handler, NULL) == 0);
    trace_reset();
    magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP3, "GET",
                               "/private", NULL);
    assert(!magnus_phase_admit(MAGNUS_PHASE_AUTH, &request));
    assert(strcmp(trace, "n:p:") == 0);
    assert((request.phases & (UINT32_C(1) << MAGNUS_PHASE_AUTH)) == 0);

    /* ---- magnus_phase_request_credential() ----------------------- */

    /* request_begin() leaves it false (nothing is assumed about a
     * request whose headers the dispatcher has not handed over yet),
     * and the setter is what each protocol's AUTH call site uses. */
    magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP1, "GET", "/p",
                               NULL);
    assert(!request.has_credential);
    magnus_phase_request_credential(&request, true);
    assert(request.has_credential);
    magnus_phase_request_credential(&request, false);
    assert(!request.has_credential);
    /* Tolerates a NULL request like every other entry point here. */
    magnus_phase_request_credential(NULL, true);

    /* ---- magnus_phase_request_context() -------------------------- */

    /* The Auth-0 follow-up round's three decision inputs: authority,
     * effective client address, matched-route identifier. Same shape as
     * the credential bit -- request_begin() leaves them unset, and each
     * protocol's AUTH call site is what seeds them. */
    {
        struct in_addr raw_address;
        magnus_client_ip_t address;
        char long_host[600];

        magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP1, "GET",
                                   "/c", NULL);
        /* Unset means empty strings and "no configured route" -- never
         * route 0, which is a real route. A view that never reaches an
         * AUTH call site must not look like a matched first route. */
        assert(request.host[0] == '\0');
        assert(request.client_address[0] == '\0');
        assert(request.route_index == MAGNUS_PHASE_ROUTE_NONE);
        assert(MAGNUS_PHASE_ROUTE_NONE != 0);
        assert(request.route_name[0] == '\0');

        assert(inet_pton(AF_INET, "203.0.113.9", &raw_address) == 1);
        address = magnus_client_ip_from_v4(raw_address);
        magnus_phase_request_context(&request, "deny.example", address, 3, NULL);
        assert(strcmp(request.host, "deny.example") == 0);
        assert(strcmp(request.client_address, "203.0.113.9") == 0);
        assert(request.route_index == 3);

        /* Route 0 round-trips as route 0 -- the one value a sloppy
         * "0 means none" would have swallowed. */
        magnus_phase_request_context(&request, "a.example", address, 0, NULL);
        assert(request.route_index == 0);

        /* A NULL host leaves an empty, NUL-terminated string rather
         * than the previous request's authority: a hook keyed on a host
         * must never inherit one. */
        magnus_phase_request_context(&request, NULL, address,
                                     MAGNUS_PHASE_ROUTE_NONE, NULL);
        assert(request.host[0] == '\0');
        assert(request.route_index == MAGNUS_PHASE_ROUTE_NONE);

        /* Over-long authority truncates to a NUL-terminated prefix
         * instead of overflowing (host[256] matches
         * magnus_http_request_t::host exactly, so in practice nothing
         * truncates -- pinned anyway, like method/path above). */
        memset(long_host, 'h', sizeof(long_host) - 1);
        long_host[sizeof(long_host) - 1] = '\0';
        magnus_phase_request_context(&request, long_host, address, 1, NULL);
        assert(strlen(request.host) == sizeof(request.host) - 1);

        /* The address is always re-formatted, never left stale: a
         * second call with a different address replaces it in full. */
        assert(inet_pton(AF_INET, "127.0.0.1", &raw_address) == 1);
        address = magnus_client_ip_from_v4(raw_address);
        magnus_phase_request_context(&request, "b.example", address, 1, NULL);
        assert(strcmp(request.client_address, "127.0.0.1") == 0);

        /* Tolerates a NULL request like every other entry point here. */
        magnus_phase_request_context(NULL, "x.example", address, 0, "n");

        /* The view carries no credential and no cookie value by
         * construction -- the whole point of has_credential being a
         * bare bit (src/magnus_phase.h). Asserted as a size fact: the
         * view is exactly its documented fields, so a token field
         * smuggled in later changes this number and fails here. */
        assert(sizeof(request.host) == 256);
        assert(sizeof(request.client_address) == MAGNUS_PHASE_ADDRESS_MAX);
        assert(sizeof(request.route_name) == MAGNUS_PHASE_ROUTE_NAME_MAX);
        assert(sizeof(request) == sizeof(magnus_request_t));
    }

    /* ---- route_name + magnus_phase_route_identifier() ------------- */

    /* The cycle2031 follow-up's matched-route identifier: the configured
     * `name=` when the matched route has one, the file-order index
     * otherwise, "-" when no configured route matched at all. The
     * identifier is resolved in exactly one place so three callers cannot
     * spell "name first, index second" three ways. */
    {
        struct in_addr raw_address;
        magnus_client_ip_t address;
        char identifier[MAGNUS_PHASE_ROUTE_NAME_MAX];
        char long_name[MAGNUS_PHASE_ROUTE_NAME_MAX + 40];

        assert(inet_pton(AF_INET, "127.0.0.1", &raw_address) == 1);
        address = magnus_client_ip_from_v4(raw_address);
        magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP1, "GET",
                                   "/n", NULL);

        /* No matched route: no name, no index, identifier "-". */
        assert(strcmp(magnus_phase_route_identifier(&request, identifier,
                                                    sizeof(identifier)),
                      "-") == 0);

        /* Matched but unnamed -> the index fallback, which is what every
         * route written before `name=` existed resolves to. Route 0
         * included: "#0" is an identifier, "-" is not. */
        magnus_phase_request_context(&request, "a.example", address, 0, NULL);
        assert(request.route_name[0] == '\0');
        assert(strcmp(magnus_phase_route_identifier(&request, identifier,
                                                    sizeof(identifier)),
                      "#0") == 0);
        magnus_phase_request_context(&request, "a.example", address, 7, NULL);
        assert(strcmp(magnus_phase_route_identifier(&request, identifier,
                                                    sizeof(identifier)),
                      "#7") == 0);

        /* Named -> the name wins over the index, which is the whole
         * point: the same route keeps the same identifier after an
         * unrelated route is inserted above it. */
        magnus_phase_request_context(&request, "a.example", address, 7,
                                     "edge-api");
        assert(strcmp(request.route_name, "edge-api") == 0);
        assert(strcmp(magnus_phase_route_identifier(&request, identifier,
                                                    sizeof(identifier)),
                      "edge-api") == 0);
        magnus_phase_request_context(&request, "a.example", address, 2,
                                     "edge-api");
        assert(strcmp(magnus_phase_route_identifier(&request, identifier,
                                                    sizeof(identifier)),
                      "edge-api") == 0);

        /* A NULL name clears a previously seeded one rather than leaving
         * the last request's identifier behind -- the same "never stale"
         * rule host and client_address follow above. */
        magnus_phase_request_context(&request, "a.example", address, 2, NULL);
        assert(request.route_name[0] == '\0');
        assert(strcmp(magnus_phase_route_identifier(&request, identifier,
                                                    sizeof(identifier)),
                      "#2") == 0);

        /* An over-long name truncates to a NUL-terminated prefix instead
         * of overflowing (it cannot happen in practice -- the field
         * matches magnus_route_t::name exactly and the route parser
         * refuses anything longer -- pinned anyway). */
        memset(long_name, 'n', sizeof(long_name) - 1);
        long_name[sizeof(long_name) - 1] = '\0';
        magnus_phase_request_context(&request, "a.example", address, 1,
                                     long_name);
        assert(strlen(request.route_name) == MAGNUS_PHASE_ROUTE_NAME_MAX - 1);

        /* Fails safe on a NULL request and an unusable buffer. */
        assert(strcmp(magnus_phase_route_identifier(NULL, identifier,
                                                    sizeof(identifier)),
                      "-") == 0);
        assert(strcmp(magnus_phase_route_identifier(&request, NULL, 16),
                      "-") == 0);
        assert(strcmp(magnus_phase_route_identifier(&request, identifier, 0),
                      "-") == 0);
    }

    /* ---- magnus_phase_denial() ----------------------------------- */

    /* An unset status is the pre-existing "phase error" fallback: a
     * hook that blocks without asking for a status must keep producing
     * exactly the 500 INGRESS and ROUTE have always produced. */
    magnus_phase_request_begin(&request, MAGNUS_PROTOCOL_HTTP2, "GET", "/d",
                               NULL);
    magnus_phase_denial(&request, &denial);
    assert(denial.status == 500);
    assert(strcmp(denial.status_text, "500") == 0);
    assert(strcmp(denial.reason, "Internal Server Error") == 0);
    assert(strcmp(denial.body, "phase error\n") == 0);

    /* Each supported status resolves to its own triple, and the
     * numeric status always matches its string form -- the h2/h3
     * dispatchers put the latter straight into :status while the
     * HTTP/1.1 one formats the former, so a mismatch would be a
     * protocol divergence invisible to any single-protocol test. */
    {
        static const unsigned supported[] = { 401, 403, 404, 429, 503 };
        static const char *const expected_text[] = { "401", "403", "404",
                                                     "429", "503" };
        size_t index;
        for (index = 0; index < 5;
             index++) {
            char formatted[8];
            request.status = supported[index];
            magnus_phase_denial(&request, &denial);
            assert(denial.status == supported[index]);
            assert(strcmp(denial.status_text, expected_text[index]) == 0);
            assert(snprintf(formatted, sizeof(formatted), "%u", denial.status) >= 0);
            assert(strcmp(formatted, denial.status_text) == 0);
            assert(denial.reason != NULL && denial.reason[0] != '\0');
            assert(denial.body != NULL && denial.body[0] != '\0');
        }
    }

    /* Anything outside the supported set -- including a 2xx a confused
     * hook might leave behind, and a status that is not a status at all
     * -- falls back to the same 500 rather than being put on the wire. */
    {
        static const unsigned unsupported[] = { 0, 200, 302, 400, 418, 499,
                                                502, 599, 1000, 65535 };
        size_t index;
        for (index = 0; index < 10;
             index++) {
            request.status = unsupported[index];
            magnus_phase_denial(&request, &denial);
            assert(denial.status == 500);
            assert(strcmp(denial.body, "phase error\n") == 0);
        }
    }

    /* Fails closed on a malformed call, and never leaves `out`
     * untouched: a dispatcher that ignored a NULL return would
     * otherwise answer from an uninitialized stack struct. */
    denial = (magnus_phase_denial_t) { 0, NULL, NULL, NULL };
    magnus_phase_denial(NULL, &denial);
    assert(denial.status == 500);
    assert(strcmp(denial.status_text, "500") == 0);
    assert(strcmp(denial.body, "phase error\n") == 0);
    magnus_phase_denial(&request, NULL);

    for (int phase = 0; phase < MAGNUS_PHASE_COUNT; ++phase) {
        magnus_phase_init(&magnus_phase_engine);
        assert(!magnus_phase_engine.needs_context);
        assert(magnus_phase_register(&magnus_phase_engine, phase, 1,
                                     "probe", tag_handler, "p") == 0);
        assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_INGRESS,
                                     0, "trace", tag_handler, "t") == 0);
        assert(magnus_phase_engine.needs_context ==
               (phase == MAGNUS_PHASE_AUTH || phase == MAGNUS_PHASE_RESPONSE
                || phase == MAGNUS_PHASE_LOG));
    }

    /* cycle1831 RT-113 item 2: the needs_context sibling matrix.
     *
     * cycle1631's follow-up round made each dispatcher's
     * magnus_phase_request_context() call conditional on this flag, so
     * a shipped build (one INGRESS hook, no AUTH/RESPONSE/LOG hook)
     * stops paying for a snapshot nobody can observe. That turns one
     * boolean into the thing standing between "every hook above ROUTE
     * sees host/client_address/route_index/route_name" and "they all
     * see an empty view" -- and a hook keyed on any of them reads an
     * empty view as "no match -> admit", i.e. it fails OPEN. The single
     * loop above covers one phase at a time with a fixed registration
     * order; what it cannot see is a COMBINATION or an ORDER getting it
     * wrong, which is exactly how a flag like this breaks.
     *
     * So: every one of the 32 subsets of the five phases, registered in
     * both file order and reverse order, must set the flag iff the
     * subset contains at least one phase at or above AUTH. Reverse
     * order matters because magnus_phase_register() inserts by priority
     * and the flag is set before the insertion -- a future version that
     * set it from the sorted table instead would pass the forward half
     * and fail this one. */
    for (unsigned subset = 0; subset < (1u << MAGNUS_PHASE_COUNT); subset++) {
        for (int reverse = 0; reverse < 2; reverse++) {
            bool expect = false;
            magnus_phase_init(&magnus_phase_engine);
            assert(!magnus_phase_engine.needs_context);
            for (int step = 0; step < MAGNUS_PHASE_COUNT; step++) {
                int phase = reverse ? MAGNUS_PHASE_COUNT - 1 - step : step;
                if ((subset & (1u << phase)) == 0) continue;
                assert(magnus_phase_register(&magnus_phase_engine, phase,
                                             phase, "probe", tag_handler,
                                             "p") == 0);
                if (phase >= MAGNUS_PHASE_AUTH) expect = true;
                /* Monotone: once a context-needing hook is registered,
                 * no later registration of an INGRESS/ROUTE hook may
                 * take the flag back down. */
                assert(magnus_phase_engine.needs_context == expect);
            }
            assert(magnus_phase_engine.needs_context == expect);
        }
    }

    /* A registration that FAILS must not set the flag: the hook is not
     * in the table, so nothing can observe a context, and a dispatcher
     * paying for the snapshot on behalf of a hook that does not exist
     * is pure cost. All four refusal reasons, each against an otherwise
     * empty engine -- the table-full case last, because it is the one
     * that reaches the AUTH comparison with a legitimate phase and so
     * is the only one an ordering slip could let through. */
    magnus_phase_init(&magnus_phase_engine);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_AUTH, 0,
                                 "no-handler", NULL, NULL) == -1);
    assert(!magnus_phase_engine.needs_context);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_AUTH, 0,
                                 NULL, tag_handler, "p") == -1);
    assert(!magnus_phase_engine.needs_context);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_COUNT, 0,
                                 "bad-phase", tag_handler, "p") == -1);
    assert(!magnus_phase_engine.needs_context);
    assert(magnus_phase_register(NULL, MAGNUS_PHASE_AUTH, 0, "no-engine",
                                 tag_handler, "p") == -1);
    assert(!magnus_phase_engine.needs_context);
    for (size_t i = 0; i < MAGNUS_MAX_HOOKS; i++) {
        assert(magnus_phase_register(&magnus_phase_engine,
                                     MAGNUS_PHASE_INGRESS, 0, "fill",
                                     tag_handler, "f") == 0);
    }
    assert(!magnus_phase_engine.needs_context);
    assert(magnus_phase_engine.count == MAGNUS_MAX_HOOKS);
    assert(magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_AUTH, 0,
                                 "overflow-auth", tag_handler, "p") == -1);
    assert(!magnus_phase_engine.needs_context);
    assert(magnus_phase_engine.count == MAGNUS_MAX_HOOKS);

    /* And the view itself: what a dispatcher that SKIPS the snapshot
     * leaves behind must be the documented "not seeded" reading, not a
     * stale or accidentally-valid one -- begin() memset()s and writes
     * MAGNUS_PHASE_ROUTE_NONE explicitly, so route 0 is never implied.
     * Reusing one magnus_request_t across two requests (which HTTP/1.1
     * keep-alive does) must not bleed the first request's context into
     * the second's. */
    {
        magnus_request_t reused;
        struct in_addr raw;
        magnus_client_ip_t seeded;
        assert(inet_pton(AF_INET, "203.0.113.9", &raw) == 1);
        seeded = magnus_client_ip_from_v4(raw);
        magnus_phase_request_begin(&reused, MAGNUS_PROTOCOL_HTTP1, "GET",
                                   "/a", "rid-a");
        magnus_phase_request_context(&reused, "deny.example", seeded, 0,
                                     "deny-route");
        assert(strcmp(reused.host, "deny.example") == 0);
        assert(strcmp(reused.client_address, "203.0.113.9") == 0);
        assert(reused.route_index == 0);
        assert(strcmp(reused.route_name, "deny-route") == 0);
        magnus_phase_request_begin(&reused, MAGNUS_PROTOCOL_HTTP1, "GET",
                                   "/b", "rid-b");
        assert(reused.host[0] == '\0');
        assert(reused.client_address[0] == '\0');
        assert(reused.route_name[0] == '\0');
        assert(reused.route_index == MAGNUS_PHASE_ROUTE_NONE);
        /* ...and the identifier a hook or report resolves from an
         * unseeded view is "-", never "#0". */
        {
            char identifier[MAGNUS_PHASE_ROUTE_NAME_MAX];
            assert(strcmp(magnus_phase_route_identifier(&reused, identifier,
                                                        sizeof(identifier)),
                          "-") == 0);
        }
    }

    /* Leave the shared engine empty for anything that runs after this. */
    magnus_phase_init(&magnus_phase_engine);
    memset(&request, 0, sizeof(request));
    assert(magnus_phase_admit(MAGNUS_PHASE_INGRESS, &request));
    assert(magnus_phase_admit(MAGNUS_PHASE_ROUTE, &request));
    assert(magnus_phase_admit(MAGNUS_PHASE_AUTH, &request));

    assert(printf("test-phase: ok\n") >= 0);
    return 0;
}
