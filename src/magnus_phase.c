#include "magnus_phase.h"
#include "magnus_diag.h"

#include "magnus_strcopy.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

void
magnus_phase_init(magnus_phase_engine_t *engine)
{
    memset(engine, 0, sizeof(*engine));
}

int
magnus_phase_register(magnus_phase_engine_t *engine, magnus_phase_t phase,
                      int priority, const char *name,
                      magnus_phase_handler_t handler, void *data)
{
    size_t index;

    if (engine == NULL || handler == NULL || name == NULL
        || phase >= MAGNUS_PHASE_COUNT || engine->count >= MAGNUS_MAX_HOOKS) {
        return -1;
    }

    if (phase >= MAGNUS_PHASE_AUTH) engine->needs_context = true;
    index = engine->count++;
    while (index > 0 && engine->hooks[index - 1].priority > priority) {
        engine->hooks[index] = engine->hooks[index - 1];
        index--;
    }
    engine->hooks[index] = (magnus_hook_t) {
        .phase = phase,
        .priority = priority,
        .name = name,
        .handler = handler,
        .data = data
    };
    return 0;
}

int
magnus_phase_run(magnus_phase_engine_t *engine, magnus_phase_t phase,
                 magnus_request_t *request)
{
    size_t index;
    int result;

    if (engine == NULL || request == NULL || phase >= MAGNUS_PHASE_COUNT) {
        return -1;
    }
    for (index = 0; index < engine->count; index++) {
        magnus_hook_t *hook = &engine->hooks[index];
        if (hook->phase != phase) {
            continue;
        }
        result = hook->handler(request, hook->data);
        if (result != 0) {
            return result;
        }
    }
    request->phases |= UINT32_C(1) << phase;
    return 0;
}

/* ---- Common admission/phase entry point (cross-review H-1) -------- */

/* Zero-initialized at load time, then magnus_phase_init()'d and
 * populated once in main() before the reactor loop starts -- so every
 * protocol's dispatcher only ever reads it, never races to build it.
 * An engine with zero hooks runs every phase as an unconditional
 * "continue", which is exactly what a magnus_phase_init() that has not
 * happened yet (unit tests, magnusd/magnusctl) must also mean. */
magnus_phase_engine_t magnus_phase_engine;

/* Bounded copy into a fixed destination, always NUL-terminated. Never
 * strncpy() so there is no question of a non-terminated result (and no
 * -Wstringop-truncation to argue with on this project's -Werror build).
 *
 * RT-154: the byte-at-a-time loop this used to be was a second, local
 * copy of what magnus_strcopy_trunc() (src/magnus_strcopy.h) now does
 * for the whole tree -- same capacity argument, same truncation point,
 * same unconditional terminator, and the same NULL handling (an absent
 * source leaves the empty string). Kept as a named wrapper because the
 * call sites below read as "copy this request field". */
static void
magnus_phase_copy_field(char *out, size_t capacity, const char *in)
{
    magnus_strcopy_trunc(out, capacity, in);
}

void
magnus_phase_request_begin(magnus_request_t *request,
                           magnus_protocol_t protocol,
                           const char *method, const char *path,
                           const char *request_id)
{
    if (request == NULL) return;
    memset(request, 0, sizeof(*request));
    /* Explicitly, because the memset()'s zero means "route 0 matched",
     * which is a perfectly valid routing outcome -- see
     * magnus_request_t::route_index. A view that never reaches an AUTH
     * call site (the LOG-only ones, INGRESS on h2) must read as "no
     * configured route", not as the first one. */
    request->route_index = MAGNUS_PHASE_ROUTE_NONE;
    request->protocol = protocol;
    magnus_phase_copy_field(request->method, sizeof(request->method), method);
    magnus_phase_copy_field(request->path, sizeof(request->path), path);
    magnus_phase_copy_field(request->request_id, sizeof(request->request_id),
                            request_id);
}

void
magnus_phase_request_credential(magnus_request_t *request,
                                bool has_credential)
{
    if (request == NULL) return;
    request->has_credential = has_credential;
}

void
magnus_phase_request_context(magnus_request_t *request, const char *host,
                             magnus_client_ip_t client_address, int route_index,
                             const char *route_name)
{
    if (request == NULL) return;
    magnus_phase_copy_field(request->host, sizeof(request->host), host);
    /* An inet_ntop() failure (it cannot fail for either family with this
     * buffer size, but the return value is not ignored on principle)
     * leaves the field empty rather than half-written or stale: a hook
     * reading "" knows it has no address, where a truncated one would
     * read as a different address. magnus_client_ip_text() picks the
     * family from the identity itself. */
    magnus_client_ip_text(&client_address, request->client_address,
                          sizeof(request->client_address));
    request->route_index = route_index;
    /* NULL (no name, or no matched route) becomes "", which is what every
     * view that never reached an AUTH call site already reads as -- a hook
     * therefore only ever has to distinguish "named" from "not named",
     * never "not named" from "not seeded". */
    magnus_phase_copy_field(request->route_name, sizeof(request->route_name),
                            route_name);
}

const char *
magnus_phase_route_identifier(const magnus_request_t *request, char *out,
                              size_t capacity)
{
    if (out == NULL || capacity == 0) return "-";
    out[0] = '\0';
    if (request == NULL) {
        magnus_phase_copy_field(out, capacity, "-");
        return out;
    }
    if (request->route_name[0] != '\0') {
        magnus_phase_copy_field(out, capacity, request->route_name);
        return out;
    }
    if (request->route_index == MAGNUS_PHASE_ROUTE_NONE) {
        magnus_phase_copy_field(out, capacity, "-");
        return out;
    }
    /* snprintf() truncates rather than overflows, and the result is
     * always NUL-terminated; an index needs 12 bytes at most, so with any
     * sane capacity this is exact. */
    if (snprintf(out, capacity, "#%d", request->route_index) < 0)
        magnus_phase_copy_field(out, capacity, "-");
    return out;
}

/* The supported denial statuses, each with the three protocol-specific
 * spellings a dispatcher needs. Order is irrelevant (linear scan over
 * five entries, once per *denied* request only). The 500 fallback is
 * entry zero so an unset or unsupported status resolves to exactly the
 * "phase error" response INGRESS and ROUTE have always answered with --
 * i.e. a hook that does not opt into a status changes nothing. */
static const magnus_phase_denial_t magnus_phase_denials[] = {
    { 500, "500", "Internal Server Error", "phase error\n" },
    { 401, "401", "Unauthorized",          "unauthorized\n" },
    { 403, "403", "Forbidden",             "forbidden\n" },
    { 404, "404", "Not Found",             "not found\n" },
    { 429, "429", "Too Many Requests",     "rate limit exceeded\n" },
    { 503, "503", "Service Unavailable",   "service unavailable\n" }
};

void
magnus_phase_denial(const magnus_request_t *request,
                    magnus_phase_denial_t *out)
{
    size_t index;

    if (out == NULL) return;
    *out = magnus_phase_denials[0];
    if (request == NULL) return;
    for (index = 1;
         index < 6;
         index++) {
        if (magnus_phase_denials[index].status == request->status) {
            *out = magnus_phase_denials[index];
            return;
        }
    }
}

bool
magnus_phase_admit(magnus_phase_t phase, magnus_request_t *request)
{
    return magnus_phase_run(&magnus_phase_engine, phase, request) == 0;
}

void
magnus_phase_notify(magnus_phase_t phase, magnus_request_t *request)
{
    /* Notification failures cannot change a committed response. */
    int result = magnus_phase_run(&magnus_phase_engine, phase, request);
    if (result != 0)
        magnus_diag("magnus: phase %d notification returned %d\n",
                    (int) phase, result);
}

bool
magnus_phase_admit_once(magnus_phase_t phase, magnus_request_t *request)
{
    uint32_t attempted;

    /* Same fail-closed contract as magnus_phase_admit() itself: a NULL
     * request or an out-of-range phase blocks rather than silently
     * admitting. Checked here too (not just inside admit()) because the
     * bit arithmetic below would otherwise shift by an unbounded
     * amount. */
    if (request == NULL || phase >= MAGNUS_PHASE_COUNT) return false;
    attempted = UINT32_C(1) << (MAGNUS_PHASE_ATTEMPTED_SHIFT
                                + (unsigned) phase);
    if ((request->phases & attempted) != 0) {
        /* Already attempted: answer from the recorded outcome. The
         * completion bit is set by magnus_phase_run() only when every
         * hook returned 0, so "attempted and not completed" is exactly
         * a remembered block. */
        return (request->phases & (UINT32_C(1) << phase)) != 0;
    }
    request->phases |= attempted;
    return magnus_phase_admit(phase, request);
}

/* ---- Build profile (roadmap R4/R5) -------------------------------- */

const char *
magnus_phase_profile_name(magnus_auth_profile_t profile)
{
    switch (profile) {
    case MAGNUS_AUTH_PROFILE_REQUIRED: return "required";
    case MAGNUS_AUTH_PROFILE_OFF:      return "off";
    default:                          return "unknown";
    }
}

size_t
magnus_phase_hook_count(const magnus_phase_engine_t *engine,
                        magnus_phase_t phase)
{
    size_t index;
    size_t count = 0;

    if (engine == NULL || phase >= MAGNUS_PHASE_COUNT) return 0;
    for (index = 0; index < engine->count; index++) {
        if (engine->hooks[index].phase == phase) count++;
    }
    return count;
}

bool
magnus_phase_profile_check(magnus_auth_profile_t profile,
                           const magnus_phase_engine_t *engine,
                           char *error, size_t error_capacity)
{
    size_t auth_hooks;

    if (error != NULL && error_capacity > 0) error[0] = '\0';
    if (profile == MAGNUS_AUTH_PROFILE_OFF) {
        /* OFF (and the default, which is OFF) asserts nothing: whatever
         * is registered runs, zero hooks included. This is the branch
         * that has to stay behaviourally identical to every build
         * before the profile existed. */
        return true;
    }
    if (profile != MAGNUS_AUTH_PROFILE_REQUIRED) {
        /* Fail closed on any unrecognized/out-of-range profile value
         * rather than silently treating it as OFF. */
        /* RT-154: was an snprintf() whose return value was dropped.
         * The message is a refusal reason copied into a caller-supplied
         * buffer; a short buffer gets a prefix, which is all any caller
         * prints, so truncation is the contract rather than a failure
         * -- magnus_strfmt_trunc() states that and checks the
         * vsnprintf() result itself. */
        magnus_strfmt_trunc(error, error_capacity,
                            "auth profile '%s' (%d): unrecognized profile, "
                            "refusing to start",
                            magnus_phase_profile_name(profile),
                            (int) profile);
        return false;
    }
    auth_hooks = magnus_phase_hook_count(engine, MAGNUS_PHASE_AUTH);
    if (auth_hooks == 0) {
        /* RT-154: as above. */
        magnus_strfmt_trunc(error, error_capacity,
                            "auth profile '%s': refusing to start with 0 "
                            "MAGNUS_PHASE_AUTH hooks registered",
                            magnus_phase_profile_name(profile));
        return false;
    }
    return true;
}
