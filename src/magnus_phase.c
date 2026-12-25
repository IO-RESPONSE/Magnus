#include "magnus_phase.h"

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

/* Bounded copy into a fixed destination, always NUL-terminated. Written
 * out rather than using strncpy() so there is no question of a
 * non-terminated result (and no -Wstringop-truncation to argue with on
 * this project's -Werror build). */
static void
magnus_phase_copy_field(char *out, size_t capacity, const char *in)
{
    size_t index;

    if (out == NULL || capacity == 0) return;
    out[0] = '\0';
    if (in == NULL) return;
    for (index = 0; index + 1 < capacity && in[index] != '\0'; index++) {
        out[index] = in[index];
    }
    out[index] = '\0';
}

void
magnus_phase_request_begin(magnus_request_t *request,
                           magnus_protocol_t protocol,
                           const char *method, const char *path,
                           const char *request_id)
{
    if (request == NULL) return;
    memset(request, 0, sizeof(*request));
    request->protocol = protocol;
    magnus_phase_copy_field(request->method, sizeof(request->method), method);
    magnus_phase_copy_field(request->path, sizeof(request->path), path);
    magnus_phase_copy_field(request->request_id, sizeof(request->request_id),
                            request_id);
}

bool
magnus_phase_admit(magnus_phase_t phase, magnus_request_t *request)
{
    return magnus_phase_run(&magnus_phase_engine, phase, request) == 0;
}

void
magnus_phase_notify(magnus_phase_t phase, magnus_request_t *request)
{
    (void) magnus_phase_run(&magnus_phase_engine, phase, request);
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
