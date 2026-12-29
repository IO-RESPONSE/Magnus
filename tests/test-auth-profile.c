/* Unit coverage for the build profile (roadmap R4/R5) -- the policy
 * half of `make PROFILE=off|required`, asserted without a server, a
 * socket or a config file.
 *
 * Scope: magnus_phase_profile_check(), magnus_phase_hook_count() and
 * magnus_phase_profile_name() (src/magnus_phase.h), plus the one
 * property that cannot be asserted anywhere else -- that an
 * *undefined* MAGNUS_AUTH_PROFILE resolves to MAGNUS_AUTH_PROFILE_OFF.
 * This file is deliberately compiled with no -DMAGNUS_AUTH_PROFILE at
 * all (see its Makefile rule), which is exactly how a plain `make`
 * compiles src/magnus.c, so "the default profile asserts nothing" is a
 * compile-time fact here rather than a claim.
 *
 * The end-to-end half -- a PROFILE=required binary actually refusing to
 * start, and a PROFILE=off/default one actually starting -- is
 * tests/test-auth-profile.sh, which drives three real magnus binaries.
 * This file is what lets that script stay a boot test rather than also
 * having to enumerate the policy's edge cases through a process exit
 * code. */

#include "magnus_phase.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int
admit_handler(magnus_request_t *request, void *data)
{
    (void) request;
    (void) data;
    return 0;
}

int
main(void)
{
    magnus_phase_engine_t engine;
    char error[160];

    /* ---- the compiled-in default --------------------------------- */

    /* A translation unit that never heard of the knob is OFF. This is
     * the whole backwards-compatibility guarantee of the feature: a
     * plain `make`, and every out-of-tree build, keeps the behaviour it
     * had before the profile existed. */
    _Static_assert(MAGNUS_AUTH_PROFILE == MAGNUS_AUTH_PROFILE_OFF,
                   "an undefined MAGNUS_AUTH_PROFILE must resolve to "
                   "MAGNUS_AUTH_PROFILE_OFF");

    /* ---- magnus_phase_profile_name() ----------------------------- */

    assert(strcmp(magnus_phase_profile_name(MAGNUS_AUTH_PROFILE_OFF),
                  "off") == 0);
    assert(strcmp(magnus_phase_profile_name(MAGNUS_AUTH_PROFILE_REQUIRED),
                  "required") == 0);
    /* Never NULL, even for a value no enumerator covers -- the refusal
     * message interpolates this with %s. */
    assert(magnus_phase_profile_name((magnus_auth_profile_t) 99) != NULL);

    /* ---- magnus_phase_hook_count() ------------------------------- */

    magnus_phase_init(&engine);
    assert(magnus_phase_hook_count(&engine, MAGNUS_PHASE_AUTH) == 0);
    /* Counts per phase, not in total: a build that registers the
     * shipped INGRESS trace hook and nothing else has zero AUTH hooks,
     * which is precisely the case PROFILE=required refuses on. Getting
     * this wrong in the "total hooks" direction would make every
     * shipped build satisfy `required`, i.e. silently defeat it. */
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 100,
                                 "request-trace", admit_handler, NULL) == 0);
    assert(magnus_phase_hook_count(&engine, MAGNUS_PHASE_INGRESS) == 1);
    assert(magnus_phase_hook_count(&engine, MAGNUS_PHASE_AUTH) == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_AUTH, 100, "authn",
                                 admit_handler, NULL) == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_AUTH, 200, "policy",
                                 admit_handler, NULL) == 0);
    assert(magnus_phase_hook_count(&engine, MAGNUS_PHASE_AUTH) == 2);
    assert(magnus_phase_hook_count(&engine, MAGNUS_PHASE_INGRESS) == 1);
    assert(magnus_phase_hook_count(&engine, MAGNUS_PHASE_ROUTE) == 0);
    /* Guards: zero rather than a crash or a garbage count. */
    assert(magnus_phase_hook_count(NULL, MAGNUS_PHASE_AUTH) == 0);
    assert(magnus_phase_hook_count(&engine, MAGNUS_PHASE_COUNT) == 0);

    /* ---- magnus_phase_profile_check(): OFF ----------------------- */

    /* OFF asserts nothing, in every state an engine can be in --
     * including no engine at all. This is the branch that must stay
     * behaviourally identical to every build before the profile
     * existed, so it is asserted over the same inputs REQUIRED is. */
    magnus_phase_init(&engine);
    memset(error, 'x', sizeof(error));
    assert(magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_OFF, &engine, error,
                                      sizeof(error)));
    /* `error` is cleared even on success, so a caller that prints it
     * unconditionally cannot print a previous call's reason. */
    assert(error[0] == '\0');
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_AUTH, 100, "authn",
                                 admit_handler, NULL) == 0);
    assert(magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_OFF, &engine, error,
                                      sizeof(error)));
    assert(magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_OFF, NULL, error,
                                      sizeof(error)));
    /* And with no error buffer at all. */
    assert(magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_OFF, &engine, NULL,
                                      0));

    /* ---- magnus_phase_profile_check(): REQUIRED ------------------ */

    /* Zero AUTH hooks -> refuse, with a reason that names the profile.
     * An engine carrying the shipped INGRESS hook and nothing else is
     * the shape a real shipped build has, so it is the one asserted. */
    magnus_phase_init(&engine);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_INGRESS, 100,
                                 "request-trace", admit_handler, NULL) == 0);
    error[0] = '\0';
    assert(!magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_REQUIRED, &engine,
                                       error, sizeof(error)));
    assert(strstr(error, "required") != NULL);
    assert(strstr(error, "0 MAGNUS_PHASE_AUTH hooks") != NULL);

    /* One AUTH hook is enough: `required` means "at least one", not
     * "some particular one" -- the engine has no way to tell an Auth
     * cell's hook from any other, and inventing a naming convention to
     * check would be a second thing to get silently wrong. */
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_AUTH, 100, "authn",
                                 admit_handler, NULL) == 0);
    memset(error, 'x', sizeof(error));
    assert(magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_REQUIRED, &engine,
                                      error, sizeof(error)));
    assert(error[0] == '\0');

    /* A hook on some *other* phase never satisfies it. The failure this
     * profile exists for is an Auth cell that registered nothing on
     * AUTH, and a build with a RESPONSE or LOG hook is exactly as
     * unprotected as one with none. */
    magnus_phase_init(&engine);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_ROUTE, 100, "route",
                                 admit_handler, NULL) == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_RESPONSE, 100, "resp",
                                 admit_handler, NULL) == 0);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_LOG, 100, "log",
                                 admit_handler, NULL) == 0);
    assert(!magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_REQUIRED, &engine,
                                       error, sizeof(error)));

    /* Fails closed on a malformed call: no engine means no AUTH hook,
     * which under REQUIRED is a refusal, not a pass. */
    assert(!magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_REQUIRED, NULL,
                                       error, sizeof(error)));
    /* ...and refuses just the same with nowhere to write the reason,
     * rather than treating "cannot explain" as "cannot refuse". */
    assert(!magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_REQUIRED, NULL,
                                       NULL, 0));
    assert(!magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_REQUIRED, NULL,
                                       error, 0));

    /* A one-byte buffer still gets a NUL-terminated (empty) string
     * rather than an unterminated one. */
    {
        char tiny[1] = { 'x' };
        assert(!magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_REQUIRED, NULL,
                                           tiny, sizeof(tiny)));
        assert(tiny[0] == '\0');
    }

    /* 2.41 red-team: hook registration followed by re-init/clearing must
     * fail closed again under REQUIRED, and any unrecognized/out-of-range
     * profile enum value must also fail closed rather than silently falling
     * back to OFF. */
    magnus_phase_init(&engine);
    assert(magnus_phase_register(&engine, MAGNUS_PHASE_AUTH, 100, "authn",
                                 admit_handler, NULL) == 0);
    assert(magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_REQUIRED, &engine,
                                      error, sizeof(error)));
    magnus_phase_init(&engine);
    assert(magnus_phase_hook_count(&engine, MAGNUS_PHASE_AUTH) == 0);
    assert(!magnus_phase_profile_check(MAGNUS_AUTH_PROFILE_REQUIRED, &engine,
                                       error, sizeof(error)));
    assert(strstr(error, "0 MAGNUS_PHASE_AUTH hooks") != NULL);

    error[0] = '\0';
    assert(!magnus_phase_profile_check((magnus_auth_profile_t) 99, &engine,
                                       error, sizeof(error)));
    assert(strstr(error, "unrecognized profile") != NULL);
    assert(!magnus_phase_profile_check((magnus_auth_profile_t) -1, &engine,
                                       error, sizeof(error)));

    assert(printf("test-auth-profile: ok\n") >= 0);
    return 0;
}
