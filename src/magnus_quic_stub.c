#include "magnus_quic.h"

#include <errno.h>
#include <stdio.h>

/* HTTP3=off: keep the shared event loop and metrics interface intact.
 * Configuration and CLI reject QUIC before startup. Fail closed if a
 * future entry point nevertheless tries to initialize the transport.
 *
 * cycle0231 RT-98: this translation unit and the -DMAGNUS_NO_HTTP3 the
 * Makefile's own HTTP3=off branch adds beside it are ONE decision, and
 * the two halves live in two different `ifeq` lines that nothing else
 * ties together. Everything that refuses QUIC before startup --
 * magnus_config_load()'s quic_listen/quic_max_connections rejection
 * (src/magnus_config.c), main()'s --quic-port rejection and the
 * magnus_http3_supported gauge (src/magnus.c) -- keys off the macro,
 * never off which of the two QUIC translation units was actually
 * linked. A tree that compiled THIS file with the macro missing would
 * therefore accept `quic_listen = 443`, report itself as HTTP/3-capable
 * on /metrics, and then refuse to boot from magnus_quic_init() below
 * (before cycle0231, silently: see the diagnostics added there). Make
 * that combination a compile error instead of a runtime surprise --
 * src/magnus_quic.c carries the mirror-image guard for the other
 * direction. */
#ifndef MAGNUS_NO_HTTP3
#error "magnus_quic_stub.c is the HTTP3=off translation unit: it must be compiled with -DMAGNUS_NO_HTTP3 (Makefile HTTP3=off), so that the configuration parser, the CLI and /metrics all agree that QUIC is absent."
#endif

/* Both of the two entry points that can still fail closed say so on
 * stderr, exactly as magnus_quic.h documents ("message already on
 * stderr") and as src/magnus_quic.c's real implementations do. Before
 * cycle0231 the init stub returned -1 silently, and main()'s own
 * magnus_quic_init() failure branch has no diagnostic of its own: the
 * whole process became a bare `return 1` with nothing on stderr at all
 * -- which magnusd reports as "REJECTED candidate startup/hash failed"
 * with no reason given, the same cycle0431 L-3 shape the gate-socket
 * bind failure was fixed for. The listener stub is additionally
 * perror()ed by main(), so keep its own line distinct from an
 * ENOTSUP-only report. */
int magnus_quic_init(const char *cert, const char *key)
{
    (void) cert;
    (void) key;
    /* Checked fprintf, not magnus_diag(): this stub must stay
     * self-contained (RT-98 links it alone into a driver), and
     * magnus_diag() would add an undefined reference there. The
     * return value is checked; a failed diagnostic still leaves
     * errno = ENOTSUP as the contract. */
    if (fprintf(stderr, "magnus: QUIC/HTTP3 is not compiled into this "
                        "build (HTTP3=off); magnus_quic_init() "
                        "refused\n") < 0) {
        /* stderr unavailable; reset the stream error indicator so
         * later diagnostics are not suppressed. ENOTSUP below is
         * the authoritative report. */
        clearerr(stderr);
    }
    errno = ENOTSUP;
    return -1;
}

int magnus_quic_create_listener(unsigned port, const magnus_bind_addr_t *addr)
{
    (void) addr;
    /* See magnus_quic_init() above. */
    if (fprintf(stderr, "magnus: QUIC/HTTP3 is not compiled into this "
                        "build (HTTP3=off); refusing to create a QUIC "
                        "listener on port %u\n", port) < 0) {
        /* stderr unavailable; reset the stream error indicator so
         * later diagnostics are not suppressed. ENOTSUP below is
         * the authoritative report. */
        clearerr(stderr);
    }
    errno = ENOTSUP;
    return -1;
}

bool magnus_quic_handle_upstream_event(int fd, uint32_t flags)
{
    (void) fd;
    (void) flags;
    return false;
}

void magnus_quic_begin_drain(void) {}

void magnus_quic_tick(int fd, int64_t now)
{
    (void) fd;
    (void) now;
}

void magnus_quic_configure(size_t limit) { (void) limit; }
void magnus_quic_listener_service(int fd) { (void) fd; }
void magnus_quic_run_ready(bool single) { (void) single; }
void magnus_quic_shutdown(void) {}
void magnus_quic_set_listener_closed(void) {}
bool magnus_quic_work_pending(void) { return false; }
unsigned long long magnus_quic_retry_total(void) { return 0; }
unsigned long long magnus_quic_migration_total(void) { return 0; }
size_t magnus_quic_active_connections(void) { return 0; }
