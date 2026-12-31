/* Bounded, leak-free diagnostic output on stderr (cycle1431 RT-111).
 *
 * Two layers live here, both about the one fd every magnus process
 * writes human-readable output to.
 *
 * 1. magnus_stderr_*  -- the shared answer to "what KIND of thing is
 *    fd 2, and how much of this buffer will the kernel take right now
 *    without ever making me wait?". cycle1231 RT-110 worked this out
 *    for the worker's access-log fallback and kept it private to
 *    src/magnus.c; it is the same question for every other writer, so
 *    it is one implementation now. The contract it enforces, verbatim
 *    from RT-110: this process never changes a flag on stderr's open
 *    file description, because that description is SHARED with
 *    magnusd, with both sibling cells and with whatever the operator
 *    put on the other end of `2>&1 |`. The no-stall property is
 *    obtained per fd kind by a mechanism that needs no flag:
 *
 *      pipe         poll(POLLOUT, 0) + a PIPE_BUF-capped write(). On
 *                   Linux a pipe reports POLLOUT only with at least
 *                   PIPE_BUF bytes free and POSIX makes a write that
 *                   size atomic, so an admitted write can neither
 *                   block nor come up short. Exact, not best-effort.
 *      socket       send(MSG_DONTWAIT | MSG_NOSIGNAL) -- per-call
 *                   non-blocking, so nothing is left on the
 *                   description. This is journald's case.
 *      regular file O_NONBLOCK was always a no-op here; a plain
 *                   write() it is.
 *      everything   /proc/self/fd/2 reopened O_WRONLY|O_NONBLOCK|
 *      else         O_NOCTTY|O_CLOEXEC: a genuinely private
 *                   description whose flags are nobody else's. This
 *                   is the tty case. O_NOCTTY is not optional -- a
 *                   worker under magnusd is a session leader and
 *                   without it that terminal would become its
 *                   controlling terminal.
 *      fd 2 closed  nothing can ever be written; say so (DEAD) rather
 *                   than parking bytes forever behind a POLLNVAL.
 *
 * 2. magnus_diag()    -- the process's own diagnostics
 *    ("magnus: stopped", "magnusd: worker 0 exited", every QUIC error
 *    line, ...), which were plain blocking fprintf(stderr, ...) up to
 *    2.57.0 and so could park the process on a stalled consumer.
 *    Measured on 2.57.0 with a full pty as stderr: SIGTERM did not
 *    terminate the worker (stuck in a tty write, exited 0.1s after the
 *    consumer drained), SIGHUP froze the whole event loop, the drain
 *    timeout never fired, magnusd's SIGTERM hung its entire tree, and
 *    the log cell blocked in its own "dropped N malformed batch(es)"
 *    line long enough for magnusd's 15s watchdog to SIGKILL it.
 *
 *    The contract is the access log's, which cycle0631/RT-107/RT-110
 *    already pinned by measurement: never wait, never emit a partial
 *    line that the next message could be spliced onto, and count what
 *    is given up on. Concretely, once magnus_diag_set_bounded(true)
 *    has been called -- at the point the process takes on
 *    responsibility for making progress, i.e. entering its event /
 *    supervision / cell loop -- a message is written whole, parked
 *    whole, or dropped whole and counted. Before that call (argument
 *    parsing, configuration errors, usage) a diagnostic still blocks
 *    until it is fully delivered, which is the right contract there:
 *    nothing is being served yet and losing the reason a process
 *    refused to start helps nobody.
 *
 *    Dropped messages are not silent: the count is exported as
 *    magnus_diag_dropped_total / magnus_diag_dropped_bytes_total on
 *    the worker's /metrics, and every process additionally emits one
 *    catch-up line of its own as soon as the sink drains, which is the
 *    only observability magnusd and the cells have.
 */
#ifndef MAGNUS_DIAG_H
#define MAGNUS_DIAG_H

#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>

/* The poll+cap path's per-write ceiling and its bound on write()s per
 * call. PIPE_BUF (4096 on Linux) is both the size POSIX makes a pipe
 * write atomic up to and the amount Linux guarantees is free whenever
 * poll() asserts POLLOUT on a pipe, so a capped write poll has just
 * admitted can neither block nor come back short. Two chunks is what it
 * takes to empty the worker's 8 KiB access-log batch in a single pass
 * -- the cap bounds the loop, it does not throttle throughput. A caller
 * with a bigger buffer must raise the chunk count or accept more than
 * one call per buffer; src/magnus.c static-asserts its own. */
#define MAGNUS_STDERR_WRITE_MAX    ((size_t) PIPE_BUF)
#define MAGNUS_STDERR_WRITE_CHUNKS 2u

typedef enum {
    MAGNUS_STDERR_UNPROBED = 0,
    MAGNUS_STDERR_POLL,      /* pipe (and the reopen-failure fallback) */
    MAGNUS_STDERR_SOCKET,    /* AF_UNIX stream/seqpacket, e.g. journald */
    MAGNUS_STDERR_REGULAR,   /* 2>>/var/log/magnus.err */
    MAGNUS_STDERR_PRIVATE,   /* tty &c: reopened private description */
    MAGNUS_STDERR_DEAD       /* fd 2 is not a file descriptor at all */
} magnus_stderr_mode_t;

/* Adjudicate (or re-adjudicate) what fd 2 is. Cheap: one fstat(), plus
 * one open() on the first transition into MAGNUS_STDERR_PRIVATE. */
magnus_stderr_mode_t magnus_stderr_mode(void);

/* True when fd 2 cannot accept a byte now or ever (it is closed). The
 * callers that park an unwritten remainder use this to give up on it
 * and count it instead of holding it forever. */
bool magnus_stderr_dead(void);

/* Hand `length` bytes to stderr without ever waiting; returns how many
 * the kernel actually took (0 .. length). The caller owns whatever is
 * left: park it (access log, RT-107) or drop and count it (diagnostics). */
size_t magnus_stderr_try_write(const void *data, size_t length);
/* RT-174: report EFBIG per write. A truncated file can recover. */
size_t magnus_stderr_write_log(const void *data, size_t length, bool *limited);

/* printf(3)-style diagnostic. See the contract above. errno is
 * preserved across the call, so `magnus_diag(...); perror-ish use of
 * errno` stays valid -- fprintf() never promised that. */
void magnus_diag(const char *format, ...)
    __attribute__((format(printf, 1, 2)));
void magnus_diag_v(const char *format, va_list args)
    __attribute__((format(printf, 1, 0)));

/* perror() replacement: "<context>: <strerror(errno)>\n", errno intact. */
void magnus_diag_errno(const char *context);

/* Log-injection sanitizer for one externally influenced field (a path,
 * hostname, header value, config token, error string, ...). Copies
 * `src` into `dst` (capacity includes the NUL), replacing every byte
 * that could forge or splice a log record -- C0 controls including
 * CR, LF and TAB, DEL, the UTF-8 encoding of a C1 control, and
 * U+2028/U+2029 -- with '?'. Printable and multibyte text (Hangul
 * included) is copied byte for byte. A NULL `src` becomes "(null)".
 * Returns the length written, excluding the NUL; 0 when `dst` is NULL
 * or `dst_capacity` is 0. Truncation never splits the result into a
 * second record: the copy is one bounded, control-free field.
 *
 * magnus_diag() additionally applies the same replacement to the
 * whole formatted message at the sink (preserving its single
 * trailing LF), so a caller that interpolates an external string
 * with %s cannot forge a record even if it forgets this helper.
 * Callers building a log record outside magnus_diag() (access log,
 * audit log) sanitize each external field with this helper. */
size_t magnus_diag_sanitize_log(char *dst, size_t dst_capacity,
                                const char *src);

/* Switch from "block until delivered" to the no-stall contract. Called
 * once per process, as it enters the loop that owes the outside world
 * progress. Never switched back: a shutdown diagnostic is exactly the
 * one that must not be able to hold the process open. */
void magnus_diag_set_bounded(bool bounded);
bool magnus_diag_is_bounded(void);

/* Push any parked tail out, without waiting. Safe to call from a sweep;
 * a no-op when nothing is parked. */
void magnus_diag_pump(void);

/* True while a diagnostic tail is parked -- i.e. the next bytes stderr
 * owes are the remainder of a half-written diagnostic. A caller that
 * writes bytes of its OWN to stderr must not put them ahead of that
 * tail: they would be spliced onto a diagnostic's fragment, which is
 * the forged-record defect RT-107 removed from the access log, arrived
 * at from the other side. The log cell's record relay (cycle1631
 * RT-112) consults this before every relay write; magnus_diag() itself
 * does not need it, because diag_emit_bounded() already drops a whole
 * message rather than glue it onto a parked one.
 *
 * Expect it to be false: a park needs a sink that takes PART of a
 * <= MAGNUS_DIAG_MAX buffer, and cycle1631 measured that none of the
 * kinds adjudicated above does. A pipe is atomic to PIPE_BUF under
 * POLLOUT; an AF_UNIX stream or seqpacket socket allocates its skb in
 * one go (a 3000-byte send into a filled 4 KiB-sndbuf socket answered
 * EAGAIN, never a partial); a pty's line discipline likewise (same
 * message, same answer); a regular file does not come up short. So the
 * relay's check is cheap insurance against a sink that behaves
 * otherwise, and tests/test-diag.c pins the invariant that makes it
 * unnecessary on the rest -- a diagnostic a stalled sink refuses is
 * dropped WHOLE and leaves no tail. */
bool magnus_diag_parked(void);

unsigned long long magnus_diag_dropped_total(void);
unsigned long long magnus_diag_dropped_bytes_total(void);

#endif /* MAGNUS_DIAG_H */
