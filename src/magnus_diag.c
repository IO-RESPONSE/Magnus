#include "magnus_diag.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>


static magnus_stderr_mode_t stderr_mode = MAGNUS_STDERR_UNPROBED;
static int stderr_private_fd = -1;

/* Identity of the description fd 2 pointed at when the mode above was
 * decided. cycle1231 RT-110 adjudicated once and left "a future log
 * rotation that swaps fd 2 would need re-adjudication" as residual
 * risk 4; re-checking it costs one fstat() per emit (once per 1 Hz
 * flush on the access-log path, once per message on this one), which
 * is small enough that the risk is better closed by construction than
 * documented. A swapped-in fd of the SAME kind still re-adjudicates
 * correctly -- that is the point of comparing st_ino/st_dev/st_rdev
 * rather than just the kind. */
static bool stderr_identity_valid = false;
static dev_t stderr_identity_dev = 0;
static ino_t stderr_identity_ino = 0;
static dev_t stderr_identity_rdev = 0;
static mode_t stderr_identity_mode = 0;
static int stderr_identity_access = -1;

static void
stderr_drop_private(void)
{
    int private_fd = stderr_private_fd;
    stderr_private_fd = -1;
    if (private_fd >= 0 && close(private_fd) != 0) {
        /* Nothing safe remains to do: on Linux the descriptor is
         * released even when close() reports EINTR, and retrying
         * could close an unrelated descriptor that reused the
         * number. The fd is already forgotten above, so no later
         * path can close it a second time. */
    }
}

/* What kind of thing fd 2 is, and therefore which no-stall mechanism
 * writing to it needs. Moved here from src/magnus.c's access-log
 * fallback in cycle1431 (RT-111) so there is one copy; the history
 * and the measurements are cycle1231's (RT-110).
 *
 * THE LEAK. It used to be kept with O_NONBLOCK, set on a dup() of stderr.
 * dup() shares the *open file description*, so the flag was never private to
 * this process: it landed on STDERR_FILENO itself and on every other process
 * holding the same description -- under magnusd that is magnusd and both
 * sibling cells, and under a plain `magnus 2>&1 | logger` it is the
 * operator's whole pipeline. Those writers then take an EAGAIN or a short
 * write they never asked for, and a stdio writer loses its line's tail
 * without noticing: the same truncated-record class RT-107 removed from this
 * very path, exported to writers that never opted into it.
 *
 * cycle1031 RT-109 narrowed it by reopening a *pipe* through /proc/self/fd
 * for an independent description -- but only a pipe. Measured on the 2.56.0
 * tree (one logged request per kind, then F_GETFL read by the parent on its
 * own descriptor for the same description):
 *
 *   pipe                   clean   (RT-109's reopen)
 *   AF_UNIX stream socket  LEAK    (reopen fails ENXIO -> dup path)
 *   AF_UNIX seqpacket      LEAK      "
 *   regular file           LEAK    (reopen deliberately skipped)
 *   tty                    LEAK      "
 *
 * Four of five, including the journald socket a systemd unit hands the
 * worker and the terminal an operator runs the binary on. A socket cannot be
 * reopened through /proc/self/fd at all, so widening that branch cannot
 * close this.
 *
 * THE RULE NOW: no mechanism here may change a flag on a description this
 * process did not create alone. There is then no flag left to leak on any
 * kind of fd -- the leak is closed by construction rather than by a
 * per-kind exception list. What replaces it has to be chosen per kind,
 * because no single flag-free mechanism is no-stall on all of them.
 *
 *   S_ISFIFO -> poll(POLLOUT, timeout 0) + a write capped at PIPE_BUF.
 *       Exact, not best-effort: Linux asserts POLLOUT on a pipe only while at
 *       least PIPE_BUF bytes are free (measured: on a 65536-byte pipe POLLOUT
 *       cleared with 61441 bytes queued, i.e. at exactly 4095 bytes of room),
 *       and POSIX makes a write of <= PIPE_BUF atomic. So a write poll has
 *       just admitted can neither block nor come back short. The second
 *       property is a bonus for RT-107: on a pipe the short write whose
 *       dropped remainder spliced two records together is now unreachable,
 *       rather than routine.
 *
 *   S_ISSOCK -> send(MSG_DONTWAIT | MSG_NOSIGNAL).
 *       Per-call non-blocking, so it needs no flag on the description at all
 *       -- which is the whole reason the socket case, the one RT-109 could
 *       not reach, is now covered. poll+cap is NOT usable here: a socket's
 *       POLLOUT tracks send-buffer *memory accounting*, not free bytes
 *       (unix_writable() wants sk_wmem_alloc * 4 <= sk_sndbuf), so it can be
 *       asserted with far less than PIPE_BUF of room. Measured with
 *       one-byte writes: POLLOUT cleared after 70 bytes on a default
 *       SO_SNDBUF and after 2 bytes on a 2 KiB one, and a worker using
 *       poll+PIPE_BUF against a stalled 2 KiB-sndbuf socket froze after 70
 *       requests -- the contract broken by the mechanism meant to keep it.
 *       This is the same call the log-cell branch above already makes, which
 *       is where the pattern comes from.
 *
 *   S_ISREG -> a plain write().
 *       A regular file never returns EAGAIN and POLLOUT on one is always
 *       asserted, so O_NONBLOCK was a pure no-op here and there is nothing to
 *       replace: dropping the flag removes the leak and changes nothing else.
 *       (Disk I/O can still wait, but no flag or poll on any fd has ever
 *       changed that.)
 *
 *   everything else (tty, character device, or fstat() failing) ->
 *       /proc/self/fd/2 reopened O_WRONLY|O_NONBLOCK|O_NOCTTY|O_CLOEXEC.
 *       A tty is reachable through /proc/self/fd, so this yields an
 *       INDEPENDENT description whose O_NONBLOCK is genuinely private --
 *       RT-109's trick, now applied to the kind that needs it instead of the
 *       kind that does not. It is needed because a tty line discipline
 *       asserts POLLOUT on as little as one byte of room: measured, a worker
 *       using poll+PIPE_BUF against a pty master nobody reads froze after 210
 *       requests. O_NOCTTY matters -- the worker is a session leader under
 *       magnusd and under the suite's own start_new_session, so opening a tty
 *       without it would make that terminal its controlling terminal.
 *       If the reopen fails, fall back to the poll+PIPE_BUF path, which is
 *       still strictly better than the removed dup(): never a leak, and
 *       no-stall for every fd kind whose POLLOUT means what a pipe's does.
 *       Residual risk is recorded in docs/ARCHITECTURE.md.
 *
 *
 * The two boundaries RT-110 left as residual risks -- the mode being
 * adjudicated once and never revisited, and an fd 2 that cannot be
 * written at all being treated as a slow consumer -- are closed in the
 * body below and in magnus_stderr_try_write(); each carries its own
 * comment there. */
magnus_stderr_mode_t
magnus_stderr_mode(void)
{
    struct stat info = {0};
    int access_mode = -1;
    int saved = errno;

    if (fstat(STDERR_FILENO, &info) != 0) {
        /* EBADF is the one case that is not a transient: fd 2 is not a
         * descriptor, so there is nothing to reopen either (RT-110
         * residual risk 5 -- the pre-cycle1431 code fell through to
         * the poll path, where POLLNVAL made every write accept zero
         * bytes forever and the caller parked a batch that was never
         * counted as dropped). Not sticky: a later dup2() onto fd 2
         * is picked up by the very next call. */
        stderr_drop_private();
        stderr_identity_valid = false;
        stderr_mode = errno == EBADF ? MAGNUS_STDERR_DEAD
                                     : MAGNUS_STDERR_POLL;
        errno = saved;
        return stderr_mode;
    }
    /* The access mode is part of the identity, and for a reason of its
     * own: a stderr opened O_RDONLY -- `magnus 2</var/log/magnus.err`,
     * or a pipe's read end handed over by mistake -- is as unusable as
     * a closed one, and before cycle1431 it looked like a perfectly
     * ordinary regular file or pipe whose consumer happened never to
     * take a byte. Measured on 2.57.0: ten logged requests against an
     * O_RDONLY regular-file stderr left 6.6 KB of records parked in the
     * worker's batch buffer with magnus_access_log_dropped_bytes_total
     * still reading 0 -- RT-110 residual risk 5's shape, reachable with
     * one shell redirect rather than only through a closed fd. */
    access_mode = fcntl(STDERR_FILENO, F_GETFL);
    if (stderr_identity_valid
        && stderr_mode != MAGNUS_STDERR_UNPROBED
        && info.st_dev == stderr_identity_dev
        && info.st_ino == stderr_identity_ino
        && info.st_rdev == stderr_identity_rdev
        && (info.st_mode & S_IFMT) == (stderr_identity_mode & S_IFMT)
        && (access_mode & O_ACCMODE) == stderr_identity_access) {
        errno = saved;
        return stderr_mode;
    }

    stderr_drop_private();
    if (S_ISSOCK(info.st_mode))      stderr_mode = MAGNUS_STDERR_SOCKET;
    else if (S_ISREG(info.st_mode))  stderr_mode = MAGNUS_STDERR_REGULAR;
    else if (S_ISFIFO(info.st_mode)) stderr_mode = MAGNUS_STDERR_POLL;
    else                             stderr_mode = MAGNUS_STDERR_PRIVATE;

    if (stderr_mode == MAGNUS_STDERR_PRIVATE) {
        int private_fd = open("/proc/self/fd/2",
                              O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        if (private_fd >= 0) {
            /* stderr_drop_private() above already released any
             * previous private descriptor; close again here, in the
             * same function as the assignment, so no path can
             * overwrite a still-open descriptor and leak it. */
            if (stderr_private_fd >= 0
                && close(stderr_private_fd) != 0) {
                /* As in stderr_drop_private(): no safe retry. */
            }
            stderr_private_fd = private_fd;
        }
        if (stderr_private_fd < 0) {
            /* No /proc, or a pts that has been released. The poll path
             * is the fallback: still never a flag on the shared
             * description, and on a terminal that is genuinely stalled
             * (flow stopped, master unread) the ldisc reports no room
             * at all, so POLLOUT stays clear and nothing is written.
             * A terminal that is merely slow can make a write here
             * wait for the ldisc to drain -- the one residual case,
             * recorded in docs/ARCHITECTURE.md. */
            stderr_mode = MAGNUS_STDERR_POLL;
        }
    }
    /* ...but only for the modes that write fd 2 itself. PRIVATE does
     * not: /proc/self/fd/2 is reopened O_WRONLY, so a read-only tty is
     * rescued by exactly the mechanism that mode exists for. */
    if (stderr_mode != MAGNUS_STDERR_PRIVATE && access_mode >= 0
        && (access_mode & O_ACCMODE) == O_RDONLY)
        stderr_mode = MAGNUS_STDERR_DEAD;
    stderr_identity_dev = info.st_dev;
    stderr_identity_ino = info.st_ino;
    stderr_identity_rdev = info.st_rdev;
    stderr_identity_mode = info.st_mode;
    stderr_identity_access = access_mode & O_ACCMODE;
    stderr_identity_valid = true;
    errno = saved;
    return stderr_mode;
}

bool
magnus_stderr_dead(void)
{
    return magnus_stderr_mode() == MAGNUS_STDERR_DEAD;
}

size_t
magnus_stderr_try_write(const void *data, size_t length)
{
    const char *bytes = (const char *) data;
    ssize_t written = 0;
    size_t sent = 0;
    unsigned chunk = 0;
    int saved = errno;

    if (data == NULL || length == 0) return 0;
    switch (magnus_stderr_mode()) {
    case MAGNUS_STDERR_DEAD:
        errno = saved;
        return 0;
    case MAGNUS_STDERR_SOCKET:
        written = send(STDERR_FILENO, bytes, length,
                       MSG_DONTWAIT | MSG_NOSIGNAL);
        if (written < 0 && errno == EBADF) stderr_mode = MAGNUS_STDERR_DEAD;
        errno = saved;
        return written > 0 ? (size_t) written : 0;
    case MAGNUS_STDERR_REGULAR:
        written = write(STDERR_FILENO, bytes, length);
        if (written < 0 && errno == EBADF) stderr_mode = MAGNUS_STDERR_DEAD;
        errno = saved;
        return written > 0 ? (size_t) written : 0;
    case MAGNUS_STDERR_PRIVATE:
        written = write(stderr_private_fd, bytes, length);
        if (written < 0 && errno == EBADF) {
            /* The reopened description itself went bad (a released pts,
             * say) while fd 2 still looks the same, so re-adjudication
             * would not notice. Give it up rather than write into a
             * descriptor that answers EBADF for the rest of the
             * process's life. */
            stderr_drop_private();
            stderr_mode = MAGNUS_STDERR_DEAD;
        }
        errno = saved;
        return written > 0 ? (size_t) written : 0;
    default:
        break;
    }
    /* The poll+cap path. A short write ends the attempt immediately: it
     * means the room poll reported ran out, so the next write would be
     * the one that waits. POLLNVAL/POLLERR mean fd 2 is unusable --
     * force re-adjudication so the DEAD verdict above can be reached
     * instead of silently accepting zero bytes for the rest of the
     * process's life. */
    for (chunk = 0; chunk < MAGNUS_STDERR_WRITE_CHUNKS; chunk++) {
        struct pollfd probe = {0};
        size_t want = length - sent;
        if (want == 0) break;
        if (want > MAGNUS_STDERR_WRITE_MAX) want = MAGNUS_STDERR_WRITE_MAX;
        probe.fd = STDERR_FILENO;
        probe.events = POLLOUT;
        probe.revents = 0;
        if (poll(&probe, 1, 0) != 1) break;
        if ((probe.revents & (POLLNVAL | POLLERR)) != 0) {
            /* Not a consumer that is behind: fd 2 is unusable. Say so,
             * so the callers that park an unwritten remainder give up
             * on it and count it instead of holding it forever. The
             * identity stays cached, so a dup2() of a DIFFERENT
             * description onto fd 2 still re-adjudicates. */
            stderr_mode = MAGNUS_STDERR_DEAD;
            break;
        }
        if ((probe.revents & POLLOUT) == 0) break;
        written = write(STDERR_FILENO, bytes + sent, want);
        if (written <= 0) {
            if (written < 0 && errno == EBADF) stderr_mode = MAGNUS_STDERR_DEAD;
            break;
        }
        sent += (size_t) written;
        if ((size_t) written < want) break;
    }
    errno = saved;
    return sent;
}

/* ---- the diagnostic layer ------------------------------------------ */

/* Large enough for the longest line any caller produces -- main()'s
 * usage string is 1074 bytes -- and at most PIPE_BUF, so on a pipe a
 * whole message either goes out in the one atomic write poll admitted
 * or is not started at all. An over-long message cannot therefore be
 * the thing that creates a fragment. */
#define MAGNUS_DIAG_MAX ((size_t) PIPE_BUF)

static bool diag_bounded = false;
static char diag_park[MAGNUS_DIAG_MAX] = {0};
static size_t diag_park_length = 0;
static unsigned long long diag_dropped = 0;
static unsigned long long diag_dropped_bytes = 0;
static unsigned long long diag_reported = 0;

void
magnus_diag_set_bounded(bool bounded) { diag_bounded = bounded; }

bool
magnus_diag_is_bounded(void) { return diag_bounded; }

unsigned long long
magnus_diag_dropped_total(void) { return diag_dropped; }

unsigned long long
magnus_diag_dropped_bytes_total(void) { return diag_dropped_bytes; }

/* Blocking, complete delivery -- the pre-loop contract, and byte for
 * byte what fprintf(stderr, ...) did. Deliberately writes fd 2
 * directly: never the O_NONBLOCK private description, and never a flag
 * change. */
static void
diag_write_blocking(const char *bytes, size_t length)
{
    size_t sent = 0;
    while (sent < length) {
        ssize_t written = write(STDERR_FILENO, bytes + sent, length - sent);
        if (written > 0) { sent += (size_t) written; continue; }
        if (written < 0 && errno == EINTR) continue;
        return;
    }
}

static void diag_report_drops(void);

bool
magnus_diag_parked(void) { return diag_park_length > 0; }

void
magnus_diag_pump(void)
{
    while (diag_park_length > 0) {
        size_t sent = 0;
        if (magnus_stderr_dead()) {
            /* The tail can never leave; stop owing it and count it. */
            diag_dropped++;
            diag_dropped_bytes += diag_park_length;
            diag_park_length = 0;
            return;
        }
        sent = magnus_stderr_try_write(diag_park, diag_park_length);
        if (sent == 0) {
            /* try_write can discover DEAD on the spot (EBADF, POLLNVAL),
             * so re-check after it rather than only before. */
            if (magnus_stderr_dead()) {
                diag_dropped++;
                diag_dropped_bytes += diag_park_length;
                diag_park_length = 0;
            }
            return;
        }
        diag_park_length -= sent;
        if (diag_park_length > 0)
            memmove(diag_park, diag_park + sent, diag_park_length);
    }
    /* The sink is taking bytes again. Say what was lost now, from the
     * caller's sweep, rather than waiting for a process that may have
     * nothing more to say to say it. */
    if (diag_bounded) diag_report_drops();
}

/* One message, under the no-stall contract. Whole, parked whole, or
 * dropped whole: a diagnostic that got half-written and then abandoned
 * would let the NEXT message be spliced onto its tail, which is exactly
 * the forged-record defect RT-107 removed from the access log. */
static void
diag_emit_bounded(const char *bytes, size_t length)
{
    size_t sent = 0;

    magnus_diag_pump();
    if (diag_park_length > 0 || magnus_stderr_dead()) {
        diag_dropped++;
        diag_dropped_bytes += length;
        return;
    }
    sent = magnus_stderr_try_write(bytes, length);
    if (sent == 0) {
        /* Nothing left the buffer, so there is no fragment to finish:
         * a clean whole-message drop. */
        diag_dropped++;
        diag_dropped_bytes += length;
        return;
    }
    if (sent < length) {
        /* Only reachable on a SOCK_STREAM stderr (a pipe cannot short-
         * write a <= PIPE_BUF buffer poll admitted, a seqpacket socket
         * is all-or-nothing, a regular file does not come up short).
         * The remainder is owed, not lost: it is finished by the next
         * pump, and until then further messages are dropped and counted
         * rather than glued onto it. */
        diag_park_length = length - sent;
        memcpy(diag_park, bytes + sent, diag_park_length);
    }
}

/* As soon as the sink takes bytes again, say how much was given up on.
 * This is the only drop observability magnusd and the cells have (the
 * worker also exports the two counters on /metrics), and it is written
 * through the same whole-or-nothing path, so a sink that is still
 * stalled simply leaves the report for later. */
static void
diag_report_drops(void)
{
    char line[160] = {0};
    int n = 0;

    if (diag_dropped <= diag_reported || diag_park_length > 0) return;
    n = snprintf(line, sizeof(line),
                 "magnus: diag: dropped %llu diagnostic message(s) / %llu "
                 "byte(s) while stderr would not take them\n",
                 diag_dropped - diag_reported, diag_dropped_bytes);
    if (n <= 0 || (size_t) n >= sizeof(line)) return;
    if (magnus_stderr_try_write(line, (size_t) n) == (size_t) n)
        diag_reported = diag_dropped;
}


/* One byte of a log field, classified for magnus_diag_sanitize_log()
 * and the sink-side pass in magnus_diag_v(). `at`/`remaining` let the
 * multi-byte sequences be recognised without reading past the field:
 * a raw 0x80..0x9F byte is a UTF-8 continuation byte (Hangul targets
 * are full of them) and must survive, while the UTF-8 ENCODING of a
 * C1 control (0xC2 0x80..0x9F, e.g. U+0085 NEL) and U+2028/U+2029
 * are line boundaries to some log consumers and must not. Returns
 * how many bytes starting at `at` are replaced by '?' (0 = keep). */
static size_t
diag_log_forbidden_span(const unsigned char *at, size_t remaining)
{
    unsigned char byte = 0;

    if (at == NULL || remaining == 0) return 0;
    byte = at[0];
    if (byte < 0x20u || byte == 0x7fu) return 1;
    if (byte == 0xc2u && remaining >= 2
        && at[1] >= 0x80u && at[1] <= 0x9fu)
        return 2;
    if (byte == 0xe2u && remaining >= 3 && at[1] == 0x80u
        && (at[2] == 0xa8u || at[2] == 0xa9u))
        return 3;
    return 0;
}

size_t
magnus_diag_sanitize_log(char *dst, size_t dst_capacity, const char *src)
{
    const char *text = src != NULL ? src : "(null)";
    size_t length = 0;
    size_t written = 0;
    size_t index = 0;

    if (dst == NULL || dst_capacity == 0) return 0;
    dst[0] = '\0';
    length = strlen(text);
    while (index < length && written + 1 < dst_capacity) {
        size_t span = diag_log_forbidden_span(
            (const unsigned char *) text + index, length - index);
        size_t step = span > 0 ? span : 1;
        size_t offset = 0;
        for (offset = 0; offset < step && written + 1 < dst_capacity;
             offset++) {
            dst[written] = span > 0 ? '?' : text[index + offset];
            written++;
        }
        index += step;
    }
    dst[written] = '\0';
    return written;
}

/* Sink-side pass over one formatted diagnostic: every forbidden byte
 * becomes '?', except a single trailing LF, which is the record's
 * own terminator. An embedded LF/CR/ESC/TAB -- the forged-record and
 * terminal-escape shapes -- therefore cannot reach stderr from any
 * magnus_diag() caller, whatever string it interpolated. */
static void
diag_sanitize_message(char *message, size_t length)
{
    size_t limit = length;
    size_t index = 0;

    if (message == NULL || length == 0) return;
    if (message[length - 1] == '\n') limit = length - 1;
    while (index < limit) {
        size_t span = diag_log_forbidden_span(
            (const unsigned char *) message + index, limit - index);
        size_t step = span > 0 ? span : 1;
        size_t offset = 0;
        if (span > 0) {
            for (offset = 0; offset < span; offset++)
                message[index + offset] = '?';
        }
        index += step;
    }
}

/* Format-string guard: every caller passes a string literal (enforced
 * by the printf format attribute), and this rejects the conversions
 * that make a format string exploitable if one ever stopped being a
 * literal -- %n (write), %* (caller-controlled width/precision) and
 * positional %N$ forms. Unknown conversions are refused outright. */
static bool
magnus_format_is_safe(const char *format)
{
    if (format == NULL) return false;
    for (const char *p = format; *p != '\0'; p++) {
        if (*p != '%') continue;
        p++;
        if (*p == '%') continue;
        while (*p == '-' || *p == '+' || *p == ' ' || *p == '#'
               || *p == '0' || *p == '\'')
            p++;
        if (*p == '*') return false;
        while (*p >= '0' && *p <= '9') p++;
        if (*p == '$') return false;
        if (*p == '.') {
            p++;
            if (*p == '*') return false;
            while (*p >= '0' && *p <= '9') p++;
        }
        if (p[0] == 'h' && p[1] == 'h') p += 2;
        else if (p[0] == 'l' && p[1] == 'l') p += 2;
        else if (*p == 'h' || *p == 'l' || *p == 'j' || *p == 'z'
                 || *p == 't' || *p == 'L')
            p++;
        if (*p == '\0' || *p == 'n') return false;
        if (strchr("diouxXeEfFgGaAcsp", *p) == NULL) return false;
    }
    return true;
}

void
magnus_diag_v(const char *format, va_list args)
{
    char message[MAGNUS_DIAG_MAX] = {0};
    va_list copy = {0};
    int formatted = 0;
    int saved = errno;

    if (!magnus_format_is_safe(format)) return;
    va_copy(copy, args);
    formatted = vsnprintf(message, sizeof(message), format, copy);
    va_end(copy);
    if (formatted < 0) { errno = saved; return; }
    if ((size_t) formatted >= sizeof(message)) {
        /* Longer than any current caller produces (the usage string is
         * the widest at ~1 KiB against this PIPE_BUF buffer). Publish
         * the truncated record with an explicit marker instead of
         * re-formatting through stdio: a vfprintf(stderr, format, ...)
         * fallback would bypass both the bounded no-stall contract
         * and the log-injection sanitizer below, and would keep a
         * non-literal format string on a stdio sink. The marker makes
         * the cut visible rather than silent. */
        size_t length = sizeof(message) - 1;
        const char marker[] = "...\n";
        size_t marker_length = sizeof(marker) - 1;
        if (length > marker_length)
            memcpy(message + length - marker_length, marker,
                   marker_length);
        message[length] = '\0';
        diag_sanitize_message(message, length);
        if (!diag_bounded) {
            diag_write_blocking(message, length);
            errno = saved;
            return;
        }
        magnus_diag_pump();
        diag_emit_bounded(message, length);
        errno = saved;
        return;
    }
    diag_sanitize_message(message, (size_t) formatted);
    if (!diag_bounded) {
        diag_write_blocking(message, (size_t) formatted);
        errno = saved;
        return;
    }
    magnus_diag_pump();          /* also publishes the catch-up line */
    diag_emit_bounded(message, (size_t) formatted);
    errno = saved;
}

void
magnus_diag(const char *format, ...)
{
    va_list args = {0};
    va_start(args, format);
    magnus_diag_v(format, args);
    va_end(args);
}

void
magnus_diag_errno(const char *context)
{
    int saved = errno;
    magnus_diag("%s: %s\n",
                context != NULL ? context : "(null context)",
                strerror(saved));
    errno = saved;
}
