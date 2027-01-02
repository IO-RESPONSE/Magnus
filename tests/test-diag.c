/* cycle1431 RT-111: the diagnostic writer and the stderr fd-kind
 * adjudication it shares with the access-log fallback.
 *
 * Everything here needs fd 2 itself swapped out from under the process,
 * which no black-box test can do to a server it merely spawned --
 * tests/test-pentest.sh RT-111 covers what IS reachable that way (the
 * worker, magnusd and the log cell actually failing to terminate,
 * reload or drain behind a stalled stderr). The three boundaries
 * cycle1231's RT-110 report left as residual risks live here:
 *
 *   risk 4   the mode was adjudicated once, on the first flush, and
 *            never revisited -- so a later dup2() onto fd 2 left every
 *            write using the previous kind's mechanism.
 *   risk 5   fd 2 closed outright fell through to the poll path, where
 *            POLLNVAL made every write accept zero bytes forever, so a
 *            parked batch was never counted as lost.
 *   fallback the /proc/self/fd/2 reopen failing (the tty branch's own
 *            fallback) was never exercised by any test at all.
 *
 * House rule for this file: fd 2 is the device under test and spends
 * most of it closed, full, or pointing at something that cannot take a
 * line of text -- so nothing may be asserted while it is installed.
 * Every section captures what it observed, puts the real stderr back,
 * and only then checks. (Learned the hard way: an assert() that fires
 * while fd 2 is an eventfd hangs the test process, because glibc writes
 * the failure message there and an eventfd blocks once its counter
 * saturates.) Progress output goes to stdout.
 */
#include "magnus_diag.h"
#include "magnus_format.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdbool.h>
#include <pty.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int saved_stderr = -1;
static int failures = 0;

static void
restore(void)
{
    if (saved_stderr >= 0 && dup2(saved_stderr, STDERR_FILENO) < 0) abort();
}

/* Only ever called with the real stderr back in place. The format is
 * always a literal at the call site (printf attribute), and
 * magnus_format_bounded() rejects %n, %* and positional forms. */
static void
check_fail(const char *file, int line, const char *format, ...)
    __attribute__((format(printf, 3, 4)));
static void
check_fail(const char *file, int line, const char *format, ...)
{
    va_list args = {0};
    char rendered[512] = {0};
    int rendered_length = 0;
    if (printf("FAIL %s:%d: ", file, line) < 0) abort();
    va_start(args, format);
    rendered_length = magnus_format_bounded(rendered, sizeof(rendered),
                                            format, args);
    va_end(args);
    if (rendered_length < 0) abort();
    if (printf("%s", rendered) < 0) abort();
    if (printf("\n") < 0) abort();
    failures++;
}
#define CHECK(cond, ...)                                                   \
    do {                                                                   \
        if (!(cond)) check_fail(__FILE__, __LINE__, __VA_ARGS__);           \
    } while (0)

static void
install(int fd)
{
    if (dup2(fd, STDERR_FILENO) != STDERR_FILENO) abort();
}

static void
nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) abort();
}

/* Read everything a non-blocking fd has to offer. */
static size_t
slurp(int fd, char *out, size_t capacity)
{
    size_t total = 0;
    if (fd < 0 || out == NULL || capacity == 0) abort();
    for (;;) {
        ssize_t n = read(fd, out + total, capacity - total - 1);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n < 0) abort();
        if (n == 0) break;
        total += (size_t) n;
        if (total + 1 >= capacity) break;
    }
    out[total] = '\0';
    return total;
}

/* Fill a pipe until a write would block, so stderr is a consumer that
 * has stopped draining. Leaves the description non-blocking, which is
 * this test's own pipe and nobody else's. */
static size_t
stall_pipe(int write_end)
{
    size_t total = 0;
    nonblock(write_end);
    for (;;) {
        char block[4096] = {0};
        ssize_t n = 0;
        memset(block, 'X', sizeof(block));
        n = write(write_end, block, sizeof(block));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n <= 0) abort();
        total += (size_t) n;
    }
    /* Top it off a byte at a time: a 4096-byte write can fail with room
     * to spare, and a diagnostic line is only tens of bytes. */
    for (;;) {
        ssize_t n = write(write_end, "X", 1);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n <= 0) abort();
        total += (size_t) n;
    }
    return total;
}

/* ---- every kind fd 2 can be ----------------------------------------- */

static void
test_kinds(void)
{
    int fds[2] = {-1, -1}, stream[2] = {-1, -1};
    int seqpacket[2] = {-1, -1}, tmp = -1, master = -1, slave = -1;
    int event = -1;
    char path[] = "/tmp/magnus-diag-regularXXXXXX";
    magnus_stderr_mode_t pipe_mode = MAGNUS_STDERR_DEAD;
    magnus_stderr_mode_t stream_mode = MAGNUS_STDERR_DEAD;
    magnus_stderr_mode_t seq_mode = MAGNUS_STDERR_DEAD;
    magnus_stderr_mode_t regular_mode = MAGNUS_STDERR_DEAD;
    magnus_stderr_mode_t tty_mode = MAGNUS_STDERR_DEAD;
    magnus_stderr_mode_t event_mode = MAGNUS_STDERR_DEAD;
    bool pipe_dead = false;

    if (pipe(fds) != 0) abort();
    install(fds[1]);
    pipe_mode = magnus_stderr_mode();
    pipe_dead = magnus_stderr_dead();
    restore();
    if (close(fds[0]) != 0) abort();
    if (close(fds[1]) != 0) abort();

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, stream) != 0) abort();
    install(stream[1]);
    stream_mode = magnus_stderr_mode();
    restore();
    if (close(stream[0]) != 0) abort();
    if (close(stream[1]) != 0) abort();

    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, seqpacket) != 0) abort();
    install(seqpacket[1]);
    seq_mode = magnus_stderr_mode();
    restore();
    if (close(seqpacket[0]) != 0) abort();
    if (close(seqpacket[1]) != 0) abort();

    tmp = mkostemp(path, O_CLOEXEC);
    if (tmp < 0) abort();
    install(tmp);
    regular_mode = magnus_stderr_mode();
    restore();
    if (close(tmp) != 0) abort();
    if (unlink(path) != 0) abort();

    if (openpty(&master, &slave, NULL, NULL, NULL) != 0) abort();
    install(slave);
    tty_mode = magnus_stderr_mode();
    restore();
    if (close(master) != 0) abort();
    if (close(slave) != 0) abort();

    /* The reopen-failure fallback, exercised for the first time: an
     * anon-inode fd is none of socket/regular/fifo, so the PRIVATE
     * branch is chosen -- and /proc/self/fd/<eventfd> cannot be
     * reopened (EACCES), so the mode must fall back to the poll path
     * rather than keep writing to a -1 fd. */
    event = eventfd(0, 0);
    if (event < 0) abort();
    install(event);
    event_mode = magnus_stderr_mode();
    restore();
    if (close(event) != 0) abort();

    CHECK(pipe_mode == MAGNUS_STDERR_POLL, "pipe -> %d", (int) pipe_mode);
    CHECK(!pipe_dead, "a live pipe reported DEAD");
    CHECK(stream_mode == MAGNUS_STDERR_SOCKET,
          "AF_UNIX stream -> %d", (int) stream_mode);
    CHECK(seq_mode == MAGNUS_STDERR_SOCKET,
          "AF_UNIX seqpacket -> %d", (int) seq_mode);
    CHECK(regular_mode == MAGNUS_STDERR_REGULAR,
          "regular file -> %d", (int) regular_mode);
    /* A tty IS reopenable through /proc/self/fd, so it gets a private
     * O_NONBLOCK description of its own and never a flag on the shared
     * one -- that is RT-110's whole mechanism for this kind. */
    CHECK(tty_mode == MAGNUS_STDERR_PRIVATE, "tty -> %d", (int) tty_mode);
    CHECK(event_mode == MAGNUS_STDERR_POLL,
          "unreopenable fd -> %d (expected the poll fallback)",
          (int) event_mode);
    if (printf("RT-111 unit: 6 stderr kinds adjudicated (pipe/stream/seqpacket/"
           "regular/tty), reopen failure falls back to poll\n") < 0) abort();
}

/* ---- risk 5: fd 2 closed -------------------------------------------- */

static void
test_dead(void)
{
    int fds[2] = {-1, -1};
    unsigned long long before = 0, after = 0;
    magnus_stderr_mode_t closed_mode = MAGNUS_STDERR_DEAD;
    magnus_stderr_mode_t recovered_mode = MAGNUS_STDERR_DEAD;
    bool dead = false, recovered_dead = false;
    size_t wrote = 0;

    if (pipe(fds) != 0) abort();
    install(fds[1]);
    if (magnus_stderr_mode() != MAGNUS_STDERR_POLL) abort();
    if (close(STDERR_FILENO) != 0) abort();
    /* Not "a stalled consumer" -- the permanent absence of one. Before
     * cycle1431 this landed on the poll path, poll() answered POLLNVAL
     * forever, every write accepted zero bytes, and every caller that
     * parks an unwritten remainder parked it for the life of the
     * process without ever counting it as lost. */
    closed_mode = magnus_stderr_mode();
    dead = magnus_stderr_dead();
    wrote = magnus_stderr_try_write("x", 1);
    before = magnus_diag_dropped_total();
    magnus_diag_set_bounded(true);
    magnus_diag("magnus: into the void\n");
    after = magnus_diag_dropped_total();
    magnus_diag_set_bounded(false);
    /* Not sticky: a dup2() back onto fd 2 is picked up immediately, so
     * a process whose supervisor re-attaches its stderr recovers. */
    install(fds[1]);
    recovered_mode = magnus_stderr_mode();
    recovered_dead = magnus_stderr_dead();
    restore();
    if (close(fds[0]) != 0) abort();
    if (close(fds[1]) != 0) abort();

    CHECK(closed_mode == MAGNUS_STDERR_DEAD,
          "closed fd 2 -> %d (expected DEAD)", (int) closed_mode);
    CHECK(dead, "magnus_stderr_dead() false with fd 2 closed");
    CHECK(wrote == 0, "try_write accepted %zu bytes into a closed fd", wrote);
    CHECK(after == before + 1,
          "a diagnostic into a closed fd 2 was not counted (%llu -> %llu)",
          before, after);
    CHECK(recovered_mode == MAGNUS_STDERR_POLL,
          "after dup2 recovery -> %d", (int) recovered_mode);
    CHECK(!recovered_dead, "still DEAD after fd 2 came back");
    if (printf("RT-111 unit: closed fd 2 -> DEAD (dropped and counted, never "
           "parked), recovers on dup2\n") < 0) abort();
}

/* ---- risk 4: re-adjudication ---------------------------------------- */

static void
test_remode(void)
{
    int a[2] = {-1, -1}, b[2] = {-1, -1}, c[2] = {-1, -1};
    int seqpacket[2] = {-1, -1}, master = -1, slave = -1;
    char first[4096] = {0}, stale[4096] = {0};
    char second[4096] = {0}, third[4096] = {0};
    char fourth[4096] = {0}, fifth[4096] = {0}, leaked[4096] = {0};
    magnus_stderr_mode_t socket_mode = MAGNUS_STDERR_DEAD;
    magnus_stderr_mode_t tty_mode = MAGNUS_STDERR_DEAD;

    /* Same kind, different description: a swap no kind-only check can
     * see, which is why the cached identity is st_dev/st_ino/st_rdev
     * and not just the kind. A diagnostic emitted after the swap must
     * land in B, and nothing more may land in A. */
    if (pipe(a) != 0 || pipe(b) != 0) abort();
    nonblock(a[0]);
    nonblock(b[0]);
    install(a[1]);
    magnus_diag_set_bounded(true);
    magnus_diag("magnus: first pipe\n");
    if (slurp(a[0], first, sizeof(first)) == 0) abort();

    install(b[1]);
    magnus_diag("magnus: second pipe\n");
    if (slurp(a[0], stale, sizeof(stale)) != 0) abort();
    if (slurp(b[0], second, sizeof(second)) == 0) abort();

    /* ...and a swap that changes the KIND must change the mechanism,
     * not just the fd: a socket needs send(MSG_DONTWAIT), which the
     * pipe path's PIPE_BUF-capped write() is not. */
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, seqpacket) != 0) abort();
    nonblock(seqpacket[0]);
    install(seqpacket[1]);
    socket_mode = magnus_stderr_mode();
    magnus_diag("magnus: now a socket\n");
    if (slurp(seqpacket[0], third, sizeof(third)) == 0) abort();

    /* The sharpest case: PRIVATE is the one mode that writes to an fd
     * of its OWN (the reopened /proc/self/fd/2). Leaving fd 2 a tty,
     * then replacing it with a pipe, used to keep every later
     * diagnostic going down the stale private description -- i.e. to
     * the terminal the operator already detached, with nothing at all
     * on the pipe the supervisor is reading. */
    if (openpty(&master, &slave, NULL, NULL, NULL) != 0) abort();
    nonblock(master);
    install(slave);
    tty_mode = magnus_stderr_mode();
    magnus_diag("magnus: on the terminal\n");
    if (slurp(master, fourth, sizeof(fourth)) == 0) abort();
    if (pipe(c) != 0) abort();
    nonblock(c[0]);
    install(c[1]);
    magnus_diag("magnus: off the terminal\n");
    if (slurp(master, leaked, sizeof(leaked)) != 0) abort();
    if (slurp(c[0], fifth, sizeof(fifth)) == 0) abort();

    magnus_diag_set_bounded(false);
    restore();
    if (close(a[0]) != 0) abort();
    if (close(a[1]) != 0) abort();
    if (close(b[0]) != 0) abort();
    if (close(b[1]) != 0) abort();
    if (close(seqpacket[0]) != 0) abort();
    if (close(seqpacket[1]) != 0) abort();
    if (close(master) != 0) abort();
    if (close(slave) != 0) abort();
    if (close(c[0]) != 0) abort();
    if (close(c[1]) != 0) abort();

    CHECK(strstr(first, "first pipe") != NULL,
          "nothing reached the first pipe: %.80s", first);
    CHECK(stale[0] == '\0',
          "a diagnostic still went to the REPLACED description: %.80s", stale);
    CHECK(strstr(second, "second pipe") != NULL,
          "the swapped-in pipe of the same kind got nothing: %.80s", second);
    CHECK(socket_mode == MAGNUS_STDERR_SOCKET,
          "after a kind change fd 2 still reads as %d", (int) socket_mode);
    CHECK(strstr(third, "now a socket") != NULL,
          "the swapped-in socket got nothing: %.80s", third);
    CHECK(tty_mode == MAGNUS_STDERR_PRIVATE,
          "the tty did not take the private-description path (%d)",
          (int) tty_mode);
    CHECK(strstr(fourth, "on the terminal") != NULL,
          "nothing reached the terminal: %.80s", fourth);
    CHECK(leaked[0] == '\0',
          "a diagnostic still went down the stale PRIVATE description to a "
          "replaced terminal: %.80s", leaked);
    CHECK(strstr(fifth, "off the terminal") != NULL,
          "the pipe that replaced the terminal got nothing: %.80s", fifth);
    if (printf("RT-111 unit: fd 2 re-adjudicated across a same-kind swap, a kind "
           "change, and a tty -> pipe swap off the private description\n") < 0) abort();
}

/* ---- the no-stall contract itself ----------------------------------- */

static void
test_no_stall(void)
{
    int fds[2] = {-1, -1};
    static char buffer[1 << 18] = {0};
    static char recovered[1 << 16] = {0};
    static char pumped[1 << 16] = {0};
    unsigned long long dropped_before = 0, dropped_after = 0;
    unsigned long long bytes_before = 0, bytes_after = 0;
    size_t queued = 0, seen = 0;
    int fragments = 0;
    const char *cursor = NULL;

    if (pipe(fds) != 0) abort();
    nonblock(fds[0]);
    install(fds[1]);
    queued = stall_pipe(fds[1]);

    magnus_diag_set_bounded(true);
    dropped_before = magnus_diag_dropped_total();
    bytes_before = magnus_diag_dropped_bytes_total();
    for (int i = 0; i < 100; i++)
        magnus_diag("magnus: diagnostic %d on a stalled stderr\n", i);
    dropped_after = magnus_diag_dropped_total();
    bytes_after = magnus_diag_dropped_bytes_total();

    /* Drain the consumer and look at what it actually got: the filler
     * bytes, and not one byte of a dropped diagnostic. A message is
     * written whole or not started, so there is never a fragment for
     * the next one to be spliced onto -- RT-107's invariant, one
     * output path over. */
    seen = slurp(fds[0], buffer, sizeof(buffer));
    for (cursor = buffer; (cursor = strstr(cursor, "magnus:")) != NULL;
         cursor++)
        fragments++;

    /* Once the sink takes bytes again the process says how much it gave
     * up on -- the only drop observability magnusd and the cells have
     * (the worker also exports the two counters on /metrics). It comes
     * out of the sweep's own magnus_diag_pump(), not out of the next
     * diagnostic: a process that has nothing more to say must still
     * report what it lost. */
    magnus_diag_pump();
    if (slurp(fds[0], pumped, sizeof(pumped)) == 0) abort();
    magnus_diag("magnus: back in business\n");
    if (slurp(fds[0], recovered, sizeof(recovered)) == 0) abort();
    magnus_diag_set_bounded(false);
    restore();
    if (close(fds[0]) != 0) abort();
    if (close(fds[1]) != 0) abort();

    CHECK(queued > 0, "the test's own pipe never filled");
    CHECK(dropped_after == dropped_before + 100,
          "100 messages against a stalled pipe counted %llu drops",
          dropped_after - dropped_before);
    CHECK(bytes_after > bytes_before, "dropped bytes not accounted");
    CHECK(seen == queued, "drained %zu bytes, queued %zu", seen, queued);
    CHECK(fragments == 0,
          "%d fragment(s) of a dropped diagnostic reached the consumer",
          fragments);
    CHECK(strstr(pumped, "diag: dropped") != NULL,
          "magnus_diag_pump() published no catch-up line once the consumer "
          "drained: %.120s", pumped);
    CHECK(strstr(recovered, "back in business") != NULL,
          "the post-recovery message never arrived: %.120s", recovered);
    if (printf("RT-111 unit: 100 whole messages dropped and counted on a stalled "
           "pipe, 0 fragments, catch-up line on recovery\n") < 0) abort();
}

/* ---- the pre-loop contract ------------------------------------------ */

static void
test_unbounded_is_complete(void)
{
    int fds[2] = {-1, -1};
    char buffer[4096] = {0};
    bool bounded = false;

    if (pipe(fds) != 0) abort();
    nonblock(fds[0]);
    install(fds[1]);
    /* Before the loop arms the no-stall contract a diagnostic is
     * delivered in full: the reason a process refused to start must not
     * be the thing that gets dropped. */
    bounded = magnus_diag_is_bounded();
    magnus_diag("usage: %s --port <1-65535>\n", "magnus");
    errno = EACCES;
    magnus_diag_errno("magnus: context");
    if (slurp(fds[0], buffer, sizeof(buffer)) == 0) abort();
    restore();
    if (close(fds[0]) != 0) abort();
    if (close(fds[1]) != 0) abort();

    CHECK(!bounded, "the no-stall contract was armed before any loop");
    CHECK(strstr(buffer, "usage: magnus --port <1-65535>\n") != NULL,
          "pre-loop diagnostic not delivered whole: %.120s", buffer);
    CHECK(strstr(buffer, "magnus: context: ") != NULL
              && strstr(buffer, strerror(EACCES)) != NULL,
          "magnus_diag_errno() is not perror-shaped: %.120s", buffer);
    if (printf("RT-111 unit: pre-loop diagnostics still delivered whole, "
           "perror-shaped errno line intact\n") < 0) abort();
}

static void
test_errno_preserved(void)
{
    int fds[2] = {-1, -1};
    char buffer[4096] = {0};
    int after_write = 0, after_errno_line = 0, after_drop = 0;

    if (pipe(fds) != 0) abort();
    nonblock(fds[0]);
    install(fds[1]);
    magnus_diag_set_bounded(true);
    errno = EACCES;
    magnus_diag("magnus: something\n");
    after_write = errno;
    magnus_diag_errno("magnus: something else");
    after_errno_line = errno;
    if (slurp(fds[0], buffer, sizeof(buffer)) == 0) abort();
    /* ...including on the paths that give up: the caller's errno is
     * usually what the NEXT diagnostic is about. */
    if (stall_pipe(fds[1]) == 0) abort();
    errno = ENOSPC;
    magnus_diag("magnus: dropped one\n");
    after_drop = errno;
    magnus_diag_set_bounded(false);
    restore();
    if (close(fds[0]) != 0) abort();
    if (close(fds[1]) != 0) abort();

    CHECK(after_write == EACCES, "errno clobbered to %d by a delivered "
          "diagnostic", after_write);
    CHECK(after_errno_line == EACCES,
          "errno clobbered to %d by magnus_diag_errno", after_errno_line);
    CHECK(after_drop == ENOSPC,
          "errno clobbered to %d by a dropped diagnostic", after_drop);
    CHECK(strstr(buffer, strerror(EACCES)) != NULL,
          "magnus_diag_errno lost the error text: %.120s", buffer);
    if (printf("RT-111 unit: errno preserved across magnus_diag and "
           "magnus_diag_errno, delivered and dropped\n") < 0) abort();
}

/* ---- the parked-tail flag the log cell's relay reads --------------- */

/* cycle1631 RT-112: magnus_diag_parked() exists because two writers
 * share fd 2 in a cell -- the diagnostics and the record relay -- and a
 * record written while a half-sent diagnostic is still owed would be
 * spliced onto that diagnostic's tail. That is the same forged-record
 * defect RT-107 removed from the access log, arrived at from the other
 * side.
 *
 * What this pins is the invariant the relay actually depends on: a
 * diagnostic that could not be delivered is DROPPED WHOLE and parks
 * nothing, so the relay's guard never has to fire on the sink kinds the
 * cell really runs on. Forcing a real park would need a short write of a
 * <= MAGNUS_DIAG_MAX buffer, and cycle1631 measured that every kind this
 * tree adjudicates refuses such a buffer outright instead of taking part
 * of it: a pipe is atomic to PIPE_BUF under POLLOUT, an AF_UNIX
 * stream/seqpacket socket allocates its skb in one go (a 3000-byte send
 * into a filled 4 KiB-sndbuf socket returned EAGAIN, never a partial),
 * a pty's line discipline likewise (a 3000-byte write into a filled pty
 * returned EAGAIN), and a regular file does not come up short. The
 * guard is therefore cheap insurance for a sink that behaves otherwise,
 * not a hot path -- which is exactly why it is worth asserting that the
 * path that DOES run leaves no tail behind. */
static void
test_parked(void)
{
    int fds[2] = {-1, -1};
    char buffer[4096] = {0};
    bool fresh = false, after_delivered = false;
    bool after_dropped = false, after_pump = false;
    size_t queued = 0;

    if (pipe(fds) != 0) abort();
    nonblock(fds[0]);
    install(fds[1]);
    magnus_diag_set_bounded(true);
    fresh = magnus_diag_parked();
    magnus_diag("magnus: delivered whole\n");
    if (slurp(fds[0], buffer, sizeof(buffer)) == 0) abort();
    after_delivered = magnus_diag_parked();

    queued = stall_pipe(fds[1]);
    magnus_diag("magnus: dropped whole\n");
    after_dropped = magnus_diag_parked();
    if (slurp(fds[0], buffer, sizeof(buffer)) == 0) abort();
    magnus_diag_pump();
    after_pump = magnus_diag_parked();

    magnus_diag_set_bounded(false);
    restore();
    if (close(fds[0]) != 0) abort();
    if (close(fds[1]) != 0) abort();

    CHECK(!fresh, "a fresh diag layer already owes a tail");
    CHECK(!after_delivered,
          "a fully delivered diagnostic left a tail parked");
    CHECK(queued > 0, "the test's own pipe never filled");
    CHECK(!after_dropped,
          "a diagnostic the stalled sink refused left a TAIL rather than "
          "being dropped whole: the log cell's record relay would then have "
          "to wait behind a fragment that is never going out, and a record "
          "written ahead of it would be spliced onto it");
    CHECK(!after_pump, "a pump against a drained sink left a tail parked");
    if (printf("RT-112 unit: magnus_diag_parked() false on a fresh layer, after "
           "a delivered line and after a line the stalled sink refused "
           "(dropped whole, %zuB queued)\n", queued) < 0) abort();
}

int main(void)
{
    saved_stderr = dup(STDERR_FILENO);
    if (saved_stderr < 0) abort();
    test_kinds();
    test_dead();
    test_remode();
    test_no_stall();
    test_unbounded_is_complete();
    test_errno_preserved();
    test_parked();
    restore();
    if (close(saved_stderr) != 0) abort();
    saved_stderr = -1;
    if (failures != 0) {
        if (printf("test-diag FAILED (%d check(s))\n", failures) < 0) abort();
        return 1;
    }
    if (printf("test-diag ok\n") < 0) abort();
    return 0;
}
