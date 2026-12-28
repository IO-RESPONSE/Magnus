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

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int saved_stderr = -1;
static int failures;

static void
restore(void)
{
    if (saved_stderr >= 0 && dup2(saved_stderr, STDERR_FILENO) < 0) abort();
}

/* Only ever called with the real stderr back in place. */
#define CHECK(cond, ...)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                    \
            printf(__VA_ARGS__);                                           \
            printf("\n");                                                  \
            failures++;                                                    \
        }                                                                  \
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
    for (;;) {
        ssize_t n = read(fd, out + total, capacity - total - 1);
        if (n <= 0) break;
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
        char block[4096];
        ssize_t n;
        memset(block, 'X', sizeof(block));
        n = write(write_end, block, sizeof(block));
        if (n <= 0) break;
        total += (size_t) n;
    }
    /* Top it off a byte at a time: a 4096-byte write can fail with room
     * to spare, and a diagnostic line is only tens of bytes. */
    for (;;) {
        ssize_t n = write(write_end, "X", 1);
        if (n <= 0) break;
        total += (size_t) n;
    }
    return total;
}

/* ---- every kind fd 2 can be ----------------------------------------- */

static void
test_kinds(void)
{
    int fds[2], stream[2], seqpacket[2], tmp, master, slave, event;
    char path[] = "/tmp/magnus-diag-regularXXXXXX";
    magnus_stderr_mode_t pipe_mode, stream_mode, seq_mode, regular_mode;
    magnus_stderr_mode_t tty_mode, event_mode;
    bool pipe_dead;

    if (pipe(fds) != 0) abort();
    install(fds[1]);
    pipe_mode = magnus_stderr_mode();
    pipe_dead = magnus_stderr_dead();
    restore();
    close(fds[0]); close(fds[1]);

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, stream) != 0) abort();
    install(stream[1]);
    stream_mode = magnus_stderr_mode();
    restore();
    close(stream[0]); close(stream[1]);

    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, seqpacket) != 0) abort();
    install(seqpacket[1]);
    seq_mode = magnus_stderr_mode();
    restore();
    close(seqpacket[0]); close(seqpacket[1]);

    tmp = mkstemp(path);
    if (tmp < 0) abort();
    install(tmp);
    regular_mode = magnus_stderr_mode();
    restore();
    close(tmp); unlink(path);

    if (openpty(&master, &slave, NULL, NULL, NULL) != 0) abort();
    install(slave);
    tty_mode = magnus_stderr_mode();
    restore();
    close(master); close(slave);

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
    close(event);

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
    printf("RT-111 unit: 6 stderr kinds adjudicated (pipe/stream/seqpacket/"
           "regular/tty), reopen failure falls back to poll\n");
}

/* ---- risk 5: fd 2 closed -------------------------------------------- */

static void
test_dead(void)
{
    int fds[2];
    unsigned long long before, after;
    magnus_stderr_mode_t closed_mode, recovered_mode;
    bool dead, recovered_dead;
    size_t wrote;

    if (pipe(fds) != 0) abort();
    install(fds[1]);
    (void) magnus_stderr_mode();
    close(STDERR_FILENO);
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
    close(fds[0]); close(fds[1]);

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
    printf("RT-111 unit: closed fd 2 -> DEAD (dropped and counted, never "
           "parked), recovers on dup2\n");
}

/* ---- risk 4: re-adjudication ---------------------------------------- */

static void
test_remode(void)
{
    int a[2], b[2], c[2], seqpacket[2], master, slave;
    char first[4096], stale[4096], second[4096], third[4096];
    char fourth[4096], fifth[4096], leaked[4096];
    magnus_stderr_mode_t socket_mode, tty_mode;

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
    (void) slurp(a[0], first, sizeof(first));

    install(b[1]);
    magnus_diag("magnus: second pipe\n");
    (void) slurp(a[0], stale, sizeof(stale));
    (void) slurp(b[0], second, sizeof(second));

    /* ...and a swap that changes the KIND must change the mechanism,
     * not just the fd: a socket needs send(MSG_DONTWAIT), which the
     * pipe path's PIPE_BUF-capped write() is not. */
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, seqpacket) != 0) abort();
    nonblock(seqpacket[0]);
    install(seqpacket[1]);
    socket_mode = magnus_stderr_mode();
    magnus_diag("magnus: now a socket\n");
    (void) slurp(seqpacket[0], third, sizeof(third));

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
    (void) slurp(master, fourth, sizeof(fourth));
    if (pipe(c) != 0) abort();
    nonblock(c[0]);
    install(c[1]);
    magnus_diag("magnus: off the terminal\n");
    (void) slurp(master, leaked, sizeof(leaked));
    (void) slurp(c[0], fifth, sizeof(fifth));

    magnus_diag_set_bounded(false);
    restore();
    close(a[0]); close(a[1]); close(b[0]); close(b[1]);
    close(seqpacket[0]); close(seqpacket[1]);
    close(master); close(slave); close(c[0]); close(c[1]);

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
    printf("RT-111 unit: fd 2 re-adjudicated across a same-kind swap, a kind "
           "change, and a tty -> pipe swap off the private description\n");
}

/* ---- the no-stall contract itself ----------------------------------- */

static void
test_no_stall(void)
{
    int fds[2];
    static char buffer[1 << 18];
    static char recovered[1 << 16];
    static char pumped[1 << 16];
    unsigned long long dropped_before, dropped_after;
    unsigned long long bytes_before, bytes_after;
    size_t queued, seen;
    int fragments = 0;
    const char *cursor;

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
    (void) slurp(fds[0], pumped, sizeof(pumped));
    magnus_diag("magnus: back in business\n");
    (void) slurp(fds[0], recovered, sizeof(recovered));
    magnus_diag_set_bounded(false);
    restore();
    close(fds[0]); close(fds[1]);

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
    printf("RT-111 unit: 100 whole messages dropped and counted on a stalled "
           "pipe, 0 fragments, catch-up line on recovery\n");
}

/* ---- the pre-loop contract ------------------------------------------ */

static void
test_unbounded_is_complete(void)
{
    int fds[2];
    char buffer[4096];
    bool bounded;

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
    (void) slurp(fds[0], buffer, sizeof(buffer));
    restore();
    close(fds[0]); close(fds[1]);

    CHECK(!bounded, "the no-stall contract was armed before any loop");
    CHECK(strstr(buffer, "usage: magnus --port <1-65535>\n") != NULL,
          "pre-loop diagnostic not delivered whole: %.120s", buffer);
    CHECK(strstr(buffer, "magnus: context: ") != NULL
              && strstr(buffer, strerror(EACCES)) != NULL,
          "magnus_diag_errno() is not perror-shaped: %.120s", buffer);
    printf("RT-111 unit: pre-loop diagnostics still delivered whole, "
           "perror-shaped errno line intact\n");
}

static void
test_errno_preserved(void)
{
    int fds[2];
    char buffer[4096];
    int after_write, after_errno_line, after_drop;

    if (pipe(fds) != 0) abort();
    nonblock(fds[0]);
    install(fds[1]);
    magnus_diag_set_bounded(true);
    errno = EACCES;
    magnus_diag("magnus: something\n");
    after_write = errno;
    magnus_diag_errno("magnus: something else");
    after_errno_line = errno;
    (void) slurp(fds[0], buffer, sizeof(buffer));
    /* ...including on the paths that give up: the caller's errno is
     * usually what the NEXT diagnostic is about. */
    (void) stall_pipe(fds[1]);
    errno = ENOSPC;
    magnus_diag("magnus: dropped one\n");
    after_drop = errno;
    magnus_diag_set_bounded(false);
    restore();
    close(fds[0]); close(fds[1]);

    CHECK(after_write == EACCES, "errno clobbered to %d by a delivered "
          "diagnostic", after_write);
    CHECK(after_errno_line == EACCES,
          "errno clobbered to %d by magnus_diag_errno", after_errno_line);
    CHECK(after_drop == ENOSPC,
          "errno clobbered to %d by a dropped diagnostic", after_drop);
    CHECK(strstr(buffer, strerror(EACCES)) != NULL,
          "magnus_diag_errno lost the error text: %.120s", buffer);
    printf("RT-111 unit: errno preserved across magnus_diag and "
           "magnus_diag_errno, delivered and dropped\n");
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
    int fds[2];
    char buffer[4096];
    bool fresh, after_delivered, after_dropped, after_pump;
    size_t queued;

    if (pipe(fds) != 0) abort();
    nonblock(fds[0]);
    install(fds[1]);
    magnus_diag_set_bounded(true);
    fresh = magnus_diag_parked();
    magnus_diag("magnus: delivered whole\n");
    (void) slurp(fds[0], buffer, sizeof(buffer));
    after_delivered = magnus_diag_parked();

    queued = stall_pipe(fds[1]);
    magnus_diag("magnus: dropped whole\n");
    after_dropped = magnus_diag_parked();
    (void) slurp(fds[0], buffer, sizeof(buffer));
    magnus_diag_pump();
    after_pump = magnus_diag_parked();

    magnus_diag_set_bounded(false);
    restore();
    close(fds[0]);
    close(fds[1]);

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
    printf("RT-112 unit: magnus_diag_parked() false on a fresh layer, after "
           "a delivered line and after a line the stalled sink refused "
           "(dropped whole, %zuB queued)\n", queued);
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
    close(saved_stderr);
    saved_stderr = -1;
    if (failures != 0) {
        printf("test-diag FAILED (%d check(s))\n", failures);
        return 1;
    }
    printf("test-diag ok\n");
    return 0;
}
