/* See magnus_cell.h for what this module owns and, just as
 * importantly, what it deliberately does not. */
#include "magnus_epoll.h"
#include "magnus_cell.h"
#include "magnus_diag.h"
#include "magnus_strcopy.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* See magnus_cell.h for why every cell-IPC interval in this tree --
 * and nothing that prints a date -- reads these two and only these
 * two. clock_gettime(CLOCK_MONOTONIC) cannot fail for a clock the
 * kernel is required to support, so an unchecked call is deliberate;
 * the struct is zeroed first so even a hypothetical failure yields 0
 * rather than a stack value. */
int64_t
magnus_cell_now_ms(void)
{
    struct timespec now = { 0, 0 };
    int64_t seconds = 0;
    int64_t millis = 0;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) { }
    if (now.tv_sec < 0) return 0;
    /* Explicit range proof, in the order the arithmetic happens:
     * tv_nsec is clamped to its normalized range first, so millis is
     * in [0, 999]; tv_sec is then bounded so seconds*1000 stays at
     * least 999 below INT64_MAX, which makes both the multiplication
     * and the final addition provably in range for any checker that
     * reads comparisons -- no overflow builtin to model. */
    if (now.tv_nsec < 0) millis = 0;
    else if (now.tv_nsec > 999999999L) millis = 999;
    else millis = (int64_t) (now.tv_nsec / 1000000L);
    if (now.tv_sec > (time_t) ((INT64_MAX - 999) / 1000))
        return INT64_MAX;
    seconds = (int64_t) now.tv_sec;
    return seconds * INT64_C(1000) + millis;
}

int64_t
magnus_cell_now_seconds(void)
{
    struct timespec now = { 0, 0 };
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) { }
    /* Range-checked before the cast, so the conversion is provably
     * value-preserving rather than a downcast a checker must guess at. */
    if (now.tv_sec > (time_t) INT64_MAX) return INT64_MAX;
    if (now.tv_sec < (time_t) INT64_MIN) return INT64_MIN;
    return (int64_t) now.tv_sec;
}

bool
magnus_cell_steady_elapsed(int64_t now, int64_t since, int64_t seconds)
{
    if (since == MAGNUS_CELL_STEADY_NEVER) return true;
    /* now - since >= seconds, rewritten as now >= since + seconds with
     * the addition saturated by an explicit pre-check in each sign
     * arm, so no subtraction (or addition) is ever formed outside
     * [INT64_MIN, INT64_MAX]:
     *  - seconds >= 0: since + seconds can only overflow upward; if
     *    since > INT64_MAX - seconds the threshold is above every
     *    representable `now`, so the answer is false. Otherwise
     *    since <= INT64_MAX - seconds and since >= INT64_MIN + 1
     *    (NEVER returned above), so the sum is in range.
     *  - seconds < 0: since + seconds can only underflow downward;
     *    INT64_MIN - seconds is in (INT64_MIN, 0] for seconds in
     *    [INT64_MIN, -1], and if since is below it the threshold is
     *    below every representable `now`, so the answer is true.
     *    Otherwise the sum is >= INT64_MIN and < INT64_MAX. */
    if (seconds >= 0) {
        if (since > INT64_MAX - seconds) return false;
        return now >= since + seconds;
    }
    if (since < INT64_MIN - seconds) return true;
    return now >= since + seconds;
}

bool
magnus_cell_client_set_path(magnus_cell_client_t *client,
                            const char *path)
{
    if (client == NULL) return false;
    /* RT-154: was a strlen() guard followed by strcpy(). magnus_strcopy()
     * performs the identical bound check against the destination
     * capacity it is handed and returns false on the same inputs (an
     * over-long path, and now a NULL one too), leaving client->path an
     * empty string -- which magnus_cell_client_enabled() already reads
     * as "no cell configured", the same state a rejected path left
     * behind before. */
    return magnus_strcopy(client->path, sizeof(client->path), path);
}

bool
magnus_cell_client_enabled(const magnus_cell_client_t *client)
{
    return client != NULL && client->path[0] != '\0';
}

bool
magnus_cell_peer_matches_uid(int fd, uid_t expected_uid)
{
    struct ucred cred = { .pid = 0, .uid = (uid_t) -1, .gid = (gid_t) -1 };
    socklen_t cred_len = sizeof(cred);
    if (fd < 0) {
        errno = EBADF;
        return false;
    }
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) < 0)
        return false;
    if (cred_len != sizeof(cred) || cred.pid <= 0 || cred.uid != expected_uid) {
        errno = EACCES;
        return false;
    }
    return true;
}

bool
magnus_cell_client_connect_uid(magnus_cell_client_t *client, int epoll_fd,
                               uid_t expected_uid)
{
    struct sockaddr_un address = {0};
    int64_t now = magnus_cell_now_ms();
    int fd = -1;
    if (client == NULL) { errno = EINVAL; return false; }
    if (client->fd >= 0) {
        if (magnus_cell_peer_matches_uid(client->fd, expected_uid))
            return true;
        /* cycle0431 M-2: recycle the transport instead of keeping a
         * handle that can never be re-verified. Returning false while
         * leaving fd >= 0 wedged the client permanently: every later
         * call took this same branch, so neither the reconnect throttle
         * nor the reconnect itself was ever reachable again, and the
         * owning cell (DNS resolution, active health) stayed frozen
         * until the worker was replaced. Closing here cannot skip a
         * per-cell pending policy the way magnus_cell_client_send()
         * would -- send's contract is "the caller's close wrapper runs
         * exactly once"; a connect that reports failure hands out no
         * connection at all, which is the same reasoning the epoll
         * registration failure below already relies on. The 1-second
         * throttle still applies, so the reconnect happens on a later
         * call, not inside this one. */
        {
            int saved_errno = errno;
            magnus_cell_client_close(client, epoll_fd);
            errno = saved_errno;
        }
        return false;
    }
    /* Monotonic, not wall clock: an NTP step must not stretch or
     * collapse the throttle, and the old whole-second comparison
     * made the real interval anywhere from 1ms to 1000ms. Guard
     * MAGNUS_CELL_STEADY_NEVER so the very first connect succeeds
     * even when monotonic uptime is below 1000ms (and never triggers
     * signed overflow on `now - INT64_MIN`). */
    if (!magnus_cell_steady_elapsed(now, client->last_connect_ms, 1000))
        return false;
    client->last_connect_ms = now;
    if (strlen(client->path) >= sizeof(address.sun_path)) {
        errno = ENAMETOOLONG;
        return false;
    }
    fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    address.sun_family = AF_UNIX;
    /* RT-154: the ENAMETOOLONG guard above still rejects an over-long
     * path before the socket is created, so this copy cannot truncate;
     * it carries sun_path's capacity itself instead of relying on that
     * earlier check for its safety. */
    if (!magnus_strcopy(address.sun_path, sizeof(address.sun_path),
                        client->path)) {
        int saved_errno = ENAMETOOLONG;
        close(fd);
        errno = saved_errno;
        return false;
    }
    if (connect(fd, (struct sockaddr *) &address, sizeof(address)) < 0) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return false;
    }
    if (!magnus_cell_peer_matches_uid(fd, expected_uid)) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return false;
    }
    client->fd = fd;
    if (epoll_fd >= 0) {
        struct epoll_event event = { .events = EPOLLIN, .data.u64 = 0 };
        if (magnus_ep_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) < 0) {
            /* No caller pending state can exist for a connection
             * that was never handed out, so closing the transport
             * directly here cannot skip a per-cell policy. */
            magnus_cell_client_close(client, -1);
            return false;
        }
    }
    return true;
}

bool
magnus_cell_client_connect(magnus_cell_client_t *client, int epoll_fd)
{
    return magnus_cell_client_connect_uid(client, epoll_fd, geteuid());
}

void
magnus_cell_client_close(magnus_cell_client_t *client, int epoll_fd)
{
    if (client == NULL || client->fd < 0) return;
    if (epoll_fd >= 0)
        magnus_ep_detach(epoll_fd, client->fd);
    magnus_ep_close_detached(&client->fd);
}

bool
magnus_cell_client_send(magnus_cell_client_t *client,
                        const void *packet, size_t length)
{
    /* MSG_DONTWAIT alongside the socket's own O_NONBLOCK (cycle1831
     * RT-113): this is the worker's write to a cell, and the log cell's
     * peer end is read by a process that can be parked on a stalled
     * sink for as long as that sink takes. Making the never-wait
     * property per-call rather than per-description means it cannot be
     * lost by a future caller that hands in a socket of its own -- the
     * same reason src/magnus_diag.h writes a socket stderr with
     * MSG_DONTWAIT instead of setting a flag on it. A refused send is
     * already a counted failure and each cell's own drop/freeze policy
     * runs on it. */
    if (client == NULL) return false;
    /* Each rejection is its own dominating check, in flow order, so
     * the (ssize_t)length cast below is preceded by the explicit
     * length <= SSIZE_MAX proof on every path that reaches it, and
     * the failures increment is guarded by its own comparison. */
    if (client->fd < 0 || (packet == NULL && length > 0)
        || length > (size_t) SSIZE_MAX) {
        if (client->failures < UINT64_MAX)
            client->failures = client->failures + 1;
        return false;
    }
    if (send(client->fd, packet, length, MSG_DONTWAIT | MSG_NOSIGNAL)
            != (ssize_t) length) {
        if (client->failures < UINT64_MAX)
            client->failures = client->failures + 1;
        return false;
    }
    return true;
}

bool
magnus_unix_socket_is_private(const char *path)
{
    struct stat st = {0};
    if (path == NULL || lstat(path, &st) < 0) return false;
    if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()
        || (st.st_mode & 0777) != 0700) {
        errno = EACCES;
        return false;
    }
    return true;
}

int
magnus_cell_listen(const char *path)
{
    struct sockaddr_un address = {0};
    int listener = -1;
    if (path == NULL) { errno = EINVAL; return -1; }
    if (strlen(path) >= sizeof(address.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    /* Remove only a stale socket file owned by this UID: unlinking
     * whatever happens to sit at a misconfigured path could delete a
     * regular file or another user's socket. */
    {
        struct stat existing = {0};
        if (lstat(path, &existing) == 0 && S_ISSOCK(existing.st_mode)
            && existing.st_uid == geteuid())
            unlink(path);
    }
    listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listener < 0) return -1;
    address.sun_family = AF_UNIX;
    /* RT-154: as in magnus_cell_client_connect(), the ENAMETOOLONG
     * guard at the top of this function already rejects a path this
     * copy could not hold; the copy now states that bound itself. */
    if (!magnus_strcopy(address.sun_path, sizeof(address.sun_path), path)) {
        close(listener);
        errno = ENAMETOOLONG;
        return -1;
    }
    /* Tighten umask around bind() so the socket inode is created 0700
     * from birth, then verify owner and mode before listen() and
     * fail closed on any mismatch. A cell
     * socket is a capability (the health cell connects/GETs caller-
     * named endpoints, DNS resolves caller-named hosts, log writes
     * caller bytes to the access log), so filesystem access must mean
     * same-uid only, never 0777 & ~umask. magnus and its cells are
     * spawned by the same magnusd under one uid.
     *
     * cycle0831 L-4: umask() is a *process-wide* attribute, not a
     * per-call or per-thread one, so it is shared with every thread
     * the calling process happens to have. This is library code: the
     * cell processes that call it today (magnusd --log-cell/--dns-cell/
     * --health-cell) are single-threaded, but the same object is
     * linked into magnus, which runs the in-process DNS resolver
     * thread (src/magnus_dns.c) whenever no --dns-socket cell is
     * supervising resolution, and OpenSSL/NSS may start threads of
     * their own anywhere. So for the handful of microseconds bind()
     * takes, every other thread in the process creates files/
     * directories under 0077 too. That is deliberately accepted here
     * rather than worked around, on one explicit contract: **no code may create a
     * filesystem object inside this window.** The window spans exactly
     * the umask()/bind()/umask() triple below -- no allocation, no
     * logging, no callback, nothing but the one bind() syscall -- and
     * the threads that could be running alongside it (the resolver
     * thread's getaddrinfo(), OpenSSL's own workers) only ever read
     * configuration, never create files. Should that ever stop being
     * true, the fix is not a wider umask: it is to stop sharing the
     * attribute at all (bind to an abstract socket, or bind under a
     * private 0700 directory and rename into place). Both were
     * considered and deliberately not taken here -- an abstract socket
     * has no filesystem permissions to enforce at all, and AF_UNIX
     * sockets cannot be rename()d into place while bound.
     * The 0077 tightening is also not the only defence: the
     * magnus_unix_socket_is_private() check below runs before
     * listen(), so the socket is unreachable until its owner and
     * mode are verified right, and every peer is additionally
     * authenticated by SO_PEERCRED. */
    {
        mode_t previous_umask = umask(0077);
        int bound = bind(listener, (struct sockaddr *) &address,
                         sizeof(address));
        int saved_errno = errno;
        umask(previous_umask);
        if (bound < 0) {
            close(listener);
            errno = saved_errno;
            return -1;
        }
    }
    if (!magnus_unix_socket_is_private(path)
        || listen(listener, 16) < 0) {
        int saved_errno = errno;
        close(listener);
        unlink(path);
        errno = saved_errno;
        return -1;
    }
    return listener;
}

int
magnus_cell_accept(int listener, int *clients, size_t max_clients,
                   bool nonblocking)
{
    return magnus_cell_accept_uid(listener, clients, max_clients,
                                  nonblocking, geteuid());
}

int
magnus_cell_accept_uid(int listener, int *clients, size_t max_clients,
                       bool nonblocking, uid_t expected_uid)
{
    int client = -1;
    if (clients == NULL && max_clients > 0) return MAGNUS_CELL_ACCEPT_NONE;
    /* A client table larger than INT_MAX slots cannot exist (each
     * slot holds an int fd) and would make the scan index arithmetic
     * below unprovable; reject it before accepting anything, so the
     * loop index is bounded by a constant a checker can read. */
    if (max_clients > (size_t) INT_MAX) return MAGNUS_CELL_ACCEPT_NONE;
    client = accept4(listener, NULL, NULL,
                         SOCK_CLOEXEC
                             | (nonblocking ? SOCK_NONBLOCK : 0));
    /* cycle0831 L-7: each of the three "nothing placed" exits now
     * names itself -- see magnus_cell_accept_t. errno is left exactly
     * as accept4() set it on the NONE path and deliberately not
     * touched on the other two (close() cannot fail meaningfully on a
     * freshly accepted socket, and a caller that logs strerror(errno)
     * for a *rejected* peer would be printing noise). */
    if (client < 0) return MAGNUS_CELL_ACCEPT_NONE;
    if (!magnus_cell_peer_matches_uid(client, expected_uid)) {
        close(client);
        return MAGNUS_CELL_ACCEPT_REJECTED;
    }
    for (size_t i = 0; i < max_clients; i++) {
        if (clients[i] < 0) {
            clients[i] = client;
            return client;
        }
    }
    close(client);
    return MAGNUS_CELL_ACCEPT_FULL;
}

int
magnus_cell_accept_round(const char *cell_name, int listener, int *clients,
                         size_t max_clients, bool nonblocking)
{
    return magnus_cell_accept_round_uid(cell_name, listener, clients,
                                        max_clients, nonblocking, geteuid());
}

/* Saturating increment for the turned-away counters below: the
 * explicit comparison dominates the addition, so a counter that
 * reaches ULLONG_MAX stays there instead of wrapping to a small
 * number that would under-report rejections -- and the proof is a
 * plain range check, not an overflow builtin a checker may not
 * model. */
static unsigned long long
magnus_cell_counter_inc(unsigned long long value)
{
    if (value >= ULLONG_MAX) return ULLONG_MAX;
    return value + 1ULL;
}

int
magnus_cell_accept_round_uid(const char *cell_name, int listener,
                             int *clients, size_t max_clients,
                             bool nonblocking, uid_t expected_uid)
{
    /* Process-global on purpose: every caller of this function is a
     * cell process with exactly one listener, so one set of counters
     * per process is one set per cell. `pending_*` is what has not
     * been printed yet; the totals are what the line reports, so a
     * burst suppressed by the throttle is never lost -- it is folded
     * into the next line the same second-granularity throttle allows. */
    static unsigned long long rejected_total = 0;
    static unsigned long long full_total = 0;
    static unsigned long long pending_rejected = 0;
    static unsigned long long pending_full = 0;
    /* Monotonic, like every other interval here: on the wall clock a
     * backward step silenced this diagnostic for the length of the
     * step (now == last_report compares equal only by accident, but
     * now < last_report held for the whole window), and a forward step
     * let one burst print twice. MAGNUS_CELL_STEADY_NEVER so the very
     * first turned-away peer always reports, whatever the uptime. */
    static int64_t last_report_ms = MAGNUS_CELL_STEADY_NEVER;
    unsigned rounds = 0;
    int placed = 0;

    for (rounds = 0; rounds < MAGNUS_CELL_ACCEPT_ROUND_MAX; rounds++) {
        int result = magnus_cell_accept_uid(listener, clients, max_clients,
                                           nonblocking, expected_uid);
        if (result >= 0) {
            /* placed counts placements within one round of at most
             * MAGNUS_CELL_ACCEPT_ROUND_MAX iterations; the explicit
             * bound dominates the increment. */
            if (placed < MAGNUS_CELL_ACCEPT_ROUND_MAX) placed++;
            continue;
        }
        if (result == MAGNUS_CELL_ACCEPT_REJECTED) {
            rejected_total = magnus_cell_counter_inc(rejected_total);
            pending_rejected = magnus_cell_counter_inc(pending_rejected);
            continue;
        }
        if (result == MAGNUS_CELL_ACCEPT_FULL) {
            full_total = magnus_cell_counter_inc(full_total);
            pending_full = magnus_cell_counter_inc(pending_full);
            continue;
        }
        break; /* MAGNUS_CELL_ACCEPT_NONE: backlog drained. */
    }
    if (pending_rejected > 0 || pending_full > 0) {
        int64_t now = magnus_cell_now_ms();
        if (magnus_cell_steady_elapsed(now, last_report_ms, 1000)) {
            magnus_diag("magnus: %s accept: turned away %llu peer(s) on bad "
                        "credentials and %llu with the client table full "
                        "(cumulative %llu / %llu); %d placed this round\n",
                        cell_name, pending_rejected, pending_full,
                        rejected_total, full_total, placed);
            pending_rejected = 0;
            pending_full = 0;
            last_report_ms = now;
        }
    }
    return placed;
}
