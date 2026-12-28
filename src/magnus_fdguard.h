/* Inherited-descriptor hygiene at process start (cycle0631 RT-121).
 *
 * THE PROBLEM, measured. Whatever starts a gateway process -- an
 * interactive shell, a deploy script, a `flock(1)`-serialized CI step,
 * a systemd unit -- hands it every descriptor that was open and not
 * marked FD_CLOEXEC at exec() time. Up to this cycle both
 * `magnus` and `magnusd` simply kept those for the whole life of the
 * process:
 *
 *   $ exec 9>/tmp/deploy.lock
 *   $ magnus --port 8080 --root /srv/www &
 *   $ ls -l /proc/<magnus>/fd
 *   ... 9 -> /tmp/deploy.lock          <-- held until magnus exits
 *
 * Two consequences, both observed on this project rather than
 * hypothesized:
 *
 *   1. The resource is not released when its OWNER dies. A lock the
 *      starting script took is still held by the gateway long after the
 *      script is gone, because a flock(2)/open-file-description
 *      reference survives in every process that holds the description.
 *      Cycle0631's own round-49 incident is exactly this: five residual
 *      processes started under `flock -c 'make test'` kept the suite's
 *      lock file open, and the next `make test` on the host waited 22
 *      minutes on a lock whose holder had already exited. In production
 *      the same shape is a deploy script's lock, a log file on a
 *      filesystem that cannot be unmounted, or a listening socket the
 *      next release cannot rebind.
 *   2. The descriptor PROPAGATES. Anything the gateway tree exec()s
 *      below itself -- magnusd's worker instances, the magnus data-plane
 *      child, the log/dns/health cells -- inherits it again, so a single
 *      stray reaches every process in the tree and outlives the
 *      supervisor through any of them.
 *
 * cycle1431 W-1 closed (2) for the magnusd tree by marking inherited
 * strays FD_CLOEXEC, which stops the propagation at the first exec()
 * below magnusd but deliberately left magnusd itself holding them. That
 * is not enough for (1), and it never covered `magnus` started directly
 * at all. This module closes them instead, in both binaries, before
 * anything else runs.
 *
 * WHAT IS CLOSED, AND WHAT IS NOT. Everything strictly above fd 2 that
 * is not named in the caller's keep set:
 *
 *   - fd 0/1/2 are never touched here. They are stdin/stdout/stderr and
 *     have their own, older handling (magnus_ensure_standard_fds() /
 *     magnusd_ensure_standard_fds(), which pin fd 0 to /dev/null and
 *     fill a genuine gap at 1 or 2); diagnostics and the access log are
 *     written to fd 2 for the whole life of the process.
 *   - The keep set is exactly the descriptors this product's own CLI
 *     defines as "handed down on purpose", and nothing else:
 *       magnus    --gate-fd <n>   (magnusd dup2()s the supervision gate
 *                                  socket onto fd 3 with FD_CLOEXEC
 *                                  cleared and passes "3")
 *                 --ready-fd <n>  (a pipe write end an external
 *                                  supervisor passes down to be told
 *                                  "serving now"; written once and
 *                                  closed)
 *       magnusd   --log-cell|--dns-cell|--health-cell <path> <n>
 *                                 (the cell's heartbeat socketpair end;
 *                                  main() re-marks it FD_CLOEXEC)
 *     Both binaries pre-scan argv for these BEFORE the sweep, because
 *     ordinary option parsing runs much later (it reads config files and
 *     resolves hostnames) and a descriptor closed by then is already
 *     gone.
 *   - A LISTENING SOCKET IS NOT INHERITED BY NUMBER anywhere in this
 *     product, so there is nothing to except for it. The zero-downtime
 *     handoff (`--inherit-fd <path>`) receives the predecessor's
 *     listener over SCM_RIGHTS on a Unix socket the successor connects
 *     to itself, i.e. the fd is created inside this process, after this
 *     sweep. There is likewise no systemd socket activation: magnusd is
 *     Type=simple, ships no .socket unit, and neither binary reads
 *     LISTEN_FDS/LISTEN_PID (grep both -- nothing). Were activation ever
 *     added, fds 3..3+LISTEN_FDS-1 would have to join the keep set here;
 *     until then, deliberately keeping them open would mean holding
 *     sockets nothing in the process ever serves.
 *
 * HOW. close_range(2) (Linux 5.9+, glibc 2.34+) closes a whole range in
 * one syscall and is tried first, called through syscall() so the build
 * needs no glibc wrapper. Any failure at all falls back -- not only
 * ENOSYS: packaging/systemd/magnusd.service runs under
 * SystemCallFilter=@system-service with SystemCallErrorNumber=EPERM, so
 * a host whose systemd predates close_range's addition to systemd's own
 * @default set answers EPERM rather than ENOSYS, and a seccomp policy
 * can answer anything. The fallback walks /proc/self/fd, which closes
 * exactly the open descriptors and nothing else; if /proc is not mounted
 * (a minimal container) the last resort is a bounded close() loop up to
 * RLIMIT_NOFILE. All three are idempotent, so a partial close_range()
 * followed by a fallback pass is correct.
 *
 * tests/test-fd-inherit.sh carries the behavioural half, including the
 * round-49 lock scenario end to end.
 */
#ifndef MAGNUS_FDGUARD_H
#define MAGNUS_FDGUARD_H

#include <stddef.h>

/* Upper bound on the keep set. Two entries are enough for every caller
 * in this tree (magnus: --gate-fd + --ready-fd; magnusd: one cell
 * heartbeat fd); the slack is so a new deliberately-passed descriptor
 * does not need this constant revisited. Anything beyond this is
 * ignored rather than silently closed -- see the assertion-free
 * clamping in magnus_fdguard_close_inherited(). */
#define MAGNUS_FDGUARD_MAX_KEEP 8

/* Closes every open descriptor above STDERR_FILENO except those listed
 * in `keep` (entries <= STDERR_FILENO, negative entries and duplicates
 * are ignored; order does not matter). Never fails: a descriptor that
 * cannot be enumerated or closed is left alone, which is the
 * pre-cycle0631 behaviour for that one fd rather than a new failure
 * mode. Must be called before anything in the process opens a
 * descriptor of its own. */
void magnus_fdguard_close_inherited(const int *keep, size_t keep_count);

#endif /* MAGNUS_FDGUARD_H */
