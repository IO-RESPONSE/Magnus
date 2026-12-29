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
 * at all. This module closes them instead, in all three binaries, before
 * anything else runs.
 *
 * cycle1231 RT-122 added the third of those three. RT-121 covered
 * `magnus` and `magnusd` and left `magnusctl` out, reading a control
 * command as too short-lived to matter. It is not bounded at all:
 * magnusctl_command() sends one line and then blocks in recv(2) with no
 * SO_RCVTIMEO, so a control socket that accepts and never answers -- a
 * magnusd wedged inside a candidate health wait, one stopped with
 * SIGSTOP, or any same-uid process holding that path -- parks magnusctl
 * for as long as the operator leaves it running, holding whatever the
 * invoking script handed it. Measured on 2.66.0: `magnusctl status`
 * against such a socket was still alive after 4.5s with the invoker's
 * deploy lock open on fd 9. magnusctl is also exactly what a deploy
 * script, a systemd ExecStartPre= and this project's own
 * `flock -c 'make test'` harness run INSIDE the lock they hold.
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
 *     magnus and magnusd pre-scan argv for these BEFORE the sweep,
 *     because ordinary option parsing runs much later (it reads config
 *     files and resolves hostnames) and a descriptor closed by then is
 *     already gone. magnusctl's keep set is empty and that is not a
 *     simplification: nothing in this product hands magnusctl a
 *     descriptor by number, and every descriptor it uses it creates
 *     itself, after the sweep.
 *
 *     A pre-scan MAY over-match -- the scan is a bare argv walk, so a
 *     path argument that happens to read "--ready-fd" counts -- and
 *     over-matching is the safe direction: it keeps one extra descriptor
 *     open, which is the pre-RT-121 behaviour for it. Under-matching
 *     closes something a supervisor needs, so it is not allowed at all,
 *     and cycle1231 RT-122 fixed the one way the old code could turn the
 *     first into the second: the keep set is finite, and filling it from
 *     the FRONT meant a command line with more than
 *     MAGNUS_FDGUARD_MAX_KEEP matches evicted nothing and dropped
 *     everything after -- including the LAST occurrence, which is the
 *     only one every option parser in this tree resolves the flag to.
 *     Measured on 2.66.0 with eight decoy `--ready-fd` values ahead of
 *     the real one: magnus bound its port and served 200 while the
 *     supervisor's readiness pipe was closed under it, so the supervisor
 *     read EOF instead of the byte and could only conclude that startup
 *     had failed -- and all eight decoys stayed open for the life of the
 *     process. Duplicates are now folded and a full set evicts its
 *     OLDEST entry, here and in magnus_fdguard_close_inherited()'s own
 *     normalization, so what survives is what the parse will use.
 *   - A LISTENING SOCKET IS NOT INHERITED BY NUMBER anywhere in this
 *     product, so there is nothing to except for it. The zero-downtime
 *     handoff (`--inherit-fd <path>`) receives the predecessor's
 *     listener over SCM_RIGHTS on a Unix socket the successor connects
 *     to itself, i.e. the fd is created inside this process, after this
 *     sweep. There is likewise no systemd socket activation: magnusd is
 *     Type=simple, ships no .socket unit, and not one of the three
 *     binaries reads LISTEN_FDS/LISTEN_PID (grep both -- nothing). Were
 *     activation ever added, fds 3..3+LISTEN_FDS-1 would have to join
 *     the keep set here; until then, deliberately keeping them open
 *     would mean holding sockets nothing in the process ever serves.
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
 * RLIMIT_NOFILE -- its HARD limit, not its soft one (cycle1231 RT-122):
 * setrlimit(2) closes nothing, so a parent that opened fd 5000 and then
 * lowered its own soft limit to 1024 before exec() hands that descriptor
 * down still open and still numbered 5000, and a ceiling taken from
 * rlim_cur walked 3..1023 and left it held. All three paths are
 * idempotent, so a partial close_range() followed by a fallback pass is
 * correct.
 *
 * tests/test-fd-inherit.sh carries the behavioural half, including the
 * round-49 lock scenario end to end; tests/test-pentest.sh RT-122 adds
 * the keep-set eviction, the magnusctl case and -- under a seccomp
 * filter that answers close_range(2) with EPERM, i.e. the shipped
 * systemd hardening's own shape -- the /proc fallback running for real;
 * tests/test-fdguard.c reaches both fallbacks and the normalizer
 * directly, since neither fallback had ever been executed by any test
 * before cycle1231.
 */
#ifndef MAGNUS_FDGUARD_H
#define MAGNUS_FDGUARD_H

#include <stddef.h>

/* Upper bound on the keep set. Two entries are enough for every caller
 * in this tree (magnus: --gate-fd + --ready-fd; magnusd: one cell
 * heartbeat fd; magnusctl: none); the slack is so a new deliberately-
 * passed descriptor does not need this constant revisited.
 *
 * An over-long keep set keeps its LAST entries (cycle1231 RT-122). The
 * clamp is still assertion-free, but "ignored" is not a neutral word
 * here -- an ignored entry is a CLOSED descriptor -- so which entries
 * survive is part of the contract rather than an implementation detail:
 * every option parser in this tree resolves a repeated flag to its last
 * occurrence, so the last entry a caller appended is the one its parse
 * will go on to use. See the normalization loop in
 * magnus_fdguard_close_inherited(). */
#define MAGNUS_FDGUARD_MAX_KEEP 8

/* Closes every open descriptor above STDERR_FILENO except those listed
 * in `keep` (entries <= STDERR_FILENO, negative entries and duplicates
 * are ignored; order does not matter, except that past
 * MAGNUS_FDGUARD_MAX_KEEP surviving entries the LAST ones win -- see
 * that constant). `keep` may be NULL when `keep_count` is 0, which is
 * how magnusctl sweeps. Never fails: a descriptor that
 * cannot be enumerated or closed is left alone, which is the
 * pre-cycle0631 behaviour for that one fd rather than a new failure
 * mode. Must be called before anything in the process opens a
 * descriptor of its own. */
void magnus_fdguard_close_inherited(const int *keep, size_t keep_count);

#endif /* MAGNUS_FDGUARD_H */
