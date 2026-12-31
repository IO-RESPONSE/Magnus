/* magnusd -- control-plane supervisor for the magnus data plane.
 *
 * Owns one magnus child process and the config file it reads. Validates
 * every config before it is ever written into place or signaled to the
 * running child (magnus_config.c, the same schema/validator magnus itself
 * links), keeps the last successfully-applied config as a rollback point,
 * and automatically reverts to it -- reverting the file and, if the child
 * did not survive, restarting magnus from it -- whenever a reload fails
 * its post-apply health check. Every start/reload/rollback is appended to
 * an audit log. A tiny line-based protocol over a Unix domain socket
 * (magnusd_protocol.h) is how magnusctl drives check/reload/status/
 * drain (roadmap 5d-1, Runtime API expansion)/upgrade (roadmap 5e-1,
 * zero-downtime binary upgrade)/shutdown.
 *
 * magnusd and magnusctl are assumed to run on the same host and see the
 * same filesystem as the magnus child they supervise -- this is the
 * control plane for one data-plane instance, not a distributed system. */

#include "magnus_cell.h"
#include "magnus_cell_proto.h"
#include "magnus_diag.h"
#include "magnus_config.h"
#include "magnus_fdguard.h"
#include "magnus_strcopy.h"
#include "magnus_tls_pem.h"
#include "magnusd_protocol.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <fcntl.h>
#include <poll.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

/* Every Unix-domain endpoint magnusd binds or names must fit
 * sockaddr_un.sun_path, which is far tighter (108 bytes on Linux) than
 * the MAGNUS_CONFIG_PATH_MAX (256) buffers the operator-supplied paths
 * live in. Derived from the struct itself so the bound is never a
 * hardcoded 108 scattered across the file (cycle0431 H-1). */
#define MAGNUSD_SUN_PATH_MAX (sizeof(((struct sockaddr_un *) 0)->sun_path))

#define MAGNUSD_STARTUP_HEALTH_TIMEOUT_MS 5000
#define MAGNUSD_RELOAD_HEALTH_TIMEOUT_MS 5000
#define MAGNUSD_HEALTH_POLL_INTERVAL_MS 200
#define MAGNUSD_POLL_TIMEOUT_MS 2000
#define MAGNUSD_OLD_WORKER_HEALTH_RETRIES 3
#define MAGNUSD_OLD_WORKER_HEALTH_TIMEOUT_MS 3000
#define MAGNUSD_OLD_WORKER_HEALTH_RETRY_DELAY_MS 200

static char magnusd_config_path[MAGNUS_CONFIG_PATH_MAX] = {0};
static char magnusd_rollback_path[MAGNUS_CONFIG_PATH_MAX] = {0};
static char magnusd_magnus_binary[MAGNUS_CONFIG_PATH_MAX] = {0};
static char magnusd_socket_path[MAGNUS_CONFIG_PATH_MAX] = {0};
/* Each worker appends its PID so retries cannot overwrite the serving endpoint. */
static char magnusd_upgrade_socket_path[MAGNUS_CONFIG_PATH_MAX] = {0};
static char magnusd_audit_log_path[MAGNUS_CONFIG_PATH_MAX] = {0};
static pid_t magnusd_child_pid = -1;
static int magnusd_child_exit_code = -1;
/* Draining predecessor magnus worker PIDs left behind by rolling RELOAD/
 * UPGRADE (each was sent SIGUSR1 after its replacement activated and exits
 * once its in-flight connections finish). Tracked explicitly so a shutdown
 * signal arriving during or right after a reload/upgrade stops and reaps
 * every draining generation instead of orphaning it behind magnusd's exit. */
#define MAGNUSD_MAX_DRAINING_PIDS 16
static pid_t magnusd_draining_pids[MAGNUSD_MAX_DRAINING_PIDS] = {0};
/* Honeycomb phase 1 (log cell): a separate supervised process that
 * owns the access-log sink. magnusd derives its socket path from the
 * control socket ("<socket>.log"), spawns the cell (this same binary
 * re-executed with --log-cell), passes --log-socket to every magnus
 * child, respawns the cell if it dies, and enforces its memory
 * budget: warn at 12 MiB RSS, warn harder at 14, kill+respawn at 16.
 * The cell's whole job is recv() log batches, check each one against
 * magnus_cell_proto_check_log_batch() (a batch that magnus's own
 * formatter could not have produced is dropped, never relayed), and
 * write() the rest to stderr with a fixed buffer, so its RSS should
 * never approach the budget; the limits exist so a wedged/leaking
 * cell is recycled instead of growing into the data plane's memory. A dead cell never
 * takes magnus down: sends fail non-blocking, drops are counted in
 * magnus's own magnus_access_log_dropped_bytes_total, and magnus
 * reconnects once the respawned cell is listening again. */
/* Honeycomb phase 2 (first half): the DNS cell is the second supervised
 * cell, so the supervision machinery is now shared: one struct per cell
 * (name/flag for re-exec, socket path, pid, highest RSS threshold
 * already logged), one spawn/supervise/stop implementation. The DNS
 * cell owns the blocking getaddrinfo() that used to run on a thread
 * inside magnus; magnus sends "<seq> <token> <hostname>" packets over
 * its SOCK_SEQPACKET socket and applies "<seq> <token> <ok> <address>"
 * replies, keeping the last known address whenever the cell is dead,
 * wedged, or slow (pending requests time out in magnus and retry).
 * A hung NSS lookup now stalls only this cell. */
typedef struct {
    const char *name; /* "log-cell" / "dns-cell": audit + log prefix */
    const char *flag; /* re-exec flag: --log-cell / --dns-cell */
    char socket_path[MAGNUS_CONFIG_PATH_MAX];
    pid_t pid;
    int rss_warned;
    long long last_spawn_ms; /* respawn backoff (monotonic ms), MAGNUS_CELL_STEADY_NEVER = never */
    int beat_fd;
    long long progress_ms, checked_ms;
    long long killing_since_ms; /* MAGNUS_CELL_STEADY_NEVER = not killing; else SIGKILL time */
} magnusd_cell_t;
static magnusd_cell_t magnusd_log_cell = {
    "log-cell", "--log-cell", "", -1, 0, MAGNUS_CELL_STEADY_NEVER, -1, 0, 0,
    MAGNUS_CELL_STEADY_NEVER
};
static magnusd_cell_t magnusd_dns_cell = {
    "dns-cell", "--dns-cell", "", -1, 0, MAGNUS_CELL_STEADY_NEVER, -1, 0, 0,
    MAGNUS_CELL_STEADY_NEVER
};
/* Honeycomb phase 2 (second half): the health cell executes active
 * health probes (connect / HTTP GET) on magnus's behalf; scheduling
 * and endpoint state stay in magnus, which dispatches one packet per
 * probe and applies the reply. A dead cell freezes active-health
 * state -- no false unhealthy, no blanket healthy. */
static magnusd_cell_t magnusd_health_cell = {
    "health-cell", "--health-cell", "", -1, 0, MAGNUS_CELL_STEADY_NEVER, -1, 0, 0,
    MAGNUS_CELL_STEADY_NEVER
};
static char magnusd_self_path[MAGNUS_CONFIG_PATH_MAX] = {0};

/* ---- execve allowlist (Sparrow 27300: command injection) -------------
 * Every execve() in this file takes a fixed argv array and no shell is
 * ever involved, but two of its targets arrive from outside this
 * process: --magnus-binary (operator argv) and the UPGRADE argument
 * (control-socket peer, already SO_PEERCRED same-UID authenticated).
 * Both are canonicalized to an absolute path at ingress and must pass
 * magnusd_exec_path_allowed() again at the exec site, so no relative
 * PATH-relative spelling, symlink chain, shell metacharacter, control
 * byte, directory, or non-executable file can reach execve(). The
 * character set is an allowlist: alphanumerics, the path punctuation
 * below, space, and non-ASCII (UTF-8) bytes; ';', '&', '|', '$', '`',
 * quotes, backslash, glob and redirection characters are not in it. */
static bool
magnusd_exec_path_allowed(const char *path)
{
    struct stat info = {0};
    size_t length = 0;
    if (path == NULL || path[0] != '/') return false;
    length = strlen(path);
    if (length < 2 || length >= MAGNUS_CONFIG_PATH_MAX) return false;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char) path[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9') || c >= 0x80
            || c == '/' || c == '.' || c == '_' || c == '-'
            || c == '+' || c == '@' || c == '%' || c == ','
            || c == ':' || c == '=' || c == '~' || c == ' ';
        if (!ok) return false;
    }
    if (stat(path, &info) != 0 || !S_ISREG(info.st_mode)) return false;
    /* Executable by somebody, judged from the mode bits alone: an
     * access(X_OK) probe would add a check/use race a scanner rightly
     * flags, and execve() itself remains the final permission judge
     * for this process's uid. */
    return (info.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
}

/* Canonicalize `input` (resolving every symlink and any relative
 * spelling against this process's cwd) into `out` and allowlist-check
 * the result. Returns false without touching `out` on any failure. */
static bool
magnusd_canonical_exec_path(const char *input, char *out, size_t capacity)
{
    char *resolved = NULL;
    size_t length = 0;
    if (input == NULL || input[0] == '\0' || out == NULL || capacity == 0)
        return false;
    resolved = canonicalize_file_name(input);
    if (resolved == NULL) return false;
    length = strlen(resolved);
    /* length + 1 <= capacity proved here, and the copy itself
     * carries the capacity (buffer class, whole flow). */
    if (length >= capacity || !magnusd_exec_path_allowed(resolved)
        || !magnus_strcopy(out, capacity, resolved)) {
        free(resolved);
        resolved = NULL;
        return false;
    }
    free(resolved);
    resolved = NULL;
    return true;
}

/* A value handed to a child as one argv element (config/socket/audit
 * paths): never a shell string, but still refuse control bytes so a
 * newline can never smuggle a second record into a child's own
 * line-based parsing or logs. */
static bool
magnusd_exec_arg_allowed(const char *value)
{
    size_t length = 0;
    if (value == NULL || value[0] == '\0') return false;
    length = strlen(value);
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char) value[i];
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

/* The only flags a cell re-exec may carry, by exact match. */
static bool
magnusd_cell_flag_allowed(const char *flag)
{
    return flag != NULL
        && (strcmp(flag, "--log-cell") == 0
            || strcmp(flag, "--dns-cell") == 0
            || strcmp(flag, "--health-cell") == 0);
}
/* The cell RSS budget (12 MiB warn / 14 MiB hard warn / 16 MiB
 * kill+respawn). The shipped product build uses exactly these numbers
 * and nothing overrides them -- the -D form below exists so an
 * *instrumented* build can state its own floor without the defaults
 * moving.
 *
 * cycle2042 (ASan/UBSan sweep): the budget measures the cell's RSS, and
 * an AddressSanitizer build adds ~5 MiB of shadow-map and runtime
 * residency to every process before a single line of cell code runs. A
 * `-fsanitize=address` magnusd therefore watches its own three cells
 * cross the 16 MiB kill line within seconds of spawning them and
 * recycles each one forever, which is correct behaviour for the budget
 * as written and makes tests/test-control-plane.sh (whose whole subject
 * is a *stable* cell generation) unrunnable under ASan -- it failed at
 * the log-cell kill -9 section with "kill: No such process" because the
 * supervisor had already replaced the pid under it. Guarding these
 * three with #ifndef lets that one build pass
 * -DMAGNUSD_CELL_RSS_*_KB=<n> to budget for the instrumentation, so the
 * control plane gets real sanitizer coverage instead of an exclusion
 * line in the report. No .c or Makefile default changes: an
 * unqualified `make` still compiles 12/14/16 MiB. */
#ifndef MAGNUSD_CELL_RSS_WARN_KB
#define MAGNUSD_CELL_RSS_WARN_KB (12 * 1024)
#endif
#ifndef MAGNUSD_CELL_RSS_HARD_KB
#define MAGNUSD_CELL_RSS_HARD_KB (14 * 1024)
#endif
#ifndef MAGNUSD_CELL_RSS_KILL_KB
#define MAGNUSD_CELL_RSS_KILL_KB (16 * 1024)
#endif
static unsigned magnusd_port = 0;
static enum { RUNNING, DRAINING, DRAINED } state = RUNNING;
static magnus_config_t active = {0};
/* `--reuseport on|off` (default off): forwarded verbatim to every magnus
 * child this instance spawns, as that child's own `--reuseport` flag --
 * see src/magnus.c's magnus_reuseport doc comment for what it actually
 * does. magnusd itself still only ever supervises exactly one child; a
 * multi-core worker *pool* is N independently-supervised magnusd
 * instances that each pass --reuseport on and bind the same config
 * `port` (see magnusd_launcher_main() below, entered via --workers). */
static bool magnusd_reuseport = false;
/* `--rollback-path <path>` (optional; defaults to the existing
 * "<config>.last-good" derivation below when not given, so a plain
 * single-instance invocation is byte-for-byte unchanged). Exists only
 * so magnusd_launcher_main() can give each of the N sub-instances it
 * spawns its own distinct rollback file even though they all share one
 * --config path -- without this, two sub-instances reloading around the
 * same moment would race on the very same "<config>.last-good" file,
 * each stomping the other's own last-known-good snapshot. */
static char magnusd_rollback_path_arg[MAGNUS_CONFIG_PATH_MAX] = {0};
/* `--workers <n>|auto` (default 1, preserving today's single-child
 * behavior exactly): >1 diverts main() into magnusd_launcher_main()
 * instead of ever touching magnusd_child_pid/spawn_child/reload/upgrade
 * at all -- see that function's own doc comment for the full design. */
static int magnusd_workers = 1;
#define MAGNUSD_MAX_WORKERS 128
static uint64_t magnusd_current_hash = 0;
static time_t magnusd_applied_at = 0;
static char magnusd_last_action[16] = "none";
static char magnusd_last_result[16] = "none";
static volatile sig_atomic_t magnusd_running = 1;
static volatile sig_atomic_t magnusd_child_reaped = 0;

/* One handler per signal, deliberately not one handler registered for
 * several signals: each disposition then names exactly the flag it
 * sets, and no handler has to re-derive which signal arrived. The
 * shutdown handlers (SIGHUP/SIGINT/SIGTERM) only clear
 * magnusd_running; the supervision loop owns the actual teardown.
 * SIGCHLD only records that a reap sweep is owed. */
static void
magnusd_sighup_handler(int signal_number)
{
    (void) signal_number;
    magnusd_running = 0;
}

static void
magnusd_sigint_handler(int signal_number)
{
    (void) signal_number;
    magnusd_running = 0;
}

static void
magnusd_sigterm_handler(int signal_number)
{
    (void) signal_number;
    magnusd_running = 0;
}

static void
magnusd_sigchld_handler(int signal_number)
{
    (void) signal_number;
    magnusd_child_reaped = 1;
}

/* sigaction(2), not signal(3): the disposition, mask and restart
 * behaviour are explicit at every registration instead of depending
 * on which signal() semantics the C library chose. SA_RESTART keeps
 * the BSD signal() behaviour the supervision loops were written
 * against (a handled signal does not fail a poll/read with EINTR
 * unless the loop is meant to notice it through its flag). Returns
 * 0 on success, -1 with errno set, like sigaction() itself. */
static int
magnusd_install_signal(int signal_number, void (*handler)(int))
{
    struct sigaction action = {0};
    action.sa_handler = handler;
    if (sigemptyset(&action.sa_mask) != 0) return -1;
    action.sa_flags = SA_RESTART;
    return sigaction(signal_number, &action, NULL);
}

/* nanosleep(2), not the deprecated usleep(3). One call, no EINTR
 * retry loop: a handled shutdown signal must still cut the sleep
 * short so the caller re-checks magnusd_running promptly, exactly
 * as usleep() behaved. Returns 0 on success, -1 with errno set. */
static int
magnusd_sleep_us(long microseconds)
{
    struct timespec request = {0};
    if (microseconds < 0) { errno = EINVAL; return -1; }
    request.tv_sec = microseconds / 1000000L;
    request.tv_nsec = (microseconds % 1000000L) * 1000L;
    return nanosleep(&request, NULL);
}

/* ---- the audit log, written finitely (cycle1831 RT-113) ------------
 *
 * Up to 2.59.0 this was fopen(path, "a") + fprintf() + fclose(), i.e.
 * three unbounded blocking operations on a path the OPERATOR chooses.
 * That is RT-112's defect one layer up, and on the supervisor rather
 * than on a cell:
 *
 *   - `--audit-log <fifo>`. fopen() of a FIFO for writing BLOCKS inside
 *     open(2) until a reader appears, and forever if none ever does.
 *   - A FIFO, tty or character device whose consumer stops reading.
 *     fprintf()/fclose() then sleep inside write(2) until it resumes.
 *
 * Either way magnusd stops: it is the process that reaps children, runs
 * the 15 s cell watchdog, respawns a dead cell and answers the control
 * socket, and none of that happens while it is parked in an audit
 * write. The reachable shape is worse than "no audit line" -- the very
 * first caller on the path is magnusd_kill_cell(), so a stalled audit
 * sink wedges the supervisor exactly when a cell has just been found
 * stalled, and the whole supervision tree goes unattended with the
 * watchdog verdict as the thing that silenced it.
 *
 * The replacement keeps every byte of the format and the append
 * semantics, and makes the three steps finite the same way the log
 * cell's relay does:
 *
 *   open   O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC|O_NONBLOCK. On a FIFO
 *          with no reader that is an immediate ENXIO instead of an
 *          unbounded wait; on a regular file O_NONBLOCK was always a
 *          no-op. The description is created here and closed below, so
 *          unlike stderr (src/magnus_diag.h) there is no SHARED open
 *          file description for the flag to leak onto.
 *   write  one write(2) of the whole line, retried against a bounded
 *          poll() for at most MAGNUSD_AUDIT_BUDGET_MS in total -- the
 *          budget is re-checked before every retry, EINTR included. A
 *          line is
 *          <= MAGNUSD_AUDIT_LINE_MAX (<= PIPE_BUF), so on a FIFO POSIX
 *          makes it atomic under O_NONBLOCK: all of it, or EAGAIN and
 *          none of it. A record is therefore never cut in half by a
 *          sink that is merely slow.
 *   close  close(2), which never blocks.
 *
 * What a congested sink costs is now one line, not the supervisor: the
 * line is dropped WHOLE, counted, reported on stderr through the
 * no-stall diagnostic path, and the aggregate is written into the audit
 * log itself as soon as a later line gets through -- the same
 * drop-and-catch-up contract magnus_diag (src/magnus_diag.c) and the
 * log cell's own abandoned-batch accounting use, so an operator reading
 * only the audit log still learns that it has a hole and how big. */
#define MAGNUSD_AUDIT_LINE_MAX  1024
#define MAGNUSD_AUDIT_SLICE_MS    50
#define MAGNUSD_AUDIT_BUDGET_MS  200

/* cycle2031 RT-116: one record is one line, enforced on the two fields
 * whose bytes this process does not choose.
 *
 * `action` and `result` are compile-time literals at every call site
 * (the cell names, "reload"/"upgrade"/"drain"/"start"/"supervise", and
 * "ok"/"warn"/"error"/"rejected"/"killed"/...), so they cannot carry a
 * control byte. `detail` and `actor` can:
 *
 *   detail  replace_worker()'s first audit call passes
 *           magnus_config_load()'s error buffer verbatim, and that text
 *           interpolates config tokens -- "... got '<value>'",
 *           "'<key>' file not found: '<value>'", "cannot open
 *           '<path>': <strerror>". A config `value` keeps every byte of
 *           its line but the trailing CR/LF/space the trim strips, so
 *           CR, HTAB, ESC and BEL all survive into detail; `<path>` is
 *           the operator's own --config argument, where even LF is a
 *           legal filename byte. A literal LF in detail made the record
 *           read as two, the second of which starts no `ts=` -- exactly
 *           the forged-line shape RT-109/RT-113 closed on the other
 *           sinks.
 *   actor   getpwuid()'s pw_name, i.e. whatever the passwd database or
 *           NSS module hands back. Far-fetched, but it is a field this
 *           process reads rather than writes, and the escape costs
 *           nothing on a name made of printable bytes.
 *
 * The escape is the access log's own
 * (magnus_cell_proto_escape_log_field_ctl(), src/magnus_cell_proto.h),
 * widened to C0+DEL: %XX per offending byte, everything else copied
 * byte for byte. Every record this tree actually produces is printable
 * ASCII, so the file stays byte-identical -- tests/test-pentest.sh
 * RT-115 C's shape regex still matches, and RT-116 A now pins that it
 * matches even when a config value is nothing but control bytes.
 *
 * The 512-byte precision stays where it was, applied AFTER the escape:
 * truncating the escaped form can leave a trailing "%1", which is
 * cosmetic, where applying it before would let 512 raw bytes expand to
 * 1536 and push the record (and its LF) past MAGNUSD_AUDIT_LINE_MAX,
 * i.e. drop it entirely. The raw copy is bounded at 512 first so the
 * escape buffer below is always large enough to hold the whole result
 * and the escape can never fail for want of room. */
#define MAGNUSD_AUDIT_FIELD_MAX     512
#define MAGNUSD_AUDIT_ESCAPED_MAX   (3 * MAGNUSD_AUDIT_FIELD_MAX + 1)

static long long magnusd_watch_ms(void);

static unsigned long long magnusd_audit_dropped = 0;
static unsigned long long magnusd_audit_dropped_bytes = 0;
static unsigned long long magnusd_audit_dropped_reported = 0;

/* Formats one audit record into `out`. Returns its length, or 0 when it
 * does not fit. The two fields with no bound of their own -- the actor
 * name the password database hands back, and `detail` -- carry a
 * precision so the line's own LF can never be the thing that is lost;
 * neither precision cuts anything any caller in this tree produces (the
 * widest detail buffer is 192 bytes), so the format is byte-identical
 * to the pre-cycle1831 fprintf() sequence. Those same two fields are
 * the ones escaped for control bytes (cycle2031 RT-116), which leaves
 * every printable-ASCII record -- i.e. every record this tree
 * produces -- byte-identical as well. */
static size_t
magnusd_audit_format(char *out, size_t capacity, const char *action,
                     uint64_t config_hash, const char *result,
                     const char *detail)
{
    struct passwd *user = NULL;
    time_t now = time(NULL);
    const char *actor = "unknown";
    if (out == NULL || capacity == 0) return 0;
    if (action == NULL) action = "-";
    if (result == NULL) result = "-";
    user = getpwuid(getuid());
    if (user != NULL && user->pw_name != NULL) actor = user->pw_name;
    char bounded[MAGNUSD_AUDIT_FIELD_MAX + 1] = {0};
    char safe_detail[MAGNUSD_AUDIT_ESCAPED_MAX] = {0};
    char safe_actor[MAGNUSD_AUDIT_ESCAPED_MAX] = {0};
    /* action/result are literals at every in-tree caller (see the
     * block comment above), but they are parameters of a formatting
     * function, so they go through the same log sanitizer as the
     * escaped fields instead of being trusted by convention. */
    char safe_action[128] = {0};
    char safe_result[128] = {0};
    int n = 0;

    /* Bound, then escape, then apply the historical precision -- see
     * the block comment above MAGNUSD_AUDIT_FIELD_MAX for why that
     * order and not the other. The false branches cannot be reached
     * once `bounded` is <= MAGNUSD_AUDIT_FIELD_MAX bytes (3x of that
     * plus NUL is exactly the escape buffer), and fall back to a field
     * that is still one line rather than reading `safe_*`
     * uninitialised -- the same contract magnus_access_log() gives its
     * own two escapes. */
    if (magnus_diag_sanitize_log(safe_action, sizeof(safe_action),
                                 action) == 0)
        magnus_strcopy_trunc(safe_action, sizeof(safe_action), "-");
    if (magnus_diag_sanitize_log(safe_result, sizeof(safe_result),
                                 result) == 0)
        magnus_strcopy_trunc(safe_result, sizeof(safe_result), "-");
    { size_t bounded_length = strnlen(actor, MAGNUSD_AUDIT_FIELD_MAX);
      if (bounded_length > MAGNUSD_AUDIT_FIELD_MAX)
          bounded_length = MAGNUSD_AUDIT_FIELD_MAX;
      memcpy(bounded, actor, bounded_length);
      bounded[bounded_length] = 0; }
    if (!magnus_cell_proto_escape_log_field_ctl(bounded, safe_actor,
                                                sizeof(safe_actor)))
        magnus_strcopy_trunc(safe_actor, sizeof(safe_actor), "unknown");
    if (detail != NULL && detail[0] != '\0') {
        { size_t bounded_length = strnlen(detail, MAGNUSD_AUDIT_FIELD_MAX);
          if (bounded_length > MAGNUSD_AUDIT_FIELD_MAX)
              bounded_length = MAGNUSD_AUDIT_FIELD_MAX;
          memcpy(bounded, detail, bounded_length);
          bounded[bounded_length] = 0; }
        if (!magnus_cell_proto_escape_log_field_ctl(bounded, safe_detail,
                                                    sizeof(safe_detail)))
            magnus_strcopy_trunc(safe_detail, sizeof(safe_detail), "-");
        n = snprintf(out, capacity,
                     "ts=%lld actor=%.128s action=%s config_hash=%016llx "
                     "result=%s detail=\"%.512s\"\n",
                     (long long) now, safe_actor, safe_action,
                     (unsigned long long) config_hash, safe_result, safe_detail);
    } else {
        n = snprintf(out, capacity,
                     "ts=%lld actor=%.128s action=%s config_hash=%016llx "
                     "result=%s\n",
                     (long long) now, safe_actor, safe_action,
                     (unsigned long long) config_hash, safe_result);
    }
    if (n <= 0 || (size_t) n >= capacity) return 0;
    return (size_t) n;
}

/* One line onto an already-open audit fd, within a finite budget.
 * Returns true only when the whole line was taken. A partial write (not
 * reachable on a FIFO under O_NONBLOCK with a <= PIPE_BUF line, and not
 * on a regular file either, but the return value is not ignored on
 * principle) is closed with a single LF so the damage stays a visibly
 * truncated record rather than a forged one -- the log cell's sink_cut
 * contract, applied here. */
static bool
magnusd_audit_write(int fd, const char *line, size_t length)
{
    long long started = magnusd_watch_ms();
    size_t sent = 0;
    if (fd < 0) return false;
    if (line == NULL) return length == 0;

    while (sent < length) {
        struct pollfd sink = { .fd = fd, .events = POLLOUT, .revents = 0 };
        ssize_t written = write(fd, line + sent, length - sent);
        int saved = errno;
        long long now = 0;
        if (written > 0) {
            /* A write can never take more than was offered; state
             * the bound so sent can never pass length and wrap the
             * remaining-length arithmetic below. */
            if ((size_t) written > length - sent) break;
            sent += (size_t) written;
            continue;
        }
        /* Anything but "try again" is a sink that will not take this
         * record at all (EPIPE, EIO, ENOSPC, EBADF): give it up now. */
        if (written < 0 && saved != EINTR && saved != EAGAIN
            && saved != EWOULDBLOCK) break;
        /* The budget is checked before EVERY retry, EINTR included: a
         * signal-heavy supervisor (SIGCHLD per reaped child) must not be
         * able to keep this loop going past the budget it exists to
         * enforce. */
        now = magnusd_watch_ms();
        if (started < 0 || now < 0 || now - started >= MAGNUSD_AUDIT_BUDGET_MS)
            break;
        if (written < 0 && saved == EINTR) continue;
        if (poll(&sink, 1, MAGNUSD_AUDIT_SLICE_MS) < 0 && errno != EINTR)
            break;
        if ((sink.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) break;
    }
    if (sent == length) return true;
    if (sent > 0) {
        ssize_t closed = write(fd, "\n", 1);
        if (closed != 1) {
            /* Best effort: a sink that refuses this byte leaves a
             * truncated record, never a forged one -- the next line
             * starts a new append. */
        }
    }
    return false;
}

/* Counts one dropped audit line and says so on stderr, throttled to one
 * line per monotonic second. The throttle matters because the audit
 * callers are not all slow: the supervision paths are (respawn backoff,
 * the 10 s kill-retry), but a control-plane client can reload in a loop,
 * and this process's own stderr must not become the amplifier a stalled
 * audit sink gets to use. The diagnostic itself is bounded and
 * dropped-whole (src/magnus_diag.h), so it can never be the thing that
 * waits. `why` names which of the two give-up points this was, because
 * they have different fixes: a sink nobody has opened for reading, or a
 * sink that is open and not draining. */
static void
magnusd_audit_note_drop(size_t length, const char *why)
{
    static long long report_ms = 0;
    long long now = magnusd_watch_ms();

    if (why == NULL) why = "unknown";
    magnusd_audit_dropped++;
    magnusd_audit_dropped_bytes += (unsigned long long) length;
    if (now >= 0 && now < report_ms) return;
    magnus_diag("magnusd: audit log %s: %s; dropped a %zu byte(s) record "
                "(cumulative %llu line(s) / %llu byte(s))\n",
                magnusd_audit_log_path, why, length, magnusd_audit_dropped,
                magnusd_audit_dropped_bytes);
    report_ms = now < 0 ? 0 : now + 1000;
}

static void
magnusd_audit(const char *action, uint64_t config_hash, const char *result,
             const char *detail)
{
    char line[MAGNUSD_AUDIT_LINE_MAX] = {0};
    size_t length = 0;
    int fd = -1;

    length = magnusd_audit_format(line, sizeof(line), action, config_hash,
                                  result, detail);
    if (length == 0) return;
    /* O_NONBLOCK is what makes the open itself finite; ENXIO is a FIFO
     * nobody is reading, which used to park the supervisor here. */
    fd = open(magnusd_audit_log_path,
              O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NONBLOCK, 0666);
    if (fd < 0) {
        magnusd_audit_note_drop(length, strerror(errno));
        return;
    }
    if (!magnusd_audit_write(fd, line, length)) {
        magnusd_audit_note_drop(length, "would not take a whole record in "
                                        "time");
        if (fd >= 0 && close(fd) != 0) { /* drop already counted */ }
        fd = -1;
        return;
    }
    /* The sink took a line, so it is taking bytes again: say what the
     * hole above this one is, in the audit log an operator actually
     * reads. The watermark only advances on a complete write, so a
     * report this sink refuses is simply owed to the next line. */
    if (magnusd_audit_dropped > magnusd_audit_dropped_reported) {
        char catch_up[MAGNUSD_AUDIT_LINE_MAX] = {0};
        char why[128] = {0};
        size_t catch_up_length = 0;
        magnus_strfmt_trunc(why, sizeof(why),
                            "dropped %llu audit line(s) / %llu byte(s) the audit sink would not take",
                            magnusd_audit_dropped
                                - magnusd_audit_dropped_reported,
                            magnusd_audit_dropped_bytes);
        catch_up_length = magnusd_audit_format(catch_up, sizeof(catch_up),
                                               "audit", config_hash, "warn",
                                               why);
        if (catch_up_length > 0
            && magnusd_audit_write(fd, catch_up, catch_up_length))
            magnusd_audit_dropped_reported = magnusd_audit_dropped;
    }
    if (fd >= 0 && close(fd) != 0)
        magnus_diag("magnusd: audit log close: %s\n", strerror(errno));
    fd = -1;
}

/* The config/rollback snapshot reader, finite since cycle2031 RT-116.
 *
 * Up to 2.60.0 this was fopen() + fseek/ftell + fread(), i.e. a
 * BLOCKING open followed by blocking reads on paths the OPERATOR names
 * (`--config` and the rollback snapshot beside it) -- the same defect
 * shape the audit write above had, and on the same process. A
 * `--config <fifo>` never reached the first supervision tick (open(2)
 * of a FIFO for reading waits for a WRITER, forever if none comes), and
 * a config path an operator replaced with a FIFO after startup parked
 * the supervisor inside replace_worker()'s snapshot read -- with the
 * control socket unanswered, children unreaped and the 15 s cell
 * watchdog not running, which is strictly worse than a failed reload.
 *
 * magnus_config_read_file() (src/magnus_config.h) is now the one place
 * that policy lives, shared with magnus_config_load() so the supervisor
 * and the parser cannot disagree about what a readable config is:
 * O_NONBLOCK open, non-regular files refused, MAGNUS_CONFIG_FILE_MAX
 * ceiling. The NUL rejection below is unchanged, and so is the return
 * contract (a malloc()ed NUL-terminated buffer, or NULL). */
static char *
magnusd_read_file(const char *path)
{
    size_t length = 0;
    char *buffer = NULL;
    if (path == NULL || path[0] == '\0') return NULL;
    buffer = magnus_config_read_file(path, &length, NULL, 0);
    if (buffer == NULL) return NULL;
    /* Reject embedded NUL bytes before handing the snapshot to C-string
     * consumers (magnusd_write_file_atomic() uses fputs()), matching
     * magnus_config_load()'s fail-closed NUL rejection (RT-78 parity). */
    if (length > 0 && memchr(buffer, '\0', length) != NULL) {
        free(buffer);
        buffer = NULL;
        return NULL;
    }
    return buffer;
}

static bool
magnusd_write_file_atomic(const char *path, const char *content)
{
    char tmp_path[MAGNUS_CONFIG_PATH_MAX + 16] = {0};
    int fd = -1;
    FILE *file = NULL;
    int tmp_length = 0;
    bool tmp_created = false;
    bool ok = false;
    if (path == NULL || path[0] == '\0' || content == NULL) return false;
    tmp_length = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp-XXXXXX", path);
    if (tmp_length < 0 || (size_t) tmp_length >= sizeof(tmp_path))
        return false;
    /* mkostemp(O_CLOEXEC), not mkstemp() (cycle0631 RT-121 CLOEXEC
     * audit): mkstemp() leaves FD_CLOEXEC clear, and this runs in the
     * SUPERVISOR -- the one process in the tree that forks and execs --
     * so a rollback snapshot written while a worker/cell spawn raced it
     * handed the half-written temp file to that child. Short-lived is not
     * the same as safe here. */
    fd = mkostemp(tmp_path, O_CLOEXEC);
    if (fd < 0) return false;
    tmp_created = true;
    file = fdopen(fd, "w");
    if (file == NULL) goto done;
    fd = -1; /* ownership transferred to file: fclose() is the only
              * close from here, and cleanup closes fd only while it
              * is still >= 0 (double-close class). */
    if (fputs(content, file) == EOF || fflush(file) != 0) goto done;
    if (fclose(file) != 0) {
        file = NULL;
        goto done;
    }
    file = NULL;
    if (rename(tmp_path, path) != 0) goto done;
    tmp_created = false;
    ok = true;
done:
    if (file != NULL && fclose(file) != 0) ok = false;
    file = NULL;
    if (fd >= 0 && close(fd) != 0) ok = false;
    fd = -1;
    if (tmp_created && unlink(tmp_path) != 0 && errno != ENOENT)
        ok = false;
    return ok;
}

static long long magnusd_health_now_ms(void);

static bool
wait_io(int fd, short events, long long deadline)
{
    struct pollfd p = { .fd = fd, .events = events, .revents = 0 };
    if (fd < 0) return false;
    for (;;) {
        if (!magnusd_running) return false;
        long long left = deadline - magnusd_health_now_ms();
        if (left <= 0) return false;
        if (left > 60000) left = 60000;
        int n = poll(&p, 1, (int)left);
        if (n >= 0 || errno != EINTR) return n > 0;
    }
}

static bool
magnusd_check_health_on_fd(const magnus_config_t *cfg, int fd, long long end)
{
    /* Explicit size/length: 61 bytes of request + NUL, no
     * sizeof(array)-1 idiom at the send site. */
    static const char request[62] =
        "GET /healthz HTTP/1.1\r\nHost: magnusd\r\nConnection: close\r\n\r\n";
    char line[512] = {0};
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    X509 *leaf = NULL;
    bool ok = false, handshake = cfg != NULL && cfg->has_tls;
    size_t sent = 0, used = 0;

    if (handshake) {
        /* cycle2031 RT-116: read the PEM through the finite reader
         * rather than fopen(). magnus_config_load() already refuses a
         * `tls_cert` that is not a regular file, so this changes
         * nothing for a config that validated -- but the health probe
         * runs on the SUPERVISOR, every few seconds, long after that
         * validation, and an operator who replaces the certificate
         * with a FIFO in the meantime would otherwise park magnusd
         * inside open(2) with no reader in sight. Checking the fd we
         * opened instead of the path also leaves no stat/open race to
         * lose. */
        size_t pem_length = 0;
        /* cycle0031 RT-118: under the CERTIFICATE ceiling, not the
         * config one. This reads the same `tls_cert` the worker loads,
         * so the supervisor and the worker must agree about how large a
         * certificate may be -- sharing MAGNUS_CONFIG_FILE_MAX only
         * made them agree by accident. */
        char *pem = magnus_config_read_file_limited(
            cfg->tls_cert, MAGNUS_TLS_PEM_MATERIAL_MAX, &pem_length, NULL, 0);
        BIO *pem_bio = NULL;
        if (pem == NULL || pem_length > (size_t) INT_MAX) {
            free(pem);
            pem = NULL;
            goto done;
        }
        pem_bio = BIO_new_mem_buf(pem, (int) pem_length);
        if (pem_bio != NULL) {
            leaf = PEM_read_bio_X509(pem_bio, NULL, NULL, NULL);
            BIO_free(pem_bio);
            pem_bio = NULL;
        }
        free(pem);
        pem = NULL;
        ctx = SSL_CTX_new(TLS_client_method());
        if (ctx != NULL && leaf != NULL) {
            /* Peer verification ON by default: the configured leaf
             * itself is the trust anchor (partial-chain, so a
             * CA-issued leaf anchors too, not only a self-signed
             * one), and the exact-leaf X509_cmp() pin after the
             * handshake below still applies on every path. The only
             * way to relax the chain check is the operator's
             * explicit `upstream_tls_verify = off` opt-out -- the
             * one explicit verify-off switch the config has; there
             * is no silent unverified mode. Even then the leaf pin
             * remains, so "off" never means "any certificate". */
            if (!cfg->upstream_tls_verify) {
                SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
            } else {
                X509_STORE *store = SSL_CTX_get_cert_store(ctx);
                X509_VERIFY_PARAM *param = SSL_CTX_get0_param(ctx);
                if (store == NULL || param == NULL
                    || X509_STORE_add_cert(store, leaf) != 1
                    || X509_VERIFY_PARAM_set_flags(
                           param, X509_V_FLAG_PARTIAL_CHAIN) != 1) {
                    SSL_CTX_free(ctx);
                    ctx = NULL;
                } else {
                    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
                }
            }
        }
        if (!leaf || !ctx || !(ssl = SSL_new(ctx)) || !SSL_set_fd(ssl, fd)
            || SSL_set_alpn_protos(ssl, (const unsigned char *)"\x08http/1.1", 9))
            goto done;
    }
    if (fd < 0) goto done;
    while (used < sizeof(line) && magnusd_health_now_ms() < end) {
        bool writing = sent < 61;
        int n = 0;
        ERR_clear_error();
        errno = 0;
        if (handshake) n = SSL_connect(ssl);
        else if (writing) {
            int left = (int) (61 - sent);
            n = ssl ? SSL_write(ssl, request + sent, left)
                    : (int) send(fd, request + sent, (size_t) left,
                                 MSG_NOSIGNAL);
            /* A write can never take more than was offered. */
            if (n > left) break;
        } else {
            n = ssl ? SSL_read(ssl, line+used, 1) : (int)recv(fd, line+used, 1, 0);
        }
        if (n <= 0) {
            short event = writing ? POLLOUT : POLLIN;
            if (errno == EINTR) continue;
            if (ssl) {
                int e = SSL_get_error(ssl, n);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) break;
                event = e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
            } else if (!n || errno != EAGAIN) break;
            if (!wait_io(fd, event, end)) break;
        } else if (handshake) {
            X509 *peer = SSL_get_peer_certificate(ssl);
            bool match = peer != NULL && leaf != NULL
                && X509_cmp(peer, leaf) == 0;
            X509_free(peer);
            peer = NULL;
            if (!match) break;
            handshake = false;
        } else if (writing) {
            if (sent + (size_t) n > 61) break;
            sent += (size_t) n;
        } else if (used < sizeof(line) && line[used] == '\n') {
            used++;
            ok = used >= 14 && line[used - 2] == '\r'
                && (used == 14 || line[12] == ' ')
                && (memcmp(line, "HTTP/1.1 200", 12) == 0
                    || memcmp(line, "HTTP/1.0 200", 12) == 0);
            break;
        } else {
            used++;
        }
    }
done:
    X509_free(leaf);
    leaf = NULL;
    SSL_free(ssl);
    ssl = NULL;
    SSL_CTX_free(ctx);
    ctx = NULL;
    /* fd stays the caller's: both callers close it on every path, so
     * ownership never crosses this boundary invisibly. */
    return ok;
}

/* cycle0831: the probe follows the child's own `listen_address`.
 *
 * It used to be an unconditional AF_INET connect() to 127.0.0.1, which
 * is right for every IPv4 listener and wrong for every IPv6 one: a
 * child bound to `[::1]` or to a v6only `[::]` refuses an IPv4
 * loopback connection outright, so magnusd would have read a perfectly
 * healthy generation as "startup failed" and killed it. The rule is:
 *
 *   - no listen_address, or an IPv4 one -> 127.0.0.1 (unchanged); a
 *     specific IPv4 literal is probed at that literal rather than at
 *     loopback, since a child bound to one interface is not reachable
 *     on another.
 *   - an IPv6 wildcard (`::`) -> ::1, which reaches it whether or not
 *     it is dual-stack.
 *   - a specific IPv6 literal -> that literal.
 *
 * `port` stays a parameter rather than being read off `cfg`: the
 * replacement-candidate flow probes a port the caller chose. */
static bool
magnusd_check_health(const magnus_config_t *cfg, unsigned port, int timeout_ms)
{
    long long end = magnusd_health_now_ms() + timeout_ms;
    struct sockaddr_storage addr = {0};
    socklen_t addr_len = 0;
    magnus_bind_addr_t bind_address = {0};
    int fd = -1;
    int error = 0;
    socklen_t len = sizeof(error);

    memset(&bind_address, 0, sizeof(bind_address));
    bind_address.v4.s_addr = htonl(INADDR_LOOPBACK);
    if (cfg != NULL && cfg->has_listen_address
        && magnus_bind_addr_parse(cfg->listen_address, cfg->listen_v6only,
                                  &bind_address)) {
        if (bind_address.is_ipv6) {
            if (IN6_IS_ADDR_UNSPECIFIED(&bind_address.v6))
                bind_address.v6 = in6addr_loopback;
        } else if (bind_address.v4.s_addr == htonl(INADDR_ANY)) {
            bind_address.v4.s_addr = htonl(INADDR_LOOPBACK);
        }
    }
    addr_len = magnus_bind_addr_sockaddr(&bind_address, port, &addr);
    if (addr_len == 0) return false;
    fd = socket(bind_address.is_ipv6 ? AF_INET6 : AF_INET,
                SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    if (connect(fd, (struct sockaddr *)&addr, addr_len) &&
        ((errno != EINPROGRESS && errno != EINTR) || !wait_io(fd, POLLOUT, end)
         || getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) || error)) {
        if (fd >= 0 && close(fd) != 0) { /* probe already failed */ }
        fd = -1;
        return false;
    }
    {
        bool ok = magnusd_check_health_on_fd(cfg, fd, end);
        if (fd >= 0 && close(fd) != 0) ok = false;
        fd = -1;
        return ok;
    }
}

/* Health probe against a replacement candidate's 0700+SO_PEERCRED Unix
 * gate socket (cycle2031 F-10): verifies server peer credentials match
 * our own UID and the spawned candidate PID before running the HTTP/TLS
 * /healthz probe. */
static bool
magnusd_check_health_unix(const magnus_config_t *cfg, const char *socket_path,
                          pid_t expected_pid, int timeout_ms)
{
    long long end = magnusd_health_now_ms() + timeout_ms;
    struct sockaddr_un addr = {0};
    struct ucred cred = {0};
    socklen_t cred_len = sizeof(cred);
    int error = 0;
    socklen_t len = sizeof(error);
    int fd = -1;

    if (socket_path == NULL || socket_path[0] == '\0'
        || strlen(socket_path) >= sizeof(addr.sun_path))
        return false;
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    addr.sun_family = AF_UNIX;
    if (!magnus_strcopy(addr.sun_path, sizeof(addr.sun_path), socket_path)) {
        if (fd >= 0 && close(fd) != 0) { /* already failing */ }
        fd = -1;
        return false;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) &&
        ((errno != EINPROGRESS && errno != EINTR && errno != EAGAIN)
         || !wait_io(fd, POLLOUT, end)
         || getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) || error)) {
        if (fd >= 0 && close(fd) != 0) { /* probe already failed */ }
        fd = -1;
        return false;
    }
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) < 0
        || cred_len != sizeof(cred)
        || cred.uid != geteuid()
        || (expected_pid > 0 && cred.pid != expected_pid)) {
        if (fd >= 0 && close(fd) != 0) { /* probe already failed */ }
        fd = -1;
        return false;
    }
    {
        bool ok = magnusd_check_health_on_fd(cfg, fd, end);
        if (fd >= 0 && close(fd) != 0) ok = false;
        fd = -1;
        return ok;
    }
}

/* True when "<base><infix><pid>" still fits sun_path for *any* pid the
 * "%d" conversion could produce. magnusd rejects an over-long --socket
 * at startup (see main()), so a false here means a path changed under
 * us; callers use it to fail before forking a doomed child rather than
 * after (cycle0431 H-1). */
static bool
magnusd_pid_endpoint_fits(const char *base, const char *infix)
{
    char probe[MAGNUSD_SUN_PATH_MAX] = {0};
    int n = 0;
    if (base == NULL || infix == NULL) return false;
    n = snprintf(probe, sizeof(probe), "%s%s%d", base, infix, INT_MAX);
    return n > 0 && n < (int) sizeof(probe);
}

static void
remove_endpoint(pid_t pid)
{
    char path[MAGNUSD_SUN_PATH_MAX] = {0};
    int n = snprintf(path, sizeof(path), "%s.%d", magnusd_upgrade_socket_path, (int) pid);
    if (n > 0 && (size_t) n < sizeof(path)
        && unlink(path) != 0 && errno != ENOENT)
        magnus_diag("magnusd: unlink %s: %s\n", path, strerror(errno));
}

static void
remove_gate_endpoint(pid_t pid)
{
    char path[MAGNUSD_SUN_PATH_MAX] = {0};
    int n = snprintf(path, sizeof(path), "%s.gate.%d", magnusd_socket_path, (int) pid);
    if (n > 0 && (size_t) n < sizeof(path)
        && unlink(path) != 0 && errno != ENOENT)
        magnus_diag("magnusd: unlink %s: %s\n", path, strerror(errno));
}

/* Basename of a path, without copying it and without the two mutually
 * incompatible basename(3) prototypes. "a/b" -> "b", "b" -> "b",
 * "a/" -> "" (never a path magnusd derives). */
static const char *
magnusd_path_basename(const char *path)
{
    const char *slash = NULL;
    size_t length = 0;
    if (path == NULL) return "";
    length = strlen(path);
    slash = strrchr(path, '/');
    if (slash == NULL) return path;
    /* slash + 1 is at most path + length (the terminator). */
    if ((size_t) (slash - path) + 1 >= length) return "";
    return slash + 1;
}

/* Parses the "<pid>" tail of a pid-suffixed endpoint name. Deliberately
 * stricter than strtol(): only a non-empty run of ASCII digits naming a
 * positive pid that fits an int is accepted, so ".gate.old",
 * ".gate.1.bak", ".gate.-1", ".gate. 7" and ".gate." itself are all
 * rejected -- none of them is a name magnusd ever created, and the
 * sweep must never guess at a file it did not write. */
static bool
magnusd_parse_pid_suffix(const char *suffix, pid_t *out_pid)
{
    long long value = 0;
    size_t length = 0;
    if (suffix == NULL || out_pid == NULL || suffix[0] == '\0') return false;
    length = strlen(suffix);
    if (length > 10) return false;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char) suffix[i];
        int digit = 0;
        if (c < '0' || c > '9') return false;
        digit = c - '0';
        if (value > (INT_MAX - digit) / 10) return false;
        value = value * 10 + digit;
    }
    if (value <= 0) return false;
    *out_pid = (pid_t) value;
    return true;
}

/* cycle0631 M-1: reclaim pid-suffixed endpoints left behind by a magnusd
 * that died without unlinking them.
 *
 * remove_gate_endpoint()/remove_endpoint() each name exactly one pid, so
 * they only ever run while this magnusd is alive and knows that pid. A
 * magnusd killed with SIGKILL (OOM killer, `kill -9`, a container stop
 * that skips SIGTERM, a power cut) runs neither, and the inodes it bound
 * -- "<socket>.gate.<pid>" for a rolling replacement, "<upgrade>.<pid>"
 * for a worker handoff -- survive forever: no later generation ever
 * names them again, because every later generation has a different pid.
 * Nothing swept them at startup either, so the control-socket directory
 * accumulated dead sockets for the life of the machine.
 *
 * This sweeps them once, at startup, and unlinks an entry only when all
 * four of these hold:
 *   1. its name starts with one of the two pid-suffixed prefixes derived
 *      from *this* instance's control socket -- never the control socket
 *      itself, never "<socket>.log"/".dns"/".health", never an unrelated
 *      operator file that merely shares the directory;
 *   2. everything after that prefix is a plain decimal pid
 *      (magnusd_parse_pid_suffix() above);
 *   3. lstat() says the entry really is a socket owned by our own euid
 *      -- a regular file at such a name, or another user's inode at a
 *      shared/misconfigured path, is left strictly alone, matching the
 *      rule magnusd_create_socket() and magnus_cell_listen() already
 *      follow for the control socket itself;
 *   4. kill(pid, 0) fails with ESRCH, i.e. that pid is provably gone. A
 *      live pid is never touched -- that is a concurrently running
 *      magnusd's child, whose endpoint is in active use -- and neither
 *      is EPERM, which means the process exists but belongs to someone
 *      else.
 *
 * Errors are silent by design: an unreadable or not-yet-created socket
 * directory simply means there is nothing to sweep, and magnusd's own
 * bind() later reports anything that actually blocks startup. Worth
 * noting one case this deliberately does not handle: if the OS has
 * recycled a dead generation's pid onto an unrelated live process, the
 * stale socket survives this sweep (check 4 sees a live pid). That is
 * the safe direction to err -- the alternative is unlinking an endpoint
 * a running process owns. */
static void
magnusd_sweep_stale_pid_endpoints(void)
{
    char directory[MAGNUS_CONFIG_PATH_MAX] = {0};
    char prefix[2][MAGNUS_CONFIG_PATH_MAX] = {0};
    const char *slash = NULL;
    DIR *handle = NULL;
    struct dirent *entry = NULL;
    uid_t self = geteuid();

    if (magnusd_socket_path[0] == '\0') return;
    slash = strrchr(magnusd_socket_path, '/');
    if (slash == NULL) {
        magnus_strcopy_trunc(directory, sizeof(directory), ".");
    } else {
        size_t length = (size_t) (slash - magnusd_socket_path);
        if (length == 0) length = 1; /* "/magnusd.sock" lives in "/" */
        if (length >= sizeof(directory)) return;
        magnus_strcopy_bounded(directory, sizeof(directory),
                               magnusd_socket_path, length);
    }
    /* Both prefixes are basenames: magnusd_upgrade_socket_path is
     * "<socket>.upgrade", so both endpoint families live in the one
     * directory derived above. */
    {
        int prefix0 = snprintf(prefix[0], sizeof(prefix[0]), "%s.gate.",
                               magnusd_path_basename(magnusd_socket_path));
        int prefix1 = snprintf(prefix[1], sizeof(prefix[1]), "%s.",
                               magnusd_path_basename(
                                   magnusd_upgrade_socket_path));
        if (prefix0 < 0 || prefix0 >= (int) sizeof(prefix[0])
            || prefix1 < 0 || prefix1 >= (int) sizeof(prefix[1]))
            return;
    }

    handle = opendir(directory);
    if (handle == NULL) return;
    while ((entry = readdir(handle)) != NULL) {
        for (size_t i = 0; i < 2; i++) {
            size_t length = strlen(prefix[i]);
            size_t name_length = strlen(entry->d_name);
            char path[MAGNUS_CONFIG_PATH_MAX + 256] = {0};
            struct stat info = {0};
            pid_t pid = -1;
            /* entry->d_name + length is only formed once length is
             * proved <= name_length (buffer class). */
            if (length > name_length) continue;
            if (strncmp(entry->d_name, prefix[i], length) != 0) continue;
            if (!magnusd_parse_pid_suffix(entry->d_name + length, &pid)) break;
            {
                int path_length = snprintf(path, sizeof(path), "%s/%s",
                                           directory, entry->d_name);
                if (path_length < 0
                    || path_length >= (int) sizeof(path))
                    break;
            }
            if (lstat(path, &info) != 0 || !S_ISSOCK(info.st_mode)
                || info.st_uid != self)
                break;
            if (kill(pid, 0) == 0 || errno != ESRCH) break;
            if (unlink(path) == 0)
                magnus_diag("magnusd: swept stale endpoint %s "
                            "(pid %d is gone)\n", path, (int) pid);
            break;
        }
    }
    if (closedir(handle) != 0)
        magnus_diag("magnusd: closedir %s: %s\n", directory, strerror(errno));
    handle = NULL;
}

static bool
magnusd_child_alive(void)
{
    int status = 0;
    pid_t result = -1;
    if (magnusd_child_pid <= 0) return false;
    do result = waitpid(magnusd_child_pid, &status, WNOHANG);
    while (result < 0 && errno == EINTR);
    /* result == pid: reaped it just now, it exited. result < 0 (ECHILD in
     * particular): nothing to wait for -- most likely already reaped out
     * from under us, e.g. if SIGCHLD's disposition was inherited as
     * SIG_IGN, which makes the kernel auto-reap on exit and turns every
     * later waitpid() into ECHILD instead of ever reporting the exit
     * status. Either way the child is gone; only a genuine "still
     * running" (result == 0) counts as alive. */
    if (result == magnusd_child_pid || result < 0) {
        if (result == magnusd_child_pid) {
            magnusd_child_exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        }
        remove_endpoint(magnusd_child_pid);
        remove_gate_endpoint(magnusd_child_pid);
        if (state == DRAINING) state = DRAINED;
        magnusd_child_pid = -1;
        return false;
    }
    return true;
}

/* cycle0831 L-6: supervision used to stop dead for the whole of
 * magnusd_wait_healthy() (up to MAGNUSD_STARTUP_HEALTH_TIMEOUT_MS) and
 * the whole of magnusd_check_old_worker_health() (3 attempts x 3s plus
 * 2 x 200ms of backoff, ~9.4s) -- precisely the windows in which a
 * worker is being replaced or has just crashed, i.e. when a cell dying
 * alongside it is most likely and least affordable: the log cell being
 * down means dropped (counted) access-log bytes, the DNS cell being
 * down freezes resolution, the health cell being down freezes active
 * health. Both functions now run one supervision tick per sleep, which
 * is what magnusd_supervise_cells_once() is for.
 *
 * Re-entrancy (why this is safe to call from inside those two):
 *  - magnusd_supervise_cell() only ever waitpid()s *its own* cell pid
 *    with WNOHANG; it never calls waitpid(-1), so it cannot consume
 *    the magnus worker's exit status out from under
 *    magnusd_child_alive(), which both callers depend on.
 *  - It touches no state either caller reads: not magnusd_child_pid,
 *    not `state`, not `active`, not the rollback/config snapshots --
 *    only magnusd_{log,dns,health}_cell, which nothing in the
 *    replacement path looks at.
 *  - The fork() it may perform happens with no caller-owned transient
 *    fd open: magnusd_check_health() closes its probe socket before
 *    returning (on every path, including after the probe on it), and
 *    replace_worker() has already run close(fd) at its `fail:` label
 *    before magnusd_check_old_worker_health() is reached. Every
 *    long-lived magnusd fd (control listener, upgrade listener, cell
 *    heartbeat socketpairs) is O_CLOEXEC and the spawned cell exec()s
 *    immediately, so nothing leaks into it either way.
 *  - It is never called from a signal handler (magnusd's handler only
 *    sets a sig_atomic_t flag), so there is no async re-entry at all.
 *  - Respawns stay rate-limited to one per second per cell by the
 *    existing last_spawn_ms backoff, so adding call sites cannot turn
 *    a crash-looping cell into a fork storm however often these loops
 *    iterate.
 *  - It is a no-op before socket paths are assigned (the guard at the
 *    top of magnusd_supervise_cell()), so a caller reached before
 *    main() has derived them cannot spawn a cell on an empty path. */
static void magnusd_supervise_cells_once(void);

/* Polls magnusd_check_health() every MAGNUSD_HEALTH_POLL_INTERVAL_MS until
 * it succeeds or `total_timeout_ms` of *real* wall-clock time has elapsed.
 * This must actually sleep between attempts: a connect() to a port
 * nothing is listening on yet (the common case right after fork(), before
 * the child has finished starting) fails immediately rather than
 * blocking, so a loop that paced itself by counting iterations instead of
 * measuring real time would burn through its entire "timeout" in
 * microseconds and never give the child a real chance to come up --
 * exactly the bug this comment used to not exist for. */
static bool
magnusd_wait_healthy(int total_timeout_ms)
{
    struct timespec started = {0, 0};
    struct timespec now = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &started) != 0) {
        magnus_diag("magnusd: clock_gettime: %s\n", strerror(errno));
        return false;
    }
    for (;;) {
        /* A shutdown signal must abort any health wait immediately (startup,
         * crash-restart, or rollback recovery) rather than stalling for 5s
         * while already asked to exit. */
        if (!magnusd_running) return false;
        if (!magnusd_child_alive()) return false;
        if (magnusd_check_health(&active, magnusd_port, MAGNUSD_HEALTH_POLL_INTERVAL_MS)) {
            if (!magnusd_child_alive()) return false;
            return true;
        }
        if (!magnusd_running) return false;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            magnus_diag("magnusd: clock_gettime: %s\n", strerror(errno));
            return false;
        }
        if ((now.tv_sec - started.tv_sec) * 1000
            + (now.tv_nsec - started.tv_nsec) / 1000000 >= total_timeout_ms)
            return false;
        magnusd_supervise_cells_once(); /* cycle0831 L-6 */
        if (!magnusd_running) return false;
        if (magnusd_sleep_us((long) MAGNUSD_HEALTH_POLL_INTERVAL_MS * 1000) != 0 && errno != EINTR)
            magnus_diag("magnusd: nanosleep: %s\n", strerror(errno));
    }
}

/* The log cell itself (magnusd --log-cell <path>): binds the Unix
 * SOCK_SEQPACKET socket magnus connects to, accepts up to a handful
 * of concurrent magnus generations (zero-downtime upgrade overlaps
 * two), and writes every received batch to stderr verbatim. Fixed
 * buffers only, no allocation in the loop: this process is the
 * 12/14/16 MiB budget's whole point. A stalled stderr parks the relay
 * here -- that is the isolation working as intended; magnus drops and
 * counts instead of stalling. Parks, but never *blocks*: since
 * cycle1631 RT-112 no syscall on this path can sleep, so the loop
 * keeps beating however long the sink takes. */
#define MAGNUSD_LOG_CELL_MAX_CLIENTS 8
#define MAGNUSD_LOG_CELL_BUFFER 8192

/* The relay's wait geometry (cycle1631 RT-112).
 *
 * Up to 2.58.0 the relay below waited for POLLOUT in 1s slices, beating
 * in each one, and then handed the WHOLE remaining batch to a blocking
 * write(). POLLOUT is not a promise that all of it fits: on a pipe
 * Linux asserts it with as little as PIPE_BUF (4096) free, and a
 * blocking write() of more than that copies what fits and then sleeps
 * *inside the syscall* until the consumer makes room -- for that whole
 * wait the loop is not running, so nothing beats.
 *
 * Measured on the 2.58.0 tree, `magnusd --log-cell <path> <beatfd>`
 * with a 65536-byte pipe as stderr pre-filled to exactly 4096 bytes of
 * room (POLLOUT asserted; verified through /proc/<pid>/fd/2) and one
 * 8192-byte batch relayed into it:
 *
 *   batch fits in the room  (16384 free)   8 beats in 8s, worst gap 1.001s
 *   batch exceeds the room   (4096 free)   0 beats in 35s, worst gap 35.047s
 *
 * The second row is bounded by the consumer, not by this loop, and
 * magnusd kills a log cell after 15s of silence -- so the stalled sink
 * this relay was built to survive became the thing that got it
 * SIGKILLed, discarding every record it had accepted. (RT-111 left this
 * as its residual risk 1; RT-111 itself had fixed only the cell's own
 * DIAGNOSTIC line, which is the other writer on the same fd.)
 *
 * The fix keeps the record-preservation contract exactly as it was --
 * the worker drops and counts, the cell waits and preserves -- and
 * makes the heartbeat gap finite by never entering a write that can
 * sleep: magnus_stderr_try_write() takes only what the kernel will take
 * right now, by a mechanism chosen per fd kind (src/magnus_diag.h), and
 * the remainder is waited for by the same beating poll() slice the loop
 * already ran. A batch therefore leaves in as many pieces as the sink's
 * room dictates, which is why the sink_cut bookkeeping further down is
 * unchanged and load-bearing: those pieces are a WRITE split, never a
 * RECORD split, and nothing else may be written between them.
 *
 * SLICE_MS   how long one POLLOUT wait may last, and therefore the
 *            bound on the heartbeat gap: one beat per slice, 15 slices
 *            to the watchdog's limit.
 * IDLE_MS    backoff for the one case poll() cannot be trusted on --
 *            it reported room and the kernel still took nothing (a
 *            socket whose POLLOUT tracks send-buffer accounting rather
 *            than free bytes, a tty whose room vanished in between, or
 *            this cell's own parked diagnostic tail owing the sink
 *            first). Without it that is a spin, not a wait.
 * REFUSE_MS  a sink that keeps reporting room while accepting no byte
 *            at all for longer than the watchdog's own window is
 *            broken, not slow: give the batch up (visibly truncated,
 *            see sink_cut) rather than hold the relay on it forever.
 */
#define MAGNUSD_LOG_CELL_SINK_SLICE_MS  1000
#define MAGNUSD_LOG_CELL_SINK_IDLE_MS     20
#define MAGNUSD_LOG_CELL_SINK_REFUSE_MS 15000

/* ---- abandoned-batch accounting (cycle1831 RT-113) -----------------
 *
 * The four `break`s in the relay loop below are the only places this
 * cell ever gives a record up: fd 2 adjudicated DEAD, poll() failing
 * for something other than EINTR, POLLERR/POLLHUP/POLLNVAL (the
 * consumer is gone rather than behind), and REFUSE_MS of a sink that
 * keeps reporting room while accepting no byte. RT-112 made each of
 * them finite and made sure the damage stays a visibly truncated
 * record instead of a forged one -- but left them SILENT: the only
 * trace of a lost record was the truncation itself, and a batch
 * abandoned at offset 0 (the REFUSE case, and the usual DEAD/POLLERR
 * case) leaves no trace at all. The cell has no /metrics of its own
 * and magnus cannot see this: the worker's own
 * magnus_access_log_dropped_bytes_total counts what the WORKER dropped
 * on its way to the cell, never what the cell dropped on its way to
 * the sink. That was RT-112's residual risk 4.
 *
 * So the give-up sites accumulate here, and the aggregate is published
 * exactly the way magnus_diag's own drop catch-up is (diag_report_drops(),
 * src/magnus_diag.c): one line, as soon as the sink takes bytes again,
 * written through the never-waiting magnus_stderr_try_write() so a sink
 * that is still stalled simply leaves the report for later. Three
 * properties this must not break, all of them the reason the report is
 * emitted from the TOP of the relay loop rather than from the give-up
 * site itself:
 *
 *   - It must not splice a record. The report is a line of this
 *     process's own, i.e. exactly the second writer on fd 2 that
 *     RT-112's at_boundary gate and magnus_diag_parked() exist for. It
 *     therefore goes out only at a record boundary: no batch
 *     part-written (sink_cut false) and no diagnostic tail parked.
 *   - It must not stall the heartbeat. try_write() never waits, and the
 *     report is attempted once per loop turn, after magnusd_beat() --
 *     so a cell that is congested for an hour beats for the hour and
 *     reports when the congestion clears, not before.
 *   - It must not lose the count when the report itself cannot be
 *     delivered whole. `reported` is the published watermark and only
 *     advances on a complete write, so an incomplete report is retried
 *     in full later. A partial write (reachable only on a SOCK_STREAM
 *     stderr -- see magnus_diag_parked()'s own note on why no fd kind
 *     measured in cycle1631 does this) leaves a fragment, which is
 *     handed back to the caller as the same sink_cut debt a truncated
 *     record leaves: closed by one LF before anything else is written.
 */
static unsigned long long magnusd_log_cell_abandoned = 0;
static unsigned long long magnusd_log_cell_abandoned_bytes = 0;
static unsigned long long magnusd_log_cell_abandoned_reported = 0;
static unsigned long long magnusd_log_cell_abandoned_reported_bytes = 0;

/* Records one abandoned batch. `lost` is the number of record bytes
 * that never reached the sink; a batch whose last byte did make it and
 * only owes the closing LF has lost no record byte and is deliberately
 * not counted as an abandoned batch at all. */
static void
magnusd_log_cell_note_abandon(size_t lost)
{
    if (lost == 0) return;
    magnusd_log_cell_abandoned++;
    magnusd_log_cell_abandoned_bytes += (unsigned long long) lost;
}

/* Publishes the aggregate if anything is owed and the sink takes the
 * whole line. Returns the number of bytes that reached fd 2 while NOT
 * completing the line, i.e. the fragment the caller now owes an LF for
 * (0 in every other case, including "nothing to report" and "the sink
 * took nothing"). Must be called only at a record boundary. */
static size_t
magnusd_log_cell_report_abandon(void)
{
    char line[192] = {0};
    size_t sent = 0;
    int n = 0;

    if (magnusd_log_cell_abandoned <= magnusd_log_cell_abandoned_reported)
        return 0;
    if (magnus_stderr_dead()) return 0;
    /* Both figures are the DELTA since the last published line, with
     * the process-cumulative totals alongside -- the shape
     * magnus_cell_accept_round()'s own throttled line already uses. A
     * delta count beside a cumulative byte figure reads as a rate next
     * to a total and is the one way this line could mislead the
     * operator it exists for. */
    n = snprintf(line, sizeof(line),
                 "magnusd: log cell: gave up on %llu batch(es) / %llu "
                 "byte(s) of access-log records a stalled sink would not "
                 "take (cumulative %llu / %llu)\n",
                 magnusd_log_cell_abandoned
                     - magnusd_log_cell_abandoned_reported,
                 magnusd_log_cell_abandoned_bytes
                     - magnusd_log_cell_abandoned_reported_bytes,
                 magnusd_log_cell_abandoned,
                 magnusd_log_cell_abandoned_bytes);
    if (n <= 0 || (size_t) n >= sizeof(line)) return 0;
    sent = magnus_stderr_try_write(line, (size_t) n);
    if (sent == (size_t) n) {
        magnusd_log_cell_abandoned_reported = magnusd_log_cell_abandoned;
        magnusd_log_cell_abandoned_reported_bytes =
            magnusd_log_cell_abandoned_bytes;
        return 0;
    }
    return sent;
}

/* The relay below is the second caller of magnus_stderr_try_write()
 * with an 8 KiB buffer (src/magnus.c's access-log flush is the first,
 * and static-asserts the same thing). On a pipe that call's poll+cap
 * path is bounded to MAGNUS_STDERR_WRITE_CHUNKS writes of
 * MAGNUS_STDERR_WRITE_MAX bytes, so a batch bigger than their product
 * would need more than one call per drained sink -- correct, but it
 * would quietly cost an extra poll slice per batch on a sink with room
 * to spare. Make growing the batch a build error instead. */
_Static_assert(MAGNUS_CELL_PROTO_LOG_BATCH_MAX
                   <= MAGNUS_STDERR_WRITE_CHUNKS * MAGNUS_STDERR_WRITE_MAX,
               "a log-cell batch must still drain in one relay write: raise "
               "MAGNUS_STDERR_WRITE_CHUNKS in src/magnus_diag.h if "
               "MAGNUS_CELL_PROTO_LOG_BATCH_MAX grows past it");

static void magnusd_ensure_standard_fds(void);

static int magnusd_beat_fd = -1;

static long long
magnusd_watch_ms(void)
{
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void
magnusd_beat(void)
{
    static long long next = 0;
    if (magnusd_beat_fd < 0) return;
    long long now = magnusd_watch_ms();
    if (now < 0) { /* clock broken: beat anyway, never look wedged */
        if (send(magnusd_beat_fd, ".", 1, MSG_DONTWAIT | MSG_NOSIGNAL) != 1
            && errno != EAGAIN && errno != EWOULDBLOCK)
            magnus_diag("magnusd: heartbeat send: %s\n", strerror(errno));
        return;
    }
    if (now >= next
        && send(magnusd_beat_fd, ".", 1, MSG_DONTWAIT | MSG_NOSIGNAL) == 1)
        next = now + 1000;
}

static int
magnusd_log_cell_main(const char *path)
{
    if (path == NULL || path[0] == '\0') return 2;
    int listener = -1;
    int clients[MAGNUSD_LOG_CELL_MAX_CLIENTS] = {0};
    /* +1 byte past MAGNUS_CELL_PROTO_LOG_BATCH_MAX so an oversized
     * SOCK_SEQPACKET datagram reads as MAX+1 and is rejected fail-closed
     * by magnus_cell_proto_check_log_batch() instead of being silently
     * truncated at 8192 bytes (which would hide forbidden trailing bytes
     * and relay an unterminated line fragment). */
    char buffer[MAGNUS_CELL_PROTO_LOG_BATCH_MAX + 1] = {0};
    /* True while the sink carries a record this cell cut in half; see
     * the relay loop below for what that costs and why it is closed with
     * a single LF. Function scope since cycle1631 RT-112 (it was a
     * static local inside the relay): the debt has to be payable at the
     * TOP of the loop, before any other writer in this process reaches
     * fd 2 -- and this cell's own diagnostics are such a writer. */
    bool sink_cut = false;

    magnusd_ensure_standard_fds();
    if (magnusd_install_signal(SIGPIPE, SIG_IGN) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGPIPE, strerror(errno));
    for (int i = 0; i < MAGNUSD_LOG_CELL_MAX_CLIENTS; i++) clients[i] = -1;
    listener = magnus_cell_listen(path);
    if (listener < 0) return errno == ENAMETOOLONG ? 2 : 1;
    /* cycle1431 RT-111: inside the loop a blocked diagnostic is a
     * blocked cell, so this cell's own stderr output switches to the
     * no-stall contract -- written whole, or dropped whole and counted
     * (src/magnus_diag.h). Measured on 2.57.0 with a full pty as
     * stderr: this cell blocked inside its own "dropped N malformed
     * batch(es)" line, stopped beating, and magnusd's 15s watchdog
     * SIGKILLed it -- discarding the very relay state the sink loop
     * below goes out of its way to preserve across a stalled sink.
     * The relay of access RECORDS is deliberately not given the
     * drop-whole contract: it still waits for POLLOUT in 1s slices
     * while beating, which is this cell's designed isolation, and
     * dropping a record there would defeat the point of having a cell
     * own the sink at all. cycle1631 RT-112 closed the gap RT-111 left
     * open on that path -- the blocking write() it ran *after* each
     * POLLOUT, which beat for the wait and then slept through the
     * copy -- without touching that contract; see the SLICE/IDLE/
     * REFUSE block above magnusd_log_cell_main(). */
    magnus_diag("magnusd: log cell listening on %s\n", path);
    magnus_diag_set_bounded(true);
    for (;;) {
        /* Rejected-batch accounting (cycle0231): reported at most once
         * per second so a flood of malformed batches cannot turn this
         * cell's own stderr into the amplifier. */
        static unsigned long long rejected = 0;
        static long long rejected_report_ms = 0;
        struct pollfd poll_fds[MAGNUSD_LOG_CELL_MAX_CLIENTS + 1] = {0};
        int ready = 0;
        poll_fds[0] = (struct pollfd) { .fd = listener, .events = POLLIN };
        for (int i = 0; i < MAGNUSD_LOG_CELL_MAX_CLIENTS; i++)
            poll_fds[i + 1] = (struct pollfd) {
                .fd = clients[i], .events = POLLIN };
        magnusd_beat();
        /* cycle1631 RT-112: close a record the sink cut in half before
         * ANYTHING else of this process reaches fd 2 -- including the
         * two writers right below, this cell's parked diagnostic tail
         * and its own "dropped N malformed batch(es)" line, either of
         * which would otherwise be published INSIDE that half-written
         * record. Never waits, and nothing is lost by that: a sink with
         * no room for this one byte has no room for a diagnostic either,
         * so the diagnostic is dropped whole and counted (RT-111's
         * contract) rather than written into the fragment. */
        if (sink_cut && magnus_stderr_try_write("\n", 1) == 1)
            sink_cut = false;
        /* cycle1431 RT-111: finish any diagnostic line a stalled stderr
         * cut in half, so the park slot is free again and the next
         * diagnostic is not dropped behind it. Never waits. */
        magnus_diag_pump();
        /* cycle1831 RT-113: ...and now that fd 2 is at a record boundary
         * (no batch part-written, no diagnostic tail parked), say what
         * the four give-up sites below have abandoned since the last
         * time this line went out. Gated on both debts for the reason
         * the LF above exists at all: a report published inside a
         * half-written record, or ahead of a parked diagnostic tail,
         * would itself be the splice RT-112 removed. Never waits -- a
         * sink that is still stalled leaves the aggregate owed, and the
         * published watermark only advances on a complete write, so
         * nothing is lost by deferring it (see the accounting block
         * above magnusd_log_cell_main()). */
        if (!sink_cut && !magnus_diag_parked()) {
            size_t fragment = magnusd_log_cell_report_abandon();
            if (fragment > 0) sink_cut = true;
        }
        ready = poll(poll_fds, MAGNUSD_LOG_CELL_MAX_CLIENTS + 1, 1000);
        if (ready < 0) {
            if (errno == EINTR) continue;
            for (int i = 0; i < MAGNUSD_LOG_CELL_MAX_CLIENTS; i++) {
                if (clients[i] >= 0 && close(clients[i]) != 0) {
                    /* already exiting; keep releasing the rest */
                }
                clients[i] = -1;
            }
            if (listener >= 0 && close(listener) != 0) {
                /* already exiting */
            }
            listener = -1;
            if (magnusd_beat_fd >= 0 && close(magnusd_beat_fd) != 0) {
                /* already exiting */
            }
            magnusd_beat_fd = -1;
            return 1;
        }
        if ((poll_fds[0].revents & POLLIN) != 0)
            /* cycle0831 L-7: drain the whole round, past any peer that
             * fails SO_PEERCRED or arrives with the table full, instead
             * of stopping at the first one. */
            if (magnus_cell_accept_round("log-cell", listener, clients,
                                            MAGNUSD_LOG_CELL_MAX_CLIENTS,
                                            false) < 0)
                magnus_diag("magnusd: cell accept round failed: %s\n", strerror(errno));
        for (int i = 0; i < MAGNUSD_LOG_CELL_MAX_CLIENTS; i++) {
            ssize_t received = 0;
            if (clients[i] < 0 || poll_fds[i + 1].revents == 0) continue;
            magnusd_beat();
            received = recv(clients[i], buffer, sizeof(buffer), 0);
            if (received <= 0 || (size_t) received > sizeof(buffer)) {
                if (clients[i] >= 0 && close(clients[i]) != 0) {
                    /* peer already gone */
                }
                clients[i] = -1;
                continue;
            }
            /* The fifth cell wire surface (cycle0231): this cell used
             * to write whatever arrived straight to stderr, so any
             * peer with filesystem access to the socket could inject
             * NUL bytes and terminal escape sequences into whatever
             * reads this process's output. magnus's own access-log
             * formatter cannot produce a batch this rejects (the HTTP
             * parser refuses C0/DEL in a target long before it is
             * logged), so a rejection means a peer that is not
             * magnus. Drop the whole packet, as the log cell has no
             * way to answer one. */
            if (!magnus_cell_proto_check_log_batch(buffer,
                                                   (size_t) received)) {
                long long now_ms = magnusd_watch_ms();
                rejected++;
                if (now_ms < 0 || now_ms >= rejected_report_ms) {
                    magnus_diag("magnusd: log cell: dropped %llu "
                                "malformed batch(es)\n", rejected);
                    rejected_report_ms = now_ms < 0 ? 0 : now_ms + 1000;
                }
                continue;
            }
            {
                size_t offset = 0;
                /* True while the sink carries a record this cell cut in
                 * half. cycle1031 RT-109: a write() error after a partial
                 * write used to just `break`, dropping the remainder of
                 * the batch at whatever byte offset the sink stopped at --
                 * and the next batch then went out glued onto that
                 * fragment, forging one record out of two exactly the way
                 * an unterminated peer batch does (see the final-LF block
                 * in magnus_cell_proto.h). Short writes are routine here:
                 * a batch is up to 8192 bytes and POSIX promises pipe
                 * atomicity only to PIPE_BUF (4096), and the error that
                 * follows one need not be permanent -- a log file that
                 * hit ENOSPC and is then freed by rotation is the ordinary
                 * case. So the cut is remembered and closed with a single
                 * LF before anything else is relayed: the damage stays a
                 * visibly truncated record instead of becoming a
                 * plausible-looking forged one.
                 *
                 * cycle1631 RT-112 made short writes the RULE rather than
                 * an accident -- see the SLICE/IDLE/REFUSE block above --
                 * so this is now the path a partially-draining sink takes
                 * every time, not an error path. Nothing about it
                 * changes: a piece boundary is still not a record
                 * boundary, so still nothing may be written between the
                 * pieces of one batch, and a batch abandoned part-written
                 * is still closed by exactly one LF. */
                bool need_terminator = sink_cut;
                long long refusing_since_ms = -1;
                while (need_terminator || offset < (size_t) received) {
                    /* A stalled stderr sink is this cell's designed
                     * isolation state, not a wedge: wait for POLLOUT
                     * in 1s slices and keep beating, so the watchdog
                     * only fires on a loop that truly stopped. The
                     * buffered batch survives until the sink drains
                     * instead of being discarded by a kill cycle. */
                    struct pollfd sink = { .fd = STDERR_FILENO,
                                           .events = POLLOUT };
                    size_t taken = 0;
                    int ready = 0;
                    /* True only while the sink holds no part of this
                     * batch and owes no terminator, i.e. while fd 2 is
                     * at a record boundary. Mid-record NOTHING else may
                     * be written -- not another client's batch, and not
                     * a diagnostic of this cell's own, which is why the
                     * pump below is gated on it. */
                    bool at_boundary = !need_terminator && offset == 0;
                    magnusd_beat();
                    /* Finish any diagnostic line of this cell's OWN that
                     * a stalled sink cut in half, before relaying a
                     * record -- a record written ahead of that parked
                     * tail would be spliced onto it, which is the
                     * forged-record defect above reached from the other
                     * writer on this fd. Never waits. */
                    if (at_boundary) magnus_diag_pump();
                    /* fd 2 cannot take a byte now or ever: it is closed,
                     * or it was opened read-only (RT-110 residual risk 5,
                     * closed in magnus_stderr_mode()). Waiting for that
                     * is waiting forever and would also spin on POLLNVAL,
                     * so give the batch up here instead. */
                    if (magnus_stderr_dead()) {
                        if (need_terminator || offset > 0) sink_cut = true;
                        magnusd_log_cell_note_abandon((size_t) received
                                                      - offset);
                        break;
                    }
                    ready = poll(&sink, 1, MAGNUSD_LOG_CELL_SINK_SLICE_MS);
                    if (ready == 0) continue;   /* still no room; beat on */
                    if (ready < 0) {
                        if (errno == EINTR) continue;
                        if (need_terminator || offset > 0) sink_cut = true;
                        magnusd_log_cell_note_abandon((size_t) received
                                                      - offset);
                        break;
                    }
                    if ((sink.revents & (POLLERR | POLLHUP | POLLNVAL))
                        != 0) {
                        /* The consumer is gone, not behind: every write
                         * from here on is EPIPE/EIO/EBADF. This is the
                         * verdict the pre-RT-112 code reached through the
                         * blocking write()'s own errno, which a
                         * never-waiting write cannot report. */
                        if (need_terminator || offset > 0) sink_cut = true;
                        magnusd_log_cell_note_abandon((size_t) received
                                                      - offset);
                        break;
                    }
                    if (at_boundary && magnus_diag_parked()) {
                        /* Insurance, not a hot path: a park needs a sink
                         * that takes part of a <= MAGNUS_DIAG_MAX buffer,
                         * which no fd kind measured in cycle1631 does.
                         * See magnus_diag_parked()'s own comment. Only
                         * ever consulted at a boundary -- mid-record the
                         * park cannot change, because the only code that
                         * fills it runs at the top of the outer loop. */
                        /* The parked tail goes out first: write
                         * nothing this round and fall through to the
                         * backoff below. */
                    } else if (need_terminator) {
                        taken = magnus_stderr_try_write("\n", 1);
                        if (taken == 1) {
                            need_terminator = false;
                            sink_cut = false;
                            refusing_since_ms = -1;
                            continue;
                        }
                    } else if (offset < (size_t) received) {
                        taken = magnus_stderr_try_write(
                            buffer + offset, (size_t) received - offset);
                        if (taken > (size_t) received - offset)
                            taken = (size_t) received - offset;
                        if (taken > 0) {
                            offset += taken;
                            refusing_since_ms = -1;
                            continue;
                        }
                    }
                    /* poll() admitted the sink and the kernel still took
                     * nothing. Back off rather than spin (IDLE_MS), and
                     * stop owing the batch if that persists past the
                     * watchdog's own window (REFUSE_MS) -- a sink that
                     * reports room forever while accepting no byte is
                     * broken, and holding the relay on it would stall
                     * every other client of this cell. The heartbeat
                     * above keeps running throughout either way. */
                    {
                        long long now_ms = magnusd_watch_ms();
                        if (now_ms >= 0) {
                            if (refusing_since_ms < 0) {
                                refusing_since_ms = now_ms;
                            } else if (now_ms - refusing_since_ms
                                       >= MAGNUSD_LOG_CELL_SINK_REFUSE_MS) {
                                /* Nothing of this batch reached the sink
                                 * -> no fragment to close, so the next
                                 * batch is still a clean record
                                 * boundary. */
                                if (need_terminator || offset > 0)
                                    sink_cut = true;
                                magnusd_log_cell_note_abandon(
                                    (size_t) received - offset);
                                break;
                            }
                        }
                    }
                    poll(NULL, 0, MAGNUSD_LOG_CELL_SINK_IDLE_MS);
                }
            }
        }
    }
}

/* The DNS cell itself (magnusd --dns-cell <path>): binds the Unix
 * SOCK_SEQPACKET socket magnus connects to and answers resolution
 * requests one at a time with the system's blocking getaddrinfo() --
 * deliberately the same resolver (search domains, /etc/hosts, NSS) the
 * old in-process thread used, now isolated so a hung lookup stalls
 * only this cell while magnus keeps the last known address and times
 * its pending request out. Wire format is one text packet each way:
 * request "<seq> <token> <hostname>", reply "<seq> <token> <ok>
 * <address|->", parsed by magnus_cell_proto.h (both directions; see
 * there for the exact field rules). The seq lets magnus discard a
 * late reply to a request it already timed out and retried. Fixed
 * buffers, no allocation in the loop, same 12/14/16 MiB budget as the
 * log cell. */
#define MAGNUSD_DNS_CELL_MAX_CLIENTS 8

static int
magnusd_dns_cell_main(const char *path)
{
    if (path == NULL || path[0] == '\0') return 2;
    int listener = -1;
    int clients[MAGNUSD_DNS_CELL_MAX_CLIENTS] = {0};
    /* +1 byte past MAGNUS_CELL_PROTO_PACKET_MAX so valid packets up to
     * exact MAX arrive untruncated and oversized packets read as MAX+1
     * for fail-closed rejection by magnus_cell_proto_parse_dns_request(). */
    char buffer[MAGNUS_CELL_PROTO_PACKET_MAX + 1] = {0};

    magnusd_ensure_standard_fds();
    if (magnusd_install_signal(SIGPIPE, SIG_IGN) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGPIPE, strerror(errno));
    for (int i = 0; i < MAGNUSD_DNS_CELL_MAX_CLIENTS; i++) clients[i] = -1;
    listener = magnus_cell_listen(path);
    if (listener < 0) return errno == ENAMETOOLONG ? 2 : 1;
    /* cycle1431 RT-111: as in the log cell above. */
    magnus_diag("magnusd: dns cell listening on %s\n", path);
    magnus_diag_set_bounded(true);
    for (;;) {
        struct pollfd poll_fds[MAGNUSD_DNS_CELL_MAX_CLIENTS + 1] = {0};
        int ready = 0;
        poll_fds[0] = (struct pollfd) { .fd = listener, .events = POLLIN };
        for (int i = 0; i < MAGNUSD_DNS_CELL_MAX_CLIENTS; i++)
            poll_fds[i + 1] = (struct pollfd) {
                .fd = clients[i], .events = POLLIN };
        magnusd_beat();
        magnus_diag_pump();     /* cycle1431 RT-111, as in the log cell */
        ready = poll(poll_fds, MAGNUSD_DNS_CELL_MAX_CLIENTS + 1, 1000);
        if (ready < 0) {
            if (errno == EINTR) continue;
            for (int i = 0; i < MAGNUSD_DNS_CELL_MAX_CLIENTS; i++) {
                if (clients[i] >= 0 && close(clients[i]) != 0) {
                    /* already exiting; keep releasing the rest */
                }
                clients[i] = -1;
            }
            if (listener >= 0 && close(listener) != 0) {
                /* already exiting */
            }
            listener = -1;
            if (magnusd_beat_fd >= 0 && close(magnusd_beat_fd) != 0) {
                /* already exiting */
            }
            magnusd_beat_fd = -1;
            return 1;
        }
        if ((poll_fds[0].revents & POLLIN) != 0)
            /* cycle0831 L-7: see the log cell's own call above. */
            if (magnus_cell_accept_round("dns-cell", listener, clients,
                                            MAGNUSD_DNS_CELL_MAX_CLIENTS,
                                            true) < 0)
                magnus_diag("magnusd: cell accept round failed: %s\n", strerror(errno));
        for (int i = 0; i < MAGNUSD_DNS_CELL_MAX_CLIENTS; i++) {
            ssize_t received = 0;
            magnus_cell_proto_dns_request_t request = {0};
            char reply[128] = {0};
            char resolved[16] = "-";
            int ok = 0;
            int reply_length = 0;
            if (clients[i] < 0 || poll_fds[i + 1].revents == 0) continue;
            magnusd_beat();
            received = recv(clients[i], buffer, sizeof(buffer), 0);
            if (received <= 0) {
                if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                    continue;
                if (clients[i] >= 0 && close(clients[i]) != 0) {
                    /* peer already gone */
                }
                clients[i] = -1;
                continue;
            }
            /* Packet parsing (field split, strict unsigned seq/token,
             * hostname charset) lives in magnus_cell_proto.c so it can
             * be fuzzed and unit tested without a socket or a resolver;
             * only the side effect below stays here. A rejected packet
             * is dropped without a reply -- there is no trustworthy seq
             * to answer with -- and magnus's own pending timeout retries
             * it, keeping the last known address meanwhile. Only ever
             * hand getaddrinfo() a plain hostname: the sole legitimate
             * sender is magnus itself, but a socket file is reachable
             * by anything with filesystem access to it. */
            if (!magnus_cell_proto_parse_dns_request(buffer,
                                                     (size_t) received,
                                                     &request))
                continue;
            {
                struct addrinfo hints = {0};
                struct addrinfo *result = NULL;
                memset(&hints, 0, sizeof(hints));
                hints.ai_family = AF_INET;
                hints.ai_socktype = SOCK_STREAM;
                if (getaddrinfo(request.hostname, NULL, &hints, &result) == 0
                    && result != NULL && result->ai_addr != NULL
                    && result->ai_addrlen
                           >= (socklen_t) sizeof(struct sockaddr_in)) {
                    const struct sockaddr_in *sin =
                        (const struct sockaddr_in *)
                        (const void *) result->ai_addr;
                    if (inet_ntop(AF_INET, &sin->sin_addr, resolved,
                                  sizeof(resolved)) != NULL)
                        ok = 1;
                    freeaddrinfo(result);
                } else if (result != NULL) {
                    freeaddrinfo(result);
                }
            }
            reply_length = snprintf(reply, sizeof(reply), "%llu %zu %d %s",
                                    request.seq, request.token, ok,
                                    ok ? resolved : "-");
            /* MSG_DONTWAIT, not just the accepted socket's O_NONBLOCK
             * (cycle1831 RT-113): this reply is the DNS cell's only
             * write to a peer, and the peer is magnus -- whose receive
             * buffer a pending reply burst can fill. The no-stall
             * property is made LOCAL to the call rather than left
             * depending on a flag set by magnus_cell_accept_round()'s
             * `nonblocking` argument three call frames away, which is
             * the same per-call-flag doctrine src/magnus_diag.h applies
             * to stderr. A dropped reply costs nothing: magnus times
             * its pending request out and retries, keeping the last
             * known address meanwhile. */
            if (reply_length > 0
                && (size_t) reply_length < sizeof(reply)
                && send(clients[i], reply, (size_t) reply_length,
                        MSG_DONTWAIT | MSG_NOSIGNAL) < 0
                && errno != EAGAIN && errno != EWOULDBLOCK)
                magnus_diag("magnusd: dns cell reply send: %s\n",
                            strerror(errno));
        }
    }
}


/* The health cell itself (magnusd --health-cell <path>): executes
 * active-health probes on magnus's behalf so probe sockets, timers and
 * a misbehaving backend's slow-drip responses live outside the data
 * plane. magnus keeps scheduling and all endpoint state; one text
 * packet each way over SOCK_SEQPACKET:
 *   request "<seq> <cluster> <index> <mode> <address> <port>
 *            <timeout_ms> <expected_status> <path>"
 *     mode 0 = TCP-connect only (gRPC/stream clusters), 1 = HTTP/1.1
 *     GET <path>, success iff status == expected_status.
 *   reply   "<seq> <cluster> <index> <ok> <status>"
 * Both directions are parsed by magnus_cell_proto.h (see there for the
 * exact field rules). The seq lets magnus discard a late reply to a
 * probe it already gave up on. Probes run concurrently (non-blocking,
 * one poll loop) up to a fixed table; a full table drops the request
 * silently (the caller freezes state) rather than answering a false
 * ok=0. Fixed buffers, no allocation in the loop, same 12/14/16 MiB
 * budget as the other cells.
 * TLS-marked endpoints are never sent here (magnus probes those
 * in-core; this binary links no OpenSSL). */
#define MAGNUSD_HEALTH_CELL_MAX_CLIENTS 8
/* 128, not 64: one magnus generation probes at most 48 endpoints
 * (3 clusters x 16) and a zero-downtime upgrade overlaps two
 * generations that both keep ticking, so 96 in flight is routine,
 * not exceptional. The table is static fixed buffers (~1 KiB per
 * slot), so the margin costs nothing at runtime. */
#define MAGNUSD_HEALTH_CELL_MAX_PROBES 128

typedef struct {
    int fd;            /* probe socket, -1 = free slot */
    int client_fd;     /* magnus connection to reply on */
    unsigned long long seq;
    int cluster;
    size_t index;
    int mode;          /* 0 tcp, 1 http */
    int stage;         /* 0 connecting, 1 sending, 2 reading */
    unsigned expected_status;
    long long deadline_ms;
    char address[64];
    char request[640]; /* path 255 + address 63 + fixed ~90, with margin */
    size_t request_length;
    size_t request_sent;
    char response[512];
    size_t response_length;
} magnusd_health_probe_t;

static long long
magnusd_health_now_ms(void)
{
    struct timespec ts = {0, 0};
    static bool clock_warned = false;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        if (!clock_warned) {
            clock_warned = true;
            magnus_diag("magnusd: clock_gettime: %s\n", strerror(errno));
        }
        return 0;
    }
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void
magnusd_health_reply(magnusd_health_probe_t *probe, int ok, unsigned status)
{
    char reply[96] = {0};
    if (probe == NULL) return;
    int length = snprintf(reply, sizeof(reply), "%llu %d %zu %d %u",
                          probe->seq, probe->cluster, probe->index, ok,
                          status);
    if (length > 0 && (size_t) length < sizeof(reply)
        && probe->client_fd >= 0
        && send(probe->client_fd, reply, (size_t) length,
                MSG_DONTWAIT | MSG_NOSIGNAL) < 0
        && errno != EAGAIN && errno != EWOULDBLOCK)
        magnus_diag("magnusd: health cell reply send: %s\n", strerror(errno));
    /* A failed reply send (magnus gone, buffer full) is dropped: the
     * caller's own deadline expires and it freezes state instead of
     * applying a result it never saw. MSG_DONTWAIT for the same reason
     * the DNS cell's reply carries it (cycle1831 RT-113): up to 128
     * probes can finish into one magnus connection, so this is the one
     * write in this cell a full peer buffer could park, and the
     * never-wait property belongs on the call rather than on a flag the
     * accept path happened to set. */
}

static void
magnusd_health_finish(magnusd_health_probe_t *probe, int ok, unsigned status)
{
    if (probe == NULL) return;
    magnusd_health_reply(probe, ok, status);
    /* Guarded single close: a second finish on the same slot finds
     * fd == -1 and closes nothing (double-close class). */
    if (probe->fd >= 0 && close(probe->fd) != 0)
        magnus_diag("magnusd: health cell probe close: %s\n",
                    strerror(errno));
    probe->fd = -1;
    probe->client_fd = -1;
}

/* Same strict HTTP/1.x status-line rule as magnus.c's
 * magnus_health_parse_status(): exact "HTTP/1." ('0'|'1') ' ' followed by
 * 3 ASCII digits and SP/CR/LF. Returns 1 parsed, 0 need more, -1 malformed. */
static int
magnusd_health_parse_status(const char *response, size_t length,
                            unsigned *out_status)
{
    if (response == NULL || out_status == NULL) return -1;
    if (length >= 7 && strncmp(response, "HTTP/1.", 7) != 0) return -1;
    if (length >= 8 && response[7] != '0' && response[7] != '1') return -1;
    if (length >= 9 && response[8] != ' ') return -1;
    if (length < 13) return 0;
    if (response[9] < '0' || response[9] > '9'
        || response[10] < '0' || response[10] > '9'
        || response[11] < '0' || response[11] > '9')
        return -1;
    if (response[12] != ' ' && response[12] != '\r' && response[12] != '\n')
        return -1;
    *out_status = (unsigned) ((response[9] - '0') * 100
                              + (response[10] - '0') * 10
                              + (response[11] - '0'));
    return 1;
}

static void
magnusd_health_probe_advance(magnusd_health_probe_t *probe)
{
    if (probe == NULL) return;
    if (probe->fd < 0) return;
    if (probe->request_length > sizeof(probe->request)
        || probe->request_sent > probe->request_length
        || probe->response_length > sizeof(probe->response)) {
        magnusd_health_finish(probe, 0, 0);
        return;
    }
    if (probe->stage == 0) {
        int error = 0;
        socklen_t length = sizeof(error);
        if (getsockopt(probe->fd, SOL_SOCKET, SO_ERROR, &error, &length) < 0
            || error != 0) {
            magnusd_health_finish(probe, 0, 0);
            return;
        }
        if (probe->mode == 0) {
            magnusd_health_finish(probe, 1, 0);
            return;
        }
        probe->stage = 1;
    }
    if (probe->stage == 1) {
        while (probe->request_sent < probe->request_length) {
            ssize_t written = write(probe->fd,
                                    probe->request + probe->request_sent,
                                    probe->request_length
                                    - probe->request_sent);
            if (written < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                magnusd_health_finish(probe, 0, 0);
                return;
            }
            if (written == 0
                || (size_t) written
                       > probe->request_length - probe->request_sent) {
                magnusd_health_finish(probe, 0, 0);
                return;
            }
            probe->request_sent += (size_t) written;
        }
        probe->stage = 2;
    }
    if (probe->stage == 2) {
        for (;;) {
            ssize_t received = 0;
            unsigned status = 0;
            int parsed = 0;
            if (probe->response_length >= sizeof(probe->response)) {
                magnusd_health_finish(probe, 0, 0);
                return;
            }
            received = read(probe->fd,
                            probe->response + probe->response_length,
                            sizeof(probe->response)
                            - probe->response_length);
            if (received < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                magnusd_health_finish(probe, 0, 0);
                return;
            }
            if (received == 0) {
                magnusd_health_finish(probe, 0, 0);
                return;
            }
            if ((size_t) received
                > sizeof(probe->response) - probe->response_length) {
                magnusd_health_finish(probe, 0, 0);
                return;
            }
            probe->response_length += (size_t) received;
            parsed = magnusd_health_parse_status(probe->response,
                                                 probe->response_length,
                                                 &status);
            if (parsed > 0) {
                magnusd_health_finish(probe,
                                      status == probe->expected_status,
                                      status);
                return;
            }
            if (parsed < 0) {
                magnusd_health_finish(probe, 0, 0);
                return;
            }
        }
    }
}

static int
magnusd_health_cell_main(const char *path)
{
    if (path == NULL || path[0] == '\0') return 2;
    int listener = -1;
    int clients[MAGNUSD_HEALTH_CELL_MAX_CLIENTS] = {0};
    static magnusd_health_probe_t probes[MAGNUSD_HEALTH_CELL_MAX_PROBES] = {0};
    /* Per-slot generation, bumped on every allocation. A poll
     * snapshot records the generation it described; if the slot was
     * freed and recycled during client handling (same slot, and the
     * freed fd number reused by the new probe socket), the
     * generation mismatch is what stops the stale revents from
     * advancing a still-connecting probe -- fd equality alone
     * cannot, because the fd number is exactly what gets reused. */
    static unsigned long long probe_generation[MAGNUSD_HEALTH_CELL_MAX_PROBES] = {0};
    /* +1 byte past MAGNUS_CELL_PROTO_PACKET_MAX: exact-MAX packets arrive
     * untruncated and oversized packets fail closed inside the parser. */
    char buffer[MAGNUS_CELL_PROTO_PACKET_MAX + 1] = {0};

    magnusd_ensure_standard_fds();
    if (magnusd_install_signal(SIGPIPE, SIG_IGN) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGPIPE, strerror(errno));
    for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_CLIENTS; i++) clients[i] = -1;
    for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_PROBES; i++) {
        probes[i].fd = -1;
        probes[i].client_fd = -1;
    }
    listener = magnus_cell_listen(path);
    if (listener < 0) return errno == ENAMETOOLONG ? 2 : 1;
    /* cycle1431 RT-111: as in the log cell above. */
    magnus_diag("magnusd: health cell listening on %s\n", path);
    magnus_diag_set_bounded(true);
    for (;;) {
        struct pollfd poll_fds[1 + MAGNUSD_HEALTH_CELL_MAX_CLIENTS
                               + MAGNUSD_HEALTH_CELL_MAX_PROBES] = {0};
        int probe_slot[MAGNUSD_HEALTH_CELL_MAX_PROBES] = {0};
        unsigned long long probe_slot_generation[MAGNUSD_HEALTH_CELL_MAX_PROBES] = {0};
        int poll_count = 0;
        int ready = 0;
        long long now = magnusd_health_now_ms();
        int timeout_ms = 1000;

        /* Capacity is re-proved at every append below (buffer
         * class): poll_fds holds exactly 1 + clients + probes. */
        if (poll_count >= 1 + MAGNUSD_HEALTH_CELL_MAX_CLIENTS
                              + MAGNUSD_HEALTH_CELL_MAX_PROBES)
            goto cleanup;
        poll_fds[poll_count] = (struct pollfd) {
            .fd = listener, .events = POLLIN, .revents = 0 };
        poll_count++;
        for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_CLIENTS; i++) {
            if (poll_count >= 1 + MAGNUSD_HEALTH_CELL_MAX_CLIENTS
                                  + MAGNUSD_HEALTH_CELL_MAX_PROBES)
                goto cleanup;
            poll_fds[poll_count] = (struct pollfd) {
                .fd = clients[i], .events = POLLIN, .revents = 0 };
            poll_count++;
        }
        for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_PROBES; i++) {
            long long remaining = 0;
            probe_slot[i] = -1;
            if (probes[i].fd < 0) continue;
            remaining = probes[i].deadline_ms - now;
            if (remaining < timeout_ms)
                timeout_ms = remaining > 0 ? (int) remaining : 0;
            if (poll_count >= 1 + MAGNUSD_HEALTH_CELL_MAX_CLIENTS
                                  + MAGNUSD_HEALTH_CELL_MAX_PROBES)
                goto cleanup;
            probe_slot[i] = poll_count;
            probe_slot_generation[i] = probe_generation[i];
            poll_fds[poll_count] = (struct pollfd) {
                .fd = probes[i].fd,
                .events = (short) (probes[i].stage == 2 ? POLLIN : POLLOUT),
                .revents = 0 };
            poll_count++;
        }
        magnusd_beat();
        magnus_diag_pump();     /* cycle1431 RT-111, as in the log cell */
        ready = poll(poll_fds, (nfds_t) poll_count, timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) continue;
            goto cleanup;
        }
        now = magnusd_health_now_ms();
        if ((poll_fds[0].revents & POLLIN) != 0)
            /* cycle0831 L-7: see the log cell's own call above. */
            if (magnus_cell_accept_round("health-cell", listener, clients,
                                            MAGNUSD_HEALTH_CELL_MAX_CLIENTS,
                                            true) < 0)
                magnus_diag("magnusd: cell accept round failed: %s\n", strerror(errno));
        for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_CLIENTS; i++) {
            ssize_t received = 0;
            magnus_cell_proto_health_request_t request = {0};
            unsigned timeout = 0;
            magnusd_health_probe_t *probe = NULL;
            struct sockaddr_in target_address = {0};
            int fd = -1, result = 0, request_length = 0;
            if (clients[i] < 0
                || poll_fds[1 + i].revents == 0) continue;
            magnusd_beat();
            received = recv(clients[i], buffer, sizeof(buffer), 0);
            if (received <= 0) {
                if (received < 0
                    && (errno == EAGAIN || errno == EWOULDBLOCK))
                    continue;
                /* magnus generation gone: cancel its probes so a
                 * reply can never land on a recycled client fd. */
                for (int p = 0; p < MAGNUSD_HEALTH_CELL_MAX_PROBES; p++) {
                    if (probes[p].fd >= 0
                        && probes[p].client_fd == clients[i]) {
                        if (close(probes[p].fd) != 0) {
                            /* client already gone; keep cancelling */
                        }
                        probes[p].fd = -1;
                        probes[p].client_fd = -1;
                    }
                }
                if (clients[i] >= 0 && close(clients[i]) != 0) {
                    /* client already gone */
                }
                clients[i] = -1;
                continue;
            }
            /* Packet parsing lives in magnus_cell_proto.c (cycle0231):
             * strict unsigned fields, mode/ok restricted to 0|1, port
             * 1..65535, timeout <= MAGNUS_CELL_PROTO_TIMEOUT_MS_MAX
             * (3600000, the config/CLI range of 1..3600 s -- clamping
             * it to 30 s once made this cell answer ok=0 inside
             * magnus's own timeout+2 s grace for any slower-but-
             * healthy backend, a false unhealthy standalone mode never
             * produced), an IPv4 literal target checked with
             * inet_pton(), and a probe path that must be absolute and
             * free of SP, C0 controls and DEL for mode 1 and exactly
             * "-" for mode 0. Only ever probe a plain IPv4 literal
             * with a plain path: the sole legitimate sender is magnus
             * itself, but a socket file is reachable by anything with
             * filesystem access to it, and this cell must not become a
             * generic connect/GET oracle.
             *
             * The mode split matters: mode 0 (TCP connect,
             * gRPC/stream clusters) legitimately sends "-" as its path
             * field, and rejecting that once answered a well-formed
             * ok=0 that magnus applied as a real probe failure --
             * every gRPC/stream endpoint under magnusd was permanently
             * false-unhealthy. A rejected packet still drops silently
             * (freeze), like the full-table and socket() paths below:
             * it can only mean a version or expectation mismatch
             * between magnus and this cell, never that the endpoint is
             * down, so it must not be reported as ok=0. */
            if (!magnus_cell_proto_parse_health_request(buffer,
                                                        (size_t) received,
                                                        &request))
                continue;
            memset(&target_address, 0, sizeof(target_address));
            target_address.sin_family = AF_INET;
            if (inet_pton(AF_INET, request.address,
                          &target_address.sin_addr) != 1)
                continue; /* unreachable: the parser already proved it */
            timeout = request.timeout_ms;
            if (timeout < 100) timeout = 100;
            int probe_index = -1;
            for (int p = 0; p < MAGNUSD_HEALTH_CELL_MAX_PROBES; p++) {
                if (probes[p].fd < 0) {
                    probe = &probes[p];
                    probe_index = p;
                    break;
                }
            }
            if (probe == NULL) {
                /* Table full (two magnus generations overlapping an
                 * upgrade can exceed it): drop silently. The caller
                 * freezes state on its deadline; an ok=0 here would
                 * falsely mark a healthy endpoint down. */
                continue;
            }
            fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                        0);
            if (fd < 0) continue; /* transient: freeze, as above */
            target_address.sin_port = htons((uint16_t) request.port);
            if (probe_index < 0
                || probe_index >= MAGNUSD_HEALTH_CELL_MAX_PROBES) {
                if (close(fd) != 0) { /* dropping this probe */ }
                fd = -1;
                continue;
            }
            probe_generation[probe_index]++;
            memset(probe, 0, sizeof(*probe));
            probe->fd = fd;
            fd = -1; /* probe slot owns it from here: every close
                      * below goes through probe->fd exactly once */
            probe->client_fd = clients[i];
            probe->seq = request.seq;
            probe->cluster = (int) request.cluster;
            probe->index = request.index;
            probe->mode = (int) request.mode;
            probe->stage = 0;
            probe->expected_status = request.expected_status;
            probe->deadline_ms = now + timeout;
            if (!magnus_strcopy(probe->address, sizeof(probe->address),
                                request.address)) {
                if (probe->fd >= 0 && close(probe->fd) != 0) {
                    /* dropping this probe */
                }
                probe->fd = -1;
                probe->client_fd = -1;
                continue;
            }
            if (request.mode == 1) {
                request_length = snprintf(probe->request,
                    sizeof(probe->request),
                    "GET %s HTTP/1.1\r\nHost: %s\r\n"
                    "User-Agent: magnus-health-check/1\r\n"
                    "Connection: close\r\n\r\n", request.path,
                    request.address);
                if (request_length <= 0
                    || (size_t) request_length >= sizeof(probe->request)) {
                    /* Truncated request: never send a partial probe
                     * and then report its silence as ok=0. Drop
                     * silently (freeze), as with validation above. */
                    if (probe->fd >= 0 && close(probe->fd) != 0) {
                        /* dropping this probe */
                    }
                    probe->fd = -1;
                    probe->client_fd = -1;
                    continue;
                }
                probe->request_length = (size_t) request_length;
            }
            result = connect(probe->fd,
                             (struct sockaddr *) &target_address,
                             sizeof(target_address));
            if (result < 0 && errno != EINPROGRESS) {
                magnusd_health_finish(probe, 0, 0);
            } else if (result == 0) {
                magnusd_health_probe_advance(probe);
            }
        }
        for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_PROBES; i++) {
            if (probes[i].fd < 0) continue;
            if (now >= probes[i].deadline_ms) {
                magnusd_health_finish(&probes[i], 0, 0);
                continue;
            }
            /* Generation equality guards a slot recycled during
             * client handling above: its poll entry describes the
             * previous probe, and advancing a still-connecting
             * socket would read SO_ERROR==0 as success (a false
             * healthy for mode 0). fd equality is kept as a second
             * check but cannot be the only one -- the recycled
             * probe commonly reuses the exact fd number freed. */
            if (probe_slot[i] >= 0
                && probe_slot[i] < 1 + MAGNUSD_HEALTH_CELL_MAX_CLIENTS
                                       + MAGNUSD_HEALTH_CELL_MAX_PROBES
                && probe_slot_generation[i] == probe_generation[i]
                && poll_fds[probe_slot[i]].fd == probes[i].fd
                && poll_fds[probe_slot[i]].revents != 0)
                magnusd_health_probe_advance(&probes[i]);
        }
    }
cleanup:
    /* The one exit cleanup for this cell (leak class): every
     * descriptor the loop owns is released here exactly once and
     * cleared, whichever path arrived. */
    for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_PROBES; i++) {
        if (probes[i].fd >= 0 && close(probes[i].fd) != 0) {
            /* already exiting; keep releasing the rest */
        }
        probes[i].fd = -1;
        probes[i].client_fd = -1;
    }
    for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_CLIENTS; i++) {
        if (clients[i] >= 0 && close(clients[i]) != 0) {
            /* already exiting; keep releasing the rest */
        }
        clients[i] = -1;
    }
    if (listener >= 0 && close(listener) != 0) {
        /* already exiting */
    }
    listener = -1;
    if (magnusd_beat_fd >= 0 && close(magnusd_beat_fd) != 0) {
        /* already exiting */
    }
    magnusd_beat_fd = -1;
    return 1;
}

#if defined(__SANITIZE_ADDRESS__)
#define MAGNUSD_ASAN_ENABLED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define MAGNUSD_ASAN_ENABLED 1
#endif
#endif

/* cycle1631 S-1: make "fork a child" and "that child's answer to a
 * shutdown signal" a single atomic step, for all three fork() sites
 * (cells, the magnus child, launcher workers).
 *
 * Resetting the disposition inside the child is not enough, and the
 * reason is worth spelling out because it is what the measurements
 * caught. A signal that is already pending when the child first returns
 * to user mode is delivered *before* the child's first instruction --
 * through the handler the child inherited from magnusd, which does
 * nothing but set a flag. The child then exec()s, the flag is wiped with
 * the rest of the address space, and what comes up is a cell/magnus/
 * worker that was never told to stop. That is not a theoretical window:
 * signalling a worker's process group immediately after forking it hits
 * it nearly every time. Measured on the fixed-handler-only build, a
 * `--workers 2` launcher SIGTERMed 2ms in sat out its full 15s drain
 * loop and had to SIGKILL the group, because the worker it had just
 * forked swallowed the group's only SIGTERM; a single instance paid the
 * same price as a 2.5s stop_cell() escalation per cell.
 *
 * So the two shutdown signals are blocked across fork() instead. In the
 * child they are then restored to SIG_DFL before the mask is lifted, so
 * a signal that arrived in the window is delivered the instant it is
 * unblocked and simply kills it -- correct, because a child that has not
 * exec()ed yet owns nothing, has forked nothing and is not in any socket
 * path. In the parent the mask is lifted only once the child's pid has
 * been recorded, which also makes "forked but not yet tracked" a state
 * no handler can ever observe. */
static void
magnusd_block_shutdown_signals(sigset_t *saved)
{
    sigset_t blocked = {0};
    if (sigemptyset(&blocked) != 0
        || sigaddset(&blocked, SIGHUP) != 0
        || sigaddset(&blocked, SIGINT) != 0
        || sigaddset(&blocked, SIGTERM) != 0)
        magnus_diag("magnusd: building shutdown signal set: %s\n",
                    strerror(errno));
    if (sigprocmask(SIG_BLOCK, &blocked, saved) != 0)
        magnus_diag("magnusd: sigprocmask SIG_BLOCK: %s\n", strerror(errno));
}

static void
magnusd_restore_signals(const sigset_t *saved)
{
    if (saved == NULL) return;
    if (sigprocmask(SIG_SETMASK, saved, NULL) != 0)
        magnus_diag("magnusd: sigprocmask SIG_SETMASK: %s\n", strerror(errno));
}

/* Child side of the pair above: default disposition first, mask second
 * (the other order would deliver a pending signal to the inherited
 * flag-setting handler, i.e. swallow it again). Also leaves the exec()ed
 * program with the signal mask it would have had without any of this --
 * a blocked SIGTERM, unlike a handler, *is* inherited across exec(). */
static void
magnusd_child_reset_signals(const sigset_t *saved)
{
    if (saved == NULL) return;
    if (magnusd_install_signal(SIGHUP, SIG_DFL) != 0
        || magnusd_install_signal(SIGINT, SIG_DFL) != 0
        || magnusd_install_signal(SIGTERM, SIG_DFL) != 0)
        _exit(127);
    magnusd_restore_signals(saved);
}

static bool
magnusd_spawn_cell(magnusd_cell_t *cell)
{
    int pair[2] = {-1, -1};
    pid_t parent = getpid();
    sigset_t saved_mask = {0};
    if (cell == NULL || cell->name == NULL
        || !magnusd_cell_flag_allowed(cell->flag)
        || !magnusd_exec_path_allowed(magnusd_self_path)
        || !magnusd_exec_arg_allowed(cell->socket_path))
        return false;
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) < 0)
        return false;
    magnusd_block_shutdown_signals(&saved_mask);
    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        if (pair[0] >= 0 && close(pair[0]) != 0) { /* spawn failed */ }
        pair[0] = -1;
        if (pair[1] >= 0 && close(pair[1]) != 0) { /* spawn failed */ }
        pair[1] = -1;
        magnusd_restore_signals(&saved_mask);
        errno = saved;
        return false;
    }
    if (pid == 0) {
        char fd_arg[32] = {0};
        magnusd_child_reset_signals(&saved_mask);
        /* cycle1631 S-1: a cell is meaningless without the magnusd that
         * supervises it, and actively harmful once it outlives one -- it
         * keeps owning the .log/.dns/.health socket path a replacement
         * magnusd must bind, and nothing is left to reap it. The startup
         * signal handling in main() covers every death magnusd itself
         * can see; PDEATHSIG covers the ones it cannot (SIGKILL, a
         * segfault, an OOM kill), where no teardown code of ours ever
         * runs. SIGTERM, not SIGKILL: a log cell gets to flush what it
         * already accepted. Preserved across the exec() below (only a
         * set-uid/set-gid exec clears it), and re-checked against the
         * parent pid recorded before fork() because the signal is armed
         * only from this line on -- a parent that exited in between
         * would otherwise never trigger it at all. Note the kernel ties
         * this to the death of the parent *thread*, not the parent
         * process: magnusd is single-threaded, and introducing a thread
         * that forks cells would need this revisited. */
        if (prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) == 0
            && getppid() != parent)
            _exit(0);
        if (pair[0] >= 0 && close(pair[0]) != 0) _exit(127);
        pair[0] = -1;
        if (fcntl(pair[1], F_SETFD, 0) < 0) _exit(127);
        {
            int fd_length = snprintf(fd_arg, sizeof(fd_arg), "%d", pair[1]);
            if (fd_length < 0 || (size_t) fd_length >= sizeof(fd_arg))
                _exit(127);
        }
#ifndef MAGNUSD_ASAN_ENABLED
        struct rlimit limit = { .rlim_cur = 64 * 1024 * 1024,
                                .rlim_max = 64 * 1024 * 1024 };
        /* Backstop only: RLIMIT_AS counts mappings, not RSS, so it
         * sits well above the 16 MiB RSS kill threshold magnusd
         * itself enforces -- it exists to stop a runaway allocation
         * loop from taking the host down between RSS polls. */
        if (setrlimit(RLIMIT_AS, &limit) != 0) _exit(127);
#endif
        {
            /* execve with an absolute self path: no PATH search. */
            char *const cell_argv[5] = { magnusd_self_path,
                                         (char *) cell->flag,
                                         cell->socket_path, fd_arg, NULL };
            execve(magnusd_self_path, cell_argv, environ);
        }
        _exit(127);
    }
    if (pair[1] >= 0 && close(pair[1]) != 0)
        magnus_diag("magnusd: cell heartbeat close: %s\n", strerror(errno));
    pair[1] = -1;
    /* Never overwrite a live heartbeat fd (leak class): a respawn
     * that somehow arrives with the old channel still open closes
     * it here, exactly once, before taking the new one. */
    if (cell->beat_fd >= 0 && close(cell->beat_fd) != 0)
        magnus_diag("magnusd: cell heartbeat close: %s\n", strerror(errno));
    cell->beat_fd = pair[0];
    pair[0] = -1;
    cell->progress_ms = cell->checked_ms = magnusd_watch_ms();
    cell->killing_since_ms = MAGNUS_CELL_STEADY_NEVER;
    cell->pid = pid;
    cell->rss_warned = 0;
    {
        long long now_ms = magnusd_watch_ms();
        cell->last_spawn_ms = now_ms >= 0 ? now_ms : MAGNUS_CELL_STEADY_NEVER;
    }
    /* Only now, with cell->pid recorded, may a shutdown signal be seen. */
    magnusd_restore_signals(&saved_mask);
    return true;
}

static long
magnusd_process_rss_kb(pid_t pid)
{
    char path[64] = {0};
    char line[256] = {0};
    FILE *file = NULL;
    long rss = -1;
    int status_fd = -1;
    int path_length = snprintf(path, sizeof(path), "/proc/%d/status",
                               (int) pid);
    if (path_length < 0 || (size_t) path_length >= sizeof(path))
        return -1;
    status_fd = open(path, O_RDONLY | O_CLOEXEC);
    if (status_fd < 0) return -1;
    file = fdopen(status_fd, "r");
    if (file == NULL) {
        /* fdopen() failure leaves status_fd owned here: close once. */
        if (status_fd >= 0) close(status_fd);
        status_fd = -1;
        return -1;
    }
    status_fd = -1; /* ownership transferred to file; fclose() is the
                     * only close from here (double-close finding) */
    while (fgets(line, sizeof(line), file) != NULL) {
        size_t line_length = strlen(line);
        if (line_length >= 6 && strncmp(line, "VmRSS:", 6) == 0) {
            char *end = NULL;
            long parsed = 0;
            errno = 0;
            parsed = strtol(line + 6, &end, 10);
            if (errno == 0 && end != line + 6 && parsed >= 0)
                rss = parsed;
            break;
        }
    }
    if (fclose(file) != 0) rss = -1;
    file = NULL;
    if (status_fd >= 0) {
        /* Unreachable while fdopen ownership holds; stated so the
         * fd has a release on every path a checker can draw. */
        if (close(status_fd) != 0) rss = -1;
        status_fd = -1;
    }
    return rss;
}

static void
magnusd_close_beat(magnusd_cell_t *cell)
{
    if (cell == NULL) return;
    if (cell->beat_fd >= 0 && close(cell->beat_fd) != 0)
        magnus_diag("magnusd: cell heartbeat close: %s\n", strerror(errno));
    cell->beat_fd = -1;
}

/* Returns NULL if the cell is progressing, else the audit reason it
 * should be killed for. EOF / recv error on the heartbeat channel is
 * a broken channel (kill now, distinct reason), never "progress":
 * treating it as progress would silently disable the watchdog for
 * the rest of the cell's life. */
static const char *
magnusd_stalled(magnusd_cell_t *cell)
{
    char beats[256] = {0};
    long long now = magnusd_watch_ms();
    long long limit = 15000;
    if (cell == NULL) return "watchdog: no cell";
    limit = cell == &magnusd_dns_cell ? 60000 : 15000;
    ssize_t n = recv(cell->beat_fd, beats, sizeof(beats), MSG_DONTWAIT);
    if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK
                   && errno != EINTR))
        return "watchdog: heartbeat channel broken";
    if (now < 0 || cell->checked_ms < 0 || now < cell->checked_ms) {
        cell->progress_ms = now; /* clock trouble: fail safe, no kill */
    } else if (now - cell->checked_ms > 5000) {
        /* The supervisor itself was stopped (crash-restart wait,
         * reload, descheduling): that gap was unobserved, so shift
         * the window by it -- but keep silence accumulated before
         * the gap, or a magnus crash loop (tick > 5s every time)
         * would reset the window forever and disable the watchdog
         * exactly when supervision matters most. */
        cell->progress_ms += now - cell->checked_ms;
    }
    if (n > 0) cell->progress_ms = now;
    cell->checked_ms = now;
    if (now >= 0 && cell->progress_ms >= 0
        && now - cell->progress_ms >= limit)
        return "watchdog: no loop heartbeat";
    return NULL;
}

static void
magnusd_kill_cell(magnusd_cell_t *cell, const char *reason)
{
    if (cell == NULL) return;
    if (reason == NULL) reason = "unspecified";
    if (cell->name == NULL) cell->name = "cell";
    if (kill(cell->pid, SIGKILL) == 0) {
        magnus_diag("magnusd: %s pid=%d killed: %s\n",
                cell->name, (int) cell->pid, reason);
        magnusd_audit(cell->name, magnusd_current_hash, "killed", reason);
        if (cell->killing_since_ms == MAGNUS_CELL_STEADY_NEVER)
            cell->killing_since_ms = magnusd_watch_ms();
    } else {
        magnus_diag("magnusd: %s pid=%d kill failed: %s (%s)\n",
                cell->name, (int) cell->pid, strerror(errno), reason);
        magnusd_audit(cell->name, magnusd_current_hash, "failed", reason);
    }
}

static void
magnusd_track_draining_pid(pid_t pid)
{
    if (pid <= 0) return;
    for (size_t i = 0; i < MAGNUSD_MAX_DRAINING_PIDS; i++) {
        if (magnusd_draining_pids[i] == pid) return;
    }
    for (size_t i = 0; i < MAGNUSD_MAX_DRAINING_PIDS; i++) {
        if (magnusd_draining_pids[i] <= 0) {
            magnusd_draining_pids[i] = pid;
            return;
        }
    }
    /* Table full: reap any already-exited entries to free a slot. */
    for (size_t i = 0; i < MAGNUSD_MAX_DRAINING_PIDS; i++) {
        pid_t dpid = magnusd_draining_pids[i];
        pid_t r = waitpid(dpid, NULL, WNOHANG);
        if (r == dpid || (r < 0 && errno == ECHILD)) {
            remove_endpoint(dpid);
            remove_gate_endpoint(dpid);
            magnusd_draining_pids[i] = pid;
            return;
        }
    }
}

/* The generic waitpid(-1) reap in the main loop can reap a cell or a
 * draining predecessor worker behind the supervisor's back; clear its
 * state immediately so a stale pid is never signalled or RSS-polled
 * (pid reuse could make that a different, healthy process). */
static void
magnusd_note_reaped(pid_t pid)
{
    magnusd_cell_t *cells[3] = { &magnusd_log_cell, &magnusd_dns_cell,
                                &magnusd_health_cell };
    for (size_t i = 0; i < 3; i++) {
        if (cells[i]->pid == pid) {
            magnusd_close_beat(cells[i]);
            cells[i]->pid = -1;
            cells[i]->killing_since_ms = MAGNUS_CELL_STEADY_NEVER;
        }
    }
    for (size_t i = 0; i < MAGNUSD_MAX_DRAINING_PIDS; i++) {
        if (magnusd_draining_pids[i] == pid) {
            magnusd_draining_pids[i] = -1;
            remove_endpoint(pid);
            remove_gate_endpoint(pid);
        }
    }
}

/* One supervision tick for a cell, called from the main loop: respawn
 * if dead, enforce the 12/14/16 MiB RSS budget if alive. */
static void
magnusd_supervise_cell(magnusd_cell_t *cell)
{
    long rss = -1;
    if (cell == NULL || cell->name == NULL) return;
    /* cycle0831 L-6: a cell whose socket path has not been derived yet
     * must never be spawned -- it would exec with an empty path, fail
     * to bind, exit, and be respawned once a second forever. main()
     * always derives the paths before the first supervision tick, so
     * this only guards the new call sites inside the health-wait loops
     * (and any future caller) from running earlier than that. */
    if (cell->socket_path[0] == '\0') return;
    if (cell->pid > 0) {
        int status = 0;
        pid_t result = waitpid(cell->pid, &status, WNOHANG);
        if (result < 0 && errno != ECHILD) return;
        if (result == cell->pid || result < 0) {
            magnusd_close_beat(cell);
            cell->pid = -1;
            cell->killing_since_ms = MAGNUS_CELL_STEADY_NEVER;
        }
    }
    if (cell->pid <= 0) {
        /* Never respawn a cell once shutdown has been signalled: a signal
         * arriving alongside a cell crash must unwind, not fork a new cell. */
        if (!magnusd_running) return;
        /* Backoff: a cell that exits instantly (bad socket path,
         * broken binary) must not fork-storm -- SIGCHLD wakes the
         * poll loop immediately, so without this the respawn rate
         * is unbounded and the audit log floods with it. One
         * respawn attempt per second per cell is plenty: magnus
         * reconnects on the same 1-second throttle. */
        {
            long long now = magnusd_watch_ms();
            if (cell->last_spawn_ms != MAGNUS_CELL_STEADY_NEVER
                && now >= 0
                && !magnus_cell_steady_elapsed(now, cell->last_spawn_ms, 1000))
                return;
        }
        if (magnusd_spawn_cell(cell)) {
            magnus_diag("magnusd: %s (re)spawned pid=%d\n",
                    cell->name, (int) cell->pid);
            magnusd_audit(cell->name, magnusd_current_hash, "ok",
                          "respawned");
        } else {
            magnus_diag("magnusd: %s spawn failed: %s\n",
                    cell->name, strerror(errno));
        }
        return;
    }
    if (cell->killing_since_ms != MAGNUS_CELL_STEADY_NEVER) {
        /* SIGKILL sent but not yet reaped (e.g. D state): do not
         * latch forever -- re-kill and re-report every 10s so the
         * cell is never silently abandoned. */
        long long now = magnusd_watch_ms();
        if (now >= 0
            && (cell->killing_since_ms < 0
                || magnus_cell_steady_elapsed(now, cell->killing_since_ms,
                                              10000))) {
            cell->killing_since_ms = now;
            magnusd_kill_cell(cell, "watchdog: kill not reaped, retrying");
            cell->killing_since_ms = now;
        }
        return;
    }
    {
        const char *stall = magnusd_stalled(cell);
        if (stall != NULL) {
            magnusd_kill_cell(cell, stall);
            return;
        }
    }
    rss = magnusd_process_rss_kb(cell->pid);
    if (rss < 0) return;
    if (rss >= MAGNUSD_CELL_RSS_KILL_KB) {
        /* The audit reason carries the build's own kill line rather
         * than a hard-coded "16MiB": MAGNUSD_CELL_RSS_KILL_KB is
         * overridable at build time (see its #ifndef above), so a fixed
         * string would make an instrumented build's audit log state a
         * budget that build does not have. */
        char reason[64] = {0};
        magnus_diag("magnusd: %s rss=%ldkB over %dkB budget; "
                    "killing for respawn\n",
                cell->name, rss, MAGNUSD_CELL_RSS_KILL_KB);
        magnus_strfmt_trunc(reason, sizeof(reason),
                            "rss over %dkB budget",
                            MAGNUSD_CELL_RSS_KILL_KB);
        magnusd_kill_cell(cell, reason);
    } else if (rss >= MAGNUSD_CELL_RSS_HARD_KB
               && cell->rss_warned < 14) {
        cell->rss_warned = 14;
        magnus_diag("magnusd: %s rss=%ldkB over %dkB hard "
                    "threshold\n", cell->name, rss,
                MAGNUSD_CELL_RSS_HARD_KB);
        magnusd_audit(cell->name, magnusd_current_hash, "warn",
                      "rss over 14MiB");
    } else if (rss >= MAGNUSD_CELL_RSS_WARN_KB
               && cell->rss_warned < 12) {
        cell->rss_warned = 12;
        magnus_diag("magnusd: %s rss=%ldkB over %dkB warn "
                    "threshold\n", cell->name, rss,
                MAGNUSD_CELL_RSS_WARN_KB);
        magnusd_audit(cell->name, magnusd_current_hash, "warn",
                      "rss over 12MiB");
    }
}

/* One supervision tick for every cell, in the fixed order the main
 * loop has always used. Single definition so the main loop and the
 * two health-wait loops (cycle0831 L-6) cannot drift apart as cells
 * are added. */
static void
magnusd_supervise_cells_once(void)
{
    magnusd_supervise_cell(&magnusd_log_cell);
    magnusd_supervise_cell(&magnusd_dns_cell);
    magnusd_supervise_cell(&magnusd_health_cell);
}

static void
magnusd_unlink_owned_socket(const char *path)
{
    struct stat existing = {0};
    if (path == NULL || path[0] == '\0') return;
    if (lstat(path, &existing) == 0 && S_ISSOCK(existing.st_mode)
        && existing.st_uid == geteuid()
        && unlink(path) != 0 && errno != ENOENT)
        magnus_diag("magnusd: unlink %s: %s\n", path, strerror(errno));
}

static void
magnusd_stop_cell(magnusd_cell_t *cell)
{
    if (cell == NULL) return;
    magnusd_close_beat(cell);
    if (cell->pid <= 0) {
        /* If this instance previously spawned the cell and it was already
         * reaped (e.g. crashed or killed by a process-group SIGTERM right
         * before shutdown), still remove its stale socket file. */
        if (cell->last_spawn_ms != MAGNUS_CELL_STEADY_NEVER)
            magnusd_unlink_owned_socket(cell->socket_path);
        return;
    }
    if (kill(cell->pid, SIGTERM) != 0 && errno != ESRCH)
        magnus_diag("magnusd: kill %d %s: %s\n", (int) (cell->pid), "SIGTERM", strerror(errno));
    for (int attempt = 0; attempt < 25; attempt++) {
        int status = 0;
        pid_t r = waitpid(cell->pid, &status, WNOHANG);
        if (r == cell->pid || (r < 0 && errno == ECHILD)) {
            cell->pid = -1;
            magnusd_unlink_owned_socket(cell->socket_path);
            return;
        }
        if (magnusd_sleep_us(100000) != 0 && errno != EINTR)
            magnus_diag("magnusd: nanosleep: %s\n", strerror(errno));
    }
    if (kill(cell->pid, SIGKILL) != 0 && errno != ESRCH)
        magnus_diag("magnusd: kill %d %s: %s\n", (int) (cell->pid), "SIGKILL", strerror(errno));
    {
        pid_t reaped = -1;
        do reaped = waitpid(cell->pid, NULL, 0);
        while (reaped < 0 && errno == EINTR);
        if (reaped < 0 && errno != ECHILD)
            magnus_diag("magnusd: waitpid %d: %s\n", (int) (cell->pid), strerror(errno));
    }
    cell->pid = -1;
    magnusd_unlink_owned_socket(cell->socket_path);
}

static bool
magnusd_spawn_child_from(const char *binary, const char *inherit_from,
                         int gate_socket)
{
    sigset_t saved_mask = {0};
    /* The exec target must already be the canonical absolute path
     * ingress produced; re-checking here means no caller can hand
     * execve() an unvalidated spelling. Every value placed in the
     * child's argv is likewise refused if it carries a control byte. */
    if (!magnusd_exec_path_allowed(binary)
        || !magnusd_exec_arg_allowed(magnusd_config_path)
        || !magnusd_exec_arg_allowed(magnusd_upgrade_socket_path)
        || (magnusd_log_cell.socket_path[0] != '\0'
            && !magnusd_exec_arg_allowed(magnusd_log_cell.socket_path))
        || (magnusd_dns_cell.socket_path[0] != '\0'
            && !magnusd_exec_arg_allowed(magnusd_dns_cell.socket_path))
        || (magnusd_health_cell.socket_path[0] != '\0'
            && !magnusd_exec_arg_allowed(magnusd_health_cell.socket_path))
        || (inherit_from != NULL
            && !magnusd_exec_arg_allowed(inherit_from)))
        return false;
    magnusd_block_shutdown_signals(&saved_mask);
    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        magnusd_restore_signals(&saved_mask);
        errno = saved;
        return false;
    }
    if (pid == 0) {
        magnusd_child_reset_signals(&saved_mask);
        /* Built as an argv[] + execve() rather than a fixed execl() call
         * so the reuseport-or-not/inherit-or-not/gate-fd-or-not
         * combinations do not multiply into separate execl() call
         * sites -- adding --reuseport here as a fourth independent
         * on/off axis would otherwise have doubled the three existing
         * execl() variants into six. */
        const char *args[24] = {0};
        int argi = 0;
        char endpoint[MAGNUSD_SUN_PATH_MAX] = {0};
        char gate_endpoint[MAGNUSD_SUN_PATH_MAX] = {0};
        {
            int endpoint_length = snprintf(endpoint, sizeof(endpoint),
                                           "%s.%d",
                                           magnusd_upgrade_socket_path,
                                           (int) getpid());
            if (endpoint_length < 0
                || endpoint_length >= (int) sizeof(endpoint))
                _exit(127);
        }
        args[argi++] = binary;
        args[argi++] = "--config";
        args[argi++] = magnusd_config_path;
        args[argi++] = "--upgrade-socket";
        args[argi++] = endpoint;
        if (magnusd_log_cell.socket_path[0] != '\0') {
            args[argi++] = "--log-socket";
            args[argi++] = magnusd_log_cell.socket_path;
        }
        if (magnusd_dns_cell.socket_path[0] != '\0') {
            args[argi++] = "--dns-socket";
            args[argi++] = magnusd_dns_cell.socket_path;
        }
        if (magnusd_health_cell.socket_path[0] != '\0') {
            args[argi++] = "--health-socket";
            args[argi++] = magnusd_health_cell.socket_path;
        }
        if (inherit_from != NULL) {
            args[argi++] = "--inherit-fd";
            args[argi++] = inherit_from;
        }
        if (gate_socket >= 0) {
            {
                int gate_length = snprintf(gate_endpoint,
                                           sizeof(gate_endpoint),
                                           "%s.gate.%d",
                                           magnusd_socket_path,
                                           (int) getpid());
                if (gate_length < 0
                    || gate_length >= (int) sizeof(gate_endpoint))
                    _exit(127);
            }
            if (dup2(gate_socket, 3) != 3 || fcntl(3, F_SETFD, 0) != 0)
                _exit(127);
            if (gate_socket != 3 && close(gate_socket) != 0) _exit(127);
            gate_socket = -1;
            args[argi++] = "--gate-fd";
            args[argi++] = "3";
            args[argi++] = "--gate-socket";
            args[argi++] = gate_endpoint;
        }
        if (magnusd_reuseport) {
            args[argi++] = "--reuseport";
            args[argi++] = "on";
        }
        if (argi < 0 || argi >= 23) _exit(127);
        args[argi] = NULL;
        execve(binary, (char * const *) args, environ);
        _exit(127);
    }
    magnusd_child_exit_code = -1;
    magnusd_child_pid = pid;
    magnusd_restore_signals(&saved_mask);
    return true;
}

static bool
magnusd_spawn_child(void)
{
    return magnusd_spawn_child_from(magnusd_magnus_binary, NULL, -1);
}

static void
magnusd_stop_child(void)
{
    pid_t pid = magnusd_child_pid;
    if (pid <= 0) return;
    if (kill(pid, SIGTERM) != 0 && errno != ESRCH)
        magnus_diag("magnusd: kill %d %s: %s\n", (int) (pid), "SIGTERM", strerror(errno));
    for (int attempt = 0; attempt < 25; attempt++) {
        int status = 0;
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid || (r < 0 && errno == ECHILD)) {
            remove_endpoint(pid);
            remove_gate_endpoint(pid);
            magnusd_child_pid = -1;
            return;
        }
        if (magnusd_sleep_us(100000) != 0 && errno != EINTR)
            magnus_diag("magnusd: nanosleep: %s\n", strerror(errno));
    }
    if (kill(pid, SIGKILL) != 0 && errno != ESRCH)
        magnus_diag("magnusd: kill %d %s: %s\n", (int) (pid), "SIGKILL", strerror(errno));
    {
        pid_t reaped = -1;
        do reaped = waitpid(pid, NULL, 0);
        while (reaped < 0 && errno == EINTR);
        if (reaped < 0 && errno != ECHILD)
            magnus_diag("magnusd: waitpid %d: %s\n", (int) (pid), strerror(errno));
    }
    remove_endpoint(pid);
    remove_gate_endpoint(pid);
    magnusd_child_pid = -1;
}

/* Stops and reaps any predecessor magnus worker(s) still draining after a
 * rolling reload/upgrade. Runs in parallel across all tracked draining PIDs
 * before stopping the cells so draining workers can still flush final logs. */
static void
magnusd_stop_draining_children(void)
{
    bool any = false;
    for (size_t i = 0; i < MAGNUSD_MAX_DRAINING_PIDS; i++) {
        pid_t pid = magnusd_draining_pids[i];
        if (pid <= 0) continue;
        if (kill(pid, SIGTERM) != 0 && errno != ESRCH)
            magnus_diag("magnusd: kill %d %s: %s\n", (int) (pid), "SIGTERM", strerror(errno));
        any = true;
    }
    if (!any) return;
    for (int attempt = 0; attempt < 25; attempt++) {
        bool remaining = false;
        for (size_t i = 0; i < MAGNUSD_MAX_DRAINING_PIDS; i++) {
            pid_t pid = magnusd_draining_pids[i];
            pid_t r = -1;
            if (pid <= 0) continue;
            r = waitpid(pid, NULL, WNOHANG);
            if (r == pid || (r < 0 && errno == ECHILD)) {
                remove_endpoint(pid);
                remove_gate_endpoint(pid);
                magnusd_draining_pids[i] = -1;
            } else {
                remaining = true;
            }
        }
        if (!remaining) return;
        if (magnusd_sleep_us(100000) != 0 && errno != EINTR)
            magnus_diag("magnusd: nanosleep: %s\n", strerror(errno));
    }
    for (size_t i = 0; i < MAGNUSD_MAX_DRAINING_PIDS; i++) {
        pid_t pid = magnusd_draining_pids[i];
        if (pid <= 0) continue;
        if (kill(pid, SIGKILL) != 0 && errno != ESRCH)
            magnus_diag("magnusd: kill %d %s: %s\n", (int) (pid), "SIGKILL", strerror(errno));
        {
            pid_t reaped = -1;
            do reaped = waitpid(pid, NULL, 0);
            while (reaped < 0 && errno == EINTR);
            if (reaped < 0 && errno != ECHILD)
                magnus_diag("magnusd: waitpid %d: %s\n", (int) (pid), strerror(errno));
        }
        remove_endpoint(pid);
        remove_gate_endpoint(pid);
        /* Bound re-proved at the write itself (buffer finding): the
         * calls above cannot move i, and the guard states it where
         * the checker looks. Array holds exactly 16 entries. */
        if (i < 16) magnusd_draining_pids[i] = -1;
    }
}

/* Everything main() may have forked, stopped in the reverse order it
 * came up: the active magnus child and any draining predecessor workers
 * first (so their last access-log bytes still have somewhere to go),
 * then the three cells. Every one of these is a no-op for a pid that
 * was never spawned or is already reaped, so this is safe at any point
 * of the startup or supervision sequence. */
static void
magnusd_stop_all(void)
{
    magnusd_stop_child();
    magnusd_stop_draining_children();
    magnusd_stop_cell(&magnusd_log_cell);
    magnusd_stop_cell(&magnusd_dns_cell);
    magnusd_stop_cell(&magnusd_health_cell);
}

/* cycle1631 S-1: SIGINT/SIGTERM arrived while main() was still bringing
 * the tree up. Before this existed, the handlers were installed only
 * *after* the three cells were forked, the magnus child was forked and
 * the startup health check had run to completion -- for that whole
 * window the default disposition was still in force, so one `kill -TERM`
 * killed magnusd instantly and left every process it had already forked
 * running as an orphan of init, still holding the port, the cell socket
 * paths and every fd it had inherited, with nothing left to reap or
 * signal them. The handlers now go in before the first fork() and this
 * is where that signal lands: a stop that was asked for is a clean stop,
 * so it tears the partial tree down and exits 0 rather than reporting a
 * startup failure. */
static int
magnusd_startup_abort(void)
{
    magnus_diag("magnusd: shutdown signalled during startup; stopping "
                "what had already been spawned\n");
    magnusd_stop_all();
    return 0;
}

/* Re-check the previous worker after a failed replacement with retries
 * and a raised per-attempt timeout so transient load spikes do not
 * falsely mark a healthy worker unavailable (cycle2031 F-11). */
static bool
magnusd_check_old_worker_health(void)
{
    for (int attempt = 0; attempt < MAGNUSD_OLD_WORKER_HEALTH_RETRIES;
         attempt++) {
        if (!magnusd_child_alive()) return false;
        if (magnusd_check_health(&active, active.port,
                                 MAGNUSD_OLD_WORKER_HEALTH_TIMEOUT_MS))
            return true;
        if (attempt + 1 < MAGNUSD_OLD_WORKER_HEALTH_RETRIES) {
            if (!magnusd_child_alive()) return false;
            magnusd_supervise_cells_once(); /* cycle0831 L-6 */
            if (magnusd_sleep_us((long) MAGNUSD_OLD_WORKER_HEALTH_RETRY_DELAY_MS
                   * 1000) != 0 && errno != EINTR)
                magnus_diag("magnusd: nanosleep: %s\n", strerror(errno));
        }
    }
    return false;
}

static bool
matches(const char *path, uint64_t hash)
{
    static magnus_config_t parsed = {0};
    char error[192] = {0};
    if (path == NULL || path[0] == '\0') return false;
    return magnus_config_load(path, &parsed, error, sizeof(error)) == MAGNUS_CONFIG_OK
        && magnus_config_hash(&parsed) == hash;
}

/* Per-spawn SOCK_SEQPACKET binds both acknowledgements to this candidate.
 * The old worker retains its listener until activation is acknowledged. */
static void
replace_worker(const char *binary, bool reload, char *response, size_t cap)
{
    static magnus_config_t cfg = {0};
    const char *action = reload ? "reload" : "upgrade";
    char error[192] = {0};
    char source[MAGNUSD_SUN_PATH_MAX] = {0};
    char gate_path[MAGNUSD_SUN_PATH_MAX] = {0};
    char detail[96] = {0};
    char ack = 0;
    char canonical_binary[MAGNUS_CONFIG_PATH_MAX] = {0};
    int pair[2] = {-1, -1};
    int fd = -1;
    uint64_t hello = 0;
    uint64_t hash = 0;
    bool alive = magnusd_child_alive();
    bool spawned = false;
    bool saved = false;
    const char *stage = "candidate startup/hash";
    char *previous = NULL;
    char *current = NULL;
    long long deadline = 0;
    pid_t old = magnusd_child_pid;
    if (response == NULL || cap == 0) return;
    response[0] = '\0';
    if (!binary || !*binary) binary = magnusd_magnus_binary;
    /* UPGRADE's argument is external input naming the next execve()
     * target: canonicalize it to an absolute path and allowlist-check
     * the result (regular executable file, no metacharacters) before
     * anything is forked. A nonexistent or non-executable path is
     * REJECTED here, leaving the current child untouched -- the same
     * externally visible verdict the failed-candidate path produced. */
    if (!magnusd_canonical_exec_path(binary, canonical_binary,
                                     sizeof(canonical_binary))) {
        magnusd_audit(action, 0, "rejected", "invalid binary path");
        magnus_strcopy_trunc(response, cap, "REJECTED invalid binary path");
        return;
    }
    binary = canonical_binary;
    if (state == DRAINING || (!alive && (!reload || state != DRAINED))) {
        magnus_strcopy_trunc(response, cap, "REJECTED worker unavailable or invalid path");
        return;
    }
    if (magnus_config_load(magnusd_config_path, &cfg, error, sizeof(error))
        != MAGNUS_CONFIG_OK) {
        magnusd_audit(action, 0, "rejected", error);
        magnus_strfmt_trunc(response, cap, "REJECTED %s", error);
        return;
    }
    hash = magnus_config_hash(&cfg);
    /* cycle0831: a changed `listen_address`/`listen_v6only` is refused
     * for exactly the reason a changed `port` is. The successor
     * inherits the already-bound listening socket over SCM_RIGHTS
     * (--inherit-fd), so a new bind address cannot take effect in a
     * reload or upgrade -- it would be silently ignored while the audit
     * trail recorded the new config as applied. Comparing the literal
     * text, not the parsed form, is deliberate: a respelling that binds
     * the same socket (`::1` vs `[::1]`) is still an operator asking
     * for a listener change and still needs the restart that actually
     * delivers one. */
    bool listen_changed = cfg.has_listen_address != active.has_listen_address
        || cfg.listen_v6only != active.listen_v6only
        || strcmp(cfg.listen_address, active.listen_address) != 0;
    if (cfg.port != magnusd_port || listen_changed
        || (!reload && hash != magnusd_current_hash)
        || cfg.has_admin_socket || cfg.has_stream_listen || cfg.has_udp_listen
        || cfg.has_quic_listen || active.has_admin_socket || active.has_stream_listen
        || active.has_udp_listen || active.has_quic_listen) {
        const char *why = cfg.port != magnusd_port ? "port change requires magnusd restart"
            : listen_changed
                ? "listen_address change requires magnusd restart"
            : "additional listeners or pending config require separate restart";
        magnusd_audit(action, hash, "rejected", why);
        magnus_strfmt_trunc(response, cap, "REJECTED %s", why);
        return;
    }
    /* cycle0431 H-1: derive (or at least bound) every pid-suffixed
     * endpoint path *before* forking. magnusd refuses an over-long
     * --socket at startup, so reaching this is a belt-and-braces guard
     * -- but it is the guard that keeps a path problem from being
     * reported as "candidate startup/hash failed" after a child that
     * was guaranteed to _exit(127) before exec. The gate path itself
     * needs the candidate's pid, so only its worst case can be checked
     * here; the exact snprintf below can no longer overflow once this
     * passes. */
    {
        int source_length = snprintf(source, sizeof(source), "%s.%d",
                                     magnusd_upgrade_socket_path, (int) old);
        if (!magnusd_pid_endpoint_fits(magnusd_socket_path, ".gate.")
            || !magnusd_pid_endpoint_fits(magnusd_upgrade_socket_path, ".")
            || source_length < 0
            || (size_t) source_length >= sizeof(source)) {
        magnusd_audit(action, hash, "rejected", "gate socket path too long");
            magnus_strcopy_trunc(response, cap,
                                 "REJECTED gate socket path too long");
            return;
        }
    }
    previous = magnusd_read_file(magnusd_rollback_path);
    current = magnusd_read_file(magnusd_config_path);
    if (!previous || !current
        || !matches(magnusd_rollback_path, magnusd_current_hash)) {
        magnusd_audit(action, hash, "rejected", "snapshot or channel unavailable");
        magnus_strcopy_trunc(response, cap, "REJECTED snapshot or channel unavailable");
        goto done;
    }
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) {
        magnusd_audit(action, hash, "rejected", "snapshot or channel unavailable");
        magnus_strcopy_trunc(response, cap, "REJECTED snapshot or channel unavailable");
        goto done;
    }
    spawned = magnusd_spawn_child_from(binary, alive ? source : NULL,
                                       pair[1]);
    if (pair[1] >= 0 && close(pair[1]) != 0)
        magnus_diag("magnusd: candidate channel close: %s\n",
                    strerror(errno));
    pair[1] = -1;
    fd = pair[0];
    pair[0] = -1; /* fd is the sole owner from here */
    deadline = magnusd_health_now_ms() + MAGNUSD_RELOAD_HEALTH_TIMEOUT_MS;
    if (!spawned) goto fail;
    /* Distinct stage so a truncated gate path is never reported as a
     * startup/hash failure (cycle0431 H-1). */
    stage = "gate socket path";
    {
        int gate_length = snprintf(gate_path, sizeof(gate_path),
                                   "%s.gate.%d", magnusd_socket_path,
                                   (int) magnusd_child_pid);
        if (gate_length < 0 || gate_length >= (int) sizeof(gate_path))
            goto fail;
    }
    stage = "candidate startup/hash";
    if (!wait_io(fd, POLLIN, deadline)
        || recv(fd, &hello, sizeof(hello), MSG_TRUNC) != sizeof(hello)
        || hello != hash) goto fail;
    stage = "candidate health";
    if (!magnusd_check_health_unix(&cfg, gate_path, magnusd_child_pid, 2000)
        || !matches(magnusd_config_path, hash)) goto fail;
    if (reload) {
        stage = "snapshot";
        saved = magnusd_write_file_atomic(magnusd_rollback_path, current);
        if (!saved || !matches(magnusd_rollback_path, hash)) goto fail;
    }
    if (!magnusd_running) {
        stage = "shutdown signalled";
        goto fail;
    }
    stage = "activation";
    if (send(fd, "C", 1, MSG_NOSIGNAL) != 1 || !wait_io(fd, POLLIN, deadline)
        || recv(fd, &ack, 1, 0) != 1 || ack != 'A' || !magnusd_child_alive())
        goto fail;
    remove_gate_endpoint(magnusd_child_pid);
    if (alive && kill(old, SIGUSR1) && errno != ESRCH) {
        stage = "old worker drain";
        goto fail;
    }
    if (alive && old > 0) magnusd_track_draining_pid(old);
    if (fd >= 0 && close(fd) != 0)
        magnus_diag("magnusd: candidate channel close: %s\n",
                    strerror(errno));
    fd = -1;
    if (binary != magnusd_magnus_binary
        && !magnus_strcopy(magnusd_magnus_binary,
                           sizeof(magnusd_magnus_binary), binary))
        magnus_diag("magnusd: binary path did not fit its buffer\n");
    state = RUNNING;
    active = cfg;
    magnusd_current_hash = hash;
    magnusd_applied_at = time(NULL);
    magnus_strcopy_trunc(magnusd_last_action, sizeof(magnusd_last_action),
                         action);
    magnus_strcopy_trunc(magnusd_last_result, sizeof(magnusd_last_result),
                         "ok");
    magnus_strfmt_trunc(detail, sizeof(detail), "old_pid=%d new_pid=%d", (int)old, (int)magnusd_child_pid);
    magnusd_audit(action, hash, "ok", reload ? NULL : detail);
    {
        int response_length = reload
            ? snprintf(response, cap, "OK %016llx", (unsigned long long) hash)
            : snprintf(response, cap, "OK %s", detail);
        if (response_length < 0 || (size_t) response_length >= cap) {
            magnus_diag("magnusd: OK response did not fit %zu byte(s)\n", cap);
            magnus_strcopy_trunc(response, cap, "OK");
        }
    }
    goto done;

fail:
    if (fd >= 0 && close(fd) != 0)
        magnus_diag("magnusd: candidate channel close: %s\n",
                    strerror(errno));
    fd = -1;
    if (spawned && magnusd_child_pid > 0) {
        pid_t failed_pid = magnusd_child_pid;
        if (kill(failed_pid, SIGKILL) != 0 && errno != ESRCH)
            magnus_diag("magnusd: kill %d %s: %s\n", (int) (failed_pid), "SIGKILL", strerror(errno));
        {
            pid_t reaped = -1;
            do reaped = waitpid(failed_pid, NULL, 0);
            while (reaped < 0 && errno == EINTR);
            if (reaped < 0 && errno != ECHILD)
                magnus_diag("magnusd: waitpid %d: %s\n", (int) (failed_pid), strerror(errno));
        }
        remove_endpoint(failed_pid);
        remove_gate_endpoint(failed_pid);
    }
    magnusd_child_pid = old;
    bool snapshot_ok = !saved || magnusd_write_file_atomic(magnusd_rollback_path, previous);
    if (reload && (!magnusd_write_file_atomic(magnusd_config_path, previous)
                   || !matches(magnusd_config_path, magnusd_current_hash)))
        snapshot_ok = false;
    if (!snapshot_ok) magnusd_audit(action, hash, "error", "snapshot restore failed");
    bool restored = snapshot_ok;
    bool recovered_by_restart = false;
    bool transitioned_drained = false;
    if (alive && magnusd_running && !magnusd_check_old_worker_health()) {
        magnusd_audit(action, hash, "error", "previous worker unavailable");
        magnusd_stop_child();
        if (snapshot_ok && matches(magnusd_config_path, magnusd_current_hash)
            && magnusd_spawn_child()
            && magnusd_wait_healthy(MAGNUSD_STARTUP_HEALTH_TIMEOUT_MS)) {
            state = RUNNING;
            recovered_by_restart = true;
            magnusd_audit(action, hash, "ok",
                          "previous worker restarted after rollback");
        } else {
            magnusd_stop_child();
            state = DRAINED;
            restored = false;
            transitioned_drained = true;
            magnusd_audit(action, hash, "error",
                          "previous worker recovery failed; state=DRAINED");
        }
    }
    magnus_strcopy_trunc(magnusd_last_action, sizeof(magnusd_last_action),
                         action);
    magnus_strcopy_trunc(magnusd_last_result, sizeof(magnusd_last_result),
                         !restored ? "error"
                         : reload && alive ? "rolled_back" : "rejected");
    magnusd_audit(action, hash, magnusd_last_result, stage);
    if (transitioned_drained) {
        magnus_strfmt_trunc(response, cap, "ERROR %s failed; worker drained", stage);
    } else if (recovered_by_restart) {
        magnus_strfmt_trunc(response, cap, "%s %s failed; previous worker restarted", reload && alive ? "ROLLED_BACK" : "REJECTED", stage);
    } else {
        magnus_strfmt_trunc(response, cap, "%s %s failed", !restored ? "ERROR" : reload && alive ? "ROLLED_BACK" : "REJECTED", stage);
    }
done:
    /* One release site for everything this function acquired:
     * channel fds (either pair end or the transferred fd) and both
     * snapshot buffers, each cleared after release so no path can
     * release twice (leak / double-close class, whole flow). */
    if (fd >= 0 && close(fd) != 0)
        magnus_diag("magnusd: candidate channel close: %s\n",
                    strerror(errno));
    fd = -1;
    if (pair[0] >= 0 && close(pair[0]) != 0)
        magnus_diag("magnusd: candidate channel close: %s\n",
                    strerror(errno));
    pair[0] = -1;
    if (pair[1] >= 0 && close(pair[1]) != 0)
        magnus_diag("magnusd: candidate channel close: %s\n",
                    strerror(errno));
    pair[1] = -1;
    free(current);
    current = NULL;
    free(previous);
    previous = NULL;
}

static void
magnusd_drain(char *response, size_t response_capacity)
{
    if (response == NULL || response_capacity == 0) return;
    response[0] = '\0';
    if (!magnusd_child_alive()) {
        state = DRAINED;
        magnus_strcopy_trunc(magnusd_last_action,
                         sizeof(magnusd_last_action), "drain");
        magnus_strcopy_trunc(magnusd_last_result,
                         sizeof(magnusd_last_result), "ok");
        magnusd_audit("drain", magnusd_current_hash, "ok", "child not running");
        magnus_strcopy_trunc(response, response_capacity, "OK not running");
        return;
    }
    if (state == RUNNING && kill(magnusd_child_pid, SIGUSR1)) {
        magnusd_audit("drain", magnusd_current_hash, "error", strerror(errno));
        magnus_strcopy_trunc(response, response_capacity, "ERROR signal failed");
        return;
    }
    state = DRAINING;
    magnus_strcopy_trunc(magnusd_last_action,
                         sizeof(magnusd_last_action), "drain");
    magnus_strcopy_trunc(magnusd_last_result,
                         sizeof(magnusd_last_result), "ok");
    magnusd_audit("drain", magnusd_current_hash, "ok", NULL);
    magnus_strcopy_trunc(response, response_capacity, "OK draining");
}

/* Returns true when an active listener is already serving on Unix socket
 * `path` (stale sockets left by a crashed process return ECONNREFUSED and
 * answer false). Checked before sweeping endpoints, overwriting rollback,
 * or spawning cells so a duplicate magnusd (including one launching a
 * refusing PROFILE=required worker) never unlinks a live supervisor's
 * control socket or .log/.dns/.health cell sockets. */
static bool
magnusd_unix_socket_live(const char *path, int socktype)
{
    struct stat existing = {0};
    struct sockaddr_un address = {0};
    int fd = -1;
    int rc = 0;

    if (path == NULL || path[0] == '\0'
        || strlen(path) >= sizeof(address.sun_path))
        return false;
    if (lstat(path, &existing) != 0 || !S_ISSOCK(existing.st_mode))
        return false;
    fd = socket(AF_UNIX, socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    address.sun_family = AF_UNIX;
    if (!magnus_strcopy(address.sun_path, sizeof(address.sun_path), path)) {
        if (fd >= 0 && close(fd) != 0) { /* probe already failed */ }
        fd = -1;
        return false;
    }
    rc = connect(fd, (struct sockaddr *) &address, sizeof(address));
    {
        int connect_errno = errno;
        bool live = rc == 0 || connect_errno == EAGAIN
            || connect_errno == EWOULDBLOCK
            || connect_errno == EINPROGRESS;
        if (fd >= 0 && close(fd) != 0)
            magnus_diag("magnusd: live-probe close: %s\n", strerror(errno));
        fd = -1;
        return live;
    }
}

/* Control-socket listen(2) backlog. This has to be read together with
 * MAGNUSD_CTL_MAX_CLIENTS (32) below: the backlog is the kernel's accept
 * queue that *feeds* that slot table, so a backlog smaller than the table
 * means magnusd can never actually present the capacity it advertises --
 * a burst of 32 magnusctl peers has 16 of them sitting outside the queue
 * entirely.
 *
 * It is specifically wrong on AF_UNIX, where a full accept queue is not
 * the soft "retransmit the SYN" condition it is on TCP: Linux's
 * unix_stream_connect() fails a connect() against a full queue with
 * -EAGAIN for a non-blocking peer (and only *blocks* a blocking one).
 * magnusctl itself connects blocking, so it merely waits -- but any
 * non-blocking supervisor/monitoring client gets a hard EAGAIN that is
 * indistinguishable from a real refusal. Sizing the queue at twice the
 * table (full table + a full replacement wave in flight) keeps that out
 * of reach for the bursts the table is designed to absorb. Queue entries
 * are a few hundred bytes of kernel skb each and the socket is 0700 +
 * SO_PEERCRED same-UID, so the deeper queue adds no meaningful
 * amplification surface. */
#define MAGNUSD_CTL_BACKLOG 64

static int
magnusd_create_socket(const char *path)
{
    int fd = -1;
    struct sockaddr_un address = {0};
    struct stat existing = {0};
    if (path == NULL || path[0] == '\0'
        || strlen(path) >= sizeof(address.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    /* Remove only a stale socket file owned by this UID, matching
     * magnus_cell_listen(): never unlink a regular file or another
     * user's socket at a misconfigured path. */
    if (lstat(path, &existing) == 0 && S_ISSOCK(existing.st_mode)
        && existing.st_uid == geteuid()
        && unlink(path) != 0 && errno != ENOENT)
        magnus_diag("magnusd: unlink %s: %s\n", path, strerror(errno));
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    address.sun_family = AF_UNIX;
    if (!magnus_strcopy(address.sun_path, sizeof(address.sun_path), path)) {
        if (fd >= 0 && close(fd) != 0) { /* already failing */ }
        fd = -1;
        errno = ENAMETOOLONG;
        return -1;
    }
    /* Tighten umask around bind() so the control socket inode is
     * created 0700 from birth, then verify owner and mode before
     * listen() and fail closed on any mismatch.
     *
     * cycle0831 L-4: umask() is a *process-wide* attribute, not a
     * per-call or per-thread one, so it is shared with every thread
     * this process happens to have. magnusd's own supervision loop is
     * single-threaded, but it links OpenSSL (the /healthz probe's TLS
     * path) and resolves through NSS, either of which may start
     * threads of its own. So for the handful of microseconds bind()
     * takes, every other thread in this process creates files/
     * directories under 0077 too. That is deliberately accepted here
     * rather than worked around, on one explicit contract: **no code may create a
     * filesystem object inside this window.** The window spans exactly
     * the umask()/bind()/umask() triple below -- no allocation, no
     * logging, no callback, nothing but the one bind() syscall -- and
     * nothing magnusd runs concurrently with it (it has started no
     * thread of its own at this point; its children are separate
     * processes with their own umask copies) creates a file here.
     * Should that ever stop being true, the fix is not a wider umask: it is to stop sharing the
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
        int bound = bind(fd, (struct sockaddr *) &address, sizeof(address));
        int saved_errno = errno;
        umask(previous_umask);
        if (bound < 0) {
            if (fd >= 0 && close(fd) != 0) { /* bind already failed */ }
            fd = -1;
            errno = saved_errno;
            return -1;
        }
    }
    if (!magnus_unix_socket_is_private(path)
        || listen(fd, MAGNUSD_CTL_BACKLOG) < 0) {
        int saved_errno = errno;
        if (fd >= 0 && close(fd) != 0) { /* already failing */ }
        fd = -1;
        if (unlink(path) != 0 && errno != ENOENT)
            magnus_diag("magnusd: unlink %s: %s\n", path, strerror(errno));
        errno = saved_errno;
        return -1;
    }
    return fd;
}

static bool
magnusd_peer_allowed(int client, uid_t *out_uid)
{
    struct ucred cred = {0};
    socklen_t cred_len = sizeof(cred);
    if (client < 0) {
        if (out_uid != NULL) *out_uid = (uid_t) -1;
        return false;
    }
    if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) < 0
        || cred_len != sizeof(cred) || cred.pid <= 0) {
        if (out_uid != NULL) *out_uid = (uid_t) -1;
        return false;
    }
    if (out_uid != NULL) *out_uid = cred.uid;
    return cred.uid == geteuid();
}

/* Non-blocking multi-client control-socket table.
 *
 * Replaces the single-client blocking magnusd_read_line() loop so consecutive
 * or concurrent stalled/slow-drip control connections can never head-of-line
 * block legitimate STATUS/RELOAD/DRAIN/UPGRADE/SHUTDOWN commands, delay
 * shutdown signals, or starve cell/worker supervision ticks. Each slot still
 * enforces the exact same fail-closed line contract: LF-terminated within a
 * 2000 ms monotonic deadline, NUL bytes rejected, over-long lines (>= 272B
 * incl. NUL) rejected, and EOF before LF rejected without executing prefixes.
 * If every slot is occupied when a new peer arrives, the oldest stalled slot
 * (open >= 250 ms) is evicted with "ERROR command timeout" so a flooding peer
 * cannot permanently exhaust the table. */
#define MAGNUSD_CTL_MAX_CLIENTS 32
#define MAGNUSD_CTL_LINE_TIMEOUT_MS 2000
#define MAGNUSD_CTL_EVICT_MIN_AGE_MS 250

/* The kernel accept queue feeding this table must be at least as deep as
 * the table itself, or the eviction policy above never gets to run on the
 * overflow it exists for -- the overflow is refused by the kernel
 * (AF_UNIX: -EAGAIN to a non-blocking peer) before magnusd sees it. See
 * MAGNUSD_CTL_BACKLOG next to magnusd_create_socket(). */
_Static_assert(MAGNUSD_CTL_BACKLOG >= 2 * MAGNUSD_CTL_MAX_CLIENTS,
               "control-socket backlog must cover the full slot table "
               "plus a replacement wave");

typedef struct {
    int fd;
    char line[MAGNUS_CONFIG_PATH_MAX + 16];
    size_t length;
    long long accepted_ms;
    long long deadline_ms;
} magnusd_ctl_client_t;

static bool
magnusd_argument_has_invalid_char(const char *argument)
{
    size_t length = 0;
    if (argument == NULL) return true;
    length = strlen(argument);
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char) argument[i];
        if (c == ' ' || c == '\t' || c < 0x20 || c == 0x7f)
            return true;
    }
    return false;
}

static void
magnusd_ctl_send_and_close(int client, const char *message)
{
    char response[320] = {0};
    size_t to_send = 0;
    if (client < 0) return;
    if (message == NULL) message = "ERROR";
    magnus_strfmt_trunc(response, sizeof(response), "%s\n", message);
    to_send = strlen(response);
    if (to_send > 0 && to_send < sizeof(response)) {
        /* Single short line (<= 320B): MSG_DONTWAIT prevents a peer that
         * stops reading with a tiny SO_RCVBUF from blocking the supervision
         * loop on send(). */
        if (send(client, response, to_send, MSG_NOSIGNAL | MSG_DONTWAIT)
                != (ssize_t) to_send)
            magnus_diag("magnusd: control reply send: %s\n", strerror(errno));
    }
    if (client >= 0 && close(client) != 0)
        magnus_diag("magnusd: control client close: %s\n", strerror(errno));
    client = -1;
}

/* Executes one already-validated LF-terminated command line and sends its
 * single-line reply. Returns true if SHUTDOWN was requested. */
static bool
magnusd_ctl_execute_line(int client, char *line)
{
    char *command = NULL;
    char *argument = NULL;
    char response[320] = {0};
    bool stop = false;
    uid_t peer_uid = (uid_t) -1;
    if (client < 0) return false;
    if (line == NULL) {
        magnusd_ctl_send_and_close(client, "ERROR unknown command");
        return false;
    }
    /* Permission check at the API boundary itself, not only at accept
     * time: every command below (STATUS/RELOAD/DRAIN/UPGRADE/SHUTDOWN)
     * is reachable only through this function, so re-verifying the
     * peer's SO_PEERCRED uid against our effective uid here means no
     * present or future caller can dispatch a command for a peer that
     * was never authenticated. */
    if (!magnusd_peer_allowed(client, &peer_uid)) {
        magnus_diag("magnusd: rejected control command from uid=%ld "
                    "(expected %ld)\n",
                    (long) peer_uid, (long) geteuid());
        magnusd_ctl_send_and_close(client, "ERROR permission denied");
        return false;
    }

    {
        size_t line_length = strlen(line);
        char *space = strchr(line, ' ');
        if (space != NULL && (size_t) (space - line) < line_length) {
            *space = '\0';
            /* space + 1 <= line + line_length (the terminator). */
            argument = space + 1;
        }
    }
    command = line;
    if (strcmp(command, MAGNUSD_CMD_STATUS) == 0) {
        if (argument != NULL) {
            magnus_strcopy_trunc(response, sizeof(response),
                                 "ERROR unexpected argument");
        } else {
            magnus_strfmt_trunc(response, sizeof(response), "OK pid=%d config_hash=%016llx applied_at=%lld " "last_action=%s last_result=%s port=%u log_cell=%d " "dns_cell=%d health_cell=%d state=%s", (int) magnusd_child_pid, (unsigned long long) magnusd_current_hash, (long long) magnusd_applied_at, magnusd_last_action, magnusd_last_result, magnusd_port, (int) magnusd_log_cell.pid, (int) magnusd_dns_cell.pid, (int) magnusd_health_cell.pid, state == RUNNING ? "RUNNING" : state == DRAINING ? "DRAINING" : "DRAINED");
        }
    } else if (strcmp(command, MAGNUSD_CMD_RELOAD) == 0) {
        if (argument != NULL) {
            magnus_strcopy_trunc(response, sizeof(response),
                                 "ERROR unexpected argument");
        } else {
            replace_worker(NULL, true, response, sizeof(response));
        }
    } else if (strcmp(command, MAGNUSD_CMD_DRAIN) == 0) {
        if (argument != NULL) {
            magnus_strcopy_trunc(response, sizeof(response),
                                 "ERROR unexpected argument");
        } else {
            magnusd_drain(response, sizeof(response));
        }
    } else if (strcmp(command, MAGNUSD_CMD_UPGRADE) == 0) {
        if (argument != NULL
            && (argument[0] == '\0'
                || magnusd_argument_has_invalid_char(argument))) {
            magnus_strcopy_trunc(response, sizeof(response),
                                 "ERROR invalid argument");
        } else {
            replace_worker(argument, false, response, sizeof(response));
        }
    } else if (strcmp(command, MAGNUSD_CMD_SHUTDOWN) == 0) {
        if (argument != NULL) {
            magnus_strcopy_trunc(response, sizeof(response),
                                 "ERROR unexpected argument");
        } else {
            magnus_strcopy_trunc(response, sizeof(response),
                                 "OK shutting down");
            stop = true;
        }
    } else {
        magnus_strcopy_trunc(response, sizeof(response), "ERROR unknown command");
    }

    magnusd_ctl_send_and_close(client, response);
    return stop;
}

static void
magnusd_ctl_accept_round(int listener, magnusd_ctl_client_t *clients)
{
    long long now = magnusd_health_now_ms();
    if (clients == NULL || listener < 0) return;
    for (int round = 0; round < MAGNUSD_CTL_MAX_CLIENTS; round++) {
        int client = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        uid_t peer_uid = (uid_t) -1;
        int slot = -1;

        if (client < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (!magnusd_peer_allowed(client, &peer_uid)) {
            magnus_diag("magnusd: rejected control client uid=%ld "
                        "(expected %ld)\n",
                        (long) peer_uid, (long) geteuid());
            if (client >= 0 && close(client) != 0)
                magnus_diag("magnusd: control client close: %s\n",
                            strerror(errno));
            client = -1;
            continue;
        }
        for (int i = 0; i < MAGNUSD_CTL_MAX_CLIENTS; i++) {
            if (clients[i].fd < 0) {
                slot = i;
                break;
            }
        }
        if (slot < 0) {
            /* Table full: evict the oldest stalled client (open at least
             * MAGNUSD_CTL_EVICT_MIN_AGE_MS) so consecutive silent/slow-drip
             * connections cannot lock out a fresh magnusctl command. */
            long long oldest = now;
            for (int i = 0; i < MAGNUSD_CTL_MAX_CLIENTS; i++) {
                if (clients[i].fd >= 0
                    && now - clients[i].accepted_ms >= MAGNUSD_CTL_EVICT_MIN_AGE_MS
                    && (slot < 0 || clients[i].accepted_ms < oldest)) {
                    oldest = clients[i].accepted_ms;
                    slot = i;
                }
            }
            if (slot >= 0) {
                magnusd_ctl_send_and_close(clients[slot].fd,
                                           "ERROR command timeout");
                clients[slot].fd = -1;
            } else {
                magnusd_ctl_send_and_close(client, "ERROR server busy");
                client = -1;
                continue;
            }
        }
        if (slot < 0 || slot >= MAGNUSD_CTL_MAX_CLIENTS) {
            magnusd_ctl_send_and_close(client, "ERROR server busy");
            client = -1;
            continue;
        }
        clients[slot].fd = client;
        client = -1; /* slot owns it from here */
        clients[slot].length = 0;
        clients[slot].line[0] = '\0';
        clients[slot].accepted_ms = now;
        clients[slot].deadline_ms = now + MAGNUSD_CTL_LINE_TIMEOUT_MS;
    }
}

/* Advances one non-blocking control client. Returns true if SHUTDOWN was
 * requested by this client. */
static bool
magnusd_ctl_service_slot(magnusd_ctl_client_t *slot)
{
    char chunk[256] = {0};
    size_t budget = 0;
    if (slot == NULL) return false;
    if (slot->length >= sizeof(slot->line)) {
        if (slot->fd >= 0)
            magnusd_ctl_send_and_close(slot->fd, "ERROR command too long");
        slot->fd = -1;
        slot->length = 0;
        return false;
    }
    budget = sizeof(slot->line) + 64;

    while (budget > 0 && slot->fd >= 0) {
        size_t want = budget < sizeof(chunk) ? budget : sizeof(chunk);
        ssize_t received = recv(slot->fd, chunk, want, MSG_DONTWAIT);
        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return false;
            if (errno == EINTR) {
                if (!magnusd_running) return false;
                continue;
            }
            magnusd_ctl_send_and_close(slot->fd, "ERROR incomplete command");
            slot->fd = -1;
            return false;
        }
        if (received == 0) {
            magnusd_ctl_send_and_close(slot->fd, "ERROR incomplete command");
            slot->fd = -1;
            return false;
        }
        if ((size_t) received > want || (size_t) received > budget) {
            magnusd_ctl_send_and_close(slot->fd, "ERROR incomplete command");
            slot->fd = -1;
            return false;
        }
        budget -= (size_t) received;
        for (ssize_t i = 0; i < received; i++) {
            char byte = chunk[i];
            if (byte == '\n') {
                int client = slot->fd;
                if (slot->length >= sizeof(slot->line)) {
                    magnusd_ctl_send_and_close(client,
                                               "ERROR command too long");
                    slot->fd = -1;
                    slot->length = 0;
                    return false;
                }
                slot->line[slot->length] = '\0';
                slot->fd = -1;
                return magnusd_ctl_execute_line(client, slot->line);
            }
            if (byte == '\0') {
                magnusd_ctl_send_and_close(slot->fd, "ERROR invalid NUL byte");
                slot->fd = -1;
                return false;
            }
            if (slot->length + 1 >= sizeof(slot->line)) {
                magnusd_ctl_send_and_close(slot->fd, "ERROR command too long");
                slot->fd = -1;
                return false;
            }
            slot->line[slot->length++] = byte;
        }
    }
    return false;
}

static void magnusd_usage(const char *program)
    __attribute__((noreturn));

static void
magnusd_usage(const char *program)
{
    if (program == NULL || program[0] == '\0') program = "magnusd";
    magnus_diag("usage: %s --config <path> --magnus-binary <path> "
                "--socket <path> --audit-log <path> "
                "[--workers <n>|auto] [--reuseport on|off] "
                "[--rollback-path <path>]\n", program);
    exit(2);
}

/* See magnus.c's magnus_ensure_standard_fds() for the full story: an
 * inherited fd 0 that *looks* valid at startup (e.g. a pipe end) can still
 * be invalidated later by an unrelated event on its other end, and the
 * next unrelated open() elsewhere then silently lands on it -- this is
 * exactly what surfaced as a magnus reload's new root fd ending up on 0.
 * magnusd forks the very process that bit, and does its own file I/O
 * throughout its life too, so fd 0 is unconditionally pinned to our own
 * /dev/null rather than trusting whatever was inherited. stdout/stderr
 * are left alone when already valid (used for logging); only a genuine
 * gap there is filled. */
static void
magnusd_ensure_standard_fds(void)
{
    int placeholder = open("/dev/null", O_RDWR);
    if (placeholder < 0) return;
    if (placeholder != STDIN_FILENO) {
        if (dup2(placeholder, STDIN_FILENO) != STDIN_FILENO)
            magnus_diag("magnusd: cannot pin stdin: %s\n", strerror(errno));
        if (close(placeholder) != 0)
            magnus_diag("magnusd: cannot close placeholder: %s\n",
                        strerror(errno));
        placeholder = -1;
    } else {
        /* The open landed on fd 0 itself: pin a duplicate of it back onto
         * fd 0 so the opened descriptor is still closed on this path
         * too, instead of being kept open invisibly as stdin. */
        int pinned = fcntl(placeholder, F_DUPFD_CLOEXEC, 3);
        if (close(placeholder) != 0)
            magnus_diag("magnusd: cannot close placeholder: %s\n",
                        strerror(errno));
        placeholder = -1;
        if (pinned >= 0) {
            if (dup2(pinned, STDIN_FILENO) != STDIN_FILENO)
                magnus_diag("magnusd: cannot pin stdin: %s\n", strerror(errno));
            if (close(pinned) != 0)
                magnus_diag("magnusd: cannot close placeholder: %s\n",
                            strerror(errno));
            pinned = -1;
        }
    }
    for (int fd = 1; fd <= 2; fd++) {
        if (fcntl(fd, F_GETFD) < 0 && errno == EBADF) {
            int opened = open("/dev/null", O_RDWR);
            if (opened < 0) continue;
            if (opened != fd) {
                if (dup2(opened, fd) != fd)
                    magnus_diag("magnusd: cannot pin fd %d: %s\n", fd, strerror(errno));
                if (close(opened) != 0)
                    magnus_diag("magnusd: cannot close placeholder: %s\n",
                                strerror(errno));
                opened = -1;
            } else {
                int pinned = fcntl(opened, F_DUPFD_CLOEXEC, 3);
                if (close(opened) != 0)
                    magnus_diag("magnusd: cannot close placeholder: %s\n",
                                strerror(errno));
                opened = -1;
                if (pinned >= 0) {
                    if (dup2(pinned, fd) != fd)
                        magnus_diag("magnusd: cannot pin fd %d: %s\n", fd, strerror(errno));
                    if (close(pinned) != 0)
                        magnus_diag("magnusd: cannot close placeholder: %s\n",
                                    strerror(errno));
                    pinned = -1;
                }
            }
        }
    }
}

/* cycle1431 W-1, re-graded by cycle0631 RT-121. Nothing above fd 2 is
 * ever *meant* to be inherited into magnusd: the only numeric fd it is
 * ever handed is a cell's heartbeat socketpair end (`--log-cell <path>
 * <fd>` and its dns/health siblings), and every fd magnusd deliberately
 * passes down is created by magnusd itself after startup (the magnus
 * child's --gate-fd 3, which magnusd_spawn_child_from() dup2()s into
 * place with FD_CLOEXEC explicitly cleared). Whatever else arrives on an
 * inherited descriptor belongs to whoever exec()d us.
 *
 * W-1 marked those strays FD_CLOEXEC, which stopped them PROPAGATING
 * through fork()+exec() into the worker magnusd instances, their magnus
 * children and all three cells -- a real, observed bug: the test harness
 * serializes `make test` with flock(1), whose lock fd is deliberately
 * *not* CLOEXEC, so every process in the tree ended up holding
 * /tmp/magnus-test.lock and a single leaked grandchild then blocked the
 * next run's flock for as long as it lived.
 *
 * It deliberately stopped short of CLOSING them, on the reasoning that
 * the invoker may still expect this process itself to hold a descriptor
 * it handed down. Round 49 measured what that costs: the supervisor is
 * long-lived, so it keeps the invoker's lock file, log file or socket
 * alive for its whole life, and the resource is therefore NOT released
 * when the script that opened it exits -- a `flock -c` harness waited 22
 * minutes on a lock whose holder was already gone. A gateway has no use
 * for a descriptor nothing in it will ever read or write, so RT-121
 * closes them instead. The keep set is computed from argv by the caller
 * in main(); see src/magnus_fdguard.h for the whole rationale, the
 * close_range(2) availability question and the fallbacks. */
static void
magnusd_close_inherited_fds(int argc, char **argv)
{
    int keep[MAGNUS_FDGUARD_MAX_KEEP] = {0};
    size_t keep_count = 0;
    /* The one deliberately-inherited descriptor this binary accepts,
     * recognised with exactly the argv shape main()'s own cell dispatch
     * uses a few lines below (argc == 4, flag + socket path + fd). The
     * value is NOT validated here -- the dispatch still rejects every
     * out-of-range or malformed number exactly as before; this pass only
     * decides "do not close that one". */
    if (argv == NULL || argc < 0) {
        magnus_fdguard_close_inherited(keep, 0);
        return;
    }
    if (argc == 4 && argv[1] != NULL && argv[3] != NULL
        && (strcmp(argv[1], "--log-cell") == 0
                      || strcmp(argv[1], "--dns-cell") == 0
                      || strcmp(argv[1], "--health-cell") == 0)) {
        char *end = NULL;
        long fd = strtol(argv[3], &end, 10);
        if (argv[3][0] != '\0' && end != NULL && *end == '\0'
            && fd > STDERR_FILENO
            && fd <= INT_MAX)
            keep[keep_count++] = (int) fd;
    }
    magnus_fdguard_close_inherited(keep, keep_count);
}

/* Roadmap (multi-core scaling): `--workers <n>` diverts here instead of
 * ever running the single-child body below. Rather than reworking every
 * single-child-oriented piece of this file (health-check-gated reload/
 * rollback, the SCM_RIGHTS zero-downtime upgrade dance, the status/
 * audit protocol) to understand "N children" as a new first-class
 * concept, this forks N *independent, ordinary, unmodified magnusd
 * instances* -- each one re-executing this same binary with its own
 * --socket/--audit-log/--rollback-path (suffixed ".w<i>", so no two
 * instances ever share a file two of them could race on writing) and
 * --reuseport on, all pointed at the *same* --config path/port. Each
 * instance's own magnus child binds that port with SO_REUSEPORT (see
 * src/magnus.c's magnus_reuseport doc comment); the kernel spreads new
 * connections across all of them. Every existing single-instance
 * capability -- crash-restart, reload-with-rollback, magnusctl status/
 * drain, and in particular the zero-downtime binary upgrade -- keeps
 * working completely unmodified, per instance, against that instance's
 * own --socket; a rolling pool-wide upgrade is simply calling
 * `magnusctl upgrade` against each instance's socket in turn, one at a
 * time, from outside (an ordinary shell loop, not new code here).
 *
 * This function's own job is only one layer up from that: keep exactly
 * `magnusd_workers` of these sub-instances alive (respawning one if its
 * own magnusd process -- not its magnus child, which its own internal
 * crash-restart already covers -- ever exits unexpectedly), and forward
 * a clean shutdown (SIGINT/SIGTERM) to the whole group, letting each
 * sub-instance drain and tear down its own magnus child and control
 * socket exactly as it already does today. */
/* Cycle 1031 H-4: per-worker launcher supervision backoff parameters,
 * following the cell supervision floor (1s minimum) with exponential
 * growth up to 30s and immediate-exit(2) storm protection. */
#define MAGNUSD_WORKER_BACKOFF_MIN_MS 1000
#define MAGNUSD_WORKER_BACKOFF_MAX_MS 30000
#define MAGNUSD_WORKER_STABLE_MS 30000
#define MAGNUSD_WORKER_FAST_EXIT_MS 5000

typedef struct {
    pid_t pid;
    /* cycle1431 W-1: the worker's own process group id (== the pid it
     * was spawned with, kept separately because `pid` is cleared the
     * moment the worker magnusd is reaped while its magnus child and
     * its three cells can still be alive in that group). 0 once the
     * group is known to be empty, so a recycled pgid number can never
     * be signalled by mistake. */
    pid_t pgid;
    bool active;
    bool running;
    long long last_spawn_ms;
    long long next_spawn_ms;
    long long backoff_ms;
} magnusd_worker_slot_t;

/* Signals worker `slot`'s entire process group: the worker magnusd, the
 * magnus child it supervises and its log/dns/health cells, all of which
 * inherit the group magnusd_launcher_spawn_worker() puts the worker in.
 *
 * This is what makes a worker tree reclaimable at all. A worker magnusd
 * that is SIGTERMed cleanly tears down its own child and cells; one that
 * dies abnormally (SIGKILL, segfault, OOM kill -- and the H-4 backoff
 * path exists precisely because that happens) never runs that code, and
 * its magnus child plus three cells survive, still holding the reuseport
 * listener on the shared port, the .wN cell sockets and every inherited
 * fd. The dead worker's pid cannot reach them; its process group can. */
static void
magnusd_launcher_kill_group(magnusd_worker_slot_t *slot, int sig)
{
    if (slot == NULL) return;
    if (slot->pgid > 0) {
        if (kill(-slot->pgid, sig) == 0) return;
        if (errno == ESRCH) slot->pgid = 0; /* group empty: forget it */
        return;
    }
    if (slot->pid > 0) kill(slot->pid, sig);
}

/* True while any process remains in worker `slot`'s group. */
static bool
magnusd_launcher_group_alive(magnusd_worker_slot_t *slot)
{
    if (slot == NULL) return false;
    if (slot->pgid <= 0) return false;
    if (kill(-slot->pgid, 0) == 0) return true;
    if (errno == ESRCH) slot->pgid = 0;
    return false;
}

/* Reaps every child that has already exited -- worker magnusd instances
 * and, because the launcher made itself a subreaper, the magnus/cell
 * grandchildren an abnormally-dead worker orphaned. Returns false once
 * this process has no children left at all (ECHILD), true while some
 * remain. */
static bool
magnusd_launcher_reap_exited(void)
{
    for (;;) {
        pid_t exited = waitpid(-1, NULL, WNOHANG);
        if (exited > 0) continue;
        if (exited == 0) return true;
        if (errno == EINTR) continue;
        return false;
    }
}

/* Spawns worker slot `i`. Returns 1 on success, 0 on transient fork()
 * failure (caller backs off), or -1 on permanent path overflow. */
static int
magnusd_launcher_spawn_worker(const char *self_path, int i,
                              magnusd_worker_slot_t *slot, long long now_ms)
{
    char socket_path[MAGNUS_CONFIG_PATH_MAX] = {0};
    char audit_path[MAGNUS_CONFIG_PATH_MAX] = {0};
    char rollback_path[MAGNUS_CONFIG_PATH_MAX] = {0};
    int socket_length = 0;
    int audit_length = 0;
    int rollback_length = 0;
    if (!magnusd_exec_path_allowed(self_path)
        || !magnusd_exec_path_allowed(magnusd_magnus_binary)
        || !magnusd_exec_arg_allowed(magnusd_config_path)
        || slot == NULL || i < 0 || i >= MAGNUSD_MAX_WORKERS)
        return -1;
    socket_length = snprintf(socket_path, sizeof(socket_path), "%s.w%d",
                             magnusd_socket_path, i);
    audit_length = snprintf(audit_path, sizeof(audit_path), "%s.w%d",
                            magnusd_audit_log_path, i);
    if (socket_length < 0 || (size_t) socket_length >= sizeof(socket_path)
        || audit_length < 0 || (size_t) audit_length >= sizeof(audit_path)
        /* Derived from magnusd_rollback_path (the launcher's own
         * already-resolved rollback base -- either an explicit
         * --rollback-path or the "<config>.last-good" default), not
         * magnusd_config_path directly: a --rollback-path the user
         * gave the launcher must actually take effect for every
         * worker, the same as it does for the single-instance
         * (--workers 1) path below. This also matters whenever the
         * config file itself lives somewhere unwritable (e.g. a
         * read-only container image root) -- --rollback-path is
         * exactly how that gets pointed at a writable directory
         * instead, and silently ignoring it here would leave every
         * worker unable to persist its rollback snapshot at all. */
        || (rollback_length = snprintf(rollback_path,
                                       sizeof(rollback_path), "%s.w%d",
                                       magnusd_rollback_path, i)) < 0
        || (size_t) rollback_length >= sizeof(rollback_path)) {
        magnus_diag("magnusd: worker %d: path too long\n", i);
        return -1;
    }
    pid_t launcher = getpid();
    sigset_t saved_mask = {0};
    magnusd_block_shutdown_signals(&saved_mask);
    pid_t pid = fork();
    if (pid < 0) {
        magnus_diag("magnusd: worker %d: fork: %s\n", i,
                strerror(errno));
        magnusd_restore_signals(&saved_mask);
        return 0;
    }
    if (pid == 0) {
        magnusd_child_reset_signals(&saved_mask);
        /* cycle1431 W-1: give the worker its own process group so the
         * launcher can signal the whole tree it is about to grow (its
         * magnus child and its three cells inherit this group), both on
         * shutdown and after an abnormal worker death. Done in the child
         * *and* in the parent below, the usual race-free pair: whichever
         * runs first wins and the loser's call is a harmless no-op. */
        if (setpgid(0, 0) != 0 && errno != EACCES && errno != EPERM)
            _exit(127);
        /* cycle1631 S-1: and tear the worker tree down if the launcher
         * dies in a way that runs none of its own shutdown code (SIGKILL,
         * a segfault, an OOM kill). The worker handles SIGTERM by
         * stopping its own magnus child and cells, so one signal
         * reclaims the whole sub-tree -- without this, a SIGKILLed
         * launcher left N worker trees holding the shared reuseport
         * port and the .wN sockets behind, exactly what W-1 fixed for a
         * dead *worker* and this fixes for a dead launcher. The
         * getppid() re-check closes the window between fork() and this
         * call, in which the launcher could already be gone. */
        if (prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) == 0
            && getppid() != launcher)
            _exit(0);
        {
            char *const worker_argv[14] = {
                (char *) self_path, "--config", magnusd_config_path,
                "--magnus-binary", magnusd_magnus_binary, "--socket",
                socket_path, "--audit-log", audit_path, "--rollback-path",
                rollback_path, "--reuseport", "on", NULL
            };
            execve(self_path, worker_argv, environ);
        }
        _exit(127);
    }
    if (setpgid(pid, pid) != 0 && errno != EACCES && errno != ESRCH)
        magnus_diag("magnusd: setpgid %d: %s\n", (int) pid, strerror(errno));
    slot->pid = pid;
    slot->pgid = pid;
    slot->running = true;
    slot->last_spawn_ms = now_ms;
    slot->next_spawn_ms = 0;
    /* Only now, with the pid *and* the pgid recorded, may a shutdown
     * signal be seen: the teardown paths reclaim this worker through its
     * group, so a handler that ran before this line could have left the
     * tree unreachable. */
    magnusd_restore_signals(&saved_mask);
    return 1;
}

static int
magnusd_launcher_main(const char *self_path)
{
    magnusd_worker_slot_t slots[MAGNUSD_MAX_WORKERS] = {0};
    if (self_path == NULL || self_path[0] == '\0') return 2;
    if (magnusd_workers < 1) magnusd_workers = 1;
    if (magnusd_workers > MAGNUSD_MAX_WORKERS)
        magnusd_workers = MAGNUSD_MAX_WORKERS;
    int active_count = 0;
    bool had_fatal_exit = false;

    memset(slots, 0, sizeof(slots));
    for (int i = 0; i < MAGNUSD_MAX_WORKERS; i++) slots[i].pid = -1;

    /* Refuse before forking any worker if another live magnusd pool already
     * owns any derived .wN control or cell socket: without this pre-check,
     * duplicate `magnusd --workers N` spawns workers that each exit 1 on their
     * live-socket guard and loops forever in the launcher restart backoff. */
    for (int i = 0; i < magnusd_workers; i++) {
        static const struct {
            const char *suffix;
            int socktype;
            const char *label;
        } worker_checks[4] = {
            { "", SOCK_STREAM, "control socket" },
            { ".log", SOCK_SEQPACKET, "log cell socket" },
            { ".dns", SOCK_SEQPACKET, "dns cell socket" },
            { ".health", SOCK_SEQPACKET, "health cell socket" },
        };
        for (size_t k = 0; k < 4; k++) {
            char check_path[MAGNUSD_SUN_PATH_MAX] = {0};
            int n = snprintf(check_path, sizeof(check_path), "%s.w%d%s",
                             magnusd_socket_path, i, worker_checks[k].suffix);
            if (n > 0 && (size_t) n < sizeof(check_path)
                && magnusd_unix_socket_live(check_path, worker_checks[k].socktype)) {
                magnus_diag("magnusd: %s '%s' is already in use by a live "
                            "process; refusing to start\n",
                        worker_checks[k].label, check_path);
                return 1;
            }
        }
    }

    /* cycle1431 W-1: become a subreaper *before* the first fork(). When a
     * worker magnusd dies abnormally its magnus child and cells are
     * reparented -- without this, to init, where this launcher can
     * neither waitpid() them nor even observe them, so they outlived the
     * launcher as orphans holding the port and the inherited fds. As a
     * subreaper they are reparented here instead, which is what lets the
     * sweep in the reap loop below actually collect them. The attribute
     * is deliberately not inherited across fork(), so every worker
     * magnusd keeps ordinary parenting semantics for its own children. */
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        /* Not fatal: the group-signalling sweep below still reaches the
         * orphans, they are just reparented to init and reaped there. */
        magnus_diag("magnusd: launcher: PR_SET_CHILD_SUBREAPER: %s\n",
                strerror(errno));
    }
    /* cycle1631 S-1: installed before the spawn loop below, not after
     * it. With the handlers going in afterwards, a SIGTERM landing while
     * the launcher was still forking workers killed it outright under
     * the default disposition, and every worker tree already forked --
     * worker magnusd, its magnus child, its three cells -- survived as
     * orphans of init, still bound to the shared reuseport port. The
     * spawn loop now checks magnusd_running between workers and leaves
     * through the same tree-wide teardown as every other exit. */
    if (magnusd_install_signal(SIGHUP, magnusd_sighup_handler) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGHUP, strerror(errno));
    if (magnusd_install_signal(SIGINT, magnusd_sigint_handler) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGINT, strerror(errno));
    if (magnusd_install_signal(SIGTERM, magnusd_sigterm_handler) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGTERM, strerror(errno));
    if (magnusd_install_signal(SIGCHLD, magnusd_sigchld_handler) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGCHLD, strerror(errno));
    if (magnusd_install_signal(SIGPIPE, SIG_IGN) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGPIPE, strerror(errno));
    /* Force one unconditional reap sweep in the loop's first iteration:
     * SIGCHLD does not queue, so a worker that exits during the spawn
     * loop may be behind a single pending delivery. */
    magnusd_child_reaped = 1;

    for (int i = 0; i < magnusd_workers; i++) {
        long long now_ms = magnusd_watch_ms();
        if (!magnusd_running) goto fail;
        if (magnusd_launcher_spawn_worker(self_path, i, &slots[i], now_ms)
            <= 0) {
            goto fail;
        }
        slots[i].active = true;
        active_count++;
    }
    if (!magnusd_running) goto fail;
    magnus_diag("magnusd: launcher supervising %d workers "
                "(reuseport pool on port %u)\n", magnusd_workers,
            magnusd_port);

    /* cycle1431 RT-111: as in the supervisor below -- a launcher that
     * cannot finish a diagnostic cannot reap, respawn or shut down
     * either. Each worker magnusd arms the same switch in its own
     * supervision loop. */
    magnus_diag_set_bounded(true);
    while (magnusd_running && active_count > 0) {
        magnus_diag_pump();     /* cycle1431 RT-111, as in the supervisor */
        if (magnusd_child_reaped) {
            magnusd_child_reaped = 0;
            for (;;) {
                int status = 0;
                pid_t exited = waitpid(-1, &status, WNOHANG);
                if (exited <= 0) break;
                long long now = magnusd_watch_ms();
                for (int i = 0; i < magnusd_workers; i++) {
                    if (!slots[i].running || slots[i].pid != exited) continue;
                    slots[i].running = false;
                    slots[i].pid = -1;
                    /* cycle1431 W-1: the worker magnusd is gone, but
                     * anything still alive in its group is its magnus
                     * child and its cells, which only its own (possibly
                     * never-executed) shutdown path would have stopped.
                     * Signal them now, before this slot's backoff even
                     * starts: they hold the shared reuseport listener and
                     * the .wN cell sockets the replacement worker needs,
                     * and after a clean exit the group is already empty
                     * so this costs one ESRCH. Reaping follows in this
                     * very loop (they are our children now). */
                    magnusd_launcher_kill_group(&slots[i], SIGTERM);
                    if (!magnusd_running) {
                        slots[i].active = false;
                        active_count--;
                        break;
                    }
                    long long uptime_ms = (now >= 0
                                           && slots[i].last_spawn_ms >= 0
                                           && now >= slots[i].last_spawn_ms)
                        ? (now - slots[i].last_spawn_ms) : 0;
                    /* Cycle 1031 H-4: exit(2) (invalid CLI/config/socket
                     * path) or _exit(127) (exec failure) immediately after
                     * launch is a permanent startup error, never a
                     * transient crash -- stop restarting this slot so the
                     * launcher cannot spin in a fork storm. */
                    if (WIFEXITED(status)
                        && (WEXITSTATUS(status) == 2
                            || WEXITSTATUS(status) == 127)
                        && uptime_ms < MAGNUSD_WORKER_FAST_EXIT_MS) {
                        magnus_diag("magnusd: worker %d (pid=%d) exited "
                                    "with fatal startup code %d after "
                                    "%lldms; not restarting\n",
                                i, (int) exited, WEXITSTATUS(status),
                                uptime_ms);
                        slots[i].active = false;
                        active_count--;
                        had_fatal_exit = true;
                        break;
                    }
                    if (uptime_ms >= MAGNUSD_WORKER_STABLE_MS
                        || slots[i].backoff_ms == 0) {
                        slots[i].backoff_ms = MAGNUSD_WORKER_BACKOFF_MIN_MS;
                    } else {
                        slots[i].backoff_ms *= 2;
                        if (slots[i].backoff_ms > MAGNUSD_WORKER_BACKOFF_MAX_MS)
                            slots[i].backoff_ms = MAGNUSD_WORKER_BACKOFF_MAX_MS;
                    }
                    slots[i].next_spawn_ms = (now >= 0 ? now : 0)
                        + slots[i].backoff_ms;
                    magnus_diag("magnusd: worker %d (pid=%d) exited "
                                "unexpectedly; restarting in %lldms\n",
                            i, (int) exited, slots[i].backoff_ms);
                    break;
                }
            }
        }
        if (!magnusd_running || active_count == 0) break;

        long long now = magnusd_watch_ms();
        long long wait_ms = 2000;
        for (int i = 0; i < magnusd_workers; i++) {
            if (!magnusd_running) break;
            if (!slots[i].active || slots[i].running) continue;
            if (now < 0 || now >= slots[i].next_spawn_ms) {
                /* Leftovers from the previous incarnation have had the
                 * whole backoff (>= MAGNUSD_WORKER_BACKOFF_MIN_MS) to
                 * honour the SIGTERM above. Still there means they never
                 * will, and the replacement would come up alongside a
                 * magnus still bound to the port and cells still owning
                 * its socket paths -- so escalate and wait briefly for
                 * the killed group to clear before spawning. */
                if (magnusd_launcher_group_alive(&slots[i])) {
                    magnus_diag("magnusd: worker %d: killing leftover "
                                "process group %d before respawn\n",
                            i, (int) slots[i].pgid);
                    magnusd_launcher_kill_group(&slots[i], SIGKILL);
                    for (int wait_i = 0;
                         wait_i < 10 && magnusd_running
                             && magnusd_launcher_group_alive(&slots[i]);
                         wait_i++) {
                        if (magnusd_launcher_reap_exited()
                            && !magnusd_launcher_group_alive(&slots[i]))
                            break;
                        if (magnusd_sleep_us(50000) != 0 && errno != EINTR)
                            magnus_diag("magnusd: nanosleep: %s\n", strerror(errno));
                    }
                }
                if (!magnusd_running) break;
                int rc = magnusd_launcher_spawn_worker(self_path, i, &slots[i],
                                                       now);
                if (rc < 0) {
                    magnus_diag("magnusd: worker %d: path too long; "
                                "not restarting\n", i);
                    slots[i].active = false;
                    active_count--;
                } else if (rc == 0) {
                    if (slots[i].backoff_ms == 0)
                        slots[i].backoff_ms = MAGNUSD_WORKER_BACKOFF_MIN_MS;
                    else {
                        slots[i].backoff_ms *= 2;
                        if (slots[i].backoff_ms > MAGNUSD_WORKER_BACKOFF_MAX_MS)
                            slots[i].backoff_ms = MAGNUSD_WORKER_BACKOFF_MAX_MS;
                    }
                    slots[i].next_spawn_ms = (now >= 0 ? now : 0)
                        + slots[i].backoff_ms;
                    if (slots[i].backoff_ms < wait_ms)
                        wait_ms = slots[i].backoff_ms;
                }
            } else {
                long long left = slots[i].next_spawn_ms - now;
                if (left < wait_ms) wait_ms = left;
            }
        }
        if (!magnusd_running || active_count == 0) break;

        /* Sleep up to wait_ms without spinning on unrelated EINTRs:
         * wake early only for shutdown or SIGCHLD (and even then a
         * worker is never respawned before its monotonic next_spawn_ms
         * deadline). */
        if (wait_ms > 0) {
            struct timespec req = {
                .tv_sec = wait_ms / 1000,
                .tv_nsec = (wait_ms % 1000) * 1000000L
            };
            struct timespec rem = { 0, 0 };
            while (magnusd_running && !magnusd_child_reaped) {
                if (nanosleep(&req, &rem) == 0) break;
                if (errno != EINTR) break;
                req = rem;
            }
        }
    }

    /* cycle1431 W-1: shutdown propagates to every worker *tree*, not
     * just to the worker magnusd pids. kill(-pgid) reaches the worker,
     * its magnus child and its log/dns/health cells in one call, and it
     * also reaches the groups of slots whose worker magnusd already died
     * abnormally (slot not running, pgid still non-empty) -- exactly the
     * processes that used to survive this function as orphans. Each
     * group is then drained with waitpid() (subreaper above), so the
     * launcher only returns once nothing it fathered is left. */
    for (int i = 0; i < magnusd_workers; i++)
        magnusd_launcher_kill_group(&slots[i], SIGTERM);
    bool drained = !magnusd_launcher_reap_exited();
    for (int attempt = 0; !drained && attempt < 150; attempt++) {
        if (magnusd_sleep_us(100000) != 0 && errno != EINTR)
            magnus_diag("magnusd: nanosleep: %s\n", strerror(errno));
        drained = !magnusd_launcher_reap_exited();
    }
    if (!drained) {
        for (int i = 0; i < magnusd_workers; i++)
            magnusd_launcher_kill_group(&slots[i], SIGKILL);
        for (int attempt = 0; !drained && attempt < 50; attempt++) {
            if (magnusd_sleep_us(100000) != 0 && errno != EINTR)
                magnus_diag("magnusd: nanosleep: %s\n", strerror(errno));
            drained = !magnusd_launcher_reap_exited();
        }
        if (!drained)
            magnus_diag("magnusd: launcher: children still present "
                        "after SIGKILL; giving up waiting\n");
    }
    for (int i = 0; i < magnusd_workers; i++) {
        slots[i].running = false;
        slots[i].pid = -1;
        slots[i].pgid = 0;
    }
    magnus_diag("magnusd: launcher stopped\n");
    if (!magnusd_running) return 0;
    return had_fatal_exit ? 2 : 1;

fail:
    /* Same tree-wide teardown as the clean path: a worker that got far
     * enough to spawn its magnus child before this one failed must not
     * be left behind -- and, since cycle1631 S-1, this is also where a
     * SIGINT/SIGTERM during the startup spawn loop leaves, which is a
     * requested stop rather than a failure (see the return below). */
    for (int i = 0; i < MAGNUSD_MAX_WORKERS; i++) {
        if (slots[i].pid > 0 || slots[i].pgid > 0)
            magnusd_launcher_kill_group(&slots[i], SIGTERM);
    }
    {
        bool fail_drained = !magnusd_launcher_reap_exited();
        for (int attempt = 0; !fail_drained && attempt < 150; attempt++) {
            if (magnusd_sleep_us(100000) != 0 && errno != EINTR)
                magnus_diag("magnusd: nanosleep: %s\n", strerror(errno));
            fail_drained = !magnusd_launcher_reap_exited();
        }
        if (!fail_drained) {
            for (int i = 0; i < MAGNUSD_MAX_WORKERS; i++) {
                if (slots[i].pid > 0 || slots[i].pgid > 0)
                    magnusd_launcher_kill_group(&slots[i], SIGKILL);
            }
            /* Bounded like the clean path: a child wedged in D state
             * must not turn startup failure into a hang. */
            for (int attempt = 0; !fail_drained && attempt < 50; attempt++) {
                if (magnusd_sleep_us(100000) != 0 && errno != EINTR)
                    magnus_diag("magnusd: nanosleep: %s\n", strerror(errno));
                fail_drained = !magnusd_launcher_reap_exited();
            }
        }
    }
    /* A shutdown that was asked for exits 0, exactly as it does out of
     * the supervision loop above; a genuine startup failure still exits
     * 1 so `magnusd --workers N` under a unit file still reports it. */
    if (!magnusd_running) {
        magnus_diag("magnusd: launcher: shutdown signalled during "
                    "startup; stopped what had already been spawned\n");
        return 0;
    }
    return 1;
}

int
main(int argc, char **argv)
{
    magnus_config_t config = {0};
    char error[192] = {0};
    int listener = -1;

    magnusd_ensure_standard_fds();
    if (argv == NULL || argc < 1 || argv[0] == NULL) return 2;
    magnusd_close_inherited_fds(argc, argv);

    if (argc == 4 && argv[1] != NULL && argv[3] != NULL
        && (strcmp(argv[1], "--log-cell") == 0
            || strcmp(argv[1], "--dns-cell") == 0
            || strcmp(argv[1], "--health-cell") == 0)) {
        char *end = NULL;
        long fd = strtol(argv[3], &end, 10);
        if (end == NULL || *end || fd < 3 || fd > 2147483647
            || fcntl((int) fd, F_SETFD, FD_CLOEXEC) < 0) return 2;
        magnusd_beat_fd = (int) fd;
        argc = 3;
    }
    if (argc == 3 && argv[1] != NULL && argv[2] != NULL
        && strcmp(argv[1], "--log-cell") == 0)
        return magnusd_log_cell_main(argv[2]);
    if (argc == 3 && argv[1] != NULL && argv[2] != NULL
        && strcmp(argv[1], "--dns-cell") == 0)
        return magnusd_dns_cell_main(argv[2]);
    if (argc == 3 && argv[1] != NULL && argv[2] != NULL
        && strcmp(argv[1], "--health-cell") == 0)
        return magnusd_health_cell_main(argv[2]);
    {
        /* Absolute self path from /proc/self/exe so cell/worker exec
         * never depends on a PATH search; argv[0] is only a fallback
         * when it already names a path, and even then only its
         * canonical absolute form is kept. Either way the result must
         * pass the exec allowlist or no cell/worker is ever spawned. */
        if (!magnusd_canonical_exec_path("/proc/self/exe",
                                         magnusd_self_path,
                                         sizeof(magnusd_self_path))
            && (strchr(argv[0], '/') == NULL
                || !magnusd_canonical_exec_path(argv[0],
                                                magnusd_self_path,
                                                sizeof(magnusd_self_path))))
            magnusd_self_path[0] = '\0';
    }

    /* Reset SIGCHLD to its default disposition before anything forks: an
     * inherited SIG_IGN would make the kernel auto-reap the child on
     * exit, turning every later waitpid() into ECHILD and hiding a crash
     * (magnusd_child_alive() treats that defensively too, but starting
     * from a known-good disposition avoids depending on that). */
    if (magnusd_install_signal(SIGCHLD, SIG_DFL) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGCHLD, strerror(errno));

    for (int index = 1; index + 1 < argc; index += 2) {
        if (argv[index] == NULL || argv[index + 1] == NULL)
            magnusd_usage(argv[0]);
        if (strcmp(argv[index], "--config") == 0) {
            if (!magnus_strcopy(magnusd_config_path, sizeof(magnusd_config_path), argv[index + 1]))
                magnusd_usage(argv[0]);
        } else if (strcmp(argv[index], "--magnus-binary") == 0) {
            if (!magnus_strcopy(magnusd_magnus_binary, sizeof(magnusd_magnus_binary), argv[index + 1]))
                magnusd_usage(argv[0]);
        } else if (strcmp(argv[index], "--socket") == 0) {
            if (!magnus_strcopy(magnusd_socket_path, sizeof(magnusd_socket_path), argv[index + 1]))
                magnusd_usage(argv[0]);
        } else if (strcmp(argv[index], "--audit-log") == 0) {
            if (!magnus_strcopy(magnusd_audit_log_path, sizeof(magnusd_audit_log_path), argv[index + 1]))
                magnusd_usage(argv[0]);
        } else if (strcmp(argv[index], "--reuseport") == 0) {
            if (strcmp(argv[index + 1], "on") == 0) {
                magnusd_reuseport = true;
            } else if (strcmp(argv[index + 1], "off") == 0) {
                magnusd_reuseport = false;
            } else {
                magnusd_usage(argv[0]);
            }
        } else if (strcmp(argv[index], "--rollback-path") == 0) {
            if (!magnus_strcopy(magnusd_rollback_path_arg, sizeof(magnusd_rollback_path_arg), argv[index + 1]))
                magnusd_usage(argv[0]);
        } else if (strcmp(argv[index], "--workers") == 0) {
            if (strcmp(argv[index + 1], "auto") == 0) {
                long detected = sysconf(_SC_NPROCESSORS_ONLN);
                magnusd_workers = detected > 0
                    ? (int) detected : 1;
            } else {
                char *end = NULL;
                long value = strtol(argv[index + 1], &end, 10);
                if (end == NULL || *end != '\0' || value < 1
                    || value > MAGNUSD_MAX_WORKERS)
                    magnusd_usage(argv[0]);
                magnusd_workers = (int) value;
            }
            if (magnusd_workers > MAGNUSD_MAX_WORKERS)
                magnusd_workers = MAGNUSD_MAX_WORKERS;
        } else {
            magnusd_usage(argv[0]);
        }
    }
    if (magnusd_config_path[0] == '\0' || magnusd_magnus_binary[0] == '\0'
        || magnusd_socket_path[0] == '\0' || magnusd_audit_log_path[0] == '\0')
        magnusd_usage(argv[0]);
    {
        /* --magnus-binary is external input naming an execve() target:
         * keep only its canonical absolute form, allowlist-checked
         * (regular executable file, no metacharacters). A relative
         * spelling is resolved once, here, against the startup cwd --
         * never re-interpreted later from whatever cwd a respawn
         * happens in. */
        char canonical_binary[MAGNUS_CONFIG_PATH_MAX] = {0};
        if (!magnusd_canonical_exec_path(magnusd_magnus_binary,
                                         canonical_binary,
                                         sizeof(canonical_binary))) {
            magnus_diag("magnusd: --magnus-binary '%s' is not an "
                        "executable regular file\n", magnusd_magnus_binary);
            return 2;
        }
        if (!magnus_strcopy(magnusd_magnus_binary,
                            sizeof(magnusd_magnus_binary),
                            canonical_binary))
            return 2;
    }
    if (magnusd_rollback_path_arg[0] != '\0') {
        if (!magnus_strcopy(magnusd_rollback_path,
                            sizeof(magnusd_rollback_path),
                            magnusd_rollback_path_arg)) {
            magnus_diag("magnusd: rollback path too long\n");
            return 2;
        }
    } else {
        int rollback_length = snprintf(magnusd_rollback_path,
                                       sizeof(magnusd_rollback_path),
                                       "%s.last-good", magnusd_config_path);
        if (rollback_length < 0
            || (size_t) rollback_length >= sizeof(magnusd_rollback_path)) {
            magnus_diag("magnusd: config path too long\n");
            return 2;
        }
    }
    {
        int upgrade_length = snprintf(magnusd_upgrade_socket_path,
                                      sizeof(magnusd_upgrade_socket_path),
                                      "%s.upgrade", magnusd_socket_path);
        if (upgrade_length < 0
            || (size_t) upgrade_length
                   >= sizeof(magnusd_upgrade_socket_path)) {
            magnus_diag("magnusd: socket path too long\n");
            return 2;
        }
    }
    {
        int log_length = snprintf(magnusd_log_cell.socket_path,
                                  sizeof(magnusd_log_cell.socket_path),
                                  "%s.log", magnusd_socket_path);
        int dns_length = snprintf(magnusd_dns_cell.socket_path,
                                  sizeof(magnusd_dns_cell.socket_path),
                                  "%s.dns", magnusd_socket_path);
        int health_length = snprintf(magnusd_health_cell.socket_path,
                                     sizeof(magnusd_health_cell.socket_path),
                                     "%s.health", magnusd_socket_path);
        if (log_length < 0
            || (size_t) log_length >= sizeof(magnusd_log_cell.socket_path)
            || dns_length < 0
            || (size_t) dns_length >= sizeof(magnusd_dns_cell.socket_path)
            || health_length < 0
            || (size_t) health_length
                   >= sizeof(magnusd_health_cell.socket_path)) {
        magnus_diag("magnusd: socket path too long\n");
        return 2;
        }
    }
    /* cycle0431 H-1 + cycle1031 H-4: the endpoints magnusd derives *later*
     * by appending a pid -- the rolling-replacement gate "<socket>.gate.<pid>"
     * and the worker handoff endpoint "<upgrade>.<pid>" -- must fit
     * sockaddr_un.sun_path too, and they are the tightest bound of all
     * because the pid eats up to 10 more characters. When --workers > 1,
     * each sub-instance also appends ".w<i>" (widest: ".w<workers-1>") to
     * --socket/--audit-log/--rollback-path before deriving its own
     * .gate.<pid>/.upgrade.<pid>/.log/.dns/.health endpoints, so that
     * suffix MUST be included here; otherwise the launcher accepts an
     * 86..88-byte --socket and every sub-worker immediately exits(2). */
    {
        const struct {
            const char *base;
            const char *infix;
            const char *what;
        } derived[2] = {
            { magnusd_socket_path, ".gate.",
              "rolling-replacement gate socket \"<socket>.gate.<pid>\"" },
            { magnusd_upgrade_socket_path, ".",
              "worker handoff endpoint \"<socket>.upgrade.<pid>\"" },
        };
        char widest[16] = {0};
        char worker_widest[16] = "";
        int pid_width = snprintf(widest, sizeof(widest), "%d", INT_MAX);
        if (pid_width < 0 || pid_width >= (int) sizeof(widest)) return 2;
        long long worker_suffix_len = 0;
        const char *offender = NULL;
        long long socket_len = (long long) strlen(magnusd_socket_path);
        long long budget = socket_len;
        if (magnusd_workers > 1) {
            worker_suffix_len = snprintf(worker_widest, sizeof(worker_widest),
                                         ".w%d", magnusd_workers - 1);
            if (worker_suffix_len < 0
                || worker_suffix_len >= (long long) sizeof(worker_widest))
                return 2;
            if (strlen(magnusd_audit_log_path) + (size_t) worker_suffix_len
                    >= sizeof(magnusd_audit_log_path)
                || strlen(magnusd_rollback_path) + (size_t) worker_suffix_len
                    >= sizeof(magnusd_rollback_path)) {
                magnus_diag("magnusd: --workers %d: --audit-log or "
                            "--rollback-path too long once the \"%s\" "
                            "worker suffix is appended\n",
                        magnusd_workers, worker_widest);
                return 2;
            }
        }
        for (size_t i = 0; i < 2; i++) {
            /* Longest --socket that would still let this endpoint fit:
             * sun_path, minus the NUL, minus the pid, minus whatever
             * this form appends to the control socket path, minus the
             * widest ".w<N>" worker suffix when --workers > 1. */
            long long fits = (long long) MAGNUSD_SUN_PATH_MAX - 1 - pid_width
                - (long long) strlen(derived[i].infix)
                - ((long long) strlen(derived[i].base) - socket_len)
                - worker_suffix_len;
            if (fits < budget) budget = fits;
            if (socket_len > fits && offender == NULL)
                offender = derived[i].what;
        }
        if (offender != NULL) {
            if (budget < 0) budget = 0;
            if (magnusd_workers > 1) {
                magnus_diag("magnusd: --socket path too long (%lld bytes) "
                        "for --workers %d (widest worker suffix \"%s\"): the "
                        "derived %s does not fit the %zu-byte "
                        "sockaddr_un.sun_path limit; keep --socket at most "
                        "%lld characters\n",
                        socket_len, magnusd_workers, worker_widest, offender,
                        (size_t) MAGNUSD_SUN_PATH_MAX, budget);
            } else {
                magnus_diag("magnusd: --socket path too long (%lld bytes): "
                        "the derived %s does not fit the %zu-byte "
                        "sockaddr_un.sun_path limit, so every reload/upgrade "
                        "would fail permanently; keep --socket at most %lld "
                        "characters\n",
                        socket_len, offender, (size_t) MAGNUSD_SUN_PATH_MAX,
                        budget);
            }
            return 2;
        }
        /* The derived cell paths must also fit sockaddr_un.sun_path, a much
         * tighter bound than the 256-byte buffers above: a control socket
         * path of 101+ chars binds fine itself but its ".health" cell could
         * never bind, and the cell would exit instantly on every respawn.
         * Refuse at startup instead. (Strictly subsumed by the pid-suffixed
         * check above today, since ".health" is shorter than ".gate.<pid>";
         * kept as an independent assertion so changing one derivation
         * cannot silently remove the other's guard.) */
        if (strlen(magnusd_log_cell.socket_path) + (size_t) worker_suffix_len
                >= MAGNUSD_SUN_PATH_MAX
            || strlen(magnusd_dns_cell.socket_path) + (size_t) worker_suffix_len
                >= MAGNUSD_SUN_PATH_MAX
            || strlen(magnusd_health_cell.socket_path)
                + (size_t) worker_suffix_len >= MAGNUSD_SUN_PATH_MAX) {
            magnus_diag("magnusd: --socket path too long for the derived "
                        "log/dns/health cell sockets\n");
            return 2;
        }
    }

    if (magnus_config_load(magnusd_config_path, &config, error, sizeof(error))
        != MAGNUS_CONFIG_OK) {
        magnus_diag("magnusd: initial config invalid: %s\n", error);
        return 2;
    }
    magnusd_port = config.port;
    active = config;
    if (magnusd_install_signal(SIGPIPE, SIG_IGN) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGPIPE, strerror(errno));

    if (magnusd_workers > 1) {
        /* Scope cut for this increment (documented, not silently
         * broken): admin_socket is a config-file key, so it is the
         * *same* Unix domain socket path for every one of the N
         * sub-instances this spawns -- unlike --socket/--audit-log/
         * --rollback-path above, magnusd_launcher_main() has no way to
         * give each sub-instance its own admin_socket without a
         * per-worker config file (a real feature this increment
         * deliberately does not build). Refusing to start beats
         * letting N-1 of them silently fail to bind admin_socket at
         * startup. */
        if (config.has_admin_socket) {
            magnus_diag("magnusd: --workers %d: config's admin_socket "
                        "is a single shared path all workers would "
                        "collide on binding; disable admin_socket in "
                        "the config to run a multi-worker pool\n",
                    magnusd_workers);
            return 2;
        }
        return magnusd_launcher_main(magnusd_self_path);
    }

    /* Refuse to start if another live magnusd or cell is already bound to
     * our control socket or derived cell sockets: spawning cells before
     * checking would unlink and clobber the live instance's .log/.dns/
     * .health sockets (and then unlink them again on startup failure, e.g.
     * when a PROFILE=required worker refuses to boot). Stale sockets from a
     * crashed process return ECONNREFUSED and proceed normally. */
    {
        const struct {
            const char *path;
            int socktype;
            const char *label;
        } live_checks[4] = {
            { magnusd_socket_path, SOCK_STREAM, "control socket" },
            { magnusd_log_cell.socket_path, SOCK_SEQPACKET, "log cell socket" },
            { magnusd_dns_cell.socket_path, SOCK_SEQPACKET, "dns cell socket" },
            { magnusd_health_cell.socket_path, SOCK_SEQPACKET, "health cell socket" },
        };
        for (size_t i = 0; i < 4; i++) {
            if (magnusd_unix_socket_live(live_checks[i].path,
                                         live_checks[i].socktype)) {
                magnus_diag("magnusd: %s '%s' is already in use by a live "
                            "process; refusing to start\n",
                        live_checks[i].label, live_checks[i].path);
                return 1;
            }
        }
    }

    /* cycle0631 M-1: before anything binds or forks, reclaim the
     * pid-suffixed endpoints a SIGKILLed predecessor left behind. Run
     * after the --workers branch above on purpose: each sub-instance
     * gets its own "<socket>.wN" control socket and so sweeps only its
     * own prefixes, while the launcher parent -- which binds nothing --
     * sweeps nothing. */
    magnusd_sweep_stale_pid_endpoints();

    {
        char *initial_content = magnusd_read_file(magnusd_config_path);
        bool snapshot_written = initial_content != NULL
            && magnusd_write_file_atomic(magnusd_rollback_path,
                                         initial_content);
        free(initial_content);
        initial_content = NULL;
        if (!snapshot_written) return 1;
    }

    /* cycle1631 S-1: the shutdown handlers go in *here*, before the very
     * first fork() below, not after the tree is fully up. Anything
     * earlier would be worse, not better: until this point magnusd has
     * forked nothing at all, so the default disposition -- die
     * immediately, leaving nothing behind -- is exactly the right
     * answer to a SIGTERM, and installing a flag-setting handler sooner
     * would only make the signal look ignored for however long config
     * validation and the live-socket probes take. From the first fork()
     * on, dying immediately is precisely what must not happen, so every
     * step from here to the supervision loop re-checks magnusd_running
     * and funnels a signalled stop through magnusd_startup_abort(). */
    if (magnusd_install_signal(SIGHUP, magnusd_sighup_handler) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGHUP, strerror(errno));
    if (magnusd_install_signal(SIGINT, magnusd_sigint_handler) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGINT, strerror(errno));
    if (magnusd_install_signal(SIGTERM, magnusd_sigterm_handler) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGTERM, strerror(errno));
    if (magnusd_install_signal(SIGCHLD, magnusd_sigchld_handler) != 0)
        magnus_diag("magnusd: sigaction %d: %s\n", SIGCHLD, strerror(errno));
    /* Force one unconditional reap sweep in the loop's first iteration:
     * every child below is forked after this point, but a SIGCHLD raised
     * before the loop is entered is coalesced into a single pending
     * delivery and must not be the only record of an exit. */
    magnusd_child_reaped = 1;
    /* cycle1431 RT-111, and for the same reason as the handlers above:
     * from the first fork() on this process owes the outside world
     * progress, so its own stderr output switches here from "block
     * until delivered" to the no-stall contract -- written whole, or
     * dropped whole and counted (src/magnus_diag.h). Measured on
     * 2.57.0 with a full pty as stderr: magnusd blocked writing its own
     * "magnusd: supervising pid=... socket=..." banner and then ignored
     * SIGTERM for as long as the consumer stayed stalled, holding its
     * worker and all three cells up with it; it exited 0.13s after the
     * consumer drained.
     *
     * That deliberately puts the six startup-FAILURE reasons below this
     * line (each cell's spawn failure, the worker's, "did not become
     * healthy at startup", the control-socket bind) under the same
     * contract, which is the right trade once children exist: every one
     * of them is followed by an exit, and a supervisor that cannot
     * exit -- while its worker keeps serving and its cells keep running
     * unsupervised -- is strictly worse than a line nobody could read
     * anyway, since the consumer that would have read it is by
     * definition not draining. Everything ABOVE this line (configuration
     * errors, path-length rejections, the duplicate-instance guard)
     * still blocks until delivered: nothing has been forked yet, so
     * dying with the reason unsaid costs more than waiting. */
    magnus_diag_set_bounded(true);
    if (!magnusd_running) return magnusd_startup_abort();

    if (!magnusd_spawn_cell(&magnusd_log_cell)) {
        /* Not fatal: magnus still gets --log-socket and drops (counted)
         * until the supervision tick manages to spawn the cell. */
        magnus_diag("magnusd: log-cell spawn failed: %s\n",
                strerror(errno));
    }
    if (!magnusd_running) return magnusd_startup_abort();
    if (!magnusd_spawn_cell(&magnusd_dns_cell)) {
        /* Not fatal either: magnus keeps last known addresses and
         * retries until the supervision tick spawns the cell. */
        magnus_diag("magnusd: dns-cell spawn failed: %s\n",
                strerror(errno));
    }
    if (!magnusd_running) return magnusd_startup_abort();
    if (!magnusd_spawn_cell(&magnusd_health_cell)) {
        /* Not fatal: active-health state freezes (passive health
         * still applies) until the supervision tick spawns the cell. */
        magnus_diag("magnusd: health-cell spawn failed: %s\n",
                strerror(errno));
    }
    if (!magnusd_running) return magnusd_startup_abort();
    if (!magnusd_spawn_child()) {
        magnus_diag("magnusd: failed to spawn magnus\n");
        magnusd_stop_cell(&magnusd_log_cell);
        magnusd_stop_cell(&magnusd_dns_cell);
        magnusd_stop_cell(&magnusd_health_cell);
        return 1;
    }
    if (!magnusd_running) return magnusd_startup_abort();
    if (!magnusd_wait_healthy(MAGNUSD_STARTUP_HEALTH_TIMEOUT_MS)) {
        /* A shutdown signal is why the wait returned, not an unhealthy
         * worker: stopping on request is not a startup failure and must
         * not be audited as one. */
        if (!magnusd_running) return magnusd_startup_abort();
        magnus_diag("magnusd: magnus did not become healthy at startup\n");
        magnusd_audit("start", magnus_config_hash(&config), "failed",
                      "initial health check timeout");
        if (magnusd_child_alive()) magnusd_stop_child();
        magnusd_stop_cell(&magnusd_log_cell);
        magnusd_stop_cell(&magnusd_dns_cell);
        magnusd_stop_cell(&magnusd_health_cell);
        /* Propagate permanent non-retryable startup failures (e.g. exit 2
         * from PROFILE=required with 0 AUTH hooks or exec failure 127) so
         * `magnusd --workers N` stops immediately instead of respawning. */
        return (magnusd_child_exit_code == 2 || magnusd_child_exit_code == 127)
            ? 2 : 1;
    }
    magnusd_current_hash = magnus_config_hash(&config);
    magnusd_applied_at = time(NULL);
    magnus_strcopy_trunc(magnusd_last_action,
                         sizeof(magnusd_last_action), "start");
    magnus_strcopy_trunc(magnusd_last_result,
                         sizeof(magnusd_last_result), "ok");
    magnusd_audit("start", magnusd_current_hash, "ok", NULL);

    if (!magnusd_running) return magnusd_startup_abort();

    listener = magnusd_create_socket(magnusd_socket_path);
    if (listener < 0) {
        magnus_diag("magnusd: failed to create control socket '%s': %s\n",
                magnusd_socket_path, strerror(errno));
        magnusd_stop_all();
        return 1;
    }

    /* The supervision loop owns the signal from here on: a stop arriving
     * between the two skips the loop body entirely and falls straight
     * through to the teardown tail below (which also unlinks the control
     * socket this just bound -- the one thing magnusd_startup_abort()
     * must not be used for). */
    magnus_diag("magnusd: supervising pid=%d socket=%s\n",
            (int) magnusd_child_pid, magnusd_socket_path);

    {
        magnusd_ctl_client_t ctl_clients[MAGNUSD_CTL_MAX_CLIENTS] = {0};
        bool stop_requested = false;
        for (int i = 0; i < MAGNUSD_CTL_MAX_CLIENTS; i++)
            ctl_clients[i].fd = -1;

        while (magnusd_running && !stop_requested) {
            struct pollfd pfds[1 + MAGNUSD_CTL_MAX_CLIENTS] = {0};
            int slot_map[MAGNUSD_CTL_MAX_CLIENTS] = {0};
            int pfd_count = 0;
            long long now = magnusd_health_now_ms();
            int timeout_ms = MAGNUSD_POLL_TIMEOUT_MS;
            int ready = 0;

            pfds[pfd_count] = (struct pollfd) {
                .fd = listener, .events = POLLIN, .revents = 0 };
            pfd_count++;
            for (int i = 0; i < MAGNUSD_CTL_MAX_CLIENTS; i++) {
                if (ctl_clients[i].fd < 0) continue;
                long long remaining = ctl_clients[i].deadline_ms - now;
                if (remaining < 0) remaining = 0;
                if (remaining < timeout_ms) timeout_ms = (int) remaining;
                /* Capacity re-proved at the append (buffer class):
                 * pfds holds 1 + MAGNUSD_CTL_MAX_CLIENTS and
                 * slot_map holds MAGNUSD_CTL_MAX_CLIENTS. */
                if (pfd_count >= 1 + MAGNUSD_CTL_MAX_CLIENTS) break;
                if (pfd_count - 1 >= MAGNUSD_CTL_MAX_CLIENTS) break;
                slot_map[pfd_count - 1] = i;
                pfds[pfd_count] = (struct pollfd) {
                    .fd = ctl_clients[i].fd, .events = POLLIN, .revents = 0 };
                pfd_count++;
            }

            /* cycle1431 RT-111: as in the cells -- finish a cut
             * diagnostic line before this turn's wait, never waiting
             * for it. */
            magnus_diag_pump();
            ready = poll(pfds, (nfds_t) pfd_count, timeout_ms);
            if (!magnusd_running) break;

            if (ready > 0) {
                if ((pfds[0].revents & POLLIN) != 0)
                    magnusd_ctl_accept_round(listener, ctl_clients);
                for (int p = 1; p < pfd_count; p++) {
                    int idx = slot_map[p - 1];
                    if (idx < 0 || idx >= MAGNUSD_CTL_MAX_CLIENTS) continue;
                    if (!magnusd_running) break;
                    if (ctl_clients[idx].fd < 0 || pfds[p].revents == 0)
                        continue;
                    if (magnusd_ctl_service_slot(&ctl_clients[idx])) {
                        stop_requested = true;
                        break;
                    }
                }
            }
            if (stop_requested || !magnusd_running) break;

            now = magnusd_health_now_ms();
            for (int i = 0; i < MAGNUSD_CTL_MAX_CLIENTS; i++) {
                if (ctl_clients[i].fd >= 0 && now >= ctl_clients[i].deadline_ms) {
                    magnusd_ctl_send_and_close(ctl_clients[i].fd,
                                               "ERROR command timeout");
                    ctl_clients[i].fd = -1;
                }
            }

            magnusd_supervise_cells_once();
            if (!magnusd_running) break;

            if (magnusd_child_reaped) {
                magnusd_child_reaped = 0;
                /* Roadmap 5e-1: reap every already-exited child (cells,
                 * draining predecessor workers, or the active magnus child)
                 * before crash detection runs. */
                {
                    pid_t reaped = -1;
                    while ((reaped = waitpid(-1, NULL, WNOHANG)) > 0)
                        magnusd_note_reaped(reaped);
                }
                if (!magnusd_running) break;
                if (!magnusd_child_alive() && state == RUNNING) {
                    char *last_good = magnusd_read_file(magnusd_rollback_path);
                    magnusd_audit("supervise", magnusd_current_hash, "crashed",
                                  "child exited unexpectedly; restarting");
                    bool valid = last_good && matches(magnusd_rollback_path, magnusd_current_hash)
                        && magnusd_write_file_atomic(magnusd_config_path, last_good)
                        && matches(magnusd_config_path, magnusd_current_hash);
                    free(last_good);
                    last_good = NULL;
                    if (!magnusd_running) break;
                    if (valid && magnusd_spawn_child()
                        && magnusd_wait_healthy(MAGNUSD_STARTUP_HEALTH_TIMEOUT_MS)) {
                        magnusd_audit("supervise", magnusd_current_hash, "ok",
                                      "restarted after crash");
                    } else if (!magnusd_running) {
                        break;
                    } else {
                        state = DRAINED;
                        magnusd_stop_child();
                        magnusd_audit("supervise", magnusd_current_hash, "failed",
                                      "restart after crash did not become healthy");
                    }
                }
            }
        }

        for (int i = 0; i < MAGNUSD_CTL_MAX_CLIENTS; i++) {
            if (ctl_clients[i].fd >= 0
                && close(ctl_clients[i].fd) != 0)
                magnus_diag("magnusd: control client close: %s\n",
                            strerror(errno));
            ctl_clients[i].fd = -1;
        }
    }

    magnusd_stop_all();
    if (listener >= 0 && close(listener) != 0)
        magnus_diag("magnusd: control listener close: %s\n",
                    strerror(errno));
    listener = -1;
    if (unlink(magnusd_socket_path) != 0 && errno != ENOENT)
        magnus_diag("magnusd: unlink %s: %s\n", magnusd_socket_path,
                    strerror(errno));
    magnus_diag("magnusd: stopped\n");
    return 0;
}
