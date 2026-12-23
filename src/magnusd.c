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
#include "magnus_config.h"
#include "magnusd_protocol.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAGNUSD_STARTUP_HEALTH_TIMEOUT_MS 5000
#define MAGNUSD_RELOAD_HEALTH_TIMEOUT_MS 5000
#define MAGNUSD_HEALTH_POLL_INTERVAL_MS 200
#define MAGNUSD_POLL_TIMEOUT_MS 2000

static char magnusd_config_path[MAGNUS_CONFIG_PATH_MAX];
static char magnusd_rollback_path[MAGNUS_CONFIG_PATH_MAX];
static char magnusd_magnus_binary[MAGNUS_CONFIG_PATH_MAX];
static char magnusd_socket_path[MAGNUS_CONFIG_PATH_MAX];
/* Roadmap 5e-1 (zero-downtime binary upgrade): derived once, at
 * startup, from magnusd_socket_path -- passed to *every* child
 * magnusd_spawn_child() ever spawns (via --upgrade-socket) so a
 * running instance is always ready to hand its listener fd off to a
 * successor, and reused as the --inherit-fd source when
 * magnusd_upgrade() spawns that successor. See src/magnus.c's own
 * magnus_upgrade_listener/magnus_upgrade_receive_listener() doc
 * comments for the actual handoff mechanism this path is used for. */
static char magnusd_upgrade_socket_path[MAGNUS_CONFIG_PATH_MAX];
static char magnusd_audit_log_path[MAGNUS_CONFIG_PATH_MAX];
static pid_t magnusd_child_pid = -1;
/* Honeycomb phase 1 (log cell): a separate supervised process that
 * owns the access-log sink. magnusd derives its socket path from the
 * control socket ("<socket>.log"), spawns the cell (this same binary
 * re-executed with --log-cell), passes --log-socket to every magnus
 * child, respawns the cell if it dies, and enforces its memory
 * budget: warn at 12 MiB RSS, warn harder at 14, kill+respawn at 16.
 * The cell's whole job is recv() log batches and write() them to
 * stderr with a fixed buffer, so its RSS should never approach the
 * budget; the limits exist so a wedged/leaking cell is recycled
 * instead of growing into the data plane's memory. A dead cell never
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
    long long last_spawn_ms; /* respawn backoff (monotonic ms) */
    int beat_fd;
    long long progress_ms, checked_ms;
    long long killing_since_ms; /* 0 = not killing; else SIGKILL time */
} magnusd_cell_t;
static magnusd_cell_t magnusd_log_cell = { "log-cell", "--log-cell", "", -1, 0, 0, -1, 0, 0, 0 };
static magnusd_cell_t magnusd_dns_cell = { "dns-cell", "--dns-cell", "", -1, 0, 0, -1, 0, 0, 0 };
/* Honeycomb phase 2 (second half): the health cell executes active
 * health probes (connect / HTTP GET) on magnus's behalf; scheduling
 * and endpoint state stay in magnus, which dispatches one packet per
 * probe and applies the reply. A dead cell freezes active-health
 * state -- no false unhealthy, no blanket healthy. */
static magnusd_cell_t magnusd_health_cell = { "health-cell", "--health-cell", "", -1, 0, 0, -1, 0, 0, 0 };
static char magnusd_self_path[MAGNUS_CONFIG_PATH_MAX];
#define MAGNUSD_CELL_RSS_WARN_KB (12 * 1024)
#define MAGNUSD_CELL_RSS_HARD_KB (14 * 1024)
#define MAGNUSD_CELL_RSS_KILL_KB (16 * 1024)
static unsigned magnusd_port;
/* `--reuseport on|off` (default off): forwarded verbatim to every magnus
 * child this instance spawns, as that child's own `--reuseport` flag --
 * see src/magnus.c's magnus_reuseport doc comment for what it actually
 * does. magnusd itself still only ever supervises exactly one child; a
 * multi-core worker *pool* is N independently-supervised magnusd
 * instances that each pass --reuseport on and bind the same config
 * `port` (see magnusd_launcher_main() below, entered via --workers). */
static bool magnusd_reuseport;
/* `--rollback-path <path>` (optional; defaults to the existing
 * "<config>.last-good" derivation below when not given, so a plain
 * single-instance invocation is byte-for-byte unchanged). Exists only
 * so magnusd_launcher_main() can give each of the N sub-instances it
 * spawns its own distinct rollback file even though they all share one
 * --config path -- without this, two sub-instances reloading around the
 * same moment would race on the very same "<config>.last-good" file,
 * each stomping the other's own last-known-good snapshot. */
static char magnusd_rollback_path_arg[MAGNUS_CONFIG_PATH_MAX];
/* `--workers <n>|auto` (default 1, preserving today's single-child
 * behavior exactly): >1 diverts main() into magnusd_launcher_main()
 * instead of ever touching magnusd_child_pid/spawn_child/reload/upgrade
 * at all -- see that function's own doc comment for the full design. */
static int magnusd_workers = 1;
#define MAGNUSD_MAX_WORKERS 128
static uint64_t magnusd_current_hash;
static time_t magnusd_applied_at;
static char magnusd_last_action[16] = "none";
static char magnusd_last_result[16] = "none";
static volatile sig_atomic_t magnusd_running = 1;
static volatile sig_atomic_t magnusd_child_reaped;

static void
magnusd_signal_handler(int signal_number)
{
    if (signal_number == SIGCHLD) {
        magnusd_child_reaped = 1;
    } else {
        magnusd_running = 0;
    }
}

static void
magnusd_audit(const char *action, uint64_t config_hash, const char *result,
             const char *detail)
{
    FILE *file = fopen(magnusd_audit_log_path, "a");
    struct passwd *user;
    time_t now = time(NULL);
    if (file == NULL) return;
    user = getpwuid(getuid());
    fprintf(file, "ts=%lld actor=%s action=%s config_hash=%016llx result=%s",
            (long long) now, user != NULL ? user->pw_name : "unknown", action,
            (unsigned long long) config_hash, result);
    if (detail != NULL && detail[0] != '\0') fprintf(file, " detail=\"%s\"", detail);
    fprintf(file, "\n");
    fclose(file);
}

static char *
magnusd_read_file(const char *path)
{
    FILE *file = fopen(path, "r");
    char *buffer;
    long size;
    if (file == NULL) return NULL;
    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return NULL; }
    size = ftell(file);
    if (size < 0 || fseek(file, 0, SEEK_SET) != 0) { fclose(file); return NULL; }
    buffer = malloc((size_t) size + 1);
    if (buffer == NULL) { fclose(file); return NULL; }
    if (size > 0 && fread(buffer, 1, (size_t) size, file) != (size_t) size) {
        free(buffer);
        fclose(file);
        return NULL;
    }
    buffer[size] = '\0';
    fclose(file);
    return buffer;
}

static bool
magnusd_write_file_atomic(const char *path, const char *content)
{
    char tmp_path[MAGNUS_CONFIG_PATH_MAX + 16];
    int fd;
    FILE *file;
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp-XXXXXX", path)
        >= (int) sizeof(tmp_path)) return false;
    fd = mkstemp(tmp_path);
    if (fd < 0) return false;
    file = fdopen(fd, "w");
    if (file == NULL) {
        close(fd);
        unlink(tmp_path);
        return false;
    }
    if (fputs(content, file) == EOF || fflush(file) != 0) {
        fclose(file);
        unlink(tmp_path);
        return false;
    }
    fclose(file);
    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return false;
    }
    return true;
}

static bool
magnusd_check_health(unsigned port, int timeout_ms)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {0};
    struct timeval timeout;
    static const char request[] =
        "GET /healthz HTTP/1.0\r\nHost: magnusd\r\nConnection: close\r\n\r\n";
    char response[64];
    ssize_t received;
    bool ok = false;

    if (fd < 0) return false;
    timeout.tv_sec = timeout_ms / 1000;
    timeout.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t) port);
    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    if (connect(fd, (struct sockaddr *) &address, sizeof(address)) == 0
        && send(fd, request, strlen(request), MSG_NOSIGNAL) > 0) {
        received = recv(fd, response, sizeof(response) - 1, 0);
        if (received > 0) {
            response[received] = '\0';
            ok = strncmp(response, "HTTP/1.1 200", 12) == 0
                || strncmp(response, "HTTP/1.0 200", 12) == 0;
        }
    }
    close(fd);
    return ok;
}

static bool
magnusd_child_alive(void)
{
    int status;
    pid_t result;
    if (magnusd_child_pid <= 0) return false;
    result = waitpid(magnusd_child_pid, &status, WNOHANG);
    /* result == pid: reaped it just now, it exited. result < 0 (ECHILD in
     * particular): nothing to wait for -- most likely already reaped out
     * from under us, e.g. if SIGCHLD's disposition was inherited as
     * SIG_IGN, which makes the kernel auto-reap on exit and turns every
     * later waitpid() into ECHILD instead of ever reporting the exit
     * status. Either way the child is gone; only a genuine "still
     * running" (result == 0) counts as alive. */
    if (result == magnusd_child_pid || result < 0) {
        magnusd_child_pid = -1;
        return false;
    }
    return true;
}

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
    struct timespec started;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &started);
    for (;;) {
        if (!magnusd_child_alive()) return false;
        if (magnusd_check_health(magnusd_port, MAGNUSD_HEALTH_POLL_INTERVAL_MS))
            return true;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if ((now.tv_sec - started.tv_sec) * 1000
            + (now.tv_nsec - started.tv_nsec) / 1000000 >= total_timeout_ms)
            return false;
        usleep((useconds_t) MAGNUSD_HEALTH_POLL_INTERVAL_MS * 1000);
    }
}

/* fd the child dup2()s its inherited ready-pipe write end to before
 * exec -- see magnus_ready_fd's own doc comment (src/magnus.c) for
 * what it signals and why. dup2()'s own POSIX guarantee that the
 * *resulting* descriptor never carries FD_CLOEXEC (regardless of
 * whether the source fd did) is what lets this survive the exec()
 * call right after it without any extra fcntl() dance. */
#define MAGNUSD_CHILD_READY_FD 3

/* Roadmap 5e-1: every spawned child always gets --upgrade-socket (see
 * that global's own doc comment) -- an ordinary reload/restart never
 * uses it for anything (nothing ever connects to it unless a real
 * UPGRADE later asks the child to hand its fd off), so this is a pure
 * capability grant with no behavior change for every other spawn
 * reason this function already serves. `binary` and `inherit_from`
 * let magnusd_upgrade() below reuse this same helper for its own,
 * different kind of spawn (a possibly-different binary path, and a
 * source to receive the listener fd from instead of binding fresh);
 * `ready_write_fd` (-1 for every ordinary caller) is the write end of
 * a pipe only magnusd_upgrade() creates -- see its own doc comment for
 * why an upgrade's own health confirmation needs this and plain
 * start/reload do not. */
/* The log cell itself (magnusd --log-cell <path>): binds the Unix
 * SOCK_SEQPACKET socket magnus connects to, accepts up to a handful
 * of concurrent magnus generations (zero-downtime upgrade overlaps
 * two), and writes every received batch to stderr verbatim. Fixed
 * buffers only, no allocation in the loop: this process is the
 * 12/14/16 MiB budget's whole point. A stalled stderr blocks here --
 * that is the isolation working as intended; magnus drops and counts
 * instead of stalling. */
#define MAGNUSD_LOG_CELL_MAX_CLIENTS 8
#define MAGNUSD_LOG_CELL_BUFFER 8192

static void magnusd_ensure_standard_fds(void);

static int magnusd_beat_fd = -1;

static long long
magnusd_watch_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void
magnusd_beat(void)
{
    static long long next;
    if (magnusd_beat_fd < 0) return;
    long long now = magnusd_watch_ms();
    if (now < 0) { /* clock broken: beat anyway, never look wedged */
        (void) send(magnusd_beat_fd, ".", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
        return;
    }
    if (now >= next
        && send(magnusd_beat_fd, ".", 1, MSG_DONTWAIT | MSG_NOSIGNAL) == 1)
        next = now + 1000;
}

static int
magnusd_log_cell_main(const char *path)
{
    int listener;
    int clients[MAGNUSD_LOG_CELL_MAX_CLIENTS];
    char buffer[MAGNUSD_LOG_CELL_BUFFER];

    magnusd_ensure_standard_fds();
    signal(SIGPIPE, SIG_IGN);
    listener = magnus_cell_listen(path);
    if (listener < 0) return errno == ENAMETOOLONG ? 2 : 1;
    for (int i = 0; i < MAGNUSD_LOG_CELL_MAX_CLIENTS; i++) clients[i] = -1;
    fprintf(stderr, "magnusd: log cell listening on %s\n", path);
    for (;;) {
        struct pollfd poll_fds[MAGNUSD_LOG_CELL_MAX_CLIENTS + 1];
        int ready;
        poll_fds[0] = (struct pollfd) { .fd = listener, .events = POLLIN };
        for (int i = 0; i < MAGNUSD_LOG_CELL_MAX_CLIENTS; i++)
            poll_fds[i + 1] = (struct pollfd) {
                .fd = clients[i], .events = POLLIN };
        magnusd_beat();
        ready = poll(poll_fds, MAGNUSD_LOG_CELL_MAX_CLIENTS + 1, 1000);
        if (ready < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        if ((poll_fds[0].revents & POLLIN) != 0)
            (void) magnus_cell_accept(listener, clients,
                                      MAGNUSD_LOG_CELL_MAX_CLIENTS, false);
        for (int i = 0; i < MAGNUSD_LOG_CELL_MAX_CLIENTS; i++) {
            ssize_t received;
            if (clients[i] < 0 || poll_fds[i + 1].revents == 0) continue;
            magnusd_beat();
            received = recv(clients[i], buffer, sizeof(buffer), 0);
            if (received <= 0) {
                close(clients[i]);
                clients[i] = -1;
                continue;
            }
            {
                size_t offset = 0;
                while (offset < (size_t) received) {
                    /* A stalled stderr sink is this cell's designed
                     * isolation state, not a wedge: wait for POLLOUT
                     * in 1s slices and keep beating, so the watchdog
                     * only fires on a loop that truly stopped. The
                     * buffered batch survives until the sink drains
                     * instead of being discarded by a kill cycle. */
                    struct pollfd sink = { .fd = STDERR_FILENO,
                                           .events = POLLOUT };
                    ssize_t written;
                    magnusd_beat();
                    if (poll(&sink, 1, 1000) == 0) continue;
                    written = write(STDERR_FILENO, buffer + offset,
                                    (size_t) received - offset);
                    if (written > 0) {
                        offset += (size_t) written;
                    } else if (written < 0 && errno == EINTR) {
                        continue;
                    } else {
                        break; /* sink gone; drop the rest of the batch */
                    }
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
 * <address|->". The seq lets magnus discard a late reply to a request
 * it already timed out and retried. Fixed buffers, no allocation in
 * the loop, same 12/14/16 MiB budget as the log cell. */
#define MAGNUSD_DNS_CELL_MAX_CLIENTS 8

static int
magnusd_dns_cell_main(const char *path)
{
    int listener;
    int clients[MAGNUSD_DNS_CELL_MAX_CLIENTS];
    char buffer[512];

    magnusd_ensure_standard_fds();
    signal(SIGPIPE, SIG_IGN);
    listener = magnus_cell_listen(path);
    if (listener < 0) return errno == ENAMETOOLONG ? 2 : 1;
    for (int i = 0; i < MAGNUSD_DNS_CELL_MAX_CLIENTS; i++) clients[i] = -1;
    fprintf(stderr, "magnusd: dns cell listening on %s\n", path);
    for (;;) {
        struct pollfd poll_fds[MAGNUSD_DNS_CELL_MAX_CLIENTS + 1];
        int ready;
        poll_fds[0] = (struct pollfd) { .fd = listener, .events = POLLIN };
        for (int i = 0; i < MAGNUSD_DNS_CELL_MAX_CLIENTS; i++)
            poll_fds[i + 1] = (struct pollfd) {
                .fd = clients[i], .events = POLLIN };
        magnusd_beat();
        ready = poll(poll_fds, MAGNUSD_DNS_CELL_MAX_CLIENTS + 1, 1000);
        if (ready < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        if ((poll_fds[0].revents & POLLIN) != 0)
            (void) magnus_cell_accept(listener, clients,
                                      MAGNUSD_DNS_CELL_MAX_CLIENTS, true);
        for (int i = 0; i < MAGNUSD_DNS_CELL_MAX_CLIENTS; i++) {
            ssize_t received;
            unsigned long long seq;
            size_t token;
            char hostname[256];
            char reply[128];
            char resolved[16] = "-";
            int ok = 0;
            int reply_length;
            if (clients[i] < 0 || poll_fds[i + 1].revents == 0) continue;
            magnusd_beat();
            received = recv(clients[i], buffer, sizeof(buffer) - 1, 0);
            if (received <= 0) {
                if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                    continue;
                close(clients[i]);
                clients[i] = -1;
                continue;
            }
            buffer[received] = '\0';
            if (sscanf(buffer, "%llu %zu %255s", &seq, &token, hostname) != 3)
                continue;
            /* Only ever hand getaddrinfo() a plain hostname: the sole
             * legitimate sender is magnus itself, but a socket file is
             * reachable by anything with filesystem access to it. */
            bool valid = hostname[0] != '\0';
            for (const char *c = hostname; *c != '\0'; c++) {
                if (!isalnum((unsigned char) *c) && *c != '-' && *c != '.'
                    && *c != '_')
                    valid = false;
            }
            if (valid) {
                struct addrinfo hints;
                struct addrinfo *result = NULL;
                memset(&hints, 0, sizeof(hints));
                hints.ai_family = AF_INET;
                hints.ai_socktype = SOCK_STREAM;
                if (getaddrinfo(hostname, NULL, &hints, &result) == 0
                    && result != NULL) {
                    const struct sockaddr_in *sin =
                        (const struct sockaddr_in *)
                        (const void *) result->ai_addr;
                    if (inet_ntop(AF_INET, &sin->sin_addr, resolved,
                                  sizeof(resolved)) != NULL)
                        ok = 1;
                    freeaddrinfo(result);
                }
            }
            reply_length = snprintf(reply, sizeof(reply), "%llu %zu %d %s",
                                    seq, token, ok, ok ? resolved : "-");
            if (reply_length > 0)
                (void) send(clients[i], reply, (size_t) reply_length,
                            MSG_NOSIGNAL);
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
 * The seq lets magnus discard a late reply to a probe it already gave
 * up on. Probes run concurrently (non-blocking, one poll loop) up to a
 * fixed table; a full table drops the request silently (the
 * caller freezes state) rather than answering a false ok=0. Fixed buffers, no
 * allocation in the loop, same 12/14/16 MiB budget as the other cells.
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
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void
magnusd_health_reply(magnusd_health_probe_t *probe, int ok, unsigned status)
{
    char reply[96];
    int length = snprintf(reply, sizeof(reply), "%llu %d %zu %d %u",
                          probe->seq, probe->cluster, probe->index, ok,
                          status);
    if (length > 0)
        (void) send(probe->client_fd, reply, (size_t) length, MSG_NOSIGNAL);
    /* A failed reply send (magnus gone, buffer full) is dropped: the
     * caller's own deadline expires and it freezes state instead of
     * applying a result it never saw. */
}

static void
magnusd_health_finish(magnusd_health_probe_t *probe, int ok, unsigned status)
{
    magnusd_health_reply(probe, ok, status);
    close(probe->fd);
    probe->fd = -1;
}

/* Same status-line rule as magnus.c's magnus_health_parse_status():
 * success is knowable once one byte past a well-formed 3-digit code
 * has arrived. Returns 1 parsed, 0 need more, -1 malformed. */
static int
magnusd_health_parse_status(const char *response, size_t length,
                            unsigned *out_status)
{
    const char *limit = response + length;
    const char *space;
    const char *digits;
    const char *cursor;
    if (length < 12) return 0;
    if (strncmp(response, "HTTP/1.", 7) != 0) return -1;
    space = memchr(response, ' ', length);
    if (space == NULL) return -1;
    digits = space + 1;
    cursor = digits;
    while (cursor < limit && isdigit((unsigned char) *cursor)) cursor++;
    if (cursor >= limit) return 0;
    if ((size_t) (cursor - digits) != 3) return -1;
    *out_status = (unsigned) strtoul(digits, NULL, 10);
    return 1;
}

static void
magnusd_health_probe_advance(magnusd_health_probe_t *probe)
{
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
            probe->request_sent += (size_t) written;
        }
        probe->stage = 2;
    }
    if (probe->stage == 2) {
        for (;;) {
            ssize_t received;
            unsigned status = 0;
            int parsed;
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
    int listener;
    int clients[MAGNUSD_HEALTH_CELL_MAX_CLIENTS];
    static magnusd_health_probe_t probes[MAGNUSD_HEALTH_CELL_MAX_PROBES];
    /* Per-slot generation, bumped on every allocation. A poll
     * snapshot records the generation it described; if the slot was
     * freed and recycled during client handling (same slot, and the
     * freed fd number reused by the new probe socket), the
     * generation mismatch is what stops the stale revents from
     * advancing a still-connecting probe -- fd equality alone
     * cannot, because the fd number is exactly what gets reused. */
    static unsigned long long probe_generation[MAGNUSD_HEALTH_CELL_MAX_PROBES];
    char buffer[768];

    magnusd_ensure_standard_fds();
    signal(SIGPIPE, SIG_IGN);
    listener = magnus_cell_listen(path);
    if (listener < 0) return errno == ENAMETOOLONG ? 2 : 1;
    for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_CLIENTS; i++) clients[i] = -1;
    for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_PROBES; i++) probes[i].fd = -1;
    fprintf(stderr, "magnusd: health cell listening on %s\n", path);
    for (;;) {
        struct pollfd poll_fds[1 + MAGNUSD_HEALTH_CELL_MAX_CLIENTS
                               + MAGNUSD_HEALTH_CELL_MAX_PROBES];
        int probe_slot[MAGNUSD_HEALTH_CELL_MAX_PROBES];
        unsigned long long probe_slot_generation[MAGNUSD_HEALTH_CELL_MAX_PROBES];
        int poll_count = 0;
        int ready;
        long long now = magnusd_health_now_ms();
        int timeout_ms = 1000;

        poll_fds[poll_count++] = (struct pollfd) {
            .fd = listener, .events = POLLIN };
        for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_CLIENTS; i++)
            poll_fds[poll_count++] = (struct pollfd) {
                .fd = clients[i], .events = POLLIN };
        for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_PROBES; i++) {
            long long remaining;
            probe_slot[i] = -1;
            if (probes[i].fd < 0) continue;
            remaining = probes[i].deadline_ms - now;
            if (remaining < timeout_ms)
                timeout_ms = remaining > 0 ? (int) remaining : 0;
            probe_slot[i] = poll_count;
            probe_slot_generation[i] = probe_generation[i];
            poll_fds[poll_count++] = (struct pollfd) {
                .fd = probes[i].fd,
                .events = (short) (probes[i].stage == 2 ? POLLIN : POLLOUT) };
        }
        magnusd_beat();
        ready = poll(poll_fds, (nfds_t) poll_count, timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        now = magnusd_health_now_ms();
        if ((poll_fds[0].revents & POLLIN) != 0)
            (void) magnus_cell_accept(listener, clients,
                                      MAGNUSD_HEALTH_CELL_MAX_CLIENTS, true);
        for (int i = 0; i < MAGNUSD_HEALTH_CELL_MAX_CLIENTS; i++) {
            ssize_t received;
            unsigned long long seq;
            int cluster, mode;
            size_t index;
            char target[64];
            char probe_path[256];
            unsigned port, timeout, expected;
            magnusd_health_probe_t *probe = NULL;
            struct sockaddr_in target_address;
            int fd, result, request_length;
            if (clients[i] < 0
                || poll_fds[1 + i].revents == 0) continue;
            magnusd_beat();
            received = recv(clients[i], buffer, sizeof(buffer) - 1, 0);
            if (received <= 0) {
                if (received < 0
                    && (errno == EAGAIN || errno == EWOULDBLOCK))
                    continue;
                /* magnus generation gone: cancel its probes so a
                 * reply can never land on a recycled client fd. */
                for (int p = 0; p < MAGNUSD_HEALTH_CELL_MAX_PROBES; p++) {
                    if (probes[p].fd >= 0
                        && probes[p].client_fd == clients[i]) {
                        close(probes[p].fd);
                        probes[p].fd = -1;
                    }
                }
                close(clients[i]);
                clients[i] = -1;
                continue;
            }
            buffer[received] = '\0';
            if (sscanf(buffer, "%llu %d %zu %d %63s %u %u %u %255s",
                       &seq, &cluster, &index, &mode, target, &port,
                       &timeout, &expected, probe_path) != 9)
                continue;
            /* Only ever probe a plain IPv4 literal with a plain path:
             * the sole legitimate sender is magnus itself, but a
             * socket file is reachable by anything with filesystem
             * access to it, and this cell must not become a generic
             * connect/GET oracle. */
            memset(&target_address, 0, sizeof(target_address));
            target_address.sin_family = AF_INET;
            /* The path rule applies to mode 1 only: mode 0 (TCP
             * connect, gRPC/stream clusters) legitimately sends "-"
             * as its path field, and rejecting it here answered a
             * well-formed ok=0 that magnus applied as a real probe
             * failure -- every gRPC/stream endpoint under magnusd
             * was permanently false-unhealthy. A validation failure
             * now drops silently (freeze), like the full-table and
             * socket() paths below: it can only mean a version or
             * expectation mismatch between magnus and this cell,
             * never that the endpoint is down, so it must not be
             * reported as ok=0. */
            if ((mode != 0 && mode != 1) || port == 0 || port > 65535
                || inet_pton(AF_INET, target,
                             &target_address.sin_addr) != 1
                || (mode == 1 && (probe_path[0] != '/'
                                  || strchr(probe_path, ' ') != NULL)))
                continue;
            if (timeout < 100) timeout = 100;
            /* Match the config range (1..3600 s): clamping to 30 s
             * made the cell answer ok=0 inside magnus's own
             * timeout+2 s grace for any slower-but-healthy backend
             * configured above 30 s, a false unhealthy standalone
             * mode never produced. */
            if (timeout > 3600000) timeout = 3600000;
            for (int p = 0; p < MAGNUSD_HEALTH_CELL_MAX_PROBES; p++) {
                if (probes[p].fd < 0) { probe = &probes[p]; break; }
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
            target_address.sin_port = htons((uint16_t) port);
            probe_generation[probe - probes]++;
            memset(probe, 0, sizeof(*probe));
            probe->fd = fd;
            probe->client_fd = clients[i];
            probe->seq = seq;
            probe->cluster = cluster;
            probe->index = index;
            probe->mode = mode;
            probe->stage = 0;
            probe->expected_status = expected;
            probe->deadline_ms = now + timeout;
            strcpy(probe->address, target);
            if (mode == 1) {
                request_length = snprintf(probe->request,
                    sizeof(probe->request),
                    "GET %s HTTP/1.1\r\nHost: %s\r\n"
                    "User-Agent: magnus-health-check/1\r\n"
                    "Connection: close\r\n\r\n", probe_path, target);
                if (request_length <= 0
                    || (size_t) request_length >= sizeof(probe->request)) {
                    /* Truncated request: never send a partial probe
                     * and then report its silence as ok=0. Drop
                     * silently (freeze), as with validation above. */
                    close(fd);
                    probe->fd = -1;
                    continue;
                }
                probe->request_length = (size_t) request_length;
            }
            result = connect(fd, (struct sockaddr *) &target_address,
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
                && probe_slot_generation[i] == probe_generation[i]
                && poll_fds[probe_slot[i]].fd == probes[i].fd
                && poll_fds[probe_slot[i]].revents != 0)
                magnusd_health_probe_advance(&probes[i]);
        }
    }
}

static bool
magnusd_spawn_cell(magnusd_cell_t *cell)
{
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) < 0)
        return false;
    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(pair[0]);
        close(pair[1]);
        errno = saved;
        return false;
    }
    if (pid == 0) {
        char fd_arg[32];
        if (fcntl(pair[1], F_SETFD, 0) < 0) _exit(127);
        snprintf(fd_arg, sizeof(fd_arg), "%d", pair[1]);
        struct rlimit limit = { .rlim_cur = 64 * 1024 * 1024,
                                .rlim_max = 64 * 1024 * 1024 };
        /* Backstop only: RLIMIT_AS counts mappings, not RSS, so it
         * sits well above the 16 MiB RSS kill threshold magnusd
         * itself enforces -- it exists to stop a runaway allocation
         * loop from taking the host down between RSS polls. */
        setrlimit(RLIMIT_AS, &limit);
        execlp(magnusd_self_path, magnusd_self_path, cell->flag,
               cell->socket_path, fd_arg, (char *) NULL);
        _exit(127);
    }
    close(pair[1]);
    cell->beat_fd = pair[0];
    cell->progress_ms = cell->checked_ms = magnusd_watch_ms();
    cell->killing_since_ms = 0;
    cell->pid = pid;
    cell->rss_warned = 0;
    cell->last_spawn_ms = magnusd_watch_ms();
    return true;
}

static long
magnusd_process_rss_kb(pid_t pid)
{
    char path[64];
    char line[256];
    FILE *file;
    long rss = -1;
    snprintf(path, sizeof(path), "/proc/%d/status", (int) pid);
    file = fopen(path, "r");
    if (file == NULL) return -1;
    while (fgets(line, sizeof(line), file) != NULL) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            rss = strtol(line + 6, NULL, 10);
            break;
        }
    }
    fclose(file);
    return rss;
}

static void
magnusd_close_beat(magnusd_cell_t *cell)
{
    if (cell->beat_fd >= 0) close(cell->beat_fd);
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
    char beats[256];
    long long now = magnusd_watch_ms();
    long long limit = cell == &magnusd_dns_cell ? 60000 : 15000;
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
    if (kill(cell->pid, SIGKILL) == 0) {
        fprintf(stderr, "magnusd: %s pid=%d killed: %s\n",
                cell->name, (int) cell->pid, reason);
        magnusd_audit(cell->name, magnusd_current_hash, "killed", reason);
        if (cell->killing_since_ms == 0)
            cell->killing_since_ms = magnusd_watch_ms();
    } else {
        fprintf(stderr, "magnusd: %s pid=%d kill failed: %s (%s)\n",
                cell->name, (int) cell->pid, strerror(errno), reason);
        magnusd_audit(cell->name, magnusd_current_hash, "failed", reason);
    }
}

/* The generic waitpid(-1) reap in the main loop can reap a cell
 * behind the supervisor's back; clear its state immediately so a
 * stale pid is never signalled or RSS-polled (pid reuse could make
 * that a different, healthy cell). */
static void
magnusd_note_reaped(pid_t pid)
{
    magnusd_cell_t *cells[] = { &magnusd_log_cell, &magnusd_dns_cell,
                                &magnusd_health_cell };
    for (size_t i = 0; i < sizeof(cells) / sizeof(cells[0]); i++) {
        if (cells[i]->pid == pid) {
            magnusd_close_beat(cells[i]);
            cells[i]->pid = -1;
            cells[i]->killing_since_ms = 0;
        }
    }
}

/* One supervision tick for a cell, called from the main loop: respawn
 * if dead, enforce the 12/14/16 MiB RSS budget if alive. */
static void
magnusd_supervise_cell(magnusd_cell_t *cell)
{
    long rss;
    if (cell->pid > 0) {
        int status;
        pid_t result = waitpid(cell->pid, &status, WNOHANG);
        if (result < 0 && errno != ECHILD) return;
        if (result == cell->pid || result < 0) {
            magnusd_close_beat(cell);
            cell->pid = -1;
        }
    }
    if (cell->pid <= 0) {
        /* Backoff: a cell that exits instantly (bad socket path,
         * broken binary) must not fork-storm -- SIGCHLD wakes the
         * poll loop immediately, so without this the respawn rate
         * is unbounded and the audit log floods with it. One
         * respawn attempt per second per cell is plenty: magnus
         * reconnects on the same 1-second throttle. */
        if (magnusd_watch_ms() - cell->last_spawn_ms < 1000) return;
        if (magnusd_spawn_cell(cell)) {
            fprintf(stderr, "magnusd: %s (re)spawned pid=%d\n",
                    cell->name, (int) cell->pid);
            magnusd_audit(cell->name, magnusd_current_hash, "ok",
                          "respawned");
        } else {
            fprintf(stderr, "magnusd: %s spawn failed: %s\n",
                    cell->name, strerror(errno));
        }
        return;
    }
    if (cell->killing_since_ms != 0) {
        /* SIGKILL sent but not yet reaped (e.g. D state): do not
         * latch forever -- re-kill and re-report every 10s so the
         * cell is never silently abandoned. */
        long long now = magnusd_watch_ms();
        if (now - cell->killing_since_ms >= 10000) {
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
        fprintf(stderr, "magnusd: %s rss=%ldkB over %dkB budget; "
                        "killing for respawn\n",
                cell->name, rss, MAGNUSD_CELL_RSS_KILL_KB);
        magnusd_kill_cell(cell, "rss over 16MiB budget");
    } else if (rss >= MAGNUSD_CELL_RSS_HARD_KB
               && cell->rss_warned < 14) {
        cell->rss_warned = 14;
        fprintf(stderr, "magnusd: %s rss=%ldkB over %dkB hard "
                        "threshold\n", cell->name, rss,
                MAGNUSD_CELL_RSS_HARD_KB);
        magnusd_audit(cell->name, magnusd_current_hash, "warn",
                      "rss over 14MiB");
    } else if (rss >= MAGNUSD_CELL_RSS_WARN_KB
               && cell->rss_warned < 12) {
        cell->rss_warned = 12;
        fprintf(stderr, "magnusd: %s rss=%ldkB over %dkB warn "
                        "threshold\n", cell->name, rss,
                MAGNUSD_CELL_RSS_WARN_KB);
        magnusd_audit(cell->name, magnusd_current_hash, "warn",
                      "rss over 12MiB");
    }
}

static void
magnusd_stop_cell(magnusd_cell_t *cell)
{
    magnusd_close_beat(cell);
    if (cell->pid <= 0) return;
    kill(cell->pid, SIGTERM);
    for (int attempt = 0; attempt < 25; attempt++) {
        int status;
        if (waitpid(cell->pid, &status, WNOHANG) == cell->pid) {
            cell->pid = -1;
            unlink(cell->socket_path);
            return;
        }
        usleep(100000);
    }
    kill(cell->pid, SIGKILL);
    waitpid(cell->pid, NULL, 0);
    cell->pid = -1;
    unlink(cell->socket_path);
}

static bool
magnusd_spawn_child_from(const char *binary, const char *inherit_from,
                         int ready_write_fd)
{
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        /* Built as an argv[] + execv() rather than a fixed execl() call
         * so the reuseport-or-not/inherit-or-not/ready-fd-or-not
         * combinations do not multiply into separate execl() call
         * sites -- adding --reuseport here as a fourth independent
         * on/off axis would otherwise have doubled the three existing
         * execl() variants into six. */
        const char *args[20];
        int argi = 0;
        char ready_fd_text[16];
        args[argi++] = binary;
        args[argi++] = "--config";
        args[argi++] = magnusd_config_path;
        args[argi++] = "--upgrade-socket";
        args[argi++] = magnusd_upgrade_socket_path;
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
            if (ready_write_fd >= 0) {
                if (dup2(ready_write_fd, MAGNUSD_CHILD_READY_FD) < 0)
                    _exit(127);
                snprintf(ready_fd_text, sizeof(ready_fd_text), "%d",
                        MAGNUSD_CHILD_READY_FD);
                args[argi++] = "--ready-fd";
                args[argi++] = ready_fd_text;
            }
        }
        if (magnusd_reuseport) {
            args[argi++] = "--reuseport";
            args[argi++] = "on";
        }
        args[argi] = NULL;
        execv(binary, (char * const *) args);
        _exit(127);
    }
    magnusd_child_pid = pid;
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
    if (magnusd_child_pid <= 0) return;
    kill(magnusd_child_pid, SIGTERM);
    for (int attempt = 0; attempt < 25; attempt++) {
        int status;
        if (waitpid(magnusd_child_pid, &status, WNOHANG) == magnusd_child_pid) {
            magnusd_child_pid = -1;
            return;
        }
        usleep(100000);
    }
    kill(magnusd_child_pid, SIGKILL);
    waitpid(magnusd_child_pid, NULL, 0);
    magnusd_child_pid = -1;
}

/* Re-validates whatever is currently at magnusd_config_path and, if valid,
 * applies it: SIGHUPs the running child (or spawns one if it is not
 * currently alive) and waits for the post-apply health check. On any
 * failure -- invalid config, health check timeout, or the child not
 * surviving -- reverts magnusd_config_path back to the last known good
 * content and, if the child died, restarts it from that reverted config.
 * Always logs the outcome to the audit log. Writes a short human-readable
 * result into `response` (protocol response line, without the trailing
 * newline). */
static void
magnusd_reload(char *response, size_t response_capacity)
{
    magnus_config_t config;
    char error[192];
    char *previous_content;

    if (magnus_config_load(magnusd_config_path, &config, error, sizeof(error))
        != MAGNUS_CONFIG_OK) {
        magnusd_audit("reload", 0, "rejected", error);
        snprintf(response, response_capacity, "REJECTED %s", error);
        return;
    }
    if (config.port != magnusd_port) {
        magnusd_audit("reload", magnus_config_hash(&config), "rejected",
                      "port change requires magnusd restart");
        snprintf(response, response_capacity, "REJECTED port change "
                "requires a magnusd restart (running on %u)", magnusd_port);
        return;
    }

    previous_content = magnusd_read_file(magnusd_rollback_path);
    if (previous_content == NULL) previous_content = strdup("");

    if (magnusd_child_alive()) {
        kill(magnusd_child_pid, SIGHUP);
    } else if (!magnusd_spawn_child()) {
        magnusd_audit("reload", magnus_config_hash(&config), "rejected",
                      "failed to spawn magnus");
        snprintf(response, response_capacity, "REJECTED failed to spawn magnus");
        free(previous_content);
        return;
    }

    if (magnusd_wait_healthy(MAGNUSD_RELOAD_HEALTH_TIMEOUT_MS)) {
        uint64_t hash = magnus_config_hash(&config);
        magnusd_write_file_atomic(magnusd_rollback_path, "");
        {
            char *current = magnusd_read_file(magnusd_config_path);
            if (current != NULL) {
                magnusd_write_file_atomic(magnusd_rollback_path, current);
                free(current);
            }
        }
        magnusd_current_hash = hash;
        magnusd_applied_at = time(NULL);
        strcpy(magnusd_last_action, "reload");
        strcpy(magnusd_last_result, "ok");
        magnusd_audit("reload", hash, "ok", NULL);
        snprintf(response, response_capacity, "OK %016llx",
                (unsigned long long) hash);
        free(previous_content);
        return;
    }

    /* health check failed: revert the file, and if the child did not
     * survive the attempt, restart it from the reverted (last-good)
     * config so the data plane keeps serving. */
    magnusd_write_file_atomic(magnusd_config_path, previous_content);
    free(previous_content);
    if (!magnusd_child_alive()) {
        magnusd_spawn_child();
        magnusd_wait_healthy(MAGNUSD_RELOAD_HEALTH_TIMEOUT_MS);
    }
    strcpy(magnusd_last_action, "reload");
    strcpy(magnusd_last_result, "rolled_back");
    magnusd_audit("reload", magnus_config_hash(&config), "rolled_back",
                  "post-apply health check failed");
    snprintf(response, response_capacity,
            "ROLLED_BACK post-apply health check failed");
}

/* Roadmap 5d-1 (Runtime API expansion): tells the running magnus child
 * to stop accepting new client connections (SIGUSR1) while continuing
 * to serve every connection already in flight -- see magnusd_protocol.h's
 * own MAGNUSD_CMD_DRAIN doc comment for how this differs from RELOAD/
 * SHUTDOWN. Fire-and-forget from magnusd's own side: whether/how many
 * connections are still in flight is the data plane's own concern to
 * report (via /healthz turning 503 and the new magnus_draining /metrics
 * gauge, src/magnus.c), not anything magnusd itself tracks -- the same
 * "magnusd supervises the process, the process reports its own traffic
 * state" division magnusd_reload()'s own post-apply health check
 * already has. A no-op (still reports OK) if the child is not alive at
 * all -- draining a process that is not running is trivially already
 * true, the same reasoning magnusd_reload()'s own child-not-alive
 * branch spawns fresh rather than treating as an error. */
/* Roadmap 5e-1: polls the read end of the readiness pipe magnusd_
 * upgrade() below creates for exactly this one spawn attempt, until
 * either the new child writes its one ready byte (true), the pipe
 * hits EOF because the child's own copy of the write end already
 * closed without ever writing -- crashed, exited, or exec() itself
 * failed, all indistinguishable here and all equally "not ready"
 * (false) -- or `timeout_ms` elapses with neither (false). This is
 * what actually solves the problem magnusd_wait_healthy()'s own
 * shared-port /healthz poll cannot during an upgrade specifically: a
 * pipe only one specific child ever holds the write end of is
 * unambiguous about *which* process answered, where the port is not
 * (see magnus_ready_fd's own doc comment, src/magnus.c, for the real
 * bug this codebase found and fixed by adding it). */
static bool
magnusd_wait_ready_pipe(int read_fd, int timeout_ms)
{
    struct pollfd poll_fd = { .fd = read_fd, .events = POLLIN, .revents = 0 };
    int ready = poll(&poll_fd, 1, timeout_ms);
    char byte;
    ssize_t n;
    if (ready <= 0) return false;
    n = read(read_fd, &byte, 1);
    return n == 1;
}

/* Roadmap 5e-1 (zero-downtime binary upgrade): replaces the running
 * magnus child with a fresh process -- `binary_arg` (possibly a new
 * build at a different path; empty means "the currently configured
 * binary path, re-executed") inheriting the live listener fd from the
 * still-running old child via src/magnus.c's own --upgrade-socket/
 * --inherit-fd handoff, rather than binding a brand-new socket of its
 * own. Never touches the old child until the new one is *proven*
 * healthy -- via a dedicated readiness pipe (magnusd_wait_ready_pipe()
 * above) unique to this one spawn attempt, NOT magnusd_reload()'s own
 * shared-port magnusd_wait_healthy(), which cannot safely disambiguate
 * "the new process is up" from "the old process, deliberately still
 * alive and still serving throughout this whole window, is still
 * answering" -- the old child keeps serving every bit of live traffic
 * the entire time regardless, so a broken new binary (crashes on
 * start, fails its own startup validation, exec() itself failing,
 * whatever) is simply killed and discarded, leaving the old one
 * completely unaffected and never having stopped accepting connections
 * for even a moment. Only once ready does this send the old child the
 * exact same drain signal (SIGUSR1) `magnusctl drain` already does
 * (roadmap 5d-1) -- letting it finish its own in-flight work and exit
 * on its own (magnus.c's own "draining with zero active connections
 * exits" logic), rather than this function waiting around for that
 * itself. This is the "review of the existing SIGHUP-reload atomicity
 * guarantees" the roadmap's own Phase 5 intro asked for, applied here:
 * the same "never commit to the risky action until success is
 * confirmed" discipline magnusd_reload()'s own rollback logic already
 * has, adapted for "swap the whole process" instead of "swap the
 * config a running process reads" -- and, as it turned out, needing a
 * strictly *stronger* confirmation mechanism than reload ever did,
 * for a reason genuinely specific to swapping the whole process while
 * the old one stays alive throughout. */
static void
magnusd_upgrade(const char *binary_arg, char *response,
                size_t response_capacity)
{
    const char *binary = (binary_arg != NULL && binary_arg[0] != '\0')
        ? binary_arg : magnusd_magnus_binary;
    pid_t old_pid;
    int ready_pipe[2];
    bool ready;

    if (!magnusd_child_alive()) {
        magnusd_audit("upgrade", magnusd_current_hash, "rejected",
                      "no running child to upgrade from");
        snprintf(response, response_capacity,
                "REJECTED no running child to upgrade from");
        return;
    }
    old_pid = magnusd_child_pid;

    if (pipe(ready_pipe) < 0) {
        magnusd_audit("upgrade", magnusd_current_hash, "rejected",
                      "failed to create readiness pipe");
        snprintf(response, response_capacity,
                "REJECTED failed to create readiness pipe");
        return;
    }

    if (!magnusd_spawn_child_from(binary, magnusd_upgrade_socket_path,
                                  ready_pipe[1])) {
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        magnusd_audit("upgrade", magnusd_current_hash, "rejected",
                      "failed to spawn new binary");
        snprintf(response, response_capacity,
                "REJECTED failed to spawn new binary");
        magnusd_child_pid = old_pid; /* spawn_child_from() only ever
            * overwrites this on a successful fork(); a failed one
            * leaves it at whatever fork() itself did not touch, but
            * setting it back explicitly here is cheap insurance
            * against ever silently losing track of the still-healthy
            * old child over a plain fork() failure. */
        return;
    }
    /* The write end now lives on in the child's own fd table (dup2()'d
     * there before exec, magnusd_spawn_child_from()'s own doc comment)
     * -- this parent-side copy must close immediately, not just once
     * ready_pipe reading is done, or magnusd_wait_ready_pipe() below
     * would never see EOF for a child that dies without ever writing
     * (this process's own lingering copy would keep the pipe's write
     * end alive regardless of the child's own fate). */
    close(ready_pipe[1]);

    ready = magnusd_wait_ready_pipe(ready_pipe[0], MAGNUSD_RELOAD_HEALTH_TIMEOUT_MS);
    close(ready_pipe[0]);

    if (!ready) {
        pid_t failed_pid = magnusd_child_pid;
        if (failed_pid > 0) {
            kill(failed_pid, SIGKILL);
            waitpid(failed_pid, NULL, 0);
        }
        magnusd_child_pid = old_pid; /* the old child was never asked
            * to do anything and is still the one actually serving
            * traffic -- restore supervision to it. */
        strcpy(magnusd_last_action, "upgrade");
        strcpy(magnusd_last_result, "rejected");
        magnusd_audit("upgrade", magnusd_current_hash, "rejected",
                      "new binary did not become ready");
        snprintf(response, response_capacity,
                "REJECTED new binary did not become ready "
                "(old pid=%d still serving)", (int) old_pid);
        return;
    }

    /* The new child is healthy and already sharing the listener fd --
     * only now is it safe to tell the old one to stop taking new work. */
    kill(old_pid, SIGUSR1);
    magnusd_applied_at = time(NULL);
    strcpy(magnusd_last_action, "upgrade");
    strcpy(magnusd_last_result, "ok");
    {
        char detail[64];
        snprintf(detail, sizeof(detail), "old_pid=%d new_pid=%d",
                (int) old_pid, (int) magnusd_child_pid);
        magnusd_audit("upgrade", magnusd_current_hash, "ok", detail);
    }
    snprintf(response, response_capacity,
            "OK old_pid=%d new_pid=%d draining old",
            (int) old_pid, (int) magnusd_child_pid);
}

static void
magnusd_drain(char *response, size_t response_capacity)
{
    if (!magnusd_child_alive()) {
        strcpy(magnusd_last_action, "drain");
        strcpy(magnusd_last_result, "ok");
        magnusd_audit("drain", magnusd_current_hash, "ok", "child not running");
        snprintf(response, response_capacity, "OK not running");
        return;
    }
    kill(magnusd_child_pid, SIGUSR1);
    strcpy(magnusd_last_action, "drain");
    strcpy(magnusd_last_result, "ok");
    magnusd_audit("drain", magnusd_current_hash, "ok", NULL);
    snprintf(response, response_capacity, "OK draining");
}

static int
magnusd_create_socket(const char *path)
{
    int fd;
    struct sockaddr_un address = {0};
    if (strlen(path) >= sizeof(address.sun_path)) return -1;
    unlink(path);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, path);
    if (bind(fd, (struct sockaddr *) &address, sizeof(address)) < 0
        || listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static ssize_t
magnusd_read_line(int fd, char *buffer, size_t capacity)
{
    size_t length = 0;
    while (length + 1 < capacity) {
        char byte;
        ssize_t received = recv(fd, &byte, 1, 0);
        if (received <= 0) break;
        if (byte == '\n') break;
        buffer[length++] = byte;
    }
    buffer[length] = '\0';
    return (ssize_t) length;
}

/* Returns true if magnusd should exit after handling this client
 * (SHUTDOWN was requested). */
static bool
magnusd_handle_client(int client)
{
    /* Roadmap 5e-1: large enough to also carry UPGRADE's own optional
     * "<command> <new-binary-path>" argument -- every other command
     * here is still a bare keyword, this is the first (and, by design,
     * only) one with a wire-level argument at all. */
    char line[MAGNUS_CONFIG_PATH_MAX + 16];
    char *command;
    char *argument;
    char response[320];
    bool stop = false;

    magnusd_read_line(client, line, sizeof(line));
    argument = strchr(line, ' ');
    if (argument != NULL) {
        *argument = '\0';
        argument++;
    }
    command = line;
    if (strcmp(command, MAGNUSD_CMD_STATUS) == 0) {
        snprintf(response, sizeof(response),
                "OK pid=%d config_hash=%016llx applied_at=%lld "
                "last_action=%s last_result=%s port=%u log_cell=%d "
                "dns_cell=%d health_cell=%d",
                (int) magnusd_child_pid, (unsigned long long) magnusd_current_hash,
                (long long) magnusd_applied_at, magnusd_last_action,
                magnusd_last_result, magnusd_port,
                (int) magnusd_log_cell.pid, (int) magnusd_dns_cell.pid,
                (int) magnusd_health_cell.pid);
    } else if (strcmp(command, MAGNUSD_CMD_RELOAD) == 0) {
        magnusd_reload(response, sizeof(response));
    } else if (strcmp(command, MAGNUSD_CMD_DRAIN) == 0) {
        magnusd_drain(response, sizeof(response));
    } else if (strcmp(command, MAGNUSD_CMD_UPGRADE) == 0) {
        magnusd_upgrade(argument, response, sizeof(response));
    } else if (strcmp(command, MAGNUSD_CMD_SHUTDOWN) == 0) {
        strcpy(response, "OK shutting down");
        stop = true;
    } else {
        snprintf(response, sizeof(response), "ERROR unknown command");
    }

    {
        size_t length = strlen(response);
        response[length] = '\n';
        send(client, response, length + 1, MSG_NOSIGNAL);
    }
    close(client);
    return stop;
}

static void
magnusd_usage(const char *program)
{
    fprintf(stderr,
            "usage: %s --config <path> --magnus-binary <path> "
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
    if (placeholder != 0) {
        dup2(placeholder, 0);
        close(placeholder);
    }
    for (int fd = 1; fd <= 2; fd++) {
        if (fcntl(fd, F_GETFD) < 0 && errno == EBADF) {
            int opened = open("/dev/null", O_RDWR);
            if (opened >= 0 && opened != fd) close(opened);
        }
    }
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
static int
magnusd_launcher_main(const char *self_path)
{
    pid_t pids[MAGNUSD_MAX_WORKERS];
    bool live[MAGNUSD_MAX_WORKERS] = { 0 };
    int alive_count = 0;

    for (int i = 0; i < MAGNUSD_MAX_WORKERS; i++) pids[i] = -1;
    for (int i = 0; i < magnusd_workers; i++) {
        char socket_path[MAGNUS_CONFIG_PATH_MAX];
        char audit_path[MAGNUS_CONFIG_PATH_MAX];
        char rollback_path[MAGNUS_CONFIG_PATH_MAX];
        if (snprintf(socket_path, sizeof(socket_path), "%s.w%d",
                    magnusd_socket_path, i) >= (int) sizeof(socket_path)
            || snprintf(audit_path, sizeof(audit_path), "%s.w%d",
                    magnusd_audit_log_path, i) >= (int) sizeof(audit_path)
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
            || snprintf(rollback_path, sizeof(rollback_path),
                    "%s.w%d", magnusd_rollback_path, i)
                    >= (int) sizeof(rollback_path)) {
            fprintf(stderr, "magnusd: worker %d: path too long\n", i);
            goto fail;
        }
        pid_t pid = fork();
        if (pid < 0) {
            fprintf(stderr, "magnusd: worker %d: fork: %s\n", i,
                    strerror(errno));
            goto fail;
        }
        if (pid == 0) {
            execlp(self_path, self_path, "--config", magnusd_config_path,
                  "--magnus-binary", magnusd_magnus_binary, "--socket",
                  socket_path, "--audit-log", audit_path, "--rollback-path",
                  rollback_path, "--reuseport", "on", (char *) NULL);
            _exit(127);
        }
        pids[i] = pid;
        live[i] = true;
        alive_count++;
    }
    fprintf(stderr, "magnusd: launcher supervising %d workers "
                    "(reuseport pool on port %u)\n", magnusd_workers,
            magnusd_port);

    signal(SIGINT, magnusd_signal_handler);
    signal(SIGTERM, magnusd_signal_handler);
    signal(SIGCHLD, magnusd_signal_handler);
    signal(SIGPIPE, SIG_IGN);

    while (magnusd_running && alive_count > 0) {
        struct timespec remaining = { .tv_sec = 2, .tv_nsec = 0 };
        nanosleep(&remaining, NULL);
        if (magnusd_child_reaped) {
            magnusd_child_reaped = 0;
            for (;;) {
                int status;
                pid_t exited = waitpid(-1, &status, WNOHANG);
                if (exited <= 0) break;
                for (int i = 0; i < magnusd_workers; i++) {
                    if (!live[i] || pids[i] != exited) continue;
                    alive_count--;
                    if (!magnusd_running) {
                        live[i] = false;
                        break;
                    }
                    fprintf(stderr, "magnusd: worker %d (pid=%d) exited "
                                    "unexpectedly; restarting\n", i,
                            (int) exited);
                    char socket_path[MAGNUS_CONFIG_PATH_MAX];
                    char audit_path[MAGNUS_CONFIG_PATH_MAX];
                    char rollback_path[MAGNUS_CONFIG_PATH_MAX];
                    /* Same derivation as the initial spawn loop above
                     * (magnusd_rollback_path, not magnusd_config_path) --
                     * see that call site's comment. Truncation is
                     * checked here too (unlike a bare snprintf(), which
                     * both risks a silently-corrupted path *and* is
                     * what -Wformat-truncation flags as a build
                     * warning): on overflow this worker is left dead
                     * rather than restarted against a mangled path --
                     * the other workers are unaffected. */
                    if (snprintf(socket_path, sizeof(socket_path), "%s.w%d",
                                magnusd_socket_path, i) >= (int) sizeof(socket_path)
                        || snprintf(audit_path, sizeof(audit_path), "%s.w%d",
                                magnusd_audit_log_path, i) >= (int) sizeof(audit_path)
                        || snprintf(rollback_path, sizeof(rollback_path),
                                "%s.w%d", magnusd_rollback_path, i)
                                >= (int) sizeof(rollback_path)) {
                        fprintf(stderr, "magnusd: worker %d: path too "
                                        "long; not restarting\n", i);
                        live[i] = false;
                        break;
                    }
                    pid_t pid = fork();
                    if (pid == 0) {
                        execlp(self_path, self_path, "--config",
                              magnusd_config_path, "--magnus-binary",
                              magnusd_magnus_binary, "--socket", socket_path,
                              "--audit-log", audit_path, "--rollback-path",
                              rollback_path, "--reuseport", "on",
                              (char *) NULL);
                        _exit(127);
                    } else if (pid > 0) {
                        pids[i] = pid;
                        live[i] = true;
                        alive_count++;
                    } else {
                        fprintf(stderr, "magnusd: worker %d: restart "
                                        "fork failed: %s\n", i,
                                strerror(errno));
                        live[i] = false;
                    }
                    break;
                }
            }
        }
    }

    for (int i = 0; i < magnusd_workers; i++) {
        if (live[i]) kill(pids[i], SIGTERM);
    }
    for (int attempt = 0; attempt < 150; attempt++) {
        bool any_live = false;
        for (int i = 0; i < magnusd_workers; i++) {
            if (!live[i]) continue;
            int status;
            pid_t result = waitpid(pids[i], &status, WNOHANG);
            if (result == pids[i] || result < 0) live[i] = false;
            else any_live = true;
        }
        if (!any_live) break;
        usleep(100000);
    }
    for (int i = 0; i < magnusd_workers; i++) {
        if (!live[i]) continue;
        kill(pids[i], SIGKILL);
        waitpid(pids[i], NULL, 0);
    }
    fprintf(stderr, "magnusd: launcher stopped\n");
    return 0;

fail:
    for (int i = 0; i < MAGNUSD_MAX_WORKERS; i++) {
        if (pids[i] > 0) {
            kill(pids[i], SIGTERM);
            waitpid(pids[i], NULL, 0);
        }
    }
    return 1;
}

int
main(int argc, char **argv)
{
    magnus_config_t config;
    char error[192];
    int listener;

    magnusd_ensure_standard_fds();

    if (argc == 4 && (strcmp(argv[1], "--log-cell") == 0
                      || strcmp(argv[1], "--dns-cell") == 0
                      || strcmp(argv[1], "--health-cell") == 0)) {
        char *end;
        long fd = strtol(argv[3], &end, 10);
        if (*end || fd < 3 || fd > 2147483647
            || fcntl((int) fd, F_SETFD, FD_CLOEXEC) < 0) return 2;
        magnusd_beat_fd = (int) fd;
        argc = 3;
    }
    if (argc == 3 && strcmp(argv[1], "--log-cell") == 0)
        return magnusd_log_cell_main(argv[2]);
    if (argc == 3 && strcmp(argv[1], "--dns-cell") == 0)
        return magnusd_dns_cell_main(argv[2]);
    if (argc == 3 && strcmp(argv[1], "--health-cell") == 0)
        return magnusd_health_cell_main(argv[2]);
    if (strlen(argv[0]) < sizeof(magnusd_self_path))
        strcpy(magnusd_self_path, argv[0]);

    /* Reset SIGCHLD to its default disposition before anything forks: an
     * inherited SIG_IGN would make the kernel auto-reap the child on
     * exit, turning every later waitpid() into ECHILD and hiding a crash
     * (magnusd_child_alive() treats that defensively too, but starting
     * from a known-good disposition avoids depending on that). */
    signal(SIGCHLD, SIG_DFL);

    for (int index = 1; index + 1 < argc; index += 2) {
        if (strcmp(argv[index], "--config") == 0) {
            if (strlen(argv[index + 1]) >= sizeof(magnusd_config_path))
                magnusd_usage(argv[0]);
            strcpy(magnusd_config_path, argv[index + 1]);
        } else if (strcmp(argv[index], "--magnus-binary") == 0) {
            if (strlen(argv[index + 1]) >= sizeof(magnusd_magnus_binary))
                magnusd_usage(argv[0]);
            strcpy(magnusd_magnus_binary, argv[index + 1]);
        } else if (strcmp(argv[index], "--socket") == 0) {
            if (strlen(argv[index + 1]) >= sizeof(magnusd_socket_path))
                magnusd_usage(argv[0]);
            strcpy(magnusd_socket_path, argv[index + 1]);
        } else if (strcmp(argv[index], "--audit-log") == 0) {
            if (strlen(argv[index + 1]) >= sizeof(magnusd_audit_log_path))
                magnusd_usage(argv[0]);
            strcpy(magnusd_audit_log_path, argv[index + 1]);
        } else if (strcmp(argv[index], "--reuseport") == 0) {
            if (strcmp(argv[index + 1], "on") == 0) {
                magnusd_reuseport = true;
            } else if (strcmp(argv[index + 1], "off") == 0) {
                magnusd_reuseport = false;
            } else {
                magnusd_usage(argv[0]);
            }
        } else if (strcmp(argv[index], "--rollback-path") == 0) {
            if (strlen(argv[index + 1]) >= sizeof(magnusd_rollback_path_arg))
                magnusd_usage(argv[0]);
            strcpy(magnusd_rollback_path_arg, argv[index + 1]);
        } else if (strcmp(argv[index], "--workers") == 0) {
            if (strcmp(argv[index + 1], "auto") == 0) {
                long detected = sysconf(_SC_NPROCESSORS_ONLN);
                magnusd_workers = detected > 0
                    ? (int) detected : 1;
            } else {
                char *end;
                long value = strtol(argv[index + 1], &end, 10);
                if (*end != '\0' || value < 1) magnusd_usage(argv[0]);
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
    if (magnusd_rollback_path_arg[0] != '\0') {
        strcpy(magnusd_rollback_path, magnusd_rollback_path_arg);
    } else if (snprintf(magnusd_rollback_path, sizeof(magnusd_rollback_path),
                "%s.last-good", magnusd_config_path)
        >= (int) sizeof(magnusd_rollback_path)) {
        fprintf(stderr, "magnusd: config path too long\n");
        return 2;
    }
    if (snprintf(magnusd_upgrade_socket_path,
                sizeof(magnusd_upgrade_socket_path), "%s.upgrade",
                magnusd_socket_path)
        >= (int) sizeof(magnusd_upgrade_socket_path)) {
        fprintf(stderr, "magnusd: socket path too long\n");
        return 2;
    }
    if (snprintf(magnusd_log_cell.socket_path,
                sizeof(magnusd_log_cell.socket_path), "%s.log",
                magnusd_socket_path)
        >= (int) sizeof(magnusd_log_cell.socket_path)
        || snprintf(magnusd_dns_cell.socket_path,
                    sizeof(magnusd_dns_cell.socket_path), "%s.dns",
                    magnusd_socket_path)
            >= (int) sizeof(magnusd_dns_cell.socket_path)
        || snprintf(magnusd_health_cell.socket_path,
                    sizeof(magnusd_health_cell.socket_path), "%s.health",
                    magnusd_socket_path)
            >= (int) sizeof(magnusd_health_cell.socket_path)) {
        fprintf(stderr, "magnusd: socket path too long\n");
        return 2;
    }
    /* The derived cell paths must also fit sockaddr_un.sun_path
     * (108 bytes), a much tighter bound than the 256-byte buffers
     * above: a control socket path of 101+ chars binds fine itself
     * but its ".health" cell could never bind, and the cell would
     * exit instantly on every respawn. Refuse at startup instead. */
    if (strlen(magnusd_log_cell.socket_path) >= 108
        || strlen(magnusd_dns_cell.socket_path) >= 108
        || strlen(magnusd_health_cell.socket_path) >= 108) {
        fprintf(stderr, "magnusd: socket path too long for cell "
                        "sockets (keep --socket under 101 chars)\n");
        return 2;
    }

    if (magnus_config_load(magnusd_config_path, &config, error, sizeof(error))
        != MAGNUS_CONFIG_OK) {
        fprintf(stderr, "magnusd: initial config invalid: %s\n", error);
        return 2;
    }
    magnusd_port = config.port;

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
            fprintf(stderr, "magnusd: --workers %d: config's admin_socket "
                            "is a single shared path all workers would "
                            "collide on binding; disable admin_socket in "
                            "the config to run a multi-worker pool\n",
                    magnusd_workers);
            return 2;
        }
        return magnusd_launcher_main(argv[0]);
    }

    {
        char *initial_content = magnusd_read_file(magnusd_config_path);
        if (initial_content != NULL) {
            magnusd_write_file_atomic(magnusd_rollback_path, initial_content);
            free(initial_content);
        }
    }

    if (!magnusd_spawn_cell(&magnusd_log_cell)) {
        /* Not fatal: magnus still gets --log-socket and drops (counted)
         * until the supervision tick manages to spawn the cell. */
        fprintf(stderr, "magnusd: log-cell spawn failed: %s\n",
                strerror(errno));
    }
    if (!magnusd_spawn_cell(&magnusd_dns_cell)) {
        /* Not fatal either: magnus keeps last known addresses and
         * retries until the supervision tick spawns the cell. */
        fprintf(stderr, "magnusd: dns-cell spawn failed: %s\n",
                strerror(errno));
    }
    if (!magnusd_spawn_cell(&magnusd_health_cell)) {
        /* Not fatal: active-health state freezes (passive health
         * still applies) until the supervision tick spawns the cell. */
        fprintf(stderr, "magnusd: health-cell spawn failed: %s\n",
                strerror(errno));
    }
    if (!magnusd_spawn_child()) {
        fprintf(stderr, "magnusd: failed to spawn magnus\n");
        magnusd_stop_cell(&magnusd_log_cell);
        magnusd_stop_cell(&magnusd_dns_cell);
        magnusd_stop_cell(&magnusd_health_cell);
        return 1;
    }
    if (!magnusd_wait_healthy(MAGNUSD_STARTUP_HEALTH_TIMEOUT_MS)) {
        fprintf(stderr, "magnusd: magnus did not become healthy at startup\n");
        magnusd_audit("start", magnus_config_hash(&config), "failed",
                      "initial health check timeout");
        if (magnusd_child_alive()) magnusd_stop_child();
        magnusd_stop_cell(&magnusd_log_cell);
        magnusd_stop_cell(&magnusd_dns_cell);
        magnusd_stop_cell(&magnusd_health_cell);
        return 1;
    }
    magnusd_current_hash = magnus_config_hash(&config);
    magnusd_applied_at = time(NULL);
    strcpy(magnusd_last_action, "start");
    strcpy(magnusd_last_result, "ok");
    magnusd_audit("start", magnusd_current_hash, "ok", NULL);

    listener = magnusd_create_socket(magnusd_socket_path);
    if (listener < 0) {
        fprintf(stderr, "magnusd: failed to create control socket '%s': %s\n",
                magnusd_socket_path, strerror(errno));
        magnusd_stop_child();
        magnusd_stop_cell(&magnusd_log_cell);
        magnusd_stop_cell(&magnusd_dns_cell);
        magnusd_stop_cell(&magnusd_health_cell);
        return 1;
    }

    signal(SIGINT, magnusd_signal_handler);
    signal(SIGTERM, magnusd_signal_handler);
    signal(SIGCHLD, magnusd_signal_handler);
    signal(SIGPIPE, SIG_IGN);
    fprintf(stderr, "magnusd: supervising pid=%d socket=%s\n",
            (int) magnusd_child_pid, magnusd_socket_path);

    while (magnusd_running) {
        struct pollfd poll_fd = { .fd = listener, .events = POLLIN, .revents = 0 };
        int ready = poll(&poll_fd, 1, MAGNUSD_POLL_TIMEOUT_MS);
        if (ready > 0 && (poll_fd.revents & POLLIN) != 0) {
            int client = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
            if (client >= 0) {
                /* A control client that connects and never sends a
                 * newline must not freeze supervision forever. */
                struct timeval timeout = { .tv_sec = 2, .tv_usec = 0 };
                setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                           sizeof(timeout));
                if (magnusd_handle_client(client)) break;
            }
        }
        magnusd_supervise_cell(&magnusd_log_cell);
        magnusd_supervise_cell(&magnusd_dns_cell);
        magnusd_supervise_cell(&magnusd_health_cell);
        if (magnusd_child_reaped) {
            magnusd_child_reaped = 0;
            /* Roadmap 5e-1: SIGCHLD fires for *any* of our children
             * exiting, not just the one magnusd_child_pid currently
             * tracks -- a successful UPGRADE leaves exactly one other
             * child behind (the old, now-fully-drained process, which
             * exits on its own once idle -- magnus.c's own "draining
             * with zero active connections exits" logic) that nothing
             * else here ever waitpid()s for. Reap every already-exited
             * child unconditionally, first, before the tracked-pid
             * crash-detection check below even runs -- otherwise the
             * old process leaks as a zombie forever (harmless to
             * traffic, but a real, unbounded process-table leak across
             * repeated upgrades). WNOHANG in a loop: there can
             * genuinely be more than one exited child coalesced behind
             * a single SIGCHLD delivery (POSIX signals do not queue),
             * and this must never block waiting for one that is not
             * actually done yet. */
            {
                pid_t reaped;
                while ((reaped = waitpid(-1, NULL, WNOHANG)) > 0)
                    magnusd_note_reaped(reaped);
            }
            if (!magnusd_child_alive()) {
                char *last_good = magnusd_read_file(magnusd_rollback_path);
                magnusd_audit("supervise", magnusd_current_hash, "crashed",
                              "child exited unexpectedly; restarting");
                if (last_good != NULL) {
                    magnusd_write_file_atomic(magnusd_config_path, last_good);
                    free(last_good);
                }
                if (magnusd_spawn_child()
                    && magnusd_wait_healthy(MAGNUSD_STARTUP_HEALTH_TIMEOUT_MS)) {
                    magnusd_audit("supervise", magnusd_current_hash, "ok",
                                  "restarted after crash");
                } else {
                    magnusd_audit("supervise", magnusd_current_hash, "failed",
                                  "restart after crash did not become healthy");
                }
            }
        }
    }

    magnusd_stop_child();
    magnusd_stop_cell(&magnusd_log_cell);
    magnusd_stop_cell(&magnusd_dns_cell);
    magnusd_stop_cell(&magnusd_health_cell);
    close(listener);
    unlink(magnusd_socket_path);
    fprintf(stderr, "magnusd: stopped\n");
    return 0;
}
