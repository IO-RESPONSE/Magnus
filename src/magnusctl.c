/* magnusctl -- thin CLI for magnusd.
 *
 * `check` validates a config file standalone (magnus_config.c, no running
 * magnusd needed -- the "nginx -t" pattern), and since cycle0231 RT-119
 * also LOADS the TLS material that config names, through the very
 * loaders the worker uses (src/magnus_tls_pem.h). Before that, `check`
 * judged a certificate, a key and a CA bundle by stat() alone, so
 * fifteen measured configurations -- an encrypted key, a CRL-only CA
 * bundle, material over its size ceiling, a key that belongs to a
 * different certificate, and every "not PEM at all" spelling -- passed
 * here with rc=0 and then stopped the worker with rc=2. That is
 * fail-closed, but it tells the operator at the wrong time, from the
 * wrong command. It is also why this binary links -lssl -lcrypto:
 * magnus and magnusd already do, in the same package, so the material
 * check reuses their loaders instead of reimplementing a second
 * opinion. src/magnus_config.c itself still links no crypto -- the
 * material pass runs after it returns, over the parsed struct.
 *
 * cycle0431 RT-120 added the one thing that pass still said nothing
 * about: the certificate's VALIDITY DATES. On the 2.64.0 baseline a
 * certificate two days past notAfter, and one five days short of
 * notBefore, each passed here with rc=0 and the unqualified OK line,
 * started a worker, and served HTTPS 200 -- while the peer verifying
 * that same handshake got 10 (certificate has expired) and 9 (not yet
 * valid). `check` now WARNS on stderr, per certificate in the
 * presented chain, with the absolute notBefore/notAfter and the
 * distance from now. It is a warning and not a refusal, in both
 * judges: an expired certificate is a degraded state the operator can
 * fix with traffic still flowing, and failing closed on it would turn
 * that into an outage at the worst possible moment. See
 * src/magnus_tls_pem.h and docs/ARCHITECTURE.md (cycle0431 RT-120).
 *
 * Deliberately NOT extended to `reload` (either half: the staged
 * config magnusctl_reload() validates here, or magnusd's own
 * replace_worker()). A staged reload's authority is the candidate
 * worker plus the rollback that follows it failing, and that recovery
 * path is exercised by exactly such a config -- tests/
 * test-control-plane.sh F-11/L-6 drives it with a deliberately
 * mismatched tls_cert/tls_key pair and measures cell supervision
 * during the old-worker re-check window. Pre-judging it in the client
 * would delete the only coverage that path has. The operator's
 * sequence is `check` then `reload`, and `check` is now the step that
 * answers the question. See docs/ARCHITECTURE.md (cycle0231 RT-119).
 *
 * `reload`, `status`, `drain`
 * (roadmap 5d-1, Runtime API expansion), `upgrade` (roadmap 5e-1,
 * zero-downtime binary upgrade), and `shutdown` are one-line commands
 * sent over magnusd's Unix domain control socket; see src/magnusd.c and
 * src/magnusd_protocol.h. */

#include "magnus_config.h"
#include "magnus_fdguard.h"
#include "magnus_strcopy.h"
#include "magnus_tls_pem.h"
#include "magnusd_protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <time.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

/* RT-154: the one place this program writes its RESULT (stdout, as
 * opposed to a diagnostic, which goes through magnusctl_diag()). Every
 * printf() here used to drop its return value, which SECURE-CODING.md
 * forbids and a source scanner reports once per call.
 *
 * The failure is handled rather than silenced, and handled the only way
 * that does not change this CLI's contract: the exit status still
 * reports what magnusd answered, not whether the answer reached a
 * stdout that went away (an operator's `| head` closing the pipe must
 * not turn a successful reload into a failure), but the loss is no
 * longer invisible -- it is named on stderr, which is a different
 * descriptor and may well still be open. */
static void
magnusctl_diag(const char *format, ...)
    __attribute__((format(printf, 1, 2)));

static void
magnusctl_print(const char *format, ...)
    __attribute__((format(printf, 1, 2)));

static void
magnusctl_print(const char *format, ...)
{
    va_list args = {0};
    int written = 0;

    if (format == NULL) return;
    va_start(args, format);
    written = vprintf(format, args);
    va_end(args);
    if (written < 0)
        magnusctl_diag("magnusctl: could not write result to stdout: %s\n",
                    strerror(errno));
}

/* Diagnostics for this CLI go to stderr through a checked vfprintf(),
 * not magnus_diag(): magnus_diag() is the daemon/log-cell non-blocking
 * path with a PIPE_BUF ceiling (tests/check-diag-format.sh), and
 * several operator messages here (usage, certificate warnings with
 * paths) legitimately exceed it. magnusctl is an interactive CLI, so
 * a blocking stderr write is the correct contract; the return value
 * is checked once here instead of dropped at every call site. */
static void
magnusctl_diag(const char *format, ...)
{
    va_list args = {0};
    int written = 0;

    if (format == NULL) return;
    va_start(args, format);
    written = vfprintf(stderr, format, args);
    va_end(args);
    if (written < 0) {
        /* stderr itself is gone; there is nowhere left to report to,
         * and the exit status already carries the outcome. */
    }
}

static void magnusctl_usage(const char *program)
    __attribute__((noreturn));

static void
magnusctl_usage(const char *program)
{
    if (program == NULL || program[0] == '\0') program = "magnusctl";
    magnusctl_diag(
                "usage: %s check <config-path>\n"
                "       %s reload --socket <path> --config <path> "
                "[<new-content-path>]\n"
                "       %s status --socket <path> [--config <path>]\n"
                "       %s drain --socket <path>\n"
                "       %s upgrade --socket <path> [<new-binary-path>]\n"
                "       %s shutdown --socket <path>\n",
                program, program, program, program, program, program);
    exit(2);
}

static int
magnusctl_connect(const char *socket_path)
{
    int fd = -1;
    struct sockaddr_un address = {0};
    struct ucred cred = { .pid = 0, .uid = (uid_t) -1, .gid = (gid_t) -1 };
    socklen_t cred_len = sizeof(cred);
    size_t socket_path_length = 0;
    int failure_errno = 0;
    if (socket_path == NULL || socket_path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    socket_path_length = strlen(socket_path);
    if (socket_path_length >= sizeof(address.sun_path)) {
        failure_errno = ENAMETOOLONG;
        goto fail;
    }
    address.sun_family = AF_UNIX;
    /* RT-154: was a strcpy() guarded by the ENAMETOOLONG test above.
     * That test stays; the copy carries sun_path's capacity itself and
     * its (now unreachable) failure arm reports the same ENAMETOOLONG. */
    if (!magnus_strcopy(address.sun_path, sizeof(address.sun_path),
                        socket_path)) {
        failure_errno = ENAMETOOLONG;
        goto fail;
    }
    if (connect(fd, (struct sockaddr *) &address, sizeof(address)) < 0) {
        failure_errno = errno;
        goto fail;
    }
    /* Mutual authentication (cycle2031 F-14): verify the control-socket
     * server runs as the same effective UID so a socket planted by
     * another local user cannot spoof STATUS/RELOAD/UPGRADE responses. */
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) < 0) {
        failure_errno = errno;
        goto fail;
    }
    if (cred_len != sizeof(cred) || cred.pid <= 0 || cred.uid != geteuid()) {
        failure_errno = EACCES;
        goto fail;
    }
    return fd;
fail:
    /* The one close site for this fd: every failure above funnels
     * here with fd still owned, so no path can close it twice. */
    if (fd >= 0 && close(fd) != 0 && failure_errno == 0)
        failure_errno = errno;
    fd = -1;
    errno = failure_errno != 0 ? failure_errno : EIO;
    return -1;
}

/* RT-126: magnusd sends one final line, with no progress frames.
 * Both replacement commands can spend tens of seconds in health checks
 * and rollback. Give them 90s even before the first byte. Other commands
 * normally reply immediately. Neither fragments nor EINTR renew the
 * monotonic budget. Timeout returns through the usual rc=1 failure path
 * (including staged reload restoration), without cancelling daemon work.
 * Nonblocking AF_UNIX also fails promptly on a full listen queue. */
static long long
magnusctl_now_ms(void)
{
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* The only command lines this client may put on the control socket,
 * by exact match: the bare verbs, or UPGRADE plus one path argument
 * from the same character allowlist magnusd applies to the execve()
 * target it names (no shell metacharacters, no whitespace or control
 * bytes -- the protocol is one space-separated line). Anything else
 * is refused here rather than sent, so no caller-supplied string can
 * become a command magnusd did not define. */
static bool
magnusctl_command_allowed(const char *command)
{
    /* Explicit element count (5), not a sizeof(array)/sizeof(elem)
     * idiom a checker reads as sizeof on a pointer. */
    static const char *const bare[5] = {
        MAGNUSD_CMD_STATUS, MAGNUSD_CMD_RELOAD, MAGNUSD_CMD_DRAIN,
        MAGNUSD_CMD_UPGRADE, MAGNUSD_CMD_SHUTDOWN,
    };
    const char *path = NULL;
    size_t command_length = 0;
    if (command == NULL || command[0] == '\0') return false;
    command_length = strlen(command);
    for (size_t i = 0; i < 5; i++) {
        if (strcmp(command, bare[i]) == 0) return true;
    }
    /* "UPGRADE " is 8 bytes; a path argument needs at least one more
     * byte, proved from the measured length before path[0] or the
     * scan below touches command[8] (buffer-overflow findings). */
    if (command_length <= 8) return false;
    if (strncmp(command, MAGNUSD_CMD_UPGRADE " ", 8) != 0)
        return false;
    path = command + 8;
    if (path[0] != '/') return false;
    /* Index-bounded scan: command_length was measured above and every
     * index touched is < command_length, stated at the access. */
    for (size_t i = 8; i < command_length; i++) {
        unsigned char c = (unsigned char) command[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9') || c >= 0x80
            || c == '/' || c == '.' || c == '_' || c == '-'
            || c == '+' || c == '@' || c == '%' || c == ','
            || c == ':' || c == '=' || c == '~';
        if (!ok) return false;
    }
    return true;
}

/* Sends `command` (without a trailing newline) to magnusd at
 * `socket_path`, reads one response line into `response`, and returns
 * true on success (connection + round trip completed; the response
 * itself may still start with REJECTED/ROLLED_BACK/ERROR -- callers
 * check that). */
static bool
magnusctl_command(const char *socket_path, const char *command,
                  char *response, size_t response_capacity)
{
    int fd = -1;
    if (!magnusctl_command_allowed(command)
        || socket_path == NULL || response == NULL
        || response_capacity == 0) {
        if (fprintf(stderr, "magnusctl: refusing to send a command "
                    "outside the control protocol allowlist\n") < 0) {
            clearerr(stderr);
        }
        return false;
    }
    fd = magnusctl_connect(socket_path);
    /* Large enough for UPGRADE's own optional "<command> <new-binary-
     * path>" shape (see magnusd_protocol.h's own MAGNUSD_CMD_UPGRADE
     * doc comment) -- every other command here is still a bare
     * keyword, well under the old 64-byte size this replaced. */
    char line[MAGNUS_CONFIG_PATH_MAX + 16] = {0};
    size_t length = 0;
    ssize_t written = 0;
    int formatted = 0;
    /* "UPGRADE" is 7 bytes, spelled out: no sizeof(string-literal)
     * idiom for a checker to read as sizeof on a pointer. The
     * allowlist above has already bounded command's shape, and the
     * verb length is clamped to the measured command length. */
    size_t command_length = strlen(command);
    size_t verb_length = strcspn(command, " ");
    int verb = 0;
    bool replacement = false;
    int timeout_ms = 5000;
    long long deadline = 0;
    struct pollfd reply = { .fd = -1, .events = POLLIN, .revents = 0 };
    if (verb_length > command_length) verb_length = command_length;
    verb = verb_length <= 64 ? (int) verb_length : 64;
    replacement = strcmp(command, MAGNUSD_CMD_RELOAD) == 0
        || (command_length >= 7
            && strncmp(command, MAGNUSD_CMD_UPGRADE, 7) == 0);
    timeout_ms = replacement ? 90000 : 5000;
    response[0] = '\0';

    if (fd < 0) {
        magnusctl_diag("magnusctl: cannot connect to '%s': %s\n",
                    socket_path, strerror(errno));
        return false;
    }
    reply.fd = fd;
    /* The control channel is a local AF_UNIX socket whose peer
     * magnusctl_connect() has already authenticated by SO_PEERCRED
     * (same effective UID) -- that, not TLS, is its transport
     * protection, and no credential or secret is ever sent over it:
     * one bare command line. Reject CR/LF in that line so an argument
     * (e.g. an upgrade binary path) can never smuggle a second
     * command into the protocol. */
    if (strchr(command, '\n') != NULL || strchr(command, '\r') != NULL)
        goto fail;
    /* RT-154: the snprintf() return value used to be dropped. This one
     * is NOT a case where truncation is acceptable -- `line` is the
     * protocol frame sent to magnusd, and a cut command would be a
     * different (or malformed) request -- so the return value is
     * checked here rather than delegated to a truncating helper, and a
     * command that does not fit fails the call instead of going out
     * half-written. Unreachable for every caller: `command` is itself
     * at most MAGNUS_CONFIG_PATH_MAX + 16 bytes and `line` adds room
     * for the newline. */
    formatted = snprintf(line, sizeof(line), "%s\n", command);
    if (formatted < 0 || (size_t) formatted >= sizeof(line)) {
        errno = ENAMETOOLONG;
        goto fail;
    }
    /* Send exactly the measured frame length the snprintf proved
     * fits line[], not a second strlen() a checker must re-prove. */
    written = send(fd, line, (size_t) formatted, MSG_NOSIGNAL);
    if (written < 0 || written != (ssize_t) formatted)
        goto fail;
    deadline = magnusctl_now_ms();
    if (deadline < 0) goto fail;
    deadline += timeout_ms;
    /* length + 1 < capacity keeps room for the terminator at every
     * store below: response[length] and response[length + 1] are
     * both inside the caller's buffer by the loop condition. */
    while (length + 1 < response_capacity) {
        char byte = '\0';
        ssize_t received = 0;
        long long now = magnusctl_now_ms();
        int ready = 0;
        if (now < 0) goto fail;
        if (now >= deadline) {
            magnusctl_diag("magnusctl: %.*s timed out after %d ms "
                        "waiting for complete reply (%zu bytes received); "
                        "outcome unknown\n", verb, command, timeout_ms, length);
            if (replacement)
                magnusctl_diag("magnusctl: timeout does not cancel server work. "
                            "Before retrying, wait for magnusd and run magnusctl "
                            "status --socket '%s' --config <live-config> to compare "
                            "config_hash with disk and inspect last_action, "
                            "last_result and pid. Verify audit log and serving "
                            "behavior.\n", socket_path);
            goto fail;
        }
        ready = poll(&reply, 1, (int) (deadline - now));
        if (ready == 0 || (ready < 0 && errno == EINTR)) continue;
        if (ready < 0) goto fail;
        received = recv(fd, &byte, 1, 0);
        if (received < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (received <= 0 || byte == '\0') goto fail;
        if (byte == '\n') {
            response[length] = '\0';
            if (fd >= 0 && close(fd) != 0) { /* reply already read */ }
            fd = -1;
            return true;
        }
        response[length] = byte;
        length++;
        response[length] = '\0';
    }
fail:
    /* Single close site for every failure path (double-close class):
     * fd is cleared here and the success path above is the only
     * other close, after which fd is -1 and this label is unreachable
     * from it. The response stays NUL-terminated for callers. */
    if (length < response_capacity) response[length] = '\0';
    if (fd >= 0 && close(fd) != 0) { /* already failing */ }
    fd = -1;
    return false;
}

/* What the material pass actually opened, named in the OK line so a
 * green run says which files it proved rather than only that it was
 * green. "none" is an honest answer for a config with no TLS in it. */
static const char *
magnusctl_tls_material(const magnus_config_t *config)
{
    bool ca = false;
    if (config == NULL) return "none";
    ca = magnus_tls_pem_config_loads_ca_bundle(config);
    if (config->has_tls) return ca ? "cert+key+ca_bundle" : "cert+key";
    return ca ? "ca_bundle" : "none";
}

/* The operator-facing half of cycle0431 RT-120.
 *
 * Written to STDERR, not stdout, and that is deliberate in both
 * directions: a warning that disappears under `magnusctl check conf >
 * /dev/null` is worthless, and a script that reads the OK line off
 * stdout must not have advisory text spliced into the stream it
 * parses. systemd's ExecStartPre= captures both into the journal
 * either way.
 *
 * Returns true if anything in the report is a certificate that is
 * being served while NO verifying client will accept it (expired or
 * not yet valid, as opposed to merely close to notAfter). The caller
 * turns that into one further sentence IF the material otherwise
 * passed, because the one thing an operator must not conclude from
 * "rc=0 plus a warning" is that the gateway is going to stop. It is
 * not: magnus serves it, by design (see src/magnus_tls_pem.h). That
 * sentence is the caller's and not this function's precisely because
 * it would be FALSE next to a refusal -- a config whose key does not
 * match is not going to start a worker whatever its dates say. */
static bool
magnusctl_report_validity(const magnus_tls_pem_validity_report_t *report,
                          bool *out_ca_unusable)
{
    bool rejected_now = false;
    bool ca_unusable = false;
    int notice_days = MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS;
    size_t index = 0;

    if (out_ca_unusable != NULL) *out_ca_unusable = false;
    if (report == NULL) return false;
    for (index = 0; index < report->stored
         && index < MAGNUS_TLS_PEM_VALIDITY_MAX; index++) {
        const magnus_tls_pem_validity_t *cert = &report->certs[index];
        char position[64] = {0};
        char duration[64] = {0};

        /* RT-154: two snprintf() calls with dropped return values.
         * Operator-facing label text into a 64-byte local where a long
         * depth getting a shortened label is the intended outcome, so
         * the capacity-carrying truncating helpers replace them. */
        if (cert->depth == 0)
            magnus_strcopy_trunc(position, sizeof(position),
                                 "leaf certificate");
        else
            magnus_strfmt_trunc(position, sizeof(position),
                                "intermediate certificate %zu", cert->depth);
        /* cycle1231 RT-123: shared with the worker's own periodic
         * report, so one finding never renders two ways. */
        magnus_tls_pem_render_duration(cert->seconds, duration,
                                       sizeof(duration));

        switch (cert->state) {
        case MAGNUS_TLS_PEM_VALIDITY_EXPIRED:
            rejected_now = true;
            magnusctl_diag(
                        "magnusctl: check: warning: tls_cert: %s %s EXPIRED %s "
                        "ago (notBefore %s, notAfter %s)\n",
                        position, cert->subject, duration, cert->not_before,
                        cert->not_after);
            break;
        case MAGNUS_TLS_PEM_VALIDITY_NOT_YET_VALID:
            rejected_now = true;
            magnusctl_diag(
                        "magnusctl: check: warning: tls_cert: %s %s is NOT YET "
                        "VALID for another %s (notBefore %s, notAfter %s)\n",
                        position, cert->subject, duration, cert->not_before,
                        cert->not_after);
            break;
        case MAGNUS_TLS_PEM_VALIDITY_EXPIRING:
            magnusctl_diag(
                        "magnusctl: check: warning: tls_cert: %s %s expires in "
                        "%s (notBefore %s, notAfter %s), inside the %d-day "
                        "notice window\n",
                        position, cert->subject, duration, cert->not_before,
                        cert->not_after, notice_days);
            break;
        case MAGNUS_TLS_PEM_VALIDITY_UNKNOWN:
            magnusctl_diag(
                        "magnusctl: check: warning: tls_cert: %s %s has validity "
                        "dates this build cannot read (notBefore %s, notAfter "
                        "%s), so whether it is in force was not determined\n",
                        position, cert->subject, cert->not_before,
                        cert->not_after);
            break;
        case MAGNUS_TLS_PEM_VALIDITY_OK:
            break;
        default:
            break;
        }
    }
    /* A chain deeper than the report can hold is accounted for rather
     * than silently truncated. Unreachable on anything real -- see
     * MAGNUS_TLS_PEM_VALIDITY_MAX -- and printed anyway so that if it
     * ever is reached, it is not a missing line. */
    if (report->flagged > report->stored)
        magnusctl_diag(
                    "magnusctl: check: warning: tls_cert: %zu further "
                    "certificate(s) in this chain also need attention and were "
                    "not listed\n",
                    (size_t) (report->flagged - report->stored));

    /* RT-151: trust-store anchor validity, judged by the identical
     * magnus_tls_pem_report_anchors() implementation the worker runs.
     * Cross-signed bundles that still carry at least one healthy anchor
     * stay MAGNUS_TLS_PEM_VALIDITY_OK (silent); only bundles with zero
     * usable anchors or whose every usable anchor is expiring inside the
     * notice window emit a warning. */
    if (report->anchors.total > 0
        && report->anchors.state != MAGNUS_TLS_PEM_VALIDITY_OK) {
        char duration[64] = {0};
        magnus_tls_pem_render_duration(report->anchors.seconds, duration,
                                       sizeof(duration));
        switch (report->anchors.state) {
        case MAGNUS_TLS_PEM_VALIDITY_EXPIRED:
            ca_unusable = true;
            if (report->anchors.not_yet_valid > 0)
                magnusctl_diag(
                            "magnusctl: check: warning: upstream_tls_ca_file: "
                            "0 of %zu trust anchor(s) currently valid (%zu "
                            "expired, %zu not yet valid); latest expired %s "
                            "EXPIRED %s ago (notBefore %s, notAfter %s)\n",
                            (size_t) report->anchors.total, (size_t) report->anchors.expired,
                            (size_t) report->anchors.not_yet_valid,
                            report->anchors.subject, duration,
                            report->anchors.not_before, report->anchors.not_after);
            else
                magnusctl_diag(
                            "magnusctl: check: warning: upstream_tls_ca_file: "
                            "all %zu trust anchor(s) EXPIRED (%zu of %zu expired; "
                            "latest %s EXPIRED %s ago, notBefore %s, notAfter "
                            "%s)\n",
                            (size_t) report->anchors.total, (size_t) report->anchors.expired,
                            (size_t) report->anchors.total, report->anchors.subject,
                            duration, report->anchors.not_before,
                            report->anchors.not_after);
            break;
        case MAGNUS_TLS_PEM_VALIDITY_NOT_YET_VALID:
            ca_unusable = true;
            magnusctl_diag(
                        "magnusctl: check: warning: upstream_tls_ca_file: all %zu "
                        "trust anchor(s) are NOT YET VALID (earliest %s valid in "
                        "%s, notBefore %s, notAfter %s)\n",
                        (size_t) (size_t) report->anchors.total, report->anchors.subject, duration,
                        report->anchors.not_before, report->anchors.not_after);
            break;
        case MAGNUS_TLS_PEM_VALIDITY_EXPIRING:
            magnusctl_diag(
                        "magnusctl: check: warning: upstream_tls_ca_file: all %zu "
                        "usable trust anchor(s) (of %zu) expire soon (latest %s "
                        "expires in %s, notBefore %s, notAfter %s), inside the "
                        "%d-day notice window\n",
                        (size_t) report->anchors.usable, (size_t) report->anchors.total,
                        report->anchors.subject, duration,
                        report->anchors.not_before, report->anchors.not_after,
                        notice_days);
            break;
        case MAGNUS_TLS_PEM_VALIDITY_UNKNOWN:
            magnusctl_diag(
                        "magnusctl: check: warning: upstream_tls_ca_file: none of "
                        "%zu trust anchor(s) have readable validity dates (%s, "
                        "notBefore %s, notAfter %s), so whether any anchor is in "
                        "force was not determined\n",
                        report->anchors.total, report->anchors.subject,
                        report->anchors.not_before, report->anchors.not_after);
            break;
        case MAGNUS_TLS_PEM_VALIDITY_OK:
            break;
        }
    }
    if (out_ca_unusable != NULL) *out_ca_unusable = ca_unusable;
    return rejected_now;
}

static int
magnusctl_check(int argc, char **argv)
{
    magnus_config_t config = {0};
    char error[192] = {0};
    /* Wide enough for the longest "<config key>: <loader cause>" the
     * material pass produces. */
    char tls_error[256] = {0};
    magnus_tls_pem_validity_report_t validity = {0};
    bool serves_rejected = false;
    bool ca_unusable = false;
    int tls_result = 0;
    if (argc != 3 || argv == NULL || argv[0] == NULL || argv[2] == NULL)
        magnusctl_usage(argv != NULL ? argv[0] : NULL);
    if (magnus_config_load(argv[2], &config, error, sizeof(error))
        != MAGNUS_CONFIG_OK) {
        magnusctl_diag("magnusctl: check: %s\n", error);
        return 1;
    }
    /* cycle0231 RT-119: the second pass, strictly after the parser has
     * accepted the file. Same loaders, same order and same gating as
     * magnus_apply_config(), so the answer below is the worker's
     * answer. Reported as a `check:` failure like any other, with the
     * offending config key named -- rc=1, so every existing caller
     * (the systemd unit's ExecStartPre= included) already treats it
     * correctly. */
    tls_error[0] = '\0';
    tls_result = magnus_tls_pem_check_config(&config, tls_error,
                                            sizeof(tls_error), &validity);
    /* cycle0431 RT-120 / RT-151: the validity report first, whatever the
     * verdict. It is advisory and never changes the rc below -- but a
     * refused config whose certificate is ALSO expired should say both
     * at once rather than make the operator fix one to find the
     * other. */
    serves_rejected = magnusctl_report_validity(&validity, &ca_unusable);
    if (tls_result != MAGNUS_TLS_PEM_OK) {
        magnusctl_diag("magnusctl: check: %s\n", tls_error);
        return 1;
    }
    /* Only now -- the material passed, so this really is a worker that
     * starts and serves a chain no verifying client accepts (or loads a
     * CA bundle with zero usable anchors). */
    if (serves_rejected)
        magnusctl_diag(
                    "magnusctl: check: warning: magnus SERVES that chain as it "
                    "is and every verifying client rejects the handshake; this "
                    "is a warning and not a refusal, so check's exit status is "
                    "unchanged below and the worker will start\n");
    if (ca_unusable)
        magnusctl_diag("magnusctl: check: warning: upstream_tls_ca_file has no "
                    "usable trust anchor, so every verified https:// upstream "
                    "handshake will fail (502); this is a warning and not a "
                    "refusal, so check's exit status is unchanged below and "
                    "the worker will start\n");
    /* One format literal (no concatenation) with every argument cast
     * to the exact type its conversion names. */
    magnusctl_print("OK: %s valid, port=%u, %zu upstream(s), tls_material=%s, generation=%016llx\n",
                    argv[2], (unsigned) config.port,
                    (size_t) config.upstream_count,
                    magnusctl_tls_material(&config),
                    (unsigned long long) magnus_config_hash(&config));
    /* A bundle that is configured but inert is not a failure -- the
     * worker starts on it and so must this check (RT-119 A rows U6 and
     * U7) -- but silence would let an operator believe the bytes were
     * judged. Say which of the two conditions leaves it unread. */
    if (config.has_upstream_tls_ca_file
        && !magnus_tls_pem_config_loads_ca_bundle(&config)) {
        magnusctl_print("note: upstream_tls_ca_file is set but never read by a worker "
                        "(%s), so its contents were not checked\n",
                        !magnus_tls_pem_config_has_tls_upstream(&config)
                        ? "no https:// upstream"
                        : "upstream_tls_verify = off");
    }
    return 0;
}

static const char *
magnusctl_find_flag(int argc, char **argv, const char *name)
{
    if (argv == NULL || name == NULL || argc < 2) return NULL;
    for (int index = 0; index + 1 < argc; index++) {
        if (argv[index] != NULL && strcmp(argv[index], name) == 0)
            return argv[index + 1];
    }
    return NULL;
}

#define MAGNUSCTL_SNAPSHOT_MAX 65536

/* Mirrors magnusd_write_file_atomic() (src/magnusd.c): write to a unique
 * sibling temporary file, flush and fsync, close cleanly, then rename()
 * over `path`. On any error the temporary file is unlinked and `path` is
 * left untouched (never truncated in place). */
static bool
magnusctl_write_file_atomic(const char *path, const char *content,
                            size_t length)
{
    char tmp_path[4096] = {0};
    struct stat st = {0};
    bool has_mode = false;
    bool tmp_created = false;
    bool ok = false;
    int written_path = 0;
    int fd = -1;
    FILE *file = NULL;
    if (path == NULL || path[0] == '\0' || content == NULL) return false;
    has_mode = stat(path, &st) == 0;

    written_path = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp-XXXXXX", path);
    if (written_path < 0 || (size_t) written_path >= sizeof(tmp_path))
        return false;
    /* mkostemp(O_CLOEXEC), not mkstemp(): the same cycle0631 RT-121
     * CLOEXEC-audit fix as magnusd_write_file_atomic(), kept identical
     * on both halves of the staged-reload path so the two cannot drift. */
    fd = mkostemp(tmp_path, O_CLOEXEC);
    if (fd < 0) return false;
    tmp_created = true;
    if (has_mode && fchmod(fd, st.st_mode & 0777) != 0) goto done;
    file = fdopen(fd, "wb");
    if (file == NULL) goto done;
    fd = -1; /* ownership transferred to file: fclose() is the only
              * close from here, and the cleanup below closes fd only
              * while it is still >= 0 (double-close class). */
    if ((length > 0 && fwrite(content, 1, length, file) != length)
        || fflush(file) != 0)
        goto done;
    while (fsync(fileno(file)) != 0) {
        if (errno != EINTR) goto done;
    }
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

/* fopen() on an operator-named path, made finite (cycle2231 RT-117).
 *
 * `magnusctl reload <staged>` touched three operator-named paths with a
 * plain fopen(): the live config it snapshots for rollback, the staged
 * file it copies from, and the live config it copies into. open(2) of a
 * FIFO BLOCKS -- for reading until a writer appears, for writing until a
 * reader appears -- and a character device can block inside the driver,
 * so any of the three could park magnusctl before it had sent anything,
 * with the operator's only way out being Ctrl-C. That is a milder grade
 * than the same defect on magnusd (cycle1431 RT-112/RT-113: a parked
 * SUPERVISOR stops reaping children and answering the control socket),
 * but it is the same defect, and the two halves of a staged reload
 * should not disagree about what paths they accept: magnus_config_load()
 * has refused anything but a regular file since cycle2031 RT-116, and
 * `reload` has already run it over the staged path by the time it gets
 * here.
 *
 *   open   O_NONBLOCK, so the open itself cannot park. On a FIFO the
 *          write side returns ENXIO outright when no reader is attached;
 *          the read side returns an fd that fstat() then refuses.
 *   fstat  on the fd, not on the path, so there is no stat/open window.
 *   fcntl  clears O_NONBLOCK again before any stdio runs on top. A
 *          regular file never returns EAGAIN and so never needed it,
 *          but the flag has no business outliving the open it was for.
 *
 * Writes keep O_CREAT|O_TRUNC, i.e. exactly what fopen(path, "wb") did,
 * including following a symlinked config path to its target (see
 * magnusctl_resolve_staged_target() below for why that matters) and
 * including creating the file a dangling symlink points at.
 *
 * *cause receives a short reason on failure: strerror(errno) for every
 * errno a plain fopen() would have reported -- so those messages stay
 * byte-identical -- or "not a regular file" for the refusal that is new
 * here, with errno set to EINVAL so a caller testing `errno != ENOENT`
 * still takes its error arm. */
static FILE *
magnusctl_fopen_regular(const char *path, bool for_write, const char **cause)
{
    struct stat metadata = {0};
    int flags = for_write ? (O_WRONLY | O_CREAT | O_TRUNC) : O_RDONLY;
    int fd = -1;
    int saved_errno = 0;
    FILE *stream = NULL;

    if (cause == NULL) return NULL;
    *cause = NULL;
    if (path == NULL) {
        *cause = strerror(EINVAL);
        errno = EINVAL;
        return NULL;
    }
    fd = open(path, flags | O_CLOEXEC | O_NONBLOCK, 0666);
    if (fd < 0) {
        *cause = strerror(errno);
        return NULL;
    }
    if (fstat(fd, &metadata) != 0) {
        saved_errno = errno;
        *cause = strerror(saved_errno);
        goto fail;
    }
    if (!S_ISREG(metadata.st_mode)) {
        *cause = "not a regular file";
        saved_errno = EINVAL;
        goto fail;
    }
    if (fcntl(fd, F_SETFL, flags) != 0) {
        saved_errno = errno;
        *cause = strerror(saved_errno);
        goto fail;
    }
    stream = fdopen(fd, for_write ? "wb" : "rb");
    if (stream == NULL) {
        /* fdopen() failure leaves fd open and owned here. */
        saved_errno = errno;
        *cause = strerror(saved_errno);
        goto fail;
    }
    fd = -1; /* ownership transferred to stream; never close(fd) again */
    return stream;
fail:
    /* The one close site: fd is still owned on every path here and
     * is cleared after closing, so it cannot be closed twice. */
    if (fd >= 0 && close(fd) != 0 && saved_errno == 0)
        saved_errno = errno;
    fd = -1;
    errno = saved_errno != 0 ? saved_errno : EIO;
    return NULL;
}

/* The path a staged-reload rollback has to write, given the --config path
 * the operator named.
 *
 * cycle1031 RT-109, the sibling of cycle2031 F-11's rollback snapshot. The
 * two halves of a staged reload disagreed about what a symlinked config
 * path means, and in opposite directions:
 *
 *   staging   the staging write (fopen(config_path, "wb") then, and
 *             magnusctl_fopen_regular(config_path, true, ...) since
 *             cycle2231 RT-117, with the same O_CREAT|O_TRUNC) FOLLOWS
 *             the symlink -- the staged
 *             bytes land in the link's target, which is exactly what an
 *             operator who symlinks /etc/magnus/magnus.conf at a
 *             version-controlled file expects.
 *   rollback  magnusctl_write_file_atomic() rename()s a temporary file
 *             over `path`, and rename() REPLACES the symlink itself; the
 *             !has_previous arm's unlink() likewise removes the link, not
 *             its target.
 *
 * So a reload that failed -- the one case that is supposed to be a
 * no-op -- used to leave two kinds of damage behind. Measured with
 * `live.conf -> real.conf` and a magnusd that never answered:
 *   - live.conf came back as a *regular file* carrying the old config,
 *     the operator's symlink silently gone, and
 *   - real.conf kept the REJECTED staged config, so the on-disk file at
 *     the real path claimed a config magnusd never applied -- precisely
 *     the out-of-step state F-11's snapshot exists to prevent, which it
 *     simply did not survive a symlinked config path. The next reload
 *     then snapshots the new regular file, making the drift permanent
 *     and invisible.
 *
 * Resolving the path makes the rollback follow the symlink exactly as the
 * staging write did, so the pair is symmetric by construction.
 * canonicalize_file_name() resolves every component (final one
 * included) and ../ spellings with
 * it, which is the same "compare the file, not its name" rule the
 * staged-equals-live inode check already applies.
 *
 * On failure (canonicalization needs the file to exist) the
 * operator's own path is returned unchanged: that is the
 * pre-existing behaviour, never worse than it was. */
static const char *
magnusctl_resolve_staged_target(const char *config_path, char *buffer,
                                size_t capacity)
{
    /* Allocating canonicalize_file_name(): no fixed PATH_MAX buffer. */
    char *resolved = NULL;
    size_t resolved_length = 0;
    if (config_path == NULL || buffer == NULL || capacity == 0)
        return config_path;
    resolved = canonicalize_file_name(config_path);
    if (resolved == NULL) return config_path;
    resolved_length = strlen(resolved);
    /* resolved_length + 1 <= capacity, proved before the copy. */
    if (resolved_length >= capacity
        || !magnus_strcopy(buffer, capacity, resolved)) {
        free(resolved);
        resolved = NULL;
        return config_path;
    }
    free(resolved);
    resolved = NULL;
    return buffer;
}

static bool
magnusctl_restore_config(const char *config_path, bool has_previous,
                         const char *previous_content, size_t previous_length)
{
    if (config_path == NULL || config_path[0] == '\0') return false;
    if (!has_previous) {
        return unlink(config_path) == 0 || errno == ENOENT;
    }
    if (previous_content == NULL) return false;
    return magnusctl_write_file_atomic(config_path, previous_content,
                                       previous_length);
}

static int
magnusctl_reload(int argc, char **argv)
{
    const char *socket_path = magnusctl_find_flag(argc, argv, "--socket");
    const char *config_path = magnusctl_find_flag(argc, argv, "--config");
    const char *stage_path = NULL;
    char response[320] = {0};
    static char previous_content[MAGNUSCTL_SNAPSHOT_MAX];
    /* The path a rollback must actually write back to. Normally
     * `config_path` itself; see magnusctl_resolve_staged_target() for the
     * symlinked-config case this exists for (cycle1031 RT-109). */
    static char restore_buffer[PATH_MAX];
    const char *restore_path = config_path;
    size_t previous_length = 0;
    bool has_previous = false;
    bool staged_over_config = false;
    bool is_ok = false;
    bool is_rolled_back = false;

    /* skip "reload" (argv[1]) and every --flag/value pair; whatever single
     * argument is left over is the optional staged-content path. */
    if (argv == NULL || argc < 2) magnusctl_usage(NULL);
    for (int index = 2; index < argc; index++) {
        if (argv[index] == NULL) continue;
        if (strcmp(argv[index], "--socket") == 0
            || strcmp(argv[index], "--config") == 0) {
            index++;
            continue;
        }
        stage_path = argv[index];
    }
    if (socket_path == NULL) magnusctl_usage(argv[0]);

    if (stage_path != NULL) {
        magnus_config_t staged = {0};
        char error[192] = {0};
        struct stat live_stat = {0};
        struct stat stage_stat = {0};
        const char *cause = NULL;
        FILE *previous = NULL;
        FILE *source = NULL;
        FILE *dest = NULL;
        int byte = EOF;
        if (config_path == NULL) magnusctl_usage(argv[0]);
        if (magnus_config_load(stage_path, &staged, error, sizeof(error))
            != MAGNUS_CONFIG_OK) {
            magnusctl_diag("magnusctl: reload: staged config invalid: %s\n",
                        error);
            return 1;
        }
        /* Snapshot whatever is live at config_path *before* overwriting it,
         * so a non-OK/non-ROLLED_BACK response below can put it back --
         * otherwise the on-disk file would claim a config magnusd never
         * actually applied, out of step with what magnus is really
         * running. Refuse to stage if the existing config reaches or
         * exceeds the 64 KiB snapshot limit rather than silently saving a
         * truncated rollback copy (cycle2031 F-11). */
        previous_content[0] = '\0';
        errno = 0;
        previous = magnusctl_fopen_regular(config_path, false, &cause);
        if (previous != NULL) {
            size_t read_length = fread(previous_content, 1,
                                       sizeof(previous_content), previous);
            int read_error = ferror(previous) || fstat(fileno(previous), &live_stat) != 0;
            if (fclose(previous) != 0) read_error = 1;
            previous = NULL;
            if (read_length > sizeof(previous_content))
                read_error = 1;
            if (read_error) {
                magnusctl_diag("magnusctl: reload: failed to read '%s' for "
                            "rollback snapshot\n", config_path);
                return 1;
            }
            if (read_length >= sizeof(previous_content)) {
                magnusctl_diag("magnusctl: reload: existing config '%s' reaches or exceeds %zu-byte rollback snapshot limit\n",
                            config_path, (size_t) sizeof(previous_content));
                return 1;
            }
            if (read_length >= sizeof(previous_content)) return 1;
            previous_content[read_length] = '\0';
            previous_length = read_length;
            has_previous = true;
        } else if (errno != ENOENT) {
            magnusctl_diag("magnusctl: reload: cannot snapshot '%s': %s\n",
                        config_path, cause != NULL ? cause : "unknown");
            return 1;
        }
        source = magnusctl_fopen_regular(stage_path, false, &cause);
        if (source == NULL) {
            magnusctl_diag("magnusctl: reload: cannot stage '%s': %s\n",
                        stage_path, cause != NULL ? cause : "unknown");
            return 1;
        }
        /* Opening the destination with "wb" would truncate the input
         * before the first read, including through a hard link. */
        if (has_previous) {
            if (fstat(fileno(source), &stage_stat) != 0) {
                magnusctl_diag("magnusctl: reload: cannot stat '%s': %s\n",
                            stage_path, strerror(errno));
                if (fclose(source) != 0)
                    magnusctl_diag("magnusctl: reload: closing staged config failed: %s\n",
                                strerror(errno));
                source = NULL;
                return 1;
            }
            if (live_stat.st_dev == stage_stat.st_dev
                && live_stat.st_ino == stage_stat.st_ino) {
                magnusctl_diag("magnusctl: reload: staged and live configs "
                            "are the same file\n");
                if (fclose(source) != 0)
                    magnusctl_diag("magnusctl: reload: closing staged config failed: %s\n",
                                strerror(errno));
                source = NULL;
                return 1;
            }
        }
        dest = magnusctl_fopen_regular(config_path, true, &cause);
        if (dest == NULL) {
            magnusctl_diag("magnusctl: reload: cannot stage '%s' into "
                        "'%s': %s\n", stage_path, config_path,
                        cause != NULL ? cause : "unknown");
            if (fclose(source) != 0)
                magnusctl_diag("magnusctl: reload: closing staged config failed: %s\n",
                            strerror(errno));
            source = NULL;
            return 1;
        }
        /* Resolved *after* the open above, so it also names the file a
         * dangling-symlink config_path just created. */
        restore_path = magnusctl_resolve_staged_target(config_path,
                                                       restore_buffer,
                                                       sizeof(restore_buffer));
        while ((byte = fgetc(source)) != EOF) {
            if (fputc(byte, dest) == EOF) break;
        }
        {
            bool io_ok = !ferror(source) && !ferror(dest);
            bool close_ok = fclose(dest) == 0;
            bool source_close_ok = false;
            dest = NULL;
            source_close_ok = fclose(source) == 0;
            source = NULL;
            if (!io_ok || !close_ok || !source_close_ok) {
                magnusctl_diag("magnusctl: reload: failed staging '%s' into "
                            "'%s'\n", stage_path, config_path);
                if (!magnusctl_restore_config(restore_path, has_previous,
                                              previous_content,
                                              previous_length))
                    magnusctl_diag("magnusctl: reload: warning: could not "
                                "restore '%s' after failed staging\n",
                                config_path);
                return 1;
            }
        }
        staged_over_config = true;
    }

    if (!magnusctl_command(socket_path, MAGNUSD_CMD_RELOAD, response,
                           sizeof(response))) {
        magnusctl_diag("magnusctl: reload: no response from magnusd\n");
        if (staged_over_config && config_path != NULL && socket_path != NULL)
            magnusctl_diag("magnusctl: attempting local restore of '%s'. "
                        "The server may still apply the staged config. "
                        "Check for divergence with magnusctl status --socket "
                        "'%s' --config '%s' before retrying.\n",
                        config_path, socket_path, config_path);
        if (staged_over_config
            && !magnusctl_restore_config(restore_path, has_previous,
                                         previous_content, previous_length)) {
            magnusctl_diag("magnusctl: reload: warning: could not restore "
                        "'%s' after lost connection\n", config_path);
        }
        return 1;
    }
    bool output_ok = printf("%s\n", response) >= 0;
    size_t response_length = strlen(response);
    if (!output_ok) clearerr(stdout);
    /* Index reads are bounded by the measured length first, so
     * response[2]/response[11] are never read past the terminator
     * a checker cannot see through strncmp(). */
    is_ok = response_length >= 2 && strncmp(response, "OK", 2) == 0
        && (response_length == 2 || response[2] == ' ');
    is_rolled_back = response_length >= 11
        && strncmp(response, "ROLLED_BACK", 11) == 0
        && (response_length == 11 || response[11] == ' ');
    /* ROLLED_BACK already restored the verified snapshot atomically. Any
     * other non-OK reply (REJECTED, ERROR, or unexpected output) must
     * restore the local pre-stage snapshot (cycle2031 F-11). */
    if (staged_over_config && !is_ok && !is_rolled_back) {
        if (!magnusctl_restore_config(restore_path, has_previous,
                                      previous_content, previous_length)) {
            magnusctl_diag("magnusctl: reload: warning: could not restore "
                        "'%s' after a %s response\n", config_path,
                        response);
        }
    }
    return is_ok && output_ok ? 0 : 1;
}

static int
magnusctl_status(int argc, char **argv)
{
    const char *socket_path = NULL;
    const char *path = NULL;
    if (argv == NULL || argc < 2 || argv[argc - 1] == NULL)
        magnusctl_usage(argv != NULL ? argv[0] : NULL);
    socket_path = magnusctl_find_flag(argc, argv, "--socket");
    path = magnusctl_find_flag(argc, argv, "--config");
    if (strcmp(argv[argc - 1], "--config") == 0) magnusctl_usage(argv[0]);
    char response[320] = {0};
    if (socket_path == NULL) magnusctl_usage(argv[0]);
    if (!magnusctl_command(socket_path, MAGNUSD_CMD_STATUS, response,
                           sizeof(response))) {
        magnusctl_diag("magnusctl: status: no response from magnusd\n");
        return 1;
    }
    /* RT-127: opt-in comparison keeps legacy STATUS output unchanged.
     * These are two snapshots, not a barrier against concurrent reloads.
     * Compare parsed generations, just like check, not raw file bytes. */
    if (path && strncmp(response, "OK ", 3) == 0) {
        magnus_config_t config = {0};
        char error[192] = {0};
        char disk[17] = {0};
        int hash_written = 0;
        size_t response_length = strlen(response);
        const char *hash = strstr(response, " config_hash=");
        size_t hash_offset = 0;
        bool hash_valid = false;
        if (hash != NULL) {
            /* " config_hash=" is 13 bytes; the offset arithmetic is
             * bounded against the measured response length before
             * hash[0..16] is touched. */
            hash_offset = (size_t) (hash - response) + 13;
            if (hash_offset <= response_length
                && response_length - hash_offset >= 16) {
                hash = response + hash_offset;
                hash_valid = true;
                for (size_t i = 0; i < 16; i++) {
                    char c = hash[i];
                    if (!((c >= '0' && c <= '9')
                          || (c >= 'a' && c <= 'f')))
                        hash_valid = false;
                }
                if (hash_offset + 16 < response_length
                    && hash[16] != ' ')
                    hash_valid = false;
            }
        }
        if (!hash_valid) {
            magnusctl_diag("magnusctl: status: missing or invalid config_hash\n");
            return 1;
        }
        if (magnus_config_load(path, &config, error, sizeof(error))
            != MAGNUS_CONFIG_OK) {
            magnusctl_diag("magnusctl: status: cannot compare '%s': %s\n",
                        path, error);
            return 1;
        }
        /* RT-154: dropped snprintf() return. Checked rather than
         * truncated: the memcmp() below reads exactly 16 bytes of
         * `disk`, so a short render would compare uninitialized bytes.
         * Unreachable -- "%016llx" of a 64-bit value is exactly 16
         * characters and `disk` is 17 bytes -- but stated. */
        hash_written = snprintf(disk, sizeof(disk), "%016llx",
                                (unsigned long long) magnus_config_hash(&config));
        if (hash_written != 16) {
            magnusctl_diag("magnusctl: status: cannot render disk config_hash\n");
            return 1;
        }
        bool match = memcmp(hash, disk, 16) == 0;
        magnusctl_print("%s disk_hash=%s config_match=%s\n", response, disk,
                        match ? "yes" : "no");
        if (!match)
            magnusctl_diag("magnusctl: status: config mismatch with '%s'\n", path);
        return match ? 0 : 1;
    }
    magnusctl_print("%s\n", response);
    return strlen(response) >= 2
        && strncmp(response, "OK", 2) == 0 ? 0 : 1;
}

/* Roadmap 5d-1 (Runtime API expansion): tells the running magnus child
 * to stop accepting new connections while finishing every one already
 * in flight -- see magnusd_protocol.h's own MAGNUSD_CMD_DRAIN doc
 * comment for the full mechanism. Mirrors magnusctl_shutdown()'s own
 * shape exactly. */
static int
magnusctl_drain(int argc, char **argv)
{
    const char *socket_path = magnusctl_find_flag(argc, argv, "--socket");
    char response[320] = {0};
    if (socket_path == NULL) magnusctl_usage(argv[0]);
    if (!magnusctl_command(socket_path, MAGNUSD_CMD_DRAIN, response,
                           sizeof(response))) {
        magnusctl_diag("magnusctl: drain: no response from magnusd\n");
        return 1;
    }
    magnusctl_print("%s\n", response);
    return strlen(response) >= 2
        && strncmp(response, "OK", 2) == 0 ? 0 : 1;
}

/* Roadmap 5e-1 (zero-downtime binary upgrade): the trailing positional
 * argument (if any -- the same "skip every --flag/value pair, whatever
 * single bare word survives" scan magnusctl_reload()'s own
 * <new-content-path> argument already uses) is a new binary path;
 * omitted, magnusd re-executes whatever binary path it was already
 * configured with. See magnusd_protocol.h's own MAGNUSD_CMD_UPGRADE
 * doc comment for the wire shape. */
static int
magnusctl_upgrade(int argc, char **argv)
{
    const char *socket_path = magnusctl_find_flag(argc, argv, "--socket");
    const char *binary_path = NULL;
    char command[MAGNUS_CONFIG_PATH_MAX + 16] = {0};
    char response[320] = {0};
    if (argv == NULL || argc < 2) magnusctl_usage(NULL);
    if (socket_path == NULL) magnusctl_usage(argv[0]);
    for (int index = 2; index < argc; index++) {
        if (argv[index] == NULL || argv[index][0] == '\0') continue;
        if (argv[index][0] == '-') {
            index++; /* skip this flag's own value too */
            continue;
        }
        binary_path = argv[index];
        break;
    }
    if (binary_path != NULL) {
        /* Resolve against THIS process's cwd, not magnusd's: the path
         * names the binary the operator means, and magnusd must
         * receive the canonical absolute form its exec allowlist
         * accepts. An unresolvable absolute path is still sent so
         * magnusd itself answers REJECTED (its verdict, audited
         * there); an unresolvable relative one cannot be named
         * unambiguously and is refused here. */
        char *resolved = canonicalize_file_name(binary_path);
        const char *effective = resolved != NULL ? resolved : binary_path;
        int command_length = 0;
        if (resolved == NULL && binary_path[0] != '/') {
            magnusctl_diag("magnusctl: upgrade: cannot resolve "
                        "binary path '%s'\n", binary_path);
            free(resolved);
            resolved = NULL;
            return 1;
        }
        command_length = snprintf(command, sizeof(command), "%s %s",
                                  MAGNUSD_CMD_UPGRADE, effective);
        free(resolved);
        resolved = NULL;
        if (command_length < 0
            || (size_t) command_length >= sizeof(command)) {
            magnusctl_diag("magnusctl: upgrade: binary path too long\n");
            return 1;
        }
    } else {
        /* RT-154: strcpy() of a compile-time literal into a
         * MAGNUS_CONFIG_PATH_MAX + 16 byte buffer, now a
         * capacity-carrying copy. */
        magnus_strcopy_trunc(command, sizeof(command), MAGNUSD_CMD_UPGRADE);
    }
    if (!magnusctl_command(socket_path, command, response, sizeof(response))) {
        magnusctl_diag("magnusctl: upgrade: no response from magnusd\n");
        return 1;
    }
    magnusctl_print("%s\n", response);
    return strlen(response) >= 2
        && strncmp(response, "OK", 2) == 0 ? 0 : 1;
}

static int
magnusctl_shutdown(int argc, char **argv)
{
    const char *socket_path = magnusctl_find_flag(argc, argv, "--socket");
    char response[320] = {0};
    if (socket_path == NULL) magnusctl_usage(argv[0]);
    if (!magnusctl_command(socket_path, MAGNUSD_CMD_SHUTDOWN, response,
                           sizeof(response))) {
        magnusctl_diag("magnusctl: shutdown: no response from magnusd\n");
        return 1;
    }
    magnusctl_print("%s\n", response);
    return strlen(response) >= 2
        && strncmp(response, "OK", 2) == 0 ? 0 : 1;
}

/* cycle1231 RT-122: the third binary in the RT-121 family.
 *
 * RT-121 closed inherited strays in `magnus` and `magnusd` and left
 * `magnusctl` alone, on the reading that a control command is short
 * enough not to matter. Before RT-126 it was unbounded:
 * magnusctl_command() sent one line and then blocked in recv(2) with
 * no SO_RCVTIMEO until a reply arrives, so a control socket that
 * accepts and never answers -- a magnusd wedged inside a candidate
 * health wait, one stopped with SIGSTOP, or any same-uid process
 * holding that path (magnusctl_connect() authenticates the peer's UID,
 * which a wedged or hostile peer of the operator's own UID satisfies)
 * -- parks magnusctl indefinitely. Measured on the 2.66.0 tree against
 * a socket that accepts and never replies: `magnusctl status` was
 * still alive after 4.5s holding the invoker's `deploy.lock` on fd 9,
 * i.e. precisely round 49's shape. And magnusctl is the binary a
 * deploy script, an ExecStartPre= and this project's own
 * `flock -o /tmp/magnus-test.lock -c 'make test'` harness run INSIDE
 * the lock they hold.
 *
 * The keep set is empty, and that is not a simplification: magnusctl is
 * handed no descriptor by number by anything in this product. Its own
 * control socket, its mkostemp() staging file and every config read are
 * created after this line (all O_CLOEXEC/SOCK_CLOEXEC already), it
 * never forks or exec()s, and its only inherited contract is
 * stdout/stderr -- which this never touches. See src/magnus_fdguard.h. */
static void
magnusctl_close_inherited_fds(void)
{
    magnus_fdguard_close_inherited(NULL, 0);
}

int
main(int argc, char **argv)
{
    magnusctl_close_inherited_fds();
    if (argv == NULL || argc < 2 || argv[0] == NULL || argv[1] == NULL)
        magnusctl_usage(argv != NULL ? argv[0] : NULL);
    if (strcmp(argv[1], "check") == 0) return magnusctl_check(argc, argv);
    if (strcmp(argv[1], "reload") == 0) return magnusctl_reload(argc, argv);
    if (strcmp(argv[1], "status") == 0) return magnusctl_status(argc, argv);
    if (strcmp(argv[1], "drain") == 0) return magnusctl_drain(argc, argv);
    if (strcmp(argv[1], "upgrade") == 0) return magnusctl_upgrade(argc, argv);
    if (strcmp(argv[1], "shutdown") == 0) return magnusctl_shutdown(argc, argv);
    magnusctl_usage(argv[0]);
    return 2;
}
