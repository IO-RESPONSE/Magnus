/* magnusctl -- thin CLI for magnusd.
 *
 * `check` validates a config file standalone (magnus_config.c, no running
 * magnusd needed -- the "nginx -t" pattern). `reload`, `status`, `drain`
 * (roadmap 5d-1, Runtime API expansion), `upgrade` (roadmap 5e-1,
 * zero-downtime binary upgrade), and `shutdown` are one-line commands
 * sent over magnusd's Unix domain control socket; see src/magnusd.c and
 * src/magnusd_protocol.h. */

#include "magnus_config.h"
#include "magnusd_protocol.h"

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static void
magnusctl_usage(const char *program)
{
    fprintf(stderr,
            "usage: %s check <config-path>\n"
            "       %s reload --socket <path> --config <path> "
            "[<new-content-path>]\n"
            "       %s status --socket <path>\n"
            "       %s drain --socket <path>\n"
            "       %s upgrade --socket <path> [<new-binary-path>]\n"
            "       %s shutdown --socket <path>\n",
            program, program, program, program, program, program);
    exit(2);
}

static int
magnusctl_connect(const char *socket_path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un address = {0};
    struct ucred cred = { .pid = 0, .uid = (uid_t) -1, .gid = (gid_t) -1 };
    socklen_t cred_len = sizeof(cred);
    if (fd < 0) return -1;
    if (strlen(socket_path) >= sizeof(address.sun_path)) {
        close(fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, socket_path);
    if (connect(fd, (struct sockaddr *) &address, sizeof(address)) < 0) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }
    /* Mutual authentication (cycle2031 F-14): verify the control-socket
     * server runs as the same effective UID so a socket planted by
     * another local user cannot spoof STATUS/RELOAD/UPGRADE responses. */
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) < 0) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }
    if (cred_len != sizeof(cred) || cred.pid <= 0 || cred.uid != geteuid()) {
        close(fd);
        errno = EACCES;
        return -1;
    }
    return fd;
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
    int fd = magnusctl_connect(socket_path);
    /* Large enough for UPGRADE's own optional "<command> <new-binary-
     * path>" shape (see magnusd_protocol.h's own MAGNUSD_CMD_UPGRADE
     * doc comment) -- every other command here is still a bare
     * keyword, well under the old 64-byte size this replaced. */
    char line[MAGNUS_CONFIG_PATH_MAX + 16];
    size_t length = 0;
    ssize_t written;

    if (fd < 0) {
        fprintf(stderr, "magnusctl: cannot connect to '%s': %s\n",
                socket_path, strerror(errno));
        return false;
    }
    snprintf(line, sizeof(line), "%s\n", command);
    written = send(fd, line, strlen(line), MSG_NOSIGNAL);
    if (written < 0 || (size_t) written != strlen(line)) {
        close(fd);
        return false;
    }
    while (length + 1 < response_capacity) {
        char byte;
        ssize_t received = recv(fd, &byte, 1, 0);
        if (received <= 0) break;
        if (byte == '\n') break;
        response[length++] = byte;
    }
    response[length] = '\0';
    close(fd);
    return true;
}

static int
magnusctl_check(int argc, char **argv)
{
    magnus_config_t config;
    char error[192];
    if (argc != 3) magnusctl_usage(argv[0]);
    if (magnus_config_load(argv[2], &config, error, sizeof(error))
        != MAGNUS_CONFIG_OK) {
        fprintf(stderr, "magnusctl: check: %s\n", error);
        return 1;
    }
    printf("OK: %s valid, port=%u, %zu upstream(s), generation=%016llx\n",
           argv[2], config.port, config.upstream_count,
           (unsigned long long) magnus_config_hash(&config));
    return 0;
}

static const char *
magnusctl_find_flag(int argc, char **argv, const char *name)
{
    for (int index = 0; index + 1 < argc; index++) {
        if (strcmp(argv[index], name) == 0) return argv[index + 1];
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
    char tmp_path[4096];
    struct stat st;
    bool has_mode = stat(path, &st) == 0;
    int written_path;
    int fd;
    FILE *file;

    written_path = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp-XXXXXX", path);
    if (written_path < 0 || (size_t) written_path >= sizeof(tmp_path))
        return false;
    fd = mkstemp(tmp_path);
    if (fd < 0) return false;
    if (has_mode) (void) fchmod(fd, st.st_mode & 0777);
    file = fdopen(fd, "wb");
    if (file == NULL) {
        close(fd);
        unlink(tmp_path);
        return false;
    }
    if ((length > 0 && fwrite(content, 1, length, file) != length)
        || fflush(file) != 0) {
        fclose(file);
        unlink(tmp_path);
        return false;
    }
    while (fsync(fileno(file)) != 0) {
        if (errno != EINTR) {
            fclose(file);
            unlink(tmp_path);
            return false;
        }
    }
    if (fclose(file) != 0) {
        unlink(tmp_path);
        return false;
    }
    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return false;
    }
    return true;
}

/* The path a staged-reload rollback has to write, given the --config path
 * the operator named.
 *
 * cycle1031 RT-109, the sibling of cycle2031 F-11's rollback snapshot. The
 * two halves of a staged reload disagreed about what a symlinked config
 * path means, and in opposite directions:
 *
 *   staging   fopen(config_path, "wb") FOLLOWS the symlink -- the staged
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
 * staging write did, so the pair is symmetric by construction. realpath()
 * resolves every component (final one included) and ../ spellings with
 * it, which is the same "compare the file, not its name" rule the
 * staged-equals-live inode check already applies.
 *
 * On failure (realpath() needs the file to exist, and PATH_MAX is a
 * ceiling) the operator's own path is returned unchanged: that is the
 * pre-existing behaviour, never worse than it was. */
static const char *
magnusctl_resolve_staged_target(const char *config_path, char *buffer,
                                size_t capacity)
{
    char resolved[PATH_MAX];
    if (capacity < sizeof(resolved)) return config_path;
    if (realpath(config_path, resolved) == NULL) return config_path;
    if (strlen(resolved) >= capacity) return config_path;
    memcpy(buffer, resolved, strlen(resolved) + 1);
    return buffer;
}

static bool
magnusctl_restore_config(const char *config_path, bool has_previous,
                         const char *previous_content, size_t previous_length)
{
    if (!has_previous) {
        return unlink(config_path) == 0 || errno == ENOENT;
    }
    return magnusctl_write_file_atomic(config_path, previous_content,
                                       previous_length);
}

static int
magnusctl_reload(int argc, char **argv)
{
    const char *socket_path = magnusctl_find_flag(argc, argv, "--socket");
    const char *config_path = magnusctl_find_flag(argc, argv, "--config");
    const char *stage_path = NULL;
    char response[256];
    static char previous_content[MAGNUSCTL_SNAPSHOT_MAX];
    /* The path a rollback must actually write back to. Normally
     * `config_path` itself; see magnusctl_resolve_staged_target() for the
     * symlinked-config case this exists for (cycle1031 RT-109). */
    static char restore_buffer[PATH_MAX];
    const char *restore_path = config_path;
    size_t previous_length = 0;
    bool has_previous = false;
    bool staged_over_config = false;
    bool is_ok;
    bool is_rolled_back;

    /* skip "reload" (argv[1]) and every --flag/value pair; whatever single
     * argument is left over is the optional staged-content path. */
    for (int index = 2; index < argc; index++) {
        if (strcmp(argv[index], "--socket") == 0
            || strcmp(argv[index], "--config") == 0) {
            index++;
            continue;
        }
        stage_path = argv[index];
    }
    if (socket_path == NULL) magnusctl_usage(argv[0]);

    if (stage_path != NULL) {
        magnus_config_t staged;
        char error[192];
        struct stat live_stat, stage_stat;
        FILE *previous;
        FILE *source;
        FILE *dest;
        int byte;
        if (config_path == NULL) magnusctl_usage(argv[0]);
        if (magnus_config_load(stage_path, &staged, error, sizeof(error))
            != MAGNUS_CONFIG_OK) {
            fprintf(stderr, "magnusctl: reload: staged config invalid: %s\n",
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
        previous = fopen(config_path, "rb");
        if (previous != NULL) {
            size_t read_length = fread(previous_content, 1,
                                       sizeof(previous_content), previous);
            int read_error = ferror(previous) || fstat(fileno(previous), &live_stat) != 0;
            fclose(previous);
            if (read_error) {
                fprintf(stderr, "magnusctl: reload: failed to read '%s' for "
                                "rollback snapshot\n", config_path);
                return 1;
            }
            if (read_length >= sizeof(previous_content)) {
                fprintf(stderr, "magnusctl: reload: existing config '%s' "
                                "reaches or exceeds %zu-byte rollback "
                                "snapshot limit\n",
                        config_path, sizeof(previous_content));
                return 1;
            }
            previous_content[read_length] = '\0';
            previous_length = read_length;
            has_previous = true;
        } else if (errno != ENOENT) {
            fprintf(stderr, "magnusctl: reload: cannot snapshot '%s': %s\n",
                    config_path, strerror(errno));
            return 1;
        }
        source = fopen(stage_path, "rb");
        if (source == NULL) {
            fprintf(stderr, "magnusctl: reload: cannot stage '%s': %s\n",
                    stage_path, strerror(errno));
            return 1;
        }
        /* Opening the destination with "wb" would truncate the input
         * before the first read, including through a hard link. */
        if (has_previous) {
            if (fstat(fileno(source), &stage_stat) != 0) {
                fprintf(stderr, "magnusctl: reload: cannot stat '%s': %s\n",
                        stage_path, strerror(errno));
                fclose(source);
                return 1;
            }
            if (live_stat.st_dev == stage_stat.st_dev
                && live_stat.st_ino == stage_stat.st_ino) {
                fprintf(stderr, "magnusctl: reload: staged and live configs are the same file\n");
                fclose(source);
                return 1;
            }
        }
        dest = fopen(config_path, "wb");
        if (dest == NULL) {
            fprintf(stderr, "magnusctl: reload: cannot stage '%s' into "
                            "'%s': %s\n", stage_path, config_path,
                    strerror(errno));
            fclose(source);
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
            fclose(source);
            if (!io_ok || !close_ok) {
                fprintf(stderr, "magnusctl: reload: failed staging '%s' into "
                                "'%s'\n", stage_path, config_path);
                (void) magnusctl_restore_config(restore_path, has_previous,
                                                previous_content,
                                                previous_length);
                return 1;
            }
        }
        staged_over_config = true;
    }

    if (!magnusctl_command(socket_path, MAGNUSD_CMD_RELOAD, response,
                           sizeof(response))) {
        fprintf(stderr, "magnusctl: reload: no response from magnusd\n");
        if (staged_over_config
            && !magnusctl_restore_config(restore_path, has_previous,
                                         previous_content, previous_length)) {
            fprintf(stderr, "magnusctl: reload: warning: could not restore "
                            "'%s' after lost connection\n", config_path);
        }
        return 1;
    }
    printf("%s\n", response);
    is_ok = strncmp(response, "OK", 2) == 0
        && (response[2] == '\0' || response[2] == ' ');
    is_rolled_back = strncmp(response, "ROLLED_BACK", 11) == 0
        && (response[11] == '\0' || response[11] == ' ');
    /* ROLLED_BACK already restored the verified snapshot atomically. Any
     * other non-OK reply (REJECTED, ERROR, or unexpected output) must
     * restore the local pre-stage snapshot (cycle2031 F-11). */
    if (staged_over_config && !is_ok && !is_rolled_back) {
        if (!magnusctl_restore_config(restore_path, has_previous,
                                      previous_content, previous_length)) {
            fprintf(stderr, "magnusctl: reload: warning: could not restore "
                            "'%s' after a %s response\n", config_path,
                    response);
        }
    }
    return is_ok ? 0 : 1;
}

static int
magnusctl_status(int argc, char **argv)
{
    const char *socket_path = magnusctl_find_flag(argc, argv, "--socket");
    char response[256];
    if (socket_path == NULL) magnusctl_usage(argv[0]);
    if (!magnusctl_command(socket_path, MAGNUSD_CMD_STATUS, response,
                           sizeof(response))) {
        fprintf(stderr, "magnusctl: status: no response from magnusd\n");
        return 1;
    }
    printf("%s\n", response);
    return strncmp(response, "OK", 2) == 0 ? 0 : 1;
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
    char response[256];
    if (socket_path == NULL) magnusctl_usage(argv[0]);
    if (!magnusctl_command(socket_path, MAGNUSD_CMD_DRAIN, response,
                           sizeof(response))) {
        fprintf(stderr, "magnusctl: drain: no response from magnusd\n");
        return 1;
    }
    printf("%s\n", response);
    return strncmp(response, "OK", 2) == 0 ? 0 : 1;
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
    char command[MAGNUS_CONFIG_PATH_MAX + 16];
    char response[320];
    if (socket_path == NULL) magnusctl_usage(argv[0]);
    for (int index = 2; index < argc; index++) {
        if (argv[index][0] == '-') {
            index++; /* skip this flag's own value too */
            continue;
        }
        binary_path = argv[index];
        break;
    }
    if (binary_path != NULL) {
        if (snprintf(command, sizeof(command), "%s %s", MAGNUSD_CMD_UPGRADE,
                     binary_path)
            >= (int) sizeof(command)) {
            fprintf(stderr, "magnusctl: upgrade: binary path too long\n");
            return 1;
        }
    } else {
        strcpy(command, MAGNUSD_CMD_UPGRADE);
    }
    if (!magnusctl_command(socket_path, command, response, sizeof(response))) {
        fprintf(stderr, "magnusctl: upgrade: no response from magnusd\n");
        return 1;
    }
    printf("%s\n", response);
    return strncmp(response, "OK", 2) == 0 ? 0 : 1;
}

static int
magnusctl_shutdown(int argc, char **argv)
{
    const char *socket_path = magnusctl_find_flag(argc, argv, "--socket");
    char response[256];
    if (socket_path == NULL) magnusctl_usage(argv[0]);
    if (!magnusctl_command(socket_path, MAGNUSD_CMD_SHUTDOWN, response,
                           sizeof(response))) {
        fprintf(stderr, "magnusctl: shutdown: no response from magnusd\n");
        return 1;
    }
    printf("%s\n", response);
    return strncmp(response, "OK", 2) == 0 ? 0 : 1;
}

int
main(int argc, char **argv)
{
    if (argc < 2) magnusctl_usage(argv[0]);
    if (strcmp(argv[1], "check") == 0) return magnusctl_check(argc, argv);
    if (strcmp(argv[1], "reload") == 0) return magnusctl_reload(argc, argv);
    if (strcmp(argv[1], "status") == 0) return magnusctl_status(argc, argv);
    if (strcmp(argv[1], "drain") == 0) return magnusctl_drain(argc, argv);
    if (strcmp(argv[1], "upgrade") == 0) return magnusctl_upgrade(argc, argv);
    if (strcmp(argv[1], "shutdown") == 0) return magnusctl_shutdown(argc, argv);
    magnusctl_usage(argv[0]);
    return 2;
}
