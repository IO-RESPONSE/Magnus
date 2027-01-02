#include "magnus_config.h"
#include "magnus_diag.h"
#include "magnus_format.h"

#include "magnus_strcopy.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <syslog.h>

/* Follow the same path as the loader. Recheck on every reload, even
 * when only chmod changed. This snapshot never gates admission. */
void
magnus_warn_permissions(const char *path, bool private_key,
                        void (*audit)(const char *))
{
    struct stat metadata = {0};
    mode_t mask = private_key ? 0066 : 0022;
    char safe_path[PATH_MAX] = {0};
    char message[PATH_MAX + 160] = {0};

    if (path == NULL || path[0] == '\0') return;
    if (magnus_diag_sanitize_log(safe_path, sizeof(safe_path), path) == 0)
        return;
    if (stat(path, &metadata) != 0) {
        magnus_diag("warning: cannot inspect permissions: %s (errno %d)\n",
                    safe_path, errno);
        return;
    }
    if ((metadata.st_mode & mask) == 0) return;
    magnus_strfmt_trunc(message, sizeof(message),
                        "warning: unsafe permissions %04o on %s (%s): %s",
                        (unsigned)(metadata.st_mode & 07777),
                        private_key ? "TLS private key" : "config file",
                        private_key ? "group/world readable or writable"
                                    : "group/world writable", safe_path);
    magnus_diag("%s\n", message);
    if (audit != NULL)
        audit(message);
    else
        syslog(LOG_AUTHPRIV | LOG_WARNING, "%s", message);
}

/* Read-only cleanup must preserve the read/openat result and errno.
 * Never retry close on Linux: the descriptor may already be reused. */
static void
magnus_config_close_fd(int fd)
{
    int saved_errno = errno;
    if (fd < 0) return;
    if (close(fd) != 0) {
        int close_errno = errno;
        magnus_diag("magnus_config: close fd %d failed (errno %d)\n",
                    fd, close_errno);
    }
    errno = saved_errno;
}

static void
magnus_config_set_error(char *error, size_t error_capacity, int line_number,
                        const char *format, ...)
    __attribute__((format(printf, 4, 5)));
static void
magnus_config_set_error(char *error, size_t error_capacity, int line_number,
                        const char *format, ...)
{
    char detail[192] = {0};
    va_list args = {0};
    if (error == NULL || error_capacity == 0) return;
    /* RT-154: the calls here used to drop their return values. The
     * detail render goes through magnus_format_bounded() (checked
     * below), and copying it out writes operator-facing text into a
     * buffer whose capacity is the contract, so truncation is the
     * intended outcome and there is no failure for a caller to handle;
     * the helpers check the underlying result once and return void
     * (see src/magnus_strcopy.h), which leaves nothing to drop. */
    va_start(args, format);
    /* magnus_format_bounded() rejects %n, '*' width/precision,
     * positional forms and unknown conversions. */
    if (magnus_format_bounded(detail, sizeof(detail), format, args) < 0)
        detail[0] = 0;
    va_end(args);
    if (line_number > 0) {
        magnus_strfmt_trunc(error, error_capacity, "line %d: %s", line_number,
                            detail);
    } else {
        magnus_strcopy_trunc(error, error_capacity, detail);
    }
}

static char *
magnus_config_trim(char *text)
{
    char *end = NULL;
    if (text == NULL) return NULL;
    while (*text == ' ' || *text == '\t') text++;
    end = text + strlen(text);
    while (end > text && (end[-1] == ' ' || end[-1] == '\t'
                          || end[-1] == '\r' || end[-1] == '\n')) {
        end--;
    }
    *end = '\0';
    return text;
}

/* The one string copy this file makes into a fixed-size destination.
 * The length proof lives at the copy site itself -- destination
 * capacity is a parameter, the source length is measured once, and a
 * source that does not fit WITH its NUL is refused rather than
 * truncated -- so no caller has to be trusted to have checked the
 * bound in a separate, earlier condition a reader (or a scanner) must
 * connect to the memcpy() by hand. Callers keep their own earlier
 * checks only where those checks carry the operator-facing error
 * message or gate other validation; this is the bound that actually
 * guards the write. */
static bool
magnus_config_copy_bounded(char *destination, size_t destination_capacity,
                           const char *source)
{
    size_t length = 0;
    if (destination == NULL || source == NULL || destination_capacity == 0)
        return false;
    length = strlen(source);
    if (length >= destination_capacity) return false;
    memcpy(destination, source, length + 1);
    return true;
}

/* Same bound for a source span that is not NUL-terminated (a single
 * path segment): `length` bytes plus the terminator must fit. */
static bool
magnus_config_copy_span_bounded(char *destination,
                                size_t destination_capacity,
                                const char *source, size_t length)
{
    if (destination == NULL || source == NULL || destination_capacity == 0)
        return false;
    if (length >= destination_capacity) return false;
    memcpy(destination, source, length);
    destination[length] = '\0';
    return true;
}

bool
magnus_config_parse_uint(const char *text, unsigned long minimum,
                         unsigned long maximum, unsigned long *out)
{
    char *end = NULL;
    unsigned long value = 0;
    if (text == NULL || out == NULL || !isdigit((unsigned char) *text))
        return false;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno != 0 || end == NULL || *end != '\0' || value < minimum
        || value > maximum)
        return false;
    *out = value;
    return true;
}

bool
magnus_config_parse_double(const char *text, double *out)
{
    char *end = NULL;
    double value = 0.0;
    bool seen_digit = false;
    bool seen_dot = false;
    bool seen_exp = false;
    if (text == NULL || out == NULL || *text < '0' || *text > '9')
        return false;
    /* Strict decimal floating-point syntax: rejects hexadecimal floats
     * (0x1p4, 0x10), leading signs (+50, -50), leading non-space whitespace
     * (\v, \f), inf/nan spellings, and unit suffixes before strtod(). */
    for (const char *scan = text; *scan != '\0'; scan++) {
        unsigned char c = (unsigned char) *scan;
        if (c >= '0' && c <= '9') {
            seen_digit = true;
        } else if (c == '.' && !seen_dot && !seen_exp) {
            seen_dot = true;
        } else if ((c == 'e' || c == 'E') && seen_digit && !seen_exp) {
            seen_exp = true;
            if (scan[1] == '+' || scan[1] == '-') scan++;
            if (scan[1] < '0' || scan[1] > '9') return false;
        } else {
            return false;
        }
    }
    errno = 0;
    value = strtod(text, &end);
    if (errno != 0 || end == NULL || *end != '\0' || !isfinite(value)
        || !(value > 0.0))
        return false;
    *out = value;
    return true;
}

static bool
magnus_config_file_exists(const char *path)
{
    struct stat metadata = {0};
    if (path == NULL) return false;
    return stat(path, &metadata) == 0 && S_ISREG(metadata.st_mode);
}

/* ---- finite reads of an operator-named file (cycle2031 RT-116) -----
 *
 * Every path this process reads on an operator's say-so -- `--config`
 * and the rollback snapshot beside it, `tls_cert` -- used to be read
 * with fopen() + fread(), i.e. a BLOCKING open followed by blocking
 * reads, and that is RT-112's defect one more layer up:
 *
 *   - open(2) of a FIFO for reading blocks until a WRITER appears, and
 *     forever if none ever does. `magnusd --config <fifo>` therefore
 *     never reached its first supervision tick, and `magnusctl reload`
 *     against a config path an operator had since replaced with a FIFO
 *     parked the supervisor inside replace_worker() -- the process that
 *     reaps children, runs the 15 s cell watchdog and answers the
 *     control socket, exactly as the audit-log write did before
 *     cycle1831 RT-113.
 *   - open(2) of a character device can block in the driver before any
 *     read is attempted (a tty with no carrier is the textbook case).
 *   - a read from either then blocks again whenever the far side has
 *     nothing ready.
 *
 * Both are closed the same way, and the choice is deliberately
 * fail-closed rather than budgeted:
 *
 *   open   O_RDONLY|O_CLOEXEC|O_NONBLOCK. The flag is what makes the
 *          open itself finite on a FIFO and on a character device; on
 *          a regular file it was always a no-op. The description is
 *          created and closed here, so unlike stderr
 *          (src/magnus_diag.h) there is no SHARED open file
 *          description for it to leak onto.
 *   fstat  the fd we just opened -- not the path, so there is no
 *          stat/open race to lose -- and anything that is not a
 *          regular file is REFUSED here, with "not a regular file" as
 *          the cause the caller reports.
 *   read   a regular file under O_NONBLOCK never returns EAGAIN and
 *          never parks, so the loop below needs no poll() budget of
 *          its own; it is bounded by MAGNUS_CONFIG_FILE_MAX instead.
 *
 * Why refuse a stream rather than read it under a time budget, which
 * is what magnusd's audit WRITE does: a budget that expires mid-read
 * yields a TRUNCATED config, and a truncated config is not an error --
 * it is a different, still-parseable config that would be applied and
 * audited as the operator's own. Dropping an audit line costs one
 * line; applying half a config costs the policy. A stream also cannot
 * be read twice, and this function's callers all read the same path
 * repeatedly (startup, every reload, `magnusctl check`, and
 * magnusd's matches() hash re-check), so a FIFO or tty was never a
 * working config source to begin with -- the first reader consumed it
 * and every later one saw nothing.
 *
 * `tls_cert` is already required to be a regular file by
 * magnus_config_load() itself (magnus_config_file_exists() above), so
 * applying the same rule where the bytes are actually read only makes
 * the read agree with the validator it already passed -- and closes
 * the window in which the operator swaps that regular file for a FIFO
 * after the config was accepted.
 *
 * The size ceiling is new: neither read site had one, so a config path
 * pointed at a multi-gigabyte regular file used to be malloc()ed and
 * read whole. 1 MiB is ~800x the largest config this schema can
 * express (MAGNUS_CONFIG_MAX_ROUTES 32 plus every scalar key, at the
 * 1280-byte line ceiling the parser enforces), so it cannot be reached
 * by a legitimate config while bounding the allocation an illegitimate
 * one can ask for. cycle0031 RT-118: the ceiling is no longer ONE
 * number shared with the TLS loaders -- see
 * magnus_config_read_file_limited() below for why, and
 * src/magnus_tls_pem.h for the certificate/key and CA-bundle numbers
 * that replaced "~10x the largest plausible PEM chain" here. */
#define MAGNUS_CONFIG_READ_BUFFER 65536u

/* cycle0031 RT-118 residual risk 2: the ceiling is a PARAMETER rather
 * than one hard-coded number, because config text and TLS material are
 * not the same kind of file and must not share one. A config is bounded
 * by what this schema can express (32 routes at a 1280-byte line
 * ceiling); a certificate chain is bounded by how deep a PKI gets; a CA
 * bundle is bounded by how many anchors a trust store carries -- three
 * unrelated quantities that used to move together, so tightening the
 * config ceiling silently tightened what certificate could load, and
 * loosening it silently widened the allocation a `tls_cert` path could
 * ask this process for. The TLS numbers and their rationale live next
 * to the loaders that use them (MAGNUS_TLS_PEM_MATERIAL_MAX /
 * MAGNUS_TLS_PEM_BUNDLE_MAX, src/magnus_tls_pem.h); every other caller
 * goes through magnus_config_read_file() below, at the unchanged 1 MiB
 * config ceiling. `limit` is the largest number of BYTES READ that is
 * still accepted; one byte more is a refusal. */
char *
magnus_config_read_file_limited(const char *path, size_t limit,
                                size_t *out_length, char *reason,
                                size_t reason_capacity)
{
    struct stat metadata = {0};
    char *buffer = NULL;
    size_t used = 0;
    size_t capacity = 0;
    int fd = -1;

    if (out_length != NULL) *out_length = 0;
    /* RT-154: every `reason` message in this function was an
     * snprintf() whose return value was dropped, each wrapped in its
     * own NULL/zero-capacity guard. The helpers below carry the
     * capacity, tolerate a NULL destination themselves and check the
     * underlying vsnprintf()/length once -- the text produced is
     * unchanged. */
    magnus_strcopy_trunc(reason, reason_capacity, strerror(EINVAL));
    if (path == NULL || *path == '\0' || limit > SIZE_MAX - 2)
        return NULL;

    fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        magnus_strcopy_trunc(reason, reason_capacity, strerror(errno));
        return NULL;
    }
    if (fstat(fd, &metadata) != 0) {
        magnus_strcopy_trunc(reason, reason_capacity, strerror(errno));
        magnus_config_close_fd(fd);
        return NULL;
    }
    if (!S_ISREG(metadata.st_mode)) {
        magnus_strcopy_trunc(reason, reason_capacity, "not a regular file");
        magnus_config_close_fd(fd);
        return NULL;
    }
    if (metadata.st_size < 0
        || (unsigned long long) metadata.st_size > (unsigned long long) limit) {
        magnus_strfmt_trunc(reason, reason_capacity, "larger than %lu bytes",
                            (unsigned long) limit);
        magnus_config_close_fd(fd);
        return NULL;
    }
    /* st_size is a hint, not a contract -- the file may grow between
     * the fstat and the last read (/proc entries report 0 and are read
     * anyway) -- so the loop grows on demand and stops at the ceiling
     * rather than trusting the size it was told. */
    if ((unsigned long long) metadata.st_size >= (unsigned long long) SIZE_MAX)
        capacity = SIZE_MAX;
    else
        capacity = (size_t) metadata.st_size + 1;
    if (capacity < MAGNUS_CONFIG_READ_BUFFER) capacity = MAGNUS_CONFIG_READ_BUFFER;
    /* Never allocate past the probe size the ceiling needs (limit
     * bytes, one probe byte, the NUL): with a small `limit` the 64 KiB
     * floor above would otherwise let a file that grows after the
     * fstat be read well past its ceiling before the grow branch
     * below ever re-checks it. limit <= SIZE_MAX - 2 was checked at
     * entry, so limit + 2 cannot wrap. */
    if (capacity > limit + 2) capacity = limit + 2;
    buffer = malloc(capacity);
    if (buffer == NULL) {
        magnus_strcopy_trunc(reason, reason_capacity, "out of memory");
        magnus_config_close_fd(fd);
        return NULL;
    }
    for (;;) {
        ssize_t n = 0;
        if (used >= capacity - 1) {
            char *grown = NULL;
            size_t wanted = 0;
            /* The ceiling is on the BYTES READ, not on the allocation
             * that happens to hold them: a file that grew past the
             * fstat is refused here rather than at whatever power of
             * two the doubling next crosses.
             *
             * `>` and not `>=`, with the clamp one byte further out
             * than the ceiling: a file of EXACTLY
             * exactly `limit` bytes has to be accepted, and the
             * only way to know a file ended at the ceiling rather than
             * continuing past it is to have a byte of room left to
             * read EOF into. So the buffer may reach MAX+2 (MAX bytes,
             * the probe slot, and the NUL) while only `limit`+1
             * bytes read is a refusal. */
            if (used > limit) {
                magnus_strfmt_trunc(reason, reason_capacity,
                                    "larger than %lu bytes",
                                    (unsigned long) limit);
                free(buffer);
                buffer = NULL;
                magnus_config_close_fd(fd);
                return NULL;
            }
            if (__builtin_mul_overflow(capacity, (size_t) 2, &wanted)
                || wanted > limit + 2)
                wanted = limit + 2;
            if (wanted <= capacity) {
                if (reason != NULL && reason_capacity > 0)
                    if (snprintf(reason, reason_capacity, "larger than %lu bytes", (unsigned long) limit) < 0) (reason)[0] = 0;
                free(buffer);
                buffer = NULL;
                magnus_config_close_fd(fd);
                return NULL;
            }
            grown = realloc(buffer, wanted);
            if (grown == NULL) {
                magnus_strcopy_trunc(reason, reason_capacity,
                                     "out of memory");
                free(buffer);
                buffer = NULL;
                magnus_config_close_fd(fd);
                return NULL;
            }
            buffer = grown;
            capacity = wanted;
        }
        if (used >= capacity - 1) {
            free(buffer);
            buffer = NULL;
            magnus_config_close_fd(fd);
            return NULL;
        }
        n = read(fd, buffer + used, capacity - 1 - used);
        if (n > 0) {
            used += (size_t) n;
            /* The ceiling is on bytes read, enforced the moment it is
             * crossed -- not only when the buffer next needs growing,
             * which a file that grew after the fstat could otherwise
             * stay under while already past `limit`. */
            if (used > limit) {
                if (reason != NULL && reason_capacity > 0)
                    if (snprintf(reason, reason_capacity, "larger than %lu bytes", (unsigned long) limit) < 0) (reason)[0] = 0;
                free(buffer);
                buffer = NULL;
                magnus_config_close_fd(fd);
                return NULL;
            }
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        magnus_strcopy_trunc(reason, reason_capacity, strerror(errno));
        free(buffer);
        buffer = NULL;
        magnus_config_close_fd(fd);
        return NULL;
    }
    magnus_config_close_fd(fd);
    buffer[used] = '\0';
    if (out_length != NULL) *out_length = used;
    return buffer;
}

/* The config-text ceiling: every caller that is not a TLS loader. Kept
 * as an entry point of its own so those call sites -- and the invariant
 * that they all share ONE number -- read exactly as they did before
 * cycle0031 RT-118 split the TLS material off. */
char *
magnus_config_read_file(const char *path, size_t *out_length, char *reason,
                        size_t reason_capacity)
{
    return magnus_config_read_file_limited(path, MAGNUS_CONFIG_FILE_MAX,
                                           out_length, reason,
                                           reason_capacity);
}

/* cycle2031 F-3/F-7: the one authority on whether a fastcgi/scgi/uwsgi
 * document root is a *usable* root, shared by magnus_config_load()'s
 * three `*_root` keys (and therefore by `magnusctl check`, which loads a
 * config file through the very same function) and by magnus.c's
 * --fastcgi-root/--scgi-root/--uwsgi-root CLI gate, so the two modes can
 * never disagree about what they accept.
 *
 * Two requirements, both load-bearing:
 *
 *   - absolute: magnus_path_within_root() anchors containment of the
 *     SCRIPT_FILENAME this codebase synthesizes against this prefix, and
 *     a relative prefix cannot be anchored at all (it would resolve
 *     against whatever CWD the upstream happens to have, not ours).
 *
 *   - at least one non-'/' segment: "/" (and "//", "///", ...) is an
 *     absolute path, so the older "root[0] == '/'" gate let it through,
 *     and with it every containment check downstream becomes vacuously
 *     true -- SCRIPT_FILENAME degenerates to "/" + the request path, i.e.
 *     exactly the arbitrary-file-execution configuration the root-less
 *     case was refused for. "GET /etc/passwd" would be handed to the
 *     upstream as SCRIPT_FILENAME=/etc/passwd. There is no legitimate
 *     deployment whose CGI document root is the filesystem root, so this
 *     is refused outright rather than warned about.
 *
 * Note this is a *syntactic* judgement only; the callers still apply
 * their own "must be an existing directory" check on top. */
bool
magnus_config_cgi_root_acceptable(const char *path)
{
    size_t depth = 0;
    const char *p = NULL;
    if (path == NULL || path[0] != '/') return false;
    /* Lexically normalize '/' / '.' / '..' segments so '/.', '/..', '/tmp/..',
     * and '/a/b/../..' cannot bypass the "must not resolve to '/'" rule
     * (and any '..' attempting to escape above '/' fails closed too). */
    p = path;
    while (*p != '\0') {
        const char *seg_start = NULL;
        size_t seg_len = 0;
        while (*p == '/') p++;
        if (*p == '\0') break;
        seg_start = p;
        while (*p != '\0' && *p != '/') p++;
        seg_len = (size_t) (p - seg_start);
        if (seg_len == 1 && seg_start[0] == '.') continue;
        if (seg_len == 2 && seg_start[0] == '.' && seg_start[1] == '.') {
            if (depth == 0) return false;
            depth--;
            continue;
        }
        if (depth < SIZE_MAX) depth++;
    }
    return depth > 0;
}

int
magnus_config_open_root_dir(const char *path)
{
    size_t length = 0;
    int dir_fd = -1;
    const char *cursor = NULL;
    size_t segments = 0;

    if (path == NULL || path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    length = strlen(path);
    if (length == 0 || length >= MAGNUS_CONFIG_PATH_MAX) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char) path[i];
        if (c < 0x20 || c == 0x7f) {
            errno = EINVAL;
            return -1;
        }
    }
    if (!magnus_config_cgi_root_acceptable(path)) {
        errno = EINVAL;
        return -1;
    }

#ifdef O_PATH
    dir_fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
#else
    dir_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
#endif
    if (dir_fd < 0) return -1;

    cursor = path;
    while (*cursor != '\0') {
        char segment[MAGNUS_CONFIG_PATH_MAX] = {0};
        const char *seg_start = NULL;
        const char *after = NULL;
        size_t seg_len = 0;
        int flags = 0;
        int next_fd = -1;

        while (*cursor == '/') cursor++;
        if (*cursor == '\0') break;
        seg_start = cursor;
        while (*cursor != '\0' && *cursor != '/') cursor++;
        seg_len = (size_t) (cursor - seg_start);
        if (seg_len == 0 || seg_len >= sizeof(segment)) {
            magnus_config_close_fd(dir_fd);
            errno = EINVAL;
            return -1;
        }
        /* Reject '.' and '..' components outright: a canonical root path
         * never needs them, and forbidding them prevents any path component
         * from climbing back out of a traversed subtree. */
        if ((seg_len == 1 && seg_start[0] == '.')
            || (seg_len == 2 && seg_start[0] == '.' && seg_start[1] == '.')) {
            magnus_config_close_fd(dir_fd);
            errno = EINVAL;
            return -1;
        }
        if (!magnus_config_copy_span_bounded(segment, sizeof(segment),
                                             seg_start, seg_len)) {
            magnus_config_close_fd(dir_fd);
            errno = EINVAL;
            return -1;
        }

        after = cursor;
        while (*after == '/') after++;
        /* Intermediate components use O_PATH (requires only +x search
         * permission on parent directories while still enforcing O_DIRECTORY
         * and O_NOFOLLOW); the final component is opened O_RDONLY so the
         * returned fd is directly usable as a document-root directory fd. */
#ifdef O_PATH
        flags = (*after == '\0' ? O_RDONLY : O_PATH)
            | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
#else
        flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
#endif
        next_fd = openat(dir_fd, segment, flags);
        magnus_config_close_fd(dir_fd);
        if (next_fd < 0) return -1;
        dir_fd = next_fd;
        if (segments < SIZE_MAX) segments++;
    }
    if (segments == 0) {
        magnus_config_close_fd(dir_fd);
        errno = EINVAL;
        return -1;
    }
    return dir_fd;
}

bool
magnus_config_route_root_valid(const char *path)
{
    int fd = magnus_config_open_root_dir(path);
    if (fd < 0) return false;
    magnus_config_close_fd(fd);
    return true;
}

/* Lenient on purpose: rejects what is clearly not hostname syntax at all
 * (empty, too long, an empty label, a stray character outside
 * alphanumeric/hyphen/dot, a leading/trailing hyphen or dot) but does not
 * attempt full RFC 1123 compliance -- unlike an IP literal, "does this
 * name actually resolve" cannot be verified at config-parse time anyway
 * (see magnus_dns.h), so this only exists to catch obvious typos, not to
 * be the authority on validity. */
bool
magnus_config_looks_like_hostname(const char *text)
{
    size_t length = 0;
    size_t label_length = 0;
    if (text == NULL) return false;
    length = strlen(text);
    if (length == 0 || length > 253) return false;
    if (text[0] == '.' || text[0] == '-'
        || text[length - 1] == '.' || text[length - 1] == '-')
        return false;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char) text[i];
        if (c == '.') {
            if (label_length == 0) return false;
            label_length = 0;
            continue;
        }
        if (!isalnum(c) && c != '-') return false;
        if (label_length < SIZE_MAX) label_length++;
        if (label_length > 63) return false;
    }
    return true;
}

/* Equivalent spellings must accumulate endpoints in the same cluster. */
bool
magnus_config_sni_pattern(char *pattern)
{
    if (pattern == NULL) return false;
    size_t length = strlen(pattern);
    if (length == 0) return false;
    if (pattern[length - 1] == '.') pattern[--length] = '\0';
    const char *suffix = strncmp(pattern, "*.", 2) == 0 ? pattern + 2 : pattern;
    if (!magnus_config_looks_like_hostname(suffix)) return false;
    for (size_t i = 0; i < length; i++)
        pattern[i] = (char) tolower((unsigned char) pattern[i]);
    return true;
}

/* `allow_tls` gates an optional "https://" (or, as a no-op courtesy,
 * "http://") scheme prefix (roadmap 1a-2): true only for the plain
 * `upstream` directive -- every other upstream kind (grpc/fastcgi/scgi/
 * uwsgi/stream/stream_sni_route/udp) passes false and gets a clean parse
 * failure on a scheme prefix rather than silently ignoring it, since
 * none of those proxy paths originate a TLS handshake to their own
 * upstream. */
bool
magnus_config_parse_upstream(const char *value, magnus_config_upstream_t *out,
                             bool allow_tls)
{
    char spec[96] = {0};
    char *address = NULL;
    char *port_text = NULL;
    char *weight_text = NULL;
    unsigned long port = 0;
    unsigned long weight = 1;
    struct in_addr probe = {0};
    bool is_hostname = false;
    bool tls = false;

    if (out == NULL || value == NULL) return false;
    memset(out, 0, sizeof(*out));
    if (strncmp(value, "https://", 8) == 0) {
        if (!allow_tls) return false;
        tls = true;
        value += 8;
    } else if (strncmp(value, "http://", 7) == 0) {
        if (!allow_tls) return false;
        value += 7;
    }
    /* RT-154: the guard above still rejects an over-long spec; the copy
     * carries sizeof(spec) itself so the two cannot drift apart. The
     * same shape is used at every other former strcpy() in this file --
     * the existing length check stays and keeps producing its own
     * error, and the copy becomes capacity-carrying, which makes
     * an over-long spec a refusal rather than a truncation. */
    if (!magnus_config_copy_bounded(spec, sizeof(spec), value))
        return false;
    /* Cycle0031 item 3: split into *exactly* two or three colon-separated
     * fields, every one of them non-empty -- never strtok_r(), which
     * both collapses runs of ':' into one separator and silently drops
     * everything past the third field. Before this,
     * "10.0.0.1:8080:5:garbage", "10.0.0.1:8080::5" and
     * "10.0.0.1:8080:" all loaded without a word of complaint (the junk
     * ignored, the empty field invisible), on every directive that
     * reaches this parser: upstream, grpc_upstream, fastcgi_upstream,
     * scgi_upstream, uwsgi_upstream, stream_upstream, udp_upstream and
     * stream_sni_route's own endpoint. A typo in an operator's upstream
     * line is exactly the kind of thing a config parser exists to
     * refuse -- and refusing extra tokens is already this file's own
     * standard elsewhere (see `stream_sni_route`'s own
     * "strtok_r(NULL, \" \\t\", &saveptr) != NULL" rejection of a third
     * whitespace field). An IPv4 literal and a hostname both contain no
     * ':' of their own, so the field count is unambiguous here.
     *
     * Returning false lands on each caller's own existing
     * "must be ipv4:port[:weight], got '%s'" error, which already
     * quotes the offending value back at the operator. */
    address = spec;
    port_text = strchr(address, ':');
    if (port_text == NULL) return false;
    *port_text++ = '\0';
    weight_text = strchr(port_text, ':');
    if (weight_text != NULL) {
        *weight_text++ = '\0';
        if (strchr(weight_text, ':') != NULL) return false;
        if (*weight_text == '\0') return false;
    }
    if (*address == '\0' || *port_text == '\0') return false;
    is_hostname = inet_pton(AF_INET, address, &probe) != 1;
    if (is_hostname && !magnus_config_looks_like_hostname(address)) return false;
    if (!magnus_config_parse_uint(port_text, 1, 65535, &port)) return false;
    if (weight_text != NULL
        && !magnus_config_parse_uint(weight_text, 1, 1000, &weight))
        return false;
    if (!magnus_config_copy_bounded(out->address, sizeof(out->address),
                                    address))
        return false;
    out->is_hostname = is_hostname;
    out->port = (unsigned) port;
    out->weight = (unsigned) weight;
    out->tls = tls;
    return true;
}

/* Reads one logical line from a config file into `line` (capacity bytes,
 * NUL-terminated). Unlike raw fgets() + strlen(), tracks exact byte count
 * and rejects any embedded NUL byte outright so a '\0' in `trusted_proxies`,
 * `route`, or any other directive can neither silently truncate trailing
 * tokens nor bypass the single-line length limit / inject a second line. */
static bool
magnus_config_read_line(FILE *file, char *line, size_t capacity,
                        bool *too_long, bool *has_nul)
{
    size_t length = 0;
    int ch = 0;

    if (file == NULL || line == NULL || capacity < 2
        || too_long == NULL || has_nul == NULL)
        return false;
    line[0] = '\0';
    *too_long = false;
    *has_nul = false;
    while ((ch = fgetc(file)) != EOF) {
        if (ch == '\0') {
            *has_nul = true;
            line[length] = '\0';
            return true;
        }
        if (length >= capacity - 1) {
            *too_long = true;
            line[length] = '\0';
            return true;
        }
        line[length++] = (char) ch;
        if (ch == '\n') break;
    }
    if (length == 0) return false;
    if (length == capacity - 1 && line[length - 1] != '\n') {
        *too_long = true;
        return true;
    }
    line[length] = '\0';
    return true;
}

/* The defaults every load starts from, shared so the "cannot read the
 * file at all" path below leaves `config` in exactly the state it did
 * when the fopen() lived inside the parser. */
static void
magnus_config_init_defaults(magnus_config_t *config)
{
    if (config == NULL) return;
    memset(config, 0, sizeof(*config));
    config->access_log_enabled = true;
    config->access_log_sample = 1;
    if (!magnus_config_copy_bounded(config->health_check_path,
                                    sizeof(config->health_check_path),
                                    "/"))
        config->health_check_path[0] = '\0';
    config->health_check_expected_status = 200;
    config->health_check_interval_seconds = 5;
    config->health_check_timeout_seconds = 2;
    config->health_check_failure_threshold = 3;
    config->health_check_cooldown_seconds = 5;
    config->udp_session_idle_seconds = 30;
    config->udp_max_sessions = 1024;
    config->drain_timeout_seconds = 30;
    config->write_timeout_seconds = 15;
    config->cache_max_entries = 512;
    config->cache_max_bytes = 64u * 1024 * 1024;
    config->cache_max_entry_bytes = 8u * 1024 * 1024;
    config->max_body_bytes = 1 * 1024 * 1024;
    /* Defaults match this codebase's pre-relaxation fixed values --
     * MAGNUS_QUIC_MAX_CONNECTIONS_DEFAULT (magnus_quic.c),
     * MAGNUS_POOL_MAX_IDLE_PER_ENDPOINT_DEFAULT, and
     * MAGNUS_GRPC_POOL_MAX_CONNS_PER_ENDPOINT_DEFAULT (magnus.c). */
    config->quic_max_connections = 256;
    config->pool_max_idle_per_endpoint = 8;
    config->grpc_pool_max_conns_per_endpoint = 4;
    config->upstream_tls_verify = true;
}

/* The parser proper, over a stream the caller owns. Split out so the
 * open/read/ceiling policy lives in one place (cycle2031 RT-116).
 * Ownership stays with the caller on every path: this function never
 * fclose()s `file`, so magnus_config_load() -- the one place that
 * fmemopen()s the snapshot -- is also the one place that fclose()s
 * the stream and frees the snapshot buffer, in that order. */
static magnus_config_result_t
magnus_config_parse_stream(FILE *file, magnus_config_t *config, char *error,
                           size_t error_capacity)
{
    /* 1280B accommodates single-line `trusted_proxies = <list>` and
     * `route = <spec>` directives up to their full 1024B spec ceilings
     * (matching CLI `--trusted-proxies` and `--route` in src/magnus.c). */
    char line[1280] = {0};
    int line_number = 0;
    bool port_seen = false;
    bool line_too_long = false;
    bool line_has_nul = false;

    if (file == NULL || config == NULL) return MAGNUS_CONFIG_ERROR;
    while (magnus_config_read_line(file, line, sizeof(line),
                                   &line_too_long, &line_has_nul)) {
        char *cursor = NULL;
        char *key = NULL;
        char *value = NULL;
        char *equals = NULL;

        if (line_number < INT_MAX) line_number++;
        if (line_has_nul) {
            magnus_config_set_error(error, error_capacity, line_number,
                                    "invalid NUL byte");
            return MAGNUS_CONFIG_ERROR;
        }
        if (line_too_long) {
            magnus_config_set_error(error, error_capacity, line_number,
                                    "line too long");
            return MAGNUS_CONFIG_ERROR;
        }
        cursor = magnus_config_trim(line);
        if (*cursor == '\0' || *cursor == '#') continue;

        equals = strchr(cursor, '=');
        if (equals == NULL) {
            magnus_config_set_error(error, error_capacity, line_number,
                                    "expected 'key = value'");
            return MAGNUS_CONFIG_ERROR;
        }
        *equals = '\0';
        key = magnus_config_trim(cursor);
        value = magnus_config_trim(equals + 1);
        if (*key == '\0') {
            magnus_config_set_error(error, error_capacity, line_number,
                                    "empty key");
            return MAGNUS_CONFIG_ERROR;
        }

#ifdef MAGNUS_NO_HTTP3
        if (strcmp(key, "quic_listen") == 0 ||
            strcmp(key, "quic_max_connections") == 0) {
            magnus_config_set_error(error, error_capacity, line_number,
                                    "'%s' unsupported in this build (HTTP3=off)", key);
            return MAGNUS_CONFIG_ERROR;
        }
#endif
        if (strcmp(key, "port") == 0) {
            unsigned long port = 0;
            if (!magnus_config_parse_uint(value, 1, 65535, &port)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'port' must be 1-65535, got '%s'",
                                        value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->port = (unsigned) port;
            port_seen = true;
        } else if (strcmp(key, "listen_address") == 0) {
            /* cycle0831: validated here, at load time, with exactly the
             * parser the listener itself will use -- so "the config
             * loaded" means "this address can be bound", and a typo is
             * a startup error rather than a listener silently on
             * INADDR_ANY. The literal is kept as written (the parsed
             * form is derived again by the one consumer that binds);
             * `listen_v6only` may legally appear after this line, which
             * is why the v6only flag is not folded in here. */
            magnus_bind_addr_t probe = {0};
            if (*value == '\0' || strlen(value) >= sizeof(config->listen_address)
                || !magnus_bind_addr_parse(value, false, &probe)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'listen_address' must be an IPv4 or "
                                        "IPv6 literal (optionally bracketed), "
                                        "got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_copy_bounded(config->listen_address, sizeof(config->listen_address), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'listen_address' must be an IPv4 or "
                                        "IPv6 literal (optionally bracketed), "
                                        "got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->has_listen_address = true;
        } else if (strcmp(key, "listen_v6only") == 0) {
            if (strcmp(value, "on") == 0) {
                config->listen_v6only = true;
            } else if (strcmp(value, "off") == 0) {
                config->listen_v6only = false;
            } else {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'listen_v6only' must be 'on' or "
                                        "'off', got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "root") == 0) {
            if (*value == '\0' || strlen(value) >= sizeof(config->root)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'root' path too long or empty");
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_route_root_valid(value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'root' must be an existing "
                                        "non-symlink absolute directory "
                                        "(not '/'): '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_copy_bounded(config->root, sizeof(config->root), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'root' path too long or empty");
                return MAGNUS_CONFIG_ERROR;
            }
            config->has_root = true;
        } else if (strcmp(key, "tls_cert") == 0 || strcmp(key, "tls_key") == 0) {
            char *field = strcmp(key, "tls_cert") == 0 ? config->tls_cert
                                                        : config->tls_key;
            /* One TLS identity per listener. Never replace either half. */
            if (field[0] != '\0') {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "duplicate '%s': only one TLS pair supported", key);
                return MAGNUS_CONFIG_ERROR;
            }
            if (*value == '\0' || strlen(value) >= MAGNUS_CONFIG_PATH_MAX) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'%s' path too long or empty", key);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_file_exists(value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'%s' file not found: '%s'", key,
                                        value);
                return MAGNUS_CONFIG_ERROR;
            }
            /* `field` is a POINTER to config->tls_cert or
             * config->tls_key, so the capacity is spelled out as
             * MAGNUS_CONFIG_PATH_MAX (what both are declared with, and
             * what the guard above tests) rather than as sizeof(field)
             * -- which would be the pointer's own size, the array-size
             * idiom SECURE-CODING.md forbids. */
            if (!magnus_config_copy_bounded(field, MAGNUS_CONFIG_PATH_MAX, value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'%s' path too long or empty", key);
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "upstream_tls_verify") == 0) {
            if (strcmp(value, "on") == 0) {
                config->upstream_tls_verify = true;
            } else if (strcmp(value, "off") == 0) {
                config->upstream_tls_verify = false;
            } else {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'upstream_tls_verify' must be 'on' "
                                        "or 'off', got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "affinity_secret_file") == 0) {
            /* Session affinity cookie integrity (cycle1231 RT-138) -- see
             * magnus_config_t::affinity_secret_file. Same existence check
             * `upstream_tls_ca_file` just below does: the path has to name
             * something now so a typo is a load-time error rather than a
             * gateway that silently falls back to a per-process random key
             * and loses affinity across workers. The content itself is the
             * data plane's to read (magnus_affinity_secret_load()), so that
             * a rotation only has to replace the file. */
            if (*value == '\0'
                || strlen(value) >= sizeof(config->affinity_secret_file)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'%s' path too long or empty", key);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_file_exists(value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'%s' file not found: '%s'", key,
                                        value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_copy_bounded(config->affinity_secret_file, sizeof(config->affinity_secret_file), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'%s' path too long or empty", key);
                return MAGNUS_CONFIG_ERROR;
            }
            config->has_affinity_secret_file = true;
        } else if (strcmp(key, "upstream_tls_ca_file") == 0) {
            if (*value == '\0'
                || strlen(value) >= sizeof(config->upstream_tls_ca_file)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'upstream_tls_ca_file' path too "
                                        "long or empty");
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_file_exists(value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'upstream_tls_ca_file' file not "
                                        "found: '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_copy_bounded(config->upstream_tls_ca_file, sizeof(config->upstream_tls_ca_file), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'upstream_tls_ca_file' path too "
                                        "long or empty");
                return MAGNUS_CONFIG_ERROR;
            }
            config->has_upstream_tls_ca_file = true;
        } else if (strcmp(key, "upstream") == 0) {
            magnus_config_upstream_t upstream = {0};
            if (config->upstream_count >= MAGNUS_CONFIG_MAX_UPSTREAMS) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "too many 'upstream' entries "
                                        "(max %d)", MAGNUS_CONFIG_MAX_UPSTREAMS);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_parse_upstream(value, &upstream, true)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'upstream' must be "
                                        "ipv4:port[:weight], got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->upstreams[config->upstream_count++] = upstream;
        } else if (strcmp(key, "grpc_upstream") == 0) {
            magnus_config_upstream_t upstream = {0};
            if (config->grpc_upstream_count >= MAGNUS_CONFIG_MAX_GRPC_UPSTREAMS) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "too many 'grpc_upstream' entries "
                                        "(max %d)",
                                        MAGNUS_CONFIG_MAX_GRPC_UPSTREAMS);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_parse_upstream(value, &upstream, false)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'grpc_upstream' must be "
                                        "ipv4:port[:weight], got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (upstream.is_hostname) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'grpc_upstream' must be a literal "
                                        "IPv4 address, not a hostname (got "
                                        "'%s') -- DNS resolution is not yet "
                                        "supported for gRPC upstreams",
                                        upstream.address);
                return MAGNUS_CONFIG_ERROR;
            }
            config->grpc_upstreams[config->grpc_upstream_count++] = upstream;
        } else if (strcmp(key, "fastcgi_upstream") == 0) {
            magnus_config_upstream_t upstream = {0};
            if (config->fastcgi_upstream_count
                >= MAGNUS_CONFIG_MAX_FASTCGI_UPSTREAMS) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "too many 'fastcgi_upstream' entries "
                                        "(max %d)",
                                        MAGNUS_CONFIG_MAX_FASTCGI_UPSTREAMS);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_parse_upstream(value, &upstream, false)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'fastcgi_upstream' must be "
                                        "ipv4:port[:weight], got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (upstream.is_hostname) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'fastcgi_upstream' must be a literal "
                                        "IPv4 address, not a hostname (got "
                                        "'%s') -- DNS resolution is not yet "
                                        "supported for FastCGI upstreams",
                                        upstream.address);
                return MAGNUS_CONFIG_ERROR;
            }
            config->fastcgi_upstreams[config->fastcgi_upstream_count++]
                = upstream;
        } else if (strcmp(key, "fastcgi_root") == 0) {
            struct stat metadata = {0};
            if (*value == '\0' || strlen(value) >= sizeof(config->fastcgi_root)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'fastcgi_root' path too long or "
                                        "empty");
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_cgi_root_acceptable(value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'fastcgi_root' must be an absolute path "
                                        "naming at least one segment ('/' "
                                        "itself is refused): '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (stat(value, &metadata) != 0 || !S_ISDIR(metadata.st_mode)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'fastcgi_root' is not a directory: "
                                        "'%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            {
                char *resolved = realpath(value, NULL);
                bool resolved_ok = resolved != NULL
                    && magnus_config_cgi_root_acceptable(resolved);
                free(resolved);
                resolved = NULL;
                if (!resolved_ok) {
                    magnus_config_set_error(error, error_capacity, line_number,
                                            "'fastcgi_root' resolves to "
                                            "filesystem root: '%s'", value);
                    return MAGNUS_CONFIG_ERROR;
                }
            }
            if (!magnus_config_copy_bounded(config->fastcgi_root, sizeof(config->fastcgi_root), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'fastcgi_root' path too long or "
                                        "empty");
                return MAGNUS_CONFIG_ERROR;
            }
            config->has_fastcgi_root = true;
        } else if (strcmp(key, "scgi_upstream") == 0) {
            magnus_config_upstream_t upstream = {0};
            if (config->scgi_upstream_count
                >= MAGNUS_CONFIG_MAX_SCGI_UPSTREAMS) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "too many 'scgi_upstream' entries "
                                        "(max %d)",
                                        MAGNUS_CONFIG_MAX_SCGI_UPSTREAMS);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_parse_upstream(value, &upstream, false)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'scgi_upstream' must be "
                                        "ipv4:port[:weight], got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (upstream.is_hostname) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'scgi_upstream' must be a literal "
                                        "IPv4 address, not a hostname (got "
                                        "'%s') -- DNS resolution is not yet "
                                        "supported for SCGI upstreams",
                                        upstream.address);
                return MAGNUS_CONFIG_ERROR;
            }
            config->scgi_upstreams[config->scgi_upstream_count++] = upstream;
        } else if (strcmp(key, "scgi_root") == 0) {
            struct stat metadata = {0};
            if (*value == '\0' || strlen(value) >= sizeof(config->scgi_root)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'scgi_root' path too long or empty");
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_cgi_root_acceptable(value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'scgi_root' must be an absolute path "
                                        "naming at least one segment ('/' "
                                        "itself is refused): '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (stat(value, &metadata) != 0 || !S_ISDIR(metadata.st_mode)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'scgi_root' is not a directory: "
                                        "'%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            {
                char *resolved = realpath(value, NULL);
                bool resolved_ok = resolved != NULL
                    && magnus_config_cgi_root_acceptable(resolved);
                free(resolved);
                resolved = NULL;
                if (!resolved_ok) {
                    magnus_config_set_error(error, error_capacity, line_number,
                                            "'scgi_root' resolves to "
                                            "filesystem root: '%s'", value);
                    return MAGNUS_CONFIG_ERROR;
                }
            }
            if (!magnus_config_copy_bounded(config->scgi_root, sizeof(config->scgi_root), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'scgi_root' path too long or empty");
                return MAGNUS_CONFIG_ERROR;
            }
            config->has_scgi_root = true;
        } else if (strcmp(key, "uwsgi_upstream") == 0) {
            magnus_config_upstream_t upstream = {0};
            if (config->uwsgi_upstream_count
                >= MAGNUS_CONFIG_MAX_UWSGI_UPSTREAMS) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "too many 'uwsgi_upstream' entries "
                                        "(max %d)",
                                        MAGNUS_CONFIG_MAX_UWSGI_UPSTREAMS);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_parse_upstream(value, &upstream, false)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'uwsgi_upstream' must be "
                                        "ipv4:port[:weight], got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (upstream.is_hostname) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'uwsgi_upstream' must be a literal "
                                        "IPv4 address, not a hostname (got "
                                        "'%s') -- DNS resolution is not yet "
                                        "supported for uwsgi upstreams",
                                        upstream.address);
                return MAGNUS_CONFIG_ERROR;
            }
            config->uwsgi_upstreams[config->uwsgi_upstream_count++] = upstream;
        } else if (strcmp(key, "uwsgi_root") == 0) {
            struct stat metadata = {0};
            if (*value == '\0' || strlen(value) >= sizeof(config->uwsgi_root)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'uwsgi_root' path too long or empty");
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_cgi_root_acceptable(value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'uwsgi_root' must be an absolute path "
                                        "naming at least one segment ('/' "
                                        "itself is refused): '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (stat(value, &metadata) != 0 || !S_ISDIR(metadata.st_mode)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'uwsgi_root' is not a directory: "
                                        "'%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            {
                char *resolved = realpath(value, NULL);
                bool resolved_ok = resolved != NULL
                    && magnus_config_cgi_root_acceptable(resolved);
                free(resolved);
                resolved = NULL;
                if (!resolved_ok) {
                    magnus_config_set_error(error, error_capacity, line_number,
                                            "'uwsgi_root' resolves to "
                                            "filesystem root: '%s'", value);
                    return MAGNUS_CONFIG_ERROR;
                }
            }
            if (!magnus_config_copy_bounded(config->uwsgi_root, sizeof(config->uwsgi_root), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'uwsgi_root' path too long or "
                                        "empty");
                return MAGNUS_CONFIG_ERROR;
            }
            config->has_uwsgi_root = true;
        } else if (strcmp(key, "stream_listen") == 0) {
            unsigned long stream_port = 0;
            if (!magnus_config_parse_uint(value, 1, 65535, &stream_port)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_listen' must be 1-65535, "
                                        "got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->stream_listen_port = (unsigned) stream_port;
            config->has_stream_listen = true;
        } else if (strcmp(key, "stream_upstream") == 0) {
            magnus_config_upstream_t upstream = {0};
            if (config->stream_upstream_count >= MAGNUS_CONFIG_MAX_UPSTREAMS) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "too many 'stream_upstream' entries "
                                        "(max %d)", MAGNUS_CONFIG_MAX_UPSTREAMS);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_parse_upstream(value, &upstream, false)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_upstream' must be "
                                        "ipv4:port[:weight], got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (upstream.is_hostname) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_upstream' must be a literal "
                                        "IPv4 address, not a hostname (got "
                                        "'%s') -- DNS resolution is not yet "
                                        "supported for the L4 stream cluster",
                                        upstream.address);
                return MAGNUS_CONFIG_ERROR;
            }
            config->stream_upstreams[config->stream_upstream_count++] = upstream;
        } else if (strcmp(key, "stream_lb_policy") == 0) {
            if (strcmp(value, "round_robin") == 0) {
                config->stream_lb_policy = MAGNUS_LB_ROUND_ROBIN;
            } else if (strcmp(value, "least_conn") == 0) {
                config->stream_lb_policy = MAGNUS_LB_LEAST_CONN;
            } else if (strcmp(value, "ip_hash") == 0) {
                config->stream_lb_policy = MAGNUS_LB_IP_HASH;
            } else {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_lb_policy' must be "
                                        "'round_robin', 'least_conn', or "
                                        "'ip_hash', got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "stream_proxy_protocol") == 0) {
            if (strcmp(value, "off") == 0) {
                config->stream_proxy_protocol = MAGNUS_PROXY_PROTOCOL_OFF;
            } else if (strcmp(value, "v1") == 0) {
                config->stream_proxy_protocol = MAGNUS_PROXY_PROTOCOL_V1;
            } else if (strcmp(value, "v2") == 0) {
                config->stream_proxy_protocol = MAGNUS_PROXY_PROTOCOL_V2;
            } else {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_proxy_protocol' must be "
                                        "'off', 'v1', or 'v2', got '%s'",
                                        value);
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "stream_sni_route") == 0) {
            char spec[256] = {0};
            char *saveptr = NULL;
            char *pattern = NULL;
            char *upstream_text = NULL;
            magnus_config_upstream_t upstream = {0};
            magnus_config_sni_route_t *route = NULL;
            size_t i = 0;

            if (strlen(value) >= sizeof(spec)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_sni_route' too long");
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_copy_bounded(spec, sizeof(spec), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_sni_route' too long");
                return MAGNUS_CONFIG_ERROR;
            }
            pattern = strtok_r(spec, " \t", &saveptr);
            upstream_text = strtok_r(NULL, " \t", &saveptr);
            if (pattern == NULL || upstream_text == NULL
                || strtok_r(NULL, " \t", &saveptr) != NULL) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_sni_route' must be "
                                        "'<pattern> <ipv4:port[:weight]>', "
                                        "got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (strlen(pattern) >= sizeof(config->sni_routes[0].pattern)
                || !magnus_config_sni_pattern(pattern)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_sni_route': invalid "
                                        "pattern '%s'", pattern);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_parse_upstream(upstream_text, &upstream, false)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_sni_route': endpoint must "
                                        "be ipv4:port[:weight], got '%s'",
                                        upstream_text);
                return MAGNUS_CONFIG_ERROR;
            }
            if (upstream.is_hostname) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'stream_sni_route': endpoint must "
                                        "be a literal IPv4 address, not a "
                                        "hostname (got '%s')",
                                        upstream.address);
                return MAGNUS_CONFIG_ERROR;
            }
            for (i = 0; i < config->sni_route_count
                 && i < MAGNUS_CONFIG_MAX_SNI_ROUTES; i++) {
                if (strcmp(config->sni_routes[i].pattern, pattern) == 0) {
                    route = &config->sni_routes[i];
                    break;
                }
            }
            if (route == NULL) {
                if (config->sni_route_count >= MAGNUS_CONFIG_MAX_SNI_ROUTES) {
                    magnus_config_set_error(error, error_capacity, line_number,
                                            "too many distinct "
                                            "'stream_sni_route' patterns "
                                            "(max %d)",
                                            MAGNUS_CONFIG_MAX_SNI_ROUTES);
                    return MAGNUS_CONFIG_ERROR;
                }
                route = &config->sni_routes[config->sni_route_count++];
                if (!magnus_config_copy_bounded(route->pattern,
                                                sizeof(route->pattern),
                                                pattern)) {
                    magnus_config_set_error(error, error_capacity,
                                            line_number,
                                            "'stream_sni_route': invalid "
                                            "pattern '%s'", pattern);
                    return MAGNUS_CONFIG_ERROR;
                }
            }
            if (route->upstream_count >= MAGNUS_CONFIG_MAX_UPSTREAMS) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "too many 'stream_sni_route' "
                                        "endpoints for pattern '%s' (max %d)",
                                        pattern, MAGNUS_CONFIG_MAX_UPSTREAMS);
                return MAGNUS_CONFIG_ERROR;
            }
            route->upstreams[route->upstream_count++] = upstream;
        } else if (strcmp(key, "udp_listen") == 0) {
            unsigned long udp_port = 0;
            if (!magnus_config_parse_uint(value, 1, 65535, &udp_port)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'udp_listen' must be 1-65535, "
                                        "got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->udp_listen_port = (unsigned) udp_port;
            config->has_udp_listen = true;
        } else if (strcmp(key, "quic_listen") == 0) {
            unsigned long quic_port = 0;
            if (!magnus_config_parse_uint(value, 1, 65535, &quic_port)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'quic_listen' must be 1-65535, "
                                        "got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->quic_listen_port = (unsigned) quic_port;
            config->has_quic_listen = true;
        } else if (strcmp(key, "udp_upstream") == 0) {
            magnus_config_upstream_t upstream = {0};
            if (config->udp_upstream_count >= MAGNUS_CONFIG_MAX_UPSTREAMS) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "too many 'udp_upstream' entries "
                                        "(max %d)", MAGNUS_CONFIG_MAX_UPSTREAMS);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_parse_upstream(value, &upstream, false)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'udp_upstream' must be "
                                        "ipv4:port[:weight], got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (upstream.is_hostname) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'udp_upstream' must be a literal "
                                        "IPv4 address, not a hostname (got "
                                        "'%s') -- DNS resolution is not yet "
                                        "supported for the UDP cluster",
                                        upstream.address);
                return MAGNUS_CONFIG_ERROR;
            }
            config->udp_upstreams[config->udp_upstream_count++] = upstream;
        } else if (strcmp(key, "udp_lb_policy") == 0) {
            if (strcmp(value, "round_robin") == 0) {
                config->udp_lb_policy = MAGNUS_LB_ROUND_ROBIN;
            } else if (strcmp(value, "least_conn") == 0) {
                config->udp_lb_policy = MAGNUS_LB_LEAST_CONN;
            } else if (strcmp(value, "ip_hash") == 0) {
                config->udp_lb_policy = MAGNUS_LB_IP_HASH;
            } else {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'udp_lb_policy' must be "
                                        "'round_robin', 'least_conn', or "
                                        "'ip_hash', got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "udp_session_idle_seconds") == 0) {
            unsigned long seconds = 0;
            if (!magnus_config_parse_uint(value, 1, 3600, &seconds)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'udp_session_idle_seconds' must be "
                                        "1-3600, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->udp_session_idle_seconds = (unsigned) seconds;
        } else if (strcmp(key, "drain_timeout_seconds") == 0) {
            unsigned long seconds = 0;
            if (!magnus_config_parse_uint(value, 1, 3600, &seconds)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'drain_timeout_seconds' must be "
                                        "1-3600, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->drain_timeout_seconds = (unsigned) seconds;
        } else if (strcmp(key, "write_timeout_seconds") == 0) {
            unsigned long seconds = 0;
            if (!magnus_config_parse_uint(value, 1, 3600, &seconds)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'write_timeout_seconds' must be "
                                        "1-3600, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->write_timeout_seconds = (unsigned) seconds;
        } else if (strcmp(key, "udp_max_sessions") == 0) {
            unsigned long sessions = 0;
            /* 65536 duplicates MAGNUS_UDP_MAX_SESSIONS_CEILING (magnus.c) --
             * the fixed session-table array size the runtime actually
             * allocates -- the same "no shared symbol between magnus.c
             * and magnus_config.c" precedent every other duplicated
             * default/bound in this file already follows. */
            if (!magnus_config_parse_uint(value, 1, 65536, &sessions)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'udp_max_sessions' must be "
                                        "1-65536, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->udp_max_sessions = (unsigned) sessions;
        } else if (strcmp(key, "cache_max_entries") == 0) {
            unsigned long entries = 0;
            /* 65536 duplicates MAGNUS_CACHE_MAX_ENTRIES_CEILING
             * (magnus_cache.h) -- the fixed magnus_cache_slots[] array
             * size actually allocated -- the same "no shared symbol
             * between magnus.c/magnus_cache.h and magnus_config.c"
             * precedent udp_max_sessions's own comment just above
             * already follows. */
            if (!magnus_config_parse_uint(value, 1, 65536, &entries)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'cache_max_entries' must be "
                                        "1-65536, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->cache_max_entries = (size_t) entries;
        } else if (strcmp(key, "cache_max_bytes") == 0) {
            unsigned long bytes = 0;
            /* 4294967296 (4 GiB) duplicates
             * MAGNUS_CACHE_MAX_BYTES_CEILING -- same precedent. */
            if (!magnus_config_parse_uint(value, 1, 4294967296ul, &bytes)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'cache_max_bytes' must be "
                                        "1-4294967296, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->cache_max_bytes = (size_t) bytes;
        } else if (strcmp(key, "cache_max_entry_bytes") == 0) {
            unsigned long bytes = 0;
            /* 536870912 (512 MiB) duplicates
             * MAGNUS_CACHE_MAX_ENTRY_BYTES_CEILING -- same precedent. */
            if (!magnus_config_parse_uint(value, 1, 536870912ul, &bytes)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'cache_max_entry_bytes' must be "
                                        "1-536870912, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->cache_max_entry_bytes = (size_t) bytes;
        } else if (strcmp(key, "max_body_bytes") == 0) {
            unsigned long bytes = 0;
            /* 1073741824 (1 GiB) duplicates MAGNUS_MAX_BODY_CEILING
             * (magnus.c) -- same precedent. */
            if (!magnus_config_parse_uint(value, 1, 1073741824ul, &bytes)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'max_body_bytes' must be "
                                        "1-1073741824, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->max_body_bytes = (size_t) bytes;
        } else if (strcmp(key, "quic_max_connections") == 0) {
            unsigned long connections = 0;
            /* 4096 duplicates MAGNUS_QUIC_MAX_CONNECTIONS_CEILING
             * (magnus_quic.c) -- the fixed magnus_quic_connections[]/
             * magnus_quic_cids[] array size actually allocated -- same
             * "no shared symbol" precedent udp_max_sessions's own
             * comment above already follows. Config-file only, no CLI
             * flag mirror, same precedent cache_max_entries et al. set. */
            if (!magnus_config_parse_uint(value, 1, 4096, &connections)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'quic_max_connections' must be "
                                        "1-4096, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->quic_max_connections = (size_t) connections;
        } else if (strcmp(key, "pool_max_idle_per_endpoint") == 0) {
            unsigned long slots = 0;
            /* 128 duplicates MAGNUS_POOL_MAX_IDLE_PER_ENDPOINT_CEILING
             * (magnus.c) -- the fixed magnus_pool_t.slots[] array size
             * actually allocated -- same precedent. Config-file only. */
            if (!magnus_config_parse_uint(value, 1, 128, &slots)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'pool_max_idle_per_endpoint' must "
                                        "be 1-128, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->pool_max_idle_per_endpoint = (unsigned) slots;
        } else if (strcmp(key, "grpc_pool_max_conns_per_endpoint") == 0) {
            unsigned long conns = 0;
            /* 64 duplicates
             * MAGNUS_GRPC_POOL_MAX_CONNS_PER_ENDPOINT_CEILING (magnus.c)
             * -- the fixed magnus_grpc_pool[][] grid dimension actually
             * allocated -- same precedent. Config-file only. */
            if (!magnus_config_parse_uint(value, 1, 64, &conns)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'grpc_pool_max_conns_per_endpoint' "
                                        "must be 1-64, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->grpc_pool_max_conns_per_endpoint = (unsigned) conns;
        } else if (strcmp(key, "rate_limit_rps") == 0) {
            if (!magnus_config_parse_double(value, &config->rate_limit_rps)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'rate_limit_rps' must be a "
                                        "positive number, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->has_rate_limit = true;
        } else if (strcmp(key, "rate_limit_burst") == 0) {
            if (!magnus_config_parse_double(value, &config->rate_limit_burst)
                || config->rate_limit_burst < 1.0) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'rate_limit_burst' must be "
                                        "at least 1, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "access_log") == 0) {
            if (strcmp(value, "on") == 0) {
                config->access_log_enabled = true;
            } else if (strcmp(value, "off") == 0) {
                config->access_log_enabled = false;
            } else {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'access_log' must be 'on' or "
                                        "'off', got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "lb_policy") == 0) {
            if (strcmp(value, "round_robin") == 0) {
                config->lb_policy = MAGNUS_LB_ROUND_ROBIN;
            } else if (strcmp(value, "least_conn") == 0) {
                config->lb_policy = MAGNUS_LB_LEAST_CONN;
            } else if (strcmp(value, "ip_hash") == 0) {
                config->lb_policy = MAGNUS_LB_IP_HASH;
            } else {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'lb_policy' must be 'round_robin', "
                                        "'least_conn', or 'ip_hash', got '%s'",
                                        value);
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "health_check_path") == 0) {
            /* The C0/DEL half of this rule mirrors
             * magnus_cell_proto_path_valid(), the health cell's own
             * packet-parser rule (cycle0231): a path magnus accepts
             * but the cell rejects freezes every HTTP-mode probe
             * silently under magnusd, so the two ends must agree.
             * Open-coded rather than calling the proto helper because
             * magnusctl links this file and has no cell dependency. */
            bool path_clean = true;
            for (const char *scan = value; *scan != '\0'; scan++)
                if ((unsigned char) *scan < 0x20
                    || (unsigned char) *scan == 0x7f)
                    path_clean = false;
            if (*value != '/' || strlen(value) >= sizeof(config->health_check_path)
                || strpbrk(value, " \t\r\n") != NULL || !path_clean) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'health_check_path' must start "
                                        "with '/' and contain no whitespace "
                                        "or control characters, "
                                        "got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_copy_bounded(config->health_check_path, sizeof(config->health_check_path), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'health_check_path' must start "
                                        "with '/' and contain no whitespace "
                                        "or control characters, "
                                        "got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "health_check_expected_status") == 0) {
            unsigned long status = 0;
            if (!magnus_config_parse_uint(value, 100, 599, &status)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'health_check_expected_status' "
                                        "must be 100-599, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->health_check_expected_status = (unsigned) status;
        } else if (strcmp(key, "health_check_interval_seconds") == 0) {
            unsigned long seconds = 0;
            if (!magnus_config_parse_uint(value, 1, 3600, &seconds)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'health_check_interval_seconds' "
                                        "must be 1-3600, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->health_check_interval_seconds = (unsigned) seconds;
        } else if (strcmp(key, "health_check_timeout_seconds") == 0) {
            unsigned long seconds = 0;
            if (!magnus_config_parse_uint(value, 1, 3600, &seconds)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'health_check_timeout_seconds' "
                                        "must be 1-3600, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->health_check_timeout_seconds = (unsigned) seconds;
        } else if (strcmp(key, "health_check_failure_threshold") == 0) {
            unsigned long count = 0;
            if (!magnus_config_parse_uint(value, 1, 1000, &count)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'health_check_failure_threshold' "
                                        "must be 1-1000, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->health_check_failure_threshold = (unsigned) count;
        } else if (strcmp(key, "health_check_cooldown_seconds") == 0) {
            unsigned long seconds = 0;
            if (!magnus_config_parse_uint(value, 1, 86400, &seconds)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'health_check_cooldown_seconds' "
                                        "must be 1-86400, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->health_check_cooldown_seconds = (unsigned) seconds;
        } else if (strcmp(key, "access_log_sample") == 0) {
            unsigned long sample = 0;
            if (!magnus_config_parse_uint(value, 1, 1000000, &sample)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'access_log_sample' must be a "
                                        "positive integer, got '%s'", value);
                return MAGNUS_CONFIG_ERROR;
            }
            config->access_log_sample = (unsigned) sample;
        } else if (strcmp(key, "admin_socket") == 0) {
            if (*value == '\0' || strlen(value) >= sizeof(config->admin_socket)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'admin_socket' path too long or "
                                        "empty");
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_copy_bounded(config->admin_socket, sizeof(config->admin_socket), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'admin_socket' path too long or "
                                        "empty");
                return MAGNUS_CONFIG_ERROR;
            }
            config->has_admin_socket = true;
        } else if (strcmp(key, "route") == 0) {
            char route_error[128] = {0};
            if (config->route_count >= MAGNUS_CONFIG_MAX_ROUTES) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "too many 'route' entries (max %d)",
                                        MAGNUS_CONFIG_MAX_ROUTES);
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_route_parse(value,
                                    &config->routes[config->route_count],
                                    route_error, sizeof(route_error))) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'route': %s", route_error);
                return MAGNUS_CONFIG_ERROR;
            }
            /* `root=` (roadmap 1b): magnus_route_parse() itself stays
             * filesystem-free (tests/fuzz-route.c fuzzes it directly), so
             * the directory/symlink/non-root validation happens here via
             * magnus_config_route_root_valid() (shared with CLI `--route`). */
            if (config->routes[config->route_count].root_set) {
                const char *route_root
                    = config->routes[config->route_count].root;
                if (!magnus_config_route_root_valid(route_root)) {
                    magnus_config_set_error(error, error_capacity, line_number,
                                            "'route': 'root' must be an "
                                            "existing non-symlink absolute "
                                            "directory (not '/'): '%s'",
                                            route_root);
                    return MAGNUS_CONFIG_ERROR;
                }
            }
            /* `name=` (cycle2031 auth follow-up): uniqueness is the one
             * part of the modifier magnus_route_parse() cannot check --
             * it sees one route at a time -- so it is checked here, the
             * same place the `root=` directory check lives and for the
             * same reason. Two routes sharing a name would make the
             * identifier a policy hook keys on ambiguous, which is the
             * exact failure naming exists to remove: refuse the
             * configuration rather than silently let the first (or last)
             * win. Comparison is byte-exact and case-sensitive, matching
             * the way the name is validated and later compared. */
            if (config->routes[config->route_count].name_set) {
                const char *new_name = config->routes[config->route_count].name;
                size_t index = 0;
                for (index = 0; index < config->route_count; index++) {
                    if (config->routes[index].name_set
                        && strcmp(config->routes[index].name, new_name) == 0) {
                        magnus_config_set_error(error, error_capacity,
                                                line_number,
                                                "'route': duplicate 'name': "
                                                "'%s'", new_name);
                        return MAGNUS_CONFIG_ERROR;
                    }
                }
            }
            config->route_count++;
        } else if (strcmp(key, "realip_source") == 0) {
            if (strcmp(value, "xff") == 0)
                config->realip_source = MAGNUS_REALIP_XFF;
            else if (strcmp(value, "forwarded") == 0)
                config->realip_source = MAGNUS_REALIP_FORWARDED;
            else {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'realip_source' expects xff or forwarded");
                return MAGNUS_CONFIG_ERROR;
            }
        } else if (strcmp(key, "trusted_proxies") == 0) {
            /* 1024B matches CLI `--trusted-proxies` (src/magnus.c) so all
             * MAGNUS_CONFIG_MAX_TRUSTED_PROXIES (16) full-length IPv6 or
             * IPv4-mapped IPv6 CIDRs fit on a single config line. */
            char spec[1024] = {0};
            char *saveptr = NULL;
            char *token = NULL;
            if (strlen(value) >= sizeof(spec)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'trusted_proxies' list too long");
                return MAGNUS_CONFIG_ERROR;
            }
            if (!magnus_config_copy_bounded(spec, sizeof(spec), value)) {
                magnus_config_set_error(error, error_capacity, line_number,
                                        "'trusted_proxies' list too long");
                return MAGNUS_CONFIG_ERROR;
            }
            for (token = strtok_r(spec, ",", &saveptr); token != NULL;
                 token = strtok_r(NULL, ",", &saveptr)) {
                char *cidr_text = magnus_config_trim(token);
                magnus_cidr_t entry = {0};
                if (*cidr_text == '\0') continue;
                if (config->trusted_proxy_count >= MAGNUS_CONFIG_MAX_TRUSTED_PROXIES) {
                    magnus_config_set_error(error, error_capacity, line_number,
                                            "too many 'trusted_proxies' entries "
                                            "(max %d)",
                                            MAGNUS_CONFIG_MAX_TRUSTED_PROXIES);
                    return MAGNUS_CONFIG_ERROR;
                }
                /* IPv4 or IPv6, family-tagged, copied as a whole
                 * struct -- never field by field, which would leave
                 * `is_ipv6` to whatever was on the stack (cycle0031;
                 * see magnus_cidr_t in src/magnus_ipaddr.h). A
                 * malformed entry of either family is a startup error
                 * here, not a silently-truncated or
                 * silently-unmatchable prefix. */
                if (!magnus_route_parse_cidr(cidr_text, &entry)) {
                    magnus_config_set_error(error, error_capacity, line_number,
                                            "'trusted_proxies': invalid CIDR '%s'",
                                            cidr_text);
                    return MAGNUS_CONFIG_ERROR;
                }
                config->trusted_proxies[config->trusted_proxy_count] = entry;
                config->trusted_proxy_count++;
            }
        } else {
            magnus_config_set_error(error, error_capacity, line_number,
                                    "unknown key '%s'", key);
            return MAGNUS_CONFIG_ERROR;
        }
    }

    if (!port_seen) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'port' is required");
        return MAGNUS_CONFIG_ERROR;
    }
    if ((config->tls_cert[0] != '\0') != (config->tls_key[0] != '\0')) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'tls_cert' and 'tls_key' must be given "
                                "together");
        return MAGNUS_CONFIG_ERROR;
    }
    config->has_tls = config->tls_cert[0] != '\0';
    if (config->rate_limit_burst > 0.0 && !config->has_rate_limit) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'rate_limit_burst' requires "
                                "'rate_limit_rps'");
        return MAGNUS_CONFIG_ERROR;
    }
    if (config->has_rate_limit && config->rate_limit_burst == 0.0) {
        config->rate_limit_burst =
            magnus_config_default_burst(config->rate_limit_rps);
    }
    if (config->upstream_count == 0) {
        for (size_t index = 0; index < config->route_count
             && index < MAGNUS_CONFIG_MAX_ROUTES; index++) {
            if (config->routes[index].action == MAGNUS_ROUTE_ACTION_PROXY) {
                magnus_config_set_error(error, error_capacity, 0,
                                        "a 'route' with action=proxy needs "
                                        "at least one 'upstream'");
                return MAGNUS_CONFIG_ERROR;
            }
        }
    }
    if (config->grpc_upstream_count == 0) {
        for (size_t index = 0; index < config->route_count
             && index < MAGNUS_CONFIG_MAX_ROUTES; index++) {
            if (config->routes[index].action == MAGNUS_ROUTE_ACTION_GRPC) {
                magnus_config_set_error(error, error_capacity, 0,
                                        "a 'route' with action=grpc needs "
                                        "at least one 'grpc_upstream'");
                return MAGNUS_CONFIG_ERROR;
            }
        }
    }
    if (config->fastcgi_upstream_count == 0) {
        for (size_t index = 0; index < config->route_count
             && index < MAGNUS_CONFIG_MAX_ROUTES; index++) {
            if (config->routes[index].action == MAGNUS_ROUTE_ACTION_FASTCGI) {
                magnus_config_set_error(error, error_capacity, 0,
                                        "a 'route' with action=fastcgi needs "
                                        "at least one 'fastcgi_upstream'");
                return MAGNUS_CONFIG_ERROR;
            }
        }
    }
    if (config->fastcgi_upstream_count > 0 && !config->has_fastcgi_root) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'fastcgi_upstream' requires 'fastcgi_root'");
        return MAGNUS_CONFIG_ERROR;
    }
    if (config->scgi_upstream_count == 0) {
        for (size_t index = 0; index < config->route_count
             && index < MAGNUS_CONFIG_MAX_ROUTES; index++) {
            if (config->routes[index].action == MAGNUS_ROUTE_ACTION_SCGI) {
                magnus_config_set_error(error, error_capacity, 0,
                                        "a 'route' with action=scgi needs "
                                        "at least one 'scgi_upstream'");
                return MAGNUS_CONFIG_ERROR;
            }
        }
    }
    if (config->scgi_upstream_count > 0 && !config->has_scgi_root) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'scgi_upstream' requires 'scgi_root'");
        return MAGNUS_CONFIG_ERROR;
    }
    if (config->uwsgi_upstream_count == 0) {
        for (size_t index = 0; index < config->route_count
             && index < MAGNUS_CONFIG_MAX_ROUTES; index++) {
            if (config->routes[index].action == MAGNUS_ROUTE_ACTION_UWSGI) {
                magnus_config_set_error(error, error_capacity, 0,
                                        "a 'route' with action=uwsgi needs "
                                        "at least one 'uwsgi_upstream'");
                return MAGNUS_CONFIG_ERROR;
            }
        }
    }
    if (config->uwsgi_upstream_count > 0 && !config->has_uwsgi_root) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'uwsgi_upstream' requires 'uwsgi_root'");
        return MAGNUS_CONFIG_ERROR;
    }
    if (config->has_stream_listen && config->stream_upstream_count == 0) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'stream_listen' needs at least one "
                                "'stream_upstream'");
        return MAGNUS_CONFIG_ERROR;
    }
    if (!config->has_stream_listen && config->stream_upstream_count > 0) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'stream_upstream' needs 'stream_listen'");
        return MAGNUS_CONFIG_ERROR;
    }
    if (config->has_stream_listen && config->stream_listen_port == config->port) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'stream_listen' must differ from 'port'");
        return MAGNUS_CONFIG_ERROR;
    }
    if (!config->has_stream_listen && config->sni_route_count > 0) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'stream_sni_route' needs 'stream_listen'");
        return MAGNUS_CONFIG_ERROR;
    }
    if (config->has_udp_listen && config->udp_upstream_count == 0) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'udp_listen' needs at least one "
                                "'udp_upstream'");
        return MAGNUS_CONFIG_ERROR;
    }
    if (!config->has_udp_listen && config->udp_upstream_count > 0) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'udp_upstream' needs 'udp_listen'");
        return MAGNUS_CONFIG_ERROR;
    }
    if (config->has_quic_listen && !config->has_tls) {
        magnus_config_set_error(error, error_capacity, 0,
                                "'quic_listen' needs 'tls_cert'/'tls_key' "
                                "(QUIC terminates its own TLS 1.3, using "
                                "the same certificate the HTTPS listener "
                                "does)");
        return MAGNUS_CONFIG_ERROR;
    }
    /* Deliberately no "udp_listen must differ from port/stream_listen"
     * check -- see magnus_config_t's own comment on udp_listen for why
     * that restriction, correct for stream_listen vs port (both TCP),
     * does not apply here (UDP and TCP occupy independent port
     * namespaces at the OS level). */
    return MAGNUS_CONFIG_OK;
}

magnus_config_result_t
magnus_config_load(const char *path, magnus_config_t *config, char *error,
                   size_t error_capacity)
{
    /* Wide enough for the longest cause magnus_config_read_file()
     * reports (a strerror() string, "not a regular file", or the
     * ceiling); the "cannot open '%s': %s" rendering below is
     * byte-identical to the pre-RT-116 fopen()+strerror(errno) one for
     * every errno an operator actually meets (ENOENT, EACCES, ELOOP,
     * ENAMETOOLONG), so `magnusctl check` output and the audit
     * `detail=` it feeds do not change. */
    char reason[128] = {0};
    char *snapshot = NULL;
    size_t length = 0;
    FILE *stream = NULL;
    magnus_config_result_t result = MAGNUS_CONFIG_ERROR;

    if (config == NULL || path == NULL) {
        magnus_config_set_error(error, error_capacity, 0,
                                "cannot open '%s': %s",
                                path == NULL ? "" : path,
                                strerror(EINVAL));
        return MAGNUS_CONFIG_ERROR;
    }
    magnus_config_init_defaults(config);
    if (error != NULL && error_capacity > 0) error[0] = '\0';

    /* cycle2031 RT-116: the whole file is taken in one finite,
     * size-bounded read BEFORE a single line is parsed (see
     * magnus_config_read_file() above), and the parser then runs over
     * that snapshot. Besides bounding the read, this makes the load
     * atomic with respect to a concurrent writer: the parser can no
     * longer see the first half of one revision and the second half of
     * the next, which `magnusctl config set`'s own rename() dance was
     * the only thing protecting it from. */
    snapshot = magnus_config_read_file(path, &length, reason, sizeof(reason));
    if (snapshot == NULL) {
        magnus_config_set_error(error, error_capacity, 0,
                                "cannot open '%s': %s", path, reason);
        return MAGNUS_CONFIG_ERROR;
    }
    /* RT-221: some fmemopen implementations reject a zero-sized
     * stream with EINVAL. An empty snapshot has no port directive. */
    if (length == 0) {
        free(snapshot);
        magnus_config_set_error(error, error_capacity, 0,
                                "'port' is required");
        return MAGNUS_CONFIG_ERROR;
    }
    stream = fmemopen(snapshot, length, "r");
    if (stream == NULL) {
        magnus_config_set_error(error, error_capacity, 0,
                                "cannot open '%s': %s", path, strerror(errno));
        free(snapshot);
        snapshot = NULL;
        return MAGNUS_CONFIG_ERROR;
    }
    /* The stream and the snapshot are both this function's to release
     * on every path: parse_stream() borrows the stream and never
     * closes it, so fclose() here (before free(), since the stream
     * reads from the snapshot buffer) cannot double-close. */
    result = magnus_config_parse_stream(stream, config, error, error_capacity);
    {
        int close_result = fclose(stream);
        stream = NULL;
        if (close_result != 0 && result == MAGNUS_CONFIG_OK) {
        magnus_config_set_error(error, error_capacity, 0,
                                "cannot close '%s': %s", path,
                                strerror(errno));
            result = MAGNUS_CONFIG_ERROR;
        }
    }
    free(snapshot);
    snapshot = NULL;
    return result;
}

uint64_t
magnus_config_hash(const magnus_config_t *config)
{
    uint64_t value = UINT64_C(1469598103934665603);
    const unsigned char *bytes = (const unsigned char *) config;
    size_t index = 0;
    if (config == NULL) return value;
    for (index = 0; index < sizeof(*config); index++) {
        uint64_t a_lo = 0, a_hi = 0, lo = 0, cross = 0, hi = 0;
        uint64_t prime = UINT64_C(1099511628211);
        value ^= bytes[index];
        /* FNV-1a modulo 2^64 via 32-bit limbs: no intermediate
         * overflow, identical wrapped result. */
        a_lo = value & UINT64_C(0xffffffff);
        a_hi = value >> 32;
        lo = a_lo * (prime & UINT64_C(0xffffffff));
        cross = ((a_lo * (prime >> 32)) & UINT64_C(0xffffffff))
            + ((a_hi * (prime & UINT64_C(0xffffffff)))
               & UINT64_C(0xffffffff));
        hi = (lo >> 32) + (cross & UINT64_C(0xffffffff));
        value = ((hi & UINT64_C(0xffffffff)) << 32)
            | (lo & UINT64_C(0xffffffff));
    }
    return value;
}
