/* See src/magnus_fdguard.h for why this exists and what it promises. */
#include "magnus_fdguard.h"
#include "magnus_diag.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Last-resort ceiling for the no-close_range()/no-/proc path. Matches
 * MAGNUS_MAX_FDS (src/magnus_epoll.h) so the loop covers every
 * descriptor the reactor could ever address, without being unbounded on
 * a host whose RLIMIT_NOFILE is RLIM_INFINITY or absurdly large. */
#define MAGNUS_FDGUARD_BRUTE_MAX 262144

/* Bound on the /proc/self/fd rescan loop below. Each pass closes at
 * least one descriptor when it finds one, so this can only be reached on
 * a host where close() does not release the fd -- at which point giving
 * up is the right answer, not spinning. */
#define MAGNUS_FDGUARD_MAX_PASSES 1024

/* Holes in the limit sweep are expected. Report other errors without
 * retrying close or interrupting the rest of the sweep. */
static void
magnus_fdguard_close_one(int fd)
{
    int saved = errno;
    if (close(fd) != 0 && errno != EBADF)
        magnus_diag("magnus: inherited close fd=%d errno=%d\n", fd, errno);
    errno = saved;
}

static bool
magnus_fdguard_kept(const int *kept, size_t count, int fd)
{
    if (kept == NULL) return false;
    for (size_t index = 0; index < count; index++)
        if (kept[index] == fd) return true;
    return false;
}

/* One close_range(2) call. Returns false on ANY failure (ENOSYS on a
 * pre-5.9 kernel, EPERM under a seccomp policy that answers instead of
 * killing, EINVAL on a malformed range) so the caller falls back for the
 * whole sweep rather than silently skipping part of it. */
static bool
magnus_fdguard_close_range(unsigned low, unsigned high)
{
    if (low > high) return true;
#ifdef SYS_close_range
    if (syscall(SYS_close_range, low, high, 0u) == 0) return true;
#else
    (void) low;
    (void) high;
#endif
    return false;
}

/* Fallback 1: close exactly the descriptors /proc says are open.
 * Descriptors are collected into a batch and closed only after the batch
 * is full or the directory is exhausted: closing while a readdir() walk
 * is in flight on the same DIR is not defined to be safe, and the DIR's
 * own fd must survive the pass. Returns false only if /proc/self/fd
 * cannot be opened at all. */
static bool
magnus_fdguard_close_via_proc(const int *kept, size_t count)
{
    int batch[256] = {0};
    DIR *dir = opendir("/proc/self/fd");
    int dir_fd = -1;
    if (dir == NULL) return false;
    dir_fd = dirfd(dir);
    for (int pass = 0; pass < MAGNUS_FDGUARD_MAX_PASSES; pass++) {
        struct dirent *entry = NULL;
        size_t found = 0;
        rewinddir(dir);
        while (found < 256
               && (entry = readdir(dir)) != NULL) {
            char *end = NULL;
            long fd = strtol(entry->d_name, &end, 10);
            if (entry->d_name[0] == '\0' || *end != '\0') continue;
            if (fd <= STDERR_FILENO || fd > INT_MAX) continue;
            if (fd == dir_fd) continue;
            if (magnus_fdguard_kept(kept, count, (int) fd)) continue;
            batch[found++] = (int) fd;
        }
        if (found == 0) break;
        for (size_t index = 0; index < found; index++)
            magnus_fdguard_close_one(batch[index]);
    }
    closedir(dir);
    return true;
}

/* Fallback 2: no close_range(2) and no /proc. Closing an already-closed
 * descriptor is a harmless EBADF, so the loop needs no knowledge of what
 * is actually open. */
static void
magnus_fdguard_close_by_limit(const int *kept, size_t count)
{
    struct rlimit limit = {0};
    long ceiling = MAGNUS_FDGUARD_BRUTE_MAX;
    /* The HARD limit, not the soft one (cycle1231 RT-122). setrlimit(2)
     * closes nothing: a parent that opened fd 5000 and then lowered its
     * own RLIMIT_NOFILE soft limit to 1024 before exec() hands that
     * descriptor down still open and still numbered 5000, and a ceiling
     * taken from rlim_cur would walk 3..1023 and leave it held for the
     * whole life of the gateway -- the very outcome this module exists
     * to prevent, on the one path where nothing else can see the fd
     * (no close_range(2), no /proc). rlim_max bounds what any
     * descriptor THIS process could allocate and is what a sane parent's
     * own fds were allocated under; MAGNUS_FDGUARD_BRUTE_MAX still caps
     * it, so the worst case is unchanged from a host whose soft limit is
     * already at or above that cap. */
    if (getrlimit(RLIMIT_NOFILE, &limit) == 0
        && limit.rlim_cur != RLIM_INFINITY
        && limit.rlim_max != RLIM_INFINITY) {
        rlim_t highest = limit.rlim_max > limit.rlim_cur ? limit.rlim_max
                                                         : limit.rlim_cur;
        if (highest <= (rlim_t) LONG_MAX
            && (unsigned long long) highest < (unsigned long long) ceiling)
            ceiling = (long) highest;
    }
    for (long fd = STDERR_FILENO + 1; fd < ceiling; fd++) {
        if (magnus_fdguard_kept(kept, count, (int) fd)) continue;
        magnus_fdguard_close_one((int) fd);
    }
}

void
magnus_fdguard_close_inherited(const int *keep, size_t keep_count)
{
    int kept[MAGNUS_FDGUARD_MAX_KEEP] = {0};
    size_t count = 0;
    unsigned low = 0;
    bool swept = true;
    int saved_errno = errno;

    /* Normalize the keep set: drop stdio and negatives (nothing at or
     * below fd 2 is ever swept, and -1 is this codebase's "flag not
     * given" sentinel for every one of these), drop duplicates, and
     * insert in ascending order so the range walk below is a single
     * pass.
     *
     * Walked from the END of `keep` backwards (cycle1231 RT-122) so that
     * a caller supplying more than MAGNUS_FDGUARD_MAX_KEEP entries keeps
     * its LAST ones rather than its first. Every option parser in this
     * tree resolves a repeated flag to its last occurrence, so the last
     * entry an argv pre-scan appended is the descriptor the parse will
     * actually go on to use -- clamping from the front closed exactly
     * that one. Order is irrelevant to everything below this loop (it
     * sorts), so this costs nothing. */
    if (keep == NULL) keep_count = 0;
    for (size_t index = keep_count; index-- > 0;) {
        int fd = keep[index];
        size_t slot = 0;
        if (fd <= STDERR_FILENO) continue;
        if (magnus_fdguard_kept(kept, count, fd)) continue;
        if (count == MAGNUS_FDGUARD_MAX_KEEP) continue;
        for (slot = count; slot > 0 && kept[slot - 1] > fd; slot--)
            kept[slot] = kept[slot - 1];
        kept[slot] = fd;
        count++;
    }

    /* close_range(2) over each gap between kept descriptors, then the
     * open-ended tail. `kept` is ascending and strictly above
     * STDERR_FILENO, so `low` only ever moves forward. */
    low = (unsigned) STDERR_FILENO + 1u;
    for (size_t index = 0; index < count && swept; index++) {
        unsigned fd = (unsigned) kept[index];
        if (fd > low) swept = magnus_fdguard_close_range(low, fd - 1u);
        if (fd == UINT_MAX) { low = UINT_MAX; break; }
        low = fd + 1u;
    }
    if (swept) swept = magnus_fdguard_close_range(low, UINT_MAX);

    if (!swept && !magnus_fdguard_close_via_proc(kept, count))
        magnus_fdguard_close_by_limit(kept, count);

    /* A sweep is hygiene, not an operation whose failure the caller
     * reacts to -- and it runs at the very top of main(), ahead of
     * anything that would set errno meaningfully. Restoring it keeps a
     * probe failure here from being reported as the next real call's
     * error. */
    errno = saved_errno;
}
