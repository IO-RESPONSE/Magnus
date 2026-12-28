/* See src/magnus_fdguard.h for why this exists and what it promises. */
#include "magnus_fdguard.h"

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

static bool
magnus_fdguard_kept(const int *kept, size_t count, int fd)
{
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
    int batch[256];
    DIR *dir = opendir("/proc/self/fd");
    int dir_fd;
    if (dir == NULL) return false;
    dir_fd = dirfd(dir);
    for (int pass = 0; pass < MAGNUS_FDGUARD_MAX_PASSES; pass++) {
        struct dirent *entry;
        size_t found = 0;
        rewinddir(dir);
        while (found < sizeof(batch) / sizeof(batch[0])
               && (entry = readdir(dir)) != NULL) {
            char *end;
            long fd = strtol(entry->d_name, &end, 10);
            if (entry->d_name[0] == '\0' || *end != '\0') continue;
            if (fd <= STDERR_FILENO || fd > INT_MAX) continue;
            if (fd == dir_fd) continue;
            if (magnus_fdguard_kept(kept, count, (int) fd)) continue;
            batch[found++] = (int) fd;
        }
        if (found == 0) break;
        for (size_t index = 0; index < found; index++)
            (void) close(batch[index]);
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
    struct rlimit limit;
    long ceiling = MAGNUS_FDGUARD_BRUTE_MAX;
    if (getrlimit(RLIMIT_NOFILE, &limit) == 0
        && limit.rlim_cur != RLIM_INFINITY
        && (long long) limit.rlim_cur < (long long) ceiling)
        ceiling = (long) limit.rlim_cur;
    for (long fd = STDERR_FILENO + 1; fd < ceiling; fd++) {
        if (magnus_fdguard_kept(kept, count, (int) fd)) continue;
        (void) close((int) fd);
    }
}

void
magnus_fdguard_close_inherited(const int *keep, size_t keep_count)
{
    int kept[MAGNUS_FDGUARD_MAX_KEEP];
    size_t count = 0;
    unsigned low;
    bool swept = true;
    int saved_errno = errno;

    /* Normalize the keep set: drop stdio and negatives (nothing at or
     * below fd 2 is ever swept, and -1 is this codebase's "flag not
     * given" sentinel for every one of these), drop duplicates, and
     * insert in ascending order so the range walk below is a single
     * pass. */
    for (size_t index = 0; index < keep_count && keep != NULL; index++) {
        int fd = keep[index];
        size_t slot;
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
