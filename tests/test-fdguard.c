/* White-box unit coverage for src/magnus_fdguard.c (cycle1231 RT-122).
 *
 * WHY THIS FILE EXISTS. RT-121 shipped the inherited-descriptor sweep
 * with behavioural coverage only (tests/test-fd-inherit.sh), which
 * exercises exactly one of the module's three sweep paths: the
 * close_range(2) fast path, because that is what the test host's kernel
 * answers. The two fallbacks are the paths that run on the hosts the
 * header file names as the reason they exist -- a pre-5.9 kernel, and
 * `SystemCallFilter=@system-service` + `SystemCallErrorNumber=EPERM`
 * from packaging/systemd/magnusd.service on a systemd whose @default set
 * predates close_range -- and nothing proved either of them swept
 * anything at all. They are reached here by calling them directly,
 * which is also the only way to reach the /proc batch-refill loop (it
 * needs more than 256 open strays) and the RLIMIT_NOFILE ceiling
 * without a kernel or a container that this suite cannot conjure.
 *
 * The file #includes the .c rather than linking it: both fallbacks and
 * the keep-set normalizer are static, and making them extern purely for
 * a test would widen the module's surface for nothing.
 *
 * WHAT IS ASSERTED
 *   1. keep-set normalization through the public entry point:
 *      duplicates, descending order, negatives and stdio entries, and
 *      descriptors that must survive on either side of a swept gap.
 *   2. An over-long keep set keeps its LAST MAGNUS_FDGUARD_MAX_KEEP
 *      entries, not its first -- the rule the argv pre-scans in
 *      magnus.c/magnusd.c depend on, because every option parser in
 *      this tree resolves a repeated flag to its last occurrence.
 *      (Negative control: before RT-122 the normalizer kept the FIRST
 *      entries, so this case closed the descriptor the parser would go
 *      on to use.)
 *   3. The /proc/self/fd fallback closes every stray and keeps the keep
 *      set, including with more open strays than its 256-entry batch
 *      holds, i.e. across the rewinddir() refill loop.
 *   4. The bounded close() fallback does the same -- and still reaches a
 *      descriptor numbered at or above the CURRENT RLIMIT_NOFILE soft
 *      limit, which an inherited fd can be: setrlimit(2) never closes
 *      anything already open, so a parent that lowered its own soft
 *      limit after opening fd N hands down exactly that shape.
 *      (Negative control: before RT-122 the ceiling was rlim_cur alone
 *      and such a descriptor survived the sweep.)
 */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include "magnus_fdguard.c"

/* Open `count` descriptors on /dev/null and report them. Every one is a
 * stray from the sweep's point of view unless a test names it. */
static void
open_strays(int *out, size_t count)
{
    assert(out != NULL);
    if (out == NULL) return;
    for (size_t index = 0; index < count; index++) {
        out[index] = open("/dev/null", O_RDONLY);
        assert(out[index] >= 0);
    }
}

static bool
fd_open(int fd)
{
    return fcntl(fd, F_GETFD) >= 0;
}

/* Parks a descriptor at an exact number so a test can reason about the
 * ranges either side of it. */
static int
place_at(int wanted)
{
    int fd = open("/dev/null", O_RDONLY);
    assert(fd >= 0);
    if (fd == wanted) return fd;
    assert(dup2(fd, wanted) == wanted);
    int close_result = close(fd);
    assert(close_result == 0);
    return wanted;
}

static void
test_keep_set_normalization(void)
{
    int strays[32] = {0};
    int low = place_at(200);
    int high = place_at(400);
    int keep[] = { high, -1, 1, 2, low, low, 0, high };

    open_strays(strays, 32);
    assert(fd_open(low) && fd_open(high));
    magnus_fdguard_close_inherited(keep, 8);

    /* Duplicates and the descending order in `keep` must not matter, and
     * the two entries at/below STDERR_FILENO plus the -1 sentinel must be
     * dropped without consuming a slot. */
    assert(fd_open(low));
    assert(fd_open(high));
    for (size_t index = 0; index < 32; index++)
        assert(!fd_open(strays[index]));
    /* The sweep above is what closed the strays; this cleanup loop is
     * the explicit release path for any descriptor it left behind, so
     * ownership does not rest on the sweep alone. */
    for (size_t index = 0; index < 32; index++) {
        if (strays[index] >= 0 && fd_open(strays[index])) {
            int close_result = close(strays[index]);
            assert(close_result == 0);
        }
        strays[index] = -1;
    }
    /* stdio is never swept, whatever the keep set says. */
    assert(fd_open(0) && fd_open(1) && fd_open(2));
    int low_close = close(low);
    assert(low_close == 0);
    low = -1;
    int high_close = close(high);
    assert(high_close == 0);
    high = -1;
    assert(printf("fdguard: keep-set normalization (duplicates, order, stdio) ok\n") >= 0);
}

static void
test_keep_set_overflow_keeps_the_last(void)
{
    /* One more entry than the keep set holds. A caller that pre-scans
     * argv hits this with a command line that names a descriptor flag
     * more times than MAGNUS_FDGUARD_MAX_KEEP, and the entry that must
     * survive is the LAST one, because that is the one the real option
     * parser resolves the flag to. */
    int keep[MAGNUS_FDGUARD_MAX_KEEP + 1] = {0};
    int evicted = -1;
    for (size_t index = 0; index < MAGNUS_FDGUARD_MAX_KEEP + 1; index++)
        keep[index] = place_at(300 + (int) index);
    evicted = keep[0];

    magnus_fdguard_close_inherited(keep, MAGNUS_FDGUARD_MAX_KEEP + 1);

    for (size_t index = 1; index < MAGNUS_FDGUARD_MAX_KEEP + 1; index++) {
        assert(fd_open(keep[index]));
        assert(close(keep[index]) == 0);
    }
    assert(!fd_open(evicted));
    assert(printf("fdguard: an over-long keep set keeps its last %d entries ok\n",
           MAGNUS_FDGUARD_MAX_KEEP) >= 0);
}

static void
test_proc_fallback_refills_its_batch(void)
{
    /* More strays than the 256-entry batch holds, so the pass loop has to
     * rewinddir() and come back for the rest. */
    enum { STRAYS = 600 };
    static int strays[STRAYS] = {0};
    int kept = place_at(900);
    int keep[] = { kept };
    struct rlimit limit = {0};

    if (getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur < STRAYS + 64) {
        assert(printf("fdguard: SKIP /proc batch refill (RLIMIT_NOFILE=%llu too low)\n",
               (unsigned long long) limit.rlim_cur) >= 0);
        assert(close(kept) == 0);
        return;
    }
    open_strays(strays, STRAYS);
    assert(magnus_fdguard_close_via_proc(keep, 1));
    assert(fd_open(kept));
    for (size_t index = 0; index < STRAYS; index++)
        assert(!fd_open(strays[index]));
    /* Explicit release path, as in the normalization case above. */
    for (size_t index = 0; index < STRAYS; index++)
        if (strays[index] >= 0 && fd_open(strays[index]))
            assert(close(strays[index]) == 0);
    assert(fd_open(0) && fd_open(1) && fd_open(2));
    assert(close(kept) == 0);
    assert(printf("fdguard: /proc fallback closed %d strays across batch refills, "
           "kept its keep set ok\n", STRAYS) >= 0);
}

static void
test_limit_fallback_reaches_above_the_soft_limit(void)
{
    /* Numbered inside MAGNUS_FDGUARD_BRUTE_MAX (the ceiling this path
     * caps at on a host whose RLIMIT_NOFILE is enormous) but far above
     * the soft limit the sweep then runs under. */
    enum { STRAY_FD = 5000, KEEP_FD = 5001 };
    struct rlimit original = {0};
    struct rlimit lowered = {0};
    int keep[1] = {-1};

    assert(getrlimit(RLIMIT_NOFILE, &original) == 0);
    if (original.rlim_cur != RLIM_INFINITY
        && (unsigned long long) original.rlim_cur <= KEEP_FD) {
        assert(printf("fdguard: SKIP soft-limit fallback (RLIMIT_NOFILE=%llu below "
               "fd %d)\n", (unsigned long long) original.rlim_cur, KEEP_FD) >= 0);
        return;
    }
    int stray = place_at(STRAY_FD);
    assert(stray == STRAY_FD);
    int kept = place_at(KEEP_FD);
    assert(kept == KEEP_FD);
    keep[0] = kept;

    /* Exactly what a parent that opened the descriptor and then lowered
     * its own soft limit hands down: both stay open and stay numbered
     * where they were -- setrlimit(2) closes nothing. */
    lowered = original;
    lowered.rlim_cur = 64;
    assert(setrlimit(RLIMIT_NOFILE, &lowered) == 0);
    assert(fd_open(STRAY_FD) && fd_open(KEEP_FD));

    magnus_fdguard_close_by_limit(keep, 1);

    assert(setrlimit(RLIMIT_NOFILE, &original) == 0);
    assert(fd_open(KEEP_FD));
    assert(!fd_open(STRAY_FD));
    /* Explicit release path for the stray if the sweep left it, as in
     * the normalization case; then release the kept descriptor. Both
     * closes run outside assert() so NDEBUG cannot leak them. */
    if (stray >= 0 && fd_open(stray)) {
        int stray_close = close(stray);
        assert(stray_close == 0);
    }
    stray = -1;
    assert(fd_open(0) && fd_open(1) && fd_open(2));
    int kept_close = close(kept);
    assert(kept_close == 0);
    kept = -1;
    keep[0] = -1;
    assert(printf("fdguard: bounded close() fallback reached fd %d above a soft "
           "limit of %llu ok\n", STRAY_FD,
           (unsigned long long) lowered.rlim_cur) >= 0);
}

int
main(void)
{
    test_keep_set_normalization();
    test_keep_set_overflow_keeps_the_last();
    test_proc_fallback_refills_its_batch();
    test_limit_fallback_reaches_above_the_soft_limit();
    assert(printf("test-fdguard: all sections ok\n") >= 0);
    return 0;
}
