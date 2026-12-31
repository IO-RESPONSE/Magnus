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
/* Returns false (having closed and cleared every descriptor it had
 * already opened) instead of asserting mid-loop: an assert abort
 * here would leak the earlier strays, and a side effect inside
 * assert() would vanish under NDEBUG (leak class). */
static bool
open_strays(int *out, size_t count)
{
    if (out == NULL) return false;
    for (size_t index = 0; index < count; index++) out[index] = -1;
    for (size_t index = 0; index < count; index++) {
        out[index] = open("/dev/null", O_RDONLY);
        if (out[index] < 0) {
            for (size_t prior = 0; prior < index; prior++) {
                if (out[prior] >= 0 && close(out[prior]) != 0) {
                    /* already failing; keep clearing the rest */
                }
                out[prior] = -1;
            }
            return false;
        }
    }
    return true;
}

static bool
fd_open(int fd)
{
    if (fd < 0) return false;
    return fcntl(fd, F_GETFD) >= 0;
}

/* printf outside assert(): the call itself must not be the thing
 * NDEBUG removes. */
static void
report_ok(const char *message)
{
    int written = 0;
    if (message == NULL) message = "";
    written = printf("%s", message);
    assert(written >= 0);
}

/* Parks a descriptor at an exact number so a test can reason about the
 * ranges either side of it. */
static int
place_at(int wanted)
{
    int fd = -1;
    int dup_result = -1;
    int close_result = 0;
    if (wanted < 0) return -1;
    fd = open("/dev/null", O_RDONLY);
    assert(fd >= 0);
    if (fd < 0) return -1;
    if (fd == wanted) return fd;
    /* dup2/close outside assert(): under NDEBUG the descriptor must
     * still land on `wanted` and the original must still be closed
     * exactly once (leak / double-close class). */
    dup_result = dup2(fd, wanted);
    close_result = close(fd);
    fd = -1;
    assert(fd == -1);
    assert(dup_result == wanted);
    assert(close_result == 0);
    if (dup_result != wanted) {
        if (close(wanted) != 0) { /* best effort on a failed fixture */ }
        return -1;
    }
    return wanted;
}

static void
test_keep_set_normalization(void)
{
    int strays[32] = {0};
    int low = place_at(200);
    int high = place_at(400);
    int keep[8] = { high, -1, 1, 2, low, low, 0, high };
    bool strays_open = false;

    for (size_t index = 0; index < 32; index++) strays[index] = -1;
    strays_open = open_strays(strays, 32);
    assert(strays_open);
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
    assert(low == -1 && high == -1);
    report_ok("fdguard: keep-set normalization (duplicates, order, stdio) ok\n");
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
        int close_result = 0;
        assert(fd_open(keep[index]));
        close_result = close(keep[index]);
        assert(close_result == 0);
        keep[index] = -1;
    }
    /* Explicit release path for the evicted entry if the sweep left
     * it, so ownership does not rest on the sweep alone. */
    if (evicted >= 0 && fd_open(evicted)) {
        int evicted_close = close(evicted);
        assert(evicted_close == 0);
    }
    evicted = -1;
    keep[0] = -1;
    assert(evicted == -1 && keep[0] == -1);
    {
        int written = printf("fdguard: an over-long keep set keeps its last %d entries ok\n",
                             MAGNUS_FDGUARD_MAX_KEEP);
        assert(written >= 0);
    }
}

static void
test_proc_fallback_refills_its_batch(void)
{
    /* More strays than the 256-entry batch holds, so the pass loop has to
     * rewinddir() and come back for the rest. */
    enum { STRAYS = 600 };
    static int strays[STRAYS] = {0};
    int kept = place_at(900);
    int keep[1] = { kept };
    bool strays_open = false;
    bool swept = false;
    struct rlimit limit = {0};

    if (getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur < STRAYS + 64) {
        int written = printf("fdguard: SKIP /proc batch refill (RLIMIT_NOFILE=%llu too low)\n",
                             (unsigned long long) limit.rlim_cur);
        int kept_close = 0;
        assert(written >= 0);
        kept_close = close(kept);
        assert(kept_close == 0);
        kept = -1;
        keep[0] = -1;
        assert(kept == -1);
        return;
    }
    for (size_t index = 0; index < STRAYS; index++) strays[index] = -1;
    strays_open = open_strays(strays, STRAYS);
    assert(strays_open);
    swept = magnus_fdguard_close_via_proc(keep, 1);
    assert(swept);
    assert(fd_open(kept));
    for (size_t index = 0; index < STRAYS; index++)
        assert(!fd_open(strays[index]));
    /* Explicit release path, as in the normalization case above. */
    for (size_t index = 0; index < STRAYS; index++) {
        if (strays[index] >= 0 && fd_open(strays[index])) {
            int close_result = close(strays[index]);
            assert(close_result == 0);
        }
        strays[index] = -1;
    }
    assert(fd_open(0) && fd_open(1) && fd_open(2));
    {
        int kept_close = close(kept);
        int written = 0;
        assert(kept_close == 0);
        kept = -1;
        keep[0] = -1;
        assert(kept == -1);
        written = printf("fdguard: /proc fallback closed %d strays across batch refills, "
                         "kept its keep set ok\n", STRAYS);
        assert(written >= 0);
    }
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

    {
        int limit_result = getrlimit(RLIMIT_NOFILE, &original);
        assert(limit_result == 0);
        if (limit_result != 0) return;
    }
    if (original.rlim_cur != RLIM_INFINITY
        && (unsigned long long) original.rlim_cur <= KEEP_FD) {
        int written = printf("fdguard: SKIP soft-limit fallback (RLIMIT_NOFILE=%llu below "
                             "fd %d)\n",
                             (unsigned long long) original.rlim_cur, KEEP_FD);
        assert(written >= 0);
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
    {
        int lower_result = setrlimit(RLIMIT_NOFILE, &lowered);
        assert(lower_result == 0);
        if (lower_result != 0) {
            /* Release both descriptors before giving up: no leak on
             * the fixture-failure path. */
            if (fd_open(stray) && close(stray) != 0) { /* failing */ }
            stray = -1;
            if (fd_open(kept) && close(kept) != 0) { /* failing */ }
            kept = -1;
            keep[0] = -1;
            assert(stray == -1 && kept == -1 && keep[0] == -1);
            return;
        }
    }
    assert(fd_open(STRAY_FD) && fd_open(KEEP_FD));

    magnus_fdguard_close_by_limit(keep, 1);

    {
        int restore_result = setrlimit(RLIMIT_NOFILE, &original);
        assert(restore_result == 0);
    }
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
    assert(stray == -1 && kept == -1 && keep[0] == -1);
    {
        int written = printf("fdguard: bounded close() fallback reached fd %d above a soft "
                             "limit of %llu ok\n", STRAY_FD,
                             (unsigned long long) lowered.rlim_cur);
        assert(written >= 0);
    }
}

int
main(void)
{
    test_keep_set_normalization();
    test_keep_set_overflow_keeps_the_last();
    test_proc_fallback_refills_its_batch();
    test_limit_fallback_reaches_above_the_soft_limit();
    report_ok("test-fdguard: all sections ok\n");
    return 0;
}
