#include "magnus_epoll.h"
#include "magnus_diag.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <unistd.h>

static bool exhausted = false;

bool magnus_ep_exhausted(void)
{
    return exhausted;
}

#define FD_BITS 18
#define GEN_MAX (UINT64_MAX >> FD_BITS)
#define ACTIVE (UINT64_C(1) << 63)
_Static_assert(MAGNUS_MAX_FDS <= (1u << FD_BITS), "fd tag too small");
_Static_assert(MAGNUS_MAX_FDS > 0 && MAGNUS_MAX_FDS <= INT_MAX,
               "fd range must be a positive int range");
static uint64_t state[MAGNUS_MAX_FDS];

int magnus_ep_live_fd(uint64_t tag)
{
    /* The mask bounds f to [0, 2^FD_BITS) at the point of extraction;
     * the explicit f < MAGNUS_MAX_FDS check then dominates both the
     * state[f] access and the (int)f cast, in that order. */
    unsigned f = (unsigned)(tag & ((UINT64_C(1) << FD_BITS) - 1));
    uint64_t g = tag >> FD_BITS;
    if (f >= (unsigned) MAGNUS_MAX_FDS) return -1;
    if (g == 0 || g > GEN_MAX) return -1;
    if (state[f] != (ACTIVE | g)) return -1;
    if (f > (unsigned) INT_MAX) return -1;
    return (int)f;
}

int magnus_ep_ctl(int ep, int op, int fd, const struct epoll_event *ev)
{
    /* Explicit signed bounds, checked before any state[fd] access:
     * a negative fd must never index below state[]. */
    if (fd < 0) { errno = ERANGE; return -1; }
    if (fd >= MAGNUS_MAX_FDS) { errno = ERANGE; return -1; }
    /* 0 <= fd < MAGNUS_MAX_FDS == sizeof(state)/sizeof(state[0]) on
     * every path below: each state[fd] access and the (unsigned)fd
     * tag cast is dominated by the two signed checks above. */
    uint64_t s = state[fd];
    uint64_t g = s & GEN_MAX;
    if (op == EPOLL_CTL_DEL) {
        int rc = epoll_ctl(ep, op, fd, NULL);
        if (rc == 0 || errno == ENOENT) state[fd] = g;
        return rc;
    }
    if (!ev) { errno = EINVAL; return -1; }
    if (op == EPOLL_CTL_ADD) {
        if (g >= GEN_MAX) {
            if (!exhausted)
                magnus_diag("magnus: epoll generation exhausted on fd %d, replacing worker\n", fd);
            exhausted = true;
            errno = EOVERFLOW;
            return -1;
        }
        g = g + 1; /* g < GEN_MAX here: the >= GEN_MAX arm returned */
    } else if (op == EPOLL_CTL_MOD) {
        if (!(s & ACTIVE)) { errno = ENOENT; return -1; }
    } else { errno = EINVAL; return -1; }
    /* Re-prove both ranges at the cast/shift site itself: g <=
     * GEN_MAX == UINT64_MAX >> FD_BITS makes g << FD_BITS in range,
     * and 0 <= fd < MAGNUS_MAX_FDS makes (unsigned)fd exact. */
    if (g > GEN_MAX || fd < 0 || fd >= MAGNUS_MAX_FDS) {
        errno = ERANGE;
        return -1;
    }
    struct epoll_event out = { .events = ev->events,
        .data.u64 = (g << FD_BITS) | (uint64_t) (unsigned) fd };
    int rc = epoll_ctl(ep, op, fd, &out);
    if (!rc && op == EPOLL_CTL_ADD) state[fd] = ACTIVE | g;
    return rc;
}

int magnus_ep_detach(int ep, int fd)
{
    int rc = magnus_ep_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
    /* Signed bounds as separate dominating checks: a negative fd
     * never indexes below state[], an oversized one never above. */
    if (fd < 0) return rc;
    if (fd >= MAGNUS_MAX_FDS) return rc;
    state[fd] = state[fd] & GEN_MAX;
    return rc;
}

void magnus_ep_close_detached(int *owner_fd)
{
    int fd = -1;
    if (owner_fd == NULL) return;
    fd = *owner_fd;
    *owner_fd = -1;
    if (fd >= 0 && fd < MAGNUS_MAX_FDS)
        state[fd] = state[fd] & GEN_MAX;
    if (fd >= 0) close(fd);
}

#ifdef MAGNUS_EP_TEST
uint64_t magnus_ep_test_activate(int fd)
{
    if (fd < 0) return 0;
    if (fd >= MAGNUS_MAX_FDS) return 0;
    state[fd] = ACTIVE | GEN_MAX;
    return (GEN_MAX << FD_BITS) | (uint64_t) (unsigned) fd;
}

void magnus_ep_test_last_generation(int fd)
{
    if (fd < 0) return;
    if (fd >= MAGNUS_MAX_FDS) return;
    state[fd] = GEN_MAX - 1;
}
#endif
