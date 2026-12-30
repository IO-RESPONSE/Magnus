#include "magnus_epoll.h"
#include "magnus_diag.h"

#include <errno.h>
#include <stdio.h>
#include <unistd.h>

static bool exhausted;

bool magnus_ep_exhausted(void)
{
    return exhausted;
}

#define FD_BITS 18
#define GEN_MAX (UINT64_MAX >> FD_BITS)
#define ACTIVE (UINT64_C(1) << 63)
_Static_assert(MAGNUS_MAX_FDS <= (1u << FD_BITS), "fd tag too small");
static uint64_t state[MAGNUS_MAX_FDS];

int magnus_ep_live_fd(uint64_t tag)
{
    unsigned f = (unsigned)(tag & ((UINT64_C(1) << FD_BITS) - 1));
    uint64_t g = tag >> FD_BITS;
    if (f >= MAGNUS_MAX_FDS || !g || state[f] != (ACTIVE | g)) return -1;
    return (int)f;
}

int magnus_ep_ctl(int ep, int op, int fd, const struct epoll_event *ev)
{
    /* Explicit signed bounds, checked before any state[fd] access:
     * a negative fd must never index below state[]. */
    if (fd < 0 || fd >= MAGNUS_MAX_FDS) { errno = ERANGE; return -1; }
    uint64_t s = state[fd], g = s & GEN_MAX;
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
        ++g;
    } else if (op == EPOLL_CTL_MOD) {
        if (!(s & ACTIVE)) { errno = ENOENT; return -1; }
    } else { errno = EINVAL; return -1; }
    struct epoll_event out = { .events = ev->events,
        .data.u64 = (g << FD_BITS) | (unsigned)fd };
    int rc = epoll_ctl(ep, op, fd, &out);
    if (!rc && op == EPOLL_CTL_ADD) state[fd] = ACTIVE | g;
    return rc;
}

int magnus_ep_detach(int ep, int fd)
{
    int rc = magnus_ep_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
    if (fd >= 0 && fd < MAGNUS_MAX_FDS) state[fd] &= GEN_MAX;
    return rc;
}

void magnus_ep_close_detached(int *owner_fd)
{
    int fd = -1;
    if (owner_fd == NULL) return;
    fd = *owner_fd;
    *owner_fd = -1;
    if (fd >= 0 && fd < MAGNUS_MAX_FDS) state[fd] &= GEN_MAX;
    if (fd >= 0) close(fd);
}

#ifdef MAGNUS_EP_TEST
uint64_t magnus_ep_test_activate(int fd)
{
    if (fd < 0 || fd >= MAGNUS_MAX_FDS) return 0;
    state[fd] = ACTIVE | GEN_MAX;
    return (GEN_MAX << FD_BITS) | (unsigned)fd;
}

void magnus_ep_test_last_generation(int fd)
{
    if (fd < 0 || fd >= MAGNUS_MAX_FDS) return;
    state[fd] = GEN_MAX - 1;
}
#endif
