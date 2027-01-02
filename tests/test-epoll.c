#include "magnus_epoll.h"

#include <assert.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

static int cleanup_failed = 0;

static void
check_cleanup(int result, const char *operation)
{
    if (result != 0) {
        perror(operation);
        cleanup_failed = 1;
    }
}

static uint64_t
receive_tag(int ep, int fd)
{
    struct epoll_event event;
    assert(epoll_wait(ep, &event, 1, 1000) == 1);
    assert(magnus_ep_live_fd(event.data.u64) == fd);
    return event.data.u64;
}

static bool
clamp_singleton(int fd, void *ctx)
{
    return fd == *(const int *)ctx;
}

int main(void)
{
    int a[2], b[2], ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN };
    assert(ep >= 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, b) == 0);
    int fd = a[0];
    assert(magnus_ep_live_fd(fd) == -1);
    assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, -1, &ev) == -1 && errno == ERANGE);
    assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, MAGNUS_MAX_FDS, &ev) == -1 && errno == ERANGE);
    assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    assert(write(a[1], "a", 1) == 1);
    uint64_t old = receive_tag(ep, fd);
    ev.events |= EPOLLRDHUP;
    assert(magnus_ep_ctl(ep, EPOLL_CTL_MOD, fd, &ev) == 0);
    assert(receive_tag(ep, fd) == old);
    assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == -1 && errno == EEXIST);
    assert(magnus_ep_ctl(-1, EPOLL_CTL_MOD, fd, &ev) == -1 && errno == EBADF);
    assert(magnus_ep_ctl(-1, EPOLL_CTL_DEL, fd, NULL) == -1 && errno == EBADF);
    assert(receive_tag(ep, fd) == old);
    assert(magnus_ep_ctl(ep, EPOLL_CTL_DEL, fd, NULL) == 0);
    assert(magnus_ep_live_fd(old) == -1);
    assert(magnus_ep_ctl(ep, EPOLL_CTL_MOD, fd, &ev) == -1 && errno == ENOENT);
    assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    uint64_t fresh = receive_tag(ep, fd);
    assert(fresh != old && magnus_ep_live_fd(old) == -1);
    assert(magnus_ep_detach(-1, fd) == -1);
    assert(magnus_ep_live_fd(fresh) == -1);
    if (close(fd) != 0) return 1;
    assert(dup3(b[0], fd, O_CLOEXEC) == fd);
    assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    assert(write(b[1], "b", 1) == 1);
    assert(receive_tag(ep, fd) != fresh && magnus_ep_live_fd(fresh) == -1);
    char c;
    assert(read(fd, &c, 1) == 1 && c == 'b');
    assert(magnus_ep_detach(ep, fd) == 0);
    magnus_ep_test_last_generation(fd);
    assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    assert(write(b[1], "c", 1) == 1);
    old = receive_tag(ep, fd);
    assert(magnus_ep_detach(ep, fd) == 0);
    assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == -1 && errno == EOVERFLOW);
    assert(magnus_ep_exhausted() && magnus_ep_live_fd(old) == -1);
    /* M-7: magnus_ep_close_detached() must retire ACTIVE even when called
     * without magnus_ep_detach(), preserve generation across fd reuse, and
     * remain idempotent after an explicit detach or on -1. */
    {
        int c[2], d[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, c) == 0);
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, d) == 0);
        int cfd = c[0], reused = c[0];
        assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, cfd, &ev) == 0);
        assert(write(c[1], "x", 1) == 1);
        uint64_t stale = receive_tag(ep, cfd);
        magnus_ep_close_detached(&cfd);
        assert(cfd == -1 && magnus_ep_live_fd(stale) == -1);
        magnus_ep_close_detached(&cfd);
        assert(cfd == -1);
        assert(dup3(d[0], reused, O_CLOEXEC) == reused);
        assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, reused, &ev) == 0);
        assert(write(d[1], "y", 1) == 1);
        uint64_t fresh2 = receive_tag(ep, reused);
        assert(fresh2 != stale && magnus_ep_live_fd(stale) == -1);
        assert(magnus_ep_detach(ep, reused) == 0);
        assert(magnus_ep_live_fd(fresh2) == -1);
        int detached = reused;
        magnus_ep_close_detached(&detached);
        assert(detached == -1 && magnus_ep_live_fd(fresh2) == -1);
        assert(dup3(d[0], reused, O_CLOEXEC) == reused);
        assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, reused, &ev) == 0);
        uint64_t fresh3 = receive_tag(ep, reused);
        assert(fresh3 != fresh2 && fresh3 != stale);
        assert(magnus_ep_live_fd(fresh2) == -1 && magnus_ep_live_fd(stale) == -1);
        assert(magnus_ep_detach(ep, reused) == 0);
        magnus_ep_close_detached(&reused);
        check_cleanup(close(c[1]), "close(c[1])");
        check_cleanup(close(d[0]), "close(d[0])");
        check_cleanup(close(d[1]), "close(d[1])");
    }
    check_cleanup(close(fd), "close(fd)");
    check_cleanup(close(a[1]), "close(a[1])");
    check_cleanup(close(b[0]), "close(b[0])");
    check_cleanup(close(b[1]), "close(b[1])");
    check_cleanup(close(ep), "close(ep)");
    assert(magnus_ep_live_fd(magnus_ep_test_activate(0)) == 0);
    int last = MAGNUS_MAX_FDS - 1;
    assert(magnus_ep_live_fd(magnus_ep_test_activate(last)) == last);
    /* M-6: magnus_ep_next() must clamp ready to MAGNUS_MAX_EVENTS so a
     * larger caller array cannot overflow batch.slots[] or dispatch
     * entries at or past MAGNUS_MAX_EVENTS. */
    {
        struct epoll_event events[MAGNUS_MAX_EVENTS + 4];
        bool seen[MAGNUS_MAX_EVENTS] = {0};
        const int base = 4096;
        int tail_singleton = base + MAGNUS_MAX_EVENTS;
        for (int i = 0; i < MAGNUS_MAX_EVENTS + 4; i++) {
            events[i].events = EPOLLIN;
            events[i].data.u64 = magnus_ep_test_activate(base + i);
        }
        magnus_ep_batch_t batch = { .cursor = 7 };
        uint32_t flags = 0;
        int yielded = 0, got;
        while ((got = magnus_ep_next(&batch, events, MAGNUS_MAX_EVENTS + 4,
                                     clamp_singleton, &tail_singleton,
                                     &flags)) >= 0) {
            assert(got >= base && got < base + MAGNUS_MAX_EVENTS);
            assert(!seen[got - base]);
            seen[got - base] = true;
            assert(flags == EPOLLIN);
            yielded++;
        }
        assert(yielded == MAGNUS_MAX_EVENTS);
        assert(batch.count == MAGNUS_MAX_EVENTS);
        magnus_ep_batch_t neg_batch = {0};
        assert(magnus_ep_next(&neg_batch, events, -1, clamp_singleton,
                              &tail_singleton, &flags) == -1);
    }
    return cleanup_failed;
}
