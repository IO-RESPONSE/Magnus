#include "magnus_epoll.h"

#include <assert.h>
#include <stdio.h>
#include <netinet/in.h>
#include <sys/eventfd.h>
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

static int ep, a, b, n;
static bool first_pass, cell;

static bool singleton(int fd, void *unused)
{
    (void) unused;
    return first_pass && (fd == a || fd == b || (cell && fd == n));
}

static struct epoll_event
register_ready(int fd)
{
    struct epoll_event event = { .events = EPOLLIN | EPOLLET };
    assert(magnus_ep_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0);
    assert(epoll_wait(ep, &event, 1, 1000) == 1);
    assert(magnus_ep_live_fd(event.data.u64) == fd);
    return event;
}

/* a retires n, b restores it. Control the batch order independently of
 * kernel scheduling. In pass zero b accepts a queued TCP connection. */
static void run(unsigned cursor, bool reuse, bool early, uint32_t mask)
{
    int listener = -1, peer = -1;
    if (first_pass) {
        struct sockaddr_in addr = { .sin_family = AF_INET,
                                    .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        socklen_t len = sizeof(addr);
        listener = socket(AF_INET, SOCK_STREAM, 0);
        peer = socket(AF_INET, SOCK_STREAM, 0);
        assert(bind(listener, (void *)&addr, len) == 0);
        assert(getsockname(listener, (void *)&addr, &len) == 0);
        assert(listen(listener, 1) == 0);
        assert(connect(peer, (void *)&addr, len) == 0);
        assert(write(peer, "x", 1) == 1);
    }
    a = eventfd(1, 0);
    b = eventfd(1, 0);
    n = eventfd(1, 0);
    struct epoll_event events[3];
    unsigned start = early ? 1 : cursor;
    events[start] = register_ready(a);
    events[(start + 1) % 3] = register_ready(b);
    events[(start + 2) % 3] = register_ready(n);
    events[(start + 2) % 3].events = mask;
    magnus_ep_batch_t batch = { .cursor = cursor };
    uint32_t flags;
    cell = false;
    assert(magnus_ep_next(&batch, events, 3, singleton, NULL, &flags) == a);
    assert(batch.connections != first_pass);
    assert(magnus_ep_detach(ep, n) == 0);
    if (reuse && close(n) != 0) {
        check_cleanup(-1, "close(n)");
        goto cleanup;
    }
    assert(magnus_ep_next(&batch, events, 3, singleton, NULL, &flags) == b);
    if (first_pass)
        assert(accept4(listener, NULL, NULL, SOCK_NONBLOCK) == n);
    else if (reuse)
        assert(eventfd(1, 0) == n);
    struct epoll_event next = register_ready(n);
    cell = first_pass && !early;
    assert(magnus_ep_next(&batch, events, 3, singleton, NULL, &flags) == -1);
    batch = (magnus_ep_batch_t){0};
    assert(magnus_ep_next(&batch, &next, 1, singleton, NULL, &flags) == n);
    cell = false;
    assert(magnus_ep_next(&batch, &next, 1, singleton, NULL, &flags) == -1);
    assert(magnus_ep_detach(ep, n) == 0);
    assert(magnus_ep_detach(ep, a) == 0);
    assert(magnus_ep_detach(ep, b) == 0);
    batch = (magnus_ep_batch_t){0};
    assert(magnus_ep_next(&batch, events, 3, singleton, NULL, &flags) == -1);
    check_cleanup(close(n), "close(n)");
cleanup:
    check_cleanup(close(a), "close(a)");
    check_cleanup(close(b), "close(b)");
    if (first_pass) {
        check_cleanup(close(listener), "close(listener)");
        check_cleanup(close(peer), "close(peer)");
    }
}

int main(void)
{
    const uint32_t masks[] = { EPOLLERR, EPOLLHUP, EPOLLRDHUP, EPOLLIN, EPOLLOUT };
    ep = epoll_create1(0);
    assert(ep >= 0);
    for (unsigned i = 0; i < 5; i++) {
        first_pass = true;
        run(0, true, true, masks[i]);
        run(0, true, false, masks[i]);
        first_pass = false;
        for (unsigned cursor = 0; cursor < 3; cursor++) {
            run(cursor, true, false, masks[i]);
            run(cursor, false, false, masks[i]);
        }
    }
    check_cleanup(close(ep), "close(ep)");
    return cleanup_failed;
}
