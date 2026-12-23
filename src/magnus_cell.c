/* See magnus_cell.h for what this module owns and, just as
 * importantly, what it deliberately does not. */
#include "magnus_cell.h"

#include <errno.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int64_t
magnus_cell_now_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

bool
magnus_cell_client_set_path(magnus_cell_client_t *client,
                            const char *path)
{
    if (strlen(path) >= sizeof(client->path)) return false;
    strcpy(client->path, path);
    return true;
}

bool
magnus_cell_client_enabled(const magnus_cell_client_t *client)
{
    return client->path[0] != '\0';
}

bool
magnus_cell_client_connect(magnus_cell_client_t *client, int epoll_fd)
{
    struct sockaddr_un address = {0};
    int64_t now = magnus_cell_now_ms();
    int fd;
    if (client->fd >= 0) return true;
    /* Monotonic, not wall clock: an NTP step must not stretch or
     * collapse the throttle, and the old whole-second comparison
     * made the real interval anywhere from 1ms to 1000ms. */
    if (now - client->last_connect_ms < 1000) return false;
    client->last_connect_ms = now;
    if (strlen(client->path) >= sizeof(address.sun_path)) return false;
    fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, client->path);
    if (connect(fd, (struct sockaddr *) &address, sizeof(address)) < 0) {
        close(fd);
        return false;
    }
    client->fd = fd;
    if (epoll_fd >= 0) {
        struct epoll_event event = { .events = EPOLLIN, .data.fd = fd };
        if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) < 0) {
            /* No caller pending state can exist for a connection
             * that was never handed out, so closing the transport
             * directly here cannot skip a per-cell policy. */
            magnus_cell_client_close(client, epoll_fd);
            return false;
        }
    }
    return true;
}

void
magnus_cell_client_close(magnus_cell_client_t *client, int epoll_fd)
{
    if (client->fd < 0) return;
    if (epoll_fd >= 0)
        epoll_ctl(epoll_fd, EPOLL_CTL_DEL, client->fd, NULL);
    close(client->fd);
    client->fd = -1;
}

bool
magnus_cell_client_send(magnus_cell_client_t *client,
                        const void *packet, size_t length)
{
    if (client->fd < 0
        || send(client->fd, packet, length, MSG_NOSIGNAL)
               != (ssize_t) length) {
        client->failures++;
        return false;
    }
    return true;
}

int
magnus_cell_listen(const char *path)
{
    struct sockaddr_un address = {0};
    int listener;
    if (strlen(path) >= sizeof(address.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    /* Remove only a stale socket file: unlinking whatever happens
     * to sit at a misconfigured path could delete a regular file. */
    {
        struct stat existing;
        if (lstat(path, &existing) == 0 && S_ISSOCK(existing.st_mode))
            unlink(path);
    }
    listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listener < 0) return -1;
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, path);
    /* 0700 before listen: a cell socket is a capability (the health
     * cell will connect/GET to a caller-named IPv4 endpoint, the DNS
     * cell resolves caller-named hosts, the log cell writes caller
     * bytes to the access log), so filesystem access to it must mean
     * same-uid only, never 0777 & ~umask. magnus and its cells are
     * spawned by the same magnusd under one uid. */
    if (bind(listener, (struct sockaddr *) &address, sizeof(address)) < 0
        || chmod(path, 0700) < 0
        || listen(listener, 16) < 0) {
        int saved_errno = errno;
        close(listener);
        unlink(path);
        errno = saved_errno;
        return -1;
    }
    return listener;
}

int
magnus_cell_accept(int listener, int *clients, size_t max_clients,
                   bool nonblocking)
{
    int client = accept4(listener, NULL, NULL,
                         SOCK_CLOEXEC
                             | (nonblocking ? SOCK_NONBLOCK : 0));
    if (client < 0) return -1;
    for (size_t i = 0; i < max_clients; i++) {
        if (clients[i] < 0) {
            clients[i] = client;
            return client;
        }
    }
    close(client);
    return -1;
}
