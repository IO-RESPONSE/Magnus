/* Unit coverage for the common cell transport (magnus_cell.c):
 * path bounds, the 1-second reconnect throttle, one packet each
 * way over a real SOCK_SEQPACKET socket, epoll registration, and
 * the listen/accept table-full rule. Per-cell pending policy lives
 * in magnus.c and is covered end-to-end by test-control-plane.sh. */
#include "magnus_cell.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

int
main(void)
{
    char path[128];
    char long_path[MAGNUS_CELL_PATH_MAX + 32];
    magnus_cell_client_t client = MAGNUS_CELL_CLIENT_INIT;
    int listener;
    int clients[1] = { -1 };
    int epoll_fd;
    char buffer[64];
    ssize_t received;

    snprintf(path, sizeof(path), "/tmp/magnus-test-cell-%d.sock",
             (int) getpid());
    unlink(path);

    /* Disabled until a path is set; an over-long path is refused
     * and leaves the previous value untouched. */
    assert(!magnus_cell_client_enabled(&client));
    memset(long_path, 'a', sizeof(long_path) - 1);
    long_path[sizeof(long_path) - 1] = '\0';
    assert(!magnus_cell_client_set_path(&client, long_path));
    assert(!magnus_cell_client_enabled(&client));
    assert(magnus_cell_client_set_path(&client, path));
    assert(magnus_cell_client_enabled(&client));

    /* No listener yet: connect fails, and an immediate retry is
     * throttled even after the listener appears (same second). */
    assert(!magnus_cell_client_connect(&client, -1));
    listener = magnus_cell_listen(path);
    assert(listener >= 0);
    assert(!magnus_cell_client_connect(&client, -1));
    client.last_connect_ms = 0; /* simulate the throttle second passing */

    /* Connect with epoll registration, send one packet, accept it
     * on the cell side, reply, and read the reply back. */
    epoll_fd = epoll_create1(0);
    assert(epoll_fd >= 0);
    assert(magnus_cell_client_connect(&client, epoll_fd));
    assert(client.fd >= 0);
    assert(magnus_cell_client_connect(&client, epoll_fd)); /* idempotent */
    assert(magnus_cell_client_send(&client, "7 token example", 15));
    assert(magnus_cell_accept(listener, clients, 1, true) >= 0);
    received = recv(clients[0], buffer, sizeof(buffer) - 1, 0);
    assert(received == 15);
    buffer[received] = '\0';
    assert(strcmp(buffer, "7 token example") == 0);
    assert(send(clients[0], "7 token 1 127.0.0.1", 19, MSG_NOSIGNAL) == 19);
    {
        struct epoll_event event;
        assert(epoll_wait(epoll_fd, &event, 1, 1000) == 1);
        assert(event.data.fd == client.fd);
    }
    received = recv(client.fd, buffer, sizeof(buffer) - 1, 0);
    assert(received == 19);
    buffer[received] = '\0';
    assert(strcmp(buffer, "7 token 1 127.0.0.1") == 0);

    /* Table full: a second connection is accepted-then-closed,
     * never placed, so the cell's fixed table cannot overflow. */
    {
        magnus_cell_client_t second = MAGNUS_CELL_CLIENT_INIT;
        assert(magnus_cell_client_set_path(&second, path));
        assert(magnus_cell_client_connect(&second, -1));
        assert(magnus_cell_accept(listener, clients, 1, true) == -1);
        magnus_cell_client_close(&second, -1);
        assert(second.fd == -1);
    }

    /* Send on a closed client counts a failure and stays closed;
     * close itself is idempotent and keeps path/seq/failures. */
    client.seq = 7;
    magnus_cell_client_close(&client, epoll_fd);
    assert(client.fd == -1);
    magnus_cell_client_close(&client, epoll_fd);
    assert(!magnus_cell_client_send(&client, "x", 1));
    assert(client.failures == 1);
    assert(client.seq == 7);
    assert(magnus_cell_client_enabled(&client));

    /* Over-long listen path reports ENAMETOOLONG, not a crash. */
    assert(magnus_cell_listen(long_path) == -1);
    assert(errno == ENAMETOOLONG);

    close(clients[0]);
    close(listener);
    close(epoll_fd);
    unlink(path);
    return 0;
}
