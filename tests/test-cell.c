/* Unit coverage for the common cell transport (magnus_cell.c):
 * path bounds, the 1-second reconnect throttle, one packet each
 * way over a real SOCK_SEQPACKET socket, epoll registration, and
 * the listen/accept table-full rule. Per-cell pending policy lives
 * in magnus.c and is covered end-to-end by test-control-plane.sh. */
#include "magnus_cell.h"
#include "magnus_epoll.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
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
     * throttled even after the listener appears (same second).
     * Also verify magnus_cell_listen() creates the socket 0700 even
     * under a permissive caller umask and restores that umask cleanly
     * (cycle2031 F-14: no bind->chmod exposure window). */
    assert(!magnus_cell_client_connect(&client, -1));
    {
        mode_t saved_umask = umask(0022);
        listener = magnus_cell_listen(path);
        assert(listener >= 0);
        assert(umask(saved_umask) == 0022);
    }
    {
        struct stat st;
        assert(stat(path, &st) == 0);
        assert((st.st_mode & 0777) == 0700);
    }
    /* L-2: listener must be SOCK_NONBLOCK so accept4() cannot stall a
     * cell loop if a pending connection vanishes after poll(). */
    assert((fcntl(listener, F_GETFL) & O_NONBLOCK) != 0);
    {
        int empty[1] = { -1 };
        errno = 0;
        assert(magnus_cell_accept(listener, empty, 1, false)
               == MAGNUS_CELL_ACCEPT_NONE);
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        assert(empty[0] == -1);
    }
    assert(!magnus_cell_client_connect(&client, -1));
    client.last_connect_ms = 0; /* simulate the throttle second passing */

    /* Cycle 2031 F-14: mutual SO_PEERCRED verification on the cell
     * client side. A peer UID mismatch must refuse the connection,
     * close the socket, leave client.fd == -1, report EACCES, and
     * never register the fd with epoll. */
    epoll_fd = epoll_create1(0);
    assert(epoll_fd >= 0);
    {
        magnus_cell_client_t mismatched = MAGNUS_CELL_CLIENT_INIT;
        uid_t wrong_uid = geteuid() + 1;
        int unconn = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        assert(unconn >= 0);
        assert(!magnus_cell_peer_matches_uid(-1, geteuid()));
        assert(!magnus_cell_peer_matches_uid(epoll_fd, geteuid()));
        assert(!magnus_cell_peer_matches_uid(unconn, geteuid()));
        close(unconn);

        assert(magnus_cell_client_set_path(&mismatched, path));
        errno = 0;
        assert(!magnus_cell_client_connect_uid(&mismatched, epoll_fd,
                                               wrong_uid));
        assert(errno == EACCES);
        assert(mismatched.fd == -1);
        /* Drain the server-side backlog entry created by the aborted
         * connect and confirm the client already closed its end (EOF). */
        {
            int aborted[1] = { -1 };
            int accepted = magnus_cell_accept(listener, aborted, 1, false);
            if (accepted >= 0) {
                char probe[8];
                assert((fcntl(accepted, F_GETFL) & O_NONBLOCK) == 0);
                assert(recv(accepted, probe, sizeof(probe), 0) == 0);
                close(accepted);
            }
        }
    }

    /* Connect with epoll registration (same UID), send one packet,
     * accept it on the cell side, reply, and read the reply back. */
    uint64_t tag;
    assert(magnus_cell_client_connect(&client, epoll_fd));
    assert(client.fd >= 0);
    assert(magnus_cell_peer_matches_uid(client.fd, geteuid()));
    assert(!magnus_cell_peer_matches_uid(client.fd, geteuid() + 1));
    assert(magnus_cell_client_connect(&client, epoll_fd)); /* idempotent */
    assert(magnus_cell_client_send(&client, "7 token example", 15));
    assert(magnus_cell_accept(listener, clients, 1, true) >= 0);
    assert((fcntl(clients[0], F_GETFL) & O_NONBLOCK) != 0);
    received = recv(clients[0], buffer, sizeof(buffer) - 1, 0);
    assert(received == 15);
    buffer[received] = '\0';
    assert(strcmp(buffer, "7 token example") == 0);
    assert(send(clients[0], "7 token 1 127.0.0.1", 19, MSG_NOSIGNAL) == 19);
    {
        struct epoll_event event;
        assert(epoll_wait(epoll_fd, &event, 1, 1000) == 1);
        tag = event.data.u64;
        assert(magnus_ep_live_fd(tag) == client.fd);
    }
    received = recv(client.fd, buffer, sizeof(buffer) - 1, 0);
    assert(received == 19);
    buffer[received] = '\0';
    assert(strcmp(buffer, "7 token 1 127.0.0.1") == 0);

    /* Table full: a second connection is accepted-then-closed,
     * never placed, so the cell's fixed table cannot overflow. The
     * outcome is reported as MAGNUS_CELL_ACCEPT_FULL rather than a
     * bare -1 (cycle0831 L-7), which is what lets a caller tell it
     * apart from a drained backlog. */
    {
        magnus_cell_client_t second = MAGNUS_CELL_CLIENT_INIT;
        assert(magnus_cell_client_set_path(&second, path));
        assert(magnus_cell_client_connect(&second, -1));
        assert(magnus_cell_accept(listener, clients, 1, true)
               == MAGNUS_CELL_ACCEPT_FULL);
        magnus_cell_client_close(&second, -1);
        assert(second.fd == -1);
    }

    /* Cycle 0431 M-2: a peer re-verification failure on the
     * already-connected path must recycle the fd, not keep it. The old
     * code returned false while leaving client->fd >= 0, so every later
     * call re-entered that same branch: the 1-second throttle and the
     * reconnect below it were unreachable and the cell was wedged for
     * the life of the worker. This asserts both halves -- the fd is
     * reclaimed, and a subsequent correct-UID call really does
     * reconnect. */
    {
        magnus_cell_client_t wedge = MAGNUS_CELL_CLIENT_INIT;
        int served[1] = { -1 };
        assert(magnus_cell_client_set_path(&wedge, path));
        assert(magnus_cell_client_connect(&wedge, epoll_fd));
        assert(wedge.fd >= 0);
        assert(magnus_cell_accept(listener, served, 1, true) >= 0);

        errno = 0;
        assert(!magnus_cell_client_connect_uid(&wedge, epoll_fd,
                                               geteuid() + 1));
        assert(errno == EACCES);
        assert(wedge.fd == -1); /* reclaimed, not wedged */

        /* Still inside the throttle second: false again, but now from
         * the throttle (which the wedge made unreachable), and the fd
         * stays reclaimed rather than becoming a dead handle. */
        assert(!magnus_cell_client_connect(&wedge, epoll_fd));
        assert(wedge.fd == -1);

        /* Throttle second passed: the very next call reconnects, which
         * is precisely what the wedge made impossible. */
        wedge.last_connect_ms = 0;
        assert(magnus_cell_client_connect(&wedge, epoll_fd));
        assert(wedge.fd >= 0);
        assert(magnus_cell_peer_matches_uid(wedge.fd, geteuid()));
        magnus_cell_client_close(&wedge, epoll_fd);
        assert(wedge.fd == -1);

        close(served[0]);
        /* Drain the reconnect's backlog entry so later accepts in this
         * test see only what they created. */
        {
            int drained[1] = { -1 };
            if (magnus_cell_accept(listener, drained, 1, true) >= 0)
                close(drained[0]);
        }
    }

    /* cycle0831 L-7: a rejected peer must not end the accept round.
     *
     * The regression: magnus_cell_accept() reported "nothing pending",
     * "peer refused" and "table full" all as a bare -1, so every caller
     * had to treat the first refusal as "the listener is drained" and
     * stop accepting for the rest of that round -- a single peer
     * failing SO_PEERCRED (or one surplus connection) left legitimate
     * connections sitting in the backlog, and a peer reconnecting as
     * fast as it was refused could keep a cell's real clients waiting
     * indefinitely. magnus_cell_accept_round() now drains past both.
     *
     * The *_uid() seam is how a test running under one unprivileged UID
     * can reach the refusal path at all, exactly as
     * magnus_cell_client_connect_uid() already does for the client
     * half. */
    {
        int round_clients[2] = { -1, -1 };
        magnus_cell_client_t first = MAGNUS_CELL_CLIENT_INIT;
        magnus_cell_client_t second = MAGNUS_CELL_CLIENT_INIT;
        magnus_cell_client_t third = MAGNUS_CELL_CLIENT_INIT;
        magnus_cell_client_t fourth = MAGNUS_CELL_CLIENT_INIT;
        magnus_cell_client_t fifth = MAGNUS_CELL_CLIENT_INIT;

        /* Two peers pending, judged against a UID neither can match:
         * one round refuses both (nothing placed) and leaves the
         * backlog empty instead of stopping after the first. */
        assert(magnus_cell_client_set_path(&first, path));
        assert(magnus_cell_client_set_path(&second, path));
        assert(magnus_cell_client_connect(&first, -1));
        assert(magnus_cell_client_connect(&second, -1));
        assert(magnus_cell_accept_round_uid("test-cell", listener,
                                            round_clients, 2, true,
                                            geteuid() + 1) == 0);
        assert(round_clients[0] == -1 && round_clients[1] == -1);
        errno = 0;
        assert(magnus_cell_accept(listener, round_clients, 2, true)
               == MAGNUS_CELL_ACCEPT_NONE);
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        magnus_cell_client_close(&first, -1);
        magnus_cell_client_close(&second, -1);

        /* The next genuine connection is accepted normally: a refusal
         * leaves no residue in the table or on the listener. This is
         * the "refused peer, then the next good connection still gets
         * in" case the review asked to pin down. */
        assert(magnus_cell_client_set_path(&third, path));
        assert(magnus_cell_client_connect(&third, -1));
        assert(magnus_cell_accept_round("test-cell", listener,
                                        round_clients, 2, true) == 1);
        assert(round_clients[0] >= 0 && round_clients[1] == -1);
        assert(magnus_cell_peer_matches_uid(round_clients[0], geteuid()));

        /* One free slot and two more peers: the round fills the slot,
         * then keeps going and drains the surplus one (reported as
         * MAGNUS_CELL_ACCEPT_FULL) rather than leaving it to re-trigger
         * a level-triggered poll() forever. */
        assert(magnus_cell_client_set_path(&fourth, path));
        assert(magnus_cell_client_set_path(&fifth, path));
        assert(magnus_cell_client_connect(&fourth, -1));
        assert(magnus_cell_client_connect(&fifth, -1));
        assert(magnus_cell_accept_round("test-cell", listener,
                                        round_clients, 2, true) == 1);
        assert(round_clients[0] >= 0 && round_clients[1] >= 0);
        /* Discriminating assertion: had the round stopped at the first
         * MAGNUS_CELL_ACCEPT_FULL, the surplus peer would still be
         * queued and this accept would report FULL again. An empty
         * backlog is what proves the round drained it. */
        errno = 0;
        assert(magnus_cell_accept(listener, round_clients, 2, true)
               == MAGNUS_CELL_ACCEPT_NONE);
        assert(errno == EAGAIN || errno == EWOULDBLOCK);

        magnus_cell_client_close(&third, -1);
        magnus_cell_client_close(&fourth, -1);
        magnus_cell_client_close(&fifth, -1);
        close(round_clients[0]);
        close(round_clients[1]);
        round_clients[0] = round_clients[1] = -1;
        /* Anything the closes above queued on the listener must not
         * leak into the assertions that follow. */
        {
            int drained[2] = { -1, -1 };
            (void) magnus_cell_accept_round("test-cell", listener, drained,
                                            2, true);
            for (size_t i = 0; i < 2; i++)
                if (drained[i] >= 0) close(drained[i]);
        }
    }

    /* Send on a closed client counts a failure and stays closed;
     * close itself is idempotent and keeps path/seq/failures. */
    client.seq = 7;
    magnus_cell_client_close(&client, epoll_fd);
    assert(magnus_ep_live_fd(tag) == -1);
    assert(client.fd == -1);
    magnus_cell_client_close(&client, epoll_fd);
    assert(magnus_ep_live_fd(tag) == -1);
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
