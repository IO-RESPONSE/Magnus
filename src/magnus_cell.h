/* magnus_cell -- common honeycomb cell transport (phase 3).
 *
 * The log, DNS and health cells all speak the same wire shape: one
 * text packet per message over a Unix SOCK_SEQPACKET socket, a
 * non-blocking client in magnus that reconnects on a 1-second
 * throttle when its cell dies, a sequence number that lets the
 * client discard late replies, and a failure counter exported as a
 * metric. This module owns exactly that shared transport -- and
 * nothing else. What a packet means, what pending state a dead cell
 * clears, and whether a failure freezes state or drops bytes stay
 * with each cell's own code in magnus.c / magnusd.c: those policies
 * differ per cell on purpose (log drops and counts, DNS keeps the
 * last address, health freezes endpoint state).
 *
 * Both binaries link this: magnus uses the client half, magnusd's
 * cell mains use the listen/accept half. No allocation anywhere;
 * the client struct is fixed-size so a cell client can live in a
 * static exactly like the hand-rolled state it replaced. */
#ifndef MAGNUS_CELL_H
#define MAGNUS_CELL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Same bound as MAGNUS_CONFIG_PATH_MAX: cell socket paths derive
 * from the control socket path, so they must fit wherever that
 * fits. Kept independent of magnus_config.h so this header stays
 * includable without the config schema. */
#define MAGNUS_CELL_PATH_MAX 256

typedef struct {
    char path[MAGNUS_CELL_PATH_MAX]; /* empty = cell disabled */
    int fd;                          /* -1 = not connected */
    int64_t last_connect_ms;         /* monotonic, 1s reconnect throttle */
    uint64_t seq;                    /* last issued sequence number */
    uint64_t failures;               /* connect/send/recv failures */
} magnus_cell_client_t;

#define MAGNUS_CELL_CLIENT_INIT { "", -1, 0, 0, 0 }

/* Records the cell socket path. Returns false (and leaves the
 * previous path untouched) when `path` does not fit. */
bool magnus_cell_client_set_path(magnus_cell_client_t *client,
                                 const char *path);

bool magnus_cell_client_enabled(const magnus_cell_client_t *client);

/* Connects if not already connected, at most one attempt per
 * second. When `epoll_fd` >= 0 the connected socket is registered
 * for EPOLLIN with data.fd == the socket fd (the dispatch the
 * magnus event loop already keys on); pass -1 for a send-only cell
 * (log) that never reads replies. Returns true when connected. */
bool magnus_cell_client_connect(magnus_cell_client_t *client,
                                int epoll_fd);

/* Deregisters (when epoll_fd >= 0) and closes the connection.
 * Deliberately does not touch seq/failures/path, and does not
 * clear any caller pending state -- that policy is per-cell. */
void magnus_cell_client_close(magnus_cell_client_t *client,
                              int epoll_fd);

/* Sends one packet. On failure increments client->failures and
 * returns false WITHOUT closing: the caller runs its own close
 * wrapper so its pending-state policy executes exactly once. */
bool magnus_cell_client_send(magnus_cell_client_t *client,
                             const void *packet, size_t length);

/* Cell side: binds and listens on `path` (unlinking any stale
 * socket file first, as a respawned cell must). Returns the
 * listener fd, or -1 with errno set (ENAMETOOLONG when the path
 * cannot fit a sockaddr_un). */
int magnus_cell_listen(const char *path);

/* Cell side: accepts one pending connection and places it in the
 * first free slot of clients[0..max_clients), optionally setting
 * O_NONBLOCK (request/reply cells) or leaving it blocking (the log
 * cell, whose recv may block on a stalled sink by design). When
 * the table is full the accepted socket is closed. Returns the
 * placed fd, or -1 when nothing was placed. */
int magnus_cell_accept(int listener, int *clients, size_t max_clients,
                       bool nonblocking);

#endif
