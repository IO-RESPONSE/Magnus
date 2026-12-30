/* magnus_cell -- common honeycomb cell transport (phase 3).
 *
 * The log, DNS and health cells all speak the same wire shape: one
 * text packet per message over a Unix SOCK_SEQPACKET socket, a
 * non-blocking client in magnus that reconnects on a 1-second
 * throttle when its cell dies, a sequence number that lets the
 * client discard late replies, and a failure counter exported as a
 * metric. This module owns exactly that shared transport -- and
 * nothing else. Turning a received packet into fields is
 * magnus_cell_proto.h's job (pure functions of buffer+length, fuzzed
 * by tests/fuzz-cell-proto.c); what a packet *means*, what pending
 * state a dead cell clears, and whether a failure freezes state or
 * drops bytes stay with each cell's own code in magnus.c /
 * magnusd.c: those policies differ per cell on purpose (log drops
 * and counts, DNS keeps the last address, health freezes endpoint
 * state).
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
#include <sys/types.h>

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

#define MAGNUS_CELL_CLIENT_INIT { "", -1, MAGNUS_CELL_STEADY_NEVER, 0, 0 }

/* --- the one clock every cell-IPC timeout in this tree reads --------
 *
 * cycle0631: every timeout, deadline and retry interval on a cell-IPC
 * path must be measured on CLOCK_MONOTONIC, never on the wall clock.
 * A wall-clock interval is not an interval at all: settimeofday(),
 * an NTP step, a VM snapshot restore or a manual `date -s` moves it
 * arbitrarily in either direction, and the two failure modes are both
 * silent.
 *
 *   - A forward step expires every in-flight deadline at once. The
 *     DNS cell's 10 s request timeout and the health cell's
 *     timeout+2 s reply window both fire immediately, counting a
 *     cell failure and abandoning a request that was issued
 *     microseconds ago -- a step of a few seconds is enough, and a
 *     routine ntpd correction after a long clock drift is exactly
 *     that shape.
 *   - A backward step extends them without bound. A -1 h step leaves
 *     a wedged DNS cell's request "pending" for an hour: because
 *     magnus_dns_tick() refuses to re-issue while pending is set,
 *     that endpoint's address stops being refreshed entirely, and the
 *     health cell equivalent freezes active-health state for the
 *     same hour while the stall is invisible in the failure counter.
 *
 * Both are reachable without any privilege on the gateway itself --
 * the clock belongs to the host, not to magnus -- so they are a
 * correctness and availability property of the gateway, not an
 * operator error. These two helpers are the only clock a cell
 * deadline may read; `make test` greps src/magnus_cell.c for
 * time(NULL) to keep it that way.
 *
 * Human-readable wall-clock output (access-log timestamps, the
 * magnusd audit log's ts= field, magnusd_applied_at) deliberately
 * stays on the wall clock: those are dates, not durations. */
int64_t magnus_cell_now_ms(void);
int64_t magnus_cell_now_seconds(void);

/* True when `seconds` have elapsed since the monotonic reading
 * `since`. Signed throughout on purpose: callers legitimately store a
 * `since` that is negative (a "retry in 1 s" marker computed as
 * now - interval + 1 on a host whose uptime is still below the
 * interval), and the pre-cycle0631 code cast the difference to
 * `unsigned` -- which turned any such value, and any backwards clock
 * reading, into a huge positive elapsed time and so into an instant
 * timeout. MAGNUS_CELL_STEADY_NEVER is "no reading yet / due now" and
 * is answered true without arithmetic, since INT64_MIN cannot be
 * subtracted from safely. */
#define MAGNUS_CELL_STEADY_NEVER INT64_MIN
bool magnus_cell_steady_elapsed(int64_t now, int64_t since, int64_t seconds);

/* Records the cell socket path. Returns false (and leaves the
 * previous path untouched) when `path` does not fit. */
bool magnus_cell_client_set_path(magnus_cell_client_t *client,
                                 const char *path);

bool magnus_cell_client_enabled(const magnus_cell_client_t *client);

/* True when `fd` is a connected AF_UNIX socket whose kernel-reported
 * SO_PEERCRED belongs to a live peer process (pid > 0) with effective
 * UID `expected_uid`. Shared by both halves of the cell transport
 * (magnus_cell_accept() on the cell side and
 * magnus_cell_client_connect() on the worker side) for mutual same-UID
 * authentication (cycle2031 F-14). */
bool magnus_cell_peer_matches_uid(int fd, uid_t expected_uid);

/* Connects if not already connected, at most one attempt per
 * second, verifying the listening cell's SO_PEERCRED UID matches
 * geteuid() (mutual authentication). When `epoll_fd` >= 0 the connected
 * socket is registered for EPOLLIN with a tag decoded by
 * magnus_ep_live_fd(); pass -1 for a
 * send-only cell (log) that never reads replies. Returns true when
 * connected.
 *
 * When the client is already connected the peer UID is re-verified; a
 * re-verification failure returns false AND closes the connection, so
 * the next call (once the throttle second passes) reconnects. The
 * alternative -- reporting false while keeping the unverifiable fd --
 * made every later call take the same branch forever, i.e. a permanent
 * wedge (cycle0431 M-2). Unlike magnus_cell_client_send() below, a
 * connect that reports failure hands out no connection, so closing
 * here cannot skip a caller's pending policy; callers that keep
 * pending state still clear it on their own `false` branch. */
bool magnus_cell_client_connect(magnus_cell_client_t *client,
                                int epoll_fd);

/* Same as magnus_cell_client_connect(), verifying the peer's
 * SO_PEERCRED UID against `expected_uid` instead of geteuid(). Exposed
 * so unit tests running under a single unprivileged UID can exercise
 * the server-UID mismatch rejection path directly against a real Unix
 * listener. */
bool magnus_cell_client_connect_uid(magnus_cell_client_t *client,
                                    int epoll_fd, uid_t expected_uid);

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

/* True when the filesystem socket at `path` is owned by this
 * effective UID and its permission bits are exactly 0700.  Callers
 * bind under umask(0077) -- so the inode is created 0700 -- and then
 * verify before listen(), failing closed instead of mutating the
 * pathname afterwards: a post-bind permission change by name would
 * race whoever can write the parent directory, and could just as
 * easily land on a replacement file.  Verification only reads, and
 * a replaced or mis-moded socket is refused before it can accept. */
bool magnus_unix_socket_is_private(const char *path);

/* Cell side: binds and listens (non-blocking, CLOEXEC) on `path`
 * (unlinking any stale socket file first, as a respawned cell must).
 * Returns the listener fd, or -1 with errno set (ENAMETOOLONG when
 * the path cannot fit a sockaddr_un). */
int magnus_cell_listen(const char *path);

/* magnus_cell_accept() outcomes (cycle0831 L-7). A non-negative
 * return is the fd actually placed in clients[]; the three ways
 * nothing was placed used to all be a bare -1, which made them
 * indistinguishable to the caller and so forced every caller to treat
 * a single rejected or surplus peer as "the listener is drained" --
 * ending that accept round early and leaving legitimate connections
 * sitting in the backlog until the next poll(). They are now distinct
 * negative codes so a caller can keep draining past one bad peer and
 * can report *why* a peer was turned away. MAGNUS_CELL_ACCEPT_NONE
 * stays -1 deliberately: it is the only outcome that leaves errno
 * meaningful (EAGAIN/EWOULDBLOCK on an empty backlog, or whatever
 * accept4() failed with), matching the errno-style contract every
 * other function in this header already has. */
typedef enum {
    /* accept4() produced no socket at all: an empty backlog
     * (EAGAIN/EWOULDBLOCK -- the normal end of an accept round) or a
     * genuine accept4() failure. errno describes which. */
    MAGNUS_CELL_ACCEPT_NONE = -1,
    /* A socket was accepted and immediately closed: its SO_PEERCRED
     * did not report a live process of this effective UID. Nothing
     * about the client table changed, so the next accept can proceed. */
    MAGNUS_CELL_ACCEPT_REJECTED = -2,
    /* A socket was accepted, authenticated, and then closed because
     * clients[0..max_clients) had no free slot. Also leaves the table
     * untouched; draining further pending peers is still correct (and
     * is what stops a full table from re-triggering a level-triggered
     * poll() in a tight loop). */
    MAGNUS_CELL_ACCEPT_FULL = -3
} magnus_cell_accept_t;

/* Cell side: accepts one pending connection and places it in the
 * first free slot of clients[0..max_clients), optionally setting
 * O_NONBLOCK (request/reply cells) or leaving it blocking (the log
 * cell, whose recv may block on a stalled sink by design). When
 * the table is full the accepted socket is closed. Returns the
 * placed fd (>= 0), or one of the magnus_cell_accept_t codes above. */
int magnus_cell_accept(int listener, int *clients, size_t max_clients,
                       bool nonblocking);

/* Same as magnus_cell_accept(), authenticating the peer against
 * `expected_uid` instead of geteuid(). Exposed for the same reason
 * magnus_cell_client_connect_uid() is: unit tests run under a single
 * unprivileged UID and would otherwise have no way to reach the
 * MAGNUS_CELL_ACCEPT_REJECTED path against a real Unix listener. */
int magnus_cell_accept_uid(int listener, int *clients, size_t max_clients,
                           bool nonblocking, uid_t expected_uid);

/* Upper bound on accept4() calls one magnus_cell_accept_round() makes.
 * The round must drain past rejected/surplus peers (that is the whole
 * point) without ever becoming unbounded work: a peer that reconnects
 * as fast as it is rejected would otherwise keep a cell inside this
 * function indefinitely, starving its heartbeat and its already-
 * connected clients. 32 is comfortably above every cell's client-table
 * size, so a legitimate burst is always drained in one round. */
#define MAGNUS_CELL_ACCEPT_ROUND_MAX 32

/* Cell side: drains one accept round off `listener`, placing every
 * acceptable peer into clients[] and continuing past the ones that are
 * rejected (bad credentials) or surplus (table full) instead of
 * stopping at the first of them (cycle0831 L-7). Returns the number of
 * connections actually placed. `cell_name` prefixes the throttled
 * stderr diagnostic this emits whenever peers were turned away -- at
 * most one line per monotonic second (cycle0631: a wall-clock step
 * could previously silence or double it), carrying both this round's
 * counts and the process-cumulative totals, so a rejection burst is
 * visible without a hostile peer being able to turn the log into its
 * own amplifier. */
int magnus_cell_accept_round(const char *cell_name, int listener,
                             int *clients, size_t max_clients,
                             bool nonblocking);

/* magnus_cell_accept_round() against `expected_uid`; same test-seam
 * rationale as magnus_cell_accept_uid(). */
int magnus_cell_accept_round_uid(const char *cell_name, int listener,
                                 int *clients, size_t max_clients,
                                 bool nonblocking, uid_t expected_uid);

#endif
