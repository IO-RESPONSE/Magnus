#ifndef MAGNUS_EPOLL_H
#define MAGNUS_EPOLL_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/epoll.h>

/* Shared with QUIC and all owner tables. Keep nofile within this bound. */
#define MAGNUS_MAX_FDS 262144
#define MAGNUS_MAX_EVENTS 1024

/* One reactor per worker. DEL pauses, detach retires even on failure. */
int magnus_ep_ctl(int ep, int op, int fd, const struct epoll_event *ev);
int magnus_ep_detach(int ep, int fd);
int magnus_ep_live_fd(uint64_t tag);
bool magnus_ep_exhausted(void);
/* After detach and owner removal, clear the object's fd and retire its
 * active bit (idempotent fail-safe) before close. */
void magnus_ep_close_detached(int *owner_fd);
#ifdef MAGNUS_EP_TEST
uint64_t magnus_ep_test_activate(int fd);
void magnus_ep_test_last_generation(int fd);
#endif

typedef struct {
    int index, count;
    unsigned cursor;
    bool connections;
    int slots[MAGNUS_MAX_EVENTS];
} magnus_ep_batch_t;

/* Preconditions: batch starts zero-initialized (cursor optional),
 * events holds at least min(ready, MAGNUS_MAX_EVENTS) entries when
 * ready > 0, and ready <= MAGNUS_MAX_EVENTS (larger values are clamped
 * to MAGNUS_MAX_EVENTS so slots[] cannot overflow). Only read slots
 * below count. Revalidate after every preceding handler, including
 * when revisiting a collected slot in the rotated pass. */
static inline int
magnus_ep_next(magnus_ep_batch_t *batch, const struct epoll_event *events,
               int ready, bool (*singleton)(int, void *), void *context,
               uint32_t *flags)
{
    if (ready > MAGNUS_MAX_EVENTS) ready = MAGNUS_MAX_EVENTS;
    for (;;) {
        if (!batch->connections && batch->index >= ready) {
            batch->connections = true;
            batch->index = 0;
        }
        if (batch->connections && batch->index >= batch->count) return -1;
        int slot = batch->connections
            ? batch->slots[(batch->cursor + (unsigned) batch->index) % batch->count]
            : batch->index;
        batch->index++;
        int fd = magnus_ep_live_fd(events[slot].data.u64);
        if (fd < 0) continue;
        if (singleton(fd, context)) {
            if (batch->connections) continue;
        } else if (!batch->connections) {
            batch->slots[batch->count++] = slot;
            continue;
        }
        *flags = events[slot].events;
        return fd;
    }
}

#endif
