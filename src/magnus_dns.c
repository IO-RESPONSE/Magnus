#include "magnus_dns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAGNUS_DNS_QUEUE_SIZE 32
#define MAGNUS_DNS_HOSTNAME_MAX 256

typedef struct {
    char hostname[MAGNUS_DNS_HOSTNAME_MAX];
    size_t token;
} magnus_dns_request_t;

static pthread_t magnus_dns_thread = {0};
static pthread_mutex_t magnus_dns_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t magnus_dns_cond = PTHREAD_COND_INITIALIZER;
static bool magnus_dns_running = false;
static bool magnus_dns_shutdown_requested = false;
static int magnus_dns_eventfd_fd = -1;

static magnus_dns_request_t magnus_dns_requests[MAGNUS_DNS_QUEUE_SIZE] = {0};
static size_t magnus_dns_request_head = 0;
static size_t magnus_dns_request_count = 0;

static magnus_dns_result_t magnus_dns_results[MAGNUS_DNS_QUEUE_SIZE] = {0};
static size_t magnus_dns_result_head = 0;
static size_t magnus_dns_result_count = 0;

static void
magnus_dns_resolve_one(const magnus_dns_request_t *request,
                       magnus_dns_result_t *out)
{
    struct addrinfo hints = {0};
    struct addrinfo *result = NULL;
    int rc = 0;

    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    out->token = request->token;
    out->ok = false;
    out->address[0] = '\0';

    /* This is the one blocking call in this entire module -- deliberately
     * kept off the main thread (see magnus_dns.h's design note) rather
     * than avoided, since avoiding it means hand-rolling DNS wire-format
     * parsing instead. */
    rc = getaddrinfo(request->hostname, NULL, &hints, &result);
    if (rc == 0 && result != NULL) {
        if (result->ai_addr != NULL) {
            const struct sockaddr_in *address
                = (const struct sockaddr_in *) (const void *) result->ai_addr;
            if (inet_ntop(AF_INET, &address->sin_addr, out->address,
                          sizeof(out->address)) != NULL) {
                out->ok = true;
            }
        }
        freeaddrinfo(result);
        result = NULL;
    }
}

/* The worker has exactly one exit: the single return below, reached
 * when shutdown was requested and the request queue has drained, or
 * when the queue mutex/condition can no longer be used (in which case
 * no queued work can be taken safely either). There is no early
 * return and no break out of the loop: `done` is the only way out, so
 * the thread always leaves through the same point magnus_dns_stop()
 * joins it at -- and magnus_dns_stop() closes the eventfd only after
 * that join, so the write below can never land on a closed or
 * recycled fd. */
static void *
magnus_dns_worker(void *unused)
{
    bool done = false;
    (void) unused;
    while (!done) {
        magnus_dns_request_t request = {0};
        magnus_dns_result_t result = {0};
        uint64_t one = 1;
        bool wait_failed = false;

        if (pthread_mutex_lock(&magnus_dns_mutex) != 0) {
            done = true;
        } else {
            while (magnus_dns_request_count == 0
                   && !magnus_dns_shutdown_requested
                   && !wait_failed) {
                /* Timed wait, re-checking the shutdown flag at least
                 * every 100 ms: even if a stop signal were ever
                 * missed (signal delivered between the flag check
                 * and the wait), magnus_dns_stop()'s join still
                 * completes instead of hanging on a parked worker.
                 * ETIMEDOUT is the normal re-check tick, not a
                 * failure; any other error ends the thread through
                 * the single exit below. */
                struct timespec deadline = {0, 0};
                int wait_rc = 0;
                if (clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
                    wait_failed = true;
                    break;
                }
                deadline.tv_nsec += 100000000L;
                if (deadline.tv_nsec >= 1000000000L) {
                    deadline.tv_sec += 1;
                    deadline.tv_nsec -= 1000000000L;
                }
                wait_rc = pthread_cond_timedwait(&magnus_dns_cond,
                                                 &magnus_dns_mutex,
                                                 &deadline);
                if (wait_rc != 0 && wait_rc != ETIMEDOUT)
                    wait_failed = true;
            }
            if (magnus_dns_request_count == 0) {
                /* Shutdown requested with nothing left to resolve, or
                 * the condition wait failed: either way this thread's
                 * work is done and it leaves through the single exit
                 * below. */
                if (pthread_mutex_unlock(&magnus_dns_mutex) != 0) {
                    /* Mutex no longer usable: leave through the
                     * single exit rather than loop on it. */
                }
                done = true;
            } else {
                request = magnus_dns_requests[magnus_dns_request_head];
                magnus_dns_request_head
                    = (magnus_dns_request_head + 1)
                    % MAGNUS_DNS_QUEUE_SIZE;
                magnus_dns_request_count--;
                if (pthread_mutex_unlock(&magnus_dns_mutex) != 0)
                    done = true;

                magnus_dns_resolve_one(&request, &result);

                if (pthread_mutex_lock(&magnus_dns_mutex) == 0) {
                    if (magnus_dns_result_count
                        < MAGNUS_DNS_QUEUE_SIZE) {
                        size_t tail = (magnus_dns_result_head
                                       + magnus_dns_result_count)
                            % MAGNUS_DNS_QUEUE_SIZE;
                        magnus_dns_results[tail] = result;
                        magnus_dns_result_count++;
                    }
                    /* else: the main thread has not drained in a very
                     * long time (its own queue-size worth of
                     * outstanding lookups) -- drop rather than block
                     * the worker or grow unboundedly. The periodic
                     * re-resolution schedule in magnus.c will simply
                     * ask again. */
                    if (pthread_mutex_unlock(&magnus_dns_mutex) != 0)
                        done = true;
                }
                /* A failed result-queue lock drops this one result the
                 * same way; the loop head then leaves through the
                 * single exit if the mutex stays unusable. */
                if (write(magnus_dns_eventfd_fd, &one, sizeof(one)) < 0) {
                    /* Counter already pending/full: the eventfd is
                     * already readable, and the result itself rides in
                     * the queue for magnus_dns_drain_results() either
                     * way. */
                }
            }
        }
    }
    return NULL;
}

int
magnus_dns_start(void)
{
    if (magnus_dns_running) return -1;
    magnus_dns_eventfd_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (magnus_dns_eventfd_fd < 0) return -1;
    magnus_dns_shutdown_requested = false;
    magnus_dns_request_head = 0;
    magnus_dns_request_count = 0;
    magnus_dns_result_head = 0;
    magnus_dns_result_count = 0;
    {
        /* Explicitly joinable: magnus_dns_stop() always joins this
         * thread before closing the eventfd, and stating it here
         * means no future detach-state change can silently turn
         * that join into a no-op on a still-running worker. */
        pthread_attr_t attr = {0};
        int create_rc = 0;
        if (pthread_attr_init(&attr) != 0) {
            if (close(magnus_dns_eventfd_fd) != 0) { }
            magnus_dns_eventfd_fd = -1;
            return -1;
        }
        if (pthread_attr_setdetachstate(&attr,
                                        PTHREAD_CREATE_JOINABLE) != 0) {
            if (pthread_attr_destroy(&attr) != 0) { }
            if (close(magnus_dns_eventfd_fd) != 0) { }
            magnus_dns_eventfd_fd = -1;
            return -1;
        }
        create_rc = pthread_create(&magnus_dns_thread, &attr,
                                   magnus_dns_worker, NULL);
        if (pthread_attr_destroy(&attr) != 0) { }
        if (create_rc != 0) {
            if (close(magnus_dns_eventfd_fd) != 0) { }
            magnus_dns_eventfd_fd = -1;
            return -1;
        }
    }
    magnus_dns_running = true;
    return magnus_dns_eventfd_fd;
}

void
magnus_dns_resolve(const char *hostname, size_t token)
{
    size_t tail = 0;
    if (!magnus_dns_running || hostname == NULL
        || strlen(hostname) >= MAGNUS_DNS_HOSTNAME_MAX) return;
    if (pthread_mutex_lock(&magnus_dns_mutex) != 0) return;
    if (magnus_dns_request_count == MAGNUS_DNS_QUEUE_SIZE) {
        if (pthread_mutex_unlock(&magnus_dns_mutex) != 0) { }
        return;
    }
    tail = (magnus_dns_request_head + magnus_dns_request_count)
        % MAGNUS_DNS_QUEUE_SIZE;
    memcpy(magnus_dns_requests[tail].hostname, hostname,
           strlen(hostname) + 1);
    magnus_dns_requests[tail].token = token;
    magnus_dns_request_count++;
    if (pthread_cond_signal(&magnus_dns_cond) != 0) {
        /* The request stays queued and the worker's timed wait
         * re-checks the queue within 100 ms, so a failed signal
         * delays this lookup by one tick instead of stranding it. */
    }
    if (pthread_mutex_unlock(&magnus_dns_mutex) != 0) {
        /* Mutex unusable from here on: ask the worker to leave
         * through its single exit after draining, rather than keep
         * accepting requests nobody can take safely. */
        magnus_dns_shutdown_requested = true;
        if (pthread_cond_broadcast(&magnus_dns_cond) != 0) { }
    }
}

void
magnus_dns_drain_results(void (*callback)(const magnus_dns_result_t *result,
                                          void *data), void *data)
{
    magnus_dns_result_t drained[MAGNUS_DNS_QUEUE_SIZE] = {0};
    size_t count = 0;
    uint64_t ignored_count = 0;

    if (!magnus_dns_running || callback == NULL) return;
    /* Consumes (and thereby re-arms) the eventfd's pending counter; the
     * actual results ride in the queue below, not in this value. A
     * nonblocking read failing with EAGAIN just means nothing new arrived
     * since the last drain, which is fine to no-op on. */
    if (read(magnus_dns_eventfd_fd, &ignored_count,
             sizeof(ignored_count)) < 0) {
        /* EAGAIN: nothing new since the last drain. Either way the
         * queue below is still drained, so no result is stranded
         * behind a counter that could not be consumed. */
    }

    if (pthread_mutex_lock(&magnus_dns_mutex) != 0) return;
    count = magnus_dns_result_count;
    for (size_t i = 0; i < count; i++) {
        drained[i] = magnus_dns_results[
            (magnus_dns_result_head + i) % MAGNUS_DNS_QUEUE_SIZE];
    }
    magnus_dns_result_head
        = (magnus_dns_result_head + count) % MAGNUS_DNS_QUEUE_SIZE;
    magnus_dns_result_count = 0;
    if (pthread_mutex_unlock(&magnus_dns_mutex) != 0) { }

    for (size_t i = 0; i < count; i++)
        callback(&drained[i], data);
}

void
magnus_dns_stop(void)
{
    if (!magnus_dns_running) return;
    /* Request shutdown under the queue mutex and wake the worker:
     * it drains any queued requests, then leaves through its single
     * exit point. The eventfd is closed only after the join below
     * proves the worker can no longer write to it. */
    if (pthread_mutex_lock(&magnus_dns_mutex) == 0) {
        magnus_dns_shutdown_requested = true;
        if (pthread_cond_broadcast(&magnus_dns_cond) != 0) { }
        if (pthread_mutex_unlock(&magnus_dns_mutex) != 0) { }
    } else {
        magnus_dns_shutdown_requested = true;
        if (pthread_cond_broadcast(&magnus_dns_cond) != 0) { }
    }
    /* Even if the broadcast above were missed, the worker's timed
     * wait re-checks the shutdown flag within 100 ms, so the join
     * below is bounded by one in-flight getaddrinfo(), never by a
     * lost wakeup. */
    if (pthread_join(magnus_dns_thread, NULL) != 0) {
        /* The worker was not proven stopped, so its eventfd stays
         * open and the module stays marked running with shutdown
         * still requested: a later magnus_dns_stop() retries the
         * join instead of closing the fd under a live thread. */
        return;
    }
    if (close(magnus_dns_eventfd_fd) != 0) { }
    magnus_dns_eventfd_fd = -1;
    magnus_dns_running = false;
}
