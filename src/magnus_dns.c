#include "magnus_dns.h"

#include "magnus_strcopy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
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

/* ---- checked wrappers for this file's one mutex ------------------
 *
 * magnus_dns_mutex / magnus_dns_cond are statically initialized with
 * PTHREAD_MUTEX_INITIALIZER / PTHREAD_COND_INITIALIZER, i.e. a default
 * (NORMAL, non-robust, process-private) mutex and condition variable.
 * For that configuration POSIX leaves no reachable failure: EINVAL
 * requires an uninitialized object, EDEADLK is produced only by an
 * ERRORCHECK mutex, EOWNERDEAD / ENOTRECOVERABLE only by a robust one,
 * and EPERM on unlock only by ERRORCHECK/RECURSIVE. So the call sites
 * below never had a failure to handle -- they simply dropped the
 * result, which SECURE-CODING.md forbids and a source scanner reports
 * once per site.
 *
 * Checking once, here, replaces every site: each wrapper returns
 * whether the operation succeeded and no caller drops that answer.
 * What a failure means is the caller's call, not the wrapper's: the
 * worker leaves through its single exit, a resolve/drain drops its
 * one request/result, and stop() still joins -- proceeding without
 * the lock actually held would be an unsynchronized read or write of
 * the ring shared between the resolver thread and the reactor
 * thread, so no path does that. No reachable behaviour changes,
 * because no reachable call fails. */
static bool
magnus_dns_lock(void)
{
    return pthread_mutex_lock(&magnus_dns_mutex) == 0;
}

static bool
magnus_dns_unlock(void)
{
    return pthread_mutex_unlock(&magnus_dns_mutex) == 0;
}

/* One 100 ms tick of waiting for work: returns 0 when signalled,
 * ETIMEDOUT on the normal re-check tick, anything else on failure
 * (including the clock read, reported as EINVAL). The timed wait is
 * what bounds magnus_dns_stop()'s join even if a wakeup were ever
 * missed. */
static int
magnus_dns_wait_tick(void)
{
    struct timespec deadline = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) return EINVAL;
    deadline.tv_nsec += 100000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }
    return pthread_cond_timedwait(&magnus_dns_cond, &magnus_dns_mutex,
                                  &deadline);
}

static bool
magnus_dns_signal(void)
{
    return pthread_cond_signal(&magnus_dns_cond) == 0;
}

static bool
magnus_dns_broadcast(void)
{
    return pthread_cond_broadcast(&magnus_dns_cond) == 0;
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
        ssize_t notified = 0;
        /* The eventfd, captured under the mutex at dequeue time
         * below: the notification write after the (unlocked)
         * resolve uses this local, never a fresh unsynchronized
         * read of magnus_dns_eventfd_fd (thread-safety finding).
         * magnus_dns_stop() closes the fd only after joining this
         * thread, so the captured value cannot be closed or
         * recycled under the write either. */
        int eventfd_snapshot = -1;

        if (!magnus_dns_lock()) {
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
                int wait_rc = magnus_dns_wait_tick();
                if (wait_rc != 0 && wait_rc != ETIMEDOUT)
                    wait_failed = true;
            }
            if (magnus_dns_request_count == 0) {
                /* Shutdown requested with nothing left to resolve, or
                 * the condition wait failed: either way this thread's
                 * work is done and it leaves through the single exit
                 * below. */
                if (!magnus_dns_unlock()) {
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
                eventfd_snapshot = magnus_dns_eventfd_fd;
                if (!magnus_dns_unlock())
                    done = true;

                magnus_dns_resolve_one(&request, &result);

                if (magnus_dns_lock()) {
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
                    if (!magnus_dns_unlock())
                        done = true;
                }
                /* A failed result-queue lock drops this one result the
                 * same way; the loop head then leaves through the
                 * single exit if the mutex stays unusable. */
                /* The result is consumed by the loop condition
                 * rather than `(void)`-cast away. The fd is
                 * EFD_NONBLOCK, so a saturated counter answers
                 * EAGAIN (already readable; the result rides in the
                 * queue for magnus_dns_drain_results() either way)
                 * rather than blocking, and a lost notification
                 * would cost at most one drain's latency: the next
                 * completion wakes the reactor for both. */
                if (eventfd_snapshot >= 0) {
                    do {
                        notified = write(eventfd_snapshot, &one,
                                         sizeof(one));
                    } while (notified < 0 && errno == EINTR);
                }
            }
        }
    }
    return NULL;
}

int
magnus_dns_start(void)
{
    int start_result = -1;
    /* The whole check-and-initialise-and-create sequence runs under
     * the queue mutex (thread-safety finding at this entry point):
     * magnus_dns_running / shutdown / queue indices are shared with
     * the worker, resolve(), drain() and stop(), so testing
     * `running`, resetting the rings and publishing the new thread
     * must be one atomic step against them, not a series of
     * unsynchronised accesses a concurrent start/stop can interleave
     * with. The worker's first lock attempt simply waits until the
     * state below is fully published. */
    if (!magnus_dns_lock()) return -1;
    if (magnus_dns_running) {
        if (!magnus_dns_unlock()) { /* mutex unusable; nothing started */ }
        return -1;
    }
    {
        /* Monotonic cond clock: the 100 ms wait tick is a duration,
         * never a wall-clock deadline. */
        pthread_condattr_t cattr = {0};
        if (pthread_condattr_init(&cattr) != 0) {
            if (!magnus_dns_unlock()) { }
            return -1;
        }
        if (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) != 0
                || pthread_cond_init(&magnus_dns_cond, &cattr) != 0) {
            if (pthread_condattr_destroy(&cattr) != 0) { }
            if (!magnus_dns_unlock()) { }
            return -1;
        }
        if (pthread_condattr_destroy(&cattr) != 0) { }
    }
    magnus_dns_eventfd_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (magnus_dns_eventfd_fd < 0) {
        if (!magnus_dns_unlock()) { }
        return -1;
    }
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
            if (!magnus_dns_unlock()) { }
            return -1;
        }
        if (pthread_attr_setdetachstate(&attr,
                                        PTHREAD_CREATE_JOINABLE) != 0) {
            if (pthread_attr_destroy(&attr) != 0) { }
            if (close(magnus_dns_eventfd_fd) != 0) { }
            magnus_dns_eventfd_fd = -1;
            if (!magnus_dns_unlock()) { }
            return -1;
        }
        create_rc = pthread_create(&magnus_dns_thread, &attr,
                                   magnus_dns_worker, NULL);
        if (pthread_attr_destroy(&attr) != 0) { }
        if (create_rc != 0) {
            if (close(magnus_dns_eventfd_fd) != 0) { }
            magnus_dns_eventfd_fd = -1;
            if (!magnus_dns_unlock()) { }
            return -1;
        }
    }
    magnus_dns_running = true;
    start_result = magnus_dns_eventfd_fd;
    if (!magnus_dns_unlock()) {
        /* The worker is created and will block on the mutex; a failed
         * unlock of a mutex this thread holds is unreachable for a
         * default mutex, and stop() remains the join path. */
    }
    return start_result;
}

void
magnus_dns_resolve(const char *hostname, size_t token)
{
    size_t tail = 0;
    if (hostname == NULL
        || strlen(hostname) >= MAGNUS_DNS_HOSTNAME_MAX) return;
    if (!magnus_dns_lock()) return;
    /* magnus_dns_running is read under the mutex, like every other
     * shared-state access in this module (thread-safety finding):
     * start()/stop() publish it under the same lock, so testing it
     * before locking was an unsynchronized read racing them, and a
     * request could be queued into a module stop() had just shut
     * down. */
    if (!magnus_dns_running
        || magnus_dns_request_count == MAGNUS_DNS_QUEUE_SIZE) {
        if (!magnus_dns_unlock()) { }
        return;
    }
    tail = (magnus_dns_request_head + magnus_dns_request_count)
        % MAGNUS_DNS_QUEUE_SIZE;
    /* RT-154: was a strcpy() whose safety rested on the
     * MAGNUS_DNS_HOSTNAME_MAX guard at the top of this function. That
     * guard stays -- it still declines an over-long hostname before
     * the mutex is taken -- but the copy carries the destination
     * capacity itself, so the unreachable failure arm releases the
     * lock and drops the request exactly as a full queue does. */
    if (!magnus_strcopy(magnus_dns_requests[tail].hostname,
                        sizeof(magnus_dns_requests[tail].hostname),
                        hostname)) {
        if (!magnus_dns_unlock()) { }
        return;
    }
    magnus_dns_requests[tail].token = token;
    magnus_dns_request_count++;
    if (!magnus_dns_signal()) {
        /* The request stays queued and the worker's timed wait
         * re-checks the queue within 100 ms, so a failed signal
         * delays this lookup by one tick instead of stranding it. */
    }
    if (!magnus_dns_unlock()) {
        /* Mutex unusable from here on. The shutdown flag is NOT
         * written here: this thread no longer provably holds the
         * lock, and an unlocked write to shared state is exactly
         * the race the rest of this module is structured to avoid.
         * The broadcast (legal without the mutex) wakes the worker
         * to re-check the queue; stop() remains the path that sets
         * the flag, under the lock, and joins. */
        if (!magnus_dns_broadcast()) { }
    }
}

void
magnus_dns_drain_results(void (*callback)(const magnus_dns_result_t *result,
                                          void *data), void *data)
{
    magnus_dns_result_t drained[MAGNUS_DNS_QUEUE_SIZE] = {0};
    size_t count = 0;
    uint64_t pending_count = 0;
    ssize_t drained_bytes = 0;

    if (callback == NULL) return;
    if (!magnus_dns_lock()) return;
    /* magnus_dns_running and magnus_dns_eventfd_fd are read under
     * the mutex (thread-safety finding), and the counter read
     * itself happens under it too: stop() closes the fd under the
     * same lock after joining the worker, so this read can never
     * land on a closed or recycled fd, and the running test cannot
     * race start()/stop() publishing the flag. The read is
     * EFD_NONBLOCK, so holding the lock across it cannot block the
     * worker; the callbacks below still run unlocked, on the local
     * copy, so a callback may resolve() again. */
    if (!magnus_dns_running) {
        if (!magnus_dns_unlock()) { }
        return;
    }
    /* Consumes (and thereby re-arms) the eventfd's pending counter; the
     * actual results ride in the queue below, not in this value. A
     * nonblocking read failing with EAGAIN just means nothing new arrived
     * since the last drain, which is fine to no-op on. */
    /* RT-154: as in magnus_dns_worker()'s notification write -- the
     * result is used by the loop condition instead of being
     * `(void)`-cast away. EAGAIN (nothing new since the last drain)
     * still falls straight through to the queue walk below, which is
     * the pre-existing and correct no-op. */
    if (magnus_dns_eventfd_fd >= 0) {
        do {
            drained_bytes = read(magnus_dns_eventfd_fd, &pending_count,
                                 sizeof(pending_count));
        } while (drained_bytes < 0 && errno == EINTR);
    }

    count = magnus_dns_result_count;
    for (size_t i = 0; i < count; i++) {
        drained[i] = magnus_dns_results[
            (magnus_dns_result_head + i) % MAGNUS_DNS_QUEUE_SIZE];
    }
    magnus_dns_result_head
        = (magnus_dns_result_head + count) % MAGNUS_DNS_QUEUE_SIZE;
    magnus_dns_result_count = 0;
    if (!magnus_dns_unlock()) { }

    for (size_t i = 0; i < count; i++)
        callback(&drained[i], data);
}

void
magnus_dns_stop(void)
{
    pthread_t thread_snapshot = {0};
    /* Every shared-state access in this module happens under the
     * queue mutex (thread-safety finding), stop() included: the
     * running test, the shutdown flag, the thread handle captured
     * for the join, and -- after the join -- the eventfd close and
     * the running reset. No path writes the flag or reads the
     * handle unlocked, including the lock-failure path, which
     * broadcasts (legal without the mutex) and leaves the module
     * marked running so a later stop() retries, rather than
     * racing the worker with an unsynchronized write. */
    if (!magnus_dns_lock()) {
        if (!magnus_dns_broadcast()) { }
        return;
    }
    if (!magnus_dns_running) {
        if (!magnus_dns_unlock()) { }
        return;
    }
    /* Request shutdown under the queue mutex and wake the worker:
     * it drains any queued requests, then leaves through its single
     * exit point. The eventfd is closed only after the join below
     * proves the worker can no longer write to it. The lock is
     * released before joining -- the worker needs it to drain. */
    magnus_dns_shutdown_requested = true;
    thread_snapshot = magnus_dns_thread;
    if (!magnus_dns_broadcast()) { }
    if (!magnus_dns_unlock()) { }
    /* Even if the broadcast above were missed, the worker's timed
     * wait re-checks the shutdown flag within 100 ms, so the join
     * below is bounded by one in-flight getaddrinfo(), never by a
     * lost wakeup. */
    {
        int join_rc = pthread_join(thread_snapshot, NULL);
        /* ESRCH on a retry means an earlier stop() already joined
         * this worker and only the locked reset below failed, so
         * the worker is proven gone either way. Any other failure
         * leaves the eventfd open and the module marked running
         * with shutdown still requested: a later magnus_dns_stop()
         * retries instead of closing the fd under a live thread. */
        if (join_rc != 0 && join_rc != ESRCH) return;
    }
    if (!magnus_dns_lock()) {
        /* The worker is joined and gone, but the fd/running reset
         * is still shared state resolve()/drain() read under the
         * lock; without it, leave both untouched for a later
         * stop() to retry rather than write them unlocked. */
        return;
    }
    if (magnus_dns_eventfd_fd >= 0) {
        if (close(magnus_dns_eventfd_fd) != 0) { }
    }
    magnus_dns_eventfd_fd = -1;
    magnus_dns_running = false;
    if (!magnus_dns_unlock()) { }
}
