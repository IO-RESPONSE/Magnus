#ifndef MAGNUS_POLICY_H
#define MAGNUS_POLICY_H

#include "magnus_ipaddr.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MAGNUS_MAX_UPSTREAMS 16

/* Advanced load balancing (roadmap 2e-1). Chosen per magnus_cluster_t
 * (magnus_cluster_init()'s own `policy` argument), never per request --
 * every fresh (non-sticky-cookie) selection against one cluster uses
 * exactly one of these. A client's own MAGNUS_AFFINITY cookie, when
 * present, always takes priority over whichever policy is configured
 * (see magnus_cluster_select()'s own comment) -- the policy only decides
 * what a *fresh* selection does. */
typedef enum {
    /* Smooth weighted round-robin -- the long-standing default,
     * unchanged since before this enum existed. */
    MAGNUS_LB_ROUND_ROBIN = 0,
    /* Picks the healthy endpoint with the fewest requests currently in
     * flight against it (magnus_cluster_endpoint_begin()/_end()'s own
     * live count) -- ties broken by lowest index, deterministically.
     * Well suited to a backend fleet whose per-request cost varies
     * enough that "equal share of requests" (round-robin) does not mean
     * "equal share of load." */
    MAGNUS_LB_LEAST_CONN,
    /* Rendezvous (highest-random-weight) hashing on the client's own
     * source IP address -- the same client always lands on the same
     * healthy endpoint, deterministically, with no cookie/Set-Cookie
     * round trip needed at all (unlike this codebase's own
     * MAGNUS_AFFINITY cookie mechanism, which most non-browser clients,
     * including every real gRPC client, simply never persist). Minimal
     * remapping on membership change: adding or removing one endpoint
     * only ever moves the traffic that specific endpoint's own scores
     * affected, not a wholesale reshuffle the way a plain `hash % count`
     * would cause. */
    MAGNUS_LB_IP_HASH
} magnus_lb_policy_t;

typedef struct {
    char address[64];
    unsigned port;
    unsigned weight;
    int current_weight;
    unsigned failures;
    uint64_t retry_after_ms;
    bool healthy;
    /* Requests currently in flight against this endpoint -- maintained
     * only by callers that opt in via magnus_cluster_endpoint_begin()/
     * _end() (the HTTP/1.1 and HTTP/2 proxy dispatch paths, both sharing
     * one magnus_cluster_t; the separate gRPC cluster does not
     * participate in this increment -- see magnus_cluster_endpoint_begin()'s
     * own comment). Read by MAGNUS_LB_LEAST_CONN; otherwise unused, and
     * harmless to leave untouched -- it is also exposed on its own via
     * `magnus_upstream_active_requests` in /metrics regardless of which
     * policy is configured. */
    unsigned active_requests;
    /* TLS-upstream connection support (roadmap 1a-2): true when this
     * endpoint was configured with an "https://" scheme (the plain
     * "upstream" directive/--upstream flag only -- see
     * magnus_config_parse_upstream()'s own `allow_tls` argument for why
     * every other upstream kind still rejects a scheme prefix outright
     * rather than silently ignoring it). Magnus originates a fresh TLS
     * handshake (magnus_upstream_tls_handshake()) to this endpoint before
     * ever writing a byte of the proxied request, exactly mirroring the
     * already-existing downstream/client-facing TLS termination this
     * codebase has always had, just in the opposite direction. */
    bool tls;
} magnus_endpoint_t;

typedef struct {
    magnus_endpoint_t endpoints[MAGNUS_MAX_UPSTREAMS];
    size_t count;
    unsigned failure_threshold;
    uint64_t cooldown_ms;
    magnus_lb_policy_t policy;
} magnus_cluster_t;

typedef struct {
    double tokens;
    double rate;
    double burst;
    uint64_t updated_ms;
} magnus_rate_limit_t;

/* `policy` governs every *fresh* selection this cluster ever makes (see
 * magnus_lb_policy_t's own comment) -- MAGNUS_LB_ROUND_ROBIN if this is
 * never explicitly set to anything else, preserving this function's own
 * pre-2e-1 behavior exactly. */
void magnus_cluster_init(magnus_cluster_t *cluster, unsigned failure_threshold,
                         uint64_t cooldown_ms, magnus_lb_policy_t policy);
int magnus_cluster_add(magnus_cluster_t *cluster, const char *address,
                       unsigned port, unsigned weight);
/* Picks a healthy (or past-cooldown) endpoint. `affinity_key`, when
 * non-empty, always wins regardless of `cluster->policy` -- rendezvous-
 * hashed against every available endpoint (roadmap 2e-1: replaces the
 * previous `hash(key) % count` plus linear probe, which reshuffled most
 * existing key->endpoint assignments on any membership change; rendezvous
 * hashing only ever remaps the traffic whichever endpoint actually
 * changed was itself responsible for). This is this codebase's own
 * MAGNUS_AFFINITY cookie mechanism's selection primitive, unchanged in
 * priority or contract by this increment -- only its algorithm improved.
 * `client_ip` is used only when `affinity_key` is empty *and*
 * `cluster->policy == MAGNUS_LB_IP_HASH` (rendezvous-hashed the same way,
 * on the raw address bytes); ignored by every other policy, but still
 * required as a parameter (rather than optional) so a caller can never
 * silently forget to pass it and only notice once ip_hash is configured
 * in production. It is the family-tagged client identity
 * (src/magnus_ipaddr.h): an IPv6 client hashes on its own 16 address
 * bytes, where before cycle2231 every IPv6 client arriving through a
 * trusted L4 balancer hashed on the *balancer's* 4 bytes and so pinned
 * the entire IPv6 side of the traffic onto a single upstream. An IPv4
 * client still hashes on exactly the same 4 bytes as before, so no
 * existing ip_hash assignment moves. */
int magnus_cluster_select(magnus_cluster_t *cluster, uint64_t now_ms,
                          const char *affinity_key, magnus_client_ip_t client_ip);
/* Like magnus_cluster_select(), but keys directly off a known endpoint
 * index (e.g. one decoded from a sticky-session cookie) instead of hashing
 * a string. Returns `preferred_index` directly when it is in range and
 * available (healthy, or past its cooldown); otherwise falls back to
 * `cluster->policy` exactly like magnus_cluster_select()'s own
 * no-affinity-key path (with the same `client_ip` used for
 * MAGNUS_LB_IP_HASH). */
int magnus_cluster_select_sticky(magnus_cluster_t *cluster, uint64_t now_ms,
                                 size_t preferred_index,
                                 magnus_client_ip_t client_ip);
bool magnus_cluster_endpoint_available(const magnus_endpoint_t *endpoint,
                                       uint64_t now_ms);
void magnus_cluster_result(magnus_cluster_t *cluster, size_t endpoint,
                           bool success, uint64_t now_ms);
/* Bumps/drops `endpoint`'s own live active_requests count -- see that
 * field's own comment on which callers are expected to use these
 * (paired, exactly once each per request actually dispatched to this
 * endpoint) and which are not. magnus_cluster_endpoint_end() is safe to
 * call on an index whose count is already 0 (a defensive floor, never
 * underflows) so a caller does not need to track on its own whether a
 * given attempt's own begin() ever actually ran. */
void magnus_cluster_endpoint_begin(magnus_cluster_t *cluster, size_t endpoint);
void magnus_cluster_endpoint_end(magnus_cluster_t *cluster, size_t endpoint);
/* Token bucket admission. `now_ms` must come from a *monotonic* clock
 * (magnus.c's magnus_now_ms()): the
 * refill is a duration, and a wall-clock reading an NTP step moves
 * either grants a whole burst at once (step forward) or, because the
 * subtraction is unsigned, grants one on every single call (step back).
 * magnus_rate_allow() floors the elapsed term at 0 defensively, but it
 * cannot recover the lost time of a forward step -- pass it a steady
 * clock. */
void magnus_rate_init(magnus_rate_limit_t *limit, double rate, double burst,
                      uint64_t now_ms);
bool magnus_rate_allow(magnus_rate_limit_t *limit, uint64_t now_ms);
uint32_t magnus_rate_retry_seconds(const magnus_rate_limit_t *limit);

/* Write-progress deadline tracker (RT-141, slow-read DoS defence).
 *
 * Bounds how long a response writer (an HTTP/1.1 connection, an HTTP/2
 * connection's TCP output buffer, or an individual HTTP/2 stream waiting on
 * peer flow control) may stay blocked on the client without meaningful write
 * progress. Works as a leaky/refilling millisecond budget capped at
 * `timeout_seconds * 1000`:
 *   - While `blocked` is true (client socket EAGAIN or H2 remote window <= 0
 *     with response bytes ready to send), wall-elapsed monotonic milliseconds
 *     drain `budget_ms`.
 *   - Each successful write of `bytes` earns `bytes * 1000 / min_rate_bps`
 *     milliseconds of budget (with exact sub-millisecond remainder tracking
 *     in `credit_rem`), clamped to `timeout_seconds * 1000` so fast bursts
 *     cannot bank unbounded future stall time.
 *   - Pausing (`unblock`) when waiting on upstream I/O or a compression turn
 *     yield commits elapsed blocked time without refilling `budget_ms`, so
 *     upstream latency and compression yield never charge the client, while
 *     a trickling client cannot reset its budget by pacing across upstream
 *     buffer refills.
 *   - `now_ms` must come from CLOCK_MONOTONIC; backwards readings are floored
 *     at zero elapsed defensively. */
typedef struct {
    uint64_t budget_ms;
    uint64_t blocked_since_ms;
    uint64_t credit_rem;
    bool active;
    bool blocked;
} magnus_write_budget_t;

void magnus_write_budget_reset(magnus_write_budget_t *budget,
                               unsigned timeout_seconds);
void magnus_write_budget_clear(magnus_write_budget_t *budget);
void magnus_write_budget_block(magnus_write_budget_t *budget, uint64_t now_ms,
                               unsigned timeout_seconds);
void magnus_write_budget_unblock(magnus_write_budget_t *budget,
                                 uint64_t now_ms);
void magnus_write_budget_progress(magnus_write_budget_t *budget, size_t bytes,
                                  uint64_t now_ms, unsigned timeout_seconds,
                                  size_t min_rate_bps);
bool magnus_write_budget_expired(const magnus_write_budget_t *budget,
                                 uint64_t now_ms, unsigned timeout_seconds);

#endif
