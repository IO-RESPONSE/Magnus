#ifndef MAGNUS_CACHE_H
#define MAGNUS_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Reverse-proxy response cache (roadmap 2d-1): a bounded, in-memory,
 * LRU-evicted store of upstream GET responses for routes that opt in via
 * `action=proxy; cache=on` (magnus_route_t's own `cache_enabled` field,
 * parsed by magnus_route_parse()) -- never applied automatically to every
 * `action=proxy` route. Caching a response the origin never
 * actually intended to be shared across clients (one that simply forgot
 * to mark itself private/no-store) would be a correctness bug, not just
 * a missed optimization, so this stays an explicit choice per route
 * rather than a global default.
 *
 * Cacheability and freshness follow RFC 9111's core shared-cache rules,
 * narrowed for a bounded increment -- see magnus_cache_compute_freshness()'s
 * own comment in magnus_cache.c for the exact rule set and what is
 * deliberately out of scope (heuristic freshness with no explicit
 * Cache-Control/Expires and stale-while-revalidate stay out and fail
 * closed). RFC 5861 §4 `stale-if-error=<delta-seconds>` is supported:
 * once a stored entry becomes stale, while `now_ms < stale_if_error_until_ms`
 * and neither `no-cache`, `must-revalidate`, nor `proxy-revalidate`
 * forbids stale reuse (RFC 9111 §5.2.2.2/§5.2.2.4), an upstream 500/502/
 * 503/504 response or transport/connect/timeout error may be satisfied
 * from the stale entry (`X-Cache: STALE`). What else *is* in scope: an explicit
 * freshness signal (`s-maxage` taking precedence over `max-age` and
 * `Expires` for this shared cache per RFC 9111 5.2.2.10, `max-age`, or
 * `Expires`), `no-store`/`private`/a
 * response carrying `Set-Cookie` excluded outright (a shared cache must
 * never serve one client's own session state to another),
 * unresolved Vary axes excluded. RT-164 resolves Accept-Encoding only
 * for identity responses behind the proxy's fixed upstream request.
 * Other axes and wildcard remain excluded, and conditional-GET revalidation
 * (`If-None-Match`/`If-Modified-Since`) once a stored entry expires but
 * still carries an `ETag`/`Last-Modified` validator. */

/* Operator-configurable budget (roadmap 2.1.0), the same role nginx's own
 * `proxy_cache_path ... keys_zone=name:size max_size=size` plays: a real
 * deployment's right-sized cache depends entirely on the host it runs on
 * (a 2GB box and a 32GB box have nothing in common here), so a single
 * compile-time constant can never be correct for both. magnus.conf's own
 * cache_max_entries/cache_max_bytes/cache_max_entry_bytes (see
 * magnus_config.h) set the runtime-effective values below these
 * *_CEILING bounds via magnus_cache_configure(); the *_DEFAULT values are
 * what applies when a config omits them, unchanged from this codebase's
 * pre-2.1.0 hardcoded behavior. magnus_cache_slots[] itself is sized to
 * MAGNUS_CACHE_MAX_ENTRIES_CEILING (the fixed array size actually
 * allocated) -- the exact same "runtime value <= a fixed *_CEILING array
 * size" pattern MAGNUS_UDP_MAX_SESSIONS_CEILING/magnus_udp_max_sessions
 * (magnus.c) already established. */
#define MAGNUS_CACHE_MAX_ENTRIES_CEILING 65536
#define MAGNUS_CACHE_MAX_BYTES_CEILING (4096ull * 1024 * 1024)
#define MAGNUS_CACHE_MAX_ENTRY_BYTES_CEILING (512ull * 1024 * 1024)
#define MAGNUS_CACHE_MAX_ENTRIES_DEFAULT 512
#define MAGNUS_CACHE_MAX_BYTES_DEFAULT (64u * 1024 * 1024)
#define MAGNUS_CACHE_MAX_ENTRY_BYTES_DEFAULT (8u * 1024 * 1024)

typedef struct magnus_cache_entry magnus_cache_entry_t;

typedef struct {
    /* False means "do not store this response at all" -- every other
     * field is meaningless when this is false. */
    bool cacheable;
    /* Absolute deadline on magnus_cache_now_ms()'s own monotonic clock
     * (converted from Expires's wall-clock HTTP-date when that is what
     * supplied it -- see magnus_cache_compute_freshness()'s own comment
     * on why that conversion is necessary at all). May already be in the
     * past (an origin can mark something cacheable-but-already-stale on
     * arrival, e.g. via `Expires` in the past combined with `must-
     * revalidate`-like intent) -- storing it anyway is still correct and
     * still saves a full re-fetch once a validator is present, since a
     * stale-with-validator entry revalidates instead of being an outright
     * miss. */
    uint64_t expires_at_ms;
    /* Absolute monotonic deadline (on magnus_cache_now_ms()) through which
     * a stale entry may still be served on an RFC 5861 §4 error (500/502/
     * 503/504 or upstream transport/connect/timeout failure). Equal to (or
     * <=) `expires_at_ms` when `stale-if-error` is absent, zero, malformed,
     * or disallowed by `no-cache`/`must-revalidate`/`proxy-revalidate`. */
    uint64_t stale_if_error_until_ms;
    bool can_encode;
    bool no_transform; /* A 304 may revoke encoding of the stored body. */
    uint64_t initial_age;
} magnus_cache_freshness_t;

/* Parses an upstream response's Cache-Control/Expires/Vary header values
 * (each NULL or "" if the response did not carry that header) plus
 * whether it carried a Set-Cookie, into a cacheability + freshness
 * verdict. `now_ms` is magnus_cache_now_ms()'s own monotonic clock,
 * anchoring a relative `max-age` into an absolute deadline. */
void magnus_cache_compute_freshness(const char *cache_control,
                                    const char *expires, const char *vary,
                                    bool has_set_cookie, uint64_t now_ms,
                                    magnus_cache_freshness_t *out);

/* Sets the runtime-effective entry count/byte budgets, each clamped to
 * its own *_CEILING above (magnus_apply_config() in magnus.c is expected
 * to have already validated against the same ceilings via magnus_config.c,
 * but this module clamps defensively too, rather than trust every future
 * caller to have gone through config validation first). Safe to call
 * again on a config reload -- a lowered limit is never enforced by
 * evicting existing entries on the spot; magnus_cache_store()'s own
 * LRU-eviction-on-store path naturally brings usage back under the new,
 * smaller budget the next time room is needed, exactly like every other
 * reload-time shrink in this codebase (see e.g. magnus_pool_close_all()'s
 * own comment on the analogous connection-pool case). Called once at
 * startup with magnus.conf's own values (or this header's own *_DEFAULT
 * trio if the config omitted them) before this module serves any
 * request. */
void magnus_cache_configure(size_t max_entries, size_t max_bytes,
                            size_t max_entry_bytes);

/* The runtime-effective single-entry byte budget magnus_cache_configure()
 * last set (MAGNUS_CACHE_MAX_ENTRY_BYTES_DEFAULT if never called) --
 * exported so magnus.c's/magnus_quic.c's own response-capture buffers
 * (magnus_proxy_cache_capture() and its h3 analogue) can bail out of
 * capturing a response early, before ever reaching magnus_cache_store()'s
 * own identical check, using the same effective bound rather than a
 * second, possibly-stale copy of it. */
size_t magnus_cache_entry_byte_limit(void);

/* This module's own monotonic "now", in milliseconds -- a local twin of
 * magnus.c's own magnus_now_ms() (same CLOCK_MONOTONIC source), needed
 * because this module cannot call across the .c file boundary into a
 * static function. Every *_ms field/parameter in this header is on this
 * clock's timeline. */
uint64_t magnus_cache_now_ms(void);

/* Normalizes a (host, target) pair into the canonical cache key shared
 * across HTTP/1.1, HTTP/2, and HTTP/3:
 *
 *   - Host: ASCII case-folded to lowercase (`Example.COM:8443` ->
 *     `example.com:8443`). Any explicit port suffix is preserved as-is,
 *     matching route matching's MAGNUS_ROUTE_MATCH_HOST (strcasecmp in
 *     src/magnus_route.c) and keeping port-sensitive upstream responses
 *     separated.
 *   - Target: only the path portion (before the first '?') is normalized
 *     with magnus_http_normalize_target() -- the exact same canonicalizer
 *     used by route matching (percent-decoding, duplicate '/' merging,
 *     "."/".." resolution, trailing '/' preservation). The query string
 *     (from '?' onward, if any) is preserved verbatim and undecoded. If
 *     the normalized path itself contains '?' (from a percent-encoded
 *     %3F in the path), an unambiguous 0x1F unit-separator byte is placed
 *     between the normalized path and the query string so `/a%3Fb` never
 *     collides with `/a?b` (nor `/a%3Fb?c=1` with `/a?b?c=1`).
 *   - Double-encoding policy: percent-decoding is strictly single-pass
 *     (one decode pass via magnus_http_normalize_target()). A double-
 *     encoded sequence such as `/a/%252e%252e/x` decodes once to
 *     `/a/%2e%2e/x` and is keyed under that literal once-decoded form --
 *     never decoded a second time and never collapsed into a parent path.
 *     Callers that normalize once into their own cache_host/cache_target
 *     buffers MUST use magnus_cache_lookup_normalized() and
 *     magnus_cache_store_normalized() so the key is never decoded twice.
 *
 * Returns false (writing nothing callers should rely on) if either input
 * is NULL, `target` is un-normalizable (malformed/truncated percent-
 * escape, control byte or DEL in path or query, a raw '#' in path or
 * query -- cycle1831 RT-125 F3, so a fragment can never split one
 * resource across cache slots -- ".." climbing above the
 * root, or not starting with '/'), `host` contains a control byte or DEL,
 * or either normalized output would not fit in its destination buffer
 * (never silently truncates). Callers treat false as a cache bypass
 * without interfering with the dispatch admission gate's 400 policy.
 *
 * KEY vs. FETCHED URI (cycle0431 RT-134). The normalized key this function
 * builds is only the same resource the gateway actually fetched when the
 * raw forward target was already canonical -- the gateway forwards the RAW
 * request-target upstream, so for `/evil/../x` this function returns the
 * key for `/x` while the origin is asked for `/evil/../x`. Every caller
 * therefore gates on magnus_http_target_is_canonical(forward_path) FIRST
 * (src/magnus_http.h carries the measured defect and the rejected
 * alternatives), which makes the gated invariant exact: out_target is
 * byte-identical to the forwarded request-target, and out_host differs
 * from the forwarded Host only in ASCII case, which RFC 9110 4.2.3 makes
 * insensitive. The normalization rules above -- single-pass decode, the
 * 0x1F separator, the query riding through verbatim -- are unchanged by
 * that gate; it narrows which requests reach this function, not what it
 * computes. The verbatim query is in fact what the invariant needs: the
 * query is relayed upstream byte for byte, so keying it byte for byte is
 * what keeps key and URI equal. Normalizing it (sorting parameters,
 * decoding, dropping empties) would reintroduce exactly RT-134 in the
 * query dimension, and the price -- `?a=1&b=2` and `?b=2&a=1` taking two
 * slots -- is hit rate, not correctness (RFC 9111 4.1 keys on the target
 * URI as presented). */
bool magnus_cache_normalize_key(const char *host, const char *target,
                                char *out_host, size_t out_host_capacity,
                                char *out_target, size_t out_target_capacity);

/* RT-153, RFC 9111 §4.4. Keep the unsafe request's key across the
 * asynchronous fetch, even for routes or credentials bypassing GET
 * lookup. Only invalidate the target URI. Location and Content-Location
 * are optional candidates and never authorize eviction here. */
bool magnus_cache_prepare_invalidation(const char *method, const char *host,
    const char *target, char out_host[256], char out_target[256]);
void magnus_cache_invalidate_reference(const char *host, const char *base,
    unsigned status, bool tls, const char *ref);
void magnus_cache_invalidate_normalized(const char *host, const char *target,
    unsigned status);

/* Looks up a stored entry for an ALREADY-normalized (host, target) key
 * produced by magnus_cache_normalize_key() -- exact byte match, never
 * re-normalizes or re-decodes (preserving the single-pass double-encoding
 * policy). Pure lookup: does NOT modify hit/miss counters or LRU order
 * (RT-185). Callers must record a hit via magnus_cache_record_hit() only
 * when a cached response is actually served (HIT, REVALIDATED, or STALE),
 * and a miss via magnus_cache_record_miss() when a cache-eligible request
 * is not served from cache. */
magnus_cache_entry_t *magnus_cache_lookup_normalized(const char *host,
                                                     const char *target);

/* Looks up a stored entry for a raw (host, target) pair after normalizing
 * once via magnus_cache_normalize_key(). Returns NULL if normalization
 * fails; otherwise delegates to magnus_cache_lookup_normalized(). */
magnus_cache_entry_t *magnus_cache_lookup(const char *host,
                                          const char *target);

/* Records an actual cache serve (HIT, REVALIDATED, or STALE): increments
 * magnus_cache_hits_total once and promotes `entry` to the front of the
 * LRU list (if non-NULL and still in use). */
void magnus_cache_record_hit(magnus_cache_entry_t *entry);

/* Records a cache miss (a cache-eligible GET that could not be served
 * from cache, including failed/superseded revalidation without stale
 * fallback): increments magnus_cache_misses_total once. */
void magnus_cache_record_miss(void);

bool magnus_cache_entry_can_encode(const magnus_cache_entry_t *entry);
bool magnus_cache_entry_is_fresh(const magnus_cache_entry_t *entry,
                                 uint64_t now_ms);
/* Returns true if `entry` carries a valid RFC 5861 `stale-if-error`
 * window that has not yet elapsed at `now_ms`. */
bool magnus_cache_entry_can_serve_stale_on_error(
    const magnus_cache_entry_t *entry, uint64_t now_ms);
/* RFC 5861 §4 error status set: 500, 502, 503, 504. */
bool magnus_cache_status_allows_stale_on_error(unsigned status);
bool magnus_cache_entry_has_validator(const magnus_cache_entry_t *entry);
unsigned magnus_cache_entry_status(const magnus_cache_entry_t *entry);
uint64_t magnus_cache_age(const magnus_cache_entry_t *entry, uint64_t now_ms);
uint64_t magnus_cache_entry_stored_at_ms(const magnus_cache_entry_t *entry);

/* Every pointer/length pair below points directly at the entry's own
 * storage -- valid only until the next call into this module (a lookup
 * or store elsewhere could evict or reallocate this same slot), so a
 * caller must finish copying whatever it needs before yielding back to
 * the event loop. `headers` is the status line followed by pass-through
 * header fields, each CRLF-terminated, with no trailing blank line (the
 * caller appends its own fresh Content-Length/Connection/X-Cache/blank
 * line at serve time -- see magnus_proxy_sanitize_response_headers()'s
 * own `out_cacheable_prefix_length` parameter for where `headers` comes
 * from when storing). `body` is the raw response body, binary-safe (not
 * NUL-terminated, may contain embedded NULs). `etag`/`last_modified` are
 * empty strings ("", never NULL) when that validator was absent. */
void magnus_cache_entry_data(const magnus_cache_entry_t *entry,
                             const char **headers, size_t *headers_length,
                             const char **body, size_t *body_length,
                             const char **etag, const char **last_modified);

/* Stores (or replaces, if one already exists for the same normalized
 * host+target) an entry using an ALREADY-normalized key produced by
 * magnus_cache_normalize_key() -- never re-normalizes or re-decodes.
 * No-op -- silently declining to cache, never an error the caller needs
 * to react to -- if `!freshness->cacheable`, if
 * `headers_block_length + body_length` exceeds the runtime-effective
 * per-entry budget (magnus_cache_configure()'s own max_entry_bytes), or
 * on allocation failure: caching is always a pure optimization this
 * codebase can safely decline at any point without affecting correctness.
 * `etag`/`last_modified` may be NULL or "" if that validator was absent
 * from the response. */
void magnus_cache_store_normalized(const char *host, const char *target,
                                   unsigned status,
                                   const char *headers_block,
                                   size_t headers_block_length,
                                   const char *body, size_t body_length,
                                   const char *etag, const char *last_modified,
                                   const magnus_cache_freshness_t *freshness);

/* Normalizes a raw (host, target) pair once via
 * magnus_cache_normalize_key() and stores via
 * magnus_cache_store_normalized(). Silently bypasses (no-op) if
 * normalization fails. */
void magnus_cache_store(const char *host, const char *target, unsigned status,
                        const char *headers_block, size_t headers_block_length,
                        const char *body, size_t body_length,
                        const char *etag, const char *last_modified,
                        const magnus_cache_freshness_t *freshness);

/* Refreshes an existing entry's freshness window after a successful
 * revalidation (a 304 from the origin) without touching its stored
 * status/headers/body/validators -- the entire point of conditional GET
 * being worth doing at all. If `freshness->cacheable` is false (the 304
 * carried no usable freshness signal of its own), the entry is marked
 * immediately stale again rather than left with its old, already-expired
 * deadline -- still correct (the next hit revalidates again rather than
 * wrongly serving as fresh), and still means the *body* never needed
 * re-fetching. */
void magnus_cache_revalidated(magnus_cache_entry_t *entry,
                              const magnus_cache_freshness_t *freshness);

/* Proactively evicts every entry already past its freshness deadline --
 * cheap memory hygiene (a linear scan over at most
 * MAGNUS_CACHE_MAX_ENTRIES_CEILING slots), called once per second
 * alongside this codebase's other periodic
 * sweeps. Never required for correctness (magnus_cache_entry_is_fresh()
 * is checked on every lookup regardless) or even for bounding memory
 * (magnus_cache_store()'s own LRU eviction already does that) -- purely
 * so a long-idle entry nothing has revisited since it expired does not
 * sit occupying its slot/budget until something else needs the room. */
void magnus_cache_expire_sweep(uint64_t now_ms);

/* Drops every stored entry immediately. Called on a config reload (a
 * route's own cache=on/off, or the whole route table, may have changed
 * meaning since these entries were stored) and at process shutdown. */
void magnus_cache_purge_all(void);

/* /metrics support. */
uint64_t magnus_cache_hits_total(void);
uint64_t magnus_cache_misses_total(void);
uint64_t magnus_cache_revalidated_total(void);
size_t magnus_cache_entries_count(void);
size_t magnus_cache_bytes_used(void);

#endif
