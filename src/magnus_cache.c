#include "magnus_cache.h"
#include "magnus_http.h"
#include "magnus_strcopy.h"

#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

struct magnus_cache_entry {
    bool in_use;
    uint64_t hash;
    char host[256];
    char target[256];

    unsigned status;
    char *headers;
    size_t headers_length;
    char *body;
    size_t body_length;
    char etag[128];
    char last_modified[64];

    uint64_t stored_at_ms;
    uint64_t expires_at_ms;

    struct magnus_cache_entry *lru_prev;
    struct magnus_cache_entry *lru_next;
    struct magnus_cache_entry *hash_next;
};

#define MAGNUS_CACHE_HASH_BUCKETS 1024

static magnus_cache_entry_t magnus_cache_slots[MAGNUS_CACHE_MAX_ENTRIES_CEILING];
static magnus_cache_entry_t *magnus_cache_buckets[MAGNUS_CACHE_HASH_BUCKETS];
/* lru_head = most recently used, lru_tail = least (next to evict). */
static magnus_cache_entry_t *magnus_cache_lru_head;
static magnus_cache_entry_t *magnus_cache_lru_tail;
static size_t magnus_cache_used_entries;
static size_t magnus_cache_used_bytes;
static uint64_t magnus_cache_hits;
static uint64_t magnus_cache_misses;
static uint64_t magnus_cache_revalidations;
/* Runtime-effective budget -- see magnus_cache_configure()'s own doc
 * comment in magnus_cache.h. Default to the *_DEFAULT trio so a caller
 * that never calls magnus_cache_configure() at all (every test binary
 * that links this module directly, for one) still gets this codebase's
 * pre-2.1.0 fixed behavior unchanged. */
static size_t magnus_cache_max_entries = MAGNUS_CACHE_MAX_ENTRIES_DEFAULT;
static size_t magnus_cache_max_bytes = MAGNUS_CACHE_MAX_BYTES_DEFAULT;
static size_t magnus_cache_max_entry_bytes = MAGNUS_CACHE_MAX_ENTRY_BYTES_DEFAULT;

/* Saturating increment: hit/miss counters must never wrap. */
static void
magnus_cache_counter_inc(uint64_t *counter)
{
    if (counter != NULL && *counter < UINT64_MAX)
        *counter = *counter + 1;
}

/* Subtract an entry's bytes from the used total without underflow,
 * even if the accounting were ever inconsistent. */
static void
magnus_cache_bytes_sub(size_t headers_length, size_t body_length)
{
    size_t total = 0;
    /* Explicit pre-check dominates the addition; a total that would
     * overflow size_t, or that meets/exceeds the accounted total,
     * floors the accounting at 0 instead of underflowing it. */
    if (headers_length > SIZE_MAX - body_length) {
        magnus_cache_used_bytes = 0;
        return;
    }
    total = headers_length + body_length;
    if (total >= magnus_cache_used_bytes)
        magnus_cache_used_bytes = 0;
    else
        magnus_cache_used_bytes = magnus_cache_used_bytes - total;
}

/* The ceilings from magnus_cache.h, restated in size_t arithmetic:
 * the header spells the byte ceilings as unsigned-long-long
 * products, so assigning them to size_t fields is a downcast a
 * checker flags even on LP64 where the widths match. Computing the
 * same values (65536 entries, 4096 MiB, 512 MiB) from size_t
 * operands makes every comparison and assignment below size_t to
 * size_t, with no conversion to prove. The static assert pins the
 * width assumption the arithmetic relies on. */
_Static_assert(sizeof(size_t) >= sizeof(uint64_t),
               "cache byte ceilings need a 64-bit size_t");
static const size_t magnus_cache_entries_ceiling = (size_t) 65536;
static const size_t magnus_cache_bytes_ceiling
    = (size_t) 4096 * (size_t) 1024 * (size_t) 1024;
static const size_t magnus_cache_entry_bytes_ceiling
    = (size_t) 512 * (size_t) 1024 * (size_t) 1024;

void
magnus_cache_configure(size_t max_entries, size_t max_bytes,
                       size_t max_entry_bytes)
{
    if (max_entries == 0) {
        magnus_cache_max_entries = (size_t) 1;
    } else if (max_entries > magnus_cache_entries_ceiling) {
        magnus_cache_max_entries = magnus_cache_entries_ceiling;
    } else {
        magnus_cache_max_entries = max_entries;
    }
    if (max_bytes > magnus_cache_bytes_ceiling) {
        magnus_cache_max_bytes = magnus_cache_bytes_ceiling;
    } else {
        magnus_cache_max_bytes = max_bytes;
    }
    if (max_entry_bytes > magnus_cache_entry_bytes_ceiling) {
        magnus_cache_max_entry_bytes = magnus_cache_entry_bytes_ceiling;
    } else {
        magnus_cache_max_entry_bytes = max_entry_bytes;
    }
}

size_t
magnus_cache_entry_byte_limit(void)
{
    return magnus_cache_max_entry_bytes;
}

uint64_t
magnus_cache_now_ms(void)
{
    struct timespec now = {0, 0};
    uint64_t seconds = 0;
    uint64_t millis = 0;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    if (now.tv_sec < 0) return 0;
    /* tv_nsec clamped to [0, 999999999] first (millis in [0, 999]),
     * tv_sec bounded before the cast and multiplication, so every
     * step is provably in range from plain comparisons. */
    if (now.tv_nsec < 0) millis = 0;
    else if (now.tv_nsec > 999999999L) millis = 999;
    else millis = (uint64_t) (now.tv_nsec / 1000000L);
    if (now.tv_sec > (time_t) ((INT64_MAX - 999) / 1000))
        return UINT64_MAX;
    seconds = (uint64_t) now.tv_sec;
    return seconds * UINT64_C(1000) + millis;
}

static uint64_t
magnus_cache_wall_now_ms(void)
{
    struct timespec now = {0, 0};
    uint64_t seconds = 0;
    uint64_t millis = 0;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) return 0;
    if (now.tv_sec < 0) return 0;
    /* tv_nsec clamped to [0, 999999999] first (millis in [0, 999]),
     * tv_sec bounded before the cast and multiplication, so every
     * step is provably in range from plain comparisons. */
    if (now.tv_nsec < 0) millis = 0;
    else if (now.tv_nsec > 999999999L) millis = 999;
    else millis = (uint64_t) (now.tv_nsec / 1000000L);
    if (now.tv_sec > (time_t) ((INT64_MAX - 999) / 1000))
        return UINT64_MAX;
    seconds = (uint64_t) now.tv_sec;
    return seconds * UINT64_C(1000) + millis;
}

/* FNV-1a, 64-bit -- fast, simple, and this module's only use for it is
 * spreading keys across MAGNUS_CACHE_HASH_BUCKETS buckets; the verbatim
 * host/target comparison in magnus_cache_find() is what actually decides
 * a match, so hash quality only affects lookup speed, never correctness,
 * even in the (unavoidable, with any hash) event of a collision. */
/* (a * b) modulo 2^64, computed from 32-bit limbs so that no
 * intermediate can overflow: each limb product is below 2^64, the
 * cross term is masked to 32 bits before it is added, and the high
 * half is masked before it is shifted back. FNV-1a below is defined
 * modulo 2^64, so this returns exactly the wrapped product the plain
 * unsigned multiplication would -- without relying on wraparound. */
static uint64_t
magnus_cache_hash_mul(uint64_t a, uint64_t b)
{
    uint64_t a_lo = a & UINT64_C(0xffffffff);
    uint64_t a_hi = a >> 32;
    uint64_t b_lo = b & UINT64_C(0xffffffff);
    uint64_t b_hi = b >> 32;
    uint64_t lo = 0;
    /* Each limb is re-proven <= 0xffffffff at the multiplication
     * site, so every limb product below is < 2^64 by a local check,
     * not by tracing the mask/shift that produced the limb. */
    if (a_lo > UINT64_C(0xffffffff) || a_hi > UINT64_C(0xffffffff)
        || b_lo > UINT64_C(0xffffffff) || b_hi > UINT64_C(0xffffffff))
        return 0;
    lo = a_lo * b_lo;
    uint64_t cross = ((a_lo * b_hi) & UINT64_C(0xffffffff))
        + ((a_hi * b_lo) & UINT64_C(0xffffffff));
    uint64_t hi = (lo >> 32) + (cross & UINT64_C(0xffffffff));
    return ((hi & UINT64_C(0xffffffff)) << 32)
        | (lo & UINT64_C(0xffffffff));
}

static uint64_t
magnus_cache_hash(const char *host, const char *target)
{
    uint64_t hash = UINT64_C(1469598103934665603);
    size_t host_length = 0;
    size_t target_length = 0;
    size_t i = 0;
    if (host == NULL) host = "";
    if (target == NULL) target = "";
    /* Index walks bounded by the measured lengths. */
    host_length = strlen(host);
    target_length = strlen(target);
    for (i = 0; i < host_length; i++) {
        hash ^= (uint64_t) (unsigned char) host[i];
        hash = magnus_cache_hash_mul(hash, UINT64_C(1099511628211));
    }
    hash ^= UINT64_C(0); /* separator, so "ab"+"c" cannot collide with "a"+"bc" */
    hash = magnus_cache_hash_mul(hash, UINT64_C(1099511628211));
    for (i = 0; i < target_length; i++) {
        hash ^= (uint64_t) (unsigned char) target[i];
        hash = magnus_cache_hash_mul(hash, UINT64_C(1099511628211));
    }
    return hash;
}

static void
magnus_cache_lru_unlink(magnus_cache_entry_t *entry)
{
    if (entry == NULL) return;
    if (entry->lru_prev == NULL && entry->lru_next == NULL
        && magnus_cache_lru_head != entry)
        return;
    if (entry->lru_prev != NULL) entry->lru_prev->lru_next = entry->lru_next;
    else magnus_cache_lru_head = entry->lru_next;
    if (entry->lru_next != NULL) entry->lru_next->lru_prev = entry->lru_prev;
    else magnus_cache_lru_tail = entry->lru_prev;
    entry->lru_prev = NULL;
    entry->lru_next = NULL;
}

static void
magnus_cache_lru_push_front(magnus_cache_entry_t *entry)
{
    if (entry == NULL) return;
    entry->lru_prev = NULL;
    entry->lru_next = magnus_cache_lru_head;
    if (magnus_cache_lru_head != NULL) magnus_cache_lru_head->lru_prev = entry;
    magnus_cache_lru_head = entry;
    if (magnus_cache_lru_tail == NULL) magnus_cache_lru_tail = entry;
}

static void
magnus_cache_hash_unlink(magnus_cache_entry_t *entry)
{
    magnus_cache_entry_t **slot = NULL;
    if (entry == NULL) return;
    slot
        = &magnus_cache_buckets[entry->hash % MAGNUS_CACHE_HASH_BUCKETS];
    while (*slot != NULL) {
        if (*slot == entry) {
            *slot = entry->hash_next;
            entry->hash_next = NULL;
            return;
        }
        slot = &(*slot)->hash_next;
    }
}

static void
magnus_cache_hash_insert(magnus_cache_entry_t *entry)
{
    magnus_cache_entry_t **slot = NULL;
    if (entry == NULL) return;
    slot
        = &magnus_cache_buckets[entry->hash % MAGNUS_CACHE_HASH_BUCKETS];
    entry->hash_next = *slot;
    *slot = entry;
}

static magnus_cache_entry_t *
magnus_cache_find(const char *host, const char *target, uint64_t hash)
{
    magnus_cache_entry_t *entry = NULL;
    if (host == NULL || target == NULL) return NULL;
    entry = magnus_cache_buckets[hash % MAGNUS_CACHE_HASH_BUCKETS];
    while (entry != NULL) {
        if (entry->hash == hash && strcmp(entry->host, host) == 0
            && strcmp(entry->target, target) == 0)
            return entry;
        entry = entry->hash_next;
    }
    return NULL;
}

/* Frees an entry's own storage and removes it from both the hash chain
 * and the LRU list, but leaves the slot itself (in_use=false) for reuse
 * -- the shared teardown every eviction/replacement/purge path needs. */
static void
magnus_cache_release(magnus_cache_entry_t *entry)
{
    /* in_use is the ownership flag: releasing an already-released
     * slot would double-free its (already NULLed) buffers and
     * double-decrement the accounting. */
    if (entry == NULL || !entry->in_use) return;
    entry->in_use = false;
    magnus_cache_hash_unlink(entry);
    magnus_cache_lru_unlink(entry);
    magnus_cache_bytes_sub(entry->headers_length, entry->body_length);
    if (magnus_cache_used_entries > 0)
        magnus_cache_used_entries = magnus_cache_used_entries - 1;
    free(entry->headers);
    entry->headers = NULL;
    free(entry->body);
    entry->body = NULL;
    entry->headers_length = 0;
    entry->body_length = 0;
    entry->in_use = false;
}

/* Evicts the least-recently-used entry to make room. Returns false only
 * if the cache is already empty (nothing left to evict) -- the caller
 * decides what that means (magnus_cache_store() simply gives up). */
static bool
magnus_cache_evict_lru(void)
{
    if (magnus_cache_lru_tail == NULL) return false;
    magnus_cache_release(magnus_cache_lru_tail);
    return true;
}

static magnus_cache_entry_t *
magnus_cache_claim_slot(void)
{
    /* Scans the full physical array (its *_CEILING size), not just the
     * runtime-configured magnus_cache_max_entries -- correct regardless,
     * since magnus_cache_store()'s own eviction loop below already keeps
     * magnus_cache_used_entries under the configured budget before ever
     * reaching this call, so a free slot within that budget always
     * exists somewhere in the full array by the time this runs. */
    for (size_t i = 0; i < MAGNUS_CACHE_MAX_ENTRIES_CEILING; i++) {
        if (!magnus_cache_slots[i].in_use) return &magnus_cache_slots[i];
    }
    return NULL;
}

bool
magnus_cache_normalize_key(const char *host, const char *target,
                           char *out_host, size_t out_host_capacity,
                           char *out_target, size_t out_target_capacity)
{
    char raw_path[MAGNUS_HTTP_NORMALIZED_MAX] = {0};
    char norm_path[MAGNUS_HTTP_NORMALIZED_MAX] = {0};
    size_t host_len = 0;
    size_t raw_path_len = 0;
    const char *raw_query = NULL;
    size_t raw_query_len = 0;
    size_t norm_path_len = 0;
    bool path_has_qmark = false;
    size_t total_len = 0;
    size_t pos = 0;

    if (host == NULL || target == NULL || out_host == NULL
        || out_target == NULL || out_host_capacity == 0
        || out_target_capacity < 2)
        return false;

    /* Host normalization: ASCII case-folding to lowercase only; any
     * explicit port suffix is kept verbatim to stay consistent with
     * MAGNUS_ROUTE_MATCH_HOST (strcasecmp) and preserve port-specific
     * upstream semantics. */
    host_len = strlen(host);
    if (host_len >= out_host_capacity) return false;
    for (size_t i = 0; i < host_len; i++) {
        unsigned char c = (unsigned char) host[i];
        if (c < 0x20 || c == 0x7f) return false;
        /* No (char)c cast of a byte above 0x7f: non-uppercase bytes
         * are copied as the original char, uppercase folds by the
         * checked 'A'..'Z' range. */
        if (c >= 'A' && c <= 'Z') out_host[i] = (char) (c - 'A' + 'a');
        else out_host[i] = host[i];
    }
    out_host[host_len] = '\0';

    /* Split at the raw '?' boundary so only the path portion enters
     * magnus_http_normalize_target() (single-pass percent-decode,
     * duplicate '/' merge, "."/".." resolution, trailing '/' preserved)
     * while the query string rides along verbatim and undecoded.
     * Double-encoded sequences like "%252e%252e" are decoded strictly
     * once to "%2e%2e" and stay literal in the key rather than
     * collapsing into a parent path. */
    raw_path_len = strcspn(target, "?");
    if (raw_path_len == 0) return false;
    if (raw_path_len >= sizeof(raw_path)) return false;
    /* raw_path_len <= strlen(target) dominates the pointer step. */
    if (raw_path_len > strlen(target)) return false;
    raw_query = target + raw_path_len;
    raw_query_len = strlen(raw_query);
    for (size_t i = 0; i < raw_query_len; i++) {
        unsigned char c = (unsigned char) raw_query[i];
        if (c < 0x20 || c == 0x7f) return false;
        /* cycle1831 RT-125 (F3): a raw '#' never reaches a cache key.
         * magnus_http_normalize_target() refuses it for the path portion
         * (and every protocol's dispatch already answered 400 before the
         * cache was consulted at all), but the split above hands the
         * query portion straight through -- so `/a?q=1#x` and `/a?q=1`
         * would otherwise take two slots for one resource. Checked here
         * as well so the key can never depend on a fragment even for a
         * caller that reaches this function without the dispatch gate
         * (tests/fuzz-cache.c, a future direct caller). */
        if (c == '#') return false;
    }

    memcpy(raw_path, target, raw_path_len);
    raw_path[raw_path_len] = '\0';
    if (!magnus_http_normalize_target(raw_path, norm_path, sizeof(norm_path)))
        return false;

    /* If the normalized path itself contains '?' (from a decoded %3F),
     * append 0x1F (unit separator, forbidden in both valid paths and
     * queries) right after the path so "/a%3Fb" ("/a?b\x1f") cannot
     * collide with "/a?b" ("/a?b"), nor "/a%3Fb?c=1" with "/a?b?c=1". */
    norm_path_len = strlen(norm_path);
    if (norm_path_len >= sizeof(norm_path)) return false;
    path_has_qmark = memchr(norm_path, '?', norm_path_len) != NULL;
    /* Explicit pre-checks dominate each addition in flow order. */
    total_len = norm_path_len;
    if (path_has_qmark) {
        if (total_len >= SIZE_MAX) return false;
        total_len += 1;
    }
    if (raw_query_len > SIZE_MAX - total_len) return false;
    total_len += raw_query_len;
    if (total_len >= out_target_capacity) return false;

    if (norm_path_len >= out_target_capacity) return false;
    memcpy(out_target, norm_path, norm_path_len);
    pos = norm_path_len;
    if (path_has_qmark) {
        if (pos >= out_target_capacity) return false;
        out_target[pos] = '\x1f';
        pos += 1;
    }
    if (raw_query_len > 0) {
        if (pos > out_target_capacity) return false;
        if (raw_query_len >= out_target_capacity - pos) return false;
        memcpy(out_target + pos, raw_query, raw_query_len);
        pos += raw_query_len;
    }
    if (pos >= out_target_capacity) return false;
    out_target[pos] = '\0';
    return true;
}

bool
magnus_cache_prepare_invalidation(const char *method, const char *host,
    const char *target, char out_host[256], char out_target[256])
{
    if (method == NULL || host == NULL || target == NULL
        || out_host == NULL || out_target == NULL)
        return false;
    if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0
        || strcmp(method, "OPTIONS") == 0 || strcmp(method, "TRACE") == 0)
        return false;
    /* Match RT-134 admission so a bypassed path cannot evict an alias. */
    return magnus_http_target_is_canonical(target)
        && magnus_cache_normalize_key(host, target, out_host, 256,
                                      out_target, 256);
}

void
magnus_cache_invalidate_normalized(const char *host, const char *target,
    unsigned status)
{
    if (status < 200 || status >= 400) return;
    /* Direct lookup preserves GET hit/miss counters and LRU ordering. */
    magnus_cache_entry_t *entry = magnus_cache_find(host, target,
                                                    magnus_cache_hash(host, target));
    if (entry != NULL) magnus_cache_release(entry);
}

magnus_cache_entry_t *
magnus_cache_lookup_normalized(const char *host, const char *target)
{
    uint64_t hash = 0;
    magnus_cache_entry_t *entry = NULL;
    if (host == NULL || target == NULL) return NULL;
    hash = magnus_cache_hash(host, target);
    entry = magnus_cache_find(host, target, hash);
    if (entry == NULL) {
        magnus_cache_counter_inc(&magnus_cache_misses);
        return NULL;
    }
    magnus_cache_counter_inc(&magnus_cache_hits);
    magnus_cache_lru_unlink(entry);
    magnus_cache_lru_push_front(entry);
    return entry;
}

magnus_cache_entry_t *
magnus_cache_lookup(const char *host, const char *target)
{
    char norm_host[256] = {0};
    char norm_target[256] = {0};
    if (!magnus_cache_normalize_key(host, target, norm_host, sizeof(norm_host),
                                    norm_target, sizeof(norm_target)))
        return NULL;
    return magnus_cache_lookup_normalized(norm_host, norm_target);
}

bool
magnus_cache_entry_is_fresh(const magnus_cache_entry_t *entry, uint64_t now_ms)
{
    return entry != NULL && now_ms < entry->expires_at_ms;
}

bool
magnus_cache_entry_has_validator(const magnus_cache_entry_t *entry)
{
    return entry != NULL
        && (entry->etag[0] != '\0' || entry->last_modified[0] != '\0');
}

unsigned
magnus_cache_entry_status(const magnus_cache_entry_t *entry)
{
    return entry == NULL ? 0 : entry->status;
}

uint64_t
magnus_cache_entry_stored_at_ms(const magnus_cache_entry_t *entry)
{
    return entry == NULL ? 0 : entry->stored_at_ms;
}

void
magnus_cache_entry_data(const magnus_cache_entry_t *entry, const char **headers,
                        size_t *headers_length, const char **body,
                        size_t *body_length, const char **etag,
                        const char **last_modified)
{
    if (headers == NULL || headers_length == NULL || body == NULL
        || body_length == NULL || etag == NULL || last_modified == NULL)
        return;
    if (entry == NULL) {
        *headers = NULL;
        *headers_length = 0;
        *body = NULL;
        *body_length = 0;
        *etag = "";
        *last_modified = "";
        return;
    }
    *headers = entry->headers;
    *headers_length = entry->headers_length;
    *body = entry->body;
    *body_length = entry->body_length;
    *etag = entry->etag;
    *last_modified = entry->last_modified;
}

/* Copies `in`/`in_length` into a freshly malloc'd buffer with any
 * "Content-Length:" line removed (case-insensitive; each line is
 * `Name: value\r\n`, matching exactly what
 * magnus_proxy_sanitize_response_headers() and its h2 analogue both
 * produce) -- the stored headers block must never carry the *original*
 * response's own Content-Length, since a future hit replays this same
 * entry's *stored body*, whose length can differ from nothing here at
 * store time but is always recomputed fresh at serve time regardless
 * (simpler and more robust than trusting the two to always agree, and
 * guards every caller uniformly rather than relying on each one to have
 * already excluded it). Returns NULL (leaving `*out_length` untouched) on
 * allocation failure; `*out_length` may end up smaller than `in_length`
 * whether or not a Content-Length line was actually present. */
static char *
magnus_cache_strip_content_length(const char *in, size_t in_length,
                                  size_t *out_length)
{
    char *out = NULL;
    size_t read_index = 0;
    size_t write_index = 0;
    const size_t content_length_name = sizeof("content-length:") - 1;
    if (out_length == NULL || (in == NULL && in_length > 0)) return NULL;
    if (in_length > SIZE_MAX - 2) return NULL;
    *out_length = 0;
    out = malloc(in_length > 0 ? in_length : 1);
    if (out == NULL) return NULL;
    while (read_index < in_length) {
        size_t line_start = read_index;
        size_t line_length = 0;
        while (read_index + 1 < in_length
               && !(in[read_index] == '\r' && in[read_index + 1] == '\n'))
            read_index++;
        line_length = read_index + 1 < in_length
            ? (read_index - line_start) + 2 : in_length - line_start;
        /* Each subtraction is preceded by its own bound check, in
         * order, so neither can underflow on any path. */
        if (line_start > in_length || write_index > in_length
            || line_length > in_length - line_start
            || line_length > in_length - write_index) {
            free(out);
            out = NULL;
            return NULL;
        }
        if (line_length < content_length_name
            || strncasecmp(in + line_start, "content-length:",
                           content_length_name) != 0) {
            memcpy(out + write_index, in + line_start, line_length);
            write_index += line_length;
        }
        read_index = line_start + line_length;
    }
    *out_length = write_index;
    return out;
}

/* True while storing total_bytes would exceed the entry or byte
 * budget. The byte subtraction is formed only after total_bytes is
 * proven <= the byte budget, so it cannot underflow -- the proof
 * order is in the statements, not in a short-circuit condition. */
static bool
magnus_cache_needs_eviction(size_t total_bytes, bool entries_over)
{
    if (entries_over) return true;
    if (total_bytes > magnus_cache_max_bytes) return true;
    if (magnus_cache_used_bytes > magnus_cache_max_bytes - total_bytes)
        return true;
    return false;
}

void
magnus_cache_store_normalized(const char *host, const char *target,
                              unsigned status, const char *headers_block,
                              size_t headers_block_length, const char *body,
                              size_t body_length, const char *etag,
                              const char *last_modified,
                              const magnus_cache_freshness_t *freshness)
{
    uint64_t hash = 0;
    magnus_cache_entry_t *entry = NULL;
    char *headers_copy = NULL;
    size_t headers_copy_length = 0;
    char *body_copy = NULL;
    size_t total_bytes = 0;

    size_t effective_entry_limit = 0;

    if (host == NULL || target == NULL || freshness == NULL
        || !freshness->cacheable)
        return;
    if ((headers_block == NULL && headers_block_length > 0)
        || (body == NULL && body_length > 0))
        return;
    if (strlen(host) >= sizeof(magnus_cache_slots[0].host)
        || strlen(target) >= sizeof(magnus_cache_slots[0].target))
        return;

    effective_entry_limit = magnus_cache_max_entry_bytes < magnus_cache_max_bytes
        ? magnus_cache_max_entry_bytes : magnus_cache_max_bytes;
    if (body_length > effective_entry_limit) return;

    headers_copy = magnus_cache_strip_content_length(headers_block,
        headers_block_length, &headers_copy_length);
    if (headers_copy == NULL) return;
    if (headers_copy_length > effective_entry_limit
        || body_length > effective_entry_limit - headers_copy_length
        || headers_copy_length > SIZE_MAX - body_length) {
        free(headers_copy);
        headers_copy = NULL;
        return;
    }
    total_bytes = headers_copy_length + body_length;

    if (body_length > 0) {
        body_copy = malloc(body_length);
        if (body_copy == NULL) {
            free(headers_copy);
            headers_copy = NULL;
            return;
        }
        memcpy(body_copy, body, body_length);
    }

    hash = magnus_cache_hash(host, target);
    entry = magnus_cache_find(host, target, hash);
    if (entry != NULL) {
        /* Replacing an existing entry -- free its old storage first so
         * the byte-budget accounting below starts from this entry
         * contributing zero, not double-counting the stale copy. */
        magnus_cache_bytes_sub(entry->headers_length, entry->body_length);
        free(entry->headers);
        entry->headers = NULL;
        free(entry->body);
        entry->body = NULL;
        entry->headers_length = 0;
        entry->body_length = 0;
        magnus_cache_lru_unlink(entry);
        while (magnus_cache_needs_eviction(
                   total_bytes,
                   magnus_cache_used_entries > magnus_cache_max_entries)) {
            if (!magnus_cache_evict_lru()) break;
        }
    } else {
        while (magnus_cache_needs_eviction(
                   total_bytes,
                   magnus_cache_used_entries >= magnus_cache_max_entries)) {
            if (!magnus_cache_evict_lru()) break;
        }
        entry = magnus_cache_claim_slot();
        if (entry == NULL) {
            free(headers_copy);
            headers_copy = NULL; /* pathological: every slot in_use but
                                  * eviction still could not free one
                                  * (should not happen -- used_entries is
                                  * kept in lockstep with in_use slots --
                                  * declined defensively) */
            free(body_copy);
            body_copy = NULL;
            return;
        }
        entry->in_use = true;
        entry->hash = hash;
        /* RT-154: both keys used to be copied with strcpy(), relying on
         * the strlen() guard near the top of this function for their
         * safety. The guard stays (it still declines an over-long key
         * before anything is allocated), but the copies now carry the
         * destination capacity themselves. The failure arm is therefore
         * unreachable; it releases the slot and the two buffers rather
         * than leaving a half-populated entry linked into the table. */
        if (!magnus_strcopy(entry->host, sizeof(entry->host), host)
            || !magnus_strcopy(entry->target, sizeof(entry->target),
                               target)) {
            entry->in_use = false;
            free(headers_copy);
            free(body_copy);
            return;
        }
        if (magnus_cache_used_entries < magnus_cache_entries_ceiling)
            magnus_cache_used_entries = magnus_cache_used_entries + 1;
        magnus_cache_hash_insert(entry);
    }

    entry->status = status;
    entry->headers = headers_copy;
    entry->headers_length = headers_copy_length;
    entry->body = body_copy;
    entry->body_length = body_length;
    /* RT-154: strncpy() with a hand-written terminator, twice. Both
     * validators are stored truncated-if-too-long by design, which is
     * exactly magnus_strcopy_trunc()'s contract; it also maps a NULL
     * source to the empty string on its own, so the ternaries that used
     * to do that are gone. Stored bytes are unchanged -- except that
     * the tail of each field is no longer NUL-padded, which nothing
     * reads (both are used only as C strings). */
    magnus_strcopy_trunc(entry->etag, sizeof(entry->etag), etag);
    magnus_strcopy_trunc(entry->last_modified, sizeof(entry->last_modified),
                         last_modified);
    entry->stored_at_ms = magnus_cache_now_ms();
    entry->expires_at_ms = freshness->expires_at_ms;
    if (magnus_cache_used_bytes > SIZE_MAX - total_bytes)
        magnus_cache_used_bytes = SIZE_MAX;
    else
        magnus_cache_used_bytes = magnus_cache_used_bytes + total_bytes;
    magnus_cache_lru_push_front(entry);
}

void
magnus_cache_store(const char *host, const char *target, unsigned status,
                   const char *headers_block, size_t headers_block_length,
                   const char *body, size_t body_length, const char *etag,
                   const char *last_modified,
                   const magnus_cache_freshness_t *freshness)
{
    char norm_host[256] = {0};
    char norm_target[256] = {0};
    if (freshness == NULL || !freshness->cacheable) return;
    if (!magnus_cache_normalize_key(host, target, norm_host, sizeof(norm_host),
                                    norm_target, sizeof(norm_target)))
        return;
    magnus_cache_store_normalized(norm_host, norm_target, status, headers_block,
                                  headers_block_length, body, body_length, etag,
                                  last_modified, freshness);
}

void
magnus_cache_revalidated(magnus_cache_entry_t *entry,
                         const magnus_cache_freshness_t *freshness)
{
    if (entry == NULL || freshness == NULL) return;
    entry->stored_at_ms = magnus_cache_now_ms();
    entry->expires_at_ms = freshness->cacheable ? freshness->expires_at_ms
                                                : entry->stored_at_ms;
    magnus_cache_counter_inc(&magnus_cache_revalidations);
}

void
magnus_cache_expire_sweep(uint64_t now_ms)
{
    for (size_t i = 0; i < MAGNUS_CACHE_MAX_ENTRIES_CEILING; i++) {
        magnus_cache_entry_t *entry = &magnus_cache_slots[i];
        if (entry->in_use && now_ms >= entry->expires_at_ms
            && !magnus_cache_entry_has_validator(entry)) {
            /* An expired entry with no validator can never be usefully
             * revalidated (nothing to send as If-None-Match/If-Modified-
             * Since) -- it is a pure miss on every future lookup anyway,
             * so freeing it now is strictly better than waiting for LRU
             * pressure to get around to it. An expired entry that *does*
             * carry a validator is left alone: it is still useful (a
             * revalidation can turn it back into a cheap hit), so only
             * LRU eviction under real memory pressure should reclaim it. */
            magnus_cache_release(entry);
        }
    }
}

void
magnus_cache_purge_all(void)
{
    for (size_t i = 0; i < MAGNUS_CACHE_MAX_ENTRIES_CEILING; i++) {
        if (magnus_cache_slots[i].in_use) magnus_cache_release(&magnus_cache_slots[i]);
    }
}

uint64_t magnus_cache_hits_total(void) { return magnus_cache_hits; }
uint64_t magnus_cache_misses_total(void) { return magnus_cache_misses; }
uint64_t magnus_cache_revalidated_total(void) { return magnus_cache_revalidations; }
size_t magnus_cache_entries_count(void) { return magnus_cache_used_entries; }
size_t magnus_cache_bytes_used(void) { return magnus_cache_used_bytes; }

/* ---- Cache-Control / Expires / Vary parsing ---- */

/* Case-insensitive token match for one Cache-Control directive name at
 * `cursor`, which must be followed by `,`, `=`, whitespace, or the string
 * end (so "no-cache" does not spuriously match a hypothetical "no-cache-
 * extended" directive). */
static bool
magnus_cache_control_token_is(const char *cursor, size_t remaining,
                              const char *name)
{
    size_t name_length = 0;
    if (cursor == NULL || name == NULL) return false;
    name_length = strlen(name);
    if (name_length > remaining) return false;
    if (strncasecmp(cursor, name, name_length) != 0) return false;
    if (name_length == remaining) return true;
    if (name_length >= remaining) return false;
    char next = cursor[name_length];
    return next == ',' || next == '=' || next == ' ' || next == '\t';
}

/* Strict RFC 9111 1.2.2 delta-seconds parser (1*DIGIT, optionally wrapped
 * in double quotes per RFC 9111 5.2.1). Rejects leading whitespace, signs
 * ('+' or '-'), empty values, and trailing non-digit characters (e.g.
 * "60abc"). Saturates pure-digit overflow at UINT64_MAX. */
static bool
magnus_cache_parse_delta_seconds(const char *value, size_t length,
                                 uint64_t *out)
{
    uint64_t acc = 0;
    if (value == NULL || out == NULL) return false;
    while (length > 0) {
        if (value[length - 1] != ' ' && value[length - 1] != '\t')
            break;
        length--;
    }
    if (length >= 2 && value[0] == '"' && value[length - 1] == '"') {
        value++;
        length -= 2;
    }
    if (length == 0) return false;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char) value[i];
        uint64_t digit = 0;
        if (c < '0' || c > '9') return false;
        digit = (uint64_t) (c - '0');
        if (digit > 9) return false;
        /* Saturating multiply-add with the bound proven before the
         * arithmetic: acc*10+digit is formed only when acc is below
         * UINT64_MAX/10, or equal to it with digit <= the final
         * digit of UINT64_MAX. */
        if (acc > UINT64_MAX / 10
            || (acc == UINT64_MAX / 10 && digit > UINT64_MAX % 10))
            acc = UINT64_MAX;
        else
            acc = acc * 10 + digit;
    }
    *out = acc;
    return true;
}

/* Parses a Cache-Control header value's comma-separated directives
 * (respecting quoted-string values so a comma inside `ext="a, max-age=60"`
 * never fabricates a directive). Tracks `no-store`, `no-cache`, `private`,
 * `s-maxage` (shared-cache override per RFC 9111 5.2.2.10), and `max-age`.
 * Unrecognized directives (public, must-revalidate, stale-while-revalidate,
 * immutable, ...) are silently skipped; malformed `max-age=`/`s-maxage=`
 * values latch an invalid flag so the caller fails closed rather than
 * falling back to a longer lifetime. */
static void
magnus_cache_parse_control(const char *value, bool *no_store, bool *no_cache,
                           bool *private_flag, bool *has_s_maxage,
                           uint64_t *s_maxage_seconds, bool *invalid_s_maxage,
                           bool *has_max_age, uint64_t *max_age_seconds,
                           bool *invalid_max_age)
{
    const char *cursor = value;
    if (no_store == NULL || no_cache == NULL || private_flag == NULL
        || has_s_maxage == NULL || s_maxage_seconds == NULL
        || invalid_s_maxage == NULL || has_max_age == NULL
        || max_age_seconds == NULL || invalid_max_age == NULL)
        return;
    *no_store = false;
    *no_cache = false;
    *private_flag = false;
    *has_s_maxage = false;
    *s_maxage_seconds = 0;
    *invalid_s_maxage = false;
    *has_max_age = false;
    *max_age_seconds = 0;
    *invalid_max_age = false;
    if (value == NULL) return;

    while (*cursor != '\0') {
        size_t remaining = 0;
        bool in_quotes = false;
        bool saw_eq = false;
        bool saw_quoted = false;
        bool quote_closed = false;
        while (*cursor == ' ' || *cursor == '\t' || *cursor == ',') cursor++;
        if (*cursor == '\0') break;
        {
            /* Directive scan bounded by the measured length, so
             * cursor[remaining], cursor[remaining + 1] and the
             * remaining += 2 escape step are all provably inside
             * the string (remaining never exceeds cursor_length). */
            size_t cursor_length = strlen(cursor);
            while (remaining < cursor_length) {
                char c = cursor[remaining];
                if (in_quotes) {
                    if (c == '\\' && remaining + 1 < cursor_length) {
                        remaining += 2;
                        continue;
                    }
                    if (c == '"') {
                        in_quotes = false;
                        quote_closed = true;
                    }
                } else {
                    if (c == ',') break;
                    if (quote_closed) {
                        /* RFC 9110 5.6.4 / RFC 9111 5.2: after a quoted-string
                         * parameter closes, only OWS may precede ',' or end of
                         * field. Non-OWS trailing text (e.g. `ext="a, no-store,
                         * b="c` where two malformed quotes cancel out) fails
                         * closed rather than swallowing directives. */
                        if (c != ' ' && c != '\t') {
                            *no_store = true;
                            return;
                        }
                    } else if (c == '=') {
                        /* RFC 9111 5.2 / RFC 9110 5.6.2: a directive contains at
                         * most one '=' outside quotes; a second '=' (such as
                         * `ext=a="b, no-store"` or `ext=="b, private"`) is
                         * malformed and must fail closed rather than entering
                         * quoted-string mode and swallowing trailing directives. */
                        if (saw_eq) {
                            *no_store = true;
                            return;
                        }
                        saw_eq = true;
                    } else if (c == '"') {
                        /* A quoted-string may only open immediately after '='
                         * and at most once per directive. */
                        if (!saw_eq || saw_quoted || remaining == 0) {
                            *no_store = true;
                            return;
                        }
                        if (cursor[remaining - 1] != '=') {
                            *no_store = true;
                            return;
                        }
                        in_quotes = true;
                        saw_quoted = true;
                    }
                }
                remaining++;
            }
        }
        /* RFC 9110 5.6.4: an unterminated quoted-string in Cache-Control
         * (including one spanning a comma-merged second Cache-Control
         * header field) would swallow trailing no-store/private/s-maxage=0
         * directives if ignored. Fail closed instead. */
        if (in_quotes) {
            *no_store = true;
            return;
        }

        if (magnus_cache_control_token_is(cursor, remaining, "no-store")) {
            *no_store = true;
        } else if (magnus_cache_control_token_is(cursor, remaining, "no-cache")) {
            *no_cache = true;
        } else if (magnus_cache_control_token_is(cursor, remaining, "private")) {
            *private_flag = true;
        } else if (magnus_cache_control_token_is(cursor, remaining,
                                                 "s-maxage")) {
            uint64_t parsed = 0;
            bool parsed_ok = false;
            if (remaining >= 9 && cursor[8] == '=')
                parsed_ok = magnus_cache_parse_delta_seconds(
                    cursor + 9, remaining - 9, &parsed);
            if (parsed_ok) {
                if (!*has_s_maxage || parsed < *s_maxage_seconds)
                    *s_maxage_seconds = parsed;
                *has_s_maxage = true;
            } else {
                *invalid_s_maxage = true;
            }
        } else if (magnus_cache_control_token_is(cursor, remaining,
                                                 "max-age")) {
            uint64_t parsed = 0;
            bool parsed_ok = false;
            if (remaining >= 8 && cursor[7] == '=')
                parsed_ok = magnus_cache_parse_delta_seconds(
                    cursor + 8, remaining - 8, &parsed);
            if (parsed_ok) {
                if (!*has_max_age || parsed < *max_age_seconds)
                    *max_age_seconds = parsed;
                *has_max_age = true;
            } else {
                *invalid_max_age = true;
            }
        }
        cursor += remaining;
    }
}

/* Parses an RFC 7231 IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT" -- the
 * only format RFC 7231 permits a sender to generate, though two obsolete
 * ones are still listed for a recipient to accept) into a UTC epoch
 * second count. Tries the two additionally-still-seen obsolete formats
 * (RFC 850 and asctime) as a fallback since accepting them costs nothing
 * and real-world Expires/Last-Modified headers occasionally still use
 * them. Returns false if none match. */
static bool
magnus_cache_parse_http_date(const char *value, time_t *out)
{
    struct tm parsed = {0};
    static const char *const formats[] = {
        "%a, %d %b %Y %H:%M:%S GMT",  /* IMF-fixdate (RFC 7231 preferred) */
        "%A, %d-%b-%y %H:%M:%S GMT",  /* RFC 850 (obsolete) */
        "%a %b %e %H:%M:%S %Y",       /* asctime() (obsolete) */
        NULL,
    };
    if (value == NULL || out == NULL) return false;
    for (size_t i = 0; formats[i] != NULL; i++) {
        memset(&parsed, 0, sizeof(parsed));
        if (strptime(value, formats[i], &parsed) != NULL) {
            time_t when = timegm(&parsed);
            if (when != (time_t) -1) {
                *out = when;
                return true;
            }
        }
    }
    return false;
}

/* True only if `vary` names no variation axis at all -- it is NULL,
 * empty, or (after trimming) a list of nothing but separators. ANY
 * named field, including "*" and including "Accept-Encoding", makes the
 * response uncacheable.
 *
 * cycle1831 RT-125 (F4). This cache's key is exactly (normalized host,
 * normalized target) -- magnus_cache_normalize_key() above -- and has no
 * variant dimension whatsoever. RFC 9111 4.1 only permits reusing a
 * stored response for a request whose listed header fields match those
 * of the request the response was stored for; with no secondary key
 * there is nothing to match on, so storing a response that *declares* a
 * variation axis and then serving it to every later request on that same
 * primary key is incorrect by construction, whichever axis it is.
 *
 * "Accept-Encoding" used to be admitted here on the argument that
 * magnus_proxy_pick_and_start()'s outbound request never sends an
 * Accept-Encoding, so only the identity variant can ever be stored and
 * the axis is therefore degenerate. Measured on 2.68.0 the stored body
 * was indeed always identity -- but the premise is an invariant of a
 * *different* module, which the cache cannot see and does not re-check,
 * and the stored entry still replays the upstream's own
 * `Vary: Accept-Encoding` to clients that negotiated nothing. That is
 * the defect as filed: this cache hands a downstream shared cache a
 * response keyed on an axis Magnus itself never keyed on, and the day
 * the proxy starts negotiating an upstream encoding the degenerate axis
 * silently stops being degenerate while nothing here changes. Failing
 * closed on every axis removes both the cross-module coupling and the
 * inconsistency in one rule.
 *
 * Deliberately a pure tightening, so nothing that already fails closed
 * can be loosened by it:
 *
 *   - `Vary: *` (RFC 9111 4.1: never matches) stayed uncacheable, and
 *     still is -- it is just no longer a special case, only a field name
 *     like any other.
 *   - CACHE-04 (`Cache-Control: private`, `Vary: Authorization`,
 *     `Vary: Cookie` never cached; tests/test-pentest.sh) is reached by
 *     exactly the same `return` as before, on the same inputs.
 *   - magnus_proxy_sanitize_response()'s overflow policy (a Vary value
 *     longer than the 127-byte field fails closed to the literal "*")
 *     keeps working unchanged, since "*" is still refused.
 *
 * Note the one Vary Magnus emits itself -- `Vary: Accept-Encoding`
 * alongside Content-Encoding when it compresses a response -- is written
 * *after* magnus_proxy_sanitize_response()'s cacheable prefix ends and
 * is never part of a stored entry (a compressed response is never stored
 * at all; see magnus_proxy.h's own out_cacheable_prefix_length
 * contract), so this rule only ever sees an upstream-supplied Vary. */
static bool
magnus_cache_vary_ok(const char *vary)
{
    const char *cursor = NULL;
    if (vary == NULL || vary[0] == '\0') return true;
    for (cursor = vary; *cursor != '\0'; cursor++) {
        if (*cursor != ' ' && *cursor != '\t' && *cursor != ',') return false;
    }
    return true;
}

void
magnus_cache_compute_freshness(const char *cache_control, const char *expires,
                               const char *vary, bool has_set_cookie,
                               uint64_t now_ms, magnus_cache_freshness_t *out)
{
    bool no_store = false;
    bool no_cache = false;
    bool private_flag = false;
    bool has_s_maxage = false;
    bool invalid_s_maxage = false;
    bool has_max_age = false;
    bool invalid_max_age = false;
    uint64_t s_maxage_seconds = 0;
    uint64_t max_age_seconds = 0;

    if (out == NULL) return;
    out->cacheable = false;
    out->expires_at_ms = 0;

    if (has_set_cookie) return;
    if (!magnus_cache_vary_ok(vary)) return;

    magnus_cache_parse_control(cache_control, &no_store, &no_cache,
                               &private_flag, &has_s_maxage,
                               &s_maxage_seconds, &invalid_s_maxage,
                               &has_max_age, &max_age_seconds,
                               &invalid_max_age);
    if (no_store || private_flag) return;
    if (invalid_s_maxage || (!has_s_maxage && invalid_max_age)) return;

    if (has_s_maxage || has_max_age) {
        /* RFC 9111 5.2.2.10: for a shared cache, s-maxage overrides both
         * max-age and Expires. */
        uint64_t clamped = has_s_maxage ? s_maxage_seconds : max_age_seconds;
        out->cacheable = true;
        /* clamped*1000 + now_ms is formed only when clamped <=
         * (UINT64_MAX - now_ms)/1000, which bounds the product by
         * UINT64_MAX - now_ms before either operation happens. */
        if (clamped > (UINT64_MAX - now_ms) / 1000)
            out->expires_at_ms = UINT64_MAX;
        else
            out->expires_at_ms = now_ms + clamped * 1000;
    } else if (expires != NULL && expires[0] != '\0') {
        time_t when = 0;
        if (!magnus_cache_parse_http_date(expires, &when)) return;
        {
            /* Expires is a wall-clock (CLOCK_REALTIME) deadline, but
             * every *_ms field in this module is on magnus_cache_now_ms()'s
             * CLOCK_MONOTONIC timeline -- the two are not comparable
             * directly (CLOCK_MONOTONIC's own epoch is arbitrary, not
             * 1970-01-01), so the wall-clock deadline is first converted
             * into "how far from wall-clock now" and that same delta is
             * then applied to the monotonic `now_ms` this call already
             * received, landing on the monotonic-timeline equivalent
             * deadline. Clamp past deadlines at 0 (never underflow
             * uint64_t into the far future when -delta_ms > now_ms, e.g.
             * Expires in 1970/1994 on a freshly booted host) and saturate
             * far-future deadlines at UINT64_MAX. */
            out->cacheable = true;
            if (when <= 0) {
                out->expires_at_ms = 0;
            } else if (when > (time_t) (INT64_MAX / 1000)) {
                /* Range-checked before the unsigned downcast/multiply:
                 * `when` is a positive time_t here, so the cast below
                 * cannot wrap and the *1000 cannot overflow. */
                out->expires_at_ms = UINT64_MAX;
            } else {
                uint64_t expires_wall_ms = (uint64_t) when * 1000;
                uint64_t now_wall_ms = magnus_cache_wall_now_ms();
                if (expires_wall_ms <= now_wall_ms) {
                    uint64_t past_ms = now_wall_ms - expires_wall_ms;
                    out->expires_at_ms = past_ms >= now_ms
                        ? 0 : now_ms - past_ms;
                } else {
                    uint64_t future_ms = expires_wall_ms - now_wall_ms;
                    out->expires_at_ms = future_ms >= UINT64_MAX - now_ms
                        ? UINT64_MAX : now_ms + future_ms;
                }
            }
        }
    }
    /* else: no explicit freshness signal at all -- this increment
     * deliberately does not fall back to heuristic freshness (e.g. a
     * fraction of Last-Modified's own age, the way some caches do), so
     * this stays uncacheable. */

    /* no-cache does not forbid *storing* the response -- it means "never
     * serve this from cache without revalidating first," which this
     * module implements simply by never treating it as fresh: pretending
     * it is already expired, right from the moment it is stored, forces
     * every future hit through the revalidation path instead of a
     * straight serve-from-cache. Still real savings over an outright
     * miss whenever a validator is present (no full body re-fetch), and
     * correct either way. */
    if (out->cacheable && no_cache) out->expires_at_ms = now_ms;
}
