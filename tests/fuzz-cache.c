/* Mutation-based fuzz driver for magnus_cache: exercises cache key
 * normalization (magnus_cache_normalize_key), HTTP cacheability and
 * freshness header parsing (magnus_cache_compute_freshness: Cache-Control,
 * Expires, Vary), Content-Length stripping, and store/lookup/replace/
 * revalidation/eviction/sweep lifecycle invariants under a tight budget.
 *
 * Seeded and deterministic (fixed seed unless MAGNUS_FUZZ_SEED is set);
 * iteration count defaults to MAGNUS_FUZZ_ITERATIONS for fast `make test`
 * runs and can be raised via MAGNUS_FUZZ_ITERATIONS for long ASan+UBSan
 * campaigns. */

#include "magnus_cache.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAGNUS_FUZZ_ITERATIONS 100000
#define MAGNUS_FUZZ_MAX_FIELD 320
#define MAGNUS_FUZZ_MAX_ENTRIES 16
#define MAGNUS_FUZZ_MAX_BYTES 4096
#define MAGNUS_FUZZ_MAX_ENTRY_BYTES 2048

static const char *const magnus_fuzz_hosts[] = {
    "example.com",
    "Example.COM:8443",
    "API.LOCAL:80",
    "",
    "a",
    "bad\r\nhost",
    "host\x7f.example",
};

static const char *const magnus_fuzz_targets[] = {
    "/a/b/c?x=1&y=2",
    "/a/../%61//x?k=1",
    "/a/%252e%252e/x",
    "/a%3Fb?c=1",
    "/a?b?c=1",
    "/dir/sub/%2e%2e",
    "/%zz/bad",
    "/../escape",
    "///",
    "/",
    "relative",
    "",
};

static const char *const magnus_fuzz_cc[] = {
    "max-age=60",
    "public, max-age=3600, must-revalidate",
    "max-age=0, no-cache",
    "max-age=60, no-store",
    "private, max-age=120",
    "max-age=-10",
    "max-age=9223372036854775807",
    "max-age=18446744073709552",
    "max-age=10, max-age=60",
    "max-age=",
    "max-age=60abc",
    "max-age=+60",
    "max-age=\"45\"",
    "max-age=3600, s-maxage=0",
    "s-maxage=10, s-maxage=60",
    "x-note=\"a, max-age=3600\"",
    "max-age=0, stale-while-revalidate=60",
    "no-cache-extended, max-age=30",
    "",
};

static const char *const magnus_fuzz_expires[] = {
    "Sun, 06 Nov 1994 08:49:37 GMT",
    "Thu, 01 Jan 1970 00:00:00 GMT",
    "Sunday, 06-Nov-94 08:49:37 GMT",
    "Sun Nov  6 08:49:37 1994",
    "Wed, 31 Dec 2098 23:59:59 GMT",
    "0",
    "-1",
    "not-a-date",
    "",
};

static const char *const magnus_fuzz_vary[] = {
    "Accept-Encoding",
    "accept-encoding, Accept-Encoding",
    "*",
    "Cookie, Accept-Encoding",
    "Accept-Encoding, Origin",
    "  , , ",
    "",
};

static const char *const magnus_fuzz_headers[] = {
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 99\r\n",
    "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nX-Test: 1\r\n",
    "HTTP/1.1 200 OK\r\nX-A: 1\r\nX-B: 2\r\n",
    "HTTP/1.1 200 OK\r\n",
    "Content-Length: 123",
    "",
};

static uint32_t magnus_fuzz_state;

static uint32_t
magnus_fuzz_rand(void)
{
    magnus_fuzz_state ^= magnus_fuzz_state << 13;
    magnus_fuzz_state ^= magnus_fuzz_state >> 17;
    magnus_fuzz_state ^= magnus_fuzz_state << 5;
    return magnus_fuzz_state;
}

static void
magnus_fuzz_mutate(char *buffer, size_t *length, size_t capacity)
{
    if (buffer == NULL || length == NULL || capacity == 0) return;
    if (*length > capacity) *length = capacity;
    unsigned operation = magnus_fuzz_rand() % 6;
    switch (operation) {
    case 0: /* flip a bit */
        if (*length > 0) {
            size_t index = magnus_fuzz_rand() % *length;
            buffer[index] ^= (char) (1u << (magnus_fuzz_rand() % 8));
        }
        break;
    case 1: /* insert interesting delimiter/escape byte */
        if (*length + 1 < capacity) {
            static const char interesting[] = "/.?%&;=,: \t\r\n%-09aZfF\x1f\x7f";
            size_t index = magnus_fuzz_rand() % (*length + 1);
            memmove(buffer + index + 1, buffer + index, *length - index);
            buffer[index] = interesting[magnus_fuzz_rand()
                                        % (sizeof(interesting) - 1)];
            (*length)++;
        }
        break;
    case 2: /* insert random byte */
        if (*length + 1 < capacity) {
            size_t index = magnus_fuzz_rand() % (*length + 1);
            memmove(buffer + index + 1, buffer + index, *length - index);
            buffer[index] = (char) (magnus_fuzz_rand() % 256);
            (*length)++;
        }
        break;
    case 3: /* delete a byte */
        if (*length > 0) {
            size_t index = magnus_fuzz_rand() % *length;
            memmove(buffer + index, buffer + index + 1, *length - index - 1);
            (*length)--;
        }
        break;
    case 4: /* truncate */
        if (*length > 0) *length = magnus_fuzz_rand() % *length;
        break;
    case 5: /* duplicate */
        if (*length > 0 && *length * 2 < capacity) {
            memcpy(buffer + *length, buffer, *length);
            *length *= 2;
        }
        break;
    default:
        abort();
    }
}

static size_t
magnus_fuzz_pick(char *out, size_t capacity, const char *const *seeds,
                 size_t seed_count)
{
    const char *seed = seeds[magnus_fuzz_rand() % seed_count];
    size_t length = strlen(seed);
    unsigned mutations = magnus_fuzz_rand() % 5;

    if (length >= capacity) length = capacity - 1;
    memcpy(out, seed, length);
    for (unsigned m = 0; m < mutations; m++)
        magnus_fuzz_mutate(out, &length, capacity);
    if (length >= capacity) length = capacity - 1;
    out[length] = '\0';
    return length;
}

int
main(void)
{
    unsigned long has_validator = 0;
    unsigned long is_fresh = 0;
    uint64_t last_stamp = 0;
    const char *seed_env = secure_getenv("MAGNUS_FUZZ_SEED");
    const char *iterations_env = secure_getenv("MAGNUS_FUZZ_ITERATIONS");
    unsigned long iterations;

    magnus_fuzz_state = seed_env != NULL ? (uint32_t) strtoul(seed_env, NULL, 10)
                                         : 0x6b43a9b5u;
    if (magnus_fuzz_state == 0) magnus_fuzz_state = 1;
    iterations = iterations_env != NULL
        ? strtoul(iterations_env, NULL, 10) : MAGNUS_FUZZ_ITERATIONS;

    magnus_cache_configure(MAGNUS_FUZZ_MAX_ENTRIES, MAGNUS_FUZZ_MAX_BYTES,
                           MAGNUS_FUZZ_MAX_ENTRY_BYTES);

    for (unsigned long iteration = 0; iteration < iterations; iteration++) {
        char host[MAGNUS_FUZZ_MAX_FIELD];
        char target[MAGNUS_FUZZ_MAX_FIELD];
        char norm_host[256];
        char norm_target[256];
        char cc[MAGNUS_FUZZ_MAX_FIELD];
        char expires[128];
        char vary[128];
        char hdr[MAGNUS_FUZZ_MAX_FIELD];
        char body[256];
        magnus_cache_freshness_t freshness;
        uint64_t now_ms;
        size_t hdr_len;
        size_t body_len;

        if (magnus_fuzz_pick(host, sizeof(host), magnus_fuzz_hosts,
                                7) >= sizeof(host)) abort();
        if (magnus_fuzz_pick(target, sizeof(target), magnus_fuzz_targets,
                                12) >= sizeof(target)) abort();
        if (magnus_fuzz_pick(cc, sizeof(cc), magnus_fuzz_cc,
                                19) >= sizeof(cc)) abort();
        if (magnus_fuzz_pick(expires, sizeof(expires), magnus_fuzz_expires,
                                9) >= sizeof(expires)) abort();
        if (magnus_fuzz_pick(vary, sizeof(vary), magnus_fuzz_vary,
                                7) >= sizeof(vary)) abort();

        /* Exercise both small monotonic uptimes and large/near-UINT64_MAX
         * timestamps so wraparound bugs surface immediately. */
        switch (magnus_fuzz_rand() % 4) {
        case 0: now_ms = magnus_fuzz_rand() % 100000u; break;
        case 1: now_ms = 1000000000ULL + (magnus_fuzz_rand() % 1000000u); break;
        case 2: now_ms = UINT64_MAX - (magnus_fuzz_rand() % 65536u); break;
        default: now_ms = 0; break;
        }

        magnus_cache_compute_freshness(
            (magnus_fuzz_rand() % 5 == 0) ? NULL : cc,
            (magnus_fuzz_rand() % 3 == 0) ? NULL : expires,
            (magnus_fuzz_rand() % 3 == 0) ? NULL : vary,
            (magnus_fuzz_rand() % 8 == 0), now_ms, &freshness);

        /* Also fuzz key normalization with varying output capacities. */
        {
            size_t hcap = (magnus_fuzz_rand() % 8 == 0)
                ? (magnus_fuzz_rand() % 16) : sizeof(norm_host);
            size_t tcap = (magnus_fuzz_rand() % 8 == 0)
                ? (magnus_fuzz_rand() % 16) : sizeof(norm_target);
            bool normalized = magnus_cache_normalize_key(host, target, norm_host, hcap,
                                              norm_target, tcap);
            if (normalized && (memchr(norm_host, 0, hcap) == NULL
                || memchr(norm_target, 0, tcap) == NULL)) abort();
        }

        /* Drive store / lookup / revalidation / eviction / sweep. */
        hdr_len = magnus_fuzz_pick(hdr, sizeof(hdr), magnus_fuzz_headers,
                                   6);
        body_len = magnus_fuzz_rand() % sizeof(body);
        memset(body, (int) (magnus_fuzz_rand() & 0xff), body_len);

        if (freshness.cacheable) {
            magnus_cache_store(host, target, 200, hdr, hdr_len, body, body_len,
                               (magnus_fuzz_rand() % 2 == 0) ? "\"e\"" : NULL,
                               (magnus_fuzz_rand() % 4 == 0) ? expires : NULL,
                               &freshness);
        }

        {
            magnus_cache_entry_t *entry = magnus_cache_lookup(host, target);
            if (entry != NULL) {
                const char *eh, *eb, *et, *lm;
                size_t ehl, ebl;
                magnus_cache_entry_data(entry, &eh, &ehl, &eb, &ebl, &et, &lm);
                if (magnus_cache_entry_is_fresh(entry, now_ms)) is_fresh++;
                if (magnus_cache_entry_has_validator(entry)) has_validator++;
                if (magnus_cache_entry_status(entry) != 200) abort();
                last_stamp = magnus_cache_entry_stored_at_ms(entry);
                if (magnus_fuzz_rand() % 4 == 0)
                    magnus_cache_revalidated(entry, &freshness);
            }
        }

        if ((iteration & 63u) == 0)
            magnus_cache_expire_sweep(now_ms + 1000);
        if ((iteration & 1023u) == 0)
            magnus_cache_purge_all();

        assert(magnus_cache_entries_count() <= MAGNUS_FUZZ_MAX_ENTRIES);
        assert(magnus_cache_bytes_used() <= MAGNUS_FUZZ_MAX_BYTES);
    }

    magnus_cache_purge_all();
    assert(magnus_cache_entries_count() == 0);
    assert(magnus_cache_bytes_used() == 0);

    if (printf("has_validator=%lu is_fresh=%lu last_stamp=%llu\n",
               has_validator, is_fresh, (unsigned long long) last_stamp) < 0) abort();
    assert(printf("fuzz-cache: %lu iterations, no crash\n", iterations) >= 0);
    return 0;
}
