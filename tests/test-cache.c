#include "magnus_cache.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

int
main(void)
{
    magnus_cache_freshness_t f;
    uint64_t now = magnus_cache_now_ms();

    /* No explicit freshness signal at all -- not cacheable, no heuristic
     * fallback in this increment. */
    magnus_cache_compute_freshness(NULL, NULL, NULL, false, now, &f);
    assert(!f.cacheable);

    /* max-age. */
    magnus_cache_compute_freshness("max-age=60", NULL, NULL, false, now, &f);
    assert(f.cacheable);
    assert(f.expires_at_ms >= now + 59000 && f.expires_at_ms <= now + 61000);

    /* no-store/private/Set-Cookie each override an explicit max-age. */
    magnus_cache_compute_freshness("max-age=60, no-store", NULL, NULL, false,
                                   now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("private, max-age=60", NULL, NULL, false,
                                   now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL, NULL, true, now, &f);
    assert(!f.cacheable);

    /* cycle1831 RT-125 (F4): ANY non-empty Vary is uncacheable -- this
     * cache keys on (host, target) alone and has no secondary key to
     * match a variation axis against (RFC 9111 4.1). Accept-Encoding was
     * admitted here before 2.68.0 as a "degenerate" axis (Magnus's own
     * upstream request never negotiates one) and is now refused like any
     * other field name: the degeneracy was an invariant of a different
     * module, and the stored entry still replayed `Vary: Accept-Encoding`
     * to clients that negotiated nothing. A Vary made of nothing but
     * separators names no axis and stays cacheable. */
    magnus_cache_compute_freshness("max-age=60", NULL, "Accept-Encoding",
                                   false, now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL, "accept-encoding",
                                   false, now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL, " Accept-Encoding ",
                                   false, now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL, "Cookie", false, now,
                                   &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL, "Accept-Language",
                                   false, now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL, "", false, now, &f);
    assert(f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL, " , \t", false, now,
                                   &f);
    assert(f.cacheable);

    /* Cycle 1031 M-4: merged multi-header Cache-Control and Vary rules. */
    magnus_cache_compute_freshness("no-store, max-age=60", NULL, NULL, false,
                                   now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60, private", NULL, NULL, false,
                                   now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60, max-age=10", NULL, NULL, false,
                                   now, &f);
    assert(f.cacheable);
    assert(f.expires_at_ms >= now + 9000 && f.expires_at_ms <= now + 11000);
    magnus_cache_compute_freshness("max-age=10, max-age=60", NULL, NULL, false,
                                   now, &f);
    assert(f.cacheable);
    assert(f.expires_at_ms >= now + 9000 && f.expires_at_ms <= now + 11000);
    magnus_cache_compute_freshness("max-age=60", NULL,
                                   "Accept-Encoding, Accept-Encoding", false,
                                   now, &f);
    assert(!f.cacheable);
    /* RT-125 negative control on the tightening's own direction: the
     * spellings that were already refused before 2.68.0 are refused by
     * exactly the same return now -- `Vary: *` (RFC 9111 4.1 "never
     * matches", and magnus_proxy_sanitize_response()'s own fail-closed
     * value for an over-long Vary) and the CACHE-04 pair. */
    magnus_cache_compute_freshness("max-age=60", NULL, "*", false, now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL, "*, Accept-Encoding",
                                   false, now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL, "Accept-Encoding, *",
                                   false, now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL,
                                   "Cookie, Accept-Encoding", false, now, &f);
    assert(!f.cacheable);
    magnus_cache_compute_freshness("max-age=60", NULL, "Authorization", false,
                                   now, &f);
    assert(!f.cacheable);

    /* Expires (future and past), converted from wall-clock to this
     * module's own monotonic timeline. */
    {
        time_t future = time(NULL) + 120;
        struct tm gmt;
        char buf[64];
        gmtime_r(&future, &gmt);
        strftime(buf, sizeof(buf), "%a, %d %b %Y %H:%M:%S GMT", &gmt);
        magnus_cache_compute_freshness(NULL, buf, NULL, false, now, &f);
        assert(f.cacheable);
        assert(f.expires_at_ms > now);
    }
    {
        time_t past = time(NULL) - 120;
        struct tm gmt;
        char buf[64];
        gmtime_r(&past, &gmt);
        strftime(buf, sizeof(buf), "%a, %d %b %Y %H:%M:%S GMT", &gmt);
        magnus_cache_compute_freshness(NULL, buf, NULL, false, now, &f);
        assert(f.cacheable);
        assert(f.expires_at_ms < now);
    }

    /* no-cache still stores, but forces immediate staleness. */
    magnus_cache_compute_freshness("max-age=60, no-cache", NULL, NULL, false,
                                   now, &f);
    assert(f.cacheable);
    assert(f.expires_at_ms <= now);

    /* Store / lookup / serve roundtrip, including per-field integrity. */
    {
        magnus_cache_freshness_t fr;
        magnus_cache_entry_t *e;
        const char *h, *b, *et, *lm;
        size_t hl, bl;

        magnus_cache_compute_freshness("max-age=60", NULL, NULL, false, now,
                                       &fr);
        fr.can_encode = true;
        magnus_cache_store("example.com", "/a", 200, "HTTP/1.1 200 OK\r\n", 18,
                           "hello", 5, "\"etag1\"", NULL, &fr);

        e = magnus_cache_lookup("example.com", "/a");
        assert(e != NULL);
        assert(magnus_cache_entry_is_fresh(e, magnus_cache_now_ms()));
        uint64_t stored = magnus_cache_entry_stored_at_ms(e);
        assert(magnus_cache_age(e, 0) == 0);
        assert(magnus_cache_age(e, stored + 999) == 0);
        assert(magnus_cache_age(e, stored + 1000) == 1);
        assert(magnus_cache_entry_has_validator(e));
        assert(magnus_cache_entry_status(e) == 200);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(hl == 18 && memcmp(h, "HTTP/1.1 200 OK\r\n", 18) == 0);
        assert(bl == 5 && memcmp(b, "hello", 5) == 0);
        assert(strcmp(et, "\"etag1\"") == 0);
        assert(strcmp(lm, "") == 0);

        /* A different host, or a different target, is a distinct key. */
        assert(magnus_cache_lookup("other.com", "/a") == NULL);
        assert(magnus_cache_lookup("example.com", "/b") == NULL);

        assert(magnus_cache_entries_count() == 1);
        assert(magnus_cache_bytes_used() == 18 + 5);

        /* Revalidation refreshes freshness without touching the body. */
        {
            magnus_cache_freshness_t fr2;
            magnus_cache_compute_freshness("max-age=120", NULL, NULL, false,
                                           magnus_cache_now_ms(), &fr2);
            fr2.initial_age = UINT64_MAX - 1;
            assert(magnus_cache_entry_can_encode(e));
            fr2.no_transform = true;
            magnus_cache_revalidated(e, &fr2);
            assert(!magnus_cache_entry_can_encode(e));
            stored = magnus_cache_entry_stored_at_ms(e);
            assert(magnus_cache_age(e, stored) == UINT64_MAX - 1);
            assert(magnus_cache_age(e, stored + 2000) == UINT64_MAX);
            magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
            assert(bl == 5 && memcmp(b, "hello", 5) == 0);
            assert(magnus_cache_entry_is_fresh(e, magnus_cache_now_ms()));
        }

        /* Storing again for the same key replaces in place, not
         * duplicated. */
        magnus_cache_store("example.com", "/a", 200, "HTTP/1.1 200 OK\r\n", 18,
                           "world!", 6, NULL, "Mon, 01 Jan 2024 00:00:00 GMT",
                           &fr);
        e = magnus_cache_lookup("example.com", "/a");
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 6 && memcmp(b, "world!", 6) == 0);
        assert(strcmp(et, "") == 0);
        assert(strcmp(lm, "Mon, 01 Jan 2024 00:00:00 GMT") == 0);
        assert(magnus_cache_entries_count() == 1);

        magnus_cache_purge_all();
        assert(magnus_cache_entries_count() == 0);
        assert(magnus_cache_bytes_used() == 0);
        assert(magnus_cache_lookup("example.com", "/a") == NULL);
    }

    /* magnus_cache_store() strips any Content-Length line from the
     * headers block it is given -- a stored entry's own Content-Length
     * must always be recomputed fresh from the *stored body*, never
     * replayed from whatever the upstream originally sent (which would
     * risk a duplicate/stale Content-Length once a caller appends its
     * own fresh one at serve time). */
    {
        magnus_cache_freshness_t fr;
        magnus_cache_entry_t *e;
        const char *h, *b, *et, *lm;
        size_t hl, bl;
        const char *raw_headers =
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            "Content-Length: 999\r\nX-Custom: yes\r\n";

        magnus_cache_compute_freshness("max-age=60", NULL, NULL, false,
                                       magnus_cache_now_ms(), &fr);
        magnus_cache_store("h", "/cl", 200, raw_headers, strlen(raw_headers),
                           "abc", 3, NULL, NULL, &fr);
        e = magnus_cache_lookup("h", "/cl");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(memmem(h, hl, "Content-Length", 14) == NULL);
        assert(memmem(h, hl, "Content-Type: text/plain", 24) != NULL);
        assert(memmem(h, hl, "X-Custom: yes", 13) != NULL);
        assert(bl == 3 && memcmp(b, "abc", 3) == 0);
        magnus_cache_purge_all();
    }

    /* LRU eviction under entry-count pressure. */
    {
        magnus_cache_freshness_t fr;
        char target[32];
        magnus_cache_compute_freshness("max-age=60", NULL, NULL, false,
                                       magnus_cache_now_ms(), &fr);
        for (int i = 0; i < MAGNUS_CACHE_MAX_ENTRIES_DEFAULT + 10; i++) {
            assert(snprintf(target, sizeof(target), "/t%d", i) >= 0);
            magnus_cache_store("h", target, 200, "HTTP/1.1 200 OK\r\n", 18,
                               "x", 1, NULL, NULL, &fr);
        }
        assert(magnus_cache_entries_count() == MAGNUS_CACHE_MAX_ENTRIES_DEFAULT);
        assert(magnus_cache_lookup("h", "/t0") == NULL);
        assert(snprintf(target, sizeof(target),
                "/t%d", MAGNUS_CACHE_MAX_ENTRIES_DEFAULT + 9) >= 0);
        assert(magnus_cache_lookup("h", target) != NULL);
        magnus_cache_purge_all();
    }

    /* Per-entry size cap: an entry over MAGNUS_CACHE_MAX_ENTRY_BYTES_DEFAULT
     * is silently declined, not stored truncated. */
    {
        magnus_cache_freshness_t fr;
        static char oversized[MAGNUS_CACHE_MAX_ENTRY_BYTES_DEFAULT + 1];
        magnus_cache_compute_freshness("max-age=60", NULL, NULL, false,
                                       magnus_cache_now_ms(), &fr);
        magnus_cache_store("h", "/big", 200, "HTTP/1.1 200 OK\r\n", 18,
                           oversized, sizeof(oversized), NULL, NULL, &fr);
        assert(magnus_cache_lookup("h", "/big") == NULL);
    }

    /* Expiry sweep reclaims an expired entry with no validator and no active
     * stale-if-error window, but leaves an expired one with a validator alone
     * (still revalidatable) and leaves an expired validator-less entry inside
     * its stale-if-error window alone until that window elapses. */
    {
        magnus_cache_freshness_t expired = {0};
        expired.cacheable = true;
        expired.expires_at_ms = magnus_cache_now_ms(); /* already due */
        expired.stale_if_error_until_ms = expired.expires_at_ms;
        magnus_cache_store("h", "/novalidator", 200, "HTTP/1.1 200 OK\r\n", 18,
                           "x", 1, NULL, NULL, &expired);
        magnus_cache_store("h", "/withvalidator", 200, "HTTP/1.1 200 OK\r\n",
                           18, "x", 1, "\"e\"", NULL, &expired);
        expired.stale_if_error_until_ms = expired.expires_at_ms + 15000;
        magnus_cache_store("h", "/sie-noval", 200, "HTTP/1.1 200 OK\r\n",
                           18, "x", 1, NULL, NULL, &expired);
        magnus_cache_expire_sweep(expired.expires_at_ms + 1);
        assert(magnus_cache_lookup("h", "/novalidator") == NULL);
        assert(magnus_cache_lookup("h", "/withvalidator") != NULL);
        assert(magnus_cache_lookup("h", "/sie-noval") != NULL);
        /* Once the stale-if-error deadline passes, sweep reclaims it. */
        magnus_cache_expire_sweep(expired.expires_at_ms + 15000);
        assert(magnus_cache_lookup("h", "/sie-noval") == NULL);
        assert(magnus_cache_lookup("h", "/withvalidator") != NULL);
        magnus_cache_purge_all();
    }

    /* magnus_cache_configure() (roadmap 2.1.0): a runtime entry-count
     * budget lower than the *_DEFAULT trio above takes effect immediately,
     * clamps a zero max_entries up to 1 rather than making the cache
     * unusable, clamps an over-ceiling request down to the ceiling, and
     * magnus_cache_entry_byte_limit() reflects whatever max_entry_bytes
     * was last configured. Restored to the *_DEFAULT trio afterward so
     * every earlier block above (and any block a future edit adds below)
     * keeps running against this file's original, well-understood
     * defaults. */
    {
        magnus_cache_freshness_t fr;
        char target[32];
        magnus_cache_compute_freshness("max-age=60", NULL, NULL, false,
                                       magnus_cache_now_ms(), &fr);

        magnus_cache_configure(3, MAGNUS_CACHE_MAX_BYTES_DEFAULT, 1024);
        assert(magnus_cache_entry_byte_limit() == 1024);
        for (int i = 0; i < 5; i++) {
            assert(snprintf(target, sizeof(target), "/c%d", i) >= 0);
            magnus_cache_store("h", target, 200, "HTTP/1.1 200 OK\r\n", 18,
                               "x", 1, NULL, NULL, &fr);
        }
        assert(magnus_cache_entries_count() == 3);
        magnus_cache_purge_all();

        magnus_cache_configure(0, MAGNUS_CACHE_MAX_BYTES_DEFAULT,
                               MAGNUS_CACHE_MAX_ENTRY_BYTES_DEFAULT);
        magnus_cache_store("h", "/z", 200, "HTTP/1.1 200 OK\r\n", 18,
                           "x", 1, NULL, NULL, &fr);
        assert(magnus_cache_entries_count() == 1);
        magnus_cache_purge_all();

        magnus_cache_configure(MAGNUS_CACHE_MAX_ENTRIES_CEILING + 10,
                               MAGNUS_CACHE_MAX_BYTES_CEILING + 10,
                               MAGNUS_CACHE_MAX_ENTRY_BYTES_CEILING + 10);
        assert(magnus_cache_entry_byte_limit()
              == MAGNUS_CACHE_MAX_ENTRY_BYTES_CEILING);

        magnus_cache_configure(MAGNUS_CACHE_MAX_ENTRIES_DEFAULT,
                               MAGNUS_CACHE_MAX_BYTES_DEFAULT,
                               MAGNUS_CACHE_MAX_ENTRY_BYTES_DEFAULT);
    }

    /* Cache key normalization (H1/H2/H3 shared key canonicalizer):
     *   - Path normalized with magnus_http_normalize_target() (single-pass
     *     percent-decoding, duplicate '/' merge, "."/".." resolution,
     *     trailing '/' preserved) while query string stays verbatim.
     *   - Host ASCII case-folded to lowercase with port preserved as-is.
     *   - Double-encoding decoded once only ("%252e%252e" -> "%2e%2e",
     *     never collapses into parent path).
     *   - Encoded '?' (%3F) in path never collides with query delimiter '?'.
     *   - Non-normalizable targets bypass cache cleanly. */
    {
        magnus_cache_freshness_t fr;
        magnus_cache_entry_t *e;
        const char *h, *b, *et, *lm;
        size_t hl, bl;
        char norm_host[256];
        char norm_target[256];
        uint64_t misses_before;

        magnus_cache_purge_all();
        magnus_cache_compute_freshness("max-age=60", NULL, NULL, false,
                                       magnus_cache_now_ms(), &fr);

        /* Equivalent path notations share a single cache entry and hit. */
        magnus_cache_store("example.com", "/a/x?k=1", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "ax-body", 7,
                           NULL, NULL, &fr);
        assert(magnus_cache_entries_count() == 1);

        const char *equiv_targets[] = {
            "/a/x?k=1",
            "/a/../a/x?k=1",
            "/%61/x?k=1",
            "//a/x?k=1",
            "/./a/./x?k=1",
            "/a/b/../x?k=1",
            "/a%2fx?k=1",
            "/a%2Fx?k=1",
            NULL
        };
        for (size_t i = 0; equiv_targets[i] != NULL; i++) {
            e = magnus_cache_lookup("example.com", equiv_targets[i]);
            assert(e != NULL);
            magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
            assert(bl == 7 && memcmp(b, "ax-body", 7) == 0);
        }

        /* Storing via a non-canonical spelling replaces in place rather
         * than creating a duplicate entry. */
        magnus_cache_store("example.com", "/a/../%61//x?k=1", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "ax-body2", 8,
                           NULL, NULL, &fr);
        assert(magnus_cache_entries_count() == 1);
        e = magnus_cache_lookup("example.com", "/a/x?k=1");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 8 && memcmp(b, "ax-body2", 8) == 0);

        /* Query string stays verbatim and undecoded; path stays case-sensitive. */
        assert(magnus_cache_lookup("example.com", "/a/x?k=2") == NULL);
        assert(magnus_cache_lookup("example.com", "/a/x?k=%31") == NULL);
        assert(magnus_cache_lookup("example.com", "/a/x") == NULL);
        assert(magnus_cache_lookup("example.com", "/a/x?") == NULL);
        assert(magnus_cache_lookup("example.com", "/A/x?k=1") == NULL);

        /* Trailing dot-segments normalize to trailing '/', distinct from
         * the non-trailing-slash path. */
        magnus_cache_store("example.com", "/dir/", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "dir-slash", 9,
                           NULL, NULL, &fr);
        assert(magnus_cache_lookup("example.com", "/dir/.") != NULL);
        assert(magnus_cache_lookup("example.com", "/dir/sub/..") != NULL);
        assert(magnus_cache_lookup("example.com", "/dir/sub/%2e%2e") != NULL);
        assert(magnus_cache_lookup("example.com", "/dir") == NULL);

        magnus_cache_store("example.com", "/", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "root", 4,
                           NULL, NULL, &fr);
        assert(magnus_cache_lookup("example.com", "/a/..") != NULL);
        assert(magnus_cache_lookup("example.com", "/.") != NULL);
        assert(magnus_cache_lookup("example.com", "///") != NULL);

        /* Encoded '?' (%3F) in path must NOT collide with real query '?'. */
        magnus_cache_purge_all();
        magnus_cache_store("example.com", "/a%3Fb", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "path-qmark", 10,
                           NULL, NULL, &fr);
        magnus_cache_store("example.com", "/a?b", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "real-query", 10,
                           NULL, NULL, &fr);
        magnus_cache_store("example.com", "/a%3Fb?c=1", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "pq-and-q", 8,
                           NULL, NULL, &fr);
        magnus_cache_store("example.com", "/a?b?c=1", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "double-q", 8,
                           NULL, NULL, &fr);
        magnus_cache_store("example.com", "/a%253Fb", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "dbl-enc-q", 9,
                           NULL, NULL, &fr);
        assert(magnus_cache_entries_count() == 5);
        e = magnus_cache_lookup("example.com", "/a%3fb");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 10 && memcmp(b, "path-qmark", 10) == 0);
        e = magnus_cache_lookup("example.com", "/a?b");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 10 && memcmp(b, "real-query", 10) == 0);
        e = magnus_cache_lookup("example.com", "/a%3fb?c=1");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 8 && memcmp(b, "pq-and-q", 8) == 0);
        e = magnus_cache_lookup("example.com", "/a?b?c=1");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 8 && memcmp(b, "double-q", 8) == 0);
        e = magnus_cache_lookup("example.com", "/a%253Fb");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 9 && memcmp(b, "dbl-enc-q", 9) == 0);

        /* Double-encoding policy: decoded strictly once, never collapsed
         * into parent path, and stored/looked up as a distinct entry. */
        magnus_cache_purge_all();
        magnus_cache_store("example.com", "/x", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "root-x", 6,
                           NULL, NULL, &fr);
        magnus_cache_store("example.com", "/a/%252e%252e/x", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "double-dotdot", 13,
                           NULL, NULL, &fr);
        magnus_cache_store("example.com", "/%252e%252e/x", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "lead-double-dd", 14,
                           NULL, NULL, &fr);
        magnus_cache_store("example.com", "/a/x", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "plain-ax", 8,
                           NULL, NULL, &fr);
        magnus_cache_store("example.com", "/%2561/x", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "double-enc-a", 12,
                           NULL, NULL, &fr);
        assert(magnus_cache_entries_count() == 5);

        /* Single-encoded ".." collapses to /x, whereas double-encoded
         * "%252e%252e" stays under /a/%2e%2e/x and never collapses. */
        e = magnus_cache_lookup("example.com", "/a/%2e%2e/x");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 6 && memcmp(b, "root-x", 6) == 0);

        e = magnus_cache_lookup("example.com", "/a/./%252e%252e/x");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 13 && memcmp(b, "double-dotdot", 13) == 0);

        e = magnus_cache_lookup("example.com", "//%252e%252e/x");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 14 && memcmp(b, "lead-double-dd", 14) == 0);

        e = magnus_cache_lookup("example.com", "/%61/x");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 8 && memcmp(b, "plain-ax", 8) == 0);

        e = magnus_cache_lookup("example.com", "/%2561/x");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 12 && memcmp(b, "double-enc-a", 12) == 0);

        /* Pre-normalized API used by H1/H2/H3 does NOT decode a second
         * time when given the once-decoded key. */
        assert(magnus_cache_normalize_key("Example.COM", "/a/%252e%252e/x",
                                          norm_host, sizeof(norm_host),
                                          norm_target, sizeof(norm_target)));
        assert(strcmp(norm_host, "example.com") == 0);
        assert(strcmp(norm_target, "/a/%2e%2e/x") == 0);
        e = magnus_cache_lookup_normalized(norm_host, norm_target);
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 13 && memcmp(b, "double-dotdot", 13) == 0);

        /* Host ASCII case-folding with port preserved as-is. */
        magnus_cache_purge_all();
        magnus_cache_store("Example.COM", "/h", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "host-noport", 11,
                           NULL, NULL, &fr);
        magnus_cache_store("Example.COM:8443", "/h", 200,
                           "HTTP/1.1 200 OK\r\n", 18, "host-8443", 9,
                           NULL, NULL, &fr);
        assert(magnus_cache_entries_count() == 2);

        e = magnus_cache_lookup("example.com", "/h");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 11 && memcmp(b, "host-noport", 11) == 0);

        e = magnus_cache_lookup("EXAMPLE.COM:8443", "/h");
        assert(e != NULL);
        magnus_cache_entry_data(e, &h, &hl, &b, &bl, &et, &lm);
        assert(bl == 9 && memcmp(b, "host-8443", 9) == 0);

        assert(magnus_cache_lookup("example.com:80", "/h") == NULL);

        /* Non-normalizable targets bypass cache cleanly (no store, NULL
         * lookup without bumping misses). */
        magnus_cache_purge_all();
        misses_before = magnus_cache_misses_total();
        const char *bad_targets[] = {
            "/../escape",
            "/%2e%2e/escape",
            "/a/../../escape",
            "/%zz",
            "/%4",
            "/%00",
            "/%0a",
            "/%7f",
            "relative",
            "",
            "/ok?bad=\n",
            /* cycle1831 RT-125 (F3): a raw '#' anywhere in the target --
             * in the path, in the query, or alone -- is not a cache key.
             * Before 2.68.0 "/cache-x", "/cache-x#a" and "/cache-x#b"
             * each took their own slot for one resource (measured), and
             * every protocol's dispatch now answers 400 for them long
             * before the cache is consulted at all. */
            "/frag#a",
            "/frag#",
            "/frag?q=1#a",
            "/frag?q=1#",
            "/#",
            NULL
        };
        for (size_t i = 0; bad_targets[i] != NULL; i++) {
            assert(!magnus_cache_normalize_key("example.com", bad_targets[i],
                                               norm_host, sizeof(norm_host),
                                               norm_target, sizeof(norm_target)));
            magnus_cache_store("example.com", bad_targets[i], 200,
                               "HTTP/1.1 200 OK\r\n", 18, "x", 1,
                               NULL, NULL, &fr);
            assert(magnus_cache_entries_count() == 0);
            assert(magnus_cache_lookup("example.com", bad_targets[i]) == NULL);
        }
        assert(!magnus_cache_normalize_key("example.com", NULL,
                                           norm_host, sizeof(norm_host),
                                           norm_target, sizeof(norm_target)));
        assert(!magnus_cache_normalize_key(NULL, "/a",
                                           norm_host, sizeof(norm_host),
                                           norm_target, sizeof(norm_target)));
        assert(!magnus_cache_normalize_key("bad\rhost", "/a",
                                           norm_host, sizeof(norm_host),
                                           norm_target, sizeof(norm_target)));
        assert(!magnus_cache_normalize_key("example.com", "/abcdef",
                                           norm_host, sizeof(norm_host),
                                           norm_target, 4));
        assert(magnus_cache_misses_total() == misses_before);

        /* RT-125 positive control: `%23` is ordinary percent-encoded path
         * data (RFC 3986 2.1), not a fragment. It still normalizes, still
         * caches, and keeps its own slot distinct from the undecoded
         * spelling -- only a RAW '#' is refused. */
        assert(magnus_cache_normalize_key("example.com", "/pct%23enc",
                                          norm_host, sizeof(norm_host),
                                          norm_target, sizeof(norm_target)));
        assert(strcmp(norm_target, "/pct#enc") == 0);
        assert(magnus_cache_normalize_key("example.com", "/pct%23enc?q=1",
                                          norm_host, sizeof(norm_host),
                                          norm_target, sizeof(norm_target)));
        assert(strcmp(norm_target, "/pct#enc?q=1") == 0);

        /* Regression: past Expires (e.g. 1994 or 1970) on a freshly booted
         * host whose monotonic now_ms < -delta_ms must clamp to 0 (already
         * stale) rather than underflowing uint64_t into the far future. */
        {
            magnus_cache_freshness_t past_f;
            uint64_t low_now = 50000;
            magnus_cache_compute_freshness(NULL,
                                           "Sun, 06 Nov 1994 08:49:37 GMT",
                                           NULL, false, low_now, &past_f);
            assert(past_f.cacheable);
            assert(past_f.expires_at_ms == 0);
            assert(past_f.expires_at_ms <= low_now);

            magnus_cache_compute_freshness(NULL,
                                           "Thu, 01 Jan 1970 00:00:00 GMT",
                                           NULL, false, low_now, &past_f);
            assert(past_f.cacheable);
            assert(past_f.expires_at_ms == 0);
        }

        /* Regression: huge max-age must saturate at UINT64_MAX instead of
         * overflowing uint64_t and wrapping to the past or a tiny delta. */
        {
            magnus_cache_freshness_t big_f;
            uint64_t base_now = 100000;
            magnus_cache_compute_freshness("max-age=9223372036854775807",
                                           NULL, NULL, false, base_now, &big_f);
            assert(big_f.cacheable);
            assert(big_f.expires_at_ms == UINT64_MAX);
            assert(big_f.expires_at_ms > base_now);

            magnus_cache_compute_freshness("max-age=18446744073709552",
                                           NULL, NULL, false, base_now, &big_f);
            assert(big_f.cacheable);
            assert(big_f.expires_at_ms == UINT64_MAX);
        }

        /* Regression: replacing an existing entry with a larger body must
         * still enforce max_bytes via LRU eviction, and an entry whose
         * headers+body overflows size_t or exceeds max_bytes must be
         * rejected without corrupting used_bytes or the LRU list. */
        {
            magnus_cache_freshness_t inf_fr = {
                .cacheable = true, .expires_at_ms = UINT64_MAX
            };
            const char *hdr = "HTTP/1.1 200 OK\r\n"; /* 17 bytes */
            char body23[23];
            char body63[63];
            memset(body23, 'A', sizeof(body23));
            memset(body63, 'B', sizeof(body63));

            magnus_cache_purge_all();
            magnus_cache_configure(4, 100, 100);
            magnus_cache_store("ex.com", "/a", 200, hdr, 17, body23, 23,
                               NULL, NULL, &inf_fr);
            magnus_cache_store("ex.com", "/b", 200, hdr, 17, body23, 23,
                               NULL, NULL, &inf_fr);
            assert(magnus_cache_entries_count() == 2);
            assert(magnus_cache_bytes_used() == 80);

            /* Replace /a with 80B: /b must be evicted to stay <= 100B. */
            magnus_cache_store("ex.com", "/a", 200, hdr, 17, body63, 63,
                               NULL, NULL, &inf_fr);
            assert(magnus_cache_bytes_used() <= 100);
            assert(magnus_cache_entries_count() == 1);
            assert(magnus_cache_lookup("ex.com", "/a") != NULL);
            assert(magnus_cache_lookup("ex.com", "/b") == NULL);

            /* size_t overflow on headers_length + body_length must be
             * rejected cleanly without touching existing entries or LRU. */
            magnus_cache_store("ex.com", "/a", 200, hdr, 17, body23,
                               SIZE_MAX - 10, NULL, NULL, &inf_fr);
            assert(magnus_cache_entries_count() == 1);
            assert(magnus_cache_bytes_used() == 80);
            assert(magnus_cache_lookup("ex.com", "/a") != NULL);

            /* Restore default budget. */
            magnus_cache_purge_all();
            magnus_cache_configure(MAGNUS_CACHE_MAX_ENTRIES_DEFAULT,
                                   MAGNUS_CACHE_MAX_BYTES_DEFAULT,
                                   MAGNUS_CACHE_MAX_ENTRY_BYTES_DEFAULT);
        }

        /* Cycle 2310 cross-review hardening: shared-cache s-maxage override
         * (RFC 9111 5.2.2.10), strict delta-seconds parsing, quoted-string
         * comma isolation, stale-while-revalidate fail-closed, and entry-count
         * eviction on replacement after budget shrink. */
        {
            magnus_cache_freshness_t cf;
            uint64_t t0 = 200000;

            /* s-maxage overrides max-age and Expires for this shared cache. */
            magnus_cache_compute_freshness("max-age=3600, s-maxage=0", NULL,
                                           NULL, false, t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == t0);

            magnus_cache_compute_freshness("max-age=3600, s-maxage=10", NULL,
                                           NULL, false, t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == t0 + 10000);

            magnus_cache_compute_freshness("s-maxage=30", NULL, NULL, false,
                                           t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == t0 + 30000);

            /* Repeated s-maxage takes the strictest (minimum) value. */
            magnus_cache_compute_freshness("s-maxage=60, s-maxage=5", NULL,
                                           NULL, false, t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == t0 + 5000);

            /* Quoted delta-seconds value works per RFC 9111 5.2.1. */
            magnus_cache_compute_freshness("max-age=\"45\"", NULL, NULL, false,
                                           t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == t0 + 45000);

            /* Comma inside a quoted extension parameter must not fabricate a
             * max-age directive. */
            magnus_cache_compute_freshness("x-note=\"a, max-age=3600\"", NULL,
                                           NULL, false, t0, &cf);
            assert(!cf.cacheable);

            /* Malformed delta-seconds fail closed (never cache or fall back to
             * a longer max-age). */
            magnus_cache_compute_freshness("max-age=60abc", NULL, NULL, false,
                                           t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness("max-age=+60", NULL, NULL, false,
                                           t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness("max-age= 60", NULL, NULL, false,
                                           t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness("max-age=-10", NULL, NULL, false,
                                           t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness("max-age=3600, s-maxage=bad", NULL,
                                           NULL, false, t0, &cf);
            assert(!cf.cacheable);

            /* stale-while-revalidate is unsupported and stays fail-closed
             * (never treats an expired entry as fresh). */
            magnus_cache_compute_freshness("max-age=0, stale-while-revalidate=60",
                                           NULL, NULL, false, t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == t0);

            /* Cycle 2320 red-team: unterminated quoted-string in Cache-Control
             * must fail closed so trailing no-store/private/s-maxage=0 (even
             * from a second merged Cache-Control header) is never swallowed;
             * plus s-maxage/max-age boundary checks. */
            magnus_cache_compute_freshness(
                "max-age=3600, ext=\"unclosed, no-store", NULL, NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, ext=\"unclosed, private", NULL, NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, ext=\"unclosed, s-maxage=0", NULL, NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            /* Cycle 0431 cross red-team: two malformed quotes in one field
             * (or merged from two unclosed headers) must not cancel each
             * other out and swallow no-store/private; nor may bare quotes
             * appear before '=' or with non-OWS trailing text after '"'. */
            magnus_cache_compute_freshness(
                "max-age=3600, ext=\"a, no-store, b=\"c", NULL, NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, ext=\"broken1, private, no-store, ext2=\"broken2",
                NULL, NULL, false, t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, ext\"a\", no-store", NULL, NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, ext=foo\"bar\", no-store", NULL, NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, ext=\"ok\"trailing", NULL, NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            /* Well-formed quoted extension followed by OWS + comma stays valid. */
            magnus_cache_compute_freshness(
                "ext=\"a, b\" \t, max-age=120", NULL, NULL, false,
                t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == t0 + 120000ULL);
            /* Escaped quote inside a properly terminated quoted-string does
             * not break parsing of a following no-store. */
            magnus_cache_compute_freshness(
                "max-age=3600, ext=\"a\\\"b\", no-store", NULL, NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            /* Cycle 0631 cross red-team: duplicate '=' outside quotes
             * (e.g. ext=a="b, no-store" or ext=="b, private") and whitespace
             * around '=' or bare s-maxage/max-age must fail closed. */
            magnus_cache_compute_freshness(
                "max-age=3600, ext=a=\"b, no-store\"", NULL, NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, ext==\"b, private, no-store\"", NULL, NULL,
                false, t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, s-maxage = 0", NULL, NULL, false, t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, s-maxage\t=0", NULL, NULL, false, t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, s-maxage", NULL, NULL, false, t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age = 3600", NULL, NULL, false, t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, private=\"Set-Cookie\"", NULL, NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "max-age=3600, no-cache=\"Set-Cookie\"", NULL, NULL, false,
                t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == t0);
            /* Escaped trailing backslash inside valid quotes + max-age stays cacheable. */
            magnus_cache_compute_freshness(
                "ext=\"a\\\\\", max-age=\"120\"", NULL, NULL, false,
                t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == t0 + 120000ULL);
            /* Quoted s-maxage="0" overrides max-age=3600 and future Expires. */
            magnus_cache_compute_freshness(
                "max-age=3600, s-maxage=\"0\"",
                "Wed, 21 Oct 2035 07:28:00 GMT", NULL, false, t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == t0);
            /* Invalid s-maxage must not fall back to future Expires. */
            magnus_cache_compute_freshness(
                "s-maxage=bad", "Wed, 21 Oct 2035 07:28:00 GMT", NULL, false,
                t0, &cf);
            assert(!cf.cacheable);
            /* Overflowing s-maxage saturates cleanly without wraparound. */
            magnus_cache_compute_freshness(
                "s-maxage=999999999999999999999999999", NULL, NULL, false,
                t0, &cf);
            assert(cf.cacheable && cf.expires_at_ms == UINT64_MAX);
            /* s-maxage=3600 cannot override private or no-store. */
            magnus_cache_compute_freshness(
                "private, s-maxage=3600", NULL, NULL, false, t0, &cf);
            assert(!cf.cacheable);
            magnus_cache_compute_freshness(
                "no-store, s-maxage=3600", NULL, NULL, false, t0, &cf);
            assert(!cf.cacheable);

            /* Replacing an existing entry after max_entries shrinks evicts
             * down to the new entry budget. */
            {
                magnus_cache_freshness_t inf_fr = {
                    .cacheable = true, .expires_at_ms = UINT64_MAX
                };
                magnus_cache_purge_all();
                magnus_cache_configure(4, 4096, 1024);
                magnus_cache_store("ex.com", "/1", 200, "HTTP/1.1 200 OK\r\n",
                                   17, "a", 1, NULL, NULL, &inf_fr);
                magnus_cache_store("ex.com", "/2", 200, "HTTP/1.1 200 OK\r\n",
                                   17, "b", 1, NULL, NULL, &inf_fr);
                magnus_cache_store("ex.com", "/3", 200, "HTTP/1.1 200 OK\r\n",
                                   17, "c", 1, NULL, NULL, &inf_fr);
                assert(magnus_cache_entries_count() == 3);
                magnus_cache_configure(2, 4096, 1024);
                magnus_cache_store("ex.com", "/3", 200, "HTTP/1.1 200 OK\r\n",
                                   17, "cc", 2, NULL, NULL, &inf_fr);
                assert(magnus_cache_entries_count() <= 2);
                magnus_cache_purge_all();
                magnus_cache_configure(MAGNUS_CACHE_MAX_ENTRIES_DEFAULT,
                                       MAGNUS_CACHE_MAX_BYTES_DEFAULT,
                                       MAGNUS_CACHE_MAX_ENTRY_BYTES_DEFAULT);
            }

            /* RT-185: RFC 5861 stale-if-error parsing, boundaries, fail-closed
             * rules (must-revalidate/proxy-revalidate/no-cache/malformed),
             * RFC 5861 status predicate, and serve-time hit/miss accounting. */
            {
                magnus_cache_freshness_t sf = {0};
                magnus_cache_entry_t *se = NULL;
                uint64_t hits_before = 0;
                uint64_t misses_before = 0;

                magnus_cache_compute_freshness(
                    "public, max-age=1, stale-if-error=15", NULL, NULL, false,
                    t0, &sf);
                assert(sf.cacheable);
                assert(sf.expires_at_ms == t0 + 1000ULL);
                assert(sf.stale_if_error_until_ms == t0 + 16000ULL);

                /* Quoted delta-seconds and repeated minimum. */
                magnus_cache_compute_freshness(
                    "max-age=2, stale-if-error=\"60\", stale-if-error=5",
                    NULL, NULL, false, t0, &sf);
                assert(sf.cacheable);
                assert(sf.expires_at_ms == t0 + 2000ULL);
                assert(sf.stale_if_error_until_ms == t0 + 7000ULL);

                /* s-maxage anchors shared-cache stale-if-error window. */
                magnus_cache_compute_freshness(
                    "max-age=60, s-maxage=2, stale-if-error=10",
                    NULL, NULL, false, t0, &sf);
                assert(sf.cacheable);
                assert(sf.expires_at_ms == t0 + 2000ULL);
                assert(sf.stale_if_error_until_ms == t0 + 12000ULL);

                /* Zero or malformed stale-if-error fails closed (no stale window). */
                magnus_cache_compute_freshness(
                    "max-age=5, stale-if-error=0", NULL, NULL, false, t0, &sf);
                assert(sf.cacheable && sf.stale_if_error_until_ms == sf.expires_at_ms);
                magnus_cache_compute_freshness(
                    "max-age=5, stale-if-error=bad", NULL, NULL, false, t0, &sf);
                assert(sf.cacheable && sf.stale_if_error_until_ms == sf.expires_at_ms);
                magnus_cache_compute_freshness(
                    "max-age=5, stale-if-error=-10", NULL, NULL, false, t0, &sf);
                assert(sf.cacheable && sf.stale_if_error_until_ms == sf.expires_at_ms);
                magnus_cache_compute_freshness(
                    "max-age=5, stale-if-error", NULL, NULL, false, t0, &sf);
                assert(sf.cacheable && sf.stale_if_error_until_ms == sf.expires_at_ms);

                /* must-revalidate, proxy-revalidate, no-cache forbid stale reuse. */
                magnus_cache_compute_freshness(
                    "max-age=5, must-revalidate, stale-if-error=15",
                    NULL, NULL, false, t0, &sf);
                assert(sf.cacheable && sf.stale_if_error_until_ms == sf.expires_at_ms);
                magnus_cache_compute_freshness(
                    "max-age=5, proxy-revalidate, stale-if-error=15",
                    NULL, NULL, false, t0, &sf);
                assert(sf.cacheable && sf.stale_if_error_until_ms == sf.expires_at_ms);
                magnus_cache_compute_freshness(
                    "max-age=5, no-cache, stale-if-error=15",
                    NULL, NULL, false, t0, &sf);
                assert(sf.cacheable && sf.expires_at_ms == t0
                       && sf.stale_if_error_until_ms == t0);

                /* Overflow saturation and past-Expires clamping. */
                magnus_cache_compute_freshness(
                    "max-age=5, stale-if-error=999999999999999999999999",
                    NULL, NULL, false, t0, &sf);
                assert(sf.cacheable && sf.stale_if_error_until_ms == UINT64_MAX);
                magnus_cache_compute_freshness(
                    "stale-if-error=15", "Sun, 06 Nov 1994 08:49:37 GMT",
                    NULL, false, 5000ULL, &sf);
                assert(sf.cacheable && sf.expires_at_ms == 0
                       && sf.stale_if_error_until_ms == 0);

                /* RFC 5861 §4 status code set: 500, 502, 503, 504 only. */
                assert(magnus_cache_status_allows_stale_on_error(500));
                assert(magnus_cache_status_allows_stale_on_error(502));
                assert(magnus_cache_status_allows_stale_on_error(503));
                assert(magnus_cache_status_allows_stale_on_error(504));
                assert(!magnus_cache_status_allows_stale_on_error(200));
                assert(!magnus_cache_status_allows_stale_on_error(304));
                assert(!magnus_cache_status_allows_stale_on_error(404));
                assert(!magnus_cache_status_allows_stale_on_error(501));
                assert(!magnus_cache_status_allows_stale_on_error(505));

                /* Pure lookup must not mutate hit/miss counters; only explicit
                 * magnus_cache_record_hit() / _miss() increment them. */
                magnus_cache_purge_all();
                magnus_cache_compute_freshness(
                    "public, max-age=1, stale-if-error=15", NULL, NULL, false,
                    t0, &sf);
                magnus_cache_store("sie.test", "/item", 200,
                                   "HTTP/1.1 200 OK\r\n", 17, "v1", 2,
                                   "\"v1\"", NULL, &sf);
                hits_before = magnus_cache_hits_total();
                misses_before = magnus_cache_misses_total();
                assert(magnus_cache_lookup("sie.test", "/missing") == NULL);
                se = magnus_cache_lookup("sie.test", "/item");
                assert(se != NULL);
                assert(magnus_cache_hits_total() == hits_before);
                assert(magnus_cache_misses_total() == misses_before);
                assert(magnus_cache_entry_can_serve_stale_on_error(se, t0 + 1000ULL));
                assert(magnus_cache_entry_can_serve_stale_on_error(se, t0 + 15999ULL));
                assert(!magnus_cache_entry_can_serve_stale_on_error(se, t0 + 16000ULL));

                magnus_cache_record_hit(se);
                assert(magnus_cache_hits_total() == hits_before + 1);
                assert(magnus_cache_misses_total() == misses_before);
                magnus_cache_record_miss();
                assert(magnus_cache_hits_total() == hits_before + 1);
                assert(magnus_cache_misses_total() == misses_before + 1);

                /* Revalidation updates stale-if-error deadline. */
                magnus_cache_compute_freshness("max-age=5", NULL, NULL, false,
                                               t0 + 2000ULL, &sf);
                magnus_cache_revalidated(se, &sf);
                assert(!magnus_cache_entry_can_serve_stale_on_error(se, t0 + 7000ULL));
            }
        }

        magnus_cache_purge_all();
    }

    return 0;
}
