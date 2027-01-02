#include "magnus_proxy.h"
#include "magnus_static.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int
main(void)
{
    char raw[512];
    char out[512];
    magnus_proxy_response_info_t info;
    int written;

    {
        char response[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
            "Connection: X-Hop\r\nTrailer: aGe, Proxy-Connection, X-Hop, X-End\r\n\r\n";
        char body[] = "0\r\nAGE: 12\r\nProxy-Connection: close\r\nX-Hop: v\r\nX-End: yes\r\n\r\n";
        magnus_chunks_t chunks = { .active = true, .connection_options = "X-Hop" };
        size_t len = sizeof(body) - 1;
        bool done = false;
        assert(magnus_proxy_sanitize_response_headers(false, response,
            sizeof(response)-1, out, sizeof(out), NULL, false, (size_t)-1,
            NULL, &info, NULL) > 0);
        assert(magnus_chunks_read(&chunks, body, &len, &done) && done);
        assert(!strcmp(info.trailer_declared, "X-End"));
        assert(chunks.trailer_count == 1 && !strcmp(chunks.trailers[0].name, "x-end"));
    }
    assert(magnus_proxy_is_hop_by_hop("Connection"));
    assert(magnus_proxy_is_hop_by_hop("keep-alive"));
    assert(magnus_proxy_is_hop_by_hop("Transfer-Encoding"));
    assert(magnus_proxy_is_hop_by_hop("Upgrade"));
    assert(!magnus_proxy_is_hop_by_hop("Content-Type"));
    assert(!magnus_proxy_is_hop_by_hop("Content-Length"));
    assert(!magnus_proxy_is_hop_by_hop("X-Debug"));

    /* RT-208: a malformed limit must never silently become unlimited. */
    {
        const char limits[5][160] = {
            "max=0", "MAX=1", "max=9999999999999999999999999999",
            "max=2x", "max=10\r\nKeep-Alive: max=1"
        };
        for (size_t i = 0; i < 5; i++) {
            int n = snprintf(raw, sizeof(raw),
                "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n"
                "Connection: keep-alive\r\nKeep-Alive: %s\r\n\r\n", limits[i]);
            assert(n > 0 && (size_t)n < sizeof(raw));
            written = magnus_proxy_sanitize_response_headers(false, raw,
                (size_t)n, out, sizeof(out), NULL, false, (size_t)-1,
                NULL, &info, NULL);
            assert(written > 0 && !info.upstream_poolable);
            assert(strstr(out, "Keep-Alive:") == NULL);
        }
    }

    /* Ambiguous CL + TE must never enable the decoder. */
    memcpy(raw,
        "HTTP/1.0 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 5\r\n"
        "Connection: keep-alive\r\n"
        "Transfer-Encoding: chunked\r\n"
        "X-Debug: value\r\n"
        "\r\n", sizeof("HTTP/1.0 200 OK\r\n" "Content-Type: text/plain\r\n" "Content-Length: 5\r\n" "Connection: keep-alive\r\n" "Transfer-Encoding: chunked\r\n" "X-Debug: value\r\n" "\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(info.status == 200);
    assert(info.has_transfer_encoding && !info.chunked);
    assert(!info.cache_header_overflow);
    assert(!info.has_content_length);
    assert(!info.upstream_poolable);
    assert(!info.keep_client_alive);
    assert(strncmp(out, "HTTP/1.1 200 OK\r\n", 17) == 0);
    assert(strstr(out, "Content-Type: text/plain\r\n") != NULL);
    assert(strstr(out, "Content-Length: 5\r\n") != NULL);
    assert(strstr(out, "X-Debug: value\r\n") != NULL);
    assert(strstr(out, "Transfer-Encoding") == NULL);
    assert(strstr(out, "Keep-Alive") == NULL);
    {
        const char *first = strstr(out, "Connection:");
        assert(first != NULL);
        assert(strstr(first + 1, "Connection:") == NULL);
        assert(strncmp(first, "Connection: close\r\n", 19) == 0);
    }
    assert(strstr(out, "X-Magnus-Via: magnus-proxy/0.1\r\n") != NULL);
    assert(strcmp(out + written - 2, "\r\n") == 0);

    memcpy(raw, "not-a-status-line\r\n\r\n", sizeof("not-a-status-line\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    memcpy(raw, "HTTP/1.1 abc OK\r\n\r\n", sizeof("HTTP/1.1 abc OK\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    memcpy(raw, "HTTP/1.1 200 OK\r\nX-Long: value\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nX-Long: value\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out, 8,
        NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    /* Cycle1831 RT-145 (RFC 9112 9.3): HTTP/1.0 closes by default unless the
     * upstream explicitly sends Connection: keep-alive (and no close token).
     * Pooling a plain HTTP/1.0 response races magnus_pool_checkout()'s
     * MSG_PEEK probe against the origin's close(). */
    memcpy(raw, "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", sizeof("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), "sess-token-abc", false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(info.has_content_length);
    assert(!info.upstream_poolable);
    assert(info.keep_client_alive);
    assert(strstr(out, "Set-Cookie: MAGNUS_AFFINITY=sess-token-abc; "
                       "Path=/; HttpOnly; SameSite=Lax\r\n") != NULL);

    /* TLS transport form: the affinity cookie carries Secure, so it
     * is never sent back over a plaintext connection. */
    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers_ex(raw, strlen(raw), out,
        sizeof(out), "sess-token-abc", false, (size_t) -1, NULL, &info, NULL,
        true);
    assert(written > 0);
    assert(strstr(out, "Set-Cookie: MAGNUS_AFFINITY=sess-token-abc; "
                       "Path=/; HttpOnly; SameSite=Lax; Secure\r\n") != NULL);

    /* HTTP/1.0 with explicit Connection: keep-alive IS poolable (RFC 9112
     * 9.3 rule 3), unless Connection: close is also present (rule 1), and
     * token matching is exact (never substring). */
    memcpy(raw,
        "HTTP/1.0 200 OK\r\nContent-Length: 8\r\nConnection: keep-alive\r\n\r\n", sizeof("HTTP/1.0 200 OK\r\nContent-Length: 8\r\nConnection: keep-alive\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(info.upstream_poolable);

    memcpy(raw,
        "HTTP/1.0 200 OK\r\nContent-Length: 8\r\n"
        "Connection: Keep-Alive, close\r\n\r\n", sizeof("HTTP/1.0 200 OK\r\nContent-Length: 8\r\n" "Connection: Keep-Alive, close\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(!info.upstream_poolable);

    memcpy(raw,
        "HTTP/1.0 200 OK\r\nContent-Length: 8\r\n"
        "Connection: x-keep-alive\r\n\r\n", sizeof("HTTP/1.0 200 OK\r\nContent-Length: 8\r\n" "Connection: x-keep-alive\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(!info.upstream_poolable);

    memcpy(raw,
        "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n"
        "Connection: not-close\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n" "Connection: not-close\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(info.upstream_poolable);

    /* Cycle1831 RT-145: stale pooled keep-alive retry gate. Only a pooled
     * connection that failed without timing out and before receiving a single
     * response byte, while retry is permitted and attempt budget remains,
     * defers passive-health charging and retries on a fresh TCP socket. */
    assert(magnus_proxy_stale_pooled_retry(true, false, 0, true, 1, 2));
    assert(!magnus_proxy_stale_pooled_retry(false, false, 0, true, 1, 2));
    assert(!magnus_proxy_stale_pooled_retry(true, true, 0, true, 1, 2));
    assert(!magnus_proxy_stale_pooled_retry(true, false, 1, true, 1, 2));
    assert(!magnus_proxy_stale_pooled_retry(true, false, 0, false, 1, 2));
    assert(!magnus_proxy_stale_pooled_retry(true, false, 0, true, 2, 2));

    /* A clean, single, well-formed Content-Length with no upstream
     * Connection: close and a client that wants keep-alive: both legs get
     * to stay open. */
    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(!info.has_transfer_encoding);
    assert(!info.cache_header_overflow);
    assert(info.has_content_length);
    assert(info.content_length == 42);
    assert(info.upstream_poolable);
    assert(info.keep_client_alive);
    assert(strstr(out, "Connection: keep-alive\r\n") != NULL);

    /* Same response, but the client's own request wanted the connection
     * closed: the upstream leg is still poolable on its own merits, but
     * the client leg must not claim keep-alive. */
    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, true, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(info.has_content_length);
    assert(info.upstream_poolable);
    assert(!info.keep_client_alive);
    assert(strstr(out, "Connection: close\r\n") != NULL);

    /* Upstream explicitly asked to close despite a valid Content-Length:
     * not poolable, even though the client leg can still be kept alive
     * (magnus is not obligated to mirror the upstream's own preference to
     * the client -- it fully controls and correctly frames what it sends
     * the client regardless of what happens to the now-doomed upstream
     * connection). */
    memcpy(raw,
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(info.has_content_length);
    assert(!info.upstream_poolable);
    assert(info.keep_client_alive);

    /* A duplicate Content-Length is a request-smuggling-relevant ambiguity
     * and must be rejected outright, exactly like the client-request-side
     * parser already does. */
    memcpy(raw,
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    /* A malformed Content-Length is likewise rejected, not silently
     * ignored or misparsed. */
    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    /* Reverse-proxy cache support (roadmap 2d-1): Cache-Control/Expires/
     * ETag/Last-Modified/Vary are captured (still forwarded to the client
     * normally, same as any other non-hop-by-hop header) and Set-Cookie's
     * mere presence is flagged. out_cacheable_prefix_length marks the end
     * of the pass-through headers, strictly before the affinity
     * Set-Cookie/Connection/X-Magnus-Via lines this function itself
     * appends -- none of the cache-relevant captures above appear after
     * it, so a cache entry storing only that prefix still has everything
     * it needs. */
    {
        size_t prefix_length = 0;
        memcpy(raw,
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 5\r\n"
            "Cache-Control: max-age=60\r\n"
            "Expires: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
            "ETag: \"abc123\"\r\n"
            "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT\r\n"
            "Vary: Accept-Encoding\r\n"
            "Set-Cookie: session=xyz\r\n"
            "\r\n", sizeof("HTTP/1.1 200 OK\r\n" "Content-Length: 5\r\n" "Cache-Control: max-age=60\r\n" "Expires: Sun, 06 Nov 1994 08:49:37 GMT\r\n" "ETag: \"abc123\"\r\n" "Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT\r\n" "Vary: Accept-Encoding\r\n" "Set-Cookie: session=xyz\r\n" "\r\n"));
        written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
            sizeof(out), "sess-token-abc", false, (size_t) -1, NULL, &info, &prefix_length);
        assert(written > 0);
        assert(info.has_set_cookie);
        assert(strcmp(info.cache_control, "max-age=60") == 0);
        assert(strcmp(info.expires, "Sun, 06 Nov 1994 08:49:37 GMT") == 0);
        assert(strcmp(info.etag, "\"abc123\"") == 0);
        assert(strcmp(info.last_modified,
                      "Mon, 01 Jan 2024 00:00:00 GMT") == 0);
        assert(strcmp(info.vary, "Accept-Encoding") == 0);
        assert(prefix_length > 0 && prefix_length < (size_t) written);
        assert(strstr(out, "Set-Cookie: session=xyz\r\n") != NULL);
        /* The prefix itself carries every pass-through header this
         * response had, verbatim, and nothing added afterward. */
        assert(memmem(out, prefix_length, "Cache-Control: max-age=60",
                     strlen("Cache-Control: max-age=60")) != NULL);
        assert(memmem(out, prefix_length, "Set-Cookie: session=xyz",
                     strlen("Set-Cookie: session=xyz")) != NULL);
        assert(memmem(out, prefix_length, "MAGNUS_AFFINITY",
                     strlen("MAGNUS_AFFINITY")) == NULL);
        assert(memmem(out, prefix_length, "X-Magnus-Via",
                     strlen("X-Magnus-Via")) == NULL);
    }

    /* Headers this response never carried leave the corresponding info
     * field empty, not garbage/uninitialized. */
    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(!info.has_set_cookie);
    assert(strcmp(info.cache_control, "") == 0);
    assert(strcmp(info.expires, "") == 0);
    assert(strcmp(info.etag, "") == 0);
    assert(strcmp(info.last_modified, "") == 0);
    assert(strcmp(info.vary, "") == 0);

    /* Roadmap 2a-2: content-type/content-encoding are captured the same
     * "still forwarded normally" way every other cache-relevant header
     * already is above. */
    memcpy(raw,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        "Content-Length: 100\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" "Content-Length: 100\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(strcmp(info.content_type, "text/plain") == 0);
    assert(!info.has_content_encoding);

    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n"
                "Content-Length: 100\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n" "Content-Length: 100\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(info.has_content_encoding);

    /* Roadmap 2a-2: compressed_content_length != (size_t) -1 replaces
     * the upstream's own Content-Length line (never forwarded verbatim
     * alongside it -- exactly one Content-Length line must ever appear)
     * with the compressed one, and adds Content-Encoding: gzip plus a
     * second Vary: Accept-Encoding line -- the same response the
     * ordinary (size_t) -1 call above already proved forwards a plain
     * Content-Length: 100 unmodified when compression is not in play. */
    memcpy(raw,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        "Content-Length: 100\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" "Content-Length: 100\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, 42, "gzip", &info, NULL);
    assert(written > 0);
    assert(strstr(out, "Content-Length: 42\r\n") != NULL);
    assert(strstr(out, "Content-Length: 100\r\n") == NULL);
    assert(strstr(out, "Content-Encoding: gzip\r\n") != NULL);
    assert(strstr(out, "Vary: Accept-Encoding\r\n") != NULL);
    {
        /* Exactly one Content-Length line, not two. */
        const char *first = strstr(out, "Content-Length:");
        assert(first != NULL);
        assert(strstr(first + 1, "Content-Length:") == NULL);
    }

    /* RT-164 merges upstream axes with the negotiated coding. */
    memcpy(raw,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        "Vary: Accept-Language\r\nContent-Length: 100\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" "Vary: Accept-Language\r\nContent-Length: 100\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, 42, "gzip", &info, NULL);
    assert(written > 0);
    assert(strstr(out, "Vary: Accept-Language, Accept-Encoding\r\n") != NULL);

    /* Roadmap 2a-5: the same compressed_content_length path, but with
     * "zstd" as compressed_content_encoding -- proves the %s substitution
     * is not hardcoded to "gzip" any more. */
    memcpy(raw,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        "Content-Length: 100\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" "Content-Length: 100\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, 42, "zstd", &info, NULL);
    assert(written > 0);
    assert(strstr(out, "Content-Length: 42\r\n") != NULL);
    assert(strstr(out, "Content-Encoding: zstd\r\n") != NULL);
    assert(strstr(out, "Vary: Accept-Encoding\r\n") != NULL);

    /* Roadmap 2a-6: same again with "br" (Brotli's own Content-Encoding
     * token, not "brotli"). */
    memcpy(raw,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        "Content-Length: 100\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" "Content-Length: 100\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, 42, "br", &info, NULL);
    assert(written > 0);
    assert(strstr(out, "Content-Length: 42\r\n") != NULL);
    assert(strstr(out, "Content-Encoding: br\r\n") != NULL);
    assert(strstr(out, "Vary: Accept-Encoding\r\n") != NULL);

    /* Cycle 2040, vulnerability 1-3: response header injection via a bare
     * LF in an upstream header value. strtok_r(raw, "\r\n", ...) split on
     * CR and LF *individually*, so an upstream that reflected user input
     * into a header value while filtering only the two-byte "\r\n"
     * sequence (a common application-framework shape) had its
     * non-compliant bare LF laundered into a complete, properly
     * CRLF-terminated extra header field on the way to the client --
     * session fixation via Set-Cookie, X-Frame-Options/CSP
     * neutralization, Content-Type overwrite. The whole response is now
     * failed closed (-1 -> 502 Bad Gateway at every call site) rather
     * than relayed in any form. */
    memcpy(raw,
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 2\r\n"
        "X-Echo: a\nSet-Cookie: session=attacker\n"
        "X-Frame-Options: ALLOWALL\r\n"
        "\r\n", sizeof("HTTP/1.1 200 OK\r\n" "Content-Length: 2\r\n" "X-Echo: a\nSet-Cookie: session=attacker\n" "X-Frame-Options: ALLOWALL\r\n" "\r\n"));
    out[0] = '\0';
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);
    /* Nothing of the injected fields is in the output buffer either, not
     * merely unreturned: no caller may relay a partial block. */
    assert(strstr(out, "session=attacker") == NULL);
    assert(strstr(out, "ALLOWALL") == NULL);

    /* A bare CR is rejected the same way (strtok_r accepted it as an
     * independent delimiter too). */
    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                "X-Echo: a\rSet-Cookie: session=attacker\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" "X-Echo: a\rSet-Cookie: session=attacker\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    /* A stray LF directly after a well-formed CRLF line -- what a run of
     * collapsed delimiters used to hide -- is rejected, not treated as an
     * early end of the header block. */
    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\n"
                "Set-Cookie: session=attacker\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\n" "Set-Cookie: session=attacker\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    /* A bare LF in the status line itself is no different. */
    memcpy(raw, "HTTP/1.1 200 OK\nContent-Length: 2\r\n\r\n", sizeof("HTTP/1.1 200 OK\nContent-Length: 2\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    /* header_length, not a NUL scan, is the boundary: bytes past it (a
     * response body, which shares the upstream read buffer) are never
     * parsed as header fields even when a NUL does not separate them. */
    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"
                "Set-Cookie: session=attacker\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n" "Set-Cookie: session=attacker\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw,
        strlen("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(strstr(out, "session=attacker") == NULL);

    /* Cycle 2040, vulnerability 1-3 (the same item's "additional
     * observation"): a status line must actually look like one. Without
     * an "HTTP/<digit>" prefix check, any non-HTTP service reachable via
     * SSRF whose greeting happened to carry a space and three digits was
     * promoted to a 200 OK and relayed. */
    memcpy(raw, "RTSP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", sizeof("RTSP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);
    memcpy(raw, "* OK 200 IMAP4rev1 ready\r\n\r\n", sizeof("* OK 200 IMAP4rev1 ready\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);
    memcpy(raw, "HTTP/ 200 OK\r\n\r\n", sizeof("HTTP/ 200 OK\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    /* A header value may still legitimately contain anything else,
     * including characters a naive CR/LF filter might over-reject. */
    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                "X-Echo: a b\tc;d=\"e\"\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" "X-Echo: a b\tc;d=\"e\"\r\n\r\n"));
    written = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
    assert(written > 0);
    assert(strstr(out, "X-Echo: a b\tc;d=\"e\"\r\n") != NULL);

    /* Cycle 2031 F-9: upstream epoll event fatality helper parity --
     * EPOLLERR is always fatal, while EPOLLHUP is fatal only when
     * EPOLLIN is absent so buffered bytes are drained before close. */
    assert(!magnus_upstream_event_fatal(0));
    assert(!magnus_upstream_event_fatal(EPOLLIN));
    assert(!magnus_upstream_event_fatal(EPOLLOUT));
    assert(!magnus_upstream_event_fatal(EPOLLRDHUP));
    assert(!magnus_upstream_event_fatal(EPOLLIN | EPOLLRDHUP));
    assert(!magnus_upstream_event_fatal(EPOLLIN | EPOLLHUP));
    assert(!magnus_upstream_event_fatal(EPOLLIN | EPOLLHUP | EPOLLRDHUP));
    assert(!magnus_upstream_event_fatal(EPOLLIN | EPOLLHUP | EPOLLOUT));
    assert(magnus_upstream_event_fatal(EPOLLHUP));
    assert(magnus_upstream_event_fatal(EPOLLHUP | EPOLLRDHUP));
    assert(magnus_upstream_event_fatal(EPOLLHUP | EPOLLOUT));
    assert(magnus_upstream_event_fatal(EPOLLERR));
    assert(magnus_upstream_event_fatal(EPOLLERR | EPOLLIN));
    assert(magnus_upstream_event_fatal(EPOLLERR | EPOLLHUP));
    assert(magnus_upstream_event_fatal(EPOLLERR | EPOLLHUP | EPOLLIN));

    /* Cycle 1031 M-4: multiple Cache-Control and Vary headers must be
     * comma-merged (never last-wins overwrite), and any capture buffer
     * overflow must latch cache_header_overflow=true plus fail-closed
     * sentinel values ("no-store" / "*") so caching is always declined. */
    {
        char big_raw[1024];
        char big_out[1024];

        memcpy(big_raw,
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 5\r\n"
            "Cache-Control: no-store\r\n"
            "Cache-Control: max-age=60\r\n"
            "\r\n", sizeof("HTTP/1.1 200 OK\r\n" "Content-Length: 5\r\n" "Cache-Control: no-store\r\n" "Cache-Control: max-age=60\r\n" "\r\n"));
        written = magnus_proxy_sanitize_response_headers(false, big_raw,
            strlen(big_raw), big_out, sizeof(big_out), NULL, false,
            (size_t) -1, NULL, &info, NULL);
        assert(written > 0);
        assert(!info.cache_header_overflow);
        assert(strcmp(info.cache_control, "no-store, max-age=60") == 0);

        memcpy(big_raw,
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 5\r\n"
            "Cache-Control: private\r\n"
            "Cache-Control: public, max-age=300\r\n"
            "\r\n", sizeof("HTTP/1.1 200 OK\r\n" "Content-Length: 5\r\n" "Cache-Control: private\r\n" "Cache-Control: public, max-age=300\r\n" "\r\n"));
        written = magnus_proxy_sanitize_response_headers(false, big_raw,
            strlen(big_raw), big_out, sizeof(big_out), NULL, false,
            (size_t) -1, NULL, &info, NULL);
        assert(written > 0);
        assert(!info.cache_header_overflow);
        assert(strcmp(info.cache_control, "private, public, max-age=300") == 0);

        memcpy(big_raw,
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 5\r\n"
            "Vary: *\r\n"
            "Vary: Accept-Encoding\r\n"
            "\r\n", sizeof("HTTP/1.1 200 OK\r\n" "Content-Length: 5\r\n" "Vary: *\r\n" "Vary: Accept-Encoding\r\n" "\r\n"));
        written = magnus_proxy_sanitize_response_headers(false, big_raw,
            strlen(big_raw), big_out, sizeof(big_out), NULL, false,
            (size_t) -1, NULL, &info, NULL);
        assert(written > 0);
        assert(!info.cache_header_overflow);
        assert(strcmp(info.vary, "*, Accept-Encoding") == 0);

        memcpy(big_raw,
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 5\r\n"
            "Vary: Cookie\r\n"
            "Vary: Accept-Encoding\r\n"
            "\r\n", sizeof("HTTP/1.1 200 OK\r\n" "Content-Length: 5\r\n" "Vary: Cookie\r\n" "Vary: Accept-Encoding\r\n" "\r\n"));
        written = magnus_proxy_sanitize_response_headers(false, big_raw,
            strlen(big_raw), big_out, sizeof(big_out), NULL, false,
            (size_t) -1, NULL, &info, NULL);
        assert(written > 0);
        assert(!info.cache_header_overflow);
        assert(strcmp(info.vary, "Cookie, Accept-Encoding") == 0);

        /* Overflowing Cache-Control across multiple lines: fails closed. */
        {
            char pad[160];
            memset(pad, 'a', sizeof(pad) - 1);
            pad[sizeof(pad) - 1] = '\0';
            assert(snprintf(big_raw, sizeof(big_raw),
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                "Cache-Control: x-pad1=%s\r\n"
                "Cache-Control: x-pad2=%s, max-age=60\r\n\r\n", pad, pad) >= 0);
            written = magnus_proxy_sanitize_response_headers(false, big_raw,
                strlen(big_raw), big_out, sizeof(big_out), NULL, false,
                (size_t) -1, NULL, &info, NULL);
            assert(written > 0);
            assert(info.cache_header_overflow);
            assert(strcmp(info.cache_control, "no-store") == 0);
        }

        /* Single oversized Cache-Control (>255 bytes): fails closed. */
        {
            char pad[270];
            memset(pad, 'b', sizeof(pad) - 1);
            pad[sizeof(pad) - 1] = '\0';
            assert(snprintf(big_raw, sizeof(big_raw),
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                "Cache-Control: max-age=60, x=%s\r\n\r\n", pad) >= 0);
            written = magnus_proxy_sanitize_response_headers(false, big_raw,
                strlen(big_raw), big_out, sizeof(big_out), NULL, false,
                (size_t) -1, NULL, &info, NULL);
            assert(written > 0);
            assert(info.cache_header_overflow);
            assert(strcmp(info.cache_control, "no-store") == 0);
        }

        /* Overflowing Vary (>127 bytes): fails closed to "*". */
        {
            char pad[140];
            memset(pad, 'v', sizeof(pad) - 1);
            pad[sizeof(pad) - 1] = '\0';
            assert(snprintf(big_raw, sizeof(big_raw),
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                "Vary: X-%s\r\n"
                "Vary: Accept-Encoding\r\n\r\n", pad) >= 0);
            written = magnus_proxy_sanitize_response_headers(false, big_raw,
                strlen(big_raw), big_out, sizeof(big_out), NULL, false,
                (size_t) -1, NULL, &info, NULL);
            assert(written > 0);
            assert(info.cache_header_overflow);
            assert(strcmp(info.vary, "*") == 0);
        }
    }

    /* Cycle 2031 pentest hardening: reject upstream response header names
     * containing whitespace/non-token chars, control bytes in values, and
     * non-empty lines lacking a colon. */
    memcpy(raw, "HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\n"
                "Content-Length: 2\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\n" "Content-Length: 2\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    memcpy(raw, "HTTP/1.1 200 OK\r\nX-Bad Name: evil\r\n"
                "Content-Length: 2\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nX-Bad Name: evil\r\n" "Content-Length: 2\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    memcpy(raw, "HTTP/1.1 200 OK\r\nX-Ctl: a\x0b" "b\r\n"
                "Content-Length: 2\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nX-Ctl: a\x0b" "b\r\n" "Content-Length: 2\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    memcpy(raw, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                "GarbageNoColon\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" "GarbageNoColon\r\n\r\n"));
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL) == -1);

    /* Cycle 2310 cross-review hardening: embedded NUL in response header
     * block must fail closed (-1) rather than truncating Cache-Control /
     * Content-Length, and status lines must carry strictly 3 ASCII digits
     * with no control bytes in the reason phrase. */
    {
        char nul_raw[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\099\r\n"
                         "Cache-Control: max-age=60\0, no-store\r\n\r\n";
        assert(magnus_proxy_sanitize_response_headers(false, nul_raw,
            sizeof(nul_raw) - 1, out, sizeof(out), NULL, false, (size_t) -1,
            NULL, &info, NULL) == -1);

        char nul_status[] = "HTTP/1.1 200 OK\0evil\r\nContent-Length: 0\r\n\r\n";
        assert(magnus_proxy_sanitize_response_headers(false, nul_status,
            sizeof(nul_status) - 1, out, sizeof(out), NULL, false, (size_t) -1,
            NULL, &info, NULL) == -1);
    }
    {
        const char *bad_status[] = {
            "HTTP/1.1 +200 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 -18446744073709551416 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1  200 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200abc OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\x07" "bell\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\x7f\r\nContent-Length: 0\r\n\r\n",
            /* Cycle 2320 red-team: version token control bytes / junk */
            "HTTP/1\x01 200 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1\x7f 200 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1\t 200 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1evil 200 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1 200 OK\r\nContent-Length: 0\r\n\r\n",
            NULL
        };
        for (size_t i = 0; bad_status[i] != NULL; i++) {
            assert(strlen(bad_status[i]) < sizeof(raw));
            memcpy(raw, bad_status[i], strlen(bad_status[i]) + 1);
            assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw),
                out, sizeof(out), NULL, false, (size_t) -1, NULL, &info,
                NULL) == -1);
        }
        /* NUL position variants: header name start/middle/end, before CRLF */
        {
            char n1[] = "HTTP/1.1 200 OK\r\n\0X-A: 1\r\n\r\n";
            char n2[] = "HTTP/1.1 200 OK\r\nX-\0A: 1\r\n\r\n";
            char n3[] = "HTTP/1.1 200 OK\r\nX-A\0: 1\r\n\r\n";
            char n4[] = "HTTP/1.1 200 OK\r\nX-A: 1\0\r\n\r\n";
            assert(magnus_proxy_sanitize_response_headers(false, n1, sizeof(n1) - 1,
                out, sizeof(out), NULL, false, (size_t) -1, NULL, &info,
                NULL) == -1);
            assert(magnus_proxy_sanitize_response_headers(false, n2, sizeof(n2) - 1,
                out, sizeof(out), NULL, false, (size_t) -1, NULL, &info,
                NULL) == -1);
            assert(magnus_proxy_sanitize_response_headers(false, n3, sizeof(n3) - 1,
                out, sizeof(out), NULL, false, (size_t) -1, NULL, &info,
                NULL) == -1);
            assert(magnus_proxy_sanitize_response_headers(false, n4, sizeof(n4) - 1,
                out, sizeof(out), NULL, false, (size_t) -1, NULL, &info,
                NULL) == -1);
        }
        /* Cycle 0431 cross red-team: split Cache-Control headers where the
         * first leaves a quoted-string open and the second also has a '"'
         * (e.g. `private, no-store, ext2="`) must fail closed per-header
         * before comma-merging, so the second header cannot accidentally
         * close the first header's quote and hide private/no-store. */
        {
            memcpy(raw,
                "HTTP/1.1 200 OK\r\n"
                "Cache-Control: max-age=3600, ext=\"a\r\n"
                "Cache-Control: private, no-store, ext2=\"\r\n"
                "Content-Length: 2\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\n" "Cache-Control: max-age=3600, ext=\"a\r\n" "Cache-Control: private, no-store, ext2=\"\r\n" "Content-Length: 2\r\n\r\n"));
            int w = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw),
                out, sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
            assert(w > 0);
            assert(info.cache_header_overflow);
            assert(strcmp(info.cache_control, "no-store") == 0);

            memcpy(raw,
                "HTTP/1.1 200 OK\r\n"
                "Cache-Control: max-age=3600, ext=\"foo\\\r\n"
                "Cache-Control: private, no-store, x=\"\r\n"
                "Content-Length: 2\r\n\r\n", sizeof("HTTP/1.1 200 OK\r\n" "Cache-Control: max-age=3600, ext=\"foo\\\r\n" "Cache-Control: private, no-store, x=\"\r\n" "Content-Length: 2\r\n\r\n"));
            w = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw),
                out, sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
            assert(w > 0);
            assert(info.cache_header_overflow);
            assert(strcmp(info.cache_control, "no-store") == 0);
        }
    }

    /* RT-131: every delimiter split, including quoted extensions, a
     * binary payload and the final CRLF. No output for metadata alone. */
    {
        const char wire[] = "2;x=\"a;b\"\r\na\0\r\n1\r\nb\r\n0\r\n"
                            "Keep-Alive: ignored\r\ngrpc-status: 13\r\n\r\n";
        magnus_chunks_t c = { .active = true };
        bool eof = false;
        size_t used = 0;
        for (size_t i = 0; i < sizeof(wire) - 1; i++) {
            char ch = wire[i];
            size_t n = 1;
            assert(!eof);
            assert(magnus_chunks_read(&c, &ch, &n, &eof));
            if (n) out[used++] = ch;
        }
        assert(eof && used == 3 && !memcmp(out, "a\0b", 3));
        assert(!strcmp(c.grpc_status, "13"));
        const char *bad[] = {
            "1\na\r\n", "1\r\na!\n", "0\r\n\r\nextra",
            "10000000000000000\r\n", "0\r\nBad Name: a\r\n\r\n",
            "0\r\ngrpc-status: x\r\n\r\n", "2;=\r\n"
        };
        for (size_t i = 0; i < 7; i++) {
            c = (magnus_chunks_t) { .active = true };
            assert(strlen(bad[i]) < sizeof(raw));
            memcpy(raw, bad[i], strlen(bad[i]) + 1);
            size_t n = strlen(raw);
            assert(!magnus_chunks_read(&c, raw, &n, &eof));
        }
        /* RT-146: the same section, now asserted as a captured trailer
         * list rather than only as a grpc-status string -- Keep-Alive
         * (hop-by-hop) must not be one of its entries. */
        assert(c.trailer_count == 0);
    }

    /* ---- cycle0031 RT-146: trailer propagation -------------------- */

    /* The relayable/forbidden rule itself. Everything RFC 9110 6.5.1
     * forbids in a trailer section, every hop-by-hop field, every
     * cookie field and any pseudo-header is refused; gRPC's own
     * trailers and arbitrary trailing metadata are not. */
    {
        static const char *const refused[] = {
            "connection", "keep-alive", "proxy-authenticate",
            "proxy-authorization", "te", "trailer", "trailers",
            "transfer-encoding", "upgrade", "content-length", "host",
            "expect", "if-match", "if-modified-since", "if-none-match",
            "if-range", "if-unmodified-since", "max-forwards", "range",
            "authorization", "www-authenticate", "content-encoding",
            "content-range", "content-type", "cache-control", "date",
            "expires", "location", "retry-after", "vary", "warning",
            "cookie", "set-cookie", "set-cookie2",
            /* case-insensitive, per RFC 9110 5.1 */
            "Content-Length", "SET-COOKIE", "TrAnSfEr-EnCoDiNg",
            "age", "AgE", "Proxy-Connection", "Content-Location", "Content-Language",
            "X-MaGnUs-ReQuEsT-Id",
            /* pseudo-headers and the empty name */
            ":status", ":path", ""
        };
        static const char *const allowed[] = {
            "grpc-status", "grpc-message", "grpc-status-details-bin",
            "x-custom-trailer", "server-timing", "etag", "last-modified",
            "server", "x-magnus-anything"
        };
        for (size_t i = 0; i < sizeof(refused) / sizeof(*refused); i++)
            assert(!magnus_proxy_trailer_relayable(refused[i]));
        for (size_t i = 0; i < sizeof(allowed) / sizeof(*allowed); i++)
            assert(magnus_proxy_trailer_relayable(allowed[i]));
    }

    /* Capture: wire order preserved, names lower-cased (so one captured
     * section can be submitted as h2/h3 trailers as-is), values
     * OWS-trimmed, forbidden names absent, grpc-status still mirrored
     * into its own observability slot. */
    {
        magnus_chunks_t c = { .active = true };
        bool eof = false;
        size_t n;
        memcpy(raw, "5\r\nhello\r\n0\r\n"
                    "Grpc-Status: 7\r\n"
                    "grpc-message:   permission denied  \r\n"
                    "Content-Length: 999\r\n"
                    "Set-Cookie: SESSION=pwned\r\n"
                    "Cache-Control: no-store\r\n"
                    "X-Custom-Trailer: v1\r\n\r\n",
               sizeof("5\r\nhello\r\n0\r\n"
                      "Grpc-Status: 7\r\n"
                      "grpc-message:   permission denied  \r\n"
                      "Content-Length: 999\r\n"
                      "Set-Cookie: SESSION=pwned\r\n"
                      "Cache-Control: no-store\r\n"
                      "X-Custom-Trailer: v1\r\n\r\n"));
        n = strlen(raw);
        assert(magnus_chunks_read(&c, raw, &n, &eof));
        assert(eof && n == 5 && !memcmp(raw, "hello", 5));
        assert(c.trailer_count == 3);
        assert(!strcmp(c.trailers[0].name, "grpc-status"));
        assert(!strcmp(c.trailers[0].value, "7"));
        assert(!strcmp(c.trailers[1].name, "grpc-message"));
        assert(!strcmp(c.trailers[1].value, "permission denied"));
        assert(!strcmp(c.trailers[2].name, "x-custom-trailer"));
        assert(!strcmp(c.trailers[2].value, "v1"));
        assert(!strcmp(c.grpc_status, "7"));
        assert(!c.trailer_overflow);
    }

    /* A field name the response's own Connection header listed is
     * connection-specific (RFC 9110 7.6.1) and must not be relayed --
     * as a trailer just as much as as a header. */
    {
        magnus_chunks_t c = { .active = true };
        bool eof = false;
        size_t n;
        memcpy(raw, "0\r\ngrpc-status: 9\r\nx-keep: kept\r\n\r\n",
               sizeof("0\r\ngrpc-status: 9\r\nx-keep: kept\r\n\r\n"));
        memcpy(c.connection_options, "keep-alive, grpc-status",
               sizeof("keep-alive, grpc-status"));
        n = strlen(raw);
        assert(magnus_chunks_read(&c, raw, &n, &eof));
        assert(eof && c.trailer_count == 1);
        assert(!strcmp(c.trailers[0].name, "x-keep"));
        assert(c.grpc_status[0] == '\0');

        /* A Connection value too long to record fails closed: nothing is
         * relayable, because the names that could not be recorded are
         * exactly the ones that would otherwise slip through. */
        c = (magnus_chunks_t) { .active = true,
                                .connection_options_overflow = true };
        memcpy(raw, "0\r\ngrpc-status: 9\r\nx-keep: kept\r\n\r\n",
               sizeof("0\r\ngrpc-status: 9\r\nx-keep: kept\r\n\r\n"));
        n = strlen(raw);
        eof = false;
        assert(magnus_chunks_read(&c, raw, &n, &eof));
        assert(eof && c.trailer_count == 0 && c.grpc_status[0] == '\0');
    }

    /* More trailers than the relay carries: bounded, flagged, and never
     * truncated into a partial field. */
    {
        magnus_chunks_t c = { .active = true };
        bool eof = false;
        size_t n;
        char *w = raw;
        { int k = snprintf(w, 64, "0\r\n"); assert(k > 0); w += k; }
        for (int i = 1; i <= MAGNUS_PROXY_TRAILERS_MAX + 2; i++)
            { int k = snprintf(w, 64, "x-t%d: v%d\r\n", i, i); assert(k > 0); w += k; }
        assert(snprintf(w, 64, "\r\n") > 0);
        n = strlen(raw);
        assert(!magnus_chunks_read(&c, raw, &n, &eof));
        assert(!eof && c.trailer_count == MAGNUS_PROXY_TRAILERS_MAX);
        assert(c.trailer_overflow);
        assert(!strcmp(c.trailers[MAGNUS_PROXY_TRAILERS_MAX - 1].name,
                       "x-t8"));
    }

    /* An over-long trailer value is dropped whole, not relayed as a
     * prefix of itself. */
    {
        magnus_chunks_t c = { .active = true };
        bool eof = false;
        size_t n;
        char *w = raw;
        { int k = snprintf(w, 64, "0\r\nx-long: "); assert(k > 0); w += k; }
        for (int i = 0; i < 400; i++) *w++ = 'A';
        assert(snprintf(w, 64, "\r\nx-short: ok\r\n\r\n") > 0);
        n = strlen(raw);
        assert(magnus_chunks_read(&c, raw, &n, &eof));
        assert(eof && c.trailer_count == 1 && c.trailer_overflow);
        assert(!strcmp(c.trailers[0].name, "x-short"));
    }

    /* The client-facing Trailer announcement: taken from the upstream's
     * own declaration, filtered the same way the relay is, and absent
     * entirely when the upstream declared nothing. */
    {
        magnus_proxy_response_info_t info;
        int w;

        assert(snprintf(raw, sizeof(raw), "%s", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                    "Trailer: grpc-status, Grpc-Message, X-Custom\r\n\r\n") > 0);
        w = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
            sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
        assert(w > 0 && info.chunked);
        assert(!strcmp(info.trailer_declared,
                       "grpc-status, Grpc-Message, X-Custom"));
        /* The hop-by-hop Trailer field itself is never relayed. */
        assert(strstr(out, "Trailer:") == NULL);

        /* Forbidden and connection-option names are filtered out of the
         * announcement too, so it can never promise a trailer the relay
         * is about to drop. */
        assert(snprintf(raw, sizeof(raw), "%s", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                    "Connection: keep-alive, x-conn\r\n"
                    "Trailer: grpc-status, Content-Length, Set-Cookie, "
                    "x-conn, x-keep\r\n\r\n") > 0);
        w = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
            sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
        assert(w > 0);
        assert(!strcmp(info.trailer_declared, "grpc-status, x-keep"));
        assert(!strcmp(info.connection_options, "keep-alive, x-conn"));

        /* No declaration upstream -> nothing to announce. */
        assert(snprintf(raw, sizeof(raw), "%s", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n") > 0);
        w = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
            sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
        assert(w > 0 && info.trailer_declared[0] == '\0');

        /* A declaration of nothing but forbidden names announces
         * nothing, rather than an empty Trailer field. */
        assert(snprintf(raw, sizeof(raw), "%s", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                    "Trailer: Content-Length, Transfer-Encoding\r\n\r\n") > 0);
        w = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
            sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
        assert(w > 0 && info.trailer_declared[0] == '\0');

        /* More names than the relay can carry: reject the response. */
        {
            char declared[512] = "HTTP/1.1 200 OK\r\n"
                                 "Transfer-Encoding: chunked\r\nTrailer: x-t1";
            for (int i = 2; i <= MAGNUS_PROXY_TRAILERS_MAX + 1; i++)
                assert(snprintf(declared + strlen(declared), 512 - strlen(declared), ", x-t%d", i) > 0);
            memcpy(declared + strlen(declared), "\r\n\r\n", sizeof("\r\n\r\n"));
            memcpy(raw, declared, strlen(declared) + 1);
            w = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
                sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
            assert(w == -1 && info.trailer_declared[0] == '\0');
        }

        for (int width = 63; width <= 64; width++) {
            magnus_chunks_t c = { .active = true };
            bool eof = false;
            int n = snprintf(raw, sizeof(raw),
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                "Trailer: a,b,c,d,e,f,g,%0*d\r\n\r\n", width, 1);
            assert(n > 0 && (size_t)n < sizeof(raw));
            w = magnus_proxy_sanitize_response_headers(false, raw, (size_t)n, out,
                sizeof(out), NULL, false, (size_t)-1, NULL, &info, NULL);
            if (width == 63) assert(w > 0 && strlen(info.trailer_declared) == 84);
            else assert(w == -1);
            n = snprintf(raw, sizeof(raw), "0\r\n%0*d: v\r\n\r\n", width, 1);
            assert(n > 0 && (size_t)n < sizeof(raw));
            size_t bytes = (size_t)n;
            assert(magnus_chunks_read(&c, raw, &bytes, &eof) == (width == 63));
            assert(eof == (width == 63) && c.trailer_overflow == (width == 64));

        }

        /* Two Trailer fields are one comma-joined list (RFC 9110 5.3). */
        assert(snprintf(raw, sizeof(raw), "%s", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                    "Trailer: grpc-status\r\nTrailer: grpc-message\r\n\r\n") > 0);
        w = magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
            sizeof(out), NULL, false, (size_t) -1, NULL, &info, NULL);
        assert(w > 0);
        assert(!strcmp(info.trailer_declared, "grpc-status, grpc-message"));
    }
    return 0;
}
