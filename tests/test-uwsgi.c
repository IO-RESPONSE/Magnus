#include "magnus_uwsgi.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int
main(void)
{
    /* Packet header: modifier1, little-endian 16-bit size, modifier2 --
     * the one place this protocol differs from FastCGI's own
     * big-endian convention. */
    {
        unsigned char buf[MAGNUS_UWSGI_HEADER_LEN];
        magnus_uwsgi_write_header(buf, 0, 0x0102, 0);
        assert(buf[0] == 0);
        assert(buf[1] == 0x02); /* low byte first (little-endian) */
        assert(buf[2] == 0x01);
        assert(buf[3] == 0);
    }

    /* Var encoding: 2-byte LE namelen + name + 2-byte LE valuelen +
     * value, no terminator of any kind. */
    {
        unsigned char buf[64];
        size_t n = magnus_uwsgi_encode_var("REQUEST_METHOD", "GET", buf,
                                           sizeof(buf));
        assert(n == 2 + 14 + 2 + 3);
        assert(buf[0] == 14 && buf[1] == 0);
        assert(memcmp(buf + 2, "REQUEST_METHOD", 14) == 0);
        assert(buf[16] == 3 && buf[17] == 0);
        assert(memcmp(buf + 18, "GET", 3) == 0);
    }

    /* Too small a buffer is rejected. */
    {
        unsigned char buf[4];
        assert(magnus_uwsgi_encode_var("REQUEST_METHOD", "GET", buf,
                                       sizeof(buf)) == 0);
    }

    /* Header translation: a real "HTTP/1.1 200 OK" first line (the
     * shape a real uWSGI server actually sends -- confirmed via direct
     * testing against uWSGI 2.0.31, see magnus_uwsgi.h's own top
     * comment) sets the real status, and is itself never passed
     * through as an ordinary header line. */
    {
        const char *hdrs = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                           "X-App: yes\r\n";
        char out[1024];
        unsigned status = 0;
        int n = magnus_uwsgi_translate_headers(hdrs, strlen(hdrs), 42, false,
                                               false, NULL, out, sizeof(out),
                                               &status);
        assert(n > 0);
        assert(status == 200);
        assert(strncmp(out, "HTTP/1.1 200 OK\r\n", 17) == 0);
        assert(strstr(out, "Content-Type: text/plain\r\n") != NULL);
        assert(strstr(out, "X-App: yes\r\n") != NULL);
        assert(strstr(out, "Content-Length: 42\r\n") != NULL);
        assert(strstr(out, "Connection: keep-alive\r\n") != NULL);
        assert(strstr(out, "X-Magnus-Via: magnus-uwsgi/0.1\r\n") != NULL);
        /* the real status line itself never leaks through as a literal
         * pass-through header a second time */
        assert(strstr(out + 17, "HTTP/1.1 200 OK") == NULL);
    }

    /* A non-200 status line. */
    {
        const char *hdrs = "HTTP/1.1 201 Created\r\nContent-Type: "
                           "text/plain\r\n";
        char out[1024];
        unsigned status = 0;
        int n = magnus_uwsgi_translate_headers(hdrs, strlen(hdrs), 8, false,
                                               true, NULL, out, sizeof(out),
                                               &status);
        assert(n > 0);
        assert(status == 201);
        assert(strncmp(out, "HTTP/1.1 201 Created\r\n", 22) == 0);
        assert(strstr(out, "Connection: close\r\n") != NULL);
    }

    /* No reason phrase -- defaults to "OK". */
    {
        const char *hdrs = "HTTP/1.1 404\r\n";
        char out[1024];
        unsigned status = 0;
        int n = magnus_uwsgi_translate_headers(hdrs, strlen(hdrs), 0, false,
                                               false, NULL, out, sizeof(out),
                                               &status);
        assert(n > 0);
        assert(status == 404);
        assert(strncmp(out, "HTTP/1.1 404 OK\r\n", 17) == 0);
    }

    /* A first line that is not HTTP-status-shaped at all falls back to
     * 200 OK (the same tolerant default magnus_fastcgi_translate_
     * headers() uses when no Status: line is present) -- this only
     * matters for a malformed/non-conforming application, since a real
     * uWSGI server always sends a real status line. */
    {
        const char *hdrs = "Content-Type: text/plain\r\nX-App: yes\r\n";
        char out[1024];
        unsigned status = 0;
        int n = magnus_uwsgi_translate_headers(hdrs, strlen(hdrs), 5, false,
                                               false, NULL, out, sizeof(out),
                                               &status);
        assert(n > 0);
        assert(status == 200);
        assert(strncmp(out, "HTTP/1.1 200 OK\r\n", 17) == 0);
        assert(strstr(out, "Content-Type: text/plain\r\n") != NULL);
        assert(strstr(out, "X-App: yes\r\n") != NULL);
    }

    /* affinity_cookie_value appends a Set-Cookie in the same format
     * every other dispatch path already uses. */
    {
        const char *hdrs = "HTTP/1.1 200 OK\r\n";
        char out[1024];
        unsigned status = 0;
        int n = magnus_uwsgi_translate_headers(hdrs, strlen(hdrs), 0, false,
                                               false, "05-abc123", out,
                                               sizeof(out), &status);
        assert(n > 0);
        assert(strstr(out,
            "Set-Cookie: MAGNUS_AFFINITY=05-abc123; Path=/; HttpOnly; "
            "SameSite=Lax\r\n") != NULL);
    }

    /* No affinity cookie -- no Set-Cookie at all. */
    {
        const char *hdrs = "HTTP/1.1 200 OK\r\n";
        char out[1024];
        unsigned status = 0;
        int n = magnus_uwsgi_translate_headers(hdrs, strlen(hdrs), 0, false,
                                               false, NULL, out, sizeof(out),
                                               &status);
        assert(n > 0);
        assert(strstr(out, "Set-Cookie:") == NULL);
    }

    /* Too-small an output buffer fails cleanly. */
    {
        const char *hdrs = "HTTP/1.1 200 OK\r\nX-App: yes\r\n";
        char out[8];
        unsigned status = 0;
        assert(magnus_uwsgi_translate_headers(hdrs, strlen(hdrs), 0, false,
                                              false, NULL, out, sizeof(out),
                                              &status) == -1);
    }

    /* Cycle 2040, vulnerability 1-3: the same strtok_r(scratch, "\r\n",
     * ...) CR/LF-as-independent-delimiters laundering tests/test-fastcgi.c
     * documents in full, in this gateway's own copy of the translator. */
    {
        char out[1024];
        unsigned status = 0;
        const char *injected = "HTTP/1.1 200 OK\r\nX-Echo: a\r"
                               "Set-Cookie: session=attacker\r\n";
        out[0] = '\0';
        assert(magnus_uwsgi_translate_headers(injected, strlen(injected), 0,
                                              false, false, NULL, out,
                                              sizeof(out), &status) == -1);
        assert(strstr(out, "session=attacker") == NULL);
    }
    {
        /* An LF-terminated block from a CGI-family app still translates,
         * and every value it relays comes out with no stray CR or LF
         * inside it. */
        char out[1024];
        unsigned status = 0;
        const char *lf_only = "HTTP/1.1 200 OK\nContent-Type: text/html\n"
                              "X-App: yes\n";
        size_t index;
        int n = magnus_uwsgi_translate_headers(lf_only, strlen(lf_only), 0,
                                               false, false, NULL, out,
                                               sizeof(out), &status);
        assert(n > 0);
        assert(status == 200);
        assert(strstr(out, "Content-Type: text/html\r\n") != NULL);
        assert(strstr(out, "X-App: yes\r\n") != NULL);
        for (index = 0; index < (size_t) n; index++) {
            if (out[index] == '\r')
                assert(index + 1 < (size_t) n && out[index + 1] == '\n');
            if (out[index] == '\n')
                assert(index > 0 && out[index - 1] == '\r');
        }
    }

    /* Cycle 1031 M-5: uWSGI response translator must reject
     * Transfer-Encoding (fail-closed -> 502) and strip other RFC 9110
     * 7.6.1 hop-by-hop headers, matching FastCGI/SCGI. */
    {
        char out[1024];
        unsigned status = 0;
        const char *te_hdrs[] = {
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
            "Content-Type: text/plain\r\n",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\n",
            NULL
        };
        for (size_t i = 0; te_hdrs[i] != NULL; i++) {
            out[0] = '\0';
            assert(magnus_uwsgi_translate_headers(te_hdrs[i],
                strlen(te_hdrs[i]), 5, false, false, NULL, out, sizeof(out),
                &status) == -1);
            assert(strstr(out, "Transfer-Encoding") == NULL);
            assert(strstr(out, "transfer-encoding") == NULL);
        }

        {
            const char *hop =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/plain\r\n"
                "Keep-Alive: timeout=5\r\n"
                "Upgrade: h2c\r\n"
                "TE: trailers\r\n"
                "Trailer: X-Sum\r\n"
                "Proxy-Connection: keep-alive\r\n"
                "X-App: preserved\r\n";
            int n = magnus_uwsgi_translate_headers(hop, strlen(hop), 5, false,
                                                   false, NULL, out,
                                                   sizeof(out), &status);
            assert(n > 0);
            assert(strstr(out, "Keep-Alive") == NULL);
            assert(strstr(out, "Upgrade") == NULL);
            assert(strstr(out, "TE:") == NULL);
            assert(strstr(out, "Trailer:") == NULL);
            assert(strstr(out, "Proxy-Connection") == NULL);
            assert(strstr(out, "X-App: preserved\r\n") != NULL);
            assert(strstr(out, "Content-Length: 5\r\n") != NULL);
        }
    }

    /* Cycle 2310 cross-review hardening: control/non-token bytes in header
     * names (e.g. Transfer-Encoding\x0c: chunked), control bytes in header
     * values or status reason, and embedded NUL fail closed (-1). */
    {
        char out[1024];
        unsigned status = 0;
        const char *bad_hdrs[] = {
            "HTTP/1.1 200 OK\r\nTransfer-Encoding\x0b: chunked\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding\x0c: chunked\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding\x7f: chunked\r\n",
            "HTTP/1.1 200 OK\r\nX-Ctl: a\x0b" "b\r\n",
            "HTTP/1.1 200 OK\x07\r\nContent-Type: text/plain\r\n",
            /* Cycle 2320 red-team: malformed HTTP/ status lines must fail
             * closed (-1) rather than silently promoting to 200 OK. */
            "HTTP/1.1 +200 OK\r\nContent-Type: text/plain\r\n",
            "HTTP/1.1 200\tOK\r\nContent-Type: text/plain\r\n",
            "HTTP/1.1 999 Bad\r\nContent-Type: text/plain\r\n",
            "HTTP/1.1 200abc OK\r\nContent-Type: text/plain\r\n",
            "HTTP/1.1\x01 200 OK\r\nContent-Type: text/plain\r\n",
            "HTTP/1 200 OK\r\nContent-Type: text/plain\r\n",
            "HTTP/1.1 \r\nContent-Type: text/plain\r\n",
            /* Cycle 0631 cross red-team: interim 1xx status codes, malformed
             * non-"HTTP/" status lines (lowercase/leading space), colon-less
             * header lines, empty header names, and CGI Status: without an
             * HTTP/ status line must fail closed (-1). */
            "HTTP/1.1 100 Continue\r\nContent-Type: text/plain\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nContent-Type: text/plain\r\n",
            "HTTP/1.1 103 Early Hints\r\nContent-Type: text/plain\r\n",
            "http/1.1 500 Bad\r\nContent-Type: text/plain\r\n",
            " HTTP/1.1 500 Bad\r\nContent-Type: text/plain\r\n",
            "HTTP/1.1 200 OK\r\nGarbageNoColon\r\n",
            "HTTP/1.1 200 OK\r\n: empty-name\r\n",
            "Status: 403 Forbidden\r\nContent-Type: text/plain\r\n",
            NULL
        };
        for (size_t i = 0; bad_hdrs[i] != NULL; i++) {
            assert(magnus_uwsgi_translate_headers(bad_hdrs[i],
                strlen(bad_hdrs[i]), 5, false, false, NULL, out, sizeof(out),
                &status) == -1);
        }
        {
            const char nul_hdr[] = "HTTP/1.1 200 OK\r\nX-A: ok\0evil\r\n";
            const char nul_st[] = "HTTP/1.1 200 OK\0evil\r\nContent-Type: text/plain\r\n";
            const char nul_nm[] = "HTTP/1.1 200 OK\r\nX-A\0: ok\r\n";
            assert(magnus_uwsgi_translate_headers(nul_hdr,
                sizeof(nul_hdr) - 1, 5, false, false, NULL, out, sizeof(out),
                &status) == -1);
            assert(magnus_uwsgi_translate_headers(nul_st,
                sizeof(nul_st) - 1, 5, false, false, NULL, out, sizeof(out),
                &status) == -1);
            assert(magnus_uwsgi_translate_headers(nul_nm,
                sizeof(nul_nm) - 1, 5, false, false, NULL, out, sizeof(out),
                &status) == -1);
        }
    }

    /* RT-161: strict HTTP/1.0|1.1 version validation, Content-Length
     * validation/mismatch rejection, and Location-only 302 fallback. */
    {
        char out[1024];
        unsigned status = 0;
        const char *http10 = "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n";
        const char *loc_only = "Location: https://example.test/next\r\n";
        const char *loc_explicit =
            "HTTP/1.1 200 OK\r\nLocation: https://example.test/next\r\n";
        const char *cl_head = "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n";
        const char *cl_304 =
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n";
        const char *bad_rt161[] = {
            /* Unsupported HTTP versions */
            "HTTP/9.9 200 OK\r\nContent-Type: text/plain\r\n",
            "HTTP/0.9 200 OK\r\nContent-Type: text/plain\r\n",
            "HTTP/1.2 200 OK\r\nContent-Type: text/plain\r\n",
            "HTTP/2.0 200 OK\r\nContent-Type: text/plain\r\n",
            "HTTP/1.10 200 OK\r\nContent-Type: text/plain\r\n",
            "HTTP/",
            /* Short / excess / duplicate / malformed Content-Length */
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 5, 10\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: -5\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: +5\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: \r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\n",
            NULL
        };

        /* HTTP/1.0 with matching Content-Length succeeds. */
        assert(magnus_uwsgi_translate_headers(http10, strlen(http10), 5, false,
            false, NULL, out, sizeof(out), &status) > 0);
        assert(status == 200);
        assert(strstr(out, "Content-Length: 5\r\n") != NULL);

        /* Location without HTTP status line defaults to 302 Found;
         * explicit HTTP/1.1 200 OK preserves 200. */
        assert(magnus_uwsgi_translate_headers(loc_only, strlen(loc_only), 0,
            false, false, NULL, out, sizeof(out), &status) > 0);
        assert(status == 302);
        assert(strncmp(out, "HTTP/1.1 302 Found\r\n", 20) == 0);
        assert(magnus_uwsgi_translate_headers(loc_explicit,
            strlen(loc_explicit), 0, false, false, NULL, out, sizeof(out),
            &status) > 0);
        assert(status == 200);

        /* RFC 9110 8.6 zero-body HEAD / 304 preserve declared CL;
         * non-zero mismatched HEAD fails closed. */
        assert(magnus_uwsgi_translate_headers(cl_head, strlen(cl_head), 0, true,
            false, NULL, out, sizeof(out), &status) > 0);
        assert(strstr(out, "Content-Length: 42\r\n") != NULL);
        assert(magnus_uwsgi_translate_headers(cl_head, strlen(cl_head), 5, true,
            false, NULL, out, sizeof(out), &status) == -1);
        assert(magnus_uwsgi_translate_headers(cl_304, strlen(cl_304), 0, false,
            false, NULL, out, sizeof(out), &status) > 0);
        assert(status == 304);
        assert(strstr(out, "Content-Length: 42\r\n") != NULL);

        for (size_t i = 0; bad_rt161[i] != NULL; i++) {
            assert(magnus_uwsgi_translate_headers(bad_rt161[i],
                strlen(bad_rt161[i]), 5, false, false, NULL, out, sizeof(out),
                &status) == -1);
        }
    }

    assert(printf("test-uwsgi: ok\n") >= 0);
    return 0;
}
