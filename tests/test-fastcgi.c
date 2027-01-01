#include "magnus_fastcgi.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int
main(void)
{
    /* Record header roundtrip. */
    {
        unsigned char buf[MAGNUS_FASTCGI_HEADER_LEN];
        unsigned char type;
        uint16_t request_id;
        size_t content_length;
        unsigned char padding_length;

        magnus_fastcgi_write_header(buf, MAGNUS_FASTCGI_STDOUT, 1, 4096);
        assert(buf[0] == MAGNUS_FASTCGI_VERSION);
        assert(buf[6] == 0 && buf[7] == 0); /* padding/reserved always 0 */
        assert(magnus_fastcgi_read_header(buf, &type, &request_id,
                                          &content_length, &padding_length));
        assert(type == MAGNUS_FASTCGI_STDOUT);
        assert(request_id == 1);
        assert(content_length == 4096);
        assert(padding_length == 0);

        /* A wrong version byte is rejected outright. */
        buf[0] = 9;
        assert(!magnus_fastcgi_read_header(buf, &type, &request_id,
                                           &content_length, &padding_length));
    }

    /* BEGIN_REQUEST body. */
    {
        unsigned char buf[8];
        magnus_fastcgi_write_begin_request_body(buf,
            MAGNUS_FASTCGI_ROLE_RESPONDER, 0);
        assert(buf[0] == 0 && buf[1] == 1); /* role, big-endian */
        assert(buf[2] == 0); /* flags */
        for (int i = 3; i < 8; i++) assert(buf[i] == 0);
    }

    /* Name-value encoding: short (1-byte length) form. */
    {
        unsigned char buf[64];
        size_t n = magnus_fastcgi_encode_nv("REQUEST_METHOD", "GET", buf,
                                            sizeof(buf));
        assert(n == 1 + 1 + 14 + 3);
        assert(buf[0] == 14); /* name length */
        assert(buf[1] == 3);  /* value length */
        assert(memcmp(buf + 2, "REQUEST_METHOD", 14) == 0);
        assert(memcmp(buf + 16, "GET", 3) == 0);
    }

    /* Name-value encoding: long (4-byte length, high bit set) form, once
     * a value is >= 128 bytes. */
    {
        unsigned char buf[512];
        char big[200];
        size_t n;
        memset(big, 'x', sizeof(big));
        big[sizeof(big) - 1] = '\0';
        n = magnus_fastcgi_encode_nv("V", big, buf, sizeof(buf));
        assert(n == 1 + 4 + 1 + (sizeof(big) - 1));
        assert(buf[0] == 1); /* name length, short form */
        assert((buf[1] & 0x80) != 0); /* value length, long form */
        assert(memcmp(buf + 1, "\x80\x00\x00\xc7", 4) == 0); /* 199 = 0xc7 */
    }

    /* Encoding fails cleanly (returns 0) when it would not fit. */
    {
        unsigned char buf[4];
        assert(magnus_fastcgi_encode_nv("REQUEST_METHOD", "GET", buf,
                                        sizeof(buf)) == 0);
        assert(magnus_fastcgi_encode_nv(NULL, "GET", buf, sizeof(buf)) == 0);
        assert(magnus_fastcgi_encode_nv("A", NULL, buf, sizeof(buf)) == 0);
        assert(magnus_fastcgi_encode_nv("A", "B", NULL, 16) == 0);
    }

    /* RT-196: FastCGI 3.4 1-byte vs 4-byte nameLength encoding boundary
     * (127B -> 1-byte 0x7f; 128B -> 4-byte 0x80 0x00 0x00 0x80; 261B and
     * 4005B with long value). */
    {
        unsigned char buf[4608];
        char name127[128];
        char name128[129];
        char name261[262];
        char name4005[4006];
        char val200[201];
        size_t n = 0;

        memset(name127, 'N', 127);
        name127[127] = '\0';
        n = magnus_fastcgi_encode_nv(name127, "ok", buf, sizeof(buf));
        assert(n == 1 + 1 + 127 + 2);
        assert(buf[0] == 127);
        assert(buf[1] == 2);
        assert(memcmp(buf + 2, name127, 127) == 0);
        assert(memcmp(buf + 129, "ok", 2) == 0);
        assert(magnus_fastcgi_encode_nv(name127, "ok", buf, n - 1) == 0);
        assert(magnus_fastcgi_encode_nv(name127, "ok", buf, n) == n);

        memset(name128, 'M', 128);
        name128[128] = '\0';
        n = magnus_fastcgi_encode_nv(name128, "ok", buf, sizeof(buf));
        assert(n == 4 + 1 + 128 + 2);
        assert(memcmp(buf, "\x80\x00\x00\x80", 4) == 0);
        assert(buf[4] == 2);
        assert(memcmp(buf + 5, name128, 128) == 0);
        assert(memcmp(buf + 133, "ok", 2) == 0);
        assert(magnus_fastcgi_encode_nv(name128, "ok", buf, n - 1) == 0);

        memset(name261, 'P', 261);
        name261[261] = '\0';
        n = magnus_fastcgi_encode_nv(name261, "v", buf, sizeof(buf));
        assert(n == 4 + 1 + 261 + 1);
        assert(memcmp(buf, "\x80\x00\x01\x05", 4) == 0);
        assert(buf[4] == 1);
        assert(memcmp(buf + 5, name261, 261) == 0);

        memset(name4005, 'Q', 4005);
        name4005[4005] = '\0';
        memset(val200, 'V', 200);
        val200[200] = '\0';
        n = magnus_fastcgi_encode_nv(name4005, val200, buf, sizeof(buf));
        assert(n == 4 + 4 + 4005 + 200);
        assert(memcmp(buf, "\x80\x00\x0f\xa5", 4) == 0);
        assert(memcmp(buf + 4, "\x80\x00\x00\xc8", 4) == 0);
        assert(memcmp(buf + 8, name4005, 4005) == 0);
        assert(memcmp(buf + 4013, val200, 200) == 0);
    }

    /* Body boundary detection: \r\n\r\n. */
    {
        const char *data = "Status: 200 OK\r\nX-A: b\r\n\r\nBODY";
        size_t header_text_length;
        const char *body = magnus_fastcgi_find_body(data, strlen(data),
                                                     &header_text_length);
        assert(body != NULL);
        assert(header_text_length == strlen("Status: 200 OK\r\nX-A: b"));
        assert(strcmp(body, "BODY") == 0);
    }

    /* Body boundary detection: bare \n\n (some real applications only
     * ever send this). */
    {
        const char *data = "X-A: b\n\nBODY";
        size_t header_text_length;
        const char *body = magnus_fastcgi_find_body(data, strlen(data),
                                                     &header_text_length);
        assert(body != NULL);
        assert(header_text_length == strlen("X-A: b"));
        assert(strcmp(body, "BODY") == 0);
    }

    /* No blank line yet -- not malformed, just incomplete. */
    {
        const char *data = "X-A: b\r\nX-B: c\r\n";
        size_t header_text_length;
        assert(magnus_fastcgi_find_body(data, strlen(data),
                                        &header_text_length) == NULL);
    }

    /* Header translation: no Status: line defaults to 200 OK, an
     * application Content-Length/Connection/Status is discarded in
     * favor of what this function itself decides, and every other
     * header line passes through untouched. */
    {
        const char *headers =
            "Content-Type: text/html\r\n"
            "Status: 999\r\n" /* overwritten below by the real block */
            "X-App: yes\r\n";
        char out[1024];
        unsigned status = 0;
        int n;
        /* (deliberately not using the bogus Status: 999 above -- build a
         * clean no-Status block instead, tested separately below) */
        const char *clean = "Content-Type: text/html\r\nX-App: yes\r\n";
        n = magnus_fastcgi_translate_headers(false, clean, strlen(clean), 42,
                                             false, false,
                                             NULL, "magnus-fastcgi/0.1", out,
                                             sizeof(out), &status);
        assert(n > 0);
        assert(status == 200);
        assert(strncmp(out, "HTTP/1.1 200 OK\r\n", 17) == 0);
        assert(strstr(out, "Content-Type: text/html\r\n") != NULL);
        assert(strstr(out, "X-App: yes\r\n") != NULL);
        assert(strstr(out, "Content-Length: 42\r\n") != NULL);
        assert(strstr(out, "Connection: keep-alive\r\n") != NULL);
        assert(strstr(out, "X-Magnus-Via: magnus-fastcgi/0.1\r\n") != NULL);
        assert(strstr(out, "Set-Cookie:") == NULL);
        (void) headers;
    }

    /* Header translation: `via` is written verbatim as X-Magnus-Via --
     * roadmap 5b-1 (SCGI dispatch) reuses this same function for its
     * own response translation (see magnus_scgi.h's own top comment),
     * so this must reflect whichever protocol the caller actually
     * passes, never a hardcoded name (a real bug this codebase shipped
     * and fixed during 5b-1's own live testing: every SCGI response
     * claimed X-Magnus-Via: magnus-fastcgi/0.1 before `via` existed). */
    {
        const char *clean = "Content-Type: text/html\r\n";
        char out[1024];
        unsigned status = 0;
        int n = magnus_fastcgi_translate_headers(false, clean, strlen(clean), 0,
                                                 false, false, NULL,
                                                 "magnus-scgi/0.1", out,
                                                 sizeof(out), &status);
        assert(n > 0);
        assert(strstr(out, "X-Magnus-Via: magnus-scgi/0.1\r\n") != NULL);
        assert(strstr(out, "magnus-fastcgi") == NULL);
    }

    /* Header translation: a non-NULL affinity_cookie_value (roadmap
     * 5a-5) appends a Set-Cookie in the same format magnus_proxy_
     * sanitize_response_headers() already uses. */
    {
        const char *clean = "Content-Type: text/html\r\n";
        char out[1024];
        unsigned status = 0;
        int n = magnus_fastcgi_translate_headers(false, clean, strlen(clean), 0,
                                                 false, false, "05-abc123",
                                                 "magnus-fastcgi/0.1", out,
                                                 sizeof(out), &status);
        assert(n > 0);
        assert(strstr(out,
            "Set-Cookie: MAGNUS_AFFINITY=05-abc123; Path=/; HttpOnly; "
            "SameSite=Lax\r\n") != NULL);
    }

    /* Header translation: an explicit Status: line sets the real status
     * and reason, and is itself never passed through as an ordinary
     * header. A matching Content-Length is validated and canonicalized,
     * and Connection headers the application sent are replaced with the
     * gateway's client-driven decision. */
    {
        const char *hdrs =
            "Status: 201 Created\r\n"
            "Content-Length: 3\r\n"
            "Connection: keep-alive\r\n"
            "X-App: yes\r\n";
        char out[1024];
        unsigned status = 0;
        int n = magnus_fastcgi_translate_headers(false, hdrs, strlen(hdrs), 3,
                                                 false, true,
                                                 NULL, "magnus-fastcgi/0.1",
                                                 out, sizeof(out), &status);
        assert(n > 0);
        assert(status == 201);
        assert(strncmp(out, "HTTP/1.1 201 Created\r\n", 22) == 0);
        assert(strstr(out, "Content-Length: 3\r\n") != NULL);
        assert(strstr(out, "Connection: close\r\n") != NULL);
        assert(strstr(out, "X-App: yes\r\n") != NULL);
    }

    /* Status: line with no reason phrase -- reason defaults to "OK". */
    {
        const char *hdrs = "Status: 404\r\n";
        char out[1024];
        unsigned status = 0;
        int n = magnus_fastcgi_translate_headers(false, hdrs, strlen(hdrs), 0,
                                                 false, false,
                                                 NULL, "magnus-fastcgi/0.1",
                                                 out, sizeof(out), &status);
        assert(n > 0);
        assert(status == 404);
        assert(strncmp(out, "HTTP/1.1 404 OK\r\n", 17) == 0);
    }

    /* A malformed Status: line's numeric code is rejected. */
    {
        const char *hdrs = "Status: not-a-number\r\n";
        char out[1024];
        unsigned status = 0;
        assert(magnus_fastcgi_translate_headers(false, hdrs, strlen(hdrs), 0,
                                                false, false,
                                                NULL, "magnus-fastcgi/0.1",
                                                out, sizeof(out),
                                                &status) == -1);
    }

    /* Too-small an output buffer fails cleanly. */
    {
        const char *hdrs = "X-App: yes\r\n";
        char out[8];
        unsigned status = 0;
        assert(magnus_fastcgi_translate_headers(false, hdrs, strlen(hdrs), 0,
                                                false, false,
                                                NULL, "magnus-fastcgi/0.1",
                                                out, sizeof(out),
                                                &status) == -1);
    }

    /* Cycle 2040, vulnerability 1-3: this translator split its header
     * block with strtok_r(scratch, "\r\n", ...) too, so CR and LF each
     * acted as an independent delimiter and runs of them collapsed. A
     * bare LF stays a legitimate terminator here -- RFC 3875 4.1 defines
     * CGI response headers in terms of NL, and magnus_fastcgi_find_body()
     * already honors an "\n\n" block terminator -- but it is consumed as
     * the terminator exactly once, and a bare CR (never a line ending in
     * any spec) now fails the response closed instead of being promoted
     * to a field boundary and re-emitted as a properly CRLF-terminated
     * header of its own. */
    {
        char out[1024];
        unsigned status = 0;

        /* An LF-only header block still translates, field for field. */
        const char *lf_only = "Status: 200 OK\nContent-Type: text/html\n"
                              "X-App: yes";
        int n = magnus_fastcgi_translate_headers(false, lf_only, strlen(lf_only), 5,
                                                 false, false, NULL,
                                                 "magnus-fastcgi/0.1", out,
                                                 sizeof(out), &status);
        assert(n > 0);
        assert(status == 200);
        assert(strstr(out, "Content-Type: text/html\r\n") != NULL);
        assert(strstr(out, "X-App: yes\r\n") != NULL);

        /* A bare CR inside a value is rejected outright -- it must never
         * become "Set-Cookie: session=attacker" on the wire. */
        {
            const char *cr_injected =
                "Content-Type: text/html\nX-Echo: a\r"
                "Set-Cookie: session=attacker\n";
            out[0] = '\0';
            assert(magnus_fastcgi_translate_headers(false, cr_injected,
                strlen(cr_injected), 5, false, false, NULL,
                "magnus-fastcgi/0.1", out, sizeof(out), &status) == -1);
            assert(strstr(out, "session=attacker") == NULL);
        }

        /* Every line this translator emits is CRLF-terminated with no
         * stray CR or LF left inside any value: scan the whole output for
         * a CR that is not immediately followed by LF, and for an LF that
         * is not immediately preceded by CR. */
        {
            const char *mixed = "Status: 200 OK\r\nContent-Type: text/html\n"
                                "X-App: yes\n";
            size_t index;
            n = magnus_fastcgi_translate_headers(false, mixed, strlen(mixed), 5,
                                                 false, false, NULL,
                                                 "magnus-fastcgi/0.1", out,
                                                 sizeof(out), &status);
            assert(n > 0);
            for (index = 0; index < (size_t) n; index++) {
                if (out[index] == '\r')
                    assert(index + 1 < (size_t) n && out[index + 1] == '\n');
                if (out[index] == '\n')
                    assert(index > 0 && out[index - 1] == '\r');
            }
        }
    }

    /* Cycle 1031 M-5: FastCGI/SCGI response translator must reject
     * Transfer-Encoding (fail-closed -> 502) to prevent CL+TE response
     * smuggling or silent chunked-body corruption, and strip other
     * RFC 9110 7.6.1 hop-by-hop headers. */
    {
        char out[1024];
        unsigned status = 0;
        const char *te_hdrs[] = {
            "Status: 200 OK\r\nTransfer-Encoding: chunked\r\n"
            "Content-Type: text/plain\r\n",
            "Content-Type: text/plain\n transfer-encoding: chunked\n",
            "Content-Type: text/plain\r\nTransfer-Encoding : chunked\r\n",
            "Content-Type: text/plain\r\ntransfer-encoding: gzip, chunked\r\n",
            NULL
        };
        for (size_t i = 0; te_hdrs[i] != NULL; i++) {
            out[0] = '\0';
            assert(magnus_fastcgi_translate_headers(false, te_hdrs[i],
                strlen(te_hdrs[i]), 5, false, false, NULL, "magnus-fastcgi/0.1",
                out, sizeof(out), &status) == -1);
            assert(strstr(out, "Transfer-Encoding") == NULL);
            assert(strstr(out, "transfer-encoding") == NULL);
            /* Same translator serves SCGI too. */
            out[0] = '\0';
            assert(magnus_fastcgi_translate_headers(false, te_hdrs[i],
                strlen(te_hdrs[i]), 5, false, false, NULL, "magnus-scgi/0.1",
                out, sizeof(out), &status) == -1);
        }

        /* Non-TE hop-by-hop headers are stripped without failing. */
        {
            const char *hop =
                "Status: 200 OK\r\n"
                "Content-Type: text/plain\r\n"
                "Keep-Alive: timeout=5\r\n"
                "Upgrade: websocket\r\n"
                "TE: trailers\r\n"
                "Trailer: X-Sum\r\n"
                "Proxy-Connection: keep-alive\r\n"
                "X-App: preserved\r\n";
            int n = magnus_fastcgi_translate_headers(false, hop, strlen(hop), 5,
                                                     false, false, NULL,
                                                     "magnus-fastcgi/0.1", out,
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

    /* Cycle 2310 cross-review hardening: control/non-token chars in header
     * names (e.g. Transfer-Encoding\x0b: chunked bypassing TE stripping),
     * control bytes in header values, embedded NUL, and malformed Status:. */
    {
        char out[1024];
        unsigned status = 0;
        const char *bad_hdrs[] = {
            "Status: 200 OK\r\nTransfer-Encoding\x0b: chunked\r\n",
            "Status: 200 OK\r\nTransfer-Encoding\x0c: chunked\r\n",
            "Status: 200 OK\r\nTransfer-Encoding\x7f: chunked\r\n",
            "Status: 200 OK\r\nX-Ctl: a\x0b" "b\r\n",
            "Status: +200 OK\r\nContent-Type: text/plain\r\n",
            "Status: 200abc OK\r\nContent-Type: text/plain\r\n",
            "Status: 200 OK\x07\r\nContent-Type: text/plain\r\n",
            /* Duplicate Status: header fails closed (RFC 3875 6.3.3). */
            "Status: 200 OK\r\nStatus: +500\r\nContent-Type: text/plain\r\n",
            "Status: 200 OK\r\nStatus: 403 Forbidden\r\nContent-Type: text/plain\r\n",
            /* Cycle 0631 cross red-team: tab after Status code, interim 1xx
             * status codes, colon-less garbage lines, and empty field names
             * must fail closed (-1) on both FastCGI and SCGI. */
            "Status: 200\tOK\r\nContent-Type: text/plain\r\n",
            "Status: 100 Continue\r\nContent-Type: text/plain\r\n",
            "Status: 101 Switching Protocols\r\nContent-Type: text/plain\r\n",
            "Status: 103 Early Hints\r\nContent-Type: text/plain\r\n",
            "Status: 200 OK\r\nGarbageNoColon\r\n",
            "Status: 200 OK\r\n: empty-name\r\n",
            NULL
        };
        for (size_t i = 0; bad_hdrs[i] != NULL; i++) {
            assert(magnus_fastcgi_translate_headers(false, bad_hdrs[i],
                strlen(bad_hdrs[i]), 5, false, false, NULL, "magnus-fastcgi/0.1",
                out, sizeof(out), &status) == -1);
            assert(magnus_fastcgi_translate_headers(false, bad_hdrs[i],
                strlen(bad_hdrs[i]), 5, false, false, NULL, "magnus-scgi/0.1",
                out, sizeof(out), &status) == -1);
        }
        {
            const char nul_hdr[] = "Status: 200 OK\r\nX-A: ok\0evil\r\n";
            assert(magnus_fastcgi_translate_headers(false, nul_hdr,
                sizeof(nul_hdr) - 1, 5, false, false, NULL, "magnus-fastcgi/0.1",
                out, sizeof(out), &status) == -1);
        }
    }

    /* RT-161: RFC 3875 6.2.3 Location-only redirect (302 Found) and strict
     * Content-Length validation on both FastCGI and SCGI. */
    {
        char out[1024];
        unsigned status = 0;
        const char *loc_only = "Location: https://example.test/next\r\n";
        const char *loc_with_hdr = "X-App: yes\r\nLocation: /relative\r\n";
        const char *loc_with_status =
            "Location: https://example.test/perm\r\n"
            "Status: 301 Moved Permanently\r\n";
        const char *loc_empty = "Location:   \r\n";
        const char *cl_ows = "Status: 200 OK\r\nContent-Length:  5 \t\r\n";
        const char *cl_head = "Status: 200 OK\r\nContent-Length: 42\r\n";
        const char *cl_304 = "Status: 304 Not Modified\r\nContent-Length: 42\r\n";
        const char *bad_cl_hdrs[] = {
            /* Short / truncated (CL > body_length=5) */
            "Status: 200 OK\r\nContent-Length: 100\r\n",
            /* Excess bytes (CL < body_length=5) */
            "Status: 200 OK\r\nContent-Length: 2\r\n",
            /* Conflicting duplicate CL */
            "Status: 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n",
            /* Identical duplicate CL */
            "Status: 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n",
            /* Comma-separated CL list */
            "Status: 200 OK\r\nContent-Length: 5, 10\r\n",
            "Status: 200 OK\r\nContent-Length: 5, 5\r\n",
            /* Malformed / signed / empty / overflow */
            "Status: 200 OK\r\nContent-Length: abc\r\n",
            "Status: 200 OK\r\nContent-Length: -5\r\n",
            "Status: 200 OK\r\nContent-Length: +5\r\n",
            "Status: 200 OK\r\nContent-Length: \r\n",
            "Status: 200 OK\r\nContent-Length: 99999999999999999999999999\r\n",
            NULL
        };

        /* Location alone without Status -> 302 Found on both FastCGI & SCGI. */
        assert(magnus_fastcgi_translate_headers(false, loc_only,
            strlen(loc_only), 0, false, false, NULL, "magnus-fastcgi/0.1",
            out, sizeof(out), &status) > 0);
        assert(status == 302);
        assert(strncmp(out, "HTTP/1.1 302 Found\r\n", 20) == 0);
        assert(strstr(out, "Location: https://example.test/next\r\n") != NULL);

        assert(magnus_fastcgi_translate_headers(false, loc_only,
            strlen(loc_only), 0, false, false, NULL, "magnus-scgi/0.1",
            out, sizeof(out), &status) > 0);
        assert(status == 302);
        assert(strncmp(out, "HTTP/1.1 302 Found\r\n", 20) == 0);

        /* Location + extra header without Status -> 302 Found. */
        assert(magnus_fastcgi_translate_headers(false, loc_with_hdr,
            strlen(loc_with_hdr), 0, false, false, NULL, "magnus-fastcgi/0.1",
            out, sizeof(out), &status) > 0);
        assert(status == 302);

        /* Explicit Status overrides Location default regardless of order. */
        assert(magnus_fastcgi_translate_headers(false, loc_with_status,
            strlen(loc_with_status), 0, false, false, NULL, "magnus-fastcgi/0.1",
            out, sizeof(out), &status) > 0);
        assert(status == 301);
        assert(strncmp(out, "HTTP/1.1 301 Moved Permanently\r\n", 32) == 0);

        /* Empty Location does not promote to 302. */
        assert(magnus_fastcgi_translate_headers(false, loc_empty,
            strlen(loc_empty), 0, false, false, NULL, "magnus-fastcgi/0.1",
            out, sizeof(out), &status) > 0);
        assert(status == 200);

        /* Matching Content-Length with OWS succeeds. */
        assert(magnus_fastcgi_translate_headers(false, cl_ows, strlen(cl_ows),
            5, false, false, NULL, "magnus-fastcgi/0.1", out, sizeof(out),
            &status) > 0);
        assert(status == 200);
        assert(strstr(out, "Content-Length: 5\r\n") != NULL);

        /* RFC 9110 8.6: zero-body HEAD and 304 preserve declared CL;
         * non-zero mismatched HEAD still fails closed. */
        assert(magnus_fastcgi_translate_headers(false, cl_head, strlen(cl_head),
            0, true, false, NULL, "magnus-fastcgi/0.1", out, sizeof(out),
            &status) > 0);
        assert(status == 200);
        assert(strstr(out, "Content-Length: 42\r\n") != NULL);
        assert(magnus_fastcgi_translate_headers(false, cl_head, strlen(cl_head),
            5, true, false, NULL, "magnus-fastcgi/0.1", out, sizeof(out),
            &status) == -1);
        assert(magnus_fastcgi_translate_headers(false, cl_304, strlen(cl_304),
            0, false, false, NULL, "magnus-fastcgi/0.1", out, sizeof(out),
            &status) > 0);
        assert(status == 304);
        assert(strstr(out, "Content-Length: 42\r\n") != NULL);

        /* All malformed / duplicate / mismatched CL inputs fail closed (-1). */
        for (size_t i = 0; bad_cl_hdrs[i] != NULL; i++) {
            assert(magnus_fastcgi_translate_headers(false, bad_cl_hdrs[i],
                strlen(bad_cl_hdrs[i]), 5, false, false, NULL,
                "magnus-fastcgi/0.1", out, sizeof(out), &status) == -1);
            assert(magnus_fastcgi_translate_headers(false, bad_cl_hdrs[i],
                strlen(bad_cl_hdrs[i]), 5, false, false, NULL,
                "magnus-scgi/0.1", out, sizeof(out), &status) == -1);
        }
    }

    assert(printf("test-fastcgi: ok\n") >= 0);
    return 0;
}
