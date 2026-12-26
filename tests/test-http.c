#include "magnus_http.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static magnus_http_result_t
parse(const char *text, magnus_http_request_t *request)
{
    return magnus_http_parse(text, strlen(text), request);
}

int
main(void)
{
    magnus_http_request_t request;
    assert(parse("GET /x HTTP/1.1\r\nHost: example\r\n\r\n", &request)
           == MAGNUS_HTTP_OK);
    assert(strcmp(request.method, "GET") == 0);
    assert(strcmp(request.target, "/x") == 0);
    assert(!request.close_connection);
    assert(parse("GET / HTTP/1.1\r\n\r\n", &request)
           == MAGNUS_HTTP_BAD_REQUEST);
    assert(parse("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", &request)
           == MAGNUS_HTTP_BAD_REQUEST);
    assert(parse("GET / HTTP/2.0\r\nHost: a\r\n\r\n", &request)
           == MAGNUS_HTTP_VERSION_UNSUPPORTED);
    assert(parse("GET relative HTTP/1.1\r\nHost: a\r\n\r\n", &request)
           == MAGNUS_HTTP_BAD_REQUEST);
    assert(parse("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", &request)
           == MAGNUS_HTTP_OK);
    assert(!request.close_connection);

    assert(parse("GET /x HTTP/1.1\r\nHost: a\r\n"
                 "Cookie: foo=1; MAGNUS_AFFINITY=abc123; bar=2\r\n\r\n",
                 &request) == MAGNUS_HTTP_OK);
    assert(strcmp(request.affinity_key, "abc123") == 0);
    assert(parse("GET /x HTTP/1.1\r\nHost: a\r\nCookie: MAGNUS_AFFINITY=xyz\r\n\r\n",
                 &request) == MAGNUS_HTTP_OK);
    assert(strcmp(request.affinity_key, "xyz") == 0);
    assert(parse("GET /x HTTP/1.1\r\nHost: a\r\nCookie: other=1\r\n\r\n", &request)
           == MAGNUS_HTTP_OK);
    assert(request.affinity_key[0] == '\0');
    assert(parse("GET /x HTTP/1.1\r\nHost: a\r\n\r\n", &request) == MAGNUS_HTTP_OK);
    assert(request.affinity_key[0] == '\0');

    /* --- path traversal safety (cycle1906 finding 1-1) --- */

    /* The rules static-file serving has always applied, now shared with
     * every dispatch path that turns a request path into a filesystem
     * path (FastCGI SCRIPT_FILENAME, SCGI/uwsgi DOCUMENT_ROOT +
     * SCRIPT_NAME/PATH_INFO). */
    assert(magnus_http_path_traversal_safe("/"));
    assert(magnus_http_path_traversal_safe("/index.html"));
    assert(magnus_http_path_traversal_safe("/a/b/c.php"));
    assert(magnus_http_path_traversal_safe("/dir/"));
    assert(magnus_http_path_traversal_safe("/.well-known/acme/x"));
    assert(magnus_http_path_traversal_safe("/index.php/a/b"));
    /* The query string is exempt -- it never becomes a filesystem path,
     * and "//" inside a query value is ordinary traffic. */
    assert(magnus_http_path_traversal_safe("/a.php?next=http://x//y"));
    assert(magnus_http_path_traversal_safe("/a.php?p=../../x"));
    /* ...and everything that makes a path ambiguous is rejected. */
    assert(!magnus_http_path_traversal_safe("/app/../../../../tmp/evil.php"));
    assert(!magnus_http_path_traversal_safe("/app/x/../y.php"));
    assert(!magnus_http_path_traversal_safe("/./x"));
    assert(!magnus_http_path_traversal_safe("/a//b"));
    assert(!magnus_http_path_traversal_safe("/a/."));
    assert(!magnus_http_path_traversal_safe("/a/.."));
    assert(!magnus_http_path_traversal_safe("/%2e%2e/x"));
    assert(!magnus_http_path_traversal_safe("/a%20b"));
    assert(!magnus_http_path_traversal_safe("relative"));
    assert(!magnus_http_path_traversal_safe(NULL));

    /* --- target normalization (cycle1906 finding 1-2) --- */

    {
        char out[MAGNUS_HTTP_NORMALIZED_MAX];
#define NORMALIZES_TO(in, expected) \
    do { \
        assert(magnus_http_normalize_target((in), out, sizeof(out))); \
        assert(strcmp(out, (expected)) == 0); \
    } while (0)
#define REJECTS(in) \
    assert(!magnus_http_normalize_target((in), out, sizeof(out)))

        /* Every spelling an upstream resolves back to "/admin" is
         * canonicalized to exactly that, which is what makes an
         * action=deny on path_prefix=/admin unbypassable. */
        NORMALIZES_TO("/admin/.", "/admin/");
        NORMALIZES_TO("/admin/x/%2e%2e?q", "/admin/?q");
        NORMALIZES_TO("/admin/..", "/");
        NORMALIZES_TO("/admin", "/admin");
        NORMALIZES_TO("/%61dmin", "/admin");
        NORMALIZES_TO("/%41DMIN", "/ADMIN");
        NORMALIZES_TO("/./admin", "/admin");
        NORMALIZES_TO("//admin", "/admin");
        NORMALIZES_TO("///admin", "/admin");
        NORMALIZES_TO("/x/../admin", "/admin");
        NORMALIZES_TO("/x/y/../../admin", "/admin");
        NORMALIZES_TO("/x/%2e%2e/admin", "/admin");
        /* An encoded separator decodes to a real one -- the same
         * reading nginx and mainstream frameworks apply. */
        NORMALIZES_TO("/admin%2fusers", "/admin/users");
        NORMALIZES_TO("/admin%2Fusers", "/admin/users");
        /* Ordinary requests pass through untouched, trailing '/' and
         * query string included (the query is never decoded). */
        NORMALIZES_TO("/", "/");
        NORMALIZES_TO("/hello.txt", "/hello.txt");
        NORMALIZES_TO("/dir/", "/dir/");
        NORMALIZES_TO("/api/foo?x=1", "/api/foo?x=1");
        NORMALIZES_TO("/api/foo?x=a%2fb", "/api/foo?x=a%2fb");
        NORMALIZES_TO("/a%20b", "/a b");
        NORMALIZES_TO("/.well-known/x", "/.well-known/x");
        /* Resolving back down to the root never doubles its '/'. */
        NORMALIZES_TO("/x/..", "/");
        NORMALIZES_TO("/x/..//", "/");
        NORMALIZES_TO("/x/.", "/x/");

        /* Double-encoding policy: percent-decoding runs strictly once,
         * so "%252e%252e" decodes to literal "%2e%2e" and never
         * collapses into a parent path (nor climbs above root). */
        NORMALIZES_TO("/a/%252e%252e/x", "/a/%2e%2e/x");
        NORMALIZES_TO("/%252e%252e/x", "/%2e%2e/x");
        NORMALIZES_TO("/%2561/x", "/%61/x");
        NORMALIZES_TO("/a/%252f/x", "/a/%2f/x");

        /* No canonical meaning at all -> the caller answers 400. */
        REJECTS("/../etc/passwd");            /* climbs above the root */
        REJECTS("/%2e%2e/etc/passwd");        /* ...encoded */
        REJECTS("/a/../../etc/passwd");
        REJECTS("/%zz");                      /* malformed escape */
        REJECTS("/%4");                       /* truncated escape */
        REJECTS("/%");
        REJECTS("/%00");                      /* decodes to NUL */
        REJECTS("/%0a");                      /* decodes to a control byte */
        REJECTS("/%7f");                      /* decodes to DEL */
        REJECTS("relative");                  /* not origin-form */
        REJECTS(NULL);

        /* A result that does not fit is refused rather than truncated:
         * truncation is what would silently turn a long protected path
         * into a different, shorter one. */
        assert(!magnus_http_normalize_target("/abcdefgh", out, 4));
#undef REJECTS
#undef NORMALIZES_TO
    }

    /* --- literal /proxy mount forwarding (cycle2124 F-1/F-12) --- */

    {
        char out[MAGNUS_HTTP_NORMALIZED_MAX];
#define FORWARDS_TO(in, expected) \
    do { \
        assert(magnus_http_literal_proxy_target((in), out, sizeof(out))); \
        assert(strcmp(out, (expected)) == 0); \
    } while (0)
        FORWARDS_TO("/proxy", "/");
        FORWARDS_TO("/proxy?x=1", "/?x=1");
        FORWARDS_TO("/proxy/", "/");
        FORWARDS_TO("/proxy/foo", "/foo");
        FORWARDS_TO("/proxy/x/../admin", "/admin");
        FORWARDS_TO("/proxy/x/../a%20b%3F?q=%2f", "/a%20b%3F?q=%2f");
        FORWARDS_TO("/proxy/a%5cb", "/a%5Cb");
        /* A pop across the mount point is refused outright, even when
         * later segments rebuild the prefix. */
        assert(!magnus_http_literal_proxy_target("/proxy/../admin",
                                                 out, sizeof(out)));
        assert(!magnus_http_literal_proxy_target("/proxy/a/../../etc",
                                                 out, sizeof(out)));
        assert(!magnus_http_literal_proxy_target("/proxy/../proxy/foo",
                                                 out, sizeof(out)));
#undef FORWARDS_TO
    }

    /* Cycle 2040, vulnerability 1-3: the strict response-header-block
     * line iterator the three upstream/gateway response translators use
     * instead of strtok_r(block, "\r\n", ...), which treated CR and LF
     * as independent delimiters and so promoted a bare LF inside an
     * upstream header *value* into a real field boundary that was then
     * re-emitted as a properly CRLF-terminated header of its own. */
    {
        char block[256];
        magnus_http_header_lines_t lines;
        char *line;

#define BLOCK(text) do { \
            strcpy(block, text); \
            magnus_http_header_lines_init(&lines, block, strlen(block), \
                                         allow_lf); \
        } while (0)

        /* HTTP mode: only a CRLF *sequence* ends a line. */
        {
            const bool allow_lf = false;

            BLOCK("HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n");
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "HTTP/1.1 200 OK") == 0);
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "A: 1") == 0);
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "B: 2") == 0);
            /* The blank line that ends the block is a line of its own,
             * never collapsed into the one before it (strtok_r's own
             * run-of-delimiters merging is exactly what made a bare LF
             * indistinguishable from a real boundary). */
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "") == 0);
            assert(magnus_http_header_lines_next(&lines) == NULL);
            assert(!magnus_http_header_lines_malformed(&lines));

            /* A bare LF inside a value is never a boundary -- the whole
             * block is malformed, so the caller fails the response
             * closed instead of relaying any part of it. */
            BLOCK("A: x\nSet-Cookie: evil\r\n\r\n");
            assert(magnus_http_header_lines_next(&lines) == NULL);
            assert(magnus_http_header_lines_malformed(&lines));

            /* ...and neither is a bare CR. */
            BLOCK("A: x\rSet-Cookie: evil\r\n\r\n");
            assert(magnus_http_header_lines_next(&lines) == NULL);
            assert(magnus_http_header_lines_malformed(&lines));

            /* A trailing LF after a complete CRLF line is still a stray
             * control byte, not an empty line. */
            BLOCK("A: 1\r\n\nB: 2\r\n");
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "A: 1") == 0);
            assert(magnus_http_header_lines_next(&lines) == NULL);
            assert(magnus_http_header_lines_malformed(&lines));

            /* An unterminated final line (how magnus_fastcgi_find_body()
             * hands back its header text: the last field stops right at
             * the blank-line separator) is returned as that last line. */
            BLOCK("A: 1\r\nB: 2");
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "A: 1") == 0);
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "B: 2") == 0);
            assert(magnus_http_header_lines_next(&lines) == NULL);
            assert(!magnus_http_header_lines_malformed(&lines));
        }

        /* CGI-family mode: a bare LF is a legitimate terminator (RFC 3875
         * 4.1), consumed exactly once, so no line it hands back can still
         * carry one; a bare CR is still malformed. */
        {
            const bool allow_lf = true;

            BLOCK("Status: 200 OK\nContent-Type: text/plain\n");
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "Status: 200 OK") == 0);
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "Content-Type: text/plain") == 0);
            assert(magnus_http_header_lines_next(&lines) == NULL);
            assert(!magnus_http_header_lines_malformed(&lines));

            /* Mixed terminators in one block are each honored once -- a
             * run of them never collapses into a single boundary. */
            BLOCK("A: 1\r\n\nB: 2\n");
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "A: 1") == 0);
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "") == 0);
            line = magnus_http_header_lines_next(&lines);
            assert(line != NULL && strcmp(line, "B: 2") == 0);
            assert(magnus_http_header_lines_next(&lines) == NULL);
            assert(!magnus_http_header_lines_malformed(&lines));

            BLOCK("A: x\rSet-Cookie: evil\n");
            assert(magnus_http_header_lines_next(&lines) == NULL);
            assert(magnus_http_header_lines_malformed(&lines));
        }
#undef BLOCK
    }

    /* Cycle 2031 F-13: shared HTTP/2 + HTTP/3 pseudo-header byte validation
     * must reject NUL, CR, LF, SP, HTAB, other C0 controls, and DEL while
     * accepting ordinary pseudo-header values. */
    {
        const uint8_t ok_path[] = "/api/v1/items?q=hello%20world&n=1";
        const uint8_t ok_method[] = "GET";
        const uint8_t ok_authority[] = "example.com:8443";
        const uint8_t sp_path[] = "/a b";
        const uint8_t tab_path[] = "/a\tb";
        const uint8_t cr_path[] = "/a\rb";
        const uint8_t lf_path[] = "/a\nb";
        const uint8_t nul_path[] = { '/', 'a', 0, 'b' };
        const uint8_t ctl_path[] = { '/', 'a', 0x1f, 'b' };
        const uint8_t del_path[] = { '/', 'a', 0x7f, 'b' };
        const uint8_t sp_query[] = "/hello.txt?q=1 2";
        const uint8_t tab_query[] = "/hello.txt?q=1\t2";

        assert(magnus_http_pseudo_value_valid(ok_path, sizeof(ok_path) - 1));
        assert(magnus_http_pseudo_value_valid(ok_method, sizeof(ok_method) - 1));
        assert(magnus_http_pseudo_value_valid(ok_authority,
                                              sizeof(ok_authority) - 1));
        assert(magnus_http_pseudo_value_valid(NULL, 0));
        assert(!magnus_http_pseudo_value_valid(NULL, 1));
        assert(!magnus_http_pseudo_value_valid(sp_path, sizeof(sp_path) - 1));
        assert(!magnus_http_pseudo_value_valid(tab_path, sizeof(tab_path) - 1));
        assert(!magnus_http_pseudo_value_valid(cr_path, sizeof(cr_path) - 1));
        assert(!magnus_http_pseudo_value_valid(lf_path, sizeof(lf_path) - 1));
        assert(!magnus_http_pseudo_value_valid(nul_path, sizeof(nul_path)));
        assert(!magnus_http_pseudo_value_valid(ctl_path, sizeof(ctl_path)));
        assert(!magnus_http_pseudo_value_valid(del_path, sizeof(del_path)));
        assert(!magnus_http_pseudo_value_valid(sp_query, sizeof(sp_query) - 1));
        assert(!magnus_http_pseudo_value_valid(tab_query,
                                               sizeof(tab_query) - 1));
    }

    /* Cycle 0431 H-2 + M-4: authority/Host length ceiling (256+ bytes ->
     * BAD_REQUEST across H1/H2/H3) and :authority-absent host fallback
     * via the shared magnus_http_set_authority() helper. */
    {
        char h1_req[512];
        char host_255[256];
        char host_256[257];
        char host_300[301];
        magnus_http_request_t h2_req;
        magnus_http_request_t h3_req;

        memset(host_255, 'a', 255);
        host_255[255] = '\0';
        memset(host_256, 'a', 256);
        host_256[256] = '\0';
        memset(host_300, 'a', 300);
        host_300[300] = '\0';

        /* HTTP/1.1 Host boundary: 255 fits; 256 and 300 fail at parse stage. */
        memcpy(h1_req, "GET / HTTP/1.1\r\nHost: ", 22);
        memcpy(h1_req + 22, host_255, 255);
        memcpy(h1_req + 22 + 255, "\r\n\r\n", 5);
        assert(parse(h1_req, &request) == MAGNUS_HTTP_OK);
        assert(strlen(request.host) == 255);
        assert(strcmp(request.host, host_255) == 0);

        memcpy(h1_req, "GET / HTTP/1.1\r\nHost: ", 22);
        memcpy(h1_req + 22, host_256, 256);
        memcpy(h1_req + 22 + 256, "\r\n\r\n", 5);
        assert(parse(h1_req, &request) == MAGNUS_HTTP_BAD_REQUEST);

        memcpy(h1_req, "GET / HTTP/1.1\r\nHost: ", 22);
        memcpy(h1_req + 22, host_300, 300);
        memcpy(h1_req + 22 + 300, "\r\n\r\n", 5);
        assert(parse(h1_req, &request) == MAGNUS_HTTP_BAD_REQUEST);

        memcpy(h1_req, "GET / HTTP/1.0\r\nHost: ", 22);
        memcpy(h1_req + 22, host_256, 256);
        memcpy(h1_req + 22 + 256, "\r\n\r\n", 5);
        assert(parse(h1_req, &request) == MAGNUS_HTTP_BAD_REQUEST);

        /* Shared H2/H3 setter: exact same 255 OK / 256+ reject boundary for
         * both :authority (is_pseudo=true) and host fallback (is_pseudo=false). */
        memset(&h2_req, 0, sizeof(h2_req));
        assert(magnus_http_set_authority(&h2_req, (const uint8_t *) host_255,
                                         255, true));
        assert(strcmp(h2_req.host, host_255) == 0);

        memset(&h2_req, 0, sizeof(h2_req));
        assert(!magnus_http_set_authority(&h2_req, (const uint8_t *) host_256,
                                          256, true));
        assert(h2_req.host[0] == '\0');

        memset(&h2_req, 0, sizeof(h2_req));
        assert(!magnus_http_set_authority(&h2_req, (const uint8_t *) host_300,
                                          300, true));

        memset(&h2_req, 0, sizeof(h2_req));
        assert(!magnus_http_set_authority(&h2_req, (const uint8_t *) "bad host",
                                          8, true));

        /* :authority absent -> host header populates request.host; oversized
         * host header (>= 256) is rejected even when :authority is absent or
         * already set. */
        memset(&h3_req, 0, sizeof(h3_req));
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "app.example.com",
                                         15, false));
        assert(strcmp(h3_req.host, "app.example.com") == 0);

        memset(&h3_req, 0, sizeof(h3_req));
        assert(magnus_http_set_authority(&h3_req, (const uint8_t *) host_255,
                                         255, false));
        assert(strcmp(h3_req.host, host_255) == 0);

        memset(&h3_req, 0, sizeof(h3_req));
        assert(!magnus_http_set_authority(&h3_req, (const uint8_t *) host_256,
                                          256, false));
        assert(h3_req.host[0] == '\0');

        /* Cycle1031 H-3: an :authority and a host that DISAGREE are no
         * longer resolved by precedence -- they are rejected, in either
         * arrival order. ":authority wins" now only decides letter case. */
        memset(&h3_req, 0, sizeof(h3_req));
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "primary.example",
                                         15, true));
        assert(!magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "secondary.example",
                                         17, false));
        assert(strcmp(h3_req.host, "primary.example") == 0);

        memset(&h3_req, 0, sizeof(h3_req));
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "secondary.example",
                                         17, false));
        assert(!magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "primary.example",
                                         15, true));

        /* Agreeing values (case-insensitively) are accepted in either
         * order, with :authority's spelling kept. */
        memset(&h3_req, 0, sizeof(h3_req));
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "App.Example.COM",
                                         15, true));
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "app.example.com",
                                         15, false));
        assert(strcmp(h3_req.host, "App.Example.COM") == 0);

        memset(&h3_req, 0, sizeof(h3_req));
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "app.example.com",
                                         15, false));
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "App.Example.COM",
                                         15, true));
        assert(strcmp(h3_req.host, "App.Example.COM") == 0);

        /* A repeat of either spelling is a duplicate, even an identical
         * one, and never overwrites the first occurrence. */
        memset(&h3_req, 0, sizeof(h3_req));
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "a.example", 9,
                                         true));
        assert(!magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "a.example", 9,
                                         true));
        assert(strcmp(h3_req.host, "a.example") == 0);

        memset(&h3_req, 0, sizeof(h3_req));
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "a.example", 9,
                                         false));
        assert(!magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "a.example", 9,
                                         false));

        /* An oversized host is still rejected when :authority already
         * filled request->host in. */
        memset(&h3_req, 0, sizeof(h3_req));
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "primary.example",
                                         15, true));
        assert(!magnus_http_set_authority(&h3_req, (const uint8_t *) host_256,
                                          256, false));

        /* Whitespace and control bytes are forbidden in a regular
         * `host`/`Host` too, not only in `:authority` (cycle1031 H-3). */
        {
            const uint8_t sp_host[] = "bad host";
            const uint8_t tab_host[] = "bad\thost";
            const uint8_t del_host[] = { 'b', 0x7f, 'd' };
            memset(&h3_req, 0, sizeof(h3_req));
            assert(!magnus_http_set_authority(&h3_req, sp_host,
                                              sizeof(sp_host) - 1, false));
            memset(&h3_req, 0, sizeof(h3_req));
            assert(!magnus_http_set_authority(&h3_req, tab_host,
                                              sizeof(tab_host) - 1, false));
            memset(&h3_req, 0, sizeof(h3_req));
            assert(!magnus_http_set_authority(&h3_req, del_host,
                                              sizeof(del_host), false));
        }

        memset(&h3_req, 0, sizeof(h3_req));
        assert(magnus_http_set_authority(&h3_req, NULL, 0, true));
        assert(h3_req.host[0] == '\0');
        assert(magnus_http_set_authority(&h3_req,
                                         (const uint8_t *) "fallback.example",
                                         16, false));
        assert(strcmp(h3_req.host, "fallback.example") == 0);
    }

    /* --- cycle1031 H-2: header-count fail-closed, combined Cookie/
     * X-Forwarded-For/Forwarded values, and all-occurrence lookup --- */
    {
        char buffer[16384];
        size_t used;
        size_t cursor;
        const magnus_http_header_t *field;
        int i;

        /* Exactly MAGNUS_HTTP_MAX_HEADERS fields (Host counts as one) is
         * accepted; one more is 431, not silently truncated to the
         * limit. */
        used = (size_t) snprintf(buffer, sizeof(buffer),
                                 "GET / HTTP/1.1\r\nHost: a\r\n");
        for (i = 0; i < MAGNUS_HTTP_MAX_HEADERS - 1; i++)
            used += (size_t) snprintf(buffer + used, sizeof(buffer) - used,
                                      "X-Fill-%d: v\r\n", i);
        snprintf(buffer + used, sizeof(buffer) - used, "\r\n");
        assert(parse(buffer, &request) == MAGNUS_HTTP_OK);
        assert(request.header_count == MAGNUS_HTTP_MAX_HEADERS);

        snprintf(buffer + used, sizeof(buffer) - used, "X-Fill-last: v\r\n\r\n");
        assert(parse(buffer, &request) == MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE);

        /* The whole point of failing closed: a header past the cutoff
         * used to be accepted-but-invisible, so a route condition on it
         * (`header:x-admin=1; action=deny`) was bypassable by padding. */
        used = (size_t) snprintf(buffer, sizeof(buffer),
                                 "GET / HTTP/1.1\r\nHost: a\r\n");
        for (i = 0; i < MAGNUS_HTTP_MAX_HEADERS + 8; i++)
            used += (size_t) snprintf(buffer + used, sizeof(buffer) - used,
                                      "X-Pad-%d: v\r\n", i);
        snprintf(buffer + used, sizeof(buffer) - used,
                 "X-Admin: 1\r\n\r\n");
        assert(parse(buffer, &request) == MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE);

        /* Several same-name fields are all retained and all reachable;
         * magnus_http_header_find() still answers with the first. */
        assert(parse("GET / HTTP/1.1\r\nHost: a\r\n"
                     "X-Debug: one\r\nX-Debug: two\r\nX-Debug: three\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(strcmp(magnus_http_header_find(&request, "x-debug"), "one") == 0);
        cursor = 0;
        field = magnus_http_header_next(&request, "X-DEBUG", &cursor);
        assert(field != NULL && strcmp(field->value, "one") == 0);
        field = magnus_http_header_next(&request, "X-DEBUG", &cursor);
        assert(field != NULL && strcmp(field->value, "two") == 0);
        field = magnus_http_header_next(&request, "X-DEBUG", &cursor);
        assert(field != NULL && strcmp(field->value, "three") == 0);
        assert(magnus_http_header_next(&request, "X-DEBUG", &cursor) == NULL);
        cursor = 0;
        assert(magnus_http_header_next(&request, "x-absent", &cursor) == NULL);

        /* value_truncated marks a value that did not fit its slot, and
         * only such a value. */
        {
            char long_value[400];
            memset(long_value, 'v', sizeof(long_value) - 1);
            long_value[sizeof(long_value) - 1] = '\0';
            snprintf(buffer, sizeof(buffer),
                     "GET / HTTP/1.1\r\nHost: a\r\nX-Long: %s\r\n"
                     "X-Short: v\r\n\r\n", long_value);
            assert(parse(buffer, &request) == MAGNUS_HTTP_OK);
            cursor = 0;
            field = magnus_http_header_next(&request, "x-long", &cursor);
            assert(field != NULL && field->value_truncated);
            assert(strlen(field->value) == sizeof(field->value) - 1);
            cursor = 0;
            field = magnus_http_header_next(&request, "x-short", &cursor);
            assert(field != NULL && !field->value_truncated);
        }

        /* Combined Cookie: every `Cookie:` field joined with "; ", at full
         * length -- so the affinity key is found wherever it sits, which
         * the old per-field, first-191-bytes-only extraction missed. */
        assert(parse("GET / HTTP/1.1\r\nHost: a\r\n"
                     "Cookie: a=1; b=2\r\nCookie: MAGNUS_AFFINITY=zz9; c=3\r\n"
                     "\r\n", &request) == MAGNUS_HTTP_OK);
        assert(strcmp(request.cookie, "a=1; b=2; MAGNUS_AFFINITY=zz9; c=3") == 0);
        assert(strcmp(request.affinity_key, "zz9") == 0);

        {
            char filler[300];
            memset(filler, 'p', sizeof(filler) - 1);
            filler[sizeof(filler) - 1] = '\0';
            snprintf(buffer, sizeof(buffer),
                     "GET / HTTP/1.1\r\nHost: a\r\n"
                     "Cookie: pad=%s; MAGNUS_AFFINITY=deep\r\n\r\n", filler);
            assert(parse(buffer, &request) == MAGNUS_HTTP_OK);
            assert(strcmp(request.affinity_key, "deep") == 0);
        }

        /* A cookie that outgrows the combined buffer is 431, never a
         * silently-kept prefix. */
        {
            size_t at = (size_t) snprintf(buffer, sizeof(buffer),
                                          "GET / HTTP/1.1\r\nHost: a\r\n");
            for (i = 0; i < 12; i++)
                at += (size_t) snprintf(buffer + at, sizeof(buffer) - at,
                                        "Cookie: k%02d=%0300d\r\n", i, i);
            snprintf(buffer + at, sizeof(buffer) - at, "\r\n");
            assert(parse(buffer, &request)
                   == MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE);
        }

        /* Combined X-Forwarded-For / Forwarded: joined with ", " across
         * fields, at full length. A long-but-ordinary chain still
         * parses. */
        assert(parse("GET / HTTP/1.1\r\nHost: a\r\n"
                     "X-Forwarded-For: 1.1.1.1\r\n"
                     "X-Forwarded-For: 2.2.2.2, 3.3.3.3\r\n\r\n", &request)
               == MAGNUS_HTTP_OK);
        assert(strcmp(request.x_forwarded_for,
                      "1.1.1.1, 2.2.2.2, 3.3.3.3") == 0);

        assert(parse("GET / HTTP/1.1\r\nHost: a\r\n"
                     "Forwarded: for=1.1.1.1\r\nForwarded: for=2.2.2.2\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(strcmp(request.forwarded, "for=1.1.1.1, for=2.2.2.2") == 0);

        {
            /* 25 hops -- past the old 191-byte slot, inside the combined
             * buffer: ordinary (if deep) traffic must keep working. */
            size_t at = (size_t) snprintf(buffer, sizeof(buffer),
                                          "GET / HTTP/1.1\r\nHost: a\r\n"
                                          "X-Forwarded-For: 203.0.113.1");
            for (i = 2; i <= 25; i++)
                at += (size_t) snprintf(buffer + at, sizeof(buffer) - at,
                                        ", 203.0.113.%d", i);
            snprintf(buffer + at, sizeof(buffer) - at, "\r\n\r\n");
            assert(parse(buffer, &request) == MAGNUS_HTTP_OK);
            assert(strlen(request.x_forwarded_for) > sizeof(request.headers[0].value));
            assert(strstr(request.x_forwarded_for, "203.0.113.25") != NULL);
        }

        {
            /* ... and past it, 431 rather than a chain cut off at its
             * trustworthy (right-hand) end. */
            size_t at = (size_t) snprintf(buffer, sizeof(buffer),
                                          "GET / HTTP/1.1\r\nHost: a\r\n"
                                          "X-Forwarded-For: 203.0.113.1");
            for (i = 0; i < 60; i++)
                at += (size_t) snprintf(buffer + at, sizeof(buffer) - at,
                                        ", 203.0.113.%d", 2 + (i % 250));
            snprintf(buffer + at, sizeof(buffer) - at, "\r\n\r\n");
            assert(parse(buffer, &request)
                   == MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE);
        }

        /* magnus_http_collect_field() is a no-op for every other name,
         * and NUL-safe. */
        {
            magnus_http_request_t collected;
            memset(&collected, 0, sizeof(collected));
            assert(magnus_http_collect_field(&collected, "x-other", 7, "v", 1));
            assert(collected.cookie[0] == '\0'
                   && collected.forwarded[0] == '\0'
                   && collected.x_forwarded_for[0] == '\0');
            assert(magnus_http_collect_field(&collected, "Cookie", 6, "", 0));
            assert(collected.cookie[0] == '\0');
            assert(!magnus_http_collect_field(&collected, "Cookie", 6,
                                              "a\0b", 3));
        }
    }

    /* --- cycle1031 H-3: HTTP/1.1 Host duplicates, interior whitespace,
     * control bytes, and OWS stripping --- */
    {
        assert(parse("GET / HTTP/1.1\r\nHost: a.example\r\nhost: a.example\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: bad host\r\n\r\n", &request)
               == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: bad\thost\r\n\r\n", &request)
               == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n", &request)
               == MAGNUS_HTTP_OK);
        assert(request.host_seen && !request.authority_seen);
        assert(strcmp(request.host, "a.example") == 0);
        /* Leading AND trailing OWS belong to the framing, not the value
         * (RFC 9110 5.5) -- stripped here, so the interior-whitespace
         * rejection above cannot misfire on ordinary traffic. */
        assert(parse("GET / HTTP/1.1\r\nHost:  \ta.example:8443 \t\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(strcmp(request.host, "a.example:8443") == 0);
        /* A Host field that is nothing but OWS carries no authority. */
        assert(parse("GET / HTTP/1.1\r\nHost:   \r\n\r\n", &request)
               == MAGNUS_HTTP_BAD_REQUEST);
    }

    /* --- M-6(3): combined cookie extraction with OWS/tabs and multiple
     * Cookie headers --- */
    {
        char out[64] = "";
        const char *joined = "first=1; \tMAGNUS_AFFINITY=01-abc123 \t; last=2";
        assert(magnus_http_extract_cookie(joined, strlen(joined),
                                          MAGNUS_AFFINITY_COOKIE_NAME,
                                          out, sizeof(out)));
        assert(strcmp(out, "01-abc123") == 0);
    }

    /* --- Cycle 2031 pentest hardening: strict Host/:authority syntax,
     * GET with Content-Length>0 rejection, and method allowlist --- */
    {
        assert(parse("GET / HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n", &request)
               == MAGNUS_HTTP_OK);
        assert(parse("GET / HTTP/1.1\r\nHost: good.example@evil.com\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: evil.com/admin\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: evil.com?x=1\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: evil.com#f\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: evil.com:abc\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: evil.com:99999\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: evil.com:\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: :8080\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);

        assert(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);

        assert(magnus_http_method_allowed("GET"));
        assert(magnus_http_method_allowed("HEAD"));
        assert(magnus_http_method_allowed("POST"));
        assert(magnus_http_method_allowed("PUT"));
        assert(magnus_http_method_allowed("DELETE"));
        assert(magnus_http_method_allowed("PATCH"));
        assert(magnus_http_method_allowed("OPTIONS"));
        assert(!magnus_http_method_allowed("TRACE"));
        assert(!magnus_http_method_allowed("TRACK"));
        assert(!magnus_http_method_allowed("CONNECT"));
        assert(!magnus_http_method_allowed("get"));
        assert(!magnus_http_method_allowed("HACK"));
        assert(!magnus_http_method_allowed(NULL));
    }

    /* --- Cycle 2310 cross-review hardening: non-NUL control/whitespace token
     * chars, malformed bracketed IPv6, embedded NUL in header-line iterator,
     * and HEAD+body variants --- */
    {
        /* Control/whitespace/non-ASCII bytes rejected by magnus_http_token_char */
        assert(!magnus_http_token_char(0x00));
        assert(!magnus_http_token_char(0x09));
        assert(!magnus_http_token_char(0x0b));
        assert(!magnus_http_token_char(0x0c));
        assert(!magnus_http_token_char(0x20));
        assert(!magnus_http_token_char(0x7f));
        assert(!magnus_http_token_char(0x80));
        assert(!magnus_http_token_char(0xff));
        assert(magnus_http_token_char('A'));
        assert(magnus_http_token_char('!'));

        /* Non-NUL control characters in method / field names rejected 400. */
        assert(parse("GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\x0b: chunked\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Length\x0c: 5\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: a\r\nX-Foo\x7f: 1\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: a\r\nX-NonAscii\x80: 1\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);

        /* Residual Host/:authority forms: percent-encoding, Unicode, zone-id
         * IPv6, 6-digit leading-zero port, and syntactically invalid IPv6. */
        assert(parse("GET / HTTP/1.1\r\nHost: %61dmin.internal\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: adm\xc4\xb1n.internal\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: [2001:db8::1%25eth0]\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: port.internal:008080\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: [:::1]\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: [1.2.3.4:5]\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("GET / HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);

        /* HEAD+body variants: CL:0 ok, CL>0 / duplicate CL / TE rejected. */
        assert(parse("HEAD / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(parse("HEAD / HTTP/1.1\r\nHost: a\r\nContent-Length: 00000\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(parse("HEAD / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("HEAD / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n"
                     "Content-Length: 0\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);
        assert(parse("HEAD / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
                     &request) == MAGNUS_HTTP_BAD_REQUEST);

        /* Embedded NUL anywhere inside magnus_http_header_lines_next() marks
         * the header block malformed instead of truncating at NUL. */
        {
            char blk[] = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\0, no-store\r\n\r\n";
            magnus_http_header_lines_t lines;
            magnus_http_header_lines_init(&lines, blk, sizeof(blk) - 1, false);
            assert(magnus_http_header_lines_next(&lines) != NULL);
            assert(magnus_http_header_lines_next(&lines) == NULL);
            assert(magnus_http_header_lines_malformed(&lines));
        }

        /* 2.40 red-team: magnus_http_has_credential() semantics across
         * empty, OWS-only, duplicate, control-byte, and header-order variants
         * (while preserving has_auth=true for reverse-proxy cache bypass). */
        {
            assert(!magnus_http_has_credential(NULL));

            assert(parse("GET / HTTP/1.1\r\nHost: a\r\n\r\n", &request) == MAGNUS_HTTP_OK);
            assert(!request.has_auth);
            assert(!magnus_http_has_credential(&request));

            assert(parse("GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer tok\r\n\r\n",
                         &request) == MAGNUS_HTTP_OK);
            assert(request.has_auth);
            assert(magnus_http_has_credential(&request));

            assert(parse("GET / HTTP/1.1\r\nHost: a\r\nAuthorization:   \t Bearer tok \t\r\n\r\n",
                         &request) == MAGNUS_HTTP_OK);
            assert(request.has_auth);
            assert(magnus_http_has_credential(&request));

            assert(parse("GET / HTTP/1.1\r\nHost: a\r\nAuthorization:\r\n\r\n",
                         &request) == MAGNUS_HTTP_OK);
            assert(request.has_auth);
            assert(!magnus_http_has_credential(&request));

            assert(parse("GET / HTTP/1.1\r\nHost: a\r\nAuthorization:  \t  \r\n\r\n",
                         &request) == MAGNUS_HTTP_OK);
            assert(request.has_auth);
            assert(!magnus_http_has_credential(&request));

            assert(parse("GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer a\r\n"
                         "Authorization: Bearer b\r\n\r\n",
                         &request) == MAGNUS_HTTP_OK);
            assert(request.has_auth);
            assert(request.proxy_invalid);
            assert(!magnus_http_has_credential(&request));

            /* Earlier unrelated proxy_invalid (duplicate Content-Type) must
             * NOT suppress has_credential for a valid Authorization header. */
            assert(parse("GET / HTTP/1.1\r\nHost: a\r\nContent-Type: a\r\n"
                         "Content-Type: b\r\nAuthorization: Bearer valid\r\n\r\n",
                         &request) == MAGNUS_HTTP_OK);
            assert(request.has_auth);
            assert(request.proxy_invalid);
            assert(magnus_http_has_credential(&request));

            /* Direct magnus_proxy_field() control-byte / H2-style OWS checks. */
            memset(&request, 0, sizeof(request));
            magnus_proxy_field(&request, "authorization", 13, " \t ", 3);
            assert(request.has_auth && !magnus_http_has_credential(&request));

            memset(&request, 0, sizeof(request));
            magnus_proxy_field(&request, "authorization", 13, "Bearer\x01x", 8);
            assert(request.has_auth && request.proxy_invalid
                   && !magnus_http_has_credential(&request));

            memset(&request, 0, sizeof(request));
            magnus_proxy_field(&request, "proxy-authorization", 19, "Basic eA==", 10);
            assert(!request.has_auth && !magnus_http_has_credential(&request));

            /* magnus_http_auth_malformed() (cycle2031 auth follow-up):
             * the predicate the unified 400 is keyed on. Its contract is
             * an *invariant* against has_credential, not a second list of
             * defects -- for every request, has_auth is exactly
             * (has_credential || auth_malformed), and the two are never
             * both true -- so these cases re-walk the same inputs and
             * assert the pairing rather than the verdict alone. */
            {
                static const char *const requests[] = {
                    /* no Authorization at all: neither */
                    "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
                    /* one good one: credential, not malformed */
                    "GET / HTTP/1.1\r\nHost: a\r\n"
                    "Authorization: Bearer tok\r\n\r\n",
                    /* empty: malformed */
                    "GET / HTTP/1.1\r\nHost: a\r\nAuthorization:\r\n\r\n",
                    /* OWS only: malformed */
                    "GET / HTTP/1.1\r\nHost: a\r\n"
                    "Authorization:  \t  \r\n\r\n",
                    /* duplicated: malformed */
                    "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer a\r\n"
                    "Authorization: Bearer b\r\n\r\n",
                    /* duplicated with identical values is still two
                     * fields, so still malformed -- "they agree" is not
                     * a reading this gateway makes for the upstream. */
                    "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer a\r\n"
                    "Authorization: Bearer a\r\n\r\n",
                    /* Proxy-Authorization is not Authorization: neither */
                    "GET / HTTP/1.1\r\nHost: a\r\n"
                    "Proxy-Authorization: Basic eA==\r\n\r\n",
                    /* an unrelated earlier proxy_invalid does not make a
                     * valid credential malformed */
                    "GET / HTTP/1.1\r\nHost: a\r\nContent-Type: a\r\n"
                    "Content-Type: b\r\nAuthorization: Bearer valid\r\n\r\n",
                    NULL
                };
                static const bool want_malformed[] = {
                    false, false, true, true, true, true, false, false
                };
                for (size_t index = 0; requests[index] != NULL; index++) {
                    assert(parse(requests[index], &request) == MAGNUS_HTTP_OK);
                    assert(magnus_http_auth_malformed(&request)
                           == want_malformed[index]);
                    assert(request.has_auth
                           == (magnus_http_has_credential(&request)
                               || magnus_http_auth_malformed(&request)));
                    assert(!(magnus_http_has_credential(&request)
                             && magnus_http_auth_malformed(&request)));
                }

                /* The h2/h3 shapes magnus_proxy_field() sees directly:
                 * an OWS-only value and a control byte in the value. */
                memset(&request, 0, sizeof(request));
                magnus_proxy_field(&request, "authorization", 13, " \t ", 3);
                assert(magnus_http_auth_malformed(&request));
                memset(&request, 0, sizeof(request));
                magnus_proxy_field(&request, "authorization", 13, "", 0);
                assert(magnus_http_auth_malformed(&request));
                memset(&request, 0, sizeof(request));
                magnus_proxy_field(&request, "authorization", 13,
                                   "Bearer\x01x", 8);
                assert(magnus_http_auth_malformed(&request));
                memset(&request, 0, sizeof(request));
                magnus_proxy_field(&request, "authorization", 13, "Bearer ok",
                                   9);
                assert(!magnus_http_auth_malformed(&request));

                assert(!magnus_http_auth_malformed(NULL));
            }
            /* 2.41 red-team: tab-only, NUL, DEL, C1 controls, UTF-8 Unicode
             * whitespace, non-ASCII suffix, and overlong Authorization values
             * fail closed for has_credential while preserving has_auth=true
             * for reverse-proxy cache bypass. */
            memset(&request, 0, sizeof(request));
            magnus_proxy_field(&request, "authorization", 13, "\t\t", 2);
            assert(request.has_auth && !magnus_http_has_credential(&request));

            memset(&request, 0, sizeof(request));
            magnus_proxy_field(&request, "authorization", 13, "Bearer a\0b", 10);
            assert(request.has_auth && request.proxy_invalid
                   && !magnus_http_has_credential(&request));

            {
                const char *bad_vals[] = {
                    "\x0b", "\x0c", "\x7f",
                    "\x80", "\x85", "\x9f",
                    "\xc2\xa0",         /* UTF-8 NBSP (U+00A0) */
                    "\xe3\x80\x80",     /* UTF-8 Ideographic Space (U+3000) */
                    "\xe2\x80\x83",     /* UTF-8 EM SPACE (U+2003) */
                    "\xef\xbb\xbf",     /* UTF-8 BOM (U+FEFF) */
                    "Bearer ok\xc2\xa0",
                    NULL
                };
                for (size_t i = 0; bad_vals[i] != NULL; i++) {
                    memset(&request, 0, sizeof(request));
                    magnus_proxy_field(&request, "authorization", 13,
                                       bad_vals[i], strlen(bad_vals[i]));
                    assert(request.has_auth);
                    assert(request.proxy_invalid);
                    assert(!magnus_http_has_credential(&request));
                }
            }

            /* Exact length ceiling: sizeof(proxy_fields) - 18 (4078B) fits and
             * counts as a valid credential; 1 byte more (4079B) fails closed. */
            {
                size_t max_ok = sizeof(request.proxy_fields)
                    - (sizeof("Authorization: \r\n") - 1) - 1;
                char long_val[5000];
                memset(long_val, 'A', sizeof(long_val));
                memcpy(long_val, "Bearer ", 7);

                memset(&request, 0, sizeof(request));
                magnus_proxy_field(&request, "authorization", 13,
                                   long_val, max_ok);
                assert(request.has_auth);
                assert(!request.proxy_invalid);
                assert(magnus_http_has_credential(&request));

                memset(&request, 0, sizeof(request));
                magnus_proxy_field(&request, "authorization", 13,
                                   long_val, max_ok + 1);
                assert(request.has_auth);
                assert(request.proxy_invalid);
                assert(!magnus_http_has_credential(&request));
            }
        }
    }
    return 0;
}
