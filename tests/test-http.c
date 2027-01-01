#include "magnus_http.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static magnus_http_result_t
parse(const char *text, magnus_http_request_t *request)
{
    return magnus_http_parse(text, strlen(text), request);
}

static int
cond_eval(const char *extra, const char *etag, const char *modified)
{
    char text[1024] = {0};
    magnus_http_request_t r = {0};
    int written = snprintf(text, sizeof(text),
                  "GET /f HTTP/1.1\r\nHost: h\r\n%sConnection: close\r\n\r\n",
                  extra);
    assert(written >= 0 && (size_t) written < sizeof(text));
    assert(parse(text, &r) == MAGNUS_HTTP_OK);
    return magnus_evaluate_preconditions(&r, etag, modified);
}

static int
ifrange_eval(const char *extra, const char *etag, const char *modified,
             bool strong)
{
    char text[1024] = {0};
    magnus_http_request_t r = {0};
    int written = snprintf(text, sizeof(text),
                  "GET /f HTTP/1.1\r\nHost: h\r\n%sConnection: close\r\n\r\n",
                  extra);
    assert(written >= 0 && (size_t) written < sizeof(text));
    assert(parse(text, &r) == MAGNUS_HTTP_OK);
    return magnus_if_range_matches(&r, etag, modified, strong);
}

/* RT-135 (cycle0431): the sink magnus_http_cgi_http_meta() emits through in
 * this test -- records "NAME=value" per call, and can be told to start
 * refusing after N of them so the abort-on-refusal contract is covered. */
static char seen[64][512];
static size_t seen_count;
static int refuse_after = -1;

static bool
collect(void *context, const char *name, const char *value)
{
    (void) context;
    if (refuse_after >= 0 && seen_count >= (size_t) refuse_after) return false;
    assert(seen_count < 64);
    assert(snprintf(seen[seen_count], sizeof(seen[0]), "%s=%s", name, value) >= 0);
    seen_count++;
    return true;
}

static size_t
count_prefix(const char *prefix)
{
    size_t hits = 0;
    for (size_t i = 0; i < seen_count; i++)
        if (strncmp(seen[i], prefix, strlen(prefix)) == 0) hits++;
    return hits;
}

typedef struct {
    size_t count;
    char last_name[4128];
    char last_value[4128];
} long_meta_sink_t;

static bool
collect_long_meta(void *context, const char *name, const char *value)
{
    long_meta_sink_t *sink = context;
    size_t nlen = strlen(name);
    size_t vlen = strlen(value);
    assert(nlen < sizeof(sink->last_name));
    assert(vlen < sizeof(sink->last_value));
    memcpy(sink->last_name, name, nlen + 1);
    memcpy(sink->last_value, value, vlen + 1);
    sink->count++;
    return true;
}

static bool
has(const char *entry)
{
    for (size_t i = 0; i < seen_count; i++)
        if (strcmp(seen[i], entry) == 0) return true;
    return false;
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
    /* cycle1831 RT-124 (F2): a backslash is a segment separator to
     * magnus_http_normalize_target() but not to the '/'-splitting this
     * function's callers do, so a path carrying one has two readings and
     * is refused -- the same rule '%' has always had here. The query
     * string stays exempt, as it does for every other rule. */
    assert(!magnus_http_path_traversal_safe("/a\\b"));
    assert(!magnus_http_path_traversal_safe("/\\a"));
    assert(!magnus_http_path_traversal_safe("/a/b\\c.php"));
    assert(magnus_http_path_traversal_safe("/a.php?p=a\\b"));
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
        /* cycle1831 RT-124 (F2): a backslash folds to '/' in the path,
         * in both spellings, so every form an origin that reads '\\' as
         * a separator resolves back to /admin has one canonical form
         * here too. The query string is NOT folded (a backslash in a
         * query value is application data, not syntax). */
        NORMALIZES_TO("/\\admin", "/admin");
        NORMALIZES_TO("/%5cadmin", "/admin");
        NORMALIZES_TO("/%5Cadmin", "/admin");
        NORMALIZES_TO("/admin\\users", "/admin/users");
        NORMALIZES_TO("/admin%5cusers", "/admin/users");
        NORMALIZES_TO("/x/..\\admin", "/admin");
        NORMALIZES_TO("/x/%2e%2e%5cadmin", "/admin");
        NORMALIZES_TO("/.\\admin", "/admin");
        NORMALIZES_TO("/a\\\\b", "/a/b");           /* merged like "//" */
        NORMALIZES_TO("/admin\\", "/admin/");         /* trailing fold */
        REJECTS("/api?x=a\\b");
        REJECTS("/api?q=%");
        REJECTS("/api?q=%A");
        REJECTS("/api?q=%GG");
        NORMALIZES_TO("/api?q=a+b/?", "/api?q=a+b/?");
        NORMALIZES_TO("/api?x=a%5cb", "/api?x=a%5cb");
        /* ...and a double-encoded backslash still decodes strictly
         * once, so it stays literal data rather than folding. */
        NORMALIZES_TO("/a/%255cadmin", "/a/%5cadmin");
        /* A fold that climbs above the root has no canonical meaning,
         * exactly like the slash spelling. */
        REJECTS("/..\\etc/passwd");
        REJECTS("/%2e%2e%5cetc/passwd");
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

        /* cycle1831 RT-125 (F3): a raw '#' is a fragment, which RFC 9112
         * 3.2's origin-form has no room for and RFC 3986 3.5 strips off
         * before any dereference -- refused, never stripped, so the
         * fragment can reach neither the upstream request line nor the
         * cache key nor the access log. Measured on 2.68.0 all of these
         * were 200 with the '#' forwarded verbatim. */
        REJECTS("/api/frag#secret");          /* fragment on the path */
        REJECTS("/api/frag#");                /* empty fragment */
        REJECTS("/#");
        REJECTS("/api/frag?q=1#secret");      /* ...after a query */
        REJECTS("/api/frag?q=1#");
        REJECTS("/#/../admin");               /* fragment before a pop */
        REJECTS("/a#b?c=1");                  /* '#' ahead of the '?' */

        /* ...but `%23` is ordinary percent-encoded path data (RFC 3986
         * 2.1), not a fragment: it still decodes to a literal '#' and
         * the request is as valid as it ever was. This is the whole
         * reason the check runs on the RAW target, before pass 1's
         * decode, rather than on the decoded result. */
        NORMALIZES_TO("/api/pct%23enc", "/api/pct#enc");
        NORMALIZES_TO("/a%23b?q=1", "/a#b?q=1");
        NORMALIZES_TO("/a/%2523b", "/a/%23b");
        NORMALIZES_TO("/api/foo?x=%23frag", "/api/foo?x=%23frag");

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
        assert(!magnus_http_literal_proxy_target("/proxy/a%5cb", out, sizeof(out)));
        assert(!magnus_http_literal_proxy_target("/proxy/a\\b", out, sizeof(out)));
        assert(!magnus_http_literal_proxy_target("/proxy\\foo", out, sizeof(out)));
        assert(!magnus_http_literal_proxy_target("/proxy/a%2Fb", out, sizeof(out)));
        FORWARDS_TO("/x/../%70roxy/foo", "/foo");
        /* ...and a pop across the mount written with backslashes is
         * refused just like the slash spelling. */
        assert(!magnus_http_literal_proxy_target("/proxy/..\\admin",
                                                 out, sizeof(out)));
        /* A pop across the mount point is refused outright, even when
         * later segments rebuild the prefix. */
        assert(!magnus_http_literal_proxy_target("/proxy/../admin",
                                                 out, sizeof(out)));
        assert(!magnus_http_literal_proxy_target("/proxy/a/../../etc",
                                                 out, sizeof(out)));
        assert(!magnus_http_literal_proxy_target("/proxy/../proxy/foo",
                                                 out, sizeof(out)));
        /* cycle1831 RT-125 (F3): the literal mount's own forwarder is
         * gated by the same normalizer, so a fragment cannot reach an
         * upstream request line through this path either -- while the
         * percent-encoded spelling still round-trips re-encoded. */
        assert(!magnus_http_literal_proxy_target("/proxy/a#b",
                                                 out, sizeof(out)));
        assert(!magnus_http_literal_proxy_target("/proxy/a?q=1#b",
                                                 out, sizeof(out)));
        FORWARDS_TO("/proxy/a%23b", "/a%23b");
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
            assert(strlen(text) < sizeof(block)); \
            memcpy(block, text, strlen(text) + 1); \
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
        assert(snprintf(buffer + used, sizeof(buffer) - used, "\r\n") >= 0);
        assert(parse(buffer, &request) == MAGNUS_HTTP_OK);
        assert(request.header_count == MAGNUS_HTTP_MAX_HEADERS);

        assert(snprintf(buffer + used, sizeof(buffer) - used, "X-Fill-last: v\r\n\r\n") >= 0);
        assert(parse(buffer, &request) == MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE);

        /* The whole point of failing closed: a header past the cutoff
         * used to be accepted-but-invisible, so a route condition on it
         * (`header:x-admin=1; action=deny`) was bypassable by padding. */
        used = (size_t) snprintf(buffer, sizeof(buffer),
                                 "GET / HTTP/1.1\r\nHost: a\r\n");
        for (i = 0; i < MAGNUS_HTTP_MAX_HEADERS + 8; i++)
            used += (size_t) snprintf(buffer + used, sizeof(buffer) - used,
                                      "X-Pad-%d: v\r\n", i);
        assert(snprintf(buffer + used, sizeof(buffer) - used,
                 "X-Admin: 1\r\n\r\n") >= 0);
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
            assert(snprintf(buffer, sizeof(buffer),
                     "GET / HTTP/1.1\r\nHost: a\r\nX-Long: %s\r\n"
                     "X-Short: v\r\n\r\n", long_value) >= 0);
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
            assert(snprintf(buffer, sizeof(buffer),
                     "GET / HTTP/1.1\r\nHost: a\r\n"
                     "Cookie: pad=%s; MAGNUS_AFFINITY=deep\r\n\r\n", filler) >= 0);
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
            assert(snprintf(buffer + at, sizeof(buffer) - at, "\r\n") >= 0);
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
            assert(snprintf(buffer + at, sizeof(buffer) - at, "\r\n\r\n") >= 0);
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
            assert(snprintf(buffer + at, sizeof(buffer) - at, "\r\n\r\n") >= 0);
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

        /* cycle2231 RT-132: the one Transfer-Encoding spelling this parser
         * accepts, and every one it still refuses. Until RT-132 the first
         * assertion below was MAGNUS_HTTP_BAD_REQUEST along with all the
         * others -- any Transfer-Encoding at all was refused, valid chunked
         * request bodies included, which is the defect RT-132 fixes. The
         * refusals are kept here rather than only in the black-box suite
         * because each one is a request-smuggling guarantee, and this is the
         * single function that makes all of them. */
        assert(parse("POST / HTTP/1.1\r\nHost: a\r\n"
                     "Transfer-Encoding: chunked\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(request.has_chunked_body);
        assert(!request.has_content_length);
        /* Case-insensitive field name and value, like every other field. */
        assert(parse("POST / HTTP/1.1\r\nHost: a\r\n"
                     "transfer-encoding: CHUNKED\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(request.has_chunked_body);
        /* An ordinary request declares no transfer coding at all. */
        assert(parse("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(!request.has_chunked_body && request.has_content_length);
        {
            /* Each of these is 400 for its own stated reason -- see
             * magnus_http_parse()'s own transfer-encoding branch and the
             * post-loop framing decision. */
            static const char *const refused[] = {
                /* CL+TE, both orders: the canonical smuggling pair. */
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n"
                "Content-Length: 5\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n"
                "Transfer-Encoding: chunked\r\n\r\n",
                /* Two framing declarations, identical or not. */
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n"
                "Transfer-Encoding: chunked\r\n\r\n",
                /* Any coding that is not a lone `chunked`. */
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: identity\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: a\r\n"
                "Transfer-Encoding: gzip, chunked\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: a\r\n"
                "Transfer-Encoding: chunked, chunked\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: a\r\n"
                "Transfer-Encoding: chunked;q=1\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \r\n\r\n",
                /* Trailing OWS, refused for the same reason
                 * `Content-Length: 5 ` is. */
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked \r\n\r\n",
                "POST / HTTP/1.1\r\nHost: a\r\n"
                "Transfer-Encoding: chunked\t\r\n\r\n",
                /* Obfuscated field names (caught by the token check). */
                "POST / HTTP/1.1\r\nHost: a\r\n"
                "Transfer-Encoding : chunked\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: a\r\n"
                "Transfer-Encoding\x0b: chunked\r\n\r\n",
                /* Chunked has no definition on an HTTP/1.0 request line. */
                "POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
                /* Content with no defined semantics, and no "frames no
                 * content" spelling to carve out (RFC 9110 9.3.1/9.3.2). */
                "GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
            };
            for (size_t i = 0; i < 15; i++)
                assert(parse(refused[i], &request) == MAGNUS_HTTP_BAD_REQUEST);
        }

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

    /* ---- cycle2031 RT-129: Range parsing (RFC 9110 14) ------------- */
    {
        long long first = -1;
        long long last = -1;

#define RANGE(value, size) \
        magnus_http_parse_range((value), (size), &first, &last)

        /* No field at all. */
        assert(RANGE(NULL, 100) == MAGNUS_RANGE_NONE);

        /* Ordinary int-range: inclusive, both ends honored. */
        assert(RANGE("bytes=0-4", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 0 && last == 4);
        assert(RANGE("bytes=10-19", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 10 && last == 19);
        /* One byte, at the very last offset. */
        assert(RANGE("bytes=99-99", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 99 && last == 99);
        /* Open-ended: to the end of the representation. */
        assert(RANGE("bytes=50-", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 50 && last == 99);
        assert(RANGE("bytes=0-", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 0 && last == 99);
        /* last-byte-pos past the end CLAMPS (RFC 9110 14.1.2), it does
         * not make the range unsatisfiable. */
        assert(RANGE("bytes=0-100000", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 0 && last == 99);
        assert(RANGE("bytes=99-100000", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 99 && last == 99);

        /* Suffix range: the LAST n bytes. */
        assert(RANGE("bytes=-5", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 95 && last == 99);
        assert(RANGE("bytes=-1", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 99 && last == 99);
        /* A suffix larger than the representation is the whole thing. */
        assert(RANGE("bytes=-100", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 0 && last == 99);
        assert(RANGE("bytes=-100000", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 0 && last == 99);
        /* ...but the last ZERO bytes is well-formed and unsatisfiable. */
        assert(RANGE("bytes=-0", 100) == MAGNUS_RANGE_UNSATISFIABLE);

        /* 416 territory: first-byte-pos at or past the end. */
        assert(RANGE("bytes=100-200", 100) == MAGNUS_RANGE_UNSATISFIABLE);
        assert(RANGE("bytes=100-", 100) == MAGNUS_RANGE_UNSATISFIABLE);
        assert(RANGE("bytes=100-100", 100) == MAGNUS_RANGE_UNSATISFIABLE);
        /* A zero-length representation has no byte 0 to return. */
        assert(RANGE("bytes=0-", 0) == MAGNUS_RANGE_UNSATISFIABLE);
        assert(RANGE("bytes=0-0", 0) == MAGNUS_RANGE_UNSATISFIABLE);
        assert(RANGE("bytes=-1", 0) == MAGNUS_RANGE_UNSATISFIABLE);
        /* Unsatisfiable never leaves a stale offset behind. */
        assert(first == 0 && last == 0);

        /* Invalid byte-range-spec (last < first, RFC 9110 14.1.1)
         * invalidates the field -- ignored, NOT 416. */
        assert(RANGE("bytes=5-2", 100) == MAGNUS_RANGE_IGNORE);
        /* Syntax this grammar does not have at all. */
        assert(RANGE("bytes=abc", 100) == MAGNUS_RANGE_IGNORE);
        assert(RANGE("bytes=", 100) == MAGNUS_RANGE_IGNORE);
        assert(RANGE("bytes=-", 100) == MAGNUS_RANGE_IGNORE);
        assert(RANGE("bytes=0", 100) == MAGNUS_RANGE_IGNORE);
        assert(RANGE("bytes 0-4", 100) == MAGNUS_RANGE_IGNORE);
        assert(RANGE("bytes = 0-4", 100) == MAGNUS_RANGE_IGNORE);
        assert(RANGE("bytes=0-4x", 100) == MAGNUS_RANGE_IGNORE);
        assert(RANGE("bytes=0--4", 100) == MAGNUS_RANGE_IGNORE);
        assert(RANGE("", 100) == MAGNUS_RANGE_IGNORE);
        /* A range unit this server does not understand (RFC 9110 14.2
         * says MUST ignore). */
        assert(RANGE("items=0-4", 100) == MAGNUS_RANGE_IGNORE);
        assert(RANGE("bytess=0-4", 100) == MAGNUS_RANGE_IGNORE);

        /* Multi-range: its own verdict, deliberately refused rather
         * than answered with multipart/byteranges. */
        assert(RANGE("bytes=0-1,5-6", 100) == MAGNUS_RANGE_MULTI);
        assert(RANGE("bytes=0-1, 5-6", 100) == MAGNUS_RANGE_MULTI);
        assert(RANGE("bytes=0-1,", 100) == MAGNUS_RANGE_MULTI);
        assert(RANGE("bytes=-5,-6", 100) == MAGNUS_RANGE_MULTI);
        /* ...including when a later element is itself nonsense: the
         * answer does not depend on parsing it. */
        assert(RANGE("bytes=0-1,garbage", 100) == MAGNUS_RANGE_MULTI);

        /* Case-insensitive unit, and leading field-value OWS tolerated. */
        assert(RANGE("BYTES=0-4", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 0 && last == 4);
        assert(RANGE("  bytes=0-4", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 0 && last == 4);
        assert(RANGE("bytes=0-4 ", 100) == MAGNUS_RANGE_SINGLE);
        assert(first == 0 && last == 4);

        /* Digit runs far past any representation saturate rather than
         * wrapping into a small (and wrong) offset: an astronomical
         * first-byte-pos is past the end, an astronomical last-byte-pos
         * clamps. 10^30 overflows every integer width this code uses. */
        assert(RANGE("bytes=1000000000000000000000000000000-", 100)
               == MAGNUS_RANGE_UNSATISFIABLE);
        assert(RANGE("bytes=0-1000000000000000000000000000000", 100)
               == MAGNUS_RANGE_SINGLE);
        assert(first == 0 && last == 99);
        assert(RANGE("bytes=-1000000000000000000000000000000", 100)
               == MAGNUS_RANGE_SINGLE);
        assert(first == 0 && last == 99);
        /* Leading zeros are still just digits. */
        assert(RANGE("bytes=00000000000000000000005-00000000000000000009",
                     100) == MAGNUS_RANGE_SINGLE);
        assert(first == 5 && last == 9);

        /* A size this function cannot reason about is never ranged. */
        assert(RANGE("bytes=0-4", -1) == MAGNUS_RANGE_IGNORE);

        /* NULL out-parameters are allowed (a caller that only wants the
         * verdict). */
        assert(magnus_http_parse_range("bytes=0-4", 100, NULL, NULL)
               == MAGNUS_RANGE_SINGLE);
#undef RANGE
    }

    /* ---- cycle1831 RT-143: conditional requests (RFC 9110 13) ------
     *
     * The unit half of the fix all three protocols' static dispatch
     * shares; tests/test-pentest.sh RT-143 carries the live, per-protocol
     * half. Two shapes of ETag are exercised throughout, because the
     * strong-comparison rules turn entirely on which one the SERVER
     * publishes: WEAK is what magnus_file_validators() actually emits
     * for a static file today, STRONG is what a representation-per-
     * coding tag would be, and If-Match/If-Range must behave correctly
     * for both rather than only for the one in front of us. */
    {
        static const char *const WEAK = "W/\"abc\"";
        static const char *const STRONG = "\"abc\"";
        static const char *const LM = "Tue, 29 Dec 2026 10:14:52 GMT";
        magnus_http_request_t r;

#define COND(extra, etag, modified) \
        cond_eval((extra), (etag), (modified))
#define IFRANGE(extra, etag, modified, strong) \
        ifrange_eval((extra), (etag), (modified), (strong))

        /* No conditional field at all, and a caller with no request. */
        assert(COND("", WEAK, LM) == MAGNUS_PRECONDITION_PASS);
        assert(magnus_evaluate_preconditions(NULL, WEAK, LM)
               == MAGNUS_PRECONDITION_PASS);

        /* ---- 13.1.1 If-Match: strong comparison, fail CLOSED ---- */
        /* `*` asks only that a current representation exist, so it
         * passes whatever the tag's strength is -- this is the one
         * If-Match shape a weak-tagged representation can satisfy. */
        assert(COND("If-Match: *\r\n", WEAK, LM) == MAGNUS_PRECONDITION_PASS);
        assert(COND("If-Match: *\r\n", STRONG, LM) == MAGNUS_PRECONDITION_PASS);
        assert(COND("If-Match:   *  \r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_PASS);
        /* A strong tag matches itself, in a list, and after a miss. */
        assert(COND("If-Match: \"abc\"\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_PASS);
        assert(COND("If-Match: \"x\", \"abc\"\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_PASS);
        /* ...and a WEAK tag on either side never does (8.8.3.2). The
         * second row is the one that looks surprising and is correct:
         * the client quoted this server's own published validator back
         * at it verbatim, and a weak validator cannot prove "no change
         * at all", which is exactly what If-Match asks. */
        assert(COND("If-Match: W/\"abc\"\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_FAILED);
        assert(COND("If-Match: W/\"abc\"\r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_FAILED);
        assert(COND("If-Match: \"abc\"\r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_FAILED);
        /* A tag that simply is not ours, a list of misses, and every
         * unparsable spelling: a precondition that cannot be proven has
         * failed. */
        assert(COND("If-Match: \"other\"\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_FAILED);
        assert(COND("If-Match: \"x\", \"y\"\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_FAILED);
        assert(COND("If-Match: abc\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_FAILED);
        assert(COND("If-Match: \r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_FAILED);
        assert(COND("If-Match: \"abc\" junk\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_FAILED);
        /* `*` is not a list member: `*, "abc"` is a syntax error, and so
         * is a `*` beside a second If-Match field. */
        assert(COND("If-Match: *, \"abc\"\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_FAILED);
        assert(COND("If-Match: *\r\nIf-Match: \"abc\"\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_FAILED);
        /* Two field lines combine into one list (RFC 9110 5.3). */
        assert(COND("If-Match: \"x\"\r\nIf-Match: \"abc\"\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_PASS);
        /* An opaque tag with an embedded comma is one tag, not two. */
        assert(COND("If-Match: \"a,b\"\r\n", "\"a,b\"", LM)
               == MAGNUS_PRECONDITION_PASS);

        /* ---- 13.1.4 If-Unmodified-Since: fail OPEN on garbage ---- */
        assert(COND("If-Unmodified-Since: Tue, 29 Dec 2026 10:14:52 GMT\r\n",
                    WEAK, LM) == MAGNUS_PRECONDITION_PASS);
        assert(COND("If-Unmodified-Since: Wed, 30 Dec 2026 00:00:00 GMT\r\n",
                    WEAK, LM) == MAGNUS_PRECONDITION_PASS);
        assert(COND("If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
                    WEAK, LM) == MAGNUS_PRECONDITION_FAILED);
        /* Not a single valid HTTP-date -> MUST be ignored, not 412. */
        assert(COND("If-Unmodified-Since: nonsense\r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_PASS);
        assert(COND("If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT junk\r\n",
                    WEAK, LM) == MAGNUS_PRECONDITION_PASS);
        assert(COND("If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT, "
                    "Wed, 21 Oct 2015 07:28:00 GMT\r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_PASS);
        assert(COND("If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n"
                    "If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
                    WEAK, LM) == MAGNUS_PRECONDITION_PASS);
        /* Nothing to compare against: no Last-Modified, no 412. */
        assert(COND("If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
                    WEAK, "") == MAGNUS_PRECONDITION_PASS);

        /* ---- 13.2.2 precedence ---- */
        /* If-Match is evaluated first, so a failed one wins over an
         * If-None-Match that would otherwise be a 304. */
        assert(COND("If-Match: \"other\"\r\nIf-None-Match: W/\"abc\"\r\n",
                    WEAK, LM) == MAGNUS_PRECONDITION_FAILED);
        /* ...and a PASSING If-Match does not suppress the 304. */
        assert(COND("If-Match: *\r\nIf-None-Match: W/\"abc\"\r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_NOT_MODIFIED);
        /* If-Unmodified-Since likewise precedes If-None-Match... */
        assert(COND("If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n"
                    "If-None-Match: W/\"abc\"\r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_FAILED);
        /* ...but is itself reached only when If-Match is absent: a
         * client that sent both meant the tag, so a passing `*` keeps
         * the long-past date from producing a 412. */
        assert(COND("If-Match: *\r\n"
                    "If-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
                    WEAK, LM) == MAGNUS_PRECONDITION_PASS);

        /* ---- 13.1.2/13.1.3, unchanged from RT-130 ---- */
        assert(COND("If-None-Match: W/\"abc\"\r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_NOT_MODIFIED);
        /* Weak comparison: strength is ignored on BOTH sides here, which
         * is precisely the difference from If-Match above. */
        assert(COND("If-None-Match: \"abc\"\r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_NOT_MODIFIED);
        assert(COND("If-None-Match: W/\"abc\"\r\n", STRONG, LM)
               == MAGNUS_PRECONDITION_NOT_MODIFIED);
        assert(COND("If-None-Match: *\r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_NOT_MODIFIED);
        assert(COND("If-None-Match: \"miss\"\r\n", WEAK, LM)
               == MAGNUS_PRECONDITION_PASS);
        /* A present If-None-Match suppresses If-Modified-Since even on a
         * miss. */
        assert(COND("If-None-Match: \"miss\"\r\n"
                    "If-Modified-Since: Tue, 29 Dec 2026 10:14:52 GMT\r\n",
                    WEAK, LM) == MAGNUS_PRECONDITION_PASS);
        assert(COND("If-Modified-Since: Tue, 29 Dec 2026 10:14:52 GMT\r\n",
                    WEAK, LM) == MAGNUS_PRECONDITION_NOT_MODIFIED);

        /* A method with no 304 defined for it: 13.1.3 scopes
         * If-Modified-Since to GET/HEAD, so the same field is simply
         * ignored, while a matching If-None-Match becomes a 412 rather
         * than telling a writer its write succeeded. */
        assert(parse("PUT /f HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n"
                     "If-Modified-Since: Tue, 29 Dec 2026 10:14:52 GMT\r\n"
                     "Connection: close\r\n\r\n", &r) == MAGNUS_HTTP_OK);
        assert(magnus_evaluate_preconditions(&r, WEAK, LM)
               == MAGNUS_PRECONDITION_PASS);
        assert(parse("PUT /f HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n"
                     "If-None-Match: *\r\nConnection: close\r\n\r\n", &r)
               == MAGNUS_HTTP_OK);
        assert(magnus_evaluate_preconditions(&r, WEAK, LM)
               == MAGNUS_PRECONDITION_FAILED);
        assert(parse("HEAD /f HTTP/1.1\r\nHost: h\r\n"
                     "If-None-Match: *\r\nConnection: close\r\n\r\n", &r)
               == MAGNUS_HTTP_OK);
        assert(magnus_evaluate_preconditions(&r, WEAK, LM)
               == MAGNUS_PRECONDITION_NOT_MODIFIED);

        /* ---- 13.1.5 If-Range ---- */
        /* Absent: the Range stands on its own. */
        assert(IFRANGE("", WEAK, LM, true));
        assert(magnus_if_range_matches(NULL, WEAK, LM, true));
        /* Entity-tag form, strong comparison -- so a strong server tag
         * matches itself and a weak one on either side never does. */
        assert(IFRANGE("If-Range: \"abc\"\r\n", STRONG, LM, true));
        assert(!IFRANGE("If-Range: W/\"abc\"\r\n", STRONG, LM, true));
        assert(!IFRANGE("If-Range: \"abc\"\r\n", WEAK, LM, true));
        assert(!IFRANGE("If-Range: W/\"abc\"\r\n", WEAK, LM, true));
        assert(!IFRANGE("If-Range: \"other\"\r\n", STRONG, LM, true));
        /* One validator, never a list and never `*`. */
        assert(!IFRANGE("If-Range: \"abc\", \"x\"\r\n", STRONG, LM, true));
        assert(!IFRANGE("If-Range: *\r\n", STRONG, LM, true));
        assert(!IFRANGE("If-Range: \"abc\" junk\r\n", STRONG, LM, true));
        /* Trailing OWS after the tag is still that one tag. */
        assert(IFRANGE("If-Range: \"abc\"  \r\n", STRONG, LM, true));
        /* Date form: exact equality with Last-Modified, and only when
         * that date is usable as a STRONG validator. */
        assert(IFRANGE("If-Range: Tue, 29 Dec 2026 10:14:52 GMT\r\n",
                       WEAK, LM, true));
        assert(!IFRANGE("If-Range: Tue, 29 Dec 2026 10:14:52 GMT\r\n",
                        WEAK, LM, false));
        assert(!IFRANGE("If-Range: Tue, 29 Dec 2026 10:14:51 GMT\r\n",
                        WEAK, LM, true));
        assert(!IFRANGE("If-Range: Wed, 30 Dec 2026 10:14:52 GMT\r\n",
                        WEAK, LM, true));
        /* An If-Modified-Since would accept "not older than"; If-Range
         * accepts equality alone, which is what makes it a validator
         * comparison rather than a freshness test. */
        assert(!IFRANGE("If-Range: Thu, 01 Jan 2037 00:00:00 GMT\r\n",
                        WEAK, LM, true));
        assert(!IFRANGE("If-Range: garbage\r\n", WEAK, LM, true));
        assert(!IFRANGE("If-Range: \r\n", WEAK, LM, true));
        assert(!IFRANGE("If-Range: Tue, 29 Dec 2026 10:14:52 GMT\r\n",
                        WEAK, "", true));
        /* Two If-Range fields is an ambiguity, not a list -- even when
         * both say the same thing. */
        assert(!IFRANGE("If-Range: Tue, 29 Dec 2026 10:14:52 GMT\r\n"
                        "If-Range: Tue, 29 Dec 2026 10:14:52 GMT\r\n",
                        WEAK, LM, true));
        /* A representation with no validators at all (the pre-RT-143
         * answer, still reachable through magnus_static_range()'s NULL
         * `validators`): nothing can match. */
        assert(!IFRANGE("If-Range: \"abc\"\r\n", "", "", false));
        assert(!IFRANGE("If-Range: Tue, 29 Dec 2026 10:14:52 GMT\r\n",
                        "", "", false));

#undef IFRANGE
#undef COND
    }

    /* ---- RT-135 (cycle0431): RFC 3875 HTTP_* metavariable translation ----
     *
     * The unit half of the fix the FastCGI/SCGI/uwsgi dispatch paths
     * share; tests/test-pentest.sh RT-135 carries the live, per-protocol
     * half (what actually reaches a capturing responder). */
    {
        char name[96];

        /* 4.1.18's own mapping: upper-cased, `-` to `_`, HTTP_-prefixed. */
        assert(magnus_http_cgi_meta_name("x-custom-trace", 14, name,
                                         sizeof(name)) == 19);
        assert(strcmp(name, "HTTP_X_CUSTOM_TRACE") == 0);
        assert(magnus_http_cgi_meta_name("Origin", 6, name, sizeof(name)) == 11);
        assert(strcmp(name, "HTTP_ORIGIN") == 0);
        assert(magnus_http_cgi_meta_name("a", 1, name, sizeof(name)) == 6);
        assert(strcmp(name, "HTTP_A") == 0);

        /* RT-173: exact field only, independent of case. */
        assert(magnus_http_cgi_meta_name("proxy", 5, name, sizeof(name)) == 0);
        assert(magnus_http_cgi_meta_name("PROXY", 5, name, sizeof(name)) == 0);
        assert(magnus_http_cgi_meta_name("PrOxY", 5, name, sizeof(name)) == 0);
        assert(magnus_http_cgi_meta_name("Proxy-X", 7, name, sizeof(name)) == 12);
        assert(strcmp(name, "HTTP_PROXY_X") == 0);

        /* 4.1.2/4.1.3: the two prefix-free names are never also emitted
         * HTTP_-prefixed -- each caller writes them from the value it
         * already decided (the recomputed body length, the single
         * validated Content-Type), so a second copy here would contradict
         * it. Case-insensitively, since a client picks the spelling. */
        assert(magnus_http_cgi_meta_name("content-type", 12, name,
                                         sizeof(name)) == 0);
        assert(magnus_http_cgi_meta_name("Content-Length", 14, name,
                                         sizeof(name)) == 0);

        /* A field name carrying any tchar outside [A-Za-z0-9-] is dropped
         * from this set: `_` is where CGI's own dash-folding becomes an
         * injection (`X_Custom_Trace` folds onto the identical
         * HTTP_X_CUSTOM_TRACE as the legitimate `X-Custom-Trace`), and
         * the rest cannot name an environment variable at all. */
        assert(magnus_http_cgi_meta_name("x_custom_trace", 14, name,
                                         sizeof(name)) == 0);
        assert(magnus_http_cgi_meta_name("x.dotted", 8, name, sizeof(name)) == 0);
        assert(magnus_http_cgi_meta_name("x$dollar", 8, name, sizeof(name)) == 0);
        assert(magnus_http_cgi_meta_name("x~tilde", 7, name, sizeof(name)) == 0);
        /* ...as is an empty name, a NULL name, and one that does not fit. */
        assert(magnus_http_cgi_meta_name("", 0, name, sizeof(name)) == 0);
        assert(magnus_http_cgi_meta_name(NULL, 4, name, sizeof(name)) == 0);
        assert(magnus_http_cgi_meta_name("abcdef", 6, name, 11) == 0);
        assert(magnus_http_cgi_meta_name("abcde", 5, name, 11) == 10);
    }
    {
        /* The whole translation, over a real parsed request. */
        struct sink { int unused; } ctx = { 0 };

        seen_count = 0;
        assert(parse("GET /app HTTP/1.1\r\nHost: example\r\n"
                     "Origin: https://o.example\r\n"
                     "Authorization: Bearer tok\r\n"
                     "Content-Type: text/plain\r\n"
                     "Content-Length: 0\r\n"
                     "Accept-Encoding: gzip\r\n"
                     "X-Forwarded-For: 203.0.113.9\r\n"
                     "X-Dup: one\r\n"
                     "X-Other: mid\r\n"
                     "X-Dup: two\r\n"
                     "X_Under: forged\r\n"
                     "Cookie: a=1\r\nCookie: b=2\r\n"
                     "\r\n", &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_cgi_http_meta(&request, collect, &ctx));

        /* Forwarded, with RT-128's policy inherited verbatim. */
        assert(has("HTTP_ORIGIN=https://o.example"));
        assert(has("HTTP_AUTHORIZATION=Bearer tok"));
        assert(has("HTTP_X_OTHER=mid"));
        /* RFC 3875 4.1.18: one metavariable per name, several occurrences
         * combined in wire order with RFC 9110 5.3's ", " -- never one of
         * them silently winning, and never two HTTP_X_DUP entries. */
        assert(has("HTTP_X_DUP=one, two"));
        assert(count_prefix("HTTP_X_DUP=") == 1);
        /* Cookie keeps RFC 6265 5.4's "; ", from its own full-fidelity
         * buffer rather than from the field block. */
        assert(has("HTTP_COOKIE=a=1; b=2"));
        /* Not forwarded: the two prefix-free names, the gateway-owned
         * fields, and the client-forgeable forwarding chain. */
        assert(!count_prefix("HTTP_CONTENT_TYPE="));
        assert(!count_prefix("HTTP_CONTENT_LENGTH="));
        assert(!count_prefix("HTTP_HOST="));
        assert(!count_prefix("HTTP_ACCEPT_ENCODING="));
        assert(!count_prefix("HTTP_X_FORWARDED_FOR="));
        /* The underscore-spelled twin is dropped rather than folded. */
        assert(!count_prefix("HTTP_X_UNDER="));

        /* A field named in `Connection` is connection-specific (RFC 9110
         * 7.6.1) and magnus_http_proxy_finalize() already removed it from
         * the block this reads, so it cannot appear here either. */
        seen_count = 0;
        assert(parse("GET /app HTTP/1.1\r\nHost: example\r\n"
                     "Connection: keep-alive, x-thing\r\n"
                     "X-Thing: stripped\r\nX-Keep: kept\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_cgi_http_meta(&request, collect, &ctx));
        assert(has("HTTP_X_KEEP=kept"));
        assert(!count_prefix("HTTP_X_THING="));

        /* An empty (or OWS-only, which magnus_proxy_field() trims to empty)
         * value is a field the client sent and the application must see --
         * emitted with an empty value, not skipped. */
        seen_count = 0;
        assert(parse("GET /app HTTP/1.1\r\nHost: example\r\n"
                     "X-Empty:\r\nX-Ows:   \r\n\r\n", &request)
               == MAGNUS_HTTP_OK);
        assert(magnus_http_cgi_http_meta(&request, collect, &ctx));
        assert(has("HTTP_X_EMPTY="));
        assert(has("HTTP_X_OWS="));

        /* No fields at all is a valid, empty translation -- not a failure. */
        seen_count = 0;
        assert(parse("GET /app HTTP/1.1\r\nHost: example\r\n\r\n", &request)
               == MAGNUS_HTTP_OK);
        assert(magnus_http_cgi_http_meta(&request, collect, &ctx));
        assert(seen_count == 0);

        /* Fails closed on a request whose field assembly stopped partway:
         * proxy_fields then holds a PREFIX of the request's fields, and
         * handing an application that prefix is worse than refusing. */
        seen_count = 0;
        assert(parse("GET /app HTTP/1.1\r\nHost: example\r\n"
                     "Content-Type: a/b\r\nContent-Type: c/d\r\n"
                     "X-Late: never-seen\r\n\r\n", &request) == MAGNUS_HTTP_OK);
        assert(request.proxy_invalid);
        assert(!magnus_http_cgi_http_meta(&request, collect, &ctx));

        /* ...and when the sink itself refuses (its own buffer full), the
         * whole translation aborts rather than emitting a partial set. */
        seen_count = 0;
        assert(parse("GET /app HTTP/1.1\r\nHost: example\r\n"
                     "X-One: 1\r\nX-Two: 2\r\nX-Three: 3\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        refuse_after = 2;
        assert(!magnus_http_cgi_http_meta(&request, collect, &ctx));
        assert(seen_count == 2);
        refuse_after = -1;
    }
    {
        /* RT-196: header names >= 67 bytes (HTTP_* >= 72 bytes) must not
         * be silently dropped by magnus_http_cgi_http_meta(), across both
         * the old 66/67B buffer cliff and FastCGI 3.4's 122/123B (127/128B
         * HTTP_*) 1-byte/4-byte nameLength boundary up to proxy_fields
         * capacity (4 KiB); exceeding proxy_fields fails with 431. */
        static const size_t lengths[] = { 66, 67, 122, 123, 128, 256, 1024, 4000 };
        char hname[4128] = {0};
        char meta[4128] = {0};
        char expected_meta[4128] = {0};
        char req_buf[8192] = {0};

        for (size_t idx = 0; idx < sizeof(lengths) / sizeof(lengths[0]); idx++) {
            size_t len = lengths[idx];
            long_meta_sink_t lsink = {0};
            char expected_val[32] = {0};
            int written = 0;

            hname[0] = 'X';
            hname[1] = '-';
            memset(hname + 2, 'a', len - 2);
            hname[len] = '\0';

            memcpy(expected_meta, "HTTP_X_", 7);
            memset(expected_meta + 7, 'A', len - 2);
            expected_meta[len + 5] = '\0';

            /* Exact capacity fit vs 1-byte short on magnus_http_cgi_meta_name(). */
            assert(magnus_http_cgi_meta_name(hname, len, meta, len + 5) == 0);
            assert(magnus_http_cgi_meta_name(hname, len, meta, len + 6) == len + 5);
            assert(strcmp(meta, expected_meta) == 0);

            written = snprintf(expected_val, sizeof(expected_val), "v-%zu", len);
            assert(written > 0 && (size_t) written < sizeof(expected_val));
            written = snprintf(req_buf, sizeof(req_buf),
                               "GET /app HTTP/1.1\r\nHost: example\r\n%s: %s\r\n\r\n",
                               hname, expected_val);
            assert(written > 0 && (size_t) written < sizeof(req_buf));
            assert(parse(req_buf, &request) == MAGNUS_HTTP_OK);
            assert(magnus_http_cgi_http_meta(&request, collect_long_meta, &lsink));
            assert(lsink.count == 1);
            assert(strcmp(lsink.last_name, expected_meta) == 0);
            assert(strcmp(lsink.last_value, expected_val) == 0);
        }

        /* Duplicate 130-byte header names combine in wire order with ", ". */
        {
            long_meta_sink_t lsink = {0};
            char lower_name[131] = {0};
            char upper_name[131] = {0};
            int written = 0;

            lower_name[0] = 'x';
            lower_name[1] = '-';
            memset(lower_name + 2, 'b', 128);
            lower_name[130] = '\0';
            upper_name[0] = 'X';
            upper_name[1] = '-';
            memset(upper_name + 2, 'B', 128);
            upper_name[130] = '\0';
            memcpy(expected_meta, "HTTP_X_", 7);
            memset(expected_meta + 7, 'B', 128);
            expected_meta[135] = '\0';

            written = snprintf(req_buf, sizeof(req_buf),
                               "GET /app HTTP/1.1\r\nHost: example\r\n"
                               "%s: one\r\n%s: two\r\n\r\n",
                               lower_name, upper_name);
            assert(written > 0 && (size_t) written < sizeof(req_buf));
            assert(parse(req_buf, &request) == MAGNUS_HTTP_OK);
            assert(magnus_http_cgi_http_meta(&request, collect_long_meta, &lsink));
            assert(lsink.count == 1);
            assert(strcmp(lsink.last_name, expected_meta) == 0);
            assert(strcmp(lsink.last_value, "one, two") == 0);
        }

        /* Long header name carrying '_' stays policy-skipped while a
         * valid long sibling is forwarded. */
        {
            long_meta_sink_t lsink = {0};
            char bad_name[71] = {0};
            char good_name[71] = {0};
            int written = 0;

            bad_name[0] = 'X';
            bad_name[1] = '_';
            memset(bad_name + 2, 'c', 68);
            bad_name[70] = '\0';
            good_name[0] = 'X';
            good_name[1] = '-';
            memset(good_name + 2, 'd', 68);
            good_name[70] = '\0';
            memcpy(expected_meta, "HTTP_X_", 7);
            memset(expected_meta + 7, 'D', 68);
            expected_meta[75] = '\0';

            written = snprintf(req_buf, sizeof(req_buf),
                               "GET /app HTTP/1.1\r\nHost: example\r\n"
                               "%s: skip\r\n%s: keep\r\n\r\n",
                               bad_name, good_name);
            assert(written > 0 && (size_t) written < sizeof(req_buf));
            assert(parse(req_buf, &request) == MAGNUS_HTTP_OK);
            assert(magnus_http_cgi_http_meta(&request, collect_long_meta, &lsink));
            assert(lsink.count == 1);
            assert(strcmp(lsink.last_name, expected_meta) == 0);
            assert(strcmp(lsink.last_value, "keep") == 0);
        }

        /* Header name past proxy_fields ceiling fails closed at parse (431). */
        {
            int written = 0;
            hname[0] = 'X';
            hname[1] = '-';
            memset(hname + 2, 'e', 4090);
            hname[4092] = '\0';
            written = snprintf(req_buf, sizeof(req_buf),
                               "GET /app HTTP/1.1\r\nHost: example\r\n%s: v\r\n\r\n",
                               hname);
            assert(written > 0 && (size_t) written < sizeof(req_buf));
            assert(parse(req_buf, &request) == MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE);
        }

        /* Defensive backstop: an empty name inside proxy_fields fails
         * closed (false) instead of silently skipping. */
        {
            long_meta_sink_t lsink = {0};
            memset(&request, 0, sizeof(request));
            memcpy(request.proxy_fields, ": bad\r\n", 8);
            assert(!magnus_http_cgi_http_meta(&request, collect_long_meta, &lsink));
            assert(lsink.count == 0);
        }
    }
    {
        /* RT-135 (F3): the two fields the WebSocket upgrade builder
         * re-emits itself are removed from the relayed block, and nothing
         * else is. */
        assert(parse("GET /x HTTP/1.1\r\nHost: example\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                     "Sec-WebSocket-Version: 13\r\n"
                     "Sec-WebSocket-Protocol: chat\r\n"
                     "Origin: https://o.example\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(strstr(request.proxy_fields, "sec-websocket-key") != NULL);
        magnus_http_proxy_drop_upgrade_fields(&request);
        assert(strstr(request.proxy_fields, "sec-websocket-key") == NULL);
        assert(strstr(request.proxy_fields, "sec-websocket-version") == NULL);
        assert(strstr(request.proxy_fields, "sec-websocket-protocol") != NULL);
        assert(strstr(request.proxy_fields, "origin") != NULL);
        /* Idempotent, like every other drop helper here. */
        magnus_http_proxy_drop_upgrade_fields(&request);
        assert(strstr(request.proxy_fields, "sec-websocket-protocol") != NULL);
    }
    {
        /* RT-161: strict Content-Length decimal parser boundaries. */
        size_t len = 999;
        assert(magnus_http_parse_content_length("0", &len) && len == 0);
        assert(magnus_http_parse_content_length(" 42\t ", &len) && len == 42);
        assert(magnus_http_parse_content_length("007", &len) && len == 7);
        assert(!magnus_http_parse_content_length(NULL, &len));
        assert(!magnus_http_parse_content_length("5", NULL));
        assert(!magnus_http_parse_content_length("", &len));
        assert(!magnus_http_parse_content_length(" \t ", &len));
        assert(!magnus_http_parse_content_length("-1", &len));
        assert(!magnus_http_parse_content_length("+1", &len));
        assert(!magnus_http_parse_content_length("5, 5", &len));
        assert(!magnus_http_parse_content_length("5 5", &len));
        assert(!magnus_http_parse_content_length("12abc", &len));
        assert(!magnus_http_parse_content_length("99999999999999999999999999", &len));
    }
    {
        /* RT-181: combined Expect evaluation across single, duplicate,
         * comma-separated, empty, case-varied, and truncated headers. */
        assert(parse("GET /a HTTP/1.1\r\nHost: example\r\n\r\n", &request)
               == MAGNUS_HTTP_OK);
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_NONE);
        assert(!magnus_http_expect_continue(&request));

        assert(parse("POST /a HTTP/1.1\r\nHost: example\r\n"
                     "Expect: 100-Continue\r\nContent-Length: 5\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_CONTINUE);
        assert(magnus_http_expect_continue(&request));

        assert(parse("POST /a HTTP/1.1\r\nHost: example\r\n"
                     "Expect: 100-continue\r\nExpect: 100-CONTINUE\r\n"
                     "Content-Length: 5\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_CONTINUE);

        assert(parse("POST /a HTTP/1.1\r\nHost: example\r\n"
                     "Expect: 100-continue, 100-Continue\r\n"
                     "Content-Length: 5\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_CONTINUE);

        assert(parse("GET /a HTTP/1.1\r\nHost: example\r\n"
                     "Expect: 200-bogus\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_UNSUPPORTED);
        assert(!magnus_http_expect_continue(&request));

        assert(parse("POST /a HTTP/1.1\r\nHost: example\r\n"
                     "Expect: bogus\r\nExpect: 100-continue\r\n"
                     "Content-Length: 5\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_UNSUPPORTED);

        assert(parse("POST /a HTTP/1.1\r\nHost: example\r\n"
                     "Expect: 100-continue\r\nExpect: bogus\r\n"
                     "Content-Length: 5\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_UNSUPPORTED);

        assert(parse("POST /a HTTP/1.1\r\nHost: example\r\n"
                     "Expect: 100-continue, bogus\r\n"
                     "Content-Length: 5\r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_UNSUPPORTED);

        assert(parse("GET /a HTTP/1.1\r\nHost: example\r\n"
                     "Expect: \r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_UNSUPPORTED);

        assert(parse("POST /a HTTP/1.1\r\nHost: example\r\n"
                     "Expect: 100-continue\r\nExpect: \r\n\r\n",
                     &request) == MAGNUS_HTTP_OK);
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_UNSUPPORTED);

        memset(&request, 0, sizeof(request));
        request.expect_invalid = true;
        assert(magnus_http_expect_evaluate(&request) == MAGNUS_EXPECT_UNSUPPORTED);
        assert(magnus_http_expect_evaluate(NULL) == MAGNUS_EXPECT_NONE);
    }
    return 0;
}
