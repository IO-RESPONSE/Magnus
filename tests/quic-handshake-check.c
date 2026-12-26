/* Minimal QUIC/HTTP-3 client used only for Phase 4 regression coverage
 * (see src/magnus_quic.h, docs/phase4-spike-results.md): connects to
 * 127.0.0.1:<port>, completes a real ngtcp2 handshake against magnus's
 * own QUIC listener, and -- when a third argument is given -- issues
 * one real HTTP/3 GET for that path and prints its response status and
 * body to stdout, exactly the shape tests/test-core.sh's own Phase 4
 * block checks against a running magnus. Prints "quic-handshake-check:
 * ok" (handshake-only mode) or the response (GET mode) and exits 0 on
 * success; any failure or a deadline exceeded without completion exits
 * 1 with a diagnostic on stderr. Not a general-purpose client -- no
 * request body, no more than one request stream per run, only enough
 * of RFC 9000/9114 to prove magnus's own listener and HTTP/3 static-
 * file dispatch (src/magnus_quic.c) work under real network I/O, the
 * same thing an external reference client (ngtcp2's own
 * `examples/osslclient`) was hand-verified against in
 * docs/phase4-spike-results.md before this automated, in-repo version
 * existed -- including the exact bug (a chunked read_data callback
 * that let bytes get skipped/reordered under real network I/O; see
 * magnus_quic.c's own magnus_quic_stream_t comment) this GET mode was
 * built specifically to catch a regression of.
 *
 * Deliberately skips server certificate verification
 * (SSL_VERIFY_NONE): this tool tests magnus's own QUIC transport/
 * handshake/HTTP-3 code, not certificate trust chains, and
 * test-core.sh's fixture certificate is self-signed. */

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <nghttp3/nghttp3.h>

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define QUIC_HANDSHAKE_CHECK_DEADLINE_SECONDS 5

/* Upper bound on QUIC_FILL_HEADERS' synthetic request fields (cycle1031
 * H-2). Comfortably past MAGNUS_HTTP_MAX_HEADERS so a test can ask for
 * "the limit plus a few" without this tool being the thing that caps
 * it. */
#define MAGNUS_FILL_HEADERS_MAX 96
/* Roadmap 2a-9: bumped from 1 MiB to comfortably exceed MAGNUS_
 * COMPRESSION_MAX_SIZE (8 MiB, src/magnus_compression.h) -- this tool
 * is the only way to exercise HTTP/3 at all (no HTTP/3 support in this
 * project's own curl), so verifying streaming compression's own
 * well-past-8-MiB fixtures needs a body cap that can actually hold one
 * whole response, not just proving the first 1 MiB decodes correctly. */
#define QUIC_HANDSHAKE_CHECK_MAX_BODY (16u << 20)

static ngtcp2_conn *g_conn;
static nghttp3_conn *g_httpconn;
static bool g_handshake_confirmed;
static const char *g_request_path; /* NULL: handshake-only mode */
/* roadmap 4e (gzip)/2a-5 (zstd)/2a-6 (br): send Accept-Encoding: <this>
 * when non-NULL -- the literal token itself, not just a bool, so this
 * tool can exercise any of the three negotiated encodings. */
static const char *g_request_accept_encoding;
static const char *g_request_cookie; /* roadmap 4h: send Cookie: <this> */
static bool g_request_submitted;
/* roadmap 4l: after the first request completes, rebind to a fresh
 * local UDP port and issue a second request over the SAME ngtcp2
 * connection from there -- simulates the simplest, most common real
 * migration scenario (NAT rebinding: the client's own 4-tuple changes
 * mid-connection, with no explicit ngtcp2_conn_initiate_migration()
 * call needed on either side, since the server is the one that must
 * notice and validate the new path; see magnus_quic_path_validation()'s
 * own comment in src/magnus_quic.c). */
static bool g_migrate;
/* Real IP (roadmap 2b, extended to HTTP/3): send X-Forwarded-For: <this>
 * -- the same "final positional arg, '-' sentinel means absent" shape
 * every other optional request header this tool sends already uses. */
static const char *g_request_xff;
static const char *g_request_auth;
static const char *g_request_body;
static size_t g_request_body_len;
static bool g_send_request_body;
/* Cycle0431: `QUIC_BODY_NO_FIN=<kib>` streams <kib> KiB of request DATA and
 * then blocks forever WITHOUT ever setting NGHTTP3_DATA_FLAG_EOF, so the
 * request stream never carries FIN. This is the only way to reproduce the
 * "GET/HEAD + endless DATA, no END_STREAM" shape from the client side:
 * QUIC_BODY sends a complete, FIN-terminated body, which the server could
 * always reject at its own END_STREAM. The byte total is bounded (and the
 * blocked state is permanent, not a busy loop) purely so the test stays
 * deterministic -- what matters to the server is only that FIN never
 * arrives, not how many bytes precede it. */
static bool g_no_fin_body;
static size_t g_no_fin_body_total;
static size_t g_no_fin_body_sent;
/* Cycle0431: `QUIC_CONTENT_LENGTH=<n>` sends a literal `content-length: <n>`
 * request field, independently of whether any DATA follows -- needed to
 * exercise the server's header-time GET/HEAD + Content-Length > 0 rejection. */
static const char *g_request_content_length;
static const char *g_override_method;
static int64_t g_primary_stream_id = -1;
static bool g_split_body_hold;
static unsigned long g_split_body_ms;
static bool g_split_sibling_fatal;
static char g_response_status[8];
static char g_response_content_encoding[32]; /* roadmap 4e */
static char g_response_vary[32]; /* roadmap 4e */
static char g_response_set_cookie[128]; /* roadmap 4h */
static char g_response_x_cache[32]; /* roadmap 4i */
static char g_response_request_id[64]; /* cycle1431 */
static uint8_t *g_response_body;
static size_t g_response_body_len;
static bool g_response_done;
static bool g_draining;
static bool g_skip_initial_request;
static const char *g_raw_h3_probe;
static bool g_raw_stream0_fin;

static ngtcp2_tstamp
now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ngtcp2_tstamp) ts.tv_sec * NGTCP2_SECONDS + (ngtcp2_tstamp) ts.tv_nsec;
}

static ngtcp2_conn *
get_conn_cb(ngtcp2_crypto_conn_ref *ref)
{
    (void) ref;
    return g_conn;
}

static void
rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *ctx)
{
    (void) ctx;
    if (RAND_bytes(dest, (int) destlen) != 1) memset(dest, 0, destlen);
}

static int
get_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token,
                         size_t cidlen, void *user_data)
{
    (void) conn;
    (void) user_data;
    if (RAND_bytes(cid->data, (int) cidlen) != 1)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen = cidlen;
    /* This test client never needs its own issued CIDs to carry a
     * usable stateless reset token -- it only ever runs one short,
     * single-path connection and never receives a stateless reset
     * addressed to one of these. */
    memset(token, 0, NGTCP2_STATELESS_RESET_TOKENLEN);
    return 0;
}

static int
recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                    uint64_t offset, const uint8_t *data, size_t datalen,
                    void *user_data, void *stream_user_data)
{
    (void) offset;
    (void) user_data;
    (void) stream_user_data;
    if (g_httpconn) {
        nghttp3_ssize consumed = nghttp3_conn_read_stream(g_httpconn, stream_id,
            data, datalen, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
        if (consumed < 0) {
            fprintf(stderr, "quic-handshake-check: nghttp3_conn_read_stream: %s\n",
                   nghttp3_strerror((int) consumed));
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        ngtcp2_conn_extend_max_stream_offset(conn, stream_id, (uint64_t) consumed);
        ngtcp2_conn_extend_max_offset(conn, (uint64_t) consumed);
        return 0;
    }
    if (g_raw_h3_probe != NULL && stream_id == 0) {
        size_t copy_len = datalen;
        if (g_response_body_len + copy_len > QUIC_HANDSHAKE_CHECK_MAX_BODY)
            copy_len = QUIC_HANDSHAKE_CHECK_MAX_BODY - g_response_body_len;
        if (copy_len > 0) {
            memcpy(g_response_body + g_response_body_len, data, copy_len);
            g_response_body_len += copy_len;
        }
        if ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0)
            g_raw_stream0_fin = true;
    }
    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(conn, datalen);
    return 0;
}

static int
acked_stream_data_offset_cb(ngtcp2_conn *conn, int64_t stream_id,
                            uint64_t offset, uint64_t datalen,
                            void *user_data, void *stream_user_data)
{
    (void) conn;
    (void) offset;
    (void) user_data;
    (void) stream_user_data;
    if (g_httpconn
        && nghttp3_conn_add_ack_offset(g_httpconn, stream_id, datalen) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int
extend_max_stream_data_cb(ngtcp2_conn *conn, int64_t stream_id,
                          uint64_t max_data, void *user_data,
                          void *stream_user_data)
{
    (void) conn;
    (void) max_data;
    (void) user_data;
    (void) stream_user_data;
    if (g_httpconn && nghttp3_conn_unblock_stream(g_httpconn, stream_id) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int
ngtcp2_stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                       uint64_t app_error_code, void *user_data,
                       void *stream_user_data)
{
    (void) conn;
    (void) user_data;
    (void) stream_user_data;
    if (g_httpconn) {
        if ((flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) == 0)
            app_error_code = NGHTTP3_H3_NO_ERROR;
        (void) nghttp3_conn_close_stream(g_httpconn, stream_id, app_error_code);
    }
    return 0;
}

static int
handshake_completed_cb(ngtcp2_conn *conn, void *user_data)
{
    (void) conn;
    (void) user_data;
    g_handshake_confirmed = true;
    return 0;
}

/* --- HTTP/3 (client side) -------------------------------------------- */

static int
http_recv_data_cb(nghttp3_conn *conn, int64_t stream_id, const uint8_t *data,
                  size_t datalen, void *conn_user_data, void *stream_user_data)
{
    size_t copy_len = datalen;
    (void) conn;
    (void) stream_id;
    (void) conn_user_data;
    (void) stream_user_data;
    if (g_response_body_len + copy_len > QUIC_HANDSHAKE_CHECK_MAX_BODY)
        copy_len = QUIC_HANDSHAKE_CHECK_MAX_BODY - g_response_body_len;
    if (copy_len > 0) {
        if (g_response_body_len == 0 && getenv("QUIC_REPORT_FIRST_DATA")) {
            puts("first-data");
            fflush(stdout);
        }
        memcpy(g_response_body + g_response_body_len, data, copy_len);
        g_response_body_len += copy_len;
    }
    ngtcp2_conn_extend_max_stream_offset(g_conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(g_conn, datalen);
    return 0;
}

static int
http_deferred_consume_cb(nghttp3_conn *conn, int64_t stream_id,
                         size_t nconsumed, void *conn_user_data,
                         void *stream_user_data)
{
    (void) conn;
    (void) conn_user_data;
    (void) stream_user_data;
    ngtcp2_conn_extend_max_stream_offset(g_conn, stream_id, nconsumed);
    ngtcp2_conn_extend_max_offset(g_conn, nconsumed);
    return 0;
}

static int
http_begin_headers_cb(nghttp3_conn *conn, int64_t stream_id,
                      void *conn_user_data, void *stream_user_data)
{
    (void) conn;
    (void) stream_id;
    (void) conn_user_data;
    (void) stream_user_data;
    return 0;
}

static int
http_recv_header_cb(nghttp3_conn *conn, int64_t stream_id, int32_t token,
                    nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags,
                    void *conn_user_data, void *stream_user_data)
{
    (void) conn;
    (void) stream_id;
    (void) flags;
    (void) conn_user_data;
    (void) stream_user_data;
    if (token == NGHTTP3_QPACK_TOKEN__STATUS) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        size_t length = v.len < sizeof(g_response_status) - 1
            ? v.len : sizeof(g_response_status) - 1;
        memcpy(g_response_status, v.base, length);
        g_response_status[length] = '\0';
    } else if (token == NGHTTP3_QPACK_TOKEN_CONTENT_ENCODING) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        size_t length = v.len < sizeof(g_response_content_encoding) - 1
            ? v.len : sizeof(g_response_content_encoding) - 1;
        memcpy(g_response_content_encoding, v.base, length);
        g_response_content_encoding[length] = '\0';
    } else if (token == NGHTTP3_QPACK_TOKEN_VARY) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        size_t length = v.len < sizeof(g_response_vary) - 1
            ? v.len : sizeof(g_response_vary) - 1;
        memcpy(g_response_vary, v.base, length);
        g_response_vary[length] = '\0';
    } else if (token == NGHTTP3_QPACK_TOKEN_SET_COOKIE) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        size_t length = v.len < sizeof(g_response_set_cookie) - 1
            ? v.len : sizeof(g_response_set_cookie) - 1;
        memcpy(g_response_set_cookie, v.base, length);
        g_response_set_cookie[length] = '\0';
    } else {
        /* No QPACK static-table token for "x-cache" (roadmap 4i) --
         * it is not a standard HTTP header, so unlike every other
         * response header captured above this one is matched by name
         * instead of by its own token. */
        nghttp3_vec n = nghttp3_rcbuf_get_buf(name);
        if (n.len == 7 && strncasecmp((const char *) n.base, "x-cache", 7)
            == 0) {
            nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
            size_t length = v.len < sizeof(g_response_x_cache) - 1
                ? v.len : sizeof(g_response_x_cache) - 1;
            memcpy(g_response_x_cache, v.base, length);
            g_response_x_cache[length] = '\0';
        } else if (n.len == 19
                   && strncasecmp((const char *) n.base,
                                  "x-magnus-request-id", 19) == 0) {
            nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
            size_t length = v.len < sizeof(g_response_request_id) - 1
                ? v.len : sizeof(g_response_request_id) - 1;
            memcpy(g_response_request_id, v.base, length);
            g_response_request_id[length] = '\0';
        }
    }
    return 0;
}

static int
http_end_headers_cb(nghttp3_conn *conn, int64_t stream_id, int fin,
                    void *conn_user_data, void *stream_user_data)
{
    (void) conn;
    (void) stream_id;
    (void) fin;
    (void) conn_user_data;
    (void) stream_user_data;
    return 0;
}

static int
http_end_stream_cb(nghttp3_conn *conn, int64_t stream_id, void *conn_user_data,
                   void *stream_user_data)
{
    (void) conn;
    (void) stream_id;
    (void) conn_user_data;
    (void) stream_user_data;
    g_response_done = true;
    return 0;
}

static int
http_acked_stream_data_cb(nghttp3_conn *conn, int64_t stream_id,
                          uint64_t datalen, void *conn_user_data,
                          void *stream_user_data)
{
    (void) conn;
    (void) stream_id;
    (void) datalen;
    (void) conn_user_data;
    (void) stream_user_data;
    return 0;
}

static nghttp3_ssize
http_req_body_read_cb(nghttp3_conn *conn, int64_t stream_id,
                      nghttp3_vec *vec, size_t veccnt, uint32_t *pflags,
                      void *conn_user_data, void *stream_user_data)
{
    (void) conn;
    (void) stream_id;
    (void) veccnt;
    (void) conn_user_data;
    (void) stream_user_data;
    if (g_split_body_hold) return NGHTTP3_ERR_WOULDBLOCK;
    if (g_no_fin_body) {
        /* Deliberately never sets NGHTTP3_DATA_FLAG_EOF: once the bounded
         * byte total is exhausted the stream stays input-blocked forever
         * (nghttp3_conn_resume_stream() is never called), which is exactly
         * a client that keeps a request stream open with DATA but no FIN. */
        static uint8_t chunk[16 * 1024];
        size_t remaining = g_no_fin_body_total > g_no_fin_body_sent
            ? g_no_fin_body_total - g_no_fin_body_sent : 0;
        if (remaining == 0) return NGHTTP3_ERR_WOULDBLOCK;
        vec[0].base = chunk;
        vec[0].len = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
        g_no_fin_body_sent += vec[0].len;
        return 1;
    }
    if (g_request_body != NULL && g_request_body_len > 0) {
        if (getenv("QUIC_TRAILERS") != NULL && g_override_method == NULL) {
            static const nghttp3_nv tr[1] = {{
                .name = (const uint8_t *) "x-trailer",
                .value = (const uint8_t *) "1",
                .namelen = 9, .valuelen = 1
            }};
            vec[0].base = (uint8_t *) g_request_body;
            vec[0].len = g_request_body_len;
            *pflags |= NGHTTP3_DATA_FLAG_EOF | NGHTTP3_DATA_FLAG_NO_END_STREAM;
            (void) nghttp3_conn_submit_trailers(conn, stream_id, tr, 1);
            return 1;
        }
        vec[0].base = (uint8_t *) g_request_body;
        vec[0].len = g_request_body_len;
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
        return 1;
    }
    if (getenv("QUIC_TRAILERS") != NULL && g_override_method == NULL) {
        static const nghttp3_nv tr[1] = {{
            .name = (const uint8_t *) "x-trailer",
            .value = (const uint8_t *) "1",
            .namelen = 9, .valuelen = 1
        }};
        *pflags |= NGHTTP3_DATA_FLAG_EOF | NGHTTP3_DATA_FLAG_NO_END_STREAM;
        (void) nghttp3_conn_submit_trailers(conn, stream_id, tr, 1);
        return 0;
    }
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 0;
}

/* roadmap 4l: split out of setup_httpconn() below so a second,
 * post-migration request can open a fresh bidi stream and submit
 * again without re-creating the http3 connection or its control/QPACK
 * streams (nghttp3_conn already supports many requests per
 * connection -- that is the entire premise roadmap 4j's own
 * connection pooling relies on for h1/h2). */
static int
submit_request(void)
{
    int64_t request_stream_id;
    /* 10 fixed slots + QUIC_FILL_HEADERS' synthetic padding (cycle1031
     * H-2: exercising the server's MAGNUS_HTTP_MAX_HEADERS fail-closed
     * 431 needs more request fields than the limit). */
    nghttp3_nv headers[22 + MAGNUS_FILL_HEADERS_MAX];
    static char fill_names[MAGNUS_FILL_HEADERS_MAX][24];
    size_t header_count = 0;

    if (ngtcp2_conn_open_bidi_stream(g_conn, &request_stream_id, NULL) != 0) {
        fprintf(stderr, "quic-handshake-check: open_bidi_stream failed\n");
        return -1;
    }
    g_primary_stream_id = request_stream_id;
    const char *method = g_override_method != NULL
        ? g_override_method : getenv("QUIC_METHOD");
    const char *authority = getenv("QUIC_AUTHORITY");
    const char *omit_authority = getenv("QUIC_OMIT_AUTHORITY");
    const char *host_header = getenv("QUIC_HOST");
    bool send_authority = omit_authority == NULL || omit_authority[0] == '\0'
        || strcmp(omit_authority, "0") == 0;
    if (method == NULL || method[0] == '\0') method = "GET";
    if (authority == NULL || authority[0] == '\0') authority = "localhost";
    headers[header_count++] = (nghttp3_nv) { .name = (const uint8_t *) ":method",
        .value = (const uint8_t *) method, .namelen = 7,
        .valuelen = strlen(method) };
    headers[header_count++] = (nghttp3_nv) { .name = (const uint8_t *) ":scheme",
        .value = (const uint8_t *) "https", .namelen = 7, .valuelen = 5 };
    if (send_authority) {
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) ":authority",
            .value = (const uint8_t *) authority, .namelen = 10,
            .valuelen = strlen(authority) };
    }
    headers[header_count++] = (nghttp3_nv) { .name = (const uint8_t *) ":path",
        .value = (const uint8_t *) g_request_path, .namelen = 5,
        .valuelen = strlen(g_request_path) };
    if (host_header != NULL) {
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) "host",
            .value = (const uint8_t *) host_header, .namelen = 4,
            .valuelen = strlen(host_header) };
    }
    if (g_request_accept_encoding != NULL) {
        headers[header_count] = (nghttp3_nv) {
            .name = (const uint8_t *) "accept-encoding",
            .value = (const uint8_t *) g_request_accept_encoding, .namelen = 15,
            .valuelen = strlen(g_request_accept_encoding) };
        header_count++;
    }
    if (g_request_cookie != NULL) {
        headers[header_count] = (nghttp3_nv) { .name = (const uint8_t *) "cookie",
            .value = (const uint8_t *) g_request_cookie, .namelen = 6,
            .valuelen = strlen(g_request_cookie) };
        header_count++;
    }
    if (g_request_xff != NULL) {
        headers[header_count] = (nghttp3_nv) {
            .name = (const uint8_t *) "x-forwarded-for",
            .value = (const uint8_t *) g_request_xff, .namelen = 15,
            .valuelen = strlen(g_request_xff) };
        header_count++;
    }
    /* RFC 7239 `Forwarded`, alongside (not instead of) the
     * x-forwarded-for argv slot above, so the HTTP/3 side of the
     * Forwarded-suppresses-XFF contract (cycle0231,
     * magnus_realip_resolve_headers()) can be probed with both fields on
     * one request the way H1/H2 already can. */
    {
        const char *forwarded = getenv("QUIC_FORWARDED");
        const char *forwarded2 = getenv("QUIC_FORWARDED_2");
        const char *extra_name = getenv("QUIC_EXTRA_HEADER_NAME");
        const char *extra_val = getenv("QUIC_EXTRA_HEADER_VALUE");
        if (forwarded != NULL) {
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) "forwarded",
                .value = (const uint8_t *) forwarded, .namelen = 9,
                .valuelen = strlen(forwarded) };
            header_count++;
        }
        if (forwarded2 != NULL) {
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) "forwarded",
                .value = (const uint8_t *) forwarded2, .namelen = 9,
                .valuelen = strlen(forwarded2) };
            header_count++;
        }
        if (extra_name != NULL && extra_val != NULL) {
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) extra_name,
                .value = (const uint8_t *) extra_val,
                .namelen = strlen(extra_name),
                .valuelen = strlen(extra_val) };
            header_count++;
        }
    }
    if (getenv("QUIC_DUP_CT_BEFORE_AUTH") != NULL) {
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) "content-type",
            .value = (const uint8_t *) "text/plain", .namelen = 12,
            .valuelen = 10 };
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) "content-type",
            .value = (const uint8_t *) "text/html", .namelen = 12,
            .valuelen = 9 };
    }
    if (getenv("QUIC_PROXY_AUTH") != NULL) {
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) "proxy-authorization",
            .value = (const uint8_t *) "Basic dGVzdA==", .namelen = 19,
            .valuelen = 14 };
    }
    if (getenv("QUIC_EMPTY_AUTH") != NULL) {
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) "authorization",
            .value = (const uint8_t *) "", .namelen = 13,
            .valuelen = 0 };
    }
    if (getenv("QUIC_OWS_AUTH") != NULL) {
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) "authorization",
            .value = (const uint8_t *) "   ", .namelen = 13,
            .valuelen = 3 };
    }
    if (g_request_auth != NULL) {
        headers[header_count] = (nghttp3_nv) {
            .name = (const uint8_t *) "authorization",
            .value = (const uint8_t *) g_request_auth, .namelen = 13,
            .valuelen = strlen(g_request_auth) };
        header_count++;
        if (getenv("QUIC_DUP_AUTH") != NULL) {
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) "authorization",
                .value = (const uint8_t *) "Bearer duplicate", .namelen = 13,
                .valuelen = 16 };
            header_count++;
        }
    }
    if (g_request_content_length != NULL) {
        headers[header_count] = (nghttp3_nv) {
            .name = (const uint8_t *) "content-length",
            .value = (const uint8_t *) g_request_content_length,
            .namelen = 14, .valuelen = strlen(g_request_content_length) };
        header_count++;
    }
    if (g_override_method == NULL) {
        const char *cl2 = getenv("QUIC_CONTENT_LENGTH_2");
        if (cl2 != NULL) {
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) "content-length",
                .value = (const uint8_t *) cl2,
                .namelen = 14, .valuelen = strlen(cl2) };
            header_count++;
        }
    }
    if (getenv("QUIC_DUP_CONTENT_TYPE") != NULL) {
        headers[header_count] = (nghttp3_nv) {
            .name = (const uint8_t *) "content-type",
            .value = (const uint8_t *) "text/plain", .namelen = 12,
            .valuelen = 10 };
        header_count++;
        headers[header_count] = (nghttp3_nv) {
            .name = (const uint8_t *) "content-type",
            .value = (const uint8_t *) "application/json", .namelen = 12,
            .valuelen = 16 };
        header_count++;
    }
    /* Cycle1031 H-2: `QUIC_FILL_HEADERS=<n>` appends n synthetic
     * `x-fill-<i>: v` fields, so test-core.sh can drive an HTTP/3 request
     * past the server's own retained-field limit and assert the 431 that
     * every protocol now answers there. */
    {
        const char *fill = getenv("QUIC_FILL_HEADERS");
        unsigned long want = fill != NULL ? strtoul(fill, NULL, 10) : 0;
        if (want > MAGNUS_FILL_HEADERS_MAX) want = MAGNUS_FILL_HEADERS_MAX;
        for (unsigned long i = 0; i < want; i++) {
            int written = snprintf(fill_names[i], sizeof(fill_names[i]),
                                   "x-fill-%lu", i);
            if (written <= 0 || (size_t) written >= sizeof(fill_names[i]))
                return -1;
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) fill_names[i],
                .value = (const uint8_t *) "v",
                .namelen = (size_t) written, .valuelen = 1 };
            header_count++;
        }
    }
    {
        nghttp3_data_reader dr = { .read_data = http_req_body_read_cb };
        if (nghttp3_conn_submit_request(g_httpconn, request_stream_id, headers,
                                        header_count,
                                        g_send_request_body ? &dr : NULL,
                                        NULL) != 0) {
            fprintf(stderr, "quic-handshake-check: nghttp3_conn_submit_request "
                            "failed\n");
            return -1;
        }
    }
    g_request_submitted = true;
    return 0;
}

static int submit_request_get_sid(int64_t *out_sid);

static int
setup_httpconn(void)
{
    nghttp3_callbacks callbacks;
    nghttp3_settings settings;
    int64_t control_stream_id, qpack_encoder_stream_id, qpack_decoder_stream_id;

    if (g_httpconn || !g_request_path || g_raw_h3_probe != NULL) return 0;

    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.recv_data = http_recv_data_cb;
    callbacks.deferred_consume = http_deferred_consume_cb;
    callbacks.begin_headers = http_begin_headers_cb;
    callbacks.recv_header = http_recv_header_cb;
    callbacks.end_headers = http_end_headers_cb;
    callbacks.end_stream = http_end_stream_cb;
    callbacks.acked_stream_data = http_acked_stream_data_cb;
    /* No .rand: see src/magnus_quic.c's own comment (its
     * magnus_quic_setup_http3()) on why -- not present in every
     * nghttp3_callbacks version this project builds against, and
     * "optional due to backward compatibility" per nghttp3's own docs. */

    nghttp3_settings_default(&settings);

    if (nghttp3_conn_client_new(&g_httpconn, &callbacks, &settings, NULL,
                                NULL) != 0) {
        fprintf(stderr, "quic-handshake-check: nghttp3_conn_client_new failed\n");
        return -1;
    }

    if (ngtcp2_conn_open_uni_stream(g_conn, &control_stream_id, NULL) != 0
        || nghttp3_conn_bind_control_stream(g_httpconn, control_stream_id) != 0
        || ngtcp2_conn_open_uni_stream(g_conn, &qpack_encoder_stream_id,
                                       NULL) != 0
        || ngtcp2_conn_open_uni_stream(g_conn, &qpack_decoder_stream_id,
                                       NULL) != 0
        || nghttp3_conn_bind_qpack_streams(g_httpconn, qpack_encoder_stream_id,
                                           qpack_decoder_stream_id) != 0) {
        fprintf(stderr, "quic-handshake-check: http3 control/qpack setup "
                        "failed\n");
        return -1;
    }

    if (g_skip_initial_request) return 0;
    if (getenv("QUIC_SAME_PKT_SIBLING") != NULL) {
        int64_t sibling_sid = -1;
        if (submit_request_get_sid(&sibling_sid) != 0) return -1;
    }
    return submit_request();
}

static int
recv_rx_key_cb(ngtcp2_conn *conn, ngtcp2_encryption_level level,
               void *user_data)
{
    (void) conn;
    (void) user_data;
    if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT) return 0;
    if (setup_httpconn() != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static void
flush(int fd)
{
    uint8_t buffer[1500];
    for (;;) {
        ngtcp2_path path;
        ngtcp2_ssize written;
        ngtcp2_ssize ndatalen = -1;
        int64_t stream_id = -1;
        int fin = 0;
        nghttp3_vec vec[4];
        nghttp3_ssize veccnt = 0;
        uint32_t write_flags = NGTCP2_WRITE_STREAM_FLAG_MORE;

        memset(&path, 0, sizeof(path));

        if (g_httpconn && ngtcp2_conn_get_max_data_left(g_conn) > 0) {
            size_t max_vecs = getenv("QUIC_VEC4") != NULL ? 4 : 1;
            veccnt = nghttp3_conn_writev_stream(g_httpconn, &stream_id, &fin,
                vec, max_vecs);
            if (veccnt < 0) {
                fprintf(stderr, "quic-handshake-check: "
                                "nghttp3_conn_writev_stream: %s\n",
                       nghttp3_strerror((int) veccnt));
                return;
            }
        }
        if (fin) write_flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;

        written = ngtcp2_conn_writev_stream(g_conn, NULL, NULL, buffer,
            sizeof(buffer), &ndatalen, write_flags, stream_id,
            (const ngtcp2_vec *) vec, (size_t) veccnt, now_ns());
        if (written < 0) {
            int rv = (int) written;
            if (rv == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                (void) nghttp3_conn_block_stream(g_httpconn, stream_id);
                continue;
            }
            if (rv == NGTCP2_ERR_STREAM_SHUT_WR) {
                (void) nghttp3_conn_shutdown_stream_write(g_httpconn,
                                                          stream_id);
                continue;
            }
            if (rv == NGTCP2_ERR_WRITE_MORE) {
                (void) nghttp3_conn_add_write_offset(g_httpconn, stream_id,
                                                     (size_t) ndatalen);
                continue;
            }
            fprintf(stderr, "quic-handshake-check: writev_stream: %s\n",
                   ngtcp2_strerror(rv));
            return;
        }
        if (ndatalen >= 0 && g_httpconn)
            (void) nghttp3_conn_add_write_offset(g_httpconn, stream_id,
                                                 (size_t) ndatalen);
        if (written == 0) return;
        if (send(fd, buffer, (size_t) written, 0) < 0
            && errno != EAGAIN && errno != EWOULDBLOCK)
            perror("quic-handshake-check: send");
    }
}

static bool
phase1_done(void)
{
    if (g_draining) return true;
    return g_handshake_confirmed
        && (!g_request_path || g_skip_initial_request || g_response_done);
}

static bool
phase2_done(void)
{
    return g_draining || g_response_done;
}

static bool
draining_done(void)
{
    return g_draining;
}

static bool
raw_stream0_or_draining(void)
{
    return g_draining || g_raw_stream0_fin;
}

static int
send_raw_stream_frame(int fd, int64_t sid, const uint8_t *data, size_t len,
                      bool fin)
{
    uint8_t buffer[1500];
    size_t sent = 0;
    while (sent < len || (len == 0)) {
        ngtcp2_ssize ndatalen = -1;
        uint32_t flags = (fin && sent == len) || (fin && len > 0)
            ? NGTCP2_WRITE_STREAM_FLAG_FIN : NGTCP2_WRITE_STREAM_FLAG_NONE;
        ngtcp2_ssize written = ngtcp2_conn_write_stream(
            g_conn, NULL, NULL, buffer, sizeof(buffer), &ndatalen, flags,
            sid, data + sent, len - sent, now_ns());
        if (written < 0) return -1;
        if (written > 0) {
            if (send(fd, buffer, (size_t) written, 0) < 0
                && errno != EAGAIN && errno != EWOULDBLOCK)
                return -1;
        }
        if (ndatalen > 0) sent += (size_t) ndatalen;
        if (len == 0 || sent >= len) break;
        if (written == 0) break;
    }
    return 0;
}

static bool
bidi_stream_available(void)
{
    return g_draining || ngtcp2_conn_get_streams_bidi_left(g_conn) > 0;
}

static void
align_monotonic_second_for_burst(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    if (ts.tv_nsec > 700000000L) {
        struct timespec req = {
            .tv_sec = 0,
            .tv_nsec = (1000000000L - ts.tv_nsec) + 20000000L
        };
        nanosleep(&req, NULL);
    }
}

static void
reset_response_state(void)
{
    /* Cycle0431: each repeated request gets its own fresh un-FINed body
     * budget, so QUIC_REPEAT + QUIC_BODY_NO_FIN really does open N streams
     * that each send DATA and never FIN (rather than one that does and
     * N-1 that send nothing at all). */
    g_no_fin_body_sent = 0;
    g_response_done = false;
    g_response_body_len = 0;
    g_response_status[0] = '\0';
    g_response_content_encoding[0] = '\0';
    g_response_vary[0] = '\0';
    g_response_set_cookie[0] = '\0';
    g_response_x_cache[0] = '\0';
    g_response_request_id[0] = '\0';
}

static int
submit_request_get_sid(int64_t *out_sid)
{
    int64_t request_stream_id;
    nghttp3_nv headers[4];

    if (ngtcp2_conn_open_bidi_stream(g_conn, &request_stream_id, NULL) != 0)
        return -1;
    headers[0] = (nghttp3_nv) { .name = (const uint8_t *) ":method",
        .value = (const uint8_t *) "GET", .namelen = 7, .valuelen = 3 };
    headers[1] = (nghttp3_nv) { .name = (const uint8_t *) ":scheme",
        .value = (const uint8_t *) "https", .namelen = 7, .valuelen = 5 };
    headers[2] = (nghttp3_nv) { .name = (const uint8_t *) ":authority",
        .value = (const uint8_t *) "localhost", .namelen = 10, .valuelen = 9 };
    headers[3] = (nghttp3_nv) { .name = (const uint8_t *) ":path",
        .value = (const uint8_t *) g_request_path, .namelen = 5,
        .valuelen = strlen(g_request_path) };
    if (nghttp3_conn_submit_request(g_httpconn, request_stream_id, headers, 4,
                                    NULL, NULL) != 0)
        return -1;
    if (out_sid != NULL) *out_sid = request_stream_id;
    return 0;
}

static nghttp3_ssize
http_fatal_sibling_read_cb(nghttp3_conn *conn, int64_t stream_id,
                           nghttp3_vec *vec, size_t veccnt, uint32_t *pflags,
                           void *conn_user_data, void *stream_user_data)
{
    nghttp3_nv tr[1] = {
        { .name = (const uint8_t *) "x-trailer",
          .value = (const uint8_t *) "1",
          .namelen = 9, .valuelen = 1 }
    };
    (void) veccnt;
    (void) conn_user_data;
    (void) stream_user_data;
    vec[0].base = (uint8_t *) "";
    vec[0].len = 0;
    *pflags |= NGHTTP3_DATA_FLAG_EOF | NGHTTP3_DATA_FLAG_NO_END_STREAM;
    (void) nghttp3_conn_submit_trailers(conn, stream_id, tr, 1);
    return 1;
}

static int
submit_fatal_sibling_stream(void)
{
    int64_t sid;
    nghttp3_nv headers[5];
    nghttp3_data_reader dr = { .read_data = http_fatal_sibling_read_cb };
    if (ngtcp2_conn_open_bidi_stream(g_conn, &sid, NULL) != 0) return -1;
    headers[0] = (nghttp3_nv) { .name = (const uint8_t *) ":method",
        .value = (const uint8_t *) "GET", .namelen = 7, .valuelen = 3 };
    headers[1] = (nghttp3_nv) { .name = (const uint8_t *) ":scheme",
        .value = (const uint8_t *) "https", .namelen = 7, .valuelen = 5 };
    headers[2] = (nghttp3_nv) { .name = (const uint8_t *) ":authority",
        .value = (const uint8_t *) "localhost", .namelen = 10, .valuelen = 9 };
    headers[3] = (nghttp3_nv) { .name = (const uint8_t *) ":path",
        .value = (const uint8_t *) g_request_path, .namelen = 5,
        .valuelen = strlen(g_request_path) };
    headers[4] = (nghttp3_nv) { .name = (const uint8_t *) "content-length",
        .value = (const uint8_t *) "5", .namelen = 14, .valuelen = 1 };
    return nghttp3_conn_submit_request(g_httpconn, sid, headers, 5, &dr, NULL);
}

static void
drain_socket_nonblock(int fd, ngtcp2_path *path)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    while (!g_draining && poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN)) {
        uint8_t buffer[65536];
        ssize_t received = recv(fd, buffer, sizeof(buffer), 0);
        if (received <= 0) break;
        int rv = ngtcp2_conn_read_pkt(g_conn, path, NULL, buffer,
                                     (size_t) received, now_ns());
        if (rv == NGTCP2_ERR_DRAINING) {
            g_draining = true;
            return;
        }
        if (rv != 0) return;
        flush(fd);
    }
}

/* Drives the connection (retransmission/idle-timeout expiry, reading
 * whatever arrives on `fd`, flushing whatever that produces) until
 * `is_done()` reports true or `deadline` passes -- the exact loop
 * `main()` always ran inline for the single-path case; factored out
 * here (roadmap 4l) so a post-migration second wait can reuse it
 * unchanged against a *different* fd and path once the first request
 * has already completed. `path` is passed through to
 * ngtcp2_conn_read_pkt() unchanged from what the caller set up --
 * this client, unlike magnus_quic.c's own server-side fix this tool
 * exists to exercise, never needs to update it mid-loop: it only ever
 * has one path active at a time, and migrates by tearing down and
 * rebuilding path/fd together between calls, not by tracking a
 * changing path within one. */
static int
run_event_loop(int fd, ngtcp2_path *path, ngtcp2_tstamp deadline,
               bool (*is_done)(void))
{
    while (now_ns() < deadline) {
        ngtcp2_tstamp expiry;
        ngtcp2_tstamp ts;
        int timeout_ms = 200;
        struct pollfd pfd;

        if (is_done()) return 0;

        expiry = ngtcp2_conn_get_expiry(g_conn);
        ts = now_ns();
        if (expiry != UINT64_MAX && expiry <= ts) {
            if (ngtcp2_conn_handle_expiry(g_conn, ts) != 0) {
                fprintf(stderr, "quic-handshake-check: handle_expiry failed\n");
                return -1;
            }
            flush(fd);
            continue;
        }
        if (expiry != UINT64_MAX) {
            ngtcp2_tstamp remaining_ns = expiry - ts;
            int64_t remaining_ms = (int64_t) (remaining_ns / NGTCP2_MILLISECONDS);
            if (remaining_ms >= 0 && remaining_ms < timeout_ms)
                timeout_ms = (int) remaining_ms;
        }

        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, timeout_ms) > 0 && (pfd.revents & POLLIN)) {
            uint8_t buffer[65536];
            ssize_t received = recv(fd, buffer, sizeof(buffer), 0);
            if (received > 0) {
                int rv = ngtcp2_conn_read_pkt(g_conn, path, NULL, buffer,
                                             (size_t) received, now_ns());
                if (rv == NGTCP2_ERR_DRAINING) {
                    g_draining = true;
                    return 0;
                }
                if (rv != 0) {
                    fprintf(stderr, "quic-handshake-check: read_pkt: %s\n",
                           ngtcp2_strerror(rv));
                    return -1;
                }
                flush(fd);
                if (g_split_body_hold && g_request_submitted
                    && g_primary_stream_id >= 0 && g_httpconn != NULL) {
                    if (g_split_body_ms > 0) {
                        struct timespec req = {
                            .tv_sec = (time_t) (g_split_body_ms / 1000),
                            .tv_nsec = (long) ((g_split_body_ms % 1000) * 1000000L)
                        };
                        nanosleep(&req, NULL);
                    }
                    g_split_body_hold = false;
                    (void) nghttp3_conn_resume_stream(g_httpconn,
                                                      g_primary_stream_id);
                    if (g_split_sibling_fatal) {
                        g_split_sibling_fatal = false;
                        (void) submit_fatal_sibling_stream();
                    }
                    flush(fd);
                }
            }
        }
    }
    return 0; /* deadline reached -- caller checks is_done()/response state
                * itself, same as before this was factored out */
}

static void
send_connection_close(int fd, ngtcp2_path *path)
{
    uint8_t buffer[1280];
    ngtcp2_pkt_info pi;
    ngtcp2_ccerr ccerr;
    ngtcp2_ssize written;

    if (g_conn == NULL) return;
    memset(&pi, 0, sizeof(pi));
    ngtcp2_ccerr_default(&ccerr);
    written = ngtcp2_conn_write_connection_close(
        g_conn, path, &pi, buffer, sizeof(buffer), &ccerr, now_ns());
    if (written > 0) {
        (void) send(fd, buffer, (size_t) written, 0);
    }
}

int
main(int argc, char **argv)
{
    const char *host;
    unsigned long port;
    int deadline_seconds = QUIC_HANDSHAKE_CHECK_DEADLINE_SECONDS;
    const char *deadline_env = getenv("QUIC_DEADLINE_SECONDS");
    const char *recheck_path = getenv("QUIC_RECHECK_WAIT_STDIN");
    const char *repeat_env = getenv("QUIC_REPEAT");
    const char *pause_at_env = getenv("QUIC_PAUSE_AT");
    const char *pause_ms_env = getenv("QUIC_PAUSE_MS");
    const char *rapid_reset_env = getenv("QUIC_RAPID_RESET");
    const char *rapid_stop_env = getenv("QUIC_RAPID_STOP_SENDING");
    const char *expect_close_env = getenv("QUIC_EXPECT_CLOSE_APP");
    /* Cycle1431 held item (b): unlike QUIC_EXPECT_CLOSE_APP (which is a
     * burst/repeat mode and therefore skips the initial request --
     * g_skip_initial_request below), this one sends ONE ordinary request
     * and then asserts the server answered it with an application
     * CONNECTION_CLOSE carrying the given error code instead of an HTTP
     * response. Prints `closed: app 0x<code>` + `reason: <phrase>` and
     * exits 0 on a match, non-zero if no close arrives before the
     * deadline, if a real response arrives first, or if the code differs. */
    const char *expect_close_after_env =
        getenv("QUIC_EXPECT_CLOSE_AFTER_REQUEST");
    unsigned long repeat_count = repeat_env ? strtoul(repeat_env, NULL, 10) : 0;
    unsigned long pause_at = pause_at_env ? strtoul(pause_at_env, NULL, 10) : 0;
    unsigned long pause_ms = pause_ms_env ? strtoul(pause_ms_env, NULL, 10) : 0;
    unsigned long rapid_reset_count = rapid_reset_env
        ? strtoul(rapid_reset_env, NULL, 10) : 0;
    unsigned long rapid_stop_count = rapid_stop_env
        ? strtoul(rapid_stop_env, NULL, 10) : 0;
    bool expect_close = expect_close_env != NULL && expect_close_env[0] != '\0';
    uint64_t expected_close_code = expect_close
        ? (uint64_t) strtoull(expect_close_env, NULL, 0) : 0;
    bool expect_close_after = expect_close_after_env != NULL
        && expect_close_after_env[0] != '\0';
    uint64_t expected_close_after_code = expect_close_after
        ? (uint64_t) strtoull(expect_close_after_env, NULL, 0) : 0;
    int fd;
    struct sockaddr_in address;
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    ngtcp2_crypto_ossl_ctx *ossl_ctx;
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_cid dcid, scid;
    ngtcp2_path path;
    ngtcp2_callbacks callbacks;
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    struct sockaddr_storage local_addr;
    struct sockaddr_storage remote_addr;
    socklen_t local_addrlen = sizeof(local_addr);
    socklen_t remote_addrlen = sizeof(remote_addr);
    ngtcp2_tstamp deadline;
    static const unsigned char alpn_h3[] = { 2, 'h', '3' };

    if (deadline_env != NULL && deadline_env[0] != '\0') {
        long parsed = strtol(deadline_env, NULL, 10);
        if (parsed >= 1 && parsed <= 60) deadline_seconds = (int) parsed;
    }

    if (rapid_reset_count > 0 || rapid_stop_count > 0 || expect_close)
        g_skip_initial_request = true;

    {
        const char *body_env = getenv("QUIC_BODY");
        if (body_env != NULL) {
            g_request_body = body_env;
            g_request_body_len = strlen(body_env);
            g_send_request_body = true;
        }
    }

    {
        const char *no_fin_env = getenv("QUIC_BODY_NO_FIN");
        unsigned long kib = no_fin_env != NULL
            ? strtoul(no_fin_env, NULL, 10) : 0;
        if (kib > 0) {
            if (kib > 64 * 1024) kib = 64 * 1024;
            g_no_fin_body = true;
            g_no_fin_body_total = (size_t) kib * 1024;
            g_send_request_body = true;
        }
    }

    {
        const char *cl_env = getenv("QUIC_CONTENT_LENGTH");
        const char *split_env = getenv("QUIC_SPLIT_BODY_MS");
        if (cl_env != NULL && cl_env[0] != '\0')
            g_request_content_length = cl_env;
        if (getenv("QUIC_TRAILERS") != NULL)
            g_send_request_body = true;
        if (split_env != NULL && split_env[0] != '\0') {
            unsigned long ms = strtoul(split_env, NULL, 10);
            if (ms > 2000) ms = 2000;
            g_split_body_ms = ms;
            g_split_body_hold = true;
            g_send_request_body = true;
        }
        if (getenv("QUIC_SPLIT_SIBLING_FATAL") != NULL)
            g_split_sibling_fatal = true;
        {
            const char *raw_env = getenv("QUIC_RAW_H3_PROBE");
            if (raw_env != NULL && raw_env[0] != '\0') {
                g_raw_h3_probe = raw_env;
                g_skip_initial_request = true;
            }
        }
    }

    if (argc < 3 || argc > 9) {
        fprintf(stderr,
            "usage: %s <host> <port> [request-path] [gzip|zstd|br|-] "
            "[cookie|-] [migrate|-] [xff|-] [authorization|-]\n", argv[0]);
        return 2;
    }
    host = argv[1];
    port = strtoul(argv[2], NULL, 10);
    if (argc >= 4) g_request_path = argv[3];
    if (argc >= 5 && (strcmp(argv[4], "gzip") == 0
                       || strcmp(argv[4], "zstd") == 0
                       || strcmp(argv[4], "br") == 0))
        g_request_accept_encoding = argv[4];
    /* "-" is a no-op sentinel here too (matching argv[4]'s own "gzip|-"
     * convention) -- needed so a caller that wants the trailing
     * "migrate"/xff args (roadmap 4l/2b) but no cookie does not have to
     * send a literal, meaningless "Cookie: -" header just to keep the
     * cookie slot's position. */
    if (argc >= 6 && strcmp(argv[5], "-") != 0) g_request_cookie = argv[5];
    if (argc >= 7) g_migrate = strcmp(argv[6], "migrate") == 0;
    if (argc >= 8 && strcmp(argv[7], "-") != 0) g_request_xff = argv[7];
    if (argc == 9 && strcmp(argv[8], "-") != 0) g_request_auth = argv[8];

    g_response_body = malloc(QUIC_HANDSHAKE_CHECK_MAX_BODY);
    if (!g_response_body) {
        fprintf(stderr, "quic-handshake-check: malloc failed\n");
        return 1;
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("quic-handshake-check: socket"); return 1; }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t) port);
    if (inet_pton(AF_INET, host, &address.sin_addr) != 1) {
        fprintf(stderr, "quic-handshake-check: bad host '%s'\n", host);
        return 2;
    }
    if (connect(fd, (struct sockaddr *) &address, sizeof(address)) < 0) {
        perror("quic-handshake-check: connect");
        return 1;
    }
    if (getsockname(fd, (struct sockaddr *) &local_addr, &local_addrlen) < 0) {
        perror("quic-handshake-check: getsockname");
        return 1;
    }
    memcpy(&remote_addr, &address, sizeof(address));
    remote_addrlen = sizeof(address);

    if (ngtcp2_crypto_ossl_init() != 0) {
        fprintf(stderr, "quic-handshake-check: ngtcp2_crypto_ossl_init failed\n");
        return 1;
    }

    ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!ssl_ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL); /* see file header */

    if (ngtcp2_crypto_ossl_ctx_new(&ossl_ctx, NULL) != 0) {
        fprintf(stderr, "quic-handshake-check: ngtcp2_crypto_ossl_ctx_new failed\n");
        return 1;
    }
    ssl = SSL_new(ssl_ctx);
    if (!ssl) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    ngtcp2_crypto_ossl_ctx_set_ssl(ossl_ctx, ssl);
    if (ngtcp2_crypto_ossl_configure_client_session(ssl) != 0) {
        fprintf(stderr,
               "quic-handshake-check: ngtcp2_crypto_ossl_configure_client_session "
               "failed\n");
        return 1;
    }
    SSL_set_alpn_protos(ssl, alpn_h3, sizeof(alpn_h3));
    SSL_set_tlsext_host_name(ssl, "localhost");
    SSL_set_connect_state(ssl);

    conn_ref.get_conn = get_conn_cb;
    conn_ref.user_data = NULL;
    SSL_set_app_data(ssl, &conn_ref);

    if (RAND_bytes(dcid.data, NGTCP2_MIN_INITIAL_DCIDLEN) != 1
        || RAND_bytes(scid.data, NGTCP2_MIN_INITIAL_DCIDLEN) != 1) {
        fprintf(stderr, "quic-handshake-check: RAND_bytes failed\n");
        return 1;
    }
    dcid.datalen = NGTCP2_MIN_INITIAL_DCIDLEN;
    scid.datalen = NGTCP2_MIN_INITIAL_DCIDLEN;

    path.local.addr = (ngtcp2_sockaddr *) &local_addr;
    path.local.addrlen = local_addrlen;
    path.remote.addr = (ngtcp2_sockaddr *) &remote_addr;
    path.remote.addrlen = remote_addrlen;
    path.user_data = NULL;

    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
    callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data = recv_stream_data_cb;
    callbacks.acked_stream_data_offset = acked_stream_data_offset_cb;
    callbacks.stream_close = ngtcp2_stream_close_cb;
    callbacks.extend_max_stream_data = extend_max_stream_data_cb;
    callbacks.recv_rx_key = recv_rx_key_cb;
    callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
    callbacks.rand = rand_cb;
    callbacks.get_new_connection_id = get_new_connection_id_cb;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    callbacks.handshake_completed = handshake_completed_cb;

    ngtcp2_settings_default(&settings);
    settings.initial_ts = now_ns();

    ngtcp2_transport_params_default(&params);
    params.initial_max_data = 1u << 20;
    /* Local (bidi streams this client itself opens, i.e. the one HTTP/3
     * request stream in GET mode): needs real flow-control room, unlike
     * handshake-only mode's original 0. Remote (bidi streams the SERVER
     * would open toward the client) stays 0 -- HTTP/3 servers never
     * initiate requests. */
    params.initial_max_stream_data_bidi_local = 1u << 16;
    params.initial_max_stream_data_bidi_remote = 0;
    params.initial_max_streams_bidi = 0;
    params.initial_max_streams_uni = 3;
    if (g_raw_h3_probe != NULL) {
        if (strcmp(g_raw_h3_probe, "low_max_streams_uni") == 0)
            params.initial_max_streams_uni = 2;
        else if (strcmp(g_raw_h3_probe, "low_max_streams_uni_1") == 0)
            params.initial_max_streams_uni = 1;
        else if (strcmp(g_raw_h3_probe, "low_max_streams_uni_0") == 0)
            params.initial_max_streams_uni = 0;
    }
    params.initial_max_stream_data_uni = 1u << 16;

    if (ngtcp2_conn_client_new(&g_conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                               &callbacks, &settings, &params, NULL, NULL) != 0) {
        fprintf(stderr, "quic-handshake-check: ngtcp2_conn_client_new failed\n");
        return 1;
    }
    ngtcp2_conn_set_tls_native_handle(g_conn, ossl_ctx);

    flush(fd);

    deadline = now_ns() + (ngtcp2_tstamp) deadline_seconds
        * NGTCP2_SECONDS;
    if (run_event_loop(fd, &path, deadline, phase1_done) != 0) return 1;

    if (g_raw_h3_probe != NULL
        && (strcmp(g_raw_h3_probe, "low_max_streams_uni") == 0
            || strcmp(g_raw_h3_probe, "low_max_streams_uni_1") == 0
            || strcmp(g_raw_h3_probe, "low_max_streams_uni_0") == 0)) {
        if (!g_draining) {
            (void) run_event_loop(fd, &path, deadline, draining_done);
        }
        if (!g_draining) {
            fprintf(stderr, "quic-handshake-check: raw probe '%s' got NO "
                            "CONNECTION_CLOSE within %ds\n",
                    g_raw_h3_probe, deadline_seconds);
            return 1;
        }
        {
            const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
            printf("closed: %s 0x%llx\n",
                   cc->type == NGTCP2_CCERR_TYPE_APPLICATION ? "app" : "transport",
                   (unsigned long long) cc->error_code);
            printf("reason: %.*s\n", (int) cc->reasonlen,
                   cc->reason != NULL ? (const char *) cc->reason : "");
            return 0;
        }
    }

    if (!g_handshake_confirmed) {
        fprintf(stderr, "quic-handshake-check: handshake not confirmed within "
                        "%d seconds\n", deadline_seconds);
        return 1;
    }

    if (!g_request_path) {
        send_connection_close(fd, &path);
        printf("quic-handshake-check: ok\n");
        return 0;
    }

    if (g_raw_h3_probe != NULL) {
        /* Raw HTTP/3 wire-level probe for red-team regression tests (RT-45+):
         * emits specific HTTP/3 frame / QPACK / control-stream shapes directly
         * over ngtcp2 streams (bypassing client-side nghttp3 validation). */
        static const uint8_t req_get_hello[] = {
            0x01, 0x1b, /* HEADERS frame, len=27 */
            0x00, 0x00, /* QPACK Required Insert Count=0, Delta Base=0 */
            0xd1,       /* :method: GET (static 17) */
            0xd7,       /* :scheme: https (static 23) */
            0x50, 0x09, 'l','o','c','a','l','h','o','s','t',
            0x51, 0x0a, '/','h','e','l','l','o','.','t','x','t'
        };
        int64_t ctrl_sid = -1, uni2_sid = -1, bidi_sid = -1;
        bool expect_alive = false;

        if (strcmp(g_raw_h3_probe, "unknown_frame_control") == 0) {
            /* RFC 9114 7.2.8: unknown / GREASE frame (0x21) after SETTINGS
             * on control stream + unknown frame (0x21) before HEADERS on
             * request stream MUST be ignored, and GET /hello.txt answered. */
            static const uint8_t ctrl_grease[] = {
                0x00,                   /* control stream */
                0x04, 0x00,             /* empty SETTINGS */
                0x21, 0x02, 0xaa, 0xbb  /* GREASE frame 0x21, 2B payload */
            };
            uint8_t req_grease[4 + sizeof(req_get_hello)];
            req_grease[0] = 0x21; req_grease[1] = 0x02;
            req_grease[2] = 0xcc; req_grease[3] = 0xdd;
            memcpy(req_grease + 4, req_get_hello, sizeof(req_get_hello));
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_grease,
                                         sizeof(ctrl_grease), false) != 0
                || ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0
                || send_raw_stream_frame(fd, bidi_sid, req_grease,
                                         sizeof(req_grease), true) != 0)
                return 1;
            expect_alive = true;
        } else if (strcmp(g_raw_h3_probe, "reserved_h2_frame_req") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            static const uint8_t h2_ping[] = { 0x06, 0x00 };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0
                || send_raw_stream_frame(fd, bidi_sid, h2_ping,
                                         sizeof(h2_ping), true) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "missing_settings") == 0) {
            /* RFC 9114 6.2.1: first frame on control stream is GOAWAY (0x07)
             * instead of SETTINGS -> H3_MISSING_SETTINGS (0x010a). */
            static const uint8_t ctrl_noset[] = { 0x00, 0x07, 0x01, 0x00 };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_noset,
                                         sizeof(ctrl_noset), false) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "duplicate_settings") == 0) {
            static const uint8_t ctrl_dup[] = {
                0x00, 0x04, 0x00, 0x04, 0x00
            };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_dup,
                                         sizeof(ctrl_dup), false) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "invalid_settings_h2") == 0) {
            /* Reserved HTTP/2 setting ID 0x02 (ENABLE_PUSH) in H3 SETTINGS ->
             * H3_SETTINGS_ERROR (0x0109). */
            static const uint8_t ctrl_badset[] = {
                0x00, 0x04, 0x02, 0x02, 0x00
            };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_badset,
                                         sizeof(ctrl_badset), false) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "dup_control_stream") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                || send_raw_stream_frame(fd, uni2_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "qpack_bad_header") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            /* Invalid QPACK static table index 63+127=190 (> 98). */
            static const uint8_t bad_qpack[] = {
                0x01, 0x04, 0x00, 0x00, 0xff, 0x7f
            };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0
                || send_raw_stream_frame(fd, bidi_sid, bad_qpack,
                                         sizeof(bad_qpack), true) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "qpack_encoder_err") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            /* QPACK encoder stream (0x02): Duplicate index 0 on empty dynamic
             * table (0x00) -> QPACK_ENCODER_STREAM_ERROR (0x0201). */
            static const uint8_t enc_err[] = { 0x02, 0x00 };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                || send_raw_stream_frame(fd, uni2_sid, enc_err,
                                         sizeof(enc_err), false) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "qpack_decoder_err") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            /* QPACK decoder stream (0x03): Section Ack for stream 0 (invalid). */
            static const uint8_t dec_err[] = { 0x03, 0x80 };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                || send_raw_stream_frame(fd, uni2_sid, dec_err,
                                         sizeof(dec_err), false) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "fin_control_stream") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), true) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "reset_control_stream") == 0
                   || strcmp(g_raw_h3_probe, "reset_control_with_sibling") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            ngtcp2_tstamp wait_until;
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0)
                return 1;
            wait_until = now_ns() + 60 * NGTCP2_MILLISECONDS;
            (void) run_event_loop(fd, &path, wait_until, draining_done);
            if (strcmp(g_raw_h3_probe, "reset_control_with_sibling") == 0) {
                /* Coalesce clean GET /hello.txt + RESET_STREAM(control) into
                 * the SAME UDP packet to assert zero phantom access logs. */
                if (ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0)
                    return 1;
                (void) ngtcp2_conn_shutdown_stream_write(
                    g_conn, 0, ctrl_sid, NGHTTP3_H3_NO_ERROR);
                if (send_raw_stream_frame(fd, bidi_sid, req_get_hello,
                                          sizeof(req_get_hello), true) != 0)
                    return 1;
            } else {
                (void) ngtcp2_conn_shutdown_stream_write(
                    g_conn, 0, ctrl_sid, NGHTTP3_H3_NO_ERROR);
                flush(fd);
            }
        } else if (strcmp(g_raw_h3_probe, "reset_qpack_encoder") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            static const uint8_t enc_hdr[] = { 0x02 };
            ngtcp2_tstamp wait_until;
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                || send_raw_stream_frame(fd, uni2_sid, enc_hdr,
                                         sizeof(enc_hdr), false) != 0)
                return 1;
            wait_until = now_ns() + 60 * NGTCP2_MILLISECONDS;
            (void) run_event_loop(fd, &path, wait_until, draining_done);
            (void) ngtcp2_conn_shutdown_stream_write(
                g_conn, 0, uni2_sid, NGHTTP3_H3_NO_ERROR);
            flush(fd);
        } else if (strcmp(g_raw_h3_probe, "reset_qpack_decoder") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            static const uint8_t dec_hdr[] = { 0x03 };
            ngtcp2_tstamp wait_until;
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                || send_raw_stream_frame(fd, uni2_sid, dec_hdr,
                                         sizeof(dec_hdr), false) != 0)
                return 1;
            wait_until = now_ns() + 60 * NGTCP2_MILLISECONDS;
            (void) run_event_loop(fd, &path, wait_until, draining_done);
            (void) ngtcp2_conn_shutdown_stream_write(
                g_conn, 0, uni2_sid, NGHTTP3_H3_NO_ERROR);
            flush(fd);
        } else if (strcmp(g_raw_h3_probe, "fin_qpack_encoder") == 0
                   || strcmp(g_raw_h3_probe, "fin_qpack_decoder") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            uint8_t qhdr[1];
            qhdr[0] = strcmp(g_raw_h3_probe, "fin_qpack_encoder") == 0
                ? 0x02 : 0x03;
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                || send_raw_stream_frame(fd, uni2_sid, qhdr,
                                         sizeof(qhdr), true) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "stop_sending_srv_control") == 0
                   || strcmp(g_raw_h3_probe, "stop_sending_srv_qpack_enc") == 0
                   || strcmp(g_raw_h3_probe, "stop_sending_srv_qpack_dec") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            int64_t target_srv_sid =
                strcmp(g_raw_h3_probe, "stop_sending_srv_control") == 0 ? 3
                : strcmp(g_raw_h3_probe, "stop_sending_srv_qpack_enc") == 0 ? 7
                : 11;
            ngtcp2_tstamp wait_until;
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0)
                return 1;
            wait_until = now_ns() + 60 * NGTCP2_MILLISECONDS;
            (void) run_event_loop(fd, &path, wait_until, draining_done);
            (void) ngtcp2_conn_shutdown_stream_read(
                g_conn, 0, target_srv_sid, NGHTTP3_H3_NO_ERROR);
            flush(fd);
        } else if (strcmp(g_raw_h3_probe, "dup_qpack_encoder_with_sibling") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            static const uint8_t enc_hdr[] = { 0x02 };
            int64_t uni3_sid = -1;
            ngtcp2_tstamp wait_until;
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                || send_raw_stream_frame(fd, uni2_sid, enc_hdr,
                                         sizeof(enc_hdr), false) != 0)
                return 1;
            wait_until = now_ns() + 60 * NGTCP2_MILLISECONDS;
            (void) run_event_loop(fd, &path, wait_until, draining_done);
            /* Coalesce clean GET /hello.txt + duplicate QPACK encoder stream
             * into a single UDP datagram (WRITE_MORE -> final flush) to verify
             * 0x103 close with zero phantom access logs. */
            if (ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni3_sid, NULL) != 0)
                return 1;
            {
                uint8_t buf[1280];
                ngtcp2_pkt_info pi;
                ngtcp2_vec v1 = { (uint8_t *) req_get_hello, sizeof(req_get_hello) };
                ngtcp2_vec v2 = { (uint8_t *) enc_hdr, sizeof(enc_hdr) };
                ngtcp2_ssize nd = -1, w;
                memset(&pi, 0, sizeof(pi));
                w = ngtcp2_conn_writev_stream(
                    g_conn, &path, &pi, buf, sizeof(buf), &nd,
                    NGTCP2_WRITE_STREAM_FLAG_MORE | NGTCP2_WRITE_STREAM_FLAG_FIN,
                    bidi_sid, &v1, 1, now_ns());
                if (w != NGTCP2_ERR_WRITE_MORE && w < 0) return 1;
                w = ngtcp2_conn_writev_stream(
                    g_conn, &path, &pi, buf, sizeof(buf), &nd,
                    NGTCP2_WRITE_STREAM_FLAG_NONE,
                    uni3_sid, &v2, 1, now_ns());
                if (w <= 0) return 1;
                if (sendto(fd, buf, (size_t) w, 0,
                           (const struct sockaddr *) path.remote.addr,
                           path.remote.addrlen) < 0)
                    return 1;
            }
        } else if (strcmp(g_raw_h3_probe, "dup_qpack_encoder") == 0
                   || strcmp(g_raw_h3_probe, "dup_qpack_decoder") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            uint8_t qhdr[1];
            int64_t uni3_sid = -1;
            qhdr[0] = strcmp(g_raw_h3_probe, "dup_qpack_encoder") == 0
                ? 0x02 : 0x03;
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                || send_raw_stream_frame(fd, uni2_sid, qhdr,
                                         sizeof(qhdr), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni3_sid, NULL) != 0
                || send_raw_stream_frame(fd, uni3_sid, qhdr,
                                         sizeof(qhdr), false) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "client_push_stream") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            static const uint8_t push_hdr[] = { 0x01, 0x00 };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                || send_raw_stream_frame(fd, uni2_sid, push_hdr,
                                         sizeof(push_hdr), false) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "reserved_h2_setting_04") == 0) {
            /* Reserved HTTP/2 setting ID 0x04 (INITIAL_WINDOW_SIZE) in H3
             * SETTINGS -> H3_SETTINGS_ERROR (0x0109). */
            static const uint8_t ctrl_bad_04[] = {
                0x00, 0x04, 0x02, 0x04, 0x00
            };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_bad_04,
                                         sizeof(ctrl_bad_04), false) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "invalid_enable_connect_h3") == 0) {
            /* Invalid boolean ENABLE_CONNECT_PROTOCOL (0x08 = 2) in H3
             * SETTINGS -> H3_SETTINGS_ERROR (0x0109). */
            static const uint8_t ctrl_bad_08[] = {
                0x00, 0x04, 0x02, 0x08, 0x02
            };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_bad_08,
                                         sizeof(ctrl_bad_08), false) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "settings_on_req_stream") == 0) {
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            static const uint8_t set_frame[] = { 0x04, 0x00 };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0
                || send_raw_stream_frame(fd, bidi_sid, set_frame,
                                         sizeof(set_frame), true) != 0)
                return 1;
        } else if (strcmp(g_raw_h3_probe, "data_on_control_stream") == 0) {
            static const uint8_t ctrl_data[] = {
                0x00, 0x04, 0x00, 0x00, 0x01, 'x'
            };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_data,
                                         sizeof(ctrl_data), false) != 0)
                return 1;
        } else {
            fprintf(stderr, "quic-handshake-check: unknown QUIC_RAW_H3_PROBE '%s'\n",
                    g_raw_h3_probe);
            return 2;
        }

        deadline = now_ns() + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
        if (expect_alive) {
            (void) run_event_loop(fd, &path, deadline, raw_stream0_or_draining);
            if (g_draining || !g_raw_stream0_fin) {
                fprintf(stderr, "quic-handshake-check: raw alive probe failed "
                                "(draining=%d fin=%d)\n",
                        (int) g_draining, (int) g_raw_stream0_fin);
                return 1;
            }
            send_connection_close(fd, &path);
            printf("raw-alive: ok bytes=%zu\n", g_response_body_len);
            return 0;
        }
        (void) run_event_loop(fd, &path, deadline, draining_done);
        if (!g_draining) {
            fprintf(stderr, "quic-handshake-check: raw probe '%s' got NO "
                            "CONNECTION_CLOSE within %ds\n",
                    g_raw_h3_probe, deadline_seconds);
            return 1;
        }
        {
            const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
            printf("closed: %s 0x%llx\n",
                   cc->type == NGTCP2_CCERR_TYPE_APPLICATION ? "app" : "transport",
                   (unsigned long long) cc->error_code);
            printf("reason: %.*s\n", (int) cc->reasonlen,
                   cc->reason != NULL ? (const char *) cc->reason : "");
            return 0;
        }
    }

    if (rapid_reset_count > 0 || rapid_stop_count > 0) {
        unsigned long total = rapid_reset_count > 0
            ? rapid_reset_count : rapid_stop_count;
        align_monotonic_second_for_burst();
        for (unsigned long i = 0; i < total && !g_draining; i++) {
            int64_t sid = -1;
            if (rapid_reset_count > 0) {
                if (ngtcp2_conn_open_bidi_stream(g_conn, &sid, NULL) != 0)
                    break;
                (void) ngtcp2_conn_shutdown_stream_write(
                    g_conn, 0, sid, NGHTTP3_H3_REQUEST_CANCELLED);
                flush(fd);
            } else {
                if (submit_request_get_sid(&sid) != 0) break;
                flush(fd);
                (void) ngtcp2_conn_shutdown_stream_read(
                    g_conn, 0, sid, NGHTTP3_H3_REQUEST_CANCELLED);
                flush(fd);
            }
            drain_socket_nonblock(fd, &path);
        }
        if (!g_draining) {
            deadline = now_ns()
                + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
            (void) run_event_loop(fd, &path, deadline, draining_done);
        }
        if (!g_draining) {
            fprintf(stderr, "quic-handshake-check: expected CONNECTION_CLOSE "
                            "after rapid reset/stop burst\n");
            return 1;
        }
        {
            const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
            if (cc->type != NGTCP2_CCERR_TYPE_APPLICATION
                || (expect_close && cc->error_code != expected_close_code)) {
                fprintf(stderr,
                        "quic-handshake-check: unexpected close type=%d "
                        "code=0x%llx\n",
                        (int) cc->type,
                        (unsigned long long) cc->error_code);
                return 1;
            }
            printf("closed: app 0x%llx\n",
                   (unsigned long long) cc->error_code);
            return 0;
        }
    }

    /* Cycle1431 held item (b): single ordinary request, answered by an
     * application CONNECTION_CLOSE rather than by an HTTP response. The
     * phase-1 loop above already returns the moment g_draining is set
     * (phase1_done()), so in the common case the close has arrived
     * before this block is even reached; the extra loop only covers a
     * close that lands after the handshake settled. */
    if (expect_close_after) {
        if (!g_draining) {
            deadline = now_ns()
                + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
            (void) run_event_loop(fd, &path, deadline, draining_done);
        }
        if (g_response_done) {
            fprintf(stderr, "quic-handshake-check: expected CONNECTION_CLOSE "
                            "but got a response (status %s)\n",
                    g_response_status);
            return 1;
        }
        if (!g_draining) {
            fprintf(stderr, "quic-handshake-check: expected CONNECTION_CLOSE "
                            "for '%s', none arrived within %d seconds\n",
                    g_request_path, deadline_seconds);
            return 1;
        }
        {
            const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
            if (cc->type != NGTCP2_CCERR_TYPE_APPLICATION
                || cc->error_code != expected_close_after_code) {
                fprintf(stderr,
                        "quic-handshake-check: unexpected close type=%d "
                        "code=0x%llx (wanted application 0x%llx)\n",
                        (int) cc->type,
                        (unsigned long long) cc->error_code,
                        (unsigned long long) expected_close_after_code);
                return 1;
            }
            printf("closed: app 0x%llx\n",
                   (unsigned long long) cc->error_code);
            printf("reason: %.*s\n", (int) cc->reasonlen,
                   cc->reason != NULL ? (const char *) cc->reason : "");
            return 0;
        }
    }

    if (repeat_count > 1) {
        unsigned long done = g_skip_initial_request ? 0 : 1;
        bool print_each = getenv("QUIC_PRINT_EACH_STATUS") != NULL;
        if (expect_close) align_monotonic_second_for_burst();
        if (!g_skip_initial_request && !g_response_done) {
            fprintf(stderr, "quic-handshake-check: request #1 to '%s' did "
                            "not complete\n", g_request_path);
            return 1;
        }
        if (!g_skip_initial_request && print_each) {
            printf("req: 1 status=%s request_id=%s\n", g_response_status,
                   g_response_request_id);
        }
        while (done < repeat_count && !g_draining) {
            if (pause_at > 0 && done == pause_at && pause_ms > 0) {
                ngtcp2_tstamp until = now_ns()
                    + (ngtcp2_tstamp) pause_ms * NGTCP2_MILLISECONDS;
                (void) run_event_loop(fd, &path, until, draining_done);
                if (g_draining) break;
            }
            if (ngtcp2_conn_get_streams_bidi_left(g_conn) == 0) {
                deadline = now_ns()
                    + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
                if (run_event_loop(fd, &path, deadline, bidi_stream_available)
                    != 0)
                    return 1;
                if (g_draining) break;
                if (ngtcp2_conn_get_streams_bidi_left(g_conn) == 0) {
                    fprintf(stderr,
                            "quic-handshake-check: stream credit blocked at "
                            "request #%lu\n", done + 1);
                    return 1;
                }
            }
            reset_response_state();
            if (submit_request() != 0) {
                if (g_draining) break;
                return 1;
            }
            flush(fd);
            deadline = now_ns()
                + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
            if (run_event_loop(fd, &path, deadline, phase2_done) != 0)
                return 1;
            if (g_draining) break;
            if (!g_response_done) {
                fprintf(stderr,
                        "quic-handshake-check: request #%lu to '%s' did not "
                        "complete\n", done + 1, g_request_path);
                return 1;
            }
            done++;
            if (print_each) {
                printf("req: %lu status=%s request_id=%s\n", done,
                       g_response_status, g_response_request_id);
            }
        }
        if (expect_close) {
            if (!g_draining) {
                deadline = now_ns()
                    + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
                (void) run_event_loop(fd, &path, deadline, draining_done);
            }
            if (!g_draining) {
                fprintf(stderr,
                        "quic-handshake-check: expected CONNECTION_CLOSE "
                        "after %lu requests\n", done);
                return 1;
            }
            {
                const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
                if (cc->type != NGTCP2_CCERR_TYPE_APPLICATION
                    || cc->error_code != expected_close_code) {
                    fprintf(stderr,
                            "quic-handshake-check: unexpected close type=%d "
                            "code=0x%llx\n",
                            (int) cc->type,
                            (unsigned long long) cc->error_code);
                    return 1;
                }
                printf("closed: app 0x%llx\n",
                       (unsigned long long) cc->error_code);
                return 0;
            }
        }
        if (g_draining || done < repeat_count) {
            fprintf(stderr,
                    "quic-handshake-check: connection closed early after "
                    "%lu/%lu requests\n", done, repeat_count);
            return 1;
        }
        send_connection_close(fd, &path);
        printf("completed: %lu\n", done);
        printf("status: %s\n", g_response_status);
        return 0;
    }

    if (!g_response_done) {
        if (g_no_fin_body) {
            fprintf(stderr, "no-fin-body-sent: %zu\n", g_no_fin_body_sent);
        }
        fprintf(stderr, "quic-handshake-check: request to '%s' did not "
                        "complete within %d seconds\n", g_request_path,
               deadline_seconds);
        return 1;
    }

    if (recheck_path != NULL && recheck_path[0] != '\0') {
        /* Hold the already-established QUIC connection open while
         * signaling readiness on stdout, wait for a trigger on stdin
         * (keeping QUIC packets serviced in the meantime), then issue a
         * second request on the SAME connection -- used to test
         * persistent-connection behavior across SIGUSR1 drain. */
        bool triggered = false;
        ngtcp2_tstamp hold_deadline = now_ns() + (ngtcp2_tstamp) 15 * NGTCP2_SECONDS;
        printf("ready: %s\n", g_response_status);
        fflush(stdout);
        while (!triggered && now_ns() < hold_deadline) {
            struct pollfd pfds[2];
            int timeout_ms = 100;
            ngtcp2_tstamp expiry = ngtcp2_conn_get_expiry(g_conn);
            ngtcp2_tstamp ts = now_ns();
            if (expiry != UINT64_MAX && expiry <= ts) {
                if (ngtcp2_conn_handle_expiry(g_conn, ts) != 0) return 1;
                flush(fd);
                continue;
            }
            pfds[0].fd = fd;
            pfds[0].events = POLLIN;
            pfds[0].revents = 0;
            pfds[1].fd = STDIN_FILENO;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            if (poll(pfds, 2, timeout_ms) > 0) {
                if (pfds[0].revents & POLLIN) {
                    uint8_t buffer[65536];
                    ssize_t received = recv(fd, buffer, sizeof(buffer), 0);
                    if (received > 0) {
                        int rv = ngtcp2_conn_read_pkt(g_conn, &path, NULL,
                                                      buffer, (size_t) received,
                                                      now_ns());
                        if (rv != 0 && rv != NGTCP2_ERR_DRAINING) return 1;
                        flush(fd);
                    }
                }
                if (pfds[1].revents & (POLLIN | POLLHUP)) {
                    char sink[64];
                    ssize_t n = read(STDIN_FILENO, sink, sizeof(sink));
                    (void) n;
                    triggered = true;
                }
            }
        }
        g_request_path = recheck_path;
        g_response_done = false;
        g_response_body_len = 0;
        g_response_status[0] = '\0';
        g_response_content_encoding[0] = '\0';
        g_response_vary[0] = '\0';
        g_response_set_cookie[0] = '\0';
        g_response_x_cache[0] = '\0';
        if (submit_request() != 0) return 1;
        flush(fd);
        deadline = now_ns() + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
        if (run_event_loop(fd, &path, deadline, phase2_done) != 0) return 1;
        if (!g_response_done) {
            fprintf(stderr, "quic-handshake-check: recheck request to '%s' "
                            "did not complete within %d seconds\n",
                   g_request_path, deadline_seconds);
            return 1;
        }
    }

    if (g_migrate) {
        /* roadmap 4l: rebind to a fresh local UDP port -- the simplest,
         * most common real migration scenario (NAT rebinding). No
         * ngtcp2_conn_initiate_migration() call is needed on this side:
         * the SAME connection ID keeps being used, from a new source
         * port, and it is the SERVER's job to notice and validate the
         * new path (see src/magnus_quic.c's own
         * magnus_quic_path_validation() comment) -- which is exactly
         * the behavior this mode exists to prove actually happens, not
         * merely compiles. A second, independent HTTP/3 request is
         * then submitted on the same g_conn/g_httpconn and must
         * complete entirely over the new path for this to pass. */
        int new_fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (new_fd < 0) {
            perror("quic-handshake-check: migrate socket");
            return 1;
        }
        if (connect(new_fd, (struct sockaddr *) &address, sizeof(address))
            < 0) {
            perror("quic-handshake-check: migrate connect");
            return 1;
        }
        local_addrlen = sizeof(local_addr);
        if (getsockname(new_fd, (struct sockaddr *) &local_addr,
                        &local_addrlen) < 0) {
            perror("quic-handshake-check: migrate getsockname");
            return 1;
        }
        path.local.addrlen = local_addrlen; /* path.local.addr already
                                              * points at &local_addr,
                                              * just refreshed in place */
        close(fd);
        fd = new_fd;

        /* ngtcp2_conn_initiate_migration()'s own doc comment is explicit:
         * "Only client can initiate migration" -- simply reading packets
         * whose `path` differs from what this connection was created
         * with (as this file did before this fix) is not enough for a
         * CLIENT connection; unlike the SERVER side (which reacts to
         * whatever path a packet's own recvfrom() reports, no explicit
         * app call needed -- see this mode's own top comment and
         * src/magnus_quic.c's read-path fix), the client side is
         * required to register its own path change explicitly before
         * ngtcp2 will treat data arriving there as real (rather than
         * silently decoding-but-discarding it, which is exactly what
         * was observed before this call was added: read_pkt succeeded
         * with no error, yet recv_stream_data_cb never fired for the
         * new stream). This starts ngtcp2's own path validation on the
         * new path from the client's side too -- the client and server
         * each independently validate the SAME new path, meeting in the
         * middle via PATH_CHALLENGE/PATH_RESPONSE either one of them
         * could have initiated first. */
        if (ngtcp2_conn_initiate_migration(g_conn, &path, now_ns()) != 0) {
            fprintf(stderr,
                   "quic-handshake-check: initiate_migration failed\n");
            return 1;
        }

        g_response_done = false;
        g_response_body_len = 0;
        g_response_status[0] = '\0';
        g_response_content_encoding[0] = '\0';
        g_response_vary[0] = '\0';
        g_response_set_cookie[0] = '\0';
        g_response_x_cache[0] = '\0';

        if (submit_request() != 0) return 1;
        flush(fd);

        deadline = now_ns()
            + (ngtcp2_tstamp) QUIC_HANDSHAKE_CHECK_DEADLINE_SECONDS
            * NGTCP2_SECONDS;
        if (run_event_loop(fd, &path, deadline, phase2_done) != 0) return 1;

        if (!g_response_done) {
            fprintf(stderr, "quic-handshake-check: post-migration request "
                            "to '%s' did not complete within %d seconds\n",
                   g_request_path, QUIC_HANDSHAKE_CHECK_DEADLINE_SECONDS);
            return 1;
        }
    }

    {
        const char *after_path = getenv("QUIC_AFTER_GET_PATH");
        char after_status[8] = "";
        if (after_path != NULL && after_path[0] != '\0') {
            char first_status[8];
            size_t first_len = g_response_body_len;
            memcpy(first_status, g_response_status, sizeof(first_status));
            g_request_path = after_path;
            g_override_method = "GET";
            g_send_request_body = false;
            g_no_fin_body = false;
            g_request_content_length = NULL;
            g_response_done = false;
            g_response_body_len = 0;
            g_response_status[0] = '\0';
            if (submit_request() != 0) return 1;
            flush(fd);
            deadline = now_ns()
                + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
            if (run_event_loop(fd, &path, deadline, phase2_done) != 0)
                return 1;
            if (!g_response_done) {
                fprintf(stderr, "quic-handshake-check: follow-up GET to '%s' "
                                "did not complete within %d seconds\n",
                        after_path, deadline_seconds);
                return 1;
            }
            memcpy(after_status, g_response_status, sizeof(after_status));
            memcpy(g_response_status, first_status, sizeof(g_response_status));
            g_response_body_len = first_len;
        }

        send_connection_close(fd, &path);

        /* Cycle0431: how much un-FINed request DATA the server actually
         * accepted and flow-control-credited before answering -- stderr, so
         * no existing caller's stdout line counts change. */
        if (g_no_fin_body) {
            fprintf(stderr, "no-fin-body-sent: %zu\n", g_no_fin_body_sent);
        }
        printf("status: %s\n", g_response_status);
        printf("content-length: %zu\n", g_response_body_len);
        if (after_status[0] != '\0')
            printf("after-status: %s\n", after_status);
    }
    /* Printed only when actually present (roadmap 4e) -- every existing
     * caller's own `tail -n +3` (skip exactly status + content-length)
     * stays correct for a non-gzip response; magnus_quic.c only ever
     * sends these two together (never one without the other), so a
     * caller expecting a compressed response uses `tail -n +5` instead. */
    if (g_response_content_encoding[0] != '\0')
        printf("content-encoding: %s\n", g_response_content_encoding);
    if (g_response_vary[0] != '\0')
        printf("vary: %s\n", g_response_vary);
    /* roadmap 4h -- same "printed only when present" convention. */
    if (g_response_set_cookie[0] != '\0')
        printf("set-cookie: %s\n", g_response_set_cookie);
    /* roadmap 4i -- same convention again. */
    if (g_response_x_cache[0] != '\0')
        printf("x-cache: %s\n", g_response_x_cache);
    /* cycle1431: opt-in so existing callers' stdout line counts stay intact. */
    if (getenv("QUIC_PRINT_REQUEST_ID") != NULL
        && g_response_request_id[0] != '\0')
        printf("x-magnus-request-id: %s\n", g_response_request_id);
    fwrite(g_response_body, 1, g_response_body_len, stdout);
    /* Skipped for a compressed body (roadmap 4e): gzip's own trailing
     * bytes are effectively random, so this readability nicety would
     * silently corrupt the stream for a caller that pipes the body
     * straight into gunzip. */
    if (g_response_content_encoding[0] == '\0'
        && (g_response_body_len == 0
            || g_response_body[g_response_body_len - 1] != '\n'))
        printf("\n");
    return 0;
}
