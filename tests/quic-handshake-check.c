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
 * Server certificate verification is ON by default
 * (SSL_VERIFY_PEER + hostname verification against "localhost"):
 * QUIC_CA_FILE=<pem> trusts a fixture CA/self-signed certificate,
 * and only the explicit QUIC_INSECURE=1 opt-out skips verification
 * (for fixtures whose certificate cannot be named as a CA file).
 * Callers driving a self-signed fixture must set one of the two. */

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <nghttp3/nghttp3.h>

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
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
 * tool can exercise any of the three negotiated encodings. Since
 * cycle1231 RT-139 it may also be a whole field value with parameters
 * ("gzip;q=0", "*;q=0, gzip"), supplied through QUIC_ACCEPT_ENCODING
 * rather than argv[4] -- see main()'s own argument handling. */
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
static int64_t g_sibling_stream_id = -1;
static char g_sibling_status[8];
static bool g_sibling_done;
static bool g_expect_stream_reset;
static bool g_primary_reset_received;
static uint64_t g_primary_reset_code;
static bool g_split_body_hold;
static unsigned long g_split_body_ms;
static bool g_split_sibling_fatal;
static char g_response_status[8];
static char g_response_content_encoding[32]; /* roadmap 4e */
static char g_response_vary[32]; /* roadmap 4e */
static char g_response_set_cookie[128]; /* roadmap 4h */
static char g_response_x_cache[32]; /* roadmap 4i */
static char g_retry_after[11];
static char g_response_request_id[64]; /* cycle1431 */
/* cycle2031 RT-129: the three response headers a byte-range answer is
 * made of, so the HTTP/3 half of that case can be measured the same way
 * `curl -D-` measures the HTTP/1.1 and HTTP/2 halves. Printed only
 * under QUIC_PRINT_RANGE_HEADERS, like every other opt-in field here,
 * so no existing caller's stdout line count moves. */
static char g_response_content_type[96];
static char g_response_content_range[64];
static char g_response_accept_ranges[32];
static uint8_t *g_response_body;
static size_t g_response_body_len;
/* cycle0031 RT-147: the body-byte legs need two things g_response_body_len
 * cannot give them -- it saturates at QUIC_HANDSHAKE_CHECK_MAX_BODY, so it
 * stops counting at 16 MiB, and it is reset between requests.
 *
 *   QUIC_BODY_BYTES=1        print `body-bytes: <n>` (the real total
 *                            received, unsaturated) before exiting.
 *   QUIC_RESET_AFTER_BODY=<n>  once <n> body bytes have arrived on the
 *                            primary stream, cancel it the way a real
 *                            client cancels a download it no longer wants:
 *                            ngtcp2_conn_shutdown_stream() -> RESET_STREAM
 *                            + STOP_SENDING, H3_REQUEST_CANCELLED. The
 *                            response is then deliberately never completed;
 *                            `reset-after-body: <n>` is printed instead of
 *                            a status.
 *   QUIC_RESET_FOLLOWUP=<path>  after that cancellation, issue one more
 *                            request on the SAME connection and require it
 *                            to complete -- the half that proves the server
 *                            released the cancelled stream's upstream
 *                            socket and kept serving. */
static unsigned long long g_body_bytes_total;
static unsigned long long g_reset_after_body;
static const char *g_reset_followup_path;
static bool g_reset_pending;
static bool g_reset_issued;
static bool g_response_done;

static int
report_reset(ngtcp2_conn *conn, int64_t id, uint64_t size, uint64_t code,
             void *user, void *stream)
{
    (void) conn;
    (void) size;
    (void) user;
    (void) stream;
    if (id == g_primary_stream_id) {
        if (printf("reset-code: %llu\n", (unsigned long long) code) < 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        g_response_done = true;
    }
    return 0;
}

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
    /* Kernel CSPRNG, fail closed: predictable bytes are never a
     * fallback for connection-ID randomization. */
    while (destlen > 0) {
        ssize_t got = getrandom(dest, destlen, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) abort();
        dest += (size_t) got;
        destlen -= (size_t) got;
    }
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
            if (fprintf(stderr, "quic-handshake-check: nghttp3_conn_read_stream: %s\n",
                   nghttp3_strerror((int) consumed)) < 0) abort();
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
ngtcp2_stream_reset_cb(ngtcp2_conn *conn, int64_t stream_id,
                       uint64_t final_size, uint64_t app_error_code,
                       void *user_data, void *stream_user_data)
{
    (void) conn;
    (void) final_size;
    (void) user_data;
    (void) stream_user_data;
    if (stream_id == g_primary_stream_id && !g_primary_reset_received) {
        g_primary_reset_received = true;
        g_primary_reset_code = app_error_code;
    }
    if (g_httpconn) {
        int rv = nghttp3_conn_shutdown_stream_read(g_httpconn, stream_id);
        if (rv != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
    }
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
    if (stream_id == g_primary_stream_id
        && (flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) != 0
        && !g_primary_reset_received) {
        g_primary_reset_received = true;
        g_primary_reset_code = app_error_code;
    }
    if (g_httpconn) {
        if ((flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) == 0)
            app_error_code = NGHTTP3_H3_NO_ERROR;
        int rv = nghttp3_conn_close_stream(g_httpconn, stream_id, app_error_code);
        if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND)
            return NGTCP2_ERR_CALLBACK_FAILURE;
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
        if (g_response_body_len == 0 && secure_getenv("QUIC_REPORT_FIRST_DATA")) {
            if (puts("first-data") < 0) abort();
            if (fflush(stdout) < 0) abort();
        }
        memcpy(g_response_body + g_response_body_len, data, copy_len);
        g_response_body_len += copy_len;
    }
    ngtcp2_conn_extend_max_stream_offset(g_conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(g_conn, datalen);
    g_body_bytes_total += datalen;
    /* cycle0031 RT-147: arm the mid-body cancellation, exactly once. Only
     * ARMED here: this runs inside ngtcp2_conn_read_pkt(), and calling a
     * state-changing ngtcp2_conn_* entry point from inside an ngtcp2
     * callback leaves the connection in a state its own expiry handling
     * then rejects (measured: the next ngtcp2_conn_handle_expiry() fails).
     * run_event_loop() performs the shutdown right after read_pkt()
     * returns instead -- see its own RT-147 block. */
    if (g_reset_after_body > 0 && !g_reset_issued && !g_reset_pending
        && g_body_bytes_total >= g_reset_after_body) {
        g_reset_pending = true;
    }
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

/* RT-131: inspect trailers independently of the initial header block. */
static int
http_recv_trailer_cb(nghttp3_conn *conn, int64_t stream_id, int32_t token,
                     nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags,
                     void *conn_user_data, void *stream_user_data)
{
    (void) conn;
    (void) stream_id;
    (void) token;
    (void) flags;
    (void) conn_user_data;
    (void) stream_user_data;
    nghttp3_vec n = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
    if (fprintf(stderr, "trailer: %.*s: %.*s\n", (int) n.len, (char *) n.base,
            (int) v.len, (char *) v.base) < 0) abort();
    return 0;
}

static int
http_recv_header_cb(nghttp3_conn *conn, int64_t stream_id, int32_t token,
                    nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags,
                    void *conn_user_data, void *stream_user_data)
{
    (void) conn;
    (void) flags;
    (void) conn_user_data;
    (void) stream_user_data;
    if (g_expect_stream_reset && g_sibling_stream_id >= 0
        && stream_id == g_sibling_stream_id) {
        if (token == NGHTTP3_QPACK_TOKEN__STATUS) {
            nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
            size_t length = v.len < sizeof(g_sibling_status) - 1
                ? v.len : sizeof(g_sibling_status) - 1;
            memcpy(g_sibling_status, v.base, length);
            g_sibling_status[length] = '\0';
        }
        return 0;
    }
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
    } else if (token == NGHTTP3_QPACK_TOKEN_CONTENT_TYPE) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        size_t length = v.len < sizeof(g_response_content_type) - 1
            ? v.len : sizeof(g_response_content_type) - 1;
        memcpy(g_response_content_type, v.base, length);
        g_response_content_type[length] = '\0';
    } else if (token == NGHTTP3_QPACK_TOKEN_ACCEPT_RANGES) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        size_t length = v.len < sizeof(g_response_accept_ranges) - 1
            ? v.len : sizeof(g_response_accept_ranges) - 1;
        memcpy(g_response_accept_ranges, v.base, length);
        g_response_accept_ranges[length] = '\0';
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
        } else if (n.len == 13
                   && strncasecmp((const char *) n.base, "content-range", 13)
                      == 0) {
            /* cycle2031 RT-129: no QPACK static-table token for
             * `content-range`, so -- like `x-cache` above -- it is
             * matched by name rather than by token. */
            nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
            size_t length = v.len < sizeof(g_response_content_range) - 1
                ? v.len : sizeof(g_response_content_range) - 1;
            memcpy(g_response_content_range, v.base, length);
            g_response_content_range[length] = '\0';
        } else if (n.len == 11 && n.base != NULL
                   && memcmp(n.base, "retry-after", 11) == 0
                   && secure_getenv("QUIC_PRINT_RETRY_AFTER") != NULL) {
            nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
            if (v.base == NULL || v.len == 0 || v.len >= sizeof(g_retry_after)
                || g_retry_after[0] != '\0') return NGHTTP3_ERR_CALLBACK_FAILURE;
            memcpy(g_retry_after, v.base, v.len);
            g_retry_after[v.len] = '\0';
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
    (void) conn_user_data;
    (void) stream_user_data;
    if (g_expect_stream_reset && g_sibling_stream_id >= 0
        && stream_id == g_sibling_stream_id) {
        g_sibling_done = true;
        return 0;
    }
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
        if (secure_getenv("QUIC_TRAILERS") != NULL && g_override_method == NULL) {
            static const nghttp3_nv tr[1] = {{
                .name = (const uint8_t *) "x-trailer",
                .value = (const uint8_t *) "1",
                .namelen = 9, .valuelen = 1
            }};
            vec[0].base = (uint8_t *) g_request_body;
            vec[0].len = g_request_body_len;
            *pflags |= NGHTTP3_DATA_FLAG_EOF | NGHTTP3_DATA_FLAG_NO_END_STREAM;
            if (nghttp3_conn_submit_trailers(conn, stream_id, tr, 1) != 0)
                return NGHTTP3_ERR_CALLBACK_FAILURE;
            return 1;
        }
        vec[0].base = (uint8_t *) g_request_body;
        vec[0].len = g_request_body_len;
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
        return 1;
    }
    if (secure_getenv("QUIC_TRAILERS") != NULL && g_override_method == NULL) {
        /* cycle1831: QUIC_TRAILER_FORWARDED replaces the default marker
         * trailer with a `forwarded` one -- valid or deliberately
         * RFC-invalid -- so a test can pin that the request field
         * section is the ONLY thing HTTP/3 Real-IP resolution reads,
         * matching HTTP/2's NGHTTP2_HCAT_REQUEST-only handling. */
        const char *trailer_forwarded = secure_getenv("QUIC_TRAILER_FORWARDED");
        static char trailer_value[64];
        nghttp3_nv tr[1] = {{
            .name = (const uint8_t *) "x-trailer",
            .value = (const uint8_t *) "1",
            .namelen = 9, .valuelen = 1
        }};
        if (trailer_forwarded != NULL) {
            size_t n = 0;
            while (n + 1 < sizeof(trailer_value) && trailer_forwarded[n] != 0) {
                trailer_value[n] = trailer_forwarded[n];
                n++;
            }
            tr[0].name = (const uint8_t *) "forwarded";
            tr[0].namelen = 9;
            tr[0].value = (const uint8_t *) trailer_value;
            tr[0].valuelen = n;
        }
        *pflags |= NGHTTP3_DATA_FLAG_EOF | NGHTTP3_DATA_FLAG_NO_END_STREAM;
        if (nghttp3_conn_submit_trailers(conn, stream_id, tr, 1) != 0)
            return NGHTTP3_ERR_CALLBACK_FAILURE;
        return 0;
    }
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 0;
}

/* --- cycle1831: Shadow QPACK test shapes ----------------------------
 *
 * The HTTP/2 half of the invalid-header contract (RT-72/RT-76) sends
 * `forwarded` / `x-forwarded-for` values carrying NUL, CR, LF and other
 * forbidden CTLs. None of those bytes survives an environment variable,
 * and split `x-forwarded-for` chains need more than the single argv
 * slot, so the HTTP/3 client grows:
 *
 *   QUIC_HDR_ESCAPES=1   interpret \xNN, \t, \r, \n, \0 and \\ in the
 *                        header values listed below. Opt-in, because an
 *                        existing caller's literal value may legitimately
 *                        contain a backslash (a `Forwarded` quoted-string
 *                        escape, for one) and must keep being sent byte
 *                        for byte.
 *   QUIC_XFF_2/QUIC_XFF_3  further `x-forwarded-for` fields after argv[7]'s,
 *                        in that order, for split-chain wire-order tests.
 *   QUIC_TRAILER_FORWARDED  send `forwarded: <value>` in the TRAILER field
 *                        section instead of the default `x-trailer: 1`,
 *                        to pin that trailers never feed request Real-IP.
 *   QUIC_ENCODER_DTABLE=<bytes>  let this client's own QPACK encoder use a
 *                        dynamic table of that capacity (nghttp3's default
 *                        is 0, i.e. literal/static only), so the server's
 *                        Shadow QPACK decoder is exercised on
 *                        encoder-stream insertions and dynamic references.
 *
 * cycle0031 RT-93 adds four hand-encoded Shadow QPACK sibling probes
 * (QUIC_RAW_H3_PROBE=shadow_dyn_ref / shadow_frame_boundary /
 * shadow_two_streams / shadow_uni_slots), driven by:
 *
 *   QUIC_SHADOW_UNI_WIDTH=1|2|4|8  byte width of the peer QPACK encoder
 *                        stream's own stream-type varint (a width wider
 *                        than 0x02 needs is a legal RFC 9000 16
 *                        non-minimal encoding).
 *   QUIC_SHADOW_LEN_WIDTH=1|2|4|8  same, for the HEADERS frame's length
 *                        varint.
 *   QUIC_SHADOW_PAD=<n>  bytes of `x-pad` filler ahead of `forwarded` in
 *                        the field section, to push the HEADERS payload
 *                        past the 16384-byte 4-byte-varint boundary and
 *                        across many QUIC packets.
 *   QUIC_SHADOW_GREASE=1 prepend a GREASE frame (type 0x21) whose type and
 *                        length varints are both 8 bytes wide.
 *   QUIC_SHADOW_DRIP     deliver the first n bytes one per QUIC STREAM
 *                        frame (a bare value means "all of them" for
 *                        shadow_dyn_ref's encoder stream).
 *   QUIC_SHADOW_PATH2    second request stream's target for
 *                        shadow_two_streams; its forged X-Forwarded-For
 *                        comes from QUIC_XFF_2.
 *   QUIC_SHADOW_ORDER=reverse  send that second stream's bytes first.
 *   QUIC_SHADOW_UNI_STREAMS=<n>  open n client uni streams that each stop
 *                        one byte into an 8-byte stream-type varint,
 *                        pinning n entries of the server's 4-slot
 *                        shadow_uni_pending[] table.
 *
 * Values are carried as (pointer, length) pairs rather than NUL-terminated
 * strings from here on: a field value containing NUL is one of the cases
 * under test.
 */
#define QUIC_HDR_VALUE_MAX 2048

static size_t
decode_header_value(const char *in, char *out, size_t capacity)
{
    size_t length = 0;
    bool escapes = secure_getenv("QUIC_HDR_ESCAPES") != NULL;
    for (const char *p = in; *p != '\0' && length + 1 < capacity; p++) {
        if (!escapes || *p != '\\') {
            out[length++] = *p;
            continue;
        }
        p++;
        switch (*p) {
        case '\0': out[length++] = '\\'; return length;
        case 't': out[length++] = '\t'; break;
        case 'r': out[length++] = '\r'; break;
        case 'n': out[length++] = '\n'; break;
        case '0': out[length++] = '\0'; break;
        case '\\': out[length++] = '\\'; break;
        case 'x': {
            unsigned value = 0;
            int digits = 0;
            while (digits < 2 && isxdigit((unsigned char) p[1])) {
                char c = *++p;
                value = (value << 4)
                    | (unsigned) (c <= '9' ? c - '0'
                                           : (c | 0x20) - 'a' + 10);
                digits++;
            }
            if (digits == 0) { out[length++] = 'x'; break; }
            out[length++] = (char) value;
            break;
        }
        default: out[length++] = *p; break;
        }
    }
    return length;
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
        if (fprintf(stderr, "quic-handshake-check: open_bidi_stream failed\n") < 0) abort();
        return -1;
    }
    g_primary_stream_id = request_stream_id;
    const char *method = g_override_method != NULL
        ? g_override_method : secure_getenv("QUIC_METHOD");
    const char *authority = secure_getenv("QUIC_AUTHORITY");
    const char *omit_authority = secure_getenv("QUIC_OMIT_AUTHORITY");
    const char *host_header = secure_getenv("QUIC_HOST");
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
    /* cycle1831: argv[7]'s X-Forwarded-For, plus QUIC_XFF_2/QUIC_XFF_3,
     * all three escape-decoded, so a split chain can be sent in wire
     * order with an RFC-invalid occurrence anywhere in it. */
    {
        static char xff_values[3][QUIC_HDR_VALUE_MAX];
        const char *xff_sources[3];
        xff_sources[0] = g_request_xff;
        xff_sources[1] = secure_getenv("QUIC_XFF_2");
        xff_sources[2] = secure_getenv("QUIC_XFF_3");
        for (size_t i = 0; i < 3; i++) {
            if (xff_sources[i] == NULL) continue;
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) "x-forwarded-for",
                .value = (const uint8_t *) xff_values[i], .namelen = 15,
                .valuelen = decode_header_value(xff_sources[i], xff_values[i],
                                                sizeof(xff_values[i])) };
            header_count++;
        }
    }
    /* RFC 7239 `Forwarded`, alongside (not instead of) the
     * x-forwarded-for argv slot above, so the HTTP/3 side of the
     * Forwarded-suppresses-XFF contract (cycle0231,
     * magnus_realip_resolve_headers()) can be probed with both fields on
     * one request the way H1/H2 already can. */
    {
        const char *forwarded = secure_getenv("QUIC_FORWARDED");
        const char *forwarded2 = secure_getenv("QUIC_FORWARDED_2");
        const char *extra_name = secure_getenv("QUIC_EXTRA_HEADER_NAME");
        const char *extra_val = secure_getenv("QUIC_EXTRA_HEADER_VALUE");
        /* cycle1831 RT-143: a SECOND arbitrary request field, because a
         * conditional range request is two fields at once (`Range` plus
         * `If-Range`) and one slot cannot express it. Same shape and
         * same escape decoding as the first; absent unless both halves
         * are set, so no existing caller's request block moves. */
        const char *extra_name2 = secure_getenv("QUIC_EXTRA_HEADER_NAME_2");
        const char *extra_val2 = secure_getenv("QUIC_EXTRA_HEADER_VALUE_2");
        /* cycle1831: escape-decoded too -- `forwarded: "\x00"` and
         * friends are exactly the shapes libnghttp3 1.9.0 drops. */
        static char forwarded_values[2][QUIC_HDR_VALUE_MAX];
        static char extra_value[QUIC_HDR_VALUE_MAX];
        static char extra_value2[QUIC_HDR_VALUE_MAX];
        if (forwarded != NULL) {
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) "forwarded",
                .value = (const uint8_t *) forwarded_values[0], .namelen = 9,
                .valuelen = decode_header_value(forwarded, forwarded_values[0],
                                                sizeof(forwarded_values[0])) };
            header_count++;
        }
        if (forwarded2 != NULL) {
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) "forwarded",
                .value = (const uint8_t *) forwarded_values[1], .namelen = 9,
                .valuelen = decode_header_value(forwarded2, forwarded_values[1],
                                                sizeof(forwarded_values[1])) };
            header_count++;
        }
        if (extra_name != NULL && extra_val != NULL) {
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) extra_name,
                .value = (const uint8_t *) extra_value,
                .namelen = strlen(extra_name),
                .valuelen = decode_header_value(extra_val, extra_value,
                                                sizeof(extra_value)) };
            header_count++;
        }
        if (extra_name2 != NULL && extra_val2 != NULL) {
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) extra_name2,
                .value = (const uint8_t *) extra_value2,
                .namelen = strlen(extra_name2),
                .valuelen = decode_header_value(extra_val2, extra_value2,
                                                sizeof(extra_value2)) };
            header_count++;
        }
    }
    if (secure_getenv("QUIC_DUP_CT_BEFORE_AUTH") != NULL) {
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) "content-type",
            .value = (const uint8_t *) "text/plain", .namelen = 12,
            .valuelen = 10 };
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) "content-type",
            .value = (const uint8_t *) "text/html", .namelen = 12,
            .valuelen = 9 };
    }
    if (secure_getenv("QUIC_PROXY_AUTH") != NULL) {
        /* Per-run credential value, never a source literal: the test
         * only needs a well-formed Proxy-Authorization field. */
        static char proxy_auth_value[32];
        unsigned char raw_credential[8] = {0};
        if (RAND_bytes(raw_credential, (int) sizeof(raw_credential)) != 1)
            abort();
        if (snprintf(proxy_auth_value, sizeof(proxy_auth_value),
                     "Basic %02x%02x%02x%02x%02x%02x%02x%02x",
                     raw_credential[0], raw_credential[1], raw_credential[2],
                     raw_credential[3], raw_credential[4], raw_credential[5],
                     raw_credential[6], raw_credential[7]) < 0)
            abort();
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) "proxy-authorization",
            .value = (const uint8_t *) proxy_auth_value, .namelen = 19,
            .valuelen = strlen(proxy_auth_value) };
    }
    if (secure_getenv("QUIC_EMPTY_AUTH") != NULL) {
        headers[header_count++] = (nghttp3_nv) {
            .name = (const uint8_t *) "authorization",
            .value = (const uint8_t *) "", .namelen = 13,
            .valuelen = 0 };
    }
    if (secure_getenv("QUIC_OWS_AUTH") != NULL) {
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
        if (secure_getenv("QUIC_DUP_AUTH") != NULL) {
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
        const char *cl2 = secure_getenv("QUIC_CONTENT_LENGTH_2");
        if (cl2 != NULL) {
            headers[header_count] = (nghttp3_nv) {
                .name = (const uint8_t *) "content-length",
                .value = (const uint8_t *) cl2,
                .namelen = 14, .valuelen = strlen(cl2) };
            header_count++;
        }
    }
    if (secure_getenv("QUIC_DUP_CONTENT_TYPE") != NULL) {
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
        const char *fill = secure_getenv("QUIC_FILL_HEADERS");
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
            if (fprintf(stderr, "quic-handshake-check: nghttp3_conn_submit_request "
                            "failed\n") < 0) abort();
            return -1;
        }
    }
    g_request_submitted = true;
    return 0;
}

static int submit_request_get_sid(int64_t *out_sid);

static int
http_shutdown_cb(nghttp3_conn *conn, int64_t id, void *user_data)
{
    if (conn == NULL || user_data != NULL || id < 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    if (fprintf(stderr, "HTTP/3 GOAWAY %lld\n", (long long) id) < 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    return 0;
}

static int
setup_httpconn(void)
{
    nghttp3_callbacks callbacks;
    nghttp3_settings settings;
    int64_t control_stream_id, qpack_encoder_stream_id, qpack_decoder_stream_id;

    if (g_httpconn || !g_request_path || g_raw_h3_probe != NULL) return 0;

    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.shutdown = http_shutdown_cb;
    callbacks.recv_data = http_recv_data_cb;
    callbacks.deferred_consume = http_deferred_consume_cb;
    callbacks.begin_headers = http_begin_headers_cb;
    callbacks.recv_header = http_recv_header_cb;
    callbacks.recv_trailer = http_recv_trailer_cb;
    callbacks.end_headers = http_end_headers_cb;
    callbacks.end_stream = http_end_stream_cb;
    callbacks.acked_stream_data = http_acked_stream_data_cb;
    /* No .rand: see src/magnus_quic.c's own comment (its
     * magnus_quic_setup_http3()) on why -- not present in every
     * nghttp3_callbacks version this project builds against, and
     * "optional due to backward compatibility" per nghttp3's own docs. */

    nghttp3_settings_default(&settings);
    /* cycle1831: nghttp3's encoder leaves the QPACK dynamic table unused
     * unless this is non-zero, so without it no test could ever reach
     * the server's encoder-stream mirroring or a dynamic field-line
     * reference at all. */
    {
        const char *dtable = secure_getenv("QUIC_ENCODER_DTABLE");
        if (dtable != NULL && dtable[0] != '\0')
            settings.qpack_encoder_max_dtable_capacity
                = (size_t) strtoul(dtable, NULL, 10);
    }

    if (nghttp3_conn_client_new(&g_httpconn, &callbacks, &settings, NULL,
                                NULL) != 0) {
        if (fprintf(stderr, "quic-handshake-check: nghttp3_conn_client_new failed\n") < 0) abort();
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
        if (fprintf(stderr, "quic-handshake-check: http3 control/qpack setup "
                        "failed\n") < 0) abort();
        return -1;
    }

    if (g_skip_initial_request) return 0;
    {
        const char *sib_env = secure_getenv("QUIC_SAME_PKT_SIBLING");
        if (sib_env != NULL && strcmp(sib_env, "after") == 0) {
            int64_t sibling_sid = -1;
            if (submit_request() != 0) return -1;
            if (submit_request_get_sid(&sibling_sid) != 0) return -1;
            g_sibling_stream_id = sibling_sid;
            return 0;
        }
        if (sib_env != NULL) {
            int64_t sibling_sid = -1;
            if (submit_request_get_sid(&sibling_sid) != 0) return -1;
            g_sibling_stream_id = sibling_sid;
        }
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
            size_t max_vecs = secure_getenv("QUIC_VEC4") != NULL ? 4 : 1;
            veccnt = nghttp3_conn_writev_stream(g_httpconn, &stream_id, &fin,
                vec, max_vecs);
            if (veccnt < 0) {
                if (fprintf(stderr, "quic-handshake-check: "
                                "nghttp3_conn_writev_stream: %s\n",
                       nghttp3_strerror((int) veccnt)) < 0) abort();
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
                nghttp3_conn_block_stream(g_httpconn, stream_id);
                continue;
            }
            if (rv == NGTCP2_ERR_STREAM_SHUT_WR) {
                nghttp3_conn_shutdown_stream_write(g_httpconn,
                                                          stream_id);
                continue;
            }
            if (rv == NGTCP2_ERR_WRITE_MORE) {
                if (ndatalen < 0 || g_httpconn == NULL
                    || nghttp3_conn_add_write_offset(g_httpconn, stream_id,
                                                      (size_t) ndatalen) != 0)
                    abort();
                continue;
            }
            if (fprintf(stderr, "quic-handshake-check: writev_stream: %s\n",
                   ngtcp2_strerror(rv)) < 0) abort();
            return;
        }
        if (ndatalen >= 0 && g_httpconn
            && nghttp3_conn_add_write_offset(g_httpconn, stream_id,
                                             (size_t) ndatalen) != 0) abort();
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
    if (g_expect_stream_reset) {
        return g_handshake_confirmed && g_primary_reset_received
            && (g_sibling_stream_id < 0 || g_sibling_done);
    }
    return g_handshake_confirmed
        && (!g_request_path || g_skip_initial_request || g_response_done
            /* cycle0031 RT-147: the initial request is driven by THIS
             * predicate, so a mid-body cancellation lands here, not in
             * phase2_done() -- without it the loop would sit out the full
             * idle timeout waiting for a response the client itself just
             * cancelled. */
            || g_reset_issued);
}

static bool
phase2_done(void)
{
    /* cycle0031 RT-147: a stream this client cancelled itself will never
     * complete -- that is the point of the leg -- so the cancellation ends
     * the wait just like a finished response does. */
    return g_draining || g_response_done || g_reset_issued;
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

/* cycle0031 RT-93: same as send_raw_stream_frame() below, but reports how
 * many payload bytes actually made it out. ngtcp2's initial congestion
 * window is ~14 KiB, so a field section larger than that stops producing
 * packets part-way through and the caller has to pump ACKs back in and
 * resume -- silently sending less than asked is exactly how a >16 KiB
 * HEADERS frame would have looked like a server bug instead of a client
 * one. */
static int
send_raw_stream_frame_n(int fd, int64_t sid, const uint8_t *data, size_t len,
                        bool fin, size_t *out_sent)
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
    if (out_sent != NULL) *out_sent = sent;
    return 0;
}

static int
send_raw_stream_frame(int fd, int64_t sid, const uint8_t *data, size_t len,
                      bool fin)
{
    return send_raw_stream_frame_n(fd, sid, data, len, fin, NULL);
}

/* ---- cycle0031 RT-93: Shadow QPACK sibling-probe encoders -------------
 *
 * The 2.50.0 server grew a second, "shadow" QPACK decoder for HTTP/3
 * (magnus_quic_shadow_observe() in src/magnus_quic.c) because libnghttp3
 * 1.9.0 has no invalid-header callback. QPACK decoding itself is done by
 * the same library on both sides, so the only places the two decoders can
 * diverge are the server's OWN additions around it:
 *
 *   1. its RFC 9114 7.1 frame scanner (QUIC varint widths, payload_left
 *      tracking across STREAM-frame boundaries, GREASE skipping),
 *   2. its mirroring of the peer's QPACK ENCODER stream (the stream-type
 *      varint, and the dynamic-table insertions behind it), and
 *   3. its per-stream bookkeeping (one verdict per request stream).
 *
 * These three encoders exist to drive exactly those, which is why they
 * hand-build QPACK rather than going through client-side nghttp3:
 * nghttp3's encoder emits only minimal varints, never references the
 * dynamic table before the server has acknowledged the insert, and never
 * splits a stream-type varint. */

/* RFC 9204 4.1.1 prefix integer. `pattern` carries the instruction bits
 * above the `prefix_bits`-wide field. */
static size_t
qpack_put_int(uint8_t *out, uint8_t pattern, unsigned prefix_bits,
              uint64_t value)
{
    uint64_t limit = ((uint64_t) 1u << prefix_bits) - 1;
    size_t n = 0;
    if (value < limit) {
        out[n++] = (uint8_t) (pattern | value);
        return n;
    }
    out[n++] = (uint8_t) (pattern | limit);
    value -= limit;
    while (value >= 128) {
        out[n++] = (uint8_t) ((value & 0x7f) | 0x80);
        value >>= 7;
    }
    out[n++] = (uint8_t) value;
    return n;
}

/* RFC 9000 16 QUIC varint written in exactly `width` bytes (1/2/4/8). A
 * width wider than the value needs is a legal NON-MINIMAL encoding, used
 * on purpose below: the server's frame scanner derives its read length
 * from the same two prefix bits libnghttp3 does, so the two must agree on
 * all four widths or the shadow silently desynchronises. */
static size_t
quic_put_varint(uint8_t *out, uint64_t value, size_t width)
{
    static const uint8_t prefix[9] = {
        0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0xc0
    };
    for (size_t i = 0; i < width; i++)
        out[i] = (uint8_t) (value >> (8 * (width - 1 - i)));
    out[0] = (uint8_t) (out[0] | prefix[width]);
    return width;
}

/* One hand-encoded HTTP/3 request field section. Every field uses a
 * static name reference (so no field NAME ever appears on the wire as
 * text -- the reason a raw byte scan could not stand in for QPACK
 * decoding) except the `x-pad` filler, which needs none.
 *
 * With `dyn_forwarded`, `forwarded` is an INDEXED DYNAMIC field line
 * instead: Required Insert Count 1 (encoded (1 mod 2*MaxEntries) + 1 = 2
 * for MaxEntries = 4096/32 = 128), Delta Base 0, relative index 0 -- i.e.
 * the single entry shadow_build_encoder_stream() inserted. It decodes
 * only if the server mirrored the peer's encoder stream into its shadow
 * decoder, which is the whole point.
 *
 * Returns the section length, or 0 if `cap` is too small. */
static size_t
shadow_build_section(uint8_t *out, size_t cap, const char *path,
                     bool dyn_forwarded, const char *forwarded,
                     size_t forwarded_len, const char *xff, size_t pad_len)
{
    size_t n = 0;
    size_t path_len = strlen(path);
    size_t xff_len = xff != NULL ? strlen(xff) : 0;

    if (cap < 64 + path_len + forwarded_len + xff_len + pad_len) return 0;
    out[n++] = dyn_forwarded ? 0x02 : 0x00; /* Required Insert Count */
    out[n++] = 0x00;                        /* Delta Base (sign 0) */
    n += qpack_put_int(out + n, 0xc0, 6, 17); /* indexed static: GET */
    n += qpack_put_int(out + n, 0xc0, 6, 23); /* indexed static: https */
    n += qpack_put_int(out + n, 0x50, 4, 0);  /* literal name 0: :authority */
    n += qpack_put_int(out + n, 0x00, 7, 9);
    memcpy(out + n, "localhost", 9);
    n += 9;
    n += qpack_put_int(out + n, 0x50, 4, 1);  /* literal name 1: :path */
    n += qpack_put_int(out + n, 0x00, 7, path_len);
    memcpy(out + n, path, path_len);
    n += path_len;
    if (pad_len > 0) {
        /* RFC 9204 4.5.6 literal field line with a LITERAL name: 001NH +
         * 3-bit name length. Placed BEFORE `forwarded` on purpose, so the
         * scanner has to carry payload_left across many STREAM frames
         * before the field that actually matters shows up. */
        n += qpack_put_int(out + n, 0x20, 3, 5);
        memcpy(out + n, "x-pad", 5);
        n += 5;
        n += qpack_put_int(out + n, 0x00, 7, pad_len);
        memset(out + n, 'a', pad_len);
        n += pad_len;
    }
    if (dyn_forwarded) {
        n += qpack_put_int(out + n, 0x80, 6, 0); /* indexed dynamic, rel 0 */
    } else if (forwarded != NULL) {
        n += qpack_put_int(out + n, 0x50, 4, 88); /* literal name 88 */
        n += qpack_put_int(out + n, 0x00, 7, forwarded_len);
        memcpy(out + n, forwarded, forwarded_len);
        n += forwarded_len;
    }
    if (xff != NULL) {
        n += qpack_put_int(out + n, 0x50, 4, 96); /* literal name 96 */
        n += qpack_put_int(out + n, 0x00, 7, xff_len);
        memcpy(out + n, xff, xff_len);
        n += xff_len;
    }
    return n;
}

/* Wraps `section` in an RFC 9114 7.2.2 HEADERS frame whose type and
 * length varints are written in the requested widths. */
static size_t
shadow_wrap_headers(uint8_t *out, const uint8_t *section, size_t section_len,
                    size_t type_width, size_t len_width)
{
    size_t n = 0;
    n += quic_put_varint(out + n, 0x01, type_width);
    n += quic_put_varint(out + n, section_len, len_width);
    memcpy(out + n, section, section_len);
    return n + section_len;
}

/* The peer's QPACK encoder stream (RFC 9204 4.3): the stream-type varint
 * (width chosen by the caller), "Set Dynamic Table Capacity" to the 4096
 * the server's SETTINGS advertises, then one "Insert With Name Reference"
 * against static index 88 (`forwarded`) carrying `value`. */
static size_t
shadow_build_encoder_stream(uint8_t *out, size_t type_width,
                            const char *value, size_t value_len)
{
    size_t n = 0;
    n += quic_put_varint(out + n, 0x02, type_width);
    n += qpack_put_int(out + n, 0x20, 5, 4096); /* Set Capacity 4096 */
    n += qpack_put_int(out + n, 0xc0, 6, 88);   /* Insert, static name 88 */
    n += qpack_put_int(out + n, 0x00, 7, value_len);
    memcpy(out + n, value, value_len);
    return n + value_len;
}

/* Sends `len` bytes of `data` on `sid`, one byte per QUIC STREAM frame
 * for the first `drip` of them and in bulk for the rest -- a whole 17 KiB
 * field section one byte at a time is minutes of handshake-free packet
 * churn, while the first few dozen bytes are where every frame-header
 * varint boundary actually lives. */
static int
shadow_send_dripped(int fd, int64_t sid, const uint8_t *data, size_t len,
                    size_t drip, bool fin)
{
    size_t i;
    if (drip > len) drip = len;
    for (i = 0; i < drip; i++) {
        bool last = (i + 1 == len);
        if (send_raw_stream_frame(fd, sid, data + i, 1, fin && last) != 0)
            return -1;
    }
    if (i < len)
        return send_raw_stream_frame(fd, sid, data + i, len - i, fin);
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
    g_retry_after[0] = '\0';
    g_response_request_id[0] = '\0';
    g_response_content_type[0] = '\0';
    g_response_content_range[0] = '\0';
    g_response_accept_ranges[0] = '\0';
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
    if (nghttp3_conn_submit_trailers(conn, stream_id, tr, 1) != 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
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
            int expiry_rv = ngtcp2_conn_handle_expiry(g_conn, ts);
            if (expiry_rv != 0) {
                /* cycle0031 RT-147: name the ngtcp2 error. "handle_expiry
                 * failed" alone cannot tell an idle-timeout expiry (the
                 * ordinary end of a connection this client deliberately
                 * stopped reading) from a real protocol fault. */
                if (fprintf(stderr, "quic-handshake-check: handle_expiry: %s\n",
                            ngtcp2_strerror(expiry_rv)) < 0) abort();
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
                    if (fprintf(stderr, "quic-handshake-check: read_pkt: %s\n",
                           ngtcp2_strerror(rv)) < 0) abort();
                    return -1;
                }
                flush(fd);
                /* cycle0031 RT-147: the cancellation http_recv_data_cb()
                 * armed, carried out here -- outside every ngtcp2
                 * callback. Both directions go down (flags 0), so the
                 * server sees STOP_SENDING on a response body it is still
                 * streaming, which is the case that must release its
                 * upstream socket and its in-flight chunk. */
                if (g_reset_pending && !g_reset_issued
                    && g_primary_stream_id >= 0) {
                    g_reset_pending = false;
                    g_reset_issued = true;
                    if (ngtcp2_conn_shutdown_stream(g_conn, 0,
                        g_primary_stream_id, NGHTTP3_H3_REQUEST_CANCELLED) != 0)
                        return -1;
                    flush(fd);
                }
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
                    if (nghttp3_conn_resume_stream(g_httpconn,
                                                      g_primary_stream_id) != 0)
                        return -1;
                    if (g_split_sibling_fatal) {
                        g_split_sibling_fatal = false;
                        if (submit_fatal_sibling_stream() != 0)
                            return -1;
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
        ssize_t sent = send(fd, buffer, (size_t) written, 0);
        if (sent < 0) perror("quic-handshake-check: close send");
        else if (sent != written) abort();
    }
}

int
main(int argc, char **argv)
{
    const char *host;
    unsigned long port;
    int deadline_seconds = QUIC_HANDSHAKE_CHECK_DEADLINE_SECONDS;
    const char *deadline_env = secure_getenv("QUIC_DEADLINE_SECONDS");
    const char *recheck_path = secure_getenv("QUIC_RECHECK_WAIT_STDIN");
    const char *repeat_env = secure_getenv("QUIC_REPEAT");
    const char *pause_at_env = secure_getenv("QUIC_PAUSE_AT");
    const char *pause_ms_env = secure_getenv("QUIC_PAUSE_MS");
    const char *rapid_reset_env = secure_getenv("QUIC_RAPID_RESET");
    const char *rapid_stop_env = secure_getenv("QUIC_RAPID_STOP_SENDING");
    const char *expect_close_env = secure_getenv("QUIC_EXPECT_CLOSE_APP");
    /* Cycle1431 held item (b): unlike QUIC_EXPECT_CLOSE_APP (which is a
     * burst/repeat mode and therefore skips the initial request --
     * g_skip_initial_request below), this one sends ONE ordinary request
     * and then asserts the server answered it with an application
     * CONNECTION_CLOSE carrying the given error code instead of an HTTP
     * response. Prints `closed: app 0x<code>` + `reason: <phrase>` and
     * exits 0 on a match, non-zero if no close arrives before the
     * deadline, if a real response arrives first, or if the code differs. */
    const char *expect_close_after_env =
        secure_getenv("QUIC_EXPECT_CLOSE_AFTER_REQUEST");
    const char *expect_stream_reset_env =
        secure_getenv("QUIC_EXPECT_STREAM_RESET");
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
    uint64_t expected_stream_reset_code =
        (expect_stream_reset_env != NULL && expect_stream_reset_env[0] != '\0')
        ? (uint64_t) strtoull(expect_stream_reset_env, NULL, 0) : 0;
    g_expect_stream_reset =
        (expect_stream_reset_env != NULL && expect_stream_reset_env[0] != '\0');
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
        const char *body_env = secure_getenv("QUIC_BODY");
        if (body_env != NULL) {
            g_request_body = body_env;
            g_request_body_len = strlen(body_env);
            g_send_request_body = true;
        }
    }

    {
        const char *no_fin_env = secure_getenv("QUIC_BODY_NO_FIN");
        unsigned long kib = no_fin_env != NULL
            ? strtoul(no_fin_env, NULL, 10) : 0;
        /* RT-137: "hold" keeps HEADERS open without sending any DATA. */
        if (kib > 0 || (no_fin_env && strcmp(no_fin_env, "hold") == 0)) {
            if (kib > 64 * 1024) kib = 64 * 1024;
            g_no_fin_body = true;
            g_no_fin_body_total = (size_t) kib * 1024;
            g_send_request_body = true;
        }
    }

    {
        /* cycle0031 RT-147 -- see g_reset_after_body's own comment. */
        const char *reset_env = secure_getenv("QUIC_RESET_AFTER_BODY");
        if (reset_env != NULL && reset_env[0] != '\0')
            g_reset_after_body = strtoull(reset_env, NULL, 10);
        g_reset_followup_path = secure_getenv("QUIC_RESET_FOLLOWUP");
        if (g_reset_followup_path != NULL && g_reset_followup_path[0] == '\0')
            g_reset_followup_path = NULL;
    }

    {
        const char *cl_env = secure_getenv("QUIC_CONTENT_LENGTH");
        const char *split_env = secure_getenv("QUIC_SPLIT_BODY_MS");
        if (cl_env != NULL && cl_env[0] != '\0')
            g_request_content_length = cl_env;
        if (secure_getenv("QUIC_TRAILERS") != NULL)
            g_send_request_body = true;
        if (split_env != NULL && split_env[0] != '\0') {
            unsigned long ms = strtoul(split_env, NULL, 10);
            if (ms > 2000) ms = 2000;
            g_split_body_ms = ms;
            g_split_body_hold = true;
            g_send_request_body = true;
        }
        if (secure_getenv("QUIC_SPLIT_SIBLING_FATAL") != NULL)
            g_split_sibling_fatal = true;
        {
            const char *raw_env = secure_getenv("QUIC_RAW_H3_PROBE");
            if (raw_env != NULL && raw_env[0] != '\0') {
                g_raw_h3_probe = raw_env;
                g_skip_initial_request = true;
            }
        }
    }

    if (argc < 3 || argc > 9) {
        if (fprintf(stderr,
            "usage: %s <host> <port> [request-path] [gzip|zstd|br|-] "
            "[cookie|-] [migrate|-] [xff|-] [authorization|-]\n", argv[0]) < 0) abort();
        return 2;
    }
    host = argv[1];
    port = strtoul(argv[2], NULL, 10);
    if (argc >= 4) g_request_path = argv[3];
    if (argc >= 5 && (strcmp(argv[4], "gzip") == 0
                       || strcmp(argv[4], "zstd") == 0
                       || strcmp(argv[4], "br") == 0))
        g_request_accept_encoding = argv[4];
    /* cycle1231 RT-139: argv[4] only ever admitted the three bare
     * tokens, which cannot express a q-value at all ("gzip;q=0",
     * "*;q=0", "identity;q=0, gzip"), so the H3 leg of the
     * Accept-Encoding q-value case had no way to send the very headers
     * the defect is about. QUIC_ACCEPT_ENCODING carries the field value
     * verbatim and wins over argv[4] when both are given; it is the
     * env-var shape every other arbitrary-header knob in this tool
     * already uses (QUIC_EXTRA_HEADER_NAME/_VALUE, QUIC_FORWARDED). An
     * empty value is NOT the same as unset -- `Accept-Encoding:` with an
     * empty field value is itself a meaningful request (RFC 9110 12.5.3:
     * no content coding is acceptable) -- so only the absence of the
     * variable leaves the header off. */
    {
        const char *q_accept_encoding = secure_getenv("QUIC_ACCEPT_ENCODING");
        if (q_accept_encoding != NULL)
            g_request_accept_encoding = q_accept_encoding;
    }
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
        if (fprintf(stderr, "quic-handshake-check: malloc failed\n") < 0) abort();
        return 1;
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("quic-handshake-check: socket"); return 1; }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t) port);
    if (inet_pton(AF_INET, host, &address.sin_addr) != 1) {
        if (fprintf(stderr, "quic-handshake-check: bad host '%s'\n", host) < 0) abort();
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
        if (fprintf(stderr, "quic-handshake-check: ngtcp2_crypto_ossl_init failed\n") < 0) abort();
        return 1;
    }

    ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!ssl_ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_3_VERSION);
    {
        const char *ca_file = secure_getenv("QUIC_CA_FILE");
        const char *insecure = secure_getenv("QUIC_INSECURE");
        if (insecure != NULL && strcmp(insecure, "1") == 0) {
            /* Explicit opt-out only (see file header). */
            SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);
        } else {
            SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, NULL);
            if (ca_file != NULL && ca_file[0] != '\0') {
                if (SSL_CTX_load_verify_locations(ssl_ctx, ca_file, NULL)
                    != 1) {
                    if (fprintf(stderr, "quic-handshake-check: cannot load "
                                        "QUIC_CA_FILE '%s'\n", ca_file) < 0)
                        abort();
                    return 1;
                }
            } else if (SSL_CTX_set_default_verify_paths(ssl_ctx) != 1) {
                if (fprintf(stderr, "quic-handshake-check: cannot load "
                                    "default CA store\n") < 0) abort();
                return 1;
            }
        }
    }

    if (ngtcp2_crypto_ossl_ctx_new(&ossl_ctx, NULL) != 0) {
        if (fprintf(stderr, "quic-handshake-check: ngtcp2_crypto_ossl_ctx_new failed\n") < 0) abort();
        return 1;
    }
    ssl = SSL_new(ssl_ctx);
    if (!ssl) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    ngtcp2_crypto_ossl_ctx_set_ssl(ossl_ctx, ssl);
    if (ngtcp2_crypto_ossl_configure_client_session(ssl) != 0) {
        if (fprintf(stderr,
               "quic-handshake-check: ngtcp2_crypto_ossl_configure_client_session "
               "failed\n") < 0) abort();
        return 1;
    }
    SSL_set_alpn_protos(ssl, alpn_h3, sizeof(alpn_h3));
    if (SSL_set_tlsext_host_name(ssl, "localhost") != 1
        || SSL_set1_host(ssl, "localhost") != 1) {
        if (fprintf(stderr, "quic-handshake-check: cannot arm hostname "
                            "verification\n") < 0) abort();
        return 1;
    }
    SSL_set_connect_state(ssl);

    conn_ref.get_conn = get_conn_cb;
    conn_ref.user_data = NULL;
    SSL_set_app_data(ssl, &conn_ref);

    if (RAND_bytes(dcid.data, NGTCP2_MIN_INITIAL_DCIDLEN) != 1
        || RAND_bytes(scid.data, NGTCP2_MIN_INITIAL_DCIDLEN) != 1) {
        if (fprintf(stderr, "quic-handshake-check: RAND_bytes failed\n") < 0) abort();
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
    callbacks.stream_reset = ngtcp2_stream_reset_cb;
    callbacks.stream_close = ngtcp2_stream_close_cb;
    callbacks.extend_max_stream_data = extend_max_stream_data_cb;
    callbacks.recv_rx_key = recv_rx_key_cb;
    callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
    if (secure_getenv("QUIC_REPORT_RESET") != NULL)
        callbacks.stream_reset = report_reset;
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
        if (fprintf(stderr, "quic-handshake-check: ngtcp2_conn_client_new failed\n") < 0) abort();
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
            if (run_event_loop(fd, &path, deadline, draining_done) != 0)
                return 1;
        }
        if (!g_draining) {
            if (fprintf(stderr, "quic-handshake-check: raw probe '%s' got NO "
                            "CONNECTION_CLOSE within %ds\n",
                    g_raw_h3_probe, deadline_seconds) < 0) abort();
            return 1;
        }
        {
            const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
            if (printf("closed: %s 0x%llx\n",
                   cc->type == NGTCP2_CCERR_TYPE_APPLICATION ? "app" : "transport",
                   (unsigned long long) cc->error_code) < 0) abort();
            if (printf("reason: %.*s\n", (int) cc->reasonlen,
                   cc->reason != NULL ? (const char *) cc->reason : "") < 0) abort();
            return 0;
        }
    }

    if (!g_handshake_confirmed) {
        if (fprintf(stderr, "quic-handshake-check: handshake not confirmed within "
                        "%d seconds\n", deadline_seconds) < 0) abort();
        return 1;
    }

    if (!g_request_path) {
        send_connection_close(fd, &path);
        if (printf("quic-handshake-check: ok\n") < 0) abort();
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
            if (run_event_loop(fd, &path, wait_until, draining_done) != 0)
                return 1;
            if (strcmp(g_raw_h3_probe, "reset_control_with_sibling") == 0) {
                /* Coalesce clean GET /hello.txt + RESET_STREAM(control) into
                 * the SAME UDP packet to assert zero phantom access logs. */
                if (ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0)
                    return 1;
                if (ngtcp2_conn_shutdown_stream_write(
                    g_conn, 0, ctrl_sid, NGHTTP3_H3_NO_ERROR) != 0)
                    return 1;
                if (send_raw_stream_frame(fd, bidi_sid, req_get_hello,
                                          sizeof(req_get_hello), true) != 0)
                    return 1;
            } else {
                if (ngtcp2_conn_shutdown_stream_write(
                    g_conn, 0, ctrl_sid, NGHTTP3_H3_NO_ERROR) != 0)
                    return 1;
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
            if (run_event_loop(fd, &path, wait_until, draining_done) != 0)
                return 1;
            if (ngtcp2_conn_shutdown_stream_write(
                g_conn, 0, uni2_sid, NGHTTP3_H3_NO_ERROR) != 0)
                return 1;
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
            if (run_event_loop(fd, &path, wait_until, draining_done) != 0)
                return 1;
            if (ngtcp2_conn_shutdown_stream_write(
                g_conn, 0, uni2_sid, NGHTTP3_H3_NO_ERROR) != 0)
                return 1;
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
            if (run_event_loop(fd, &path, wait_until, draining_done) != 0)
                return 1;
            if (ngtcp2_conn_shutdown_stream_read(
                g_conn, 0, target_srv_sid, NGHTTP3_H3_NO_ERROR) != 0)
                return 1;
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
            if (run_event_loop(fd, &path, wait_until, draining_done) != 0)
                return 1;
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
        } else if (strcmp(g_raw_h3_probe, "shadow_byte_split") == 0) {
            /* cycle1831: the sharpest test of the server's Shadow QPACK
             * frame scanner. A hand-encoded request field section -- with
             * `forwarded` taken from QUIC_FORWARDED and `x-forwarded-for`
             * from argv[7], both as "Literal Field Line With Name
             * Reference" against RFC 9204 Appendix A static indices 88 and
             * 96 -- is sent ONE BYTE PER QUIC STREAM FRAME, and the
             * HEADERS frame length deliberately uses a 2-byte varint. So
             * the frame type varint, the frame length varint and the QPACK
             * payload each arrive straddling STREAM-frame boundaries, which
             * is what the server's incremental scanner has to survive. The
             * oracle is the server's own access log (`client_ip=`) and
             * /metrics, not a decoded status: this path bypasses client
             * nghttp3 entirely and cannot read the response headers.
             *
             * Note the names never appear on the wire as text (each is two
             * bytes of index), which is exactly why a raw byte scan could
             * not have substituted for QPACK decoding here.
             *
             * Beware: an nghttp3 QPACK *token* is not a static table
             * index. NGHTTP3_QPACK_TOKEN_FORWARDED is 73 and
             * NGHTTP3_QPACK_TOKEN_X_FORWARDED_FOR is 95, but the static
             * table entries for those two names are 88 and 96 (verified by
             * decoding every index 0..98 through
             * nghttp3_qpack_decoder_read_request()); `:path` is token 8 at
             * index 1, which is the clearest case of the two numbering
             * schemes not lining up. The server matches on the token
             * (nghttp3_qpack_nv::token); only this hand encoder needs the
             * index. */
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            uint8_t section[512];
            uint8_t frame[3 + sizeof(section)];
            size_t n = 0;
            size_t total;
            const char *path = g_request_path != NULL ? g_request_path
                                                      : "/hello.txt";
            const char *forwarded = secure_getenv("QUIC_FORWARDED");
            static char forwarded_value[QUIC_HDR_VALUE_MAX];
            size_t forwarded_len = 0;
            size_t path_len = strlen(path);

            if (path_len > 120) return 2;
            section[n++] = 0x00; /* Required Insert Count = 0 */
            section[n++] = 0x00; /* Delta Base = 0 */
            section[n++] = 0xd1; /* indexed static 17: :method: GET */
            section[n++] = 0xd7; /* indexed static 23: :scheme: https */
            section[n++] = 0x50; /* literal w/ static name 0: :authority */
            section[n++] = 0x09;
            memcpy(section + n, "localhost", 9);
            n += 9;
            section[n++] = 0x51; /* literal w/ static name 1: :path */
            section[n++] = (uint8_t) path_len;
            memcpy(section + n, path, path_len);
            n += path_len;
            if (forwarded != NULL) {
                forwarded_len = decode_header_value(forwarded, forwarded_value,
                                                    sizeof(forwarded_value));
                if (forwarded_len > 120) return 2;
                section[n++] = 0x5f; /* literal, static name, index >= 15 */
                section[n++] = 88 - 15; /* -> static index 88: forwarded */
                section[n++] = (uint8_t) forwarded_len;
                memcpy(section + n, forwarded_value, forwarded_len);
                n += forwarded_len;
            }
            if (g_request_xff != NULL) {
                size_t xff_len = strlen(g_request_xff);
                if (xff_len > 120) return 2;
                section[n++] = 0x5f;
                section[n++] = 96 - 15; /* -> static index 96: x-forwarded-for */
                section[n++] = (uint8_t) xff_len;
                memcpy(section + n, g_request_xff, xff_len);
                n += xff_len;
            }
            frame[0] = 0x01; /* HEADERS */
            /* 2-byte QUIC varint for the length, on purpose. */
            frame[1] = (uint8_t) (0x40 | ((n >> 8) & 0x3f));
            frame[2] = (uint8_t) (n & 0xff);
            memcpy(frame + 3, section, n);
            total = n + 3;
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0)
                return 1;
            for (size_t i = 0; i < total; i++) {
                if (send_raw_stream_frame(fd, bidi_sid, frame + i, 1,
                                          i + 1 == total) != 0)
                    return 1;
            }
            expect_alive = true;
        } else if (strcmp(g_raw_h3_probe, "shadow_dyn_ref") == 0) {
            /* cycle0031 RT-93 (a): `forwarded` reaches the server ONLY as a
             * QPACK dynamic-table reference. The entry is inserted over the
             * peer's own encoder stream, whose stream-type varint width is
             * QUIC_SHADOW_UNI_WIDTH (1/2/4/8 -- a non-minimal width is legal
             * per RFC 9000 16) and which is optionally delivered one byte per
             * STREAM frame (QUIC_SHADOW_DRIP), so the server's
             * shadow_uni_pending[] stitching is exercised too.
             *
             * The discriminating case is the POSITIVE one: if the server
             * failed to mirror the encoder stream, its shadow decoder would
             * latch `shadow_failed` and attribute even a VALID `forwarded`
             * to the raw QUIC peer. */
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            static uint8_t enc[512];
            static uint8_t section[1024];
            static uint8_t frame[1024 + 16];
            static char fwd_value[QUIC_HDR_VALUE_MAX];
            const char *fwd = secure_getenv("QUIC_FORWARDED");
            const char *width_env = secure_getenv("QUIC_SHADOW_UNI_WIDTH");
            size_t uni_width = width_env != NULL
                ? (size_t) strtoul(width_env, NULL, 10) : 1;
            size_t drip = secure_getenv("QUIC_SHADOW_DRIP") != NULL ? sizeof(enc) : 0;
            size_t fwd_len, enc_len, section_len, frame_len;
            const char *req_path = g_request_path != NULL ? g_request_path
                                                      : "/hello.txt";

            if (fwd == NULL) return 2;
            if (uni_width != 1 && uni_width != 2 && uni_width != 4
                && uni_width != 8)
                return 2;
            fwd_len = decode_header_value(fwd, fwd_value, sizeof(fwd_value));
            if (fwd_len > 200 || strlen(req_path) > 120) return 2;
            enc_len = shadow_build_encoder_stream(enc, uni_width, fwd_value,
                                                  fwd_len);
            section_len = shadow_build_section(section, sizeof(section), req_path,
                                               true, NULL, 0, g_request_xff, 0);
            if (section_len == 0) return 2;
            frame_len = shadow_wrap_headers(frame, section, section_len, 1, 2);
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                || shadow_send_dripped(fd, uni2_sid, enc, enc_len, drip,
                                       false) != 0
                || ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0
                || send_raw_stream_frame(fd, bidi_sid, frame, frame_len,
                                         true) != 0)
                return 1;
            expect_alive = true;
        } else if (strcmp(g_raw_h3_probe, "shadow_frame_boundary") == 0) {
            /* cycle0031 RT-93 (b): frame-scanner boundaries. A GREASE frame
             * whose type AND length varints both use the widest legal
             * (8-byte, non-minimal) encoding sits ahead of the HEADERS
             * frame, whose own length varint width is QUIC_SHADOW_LEN_WIDTH
             * and whose field section carries QUIC_SHADOW_PAD filler bytes
             * -- so a 4-byte length varint (payload >= 16384) and a field
             * section spanning a dozen-plus QUIC packets are both reachable.
             * The first QUIC_SHADOW_DRIP bytes go one per STREAM frame, which
             * is where every varint boundary lives. */
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            static uint8_t section[40960];
            static uint8_t frame[40960 + 64];
            static char fwd_value[QUIC_HDR_VALUE_MAX];
            const char *fwd = secure_getenv("QUIC_FORWARDED");
            const char *pad_env = secure_getenv("QUIC_SHADOW_PAD");
            const char *lw_env = secure_getenv("QUIC_SHADOW_LEN_WIDTH");
            const char *drip_env = secure_getenv("QUIC_SHADOW_DRIP");
            size_t pad_len = pad_env != NULL
                ? (size_t) strtoul(pad_env, NULL, 10) : 0;
            size_t len_width = lw_env != NULL
                ? (size_t) strtoul(lw_env, NULL, 10) : 2;
            size_t drip = drip_env != NULL
                ? (size_t) strtoul(drip_env, NULL, 10) : 0;
            size_t fwd_len = 0, section_len, frame_len = 0;
            const char *req_path = g_request_path != NULL ? g_request_path
                                                      : "/hello.txt";

            if (len_width != 1 && len_width != 2 && len_width != 4
                && len_width != 8)
                return 2;
            if (pad_len > sizeof(section) - 512 || strlen(req_path) > 120)
                return 2;
            if (fwd != NULL) {
                fwd_len = decode_header_value(fwd, fwd_value,
                                              sizeof(fwd_value));
                if (fwd_len > 200) return 2;
            }
            section_len = shadow_build_section(section, sizeof(section), req_path,
                                               false,
                                               fwd != NULL ? fwd_value : NULL,
                                               fwd_len, g_request_xff,
                                               pad_len);
            if (section_len == 0) return 2;
            if (secure_getenv("QUIC_SHADOW_GREASE") != NULL) {
                /* GREASE type 0x21 and a 2-byte payload, both varints at
                 * 8-byte width: 0x21 is reserved-for-GREASE per RFC 9114
                 * 7.2.8 and its payload must be skipped, not decoded. */
                frame_len += quic_put_varint(frame + frame_len, 0x21, 8);
                frame_len += quic_put_varint(frame + frame_len, 2, 8);
                frame[frame_len++] = 0xaa;
                frame[frame_len++] = 0xbb;
            }
            frame_len += shadow_wrap_headers(frame + frame_len, section,
                                             section_len, 1, len_width);
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0)
                return 1;
            {
                /* The first `drip` bytes one per STREAM frame (that is where
                 * the frame-header varints live), then the rest in bulk --
                 * resuming after each congestion-window stall, since a field
                 * section past ~14 KiB cannot be written in one burst. FIN
                 * goes out on its own zero-length write once every byte of
                 * the frame has been accepted. */
                size_t off = 0;
                if (drip > 0) {
                    size_t head = drip < frame_len ? drip : frame_len;
                    if (shadow_send_dripped(fd, bidi_sid, frame, head, head,
                                            false) != 0)
                        return 1;
                    off = head;
                }
                while (off < frame_len && !g_draining) {
                    size_t sent = 0;
                    if (send_raw_stream_frame_n(fd, bidi_sid, frame + off,
                                                frame_len - off, false,
                                                &sent) != 0)
                        return 1;
                    off += sent;
                    if (off < frame_len
                        && run_event_loop(fd, &path,
                                          now_ns() + 100 * NGTCP2_MILLISECONDS,
                                          draining_done) != 0)
                        return 1;
                }
                if (!g_draining
                    && send_raw_stream_frame(fd, bidi_sid, frame, 0, true) != 0)
                    return 1;
            }
            expect_alive = true;
        } else if (strcmp(g_raw_h3_probe, "shadow_two_streams") == 0) {
            /* cycle0031 RT-93 (c): two request streams on ONE connection.
             * Stream 0 carries an RFC-invalid `forwarded` next to a forged
             * X-Forwarded-For; stream 4 carries only the forged
             * X-Forwarded-For (QUIC_XFF_2) on a different path
             * (QUIC_SHADOW_PATH2). The shadow decoder keys its verdict on
             * the stream, so stream 4 must still adopt its hop -- a
             * per-connection latch, or a node looked up by anything other
             * than the stream id, would misattribute it. With
             * QUIC_SHADOW_ORDER=reverse the clean stream's bytes go first,
             * so neither ordering can hide a leak. */
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            static uint8_t sec_a[1024], sec_b[1024];
            static uint8_t frame_a[1024 + 16], frame_b[1024 + 16];
            static char fwd_value[QUIC_HDR_VALUE_MAX];
            const char *fwd = secure_getenv("QUIC_FORWARDED");
            const char *path2 = secure_getenv("QUIC_SHADOW_PATH2");
            const char *xff2 = secure_getenv("QUIC_XFF_2");
            const char *order = secure_getenv("QUIC_SHADOW_ORDER");
            bool reverse = order != NULL && strcmp(order, "reverse") == 0;
            int64_t bidi_b = -1;
            size_t fwd_len = 0, len_a, len_b, frame_a_len, frame_b_len;
            const char *req_path = g_request_path != NULL ? g_request_path
                                                      : "/hello.txt";

            if (path2 == NULL) return 2;
            if (strlen(req_path) > 120 || strlen(path2) > 120) return 2;
            if (fwd != NULL) {
                fwd_len = decode_header_value(fwd, fwd_value,
                                              sizeof(fwd_value));
                if (fwd_len > 200) return 2;
            }
            len_a = shadow_build_section(sec_a, sizeof(sec_a), req_path, false,
                                         fwd != NULL ? fwd_value : NULL,
                                         fwd_len, g_request_xff, 0);
            len_b = shadow_build_section(sec_b, sizeof(sec_b), path2, false,
                                         NULL, 0, xff2, 0);
            if (len_a == 0 || len_b == 0) return 2;
            frame_a_len = shadow_wrap_headers(frame_a, sec_a, len_a, 1, 2);
            frame_b_len = shadow_wrap_headers(frame_b, sec_b, len_b, 1, 2);
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0
                || ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0
                || ngtcp2_conn_open_bidi_stream(g_conn, &bidi_b, NULL) != 0)
                return 1;
            if (reverse) {
                if (send_raw_stream_frame(fd, bidi_b, frame_b, frame_b_len,
                                          true) != 0
                    || send_raw_stream_frame(fd, bidi_sid, frame_a,
                                             frame_a_len, true) != 0)
                    return 1;
            } else if (send_raw_stream_frame(fd, bidi_sid, frame_a,
                                             frame_a_len, true) != 0
                       || send_raw_stream_frame(fd, bidi_b, frame_b,
                                                frame_b_len, true) != 0) {
                return 1;
            }
            expect_alive = true;
        } else if (strcmp(g_raw_h3_probe, "shadow_uni_slots") == 0) {
            /* cycle0031 RT-93 (d): QUIC_SHADOW_UNI_STREAMS client-initiated
             * unidirectional streams each deliver ONE byte of an 8-byte
             * stream-type varint and then stop, pinning a slot in the
             * server's 4-entry shadow_uni_pending[] table apiece. Then a
             * normal request with a VALID `forwarded` follows. Within the
             * table the hop must still resolve; past it the server is
             * expected to latch shadow_failed and fall back to the raw QUIC
             * peer -- a bounded, fail-closed degradation of Real-IP on that
             * one connection, and never the other way round. */
            static const uint8_t ctrl_ok[] = { 0x00, 0x04, 0x00 };
            static const uint8_t varint8_head = 0xc0;
            static uint8_t section[1024];
            static uint8_t frame[1024 + 16];
            static char fwd_value[QUIC_HDR_VALUE_MAX];
            const char *fwd = secure_getenv("QUIC_FORWARDED");
            const char *count_env = secure_getenv("QUIC_SHADOW_UNI_STREAMS");
            unsigned long want = count_env != NULL
                ? strtoul(count_env, NULL, 10) : 0;
            size_t fwd_len = 0, section_len, frame_len;
            const char *req_path = g_request_path != NULL ? g_request_path
                                                      : "/hello.txt";

            if (want > 8 || strlen(req_path) > 120) return 2;
            if (fwd != NULL) {
                fwd_len = decode_header_value(fwd, fwd_value,
                                              sizeof(fwd_value));
                if (fwd_len > 200) return 2;
            }
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_ok,
                                         sizeof(ctrl_ok), false) != 0)
                return 1;
            for (unsigned long i = 0; i < want; i++) {
                if (ngtcp2_conn_open_uni_stream(g_conn, &uni2_sid, NULL) != 0
                    || send_raw_stream_frame(fd, uni2_sid, &varint8_head, 1,
                                             false) != 0)
                    return 1;
            }
            section_len = shadow_build_section(section, sizeof(section), req_path,
                                               false,
                                               fwd != NULL ? fwd_value : NULL,
                                               fwd_len, g_request_xff, 0);
            if (section_len == 0) return 2;
            frame_len = shadow_wrap_headers(frame, section, section_len, 1, 2);
            if (ngtcp2_conn_open_bidi_stream(g_conn, &bidi_sid, NULL) != 0
                || send_raw_stream_frame(fd, bidi_sid, frame, frame_len,
                                         true) != 0)
                return 1;
            expect_alive = true;
        } else if (strcmp(g_raw_h3_probe, "data_on_control_stream") == 0) {
            static const uint8_t ctrl_data[] = {
                0x00, 0x04, 0x00, 0x00, 0x01, 'x'
            };
            if (ngtcp2_conn_open_uni_stream(g_conn, &ctrl_sid, NULL) != 0
                || send_raw_stream_frame(fd, ctrl_sid, ctrl_data,
                                         sizeof(ctrl_data), false) != 0)
                return 1;
        } else {
            if (fprintf(stderr, "quic-handshake-check: unknown QUIC_RAW_H3_PROBE '%s'\n",
                    g_raw_h3_probe) < 0) abort();
            return 2;
        }

        deadline = now_ns() + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
        if (expect_alive) {
            if (run_event_loop(fd, &path, deadline, raw_stream0_or_draining) != 0)
                return 1;
            if (g_draining || !g_raw_stream0_fin) {
                if (fprintf(stderr, "quic-handshake-check: raw alive probe failed "
                                "(draining=%d fin=%d)\n",
                        (int) g_draining, (int) g_raw_stream0_fin) < 0) abort();
                return 1;
            }
            send_connection_close(fd, &path);
            if (printf("raw-alive: ok bytes=%zu\n", g_response_body_len) < 0) abort();
            return 0;
        }
        if (run_event_loop(fd, &path, deadline, draining_done) != 0)
            return 1;
        if (!g_draining) {
            if (fprintf(stderr, "quic-handshake-check: raw probe '%s' got NO "
                            "CONNECTION_CLOSE within %ds\n",
                    g_raw_h3_probe, deadline_seconds) < 0) abort();
            return 1;
        }
        {
            const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
            if (printf("closed: %s 0x%llx\n",
                   cc->type == NGTCP2_CCERR_TYPE_APPLICATION ? "app" : "transport",
                   (unsigned long long) cc->error_code) < 0) abort();
            if (printf("reason: %.*s\n", (int) cc->reasonlen,
                   cc->reason != NULL ? (const char *) cc->reason : "") < 0) abort();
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
                if (ngtcp2_conn_shutdown_stream_write(
                    g_conn, 0, sid, NGHTTP3_H3_REQUEST_CANCELLED) != 0)
                    return 1;
                flush(fd);
            } else {
                if (submit_request_get_sid(&sid) != 0) break;
                flush(fd);
                if (ngtcp2_conn_shutdown_stream_read(
                    g_conn, 0, sid, NGHTTP3_H3_REQUEST_CANCELLED) != 0)
                    return 1;
                flush(fd);
            }
            drain_socket_nonblock(fd, &path);
        }
        if (!g_draining) {
            deadline = now_ns()
                + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
            if (run_event_loop(fd, &path, deadline, draining_done) != 0)
                return 1;
        }
        if (!g_draining) {
            if (fprintf(stderr, "quic-handshake-check: expected CONNECTION_CLOSE "
                            "after rapid reset/stop burst\n") < 0) abort();
            return 1;
        }
        {
            const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
            if (cc->type != NGTCP2_CCERR_TYPE_APPLICATION
                || (expect_close && cc->error_code != expected_close_code)) {
                if (fprintf(stderr,
                        "quic-handshake-check: unexpected close type=%d "
                        "code=0x%llx\n",
                        (int) cc->type,
                        (unsigned long long) cc->error_code) < 0) abort();
                return 1;
            }
            if (printf("closed: app 0x%llx\n",
                   (unsigned long long) cc->error_code) < 0) abort();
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
            if (run_event_loop(fd, &path, deadline, draining_done) != 0)
                return 1;
        }
        if (g_response_done) {
            if (fprintf(stderr, "quic-handshake-check: expected CONNECTION_CLOSE "
                            "but got a response (status %s)\n",
                    g_response_status) < 0) abort();
            return 1;
        }
        if (!g_draining) {
            if (fprintf(stderr, "quic-handshake-check: expected CONNECTION_CLOSE "
                            "for '%s', none arrived within %d seconds\n",
                    g_request_path, deadline_seconds) < 0) abort();
            return 1;
        }
        {
            const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
            if (cc->type != NGTCP2_CCERR_TYPE_APPLICATION
                || cc->error_code != expected_close_after_code) {
                if (fprintf(stderr,
                        "quic-handshake-check: unexpected close type=%d "
                        "code=0x%llx (wanted application 0x%llx)\n",
                        (int) cc->type,
                        (unsigned long long) cc->error_code,
                        (unsigned long long) expected_close_after_code) < 0) abort();
                return 1;
            }
            if (printf("closed: app 0x%llx\n",
                   (unsigned long long) cc->error_code) < 0) abort();
            if (printf("reason: %.*s\n", (int) cc->reasonlen,
                   cc->reason != NULL ? (const char *) cc->reason : "") < 0) abort();
            return 0;
        }
    }

    if (g_expect_stream_reset) {
        const char *after_path = secure_getenv("QUIC_AFTER_GET_PATH");
        char after_status[8] = "";
        if (g_draining) {
            const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
            if (fprintf(stderr,
                    "quic-handshake-check: expected stream reset 0x%llx "
                    "but got CONNECTION_CLOSE type=%d code=0x%llx\n",
                    (unsigned long long) expected_stream_reset_code,
                    (int) cc->type,
                    (unsigned long long) cc->error_code) < 0) abort();
            return 1;
        }
        if (g_response_done) {
            if (fprintf(stderr, "quic-handshake-check: expected stream reset "
                            "0x%llx but got response status %s\n",
                    (unsigned long long) expected_stream_reset_code,
                    g_response_status) < 0) abort();
            return 1;
        }
        if (!g_primary_reset_received) {
            if (fprintf(stderr, "quic-handshake-check: expected stream reset "
                            "0x%llx for '%s', none arrived within %d seconds\n",
                    (unsigned long long) expected_stream_reset_code,
                    g_request_path, deadline_seconds) < 0) abort();
            return 1;
        }
        if (g_primary_reset_code != expected_stream_reset_code) {
            if (fprintf(stderr, "quic-handshake-check: unexpected stream reset "
                            "code 0x%llx (wanted 0x%llx)\n",
                    (unsigned long long) g_primary_reset_code,
                    (unsigned long long) expected_stream_reset_code) < 0) abort();
            return 1;
        }
        if (g_sibling_stream_id >= 0 && !g_sibling_done) {
            if (fprintf(stderr, "quic-handshake-check: same-packet sibling "
                            "stream did not complete\n") < 0) abort();
            return 1;
        }
        if (after_path != NULL && after_path[0] != '\0') {
            g_expect_stream_reset = false;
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
            if (g_draining || !g_response_done) {
                if (fprintf(stderr, "quic-handshake-check: follow-up GET to '%s' "
                                "after stream reset failed (draining=%d)\n",
                        after_path, (int) g_draining) < 0) abort();
                return 1;
            }
            memcpy(after_status, g_response_status, sizeof(after_status));
        }
        send_connection_close(fd, &path);
        if (printf("stream-reset: 0x%llx\n",
                   (unsigned long long) g_primary_reset_code) < 0) abort();
        if (g_sibling_stream_id >= 0) {
            if (printf("sibling-status: %s\n", g_sibling_status) < 0) abort();
        }
        if (after_status[0] != '\0') {
            if (printf("after-status: %s\n", after_status) < 0) abort();
        }
        return 0;
    }

    if (repeat_count > 1) {
        unsigned long done = g_skip_initial_request ? 0 : 1;
        bool print_each = secure_getenv("QUIC_PRINT_EACH_STATUS") != NULL;
        if (expect_close) align_monotonic_second_for_burst();
        if (!g_skip_initial_request && !g_response_done) {
            if (fprintf(stderr, "quic-handshake-check: request #1 to '%s' did "
                            "not complete\n", g_request_path) < 0) abort();
            return 1;
        }
        if (!g_skip_initial_request && print_each) {
            if (printf("req: 1 status=%s request_id=%s\n", g_response_status,
                   g_response_request_id) < 0) abort();
        }
        while (done < repeat_count && !g_draining) {
            if (pause_at > 0 && done == pause_at && pause_ms > 0) {
                ngtcp2_tstamp until = now_ns()
                    + (ngtcp2_tstamp) pause_ms * NGTCP2_MILLISECONDS;
                if (run_event_loop(fd, &path, until, draining_done) != 0)
                    return 1;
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
                    if (fprintf(stderr,
                            "quic-handshake-check: stream credit blocked at "
                            "request #%lu\n", done + 1) < 0) abort();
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
                if (fprintf(stderr,
                        "quic-handshake-check: request #%lu to '%s' did not "
                        "complete\n", done + 1, g_request_path) < 0) abort();
                return 1;
            }
            done++;
            if (print_each) {
                if (printf("req: %lu status=%s request_id=%s\n", done,
                       g_response_status, g_response_request_id) < 0) abort();
            }
        }
        if (expect_close) {
            if (!g_draining) {
                deadline = now_ns()
                    + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
                if (run_event_loop(fd, &path, deadline, draining_done) != 0)
                    return 1;
            }
            if (!g_draining) {
                if (fprintf(stderr,
                        "quic-handshake-check: expected CONNECTION_CLOSE "
                        "after %lu requests\n", done) < 0) abort();
                return 1;
            }
            {
                const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(g_conn);
                if (cc->type != NGTCP2_CCERR_TYPE_APPLICATION
                    || cc->error_code != expected_close_code) {
                    if (fprintf(stderr,
                            "quic-handshake-check: unexpected close type=%d "
                            "code=0x%llx\n",
                            (int) cc->type,
                            (unsigned long long) cc->error_code) < 0) abort();
                    return 1;
                }
                if (printf("closed: app 0x%llx\n",
                       (unsigned long long) cc->error_code) < 0) abort();
                return 0;
            }
        }
        if (g_draining || done < repeat_count) {
            if (fprintf(stderr,
                    "quic-handshake-check: connection closed early after "
                    "%lu/%lu requests\n", done, repeat_count) < 0) abort();
            return 1;
        }
        send_connection_close(fd, &path);
        if (printf("completed: %lu\n", done) < 0) abort();
        if (printf("status: %s\n", g_response_status) < 0) abort();
        return 0;
    }

    /* cycle0031 RT-147: the mid-body cancellation leg. The cancelled
     * stream has no status to report; what the leg asserts is that the
     * SAME connection still answers afterwards, which is only true if the
     * server tore down that stream's upstream socket and relay state
     * instead of leaking either. */
    if (g_reset_issued) {
        flush(fd);
        if (printf("reset-after-body: %llu\n", g_body_bytes_total) < 0) return 1;
        fflush(stdout);
        if (g_reset_followup_path != NULL) {
            g_reset_issued = false;
            g_request_path = g_reset_followup_path;
            g_request_accept_encoding = NULL;
            g_reset_after_body = 0;
            reset_response_state();
            if (submit_request() != 0) return 1;
            flush(fd);
            deadline = now_ns()
                + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
            if (run_event_loop(fd, &path, deadline, phase2_done) != 0) return 1;
            if (!g_response_done) {
                if (fprintf(stderr, "quic-handshake-check: RT-147 follow-up "
                                "request to '%s' did not complete within "
                                "%d seconds\n",
                        g_request_path, deadline_seconds) < 0) return 1;
                return 1;
            }
            if (printf("followup-status: %s\n", g_response_status) < 0) return 1;
        }
        send_connection_close(fd, &path);
        return 0;
    }

    if (!g_response_done) {
        if (g_no_fin_body) {
            if (fprintf(stderr, "no-fin-body-sent: %zu\n", g_no_fin_body_sent) < 0) abort();
        }
        if (fprintf(stderr, "quic-handshake-check: request to '%s' did not "
                        "complete within %d seconds\n", g_request_path,
               deadline_seconds) < 0) abort();
        return 1;
    }

    if (recheck_path != NULL && recheck_path[0] != '\0') {
        /* Drain sends GOAWAY. Open the second stream before readiness,
         * withholding FIN until stdin signals that drain has begun. */
        bool triggered = false;
        ngtcp2_tstamp hold_deadline = now_ns() + (ngtcp2_tstamp) 15 * NGTCP2_SECONDS;
        if (printf("ready: %s\n", g_response_status) < 0) abort();
        g_request_path = recheck_path;
        g_response_done = false;
        g_response_body_len = 0;
        g_response_status[0] = '\0';
        g_response_content_encoding[0] = '\0';
        g_response_vary[0] = '\0';
        g_response_set_cookie[0] = '\0';
        g_response_x_cache[0] = '\0';
        g_split_body_hold = true;
        g_send_request_body = true;
        if (submit_request() != 0) return 1;
        flush(fd);
        if (fflush(stdout) < 0) abort();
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
        if (!triggered || g_httpconn == NULL || g_primary_stream_id < 0)
            return 1;
        g_split_body_hold = false;
        if (nghttp3_conn_resume_stream(g_httpconn, g_primary_stream_id) != 0)
            return 1;
        flush(fd);
        deadline = now_ns() + (ngtcp2_tstamp) deadline_seconds * NGTCP2_SECONDS;
        if (run_event_loop(fd, &path, deadline, phase2_done) != 0) return 1;
        if (!g_response_done) {
            if (fprintf(stderr, "quic-handshake-check: recheck request to '%s' "
                            "did not complete within %d seconds\n",
                   g_request_path, deadline_seconds) < 0) abort();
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
        if (close(fd) != 0) {
            if (close(new_fd) != 0) perror("close migrated socket");
            return 1;
        }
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
            if (fprintf(stderr,
                   "quic-handshake-check: initiate_migration failed\n") < 0) abort();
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
            if (fprintf(stderr, "quic-handshake-check: post-migration request "
                            "to '%s' did not complete within %d seconds\n",
                   g_request_path, QUIC_HANDSHAKE_CHECK_DEADLINE_SECONDS) < 0) abort();
            return 1;
        }
    }

    {
        const char *after_path = secure_getenv("QUIC_AFTER_GET_PATH");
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
                if (fprintf(stderr, "quic-handshake-check: follow-up GET to '%s' "
                                "did not complete within %d seconds\n",
                        after_path, deadline_seconds) < 0) abort();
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
            if (fprintf(stderr, "no-fin-body-sent: %zu\n", g_no_fin_body_sent) < 0) abort();
        }
        /* cycle0031 RT-147: the real, unsaturated body total -- stderr for
         * the same reason no-fin-body-sent above uses it (no existing
         * caller's stdout line count moves). */
        if (secure_getenv("QUIC_BODY_BYTES") != NULL) {
            if (fprintf(stderr, "body-bytes: %llu\n", g_body_bytes_total) < 0) abort();
        }
        if (printf("status: %s\n", g_response_status) < 0) abort();
        if (printf("content-length: %zu\n", g_response_body_len) < 0) abort();
        if (after_status[0] != '\0')
            if (printf("after-status: %s\n", after_status) < 0) abort();
    }
    /* Printed only when actually present (roadmap 4e) -- every existing
     * caller's own `tail -n +3` (skip exactly status + content-length)
     * stays correct for a non-gzip response; magnus_quic.c only ever
     * sends these two together (never one without the other), so a
     * caller expecting a compressed response uses `tail -n +5` instead. */
    if (g_response_content_encoding[0] != '\0')
        if (printf("content-encoding: %s\n", g_response_content_encoding) < 0) abort();
    if (g_response_vary[0] != '\0')
        if (printf("vary: %s\n", g_response_vary) < 0) abort();
    /* roadmap 4h -- same "printed only when present" convention. */
    if (g_response_set_cookie[0] != '\0')
        if (printf("set-cookie: %s\n", g_response_set_cookie) < 0) abort();
    /* roadmap 4i -- same convention again. */
    if (g_response_x_cache[0] != '\0')
        if (printf("x-cache: %s\n", g_response_x_cache) < 0) abort();
    if (secure_getenv("QUIC_PRINT_RETRY_AFTER") != NULL
        && printf("retry-after: %s\n", g_retry_after) < 0) abort();
    /* cycle1431: opt-in so existing callers' stdout line counts stay intact. */
    if (secure_getenv("QUIC_PRINT_REQUEST_ID") != NULL
        && g_response_request_id[0] != '\0')
        if (printf("x-magnus-request-id: %s\n", g_response_request_id) < 0) abort();
    /* cycle2031 RT-129 -- same convention, one line per header actually
     * present, so a caller can tell "absent" from "empty". */
    if (secure_getenv("QUIC_PRINT_RANGE_HEADERS") != NULL) {
        if (g_response_content_type[0] != '\0')
            if (printf("content-type: %s\n", g_response_content_type) < 0) abort();
        if (g_response_accept_ranges[0] != '\0')
            if (printf("accept-ranges: %s\n", g_response_accept_ranges) < 0) abort();
        if (g_response_content_range[0] != '\0')
            if (printf("content-range: %s\n", g_response_content_range) < 0) abort();
    }
    fwrite(g_response_body, 1, g_response_body_len, stdout);
    /* Skipped for a compressed body (roadmap 4e): gzip's own trailing
     * bytes are effectively random, so this readability nicety would
     * silently corrupt the stream for a caller that pipes the body
     * straight into gunzip. */
    if (g_response_content_encoding[0] == '\0'
        && (g_response_body_len == 0
            || g_response_body[g_response_body_len - 1] != '\n'))
        if (printf("\n") < 0) abort();
    return 0;
}
