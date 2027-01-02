/* cycle0231 RT-98: the mirror image of src/magnus_quic_stub.c's own
 * guard. This is the HTTP3=on translation unit; compiling it with
 * -DMAGNUS_NO_HTTP3 would link the real ngtcp2/nghttp3 transport into a
 * binary whose configuration parser and CLI refuse every way of ever
 * reaching it (quic_listen, quic_max_connections, --quic-port), i.e. a
 * build that carries the whole QUIC dependency chain and can never
 * serve a single HTTP/3 byte. Exactly one of the two files is compiled
 * per build and the macro must agree with which one. */
#ifdef MAGNUS_NO_HTTP3
#error "magnus_quic.c is the HTTP3=on translation unit: it must NOT be compiled with -DMAGNUS_NO_HTTP3 (that macro selects src/magnus_quic_stub.c instead)."
#endif

#include "magnus_config.h"
#include "magnus_epoll.h"
#include "magnus_diag.h"
#include "magnus_phase.h"
#include "magnus_quic.h"
#include "magnus_static.h"
#include "magnus_cache.h"
#include "magnus_cached_encoding.h"
#include "magnus_cell.h"
#include "magnus_compression.h"
#include "magnus_proxy.h"
#include "magnus_realip.h"
#include "magnus_strcopy.h"
#include "magnus_tls_pem.h"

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
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/queue.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Bounded, linear-scan tables -- the same style every other fixed-size
 * state table in this codebase already uses (magnus_health_probes[],
 * magnus_config_t's route/upstream arrays, ...); Section 8's own policy
 * is "no optimization without a measured need", and QUIC connection
 * counts here are not yet anything close to where a linear scan would
 * show up in a profile. A CID can outlive its connection's normal
 * bookkeeping only briefly (removed the same tick a connection is
 * freed), so MAGNUS_QUIC_MAX_CIDS only needs enough headroom for a
 * handshake's own initial handful of issued CIDs per connection, not
 * an unbounded accumulation. */
/* FD/pool-ceiling relaxation: MAGNUS_QUIC_MAX_CONNECTIONS_CEILING is the
 * fixed magnus_quic_connections[]/magnus_quic_cids[] array size actually
 * allocated; magnus_quic_max_connections_effective (below) is the
 * runtime-effective budget magnus_quic_configure() sets, clamped to this
 * ceiling -- the same pattern MAGNUS_CACHE_MAX_ENTRIES_CEILING/
 * magnus_cache_configure() (magnus_cache.h/.c) already established.
 * MAGNUS_QUIC_MAX_CONNECTIONS_DEFAULT (256) is this codebase's
 * pre-relaxation fixed value, unchanged as the default a config that
 * omits quic_max_connections (magnus_config.h) still gets. */
#define MAGNUS_QUIC_MAX_CONNECTIONS_CEILING 4096
#define MAGNUS_QUIC_MAX_CONNECTIONS_DEFAULT 256
#define MAGNUS_QUIC_MAX_CIDS (MAGNUS_QUIC_MAX_CONNECTIONS_CEILING * 8)
#define MAGNUS_QUIC_RECV_BUFFER 65536
#define MAGNUS_QUIC_SEND_BUFFER 65536
/* One second on Magnus's own coarse per-tick clock (magnus_quic_tick()
 * is only ever called once per magnus.c's existing 1 Hz sweep) beyond
 * ngtcp2's own last-activity signal, before a connection this module's
 * own idle bookkeeping considers worth double-checking is expired is
 * not needed for correctness -- ngtcp2_conn_get_expiry()/
 * ngtcp2_conn_handle_expiry() are what actually enforce the QUIC idle
 * timeout (see MAGNUS_QUIC_MAX_IDLE_TIMEOUT_NS below); this is only a
 * backstop against a connection somehow surviving past its own expiry
 * (a bug, not a normal path) camping on a table slot forever. */
#define MAGNUS_QUIC_STALE_SECONDS 120
#define MAGNUS_QUIC_MAX_IDLE_TIMEOUT_NS (30ULL * NGTCP2_SECONDS)
/* Retry-based stateless address validation (roadmap 4k, RFC 9000
 * 8.1.2) -- how long a Retry token stays valid between the server
 * issuing it and the client's own retried Initial arriving with it,
 * on ngtcp2_crypto_verify_retry_token()'s own `timeout` clock. Long
 * enough for one real network round trip plus the client's own
 * processing, short enough that a captured token cannot usefully be
 * replayed later; 10 seconds matches this exact tradeoff other real
 * QUIC server implementations commonly use for the same parameter. */
#define MAGNUS_QUIC_RETRY_TOKEN_TIMEOUT_NS (10ULL * NGTCP2_SECONDS)
/* Concurrent client-initiated bidirectional (HTTP/3 request) streams
 * per QUIC connection -- advertised to the peer via
 * initial_max_streams_bidi. ngtcp2 enforces 100 transport credits and
 * stream close restores one. H2 separately advertises and enforces 128
 * with REFUSED_STREAM. Both retain independent stream creation rates. */
#define MAGNUS_QUIC_MAX_BIDI_STREAMS 100
/* Rapid-Reset-class abuse hardening (M-3, parity with HTTP/2's
 * MAGNUS_H2_MAX_NEW_STREAMS_PER_SECOND / MAGNUS_H2_MAX_RESETS_PER_SECOND
 * in src/magnus.c): now that normally completed bidi streams replenish
 * peer stream credits via ngtcp2_conn_extend_max_streams_bidi(), a single
 * QUIC connection could otherwise open and immediately reset/cancel an
 * unbounded number of streams per second (CVE-2023-44487 over HTTP/3).
 * Both caps are per connection, per 1-second monotonic window; breaching
 * either closes the connection with an RFC 9114 H3_EXCESSIVE_LOAD (0x0107)
 * application-level CONNECTION_CLOSE (0x1D) frame. */
#define MAGNUS_H3_MAX_NEW_STREAMS_PER_SECOND 100
#define MAGNUS_H3_MAX_RESETS_PER_SECOND 50

/* How many remote unidirectional streams a peer may open at all
 * (ngtcp2_transport_params::initial_max_streams_uni, set in
 * magnus_quic_accept_new()). RFC 9114 6.2 needs three of them -- control,
 * QPACK encoder, QPACK decoder -- and the rest is headroom for the
 * GREASE/reserved stream types a client may add; the credit is
 * deliberately never extended (no ngtcp2_conn_extend_max_streams_uni()
 * call exists in this file), so this is a hard per-connection ceiling for
 * the connection's whole life, not a rate. */
#define MAGNUS_QUIC_MAX_UNI_STREAMS 8

/* Cycle1831 -- how many remote unidirectional streams may simultaneously
 * have an incomplete stream-type varint pending in the Shadow QPACK
 * observer (see magnus_quic_connection_t::shadow_uni_pending). A QUIC
 * varint is 1-8 bytes and HTTP/3's own stream types encode in one, so a
 * slot is claimed only by a peer that deliberately splits that varint
 * across STREAM frames.
 *
 * cycle0031 RT-93: this is MAGNUS_QUIC_MAX_UNI_STREAMS, not a smaller
 * number of its own. Running out of slots is handled fail-closed (every
 * later request on the connection is attributed to the raw QUIC peer
 * instead of to its `Forwarded`/X-Forwarded-For hop), and the comment
 * here used to claim the 8-stream cap made that unreachable -- but with
 * only 4 slots it was reachable with FIVE streams, measured: a peer that
 * opens five unidirectional streams and stops one byte into an 8-byte
 * stream-type varint on each pinned all four slots and silently
 * downgraded Real-IP resolution for the rest of that connection, taking
 * source_cidr matching, per-client rate limiting and the access log's
 * client_ip with it. Nothing could be *spoofed* that way (the degraded
 * mode refuses forwarding headers rather than trusting them), but a
 * trusted HTTP/3 proxy's own legitimate `Forwarded` stopped being
 * honoured. Sizing the table at the stream ceiling makes the
 * "unreachable" claim structurally true instead of merely intended: a
 * ninth unidirectional stream is refused by ngtcp2's own stream limit
 * before it reaches this code, so no peer can ever need a ninth slot.
 * Pinned by tests/test-pentest.sh RT-93 at 7 pinned streams (the most a
 * peer can pin and still have a control stream left to make SETTINGS,
 * and therefore a dispatchable request, at all). */
#define MAGNUS_QUIC_SHADOW_UNI_PENDING MAGNUS_QUIC_MAX_UNI_STREAMS

/* Proxy dispatch (roadmap 4d) -- deliberately independent of magnus.c's
 * own MAGNUS_PROXY_BUFFER/MAGNUS_PROXY_CONNECT_TIMEOUT_SECONDS/
 * MAGNUS_PROXY_READ_TIMEOUT_SECONDS, same reasoning as
 * MAGNUS_METRICS_BUFFER's own local redefinition: these need to be
 * *reasonable*, not byte-for-byte identical to the h1/h2 path's own
 * constants, to stay correct. Values matched anyway, since there is no
 * reason for this increment's defaults to differ from the rest of the
 * codebase's. */
#define MAGNUS_QUIC_PROXY_BUFFER 16384
#define MAGNUS_QUIC_PROXY_HEADER_LIMIT MAGNUS_QUIC_PROXY_BUFFER
#define MAGNUS_QUIC_PROXY_SANITIZED_LIMIT 4096
#define MAGNUS_QUIC_PROXY_CONNECT_TIMEOUT_SECONDS 5
#define MAGNUS_QUIC_PROXY_READ_TIMEOUT_SECONDS 10
/* Same value as magnus.c's own (`#define`-local, not shared) MAGNUS_
 * PROXY_MAX_ATTEMPTS -- roadmap 4g's own retry-on-connect-failure,
 * mirroring magnus_h2_proxy_connect_failed()'s identical semantics: at
 * most this many total connect attempts (the original plus retries
 * against a freshly-selected endpoint) before giving up with a clean
 * status-coded error, exactly the same "just don't share the literal
 * define, keep the value in sync by convention" reasoning
 * magnus_now_ms_local()'s own comment gives for not threading every
 * such small constant across src/magnus_static.h. */
#define MAGNUS_QUIC_PROXY_MAX_ATTEMPTS 2
/* Bounded, linear-scan table (see this file's own top comment on why
 * that style, same as everywhere else here) mapping an upstream
 * connection's own fd to the magnus_quic_stream_t that owns it --
 * needed because, unlike every *client*-facing QUIC stream (which lives
 * entirely inside ngtcp2/nghttp3's own per-connection state), a proxy
 * dispatch's upstream leg is an ordinary TCP fd that must be registered
 * on magnus.c's shared epoll instance (magnus_global_epoll_fd, src/
 * magnus_static.h) to ever be serviced at all -- a QUIC connection has
 * no fd of its own for that epoll registration to piggyback on (see
 * magnus_quic.h's own top comment). Sized to match magnus.c's own
 * MAGNUS_MAX_FDS so every fd this process could ever open has a slot. */

TAILQ_HEAD(stream_list, quic_stream);
/* Cycle1831 -- per-request-stream Shadow QPACK observation state,
 * defined further down (magnus_quic_shadow_stream_t) next to the code
 * that drives it; only a pointer to it is needed here. */
struct magnus_quic_shadow_stream;
typedef struct quic_connection {
    struct stream_list streams, ready;
    TAILQ_ENTRY(quic_connection) link;
    unsigned files, captures;
    bool in_use;
    ngtcp2_conn *conn;
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_crypto_ossl_ctx *ossl_ctx;
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;
    struct sockaddr_storage remote_addr;
    socklen_t remote_addrlen;
    bool handshake_logged;
    /* Steady (CLOCK_MONOTONIC) second -- magnus_quic_steady_seconds(),
     * never time(NULL). Drives the MAGNUS_QUIC_STALE_SECONDS backstop
     * in magnus_quic_tick(). */
    int64_t last_activity;
    /* HTTP/3 (roadmap Phase 4b, see magnus_quic.h) -- NULL until the
     * server's own 1-RTT TX key is available (magnus_quic_recv_tx_key(),
     * the earliest point 1-RTT application data, i.e. the HTTP/3
     * control/QPACK streams, can go out at all), and for the entire
     * lifetime of a connection this module's own scope note excludes it
     * from needing one (a plain L4-only future stream_listen-style
     * connection has no reason to ever get one). */
    nghttp3_conn *http3_conn;
    bool goaway_queued;
    /* M-3: per-connection Rapid-Reset / stream-rate abuse window and
     * client-initiated bidi stream credit accounting. */
    uint64_t h3_abuse_window_sec;
    bool h3_abuse_window_active;
    unsigned h3_streams_opened_this_second;
    unsigned h3_resets_received_this_second;
    uint64_t highest_remote_bidi_stream_seq;
    uint64_t bidi_streams_credited_total;
    uint64_t max_bidi_streams;
    int64_t last_counted_reset_stream_id;
    /* RT-168: tracks DATA bytes already credited to connection-level flow
     * control inside the active nghttp3_conn_read_stream() call so a
     * per-stream NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING recovery credits
     * exactly the un-credited framing remainder without over-crediting. */
    int64_t active_read_stream_id;
    size_t active_read_credited;
    uint64_t pending_app_close_error;
    const char *pending_app_close_reason;
    bool has_pending_immediate_dispatch;
    /* Cycle1831 -- Shadow QPACK decoder. libnghttp3 1.9.0 has no
     * invalid-header callback (the HTTP/2 side registers libnghttp2's
     * on_invalid_header via magnus_h2_on_invalid_header(), src/magnus.c),
     * and silently drops an RFC 9114 4.2 / RFC 9110 5.5-invalid regular
     * field with NGHTTP3_ERR_REMOVE_HTTP_HEADER before
     * magnus_quic_http_recv_header() runs. `shadow_qdec` is a SECOND,
     * independent QPACK decoder -- the very same decoder implementation
     * libnghttp3 uses internally, reached through its public
     * nghttp3_qpack_decoder_* API -- fed the same wire bytes in the same
     * order from magnus_quic_recv_stream_data(), so the dropped fields
     * can be observed at full fidelity (static table, dynamic table and
     * Huffman included) without reimplementing QPACK. See
     * magnus_quic_shadow_feed_request() for the full contract.
     *
     * `shadow_qenc_stream_id` is the peer's QPACK encoder stream (RFC
     * 9114 6.2.1 type 0x02) once its stream-type varint has been read,
     * -1 before that: its instructions must be mirrored into
     * `shadow_qdec` or a dynamic-table reference in a later field
     * section would not decode. `shadow_uni_pending[]` only exists for
     * the pathological case of that one varint being split across QUIC
     * STREAM frames (every remote unidirectional stream's type sits at
     * offset 0, so a slot is claimed only while one is incomplete). It
     * has one slot per unidirectional stream the peer may open at all --
     * see MAGNUS_QUIC_SHADOW_UNI_PENDING, and cycle0031 RT-93 for why a
     * smaller table was a reachable, remotely triggered Real-IP
     * downgrade rather than the unreachable corner it was taken for.
     *
     * `shadow_failed` latches any unexpected Shadow-side failure (OOM, a
     * QPACK error on bytes libnghttp3 itself accepted, decoder-stream
     * overflow). RT-170: an unverifiable field section triggers
     * H3_INTERNAL_ERROR before dispatch. */
    nghttp3_qpack_decoder *shadow_qdec;
    struct magnus_quic_shadow_stream *shadow_streams;
    int64_t shadow_qenc_stream_id;
    bool shadow_failed;
    struct {
        int64_t stream_id;
        uint8_t buf[8];
        uint8_t len;
        uint8_t need;
    } shadow_uni_pending[MAGNUS_QUIC_SHADOW_UNI_PENDING];
} magnus_quic_connection_t;

/* One HTTP/3 request stream. Deliberately not pooled/bounded the way
 * magnus_quic_connections[]/magnus_quic_cids[] are: nghttp3 itself
 * already bounds concurrent streams per connection via
 * initial_max_streams_bidi (see magnus_quic_accept_new()), so a second,
 * independent bound here would only duplicate that enforcement --
 * malloc/free per stream matches struct magnus_h2_stream's own approach
 * in magnus.c for the exact same reason. */
enum compress_job { IDLE, STATIC_ONE, STATIC_STEP, PROXY_ONE, PROXY_STEP };
typedef struct quic_stream {
    TAILQ_ENTRY(quic_stream) active, pending;
    magnus_quic_connection_t *owner;
    enum compress_job job;
    struct stat metadata;
    bool paused, capture_slot, stopped;
    /* cycle0031 RT-147: `paused` means "this stream's upstream fd is
     * deliberately not armed in epoll right now" and is what every
     * detach/pool/teardown site below consults before calling
     * magnus_ep_detach(). It covers two different waits, which the
     * upstream READ TIMEOUT must tell apart:
     *
     *   - a CPU wait (magnus_quic_schedule_proxy_step(): the stream is
     *     queued for a compression step), where the upstream is not
     *     being read because *we* are busy, so charging it a read
     *     timeout would be charging the upstream for our own latency;
     *   - an ACK wait (the backpressure gate at the top of
     *     magnus_quic_proxy_stream_response()), where the upstream is
     *     not being read because the CLIENT has not acknowledged the
     *     one chunk already handed to nghttp3.
     *
     * `ack_paused` marks the second case only, so
     * magnus_quic_proxy_tick() keeps sweeping such a stream exactly as
     * it did while the fd was still armed -- see that function and
     * magnus_quic_proxy_pause_for_ack() for why the fd is disarmed at
     * all (a level-triggered EPOLLIN on an upstream that still has
     * readable bytes otherwise wakes the reactor on every single turn
     * for as long as the client is the slower side). */
    bool ack_paused;
    bool credit_extended, reset_counted, server_reset;
    int64_t stream_id;
    /* :method/:path/:authority captured into .method/.target/.host,
     * every ordinary header into .headers[] -- exactly the shape
     * magnus_h2_on_header() already builds for HTTP/2's own
     * stream->parsed (magnus.c), reused verbatim here (not a QUIC-local
     * near-copy) specifically so magnus_route_matches() (roadmap 4f:
     * host/path-prefix/method/header/header_prefix/cookie/query/
     * source-CIDR route matching) and magnus_encoding_select() both
     * work identically regardless of which protocol a request arrived
     * over. See magnus_quic_http_recv_header()'s own comment for the
     * capture side. */
    magnus_http_request_t parsed;
    /* Real IP (roadmap 2b, extended to HTTP/3 here): this stream's own
     * resolved client address, the h3 analogue of struct
     * magnus_h2_stream's own identically-named field (see that
     * struct's own comment for why a *per-stream* field, not an
     * in-place overwrite of the connection's own raw peer address the
     * way HTTP/1.1 safely can -- a QUIC connection multiplexes many
     * concurrent streams exactly like h2 does, so a shared field could
     * race between two sibling streams' own dispatch). Defaults to the
     * connection's own raw QUIC peer address (magnus_quic_client_ip());
     * magnus_quic_http_dispatch() overwrites it with a Forwarded/
     * X-Forwarded-For-resolved value only when that raw peer address
     * itself is in trusted_proxies -- never resolved from (or trusted
     * because of) anything already-resolved, so a forged header from an
     * untrusted hop can never borrow a trusted hop's own standing.
     * PROXY protocol v1/v2 has no QUIC analogue (no raw preamble
     * concept once ngtcp2/nghttp3 have already framed a stream's
     * headers) and stays out of scope here -- Forwarded/X-Forwarded-For
     * are ordinary HTTP header fields, parsed identically regardless of
     * which protocol carried them, so this needed no new QUIC-specific
     * mechanism at all, only wiring the existing one in.
     *
     * cycle2231: family-tagged (src/magnus_ipaddr.h) like every other
     * client identity in the engine. Both native IPv6 peers and IPv6 hops
     * forwarded by a trusted L7 proxy are supported. For example, a proxy
     * speaking HTTP/3 to this server and forwarding
     * `for="[2001:db8::1]"` has that hop adopted here
     * (magnus_realip_resolve_headers()), exactly as on HTTP/1.1 and
     * HTTP/2. The field was already the right type for it. */
    magnus_client_ip_t effective_client_address;
    /* cycle0431: this request carried a `Forwarded` field that resolved
     * no hop at all, so 2.45.0's fail-closed rule left it attributed to
     * the proxy rather than to a client (see
     * magnus_realip_resolve_headers_observed(), src/magnus_realip.h).
     * Doubles as the per-request count latch and as what the access
     * log's `forwarded_unresolved=1` field is rendered from. */
    bool forwarded_unresolved;
    bool allow_relay_methods;
    bool head_only;
    bool request_body_received;
    /* Cycle0431 (17-round risk 4): a `content-length` request field with a
     * strictly positive value was present in this stream's own field
     * section -- enough, on GET/HEAD, to reject at the *header* stage
     * (magnus_quic_http_end_headers()) without waiting for a single DATA
     * byte, exactly the way HTTP/1.1's magnus_http_parse() already does.
     * Captured in magnus_quic_http_recv_header(). */
    bool content_length_declared;
    /* Cycle0431 (17-round risk 2): this stream's REQUEST read side was
     * aborted by the server itself (RFC 9114 4.1 "abort reading the
     * request", i.e. QUIC STOP_SENDING with H3_NO_ERROR) after its final
     * response was already submitted. Distinct from `server_reset`, which
     * additionally means "no credit may ever be replenished for this
     * stream": a read abort is the server's own deliberate end to a
     * request/response exchange it DID answer, so the peer's RESET_STREAM
     * answering our STOP_SENDING must neither be charged to the client's
     * Rapid-Reset budget nor cost it a bidi stream credit. See
     * magnus_quic_abort_request_read() and magnus_quic_stream_close(). */
    bool request_read_aborted;
    bool pending_immediate_dispatch;
    bool pending_abort_read;
    bool method_overflow;
    bool path_overflow;
    bool bad_request;
    /* Cycle1031 H-2: more than MAGNUS_HTTP_MAX_HEADERS fields on this
     * stream, or a combined Cookie/X-Forwarded-For/Forwarded value that
     * outgrew its buffer -- answered 431 by magnus_quic_http_dispatch(),
     * exactly as HTTP/1.1 and HTTP/2 do. QPACK, like HPACK, gives HTTP/3
     * no equivalent of HTTP/1.1's MAGNUS_INPUT_LIMIT to bound field count
     * for it. */
    bool headers_overflow;
    bool dispatched;
    bool logged;
    /* Cycle1631: MAGNUS_PHASE_RESPONSE has already been attempted for
     * this stream (`_done`), and whether it blocked (`_blocked`).
     * HTTP/3 rebuilds the protocol-independent magnus_request_t view
     * per call exactly like HTTP/2 does, so the latch
     * magnus_phase_admit_once() keeps inside that struct cannot survive
     * between calls -- these two flags are the per-stream latch
     * instead, read and written only by magnus_quic_submit_response().
     * See struct magnus_h2_stream's identical pair in src/magnus.c. */
    bool phase_response_done;
    bool phase_response_blocked;
    uint64_t started_ms;
    char request_id[33];
    magnus_retry_after_t retry_after;
    /* The whole file, mmap()ed once at dispatch and handed to nghttp3
     * as a single vec (magnus_quic_http_read_file()) rather than
     * pread() in chunks -- found the hard way, not by review: a
     * chunked-pread version that advanced its own read offset inside
     * the read_data callback silently skipped/reordered bytes, because
     * nghttp3_conn_writev_stream() can call read_data again for the
     * same stream before a previous chunk has actually finished being
     * written onto the wire (observed directly: a second call arrived
     * having only flushed 645 of a first 16384-byte chunk), and that
     * callback has no way to know how much of what it last returned
     * was actually consumed -- only nghttp3_conn_add_write_offset()
     * (which magnus_quic_flush() already calls) knows that. One mmap
     * spanning the whole file sidesteps the question entirely: the
     * same immutable memory stays valid and correct regardless of how
     * many times or in what order nghttp3 asks for it, matching the
     * static-file path of the reference implementation this stack was
     * verified against (docs/phase4-spike-results.md) exactly. */
    void *mmap_base;
    size_t mmap_length;
    /* cycle2031 RT-129: which window of mmap_base this response's body
     * actually is, for a 206 Partial Content. mmap_base/mmap_length stay
     * exactly what they have always been -- the allocation to munmap()
     * or free() on cleanup -- because a byte range cannot be expressed
     * by moving them: mmap(2) wants a page-aligned offset and munmap(2)
     * wants the original base. `body_window == 0` means "to the end of
     * mmap_length", which is every non-range response (the struct is
     * zeroed at birth, so no existing path sets either field). */
    size_t body_offset;
    size_t body_window;
    /* /healthz and /metrics (roadmap 4c) reuse mmap_base/mmap_length as
     * a generic "response body pointer + length" rather than adding a
     * second pair of fields -- their body is a small malloc()ed copy
     * (magnus_build_metrics() writes into a stack buffer that does not
     * outlive the dispatch call, so it must be copied somewhere that
     * does), not a file mapping, so this flag is what
     * magnus_quic_http_stream_free() checks to call free() instead of
     * munmap() on cleanup. */
    bool body_is_malloc;
    /* Proxy dispatch (roadmap 4d; retry-on-connect-failure 4g, session
     * affinity 4h, response caching 4i, upstream connection pooling 4j
     * all layered on afterward). */
    bool is_proxy;
    int upstream_fd;
    SSL *upstream_tls;
    bool upstream_tls_handshaking;
    bool upstream_connected;
    size_t endpoint_index;
    bool cluster_endpoint_counted;
    /* How many total connect attempts this stream has made so far
     * (the original plus any retries) -- roadmap 4g, the h3 analogue of
     * magnus_h2_stream's own `attempt` field, bounded by
     * MAGNUS_QUIC_PROXY_MAX_ATTEMPTS the same way. */
    int attempt;
    /* Session affinity (roadmap 4h) -- the h3 analogue of
     * struct magnus_h2_stream's own identically-named pair. `affinity_key`
     * is filled in by magnus_encode_affinity_cookie() the moment a fresh
     * (non-sticky, or deviated-from-sticky) endpoint is actually
     * selected -- not up front -- since a retry (roadmap 4g) can still
     * change which endpoint the client should be pinned to after the
     * first attempt. `issue_affinity_cookie` is what
     * magnus_quic_proxy_receive_headers() checks to decide whether to
     * pass a non-NULL affinity_key through to
     * magnus_proxy_sanitize_response_headers() (its own existing
     * parameter, unused by roadmap 4d/4f/4g -- always passed NULL until
     * now), the same shared Set-Cookie-emission code path HTTP/1.1's
     * own proxy dispatch and magnus_h2_proxy_receive_headers() already
     * use. */
    bool issue_affinity_cookie;
    char affinity_key[64];
    /* Reverse-proxy cache (roadmap 4i for HTTP/3) -- the h3 analogue of
     * struct magnus_h2_stream's own identically-named fields, see
     * magnus_h2_proxy_start()'s and magnus_h2_proxy_receive_headers()'s
     * own comments for the full rationale behind each one. `cache_enabled`
     * is this stream's own copy of the matched route's `cache_enabled`
     * (roadmap 4f) -- action=proxy without cache=on never touches any of
     * the rest of this. `cache_host`/`cache_target` hold the canonical
     * lookup/store key produced once by magnus_cache_normalize_key()
     * (ASCII-lowercased host with port preserved; path normalized via
     * magnus_http_normalize_target() with single-pass percent-decoding
     * and verbatim query string). `cache_revalidating` plus the two validator fields
     * are set only when a stale-but-still-useful entry was found, driving
     * the conditional GET (If-None-Match/If-Modified-Since) built into
     * the outbound proxy_request. `cache_this_response_cacheable` is
     * decided once headers are known (roadmap 2d-1's own precedent);
     * `cache_pending_headers`/`cache_response_etag`/
     * `cache_response_last_modified` are what magnus_cache_store()
     * eventually gets, `cache_capture`/`cache_capture_length`/
     * `cache_capture_capacity`/`cache_capture_overflowed` the growable
     * body buffer magnus_quic_proxy_cache_capture() fills as the
     * response streams in. */
    bool cache_enabled;
    bool cache_invalidate;
    bool cache_revalidating;
    bool cache_miss_pending;
    char cache_host[256];
    char cache_target[256];
    char cache_validator_etag[128];
    char cache_validator_last_modified[64];
    bool cache_this_response_cacheable;
    magnus_cache_freshness_t cache_freshness;
    char cache_pending_headers[MAGNUS_QUIC_PROXY_SANITIZED_LIMIT];
    size_t cache_pending_headers_length;
    char cache_response_etag[128];
    char cache_response_last_modified[64];
    char *cache_capture;
    size_t cache_capture_length;
    size_t cache_capture_capacity;
    bool cache_capture_overflowed;
    /* Proxy dispatch response compression, HTTP/3 (roadmap 2a-4) -- the
     * h3 analogue of struct magnus_h2_stream's own identically-purposed
     * fields (see that struct's own comment for the full rationale of
     * why compression needs its own deferred-submission gate, unlike
     * cache_capture's pure side observation). No proxy_accept_gzip
     * field needed here either, for the identical h2 reason: this
     * stream's own persistent stream->parsed survives for the whole
     * stream's lifetime. Unlike h2's stream->io_buffer, though, this
     * *does* need its own dedicated capture buffer rather than reusing
     * body_chunk directly -- body_chunk is a single, ACK-gated,
     * one-shot-per-network-chunk allocation (see its own comment just
     * below), not a growable append target the way accumulating a
     * whole response body before compression needs; only once
     * compression completes does the result become a single fresh
     * body_chunk allocation, going through that exact same existing
     * lifecycle unchanged. */
    bool compress_pending;
    /* Roadmap 2a-5: which encoding (gzip or zstd) was negotiated for
     * this stream -- the h3 analogue of struct magnus_h2_stream's own
     * identically-purposed compress_encoding field; see that struct's
     * own comment. Only meaningful when compress_pending is true. */
    magnus_encoding_t compress_encoding;
    char *compress_capture;
    size_t compress_capture_length;
    size_t compress_capture_capacity;
    char compress_raw_headers[MAGNUS_QUIC_PROXY_HEADER_LIMIT + 1];
    size_t compress_raw_headers_length;
    /* Streaming compression, HTTP/3 static files past
     * MAGNUS_COMPRESSION_MAX_SIZE (roadmap 2a-9) -- the h3 analogue of
     * struct magnus_h2_stream's own 2a-8 fields, distinct from proxy
     * dispatch compression's compress_pending/compress_encoding/
     * compress_capture above (different feature, different lifecycle).
     * Unlike h1/h2, this needs its own dedicated file_fd/file_offset --
     * the static-file dispatch's existing mmap_base/mmap_length pair
     * (reused across the plain-relay and one-shot-compressed cases,
     * see their own comment) maps the *whole* file at dispatch time,
     * which is exactly the buffer-then-compress shape too large a file
     * cannot use; this path never mmaps, reading the file in bounded
     * chunks via pread() instead, so it needs a persistent fd of its
     * own. No dedicated output buffer either: unlike HTTP/1.1's write
     * loop (which owns its socket writes outright) or even HTTP/2's
     * read_callback (which nghttp2 hands a reusable buffer to fill),
     * nghttp3's own read_data contract requires each offered chunk to
     * be its own fresh, independently-freed allocation, valid until the
     * peer actually acknowledges it (see body_chunk's own comment above
     * for the full rationale, already learned the hard way for proxy
     * dispatch) -- magnus_quic_http_read_stream_compressed() therefore
     * reuses body_chunk/body_chunk_length/body_chunk_offered/
     * body_chunk_end_offset/body_offered_total/body_acked_total/
     * nghttp3_wants_resume directly, the exact same fields and the
     * exact same one-chunk-in-flight-at-a-time discipline the proxy
     * path already established, rather than a second near-identical
     * field set: safe because exactly one of is_proxy or
     * stream_compress-non-NULL is ever true for a given stream. */
    magnus_stream_compressor_t *stream_compress;
    int file_fd;
    off_t file_offset;
    unsigned char *stream_compress_inbuf;
    size_t stream_compress_inbuf_length;
    size_t stream_compress_inbuf_sent;
    bool stream_compress_input_eof;
    /* Streaming proxy dispatch response compression, HTTP/3 (roadmap
     * 2a-12) -- the h3 analogue of magnus_h2_stream's own 2a-11 fields,
     * distinct from both compress_pending/compress_capture above (the
     * buffer-then-compress path) and stream_compress/stream_compress_
     * inbuf just above (2a-9's own static-file streaming -- different
     * feature, different lifecycle). Unlike either h1 (which reuses
     * connection->proxy_buffer directly as the compressor's input
     * queue) or h2 (which repurposes stream->io_buffer as the
     * compressed *output* queue its own pre-existing pull callback
     * already drains), h3's own body_chunk/body_chunk_length/
     * body_chunk_offered/body_chunk_end_offset/body_offered_total/
     * body_acked_total/nghttp3_wants_resume fields are reused directly
     * for the compressed output instead -- the exact same ACK-gated,
     * one-fresh-allocation-per-chunk discipline both the plain proxy
     * relay and 2a-9's own static-file streaming already established,
     * safe because exactly one of plain-relay, buffer-then-compress, or
     * this streaming mode is ever active for a given proxy stream. Raw,
     * not-yet-compressed bytes recv() delivers get their own home
     * instead, proxy_stream_compress_inbuf, since they can no longer
     * share body_chunk with the compressed output. proxy_stream_
     * compressing persists even after proxy_stream_compress itself
     * becomes NULL (compression finished, but the final body_chunk may
     * still be draining/un-acked) -- magnus_quic_http_acked_stream_
     * data()'s own retry routing needs to keep telling this stream
     * apart from an ordinary plain-relay one for as long as it lives,
     * not just while a compressor handle happens to still be open. */
    bool proxy_stream_compressing;
    magnus_stream_compressor_t *proxy_stream_compress;
    unsigned char *proxy_stream_compress_inbuf;
    size_t proxy_stream_compress_inbuf_length;
    size_t proxy_stream_compress_inbuf_sent;
    /* Steady (CLOCK_MONOTONIC) seconds -- magnus_quic_steady_seconds(),
     * never time(NULL). The proxy connect and read deadlines
     * magnus_quic_proxy_tick() enforces are measured against these. */
    int64_t connect_started;
    int64_t last_activity;
    char *proxy_request;
    size_t proxy_request_length;
    size_t proxy_request_sent;
    bool upstream_headers_sent;
    /* Accumulates the upstream's raw status-line+header block (may
     * arrive split across several recv() calls) until the terminating
     * blank line is found -- separate from the body-streaming buffer
     * below because the two have different growth/backpressure needs
     * (this one only ever needs to hold up to MAGNUS_QUIC_PROXY_HEADER_LIMIT
     * once, the body buffer refills indefinitely). */
    char *header_buffer;
    magnus_chunks_t chunks;
    size_t header_accum;
    unsigned interim_count;
    bool headers_received;
    bool response_headers_submitted;
    bool has_response_length;
    size_t response_length;
    size_t response_received;
    /* Whether the *upstream* connection this response came in on may be
     * pooled for reuse (roadmap 4j) -- has_content_length, and the
     * upstream did not itself send Connection: close (see
     * magnus_proxy_response_info_t's own doc comment in
     * src/magnus_proxy.h). `upstream_requests_served` is how many
     * requests this fd has already answered before this one -- checked
     * against MAGNUS_POOL_MAX_REQUESTS_PER_CONNECTION (magnus.c-internal)
     * by magnus_pool_checkin() itself, not read directly here; this
     * stream only carries it from checkout to checkin. */
    bool upstream_poolable;
    unsigned upstream_requests_served;
    unsigned upstream_limit;
    bool upstream_eof;
    bool response_complete;
    /* One chunk in flight at a time -- NOT the same shape as
     * magnus_h2_read_io_buffer()'s single reused buffer, and
     * deliberately so: found the hard way, not by review, that
     * reusing one buffer here corrupts a real proxied response under
     * real QUIC flow-control backpressure. nghttp3's own documented
     * contract for nghttp3_read_data_callback is stricter than
     * nghttp2's: the memory a read_data call hands off "must [stay
     * retained] until they are safe to free... notified by
     * nghttp3_acked_stream_data" -- i.e. until the *peer has
     * acknowledged* that stream data, not merely until
     * ngtcp2_conn_writev_stream() has copied it into a packet (nghttp2's
     * own read_callback model guarantees that synchronously within one
     * call; nghttp3's does not, since ngtcp2 itself may hold onto the
     * exact vec pointer for retransmission until acked). Marking a
     * chunk "safe to reuse" the moment read_data merely *handed it to
     * nghttp3* (this file's own first version) let
     * magnus_quic_proxy_stream_response() overwrite it with fresh
     * recv() bytes while ngtcp2 could still be holding it unacked under
     * flow control -- reproduced directly with a 220 KB streamed
     * response through a small stream flow-control window: two lines
     * spliced together mid-word, total length still correct. Each
     * recv() now gets its own fresh allocation instead of reusing one
     * buffer, freed only once magnus_quic_proxy_acked() below confirms
     * the peer has actually acknowledged it -- the same "just don't
     * reuse memory before its real lifetime ends" fix roadmap 4b's own
     * mmap change made for the static-file path, adapted here for
     * memory that (unlike an mmap'd file) genuinely does need to be
     * freed once, not held for the whole stream's life. */
    uint8_t *body_chunk;
    size_t body_chunk_length;
    bool body_chunk_offered;
    uint64_t body_chunk_end_offset;
    uint64_t body_offered_total;
    uint64_t body_acked_total;
    /* True after magnus_quic_proxy_read_body() last returned
     * NGHTTP3_ERR_WOULDBLOCK (nothing buffered, response not complete
     * yet) -- magnus_quic_proxy_stream_response() calls
     * nghttp3_conn_resume_stream() the next time it actually offers a
     * new chunk, exactly once per such wait, per nghttp3's own
     * documented contract for that error code. */
    bool nghttp3_wants_resume;
} magnus_quic_stream_t;

typedef struct {
    bool in_use;
    uint8_t data[NGTCP2_MAX_CIDLEN];
    size_t datalen;
    int slot;
} magnus_quic_cid_entry_t;

static magnus_quic_connection_t
    magnus_quic_connections[MAGNUS_QUIC_MAX_CONNECTIONS_CEILING];
static magnus_quic_cid_entry_t magnus_quic_cids[MAGNUS_QUIC_MAX_CIDS];
/* Runtime-effective budget -- see magnus_quic_configure()'s own doc
 * comment in magnus_quic.h. Defaults to _DEFAULT so a caller that never
 * calls magnus_quic_configure() at all (every test binary that links
 * this module directly, for one) still gets this codebase's
 * pre-relaxation fixed behavior unchanged. */
static size_t magnus_quic_max_connections_effective =
    MAGNUS_QUIC_MAX_CONNECTIONS_DEFAULT;

void
magnus_quic_configure(size_t max_connections)
{
    magnus_quic_max_connections_effective = max_connections == 0 ? 1
        : (max_connections > MAGNUS_QUIC_MAX_CONNECTIONS_CEILING
           ? MAGNUS_QUIC_MAX_CONNECTIONS_CEILING : max_connections);
}
static SSL_CTX *magnus_quic_ssl_ctx;
static uint8_t magnus_quic_static_secret[32];
static bool magnus_quic_initialized;
/* Indexed by fd -- see MAGNUS_MAX_FDS's own comment. Each entry's
 * magnus_quic_connection_t* lets an upstream fd event find its way back
 * to the QUIC connection whose flush()/writev_stream() calls actually
 * push the response onward, without needing a reverse map from stream
 * back to connection (magnus_quic_stream_t itself carries none). */
static magnus_quic_stream_t *magnus_quic_upstream_owner[MAGNUS_MAX_FDS];
static magnus_quic_connection_t *magnus_quic_upstream_connection[MAGNUS_MAX_FDS];
/* See magnus_quic_create_listener()'s own comment on why this is
 * cached rather than threaded through as a parameter everywhere. */
static int magnus_quic_listener_fd = -1;
/* Roadmap 4k: incremented once per Retry packet actually sent (see
 * magnus_quic_send_retry()) -- the only externally-observable proof
 * that address validation is happening at all, since a Retry produces
 * no connection state of its own to otherwise point to. Exposed to
 * magnus_build_metrics() (magnus.c) via magnus_quic_retry_total()
 * below, the same "static counter + one-line getter" shape
 * magnus_quic_handle_upstream_event()'s own cross-TU boundary already
 * uses. Not reset by magnus_quic_shutdown() -- a lifetime total,
 * matching every other *_total counter magnus_build_metrics() reports. */
static unsigned long long magnus_quic_retry_total_count;
/* Roadmap 4l: incremented once per successful path validation --
 * see magnus_quic_path_validation()'s own comment. Same shape as
 * magnus_quic_retry_total_count immediately above (static counter +
 * one-line getter, magnus_quic_migration_total() below, crossing into
 * magnus_build_metrics() in magnus.c). */
static unsigned long long magnus_quic_migration_total_count;

/* --- small helpers ------------------------------------------------- */

static ngtcp2_tstamp
magnus_quic_timestamp(void)
{
    struct timespec ts = {0, 0};
    /* ngtcp2 only needs a monotonically increasing nanosecond counter
     * for its own internal RTT/timer math -- it never has to correlate
     * with wall-clock time, so CLOCK_MONOTONIC (not CLOCK_REALTIME) is
     * the right source, same reasoning as magnusd_wait_healthy()'s own
     * clock_gettime(CLOCK_MONOTONIC) fix (see feedback_* on that bug in
     * this project's history: fake/coarse pacing loops around real
     * timers are exactly the class of bug this avoids). */
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { }
    return (ngtcp2_tstamp) ts.tv_sec * NGTCP2_SECONDS + (ngtcp2_tstamp) ts.tv_nsec;
}

/* --- the one steady clock every duration/deadline in this file reads ---
 *
 * cycle1031: the HTTP/3 data plane measures every *interval* on
 * CLOCK_MONOTONIC, never on time(NULL). Each of the three deadlines
 * this file owns was a wall-clock interval until this cycle, and each
 * had both failure modes a clock step produces:
 *
 *   - stream->connect_started / MAGNUS_QUIC_PROXY_CONNECT_TIMEOUT_
 *     SECONDS and stream->last_activity / MAGNUS_QUIC_PROXY_READ_
 *     TIMEOUT_SECONDS (magnus_quic_proxy_tick()): a +5 s forward step
 *     -- a routine ntpd correction after drift, or any `date -s` --
 *     504s every in-flight H3 proxy request on the box at once,
 *     including ones issued microseconds earlier; a backward step
 *     parks a hung upstream attempt past its budget, holding the
 *     stream, its upstream fd and its magnus_quic_upstream_owner[]
 *     slot for the length of the step.
 *   - connection->last_activity / MAGNUS_QUIC_STALE_SECONDS
 *     (magnus_quic_tick()): a -1 h step defers the 120 s stale
 *     backstop for an hour, so a connection that outlived its own
 *     ngtcp2 expiry (the case the backstop exists for) camps on a
 *     connection-table slot that much longer.
 *
 * Both are reachable without any privilege on the gateway itself --
 * the clock belongs to the host, not to magnus -- so they are
 * correctness and availability properties, not operator error. This
 * delegates to the cell helpers (src/magnus_cell.h) rather than
 * opening a third clock_gettime() call site for seconds: magnus.c's
 * own magnus_steady_seconds()/magnus_steady_elapsed() are `static`
 * to that translation unit, and these are the same two functions
 * they themselves call. `make test` greps this file for time(NULL)
 * to keep it that way.
 *
 * Already monotonic, and deliberately left alone:
 *   - magnus_quic_timestamp() above (ngtcp2/nghttp3 tstamps: RTT, PTO,
 *     the QUIC idle timeout, Retry token lifetime) and the H3 abuse
 *     window derived from it (magnus_quic_abuse_window_refresh());
 *   - magnus_now_ms_local() below (latency, cluster/affinity state);
 *   - magnus_cache_now_ms() (response cache freshness).
 * Nothing in this file prints a date, so no wall-clock reader is left
 * here at all; the gateway's human-readable timestamps (access log,
 * magnusd audit log) and HTTP Date/Expires handling live in magnus.c,
 * magnusd.c and magnus_cache.c, and stay on the wall clock on purpose. */
static int64_t
magnus_quic_steady_seconds(void)
{
    return magnus_cell_now_seconds();
}

/* A millisecond-resolution monotonic clock reading, same source and
 * shape as magnus.c's own (`static`) magnus_now_ms() -- kept as a
 * separate, un-exported local helper rather than one more symbol
 * threaded across src/magnus_static.h, since magnus_cluster_select()/
 * magnus_cluster_result() (roadmap 4d) only need *a* reasonable
 * monotonic ms clock, not the identical one magnus.c's own proxy path
 * happens to use -- same reasoning as MAGNUS_METRICS_BUFFER's own
 * local redefinition. */
static uint64_t
magnus_now_ms_local(void)
{
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { }
    return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}

/* `connection->remote_addr` as a family-tagged client identity
 * (src/magnus_ipaddr.h) -- fed to magnus_cluster_select() (endpoint
 * selection), MAGNUS_ROUTE_MATCH_SOURCE_CIDR route conditions (roadmap
 * 4f), rate limiting, the AUTH view and the access log alike, the one
 * place this cast lives rather than repeated at each of its own several
 * call sites.
 *
 * Both families are possible. The previous "anything that is not AF_INET is
 * 0.0.0.0" fallback was not a neutral placeholder but an *address* --
 * one that falls inside a `0.0.0.0/0` trusted_proxies or `source_cidr`
 * prefix, and one every such peer would share as a rate-limit bucket.
 * Reporting the real IPv6 address instead means an IPv6 QUIC peer, on
 * the day this listener can have one, is untrusted-by-construction and
 * individually keyed without a second audit. A genuinely unknown family
 * (neither AF_INET nor AF_INET6, which cannot happen on a bound UDP
 * socket) still answers 0.0.0.0; there is nothing truer to say. */
static magnus_client_ip_t
magnus_quic_client_ip(const magnus_quic_connection_t *connection)
{
    struct in_addr client_ip;
    if (connection->remote_addr.ss_family == AF_INET)
        return magnus_client_ip_from_v4(
            ((const struct sockaddr_in *) &connection->remote_addr)->sin_addr);
    if (connection->remote_addr.ss_family == AF_INET6)
        return magnus_client_ip_from_v6(
            &((const struct sockaddr_in6 *) &connection->remote_addr)->sin6_addr);
    client_ip.s_addr = 0;
    return magnus_client_ip_from_v4(client_ip);
}

static int
magnus_quic_cid_find(const uint8_t *data, size_t datalen)
{
    size_t index;
    for (index = 0; index < MAGNUS_QUIC_MAX_CIDS; index++) {
        if (!magnus_quic_cids[index].in_use) continue;
        if (magnus_quic_cids[index].datalen == datalen
            && memcmp(magnus_quic_cids[index].data, data, datalen) == 0)
            return magnus_quic_cids[index].slot;
    }
    return -1;
}

static bool
magnus_quic_cid_register(const uint8_t *data, size_t datalen, int slot)
{
    size_t index;
    for (index = 0; index < MAGNUS_QUIC_MAX_CIDS; index++) {
        if (magnus_quic_cids[index].in_use) continue;
        magnus_quic_cids[index].in_use = true;
        memcpy(magnus_quic_cids[index].data, data, datalen);
        magnus_quic_cids[index].datalen = datalen;
        magnus_quic_cids[index].slot = slot;
        return true;
    }
    return false;
}

static void
magnus_quic_cid_remove(const uint8_t *data, size_t datalen)
{
    size_t index;
    for (index = 0; index < MAGNUS_QUIC_MAX_CIDS; index++) {
        if (!magnus_quic_cids[index].in_use) continue;
        if (magnus_quic_cids[index].datalen == datalen
            && memcmp(magnus_quic_cids[index].data, data, datalen) == 0) {
            magnus_quic_cids[index].in_use = false;
            return;
        }
    }
}

static void
magnus_quic_cid_remove_slot(int slot)
{
    size_t index;
    for (index = 0; index < MAGNUS_QUIC_MAX_CIDS; index++) {
        if (magnus_quic_cids[index].in_use
            && magnus_quic_cids[index].slot == slot)
            magnus_quic_cids[index].in_use = false;
    }
}

static int
magnus_quic_slot_alloc(void)
{
    int index;
    for (index = 0; index < (int)magnus_quic_max_connections_effective; index++) {
        if (!magnus_quic_connections[index].in_use) return index;
    }
    return -1;
}

/* Forward declarations -- all defined with the rest of proxy dispatch
 * (roadmap 4d) further down; magnus_quic_http_stream_free(),
 * magnus_quic_tick(), magnus_quic_proxy_fail() (roadmap 4g's own
 * retry-on-connect-failure), and magnus_quic_proxy_receive_headers()
 * (roadmap 4i's own cache-revalidation branch, and 2a-12's own
 * synchronous first call into magnus_quic_proxy_stream_compress_
 * response() for a streaming-compress stream's initial leftover chunk)
 * below all need one ahead of that point in file order. */
static void magnus_quic_proxy_teardown_upstream(magnus_quic_stream_t *stream);
static void magnus_quic_proxy_tick(int64_t steady_now);
static void magnus_quic_schedule_proxy_step(
    magnus_quic_connection_t *connection, magnus_quic_stream_t *stream);
static void magnus_quic_flush(int listener_fd, int slot);
static int magnus_quic_proxy_connect_endpoint(
    magnus_quic_connection_t *connection, magnus_quic_stream_t *stream,
    size_t endpoint_index, bool allow_pool);
static void magnus_quic_submit_cached_response(
    magnus_quic_connection_t *connection, magnus_quic_stream_t *stream,
    magnus_cache_entry_t *entry, const char *x_cache_value);

static TAILQ_HEAD(, quic_connection) runnable = TAILQ_HEAD_INITIALIZER(runnable);
/* Limit retained file descriptors and one-shot captures separately. */
enum { GLOBAL_LIMIT = 64, CONNECTION_LIMIT = 16 };
static unsigned open_files, captures, dispatches;

bool magnus_quic_work_pending(void)
{
    return !TAILQ_EMPTY(&runnable);
}

static void enqueue(magnus_quic_stream_t *stream, enum compress_job job)
{
    magnus_quic_connection_t *c = stream->owner;
    if (stream->job != IDLE || stream->stopped) return;
    if (TAILQ_EMPTY(&c->ready)) TAILQ_INSERT_TAIL(&runnable, c, link);
    TAILQ_INSERT_TAIL(&c->ready, stream, pending);
    stream->job = job;
}

static void dequeue(magnus_quic_stream_t *stream)
{
    magnus_quic_connection_t *c = stream->owner;
    if (stream->job == IDLE) return;
    TAILQ_REMOVE(&c->ready, stream, pending);
    if (TAILQ_EMPTY(&c->ready)) TAILQ_REMOVE(&runnable, c, link);
    stream->job = IDLE;
}

static void release_capture(magnus_quic_stream_t *stream)
{
    if (stream->capture_slot) {
        stream->capture_slot = false;
        stream->owner->captures--;
        captures--;
    }
}

/* --- Cycle1831: HTTP/3 Shadow QPACK invalid-header observation ------
 *
 * WHY THIS EXISTS. HTTP/2 closes the "silently dropped Forwarded /
 * X-Forwarded-For field" hole with libnghttp2's own on_invalid_header
 * callback (magnus_h2_on_invalid_header(), src/magnus.c): a regular
 * field libnghttp2 rejects under RFC 9113 8.2.1 (leading/trailing SP or
 * HTAB, OWS-only value, forbidden CTLs such as VT/FF/DEL/NUL/CR/LF) is
 * still reported to the application, which latches
 * `forwarded_seen`/`forwarded_invalid` for `forwarded` and an explicit
 * empty list element for `x-forwarded-for`. Without that, an invalid
 * `Forwarded` vanishes without a trace and Real-IP resolution falls back
 * to a client-controlled `X-Forwarded-For` -- i.e. a client behind a
 * trusted proxy can choose its own identity.
 *
 * libnghttp3 1.9.0 has NO equivalent callback and no setting to disable
 * the drop: nghttp3_http_on_header() returns
 * NGHTTP3_ERR_REMOVE_HTTP_HEADER (-106) for such a field and
 * conn_decode_headers() then skips the recv_header callback entirely and
 * frees the name/value buffers. Up to 2.49.0 that left HTTP/3 with the
 * hole HTTP/2 had closed, recorded as a known boundary in
 * docs/ARCHITECTURE.md. Upstream releases through v1.20.0 add no such
 * callback either, so upgrading does not fix it.
 *
 * WHAT THIS DOES. Rather than reimplement QPACK (a parser differential
 * against the library actually serving the request would be a worse bug
 * than the one being fixed), this uses the SAME decoder libnghttp3 uses
 * internally, reached through the public nghttp3_qpack_decoder_* API
 * that 1.9.0 already exports, as a second "shadow" decoder:
 *
 *   - magnus_quic_recv_stream_data() hands every byte libnghttp3 just
 *     accepted (nghttp3_conn_read_stream() returned >= 0) to
 *     magnus_quic_shadow_observe(), in the same order, BEFORE any
 *     dispatch can run (dispatch is deferred to
 *     magnus_quic_flush_pending_dispatches(), after ngtcp2_conn_read_pkt()
 *     returns 0).
 *   - The peer's QPACK encoder stream (RFC 9114 6.2.1, stream type 0x02)
 *     is mirrored into the shadow decoder with
 *     nghttp3_qpack_decoder_read_encoder(), so dynamic-table references
 *     resolve identically to the real decoder's.
 *   - On a client-initiated bidirectional (request) stream, a minimal
 *     RFC 9114 7.1 frame scanner skips unknown/GREASE frames and decodes
 *     exactly the FIRST HEADERS frame's field section with
 *     nghttp3_qpack_decoder_read_request(). Trailers and DATA are never
 *     touched -- the same request-headers-only scope HTTP/2 gets from
 *     NGHTTP2_HCAT_REQUEST.
 *   - Each decoded field's value is judged by nghttp3_check_header_value(),
 *     the exact predicate nghttp3_http_on_header() itself uses, so
 *     "would libnghttp3 have dropped this?" is answered by libnghttp3.
 *   - magnus_quic_shadow_apply(), called once at the top of
 *     magnus_quic_http_dispatch(), merges the result into the stream's
 *     magnus_http_request_t, producing byte-identical state to what
 *     HTTP/2's on_invalid_header path produces.
 *
 * COST AND SCOPE. The second decode covers the request field section
 * only (never DATA, never trailers): the scanner latches DONE the moment
 * the first HEADERS frame ends, and the per-stream state is freed right
 * there unless something was actually latched. No IPC, no syscall and no
 * blocking work is added to the request path -- it is pure in-process
 * QPACK decoding of bytes already in cache.
 *
 * RT-170: failure to verify the original fields closes the connection
 * with H3_INTERNAL_ERROR before dispatch. Invalid control bytes instead
 * reset only the affected stream with H3_MESSAGE_ERROR.
 *
 * SETTINGS. magnus_quic_setup_http3() advertises
 * SETTINGS_QPACK_BLOCKED_STREAMS = 0 (RFC 9204's own initial value, and
 * nghttp3_settings_default()'s) instead of 100 so a field section can
 * never be decoded out of wire order: with blocked streams allowed, the
 * real decoder could park a section until the encoder stream caught up
 * and replay it later, which the shadow -- a strict single pass over the
 * wire -- could not mirror. Encoders (browsers, curl, nghttp3's own)
 * honour the setting; one that ignores it is failed by libnghttp3 itself
 * with QPACK_DECOMPRESSION_FAILED before the shadow is ever reached. */

/* RFC 9114 7.2.2 HEADERS frame type and 6.2.1 QPACK encoder stream type.
 * libnghttp3 1.9.0 keeps its own copies of both in private headers
 * (lib/nghttp3_frame.h, lib/nghttp3_stream.h), not in nghttp3.h, so the
 * two wire constants this scanner needs are spelled out here rather than
 * reached for through a private include. */
#define MAGNUS_QUIC_H3_FRAME_HEADERS 0x01
#define MAGNUS_QUIC_H3_STREAM_TYPE_QPACK_ENCODER 0x02

enum magnus_quic_shadow_state {
    MAGNUS_QUIC_SHADOW_FRAME_TYPE = 0, /* reading a frame type varint */
    MAGNUS_QUIC_SHADOW_FRAME_LEN,      /* reading a frame length varint */
    MAGNUS_QUIC_SHADOW_HEADERS,        /* inside the first HEADERS payload */
    MAGNUS_QUIC_SHADOW_SKIP,           /* skipping a non-HEADERS payload */
    MAGNUS_QUIC_SHADOW_DONE            /* first field section finished */
};

typedef struct magnus_quic_shadow_stream {
    struct magnus_quic_shadow_stream *next;
    int64_t stream_id;
    nghttp3_qpack_stream_context *sctx;
    uint64_t frame_type;
    uint64_t payload_left;
    uint8_t state;
    uint8_t varint_len;  /* bytes of the in-progress varint collected */
    uint8_t varint_need; /* its total length, from the 2-bit prefix */
    uint8_t varint_buf[8];
    /* An RFC-invalid `forwarded` was dropped on this stream. */
    bool invalid_controls;
    bool forwarded_invalid;
    /* At least one RFC-invalid `x-forwarded-for` was dropped, so `xff`
     * below (not stream->parsed.x_forwarded_for, which is missing those
     * occurrences) is the authoritative chain for this request. */
    bool xff_invalid;
    /* magnus_http_append_list_field()'s own "an occurrence has been
     * joined" state for `xff`, and its overflow verdict (-> 431). */
    bool xff_seen;
    bool xff_overflow;
    /* The full X-Forwarded-For chain in wire order: every valid
     * occurrence verbatim, an empty list element wherever libnghttp3
     * dropped an invalid one. Same buffer size and same join rule as
     * magnus_http_request_t::x_forwarded_for. */
    char xff[MAGNUS_HTTP_FORWARDED_MAX];
} magnus_quic_shadow_stream_t;

/* QUIC varint (RFC 9000 16): the top two bits of the first byte give the
 * encoded length, the remaining 62 bits the value. */
static size_t
magnus_quic_varint_length(uint8_t first_byte)
{
    return (size_t) 1 << (first_byte >> 6);
}

static uint64_t
magnus_quic_varint_value(const uint8_t *buf, size_t length)
{
    uint64_t value = buf[0] & 0x3f;
    for (size_t i = 1; i < length; i++) value = (value << 8) | buf[i];
    return value;
}

/* Empties the shadow decoder's pending decoder-stream output (Section
 * Acknowledgment / Stream Cancellation / Insert Count Increment). Those
 * bytes would go to the peer on a real decoder stream; the real
 * nghttp3_conn already sends its own, so the shadow's copy is discarded
 * -- but it MUST be discarded, because nghttp3 reports
 * NGHTTP3_ERR_QPACK_FATAL once that internal buffer overflows. Called
 * after every nghttp3_qpack_decoder_* call that can append to it. */
static void
magnus_quic_shadow_drain_decoder(magnus_quic_connection_t *connection)
{
    uint8_t stack_scratch[512];
    nghttp3_buf dbuf;
    uint8_t *scratch = stack_scratch;
    size_t pending;

    if (connection->shadow_qdec == NULL) return;
    pending = nghttp3_qpack_decoder_get_decoder_streamlen(
        connection->shadow_qdec);
    if (pending == 0) return;
    if (pending > sizeof(stack_scratch)) {
        scratch = malloc(pending);
        if (scratch == NULL) {
            connection->shadow_failed = true;
            return;
        }
    }
    dbuf.begin = scratch;
    dbuf.pos = scratch;
    dbuf.last = scratch;
    dbuf.end = scratch + (scratch == stack_scratch ? sizeof(stack_scratch)
                                                   : pending);
    nghttp3_qpack_decoder_write_decoder(connection->shadow_qdec, &dbuf);
    if (scratch != stack_scratch) free(scratch);
}

static magnus_quic_shadow_stream_t *
magnus_quic_shadow_find(magnus_quic_connection_t *connection,
                        int64_t stream_id)
{
    magnus_quic_shadow_stream_t *shadow;
    for (shadow = connection->shadow_streams; shadow != NULL;
         shadow = shadow->next) {
        if (shadow->stream_id == stream_id) return shadow;
    }
    return NULL;
}

/* Cleanup is best effort. Never retry close on a possibly reused fd. */
static void
magnus_quic_close_fd_preserve_errno(int fd, const char *context)
{
    int saved_errno = errno;
    if (fd >= 0 && close(fd) != 0) {
        magnus_diag("magnus: %s close failed fd=%d errno=%d\n",
                    context != NULL ? context : "quic fd", fd, errno);
    }
    errno = saved_errno;
}

/* These callbacks must finish cleanup and keep their original result.
 * A positive submit result means the phase handler supplied a response. */
static void
magnus_quic_check_result(int result, const char *operation)
{
    if (result < 0) {
        int saved_errno = errno;
        magnus_diag("magnus: quic %s failed rc=%d\n",
                    operation != NULL ? operation : "operation", result);
        errno = saved_errno;
    }
}

/* Frees `shadow` and everything it owns. `cancel` additionally tells the
 * shadow decoder that a field section it had started will never finish
 * (RFC 9204 4.4.2 Stream Cancellation) -- needed on an abandoned stream
 * so the decoder does not keep per-stream state for it forever. */
static void
magnus_quic_shadow_stream_destroy(magnus_quic_connection_t *connection,
                                  magnus_quic_shadow_stream_t *shadow,
                                  bool cancel)
{
    magnus_quic_shadow_stream_t **link;
    if (connection == NULL || shadow == NULL) return;
    link = &connection->shadow_streams;

    while (*link != NULL && *link != shadow) link = &(*link)->next;
    if (*link == shadow) *link = shadow->next;
    if (shadow->sctx != NULL) {
        nghttp3_qpack_stream_context_del(shadow->sctx);
        shadow->sctx = NULL;
        if (cancel && connection->shadow_qdec != NULL) {
            magnus_quic_check_result(
                nghttp3_qpack_decoder_cancel_stream(connection->shadow_qdec,
                                                    shadow->stream_id),
                "nghttp3_qpack_decoder_cancel_stream");
            magnus_quic_shadow_drain_decoder(connection);
        }
    }
    free(shadow);
}

/* Drops any shadow state still held for `stream_id`. Called from
 * magnus_quic_http_stream_free() (every normal and abnormal per-stream
 * teardown path funnels through it) so a peer that opens streams,
 * sends one byte of a HEADERS frame and resets them cannot accumulate
 * shadow state. */
static void
magnus_quic_shadow_stream_release(magnus_quic_connection_t *connection,
                                  int64_t stream_id)
{
    magnus_quic_shadow_stream_t *shadow
        = magnus_quic_shadow_find(connection, stream_id);
    if (shadow != NULL)
        magnus_quic_shadow_stream_destroy(connection, shadow, true);
}

/* Teardown half of magnus_quic_setup_http3()'s own shadow setup, called
 * from magnus_quic_slot_free() for both the clean and the mid-flight
 * connection teardown path. */
static void
magnus_quic_shadow_teardown(magnus_quic_connection_t *connection)
{
    while (connection->shadow_streams != NULL)
        magnus_quic_shadow_stream_destroy(connection,
                                          connection->shadow_streams, false);
    if (connection->shadow_qdec != NULL) {
        nghttp3_qpack_decoder_del(connection->shadow_qdec);
        connection->shadow_qdec = NULL;
    }
}

/* One decoded field of the first HEADERS section. Mirrors
 * magnus_h2_on_invalid_header()'s two cases exactly, with
 * nghttp3_check_header_value() standing in for libnghttp2's own
 * rejection -- it is the predicate nghttp3_http_on_header() applies, so
 * this asks the library itself "would you have dropped this field?".
 *
 * An empty value (`valuelen == 0`) is VALID to nghttp3 and reaches
 * magnus_quic_http_recv_header() normally, so it is treated as valid
 * here too and must not be double-counted.
 *
 * Field names are matched by QPACK token first and by literal lowercase
 * bytes second, the same belt-and-braces magnus_quic_http_recv_header()
 * already uses for `host`/`content-length`: nghttp3 assigns the token by
 * name lookup (for literal names too), and the memcmp keeps this
 * independent of that. No case folding is needed -- an uppercase field
 * name is an RFC 9114 4.2 malformed-header CONNECTION error
 * (NGHTTP3_ERR_MALFORMED_HTTP_HEADER, -105) that fails
 * nghttp3_conn_read_stream() itself, so the shadow never sees one. */
static void
magnus_quic_shadow_note_field(magnus_quic_shadow_stream_t *shadow,
                              const nghttp3_qpack_nv *nv)
{
    nghttp3_vec n = nghttp3_rcbuf_get_buf(nv->name);
    nghttp3_vec v = nghttp3_rcbuf_get_buf(nv->value);
    bool value_valid;

    if (n.len == 0 || n.base[0] == ':') return; /* pseudo-header */
    /* RT-170: nghttp3 can omit this field from recv_header. */
    if (!magnus_http_field_controls_valid(v.base, v.len))
        shadow->invalid_controls = true;
    value_valid = v.len == 0
        || nghttp3_check_header_value(v.base, v.len) != 0;
    if (nv->token == NGHTTP3_QPACK_TOKEN_FORWARDED
        || (n.len == 9 && memcmp(n.base, "forwarded", 9) == 0)) {
        /* Presence of an invalid `Forwarded` is itself the signal: keep
         * Real-IP resolution fail-closed on the raw peer instead of
         * letting it reach a client-supplied X-Forwarded-For. The valid
         * occurrences of a split chain are still collected normally by
         * magnus_quic_http_recv_header(). */
        if (!value_valid) shadow->forwarded_invalid = true;
        return;
    }
    if (nv->token == NGHTTP3_QPACK_TOKEN_X_FORWARDED_FOR
        || (n.len == 15 && memcmp(n.base, "x-forwarded-for", 15) == 0)) {
        /* Rebuild the WHOLE chain, valid occurrences included, so the
         * empty element standing in for a dropped occurrence lands at its
         * real wire position -- a trailing or middle dropped hop must
         * stop the right-to-left walk exactly there, and that is a
         * property of order, not of count. */
        const char *value = value_valid ? (const char *) v.base : "";
        size_t value_length = value_valid ? v.len : 0;
        if (!value_valid) shadow->xff_invalid = true;
        if (!magnus_http_append_list_field(shadow->xff, sizeof(shadow->xff),
                                           &shadow->xff_seen, value,
                                           value_length))
            shadow->xff_overflow = true;
    }
}

/* Feeds one QUIC STREAM frame's worth of request-stream bytes through
 * the RFC 9114 7.1 frame scanner and, inside the first HEADERS frame,
 * through the shadow QPACK decoder. Incremental by construction: both
 * varints and the field-section payload may be split across any number
 * of STREAM frames. */
static void
magnus_quic_shadow_feed_request(magnus_quic_connection_t *connection,
                                magnus_quic_shadow_stream_t *shadow,
                                const uint8_t *data, size_t datalen)
{
    while (datalen > 0 && shadow->state != MAGNUS_QUIC_SHADOW_DONE) {
        if (shadow->state == MAGNUS_QUIC_SHADOW_FRAME_TYPE
            || shadow->state == MAGNUS_QUIC_SHADOW_FRAME_LEN) {
            uint64_t value;
            if (shadow->varint_len == 0)
                shadow->varint_need
                    = (uint8_t) magnus_quic_varint_length(data[0]);
            while (shadow->varint_len < shadow->varint_need && datalen > 0) {
                shadow->varint_buf[shadow->varint_len++] = *data++;
                datalen--;
            }
            if (shadow->varint_len < shadow->varint_need) return;
            value = magnus_quic_varint_value(shadow->varint_buf,
                                             shadow->varint_need);
            shadow->varint_len = 0;
            shadow->varint_need = 0;
            if (shadow->state == MAGNUS_QUIC_SHADOW_FRAME_TYPE) {
                shadow->frame_type = value;
                shadow->state = MAGNUS_QUIC_SHADOW_FRAME_LEN;
                continue;
            }
            shadow->payload_left = value;
            if (shadow->frame_type != MAGNUS_QUIC_H3_FRAME_HEADERS) {
                /* DATA, SETTINGS-on-the-wrong-stream, GREASE, anything
                 * else: skip its payload. libnghttp3 has already ruled on
                 * whether the frame was legal here at all. */
                shadow->state = shadow->payload_left > 0
                    ? MAGNUS_QUIC_SHADOW_SKIP : MAGNUS_QUIC_SHADOW_FRAME_TYPE;
                continue;
            }
            if (shadow->payload_left == 0) {
                /* A zero-length field section cannot carry QPACK's own
                 * required prefix; libnghttp3 rejects it before this runs. */
                shadow->state = MAGNUS_QUIC_SHADOW_DONE;
                continue;
            }
            if (shadow->sctx == NULL
                && nghttp3_qpack_stream_context_new(
                       &shadow->sctx, shadow->stream_id,
                       nghttp3_mem_default()) != 0) {
                connection->shadow_failed = true;
                shadow->state = MAGNUS_QUIC_SHADOW_DONE;
                continue;
            }
            shadow->state = MAGNUS_QUIC_SHADOW_HEADERS;
            continue;
        }
        if (shadow->state == MAGNUS_QUIC_SHADOW_SKIP) {
            size_t take = datalen < shadow->payload_left
                ? datalen : (size_t) shadow->payload_left;
            data += take;
            datalen -= take;
            shadow->payload_left -= take;
            if (shadow->payload_left == 0)
                shadow->state = MAGNUS_QUIC_SHADOW_FRAME_TYPE;
            continue;
        }
        /* MAGNUS_QUIC_SHADOW_HEADERS */
        {
            size_t take = datalen < shadow->payload_left
                ? datalen : (size_t) shadow->payload_left;
            /* `fin` means "this buffer reaches the end of the field
             * section", exactly as libnghttp3's own conn_decode_headers()
             * computes it, and is constant for the whole loop below. */
            int fin = (uint64_t) take == shadow->payload_left ? 1 : 0;
            const uint8_t *p = data;
            size_t left = take;
            while (left > 0) {
                nghttp3_qpack_nv nv;
                uint8_t flags = NGHTTP3_QPACK_DECODE_FLAG_NONE;
                nghttp3_ssize nread = nghttp3_qpack_decoder_read_request(
                    connection->shadow_qdec, shadow->sctx, &nv, &flags, p,
                    left, fin);
                if (nread < 0) {
                    /* libnghttp3 itself accepted these very bytes, so a
                     * shadow-side failure here means the two decoders
                     * disagree: fail closed rather than trust the
                     * now-unverified field section. */
                    connection->shadow_failed = true;
                    shadow->state = MAGNUS_QUIC_SHADOW_DONE;
                    break;
                }
                p += nread;
                left -= (size_t) nread;
                if (flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
                    magnus_quic_shadow_note_field(shadow, &nv);
                    nghttp3_rcbuf_decref(nv.name);
                    nghttp3_rcbuf_decref(nv.value);
                }
                if (flags & NGHTTP3_QPACK_DECODE_FLAG_BLOCKED) {
                    /* Unreachable with SETTINGS_QPACK_BLOCKED_STREAMS = 0
                     * (see this block's own top comment): libnghttp3 fails
                     * such a section before the shadow is reached. Fail
                     * closed if it ever becomes reachable. */
                    connection->shadow_failed = true;
                    shadow->state = MAGNUS_QUIC_SHADOW_DONE;
                    break;
                }
                if (flags & NGHTTP3_QPACK_DECODE_FLAG_FINAL) break;
                if (nread == 0) break; /* no progress: wait for more bytes */
            }
            magnus_quic_shadow_drain_decoder(connection);
            if (shadow->state == MAGNUS_QUIC_SHADOW_DONE) break;
            data += take;
            datalen -= take;
            shadow->payload_left -= take;
            /* Only the FIRST HEADERS frame is the request field section;
             * trailers (and everything after) are out of scope, matching
             * HTTP/2's NGHTTP2_HCAT_REQUEST-only invalid-header handling. */
            if (shadow->payload_left == 0)
                shadow->state = MAGNUS_QUIC_SHADOW_DONE;
        }
    }
    if (shadow->state == MAGNUS_QUIC_SHADOW_DONE && shadow->sctx != NULL) {
        nghttp3_qpack_stream_context_del(shadow->sctx);
        shadow->sctx = NULL;
    }
}

/* Mirrors the peer's QPACK encoder-stream instructions into the shadow
 * decoder so its dynamic table tracks the real decoder's byte for byte.
 * Identifying that stream needs only its leading stream-type varint,
 * which sits at stream offset 0 -- ngtcp2 delivers stream data in order,
 * so the first magnus_quic_recv_stream_data() call for a stream is the
 * one with `offset == 0`. Later data on a stream that turned out NOT to
 * be the encoder stream arrives with `offset > 0` and is ignored without
 * any per-stream bookkeeping at all; a slot in shadow_uni_pending[] is
 * claimed only while that one varint is still incomplete. */
static void
magnus_quic_shadow_observe_uni(magnus_quic_connection_t *connection,
                               int64_t stream_id, uint64_t offset,
                               const uint8_t *data, size_t datalen)
{
    size_t slot;
    size_t free_slot = MAGNUS_QUIC_SHADOW_UNI_PENDING;
    uint64_t type;

    if (stream_id == connection->shadow_qenc_stream_id) {
        if (datalen > 0
            && nghttp3_qpack_decoder_read_encoder(connection->shadow_qdec,
                                                  data, datalen) < 0)
            connection->shadow_failed = true;
        magnus_quic_shadow_drain_decoder(connection);
        return;
    }
    for (slot = 0; slot < MAGNUS_QUIC_SHADOW_UNI_PENDING; slot++) {
        if (connection->shadow_uni_pending[slot].need == 0) {
            if (free_slot == MAGNUS_QUIC_SHADOW_UNI_PENDING) free_slot = slot;
            continue;
        }
        if (connection->shadow_uni_pending[slot].stream_id == stream_id) break;
    }
    if (slot == MAGNUS_QUIC_SHADOW_UNI_PENDING) {
        /* Not a stream whose type is already known or pending. Only the
         * very first bytes of a stream can carry that type. */
        if (offset != 0 || datalen == 0) return;
        if (free_slot == MAGNUS_QUIC_SHADOW_UNI_PENDING) {
            connection->shadow_failed = true;
            return;
        }
        slot = free_slot;
        connection->shadow_uni_pending[slot].stream_id = stream_id;
        connection->shadow_uni_pending[slot].len = 0;
        connection->shadow_uni_pending[slot].need
            = (uint8_t) magnus_quic_varint_length(data[0]);
    }
    while (connection->shadow_uni_pending[slot].len
               < connection->shadow_uni_pending[slot].need
           && datalen > 0) {
        connection->shadow_uni_pending[slot]
            .buf[connection->shadow_uni_pending[slot].len++] = *data++;
        datalen--;
    }
    if (connection->shadow_uni_pending[slot].len
        < connection->shadow_uni_pending[slot].need)
        return; /* split stream-type varint: keep the slot and wait */
    type = magnus_quic_varint_value(connection->shadow_uni_pending[slot].buf,
                                    connection->shadow_uni_pending[slot].need);
    connection->shadow_uni_pending[slot].need = 0; /* release the slot */
    if (type != MAGNUS_QUIC_H3_STREAM_TYPE_QPACK_ENCODER) return;
    connection->shadow_qenc_stream_id = stream_id;
    if (datalen > 0
        && nghttp3_qpack_decoder_read_encoder(connection->shadow_qdec, data,
                                              datalen) < 0)
        connection->shadow_failed = true;
    magnus_quic_shadow_drain_decoder(connection);
}

/* The single entry point magnus_quic_recv_stream_data() calls, once per
 * accepted QUIC STREAM frame. */
static void
magnus_quic_shadow_observe(magnus_quic_connection_t *connection,
                           int64_t stream_id, uint64_t offset,
                           const uint8_t *data, size_t datalen)
{
    magnus_quic_shadow_stream_t *shadow;

    if (connection->shadow_qdec == NULL || connection->shadow_failed) return;
    if (ngtcp2_conn_is_local_stream(connection->conn, stream_id)) return;
    if (!ngtcp2_is_bidi_stream(stream_id)) {
        magnus_quic_shadow_observe_uni(connection, stream_id, offset, data,
                                       datalen);
        return;
    }
    if (datalen == 0) return;
    shadow = magnus_quic_shadow_find(connection, stream_id);
    if (shadow == NULL) {
        /* Offset 0 is the only place a request stream's first frame
         * header can start; a stream already past it with no shadow state
         * is one whose first field section is already accounted for. */
        if (offset != 0) return;
        shadow = calloc(1, sizeof(*shadow));
        if (shadow == NULL) {
            connection->shadow_failed = true;
            return;
        }
        shadow->stream_id = stream_id;
        shadow->state = MAGNUS_QUIC_SHADOW_FRAME_TYPE;
        shadow->next = connection->shadow_streams;
        connection->shadow_streams = shadow;
    }
    magnus_quic_shadow_feed_request(connection, shadow, data, datalen);
    /* Keep the node only while it still has something to say: either the
     * field section is unfinished, or a latch is waiting for dispatch. */
    if (shadow->state == MAGNUS_QUIC_SHADOW_DONE && !shadow->forwarded_invalid
        && !shadow->xff_invalid && !shadow->invalid_controls)
        magnus_quic_shadow_stream_destroy(connection, shadow, false);
}

/* Merges this stream's shadow verdict into the protocol-independent
 * request view, once, at the top of magnus_quic_http_dispatch() -- ahead
 * of the headers_overflow 431 check and of
 * magnus_realip_resolve_headers_observed(), the two things it feeds.
 * Produces exactly the state magnus_h2_on_invalid_header() produces on
 * HTTP/2 for the same request. */
static void
magnus_quic_shadow_apply(magnus_quic_connection_t *connection,
                         magnus_quic_stream_t *stream)
{
    magnus_quic_shadow_stream_t *shadow;

    shadow = magnus_quic_shadow_find(connection, stream->stream_id);
    if (shadow == NULL) return;
    if (shadow->forwarded_invalid) {
        stream->parsed.forwarded_seen = true;
        stream->parsed.forwarded_invalid = true;
    }
    if (shadow->xff_invalid) {
        if (shadow->xff_overflow) {
            /* Same verdict magnus_http_collect_field()'s own overflow gets
             * on every protocol: 431, never a silently truncated chain. */
            stream->headers_overflow = true;
        } else {
            memcpy(stream->parsed.x_forwarded_for, shadow->xff,
                   sizeof(stream->parsed.x_forwarded_for));
            stream->parsed.xff_seen = shadow->xff_seen;
        }
    }
    magnus_quic_shadow_stream_destroy(connection, shadow, false);
}

/* Unmaps whatever magnus_quic_http_dispatch_static() mapped (if
 * anything -- a HEAD request or a zero-length file never map one) and
 * frees `stream` itself. The one place both the normal-completion path
 * (magnus_quic_stream_close(), the ngtcp2-level stream_close callback)
 * and the abnormal-teardown path (magnus_quic_slot_free()'s own sweep,
 * for a connection torn down mid-flight) reach to release a stream's
 * memory, so the two paths cannot drift out of sync with each other. */
static void
magnus_quic_http_stream_free(magnus_quic_stream_t *stream)
{
    dequeue(stream);
    TAILQ_REMOVE(&stream->owner->streams, stream, active);
    release_capture(stream);
    /* Cycle1831: any Shadow QPACK state still held for this stream (a
     * field section the peer never finished, or a verdict no dispatch
     * ever collected) goes with it -- this function is the single
     * per-stream release point both the clean and the mid-flight
     * teardown path reach. */
    magnus_quic_shadow_stream_release(stream->owner, stream->stream_id);
    if (stream->file_fd >= 0) {
        open_files--;
        stream->owner->files--;
    }
    if (stream->mmap_base) {
        if (stream->body_is_malloc) free(stream->mmap_base);
        else munmap(stream->mmap_base, stream->mmap_length);
    }
    /* Proxy dispatch (roadmap 4d): declared further down (defined after
     * this function in file order -- forward-declared here rather than
     * reordering every proxy function ahead of every static-file/
     * healthz/metrics one just to satisfy single-pass compilation).
     * A stream freed here mid-flight (client aborted, or the whole
     * connection is tearing down -- see magnus_quic_stream_close()'s
     * and magnus_quic_slot_free()'s own comments on the two paths that
     * reach this function) still needs its upstream leg, if any, torn
     * down the same as a clean completion would have. */
    if (stream->is_proxy) magnus_quic_proxy_teardown_upstream(stream);
    /* Roadmap 2a-9: a stream can close mid-stream at any point (client
     * disconnect, connection teardown, ...) -- magnus_stream_compress_
     * end() itself tolerates that, same as freeing the not-necessarily-
     * fully-drained buffers this whole function already handles. */
    magnus_quic_close_fd_preserve_errno(stream->file_fd, "quic stream file");
    magnus_stream_compress_end(stream->stream_compress);
    free(stream->stream_compress_inbuf);
    /* Roadmap 2a-12: same tolerance as stream_compress_end() just
     * above -- see that call's own comment. Single free site, same as
     * cache_capture/compress_capture just below (unlike magnus.c's own
     * h1/h2 paths, magnus_quic_proxy_teardown_upstream() never touches
     * any of these -- a retry can only ever happen *before* headers
     * (and therefore before streaming compression) start, by
     * magnus_quic_proxy_fail()'s own contract, so there is no "must not
     * carry forward to a retry" risk here to guard against). */
    magnus_stream_compress_end(stream->proxy_stream_compress);
    free(stream->proxy_stream_compress_inbuf);
    free(stream->header_buffer);
    free(stream->body_chunk);
    free(stream->proxy_request);
    free(stream->cache_capture); /* roadmap 4i */
    free(stream->compress_capture); /* roadmap 2a-4 */
    free(stream);
}

static void
magnus_quic_slot_free(int slot)
{
    magnus_quic_connection_t *connection = &magnus_quic_connections[slot];
    magnus_quic_cid_remove_slot(slot);
    /* Save the successor before removal invalidates the active link. */
    magnus_quic_stream_t *stream = TAILQ_FIRST(&connection->streams);
    while (stream != NULL) {
        magnus_quic_stream_t *next = TAILQ_NEXT(stream, active);
        magnus_quic_http_stream_free(stream);
        stream = next;
    }
    /* Cycle1831: after the per-stream sweep above (each stream release
     * drops its own shadow node), so this only has to catch nodes for
     * streams that never reached magnus_quic_http_begin_headers() -- a
     * peer that sent a partial HEADERS frame and nothing else. */
    magnus_quic_shadow_teardown(connection);
    if (connection->http3_conn) {
        nghttp3_conn_del(connection->http3_conn);
    }
    if (connection->conn) ngtcp2_conn_del(connection->conn);
    if (connection->ossl_ctx) {
        SSL *ssl = ngtcp2_crypto_ossl_ctx_get_ssl(connection->ossl_ctx);
        if (ssl) {
            SSL_set_app_data(ssl, NULL);
            SSL_free(ssl);
        }
        ngtcp2_crypto_ossl_ctx_del(connection->ossl_ctx);
    }
    memset(connection, 0, sizeof(*connection));
}

/* --- ngtcp2 callbacks ------------------------------------------------ */

static ngtcp2_conn *
magnus_quic_get_conn(ngtcp2_crypto_conn_ref *ref)
{
    magnus_quic_connection_t *connection = ref->user_data;
    return connection->conn;
}

static void
magnus_quic_rand(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx)
{
    (void) rand_ctx;
    /* ngtcp2's rand callback returns void, so there is no error path
     * to report through -- and predictable bytes are never an
     * acceptable fallback for connection-ID/path randomization.
     * Draw from the kernel CSPRNG (getrandom(2), looping over short
     * reads and EINTR); if even that fails, abort rather than hand
     * ngtcp2 zeros or a weak PRNG stream. */
    while (destlen > 0) {
        ssize_t got = getrandom(dest, destlen, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) abort();
        dest += (size_t) got;
        destlen -= (size_t) got;
    }
}

static int
magnus_quic_get_new_connection_id(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                  uint8_t *token, size_t cidlen,
                                  void *user_data)
{
    /* `user_data` is the same magnus_quic_connection_t* passed to
     * ngtcp2_conn_server_new() below, recovered here as a stable
     * pointer into the static table rather than a separately-threaded
     * slot index -- see the ngtcp2_conn_server_new() call site's own
     * comment on why that's the one consistent user_data type across
     * every per-connection callback in this file. */
    magnus_quic_connection_t *connection = user_data;
    int slot = (int) (connection - magnus_quic_connections);
    (void) conn;
    if (RAND_bytes(cid->data, (int) cidlen) != 1)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen = cidlen;
    if (ngtcp2_crypto_generate_stateless_reset_token(
            token, magnus_quic_static_secret,
            sizeof(magnus_quic_static_secret), cid) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    if (!magnus_quic_cid_register(cid->data, cid->datalen, slot))
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int
magnus_quic_remove_connection_id(ngtcp2_conn *conn, const ngtcp2_cid *cid,
                                 void *user_data)
{
    (void) conn;
    (void) user_data;
    magnus_quic_cid_remove(cid->data, cid->datalen);
    return 0;
}

static void magnus_quic_http_dispatch(magnus_quic_connection_t *connection,
                                      magnus_quic_stream_t *stream);
static void magnus_quic_abort_request_read(magnus_quic_connection_t *connection,
                                           magnus_quic_stream_t *stream);
static void magnus_quic_close_pending_and_free(int listener_fd, int slot);

/* Flushes all deferred stream dispatches once ngtcp2_conn_read_pkt() has
 * validated the ENTIRE incoming UDP datagram cleanly. Deferring dispatch
 * (including normal end_stream and immediate body/header rejections) out of
 * recv_stream_data ensures that if a later QUIC STREAM frame in the same UDP
 * packet triggers NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING and tears down the
 * connection before magnus_quic_flush(), no earlier stream in that datagram
 * emits a phantom access log, counter increment, or MAGNUS_PHASE_LOG call. */
static void
magnus_quic_flush_pending_dispatches(magnus_quic_connection_t *connection)
{
    magnus_quic_stream_t *s;
    magnus_quic_stream_t *next;
    if (!connection->has_pending_immediate_dispatch) return;
    connection->has_pending_immediate_dispatch = false;
    for (s = TAILQ_FIRST(&connection->streams); s != NULL; s = next) {
        next = TAILQ_NEXT(s, active);
        if (!s->pending_immediate_dispatch) continue;
        s->pending_immediate_dispatch = false;
        if (!s->dispatched)
            magnus_quic_http_dispatch(connection, s);
    }
}

static void
magnus_quic_arm_h3_error(magnus_quic_connection_t *connection, int liberr)
{
    if (connection->pending_app_close_error != 0) return;
    /* Single libnghttp3 -> RFC 9114 application error code funnel used by
     * magnus_quic_recv_stream_data(), magnus_quic_stream_close() (e.g.
     * NGHTTP3_ERR_H3_CLOSED_CRITICAL_STREAM -> 0x0104 when a peer resets a
     * control or QPACK stream via RESET_STREAM/STOP_SENDING), and the ack/
     * unblock stream callbacks so every connection-level libnghttp3 error
     * emits an RFC 9000/9114 application CONNECTION_CLOSE instead of
     * silently dropping or leaving a broken session open. */
    connection->pending_app_close_error =
        nghttp3_err_infer_quic_app_error_code(liberr);
    connection->pending_app_close_reason = "h3 stream error";
}

static magnus_quic_stream_t *
magnus_quic_find_stream(magnus_quic_connection_t *connection, int64_t stream_id)
{
    magnus_quic_stream_t *stream = NULL;
    if (connection == NULL) return NULL;
    for (stream = TAILQ_FIRST(&connection->streams); stream != NULL;
         stream = TAILQ_NEXT(stream, active)) {
        if (stream->stream_id == stream_id) return stream;
    }
    return NULL;
}

static int
magnus_quic_recv_stream_data(ngtcp2_conn *conn, uint32_t flags,
                             int64_t stream_id, uint64_t offset,
                             const uint8_t *data, size_t datalen,
                             void *user_data, void *stream_user_data)
{
    magnus_quic_connection_t *connection = user_data;
    (void) stream_user_data;
    if (conn == NULL || connection == NULL)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    if (connection->http3_conn) {
        nghttp3_ssize consumed = 0;
        size_t credited = 0;
        connection->active_read_stream_id = stream_id;
        connection->active_read_credited = 0;
        consumed = nghttp3_conn_read_stream(
            connection->http3_conn, stream_id, data, datalen,
            (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
        credited = connection->active_read_credited;
        connection->active_read_stream_id = -1;
        connection->active_read_credited = 0;
        if (consumed < 0) {
            bool client_bidi = !ngtcp2_conn_is_local_stream(conn, stream_id)
                && ngtcp2_is_bidi_stream(stream_id);
            if (consumed == NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING
                && client_bidi) {
                magnus_quic_stream_t *stream = magnus_quic_find_stream(
                    connection, stream_id);
                int rv = 0;
                size_t uncredited = 0;

                /* RT-168 (RFC 9114 section 4.1.2): a Content-Length vs DATA
                 * mismatch (or malformed HTTP messaging on a client request
                 * stream) is a STREAM error of type H3_MESSAGE_ERROR (0x010e),
                 * not a connection error. libnghttp3 1.9.0 handles
                 * NGHTTP3_ERR_MALFORMED_HTTP_HEADER per stream but bubbles
                 * NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING out of
                 * nghttp3_conn_read_stream() without corrupting connection-
                 * level QPACK or control state. Reset only this stream,
                 * cancel any deferred dispatch on it to avoid phantom access
                 * logs, credit the un-credited connection flow-control
                 * remainder, and keep sibling streams and the connection
                 * alive. */
                magnus_diag("magnus: quic nghttp3_conn_read_stream: %s\n",
                       nghttp3_strerror((int) consumed));
                if (stream != NULL) {
                    stream->pending_immediate_dispatch = false;
                    stream->pending_abort_read = false;
                    stream->dispatched = true;
                    stream->server_reset = true;
                }
                rv = nghttp3_conn_shutdown_stream_read(connection->http3_conn,
                                                       stream_id);
                if (rv != 0) {
                    if (connection->pending_app_close_error == 0) {
                        magnus_diag("magnus: quic "
                                    "nghttp3_conn_shutdown_stream_read: %s\n",
                                    nghttp3_strerror(rv));
                        magnus_quic_arm_h3_error(connection, rv);
                    }
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
                nghttp3_conn_shutdown_stream_write(connection->http3_conn,
                                                   stream_id);
                rv = ngtcp2_conn_shutdown_stream(conn, 0, stream_id,
                                                 NGHTTP3_H3_MESSAGE_ERROR);
                if (rv != 0) {
                    if (connection->pending_app_close_error == 0) {
                        magnus_diag("magnus: quic "
                                    "ngtcp2_conn_shutdown_stream: %s\n",
                                    ngtcp2_strerror(rv));
                        magnus_quic_arm_h3_error(connection,
                                                 NGHTTP3_ERR_H3_INTERNAL_ERROR);
                    }
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
                uncredited = datalen > credited ? datalen - credited : 0;
                if (uncredited > 0)
                    ngtcp2_conn_extend_max_offset(conn, (uint64_t) uncredited);
                return 0;
            }
            if (connection->pending_app_close_error == 0) {
                magnus_diag("magnus: quic nghttp3_conn_read_stream: %s\n",
                       nghttp3_strerror((int) consumed));
                /* Cycle1431 held item (b): arm the application
                 * CONNECTION_CLOSE (RFC 9000 19.19 frame type 0x1d,
                 * carrying one of RFC 9114 8.1's HTTP/3 error codes)
                 * this connection-level error requires, instead of just
                 * dropping the slot. Returning NGTCP2_ERR_CALLBACK_
                 * FAILURE makes ngtcp2_conn_read_pkt() fail, and that
                 * caller (magnus_quic_service()) frees the slot --
                 * which, with nothing armed here, sent the peer NOTHING
                 * AT ALL.
                 *
                 * The reason phrase is a fixed string, deliberately NOT
                 * nghttp3_strerror(): the library name is already on the
                 * diagnostic line directly above, and repeating it here
                 * would both duplicate it in the operator log and put a
                 * library-internal symbol on the wire.
                 *
                 * RT-168: Content-Length / HTTP messaging mismatches on a
                 * client request stream are handled above as a per-stream
                 * H3_MESSAGE_ERROR reset (RFC 9114 4.1.2); every true
                 * connection-level error (unexpected/malformed frames,
                 * QPACK failures, missing settings, closed critical stream)
                 * still takes this branch and emits CONNECTION_CLOSE with
                 * zero phantom sibling access logs. */
                magnus_quic_arm_h3_error(connection, (int) consumed);
            }
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        /* Cycle1831: mirror the bytes libnghttp3 has just accepted into
         * the Shadow QPACK decoder, so an RFC-invalid `forwarded` /
         * `x-forwarded-for` it dropped internally (no invalid-header
         * callback exists in 1.9.0) is still observed. Deliberately
         * AFTER nghttp3_conn_read_stream(): every existing libnghttp3
         * connection error code and operator diagnostic keeps coming
         * from the real decoder, unchanged, and the shadow never sees
         * bytes the real decoder rejected. Still well before any
         * dispatch, which is deferred to
         * magnus_quic_flush_pending_dispatches() below. */
        magnus_quic_shadow_observe(connection, stream_id, offset, data,
                                   datalen);
        /* RT-170: never dispatch an unverifiable request. Reset as soon
         * as a bad value is decoded, even without FIN or a body. */
        if (connection->shadow_failed) {
            magnus_quic_arm_h3_error(connection, NGHTTP3_ERR_H3_INTERNAL_ERROR);
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        if ((stream_id & 3) == 0) {
            magnus_quic_shadow_stream_t *shadow =
                magnus_quic_shadow_find(connection, stream_id);
            if (shadow != NULL && shadow->invalid_controls) {
                magnus_quic_stream_t *s = NULL;
                TAILQ_FOREACH(s, &connection->streams, active) {
                    if (s->stream_id != stream_id) continue;
                    s->dispatched = true;
                    s->pending_immediate_dispatch = false;
                    s->pending_abort_read = false;
                    s->server_reset = true;
                    break;
                }
                nghttp3_conn_shutdown_stream_write(connection->http3_conn,
                                                   stream_id);
                if (nghttp3_conn_shutdown_stream_read(connection->http3_conn,
                                                       stream_id) != 0
                    || ngtcp2_conn_shutdown_stream(connection->conn, 0,
                              stream_id, NGHTTP3_H3_MESSAGE_ERROR) != 0) {
                    magnus_quic_arm_h3_error(connection,
                                              NGHTTP3_ERR_H3_INTERNAL_ERROR);
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
            }
        }
        /* Shut down the request read side (STOP_SENDING) immediately once
         * nghttp3_conn_read_stream() has accepted this STREAM frame cleanly,
         * so any subsequent STREAM frame for the SAME stream (either later in
         * this UDP datagram or in a separate packet) is discarded before
         * reaching nghttp3. Actual HTTP dispatch (response submit + access
         * log + counters) stays queued for magnus_quic_flush_pending_dispatches()
         * right after ngtcp2_conn_read_pkt() returns 0, so a fatal sibling
         * stream later in the same datagram never leaves phantom logs. */
        if (connection->has_pending_immediate_dispatch) {
            magnus_quic_stream_t *s;
            for (s = TAILQ_FIRST(&connection->streams); s != NULL;
                 s = TAILQ_NEXT(s, active)) {
                if (s->pending_abort_read) {
                    s->pending_abort_read = false;
                    magnus_quic_abort_request_read(connection, s);
                }
            }
            if (connection->pending_app_close_error != 0)
                return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        /* Flow-control credit for exactly `consumed`, not `datalen` --
         * matching the reference implementation exactly (see
         * Handler::recv_stream_data in the ngtcp2 examples this stack
         * was verified against, docs/phase4-spike-results.md). Any
         * portion nghttp3 did not consume this call (buffered pending
         * some other stream's own QPACK decoder dependency) must NOT
         * be credited yet -- it is still occupying nghttp3's own
         * receive buffer, so crediting it now would let the peer send
         * more than that buffer actually has room for. It gets
         * credited later, once actually consumed, via the recv_data/
         * deferred_consume nghttp3 callbacks below. */
        ngtcp2_conn_extend_max_stream_offset(conn, stream_id,
                                             (uint64_t) consumed);
        ngtcp2_conn_extend_max_offset(conn, (uint64_t) consumed);
        return 0;
    }
    /* No http3_conn yet (e.g. a 0-RTT-adjacent race before
     * magnus_quic_recv_tx_key() has run -- 4a never reaches this branch
     * at all since it never had one to begin with): drain flow control
     * only, same as 4a's own original behavior, rather than stalling
     * the peer. */
    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(conn, datalen);
    return 0;
}

static int
magnus_quic_acked_stream_data_offset(ngtcp2_conn *conn, int64_t stream_id,
                                     uint64_t offset, uint64_t datalen,
                                     void *user_data, void *stream_user_data)
{
    magnus_quic_connection_t *connection = user_data;
    (void) conn;
    (void) offset;
    (void) stream_user_data;
    if (connection->http3_conn) {
        int rv = nghttp3_conn_add_ack_offset(connection->http3_conn, stream_id,
                                             datalen);
        if (rv != 0) {
            if (connection->pending_app_close_error == 0) {
                magnus_diag("magnus: quic nghttp3_conn_add_ack_offset: %s\n",
                       nghttp3_strerror(rv));
                magnus_quic_arm_h3_error(connection, rv);
            }
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

static int
magnus_quic_extend_max_stream_data(ngtcp2_conn *conn, int64_t stream_id,
                                   uint64_t max_data, void *user_data,
                                   void *stream_user_data)
{
    magnus_quic_connection_t *connection = user_data;
    (void) conn;
    (void) max_data;
    (void) stream_user_data;
    if (connection->http3_conn) {
        int rv = nghttp3_conn_unblock_stream(connection->http3_conn, stream_id);
        if (rv != 0) {
            if (connection->pending_app_close_error == 0) {
                magnus_diag("magnus: quic nghttp3_conn_unblock_stream: %s\n",
                       nghttp3_strerror(rv));
                magnus_quic_arm_h3_error(connection, rv);
            }
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

/* M-3: rolls `connection`'s per-second Rapid-Reset / stream-rate abuse window
 * on monotonic seconds (cannot jump backwards on wall-clock step). Both
 * counters share one window, mirroring HTTP/2's magnus_h2_abuse_window_refresh(). */
static void
magnus_quic_abuse_window_refresh(magnus_quic_connection_t *connection,
                                 uint64_t now_sec)
{
    if (connection->h3_abuse_window_active
        && now_sec == connection->h3_abuse_window_sec)
        return;
    connection->h3_abuse_window_active = true;
    connection->h3_abuse_window_sec = now_sec;
    connection->h3_streams_opened_this_second = 0;
    connection->h3_resets_received_this_second = 0;
}

/* Accounts for a client-initiated bidirectional stream opening (including
 * any lower-numbered streams implicitly opened by skipping stream IDs per
 * RFC 9000 Section 2.1). Idempotent for already-seen stream IDs so
 * out-of-order UDP delivery or repeated hooks (stream_open/begin_headers/
 * stream_reset) never double-count. Returns -1 and arms H3_EXCESSIVE_LOAD
 * CONNECTION_CLOSE when MAGNUS_H3_MAX_NEW_STREAMS_PER_SECOND is exceeded. */
static int
magnus_quic_note_bidi_open(magnus_quic_connection_t *connection,
                           int64_t stream_id)
{
    uint64_t seq;
    uint64_t delta;

    if (stream_id < 0) return 0;
    seq = ((uint64_t) stream_id >> 2) + 1;
    if (seq <= connection->highest_remote_bidi_stream_seq) return 0;
    delta = seq - connection->highest_remote_bidi_stream_seq;
    connection->highest_remote_bidi_stream_seq = seq;

    magnus_quic_abuse_window_refresh(connection,
                                     magnus_quic_timestamp() / NGTCP2_SECONDS);
    if (delta > MAGNUS_H3_MAX_NEW_STREAMS_PER_SECOND
        || connection->h3_streams_opened_this_second + (unsigned) delta
               > MAGNUS_H3_MAX_NEW_STREAMS_PER_SECOND) {
        connection->pending_app_close_error = NGHTTP3_H3_EXCESSIVE_LOAD;
        connection->pending_app_close_reason = "excessive stream rate";
        return -1;
    }
    connection->h3_streams_opened_this_second += (unsigned) delta;
    return 0;
}

/* Accounts for a peer-initiated stream reset/cancellation (RESET_STREAM or
 * STOP_SENDING). Returns -1 and arms H3_EXCESSIVE_LOAD CONNECTION_CLOSE when
 * MAGNUS_H3_MAX_RESETS_PER_SECOND is exceeded. */
static int
magnus_quic_note_bidi_reset(magnus_quic_connection_t *connection)
{
    magnus_quic_abuse_window_refresh(connection,
                                     magnus_quic_timestamp() / NGTCP2_SECONDS);
    connection->h3_resets_received_this_second++;
    if (connection->h3_resets_received_this_second
        > MAGNUS_H3_MAX_RESETS_PER_SECOND) {
        connection->pending_app_close_error = NGHTTP3_H3_EXCESSIVE_LOAD;
        connection->pending_app_close_reason = "excessive stream reset rate";
        return -1;
    }
    return 0;
}

static int
magnus_quic_stream_open(ngtcp2_conn *conn, int64_t stream_id, void *user_data)
{
    magnus_quic_connection_t *connection = user_data;
    if (!ngtcp2_conn_is_local_stream(conn, stream_id)
        && ngtcp2_is_bidi_stream(stream_id)) {
        if (magnus_quic_note_bidi_open(connection, stream_id) != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int
magnus_quic_stream_reset(ngtcp2_conn *conn, int64_t stream_id,
                         uint64_t final_size, uint64_t app_error_code,
                         void *user_data, void *stream_user_data)
{
    magnus_quic_connection_t *connection = user_data;
    magnus_quic_stream_t *stream = stream_user_data;
    (void) final_size;
    (void) app_error_code;

    if (connection->http3_conn) {
        int rv = nghttp3_conn_shutdown_stream_read(connection->http3_conn,
                                                   stream_id);
        if (rv != 0) {
            if (connection->pending_app_close_error == 0) {
                magnus_diag("magnus: quic "
                            "nghttp3_conn_shutdown_stream_read: %s\n",
                            nghttp3_strerror(rv));
                magnus_quic_arm_h3_error(connection, rv);
            }
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

    if (!ngtcp2_conn_is_local_stream(conn, stream_id)
        && ngtcp2_is_bidi_stream(stream_id)) {
        if (magnus_quic_note_bidi_open(connection, stream_id) != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        if (stream != NULL) {
            /* Cycle0431 + Cycle0631: a RESET_STREAM that is merely the peer
             * obeying our own STOP_SENDING (magnus_quic_abort_request_read()
             * or server_reset via magnus_quic_http_stop_sending()) is not
             * client-initiated abuse and must not be charged to the
             * Rapid-Reset budget -- matching magnus_quic_stream_close(). */
            if (!stream->reset_counted && !stream->server_reset
                && !stream->request_read_aborted) {
                stream->reset_counted = true;
                if (magnus_quic_note_bidi_reset(connection) != 0)
                    return NGTCP2_ERR_CALLBACK_FAILURE;
            }
        } else if (stream_id != connection->last_counted_reset_stream_id) {
            connection->last_counted_reset_stream_id = stream_id;
            if (magnus_quic_note_bidi_reset(connection) != 0)
                return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

static int
magnus_quic_extend_max_remote_streams_bidi(ngtcp2_conn *conn,
                                           uint64_t max_streams,
                                           void *user_data)
{
    magnus_quic_connection_t *connection = user_data;
    (void) conn;
    if (max_streams > connection->max_bidi_streams)
        connection->max_bidi_streams = max_streams;
    if (connection->http3_conn)
        nghttp3_conn_set_max_client_streams_bidi(connection->http3_conn,
                                                 connection->max_bidi_streams);
    return 0;
}

static int
magnus_quic_stream_close(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                         uint64_t app_error_code, void *user_data,
                         void *stream_user_data)
{
    magnus_quic_connection_t *connection = user_data;
    magnus_quic_stream_t *stream = stream_user_data;
    bool client_bidi = !ngtcp2_conn_is_local_stream(conn, stream_id)
        && ngtcp2_is_bidi_stream(stream_id);
    bool clean_close = (flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) == 0;

    if (connection->http3_conn) {
        int rv;
        if (clean_close)
            app_error_code = NGHTTP3_H3_NO_ERROR;
        rv = nghttp3_conn_close_stream(connection->http3_conn, stream_id,
                                       app_error_code);
        /* NGHTTP3_ERR_STREAM_NOT_FOUND is benign (an idle/untracked stream
         * ngtcp2 closed before nghttp3 opened state for it). Any other error
         * from nghttp3_conn_close_stream() -- specifically RFC 9114 6.2.1/
         * 6.2.2 NGHTTP3_ERR_H3_CLOSED_CRITICAL_STREAM when a peer closes or
         * resets a control or QPACK unidirectional stream -- MUST terminate
         * the connection with an application CONNECTION_CLOSE (0x0104). */
        if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) {
            if (connection->pending_app_close_error == 0) {
                magnus_diag("magnus: quic nghttp3_conn_close_stream: %s\n",
                       nghttp3_strerror(rv));
                magnus_quic_arm_h3_error(connection, rv);
            }
        }
    }

    /* Count peer-initiated abrupt cancellations that arrived via
     * STOP_SENDING without a prior RESET_STREAM (the standard RFC 9114
     * 4.1.1 way a client cancels a bodyless GET whose HEADERS already
     * carried FIN). Server-initiated aborts (server_reset) and streams
     * already counted in magnus_quic_stream_reset() are excluded so no
     * stream is ever double-counted. */
    if (client_bidi && !clean_close) {
        if (stream != NULL) {
            if (!stream->reset_counted && !stream->server_reset
                && !stream->request_read_aborted) {
                stream->reset_counted = true;
                magnus_quic_check_result(
                    magnus_quic_note_bidi_reset(connection),
                    "magnus_quic_note_bidi_reset");
            }
        } else if (stream_id != connection->last_counted_reset_stream_id) {
            connection->last_counted_reset_stream_id = stream_id;
            magnus_quic_check_result(
                magnus_quic_note_bidi_reset(connection),
                "magnus_quic_note_bidi_reset");
        }
    }

    /* M-3: replenish one bidirectional stream credit on normal completion
     * of a client-initiated HTTP/3 request stream. Guarded at three layers
     * against double replenishment and credit inflation:
     *   1. Per-stream one-shot flag (`stream->credit_extended`), plus
     *      clearing ngtcp2 stream user data immediately below.
     *   2. Only cleanly closed, response-logged, non-aborted client bidi
     *      streams qualify (peer resets, STOP_SENDING cancellations,
     *      server-aborted streams, and unparsed/empty streams never
     *      replenish credit).
     *   3. Connection-level invariant (`bidi_streams_credited_total <
     *      highest_remote_bidi_stream_seq`): total replenished credits can
     *      never exceed the number of opened client bidi streams, so peer
     *      concurrency stays strictly bounded by MAGNUS_QUIC_MAX_BIDI_STREAMS. */
    /* Cycle0431 adds one more way a stream qualifies as "normally
     * completed" for layer 2: the server answered it in full and then
     * aborted only its REQUEST read side itself
     * (magnus_quic_abort_request_read()). Such a stream can never close
     * cleanly -- our own STOP_SENDING is an application error code by
     * QUIC's own accounting, and the peer answers it with RESET_STREAM --
     * yet the exchange did complete, so withholding the credit would let
     * a client that merely sent a GET body exhaust its own concurrency
     * window for the rest of the connection. `stream->logged` still gates
     * it (a response really was recorded), and layer 3's
     * bidi_streams_credited_total < highest_remote_bidi_stream_seq
     * invariant is untouched, so total credits remain strictly bounded by
     * the number of client bidi streams actually opened. */
    if (connection->http3_conn && connection->pending_app_close_error == 0
        && client_bidi && (clean_close || (stream != NULL
                                           && stream->request_read_aborted))
        && stream != NULL
        && !stream->credit_extended && !stream->stopped
        && !stream->server_reset && !stream->reset_counted && stream->logged
        && connection->bidi_streams_credited_total
               < connection->highest_remote_bidi_stream_seq) {
        uint64_t next_max = connection->max_bidi_streams + 1;
        stream->credit_extended = true;
        connection->bidi_streams_credited_total++;
        ngtcp2_conn_extend_max_streams_bidi(conn, 1);
        if (connection->max_bidi_streams < next_max) {
            connection->max_bidi_streams = next_max;
            nghttp3_conn_set_max_client_streams_bidi(connection->http3_conn,
                                                     next_max);
        }
    }

    /* `stream_user_data` here is the *ngtcp2*-level association
     * (see magnus_quic_http_begin_headers()'s own comment on why
     * that, not nghttp3's own per-stream user data, is what this
     * callback receives). Clear it before freeing so a duplicate
     * close path could never observe a stale pointer. */
    if (stream != NULL) {
        magnus_quic_check_result(
            ngtcp2_conn_set_stream_user_data(conn, stream_id, NULL),
            "ngtcp2_conn_set_stream_user_data");
        magnus_quic_http_stream_free(stream);
    }
    return connection->pending_app_close_error != 0
        ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}

static int
magnus_quic_handshake_completed(ngtcp2_conn *conn, void *user_data)
{
    magnus_quic_connection_t *connection = user_data;
    (void) conn;
    if (!connection->handshake_logged) {
        connection->handshake_logged = true;
        magnus_diag("magnus: quic handshake confirmed\n");
    }
    return 0;
}

/* Roadmap 4l: fires once ngtcp2 finishes validating a path -- in
 * practice, for this server (which never initiates its own path
 * validation, only reacts to one a client's own address change
 * triggers), this means a client was observed sending from a new
 * 4-tuple on an already-established connection (NAT rebinding, or a
 * genuine client-side migration) and has now proven, via
 * PATH_CHALLENGE/PATH_RESPONSE (RFC 9000 8.2/9.3), that it can
 * actually receive traffic there -- the exact same address-ownership
 * proof roadmap 4k's own Retry already requires of a brand new
 * connection's very first path, just applied to a path change
 * mid-connection instead. Counted, not acted on beyond that: ngtcp2
 * itself already handles switching outbound traffic to a newly
 * validated path (magnus_quic_flush()'s own writev_stream() call picks
 * up wherever ngtcp2 currently considers the connection's live path to
 * be, every time it is called -- see the read-path comment in
 * magnus_quic_listener_service() this callback exists alongside). A
 * failed/aborted validation is not counted -- the client simply never
 * gets switched to that path, the same as if nothing had been
 * attempted. */
static int
magnus_quic_path_validation(ngtcp2_conn *conn, uint32_t flags,
                            const ngtcp2_path *path,
                            const ngtcp2_path *fallback_path,
                            ngtcp2_path_validation_result res,
                            void *user_data)
{
    (void) conn;
    (void) flags;
    (void) path;
    (void) fallback_path;
    (void) user_data;
    if (res == NGTCP2_PATH_VALIDATION_RESULT_SUCCESS)
        magnus_quic_migration_total_count++;
    return 0;
}

/* --- HTTP/3 (roadmap Phase 4b/4c, see magnus_quic.h) -------------------
 *
 * 4b scoped this the same way HTTP/2's own first increment (roadmap
 * 1e-1) was: static-file GET/HEAD only. 4c adds /healthz and /metrics
 * (roadmap 1e-4's own next increment on the h2 side) -- still no proxy
 * dispatch or compression over h3, which is what 1e-2 added on the h2
 * side and h3 can follow the same path for in a later increment rather
 * than trying to reach parity in one step. Reuses magnus.c's own
 * magnus_open_static()/magnus_content_type()/magnus_build_metrics()
 * (magnus_static.h) so every protocol agrees on path resolution/
 * traversal safety, MIME typing, and metrics content by construction,
 * the same reasoning magnus_h2_dispatch_static()'s own comment gives
 * for doing the same on the h2 side. */

static nghttp3_nv
magnus_quic_nv(const char *name, const char *value)
{
    return (nghttp3_nv) {
        .name = (const uint8_t *) name, .value = (const uint8_t *) value,
        .namelen = strlen(name), .valuelen = strlen(value),
        .flags = NGHTTP3_NV_FLAG_NONE,
    };
}

static void
magnus_quic_record_response(magnus_quic_stream_t *stream, unsigned status)
{
    double latency_ms;
    const char *method;
    const char *target;
    if (stream == NULL || stream->logged) return;
    stream->logged = true;
    if (stream->request_id[0] == '\0')
        magnus_generate_request_id(stream->request_id);
    latency_ms = (double) (magnus_now_ms_local() - stream->started_ms);
    method = stream->parsed.method[0] != '\0' ? stream->parsed.method : "-";
    target = stream->parsed.target[0] != '\0' ? stream->parsed.target : "-";
    magnus_record_request_result(stream->request_id,
                                 stream->effective_client_address,
                                 method, target, status, latency_ms,
                                 stream->forwarded_unresolved);
    /* MAGNUS_PHASE_LOG (cross-review H-1): HTTP/3's exact analogue of
     * HTTP/1.1's `log_and_return:` tail -- the one funnel every HTTP/3
     * response of every kind passes through (status-only, text, static,
     * streamed static, proxy, cache hit), latched idempotent by
     * `stream->logged` above, with the final status in hand. Same
     * meaning as on HTTP/1.1: the request is finished and its status is
     * final, so the hook's return value is irrelevant.
     *
     * MAGNUS_PHASE_RESPONSE is deliberately NOT run here, and never
     * was: this funnel is strictly *post*-submit. Through 2.27.0 that
     * was also why RESPONSE stayed HTTP/1.1-only -- HTTP/3 had no
     * single *pre*-submit point, nghttp3_conn_submit_response() being
     * called from ten places. Cycle1631 built one
     * (magnus_quic_submit_response(), just below) and runs RESPONSE
     * there, with HTTP/1.1's own pre-submit meaning. */
    {
        magnus_request_t phase_request;
        magnus_phase_request_begin(&phase_request, MAGNUS_PROTOCOL_HTTP3,
                                   method, target, stream->request_id);
        phase_request.status = status;
        magnus_phase_notify(MAGNUS_PHASE_LOG, &phase_request);
    }
}

/* The ONE place an HTTP/3 response head is ever handed to nghttp3
 * (cycle1631) -- the h3 analogue of magnus_h2_submit_response() in
 * src/magnus.c, with the identical contract, and deliberately a
 * near-verbatim twin of it so the two protocols cannot drift. Every h3
 * response of every kind (status-only, text, static, streamed static,
 * proxy, cache hit) goes through here, which is what gives HTTP/3 a
 * single pre-submit point for MAGNUS_PHASE_RESPONSE.
 *
 * A blocked response is replaced by a status-only 500 "phase error",
 * submitted here directly (re-entering would hit the `_blocked` latch
 * forever) and with no data reader -- several callers have already
 * mmap()ed or malloc()ed their body into stream->mmap_base by this
 * point, and framing the blocked response with that body is exactly
 * what must not happen; magnus_quic_http_stream_free() releases it.
 *
 * `record` is false only for magnus_quic_proxy_submit_response(), which
 * records on its own after deciding the submission succeeded.
 *
 * Returns 0 if the caller's response was submitted, 1 if RESPONSE
 * blocked it (a 500 was submitted and recorded in its place), -1 if
 * nghttp3 itself refused the submission (nothing submitted, nothing
 * recorded). */
static const uint8_t magnus_quic_phase_error_body[] = "phase error\n";

static nghttp3_ssize
magnus_quic_read_phase_error(nghttp3_conn *conn, int64_t stream_id,
                             nghttp3_vec *vec, size_t veccnt, uint32_t *pflags,
                             void *conn_user_data, void *stream_user_data)
{
    (void) conn;
    (void) stream_id;
    (void) veccnt;
    (void) conn_user_data;
    (void) stream_user_data;
    vec[0].base = (uint8_t *) magnus_quic_phase_error_body;
    vec[0].len = sizeof(magnus_quic_phase_error_body) - 1;
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 1;
}

static int
magnus_quic_submit_response(magnus_quic_connection_t *connection,
                            magnus_quic_stream_t *stream, unsigned status,
                            const nghttp3_nv *headers, size_t count,
                            const nghttp3_data_reader *reader, bool record)
{
    if (stream == NULL) return -1;
    if (!stream->phase_response_done) {
        magnus_request_t phase_request;
        const char *method = stream->parsed.method[0] != '\0'
            ? stream->parsed.method : "-";
        const char *target = stream->parsed.target[0] != '\0'
            ? stream->parsed.target : "-";
        stream->phase_response_done = true;
        magnus_phase_request_begin(&phase_request, MAGNUS_PROTOCOL_HTTP3,
                                   method, target,
                                   stream->request_id[0] != '\0'
                                       ? stream->request_id : NULL);
        phase_request.status = status;
        if (!magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE, &phase_request))
            stream->phase_response_blocked = true;
        if (phase_request.request_id[0] != '\0') {
            memcpy(stream->request_id, phase_request.request_id,
                   sizeof(stream->request_id));
        }
    }
    if (stream->phase_response_blocked) {
        bool head_only = stream->head_only
            || strcmp(stream->parsed.method, "HEAD") == 0;
        nghttp3_nv blocked[5];
        nghttp3_data_reader blocked_reader = {
            .read_data = magnus_quic_read_phase_error,
        };
        if (stream->request_id[0] == '\0')
            magnus_generate_request_id(stream->request_id);
        blocked[0] = magnus_quic_nv(":status", "500");
        blocked[1] = magnus_quic_nv("server", "Magnus");
        blocked[2] = magnus_quic_nv("content-type", "text/plain");
        blocked[3] = magnus_quic_nv("content-length", "12");
        blocked[4] = magnus_quic_nv("x-magnus-request-id", stream->request_id);
        magnus_quic_check_result(
            nghttp3_conn_submit_response(connection->http3_conn,
                                         stream->stream_id, blocked, 5,
                                         head_only ? NULL : &blocked_reader),
            "nghttp3_conn_submit_response");
        magnus_quic_record_response(stream, 500);
        return 1;
    }
    {
        /* Recorded whether or not nghttp3 accepted the submission --
         * exactly what every `(void) nghttp3_conn_submit_response()`
         * call site this funnel replaced already did, preserved rather
         * than quietly tightened. magnus_quic_proxy_submit_response()
         * is the one caller that cares about the difference, and it
         * passes record=false and records itself. */
        int rv = nghttp3_conn_submit_response(connection->http3_conn,
                                              stream->stream_id, headers,
                                              count, reader);
        if (record) magnus_quic_record_response(stream, status);
        return rv != 0 ? -1 : 0;
    }
}

static void
magnus_quic_http_submit_status(magnus_quic_connection_t *connection,
                               magnus_quic_stream_t *stream, const char *status)
{
    nghttp3_nv headers[4] = {0};
    size_t count = 2;
    if (stream != NULL && stream->request_id[0] == '\0')
        magnus_generate_request_id(stream->request_id);
    headers[0] = magnus_quic_nv(":status", status);
    headers[1] = magnus_quic_nv("server", "Magnus");
    if (stream != NULL && stream->request_id[0] != '\0') {
        headers[count++] = magnus_quic_nv("x-magnus-request-id",
                                          stream->request_id);
    }
    /* 405 and 429 share the last slot. Early rejections have no route. */
    if (stream != NULL && status != NULL && strcmp(status, "405") == 0)
        headers[count++] = magnus_quic_nv("allow", stream->allow_relay_methods
            ? MAGNUS_RELAY_METHODS : "GET, HEAD");
    else if (stream != NULL && status != NULL && strcmp(status, "429") == 0
             && stream->retry_after.seconds[0] != '\0')
        headers[count++] = magnus_quic_nv("retry-after", stream->retry_after.seconds);
    magnus_quic_check_result(
        magnus_quic_submit_response(connection, stream,
                                    (unsigned) strtoul(status, NULL, 10),
                                    headers, count, NULL, true),
        "magnus_quic_submit_response");
}

static nghttp3_ssize
magnus_quic_http_read_file(nghttp3_conn *conn, int64_t stream_id,
                           nghttp3_vec *vec, size_t veccnt, uint32_t *pflags,
                           void *conn_user_data, void *stream_user_data)
{
    magnus_quic_stream_t *stream = stream_user_data;
    (void) conn;
    (void) stream_id;
    (void) veccnt;
    (void) conn_user_data;
    /* The whole body in one vec, EOF immediately -- whatever
     * stream->mmap_base/mmap_length currently point at (a static
     * file's mmap, roadmap 4b, or a /healthz//metrics malloc()ed copy,
     * roadmap 4c -- magnus_quic_stream_t's own comment on
     * body_is_malloc has the full story on why one pair of fields
     * covers both). A zero-length body is valid input (vec.len 0, base
     * non-NULL or NULL) and nghttp3 handles it correctly as "no body". */
    vec[0].base = stream->mmap_base != NULL
        ? (uint8_t *) stream->mmap_base + stream->body_offset : NULL;
    vec[0].len = stream->body_window != 0
        ? stream->body_window : stream->mmap_length - stream->body_offset;
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 1;
}

/* Static and proxy output share the same ACK-owned chunk reader. */
static nghttp3_ssize magnus_quic_proxy_read_body(nghttp3_conn *, int64_t,
    nghttp3_vec *, size_t, uint32_t *, void *, void *);
static nghttp3_ssize
magnus_quic_http_read_stream_compressed(nghttp3_conn *conn, int64_t stream_id,
                                        nghttp3_vec *vec, size_t veccnt,
                                        uint32_t *pflags, void *conn_user_data,
                                        void *stream_user_data)
{
    magnus_quic_stream_t *stream = stream_user_data;
    if (!stream->body_chunk && !stream->response_complete)
        enqueue(stream, STATIC_STEP);
    return magnus_quic_proxy_read_body(conn, stream_id, vec, veccnt, pflags,
                                       conn_user_data, stream);
}

static int
static_step(magnus_quic_stream_t *stream)
{
    size_t consumed = 0;
    size_t produced = 0;
    bool done = false;
    bool ok;
    unsigned char outbuf[MAGNUS_STREAM_COMPRESS_CHUNK];
    if (stream->stream_compress_inbuf_sent
            == stream->stream_compress_inbuf_length
        && !stream->stream_compress_input_eof) {
        ssize_t got = pread(stream->file_fd, stream->stream_compress_inbuf,
                            MAGNUS_STREAM_COMPRESS_CHUNK,
                            stream->file_offset);
        if (got < 0) return NGHTTP3_ERR_CALLBACK_FAILURE;
        if (got == 0) {
            stream->stream_compress_input_eof = true;
        } else {
            stream->stream_compress_inbuf_length = (size_t) got;
            stream->stream_compress_inbuf_sent = 0;
            stream->file_offset += got;
        }
    }
    ok = magnus_stream_compress_step(stream->stream_compress,
        stream->stream_compress_inbuf + stream->stream_compress_inbuf_sent,
        stream->stream_compress_inbuf_length
            - stream->stream_compress_inbuf_sent,
        stream->stream_compress_input_eof, &consumed, outbuf,
        sizeof(outbuf), &produced, &done);
    magnus_turn_compress_charge(ok ? consumed + produced : 2 * sizeof(outbuf));
    if (!ok) return NGHTTP3_ERR_CALLBACK_FAILURE;
    stream->stream_compress_inbuf_sent += consumed;
    if (produced) {
        stream->body_chunk = malloc(produced);
        if (!stream->body_chunk) return -1;
        memcpy(stream->body_chunk, outbuf, produced);
        stream->body_chunk_length = produced;
    } else if (!done) {
        enqueue(stream, STATIC_STEP);
        return 0;
    }
    stream->response_complete = done;
    stream->nghttp3_wants_resume = false;
    return nghttp3_conn_resume_stream(stream->owner->http3_conn, stream->stream_id);
}

/* /healthz and /metrics (roadmap 4c): `body` is copied into a malloc()ed
 * buffer that outlives this call (unlike the caller's own stack buffer
 * for /metrics -- magnus_build_metrics() writes into one that does not),
 * reusing magnus_quic_http_read_file() as the data-reader exactly like
 * the static-file path does, just over a copy instead of an mmap. */
static void
magnus_quic_http_submit_text(magnus_quic_connection_t *connection,
                             magnus_quic_stream_t *stream, const char *status,
                             const char *content_type, const char *body)
{
    size_t length = strlen(body);
    char content_length[32];
    nghttp3_nv headers[5];
    size_t count = 4;
    int rendered = 0;

    /* RT-154: the snprintf() return value used to be dropped here and
     * at the other six header-value renders in this file. These are NOT
     * cases where truncation may be waved through -- the result goes
     * out on the wire as a `content-length`, a `:status` or a
     * `content-range`, and a cut value is a framing defect, not a
     * cosmetic one -- so each is checked and fails the response closed
     * instead. Unreachable at every site (here: "%zu" of a size_t is at
     * most 20 digits against a 32-byte buffer), but a checker cannot
     * prove that and SECURE-CODING.md does not accept an argument in
     * place of a check. */
    rendered = snprintf(content_length, sizeof(content_length), "%zu", length);
    if (rendered < 0 || (size_t) rendered >= sizeof(content_length)) {
        magnus_quic_http_submit_status(connection, stream, "500");
        return;
    }
    headers[0] = magnus_quic_nv(":status", status);
    headers[1] = magnus_quic_nv("server", "Magnus");
    headers[2] = magnus_quic_nv("content-type", content_type);
    headers[3] = magnus_quic_nv("content-length", content_length);
    if (stream != NULL && stream->request_id[0] != '\0') {
        headers[count++] = magnus_quic_nv("x-magnus-request-id",
                                          stream->request_id);
    }
    if (stream->head_only) {
        magnus_quic_check_result(
            magnus_quic_submit_response(connection, stream,
                                        (unsigned) strtoul(status, NULL, 10),
                                        headers, count, NULL, true),
            "magnus_quic_submit_response");
        return;
    }
    if (length > 0) {
        stream->mmap_base = malloc(length);
        if (stream->mmap_base == NULL) {
            magnus_quic_http_submit_status(connection, stream, "500");
            return;
        }
        memcpy(stream->mmap_base, body, length);
        stream->mmap_length = length;
        stream->body_is_malloc = true;
    }
    {
        nghttp3_data_reader reader = { .read_data = magnus_quic_http_read_file };
        magnus_quic_check_result(
            magnus_quic_submit_response(connection, stream,
                                        (unsigned) strtoul(status, NULL, 10),
                                        headers, count, &reader, true),
            "magnus_quic_submit_response");
    }
}

/* --- HTTP/3 proxy dispatch (roadmap Phase 4d) --------------------------
 *
 * A literal "/proxy" path prefix relayed to the same plain
 * magnus_cluster every HTTP/1.1 and HTTP/2 "/proxy" request already
 * uses (src/magnus_static.h), translated into an HTTP/1.1 request and
 * back via magnus_proxy_sanitize_response_headers() -- the exact same
 * hop-by-hop-stripping/framing logic every other protocol's own proxy
 * path already shares, so no protocol can drift into forwarding a
 * response differently from the others.
 *
 * Deliberately its own narrower first increment, the same "narrow the
 * first cut, extend later" call every other new protocol surface in
 * this codebase has made (Phase 1e's own HTTP/2 work, Phase 3's L4
 * work, and 4a/4b/4c immediately before this): a single attempt against
 * one selected endpoint (no retry budget), a fresh connection every
 * time (no magnus_upstream_pool reuse), no session affinity cookie, no
 * response caching. GET/HEAD only -- magnus_quic_http_dispatch()'s own
 * method validation already guarantees that by the time this runs, so
 * no request body relay is needed either. Each of those is a real,
 * separately-scoped later increment, not silently missing. */

static char *
magnus_quic_proxy_find_header_end(char *buffer, size_t length)
{
    size_t index;
    for (index = 3; index < length; index++) {
        if (buffer[index - 3] == '\r' && buffer[index - 2] == '\n'
            && buffer[index - 1] == '\r' && buffer[index] == '\n')
            return &buffer[index + 1];
    }
    return NULL;
}

/* Appends `data`/`len` to stream->cache_capture (growable, doubling,
 * bounded by magnus_cache_entry_byte_limit()) -- the h3 analogue of
 * magnus_h2_proxy_cache_capture(), same shape exactly. A no-op once
 * cache_capture_overflowed is already true (or on this call's own
 * allocation failure, which sets it) -- capture is always a pure,
 * silently-declinable side observation of a response this stream is
 * relaying to the client regardless, so its failure must never affect
 * (or even be visible to) the normal relay path at all. */
static void
magnus_quic_proxy_cache_capture(magnus_quic_stream_t *stream,
                                const char *data, size_t len)
{
    if (!stream->cache_enabled || stream->cache_capture_overflowed
        || len == 0)
        return;
    if (stream->cache_capture_length + len > magnus_cache_entry_byte_limit()) {
        stream->cache_capture_overflowed = true;
        return;
    }
    if (stream->cache_capture_length + len > stream->cache_capture_capacity) {
        size_t new_capacity = stream->cache_capture_capacity == 0
            ? MAGNUS_QUIC_PROXY_BUFFER : stream->cache_capture_capacity * 2;
        char *grown;
        while (new_capacity < stream->cache_capture_length + len)
            new_capacity *= 2;
        grown = realloc(stream->cache_capture, new_capacity);
        if (grown == NULL) {
            stream->cache_capture_overflowed = true;
            return;
        }
        stream->cache_capture = grown;
        stream->cache_capture_capacity = new_capacity;
    }
    memcpy(stream->cache_capture + stream->cache_capture_length, data, len);
    stream->cache_capture_length += len;
}

/* Appends `data`/`len` to stream->compress_capture (growable, doubling)
 * -- the h3 analogue of magnus_h2_proxy_compress_capture()/
 * magnus_proxy_compress_capture(), same shape exactly. Unlike
 * cache_capture just above, this one's failure is NOT silently
 * tolerable -- see either of those functions' own identical comment
 * for the full rationale (this response has no uncompressed client-
 * facing state to fall back to, since compression is exactly why
 * nothing was ever submitted yet). Check actual bytes independently
 * of the declared Content-Length. */
static bool
magnus_quic_proxy_compress_capture(magnus_quic_stream_t *stream,
                                   const char *data, size_t len)
{
    if (len == 0) return true;
    if (len > MAGNUS_COMPRESSION_MAX_SIZE - stream->compress_capture_length)
        return false;
    if (stream->compress_capture_length + len
        > stream->compress_capture_capacity) {
        size_t new_capacity = stream->compress_capture_capacity == 0
            ? MAGNUS_QUIC_PROXY_BUFFER : stream->compress_capture_capacity * 2;
        char *grown;
        while (new_capacity < stream->compress_capture_length + len)
            new_capacity *= 2;
        grown = realloc(stream->compress_capture, new_capacity);
        if (grown == NULL) return false;
        stream->compress_capture = grown;
        stream->compress_capture_capacity = new_capacity;
    }
    memcpy(stream->compress_capture + stream->compress_capture_length, data,
          len);
    stream->compress_capture_length += len;
    return true;
}

static void
magnus_quic_proxy_teardown_upstream(magnus_quic_stream_t *stream)
{
    if (stream->upstream_tls != NULL) {
        SSL_free(stream->upstream_tls);
        stream->upstream_tls = NULL;
    }
    stream->upstream_tls_handshaking = false;
    if (stream->upstream_fd < 0) return;
    if (!stream->paused)
        magnus_ep_detach(magnus_global_epoll_fd, stream->upstream_fd);
    magnus_quic_upstream_owner[stream->upstream_fd] = NULL;
    magnus_quic_upstream_connection[stream->upstream_fd] = NULL;
    magnus_ep_close_detached(&stream->upstream_fd);
    if (stream->cluster_endpoint_counted) {
        magnus_cluster_endpoint_end(&magnus_cluster, stream->endpoint_index);
        stream->cluster_endpoint_counted = false;
    }
}

/* Ends a proxy-dispatched stream before any response headers have gone
 * out -- the h3 analogue of magnus_h2_proxy_fail()/magnus_proxy_fail().
 * Every call site here is, by this function's own contract, a pre-header
 * failure (connect refused/timed out, a mid-request send() error, a
 * malformed/oversized/unparseable upstream response, an upstream read
 * timeout) -- exactly the class magnus_proxy_connect_failed()'s own
 * centralized magnus_cluster_result(false) call covers for h1, and
 * magnus_h2_proxy_fail()/magnus_h2_proxy_connect_failed() covers for
 * h2. Recording the failure here, once, keeps every one of this
 * function's callers from having to remember to do it themselves --
 * the gap this comment used to describe before roadmap 4g (found live:
 * a killed upstream correctly produced its 502 but never actually
 * degraded /metrics' own magnus_upstream_healthy, since only the
 * *synchronous* connect()-failed branch recorded a failure -- the far
 * more common asynchronous EINPROGRESS-then-EPOLLOUT failure path here
 * never did). A stream that already reached
 * magnus_quic_proxy_receive_headers() successfully has already recorded
 * its own success (see that function's own magnus_cluster_result(true)
 * call) before any of *this* function's callers can run, so there is no
 * double-counting risk from always recording a failure here.
 *
 * Roadmap 4g: also retries against a freshly-selected endpoint, bounded
 * by MAGNUS_QUIC_PROXY_MAX_ATTEMPTS total attempts, exactly the same
 * shape magnus_h2_proxy_connect_failed()'s own retry has -- this is the
 * *asynchronous*-failure counterpart to magnus_quic_proxy_start()'s own
 * synchronous-failure retry loop, so between the two, every pre-header
 * failure this stream can hit gets the same retry budget regardless of
 * which stage detected it. Every accumulated per-attempt field
 * (header_accum/headers_received/upstream_eof/proxy_request_sent/
 * upstream_headers_sent) is reset before the retry connect -- stale
 * from the failed attempt, and magnus_quic_proxy_teardown_upstream()
 * itself does not touch them (it only ever closes the fd and stops
 * counting this stream against the endpoint's own active_requests).
 *
 * Cycle2231 RT-133: that retry is now gated on
 * magnus_proxy_retry_permitted() (src/magnus_static.h), the same one
 * rule H1 and H2 ask -- so an upstream that accepted the connection,
 * consumed the whole request and then closed with no response byte at
 * all is answered immediately instead of having its request replayed
 * against another endpoint. See that helper's own comment for why the
 * stale-pooled-keep-alive race is the one exception. This stream's
 * request is replayable iff its method is idempotent: an H3 proxy
 * request never carries a body upstream in the first place (there is no
 * Content-Length in the block built by magnus_quic_proxy_start(), and no
 * body_sent field to go with it), so the bodyless half of the rule holds
 * here by construction rather than by test. upstream_eof joined the
 * reset list in the same change: a replay that *succeeds* must not
 * inherit the failed attempt's EOF and declare the fresh response
 * complete (magnus_quic_proxy_maybe_complete()) before it is. */
static unsigned
magnus_quic_status_to_uint(const char *status)
{
    if (status == NULL) return 0;
    if (strcmp(status, "500") == 0) return 500;
    if (strcmp(status, "502") == 0) return 502;
    if (strcmp(status, "503") == 0) return 503;
    if (strcmp(status, "504") == 0) return 504;
    return 0;
}

static bool
magnus_quic_try_serve_stale(magnus_quic_connection_t *connection,
                            magnus_quic_stream_t *stream,
                            unsigned error_status)
{
    magnus_cache_entry_t *stale_entry = NULL;
    if (connection == NULL || stream == NULL || !stream->cache_enabled
        || stream->phase_response_blocked
        || !magnus_cache_status_allows_stale_on_error(error_status))
        return false;
    stale_entry = magnus_cache_lookup_normalized(stream->cache_host,
                                                 stream->cache_target);
    if (!magnus_cache_entry_can_serve_stale_on_error(
            stale_entry, magnus_cache_now_ms()))
        return false;
    magnus_quic_proxy_teardown_upstream(stream);
    magnus_quic_submit_cached_response(connection, stream, stale_entry,
                                       "STALE");
    return true;
}

static void
magnus_quic_proxy_fail(magnus_quic_connection_t *connection,
                       magnus_quic_stream_t *stream, const char *status)
{
    size_t failed_endpoint = stream->endpoint_index;
    bool pooled_connection = stream->upstream_requests_served > 0;
    bool retry_permitted = stream->interim_count == 0
        && magnus_proxy_retry_permitted(
        stream->proxy_request_sent != 0,
        pooled_connection,
        magnus_method_idempotent(stream->parsed.method));
    /* Cycle1831 RT-145: match H1/H2 stale-pooled retry handling (see
     * magnus_proxy_stale_pooled_retry() in src/magnus_static.h). */
    bool stale_pooled_retry = magnus_proxy_stale_pooled_retry(
        pooled_connection, strcmp(status, "504") == 0,
        stream->header_accum, retry_permitted,
        stream->attempt, MAGNUS_QUIC_PROXY_MAX_ATTEMPTS);
    dequeue(stream);
    release_capture(stream);
    free(stream->compress_capture);
    stream->compress_capture = NULL;
    stream->compress_capture_capacity = stream->compress_capture_length = 0;
    stream->compress_pending = false;
    if (!stale_pooled_retry) {
        magnus_cluster_result(&magnus_cluster, failed_endpoint, false,
                              magnus_now_ms_local());
    }
    magnus_quic_proxy_teardown_upstream(stream);
    if (retry_permitted
        && stream->attempt < MAGNUS_QUIC_PROXY_MAX_ATTEMPTS) {
        int endpoint = magnus_cluster_select(&magnus_cluster,
                                             magnus_now_ms_local(), NULL,
                                             stream->effective_client_address);
        if (endpoint >= 0) {
            int retry_rc = 0;
            stream->attempt++;
            stream->header_accum = 0;
            stream->upstream_eof = false;
            stream->chunks = (magnus_chunks_t) {0};
            stream->headers_received = false;
            stream->proxy_request_sent = 0;
            stream->upstream_headers_sent = false;
            retry_rc = magnus_quic_proxy_connect_endpoint(connection, stream,
                                                          (size_t) endpoint,
                                                          !stale_pooled_retry);
            if (retry_rc == 0) {
                /* Deviated from whatever selection produced the failed
                 * attempt (roadmap 4h, matching
                 * magnus_h2_proxy_connect_failed()'s identical
                 * unconditional refresh here): the cookie must reflect
                 * the endpoint actually used now, not the one that just
                 * failed. */
                stream->issue_affinity_cookie = true;
                magnus_encode_affinity_cookie(stream->affinity_key,
                                              sizeof(stream->affinity_key),
                                              (size_t) endpoint);
                return;
            }
            if (retry_rc == MAGNUS_CONNECT_UNAVAILABLE) {
                if (magnus_quic_try_serve_stale(connection, stream, 503))
                    return;
                if (stream->cache_miss_pending) {
                    magnus_cache_record_miss();
                    stream->cache_miss_pending = false;
                }
                magnus_quic_http_submit_status(connection, stream, "503");
                return;
            }
            magnus_cluster_result(&magnus_cluster, (size_t) endpoint, false,
                                  magnus_now_ms_local());
        } else if (stale_pooled_retry) {
            magnus_cluster_result(&magnus_cluster, failed_endpoint, false,
                                  magnus_now_ms_local());
        }
    }
    if (magnus_quic_try_serve_stale(connection, stream,
                                    magnus_quic_status_to_uint(status)))
        return;
    if (stream->cache_miss_pending) {
        magnus_cache_record_miss();
        stream->cache_miss_pending = false;
    }
    magnus_quic_http_submit_status(connection, stream, status);
}

/* Ends a proxy-dispatched stream after response headers were already
 * submitted -- no fresh status is possible any more (same reasoning as
 * magnus_h2_proxy_abort()), so the stream's write side is shut down
 * abruptly instead; the client sees this as a truncated response, the
 * same as an abruptly closed HTTP/1.1 connection mid-body. */
static void
magnus_quic_proxy_abort(magnus_quic_connection_t *connection,
                        magnus_quic_stream_t *stream)
{
    dequeue(stream);
    stream->stopped = true;
    stream->server_reset = true;
    magnus_quic_proxy_teardown_upstream(stream);
    magnus_quic_check_result(
        ngtcp2_conn_shutdown_stream_write(connection->conn, 0,
                                          stream->stream_id,
                                          NGHTTP3_H3_INTERNAL_ERROR),
        "ngtcp2_conn_shutdown_stream_write");
}

static int
magnus_quic_proxy_attach_upstream(magnus_quic_connection_t *connection,
                                  magnus_quic_stream_t *stream,
                                  size_t endpoint_index, int fd,
                                  bool connected, unsigned requests_served, unsigned limit,
                                  SSL *tls, bool tls_handshaking)
{
    struct epoll_event event;
    if (fd < 0 || fd >= MAGNUS_MAX_FDS) {
        if (tls != NULL) SSL_free(tls);
        magnus_quic_close_fd_preserve_errno(fd, "quic proxy socket");
        return -1;
    }
    /* Defense-in-depth: never attach a plaintext socket to a TLS-marked
     * upstream endpoint. */
    if (endpoint_index < MAGNUS_MAX_UPSTREAMS
        && magnus_cluster.endpoints[endpoint_index].tls && tls == NULL) {
        magnus_quic_close_fd_preserve_errno(fd, "quic proxy socket");
        return -1;
    }
    stream->upstream_fd = fd;
    stream->upstream_tls = tls;
    stream->upstream_tls_handshaking = tls_handshaking;
    stream->upstream_connected = connected;
    stream->upstream_requests_served = requests_served;
    stream->upstream_limit = limit;
    stream->endpoint_index = endpoint_index;
    magnus_cluster_endpoint_begin(&magnus_cluster, endpoint_index);
    stream->cluster_endpoint_counted = true;
    stream->connect_started = magnus_quic_steady_seconds();
    stream->last_activity = stream->connect_started;
    magnus_quic_upstream_owner[fd] = stream;
    magnus_quic_upstream_connection[fd] = connection;
    event = (struct epoll_event) { .events = EPOLLOUT | EPOLLRDHUP };
    if (magnus_ep_ctl(magnus_global_epoll_fd, EPOLL_CTL_ADD, fd, &event) < 0) {
        magnus_quic_upstream_owner[fd] = NULL;
        magnus_quic_upstream_connection[fd] = NULL;
        if (stream->upstream_tls != NULL) {
            SSL_free(stream->upstream_tls);
            stream->upstream_tls = NULL;
        }
        stream->upstream_tls_handshaking = false;
        magnus_quic_close_fd_preserve_errno(fd, "quic proxy socket");
        stream->upstream_fd = -1;
        if (stream->cluster_endpoint_counted) {
            magnus_cluster_endpoint_end(&magnus_cluster, endpoint_index);
            stream->cluster_endpoint_counted = false;
        }
        return -1;
    }
    return 0;
}

static int
magnus_quic_proxy_connect_endpoint(magnus_quic_connection_t *connection,
                                   magnus_quic_stream_t *stream,
                                   size_t endpoint_index, bool allow_pool)
{
    struct sockaddr_in address = {0};
    int fd;
    int result;
    if (allow_pool) {
        unsigned pooled_requests_served = 0;
        unsigned pooled_limit = 0;
        SSL *pooled_tls = NULL;
        int pooled_fd = magnus_pool_checkout(endpoint_index,
                                             &pooled_requests_served, &pooled_limit,
                                             &pooled_tls);

        if (pooled_fd >= 0) {
            if (magnus_quic_proxy_attach_upstream(connection, stream,
                                                  endpoint_index, pooled_fd,
                                                  true, pooled_requests_served, pooled_limit,
                                                  pooled_tls, false) == 0)
                return 0;
        }
    }
    if (!magnus_endpoint_sockaddr(endpoint_index, &address)) return -1;
    fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        int sock_errno = errno;
        return magnus_errno_resource_exhausted(sock_errno)
            ? MAGNUS_CONNECT_UNAVAILABLE : -1;
    }
    if (fd >= MAGNUS_MAX_FDS) {
        magnus_quic_close_fd_preserve_errno(fd, "quic proxy socket");
        return MAGNUS_CONNECT_UNAVAILABLE;
    }
    result = connect(fd, (struct sockaddr *) &address, sizeof(address));
    if (result < 0 && errno != EINPROGRESS) {
        int conn_errno = errno;
        magnus_quic_close_fd_preserve_errno(fd, "quic proxy connect");
        return magnus_errno_resource_exhausted(conn_errno)
            ? MAGNUS_CONNECT_UNAVAILABLE : -1;
    }
    {
        /* TLS-upstream support matching HTTP/1.1 and HTTP/2: never fall
         * back to plaintext for an https:// endpoint. */
        SSL *tls = NULL;
        if (endpoint_index < MAGNUS_MAX_UPSTREAMS
            && magnus_cluster.endpoints[endpoint_index].tls) {
            tls = magnus_upstream_tls_new(
                endpoint_index,
                magnus_cluster.endpoints[endpoint_index].address, fd);
            if (tls == NULL) {
                magnus_quic_close_fd_preserve_errno(fd, "quic proxy socket");
                return -1;
            }
        }
        return magnus_quic_proxy_attach_upstream(connection, stream,
                                                 endpoint_index, fd,
                                                 result == 0, 0,
                                                 MAGNUS_POOL_MAX_REQUESTS_PER_CONNECTION, tls,
                                                 tls != NULL);
    }
}

/* nghttp3 read_data callback for a proxy-dispatched stream's response
 * body -- hands off stream->body_chunk *once* (see magnus_quic_stream_t's
 * own comment on why one chunk at a time, freed only once acked, rather
 * than a reused buffer). Returns NGHTTP3_ERR_WOULDBLOCK, per nghttp3's
 * own documented contract for this callback, whenever there is no
 * not-yet-offered chunk but the response is not known complete yet --
 * magnus_quic_proxy_stream_response() calls nghttp3_conn_resume_stream()
 * the next time it actually offers a new one. */
static nghttp3_ssize
magnus_quic_proxy_read_body(nghttp3_conn *conn, int64_t stream_id,
                            nghttp3_vec *vec, size_t veccnt, uint32_t *pflags,
                            void *conn_user_data, void *stream_user_data)
{
    magnus_quic_stream_t *stream = stream_user_data;
    (void) conn;
    (void) stream_id;
    (void) veccnt;
    (void) conn_user_data;
    if (stream->body_chunk != NULL && !stream->body_chunk_offered) {
        vec[0].base = stream->body_chunk;
        vec[0].len = stream->body_chunk_length;
        stream->body_chunk_offered = true;
        stream->body_offered_total += stream->body_chunk_length;
        stream->body_chunk_end_offset = stream->body_offered_total;
        if (stream->response_complete) *pflags |= NGHTTP3_DATA_FLAG_EOF;
        return 1;
    }
    if (stream->body_chunk == NULL && stream->response_complete) {
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }
    stream->nghttp3_wants_resume = true;
    return NGHTTP3_ERR_WOULDBLOCK;
}

/* Converts a magnus_proxy_sanitize_response_headers() text block into
 * HTTP/3 response headers and submits them -- the h3 analogue of
 * magnus_h2_proxy_submit_response(), same reasoning for dropping the
 * `Connection` header sanitize always appends (forbidden by RFC 9114
 * 4.2 the same way RFC 9113 8.2.2 forbids it for h2; an h3 stream's
 * lifetime is governed by its own FIN/reset, not a client-facing
 * keep-alive/close choice per response) and lowercasing every other
 * field name (an HTTP/1.x upstream's casing is not guaranteed to
 * already be, and both h2 and h3 field names must be). */
static int
magnus_quic_proxy_submit_response(magnus_quic_connection_t *connection,
                                  magnus_quic_stream_t *stream,
                                  unsigned status, char *sanitized)
{
    nghttp3_nv headers[25] = {0}; /* 24 translated fields plus the local ID */
    char name_storage[24][64];
    size_t count = 0;
    char status_text[8];
    char *saveptr = NULL;
    char *line;
    nghttp3_data_reader reader = { .read_data = magnus_quic_proxy_read_body };
    int rendered = 0;

    /* RT-154: see magnus_quic_http_submit_text(). `status` is already
     * range-checked to 100..599 upstream, so three digits into an
     * 8-byte buffer; the failure arm returns -1, which every caller of
     * this function already treats as "could not submit". */
    rendered = snprintf(status_text, sizeof(status_text), "%u", status);
    if (rendered < 0 || (size_t) rendered >= sizeof(status_text)) return -1;
    headers[count] = magnus_quic_nv(":status", status_text);
    count++;

    strtok_r(sanitized, "\r\n", &saveptr); /* status line, already captured */
    for (line = strtok_r(NULL, "\r\n", &saveptr);
         line != NULL && count < 24;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        char *colon = strchr(line, ':');
        char *value;
        size_t name_length;
        if (colon == NULL) continue;
        name_length = (size_t) (colon - line);
        if (name_length == 0 || name_length >= sizeof(name_storage[0]))
            continue;
        memcpy(name_storage[count], line, name_length);
        name_storage[count][name_length] = '\0';
        for (size_t i = 0; i < name_length; i++)
            name_storage[count][i]
                = (char) tolower((unsigned char) name_storage[count][i]);
        if (strcmp(name_storage[count], "connection") == 0) continue;
        value = colon + 1;
        while (*value == ' ' || *value == '\t') value++;
        headers[count] = magnus_quic_nv(name_storage[count], value);
        count++;
    }

    if (status >= 200)
        headers[count++] = magnus_quic_nv("x-magnus-request-id", stream->request_id);

    if (status < 200) {
        if (connection->http3_conn == NULL) return -1;
        return nghttp3_conn_submit_info(connection->http3_conn,
                                        stream->stream_id, headers, count);
    }

    {
        /* record=false: this caller, unlike the others, distinguishes
         * "nghttp3 refused" from "submitted" and records only in the
         * latter case -- preserved exactly. A *blocked* RESPONSE is
         * recorded (as the 500 it became) inside the funnel, and the
         * stream still counts as having had a response head submitted,
         * which is what response_headers_submitted gates. */
        int rv = magnus_quic_submit_response(connection, stream, status,
                                             headers, count,
                                             stream->head_only ? NULL : &reader,
                                             false);
        if (rv < 0) return -1;
        stream->response_headers_submitted = true;
        if (rv == 0) magnus_quic_record_response(stream, status);
    }
    return 0;
}

/* Runs after upstream detach. A local failure gets a direct 502,
 * never an endpoint penalty or retry. */
static int
magnus_quic_proxy_finish_compression(magnus_quic_connection_t *connection,
                                     magnus_quic_stream_t *stream)
{
    unsigned char *compressed = NULL;
    size_t compressed_length = 0;
    bool compressed_ok;
    char sanitize_scratch[MAGNUS_QUIC_PROXY_HEADER_LIMIT + 1];
    char sanitized[MAGNUS_QUIC_PROXY_SANITIZED_LIMIT];
    magnus_proxy_response_info_t info;
    int sanitized_length;

    magnus_turn_compress_charge(stream->compress_capture_length);
    compressed_ok = magnus_compress(stream->compress_encoding,
        (unsigned char *) stream->compress_capture,
        stream->compress_capture_length, &compressed, &compressed_length)
        == 0;

    memcpy(sanitize_scratch, stream->compress_raw_headers,
          stream->compress_raw_headers_length + 1);
    sanitized_length = magnus_proxy_sanitize_response_headers_ex(sanitize_scratch,
        stream->compress_raw_headers_length, sanitized, sizeof(sanitized),
        stream->issue_affinity_cookie ? stream->affinity_key : NULL,
        true /* client_wants_close: N/A for h3, same reasoning as the
              * first sanitize call already had */,
        compressed_ok ? compressed_length : (size_t) -1,
        compressed_ok ? magnus_encoding_name(stream->compress_encoding) : NULL,
        &info, NULL, true /* H3 is TLS: Secure cookie */);
    if (sanitized_length < 0) {
        free(compressed);
        return -1;
    }

    if (compressed_ok) {
        stream->body_chunk = compressed;
        stream->body_chunk_length = compressed_length;
    } else {
        /* gzip's own allocation failed -- fall back to relaying the
         * already-captured raw bytes uncompressed rather than losing
         * the response; ownership transfers straight over, no extra
         * copy. */
        stream->body_chunk = (uint8_t *) stream->compress_capture;
        stream->body_chunk_length = stream->compress_capture_length;
        stream->compress_capture = NULL;
        stream->compress_capture_capacity = 0;
    }
    free(stream->compress_capture); /* no-op in the compressed case
                                      * (already NULLed in the fallback
                                      * case just above) */
    stream->compress_capture = NULL;
    stream->compress_capture_length = 0;
    stream->compress_capture_capacity = 0;

    return magnus_quic_proxy_submit_response(connection, stream, info.status,
                                              sanitized);
}

static void detach_input(magnus_quic_stream_t *stream, bool complete_by_length)
{
    if (stream->upstream_fd < 0) return;
    /* Upstream connection pooling (roadmap 4j) -- only a completion by
     * Content-Length (never one by upstream EOF, which by definition
     * means the upstream already closed its own end -- nothing left to
     * pool) of a response the upstream itself marked poolable goes back
     * into the idle pool instead of being torn down, exactly matching
     * magnus_h2_proxy_maybe_complete()'s own identical branch. */
    if (complete_by_length && stream->upstream_poolable
        && stream->upstream_fd >= 0) {
        int fd = stream->upstream_fd;
        int detached = stream->paused ? 0 : magnus_ep_detach(magnus_global_epoll_fd, fd);
        magnus_quic_upstream_owner[fd] = NULL;
        magnus_quic_upstream_connection[fd] = NULL;
        stream->upstream_fd = -1;
        if (detached == 0) {
            magnus_pool_checkin(stream->endpoint_index, fd,
                                stream->upstream_requests_served + 1, stream->upstream_limit,
                                stream->upstream_tls);
        } else {
            SSL_free(stream->upstream_tls);
            magnus_quic_close_fd_preserve_errno(fd, "quic proxy socket");
        }
        stream->upstream_tls = NULL;
        stream->upstream_tls_handshaking = false;
        if (stream->cluster_endpoint_counted) {
            magnus_cluster_endpoint_end(&magnus_cluster, stream->endpoint_index);
            stream->cluster_endpoint_counted = false;
        }
    } else {
        magnus_quic_proxy_teardown_upstream(stream);
    }
}

/* Commit the response only after all codec output is available. */
static void
magnus_quic_proxy_maybe_complete(magnus_quic_connection_t *connection,
                                 magnus_quic_stream_t *stream)
{
    bool complete_by_length = stream->has_response_length
        && stream->response_received >= stream->response_length;
    if (!stream->upstream_eof && !complete_by_length) return;

    if (stream->response_complete || stream->job == PROXY_ONE) return;
    if (stream->chunks.trailer_count > 0) {
        /* cycle0031 RT-146: the whole relayed trailer section, not just
         * grpc-status -- identical in shape to HTTP/2's own
         * magnus_h2_read_io_buffer() submit, since both take the same
         * already-filtered, already-lower-cased magnus_chunks_t::trailers
         * the HTTP/1.1 de-framer captured. */
        nghttp3_nv nv[MAGNUS_PROXY_TRAILERS_MAX];
        for (size_t i = 0; i < stream->chunks.trailer_count; i++)
            nv[i] = magnus_quic_nv(stream->chunks.trailers[i].name,
                                   stream->chunks.trailers[i].value);
        if (nghttp3_conn_submit_trailers(connection->http3_conn,
                stream->stream_id, nv, stream->chunks.trailer_count) != 0) {
            magnus_quic_proxy_abort(connection, stream);
            return;
        }
    }
    detach_input(stream, complete_by_length);
    if (stream->compress_pending) {
        enqueue(stream, PROXY_ONE);
        return;
    }
    stream->response_complete = true;
    /* Never commit a MAGNUS_PHASE_RESPONSE-blocked response to the shared
     * cache, matching HTTP/1.1's pre-capture gate. */
    if (!stream->phase_response_blocked
        && stream->cache_this_response_cacheable
        && stream->cache_capture_length == stream->response_length
        && !stream->cache_capture_overflowed) {
        magnus_cache_store_normalized(stream->cache_host, stream->cache_target,
            200, stream->cache_pending_headers,
            stream->cache_pending_headers_length, stream->cache_capture,
            stream->cache_capture_length, stream->cache_response_etag,
            stream->cache_response_last_modified, &stream->cache_freshness);
    }

    if (stream->nghttp3_wants_resume) {
        stream->nghttp3_wants_resume = false;
        if (nghttp3_conn_resume_stream(connection->http3_conn,
                                       stream->stream_id) != 0) {
            magnus_quic_proxy_abort(connection, stream);
            return;
        }
    }
}

/* The h3 analogue of magnus_h2_proxy_receive_headers(): accumulates the
 * upstream response's status line + header block into stream->header_buffer
 * (may arrive split across several recv() calls), then rewrites it via
 * magnus_proxy_sanitize_response_headers() once the terminating blank
 * line is found and submits it as this stream's h3 response. Leftover
 * bytes already read past the header block become the first chunk of
 * body. Returns true once headers were fully received (whether the
 * outcome was a clean submit or a failure this stream is now done
 * for), false while still waiting for more. */
static bool
magnus_quic_proxy_receive_headers(magnus_quic_connection_t *connection,
                                  magnus_quic_stream_t *stream)
{
    char *body_start;
    size_t header_length;
    size_t leftover;
    char header_copy[MAGNUS_QUIC_PROXY_HEADER_LIMIT + 1];
    char sanitize_scratch[MAGNUS_QUIC_PROXY_HEADER_LIMIT + 1];
    char sanitized[MAGNUS_QUIC_PROXY_SANITIZED_LIMIT];
    magnus_proxy_response_info_t info;
    int sanitized_length;

next_head:
    while (stream->header_accum < MAGNUS_QUIC_PROXY_HEADER_LIMIT
           && magnus_quic_proxy_find_header_end(stream->header_buffer,
                                                 stream->header_accum) == NULL) {
        ssize_t received = magnus_upstream_socket_read(stream->upstream_fd,
            stream->upstream_tls,
            stream->header_buffer + stream->header_accum,
            MAGNUS_QUIC_PROXY_HEADER_LIMIT - stream->header_accum);
        if (received > 0) {
            stream->header_accum += (size_t) received;
            stream->last_activity = magnus_quic_steady_seconds();
            if (magnus_quic_proxy_find_header_end(stream->header_buffer,
                                                  stream->header_accum)
                != NULL)
                break;
            continue;
        }
        if (received == 0) {
            stream->upstream_eof = true;
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return false;
        magnus_quic_proxy_fail(connection, stream, "502");
        return true;
    }

    body_start = magnus_quic_proxy_find_header_end(stream->header_buffer,
                                                    stream->header_accum);
    if (body_start == NULL) {
        if (stream->upstream_eof
            || stream->header_accum == MAGNUS_QUIC_PROXY_HEADER_LIMIT) {
            magnus_quic_proxy_fail(connection, stream, "502");
            return true;
        }
        return false;
    }

    header_length = (size_t) (body_start - stream->header_buffer);
    leftover = stream->header_accum - header_length;
    memcpy(header_copy, stream->header_buffer, header_length);
    header_copy[header_length] = '\0';
    /* Scratch copy for sanitize, exactly like the h1/h2 siblings:
     * sanitize tokenizes in place and header_copy must stay pristine
     * for the compress-pending stash / streaming second call. */
    memcpy(sanitize_scratch, header_copy, header_length + 1);
    {
        size_t cacheable_prefix_length;
        sanitized_length = magnus_proxy_sanitize_response_headers_ex(sanitize_scratch,
            header_length, sanitized, sizeof(sanitized),
            stream->issue_affinity_cookie ? stream->affinity_key : NULL
            /* roadmap 4h: emits the MAGNUS_AFFINITY Set-Cookie line
             * itself when non-NULL, the same shared code path h1/h2
             * proxy dispatch already use -- see magnus_quic_stream_t's
             * own comment on issue_affinity_cookie/affinity_key. */,
            true /* client_wants_close: N/A for h3, same reasoning as h2
                  * -- see magnus_quic_proxy_submit_response()'s own
                  * comment on why the Connection header this produces
                  * is dropped either way */,
            (size_t) -1 /* compressed_content_length: this first call
                         * only ever learns the *uncompressed* framing/
                         * content-type -- see magnus_quic_proxy_finish_
                         * compression()'s own second call for the
                         * compressed one (roadmap 2a-4) */,
            NULL, &info,
            &cacheable_prefix_length /* roadmap 4i: bytes of `sanitized`
                                       * that are safe for
                                       * magnus_cache_store() -- see
                                       * this parameter's own doc
                                       * comment in magnus_proxy.h for
                                       * exactly what it excludes and
                                       * why. */,
            true /* H3 is TLS: Secure affinity cookie */);
        if (sanitized_length >= 0
            && magnus_proxy_interim(&info, stream->interim_count)
            && cacheable_prefix_length <= MAGNUS_QUIC_PROXY_SANITIZED_LIMIT - 3) {
            stream->interim_count++;
            memcpy(sanitized + cacheable_prefix_length, "\r\n", 3);
            if (magnus_quic_proxy_submit_response(connection, stream,
                                                   info.status, sanitized) < 0) {
                magnus_quic_proxy_fail(connection, stream, "502");
                return true;
            }
            memmove(stream->header_buffer, body_start, leftover);
            stream->header_accum = leftover;
            goto next_head;
        }
        if (sanitized_length < 0 || !magnus_chunks_start(&stream->chunks,
            &info, stream->head_only, body_start, &leftover, &stream->upstream_eof)
            || info.status < 200) {
            magnus_quic_proxy_fail(connection, stream, "502");
            return true;
        }

        magnus_cluster_result(&magnus_cluster, stream->endpoint_index, true,
                              magnus_now_ms_local());

        if (info.request_limit < stream->upstream_limit)
            stream->upstream_limit = info.request_limit;

        if (stream->cache_invalidate) {
            magnus_cache_invalidate_normalized(stream->cache_host,
                stream->cache_target, info.status);
            magnus_cache_invalidate_reference(stream->cache_host,
                stream->cache_target, info.status, true, info.location);
            magnus_cache_invalidate_reference(stream->cache_host,
                stream->cache_target, info.status, true, info.content_location);
        }

        /* Reverse-proxy cache revalidation (roadmap 4i): a 304 from the
         * upstream in response to the conditional GET
         * magnus_quic_proxy_start() built -- refresh the stored entry's
         * freshness window and serve it, exactly like
         * magnus_h2_proxy_receive_headers()'s own identical branch (see
         * its own comment on why nothing left to honestly answer with
         * if the entry vanished between this attempt starting and the
         * 304 arriving). */
        if (stream->cache_revalidating && info.status == 304) {
            magnus_cache_entry_t *entry;
            /* Upstream connection pooling (roadmap 4j) applies here
             * exactly like the ordinary (non-revalidation) completion
             * path does -- a 304 with no body is still a cleanly
             * framed response the upstream may have marked poolable. */
            if (info.upstream_poolable && stream->upstream_fd >= 0) {
                int fd = stream->upstream_fd;
                int detached = stream->paused ? 0 : magnus_ep_detach(magnus_global_epoll_fd, fd);
                magnus_quic_upstream_owner[fd] = NULL;
                magnus_quic_upstream_connection[fd] = NULL;
                stream->upstream_fd = -1;
                if (detached == 0) {
                    magnus_pool_checkin(stream->endpoint_index, fd,
                                        stream->upstream_requests_served + 1, stream->upstream_limit,
                                        stream->upstream_tls);
                } else {
                    SSL_free(stream->upstream_tls);
                    magnus_quic_close_fd_preserve_errno(fd, "quic proxy socket");
                }
                stream->upstream_tls = NULL;
                stream->upstream_tls_handshaking = false;
                if (stream->cluster_endpoint_counted) {
                    magnus_cluster_endpoint_end(&magnus_cluster,
                                                stream->endpoint_index);
                    stream->cluster_endpoint_counted = false;
                }
            } else {
                magnus_quic_proxy_teardown_upstream(stream);
            }
            entry = magnus_cache_lookup_normalized(stream->cache_host,
                                                   stream->cache_target);
            if (entry != NULL) {
                magnus_cache_freshness_t freshness = {0};
                if (magnus_proxy_cache_identity(&info)) {
                    magnus_cache_compute_freshness(
                        info.cache_control[0] != '\0' ? info.cache_control : NULL,
                        info.expires[0] != '\0' ? info.expires : NULL, NULL,
                        false, magnus_cache_now_ms(), &freshness);
                }
                freshness.no_transform = info.no_transform;
                freshness.initial_age = info.age;
                magnus_cache_revalidated(entry, &freshness);
                magnus_quic_submit_cached_response(connection, stream, entry,
                                                   "REVALIDATED");
                return true;
            }
            if (stream->cache_miss_pending) {
                magnus_cache_record_miss();
                stream->cache_miss_pending = false;
            }
            magnus_quic_http_submit_status(connection, stream, "502");
            return true;
        }

        /* RFC 5861 §4 stale-if-error: satisfy upstream 500/502/503/504 from a
         * stored stale entry still inside its stale-if-error window. */
        if (magnus_quic_try_serve_stale(connection, stream, info.status))
            return true;
        if (stream->cache_miss_pending) {
            magnus_cache_record_miss();
            stream->cache_miss_pending = false;
        }

        /* Decided once, right here, the moment headers (and therefore
         * Cache-Control/Expires/Vary/Set-Cookie/status) are known --
         * see magnus_h2_proxy_receive_headers()'s own identical
         * comment. */
        if (stream->cache_enabled && info.status == 200 && info.has_content_length
            && magnus_proxy_cache_identity(&info)) {
            magnus_cache_compute_freshness(
                info.cache_control[0] != '\0' ? info.cache_control : NULL,
                info.expires[0] != '\0' ? info.expires : NULL,
                NULL, info.has_set_cookie,
                magnus_cache_now_ms(), &stream->cache_freshness);
            stream->cache_freshness.initial_age = info.age;
            stream->cache_freshness.can_encode = info.can_encode;
            stream->cache_this_response_cacheable
                = stream->cache_freshness.cacheable;
        }
        if (stream->cache_this_response_cacheable) {
            memcpy(stream->cache_pending_headers, sanitized,
                  cacheable_prefix_length);
            stream->cache_pending_headers_length = cacheable_prefix_length;
            /* RT-154: two strcpy() calls whose safety rested on the
             * source fields (magnus_proxy_response_info_t::etag /
             * ::last_modified) being declared with exactly the sizes
             * these destinations have, 128 and 64. That is still true,
             * so neither can truncate -- the capacity is simply part
             * of the call now instead of a fact to go and look up. */
            magnus_strcopy_trunc(stream->cache_response_etag,
                                 sizeof(stream->cache_response_etag),
                                 info.etag);
            magnus_strcopy_trunc(stream->cache_response_last_modified,
                                 sizeof(stream->cache_response_last_modified),
                                 info.last_modified);
        }
    }

    if (info.has_content_length && leftover > info.content_length)
        leftover = info.content_length;
    if (stream->cache_this_response_cacheable)
        magnus_quic_proxy_cache_capture(stream, body_start, leftover);

    /* Preserve bytes read with headers for the first scheduled step. */
    if (stream->head_only || info.status == 204 || info.status == 304) {
        /* RFC 9110 6.3 rule 1: any response to HEAD is terminated by the
         * end of the header section regardless of its Content-Length.
         * Completing on headers prevents stalling on compliant keep-alive
         * upstreams that emit Content-Length > 0 with zero body bytes, while
         * forcing upstream_poolable = false tears down the upstream socket
         * so rogue HEAD body bytes can never poison the pool for a later
         * client (matching HTTP/1.1 and HTTP/2). */
        stream->upstream_poolable = false;
        stream->has_response_length = true;
        stream->response_length = 0;
        stream->response_received = 0;
    } else {
        stream->upstream_poolable = info.upstream_poolable;
        stream->has_response_length = info.has_content_length;
        stream->response_length = info.content_length;
        stream->response_received = leftover;
    }

    /* Roadmap 2a-4: decided once, right here, the moment headers
     * (status/content-type/content-length/an existing Content-Encoding,
     * if any) are known -- see magnus_proxy_receive_headers()'s own
     * identical HTTP/1.1 comment for the exact bounds/rationale.
     * stream->parsed (this struct's own persistent copy of the
     * client's request, the same shape magnus_h2_stream's own has) is
     * read directly here instead of needing a separate
     * proxy_accept_encoding field captured at dispatch time. */
    {
        magnus_encoding_t encoding = strcmp(stream->parsed.method, "GET") == 0
            ? magnus_http_encoding(&stream->parsed)
            : MAGNUS_ENCODING_NONE;
        bool try_compress = encoding != MAGNUS_ENCODING_NONE
            && info.can_encode
            && info.content_length <= MAGNUS_COMPRESSION_MAX_SIZE;
        /* Roadmap 2a-12: the streaming analogue of try_compress, for
         * exactly the one case its own MAGNUS_COMPRESSION_MAX_SIZE
         * bound excludes -- see magnus_proxy_receive_headers()'s own
         * identical HTTP/1.1 comment. The last slice of this whole
         * roadmap thread: HTTP/1.1 (2a-10) and HTTP/2 (2a-11) already
         * have it. */
        bool try_stream_compress = encoding != MAGNUS_ENCODING_NONE
            && info.can_encode
            && info.content_length > MAGNUS_COMPRESSION_MAX_SIZE;
        /* Reserve before capture, including partially received bodies.
         * At most 16 MiB globally and 4 MiB per connection. */
        if (try_compress && (captures >= GLOBAL_LIMIT ||
                             connection->captures >= CONNECTION_LIMIT))
            try_compress = false;
        if (try_compress) {
            captures++;
            connection->captures++;
            stream->capture_slot = true;
        }
        stream->compress_pending = try_compress;
        if (try_compress) {
            /* Defer submit_response() until the whole body is captured
             * and compressed (see magnus_quic_proxy_maybe_complete()'s
             * own finalize block) -- stash the RAW upstream header
             * block (header_copy is still pristine: sanitize
             * tokenized its own separate scratch copy) so
             * magnus_quic_proxy_finish_compression() can sanitize it a
             * second time, with the real compressed Content-Length,
             * once compression completes. Captured, not relayed, for
             * the identical reason: nothing about this response is
             * client-visible yet. */
            stream->compress_encoding = encoding;
            memcpy(stream->compress_raw_headers, header_copy,
                  header_length + 1);
            stream->compress_raw_headers_length = header_length;
            stream->compress_capture = NULL;
            stream->compress_capture_length = 0;
            stream->compress_capture_capacity = 0;
            if (!magnus_quic_proxy_compress_capture(stream, body_start,
                    leftover)) {
                magnus_quic_proxy_fail(connection, stream, "502");
                return true;
            }
        } else if (try_stream_compress) {
            /* Unlike try_compress, nothing here is deferred -- see
             * magnus_proxy_receive_headers()'s own identical HTTP/1.1
             * comment. A genuine allocation failure (the compressor
             * itself, or its input staging buffer) simply declines
             * streaming, exactly like every other protocol's own
             * identical fallback: proxy_stream_compress stays NULL,
             * proxy_stream_compressing stays false, and the plain
             * uncompressed relay below runs as if try_stream_compress
             * had been false. */
            stream->proxy_stream_compress
                = magnus_stream_compress_begin(encoding);
            if (stream->proxy_stream_compress != NULL) {
                stream->proxy_stream_compress_inbuf
                    = malloc(MAGNUS_QUIC_PROXY_BUFFER);
                if (stream->proxy_stream_compress_inbuf == NULL) {
                    magnus_stream_compress_end(stream->proxy_stream_compress);
                    stream->proxy_stream_compress = NULL;
                }
            }
        }
        if (stream->proxy_stream_compress != NULL) {
            /* Headers go out right now, via a second sanitize call
             * using the (size_t) -2 sentinel (Content-Encoding/Vary, no
             * Content-Length) -- magnus_quic_proxy_submit_response()
             * already drops the Connection header sanitize would
             * otherwise append regardless, since h3 forbids it (RFC
             * 9114 4.2), so there is no separate "force Connection:
             * close" step needed here either, same as h2. header_copy
             * is safe to reuse a second time here -- see magnus_h2_
             * proxy_receive_headers()'s own identical comment on why
             * re-tokenizing it with the same delimiter set reproduces
             * the identical partition. */
            char stream_sanitized[MAGNUS_QUIC_PROXY_SANITIZED_LIMIT];
            magnus_proxy_response_info_t stream_info = {0};
            int stream_sanitized_length = magnus_proxy_sanitize_response_headers_ex(
                header_copy, header_length, stream_sanitized,
                sizeof(stream_sanitized),
                stream->issue_affinity_cookie ? stream->affinity_key : NULL,
                true, (size_t) -2, magnus_encoding_name(encoding),
                &stream_info, NULL, true /* H3 is TLS: Secure cookie */);
            if (stream_sanitized_length < 0) {
                magnus_stream_compress_end(stream->proxy_stream_compress);
                stream->proxy_stream_compress = NULL;
                free(stream->proxy_stream_compress_inbuf);
                stream->proxy_stream_compress_inbuf = NULL;
                magnus_quic_proxy_fail(connection, stream, "502");
                return true;
            }
            stream->proxy_stream_compressing = true;
            if (magnus_quic_proxy_submit_response(connection, stream,
                    stream_info.status, stream_sanitized) != 0) {
                magnus_quic_proxy_abort(connection, stream);
                return true;
            }
            if (stream->phase_response_blocked) {
                magnus_stream_compress_end(stream->proxy_stream_compress);
                stream->proxy_stream_compress = NULL;
                free(stream->proxy_stream_compress_inbuf);
                stream->proxy_stream_compress_inbuf = NULL;
                stream->proxy_stream_compressing = false;
                stream->response_complete = true;
                magnus_quic_proxy_teardown_upstream(stream);
                return true;
            }
            if (leftover > 0) {
                memcpy(stream->proxy_stream_compress_inbuf, body_start,
                      leftover);
                stream->proxy_stream_compress_inbuf_length = leftover;
                stream->proxy_stream_compress_inbuf_sent = 0;
            }
            magnus_quic_schedule_proxy_step(connection, stream);
        } else if (!try_compress && leftover > 0 && !stream->head_only) {
            /* stream->body_chunk is necessarily NULL here (this is the
             * very first body data this stream has ever seen) -- see
             * magnus_quic_stream_t's own comment on why a fresh
             * allocation per chunk, not a reused buffer.
             *
             * Cycle2231 R-5: `!stream->head_only` -- a HEAD response
             * relays no body bytes while the Content-Length in
             * `sanitized` stays exactly what the same resource's GET
             * would report (RFC 9110 9.3.2). An upstream application
             * server behind the reverse proxy is no more obliged to
             * suppress its body for HEAD than a FastCGI script is, and
             * relaying it anyway made nghttp3 on the client side reject
             * the whole response with ERR_MALFORMED_HTTP_MESSAGING --
             * content after a HEAD is a protocol violation on H3/H2 and
             * a keep-alive desync on HTTP/1.1. response_received above
             * still counts these bytes, so completion and pool-checkin
             * are reached exactly as before. */
            stream->body_chunk = malloc(leftover);
            if (stream->body_chunk == NULL) {
                magnus_quic_proxy_fail(connection, stream, "502");
                return true;
            }
            memcpy(stream->body_chunk, body_start, leftover);
            stream->body_chunk_length = leftover;
        }
    }
    stream->headers_received = true;

    if (!stream->compress_pending && !stream->proxy_stream_compressing &&
        magnus_quic_proxy_submit_response(connection, stream, info.status,
                                          sanitized) != 0) {
        magnus_quic_proxy_abort(connection, stream);
        return true;
    }
    if (stream->phase_response_blocked) {
        stream->response_complete = true;
        magnus_quic_proxy_teardown_upstream(stream);
        return true;
    }
    if (!stream->proxy_stream_compressing)
        magnus_quic_proxy_maybe_complete(connection, stream);
    return true;
}

/* cycle0031 RT-147: the ACK-wait half of the `paused` discipline
 * magnus_quic_schedule_proxy_step() already applies to the streaming-
 * compression path, now applied to the plain (uncompressed) proxy relay
 * too.
 *
 * WHY. magnus_quic_proxy_stream_response() keeps exactly one chunk in
 * flight: it refuses to read more from the upstream while
 * stream->body_chunk is still outstanding (offered to nghttp3 but not
 * yet acknowledged by the client). That bound is what keeps a multi-MiB
 * HTTP/3 download from ever being buffered -- but up to 2.77.0 the
 * upstream fd stayed armed, level-triggered, throughout the wait. With a
 * client that acknowledges more slowly than the upstream delivers (any
 * real WAN client on a fast origin), epoll_wait() therefore reported
 * EPOLLIN on that fd on *every* reactor turn, each one reaching the
 * backpressure gate and returning without doing any work. Measured on
 * 2.77.0 with a 32 MiB proxied body and a client stopped mid-download:
 * 3.00s of CPU per 3.00s of wall clock, 99.9% of one core, until the
 * 10s upstream read timeout tore the stream down. The streaming-
 * compression path never showed it, because proxy_step() already
 * detaches the fd and only re-attaches on a genuine EAGAIN.
 *
 * WHAT IS PRESERVED. `ack_paused` keeps the stream inside
 * magnus_quic_proxy_tick()'s sweep (see the field's own comment), so the
 * MAGNUS_QUIC_PROXY_READ_TIMEOUT_SECONDS abort a slow-reading client
 * already earned still fires at the same 10s mark it did before. Memory
 * behaviour is unchanged -- the gate itself is untouched. */
static void
magnus_quic_proxy_pause_for_ack(magnus_quic_connection_t *connection,
                                magnus_quic_stream_t *stream)
{
    if (stream->upstream_fd < 0 || stream->paused || stream->stopped) return;
    if (magnus_ep_ctl(magnus_global_epoll_fd, EPOLL_CTL_DEL,
                      stream->upstream_fd, NULL) < 0) {
        magnus_quic_proxy_abort(connection, stream);
        return;
    }
    stream->paused = true;
    stream->ack_paused = true;
}

/* The inverse: re-arm a fd disarmed by magnus_quic_proxy_pause_for_ack()
 * only (never one proxy_step() parked for a CPU wait, which owns its own
 * re-arm). A no-op on an already-armed fd, so the ordinary
 * handle_upstream -> would-block path stays exactly as it was. */
static void
magnus_quic_proxy_resume_after_ack(magnus_quic_connection_t *connection,
                                  magnus_quic_stream_t *stream)
{
    struct epoll_event event = { .events = EPOLLIN | EPOLLRDHUP };
    if (!stream->ack_paused) return;
    if (stream->upstream_fd < 0) {
        stream->ack_paused = false;
        stream->paused = false;
        return;
    }
    if (magnus_ep_ctl(magnus_global_epoll_fd, EPOLL_CTL_ADD,
                      stream->upstream_fd, &event) < 0) {
        magnus_quic_proxy_abort(connection, stream);
        return;
    }
    stream->ack_paused = false;
    stream->paused = false;
    stream->last_activity = magnus_quic_steady_seconds();
}

/* Keeps stream->body_chunk filled from the upstream socket for
 * magnus_quic_proxy_read_body() to pull from, once headers are already
 * submitted -- respecting backpressure (never reads more while a chunk
 * is still outstanding -- offered-but-unacked or not yet even offered,
 * either way magnus_quic_stream_t's own body_chunk field is non-NULL,
 * see its own comment for why *this* backpressure gate, not "nghttp3
 * has not pulled it out yet", is the correct one here) and never
 * reading past a declared Content-Length, exactly the same shape as
 * magnus_h2_proxy_stream_response() minus the reused-buffer part. */
static void
magnus_quic_proxy_stream_response(magnus_quic_connection_t *connection,
                                  magnus_quic_stream_t *stream)
{
    size_t want;
    ssize_t received;
    uint8_t buffer[MAGNUS_QUIC_PROXY_BUFFER];

    if (stream->body_chunk != NULL) {
        /* cycle0031 RT-147: backpressure. Disarm the upstream fd for the
         * duration of the ACK wait instead of leaving a level-triggered
         * EPOLLIN armed on a socket that still has readable bytes -- see
         * magnus_quic_proxy_pause_for_ack(). The wait ends in
         * magnus_quic_http_acked_stream_data(), which calls this function
         * again directly (no epoll event involved), so nothing is lost by
         * not being armed; a genuine would-block below re-arms. */
        magnus_quic_proxy_pause_for_ack(connection, stream);
        return;
    }
    want = sizeof(buffer);
    if (stream->has_response_length) {
        size_t remaining = stream->response_length - stream->response_received;
        if (remaining < want) want = remaining;
    }
    if (want == 0) {
        magnus_quic_proxy_maybe_complete(connection, stream);
        return;
    }
    received = magnus_upstream_socket_read(stream->upstream_fd,
                                           stream->upstream_tls, buffer, want);
    if (received >= 0 && stream->chunks.active) {
        size_t n = (size_t) received;
        if (!received || !magnus_chunks_read(&stream->chunks, (char *) buffer,
                &n, &stream->upstream_eof)) {
            magnus_quic_proxy_abort(connection, stream);
            return;
        }
        stream->last_activity = magnus_quic_steady_seconds();
        if (!n && !stream->upstream_eof) return;
        received = (ssize_t) n;
    }
    if (received > 0) {
        stream->response_received += (size_t) received;
        stream->last_activity = magnus_quic_steady_seconds();
        if (stream->cache_this_response_cacheable)
            magnus_quic_proxy_cache_capture(stream, (const char *) buffer,
                                            (size_t) received);
        /* Roadmap 2a-4: redirected into the capture buffer instead of
         * becoming a real body_chunk nghttp3 could pull from -- see
         * magnus_quic_proxy_receive_headers()'s own comment on why
         * nothing client-visible is populated for a compress-pending
         * stream until the whole body is known. body_chunk stays NULL
         * throughout, so this function's own backpressure gate keeps
         * allowing more reads exactly as it would for any other still-
         * incomplete response. An allocation failure here is
         * unrecoverable (no uncompressed client-facing state exists to
         * fall back to either) -- magnus_quic_proxy_abort(), the same
         * outcome any other genuine mid-relay failure in this function
         * already has. */
        if (stream->compress_pending) {
            if (!magnus_quic_proxy_compress_capture(stream,
                    (const char *) buffer, (size_t) received)) {
                magnus_quic_proxy_abort(connection, stream);
                return;
            }
            magnus_quic_proxy_maybe_complete(connection, stream);
            return;
        }
        /* Cycle2231 R-5: every later body chunk of a HEAD response is
         * dropped the same way the first one is in
         * magnus_quic_proxy_receive_headers() -- see that site's own
         * comment. body_chunk stays NULL, so the backpressure gate above
         * keeps letting the rest of the upstream body be read and
         * accounted for (and therefore the upstream connection stay
         * poolable) without any of it reaching nghttp3. */
        if (stream->head_only) {
            magnus_quic_proxy_maybe_complete(connection, stream);
            return;
        }
        stream->body_chunk = malloc((size_t) received);
        if (stream->body_chunk == NULL) {
            magnus_quic_proxy_abort(connection, stream);
            return;
        }
        memcpy(stream->body_chunk, buffer, (size_t) received);
        stream->body_chunk_length = (size_t) received;
        if (stream->nghttp3_wants_resume) {
            stream->nghttp3_wants_resume = false;
            if (nghttp3_conn_resume_stream(connection->http3_conn,
                                           stream->stream_id) != 0) {
                magnus_quic_proxy_abort(connection, stream);
                return;
            }
        }
        magnus_quic_proxy_maybe_complete(connection, stream);
        return;
    }
    if (received == 0) {
        if (stream->has_response_length) {
            if (stream->compress_pending)
                magnus_quic_proxy_fail(connection, stream, "502");
            else
                magnus_quic_proxy_abort(connection, stream);
            return;
        }
        stream->upstream_eof = true;
        magnus_quic_proxy_maybe_complete(connection, stream);
        return;
    }
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        /* cycle0031 RT-147: a real would-block is the one transition back
         * to socket wait, exactly as in proxy_step()'s own EAGAIN branch.
         * No-op unless an earlier ACK wait disarmed the fd. */
        magnus_quic_proxy_resume_after_ack(connection, stream);
        return;
    }
    magnus_quic_proxy_abort(connection, stream);
}

/* Keep ownership for teardown but disarm LT reads throughout CPU and
 * ACK waits. Only a real would-block transitions back to socket wait. */
static void
magnus_quic_schedule_proxy_step(magnus_quic_connection_t *connection,
                                            magnus_quic_stream_t *stream)
{
    if (stream->job != IDLE || stream->body_chunk || stream->stopped ||
        !stream->proxy_stream_compress)
        return;
    if (stream->upstream_fd >= 0 && !stream->paused) {
        if (magnus_ep_ctl(magnus_global_epoll_fd, EPOLL_CTL_DEL,
                          stream->upstream_fd, NULL) < 0) {
            magnus_quic_proxy_abort(connection, stream);
            return;
        }
        stream->paused = true;
    }
    enqueue(stream, PROXY_STEP);
}

static void
proxy_step(magnus_quic_connection_t *connection,
                       magnus_quic_stream_t *stream)
{
    for (;;) {
        bool complete_by_length = stream->has_response_length
            && stream->response_received >= stream->response_length;

        if (stream->proxy_stream_compress_inbuf_sent
            == stream->proxy_stream_compress_inbuf_length
            && !complete_by_length && !stream->upstream_eof) {
            size_t want = MAGNUS_QUIC_PROXY_BUFFER;
            if (stream->has_response_length &&
                stream->response_length - stream->response_received < want)
                want = stream->response_length - stream->response_received;
            ssize_t received = magnus_upstream_socket_read(stream->upstream_fd,
                stream->upstream_tls,
                stream->proxy_stream_compress_inbuf, want);
            if (received > 0) {
                stream->proxy_stream_compress_inbuf_length = (size_t) received;
                stream->proxy_stream_compress_inbuf_sent = 0;
                stream->response_received += (size_t) received;
                stream->last_activity = magnus_quic_steady_seconds();
                if (stream->cache_this_response_cacheable)
                    magnus_quic_proxy_cache_capture(stream,
                        (const char *) stream->proxy_stream_compress_inbuf,
                        (size_t) received);
            } else if (received == 0) {
                magnus_quic_proxy_abort(connection, stream);
                return;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct epoll_event event = { .events = EPOLLIN | EPOLLRDHUP };
                if (magnus_ep_ctl(magnus_global_epoll_fd, EPOLL_CTL_ADD,
                              stream->upstream_fd, &event) < 0)
                    magnus_quic_proxy_abort(connection, stream);
                else {
                    stream->paused = false;
                    stream->last_activity = magnus_quic_steady_seconds();
                }
                return;
            } else {
                magnus_quic_proxy_abort(connection, stream);
                return;
            }
        }

        complete_by_length = stream->has_response_length
            && stream->response_received >= stream->response_length;
        if (complete_by_length || stream->upstream_eof)
            detach_input(stream, complete_by_length);
        {
            unsigned char outbuf[MAGNUS_STREAM_COMPRESS_CHUNK];
            size_t consumed = 0, produced = 0;
            bool done = false;
            bool ok = magnus_stream_compress_step(stream->proxy_stream_compress,
                stream->proxy_stream_compress_inbuf
                    + stream->proxy_stream_compress_inbuf_sent,
                stream->proxy_stream_compress_inbuf_length
                    - stream->proxy_stream_compress_inbuf_sent,
                complete_by_length || stream->upstream_eof, &consumed,
                outbuf, sizeof(outbuf), &produced, &done);
            magnus_turn_compress_charge(ok ? consumed + produced : 2 * sizeof(outbuf));
            if (!ok) {
                magnus_quic_proxy_abort(connection, stream);
                return;
            }
            stream->proxy_stream_compress_inbuf_sent += consumed;
            if (stream->proxy_stream_compress_inbuf_sent
                == stream->proxy_stream_compress_inbuf_length) {
                stream->proxy_stream_compress_inbuf_length = 0;
                stream->proxy_stream_compress_inbuf_sent = 0;
            }
            if (produced > 0) {
                stream->body_chunk = malloc(produced);
                if (stream->body_chunk == NULL) {
                    magnus_quic_proxy_abort(connection, stream);
                    return;
                }
                memcpy(stream->body_chunk, outbuf, produced);
                stream->body_chunk_length = produced;
                if (stream->nghttp3_wants_resume) {
                    stream->nghttp3_wants_resume = false;
                    if (nghttp3_conn_resume_stream(connection->http3_conn,
                                                   stream->stream_id) != 0) {
                        magnus_quic_proxy_abort(connection, stream);
                        return;
                    }
                }
                /* Only call magnus_quic_proxy_maybe_complete() once the
                 * compressor itself is genuinely finished (done), NOT
                 * merely because a chunk was produced -- found the hard
                 * way, not by review: maybe_complete() independently
                 * re-derives "is this response complete" from
                 * response_received/response_length alone, which
                 * becomes true the moment every *raw* upstream byte has
                 * been read, well before the compressor has necessarily
                 * flushed its own trailing output (the finish=true call
                 * that actually drains it can still be pending -- see
                 * this loop's own complete_by_length, computed once at
                 * the top of each iteration, which is exactly why it
                 * lags by one iteration here). Calling maybe_complete()
                 * on that premature signal marked response_complete
                 * true while stream->proxy_stream_compress was still
                 * open, which let magnus_quic_proxy_read_body() report
                 * NGHTTP3_DATA_FLAG_EOF on this very chunk -- silently
                 * truncating the compressed stream (missing gzip's own
                 * trailer and the last-buffered bytes) even though every
                 * byte offered so far had reached the client correctly.
                 * Reproduced consistently; fixed by gating the call on
                 * done instead. */
                if (done) {
                    magnus_stream_compress_end(stream->proxy_stream_compress);
                    stream->proxy_stream_compress = NULL;
                    magnus_quic_proxy_maybe_complete(connection, stream);
                }
                return;
            }
            if (done) {
                /* Nothing left to flush -- genuinely finished, not
                 * merely a would-block, and no final chunk to offer
                 * either (the previous one already carried everything).
                 * magnus_quic_proxy_read_body()'s own "body_chunk ==
                 * NULL && response_complete: EOF" branch handles this
                 * correctly once maybe_complete() sets response_complete
                 * below, exactly like 2a-9's own synchronous callback's
                 * identical "produced == 0" case. */
                magnus_stream_compress_end(stream->proxy_stream_compress);
                stream->proxy_stream_compress = NULL;
                magnus_quic_proxy_maybe_complete(connection, stream);
                return;
            }
            enqueue(stream, PROXY_STEP);
            return;
        }
    }
}

/* Called once per magnus_quic_tick()'s own per-second sweep (this
 * codebase's existing cadence for every other periodic timeout check):
 * connect and read timeouts for every proxy-dispatched stream currently
 * holding an upstream fd open, the same two bounds
 * MAGNUS_PROXY_CONNECT_TIMEOUT_SECONDS/MAGNUS_PROXY_READ_TIMEOUT_SECONDS
 * already enforce for HTTP/1.1 and HTTP/2 -- without this, a stuck
 * upstream would hold *this one stream* open indefinitely (not the
 * whole process -- every other connection/stream stays fine, this is
 * single-threaded epoll -- but still a real, user-visible hang this
 * increment should not ship without). Walks
 * magnus_quic_upstream_owner[] directly (bounded, only ever as many
 * live entries as there are concurrent proxy attempts) rather than
 * every QUIC connection's active stream list. */
static void
magnus_quic_proxy_tick(int64_t steady_now)
{
    int fd;
    for (fd = 0; fd < MAGNUS_MAX_FDS; fd++) {
        magnus_quic_stream_t *stream = magnus_quic_upstream_owner[fd];
        magnus_quic_connection_t *connection;
        if (stream == NULL) continue;
        /* cycle0031 RT-147: a CPU wait (plain `paused`) is still exempt --
         * the upstream is idle because we are busy, not because it
         * stalled. An ACK wait (`ack_paused`) is NOT: the fd is disarmed
         * only to stop the reactor spinning, and the stream owes exactly
         * the same MAGNUS_QUIC_PROXY_READ_TIMEOUT_SECONDS it owed while
         * the fd was armed and the backpressure gate was turning every
         * wakeup away. See magnus_quic_proxy_pause_for_ack(). */
        if (stream->paused && !stream->ack_paused) continue;
        connection = magnus_quic_upstream_connection[fd];
        if (!stream->upstream_connected
            && magnus_cell_steady_elapsed(
                   steady_now, stream->connect_started,
                   MAGNUS_QUIC_PROXY_CONNECT_TIMEOUT_SECONDS)) {
            magnus_quic_proxy_fail(connection, stream, "504");
        } else if (stream->upstream_connected
                  && magnus_cell_steady_elapsed(
                         steady_now, stream->last_activity,
                         MAGNUS_QUIC_PROXY_READ_TIMEOUT_SECONDS)) {
            if (stream->response_headers_submitted)
                magnus_quic_proxy_abort(connection, stream);
            else
                magnus_quic_proxy_fail(connection, stream, "504");
        } else {
            continue;
        }
        magnus_quic_flush(magnus_quic_listener_fd,
                          (int) (connection - magnus_quic_connections));
    }
}

/* Entry point for any epoll event on a proxy-dispatched stream's
 * upstream fd -- the h3 analogue of magnus_h2_handle_upstream(). */
static void
magnus_quic_proxy_handle_upstream(magnus_quic_connection_t *connection,
                                  magnus_quic_stream_t *stream, uint32_t flags)
{
    int slot = (int) (connection - magnus_quic_connections);

    if (stream->paused || stream->stopped) return;
    if ((flags & EPOLLERR) != 0
        || (!stream->proxy_stream_compressing
            && magnus_upstream_event_fatal(flags))) {
        if (stream->response_headers_submitted)
            magnus_quic_proxy_abort(connection, stream);
        else
            magnus_quic_proxy_fail(connection, stream, "502");
        magnus_quic_flush(magnus_quic_listener_fd, slot);
        return;
    }
    if (!stream->upstream_connected) {
        int error = 0;
        socklen_t length = sizeof(error);
        if (getsockopt(stream->upstream_fd, SOL_SOCKET, SO_ERROR, &error,
                       &length) < 0 || error != 0) {
            magnus_quic_proxy_fail(connection, stream, "502");
            magnus_quic_flush(magnus_quic_listener_fd, slot);
            return;
        }
        stream->upstream_connected = true;
        stream->last_activity = magnus_quic_steady_seconds();
    }
    if (stream->upstream_tls != NULL && stream->upstream_tls_handshaking) {
        int handshake_result = magnus_upstream_tls_handshake(
            magnus_global_epoll_fd, stream->upstream_fd, stream->upstream_tls);
        if (handshake_result < 0) {
            magnus_quic_proxy_fail(connection, stream, "502");
            magnus_quic_flush(magnus_quic_listener_fd, slot);
            return;
        }
        if (handshake_result == 0) return;
        stream->upstream_tls_handshaking = false;
        stream->last_activity = magnus_quic_steady_seconds();
    }
    while (!stream->upstream_headers_sent) {
        ssize_t sent = magnus_upstream_socket_write(stream->upstream_fd,
            stream->upstream_tls,
            stream->proxy_request + stream->proxy_request_sent,
            stream->proxy_request_length - stream->proxy_request_sent);
        if (sent > 0) {
            stream->proxy_request_sent += (size_t) sent;
            stream->last_activity = magnus_quic_steady_seconds();
        } else if (sent < 0 && errno == EINTR) {
            continue;
        } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct epoll_event event = { .events = EPOLLOUT | EPOLLRDHUP };
            magnus_ep_ctl(magnus_global_epoll_fd, EPOLL_CTL_MOD,
                      stream->upstream_fd, &event);
            return;
        } else {
            magnus_quic_proxy_fail(connection, stream, "502");
            magnus_quic_flush(magnus_quic_listener_fd, slot);
            return;
        }
        if (stream->proxy_request_sent == stream->proxy_request_length)
            stream->upstream_headers_sent = true;
    }
    if (!stream->headers_received) {
        if ((flags & (EPOLLIN | EPOLLRDHUP)) != 0) {
            if (!magnus_quic_proxy_receive_headers(connection, stream)) {
                struct epoll_event event = { .events = EPOLLIN | EPOLLRDHUP };
                magnus_ep_ctl(magnus_global_epoll_fd, EPOLL_CTL_MOD,
                         stream->upstream_fd, &event);
                if (stream->interim_count != 0)
                    magnus_quic_flush(magnus_quic_listener_fd, slot);
                return;
            }
        } else {
            struct epoll_event event = { .events = EPOLLIN | EPOLLRDHUP };
            magnus_ep_ctl(magnus_global_epoll_fd, EPOLL_CTL_MOD, stream->upstream_fd,
                     &event);
            magnus_quic_flush(magnus_quic_listener_fd, slot);
            return;
        }
    } else if ((flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0) {
        if (stream->proxy_stream_compressing) {
            magnus_quic_schedule_proxy_step(connection, stream);
            if (!stream->stopped) return;
        } else
            magnus_quic_proxy_stream_response(connection, stream);
    }
    magnus_quic_flush(magnus_quic_listener_fd, slot);
}

/* Entry point from magnus.c's main epoll loop for any event on a fd
 * magnus_quic_upstream_owner[] recognizes -- returns false (nothing
 * handled) for any other fd, so the caller falls through to its own
 * next check exactly like every other *_owner[]-dispatched handler
 * there already does. */
bool
magnus_quic_handle_upstream_event(int fd, uint32_t flags)
{
    magnus_quic_stream_t *stream;
    magnus_quic_connection_t *connection;
    if (fd < 0 || fd >= MAGNUS_MAX_FDS) return false;
    stream = magnus_quic_upstream_owner[fd];
    if (stream == NULL) return false;
    connection = magnus_quic_upstream_connection[fd];
    magnus_quic_proxy_handle_upstream(connection, stream, flags);
    return true;
}

/* Serves a stored cache entry directly, never touching the upstream at
 * all -- the h3 analogue of magnus_h2_submit_cached_response(), same
 * shape exactly (its own header-line tokenizer duplicated here rather
 * than shared, matching magnus_quic_proxy_submit_response()'s own
 * pre-existing near-identical copy for the same reason: nghttp3_nv and
 * nghttp2_nv are different types, so nothing about the loop itself is
 * actually shareable). `x_cache_value` is "HIT" (a fresh entry found
 * at dispatch time) or "REVALIDATED" (a stale entry the upstream just
 * confirmed via 304) -- magnus_quic_http_dispatch()'s and
 * magnus_quic_proxy_receive_headers()'s own two call sites. The body
 * is copied into a fresh malloc()ed buffer and handed to nghttp3 via
 * magnus_quic_http_read_file() exactly like /healthz//metrics (4c) and
 * compressed static files (4e) already reuse it for -- see
 * body_is_malloc's own comment on why one pair of fields covers every
 * non-mmap body shape. */
static void
magnus_quic_submit_cached_response(magnus_quic_connection_t *connection,
                                   magnus_quic_stream_t *stream,
                                   magnus_cache_entry_t *entry,
                                   const char *x_cache_value)
{
    const char *entry_headers, *entry_body, *etag, *last_modified;
    size_t entry_headers_length, entry_body_length;
    nghttp3_nv headers[29] = {0}; /* 24 plus coding, length, cache status, Age and ID */
    char name_storage[24][64];
    size_t count = 0;
    char status_text[8];
    char content_length_text[32];
    int rendered = 0;
    char *copy;
    char *saveptr = NULL;
    char *line;

    magnus_cache_entry_data(entry, &entry_headers, &entry_headers_length,
                            &entry_body, &entry_body_length, &etag,
                            &last_modified);
    unsigned status = (unsigned) magnus_cache_entry_status(entry);
    bool conditional = status == 200 &&
        magnus_not_modified(&stream->parsed, etag, last_modified);
    if (conditional) status = 304;

    copy = entry_headers_length <= SIZE_MAX - 97
        ? malloc(entry_headers_length + 97) : NULL;
    if (copy == NULL) {
        if (stream->cache_miss_pending) {
            magnus_cache_record_miss();
            stream->cache_miss_pending = false;
        }
        magnus_quic_http_submit_status(connection, stream, "500");
        return;
    }
    memcpy(copy, entry_headers, entry_headers_length);
    if (conditional)
        entry_headers_length = magnus_cached_304(copy, entry_headers_length);
    copy[entry_headers_length] = '\0';

    /* RT-154: see magnus_quic_http_submit_text(). `copy` is already
     * allocated at this point, so the (unreachable) failure arm has to
     * release it before answering 500. */
    rendered = snprintf(status_text, sizeof(status_text), "%u", status);
    if (rendered < 0 || (size_t) rendered >= sizeof(status_text)) {
        if (stream->cache_miss_pending) {
            magnus_cache_record_miss();
            stream->cache_miss_pending = false;
        }
        free(copy);
        magnus_quic_http_submit_status(connection, stream, "500");
        return;
    }
    headers[count] = magnus_quic_nv(":status", status_text);
    count++;
    headers[count] = magnus_quic_nv("server", "Magnus");
    count++;

    magnus_encoding_t encoding = magnus_http_encoding(&stream->parsed);
    unsigned char *encoded = NULL;
    if (!conditional && !stream->head_only)
        encoded = magnus_cached_encode(entry, encoding, entry_body, &entry_body_length);
    if (encoded != NULL) {
        entry_headers_length = magnus_encoded_headers(copy, entry_headers_length);
        copy[entry_headers_length] = '\0';
    }

    strtok_r(copy, "\r\n", &saveptr); /* status line, already captured above */
    for (line = strtok_r(NULL, "\r\n", &saveptr);
         line != NULL && count < 24;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        char *colon = strchr(line, ':');
        char *value;
        size_t name_length;
        if (colon == NULL) continue;
        name_length = (size_t) (colon - line);
        if (name_length == 0 || name_length >= sizeof(name_storage[0]))
            continue;
        memcpy(name_storage[count], line, name_length);
        name_storage[count][name_length] = '\0';
        for (size_t i = 0; i < name_length; i++)
            name_storage[count][i]
                = (char) tolower((unsigned char) name_storage[count][i]);
        if (strcmp(name_storage[count], "connection") == 0) continue;
        value = colon + 1;
        while (*value == ' ' || *value == '\t') value++;
        headers[count] = magnus_quic_nv(name_storage[count], value);
        count++;
    }
    /* NOT freed until after nghttp3_conn_submit_response() below --
     * each header's *value* (unlike its name, already copied into
     * name_storage) is still a pointer straight into `copy`.
     * nghttp3_conn_submit_response() copies every name/value out
     * synchronously within the call (magnus_quic_proxy_submit_response()'s
     * own identical pattern, passing a *stack*-local buffer with no
     * explicit lifetime management at all, is the proof this is safe --
     * were that not true, that pre-existing, already-ASan-verified code
     * would itself be a dangling-pointer bug). */

    if (encoded != NULL)
        headers[count++] = magnus_quic_nv("content-encoding", magnus_encoding_name(encoding));

    if (!conditional) {
        rendered = snprintf(content_length_text,
                            sizeof(content_length_text), "%zu",
                            entry_body_length);
        if (rendered < 0
            || (size_t) rendered >= sizeof(content_length_text)) {
            if (stream->cache_miss_pending) {
                magnus_cache_record_miss();
                stream->cache_miss_pending = false;
            }
            free(encoded);
            free(copy);
            magnus_quic_http_submit_status(connection, stream, "500");
            return;
        }
        headers[count] = magnus_quic_nv("content-length", content_length_text);
        count++;
    }
    char age_text[32] = {0};
    int age_length = snprintf(age_text, sizeof(age_text), "%llu",
        (unsigned long long)magnus_cache_age(entry, magnus_cache_now_ms()));
    if (age_length < 0 || (size_t)age_length >= sizeof(age_text)) {
        if (stream->cache_miss_pending) {
            magnus_cache_record_miss();
            stream->cache_miss_pending = false;
        }
        free(encoded);
        free(copy);
        magnus_quic_http_submit_status(connection, stream, "500");
        return;
    }
    headers[count++] = magnus_quic_nv("age", age_text);
    if (count < 28) {
        headers[count] = magnus_quic_nv("x-cache", x_cache_value);
        count++;
    }
    headers[count++] = magnus_quic_nv("x-magnus-request-id", stream->request_id);

    /* Cycle0031 item 1: ONE submit call, ONE free(copy), in that order,
     * for both the HEAD and the body-bearing shape. The former HEAD
     * branch free()d `copy` and *then* passed `headers` -- whose every
     * .value still points into `copy` (see the lifetime comment above)
     * -- to nghttp3_conn_submit_response(), a read of freed heap. It
     * was unreachable at the time only because both call sites
     * (magnus_quic_proxy_start(), magnus_quic_proxy_receive_headers())
     * gate the reverse-proxy cache on `method == "GET"`, so
     * stream->head_only was always false here; an H3 HEAD cache lookup
     * would have made it live. Structuring it as a single tail removes
     * the ordering question entirely rather than relying on that gate
     * to keep holding. A HEAD still gets the full header set including
     * the GET's own Content-Length, with no DATA frames at all (RFC
     * 9110 9.3.2) -- that is what a NULL data reader means to
     * magnus_quic_submit_response(). */
    if (stream->body_is_malloc) {
        free(stream->mmap_base);
        stream->mmap_base = NULL;
        stream->mmap_length = 0;
        stream->body_is_malloc = false;
    }
    if (!conditional && !stream->head_only && entry_body_length > 0) {
        stream->mmap_base = encoded != NULL ? (void *)encoded : malloc(entry_body_length);
        if (stream->mmap_base == NULL) {
            if (stream->cache_miss_pending) {
                magnus_cache_record_miss();
                stream->cache_miss_pending = false;
            }
            free(encoded);
            free(copy);
            magnus_quic_http_submit_status(connection, stream, "500");
            return;
        }
        if (encoded == NULL) memcpy(stream->mmap_base, entry_body, entry_body_length);
        stream->mmap_length = entry_body_length;
        stream->body_is_malloc = true;
    } else {
        free(encoded);
    }
    {
        nghttp3_data_reader reader = { .read_data = magnus_quic_http_read_file };
        int submitted = magnus_quic_submit_response(connection, stream,
            status, headers, count,
            conditional || stream->head_only ? NULL : &reader, true);
        if (submitted == 0) magnus_cache_record_hit(entry);
        stream->cache_miss_pending = false;
    }
    free(copy);
}

/* Entry point from magnus_quic_http_dispatch() below: reverse-proxy
 * cache lookup (roadmap 4i, only for `cache_route_enabled` routes and
 * GET requests -- see magnus_h2_proxy_start()'s own identical logic
 * for the full rationale) first, since a fresh HIT never touches the
 * upstream at all; a stale-but-still-validator-bearing entry drives a
 * conditional GET instead. Then builds the outbound HTTP/1.1 proxy
 * request (an h3 analogue of magnus_proxy_pick_and_start()'s own
 * request-building, GET/HEAD only -- see this section's own top
 * comment for why no body), then selects a healthy cluster endpoint (a
 * returning client's own MAGNUS_AFFINITY cookie, if present and still
 * valid, always wins over whichever load-balancing policy is
 * configured -- roadmap 4h, magnus_cluster_select_sticky()'s own
 * documented precedence, matching every other protocol's identical
 * proxy dispatch) and connects -- retrying against a freshly selected
 * endpoint on a *synchronous* connect failure (roadmap 4g; the far
 * more common asynchronous failure, detected later via epoll, is
 * magnus_quic_proxy_fail()'s own retry to handle, not this function's),
 * bounded by MAGNUS_QUIC_PROXY_MAX_ATTEMPTS total attempts -- the same
 * shape magnus_h2_proxy_start()'s own `for (;;)` connect loop already
 * has, and that loop's own magnus_quic_proxy_connect_endpoint() tries a
 * pooled idle connection first (roadmap 4j). `Connection: keep-alive`
 * to the upstream, matching magnus_h2_proxy_start()'s own identical
 * choice -- an upstream response missing a usable Content-Length still
 * frames correctly via EOF exactly as before (info.upstream_poolable
 * simply comes back false for it, so it is never actually pooled),
 * this just stops *forcing* a close on every response that could
 * otherwise be pooled. `forward_path` is the caller's to decide
 * (roadmap 4d's own literal
 * "/proxy"-prefix-stripped path, or roadmap 4f's own route-matched
 * unstripped stream->parsed.target -- see magnus_quic_http_dispatch()'s
 * own comment on why a route match always wins when both apply,
 * matching magnus_proxy_pick_and_start()'s identical h1/h2 precedent);
 * also this stream's own cache_target once a route with cache=on
 * matched, matching magnus_h2_proxy_start()'s identical choice to key
 * the cache on the *forwarded*, not the client-facing, path. */
static void
magnus_quic_proxy_start(magnus_quic_connection_t *connection,
                        magnus_quic_stream_t *stream,
                        const char *forward_path, bool cache_route_enabled)
{
    magnus_client_ip_t client_ip;
    int written;
    const char *cookie_header;
    char client_affinity[64];
    size_t preferred_index = 0;
    bool sticky;
    char conditional_headers[300] = "";

    const magnus_http_request_t *p = &stream->parsed;
    size_t request_capacity;

    /* One shared gate for all three protocols (RT-128): Authorization/
     * Cookie/Content-Type/proxy_invalid as before, plus Range and the
     * conditional request fields now that those are relayed upstream.
     * See magnus_http_proxy_cache_bypass()'s own comment. */
    if (magnus_http_proxy_cache_bypass(p))
        cache_route_enabled = false;
    if (p->proxy_invalid) {
        magnus_quic_http_submit_status(connection, stream, "400");
        return;
    }
    stream->cache_enabled = false;
    stream->cache_revalidating = false;
    stream->cache_miss_pending = false;
    stream->cache_this_response_cacheable = false;
    stream->cache_capture_overflowed = false;
    /* RT-134 (cycle0431): the cache is consulted only for a forward target
     * that is ALREADY canonical, so the key below names the very URI this
     * fetch puts on the upstream request line -- see
     * magnus_http_target_is_canonical() in src/magnus_http.h for the
     * measured defect, the two rejected alternatives and why a bypass is
     * the fail-closed answer. Deliberately on `forward_path` (the bytes
     * that go on the wire) rather than on parsed->target. */
    stream->cache_invalidate = magnus_cache_prepare_invalidation(
        stream->parsed.method, stream->parsed.host, forward_path,
        stream->cache_host, stream->cache_target);
    if (cache_route_enabled && strcmp(stream->parsed.method, "GET") == 0
        && magnus_http_target_is_canonical(forward_path)
        && magnus_cache_normalize_key(stream->parsed.host, forward_path,
                                      stream->cache_host,
                                      sizeof(stream->cache_host),
                                      stream->cache_target,
                                      sizeof(stream->cache_target))) {
        /* Key normalized once above; un-normalizable targets bypass cache
         * (cache_enabled stays false). *_normalized() avoids double-decoding. */
        magnus_cache_entry_t *entry = NULL;
        stream->cache_enabled = true;

        entry = magnus_cache_lookup_normalized(stream->cache_host,
                                               stream->cache_target);
        if (entry == NULL) {
            magnus_cache_record_miss();
        } else if (magnus_cache_entry_is_fresh(entry, magnus_cache_now_ms())) {
            magnus_quic_submit_cached_response(connection, stream, entry,
                                               "HIT");
            return;
        } else {
            stream->cache_miss_pending = true;
            if (magnus_cache_entry_has_validator(entry)) {
                const char *h = NULL, *b = NULL, *etag = NULL, *last_modified = NULL;
                size_t hl = 0, bl = 0;
                magnus_cache_entry_data(entry, &h, &hl, &b, &bl, &etag,
                                        &last_modified);
                magnus_http_proxy_drop_client_conditional(&stream->parsed);
                stream->cache_revalidating = true;
                /* RT-154: strncpy() plus a hand-written terminator, twice.
                 * The validators come straight out of a cache entry whose
                 * own fields are the same 128/64 bytes, so this truncates
                 * at the same byte it always did and terminates without
                 * the caller having to remember to. */
                magnus_strcopy_trunc(stream->cache_validator_etag,
                                     sizeof(stream->cache_validator_etag), etag);
                magnus_strcopy_trunc(
                    stream->cache_validator_last_modified,
                    sizeof(stream->cache_validator_last_modified), last_modified);
            }
        }
    }
    if (stream->parsed.only_if_cached) {
        magnus_quic_http_submit_status(connection, stream, "504");
        return;
    }
    if (stream->cache_revalidating) {
        size_t off = 0;
        int w;
        if (stream->cache_validator_etag[0] != '\0') {
            w = snprintf(conditional_headers + off,
                        sizeof(conditional_headers) - off,
                        "If-None-Match: %s\r\n", stream->cache_validator_etag);
            if (w > 0 && (size_t) w < sizeof(conditional_headers) - off)
                off += (size_t) w;
        }
        if (stream->cache_validator_last_modified[0] != '\0') {
            w = snprintf(conditional_headers + off,
                        sizeof(conditional_headers) - off,
                        "If-Modified-Since: %s\r\n",
                        stream->cache_validator_last_modified);
            if (w > 0 && (size_t) w < sizeof(conditional_headers) - off)
                off += (size_t) w;
        }
    }

    /* No stream->body_chunk allocation here -- unlike the old
     * stream->body_buffer, a chunk is allocated fresh per read by
     * magnus_quic_proxy_stream_response() and freed once acked (see
     * magnus_quic_stream_t's own comment), never pre-allocated. */
    request_capacity = 512 + strlen(forward_path) + strlen(conditional_headers)
        + strlen(p->proxy_fields)
        + (p->has_cookie ? strlen(p->proxy_cookie) + 16 : 0);
    stream->header_buffer = malloc(MAGNUS_QUIC_PROXY_HEADER_LIMIT);
    stream->proxy_request = malloc(request_capacity);
    if (stream->header_buffer == NULL
        || stream->proxy_request == NULL) {
        if (stream->cache_miss_pending) {
            magnus_cache_record_miss();
            stream->cache_miss_pending = false;
        }
        magnus_quic_http_submit_status(connection, stream, "500");
        return;
    }
    /* cycle1031 M-1 + M-2: match H1 (magnus_proxy_build_request) and H2
     * (magnus_h2_proxy_build_request) on both upstream HTTP version
     * (HTTP/1.1, shared incremental chunk decoder) and
     * absent-authority fallback ("magnus-upstream", never "localhost"). */
    written = snprintf(stream->proxy_request, request_capacity,
        "%s %s HTTP/1.1\r\nHost: %s\r\n%s%s%s%s%s"
        "X-Magnus-Request-Id: %s\r\nConnection: keep-alive\r\n\r\n",
        stream->parsed.method, forward_path,
        stream->parsed.host[0] != '\0' ? stream->parsed.host
                                       : "magnus-upstream",
        p->proxy_fields,
        p->has_cookie ? "Cookie: " : "",
        p->has_cookie ? p->proxy_cookie : "",
        p->has_cookie ? "\r\n" : "",
        conditional_headers, stream->request_id);
    if (written < 0 || (size_t) written >= request_capacity) {
        if (stream->cache_miss_pending) {
            magnus_cache_record_miss();
            stream->cache_miss_pending = false;
        }
        magnus_quic_http_submit_status(connection, stream, "500");
        return;
    }
    stream->proxy_request_length = (size_t) written;

    client_affinity[0] = '\0';
    /* Combined cookie value (cycle1031 H-2): p->proxy_cookie is already
     * every `cookie` field joined, but is not populated at all once
     * magnus_proxy_field() has latched proxy_invalid for an unrelated
     * reason -- stream->parsed.cookie is unconditional, so prefer it and
     * keep proxy_cookie only as the (now redundant) equivalent. */
    cookie_header = stream->parsed.cookie[0] != '\0'
        ? stream->parsed.cookie
        : (p->has_cookie ? p->proxy_cookie : NULL);
    if (cookie_header != NULL
        && !magnus_http_extract_cookie(cookie_header, strlen(cookie_header),
                                          MAGNUS_AFFINITY_COOKIE_NAME,
                                          client_affinity,
                                          sizeof(client_affinity)))
        client_affinity[0] = '\0';
    sticky = magnus_decode_affinity_cookie(
        client_affinity[0] != '\0' ? client_affinity : NULL, &preferred_index);
    stream->issue_affinity_cookie = !sticky;

    /* Real IP (roadmap 2b, extended to HTTP/3 here): magnus_quic_http_
     * dispatch() -- this function's own, only caller -- already resolved
     * stream->effective_client_address before ever reaching this point,
     * so client-IP-based cluster selection (this fallback, when no
     * sticky affinity cookie applies) sees the same trusted-proxy-
     * resolved address session affinity's own source_cidr route
     * matching already does, rather than recomputing the raw QUIC peer
     * address a second time here and getting an inconsistent answer. */
    client_ip = stream->effective_client_address;
    stream->attempt = 0;
    for (;;) {
        int endpoint = sticky
            ? magnus_cluster_select_sticky(&magnus_cluster,
                                           magnus_now_ms_local(),
                                           preferred_index, client_ip)
            : magnus_cluster_select(&magnus_cluster, magnus_now_ms_local(),
                                    NULL, client_ip);
        if (endpoint < 0) {
            if (magnus_quic_try_serve_stale(connection, stream, 502))
                return;
            if (stream->cache_miss_pending) {
                magnus_cache_record_miss();
                stream->cache_miss_pending = false;
            }
            magnus_quic_http_submit_status(connection, stream, "502");
            return;
        }
        if (sticky) {
            sticky = false;
        } else if (stream->attempt > 0) {
            /* Deviating from the client's original sticky target (or
             * from plain round-robin) because a previous attempt
             * failed -- the cookie must be refreshed to reflect the
             * endpoint actually used, not what a retried/failed
             * attempt implied. */
            stream->issue_affinity_cookie = true;
        }
        stream->attempt++;
        {
            int connect_rc = magnus_quic_proxy_connect_endpoint(connection,
                                                                stream,
                                                                (size_t) endpoint,
                                                                true);
            if (connect_rc == 0) {
                if (stream->issue_affinity_cookie)
                    magnus_encode_affinity_cookie(stream->affinity_key,
                                                  sizeof(stream->affinity_key),
                                                  (size_t) endpoint);
                return;
            }
            if (connect_rc == MAGNUS_CONNECT_UNAVAILABLE) {
                if (magnus_quic_try_serve_stale(connection, stream, 503))
                    return;
                if (stream->cache_miss_pending) {
                    magnus_cache_record_miss();
                    stream->cache_miss_pending = false;
                }
                magnus_quic_http_submit_status(connection, stream, "503");
                return;
            }
        }
        magnus_cluster_result(&magnus_cluster, (size_t) endpoint, false,
                              magnus_now_ms_local());
        if (stream->attempt >= MAGNUS_QUIC_PROXY_MAX_ATTEMPTS) {
            if (magnus_quic_try_serve_stale(connection, stream, 502))
                return;
            if (stream->cache_miss_pending) {
                magnus_cache_record_miss();
                stream->cache_miss_pending = false;
            }
            magnus_quic_http_submit_status(connection, stream, "502");
            return;
        }
    }
}

/* Use the same negotiated coding for deferred and streaming files. */
static magnus_encoding_t
magnus_quic_compress_static(int fd, const struct stat *metadata,
                            const char *content_type,
                            magnus_encoding_t encoding,
                            unsigned char **output, size_t *output_length)
{
    unsigned char *input;
    size_t length;
    size_t offset = 0;
    if (metadata->st_size < MAGNUS_COMPRESSION_MIN_SIZE
        || metadata->st_size > MAGNUS_COMPRESSION_MAX_SIZE
        || !magnus_content_type_compressible(content_type))
        return MAGNUS_ENCODING_NONE;
    if (encoding == MAGNUS_ENCODING_NONE) return MAGNUS_ENCODING_NONE;
    length = (size_t) metadata->st_size;
    input = malloc(length);
    if (input == NULL) return MAGNUS_ENCODING_NONE;
    while (offset < length) {
        ssize_t got = pread(fd, input + offset, length - offset,
                            (off_t) offset);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) {
            free(input);
            return MAGNUS_ENCODING_NONE;
        }
        offset += (size_t) got;
    }
    magnus_turn_compress_charge(length);
    if (magnus_compress(encoding, input, length, output, output_length)
        != 0) {
        free(input);
        return MAGNUS_ENCODING_NONE;
    }
    free(input);
    return encoding;
}

/* Roadmap 2a-9: the h3 analogue of magnus_h2_dispatch_static_streaming()
 * (magnus.c's own 2a-8 function) -- see that function's own doc comment
 * for the shared design rationale (the one-shot magnus_quic_compress_
 * static()'s buffer-then-compress shape refuses anything past
 * MAGNUS_COMPRESSION_MAX_SIZE by design; no Content-Length is knowable
 * ahead of a streamed body). Like HTTP/2, no close-delimited-framing
 * workaround is needed here either -- HTTP/3 never requires a
 * Content-Length ahead of a DATA-frame response; the stream simply
 * ends on the frame carrying its own FIN, decided by magnus_quic_http_
 * read_stream_compressed() itself reporting NGHTTP3_DATA_FLAG_EOF --
 * so this response stays on the same multiplexed connection afterward
 * exactly like any other. Returns true if it took the streaming path
 * (the caller must not fall through to its own one-shot/uncompressed
 * handling in that case, and must not close `fd` itself -- ownership
 * transfers to `stream->file_fd`); false leaves `stream` untouched and
 * lets the caller's existing path handle `fd` instead, the same
 * graceful-fallback contract magnus_quic_compress_static() itself
 * already has on its own allocation-failure path. */
static bool
magnus_quic_http_dispatch_static_streaming(magnus_quic_connection_t *connection,
                                           magnus_quic_stream_t *stream, int fd,
                                           const struct stat *metadata,
                                           const char *content_type)
{
    magnus_encoding_t encoding;
    nghttp3_nv headers[9];
    if (stream->head_only || metadata->st_size <= MAGNUS_COMPRESSION_MAX_SIZE
        || !magnus_content_type_compressible(content_type))
        return false;
    encoding = magnus_http_encoding(&stream->parsed);
    if (encoding == MAGNUS_ENCODING_NONE) return false;
    stream->stream_compress = magnus_stream_compress_begin(encoding);
    if (stream->stream_compress == NULL) return false;
    stream->stream_compress_inbuf = malloc(MAGNUS_STREAM_COMPRESS_CHUNK);
    if (stream->stream_compress_inbuf == NULL) {
        magnus_stream_compress_end(stream->stream_compress);
        stream->stream_compress = NULL;
        return false;
    }
    open_files++;
    connection->files++;
    stream->file_fd = fd;
    stream->file_offset = 0;
    stream->stream_compress_inbuf_length = 0;
    stream->stream_compress_inbuf_sent = 0;
    stream->stream_compress_input_eof = false;
    headers[0] = magnus_quic_nv(":status", "200");
    headers[1] = magnus_quic_nv("server", "Magnus");
    headers[2] = magnus_quic_nv("content-type", content_type);
    headers[3] = magnus_quic_nv("content-encoding", magnus_encoding_name(encoding));
    headers[4] = magnus_quic_nv("vary", "Accept-Encoding");
    /* cycle2031 RT-129: the same statement about the resource HTTP/1.1
     * and HTTP/2 make on their own compressed-streaming shapes. */
    headers[5] = magnus_quic_nv("accept-ranges", "bytes");
    magnus_file_validators_t v;
    magnus_file_validators(metadata, &v);
    size_t header_count = 6;
    headers[header_count++] = magnus_quic_nv("date", v.date);
    headers[header_count++] = magnus_quic_nv("etag", v.etag);
    headers[header_count++] = magnus_quic_nv("last-modified", v.modified);
    {
        nghttp3_data_reader reader
            = { .read_data = magnus_quic_http_read_stream_compressed };
        /* Still returns true on a blocked RESPONSE: the caller must not
         * fall through to its own one-shot/uncompressed handling for a
         * response already answered (with the 500) and whose fd this
         * stream now owns -- see magnus_quic_http_stream_free(). */
        magnus_quic_check_result(
            magnus_quic_submit_response(connection, stream, 200, headers, header_count,
                                        &reader, true),
            "magnus_quic_submit_response");
    }
    return true;
}

/* Serves stream->parsed.target as a static file -- the fallback once
 * magnus_quic_http_dispatch() below has ruled out /healthz, /metrics,
 * and every route (roadmap 4f). Method/head_only validation already
 * happened there, same as magnus_h2_dispatch()'s own single validation
 * pass ahead of its own healthz/metrics/static branches. `root_override`
 * is whatever that same caller's route-matching loop captured (roadmap
 * 1b -- NULL if no matched route set its own `root=`), passed straight
 * through to magnus_open_static(), exactly like magnus_h2_dispatch_
 * static()'s own identical parameter. */
static void
magnus_quic_http_dispatch_static(magnus_quic_connection_t *connection,
                                 magnus_quic_stream_t *stream,
                                 const char *root_override)
{
    struct stat metadata;
    const char *content_type;
    char content_length[32];
    char content_range[96];
    nghttp3_nv headers[11];
    size_t header_count = 0;
    int rendered = 0;
    int fd;
    unsigned char *compressed = NULL;
    size_t compressed_length = 0;
    magnus_encoding_t encoding;
    bool use_gzip;
    /* cycle2031 RT-129: the same magnus_static_range() verdict HTTP/1.1
     * and HTTP/2 take (src/magnus_static.h). */
    long long range_first = 0;
    long long range_last = 0;
    magnus_range_result_t range;
    bool partial;
    unsigned status;

    bool deferred = stream->file_fd >= 0;
    if (deferred) {
        fd = stream->file_fd;
        metadata = stream->metadata;
        stream->file_fd = -1;
        open_files--;
        connection->files--;
    } else {
        fd = magnus_open_static(stream->parsed.target, &metadata, root_override);
        if (fd < 0) {
            const char *status_code = "404";
            if (fd == MAGNUS_STATIC_DIRECTORY) status_code = "403";
            else if (fd == MAGNUS_STATIC_UNAVAILABLE) status_code = "503";
            magnus_quic_http_submit_status(connection, stream, status_code);
            return;
        }
    }
    magnus_file_validators_t v;
    magnus_file_validators(&metadata, &v);
    /* Cycle1831 RT-143: the same RFC 9110 13.2.2 order HTTP/1.1 and
     * HTTP/2 take -- all four status-bearing preconditions ahead of the
     * Range verdict, and If-Range (step 5) inside it. */
    magnus_precondition_t precondition
        = magnus_evaluate_preconditions(&stream->parsed, v.etag, v.modified);
    if (precondition == MAGNUS_PRECONDITION_FAILED) {
        magnus_quic_close_fd_preserve_errno(fd, "quic static file");
        magnus_quic_http_submit_status(connection, stream, "412");
        return;
    }
    if (precondition == MAGNUS_PRECONDITION_NOT_MODIFIED) {
        magnus_quic_close_fd_preserve_errno(fd, "quic static file");
        headers[0] = magnus_quic_nv(":status", "304");
        headers[1] = magnus_quic_nv("vary", "Accept-Encoding");
        headers[2] = magnus_quic_nv("date", v.date);
        headers[3] = magnus_quic_nv("etag", v.etag);
        headers[4] = magnus_quic_nv("last-modified", v.modified);
        magnus_quic_check_result(
            magnus_quic_submit_response(connection, stream, 304, headers,
                                       5, NULL, true),
            "magnus_quic_submit_response");
        return;
    }
    content_type = magnus_content_type(stream->parsed.target);
    range = magnus_static_range(&stream->parsed, stream->head_only,
                                (long long) metadata.st_size, &v, &range_first,
                                &range_last);
    if (range == MAGNUS_RANGE_UNSATISFIABLE) {
        magnus_quic_close_fd_preserve_errno(fd, "quic static file");
        /* RT-154: see magnus_quic_http_submit_text(). The unsatisfied-
         * range form is at most 8 + 20 characters against a 96-byte
         * buffer; a render that somehow did not fit would make the 416
         * unparseable, so answer 500 rather than send a cut
         * Content-Range. */
        rendered = snprintf(content_range, sizeof(content_range),
                            "bytes */%lld", (long long) metadata.st_size);
        if (rendered < 0 || (size_t) rendered >= sizeof(content_range)) {
            magnus_quic_http_submit_status(connection, stream, "500");
            return;
        }
        headers[0] = magnus_quic_nv(":status", "416");
        headers[1] = magnus_quic_nv("server", "Magnus");
        headers[2] = magnus_quic_nv("content-range", content_range);
        headers[3] = magnus_quic_nv("accept-ranges", "bytes");
        magnus_quic_check_result(
            magnus_quic_submit_response(connection, stream, 416, headers, 4,
                                        NULL, true),
            "magnus_quic_submit_response");
        return;
    }
    partial = range == MAGNUS_RANGE_SINGLE;
    encoding = MAGNUS_ENCODING_NONE;
    /* Bound even streaming file retention. At capacity use mmap/identity.
     * A 206 skips every compression shape outright -- see
     * magnus_prepare_file_response() (src/magnus.c) for why a content
     * coding and a byte range are never combined here. */
    if (deferred && !partial) {
        encoding = magnus_quic_compress_static(fd, &metadata, content_type,
            magnus_http_encoding(&stream->parsed),
            &compressed, &compressed_length);
    } else if (!partial && open_files < GLOBAL_LIMIT
               && connection->files < CONNECTION_LIMIT) {
        if (magnus_quic_http_dispatch_static_streaming(connection, stream, fd,
                &metadata, content_type))
            return;
        if (metadata.st_size >= MAGNUS_COMPRESSION_MIN_SIZE &&
            metadata.st_size <= MAGNUS_COMPRESSION_MAX_SIZE &&
            magnus_content_type_compressible(content_type) &&
            magnus_http_encoding(&stream->parsed) != MAGNUS_ENCODING_NONE) {
            stream->file_fd = fd;
            stream->metadata = metadata;
            open_files++;
            connection->files++;
            enqueue(stream, STATIC_ONE);
            return;
        }
    }
    use_gzip = encoding != MAGNUS_ENCODING_NONE;
    /* RT-154: see magnus_quic_http_submit_text(). A truncated
     * content-length is a framing defect, so the (unreachable: at most
     * 20 digits into 32 bytes) failure arm releases the file and any
     * compressed copy and answers 500. */
    rendered = snprintf(content_length, sizeof(content_length), "%lld",
                        use_gzip ? (long long) compressed_length
                                 : (partial ? range_last - range_first + 1
                                            : (long long) metadata.st_size));
    if (rendered < 0 || (size_t) rendered >= sizeof(content_length)) {
        free(compressed);
        magnus_quic_close_fd_preserve_errno(fd, "quic static file");
        magnus_quic_http_submit_status(connection, stream, "500");
        return;
    }
    status = partial ? 206u : 200u;
    headers[header_count++] = magnus_quic_nv(":status", partial ? "206" : "200");
    headers[header_count++] = magnus_quic_nv("server", "Magnus");
    headers[header_count++] = magnus_quic_nv("content-type", content_type);
    headers[header_count++] = magnus_quic_nv("content-length", content_length);
    headers[header_count++] = magnus_quic_nv("accept-ranges", "bytes");
    if (partial) {
        /* RT-154: see magnus_quic_http_submit_text(). At most
         * 6 + 20 + 1 + 20 + 1 + 20 characters against a 96-byte
         * buffer. */
        rendered = snprintf(content_range, sizeof(content_range),
                            "bytes %lld-%lld/%lld", range_first, range_last,
                            (long long) metadata.st_size);
        if (rendered < 0 || (size_t) rendered >= sizeof(content_range)) {
            free(compressed);
            magnus_quic_close_fd_preserve_errno(fd, "quic static file");
            magnus_quic_http_submit_status(connection, stream, "500");
            return;
        }
        headers[header_count++] = magnus_quic_nv("content-range", content_range);
    }
    if (use_gzip) {
        headers[header_count++] = magnus_quic_nv("content-encoding",
                                                magnus_encoding_name(encoding));
    }
    headers[header_count++] = magnus_quic_nv("vary", "Accept-Encoding");
    headers[header_count++] = magnus_quic_nv("date", v.date);
    headers[header_count++] = magnus_quic_nv("etag", v.etag);
    headers[header_count++] = magnus_quic_nv("last-modified", v.modified);
    if (stream->head_only) {
        magnus_quic_close_fd_preserve_errno(fd, "quic static file");
        free(compressed);
        magnus_quic_check_result(
            magnus_quic_submit_response(connection, stream, status, headers,
                                        header_count, NULL, true),
            "magnus_quic_submit_response");
        return;
    }
    if (use_gzip) {
        /* The whole compressed body is already sitting in memory --
         * exactly the same shape /healthz//metrics (roadmap 4c) already
         * reuse mmap_base/mmap_length/body_is_malloc for (see that
         * flag's own comment); reused here rather than given a
         * near-identical sibling field pair. */
        magnus_quic_close_fd_preserve_errno(fd, "quic static file");
        stream->mmap_base = compressed;
        stream->mmap_length = compressed_length;
        stream->body_is_malloc = true;
        nghttp3_data_reader reader = { .read_data = magnus_quic_http_read_file };
        magnus_quic_check_result(
            magnus_quic_submit_response(connection, stream, status, headers,
                                        header_count, &reader, true),
            "magnus_quic_submit_response");
        return;
    }
    if (metadata.st_size > 0) {
        /* PROT_READ/MAP_PRIVATE: this process never writes through the
         * mapping, and no other process needs to see this fd's writes
         * (there are none) -- the same safety properties a `sendfile`-
         * style zero-copy path would have, see magnus_quic_stream_t's
         * own comment on why mmap over pread-in-chunks at all. */
        stream->mmap_base = mmap(NULL, (size_t) metadata.st_size, PROT_READ,
                                 MAP_PRIVATE, fd, 0);
        if (stream->mmap_base == MAP_FAILED) {
            stream->mmap_base = NULL;
            magnus_quic_close_fd_preserve_errno(fd, "quic static file");
            magnus_quic_http_submit_status(connection, stream, "500");
            return;
        }
        stream->mmap_length = (size_t) metadata.st_size;
        if (partial) {
            /* The whole file stays mapped (and so stays correct for
             * munmap); only the window nghttp3 is handed moves. */
            stream->body_offset = (size_t) range_first;
            stream->body_window = (size_t) (range_last - range_first + 1);
        }
    }
    /* The mapping stays valid after the fd closes (POSIX mmap(2)) --
     * nothing past this point needs the fd itself, only the mapping,
     * which magnus_quic_http_stream_free() unmaps once this stream is
     * done (normal completion or the connection tearing down mid-
     * flight both go through it -- see that function's own comment). */
    magnus_quic_close_fd_preserve_errno(fd, "quic static file");
    {
        nghttp3_data_reader reader = { .read_data = magnus_quic_http_read_file };
        magnus_quic_check_result(
            magnus_quic_submit_response(connection, stream, status, headers,
                                        header_count, &reader, true),
            "magnus_quic_submit_response");
    }
}

/* Entry point from the end_stream nghttp3 callback below, once a
 * request's headers and (if any) body have both been fully received --
 * exactly the same trigger point magnus_h2_dispatch()'s own non-early-
 * response path uses. Method/path validation, then /healthz, then
 * /metrics, then the `route` table (roadmap 4f), then static -- literal
 * mounts beat catch-alls, with the shared explicit health route exception.
 * No request body is ever read for GET/
 * HEAD, so in practice this fires as soon as headers finish for the
 * only two methods this increment accepts. */
/* Common stream-level rate-limit + observability tail for HTTP/3 early
 * rejections (cycle1431: 405 method overflow, 414 path overflow, 431 header
 * overflow, 400 malformed/authority/pseudo-header/admission-gate/literal-
 * proxy mount escape).
 *
 * Stream-level rejection vs. connection-level termination:
 *   - Like HTTP/2's magnus_h2_reject_early() (and unlike HTTP/1.1's
 *     magnus_h1_reject_early(), which closes the TCP connection), HTTP/3
 *     multiplexes streams over a QUIC connection, so these rejections answer
 *     ONLY the offending stream with its preserved HTTP status code (or 429
 *     when rate-limited) plus x-magnus-request-id, leaving the QUIC
 *     connection and sibling streams alive.
 *   - Connection-level abuse/transport terminations (Rapid Reset >
 *     MAGNUS_H3_MAX_RESETS_PER_SECOND, new-stream flood >
 *     MAGNUS_H3_MAX_NEW_STREAMS_PER_SECOND with H3_EXCESSIVE_LOAD
 *     CONNECTION_CLOSE, ngtcp2/nghttp3 framing/QPACK errors) remain separate
 *     connection-level teardowns outside this HTTP-status path.
 *
 * Precondition: MAGNUS_PHASE_INGRESS has already run at the top of
 * magnus_quic_http_dispatch() (so `stream->request_id` is set and any
 * blocking INGRESS hook has already answered 500 before reaching here).
 *
 * Rate limiting is enforced unconditionally (no /healthz or /metrics
 * exemption on malformed/overflowing requests, matching HTTP/1.1 and HTTP/2).
 * `stream->dispatched` prevents re-entry from end_stream after an
 * end_headers early rejection, and magnus_quic_http_submit_status() ->
 * magnus_quic_record_response() is latched idempotent by `stream->logged` so
 * counters, latency, access log, and MAGNUS_PHASE_LOG fire exactly once. */
static void
magnus_quic_reject_early(magnus_quic_connection_t *connection,
                         magnus_quic_stream_t *stream,
                         const char *status)
{
    stream->dispatched = true;
    if (!magnus_rate_allow_client_steady(
                   stream->effective_client_address, &stream->retry_after)) {
        magnus_quic_http_submit_status(connection, stream, "429");
        return;
    }
    magnus_quic_http_submit_status(connection, stream, status);
}

static void
magnus_quic_http_dispatch(magnus_quic_connection_t *connection,
                          magnus_quic_stream_t *stream)
{
    if (stream->dispatched) return;
    stream->dispatched = true;
    dispatches++;
    /* One shared routing decision for every protocol (cross-review M-7):
     * this function used to carry its own hand-copied third copy of
     * magnus.c's magnus_routes[] loop. See src/magnus_static.h for the
     * struct and why magnus_route_decide() is declared there. */
    magnus_route_decision_t decision;
    /* The shared, protocol-independent request view every phase hook
     * sees -- the exact same magnus_request_t HTTP/1.1's
     * magnus_dispatch_request() and HTTP/2's magnus_h2_dispatch() build
     * (cross-review H-1). */
    magnus_request_t phase_request;
    bool is_cgi_family_route;
    bool is_healthz_path;
    bool is_metrics_path;
    const char *forward_path;
    magnus_client_ip_t client_ip;

    /* RT-128: HTTP/3's own "the field section has ended" point, the
     * analogue of magnus_http_parse()'s tail call on HTTP/1.1 and of
     * magnus_h2_dispatch()'s on HTTP/2 -- strips the fields this
     * request's `Connection` header declares connection-specific from
     * the upstream-bound block (RFC 9110 7.6.1). Must precede both the
     * proxy_invalid gate in magnus_quic_proxy_start() and every cache
     * decision below it. */
    magnus_http_proxy_finalize(&stream->parsed);

    /* Cycle1831: fold in what the Shadow QPACK decoder saw that
     * libnghttp3 1.9.0 dropped before magnus_quic_http_recv_header()
     * could -- an RFC-invalid `forwarded` (latched fail-closed) or a
     * dropped `x-forwarded-for` occurrence (chain rebuilt in wire order
     * with an empty element in its place). Must run before the
     * headers_overflow 431 check and before
     * magnus_realip_resolve_headers_observed() just below, which are the
     * two things it feeds. */
    magnus_quic_shadow_apply(connection, stream);

    if (stream->started_ms == 0) stream->started_ms = magnus_now_ms_local();
    if (stream->request_id[0] == '\0')
        magnus_generate_request_id(stream->request_id);
    stream->head_only = strcmp(stream->parsed.method, "HEAD") == 0;
    client_ip = magnus_quic_client_ip(connection);
    stream->effective_client_address = client_ip;

    /* Real IP (roadmap 2b, extended to HTTP/3 here): resolved once, into
     * this stream's own effective_client_address before admission rate-
     * limiting and route matching so both see the trusted-proxy-resolved
     * client IP. Skipped when `stream->headers_overflow` is latched so a
     * truncated X-Forwarded-For/Forwarded block is never trusted (matches
     * HTTP/1.1 parse-stage 431 and HTTP/2). */
    if (!stream->headers_overflow && magnus_trusted_proxy_count > 0
        && magnus_realip_is_trusted_client(magnus_trusted_proxies,
                                           magnus_trusted_proxy_count,
                                           client_ip)) {
        /* cycle0631: family-tagged, like every other protocol's copy of
         * this block -- an IPv6 `for=` hop from a trusted proxy is this
         * stream's client. */
        magnus_client_ip_t resolved;
        if (magnus_realip_resolve_headers_observed(&stream->parsed,
                magnus_trusted_proxies, magnus_trusted_proxy_count,
                &resolved, &stream->forwarded_unresolved)) {
            stream->effective_client_address = resolved;
            client_ip = stream->effective_client_address;
        }
    }

    /* Phase INGRESS vs. early-rejection ordering (cross-review H-1 +
     * cycle1431), unified across HTTP/1.1, HTTP/2 (ALPN h2 / h2c), and HTTP/3:
     *
     *   1. MAGNUS_PHASE_INGRESS runs FIRST -- ahead of all stream-level early
     *      rejections (405/414/431/400) and ahead of rate limiting, matching
     *      HTTP/1.1 (magnus_h1_reject_early() / magnus_dispatch_request()) and
     *      HTTP/2 (magnus_h2_dispatch()). (HTTP/3 has no gate_only or
     *      admin_only channel -- neither is ever a QUIC listener.)
     *      - If an INGRESS hook blocks, this stream is answered 500
     *        "phase error\n" immediately (no rate-limit token consumed, no
     *        early-reject status override) and logged once via
     *        magnus_quic_http_submit_text() -> magnus_quic_record_response()
     *        (counters, latency, access log, MAGNUS_PHASE_LOG).
     *      - Otherwise, INGRESS (`request-trace`) ensures/preserves a valid
     *        request_id before any early rejection or normal dispatch runs.
     *   2. Stream-level header/parse early rejections run SECOND via
     *      magnus_quic_reject_early():
     *      method_overflow (405) -> path_overflow (414) ->
     *      headers_overflow (431) -> bad_request / missing :path (400) ->
     *      path admission gate (400) -> literal /proxy mount escape (400).
     *      Each consumes the shared per-IP rate-limit bucket (returning 429
     *      and incrementing magnus_rate_limited_total when exhausted) and
     *      returns immediately with `stream->dispatched = true` and
     *      `stream->logged = true`, guaranteeing zero double counting with
     *      the normal dispatch / LOG path below.
     *   3. Normal dispatch runs THIRD: rate limit (/healthz and /metrics
     *      exempt) -> MAGNUS_PHASE_ROUTE -> MAGNUS_PHASE_AUTH ->
     *      route/method/proxy_invalid (400)/static.
     *
     * `stream->dispatched` at function entry guarantees at-most-once
     * execution per stream even when magnus_quic_http_end_headers() triggers
     * early rejection before magnus_quic_http_end_stream(). */
    {
        const char *phase_method = stream->parsed.method[0] != '\0'
            ? stream->parsed.method : "-";
        const char *phase_target = stream->parsed.target[0] != '\0'
            ? stream->parsed.target : "-";
        magnus_phase_request_begin(&phase_request, MAGNUS_PROTOCOL_HTTP3,
                                   phase_method, phase_target,
                                   stream->request_id);
        if (!magnus_phase_admit(MAGNUS_PHASE_INGRESS, &phase_request)) {
            if (phase_request.request_id[0] != '\0') {
                memcpy(stream->request_id, phase_request.request_id,
                       sizeof(stream->request_id));
            }
            magnus_quic_http_submit_text(connection, stream, "500",
                                         "text/plain", "phase error\n");
            return;
        }
        if (phase_request.request_id[0] != '\0') {
            memcpy(stream->request_id, phase_request.request_id,
                   sizeof(stream->request_id));
        }
    }

    if (stream->method_overflow) {
        magnus_quic_reject_early(connection, stream, "405");
        return;
    }
    if (stream->path_overflow) {
        magnus_quic_reject_early(connection, stream, "414");
        return;
    }
    /* Cycle1031 H-2 + cycle1431: 431 routed through the common rate-limit +
     * observability tail, matching HTTP/1.1 and HTTP/2. */
    if (stream->headers_overflow || stream->parsed.fields_overflow) {
        magnus_quic_reject_early(connection, stream, "431");
        return;
    }
    if (stream->bad_request || stream->parsed.target[0] == '\0') {
        magnus_quic_reject_early(connection, stream, "400");
        return;
    }

    /* Same path-admission check HTTP/1.1's magnus_dispatch_request() and
     * HTTP/2's magnus_h2_dispatch() both run (cycle1906 finding 1-2,
     * cycle2031 F-6): enforce rate limiting before returning 400 so
     * repeated malformed targets cannot bypass the shared per-IP bucket,
     * while still logging, counting, and stamping x-magnus-request-id
     * ahead of route matching, /healthz, and /metrics. */
    {
        char normalized[MAGNUS_HTTP_NORMALIZED_MAX];
        if (!magnus_http_normalize_target(stream->parsed.target, normalized,
                                          sizeof(normalized))) {
            magnus_quic_reject_early(connection, stream, "400");
            return;
        }
    }

    /* The shared route decision (literal "/proxy" prefix first, then the
     * `route` table in file order, first match wins) is evaluated BEFORE
     * rate-limiting / /healthz / /metrics, matching HTTP/1.1
     * (magnus_dispatch_request) and HTTP/2 (magnus_h2_dispatch) so
     * action=deny always precedes /metrics and /healthz. `false` for
     * skip_routing: a QUIC listener is never the admin channel. */
    if (!magnus_route_decide(&stream->parsed, client_ip, false, &decision)) {
        /* Literal /proxy mount escape (cycle2124 F-1): same F-6
         * rate-limit treatment as the admission gate above. */
        magnus_quic_reject_early(connection, stream, "400");
        return;
    }
    forward_path = decision.proxy_forward_path;
    /* cycle1906 checklist P0 #2 / PT-04: these three actions are
     * HTTP/1.1-only dispatch paths, captured here purely so the branch
     * below can answer 505 -- what must never happen is one of them
     * falling through to magnus_quic_http_dispatch_static() as if the
     * route were not there, which returned a matched script's own
     * plaintext source over HTTP/3 while HTTP/1.1 executed it. */
    is_cgi_family_route = decision.is_fastcgi_route || decision.is_scgi_route
        || decision.is_uwsgi_route;

    is_healthz_path = !decision.overrides_healthz
        && strcmp(stream->parsed.target, "/healthz") == 0;
    is_metrics_path = strcmp(stream->parsed.target, "/metrics") == 0;
    /* Shared per-client-IP rate-limit bucket (same table as H1/H2);
     * /healthz and /metrics stay exempt ONLY for clean bodyless GET/HEAD
     * probes: non-GET/HEAD methods (POST/PUT/DELETE/TRACE) and body/CL>0
     * GET/HEAD requests are never exempt.
     *
     * cycle1231: and /metrics only while this listener serves it --
     * `!magnus_admin_enabled`, the same condition the dispatch branch
     * below is gated on. With an --admin-socket configured /metrics is
     * withdrawn from the public listener, so an exemption there is a
     * free unmetered slot per client IP for a path that answers nothing.
     * Identical condition in magnus_dispatch_request() (H1) and
     * magnus_h2_dispatch() (H2). */
    {
        bool healthz_metrics_exempt = (is_healthz_path
                                       || (is_metrics_path
                                           && !magnus_admin_enabled))
            && (strcmp(stream->parsed.method, "GET") == 0
                || strcmp(stream->parsed.method, "HEAD") == 0)
            && !stream->request_body_received
            && !stream->content_length_declared;
        if (!healthz_metrics_exempt
            && !magnus_rate_allow_client_steady(
                   stream->effective_client_address, &stream->retry_after)) {
            magnus_quic_http_submit_status(connection, stream, "429");
            return;
        }
    }

    /* ROUTE (cross-review H-1): after the routing decision is known,
     * before any dispatch branch acts on it -- the same position
     * HTTP/1.1's magnus_dispatch_request() and HTTP/2's
     * magnus_h2_dispatch() run it. AUTH follows immediately below
     * (src/magnus_phase.h). */
    magnus_phase_request_begin(&phase_request, MAGNUS_PROTOCOL_HTTP3,
                               stream->parsed.method, stream->parsed.target,
                               stream->request_id);
    if (!magnus_phase_admit(MAGNUS_PHASE_ROUTE, &phase_request)) {
        magnus_quic_http_submit_text(connection, stream, "500", "text/plain",
                                     "phase error\n");
        return;
    }

    /* AUTH: same position, same contract, same denial mapping as the
     * HTTP/1.1 call site (magnus_dispatch_request(), src/magnus.c --
     * which carries the long-form comment) and the HTTP/2 one
     * (magnus_h2_dispatch()). On the same phase_request the ROUTE call
     * just seeded, so one request is one view.
     *
     * Every HTTP/3 dispatch branch -- route_denied, method checks,
     * /healthz, /metrics, the CGI-family 505, proxy and static -- is
     * below this point, so a denied request has touched no upstream and
     * no cache entry. The denial goes out through
     * magnus_quic_http_submit_text(), the same funnel the ROUTE block
     * uses, keeping this stream's single magnus_quic_record_response()
     * (counters, latency, access log, MAGNUS_PHASE_LOG) intact.
     *
     * magnus_phase_request_context() seeds authority/client address/
     * matched route, same three values and same sources as the HTTP/1.1
     * and HTTP/2 call sites: stream->parsed.host (the `:authority`
     * magnus_http_set_authority() validated), this stream's own
     * effective_client_address (real-IP-resolved above, the address H3
     * rate limiting and route `source_cidr=` matching already use) and
     * the shared routing decision's route_index. */
    magnus_phase_request_credential(&phase_request,
                                    magnus_http_has_credential(&stream->parsed));
    if (magnus_phase_engine.needs_context) {
        magnus_phase_request_context(&phase_request, stream->parsed.host,
                                     stream->effective_client_address,
                                     decision.route_index, decision.route_name);
    }
    if (!magnus_phase_admit(MAGNUS_PHASE_AUTH, &phase_request)) {
        magnus_phase_denial_t denial;
        magnus_phase_denial(&phase_request, &denial);
        magnus_quic_http_submit_text(connection, stream, denial.status_text,
                                     "text/plain", denial.body);
        return;
    }

    /* Unified credential admission -- the HTTP/3 half of the one rule
     * HTTP/1.1's magnus_dispatch_request() (src/magnus.c) carries the
     * long-form comment for: a defective `Authorization` header
     * (duplicate, empty, OWS-only, control byte --
     * magnus_http_auth_malformed()) is 400 on every protocol and every
     * route kind, after AUTH and above every dispatch branch, rather than
     * only where the header would have been relayed upstream. Same status
     * the proxy path's own `proxy_invalid` 400 (magnus_quic_proxy_start())
     * already answered for the duplicate case. */
    if (magnus_http_auth_malformed(&stream->parsed)) {
        magnus_quic_http_submit_status(connection, stream, "400");
        return;
    }

    /* RT-181: reject any unsupported or combined-invalid Expect header with
     * 417 Expectation Failed (RFC 9110 10.1.1), matching H1 and H2. */
    if (magnus_http_expect_evaluate(&stream->parsed)
        == MAGNUS_EXPECT_UNSUPPORTED) {
        magnus_quic_http_submit_status(connection, stream, "417");
        return;
    }

    if (decision.route_denied) {
        magnus_quic_http_submit_status(connection, stream, "403");
        return;
    }
    if (!magnus_http_method_allowed(stream->parsed.method)) {
        stream->allow_relay_methods = !is_healthz_path
            && (!is_metrics_path || magnus_admin_enabled)
            && (is_cgi_family_route || decision.is_grpc_route);
        magnus_quic_http_submit_status(connection, stream, "405");
        return;
    }
    /* RFC 9110 9.3.1/9.3.2 parity with HTTP/1.1 (magnus_http_parse) and
     * HTTP/2 (magnus_h2_dispatch): a GET or HEAD carrying non-zero DATA
     * frames has no defined semantics and is rejected with 400 Bad Request
     * rather than silently discarding the payload and dispatching the
     * request. Zero-length DATA frames (datalen == 0) remain allowed, and
     * non-GET/HEAD methods (e.g. POST) continue through normal dispatch.
     *
     * Cycle0431 reaches this branch from three callers instead of one, with
     * the same status out of all three: END_STREAM (as before),
     * magnus_quic_http_recv_data() at the first non-empty DATA byte, and
     * magnus_quic_http_end_headers() for a declared `content-length: > 0`
     * (`content_length_declared`) -- the last of which, exactly like
     * HTTP/1.1's own header-stage rejection, needs no body at all. */
    if ((strcmp(stream->parsed.method, "GET") == 0
         || strcmp(stream->parsed.method, "HEAD") == 0)
        && (stream->request_body_received || stream->content_length_declared)) {
        magnus_quic_http_submit_status(connection, stream, "400");
        return;
    }
    stream->head_only = strcmp(stream->parsed.method, "HEAD") == 0;
    {
        bool builtin_readonly = is_healthz_path;
        if (is_metrics_path && !magnus_admin_enabled) builtin_readonly = true;
        if (strcmp(stream->parsed.method, "GET") != 0 && !stream->head_only
            && (builtin_readonly
                || (!is_cgi_family_route && !decision.is_grpc_route))) {
            /* /healthz and active built-in /metrics are read-only even if a
             * catch-all CGI-family or gRPC route matches the path (H1/H2
             * parity); non-built-in CGI-family and gRPC routes stay excluded
             * here so they answer 505 uniformly across methods instead of 405
             * on POST and 505 on GET. */
            magnus_quic_http_submit_status(connection, stream, "405");
            return;
        }
    }
    if (is_healthz_path) {
        if (magnus_is_draining()) {
            magnus_quic_http_submit_text(connection, stream, "503",
                                         "text/plain", "magnus: draining\n");
        } else {
            magnus_quic_http_submit_text(connection, stream, "200",
                                         "text/plain", "magnus: ok\n");
        }
        return;
    }
    if (is_metrics_path && !magnus_admin_enabled) {
        char metrics[MAGNUS_METRICS_BUFFER];
        magnus_build_metrics(metrics, sizeof(metrics));
        magnus_quic_http_submit_text(connection, stream, "200",
                                     "text/plain; version=0.0.4", metrics);
        return;
    }
    if (is_cgi_family_route) {
        /* HTTP/1.1-only dispatch paths: explicit 505, never a silent
         * static-file fallthrough (see the route-matching branch
         * above). Placed after /healthz and /metrics, matching
         * magnus_h2_dispatch(). */
        magnus_quic_http_submit_text(connection, stream, "505", "text/plain",
            "FastCGI/SCGI/uwsgi routes require HTTP/1.1\n");
        return;
    }
    if (decision.is_grpc_route) {
        magnus_quic_http_submit_text(connection, stream, "505", "text/plain",
            "gRPC requires HTTP/2 (TLS ALPN \"h2\" or h2c)\n");
        return;
    }
    if (decision.is_proxy_route) {
        stream->is_proxy = true;
        magnus_quic_proxy_start(connection, stream, forward_path,
                                decision.cache_route_enabled);
        return;
    }
    magnus_quic_http_dispatch_static(connection, stream,
                                     decision.static_route_root);
}

/* Each offered allocation belongs to nghttp3 until fully acknowledged.
 * Wake the static reader or schedule the next proxy step, including
 * pending trailer output after the upstream has already detached. */
static int
magnus_quic_http_acked_stream_data(nghttp3_conn *conn, int64_t stream_id,
                                   uint64_t datalen, void *conn_user_data,
                                   void *stream_user_data)
{
    magnus_quic_connection_t *connection = conn_user_data;
    magnus_quic_stream_t *stream = stream_user_data;
    if (stream == NULL || (!stream->is_proxy && stream->stream_compress == NULL))
        return 0;
    stream->body_acked_total += datalen;
    if (!stream->body_chunk_offered) return 0;
    if (stream->body_chunk != NULL
        && stream->body_acked_total >= stream->body_chunk_end_offset) {
        free(stream->body_chunk);
        stream->body_chunk = NULL;
        stream->body_chunk_length = 0;
        stream->body_chunk_offered = false;
        if (stream->is_proxy) {
            if (stream->proxy_stream_compress)
                magnus_quic_schedule_proxy_step(connection, stream);
            else if (stream->upstream_fd >= 0)
                magnus_quic_proxy_stream_response(connection, stream);
        } else if (stream->nghttp3_wants_resume) {
            stream->nghttp3_wants_resume = false;
            if (nghttp3_conn_resume_stream(conn, stream_id) != 0)
                magnus_quic_proxy_abort(connection, stream);
        }
    }
    return 0;
}

/* Cycle0431 (17-round risk 2): stop reading this stream's request body,
 * for good, once its final response has been submitted -- RFC 9114 4.1's
 * "abort reading the request" (STOP_SENDING, with H3_NO_ERROR as 4.1
 * prescribes for "the remainder of the request is not needed"), not a
 * response-side reset: the write side stays open, so the status already
 * handed to nghttp3 is still framed and delivered in full.
 *
 * Why this exists at all: through 2.33.0 an HTTP/3 GET/HEAD carrying DATA
 * was answered 400 only at END_STREAM, so a client that kept sending DATA
 * and never sent FIN was never answered and held its stream slot (and kept
 * being granted fresh flow-control credit for a body that could only ever
 * be discarded) until the QUIC idle timeout. Measured before this change:
 * 16 MiB of un-FINed GET DATA accepted, zero responses, stream held for the
 * client's whole 10 s deadline.
 *
 * Both halves are called straight from inside the nghttp3 callback that
 * decided to reject -- deliberately, not deferred:
 *   - nghttp3_conn_shutdown_stream_read() must take effect BEFORE nghttp3
 *     finishes processing the current chunk, because a FIN sitting in that
 *     same chunk would otherwise still reach nghttp3's own
 *     content-length-vs-body check and fail the whole QUIC connection with
 *     NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING (observed, not theorised: that
 *     is exactly what `GET` + `content-length: 5` + FIN did before this).
 *   - ngtcp2_conn_shutdown_stream_read() from inside an nghttp3 callback
 *     nested in ngtcp2's own recv_stream_data is already this module's
 *     established pattern -- magnus_quic_http_stop_sending() does the same
 *     thing from the same place, and ngtcp2 documents this call as safe
 *     even in its most restricted states.
 *
 * Nothing is buffered: the bytes already delivered to this callback are
 * discarded, and after the shutdown ngtcp2 no longer forwards any. */
static void
magnus_quic_abort_request_read(magnus_quic_connection_t *connection,
                               magnus_quic_stream_t *stream)
{
    if (stream == NULL || stream->request_read_aborted) return;
    stream->request_read_aborted = true;
    if (connection->http3_conn != NULL) {
        int rv = nghttp3_conn_shutdown_stream_read(connection->http3_conn,
                                                   stream->stream_id);
        if (rv != 0 && connection->pending_app_close_error == 0) {
            magnus_diag("magnus: quic nghttp3_conn_shutdown_stream_read: %s\n",
                   nghttp3_strerror(rv));
            magnus_quic_arm_h3_error(connection, rv);
        }
    }
    magnus_quic_check_result(
        ngtcp2_conn_shutdown_stream_read(connection->conn, 0,
                                         stream->stream_id,
                                         NGHTTP3_H3_NO_ERROR),
        "ngtcp2_conn_shutdown_stream_read");
}

static int
magnus_quic_http_recv_data(nghttp3_conn *conn, int64_t stream_id,
                           const uint8_t *data, size_t datalen,
                           void *conn_user_data, void *stream_user_data)
{
    magnus_quic_connection_t *connection = conn_user_data;
    magnus_quic_stream_t *stream = stream_user_data;
    (void) conn;
    (void) data;
    /* Record arrival of non-empty DATA so magnus_quic_http_dispatch()
     * rejects GET/HEAD with a body as 400 (H1/H2 parity) while still
     * extending QUIC stream/connection flow-control credits cleanly for
     * all streams (including POST/PUT and rejected streams) without
     * perturbing bidi stream credit replenishment or reset accounting.
     *
     * Cycle0431: that 400 is now submitted HERE, at the first non-empty
     * DATA byte, instead of waiting for END_STREAM -- RFC 9110 9.3.1/9.3.2
     * make a GET/HEAD payload meaningless, so nothing about the rest of the
     * body can change the answer, and waiting for a FIN that a hostile or
     * broken client may simply never send is what let such a stream sit
     * open until the idle timeout. Dispatch order is unchanged (this calls
     * the same magnus_quic_http_dispatch(), so a denied route still answers
     * 403, an overflowing one 405/414/431, a rate-limited one 429, ahead of
     * the body 400), and `stream->dispatched` keeps END_STREAM from
     * answering or logging a second time.
     *
     * Zero-length DATA frames stay legal and are not touched here. POST and
     * every other method keep their existing behaviour exactly: they are
     * still only dispatched at END_STREAM (405/505), because unlike
     * GET/HEAD a body is meaningful for them and refusing one mid-flight
     * would be a protocol decision this increment does not make. */
    /* Cycle0431 + Cycle0631: no HTTP/3 dispatch path in this server accepts
     * a request body (GET/HEAD reject bodies with 400; non-GET/HEAD methods
     * always answer 405, or 505 on HTTP/1.1-only CGI routes, or 403/429/500
     * on deny/rate-limit/phase hooks). Dispatching at the first non-empty
     * DATA byte and aborting the request read side (STOP_SENDING,
     * H3_NO_ERROR) closes un-FINed body stream-occupancy and flow-control
     * credit abuse uniformly across GET, HEAD, POST, PUT, DELETE, OPTIONS,
     * TRACE, and unknown methods alike. Zero-length DATA frames stay legal
     * and are not touched here; dispatch order is unchanged. */
    if (stream != NULL && datalen > 0) {
        stream->request_body_received = true;
        stream->pending_immediate_dispatch = true;
        stream->pending_abort_read = true;
        connection->has_pending_immediate_dispatch = true;
    }
    if (connection->active_read_stream_id == stream_id) {
        if (datalen <= SIZE_MAX - connection->active_read_credited)
            connection->active_read_credited += datalen;
        else
            connection->active_read_credited = SIZE_MAX;
    }
    ngtcp2_conn_extend_max_stream_offset(connection->conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(connection->conn, datalen);
    return 0;
}

static int
magnus_quic_http_deferred_consume(nghttp3_conn *conn, int64_t stream_id,
                                  size_t nconsumed, void *conn_user_data,
                                  void *stream_user_data)
{
    magnus_quic_connection_t *connection = conn_user_data;
    (void) conn;
    (void) stream_user_data;
    ngtcp2_conn_extend_max_stream_offset(connection->conn, stream_id,
                                         nconsumed);
    ngtcp2_conn_extend_max_offset(connection->conn, nconsumed);
    return 0;
}

static int
magnus_quic_http_begin_headers(nghttp3_conn *conn, int64_t stream_id,
                               void *conn_user_data, void *stream_user_data)
{
    magnus_quic_connection_t *connection = conn_user_data;
    magnus_quic_stream_t *stream;
    (void) stream_user_data;
    if (!ngtcp2_conn_is_local_stream(connection->conn, stream_id)
        && ngtcp2_is_bidi_stream(stream_id)
        && magnus_quic_note_bidi_open(connection, stream_id) != 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    stream = calloc(1, sizeof(*stream));
    if (stream == NULL) return NGHTTP3_ERR_CALLBACK_FAILURE;
    stream->owner = connection;
    if (TAILQ_EMPTY(&connection->streams)) {
        TAILQ_INIT(&connection->streams);
        TAILQ_INIT(&connection->ready);
    }
    TAILQ_INSERT_TAIL(&connection->streams, stream, active);
    stream->stream_id = stream_id;
    stream->started_ms = magnus_now_ms_local();
    /* Explicit, not left at calloc's 0 default -- 0 is a valid fd (this
     * exact class of bug, magnus.c's own connection->upstream_fd
     * silently defaulting to 0 instead of -1, was found and fixed once
     * already during this project's Phase 4/M5 work; not repeating it
     * here). */
    stream->upstream_fd = -1;
    stream->file_fd = -1; /* roadmap 2a-9 -- same "0 is a valid fd" reasoning */
    magnus_quic_check_result(
        nghttp3_conn_set_stream_user_data(conn, stream_id, stream),
        "nghttp3_conn_set_stream_user_data");
    /* Also registered at the *ngtcp2* level (magnus_quic_stream_close()'s
     * own `stream_user_data` parameter, not a separate lookup) --
     * portable across nghttp3 versions this project supports building
     * against (the EPEL package on the development host vs. the
     * Dockerfile builder's own older pinned release both have
     * nghttp3_conn_set_stream_user_data, but only the newer one also
     * has nghttp3_conn_get_stream_user_data; ngtcp2_conn_get_stream_user_data
     * has been stable since ngtcp2 v1.17.0, well below both this
     * project's EPEL and Dockerfile-pinned ngtcp2 versions). Found via
     * the Dockerfile image build actually failing to compile against
     * its own older-pinned nghttp3, not by reading changelogs first. */
    magnus_quic_check_result(
        ngtcp2_conn_set_stream_user_data(connection->conn, stream_id,
                                         stream),
        "ngtcp2_conn_set_stream_user_data");
    return 0;
}

/* Captures :method/:path/:authority into stream->parsed's own fixed
 * fields, and (roadmap 4f) every ordinary header into
 * stream->parsed.headers[] up to MAGNUS_HTTP_MAX_HEADERS, exactly
 * mirroring magnus_h2_on_header()'s own handling (and, further back,
 * magnus_http_parse()'s), so route matching and Accept-Encoding
 * negotiation behave identically regardless of which protocol a request
 * arrived over. Any other pseudo-header (:scheme, :protocol, ...) is
 * silently ignored, same as magnus_h2_on_header()'s own `name[0] == ':'`
 * check.
 *
 * Cycle1031 H-2 changed what happens at the limit on all three
 * protocols alike: a field past the count limit is no longer simply not
 * retained (which left it accepted but invisible to every route
 * condition), it fails the request with 431 via headers_overflow. A
 * value too long for its 191-byte slot is still stored truncated -- but
 * flagged (magnus_http_header_t::value_truncated), and the three fields
 * whose whole value actually matters (Cookie, X-Forwarded-For,
 * Forwarded) are additionally collected at full length into the
 * request's own combined buffers by magnus_http_collect_field().
 *
 * Library boundary (libnghttp3 1.9.0): unlike libnghttp2 (which exposes
 * `on_invalid_header_callback`, used by magnus_h2_on_invalid_header() in
 * src/magnus.c), libnghttp3 1.9.0 has no invalid-header callback and
 * internally drops regular header fields whose values violate RFC 9114
 * 4.2 / RFC 9110 5.5 (leading/trailing SP or HTAB, CTLs) with
 * NGHTTP3_ERR_REMOVE_HTTP_HEADER before this callback runs. Uppercase
 * field names and unknown pseudo-headers are still rejected by nghttp3
 * itself, and empty (`valuelen == 0`) or RFC-valid `forwarded` fields
 * reach this callback normally and suppress X-Forwarded-For.
 *
 * Cycle1831 closed what that drop cost: the Shadow QPACK decoder
 * (magnus_quic_shadow_observe() and friends above) decodes the same
 * request field section a second time straight off the wire and
 * magnus_quic_shadow_apply() folds the dropped `forwarded` /
 * `x-forwarded-for` occurrences back into stream->parsed before
 * dispatch, so this callback deliberately still sees only the fields
 * libnghttp3 chose to deliver -- nothing here needs to change, and the
 * drop is no longer a security boundary. */
static int
magnus_quic_http_recv_header(nghttp3_conn *conn, int64_t stream_id,
                             int32_t token, nghttp3_rcbuf *name,
                             nghttp3_rcbuf *value, uint8_t flags,
                             void *conn_user_data, void *stream_user_data)
{
    magnus_quic_stream_t *stream = stream_user_data;
    nghttp3_vec v;
    nghttp3_vec n;
    (void) conn;
    (void) stream_id;
    (void) flags;
    (void) conn_user_data;
    if (stream == NULL) return 0;
    v = nghttp3_rcbuf_get_buf(value);
    if (token == NGHTTP3_QPACK_TOKEN__METHOD) {
        if (!magnus_http_pseudo_value_valid(v.base, v.len)) {
            stream->bad_request = true;
            return 0;
        }
        if (v.len >= sizeof(stream->parsed.method)) {
            stream->method_overflow = true;
            return 0;
        }
        memcpy(stream->parsed.method, v.base, v.len);
        stream->parsed.method[v.len] = '\0';
        return 0;
    }
    if (token == NGHTTP3_QPACK_TOKEN__PATH) {
        if (!magnus_http_pseudo_value_valid(v.base, v.len)) {
            stream->bad_request = true;
            return 0;
        }
        if (v.len >= sizeof(stream->parsed.target)) {
            stream->path_overflow = true;
            return 0;
        }
        memcpy(stream->parsed.target, v.base, v.len);
        stream->parsed.target[v.len] = '\0';
        return 0;
    }
    if (token == NGHTTP3_QPACK_TOKEN__AUTHORITY) {
        if (!magnus_http_set_authority(&stream->parsed, v.base, v.len, true))
            stream->bad_request = true;
        return 0;
    }
    n = nghttp3_rcbuf_get_buf(name);
    if (token == NGHTTP3_QPACK_TOKEN__SCHEME
        || (n.len > 0 && n.base[0] == ':')) {
        if (!magnus_http_pseudo_value_valid(v.base, v.len))
            stream->bad_request = true;
        return 0; /* any other pseudo-header */
    }
    if (token == NGHTTP3_QPACK_TOKEN_HOST
        || (n.len == 4 && memcmp(n.base, "host", 4) == 0)) {
        if (!magnus_http_set_authority(&stream->parsed, v.base, v.len, false))
            stream->bad_request = true;
    }
    /* Cycle0431 (17-round risk 4): note a strictly positive content-length,
     * so magnus_quic_http_end_headers() can reject a GET/HEAD that declares
     * a body at the header stage -- the same point HTTP/1.1's
     * magnus_http_parse() rejects `Content-Length: > 0` on GET/HEAD, and
     * well before any DATA has to arrive (or, for a client that declares a
     * body and then never sends it, before nghttp3's own
     * content-length-vs-body-length check would fail the entire QUIC
     * connection). Matched by token *and* by name, like `host` above:
     * nghttp3 assigns the token by name lookup, but matching the literal
     * name too keeps this independent of that. Only all-digit values with a
     * non-zero magnitude count -- `0` stays legal (H1/H2 parity), and a
     * syntactically invalid value is left to nghttp3's own validation
     * rather than silently reinterpreted here. */
    if (token == NGHTTP3_QPACK_TOKEN_CONTENT_LENGTH
        || (n.len == 14 && memcmp(n.base, "content-length", 14) == 0)) {
        bool all_digits = v.len > 0;
        bool non_zero = false;
        for (size_t i = 0; i < v.len; i++) {
            if (v.base[i] < '0' || v.base[i] > '9') { all_digits = false; break; }
            if (v.base[i] != '0') non_zero = true;
        }
        if (all_digits && non_zero) stream->content_length_declared = true;
    }
    magnus_proxy_field(&stream->parsed, (const char *) n.base, n.len,
                       (const char *) v.base, v.len);
    /* Cycle1031 H-2: identical to HTTP/1.1's and HTTP/2's own handling --
     * collect the full combined Cookie/X-Forwarded-For/Forwarded value,
     * and reject (431, via headers_overflow) rather than drop anything
     * past the retained-field limit. */
    if (!magnus_http_collect_field(&stream->parsed, (const char *) n.base,
                                   n.len, (const char *) v.base, v.len)) {
        stream->headers_overflow = true;
        return 0;
    }
    if (stream->parsed.header_count >= MAGNUS_HTTP_MAX_HEADERS) {
        stream->headers_overflow = true;
        return 0;
    }
    {
        magnus_http_header_t *stored
            = &stream->parsed.headers[stream->parsed.header_count];
        size_t stored_name_length = n.len < sizeof(stored->name) - 1
            ? n.len : sizeof(stored->name) - 1;
        size_t stored_value_length = v.len < sizeof(stored->value) - 1
            ? v.len : sizeof(stored->value) - 1;
        memcpy(stored->name, n.base, stored_name_length);
        stored->name[stored_name_length] = '\0';
        memcpy(stored->value, v.base, stored_value_length);
        stored->value[stored_value_length] = '\0';
        stored->value_truncated = stored_value_length < v.len;
        stream->parsed.header_count++;
    }
    return 0;
}

static int
magnus_quic_http_end_headers(nghttp3_conn *conn, int64_t stream_id, int fin,
                             void *conn_user_data, void *stream_user_data)
{
    magnus_quic_connection_t *connection = conn_user_data;
    magnus_quic_stream_t *stream = stream_user_data;
    (void) conn;
    (void) stream_id;
    /* Cycle1431: reject header-stage defects as soon as the field section
     * ends (even if fin == 0, matching HTTP/2's magnus_h2_on_frame_recv()
     * behavior on HEADERS without END_STREAM). `stream->dispatched` prevents
     * magnus_quic_http_end_stream() from dispatching or logging a second time.
     *
     * Cycle0431 adds one more header-stage rejection to the same list: a
     * GET/HEAD that declares `content-length: > 0`. HTTP/1.1 has always
     * rejected that in magnus_http_parse() without reading a byte of body;
     * on HTTP/3 it additionally replaces a connection-fatal outcome with a
     * clean per-stream 400, because nghttp3's own content-length-vs-body
     * check would otherwise return NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING for
     * the declared-but-never-sent body and take the whole QUIC connection
     * (and every sibling stream on it) down with it. */
    if (stream != NULL && !stream->dispatched) {
        /* `!fin` is part of the condition, not merely of the abort below:
         * when the field section itself carries FIN there is no body to
         * come and no stream left open, so the only thing a header-stage
         * 400 could add is a *logged* response the client never receives
         * -- nghttp3 runs its own content-length-vs-body-length check on
         * that same FIN, inside the very nghttp3_conn_read_stream() call
         * this callback runs under, and its failure
         * (NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING) is documented as a
         * CONNECTION error, so the connection goes down before anything
         * submitted here can be written. That shape is therefore left
         * exactly as 2.33.0 handled it (measured: identical before and
         * after this patch); see the cycle0431 report for the full
         * reasoning. Every shape that *can* hold a stream open --
         * `content-length: > 0` with DATA still to come, with or without a
         * FIN ever arriving -- is caught here. */
        /* Cycle0631: extend header-stage content-length > 0 (!fin) rejection
         * from GET/HEAD to all methods, because no HTTP/3 path in this server
         * consumes a request body -- an un-FINed POST/PUT/DELETE/OPTIONS/TRACE
         * declaring content-length > 0 would otherwise sit open until the idle
         * timeout just like GET/HEAD did. */
        /* RT-137 / RT-181: no H3 handler accepts an upload. An open stream
         * carrying any Expect header (100-continue or unsupported) needs its
         * final answer (417 or 405) now without waiting for DATA. */
        bool declared_body = !fin && (stream->content_length_declared
            || magnus_http_expect_evaluate(&stream->parsed)
                   != MAGNUS_EXPECT_NONE);
        if (stream->method_overflow || stream->path_overflow
            || stream->headers_overflow || stream->bad_request
            || stream->parsed.target[0] == '\0' || declared_body) {
            /* Defer immediate dispatch + STOP_SENDING until
             * nghttp3_conn_read_stream() returns >= 0 in
             * magnus_quic_recv_stream_data(): libnghttp3 does not halt the
             * in-progress frame loop on nghttp3_conn_shutdown_stream_read(),
             * so same-packet content-length > 0 + 0-byte DATA + TRAILERS(FIN)
             * still fails the connection with
             * NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING; deferring keeps phantom
             * access logs and metrics out of that failure path. */
            stream->pending_immediate_dispatch = true;
            if (!fin) stream->pending_abort_read = true;
            connection->has_pending_immediate_dispatch = true;
        }
    }
    return 0;
}

static int
magnus_quic_http_end_stream(nghttp3_conn *conn, int64_t stream_id,
                            void *conn_user_data, void *stream_user_data)
{
    magnus_quic_connection_t *connection = conn_user_data;
    magnus_quic_stream_t *stream = stream_user_data;
    (void) conn;
    (void) stream_id;
    if (stream == NULL) return 0;
    stream->pending_abort_read = false;
    if (!stream->dispatched) {
        stream->pending_immediate_dispatch = true;
        connection->has_pending_immediate_dispatch = true;
    }
    return 0;
}

static int
magnus_quic_http_stop_sending(nghttp3_conn *conn, int64_t stream_id,
                              uint64_t app_error_code, void *conn_user_data,
                              void *stream_user_data)
{
    magnus_quic_connection_t *connection = conn_user_data;
    magnus_quic_stream_t *stream = stream_user_data;
    (void) conn;
    if (stream != NULL) stream->server_reset = true;
    magnus_quic_check_result(
        ngtcp2_conn_shutdown_stream_read(connection->conn, 0, stream_id,
                                         app_error_code),
        "ngtcp2_conn_shutdown_stream_read");
    return 0;
}

static int
magnus_quic_http_reset_stream(nghttp3_conn *conn, int64_t stream_id,
                              uint64_t app_error_code, void *conn_user_data,
                              void *stream_user_data)
{
    magnus_quic_connection_t *connection = conn_user_data;
    magnus_quic_stream_t *stream = stream_user_data;
    (void) conn;
    if (stream != NULL) stream->server_reset = true;
    magnus_quic_check_result(
        ngtcp2_conn_shutdown_stream_write(connection->conn, 0, stream_id,
                                          app_error_code),
        "ngtcp2_conn_shutdown_stream_write");
    return 0;
}

/* Called once, from magnus_quic_recv_tx_key() below, the moment the
 * server's own 1-RTT TX key is installed -- the earliest point 1-RTT
 * application data (the HTTP/3 control/QPACK streams opened here) can
 * go out at all, same trigger point the reference server this stack
 * was verified against (docs/phase4-spike-results.md) uses. */
static int
magnus_quic_setup_http3(magnus_quic_connection_t *connection)
{
    nghttp3_callbacks callbacks;
    nghttp3_settings settings;
    const ngtcp2_transport_params *params;
    int64_t control_stream_id;
    int64_t qpack_encoder_stream_id;
    int64_t qpack_decoder_stream_id;
    int rv;

    if (connection->http3_conn) return 0;

    if (ngtcp2_conn_get_streams_uni_left(connection->conn) < 3) {
        magnus_diag("magnus: quic peer does not allow >= 3 unidirectional "
               "streams, cannot start http3\n");
        /* RFC 9114 section 6.2 requires >= 3 unidirectional streams for
         * control + QPACK encoder/decoder; arm H3_STREAM_CREATION_ERROR
         * so the caller emits CONNECTION_CLOSE instead of silently dropping
         * the slot behind ERR_CALLBACK_FAILURE. */
        magnus_quic_arm_h3_error(connection,
                                 NGHTTP3_ERR_H3_STREAM_CREATION_ERROR);
        return -1;
    }

    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.acked_stream_data = magnus_quic_http_acked_stream_data;
    callbacks.recv_data = magnus_quic_http_recv_data;
    callbacks.deferred_consume = magnus_quic_http_deferred_consume;
    callbacks.begin_headers = magnus_quic_http_begin_headers;
    callbacks.recv_header = magnus_quic_http_recv_header;
    callbacks.end_headers = magnus_quic_http_end_headers;
    callbacks.stop_sending = magnus_quic_http_stop_sending;
    callbacks.end_stream = magnus_quic_http_end_stream;
    callbacks.reset_stream = magnus_quic_http_reset_stream;
    /* No .rand: an nghttp3_callbacks field added after the Dockerfile
     * builder's own pinned nghttp3 release (see
     * magnus_quic_http_begin_headers()'s own comment on that version
     * gap) -- "optional due to backward compatibility" per nghttp3's
     * own docs, so simply not setting it is correct on every version
     * this project builds against, not a workaround. */

    nghttp3_settings_default(&settings);
    settings.qpack_max_dtable_capacity = 4096;
    /* Cycle1831: 0, not 100 (RFC 9204 5's own initial value, and what
     * nghttp3_settings_default() already sets). A blocked stream is one
     * whose field section references dynamic-table entries that have not
     * arrived yet; libnghttp3 would park such a section and replay it
     * once the encoder stream catches up, which the Shadow QPACK decoder
     * -- a strict single pass over the wire, in wire order -- cannot
     * mirror. Advertising 0 makes the peer's encoder not produce them
     * (browsers, curl and nghttp3's own encoder all honour the setting);
     * a peer that ignores it is failed by libnghttp3 itself with
     * NGHTTP3_ERR_QPACK_DECOMPRESSION_FAILED (0x0200) before the shadow
     * is reached, so the shadow never silently diverges. Dynamic-table
     * compression itself is untouched: qpack_max_dtable_capacity stays
     * 4096 and insertions still work, they just cannot be referenced
     * before the server has acknowledged them. */
    settings.qpack_blocked_streams = 0;

    rv = nghttp3_conn_server_new(&connection->http3_conn, &callbacks,
                                 &settings, NULL, connection);
    if (rv != 0) {
        magnus_diag("magnus: nghttp3_conn_server_new: %s\n",
               nghttp3_strerror(rv));
        magnus_quic_arm_h3_error(connection, rv);
        return -1;
    }

    /* Cycle1831: the Shadow QPACK decoder, created with exactly the
     * parameters nghttp3_conn_server_new() just gave its own internal
     * decoder, so the two stay in lockstep over the same wire bytes.
     * Allocation failure latches shadow_failed for the receive path
     * to close the connection before dispatch. */
    connection->shadow_qenc_stream_id = -1;
    /* nghttp3_mem_default(), not NULL: unlike nghttp3_conn_server_new()
     * (which substitutes the default allocator for a NULL `mem` itself),
     * the standalone QPACK entry points in 1.9.0 dereference `mem`
     * directly -- found by this crashing on the first HTTP/3 connection,
     * not by reading the header, whose prose does not distinguish the
     * two. The same allocator must be used for the stream contexts and
     * is what the nghttp3_rcbuf objects handed back by
     * nghttp3_qpack_decoder_read_request() reference, so it has to
     * outlive them: a process-lifetime static inside libnghttp3 does. */
    if (nghttp3_qpack_decoder_new(&connection->shadow_qdec,
                                  settings.qpack_max_dtable_capacity,
                                  settings.qpack_blocked_streams,
                                  nghttp3_mem_default()) != 0) {
        magnus_diag("magnus: quic shadow qpack decoder setup failed; "
                    "http/3 real-ip resolution degraded to peer "
                    "address\n");
        connection->shadow_qdec = NULL;
        connection->shadow_failed = true;
    } else {
        nghttp3_qpack_decoder_set_max_concurrent_streams(
            connection->shadow_qdec, MAGNUS_QUIC_MAX_BIDI_STREAMS);
    }

    params = ngtcp2_conn_get_local_transport_params(connection->conn);
    nghttp3_conn_set_max_client_streams_bidi(connection->http3_conn,
        params->initial_max_streams_bidi);

    if (ngtcp2_conn_open_uni_stream(connection->conn, &control_stream_id,
                                    NULL) != 0
        || (rv = nghttp3_conn_bind_control_stream(connection->http3_conn,
                                                  control_stream_id)) != 0
        || ngtcp2_conn_open_uni_stream(connection->conn,
                                       &qpack_encoder_stream_id, NULL) != 0
        || ngtcp2_conn_open_uni_stream(connection->conn,
                                       &qpack_decoder_stream_id, NULL) != 0
        || (rv = nghttp3_conn_bind_qpack_streams(connection->http3_conn,
                                                 qpack_encoder_stream_id,
                                                 qpack_decoder_stream_id)) != 0) {
        magnus_diag("magnus: quic http3 control/qpack stream setup "
                    "failed\n");
        magnus_quic_arm_h3_error(connection,
                                 rv != 0 ? rv : NGHTTP3_ERR_CALLBACK_FAILURE);
        nghttp3_conn_del(connection->http3_conn);
        connection->http3_conn = NULL;
        return -1;
    }

    return 0;
}

static int
magnus_quic_recv_tx_key(ngtcp2_conn *conn, ngtcp2_encryption_level level,
                        void *user_data)
{
    magnus_quic_connection_t *connection = user_data;
    (void) conn;
    if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT) return 0;
    if (magnus_quic_setup_http3(connection) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

/* --- TLS / SSL_CTX setup -------------------------------------------- */

/* Wire format (RFC 7301): each entry is a length byte followed by that
 * many bytes, no terminator. Just "h3" -- 4a doesn't yet speak HTTP/3
 * itself (see magnus_quic.h), but negotiating the protocol a real
 * client actually offers is what lets that client's own handshake
 * complete normally rather than falling back/erroring on ALPN
 * mismatch, which is what this increment is here to validate. */
static const unsigned char MAGNUS_QUIC_ALPN_H3[] = { 2, 'h', '3' };

static int
magnus_quic_alpn_select_cb(SSL *ssl, const unsigned char **out,
                           unsigned char *outlen, const unsigned char *in,
                           unsigned int inlen, void *arg)
{
    unsigned int offset;
    (void) ssl;
    (void) arg;
    /* Manual scan of the client's offered list rather than
     * SSL_select_next_proto(): with only one protocol this server ever
     * selects, matching it directly against each client-offered entry
     * needs no extra const-cast gymnastics around that function's
     * non-const `unsigned char **out` -- same approach the ngtcp2
     * reference server's own alpn_select_proto_h3_cb takes. */
    for (offset = 0; offset + 1 <= inlen && offset + 1 + in[offset] <= inlen;
         offset += (unsigned int) (1 + in[offset])) {
        if (in[offset] == MAGNUS_QUIC_ALPN_H3[0]
            && memcmp(&in[offset + 1], &MAGNUS_QUIC_ALPN_H3[1],
                     MAGNUS_QUIC_ALPN_H3[0]) == 0) {
            *out = &in[offset + 1];
            *outlen = in[offset];
            return SSL_TLSEXT_ERR_OK;
        }
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

int
magnus_quic_init(const char *tls_cert, const char *tls_key)
{
    char tls_reason[128];
    int tls_result;

    if (magnus_quic_initialized) return 0;

    if (RAND_bytes(magnus_quic_static_secret,
                   (int) sizeof(magnus_quic_static_secret)) != 1) {
        magnus_diag("magnus: quic RAND_bytes (static secret) failed\n");
        return -1;
    }

    if (ngtcp2_crypto_ossl_init() != 0) {
        magnus_diag("magnus: ngtcp2_crypto_ossl_init failed\n");
        return -1;
    }

    magnus_quic_ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!magnus_quic_ssl_ctx) {
        magnus_diag("magnus: quic SSL_CTX_new: %s\n",
               ERR_error_string(ERR_get_error(), NULL));
        return -1;
    }

    /* QUIC carries TLS 1.3 exclusively (RFC 9001 4); early-data replay
     * protection is QUIC's own job (ngtcp2 tracks 0-RTT acceptance),
     * not TLS's -- SSL_OP_NO_ANTI_REPLAY matches every ngtcp2 example's
     * own server context, and 4a leaves 0-RTT itself disabled below
     * regardless (SSL_set_quic_tls_early_data_enabled is not called in
     * magnus_quic_listener_service()). */
    SSL_CTX_set_min_proto_version(magnus_quic_ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(magnus_quic_ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(magnus_quic_ssl_ctx,
                        SSL_OP_ALL & ~SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);
    SSL_CTX_set_mode(magnus_quic_ssl_ctx, SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_alpn_select_cb(magnus_quic_ssl_ctx, magnus_quic_alpn_select_cb,
                              NULL);

    /* cycle2231 RT-117: the same memory-BIO load the HTTPS listener
     * does, on the very same pair of paths. RT-116 only stat()ed them
     * before letting SSL_CTX_use_*_file() fopen() them again; the key
     * is still loaded before the certificate, so an operator who gets
     * both wrong sees the same message they always did. */
    tls_reason[0] = '\0';
    tls_result = magnus_tls_pem_use_private_key(magnus_quic_ssl_ctx, tls_key,
                                                tls_reason,
                                                sizeof(tls_reason));
    if (tls_result == MAGNUS_TLS_PEM_FILE) {
        magnus_diag("magnus: quic tls_cert/tls_key must each name a readable "
                    "regular file (%s: %s)\n", tls_key, tls_reason);
        SSL_CTX_free(magnus_quic_ssl_ctx);
        magnus_quic_ssl_ctx = NULL;
        return -1;
    }
    /* cycle0031 RT-118: the QUIC listener loads the SAME pair of paths
     * as the HTTPS one, so it had the same terminal read -- and here it
     * happens on the worker after the HTTPS listener is already up,
     * which is a half-initialised worker rather than a startup that
     * never finishes. Reported with the key's own path because this
     * function loads the key first. */
    if (tls_result == MAGNUS_TLS_PEM_ENCRYPTED) {
        magnus_diag("magnus: quic tls_key cannot be used (%s: %s) -- supply "
                    "an unencrypted PEM key\n", tls_key, tls_reason);
        SSL_CTX_free(magnus_quic_ssl_ctx);
        magnus_quic_ssl_ctx = NULL;
        return -1;
    }
    if (tls_result != MAGNUS_TLS_PEM_OK) {
        magnus_diag("magnus: quic SSL_CTX_use_PrivateKey_file(%s): %s\n",
               tls_key, ERR_error_string(ERR_get_error(), NULL));
        SSL_CTX_free(magnus_quic_ssl_ctx);
        magnus_quic_ssl_ctx = NULL;
        return -1;
    }
    tls_reason[0] = '\0';
    tls_result = magnus_tls_pem_use_certificate_chain(magnus_quic_ssl_ctx,
                                                      tls_cert, tls_reason,
                                                      sizeof(tls_reason));
    if (tls_result == MAGNUS_TLS_PEM_FILE) {
        magnus_diag("magnus: quic tls_cert/tls_key must each name a readable "
                    "regular file (%s: %s)\n", tls_cert, tls_reason);
        SSL_CTX_free(magnus_quic_ssl_ctx);
        magnus_quic_ssl_ctx = NULL;
        return -1;
    }
    if (tls_result == MAGNUS_TLS_PEM_ENCRYPTED) {
        magnus_diag("magnus: quic tls_cert cannot be used (%s: %s) -- supply "
                    "unencrypted PEM material\n", tls_cert, tls_reason);
        SSL_CTX_free(magnus_quic_ssl_ctx);
        magnus_quic_ssl_ctx = NULL;
        return -1;
    }
    if (tls_result != MAGNUS_TLS_PEM_OK) {
        magnus_diag("magnus: quic SSL_CTX_use_certificate_chain_file(%s): %s\n",
               tls_cert, ERR_error_string(ERR_get_error(), NULL));
        SSL_CTX_free(magnus_quic_ssl_ctx);
        magnus_quic_ssl_ctx = NULL;
        return -1;
    }
    if (SSL_CTX_check_private_key(magnus_quic_ssl_ctx) != 1) {
        magnus_diag("magnus: quic SSL_CTX_check_private_key: %s\n",
               ERR_error_string(ERR_get_error(), NULL));
        SSL_CTX_free(magnus_quic_ssl_ctx);
        magnus_quic_ssl_ctx = NULL;
        return -1;
    }

    magnus_quic_initialized = true;
    return 0;
}

/* --- listener / socket ------------------------------------------------ */

int
magnus_quic_create_listener(unsigned port, const magnus_bind_addr_t *addr)
{
    int fd;
    int flags;
    const magnus_bind_addr_t legacy = {0};
    struct sockaddr_storage address;
    socklen_t length = magnus_bind_addr_sockaddr(addr ? addr : &legacy,
                                                 port, &address);

    /* SOCK_CLOEXEC (cycle0631 RT-121 CLOEXEC audit): this was the one
     * socket() in the data plane without it -- every other one in this
     * file and in src/magnus.c already passes it -- which left the QUIC/
     * HTTP/3 listener as the single descriptor that would survive into
     * any process exec()ed from a magnus worker. */
    fd = socket(address.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        magnus_diag_errno("magnus: quic socket");
        return -1;
    }

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        magnus_diag_errno("magnus: quic fcntl O_NONBLOCK");
        magnus_quic_close_fd_preserve_errno(fd, "quic listener");
        return -1;
    }

    if (address.ss_family == AF_INET6) {
        int v6only = addr->v6only ? 1 : 0;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                       sizeof(v6only)) < 0) {
            magnus_diag_errno("magnus: quic IPV6_V6ONLY");
            magnus_quic_close_fd_preserve_errno(fd, "quic listener");
            return -1;
        }
    }
    if (bind(fd, (struct sockaddr *) &address, length) < 0) {
        magnus_diag_errno("magnus: quic bind");
        magnus_quic_close_fd_preserve_errno(fd, "quic listener");
        return -1;
    }

    /* Cached for magnus_quic_handle_upstream_event() below (roadmap
     * 4d): unlike magnus_quic_listener_service()/magnus_quic_tick(),
     * which the caller already passes this fd into on every call,
     * that entry point's own public signature (magnus_quic.h) takes
     * only the upstream fd and its epoll flags -- matching every other
     * *_owner[fd]-dispatched handler's own shape in magnus.c's main
     * loop -- so this is the one place that fd has to come from
     * instead. There is only ever one QUIC listener per process. */
    magnus_quic_listener_fd = fd;
    return fd;
}

/* --- per-connection setup for an unmatched Initial packet -------------- */

static void
magnus_quic_flush(int listener_fd, int slot)
{
    magnus_quic_connection_t *connection = &magnus_quic_connections[slot];
    uint8_t buffer[MAGNUS_QUIC_SEND_BUFFER];

    if (listener_fd < 0) return;
    if (connection->pending_app_close_error != 0) {
        magnus_quic_close_pending_and_free(listener_fd, slot);
        return;
    }

    /* RT-200: a final HTTP/3 GOAWAY fences new streams while
     * existing responses continue through the normal QUIC writer. */
    if (magnus_is_draining() && connection->http3_conn != NULL
        && !connection->goaway_queued) {
        if (nghttp3_conn_shutdown(connection->http3_conn) != 0) {
            magnus_quic_slot_free(slot);
            return;
        }
        connection->goaway_queued = true;
    }

    /* WRITE_MORE must finish the current packet before yielding. */
    for (unsigned packets = 0; packets < 64;) {
        ngtcp2_path path;
        ngtcp2_pkt_info pi;
        ngtcp2_ssize written;
        ngtcp2_ssize ndatalen = -1;
        int64_t stream_id = -1;
        int fin = 0;
        /* One slot: magnus_quic_http_read_file() only ever fills one
         * (the whole response body, mmap'd -- see magnus_quic_stream_t's
         * own comment for why a chunked-read version of that callback
         * does not work correctly here), so a larger array would only
         * ever have its extra slots go unused. */
        nghttp3_vec vec[1];
        nghttp3_ssize veccnt = 0;
        uint32_t write_flags = NGTCP2_WRITE_STREAM_FLAG_MORE;

        memset(&pi, 0, sizeof(pi));
        path.local.addr = (ngtcp2_sockaddr *) &connection->local_addr;
        path.local.addrlen = connection->local_addrlen;
        path.remote.addr = (ngtcp2_sockaddr *) &connection->remote_addr;
        path.remote.addrlen = connection->remote_addrlen;
        path.user_data = NULL;

        /* Pull whatever HTTP/3 response data is ready to go out on
         * whichever stream nghttp3 picks next -- mirrors the reference
         * write_pkt() loop this stack was verified against
         * (docs/phase4-spike-results.md), including the three
         * ngtcp2_conn_writev_stream() error cases below that only ever
         * arise when a stream (not the connection) is involved. Guarded
         * on ngtcp2_conn_get_max_data_left() the same way the reference
         * is: asking nghttp3 for data when the connection-level flow
         * control window is already exhausted would only get told
         * STREAM_DATA_BLOCKED right back. */
        if (connection->http3_conn
            && ngtcp2_conn_get_max_data_left(connection->conn) > 0) {
            veccnt = nghttp3_conn_writev_stream(connection->http3_conn,
                &stream_id, &fin, vec, 1);
            if (veccnt < 0) {
                magnus_diag("magnus: quic nghttp3_conn_writev_stream: %s\n",
                       nghttp3_strerror((int) veccnt));
                magnus_quic_arm_h3_error(connection, (int) veccnt);
                magnus_quic_close_pending_and_free(listener_fd, slot);
                return;
            }
        }
        if (fin) write_flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;

        written = ngtcp2_conn_writev_stream(connection->conn, &path, &pi,
            buffer, sizeof(buffer), &ndatalen, write_flags, stream_id,
            (const ngtcp2_vec *) vec, (size_t) veccnt,
            magnus_quic_timestamp());
        if (written < 0) {
            int rv = (int) written;
            if (rv == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                nghttp3_conn_block_stream(connection->http3_conn,
                                                 stream_id);
                continue;
            }
            if (rv == NGTCP2_ERR_STREAM_SHUT_WR) {
                nghttp3_conn_shutdown_stream_write(
                    connection->http3_conn, stream_id);
                continue;
            }
            if (rv == NGTCP2_ERR_WRITE_MORE) {
                int h3_rv = nghttp3_conn_add_write_offset(
                    connection->http3_conn, stream_id, (size_t) ndatalen);
                if (h3_rv != 0) {
                    magnus_diag("magnus: quic "
                                "nghttp3_conn_add_write_offset: %s\n",
                                nghttp3_strerror(h3_rv));
                    magnus_quic_arm_h3_error(connection, h3_rv);
                    magnus_quic_close_pending_and_free(listener_fd, slot);
                    return;
                }
                continue;
            }
            if (connection->pending_app_close_error != 0) {
                magnus_quic_close_pending_and_free(listener_fd, slot);
                return;
            }
            magnus_diag("magnus: quic writev_stream: %s\n",
                   ngtcp2_strerror(rv));
            magnus_quic_slot_free(slot);
            return;
        }

        if (ndatalen >= 0 && connection->http3_conn) {
            int h3_rv = nghttp3_conn_add_write_offset(
                connection->http3_conn, stream_id, (size_t) ndatalen);
            if (h3_rv != 0) {
                magnus_diag("magnus: quic nghttp3_conn_add_write_offset: %s\n",
                       nghttp3_strerror(h3_rv));
                magnus_quic_arm_h3_error(connection, h3_rv);
                magnus_quic_close_pending_and_free(listener_fd, slot);
                return;
            }
        }

        if (written == 0) return;
        packets++;

        if (sendto(listener_fd, buffer, (size_t) written, 0,
                  (struct sockaddr *) &connection->remote_addr,
                  connection->remote_addrlen) < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            /* A send failure here is not fatal to the connection the
             * same way a read/write error inside ngtcp2 itself is --
             * ngtcp2's own PTO retransmission will simply try again on
             * the next magnus_quic_tick(). Logged, not treated as a
             * reason to free the slot. */
            magnus_diag_errno("magnus: quic sendto");
        }
    }
}

/* Round robin across connections and within each connection. Never
 * retain a stream pointer across flush, which can destroy the slot. */
void magnus_quic_run_ready(bool single)
{
    unsigned idle = 0;
    while (magnus_quic_work_pending() && magnus_turn_compress_available()) {
        magnus_quic_connection_t *c = TAILQ_FIRST(&runnable);
        magnus_quic_stream_t *s = TAILQ_FIRST(&c->ready);
        enum compress_job job = s->job;
        int slot = (int) (c - magnus_quic_connections);
        size_t start = magnus_turn_compress_used();
        dequeue(s);
        if (!TAILQ_EMPTY(&c->ready)) {
            TAILQ_REMOVE(&runnable, c, link);
            TAILQ_INSERT_TAIL(&runnable, c, link);
        }
        switch (job) {
        case STATIC_ONE:
            magnus_quic_http_dispatch_static(c, s, NULL);
            break;
        case STATIC_STEP:
            if (static_step(s) != 0) magnus_quic_proxy_abort(c, s);
            break;
        case PROXY_ONE:
            s->compress_pending = false;
            release_capture(s);
            if (magnus_quic_proxy_finish_compression(c, s) != 0)
                magnus_quic_http_submit_status(c, s, "502");
            else
                magnus_quic_proxy_maybe_complete(c, s);
            break;
        case PROXY_STEP:
            proxy_step(c, s);
            break;
        case IDLE:
            return;
        default:
            break;
        }
        if (s->job == IDLE &&
            (!s->proxy_stream_compress || s->body_chunk || s->stopped))
            magnus_quic_flush(magnus_quic_listener_fd, slot);
        if (single || (start == magnus_turn_compress_used() && ++idle >= 16))
            break;
    }
}


/* Retry-based stateless address validation (roadmap 4k, RFC 9000
 * 8.1.2): sends a Retry packet in reply to an Initial that arrived
 * with no token, carrying a fresh, server-chosen CID and a token that
 * encodes the client's own address plus the original DCID it used --
 * magnus_quic_accept_new() below only ever creates real connection
 * state (allocates a slot, runs the TLS handshake) once a client comes
 * back with that exact token, proving it can actually receive traffic
 * at the address it claims (an off-path attacker spoofing a victim's
 * source address never sees the Retry at all, so never has a token to
 * retry with). Anti-amplification: without this, an attacker could
 * spend one small spoofed UDP datagram to make the server do a full
 * TLS handshake's worth of (much larger) work toward an arbitrary
 * victim address. No connection state exists yet at this point --
 * this is a raw, one-off `sendto()` on the listener fd itself, not
 * anything routed through an `ngtcp2_conn`. A failure at any step here
 * (RAND_bytes, token generation, packet encoding, the send itself) is
 * silently dropped -- the client's own PTO simply retransmits the
 * original Initial, and this function runs again from scratch, no
 * different from any other lost-packet recovery already built into
 * QUIC itself. */
static void
magnus_quic_send_retry(int listener_fd, const struct sockaddr *remote_addr,
                       socklen_t remote_addrlen, const ngtcp2_pkt_hd *header)
{
    ngtcp2_cid scid;
    uint8_t token[NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN];
    ngtcp2_ssize tokenlen;
    uint8_t buffer[MAGNUS_QUIC_SEND_BUFFER];
    ngtcp2_ssize written;

    if (RAND_bytes(scid.data, NGTCP2_MAX_CIDLEN) != 1) return;
    scid.datalen = NGTCP2_MAX_CIDLEN;

    tokenlen = ngtcp2_crypto_generate_retry_token(token,
        magnus_quic_static_secret, sizeof(magnus_quic_static_secret),
        header->version, (const ngtcp2_sockaddr *) remote_addr,
        (ngtcp2_socklen) remote_addrlen, &scid, &header->dcid,
        magnus_quic_timestamp());
    if (tokenlen < 0) return;

    written = ngtcp2_crypto_write_retry(buffer, sizeof(buffer),
        header->version, &header->scid, &scid, &header->dcid, token,
        (size_t) tokenlen);
    if (written < 0) return;

    if (sendto(listener_fd, buffer, (size_t) written, 0, remote_addr,
              remote_addrlen) < 0) {
        magnus_diag_errno("magnus: quic retry sendto");
        return;
    }
    magnus_quic_retry_total_count++;
}

/* Roadmap 4k: magnus_build_metrics() (magnus.c) reads this to publish
 * magnus_quic_retry_total -- see magnus_quic_retry_total_count's own
 * comment above for why a getter, not the counter itself, crosses the
 * translation-unit boundary. */
unsigned long long
magnus_quic_retry_total(void)
{
    return magnus_quic_retry_total_count;
}

/* Roadmap 4l: magnus_build_metrics() (magnus.c) reads this to publish
 * magnus_quic_migration_total -- see
 * magnus_quic_migration_total_count's own comment for why a getter,
 * not the counter itself, crosses the translation-unit boundary. */
unsigned long long
magnus_quic_migration_total(void)
{
    return magnus_quic_migration_total_count;
}

size_t
magnus_quic_active_connections(void)
{
    size_t count = 0;
    size_t slot;
    if (!magnus_quic_initialized) return 0;
    for (slot = 0; slot < magnus_quic_max_connections_effective; slot++) {
        if (magnus_quic_connections[slot].in_use) count++;
    }
    return count;
}

void
magnus_quic_set_listener_closed(void)
{
    magnus_quic_listener_fd = -1;
}

/* Sends an RFC 9000 / RFC 9114 application-level CONNECTION_CLOSE (0x1D)
 * packet (must be invoked outside ngtcp2 callbacks, per ngtcp2's contract). */
static void
magnus_quic_send_connection_close(int listener_fd,
                                  magnus_quic_connection_t *connection,
                                  uint64_t app_error_code, const char *reason)
{
    uint8_t buffer[MAGNUS_QUIC_SEND_BUFFER];
    ngtcp2_path path;
    ngtcp2_pkt_info pi;
    ngtcp2_ccerr ccerr;
    ngtcp2_ssize written;

    if (listener_fd < 0 || connection->conn == NULL) return;
    memset(&pi, 0, sizeof(pi));
    path.local.addr = (ngtcp2_sockaddr *) &connection->local_addr;
    path.local.addrlen = connection->local_addrlen;
    path.remote.addr = (ngtcp2_sockaddr *) &connection->remote_addr;
    path.remote.addrlen = connection->remote_addrlen;
    path.user_data = NULL;

    ngtcp2_ccerr_default(&ccerr);
    ngtcp2_ccerr_set_application_error(&ccerr, app_error_code,
                                       (const uint8_t *) reason,
                                       reason != NULL ? strlen(reason) : 0);
    written = ngtcp2_conn_write_connection_close(connection->conn, &path, &pi,
                                                 buffer, sizeof(buffer),
                                                 &ccerr,
                                                 magnus_quic_timestamp());
    if (written > 0) {
        ssize_t sent = sendto(listener_fd, buffer, (size_t) written, 0,
                      (struct sockaddr *) &connection->remote_addr,
                      connection->remote_addrlen);
        if (sent < 0)
            magnus_diag_errno("magnus: quic CONNECTION_CLOSE sendto");
        else if (sent != written)
            magnus_diag("magnus: quic short CONNECTION_CLOSE datagram\n");
    }
}

/* Single teardown funnel for any armed application CONNECTION_CLOSE across
 * magnus_quic_listener_service(), magnus_quic_accept_new(), and
 * magnus_quic_flush() (writev/add_write_offset failures). */
static void
magnus_quic_close_pending_and_free(int listener_fd, int slot)
{
    magnus_quic_connection_t *connection = &magnus_quic_connections[slot];
    if (connection->pending_app_close_error != 0) {
        magnus_quic_send_connection_close(
            listener_fd, connection,
            connection->pending_app_close_error,
            connection->pending_app_close_reason);
        magnus_diag("magnus: quic closing connection: %s (0x%llx)\n",
                connection->pending_app_close_reason
                    ? connection->pending_app_close_reason
                    : "application error",
                (unsigned long long) connection->pending_app_close_error);
    }
    magnus_quic_slot_free(slot);
}

static int
magnus_quic_accept_new(int listener_fd, const struct sockaddr *local_addr,
                       socklen_t local_addrlen,
                       const struct sockaddr *remote_addr,
                       socklen_t remote_addrlen, const uint8_t *data,
                       size_t datalen)
{
    ngtcp2_pkt_hd header;
    ngtcp2_cid scid;
    ngtcp2_cid odcid;
    bool retried = false;
    ngtcp2_path path;
    ngtcp2_callbacks callbacks;
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    magnus_quic_connection_t *connection;
    SSL *ssl;
    int slot;
    int rv;

    if (ngtcp2_accept(&header, data, datalen) != 0) {
        /* Not a well-formed Initial packet for a version we speak --
         * silently dropped. Phase 4a scope note (magnus_quic.h): no
         * stateless reset / version-negotiation reply on this path
         * yet, same "narrow the first increment" call Phase 3's own
         * PROXY-protocol-emission entry made about UDP's v2 variant. */
        return 0;
    }

    /* Roadmap 4k: every new connection must prove address ownership
     * via Retry before this function ever allocates real state for
     * it -- see magnus_quic_send_retry()'s own comment for why. An
     * Initial with no token at all has not been through this exchange
     * yet; one whose token fails to verify (expired past
     * MAGNUS_QUIC_RETRY_TOKEN_TIMEOUT_NS, or simply forged) is treated
     * identically to one with no token, not distinguished for the
     * client's benefit -- nothing about *why* validation failed is
     * ever worth revealing to an unauthenticated sender. */
    if (header.type == NGTCP2_PKT_INITIAL) {
        if (header.tokenlen == 0) {
            magnus_quic_send_retry(listener_fd, remote_addr, remote_addrlen,
                                   &header);
            return 0;
        }
        if (ngtcp2_crypto_verify_retry_token(&odcid, header.token,
                header.tokenlen, magnus_quic_static_secret,
                sizeof(magnus_quic_static_secret), header.version,
                (const ngtcp2_sockaddr *) remote_addr,
                (ngtcp2_socklen) remote_addrlen, &header.dcid,
                MAGNUS_QUIC_RETRY_TOKEN_TIMEOUT_NS,
                magnus_quic_timestamp()) != 0) {
            return 0;
        }
        retried = true;
    }

    slot = magnus_quic_slot_alloc();
    if (slot < 0) return 0; /* table full -- drop, same as any other
                              * bounded-resource-exhaustion path in this
                              * codebase (e.g. magnus_health_probes[]). */

    connection = &magnus_quic_connections[slot];
    memset(connection, 0, sizeof(*connection));
    connection->in_use = true;
    connection->max_bidi_streams = MAGNUS_QUIC_MAX_BIDI_STREAMS;
    connection->last_counted_reset_stream_id = -1;
    connection->active_read_stream_id = -1;
    connection->active_read_credited = 0;
    memcpy(&connection->local_addr, local_addr, (size_t) local_addrlen);
    connection->local_addrlen = local_addrlen;
    memcpy(&connection->remote_addr, remote_addr, (size_t) remote_addrlen);
    connection->remote_addrlen = remote_addrlen;
    connection->last_activity = magnus_quic_steady_seconds();

    if (RAND_bytes(scid.data, NGTCP2_MAX_CIDLEN) != 1) {
        memset(connection, 0, sizeof(*connection));
        return 0;
    }
    scid.datalen = NGTCP2_MAX_CIDLEN;

    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data = magnus_quic_recv_stream_data;
    callbacks.acked_stream_data_offset = magnus_quic_acked_stream_data_offset;
    callbacks.stream_open = magnus_quic_stream_open;
    callbacks.stream_close = magnus_quic_stream_close;
    callbacks.stream_reset = magnus_quic_stream_reset;
    callbacks.extend_max_remote_streams_bidi =
        magnus_quic_extend_max_remote_streams_bidi;
    callbacks.extend_max_stream_data = magnus_quic_extend_max_stream_data;
    callbacks.recv_tx_key = magnus_quic_recv_tx_key;
    callbacks.rand = magnus_quic_rand;
    callbacks.get_new_connection_id = magnus_quic_get_new_connection_id;
    callbacks.remove_connection_id = magnus_quic_remove_connection_id;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx =
        ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data =
        ngtcp2_crypto_get_path_challenge_data_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    callbacks.handshake_completed = magnus_quic_handshake_completed;
    callbacks.path_validation = magnus_quic_path_validation;

    ngtcp2_settings_default(&settings);
    settings.initial_ts = magnus_quic_timestamp();

    ngtcp2_transport_params_default(&params);
    params.initial_max_data = 1u << 20;
    /* Bidi streams are HTTP/3 request/response streams (roadmap Phase
     * 4b, see magnus_quic.h) -- MAGNUS_QUIC_MAX_BIDI_STREAMS concurrent
     * per connection, matching this codebase's existing (informal) h2
     * concurrency sizing. Uni covers the three control/QPACK streams
     * (RFC 9114 6.2) every real HTTP/3 client opens regardless of bidi
     * count. */
    params.initial_max_stream_data_bidi_local = 1u << 16;
    params.initial_max_stream_data_bidi_remote = 1u << 16;
    params.initial_max_streams_bidi = MAGNUS_QUIC_MAX_BIDI_STREAMS;
    params.initial_max_streams_uni = MAGNUS_QUIC_MAX_UNI_STREAMS;
    params.initial_max_stream_data_uni = 1u << 16;
    params.max_idle_timeout = MAGNUS_QUIC_MAX_IDLE_TIMEOUT_NS;
    /* Mandatory for a server connection (RFC 9000 18.2): the client's
     * own Initial-packet DCID -- ngtcp2_conn_server_new() itself
     * assert()s on this when original_dcid_present is left unset (this
     * was found the hard way: a real handshake attempt against a
     * running magnus crashed the whole process on this exact assert,
     * not a review-time catch), since it lets the client detect a
     * spoofed/off-path server response by confirming the server saw
     * the same DCID the client originally sent. After a Retry
     * (roadmap 4k), this must be the *original* DCID from the
     * client's first, pre-Retry Initial (extracted from the verified
     * token as `odcid`, RFC 9000 17.2.5.2) -- not `header.dcid`, which
     * at this point is the fresh CID magnus_quic_send_retry() itself
     * chose and sent back; `retry_scid`/`retry_scid_present` carries
     * that fresh CID separately, so the client can verify a genuine
     * Retry actually happened rather than being told to skip
     * validation by an off-path attacker. */
    if (retried) {
        params.original_dcid = odcid;
        params.original_dcid_present = 1;
        params.retry_scid = header.dcid;
        params.retry_scid_present = 1;
    } else {
        params.original_dcid = header.dcid;
        params.original_dcid_present = 1;
    }

    path.local.addr = (ngtcp2_sockaddr *) local_addr;
    path.local.addrlen = local_addrlen;
    path.remote.addr = (ngtcp2_sockaddr *) remote_addr;
    path.remote.addrlen = remote_addrlen;
    path.user_data = NULL;

    connection->conn_ref.get_conn = magnus_quic_get_conn;
    connection->conn_ref.user_data = connection;

    /* `connection` (a stable pointer into the static
     * magnus_quic_connections[] table, not a slot index) is the one
     * user_data value passed to every per-connection ngtcp2 callback
     * below -- get_new_connection_id()'s first call happens
     * synchronously inside ngtcp2_conn_server_new() itself, before
     * connection->conn is even assigned, so that callback (and
     * remove_connection_id(), handshake_completed(), ...) must be able
     * to recover the table slot from user_data alone, never from
     * conn_->conn. */
    rv = ngtcp2_conn_server_new(&connection->conn, &header.scid, &scid, &path,
        header.version, &callbacks, &settings, &params, NULL, connection);
    if (rv != 0) {
        magnus_diag("magnus: ngtcp2_conn_server_new: %s\n",
               ngtcp2_strerror(rv));
        memset(connection, 0, sizeof(*connection));
        return 0;
    }
    /* get_new_connection_id() above already ran once as part of
     * ngtcp2_conn_server_new() and registered its own CID against
     * `slot` (cast through user_data the same way); this initial scid
     * additionally needs registering directly, since it was generated
     * here, not through that callback. */
    if (!magnus_quic_cid_register(scid.data, scid.datalen, slot)) {
        ngtcp2_conn_del(connection->conn);
        memset(connection, 0, sizeof(*connection));
        return 0;
    }
    /* Also register the CLIENT's own original dcid (header.dcid, the
     * value it will keep sending as every Initial-space packet's dcid
     * until it learns our scid from our first response) -- found the
     * hard way, not by review: a first flight large enough to span
     * more than one Initial packet (routine with a post-quantum hybrid
     * key share bulking up the ClientHello well past ~1200 bytes) or a
     * retransmitted Initial arriving before our first response does
     * both still carry the client's original dcid, not our scid; not
     * registering it here made magnus_quic_listener_service()'s own
     * demux miss the match and spawn a second, bogus accept for what
     * is really a continuation of this same handshake. Harmless to
     * leave in the table after the handshake settles -- the client
     * stops using it on its own once it switches to our scid, and it
     * is reclaimed the same way every other cid this connection owns
     * is, via magnus_quic_cid_remove_slot() in magnus_quic_slot_free(). */
    if (!magnus_quic_cid_register(header.dcid.data, header.dcid.datalen,
                                  slot)) {
        ngtcp2_conn_del(connection->conn);
        memset(connection, 0, sizeof(*connection));
        return 0;
    }

    if (ngtcp2_crypto_ossl_ctx_new(&connection->ossl_ctx, NULL) != 0) {
        magnus_quic_slot_free(slot);
        return 0;
    }
    ssl = SSL_new(magnus_quic_ssl_ctx);
    if (!ssl) {
        magnus_diag("magnus: quic SSL_new: %s\n",
               ERR_error_string(ERR_get_error(), NULL));
        magnus_quic_slot_free(slot);
        return 0;
    }
    ngtcp2_crypto_ossl_ctx_set_ssl(connection->ossl_ctx, ssl);
    if (ngtcp2_crypto_ossl_configure_server_session(ssl) != 0) {
        magnus_diag("magnus: ngtcp2_crypto_ossl_configure_server_session "
                    "failed\n");
        magnus_quic_slot_free(slot);
        return 0;
    }
    SSL_set_app_data(ssl, &connection->conn_ref);
    SSL_set_accept_state(ssl);
    ngtcp2_conn_set_tls_native_handle(connection->conn, connection->ossl_ctx);

    rv = ngtcp2_conn_read_pkt(connection->conn, &path, NULL, data, datalen,
                             magnus_quic_timestamp());
    if (rv != 0) {
        if (connection->pending_app_close_error != 0) {
            magnus_quic_close_pending_and_free(listener_fd, slot);
            return 0;
        }
        magnus_diag("magnus: quic accept read_pkt: %s\n",
               ngtcp2_strerror(rv));
        magnus_quic_slot_free(slot);
        return 0;
    }

    magnus_quic_flush_pending_dispatches(connection);
    magnus_quic_flush(listener_fd, slot);
    return 0;
}

void
magnus_quic_listener_service(int listener_fd)
{
    /* Bounded per call for the same reason magnus_udp_listener_service()
     * and every other shared-listener drain loop in this codebase is:
     * one very chatty source must not starve every other fd this
     * epoll_wait() tick is also responsible for. */
    static const int MAGNUS_QUIC_MAX_PACKETS_PER_CALL = 64;
    int processed;
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;

    dispatches = 0;
    local_addrlen = sizeof(local_addr);
    if (getsockname(listener_fd, (struct sockaddr *) &local_addr,
                    &local_addrlen) < 0) {
        /* Falls back to an empty (all-zero) local address -- this only
         * affects ngtcp2_path equality checks used for migration
         * detection, which 4a's own scope note already excludes; the
         * handshake and data path both still function. */
        memset(&local_addr, 0, sizeof(local_addr));
        local_addrlen = sizeof(struct sockaddr_in);
    }

    /* Stop between datagrams. One packet may contain multiple requests. */
    for (processed = 0; processed < MAGNUS_QUIC_MAX_PACKETS_PER_CALL
                         && dispatches < 64;
         processed++) {
        uint8_t buffer[MAGNUS_QUIC_RECV_BUFFER];
        struct sockaddr_storage remote_addr;
        socklen_t remote_addrlen = sizeof(remote_addr);
        ssize_t received;
        ngtcp2_version_cid vc;
        int slot;

        received = recvfrom(listener_fd, buffer, sizeof(buffer), 0,
                            (struct sockaddr *) &remote_addr,
                            &remote_addrlen);
        if (received < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                magnus_diag_errno("magnus: quic recvfrom");
            return;
        }
        if (received < 21) continue; /* too short for any QUIC packet */

        if (ngtcp2_pkt_decode_version_cid(&vc, buffer, (size_t) received,
                                          NGTCP2_MAX_CIDLEN) != 0)
            continue;

        slot = magnus_quic_cid_find(vc.dcid, vc.dcidlen);
        if (slot < 0) {
            /* Drain mode (cycle2031 F-4): refuse new QUIC connections
             * (drop unknown-CID Initials without sending Retry or
             * allocating a slot) while keeping the shared UDP socket
             * servicing already-established connections until they
             * finish or expire. */
            if (magnus_is_draining()) continue;
            magnus_quic_accept_new(listener_fd,
                (struct sockaddr *) &local_addr, local_addrlen,
                (struct sockaddr *) &remote_addr, remote_addrlen, buffer,
                (size_t) received);
            continue;
        }

        {
            magnus_quic_connection_t *connection =
                &magnus_quic_connections[slot];
            ngtcp2_path path;
            int rv;

            /* Roadmap 4l: the network path this *specific* packet
             * actually arrived on -- this call's own local_addr/
             * remote_addr from recvfrom() above, not
             * connection->local_addr/remote_addr (only the path ngtcp2
             * last confirmed valid). Before this fix, this was fed
             * connection->local_addr/remote_addr right back here
             * regardless of where the packet actually came from, which
             * meant ngtcp2 could never even notice a path change --
             * see magnus_quic_path_validation()'s own comment below,
             * and src/magnus_quic.h's "connection migration" note.
             * Feeding the true received path lets ngtcp2's own
             * built-in server-side reactive path validation
             * (PATH_CHALLENGE/PATH_RESPONSE, RFC 9000 9.3 -- the exact
             * mechanism callbacks.get_path_challenge_data already sets
             * up) detect and validate a NAT-rebound or migrated client
             * on its own, including the anti-amplification byte-count
             * limit RFC 9000 8 requires on an unvalidated path, which
             * ngtcp2 also only enforces correctly when told the truth
             * here. magnus_quic_flush()'s own writev_stream() call
             * already writes each outgoing packet's *actual* path back
             * into connection->local_addr/remote_addr as an output
             * parameter (its own path.local/remote pointers alias that
             * same storage), so a validated migration's new address is
             * picked up there automatically -- no separate bookkeeping
             * needed on the send side for this. In the common,
             * non-migrating case (the client's own 4-tuple never
             * changes) this is a no-op: the freshly received address
             * is numerically identical to what was already stored. */
            path.local.addr = (ngtcp2_sockaddr *) &local_addr;
            path.local.addrlen = local_addrlen;
            path.remote.addr = (ngtcp2_sockaddr *) &remote_addr;
            path.remote.addrlen = remote_addrlen;
            path.user_data = NULL;

            rv = ngtcp2_conn_read_pkt(connection->conn, &path, NULL, buffer,
                                     (size_t) received,
                                     magnus_quic_timestamp());
            connection->last_activity = magnus_quic_steady_seconds();
            if (rv != 0) {
                if (connection->pending_app_close_error != 0) {
                    magnus_quic_close_pending_and_free(listener_fd, slot);
                    continue;
                } else if (rv != NGTCP2_ERR_DRAINING) {
                    magnus_diag("magnus: quic read_pkt: %s\n",
                           ngtcp2_strerror(rv));
                }
                magnus_quic_slot_free(slot);
                continue;
            }
            magnus_quic_flush_pending_dispatches(connection);
            magnus_quic_flush(listener_fd, slot);
        }
    }
}

void
magnus_quic_begin_drain(void)
{
    for (int slot = 0; slot < (int)magnus_quic_max_connections_effective; slot++) {
        magnus_quic_connection_t *connection = &magnus_quic_connections[slot];
        if (connection->in_use && connection->http3_conn != NULL)
            magnus_quic_flush(magnus_quic_listener_fd, slot);
    }
}

void
magnus_quic_tick(int listener_fd, int64_t steady_now)
{
    int slot;
    if (listener_fd < 0) return;
    for (slot = 0; slot < (int)magnus_quic_max_connections_effective; slot++) {
        magnus_quic_connection_t *connection = &magnus_quic_connections[slot];
        ngtcp2_tstamp expiry;
        ngtcp2_tstamp ts;

        if (!connection->in_use) continue;

        /* `> STALE` became `elapsed >= STALE + 1`, exactly equivalent on
         * integers -- see magnus_cell_steady_elapsed()'s own comment. */
        if (magnus_cell_steady_elapsed(steady_now, connection->last_activity,
                                       MAGNUS_QUIC_STALE_SECONDS + 1)) {
            /* Backstop only -- see MAGNUS_QUIC_STALE_SECONDS' own
             * comment; ngtcp2's own expiry handling below is what
             * normally closes an idle connection out first. */
            magnus_quic_slot_free(slot);
            continue;
        }

        expiry = ngtcp2_conn_get_expiry(connection->conn);
        ts = magnus_quic_timestamp();
        if (expiry == UINT64_MAX || expiry > ts) continue;

        if (ngtcp2_conn_handle_expiry(connection->conn, ts) != 0) {
            if (connection->pending_app_close_error != 0) {
                magnus_quic_close_pending_and_free(listener_fd, slot);
            } else {
                magnus_quic_slot_free(slot);
            }
            continue;
        }
        magnus_quic_flush(listener_fd, slot);
    }
    magnus_quic_proxy_tick(steady_now);
}

void
magnus_quic_shutdown(void)
{
    int slot;
    for (slot = 0; slot < (int)magnus_quic_max_connections_effective; slot++) {
        if (magnus_quic_connections[slot].in_use)
            magnus_quic_slot_free(slot);
    }
    if (magnus_quic_ssl_ctx) {
        SSL_CTX_free(magnus_quic_ssl_ctx);
        magnus_quic_ssl_ctx = NULL;
    }
    magnus_quic_initialized = false;
}
