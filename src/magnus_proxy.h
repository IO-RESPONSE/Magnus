#ifndef MAGNUS_PROXY_H
#define MAGNUS_PROXY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "magnus_http.h"

/* How many upstream response trailer fields are captured and relayed
 * (cycle0031 RT-146). Same bound, and the same reasoning, as the
 * action=grpc path's own magnus_h2_stream::grpc_response_trailers: a
 * trailer section is trailing metadata, not a second header block, and
 * a response whose trailers outnumber this is not a gateway that has to
 * grow -- it is a sender this gateway declines to mirror unboundedly
 * into per-connection memory. Excess relayable fields abort decoding, which
 * trailer_overflow records; the chunk de-framer's own 8KiB
 * trailer_bytes ceiling still bounds the section's total size
 * independently. */
#define MAGNUS_PROXY_TRAILERS_MAX 8

/* Worst-case byte cost of the HTTP/1.1 last-chunk plus a full relayed
 * trailer section ("0\r\n", then each field as `name: value\r\n`, then
 * the closing CRLF), which a chunk-reframing output buffer must reserve
 * on top of its data capacity. Sized from magnus_http_header_t's own
 * name/value capacities (64 and 192 including the NUL) rather than from
 * a measured response, so it cannot be outgrown by one. */
#define MAGNUS_PROXY_TRAILER_SECTION_MAX \
    (8 + MAGNUS_PROXY_TRAILERS_MAX * (64 + 192 + 4))

/* True if `name` (an HTTP header field name, case-insensitive) is a
 * hop-by-hop header per RFC 7230 6.1 and must not be relayed across a
 * proxy boundary unchanged. */
bool magnus_proxy_is_hop_by_hop(const char *name);

typedef struct {
    unsigned status;
    /* Whether the client-facing Connection header this call wrote was
     * "keep-alive" (true) or "close" (false) -- i.e. whether the client
     * connection may stay open after this response. Requires both that
     * the client's own request wanted keep-alive (client_wants_close was
     * false) and that the response body's length is unambiguous
     * (has_content_length below): a response framed by the upstream
     * closing its connection can only ever be relayed to the client the
     * same way. */
    bool keep_client_alive;
    /* Whether the *upstream* connection this response came in on may be
     * pooled for reuse (RFC 9112 9.3, cycle1831 RT-145): has_content_length,
     * the upstream did not send Connection: close, AND the response is
     * persistent under its HTTP version -- HTTP/1.1 by default, or HTTP/1.0
     * only when the upstream explicitly sent Connection: keep-alive.
     * Pooling an HTTP/1.0 connection without explicit keep-alive hands the
     * next request a socket the origin is already closing. Independent of
     * keep_client_alive -- the upstream leg and the client leg are
     * pooled/kept-alive on their own separate merits. */
    bool upstream_poolable;
    unsigned request_limit;
    /* True if exactly one well-formed Content-Length was present and no
     * Transfer-Encoding was (chunked is length-unknown).
     * content_length is only meaningful when this is true;
     * magnus.c uses it to know exactly how many body bytes
     * to relay before the response is complete, independent of whether
     * the upstream ever closes its end. */
    bool has_content_length;
    unsigned long content_length;
    /* Only a single HTTP/1.1 chunked coding without CL is decodable. */
    bool chunked;
    /* The upstream `Connection:` header's own comma-separated option
     * list, verbatim (cycle0031 RT-146, generalizing what used to be a
     * single `drop_grpc_status` bool). RFC 9110 7.6.1: every field name
     * a sender lists here is connection-specific and must not be
     * relayed -- which applies to a *trailer* field of that name just as
     * it does to a header field, and is why the de-framer needs the
     * whole list rather than the one name that mattered before.
     * `connection_options_overflow` is set when the value did not fit,
     * and makes every trailer non-relayable: the names that could not
     * be recorded are exactly the ones that would otherwise be relayed
     * by mistake, so the truncation fails closed. */
    char connection_options[192];
    bool connection_options_overflow;
    /* The upstream's own `Trailer:` field (RFC 9110 6.6.2), reduced to
     * the names this gateway would actually relay -- "" when the
     * upstream declared none, or when every name it declared is
     * hop-by-hop/forbidden. HTTP/1.1's own chunked relay announces
     * exactly this and nothing else: before the body streams, an
     * upstream's declaration is the only knowledge of the coming
     * trailer section that exists, so a gateway that invents the field
     * is announcing a trailer it cannot know is there (the RT-146
     * baseline injected a fixed `Trailer: grpc-status` onto every
     * chunked response, trailers or not). The authoritative set is the
     * trailer section itself, which is relayed whether or not it was
     * declared. */
    char trailer_declared[192];
    bool has_transfer_encoding;
    /* True if one or more Cache-Control or Vary headers exceeded the
     * fixed capture buffers below (cycle1031 M-4): callers must treat
     * the response as uncacheable (fail-closed), because truncated
     * bytes could have carried no-store, private, or Vary: *. */
    bool cache_header_overflow;
    /* Reverse-proxy cache support (roadmap 2d-1) -- captured while the
     * same header pass already walks every upstream response header for
     * framing purposes, so magnus_cache_compute_freshness()'s caller
     * never needs a second pass over the raw response. Each string is ""
     * (never NULL) when that header was absent; `has_set_cookie` is a
     * plain bool since only presence, not the cookie's own value, matters
     * for cacheability (a shared cache must never serve one client's
     * session state to another -- see magnus_cache.h's own top
     * comment). */
    bool has_set_cookie;
    uint64_t age;
    char cache_control[256];
    char location[512];
    char content_location[512];
    char expires[64];
    char etag[128];
    char last_modified[64];
    bool can_encode;
    bool no_transform;
    char vary[128];
    /* Proxy dispatch response compression (roadmap 2a-2) -- captured the
     * same "already walking every header anyway" way as the fields just
     * above. `content_type` feeds magnus_content_type_compressible()'s
     * own eligibility check; `has_content_encoding` excludes a response
     * the upstream *already* encoded (gzip or otherwise) from being
     * compressed a second time. */
    char content_type[128];
    bool has_content_encoding;
} magnus_proxy_response_info_t;

/* RT-156: each interim head also obeys the normal per-head size limit.
 * Never consume 101 here. Invalid framing and excess heads fall through
 * to the existing rejection path, before body decoding or cache capture. */
#define MAGNUS_INTERIM_LIMIT 16U
static inline bool
magnus_proxy_interim(const magnus_proxy_response_info_t *info, unsigned count)
{
    return info != NULL && info->status >= 100 && info->status < 200
        && info->status != 101 && !info->has_content_length
        && !info->has_transfer_encoding && count < MAGNUS_INTERIM_LIMIT;
}

/* Parses a raw upstream HTTP response header block (a status line followed
 * by header fields, ending with the blank line that terminates the header
 * section) and rewrites it into `out`:
 *   - the status line is normalized to HTTP/1.1
 *   - hop-by-hop headers are dropped
 *   - an `X-Magnus-Via` marker header is appended
 *   - the client-facing `Connection` header is set to "keep-alive" or
 *     "close" per `info->keep_client_alive` (see magnus_proxy_response_info_t)
 *
 * `raw` must be NUL-terminated and is mutated in place (tokenized).
 * `header_length` is the length of `raw` up to and including the trailing
 * blank line's CRLFCRLF. `client_wants_close` is the client's own original
 * request preference (already resolved by magnus_http_parse against its
 * HTTP version and any Connection header it sent). If
 * `affinity_cookie_value` is non-NULL, a `Set-Cookie: MAGNUS_AFFINITY=<value>`
 * line is appended so the client sticks to this cluster endpoint on future
 * requests; pass NULL when the client already carries a valid affinity
 * cookie. `info` is filled in on success (unspecified on failure).
 *
 * `out_cacheable_prefix_length` (roadmap 2d-1), if non-NULL, receives how
 * many bytes at the start of `out` are the status line plus every
 * pass-through header field this call forwarded -- i.e. everything
 * *before* the affinity Set-Cookie/Connection/X-Magnus-Via lines this
 * function itself appends, which a cache entry must never store verbatim
 * (Connection depends on each future client's own preference; Content-
 * Length gets recomputed from the cached body's own length; the affinity
 * Set-Cookie is specific to the client that produced this one response,
 * not safe to hand to every other client a shared cache entry serves).
 * magnus_cache_store()'s own `headers_block` is exactly `out[0..*out_cacheable_prefix_length)`.
 *
 * `compressed_content_length` (roadmap 2a-2) is `(size_t) -1` for every
 * caller that just wants the upstream's own response relayed as-is (the
 * only mode that existed before this parameter) -- any other value asks
 * this call to instead emit `Content-Length: <that value>\r\nContent-
 * Encoding: <compressed_content_encoding> in place of the upstream length
 * line, for a caller that has already compressed the body itself and
 * knows its real length. `compressed_content_encoding` (roadmap 2a-5;
 * e.g. `"gzip"` or `"zstd"`, `magnus_encoding_name()` in
 * src/magnus_compression.h) is unused/ignored when
 * `compressed_content_length` is `(size_t) -1`, and must be non-NULL
 * otherwise. Intended for exactly one calling pattern: sanitize once,
 * normally, to learn the *uncompressed* length/content-type/etc. and
 * decide whether to even attempt compression (and which encoding to
 * use); buffer and compress the body separately; then call this
 * function a *second* time, on a fresh copy of the same raw header
 * block, with the compressed length and encoding now known. Never
 * valid to pass together with a non-NULL `out_cacheable_prefix_length`
 * -- a compressed response is never stored in the cache this way (see
 * CHANGELOG.md's own 2a-2 entry for why); callers doing so pass NULL.
 *
 * `(size_t) -2` (roadmap 2a-10) is a second sentinel, for a caller
 * that knows it will compress the body but, unlike the pattern above,
 * can never know the real compressed length ahead of time because it
 * is streaming the response as upstream bytes arrive rather than
 * buffering the whole thing first (past MAGNUS_COMPRESSION_MAX_SIZE).
 * Emits `Content-Encoding`/`Vary` exactly like a known compressed
 * length would, but no `Content-Length` line at all, and forces the
 * client-facing `Connection` to "close" regardless of
 * `client_wants_close` -- at the time this sentinel was added there
 * was no `Transfer-Encoding: chunked` response writer in this codebase
 * yet, so an unknown-length body could only ever be framed by closing,
 * the same choice 2a-7's own static-file streaming compression already
 * made. Still used by HTTP/2 and HTTP/3 proxy dispatch (2a-11/2a-12),
 * since chunked encoding is an HTTP/1.1-only concept neither protocol
 * has any use for regardless (both already drop the `Connection`
 * header entirely on their own, real chunked writer or not). Intended
 * to be called once, immediately, the moment headers are known --
 * unlike the buffer-then-compress pattern above, nothing about a
 * streamed response is ever deferred to a second call.
 *
 * `(size_t) -3` (roadmap 2a-14) is a third sentinel, HTTP/1.1's own
 * real `Transfer-Encoding: chunked` writer (2a-13) applied to this
 * same streaming-proxy-dispatch case: identical to `(size_t) -2` in
 * every other respect (still no `Content-Length`, still emits
 * `Content-Encoding`/`Vary`, still called once immediately), except it
 * emits `Transfer-Encoding: chunked` instead and leaves the client-
 * facing `Connection` to the ordinary `client_wants_close` decision
 * every non-streaming response already gets, rather than forcing
 * "close" regardless.
 *
 * Returns the number of bytes written to `out` (excluding the NUL
 * terminator) on success, or -1 if the status line is malformed, a
 * Content-Length was malformed or duplicated, or `out` is too small to
 * hold the sanitized block. */
/* Same as magnus_proxy_sanitize_response_headers(), plus an explicit
 * `affinity_cookie_secure`: when true the affinity Set-Cookie carries
 * the Secure attribute, so the cookie is never sent back over a
 * plaintext connection. The client_tls form below is the transport
 * judgment spelled as one flag -- it forwards client_tls as
 * affinity_cookie_secure, because a Secure cookie set over plain HTTP
 * is dropped by browsers and would silently disable affinity there,
 * while omitting it on a TLS leg would leak the cookie to plaintext. */
int magnus_proxy_sanitize_response_headers_ex(char *raw, size_t header_length,
                                           char *out, size_t out_capacity,
                                           const char *affinity_cookie_value,
                                           bool client_wants_close,
                                           size_t compressed_content_length,
                                           const char *compressed_content_encoding,
                                           magnus_proxy_response_info_t *info,
                                           size_t *out_cacheable_prefix_length,
                                           bool affinity_cookie_secure);

int magnus_proxy_sanitize_response_headers(bool client_tls, char *raw, size_t header_length,
                                           char *out, size_t out_capacity,
                                           const char *affinity_cookie_value,
                                           bool client_wants_close,
                                           size_t compressed_content_length,
                                           const char *compressed_content_encoding,
                                           magnus_proxy_response_info_t *info,
                                           size_t *out_cacheable_prefix_length);

/* RT-131. Per response, bounded independently of total payload size.
 * Decode in place before any body reaches a protocol writer. Only the
 * final empty trailer line completes a chunked response, never socket EOF. */
typedef struct {
    enum { CH_SIZE, CH_DATA, CH_CR, CH_LF, CH_TRAILER, CH_DONE } phase;
    bool active, cr, connection_options_overflow;
    size_t remaining, used, trailer_bytes;
    char line[1024];
    char connection_options[192];
    /* The numeric gRPC result, kept separately from `trailers` below
     * because it is also an *observability* input (the access log's own
     * grpc_status= field and the magnus_grpc_status_total counter),
     * not only something to relay. Still validated strictly -- a
     * non-numeric or duplicated grpc-status fails the whole response
     * closed rather than being relayed as an opaque string. */
    char grpc_status[11];
    /* Every relayable trailer field the upstream actually sent, in wire
     * order, grpc-status included (cycle0031 RT-146). Hop-by-hop,
     * connection-option-named and RFC 9110 6.5.1-forbidden names never
     * reach this array -- see magnus_proxy_trailer_relayable(). */
    magnus_http_header_t trailers[MAGNUS_PROXY_TRAILERS_MAX];
    size_t trailer_count;
    bool trailer_overflow;
} magnus_chunks_t;

/* True if `name` (a trailer field name, case-insensitive) may be
 * relayed across this proxy boundary at all (cycle0031 RT-146).
 *
 * False for every hop-by-hop field (magnus_proxy_is_hop_by_hop(), which
 * covers `Trailer`/`Transfer-Encoding`/`Connection`/`TE`/`Upgrade` and
 * the proxy-authentication pair), and for every field RFC 9110 6.5.1
 * forbids a sender from putting in a trailer section in the first
 * place: message framing (`Content-Length`), routing (`Host`), request
 * modifiers (the conditionals, `Range`, `Expect`, `Max-Forwards`),
 * authentication (`Authorization`, `WWW-Authenticate`), content
 * metadata (`Content-Type`/`-Encoding`/`-Range`) and response control
 * data (`Cache-Control`, `Expires`, `Date`, `Location`, `Retry-After`,
 * `Vary`, `Warning`), plus the cookie fields RFC 6265 requires a
 * recipient to ignore in a trailer (`Set-Cookie`, `Cookie`).
 *
 * The point is not tidiness. A trailer arrives *after* the header block
 * and after a cache has already decided what this response is, so a
 * relayed `Content-Length` is a response-splitting primitive against
 * whatever parses the client leg next, a relayed `Cache-Control`/`Vary`
 * is a cache-poisoning primitive aimed at a decision already taken, and
 * a relayed `Set-Cookie` is session fixation an origin never asked for.
 * Anything else -- gRPC's own `grpc-status`/`grpc-message` and whatever
 * trailing metadata a service sets alongside them -- is relayed
 * untouched, because trailing metadata is a first-class part of that
 * model rather than an edge case. */
bool magnus_proxy_trailer_relayable(const char *name);

bool magnus_chunks_start(magnus_chunks_t *chunks,
                         magnus_proxy_response_info_t *info, bool head,
                         char *data, size_t *length, bool *eof);
bool magnus_chunks_read(magnus_chunks_t *chunks, char *data, size_t *length,
                        bool *eof);

#endif
