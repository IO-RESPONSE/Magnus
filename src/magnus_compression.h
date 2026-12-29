#ifndef MAGNUS_COMPRESSION_H
#define MAGNUS_COMPRESSION_H

#include <stdbool.h>
#include <stddef.h>

#define MAGNUS_COMPRESSION_MIN_SIZE 256
/* One-shot (buffer-then-compress) ceiling. Bodies past this go through
 * the streaming compressor instead (64 KiB per event-loop turn,
 * MAGNUS_STREAM_COMPRESS_CHUNK below), so no single request can hold
 * the loop for the hundreds of milliseconds compressing a multi-MiB
 * body in one call used to cost every other connection (measured
 * 277 ms worst-case other-request delay at the old 8 MiB ceiling;
 * ~10 ms at 256 KiB). The streaming paths (static/proxy, h1/h2/h3)
 * already existed for >8 MiB; this only moves where they take over. */
/* The ceiling alone was never the whole story: C concurrent responses
 * just under it still added up (measured 301 ms worst-case at 250 KiB
 * x C=32, unchanged by the streaming yield budget, which the one-shot
 * paths did not participate in at all). Every one-shot call site now
 * also gates on, and charges against, magnus.c's own per-turn
 * compression budget (MAGNUS_TURN_COMPRESS_INPUT_BYTES) -- a body
 * within this ceiling may be deferred (H3), streamed or sent raw. */
#define MAGNUS_COMPRESSION_MAX_SIZE (256 * 1024)

/* Roadmap 2a-7: both the raw-file-chunk read size and the compressed-
 * output staging buffer size for streaming compression, shared by
 * every protocol's own streaming-compression code (magnus.c's HTTP/1.1
 * and HTTP/2 paths, magnus_quic.c's HTTP/3 one) -- 64 KiB is the same
 * "one syscall/one library call's worth of work per event-loop turn"
 * sizing every other chunked I/O buffer in this codebase already uses
 * (magnus_proxy_compress_capture()'s own growth increment,
 * MAGNUS_PROXY_BUFFER in magnus.c), not tuned independently. */
#define MAGNUS_STREAM_COMPRESS_CHUNK (64 * 1024)

/* MAGNUS_ENCODING_NONE is always 0 so `magnus_negotiate_encoding(...)
 * != MAGNUS_ENCODING_NONE` reads as the eligibility check every caller
 * already wants, the same shape magnus_accepts_gzip()'s own bool
 * return used to be (roadmap 2a-5). */
typedef enum {
    MAGNUS_ENCODING_NONE = 0,
    MAGNUS_ENCODING_GZIP,
    MAGNUS_ENCODING_ZSTD,
    MAGNUS_ENCODING_BROTLI
} magnus_encoding_t;

/* Picks the best encoding this Accept-Encoding header value makes
 * available, in this codebase's own narrow preference order (zstd >
 * brotli > gzip > none) -- benchmarked, not assumed (see CHANGELOG.md's
 * own 2a-6 entry): zstd's default level (3) and Brotli at
 * MAGNUS_BROTLI_QUALITY (magnus_compression.c) both stay in the same
 * sub-30ms-per-MiB range real per-request, on-the-fly compression needs
 * (unlike Brotli's own *default* of 11, tuned for precomputed static
 * assets and 20x-plus slower in the same benchmark), and zstd edged out
 * Brotli on ratio on the larger of the two fixtures tested, so it stays
 * first; Brotli still beats plain gzip on ratio at that same speed
 * budget, so it takes second over gzip rather than falling back to
 * gzip's worse compression for a client that already offered something
 * better than zstd.
 *
 * Q-VALUES (cycle1231 RT-139). Through 2.73.0 this function discarded
 * every `;q=...` parameter, so `Accept-Encoding: gzip;q=0` -- an
 * explicit refusal of gzip -- was served gzip anyway (measured on the
 * 2.73.0 baseline on all of H1/H2/H3, static and proxied, one-shot and
 * streaming, for each of gzip/br/zstd). That is an RFC 9110 12.5.3
 * violation and it overrides the one mechanism a client or an
 * intermediary has for switching a coding off. The policy now
 * implemented, and the reasoning for each part of it:
 *
 *   * q=0 refuses that coding, absolutely. Any weight that parses to
 *     zero ("q=0", "q=0.0", "q=0.000") excludes the coding it is
 *     attached to, and no wildcard or later duplicate element can put
 *     it back.
 *   * "*" is honoured, both ways. A wildcard with a non-zero weight (or
 *     none) makes a coding this field value does not otherwise name
 *     acceptable, so a bare `Accept-Encoding: *` now negotiates zstd
 *     where it used to negotiate nothing; "*;q=0" excludes every coding
 *     the field value does not name explicitly. An explicitly named
 *     coding always decides for itself, so "gzip, *;q=0" keeps gzip.
 *   * Weights above zero do NOT reorder anything. The preference order
 *     above stays the server's own: "gzip, br;q=0.1" negotiates br.
 *     RFC 9110 12.1 leaves proactive negotiation to the server, q=0 is
 *     the only part of a weight that constrains it, and the alternative
 *     -- letting a client's relative weights pick a slower or
 *     worse-ratio encoder -- is not what this order was benchmarked
 *     for. A client that genuinely wants gzip over br says "gzip,
 *     br;q=0".
 *   * "identity;q=0" does not produce a 406, and does not change what
 *     this function returns. Magnus can always fall back to the stored
 *     identity body (a response below MAGNUS_COMPRESSION_MIN_SIZE, a
 *     non-compressible content type, a spent per-turn compression
 *     budget, an encoder allocation failure, or a cache hit, which is
 *     always served identity) and no caller of this function has an
 *     error path for "no acceptable representation". RFC 9110 12.5.3
 *     blesses exactly this: "If ... none of the available
 *     representations for the response have a content coding that is
 *     listed as acceptable, the origin server SHOULD send a response
 *     without any content coding." So `identity;q=0, gzip;q=0` is sent
 *     uncompressed rather than refused.
 *   * A malformed weight falls back to "no weight given", i.e. the
 *     coding stays acceptable ("gzip;q=abc", "gzip;q=", "gzip;q=-1"
 *     all negotiate gzip). Compression is an optimization, not a
 *     security boundary: silently dropping it because an intermediary
 *     wrote an unparseable parameter is a performance regression with
 *     no diagnostic, whereas the one case that must not be guessed
 *     wrong -- an unambiguous q=0 -- is parsed exactly. See
 *     magnus_parse_qvalue() in magnus_compression.c for which spellings
 *     count as parseable (it is deliberately laxer than the qvalue
 *     ABNF's three-decimal cap).
 *
 * NOT fixed by RT-139, and measured rather than assumed: a field value
 * longer than the 191-byte headers[].value slot (magnus_http.h) is
 * silently truncated for every ordinary field, Accept-Encoding
 * included, and a q=0 that falls past the cut is simply not seen. With
 * the final element cut to "gzip;q=", "gzip;q", "gzip;" or "gzip" the
 * refusal becomes an acceptance (measured: all four served
 * Content-Encoding: gzip); cut any earlier the token itself is gone and
 * the coding is not acceptable at all, which is the safe direction.
 * Closing it needs a per-field truncation signal the shared header
 * store does not currently expose (only the combined
 * Cookie/X-Forwarded-For/Forwarded buffers report overflow, as a 431) --
 * a separate increment, not something this parser can do from the value
 * alone. A real Accept-Encoding is ~25 bytes ("deflate, gzip, br,
 * zstd"), and a client that wants compression does not send q=0 at all,
 * so the exposure is a cooperating peer losing its opt-out, not an
 * attacker gaining anything.
 *
 * Nothing above changes what is stored in the cache or how a cache hit
 * is served: a compressed response is never stored (magnus_cache.c's own
 * Vary rule and magnus_proxy.h's out_cacheable_prefix_length contract)
 * and a hit is replayed as the stored identity body, so a q=0 request
 * only ever means one more identity response, never a differently keyed
 * entry.
 *
 * Returns MAGNUS_ENCODING_NONE for a NULL header, an empty one, or one
 * that leaves none of the three codings acceptable. */
magnus_encoding_t magnus_negotiate_encoding(const char *accept_encoding);

/* "gzip", "zstd", or "br" (the IANA-registered Content-Encoding token
 * for Brotli -- not "brotli") for the Content-Encoding response header;
 * never called with MAGNUS_ENCODING_NONE. */
const char *magnus_encoding_name(magnus_encoding_t encoding);

bool magnus_content_type_compressible(const char *content_type);

int magnus_gzip_compress(const unsigned char *input, size_t input_length,
                         unsigned char **output, size_t *output_length);

/* Same contract as magnus_gzip_compress() (roadmap 2a-5) -- ZSTD_compress()
 * at its own library default level (ZSTD_CLEVEL_DEFAULT, currently 3),
 * the fast end of zstd's own range, matching magnus_negotiate_encoding()'s
 * own reasoning for preferring zstd here in the first place. */
int magnus_zstd_compress(const unsigned char *input, size_t input_length,
                         unsigned char **output, size_t *output_length);

/* Same contract again (roadmap 2a-6) -- BrotliEncoderCompress() at
 * MAGNUS_BROTLI_QUALITY (magnus_compression.c's own comment has the
 * benchmark behind that specific level) rather than the library's own
 * default quality 11. */
int magnus_brotli_compress(const unsigned char *input, size_t input_length,
                           unsigned char **output, size_t *output_length);

/* Roadmap 2a-6: dispatches to whichever of magnus_gzip_compress()/
 * magnus_zstd_compress()/magnus_brotli_compress() `encoding` names --
 * added once a third candidate made a hand-rolled two-way ternary at
 * every call site (there are five: each protocol's own proxy-dispatch
 * finish_compression(), plus magnus_compress_static() and its h3
 * analogue) turn into a three-way one, at which point one shared
 * dispatcher was clearly better than five near-identical copies of the
 * same branch. Never called with MAGNUS_ENCODING_NONE -- same
 * precondition as magnus_encoding_name(). */
int magnus_compress(magnus_encoding_t encoding, const unsigned char *input,
                    size_t input_length, unsigned char **output,
                    size_t *output_length);

/* Roadmap 2a-7: streaming compression for responses too large for the
 * buffer-then-compress shape every other compress function above uses
 * (magnus_compress()'s own callers cap out at MAGNUS_COMPRESSION_MAX_SIZE
 * for exactly this reason -- holding the whole body, compressed *and*
 * uncompressed, in memory at once stops being reasonable well before 8
 * MiB scales to what a static file server actually needs to handle).
 * Opaque: the concrete encoder state (z_stream / ZSTD_CStream pointer /
 * BrotliEncoderState pointer, one of the three depending on which encoding was
 * negotiated) is magnus_compression.c's own business, not exposed here
 * -- callers only ever see a pointer to feed back into the functions
 * below, the same "opaque handle" shape struct magnus_h2_stream's own
 * callers already use for a persistent object elsewhere in this
 * codebase. */
typedef struct magnus_stream_compressor magnus_stream_compressor_t;

/* Allocates a fresh streaming compressor for `encoding` -- never called
 * with MAGNUS_ENCODING_NONE, same precondition as magnus_compress().
 * Returns NULL on allocation failure (caller falls back to relaying the
 * response uncompressed, the same graceful-degradation every other
 * compress function in this file already provides on its own failure
 * path). */
magnus_stream_compressor_t *magnus_stream_compress_begin(
    magnus_encoding_t encoding);

/* One incremental step: feeds up to `input_length` bytes of `input`
 * into the compressor and writes as many compressed bytes as fit into
 * `output` (capacity `output_capacity`). `*input_consumed` and
 * `*output_length` report how much of each buffer was actually used --
 * `*input_consumed` can be less than `input_length` when `output` fills
 * up first, in which case the caller must call again with the
 * remaining, unconsumed tail of `input` (after draining `output`) to
 * make further progress, exactly like every other partial-write loop
 * already in this codebase (see e.g. magnus_handle_write()'s own
 * sendfile/file_buffer loops in magnus.c). `finish` marks the last
 * input chunk (the source is fully read) -- the compressor may still
 * need several more calls, each with `input_length` 0, to fully flush
 * its own internal buffers; `*done` becomes true only once the whole
 * stream is complete AND `output` from this same call already holds
 * everything left to send (the caller must still drain `*output_length`
 * bytes of `output` before treating the response as finished). Returns
 * false only on an unrecoverable encoder error (never on well-formed
 * input, same as every other compress function here) -- the caller has
 * no good fallback left at that point (unlike a failed one-shot
 * magnus_compress() call, response headers already went out with no
 * Content-Length, framed by the connection closing at the end; see
 * magnus_stream_compress_begin()'s own doc comment for the *earlier*,
 * still-recoverable failure case), and must abort the connection. */
bool magnus_stream_compress_step(magnus_stream_compressor_t *compressor,
                                 const unsigned char *input,
                                 size_t input_length, bool finish,
                                 size_t *input_consumed, unsigned char *output,
                                 size_t output_capacity,
                                 size_t *output_length, bool *done);

/* Releases a streaming compressor -- safe (a no-op) to call whether or
 * not the stream ever reached `*done`, since a client can disconnect
 * mid-stream at any point. */
void magnus_stream_compress_end(magnus_stream_compressor_t *compressor);

#endif
