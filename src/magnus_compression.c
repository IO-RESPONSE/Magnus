#include "magnus_compression.h"

#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <zlib.h>
#include <zstd.h>
#include <brotli/encode.h>

/* Roadmap 2a-6: benchmarked against a ~230 KB and a ~4.6 MB HTML-shaped
 * fixture (the same repeated-line shape tests/test-core.sh's own
 * compression blocks use), sweeping Brotli's own quality range.
 * Quality 4 held to single-digit-to-low-double-digit milliseconds on
 * both fixtures -- the same ballpark as gzip -9 and zstd's own default
 * level -- while beating gzip's ratio by roughly 2x on both; quality 9
 * and above cost 2-3x the time for a mixed (sometimes worse, on the
 * larger fixture) ratio, and the library's own default quality 11 took
 * over 20x longer than quality 4 on the smaller fixture alone. Not the
 * single best ratio available from Brotli -- the fastest quality that
 * still clearly beats gzip, matching magnus_zstd_compress()'s own
 * already-established "fast end of the range, not the library
 * default" reasoning. */
#define MAGNUS_BROTLI_QUALITY 4
/* Window 18 (256 KiB) instead of BROTLI_DEFAULT_WINDOW (22, 4 MiB):
 * the encoder's ring buffer is sized by the window, so the default
 * pinned ~4-5 MiB per in-flight brotli stream for a ratio gain that
 * only shows on inputs far past the 256 KiB one-shot ceiling above;
 * measured peak per-stream memory 59 MB -> 4.9 MB across the
 * threshold+window change, with no ratio loss at <=256 KiB inputs
 * (the window still covers the whole input). */
#define MAGNUS_BROTLI_WINDOW 18

/* How one content-coding token is listed in an Accept-Encoding field
 * value. The distinction that matters is between "not listed at all"
 * (the wildcard, if any, still gets a say) and "listed with q=0" (an
 * explicit refusal no wildcard can override) -- cycle1231 RT-139. */
typedef enum {
    MAGNUS_CODING_ABSENT = 0, /* the field value never names this coding */
    MAGNUS_CODING_ACCEPTED,   /* named with no weight, or with a weight > 0 */
    MAGNUS_CODING_REFUSED     /* named with q=0: an explicit refusal */
} magnus_coding_listing_t;

/* Parses one `q=` parameter value, [value, end).
 *
 * Returns false for a value this function will not read as a weight at
 * all (the "malformed q" fallback documented on
 * magnus_negotiate_encoding() in magnus_compression.h: the caller then
 * treats the element as carrying no weight, i.e. acceptable). Returns
 * true with *is_zero set otherwise.
 *
 * Deliberately more permissive than RFC 9110 12.4.2's own qvalue ABNF
 * (`( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3"0" ] )`), in exactly one
 * direction: any run of decimal digits with at most one "." is read as
 * the number it plainly is, so "0.0000", "00" and "1.5" are weights
 * rather than syntax errors. The only question this function's callers
 * ever ask of a weight is whether it is zero, and refusing to honour an
 * unambiguous "q=0.0000" purely because it has a fourth decimal digit
 * would reintroduce the very defect RT-139 is about. Anything else --
 * an empty value, a sign, a second ".", trailing junk, a non-digit
 * anywhere ("q=abc", "q=", "q=-1", "q=0.5x") -- is malformed. */
static bool
magnus_parse_qvalue(const char *value, const char *end, bool *is_zero)
{
    bool seen_digit = false;
    bool seen_dot = false;
    bool nonzero = false;
    const char *cursor;
    for (cursor = value; cursor < end; cursor++) {
        if (*cursor >= '0' && *cursor <= '9') {
            seen_digit = true;
            if (*cursor != '0') nonzero = true;
        } else if (*cursor == '.' && !seen_dot) {
            seen_dot = true;
        } else {
            return false;
        }
    }
    if (!seen_digit) return false;
    *is_zero = !nonzero;
    return true;
}

/* True when this element's parameter list carries an explicit weight of
 * zero. `parameters` points at the element's first ';' (NULL when it has
 * none) and `end` one past the element's last byte.
 *
 * The parameter list is walked rather than assumed to be `;q=<v>` alone:
 * "gzip;foo=bar;q=0" really is a refusal of gzip, and the baseline
 * measured for RT-139 compressed it. The FIRST `q` parameter decides --
 * a second one ("gzip;q=0;q=1") is off-spec (RFC 9110 allows one weight
 * per element) and is ignored rather than being allowed to reverse the
 * first. OWS is tolerated around the ';', around the parameter name and
 * around the '=' (the field value "gzip ; q=0" is the shape this
 * codebase's own tests have used since 2a-5), which is laxer than the
 * weight ABNF's own `OWS ";" OWS "q=" qvalue` -- a refusal written with
 * a stray space is still a refusal. */
static bool
magnus_element_weight_is_zero(const char *parameters, const char *end)
{
    const char *cursor = parameters;
    if (cursor == NULL) return false;
    while (cursor < end) {
        const char *parameter_end;
        const char *name_end;
        const char *value;
        const char *value_end;
        bool is_zero;
        cursor++; /* step over the ';' this parameter starts at */
        parameter_end = memchr(cursor, ';', (size_t) (end - cursor));
        if (parameter_end == NULL) parameter_end = end;
        value = memchr(cursor, '=', (size_t) (parameter_end - cursor));
        /* A parameter with no '=' at all cannot be a weight; skip it. */
        if (value == NULL) {
            cursor = parameter_end;
            continue;
        }
        name_end = value;
        value++;
        while (cursor < name_end && isspace((unsigned char) *cursor)) cursor++;
        while (name_end > cursor && isspace((unsigned char) name_end[-1]))
            name_end--;
        value_end = parameter_end;
        while (value < value_end && isspace((unsigned char) *value)) value++;
        while (value_end > value && isspace((unsigned char) value_end[-1]))
            value_end--;
        if (name_end - cursor == 1 && (*cursor == 'q' || *cursor == 'Q'))
            return magnus_parse_qvalue(value, value_end, &is_zero) && is_zero;
        cursor = parameter_end;
    }
    return false;
}

/* Shared token-scan core magnus_encoding_acceptable() below calls once
 * per candidate encoding (and once more for "*") -- the same
 * comma-separated-list walk (trim whitespace, split the element's token
 * from its parameters) magnus_accepts_gzip() used to do inline before
 * roadmap 2a-5 added a second candidate encoding worth checking for,
 * except that since cycle1231 RT-139 the parameters are parsed instead
 * of discarded.
 *
 * An explicit q=0 anywhere in the field value wins outright, even over a
 * later element that names the same coding with a positive weight
 * ("gzip;q=0, gzip"): a repeated coding is undefined in RFC 9110 and
 * honouring the refusal is the reading that cannot send a body the
 * client said it did not want. */
static magnus_coding_listing_t
magnus_accept_encoding_lookup(const char *accept_encoding, const char *token,
                              size_t token_len)
{
    const char *cursor = accept_encoding;
    magnus_coding_listing_t listing = MAGNUS_CODING_ABSENT;
    if (cursor == NULL) return MAGNUS_CODING_ABSENT;
    while (*cursor != '\0') {
        const char *end = strchr(cursor, ',');
        const char *element_end = end != NULL ? end : cursor + strlen(cursor);
        const char *parameters;
        const char *token_end = element_end;
        while (cursor < token_end && isspace((unsigned char) *cursor)) cursor++;
        while (token_end > cursor && isspace((unsigned char) token_end[-1]))
            token_end--;
        parameters = memchr(cursor, ';', (size_t) (token_end - cursor));
        if (parameters != NULL) {
            token_end = parameters;
            while (token_end > cursor && isspace((unsigned char) token_end[-1]))
                token_end--;
        }
        if ((size_t) (token_end - cursor) == token_len
            && strncasecmp(cursor, token, token_len) == 0) {
            if (magnus_element_weight_is_zero(parameters, element_end))
                return MAGNUS_CODING_REFUSED;
            listing = MAGNUS_CODING_ACCEPTED;
        }
        if (end == NULL) break;
        cursor = end + 1;
    }
    return listing;
}

/* Whether `token` is a content coding this Accept-Encoding field value
 * allows Magnus to apply (cycle1231 RT-139). The three-way precedence is
 * RFC 9110 12.5.3's own: an explicitly listed coding decides for itself,
 * and only a coding the field never names falls through to the wildcard.
 * So "gzip, *;q=0" still permits gzip, "*;q=0, gzip" does too, and
 * "gzip;q=0, *" refuses gzip despite the wildcard. */
static bool
magnus_encoding_acceptable(const char *accept_encoding, const char *token,
                           size_t token_len)
{
    magnus_coding_listing_t listing =
        magnus_accept_encoding_lookup(accept_encoding, token, token_len);
    if (listing == MAGNUS_CODING_ACCEPTED) return true;
    if (listing == MAGNUS_CODING_REFUSED) return false;
    /* MAGNUS_CODING_ABSENT: only the wildcard gets a say. */
    return magnus_accept_encoding_lookup(accept_encoding, "*", 1)
        == MAGNUS_CODING_ACCEPTED;
}

magnus_encoding_t
magnus_negotiate_encoding(const char *accept_encoding)
{
    if (magnus_encoding_acceptable(accept_encoding, "zstd", 4))
        return MAGNUS_ENCODING_ZSTD;
    if (magnus_encoding_acceptable(accept_encoding, "br", 2))
        return MAGNUS_ENCODING_BROTLI;
    if (magnus_encoding_acceptable(accept_encoding, "gzip", 4))
        return MAGNUS_ENCODING_GZIP;
    return MAGNUS_ENCODING_NONE;
}

const char *
magnus_encoding_name(magnus_encoding_t encoding)
{
    switch (encoding) {
    case MAGNUS_ENCODING_ZSTD: return "zstd";
    case MAGNUS_ENCODING_BROTLI: return "br";
    case MAGNUS_ENCODING_GZIP: return "gzip";
    case MAGNUS_ENCODING_NONE:
    default: return "";
    }
}

bool
magnus_content_type_compressible(const char *content_type)
{
    return content_type != NULL
        && (strncasecmp(content_type, "text/", 5) == 0
            || strcasecmp(content_type, "application/json") == 0
            || strcasecmp(content_type, "image/svg+xml") == 0);
}

int
magnus_gzip_compress(const unsigned char *input, size_t input_length,
                     unsigned char **output, size_t *output_length)
{
    z_stream stream = {0};
    unsigned char *compressed;
    uLong bound;
    int result;
    if (output == NULL || output_length == NULL
        || (input == NULL && input_length != 0) || input_length > UINT_MAX)
        return -1;
    *output = NULL;
    *output_length = 0;
    result = deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED,
                          15 + 16, 8, Z_DEFAULT_STRATEGY);
    if (result != Z_OK) return -1;
    bound = deflateBound(&stream, (uLong) input_length);
    compressed = malloc((size_t) bound);
    if (compressed == NULL) {
        deflateEnd(&stream);
        return -1;
    }
    stream.next_in = (Bytef *) input;
    stream.avail_in = (uInt) input_length;
    stream.next_out = compressed;
    stream.avail_out = (uInt) bound;
    do {
        result = deflate(&stream, Z_FINISH);
    } while (result == Z_OK);
    if (result != Z_STREAM_END) {
        free(compressed);
        deflateEnd(&stream);
        return -1;
    }
    *output_length = (size_t) stream.total_out;
    *output = compressed;
    deflateEnd(&stream);
    return 0;
}

int
magnus_zstd_compress(const unsigned char *input, size_t input_length,
                     unsigned char **output, size_t *output_length)
{
    unsigned char *compressed;
    size_t bound;
    size_t written;
    if (output == NULL || output_length == NULL
        || (input == NULL && input_length != 0))
        return -1;
    *output = NULL;
    *output_length = 0;
    bound = ZSTD_compressBound(input_length);
    compressed = malloc(bound == 0 ? 1 : bound);
    if (compressed == NULL) return -1;
    written = ZSTD_compress(compressed, bound, input, input_length,
                            ZSTD_CLEVEL_DEFAULT);
    if (ZSTD_isError(written)) {
        free(compressed);
        return -1;
    }
    *output_length = written;
    *output = compressed;
    return 0;
}

int
magnus_brotli_compress(const unsigned char *input, size_t input_length,
                       unsigned char **output, size_t *output_length)
{
    unsigned char *compressed;
    size_t bound;
    size_t encoded_size;
    if (output == NULL || output_length == NULL
        || (input == NULL && input_length != 0))
        return -1;
    *output = NULL;
    *output_length = 0;
    bound = BrotliEncoderMaxCompressedSize(input_length);
    /* Zero means "the library declines to bound this size" (its own
     * documented escape hatch, not a real 0-byte case) -- input_length
     * itself is always a safe fallback capacity: compressed output is
     * never larger than the input for any real compressor without
     * pathological, specifically-crafted input, and this call's own
     * callers (magnus_compress_static(), each protocol's own finish_
     * compression()) only ever pass ordinary file/response bodies. */
    if (bound == 0) bound = input_length == 0 ? 1 : input_length;
    compressed = malloc(bound);
    if (compressed == NULL) return -1;
    encoded_size = bound;
    if (!BrotliEncoderCompress(MAGNUS_BROTLI_QUALITY, MAGNUS_BROTLI_WINDOW,
                               BROTLI_MODE_GENERIC, input_length, input,
                               &encoded_size, compressed)) {
        free(compressed);
        return -1;
    }
    *output_length = encoded_size;
    *output = compressed;
    return 0;
}

int
magnus_compress(magnus_encoding_t encoding, const unsigned char *input,
                size_t input_length, unsigned char **output,
                size_t *output_length)
{
    switch (encoding) {
    case MAGNUS_ENCODING_ZSTD:
        return magnus_zstd_compress(input, input_length, output,
                                    output_length);
    case MAGNUS_ENCODING_BROTLI:
        return magnus_brotli_compress(input, input_length, output,
                                      output_length);
    case MAGNUS_ENCODING_GZIP:
    case MAGNUS_ENCODING_NONE:
    default:
        return magnus_gzip_compress(input, input_length, output,
                                    output_length);
    }
}

/* Roadmap 2a-7: named fields, not a union, even though only one is ever
 * valid for a given `encoding` -- z_stream / ZSTD_CStream pointer /
 * BrotliEncoderState pointer inside a union would still be legal C, but named
 * fields read unambiguously at every call site below without needing a
 * comment reminding which union member is live, and the extra two
 * pointers' worth of memory is irrelevant next to the megabytes-scale
 * response this is even being used for. */
struct magnus_stream_compressor {
    magnus_encoding_t encoding;
    z_stream gzip;
    ZSTD_CStream *zstd;
    BrotliEncoderState *brotli;
};

magnus_stream_compressor_t *
magnus_stream_compress_begin(magnus_encoding_t encoding)
{
    magnus_stream_compressor_t *compressor = calloc(1, sizeof(*compressor));
    if (compressor == NULL) return NULL;
    compressor->encoding = encoding;
    switch (encoding) {
    case MAGNUS_ENCODING_ZSTD:
        compressor->zstd = ZSTD_createCStream();
        if (compressor->zstd == NULL
            || ZSTD_isError(ZSTD_CCtx_setParameter(
                   compressor->zstd, ZSTD_c_compressionLevel,
                   ZSTD_CLEVEL_DEFAULT))) {
            if (compressor->zstd != NULL) ZSTD_freeCStream(compressor->zstd);
            free(compressor);
            return NULL;
        }
        break;
    case MAGNUS_ENCODING_BROTLI:
        compressor->brotli = BrotliEncoderCreateInstance(NULL, NULL, NULL);
        if (compressor->brotli == NULL) {
            free(compressor);
            return NULL;
        }
        /* Same MAGNUS_BROTLI_QUALITY as the one-shot magnus_brotli_
         * compress() -- this is the streaming analogue of that same
         * function, not an independent choice. */
        if (!BrotliEncoderSetParameter(compressor->brotli,
                BROTLI_PARAM_QUALITY, MAGNUS_BROTLI_QUALITY)
            || !BrotliEncoderSetParameter(compressor->brotli,
                BROTLI_PARAM_LGWIN, MAGNUS_BROTLI_WINDOW)) {
            BrotliEncoderDestroyInstance(compressor->brotli);
            free(compressor);
            return NULL;
        }
        break;
    case MAGNUS_ENCODING_GZIP:
    case MAGNUS_ENCODING_NONE:
    default:
        if (deflateInit2(&compressor->gzip, Z_DEFAULT_COMPRESSION,
                         Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY)
            != Z_OK) {
            free(compressor);
            return NULL;
        }
        break;
    }
    return compressor;
}

bool
magnus_stream_compress_step(magnus_stream_compressor_t *compressor,
                            const unsigned char *input, size_t input_length,
                            bool finish, size_t *input_consumed,
                            unsigned char *output, size_t output_capacity,
                            size_t *output_length, bool *done)
{
    *input_consumed = 0;
    *output_length = 0;
    *done = false;
    switch (compressor->encoding) {
    case MAGNUS_ENCODING_ZSTD: {
        ZSTD_inBuffer in = { input, input_length, 0 };
        ZSTD_outBuffer out = { output, output_capacity, 0 };
        /* Per ZSTD_compressStream2()'s own doc comment (zstd.h): a
         * return of exactly 0 with endOp == ZSTD_e_end means the frame
         * is fully complete *and* fully flushed into `out` -- nothing
         * else to check, unlike gzip's own Z_STREAM_END-vs-avail_out
         * distinction below. */
        size_t result = ZSTD_compressStream2(compressor->zstd, &out, &in,
            finish ? ZSTD_e_end : ZSTD_e_continue);
        if (ZSTD_isError(result)) return false;
        *input_consumed = in.pos;
        *output_length = out.pos;
        *done = finish && result == 0;
        return true;
    }
    case MAGNUS_ENCODING_BROTLI: {
        size_t available_in = input_length;
        const uint8_t *next_in = input;
        size_t available_out = output_capacity;
        uint8_t *next_out = output;
        if (!BrotliEncoderCompressStream(compressor->brotli,
                finish ? BROTLI_OPERATION_FINISH : BROTLI_OPERATION_PROCESS,
                &available_in, &next_in, &available_out, &next_out, NULL))
            return false;
        *input_consumed = input_length - available_in;
        *output_length = output_capacity - available_out;
        *done = finish && BrotliEncoderIsFinished(compressor->brotli);
        return true;
    }
    case MAGNUS_ENCODING_GZIP:
    case MAGNUS_ENCODING_NONE:
    default: {
        int result;
        /* Once deflate() returns Z_STREAM_END no further call is valid
         * (zlib's own contract) -- the caller's own loop (magnus.c's
         * stream-compress write path) stops calling this function the
         * moment *done comes back true, so that never happens here. */
        compressor->gzip.next_in = (Bytef *) input;
        compressor->gzip.avail_in = (uInt) input_length;
        compressor->gzip.next_out = output;
        compressor->gzip.avail_out = (uInt) output_capacity;
        result = deflate(&compressor->gzip, finish ? Z_FINISH : Z_NO_FLUSH);
        if (result != Z_OK && result != Z_STREAM_END && result != Z_BUF_ERROR)
            return false;
        *input_consumed = input_length - compressor->gzip.avail_in;
        *output_length = output_capacity - compressor->gzip.avail_out;
        *done = result == Z_STREAM_END;
        return true;
    }
    }
}

void
magnus_stream_compress_end(magnus_stream_compressor_t *compressor)
{
    if (compressor == NULL) return;
    switch (compressor->encoding) {
    case MAGNUS_ENCODING_ZSTD:
        ZSTD_freeCStream(compressor->zstd);
        break;
    case MAGNUS_ENCODING_BROTLI:
        BrotliEncoderDestroyInstance(compressor->brotli);
        break;
    case MAGNUS_ENCODING_GZIP:
    case MAGNUS_ENCODING_NONE:
    default:
        deflateEnd(&compressor->gzip);
        break;
    }
    free(compressor);
}
