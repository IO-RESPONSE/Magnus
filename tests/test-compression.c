#include "magnus_compression.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include <zstd.h>
#include <brotli/decode.h>

static void
gzip_round_trip(size_t length)
{
    unsigned char *input = malloc(length == 0 ? 1 : length);
    unsigned char *compressed = NULL;
    unsigned char *decoded = malloc(length == 0 ? 1 : length);
    size_t compressed_length = 0;
    z_stream stream = {0};
    int result;
    assert(input != NULL && decoded != NULL);
    for (size_t index = 0; index < length; index++)
        input[index] = (unsigned char) (index % 251);
    assert(magnus_gzip_compress(input, length, &compressed,
                                &compressed_length) == 0);
    assert(compressed != NULL && compressed_length >= 18);
    assert(inflateInit2(&stream, 15 + 16) == Z_OK);
    stream.next_in = compressed;
    stream.avail_in = (uInt) compressed_length;
    stream.next_out = decoded;
    stream.avail_out = (uInt) (length == 0 ? 1 : length);
    result = inflate(&stream, Z_FINISH);
    assert(result == Z_STREAM_END);
    assert(stream.total_out == length);
    assert(memcmp(input, decoded, length) == 0);
    inflateEnd(&stream);
    free(decoded);
    free(compressed);
    free(input);
}

/* Roadmap 2a-5: the zstd analogue of gzip_round_trip() above, same
 * shape exactly. */
static void
zstd_round_trip(size_t length)
{
    unsigned char *input = malloc(length == 0 ? 1 : length);
    unsigned char *compressed = NULL;
    unsigned char *decoded = malloc(length == 0 ? 1 : length);
    size_t compressed_length = 0;
    size_t decoded_size;
    assert(input != NULL && decoded != NULL);
    for (size_t index = 0; index < length; index++)
        input[index] = (unsigned char) (index % 251);
    assert(magnus_zstd_compress(input, length, &compressed,
                                &compressed_length) == 0);
    assert(compressed != NULL);
    decoded_size = ZSTD_decompress(decoded, length == 0 ? 1 : length,
                                   compressed, compressed_length);
    assert(!ZSTD_isError(decoded_size));
    assert(decoded_size == length);
    assert(memcmp(input, decoded, length) == 0);
    free(decoded);
    free(compressed);
    free(input);
}

/* Roadmap 2a-6: the Brotli analogue again -- same shape once more. */
static void
brotli_round_trip(size_t length)
{
    unsigned char *input = malloc(length == 0 ? 1 : length);
    unsigned char *compressed = NULL;
    unsigned char *decoded = malloc(length == 0 ? 1 : length);
    size_t compressed_length = 0;
    size_t decoded_size = length == 0 ? 1 : length;
    assert(input != NULL && decoded != NULL);
    for (size_t index = 0; index < length; index++)
        input[index] = (unsigned char) (index % 251);
    assert(magnus_brotli_compress(input, length, &compressed,
                                  &compressed_length) == 0);
    assert(compressed != NULL);
    assert(BrotliDecoderDecompress(compressed_length, compressed,
                                   &decoded_size, decoded)
           == BROTLI_DECODER_RESULT_SUCCESS);
    assert(decoded_size == length);
    assert(memcmp(input, decoded, length) == 0);
    free(decoded);
    free(compressed);
    free(input);
}

int
main(void)
{
    assert(magnus_negotiate_encoding("gzip") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip ; q=0.5, deflate")
           == MAGNUS_ENCODING_GZIP);
    /* cycle1231 RT-139: q=0 is a refusal, case-insensitively in both the
     * coding token and the parameter name. Was MAGNUS_ENCODING_GZIP
     * through 2.73.0 -- that expectation WAS the defect, pinned. */
    assert(magnus_negotiate_encoding("GZip;q=0") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding(NULL) == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("xbr, xgzip, deflate")
           == MAGNUS_ENCODING_NONE);
    /* zstd is preferred over gzip whenever a client offers both, in
     * either order -- the whole point of magnus_negotiate_encoding()
     * existing as a distinct function from the old boolean
     * magnus_accepts_gzip() it replaced. */
    assert(magnus_negotiate_encoding("zstd") == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("ZStd") == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("gzip, zstd") == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("zstd, gzip") == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("br, zstd; q=0.1, deflate")
           == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("br, xzstd, deflate")
           == MAGNUS_ENCODING_BROTLI);

    /* Roadmap 2a-6: Brotli ("br", the IANA-registered token -- not
     * "brotli") sits between zstd and gzip in preference: loses to
     * zstd, beats gzip, in either offered order either way. */
    assert(magnus_negotiate_encoding("br") == MAGNUS_ENCODING_BROTLI);
    assert(magnus_negotiate_encoding("Br") == MAGNUS_ENCODING_BROTLI);
    assert(magnus_negotiate_encoding("br;q=0") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip, br") == MAGNUS_ENCODING_BROTLI);
    assert(magnus_negotiate_encoding("br, gzip") == MAGNUS_ENCODING_BROTLI);
    assert(magnus_negotiate_encoding("zstd, br") == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("br, zstd") == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("gzip, br, zstd")
           == MAGNUS_ENCODING_ZSTD);
    /* "brotli" itself is not a valid Accept-Encoding token (RFC 7932
     * registers "br"), so it must not match. */
    assert(magnus_negotiate_encoding("brotli") == MAGNUS_ENCODING_NONE);

    /* ---- cycle1231 RT-139: Accept-Encoding q-values ---------------
     * The policy itself (what each shape below means and why) is
     * documented on magnus_negotiate_encoding() in
     * src/magnus_compression.h; this block pins it. The live,
     * per-protocol half is tests/test-pentest.sh RT-139.
     *
     * 1. q=0 refuses that coding and only that coding. */
    assert(magnus_negotiate_encoding("gzip;q=0") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("zstd;q=0") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip;q=0, br;q=0, zstd;q=0")
           == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("zstd;q=0, br") == MAGNUS_ENCODING_BROTLI);
    assert(magnus_negotiate_encoding("zstd;q=0, br;q=0, gzip")
           == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("zstd;q=0, gzip, br")
           == MAGNUS_ENCODING_BROTLI);
    /* Every spelling of zero is zero, including the ones past the qvalue
     * ABNF's own three-decimal cap. */
    assert(magnus_negotiate_encoding("gzip;q=0.0") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip;q=0.000") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip;q=0.0000") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip;q=00") == MAGNUS_ENCODING_NONE);
    /* ...and no spelling of a non-zero weight is ("0.001" is not "0"). */
    assert(magnus_negotiate_encoding("gzip;q=0.001") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q=1") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q=1.0") == MAGNUS_ENCODING_GZIP);

    /* 2. Weights above zero never reorder the server's own preference. */
    assert(magnus_negotiate_encoding("gzip, br;q=0.1")
           == MAGNUS_ENCODING_BROTLI);
    assert(magnus_negotiate_encoding("gzip;q=1.0, zstd;q=0.2")
           == MAGNUS_ENCODING_ZSTD);

    /* 3. The wildcard, both ways -- and an explicitly named coding always
     * decides for itself, whichever side of the wildcard it is on. */
    assert(magnus_negotiate_encoding("*") == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("*;q=0.5") == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("deflate, *") == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("*;q=0") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("*;q=0, gzip") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip, *;q=0") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q=0, *") == MAGNUS_ENCODING_ZSTD);
    assert(magnus_negotiate_encoding("zstd;q=0, *") == MAGNUS_ENCODING_BROTLI);
    assert(magnus_negotiate_encoding("zstd;q=0, br;q=0, *")
           == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("*;q=0, zstd;q=0, br")
           == MAGNUS_ENCODING_BROTLI);

    /* 4. identity;q=0 is not a 406 and not an encoding: the caller sends
     * the identity body, exactly as RFC 9110 12.5.3 recommends. */
    assert(magnus_negotiate_encoding("identity;q=0") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("identity;q=0, gzip;q=0")
           == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("identity;q=0, gzip")
           == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("identity") == MAGNUS_ENCODING_NONE);
    /* An empty field value asks for no coding at all. */
    assert(magnus_negotiate_encoding("") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding(" ") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding(",") == MAGNUS_ENCODING_NONE);

    /* 5. A malformed weight falls back to "no weight given", so the
     * coding stays acceptable -- never a silent loss of compression. */
    assert(magnus_negotiate_encoding("gzip;q=abc") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q=") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q=-1") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q=0.5x") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q=0.0.0") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q=.") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q=1.5") == MAGNUS_ENCODING_GZIP);
    /* A bare "." is malformed, but ".5" is a (non-zero) weight. */
    assert(magnus_negotiate_encoding("gzip;q=.5") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q=.0") == MAGNUS_ENCODING_NONE);

    /* 6. Parameter-list shapes: the weight is found wherever in the
     * parameter list it sits, OWS and case are tolerated around it, a
     * parameter that is not a weight is skipped, and the first q wins. */
    assert(magnus_negotiate_encoding("gzip;foo=bar;q=0")
           == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip;q=0;foo=bar")
           == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip ; q=0") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip; Q = 0") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip;q=0;q=1") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip;q=1;q=0") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;qq=0") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;quality=0") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;q") == MAGNUS_ENCODING_GZIP);
    assert(magnus_negotiate_encoding("gzip;") == MAGNUS_ENCODING_GZIP);
    /* A refusal anywhere wins over a duplicate element that accepts. */
    assert(magnus_negotiate_encoding("gzip;q=0, gzip") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzip, gzip;q=0") == MAGNUS_ENCODING_NONE);
    /* A prefix of a real token is still not that token, with or without
     * a weight -- the 2a-5/2a-6 "xgzip"/"brotli" rule, re-pinned now
     * that the parameter half of the element is parsed too. */
    assert(magnus_negotiate_encoding("xgzip;q=1") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("brotli;q=1") == MAGNUS_ENCODING_NONE);
    assert(magnus_negotiate_encoding("gzipx;q=0, gzip")
           == MAGNUS_ENCODING_GZIP);

    assert(strcmp(magnus_encoding_name(MAGNUS_ENCODING_GZIP), "gzip") == 0);
    assert(strcmp(magnus_encoding_name(MAGNUS_ENCODING_ZSTD), "zstd") == 0);
    assert(strcmp(magnus_encoding_name(MAGNUS_ENCODING_BROTLI), "br") == 0);

    assert(magnus_content_type_compressible("text/html; charset=utf-8"));
    assert(magnus_content_type_compressible("application/json"));
    assert(magnus_content_type_compressible("image/svg+xml"));
    assert(!magnus_content_type_compressible("image/png"));

    gzip_round_trip(0);
    gzip_round_trip(MAGNUS_COMPRESSION_MIN_SIZE);
    gzip_round_trip(128 * 1024);

    zstd_round_trip(0);
    zstd_round_trip(MAGNUS_COMPRESSION_MIN_SIZE);
    zstd_round_trip(128 * 1024);

    brotli_round_trip(0);
    brotli_round_trip(MAGNUS_COMPRESSION_MIN_SIZE);
    brotli_round_trip(128 * 1024);

    return 0;
}
