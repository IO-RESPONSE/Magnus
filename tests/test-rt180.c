#include "magnus_http.h"
#include "magnus_proxy.h"
#include "magnus_compression.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>

static int
check(const char *fields, magnus_encoding_t expected)
{
    magnus_http_request_t request = {0};
    char wire[2048] = "";
    int n = snprintf(wire, sizeof(wire), "GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: %s\r\n\r\n", fields);
    assert(n > 0 && (size_t)n < sizeof(wire));
    assert(magnus_http_parse(wire, (size_t)n, &request) == MAGNUS_HTTP_OK);
    magnus_encoding_t actual = magnus_http_encoding(&request);
    if (actual == expected) return 0;
    assert(fprintf(stderr, "%s got %d expected %d\n", fields, actual, expected) > 0);
    return 1;
}

int
main(void)
{
    int failed = check("deflate\r\nAccept-Encoding: gzip", MAGNUS_ENCODING_GZIP);
    failed += check("gzip;q=1\r\naccept-encoding: gzip;q=0", MAGNUS_ENCODING_NONE);
    failed += check("*\r\nAccept-Encoding: zstd;q=0", MAGNUS_ENCODING_BROTLI);
    failed += check("zstd;q=0.1, gzip;q=1.0", MAGNUS_ENCODING_GZIP);
    failed += check("br;q=0.2, gzip;q=0.9", MAGNUS_ENCODING_GZIP);
    failed += check("gzip;q=-0.5", MAGNUS_ENCODING_NONE);
    failed += check("gzip;q=1.5", MAGNUS_ENCODING_NONE);
    failed += check("gzip;q=abc", MAGNUS_ENCODING_NONE);
    failed += check("x-gzip", MAGNUS_ENCODING_GZIP);
    failed += check("gzip;q=0.1, identity;q=0.9", MAGNUS_ENCODING_NONE);
    failed += check("gzip;q=0.1234", MAGNUS_ENCODING_NONE);
    failed += check("gzip;q=1.001, *;q=0.5", MAGNUS_ENCODING_ZSTD);
    failed += check("gzip;q=0.8, *;q=0.7", MAGNUS_ENCODING_GZIP);
    failed += check("gzip, xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx, gzip;q=0", MAGNUS_ENCODING_NONE);
    char raw[] = "HTTP/1.1 200 OK\r\nContent-Length: 10000\r\nContent-Type: text/plain\r\n"
                 "Cache-Control: public\r\nCache-Control: max-age=60, No-Transform\r\n\r\n";
    char out[1024] = "";
    magnus_proxy_response_info_t info = {0};
    assert(magnus_proxy_sanitize_response_headers(false, raw, strlen(raw), out,
        sizeof(out), NULL, false, (size_t)-1, NULL, &info, NULL) > 0);
    if (info.can_encode || !info.no_transform) {
        assert(fprintf(stderr, "no-transform can_encode=1\n") > 0);
        failed++;
    }
    return failed;
}
