#include "magnus_http.h"
#include <assert.h>
#include <string.h>

#define IMS "If-Modified-Since: "
#define IUS "If-Unmodified-Since: "
#define OLD "Sun, 06 Nov 1994 08:49:37 GMT"
#define NEXT "Thu, 01 Jan 2037 00:00:00 GMT"
#define CHECK(fields, result) do { \
    static const char wire[] = "GET / HTTP/1.1\r\nHost: h\r\n" fields "\r\n\r\n"; \
    magnus_http_request_t request = {0}; \
    assert(magnus_http_parse(wire, strlen(wire), &request) == MAGNUS_HTTP_OK); \
    assert(magnus_evaluate_preconditions(&request, "\"tag\"", \
        "Tue, 29 Dec 2026 10:14:52 GMT") == MAGNUS_PRECONDITION_##result); \
} while (0)

int main(void)
{
    CHECK(IMS NEXT, NOT_MODIFIED);
    CHECK(IUS NEXT, PASS);
    CHECK(IUS OLD, FAILED);
    CHECK(IMS NEXT "\r\nif-modified-since: " OLD, PASS);
    CHECK(IUS NEXT "\r\nif-unmodified-since: " OLD, PASS);
    CHECK(IMS NEXT ", " OLD, PASS);
    CHECK(IUS OLD ", " NEXT, PASS);
    CHECK("If-Match: \"miss\"\r\n" IUS NEXT "\r\n" IUS OLD, FAILED);
    CHECK("If-None-Match: \"miss\"\r\n" IMS NEXT, PASS);
    CHECK("If-Match: \"tag\"\r\n" IUS OLD, PASS);
    CHECK("If-None-Match: \"miss\"\r\nIf-None-Match: W/\"tag\"", NOT_MODIFIED);
    CHECK(IUS "Sunday, 06-Nov-94 08:49:37 GMT", FAILED);
    CHECK(IUS "Sun Nov  6 08:49:37 1994", FAILED);
    CHECK(IMS "Thu, 1 Jan 2037 00:00:00 GMT", PASS);
    CHECK(IUS "Sun, 06 Nov 1994 8:49:37 GMT", PASS);
    CHECK(IMS "Thu, 01 Jan 2037 00:00:00GMT", PASS);
    CHECK(IUS "Sun, 31 Feb 1994 08:49:37 GMT", PASS);
    CHECK(IMS "Thu, 01 Jan 2037 00:00:61 GMT", PASS);
    CHECK(IUS "sun, 06 Nov 1994 08:49:37 GMT", PASS);
    return 0;
}
