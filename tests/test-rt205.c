#include "magnus_realip.h"
#include "magnus_route.h"

#include <assert.h>
#include <string.h>

static void
check(const char *xff, const char *forwarded, const char *expected)
{
    magnus_http_request_t request = {0};
    magnus_cidr_t trusted = {0};
    magnus_client_ip_t result = {0};
    bool unresolved = false;
    char address[64] = {0};
    assert(magnus_route_parse_cidr("10.0.0.0/8", &trusted));
    if (xff != NULL)
        assert(magnus_http_collect_field(&request, "X-Forwarded-For", 15,
                                         xff, strlen(xff)));
    if (forwarded != NULL)
        assert(magnus_http_collect_field(&request, "Forwarded", 9,
                                         forwarded, strlen(forwarded)));
    bool ok = magnus_realip_resolve_headers_observed(&request, &trusted, 1,
                                                     &result, &unresolved);
    assert(!unresolved);
    assert(ok == (expected != NULL));
    if (expected != NULL) {
        magnus_client_ip_text(&result, address, sizeof(address));
        assert(strcmp(address, expected) == 0);
    }
}

int
main(void)
{
    const char *xff = "192.0.2.1, 198.51.100.2, 10.0.0.3, 10.0.0.4";
    const char *fwd = "for=192.0.2.1, for=203.0.113.2, for=10.0.0.3, for=10.0.0.4";
    magnus_realip_configure(MAGNUS_REALIP_DEFAULT, true);
    check(xff, fwd, "198.51.100.2");
    check(xff, "for=unknown", "198.51.100.2");
    check(xff, "by=\"open", "198.51.100.2");
    check(NULL, fwd, NULL);
    check("unknown", fwd, NULL);
    magnus_realip_configure(MAGNUS_REALIP_FORWARDED, true);
    check(xff, fwd, "203.0.113.2");
    check(xff, NULL, NULL);
    check(NULL, fwd, "203.0.113.2");
    magnus_realip_configure(MAGNUS_REALIP_XFF, false);
    check(xff, fwd, "198.51.100.2");
    magnus_realip_configure(MAGNUS_REALIP_DEFAULT, false);
    check(xff, fwd, "203.0.113.2");
    return 0;
}
