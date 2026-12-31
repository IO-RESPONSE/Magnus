#include "magnus_h2.h"

#include <assert.h>
#include <string.h>

int
main(void)
{
    const unsigned char *out = NULL;
    unsigned char outlen = 0;

    /* Client offers exactly h2: matched. */
    {
        const unsigned char list[] = {2, 'h', '2'};
        assert(magnus_h2_alpn_select_callback(NULL, &out, &outlen, list,
                                              sizeof(list), NULL)
               == SSL_TLSEXT_ERR_OK);
        assert(outlen == 2);
        assert(memcmp(out, "h2", 2) == 0);
    }

    /* Client offers http/1.1 then h2: still matched (order in the
     * client's list does not matter -- magnus prefers h2). */
    {
        const unsigned char list[] = {8, 'h','t','t','p','/','1','.','1', 2,'h','2'};
        assert(magnus_h2_alpn_select_callback(NULL, &out, &outlen, list,
                                              sizeof(list), NULL)
               == SSL_TLSEXT_ERR_OK);
        assert(outlen == 2);
        assert(memcmp(out, "h2", 2) == 0);
    }

    /* Client offers only http/1.1. */
    {
        const unsigned char list[] = {8, 'h','t','t','p','/','1','.','1'};
        assert(magnus_h2_alpn_select_callback(NULL, &out, &outlen, list,
                                              sizeof(list), NULL)
               == SSL_TLSEXT_ERR_OK);
        assert(outlen == 8 && memcmp(out, "http/1.1", 8) == 0);
    }

    /* Empty list: no match, no crash. */
    assert(magnus_h2_alpn_select_callback(NULL, &out, &outlen, NULL, 0, NULL)
           == SSL_TLSEXT_ERR_ALERT_FATAL);

    /* A 2-byte entry that merely contains "h2" as a substring of a
     * longer name must not match -- length-prefixed comparison, not a
     * substring search. "xh2" (length 3) followed by real "h2". */
    {
        const unsigned char list[] = {3, 'x','h','2', 2,'h','2'};
        assert(magnus_h2_alpn_select_callback(NULL, &out, &outlen, list,
                                              sizeof(list), NULL)
               == SSL_TLSEXT_ERR_OK);
        assert(outlen == 2);
        /* the match must be the *second* entry's bytes, not a slice of
         * the first */
        assert(out == list + 5);
    }

    /* Malformed list: a declared entry length that runs past the end of
     * the buffer. Must stop cleanly (no match, no out-of-bounds read),
     * not crash or read past `inlen`. */
    {
        const unsigned char list[] = {200, 'h', '2'};
        assert(magnus_h2_alpn_select_callback(NULL, &out, &outlen, list,
                                              sizeof(list), NULL)
               == SSL_TLSEXT_ERR_ALERT_FATAL);
    }

    {
        const unsigned char unknown[] = {3, 'x', 'h', '2'};
        const unsigned char empty[] = {0, 2, 'h', '2'};
        const unsigned char truncated[] = {2, 'h', '2', 1};
        assert(magnus_h2_alpn_select_callback(NULL, &out, &outlen, unknown,
                                              sizeof(unknown), NULL)
               == SSL_TLSEXT_ERR_ALERT_FATAL);
        assert(magnus_h2_alpn_select_callback(NULL, &out, &outlen, empty,
                                              sizeof(empty), NULL)
               == SSL_TLSEXT_ERR_ALERT_FATAL);
        assert(magnus_h2_alpn_select_callback(NULL, &out, &outlen, truncated,
                                              sizeof(truncated), NULL)
               == SSL_TLSEXT_ERR_ALERT_FATAL);
    }
    return 0;
}
