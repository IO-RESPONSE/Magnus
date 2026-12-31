#include "magnus_h2.h"

#include <string.h>

/* RFC 7301 section 3.2. Validate every entry, prefer h2 in either
 * order and send no_application_protocol on an empty intersection.
 * Without the extension OpenSSL skips this callback (HTTP/1.1). */
int
magnus_h2_alpn_select_callback(SSL *ssl, const unsigned char **out,
                               unsigned char *outlen, const unsigned char *in,
                               unsigned int inlen, void *arg)
{
    unsigned int offset = 0;
    (void) ssl;
    (void) arg;
    const unsigned char *selected = NULL;
    unsigned char length = 0;
    if (in == NULL || out == NULL || outlen == NULL)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    while (offset < inlen) {
        unsigned char n = in[offset++];
        if (n == 0 || n > inlen - offset)
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        if ((n == 2 && memcmp(in + offset, "h2", 2) == 0)
            || (selected == NULL && n == 8
                && memcmp(in + offset, "http/1.1", 8) == 0)) {
            selected = in + offset;
            length = n;
        }
        offset += n;
    }
    if (selected == NULL) return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = selected;
    *outlen = length;
    return SSL_TLSEXT_ERR_OK;
}

void
magnus_h2_configure_alpn(SSL_CTX *ctx)
{
    if (ctx == NULL) return;
    SSL_CTX_set_alpn_select_cb(ctx, magnus_h2_alpn_select_callback, NULL);
}
