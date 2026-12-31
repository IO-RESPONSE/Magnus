/* See src/magnus_tls_pem.h for why this module exists at all. */
#include "magnus_tls_pem.h"

#include <arpa/inet.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include "magnus_config.h"
#include "magnus_strcopy.h"

static void
magnus_tls_pem_set_reason(char *reason, size_t reason_capacity,
                          const char *text)
{
    /* RT-154: was snprintf(..., "%s", text) with the return value
     * dropped. A plain capacity-carrying copy says the same thing with
     * no format string to parse at all, and tolerates a NULL/zero-
     * capacity destination itself, so the guard that used to wrap this
     * is gone. */
    magnus_strcopy_trunc(reason, reason_capacity, text);
}

/* The one read every loader below shares: finite, regular-file-only,
 * and judged on the fd open(2) returned rather than on the path, so
 * there is no stat/open window for anyone to swap the path in.
 *
 * `limit` is the caller's own ceiling -- MAGNUS_TLS_PEM_MATERIAL_MAX
 * for a certificate chain or a key, MAGNUS_TLS_PEM_BUNDLE_MAX for a CA
 * bundle (src/magnus_tls_pem.h) -- and no longer the config ceiling
 * these three used to borrow (cycle0031 RT-118).
 *
 * Returns the malloc()ed buffer and sets *out_length, or NULL with
 * `reason` filled in -- in which case the caller returns
 * MAGNUS_TLS_PEM_FILE without touching the OpenSSL error queue. */
static char *
magnus_tls_pem_read(const char *path, size_t limit, size_t *out_length,
                    char *reason, size_t reason_capacity)
{
    char *pem = magnus_config_read_file_limited(path, limit, out_length,
                                               reason, reason_capacity);
    if (pem == NULL) return NULL;
    /* Both ceilings are well under INT_MAX, so the BIO_new_mem_buf()
     * int cast below cannot truncate; the check is here so a future
     * ceiling change cannot make it silently start truncating. */
    if (*out_length > (size_t) INT_MAX) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "larger than INT_MAX bytes");
        OPENSSL_cleanse(pem, *out_length);
        free(pem);
        *out_length = 0;
        return NULL;
    }
    return pem;
}

/* The passphrase callback these loaders install when the SSL_CTX does
 * not carry one of its own -- which, in this tree, is always
 * (nothing calls SSL_CTX_set_default_passwd_cb(); the Makefile's
 * `test` target pins that).
 *
 * It exists because the alternative is OpenSSL's PEM_def_callback,
 * which is what a NULL callback resolves to: it opens /dev/tty and
 * calls read(2) on it. A gateway has no terminal to be prompted at,
 * and whatever fd it does have on stdin in a service manager is not a
 * passphrase source -- it is whatever the supervisor happened to hand
 * down. Measured on the 2.62.0 baseline (tests/test-pentest.sh RT-118
 * A): under a pty, startup printed "Enter PEM pass phrase:" and sat in
 * read(2) indefinitely -- never serving, never exiting, not even a
 * failed startup to notice; with no controlling terminal, two prompts
 * went into the diagnostic stream and the load failed with a
 * UI_process error that says nothing about the key being encrypted.
 *
 * Returning -1 makes PEM_do_header()/the OSSL_DECODER fail the decode
 * the way a wrong passphrase would, with no I/O of any kind. The flag
 * `userdata` points at is what lets the caller report
 * MAGNUS_TLS_PEM_ENCRYPTED instead of a generic parse failure: it is
 * set only when something actually demanded a passphrase, so an
 * ordinary unparseable file is still _PARSE. It is a per-call `int` on
 * the caller's stack rather than a static, so two threads loading two
 * contexts cannot see each other's. */
static int
magnus_tls_pem_refuse_passphrase(char *buffer, int size, int rwflag,
                                 void *userdata)
{
    int *demanded = (int *) userdata;
    (void) buffer;
    (void) size;
    (void) rwflag;
    if (demanded != NULL) *demanded = 1;
    return -1;
}

/* Picks the callback for one load: the context's own if an SSL_CTX
 * passphrase source has been installed (none is today -- this is the
 * seam a future one lands on, so adding it needs no change here), the
 * refusal above otherwise. */
static void
magnus_tls_pem_passphrase(SSL_CTX *context, int *demanded,
                          pem_password_cb **out_cb, void **out_data)
{
    pem_password_cb *configured = SSL_CTX_get_default_passwd_cb(context);

    if (configured != NULL) {
        *out_cb = configured;
        *out_data = SSL_CTX_get_default_passwd_cb_userdata(context);
        return;
    }
    *out_cb = magnus_tls_pem_refuse_passphrase;
    *out_data = demanded;
}

/* Mirrors OpenSSL's own use_certificate_chain_file() (ssl/ssl_rsa.c)
 * step for step, against a memory BIO instead of BIO_new_file():
 *
 *   1. the FIRST PEM object is the leaf, read with
 *      PEM_read_bio_X509_AUX() so a trusted-certificate ("TRUSTED
 *      CERTIFICATE") leaf keeps working exactly as before,
 *   2. SSL_CTX_use_certificate() installs it, and a non-empty error
 *      queue after that call is a failure even when it returned 1,
 *   3. the existing chain is cleared and every remaining object is
 *      appended with SSL_CTX_add0_chain_cert(), which preserves FILE
 *      ORDER -- the chain magnus presents is byte-identical to what the
 *      *_file() loader built,
 *   4. the loop is expected to end on PEM_R_NO_START_LINE (plain EOF);
 *      any other error is a failure rather than a short chain. */
int
magnus_tls_pem_use_certificate_chain(SSL_CTX *context, const char *path,
                                     char *reason, size_t reason_capacity)
{
    pem_password_cb *passwd_cb;
    void *passwd_data;
    int passphrase_demanded = 0;
    char *pem;
    size_t length = 0;
    BIO *bio;
    X509 *leaf = NULL;
    int result = MAGNUS_TLS_PEM_PARSE;

    if (context == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity, "no TLS context");
        return MAGNUS_TLS_PEM_PARSE;
    }
    pem = magnus_tls_pem_read(path, MAGNUS_TLS_PEM_MATERIAL_MAX, &length,
                              reason, reason_capacity);
    if (pem == NULL) return MAGNUS_TLS_PEM_FILE;

    magnus_tls_pem_passphrase(context, &passphrase_demanded, &passwd_cb,
                              &passwd_data);
    /* The end-of-chain test below reads the error queue, so it has to
     * start empty -- otherwise an unrelated error left by an earlier
     * OpenSSL call would be mistaken for a truncated chain. */
    ERR_clear_error();
    bio = BIO_new_mem_buf(pem, (int) length);
    if (bio == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity, "out of memory");
        free(pem);
        return MAGNUS_TLS_PEM_PARSE;
    }
    leaf = PEM_read_bio_X509_AUX(bio, NULL, passwd_cb, passwd_data);
    if (leaf == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "no PEM certificate in file");
        goto done;
    }
    if (SSL_CTX_use_certificate(context, leaf) != 1
        || ERR_peek_error() != 0) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "certificate rejected by the TLS context");
        goto done;
    }
    if (SSL_CTX_clear_chain_certs(context) != 1) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "could not reset the certificate chain");
        goto done;
    }
    for (;;) {
        X509 *issuer = PEM_read_bio_X509(bio, NULL, passwd_cb, passwd_data);
        if (issuer == NULL) break;
        /* add0: ownership moves to the context on success only. */
        if (SSL_CTX_add0_chain_cert(context, issuer) != 1) {
            X509_free(issuer);
            magnus_tls_pem_set_reason(reason, reason_capacity,
                                      "chain certificate rejected by the "
                                      "TLS context");
            goto done;
        }
    }
    {
        unsigned long error = ERR_peek_last_error();
        if (ERR_GET_LIB(error) == ERR_LIB_PEM
            && ERR_GET_REASON(error) == PEM_R_NO_START_LINE) {
            ERR_clear_error();
            result = MAGNUS_TLS_PEM_OK;
        } else {
            magnus_tls_pem_set_reason(reason, reason_capacity,
                                      "trailing data after the certificate "
                                      "chain is not PEM");
        }
    }

done:
    /* An encrypted object in the certificate file is reported as such
     * rather than as "not PEM": a combined cert+key file whose key half
     * is encrypted still loads its certificates here (PEM_read_bio_X509
     * checks the PEM type BEFORE decrypting, so it skips the key
     * without asking), but anything that did reach the callback was
     * locked, not corrupt. */
    if (result != MAGNUS_TLS_PEM_OK && passphrase_demanded) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "PEM object is encrypted and magnus has no "
                                  "passphrase source");
        result = MAGNUS_TLS_PEM_ENCRYPTED;
    }
    X509_free(leaf);
    BIO_free(bio);
    /* Certificates are public, but a combined cert+key PEM is a common
     * deployment shape and this path would otherwise leave the key half
     * in a freed heap block. */
    OPENSSL_cleanse(pem, length);
    free(pem);
    return result;
}

/* Mirrors SSL_CTX_use_PrivateKey_file(..., SSL_FILETYPE_PEM), whose
 * PEM branch is PEM_read_bio_PrivateKey() + SSL_CTX_use_PrivateKey().
 * The DER branch is not reproduced: nothing in this tree ever passed
 * SSL_FILETYPE_ASN1. */
int
magnus_tls_pem_use_private_key(SSL_CTX *context, const char *path,
                               char *reason, size_t reason_capacity)
{
    pem_password_cb *passwd_cb;
    void *passwd_data;
    int passphrase_demanded = 0;
    char *pem;
    size_t length = 0;
    BIO *bio;
    EVP_PKEY *key;
    int result = MAGNUS_TLS_PEM_PARSE;

    if (context == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity, "no TLS context");
        return MAGNUS_TLS_PEM_PARSE;
    }
    pem = magnus_tls_pem_read(path, MAGNUS_TLS_PEM_MATERIAL_MAX, &length,
                              reason, reason_capacity);
    if (pem == NULL) return MAGNUS_TLS_PEM_FILE;

    magnus_tls_pem_passphrase(context, &passphrase_demanded, &passwd_cb,
                              &passwd_data);
    ERR_clear_error();
    bio = BIO_new_mem_buf(pem, (int) length);
    if (bio == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity, "out of memory");
        OPENSSL_cleanse(pem, length);
        free(pem);
        return MAGNUS_TLS_PEM_PARSE;
    }
    key = PEM_read_bio_PrivateKey(bio, NULL, passwd_cb, passwd_data);
    if (key == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "no PEM private key in file");
    } else if (SSL_CTX_use_PrivateKey(context, key) != 1) {
        /* cycle0231 RT-119: separate the one rejection an operator acts
         * on differently. SSL_CTX_use_PrivateKey() fails for a key that
         * is unusable AND for a key that is perfectly good but belongs
         * to a different certificate, and "rejected by the TLS context"
         * sent the operator to the wrong file -- it is the PAIRING that
         * is wrong, not either half. Asked of the certificate already
         * installed rather than read out of the error queue, so the
         * answer does not depend on which reason code this OpenSSL
         * version happens to push. A context with no certificate yet
         * (the key is loaded first on the QUIC path, src/magnus_quic.c)
         * cannot be asked, and keeps the generic cause. */
        X509 *installed = SSL_CTX_get0_certificate(context);
        if (installed != NULL && X509_check_private_key(installed, key) != 1) {
            magnus_tls_pem_set_reason(reason, reason_capacity,
                                      "private key does not match the "
                                      "certificate");
        } else {
            magnus_tls_pem_set_reason(reason, reason_capacity,
                                      "private key rejected by the TLS "
                                      "context");
        }
    } else {
        result = MAGNUS_TLS_PEM_OK;
    }
    /* The whole point of the refusing callback: an encrypted key is a
     * NAMED failure here instead of a terminal read that never
     * returns. */
    if (result != MAGNUS_TLS_PEM_OK && passphrase_demanded) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "private key is encrypted and magnus has "
                                  "no passphrase source");
        result = MAGNUS_TLS_PEM_ENCRYPTED;
    }
    EVP_PKEY_free(key);
    BIO_free(bio);
    /* Key material: wipe the plaintext copy this process made of it
     * rather than leaving it in a freed heap block. The BIO above only
     * ever read from this buffer, and it is freed first. */
    OPENSSL_cleanse(pem, length);
    free(pem);
    return result;
}

/* Mirrors SSL_CTX_load_verify_locations(context, path, NULL), whose
 * file half is X509_load_cert_crl_file(): PEM_X509_INFO_read_bio()
 * over the whole file, then X509_STORE_add_cert()/_add_crl() for every
 * object it yielded. A file that yields nothing is a failure here for
 * the same reason it is there (by_file_ctrl() treats a zero count as
 * one) -- a CA bundle that silently loaded no anchors would make
 * SSL_VERIFY_PEER reject every upstream instead. cycle0031 RT-118
 * finishes that thought: a file that yields only CRLs loads no anchors
 * either, so it is refused too (see the `anchors == 0` branch below).
 * Read under MAGNUS_TLS_PEM_BUNDLE_MAX, the bundle's own ceiling --
 * a CA bundle is the one TLS input that is legitimately large. */
int
magnus_tls_pem_load_verify_file(SSL_CTX *context, const char *path,
                                char *reason, size_t reason_capacity)
{
    pem_password_cb *passwd_cb;
    void *passwd_data;
    int passphrase_demanded = 0;
    char *pem;
    size_t length = 0;
    BIO *bio;
    STACK_OF(X509_INFO) *objects = NULL;
    X509_STORE *store;
    int result = MAGNUS_TLS_PEM_PARSE;
    int added = 0;
    int anchors = 0;
    int index;

    if (context == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity, "no TLS context");
        return MAGNUS_TLS_PEM_PARSE;
    }
    pem = magnus_tls_pem_read(path, MAGNUS_TLS_PEM_BUNDLE_MAX, &length,
                              reason, reason_capacity);
    if (pem == NULL) return MAGNUS_TLS_PEM_FILE;

    magnus_tls_pem_passphrase(context, &passphrase_demanded, &passwd_cb,
                              &passwd_data);
    ERR_clear_error();
    store = SSL_CTX_get_cert_store(context);
    bio = BIO_new_mem_buf(pem, (int) length);
    if (bio == NULL || store == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity, "out of memory");
        BIO_free(bio);
        free(pem);
        return MAGNUS_TLS_PEM_PARSE;
    }
    objects = PEM_X509_INFO_read_bio(bio, NULL, passwd_cb, passwd_data);
    if (objects == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "no PEM certificate or CRL in file");
        goto done;
    }
    for (index = 0; index < sk_X509_INFO_num(objects); index++) {
        X509_INFO *object = sk_X509_INFO_value(objects, index);
        if (object == NULL) continue;
        /* add_cert/add_crl take their own reference, so the stack is
         * still ours to pop_free() below. */
        if (object->x509 != NULL) {
            if (X509_STORE_add_cert(store, object->x509) != 1) {
                magnus_tls_pem_set_reason(reason, reason_capacity,
                                          "certificate rejected by the "
                                          "verify store");
                goto done;
            }
            added++;
            anchors++;
        }
        if (object->crl != NULL) {
            if (X509_STORE_add_crl(store, object->crl) != 1) {
                magnus_tls_pem_set_reason(reason, reason_capacity,
                                          "CRL rejected by the verify store");
                goto done;
            }
            added++;
        }
    }
    if (added == 0) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "no PEM certificate or CRL in file");
        goto done;
    }
    /* cycle0031 RT-118 residual risk 4: OpenSSL's own by_file_ctrl()
     * stops at "did this file yield any object at all", and a bundle of
     * nothing but CRLs clears that bar -- it is a non-empty, perfectly
     * well-formed file. It is also a verify store with no trust anchor
     * in it, so X509_verify_cert() can never build a path and
     * SSL_VERIFY_PEER (the default for upstream_tls_verify) rejects
     * every upstream connection the gateway makes. On the 2.62.0
     * baseline that configuration passed `magnusctl check`, started a
     * worker, and turned every proxied request into a 502: a complete
     * upstream outage, presented to the operator as an upstream fault,
     * caused by a CA file magnus had already said was acceptable.
     *
     * So the anchor is required and the CRLs are not: a bundle may
     * carry CRLs alongside its anchors (that is the whole reason
     * X509_load_cert_crl_file() reads both out of one file, and both
     * halves still reach the store above), it just may not consist of
     * them. Graded _PARSE rather than a grade of its own: the file was
     * read and parsed fine, it is the CONTENTS that cannot do the job,
     * which is the same class as "no certificate at all" one branch
     * up. */
    if (anchors == 0) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "no certificate anchor in CA bundle "
                                  "(CRL-only bundles verify nothing)");
        goto done;
    }
    ERR_clear_error();
    result = MAGNUS_TLS_PEM_OK;

done:
    if (result != MAGNUS_TLS_PEM_OK && passphrase_demanded) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "CA bundle holds an encrypted PEM object "
                                  "and magnus has no passphrase source");
        result = MAGNUS_TLS_PEM_ENCRYPTED;
    }
    if (objects != NULL) sk_X509_INFO_pop_free(objects, X509_INFO_free);
    BIO_free(bio);
    free(pem);
    return result;
}

int
magnus_tls_pem_configure_client_verify(SSL_CTX *context,
                                       const magnus_config_t *config,
                                       char *reason, size_t reason_capacity)
{
    if (context == NULL || config == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "no TLS context or config");
        return MAGNUS_TLS_PEM_PARSE;
    }
    if (!config->upstream_tls_verify) {
        /* The explicit operator opt-out (`upstream_tls_verify = off`)
         * is the only path to an unverifying client context. */
        SSL_CTX_set_verify(context, SSL_VERIFY_NONE, NULL);
        return MAGNUS_TLS_PEM_OK;
    }
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
    if (config->has_upstream_tls_ca_file)
        return magnus_tls_pem_load_verify_file(
            context, config->upstream_tls_ca_file, reason, reason_capacity);
    if (SSL_CTX_set_default_verify_paths(context) != 1) {
        magnus_tls_pem_set_reason(reason, reason_capacity,
                                  "system default CA store could not be "
                                  "loaded for upstream verification");
        return MAGNUS_TLS_PEM_PARSE;
    }
    return MAGNUS_TLS_PEM_OK;
}

bool
magnus_tls_pem_arm_hostname_verify(SSL *ssl, const char *hostname,
                                   bool verify)
{
    unsigned char address[sizeof(struct in6_addr)];

    if (ssl == NULL || hostname == NULL || hostname[0] == '\0')
        return false;
    if (inet_pton(AF_INET, hostname, address) == 1
        || inet_pton(AF_INET6, hostname, address) == 1) {
        /* IP literal: no SNI (RFC 6066 server_name is a DNS name);
         * verification is against the IP SAN instead. */
        if (!verify) return true;
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        if (param == NULL
            || X509_VERIFY_PARAM_set1_ip_asc(param, hostname) != 1)
            return false;
        return true;
    }
    if (SSL_set_tlsext_host_name(ssl, hostname) != 1) return false;
    if (!verify) return true;
    return SSL_set1_host(ssl, hostname) == 1;
}

/* ---- the config-time verdict (cycle0231 RT-119) --------------------
 *
 * See src/magnus_tls_pem.h for the fifteen measured `magnusctl check`
 * vs. worker divergences this closes, for why it is not OpenSSL in the
 * config parser, and for what it still cannot prove. */

bool
magnus_tls_pem_config_has_tls_upstream(const magnus_config_t *config)
{
    size_t index;

    if (config == NULL) return false;
    for (index = 0; index < config->upstream_count; index++) {
        if (config->upstreams[index].tls) return true;
    }
    return false;
}

bool
magnus_tls_pem_config_loads_ca_bundle(const magnus_config_t *config)
{
    /* The three conditions magnus_apply_config() applies in this order:
     * an upstream TLS context exists at all (some https:// upstream),
     * peer verification was not turned off, and a bundle was named.
     * Any one of them missing leaves the file unopened. */
    return config != NULL
        && magnus_tls_pem_config_has_tls_upstream(config)
        && config->upstream_tls_verify
        && config->has_upstream_tls_ca_file;
}

/* ---- the validity report (cycle0431 RT-120) ------------------------
 *
 * See src/magnus_tls_pem.h for the measured 2.64.0 baseline (an
 * expired and a not-yet-valid certificate each passing `magnusctl
 * check` with rc=0, starting a worker and serving HTTPS 200 while the
 * peer's own verification of that handshake returned 10 and 9), for
 * why this reports instead of refusing, and for why the CA bundle's
 * anchors are out of scope. */

/* "YYYY-MM-DD HH:MM:SS UTC" out of an ASN1_TIME, or false.
 *
 * ASN1_TIME_to_tm() is what does the work: it accepts both UTCTime and
 * GeneralizedTime, applies the RFC 5280 two-digit-year pivot, and
 * hands back a struct tm already in UTC -- so this never has to parse
 * the encoding itself and never touches localtime. strftime() is not
 * used because %Z on a hand-built tm is not portable; the literal
 * "UTC" is correct by construction here. */
static bool
magnus_tls_pem_render_time(const ASN1_TIME *when, char *out, size_t capacity)
{
    struct tm parts = {0};
    int year;
    int written = 0;

    if (when == NULL || out == NULL || capacity == 0) return false;
    memset(&parts, 0, sizeof(parts));
    if (ASN1_TIME_to_tm(when, &parts) != 1) return false;
    /* Range-checked rather than trusted, so the rendering below has a
     * provable 23-character bound (the compiler is asked to prove it:
     * -Wformat-truncation is an error in this tree) and so an
     * out-of-range field is reported as _UNKNOWN instead of as a
     * plausible-looking wrong date. ASN1 GeneralizedTime can carry a
     * year past 9999, which no caller here can render. */
    year = parts.tm_year + 1900;
    if (year < 0 || year > 9999) return false;
    if (parts.tm_mon < 0 || parts.tm_mon > 11) return false;
    if (parts.tm_mday < 1 || parts.tm_mday > 31) return false;
    if (parts.tm_hour < 0 || parts.tm_hour > 23) return false;
    if (parts.tm_min < 0 || parts.tm_min > 59) return false;
    if (parts.tm_sec < 0 || parts.tm_sec > 60) return false;
    /* RT-154: the snprintf() return value used to be dropped. It stays
     * an snprintf() -- unlike the plain "%s" copies elsewhere in this
     * file, this one has real conversions, so keeping it is what lets
     * the compiler's own -Wformat-truncation analysis (an error in this
     * tree) continue to see the 23-character bound the range checks
     * above establish. The new arm is unreachable for every caller
     * (all pass a 32-byte field) and fails closed into the function's
     * existing "unreadable" contract rather than returning a truncated
     * timestamp as if it were whole. */
    written = snprintf(out, capacity, "%04d-%02d-%02d %02d:%02d:%02d UTC",
                       year, parts.tm_mon + 1, parts.tm_mday, parts.tm_hour,
                       parts.tm_min, parts.tm_sec);
    if (written < 0 || (size_t) written >= capacity) {
        out[0] = '\0';
        return false;
    }
    return true;
}

/* Seconds from `from` to `to`, or false if either end is unreadable.
 *
 * ASN1_TIME_diff() returns the gap as (days, seconds) rather than one
 * number precisely so that a far-future notAfter cannot overflow; the
 * multiply below is done in long long and the day count is bounded by
 * the ASN1 year range (<= ~4 x 10^6 days), so 86400 * days stays ~12
 * orders of magnitude inside LLONG_MAX. */
static bool
magnus_tls_pem_time_gap(const ASN1_TIME *from, const ASN1_TIME *to,
                        long long *out_seconds)
{
    int days = 0;
    int seconds = 0;

    if (from == NULL || to == NULL) return false;
    if (ASN1_TIME_diff(&days, &seconds, from, to) != 1) return false;
    *out_seconds = (long long) days * 86400LL + (long long) seconds;
    return true;
}

/* Judges one certificate's window against `now` and, if it has
 * anything to say, appends a record to `report`.
 *
 * The classification itself is X509_cmp_time()'s, not arithmetic on
 * the rendered strings: it is the same comparison OpenSSL's own
 * path validation uses to produce X509_V_ERR_CERT_HAS_EXPIRED /
 * _CERT_NOT_YET_VALID, so what this reports is what a verifying peer
 * concludes about the very same bytes -- which is the whole point. The
 * day/second magnitudes are a separate, purely cosmetic pass. */
/* The subject rendered into a fixed buffer, or "(unnamed)" when
 * there is no subject at all (a certificate may carry an empty
 * subject and lean on subjectAltName). Identification only -- it is
 * operator-facing text and nothing parses it. Rendered through a
 * memory BIO with X509_NAME_print_ex() (RFC 2253 order, comma
 * separated) rather than the legacy one-line renderer. */
static void
magnus_tls_pem_describe_subject(X509 *certificate, char *out, size_t capacity)
{
    BIO *bio = NULL;
    char *subject = NULL;
    long subject_length = 0;

    if (out == NULL || capacity == 0) return;
    /* RT-154: plain capacity-carrying copies for the fixed label and
     * the rendered subject; truncation to the same byte, always
     * terminated -- identification text nothing parses. The subject
     * itself is rendered through the memory BIO below
     * (X509_NAME_print_ex, RFC 2253), not the legacy one-line
     * renderer. */
    magnus_strcopy_trunc(out, capacity, "(unnamed)");
    if (certificate == NULL) return;
    if (X509_get_subject_name(certificate) == NULL) return;
    bio = BIO_new(BIO_s_mem());
    if (bio == NULL) return;
    if (X509_NAME_print_ex(bio, X509_get_subject_name(certificate), 0,
                           XN_FLAG_RFC2253) < 0
        || BIO_flush(bio) != 1) {
        BIO_free(bio);
        return;
    }
    subject_length = BIO_get_mem_data(bio, &subject);
    if (subject != NULL && subject_length > 0)
        magnus_strcopy_bounded(out, capacity, subject,
                               (size_t) subject_length);
    BIO_free(bio);
}

/* Classifies a single certificate's validity window against `now` /
 * `reference` using OpenSSL's own X509_cmp_time() and the shared notice
 * rule (RT-120 / RT-151 / RT-172):
 *   - lifetime > MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS (30 days): EXPIRING
 *     when remaining <= 30 days (`*out_short_lived = false`).
 *   - 2 seconds <= lifetime <= 30 days: EXPIRING when remaining enters
 *     the final MAGNUS_TLS_PEM_SHORT_EXPIRY_NOTICE_PERCENT (20%) of the
 *     certificate's lifetime, floored at 1 second (`*out_short_lived =
 *     true`). Because the threshold is strictly less than the lifetime,
 *     newly issued short-lived certificates never warn at issuance.
 * Shared by both presented-chain judgement
 * (magnus_tls_pem_judge_certificate) and trust-store anchor judgement
 * (magnus_tls_pem_report_anchors, RT-151) so `magnusctl check` and the
 * running worker cannot drift into different grading rules. */
static void
magnus_tls_pem_classify_window(const ASN1_TIME *not_before,
                               const ASN1_TIME *not_after,
                               const ASN1_TIME *reference, time_t now,
                               magnus_tls_pem_validity_state_t *out_state,
                               long long *out_seconds,
                               bool *out_short_lived)
{
    int before_cmp = 0;
    int after_cmp = 0;
    long long gap = 0;
    long long span = 0;

    if (out_state == NULL || out_seconds == NULL) return;
    *out_state = MAGNUS_TLS_PEM_VALIDITY_OK;
    *out_seconds = 0;
    if (out_short_lived != NULL) *out_short_lived = false;

    if (not_before == NULL || not_after == NULL || reference == NULL) {
        *out_state = MAGNUS_TLS_PEM_VALIDITY_UNKNOWN;
        return;
    }

    /* X509_cmp_time() returns 0 on a time it cannot parse, and it
     * never returns 0 for a successful comparison (-1 or 1 only), so 0
     * is unambiguously "unreadable" here. */
    before_cmp = X509_cmp_time(not_before, &now);
    after_cmp = X509_cmp_time(not_after, &now);
    if (before_cmp == 0 || after_cmp == 0) {
        *out_state = MAGNUS_TLS_PEM_VALIDITY_UNKNOWN;
    } else if (after_cmp < 0) {
        /* notAfter is in the past: every verifying peer answers
         * X509_V_ERR_CERT_HAS_EXPIRED. */
        *out_state = MAGNUS_TLS_PEM_VALIDITY_EXPIRED;
        if (magnus_tls_pem_time_gap(not_after, reference, &gap) && gap > 0)
            *out_seconds = gap;
    } else if (before_cmp > 0) {
        /* notBefore is in the future -- the same rejection from the
         * other side (X509_V_ERR_CERT_NOT_YET_VALID), usually clock
         * skew between the issuing host and this one. */
        *out_state = MAGNUS_TLS_PEM_VALIDITY_NOT_YET_VALID;
        if (magnus_tls_pem_time_gap(reference, not_before, &gap) && gap > 0)
            *out_seconds = gap;
    } else {
        /* In force. Long-lived certificates (> 30d) use the fixed
         * MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS window; short-lived
         * certificates (2s .. 30d) use the final
         * MAGNUS_TLS_PEM_SHORT_EXPIRY_NOTICE_PERCENT (20%, floor 1s)
         * of their own lifetime so they warn before expiry without
         * warning from issuance (RT-172). */
        long long window =
            (long long) MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS * 86400LL;
        if (magnus_tls_pem_time_gap(reference, not_after, &gap)
            && magnus_tls_pem_time_gap(not_before, not_after, &span)
            && span > 0) {
            if (span > window) {
                if (gap <= window) {
                    *out_state = MAGNUS_TLS_PEM_VALIDITY_EXPIRING;
                    *out_seconds = gap > 0 ? gap : 0;
                }
            } else if (span >= 2) {
                long long short_window =
                    (span
                     * (long long) MAGNUS_TLS_PEM_SHORT_EXPIRY_NOTICE_PERCENT)
                    / 100LL;
                if (short_window < 1) short_window = 1;
                if (gap <= short_window) {
                    *out_state = MAGNUS_TLS_PEM_VALIDITY_EXPIRING;
                    *out_seconds = gap > 0 ? gap : 0;
                    if (out_short_lived != NULL) *out_short_lived = true;
                }
            }
        }
    }
}

static void
magnus_tls_pem_judge_certificate(X509 *certificate, size_t depth, time_t now,
                                 magnus_tls_pem_validity_report_t *report)
{
    const ASN1_TIME *not_before = NULL;
    const ASN1_TIME *not_after = NULL;
    ASN1_TIME *reference = NULL;
    magnus_tls_pem_validity_t record = {0};
    long long raw_remaining = 0;

    if (certificate == NULL || report == NULL) return;
    report->examined++;

    not_before = X509_get0_notBefore(certificate);
    not_after = X509_get0_notAfter(certificate);
    /* `now` as an ASN1_TIME, so every magnitude below comes out of
     * ASN1_TIME_diff() rather than out of time_t arithmetic on dates
     * ASN1 can express and time_t cannot. */
    reference = ASN1_TIME_set(NULL, now);
    if (reference == NULL) return;

    memset(&record, 0, sizeof(record));
    record.depth = depth;
    magnus_tls_pem_describe_subject(certificate, record.subject,
                                   sizeof(record.subject));
    /* RT-154: the two "(unreadable)" fallbacks were
     * snprintf(..., "%s", ...) with dropped return values; a plain
     * capacity-carrying copy of a 12-byte literal into a 32-byte field
     * is the same write with nothing left unchecked. */
    if (!magnus_tls_pem_render_time(not_before, record.not_before,
                                   sizeof(record.not_before)))
        magnus_strcopy_trunc(record.not_before, sizeof(record.not_before),
                             "(unreadable)");
    if (!magnus_tls_pem_render_time(not_after, record.not_after,
                                   sizeof(record.not_after)))
        magnus_strcopy_trunc(record.not_after, sizeof(record.not_after),
                             "(unreadable)");

    magnus_tls_pem_classify_window(not_before, not_after, reference, now,
                                   &record.state, &record.seconds,
                                   &record.short_lived_notice);

    /* cycle1231 RT-123 / RT-172: the chain's effective countdown,
     * tracked for EVERY examined certificate and not just the flagged
     * ones. At the exact second `now == notAfter`, OpenSSL's
     * X509_cmp_time() already classifies the cert as EXPIRED while the
     * whole-second gap is 0; clamp `remaining_seconds` to -1 in that
     * second while preserving the exact `not_after_epoch = now + 0` so
     * `expired > 0` and `seconds_remaining < 0` agree immediately. */
    if (magnus_tls_pem_time_gap(reference, not_after, &raw_remaining)) {
        long long effective_remaining = raw_remaining;
        if (record.state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED
            && effective_remaining == 0)
            effective_remaining = -1;
        if (!report->remaining_known
            || effective_remaining < report->remaining_seconds) {
            report->remaining_known = true;
            report->remaining_seconds = effective_remaining;
            report->not_after_epoch = (long long) now + raw_remaining;
        }
    }

    ASN1_STRING_free(reference);

    /* The report carries only what needs saying. */
    if (record.state == MAGNUS_TLS_PEM_VALIDITY_OK) return;
    report->flagged++;
    if (report->stored < MAGNUS_TLS_PEM_VALIDITY_MAX)
        report->certs[report->stored++] = record;
}

/* Reads the dates of every certificate the loaded context will
 * PRESENT, leaf first.
 *
 * The certificates come back out of the SSL_CTX the material pass just
 * filled, never from a second read of the path: SSL_CTX_get0_*() hand
 * back borrowed pointers into the context's own copy, so the dates
 * reported are provably those of the bytes that passed. Nothing is
 * freed here -- SSL_CTX_free() owns all of it.
 *
 * Non-static since cycle1231 RT-123, so the running worker re-asks the
 * same question on its own cadence against its LIVE context -- same
 * borrowed-pointer read, same grading rules, no second opinion. The
 * contract for that caller is in src/magnus_tls_pem.h. */
void
magnus_tls_pem_report_validity(SSL_CTX *context,
                               magnus_tls_pem_validity_report_t *report)
{
    STACK_OF(X509) *chain = NULL;
    time_t now;
    int index;

    if (report == NULL) return;
    /* Zeroed here as well as by magnus_tls_pem_check_config() (which
     * has to do it before anything can fail) so that the worker's own
     * periodic caller -- which passes a report straight in, with no
     * material pass in front of it -- gets the same "nothing was
     * looked at" answer from a NULL or certificate-less context rather
     * than last scan's numbers (cycle1231 RT-123). */
    memset(report, 0, sizeof(*report));
    if (context == NULL) return;
    /* The ONE wall-clock read in the validity path, and the reason
     * this function lives in this file rather than in src/magnus.c:
     * see the RT-123 block in src/magnus_tls_pem.h. A window is a date;
     * the cadence that decides how often to ask is a duration and stays
     * on the caller's monotonic clock. */
    now = time(NULL);
    magnus_tls_pem_judge_certificate(SSL_CTX_get0_certificate(context), 0, now,
                                    report);
    if (SSL_CTX_get0_chain_certs(context, &chain) != 1 || chain == NULL)
        return;
    for (index = 0; index < sk_X509_num(chain); index++) {
        magnus_tls_pem_judge_certificate(sk_X509_value(chain, index),
                                        (size_t) index + 1, now, report);
    }
}

/* Copies identifying metadata of a representative trust anchor into
 * `report` for operator-facing diagnostics. */
static void
magnus_tls_pem_describe_anchor(X509 *anchor, long long seconds,
                               magnus_tls_pem_anchor_report_t *report)
{
    const ASN1_TIME *not_before = X509_get0_notBefore(anchor);
    const ASN1_TIME *not_after = X509_get0_notAfter(anchor);

    magnus_tls_pem_describe_subject(anchor, report->subject,
                                    sizeof(report->subject));
    /* RT-154: the two "(unreadable)" fallbacks were
     * snprintf(..., "%s", ...) with dropped return values; a plain
     * capacity-carrying copy of a 12-byte literal into a 32-byte field
     * is the same write with nothing left unchecked. */
    if (!magnus_tls_pem_render_time(not_before, report->not_before,
                                    sizeof(report->not_before)))
        magnus_strcopy_trunc(report->not_before, sizeof(report->not_before),
                             "(unreadable)");
    if (!magnus_tls_pem_render_time(not_after, report->not_after,
                                    sizeof(report->not_after)))
        magnus_strcopy_trunc(report->not_after, sizeof(report->not_after),
                             "(unreadable)");
    report->seconds = seconds > 0 ? seconds : 0;
}

/* Full trust-store anchor validity judgement (RT-151), shared by both
 * `magnusctl check` (inside magnus_tls_pem_check_config) and the
 * running worker's periodic TLS validity sweep.
 *
 * A trust store is an OR of anchors rather than an AND of a chain: a
 * cross-signed bundle carrying retired expired roots alongside live
 * anchors is healthy and reports MAGNUS_TLS_PEM_VALIDITY_OK (silent).
 * The bundle is flagged only when:
 *   - ZERO anchors are currently in force (all expired, all not yet
 *     valid, a mix of both, or all unreadable), in which case
 *     SSL_VERIFY_PEER rejects every verified https:// upstream, OR
 *   - EVERY currently in-force anchor is inside the notice window under
 *     RT-120's span gate (EXPIRING), meaning no non-expiring anchor
 *     remains to keep verification alive past that horizon.
 *
 * Effective countdown (`remaining_seconds` / `not_after_epoch`) is the
 * MAXIMUM (latest) notAfter across anchors, because the trust store
 * stays usable until the last anchor expires. */
void
magnus_tls_pem_report_anchors(SSL_CTX *context,
                              magnus_tls_pem_anchor_report_t *report)
{
    STACK_OF(X509_OBJECT) *objects = NULL;
    X509_STORE *store = NULL;
    ASN1_TIME *reference = NULL;
    time_t now = 0;
    int index = 0;
    X509 *best_usable = NULL;
    long long best_usable_rem = 0;
    bool have_usable_rem = false;
    bool best_usable_short_lived = false;
    X509 *latest_expired = NULL;
    long long latest_expired_age = 0;
    bool have_expired_age = false;
    X509 *earliest_nyv = NULL;
    long long earliest_nyv_wait = 0;
    bool have_nyv_wait = false;
    X509 *first_unknown = NULL;

    if (report == NULL) return;
    memset(report, 0, sizeof(*report));
    if (context == NULL) return;
    store = SSL_CTX_get_cert_store(context);
    if (store == NULL) return;
    objects = X509_STORE_get0_objects(store);
    if (objects == NULL) return;
    now = time(NULL);
    reference = ASN1_TIME_set(NULL, now);
    if (reference == NULL) return;

    for (index = 0; index < sk_X509_OBJECT_num(objects); index++) {
        X509 *anchor = X509_OBJECT_get0_X509(sk_X509_OBJECT_value(objects,
                                                                  index));
        const ASN1_TIME *not_before = NULL;
        const ASN1_TIME *not_after = NULL;
        magnus_tls_pem_validity_state_t anchor_state =
            MAGNUS_TLS_PEM_VALIDITY_OK;
        long long anchor_seconds = 0;
        bool anchor_short_lived = false;
        long long raw_remaining = 0;

        if (anchor == NULL) continue;
        report->total++;
        not_before = X509_get0_notBefore(anchor);
        not_after = X509_get0_notAfter(anchor);

        magnus_tls_pem_classify_window(not_before, not_after, reference, now,
                                       &anchor_state, &anchor_seconds,
                                       &anchor_short_lived);

        /* Effective trust-store countdown: latest notAfter across all
         * anchors with a readable notAfter (RT-172: clamp 0 -> -1 when
         * the anchor is already EXPIRED at now == notAfter while
         * keeping not_after_epoch exact). */
        if (magnus_tls_pem_time_gap(reference, not_after, &raw_remaining)) {
            long long effective_remaining = raw_remaining;
            if (anchor_state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED
                && effective_remaining == 0)
                effective_remaining = -1;
            if (!report->remaining_known
                || effective_remaining > report->remaining_seconds) {
                report->remaining_known = true;
                report->remaining_seconds = effective_remaining;
                report->not_after_epoch = (long long) now + raw_remaining;
            }
        }

        switch (anchor_state) {
        case MAGNUS_TLS_PEM_VALIDITY_EXPIRED:
            report->expired++;
            if (!have_expired_age || anchor_seconds < latest_expired_age) {
                have_expired_age = true;
                latest_expired_age = anchor_seconds;
                latest_expired = anchor;
            }
            break;
        case MAGNUS_TLS_PEM_VALIDITY_NOT_YET_VALID:
            report->not_yet_valid++;
            if (!have_nyv_wait || anchor_seconds < earliest_nyv_wait) {
                have_nyv_wait = true;
                earliest_nyv_wait = anchor_seconds;
                earliest_nyv = anchor;
            }
            break;
        case MAGNUS_TLS_PEM_VALIDITY_UNKNOWN:
            report->unknown++;
            if (first_unknown == NULL) first_unknown = anchor;
            break;
        case MAGNUS_TLS_PEM_VALIDITY_EXPIRING:
            report->expiring++;
            /* fall through -- still currently usable */
        case MAGNUS_TLS_PEM_VALIDITY_OK:
            report->usable++;
            if (magnus_tls_pem_time_gap(reference, not_after, &raw_remaining)
                && (!have_usable_rem || raw_remaining > best_usable_rem)) {
                have_usable_rem = true;
                best_usable_rem = raw_remaining;
                best_usable = anchor;
                best_usable_short_lived = anchor_short_lived;
            }
            break;
        default:
            break;
        }
    }
    ASN1_STRING_free(reference);

    if (report->total == 0) {
        report->state = MAGNUS_TLS_PEM_VALIDITY_OK;
        return;
    }
    if (report->usable == 0) {
        if (report->expired > 0) {
            report->state = MAGNUS_TLS_PEM_VALIDITY_EXPIRED;
            if (latest_expired != NULL)
                magnus_tls_pem_describe_anchor(latest_expired,
                                               latest_expired_age, report);
        } else if (report->not_yet_valid > 0) {
            report->state = MAGNUS_TLS_PEM_VALIDITY_NOT_YET_VALID;
            if (earliest_nyv != NULL)
                magnus_tls_pem_describe_anchor(earliest_nyv,
                                               earliest_nyv_wait, report);
        } else {
            report->state = MAGNUS_TLS_PEM_VALIDITY_UNKNOWN;
            if (first_unknown != NULL)
                magnus_tls_pem_describe_anchor(first_unknown, 0, report);
        }
    } else if (report->expiring == report->usable) {
        report->state = MAGNUS_TLS_PEM_VALIDITY_EXPIRING;
        report->short_lived_notice = best_usable_short_lived;
        if (best_usable != NULL)
            magnus_tls_pem_describe_anchor(best_usable, best_usable_rem,
                                           report);
    } else {
        report->state = MAGNUS_TLS_PEM_VALIDITY_OK;
        if (best_usable != NULL)
            magnus_tls_pem_describe_anchor(best_usable, 0, report);
    }
}

/* Backwards-compatible two-number wrapper over
 * magnus_tls_pem_report_anchors() (cycle1231 RT-123 / RT-151). */
void
magnus_tls_pem_count_anchors(SSL_CTX *context, size_t *out_total,
                             size_t *out_expired)
{
    magnus_tls_pem_anchor_report_t report;

    magnus_tls_pem_report_anchors(context, &report);
    if (out_total != NULL) *out_total = report.total;
    if (out_expired != NULL) *out_expired = report.expired;
}

/* See src/magnus_tls_pem.h. The body is cycle0431 RT-120's own
 * magnusctl_render_duration() verbatim, moved here unchanged when the
 * worker became the second caller (cycle1231 RT-123) -- so every
 * duration RT-120's pentest cases pin is still rendered by the same
 * arithmetic. */
void
magnus_tls_pem_render_duration(long long seconds, char *out, size_t capacity)
{
    long long days;
    long long hours;
    long long minutes;

    if (out == NULL || capacity == 0) return;
    if (seconds < 0) seconds = 0;
    days = seconds / 86400;
    hours = (seconds % 86400) / 3600;
    minutes = (seconds % 3600) / 60;
    /* RT-154: three snprintf() calls with dropped return values. The
     * destination capacity is a runtime parameter here, so there is no
     * compile-time truncation analysis to preserve; this is purely
     * cosmetic operator-facing text where a short buffer getting a
     * prefix is the intended outcome, which is exactly
     * magnus_strfmt_trunc()'s contract (it checks the vsnprintf()
     * result itself). */
    if (days > 0)
        magnus_strfmt_trunc(out, capacity, "%lldd %lldh %lldm", days, hours,
                            minutes);
    else if (hours > 0)
        magnus_strfmt_trunc(out, capacity, "%lldh %lldm", hours, minutes);
    else
        magnus_strfmt_trunc(out, capacity, "%lldm %llds", minutes,
                            seconds % 60);
}

/* Prefixes the loader's own cause with the config key it came from, so
 * one `magnusctl check` line names which of three paths is at fault. */
static void
magnus_tls_pem_blame(char *reason, size_t reason_capacity, const char *key,
                     const char *cause)
{
    /* RT-154: as in magnus_tls_pem_format_remaining() -- a dropped
     * snprintf() return on a caller-supplied buffer whose capacity is a
     * runtime value, replaced by the checked, truncating formatter. The
     * NULL/zero-capacity guard moved into the helper. */
    magnus_strfmt_trunc(reason, reason_capacity, "%s: %s", key, cause);
}

int
magnus_tls_pem_check_config(const magnus_config_t *config, char *reason,
                            size_t reason_capacity,
                            magnus_tls_pem_validity_report_t *report)
{
    /* Wide enough for every reason string the three loaders above set;
     * the blame prefix is added on the way out, into the caller's own
     * buffer. */
    char cause[160];
    SSL_CTX *context;
    int result;

    /* Zeroed before anything can fail, so every return path leaves the
     * caller a readable report (cycle0431 RT-120). */
    if (report != NULL) memset(report, 0, sizeof(*report));

    if (config == NULL) {
        magnus_tls_pem_set_reason(reason, reason_capacity, "no config");
        return MAGNUS_TLS_PEM_PARSE;
    }

    if (config->has_tls) {
        /* The same kind of context and the same protocol floor
         * magnus_apply_config() builds, because a floor OpenSSL cannot
         * satisfy with this material is itself a reason a worker would
         * refuse it. Thrown away afterwards: nothing here serves. */
        context = SSL_CTX_new(TLS_server_method());
        if (context != NULL)
            SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
        if (context == NULL
            || SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION) != 1) {
            if (context != NULL) SSL_CTX_free(context);
            ERR_clear_error();
            magnus_tls_pem_set_reason(reason, reason_capacity,
                                      "tls_cert/tls_key: no TLS context "
                                      "could be built to load them into");
            return MAGNUS_TLS_PEM_PARSE;
        }
        cause[0] = '\0';
        result = magnus_tls_pem_use_certificate_chain(context,
                                                     config->tls_cert, cause,
                                                     sizeof(cause));
        if (result != MAGNUS_TLS_PEM_OK) {
            magnus_tls_pem_blame(reason, reason_capacity, "tls_cert", cause);
            SSL_CTX_free(context);
            ERR_clear_error();
            return result;
        }
        /* The chain is in the context now, so its validity dates are
         * readable from the very bytes that just passed -- and read
         * HERE, before the key, so that a mismatched or encrypted key
         * does not hide an expired certificate behind its own
         * refusal (cycle0431 RT-120). */
        magnus_tls_pem_report_validity(context, report);
        cause[0] = '\0';
        result = magnus_tls_pem_use_private_key(context, config->tls_key,
                                               cause, sizeof(cause));
        if (result != MAGNUS_TLS_PEM_OK) {
            magnus_tls_pem_blame(reason, reason_capacity, "tls_key", cause);
            SSL_CTX_free(context);
            ERR_clear_error();
            return result;
        }
        /* The worker's own last gate on the pair, and the one failure
         * here that no loader reports: two files that are each
         * perfectly valid and simply do not belong together. Measured
         * on the 2.63.0 baseline as its own `check`/worker divergence
         * (RT-119 A row S11), and worth its own sentence because
         * "unusable certificate" sends an operator to the wrong file. */
        if (SSL_CTX_check_private_key(context) != 1) {
            magnus_tls_pem_set_reason(reason, reason_capacity,
                                      "tls_cert/tls_key: the certificate and "
                                      "the private key do not match");
            SSL_CTX_free(context);
            ERR_clear_error();
            return MAGNUS_TLS_PEM_PARSE;
        }
        SSL_CTX_free(context);
    }

    if (magnus_tls_pem_config_loads_ca_bundle(config)) {
        context = SSL_CTX_new(TLS_client_method());
        if (context != NULL)
            SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
        if (context == NULL
            || SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION) != 1) {
            if (context != NULL) SSL_CTX_free(context);
            ERR_clear_error();
            magnus_tls_pem_set_reason(reason, reason_capacity,
                                      "upstream_tls_ca_file: no TLS context "
                                      "could be built to load it into");
            return MAGNUS_TLS_PEM_PARSE;
        }
        cause[0] = '\0';
        result = magnus_tls_pem_load_verify_file(context,
                                                config->upstream_tls_ca_file,
                                                cause, sizeof(cause));
        if (result == MAGNUS_TLS_PEM_OK && report != NULL) {
            /* RT-151: judge the trust store from the very SSL_CTX just
             * loaded -- no second read of upstream_tls_ca_file -- using
             * the identical implementation the running worker calls. */
            magnus_tls_pem_report_anchors(context, &report->anchors);
        }
        SSL_CTX_free(context);
        if (result != MAGNUS_TLS_PEM_OK) {
            magnus_tls_pem_blame(reason, reason_capacity,
                                 "upstream_tls_ca_file", cause);
            ERR_clear_error();
            return result;
        }
    }

    /* A successful load can still leave entries behind (the chain
     * reader ends on PEM_R_NO_START_LINE by design). Clearing them
     * keeps a later ERR_print_errors_fp() at the call site from
     * reporting this check's own end-of-file as somebody else's
     * failure. */
    ERR_clear_error();
    return MAGNUS_TLS_PEM_OK;
}
