/* Unit coverage for src/magnus_tls_pem.c (cycle2231 RT-117).
 *
 * The three functions under test replace the three OpenSSL *_file()
 * loaders this tree used to name its certificate, chain, key and CA
 * bundle to. The point of the replacement is that the bytes are read
 * ONCE, finitely, from an fd this tree opened with O_NONBLOCK and
 * fstat()ed itself -- so there is no stat/open window for anyone to
 * swap a FIFO into -- and the point of THIS file is that nothing else
 * about the load changed. Every positive case below therefore asserts
 * PARITY against the OpenSSL loader it replaced, built from the same
 * bytes into a second SSL_CTX and compared in DER:
 *
 *   - the leaf is the leaf (not the first CA in the file),
 *   - the chain is the rest of the file IN FILE ORDER, same length,
 *   - the key installs and SSL_CTX_check_private_key() still pairs,
 *   - the CA bundle lands in the verify store, cert for cert.
 *
 * The test binary is allowed to call the *_file() loaders for that
 * comparison; the Makefile's RT-117 guard forbids them under src/ only.
 *
 * The negative cases pin the failure CLASSES the call sites
 * distinguish: MAGNUS_TLS_PEM_FILE (could not be read as a finite
 * regular file -- reported to the operator as a path problem, OpenSSL's
 * error queue untouched), MAGNUS_TLS_PEM_PARSE (read fine, OpenSSL
 * refused the contents -- the error queue holds the detail the call
 * sites print, exactly as it did before) and, from cycle0031 RT-118,
 * MAGNUS_TLS_PEM_ENCRYPTED (read fine, it is PEM, and it is locked).
 *
 * Sections G, H and I are RT-118's own:
 *
 *   G. an encrypted private key is refused as _ENCRYPTED in both PEM
 *      spellings, with no passphrase callback of any kind consulted
 *      except the refusal -- and a context that DOES install a
 *      passphrase callback still loads the same key, so fail-closed is
 *      the default rather than a wall.
 *   H. a CA bundle must carry a certificate anchor; CRLs alongside
 *      anchors are still accepted and both halves still reach the
 *      store.
 *   I. the ceilings: certificate/key at MAGNUS_TLS_PEM_MATERIAL_MAX, CA
 *      bundle at MAGNUS_TLS_PEM_BUNDLE_MAX, each exact-boundary-accept
 *      and one-byte-over-refuse, and a bundle between the two ceilings
 *      loading fine -- which is what "separated from the config
 *      ceiling" actually means.
 *
 * Section I is cycle0231 RT-119's: magnus_tls_pem_check_config(), the
 * config-time verdict `magnusctl check` reaches through these same
 * loaders. It pins the three things that make it worth having -- it
 * refuses what the worker refuses, it accepts what the worker accepts
 * (including a CA bundle the worker never opens, which is the failure
 * mode of a check that is too eager), and the reason it reports names
 * the config key at fault.
 *
 * Section J is cycle0431 RT-120's: the validity report that same call
 * now fills. It pins what the report SAYS (expired, not yet valid,
 * expiring inside the notice window, each with the absolute dates and
 * the distance from now, per certificate in the presented chain and
 * named by depth) and, just as deliberately, what it stays SILENT
 * about -- a healthy long-lived certificate, and a short-lived one
 * that is close to notAfter but whose whole lifetime is shorter than
 * the notice window, because a notice that fires from issuance to
 * expiry on every run is what teaches an operator to skip warnings.
 * Throughout J the return value stays MAGNUS_TLS_PEM_OK: an expired
 * certificate is something the worker serves, so `check` reports it
 * and does not refuse it.
 *
 * Section K is cycle1231 RT-123's: the same judgement, re-asked by the
 * RUNNING WORKER against its live SSL_CTX. It pins the parity between
 * the two judges field for field (one implementation, so they cannot
 * drift), the countdown the report now carries for a HEALTHY chain as
 * well as a broken one -- deliberately outside RT-120's span gate,
 * because a measurement is not a notice -- and the CA-bundle anchor
 * count, which answers RT-120's second recorded gap as two numbers and
 * never as a warning line. */
#include "magnus_tls_pem.h"
#include "magnus_config.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static int cleanup_failed = 0;

static void
check_cleanup(int result, const char *operation)
{
    if (result != 0) {
        perror(operation);
        cleanup_failed = 1;
    }
}

static char scratch_dir[] = "/tmp/magnus-tls-pem-XXXXXX";

static char *
path_in_scratch(const char *name)
{
    char *path = NULL;
    int length = 0;
    assert(name != NULL);
    if (name == NULL) abort();
    if (name == NULL) name = "";
    path = malloc(512);
    assert(path != NULL);
    if (path == NULL) abort();
    if (path == NULL) abort();
    length = snprintf(path, 512, "%s/%s", scratch_dir, name);
    assert(length >= 0 && length < 512);
    if (length < 0 || length >= 512) path[0] = '\0';
    return path;
}

/* open(2)+fdopen(3), not fopen(3): the fd is O_CLOEXEC from birth
 * and the creation mode is explicit at the call that creates it. */
static FILE *
open_write_file(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    FILE *file = NULL;
    if (fd < 0) return NULL;
    file = fdopen(fd, "wb");
    if (file == NULL) check_cleanup(close(fd), "close(fd)");
    return file;
}

static void
write_bytes(const char *path, const void *data, size_t length)
{
    FILE *file = NULL;
    assert(path != NULL && (data != NULL || length == 0));
    if (path == NULL || (data == NULL && length > 0)) return;
    file = open_write_file(path);
    assert(file != NULL);
    if (file == NULL) abort();
    if (file == NULL) return;
    if (length > 0) assert(fwrite(data, 1, length, file) == length);
    assert(fclose(file) == 0);
}

static void
write_text(const char *path, const char *text)
{
    assert(path != NULL && text != NULL);
    if (path == NULL || text == NULL) return;
    write_bytes(path, text, strlen(text));
}

/* --- a small certificate factory ---------------------------------- */

static long next_serial = 1000;

static EVP_PKEY *
make_key(void)
{
    EVP_PKEY *key = EVP_EC_gen("prime256v1");
    assert(key != NULL);
    if (key == NULL) abort();
    if (key == NULL) abort();
    return key;
}

/* Self-signed when `issuer_cert` is NULL. */
static X509 *
make_cert(const char *common_name, EVP_PKEY *subject_key, X509 *issuer_cert,
          EVP_PKEY *issuer_key, bool is_ca)
{
    X509 *cert = X509_new();
    X509_NAME *subject = X509_NAME_new();
    X509_EXTENSION *extension;

    assert(common_name != NULL && subject_key != NULL
           && issuer_key != NULL);
    if (common_name == NULL || subject_key == NULL || issuer_key == NULL)
        abort();
    assert(cert != NULL && subject != NULL);
    if (cert == NULL || subject == NULL) abort();
    assert(X509_set_version(cert, 2) == 1);
    assert(ASN1_INTEGER_set(X509_get_serialNumber(cert), next_serial++) == 1);
    assert(X509_gmtime_adj(X509_getm_notBefore(cert), 0) != NULL);
    assert(X509_gmtime_adj(X509_getm_notAfter(cert), 86400) != NULL);
    assert(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                      (const unsigned char *) common_name,
                                      -1, -1, 0) == 1);
    assert(X509_set_subject_name(cert, subject) == 1);
    assert(X509_set_issuer_name(cert, issuer_cert != NULL
                                      ? X509_get_subject_name(issuer_cert)
                                      : subject) == 1);
    assert(X509_set_pubkey(cert, subject_key) == 1);
    extension = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                                    is_ca ? "critical,CA:TRUE"
                                          : "critical,CA:FALSE");
    assert(extension != NULL);
    if (extension == NULL) abort();
    if (extension == NULL) abort();
    assert(X509_add_ext(cert, extension, -1) == 1);
    X509_EXTENSION_free(extension);
    assert(X509_sign(cert, issuer_key, EVP_sha256()) > 0);
    X509_NAME_free(subject);
    return cert;
}

/* Section J's factory: the same certificate, with notBefore/notAfter
 * placed by hand relative to now. Offsets are seconds; negative is in
 * the past. Self-signed when `issuer_cert` is NULL. */
static X509 *
make_cert_window(const char *common_name, EVP_PKEY *subject_key,
                 X509 *issuer_cert, EVP_PKEY *issuer_key, bool is_ca,
                 long before_offset, long after_offset)
{
    X509 *cert = X509_new();
    X509_NAME *subject = X509_NAME_new();
    X509_EXTENSION *extension;

    assert(common_name != NULL && subject_key != NULL
           && issuer_key != NULL);
    if (common_name == NULL || subject_key == NULL || issuer_key == NULL)
        abort();
    assert(cert != NULL && subject != NULL);
    if (cert == NULL || subject == NULL) abort();
    assert(X509_set_version(cert, 2) == 1);
    assert(ASN1_INTEGER_set(X509_get_serialNumber(cert), next_serial++) == 1);
    assert(X509_gmtime_adj(X509_getm_notBefore(cert), before_offset) != NULL);
    assert(X509_gmtime_adj(X509_getm_notAfter(cert), after_offset) != NULL);
    assert(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                      (const unsigned char *) common_name,
                                      -1, -1, 0) == 1);
    assert(X509_set_subject_name(cert, subject) == 1);
    assert(X509_set_issuer_name(cert, issuer_cert != NULL
                                      ? X509_get_subject_name(issuer_cert)
                                      : subject) == 1);
    assert(X509_set_pubkey(cert, subject_key) == 1);
    extension = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                                    is_ca ? "critical,CA:TRUE"
                                          : "critical,CA:FALSE");
    assert(extension != NULL);
    if (extension == NULL) abort();
    if (extension == NULL) abort();
    assert(X509_add_ext(cert, extension, -1) == 1);
    X509_EXTENSION_free(extension);
    assert(X509_sign(cert, issuer_key, EVP_sha256()) > 0);
    X509_NAME_free(subject);
    return cert;
}

static char *
pem_of_cert(X509 *cert)
{
    assert(cert != NULL);
    if (cert == NULL) abort();
    if (cert == NULL) abort();
    BIO *bio = BIO_new(BIO_s_mem());
    char *data = NULL;
    long length;
    char *out;

    assert(bio != NULL);
    if (bio == NULL) abort();
    if (bio == NULL) abort();
    assert(PEM_write_bio_X509(bio, cert) == 1);
    length = BIO_get_mem_data(bio, &data);
    assert(length > 0 && data != NULL);
    if (length <= 0 || data == NULL) abort();
    out = malloc((size_t) length + 1);
    assert(out != NULL);
    if (out == NULL) abort();
    if (out == NULL) abort();
    memcpy(out, data, (size_t) length);
    out[length] = '\0';
    BIO_free(bio);
    return out;
}

static char *
pem_of_key(EVP_PKEY *key)
{
    assert(key != NULL);
    if (key == NULL) abort();
    if (key == NULL) abort();
    BIO *bio = BIO_new(BIO_s_mem());
    char *data = NULL;
    long length;
    char *out;

    assert(bio != NULL);
    if (bio == NULL) abort();
    if (bio == NULL) abort();
    assert(PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL) == 1);
    length = BIO_get_mem_data(bio, &data);
    assert(length > 0 && data != NULL);
    if (length <= 0 || data == NULL) abort();
    out = malloc((size_t) length + 1);
    assert(out != NULL);
    if (out == NULL) abort();
    if (out == NULL) abort();
    memcpy(out, data, (size_t) length);
    out[length] = '\0';
    BIO_free(bio);
    return out;
}

/* cycle0031 RT-118. Both PEM spellings an encrypted key comes in:
 *
 *   PKCS#8      "-----BEGIN ENCRYPTED PRIVATE KEY-----", the modern
 *               form `openssl pkcs8 -topk8` writes, where the cipher
 *               lives in the ASN.1 and the PEM has no extra headers.
 *   traditional "-----BEGIN EC PRIVATE KEY-----" plus the RFC 1421
 *               "Proc-Type: 4,ENCRYPTED" / "DEK-Info:" header pair,
 *               which `openssl ec -aes256` still writes by default.
 *
 * They go down different OpenSSL code paths (the decoder's own
 * passphrase plumbing vs. PEM_do_header()), so both have to be refused,
 * and the test below checks the PEM text really does have the shape it
 * is named for before trusting the result. */
static char *
pem_of_key_encrypted(EVP_PKEY *key, const char *passphrase, bool traditional)
{
    assert(key != NULL && passphrase != NULL);
    if (key == NULL || passphrase == NULL) abort();
    BIO *bio = BIO_new(BIO_s_mem());
    char *data = NULL;
    long length;
    char *out;
    int written;

    assert(bio != NULL);
    if (bio == NULL) abort();
    if (bio == NULL) abort();
    if (traditional)
        written = PEM_write_bio_PrivateKey_traditional(
            bio, key, EVP_aes_256_cbc(), NULL, 0, NULL,
            (void *) (uintptr_t) passphrase);
    else
        written = PEM_write_bio_PrivateKey(
            bio, key, EVP_aes_256_cbc(), NULL, 0, NULL,
            (void *) (uintptr_t) passphrase);
    assert(written == 1);
    length = BIO_get_mem_data(bio, &data);
    assert(length > 0 && data != NULL);
    if (length <= 0 || data == NULL) abort();
    out = malloc((size_t) length + 1);
    assert(out != NULL);
    if (out == NULL) abort();
    if (out == NULL) abort();
    memcpy(out, data, (size_t) length);
    out[length] = '\0';
    BIO_free(bio);
    return out;
}

/* An empty CRL issued by `issuer_cert`: enough to be a real
 * X509_CRL object in a bundle, which is all section H needs. */
static X509_CRL *
make_crl(X509 *issuer_cert, EVP_PKEY *issuer_key)
{
    assert(issuer_cert != NULL && issuer_key != NULL);
    if (issuer_cert == NULL || issuer_key == NULL) abort();
    X509_CRL *crl = X509_CRL_new();
    ASN1_TIME *now = ASN1_TIME_set(NULL, time(NULL));
    ASN1_TIME *later = ASN1_TIME_adj(NULL, time(NULL), 1, 0);

    assert(crl != NULL && now != NULL && later != NULL);
    if (crl == NULL || now == NULL || later == NULL) abort();
    assert(X509_CRL_set_version(crl, 1) == 1);
    assert(X509_CRL_set_issuer_name(crl, X509_get_subject_name(issuer_cert))
           == 1);
    assert(X509_CRL_set1_lastUpdate(crl, now) == 1);
    assert(X509_CRL_set1_nextUpdate(crl, later) == 1);
    assert(X509_CRL_sign(crl, issuer_key, EVP_sha256()) > 0);
    ASN1_TIME_free(now);
    ASN1_TIME_free(later);
    return crl;
}

static char *
pem_of_crl(X509_CRL *crl)
{
    assert(crl != NULL);
    if (crl == NULL) abort();
    if (crl == NULL) abort();
    BIO *bio = BIO_new(BIO_s_mem());
    char *data = NULL;
    long length;
    char *out;

    assert(bio != NULL);
    if (bio == NULL) abort();
    if (bio == NULL) abort();
    assert(PEM_write_bio_X509_CRL(bio, crl) == 1);
    length = BIO_get_mem_data(bio, &data);
    assert(length > 0 && data != NULL);
    if (length <= 0 || data == NULL) abort();
    out = malloc((size_t) length + 1);
    assert(out != NULL);
    if (out == NULL) abort();
    if (out == NULL) abort();
    memcpy(out, data, (size_t) length);
    out[length] = '\0';
    BIO_free(bio);
    return out;
}

/* The passphrase callback section G installs to show that the refusal
 * is a DEFAULT and not a wall: with a real source of the passphrase
 * wired onto the SSL_CTX, magnus_tls_pem_use_private_key() loads the
 * very same encrypted key. Mirrors what a future config/file/agent
 * passphrase source would install. */
static int
supply_passphrase(char *buffer, int size, int rwflag, void *userdata)
{
    const char *passphrase = (const char *) userdata;
    size_t passphrase_length = 0;
    int length = 0;

    (void) rwflag;
    if (buffer == NULL || passphrase == NULL || size <= 0) return 0;
    passphrase_length = strlen(passphrase);
    assert(passphrase_length <= (size_t) size);
    if (passphrase_length > (size_t) size) return 0;
    length = (int) passphrase_length;
    memcpy(buffer, passphrase, passphrase_length);
    return length;
}

static bool
same_cert(X509 *left, X509 *right)
{
    if (left == NULL || right == NULL) return left == right;
    return X509_cmp(left, right) == 0;
}

static SSL_CTX *
new_server_context(void)
{
    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    assert(context != NULL);
    if (context == NULL) abort();
    if (context == NULL) abort();
    return context;
}

int
main(void)
{
    EVP_PKEY *root_key;
    EVP_PKEY *intermediate_key;
    EVP_PKEY *leaf_key;
    EVP_PKEY *other_key;
    X509 *root_cert;
    X509 *intermediate_cert;
    X509 *leaf_cert;
    char *root_pem;
    char *intermediate_pem;
    char *leaf_pem;
    char *leaf_key_pem;
    char *other_key_pem;
    char *enc_pkcs8_pem;
    char *enc_traditional_pem;
    /* Generated per run, never a literal in the source: the encrypted
     * fixtures and the callback that unlocks them share this buffer. */
    char fixture_passphrase[33] = {0};
    char *crl_pem;
    X509_CRL *crl;
    char *chain_path;
    char *leaf_only_path;
    char *key_path;
    char *other_key_path;
    char *root_path;
    char *bundle_path;
    char *empty_path;
    char *garbage_path;
    char *trailing_path;
    char *fifo_path;
    char *absent_path;
    char *huge_path;
    char *bundle_huge_path;
    char *enc_pkcs8_path;
    char *enc_traditional_path;
    char *crl_only_path;
    char *cert_and_crl_path;
    char reason[192];

    assert(mkdtemp(scratch_dir) != NULL);

    chain_path = path_in_scratch("chain.pem");
    leaf_only_path = path_in_scratch("leaf.pem");
    key_path = path_in_scratch("leaf.key");
    other_key_path = path_in_scratch("other.key");
    root_path = path_in_scratch("root.pem");
    bundle_path = path_in_scratch("bundle.pem");
    empty_path = path_in_scratch("empty.pem");
    garbage_path = path_in_scratch("garbage.pem");
    trailing_path = path_in_scratch("trailing.pem");
    fifo_path = path_in_scratch("reader.fifo");
    absent_path = path_in_scratch("absent.pem");
    huge_path = path_in_scratch("huge.pem");
    bundle_huge_path = path_in_scratch("huge-bundle.pem");
    enc_pkcs8_path = path_in_scratch("encrypted-pkcs8.key");
    enc_traditional_path = path_in_scratch("encrypted-traditional.key");
    crl_only_path = path_in_scratch("crl-only.pem");
    cert_and_crl_path = path_in_scratch("cert-and-crl.pem");

    root_key = make_key();
    intermediate_key = make_key();
    leaf_key = make_key();
    other_key = make_key();
    root_cert = make_cert("rt117-root", root_key, NULL, root_key, true);
    intermediate_cert = make_cert("rt117-intermediate", intermediate_key,
                                  root_cert, root_key, true);
    leaf_cert = make_cert("localhost", leaf_key, intermediate_cert,
                          intermediate_key, false);
    root_pem = pem_of_cert(root_cert);
    intermediate_pem = pem_of_cert(intermediate_cert);
    leaf_pem = pem_of_cert(leaf_cert);
    leaf_key_pem = pem_of_key(leaf_key);
    other_key_pem = pem_of_key(other_key);
    {
        unsigned char raw_passphrase[16] = {0};
        static const char hex[] = "0123456789abcdef";
        size_t index;
        assert(RAND_bytes(raw_passphrase, (int) sizeof(raw_passphrase)) == 1);
        for (index = 0; index < sizeof(raw_passphrase); index++) {
            fixture_passphrase[index * 2] = hex[raw_passphrase[index] >> 4];
            fixture_passphrase[index * 2 + 1] = hex[raw_passphrase[index] & 0x0f];
        }
    }
    enc_pkcs8_pem = pem_of_key_encrypted(leaf_key, fixture_passphrase, false);
    enc_traditional_pem = pem_of_key_encrypted(leaf_key, fixture_passphrase,
                                               true);
    crl = make_crl(root_cert, root_key);
    crl_pem = pem_of_crl(crl);
    /* The fixtures really are the two shapes section G is about -- a
     * test that silently wrote an unencrypted key twice would pass for
     * the wrong reason. */
    assert(strstr(enc_pkcs8_pem, "BEGIN ENCRYPTED PRIVATE KEY") != NULL);
    assert(strstr(enc_pkcs8_pem, "Proc-Type") == NULL);
    assert(strstr(enc_traditional_pem, "Proc-Type: 4,ENCRYPTED") != NULL);
    assert(strstr(enc_traditional_pem, "DEK-Info:") != NULL);
    assert(strstr(crl_pem, "BEGIN X509 CRL") != NULL);
    write_text(enc_pkcs8_path, enc_pkcs8_pem);
    write_text(enc_traditional_path, enc_traditional_pem);

    /* Client verification is ON by default and hostname arming is
     * checked: configure_client_verify() with the default config
     * arms SSL_VERIFY_PEER (system store when no CA file is named,
     * the named bundle otherwise), the explicit
     * upstream_tls_verify = off opt-out is the only unverifying
     * mode, and arm_hostname_verify() accepts DNS and IP-literal
     * names while refusing an empty one. */
    {
        magnus_config_t verify_config = {0};
        SSL_CTX *client = SSL_CTX_new(TLS_client_method());
        SSL *ssl;
        assert(client != NULL);
        if (client == NULL) abort();
        verify_config.upstream_tls_verify = true;
        reason[0] = '\0';
        assert(magnus_tls_pem_configure_client_verify(
                   client, &verify_config, reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        assert(SSL_CTX_get_verify_mode(client) == SSL_VERIFY_PEER);
        ssl = SSL_new(client);
        assert(ssl != NULL);
        if (ssl == NULL) abort();
        assert(magnus_tls_pem_arm_hostname_verify(ssl, "localhost", true));
        assert(magnus_tls_pem_arm_hostname_verify(ssl, "127.0.0.1", true));
        assert(!magnus_tls_pem_arm_hostname_verify(ssl, "", true));
        SSL_free(ssl);
        verify_config.upstream_tls_verify = false;
        assert(magnus_tls_pem_configure_client_verify(
                   client, &verify_config, reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        assert(SSL_CTX_get_verify_mode(client) == SSL_VERIFY_NONE);
        SSL_CTX_free(client);
    }
    write_text(crl_only_path, crl_pem);
    {
        size_t total = strlen(root_pem) + strlen(crl_pem);
        assert(total < (size_t) -1);
        char *both = malloc(total + 1);
        assert(both != NULL);
        if (both == NULL) abort();
        assert(snprintf(both, total + 1, "%s%s", root_pem, crl_pem) >= 0);
        write_text(cert_and_crl_path, both);
        free(both);
    }

    {
        /* leaf, then intermediate, then root -- the order a chain file
         * is written in and the order the handshake must present. */
        size_t total = strlen(leaf_pem) + strlen(intermediate_pem)
                       + strlen(root_pem);
        assert(total < (size_t) -1);
        char *chain = malloc(total + 1);
        assert(chain != NULL);
        if (chain == NULL) abort();
        assert(snprintf(chain, total + 1, "%s%s%s", leaf_pem, intermediate_pem,
                 root_pem) >= 0);
        write_text(chain_path, chain);
        free(chain);
    }
    write_text(leaf_only_path, leaf_pem);
    write_text(key_path, leaf_key_pem);
    write_text(other_key_path, other_key_pem);
    write_text(root_path, root_pem);
    {
        size_t total = strlen(root_pem) + strlen(intermediate_pem);
        assert(total < (size_t) -1);
        char *bundle = malloc(total + 1);
        assert(bundle != NULL);
        if (bundle == NULL) abort();
        assert(snprintf(bundle, total + 1, "%s%s", root_pem, intermediate_pem) >= 0);
        write_text(bundle_path, bundle);
        free(bundle);
    }
    write_text(empty_path, "");
    write_text(garbage_path, "this is not PEM at all\nnor is this\n");
    {
        /* A well-formed leaf followed by something that is not PEM: the
         * "trailing data after the certificate chain is not PEM" arm,
         * which OpenSSL's own loader also treats as a failure rather
         * than as a chain that simply ended early. */
        size_t total = strlen(leaf_pem) + 64;
        assert(total < (size_t) -1);
        char *trailing = malloc(total + 1);
        assert(trailing != NULL);
        if (trailing == NULL) abort();
        assert(snprintf(trailing, total + 1,
                 "%s-----BEGIN CERTIFICATE-----\nnot base64\n", leaf_pem) >= 0);
        write_text(trailing_path, trailing);
        free(trailing);
    }
    assert(mkfifo(fifo_path, 0600) == 0);
    {
        /* One byte past each of the two TLS ceilings (cycle0031 RT-118):
         * the certificate/key loaders stop at
         * MAGNUS_TLS_PEM_MATERIAL_MAX, the CA bundle loader at the
         * larger MAGNUS_TLS_PEM_BUNDLE_MAX, and neither is
         * MAGNUS_CONFIG_FILE_MAX any more. */
        size_t length = (size_t) MAGNUS_TLS_PEM_BUNDLE_MAX + 1;
        char *filler = malloc(length);
        assert(filler != NULL);
        if (filler == NULL) abort();
        memset(filler, 'x', length);
        write_bytes(huge_path, filler, (size_t) MAGNUS_TLS_PEM_MATERIAL_MAX
                                       + 1);
        write_bytes(bundle_huge_path, filler, length);
        free(filler);
    }
    /* The ceilings are distinct and in the right order, or sections D
     * and I are testing one thing twice. */
    assert((size_t) MAGNUS_TLS_PEM_MATERIAL_MAX
           < (size_t) MAGNUS_TLS_PEM_BUNDLE_MAX);

    /* --- A. chain parity with SSL_CTX_use_certificate_chain_file ---- */
    {
        SSL_CTX *memory_context = new_server_context();
        SSL_CTX *file_context = new_server_context();
        STACK_OF(X509) *memory_chain = NULL;
        STACK_OF(X509) *file_chain = NULL;
        int index;

        reason[0] = '\0';
        assert(magnus_tls_pem_use_certificate_chain(memory_context, chain_path,
                                                    reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        /* A successful load leaves no stale error for the call site's
         * own ERR_print_errors_fp() to print. */
        assert(ERR_peek_error() == 0);
        assert(SSL_CTX_use_certificate_chain_file(file_context, chain_path)
               == 1);

        /* The leaf is the FIRST object in the file, not the first CA. */
        assert(same_cert(SSL_CTX_get0_certificate(memory_context), leaf_cert));
        assert(same_cert(SSL_CTX_get0_certificate(memory_context),
                         SSL_CTX_get0_certificate(file_context)));

        assert(SSL_CTX_get0_chain_certs(memory_context, &memory_chain) == 1);
        assert(SSL_CTX_get0_chain_certs(file_context, &file_chain) == 1);
        assert(memory_chain != NULL && file_chain != NULL);
        if (memory_chain == NULL || file_chain == NULL) abort();
        /* Two CAs behind the leaf, in file order, same as OpenSSL's. */
        assert(sk_X509_num(memory_chain) == 2);
        assert(sk_X509_num(file_chain) == sk_X509_num(memory_chain));
        assert(same_cert(sk_X509_value(memory_chain, 0), intermediate_cert));
        assert(same_cert(sk_X509_value(memory_chain, 1), root_cert));
        for (index = 0; index < sk_X509_num(memory_chain); index++) {
            assert(same_cert(sk_X509_value(memory_chain, index),
                             sk_X509_value(file_chain, index)));
        }
        SSL_CTX_free(memory_context);
        SSL_CTX_free(file_context);
    }

    /* A leaf with no CAs behind it is a chain of length zero, not a
     * failure -- the single-certificate deployment. */
    {
        SSL_CTX *context = new_server_context();
        STACK_OF(X509) *chain = NULL;
        assert(magnus_tls_pem_use_certificate_chain(context, leaf_only_path,
                                                    reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        assert(same_cert(SSL_CTX_get0_certificate(context), leaf_cert));
        assert(SSL_CTX_get0_chain_certs(context, &chain) == 1);
        assert(chain == NULL || sk_X509_num(chain) == 0);
        SSL_CTX_free(context);
    }

    /* Loading twice must replace the chain, never append to it -- the
     * SSL_CTX_clear_chain_certs() step OpenSSL's loader also takes.
     * Without it a SIGHUP reload onto the same context would grow the
     * presented chain by one copy per reload. */
    {
        SSL_CTX *context = new_server_context();
        STACK_OF(X509) *chain = NULL;
        assert(magnus_tls_pem_use_certificate_chain(context, chain_path,
                                                    reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        assert(magnus_tls_pem_use_certificate_chain(context, chain_path,
                                                    reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        assert(SSL_CTX_get0_chain_certs(context, &chain) == 1);
        assert(sk_X509_num(chain) == 2);
        SSL_CTX_free(context);
    }

    /* --- B. private key parity ------------------------------------- */
    {
        SSL_CTX *memory_context = new_server_context();
        SSL_CTX *file_context = new_server_context();

        assert(magnus_tls_pem_use_certificate_chain(memory_context, chain_path,
                                                    reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        reason[0] = '\0';
        assert(magnus_tls_pem_use_private_key(memory_context, key_path, reason,
                                              sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        assert(ERR_peek_error() == 0);
        assert(SSL_CTX_check_private_key(memory_context) == 1);

        assert(SSL_CTX_use_certificate_chain_file(file_context, chain_path)
               == 1);
        assert(SSL_CTX_use_PrivateKey_file(file_context, key_path,
                                           SSL_FILETYPE_PEM) == 1);
        assert(EVP_PKEY_eq(SSL_CTX_get0_privatekey(memory_context),
                           SSL_CTX_get0_privatekey(file_context)) == 1);
        SSL_CTX_free(memory_context);
        SSL_CTX_free(file_context);
    }

    /* A key that does not pair with the already-installed certificate is
     * refused by SSL_CTX_use_PrivateKey() itself (it runs
     * X509_check_private_key() internally), so it comes back as a PARSE
     * failure with the detail in the error queue -- byte for byte the
     * behaviour SSL_CTX_use_PrivateKey_file() had, which the second
     * context here pins rather than assumes. The call sites' own
     * SSL_CTX_check_private_key() is still there and still the backstop
     * for the orders this does not cover (key first, certificate
     * second). */
    {
        SSL_CTX *memory_context = new_server_context();
        SSL_CTX *file_context = new_server_context();

        assert(magnus_tls_pem_use_certificate_chain(memory_context, chain_path,
                                                    reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        ERR_clear_error();
        reason[0] = '\0';
        assert(magnus_tls_pem_use_private_key(memory_context, other_key_path,
                                              reason, sizeof(reason))
               == MAGNUS_TLS_PEM_PARSE);
        /* cycle0231 RT-119: and it says WHICH of the two files to look
         * at. "rejected by the TLS context" covered both an unusable
         * key and a good key for another certificate, and those are
         * opposite operator actions. */
        assert(strcmp(reason, "private key does not match the certificate")
               == 0);
        assert(ERR_peek_error() != 0);
        ERR_clear_error();

        assert(SSL_CTX_use_certificate_chain_file(file_context, chain_path)
               == 1);
        assert(SSL_CTX_use_PrivateKey_file(file_context, other_key_path,
                                           SSL_FILETYPE_PEM) != 1);
        ERR_clear_error();
        SSL_CTX_free(memory_context);
        SSL_CTX_free(file_context);
    }

    /* The other order -- key installed first, mismatched certificate
     * second -- is the one SSL_CTX_check_private_key() at the call site
     * still has to catch, and does. Neither loader rejects it. */
    {
        SSL_CTX *context = new_server_context();
        assert(magnus_tls_pem_use_private_key(context, other_key_path, reason,
                                              sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        assert(magnus_tls_pem_use_certificate_chain(context, chain_path,
                                                    reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        ERR_clear_error();
        assert(SSL_CTX_check_private_key(context) != 1);
        ERR_clear_error();
        SSL_CTX_free(context);
    }

    /* --- C. verify-store parity with SSL_CTX_load_verify_locations -- */
    {
        SSL_CTX *memory_context = SSL_CTX_new(TLS_client_method());
        SSL_CTX *file_context = SSL_CTX_new(TLS_client_method());
        STACK_OF(X509_OBJECT) *memory_objects;
        STACK_OF(X509_OBJECT) *file_objects;
        int index;
        int memory_certs = 0;
        int file_certs = 0;

        assert(memory_context != NULL && file_context != NULL);
        if (memory_context == NULL || file_context == NULL) abort();
        reason[0] = '\0';
        assert(magnus_tls_pem_load_verify_file(memory_context, bundle_path,
                                               reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        assert(ERR_peek_error() == 0);
        assert(SSL_CTX_load_verify_locations(file_context, bundle_path, NULL)
               == 1);

        memory_objects =
            X509_STORE_get0_objects(SSL_CTX_get_cert_store(memory_context));
        file_objects =
            X509_STORE_get0_objects(SSL_CTX_get_cert_store(file_context));
        for (index = 0; index < sk_X509_OBJECT_num(memory_objects); index++) {
            X509 *cert = X509_OBJECT_get0_X509(
                sk_X509_OBJECT_value(memory_objects, index));
            if (cert != NULL) memory_certs++;
        }
        for (index = 0; index < sk_X509_OBJECT_num(file_objects); index++) {
            X509 *cert = X509_OBJECT_get0_X509(
                sk_X509_OBJECT_value(file_objects, index));
            if (cert != NULL) file_certs++;
        }
        /* Both anchors in the bundle reached the store, and the same
         * number of them OpenSSL's own loader put there. */
        assert(memory_certs == 2);
        assert(memory_certs == file_certs);
        SSL_CTX_free(memory_context);
        SSL_CTX_free(file_context);
    }

    /* The loaded anchors actually verify the chain they were issued
     * for: the store is usable, not merely populated. */
    {
        SSL_CTX *context = SSL_CTX_new(TLS_client_method());
        X509_STORE_CTX *verify = X509_STORE_CTX_new();
        STACK_OF(X509) *untrusted = sk_X509_new_null();

        assert(context != NULL && verify != NULL && untrusted != NULL);
        if (context == NULL || verify == NULL || untrusted == NULL) abort();
        assert(magnus_tls_pem_load_verify_file(context, root_path, reason,
                                               sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        assert(sk_X509_push(untrusted, intermediate_cert) > 0);
        assert(X509_STORE_CTX_init(verify, SSL_CTX_get_cert_store(context),
                                   leaf_cert, untrusted) == 1);
        assert(X509_verify_cert(verify) == 1);
        X509_STORE_CTX_free(verify);
        sk_X509_free(untrusted);
        SSL_CTX_free(context);
    }

    /* --- D. MAGNUS_TLS_PEM_FILE: the path could not be read --------- */
    {
        struct {
            const char *path;
            const char *expected_reason;
        } cases[] = {
            { NULL, NULL },
            { fifo_path, "not a regular file" },
            { scratch_dir, "not a regular file" },
            { "/dev/zero", "not a regular file" },
            { absent_path, NULL },
        };
        size_t index;

        for (index = 0; index < 5; index++) {
            const char *path = cases[index].path == NULL ? absent_path
                                                         : cases[index].path;
            SSL_CTX *context = new_server_context();
            SSL_CTX *client = SSL_CTX_new(TLS_client_method());

            assert(client != NULL);
            if (client == NULL) abort();
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_use_certificate_chain(context, path, reason,
                                                        sizeof(reason))
                   == MAGNUS_TLS_PEM_FILE);
            /* The operator sees a path problem, and OpenSSL's error
             * queue stays empty: the call site reports `reason` here and
             * the queue only for a parse failure. */
            assert(ERR_peek_error() == 0);
            if (cases[index].expected_reason != NULL)
                assert(strcmp(reason, cases[index].expected_reason) == 0);
            else
                assert(strcmp(reason, strerror(ENOENT)) == 0);

            reason[0] = '\0';
            assert(magnus_tls_pem_use_private_key(context, path, reason,
                                                  sizeof(reason))
                   == MAGNUS_TLS_PEM_FILE);
            assert(ERR_peek_error() == 0);
            reason[0] = '\0';
            assert(magnus_tls_pem_load_verify_file(client, path, reason,
                                                   sizeof(reason))
                   == MAGNUS_TLS_PEM_FILE);
            assert(ERR_peek_error() == 0);
            SSL_CTX_free(context);
            SSL_CTX_free(client);
        }
        /* An empty path is refused without touching the filesystem. */
        {
            SSL_CTX *context = new_server_context();
            reason[0] = '\0';
            assert(magnus_tls_pem_use_certificate_chain(context, "", reason,
                                                        sizeof(reason))
                   == MAGNUS_TLS_PEM_FILE);
            assert(magnus_tls_pem_use_private_key(context, NULL, reason,
                                                  sizeof(reason))
                   == MAGNUS_TLS_PEM_FILE);
            SSL_CTX_free(context);
        }
        /* ...and a NULL context is a caller bug, not a file problem. */
        assert(magnus_tls_pem_use_certificate_chain(NULL, chain_path, reason,
                                                    sizeof(reason))
               == MAGNUS_TLS_PEM_PARSE);
        assert(magnus_tls_pem_use_private_key(NULL, key_path, reason,
                                              sizeof(reason))
               == MAGNUS_TLS_PEM_PARSE);
        assert(magnus_tls_pem_load_verify_file(NULL, root_path, reason,
                                               sizeof(reason))
               == MAGNUS_TLS_PEM_PARSE);
        /* A NULL reason buffer is allowed on every entry point. */
        {
            SSL_CTX *context = new_server_context();
            assert(magnus_tls_pem_use_certificate_chain(context, fifo_path,
                                                        NULL, 0)
                   == MAGNUS_TLS_PEM_FILE);
            assert(magnus_tls_pem_use_certificate_chain(context, chain_path,
                                                        NULL, 0)
                   == MAGNUS_TLS_PEM_OK);
            SSL_CTX_free(context);
        }
    }

    /* --- E. MAGNUS_TLS_PEM_PARSE: read fine, OpenSSL refused -------- */
    {
        /* empty, not PEM at all, a good leaf with unparseable trailing
         * PEM behind it, and a private key where a certificate belongs. */
        const char *paths[4];
        size_t index;

        paths[0] = empty_path;
        paths[1] = garbage_path;
        paths[2] = trailing_path;
        paths[3] = key_path;

        for (index = 0; index < 4; index++) {
            SSL_CTX *context = new_server_context();
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_use_certificate_chain(context, paths[index],
                                                        reason,
                                                        sizeof(reason))
                   == MAGNUS_TLS_PEM_PARSE);
            /* The detail the call site prints is in the error queue,
             * exactly where the *_file() loader left it. */
            assert(ERR_peek_error() != 0);
            assert(reason[0] != '\0');
            ERR_clear_error();
            SSL_CTX_free(context);
        }

        /* ...and the mirror image: a certificate where a key belongs,
         * plus the same unparseable inputs. */
        paths[3] = leaf_only_path;
        for (index = 0; index < 4; index++) {
            SSL_CTX *context = new_server_context();
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_use_private_key(context, paths[index],
                                                  reason, sizeof(reason))
                   == MAGNUS_TLS_PEM_PARSE);
            assert(ERR_peek_error() != 0);
            assert(reason[0] != '\0');
            ERR_clear_error();
            SSL_CTX_free(context);
        }

        /* A CA bundle with no certificate in it is a failure, not a
         * store that silently trusts nothing -- which under
         * SSL_VERIFY_PEER would reject every upstream instead. */
        {
            SSL_CTX *client = SSL_CTX_new(TLS_client_method());
            assert(client != NULL);
            if (client == NULL) abort();
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_load_verify_file(client, empty_path, reason,
                                                   sizeof(reason))
                   == MAGNUS_TLS_PEM_PARSE);
            assert(strcmp(reason, "no PEM certificate or CRL in file") == 0);
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_load_verify_file(client, garbage_path,
                                                   reason, sizeof(reason))
                   == MAGNUS_TLS_PEM_PARSE);
            ERR_clear_error();
            SSL_CTX_free(client);
        }
    }

    /* --- F. an encrypted key is refused, not prompted for ----------- */
    /* cycle0031 RT-118 residual risk 3. On the 2.62.0 baseline these
     * two files reached OpenSSL's PEM_def_callback, which opens
     * /dev/tty and read(2)s it: under a controlling terminal magnus
     * printed "Enter PEM pass phrase:" and never returned (measured --
     * tests/test-pentest.sh RT-118 A carries that half, which needs a
     * pty and a process). Here: the grade, the reason, and the fact
     * that an ordinary bad file is still _PARSE rather than swept into
     * the new grade. */
    {
        const char *encrypted[2];
        size_t index;

        encrypted[0] = enc_pkcs8_path;
        encrypted[1] = enc_traditional_path;
        for (index = 0; index < 2; index++) {
            SSL_CTX *context = new_server_context();
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_use_private_key(context, encrypted[index],
                                                  reason, sizeof(reason))
                   == MAGNUS_TLS_PEM_ENCRYPTED);
            /* The reason names the cause -- an operator who sees only
             * this line has to be able to tell a locked key from a
             * corrupt one. */
            assert(strstr(reason, "encrypted") != NULL);
            assert(strstr(reason, "passphrase") != NULL);
            /* No key was installed: fail-closed, not "loaded something
             * and complained". */
            assert(SSL_CTX_get0_privatekey(context) == NULL);
            ERR_clear_error();
            SSL_CTX_free(context);
        }

        /* ...and the grade is not a catch-all: the inputs section E
         * already pins as _PARSE stay _PARSE, so a caller branching on
         * _ENCRYPTED is branching on something real. */
        {
            SSL_CTX *context = new_server_context();
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_use_private_key(context, garbage_path,
                                                  reason, sizeof(reason))
                   == MAGNUS_TLS_PEM_PARSE);
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_use_private_key(context, leaf_only_path,
                                                  reason, sizeof(reason))
                   == MAGNUS_TLS_PEM_PARSE);
            ERR_clear_error();
            SSL_CTX_free(context);
        }

        /* Fail-closed is the DEFAULT, not a wall: a context carrying a
         * passphrase callback of its own still loads the same key, so
         * the day magnus grows a passphrase source it lands on this
         * seam and these loaders do not change. */
        {
            SSL_CTX *context = new_server_context();

            SSL_CTX_set_default_passwd_cb(context, supply_passphrase);
            SSL_CTX_set_default_passwd_cb_userdata(context,
                                                   fixture_passphrase);
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_use_private_key(context, enc_pkcs8_path,
                                                  reason, sizeof(reason))
                   == MAGNUS_TLS_PEM_OK);
            assert(SSL_CTX_get0_privatekey(context) != NULL);
            reason[0] = '\0';
            assert(magnus_tls_pem_use_private_key(context,
                                                  enc_traditional_path,
                                                  reason, sizeof(reason))
                   == MAGNUS_TLS_PEM_OK);
            /* The leaf this key belongs to still pairs with it, so what
             * was decrypted is the real key and not a lookalike. */
            assert(magnus_tls_pem_use_certificate_chain(context,
                                                        leaf_only_path,
                                                        reason,
                                                        sizeof(reason))
                   == MAGNUS_TLS_PEM_OK);
            assert(SSL_CTX_check_private_key(context) == 1);
            ERR_clear_error();
            SSL_CTX_free(context);
        }

        /* A combined certificate + ENCRYPTED key file -- a common
         * deployment shape -- still loads its certificates: the chain
         * reader checks the PEM type before decrypting, so it skips the
         * key without asking anyone for a passphrase. A regression here
         * would turn the refusal into an outage for configs that work
         * today. */
        {
            SSL_CTX *context = new_server_context();
            char *combined_path = path_in_scratch("combined.pem");
            size_t total = strlen(leaf_pem) + strlen(enc_pkcs8_pem);
            assert(total < (size_t) -1);
            char *combined = malloc(total + 1);

            assert(combined != NULL);
            if (combined == NULL) abort();
            assert(snprintf(combined, total + 1, "%s%s", leaf_pem, enc_pkcs8_pem) >= 0);
            write_text(combined_path, combined);
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_use_certificate_chain(context,
                                                        combined_path, reason,
                                                        sizeof(reason))
                   == MAGNUS_TLS_PEM_OK);
            assert(same_cert(SSL_CTX_get0_certificate(context), leaf_cert));
            ERR_clear_error();
            free(combined);
            check_cleanup(unlink(combined_path), "unlink(combined_path)");
            free(combined_path);
            SSL_CTX_free(context);
        }
    }

    /* --- G. a CA bundle needs an anchor, not merely an object ------- */
    /* cycle0031 RT-118 residual risk 4. A CRL-only bundle is a
     * non-empty, well-formed file that OpenSSL's by_file_ctrl() and
     * RT-117's own zero-object rule both accept, and that anchors
     * nothing -- so under SSL_VERIFY_PEER it rejects every upstream.
     * Measured on the 2.62.0 baseline: `magnusctl check` said OK, the
     * worker started, and every proxied request was a 502. */
    {
        SSL_CTX *client = SSL_CTX_new(TLS_client_method());
        STACK_OF(X509_OBJECT) *objects;
        int index;
        int certs = 0;
        int crls = 0;

        assert(client != NULL);
        if (client == NULL) abort();
        ERR_clear_error();
        reason[0] = '\0';
        assert(magnus_tls_pem_load_verify_file(client, crl_only_path, reason,
                                               sizeof(reason))
               == MAGNUS_TLS_PEM_PARSE);
        assert(strcmp(reason, "no certificate anchor in CA bundle "
                              "(CRL-only bundles verify nothing)") == 0);
        ERR_clear_error();
        SSL_CTX_free(client);

        /* ...and the CRL half is still welcome when an anchor comes
         * with it: both objects reach the store, which is the whole
         * reason X509_load_cert_crl_file() reads one file for two kinds
         * of object. */
        client = SSL_CTX_new(TLS_client_method());
        assert(client != NULL);
        if (client == NULL) abort();
        reason[0] = '\0';
        assert(magnus_tls_pem_load_verify_file(client, cert_and_crl_path,
                                               reason, sizeof(reason))
               == MAGNUS_TLS_PEM_OK);
        assert(ERR_peek_error() == 0);
        objects = X509_STORE_get0_objects(SSL_CTX_get_cert_store(client));
        for (index = 0; index < sk_X509_OBJECT_num(objects); index++) {
            X509_OBJECT *object = sk_X509_OBJECT_value(objects, index);
            if (X509_OBJECT_get0_X509(object) != NULL) certs++;
            if (X509_OBJECT_get0_X509_CRL(object) != NULL) crls++;
        }
        assert(certs == 1);
        assert(crls == 1);
        /* The anchor is usable, not merely counted. */
        {
            X509_STORE_CTX *verify = X509_STORE_CTX_new();
            STACK_OF(X509) *untrusted = sk_X509_new_null();

            assert(verify != NULL && untrusted != NULL);
            if (verify == NULL || untrusted == NULL) abort();
            assert(sk_X509_push(untrusted, intermediate_cert) > 0);
            assert(X509_STORE_CTX_init(verify,
                                       SSL_CTX_get_cert_store(client),
                                       leaf_cert, untrusted) == 1);
            assert(X509_verify_cert(verify) == 1);
            X509_STORE_CTX_free(verify);
            sk_X509_free(untrusted);
        }
        SSL_CTX_free(client);
    }

    /* --- H. the two ceilings, and that they are not the config one --- */
    {
        struct stat metadata;

        /* H1. Exactly MAGNUS_TLS_PEM_MATERIAL_MAX still loads: the
         * refusal below is the ceiling, not "large files do not load".
         * PEM readers skip anything before the first BEGIN line, so the
         * padding goes in front. */
        {
            SSL_CTX *context = new_server_context();
            char *padded_path = path_in_scratch("padded.pem");
            size_t leaf_length = strlen(leaf_pem);
            size_t total = (size_t) MAGNUS_TLS_PEM_MATERIAL_MAX;
            char *blob = malloc(total);

            assert(blob != NULL);
            if (blob == NULL) abort();
            assert(leaf_length < total);
            if (leaf_length >= total) abort();
            memset(blob, '\n', total - leaf_length);
            memcpy(blob + (total - leaf_length), leaf_pem, leaf_length);
            write_bytes(padded_path, blob, total);
            assert(stat(padded_path, &metadata) == 0);
            assert(metadata.st_size == (off_t) total);
            reason[0] = '\0';
            assert(magnus_tls_pem_use_certificate_chain(context, padded_path,
                                                        reason,
                                                        sizeof(reason))
                   == MAGNUS_TLS_PEM_OK);
            assert(same_cert(SSL_CTX_get0_certificate(context), leaf_cert));
            free(blob);
            check_cleanup(unlink(padded_path), "unlink(padded_path)");
            free(padded_path);
            SSL_CTX_free(context);
        }

        /* H2. One byte over is refused, and the refusal NAMES the TLS
         * ceiling rather than the config one -- the message is the only
         * way an operator learns which limit they hit. */
        {
            SSL_CTX *context = new_server_context();
            char expected[64];

            assert(snprintf(expected, sizeof(expected), "larger than %lu bytes",
                     (unsigned long) MAGNUS_TLS_PEM_MATERIAL_MAX) >= 0);
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_use_certificate_chain(context, huge_path,
                                                        reason,
                                                        sizeof(reason))
                   == MAGNUS_TLS_PEM_FILE);
            assert(strcmp(reason, expected) == 0);
            assert(ERR_peek_error() == 0);
            reason[0] = '\0';
            assert(magnus_tls_pem_use_private_key(context, huge_path, reason,
                                                  sizeof(reason))
                   == MAGNUS_TLS_PEM_FILE);
            assert(strcmp(reason, expected) == 0);
            assert(ERR_peek_error() == 0);
            SSL_CTX_free(context);
        }

        /* H3. The CA bundle has a ceiling of its OWN, and it is the
         * larger one: a bundle well past MAGNUS_TLS_PEM_MATERIAL_MAX --
         * which is what a real public-trust store is, ~224 KiB on this
         * host -- still loads. This is the half of "separate ceilings"
         * that a single shared number cannot express. */
        {
            SSL_CTX *client = SSL_CTX_new(TLS_client_method());
            char *big_bundle_path = path_in_scratch("big-bundle.pem");
            size_t root_length = strlen(root_pem);
            size_t total = (size_t) MAGNUS_TLS_PEM_MATERIAL_MAX * 4;
            char *blob = malloc(total);

            assert(client != NULL);
            if (client == NULL) abort();
            assert(blob != NULL);
            if (blob == NULL) abort();
            assert(root_length < total
                   && total < (size_t) MAGNUS_TLS_PEM_BUNDLE_MAX);
            if (root_length >= total) abort();
            memset(blob, '\n', total - root_length);
            memcpy(blob + (total - root_length), root_pem, root_length);
            write_bytes(big_bundle_path, blob, total);
            reason[0] = '\0';
            assert(magnus_tls_pem_load_verify_file(client, big_bundle_path,
                                                   reason, sizeof(reason))
                   == MAGNUS_TLS_PEM_OK);
            /* ...and the same bytes are refused by the material
             * loaders, so the two ceilings are demonstrably different
             * numbers and not one number read twice. */
            {
                SSL_CTX *context = new_server_context();
                reason[0] = '\0';
                assert(magnus_tls_pem_use_certificate_chain(context,
                                                            big_bundle_path,
                                                            reason,
                                                            sizeof(reason))
                       == MAGNUS_TLS_PEM_FILE);
                SSL_CTX_free(context);
            }
            free(blob);
            check_cleanup(unlink(big_bundle_path), "unlink(big_bundle_path)");
            free(big_bundle_path);
            SSL_CTX_free(client);
        }

        /* H4. ...but the bundle ceiling is still a ceiling. */
        {
            SSL_CTX *client = SSL_CTX_new(TLS_client_method());
            char expected[64];

            assert(client != NULL);
            if (client == NULL) abort();
            assert(snprintf(expected, sizeof(expected), "larger than %lu bytes",
                     (unsigned long) MAGNUS_TLS_PEM_BUNDLE_MAX) >= 0);
            ERR_clear_error();
            reason[0] = '\0';
            assert(magnus_tls_pem_load_verify_file(client, bundle_huge_path,
                                                   reason, sizeof(reason))
                   == MAGNUS_TLS_PEM_FILE);
            assert(strcmp(reason, expected) == 0);
            assert(ERR_peek_error() == 0);
            SSL_CTX_free(client);
        }

        /* H5. The CONFIG ceiling is untouched at 1 MiB, and the config
         * reader still enforces exactly it -- the point of RT-118's
         * split is that TLS material got its own numbers, not that
         * configs changed. Read through the same reader the loaders
         * use, one entry point up. */
        {
            size_t length = 0;
            char *buffer;

            assert((size_t) MAGNUS_CONFIG_FILE_MAX == 1048576u);
            reason[0] = '\0';
            /* huge_path is MATERIAL_MAX+1 bytes: over the TLS ceiling,
             * far under the config one, and therefore readable as
             * config. */
            buffer = magnus_config_read_file(huge_path, &length, reason,
                                             sizeof(reason));
            assert(buffer != NULL);
            if (buffer == NULL) abort();
            assert(length == (size_t) MAGNUS_TLS_PEM_MATERIAL_MAX + 1);
            free(buffer);
            /* ...while bundle_huge_path is BUNDLE_MAX+1 == the config
             * ceiling + 1, so the config reader refuses it with the
             * config number. */
            reason[0] = '\0';
            assert(magnus_config_read_file(bundle_huge_path, &length, reason,
                                           sizeof(reason)) == NULL);
            assert(strcmp(reason, "larger than 1048576 bytes") == 0);
        }
    }

    /* --- I. the config-time verdict (cycle0231 RT-119) -------------- */
    /* `magnusctl check` used to judge tls_cert, tls_key and
     * upstream_tls_ca_file by stat() alone, so fifteen measured
     * configurations passed it and then stopped the worker (see
     * src/magnus_tls_pem.h and tests/test-pentest.sh RT-119 A for the
     * enumeration). magnus_tls_pem_check_config() is what closed that,
     * and the three properties below are what it has to keep. */
    {
        magnus_config_t config;

        /* The parser is not involved here on purpose: this is the
         * material pass in isolation, over a struct filled in by hand,
         * so a failure points at the pass rather than at config
         * parsing. tests/test-pentest.sh RT-119 runs the real
         * magnusctl against real config files for the other half. */
        const char *ca_bundle_path = cert_and_crl_path;

#define RT119_RESET()                                                         do {                                                                          memset(&config, 0, sizeof(config));                                       config.port = 8080;                                                       config.upstream_tls_verify = true;                                    } while (0)
#define RT119_SERVER(cert, key)                                               do {                                                                          assert(snprintf(config.tls_cert, sizeof(config.tls_cert), "%s", (cert)) >= 0);         assert(snprintf(config.tls_key, sizeof(config.tls_key), "%s", (key)) >= 0);            config.has_tls = true;                                                } while (0)
#define RT119_CA(path)                                                        do {                                                                          assert(snprintf(config.upstream_tls_ca_file,                                              sizeof(config.upstream_tls_ca_file), "%s", (path)) >= 0);              config.has_upstream_tls_ca_file = true;                               } while (0)
#define RT119_TLS_UPSTREAM()                                                  do {                                                                          config.upstreams[0].tls = true;                                           config.upstreams[0].port = 443;                                           config.upstreams[0].weight = 1;                                            assert(snprintf(config.upstreams[0].address,                                              sizeof(config.upstreams[0].address), "127.0.0.1") >= 0);               config.upstream_count = 1;                                            } while (0)

        /* I1. No TLS at all is a pass, and loads nothing. */
        RT119_RESET();
        reason[0] = '\0';
        assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                           NULL)
               == MAGNUS_TLS_PEM_OK);
        assert(!magnus_tls_pem_config_has_tls_upstream(&config));
        assert(!magnus_tls_pem_config_loads_ca_bundle(&config));

        /* I2. The positive control: a real pair, and a real bundle
         * behind a real https upstream, both load. Without this the
         * refusals below would also pass for a function that refused
         * everything. */
        RT119_RESET();
        RT119_SERVER(chain_path, key_path);
        RT119_TLS_UPSTREAM();
        RT119_CA(ca_bundle_path);
        reason[0] = '\0';
        assert(magnus_tls_pem_config_has_tls_upstream(&config));
        assert(magnus_tls_pem_config_loads_ca_bundle(&config));
        assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                           NULL)
               == MAGNUS_TLS_PEM_OK);
        assert(reason[0] == '\0');
        /* ...and it leaves no error queue entry behind for a caller to
         * misreport as its own failure. */
        assert(ERR_peek_error() == 0);

        /* I3. Every grade survives the trip, and `reason` names the key
         * that failed -- the only thing that tells an operator which of
         * three paths to go and look at. */
        {
            struct {
                const char *cert;
                const char *key;
                int expected;
                const char *expected_reason;
            } server_cases[] = {
                /* read fine, locked: its own grade since RT-118 */
                { chain_path, enc_pkcs8_path, MAGNUS_TLS_PEM_ENCRYPTED,
                  "tls_key: private key is encrypted and magnus has no "
                  "passphrase source" },
                { chain_path, enc_traditional_path, MAGNUS_TLS_PEM_ENCRYPTED,
                  "tls_key: private key is encrypted and magnus has no "
                  "passphrase source" },
                /* could not be read as finite regular material */
                { huge_path, key_path, MAGNUS_TLS_PEM_FILE,
                  "tls_cert: larger than 65536 bytes" },
                { chain_path, huge_path, MAGNUS_TLS_PEM_FILE,
                  "tls_key: larger than 65536 bytes" },
                { absent_path, key_path, MAGNUS_TLS_PEM_FILE, NULL },
                /* read fine, OpenSSL refused the contents */
                { empty_path, key_path, MAGNUS_TLS_PEM_PARSE,
                  "tls_cert: no PEM certificate in file" },
                { garbage_path, key_path, MAGNUS_TLS_PEM_PARSE,
                  "tls_cert: no PEM certificate in file" },
                { chain_path, empty_path, MAGNUS_TLS_PEM_PARSE,
                  "tls_key: no PEM private key in file" },
                /* each half valid, the PAIR wrong */
                { chain_path, other_key_path, MAGNUS_TLS_PEM_PARSE,
                  "tls_key: private key does not match the certificate" },
            };
            size_t index;

            for (index = 0;
                 index < 9;
                 index++) {
                RT119_RESET();
                RT119_SERVER(server_cases[index].cert,
                             server_cases[index].key);
                reason[0] = '\0';
                assert(magnus_tls_pem_check_config(&config, reason,
                                                   sizeof(reason), NULL)
                       == server_cases[index].expected);
                if (server_cases[index].expected_reason != NULL) {
                    assert(strcmp(reason,
                                  server_cases[index].expected_reason) == 0);
                } else {
                    /* The cause is the reader's own wording, which this
                     * test does not own; the KEY prefix is this
                     * function's and is what must be there. */
                    assert(strncmp(reason, "tls_cert: ", 10) == 0);
                }
                ERR_clear_error();
            }
        }

        /* I4. The CA bundle half, including the anchorless bundle
         * RT-118 made refusable in the first place. */
        RT119_RESET();
        RT119_TLS_UPSTREAM();
        RT119_CA(crl_only_path);
        reason[0] = '\0';
        assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                           NULL)
               == MAGNUS_TLS_PEM_PARSE);
        assert(strcmp(reason,
                      "upstream_tls_ca_file: no certificate anchor in CA "
                      "bundle (CRL-only bundles verify nothing)") == 0);
        ERR_clear_error();

        /* I5. The gating, which is the half that can only fail by being
         * too STRICT -- and a check that rejects a config the worker
         * starts on is worse than the divergence this closes. A worker
         * opens upstream_tls_ca_file only when peer verification is on
         * AND some upstream actually speaks https, so the very same
         * unusable bundle must PASS in both of those states. (RT-119 A
         * rows U6 and U7 are the same two cases end to end.) */
        RT119_RESET();
        RT119_TLS_UPSTREAM();
        RT119_CA(crl_only_path);
        config.upstream_tls_verify = false;
        assert(!magnus_tls_pem_config_loads_ca_bundle(&config));
        assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                           NULL)
               == MAGNUS_TLS_PEM_OK);

        RT119_RESET();
        RT119_CA(crl_only_path);
        config.upstreams[0].tls = false;
        config.upstream_count = 1;
        assert(!magnus_tls_pem_config_has_tls_upstream(&config));
        assert(!magnus_tls_pem_config_loads_ca_bundle(&config));
        assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                           NULL)
               == MAGNUS_TLS_PEM_OK);

        /* ...and the predicate finds an https upstream wherever it sits
         * in the list, not just at index 0. */
        RT119_RESET();
        config.upstreams[0].tls = false;
        config.upstreams[1].tls = true;
        config.upstream_count = 2;
        assert(magnus_tls_pem_config_has_tls_upstream(&config));

        /* I6. A NULL config is refused rather than dereferenced: these
         * are the predicates a future caller will reach for. */
        assert(!magnus_tls_pem_config_has_tls_upstream(NULL));
        assert(!magnus_tls_pem_config_loads_ca_bundle(NULL));
        assert(magnus_tls_pem_check_config(NULL, reason, sizeof(reason), NULL)
               == MAGNUS_TLS_PEM_PARSE);

        /* I7. `reason` is optional on every entry point, the way it is
         * for the three loaders. */
        RT119_RESET();
        RT119_SERVER(chain_path, enc_pkcs8_path);
        assert(magnus_tls_pem_check_config(&config, NULL, 0, NULL)
               == MAGNUS_TLS_PEM_ENCRYPTED);
        ERR_clear_error();

#undef RT119_RESET
#undef RT119_SERVER
#undef RT119_CA
#undef RT119_TLS_UPSTREAM
    }

    /* --- J. the validity report (cycle0431 RT-120) ------------------
     *
     * RT-119's third residual risk: neither `magnusctl check` nor the
     * worker looks at notBefore/notAfter, so a certificate every
     * verifying client rejects passes both and is served. Measured on
     * the 2.64.0 baseline in tests/test-pentest.sh RT-120 A; this
     * section is the unit-level half -- what the report CONTAINS, and
     * (just as important) what it stays silent about.
     *
     * The return value is MAGNUS_TLS_PEM_OK throughout J1-J7. That is
     * the contract and not an oversight: an expired certificate is
     * something a worker serves, so `check` reports it and keeps its
     * rc. Turning it into a refusal would re-open the check/worker
     * divergence RT-119 closed AND would make the gateway die at the
     * moment the certificate went stale. */
    {
        magnus_tls_pem_validity_report_t report;
        magnus_config_t config;
        char reason[256];
        EVP_PKEY *j_key = make_key();
        EVP_PKEY *j_ca_key = make_key();
        char *j_key_pem = pem_of_key(j_key);
        char *j_key_path = path_in_scratch("rt120.key");
        char *j_cert_path = path_in_scratch("rt120.pem");
        char rendered[32];
        struct tm parts;

        write_text(j_key_path, j_key_pem);

#define RT120_RESET()                                                         \
        do {                                                                  \
            memset(&config, 0, sizeof(config));                               \
            config.port = 8080;                                               \
            config.upstream_tls_verify = true;                                \
            memset(&report, 0xA5, sizeof(report));                            \
            reason[0] = '\0';                                                 \
        } while (0)
/* Writes `cert` (optionally followed by `extra`) as the chain and
 * points the config at it plus RT-120's own key. */
#define RT120_CHAIN(cert, extra)                                              \
        do {                                                                  \
            char *first = pem_of_cert(cert);                                  \
            char *second = (extra) != NULL ? pem_of_cert(extra) : NULL;       \
            size_t total = strlen(first)                                      \
                           + (second != NULL ? strlen(second) : 0);           \
            char *blob = malloc(total + 1);                                   \
            assert(blob != NULL);                                             \
            assert(snprintf(blob, total + 1, "%s%s", first,                          \
                     second != NULL ? second : "") >= 0);                           \
            write_text(j_cert_path, blob);                                    \
            free(blob);                                                       \
            free(first);                                                      \
            free(second);                                                     \
            assert(snprintf(config.tls_cert, sizeof(config.tls_cert), "%s",          \
                     j_cert_path) >= 0);                                            \
            assert(snprintf(config.tls_key, sizeof(config.tls_key), "%s",            \
                     j_key_path) >= 0);                                             \
            config.has_tls = true;                                            \
        } while (0)

        /* J1. notAfter two days in the past. Reported as EXPIRED, at
         * depth 0, with the magnitude the operator needs -- and the
         * material still LOADS, so rc is unchanged. */
        {
            X509 *expired = make_cert_window("rt120-expired", j_key, NULL,
                                             j_key, false,
                                             -40 * 86400, -2 * 86400);
            RT120_RESET();
            RT120_CHAIN(expired, NULL);
            assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_OK);
            assert(report.examined == 1);
            assert(report.flagged == 1 && report.stored == 1);
            assert(report.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED);
            assert(report.certs[0].depth == 0);
            assert(strstr(report.certs[0].subject, "rt120-expired") != NULL);
            /* ~2 days ago, allowing for the seconds this test takes. */
            assert(report.certs[0].seconds >= 2 * 86400 - 60);
            assert(report.certs[0].seconds <= 2 * 86400 + 60);
            /* The rendered strings are the certificate's own dates, not
             * a re-derivation: compare against ASN1_TIME_to_tm() of the
             * very same field. */
            memset(&parts, 0, sizeof(parts));
            assert(ASN1_TIME_to_tm(X509_get0_notAfter(expired), &parts) == 1);
            assert(snprintf(rendered, sizeof(rendered),
                     "%04d-%02d-%02d %02d:%02d:%02d UTC",
                     (parts.tm_year + 1900) % 10000, (parts.tm_mon + 1) % 100,
                     parts.tm_mday % 100, parts.tm_hour % 100,
                     parts.tm_min % 100, parts.tm_sec % 100) >= 0);
            assert(strcmp(report.certs[0].not_after, rendered) == 0);
            assert(strstr(report.certs[0].not_before, "UTC") != NULL);
            X509_free(expired);
        }

        /* J2. notBefore five days in the future -- the same rejection
         * from the other side, and a different operator action (a
         * clock, not a renewal), so it is a state of its own. */
        {
            X509 *future = make_cert_window("rt120-future", j_key, NULL,
                                            j_key, false,
                                            5 * 86400, 40 * 86400);
            RT120_RESET();
            RT120_CHAIN(future, NULL);
            assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_OK);
            assert(report.examined == 1 && report.flagged == 1);
            assert(report.certs[0].state
                   == MAGNUS_TLS_PEM_VALIDITY_NOT_YET_VALID);
            assert(report.certs[0].seconds >= 5 * 86400 - 60);
            assert(report.certs[0].seconds <= 5 * 86400);
            X509_free(future);
        }

        /* J3. The silence that makes the warning worth reading. The
         * RT-117 chain is three certificates with 1-day windows -- the
         * shape every TLS fixture in this tree has -- and the report
         * must be EMPTY while still saying it looked at all three. */
        {
            RT120_RESET();
            assert(snprintf(config.tls_cert, sizeof(config.tls_cert), "%s",
                     chain_path) >= 0);
            assert(snprintf(config.tls_key, sizeof(config.tls_key), "%s", key_path) >= 0);
            config.has_tls = true;
            assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_OK);
            assert(report.examined == 3);
            assert(report.flagged == 0 && report.stored == 0);
        }

        /* J4. A 90-day certificate with 12 days left: inside the
         * notice window, and long-lived enough for the notice to mean
         * something. */
        {
            X509 *soon = make_cert_window("rt120-soon", j_key, NULL, j_key,
                                          false, -78 * 86400, 12 * 86400);
            RT120_RESET();
            RT120_CHAIN(soon, NULL);
            assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_OK);
            assert(report.flagged == 1);
            assert(report.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
            assert(report.certs[0].seconds <= 12 * 86400);
            assert(report.certs[0].seconds >= 12 * 86400 - 60);
            X509_free(soon);
        }

        /* J5. THE NOISE GATE, and the reason the notice has two
         * conditions rather than one. A 20-day certificate with 5 days
         * left is just as close to notAfter as J4 -- and says nothing,
         * because its whole lifetime is shorter than the notice
         * window, so the notice would fire from issuance to expiry on
         * every single run and teach the operator to skip warning
         * lines. Short-lived certificates are not hypothetical: ACME
         * is standardising 6-day profiles and this tree's own fixtures
         * are all `-days 1`. */
        {
            X509 *short_span = make_cert_window("rt120-shortspan", j_key,
                                                NULL, j_key, false,
                                                -15 * 86400, 5 * 86400);
            RT120_RESET();
            RT120_CHAIN(short_span, NULL);
            assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_OK);
            assert(report.examined == 1);
            assert(report.flagged == 0 && report.stored == 0);
            X509_free(short_span);
        }

        /* J6. The other half of the same gate: long-lived, and not
         * close to notAfter. A one-year certificate on its first day
         * must be silent -- otherwise every healthy deployment warns. */
        {
            X509 *healthy = make_cert_window("rt120-healthy", j_key, NULL,
                                             j_key, false, -86400,
                                             364 * 86400);
            RT120_RESET();
            RT120_CHAIN(healthy, NULL);
            assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_OK);
            assert(report.flagged == 0);
            X509_free(healthy);
        }

        /* J7. The chain decision: each certificate judged on its own
         * window, in file order. An EXPIRED INTERMEDIATE under a leaf
         * that is perfectly in force is reported -- at depth 1, naming
         * that certificate -- because a client without that
         * intermediate cached fails the handshake exactly as it would
         * on an expired leaf, and the file to fix is a different one.
         * Reporting only the chain's intersected window would have
         * said "expired" without saying WHICH. */
        {
            X509 *expired_ca = make_cert_window("rt120-expired-ca", j_ca_key,
                                                NULL, j_ca_key, true,
                                                -400 * 86400, -3 * 86400);
            X509 *live_leaf = make_cert_window("localhost", j_key, expired_ca,
                                               j_ca_key, false, 0, 86400);
            RT120_RESET();
            RT120_CHAIN(live_leaf, expired_ca);
            assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_OK);
            assert(report.examined == 2);
            assert(report.flagged == 1 && report.stored == 1);
            assert(report.certs[0].depth == 1);
            assert(report.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED);
            assert(strstr(report.certs[0].subject, "rt120-expired-ca")
                   != NULL);
            X509_free(live_leaf);
            X509_free(expired_ca);
        }

        /* J8. The report is zeroed on entry, so a caller may read it
         * after ANY return -- including the ones where no chain was
         * ever loaded. `examined == 0` is how "nothing was looked at"
         * is told apart from "nothing was wrong". */
        {
            /* No tls_cert at all. */
            RT120_RESET();
            assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_OK);
            assert(report.examined == 0 && report.flagged == 0
                   && report.stored == 0);
            /* An unreadable tls_cert: refused, and still readable. */
            RT120_RESET();
            assert(snprintf(config.tls_cert, sizeof(config.tls_cert), "%s",
                     absent_path) >= 0);
            assert(snprintf(config.tls_key, sizeof(config.tls_key), "%s", j_key_path) >= 0);
            config.has_tls = true;
            assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_FILE);
            assert(report.examined == 0 && report.flagged == 0);
            /* NULL config: the report is still zeroed before the
             * refusal. */
            RT120_RESET();
            assert(magnus_tls_pem_check_config(NULL, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_PARSE);
            assert(report.examined == 0 && report.flagged == 0);
        }

        /* J9. The report is filled BEFORE the key is judged, so a
         * refusal on the key does not hide an expired certificate
         * behind it -- the operator would otherwise fix the key only
         * to find the expiry on the next run. */
        {
            X509 *expired = make_cert_window("rt120-expired-pair", j_key,
                                             NULL, j_key, false,
                                             -40 * 86400, -2 * 86400);
            RT120_RESET();
            RT120_CHAIN(expired, NULL);
            /* ...with a key that belongs to something else. */
            assert(snprintf(config.tls_key, sizeof(config.tls_key), "%s",
                     other_key_path) >= 0);
            assert(magnus_tls_pem_check_config(&config, reason, sizeof(reason),
                                               &report)
                   == MAGNUS_TLS_PEM_PARSE);
            assert(strstr(reason, "tls_key: ") == reason);
            assert(strstr(reason, "match") != NULL);
            assert(report.examined == 1 && report.flagged == 1);
            assert(report.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED);
            ERR_clear_error();
            X509_free(expired);
        }

        /* J10. `report` stays optional, like `reason`. */
        {
            X509 *expired = make_cert_window("rt120-optional", j_key, NULL,
                                             j_key, false,
                                             -40 * 86400, -2 * 86400);
            RT120_RESET();
            RT120_CHAIN(expired, NULL);
            assert(magnus_tls_pem_check_config(&config, NULL, 0, NULL)
                   == MAGNUS_TLS_PEM_OK);
            X509_free(expired);
        }

#undef RT120_RESET
#undef RT120_CHAIN
        check_cleanup(unlink(j_cert_path), "unlink(j_cert_path)");
        check_cleanup(unlink(j_key_path), "unlink(j_key_path)");
        free(j_cert_path);
        free(j_key_path);
        free(j_key_pem);
        EVP_PKEY_free(j_key);
        EVP_PKEY_free(j_ca_key);
    }

    /* --- K. the worker's own re-judgement (cycle1231 RT-123) ---------
     *
     * RT-120 answered the validity question at CONFIG time. A
     * certificate window is the one property of a configuration that
     * goes bad with no configuration change at all, so the judge that
     * matters is the running worker -- and on the 2.66.0 baseline the
     * running worker said nothing at all (tests/test-pentest.sh RT-123
     * A measures that on the real binary: a worker crossed its own
     * notAfter mid-service, kept answering 200, and changed no
     * diagnostic line, no access-log field and no /metrics series).
     *
     * This section is the unit-level half, and it pins three things:
     *
     *   1. magnus_tls_pem_report_validity() grades a LIVE context by
     *      the identical rules magnus_tls_pem_check_config() uses --
     *      the same implementation, so `check` and the worker can never
     *      drift into disagreeing about the same bytes.
     *   2. The report now carries a COUNTDOWN (remaining_seconds, and
     *      the same instant as not_after_epoch), filled for a perfectly
     *      healthy chain too and NOT subject to RT-120's span gate.
     *      That asymmetry is the point: `certs[]` is a notice and the
     *      countdown is a measurement, so a one-day certificate that
     *      RT-120 deliberately says nothing about still publishes its
     *      real remaining time for a dashboard to graph.
     *   3. magnus_tls_pem_count_anchors() answers the CA-bundle half
     *      as two numbers and never as a warning -- see its own
     *      contract for why per-anchor warnings would be noise about a
     *      bundle that is working correctly. */
    {
        magnus_tls_pem_validity_report_t report;
        EVP_PKEY *k_key = make_key();
        EVP_PKEY *k_ca_key = make_key();
        char *k_key_pem = pem_of_key(k_key);
        char *k_key_path = path_in_scratch("rt123.key");
        char *k_cert_path = path_in_scratch("rt123.pem");
        char *k_bundle_path = path_in_scratch("rt123-bundle.pem");
        char rendered[64];
        SSL_CTX *context;

        write_text(k_key_path, k_key_pem);

/* Loads `cert` (optionally followed by `extra`, in file order) into a
 * fresh server context through the worker's own loader, exactly as
 * magnus_apply_config() does, and re-judges it from that LIVE context
 * -- never from a second read of the file. */
#define RT123_JUDGE(cert, extra)                                              \
        do {                                                                  \
            char *first = pem_of_cert(cert);                                  \
            char *second = (extra) != NULL ? pem_of_cert(extra) : NULL;       \
            size_t total = strlen(first)                                      \
                           + (second != NULL ? strlen(second) : 0);           \
            char *blob = malloc(total + 1);                                   \
            assert(blob != NULL);                                             \
            assert(snprintf(blob, total + 1, "%s%s", first,                          \
                     second != NULL ? second : "") >= 0);                           \
            write_text(k_cert_path, blob);                                    \
            free(blob);                                                       \
            free(first);                                                      \
            free(second);                                                     \
            context = new_server_context();                                   \
            assert(magnus_tls_pem_use_certificate_chain(context, k_cert_path, \
                                                        NULL, 0)              \
                   == MAGNUS_TLS_PEM_OK);                                     \
            memset(&report, 0xA5, sizeof(report));                            \
            magnus_tls_pem_report_validity(context, &report);                  \
        } while (0)

        /* K1. A HEALTHY long-lived certificate. Nothing is flagged --
         * RT-120's silence is unchanged -- and yet the countdown is
         * there, which is the whole addition: a series that only
         * appears once something is already wrong cannot be the series
         * an alert rule watches. */
        {
            X509 *healthy = make_cert_window("rt123-healthy", k_key, NULL,
                                             k_key, false, 0, 365 * 86400);
            time_t before = time(NULL);
            RT123_JUDGE(healthy, NULL);
            assert(report.examined == 1);
            assert(report.flagged == 0 && report.stored == 0);
            assert(report.remaining_known);
            assert(report.remaining_seconds >= 365 * 86400 - 120);
            assert(report.remaining_seconds <= 365 * 86400 + 120);
            /* not_after_epoch is the SAME instant, derived from the one
             * reading the judgement was taken at rather than from a
             * second clock read -- so the two can never disagree. */
            assert(report.not_after_epoch
                   >= (long long) before + report.remaining_seconds - 5);
            assert(report.not_after_epoch
                   <= (long long) before + report.remaining_seconds + 5);
            SSL_CTX_free(context);
            X509_free(healthy);
        }

        /* K2. EXPIRED. The grade is RT-120's, unchanged, and the
         * countdown has gone NEGATIVE -- which is the state this whole
         * round exists to make visible, and is why the field is signed
         * rather than clamped at zero. */
        {
            X509 *expired = make_cert_window("rt123-expired", k_key, NULL,
                                             k_key, false,
                                             -40 * 86400, -2 * 86400);
            RT123_JUDGE(expired, NULL);
            assert(report.examined == 1 && report.flagged == 1);
            assert(report.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED);
            assert(report.certs[0].depth == 0);
            assert(strstr(report.certs[0].subject, "rt123-expired") != NULL);
            assert(report.remaining_known);
            assert(report.remaining_seconds < 0);
            assert(report.remaining_seconds <= -2 * 86400 + 120);
            assert(report.remaining_seconds >= -2 * 86400 - 120);
            SSL_CTX_free(context);
            X509_free(expired);
        }

        /* K3. The span gate does NOT reach the countdown. A one-day
         * certificate -- the shape every TLS fixture in this tree has,
         * and the shape ACME's 6-day profiles are standardising -- is
         * still silent in `certs[]` (RT-120 C's own decision, which an
         * operator relies on) while reporting its real remaining time.
         * A notice is withheld because a human can do nothing about it;
         * a measurement is not a notice. */
        {
            X509 *one_day = make_cert_window("rt123-oneday", k_key, NULL,
                                             k_key, false, 0, 86400);
            RT123_JUDGE(one_day, NULL);
            assert(report.examined == 1);
            assert(report.flagged == 0);
            assert(report.remaining_known);
            assert(report.remaining_seconds > 86400 - 120);
            assert(report.remaining_seconds <= 86400);
            SSL_CTX_free(context);
            X509_free(one_day);
        }

        /* K4. A chain: live leaf, EXPIRED intermediate. The countdown
         * is the MINIMUM over the chain and not the leaf's, because an
         * intermediate that dies first kills the handshake first --
         * and the per-certificate record still names WHICH file to
         * replace, which an intersected window alone could not. */
        {
            X509 *expired_ca = make_cert_window("rt123-expired-ca", k_ca_key,
                                                NULL, k_ca_key, true,
                                                -400 * 86400, -3 * 86400);
            X509 *live_leaf = make_cert_window("localhost", k_key, expired_ca,
                                               k_ca_key, false,
                                               -86400, 300 * 86400);
            RT123_JUDGE(live_leaf, expired_ca);
            assert(report.examined == 2);
            assert(report.flagged == 1 && report.stored == 1);
            assert(report.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED);
            assert(report.certs[0].depth == 1);
            assert(strstr(report.certs[0].subject, "rt123-expired-ca")
                   != NULL);
            assert(report.remaining_known);
            /* The intermediate's -3 days, NOT the leaf's +300. */
            assert(report.remaining_seconds < 0);
            assert(report.remaining_seconds <= -3 * 86400 + 120);
            SSL_CTX_free(context);
            X509_free(live_leaf);
            X509_free(expired_ca);
        }

        /* K5. "Nothing was looked at" is a distinct answer from "no
         * findings", in the countdown as well as in `examined`: a
         * context with no certificate in it reports remaining_known
         * false, so nobody can read 0 as "expires right now". And the
         * report is zeroed by this entry point itself -- the worker
         * passes one straight in, with no material pass in front of it
         * to do the zeroing. */
        {
            memset(&report, 0xA5, sizeof(report));
            context = new_server_context();
            magnus_tls_pem_report_validity(context, &report);
            assert(report.examined == 0 && report.flagged == 0);
            assert(report.stored == 0);
            assert(!report.remaining_known);
            SSL_CTX_free(context);

            memset(&report, 0xA5, sizeof(report));
            magnus_tls_pem_report_validity(NULL, &report);
            assert(report.examined == 0 && !report.remaining_known);
            /* Both arguments NULL-safe: the worker calls this from a
             * periodic sweep that must not be able to crash it. */
            magnus_tls_pem_report_validity(NULL, NULL);
        }

        /* K6. The CA-bundle half, as a COUNT. A bundle with one live
         * anchor and one expired one reports 2 and 1 -- which is
         * exactly the shape an ordinary cross-signed public store has,
         * and exactly why `expired > 0` must not be read as breakage.
         * The condition that is breakage is expired == total. */
        {
            X509 *live_anchor = make_cert_window("rt123-anchor-live", k_ca_key,
                                                 NULL, k_ca_key, true,
                                                 -86400, 500 * 86400);
            X509 *dead_anchor = make_cert_window("rt123-anchor-dead", k_key,
                                                 NULL, k_key, true,
                                                 -900 * 86400, -30 * 86400);
            char *live_pem = pem_of_cert(live_anchor);
            char *dead_pem = pem_of_cert(dead_anchor);
            size_t total_length = strlen(live_pem) + strlen(dead_pem);
            assert(total_length < (size_t) -1);
            char *blob = malloc(total_length + 1);
            size_t anchors = 99;
            size_t expired_anchors = 99;

            assert(blob != NULL);
            if (blob == NULL) abort();
            assert(snprintf(blob, total_length + 1, "%s%s", live_pem, dead_pem) >= 0);
            write_text(k_bundle_path, blob);
            context = SSL_CTX_new(TLS_client_method());
            assert(context != NULL);
            if (context == NULL) abort();
            assert(magnus_tls_pem_load_verify_file(context, k_bundle_path,
                                                   NULL, 0)
                   == MAGNUS_TLS_PEM_OK);
            magnus_tls_pem_count_anchors(context, &anchors, &expired_anchors);
            assert(anchors == 2);
            assert(expired_anchors == 1);
            /* Either output may be dropped, and a NULL context answers
             * 0 of 0 rather than crashing -- the gauge is published
             * from a sweep, so every argument shape has to be safe. */
            anchors = 99;
            magnus_tls_pem_count_anchors(context, &anchors, NULL);
            assert(anchors == 2);
            expired_anchors = 99;
            magnus_tls_pem_count_anchors(context, NULL, &expired_anchors);
            assert(expired_anchors == 1);
            magnus_tls_pem_count_anchors(NULL, &anchors, &expired_anchors);
            assert(anchors == 0 && expired_anchors == 0);
            magnus_tls_pem_count_anchors(NULL, NULL, NULL);
            SSL_CTX_free(context);
            free(blob);
            free(live_pem);
            free(dead_pem);
            X509_free(live_anchor);
            X509_free(dead_anchor);
        }

        /* K7. Why the gauge is published only for an EXPLICIT bundle.
         *
         * A context left on the default verify paths is not a store
         * this function can count: OpenSSL installs a file lookup and a
         * hashed-directory lookup there, and only the file half is
         * loaded up front -- the directory half is resolved per
         * verification and never enters the store. Whatever this
         * returns for such a context is therefore a PARTIAL trust
         * store, and publishing a partial count as a total is worse
         * than publishing nothing, which is what
         * magnus_upstream_ca_bundle_loaded in src/magnus.c gates on.
         *
         * The assertion here is accordingly the host-independent one --
         * the call is safe and self-consistent -- and not a count,
         * because the count legitimately differs between builds (0 on a
         * certificate-directory-only configuration, the bundle's size
         * on this host's own /etc/pki/tls/cert.pem). That variability
         * IS the finding. */
        {
            size_t anchors = 99;
            size_t expired_anchors = 99;
            context = SSL_CTX_new(TLS_client_method());
            assert(context != NULL);
            if (context == NULL) abort();
            if (SSL_CTX_set_default_verify_paths(context) != 1) {
                SSL_CTX_free(context);
                abort();
            }
            magnus_tls_pem_count_anchors(context, &anchors, &expired_anchors);
            assert(anchors != 99 && expired_anchors != 99);
            assert(expired_anchors <= anchors);
            SSL_CTX_free(context);
        }

        /* K8. The shared duration renderer: one finding must not
         * render two ways between `magnusctl check` and the worker,
         * which is why cycle0431's magnusctl_render_duration() became
         * this. Same arithmetic, same boundaries. */
        {
            magnus_tls_pem_render_duration(0, rendered, sizeof(rendered));
            assert(strcmp(rendered, "0m 0s") == 0);
            magnus_tls_pem_render_duration(59, rendered, sizeof(rendered));
            assert(strcmp(rendered, "0m 59s") == 0);
            magnus_tls_pem_render_duration(60, rendered, sizeof(rendered));
            assert(strcmp(rendered, "1m 0s") == 0);
            magnus_tls_pem_render_duration(3600, rendered, sizeof(rendered));
            assert(strcmp(rendered, "1h 0m") == 0);
            magnus_tls_pem_render_duration(86400, rendered, sizeof(rendered));
            assert(strcmp(rendered, "1d 0h 0m") == 0);
            magnus_tls_pem_render_duration(12 * 86400 + 3 * 3600 + 20 * 60,
                                           rendered, sizeof(rendered));
            assert(strcmp(rendered, "12d 3h 20m") == 0);
            /* Negative is clamped, not printed as a negative duration:
             * the record's own `seconds` is a magnitude and the state
             * carries the direction. */
            magnus_tls_pem_render_duration(-5, rendered, sizeof(rendered));
            assert(strcmp(rendered, "0m 0s") == 0);
            /* NULL / zero capacity are no-ops, not writes. */
            magnus_tls_pem_render_duration(60, NULL, 16);
            magnus_tls_pem_render_duration(60, rendered, 0);
            assert(strcmp(rendered, "0m 0s") == 0);
        }

        /* K9. `check` and the worker reach the IDENTICAL verdict over
         * the identical bytes -- the parity RT-119 bought, extended to
         * the new judge. Same file, both entry points, field for
         * field. */
        {
            X509 *expired = make_cert_window("rt123-parity", k_key, NULL,
                                             k_key, false,
                                             -40 * 86400, -2 * 86400);
            magnus_tls_pem_validity_report_t check_report;
            magnus_config_t parity_config;

            RT123_JUDGE(expired, NULL);
            memset(&parity_config, 0, sizeof(parity_config));
            parity_config.port = 8080;
            parity_config.upstream_tls_verify = true;
            parity_config.has_tls = true;
            assert(snprintf(parity_config.tls_cert, sizeof(parity_config.tls_cert),
                     "%s", k_cert_path) >= 0);
            assert(snprintf(parity_config.tls_key, sizeof(parity_config.tls_key),
                     "%s", k_key_path) >= 0);
            memset(&check_report, 0xA5, sizeof(check_report));
            assert(magnus_tls_pem_check_config(&parity_config, NULL, 0,
                                               &check_report)
                   == MAGNUS_TLS_PEM_OK);
            assert(check_report.examined == report.examined);
            assert(check_report.flagged == report.flagged);
            assert(check_report.stored == report.stored);
            assert(check_report.certs[0].state == report.certs[0].state);
            assert(check_report.certs[0].depth == report.certs[0].depth);
            assert(strcmp(check_report.certs[0].not_after,
                          report.certs[0].not_after) == 0);
            assert(strcmp(check_report.certs[0].not_before,
                          report.certs[0].not_before) == 0);
            assert(check_report.remaining_known == report.remaining_known);
            /* Taken seconds apart, so the magnitudes agree to within
             * the time this test takes rather than exactly. */
            assert(check_report.remaining_seconds
                   >= report.remaining_seconds - 60);
            assert(check_report.remaining_seconds
                   <= report.remaining_seconds + 60);
            SSL_CTX_free(context);
            X509_free(expired);
        }

#undef RT123_JUDGE
        check_cleanup(unlink(k_bundle_path), "unlink(k_bundle_path)");
        check_cleanup(unlink(k_cert_path), "unlink(k_cert_path)");
        check_cleanup(unlink(k_key_path), "unlink(k_key_path)");
        free(k_bundle_path);
        free(k_cert_path);
        free(k_key_path);
        free(k_key_pem);
        EVP_PKEY_free(k_key);
        EVP_PKEY_free(k_ca_key);
    }

    /* --- L. RT-151: trust-store anchor validity & check/worker parity - */
    {
        EVP_PKEY *l_key1 = make_key();
        EVP_PKEY *l_key2 = make_key();
        char *l_bundle_path = path_in_scratch("rt151-bundle.pem");
        X509 *ca_healthy = make_cert_window("rt151-ca-healthy", l_key1, NULL,
                                            l_key1, true, -86400, 365 * 86400);
        X509 *ca_exp_old = make_cert_window("rt151-ca-exp-old", l_key1, NULL,
                                            l_key1, true, -500 * 86400,
                                            -30 * 86400);
        X509 *ca_exp_recent = make_cert_window("rt151-ca-exp-recent", l_key2,
                                               NULL, l_key2, true,
                                               -400 * 86400, -2 * 86400);
        X509 *ca_nyv_early = make_cert_window("rt151-ca-nyv-early", l_key1,
                                              NULL, l_key1, true,
                                              5 * 86400, 365 * 86400);
        X509 *ca_nyv_late = make_cert_window("rt151-ca-nyv-late", l_key2, NULL,
                                             l_key2, true,
                                             20 * 86400, 365 * 86400);
        X509 *ca_expiring = make_cert_window("rt151-ca-expiring", l_key2, NULL,
                                             l_key2, true, -78 * 86400,
                                             12 * 86400);
        X509 *ca_oneday = make_cert_window("rt151-ca-oneday", l_key1, NULL,
                                           l_key1, true, 0, 86400);
        magnus_tls_pem_anchor_report_t ar;

#define RT151_LOAD_ANCHORS(cert1, cert2, out_report)                          \
        do {                                                                  \
            char *p1 = pem_of_cert(cert1);                                    \
            char *p2 = (cert2) != NULL ? pem_of_cert(cert2) : NULL;           \
            if (p1 == NULL || ((cert2) != NULL && p2 == NULL)) abort();       \
            size_t first_len = strlen(p1);                                    \
            size_t second_len = p2 != NULL ? strlen(p2) : 0;                  \
            if (first_len >= SIZE_MAX - second_len) abort();                  \
            size_t len = first_len + second_len;                              \
            char *blob = malloc(len + 1);                                     \
            if (blob == NULL) abort();                                        \
            int rendered = snprintf(blob, len + 1, "%s%s", p1,                \
                                    p2 != NULL ? p2 : "");                    \
            if (rendered < 0 || (size_t) rendered != len) abort();            \
            SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());                  \
            assert(blob != NULL && ctx != NULL);                              \
            write_text(l_bundle_path, blob);                                  \
            assert(magnus_tls_pem_load_verify_file(ctx, l_bundle_path,        \
                                                   NULL, 0)                   \
                   == MAGNUS_TLS_PEM_OK);                                     \
            memset((out_report), 0xA5, sizeof(*(out_report)));                \
            magnus_tls_pem_report_anchors(ctx, (out_report));                 \
            SSL_CTX_free(ctx);                                                \
            free(blob);                                                       \
            free(p1);                                                         \
            free(p2);                                                         \
        } while (0)

        /* L1. Healthy single anchor -> OK, usable=1, positive countdown. */
        RT151_LOAD_ANCHORS(ca_healthy, NULL, &ar);
        assert(ar.total == 1 && ar.usable == 1);
        assert(ar.expired == 0 && ar.not_yet_valid == 0 && ar.expiring == 0);
        assert(ar.state == MAGNUS_TLS_PEM_VALIDITY_OK);
        assert(ar.remaining_known && ar.remaining_seconds > 300 * 86400);

        /* L2. Cross-signed negative control (1 live + 1 expired) -> OK. */
        RT151_LOAD_ANCHORS(ca_healthy, ca_exp_recent, &ar);
        assert(ar.total == 2 && ar.usable == 1 && ar.expired == 1);
        assert(ar.state == MAGNUS_TLS_PEM_VALIDITY_OK);
        assert(ar.remaining_known && ar.remaining_seconds > 300 * 86400);

        /* L3. Rotation negative control (1 healthy + 1 expiring) -> OK. */
        RT151_LOAD_ANCHORS(ca_healthy, ca_expiring, &ar);
        assert(ar.total == 2 && ar.usable == 2 && ar.expiring == 1);
        assert(ar.state == MAGNUS_TLS_PEM_VALIDITY_OK);

        /* L4. Short-lived 1-day fixture -> span gate keeps it OK (silent). */
        RT151_LOAD_ANCHORS(ca_oneday, NULL, &ar);
        assert(ar.total == 1 && ar.usable == 1 && ar.expiring == 0);
        assert(ar.state == MAGNUS_TLS_PEM_VALIDITY_OK);
        assert(ar.remaining_known && ar.remaining_seconds > 0);

        /* L5. All-expired (2 expired) -> EXPIRED, picks latest-expired,
         * negative countdown. */
        RT151_LOAD_ANCHORS(ca_exp_old, ca_exp_recent, &ar);
        assert(ar.total == 2 && ar.usable == 0 && ar.expired == 2);
        assert(ar.state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED);
        assert(strstr(ar.subject, "rt151-ca-exp-recent") != NULL);
        assert(ar.remaining_known && ar.remaining_seconds < 0);
        assert(ar.seconds >= 2 * 86400 - 120 && ar.seconds <= 2 * 86400 + 120);

        /* L6. All-not-yet-valid (2 NYV) -> NOT_YET_VALID, picks earliest. */
        RT151_LOAD_ANCHORS(ca_nyv_late, ca_nyv_early, &ar);
        assert(ar.total == 2 && ar.usable == 0 && ar.not_yet_valid == 2);
        assert(ar.expired == 0);
        assert(ar.state == MAGNUS_TLS_PEM_VALIDITY_NOT_YET_VALID);
        assert(strstr(ar.subject, "rt151-ca-nyv-early") != NULL);
        assert(ar.seconds >= 5 * 86400 - 120 && ar.seconds <= 5 * 86400 + 120);

        /* L7. Mixed expired + not-yet-valid -> 0 usable, EXPIRED state
         * with both counts preserved. */
        RT151_LOAD_ANCHORS(ca_exp_recent, ca_nyv_early, &ar);
        assert(ar.total == 2 && ar.usable == 0);
        assert(ar.expired == 1 && ar.not_yet_valid == 1);
        assert(ar.state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED);

        /* L8. All usable anchors expiring (1 expiring + 1 expired) ->
         * EXPIRING, because the last usable anchor expires in 12d. */
        RT151_LOAD_ANCHORS(ca_expiring, ca_exp_old, &ar);
        assert(ar.total == 2 && ar.usable == 1 && ar.expired == 1);
        assert(ar.expiring == 1);
        assert(ar.state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
        assert(strstr(ar.subject, "rt151-ca-expiring") != NULL);
        assert(ar.remaining_known && ar.remaining_seconds > 11 * 86400);

        /* L9. Parity: magnus_tls_pem_check_config() fills report->anchors
         * identically when CA bundle is active, and leaves total=0 when
         * inert (no https:// upstream or upstream_tls_verify = off). */
        {
            magnus_config_t cfg;
            magnus_tls_pem_validity_report_t vrep;

            RT151_LOAD_ANCHORS(ca_exp_recent, NULL, &ar);
            memset(&cfg, 0, sizeof(cfg));
            cfg.port = 8080;
            cfg.upstream_count = 1;
            cfg.upstreams[0].tls = true;
            cfg.upstream_tls_verify = true;
            cfg.has_upstream_tls_ca_file = true;
            int written = snprintf(cfg.upstream_tls_ca_file,
                                   sizeof(cfg.upstream_tls_ca_file),
                                   "%s", l_bundle_path);
            if (written < 0 || (size_t) written >= sizeof(cfg.upstream_tls_ca_file))
                abort();
            assert(magnus_tls_pem_check_config(&cfg, NULL, 0, &vrep)
                   == MAGNUS_TLS_PEM_OK);
            assert(vrep.examined == 0);
            assert(vrep.anchors.total == ar.total);
            assert(vrep.anchors.usable == ar.usable);
            assert(vrep.anchors.expired == ar.expired);
            assert(vrep.anchors.state == ar.state);
            assert(strcmp(vrep.anchors.not_after, ar.not_after) == 0);

            /* Inert: upstream_tls_verify = off -> anchors.total == 0. */
            cfg.upstream_tls_verify = false;
            assert(magnus_tls_pem_check_config(&cfg, NULL, 0, &vrep)
                   == MAGNUS_TLS_PEM_OK);
            assert(vrep.anchors.total == 0);
            assert(vrep.anchors.state == MAGNUS_TLS_PEM_VALIDITY_OK);
        }

        /* L10. NULL safety. */
        memset(&ar, 0xA5, sizeof(ar));
        magnus_tls_pem_report_anchors(NULL, &ar);
        assert(ar.total == 0 && !ar.remaining_known);
        magnus_tls_pem_report_anchors(NULL, NULL);

#undef RT151_LOAD_ANCHORS
        check_cleanup(unlink(l_bundle_path), "unlink(l_bundle_path)");
        free(l_bundle_path);
        X509_free(ca_healthy);
        X509_free(ca_exp_old);
        X509_free(ca_exp_recent);
        X509_free(ca_nyv_early);
        X509_free(ca_nyv_late);
        X509_free(ca_expiring);
        X509_free(ca_oneday);
        EVP_PKEY_free(l_key1);
        EVP_PKEY_free(l_key2);
    }

    /* --- M. RT-172: short-lived proportional expiring window &
     * exact-boundary remaining_seconds alignment -------------------- */
    {
        EVP_PKEY *m_key = make_key();
        EVP_PKEY *m_ca_key = make_key();
        char *m_key_pem = pem_of_key(m_key);
        char *m_key_path = path_in_scratch("rt172.key");
        char *m_cert_path = path_in_scratch("rt172.pem");
        char *m_bundle_path = path_in_scratch("rt172-bundle.pem");
        magnus_tls_pem_validity_report_t vrep;
        magnus_tls_pem_anchor_report_t arep;

        write_text(m_key_path, m_key_pem);

#define RT172_JUDGE_CERT(cert, out_rep)                                       \
        do {                                                                  \
            char *pem_txt = pem_of_cert(cert);                                \
            SSL_CTX *ctx = new_server_context();                              \
            write_text(m_cert_path, pem_txt);                                 \
            free(pem_txt);                                                    \
            assert(magnus_tls_pem_use_certificate_chain(ctx, m_cert_path,     \
                                                        NULL, 0)              \
                   == MAGNUS_TLS_PEM_OK);                                     \
            memset((out_rep), 0xA5, sizeof(*(out_rep)));                      \
            magnus_tls_pem_report_validity(ctx, (out_rep));                   \
            SSL_CTX_free(ctx);                                                \
        } while (0)

#define RT172_JUDGE_ANCHORS(cert1, cert2, out_rep)                            \
        do {                                                                  \
            char *p1 = pem_of_cert(cert1);                                    \
            char *p2 = (cert2) != NULL ? pem_of_cert(cert2) : NULL;           \
            size_t len = strlen(p1) + (p2 != NULL ? strlen(p2) : 0);          \
            char *blob = malloc(len + 1);                                     \
            SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());                  \
            assert(blob != NULL && ctx != NULL);                              \
            assert(snprintf(blob, len + 1, "%s%s", p1,                        \
                            p2 != NULL ? p2 : "") >= 0);                      \
            write_text(m_bundle_path, blob);                                  \
            assert(magnus_tls_pem_load_verify_file(ctx, m_bundle_path,        \
                                                   NULL, 0)                   \
                   == MAGNUS_TLS_PEM_OK);                                     \
            memset((out_rep), 0xA5, sizeof(*(out_rep)));                      \
            magnus_tls_pem_report_anchors(ctx, (out_rep));                    \
            SSL_CTX_free(ctx);                                                \
            free(blob);                                                       \
            free(p1);                                                         \
            free(p2);                                                         \
        } while (0)

        /* M1. 1-day short-lived cert (span = 86400s, 20% = 17280s):
         * warns at 5s, 10s, and 4h left; stays silent at 12h left and
         * at issuance (negative controls). */
        {
            X509 *c_5s = make_cert_window("rt172-1d-5s", m_key, NULL, m_key,
                                          false, -86395, 5);
            X509 *c_10s = make_cert_window("rt172-1d-10s", m_key, NULL, m_key,
                                           false, -86390, 10);
            X509 *c_4h = make_cert_window("rt172-1d-4h", m_key, NULL, m_key,
                                          false, -72000, 14400);
            X509 *c_12h = make_cert_window("rt172-1d-12h", m_key, NULL, m_key,
                                           false, -43200, 43200);
            X509 *c_fresh = make_cert_window("rt172-1d-fresh", m_key, NULL,
                                             m_key, false, 0, 86400);

            RT172_JUDGE_CERT(c_5s, &vrep);
            assert(vrep.examined == 1 && vrep.flagged == 1);
            assert(vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
            assert(vrep.certs[0].short_lived_notice);
            assert(vrep.certs[0].seconds >= 1 && vrep.certs[0].seconds <= 5);

            RT172_JUDGE_CERT(c_10s, &vrep);
            assert(vrep.examined == 1 && vrep.flagged == 1);
            assert(vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
            assert(vrep.certs[0].short_lived_notice);

            RT172_JUDGE_CERT(c_4h, &vrep);
            assert(vrep.examined == 1 && vrep.flagged == 1);
            assert(vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
            assert(vrep.certs[0].short_lived_notice);

            RT172_JUDGE_CERT(c_12h, &vrep);
            assert(vrep.examined == 1 && vrep.flagged == 0);

            RT172_JUDGE_CERT(c_fresh, &vrep);
            assert(vrep.examined == 1 && vrep.flagged == 0);

            X509_free(c_5s);
            X509_free(c_10s);
            X509_free(c_4h);
            X509_free(c_12h);
            X509_free(c_fresh);
        }

        /* M2. 60-second cert (20% = 12s): warns at 10s and 2s left;
         * silent at 30s left and at issuance. */
        {
            X509 *c_10s = make_cert_window("rt172-60s-10s", m_key, NULL, m_key,
                                           false, -50, 10);
            X509 *c_2s = make_cert_window("rt172-60s-2s", m_key, NULL, m_key,
                                          false, -58, 2);
            X509 *c_30s = make_cert_window("rt172-60s-30s", m_key, NULL, m_key,
                                           false, -30, 30);
            X509 *c_new = make_cert_window("rt172-60s-new", m_key, NULL, m_key,
                                           false, 0, 60);

            RT172_JUDGE_CERT(c_10s, &vrep);
            assert(vrep.flagged == 1);
            assert(vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
            assert(vrep.certs[0].short_lived_notice);

            RT172_JUDGE_CERT(c_2s, &vrep);
            assert(vrep.flagged == 1);
            assert(vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
            assert(vrep.certs[0].short_lived_notice);

            RT172_JUDGE_CERT(c_30s, &vrep);
            assert(vrep.flagged == 0);

            RT172_JUDGE_CERT(c_new, &vrep);
            assert(vrep.flagged == 0);

            X509_free(c_10s);
            X509_free(c_2s);
            X509_free(c_30s);
            X509_free(c_new);
        }

        /* M3. 6-day ACME short-lived profile (20% = 28.8h): warns at
         * 12h left; silent at 2d left (33%, normal ACME renewal). */
        {
            X509 *c_12h = make_cert_window("rt172-6d-12h", m_key, NULL, m_key,
                                           false, -(6 * 86400 - 12 * 3600),
                                           12 * 3600);
            X509 *c_2d = make_cert_window("rt172-6d-2d", m_key, NULL, m_key,
                                          false, -4 * 86400, 2 * 86400);

            RT172_JUDGE_CERT(c_12h, &vrep);
            assert(vrep.flagged == 1);
            assert(vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
            assert(vrep.certs[0].short_lived_notice);

            RT172_JUDGE_CERT(c_2d, &vrep);
            assert(vrep.flagged == 0);

            X509_free(c_12h);
            X509_free(c_2d);
        }

        /* M4. 20-day cert (20% = 4d): warns at 3d left; silent at 5d
         * left (25%, matching RT-120 J5). */
        {
            X509 *c_3d = make_cert_window("rt172-20d-3d", m_key, NULL, m_key,
                                          false, -17 * 86400, 3 * 86400);
            X509 *c_5d = make_cert_window("rt172-20d-5d", m_key, NULL, m_key,
                                          false, -15 * 86400, 5 * 86400);

            RT172_JUDGE_CERT(c_3d, &vrep);
            assert(vrep.flagged == 1);
            assert(vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
            assert(vrep.certs[0].short_lived_notice);

            RT172_JUDGE_CERT(c_5d, &vrep);
            assert(vrep.flagged == 0);

            X509_free(c_3d);
            X509_free(c_5d);
        }

        /* M5. Ultra-short spans: 1s cert never warns at issuance
         * (anti-always-on guard); 4s cert warns only at 1s left. */
        {
            X509 *c_1s = make_cert_window("rt172-1s", m_key, NULL, m_key,
                                          false, 0, 1);
            X509 *c_4s_ok = make_cert_window("rt172-4s-ok", m_key, NULL, m_key,
                                             false, -1, 3);
            X509 *c_4s_warn = make_cert_window("rt172-4s-warn", m_key, NULL,
                                               m_key, false, -3, 1);

            RT172_JUDGE_CERT(c_1s, &vrep);
            assert(vrep.examined == 1);
            assert(vrep.flagged == 0
                   || vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED);

            RT172_JUDGE_CERT(c_4s_ok, &vrep);
            assert(vrep.flagged == 0);

            RT172_JUDGE_CERT(c_4s_warn, &vrep);
            assert(vrep.flagged == 1);
            assert(vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING
                   || vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED);
            if (vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING)
                assert(vrep.certs[0].short_lived_notice);

            X509_free(c_1s);
            X509_free(c_4s_ok);
            X509_free(c_4s_warn);
        }

        /* M6. Long-lived cert (> 30d) still uses the 30-day fixed
         * window (`short_lived_notice == false`). */
        {
            X509 *c_90d = make_cert_window("rt172-90d-12d", m_key, NULL, m_key,
                                           false, -78 * 86400, 12 * 86400);
            RT172_JUDGE_CERT(c_90d, &vrep);
            assert(vrep.flagged == 1);
            assert(vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
            assert(!vrep.certs[0].short_lived_notice);
            X509_free(c_90d);
        }

        /* M7. Exact `now == notAfter` boundary: EXPIRED and
         * `remaining_seconds < 0` agree immediately while
         * `not_after_epoch` stays exact. */
        {
            time_t before_t = time(NULL);
            X509 *c_edge = make_cert_window("rt172-edge", m_key, NULL, m_key,
                                            false, -60, 0);
            RT172_JUDGE_CERT(c_edge, &vrep);
            assert(vrep.examined == 1 && vrep.flagged == 1);
            assert(vrep.certs[0].state == MAGNUS_TLS_PEM_VALIDITY_EXPIRED);
            assert(vrep.remaining_known);
            assert(vrep.remaining_seconds < 0);
            assert(vrep.not_after_epoch >= (long long) before_t - 2
                   && vrep.not_after_epoch <= (long long) before_t + 2);
            X509_free(c_edge);
        }

        /* M8. Short-lived CA anchors share the exact same proportional
         * rule, and rotation with a healthy CA remains silent (OK). */
        {
            X509 *ca_1d_5s = make_cert_window("rt172-ca-1d-5s", m_ca_key, NULL,
                                              m_ca_key, true, -86395, 5);
            X509 *ca_1d_12h = make_cert_window("rt172-ca-1d-12h", m_ca_key,
                                               NULL, m_ca_key, true,
                                               -43200, 43200);
            X509 *ca_healthy = make_cert_window("rt172-ca-healthy", m_key,
                                                NULL, m_key, true,
                                                -86400, 365 * 86400);

            RT172_JUDGE_ANCHORS(ca_1d_5s, NULL, &arep);
            assert(arep.total == 1 && arep.usable == 1 && arep.expiring == 1);
            assert(arep.state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING);
            assert(arep.short_lived_notice);

            RT172_JUDGE_ANCHORS(ca_1d_12h, NULL, &arep);
            assert(arep.total == 1 && arep.usable == 1 && arep.expiring == 0);
            assert(arep.state == MAGNUS_TLS_PEM_VALIDITY_OK);

            RT172_JUDGE_ANCHORS(ca_healthy, ca_1d_5s, &arep);
            assert(arep.total == 2 && arep.usable == 2 && arep.expiring == 1);
            assert(arep.state == MAGNUS_TLS_PEM_VALIDITY_OK);

            X509_free(ca_1d_5s);
            X509_free(ca_1d_12h);
            X509_free(ca_healthy);
        }

#undef RT172_JUDGE_CERT
#undef RT172_JUDGE_ANCHORS
        check_cleanup(unlink(m_bundle_path), "unlink(m_bundle_path)");
        check_cleanup(unlink(m_cert_path), "unlink(m_cert_path)");
        check_cleanup(unlink(m_key_path), "unlink(m_key_path)");
        free(m_bundle_path);
        free(m_cert_path);
        free(m_key_path);
        free(m_key_pem);
        EVP_PKEY_free(m_key);
        EVP_PKEY_free(m_ca_key);
    }

    check_cleanup(unlink(chain_path), "unlink(chain_path)");
    check_cleanup(unlink(leaf_only_path), "unlink(leaf_only_path)");
    check_cleanup(unlink(key_path), "unlink(key_path)");
    check_cleanup(unlink(other_key_path), "unlink(other_key_path)");
    check_cleanup(unlink(root_path), "unlink(root_path)");
    check_cleanup(unlink(bundle_path), "unlink(bundle_path)");
    check_cleanup(unlink(empty_path), "unlink(empty_path)");
    check_cleanup(unlink(garbage_path), "unlink(garbage_path)");
    check_cleanup(unlink(trailing_path), "unlink(trailing_path)");
    check_cleanup(unlink(fifo_path), "unlink(fifo_path)");
    check_cleanup(unlink(huge_path), "unlink(huge_path)");
    check_cleanup(unlink(bundle_huge_path), "unlink(bundle_huge_path)");
    check_cleanup(unlink(enc_pkcs8_path), "unlink(enc_pkcs8_path)");
    check_cleanup(unlink(enc_traditional_path), "unlink(enc_traditional_path)");
    check_cleanup(unlink(crl_only_path), "unlink(crl_only_path)");
    check_cleanup(unlink(cert_and_crl_path), "unlink(cert_and_crl_path)");
    check_cleanup(rmdir(scratch_dir), "rmdir(scratch_dir)");

    free(chain_path);
    free(leaf_only_path);
    free(key_path);
    free(other_key_path);
    free(root_path);
    free(bundle_path);
    free(empty_path);
    free(garbage_path);
    free(trailing_path);
    free(fifo_path);
    free(absent_path);
    free(huge_path);
    free(bundle_huge_path);
    free(enc_pkcs8_path);
    free(enc_traditional_path);
    free(crl_only_path);
    free(cert_and_crl_path);
    free(enc_pkcs8_pem);
    free(enc_traditional_pem);
    free(crl_pem);
    X509_CRL_free(crl);
    free(root_pem);
    free(intermediate_pem);
    free(leaf_pem);
    free(leaf_key_pem);
    free(other_key_pem);
    X509_free(root_cert);
    X509_free(intermediate_cert);
    X509_free(leaf_cert);
    EVP_PKEY_free(root_key);
    EVP_PKEY_free(intermediate_key);
    EVP_PKEY_free(leaf_key);
    EVP_PKEY_free(other_key);

    if (cleanup_failed) return 1;
    assert(printf("test-tls-pem: ok\n") >= 0);
    return 0;
}
