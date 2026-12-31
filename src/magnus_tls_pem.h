/* PEM loading that never hands a path to OpenSSL.
 *
 * cycle2231 RT-117. cycle2031 RT-116 put a pre-flight
 * magnus_config_readable_regular_file() in front of every
 * SSL_CTX_use_certificate_chain_file() / SSL_CTX_use_PrivateKey_file()
 * / SSL_CTX_load_verify_locations() call in this tree, because all
 * three open their path through BIO_new_file(), i.e. fopen(), i.e. a
 * BLOCKING open: a FIFO with no writer parks the caller inside open(2)
 * forever, and a character device can park in the driver. That guard
 * closed the "name a FIFO once" exposure but left a stat/open window --
 * the check opens and closes its own fd, OpenSSL then opens the PATH
 * again, and whoever can rename that path in between still parks
 * startup or a SIGHUP reload.
 *
 * These three functions close it: the bytes are read ONCE, finitely,
 * by magnus_config_read_file() (O_NONBLOCK open, fstat on the fd that
 * open returned rather than on the path, non-regular files refused,
 * MAGNUS_CONFIG_FILE_MAX ceiling -- src/magnus_config.h), and OpenSSL
 * parses them out of a memory BIO. There is no second open to race,
 * and nothing in this tree passes a filesystem path to an OpenSSL
 * loader any more -- the Makefile's `test` target greps for the
 * *_file() names to keep it that way.
 *
 * Each is a drop-in for the OpenSSL call it replaces and mirrors its
 * implementation step for step (see the per-function comments in
 * src/magnus_tls_pem.c), so chain order, the leaf/CA split and the
 * SSL_CTX error queue a caller prints afterwards are all unchanged.
 *
 * cycle0031 RT-118 changed three things deliberately, each of them a
 * residual risk RT-117 recorded rather than closed:
 *
 *   1. The DEFAULT PASSPHRASE CALLBACK is gone. These loaders used to
 *      pass SSL_CTX_get_default_passwd_cb(), which is NULL in this
 *      tree, so an encrypted key reached OpenSSL's PEM_def_callback --
 *      which opens /dev/tty and READS IT. Measured on the 2.62.0
 *      baseline, `--tls-key <encrypted>` under a controlling terminal
 *      printed "Enter PEM pass phrase:" and parked in read(2) forever:
 *      a process that neither serves nor exits, at startup and again
 *      on every SIGHUP reload. With no terminal it instead wrote two
 *      prompts into the diagnostic stream and failed with an opaque
 *      UI_process error. magnus has no passphrase source -- no config
 *      key, no file, no agent -- so until one is DESIGNED the only
 *      honest answer is to refuse, which is what
 *      MAGNUS_TLS_PEM_ENCRYPTED below reports. A context that does
 *      carry a callback of its own still gets to use it, so adding a
 *      passphrase source later needs no change here.
 *   2. A CA BUNDLE MUST CARRY AN ANCHOR. See
 *      magnus_tls_pem_load_verify_file() below.
 *   3. The SIZE CEILING IS THE TLS MATERIAL'S OWN. See
 *      MAGNUS_TLS_PEM_MATERIAL_MAX / MAGNUS_TLS_PEM_BUNDLE_MAX below.
 *
 * cycle0231 RT-119 added the fourth entry point,
 * magnus_tls_pem_check_config(), so that `magnusctl check` reaches the
 * SAME verdict as the worker on the same config. See its own comment
 * below for the measured divergence it closes and for why the
 * OpenSSL-free boundary around src/magnus_config.c is NOT what that
 * costs.
 *
 * cycle0431 RT-120 gave that entry point a second, NON-refusing
 * output: the validity report. Certificate validity dates were
 * RT-119's third residual risk -- neither `check` nor the worker looks
 * at them, so an expired certificate passes both and is served to
 * clients that all reject it. The worker's behaviour is deliberately
 * unchanged (refusing would be an outage, and would re-open the
 * divergence RT-119 closed); `check` now says so out loud instead. See
 * magnus_tls_pem_validity_report_t below.
 *
 * cycle1231 RT-123 moved that same judgement into the RUNNING WORKER.
 * `check` answers the question once, before deployment, and a
 * certificate window is the one property of a configuration that goes
 * bad with no configuration change at all -- so a gateway that has
 * passed every pre-deployment check still crosses its own notAfter
 * mid-service, in silence, which is what the 2.66.0 baseline measured.
 * The grading rules are not duplicated: the worker calls
 * magnus_tls_pem_report_validity() below, the same implementation
 * `check` uses, on a periodic cadence of its own. See that function's
 * own comment. */
#ifndef MAGNUS_TLS_PEM_H
#define MAGNUS_TLS_PEM_H

#include <stdbool.h>
#include <stddef.h>

#include <openssl/ssl.h>

#include "magnus_config.h"

/* The ceiling magnus_tls_pem_use_certificate_chain() and
 * magnus_tls_pem_use_private_key() read under -- 64 KiB, and NOT the
 * 1 MiB MAGNUS_CONFIG_FILE_MAX they shared with config text until
 * cycle0031 RT-118.
 *
 * Why 64 KiB. A PEM certificate is ~1.8 KiB at RSA-4096 with minimal
 * extensions (measured) and ~3 KiB once SCTs, AIA, CRL distribution
 * points and a long SAN list are in it; no public PKI issues deeper
 * than leaf + three intermediates, and a deliberately absurd 10-deep
 * all-RSA-4096 chain is still only ~30 KiB. The largest private key
 * this tree can be handed is an encrypted RSA-4096 PKCS#8 at ~3.4 KiB
 * (measured). 64 KiB is therefore ~2x the absurd chain and ~19x the
 * largest key, while cutting the allocation an operator-named
 * `tls_cert`/`tls_key` path can ask this worker for by 16x. */
#define MAGNUS_TLS_PEM_MATERIAL_MAX 65536u

/* The ceiling magnus_tls_pem_load_verify_file() reads under. A CA
 * bundle is the one TLS input that is legitimately large: this host's
 * public-trust store is 223752 bytes for 146 anchors (measured,
 * ~1.5 KiB per anchor), an enterprise bundle adds its own anchors, and
 * X509_load_cert_crl_file()'s format lets CRLs ride along in the same
 * file -- a single CA's CRL can be hundreds of KiB on its own. 1 MiB
 * is ~4.7x the public-trust store and still a hard bound.
 *
 * It is numerically the same as MAGNUS_CONFIG_FILE_MAX and that is a
 * coincidence of two independent arguments, not a shared number: it is
 * defined here, justified here, and moving either one no longer moves
 * the other. */
#define MAGNUS_TLS_PEM_BUNDLE_MAX 1048576u

/* Success. */
#define MAGNUS_TLS_PEM_OK 0
/* The file could not be read as a finite regular file: it does not
 * exist, is not readable, is not a regular file (FIFO, character
 * device, directory, socket), or is over MAGNUS_CONFIG_FILE_MAX.
 * `reason` carries the cause magnus_config_read_file() reported. The
 * OpenSSL error queue is NOT touched in this case -- callers that
 * print it for a parse failure should print `reason` instead here, the
 * way the pre-flight check these replaced did. */
#define MAGNUS_TLS_PEM_FILE (-1)
/* The bytes were read but OpenSSL refused them (not PEM, wrong object
 * type, unusable key, no certificate at all). The OpenSSL error queue
 * holds the detail, exactly as it did when the *_file() loader
 * failed, so ERR_print_errors_fp()/ERR_error_string() at the call site
 * keep reporting what they always did. */
#define MAGNUS_TLS_PEM_PARSE (-2)
/* The bytes were read and are PEM, but the object is ENCRYPTED and
 * this process has no passphrase to give: magnus exposes no passphrase
 * source of any kind, so the only alternative to this refusal is
 * OpenSSL's default callback reading the terminal (see the top of this
 * file). Reported separately from MAGNUS_TLS_PEM_PARSE because the
 * operator action is different -- the file is not corrupt, it is
 * locked, and `openssl pkcs8 -topk8 -nocrypt` (or whatever the site's
 * key-management is) is the fix rather than regenerating it. `reason`
 * says so; the OpenSSL error queue also holds the decode failure, so a
 * caller that prints the queue anyway still prints something true.
 *
 * Fail-closed is deliberate and is NOT a decision that a passphrase
 * can never be supplied: it is the state until a passphrase SOURCE is
 * designed. magnus_tls_pem_*() already honours a passphrase callback
 * installed on the SSL_CTX (SSL_CTX_set_default_passwd_cb()), so that
 * design has a place to land without touching these loaders. */
#define MAGNUS_TLS_PEM_ENCRYPTED (-3)

/* Drop-in for SSL_CTX_use_certificate_chain_file(context, path).
 * Returns MAGNUS_TLS_PEM_OK / _FILE / _PARSE; `reason` (optional) gets
 * a short human-readable cause on either failure. */
int magnus_tls_pem_use_certificate_chain(SSL_CTX *context, const char *path,
                                         char *reason,
                                         size_t reason_capacity);
/* ...read under MAGNUS_TLS_PEM_MATERIAL_MAX, and _ENCRYPTED if a PEM
 * object in it demanded a passphrase this process cannot supply. */

/* Drop-in for SSL_CTX_use_PrivateKey_file(context, path,
 * SSL_FILETYPE_PEM). The file's bytes are OPENSSL_cleanse()d before
 * the buffer is freed. */
int magnus_tls_pem_use_private_key(SSL_CTX *context, const char *path,
                                   char *reason, size_t reason_capacity);
/* ...read under MAGNUS_TLS_PEM_MATERIAL_MAX. An encrypted key --
 * "ENCRYPTED PRIVATE KEY" (PKCS#8) or a "Proc-Type: 4,ENCRYPTED"
 * traditional key -- is MAGNUS_TLS_PEM_ENCRYPTED, refused without
 * reading a terminal, never a prompt and never a park. */

/* Drop-in for SSL_CTX_load_verify_locations(context, path, NULL):
 * every certificate and CRL in the PEM file is added to the context's
 * verify store, and an empty/objectless file is a failure, which is
 * what OpenSSL's own by_file_ctrl() does with a count of zero. Read
 * under MAGNUS_TLS_PEM_BUNDLE_MAX.
 *
 * STRICTER than by_file_ctrl() in one way, cycle0031 RT-118: the file
 * must contain at least one CERTIFICATE. A bundle of CRLs and nothing
 * else satisfies OpenSSL's non-zero object count, and RT-117's own
 * "objectless file is a failure" rule with it, yet it anchors nothing
 * -- so with upstream_tls_verify on (the default) the store cannot
 * build a path to anything and SSL_VERIFY_PEER rejects EVERY upstream.
 * Measured on the 2.62.0 baseline: a CRL-only `upstream_tls_ca_file`
 * passed `magnusctl check`, the worker started, and every proxied
 * request answered 502 -- a total outage reported as an upstream
 * problem, from a file the gateway said was fine. A bundle that
 * carries CRLs ALONGSIDE anchors is still accepted and both halves
 * still reach the store; only the anchorless bundle is refused, as
 * MAGNUS_TLS_PEM_PARSE with "no certificate anchor" in `reason`. */
int magnus_tls_pem_load_verify_file(SSL_CTX *context, const char *path,
                                    char *reason, size_t reason_capacity);

/* Configure a CLIENT context's server-certificate verification from
 * `config`: verification is ON unless the operator explicitly set
 * `upstream_tls_verify = off`. When on, SSL_VERIFY_PEER is armed and
 * the trust store is `upstream_tls_ca_file` when named, the system
 * default verify paths otherwise -- never an empty store silently
 * paired with a verifying mode. When off (the explicit operator
 * opt-out, and the only way to reach it), SSL_VERIFY_NONE is set.
 * Returns MAGNUS_TLS_PEM_OK, or the loader's grade with `reason` set. */
int magnus_tls_pem_configure_client_verify(SSL_CTX *context,
                                           const magnus_config_t *config,
                                           char *reason,
                                           size_t reason_capacity);

/* Arm per-connection hostname verification (and SNI) on a client SSL
 * before SSL_connect(): SSL_set1_host() for a DNS name,
 * X509_VERIFY_PARAM_set1_ip_asc() for an IP literal, both checked --
 * an unchecked failure here would silently connect unverified even
 * with SSL_VERIFY_PEER on the context. With `verify` false (the
 * explicit `upstream_tls_verify = off` opt-out) only SNI is set.
 * False means the caller must not connect. */
bool magnus_tls_pem_arm_hostname_verify(SSL *ssl, const char *hostname,
                                        bool verify);

/* ---- the config-time verdict (cycle0231 RT-119) --------------------
 *
 * WHAT WAS WRONG. `magnusctl check` is the pre-deployment verdict --
 * the "nginx -t" of this product, and what the shipped systemd unit
 * runs as ExecStartPre= (packaging/systemd/magnusd.service). It used to
 * consist of magnus_config_load() alone, which judges a TLS path by
 * stat()ing it: present, and a regular file. Everything a PEM loader
 * can say about the BYTES was therefore left to the worker. Enumerated
 * against the 2.63.0 baseline (tests/test-pentest.sh RT-119 A, which
 * runs the whole table both ways), FIFTEEN distinct TLS-material
 * configurations passed `check` with rc=0 and then made the worker exit
 * 2 -- every one of the three material keys, in every failure mode the
 * loaders above have:
 *
 *   tls_key               encrypted (PKCS#8 and traditional spellings),
 *                         empty, not PEM, a certificate instead of a
 *                         key, over MAGNUS_TLS_PEM_MATERIAL_MAX, or a
 *                         perfectly good key for a DIFFERENT
 *                         certificate
 *   tls_cert              empty, not PEM, a private key instead of a
 *                         certificate, over MAGNUS_TLS_PEM_MATERIAL_MAX
 *   upstream_tls_ca_file  CRL-only (RT-118's anchorless bundle), empty,
 *                         not PEM, a private key, over
 *                         MAGNUS_TLS_PEM_BUNDLE_MAX
 *
 * None of that is an outage -- the worker fails closed and a reload
 * leaves the old configuration serving -- but the operator learns it
 * one step too late, from a service that would not start rather than
 * from the command whose entire job is to answer that question first.
 *
 * WHAT THIS IS NOT. It is not OpenSSL in the config parser.
 * src/magnus_config.c still links no crypto and still decides nothing
 * about PEM: the boundary RT-118 recorded is intact, because the
 * material check is a SECOND pass that runs after magnus_config_load()
 * has returned MAGNUS_CONFIG_OK, over the parsed struct, from this
 * module -- the same module, and literally the same three loaders, the
 * worker uses. magnusctl therefore gains -lssl -lcrypto, which costs
 * the PACKAGE nothing: build/magnus and build/magnusd already link
 * both, they ship in the same RPM, and the dependency is generated
 * from the ELF NEEDED entries, so there is no new runtime requirement
 * and no new BuildRequires (packaging/magnus.spec's own guards for
 * magnusctl are about QUIC libraries and RPATH, neither of which this
 * touches).
 *
 * THE GATING IS THE HARD PART, and it is why the two predicates below
 * exist rather than "just load whatever paths are set". A worker does
 * not load every configured path: upstream_tls_ca_file is read only
 * when peer verification is on AND some upstream actually speaks
 * https, and a check that ignored either condition would REJECT
 * configurations the worker starts on -- the opposite defect, and a
 * worse one, since it fails a deployment that works. Both conditions
 * were measured, not assumed (RT-119 A's U6/U7 rows: a CRL-only bundle
 * with upstream_tls_verify = off, and one with no https:// upstream at
 * all, both start a worker and must both still pass `check`).
 * magnus_apply_config() in src/magnus.c asks through the same
 * predicates so the two cannot drift; the Makefile's `test` target
 * pins that it does. */

/* True when `config` carries at least one https:// upstream -- the one
 * thing that makes a worker build an upstream TLS context at all (there
 * is no "upstream_tls on" key; see magnus_config_parse_upstream()'s
 * `allow_tls` argument). */
bool magnus_tls_pem_config_has_tls_upstream(const magnus_config_t *config);

/* True when a worker built from `config` would read
 * `upstream_tls_ca_file`: it is set, peer verification is on, and there
 * is an https:// upstream to verify. With any of the three missing the
 * file is inert -- configured but never opened -- and `magnusctl check`
 * says so rather than judging bytes the worker will never look at. */
bool magnus_tls_pem_config_loads_ca_bundle(const magnus_config_t *config);

/* ---- the validity report (cycle0431 RT-120) ------------------------
 *
 * WHAT WAS WRONG. RT-119 made `magnusctl check` load the TLS material
 * through the worker's own loaders, and recorded as its third residual
 * risk that neither judge looks at a certificate's VALIDITY DATES.
 * Measured on the 2.64.0 baseline (tests/test-pentest.sh RT-120 A,
 * which runs both judges over the same files): a certificate whose
 * notAfter was two days in the past, and one whose notBefore was five
 * days in the future, each passed `magnusctl check` with rc=0 and the
 * unqualified "OK: ... tls_material=cert+key" line, started a worker,
 * and served HTTPS 200 -- while the peer's own verification of that
 * same handshake returned 10 (certificate has expired) and 9
 * (certificate is not yet valid). Every real client rejects it; the
 * gateway and the command whose job is to answer that question in
 * advance both call it fine.
 *
 * WHAT THIS DOES NOT DO: it does not refuse. A worker that refused an
 * expired certificate would (a) re-open the `check`/worker divergence
 * RT-119 closed unless `check` refused it too, and (b) turn a
 * certificate that merely went stale into a service that DIES -- at
 * the moment it expires, on the next restart or reload, i.e. during
 * the incident the expiry already caused. Serving an expired
 * certificate is a degraded state that the operator can fix at leisure
 * with traffic still flowing; failing closed on it is an outage. So
 * the worker's behaviour is unchanged, deliberately, and `check`
 * reports rather than refuses: its rc stays 0 and the OK line is still
 * printed. The report is the loud part.
 *
 * WHICH CERTIFICATES. Every certificate in the chain `tls_cert`
 * presents -- the leaf AND each intermediate -- judged independently
 * against its own window, in file order. The chain's effective window
 * is the intersection of all of them, but reporting the intersection
 * alone would hide WHICH certificate has to be replaced, and an
 * expired intermediate is not a lesser problem than an expired leaf:
 * a client that does not already hold that intermediate from another
 * chain fails the handshake exactly the same way. The certificates are
 * read back out of the SSL_CTX the material pass just loaded them into
 * (SSL_CTX_get0_certificate() plus SSL_CTX_get0_chain_certs()), so the
 * dates reported are provably those of the bytes the pass accepted --
 * there is no second read of the path to disagree with the first.
 *
 * WHAT IS OUT OF SCOPE, and why. `upstream_tls_ca_file`'s anchors are
 * NOT reported. Two reasons, both of them the reason and not a
 * convenience: (1) a trust store is not presented material -- its
 * anchors are never sent to a peer, and a bundle may deliberately
 * carry expired anchors alongside live ones (cross-signing keeps old
 * roots around on purpose; this host's own 146-anchor public store has
 * such entries), so a per-anchor warning would print a wall of lines
 * about a bundle that is working correctly, which is exactly the noise
 * this feature must not create; (2) whether an expired anchor costs
 * anything at all depends on which upstream certificate chains through
 * it -- that needs the UPSTREAM's certificate, so it is the same
 * not-a-config-time-question as RT-118 residual risk 3 above, and it
 * stays on that list. */

/* How one certificate's window reads right now. */
typedef enum {
    /* In force, and not close enough to notAfter to say anything. */
    MAGNUS_TLS_PEM_VALIDITY_OK = 0,
    /* now > notAfter. Every verifying peer rejects the handshake;
     * magnus serves it anyway. */
    MAGNUS_TLS_PEM_VALIDITY_EXPIRED,
    /* now < notBefore. The same rejection, from the other side --
     * usually a clock skew between the issuing host and this one, or a
     * certificate deployed ahead of its window on purpose. */
    MAGNUS_TLS_PEM_VALIDITY_NOT_YET_VALID,
    /* In force, but inside MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS of
     * notAfter (when lifetime > 30 days) or inside the final
     * MAGNUS_TLS_PEM_SHORT_EXPIRY_NOTICE_PERCENT of lifetime (when
     * lifetime is 2 seconds .. 30 days; see the macros below). */
    MAGNUS_TLS_PEM_VALIDITY_EXPIRING,
    /* notBefore/notAfter could not be read as times at all. OpenSSL
     * accepted the certificate, so this is a malformed or
     * exotically-encoded ASN1_TIME rather than a parse failure;
     * reported because "we could not tell" is a different answer from
     * "it is fine". */
    MAGNUS_TLS_PEM_VALIDITY_UNKNOWN
} magnus_tls_pem_validity_state_t;

/* How long before notAfter an otherwise-valid certificate starts being
 * reported, and the gate that keeps that from being noise.
 *
 * WHY 30 DAYS. It is the renewal horizon the ecosystem already works
 * to: ACME clients renew a 90-day certificate at 30 days remaining,
 * and 30 days is the default expiry alarm in every monitoring stack
 * this would otherwise duplicate. It is also long enough to be
 * actionable -- a site that needs a change ticket to rotate a
 * manually-issued certificate can get one inside a month.
 *
 * WHY THE SPAN GATE MATTERS MORE THAN THE NUMBER. A notice that fires
 * on every short-lived certificate is worse than no notice, because it
 * fires from the moment of issuance and never stops, and an operator
 * who sees it on every single `magnusctl check` learns to skip the
 * warning lines -- including the EXPIRED one. Short-lived certificates
 * are not a corner case: ACME is standardising 6-day profiles, and
 * every TLS fixture in this tree's own test suite is `-days 1`. So the
 * EXPIRING notice is withheld unless notAfter - notBefore is LONGER
 * than this window: a certificate whose entire lifetime is shorter than
 * the notice period is renewed by automation on a cadence shorter than
 * the notice period, and there is nothing for a human to do about it.
 * EXPIRED and NOT_YET_VALID are reported regardless of span -- those
 * are facts about now, not forecasts. */
#define MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS 30

/* Proportional notice threshold for short-lived certificates (RT-172).
 *
 * Certificates whose entire lifetime (notAfter - notBefore) is at most
 * MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS (30 days) cannot use the fixed
 * 30-day window without warning from issuance to expiry. Instead, they
 * enter MAGNUS_TLS_PEM_VALIDITY_EXPIRING only during the final 20% of
 * their own lifetime (minimum 1 second for spans >= 2s; spans <= 1s
 * never emit EXPIRING because any positive threshold would fire at
 * issuance). Because the effective window is strictly less than the
 * certificate's lifetime, newly issued short-lived certificates (1-day
 * fixtures, 6-day ACME short-lived profiles, 20-day certs with 5 days
 * left) remain silent, while an unrenewed short-lived certificate warns
 * before it lapses instead of jumping straight from silent to EXPIRED. */
#define MAGNUS_TLS_PEM_SHORT_EXPIRY_NOTICE_PERCENT 20

/* One certificate's record. `state` is never
 * MAGNUS_TLS_PEM_VALIDITY_OK in a stored record: the report carries
 * only what needs saying. */
typedef struct {
    magnus_tls_pem_validity_state_t state;
    /* 0 = the leaf, 1.. = the Nth intermediate in file order. */
    size_t depth;
    /* X509_NAME_oneline() of the subject, truncated if it does not
     * fit; "(unnamed)" if there is no subject at all. Identification
     * only -- it is operator-facing text and nothing parses it. */
    char subject[192];
    /* "YYYY-MM-DD HH:MM:SS UTC", or "(unreadable)" under
     * MAGNUS_TLS_PEM_VALIDITY_UNKNOWN. */
    char not_before[32];
    char not_after[32];
    /* The magnitude the state is about, always >= 0: seconds SINCE
     * notAfter (EXPIRED), seconds UNTIL notBefore (NOT_YET_VALID), or
     * seconds UNTIL notAfter (EXPIRING). Zero under _UNKNOWN. */
    long long seconds;
    /* True when MAGNUS_TLS_PEM_VALIDITY_EXPIRING was triggered by the
     * proportional short-lived window (MAGNUS_TLS_PEM_SHORT_EXPIRY_NOTICE_PERCENT)
     * rather than the fixed MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS window
     * (RT-172), so diagnostics describe the actual rule that fired. */
    bool short_lived_notice;
} magnus_tls_pem_validity_t;

/* Deep enough that it cannot truncate on anything real: no public PKI
 * issues past leaf + three intermediates, and RT-118's own size
 * argument calls a 10-deep chain "deliberately absurd". A chain that
 * does exceed it is still ACCOUNTED for -- see `flagged` below -- so
 * the overflow is visible rather than silently dropped. */
#define MAGNUS_TLS_PEM_VALIDITY_MAX 16

/* Trust-store anchor validity summary (RT-151).
 *
 * Evaluated over the trust store as a WHOLE rather than per anchor,
 * preserving RT-120/RT-123's anti-noise guarantee for cross-signed
 * bundles that intentionally keep retired expired roots beside live
 * anchors:
 *
 *   OK            total == 0, or usable > 0 with at least one
 *                 non-expiring anchor (cross-signing & rotation safe)
 *   EXPIRING      usable > 0 and every usable anchor is inside
 *                 MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS (under RT-120's
 *                 span gate)
 *   EXPIRED       total > 0, usable == 0, expired > 0 (and possibly
 *                 not_yet_valid > 0 as well)
 *   NOT_YET_VALID total > 0, usable == 0, expired == 0,
 *                 not_yet_valid > 0
 *   UNKNOWN       total > 0, usable == 0, all unreadable dates
 *
 * Embedded inside magnus_tls_pem_validity_report_t (for `magnusctl
 * check`) and also filled standalone by magnus_tls_pem_report_anchors()
 * (for the running worker), so both judges share one implementation. */
typedef struct {
    /* Total certificate anchors in the verify store (CRLs excluded).
     * Zero when no explicit CA bundle was examined. */
    size_t total;
    /* Anchors currently in force (notBefore <= now <= notAfter). */
    size_t usable;
    /* Anchors past notAfter (now > notAfter). */
    size_t expired;
    /* Anchors ahead of notBefore (now < notBefore). */
    size_t not_yet_valid;
    /* Currently in-force anchors inside the applicable expiry notice
     * window (30 days for span > 30 days, or final 20% for short-lived
     * anchors with span >= 2s; RT-120 / RT-172). */
    size_t expiring;
    /* Anchors whose notBefore/notAfter could not be parsed. */
    size_t unknown;
    /* Bundle-level verdict (see above). */
    magnus_tls_pem_validity_state_t state;
    /* Representative anchor for operator identification:
     *   OK/EXPIRING   usable anchor with latest notAfter
     *   EXPIRED       expired anchor with latest notAfter
     *   NOT_YET_VALID not-yet-valid anchor with earliest notBefore
     *   UNKNOWN       first unreadable anchor */
    char subject[192];
    char not_before[32];
    char not_after[32];
    /* Magnitude for the diagnostic wording (always >= 0): seconds
     * since latest expired notAfter (EXPIRED), seconds until earliest
     * notBefore (NOT_YET_VALID), or seconds until latest usable
     * notAfter (EXPIRING). Zero under OK / UNKNOWN. */
    long long seconds;
    /* True when state == MAGNUS_TLS_PEM_VALIDITY_EXPIRING and the
     * representative usable anchor is short-lived (RT-172). */
    bool short_lived_notice;
    /* Latest notAfter across all anchors with a readable notAfter:
     * positive while at least one anchor's notAfter is in the future,
     * negative once every anchor is past notAfter. Derived from the
     * single wall-clock reading in magnus_tls_pem_report_anchors(). */
    bool remaining_known;
    long long remaining_seconds;
    long long not_after_epoch;
} magnus_tls_pem_anchor_report_t;

typedef struct {
    /* Certificates in the presented chain whose dates were examined.
     * Zero when `config` has no tls_cert, so a caller can tell "no
     * findings" from "nothing was looked at". */
    size_t examined;
    /* How many of those needed reporting. May exceed `stored`. */
    size_t flagged;
    /* How many records in `certs` are filled (min(flagged, MAX)). */
    size_t stored;
    magnus_tls_pem_validity_t certs[MAGNUS_TLS_PEM_VALIDITY_MAX];
    /* The chain's EFFECTIVE expiry (cycle1231 RT-123): the earliest
     * notAfter across every examined certificate, as seconds from the
     * moment the report was taken -- positive while the chain is still
     * in force, NEGATIVE once it is past. Unlike `certs`, which carries
     * only what needs saying, this is filled for a perfectly healthy
     * chain too: it is the countdown a monitoring system graphs, and a
     * number that only appears once something is already wrong is of no
     * use for that. The span gate that withholds the EXPIRING notice
     * (MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS) does NOT apply here either --
     * this is a measurement, not a notice, so a one-day fixture
     * certificate reports its real 86400 rather than nothing.
     *
     * `remaining_known` is false when nothing was examined at all, and
     * when no examined certificate had a readable notAfter -- which is
     * the same distinction `examined` draws for the records, and is why
     * a caller must not read 0 as "expires right now".
     *
     * GRANULARITY (RT-172): ASN1_TIME_diff() computes whole-second
     * gaps, so at the exact second `now == notAfter` OpenSSL's
     * X509_cmp_time() already grades the certificate EXPIRED while the
     * raw gap is 0. In that second `remaining_seconds` is clamped to -1
     * while `not_after_epoch` keeps the exact `notAfter` Unix time, so
     * `expired > 0` and `remaining_seconds < 0` agree immediately. */
    bool remaining_known;
    long long remaining_seconds;
    /* The same instant as a Unix time, so a scrubber/scraper can alert
     * on it without agreeing with this process about what "now" is --
     * and so a caller that may read no wall clock of its own (src/
     * magnus.c is pinned at zero time(NULL) calls) can still publish an
     * absolute date. Derived from the one reading this report was taken
     * at, never from a second one, so the two fields can never
     * disagree. Meaningless unless `remaining_known`. */
    long long not_after_epoch;
    /* Trust-store anchor validity summary for upstream_tls_ca_file
     * (RT-151). Zeroed on entry; filled by magnus_tls_pem_check_config()
     * whenever magnus_tls_pem_config_loads_ca_bundle(config) succeeds
     * (from the very SSL_CTX just loaded, so no second file read).
     * `anchors.total == 0` when no explicit CA bundle was examined. */
    magnus_tls_pem_anchor_report_t anchors;
} magnus_tls_pem_validity_report_t;

/* Loads exactly the TLS material a worker built from `config` would
 * load, into throwaway SSL_CTXs of the same kind and with the same
 * protocol floor, and reports the FIRST failure in the worker's own
 * order (certificate, then key, then the pairing, then the CA bundle).
 *
 * Returns MAGNUS_TLS_PEM_OK, or the grade the loader returned --
 * _FILE / _PARSE / _ENCRYPTED -- with `reason` (optional) carrying the
 * config key that failed followed by the loader's own cause, e.g.
 * "tls_key: private key is encrypted and magnus has no passphrase
 * source". The key name is part of the message because `check` has no
 * other way to say which of three paths it was.
 *
 * A certificate/key pair that both load but do not belong together is
 * _PARSE: SSL_CTX_check_private_key() is what the worker calls, and it
 * is the one check here that is not a loader's.
 *
 * The OpenSSL error queue is left clear, so a caller is never tempted
 * to print a stale entry from a load that succeeded.
 *
 * `report` (optional, cycle0431 RT-120) is filled from the certificate
 * chain this pass loaded, with one record per presented certificate
 * whose validity window needs reporting. It NEVER affects the return
 * value: a report with findings in it still returns
 * MAGNUS_TLS_PEM_OK when the material loads, because an expired
 * certificate is something a worker serves (see the validity report's
 * own comment above for why that is deliberate). It is zeroed on
 * entry, so a caller may read it after ANY return value -- it is
 * filled as soon as the chain itself has loaded, which is before the
 * key, the pairing and the bundle are judged, so a config that is
 * refused for one of those still reports an expired certificate
 * alongside the refusal instead of making the operator fix one thing
 * to discover the next. `examined` is 0 exactly when no chain was
 * loaded: no tls_cert in the config, or tls_cert itself unreadable or
 * unparseable.
 *
 * WHAT IT STILL CANNOT PROVE, all of which the WORKER cannot prove
 * either -- these are parity, not divergence, and are documented in
 * docs/ARCHITECTURE.md rather than warned about on every run:
 * whether a bundle's anchors are the RIGHT anchors for the upstreams
 * (RT-118 residual risk 3 -- it needs the upstream's certificate, so
 * it is not a config-time question), and hostname/SNI agreement. What
 * it genuinely cannot match is IDENTITY: it reads the material as
 * whoever runs `magnusctl check`, so a check run as a different user
 * than the service can still disagree about readability. The shipped
 * unit runs it as User=magnus inside the service's own sandbox for
 * exactly that reason.
 *
 * CERTIFICATE VALIDITY DATES used to be on that list too. They are
 * not a refusal -- see the validity report below -- but as of
 * cycle0431 RT-120 they are no longer silent either: `report`, when
 * non-NULL, comes back carrying one record per presented certificate
 * whose validity window needs the operator's attention. */
int magnus_tls_pem_check_config(const magnus_config_t *config, char *reason,
                                size_t reason_capacity,
                                magnus_tls_pem_validity_report_t *report);

/* ---- the WORKER's own re-judgement (cycle1231 RT-123) --------------
 *
 * WHAT WAS STILL WRONG after RT-120. `magnusctl check` answers the
 * validity question ONCE, before deployment -- and a certificate's
 * window is the one property of a configuration that goes bad with NO
 * configuration change at all. Measured on the 2.66.0 baseline (tests/
 * test-pentest.sh RT-123 A): a worker started on a certificate with 25
 * seconds of life left kept serving HTTPS 200 straight through its own
 * notAfter, with the peer's verification of the same handshake moving
 * from 18 (self-signed, the fixture's own baseline) to 10 (certificate
 * has expired) -- and said NOTHING about it anywhere. Not one
 * diagnostic line on stderr, not one access-log field, and not one of
 * the 2.66.0 /metrics series changed: `curl /metrics` before and after
 * expiry returned byte-identical name sets. Every pre-deployment check
 * in the world had already passed; the only judge that could still see
 * it was the one that was silent.
 *
 * These two entry points are what the worker re-judges with, and they
 * live HERE rather than in src/magnus.c for a reason the Makefile
 * enforces: a certificate window is a DATE, so judging one needs the
 * wall clock, and src/magnus.c is pinned at zero time(NULL) calls (see
 * its own clock comment and `make test`'s source checks -- a wall
 * clock in that file is a connection deadline an NTP step breaks). The
 * date reading stays in the file whose whole subject is dates. The
 * worker contributes only the CADENCE, measured on CLOCK_MONOTONIC
 * like every other interval it keeps.
 *
 * STILL NOT A REFUSAL, in the worker least of all. Everything
 * magnus_tls_pem_validity_report_t's own comment says about why
 * applies with more force here: the whole point of re-judging during
 * service is to report an expiry that happens WHILE TRAFFIC IS
 * FLOWING, and a worker that reacted to its own finding by refusing
 * connections would convert the degraded state into the outage. */

/* Re-reads the validity windows of every certificate `context` will
 * PRESENT -- leaf first, then each intermediate in chain order -- and
 * fills `report` exactly as magnus_tls_pem_check_config() does, by the
 * identical grading rules (one implementation, so `check` and the
 * worker cannot drift into disagreeing about the same bytes; that
 * parity is what RT-119 bought and what RT-120 and this round keep).
 *
 * `report` is zeroed on entry; a NULL or certificate-less `context`
 * leaves it zeroed, which is the "nothing was looked at" answer
 * (`examined` 0, `remaining_known` false). The certificates come out
 * of the live SSL_CTX by borrowed pointer (SSL_CTX_get0_certificate()
 * / SSL_CTX_get0_chain_certs()), so this neither re-reads the file --
 * which may since have been rotated under a worker still presenting
 * the old bytes, and the bytes being presented are the question -- nor
 * takes a reference it could leak. Nothing in `context` is modified.
 *
 * Reads the wall clock once per call. Intended for a periodic caller,
 * never a per-request one. */
void magnus_tls_pem_report_validity(SSL_CTX *context,
                                    magnus_tls_pem_validity_report_t *report);

/* Counts the trust anchors in `context`'s verify store and how many of
 * them are past their own notAfter, into `*out_total` / `*out_expired`
 * (either may be NULL; both are set to 0 on any failure).
 *
 * This is the SECOND gap RT-120 recorded and left open, and it is
 * answered here as a COUNT and never as a warning line, which is the
 * whole of the design. RT-120's reasoning for refusing to warn
 * per-anchor stands unchanged and is restated in
 * magnus_tls_pem_validity_report_t's own comment: a trust store is not
 * presented material, and a bundle may deliberately carry expired
 * anchors beside live ones, because that is how cross-signing retires
 * a root -- this host's own 146-anchor public store has such entries.
 * A per-anchor warning would therefore print a wall of lines about a
 * bundle that is working correctly, which is exactly the noise that
 * teaches an operator to skip warning lines.
 *
 * Two numbers are not noise, though, and they answer the one question
 * the prose could not: an operator who can see `expired` against
 * `total` can write the rule that actually matters -- expired ==
 * total, i.e. NOTHING in this bundle can still anchor a chain -- which
 * is unambiguous breakage rather than ordinary cross-signing residue.
 * `expired > 0` deliberately is NOT an alarm condition and the
 * documentation says so where the metric is published.
 *
 * COUNTS ONLY WHAT IS ACTUALLY IN THE STORE, which is why its one
 * caller publishes it only for a context an explicit bundle was loaded
 * into. magnus_tls_pem_load_verify_file() loads a bundle eagerly and
 * whole, so for that context the count is complete. A context left on
 * SSL_CTX_set_default_verify_paths() is a different thing: OpenSSL
 * installs both a FILE lookup and a hashed-DIRECTORY lookup, and only
 * the file half lands in the store up front (146 anchors from
 * /etc/pki/tls/cert.pem on this host, measured) -- the directory half
 * is resolved per verification and never appears here at all. The
 * number would therefore be a partial count of the trust store
 * presented as a total, silently, and on a build configured with only
 * a certificate directory it would be a flat 0 about a store that
 * works. A partial count is worse than no count, so that context is
 * not published. Reads the wall clock once per call. */
/* Re-judges the trust anchors in `context`'s verify store (RT-151),
 * using the identical window classification as presented certificates.
 * Reads the wall clock once per call; intended for `magnusctl check`
 * and the worker's periodic scan, never a per-request path. */
void magnus_tls_pem_report_anchors(SSL_CTX *context,
                                   magnus_tls_pem_anchor_report_t *report);

void magnus_tls_pem_count_anchors(SSL_CTX *context, size_t *out_total,
                                  size_t *out_expired);

/* "12d 3h 20m", or seconds as well once the magnitude is small enough
 * for them to be the useful unit, from a count of seconds (negative is
 * clamped to 0). The absolute notBefore/notAfter is always printed next
 * to it, so the job here is only to spare the operator the arithmetic.
 *
 * Lives here, beside the records whose `seconds` field it renders,
 * because BOTH judges print it now: `magnusctl check` (cycle0431
 * RT-120) and the running worker's own periodic report (cycle1231
 * RT-123). Two spellings of "11d 23h 0m" for the same finding, in the
 * same incident, is exactly the kind of difference that makes an
 * operator doubt which of the two is telling the truth. */
void magnus_tls_pem_render_duration(long long seconds, char *out,
                                    size_t capacity);

#endif /* MAGNUS_TLS_PEM_H */
