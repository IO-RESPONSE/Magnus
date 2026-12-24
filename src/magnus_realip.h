#ifndef MAGNUS_REALIP_H
#define MAGNUS_REALIP_H

#include "magnus_config.h"
#include "magnus_http.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Checks if `ip` matches any of the `count` trusted CIDRs in `trusted`.
 * Returns false if trusted is NULL or count is 0. */
bool magnus_realip_is_trusted(const magnus_cidr_t *trusted, size_t count,
                              struct in_addr ip);

/* Resolves Real IP from `request`'s Forwarded (RFC 7239) or X-Forwarded-For
 * header, walking the hop chain from right to left and returning the right-most
 * untrusted hop.
 *
 * Reads the request's *combined* `forwarded` / `x_forwarded_for` buffers
 * (cycle1031 H-2): every same-name occurrence joined in wire order, with
 * no 191-byte truncation anywhere in the chain. A request whose combined
 * chain outgrew MAGNUS_HTTP_FORWARDED_MAX never reaches this function at
 * all -- its protocol rejected it with 431 -- so a chain this walks is
 * always the complete one the client and every proxy ahead of it actually
 * produced. Trust is evaluated hop by hop against `trusted`, so a
 * client-injected left-hand hop can only ever be *returned*, never
 * believed to be a proxy.
 *
 * Precedence when a request carries BOTH headers (cycle1031 H-2, the
 * explicit coexistence policy): `Forwarded` wins, unconditionally and in
 * full. X-Forwarded-For is consulted only when `Forwarded` is absent or
 * yields no parseable IPv4 `for=` hop at all -- never to corroborate,
 * override or cross-check a `Forwarded` result, and a disagreement
 * between the two is NOT by itself an error. `Forwarded` is the
 * standards-track header (RFC 7239) and the one a correctly-configured
 * trusted proxy emits, so it is the authority whenever present.
 *
 * Rejecting the request (or refusing to resolve at all) on a
 * Forwarded/XFF disagreement was considered and deliberately not done:
 * the disagreement is trivially client-inducible -- a client behind a
 * Forwarded-emitting proxy need only add its own `X-Forwarded-For:` to
 * manufacture one -- so making it fatal would hand any single client a
 * way to collapse every request through that proxy onto the proxy's own
 * rate-limit bucket (or to 400 them outright). Strict precedence simply
 * ignores the client's addition instead, which is both the safe outcome
 * and the one nginx/Envoy reach. The combined-buffer change above is what
 * actually closes the spoofing hole here; the precedence rule only
 * decides which complete chain is read.
 *
 * Returns true if an address was resolved and writes it into `out_real_ip`.
 * Returns false if neither header is present or no valid address was found. */
bool magnus_realip_resolve_headers(const magnus_http_request_t *request,
                                   const magnus_cidr_t *trusted, size_t count,
                                   struct in_addr *out_real_ip);

/* Result codes for PROXY protocol preamble parsing. */
typedef enum {
    MAGNUS_PROXY_PROTO_OK = 0,      /* Complete valid PROXY preamble parsed */
    MAGNUS_PROXY_PROTO_NOT_PROXY,   /* Definitely not PROXY protocol (plain HTTP / TLS) */
    MAGNUS_PROXY_PROTO_INCOMPLETE,  /* Incomplete PROXY preamble, need more bytes */
    MAGNUS_PROXY_PROTO_ERROR        /* Malformed PROXY preamble */
} magnus_proxy_proto_result_t;

/* Parses a PROXY protocol (v1 text or v2 binary) preamble from `buffer` (length `length`).
 *
 * If valid PROXY preamble is found:
 *   Returns MAGNUS_PROXY_PROTO_OK, sets *out_consumed to bytes consumed,
 *   and sets *out_src_ip to the source IPv4 address (or preserves existing if LOCAL/UNKNOWN).
 *
 * If buffer starts with bytes that cannot be PROXY protocol:
 *   Returns MAGNUS_PROXY_PROTO_NOT_PROXY (0 bytes consumed).
 *
 * If buffer starts with a valid prefix of PROXY protocol but is incomplete:
 *   Returns MAGNUS_PROXY_PROTO_INCOMPLETE.
 *
 * If buffer is malformed PROXY protocol:
 *   Returns MAGNUS_PROXY_PROTO_ERROR.
 */
magnus_proxy_proto_result_t
magnus_proxy_proto_parse(const char *buffer, size_t length,
                         size_t *out_consumed, struct in_addr *out_src_ip);

/* PROXY protocol emission -- the reverse direction from
 * magnus_proxy_proto_parse() above: magnus here is the *emitter*, not
 * the receiver, prefixing its own outbound connection to a backend with
 * a preamble identifying the real (source IP, source port) a plain TCP
 * connection would otherwise never reveal (every connection would
 * otherwise look like it originates from magnus's own address). `dst`
 * is the backend connection's own endpoint (what magnus itself just
 * connect()ed to), not any notion of an original/transparent
 * destination -- there is no such thing here, unlike a transparent
 * proxy. `src_port`/`dst_port` are host byte order (the natural,
 * conventional way to pass a port number at this API boundary); this
 * function performs whatever byte-order conversion each wire format
 * itself actually needs internally, so callers never have to reason
 * about it themselves.
 *
 * Writes into `out` (at least MAGNUS_PROXY_PROTO_BUILD_MAX bytes) and
 * returns the number of bytes written -- for MAGNUS_PROXY_PROTOCOL_OFF,
 * always 0 (nothing to build, and nothing was written); for `v1`/`v2`,
 * always a positive fixed-format length well under
 * MAGNUS_PROXY_PROTO_BUILD_MAX, so this cannot fail as long as callers
 * pass a buffer of at least that size (checked defensively regardless,
 * returning 0 only in that unreachable-in-practice case). */
#define MAGNUS_PROXY_PROTO_BUILD_MAX 64
size_t magnus_proxy_proto_build(magnus_proxy_protocol_mode_t mode,
                                struct in_addr src_addr, uint16_t src_port,
                                struct in_addr dst_addr, uint16_t dst_port,
                                unsigned char *out, size_t out_capacity);

#endif
