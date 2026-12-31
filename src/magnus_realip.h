#ifndef MAGNUS_REALIP_H
#define MAGNUS_REALIP_H

#include "magnus_config.h"
#include "magnus_http.h"
#include "magnus_ipaddr.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Checks if the IPv4 address `ip` matches any of the `count` trusted
 * CIDRs in `trusted`. Returns false if trusted is NULL or count is 0.
 *
 * Asked of a plain `struct in_addr`, so it answers only the IPv4
 * question: an IPv6 entry in the list can never match here (cycle0031;
 * see magnus_cidr_t in src/magnus_ipaddr.h).
 *
 * cycle0831 left it with no production caller at all. Its last one was
 * the accept-time trust decision for the connection's own direct TCP
 * peer (magnus_accept_connections() in src/magnus.c), which was IPv4 by
 * construction while every listener was AF_INET; now that the HTTP
 * listener can be bound to an IPv6 address (`listen_address`,
 * magnus_bind_addr_t in src/magnus_ipaddr.h) that peer can be IPv6, so
 * the gate asks magnus_realip_is_trusted_client() below instead --
 * asking this one would have compared an IPv6 peer's zeroed `v4`
 * against the IPv4 prefixes and trusted every IPv6 client on a box
 * whose trusted_proxies contained `0.0.0.0/0`.
 *
 * It stays exported as the IPv4-only differential oracle
 * tests/test-realip.c and tests/test-ipv6-cidr.c check the
 * family-tagged matcher against; everything that asks about a *client*
 * asks the family-tagged question -- including, since cycle0631, the
 * forwarded-hop walk below, whose hops are no longer IPv4 by
 * grammar. */
bool magnus_realip_is_trusted(const magnus_cidr_t *trusted, size_t count,
                              struct in_addr ip);

/* The same question asked about a family-tagged client identity
 * (cycle2231 IPv6 audit): is this *client* one of the configured
 * trusted proxies?
 *
 * Since cycle0031 an IPv6 identity gets a real answer rather than a
 * constant false: `trusted_proxies` takes IPv6 prefixes, so an IPv6 L4
 * balancer can be named as trusted and is then trusted -- and an IPv6
 * client that is *not* inside any configured prefix stays untrusted,
 * which is the case that matters. Matching is within one family only
 * (magnus_cidr_contains()), so no IPv4 entry, `0.0.0.0/0` included, can
 * confer trust on an IPv6 client, and no IPv6 entry, `::/0` included,
 * can confer it on an IPv4 one.
 *
 * What this protects is the forwarded-header gate: the function is
 * asked of a connection's *base* identity -- its raw TCP peer, or the
 * source a trusted balancer's PROXY preamble declared -- and never of
 * an already-resolved value, so a forged `X-Forwarded-For` can never
 * borrow a trusted hop's standing (2.42.0). While the base identity
 * could not hold IPv6 at all, a `PROXY TCP6` client was recorded as the
 * balancer and so answered true here, which made forging
 * `client_address` from an IPv6 client a one-header request; cycle2231
 * closed that by giving the identity a family, and this function's
 * answer for an unlisted IPv6 client is still false. */
bool magnus_realip_is_trusted_client(const magnus_cidr_t *trusted, size_t count,
                                     magnus_client_ip_t ip);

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
 * explicit coexistence policy; tightened to fail-closed in cycle0231):
 * `Forwarded` wins, unconditionally and in full. X-Forwarded-For is
 * consulted only when `Forwarded` is **absent from the request
 * altogether** -- never to corroborate, override or cross-check a
 * `Forwarded` result, and a disagreement between the two is NOT by
 * itself an error. `Forwarded` is the standards-track header (RFC 7239)
 * and the one a correctly-configured trusted proxy emits, so it is the
 * authority whenever present.
 *
 * "Present" means the field was on the request, full stop -- not that it
 * parsed, and not that it produced a hop. A `Forwarded` that yields no
 * `for=` hop (a `proto=`/`by=` element with no `for=` at all, an
 * obfuscated `_hidden`, `unknown`, a zone-indexed IPv6 literal, a bad
 * bracketed port, a duplicate `for=`, an empty or OWS-only field,
 * outright garbage) resolves NOTHING, and the caller keeps the
 * connection's own base identity. It does not reach for X-Forwarded-For.
 * (Until cycle0631 a well-formed `for="[2001:db8::1]"` was in that list
 * too -- not because it was untrustworthy but because the return type
 * could not hold it. It now resolves; see the IPv6-hop note below.)
 * Until cycle0231 it did, and that fallback was the residual spoofing
 * hole the cycle0031 red team named: a trusted L7 proxy that adds
 * `Forwarded` without stripping the client's `X-Forwarded-For` -- an
 * ordinary configuration -- let an IPv6 client (whose `for=` hop this
 * IPv4-only engine can never adopt, see the IPv6-hop note below) hand
 * over any IPv4 address it chose in X-Forwarded-For and have it
 * believed as `client_address`, reaching `source_cidr` conditions,
 * another client's rate-limit bucket and the access log. The fallback
 * reached for the *less* trustworthy of the two headers exactly when
 * the trustworthy one came up empty.
 *
 * Operator-visible consequence (a deliberate behaviour change, 2.45.0):
 * a deployment whose proxy emits `Forwarded` carrying only `proto=`/
 * `host=`/`by=` and relies on a separate `X-Forwarded-For` for the
 * client address stops resolving a client address at all -- every such
 * request is attributed to the proxy. The fix is on the proxy: emit the
 * client as `for=` inside `Forwarded`, or do not emit `Forwarded` and
 * keep X-Forwarded-For alone. Nothing in a header can distinguish a
 * proxy's X-Forwarded-For from a client's, so the fallback and the
 * guarantee cannot both be kept; a `forwarded_invalid` field (unbalanced
 * quote, trailing backslash, or on HTTP/2 an RFC-9113-invalid `forwarded`
 * field caught by magnus_h2_on_invalid_header() in src/magnus.c rather
 * than silently dropped by libnghttp2) already fails closed this way, and
 * this makes every other non-yielding shape agree with it. (On HTTP/3,
 * libnghttp3 1.9.0 has no invalid-header callback and drops fields with
 * leading/trailing OWS or CTLs before recv_header; since cycle1831 a
 * Shadow QPACK decoder recovers them and latches the same way HTTP/2
 * does -- see magnus_quic_shadow_observe() in src/magnus_quic.c -- so
 * the latch below is reached identically on all three protocols.)
 *
 * Rejecting the request (or refusing to resolve at all) on a
 * Forwarded/XFF disagreement was considered and deliberately not done:
 * the disagreement is trivially client-inducible -- a client behind a
 * Forwarded-emitting proxy need only add its own `X-Forwarded-For:` to
 * manufacture one -- so making it fatal would hand any single client a
 * way to collapse every request through that proxy onto the proxy's own
 * rate-limit bucket (or to 400 them outright). Strict precedence simply
 * ignores the client's addition instead, which is both the safe outcome
 * and the one nginx/Envoy reach. That remains the answer under
 * cycle0231's tightening: a request carrying both headers is still
 * answered normally, the client's X-Forwarded-For is still merely
 * ignored rather than fatal, and the only thing that changed is that it
 * is now ignored in *every* case rather than all but one.
 *
 * IPv6 hops (cycle2231 audit -> cycle0031 CIDRs -> cycle0631 adoption).
 * A forwarded IPv6 hop is now a first-class client identity.
 *
 * The three-round history matters, because each round closed one side
 * of the same hole:
 *
 *   - cycle2231 gave the engine an honest family-tagged client identity
 *     (magnus_client_ip_t), so an IPv6 client could stop inheriting its
 *     balancer's IPv4 address and its trust.
 *   - cycle0031 gave `trusted_proxies` and route `source_cidr=` IPv6
 *     prefixes (magnus_cidr_t), so an IPv6 identity could be *judged*.
 *   - cycle0631 widens this function's output from `struct in_addr` to
 *     magnus_client_ip_t, which is the last thing that was missing: a
 *     trusted L7 proxy handing over `for="[2001:db8::1]"` now has that
 *     hop adopted as the client instead of being counted as
 *     `forwarded_unresolved` and attributed to the proxy itself.
 *
 * So the right-to-left walk is now family-blind in exactly one respect
 * -- what a hop may *be* -- and unchanged in every other:
 *
 *   - every hop is still judged against `trusted` before the walk may
 *     step past it, now via magnus_realip_is_trusted_client(), which for
 *     an IPv4 identity performs the identical mask comparison
 *     magnus_realip_is_trusted() did (magnus_cidr_contains_v4()). No
 *     existing IPv4 deployment's answer moves, bit for bit;
 *   - an IPv6 hop inside a configured IPv6 `trusted_proxies` prefix is a
 *     proxy and the walk continues left past it; an IPv6 hop in no
 *     configured prefix is the client and is returned. Family never
 *     crosses: no `0.0.0.0/0` confers trust on an IPv6 hop and no `::/0`
 *     on an IPv4 one (magnus_cidr_contains());
 *   - the right-most untrusted hop is still the answer, and a chain of
 *     nothing but trusted hops still returns its left-most one;
 *   - a hop that does not *parse* still stops the walk where it stands
 *     rather than being skipped -- which is what let a client forge
 *     `client_address` before 2.42.0. `unknown`, `_hidden`, an empty
 *     element, a bracket tail, an out-of-range port and a zone-indexed
 *     `fe80::1%eth0` / `%25eth0` are all still exactly that;
 *   - ::ffff:a.b.c.d is unmapped to the IPv4 identity it denotes, on
 *     this path exactly as on the PROXY-protocol one, so a dual-stack
 *     proxy reporting a real IPv4 client keeps full IPv4 semantics and
 *     one client never holds two identities. The deprecated
 *     IPv4-compatible `::1.2.3.4` is deliberately NOT unmapped.
 *
 * What the client can still never do is matter: the hop is only ever
 * read at all when the connection's own base identity is a configured
 * trusted proxy (every caller gates on magnus_realip_headers_trusted()
 * / magnus_realip_is_trusted_client() first), so an IPv6 hop forged by
 * an untrusted peer is never even parsed, let alone adopted. Widening
 * the type changed which addresses the engine can *represent*, not
 * which peers it believes.
 *
 * Downstream, an adopted IPv6 client flows through every consumer the
 * way an IPv4 one does -- it is the same magnus_client_ip_t the PROXY
 * path has produced since cycle2231: `source_cidr=` conditions
 * (magnus_cidr_contains()), one rate-limit bucket per /64 rather than
 * per address (magnus_rate_bucket_key() in src/magnus.c), the `ip_hash`
 * key over its 16 raw bytes (magnus_policy.c), the AUTH view's
 * `client_address`, the access log's `client_ip=` and the
 * FastCGI/SCGI/uwsgi `REMOTE_ADDR` (magnus_client_ip_text()).
 *
 * Returns true if an address was resolved and writes it into `out_real_ip`.
 * Returns false if neither header is present or no valid address was found. */
bool magnus_realip_resolve_headers(const magnus_http_request_t *request,
                                   const magnus_cidr_t *trusted, size_t count,
                                   magnus_client_ip_t *out_real_ip);

/* The same resolution, plus the one observability signal the 2.45.0
 * fail-closed transition above was missing (cycle0431): a count of the
 * requests it silently takes an address away from.
 *
 * A request is counted when, and only when, all three hold:
 *
 *   1. the connection's own direct peer is a configured trusted proxy,
 *      i.e. the caller got as far as asking this question at all (every
 *      caller gates on magnus_realip_headers_trusted() /
 *      magnus_realip_is_trusted_client() first, so an untrusted peer's
 *      forged `Forwarded:` never reaches here and never counts -- it
 *      was never going to be believed in the first place);
 *   2. the request carried a `Forwarded` field (`forwarded_seen`, the
 *      same presence latch magnus_realip_resolve_headers() decides on,
 *      so an empty or OWS-only field counts as carried and an
 *      unbalanced-quote one -- `forwarded_invalid`, which latches
 *      `forwarded_seen` too -- does as well);
 *   3. no hop was resolved.
 *
 * Which is exactly the population the transition changed: before
 * 2.45.0 these requests fell back to `X-Forwarded-For`, and now they
 * resolve nothing and stay attributed to the proxy. A resolved hop
 * does not count, an absent `Forwarded` does not count (a deployment
 * that only ever sends `X-Forwarded-For` keeps a flat zero no matter
 * how its XFF parses), and neither does an untrusted peer.
 *
 * cycle0631 shrinks that population, and deliberately so: a
 * `Forwarded: for="[2001:db8::1]"` from a trusted proxy used to be its
 * single commonest member -- an entirely well-formed field naming an
 * entirely real client that the IPv4-only return type could not carry
 * -- and now resolves a hop, so it no longer counts. A deployment that
 * is purely IPv6-behind-an-L7-proxy therefore goes from counting every
 * request to a flat zero. What remains counted is the genuinely
 * unresolvable: no `for=` at all, `unknown`/`_hidden`, a zone index, a
 * malformed port or quote, an empty field. The counter keeps meaning
 * "this request lost its client address", which is why the IPv6 case
 * leaving it is the correct direction and not a loss of signal.
 *
 * `forwarded_unresolved` is both the per-request latch and the
 * per-request answer. It must be false-initialised once per *request*
 * (not per connection: an HTTP/1.1 keep-alive connection serves many)
 * and may then be read for the access-log `forwarded_unresolved=1`
 * field. The latch is what keeps the count at one per request on
 * HTTP/2, whose magnus_h2_dispatch() legitimately re-enters for the
 * same stream (headers pass, then END_STREAM pass) and would otherwise
 * resolve -- and count -- the identical request two or three times.
 * HTTP/1.1 and HTTP/3 enter their dispatch exactly once per request and
 * pass a per-request bool all the same, since that bool is also what
 * their access-log line reads.
 *
 * Passing NULL asks for resolution with no observation at all; the
 * fuzz/unit drivers that only care about the resolver's return value do
 * that. */
bool magnus_realip_resolve_headers_observed(const magnus_http_request_t *request,
                                            const magnus_cidr_t *trusted,
                                            size_t count,
                                            magnus_client_ip_t *out_real_ip,
                                            bool *forwarded_unresolved);

/* Process-wide total of the above, published as the
 * `magnus_forwarded_unresolved_total` counter on /metrics (rendered by
 * magnus_build_metrics() in src/magnus.c, so HTTP/1.1, HTTP/2 and
 * HTTP/3 all report the one number). Lives here, beside the resolver
 * that is the only thing which can increment it, rather than among
 * magnus.c's own counters, because magnus_quic.c has to increment it
 * too and nothing else in the HTTP/3 translation unit may reach into
 * magnus.c's statics. */
uint64_t magnus_realip_forwarded_unresolved_total(void);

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

/* The same parse, reporting the source address the preamble actually
 * declared rather than only its IPv4 projection (cycle2231 IPv6 audit).
 *
 * On MAGNUS_PROXY_PROTO_OK, `*out_declared` says whether the preamble
 * carried a source address at all -- false for v1 `UNKNOWN`, v2 LOCAL
 * and v2 AF_UNSPEC, which deliberately carry none, and for v2 AF_UNIX,
 * whose 108-byte path is not an IP address and must never be projected
 * onto one -- and `*out_peer` is written only when it is true.
 *
 * `PROXY TCP6` (v1) and AF_INET6 (v2) now produce an IPv6 identity
 * instead of being validated and then discarded. That discard was the
 * bug: the connection kept the *balancer's* IPv4 address as its client
 * identity, and since a PROXY preamble is only ever read from a peer
 * already in `trusted_proxies`, the IPv6 client inherited the
 * balancer's trust and could forge `client_address` through
 * `X-Forwarded-For` -- the IPv6 twin of the L4 spoofing hole 2.42.0
 * closed for IPv4 clients. ::ffff:a.b.c.d is unmapped to a plain IPv4
 * identity (magnus_client_ip_from_v6(), src/magnus_ipaddr.h), so a
 * dual-stack balancer reporting a real IPv4 client keeps full IPv4
 * semantics. */
magnus_proxy_proto_result_t
magnus_proxy_proto_parse_peer(const char *buffer, size_t length,
                              size_t *out_consumed, bool *out_declared,
                              magnus_client_ip_t *out_peer);

/* PROXY protocol emission -- the reverse direction from
 * magnus_proxy_proto_parse() above: magnus here is the *emitter*, not
 * the receiver, prefixing its own outbound connection to a backend with
 * a preamble identifying the real (source IP, source port) a plain TCP
 * connection would otherwise never reveal (every connection would
 * otherwise look like it originates from magnus's own address). The destination is
 * the accepted socket’s local endpoint. `src_port`/`dst_port` are host byte order (the natural,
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
#define MAGNUS_PROXY_PROTO_BUILD_MAX 108
size_t magnus_proxy_proto_build_ip(magnus_proxy_protocol_mode_t mode,
                                   magnus_client_ip_t src, uint16_t src_port,
                                   magnus_client_ip_t dst, uint16_t dst_port,
                                   unsigned char *out, size_t out_capacity);
size_t magnus_proxy_proto_build(magnus_proxy_protocol_mode_t mode,
                                struct in_addr src_addr, uint16_t src_port,
                                struct in_addr dst_addr, uint16_t dst_port,
                                unsigned char *out, size_t out_capacity);

#endif
