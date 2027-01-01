#ifndef MAGNUS_HTTP_H
#define MAGNUS_HTTP_H

#define MAGNUS_RELAY_METHODS "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "magnus_encoding_weights.h"

/* RT-166: reserve half the 8 KiB H1 head budget for framing and fields.
 * The same byte limit applies to :path on H2 and H3. */
#define MAGNUS_HTTP_TARGET_MAX 4096

/* Name of the cookie magnus_http_parse() looks for to carry a client's
 * cluster session-affinity key, and that the gateway issues via Set-Cookie
 * the first time a client arrives without one. */
#define MAGNUS_AFFINITY_COOKIE_NAME "MAGNUS_AFFINITY"

/* Bounds how many header fields a request may carry at all (cycle1031
 * H-2). This used to bound only how many were *remembered*: a request
 * with more fields than this was still served, with everything past the
 * cutoff silently invisible to magnus_http_header_find() -- and so to
 * route `header:`/`header_prefix:`/`cookie:` matching and to Real-IP
 * resolution. A configured `action=deny` on a header a client could
 * simply push past slot 32 was therefore not a deny at all, which is a
 * fail-*open* limit. Every protocol now rejects the request outright
 * instead (431 Request Header Fields Too Large on H1/H2/H3 -- see
 * MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE below), so nothing a client sends
 * is ever both accepted and unexamined.
 *
 * Raised from 32 to 48 at the same time, precisely because the limit
 * became load-bearing: at 32 it was a number nothing depended on, while
 * a fail-closed limit is one real traffic now runs into. A current
 * browser sends roughly 12-20 request fields, and a CDN/load-balancer in
 * front adds its own handful (`cf-*`, `x-forwarded-*`, `via`, tracing
 * headers), which lands ordinary traffic in the high twenties; 48 keeps
 * that comfortably inside the limit while still bounding the per-request
 * footprint (48 * sizeof(magnus_http_header_t), see the field in
 * magnus_http_request_t). MAGNUS_INPUT_LIMIT's 8KiB request cap still
 * bounds HTTP/1.1 independently; HPACK/QPACK on h2/h3 does not, which is
 * the other half of why this one has to reject rather than drop. */
#define MAGNUS_HTTP_MAX_HEADERS 48

typedef struct {
    char name[64];
    char value[192];
    /* True when the field's value was longer than sizeof(value) - 1 and
     * only that prefix is retained here. Route matching consults it so a
     * truncated value is never treated as a whole one: an *exact*
     * (MAGNUS_ROUTE_MATCH_HEADER) comparison against a truncated value
     * can never be proven, and since a route condition's own value is
     * itself at most 191 bytes (magnus_route_condition_t::value), a
     * 191-byte condition would otherwise match the first 191 bytes of a
     * 300-byte field and let a longer value satisfy a rule written for a
     * shorter one. A *prefix* (MAGNUS_ROUTE_MATCH_HEADER_PREFIX) match
     * stays sound on the retained bytes and is still honored.
     *
     * The three fields whose whole value this gateway genuinely needs --
     * Cookie, X-Forwarded-For and Forwarded -- do not rely on this slot
     * at all; they get their own full-fidelity combined buffers below. */
    bool value_truncated;
} magnus_http_header_t;

/* Capacity of the combined X-Forwarded-For / Forwarded buffers below.
 * An IPv4 hop costs at most 17 bytes in X-Forwarded-For ("255.255.255.255, ")
 * and around 40 in a Forwarded `for=` element, so this holds roughly 30
 * XFF hops or 12 Forwarded elements -- far past the 1-5 hops any real
 * deployment has, and a request that exceeds it is rejected rather than
 * silently truncated (see MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE). */
#define MAGNUS_HTTP_FORWARDED_MAX 512

/* Capacity of the combined Cookie buffer below -- deliberately the same
 * ceiling magnus_http_request_t::proxy_cookie already imposes on the
 * cookie value this gateway will relay upstream, so route `cookie:`
 * matching and proxying accept exactly the same requests. */
#define MAGNUS_HTTP_COOKIE_MAX 2048

/* Capacity of the relayed header block magnus_proxy_field() assembles
 * for reverse-proxy and CGI-family (FastCGI/SCGI/uwsgi) upstreams. */
#define MAGNUS_HTTP_PROXY_FIELDS_MAX 4096

typedef struct {
    char method[8];
    char target[MAGNUS_HTTP_TARGET_MAX + 1];
    bool http_11;
    bool close_connection;
    bool has_max_forwards;
    bool max_forwards_zero;
    bool head_only;
    char affinity_key[64];
    /* Content-Length, if the request carried exactly one well-formed one. */
    bool has_content_length;
    unsigned long content_length;
    /* cycle2231 RT-132: the request's content is framed by HTTP/1.1
     * chunked transfer coding (RFC 9112 7.1) rather than by
     * Content-Length -- i.e. it carried exactly one `Transfer-Encoding`
     * field whose entire value is the single token `chunked`, on an
     * HTTP/1.1 request line, with no Content-Length beside it and on a
     * method for which content has defined semantics.
     *
     * EVERY other Transfer-Encoding spelling is still MAGNUS_HTTP_BAD_
     * REQUEST, exactly as every one of them was before this field
     * existed -- see magnus_http_parse()'s own `transfer-encoding`
     * branch and the post-loop framing decision for the complete list
     * and the smuggling reasoning behind each. Only HTTP/1.1 sets this;
     * HTTP/2 and HTTP/3 frame content with DATA frames and have no
     * transfer coding at all (RFC 9113 8.2.2 / RFC 9114 4.2 make
     * `transfer-encoding` a malformed field on both), so their parsers
     * never touch it.
     *
     * The de-framer itself is magnus_chunked_decode() in src/magnus.c;
     * what reaches an upstream is always re-framed with a
     * Content-Length recomputed from the decoded body
     * (magnus_proxy_build_request()), never relayed as chunked. */
    bool has_chunked_body;
    /* The request's effective authority: HTTP/1.1's `Host`, or h2/h3's
     * `:authority` with their regular `host` field as the fallback. Only
     * ever written through magnus_http_set_authority(), which is the one
     * place all three protocols' rules live. */
    char host[256];
    /* Which of the two spellings magnus_http_set_authority() has already
     * accepted for this request (cycle1031 H-3). Tracked rather than
     * inferred from host[] being non-empty, because an *empty* value is
     * still an occurrence: a second `host` field after an empty first one
     * is a duplicate, and a request carrying both an empty `:authority`
     * and a `host` is not a conflict. A repeat of either spelling, or a
     * `:authority` and a `host` that disagree, is answered 400 on every
     * protocol -- see magnus_http_set_authority(). */
    bool host_seen;
    bool authority_seen;
    /* Every header field, name and value verbatim, up to
     * MAGNUS_HTTP_MAX_HEADERS (a request with more is rejected outright,
     * never truncated to this many) -- see magnus_http_header_find() and
     * magnus_http_header_next(). */
    magnus_http_header_t headers[MAGNUS_HTTP_MAX_HEADERS];
    size_t header_count;
    magnus_encoding_weights_t encoding_weights;
    /* Full-fidelity combined values (cycle1031 H-2) for the three fields
     * whose *whole* value this gateway has to see, independent of both
     * the 191-byte headers[].value slot and of which occurrence came
     * first: every same-name occurrence is joined here in wire order,
     * exactly as RFC 9110 5.3 defines combining a repeated field into one
     * value -- ", " for the comma-list fields, "; " for Cookie (RFC 6265
     * 5.4's own separator, and what h2/h3 clients that split their cookie
     * across several fields expect to be re-joined with).
     *
     * Real-IP resolution (magnus_realip_resolve_headers()) walks
     * `forwarded`/`x_forwarded_for` right-to-left across the whole
     * combined chain, so neither a hop list spread over several fields
     * nor one past byte 191 of the first field can hide the real
     * client -- or, worse, leave a spoofed left-most hop as the only
     * visible one. Route `cookie:` matching reads `cookie` for the same
     * reason. All three are populated by magnus_http_collect_field(),
     * called once per header field by each protocol's own parser. */
    char forwarded[MAGNUS_HTTP_FORWARDED_MAX];
    char x_forwarded_for[MAGNUS_HTTP_FORWARDED_MAX];
    /* Tracks prior Forwarded/X-Forwarded-For occurrences so empty/OWS-only
     * split headers still contribute ", " per RFC 9110 5.3 instead of being
     * dropped ahead of right-to-left hop resolution; `forwarded_invalid`
     * latches when any single Forwarded field has an unbalanced quote or
     * trailing backslash, blocking cross-header quote smuggling. */
    bool cgi_forwarding_suppressed; /* Connection options, RT-202 */
    bool forwarded_seen, xff_seen, forwarded_invalid;
    char cookie[MAGNUS_HTTP_COOKIE_MAX];
    char proxy_fields[MAGNUS_HTTP_PROXY_FIELDS_MAX], proxy_cookie[2048];
    bool fields_overflow; /* Relay capacity exhausted (431), distinct from syntax (400). */
    bool proxy_invalid, has_auth, has_type, has_cookie;
    /* Refined Authorization state for MAGNUS_PHASE_AUTH's has_credential view:
     * `has_auth` alone remains true for ANY Authorization occurrence (including
     * empty/OWS-only or duplicate) so reverse-proxy cache bypass never relaxes,
     * while magnus_http_has_credential() requires a single non-empty,
     * non-OWS-only, control-byte-free Authorization header regardless of
     * whether an earlier unrelated header already latched proxy_invalid. */
    bool auth_nonempty, auth_invalid;
    /* RT-128 (cycle2031): the request carried a `Range`, respectively any
     * of the five RFC 9110 13.1 conditional fields. Both are forwarded
     * upstream now, and both make the request ineligible for the
     * reverse-proxy cache -- see magnus_http_proxy_cache_bypass(). */
    bool has_range, has_conditional;
    bool request_cache_bypass;
    bool only_if_cached;
    bool absolute_http, absolute_https;
    /* RT-181: latched if an HTTP/2 invalid-header callback dropped a
     * malformed `expect` field (e.g. OWS-only), so combined evaluation
     * fails closed with 417 rather than treating Expect as absent. */
    bool expect_invalid;
} magnus_http_request_t;

static inline magnus_encoding_t
magnus_http_encoding(const magnus_http_request_t *request)
{
    return request == NULL ? MAGNUS_ENCODING_NONE
                           : magnus_encoding_select(&request->encoding_weights);
}

void magnus_proxy_field(magnus_http_request_t *, const char *, size_t,
                        const char *, size_t);

/* Completes the upstream-bound header block `magnus_proxy_field()` built
 * one field at a time, and must be called exactly once per request after
 * its field section has ended and before anything reads `proxy_fields`
 * or `proxy_invalid`: HTTP/1.1 from magnus_http_parse() itself, HTTP/2
 * from magnus_h2_dispatch(), HTTP/3 from magnus_quic_http_dispatch().
 *
 * What it does is RFC 9110 7.6.1's other half: besides the hop-by-hop
 * fields magnus_proxy_field() refuses by name, every field name *listed
 * in* a request's own `Connection` header is connection-specific and may
 * not be relayed. That cannot be decided field by field -- `Connection:
 * x-thing` may arrive after `X-Thing: 1` -- so the named lines are
 * removed from the assembled block here instead. A `Connection` value
 * too long to have been retained whole fails the request closed
 * (proxy_invalid, i.e. 400 on every protocol) rather than leaving
 * unstrippable fields in the block. Idempotent and safe on a request
 * that was never destined for an upstream. */
void magnus_http_proxy_finalize(magnus_http_request_t *request);

/* True when `request` must neither be answered from nor stored into the
 * reverse-proxy cache. The single definition of that gate, shared by
 * HTTP/1.1 (magnus_proxy_pick_and_start()), HTTP/2
 * (magnus_h2_proxy_start()) and HTTP/3 (magnus_quic_proxy_start()),
 * which each spelled it out separately before RT-128.
 *
 * `Authorization`/`Cookie`/`Content-Type`/`proxy_invalid` are the
 * pre-existing members (a shared cache must never serve one client's
 * credentialed or session-scoped response to another; see
 * tests/test-pentest.sh's cache-poisoning group). RT-128 adds `Range`
 * and the conditional fields, which only became reachable once they are
 * forwarded at all: this cache's key is the (host, target) primary key
 * alone -- magnus_cache_normalize_key(), no secondary key, see
 * magnus_cache.h -- so a 206 or a 304 has no slot of its own, and a
 * client's own `If-None-Match` would otherwise be indistinguishable on
 * the wire from the one magnus_proxy_pick_and_start() injects itself to
 * revalidate a stale entry, whose 304 it then credits to that entry. */
bool magnus_http_proxy_cache_bypass(const magnus_http_request_t *request);
void magnus_http_proxy_drop_client_conditional(magnus_http_request_t *request);

/* RT-135 (cycle0431): removes `Sec-WebSocket-Key`/`Sec-WebSocket-Version`
 * from the relayed block, for the one path that re-emits both itself from
 * its own validated copies -- the WebSocket upgrade builder in
 * magnus_proxy_pick_and_start(). See the function's own comment for why
 * these two are not in magnus_proxy_field_blocked()'s gateway-owned
 * class instead. */
void magnus_http_proxy_drop_upgrade_fields(magnus_http_request_t *request);

/* RT-135 (cycle0431): the RFC 3875 HTTP_* request-metavariable
 * translation the FastCGI/SCGI/uwsgi dispatch paths share. The full
 * policy -- which fields are translated, why `Authorization` is among
 * them, how duplicates are combined, and why a field name carrying `_`
 * or any other non-[A-Za-z0-9-] tchar is dropped from this set -- is in
 * src/magnus_http.c, above magnus_http_cgi_meta_name().
 *
 * magnus_http_cgi_meta_name() writes `HTTP_` + `field_name` upper-cased
 * with `-` mapped to `_` into `out` and returns its length, or 0 when the
 * name does not fit, is empty, carries a character this mapping refuses,
 * is Proxy (httpoxy), or is one of CONTENT_TYPE/CONTENT_LENGTH (RFC 3875 4.1.2/4.1.3's two
 * prefix-free names, which each caller emits itself).
 *
 * magnus_http_cgi_http_meta() calls `emit` once per distinct forwarded
 * field name, with the already-combined value, plus once for
 * HTTP_COOKIE. Its internal metavariable name buffer covers "HTTP_" plus
 * any field name `request->proxy_fields` can carry (RT-196: no 66-byte
 * silent-drop cliff; names past the 4 KiB `proxy_fields` ceiling are
 * rejected at ingress with 431). It returns false -- and stops -- as
 * soon as `emit` returns false, on an empty/oversized field name or a
 * combined value that does not fit, or on a request whose
 * `proxy_invalid` is latched; the caller must then fail the request
 * closed rather than send a partial metavariable block. */
size_t magnus_http_cgi_meta_name(const char *field_name,
                                 size_t field_name_length,
                                 char *out, size_t out_capacity);

typedef bool (*magnus_http_cgi_meta_emit_fn)(void *context, const char *name,
                                             const char *value);

bool magnus_http_cgi_http_meta(const magnus_http_request_t *request,
                               magnus_http_cgi_meta_emit_fn emit,
                               void *context);

/* True iff `request` carried exactly one syntactically valid Authorization
 * header containing at least one non-OWS character. Empty/OWS-only values,
 * duplicate Authorization fields, and control bytes all fail closed (false),
 * and an earlier unrelated proxy_invalid header cannot suppress a valid one. */
bool magnus_http_has_credential(const magnus_http_request_t *request);

/* True iff `request` carried an `Authorization` header that is NOT a usable
 * credential: a duplicate occurrence, an empty or OWS-only value, or a
 * control byte in the value. Exactly the complement of
 * magnus_http_has_credential() *within* has_auth, i.e. for every request
 *
 *     has_auth == (magnus_http_has_credential() || magnus_http_auth_malformed())
 *
 * and the two are never both true. This is the predicate the unified
 * credential-admission rejection is keyed on (cycle2031 auth follow-up):
 * such a request has no single canonical meaning -- which of two
 * Authorization fields is the credential, and what an empty one is
 * supposed to authenticate, are questions this gateway and whatever sits
 * behind it would have to agree on by luck -- so every protocol and every
 * route kind answers it 400, in one place, instead of each dispatch branch
 * reaching its own verdict (a reverse-proxy 400 here, a served static file
 * there). Deliberately *not* folded into `proxy_invalid`: that flag also
 * covers defects which only matter when a request is actually relayed
 * upstream (an over-long header block, a duplicate Content-Type), and
 * widening those to every route kind is a different decision from this
 * one. See docs/auth-phase.md section 6. */
bool magnus_http_auth_malformed(const magnus_http_request_t *request);

/* RT-181: combined evaluation of every `Expect` field in a request
 * (RFC 9110 10.1.1 / 5.3). Every occurrence and comma-separated member
 * is inspected in wire order: only `100-continue` (case-insensitive) is
 * supported; any empty, truncated, or unrecognized expectation yields
 * MAGNUS_EXPECT_UNSUPPORTED (417 Expectation Failed). */
typedef enum {
    MAGNUS_EXPECT_NONE = 0,
    MAGNUS_EXPECT_CONTINUE,
    MAGNUS_EXPECT_UNSUPPORTED
} magnus_http_expect_t;

magnus_http_expect_t magnus_http_expect_evaluate(
    const magnus_http_request_t *request);
bool magnus_http_expect_continue(const magnus_http_request_t *request);

/* Case-insensitive lookup of the *first* occurrence of a header field's
 * value. Appropriate only where a repeated field is either impossible or
 * meaningless (`accept-encoding`, `content-type`, `upgrade`, the
 * WebSocket handshake fields): anything that must see every occurrence
 * uses magnus_http_header_next() below, or -- for Cookie/X-Forwarded-For/
 * Forwarded -- the request's own combined buffers. Returns NULL when the
 * field is absent. */
const char *magnus_http_header_find(const magnus_http_request_t *request,
                                    const char *name);

/* Iterates every retained field named `name`, in wire order (cycle1031
 * H-2). `*cursor` must start at 0 and is advanced past the slot returned;
 * NULL means there are no further occurrences. The whole slot is handed
 * back rather than just its value so callers can see
 * magnus_http_header_t::value_truncated:
 *
 *   size_t cursor = 0;
 *   const magnus_http_header_t *field;
 *   while ((field = magnus_http_header_next(request, "x-debug", &cursor)))
 *       ...
 *
 * Exists because magnus_http_header_find() answering only with the first
 * occurrence made every route condition built on it bypassable by simply
 * sending the field twice -- the matcher compared occurrence #1 while
 * every upstream and application framework downstream of it combines (or
 * picks the last of) all of them. */
const magnus_http_header_t *
magnus_http_header_next(const magnus_http_request_t *request,
                        const char *name, size_t *cursor);

/* Accumulates one occurrence of a header field into the request's
 * combined Cookie/X-Forwarded-For/Forwarded buffers (cycle1031 H-2),
 * joining earlier occurrences. Accept-Encoding is folded directly into
 * weights, equivalent to joining with commas before parsing. Called
 * once per field, for every field, by each protocol's own header parser
 * (magnus_http_parse() for HTTP/1.1, magnus_h2_on_header() for HTTP/2,
 * magnus_quic_http_recv_header() for HTTP/3) -- a name this function does
 * not collect is simply a no-op, so callers never have to know the list.
 *
 * Returns false -- and latches nothing further -- when the combined value
 * no longer fits its buffer, or when the value carries a NUL. The caller
 * must then fail the request closed (431 Request Header Fields Too
 * Large): silently keeping the prefix that fit is exactly the
 * truncate-and-serve behavior this mechanism exists to remove, and for
 * X-Forwarded-For specifically it would drop the right-hand (trustworthy,
 * proxy-appended) end of the hop chain and leave the left-hand
 * (client-controlled) end as all Real-IP resolution can see. */
bool magnus_http_collect_field(magnus_http_request_t *request,
                               const char *name, size_t name_length,
                               const char *value, size_t value_length);

/* The one list-field join magnus_http_collect_field() uses for
 * `Forwarded` and `X-Forwarded-For`, exposed on its own (cycle1831) for
 * HTTP/3's Shadow QPACK observer. That observer rebuilds a split
 * X-Forwarded-For chain -- valid occurrences verbatim, plus an explicit
 * empty element wherever libnghttp3 1.9.0 dropped an RFC-invalid one
 * before magnus_quic_http_recv_header() ran -- into a plain char buffer,
 * not into a magnus_http_request_t, so it cannot go through
 * magnus_http_collect_field() itself. `*seen` carries the "at least one
 * occurrence has been joined" state the ", " separator and the
 * empty-first-element case both depend on; it must start false. Returns
 * false on overflow or an embedded NUL, exactly as
 * magnus_http_collect_field() does, and the caller must then fail the
 * request closed (431) rather than keep the prefix that fit. */
bool magnus_http_append_list_field(char *destination, size_t capacity,
                                   bool *seen, const char *value,
                                   size_t value_length);

/* Finds `name=value` within a `Cookie:` header's value (";"-separated
 * pairs, optional leading space after each ";") and copies `value` into
 * `out`. Returns false if the cookie is absent or its value does not fit
 * in `out_capacity` (including the NUL terminator). Exposed (not just
 * magnus_http_parse()'s own internal use for the MAGNUS_AFFINITY cookie)
 * so an HTTP/2 request -- which never goes through magnus_http_parse()'s
 * wire-format parsing at all, since it arrives as nghttp2-decoded
 * pseudo-/regular headers instead -- can extract the same cookie the same
 * way, rather than a second, potentially-divergent implementation. */
bool magnus_http_extract_cookie(const char *value, size_t value_length,
                                const char *name, char *out,
                                size_t out_capacity);

/* Normalization never expands the target. Include the terminating NUL. */
#define MAGNUS_HTTP_NORMALIZED_MAX (MAGNUS_HTTP_TARGET_MAX + 1)

/* True if `target`'s *path* portion (everything before the first '?')
 * is free of every construct this codebase treats as a path-traversal
 * hazard when a request path is turned into a filesystem path or handed
 * to an upstream that will itself resolve it against a document root:
 * a percent-escape of any kind (`%`), a backslash (`\\`, cycle1831
 * RT-124 -- a segment separator to magnus_http_normalize_target() but
 * not to the '/'-splitting this function's callers do, so a path
 * carrying one would mean two different things to the matcher and to
 * the file opener), an empty segment (`//`), and a "." or ".." segment
 * anywhere, including a trailing "/." or "/..".
 * The query string is deliberately exempt -- it never becomes part of
 * a filesystem path, and `//` inside a query value (`?next=http://x`)
 * is ordinary, legitimate traffic.
 *
 * This is the single definition of those rules for the whole codebase:
 * magnus_open_static() (static file serving) and the FastCGI/SCGI/uwsgi
 * dispatch paths (which synthesize SCRIPT_FILENAME, or hand
 * DOCUMENT_ROOT + SCRIPT_NAME/PATH_INFO to an application server that
 * joins them itself) all gate on exactly this function, so no dispatch
 * path can drift into a weaker rule than the others -- the asymmetry
 * that made SCRIPT_FILENAME a traversal primitive in the first place.
 *
 * Note this is a *stricter* check than magnus_http_normalize_target()
 * below, not a different one: normalization answers "what does this
 * path mean", this answers "is this path unambiguous enough to turn
 * into a filesystem path at all". A request that needs normalizing to
 * be understood is exactly a request no filesystem-path synthesis
 * should accept. */
bool magnus_http_path_traversal_safe(const char *target);

/* Writes `target`'s canonical form into `out`: the path portion
 * percent-decoded, every backslash folded to '/', duplicate '/'
 * separators merged, "." segments dropped and ".." segments resolved,
 * followed by the query string (if any) copied through verbatim and
 * undecoded. A trailing '/' on the path is preserved (it is meaningful
 * to upstreams). Returns false --
 * writing nothing useful into `out` -- when `target` has no single
 * canonical meaning at all: it does not start with '/', it carries a
 * raw '#' anywhere (see below), it carries a malformed percent-escape
 * ("%zz", or a truncated one at the end), an escape decodes to NUL/a
 * control character/DEL, a ".." segment would escape above the root, or
 * the result does not fit in `out_capacity`.
 *
 * Fragments (cycle1831 RT-125, F3): a request target carrying a raw '#'
 * is REFUSED, not stripped. RFC 9112 3.2's origin-form is
 * `absolute-path [ "?" query ]` and RFC 3986 3.5 separates the fragment
 * off before any dereference, so '#' on the wire is malformed input;
 * stripping it would make the gateway answer for a target the client
 * never sent and would have to be repeated identically in the cache key,
 * the upstream request line and the access log. A percent-encoded `%23`
 * is untouched -- it is ordinary path data and still decodes to '#'.
 * The full rationale, with the measured 2.68.0 behaviour it replaces, is
 * on the function's own body in src/magnus_http.c.
 *
 * Every protocol's dispatch (HTTP/1.1, HTTP/2, HTTP/3) calls this once
 * per request purely as an *admission* check and answers 400 when it
 * returns false -- there is no safe way to pick between Magnus's
 * reading of such a target and the upstream's. Route `path_prefix`
 * matching (src/magnus_route.c) then compares the normalized target
 * against the normalized prefix, so a configured `action=deny` cannot
 * be slipped past with `/%61dmin`, `/./admin`, `//admin`,
 * `/x/../admin`, or `/admin%2fusers` -- all of which an upstream or
 * application framework would resolve to the protected path while a
 * raw byte-prefix comparison would not.
 *
 * The backslash fold is cycle1831 RT-124 (defect F2) and covers both
 * spellings -- a raw '\\' byte and a %5C escape -- in the path only,
 * never in the query string (a backslash in a query value is
 * application data, not syntax). It is the same judgement %2F already
 * carries here: '\\' is not a pchar in RFC 3986's path grammar at all,
 * the WHATWG URL standard folds it for every special scheme (so
 * browsers never send it unfolded), and Windows/IIS origins and Java
 * servlet containers read it as the native separator -- so a policy
 * that guards a path has to read it that way too. On the 2.68.0
 * baseline `/\\admin`, `/%5cadmin` and `/x/..\\admin` each missed
 * `path_prefix=/admin; action=deny` outright and were relayed to the
 * upstream, which resolved all three back to /admin. Note the
 * consequence for anything keyed on this function (route matching, the
 * HTTP/1.1+h2+h3 admission gate, and magnus_cache_normalize_key()): the
 * backslash and slash spellings of a path now share ONE canonical form,
 * exactly as `/a%2fb` and `/a/b` already did. */
bool magnus_http_normalize_target(const char *target, char *out,
                                  size_t out_capacity);

/* True when `target` is ALREADY in the canonical form
 * magnus_http_normalize_target() produces -- i.e. normalizing it is a
 * no-op, byte for byte. False both for a target that normalization would
 * change (a percent-escape of any kind, a backslash, a duplicate '/', a
 * "." or ".." segment) and for one it refuses outright (malformed escape,
 * control byte, raw '#', a ".." above the root, over-long result).
 *
 * This is cycle0431 RT-134's gate on the reverse-proxy response cache,
 * and the property it exists to protect is a single sentence: the cache
 * key must name the SAME resource the gateway actually fetched from the
 * origin. magnus_cache_normalize_key() keys on the NORMALIZED path while
 * magnus_proxy_build_request() (and its h2/h3 twins) put the RAW
 * request-target on the upstream request line, so for any target where
 * the two spellings differ the gateway stores an origin response for
 * `/evil/../x` under the key for `/x` -- and hands it to the next client
 * who asks for `/x` as an `X-Cache: HIT`. Measured on the 2.72.0 baseline
 * against an origin that echoes its own request-line target: twelve of
 * twelve probes poisoned (HTTP/1.1, cleartext h2, TLS h2 and HTTP/3, each
 * x dot-segment `/evil/../r`, duplicate slash `//r` and percent-encoding
 * `/%72`), with the origin fetched exactly once -- for the attacker's
 * spelling -- and the victim's canonical request answered from it.
 *
 * Gating the cache on this predicate makes "key == fetched URI" true by
 * construction rather than by argument: when it holds, the normalized key
 * target is byte-identical to the forwarded request-target, and the only
 * remaining difference between key and effective URI is the host's ASCII
 * case, which RFC 9110 4.2.3 makes insensitive anyway (and which route
 * matching already folds -- MAGNUS_ROUTE_MATCH_HOST). The two alternatives
 * were weighed and rejected:
 *
 *   - Key on the RAW target instead. That equalizes key and URI too, but
 *     by giving up the canonical key entirely: `/a`, `//a`, `/a/.`,
 *     `/%61` and `/a%2fb` would each take their own slot for one origin
 *     resource, which is unbounded cache-busting from a byte the resource
 *     identity does not contain -- precisely the half of cycle1831 RT-125
 *     (F3) that was closed for the fragment spelling, pointed the other
 *     way. It would also split the key off from route matching, so the
 *     cache and the matcher would no longer agree about what a path is.
 *   - RT-171 now serializes the normalized path for both proxy modes,
 *     rejecting ambiguous separators instead of translating them.
 *     Keep RT-134 bypass on the original spelling as well as the wire
 *     form. A non-canonical input cannot read or populate an entry.
 *
 * The cost is a hit-rate loss, and it is worth being concrete about which
 * traffic pays it, because "any percent-escape at all" is a wider net than
 * "attack traffic". A path that percent-encodes an ordinary non-ASCII
 * filename -- `/img/%ED%95%9C%EA%B8%80.png`, `/docs/My%20Report.pdf` -- is
 * non-canonical by this rule (pass 1 decodes the escape, so the canonical
 * form differs from the wire form) and is therefore NOT cacheable, even
 * though nothing about it is hostile. An internationalized site can lose a
 * material share of its cacheable traffic that way. The narrower rule that
 * would recover it is to stop percent-decoding when BUILDING the key and
 * gate only on the structural rewrites (duplicate '/', "."/"..", the
 * backslash fold) -- then `/img/%ED%95%9C.png` keys as itself and still
 * equals the fetched URI. That is deliberately NOT done here: it changes
 * the key FORM rather than who may use it, so `/a%2fb` and `/a/b` would
 * stop sharing one slot and cycle1831 RT-124's "a separator the origin will
 * see as a separator is a separator" would hold for the matcher but no
 * longer for the cache -- a decision this fix has no mandate to reopen, and
 * one tests/test-cache.c pins byte-exactly. It is the documented follow-up
 * if the hit rate on encoded paths ever proves to matter more than the
 * one-reading property does. Normalization itself is unchanged, so
 * RT-124's deny/routing reading and RT-125's key form both stand exactly
 * as they were -- this narrows which requests may USE the cache, not what
 * the key is. */
bool magnus_http_target_is_canonical(const char *target);

bool magnus_http_proxy_target(const char *target, bool explicit_route,
                              bool *selected, char *out, size_t capacity);

/* For literal /proxy or /proxy/... only, after explicit route selection. */
bool magnus_http_literal_proxy_target(const char *target, char *out, size_t capacity);

/* RT-170: RFC 9110 5.5, 9113 8.2.1 and 9114 4.2. Inspect decoded
 * bytes before field collection, including embedded NUL. Internal HTAB
 * and opaque obs-text (80-ff) pass this control check. Leading/trailing
 * SP or HTAB are outside field-value grammar and remain subject to the
 * protocol libraries' separate whitespace handling. */
static inline bool
magnus_http_field_controls_valid(const uint8_t *value, size_t length)
{
    if (value == NULL) return length == 0;
    for (size_t i = 0; i < length; ++i) {
        if ((value[i] < 0x20 && value[i] != 0x09) || value[i] == 0x7f)
            return false;
    }
    return true;
}

/* True when every byte of an HTTP/2 or HTTP/3 pseudo-header value
 * (:method, :path, :authority, :scheme, ...) is free of forbidden
 * whitespace and control characters: rejects NUL (0x00), HTAB (0x09),
 * LF (0x0A), CR (0x0D), SP (0x20), all other C0 controls (< 0x20), and
 * DEL (0x7F). Shared by HTTP/2 (magnus_h2_on_header) and HTTP/3
 * (magnus_quic_http_recv_header) so all three protocols (including
 * HTTP/1.1's magnus_http_parse) enforce the same rejection set. */
bool magnus_http_pseudo_value_valid(const uint8_t *value, size_t length);

/* The single place every rule about a request's authority lives, for all
 * three protocols: HTTP/1.1's `Host`, HTTP/2's and HTTP/3's `:authority`
 * plus their regular `host` fallback. Returns false -- writing nothing --
 * for anything the caller must answer 400 Bad Request to; otherwise
 * request->host holds the effective authority.
 *
 * Rejected, identically on H1/H2/H3 (cycle1031 H-3):
 *
 *   - a value of sizeof(request->host) (256) bytes or more, rather than
 *     silently dropping or truncating it;
 *   - any byte that magnus_http_pseudo_value_valid() forbids -- SP,
 *     HTAB, CR, LF, NUL, every other C0 control and DEL. This used to be
 *     checked for `:authority` only, which left HTTP/1.1's `Host` and
 *     h2/h3's regular `host` free to carry an embedded space or tab into
 *     route `host=` matching, an upstream's own `Host:` line, and the
 *     access log. HTTP/1.1 strips the field's leading and trailing OWS
 *     before calling (RFC 9110 5.5 requires that of the parser, and it
 *     is not part of the value), so only *interior* whitespace reaches
 *     this check;
 *   - a second occurrence of either spelling -- a repeated `Host`, or a
 *     repeated `:authority`. Which one the gateway and its upstream each
 *     picked would otherwise be a request-smuggling / cache-poisoning
 *     difference rather than a question of taste, the same reasoning
 *     magnus_http_parse() already rejects a duplicate Content-Length on;
 *   - an `:authority` and a `host` that disagree (case-insensitively, in
 *     either arrival order). There is no safe way to choose: anything
 *     routing on one while the upstream reads the other is a
 *     host-confusion primitive. A value that is *present but empty* on
 *     either side carries no authority at all and so never conflicts --
 *     an empty `:authority` still permits `host` to fill it in.
 *
 * `:authority` otherwise takes precedence over `host`, which (duplicates
 * and conflicts now being rejected) only matters for a difference of
 * letter case. HTTP/1.1 additionally requires the field to be present and
 * non-empty on HTTP/1.1 requests -- see request->host_seen's use in
 * magnus_http_parse(). */
bool magnus_http_set_authority(magnus_http_request_t *request,
                               const uint8_t *value, size_t length,
                               bool is_pseudo);

/* Strict, in-place iterator over an upstream/gateway response header
 * block (cycle 2040, vulnerability 1-3). Exists because the three
 * response translators in this codebase -- magnus_proxy_sanitize_
 * response_headers(), magnus_fastcgi_translate_headers() and
 * magnus_uwsgi_translate_headers() -- all used to split their header
 * block with strtok_r(block, "\r\n", ...), which treats CR and LF as
 * two *independent* single-byte delimiters and collapses runs of them.
 * That promoted a bare LF (or a bare CR) sitting inside a header
 * *value* to a real field boundary, and the translator then re-emitted
 * each resulting line terminated by a proper CRLF -- laundering an
 * upstream's non-compliant byte into a complete, well-formed extra
 * header field as far as the client is concerned (response header
 * injection: Set-Cookie fixation, X-Frame-Options/CSP neutralization,
 * Content-Type overwrite). Magnus's own *request* parser already
 * rejects CR/LF inside a header value, so the asymmetry was the whole
 * bug.
 *
 * This iterator instead splits on a line terminator as a *sequence*,
 * never on either byte alone:
 *
 *   allow_bare_lf == false (HTTP, magnus_proxy.c): only "\r\n" ends a
 *     line. A CR or LF anywhere else makes the whole block malformed --
 *     next() stops and malformed() reports true, and the caller fails
 *     the response closed (502) rather than relaying a value with a
 *     control byte still inside it. This is what RFC 9110 5.5 requires
 *     and what nginx does.
 *
 *   allow_bare_lf == true (CGI-family gateways, magnus_fastcgi.c and
 *     magnus_uwsgi.c): "\r\n" *or* a bare "\n" ends a line -- RFC 3875
 *     4.1 defines CGI response headers in terms of NL, and real
 *     applications do emit LF-only header blocks (this file's own
 *     magnus_fastcgi_find_body() already accepts an "\n\n" block
 *     terminator for exactly that reason). A bare CR -- one not
 *     followed by LF -- is still malformed. Either way, no line this
 *     iterator hands back can contain a CR or an LF, so nothing a
 *     translator re-emits can carry an embedded field boundary.
 *
 * `block` is split in place (the terminator's first byte is overwritten
 * with NUL), so the caller needs its own scratch copy if it still needs
 * the original bytes -- exactly what every caller already did for
 * strtok_r. An embedded NUL byte anywhere inside `block[0..length)` also
 * marks the block malformed and stops iteration, because every downstream
 * consumer treats returned lines as C strings and would otherwise silently
 * truncate headers (e.g. Cache-Control/Content-Length) at the NUL.
 * `block[length]` must already be '\0': a final line with no
 * terminator at all (how magnus_fastcgi_find_body() hands back its
 * header text, whose last field stops right at the blank-line
 * separator) is returned as that last line, relying on the caller's own
 * NUL, and is not by itself malformed. */
typedef struct {
    char *cursor;
    char *end;
    bool allow_bare_lf;
    bool malformed;
} magnus_http_header_lines_t;

void magnus_http_header_lines_init(magnus_http_header_lines_t *lines,
                                   char *block, size_t length,
                                   bool allow_bare_lf);

/* Next line, NUL-terminated in place, or NULL at the end of the block
 * (or at the first malformed byte -- check magnus_http_header_lines_
 * malformed() to tell those two apart). An empty line ("" -- the blank
 * line that ends a header block) is returned as such, never skipped,
 * and never merges with the line before it. */
char *magnus_http_header_lines_next(magnus_http_header_lines_t *lines);

bool magnus_http_header_lines_malformed(const magnus_http_header_lines_t *lines);

typedef enum {
    MAGNUS_HTTP_OK = 0,
    MAGNUS_HTTP_BAD_REQUEST,
    MAGNUS_HTTP_UNSUPPORTED_METHOD,
    MAGNUS_HTTP_URI_TOO_LONG,
    MAGNUS_HTTP_VERSION_UNSUPPORTED,
    /* 431 Request Header Fields Too Large (RFC 6585 5), cycle1031 H-2:
     * more than MAGNUS_HTTP_MAX_HEADERS fields, or a combined Cookie/
     * X-Forwarded-For/Forwarded value that outgrew its buffer. Both used
     * to be absorbed silently (extra fields dropped, long values cut at
     * 191 bytes) and the request served anyway. HTTP/2 and HTTP/3 answer
     * the same 431 from magnus_h2_dispatch()/magnus_quic_http_dispatch()
     * via their streams' own headers_overflow flag -- 431 is a plain
     * response status with no HTTP/1.1-specific framing, so all three
     * protocols report this identically rather than one of them having to
     * fall back to a connection error. */
    MAGNUS_HTTP_HEADER_FIELDS_TOO_LARGE
} magnus_http_result_t;

/* True if `value` is an RFC 9110 5.6.2 ASCII token character (tchar):
 * 0-9, A-Z, a-z, or one of !#$%&'*+-.^_`|~. Locale-independent and
 * explicitly rejects NUL (0x00), all C0 controls, SP, DEL, and non-ASCII
 * bytes. Shared across the HTTP/1.1 request parser and the proxy/FastCGI/
 * SCGI/uwsgi response header translators so none can accept a non-token
 * byte in a method or field name. */
bool magnus_http_token_char(unsigned char value);

bool magnus_http_connect_authority(const uint8_t *value, size_t length);

/* True if `method` is an allowed uppercase standard HTTP method
 * (GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS). Rejects dangerous
 * methods (TRACE, TRACK, CONNECT), lowercase/mixed-case spellings, and
 * unrecognized tokens so none can be relayed to an upstream. */
bool magnus_http_method_allowed(const char *method);

/* ---- Byte ranges (RFC 9110 14, cycle2031 RT-129) ------------------
 *
 * What a request's `Range` field amounts to for a selected
 * representation of a known size. Parsing lives here, next to every
 * other request-field reader, rather than in magnus.c, for the same
 * reason magnus_http_path_traversal_safe() does: HTTP/1.1, HTTP/2 and
 * HTTP/3 static dispatch each have to reach the identical verdict, and
 * the only way to guarantee that is for there to be exactly one
 * implementation of it. It is also pure (no I/O, no globals), so
 * tests/test-http.c can pin every boundary directly. */
typedef enum {
    /* No `Range` field at all. Serve the whole representation (200). */
    MAGNUS_RANGE_NONE = 0,
    /* Present, but not actionable: a range unit other than `bytes`, a
     * syntactically invalid range-set, or more than one `Range` field on
     * the request. RFC 9110 14.2 says an origin server MUST ignore a
     * Range it does not understand, so this is also a 200 with the whole
     * representation -- deliberately NOT a 416, which is reserved for a
     * well-formed request the representation simply cannot satisfy. */
    MAGNUS_RANGE_IGNORE,
    /* A well-formed range-set naming two or more ranges. Magnus does not
     * emit multipart/byteranges, and RFC 9110 14.2 explicitly permits a
     * server to ignore a Range field, so this is answered with the whole
     * representation (200) exactly like MAGNUS_RANGE_IGNORE. It is its
     * own value rather than being folded into that one so the refusal is
     * a decision stated in the code and pinned by a test, not an
     * accident of the parser falling through. */
    MAGNUS_RANGE_MULTI,
    /* Exactly one satisfiable range; out_first and out_last are inclusive
     * byte offsets into the representation, already clamped to it. */
    MAGNUS_RANGE_SINGLE,
    /* Well-formed, single, and entirely outside the representation:
     * answered with 416 and a Content-Range whose range portion is the
     * unsatisfied-range form -- an asterisk, then the complete length
     * (RFC 9110 14.4 / 15.5.17). */
    MAGNUS_RANGE_UNSATISFIABLE
} magnus_range_result_t;

/* Parses one `Range` field value against a representation of `size`
 * bytes. `value` is the raw field value ("bytes=0-499"); `size` is the
 * selected representation's complete length (st_size for a static file).
 * `out_first`/`out_last` are only meaningful on MAGNUS_RANGE_SINGLE, and
 * are always written (zeroed first) so no caller can read a stale
 * offset. A NULL `value` is MAGNUS_RANGE_NONE.
 *
 * Satisfiability follows RFC 9110 14.1.2 exactly: a last-byte-pos past
 * the end is clamped to size-1 rather than refused; a suffix-length
 * larger than the representation yields the whole representation; a
 * first-byte-pos at or past the end is unsatisfiable; and every range
 * against a zero-length representation (including `bytes=0-`) is
 * unsatisfiable, since there is no byte 0 to return. `bytes=-0` asks for
 * the last zero bytes and is likewise unsatisfiable. A last-byte-pos
 * below the first-byte-pos makes the byte-range-spec invalid
 * (14.1.1), which invalidates the whole field -- MAGNUS_RANGE_IGNORE,
 * not 416. Digit runs that overflow are saturated, never wrapped: an
 * astronomically large first-byte-pos is unsatisfiable and an
 * astronomically large last-byte-pos clamps, which is what those same
 * values mean arithmetically. */
magnus_range_result_t magnus_http_parse_range(const char *value,
                                              long long size,
                                              long long *out_first,
                                              long long *out_last);

magnus_http_result_t magnus_http_parse(const char *data, size_t length,
                                       magnus_http_request_t *request);

struct stat;
typedef struct {
    char date[32], modified[32], etag[96];
    /* Cycle1831 RT-143: may `modified` be used as a STRONG validator,
     * i.e. may an If-Range that quotes it back honour a Range (RFC 9110
     * 13.1.5)? A modification date is implicitly weak -- a second is an
     * eternity next to a write -- and 8.8.2.1 makes it strong only where
     * the origin "reliably knows that the associated representation did
     * not change twice during the second covered by the presented
     * validator". A static file lets that be decided rather than
     * assumed: the second this date names is CLOSED once the response's
     * own Date is strictly later than it, so no write can still land
     * inside it with this same mtime, and any write that already landed
     * inside it would have to have left st_mtime (whole seconds) equal
     * and st_mtim.tv_nsec different -- which it cannot, since the tag
     * and this flag are produced from one stat(2). False for a file
     * written during this very second (and for one whose mtime is in the
     * future, which magnus_file_validators() clamps), where the honest
     * answer is "cannot tell": the Range is then ignored and the whole
     * representation sent, which is the fail-safe direction -- a client
     * splices the bytes of a document it believes unchanged, so a wrong
     * "yes" here corrupts its file while a wrong "no" only costs it a
     * re-download. Never consulted by If-Unmodified-Since/
     * If-Modified-Since, which are defined on the weak comparison and so
     * need no such deduction. */
    bool modified_strong;
} magnus_file_validators_t;

void magnus_file_validators(const struct stat *st, magnus_file_validators_t *v);
bool magnus_not_modified(const magnus_http_request_t *request,
                         const char *etag, const char *modified);

/* ---- Conditional requests (RFC 9110 13, cycle1831 RT-143) ----------
 *
 * What this request's preconditions amount to for a selected
 * representation whose validators are `etag`/`modified`. Lives here, in
 * the one place every request field is already read, for the same reason
 * magnus_http_parse_range() does: HTTP/1.1, HTTP/2 and HTTP/3 static
 * dispatch must reach the identical verdict, and the only way to
 * guarantee that is for there to be one implementation of it. Pure (no
 * I/O, no globals), so tests/test-http.c pins every boundary directly.
 *
 * Before RT-143 only two of the five conditional fields were evaluated
 * at all (If-None-Match and If-Modified-Since, cycle2031 RT-130): a
 * static GET carrying `If-Match: "anything"` or a long-past
 * `If-Unmodified-Since` was served an ordinary 200, so a precondition a
 * client sent precisely to be told "no" was answered "here it is". */
typedef enum {
    /* No precondition failed and none was satisfied: serve normally. */
    MAGNUS_PRECONDITION_PASS = 0,
    /* RFC 9110 15.4.5: 304 Not Modified. */
    MAGNUS_PRECONDITION_NOT_MODIFIED,
    /* RFC 9110 15.5.13: 412 Precondition Failed. */
    MAGNUS_PRECONDITION_FAILED
} magnus_precondition_t;

/* Evaluates, in RFC 9110 13.2.2's own order, the four preconditions that
 * decide a STATUS -- If-Match, then If-Unmodified-Since, then
 * If-None-Match, then If-Modified-Since. (If-Range decides a
 * representation rather than a status and so is step 5, evaluated by
 * magnus_if_range_matches() below once a Range is in hand.) The order is
 * the whole point and not an implementation detail: If-Match is checked
 * before If-None-Match so a client that sends both gets the 412 it asked
 * for rather than a 304, and If-Unmodified-Since/If-Modified-Since are
 * each reached only when their entity-tag counterpart is absent, because
 * a client that sent both meant the tag.
 *
 * Fail directions differ by field, deliberately, and each follows the
 * specification rather than a house style:
 *
 *   - If-Match uses strong comparison (13.1.1 makes it a MUST), so a
 *     weak entity-tag on either side -- and Magnus's own static-file tag
 *     IS weak, see magnus_file_validators() -- can never satisfy it, and
 *     an unparsable or truncated value cannot either: a precondition that
 *     cannot be PROVEN is a precondition that failed (412). `*` is the
 *     exception that needs no tag at all: it asks only whether a current
 *     representation exists, which is true of every caller here (the
 *     caller has the file open), so `If-Match: *` passes.
 *   - If-Unmodified-Since, by contrast, is ignored outright when its
 *     value is not a single valid HTTP-date (13.1.4 makes THAT a MUST,
 *     including for a value that looks like a list of dates), so a
 *     malformed date is a 200 and not a 412.
 *   - If-None-Match uses weak comparison (13.1.2) and keeps
 *     magnus_not_modified()'s existing behaviour byte for byte, which is
 *     what the cycle2031 RT-130 cache/static 304 contract is pinned on.
 *   - If-Modified-Since is evaluated only for GET and HEAD (13.1.3), so
 *     a conditional write never turns into a 304; a matching
 *     If-None-Match on any other method is a 412 instead (13.2.2).
 *
 * `etag` and `modified` are the selected representation's own validators
 * ("" for one it does not publish). A NULL `request` is PASS, so a
 * protocol with no parsed request in hand behaves exactly as it did
 * before this function existed. */
magnus_precondition_t
magnus_evaluate_preconditions(const magnus_http_request_t *request,
                              const char *etag, const char *modified);

/* RFC 9110 13.1.5, step 5: may this request's `Range` be honoured?
 *
 * True when the request carries no If-Range at all (the Range stands on
 * its own), or exactly one whose validator matches. False means the
 * Range MUST be ignored and the complete representation sent -- never a
 * 416, and never an error: the client said "send me a piece only if it
 * is still the same document", and anything other than a provable yes is
 * answered with the whole document.
 *
 * The two validator forms are told apart the way 13.1.5 says to, by
 * looking for a DQUOTE in the first two characters:
 *
 *   - An entity-tag is compared with the STRONG function (8.8.3.2), so a
 *     weak tag on either side never matches. This is not pedantry here:
 *     Magnus publishes ONE weak tag per static file across every content
 *     coding, and a 206 is always identity bytes, so honouring a Range
 *     under that tag would hand identity bytes to a client resuming a
 *     gzip download of "the same" tag and corrupt its file. Until the
 *     tag is split per coding (and so can be strong), every entity-tag
 *     If-Range against a static file is correctly a complete 200.
 *   - An HTTP-date must equal `modified` exactly AND `modified` must be
 *     usable as a strong validator -- `modified_strong`, see
 *     magnus_file_validators_t. This is the form that can produce a 206.
 *
 * Anything else -- a second If-Range field (13.1.5 defines exactly one
 * validator, so two is an ambiguity), a value too long for its slot, an
 * unparsable date, `*` (not a validator), a date against a
 * representation with no Last-Modified -- is false. */
bool magnus_if_range_matches(const magnus_http_request_t *request,
                             const char *etag, const char *modified,
                             bool modified_strong);

/* Rewrites a private cached header block in place. Reserve 96 extra bytes. */
size_t magnus_cached_304(char *block, size_t length);

/* Parses one HTTP Content-Length field value (RFC 9110 8.6, RT-161):
 * optional leading and trailing OWS (SP / HTAB), then one or more ASCII
 * decimal digits that fit in size_t without overflow. Rejects empty
 * values, signs (+/-), commas, internal whitespace, non-digits, and
 * overflow. Shared across the FastCGI/SCGI and uWSGI response header
 * translators. */
bool magnus_http_parse_content_length(const char *value, size_t *out_length);

#endif
