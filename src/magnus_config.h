#ifndef MAGNUS_CONFIG_H
#define MAGNUS_CONFIG_H

#include "magnus_ipaddr.h"
#include "magnus_policy.h"
#include "magnus_route.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MAGNUS_CONFIG_MAX_UPSTREAMS 16
#define MAGNUS_CONFIG_PATH_MAX 256
#define MAGNUS_CONFIG_MAX_ROUTES 32
#define MAGNUS_CONFIG_MAX_TRUSTED_PROXIES 16
/* Separate, smaller cap from MAGNUS_CONFIG_MAX_UPSTREAMS: a gRPC upstream
 * cluster (roadmap 2c-1) is its own pool, not a shared namespace with the
 * ordinary HTTP/1.x `upstream` cluster -- a real gRPC deployment typically
 * has far fewer distinct backend clusters than a general reverse-proxy
 * fleet might, so 8 is generous without copying the 16 bound blindly. */
#define MAGNUS_CONFIG_MAX_GRPC_UPSTREAMS 8
/* FastCGI dispatch (roadmap 5a-1): the same "own pool, not a shared
 * namespace" reasoning as MAGNUS_CONFIG_MAX_GRPC_UPSTREAMS's own -- a
 * FastCGI application-server tier (PHP-FPM et al.) is typically one or
 * a small handful of distinct pools, not a general reverse-proxy
 * fleet's worth. */
#define MAGNUS_CONFIG_MAX_FASTCGI_UPSTREAMS 8
/* SCGI dispatch (roadmap 5b-1): same reasoning as MAGNUS_CONFIG_MAX_
 * FASTCGI_UPSTREAMS's own -- an SCGI application-server tier is
 * typically one or a small handful of distinct pools. */
#define MAGNUS_CONFIG_MAX_SCGI_UPSTREAMS 8
/* uwsgi dispatch (roadmap 5c-1): same reasoning. */
#define MAGNUS_CONFIG_MAX_UWSGI_UPSTREAMS 8
/* TLS passthrough / SNI routing (roadmap 3b): a modest cap on the number
 * of *distinct patterns*, matching MAGNUS_CONFIG_MAX_GRPC_UPSTREAMS's own
 * "a real deployment has far fewer of these than the main upstream list"
 * reasoning -- each pattern still gets up to MAGNUS_CONFIG_MAX_UPSTREAMS
 * endpoints of its own. */
#define MAGNUS_CONFIG_MAX_SNI_ROUTES 8
#define MAGNUS_CONFIG_SNI_PATTERN_MAX 128

/* PROXY protocol emission (the "PROXY protocol" line item from Phase 3's
 * own roadmap headline, not covered by TCP passthrough (3a), TLS
 * passthrough (3b), or UDP passthrough (3d)): the reverse direction from
 * magnus_realip.h's own magnus_proxy_proto_parse() -- magnus is here the
 * *emitter*, not the receiver, telling the L4 stream cluster's own
 * backend the real client (source IP, source port) it would otherwise
 * never see (every connection looks like it originates from magnus's
 * own address). Defined here (not magnus_realip.h, which already
 * depends on this header and cannot be depended on in the other
 * direction) so both this config schema and
 * magnus_realip.h's own build-side declarations can share one enum. */
typedef enum {
    MAGNUS_PROXY_PROTOCOL_OFF = 0,
    MAGNUS_PROXY_PROTOCOL_V1,
    MAGNUS_PROXY_PROTOCOL_V2
} magnus_proxy_protocol_mode_t;

/* magnus_cidr_t -- one configured address range (`trusted_proxies`
 * entries below, route `source_cidr=` conditions) -- used to be declared
 * right here as an IPv4-only network/prefix pair. cycle0031 made it
 * family-tagged and moved it to src/magnus_ipaddr.h, beside the
 * family-tagged client identity it is matched against; this header
 * includes that one (via magnus_route.h), so the name is still in scope
 * for everything that reaches it through magnus_config.h. */

typedef struct {
    /* Either a literal IPv4 address, or (is_hostname true) a hostname to
     * be resolved asynchronously at runtime -- see magnus_dns.h. Either
     * way this is the value as written in the config; a hostname entry's
     * *current* resolved address lives on the runtime cluster endpoint
     * (magnus_policy.h), not here. */
    char address[64];
    bool is_hostname;
    unsigned port;
    unsigned weight;
    /* TLS-upstream connection support (roadmap 1a-2): set only for an
     * "upstream" directive/--upstream flag written with an "https://"
     * scheme prefix -- magnus_config_parse_upstream()'s own `allow_tls`
     * argument rejects that prefix outright for every other upstream
     * kind (grpc/fastcgi/scgi/uwsgi/stream/stream_sni_route/udp), so this
     * is always false for those and need not be checked by their own,
     * unrelated call sites. */
    bool tls;
} magnus_config_upstream_t;

typedef struct {
    /* An exact hostname, or a `*.` prefix followed by one -- see
     * magnus_sni_pattern_matches() (magnus_sni.h) for the exact matching
     * rule this drives at runtime. */
    char pattern[MAGNUS_CONFIG_SNI_PATTERN_MAX];
    size_t upstream_count;
    magnus_config_upstream_t upstreams[MAGNUS_CONFIG_MAX_UPSTREAMS];
} magnus_config_sni_route_t;

/* The full, validated shape of a magnus data-plane config file. Every
 * field here has already passed magnus_config_load()'s schema check --
 * callers never need to re-validate ranges or cross-field constraints
 * (e.g. tls_cert/tls_key both-or-neither) themselves. */
typedef struct {
    unsigned port;
    /* Listener bind address (cycle0831: the direct IPv6 listener).
     *
     * Why a separate scalar key rather than a combined `listen =
     * [::1]:8080`: `port` is already its own required scalar, and every
     * other listener in this file (`stream_listen`, `udp_listen`,
     * `quic_listen`) is a bare port number too. A combined form would
     * give the HTTP port two sources of truth -- `port = 8080` plus the
     * port half of `listen` -- and every such pair needs a precedence
     * rule, a conflict diagnostic and a reload story. One address key
     * beside the port key needs none of that, and a config that never
     * mentions it binds exactly what it always did.
     *
     * `has_listen_address` false (the default) means the historical
     * behaviour, bit for bit: AF_INET bound to INADDR_ANY. Otherwise
     * `listen_address` is the literal as written -- IPv4, IPv6 or
     * bracketed IPv6, parsed and validated by
     * magnus_bind_addr_parse() (src/magnus_ipaddr.h) at load time, so a
     * consumer may re-parse it without re-checking it.
     *
     * `listen_v6only` is the IPV6_V6ONLY value for an IPv6
     * `listen_address`; it defaults to false (dual-stack: one `::`
     * listener serves both families, an IPv4 peer arriving as
     * ::ffff:a.b.c.d and normalizing straight back to an IPv4
     * identity). Set it `on` for the nginx-style "this listener is IPv6
     * and only IPv6" posture. It is always applied explicitly, so the
     * host's own net.ipv6.bindv6only sysctl never decides it. Ignored,
     * but still accepted, for an IPv4 listen_address -- an operator
     * flipping `listen_address` between families must not have to
     * remember to delete the other key.
     *
     * Restart-only, exactly like `port` itself: the listening socket is
     * fixed for the process lifetime. */
    bool has_listen_address;
    char listen_address[64];
    bool listen_v6only;
    bool has_root;
    char root[MAGNUS_CONFIG_PATH_MAX];
    bool has_tls;
    char tls_cert[MAGNUS_CONFIG_PATH_MAX];
    char tls_key[MAGNUS_CONFIG_PATH_MAX];
    size_t upstream_count;
    magnus_config_upstream_t upstreams[MAGNUS_CONFIG_MAX_UPSTREAMS];
    /* Advanced load balancing (roadmap 2e-1) for the `upstream` cluster
     * above only -- the separate `grpc_upstream` cluster keeps its own
     * pre-existing weighted round-robin unconditionally (see
     * magnus_apply_config()'s own comment on why). Defaults to
     * MAGNUS_LB_ROUND_ROBIN (value 0) via magnus_config_load()'s own
     * memset(), so a config that never mentions `lb_policy` at all keeps
     * this codebase's original behavior unchanged. */
    magnus_lb_policy_t lb_policy;
    /* Session affinity cookie integrity (cycle1231 RT-138): the file whose
     * bytes are the server secret the MAGNUS_AFFINITY cookie's MAC is keyed
     * with. Optional, and absent by default: a process with no
     * `affinity_secret_file` draws a random secret at startup instead, which
     * verifies its own cookies perfectly but no other process's.
     *
     * Set it whenever affinity has to survive anything -- `--workers N`
     * (every worker is an independent process, and the kernel's SO_REUSEPORT
     * hash decides which one a connection reaches, so without a shared
     * secret a cookie minted by one worker is rejected by the rest), a
     * rolling replacement, a plain restart, or several hosts behind an L4
     * balancer. Every process that reads the same file derives the same
     * key, so each accepts the others' cookies.
     *
     * A path rather than an inline literal, matching `tls_key`/
     * `upstream_tls_ca_file`: key material belongs in a file whose
     * permissions can be set independently of the config, and replacing that
     * file plus a SIGHUP is then the whole rotation procedure. The file's
     * bytes are hashed (SHA-256) into the key, so any length or encoding
     * works and a trailing newline is immaterial; magnus.c's own
     * magnus_affinity_secret_load() rejects fewer than 16 bytes of content,
     * and magnus_decode_affinity_cookie()'s doc comment carries the full
     * validity-scope and rotation story. Existence is checked here at load
     * time, the content only when magnus_apply_config() reads it -- the same
     * split `tls_cert`/`tls_key` already have. */
    bool has_affinity_secret_file;
    char affinity_secret_file[MAGNUS_CONFIG_PATH_MAX];
    /* TLS-upstream connection support (roadmap 1a-2), for the `upstream`
     * cluster above only. `upstream_tls_verify` defaults true (via
     * magnus_config_load()'s own memset() leaving it at 0/false --
     * magnus_config_load() flips the *absence* of this key to true
     * explicitly, the same "default is the safe choice" precedent
     * `stream_proxy_protocol` documents for itself just below) so an
     * https:// upstream with no further configuration still gets real
     * certificate verification, not silent SSL_VERIFY_NONE. When
     * `has_upstream_tls_ca_file` is false, verification falls back to
     * this host's own system trust store (SSL_CTX_set_default_verify_
     * paths()) exactly like a browser or curl would for an ordinary
     * public HTTPS backend; set it to pin a private/internal CA instead,
     * the same "ca bundle path" shape every other TLS client tool
     * exposes. */
    bool upstream_tls_verify;
    bool has_upstream_tls_ca_file;
    char upstream_tls_ca_file[MAGNUS_CONFIG_PATH_MAX];
    /* gRPC upstream cluster (roadmap 2c-1): same ipv4:port[:weight] shape
     * and validation as `upstreams` above (magnus_config_parse_upstream()
     * is reused as-is), but a hostname entry is rejected here -- DNS
     * resolution (1c) is not wired up for this cluster yet, unlike the
     * ordinary one. Targeted only by a route with action=grpc. */
    size_t grpc_upstream_count;
    magnus_config_upstream_t grpc_upstreams[MAGNUS_CONFIG_MAX_GRPC_UPSTREAMS];
    /* FastCGI dispatch (roadmap 5a-1, Phase 5's own first slice): same
     * ipv4:port[:weight] shape/validation as grpc_upstreams above (a
     * hostname entry is rejected here too, for the identical "DNS
     * resolution is not wired up for this cluster" reason), targeted
     * only by a route with action=fastcgi. fastcgi_root is this
     * cluster's own DOCUMENT_ROOT -- the base directory
     * SCRIPT_FILENAME is computed against (fastcgi_root + the
     * request's own path), exactly the way every real FastCGI web-
     * server integration (nginx's own `fastcgi_param SCRIPT_FILENAME
     * $document_root$fastcgi_script_name;`, in particular) already
     * does; required whenever fastcgi_upstream is present, the same
     * "requires X" pairing stream_listen/stream_upstream already
     * have. */
    size_t fastcgi_upstream_count;
    magnus_config_upstream_t fastcgi_upstreams[MAGNUS_CONFIG_MAX_FASTCGI_UPSTREAMS];
    bool has_fastcgi_root;
    char fastcgi_root[MAGNUS_CONFIG_PATH_MAX];
    /* SCGI dispatch (roadmap 5b-1, Phase 5's second upstream protocol):
     * same ipv4:port[:weight] shape/validation, and the identical
     * "requires X" root pairing, as fastcgi_upstreams/fastcgi_root just
     * above -- targeted only by a route with action=scgi. scgi_root
     * plays the same DOCUMENT_ROOT role fastcgi_root does (see magnus_
     * scgi.h's own top comment for why SCGI's own response translation
     * is not duplicated a second time under this name). */
    size_t scgi_upstream_count;
    magnus_config_upstream_t scgi_upstreams[MAGNUS_CONFIG_MAX_SCGI_UPSTREAMS];
    bool has_scgi_root;
    char scgi_root[MAGNUS_CONFIG_PATH_MAX];
    /* uwsgi dispatch (roadmap 5c-1, Phase 5's third upstream protocol):
     * same shape/validation as scgi_upstreams/scgi_root just above,
     * targeted only by a route with action=uwsgi. */
    size_t uwsgi_upstream_count;
    magnus_config_upstream_t uwsgi_upstreams[MAGNUS_CONFIG_MAX_UWSGI_UPSTREAMS];
    bool has_uwsgi_root;
    char uwsgi_root[MAGNUS_CONFIG_PATH_MAX];
    /* L4 TCP passthrough (roadmap 3a): a second, independent listener that
     * never goes through magnus_http_parse() at all -- raw bytes relayed
     * bidirectionally to whichever endpoint stream_lb_policy picks, with
     * no protocol awareness of what is actually flowing over it. Optional
     * (has_stream_listen false when the config never mentions
     * `stream_listen` at all, the same shape as has_admin_socket); a
     * hostname stream_upstream is rejected, same restriction as
     * grpc_upstream and for the same reason (DNS resolution is not wired
     * up for this cluster). Changing stream_listen itself requires a
     * restart, exactly like `port`/`admin_socket` -- only stream_upstream/
     * stream_lb_policy are hot-reloadable. */
    bool has_stream_listen;
    unsigned stream_listen_port;
    size_t stream_upstream_count;
    magnus_config_upstream_t stream_upstreams[MAGNUS_CONFIG_MAX_UPSTREAMS];
    magnus_lb_policy_t stream_lb_policy;
    /* PROXY protocol emission -- see magnus_proxy_protocol_mode_t's own
     * comment. Applies uniformly to every stream connection regardless
     * of which cluster it ends up at (the plain stream_upstream cluster,
     * or a matched stream_sni_route one) -- a deliberate first-increment
     * simplification assuming homogeneous backend expectations across
     * the whole stream_listen surface; per-pattern override is a
     * distinct possible future increment, not silently half-done. Off
     * by default -- unconditionally on would break any existing
     * deployment whose backend does not already expect this preamble as
     * its first bytes. Hot-reloadable, like stream_lb_policy above. */
    magnus_proxy_protocol_mode_t stream_proxy_protocol;
    /* TLS passthrough / SNI routing (roadmap 3b): layered on top of the
     * stream cluster above, never a replacement for it -- a connection
     * whose peeked ClientHello either does not parse, carries no SNI, or
     * matches none of these patterns falls back to the plain
     * stream_upstream cluster (which stream_listen already requires be
     * present). Each `stream_sni_route` line names one pattern plus one
     * endpoint; multiple lines sharing the same pattern accumulate into
     * that pattern's own cluster, first-match-wins in file order, the
     * same evaluation order `route` already uses. Every matched
     * cluster gets its own passive (connect-result) health tracking,
     * same circuit-breaker mechanics as every other cluster in this
     * codebase, but deliberately no active probe of its own in this
     * increment (round_robin only, no configurable policy) -- a
     * dynamic, unbounded-in-principle set of small clusters is a
     * distinct future increment away from the "one active-probe-array
     * per cluster" shape every other cluster here already uses. */
    size_t sni_route_count;
    magnus_config_sni_route_t sni_routes[MAGNUS_CONFIG_MAX_SNI_ROUTES];
    /* UDP passthrough (roadmap 3d): a fourth, independent listener --
     * SOCK_DGRAM, no `accept()`/handshake of any kind, one NAT-style
     * session per distinct (source IP, source port) tuple the listener
     * ever sees. udp_listen may equal `port` or `stream_listen` without
     * conflict (UDP and TCP occupy independent port namespaces at the OS
     * level -- unlike stream_listen vs `port`, which really would
     * collide since both are TCP), so there is deliberately no
     * "must differ" check for it, unlike stream_listen's own. Reuses the
     * same magnus_lb_policy_t selection magnus_cluster_t already
     * provides (round_robin/least_conn/ip_hash), but -- see
     * magnus_udp_session_t's own comment -- no health tracking of any
     * kind: a connect()ed UDP socket's own connect() call almost always
     * "succeeds" locally regardless of whether anything is actually
     * listening at the other end, so it carries none of the passive
     * signal a TCP connect() attempt does, and a real UDP-level health
     * probe is a distinct, not-yet-built future increment. */
    bool has_udp_listen;
    unsigned udp_listen_port;
    size_t udp_upstream_count;
    magnus_config_upstream_t udp_upstreams[MAGNUS_CONFIG_MAX_UPSTREAMS];
    magnus_lb_policy_t udp_lb_policy;
    unsigned udp_session_idle_seconds;
    unsigned udp_max_sessions;
    bool has_rate_limit;
    double rate_limit_rps;
    double rate_limit_burst;
    bool access_log_enabled;
    unsigned access_log_sample;
    bool has_admin_socket;
    char admin_socket[MAGNUS_CONFIG_PATH_MAX];
    /* Active health checking (roadmap 2f): applies uniformly to both the
     * `upstream` cluster's HTTP-level probe (GET health_check_path,
     * success iff the response status equals health_check_expected_status)
     * and the `grpc_upstream` cluster's plain TCP-connect probe (path/
     * expected_status are meaningless there -- see magnus_apply_config()'s
     * own comment on why an HTTP/1.1 GET is not sent to a gRPC-only
     * upstream). failure_threshold/cooldown_seconds feed
     * magnus_cluster_init() for both clusters, the same trip/recovery
     * state active probes already shared with live-traffic passive health
     * before this increment. Defaults (path "/", expected_status 200,
     * interval 5s, timeout 2s, failure_threshold 3, cooldown 5s) exactly
     * reproduce this codebase's pre-2f hardcoded behavior when a config
     * never mentions any of these keys. */
    char health_check_path[MAGNUS_CONFIG_PATH_MAX];
    unsigned health_check_expected_status;
    unsigned health_check_interval_seconds;
    unsigned health_check_timeout_seconds;
    unsigned health_check_failure_threshold;
    unsigned health_check_cooldown_seconds;
    /* Parsed eagerly here (not left as raw strings) so a malformed route
     * is caught by config validation itself, same as every other field --
     * see magnus_route_parse(). Evaluated in file order; the first
     * matching route wins. Optional: a config with none behaves exactly
     * as it did before routes existed. */
    size_t route_count;
    magnus_route_t routes[MAGNUS_CONFIG_MAX_ROUTES];
    enum magnus_realip_source {
        MAGNUS_REALIP_DEFAULT = 0,
        MAGNUS_REALIP_XFF,
        MAGNUS_REALIP_FORWARDED
    } realip_source;
    size_t trusted_proxy_count;
    magnus_cidr_t trusted_proxies[MAGNUS_CONFIG_MAX_TRUSTED_PROXIES];
    /* QUIC transport (roadmap Phase 4a, see src/magnus_quic.h for the
     * full scope note): a fifth, independent listener -- SOCK_DGRAM,
     * its own UDP port (may equal `port`/`stream_listen`/`udp_listen`
     * without conflict, same reasoning as udp_listen's own comment
     * above), but unlike udp_listen this one is not a passthrough --
     * it terminates a real QUIC/TLS 1.3 handshake using the same
     * `tls_cert`/`tls_key` the HTTPS listener already validates, so
     * quic_listen requires has_tls the same way stream_sni_route
     * requires stream_listen. No HTTP/3 request handling yet (4b);
     * see magnus_quic.h. */
    bool has_quic_listen;
    unsigned quic_listen_port;
    /* Operator-configurable memory budget (roadmap 2.1.0), replacing
     * this codebase's own pre-2.1.0 fixed compile-time caps
     * (MAGNUS_CACHE_MAX_ENTRIES/_BYTES/_ENTRY_BYTES in magnus_cache.h,
     * magnus_max_body in magnus.c). Right-sizing these for a given
     * deployment depends entirely on the host it runs on -- a single
     * compile-time constant can never be correct for both a 2GB box
     * and a 32GB one. Each is validated against a hard ceiling
     * (see magnus_config_load()'s own doc comment below) that this
     * struct's fields alone cannot exceed even on a config typo. */
    size_t cache_max_entries;
    size_t cache_max_bytes;
    size_t cache_max_entry_bytes;
    size_t max_body_bytes;
    /* FD/pool-ceiling relaxation (roadmap 5) -- same "operator-
     * configurable, validated against a hard compile-time ceiling"
     * pattern as the cache/body fields just above, applied to the
     * three remaining fixed-size caps this codebase still carried:
     * concurrent QUIC connections (magnus_quic_configure(), called
     * once at startup, never from a reload), and the two idle/pooled
     * upstream-connection caps (magnus_apply_config() applies both on
     * every reload, safe because the pools are unconditionally
     * drained first -- see MAGNUS_POOL_MAX_IDLE_PER_ENDPOINT_CEILING's
     * and MAGNUS_GRPC_POOL_MAX_CONNS_PER_ENDPOINT_CEILING's own
     * comments in magnus.c). Config-file only, no CLI flag mirror --
     * same precedent the cache fields above already set. */
    size_t quic_max_connections;
    unsigned pool_max_idle_per_endpoint;
    unsigned grpc_pool_max_conns_per_endpoint;
    /* Maximum seconds a draining process waits for active HTTP/1.1,
     * HTTP/2, HTTP/3 (QUIC), L4 stream, and UDP sessions to conclude
     * before forcing shutdown (cycle2031 F-4). Defaults to 30. */
    unsigned drain_timeout_seconds;
    /* Maximum seconds a response writer (HTTP/1.1 connection, HTTP/2
     * connection TCP buffer, or HTTP/2 stream blocked on peer flow control)
     * may remain without meaningful write progress before the stalled
     * connection or stream is terminated (RT-141, slow-read DoS defence).
     * Defaults to 15; valid range 1-3600; hot-reloadable. */
    unsigned write_timeout_seconds;
} magnus_config_t;

/* Advisory only. A NULL audit callback selects the system security log. */
void magnus_warn_permissions(const char *path, bool private_key,
                             void (*audit)(const char *));

typedef enum {
    MAGNUS_CONFIG_OK = 0,
    MAGNUS_CONFIG_ERROR
} magnus_config_result_t;

/* Parses and strictly validates the config file at `path`:
 *   - unknown keys are rejected (no silently-ignored typos)
 *   - every value is range/format checked (port, ipv4:port[:weight],
 *     file existence for root/tls_cert/tls_key/affinity_secret_file,
 *     tls_cert and tls_key must
 *     be given together, rate_limit_burst requires rate_limit_rps,
 *     access_log is 'on'/'off', access_log_sample is a positive integer,
 *     route is a valid magnus_route_parse() spec -- see magnus_route.h,
 *     lb_policy is 'round_robin'/'least_conn'/'ip_hash' -- see
 *     magnus_policy.h's own magnus_lb_policy_t, health_check_path starts
 *     with '/' and carries no whitespace, health_check_expected_status is
 *     100-599, health_check_interval_seconds/_timeout_seconds/
 *     _failure_threshold/_cooldown_seconds are all positive integers,
 *     stream_upstream must be a literal IPv4 address (not a hostname),
 *     stream_lb_policy is the same enum as lb_policy, stream_listen
 *     requires at least one stream_upstream and vice versa,
 *     stream_proxy_protocol is 'off'/'v1'/'v2',
 *     stream_sni_route is "<pattern> <ipv4:port[:weight]>" -- pattern is
 *     an exact hostname or a `*.`-prefixed one, endpoint is a literal
 *     IPv4 address same as stream_upstream, and stream_sni_route
 *     requires stream_listen; udp_upstream must be a literal IPv4
 *     address, udp_lb_policy is the same enum as lb_policy,
 *     udp_session_idle_seconds is 1-3600, udp_max_sessions is
 *     1-MAGNUS_UDP_MAX_SESSIONS_CEILING (magnus.c), udp_listen requires
 *     at least one udp_upstream and vice versa; cache_max_entries is
 *     1-MAGNUS_CACHE_MAX_ENTRIES_CEILING (magnus_cache.h, 65536),
 *     cache_max_bytes is 1-MAGNUS_CACHE_MAX_BYTES_CEILING (4 GiB),
 *     cache_max_entry_bytes is 1-MAGNUS_CACHE_MAX_ENTRY_BYTES_CEILING
 *     (512 MiB), max_body_bytes is 1-MAGNUS_MAX_BODY_CEILING (magnus.c,
 *     1 GiB); quic_max_connections is
 *     1-MAGNUS_QUIC_MAX_CONNECTIONS_CEILING (magnus_quic.c, 4096),
 *     pool_max_idle_per_endpoint is
 *     1-MAGNUS_POOL_MAX_IDLE_PER_ENDPOINT_CEILING (magnus.c, 128),
 *     grpc_pool_max_conns_per_endpoint is
 *     1-MAGNUS_GRPC_POOL_MAX_CONNS_PER_ENDPOINT_CEILING (magnus.c, 64))
 *   - `listen_address` must be an IPv4 literal, an IPv6 literal or a
 *     bracketed IPv6 literal (magnus_bind_addr_parse(),
 *     src/magnus_ipaddr.h -- no hostnames, no zone indices, no
 *     "address:port" form); `listen_v6only` is 'on'/'off'
 *   - `port` is required; `listen_address` is optional (omitted = the
 *     historical AF_INET/INADDR_ANY listener) and `listen_v6only`
 *     defaults to "off" (a `::` listener is dual-stack); access_log defaults to "on" and
 *     access_log_sample defaults to 1 (log every request) when omitted;
 *     lb_policy defaults to "round_robin" when omitted; health_check_path
 *     defaults to "/", health_check_expected_status to 200,
 *     health_check_interval_seconds to 5, health_check_timeout_seconds to
 *     2, health_check_failure_threshold to 3, health_check_cooldown_seconds
 *     to 5; stream_listen is optional (the L4 passthrough listener does
 *     not exist at all when omitted); stream_lb_policy defaults to
 *     "round_robin" when omitted; stream_proxy_protocol defaults to "off"
 *     (unconditionally on would break any backend not already expecting
 *     the preamble); stream_sni_route defaults to none (every
 *     stream connection uses the plain stream_upstream cluster); udp_listen
 *     is optional (the UDP listener does not exist at all when omitted);
 *     udp_lb_policy defaults to "round_robin"; udp_session_idle_seconds
 *     defaults to 30; udp_max_sessions defaults to 1024;
 *     cache_max_entries defaults to 512, cache_max_bytes to 64 MiB,
 *     cache_max_entry_bytes to 8 MiB (magnus_cache.h's own pre-2.1.0
 *     fixed values, unchanged when omitted); max_body_bytes defaults to
 *     1 MiB (magnus.c's own pre-2.1.0 fixed value, unchanged when
 *     omitted); quic_max_connections defaults to 256, pool_max_idle_
 *     per_endpoint to 8, grpc_pool_max_conns_per_endpoint to 4
 *     (this codebase's own pre-relaxation fixed values, unchanged
 *     when omitted)
 *
 * On success returns MAGNUS_CONFIG_OK with `config` fully populated. On
 * failure returns MAGNUS_CONFIG_ERROR and writes a human-readable reason
 * (including the offending line number where applicable) into `error`;
 * `config`'s contents are unspecified in this case and must not be used. */
magnus_config_result_t magnus_config_load(const char *path,
                                          magnus_config_t *config,
                                          char *error, size_t error_capacity);

/* The ceiling magnus_config_read_file() enforces on a single CONFIG
 * file. See the block comment above the function in src/magnus_config.c
 * for why 1 MiB: ~800x the largest config this schema can express at
 * the parser's own 1280-byte line ceiling, and small enough that an
 * operator-named file cannot ask this process for an unbounded
 * allocation.
 *
 * cycle0031 RT-118: this used to bound the TLS material too -- the
 * certificate, the chain, the private key and the CA bundle all came
 * through the same read at the same number, so the three unrelated
 * quantities moved together. They now have ceilings of their own
 * (MAGNUS_TLS_PEM_MATERIAL_MAX / MAGNUS_TLS_PEM_BUNDLE_MAX,
 * src/magnus_tls_pem.h), reached through
 * magnus_config_read_file_limited(); this number is unchanged and now
 * applies to config text only. */
#define MAGNUS_CONFIG_FILE_MAX 1048576u

/* Reads all of `path` into a freshly malloc()ed, NUL-terminated buffer
 * (the caller frees it) within a FINITE amount of work: the open
 * carries O_NONBLOCK so a FIFO or character device cannot park the
 * caller inside open(2), anything that is not a regular file is
 * refused outright, and no more than MAGNUS_CONFIG_FILE_MAX bytes are
 * read or allocated. `*out_length` receives the byte count, which can
 * differ from strlen() when the file contains NUL (callers that cannot
 * accept one check for it themselves -- magnus_config_load() rejects a
 * NUL line, magnusd's snapshot reader rejects the whole file).
 *
 * Returns NULL on failure, writing a short human-readable cause into
 * `reason` when it is non-NULL: strerror() of the failing syscall,
 * "not a regular file", "larger than <N> bytes", or "out of memory".
 *
 * Exposed because magnusd reads two operator-named paths of its own --
 * the config/rollback snapshots it rewrites around a reload, and the
 * `tls_cert` its health probe pins the peer certificate against -- and
 * those reads run on the SUPERVISOR, where a blocking open is the
 * RT-112/RT-113 defect rather than merely a slow startup. cycle2231
 * RT-117 put the worker's TLS material on it too
 * (src/magnus_tls_pem.h), which is what retired the
 * magnus_config_readable_regular_file() pre-flight that used to sit in
 * front of OpenSSL's own *_file() loaders: a check whose fd is closed
 * before OpenSSL opens the path again is a stat/open window, and one
 * finite read of the bytes has no window to have. */
char *magnus_config_read_file(const char *path, size_t *out_length,
                              char *reason, size_t reason_capacity);

/* magnus_config_read_file() with the ceiling named explicitly: `limit`
 * is the largest number of bytes that is still accepted, one more is
 * the same "larger than <limit> bytes" refusal. Exposed for the TLS
 * loaders (src/magnus_tls_pem.c), whose material is bounded by PKI
 * shape rather than by what this config schema can express -- see
 * MAGNUS_CONFIG_FILE_MAX above. Every other caller wants
 * magnus_config_read_file(). */
char *magnus_config_read_file_limited(const char *path, size_t limit,
                                      size_t *out_length, char *reason,
                                      size_t reason_capacity);

/* A stable (not cryptographic) content fingerprint of a validated config,
 * used for audit trail and generation tracking. Two configs that parse to
 * the same field values hash the same regardless of comment/whitespace
 * differences in the source file. */
uint64_t magnus_config_hash(const magnus_config_t *config);

/* True if `text` is at least hostname-*shaped* (labels of alphanumeric/
 * hyphen, dot-separated, no leading/trailing hyphen or dot, length
 * bounds) -- not a claim that it resolves, which can only be checked
 * asynchronously at runtime (see magnus_dns.h). Exposed so magnus.c's
 * plain --upstream CLI flag can apply the identical check
 * magnus_config_load()'s `upstream` key does, rather than duplicating or
 * drifting from it. */
bool magnus_config_looks_like_hostname(const char *text);
/* Canonicalize a writable stream route token before cluster lookup. */
bool magnus_config_sni_pattern(char *pattern);

/* cycle2031 F-3/F-7: true if `path` can serve as a fastcgi/scgi/uwsgi
 * document root -- absolute *and* naming at least one segment, so the
 * filesystem root "/" (which makes every containment check downstream
 * vacuously true) is refused. Exposed so magnus.c's --fastcgi-root/
 * --scgi-root/--uwsgi-root startup gate and magnus_config_load()'s
 * fastcgi_root/scgi_root/uwsgi_root keys -- the latter being what
 * `magnusctl check` and magnusd's own spawn path run -- reach the same
 * verdict from one implementation instead of two that can drift. */
bool magnus_config_cgi_root_acceptable(const char *path);

/* Opens a static document root directory (`root =`, `--root`, or an
 * action=static route's `root=`) without following any symlink at ANY path
 * component (neither intermediate nor final, even with a trailing '/').
 * Rejects relative paths, "/", ".", "..", control bytes, non-directories,
 * and symlinks anywhere in the path by walking from "/" with openat() +
 * O_DIRECTORY | O_NOFOLLOW (using O_PATH on intermediate directories so
 * search-only parent directories stay traversable). Returns a readable
 * O_CLOEXEC directory fd on success, or -1 on failure. */
int magnus_config_open_root_dir(const char *path);

/* Validates a static document root directory (`root =` or an action=static
 * route's `root=`): delegates directly to magnus_config_open_root_dir() so
 * `magnusctl check`, `magnus --config`, SIGHUP reload, CLI `--root`/`--route`,
 * and runtime `magnus_open_static()` reach the exact same verdict. */
bool magnus_config_route_root_valid(const char *path);

/* Strict unsigned integer, positive decimal floating-point, and upstream
 * specification parsers exposed so CLI flags in magnus.c share the exact
 * same boundary and surplus-token checks as magnus_config_load() instead
 * of drifting via ad-hoc strtok_r()/strtoul()/strtod() loops. */
bool magnus_config_parse_uint(const char *text, unsigned long minimum,
                              unsigned long maximum, unsigned long *out);
bool magnus_config_parse_double(const char *text, double *out);
bool magnus_config_parse_upstream(const char *value,
                                  magnus_config_upstream_t *out,
                                  bool allow_tls);

/* Each request costs one token. Keep fractional refill rates, but give
 * an omitted burst room for at least one request. Reject smaller explicit
 * capacities at parse time so an operator's limit is never silently raised. */
static inline double
magnus_config_default_burst(double rps)
{
    return rps < 1.0 ? 1.0 : rps;
}

#endif
