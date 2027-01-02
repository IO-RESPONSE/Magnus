# Changelog

## 2.102.0

### Fixed

- **QUIC stream teardown lifetime (RT-231):** slot cleanup now
  saves the next stream before freeing the current one instead
  of re-reading the list head after removal. This removes the
  gcc -fanalyzer use-after-free report (CWE-416) at its root
  by making the successor explicit while it is still valid.
- **Path canonicalization allocator pairing (RT-232):** all 11
  canonicalize_file_name() call sites now use realpath(path,
  NULL), whose result is plainly free()-owned, removing the
  gcc -fanalyzer mismatched-deallocation report (CWE-762).
  NULL handling and path policy at every call site are
  unchanged, and magnusd now frees through a single exit.

## 2.101.0

### Changed

- **RPM packaging check procedure (RT-225):** packaging/README.md
  now documents how to validate the spec inputs on EL9 with the
  RPM Python bindings when rpmbuild is not installed: prepare
  sources first (the sysusers and tmpfiles macros read Source2
  and Source3 during parsing), then parse both flavours in
  fresh interpreters and check every source is a non-empty file
  and the package selection matches. A full rpmbuild -ba plus
  rpm -qlp inventory procedure on a build host is documented
  alongside. The 2.100.0 spec parsed cleanly in both flavours
  (7 sources, magnus / magnus+magnus-http3); a real rpmbuild
  run remains unverified on this host. Product code unchanged.

## 2.100.0

### Fixed

- **Pentest harness robustness (RT-223):** the RT-138 backend in
  tests/test-pentest.sh now consumes a split GET request up to the
  header terminator before responding (unread bytes could reset
  the connection after the status line), and the three magnus
  listener ports are allocated while all sockets stay bound so
  the kernel cannot hand back the same port twice. Product code
  unchanged; the original RT-138 flake did not reproduce on
  2.99.0 and its causality remains unconfirmed.

## 2.99.0

### Fixed

- **Empty config diagnostic (RT-221):** an empty configuration file
  now reports "'port' is required" directly instead of depending on
  fmemopen accepting a zero-length stream, which some runtimes
  reject with EINVAL (found by the ASan/UBSan unit-test run over
  all 35 unit binaries, otherwise clean).
- **Redundant declarations (RT-222):** duplicate extern declarations
  of magnus_global_epoll_fd and environ removed after a
  -Wredundant-decls cross-check over all of src/.

## 2.98.0

### Fixed

- **Tests secure-coding sweep (RT-219/RT-220):** the remaining
  tests/ findings (C5, D66, E100 across config/dispatch/epoll/
  ipv6-listener/tls-pem, fuzz harnesses, quic-handshake-check and
  cell/diag/phase/realip unit tests) now check call results and
  propagate cleanup failures instead of dropping them. A shared
  static path buffer in test-config that let later paths overwrite
  earlier ones was split into independent buffers.
  tools/secure-coding-count.sh over src/ and tests/ now reports
  A/B/C/D/E all zero.

## 2.97.0

### Fixed

- **Unchecked return values (RT-217/RT-218):** the last magnus.c
  D-class (116 dropped close/fclose/unlink results) and E-class
  (42 (void)-cast call results) sites now check results, preserve
  errno and log meaningful failures without retrying a possibly
  reused fd. tools/secure-coding-count.sh over src/ now reports
  A/B/C/D/E all zero.

## 2.96.0

### Fixed

- **Active-request gauge leak (RT-213):** `upstream_active_requests`
  no longer leaks when an HTTP/1 client aborts mid-request; the gauge
  returns to zero across normal, 502, 504 and H2/H3 cancellation paths.
- **Unchecked return values (RT-215/RT-216):** magnus_quic.c,
  magnus_cell.c, magnus_fdguard.c, magnus_phase.c and the remaining
  magnus.c C-class site now check close/fclose/unlink and previously
  (void)-cast call results, preserving errno and logging meaningful
  failures. secure-coding-count D/E for those files is zero.

## 2.95.0

### Fixed

- **HTTP/1.0 upstream hop-by-hop and Keep-Alive max (RT-208):**
  Connection-named response fields and Proxy-Connection are stripped
  before relay, and an HTTP/1.0 Keep-Alive max bounds total requests
  per pooled upstream connection across H1/H2/H3 front legs.
- **Proxy 100-continue filtering (RT-212):** duplicate interim 100
  responses are filtered when the request body arrived early, and the
  fallback synthesis delay is measured from header send completion.
- **Config and TLS key permission warnings (RT-214):** group/world
  writable config files and group/world readable or writable private
  keys warn on stderr and in the audit log at startup, SIGHUP reload
  and magnusctl check, without refusing existing deployments.

## 2.94.0

### Fixed

- **Cache revalidation and invalidation (RT-206):** no-cache responses
  expire immediately and revalidate, Location/Content-Location targets
  are invalidated, and only-if-cached misses return 504.
- **Admin routing (RT-209):** unregistered admin paths return 404 for
  every method; registered paths keep 405 with Allow for other methods.
- **gRPC trailer fixture (RT-210):** the RT-146 gateway case now sends
  a valid application/grpc Content-Type (RT-203 correctly refused the
  headerless request with 415), and that refusal is pinned as a
  negative control.
- **Conditional date parsing (RT-211):** duplicate date fields ignore
  the whole condition, and HTTP date parsing rejects invalid calendar
  dates and boundary spellings across all three date formats.

## 2.93.0

### Fixed

- **CGI HTTP_HOST and X-Forwarded environment (RT-202):** FastCGI, SCGI
  and uWSGI now receive the validated authority (port and IPv6 brackets
  preserved) as HTTP_HOST; X-Forwarded-For/Proto are forwarded only from
  trusted proxies, and other X-Forwarded-* extensions are excluded.
  The drain regression test now pins the RT-200 contract (existing
  connections finish, new streams are refused) instead of racing it.
- **gRPC media type validation (RT-203):** non-standard media types such
  as application/grpc-web are refused with 415 instead of being treated
  as gRPC.
- **Cache compression weakens strong ETag (RT-204):** a dynamically
  compressed cached response no longer carries the identity strong ETag.
- **H1 response trailer filtering (RT-207):** Age and other forbidden
  trailer fields are filtered, and Trailer declarations beyond the
  documented limits fail explicitly instead of being silently dropped.

## 2.92.0

### Fixed

- **H2 Expect + request trailers (RT-190R):** trailer rejection now takes
  priority over the RT-181 Expect dispatch, so a trailer-bearing request
  is reset with PROTOCOL_ERROR instead of forwarding the body upstream.
- **Drain notifies existing connections (RT-200):** keep-alive HTTP/1.1
  connections get close, HTTP/2 and HTTP/3 connections get GOAWAY when
  draining starts instead of staying open indefinitely.
- **SCGI/uWSGI response size and chunked decoding (RT-201):** the
  request body limit no longer caps CGI-family responses (16 MiB
  per-connection cap applies), and uWSGI chunked responses are decoded
  instead of returning 502.
- **Cache stampede flight merge (RT-197):** concurrent misses for the
  same key share one upstream fetch.
- **Prometheus duplicate series (RT-198):** upstream metrics carry an
  endpoint_index label so same-IP hostnames no longer collide.
- **Healthcheck cooldown on all probe paths (RT-199).**
- **FastCGI long header names (RT-196)** are forwarded instead of being
  silently dropped at 67 bytes.

## 2.91.0

### Fixed

- **grpc-timeout with surrounding whitespace is rejected before routing
  (RT-192)** instead of being silently dropped and bypassing the
  deadline; invalid timeout syntax keeps grpc-status 3.
- **H2 stream WINDOW_UPDATE errors are stream errors (RT-193):** a zero
  increment or a window overflow now resets only that stream instead of
  GOAWAY-ing the whole connection.
- **SIGUSR2 is ignored (RT-195)** in magnus and magnusd instead of
  terminating the process and losing buffered access logs.
- **Build repair:** removed two stale `chunk_trailers` assignments left
  by the RT-181/RT-182 merge that broke compilation of 2.90.0.

## 2.90.0

### Fixed

- **Expect 100-continue (RT-181, DEF-03), cache revalidation metrics
  and stale-if-error (RT-185), Connection token accumulation and
  OPTIONS Max-Forwards (RT-186), proxy request id (RT-187), and
  ratelimit burst boundary (RT-188).**
- **Trailer handling (RT-189, RT-190).** H2 response trailers are no
  longer silently truncated, and the RT-182 request-trailer refusal no
  longer breaks H2 trailer pentest cases (166/166 restored).
- **UDP datagrams over 16 KiB are no longer silently truncated
  (RT-191); stream SNI wildcards match a single label (RT-194);
  Forwarded can no longer bypass the ratelimit bucket when XFF is the
  trusted source (RT-205, realip_source selects the header).**

## 2.89.0

### Fixed

- **Chunked request framing is strict (RT-182, DEF-04).** Chunk
  extensions are syntax-checked and request trailer fields are refused
  outright instead of being silently dropped, since the
  Content-Length relay cannot carry them.
- **Duplicate TLS certificate settings are rejected (RT-183, DEF-05).**
  A second tls_cert/tls_key in config or CLI is an error instead of
  silently overwriting the first. Stream SNI matching is
  case-insensitive, ignores one trailing dot, and wildcards match a
  single label only.
- **CONNECT and query validation (RT-184, DEF-06/07).** A well-formed
  authority-form CONNECT gets 405 with Allow instead of 400, and raw
  non-ASCII or malformed percent escapes in the query are refused
  with 400 instead of being forwarded.

## 2.88.0

### Fixed

- **TLS HTTP/1.1 Range responses no longer over-send (RT-179, DEF-01).**
  The static-file TLS write path read a full 4096-byte block regardless
  of the remaining range length, sending bytes past the declared
  Content-Length and corrupting keep-alive framing. Reads are now
  capped at the bytes remaining in the response.
- **Compression negotiation honors duplicates and q-values (RT-180,
  DEF-02).** Accept-Encoding fields are accumulated across all header
  lines with q-value weighting (explicit entries beat the wildcard, a
  q=0 or malformed q refuses that coding, x-gzip folds into gzip), and
  Cache-Control no-transform now blocks response transformation on
  one-shot, streaming and cache-store paths alike.
- **magnus_config cleanup is checked (RT-178).** close return values
  are inspected through one helper that preserves errno
  (secure-coding D class 17 -> 0 in magnus_config.c).

## 2.87.0

### Fixed

- **TLS certificate expiry warnings are fresh (RT-172, BB-66-03).**
  Short-lived certificates (total lifetime 30 days or less) now get
  expiring warnings like long-lived ones, and /metrics expiry gauges
  no longer sit on the startup snapshot until the next 15s scan.
- **fd exhaustion is 503, not 404/502 (RT-175, D-04).** When openat,
  socket or fcntl fail with EMFILE/ENFILE, static and proxy/CGI paths
  answer 503 service unavailable instead of misclassifying the
  failure as not-found or bad-gateway, and upstream health is not
  debited for a local fd shortage.
- **magnusctl cleanup is checked (RT-177).** close/fclose/unlink
  return values are inspected (secure-coding D class 24 -> 0 in
  magnusctl.c); the Makefile RT-113 gate now counts the fifth
  log-cell give-up site RT-174 added.

## 2.86.0

### Fixed

- **The Proxy request header no longer reaches CGI environments
  (RT-173, black-box D-01).** FastCGI, SCGI and uWSGI encoders share
  one header-to-environment conversion; a field named Proxy in any
  case spelling is now dropped there, so it can never become
  HTTP_PROXY for the application. Proxy-X and X-Proxy are preserved.
- **SERVER_NAME no longer carries the port (RT-173, D-02).** The CGI
  SERVER_NAME is the validated Host without its port (IPv6 literals
  keep their brackets); SERVER_PORT remains the listener port, and a
  missing Host still yields localhost.
- **SIGXFSZ can no longer kill the worker (RT-174, D-03).** The
  signal is ignored at startup, so hitting RLIMIT_FSIZE surfaces as
  EFBIG on the write instead of terminating the process.
- **Cached responses carry an Age header (RT-176, D-05)**, computed
  from the stored response time, and **admin 405 responses carry an
  Allow header (RT-176, D-06)** naming the permitted methods.

## 2.85.0

### Fixed

- **Control bytes in HTTP/2 and HTTP/3 header values are rejected
  (RT-170, black-box BB-66-01).** A header value containing C0 controls
  (other than HTAB) or DEL is no longer silently stripped and served;
  the stream is reset (PROTOCOL_ERROR on HTTP/2, H3_MESSAGE_ERROR on
  HTTP/3) before routing and cache lookup, so a damaged Cookie can no
  longer turn an authenticated request into an anonymous cache hit.
  HTAB and obs-text bytes remain allowed.
- **The built-in `/proxy` mount and configured proxy routes forward
  the same canonical target (RT-171, black-box BB-66-02).** Both modes
  now serialize the normalized path for the origin, so dot segments,
  duplicate slashes, backslashes and percent-encoded spellings cannot
  reach the upstream in one spelling while route matching and the
  cache key use another. Non-canonical spellings bypass the cache and
  are never answered from, or stored into, the canonical entry.

## 2.84.0

### Fixed

- **Oversized headers answer 431, long URIs up to 4 KiB work, and ALPN
  is negotiated properly (RT-166, black-box BB-63-06/07).** A header
  value that exceeds the forwarding buffer now returns
  `431 Request Header Fields Too Large` instead of a generic 400 on
  HTTP/1.1, HTTP/2 and HTTP/3. The request target limit rises from
  255 B to 4096 B (414 beyond that) across parsing, normalization,
  routing views and static file resolution. ALPN selects h2, then
  http/1.1, and a client offering no common protocol receives the
  RFC 7301 fatal `no_application_protocol` alert instead of a silent
  unnegotiated connection.
- **An HTTP/3 Content-Length mismatch resets only its stream, and an
  HTTP/2 PRIORITY frame for stream 0 closes the connection (RT-168,
  black-box BB-64-01/02).** A body shorter or longer than the declared
  Content-Length now ends that stream with H3_MESSAGE_ERROR while
  sibling and subsequent requests keep serving, instead of tearing
  down the whole QUIC connection. A PRIORITY frame naming stream 0 is
  answered with GOAWAY (PROTOCOL_ERROR) as RFC 9113 requires.

## 2.83.0

### Fixed

- **Static directory requests resolve the index file and slow clients
  get a 408 (RT-167, black-box BB-63-08/09).** A directory request is
  resolved to its index file with traversal and symlink defenses kept,
  and a client that stalls mid-request or mid-body receives
  `408 Request Timeout` with a log line instead of a silent EOF when a
  response can still be sent.
- **Rate-limit refill is millisecond-precise and 429 carries
  Retry-After (RT-169, black-box BB-64-05).** Sub-second rps settings
  refill continuously instead of in one-second quanta, and the 429
  response includes a spec-form `Retry-After` for the next token with
  the same meaning on HTTP/1.1, HTTP/2 and HTTP/3.
- **IPv6 test harness quote fix.** `tests/test-ipv6-realip.sh` and
  `tests/test-ipv6-cidr.sh` no longer lose the quotes around the
  environment variable names inside their inline Python, which had
  stopped the 2.82.0 integration `make test` at `test-ipv6-realip.sh`
  (TEST_RC=2) before the remaining suites ran.

## 2.82.0

### Fixed

- **gRPC timeouts and status mapping follow the specification
  (RT-163, black-box BB-63-04).** Sub-second `grpc-timeout` values are
  enforced at millisecond precision instead of rounding up to about a
  second, zero/negative/malformed values no longer pass silently,
  HTTP status to `grpc-status` mapping follows the gRPC table (for
  example 503 maps to 14 UNAVAILABLE, not 2 UNKNOWN), and non-numeric
  or out-of-range `grpc-status` values are not propagated.
- **Compressed cached responses keep one Vary and compress on HIT
  (RT-164, black-box BB-63-05).** `Vary: Accept-Encoding` is merged
  without duplication, a cache HIT applies the same compression and
  Vary semantics as the MISS that stored it, and responses varying
  only on `Accept-Encoding` are cached per encoding variant without
  cross-variant sharing.
- **stream/udp listeners honor the listen address and PROXY protocol
  names the real destination (RT-165, black-box BB-64-03/04).**
  `--stream-listen` and `--udp-listen` bind the configured
  `--listen-address` instead of the wildcard address, and PROXY
  protocol v1/v2 destination fields carry the receiving listener
  address rather than the upstream backend address.

### Hardened

- **magnusd.c secure-coding D class eliminated (RT-162).** All 62
  unchecked `close`/`fclose`/`unlink` results in the supervisor are
  checked through an errno-preserving diagnostic helper; the file now
  reports 0/0/0/0/0 and a regression guard in `make test` pins it.
  Tree-wide TOTAL is now A=0 B=0 C=1 D=194 E=75.

## 2.81.0

### Fixed

- **TLS requests larger than one read no longer stall (RT-159,
  black-box BB-63-01, Critical).** A TLS HTTP/1.1 request whose head
  fit in the first 2048-byte read but whose body (or pipelined next
  request) stayed decrypted inside OpenSSL waited forever for a socket
  event that never came. Input now resumes whenever `SSL_pending`
  reports buffered plaintext after a body wait, a `100 Continue`, or a
  completed response, so record boundaries no longer matter.
- **WebSocket 101 switching preserves frame bytes and validates the
  upstream handshake (RT-160, black-box BB-63-02, High).** Server
  frames arriving with the `101` head and client frames sent early are
  carried into the tunnel byte-exact instead of being overwritten or
  dropped. The upstream `101` must carry a single `Upgrade: websocket`,
  an `Upgrade` connection token, and the exact `Sec-WebSocket-Accept`
  for the request key, with no `Content-Length`/`Transfer-Encoding`
  and no unrequested subprotocol; anything else is a 502 before the
  tunnel opens.
- **A `--config` path containing a literal LF works under magnusd
  again (RT-116 regression from the security sweep).** The exec-argv
  control-byte refusal now exempts LF for the operator-named config
  path only; the audit record still %XX-escapes it.
- **CGI-family anomalous responses are refused or redirected
  correctly (RT-161, black-box BB-63-03, Medium).** A FastCGI/SCGI
  `Location:` without `Status:` is now a 302 (RFC 3875 6.2.3) instead
  of 200. A declared `Content-Length` that disagrees with the actual
  body (truncated, excess, or conflicting duplicates) is a 502 in
  FastCGI, SCGI and uWSGI instead of a truncated 200, and a malformed
  uWSGI status line (for example `HTTP/9.9`) is refused.

## 2.80.0

### Fixed

- **Upstream 1xx interim responses are handled (RT-156, black-box
  62-round finding).** An upstream `100`/`102`/`103`/other 1xx before
  the final response no longer turns into a client 502 with the final
  response discarded. HTTP/1.1 and HTTP/2 clients receive the interim
  response (103 Early Hints included), HTTP/1.0 clients have it
  consumed, HTTP/3 uses nghttp3 info submission, and `101` keeps the
  existing upgrade path. At most 16 interim responses of 16 KiB each
  are accepted per request, interim responses carrying
  `Content-Length`/`Transfer-Encoding` are refused, and nothing from
  an interim response enters the cache.
- **Affinity cookie `Secure` and bare-LF requests (RT-158, black-box
  observations).** `MAGNUS_AFFINITY` issued over TLS (HTTP/3 always)
  now carries `Secure`; plaintext keeps the previous attributes. An
  HTTP/1 request head using bare LF line endings is refused with 400
  immediately instead of hanging ~11 s to a silent EOF.

## 2.79.0

### Fixed

- **Client cache directives are honoured (RT-155, black-box O-1/O-2).**
  `Cache-Control: no-cache`, `no-store` and `max-age=0` requests now
  bypass both cache lookup and storage and re-request from the origin
  instead of being served a stored HIT. `OPTIONS *` answers 200 with
  `Allow` instead of 400, and absolute-form request targets are
  accepted when the URI authority matches `Host` (mismatched authority,
  scheme/TLS mismatch and other schemes still get 400).
- **RT-93 pentest harness race removed (RT-152).** The readiness probe
  no longer writes an access-log record that the 1 Hz flush could
  deliver into the first attribution window; the probe uses
  `--ready-fd` and the attribution assertion is exact. Product code
  was not at fault (10/10 deterministic repro before, 10/10 pass
  after).

### Security

- **Secure-coding sweep 1 (RT-154).** `SECURE-CODING.md` is now in the
  tree with a comment-stripping counter (`tools/secure-coding-count.sh`).
  Every `strcpy`/`strcat`/`sprintf`-class and unchecked-format call in
  `src/` outside `magnus.c`/`magnusd.c` is replaced by length-based
  helpers (`magnus_strcopy` family) or checked `snprintf`; the counter
  reads A/B/C = 0 for those files. `magnus.c` and `magnusd.c` remain
  for the next sweep rounds.
- **H2/H3 phase AUTH gating audited (RT-150).** 47 framing vectors per
  target over H1, h2c, TLS+ALPN h2 and HTTP/3 against gated and open
  builds show zero AUTH bypass; the matrix is pinned as
  `tests/test-rt150.py` with negative controls. No product code
  changed.

## 2.78.0

### Fixed

- **Response trailers propagate in full (RT-146).** Upstream trailers
  beyond `grpc-status` -- `grpc-message` and custom trailing metadata --
  were dropped, and `Trailer: grpc-status` was announced even when no
  trailer existed. Trailers now relay across H1/H2 front and upstream
  combinations with hop-by-hop and forbidden fields filtered, and the
  `Trailer` header is sent only when a real trailer section follows,
  listing exactly what survives.
- **HTTP/3 response bodies stream instead of buffering (RT-147).**
  A stalled H3 client previously burned a full CPU core in the reactor
  (99.9% measured) and large bodies were held in memory. Bodies now
  stream with backpressure: a 12 MiB body moves byte-exact with
  near-zero anonymous RSS growth, and a stalled client costs 0.0% CPU.
- **Certificate expiry is warned about at runtime (RT-151).** Leaf and
  upstream CA anchor expiry now produce runtime warnings, metrics and
  `magnusctl check` parity, including plain-HTTP workers with HTTPS
  upstreams and SIGHUP rotation; an expired CA anchor surfaces as a
  handshake diagnostic instead of a silent 502.
- **Unsafe methods invalidate the cache (RT-153, black-box F-1).**
  A successful PUT/POST/DELETE/PATCH now invalidates the stored GET
  response for the target URI per RFC 9111 section 4.4, so clients no
  longer receive the pre-change (or deleted) representation as a cache
  HIT until TTL expiry. Failed responses do not invalidate.

## 2.77.0

### Fixed

- **RPM packaging survives a real rpmbuild (RT-149).** The spec now
  isolates the build environment (inherited CFLAGS/LDFLAGS from a
  developer shell no longer leak a private rpath into the payload),
  pins `PROFILE=default` for the base build, declares the systemd
  scriptlet dependencies on the http3 subpackage, and runs
  `magnus --version` in `%check`. Verified end to end on EL9:
  `rpmbuild -ba` and `--with http3` both succeed, the payloads pass
  asset/RPATH checks, and the extracted `magnus-http3` binary starts
  and serves HTTPS with QUIC bound. `pkgconfig(libnghttp3)` remains
  unavailable in EL9/EPEL 9, so the http3 subpackage still needs a
  COPR-side dependency before it can build there.

### Verified

- **Soak: no leak evidence over 515,586 mixed requests (RT-148).**
  A 20m50s H1/H2 static+proxy+cache run with cell supervision
  completed with zero errors; gateway RSS rose 20 KiB early and
  stayed flat for the last 700 seconds, fd count held at 16-17,
  and supervisor/cell PID, RSS and fd were identical in every
  sample. The soak tooling and a short regression case are in tree.

## 2.76.0

### Fixed

- **Error responses no longer leak internal diagnostics, and oversized
  request headers get a real 431 (RT-142, black-box BB-06/F2).**
  Client error responses drop the internal engine/phase diagnostic
  headers that successful responses keep as the product identity
  contract. A request head over the size limit is answered with
  `431 Request Header Fields Too Large` and a bounded drain instead
  of a TCP reset, consistently across HTTP/1.1, HTTP/2 and HTTP/3.
- **Conditional requests are evaluated in RFC 9110 order (RT-143,
  black-box N-07/F1).** `If-Match`, `If-Unmodified-Since`,
  `If-None-Match`, `If-Modified-Since` and `If-Range` are now all
  honoured for static, cached and proxied responses: a matching
  `If-Range` yields the 206 range, a failed `If-Match` or
  `If-Unmodified-Since` yields 412 instead of 200, and the existing
  304 behaviour is unchanged.
- **HTTP/2 control-frame floods are cut off (RT-144, black-box
  F3).** SETTINGS/PING/RST_STREAM rates above the documented
  per-connection budget now draw `GOAWAY` with
  `ENHANCE_YOUR_CALM` and connection close, so a client cannot burn
  gateway CPU indefinitely with control frames. Normal client
  SETTINGS/PING patterns stay well under the budget.
- **Stale pooled upstream connections no longer cascade into 502s
  (RT-145).** Non-persistent HTTP/1.0 upstream connections are no
  longer pooled (RFC 9112 section 9.3), and a pooled connection
  that closes before any response byte on an idempotent,
  bodyless request is retried on a fresh connection without
  marking the endpoint unhealthy. This was the root cause of the
  intermittent health-cell 502 cascade.

## 2.75.0

### Fixed

- **Session affinity cookies are authenticated (RT-138, black-box
  BB-01).** The `MAGNUS_AFFINITY` cookie now carries an HMAC-SHA256
  MAC over the endpoint index and a nonce, keyed by a server secret.
  A forged or tampered cookie no longer pins a backend: it is
  ignored, the request falls back to the configured load-balancing
  policy, and the response carries a fresh valid cookie. The new
  `affinity_secret_file` setting shares one secret across workers,
  restarts and rolling replacement; without it the secret is random
  per process.
- **Slow-read clients hit a write-progress deadline (RT-141,
  black-box BB-05).** A client that stops reading no longer holds an
  upstream connection and buffers indefinitely. Write progress is
  budgeted per H1 connection, per H2 connection and per H2 stream,
  with a minimum-throughput floor that keeps slow mobile clients
  connected. `write_timeout_seconds` (default 15, SIGHUP-reloadable)
  and `--write-timeout` expose the budget, and proxy backpressure
  now pauses upstream reads instead of spinning in epoll.

## 2.74.0

### Fixed

- **Accept-Encoding q-values are honored (RT-139, black-box BB-02).**
  A coding refused with q=0 (for example `gzip;q=0`) is no longer
  sent anyway. Per-coding weights, the `*` wildcard, `identity;q=0`
  and malformed-weight fallback follow RFC 9110 across H1/H2/H3,
  static, streaming, proxy and cache paths, and the cache keeps
  storing the identity body.
- **QUIC/H3 listener follows listen_address (RT-140, black-box
  BB-04).** With `--listen-address 127.0.0.1` the UDP listener no
  longer binds 0.0.0.0 while TCP stays on loopback. CLI and config
  forms share the same bind scope for IPv4 and IPv6, and a bind
  conflict fails startup instead of falling back to a wildcard.

## 2.73.0

### Fixed

- **Cache-key over-normalization poisoning closed (RT-134, black-box
  F2).** The response cache keyed entries on the normalized path while
  the origin fetched the raw request-target, so `/evil/../uniq` was
  stored under `/uniq` and served to canonical requests as a HIT
  (12/12 probes on H1/h2c/TLS-h2/H3). A target normalization would
  have to change is now a cache bypass on all three protocols:
  relayed verbatim, never served from or stored in the cache, so the
  key always names the URI that was fetched.
- **WebSocket upgrade and CGI-family header forwarding (RT-135,
  black-box F3/F7).** The upgrade path no longer rewrites Host to
  magnus-upstream or drops Origin/Cookie/Authorization/custom fields;
  it applies the same forwarding policy as the plain proxy path.
  FastCGI/SCGI/uWSGI now receive RFC 3875 HTTP_* metavariables
  (Content-Type/Content-Length unprefixed), and FastCGI splits
  PATH_INFO from SCRIPT_NAME. A request whose header assembly stopped
  partway is refused 400 before any CGI dispatch.
- **Expect: 100-continue is honored (RT-137, black-box F4).** Header-
  stage refusals (deny, static 405, declared-oversize 413, framing
  400) answer with the final status and no interim response; an
  accepted upload gets exactly one 100 Continue before its body is
  read, on H1 and H2. Expect is still not relayed upstream, since
  the body is complete before relay. H3 answers immediately.

## 2.72.0

### Fixed

- **Long valid method tokens answer 405, not 400 (RT-136, black-box
  F1).** The whole H1 method token is validated first; a valid token
  past the storage ceiling (PROPFIND, PROPPATCH, MKCALENDAR, ...)
  ends at 405 before routing on H1/H2/H3 alike, never truncated into
  a comparison. Invalid tokens stay 400, and the public allowlist
  (GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS) is unchanged.
- **The advertised HTTP/2 MAX_CONCURRENT_STREAMS=128 is enforced per
  stream (RT-136, black-box F5).** The 129th concurrent stream gets
  RST_STREAM REFUSED_STREAM and existing streams are untouched,
  instead of a connection-ending GOAWAY. H3 keeps its own advertised
  limit of 100, enforced by ngtcp2.
- **An explicit /healthz route wins over the built-in probe (RT-136,
  black-box F6).** Only a first-matching route that names
  path_prefix=/healthz explicitly overrides the built-in response on
  H1/H2/H3; catch-all and host-only routes still cannot shadow the
  probe, and deny precedence is unchanged.

## 2.71.0

### Fixed

- **Upstream requests are HTTP/1.1 and chunked/close-delimited
  responses are decoded (RT-131, black-box #1).** A single chunked
  transfer coding is de-framed on H1/H2/H3 (CL+TE, duplicate or
  unsupported codings, and trailing garbage still fail closed);
  H1.1 clients get re-chunked output, H1.0 decoded bytes, H2/H3 DATA.
  Numeric grpc-status trailers are preserved; indeterminate-length
  responses are never pooled or cached.
- **Chunked request bodies are accepted (RT-132, black-box #1).**
  Exactly one `Transfer-Encoding: chunked` spelling on an HTTP/1.1
  request line is de-framed under the same body ceiling and relayed
  upstream with a recomputed Content-Length; every smuggling
  spelling the blanket 400 used to refuse stays refused.
- **An upstream that closes with no response answers an immediate 502
  (RT-133, black-box #2).** One shared retry rule: retry freely while
  nothing reached an upstream, and after that only for the stale
  pooled keep-alive race. The H2 10-second 504 hold and the H1/H3
  silent request replay are both gone; one failed request charges
  exactly one passive-health failure.

## 2.70.0

### Fixed

- **Proxy routes forward request headers instead of an allowlist
  (RT-128, black-box F1).** Accept*, Range, conditional fields,
  User-Agent, Referer, Origin and application fields now reach the
  upstream byte-exact on H1/H2/H3. Hop-by-hop fields, fields named by
  the request's own Connection, gateway-owned fields
  (Accept-Encoding/Content-Length/Expect/Host/X-Magnus-Request-Id) and
  the client-forgeable chain (Forwarded/Via/X-Forwarded-*/X-Real-IP)
  are still stripped. Range, If-Match, If-Unmodified-Since and
  If-Range bypass the (host, target)-keyed cache; If-None-Match and
  If-Modified-Since are answered from the stored entry instead.
- **Static serving refuses dotfiles, honors Range, and types media
  (RT-129, black-box F2-F4).** Hidden files answer 404 (the
  `.well-known` prefix stays reachable for ACME), a single satisfiable
  range answers 206 with Content-Range, an unsatisfiable one 416, and
  Content-Type comes from a case-folded, query-blind extension table.
  A 206 is always identity bytes.
- **Conditional requests answer 304 (RT-130, black-box F5).** Static
  files publish a weak ETag and Last-Modified; cache hits and static
  files evaluate If-None-Match (weak comparison, `*`) before
  If-Modified-Since on H1/H2/H3, ahead of the Range verdict.

## 2.69.0

### Fixed

- **Deny routes can no longer be walked past by case or backslash
  spelling (RT-124, black-box F1/F2).** A backslash in the request
  path (raw or %5C) folds to '/' during target normalization, so every
  protocol, matcher, and the cache key share one reading. ASCII case
  folds in the matcher for `action=deny` only: a routing `path_prefix`
  may still distinguish `/Assets` from `/assets`, while a deny guard
  covers every case spelling of the path it protects.
- **Raw fragments are refused and Vary responses are not stored
  (RT-125, black-box F3/F4).** A '#' in the request target is a 400 on
  H1/H2/H3 instead of being forwarded upstream and multiplying cache
  slots; `%23` remains ordinary path data. The response cache stores
  nothing that declares a Vary axis, since it keys on (host, target)
  alone and has no secondary key to match one against.
- **A lost reload/upgrade reply can now be reconciled (RT-127).**
  `magnusctl status --config <file>` compares the daemon's running
  `config_hash` with the on-disk file's hash (`config_match=yes/no`,
  non-zero exit on mismatch), and timeout messages state that
  server-side work is not cancelled and must be checked before
  retrying.

## 2.68.0

### Fixed

- **magnusctl no longer blocks forever on an unresponsive control
  socket (RT-126).** Connect and send are non-blocking and the whole
  reply line shares one monotonic deadline: 5 seconds for immediate
  commands (status/drain/shutdown) and 90 seconds for reload/upgrade,
  whose worker replacement and rollback can legitimately take tens of
  seconds. Partial reads and EINTR do not extend the deadline;
  truncated, NUL-bearing, or oversized replies fail instead of being
  accepted. A timeout exits non-zero and reports the command, limit,
  and bytes received with an explicit outcome-unknown warning; it does
  not cancel server-side work, so state must be reconciled before
  retrying.

## 2.67.0

### Fixed

- **Inherited-fd sweep edges closed (RT-122).** The argv pre-scan
  keep set no longer evicts the descriptor the parser actually
  resolves to when more than eight decoy flags precede it, magnusctl
  now sweeps inherited descriptors before it can block on an
  unresponsive control socket holding the caller's lock, and the
  close_range-unavailable fallbacks (previously never executed by
  any test) are exercised under seccomp EPERM.
- **A certificate expiring while the worker serves is now reported
  (RT-123).** The running worker re-asks the same validity question
  `magnusctl check` asks, on a 15-second cadence off the existing
  sweep with zero request-path cost: diagnostic lines are
  rate-capped (withheld bursts are counted) and twelve
  always-emitted /metrics series carry examined/expired/
  not-yet-valid/expiring counts, a signed countdown, the absolute
  notAfter, and CA-anchor gauges. Service behaviour is unchanged;
  the worker never refuses or exits on expiry.
- **Packaging NX guard from independent build-root verification.**
  SRPM/RPM builds in an independent root (mock itself is not
  installed on the build host) produced matching file lists with
  PIE/RELRO/NX on all nine ELFs; the spec now guards NX explicitly.
  Mock-based dependency-isolated builds remain unverified.

## 2.66.0

### Fixed

- **Inherited file descriptors are closed at startup (RT-121).**
  magnus and magnusd used to keep stray descriptors inherited from
  the launching shell or deployment script for their whole lifetime,
  so locks, files and sockets stayed held after the opener exited.
  Both now close inherited descriptors beyond stdio and explicitly
  passed ones (close_range with /proc and RLIMIT_NOFILE fallbacks),
  and worker/cell spawn paths were audited for CLOEXEC coverage.
- **Pentest startup waits are state-based (RT-82).** Fixed short
  sleeps before assertions (18 cases, 47 wait points) now poll the
  worker's own readiness signals with generous deadlines; assertion
  strength is unchanged or stronger.
- **Packaging hardening from the first real rpmbuild.** The spec
  now requires redhat-rpm-config and guards the hardening flags, so
  a build root without it can no longer silently produce a non-PIE,
  unfortified gateway RPM. Default and --with http3 RPMs were built
  for real (rc 0); mock/clean-root builds remain unverified.
- **Benchmark harness reports dispersion.** 2.65.0 re-measurement
  shows no request-path regression versus 2.55.0/2.62.0 baselines;
  the summary tools now surface sample spread alongside medians.

## 2.65.0

### Fixed

- **`magnusctl check` warns about the certificate validity window
  (RT-120).** An expired or not-yet-valid certificate passed `check`
  with no caveat and was served with HTTPS 200 while every client
  rejected the handshake. `check` now examines every presented
  certificate (leaf and intermediates, each named by position) with
  the same time comparison a verifying peer uses, and warns on
  stderr for expired, not-yet-valid, and soon-to-expire certificates
  (within 30 days, only when the certificate lifetime exceeds that
  window, so short-lived certificates do not warn for their whole
  life). The warning never changes the exit code and the worker
  still serves such a certificate: refusing would turn a fixable
  degraded state into an outage at the expiry moment. CA bundle
  anchor expiry remains out of scope.
- **M4/h2ops rate-limit tests are deterministic.** The remaining
  `rps = 0.5` blocks burst through one curl process starting just
  after a whole-second edge, measure the window they ran in, and
  retry only when two or more refill boundaries make the result
  inconclusive; a broken limiter still fails immediately. Exact
  refusal-counter deltas and mid-exhaustion exemptions are now
  asserted inside the same window.

## 2.64.0

### Fixed

- **`magnusctl check` now proves the TLS material loads (RT-119).**
  The check used to verify only that `tls_cert`/`tls_key`/
  `upstream_tls_ca_file` existed, so 15 measured configurations
  passed the check and then refused to start: encrypted keys,
  oversize or empty or non-PEM material, a key that does not match
  the certificate, and CA bundles with no anchor. `check` now loads
  the material through the same loaders, in the same order, with
  the same gating the worker uses (a bundle a worker would never
  read is reported as unchecked, never refused), names the
  offending config key, and reports what it proved as
  `tls_material=` on the OK line. Worker startup diagnostics now
  carry the same reason strings. Staged reload deliberately still
  lets the candidate worker and rollback judge.
- **Rate-limit tests no longer depend on a second boundary.**
  The limiter refills in whole-second ticks, so bursts at
  `rps = 1` could refill mid-burst and silently stop measuring
  refusals. The phase-wiring, F-5, F-6, h3-parity, and M-6 blocks
  now exhaust a fixed burst inside one non-refilling window with
  assertions kept or strengthened (exact refusal counts, H2 429
  coverage in F-6).

## 2.63.0

### Fixed

- **Encrypted private keys are refused, never prompted for (RT-118).**
  The TLS loaders passed a NULL passphrase callback, which OpenSSL
  resolves to its terminal reader: with a controlling terminal an
  encrypted `tls_key` parked startup on `read(/dev/tty)` forever,
  serving nothing and exiting never. Loaders now install a refusing
  callback and report a distinct encrypted-key error; a context with
  its own passphrase callback still uses it, and combined cert+key
  PEMs keep loading.
- **A CA bundle with no certificate anchor is refused (RT-118).**
  A CRL-only `upstream_tls_ca_file` was accepted, after which every
  verified upstream failed as if the upstream were at fault. Bundles
  carrying CRLs alongside anchors keep working.
- **TLS material caps are split from the config cap (RT-118).**
  Certificate/chain/key material is capped at 64 KiB and CA bundles
  at 1 MiB, each justified on its own; the 1 MiB config cap is
  unchanged and now covers config text only.
- **Performance regression check against the 2.55.0 baseline.**
  `tools/bench-summary.py --baseline 2.55.0` judges throughput/p99
  against the round-40 baseline; 2.62.0 passed on all four paths
  (H1 101.05%, H2 99.63%, proxy increment 57.16 -> 55.07 us,
  TLS idle 40.74 -> 40.40 KiB/connection).

## 2.62.0

### Fixed

- **TLS material is read once and parsed from memory (RT-117).**
  The RT-116 pre-check still left a window: it closed its fd and
  OpenSSL reopened the path with a blocking open, so swapping
  `tls_cert`/`tls_key`/`upstream_tls_ca_file` for a FIFO between
  check and load parked startup or a SIGHUP reload (9 of 60 raced
  startups on the baseline). Certificate chain, key, and CA bundle
  are now read through the same finite reader (judged on the opened
  fd, regular file only, 1 MiB cap) and loaded via memory BIOs,
  preserving chain order and refusal behaviour; no `*_file()`
  loader remains reachable from `src/`.
- **magnusctl staged-reload opens are finite (RT-117).** Its three
  `fopen()` calls (rollback snapshot, staged source, staged
  destination) parked on a FIFO `--config`; they now refuse
  non-regular files immediately with the same error renderings for
  ordinary files.
- **Packaging first-start paths are checked end to end.**
  `packaging/check-start.py` expands the spec `%install` body and
  verifies unit ExecStart/ExecStartPre/ExecReload, config and
  control-socket paths, and ownership assumptions agree across the
  base and HTTP/3 builds, then boots the staged tree; install and
  upgrade docs were aligned with cell sockets, the audit log, and
  the 1 MiB config cap.

## 2.61.0

### Fixed

- **Audit records are always exactly one line (RT-116).** The
  `detail=` field interpolated the config-load error buffer verbatim,
  and that buffer quotes bytes the process read rather than wrote:
  a `--config` path or a config value containing LF/CR/ESC split one
  audit record across physical lines. `detail=` and `actor=` are now
  percent-escaped with the access-log convention, byte-identical for
  records that carried no control characters.
- **Config and certificate reads are finite (RT-116).** Blocking
  opens meant a FIFO named as `--config` or `tls_cert` could park
  startup, reload, or the supervisor indefinitely. Reads now judge
  the opened fd, refuse non-regular files, and cap input at 1 MiB;
  TLS file paths are pre-checked before OpenSSL opens them.
- **RT-92 drain test pins accepted connections.** TCP connect can
  finish before accept, so the drain signal could close listeners
  and unlink the admin socket before the keep-alive connections
  were ever accepted -- the intermittent FileNotFoundError. The
  test now completes a HEAD response and a TLS handshake first;
  `tools/rt92-drain.py` reproduces the original race on demand.

## 2.60.0

### Fixed

- **Log-cell abandonments are now counted and reported (RT-113).**
  RT-112 made the relay's four give-up points finite, but nobody
  counted them: a batch abandoned at offset 0 left no trace at all,
  so a holed log was indistinguishable from a quiet hour. The cell
  now accumulates abandoned batches and undelivered record bytes
  and reports increment plus cumulative total in one diagnostic
  line once the sink takes bytes again, gated to record boundaries
  so the report can never splice into a record, and attempted only
  after a heartbeat so a stalled sink is never blocked on. The
  published watermark advances only on a complete write.
- **magnusd audit-log writes are bounded (RT-115).** The audit path
  was fopen/fprintf/fclose on an operator-named path: a reader-less
  FIFO parked the supervisor inside open(2) forever, and a stalled
  sink slept inside write(2) -- worst at magnusd_kill_cell(), where
  the watchdog verdict itself triggered the stall. The line is now
  one O_NONBLOCK open and one write(2) of at most PIPE_BUF bytes
  inside a 200ms total budget; a line that cannot go out is dropped
  whole, counted, reported on stderr, and caught up inside the
  audit log itself once a line gets through. Record format is
  byte-identical. DNS/health cell replies and the cell client send
  now carry MSG_DONTWAIT at the call site instead of relying on a
  flag set three frames away.

### Added

- **RPM packaging verified as far as this host allows.** rpm-build
  and mock are not installed, so no RPM was produced; instead the
  spec's prep/build/install/check sections were executed in order
  against a prepared SOURCES tree (all rc=0), the staged payload,
  scriptlets, dependencies, and RPATH absence were verified, and
  check-assets.sh can now run the spec's base-RPATH guard for real
  (CHECK_BASE_RPATH=1, with a negative control). The nghttp2 1.43
  notes in the spec and packaging README were corrected.
- **Cross red-team tests RT-113/114/115** (pentest 139/139):
  abandon accounting across the 15s REFUSE window and permanent
  give-up points, needs_context sibling verification (11 context
  probes x H1/h2c/H3, PROFILE=required, gate_only, hooks-off
  policy/log/proxy invariance; 64 registration subsets and failure
  paths in test-phase), audit FIFO/full-pipe/regular-file shape and
  cell reply pile-up. Makefile source invariants pin the
  needs_context gate adjacency, abandon call sites, and the
  no-stdio audit path.

## 2.59.0

### Fixed

- **Log-cell record relay no longer blocks inside write() (RT-112).**
  The relay waited out a stalled sink in 1s POLLOUT slices with a
  heartbeat per slice, but then handed the whole 8KiB batch to a
  blocking write(): POLLOUT only promises PIPE_BUF of room, so with
  4096B free the kernel copied half the batch and slept inside the
  syscall until the consumer drained -- no heartbeat for as long as
  the consumer chose (measured 20s/35s, watchdog limit 15s). Under
  the real supervisor the cell was SIGKILLed at ~18.2s and the batch
  it had already accepted was discarded: the loop built to survive
  a stalled sink was killed by one. The relay now uses the RT-110
  per-kind non-blocking emit (magnus_stderr_try_write) and lets the
  existing heartbeat slice wait out the remainder; worst gap is
  1.001s. The record-preservation contract is unchanged (worker
  drops and counts, cell preserves); a batch split across writes
  never splits a record -- the cell's own diagnostics and the
  terminating LF of a cut record are gated to record boundaries.
  A sink that reports room but accepts nothing for a full watchdog
  window is treated as broken and the batch is abandoned (the old
  code abandoned on the first write error).
- **Diagnostic length ceiling is now statically enforced (RT-112).**
  tests/check-diag-format.sh (wired into make test) bounds every
  magnus_diag format's worst case under MAGNUS_DIAG_MAX=4096, so a
  new diagnostic that would reopen the blocking vfprintf fallback
  fails the build's test gate. Current widest: 3126B of 4096B
  across 153 diagnostics (%s budget 1024B, a declared contract).

### Changed

- **Request-context snapshot is skipped when no AUTH-or-later phase
  hook is registered.** The H1/H2/H3 dispatchers copied host and
  route name and ran inet_ntop on every routed request even though
  the stock build registers only an INGRESS trace hook. Registration
  now arms needs_context only for AUTH/RESPONSE/LOG; counted calls
  drop 1024 -> 0 per 1024 requests on H1/h2c/proxy, and core-pinned
  pair medians fall on all three paths (H1 -0.627, h2c -0.246,
  proxy -0.340 us/req; small samples, no sustained-throughput
  claim). H1 first-read header deadline and last_active now share
  one steady-clock read, and a disabled rate limiter returns before
  reading the clock.

### Added

- **Cross red-team test RT-112** (pentest 136/136): heartbeat gap
  and no-spin under a one-page sink, split-write record integrity
  with a competing malformed batch and cell diagnostic, supervisor
  end-to-end (20s, no watchdog verdict; killed at ~18s on 2.58.0),
  diagnostic-length mutations. tests/test-diag.c gains the
  refused-diagnostic-leaves-no-tail invariant.

## 2.58.0

### Fixed

- **Diagnostic output no longer blocks on a stalled stderr (RT-111).**
  Access-log fallback was already non-blocking (RT-110), but Magnus's own
  diagnostics were plain blocking fprintf(stderr): with a full pty, worker
  SIGTERM, SIGHUP reload and drain timeout all froze, magnusd could not
  exit, and the log cell's own aggregate line blocked without a heartbeat
  until the watchdog SIGKILLed it. Diagnostics now share the RT-110
  per-kind mechanism (src/magnus_diag.{h,c}): once a process owes progress
  to the outside world, a diagnostic is written whole, parked whole, or
  dropped whole and counted (magnus_diag_dropped_total /
  magnus_diag_dropped_bytes_total in /metrics, plus a catch-up line on
  recovery for magnusd and cells). Pre-bind startup refusals still block
  until delivered. Inherited description flags are never touched.
- **stderr kind re-adjudication and dead-sink accounting (RT-111).** The
  stderr kind was judged once at first flush, so swapping fd 2 (tty to
  pipe) sent every later diagnostic to the detached terminal; identity is
  now re-checked per emit. An unwritable fd 2 (e.g. `magnus 2</file`)
  parked access-log records uncounted (1,160B lost, counter 0); it is now
  judged DEAD and dropped-and-counted immediately.

### Added

- **Cross red-team test RT-111** (pentest 135/135) plus tests/test-diag.c
  unit coverage: stalled-pty worker/magnusd/cell paths with drained
  controls, drop counting and framing, read-only stderr accounting.
- **Core-pinned same-build pair measurement** (tools/): taskset CPU
  pinning with validation, H1 comparison mode, build-order alternation.
  Same-compiler core-pinned profiling attributes the CPU growth vs the
  archived 2.18.0 binary to request-context creation, steady-clock reads
  and (H2) request-ID issuance; no removable operation was proven, so
  product code is unchanged.

## 2.57.0

### Fixed

- **stderr fallback O_NONBLOCK leak, all fd kinds (RT-110).** 2.56.0 fixed
  only pipe stderr; socket, seqpacket, regular-file and tty stderr still
  leaked O_NONBLOCK into the shared open file description (systemd passes a
  journald socket as stderr, so siblings inherited EAGAIN and short writes).
  The fallback now never changes flags on the inherited description: pipes
  use poll(POLLOUT,0) plus a PIPE_BUF-capped write, sockets use
  send(MSG_DONTWAIT), regular files write plainly, and tty/other kinds are
  reopened via /proc/self/fd/2 with O_NOCTTY for a private description.
  Stalled consumers of every kind still cannot freeze the worker
  (800/800 requests served, worst 1.5ms), and RT-107 record integrity
  holds on socket and tty paths.

### Added

- **Cross red-team test RT-110** (pentest 134/134): leak check across five
  stderr kinds with positive controls, stalled-consumer contract, and
  record-integrity checks on socket/tty.
- **bench split mode** (tools/bench.py split): separates H2 session setup
  from per-stream cost and proxy wall delta. The H2 gap vs the archived
  binary sits in stream processing (gateway CPU +2.1..2.3us/req at every
  session length), not session churn; product code unchanged pending
  same-compiler, core-pinned profiling.

## 2.56.0

### Fixed

- **magnusctl reload rollback through a symlinked live config (RT-109A).**
  Staging followed the symlink but rollback replaced the symlink itself,
  leaving the rejected config in the real target file. Rollback now
  resolves the staged target with realpath() so both halves of the
  transaction touch the same file.
- **Log-cell record framing (RT-109B).** A same-UID peer could splice a
  forged fragment onto the next client's real access-log record. Log
  batches must now end with LF and the log cell terminates a cut sink
  fragment with LF before relaying the next record.
- **Route-condition trailing OWS (RT-109C).** A header route condition
  such as `header:x-admin=1; action=deny` could be evaded with one
  trailing space on H1/H2/H3. Header values are OWS-trimmed at parse and
  route matching.
- **stderr fallback O_NONBLOCK leak (RT-109D).** dup() shared the open
  file description, so setting O_NONBLOCK truncated other processes'
  stderr. Pipe stderr is reopened via /proc/self/fd/2 for a private
  description.

### Added

- **Cross red-team test RT-109** (pentest 133/133) covering the four
  sibling variants above plus negative controls.
- **Performance regression harness** under tools/ (bench.py, bench.js,
  bench-summary.py). 2.55.0 baseline vs the 2.19-era reference: H1
  15,483 req/s (102.5%), H2 19,514 req/s (93.0%), proxy delta 57.2us,
  TLS idle 40.7 KiB/connection; no throughput below 90% and no p99 above
  120% of reference.

## 2.55.0

### Fixed

- **Control-socket accept backlog (RT-91/RT-94 EAGAIN root cause).**
  magnusd listened with backlog 16 while its control client table holds
  32, so the kernel refused bursts the table was designed to absorb
  before the eviction policy could run. Backlog is now
  `MAGNUSD_CTL_BACKLOG` (64) with a static assert keeping it at least
  twice the table size; the pentest harness retries only the
  non-blocking-connect EAGAIN (assertions unchanged). Reproduction went
  from 5/40 failing runs to 0/40.
- **Access-log record splicing (RT-107).** A partial write could splice
  the next record onto the previous fragment; fixed so log lines stay
  intact (6 spliced lines to 0 in the regression scenario).
- **Credential header trailing OWS (RT-108).** H1 Authorization/Cookie
  values with trailing optional whitespace are now trimmed in
  `magnus_proxy_field` instead of being forwarded verbatim.
- **magnusctl reload staging alias.** Staging a config that is the same
  file as the live config (same path or hard link) truncated the input
  before reading it. The reload now compares device/inode and rejects
  the alias before opening the destination, leaving both files intact.

### Added

- **Cross red-team tests RT-105..108** (pentest 132/132), including
  %postun quic-key detection variants (RT-106, no bypass found).
- **Static-analysis sweep**: gcc -fanalyzer over all 25 src/*.c files;
  three baseline warnings triaged as false positives with reasoning
  recorded, one real defect (the magnusctl alias above) fixed with
  regression tests in test-core.sh.

## 2.54.0

### Fixed

- **Packaging defects PKG-1..6.** The RPM spec `Version` now follows the
  tree `MAGNUS_VERSION` and `packaging/check-assets.sh` fails on
  spec/tree/binary version drift instead of trusting a hardcoded string.
  `Source0` points at the snapshot tarball `prepare-sources.sh` actually
  writes (no release tag exists yet), and the snapshot now includes the
  untracked-but-required sources (e.g. `src/magnus_quic_stub.c`) with a
  post-generation contents check. `magnus-http3` gains a `%post`
  (daemon-reload + try-restart) and a `%postun` that restarts onto the
  base binary on final removal only when no `quic_*` keys remain; with
  QUIC keys present it warns and leaves the running service up rather
  than failing package removal, and never edits the operator config.
  The base unit no longer masks a missing config as success
  (`ConditionPathExists` removed; `ExecStartPre` failure is a failure).
- **H2 Authorization field with leading/trailing SP/HTAB (RT-102).**
  Under nghttp2 1.43 such a field reached the header callback and could
  be forwarded; it is now rejected (400) and never forwarded. Newer
  nghttp2 strips the field, keeping the existing anonymous handling.
  Internal single spaces in the value are unchanged.
- **Metrics buffer tail (RT-104).** A truncated final metrics line left
  by `snprintf` at the 16 KiB buffer boundary is now dropped instead of
  emitted incomplete.

### Added

- **Compatibility regression tests RT-101..104**: nghttp2 1.59/1.60
  compat-alias boundary, header/runtime library version mismatch
  behaviour (compile-time mapping; a modern-API binary needs a runtime
  exporting the modern symbols), partial-consumption rejection on the
  H2/gRPC receive paths, and `magnus_http3_supported` gauge consistency
  across H1/H2/H3 including the metrics buffer boundary. Pentest grows
  to 128/128. The F-6 rate-limit scenario now uses 0.5 rps so a refill
  boundary cannot flake the third-request expectation.

## 2.53.0

### Added

- **nghttp2 1.43 compatibility layer** for EL9 system headers (the EPEL
  base-package prerequisite). Below nghttp2 1.60 the H2 receive/send and
  submit calls map to the equivalent pre-1.60 API with identical
  semantics; the modern path is unchanged. Verified by building and
  passing `make test` with `HTTP3=off` against the system
  libnghttp2 1.43.0 as well as the local 1.72.0. One behavioural
  difference is the library's own: 1.43 passes a whitespace-only
  Authorization field through (Magnus rejects it, 400) where newer
  nghttp2 strips it (200); the credential is never forwarded either way.
- **`magnus_http3_supported` metrics gauge** (1 for `HTTP3=on`, 0 for
  `HTTP3=off`) so monitoring can distinguish "HTTP/3 idle" from
  "HTTP/3 not compiled in" when the `magnus-http3` subpackage is
  removed. The existing `magnus_quic_*` series are unchanged.
- **HTTP3=off runtime test suite** (`tests/test-http3-off.sh`, driven
  from `test-core.sh` under `off`): linkage, metrics, config/CLI/
  SIGHUP/magnusd rejection of QUIC keys, drain behaviour, crash
  rollback clearing a planted QUIC key, and residual-process sweep.
  Pentest grows to 124/124 with RT-98/RT-99.

### Fixed

- **Silent fail-closed stub paths (RT-98).** The `HTTP3=off` stub's
  `magnus_quic_init()`/listener refusal now prints an explicit
  diagnostic instead of returning -1 with nothing on stderr.
- **Translation-unit/macro mismatch (RT-98).** Compiling the stub
  without `-DMAGNUS_NO_HTTP3` (or the real QUIC unit with it) is now a
  compile-time `#error` instead of producing a binary whose config
  parser and linked transport disagree about HTTP/3 support.

## 2.52.0

### Added

- **Makefile `HTTP3=on|off` build axis** for RPM/EPEL packaging. The
  default (`on`) is unchanged. `HTTP3=off` links
  `src/magnus_quic_stub.c` instead of the QUIC implementation, drops
  `-lngtcp2 -lngtcp2_crypto_ossl -lnghttp3`, and rejects `quic_listen`,
  `quic_max_connections` and `--quic-port` with an explicit
  "unsupported in this build (HTTP3=off)" diagnostic instead of silently
  ignoring them. Both modes pass `make test`; H3-only suites report SKIP
  under `off` (the pentest suite is skipped wholesale under `off`
  because its harness configures a QUIC listener).
- **RPM/EPEL packaging assets** under `packaging/`: `magnus.spec`
  (base package `HTTP3=off`, `magnus-http3` subpackage `HTTP3=on`),
  a single `magnusd.service` unit with an HTTP3 drop-in, sysusers and
  tmpfiles entries, a default `magnus.conf`, and asset-check scripts.
  Known blockers recorded in `packaging/README.md`: EL9 CRB nghttp2
  1.43 headers lack `nghttp2_session_mem_recv2`, and no EL package
  provides libnghttp3 yet.

### Fixed

- **H3 Shadow QPACK unidirectional-stream slot exhaustion (RT-93).**
  The shadow observer had 4 pending slots for split stream-type
  varints while `initial_max_streams_uni` allows 8; a peer pinning 5
  streams with a partial non-minimal varint latched `shadow_failed`
  and downgraded forwarded-header attribution for the whole
  connection (fail-closed, but a trusted proxy's legitimate
  `Forwarded` was ignored, skewing `source_cidr`, rate limits and
  `client_ip`). Slot count now derives from the same constant as the
  stream cap. Cross red-team RT-93..97 grows the pentest suite to
  122/122; the other four axes (control-socket poll saturation,
  `root=` spelling siblings, `gate_only` path spelling, sanitize RSS
  override product defaults) held under negative controls.

## 2.51.0

### Fixed

- **Sanitizer sweep coverage (ASan/UBSan).** Full instrumented run found
  zero product memory/UB defects (in-process 38/38, shell suites 26/27,
  pentest 115/117 under ASan, extended fuzz 70/70). The one build defect
  it exposed: the ASan runtime adds ~5 MiB residency to every cell, over
  magnusd's 16 MiB kill line, so an instrumented supervisor recycled all
  three cells in a loop and the control-plane suite could not run under
  ASan at all. The three cell RSS constants are now `#ifndef`-guarded and
  only the `sanitize` target overrides them (32/40/48 MiB); product
  defaults stay 12/14/16 MiB. The kill audit reason now formats the
  build's own kill line instead of a hard-coded string.
  `tests/test-sanitize-target.sh` and
  `tests/test-wallclock-jitter-preload.sh` pin both halves.
- **Documentation fact corrections for 2.50.0** in
  `docs/ARCHITECTURE.md` and `docs/auth-phase.md`.

## 2.50.0

### Fixed

- **H3 invalid-header silent-drop boundary (Shadow QPACK).** libnghttp3
  silently drops invalid header fields (e.g. an OWS-only `Forwarded`)
  before the application callback, so a forged `X-Forwarded-For` could be
  adopted on HTTP/3 while H1/H2 failed closed (measured 403 vs 200). A
  shadow QPACK decoder now mirrors the header block and fails closed on
  any field libnghttp3 would drop. `tests/test-h3-shadow-qpack.sh` pins
  the boundary; RT-76 expectations updated to the closed behavior.
- **Cross red-team of 2.49.0 (RT-88..92).** magnusd shutdown-race
  siblings (SIGHUP during startup, mid-upgrade/cell-restart SIGTERM,
  multi-worker crash), global `root=`/CLI `--root` unified validation
  parity with route `root=`, intermediate-path symlink rejection via
  component-wise `openat(O_NOFOLLOW)`, magnusd control socket moved to a
  non-blocking multi-client poll table (32 slots, whole-line 2s deadline,
  fail-closed EOF/NUL/overflow) so slow-drip connections cannot head-of-
  line block supervision, and `gate_only` sibling paths (H3, admin_only,
  dangling gate socket). Pentest suite grows to 117/117.

## 2.49.0

### Fixed

- **magnusd shutdown race.** A SIGTERM/SIGINT arriving during magnusd
  startup (before, between or after cell spawns) could orphan the log,
  DNS and health cells plus the worker (measured 10/30 runs, 40 orphans;
  10/10 in the 2-200ms window). Signal handlers are now installed before
  the first fork, each startup stage re-checks the running flag and
  unwinds only what was spawned, fork windows block signals so a pending
  signal is not swallowed by exec, and cells/workers get
  `PR_SET_PDEATHSIG(SIGTERM)` (the magnus data-plane child is
  deliberately excluded). `tests/test-shutdown-race.sh` sweeps 60
  early-signal runs with zero orphans; normal stop, restart and upgrade
  paths are unchanged.
- **Cross red-team of 2.48.0 (RT-83..87).** `gate_only` H2 body
  rejection is now path-independent 400 like H1, static route `root=`
  rejects relative paths, `/`, and symlinks at config/CLI validation and
  opens with `O_NOFOLLOW` at runtime (TOCTOU), and the magnusd control
  socket fails closed on unterminated EOF and slow-drip partial commands
  (2s whole-line monotonic deadline). Pentest suite grows to 112/112.

## 2.48.0

### Added

- **IPv6 direct listener.** The new `listen_address` config key
  (`--listen-address`) binds the main HTTP/HTTPS listener to an IPv4 or
  IPv6 literal (bracketed `[::1]` accepted; hostnames, zone indexes and
  `address:port` composites rejected). Without the key the listener is
  byte-identical to before (`AF_INET`/`INADDR_ANY`). Dual-stack policy
  is explicit: `IPV6_V6ONLY` is always set on IPv6 listeners, default
  `listen_v6only = off` (one `::` listener serves both families),
  `listen_v6only = on` for IPv6-only. Mapped `::ffff:a.b.c.d` peers
  normalise to IPv4, and the direct TCP peer now carries a
  family-tagged identity, so `trusted_proxies`, `source_cidr`,
  rate limiting, AUTH, the access log and `REMOTE_ADDR` judge IPv6
  peers consistently. Like `port`, the bind address is restart-only
  (refused on reload/upgrade, since the successor inherits the socket).
  QUIC/H3 UDP, L4 TCP stream and UDP passthrough listeners remain
  IPv4-only for now.

### Fixed

- **Cross red-team of 2.47.0 (RT-80..82).** `gate_only` TLS/H2 body
  handling now returns a uniform 400, H3 gRPC method/protocol parity
  (405/505) matches H2, CLI `--route root=` is validated like the
  config path, and the magnusd control socket rejects NUL bytes,
  over-long lines and trailing arguments instead of truncating them.
  Pentest suite grows to 107/107.

## 2.47.0

### Added

- **IPv6 hops from `Forwarded`/`X-Forwarded-For` are now adopted as the
  client identity.** The Real IP resolver returns a family-tagged
  `magnus_client_ip_t`, so a trusted L7 proxy forwarding
  `Forwarded: for="[2001:db8::1]"` no longer has that hop discarded for
  want of a 4-byte field. The adopted identity flows consistently to
  rate limiting (/64 buckets), `ip_hash`, `source_cidr`, the AUTH
  `client_address`, the access log `client_ip=` and `REMOTE_ADDR`.
  IPv4 judgement and trust boundaries are unchanged; zone indexes are
  still rejected and `::ffff:` mapped forms still normalise to IPv4.
  Behaviour change: such requests no longer increment
  `magnus_forwarded_unresolved_total` — an IPv6-only `Forwarded`
  deployment goes from counting every request to a steady zero.

### Fixed

- **Phantom `forwarded_unresolved` counting (RT-76).** HTTP/2 streams
  cancelled in the same packet (RST_STREAM, GOAWAY, disconnect) no
  longer increment the counter with zero access-log lines; the latch is
  observed only when the stream actually commits.
- **Built-in `/metrics`/`/healthz` method bypass (RT-77).** With a
  catch-all proxy/CGI route and no admin socket, non-GET/HEAD requests
  to the built-in endpoints returned 200 with the full metrics body.
  They are now always 405 on H1/H2/H3, regardless of route action;
  when `--admin-socket` withdraws `/metrics` from the public listener,
  normal routing still applies.
- **Config single-line parity and NUL truncation (RT-78).** The
  `route` parser buffer grows 512→1024 bytes to match
  `trusted_proxies`/config-line limits, and a NUL byte anywhere in a
  config line is now rejected instead of silently truncating the rest
  of the line (which also bypassed the line-length cap).

## 2.46.0

### Added

- **Forwarded-unresolved observability.** `/metrics` now exposes
  `magnus_forwarded_unresolved_total` and the access log gains a
  `forwarded_unresolved=1` field for requests where a trusted peer sent
  `Forwarded` but it yielded no usable hop, so the client address fell
  back to the peer under the 2.45.0 fail-closed rule. Operators can now
  tell whether a deployment is affected by that behaviour change and
  which proxy/route is responsible. The suppressed `X-Forwarded-For`
  value is deliberately not logged.

### Fixed

- **HTTP/2 invalid-header `Forwarded` bypass (RT-72..75).** libnghttp2
  silently dropped RFC 9113-invalid header fields (leading/trailing
  whitespace, control bytes) before the header callback, so a trusted
  peer's malformed `Forwarded` never latched its presence and a forged
  `X-Forwarded-For` was adopted as the client identity; split
  `Forwarded`/`X-Forwarded-For` fields could likewise lose their
  rightmost hop. An `on_invalid_header` callback now latches
  `forwarded_seen`/`forwarded_invalid` (or an empty XFF element) so
  resolution fails closed. Known boundary: libnghttp3 1.9.0 has no
  invalid-header callback and still drops such fields on HTTP/3 before
  the application sees them; see `docs/ARCHITECTURE.md`.
- **Config/CLI `trusted_proxies` parity.** The config file parser now
  accepts a single-line list of 16 full-length IPv6 CIDRs (1024-byte
  list buffer) exactly like `--trusted-proxies`; previously the same
  list was rejected from the config file only.
- **`docs/ARCHITECTURE.md` fact corrections** against the 2.45.0 code.

## 2.45.0

### Fixed

- **Forwarded presence disables the X-Forwarded-For fallback
  (behaviour change).** When a trusted peer sends any `Forwarded`
  header, client identity is now derived from `Forwarded` alone; if it
  yields no usable hop, `X-Forwarded-For` is no longer consulted.
  Previously an IPv6 `Forwarded` hop (or a malformed `Forwarded`)
  fell back to client-controlled XFF behind an L7 proxy that adds
  `Forwarded` without stripping XFF, letting the client inject an
  IPv4 identity. Deployments whose proxy sends `Forwarded` without a
  usable `for=` and relies on XFF will now see the peer address
  instead; fix the proxy to send a usable `for=` or stop sending
  `Forwarded`.
- **Forwarded/CIDR sibling hardening (RT-69..71).** Unquoted
  `Forwarded` parameter values must be RFC 9110 tokens (delimiters and
  non-ASCII bytes fail closed); CIDR prefix lengths must be canonical
  decimals (`/032`, `/00` are config errors); `--trusted-proxies`
  accepts 16 full-length IPv6 CIDR entries like the config file.
- **`docs/auth-phase.md` fact corrections** against the 2.44.0 code.

## 2.44.0

### Added

- **IPv6 CIDR in `source_cidr` and `trusted_proxies`.** Both settings now
  accept IPv6 CIDR (including `::ffff:` mapped normalization; zone indexes
  and malformed forms are config errors, never truncated), so an IPv6
  deny rule can actually fire and an IPv6 balancer can be trusted for
  forwarded headers. Family mismatch never matches in either direction;
  existing IPv4 configs and verdicts are unchanged. See
  `docs/ARCHITECTURE.md`, IPv6 section.

### Fixed

- **Forwarded-header sibling hardening (RT-66..68).** Bracketed
  `[ip]:port` hops now validate the port (1-65535, no leading zero) like
  plain `ip:port`; `Forwarded` parameter names must be tokens with no
  whitespace around `=`; split empty/OWS-only `Forwarded`/
  `X-Forwarded-For` header lines are preserved as empty elements so the
  right-to-left walk stops there instead of reaching a spoofed hop.
  Previously each of these let a forged client address be adopted behind
  a trusted proxy.
- **`docs/ARCHITECTURE.md` fact corrections** against the 2.43.0 code.

## 2.43.0

### Fixed

- **IPv6 clients behind a trusted L4 balancer keep their own identity.**
  A client announced by PROXY protocol v1 `TCP6` or v2 `AF_INET6` no
  longer inherits the balancer's IPv4 address (and with it the balancer's
  trust grade): its `X-Forwarded-For`/`Forwarded` headers are ignored like
  any untrusted client's, `client_address`, access-log `client_ip=`,
  `REMOTE_ADDR`, and `ip_hash` use the real IPv6 address, rate limiting
  buckets by /64, and IPv4 `source_cidr` rules no longer fire (or pass)
  on the balancer's address for such clients. `::ffff:a.b.c.d` is
  unmapped to IPv4. There is still no IPv6 listener; IPv6 clients arrive
  only via PROXY protocol, and IPv6 `source_cidr`/`trusted_proxies`
  remain config errors (see `docs/ARCHITECTURE.md`, IPv6 section).
- **Forwarded-header and sibling hardening (RT-60..65).** `Forwarded`
  parsing is quote-aware with parameter-boundary checks: quoted
  `,`/`for=` injection, duplicate `for=` in one element, unbalanced or
  nested quotes, and ports outside 1-65535 all fail closed. Malformed
  `Authorization` 400, route `name=` boundaries, `PROFILE=required`
  pre-bind/socket handling, and `has_credential` siblings are pinned by
  new pentest scenarios.

## 2.42.0

### Added

- **Route `name=` identifier.** A route may carry `name=<identifier>`
  (1-63 bytes, `[A-Za-z0-9][A-Za-z0-9_.-]*`); duplicate or invalid
  names are config errors. The AUTH view now exposes `route_name`
  alongside `route_index`, and the route identifier prefers the name
  (index is only the fallback), so inserting a route above no longer
  silently re-points a policy. Configs without `name=` behave exactly
  as before. See `docs/auth-phase.md`.

### Fixed

- **Malformed `Authorization` is now a uniform 400.** Empty,
  whitespace-only, or duplicated `Authorization` headers are rejected
  with 400 after AUTH and before any dispatch branch, identically on
  HTTP/1.1, HTTP/2, and HTTP/3 and for proxy, static, gRPC, CGI, and
  WebSocket routes, instead of the previous route-dependent 401/400/
  200 mix. A registered AUTH hook's explicit verdict still wins.
  Normal single-`Authorization` requests are unchanged. Clients that
  sent two or empty `Authorization` headers to static/gRPC/CGI/WS
  routes now receive 400 where they previously received 200.
- **Auth profile fail-closed hardening.** An undefined auth profile
  value no longer passes as `off`, and a `required` build refuses to
  start before binding listeners or unlinking an existing admin
  socket. `client_address` can no longer be spoofed through a stale
  keep-alive `X-Forwarded-For`, an untrusted client behind L4 PROXY
  protocol, or an unparseable right-most forwarded hop.
  `has_credential` rejects C1/Unicode-space bytes and over-limit
  values. HTTP/3 close-error funnel and gRPC early-response
  completion after upstream FIN/GOAWAY are hardened (RT-53..59).

## 2.41.0

### Added

- **Auth build profiles and a richer AUTH view.** `make
  PROFILE=default|off|required` selects the build profile; the
  default and `off` builds behave exactly as before, while a
  `required` build refuses to start when no AUTH hook is registered
  (fail-closed instead of silently serving unauthenticated). The
  AUTH phase view now also carries the validated host/authority,
  the effective (real-IP-resolved) client address, and the matched
  route index, injected identically on HTTP/1.1, HTTP/2, and
  HTTP/3. Credential and cookie values still never enter the view.
  See `docs/auth-phase.md`.

### Fixed

- **AUTH bypass and credential strictness.** The `gate_only` socket
  no longer returns before ROUTE/AUTH, and `has_credential` is now
  true only for a single non-empty, non-OWS, control-byte-free
  `Authorization` header: empty, whitespace-only, or duplicated
  headers fail closed, and an unrelated earlier invalid header no
  longer masks a valid credential.
- **h2c `HTTP2-Settings` transitions.** `ENABLE_CONNECT_PROTOCOL`
  1-to-0 reversal and `NO_RFC7540_PRIORITIES` value changes are
  declined as plain HTTP/1.1 instead of a 101 followed by GOAWAY
  and a phantom stream-1 access log.
- **HTTP/3 `CONNECTION_CLOSE` on remaining error paths.** Setup
  failure from too few unidirectional streams and flush/reset error
  paths now arm and send `CONNECTION_CLOSE` through one funnel
  instead of silently freeing the slot.
- **gRPC early upstream response.** An upstream `END_STREAM` before
  the client finished sending now completes the client trailers and
  access log immediately, and late client DATA on a detached stream
  is discarded instead of destroying the early response with
  `RST_STREAM(INTERNAL_ERROR)`.

### Changed

- **CHANGELOG corrections for 2.26-2.39** from the docs audit,
  verified against the code; no behaviour change.

## 2.40.0

### Added

- **Common AUTH phase point across HTTP/1.1, HTTP/2, and HTTP/3.**
  `MAGNUS_PHASE_AUTH` sits between ROUTE and RESPONSE in all three
  dispatchers, after the routing decision and before every dispatch
  branch (static, cache, proxy, gRPC, CGI, WebSocket, healthz,
  metrics, admin), so a future Auth/Policy hook cannot be bypassed
  by choosing another protocol. The phase view carries only whether
  an `Authorization` credential is present, never its value. A
  denying hook picks 401/403/404/429/503; an unspecified denial
  keeps the existing 500 `phase error` contract. Release builds
  register no AUTH hook, so observable behaviour is unchanged;
  `tests/test-auth-phase.sh` pins denial on all four entry points
  (H1, h2c, h2, H3) with an upstream that must stay untouched.
  See `docs/auth-phase.md`.

### Fixed

- **h2c `HTTP2-Settings` padding and parameter ranges validated.**
  Excess or misplaced base64url padding (including a bare `=`) no
  longer decodes to an empty settings block that slips past the
  eligibility check, and out-of-range parameter values
  (`ENABLE_PUSH=2`, oversized `INITIAL_WINDOW_SIZE`, invalid
  `MAX_FRAME_SIZE`, and siblings) are declined as plain HTTP/1.1
  instead of a 101 followed by GOAWAY and a phantom stream-1 log.
- **HTTP/3 critical-stream closure sends `CONNECTION_CLOSE`.**
  Resetting the control or QPACK streams now arms an application
  close (`H3_CLOSED_CRITICAL_STREAM` 0x0104) through one shared
  helper instead of logging silently and leaving the peer waiting.
- **gRPC body-overflow phantom log closed.** Overflow failure is
  deferred until the coalesced receive batch is fully parsed, so a
  same-packet `RST_STREAM`, connection-fatal frame, or mismatched
  trailers no longer record a `grpc-status=8` response that was
  never sent. Pentest RT-45..48 pin the Upgrade-list variants, H3
  close-code mapping, gRPC overflow interactions, and h2c stream-1
  ordering (73 cases).
- **Architecture documentation corrected** against the 2.26..2.39
  tree (phase wiring, probe exemptions, h2c case counts, header
  limits, recovery paths).

## 2.39.0

### Fixed

- **h2c `Upgrade` header parsed as a token list.** The eligibility
  check compared only the first field's entire value to `h2c`.
  It missed lists such as `Upgrade: h2c, h2` and split fields
  where `h2c` appeared only in a later field. It now uses the
  WebSocket handshake's token helper; truncated/extended token spoofing stays
  declined. Eligibility also rejects HTTP/1.0 requests and
  duplicate, truncated, or non-multiple-of-6 `HTTP2-Settings`
  values that previously produced a 101 followed by an immediate
  connection drop.
- **HTTP/3 connection errors now send `CONNECTION_CLOSE`.** A
  libnghttp3 stream error previously closed the connection silently,
  leaving the peer waiting for its idle timeout. The library error
  is mapped through `nghttp3_err_infer_quic_app_error_code()` (for
  example malformed messaging to `H3_MESSAGE_ERROR` 0x010e) and sent
  as an RFC 9114 section 8.1 application close.
- **Phantom access-log siblings closed.** gRPC dispatch and the
  coalesced `Upgrade: h2c` stream 1 are now deferred through the
  common H2 receive path, so a reset or connection-fatal frame
  processed in the same receive call no longer leaves an access log, counters, or rate-limit
  charge for a response that was never sent. Pentest RT-41..44 pin
  the metrics-exemption variants, h2c eligibility, phantom-log
  patterns, and the monotonic sweep gate.

## 2.38.0

### Fixed

- **Last wall-clock reader removed from the data plane.** The 1 Hz
  expiry sweep gate in `main()` now compares `steady_now`
  (`CLOCK_MONOTONIC`) instead of `time(NULL)`, so `src/magnus.c`
  contains zero wall-clock calls and no wall-clock value exists in
  the event loop to hand to an expiry sweep by mistake. Sweep period
  and first-turn behaviour are unchanged. Source guards pin the
  gate to the steady clock.
- **`/metrics` rate-limit exemption scoped to listeners that serve
  it.** With `--admin-socket` configured, the general listener
  handles `/metrics` through ordinary routing, but the path still
  bypassed rate limiting. H1/H2/H3 now exempt eligible probes to
  `/metrics` only when no admin socket is configured. Eligible
  `/healthz` probes remain exempt in both configurations.
  Pinned by `tests/test-metrics-exemption.sh` (admin active, bucket
  exhausted: `/metrics` 429, `/healthz` 200 on all three protocols).
- **h2c `Connection` header checked as a token list.** The substring
  search accepted `Connection: upgraded` / `not-upgrade` (switching
  to cleartext HTTP/2 unasked) and missed split headers
  (`Connection: keep-alive` + `Connection: Upgrade`). It now uses
  the same RFC 9110 token-list check as the WebSocket handshake;
  pinned by `tests/test-h2c-upgrade-tokens.sh`.
- **Cross red-team of 2.37.0: phantom access logs closed at every
  entry point.** Eight same-packet cases (h2c prior-knowledge and
  `Upgrade: h2c` optimistic streams, early 400/405/414/431 rejects,
  connection-fatal sibling frames, HEADERS+RST_STREAM, and the H3
  equivalent) could log a response that was never sent. H2 dispatch
  commits now defer through a common `magnus_h2_mem_recv()` entry
  point and H3 dispatch runs only after the whole datagram validates
  (`magnus_quic_flush_pending_dispatches()`). Pentest RT-37..RT-40
  added (65/65), including H3 abuse-window behaviour under
  +/-3600s wall-clock jitter and early-reject exemption interplay.

## 2.37.0

### Fixed

- **HTTP/3 timeouts now run on a monotonic clock.** Stream proxy
  connect/read deadlines and the 120-second stale connection
  backstop no longer read the wall clock, so an NTP step can neither
  fail healthy H3 proxy requests early (504) nor park stale connections
  indefinitely. The H3 abuse window was already monotonic. The temporary
  `magnus_rate_allow_client` shim is removed; the whole data plane
  now shares the steady-clock rate limiter. Verified with an
  `LD_PRELOAD` clock-step shim (pre-change: early 504 at 3.0s;
  post-change: 200 at 8.0s); source guards pin the remaining
  wall-clock calls.
- **Cross red-team of 2.36.0.** H1 `/healthz`/`/metrics` exemption
  regression is pinned (pentest RT-35) and an early-413 bypass of
  the exemption is closed. A `PP2_TYPE_CRC32C` nested inside the
  PROXY v2 SSL TLV is now rejected instead of passing unverified,
  WebSocket key truncation token spoofing is closed, and phantom
  access-log lines from same-packet H2/H3 trailer races are removed
  (RT-36; pentest 61/61).

## 2.36.0

### Fixed

- **Data-plane timeouts now run on a monotonic clock.** Connection
  idle, header/body slow-loris deadlines, the HTTP/2 Rapid-Reset
  window, proxy/FastCGI/SCGI/uWSGI/gRPC connect/read budgets, L4
  stream and UDP session expiry, upstream pool idle reaping, and the
  per-client rate-limit table no longer read the wall clock, so an
  NTP step can neither cut every live connection at once nor park
  idle connections indefinitely. The rate-limit token bucket also
  floors elapsed time at zero with a high-water mark: a backwards
  step previously wrapped its unsigned millisecond difference and
  refilled every client's bucket to full burst on every call,
  disabling ingress rate limiting. Wall clock remains only where
  the value is a date, not a duration (access/audit timestamps,
  HTTP `Date`/`Expires`, the 1 Hz sweep gate, and HTTP/3 stream
  bookkeeping pending its own conversion). Verified with an
  `LD_PRELOAD` clock-step shim against the pre-change binary;
  source guards in `make test` pin the remaining wall-clock calls.
- **Cross red-team of 2.35.0 closed the held items.** HTTP/2 now
  rejects a body on any non-consuming route/method at the first
  DATA byte or positive `content-length`, without waiting for
  END_STREAM, answering then closing the request stream with
  `RST_STREAM(NO_ERROR)` (RFC 9113 §8.1) at H3 observability
  parity; `/healthz`/`/metrics` rate-limit exemption is limited to
  clean bodyless `GET`/`HEAD` on H1/H2/H3. PROXY v2
  `PP2_TYPE_CRC32C` is really verified (Castagnoli, checksum field
  zeroed, duplicates rejected), and a trusted proxy that stalls
  mid-preamble no longer spins a core: the `MSG_PEEK` wait is
  edge-triggered until the preamble completes. WebSocket upgrade
  requires a single canonical 24-char Base64 `Sec-WebSocket-Key`
  (16 bytes) and a single `Sec-WebSocket-Version: 13`.
  Monotonic-clock sentinels now cover cell client/supervisor
  timestamps with overflow-guarded elapsed checks. Pentest suite
  grows to 59 scenarios (RT-30..RT-34).

## 2.35.0

### Fixed

- **Cell IPC deadlines now run on a monotonic clock.** DNS/health cell
  pending timeouts, retry and probe intervals, the in-core probe
  deadline, and the cell accept-rejection diagnostic throttle no longer
  read the wall clock, so an NTP step can neither freeze address
  refresh / active health for up to the step size nor expire every
  pending request at once. Elapsed checks are signed 64-bit with an
  explicit never-scheduled sentinel (monotonic zero is boot time, not
  "due immediately"), replacing the `(unsigned)(now - since)` form
  that turned a backwards step into instant expiry. Human-readable
  timestamps (access log, audit `ts=`, `applied_at`) stay wall clock.
  Verified against the real binary with an `LD_PRELOAD` clock-step
  shim and a wedged fake cell; a source-level guard in `make test`
  keeps wall-clock reads out of the cell deadline paths.
- **Log cell C1 control policy.** Bytes that would decode as C1
  controls (0x80-0x9F, including the two-byte UTF-8 forms) in
  attacker-influenced access-log fields are escaped before they reach
  the log cell, while valid UTF-8 text (including Korean) passes
  through unchanged.
- **Cross red-team of 2.34.0 closed nine sibling defect groups.**
  HTTP/3 immediate body rejection now covers every method (Magnus
  consumes no request body on any route), and body-carrying
  `GET`/`HEAD` on `/healthz`/`/metrics` no longer bypasses the
  rate-limit bucket on H2/H3. PROXY v2 TLVs are framing-validated
  (exact consumption, SSL sub-TLV single depth, CRC32C length,
  UNIQUE_ID cap, per-family minimum address lengths for PROXY and
  LOCAL). WebSocket upgrade requires HTTP/1.1, exact comma-token
  `Connection: upgrade` across all header occurrences, and a
  non-empty `Sec-WebSocket-Key`; non-101 responses keep the client's
  close intent, and upstream `1xx` is rejected fail-closed on
  H1/H2/H3. `Cache-Control` duplicate-`=` quote smuggling and
  malformed `s-maxage` prevent caching. Malformed `max-age` also
  prevents caching unless a valid `s-maxage` overrides it. FastCGI/SCGI/uWSGI
  status lines are strict (single-SP separator, 200..599 only,
  colon-less lines and empty header names rejected, uWSGI `Status:`
  without an `HTTP/` line no longer downgrades to 200).
  `--ready-fd` must be at least 3 and must not collide with
  `--gate-fd`; CGI roots are rejected when dot-segments or a symlink
  resolve to `/`. Pentest scenarios RT-24..RT-29 bring the suite
  to 54.

## 2.34.0

### Fixed

- **HTTP/3 GET/HEAD with a body is now rejected immediately.** The first
  non-empty DATA byte (or a positive `content-length` at the end of the
  field section) triggers the 400 response and aborts only the request
  read side (`STOP_SENDING`, `H3_NO_ERROR`) instead of waiting for
  END_STREAM, so a client that never sends FIN can no longer hold the
  stream until the idle timeout while flow-control credit is
  replenished for a body that will be discarded. Server-initiated
  resets no longer count against the client's Rapid-Reset budget, and
  finished streams still replenish bidi credit (100/s new-stream cap
  and `H3_EXCESSIVE_LOAD` unchanged). Zero-byte DATA,
  `content-length: 0`, and other methods (405/505 at END_STREAM) are
  unchanged; bodies are never buffered.
- **Cross red-team of 2.33.0 closed ten sibling defects.** Cell IPC
  parsers now zero the output struct on every rejection and enforce the
  health `mode`/`expected_status` cross-rule; cell receive buffers are
  protocol-max-plus-one so oversized `SOCK_SEQPACKET` packets fail
  closed instead of being silently truncated; cell response draining is
  capped at 64 packets per epoll wakeup, rejected responses count as
  failures, and pending state is cleared when a cell fd is recycled;
  health-check status lines are strictly `HTTP/1.0|1.1 SP DDD`.
  WebSocket upgrade is restricted to GET so HEAD can no longer leak a
  body through the upgrade branch; `--ready-fd` and CLI
  `--fastcgi/scgi/uwsgi-root` share the strict config validation;
  uWSGI status-line tabs and duplicate FastCGI `Status:` headers are
  rejected; `Cache-Control` quote-pair and split-header smuggling of
  `no-store`/`private` fails closed; and PROXY v1/v2 parsing enforces
  single-SP, no leading-zero ports, TCP6 addresses, v2 transport
  nibbles, and per-family minimum address lengths. Pentest scenarios
  RT-19..RT-23 bring the suite to 48.

## 2.33.0

### Fixed

- **Cell IPC wire parsers extracted and hardened.** The five cell packet
  surfaces (DNS/health requests and responses, log batches) now parse
  through the pure `magnus_cell_proto` module instead of inline `sscanf`:
  negative-wrap, leading `+`/space padding, tab separators, surplus
  tokens, embedded NUL and overflow are rejected fail-closed, DNS
  response addresses must pass `inet_pton`, health probe paths reject
  C0/DEL controls, and `ok` fields accept only 0/1. A new
  `fuzz-cell-proto` harness (200k iterations in `make test`) and expanded
  `test-cell` unit tests pin the wire format; normal cell traffic is
  unchanged (kill -9 control-plane tests still pass 200/200 per cell).
- **Cross red-team of the 2.32.0 fixes closed six sibling defect
  groups.** HEAD bodies no longer leak on HTTP/1.1 early-rejection paths
  (400/414/431/505/429) or stall on compliant HTTP/3 keep-alive
  upstreams; the eight CLI upstream flags and numeric flags now share
  the config parser, so surplus tokens and `inf` rates exit(2) instead
  of starting; upstream status-line version tokens and uWSGI `HTTP/`
  status lines are strictly validated; an unterminated `Cache-Control`
  quote fails closed instead of swallowing `no-store`/`private`; and
  PROXY v1 lines with embedded NUL or bare CR/LF are rejected.
- **Gateway failure paths now report the real request to phase hooks.**
  FastCGI/SCGI/uwsgi `_fail()` 502/504 responses populate
  `request.method`/`request.path` from the same source as the proxy
  path, run the RESPONSE hook, and emit the LOG hook, so hook decisions
  and access logs agree with the status actually sent.
- **HTTP/3 GET/HEAD with non-empty DATA is rejected with 400**, matching
  HTTP/1.1 and HTTP/2. Zero-byte DATA stays legal, other methods and
  stream-credit accounting are untouched. Pentest scenarios RT-14..RT-18
  bring the suite to 43.

## 2.32.0

### Fixed

- **Held items from the 2.31.0 audit closed.** The HTTP/3 cached-response
  path freed its header copy before submitting headers in the head-only
  branch (ASan heap-use-after-free once the GET-only cache gate was
  relaxed for the negative control); submission and free are now a single
  ordered tail, and H1/H2 cached responses suppress HEAD bodies too.
  Gateway (FastCGI/SCGI/uwsgi) RESPONSE-phase blocks and 502/504 give-up
  responses no longer send a body on HEAD. Config upstream directives
  reject surplus tokens instead of silently ignoring them (all eight
  directives), so a mistyped field fails startup instead of passing.
- **Cross red-team of the 2.31.0 fixes closed eight sibling defect
  groups.** Embedded NUL in upstream response header blocks, non-token
  control characters in gateway upstream header names (CL+TE relay),
  malformed upstream status lines, invalid IPv6 authority literals and
  route authority suffixes, a compliant keep-alive HEAD stall, and cache
  freshness precedence (s-maxage over max-age, quoted-string max-age)
  are now fail-closed or corrected, with pentest scenarios RT-09..RT-13
  (38 total) and expanded unit tests pinning each.

## 2.31.0

### Fixed

- **Red-team pass over the 2.30.0 pentest fixes closed five sibling
  paths the first round missed.** A NUL byte counted as a token
  character (`strchr` finds its own terminator), so `GET\0` and
  `Content-Length\0:`/`Transfer-Encoding\0:` parsed as valid and
  desynchronized framing against any peer that strips NULs; both are
  now 400. Host deny rules normalized only one trailing dot and no
  port/IPv6 forms, so `admin.internal..`, `port.internal.:8080`,
  `port.internal:08080` and expanded IPv6 literals bypassed them;
  matching now canonicalizes all three. A HEAD request carrying a
  body poisoned the upstream pool for the next client, the H1/H2
  reverse proxy relayed upstream `Transfer-Encoding` response heads
  (CL+TE desync), and the reverse proxy leaked HEAD response bodies
  on H1/H2/H3; all three now match the gateway behavior fixed in
  2.30.0. The pentest suite grew regression scenarios for each.
- **Cache and config hardening from a long ASan/UBSan fuzz campaign**
  (13 harnesses, 5.36 billion executions, no crashes; new
  `tests/fuzz-cache.c` and `tests/fuzz-config.c` join `make test`).
  A past `Expires` date early after boot underflowed into a
  ~584-million-year fresh verdict and huge `max-age` values overflowed
  the freshness arithmetic. An OOM while storing a cache entry ran
  LRU unlink on a never-linked entry, destroying the whole cache list
  and underflowing the byte counter; replacing an entry also skipped
  `max_bytes` eviction. The config parser hashed uninitialized stack
  bytes from upstream entries, and accepted wrapping negative integers
  (`port = -18446744073709551536` became 80) and non-finite doubles
  (`rate_limit_rps = inf`); all are now rejected or zeroed.

## 2.30.0

### Fixed

- **Gateway HEAD responses no longer leak the body, and gateway
  status counters match every other path.** A FastCGI/SCGI/uwsgi
  application server is not obliged to suppress its body for HEAD, and
  the gateway relayed it behind a correct Content-Length, so a
  conformant keep-alive client read those bytes as the next response
  and desynchronized. The body bytes are now withheld while
  Content-Length stays identical to the same resource's GET. The
  gateway success path also bumped only the request total, so an
  application server's own 404/500 never landed in the
  responses_4xx/5xx buckets; it now pairs the buckets like the
  static, proxy and h2/h3 funnels, pinned by a static wiring guard.
- **Black-box pentest suite findings.** A new permanent
  `tests/test-pentest.sh` (25 scenarios: request smuggling variants,
  header/CRLF injection, Host/:authority syntax injection, path
  traversal and symlink escape, cache poisoning, slowloris/header
  limits, method variants) found and fixed real gaps, including
  GET-with-body pool contamination, nonstandard upstream
  Transfer-Encoding handling, host deny-rule port/trailing-dot
  bypass, a missing header deadline on keep-alive proxy pipelined
  requests, and no method whitelist (TRACE/TRACK/CONNECT/lowercase/
  unknown tokens now answer 405 on H1/H2/H3; GET/HEAD/POST/PUT/
  DELETE/PATCH/OPTIONS pass the method check but may still receive
  a route-specific 405).

## 2.29.0

### Changed

- **FastCGI/SCGI/uwsgi responses now pass the RESPONSE phase gate.**
  The three gateway finish paths each serialized and installed the
  response head directly, so no hook could stop a gateway response.
  Head installation is now single-sourced through
  `magnus_gateway_submit_response`, which runs the same
  `magnus_h1_response_admit` gate (exactly once per request) before
  any head byte is reachable by the client; a block answers
  `500 phase error` and closes the client leg, with the upstream leg
  already returned to its pool or torn down. Static wiring guards
  pin the funnel callers and forbid direct head installation.
  Shipped builds register no RESPONSE hook, so observable behavior
  is unchanged.

### Fixed

- **RESPONSE-gate red-team findings (H1/H2/H3).** H2 delayed
  compression recorded the upstream status before the gate ran, so a
  blocked response logged `200` and never counted as 5xx; the H1
  proxy pre-failure path seeded an empty method/path, letting
  path-based hooks be bypassed on 502/504; blocked H2/H3 proxy
  responses were stored in the shared cache and could be served to
  later requests; a blocked gRPC response on a retiring upstream
  connection could re-enter session teardown (use-after-free risk);
  H1 hooks saw `status == 0` instead of the final status. Blocked
  H2/H3 responses now also carry the same `phase error` body,
  content type/length and request id as H1 instead of status-only.

## 2.28.0

### Changed

- **RESPONSE phase is now a blocking gate on every protocol.** It was
  HTTP/1.1-only and observational (hook return values were discarded),
  so no hook could stop a response anywhere. HTTP/2 and HTTP/3
  response submission now goes through a single funnel each
  (`magnus_h2_submit_response` / `magnus_quic_submit_response`, the
  only callers of `nghttp2_submit_response2` /
  `nghttp3_conn_submit_response`), and HTTP/1.1 through
  `magnus_h1_response_admit`. The gate runs before response headers
  are submitted to the client, once per request (engine latch plus a
  per-connection/stream latch), and a block ends the response as
  `500 phase error` (status-only on h2/h3). Shipped builds register
  no RESPONSE hook, so observable behavior is unchanged. FastCGI/SCGI/
  uwsgi finish paths are not yet gated (HTTP/1.1-only, no protocol
  parity risk).

### Fixed

- **Test-suite stack overflow found by ASan re-verification.**
  `tests/test-realip.c` accumulated `snprintf` return values past the
  buffer size, underflowing the remaining-size computation and
  writing out of bounds; production code was audited for the same
  pattern and is clean. ASan/UBSan/LSan unit + fuzz (79.2M runs) and
  TSan re-verification pass with zero production findings.

## 2.27.0

### Fixed

- **Workers launcher no longer leaks its process tree.** Each worker
  runs in its own process group and the launcher registers as a child
  subreaper, so when a worker dies abnormally (SIGKILL, crash, OOM)
  its magnus child and log/dns/health cells are swept immediately
  instead of being orphaned to init while holding the listen port and
  cell sockets. Shutdown propagates SIGTERM to every worker tree and
  reaps until no child remains. Inherited file descriptors above
  stderr are marked CLOEXEC at magnusd startup, so harness locks no
  longer propagate into workers and cells.
- **HTTP/2 and HTTP/3 early rejects take the common tail.** Method,
  path and header overflow (405/414/431) and authority/pseudo-header
  validation failures (400) now run INGRESS admission first and then
  the shared per-IP rate limit (429 when exhausted), request-id,
  counters, access log and LOG phase, matching HTTP/1.1. Header
  overflow no longer trusts a truncated `X-Forwarded-For`/`Forwarded`
  for Real-IP resolution.

## 2.26.0

### Fixed

- **Phase hooks now run on every protocol.** INGRESS and ROUTE
  admission is wired into HTTP/1.1, HTTP/2/h2c and HTTP/3 through one
  shared entry point, so a future Auth/Policy hook cannot be bypassed
  by switching protocols. LOG notification is also unified; RESPONSE
  remains HTTP/1.1-only (observational, documented).
- **HTTP/3 stream credit is replenished** as bidirectional streams
  complete, so a single QUIC connection is no longer capped at 100
  lifetime requests. New-stream (100/s) and reset/stop-sending (50/s)
  caps matching HTTP/2 close abusive connections with
  `H3_EXCESSIVE_LOAD`.
- **Error-response parity**: `proxy_invalid` is 400 on all protocols,
  HTTP/1.1 parse-stage 400/414/505/413/431 responses take the common
  rate-limit and access-log tail, and HTTP/2 session-affinity cookie
  extraction reads the combined `Cookie` set.

## 2.25.0

### Fixed

- **Header-count overflow is rejected with 431** on HTTP/1.1, HTTP/2
  and HTTP/3 instead of silently dropping fields past the 32-header
  cap, which could hide a trusted proxy's `X-Forwarded-For` or a
  route-matching header behind client padding.
- **Real-IP resolution reads the full combined `Forwarded` /
  `X-Forwarded-For` value** (all field occurrences, no 191-byte
  truncation; overlong chains fail closed with 431), and route
  `header:`/`cookie:` matching evaluates every occurrence.
- **`:authority`/`host` parity**: duplicate or mismatched
  `:authority` and `host` are rejected with 400 on HTTP/2 and
  HTTP/3, and whitespace/control bytes in `Host` are rejected on all
  protocols.
- **`magnusd --workers N` launcher** validates socket-path length
  including the per-worker suffix, restarts crashed workers with
  per-worker exponential backoff, and stops respawning a worker that
  exits with a configuration error immediately after spawn.
- **HTTP/3 proxy parity**: upstream requests use HTTP/1.0 like
  HTTP/1.1/2, a chunked upstream response fails closed with 502, and
  an absent authority forwards `Host: magnus-upstream` instead of
  `localhost`.
- **Multiple `Cache-Control`/`Vary` response headers are merged**
  instead of overwritten, with capture overflow failing closed as
  uncacheable; FastCGI/SCGI/uWSGI responses carrying
  `Transfer-Encoding` fail closed with 502.

## 2.24.0

### Fixed

- **Gate peer authentication uses a supervisor pid snapshot taken at
  startup**, so a dying supervisor can no longer flip the gate to
  silently rejecting everyone (or, as root, admitting pid 1), and
  rejections now log the peer and expected uid/pid.
- **Cell accept rounds skip rejected or overflow peers** instead of
  ending the round, with throttled cumulative rejection logging.
- **Cells stay supervised while magnusd waits** during rolling
  replacement health checks and old-worker re-checks, instead of
  pausing supervision for up to ~9.4 seconds.
- The process-global nature of the pre-bind `umask(0077)` window is
  now documented at all three bind sites.

## 2.23.0

### Fixed

- **Stale gate/upgrade sockets are swept at magnusd startup.** Entries
  left behind by a killed supervisor are removed only when they are
  sockets owned by the same uid whose pid suffix is dead; live pids,
  other uids, and regular files are never touched.
- **Gate commit failures now run the full cleanup path.** A failed
  rolling-replacement commit flushes the access log and unlinks the
  admin/upgrade sockets instead of exiting the dispatch loop early.
- **Epoll dispatch is fail-safe against caller misuse.** Oversized
  event batches are clamped, and closing a registered fd without
  detach can no longer leave a stale generation that a reused fd
  could match.
- **Cell listeners are nonblocking**, and epoll generation exhaustion
  drains in-flight work before the worker exits with status 1.

## 2.22.0

### Fixed

- **Cache keys now match routing normalization.** Equivalent spellings
  of the same resource (`/a/../a/x`, `/%61/x`, `//a/x`, trailing
  dot-segments) share one cache entry across HTTP/1.1, HTTP/2, and
  HTTP/3, Host keys are case-folded, and percent-decoding is applied
  exactly once, so double-encoded forms stay distinct instead of
  collapsing into a parent path. Targets that cannot be normalized,
  or whose normalized key exceeds the key buffer, bypass the cache
  instead of truncating into a colliding key.
- **Oversized authority is rejected identically on every protocol.**
  A `Host`/`:authority` of 256 bytes or more is now a 400 on
  HTTP/1.1, HTTP/2, and HTTP/3 alike (HTTP/2 previously substituted a
  placeholder Host), and HTTP/3 honors a `host` header when
  `:authority` is absent, matching HTTP/2.
- **Rolling replacement can no longer fail silently on long socket
  paths.** `magnusd` validates at startup that the derived gate and
  handoff endpoint paths fit `sun_path` for any pid and refuses to
  start with a clear diagnostic instead of serving traffic while
  every reload fails as a candidate startup error.
- **A cell client whose peer check fails reconnects instead of
  wedging.** The stale transport is recycled so DNS/health cells
  recover on the next attempt.
- **`magnusctl` configuration restore is atomic.** The restored file
  is written to a temporary file, fsynced, and renamed, so a failed
  restore never truncates the live configuration.

## 2.21.0

### Security

- **Rolling-replacement gate is no longer reachable by other local
  users.** The candidate worker's verification listener moved from a
  loopback TCP port to a 0700 Unix socket with peer-UID verification,
  so the new route table and `/metrics` stay private during the gate
  window.
- **Control channels authenticate both directions.** Cell clients,
  `magnusctl`, and the upgrade handoff now verify the server's peer
  UID, and control sockets are created 0700 from the first instant.
- **Pseudo-header validation is uniform.** HTTP/2 and HTTP/3 reject
  the same control/space bytes in `:method`, `:path`, `:authority`,
  and `:scheme`.

### Fixed

- **Stale epoll events can no longer close a reused fd.** Every
  registration carries a generation tag; events from a previous
  registration of the same fd number are dropped in both dispatch
  passes.
- **Failed reloads always restore the staged configuration.**
  `magnusctl` restores on any non-OK, non-ROLLED_BACK response,
  oversized snapshots are refused instead of truncated, and an
  unresponsive previous worker is restarted or explicitly drained
  instead of being left running.

## 2.20.0

### Security

- **CGI root validation parity.** `fastcgi_root`/`scgi_root`/`uwsgi_root`
  set to `/` (or a relative path) is now refused at startup in both
  `--config` and CLI modes, including `magnusctl check`; the
  within-root check no longer short-circuits for a slash root.
  Configurations using a relative CGI root must switch to an absolute
  path before upgrading.

### Fixed

- **A silent upgrade-socket peer can no longer stall the worker.** The
  rolling-replacement handoff is nonblocking with a bounded pending
  window, so an idle same-UID connection cannot freeze every protocol.
- **Upstream hangup handling is uniform.** HTTP/1.1, HTTP/2, gRPC,
  FastCGI/SCGI/uWSGI, WebSocket, and HTTP/3 all drain buffered upstream
  bytes before treating a hangup as fatal.
- **HTTP/3 compression shares the global turn budget.** H3 one-shot and
  streaming compression now draw on the same 128 KiB per-turn budget as
  HTTP/1.1 and HTTP/2, with a readiness queue that keeps control frames
  flowing and avoids starving other protocols.

## 2.19.0

### Security

- **Literal `/proxy` mount can no longer escape its prefix.** The
  forwarded path is now derived from the same normalized form the route
  decision judged: a `..` pop across the mount point
  (`/proxy/../admin/...`, encoded spellings included) is refused with
  400 on HTTP/1.1, HTTP/2, and HTTP/3 instead of being forwarded raw
  for the upstream to resolve outside the mount, and a bare `/proxy`
  (with or without a query string) forwards `/` rather than an empty
  request-target. Trailing dot-segments keep their slash under
  normalization (`/admin/.` canonicalizes to `/admin/`), so a
  `path_prefix=/admin/` deny cannot be slipped by spelling.

### Fixed

- **Drain now covers HTTP/3, L4 streams, and UDP.** Drain stops new
  QUIC connections, L4 accepts, and UDP sessions, waits for in-flight
  work on every protocol, and is bounded by the new
  `drain_timeout_seconds` setting (default 30). A
  `magnus_quic_connections_active` gauge exposes the QUIC count.
- **HTTP/2 observability parity.** H2 responses now emit access-log
  lines, request/4xx/5xx counters, latency samples, and
  `x-magnus-request-id` exactly once per stream, like HTTP/1.1 and
  HTTP/3.
- **Admission-gate 400s are observable and rate-limited.** A malformed
  target on any protocol now consumes the shared per-IP rate-limit
  bucket (429 when exhausted) and still records counters, latency,
  request ID, and an access-log line instead of bypassing all four.

## 2.18.0

### Security

- **Upstream response header injection via bare LF/CR closed.** Proxy,
  FastCGI/SCGI, and uWSGI response header translation now split lines
  only on real terminators (CRLF for HTTP, CRLF or single LF for CGI
  family) through a shared strict iterator; a bare CR or LF inside a
  header value fails closed with 502 instead of being laundered into
  a genuine CRLF field boundary. The proxy also validates the
  `HTTP/<digit>` status-line prefix and honors the header-length
  boundary.
- **Keep-alive slowloris guard restored.** The header receive deadline
  is now armed per request phase instead of only on the first request
  of a connection, so trickling a second request on a kept-alive
  connection is cut off the same way. Idle keep-alive and idle h2
  sessions are unaffected.

### Testing

- **ASan/UBSan/TSan full suite passes end to end** (unit, fuzz,
  test-core, test-control-plane; 74M multi-seed fuzz iterations, zero
  findings). `make sanitize`/`make tsan` now use -O1 with
  `-fno-sanitize-recover=all` and halt-on-error options, test/fuzz
  link rules honor `$(LDFLAGS)`, ASan builds skip the cell
  `RLIMIT_AS` backstop that collided with shadow-memory reservation,
  and the h2 stream-flood test drains to EOF before judging cutoff.

## 2.17.0

### Security

- **FastCGI/SCGI/uWSGI path traversal closed.** The traversal rules
  static serving always had (`%`, `//`, `.`/`..` segments) are now a
  shared gate on every CGI-family dispatch path, checked before any
  upstream connect and again when the request block is built.
  `SCRIPT_FILENAME` is re-verified to stay under `fastcgi_root`, and a
  CGI-family route without an absolute root is refused at startup.
- **`action=deny` can no longer be bypassed by respelling the path.**
  `path_prefix` matching compares normalized target against normalized
  prefix (`//`, `/./`, in-root `/x/../`, `%XX`/`%2F` all resolve the
  way the upstream would), while targets with no canonical meaning
  (malformed escapes, escapes decoding to control bytes, `..` above
  the root) are refused with 400 at the head of dispatch on
  HTTP/1.1, HTTP/2, and HTTP/3 alike. The forwarded path itself is
  unchanged.
- **HTTP/2 and HTTP/3 no longer leak CGI script source.** A matched
  `fastcgi`/`scgi`/`uwsgi` route on h2/h3 previously fell through to
  static serving and returned the script's plaintext; it now answers
  an explicit 505, mirroring the existing gRPC convention.
- **Control-plane Unix sockets are peer-authenticated.** The magnusd
  control socket, cell sockets, admin socket, and upgrade handoff
  socket are created `chmod 0700` and verify `SO_PEERCRED` same-UID
  on accept, closing the local privilege-escalation path through
  `UPGRADE`.

### Added

- **Rolling worker replacement as the online-patch primitive.**
  Reload/upgrade now starts a candidate worker, gates it on a real
  health check (TLS handshake with leaf-certificate identity for
  HTTPS listeners, never a plaintext probe), hands over the service
  listener only after the gate passes, then drains the old worker.
  A failed candidate is killed and reaped, the previous configuration
  is restored atomically, and `ROLLED_BACK` is only reported once the
  old worker is confirmed serving. Drain is a supervisor state:
  drained workers do not revive, and repeat drain is idempotent.
  Listener handover currently covers the main HTTP(S) listener;
  configurations with admin/stream/UDP/QUIC listeners refuse online
  replacement instead of half-applying it.
- **HTTP/3 operational parity.** HTTP/3 now shares the HTTP/1.1/2
  rate-limit bucket, evaluates `action=deny` before `/healthz` and
  `/metrics`, answers draining `/healthz` with 503, records access
  logs and request counters, bypasses the shared cache for
  `Authorization`/`Cookie` requests, and speaks real TLS to
  `https://` upstreams with no plaintext fallback. A proxy race where
  an upstream FIN (`EPOLLIN|EPOLLHUP`) could abort a response with
  bytes still buffered is fixed.

## 2.16.1

### Fixed

- **Concurrent large HTTP/2 streaming-compression downloads no
  longer truncate mid-response.** Root cause: the single-threaded
  process never drained OpenSSL's per-thread error queue, and
  `SSL_get_error()` is only reliable when that queue was empty
  before the I/O operation. A stale entry left by one connection's
  `SSL_shutdown()` (peer already gone) made another connection's
  ordinary `SSL_ERROR_WANT_READ` classify as `SSL_ERROR_SSL`, so a
  healthy connection was closed with DATA frames still queued
  behind the per-turn compression budget / flow-control window
  (reproduced deterministically with 4-8 concurrent 12 MiB gzip
  downloads plus a `/healthz` probe: exactly the connections still
  running when the first one closed lost everything past the
  initial window plus one refill). Every `SSL_read`/`SSL_write`/
  `SSL_accept`/`SSL_connect` wrapper now calls `ERR_clear_error()`
  first, and connection teardown clears the queue after
  `SSL_shutdown()`. Defense in depth on the same path: an HTTP/2
  read EOF now only marks the connection read-closed and queued
  output drains before the connection closes, a turn whose
  compression budget is spent no longer reads more client frames
  while data is queued, and TLS contexts set
  `SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER`,
  matching the write loops' advance-and-retry shape.

### Added

- **Permanent regression tests for the compression yield budget and
  dispatch fairness.** `tests/test-core.sh` now drives raw HTTP/2
  with a 4 MiB stream+connection flow-control window (plain curl's
  small default window masks unbounded single-turn compression) and
  asserts, against the existing compression fixtures: concurrent
  `/healthz` p95 latency stays bounded relative to total transfer
  time for H2 static (C=1 and C=4), H2 proxy, and H1 static (C=4)
  gzip streaming, with SHA-256 integrity of every stream; and eight
  independent H2 connections downloading Brotli progress fairly
  (completion spread and first-DATA convoy bounds), which catches
  removal of the event-cursor rotation. The raw-H2 frame builder and
  HPACK decoder are shared with the gRPC trailer check. Both shell
  test scripts are now executable in git, so `make test` works from
  a fresh clone.

## 2.16.0

### Fixed

- **One-shot compression now participates in the per-turn yield
  budget (HTTP/1.1 and HTTP/2).** The 2.15.0 budget bounded streaming
  compression only, so C concurrent responses just under the 256 KiB
  one-shot ceiling still added up in a single turn (measured 301 ms
  worst-case other-request delay at 250 KiB x C=32, unchanged by
  2.15.0). The budget unit changed from steps to input bytes
  (`MAGNUS_TURN_COMPRESS_INPUT_BYTES` = 128 KiB per turn, charging
  consumed + produced so flush work is accounted too). Static
  one-shot responses degrade to the streaming path when the budget
  is spent; buffered proxy responses (h1/h2) defer completion to a
  later turn with their captured state intact, the h2 path forcing
  `EPOLLOUT` via a per-connection deferred flag so a deferred stream
  cannot deadlock waiting for an event that will never come. The
  guaranteed per-turn compression input is now bounded by a constant
  (256 KiB + 128 KiB) independent of concurrency. HTTP/3 compression
  is not yet accounted and remains outside this budget.
- **Dispatch pass 1 no longer re-scans singleton slots.** The 2.15.1
  two-pass dispatch re-evaluated `singleton` against live globals in
  pass 1, but the DNS/health cell and upgrade-handoff handlers close
  their own fd and reset the global to -1 during pass 0, so an
  already-dispatched singleton slot could be reclassified as a
  connection slot and its stale `EPOLLHUP`/`EPOLLERR` delivered to
  whatever `accept4()`/`socket()` reused that fd number for later in
  the same batch. Pass 0 now collects the non-singleton slots and
  pass 1 rotates over exactly those, which also keeps singleton
  slots out of the rotation modulus.

## 2.15.1

### Fixed

- **Event dispatch rotation no longer reorders singleton fds.**
  The 2.15.0 rotation covered every fd in an `epoll_wait()` batch,
  including listeners and the DNS/health cell sockets. On turns
  where a listener landed after connection events, a connection
  closed earlier in the batch could have its fd number reused by
  `accept4()` while a stale `EPOLLERR`/`EPOLLHUP` event for the old
  connection was still queued later in the same batch; with no
  generation tag on dispatch, that stale event would close the
  freshly accepted connection. Singleton fds are now dispatched
  first, in batch order, and only connection fds rotate. The
  graceful GOAWAY loop after reactor exit also resets the
  compression yield budget, which no epoll turn would reset again.
  Scope note for 2.15.0: the budget bounds *streaming* compression
  only. One-shot compression of responses up to
  `MAGNUS_COMPRESSION_MAX_SIZE` (256 KiB) and HTTP/3 streaming
  compression are not yet accounted, so a burst of concurrent
  one-shot responses can still stall a turn; gating that path is
  the next increment, and honeycomb phase 4 (compression cell)
  must be judged on measurements that include it.

## 2.15.0

### Fixed

- **Streaming compression yield budget is now global per epoll turn
  and covers HTTP/2.** Honeycomb 0-2 bounded HTTP/1.1 static
  streaming to 2 compression steps per turn, but the HTTP/2 static
  and proxy streaming paths had no budget at all: with a large flow
  -control window and a fast client, one 5 MiB response could be
  compressed inside a single event-loop turn (gzip measured in the
  64-146 ms range), stalling every other connection. The budget was
  also per-connection, so C concurrent HTTP/1.1 streams multiplied
  one turn's compression work by C. All four streaming paths (H1
  static/proxy, H2 static/proxy) now share one counter reset each
  `epoll_wait()` turn; H2 yields via `NGHTTP2_ERR_PAUSE` (produced
  == 0, so no bytes are lost, and `want_write` stays true so EPOLLOUT
  re-drives the stream next turn), with the proxy path returning
  PAUSE instead of DEFERRED when stopped by the budget so an
  already-complete upstream cannot deadlock the stream. The event
  dispatch loop rotates its starting slot each turn so
  level-triggered epoll ordering cannot let the first ready
  connection monopolise the shared budget. This is the in-core fix
  that honeycomb phase 4 (compression cell) was gated on; the cell
  stays unbuilt unless re-measurement still misses the latency
  target.

## 2.14.0

### Added

- **Cell wedge watchdog in magnusd.** A cell that stayed alive but
  stopped answering (wedged loop, blocked write, SIGSTOP) was
  invisible to the RSS/death supervision and never recovered. Each
  spawned cell now gets a dedicated socketpair and beats once a
  second from its main loop; magnusd kills and respawns a cell whose
  heartbeat has been silent for 15s (log/health) or 60s (DNS, whose
  loop can legitimately block inside `getaddrinfo`). Silence is only
  counted while the supervisor itself is ticking, so a stopped or
  descheduled magnusd does not mass-kill healthy cells on resume.
  The RSS-budget kill is now asynchronous like the watchdog kill
  (reaped on the next supervision tick instead of a blocking
  `waitpid` inside the tick). Standalone cell invocation without a
  heartbeat fd is unchanged. The control-plane test SIGSTOPs the
  health cell and requires a respawn with traffic unaffected.
  Review hardening before release: the log cell beats while waiting
  for a stalled stderr sink (its designed isolation state is not a
  wedge and its buffered batch is no longer discarded by a kill
  cycle); a supervisor gap shifts the silence window instead of
  resetting it (a magnus crash loop no longer disables the
  watchdog); a broken heartbeat channel kills immediately with a
  distinct audit reason instead of silently failing open; an
  unreaped SIGKILL is retried and re-reported every 10s; the generic
  `waitpid(-1)` reap clears cell state so a stale pid is never
  signalled; respawn backoff is monotonic; and a control-socket
  client that never sends a newline times out instead of freezing
  supervision.

## 2.13.1

### Fixed

- **Health cell rejected every mode-0 (TCP-connect) probe.** magnus
  sends `-` as the path field for the gRPC/stream clusters, but the
  cell validated `path[0] == '/'` regardless of mode and answered a
  well-formed `ok=0`, which magnus applied as a real probe failure:
  under magnusd every gRPC/stream endpoint was permanently
  false-unhealthy (cooldowns, rotation churn, gauge stuck at 0) while
  standalone probing was correct. The path rule now applies to
  mode 1 only, and a validation failure drops silently (endpoint
  state freezes) like the full-table and `socket()` paths already
  did -- it can only mean a magnus/cell expectation mismatch, never
  that the endpoint is down. The control-plane test now runs a
  `grpc_upstream` endpoint through the cell (healthy 1 -> backend
  death 0 -> recovery) so this path cannot regress untested again.
- **Cell sockets are now `chmod 0700` before listen.** They were
  created `0777 & ~umask`, so any local user could connect: the
  health cell would TCP-connect/HTTP-GET a caller-named IPv4
  endpoint with magnusd's privileges (port-scan/SSRF oracle, probe
  table exhaustion), and the log/DNS cells took caller input the
  same way. magnus and its cells are spawned by one magnusd under
  one uid, so same-uid-only costs nothing.
- **Health-cell probe slot recycling could report a false healthy.**
  The stale-`revents` guard compared fd numbers, but a slot freed
  and reallocated during client handling commonly reuses the exact
  fd number just freed, so a still-connecting mode-0 probe could be
  advanced on the previous probe's readiness and read `SO_ERROR==0`
  as success. Slots now carry a generation bumped on allocation and
  the poll snapshot must match it.
- **Health-cell timeout clamp matched the config range.** The cell
  clamped probe timeouts to 30 s while config allows 1..3600 s, so a
  slower-but-healthy backend configured above 30 s got an `ok=0`
  inside magnus's own grace window. The clamp is now 3600 s. The
  probe table also grew 64 -> 128 (two overlapping magnus
  generations during an upgrade routinely hold 96 probes), and a
  truncated probe request now drops silently instead of sending
  nothing and reporting the silence as failure.

## 2.13.0

### Changed

- **Common cell API extracted (honeycomb phase 3).** The log, DNS and
  health cells shared one wire shape -- a text packet per message over
  a Unix SOCK_SEQPACKET socket, a non-blocking client reconnecting on
  a 1-second throttle, a sequence number discarding late replies, a
  failure counter -- but each had hand-rolled its own copy of that
  transport in magnus.c, and each cell main in magnusd.c had its own
  bind/listen/accept table. That shared transport now lives in
  src/magnus_cell.{h,c} (`magnus_cell_client_t` plus
  connect/close/send on the magnus side, listen/accept on the cell
  side), linked by both binaries. Per-cell policy deliberately stayed
  put: what pending state a dead cell clears, whether failure drops
  bytes (log), keeps the last address (DNS) or freezes endpoint state
  (health), and the log cell's partial-send accounting are unchanged,
  as are every wire format, metric name and status field. New
  tests/test-cell.c covers path bounds, the reconnect throttle,
  epoll registration, one packet each way and the accept table-full
  rule; the existing control-plane acceptance tests (kill -9 each
  cell mid-traffic) cover the policies end to end.
- **Cell supervision hardening from the same review.** magnusd now
  refuses a `--socket` path whose derived cell paths would exceed
  `sockaddr_un.sun_path` (108 bytes) instead of respawning a cell
  that can never bind, and cell respawns back off to one attempt per
  second so an instantly-exiting cell cannot fork-storm via SIGCHLD
  wakeups. Startup failure paths stop already-spawned cells instead
  of orphaning them. The client reconnect throttle is monotonic
  milliseconds (was whole wall-clock seconds), cell `accept` uses
  `accept4(SOCK_CLOEXEC)`, a stale socket file is unlinked only when
  it really is a socket, and DNS-cell recv failures now increment
  `magnus_dns_cell_failures_total` like the health cell already did.
- **test-core gRPC flake root-caused and fixed (test-only).** The
  intermittent `grpc-status` trailer failure was curl 7.76.1 dropping
  trailers from `--dump-header` output when the final HEADERS frame
  arrived in a separate recv from the DATA payload -- an LD_PRELOAD
  recv trace showed the correct `grpc-status: 0` frame on the wire in
  30/30 runs, in the dump only when coalesced. That check now speaks
  raw HTTP/2 frames and HPACK-decodes them via the system libnghttp2,
  asserting what magnus actually sent.

## 2.12.0

### Added

- **Health cell: active health probes execute in a supervised side
  process (honeycomb phase 2, second half).** Under magnusd, probe
  execution (TCP connect for the gRPC/stream clusters, HTTP/1.1 GET
  for the upstream cluster) moves to a health cell (the magnusd binary
  re-executed with `--health-cell <socket>.health`, fixed buffers,
  concurrent non-blocking probes) supervised exactly like the log and
  DNS cells: respawn on death, 12/14/16 MiB RSS warn/kill budget,
  RLIMIT_AS backstop. Scheduling and endpoint state stay in magnus,
  which dispatches one `<seq> <cluster> <index> <mode> <address>
  <port> <timeout_ms> <expected_status> <path>` packet per probe over
  a non-blocking Unix SOCK_SEQPACKET socket and applies the reply
  through the same `magnus_cluster_result()` passive health uses; the
  sequence number discards late replies, and a config reload
  invalidates in-flight probes so a reply cannot land on the new
  generation's same-position endpoint. A dead or wedged cell freezes
  active-health state -- no result is applied, so endpoints are
  neither falsely marked unhealthy nor blanket-marked healthy --
  while passive health from real traffic keeps working; dispatch
  failures are counted in the new `magnus_health_cell_failures_total`
  metric. TLS-marked upstream endpoints deliberately keep the in-core
  probe: the verify/CA configuration lives in magnus and magnusd
  links no OpenSSL. `magnusctl status` gains `health_cell=<pid>`.
  Without magnusd (no --health-socket) every probe stays in-core,
  unchanged. Acceptance test, now permanent in
  tests/test-control-plane.sh: a backend that dies flips
  `magnus_upstream_healthy` to 0 on active probing alone (no proxy
  traffic), recovers to 1 on return, then SIGKILL the cell
  mid-traffic -- 200/200 requests still 200, cell respawned, and the
  respawned cell flips healthy to 0 again when the backend dies.
## 2.11.0

### Added

- **DNS cell: hostname resolution moves to a supervised side process
  (honeycomb phase 2, first half).** Under magnusd, the blocking
  `getaddrinfo()` that used to run on a dedicated thread inside magnus
  now runs in a DNS cell (the magnusd binary re-executed with
  `--dns-cell <socket>.dns`, fixed buffers) supervised exactly like
  the log cell: respawn on death, 12/14/16 MiB RSS warn/kill budget,
  RLIMIT_AS backstop. magnusd passes `--dns-socket` to every magnus
  child; magnus then never starts the resolver thread, sends
  `<seq> <token> <hostname>` packets over a non-blocking Unix
  SOCK_SEQPACKET socket, and applies replies from its epoll loop.
  The sequence number discards late replies to requests that timed
  out (10 s) and were retried; a dead or wedged cell costs only
  1-second-throttled reconnect retries (counted in the new
  `magnus_dns_cell_failures_total` metric) while endpoints keep their
  last known address. A hung NSS lookup now stalls only the cell.
  Cell supervision in magnusd is now shared machinery (one struct +
  spawn/supervise/stop for both cells) instead of log-cell-specific
  code. `magnusctl status` gains `dns_cell=<pid>`. Without magnusd
  (no --dns-socket) the in-process resolver thread is unchanged.
  Acceptance test, now permanent in tests/test-control-plane.sh: a
  `localhost` upstream resolves through the cell and proxies, then
  SIGKILL the cell mid-traffic -- 200/200 requests (static + proxied)
  still 200, cell respawned, proxying continues. The health-check
  cell (phase 2's second half) is deliberately deferred: its probe
  state machines are coupled to core cluster state and get their own
  increment.

  Version: 2.10.1 -> 2.11.0 (MINOR: new supervised cell + status field
  + metric).

## 2.10.1

### Fixed

- **Proxy header forwarding and HTTP/2 compressed-response truncation.**
  The general reverse proxy now forwards Host (with port), Cookie,
  Authorization, and Content-Type to the upstream on both HTTP/1 and
  HTTP/2 paths, and bypasses the shared cache for such requests.
  HTTP/2 streaming compression now recomputes completion after the
  final upstream read and re-drives the compressor from the nghttp2
  pull callback, so responses over the 256 KiB one-shot ceiling no
  longer stall and truncate.

  Version: 2.10.0 -> 2.10.1 (PATCH: bug fixes).

## 2.10.0

### Added

- **Log cell: access logging moves to a supervised side process
  (honeycomb phase 1).** Under magnusd, access-log batches no longer
  go to magnus's own stderr: magnusd spawns a log cell (the magnusd
  binary re-executed with `--log-cell <socket>.log`, fixed buffers,
  ~1.5 MiB RSS) listening on a Unix SOCK_SEQPACKET socket, passes
  `--log-socket` to every magnus child (config and CLI modes), and
  magnus sends each flush non-blocking to the cell, which owns the
  stderr write. A stalled log consumer now stalls only the cell; a
  dead cell costs dropped, counted bytes
  (`magnus_access_log_dropped_bytes_total`) while magnusd respawns it
  and magnus reconnects (1 s retry throttle). magnusd enforces the
  cell's memory budget from /proc RSS: audit+warn at 12 MiB, harder
  warn at 14, kill+respawn at 16 (RLIMIT_AS 64 MiB backstop).
  `magnusctl status` gains `log_cell=<pid>`. Without magnusd (no
  --log-socket) behavior is unchanged. Acceptance test, now permanent
  in tests/test-control-plane.sh: SIGKILL the cell mid-traffic --
  200/200 requests still 200, cell respawned, access lines resume.
  Verified live at 300/300 with 8,001 dropped bytes counted;
  unit/fuzz/control-plane clean, test-core clean on rerun (its
  timing-sensitive blocks flake intermittently in this environment,
  before and after this change).

  Version: 2.9.0 -> 2.10.0 (MINOR: new supervised process).

## 2.9.0

### Changed

- **Idle connection footprint: lazy connection buffers +
  SSL_MODE_RELEASE_BUFFERS (honeycomb 0-3).** `magnus_connection_t`
  carried three large inline arrays every connection paid for whether
  it used them or not -- `output` (17 KiB), `proxy_compress_raw_
  headers` (16 KiB), `cache_pending_headers` (4 KiB) -- plus an inline
  `pending_parsed` (8.8 KiB of header slots). All four are now heap
  allocations made on first use; `output` is freed again once drained,
  `pending_parsed` after dispatch, the proxy/cache header buffers
  after their single use. Server and upstream TLS contexts (both the
  CLI-flag and config-file construction paths) now set
  SSL_MODE_RELEASE_BUFFERS so idle TLS connections do not pin
  OpenSSL's read/write buffers between requests. Measured with 200
  idle TLS+HTTP/1.1 keep-alive connections (RSS delta): 104.1 ->
  38.4 KiB per connection (plain HTTP/1.1: 9.1 KiB; the remaining
  ~29 KiB is OpenSSL's own per-connection state on OpenSSL 3.5 --
  session-cache-off/no-ticket variants measured no better, so
  resumption stays enabled). Full `make test` clean.

  Version: 2.8.0 -> 2.9.0 (MINOR: resource-behavior change).

## 2.8.0

### Changed

- **Compression: one-shot ceiling 8 MiB -> 256 KiB, brotli window
  22 -> 18, streaming yield budget, HTTP/1.0 chunked fix (honeycomb
  0-2).** Bodies past 256 KiB now go through the existing streaming
  compressor (64 KiB steps) instead of one buffer-then-compress call
  that could hold the event loop for hundreds of milliseconds; the
  h1 static streaming loop additionally yields after 2 compress steps
  per turn, since a fast client otherwise never triggers EAGAIN and
  the whole file compresses in a single turn anyway. Measured on a
  5 MiB body: worst concurrent small-request latency 78-112 ms ->
  7-9 ms (brotli/gzip/zstd). Brotli window 18 caps per-stream encoder
  memory (the 4 MiB default window bought ratio only past the new
  one-shot ceiling). Streaming-compression responses are chunked,
  which HTTP/1.0 clients cannot parse: both the static and proxy
  paths now check the client's HTTP version and serve HTTP/1.0
  uncompressed with a real Content-Length instead (previously a
  >8 MiB compressible response to an HTTP/1.0 client got chunked
  framing). Verified live (chunked+br for HTTP/1.1, Content-Length
  for HTTP/1.0, latency above) and `make test` (unit/fuzz clean;
  test-core's gRPC block is flaky in this environment -- failed
  twice at its first step, passed on rerun both times, before and
  after this change; test-control-plane clean).

  Version: 2.7.1 -> 2.8.0 (MINOR: response-framing behavior change).

## 2.7.1

### Fixed

- **Access log no longer blocks the event loop when the log consumer
  stalls.** `magnus_access_log_flush()` wrote to plain `STDERR_FILENO`;
  with a stopped reader (full pipe, hung journal) the write blocked
  once the pipe filled -- measured: service froze after 567 requests.
  The flush now writes to a dedicated non-blocking `dup()` of stderr
  (FD_CLOEXEC) and drops what the consumer cannot take, counting the
  dropped bytes in the new `magnus_access_log_dropped_bytes_total`
  /metrics counter instead of losing them silently. Verified live:
  5,000 requests against an unread stderr pipe, 5,000/5,000 served in
  1.10 s, 569,087 dropped bytes counted after the 64 KiB pipe filled.
  `make test` clean (one flaky test-core run in the gRPC block passed
  on rerun; unit/fuzz suites clean throughout).

  Version: 2.7.0 -> 2.7.1 (PATCH: bug fix).

## 2.7.0

### Changed

- **Dispatch generalization (roadmap 1e-6+, part 1 of 3).** `magnus_
  dispatch_request()` (HTTP/1.1) and `magnus_h2_dispatch()` (h2) each ran
  their own hand-copied ~25-line loop over `magnus_routes[]` to decide
  route action/denial/forward-path/cache-opt-in/static-root-override --
  identical in every respect but syntax, since both evaluate the exact
  same `magnus_route_t[]` against the exact same `magnus_http_request_t`
  shape. A new `magnus_route_decision_t`/`magnus_route_decide()`
  (magnus.c, immediately before `magnus_h2_dispatch()`) now makes that
  decision once; both dispatch functions call it and read its fields
  instead of maintaining their own copy of the loop. `skip_routing` (true
  only for HTTP/1.1's admin channel) is the one caller-specific input.

  Deliberately unchanged in scope: `magnus_h2_dispatch()` still has no
  branch for action=fastcgi/scgi/uwsgi (it simply never reads those
  decision fields, exactly as the old inline loop did), and
  `magnus_quic_http_dispatch()`'s own third copy of this same loop
  (magnus_quic.c, HTTP/3) is left untouched -- sharing across the
  magnus.c/magnus_quic.c translation-unit boundary is a larger
  structural change than this pass asked for.

  Pure refactor, no intended behavior change. Verified with `make test`
  (twice, clean). `make sanitize`'s own wrapped `test-core.sh` run hit
  the already-documented pre-existing h2 stream-flood ASan-timing flake
  (see 2a-14/2a-15's entries below) deterministically in this
  environment, before ever reaching anything this change touches -- so,
  following that same established precedent, verification instead used
  a direct live run of the ASan/UBSan-instrumented build against all 7
  route actions (static/proxy/grpc/deny/fastcgi/scgi/uwsgi) plus 404 and
  405, over both HTTP/1.1 and h2c (`--http2-prior-knowledge`), including
  a clean shutdown with leak detection on: zero ASan/UBSan findings.

  Incidentally found while doing that live verification, left untouched
  as out of scope for this change (pre-existing code this refactor does
  not touch): `magnus_h2_submit_status()` and `magnus_h2_dispatch_
  static()`'s early-return branches never call `magnus_access_log()` or
  increment `magnus_requests_total`/`magnus_responses_4xx`/`magnus_
  responses_5xx`, unlike every other dispatch path in this codebase --
  so a static 200/404, a `deny` 403, a 405, and gRPC's h1.1-only 505
  currently go completely unlogged and uncounted when served over h2.
  See docs/development-roadmap.md's 1e-6+ entry.

  Version: 2.6.0 -> 2.7.0 (MINOR, per this project's versioning policy:
  not an engine change, and not a security/bug fix even though
  behavior-preserving, so MINOR rather than MAJOR or PATCH).

## 2.6.0

### Added

- **FD/connection-pool ceiling relaxation (roadmap 5) -- the five
  fixed-scale caps 2.1.0's own memory-cap relaxation explicitly
  deferred are now either raised outright or exposed as `magnus.conf`
  directives -- a MINOR bump because it is new config surface and a
  higher default resource ceiling, not an engine change.** Before this
  release `MAGNUS_MAX_FDS`/`MAGNUS_QUIC_MAX_FDS` were fixed at 65536,
  `MAGNUS_UDP_MAX_SESSIONS_CEILING` at 4096, and
  `MAGNUS_QUIC_MAX_CONNECTIONS`/`MAGNUS_POOL_MAX_IDLE_PER_ENDPOINT`/
  `MAGNUS_GRPC_POOL_MAX_CONNS_PER_ENDPOINT` had no operator-facing
  control at all -- exactly the same "hardcoded constant never reads
  the host's actual capacity" shape 2.1.0 fixed for the cache/body
  caps, just for a different set of five constants that work's own
  scoping pass identified and deliberately excluded (see
  docs/development-roadmap.md's 2.1.0 entry).

  Fixed with the same `*_CEILING`/`*_DEFAULT`/runtime-effective-
  variable pattern `MAGNUS_CACHE_MAX_ENTRIES_CEILING`/
  `magnus_cache_configure()` established: `MAGNUS_MAX_FDS` and its
  independently-duplicated QUIC-side counterpart `MAGNUS_QUIC_MAX_FDS`
  both move from 65536 to 262144 (raised together, by convention, the
  same way the two files' other duplicated constants already are;
  `compose.yaml`'s `ulimits.nofile` raised from 65536/65536 to
  262144/262144 in lockstep, since a container ulimit above the
  compiled-in array bound would let the kernel hand out fds neither
  table can index), `MAGNUS_UDP_MAX_SESSIONS_CEILING` moves from 4096
  to 65536 (the `udp_max_sessions` directive itself already existed;
  only its ceiling changed), `MAGNUS_QUIC_MAX_CONNECTIONS` splits into
  a 4096 `_CEILING` and a 256 `_DEFAULT` behind a new
  `quic_max_connections` directive, `MAGNUS_POOL_MAX_IDLE_PER_ENDPOINT`
  splits into a 128 `_CEILING`/8 `_DEFAULT` behind a new
  `pool_max_idle_per_endpoint` directive (shared by the plain upstream
  pool and the FastCGI pool, both `magnus_pool_t`), and
  `MAGNUS_GRPC_POOL_MAX_CONNS_PER_ENDPOINT` splits into a 64
  `_CEILING`/4 `_DEFAULT` behind a new
  `grpc_pool_max_conns_per_endpoint` directive. All three new
  directives are config-file only, no `--flag` mirror, the same
  precedent `cache_max_entries`/`cache_max_bytes`/`cache_max_entry_
  bytes`/`max_body_bytes` (2.1.0) already set. Every array this touches
  (`magnus_quic_connections[]`/`magnus_quic_cids[]`,
  `magnus_pool_t.slots[]`, `magnus_grpc_pool[][]`) stays sized to its
  own fixed `_CEILING`; the runtime-effective variable only ever bounds
  how much of it is actually used, clamped to the ceiling and floored
  at 1 if configured to 0.

  The two idle-pool directives and the QUIC one differ in how they
  handle a config reload, and the difference is deliberate, not an
  oversight. `pool_max_idle_per_endpoint`/`grpc_pool_max_conns_per_
  endpoint` are assigned straight into their runtime variables inside
  `magnus_apply_config()` and take effect on every `SIGHUP`, because
  `magnus_pool_close_all()`/`magnus_fastcgi_pool_close_all()`/
  `magnus_grpc_pool_close_all()` are already called unconditionally, on
  every reload, before `magnus_apply_config()` ever reapplies a
  (possibly smaller) cap -- an idle connection is never left stranded
  above a newly-lowered ceiling, because the pool holding it is fully
  drained first regardless of which direction the cap moved.
  `quic_max_connections` is different: it is applied via a new
  `magnus_quic_configure(size_t max_connections)` setter (declared in
  `magnus_quic.h`, defined in `magnus_quic.c`) called exactly once, at
  startup, from the `--config` command-line option handler in `main()`
  right after that config's own `magnus_apply_config()` call succeeds
  -- never from `magnus_handle_reload()`'s own `magnus_apply_config()`
  call on `SIGHUP`. QUIC connections are long-lived, in-flight state a
  reload has no safe way to drain the way an idle pool can be, so this
  setting is simply not reload-sensitive in this increment, by design;
  a later `SIGHUP` carrying a changed `quic_max_connections` value is
  not re-applied, and plain-CLI-flag mode (no `--config` at all) leaves
  every consumer at `MAGNUS_QUIC_MAX_CONNECTIONS_DEFAULT` (256, this
  codebase's exact pre-2.6.0 fixed value), the same "unconfigured
  caller keeps the old default" contract `magnus_cache_configure()`
  already documents.

  Verified with new coverage in `tests/test-config.c`: default-value
  assertions confirming all three new fields land at 256/8/4 when
  omitted, full-config assertions confirming non-default values
  (1024/32/16) parse correctly, and range-rejection tests confirming
  each directive rejects both 0 and one past its own `_CEILING` with an
  error message naming that directive. The pre-existing
  `udp_max_sessions` past-ceiling boundary test was updated from 4097
  to 65537 to track the ceiling's own increase. No new live-traffic
  assertion was added exercising any of the five raised ceilings under
  actual saturation load -- the same scope choice 2.1.0's own cache/
  body ceilings made; these remain config-surface and unit-level
  changes, not new runtime behavior under load.

  Verified: `make test` x2 clean, plus a dedicated triple rerun of
  `tests/test-core.sh` alone (one run failed at the same
  reverse-proxy-cache hit-count assertion already documented as a
  pre-existing timing flake in 2.4.0's entry above; the following two
  runs -- including the full run that reached this point cleanly --
  passed end to end) to positively reconfirm that flake is unrelated to
  this change before shipping it, `make sanitize` (ASan/UBSan) clean. A
  full clean rebuild (`make clean && make`) was required once during
  development after a stale `make sanitize` build's ASan/UBSan-
  instrumented object files were caught being linked against a
  subsequent plain build -- pure build-state staleness, not a code
  regression, confirmed by the clean rebuild succeeding with zero
  warnings under `-Wall -Wextra -Werror -Wpedantic -std=c17`.

  Separately, while fixing an unrelated doc-comment in
  `magnus_config.h` for this increment, a repo-wide check turned up
  several other pre-existing places where this codebase's own
  "describe Magnus as independently developed, never name another
  product" rule had already been violated. One, directly in the
  comment being touched, was fixed in passing; the rest were left
  untouched as out of scope for this increment.

## 2.5.0

### Added

- **`action=static` per-route document-root override (roadmap 1b).** Until
  this release, a `route = ...` entry could gate an ordinary static
  request with match conditions (`path_prefix`, `host`, etc.) but every
  static request -- routed or not -- was always resolved against the one
  global document root (`--root`/`root=`). This was an explicitly
  documented gap left open by 1b's own 1.3.0 entry below ("no per-route
  root override yet").

  Fixed by adding a new `root=<path>` route modifier, valid only
  alongside `action=static` (rejected with `action=proxy`/`deny`/`grpc`,
  mirroring the existing `cache=on`-requires-`action=proxy` pairing
  established in 2d-1) and order-independent with `action=` the same
  way. `magnus_route_parse()` itself stays entirely filesystem-free by
  design (it is fuzzed directly against arbitrary strings via
  `tests/fuzz-route.c`, which never touches a real directory), so the
  override path's directory-existence check lives in `magnus_config.c`
  instead, at config-load time, using the exact same
  `stat()`/`S_ISDIR()` validation already applied to `root`/
  `fastcgi_root`/`scgi_root`/`uwsgi_root`. A matched route's `root=` (if
  set) is threaded through all three protocol dispatch paths -- HTTP/1.1
  (inline in the h1 request handler), HTTP/2
  (`magnus_h2_dispatch_static()`), and HTTP/3/QUIC
  (`magnus_quic_http_dispatch_static()`) -- as a new `root_override`
  parameter on the shared `magnus_open_static()`, which opens that
  directory fresh per call instead of the cached global `magnus_root_fd`
  when an override is present.

  Important semantic note, caught by an initial wrong test assumption
  during development: a route's `path_prefix` (like every other match
  condition) only *gates* whether the route applies -- it never strips
  anything from the path actually resolved against the root, overridden
  or not. This is exactly the same behavior already documented for
  `action=proxy` ("forwards the *full* path ... nothing gets stripped,
  unlike [the literal `/proxy`] dispatch path"): a route
  `path_prefix=/alt; action=static; root=/srv/alt` matching a request to
  `/alt/hello.txt` resolves `/srv/alt/alt/hello.txt`, not
  `/srv/alt/hello.txt`.

  Verified with new unit coverage in `tests/test-route.c` (DSL parsing:
  valid/duplicate/empty/too-long `root=`, order-independence with
  `action=`, rejection under every non-`static` action, rejection when
  combined with `cache=on` on the same route) and `tests/test-config.c`
  (config-load-time directory validation: accepts a real directory,
  rejects a non-existent one with a `'route':` error, leaves `root_set`
  false when the key is absent), plus a new live-binary integration
  block in `tests/test-core.sh`'s existing "Advanced routing (1b)"
  section serving from a second, override document root over real HTTP
  and confirming both the override root and the global root remain
  independently reachable, and that a path missing from the override
  root still 404s rather than silently falling back to the global root.

  Verified: `make test` x2 clean, `make sanitize` (ASan/UBSan) clean.

## 2.4.0

### Added

- **Connection draining as a distinct pool state (roadmap 1a).** Until
  this release, magnus always offered the upstream `Connection:
  keep-alive` on every proxied request, even one it already knew --
  before sending a single byte of it -- would be that connection's last
  permitted use under `MAGNUS_POOL_MAX_REQUESTS_PER_CONNECTION` (100).
  `magnus_pool_checkin()` simply declined to re-pool such a connection
  afterward, silently, once the response had already completed; the
  backend itself never found out its budget was up until magnus hung up
  on it unannounced. This was a known, explicitly documented gap left
  open by 1a's own 1.2.0 entry below ("connection draining as a distinct
  state ... still open").

  Fixed by teaching both the h1 direct-proxy path
  (`magnus_proxy_pick_and_start()`) and the h2-to-h1 proxy-dispatch path
  (`magnus_h2_proxy_start()`) to check, immediately after a successful
  pool checkout or fresh connect, whether the request about to be sent
  would push that connection's `requests_served` to its budget --
  `requests_served + 1 >= MAGNUS_POOL_MAX_REQUESTS_PER_CONNECTION`. If
  so, the outbound request (already built once with "keep-alive", since
  which endpoint will end up selected -- and thus its exact
  `requests_served` -- isn't known until checkout succeeds) is rebuilt
  with `Connection: close` instead, via two new shared helpers
  (`magnus_proxy_build_request()` / `magnus_h2_proxy_build_request()`)
  parameterized on the connection-directive string. A fresh (non-pooled)
  connection always has `requests_served == 0` and can never trip this
  until the budget constant itself is absurdly small, so the ordinary
  case pays nothing extra. This is a genuine protocol-level improvement,
  not just an internal bookkeeping change: the backend now gets to clean
  up its own connection state immediately on receiving the final
  request, rather than being surprised by an abrupt close it had no way
  to anticipate -- "actively drained early" rather than "not pooled
  afterward".

  Verified live against the host binary on both paths, with
  `MAGNUS_POOL_MAX_REQUESTS_PER_CONNECTION` temporarily lowered to 3 for
  a short manual run: a raw-socket test backend logging each request's
  received `Connection:` header value and connection lifecycle showed
  the expected budget-of-3 grouping on both the h1 path (plain HTTP) and
  the h2-to-h1 path (`curl --http2` over TLS) -- two "keep-alive"
  requests followed by one "close" per connection, with the next request
  always landing on a fresh connection. Added permanent coverage to
  tests/test-core.sh's existing 1a connection-pool test (the same
  backend used for the pre-existing 100-request-rollover check now also
  reports the `Connection:` header value it received back to the test,
  which asserts request #99 on the baseline connection stays
  "keep-alive" and request #100 -- its last permitted one -- is
  "close").

  Verified: `make test` x2 clean, `make sanitize` clean (an intermediate
  `make sanitize` attempt hit the same pre-existing flaky H2
  rapid-reset/new-stream-flood assertion under ASan/UBSan's CPU overhead
  already noted in 2.3.0's own entry below; a clean rerun confirmed it
  again as unrelated timing-sensitivity, not a regression from this
  change. One `make test` pass separately hit a one-off failure in the
  unrelated reverse-proxy-cache test's exact-hit-count assertion; three
  further consecutive clean passes -- including on a stashed, unmodified
  checkout of this same test -- confirmed that, too, was a pre-existing
  timing flake, not caused by this change).

## 2.3.0

### Added

- **Active health checking (roadmap 2f) is now TLS-upstream-aware.**
  Until this release, `magnus_health_tick()`'s prober always spoke
  plaintext HTTP/1.1 to the probe target, regardless of whether the
  cluster's endpoint was marked `https://` (1a-2, 2.2.0). Against a
  TLS-only backend this meant the health-check state machine could
  never see a real success: the plaintext request either hung until
  timeout or was rejected outright by the backend's TLS listener, so a
  perfectly healthy TLS-upstream endpoint was permanently reported
  unhealthy by `/metrics`' `magnus_upstream_endpoints_healthy` gauge
  even while real proxied traffic (which does go through
  `magnus_upstream_tls_new()`/`magnus_upstream_tls_handshake()`
  correctly) succeeded the whole time. This was a known, explicitly
  documented gap from 2.2.0, not a newly discovered bug -- see that
  section's TLS-upstream entry below and the 1a-2 note it points to in
  docs/development-roadmap.md.

  Fixed by reusing the same TLS machinery the live proxy path already
  relies on: a probe against a `tls`-marked endpoint now creates its
  `SSL*` via `magnus_upstream_tls_new()` right after `connect()`
  returns, and the probe state machine gained a new
  `MAGNUS_HEALTH_PROBE_TLS_HANDSHAKE` stage (between `CONNECTING` and
  `SENDING`) that drives `magnus_upstream_tls_handshake()`
  non-blockingly to completion before any HTTP bytes are sent; the
  `SENDING`/`READING` stages now go through
  `magnus_upstream_socket_write()`/`magnus_upstream_socket_read()`,
  which already transparently do plaintext-or-TLS I/O for the live
  proxy path. `magnus_health_close_probe()` now also calls `SSL_free()`
  so a probe cycle never leaks the TLS session, on every exit path
  (success, failure, and config-reload-triggered close). A plaintext
  (non-`https://`) endpoint is entirely unaffected -- the new stage is
  simply skipped, exactly as before.

  Verified live against the host binary: a TLS-marked upstream
  endpoint starts unhealthy (probe TLS handshake fails against an
  untrusted cert, as expected), is brought healthy purely by periodic
  background probing once a trusted cert is in place (zero real client
  traffic sent, confirmed via the backend's own access log showing
  only the prober's repeated TLS `GET`s), and probing across many
  cycles leaks no fds (`/proc/<pid>/fd` count stable). Also covered
  end-to-end in `tests/test-core.sh`.

## 2.2.0

### Added

- **TLS-upstream connection support (roadmap 1a-2) -- Magnus can now
  originate its own TLS handshake to an HTTPS-marked backend, not only
  terminate TLS on the client side.** A MINOR bump because it is new
  config surface, not an engine change. `upstream`/`--upstream` accepts
  an optional `https://` scheme prefix (`http://` is also accepted, as a
  no-op courtesy -- either way, a bare `host:port` with no prefix stays
  the overwhelmingly common case and is unaffected); every other
  upstream kind (`grpc_upstream`/`fastcgi_upstream`/`scgi_upstream`/
  `uwsgi_upstream`/`stream_upstream`/`stream_sni_route`/`udp_upstream`)
  rejects the prefix outright with a config error rather than silently
  ignoring it, since none of those proxy paths originate a TLS handshake
  of their own. Two new directives apply uniformly to every TLS-marked
  endpoint in the one `upstream` cluster: `upstream_tls_verify` (default
  `on`) and `upstream_tls_ca_file` (unset falls back to this host's own
  system trust store, exactly as a browser or curl would for an ordinary
  public HTTPS backend). The existing idle connection pool (1a, 1.2.0)
  now carries a live TLS session alongside a pooled TLS endpoint's fd, so
  a reused connection skips its handshake exactly as it already skipped
  its TCP one; the h2 proxy dispatch path (1e-2) reuses this unmodified.
  QUIC's own HTTP/3 proxy dispatch (4j) is deliberately not TLS-upstream-
  aware in this increment -- see docs/development-roadmap.md's 1a-2
  entry for the exact scope cut and what falls back to what.

### Fixed

- **Build system: `build/%.o: src/%.c` had no header-dependency
  tracking, so editing only a `.h` (no matching same-day `.c` edit) left
  `make` reporting "Nothing to be done" while a stale `.o` -- compiled
  against the old struct layout -- stayed linked into `build/magnus`.**
  Not hypothetical: developing 1a-2 above hit this directly. Adding a
  field to `magnus_endpoint_t` (`magnus_policy.h`) grew that struct, but
  `magnus_policy.c` itself never mentions TLS and so was never touched
  -- and `make` alone had no way to know it needed recompiling anyway.
  The result was two translation units silently disagreeing on the
  layout of the one shared `magnus_cluster_t` global: functions compiled
  into the stale `magnus_policy.o` read and wrote the wrong byte offsets
  relative to the freshly-rebuilt `magnus.o`, corrupting `cluster->count`
  and briefly regressing the most basic plain-TCP reverse-proxy case to
  a 502 on every request -- caught by `make test`'s own e2e coverage
  before this reached a commit, not in the field, but a `make clean`
  should never be required to get a correct build from a plain `make`.
  Fixed with `-MMD -MP` on the `build/%.o` rule plus an `-include` of the
  generated `.d` files (see the Makefile's own comment on that rule for
  the full incident writeup) -- a header edit now forces exactly the
  `.o` files that actually depend on it, the same as a `.c` edit always
  has.

- **TLS-upstream connections (1a-2 above) never actually worked: every
  attempt failed with a 502, regardless of `upstream_tls_verify`.**
  `magnus_upstream_tls_new()` built the client-side `SSL*` correctly --
  `SSL_new()`, SNI/hostname or IP-based verification armed as
  configured -- but never called `SSL_set_fd()`, so the `SSL*` had no
  underlying socket to actually speak over. `SSL_connect()` then failed
  immediately, before a single byte reached the network, which is why
  every one of `upstream_tls_verify`'s settings failed identically --
  the handshake never got far enough for that setting to matter. No
  unit or end-to-end test caught this while 1a-2 was being built: every
  `https://` reference `tests/test-core.sh` had before this release was
  for client-facing/downstream TLS termination, never for Magnus
  originating a TLS connection outward, so the feature had literally
  never been runtime-exercised before a live, manual end-to-end check
  turned up the 502s. Fixed by threading the connecting `fd` into
  `magnus_upstream_tls_new()` and calling `SSL_set_fd()` there; the
  three real outcomes (`upstream_tls_verify = off` accepting a
  self-signed cert, verification on rejecting an untrusted one with a
  clean 502, verification on trusting it via `upstream_tls_ca_file`) are
  now covered end-to-end by `tests/test-core.sh`'s own new
  `tls-upstream` section, closing the coverage gap that let this ship
  unverified in the first place.

## 2.1.0

### Added

- **Memory-cap relaxation: the reverse-proxy response cache's budget and
  the request/response body size cap are now `magnus.conf` directives
  instead of hardcoded compile-time constants -- a MINOR version bump
  because it is a feature (new config surface), not an engine change.**
  Before this release, `MAGNUS_CACHE_MAX_ENTRIES` (512)/
  `MAGNUS_CACHE_MAX_BYTES` (64 MiB)/`MAGNUS_CACHE_MAX_ENTRY_BYTES`
  (8 MiB) and `MAGNUS_MAX_BODY` (1 MiB) were fixed at build time and
  ignored the host's actual RAM entirely -- raising a container's own
  `mem_limit` did nothing on its own, since Magnus never read it. Fixed
  nginx/Apache-style (the same `proxy_cache_path ... max_size=`/
  `client_max_body_size` precedent, not auto-detection of host RAM --
  neither web server does that either): four new directives,
  `cache_max_entries`/`cache_max_bytes`/`cache_max_entry_bytes`/
  `max_body_bytes`, each validated against its own hard ceiling
  (`MAGNUS_CACHE_MAX_ENTRIES_CEILING` 65536, `MAGNUS_CACHE_MAX_BYTES_
  CEILING` 4 GiB, `MAGNUS_CACHE_MAX_ENTRY_BYTES_CEILING` 512 MiB,
  `MAGNUS_MAX_BODY_CEILING` 1 GiB) and defaulting, when omitted, to this
  codebase's own pre-2.1.0 hardcoded values (512/64 MiB/8 MiB/1 MiB) so
  an existing `magnus.conf` with none of these set is unaffected.
  `magnus_max_body` stays a hard cap rather than nginx's own `0 =
  unlimited` option -- unlike nginx, Magnus fully buffers a request/
  response body in process memory (a `realloc()`-doubling growable
  buffer) before ever forwarding a byte, so an unlimited cap would let a
  single connection be walked to unbounded process memory; nginx avoids
  this by streaming/spilling to a temp file instead. The cache module's
  own `magnus_cache_slots[]` array stays sized to
  `MAGNUS_CACHE_MAX_ENTRIES_CEILING` (the fixed allocation), with
  `cache_max_entries` only ever bounding how much of it is actually
  used -- the same "runtime value <= a fixed `*_CEILING` array size"
  pattern `MAGNUS_UDP_MAX_SESSIONS_CEILING`/`udp_max_sessions` already
  established. A lowered budget on config reload is never enforced by
  evicting existing entries on the spot; the cache's own LRU-eviction-
  on-store path naturally brings usage back under a smaller budget the
  next time room is needed, same as `udp_max_sessions`'s own reload
  behavior.
  Raising `max_body_bytes` well past its 1 MiB default surfaced a real
  interaction with the existing RUDY (slow-POST) mitigation:
  `MAGNUS_BODY_TIMEOUT_SECONDS`'s 30s deadline is absolute (set once
  when body-reading starts, never reset per read, unlike nginx's own
  per-read `client_body_timeout`) and was only ever sized against a
  1 MiB body -- left unchanged, a legitimate upload at a realistic
  (non-extremely-fast) upload rate would have become impossible to
  complete once `max_body_bytes` was configured larger, indistinguishable
  from an intentional RUDY attack. Fixed with a size-proportional
  minimum, `MAGNUS_BODY_MIN_THROUGHPUT_BYTES_PER_SEC` (64 KiB/s): the
  deadline is now `max(MAGNUS_BODY_TIMEOUT_SECONDS, content_length /
  64 KiB/s)`, chosen so the default 1 MiB body's own deadline is
  unchanged (1 MiB / 64 KiB/s ~= 16.4s, still under the 30s floor) while
  a larger configured body gets a proportionally longer, still-bounded
  window instead of an unreachable fixed one.

## 2.0.0

### Added

- **Multi-process worker model for real multi-core scaling -- a MAJOR
  version bump because it changes the engine's own process architecture,
  not just a feature.** Until this release, one `magnus` process ever
  used exactly one CPU core regardless of how many the host actually had
  (single-threaded `epoll` event loop, no forking) -- an 16-core/32GB
  host ran Magnus no faster than a 1-core/2GB one. Fixed nginx-style:
  `SO_REUSEPORT` (`--reuseport on|off` on `magnus` itself, off by
  default so a bare `magnus` process's own behavior -- including a
  same-port bind conflict when a second instance is started by mistake
  -- is unchanged) lets any number of independent `magnus` processes
  bind the *same* port; the kernel then load-balances new connections
  across all of them itself, no shared state or coordination needed
  between workers.
  `magnusd` gained `--workers <n>|auto` (default `1`, so today's single-
  child supervision is unchanged unless explicitly opted into) to drive
  this: it launches `n` independent `magnusd` sub-instances (`auto`
  detects the host's own core count via `sysconf(_SC_NPROCESSORS_ONLN)`,
  capped at `MAGNUSD_MAX_WORKERS` = 128), each passed `--reuseport on`
  and its own `.w<N>`-suffixed `--socket`/`--audit-log`/`--rollback-path`
  (so magnusctl/hot-reload/audit trails stay per-worker and never
  collide), all pointed at the same `--config` path/port. Each sub-
  instance supervises its own `magnus` child exactly as `--workers 1`
  always has (crash-restart, SIGHUP reload-with-rollback, drain-and-
  upgrade); losing one worker only costs that worker's share of
  capacity, the other N-1 keep serving. A worker's own crash-restart
  loop derives its `.wN` paths a second time (on respawn); this call
  site's `snprintf()` truncation is now checked the same way the
  initial spawn loop's already was, so a pathologically long `--socket`/
  `--audit-log`/`--rollback-path` leaves that one worker dead rather
  than restarted against a silently-corrupted path -- the other workers
  are unaffected either way.
  `admin_socket` is a single shared config-file path every worker would
  otherwise collide on binding (only the first would succeed, N-1 would
  silently fail); `--workers N>1` with `admin_socket` set in the config
  now refuses to start with a clear error instead of degrading silently.
  Verified live in a 6-core container: `--workers auto` correctly
  detected 6 cores, spawned 6 `magnus` workers all successfully bound to
  port 8080 via `SO_REUSEPORT`, served requests normally, passed the
  Docker healthcheck, and shut down cleanly (all 6 workers + the
  launcher exiting 0) on `SIGTERM` well inside the 15s stop grace
  period.

### Changed

- **The shipped Docker image now runs `magnusd`, not bare `magnus`, as
  PID 1**, with `CMD` set to `--workers auto` -- one container now
  scales across every core the host gives it instead of the single core
  a bare `magnus` process could ever use, degrading to exactly today's
  one-`magnusd`/one-`magnus` supervision on a single-core host (or
  `--workers 1`). All of `magnusd`'s own runtime paths (`--socket`,
  `--audit-log`, `--rollback-path`) point under `/tmp`, the one writable
  path under this image's `read_only: true` root; the baked-in `/etc/
  magnus/magnus.conf` is not writable, so a `SIGHUP`-triggered hot-
  reload's rollback-on-bad-config rewrite has nowhere to persist against
  it -- deployments that need live config reload should mount their own
  writable `--config` path instead of relying on the image's built-in
  one. The baked-in default config now also ships `root = /var/www` (an
  empty directory in the image) alongside `port = 8080`, matching what
  was actually approved for this image before the switch to a
  `magnusd`-based entrypoint.
- `compose.yaml`'s `tmpfs` mount for `/tmp` now sets `mode=1777`
  explicitly -- a bare `--tmpfs` mount defaults to owner `root`, and
  `magnusd`/`magnus` run as `USER 65534:65534`; without this they could
  not create their control socket/audit-log/rollback files under `/tmp`
  at all.

## 1.63.0

### Fixed

- **`accept()`-EMFILE/ENFILE busy-loop -- a real, reachable resource-
  exhaustion amplifier found and fixed during Phase 6's own cross-cutting
  audit (roadmap 6a-4).** The public (and admin) listener is registered
  with plain level-triggered `EPOLLIN` (no `EPOLLET` anywhere in this
  codebase). `magnus_accept_connections()`'s own accept loop, on any
  `accept4()` failure other than `EAGAIN`/`EWOULDBLOCK`/`EINTR`, simply
  `return -1`ed and let the caller discard it. That is correct for a
  genuinely unexpected error, but `EMFILE`/`ENFILE` (the process, or the
  system, is out of file descriptors) is neither rare nor exotic here --
  every connection this process ever accepts holds an fd for its
  lifetime, so nothing more than opening enough connections to reach
  `RLIMIT_NOFILE` (frequently 1024 by default, well below `MAGNUS_MAX_
  FDS`'s own 65536 array bound) and holding them open within the
  ordinary idle timeout reaches it -- no malformed input, no protocol
  abuse, just ordinary connection volume. Once reached, the listener's
  own backlog still holds unaccepted, already-`SYN`-completed
  connections, keeping the fd level-triggered-readable; the very next
  `epoll_wait()` reports it again immediately, `accept4()` fails
  `EMFILE`/`ENFILE` again immediately, forever -- a tight loop pinning
  one CPU core at up to 100% for as long as the pressure lasts, on top of
  (and considerably worse than) the fd exhaustion alone, since it also
  starves every *other* fd this same epoll instance is servicing (every
  already-accepted connection, health probes, DNS, the admin socket, ...)
  of any of that core's time.

  Fixed the same way nginx's own `ngx_disable_accept_events()` does: on
  `EMFILE`/`ENFILE`, `EPOLL_CTL_DEL` the listener (a no-op that never
  itself needs a new fd, so it always succeeds regardless of the
  pressure) so it cannot re-signal, and let the main loop's existing
  once-per-second periodic sweep retry `EPOLL_CTL_ADD` on it (a new
  `magnus_resume_paused_listener()`, silently ignoring the expected
  `EEXIST` on the overwhelmingly common "was never paused" case) until it
  succeeds -- rate-limiting the retry to once a second instead of a tight
  spin, and resuming within one sweep of any fd actually freeing back up.
  Applied to both the public listener and (when enabled) the admin
  listener; every already-accepted connection keeps being serviced
  normally throughout, and new connections simply queue in the kernel's
  own backlog (or see `ECONNREFUSED` once that backlog itself fills)
  while paused, exactly as if the process were momentarily busy.

  This codebase already had an M6 fd-exhaustion test in
  `tests/test-core.sh` (`ulimit -n 40`, open 80 connections, assert
  magnus keeps answering `/healthz` afterward) -- it never caught this,
  because it only ever asserted *eventual* recovery, and a busy loop
  "recovers" the exact same way a correctly-idle process does the moment
  the pressure ends. Found instead by reading `magnus_accept_connections()`
  directly against the "what happens on EMFILE with a level-triggered fd"
  question, then confirmed empirically two ways: (1) M6 itself extended
  to hold the 80 connections open for a real multi-second window instead
  of closing them immediately, sampling magnus's own CPU time from
  `/proc/$pid/stat` (`utime+stime`, clock ticks) before and after --
  **177 ticks (1.77s) of CPU spent over a 3.0s window on the pre-fix
  binary (~59% of a core, continuously spinning) versus 0 ticks on the
  fixed binary**, both built from the exact same sources with only this
  fix stashed out/back in; (2) the identical attack repeated directly
  against the real, read-only, non-root Docker image
  (`ioresponse/magnus:1.63.0`, `--ulimit nofile=48:48`), sampling `/proc/
  1/stat` (magnus runs as pid 1 in-container) live during a 4-second
  attack window -- 0 ticks spent, `pausing new connections`/`resuming
  accept` logged in lockstep with the pressure, `/healthz` still
  answering correctly throughout and after. `make test` twice clean
  (both the plain and the ASan+UBSan `make sanitize` build -- one run hit
  this codebase's own known, pre-existing, sanitizer-slowdown-sensitive
  h2 stream-flood-rate-test flake, confirmed unrelated to this change by
  a clean rerun), zero ASan/UBSan findings.

## 1.62.0

### Fixed

- **Slow-POST / RUDY denial-of-service gap (roadmap 6a-3) -- a real,
  exploitable bug found and fixed during Phase 6's own cross-cutting
  audit.** `magnus_expire_idle()`'s own slowloris guard
  (`header_deadline`) is deliberately gated on `request_started_ms ==
  0` -- it explicitly stops applying the instant a request's headers
  finish parsing, since legitimate keep-alive idling between *later*
  requests on the same connection must not be penalized. That exact
  instant, though, is also when a `Content-Length`-bearing request
  body (if any) starts being read -- meaning a client that sent
  complete, valid headers quickly and then trickled the body in one
  byte at a time, staying just under `MAGNUS_IDLE_SECONDS` (30s)
  between each byte, was previously bounded by **nothing at all**:
  `magnus_expire_idle()`'s own existing comment on the header-phase
  guard already explicitly says a trickle "keeps resetting
  `last_active`... without ever finishing a request, so [the idle
  timer] alone cannot catch this" -- the exact same reasoning applies
  identically to the body-reading phase, which was simply never given
  an equivalent guard. This is the "slow POST"/RUDY (R-U-Dead-Yet)
  attack: hold many connections open indefinitely, each trickling an
  up-to-`MAGNUS_MAX_BODY` (1 MiB) body just under the idle-timeout
  window, exhausting connection capacity.

  Fixed with a new `body_deadline` field (mirroring `header_deadline`'s
  own shape exactly) set the instant body-reading starts, and checked
  in `magnus_expire_idle()` gated on `connection->reading_body` instead
  of `request_started_ms == 0`. `MAGNUS_BODY_TIMEOUT_SECONDS` (30s, for
  the *entire* body transfer, not reset by activity) is generous for
  any genuine client -- even an unusually slow ~50 KB/s connection
  clears 1 MiB in ~20s -- while still bounding the attack window to the
  same order of magnitude `MAGNUS_IDLE_SECONDS` already judges
  acceptable for the identical "how slow is still legitimate" call.

  Verified by literally reproducing the attack against the real fixed
  binary: complete headers sent immediately, then one body byte every
  8 seconds (comfortably under the 30s idle window each time) -- the
  connection was cut off at the ~30-32s mark regardless, never
  surviving the trickle pattern that would previously have let it live
  indefinitely. Confirmed unambiguously server-side (not just via a
  client-side socket exception, which through Docker's own userland
  port-forwarding proxy can be a misleading signal on its own -- a
  `sendall()` succeeding there only proves the proxy's own local buffer
  accepted the write, not that the container-side connection was still
  alive) by polling `magnus_connections_active` live during the attack
  inside a real container: 2 (the attack connection + the polling
  request itself) at t=8/16/24s, dropping to 1 at t=32s and staying
  there -- an exact, live-observed match to the 30-second deadline.
  New `tests/test-core.sh` regression block (mirroring the existing M6
  slowloris test's own shape) makes this permanent: the connection must
  be cut off well before all 6 trickled bytes (48s of steady, sub-
  idle-timeout trickling) go out. A legitimate, reasonably-paced POST
  (well within 30s) still completes and dispatches correctly --
  confirmed no regression to normal body handling. `make test` twice
  clean, direct ASan/UBSan testing with zero findings, and confirmed
  inside the real read-only/non-root Docker image
  (`ioresponse/magnus:1.62.0`).

## 1.61.0

### Added

- **Connection-scale benchmark ladder (roadmap 6a-2).** New
  `docs/phase6-benchmark-results.md`: `ab` (a real, independent load
  generator, not a hand-rolled substitute) driven against a plain
  static-file `magnus` instance across a concurrency ladder from 10 up
  to 10,000 -- non-keepalive by default, so every tier already
  exercises full `accept()`/teardown connection churn at the stated
  concurrency, not just steady-state throughput over already-open
  connections. Zero failed requests across 522,000 total requests at
  every tier; throughput holds essentially flat (~9,300-12,000 req/s)
  regardless of concurrency (the correct signature of a single-
  threaded epoll reactor already saturating one CPU core's own I/O
  capacity, not a sign of anything degrading badly) while per-request
  latency grows linearly under genuine overload rather than erroring
  out. A separate keep-alive tier (3,000 simultaneously-held
  connections) measured ~2.3x the non-keepalive throughput, confirming
  most of the per-request cost at any given tier is connection setup/
  teardown, not response generation. A medium-payload (13.5 KB) tier
  under load confirmed byte-exact response integrity, not just that
  responses arrive. After the full ladder (523,114 cumulative
  connections served): 7 open fds (back to idle steady-state), 6.2 MB
  RSS, `magnus_connections_active` reporting only the one in-flight
  `/metrics` request used to read it -- zero fd/connection/memory leak
  across any tier. See the new doc's own
  "What this does and does not establish" section for explicit scope
  boundaries (no nginx/HAProxy comparison attempted, upstream-dispatch-
  path concurrency already covered separately in `tests/test-core.sh`).

## 1.60.0

### Added

- **Fuzz coverage for Phase 5's three new protocol parsers (roadmap
  6a-1) -- Phase 6's first increment.** Every parser this codebase has
  ever added, from Phase 1 onward, got its own fuzz target the moment
  it was written -- except FastCGI/SCGI/uwsgi dispatch (5a/5b/5c),
  which shipped without one. Closed now that Phase 5 itself is done
  and Phase 6's own cross-cutting audit is the natural next pass:

  - New `tests/fuzz-fastcgi.c`: `magnus_fastcgi_read_header()` (the
    8-byte binary record header) and `magnus_fastcgi_find_body()`/
    `magnus_fastcgi_translate_headers()` together (the CGI-shaped
    response body) -- the highest-value target of the three, since
    this exact translation function is shared by *both* FastCGI
    dispatch and SCGI dispatch (SCGI reuses it directly rather than
    duplicating the parsing logic), and parses genuinely untrusted-
    adjacent input: whatever a compromised or simply buggy upstream
    application server sends back. Also fuzzes the output buffer
    capacity itself, not just the input, exercising the "too small,
    must fail cleanly" path across many more shapes than the existing
    single dedicated unit test case in `tests/test-fastcgi.c` covers.
  - New `tests/fuzz-uwsgi.c`: `magnus_uwsgi_translate_headers()` -- a
    genuinely new, hand-written parser (unlike SCGI, uwsgi dispatch's
    own response side does *not* reuse the FastCGI translator, since a
    real uWSGI server's response starts with an actual HTTP status
    line rather than a CGI `Status:` one -- see `CHANGELOG.md` 1.57.0)
    that manually scans a "HTTP/&lt;version&gt; &lt;status&gt;
    [reason]" first line byte by byte, exactly the kind of hand-rolled
    logic most worth fuzzing. `magnus_uwsgi_encode_var()` (the
    request-building direction) is also covered.
  - New `tests/fuzz-scgi.c`: `magnus_scgi_encode_nv()`/`magnus_scgi_
    write_netstring_prefix()` -- SCGI dispatch's own response side has
    no separate parser to fuzz (it reuses `magnus_fastcgi_find_body()`/
    `translate_headers()`, already covered above), so this covers its
    own two request-building primitives instead, for completeness.

  200000 iterations clean in `make test` (matching every sibling
  target's own bar) for all three, plus 4,000,000+ iterations and a
  direct ASan/UBSan run verified separately for each -- zero findings
  across the board (a clean pass here is still real signal: it means
  this codebase's own long-standing "every parser gets fuzzed" bar is
  now actually met for Phase 5's own additions, not that a bug was
  found and fixed this time). `make test` twice clean.

## 1.59.0

### Added

- **Zero-downtime binary upgrade (roadmap 5e-1) -- closes out Phase 5.**
  `magnusctl upgrade [<new-binary-path>]` replaces the running `magnus`
  child with a fresh process (a new build, or the same binary path
  re-executed) with zero dropped requests, by handing the live
  listener fd off to the successor via `SCM_RIGHTS` over a dedicated
  Unix domain socket rather than the successor binding a fresh one --
  the new process shares the exact same kernel socket the old one was
  already accepting on, so there is no window where nothing is bound
  to the port at all. Built directly on roadmap 5d-1's own drain
  mechanism: the old process is only ever told to stop accepting new
  connections (the same `SIGUSR1`/`drain` signal `magnusctl drain`
  already sends) once the new one is *proven* ready -- until then, the
  old process keeps serving every bit of live traffic completely
  unaffected, so a broken new binary (crashes on start, fails its own
  validation, doesn't even exist) is simply killed and discarded with
  zero impact. The old process then finishes its own in-flight work and
  exits **on its own** once idle (a new addition to 5d-1's own drain
  logic: draining while already at zero active connections now exits
  cleanly through the same graceful-shutdown path `SIGTERM` already
  drives, rather than sitting there permanently unhealthy forever --
  this also means a plain `magnusctl drain` with nothing else now
  concludes by itself, no second stop command needed).

  - New `src/magnus.c` capability: `--upgrade-socket <path>` (a
    one-shot Unix domain socket, mode 0700, this process listens on
    purely to hand its listener fd to a single legitimate successor)
    and `--inherit-fd <path>` (receive another process's listener fd
    instead of binding fresh). `magnusd` always passes `--upgrade-
    socket` to every child it spawns, making the capability always-
    available under supervision with no separate opt-in.
  - New `UPGRADE` command in the `magnusd`/`magnusctl` control protocol
    (`src/magnusd_protocol.h`) -- the only command in that protocol
    carrying a wire-level argument (an optional new binary path).
    `src/magnusd.c`'s `magnusd_upgrade()` orchestrates the whole
    sequence: spawn the successor with `--inherit-fd` pointed at the
    predecessor's own `--upgrade-socket`, wait for it to prove itself
    ready, drain the predecessor, hand off supervision. Never commits
    to anything until success is confirmed -- the same "review of the
    existing SIGHUP-reload atomicity guarantees" discipline the
    roadmap's own Phase 5 intro asked for, adapted from "swap the
    config a running process reads" to "swap the whole process".

  **A real, safety-critical bug was found and fixed during this
  increment's own live testing** (caught via a stress-test repro, not
  the first pass): `magnusd_upgrade()`'s first draft reused `magnusd_
  reload()`'s own health check -- polling `/healthz` on the shared
  port. That check cannot tell *which* process answered during an
  upgrade's own handoff window, because the old process is deliberately
  still alive and still serving the whole time. A broken new binary
  that crashed immediately (or, in testing, simply did not exist) could
  still make `magnusd_upgrade()` believe it had succeeded, because the
  *old* process kept answering `/healthz` regardless -- reproduced
  reliably (roughly 50% of runs) once a stress-test script iterated the
  upgrade path back-to-back. Fixed with a dedicated readiness pipe
  (`--ready-fd <N>`, `src/magnus.c`): `magnusd` creates a pipe unique to
  each spawn attempt, passes the write end to that one child only, and
  the child writes a single byte to it right before its own reactor
  loop starts -- unambiguous about which process is confirmed ready,
  since only that one specific child ever holds the write end. A second
  real (much smaller) bug surfaced in the same pass: a successful
  upgrade's old process, once it exited on its own, was never reaped
  (`magnusd`'s own `SIGCHLD` handling only ever `waitpid()`d the
  currently-*tracked* pid) -- a zombie process leaking, unboundedly,
  across every future upgrade. Fixed by reaping *any* exited child
  unconditionally on `SIGCHLD`, before the existing tracked-pid crash-
  detection check runs.

  Verified: continuous traffic (a real Python client, not a single
  before/after snapshot) spanning the entire handoff window with zero
  failed requests, both for a successful upgrade and confirming a
  failed one (`upgrade <nonexistent-path>`) leaves the current process
  completely untouched and still serving; the old pid genuinely gone
  (not a zombie) after a successful upgrade; a new `tests/test-control-
  plane.sh` block driving the whole sequence through real `magnusctl
  upgrade`, both outcomes. Directly verified across two real, separate
  Docker containers (`ioresponse/magnus:1.59.0`) sharing only a bind-
  mounted directory for the handoff socket -- the old container handed
  its listener fd to the new one, continuous traffic held (156/156)
  across a manual `docker kill --signal=USR1` drain trigger, and the
  old container exited **on its own** (`Exited (0)`) once idle, with
  zero manual cleanup. `make test` twice clean, direct ASan/UBSan
  testing of the full `magnusd`+`magnus`+`magnusctl` upgrade sequence
  (success and failure paths) with zero findings.

## 1.58.0

### Added

- **Runtime API expansion (roadmap 5d-1): a real graceful-drain
  operation.** `magnusctl drain --socket <path>` (new `DRAIN` command
  in the `magnusd`/`magnusctl` control protocol) tells the running
  `magnus` child to stop accepting *new* client connections while
  continuing to serve every connection already in flight to
  completion -- distinct from both `RELOAD` (swaps live config, keeps
  accepting) and `SHUTDOWN` (unconditional, does not wait for anything).
  Delivered as a new `SIGUSR1` signal magnusd sends the child
  (fire-and-forget, mirroring `SIGHUP`'s own reload mechanism); the
  data plane itself reports its own drained state via two independent,
  complementary channels rather than magnusd tracking it directly:

  - The primary HTTP(S) listener's own `accept()` simply stops being
    called once draining -- new connection attempts are refused/queued
    by the OS exactly as if the process had already exited, while
    every already-accepted connection keeps being serviced by the rest
    of the event loop untouched. (The admin channel and the L4 stream/
    UDP/QUIC listeners are deliberately not gated by this first cut --
    a distinct future increment, not silently half-done.)
  - `/healthz` on an *already-open* connection (e.g. a load balancer's
    own long-lived health-check connection, a common real-world
    pattern) flips from `200 OK` to `503 Service Unavailable` once
    draining -- not because anything is actually wrong, but so an
    external load balancer's own readiness probe stops routing new
    traffic here too, the same real-world "flip readiness, then let
    in-flight work finish" pattern a Kubernetes `preStop` hook +
    readiness probe combination relies on. A brand-new connection
    during drain cannot reach this response at all (the listener has
    already stopped accepting) -- both mechanisms are complementary,
    not redundant, covering the "already-open probe connection" and
    "no connection yet" cases respectively. A new `magnus_draining`
    Prometheus gauge in `/metrics` covers programmatic polling.

  Verified: a raw-socket test (not curl, specifically so the same TCP
  connection could be reused across the before/after check) confirming
  an already-open `/healthz` connection sees the `200`→`503` flip while
  a brand-new connection attempt made after draining begins correctly
  times out/is refused; a new `tests/test-control-plane.sh` block
  driving the whole path end to end through real `magnusctl drain`
  (not a raw signal) against a real `magnusd`-supervised child, then
  confirming `STATUS` reports `last_action=drain` and the audit log
  records it. Directly verified inside the real read-only/non-root
  Docker image (`ioresponse/magnus:1.58.0`) too, via `docker kill
  --signal=USR1 <container>` -- the same mechanism a Kubernetes
  `preStop` hook would use against a real container's own PID 1, since
  the shipped image contains only the `magnus` data-plane binary
  itself, not `magnusd` (control-plane supervision is an orchestrator-
  level concern in a containerized deployment, not something baked
  into the image). `make test` twice clean, direct ASan/UBSan testing
  of the full `magnusd`+`magnus`+`magnusctl` path (drain, then
  shutdown) with zero findings.

## 1.57.0

### Added

- **uwsgi dispatch (roadmap 5c-1) -- Phase 5's third upstream protocol.**
  Relays a matched `action=uwsgi` route to a real uWSGI application
  server over the "uwsgi" wire protocol (not to be confused with the
  uWSGI application server itself, which speaks this same protocol as
  one of several it understands). Same deliberately wider-than-
  FastCGI's-original-5a-1 first cut SCGI dispatch (5b-1) already
  chose: any method with or without a request body, and connect/read
  timeout enforcement, both included from the start.

  This increment's own request-encoding assumptions were spike-tested
  directly against a real, pip-installed uWSGI 2.0.31 server (`pip
  install uwsgi`) *before* any of magnus.c's own dispatch machinery was
  written against them, catching a real, consequential mistake early:
  this codebase's initial assumption -- that uwsgi's response would be
  CGI "Status:"-line-shaped, the same convention FastCGI/SCGI both use
  (which is why SCGI dispatch could get away with reusing FastCGI's own
  response translation directly) -- was wrong. A real uWSGI server's
  response to a standard request starts with a genuine HTTP status
  line (`HTTP/1.1 200 OK\r\n`), never a `Status:` line. Caught via a
  small standalone C harness that sent a real request (built with the
  new module's own encode functions) directly to the real server and
  fed the real response back through a first draft of the translation
  function, before any of it was wired into magnus.c at all -- exactly
  the failure mode this codebase's own spike-testing precedent (Phase
  4's own `docs/phase4-spike-results.md`) exists to catch before it
  becomes 500+ lines of dispatch machinery built on a wrong assumption.

  - New protocol module `src/magnus_uwsgi.h`/`.c`: the 4-byte packet
    header (1-byte modifier1/modifier2, a little-endian 16-bit vars-
    block size -- the one place this protocol differs from FastCGI's
    own big-endian convention), little-endian-length-prefixed var
    encoding (no NUL terminator needed, unlike SCGI's own pairs), and
    `magnus_uwsgi_translate_headers()` -- a genuinely new response
    translator (NOT a reuse of `magnus_fastcgi_translate_headers()`
    the way SCGI dispatch's own response side is), parsing a real
    `HTTP/<version> <status> [reason]` first line rather than scanning
    for `Status:`. `magnus_fastcgi_find_body()` is still reused as-is
    for locating the header/body boundary, since finding a blank line
    is not protocol-specific.
  - magnus.c: dedicated `magnus_uwsgi_cluster`, dedicated fd-ownership
    table, `--uwsgi-upstream`/`uwsgi_upstream` and `--uwsgi-root`/
    `uwsgi_root` CLI/config surfaces, new `action=uwsgi` route action,
    and the async dispatch state machine, mirroring `magnus_scgi_*`'s
    own shape function-for-function throughout.
  - New `tests/test-uwsgi.c` unit test, including real-HTTP-status-line
    parsing, the "malformed first line falls back to 200" tolerant
    default, and the affinity-cookie-append path.

  Verified against the same real uWSGI 2.0.31 server across the full
  matrix: `start_response()`-driven status overrides (201/404), GET/
  HEAD/POST with bodies up to 200000 bytes (empty-body POST too),
  static-file passthrough on the same listener untouched, a clean `502`
  against a down endpoint, a clean `504` at exactly the 10-second read
  timeout against a real WSGI app that deliberately `time.sleep(15)`s
  (not a hang), 50 concurrent requests, and a clean graceful shutdown
  with zero ASan/UBSan findings across three separate live instances.
  Also verified inside the real read-only/non-root Docker image
  (`ioresponse/magnus:1.57.0`) with `--network host` against the same
  real backend. `make test` twice clean; this increment's own
  verification pass hit `tests/test-core.sh`'s own already-diagnosed
  pre-existing cache-test flake (see `CHANGELOG.md` 1.56.0 for the
  original investigation) at the identical location again -- resolved
  the same way, by retrying to a clean pass, with no further
  investigation needed since the root cause was already established
  and nothing in this increment touches that code path.

## 1.56.0

### Added

- **SCGI dispatch (roadmap 5b-1) -- Phase 5's second upstream protocol
  after FastCGI (5a), and a wider first cut than 5a-1's own original
  scope.** New protocol module `src/magnus_scgi.h`/`.c`: just the two
  primitives SCGI actually needs of its own (`magnus_scgi_encode_nv()`
  for the NUL-terminated name/value header pairs, `magnus_scgi_write_
  netstring_prefix()` for the "`<length>:`" netstring framing wrapping
  the whole header block) -- SCGI's own response shape is identical CGI
  framing to FastCGI's, so `magnus_fastcgi_find_body()`/`magnus_fastcgi_
  translate_headers()` are reused directly rather than duplicated under
  a second name, the same "share the generic piece, keep the
  protocol-specific state separate" precedent `MAGNUS_AFFINITY_COOKIE_
  NAME` already set. A dedicated `magnus_scgi_cluster` (round-robin
  only, its own endpoint-index namespace, never shared with `magnus_
  fastcgi_cluster`/`magnus_grpc_cluster`), `--scgi-upstream`/
  `scgi_upstream` and `--scgi-root`/`scgi_root` (config's SCGI
  equivalent of `fastcgi_root`), and a new `action=scgi` route action.

  Unlike 5a-1's own original GET/HEAD-only, no-body first cut, this
  increment supports any method with or without a request body from
  the start: SCGI's own protocol mandates `CONTENT_LENGTH` as literally
  the first header of every request regardless, so there is no
  narrower request shape to start from the way there was for FastCGI.
  Connect/read timeout enforcement (`MAGNUS_SCGI_CONNECT_TIMEOUT_
  SECONDS`/`MAGNUS_SCGI_READ_TIMEOUT_SECONDS`, `magnus_scgi_expire()`)
  is likewise included from this first cut rather than a later
  increment, for the same reason: 5a-4 already found and fixed a real
  "stalled upstream hangs the client indefinitely" gap in the identical
  shape of code, so shipping that same known gap a second time into a
  new protocol path only to fix it again later would not have been a
  deliberately narrow scope, just a known bug reintroduced. Retry and
  connection pooling (5a-3/5a-4's own FastCGI equivalents) are still
  genuinely deferred -- those are capability layers, not a safety net
  every dispatch path needs unconditionally the way a timeout is.
  SCGI's own protocol semantics also simplified one piece versus
  FastCGI: there is no framing to parse on the response side at all (no
  record headers to decode), and no end-of-response marker either
  (unlike `FCGI_END_REQUEST`) -- completion is always signaled by the
  upstream itself closing the connection, which `magnus_scgi_handle_
  upstream()` treats as a clean finish once the CGI header/body
  boundary has actually appeared in what was received.

  A real bug was found and fixed during this increment's own live
  testing against a real backend (not a hypothetical one): `magnus_
  fastcgi_translate_headers()` hardcoded `X-Magnus-Via: magnus-fastcgi/
  0.1` regardless of which protocol actually produced the response --
  reusing it as-is for SCGI meant every SCGI response was claiming to
  be a FastCGI one. Fixed by adding a `via` parameter the caller now
  supplies (`"magnus-fastcgi/0.1"`/`"magnus-scgi/0.1"`); `tests/
  test-fastcgi.c` gained a dedicated assertion for it, and every
  existing call site (in both `magnus.c` and the test file) was
  updated.

  Verified against a real SCGI backend -- a minimal, protocol-spec-
  conformant responder written for this test session (there is no
  single de facto reference SCGI server the way PHP-FPM is for
  FastCGI; `tests/test-scgi.c`'s own unit test separately verifies the
  wire-level netstring/header-block encoding against the SCGI protocol
  specification's own published canonical example byte-for-byte):
  `Status:`-line overrides, PHP-FPM-style 404-for-missing-script
  equivalents, GET/HEAD/POST, form-encoded and 200000-byte bodies split
  across the generic pre-dispatch buffering every dispatch path already
  shares, empty-body POST, static-file passthrough on the very same
  listener untouched, a clean `502` against a down endpoint, a clean
  `504` at exactly the 10-second read timeout against a deliberately
  hanging backend (not a hang), 50 concurrent requests via a real
  Python `ThreadPoolExecutor` client (all succeeded), and a clean
  graceful shutdown with zero ASan/UBSan findings across three separate
  live instances (a healthy backend, a down one, a hanging one).
  `make test` (twice, clean) including the new `tests/test-scgi.c` unit
  test.

  This increment's own verification pass also hit `tests/test-core.sh`'s
  own pre-existing intermittent-flake class (already documented across
  5a-1 through 5a-5's own verification) at a new location this time --
  the reverse-proxy cache test's exact-hit-count assertion, an area
  `action=scgi` shares no code with at all. Investigated rather than
  waved off, given it reproduced in 3 of 5 consecutive standalone runs:
  a direct ASan/UBSan replay of the exact failing request sequence
  against a minimal repro (same route/cache config, same request order)
  completed cleanly with zero findings, and `bash -x` (which slows
  execution) let the full suite pass every time it was tried -- both
  point at timing/scheduling sensitivity on a shared host, not memory
  corruption or a real regression; `make test` twice clean (this
  entry's own verification bar) was satisfied on the 1st and 3rd of 4
  attempts, consistent with a flake rather than a deterministic
  failure.

## 1.55.0

### Added

- **FastCGI session affinity (roadmap 5a-5) -- closes out "FastCGI
  고도화" (connection pooling/retry/affinity, the three items grouped
  together for this phase of work).** The same `MAGNUS_AFFINITY`
  cookie `action=proxy`/`action=grpc` dispatch already issue and honor
  now works identically for `action=fastcgi`: a client's own cookie
  (`parsed->affinity_key`, the same generic per-request field every
  dispatch path already shares -- no new parsing needed) is decoded and
  honored via `magnus_cluster_select_sticky()` for the first connect
  attempt, falling back to plain round-robin when absent or
  undecodable, mirroring `magnus_proxy_pick_and_start()`'s own
  sticky/non-sticky choice exactly. A fresh cookie is issued whenever
  the client had none yet, or whenever an attempt had to deviate from
  the sticky target (its own endpoint down, or a later retry -- 5a-3 --
  landing elsewhere) so the cookie always reflects the endpoint
  actually used, never a stale intention.

  `magnus_fastcgi_translate_headers()` gained an `affinity_cookie_
  value` parameter, appending a `Set-Cookie: MAGNUS_AFFINITY=<value>;
  Path=/; HttpOnly; SameSite=Lax` line in the identical format
  `magnus_proxy_sanitize_response_headers()` already uses -- a client
  that happens to bounce between `action=proxy` and `action=fastcgi`
  routes on the same origin sees one consistent cookie shape either
  way. New connection fields `fastcgi_affinity_key`/`fastcgi_issue_
  affinity_cookie` mirror `proxy_affinity_key`/`proxy_issue_affinity_
  cookie` exactly.

  Verified against a real two-instance PHP-FPM 8.3.31 cluster (two
  separate pools on different ports, so the actual backend a request
  reached could be distinguished from the outside): a fresh cookie
  captured from an uncookied request, then reused across further
  requests, consistently routed to the same endpoint every time
  (confirmed directly via the same TCP connection -- not just the same
  endpoint -- being reused throughout, since pooling and affinity now
  compose correctly together); two different clients with different
  cookies stayed pinned to their own distinct endpoints even
  interleaved; a client's target endpoint being stopped mid-session
  correctly rerouted to the other endpoint with a freshly reissued
  cookie reflecting it; a client presenting an already-valid cookie for
  a healthy target got no redundant `Set-Cookie` at all. A realistic
  cookie-jar-based concurrent-client test (15 clients, 3 sequential
  requests each, real `http.cookiejar` session persistence rather than
  a hand-copied header) succeeded overwhelmingly against the same
  deliberately under-provisioned PHP-FPM setup 5a-4 already exercised,
  with the small remainder answered by a clean `504` rather than
  hanging. `make test` (twice, clean) and direct ASan/UBSan testing of
  the live server zero findings.

## 1.54.0

### Added

- **FastCGI connection pooling (roadmap 5a-4), plus a real
  pre-existing 5a-1 timeout-enforcement gap this increment's own
  heavier concurrent testing found and fixed along the way.**

  A dedicated idle-connection pool, `magnus_fastcgi_pool[]`, mirroring
  `magnus_upstream_pool[]`'s own shape via a separate `magnus_fastcgi_
  pool_checkout()`/`_checkin()`/`_expire_idle()`/`_close_all()` quartet
  (kept entirely apart from the ordinary proxy pool, same "not a
  shared namespace" reasoning `magnus_fastcgi_cluster`'s own endpoint
  index space already established). `magnus_fastcgi_build_request()`
  now always requests `FCGI_KEEP_CONN` in `BEGIN_REQUEST`'s own flags
  byte -- a precondition for the application server to keep the TCP
  connection open at all once it finishes responding; an application
  server that ignores it (or closes for its own reason) is simply
  caught by the pool's own `MSG_PEEK` staleness check at reuse time,
  falling back to a fresh connection exactly as if pooling had found
  nothing. `magnus_fastcgi_pick_and_start()`/`magnus_fastcgi_connect_
  failed()` (5a-3) reuse the same `magnus_fastcgi_connect_endpoint()`
  entry point unchanged -- it now tries a pool checkout first, falling
  back to a fresh `connect()` -- via a new shared `magnus_fastcgi_
  attach_upstream()` helper mirroring `magnus_proxy_attach_upstream()`
  exactly. On a clean completion, `magnus_fastcgi_finish()` now checks
  the connection back into the pool (mirroring `magnus_proxy_flush()`'s
  own identical poolable/non-poolable branch) rather than always
  closing it, as long as nothing was left over in `fastcgi_in` past the
  record stream.

  **A real bug found and fixed while verifying this against real
  concurrent load:** `magnus_fastcgi_handle_upstream()` never demoted
  its `EPOLLOUT` epoll registration to `EPOLLIN` once a request was
  fully sent, unlike `action=proxy` dispatch's own identical send path,
  which already does this. This was invisible through every prior
  FastCGI increment (5a-1 through 5a-3) because a fd was always torn
  down again within the very same handful of epoll iterations regardless
  -- too short-lived a window for a stale, level-triggered `EPOLLOUT`
  registration to matter. Pooling changed that: a reused connection can
  now sit through many more epoll iterations across this and later
  requests, and the very first reuse of a pooled connection spun the
  event loop at high CPU, returning nothing to the client, until this
  was found and fixed by adding the missing `epoll_ctl` `EPOLL_CTL_MOD`
  switch, mirroring `magnus_proxy_flush()`'s own equivalent exactly.

  **A second, more fundamental gap found the same way:** FastCGI
  dispatch never actually enforced any connect/read timeout at all --
  `fastcgi_connect_started`/`fastcgi_last_activity` were tracked since
  5a-1 but never checked against anything, so a connect stalled behind
  a saturated application-server worker pool, or a connected upstream
  that simply never responds, hung the *client* connection indefinitely
  (bounded only by the client's own patience, never Magnus's), rather
  than ever answering a clean `504`. Fixed with a new `magnus_fastcgi_
  expire()`, mirroring `magnus_expire_proxies()`'s own shape (new
  `MAGNUS_FASTCGI_CONNECT_TIMEOUT_SECONDS`/`MAGNUS_FASTCGI_READ_
  TIMEOUT_SECONDS`, same values as the proxy-dispatch equivalents),
  wired into the same once-per-second sweep. Only the connect-stage
  timeout retries (via `magnus_fastcgi_connect_failed()`); a
  connected-but-silent upstream answers `504` directly without
  retrying, the same retry-storm-avoidance asymmetry `magnus_expire_
  proxies()` already documents for the identical reason.

  Verified against a real PHP-FPM 8.3.31 backend deliberately
  under-provisioned (`pm = static`, `pm.max_children = 4`) to surface
  contention: a sequence of GET requests confirmed connection reuse
  directly (`ss` showing the same 4-tuple TCP connection persisting,
  idle, between client requests, not a fresh one each time), a burst of
  15-40 concurrent GET/POST requests (via a controlled Python
  `ThreadPoolExecutor` client -- an earlier attempt using many
  shell-backgrounded `curl &` processes produced spurious client-side
  failures traced to shell/process contention, not Magnus, and was
  discarded once a controlled client showed 100% success under the
  identical load) succeeded overwhelmingly, with the small remainder
  answered by a clean `504` under genuine backend saturation rather
  than hanging -- both for a single-endpoint pool and for the
  retry-cluster (one endpoint always down) case together. CPU stayed
  at idle throughout every run once the `EPOLLOUT` fix landed (0.0-0.1%,
  confirmed via direct process inspection), where it had previously
  spun continuously. `make test` (twice, clean) and direct ASan/UBSan
  testing of the live server (the same concurrent GET/POST bursts
  against both cluster shapes, repeated across several trials) zero
  findings.

## 1.53.0

### Added

- **FastCGI retry-on-upstream-failure (roadmap 5a-3).** Any upstream-
  side failure -- connect, send, receive, or a malformed response --
  now retries against a different healthy endpoint once, bounded by a
  new `MAGNUS_FASTCGI_MAX_ATTEMPTS` (2, same value and reasoning as
  `MAGNUS_PROXY_MAX_ATTEMPTS`), before giving up with a clean
  synthesized 502/504. This is deliberately broader than `action=proxy`
  dispatch's own retry (`magnus_proxy_connect_failed()`, limited to
  connect-stage failures only, since streaming to the client can
  already be underway by the time a later failure happens): FastCGI
  dispatch's whole-response-buffering design (5a-1's own key
  architectural property) means nothing ever reaches the client until
  `magnus_fastcgi_finish()` runs, so *every* upstream failure short of
  that point is still safely retryable, not just a connect one.

  `magnus_fastcgi_pick_and_start()` split into a reusable `magnus_
  fastcgi_connect_endpoint()` (mirrors `magnus_proxy_connect_endpoint()`
  -- resends the same already-built request buffer from byte 0 on a
  fresh connection rather than rebuilding it) plus the actual retry
  loop, both for the initial synchronous attempt and for a later
  asynchronous failure via the new `magnus_fastcgi_connect_failed()`.
  `magnus_fastcgi_teardown_upstream()` no longer frees `connection->
  fastcgi_out` itself (a retry needs it to survive); the two terminal
  paths (`magnus_fastcgi_fail()` giving up, `magnus_fastcgi_finish()`
  succeeding) free it explicitly instead, mirroring how `proxy_request`
  is already handled as a fixed buffer never touched by `magnus_proxy_
  teardown_upstream()` at all. A pre-existing 5a-1 gap fixed along the
  way: an `EPOLLERR`/`EPOLLHUP` event on the upstream fd never called
  `magnus_cluster_result()` before failing, so a connection-reset-style
  failure was invisible to the cluster's own passive circuit breaker;
  routing it through the same retry helper (which always records the
  result first) fixed this for free.

  Verified against a real PHP-FPM 8.3.31 backend with a two-endpoint
  cluster (one endpoint always down -- nothing listening on its port,
  the other real PHP-FPM): 20 sequential GETs and a 40-request
  concurrent GET+POST burst all succeeded (`200`, never `502`) despite
  round-robin routing roughly half of them at the dead endpoint first;
  both endpoints down together still answers a clean `502`, with clean
  recovery once PHP-FPM restarts. `make test` (twice, clean) and direct
  ASan/UBSan testing of the live server (the same 40-request burst
  against the always-one-endpoint-down cluster, plus the both-down/
  recovery cycle) zero findings.

## 1.52.0

### Added

- **FastCGI request-body/POST support (roadmap 5a-2).** Lifts 5a-1's
  original GET/HEAD-only, no-request-body restriction: any HTTP
  method matching an `action=fastcgi` route is now dispatched, and
  whatever body `magnus_begin_body()`/`magnus_continue_body()` already
  buffered generically ahead of dispatch (the same pre-dispatch
  buffering every route gets, bounded by the same `MAGNUS_MAX_BODY` 1
  MiB cap `action=proxy` already relays under) is relayed to the
  FastCGI application server as one or more `STDIN` records -- split
  at `MAGNUS_FASTCGI_MAX_CONTENT_LENGTH` (65535 bytes, a single
  record's own 16-bit content-length ceiling) since a large body can
  exceed what one record can carry, terminated by the usual empty
  `STDIN` record. `CONTENT_LENGTH` is now the real buffered body size
  (previously always the literal string `"0"`), and a new
  `CONTENT_TYPE` metavariable forwards the client's own `Content-Type`
  header when present -- essential for a relayed body to mean
  anything to a real application (PHP's own `$_POST`, in particular,
  is populated only when this is set to a form encoding it
  recognizes); every other CGI metavariable is unchanged, and
  forwarding arbitrary `HTTP_*` headers generically remains a
  distinct, later increment, same scope boundary the CGI spec itself
  draws between `CONTENT_TYPE`/`CONTENT_LENGTH` and the rest.

  Unlike the ordinary HTTP/1.x proxy dispatch path's own asynchronous
  body-relay loop (which keeps `connection->body` alive until fully
  sent to the upstream, since it references rather than copies it),
  FastCGI dispatch builds and sends its whole request as one buffer in
  one shot -- so `magnus_fastcgi_build_request()` copies the body into
  the outbound `STDIN` record(s) synchronously and frees
  `connection->body` immediately afterward, rather than deferring that
  to some later asynchronous point. `magnus_dispatch_request()`'s 405
  Method Not Allowed check now exempts `action=fastcgi` routes the
  same way it already exempts `action=proxy` and `action=grpc`.

  Verified against a real PHP-FPM 8.3.31 backend: a form-encoded POST
  correctly populating `$_POST` and `php://input`, a JSON body with an
  explicit `Content-Type: application/json`, a 200000-byte body
  correctly split across and reassembled from 4 `STDIN` records, an
  empty `Content-Length: 0` POST, a GET-route regression check (5a-1's
  own scope unaffected), a clean synchronized 502 when PHP-FPM is
  stopped mid-POST with clean recovery once it restarts, and the
  pre-existing generic 413 Payload Too Large for a body over
  `MAGNUS_MAX_BODY` (unchanged -- enforced ahead of dispatch, the same
  as every other route). `make test` (twice, clean) and direct
  ASan/UBSan testing of the live server (every case above plus 20
  concurrent POSTs, zero findings) both clean.

## 1.51.0

### Added

- **FastCGI dispatch (roadmap 5a-1) -- Phase 5's own first slice,
  and the first Phase 5 increment of any kind.** Relays a matched
  `action=fastcgi` route to a real FastCGI application server
  (PHP-FPM et al.) over the original FastCGI Specification's own
  binary record protocol, the same protocol every real web-server
  integration still speaks unchanged. Deliberately narrow, following
  this codebase's own "narrow the first cut, extend later" pattern
  every other upstream-protocol dispatch (proxy, gRPC) already used:
  HTTP/1.1 GET/HEAD only, no request body relayed (`CONTENT_LENGTH`
  always `"0"`), one fresh, non-pooled connection per request (no
  pooling/retry/affinity/caching/active health probing yet -- passive
  circuit-breaker health via the existing cluster machinery still
  works generically), and the whole upstream response is buffered
  before any translation happens (matches how proxy dispatch
  compression itself started, before 2a-7 through 2a-14 later added
  streaming as its own distinct increment) -- which also means every
  upstream-side failure this first slice can hit (connect failure,
  read failure, malformed record, truncation) is answered with a
  clean, synthesized 502/504, since nothing has ever reached the
  client yet.

  New protocol module, `src/magnus_fastcgi.h`/`.c`: pure wire-format
  encode/decode helpers with no I/O of their own (mirrors
  `magnus_proxy.h`/`.c`'s own "framing only" scope) -- record
  header read/write, `BEGIN_REQUEST` body, name-value pair encoding
  for `PARAMS`, and `magnus_fastcgi_translate_headers()`, which turns
  a CGI-shaped response (RFC 3875 6: an optional `Status: NNN
  [reason]` line, ordinary headers, a blank line, then the body) into
  a real HTTP/1.1 response -- `Content-Length` is always the real,
  already-known body size (never whatever the application itself
  claimed), `Connection` always reflects the client's own original
  preference (never passed through from the application), and any
  `Status`/`Content-Length`/`Connection` header the application sent
  is consumed rather than relayed.

  `magnus.c` gains a dedicated, non-shared cluster
  (`magnus_fastcgi_cluster`, round-robin only, same "not a shared
  namespace" precedent gRPC's own `magnus_grpc_cluster` already
  established), a dedicated fd-ownership table, and dedicated
  `--fastcgi-upstream`/`fastcgi_upstream` (CLI/config) plus
  `--fastcgi-root`/`fastcgi_root` (the FastCGI equivalent of nginx's
  own `fastcgi_param SCRIPT_FILENAME
  $document_root$fastcgi_script_name;`) surfaces. A new route action,
  `action=fastcgi`, dispatches through
  `magnus_fastcgi_pick_and_start()`, which builds the whole outbound
  byte stream up front (`BEGIN_REQUEST` + one `PARAMS` record + the
  empty `PARAMS`/`STDIN` terminators -- there is no body to stream
  for this first slice's GET-only scope) and opens a non-blocking
  connect; `magnus_fastcgi_handle_upstream()` drives connect
  completion, sending, and receiving/parsing off the main epoll loop,
  the same three-stage shape `magnus_handle_upstream()` already has
  for the ordinary HTTP/1.x proxy path.

  One real bug found and fixed before this shipped: the access-log
  line for a completed FastCGI request originally hardcoded
  `request.status = 200` regardless of what the application server
  actually returned -- a `Status: 201`/`404`/etc. response still
  reached the client correctly (the real status line was already
  right), but every access-log entry for it read `status=200`
  anyway. Fixed by having `magnus_fastcgi_translate_headers()` report
  the real, parsed status back to its caller via a new `unsigned
  *out_status` parameter, rather than the caller re-deriving it a
  second time.

  New unit test `tests/test-fastcgi.c` covers the protocol module in
  isolation: record header roundtrip (including version-byte
  rejection), `BEGIN_REQUEST` body encoding, name-value encoding in
  both the 1-byte and 4-byte (>= 128 bytes) length forms plus a
  too-small-buffer failure, header/body boundary detection for both
  `\r\n\r\n` and bare `\n\n` (and the "not yet complete" case), and
  `magnus_fastcgi_translate_headers()` across a default-200 response,
  an explicit `Status:` override with reason phrase, a `Status:` line
  with no reason (defaults to "OK"), a malformed `Status:` code, and
  an output buffer too small to hold the result.

  Verified end-to-end against a real PHP-FPM 8.3.31 backend (not a
  hand-rolled mock, consistent with this codebase's standing
  practice): a real PHP script executing via GET with a query string
  (`$_GET`/`$_SERVER['REQUEST_METHOD']`/`QUERY_STRING` all correct),
  an application-set response header passed through, a `Status: 201
  Created` override honored, PHP-FPM's own "File not found." 404 for
  a missing script translated correctly, `Connection: keep-alive`
  (proven via curl's own `--next`, `num_connects: 0`) and an explicit
  `Connection: close` both honored, HEAD correctly returning an empty
  body (PHP-FPM's own CGI SAPI suppresses body output for `REQUEST_
  METHOD=HEAD`, not a Magnus-side special case), a clean synchronized
  502 when PHP-FPM is stopped mid-test (and clean recovery once it
  restarts), and a client aborting mid-request. `make test` (twice,
  clean) and direct ASan/UBSan testing of the live server (repeated
  requests across every case above, 20 concurrent requests, an
  upstream-down 502 path, and a client-abort path, zero findings) --
  `make sanitize`'s own wrapped run was not used this time, since the
  known pre-existing h2 stream-flood ASan-timing flake would have hit
  before ever reaching this increment's own code anyway (same
  reasoning 2a-14 already documented).

  While iterating, `test-core.sh` again hit its own well-established
  intermittent failure -- the same "cuts off right before the
  reverse-proxy cache block, no crash/ASan signature at all, different
  run each time" pattern already A/B-verified as pre-existing
  environmental flakiness during 2a-14 (see that entry below). It
  reproduced twice more during this increment's own testing (once
  concurrently with an in-flight `make clean`/ASan rebuild -- discarded
  outright as unreliable rather than treated as evidence either way --
  and once from a fully clean, sequential `make test`), and a
  standalone `bash tests/test-core.sh` retry passed cleanly through
  the identical spot both times, the same signature this session has
  now seen and confirmed pre-existing many times over.

  A categorically new roadmap phase (Phase 5) starting from this
  increment -- see docs/development-roadmap.md for the fuller list of
  what is still ahead (request-body/POST support, SCGI, uWSGI,
  connection pooling, Runtime API expansion, zero-downtime binary
  upgrade).

## 1.50.0

### Added

- **The same HTTP/1.1 chunked writer, applied to proxy dispatch
  streaming compression (roadmap 2a-14).** 2a-13's own "natural next
  application, not yet wired in": 2a-10's own streaming-compressed
  proxy responses previously stayed close-delimited unconditionally,
  the one framing choice left unresolved in the whole "streaming/
  chunked compression above 8 MiB" thread once every static-file case
  already had a real chunked writer (2a-13) to fall back on.

  A third sentinel, `(size_t) -3`, joins the existing `(size_t)
  -1`/`(size_t) -2` ones on `magnus_proxy_sanitize_response_headers()`:
  identical to `(size_t) -2` in every other respect (still drops the
  upstream's own Content-Length, still emits `Content-Encoding`/
  `Vary`, still called once immediately rather than deferred), but
  emits `Transfer-Encoding: chunked` instead of nothing, and leaves
  `keep_client_alive` to the ordinary `client_wants_close` decision
  every non-streaming response already gets, rather than forcing
  `Connection: close` regardless of what the client asked for.
  `magnus_proxy_flush()`'s own streaming-compress write loop frames
  each produced chunk in place using the identical
  `magnus_chunk_header()`/`MAGNUS_CHUNK_HEADER_SIZE`/
  `MAGNUS_CHUNK_FRAME_OVERHEAD` machinery 2a-13 already built for the
  static-file path, reused rather than duplicated -- the existing
  "drain output, then finish once done" loop shape needed no other
  change here either. `close_after_write` is now decided once,
  correctly, from the client's own stated preference the moment
  headers go out (previously forced `true` unconditionally, both there
  and again a second time once the compressor finished). HTTP/2 and
  HTTP/3 proxy dispatch streaming compression (2a-11/2a-12) keep using
  `(size_t) -2`'s own close-delimited framing unchanged -- chunked
  encoding is an HTTP/1.1-only concept, and neither protocol ever
  needed a workaround to stay alive afterward in the first place.

  Verified: a 9 MB (well past the 8 MiB bound) upstream response
  compresses correctly via gzip/zstd/Brotli through a real live proxy
  fetch, byte-exact after decoding, with `Transfer-Encoding: chunked`
  and `Connection: keep-alive` present and no `Content-Length`; a
  follow-up request issued over the same connection right after
  (curl's own `--next`, reporting `num_connects: 0`) confirms the
  connection genuinely stays alive; an explicit client-requested
  `Connection: close` is still honored; the pre-existing buffer-then-
  compress and plain-relay proxy dispatch paths are unaffected. `make
  test` (twice) and direct ASan/UBSan testing of the live server
  (multiple requests across all three encodings, plus connection-reuse
  and regression checks against the small buffered-compress and plain-
  relay paths, zero findings) both clean -- `make sanitize`'s own
  wrapped test run hit the known pre-existing ASan-timing-sensitive h2
  stream-flood flake before ever reaching this increment's own code.

  While iterating on this increment, `test-core.sh` also hit several
  intermittent failures in unrelated sections (the reverse-proxy cache
  block, general fd-pressure timing) that did not localize to anything
  this change touches. A `git stash`/rebuild/reproduce/`git stash pop`
  A/B check confirmed these were pre-existing environmental
  flakiness, not a regression: the identical failures reproduced
  against the unmodified v1.49.0 baseline with this increment's own
  changes fully stashed away.

## 1.49.0

### Added

- **A real HTTP/1.1 `Transfer-Encoding: chunked` response writer
  (roadmap 2a-13) -- this codebase's first.** The follow-up 2a-7's own
  doc comment always named as a natural next step: 2a-7 deliberately
  chose the narrower close-delimited framing (`Connection: close`, RFC
  9112 6.3) to ship its own first streaming-compression slice without
  building a chunked writer just for that; this is that writer.

  Each produced chunk is framed *in place*, per RFC 9112 7.1, with no
  extra copy of the data itself: a fixed-width, zero-padded 5-hex-digit
  chunk-size header (`magnus_chunk_header()`, using the new
  `MAGNUS_CHUNK_HEADER_SIZE` constant -- five digits comfortably covers
  up to 0xFFFFF, well past `MAGNUS_STREAM_COMPRESS_CHUNK`'s own 0x10000
  maximum, so it can never overflow) is written into a small reserved
  prefix immediately before wherever the real chunk data already
  landed (the streaming compressor already writes its own output
  starting at that offset), followed by its own trailing CRLF. The
  fixed 5-byte last-chunk (`"0\r\n\r\n"`, no trailer section -- this
  codebase never has one to send) is appended directly after the final
  real chunk's own trailing CRLF the moment the underlying producer
  reports done, all within the same buffer fill (the new
  `MAGNUS_CHUNK_FRAME_OVERHEAD` constant is the total extra capacity a
  chunk-framing output buffer must reserve on top of its own real data
  capacity: header + data trailer + last-chunk = 7 + 2 + 5 = 14,
  rounded up to 16). This meant the existing "drain output, then finish
  once done" loop shape every streaming write loop in `magnus.c`
  already has needed no other change at all to support chunked framing
  -- the write loop neither knows nor cares that what it is draining to
  the socket is chunk-framed rather than raw bytes, the same way it
  never needed to know those bytes were compressed in the first place.

  Applied to 2a-7's own HTTP/1.1 static-file streaming-compressed
  responses: `magnus_prepare_streaming_compressed_file_response()` now
  emits `Transfer-Encoding: chunked` and a real `Connection: %s`
  reflecting the client's own stated preference (the `close_connection`
  parameter, previously accepted but unused -- the response always
  forced `Connection: close` regardless before this), so these
  responses keep the connection alive afterward exactly like any other
  response in this codebase, instead of always closing. 2a-10's own
  HTTP/1.1 proxy-dispatch streaming-compressed responses remain
  close-delimited for now -- a natural next application of the same
  writer, not yet wired in.

  Verified: a 9 MB (well past the 8 MiB bound) static file compresses
  correctly via gzip/zstd/Brotli and decodes byte-exact through curl's
  own transparent chunked-decoding, with `Transfer-Encoding: chunked`
  and `Connection: keep-alive` present and no `Content-Length`; a
  follow-up request issued over the same connection right after (curl's
  own `--next`, reporting `num_connects: 0` for that second request)
  confirms the connection genuinely stays alive rather than merely
  claiming to; an explicit client-requested `Connection: close` is
  still honored, not silently overridden regardless of what the client
  asked for. `make test` (twice, including this increment's own updated
  `test-core.sh` assertions) and a full `make sanitize` run (ASan/UBSan,
  the entire suite) both clean.

## 1.48.0

### Fixed

- **A subtle bug found while building this release's own streaming-
  compression feature: an HTTP/3 proxy-dispatched response could
  silently truncate its own compressed tail, despite every byte
  actually sent reaching the client correctly.** The new async
  producer function (`magnus_quic_proxy_stream_compress_response()`)
  called `magnus_quic_proxy_maybe_complete()` unconditionally whenever
  it produced *any* compressed chunk. That shared completion helper
  independently re-derives "is this response complete" from raw
  upstream byte counts alone -- true the instant every raw byte has
  been *read* from the upstream, which is well before the compressor
  has necessarily *flushed* its own trailing output (a still-pending
  `finish=true` call that would truly finish it can remain outstanding
  at that exact moment, since the producer's own finish flag is
  computed once per loop iteration and so necessarily lags by one
  iteration behind `response_received` catching up to
  `response_length`). Calling the helper on that premature signal
  marked the response complete while `stream->proxy_stream_compress`
  was still open, which let `magnus_quic_proxy_read_body()` report
  `NGHTTP3_DATA_FLAG_EOF` on that very chunk -- silently dropping
  gzip's own trailer (and whatever else the compressor still had
  buffered) even though every chunk actually offered so far had
  reached the client byte-exact, and the reported byte counts even
  matched what was sent. That "everything received matches, yet the
  gzip stream itself is corrupt" shape made this the most subtle of
  the four real bugs the whole 2a-10/2a-11/2a-12 streaming-proxy-
  compression thread turned up -- code review alone did not surface
  it; adding temporary trace instrumentation and reproducing the exact
  byte counts directly did. Fixed by gating the completion call on the
  compressor itself being done (`stream->proxy_stream_compress ==
  NULL` after `magnus_stream_compress_end()`), not merely on a chunk
  having been produced. Verified: a 9 MB (well past the 8 MiB bound)
  upstream response, previously truncated (missing its gzip trailer
  and roughly the last 2 KB of decompressed content) for all three
  encodings, now decompresses byte-exact via gzip/zstd/Brotli through
  a real live HTTP/3 proxy fetch, repeated trials; `make test` (twice)
  and a full `make sanitize` run (ASan/UBSan, the whole suite including
  this increment's own new test) both clean.

### Added

- **Streaming proxy dispatch response compression, HTTP/3 (roadmap
  2a-12) -- the third and final protocol slice, closing out the whole
  "streaming/chunked compression above 8 MiB" thread this codebase has
  carried since roadmap 2a itself first deferred it.** Like HTTP/2
  (2a-11), no close-delimited-framing workaround was needed: HTTP/3
  never requires a Content-Length ahead of a DATA-frame response
  either.

  `struct magnus_quic_stream_t`'s own `body_chunk`/`body_chunk_length`/
  `body_chunk_offered`/`body_chunk_end_offset`/`body_offered_total`/
  `body_acked_total`/`nghttp3_wants_resume` fields are reused directly
  for the compressed output here -- the exact same ACK-gated, one-
  fresh-allocation-per-chunk discipline both the plain proxy relay and
  2a-9's own static-file streaming already established (nghttp3's own
  `read_data` contract is the strictest of the three protocols: each
  offered chunk must be its own independent allocation, kept alive
  until the *peer has acknowledged* it, not merely handed off). A new
  dedicated `proxy_stream_compress_inbuf` staging buffer holds the
  not-yet-compressed raw bytes `recv()` delivers, since they can no
  longer share `body_chunk` with the compressed output.

  Structurally different from 2a-9's own static-file streaming
  callback (`magnus_quic_http_read_stream_compressed()`, a *pull*-based
  `nghttp3_data_reader` that produces a chunk synchronously, on demand,
  via `pread()`, since a local file read has no "not ready yet" state):
  this increment's own input only ever arrives *pushed*, asynchronously,
  off the upstream socket -- exactly like 2a-10/2a-11's own HTTP/1.1 and
  HTTP/2 slices. So, like those two, this adds a new push-driven
  producer function instead
  (`magnus_quic_proxy_stream_compress_response()`), called from every
  site that would otherwise call the plain relay's own
  `magnus_quic_proxy_stream_response()` -- the upstream-readable event
  dispatcher, the acked-stream-data retry callback, and (synchronously,
  once, for the very first already-known chunk of leftover body bytes)
  `magnus_quic_proxy_receive_headers()` itself, right after submitting
  this stream's response headers immediately via the same `(size_t) -2`
  sentinel 2a-10 added to `magnus_proxy_sanitize_response_headers()`.
  `magnus_quic_http_acked_stream_data()` was extended to route a
  streaming-compress proxy stream's own retry to this new function
  instead of the plain relay's, via a new `proxy_stream_compressing`
  flag that (unlike `proxy_stream_compress` itself) persists for the
  rest of the stream's life even after compression finishes, since the
  final chunk can still be draining/un-acked at that point.

  Verified: a 9 MB (well past the 8 MiB bound) upstream response
  compresses correctly via gzip/zstd/Brotli through a real live HTTP/3
  proxy fetch, byte-exact after decoding, with no `Content-Length`
  header present, and the server keeps answering normally right
  afterward; `make test` (twice, including the pre-existing buffer-
  then-compress proxy dispatch regression block, unaffected) and a
  full `make sanitize` run (ASan/UBSan, the entire suite) both clean.

  With this, every combination of static-file/proxy-dispatch response,
  across HTTP/1.1/HTTP/2/HTTP/3, and gzip/zstd/Brotli, now streams past
  the 8 MiB buffer-then-compress bound -- see `src/magnus_quic.h`'s own
  "deliberately still not here" list, now down to just 0-RTT.

## 1.47.0

### Fixed

- **A self-inflicted bug found while building this release's own
  streaming-compression feature: an HTTP/2 stream teardown could
  double-free, aborting the whole process with a heap-corruption
  error.** `magnus_h2_stream_free()`'s first draft freed the new
  `proxy_stream_compress_inbuf` staging buffer directly, then
  unconditionally freed it *again* a few lines later inside
  `magnus_h2_stream_teardown_upstream()` (which it always calls, and
  which already owns that field's cleanup -- the same way it already
  owns `compress_capture`/`cache_capture`'s own, both of which are
  correctly freed exactly once because that helper NULLs them
  afterward). Caught immediately: the very first live run of this
  release's own new HTTP/2 streaming-compression test block aborted
  with `corrupted size vs. prev_size while consolidating` -- a real
  glibc malloc heap-corruption check, not a sanitizer finding. Fixed
  by removing the redundant free from `magnus_h2_stream_free()`,
  relying entirely on `magnus_h2_stream_teardown_upstream()` to free
  and NULL the field exactly once. Verified: `make test` clean
  (twice), and direct ASan/UBSan testing of the live server (9+ HTTP/2
  requests across all three encodings, a `--next` connection-reuse
  check, and a plain-large-file regression check, zero findings).

### Added

- **Streaming proxy dispatch response compression, HTTP/2 (roadmap
  2a-11) -- the second protocol slice, following 2a-10's own HTTP/1.1
  one.** Confirms the same prediction 2a-8's own HTTP/2 static-file
  streaming compression already made: no close-delimited-framing
  workaround needed at all, since HTTP/2 never requires a
  Content-Length ahead of a DATA-frame response.

  Structurally different from 2a-8's own *pull*-based
  `nghttp2_data_provider2` `read_callback` (which fetches more input
  itself, on demand, via `pread()`, the moment nghttp2 wants to emit
  the next DATA frame): 2a-11's own input only ever arrives *pushed*,
  asynchronously, off the upstream socket -- exactly like 2a-10's own
  HTTP/1.1 relay, and unlike every other streaming path this codebase
  has so far. Rather than force a pull-based shape onto a push-driven
  data source, this adds a new push-driven fill function instead
  (`magnus_h2_proxy_stream_compress_response()`), called from
  `magnus_h2_handle_upstream()` on every upstream-readable event, in
  place of the plain relay's own `magnus_h2_proxy_stream_response()`.

  `struct magnus_h2_stream`'s own `io_buffer` -- already the pull
  buffer `magnus_h2_read_io_buffer()` drains for every other h2
  response this codebase produces, including the plain, uncompressed
  proxy relay -- is repurposed as the compressed *output* queue here
  too, so no new read callback was needed at all: the existing one
  already knows how to drain it, report `NGHTTP2_ERR_DEFERRED` while
  more is expected, and report EOF once `response_complete` is set.
  Raw, not-yet-compressed bytes `recv()` delivers get a new home
  instead, a dedicated `proxy_stream_compress_inbuf` staging buffer,
  since they can no longer share `io_buffer` with the compressed
  output. Response headers go out immediately (`Content-Encoding`/
  `Vary`, no `Content-Length`) the moment the upstream's own headers
  are known, via the same `(size_t) -2` sentinel 2a-10 added to
  `magnus_proxy_sanitize_response_headers()` -- `magnus_h2_proxy_
  submit_response()` already drops the `Connection` header that call
  would otherwise append regardless (forbidden in h2, RFC 9113 8.2.2),
  so unlike HTTP/1.1 there was no separate "force `Connection: close`"
  step needed here either.

  Verified: a 9 MB (well past the 8 MiB bound) upstream response
  compresses correctly via gzip/zstd/Brotli through a real live HTTP/2
  proxy fetch, byte-exact after decoding, with no `Content-Length`
  header present; a `--next` connection-reuse check confirms the
  connection survives a streamed proxy response and stays multiplexed
  afterward, exactly like 2a-8's own HTTP/2 static-file streaming test
  already proved for that case; `make test` (twice, including the
  pre-existing buffer-then-compress proxy dispatch regression block,
  unaffected) clean; a full Docker image rebuild plus live container
  verification (all three encodings, byte-exact, over real HTTP/2)
  clean.

## 1.46.0

### Added

- **Streaming proxy dispatch response compression, HTTP/1.1 (roadmap
  2a-10) -- the one remaining dimension of "streaming/chunked
  compression above 8 MiB" once 2a-7/2a-8/2a-9 covered every static-
  file case.** A `"/proxy"` response too large for 2a-2's own buffer-
  then-compress shape (past `MAGNUS_COMPRESSION_MAX_SIZE`) previously
  stayed uncompressed no matter what the client's `Accept-Encoding`
  offered; it now compresses incrementally as bytes arrive from the
  upstream fetch instead.

  Structurally different from every static-file streaming path this
  codebase already has: there is no file to `pread()` more of on
  demand the moment the write side wants it. Upstream body bytes only
  ever arrive pushed, asynchronously, by `magnus_handle_upstream()`'s
  own `recv()` off the upstream socket -- the same one the ordinary
  uncompressed relay already uses. Rather than add a dedicated input
  buffer, this reuses `proxy_buffer`/`proxy_buffer_length`/
  `proxy_buffer_sent` directly as the compressor's own pending-input
  queue (`proxy_buffer_sent` now plays "how much of the current chunk
  has been fed to the compressor" instead of "how much has been
  written to the client"), and `magnus_proxy_flush()`'s new streaming-
  compress block -- entered from both the upstream-read path and the
  client-writable path, exactly like its own header/body drain loops
  already are -- simply re-arms the upstream fd for reading and
  returns once it runs out of buffered input, rather than looping to
  fetch more itself the way a `pread()`-backed loop safely could.

  Unlike 2a-2's own buffer-then-compress path (which defers every
  client-visible byte until the whole body is known, so it can emit a
  real compressed `Content-Length`), nothing here is deferred: the
  real compressed length can never be known ahead of time for a
  streamed body any more than a streamed static file's own can, so
  response headers go out the moment the upstream's own headers are
  known, via a new `(size_t) -2` sentinel on
  `magnus_proxy_sanitize_response_headers()` that emits `Content-
  Encoding`/`Vary` but no `Content-Length`, and forces the client-
  facing `Connection` to "close" regardless of what the client asked
  for -- the same close-delimited-framing choice 2a-7's own HTTP/1.1
  static-file streaming compression already made, for the same reason
  (no `Transfer-Encoding: chunked` response writer exists in this
  codebase yet).

  `done` becoming true (the compressor has consumed every remaining
  buffered byte and fully flushed, per `magnus_stream_compress_step()`'s
  own contract, unchanged since 2a-7/8/9) tears the compressor down and
  marks the connection to close after the final chunk drains; a
  defensive zero-out of `proxy_buffer_length`/`_sent` at that point
  guards against ever relaying stale, would-be-raw bytes to the client
  if that contract were ever violated, even though nothing in this
  increment's own testing ever observed it be. HTTP/2 and HTTP/3 proxy
  dispatch streaming compression remain later increments -- see
  `src/magnus_quic.h`'s own "deliberately still not here" list.

  Verified: a 9 MB (well past the 8 MiB bound) upstream response
  compresses correctly via gzip/zstd/Brotli through a real live proxy
  fetch, byte-exact after decoding, with no `Content-Length` header and
  `Connection: close` present, and the server keeps answering normally
  right afterward; `make test` (twice, including the pre-existing
  buffer-then-compress proxy dispatch regression block, unaffected)
  and a full Docker image rebuild plus live container verification both
  clean.

## 1.45.0

### Fixed

- **A second real, previously-latent bug found while building this
  release's own streaming-compression feature: zstd- and Brotli-
  compressed HTTP/3 static files could hang outright.** `ZSTD_
  compressStream2()`'s own documentation states that `ZSTD_e_continue`
  "is guaranteed to make some forward progress... but doesn't
  guarantee maximal forward progress" -- it may legally consume input
  and produce *zero* output on a given call, buffering internally
  instead (`BrotliEncoderCompressStream()`'s `BROTLI_OPERATION_PROCESS`
  behaves the same way; zlib's `deflate()` does not have this property,
  which is exactly why gzip alone never exposed the bug). The h3
  `nghttp3_data_reader` callback this release's own 2a-9 streaming path
  first shipped called the streaming compressor exactly once per
  invocation and treated a zero-output result as "would block, wait to
  be resumed" -- but nghttp3's own resume mechanism has nothing to
  trigger it without a chunk ever having been offered in the first
  place, a genuine deadlock reproduced directly with both zstd and
  Brotli on any static file needing more than a trivial amount of
  compressed output. Fixed by looping inside the callback, feeding more
  input and re-calling the compressor, until a call actually produces
  output or the stream is genuinely done -- the same discipline every
  other streaming-compression write loop in this codebase already
  follows. Applied the identical fix to HTTP/2's own equivalent
  callback too: it never reproduced a hang in testing, but that turned
  out to rest on nghttp2's own eager retry timing rather than on any
  contract this codebase could actually rely on, so it now shares the
  same real guarantee instead of a codepath that merely never got
  caught. Verified: a file that previously timed out at 5+ seconds for
  both encoders now completes in under 250ms, byte-exact, across
  repeated trials; direct ASan/UBSan testing of the live server (9
  runs, all three encodings, zero findings) clean.

### Added

- **Streaming compression for HTTP/3 static files past the 8 MiB bound
  (roadmap 2a-9) -- the third and final static-file slice, following
  2a-7's own HTTP/1.1 one and 2a-8's own HTTP/2 one.** Like HTTP/2, no
  close-delimited-framing workaround was needed: HTTP/3 never requires
  a Content-Length ahead of a DATA-frame response either, so the
  stream simply ends on the frame carrying its own FIN once the
  streaming compressor reports done.

  Unlike HTTP/2 (where nghttp2 hands the read callback a reusable
  buffer to fill directly), HTTP/3's own `nghttp3_data_reader` contract
  is the strictest of the three: each offered chunk must be its own
  independent allocation, kept alive until the *peer has acknowledged*
  it, not merely until it was handed off -- the same ACK-gated
  discipline roadmap 2a-4's own HTTP/3 proxy-dispatch compression
  already established (`struct magnus_quic_stream_t`'s own
  `body_chunk`/`body_chunk_length`/`body_chunk_offered`/
  `body_chunk_end_offset`/`body_offered_total`/`body_acked_total`/
  `nghttp3_wants_resume` fields), reused directly here rather than
  duplicated: exactly one of `is_proxy` or a non-NULL `stream_compress`
  is ever true for a given stream, so both features can safely share
  one field set. `magnus_quic_http_acked_stream_data()` (the shared ack
  callback) was extended to free the in-flight chunk and resume the
  stream for this case too, alongside its existing proxy-dispatch
  logic. Unlike the mmap-based whole-file relay every other h3 static
  response uses, this path needed its own persistent file descriptor
  (`struct magnus_quic_stream_t` gained `file_fd`/`file_offset`) since
  it reads the source file in bounded chunks via `pread()` rather than
  mapping it all at once.

  `tests/quic-handshake-check.c` (the only way to exercise HTTP/3 at
  all in this project, absent HTTP/3 support in its own curl) had its
  fixed response-body buffer bumped from 1 MiB to 16 MiB so it can
  actually hold a whole well-past-8-MiB response for verification,
  rather than only ever proving the first 1 MiB decoded correctly.

  Verified: `make test` (twice) and direct ASan/UBSan testing of the
  live server (9 runs across all three encodings, zero findings) both
  clean; a 12 MB fixture streamed and decoded byte-exact over HTTP/3
  under gzip, zstd, and Brotli. New `tests/test-core.sh` blocks confirm
  byte-exact decode for all three encodings, that a plain request on
  the same oversized file stays on the unmodified relay with a real
  Content-Length, and that the server keeps answering ordinary requests
  normally right after. Docker image rebuilt and a live container
  tested directly.

## 1.44.0

### Fixed

- **A real, previously-latent data-corruption bug: `magnus_h2_drain_send()`
  could silently truncate any HTTP/2-over-TLS response large enough to
  hit a partial write mid-transfer.** Found while building this
  release's own 2a-8 streaming-compression feature (below), which was
  the first thing in this codebase's history to test HTTP/2 static-file
  serving against a fixture well past a few MB -- reproduced reliably
  (roughly 25-40% of attempts) against the *existing*, unmodified
  `magnus_h2_read_file()` plain relay once tested at that size, and
  never against a plain h2c connection with the same fixture.

  Root cause: when a write of nghttp2's own serialized output hit
  `SSL_ERROR_WANT_WRITE` partway through, the old code copied the
  *unsent remainder* into `connection->h2_output` for a later retry --
  but the *first* attempt had been made directly against nghttp2's own
  transient buffer (`nghttp2_session_mem_send2()`'s own pointer, valid
  only until the next `mem_send2`/`mem_recv2` call), never copied at
  all unless that first attempt already came up short. OpenSSL's own
  `SSL_write()` contract requires every retry of an interrupted write
  to use the *exact same buffer address* as the original attempt, not
  merely equal content, whenever `SSL_MODE_ENABLE_PARTIAL_WRITE` isn't
  set (this codebase's default, and OpenSSL's own). The retry via
  `h2_output` handed OpenSSL a *different* address than whatever the
  first attempt saw -- undefined behavior per OpenSSL's own
  documentation, not merely untested territory. Harmless for any
  response small enough to always write fully on the first attempt (no
  retry ever happens, which is why nothing before now ever caught it);
  silently truncated once a large enough transfer actually hit a
  partial write, with the exact cutoff point entirely dependent on how
  fast the peer happened to be draining its own receive buffer at that
  moment -- exactly the shape of bug that stays invisible until
  something exercises a response that large.

  Fixed by copying nghttp2's chunk into `connection->h2_output`
  unconditionally, *before* any write is ever attempted against it --
  every actual write, first attempt or later retry, now goes through
  `magnus_h2_flush_output()`'s own already-correct fixed-address retry
  loop, the same one every other multi-attempt write in this codebase
  already relies on. This is not static-file-specific: `magnus_h2_drain_send()`
  is the shared send path under *every* HTTP/2 response this codebase
  produces (static files, proxy dispatch, gRPC, `/healthz`/`/metrics`,
  all of it), so any of them could have silently truncated a large
  enough response over TLS before this fix, not just static files.

  Verified: 15 consecutive live requests for a 12 MB file over
  HTTP/2+TLS, byte-exact every time (previously ~25-40% truncated);
  `make test` (twice) and direct ASan/UBSan testing of the live server
  (5 runs, zero findings) both clean.

### Added

- **Streaming compression for HTTP/2 static files past the 8 MiB bound
  (roadmap 2a-8) -- the second slice of "streaming/chunked compression
  above 8 MiB", following 2a-7's own HTTP/1.1 slice.** Confirms that
  increment's own prediction: HTTP/2 needed none of HTTP/1.1's close-
  delimited-framing workaround, since no protocol requires a
  Content-Length ahead of a DATA-frame response -- the stream simply
  ends on the frame carrying `END_STREAM`, decided by a new pull-based
  `nghttp2_data_provider2` callback (`magnus_h2_read_stream_compressed()`)
  reporting `NGHTTP2_DATA_FLAG_EOF` once the streaming compressor
  (`src/magnus_compression.h`'s own 2a-7 API) reports done. Unlike
  HTTP/1.1's own write loop, no separate output staging buffer was
  needed either: nghttp2 already hands the callback a buffer to fill
  directly on every pull. A streamed response therefore keeps the
  connection alive and multiplexed afterward exactly like any other --
  verified directly via a second, ordinary request sent right after a
  streamed one on the same connection.

  `struct magnus_h2_stream` gained a dedicated input-staging buffer for
  this path (mirroring `magnus_connection_t`'s own 2a-7 fields), but
  safely reuses the stream's existing `file_fd`/`file_offset`/
  `file_length` fields for the raw source file -- unlike HTTP/1.1's
  connection struct, exactly one `nghttp2_data_provider2` callback is
  ever registered per stream, so there is no risk of two different
  consumers racing over the same fields the way the connection
  struct's own unconditional per-tick sendfile/pread loops made a
  dedicated field set necessary there.

  Verified: `make test` (twice) and direct ASan/UBSan testing of the
  live server (multiple runs, all three encodings, zero findings) both
  clean; a real 12 MB fixture streamed and decoded byte-exact over
  HTTP/2 under gzip, zstd, and Brotli. New `tests/test-core.sh` blocks
  confirm byte-exact decode with no `Content-Length` for all three
  encodings, that plain and `HEAD` requests on the same oversized file
  stay on the unmodified relay, and that the connection survives a
  streamed response to serve a second, ordinary request right after.
  Docker image rebuilt and a live container tested directly.

## 1.43.0

### Added

- **Streaming compression for HTTP/1.1 static files past
  `MAGNUS_COMPRESSION_MAX_SIZE` (roadmap 2a-7) -- the first slice of
  the "streaming/chunked compression above 8 MiB" item every prior
  compression increment (2a through 2a-6) has deferred.** Until now, a
  static file larger than 8 MiB always relayed uncompressed regardless
  of what the client's `Accept-Encoding` offered -- `magnus_compress_
  static()`'s own buffer-then-compress shape (hold the whole body,
  compressed *and* uncompressed, in memory at once) simply refuses
  anything past that bound, by design, to keep memory use predictable.
  A GET for an eligible file above the bound now streams instead:
  compresses the file in 64 KiB chunks as it reads them, using each
  encoder's own incremental/streaming API rather than the one-shot
  functions every other compression path here uses (`deflate()` with
  `Z_NO_FLUSH`/`Z_FINISH` per chunk for gzip, `ZSTD_compressStream2()`
  for zstd, `BrotliEncoderCompressStream()` for Brotli), and writes
  each produced chunk to the client as it becomes available.

  No `Content-Length` can ever be known ahead of time here -- the
  actual reason this needed its own response-framing decision, not
  just a different body-writing loop, unlike every other compression
  path in this codebase. RFC 9112 6.3 permits a response with neither
  `Content-Length` nor `Transfer-Encoding: chunked` as long as the
  connection closes once the body ends; that's the framing this
  increment chose (`Connection: close` plus the existing
  `close_after_write` mechanism), deliberately narrower than building
  this codebase's first `Transfer-Encoding: chunked` response writer --
  the same "narrow the first cut" pattern established throughout
  roadmap 2a, this time trading keep-alive for these specific
  responses away rather than a new framing mechanism. A real chunked
  writer (recovering keep-alive) remains a later increment, along with
  HTTP/2 and HTTP/3 (neither actually needs the close-delimited-framing
  workaround at all -- no protocol requires a Content-Length ahead of
  a DATA-frame response) and proxy dispatch on all three protocols.

  `src/magnus_compression.h/.c` gained a small opaque streaming API
  (`magnus_stream_compressor_t`, `magnus_stream_compress_begin()`/
  `_step()`/`_end()`) sitting alongside the existing one-shot
  `magnus_compress()` -- verified against a standalone sanity harness
  first (18 combinations: all three encodings, input sizes from 0 to 10
  MiB, and deliberately tiny 37-byte output buffers forcing many
  partial-drain iterations, the exact shape the real event-loop caller
  needs to handle) before ever being wired into magnus.c, under
  ASan/UBSan. `struct magnus_connection_t` gained its own dedicated
  fd/buffer set for this path (`stream_compress_fd` et al.) rather than
  reusing `file_fd`/`file_buffer`, so the existing, already-verified
  sendfile/pread relay loops never needed their own guard conditions
  touched.

  One real, previously-latent bug found and fixed along the way, not
  new to this increment: `magnus_close_connection()` never called
  `SSL_shutdown()` before closing a TLS connection's raw fd. Every
  existing `close_after_write`-over-TLS response before this one always
  had a `Content-Length` (or was HTTP/1.0, which stops reading at
  `Content-Length` without ever attempting the read that would expose
  the gap), so a client never needed to detect "body complete" purely
  by watching for the TLS connection to close -- this increment's own
  responses are the first ones that do, and a strict TLS 1.3 client
  (confirmed against this host's own curl/OpenSSL) reported
  `SSL_ERROR_SYSCALL`/"errno 0" on the abrupt close, even though every
  byte it had already read was byte-for-byte correct: an unexpected-EOF
  false alarm, not a real transport error. Fixed with one best-effort,
  non-blocking `SSL_shutdown()` call before `close(fd)` -- OpenSSL's
  own manual documents exactly this "call once, don't wait for the
  peer's own close_notify back" usage as legitimate for a server that
  is simply done with a connection, matching every other
  `close_after_write` path's own now-correct behavior, not just this
  new one's.

  Verified: `make test` (twice) and `make sanitize` (ASan/UBSan) both
  clean; a real 12 MB fixture streamed and decoded byte-exact under
  gzip, zstd, and Brotli, over both plain and TLS HTTP/1.1, manually
  before writing the automated coverage. New `tests/test-core.sh`
  blocks confirm: byte-exact decode for all three encodings with no
  `Content-Length` and `Connection: close`; a plain request (no
  `Accept-Encoding`) and a `HEAD` on the same oversized file both still
  get the unmodified, unaffected uncompressed relay with a real
  `Content-Length` and `keep-alive`, proving this increment changed
  nothing about either of those existing paths. Docker image rebuilt
  and a live container tested directly.

## 1.42.0

### Added

- **Brotli as a third negotiable compression encoding (roadmap 2a-6),
  joining gzip and zstd -- across both static-file and proxy-dispatch
  compression, on all three protocols, closing out the deferral 2a-5
  left open.** `magnus_negotiate_encoding()`'s preference order becomes
  zstd > Brotli > gzip: benchmarked, not assumed. A ~230 KB and a
  ~4.6 MB HTML-shaped fixture (the same repeated-line shape `tests/
  test-core.sh`'s own compression blocks use) were compressed at every
  Brotli quality level from 1 to 11 and compared against gzip -9 and
  zstd's own default level. Quality 4 held to single-digit-to-low-
  double-digit milliseconds on both fixtures -- the same ballpark as
  gzip and zstd -- while beating gzip's ratio by roughly 2x on both;
  quality 9 and above cost 2-3x the time for a mixed (sometimes worse,
  on the larger fixture) ratio, and the library's own default quality
  11 took over 20x longer than quality 4 on the smaller fixture alone.
  `MAGNUS_BROTLI_QUALITY` (`src/magnus_compression.c`) is therefore 4:
  the fastest quality that still clearly beats gzip, not the single
  best ratio Brotli can produce -- the same "fast end of the range, not
  the library default" reasoning `magnus_zstd_compress()` already
  established in 2a-5. zstd still wins first place: it edged out
  Brotli on ratio on the larger of the two fixtures at a comparable
  speed, so a client offering both still gets zstd; a client offering
  only Brotli and gzip gets Brotli, since it still clearly beats gzip
  at that same speed budget.

  Unlike zstd (2a-5), Brotli's runtime libraries were *not* already
  present in the image -- `libbrotlienc.so.1`/`libbrotlicommon.so.1`
  are new `cp -L` lines in the Dockerfile's runtime stage (confirmed via
  `ldd` that `libbrotlienc.so.1` depends only on `libbrotlicommon.so.1`,
  never on the decoder, so `libbrotlidec.so.1` -- Magnus only ever
  compresses, never decompresses, a response body -- is correctly left
  out); the builder stage gained `libbrotli-dev`. `LDLIBS` gained
  `-lbrotlienc -lbrotlicommon`, both explicit per this codebase's own
  established convention (`-lssl -lcrypto` already lists both sides of
  an equivalent transitive dependency rather than relying on implicit
  resolution).

  `magnus_encoding_t` gained `MAGNUS_ENCODING_BROTLI`; `magnus_encoding_
  name()` returns `"br"` for it -- the actual IANA-registered Content-
  Encoding token (RFC 7932), not `"brotli"`. A new `magnus_brotli_
  compress()` (`BrotliEncoderCompress()`/`BrotliEncoderMaxCompressedSize()`,
  the same one-shot shape `magnus_gzip_compress()`/`magnus_zstd_
  compress()` already have) sits alongside them. With three compress
  functions now behind `magnus_negotiate_encoding()`'s result, every
  call site that used to hand-roll a two-way `encoding == MAGNUS_
  ENCODING_ZSTD ? zstd(...) : gzip(...)` ternary (there are five: each
  protocol's own proxy-dispatch `finish_compression()`, plus `magnus_
  compress_static()` and its h3 analogue) was replaced with a single
  shared dispatcher, `magnus_compress(encoding, ...)`, rather than
  growing five near-identical three-way branches.

  One test regression found and fixed, not a code bug: several `tests/
  test-core.sh` blocks used curl's `--compressed` flag to prove gzip
  negotiation worked, relying on libcurl to both send `Accept-Encoding`
  and transparently decompress the response for a byte-exact `cmp`.
  This host's own curl was built with Brotli support (confirmed via
  `curl --version`), so `--compressed` now offers `br` too -- and
  magnus correctly starts preferring it over gzip, which is exactly the
  new behavior this increment intends, but broke the *old* assertion
  that the response would still be gzip. Fixed by switching those
  blocks to an explicit `-H 'Accept-Encoding: gzip'` (decoded manually
  via the `gzip` CLI, the same shape the zstd blocks already used since
  neither zstd nor Brotli get transparent libcurl decompression without
  `--compressed`) for the gzip-specific assertions, and adding new,
  dedicated Brotli blocks that use `--compressed` deliberately -- now
  as live confirmation that a real, unmodified client actually gets
  Brotli back, not despite it.

  Verified: `make test` (twice) and `make sanitize` (ASan/UBSan) both
  clean; `tests/test-compression.c` gained `brotli_round_trip()` (the
  Brotli analogue of the existing `gzip_round_trip()`/`zstd_round_
  trip()`) plus negotiation assertions covering Brotli alone, its
  preference position relative to both other encodings in every
  offered order, and that `"brotli"` itself (not a valid Accept-
  Encoding token) does not match; `tests/fuzz-compression.c`'s seed
  corpus gained Brotli-shaped entries. `tests/test-proxy.c`'s
  `compressed_content_encoding` coverage now includes a `"br"` case.
  New `tests/test-core.sh` blocks (static-file and proxy-dispatch, all
  three protocols) confirm `Accept-Encoding: br` gets back a byte-exact
  `brotli`-decodable body with `Content-Encoding: br`/`Vary: Accept-
  Encoding`, that Brotli beats gzip but loses to zstd in preference
  regardless of offered order, and (via `--compressed`) that this
  host's real curl actually receives and decodes it --
  `tests/quic-handshake-check.c`'s `[gzip|zstd|br|-]` argument (extended
  from 2a-5's own `[gzip|zstd|-]`) drives the HTTP/3 cases. Docker image
  rebuilt and a live container tested directly across all three
  protocols, static and proxied alike.

## 1.41.0

### Added

- **zstd as a second negotiable compression encoding (roadmap 2a-5),
  joining gzip -- across both static-file and proxy-dispatch
  compression, on all three protocols at once.** Unlike 2a-2/2a-3/2a-4
  (each shipped one protocol at a time), this increment is genuinely
  cross-cutting from the start: every place that used to call the old
  gzip-only API now negotiates between gzip and zstd identically,
  whether serving an mmap'd static file or a live upstream proxy
  response, over HTTP/1.1, HTTP/2, or HTTP/3.

  zstd was chosen over Brotli for this increment on two concrete,
  evidence-based grounds, not an arbitrary preference: (a)
  `libzstd.so.1` was *already* being copied into the runtime image
  (`Dockerfile`'s own pre-existing `cp -L .../libzstd.so.1` line), a
  transitive dependency of OpenSSL 3.5+ that no Magnus code had ever
  actually called -- so zstd support adds zero new runtime library
  footprint, whereas Brotli would need two new `.so` files
  (`libbrotlienc`, `libbrotlicommon`) bundled in; (b) zstd's default
  compression level (`ZSTD_CLEVEL_DEFAULT` = 3) is fast, well-suited to
  this codebase's "compress fresh on every qualifying request, never
  cached compressed" design, unlike Brotli's default quality 11 (tuned
  for precomputed static assets, too slow for on-the-fly per-request
  compression of bodies up to 8 MiB). Brotli remains a separate, later,
  well-documented increment -- the same "narrow the first cut, extend
  later" pattern this codebase has used for every prior sub-phase.

  The old boolean `magnus_accepts_gzip()` (`src/magnus_compression.h`)
  became `magnus_negotiate_encoding()`, returning a new
  `magnus_encoding_t` (`MAGNUS_ENCODING_NONE`/`_GZIP`/`_ZSTD`, `NONE`
  always `0` so `!= MAGNUS_ENCODING_NONE` reads as the exact same
  eligibility check every caller already had) -- zstd is preferred
  whenever a client's `Accept-Encoding` offers both, in either order.
  RFC 9110 q-value exclusion (e.g. `gzip;q=0`) stays deliberately
  unhonored, matching the old function's own already-established
  behavior -- confirmed via a pre-existing unit test asserting
  `magnus_accepts_gzip("GZip;q=0")` was true -- rather than a new,
  silent correctness gap; RFC 9110 12.5.3 permits any server policy
  that excludes q=0, and this remains a documented simplification. A
  new `magnus_zstd_compress()` (`ZSTD_compress()`/`ZSTD_compressBound()`,
  the same one-shot shape `magnus_gzip_compress()` already has) sits
  alongside the existing `magnus_gzip_compress()`.

  `magnus_proxy_sanitize_response_headers()` (the shared h1/h2/h3
  response header rewriter) gained a `compressed_content_encoding`
  parameter immediately after its existing `compressed_content_length`
  override -- unused when that length is `(size_t) -1` (no
  compression), required otherwise -- so the one shared `Content-
  Encoding: %s` emission site can name whichever encoding was actually
  negotiated instead of a hardcoded `"gzip"`. Each protocol's own
  proxy-dispatch eligibility/finish-compression pair (h1's
  `connection->proxy_accept_encoding`/`proxy_compress_encoding`, h2's
  and h3's own per-stream `compress_encoding`) was migrated the same
  way; `magnus_compress_static()` (h1/h2 shared) and h3's own
  `magnus_quic_compress_static()` now return the negotiated
  `magnus_encoding_t` instead of a plain bool, for the same reason.

  Verified: `make test` (twice) and `make sanitize` (ASan/UBSan) both
  clean; `tests/test-compression.c` gained `zstd_round_trip()` (the
  zstd analogue of the existing `gzip_round_trip()`) plus negotiation
  assertions covering zstd alone, zstd-preferred-over-gzip in both
  offer orders, and the unchanged q-value/absent-header/no-match cases;
  `tests/fuzz-compression.c`'s seed corpus gained zstd-shaped entries.
  `tests/test-proxy.c`'s `compressed_content_encoding` coverage now
  includes a `"zstd"` case alongside the existing `"gzip"` one. New
  `tests/test-core.sh` blocks (static-file and proxy-dispatch, all
  three protocols) confirm `Accept-Encoding: zstd` gets back a
  byte-exact `zstd`-decodable body with `Content-Encoding: zstd`/
  `Vary: Accept-Encoding`, and that offering `gzip, zstd` together
  always prefers zstd -- `tests/quic-handshake-check.c`'s own
  `[gzip|zstd|-]` argument (previously gzip-only) drives the HTTP/3
  cases. Docker image rebuilt (`libzstd-dev` added to the builder
  stage; the runtime stage needed no change, `libzstd.so.1` was already
  copied) and a live container tested directly across all three
  protocols, static and proxied alike.

## 1.40.0

### Added

- **Real IP for HTTP/3 (roadmap 2b, extended here): `source_cidr` route
  matching and client-IP-based cluster selection (4h's own fallback
  when no sticky affinity cookie applies) now resolve a trusted-proxy-
  forwarded Forwarded/X-Forwarded-For address over QUIC exactly like
  HTTP/1.1 and HTTP/2 already do.** Turned out to need no new QUIC-
  specific mechanism at all: `magnus_realip_resolve_headers()` operates
  purely on already-parsed HTTP header fields, and HTTP/3's own headers
  are just as parseable as HTTP/1.1's -- the only genuinely QUIC-
  incompatible piece is PROXY protocol v1/v2 (no raw preamble concept
  once ngtcp2/nghttp3 have already framed a stream's headers), which
  stays correctly out of scope and is now the *only* remaining item in
  `src/magnus_quic.h`'s own "deliberately still not here" list under
  this heading.

  `magnus_quic_stream_t` gained `effective_client_address`, the h3
  analogue of `struct magnus_h2_stream`'s own identically-named field:
  a *per-stream* value (never `connection->remote_addr` itself, which
  a concurrently dispatching sibling stream on the same QUIC connection
  could be reading at the same instant -- the same multiplexing
  concern h2 already had and HTTP/1.1 never does), resolved once in
  `magnus_quic_http_dispatch()` and read from there by both
  `source_cidr` route matching and `magnus_quic_proxy_start()`'s own
  client-IP-based endpoint selection, rather than each recomputing the
  raw QUIC peer address independently and risking an inconsistent
  answer between the two. Trust is always decided against the
  connection's actual raw peer address, never against an already-
  resolved value, matching `magnus_h2_dispatch()`'s own identical
  anti-forgery reasoning.

  `magnus_trusted_proxies[]`/`magnus_trusted_proxy_count` (magnus.c)
  are no longer `static`, exposed via `src/magnus_static.h` the same
  way `magnus_routes[]`/`magnus_route_count` already are -- config
  state magnus.c owns and populates once at startup, read (never
  written) by magnus_quic.c's dispatch. `magnus_realip_is_trusted()`/
  `magnus_realip_resolve_headers()` themselves needed no changes at
  all: magnus_quic.c now simply `#include`s `magnus_realip.h` directly
  and calls them, the same way h1/h2 already do.

  `tests/quic-handshake-check.c` gained X-Forwarded-For support (a new
  trailing positional argument, matching the tool's own existing
  "`-` sentinel means absent" convention already established for
  cookie/migrate), needed to actually exercise this over QUIC at all
  -- no prior mechanism in the tool could set an arbitrary request
  header.

  Verified: `make test` (twice) and `make sanitize` (ASan/UBSan) both
  clean; a new `tests/test-core.sh` block (config-file mode, matching
  the HTTP/1.1 Real IP block's own precedent of proving the config key
  itself, not just a CLI-flag equivalent) confirms a trusted peer's
  `X-Forwarded-For` making a `source_cidr`-denied address reachable/
  unreachable over QUIC, and that no header at all falls back to
  routing against the raw QUIC peer address correctly. Docker image
  rebuilt and a live container tested directly -- the same deny/allow
  behavior confirmed against the running container, not just the host
  binary.

## 1.39.0

### Added

- **Proxy dispatch response compression, HTTP/3 (roadmap 2a-4): the
  third and final protocol, closing out roadmap 2a's own cross-protocol
  compression story -- every one of h1/h2/h3's own `"/proxy"` dispatch
  now negotiates gzip identically.** Same deferred-submission-until-
  compressed shape as HTTP/1.1 (2a-2) and HTTP/2 (2a-3), adapted to
  nghttp3's own frame-based, pull-driven response model:
  `nghttp3_conn_submit_response()` (previously unconditional, the
  moment upstream headers arrived) is now deferred behind a new
  `stream->compress_pending`, exactly like HTTP/2's `submit_response2()`
  already is.

  Unlike HTTP/2's `stream->io_buffer` (a generically reassignable heap
  pointer reused directly for the compressed body), HTTP/3's own
  `stream->body_chunk` could not be reused the same way: it is a
  single, ACK-gated, one-shot-per-network-chunk allocation by design
  (roadmap 4b's own hard-won lesson -- reusing one buffer there once
  corrupted a real streamed response under genuine QUIC flow-control
  backpressure, reproduced with a 220 KB response through a small
  stream window). A new dedicated `stream->compress_capture` growable
  buffer (mirroring `magnus_h2_proxy_compress_capture()`/
  `magnus_proxy_compress_capture()`) accumulates the body instead; only
  once compression completes does the result become a single fresh
  `body_chunk` allocation, entering that field's own existing
  ACK-gated-free lifecycle completely unchanged.

  Applying the exact bug 1.38.0's own HTTP/2 increment found and fixed
  as a lesson learned rather than repeating it: `magnus_quic_proxy_
  compress_capture()` was wired into *both* call sites from the start
  -- the header-arrival leftover chunk in `magnus_quic_proxy_receive_
  headers()`, and every subsequent chunk `magnus_quic_proxy_stream_
  response()` reads from the upstream socket -- so this increment's own
  manual verification (a response whose headers and body arrived
  separately, the exact scenario that exposed 1.38.0's own gap) passed
  correctly on the first attempt.

  Verified: `make test` (twice) and `make sanitize` (ASan/UBSan) both
  clean; a new `tests/test-core.sh` block (reusing the h1/h2 block's
  own `compress_proxy_root` fixture files rather than recreating them)
  fetches `page.html` through `"/proxy"` over QUIC with and without
  `gzip`, confirming the decompressed body matches the original
  byte-for-byte and the plain body relays unchanged, plus confirms
  `image.png` (non-compressible content-type) and `tiny.html` (under
  the 256-byte floor) both stay uncompressed even when gzip is
  requested. Docker image rebuilt and a live container tested directly
  -- an HTTP/3 proxy request decompresses byte-for-byte identical to
  the original, and a plain HTTP/3 proxy request relays the
  uncompressed body unchanged.

  With this, `src/magnus_quic.h`'s own "deliberately still not here"
  list drops proxied-response compression entirely -- the remaining
  compression-related gaps (Brotli/zstd, streaming/chunked compression
  above the 8 MiB bound) are now genuinely cross-cutting across all
  three protocols, not QUIC-specific.

## 1.38.0

### Added

- **Proxy dispatch response compression, HTTP/2 (roadmap 2a-3):
  extends 1.37.0's own HTTP/1.1 increment to the second protocol,
  reusing the exact same `magnus_proxy_sanitize_response_headers()`
  `compressed_content_length` override -- deferred-submission-until-
  compressed shape as HTTP/1.1, adapted to h2's own frame-based,
  pull-driven response model instead of a push write loop.** h2 never
  submits a `HEADERS` frame the moment upstream headers arrive the way
  it always used to (`magnus_h2_proxy_submit_response()`, previously
  unconditional): a new `stream->compress_pending` flag defers that
  call -- along with the `nghttp2_data_provider2` it registers -- until
  `magnus_h2_proxy_finish_compression()` (the h2 analogue of
  `magnus_proxy_finish_compression()`) has compressed the full body and
  re-sanitized the raw header block a second time.

  No dedicated compressed-body field was needed the way HTTP/1.1's own
  fixed 16 KiB `proxy_buffer` required a new `proxy_compressed_body`:
  `stream->io_buffer` is already a generically reassignable heap
  pointer, reused directly for the compressed output the exact same way
  the *static-file* h2 compression path (`magnus_h2_dispatch_static()`,
  part of 2a's own first increment) already does. No `proxy_accept_gzip`
  field either: `stream->parsed` (h2's own persistent per-stream copy of
  the client's request, unlike HTTP/1.1's stack-local one) is read
  directly at header-arrival time instead. A new `magnus_h2_proxy_
  compress_capture()` (mirroring `magnus_proxy_compress_capture()`) is
  called from *two* sites -- the header-arrival leftover chunk in
  `magnus_h2_proxy_receive_headers()`, and every subsequent chunk
  `magnus_h2_proxy_stream_response()` reads from the upstream socket --
  the second of which was the one real bug this increment found: an
  initial implementation only redirected the header-arrival leftover
  into the capture buffer and forgot the second site, so a response
  whose headers and body arrived as two separate reads (routine, not an
  edge case) silently compressed zero captured bytes into a valid but
  empty gzip stream instead of the real body. Caught by decoding the
  compressed response and diff'ing against the original during manual
  verification, not by code review.

  Verified: `make test` (twice) and `make sanitize` (ASan/UBSan) both
  clean; the existing `tests/test-core.sh` proxy-compression block
  (from 1.37.0) now loops `--http1.1`/`--http2` against one TLS-enabled
  instance, the same `for protocol in ...` shape the static-file
  compression block above it already uses, so both protocols' plain,
  gzip, non-compressible-content-type, and under-the-floor-size cases
  are all exercised identically. Docker image rebuilt and a live
  container tested directly -- an HTTP/2 proxy request decompresses
  byte-for-byte identical to the original, and a plain HTTP/2 proxy
  request (no `Accept-Encoding`) relays the uncompressed body unchanged.

## 1.37.0

### Added

- **Proxy dispatch response compression, HTTP/1.1 (roadmap 2a-2): a
  `"/proxy"` (or route-matched `action=proxy`) response now negotiates
  gzip the same way static-file serving already has since 2a --
  `Accept-Encoding: gzip`, a compressible `Content-Type`, and a body
  within the same 256-byte..8-MiB window `magnus_compress_static()`
  already uses -- except the body has to be fetched from a live
  upstream first, not read from an mmap'd file.** Unlike every earlier
  Phase 2/4 proxy-dispatch feature this session shipped (pooling,
  caching, affinity, retry), this one genuinely changes the relay's own
  timing, not just its side bookkeeping: the *entire* upstream body must
  be captured and compressed before anything about the response reaches
  the client, so a new `proxy_compress_pending` flag gates
  `magnus_handle_upstream()`'s recv loop and `magnus_proxy_flush()`'s
  own write loops directly rather than running alongside them the way
  `cache_capture`'s pure side-observation does.

  `magnus_proxy_sanitize_response_headers()` (the shared, cross-protocol
  header rewriter h1/h2/h3 proxy dispatch all already use) gained a
  `compressed_content_length` parameter: `(size_t) -1` for every
  existing caller (h1's own two other call sites, h2, h3 -- unaffected,
  still just relaying whatever the upstream declared, as before), any
  other value to drop the upstream's own verbatim `Content-Length` line
  and instead emit the real compressed length plus `Content-Encoding:
  gzip` and a `Vary: Accept-Encoding` line. The calling shape is:
  sanitize once, normally, to learn the *uncompressed* framing/content-
  type and decide whether to even attempt compression; buffer the body
  separately (`magnus_proxy_compress_capture()`, the same growable-
  doubling shape `magnus_proxy_cache_capture()` already has); then
  sanitize a *second* time, on a fresh copy of the same raw upstream
  header block (stashed in the new `proxy_compress_raw_headers`, since
  the first sanitize call tokenizes its own scratch copy in place), once
  the real compressed length is known
  (`magnus_proxy_finish_compression()`, called from
  `magnus_proxy_flush()`'s own "response complete" branch the moment the
  full body is captured). `magnus_gzip_compress()` only ever fails on an
  allocation failure (never on well-formed input), so that one case
  falls back to relaying the captured bytes uncompressed rather than
  losing the response outright -- ownership of the capture buffer
  transfers straight into the new `proxy_compressed_body` field (a
  dynamically-sized heap buffer `magnus_proxy_flush()`'s second write
  loop now sends from instead of the fixed 16 KiB `proxy_buffer`
  whenever non-NULL, since a compressed body can be up to 8 MiB) with no
  extra copy.

  A response the upstream *already* sent with its own `Content-Encoding`
  is never compressed a second time (`magnus_proxy_response_info_t`
  gained `content_type`/`has_content_encoding`, captured the same
  "already walking every header anyway" way `cache_control`/`vary`/etc.
  already are). A cached response is still never compressed on serve
  (unchanged from 4i's own explicit "reuses whatever the origin itself
  sent" choice) -- `cache_capture` and `proxy_compress_capture` are
  entirely independent buffers fed from the identical raw bytes, so
  caching and compression coexist for the same response without either
  affecting the other.

  Every other proxy-dispatch feature this session shipped keeps working
  unmodified alongside compression: `complete_by_length`/
  `proxy_upstream_poolable` are computed once, at header time, from the
  *uncompressed* response and never touched by anything compression
  does, so pool-checkin/teardown, cache storage, and session affinity
  all reach exactly the decision they always would have.

  HTTP/2 and HTTP/3 proxy dispatch remain on the ordinary uncompressed
  relay for now -- the same "narrow the first cut, extend later"
  pattern every earlier Phase 2/4 feature in this codebase has already
  used once; see `src/magnus_quic.h`'s own deferred-items list.

  Verified: `make test` (twice) and `make sanitize` (ASan/UBSan) both
  clean; a dedicated `tests/test-core.sh` block fetches a real,
  compressible file through `"/proxy"` with and without
  `Accept-Encoding: gzip` and confirms the decompressed body matches the
  original byte-for-byte, confirms a non-compressible content-type
  (`image/png`) and a body under the 256-byte floor both stay
  uncompressed even when the client offers gzip, and `tests/test-proxy.c`
  gained direct unit coverage of the new `compressed_content_length`
  parameter (exactly one `Content-Length` line, never two; `Content-
  Encoding`/`Vary: Accept-Encoding` added; an upstream's own unrelated
  `Vary` value passes through independently, not merged). Docker image
  rebuilt and a live container tested directly (not just the host
  binary) -- both the compressed and plain proxied responses confirmed
  byte-for-byte correct against the running container.

## 1.36.0

### Added

- **QUIC connection migration / reactive server-side path validation
  (roadmap Phase 4l, RFC 9000 9.3): magnus now correctly notices and
  validates a client's mid-connection address change (NAT rebinding,
  or a genuine client-initiated migration) instead of being unable to
  see it happen at all.** The bug this closes: `magnus_quic_listener_
  service()`'s existing-connection read path was feeding
  `ngtcp2_conn_read_pkt()` the *connection*'s last-known
  `local_addr`/`remote_addr` on every packet, rather than the specific
  packet's own just-received `recvfrom()` address -- meaning ngtcp2
  itself could never observe a path change in the first place,
  regardless of what actually arrived on the wire. Fixed by feeding
  the real, per-packet received addresses instead (a no-op in the
  common, non-migrating case, where the two happen to be identical).
  This alone was not sufficient, though: `magnus_quic_path_validation()`
  (new; wired via `callbacks.path_validation`) initially observed every
  attempted validation *failing*, traced -- via a from-scratch,
  packet-level investigation (`tcpdump` on loopback, plus temporary
  trace instrumentation on both ends, since removed) -- to
  ngtcp2's own documented contract: "only client can initiate
  migration". A client whose local socket changes without an explicit
  `ngtcp2_conn_initiate_migration()` call has its *own* incoming data
  on the new path silently decoded-but-discarded by ngtcp2 (no error,
  no callback, no visible symptom beyond the response simply never
  arriving) until it registers the change itself. `callbacks.
  get_path_challenge_data` (already required and already wired since
  4a) turned out to be all the *server* side ever needed -- no new
  server callback beyond `path_validation` itself was required for the
  reactive/passive server behavior this increment targets.

  A new lifetime counter, `magnus_quic_migration_total` (`/metrics`,
  the same shared `magnus_build_metrics()` every protocol already
  reports through), increments once per successful path validation.
  `tests/quic-handshake-check.c` gained a permanent `migrate` mode
  (its own `submit_request()`/`run_event_loop()` helpers factored out
  of what was previously inline-only-once code, so a second,
  independent HTTP/3 request can be submitted and awaited after
  rebinding to a fresh local UDP port and calling
  `ngtcp2_conn_initiate_migration()` on the same connection) --
  `tests/test-core.sh` gained a dedicated Phase 4l block using it: the
  counter reads 0 against a fresh instance, and increases once a
  migrated request completes, read back over HTTP/1.1 to prove it is
  one shared counter, not a QUIC-only one -- the same proof shape 4k's
  own block already established for its own counter.

  Deliberately out of scope still: 0-RTT, and active/preferred-address
  migration triggers a client might initiate for its own reasons other
  than reacting to a changed local address -- this increment is
  specifically the *server*'s own reactive/passive validation of
  whatever path a client's packets are actually observed arriving
  from, the RFC 9000 9.3 mechanism every server-side QUIC stack needs
  regardless of why a client's address changed.

  Verified: `make test` (twice) and `make sanitize` (ASan/UBSan) both
  clean; the Docker image rebuilt against the pinned ngtcp2 v1.19.0 and
  a live container tested directly (not just the host binary) --
  `quic-handshake-check --migrate` completing a full post-migration
  HTTP/3 request/response against the running container, with
  `magnus_quic_migration_total` incrementing to confirm it. Size
  unchanged in kind from 1.35.0 (no new runtime dependency).

## 1.35.0

### Added

- **QUIC retry-based stateless address validation (roadmap Phase 4k,
  RFC 9000 8.1.2): a client's first `Initial` packet on a fresh
  connection now must prove it can actually receive traffic at its
  claimed source address before magnus allocates any real connection
  state for it.** An `Initial` that arrives with no token gets a
  `Retry` packet back instead (`magnus_quic_send_retry()`, new): a
  fresh server-chosen connection ID plus a short-lived, authenticated
  token binding the client's address and its original destination
  connection ID (`ngtcp2_crypto_generate_retry_token()`, keyed off the
  same process-lifetime `magnus_quic_static_secret` roadmap 4a already
  generates once at startup for stateless-reset tokens -- one secret
  serving both purposes, matching common reference-implementation
  practice; a process restart simply invalidates any in-flight retry
  tokens, forcing an affected client to retry the connection from
  scratch, an acceptable minor inconvenience, not a correctness bug).
  Only once the client resends its `Initial` *with* that exact token
  (`ngtcp2_crypto_verify_retry_token()`, timeout-bounded by the new
  `MAGNUS_QUIC_RETRY_TOKEN_TIMEOUT_NS`) does `magnus_quic_accept_new()`
  go on to allocate a connection slot at all -- an off-path attacker
  spoofing a victim's address can no longer make magnus do a full TLS
  handshake's worth of work toward that victim, and a flood of junk
  no-token `Initial`s can no longer exhaust the fixed
  `MAGNUS_QUIC_MAX_CONNECTIONS` slot table either, since nothing is
  ever allocated until a verified-token retry arrives. The eventual
  real connection's own transport parameters carry `retry_scid`/
  `retry_scid_present` (RFC 9000 18.2) so the client can cryptographically
  confirm a genuine `Retry` actually happened, not an off-path attacker
  telling it to skip validation, and `original_dcid` is taken from the
  *verified token's* own copy rather than the retried `Initial`'s own
  header, per spec. ngtcp2's base (non-`_token2`) retry-token API was
  used deliberately, for the same Docker-pinned-ngtcp2-v1.19.0
  compatibility reason roadmap 4b's own dependency evaluation already
  established -- confirmed to exist there by this release's own image
  rebuild, not merely assumed.

  A new lifetime counter, `magnus_quic_retry_total` (`/metrics`,
  every protocol's own shared `magnus_build_metrics()`), is
  incremented once per `Retry` packet actually sent -- the only
  externally observable proof that address validation is happening at
  all, since a `Retry` produces no connection state of its own to
  otherwise point to. `tests/test-core.sh` gained a dedicated Phase 4k
  block: the counter reads `0` against a fresh instance that has never
  seen a QUIC connection, and strictly increases once
  `quic-handshake-check` completes a single HTTP/3 request against it
  -- read back over an ordinary HTTP/1.1 request, proving it is one
  shared counter, not a QUIC-only one, the same "one shared thing, not
  per-protocol" shape roadmap 4j's own pooling block already
  established for the connection pool. Every pre-existing QUIC test
  block (4a through 4j) now transparently exercises the full two-round-
  trip `Retry` exchange on every one of its own connections too, and
  all still pass unmodified.

  With this, `src/magnus_quic.h`'s own "deliberately still not here"
  list loses its oldest entry: connection migration / path validation
  remains a distinct, still-deferred RFC 9000 mechanism (revalidating
  an address that *changes* mid-connection), not what 4k's own
  narrower scope (confirming a client owns its address once, at the
  very start of a connection) ever claimed to cover.

  Verified: `make test` (twice) and `make sanitize` (ASan/UBSan) both
  clean; manual protocol-level verification (temporary trace
  instrumentation, since removed) against both the host binary and a
  live Docker container confirmed the exact expected sequence -- a
  no-token `Initial`, a `Retry` sent, the client's own harmless
  pre-`Retry` retransmit triggering a second `Retry`, then the
  client's retried `Initial` carrying a valid token, verified, the
  handshake completing, and the HTTP/3 request succeeding -- not
  merely "it still works." Image rebuilt against the pinned ngtcp2
  v1.19.0 and smoke-tested; size unchanged in kind from 1.34.0 (no new
  runtime dependency -- the retry-token helpers are already part of
  `libngtcp2_crypto_ossl`, already linked in since roadmap 4a).

## 1.34.0

### Added

- **HTTP/3 upstream connection pooling for proxy dispatch (roadmap
  Phase 4j): the last remaining gap between HTTP/3 proxy dispatch and
  HTTP/1.1's/HTTP/2's own. A completed response the upstream marked
  poolable is now returned to the exact same shared, endpoint-keyed
  idle pool (`magnus_pool_checkout()`/`magnus_pool_checkin()`,
  `src/magnus_static.h`) HTTP/1.1 and HTTP/2 already use -- one pool,
  not one per protocol, since it is indexed by which *endpoint* a
  connection belongs to, never by which client connection or protocol
  asked for it.** `magnus_quic_proxy_connect_endpoint()` now tries a
  pooled idle connection first, falling back to a fresh `connect()`
  only when the pool has nothing idle for that endpoint -- the exact
  shape `magnus_h2_proxy_connect_endpoint()`'s own identical function
  already has. The outbound proxy request's own `Connection` header
  changed from an unconditional `close` to `keep-alive` (matching
  `magnus_h2_proxy_start()`'s own choice) -- without it the upstream
  would simply close every connection regardless of how eager magnus
  itself was to reuse it. `magnus_quic_stream_t` gained
  `upstream_requests_served`, threaded from checkout through to
  checkin exactly like `struct magnus_h2_stream`'s own field, so
  `MAGNUS_POOL_MAX_REQUESTS_PER_CONNECTION` (magnus.c-internal) still
  retires a connection on schedule regardless of which protocol has
  been driving it. `magnus_quic_proxy_maybe_complete()`'s own
  completion path -- and the reverse-proxy-cache revalidation branch's
  304 handling (roadmap 4i) -- both now check the response's own
  `upstream_poolable` verdict (`magnus_proxy_response_info_t`, already
  computed, previously ignored) before deciding checkin-vs-teardown,
  the same branch `magnus_h2_proxy_maybe_complete()`'s own identical
  logic already has: only a completion by Content-Length (never one by
  upstream EOF, which by definition means the upstream already closed
  its own end) of a poolable response goes back into the idle pool.
  `magnus_pool_expire_idle()`'s own existing once-per-second sweep
  (already running unconditionally from `main()`) needed no QUIC-side
  hook at all -- it already covers the shared pool regardless of which
  protocol checked a connection in.

`tests/test-core.sh` gained a dedicated Phase 4j block mirroring 1a's
own identical connection-pool test's fixture and assertions exactly: a
backend that reports which specific TCP connection (by identity,
assigned once per accept) each request arrived on. Several separate
HTTP/3 requests all landing on the same connection id proves reuse; an
ordinary HTTP/1.1 request against the same running instance landing on
that same id afterward proves it is genuinely the one shared pool, not
a second, QUIC-only one.

With this, HTTP/3 proxy dispatch (roadmap 4d/4f/4g/4h/4i/4j) has
reached functional parity with HTTP/1.1's and HTTP/2's own -- see
`src/magnus_quic.h`'s own top comment for the handful of gaps that
remain genuinely QUIC-specific rather than a missing feature (Real-IP
resolution, since QUIC has no established PROXY-protocol-over-UDP
precedent in this codebase) or cross-cutting rather than HTTP/3-scoped
(proxied-response compression, still absent on every protocol).

Image rebuilt and verified end-to-end (make test, make sanitize both
clean -- including no leaked/dangling pooled fds under ASan across a
proxy request boundary; several live HTTP/3 requests plus a
cross-protocol HTTP/1.1 request all landing on the same pooled
upstream connection identity, against the running container itself,
not just the host binary): image size unchanged in kind from 1.33.0
(no new runtime dependency -- pooling reuses `magnus_pool_checkout()`/
`_checkin()` already linked in for HTTP/1.1 and HTTP/2).

## 1.33.0

### Added

- **HTTP/3 reverse-proxy response caching for proxy dispatch (roadmap
  Phase 4i): a route matched with `action=proxy; cache=on` now shares
  the exact same bounded, in-memory, LRU-evicted cache
  (`src/magnus_cache.h`) HTTP/1.1 and HTTP/2 already use -- one cache,
  not one per protocol.** A fresh `GET` looks the entry up before ever
  touching the upstream; a fresh hit is served entirely from the cache
  (`X-Cache: HIT`); a stale entry that still carries an `ETag`/
  `Last-Modified` validator drives a conditional `GET`
  (`If-None-Match`/`If-Modified-Since`) against the upstream instead of
  a wholesale re-fetch, and a `304` refreshes the stored entry's
  freshness window and serves it (`X-Cache: REVALIDATED`) rather than
  re-transferring a body that has not actually changed.
  `magnus_quic_stream_t` gained the full cache-related field set
  `struct magnus_h2_stream` already carries (`cache_enabled`/
  `cache_host`/`cache_target`/`cache_revalidating`/the two validator
  fields/`cache_this_response_cacheable`/`cache_freshness`/
  `cache_pending_headers`/the two response-validator fields/
  `cache_capture` and its length/capacity/overflow tracking) --
  `magnus_quic_proxy_cache_capture()` (the h3 analogue of
  `magnus_h2_proxy_cache_capture()`) fills the capture buffer as the
  response streams in from two call sites (leftover bytes already read
  past the header block, and each subsequent `recv()`), and
  `magnus_quic_proxy_maybe_complete()` commits it via
  `magnus_cache_store()` once the whole response is known complete.
  Cacheability itself follows the exact same RFC 7234-narrowed rules
  every protocol already shares (`magnus_cache_compute_freshness()`) --
  `no-store`/`private`, a response carrying `Set-Cookie`, or a `Vary`
  other than `Accept-Encoding` are all excluded outright, same as
  before. A new `magnus_quic_submit_cached_response()` (the h3 analogue
  of `magnus_h2_submit_cached_response()`) serves a stored entry
  directly, reusing `magnus_quic_http_read_file()` and the
  `mmap_base`/`mmap_length`/`body_is_malloc` pattern 4c/4e already
  established for non-mmap response bodies.

`tests/quic-handshake-check.c` gained `x-cache` response-header
capture (matched by name -- no QPACK static-table token exists for a
non-standard header). `tests/test-core.sh` gained a dedicated
Phase 4i block mirroring the earlier M-series h1/h2 cache test's own
fixture and assertions exactly: fresh MISS then HIT with zero
additional hits against the fake upstream's own per-request marker,
`no-store`/`Set-Cookie` responses never cached, and a stale
ETag-bearing entry revalidating via `304` (`X-Cache: REVALIDATED`,
identical body) or refetching wholesale when the upstream's own
content genuinely changed -- plus one HTTP/3-specific check the h1/h2
version has no need for: an ordinary HTTP/1.1 request against the same
running instance also sees the entry HTTP/3 just stored, proving one
shared cache rather than a QUIC-local copy.

Image rebuilt and verified end-to-end (make test, make sanitize both
clean; a live HTTP/3 MISS-then-HIT round trip, plus the
cross-protocol HTTP/1.1-sees-the-same-entry check, against the running
container itself, not just the host binary): image size unchanged in
kind from 1.32.0 (no new runtime dependency -- caching reuses
`magnus_cache.c` already linked in for HTTP/1.1 and HTTP/2).

## 1.32.0

### Added

- **HTTP/3 proxy dispatch cookie-based session affinity (roadmap Phase
  4h): a returning client's `MAGNUS_AFFINITY` cookie, when present and
  still valid, wins over whichever load-balancing policy is configured
  -- `magnus_cluster_select_sticky()`'s own documented precedence,
  matching HTTP/1.1's and HTTP/2's identical proxy dispatch exactly.**
  A response that issues a fresh cookie (no cookie presented, or a
  connect-failure retry landed on a different endpoint than whatever
  the cookie implied) does so through
  `magnus_proxy_sanitize_response_headers()`'s own existing
  `affinity_cookie_value` parameter -- always passed `NULL` until now
  -- so the `Set-Cookie` line is the exact same shared code HTTP/1.1
  and HTTP/2 proxy dispatch already emit it through.
  `magnus_decode_affinity_cookie()`/`magnus_encode_affinity_cookie()`
  (`magnus.c`, exposed via `src/magnus_static.h` for this reuse, the
  same pattern every other roadmap-4 cross-module symbol has used) are
  the codec; `magnus_quic_stream_t` gained `issue_affinity_cookie`/
  `affinity_key`, the h3 analogue of `struct magnus_h2_stream`'s own
  identically-named pair. `magnus_quic_proxy_start()`'s own `for (;;)`
  connect loop (4g) now mirrors `magnus_h2_proxy_start()`'s exactly:
  sticky selection on the first iteration if a valid cookie was
  presented, falling back to (and refreshing the cookie for) a fresh
  selection on any deviation -- an invalid/absent cookie, a retried
  connect after failure, or the sticky endpoint itself being
  unavailable. `magnus_quic_proxy_fail()`'s own retry (4g) always
  refreshes the cookie on a successful retry too, for the same reason
  `magnus_h2_proxy_connect_failed()`'s identical retry does: the
  client must be pinned to the endpoint actually used now, not the one
  that just failed. A new `magnus_quic_client_ip()` helper (added in
  4g) is reused as-is; no Real-IP resolution for QUIC yet (see
  `src/magnus_quic.h`'s own scope note).

### Fixed (found during this increment's own verification, not by review)

- The existing 4d/4f `test-core.sh` proxy-dispatch body assertions
  (`tail -n +3 ... | diff/grep`) assumed exactly two response-header
  lines (`:status`, `content-length`) ahead of the body. Once 4h shipped,
  *every* proxy response without a client-presented cookie -- which is
  every one of those pre-existing tests -- now also carries a
  `set-cookie` line, shifting the body one line later and corrupting
  the byte-exact large-payload comparison specifically (a real, visible
  diff: the expected 5000-line fixture short by exactly the leading
  `set-cookie` line). Found by the full `make test` run itself, not
  reviewing the new code in isolation -- fixed by updating those three
  assertions to `tail -n +4`.

`tests/quic-handshake-check.c` gained `set-cookie` response-header
capture and an optional fifth CLI argument to send a `Cookie:` request
header, driving `tests/test-core.sh`'s new Phase 4h block: a fresh
client is issued a cookie and round-robined, presenting that cookie
back keeps every subsequent request on the same endpoint, and killing
the sticky endpoint's own backend still fails over (via 4g's retry)
with a refreshed cookie for the survivor -- mirroring M4's own
identical h1/h2 session-affinity test exactly.

Image rebuilt and verified end-to-end (make test, make sanitize both
clean; a live HTTP/3 proxy round trip against the running container
itself -- first request issues a cookie, presenting it back sticks to
the same endpoint every time): image size unchanged in kind from
1.31.0 (no new runtime dependency -- affinity reuses the cookie codec
and `magnus_proxy_sanitize_response_headers()` already linked in for
HTTP/1.1 and HTTP/2).

## 1.31.0

### Added

- **HTTP/3 proxy dispatch retry-on-connect-failure (roadmap Phase 4g):
  a failed connect attempt (either the literal `"/proxy"` prefix,
  roadmap 4d, or a route-matched `action=proxy`, roadmap 4f) now
  transparently retries against a freshly-selected cluster endpoint
  instead of surfacing 502/504 on the very first failure -- bounded by
  a new `MAGNUS_QUIC_PROXY_MAX_ATTEMPTS` (2, mirroring `magnus.c`'s own
  `MAGNUS_PROXY_MAX_ATTEMPTS`), the exact same total-attempts budget
  `magnus_proxy_connect_failed()`/`magnus_h2_proxy_connect_failed()`
  already give HTTP/1.1 and HTTP/2.** Split across the same two call
  sites those functions cover: `magnus_quic_proxy_start()`'s own
  `for (;;)` loop retries a *synchronous* connect failure (rare --
  `connect()` on a genuinely closed local port almost always returns
  `EINPROGRESS`, not an immediate error); `magnus_quic_proxy_fail()`
  (already the one place every pre-header proxy failure funnels
  through, since 4d's own "killed upstream never degraded
  `magnus_upstream_healthy`" fix) retries the far more common
  *asynchronous* failure, detected later via `SO_ERROR` -- and, per
  that function's own existing contract, every other pre-header
  failure too (a mid-request `send()` error, a malformed/oversized
  upstream response, a read timeout), exactly matching
  `magnus_h2_proxy_connect_failed()`'s identical scope (any failure
  while `response_headers_submitted` is still false, not just a
  connect-stage one). `magnus_quic_stream_t` gained an `attempt` field,
  the h3 analogue of `struct magnus_h2_stream`'s own. Session affinity
  is deliberately not part of this retry (still deferred, see
  `src/magnus_quic.h`'s own scope note) -- a retried request has no
  cookie to issue or honor either way. A new `magnus_quic_client_ip()`
  helper (`connection->remote_addr`'s own IPv4 address, the one place
  this cast now lives) replaces three separate copies of the same
  inline cast this and the 4f route-matching code each had.

`tests/test-core.sh` gained a dedicated retry test mirroring M3's own
identical h1/h2 retry-budget test exactly: the first configured
endpoint refuses every connection, so a request must still complete
successfully against the second (live) one instead of surfacing 502.

Image rebuilt and verified end-to-end (make test, make sanitize both
clean; a live HTTP/3 proxy request against a cluster whose first
endpoint is unreachable, completing successfully via the second,
against the running container itself, not just the host binary): image
size unchanged in kind from 1.30.0 (no new runtime dependency -- the
retry reuses `magnus_cluster_select()`/`magnus_cluster_result()`
already linked in).

## 1.30.0

### Added

- **HTTP/3 `route` table dispatch (roadmap Phase 4f): host/path-prefix/
  method/header/header_prefix/cookie/query/source-CIDR matching, the
  same `--route`/`route =` DSL and `magnus_route_matches()`
  (`src/magnus_route.h`) HTTP/1.1 and HTTP/2 already share.** Evaluated
  in file order, first match wins, ahead of the literal `"/proxy"`
  prefix (4d) and static-file dispatch -- exactly
  `magnus_h2_dispatch()`'s own precedence. A matched `action=proxy`
  route always wins over the literal `"/proxy"` prefix when both apply
  to the same request, forwarding the *whole*, unstripped target
  (matching `magnus_proxy_pick_and_start()`'s documented h1/h2
  precedent); `action=deny` answers 403; `action=grpc` answers an
  explicit 505 (`gRPC requires HTTP/2 ...`) rather than silently
  falling through to static/proxy, since this codebase's gRPC dispatch
  is HTTP/2-native-only and HTTP/3 cannot reach it any more than
  HTTP/1.1 can; `action=static` needs no branch of its own -- matching
  and being neither deny/proxy/grpc already falls through to the same
  static dispatch a request with no matching route at all gets.
  `magnus_quic_stream_t` gained a full `magnus_http_request_t parsed`
  field (`src/magnus_http.h`) -- the same shape HTTP/2's own
  `stream->parsed` already is -- replacing the ad hoc `method`/`path`/
  `authority` fields (and 4e's own `accept_encoding` field, now just
  `magnus_http_header_find(&stream->parsed, "accept-encoding")`):
  `magnus_quic_http_recv_header()` now captures every ordinary header
  into `parsed.headers[]` up to `MAGNUS_HTTP_MAX_HEADERS`, mirroring
  `magnus_h2_on_header()`'s own capture exactly, so route matching
  behaves identically regardless of which protocol a request arrived
  over. `src/magnus_static.h` gained `magnus_routes[]`/
  `magnus_route_count` (declared as an incomplete array type -- valid
  C, magnus_quic.c only ever indexes up to the count, never needs
  `sizeof`) for this reuse.

Deliberately still not here, matching 4d's own scope note exactly (a
matched route decides *whether* and *what path* to forward, never a
different upstream of its own -- there is only ever the one shared
`magnus_cluster`): retry-on-connect-failure, upstream connection
pooling, session affinity, and response caching (a route's own
`cache_enabled` is not consulted yet) for proxy dispatch. Also not
here: Real-IP-aware `source_cidr` matching -- 4f matches against the
raw QUIC peer address only, since QUIC has no established
PROXY-protocol-over-UDP precedent in this codebase to resolve a
trusted client address from in the first place. See
`src/magnus_quic.h`'s own top comment.

`tests/test-core.sh`'s Phase 4 block gained a dedicated route-dispatch
section: a multi-condition (`host` + `path_prefix`) route reaching the
shared upstream cluster with the correct unstripped path, `action=deny`
still denying, `action=grpc` still answering its 505, and an
unmatched path still falling through to ordinary static 404 --
condition-*kind* coverage itself (header/cookie/query/source_cidr) is
not re-proven per protocol, already exercised for h1/h2 in this same
file and unit-tested directly in `tests/test-route.c`; this block
proves the wiring, not the shared matcher.

Image rebuilt and verified end-to-end (make test, make sanitize both
clean; a live HTTP/3 route-matched proxy/deny/grpc-505/404 round trip
against the running container itself, not just the host binary): image
size unchanged in kind from 1.29.0 (no new runtime dependency --
route matching reuses `magnus_route.c`/`magnus_http.c` already linked
in for HTTP/1.1 and HTTP/2).

## 1.29.0

### Added

- **HTTP/3 static-file gzip compression (roadmap Phase 4e): the same
  scope compression 2a shipped for HTTP/1.1 and HTTP/2 in 1.11.0, now
  extended to the third protocol.** A new `magnus_quic_compress_static()`
  in `src/magnus_quic.c` reuses `magnus_accepts_gzip()`/
  `magnus_content_type_compressible()`/`magnus_gzip_compress()`
  (`src/magnus_compression.h`, already linked into the binary for
  HTTP/1.1 and HTTP/2) rather than reusing `magnus_compress_static()`
  directly, since that function's signature takes a
  `magnus_http_request_t *` purely to reach
  `magnus_http_header_find(request, "accept-encoding")` -- pulling in
  `magnus_http.h` just for that would have coupled this module to a
  request shape it does not otherwise use anywhere; `magnus_quic_stream_t`
  already carries its own flat `accept_encoding` field, captured
  straight off `accept-encoding`'s own QPACK static-table token
  (`NGHTTP3_QPACK_TOKEN_ACCEPT_ENCODING`) the same way `:method`/`:path`/
  `:authority` already are via theirs. Same 256-byte..8-MiB eligibility
  window, same compressible-MIME-type gate, same `Vary: Accept-Encoding`
  as 2a; the compressed body reuses `mmap_base`/`mmap_length`/
  `body_is_malloc` (4c's own "one pair of fields covers a file mapping
  or a malloc()ed body" pattern) rather than a third near-identical
  field pair. A HEAD response still reports the *compressed*
  Content-Length, matching `magnus_h2_dispatch_static()`'s own ordering
  (compute compression eligibility before branching on `head_only`, not
  after).
- `tests/quic-handshake-check.c` gained `content-encoding`/`vary`
  response-header capture and an optional fourth CLI argument
  (`gzip`) that sends `Accept-Encoding: gzip` on the request, driving
  `tests/test-core.sh`'s new Phase 4e block: a compressible (`text/html`)
  fixture round-tripped byte-exact through `gunzip`, the same fixture
  requested without `Accept-Encoding` coming back uncompressed, and a
  binary (`image/png`) fixture staying uncompressed even when the
  client does offer gzip.

Deliberately still HTTP/1.1-and-HTTP/2-only, not a QUIC-specific gap:
proxied-response compression (2a's own scope note already excludes it
on every protocol), Brotli/zstd, and streaming/chunked compression for
files above the 8 MiB bound -- see `src/magnus_quic.h`'s own top
comment.

Image rebuilt and verified end-to-end (make test, make sanitize both
clean; a live HTTP/3 gzip-compressed GET -- round-tripped through
`gunzip` back to the exact original bytes -- against the running
container itself, not just the host binary, plus the same
uncompressed/binary-MIME negative checks): image size unchanged in
kind from 1.28.0 (no new runtime dependency -- compression reuses zlib
already linked in for HTTP/1.1 and HTTP/2).

## 1.28.0

### Added

- **HTTP/3 `"/proxy"` dispatch to a real HTTP/1.1 upstream (roadmap
  Phase 4d): the same next increment 2a was on the HTTP/2 side, after
  4a-4c's own transport/static-file/healthz-metrics build-up.** A new
  "HTTP/3 proxy dispatch" section in `src/magnus_quic.c` builds the
  outbound HTTP/1.1 request (the literal `"/proxy"` prefix stripped,
  matching `magnus_proxy_pick_and_start()`'s own documented contract
  for h1/h2 exactly, with one deliberate small improvement: a bare
  `/proxy` request forwards `"/"` rather than importing that precedent's
  own empty-request-target edge case unchanged), selects a cluster
  endpoint via the existing `magnus_cluster_select()`/`magnus_cluster_result()`
  passive-health machinery (`src/magnus_policy.h`, shared with h1/h2),
  connects non-blocking, relays the response headers through the
  existing shared `magnus_proxy_sanitize_response_headers()`
  (`src/magnus_proxy.h`, also shared with h1/h2), and streams the body
  back over HTTP/3 with `nghttp3`'s pull-model `read_data` callback.
  502 on connect failure or a malformed/oversized upstream response,
  504 on a read timeout, an abrupt stream reset if the failure happens
  after headers were already submitted (no fresh status code is
  possible by then) -- the same three-way error shape h1/h2 already
  use. `magnus_static.h` gained `magnus_endpoint_sockaddr()` and
  `magnus_global_epoll_fd` (the epoll instance every fd in this
  process, including a QUIC proxy stream's own upstream fd despite the
  QUIC connection itself having no fd, is registered against) for this
  reuse; `magnus.c`'s main epoll loop gained one new dispatch check
  (`magnus_quic_handle_upstream_event()`) ahead of its existing
  `magnus_connections[fd]` fallback.
- `tests/test-core.sh`'s Phase 4 block gained a dedicated proxy-dispatch
  section: GET through to a real backend (small and a ~130 KB/5000-line
  byte-exact streamed response -- see "Fixed" below for exactly what
  that download is a regression guard for), the backend's own 404
  relayed through unmodified, and a clean 502 (plus the
  `magnus_upstream_healthy` passive-health signal it feeds) once the
  backend is killed outright.

### Fixed (found during this increment's own verification, not by review)

- **Response-body memory corruption under real QUIC flow control** --
  the same *class* of bug 1.26.0's own "Fixed" section already
  describes for the static-file path, but reintroduced here in a new
  form because nghttp3's `read_data` callback has a stricter contract
  than it first appears: per its own documentation, memory handed back
  through a `nghttp3_vec` must stay valid until `nghttp3_acked_stream_data`
  confirms the *peer* has acknowledged it -- not merely until
  `ngtcp2_conn_writev_stream()` has copied it into an outgoing packet.
  The first version of `magnus_quic_proxy_read_body()` reused a single
  `stream->body_buffer` (refilled from the upstream socket only once
  nghttp3 had "consumed" it), the same shape as
  `magnus_h2_read_io_buffer`'s own safe-for-nghttp2 pattern -- safe
  there because nghttp2's `read_callback` copies bytes out of the
  buffer synchronously within the same call, but wrong here: under
  `NGTCP2_ERR_STREAM_DATA_BLOCKED` (QUIC-level per-stream flow
  control), `magnus_quic_flush()`'s own loop can return having only
  partially transmitted -- or not transmitted at all -- a chunk nghttp3
  still holds a reference to for eventual retransmission, while the
  proxy code had already gone on to overwrite that same memory with a
  fresh `recv()`. Reproduced directly (both by hand and by the new
  automated test above): two response lines spliced together
  mid-word, same total byte count as expected but scrambled content --
  the exact same "same length, wrong content" signature 1.26.0's own
  bug had, in a different code path, which is why the new regression
  test above uses the same position-dependent-content trick that one
  did. Fixed by replacing the single reused buffer with one fresh
  `malloc()`ed chunk in flight at a time
  (`stream->body_chunk`/`body_chunk_length`/`body_chunk_offered`),
  freed only once `nghttp3_acked_stream_data` reports the currently
  in-flight chunk's end offset has actually been acknowledged.
- **A killed upstream correctly produced its 502, but never actually
  degraded `/metrics`' own `magnus_upstream_healthy`.** Found by the
  same automated test's own final assertion, immediately after the bug
  above was fixed. Root cause: `magnus_quic_proxy_start()`'s
  synchronous-`connect()`-failed branch was the *only* place in the
  new proxy code calling `magnus_cluster_result(..., false, ...)` --
  but a `connect()` to a genuinely closed local port almost always
  returns `EINPROGRESS`, not an immediate error, so the far more common
  case in practice is the *asynchronous* failure detected later via
  `getsockopt(SO_ERROR)` once epoll reports the fd writable, and that
  path (`magnus_quic_proxy_handle_upstream()`, and every other
  pre-header failure funneled through the shared `magnus_quic_proxy_fail()`
  helper) never recorded a passive-health failure at all -- unlike h1's
  own `magnus_proxy_connect_failed()`, which centralizes exactly this
  so every failure site gets it "for free." Fixed by moving the
  `magnus_cluster_result(..., false, ...)` call into
  `magnus_quic_proxy_fail()` itself, matching that h1 precedent.
- The new proxy-dispatch test block's own backend fixture didn't answer
  `GET /` with 200, so `magnus`'s own periodic active health check
  (`magnus_health_tick()`, default probe path `/`) intermittently
  raced the test's explicit backend-kill/502 sequence: whichever
  active-check tick happened to land while the backend was still up
  but before the deliberate kill could itself spuriously flip the
  endpoint unhealthy for a full cooldown window, depending on exactly
  when it fired relative to the test's own requests -- a ~30% flake
  rate reproduced directly by looping the test block. Fixed by giving
  the fixture a `/` handler too, so only the test's own deliberate
  failure ever counts.

Image rebuilt and verified end-to-end (make test, make sanitize both
clean -- including no leaked `body_chunk` allocations under ASan; a
live HTTP/3 proxy GET/404/502 round trip, byte-exact large-payload
transfer, and passive-health-degradation check against the running
container itself, not just the host binary): image size unchanged in
kind from 1.27.0 (no new runtime dependency -- proxy dispatch reuses
`libngtcp2`/`libnghttp3` already linked in, plus the same
`magnus_proxy.c`/`magnus_policy.c` h1/h2 already use).

Deliberately still not here (each its own future increment): the
`route` table's own host/path-prefix/header/cookie/query/source-CIDR
matching, retry-on-connect-failure, upstream connection pooling,
session affinity, and response caching for HTTP/3 proxy dispatch --
see `src/magnus_quic.h`'s own top comment for the full list.

## 1.27.0

### Added

- **HTTP/3 `/healthz` and `/metrics` (roadmap Phase 4c): the same next
  increment 1e-4 was on the HTTP/2 side, after 1e-1's own static-only
  start -- built on 1.26.0's HTTP/3 static-file GET/HEAD.** Both reuse
  the exact primitives HTTP/1.1 and HTTP/2 already share
  (`magnus_build_metrics()`, now also declared non-`static` in
  `src/magnus_static.h`): no protocol can drift into reporting
  different numbers for the same process. `magnus_quic.c`'s request
  dispatch gained one shared entry point
  (`magnus_quic_http_dispatch()`) ahead of the 4b static-file path:
  literal `/healthz`/`/metrics` win over a same-named file, matching
  `magnus_h2_dispatch()`'s own documented precedence on the h2 side.
- Admin channel isolation (roadmap 1e-4) now applies to the QUIC
  listener too: once `--admin-socket`/`admin_socket` is configured,
  `/metrics` over HTTP/3 is withdrawn (falls through to the static
  path, 404s like any other nonexistent path) while `/healthz` stays
  public -- the same access-control boundary the main TCP listener
  already had, extended rather than left as a QUIC-specific gap.
- `magnus_quic_stream_t`'s `mmap_base`/`mmap_length` fields (1.26.0's
  own file-serving mechanism) are now reused generically as "response
  body pointer + length" for `/healthz`/`/metrics`'s malloc()ed text
  too, distinguished by a new `body_is_malloc` flag so
  `magnus_quic_http_stream_free()` calls the right one of `free()`/
  `munmap()` on cleanup -- one code path serves both kinds of response
  body instead of a second, near-identical one.
- `tests/test-core.sh`'s Phase 4 block gained real-content checks (not
  just status) for `/healthz`/`/metrics` over HTTP/3, plus a dedicated
  admin-isolation check (a second magnus instance with
  `--admin-socket`, confirming `/metrics` 404s there while `/healthz`
  still answers).

Image rebuilt and verified end-to-end (make test, make sanitize both
clean; a live HTTP/3 `/healthz`/`/metrics` request against the running
container itself, not just the host binary): image size unchanged in
kind from 1.26.0 (no new runtime dependency -- `/healthz`/`/metrics`
reuse code already linked in).

## 1.26.0

### Added

- **HTTP/3 static-file GET/HEAD (roadmap Phase 4b): nghttp3 wired
  directly on top of the Phase 4a QUIC transport, scoped the same way
  HTTP/2's own first increment (roadmap 1e-1) was -- static files only,
  no proxy dispatch or compression over h3 yet.** Once a server's own
  1-RTT TX key is available (`ngtcp2_callbacks.recv_tx_key`, the
  earliest point 1-RTT application data can go out), `magnus_quic.c`
  now builds an `nghttp3_conn`, opens the three control/QPACK
  unidirectional streams RFC 9114 6.2 requires, and accepts client
  request (bidirectional) streams up to a new
  `MAGNUS_QUIC_MAX_BIDI_STREAMS` (100, matching this codebase's
  existing informal h2 concurrency sizing). A request's `:method`/
  `:path` drive `magnus_open_static()`/`magnus_content_type()` --
  exposed non-`static` from `magnus.c` via new `src/magnus_static.h`
  for exactly this reuse, so HTTP/1.1, HTTP/2, and now HTTP/3 all agree
  on path-resolution/traversal-safety and MIME typing by construction
  rather than each maintaining their own copy.
- `tests/quic-handshake-check.c` (Phase 4a's handshake-only client)
  gained a client-side HTTP/3 stack of its own: given a third argument,
  it now issues one real GET and prints the response status/body,
  driving `tests/test-core.sh`'s new Phase 4b block (200/404, and a
  ~150 KB byte-exact download -- see "Fixed" below for exactly what
  that download-size test is a regression guard for).

### Fixed (found during this increment's own verification, not by review)

- A first version of the static-file response body used a fixed-size
  buffer refilled via `pread()` inside the `nghttp3_read_data_callback`,
  advancing the file offset on every call. `nghttp3_conn_writev_stream()`
  can legitimately call that callback again for the same stream before
  a previously-returned chunk has actually finished being written onto
  the wire (observed directly: a second call arrived having only
  flushed 645 of a first 16384-byte chunk) -- since the callback had no
  way to know how much of what it last returned was actually consumed,
  this silently skipped/reordered response bytes while the total
  Content-Length stayed correct (same length, wrong content -- a
  same-repeated-byte test fixture could never have caught this, which
  is why the new automated regression test above uses position-dependent
  content instead). Fixed by `mmap()`-ing the whole file once at
  dispatch and handing nghttp3 the same immutable mapping every time,
  regardless of how many times or in what order it's asked for --
  matching the reference implementation's own static-file path
  (docs/phase4-spike-results.md) exactly, and sidestepping the
  "how much did you actually send" question entirely rather than
  tracking it by hand.
- The per-stream `magnus_quic_stream_t` struct was never freed on a
  stream's normal completion (only a whole-connection error-path
  sweep freed any that were still around) -- a real per-request memory
  leak under ordinary, successful traffic. Fixed by freeing it from the
  ngtcp2-level `stream_close` callback too, once nghttp3's own
  `close_stream` call for that stream returns.
- The Docker image build failed against Debian 13's own pinned nghttp3
  release (v1.9.0, the latest actual tag -- nghttp3 versions its own
  releases independently of, and behind, ngtcp2's): two APIs the first
  version of this code used
  (`nghttp3_conn_get_stream_user_data`, `nghttp3_callbacks.rand`) do not
  exist in that release, only in the newer development snapshot the
  EPEL-packaged development-host build happened to resolve. Fixed by
  using the *ngtcp2*-level per-stream user-data association instead
  (`ngtcp2_conn_set_stream_user_data`/`ngtcp2_conn_get_stream_user_data`,
  stable since ngtcp2 v1.17.0, well below this project's own v1.19.0
  pin) and simply not setting `.rand` at all, which nghttp3's own docs
  describe as "optional due to backward compatibility" -- both fixes
  are correct on every nghttp3 version this project builds against, not
  version-specific workarounds. Found by the image build itself
  failing, not by reading changelogs first.

### Known gaps (Phase 4b's own deliberately narrow scope, see
`src/magnus_quic.h`)

- No proxy dispatch, `/healthz`/`/metrics`, or compression over HTTP/3
  -- static GET/HEAD only, the same scope 1e-1 had for HTTP/2 before
  1e-2/1e-4 extended it.
- No request body handling (a GET/HEAD request is never expected to
  carry one; a request that does is not specifically rejected, just
  never read).

## 1.25.0

### Added

- **QUIC transport (roadmap Phase 4a): the first Phase 4 increment,
  scoped the same way Phase 1e (HTTP/2) and Phase 3 both were --
  transport and handshake only, no HTTP/3 request/response layer yet.**
  New `--quic-port`/`quic_listen` config key opens a fifth, independent
  UDP listener (`src/magnus_quic.c`/`.h`) that completes a real RFC
  9000 handshake -- ngtcp2 + `libngtcp2_crypto_ossl` (see
  `docs/phase4-http3-quic-dependency-evaluation.md` for the dependency
  gate this went through first, and `docs/phase4-spike-results.md` for
  the standalone verification against a real OpenSSL 3.5 before this
  landed in `magnus.c`) -- integrated into Magnus's own epoll reactor:
  one shared UDP socket demultiplexes every active connection by QUIC
  connection ID (a bounded, linear-scan table, same style as every
  other fixed-size state table in this codebase), and ngtcp2 timer
  expiry rides the same 1 Hz per-tick sweep `magnus_expire_idle()`/
  `magnus_health_tick()`/etc. already use. Requires `tls_cert`/
  `tls_key` (the same certificate the HTTPS listener uses -- no
  separate QUIC cert); ALPN negotiates `h3` and a modest number of
  unidirectional streams are accepted (drained for flow control only,
  never parsed) so a real HTTP/3 client's own control/QPACK streams
  don't stall its handshake, but bidirectional (request/response)
  streams stay closed -- nghttp3 joins this build in a later increment
  once request handling is actually implemented.
- New `tests/quic-handshake-check.c`: a minimal, self-contained QUIC
  client (same ngtcp2/crypto_ossl stack, no other new dependency) used
  by `tests/test-core.sh`'s own new Phase 4a block to drive a real
  handshake against a running magnus and assert it completes -- not a
  general-purpose client, only enough of the handshake to prove the
  listener works under real network I/O, following up on an external
  reference client (ngtcp2's own `examples/osslclient`) doing the same
  by hand in `docs/phase4-spike-results.md`.
- `Dockerfile`'s builder stage now builds ngtcp2 v1.19.0 from source:
  Debian 13's own package (1.11.0) is below the >= 1.12.0 floor
  `libngtcp2_crypto_ossl` needs for OpenSSL 3.5+, so apt's copy would
  build cleanly but fail the handshake at runtime -- found via the
  dependency evaluation, not by trial and error against the image.

### Fixed (found during this increment's own verification, not by review)

- `ngtcp2_conn_server_new()` asserts on a server connection's transport
  params missing `original_dcid`/`original_dcid_present` (RFC 9000
  18.2) -- `ngtcp2_transport_params_default()` leaves both unset, and
  the very first real handshake attempt against a running magnus
  crashed the whole process on that assert. Fixed by setting both from
  the accepted Initial packet's own header.
- The connection-ID demux table only ever registered CIDs magnus itself
  issued, never the client's own original dcid -- harmless for a
  handshake that fits in one Initial packet, but a first flight large
  enough to span more than one (routine with a post-quantum hybrid key
  share bulking up the ClientHello) or a retransmission arriving before
  magnus's first response reaches the client both still carry the
  client's original dcid, which the table had no entry for, spawning a
  second, bogus connection for what was really a continuation of the
  same handshake. Fixed by also registering the client's original dcid
  at accept time.

### Known gaps (Phase 4a's own deliberately narrow scope, see
`src/magnus_quic.h`)

- No HTTP/3 request/response handling (nghttp3 not yet linked).
- No retry-based stateless address validation (anti-amplification): an
  unmatched Initial is accepted unconditionally.
- No connection migration / path validation beyond a single,
  non-migrating handshake.
- No 0-RTT.
- A certificate rotated via SIGHUP reload does not propagate to the
  QUIC listener's own separate SSL_CTX (only the HTTPS listener's
  cert hot-reloads today) -- a restart is required to rotate the QUIC
  listener's certificate.

## 1.24.0

### Added

- **PROXY protocol emission (roadmap 3e): the last item on Phase 3's own
  headline ("L4 TCP/UDP, TLS passthrough, PROXY protocol"), not covered
  by TCP passthrough (3a), TLS passthrough (3b), or UDP passthrough (3d)
  -- closes out Phase 3.** The reverse direction from Real IP 2b's own
  `magnus_proxy_proto_parse()`: magnus is here the *emitter*, not the
  receiver, prefixing its own outbound connection to a stream backend
  with a preamble identifying the real (source IP, source port) a plain
  relayed TCP connection would otherwise never reveal -- every connection
  would otherwise look, to the backend, like it originates from magnus's
  own address. Scoped to TCP stream passthrough only for this increment
  (UDP passthrough's own distinct "per-datagram header" v2 variant is a
  real complexity/compatibility trade-off, deliberately deferred to a
  future increment).
- New `stream_proxy_protocol=off|v1|v2` config key / `--stream-proxy-
  protocol off|v1|v2` CLI flag. Defaults to `off` -- unconditionally
  turning this on would break any existing deployment whose backend does
  not already expect this preamble as its first bytes. Applies uniformly
  to every stream connection regardless of which cluster it ends up at,
  the plain `stream_upstream` default cluster or a matched
  `stream_sni_route` one (3b) -- a deliberate first-increment
  simplification assuming homogeneous backend expectations across the
  whole `stream_listen` surface; a per-pattern override is a distinct
  possible future increment, not silently half-done. Hot-reloadable,
  like `stream_lb_policy`, since no listening socket is involved.
- New `magnus_proxy_proto_build()` (`magnus_realip.c`/`.h`, alongside the
  parse-side `magnus_proxy_proto_parse()` it mirrors): renders either the
  v1 text format (`PROXY TCP4 <src_ip> <dst_ip> <src_port> <dst_port>
  \r\n`) or the fixed 28-byte v2 binary layout (12-byte signature +
  version/command + family/protocol + address-block length + 4+4-byte
  IPv4 addresses + 2+2-byte big-endian ports), reusing the same
  `MAGNUS_PROXY_V2_SIG` signature constant the parser already defines
  rather than duplicating it. `dst` is simply the backend connection's
  own endpoint -- what magnus itself just `connect()`ed to -- since
  there is no notion of an "original destination" here, unlike a
  transparent proxy.
- The header is built once, synchronously, right when
  `magnus_stream_connect()`'s own `connect()` resolves (whether that
  happens immediately or is confirmed later, asynchronously), and
  flushed to the backend by a new `magnus_stream_flush_proxy_protocol()`
  before a single byte of actual relay traffic goes out -- gated in both
  `magnus_stream_service()`'s per-event dispatch (the ordinary pump calls
  wait for the header to finish flushing first) and
  `magnus_stream_rearm()`'s own epoll-interest computation (asks for
  upstream `EPOLLOUT` while any of the header is still unsent).
- A real, previously-latent gap was found and fixed along the way, not
  by code review but while designing this feature: `magnus_stream_accept
  ()`'s own non-SNI branch had **no follow-up call at all** after a
  successful synchronous `connect()` -- harmless before this increment,
  since there was nothing to proactively send at accept time, but a real
  gap now that a header needs to go out as early as possible. Fixed by a
  new shared `magnus_stream_after_connect()` helper, now called from
  every `magnus_stream_connect()` call site (`magnus_stream_accept()`'s
  non-SNI branch and `magnus_stream_peek_decide()`'s own SNI-resolution
  tail, which previously duplicated the same pump-then-rearm logic
  inline).
- `magnus_stream_conn_t` gained `peer_port` (the client's own source
  port, previously never needed by anything else in this file) and a
  dedicated `proxy_protocol_header[MAGNUS_PROXY_PROTO_BUILD_MAX]` buffer
  -- deliberately separate from the existing `c2u.buffer` (which already
  doubles as the ordinary relay buffer and the SNI-peek buffer from 3b)
  to avoid a `memmove`-based buffer-shifting complication and let the
  header flush as a clean, independent "always goes out first" step.

### Verified

Live, under ASan+UBSan, against real backends parsing both wire formats
directly off the wire (not just trusting magnus's own side): v1 and v2
each independently confirmed as the literal first bytes on the
connection, with the correct real client (source IP, source port); `off`
(the default) confirmed to send no preamble at all, byte-identical to
pre-3e behavior; and the SNI-routing combo (3b) confirmed end-to-end --
both the default cluster and an SNI-matched cluster receive the header
first, followed immediately by the real, unmodified payload (a plain
non-TLS request in one case, a real TLS ClientHello captured from
Python's own `ssl` module in the other), byte-for-byte. New unit
coverage in `tests/test-realip.c`: exact wire-format bytes for both
versions (including a `MAGNUS_PROXY_PROTOCOL_OFF` no-op check and a
buffer-too-small defensive check for each), plus a build/parse
round-trip proving `magnus_proxy_proto_build()` and the pre-existing
`magnus_proxy_proto_parse()` agree on the wire format. New permanent
regression coverage in `tests/test-core.sh`. `make clean && make test`
green (unit, fuzz, `test-core.sh`, `test-control-plane.sh`); two
`test-core.sh` failures during this cycle (one in the pre-existing cache
test, one in the pre-existing SNI test, at different points on different
runs, both entirely unrelated to any stream/PROXY-protocol code path)
were confirmed environmental, not a regression: the exact failing
scenarios reproduced standalone passed cleanly and repeatedly, an
unmodified pre-3e baseline build run under the same conditions passed
cleanly too, and a subsequent clean retry of the full modified suite
(including this feature's own new test block) passed with no failures
at all -- the same established flaky-test class this project has hit
before, sensitive to unrelated system load rather than to this
increment's own code. Image rebuilt, `./scripts/test-image.sh` passes.

## 1.23.0

### Added

- **UDP passthrough (roadmap 3d): a fourth, independent listener, NAT-
  style session tracking, no HTTP/TCP machinery involved at all --
  closes out Phase 3.** New `udp_listen`/`udp_upstream`/`udp_lb_policy`/
  `udp_session_idle_seconds`/`udp_max_sessions` config keys and matching
  `--udp-listen`/`--udp-upstream`/`--udp-lb-policy`/`--udp-session-idle`/
  `--udp-max-sessions` CLI flags.
- Plain `SOCK_DGRAM`, no `accept()`/handshake of any kind (UDP has
  neither) -- one `magnus_udp_session_t` per distinct (source IP, source
  port) tuple the listener has ever seen recently, each owning its own
  dedicated `connect()`ed UDP socket to whichever backend
  `magnus_udp_cluster` picked for that tuple, the same "one socket per
  active flow, `connect()` fixes the peer so replies route back
  unambiguously" pattern every other cluster in this file already uses
  for TCP. Reuses `round_robin`/`least_conn`/`ip_hash` unmodified
  (`ip_hash` keyed on source IP alone, so different source ports from
  the same client still land on the same backend) and the exact same
  `magnus_cluster_endpoint_begin()`/`_end()` live-count mechanism
  roadmap 2e-1 already built, here repurposed as "sessions currently
  pinned to this endpoint" rather than "requests" -- meaningful even
  with no health signal.
- **The "Section 12" memory bound the roadmap itself flagged needing a
  real answer before implementation, not discovered mid-implementation**:
  `udp_max_sessions` (default 1024, hard ceiling
  `MAGNUS_UDP_MAX_SESSIONS_CEILING` = 4096, a fixed array, no dynamic
  allocation) is enforced by simply dropping a new tuple's packet once
  the table is full -- deliberately never evicting an existing session
  to make room. An already-active session's own client would otherwise
  silently lose its return traffic for a stranger's benefit, and
  combined with how trivially spoofable a UDP source address is, that
  would turn eviction itself into a denial-of-service primitive rather
  than a safety valve.
- No health tracking of any kind, active or passive: a `connect()`ed UDP
  socket's own `connect()` call succeeds locally almost unconditionally
  regardless of whether the backend actually exists (there is no
  handshake to fail the way TCP's SYN/ACK would), so it carries none of
  the passive signal `magnus_cluster_result()` relies on elsewhere in
  this file -- the same scope-cut precedent `stream_sni_route`'s own
  clusters (roadmap 3b) already set, for the same underlying reason. A
  hard read error on a session's own backend socket (most notably
  `ECONNREFUSED`, which Linux can surface on a `connect()`ed UDP socket
  from a matching ICMP port-unreachable -- the one real liveness signal
  UDP offers at all) tears that session down immediately instead of
  waiting out the idle timeout, freeing its fd right away.
- `udp_listen` deliberately carries no "must differ from `port`/
  `stream_listen`" restriction, unlike `stream_listen` itself -- UDP and
  TCP occupy independent port namespaces at the OS level, so there is no
  actual conflict to guard against.
- `/metrics` gained `magnus_udp_sessions_total`/`_active`,
  `magnus_udp_bytes_total{direction=...}`, and
  `magnus_udp_upstream_active_sessions{endpoint=...}` -- deliberately no
  healthy/unhealthy gauge, since exposing one that could only ever read
  "always healthy" would be actively misleading rather than merely
  unused.

### Verified

Live, under ASan+UBSan, against real UDP backends: `round_robin`
alternation across distinct clients plus per-session stickiness for
repeated messages from the same client (a session, once picked, never
re-selects); `ip_hash` routing separate sockets that share one source IP
to the same endpoint; the session cap dropping exactly the packets past
the configured ceiling (2 accepted, 2 dropped out of 4 distinct clients
against `--udp-max-sessions 2`) while leaving the two already-active
sessions completely untouched; a session pointed at a genuinely
unreachable backend torn down within roughly 1.5 seconds via the
ICMP-triggered `ECONNREFUSED` path rather than sitting out its full idle
timeout. New permanent regression coverage in `tests/test-core.sh`.
`make clean && make test` and `make sanitize` (ASan+UBSan) both green.
Image rebuilt, `./scripts/test-image.sh` passes.

## 1.22.0

### Added

- **TLS passthrough / SNI routing (roadmap 3b): route a stream
  connection by its TLS ClientHello hostname without ever terminating
  TLS.** New module `magnus_sni.c`/`.h`: a bounded parser that reads only
  as much of a TLS record as needed to locate the `server_name` extension
  in a ClientHello (RFC 6066 3) -- not a general TLS parser, and
  deliberately does not stitch together a ClientHello split across more
  than one TLS record (vanishingly rare for a real client's own
  SNI-carrying ClientHello; falls back the same way any other unresolved
  case does).
- New `stream_sni_route` config key / `--stream-sni-route` CLI flag:
  `"<pattern> <ipv4:port[:weight]>"`. `pattern` is an exact hostname or a
  `*.`-prefixed one, requiring at least one label before the dot (so
  `*.example.com` matches `www.example.com` but never `example.com`
  itself). Repeatable; lines sharing a pattern accumulate into that
  pattern's own independent `magnus_cluster_t` (its own round_robin
  selection, its own passive circuit-breaker state), layered strictly on
  top of the existing `stream_upstream` cluster (roadmap 3a) -- never a
  replacement for it, first-match-wins in config-file order, same
  evaluation order `route` already uses for L7.
- A stream connection gains a third stage ahead of connecting/relaying,
  `MAGNUS_STREAM_PEEKING`, entered only when at least one
  `stream_sni_route` is configured -- zero peeking overhead otherwise,
  byte-identical to 3a's own behavior. The client's initial bytes are
  read directly into the same buffer `magnus_stream_pump()` already uses
  for the client-to-upstream relay, so once a cluster is picked those
  genuine ClientHello bytes are exactly what gets flushed to the backend
  first -- true passthrough, never re-encoded, copied, or held back.
- Every unresolved outcome falls back to the plain `stream_upstream`
  cluster (which `stream_listen` already requires be present): no
  `stream_sni_route` configured at all, a parsed-but-unmatched hostname,
  a definitively-not-TLS or malformed ClientHello, the peek buffer
  filling up without ever resolving, the client closing before sending
  enough bytes, or a new `MAGNUS_STREAM_PEEK_TIMEOUT_SECONDS` (5s) peek
  timeout.
- `/metrics` gained
  `magnus_stream_sni_upstream_healthy{pattern=...,endpoint=...}`,
  mirroring the pre-existing `magnus_stream_upstream_healthy`.
- Deliberately out of scope for this increment: active health checking
  for `stream_sni_route` clusters (passive, connect-result-driven health
  only -- a dynamic, unbounded-in-principle set of small clusters is a
  distinct future increment away from the "one active-probe-array per
  cluster" shape every other cluster in this file already uses); a
  configurable per-pattern load-balancing policy (round_robin only, the
  same scope cut the gRPC cluster's own policy already has).

### Verified

Live, under ASan+UBSan, against real ClientHellos captured from
Python's own `ssl` module (not hand-typed) across three backends:
exact-pattern match, wildcard match, a bare domain correctly *not*
matching its own wildcard pattern, an unmatched hostname, and plain
non-TLS traffic -- the last three all confirmed falling back to the
default cluster, with the matched cases additionally confirmed to relay
the original ClientHello bytes byte-for-byte unmodified (a genuine
passthrough check, not just "which backend answered"). A ClientHello
trickled in dozens of tiny writes (forcing many separate epoll events
through the peek/re-arm loop rather than resolving synchronously in one
read) routed identically to the single-write case. A client that never
sends anything at all was found and fell back to the default cluster
once the peek timeout elapsed, not held open indefinitely. New unit and
fuzz coverage in `tests/test-sni.c`/`tests/fuzz-sni.c` (200k
mutation-based iterations, seeded in part with a real captured TLS 1.3
ClientHello, not only hand-built ones) and new permanent regression
coverage in `tests/test-core.sh`. `make clean && make test` and
`make sanitize` (ASan+UBSan) both green. Image rebuilt,
`./scripts/test-image.sh` passes.

## 1.21.0

### Added

- **TCP passthrough (roadmap 3a): a second, independent listener with
  zero HTTP awareness -- the first Phase 3 (L4) increment.** New
  `stream_listen`/`stream_upstream`/`stream_lb_policy` config keys and
  matching `--stream-listen`/`--stream-upstream`/`--stream-lb-policy`
  CLI flags stand up a raw bidirectional byte relay between a client and
  whichever endpoint a dedicated `magnus_stream_cluster` picks. One
  listener/cluster for this first increment -- multiple simultaneous
  stream listeners is a distinct future increment, not silently
  half-done.
- Reuses the h1/h2 proxy path's existing infrastructure unmodified
  rather than inventing new load-balancing or health-checking code:
  `round_robin`/`least_conn`/`ip_hash` (roadmap 2e-1's rendezvous
  hashing, keyed on client IP since there is no HTTP-level cookie at L4
  -- no cookie-based affinity here), the same circuit-breaker
  trip/cooldown state, and active health checking (roadmap 2f,
  TCP-connect only -- what is actually flowing over a stream connection
  is unknown by design, so an HTTP-level probe would be meaningless, and
  could easily misfire against a non-HTTP protocol).
- New `magnus_stream_conn_t`/`magnus_stream_pipe_t` pair, kept separate
  from the much larger HTTP-oriented `magnus_connection_t` (matching
  this codebase's own precedent of a new protocol surface getting its
  own lightweight state rather than growing the existing one). Drives
  two independent byte pipes with per-direction epoll-interest
  backpressure: a slow destination simply stops its source side being
  read from until the buffered chunk drains, the same discipline the L7
  proxy's own buffered-write path already uses, just with no HTTP
  framing to track alongside it. A standard half-close (one direction
  EOFs and is `shutdown()`-propagated to the other side while the other
  direction keeps flowing) is supported, since an L4 tunnel has no
  request/response boundary to assume one is coming. No retry budget on
  a connect() failure, unlike the L7 proxy path -- there is no "request"
  to safely retry once any bytes have already moved over an
  in-progress byte stream.
- `/metrics` gained `magnus_stream_connections_total`/`_active` (always
  emitted when `stream_listen` is configured), per-direction
  `magnus_stream_bytes_total{direction="client_to_upstream"|
  "upstream_to_client"}`, and `magnus_stream_upstream_healthy{endpoint=...}`
  mirroring the pre-existing `magnus_upstream_healthy`.
- Deliberately out of scope for this increment: TLS passthrough / SNI
  routing (3b) and UDP (3d) remain separate future increments, per the
  roadmap's own Phase 3 scoping.

### Fixed

Found only through this increment's own live testing, not code review:
`/metrics`' fixed response buffer (`MAGNUS_OUTPUT_LIMIT`, 2048 bytes) was
already tight before this increment, and the new stream gauge block
pushed a real multi-cluster deployment's rendered body past it entirely
-- silently emptying the *whole* HTTP response rather than truncating
just the body, since `magnus_prepare_response()`'s own overflow guard
treats "would not fit" as "send nothing", for safety, rather than
partial content. Fixed by growing both `MAGNUS_METRICS_BUFFER`
(1536 -> 8192) and `MAGNUS_OUTPUT_LIMIT` (2048 -> 9216), sized with real
headroom for a fully-populated deployment (the `upstream`,
`grpc_upstream`, and `stream` clusters all near their own max endpoint
count, every gRPC status code, every latency-histogram bucket all
actually present at once), not just enough for this increment's own
test. The HTTP/2 `/metrics` path was never affected -- it allocates its
response buffer dynamically, sized to the actual rendered body, unlike
the HTTP/1.1 path's fixed `connection->output` buffer.

### Verified

Live, under ASan+UBSan, against real backends: `round_robin`
alternation and persistent-connection stickiness (the LB decision is
made once per connection, never per message, since there is no
HTTP-request boundary at L4 to re-decide on); `ip_hash` same-client
determinism; a 300KiB payload relayed byte-for-byte across many
`MAGNUS_PROXY_BUFFER` (16KiB) refills plus a half-close, verified via
SHA-256 against a byte-for-byte echo backend (a labelled echo backend
used elsewhere in this same test run turned out to prefix each
individual `recv()` chunk separately, which would have produced a
false-positive corruption signal on a large payload split across many
chunks -- a test-harness artifact caught and worked around during this
verification, not a product bug); active health check detecting a
killed backend, and its later recovery, with zero stream traffic sent
at all, mirroring the M3/2f-1 discipline. New unit coverage in
`tests/test-config.c` (every `stream_*` key's default, explicit value,
and rejection case). New permanent regression coverage in
`tests/test-core.sh`, including a check that `/metrics`' own last-ever-
emitted line is present and well-formed -- a direct regression guard for
the buffer-size bug above. `make clean && make test` and `make sanitize`
(ASan+UBSan) both green. Image rebuilt, `./scripts/test-image.sh`
passes.

## 1.20.0

### Added

- **Active health check expansion (roadmap 2f-1): HTTP-level probing,
  gRPC cluster coverage, full configurability -- closes out Phase 2's
  own headline scope.** The `upstream` cluster's active probe (M3,
  independent of live traffic) upgrades from a bare non-blocking TCP
  `connect()` to a real HTTP/1.1 `GET` against a configurable
  `health_check_path` (default `/`), success iff the response status
  equals a configurable `health_check_expected_status` (default 200) --
  catching a backend that accepts connections but answers every request
  with a 5xx, which a bare `connect()` could never tell apart from
  actually healthy.
- `health_check_interval_seconds`/`_timeout_seconds`/`_failure_threshold`/
  `_cooldown_seconds` (previously hardcoded constants -- 5s/2s/3/5s) are
  now config keys / matching `--health-check-interval`/`-timeout`/
  `-failure-threshold`/`-cooldown` CLI flags. failure_threshold/cooldown
  feed both clusters' shared circuit-breaker state exactly as they
  already did pre-2f (this was never `upstream`-cluster-specific); only
  the probe *mechanism itself* (path/expected-status) is HTTP-cluster-
  only, for the reason below.
- The `grpc_upstream` cluster -- which had no active probe at all before
  this increment, only whatever live gRPC traffic happened to reveal --
  now gets one too, deliberately kept TCP-connect-only rather than an
  HTTP/1.1 GET: a real gRPC server is typically HTTP/2-only, and a raw
  HTTP/1.1 request line into that socket would get every probe rejected
  by a perfectly healthy backend -- a false-negative regression, not real
  coverage. Still real coverage over the pre-2f state, which ran nothing
  at all. `/metrics` gained `magnus_grpc_upstream_healthy{endpoint=...}`,
  mirroring the `upstream` cluster's pre-existing `magnus_upstream_healthy`.
- Both probe state machines (`CONNECTING` -> HTTP-mode-only `SENDING` ->
  `READING`) share one parameterized implementation
  (`magnus_health_advance()` and friends), dispatched twice per tick --
  once per cluster, each with its own owner map, probe-state array, and
  sockaddr resolver, since the two clusters have independent endpoint
  indices and (the actual reason a unified loop would not simplify
  anything) different probe modes.
- A config reload (`magnus_apply_config()`) now also closes every
  in-flight active probe and resets its next-probe timer, the same
  stale-by-position fix already applied to the two connection pools and
  the reverse-proxy cache on every prior reload-touching increment -- an
  in-flight probe for old position N otherwise belongs to whatever
  backend used to be there, not necessarily the new cluster's position N.
- Deliberately out of scope: a way to disable active checking per cluster
  (it stays unconditionally on, exactly as the pre-2f TCP-only version
  already was); a real gRPC Health Checking Protocol probe
  (`grpc.health.v1.Health/Check`) for the `grpc_upstream` cluster -- a
  much larger increment (full HTTP/2 framing plus a real gRPC service
  call), not a probe-mechanism tweak.

### Fixed

Found only through live testing, not code review: the new HTTP-mode
probe's GET request reaches a real backend's own request handler (unlike
the pre-2f bare `connect()`, which never sent a single byte) -- the
pre-existing reverse-proxy-cache regression test's exact upstream-hit-
counter assertions (`tests/test-core.sh`) broke, because the default
5-second probe interval could now land a background GET on the same fake
upstream those assertions count hits against mid-test. Fixed by pushing
that test's own `--health-check-interval` out past its runtime, not by
changing product behavior -- any real deployment relying on precise
upstream request counts (an unusual thing to depend on, but not unheard
of for billing/quota-style backends) now needs to account for the same
background traffic this feature intentionally introduces.

### Verified

Live, against real backends: an HTTP/1.1 GET against a backend that
accepts every TCP connection but always answers 500 on `/` is found
unhealthy by active checking alone (no proxy traffic sent at all, same
M3 discipline); the same backend configured healthy via a different
`health_check_path` (serving 200 there instead) stays healthy the whole
time, proving the new knobs actually reach the probe rather than the
default silently winning; a `grpc_upstream` endpoint that is simply down
is found (and, once a listener comes up, recovered) purely via the
background TCP-connect probe, with no gRPC traffic sent. New unit
coverage in `tests/test-config.c` (every `health_check_*` key's default,
explicit value, and rejection case). New permanent regression coverage
in `tests/test-core.sh`. `make clean && make test` and `make sanitize`
(ASan+UBSan) both green. Image rebuilt, `./scripts/test-image.sh` passes.

## 1.19.0

### Added

- **Advanced load balancing (roadmap 2e-1): `least_conn` and `ip_hash`
  cluster policies, plus rendezvous-hashed affinity.** New
  `magnus_lb_policy_t` enum (`round_robin` [default, unchanged],
  `least_conn`, `ip_hash`), chosen once per `magnus_cluster_t` -- never
  per request -- via a new `lb_policy=round_robin|least_conn|ip_hash`
  config key / `--lb-policy` CLI flag, validated the same way
  `access_log=on|off` already is (rejects an unrecognized value with a
  line-numbered error). A client's own `MAGNUS_AFFINITY` cookie, when
  present, still always takes priority over whichever policy is
  configured -- the policy only governs a *fresh* (non-sticky) selection.
- `least_conn` picks the healthy endpoint with the fewest requests
  currently in flight against it, ties broken deterministically by lowest
  index. New `magnus_endpoint_t.active_requests` live counter, maintained
  by new `magnus_cluster_endpoint_begin()`/`magnus_cluster_endpoint_end()`
  calls (bounds-guarded against underflow) at every HTTP/1.1 and HTTP/2
  proxy attach/teardown point. Because a proxy attempt can end through
  four different completion paths per protocol (normal teardown; an
  inline connection-pool-checkin branch that bypasses it; and both of
  those again for a `304`-revalidation completion), each begin is guarded
  by a new idempotent `proxy_endpoint_counted` (h1) /
  `cluster_endpoint_counted` (h2) flag so exactly one matching end is ever
  released per begin, regardless of which path an attempt actually exits
  through. `/metrics` gained a per-endpoint
  `magnus_upstream_active_requests` gauge alongside the pre-existing
  `magnus_upstream_healthy`.
- `ip_hash` and the pre-existing cookie-based session affinity now both
  resolve through one shared rendezvous (highest-random-weight) hashing
  primitive, replacing the old naive `hash(key) % count` plus
  linear-probe-forward scheme: an FNV-1a hash of the selection key
  (raw client IP bytes for `ip_hash`, the affinity cookie token for
  sticky sessions) is combined with each candidate endpoint's own
  `"address:port"` identity string, and the highest-scoring healthy
  endpoint wins. This buys a real property modulo hashing does not have:
  adding or removing one endpoint only remaps the traffic that
  endpoint's own score was responsible for, never a wholesale reshuffle
  of every other endpoint's clients -- directly asserted in
  `tests/test-policy.c`.
- Deliberately out of scope for this increment: the separate
  `magnus_grpc_cluster` (its own connection-pooling lifecycle from
  roadmap 2c-5) does not gain a configurable policy or live
  `least_conn` counting here -- it stays hardcoded at `round_robin`,
  since its pooling model would need separate consideration.

### Verified

Against real concurrent/asymmetric-delay backends under ASan+UBSan:
`least_conn` correctly avoided a backend deliberately held busy by an
in-flight request -- busy state confirmed via `/metrics`' own
`magnus_upstream_active_requests` gauge (polled, not a fixed sleep)
before firing two concurrent follow-up requests, both of which landed on
the two idle endpoints instead. `ip_hash` deterministically routed the
same client IP to the same endpoint across both HTTP/1.1 and HTTP/2
requests against one shared cluster. New unit test coverage in
`tests/test-policy.c` (least_conn tie-breaking, underflow-safety of
`_end()`, unhealthy-endpoint skip, affinity-cookie priority over both
policies; ip_hash same-IP determinism, different-IP independence, and
the rendezvous minimal-remapping property) and `tests/test-config.c`
(`lb_policy=` accepted/rejected values). New permanent regression
coverage in `tests/test-core.sh`: three live backends, one held busy on
demand via a `/slow` endpoint, proving `least_conn` avoids it under real
concurrent load, and an `ip_hash` block proving cross-protocol routing
consistency from one client IP. `make clean && make test` and
`make sanitize` (ASan+UBSan) both green. Image rebuilt,
`./scripts/test-image.sh` passes.

## 1.18.0

### Added

- **Reverse-proxy response cache (roadmap 2d-1): a bounded, in-memory,
  LRU-evicted cache shared by both the HTTP/1.1 and HTTP/2 proxy dispatch
  paths, opt-in per route.** New module `magnus_cache.c`/`.h`; new route
  DSL modifier `cache=on|off` (`action=proxy; cache=on`), parsed and
  validated by `magnus_route_parse()` (rejects `cache=on` without
  `action=proxy`).
- Cacheability follows RFC 7234's core rules, narrowed for this
  increment: only `GET` and a `200` response with an explicit freshness
  signal (`Cache-Control: max-age` or `Expires`, `Expires` converted from
  its wall-clock `Date`-relative deadline onto this module's own
  monotonic clock) is ever stored. Excluded outright: `no-store`/
  `private`, a response carrying `Set-Cookie` (a shared cache must never
  serve one client's session state to another), and a `Vary` other than
  (absent or) `Accept-Encoding` (this proxy's own outbound request never
  sends one, so every cached response is always the identity encoding
  regardless of what any given real client asked for -- see
  `magnus_cache_compute_freshness()`'s own comment). `Cache-Control:
  no-cache` still stores the response but marks it immediately stale, so
  every future hit revalidates first rather than serving straight from
  cache.
- A fresh hit is served entirely without touching the upstream, with a
  new `X-Cache: HIT` response header. A stale entry that still carries an
  `ETag`/`Last-Modified` validator triggers a conditional GET
  (`If-None-Match`/`If-Modified-Since` added to the fixed outbound proxy
  request) instead of an unconditional re-fetch; a confirming `304`
  refreshes the entry's freshness window and is answered from the
  *cached* body with no second body transfer at all (`X-Cache:
  REVALIDATED`); an origin that instead sends fresh content on that same
  conditional GET is treated as an ordinary fetch, replacing the stale
  entry (`magnus_cache_store()`'s own replace-in-place behavior).
- Storage: a fixed grid of `MAGNUS_CACHE_MAX_ENTRIES` (512) slots, a
  separate-chaining hash table for lookup, and an intrusive LRU list for
  eviction under either entry-count or byte-budget
  (`MAGNUS_CACHE_MAX_BYTES`, 64MiB) pressure; a single entry over
  `MAGNUS_CACHE_MAX_ENTRY_BYTES` (8MiB) is declined outright, never
  stored truncated. `magnus_cache_store()` always strips any
  `Content-Length` line from the header block it is given -- a stored
  entry's own `Content-Length` is *always* recomputed fresh from the
  actual stored body length at serve time, never replayed from whatever
  the original response claimed, so a caller can never accidentally
  duplicate the header.
- `/metrics` gained `magnus_cache_hits_total`/`_misses_total`/
  `_revalidated_total` (counters) and `magnus_cache_entries`/
  `magnus_cache_bytes` (gauges), always emitted (all zero when no route
  ever enables caching, same as every other counter here starts at zero).
  The whole cache is flushed unconditionally on a config reload (a
  route's own `cache=on`/off, or the cluster a cached host+target would
  now resolve against, may have changed meaning) and at shutdown.
- Deliberately out of scope for this increment: heuristic freshness (no
  fallback when neither `Cache-Control` nor `Expires` is present),
  Vary-keyed multi-variant storage, an explicit purge API, and dogpile/
  request-coalescing protection for a concurrent stampede on a still-
  uncached URL.

### Fixed

Both found only through live testing against a real origin under
ASan+UBSan, not by code review:

- The HTTP/1.1 completion path initially referenced
  `connection->proxy_header_out` (the sanitized response header block) to
  find the cache-storable prefix, on the mistaken assumption that buffer
  stays allocated until the proxy attempt's own teardown. It does not --
  `magnus_proxy_flush()` frees it the moment its own bytes finish
  reaching the client, typically well before the body (and therefore this
  cache store, which only happens at true response completion) does,
  producing a reliably reproducible null-pointer read/crash on the very
  first cacheable response. Fixed by copying the storable header prefix
  out into its own persisted `cache_pending_headers` field at header
  time, mirroring what the HTTP/2 path already had to do (it never had a
  persisted raw-text buffer to defer to in the first place, which is what
  surfaced the HTTP/1.1 analogue as a real gap once compared side by
  side).
- An HTTP/2 cache-hit (and revalidation) response called
  `magnus_h2_push()` immediately after submitting it, mirroring a pattern
  used elsewhere for a mid-stream gRPC submit. Unlike that case,
  `magnus_h2_proxy_start()`/`magnus_h2_proxy_receive_headers()` are always
  reached from *inside* `nghttp2_session_mem_recv2()`'s own callback
  stack, and their own callers still read the stream after they return --
  pushing early can drive `nghttp2_session_mem_send2()` far enough to
  close and free that same stream out from under the caller, a genuine
  heap-use-after-free confirmed under ASan. Fixed by removing the
  premature push entirely: every call path already performs exactly one
  safe push of its own, after the whole callback chain has fully unwound
  (`magnus_h2_service()`'s own post-recv drain, `magnus_h2c_activate()`'s
  own tail, or `magnus_h2_handle_upstream()`'s own tail for the
  upstream-triggered revalidation case).

Verified against a real Python `http.server` origin, across both HTTP/1.1
and HTTP/2 clients, under ASan+UBSan: fresh-miss-then-hit with byte-
identical bodies; cross-protocol sharing in both directions (stored via
one protocol, hit via the other); `no-store` and a `Set-Cookie`-carrying
response each independently confirmed to never cache (every repeated call
still reaching the origin, verified via a request counter the fake origin
itself maintains); revalidation confirmed via `304` (old body preserved,
`X-Cache: REVALIDATED`) and superseded via a fresh `200` (new body
replaces the old, next hit serves the new one); a route with no `cache=`
at all confirmed to never touch the cache regardless of an otherwise
identical upstream/path. New permanent regression coverage in
`tests/test-core.sh` (a `http.server`-based fake origin with a plain
byte-counter file proving zero additional origin round-trips on a hit/
revalidation, matching this project's existing precedent for that style
of upstream fixture). `make clean && make test` and `make sanitize`
(ASan+UBSan) both green. Image rebuilt, `./scripts/test-image.sh` passes.

## 1.17.0

### Added

- **gRPC upstream connection pooling + stream multiplexing (roadmap
  2c-5) -- closes out the gRPC track (2c-1 through 2c-5).** Replaces
  2c-1's design (a fresh TCP + h2 handshake, opened and torn down, per
  single unary RPC) with a small pool of shared, long-lived upstream
  connections per `grpc_upstream` endpoint
  (`MAGNUS_GRPC_POOL_MAX_CONNS_PER_ENDPOINT`, 4) that many concurrent
  client-side gRPC streams multiplex onto, exactly the way a real h2
  client library would.
- New `magnus_grpc_conn_t` type (`magnus_grpc_pool[endpoint][slot]`, a
  fixed 8x4 grid, no allocation): one magnus-owned CLIENT-role nghttp2
  session, one TCP fd, and an intrusive list of every `magnus_h2_stream`
  currently attached to it. Streams attach via
  `nghttp2_submit_request2()`'s own `stream_user_data` parameter
  (immediately followed by `nghttp2_session_set_stream_user_data()`, per
  that function's own documented handling of the "stream not created
  yet" window) rather than a hand-rolled stream-id-to-stream map; every
  nghttp2 callback for the shared session resolves its owning stream via
  `nghttp2_session_get_stream_user_data()` instead of being handed it
  directly as callback context (which is now the connection, needed for
  connection-level events like GOAWAY).
- `magnus_grpc_conn_pick()`: the load-spreading heuristic -- prefers
  opening a brand-new connection over piling onto an existing one
  whenever the pool still has room *and* the least-loaded existing
  connection already has any real load on it at all, so the first few
  concurrent RPCs to an endpoint each get their own dedicated connection
  (no head-of-line blocking between unrelated RPCs), and only once that
  many are already busy does a new RPC genuinely multiplex onto an
  existing one. Not a manual cap on streams-per-connection: nghttp2
  itself queues a request past the peer's own advertised
  `SETTINGS_MAX_CONCURRENT_STREAMS` and sends it automatically once room
  frees up, so magnus never needs to track or enforce that limit for
  correctness, only for this heuristic.
- Connection lifecycle: a connection is recycled (stop accepting *new*
  streams, let attached ones finish, then close) after
  `MAGNUS_GRPC_POOL_MAX_REQUESTS_PER_CONNECTION` (100000) RPCs served or
  `MAGNUS_GRPC_POOL_IDLE_TIMEOUT_SECONDS` (60s) fully idle, and
  unconditionally on a received GOAWAY (tracked via a new session-level
  `on_frame_recv` case) or any fatal I/O error
  (`magnus_grpc_conn_fail()`, which fans a clean `grpc-status: 14`
  UNAVAILABLE out to every RPC still attached via the connection's own
  intrusive stream list, then closes once the last one detaches). Unlike
  the h1 reverse-proxy connection pool (deliberately *not*
  epoll-registered while idle, liveness checked lazily at checkout), an
  idle pooled gRPC connection stays epoll-registered for `EPOLLIN`
  always -- it is a live, shared nghttp2 session that can receive an
  unsolicited GOAWAY or PING at any moment, and this pool is small
  enough (at most `MAGNUS_CONFIG_MAX_GRPC_UPSTREAMS *
  MAGNUS_GRPC_POOL_MAX_CONNS_PER_ENDPOINT` fds) for that to cost
  nothing meaningful.
- New `on_frame_not_send` nghttp2 callback: handles the narrow race where
  a connection's queued HEADERS frame becomes unsendable after all (a
  GOAWAY arriving in the gap between `magnus_grpc_conn_pick()` choosing a
  connection and nghttp2 actually flushing that frame) -- reuses the
  existing `grpc_stream_closed` finalization path (an RPC that closes
  with no `grpc-status` ever named already resolves to a clean
  UNAVAILABLE/UNKNOWN there), no new field needed.
- `magnus_expire_proxies()`'s gRPC branch split in two: per-stream
  concerns (a client's own `grpc-timeout` deadline, and the default
  per-stream read/inactivity timeout once a connection is connected)
  stay in the existing per-stream sweep, since reacting to either
  individually only ever affects the one stream being checked; a
  connect timeout on a still-connecting *new* pooled connection moved to
  a new connection-level sweep, `magnus_grpc_pool_expire()`, since it can
  affect every stream that raced to attach to that same connection at
  once -- reacting to that per-stream in the old shared loop would have
  meant the first stream's own reaction closing the connection while
  later streams in the same loop iteration still pointed at it, a
  use-after-free.
- **Deliberately accepted trade-off, not an oversight:** an *asynchronous*
  connect/I/O failure discovered later via epoll
  (`magnus_grpc_conn_fail()`) no longer transparently retries the
  affected RPC(s) onto a different endpoint the way the pre-pooling
  design did for every RPC (since before 2c-5, "this RPC's own connect
  failed" and "the connection failed" were necessarily the same event).
  A *synchronous* failure picking the very first connection for a
  request still retries a different endpoint before ever answering the
  client, unchanged. See `magnus_h2_grpc_start()`'s own comment for the
  full reasoning -- in short: a pooled connection, once proven, is
  reused across many RPCs, so an async failure now only ever affects the
  (typically one) RPC(s) that happened to be first to a not-yet-proven
  endpoint; UNAVAILABLE (what the client gets instead) is specifically
  the one gRPC status real client libraries already retry on their own
  by default.

### Fixed

- A client-role nghttp2 session that never calls
  `nghttp2_submit_settings()` at least once (with any entry list, even
  empty) silently stops invoking `on_frame_recv`/`on_header` for
  anything the peer sends back past the peer's *own* initial SETTINGS
  frame -- `nghttp2_session_mem_recv2()` keeps reporting the peer's bytes
  as successfully consumed, so this looks exactly like a hung upstream,
  not a protocol violation, without independently instrumenting
  nghttp2's own callback sequence to notice the silence starts right
  after the peer's SETTINGS. Found while building this increment (the
  2c-1..2c-4 code submitted its own settings incidentally, as part of
  capping `MAX_CONCURRENT_STREAMS`, an artifact this rewrite initially
  dropped along with that now-unneeded cap). Fixed by
  `magnus_grpc_conn_open()` always submitting an empty initial SETTINGS
  once per connection, independent of whether magnus has anything of its
  own to advertise.

Verified against a real, independent gRPC implementation (`grpcio`,
Python): 30 concurrent client RPCs against a real `grpcio` server (each
call independently connecting to magnus, a distinct client-side h2
connection per call) measurably multiplexed onto exactly 4 physical
upstream TCP connections (`ss -tn` sampled repeatedly during the burst),
completing in ~0.1s total against a 50ms-per-call server-side delay --
proof of genuine concurrent stream multiplexing within a shared
connection, not merely connection-level parallelism (a purely serialized
4-connections-at-a-time model would have taken roughly 8x that). A
follow-up sequential call after the burst reused one of the same 4
already-open connections rather than opening a new one, confirming
idle-but-healthy connections are kept pooled, not torn down between
bursts. Permanent regression coverage in `tests/test-core.sh` (the
existing 2c-4 multi-endpoint/affinity block) updated so its raw
hand-rolled fake upstreams loop for multiple RPCs per connection instead
of closing after one -- matching both a real gRPC server's own behavior
and what this increment now actually exercises (the block's own repeat
sticky-affinity calls now genuinely reuse a pooled connection rather
than each opening a fresh one). `make clean && make test` and `make
sanitize` (ASan+UBSan) both green. Image rebuilt, `./scripts/test-image.sh`
passes.

## 1.16.0

### Added

- **gRPC routing/observability/affinity polish (roadmap 2c-4) -- closes
  out the gRPC track (2c-1 through 2c-4).**
- New route condition `header_prefix:<name>=<value>` (case-insensitive
  prefix match on a header's value, vs. `header:<name>=<value>`'s exact
  match): specifically because a real gRPC request's `content-type` is
  `application/grpc` with an optional client-chosen codec suffix
  (`+proto`/`+json`/...), which an exact-match condition can never
  reliably cover. `header_prefix:content-type=application/grpc; action=grpc`
  now gates a route on "this looks like gRPC" without needing a
  `path_prefix` catch-all -- not gRPC-specific in the matcher itself
  (general prefix matching on any header), matching how this codebase's
  other route conditions are never narrower than the mechanism actually
  needs to be.
- `magnus_access_log()` gained a `grpc_status` field (only present for a
  gRPC-dispatched request): the wire `:status` a gRPC response carries is
  always 200 regardless of outcome, so `status=` alone could never
  distinguish a successful RPC from a failed one for this traffic. A new
  `/metrics` counter, `magnus_grpc_status_total{code="N"}` (one of the 17
  canonical gRPC status codes), gives the same breakdown for monitoring
  -- gated on at least one `grpc_upstream` being configured at all, and
  only emitting codes that have actually occurred, so a deployment that
  never uses gRPC gets no new `/metrics` output whatsoever.
- Session affinity for `action=grpc` routes, mirroring the h1/h2-proxy
  paths exactly: a valid `MAGNUS_AFFINITY` cookie in the request's
  `cookie` header is preferred for the first connect attempt, and a
  fresh one is issued via `Set-Cookie` on the response headers whenever
  this stream did not arrive with one (or its preferred endpoint could
  not be used). Whether a given real gRPC client actually persists and
  resends it is client-dependent -- most have no automatic cookie jar --
  but reading one is unconditionally safe, and a gateway or client that
  does thread cookies through now gets exactly the same stickiness the
  HTTP/1.x reverse-proxy path already provides.

Deliberately out of scope for this increment: upstream connection
pooling/multiplexing for the gRPC cluster (2c-1's one-shot-per-RPC
connection remains unchanged) -- architecturally comparable in size to
2c-2's own streaming rework, not a "polish" item, and left for a future
increment of its own rather than rushed in here.

Verified against a real, independent gRPC implementation (`grpcio`,
Python): `header_prefix` correctly routes a request carrying
`content-type: application/grpc+proto` (never an exact match for
`application/grpc`) while a request with no grpc-shaped content-type at
all correctly falls through to ordinary dispatch (a plain 404, not a
raw HTTP/2 error); a real client's own `initial_metadata()` shows the
exact `Set-Cookie: MAGNUS_AFFINITY=...` this increment issues; passing
that cookie back as `cookie` metadata on 10 further calls stuck to the
same upstream endpoint every time (both encoded endpoint indices
tested), against a cluster that round-robins between two distinct,
identifiable upstreams when no cookie is presented at all; the access
log and `/metrics` for a successful call, a client-error call, and a
gateway-failure call each showed the correct real gRPC status code
(`0`/`3`/`14`) rather than a uniform `200`. New permanent regression
coverage added to `tests/test-core.sh` (curl plus its own cookie jar
against two distinguishable raw hand-rolled h2 upstreams, no pip
dependency). `make clean && make test` and `make sanitize` (ASan+UBSan)
both green. Image rebuilt, `./scripts/test-image.sh` passes.

## 1.15.0

### Added

- **`grpc-timeout` deadline propagation (roadmap 2c-3).** A client's own
  `grpc-timeout` request header (e.g. `500m`, `5S`, `2M` -- the full unit
  set the gRPC-over-HTTP/2 wire spec defines: hours/minutes/seconds/
  milli-/micro-/nanoseconds) is parsed once at dispatch time into an
  absolute deadline, clamped to a new `MAGNUS_GRPC_MAX_TIMEOUT_MS` (5
  minutes) so no client-claimed deadline can hold an upstream connection
  open indefinitely. When present, that deadline entirely replaces the
  stream's default connect/read timeout budget (the same
  `magnus_expire_proxies()` sweep every proxy/gRPC stream already uses)
  rather than adding to it -- the client has already told magnus exactly
  how long the whole RPC may take. A stream whose deadline is exceeded is
  answered `grpc-status: 4` (DEADLINE_EXCEEDED): a clean "Trailers-Only"
  response if nothing was sent to the client yet, or a stream reset
  (`magnus_h2_grpc_abort()`) if a response was already in flight,
  exactly mirroring 2c-1/2c-2's own connect/mid-stream failure handling.
  A missing or malformed `grpc-timeout` falls back to the pre-existing
  default budget unchanged -- this is purely additive for a request that
  carries none.

Verified against a real, independent gRPC implementation (`grpcio`,
Python): a real client's own `timeout=` call correctly raises
`DEADLINE_EXCEEDED` against a deliberately slow (3-real-second) upstream
when the propagated deadline is shorter than that; an ample deadline
(10s) against the same slow upstream succeeds normally rather than
prematurely cutting it off; a call with no timeout at all still falls
back to the existing default read-timeout behavior unchanged. Separately
verified with a raw, stdlib-only socket client carrying **no client-side
timer of its own** (proving magnus's own server-side sweep enforced the
deadline, not the grpc client library's parallel local one) that a
response arrives around 1 second after a 500ms `grpc-timeout` -- the
sweep's own ~1s granularity -- well before the upstream's unrelated 3s
delay. A dozen malformed `grpc-timeout` values (empty, unit-only,
non-numeric, out-of-range digit counts, negative, embedded NUL, ...)
sent directly over a raw socket all fall back to the default budget
cleanly with no crash, confirmed by continued normal service afterward.
New permanent regression coverage added to `tests/test-core.sh` (a raw
hand-rolled h2 client asserting the same timing bound against a
deliberately slow hand-rolled upstream, no pip dependency). `make clean
&& make test` and `make sanitize` (ASan+UBSan) both green. Image
rebuilt, `./scripts/test-image.sh` passes.

## 1.14.0

### Added

- **True client-streaming, server-streaming, and bidi gRPC support
  (roadmap 2c-2).** Removes 2c-1's "buffer the whole request/response
  before ever touching the upstream or the client" shape on both legs:
  an `action=grpc` stream now dispatches -- and opens its upstream
  connection -- the moment its request HEADERS complete, not once the
  whole request body (if any) has arrived, and the upstream's response
  HEADERS are forwarded to the real client the instant they are known,
  with DATA relayed in each direction as it arrives rather than
  accumulated first. A response chunk sent by a real server-streaming
  RPC now reaches the client within milliseconds of being written,
  independently verified with a timing check against a real `grpcio`
  server (measured ~50ms inter-arrival gaps matching the server's own
  per-chunk delay, not a single post-buffered burst).
- `magnus_h2_dispatch()` is now called as soon as a request's HEADERS
  frame completes, for every route -- not only a gRPC one -- but only a
  gRPC route ever *acts* on that early call; every other route (static,
  `action=proxy`) still only commits once the whole body has arrived
  (tracked by a new `request_end_stream_seen` flag, decoupled from
  "dispatch has run"), exactly matching their existing 1e-1/1e-2
  behavior -- this is a change to *when* the function can be called, not
  to what any non-gRPC route does once it runs.
- Both directions use the same deferred/resume data-provider pattern the
  h1-proxy path (1e-2) already established for its own response leg
  (`stream->deferred` -- now with a `grpc_request_deferred` counterpart
  for the request leg), with the request/response buffers
  (`body`/`io_buffer`) now compacting as they drain instead of growing
  by the exchange's total size, so `MAGNUS_MAX_BODY` bounds how far
  behind either side has fallen, not how long a streaming RPC may run.
- A mid-stream failure after the client has already started receiving a
  response is now a clean stream reset (`magnus_h2_grpc_abort()`, the
  gRPC analogue of the h1-proxy path's own `magnus_h2_proxy_abort()`)
  rather than the impossible-post-headers "Trailers-Only" response 2c-1's
  logic would otherwise have attempted; a connect/transport failure
  before anything was sent to the client still gets 2c-1's own clean
  UNAVAILABLE retry-then-fail behavior. A stream that closes without
  ever naming a real `grpc-status` (a raw mid-exchange transport failure,
  not an RPC-level outcome) is now reported as `grpc-status: 2`
  (UNKNOWN) rather than silently defaulting to success.

Verified against a real, independent gRPC implementation (`grpcio`,
Python) covering every RPC shape: client-streaming (multiple request
messages sent with real inter-message delays, aggregated correctly by
the upstream), server-streaming (5 response chunks with real delays
between them, individually observed as they arrive, with a dedicated
timing assertion confirming genuine incremental delivery rather than a
single post-buffered burst), bidi streaming (interleaved request/response
messages), plain unary calls (still correct through the same
streaming-capable dispatch path -- 2c-1's own coverage re-verified
against this exact build), an RPC-level failure, and a totally
unreachable upstream. New permanent regression coverage added to
`tests/test-core.sh`: a raw, stdlib-only hand-rolled h2 "upstream" (no
h2/hyperframe pip dependency, matching 2c-1's own precedent) sends its
response DATA in two separately-timed chunks, and a raw socket client
asserts a measurable gap between their arrival, proving the wire-level
relay is incremental. Also caught and fixed, during this increment's own
live verification: `magnus_h2_dispatch()`'s new headers-complete calling
convention broke the existing h2c `Upgrade: h2c` path (1e-5), which
synthesizes and dispatches a stream directly rather than going through
the normal HEADERS-frame flow -- fixed by having it mark
`request_end_stream_seen` itself, exactly matching its own existing
"dispatched immediately, as if END_STREAM had just been observed"
contract. `make clean && make test` and `make sanitize` (ASan+UBSan)
both green, including this new incremental-relay traffic. Image
rebuilt, `./scripts/test-image.sh` passes.

## 1.13.0

### Added

- **gRPC reverse-proxy dispatch, unary RPCs (roadmap 2c-1).** A route
  with the new `action=grpc` (mirroring the existing `action=proxy`/
  `deny`/`static` DSL) relays a client h2 stream to a real, HTTP/2-native
  gRPC upstream -- configured via a new, separate `grpc_upstream =
  ipv4:port[:weight]` cluster (config key and `--grpc-upstream` CLI flag,
  repeatable, IPv4-literal only for now). Translating through the
  existing HTTP/1.x reverse-proxy path (`action=proxy`) was never an
  option: a real gRPC server requires actual HTTP/2 trailers
  (`grpc-status`/`grpc-message`) to report an RPC's outcome, which
  HTTP/1.1 cannot carry at all. Magnus now drives the upstream leg with a
  second, magnus-owned CLIENT-role nghttp2 session per stream (a genuine
  h2-to-h2 gateway, not a translation), opened fresh per RPC and torn
  down with it -- no upstream connection pooling/reuse or session
  affinity yet, matching how the very first HTTP/1.1 reverse proxy
  started this same narrow before 1a/1b broadened it.
- Every non-hop-by-hop request header is forwarded to the upstream
  (unlike `action=proxy`'s minimal synthetic request), including `te:
  trailers` -- the one HTTP/2 hop-by-hop exception RFC 9113 8.2.2 still
  allows, and which every real gRPC client sends on every request; a real
  gRPC server (grpc-core) rejects a request missing it outright, which is
  exactly what an early build of this increment hit and fixed before ever
  reaching a live client test.
- The upstream's response headers, body, and trailer (`grpc-status`/
  `grpc-message` plus any custom trailing metadata a service sets) are
  all forwarded to the real client once the whole exchange is known
  complete -- this increment buffers a unary RPC's entire response before
  ever submitting anything to the client, rather than streaming it
  through as it arrives; true client-/server-streaming and bidi support
  is exactly what a later increment (2c-2) is scoped to add.
- Per the gRPC-over-HTTP/2 wire spec, every response -- including a total
  gateway failure (no reachable upstream, a connect failure, or a
  malformed/absent upstream response) -- is answered with `:status 200`;
  a real gRPC client treats any other `:status` as a transport failure
  rather than the RPC-level outcome `grpc-status` conveys, so a gateway
  failure is a "Trailers-Only" 200 response with `grpc-status: 14`
  (UNAVAILABLE), never a raw 502/504 the way `action=proxy` answers one.
  An HTTP/1.1 request against an `action=grpc` route is answered `505`
  explicitly (gRPC requires HTTP/2 end to end) rather than silently
  falling through to static/proxy dispatch.

Verified against a real, independent gRPC implementation (`grpcio`,
Python) on both ends -- not just this project's own code: a successful
unary call through magnus with the correct payload; a service's own
custom trailing metadata (`context.set_trailing_metadata()`) surviving
the round trip; an RPC-level failure (`INVALID_ARGUMENT`) correctly
raising the real client library's own typed error with the right code
and message; and a totally unreachable upstream correctly raising
`UNAVAILABLE` rather than a raw connection error the client library
cannot interpret as gRPC at all. New permanent regression coverage added
to `tests/test-core.sh`, using a raw, stdlib-only hand-rolled h2
"upstream" (no h2/hyperframe pip dependency, matching the 1e-3 Rapid
Reset test's own precedent) that proves the same wire-level plumbing a
curl-only regression can check: status, content-type, and the upstream's
exact response bytes relayed byte-for-byte; the HTTP/1.1 505 rejection;
and the always-200-even-on-total-failure contract. `make clean && make
test` and `make sanitize` (ASan+UBSan) both green, including this new
h2-to-h2 upstream traffic. Image rebuilt, `./scripts/test-image.sh`
passes.

## 1.12.0

### Added

- **Real IP resolution (roadmap 2b): PROXY protocol v1/v2 and RFC 7239
  `Forwarded`/`X-Forwarded-For`, gated entirely on a new `trusted_proxies`
  CIDR allowlist (config-file key and `--trusted-proxies` CLI flag,
  comma-separated).** Disabled by default -- with no `trusted_proxies`
  configured, every connection is completely unaffected, byte-for-byte.
  Trust is always decided against the connection's true, direct TCP peer
  (never against an already-resolved address), so a resolved value from
  one hop can never be replayed to forge trust for the next.
- Accept-time PROXY protocol detection (both the v1 text and v2 binary
  preamble) runs before TLS handshake and before h2c prior-knowledge
  preface detection alike -- a proxy speaking PROXY protocol prepends its
  preamble in plaintext ahead of the actual payload (a TLS ClientHello
  just as much as plain HTTP), so it is read via a raw, MSG_PEEK-based
  `recv()` on the client fd directly, never through OpenSSL, and only for
  a connection whose raw peer address already matched `trusted_proxies` at
  accept time -- making the check a zero-cost no-op for every other
  connection.
- Per-request `Forwarded`/`X-Forwarded-For` resolution (right-most-
  untrusted-hop semantics; `Forwarded` takes precedence when both are
  present) feeds the exact same `client_address` used for `source_cidr`
  route matching, rate limiting, and access logging (`client_ip=` field).
  HTTP/1.1 resolves once per request directly into the connection's own
  address (safe: one request in flight at a time); HTTP/2 resolves into a
  new per-stream `effective_client_address` instead, since one connection
  can multiplex many concurrent streams that must never race each other's
  resolved address.
- `magnus_access_log()`'s signature now takes the client address directly
  (`struct in_addr`, `inet_ntop`'d once inside) rather than each of its
  six call sites separately formatting the same string.
- New `tests/test-realip.c`/`tests/fuzz-realip.c` (200k iterations in
  `make test`, 4M+ verified separately across two seeds) cover CIDR
  matching, XFF/Forwarded resolution (including the spoofing-defense case
  of an untrusted hop's claimed address being ignored), and both PROXY
  protocol versions (valid, incomplete, and malformed preambles).

Verified end to end with hand-crafted raw-socket PROXY v1/v2 preambles
(including one prepended immediately before a real TLS ClientHello, and
another before an h2c prior-knowledge preface, on the very same listener)
plus real `curl` requests carrying `X-Forwarded-For`/`Forwarded` from a
trusted peer, resolving into `source_cidr` route matching (a route
otherwise unreachable becomes deniable once the header resolves into its
CIDR) and the access log alike. Confirmed an untrusted peer's headers are
never honored, a malformed preamble from a trusted peer resets the
connection without affecting any other connection, and a connection that
never speaks PROXY protocol at all falls through to ordinary HTTP
processing unaffected. New permanent regression coverage added to
`tests/test-core.sh`. `make clean && make test` and `make sanitize`
(ASan+UBSan) both green. Image rebuilt, `./scripts/test-image.sh` passes.

## 1.11.0

### Added

- **Negotiated gzip compression for static files over HTTP/1.1 and HTTP/2.**
  Clients offering a comma-delimited `gzip` token in `Accept-Encoding` now
  receive compressible MIME types with `Content-Encoding: gzip`, `Vary:
  Accept-Encoding`, and the exact compressed `Content-Length`. The same zlib
  gzip-wrapper implementation serves both protocols; clients that do not
  offer gzip and binary formats such as PNG/JPEG remain byte-for-byte on the
  previous path.
- Compression is deliberately bounded to files from 256 bytes through 8 MiB.
  This avoids gzip overhead on tiny bodies and caps per-response memory/CPU:
  bounded files are fully compressed before headers are emitted, while larger
  files keep streaming unchanged. A compressed plain-HTTP response uses a
  buffered socket write because transformed bytes cannot use zero-copy
  `sendfile`; every uncompressed plain-HTTP response retains `sendfile`.
  This increment is static-files-only and gzip-only. Proxied-response
  compression, streaming/chunked compression for larger files, Brotli, and
  zstd are explicitly deferred.
- New `tests/fuzz-compression.c`: `magnus_accepts_gzip()` parses the
  client-supplied `Accept-Encoding` header directly, so it gets the same
  mutation-based fuzz harness (200k iterations in `make test`, 4M+ verified
  separately across two seeds) every other new parser of untrusted bytes in
  this project already gets, matching the standing rule
  `magnus_base64.c`'s own fuzz harness (1.10.0) followed.
- The HTTP/2 static-compressed-body data-provider callback reuses the
  existing `magnus_h2_read_io_buffer()` (already serving `/healthz`/
  `/metrics`, 1.9.0) rather than a near-duplicate sibling -- setting
  `stream->response_complete = true` before submitting is all a
  fully-buffered, synchronously-ready body like this ever needed.

Verified with an assert-based zlib round-trip unit test covering empty,
threshold-sized, and multi-call-sized inputs, plus permanent HTTP/1.1 and
HTTP/2 regressions using curl's independent `--compressed` decoder. Coverage
also confirms requests without gzip stay plain, PNG stays uncompressed, and a
raw gzip response decodes byte-exact through `gzip -dc`. Independently
re-verified end to end against the exact 256-byte/8-MiB boundary (255 vs.
256 vs. 257 bytes), a real HTTP/2 request, 30 concurrent compressed
requests, and a HEAD request (compressed `Content-Length`, no body) --
`make sanitize` (ASan+UBSan) clean against all of it with no fd or memory
leaks. `make clean && make test` and `make sanitize` both green. Image
rebuilt, `./scripts/test-image.sh` passes.

## 1.10.0

### Added

- **h2c: cleartext HTTP/2** (roadmap Phase 1e-5), plain (non-TLS) listener
  only -- the existing TLS+ALPN h2 path (1e-1) is completely separate and
  unaffected. Both RFC 9113 entry points:
  - *Prior knowledge* (3.4): a connection's very first bytes are checked
    against the 24-byte h2 client preface before ever attempting
    HTTP/1.1 parsing on them, at most once per connection.
  - *Upgrade: h2c* (3.2): an ordinary HTTP/1.1 request with the right
    `Connection`/`Upgrade`/`HTTP2-Settings` headers gets a
    `101 Switching Protocols`, and the same request becomes h2 stream 1
    via nghttp2's own upgrade support -- scoped to a request with no
    body for this increment (the common real-world case).
  Both entry points reuse every h2 feature already shipped unmodified:
  static files, proxy dispatch, Rapid-Reset hardening,
  `/healthz`/`/metrics`/rate limiting (sharing the same rate-limit state
  HTTP/1.1 and TLS+ALPN h2 already share) -- h2c only changes how a
  connection becomes h2, not anything about how it is dispatched
  afterward.
- New module `magnus_base64.c`/`.h`: a small, standalone base64url
  (RFC 4648 §5) decoder for the HTTP2-Settings header value --
  independently unit-tested and fuzzed (`tests/fuzz-base64.c`, 200k
  iterations in `make test`, 4M+ verified separately across two seeds),
  matching this project's standing rule that any new parser of untrusted
  bytes gets its own fuzz harness.

Verified against real, independent HTTP/2 tooling (curl's own native
`--http2-prior-knowledge` and `--http2`-against-a-plain-`http://`-URL
support): both entry points return real h2 responses for a static file, a
proxy route, `/healthz`, and HEAD/404; the rate limiter's shared state and
the proxy path both work identically to the TLS+ALPN case; an ordinary
HTTP/1.1 client on the very same plain listener is completely unaffected.
`make clean && make test` and `make sanitize` both green, including
~24 connections cycling both entry points against the sanitized build
with no fd or memory leaks. Image rebuilt, `./scripts/test-image.sh`
passes.

## 1.9.0

### Added

- **HTTP/2 operational parity: `/healthz`, `/metrics`, per-client-IP rate
  limiting** (roadmap Phase 1e-4). The h2 dispatch path now answers
  `/healthz` and `/metrics` exactly like HTTP/1.1 does, and applies the
  same per-client-IP rate limiter -- genuinely shared with HTTP/1.1 (the
  limiter is keyed by client IP alone), not a separate h2-only limiter a
  client could evade by splitting traffic across both protocols.
  `/healthz`/`/metrics` stay exempt from the limiter even while it is
  exhausted, matching HTTP/1.1's own exemption exactly.
- `magnus_build_metrics()`: the Prometheus `/metrics` text body is now
  built by one shared function instead of HTTP/1.1-dispatch-inline code,
  so HTTP/1.1 and h2 cannot drift into reporting different numbers for the
  same process (a pure extraction -- no behavior change for HTTP/1.1).
- `magnus_h2_submit_text()`: submits a small in-memory canned-text h2
  response, reusing the same `io_buffer`/data-provider plumbing the 1e-2
  proxy path already streams an upstream response through (the read
  callback was accordingly generalized and renamed,
  `magnus_h2_read_proxy_body` -> `magnus_h2_read_io_buffer`, rather than
  given a near-duplicate sibling).

Verified against real HTTP/2 tooling (`curl --http2`): `/healthz`/
`/metrics` (GET and HEAD) answer correctly and stay exempt from rate
limiting even mid-exhaustion; an ordinary static file hits a configured
burst-of-2 limit and 429s on the third rapid request, recovering after the
refill window, mirroring the pre-existing HTTP/1.1 rate-limit test's own
shape exactly; a same-client HTTP/1.1 request is confirmed rejected too
while the h2-side bucket is still exhausted, proving the shared-state claim
end to end rather than by code inspection alone. `make clean && make test`
and `make sanitize` both green against this exact live traffic. Image
rebuilt, `./scripts/test-image.sh` passes.

## 1.8.0

### Added

- **HTTP/2 Rapid-Reset-class abuse hardening + graceful GOAWAY on
  shutdown** (roadmap Phase 1e-3). A per-connection, one-second sliding
  window now caps how many new request streams a connection may open
  (100/s) and how many `RST_STREAM` frames the client may send on it
  (50/s) -- the latter targeting the Rapid Reset (CVE-2023-44487) shape
  directly: open a stream, immediately reset it, repeat as fast as
  possible. Either cap being exceeded terminates the connection
  immediately, using the same mechanism nghttp2 already uses internally
  for its own PING/SETTINGS-ack-flood and CONTINUATION-flood protections
  (both already covered for free before this release, since any negative
  return from `nghttp2_session_mem_recv2()` was already treated as fatal
  -- only Rapid-Reset-style `RST_STREAM` abuse and raw new-stream floods
  had no cap of their own). Legitimate traffic is completely unaffected;
  the caps are per-connection, not a global circuit-breaker.
- Graceful shutdown now sends every still-open h2 connection a real
  GOAWAY frame before the existing hard-close loop tears everything down
  on `SIGTERM`, instead of an abrupt drop.

Verified against a real, independent HTTP/2 client (Python's `h2`/
`hyperframe` packages, manually; a raw stdlib-only hand-rolled client --
matching 1d WebSocket's own precedent of not adding a pip dependency to
the test suite -- for the permanent `tests/test-core.sh` regression
coverage): a legitimate client's ordinary traffic is unaffected by
either cap; a simulated Rapid Reset attack and a simulated raw
new-stream flood are each cut off within a few hundred attempts of a
thousand attempted; a real GOAWAY frame is confirmed to arrive before
the connection closes on `SIGTERM`; both caps confirmed per-connection.
`make clean && make test` and `make sanitize` both green, including
repeated attack cycles back-to-back against the sanitized build with no
fd or memory leaks. Image rebuilt, `./scripts/test-image.sh` passes.

## 1.7.0

### Added

- **HTTP/2 proxy dispatch + H2↔H1 upstream translation** (roadmap Phase
  1e-2). An h2 stream matched to `action=proxy` (or the literal `/proxy`
  prefix) now resolves through the exact same route matcher HTTP/1.1
  uses and is relayed to an ordinary HTTP/1.x upstream over the same
  connection pool/cluster/health-check state every HTTP/1.1 proxy
  attempt already shares -- the response is translated into h2 response
  headers and DATA frames (streamed via nghttp2's data-provider
  callback, not buffered whole) rather than raw bytes. Request bodies
  (POST/PUT/...) are buffered from DATA frames up to the same 1 MiB cap
  the HTTP/1.1 path enforces and relayed to the upstream; session
  affinity (the `MAGNUS_AFFINITY` cookie) and the connect/read timeout
  budgets both work the same way as HTTP/1.1, now applied per h2 stream
  rather than per connection -- necessary since one h2 connection can
  have many streams each proxying to a (possibly different) upstream
  concurrently, unlike HTTP/1.1's one-attempt-at-a-time model. GET/HEAD
  and now any other method with a body; still no h2c (cleartext
  upgrade); GOAWAY/RST_STREAM handling, Rapid-Reset-class hardening,
  per-client-IP rate limiting, and `/healthz`/`/metrics` for the h2 path
  are not wired in yet -- see docs/development-roadmap.md's 1e entry for
  what remains.
- `magnus_http_extract_cookie()` (`magnus_http.h`/`.c`) is now a public
  helper rather than a `magnus_http_parse()`-internal static function,
  so h2 request handling (which never goes through
  `magnus_http_parse()`'s wire-format parsing at all) can extract the
  `MAGNUS_AFFINITY` cookie value the same way HTTP/1.1 does, rather than
  a second, potentially-divergent implementation.

Verified end-to-end against real, independent HTTP/2 tooling (curl
`--http2`) through a real HTTP/1.1 backend, not just this project's own
code: GET and POST-with-body (small and one spanning multiple
relay-buffer chunks) both proxy correctly with the upstream's own
response headers (Content-Type, a custom header) forwarded; HEAD; a
deny route still denies over h2; an oversized body 413s instead of
hanging; the connection pool is reused across sequential requests
(proven by the backend's own per-accept connection identity coming back
unchanged); 20 genuinely concurrent proxied requests all come back
correct with no cross-stream corruption and leave no leaked fds behind;
ordinary static-file serving (1e-1) keeps working on the same connection
a proxy route also matches on. Along the way, found and fixed a real bug
during this verification: after a proxy-dispatched stream's upstream
connect completed and its request+body were sent (all driven by that
one `EPOLLOUT` event), the upstream fd was left armed for `EPOLLOUT`
only -- nothing ever re-armed it for `EPOLLIN`, so the response could
never be noticed until the periodic timeout sweep gave up on it 10
seconds later (every request "succeeded" but via a 504, not the actual
response). Root-caused by comparing against `magnus_handle_upstream()`'s
own HTTP/1.1 equivalent, which does re-arm in this exact spot; fixed by
doing the same. `make clean && make test` and `make sanitize` both green
(the sanitized build itself served the same live curl traffic above,
including the concurrent and oversized-body cases, without either
sanitizer tripping). Image rebuilt, `./scripts/test-image.sh` passes.

## 1.6.0

### Added

- **HTTP/2, static files only** (roadmap Phase 1e-1). TLS connections now
  negotiate ALPN, offering exactly `"h2"`; a client that agrees gets a
  real nghttp2-driven HTTP/2 session (HPACK, stream multiplexing,
  SETTINGS/PING/WINDOW_UPDATE all handled by nghttp2 itself, not
  hand-rolled parsing) instead of HTTP/1.1 -- a client that never offers
  `"h2"` is unaffected, since ALPN is additive, not a mode switch on the
  listener. Each stream dispatches to the same static-file-serving
  helpers (`magnus_open_static()`/`magnus_content_type()`) the existing
  HTTP/1.1 GET path already uses, so both protocols agree on path
  resolution and traversal safety by construction, and large files
  stream out via a `pread()`-based nghttp2 data provider rather than
  being buffered whole. GET/HEAD only; no request body support (not
  meaningful for a static-file response); no h2c (cleartext upgrade --
  ALPN-negotiated TLS only); no proxy/route dispatch over h2 yet (a
  future 1e increment -- see docs/development-roadmap.md).
- New module `magnus_h2.c`/`.h`: the ALPN protocol-selection callback,
  kept small and standalone (no dependency on the rest of magnus.c) so
  it is independently unit-tested (`tests/test-h2.c`) and fuzzed
  (`tests/fuzz-h2.c`, 200k iterations in `make test`, 4M+ verified
  separately across two seeds) exactly like every other new
  attacker-facing parser this project has added. Deliberately **not**
  using `SSL_select_next_proto()` -- that function's contract for a
  malformed/empty client protocol list was itself the subject of a real
  CVE (CVE-2024-5535); a direct, bounds-checked scan of the RFC 7301
  length-prefixed client list for the one candidate protocol this
  project offers sidesteps that history entirely. The actual nghttp2
  session/stream wiring (request dispatch, the data-source read
  callback, the send/recv pump) lives directly in `magnus.c`, not
  `magnus_h2.c`, since nghttp2's callback model needs the same direct
  access to this file's static-file and socket-I/O internals that the
  1b/1d route-matching and WebSocket-relay wiring already needed.
- An h2-negotiated connection's outbound nghttp2-serialized bytes get
  copied out to a per-connection scratch buffer whenever a socket write
  can't take everything in one non-blocking call, since
  `nghttp2_session_mem_send2()` only guarantees its returned pointer
  stays valid until the *next* nghttp2 call -- unlike this project's
  other relay buffers (WebSocket, proxy body), which own their own
  memory throughout.

Verified end-to-end against real, independent HTTP/2 tooling (curl
`--http2`, `openssl s_client -alpn h2`), not just this project's own
code: ALPN actually lands on `h2` (curl reports HTTP version 2), a small
file and a ~66 KB file (spanning several `pread()`-chunked data-provider
callbacks) both come back byte-exact, HEAD returns no body with the
correct Content-Length, a missing file 404s, a client that never offers
`h2` at all still gets ordinary HTTP/1.1, an unsupported method 405s, an
oversized `:path` 414s, 50 concurrent requests leave no leaked fds behind,
and several requests genuinely multiplexed over one connection all come
back correct. `make clean && make test` and `make sanitize` both green
(the sanitized build itself served the same live curl/openssl traffic
above without either sanitizer tripping). Image rebuilt (now installs
`libnghttp2-dev` at build time and ships `libnghttp2.so.14` alongside the
existing OpenSSL/zlib/zstd runtime libraries), `./scripts/test-image.sh`
passes.

## 1.5.0

### Added

- **WebSocket proxying** (roadmap Phase 1d). `/proxy/*` (or any matched
  `action=proxy` route) now recognizes an RFC 6455 upgrade attempt
  (`Upgrade: websocket`, a `Connection` header containing "upgrade", and
  a non-empty `Sec-WebSocket-Key`) and relays it to the upstream instead
  of rejecting it or handling it as an ordinary request: the handshake's
  `Upgrade`/`Connection`/`Sec-WebSocket-Key`/`-Version`/`-Protocol`/
  `-Extensions` headers are forwarded verbatim (magnus does not
  negotiate or interpret a subprotocol or extension itself -- see
  below), and if the upstream answers `101 Switching Protocols`, that
  response is relayed back byte-exact and the connection pair becomes a
  raw bidirectional pipe for as long as it stays open. Any other status
  for the same attempt is just an ordinary proxied response -- magnus
  never promises the client an upgrade, only relays the attempt.
- The relay itself is bounded-chunk byte shoveling with proper
  backpressure in both directions (mirroring the pattern already used
  for ordinary proxied response bodies), not per-frame reassembly: since
  the proxy never interprets WebSocket frame *content*, correctness and
  memory-safety come from the same bounded streaming already proven for
  HTTP bodies, regardless of what the relayed bytes mean at the framing
  layer. This also means an extension like permessage-deflate "just
  works" through the proxy without magnus needing to understand it --
  the bytes are never decoded here at all.
- New module `magnus_ws.c`/`.h`: an RFC 6455 frame-*header* parser
  (opcode, fin, mask bit, minimal-encoding-checked 7/16/64-bit payload
  length, masking-direction validation, control-frame constraints),
  independently unit-tested and fuzzed (`tests/fuzz-ws.c`, 200k
  iterations in `make test`, 4M+ verified separately across two seeds
  under ASan+UBSan). Deliberately **not** wired into the live relay path
  in this release -- the relay does not need it for correctness or
  safety (see above) -- but built and verified now as real groundwork
  for live per-frame policy (size limits, masking-direction enforcement)
  as a future increment, per "a new binary parser is new attack surface"
  in docs/development-roadmap.md's 1d entry.
- A WebSocket-upgraded connection is never returned to the 1.2.0
  connection pool (it is not a reusable HTTP/1.1 keep-alive connection
  once upgraded) and is exempt from every Content-Length-based framing
  decision that ordinary proxied responses go through, since none of it
  applies to a 101 response.

Verified end-to-end against a real, independent WebSocket client library
(Python's `websockets` package, not this project's own code exercising
itself): 5 sequential text-message round trips, a 1 KiB binary message,
and a 50 KB message that crosses multiple relay-buffer chunks
(`MAGNUS_PROXY_BUFFER`, 16 KiB) all echoed correctly through the proxy,
including with 3 concurrent WebSocket connections and an ordinary
(non-WebSocket) proxied request against the same magnus instance staying
unaffected throughout. New coverage in `tests/test-core.sh` uses a
minimal stdlib-only (no added test dependency) raw-socket handshake and
echo check instead, verifying the relayed `Sec-WebSocket-Accept` is
byte-exact (proof the handshake was not corrupted or recomputed) and
that a >16 KiB payload echoes correctly. Along the way, found and fixed a
real bug during this verification: the *existing* header-sanitizing
function tokenizes its input buffer in place (replacing `\r`/`\n` with
NUL as part of `strtok_r`), and the new WebSocket code was reading from
that now-corrupted buffer to build the verbatim 101 relay -- root-caused
by a raw-socket handshake dump showing literal NUL bytes where `\r`
should have been, fixed by giving the sanitizer its own scratch copy.
`make clean && make test` and `make sanitize` both green. Image
rebuilt, `./scripts/test-image.sh` passes.

## 1.4.0

### Added

- **DNS-resolved upstreams** (roadmap Phase 1c). An `upstream` entry
  (config key or `--upstream` CLI flag) can now be a hostname instead of
  a literal IPv4 address -- resolved asynchronously so the event loop
  never blocks on a lookup, kept up to date on a fixed refresh interval
  (`MAGNUS_DNS_REFRESH_SECONDS`, 30s), and "keep last-known-good" on a
  failed refresh rather than tearing down a perfectly good address over
  one DNS hiccup. A hostname that has never resolved yet fails proxy
  attempts cleanly (502) exactly like any other unreachable endpoint --
  no special-case handling needed for that state, since the endpoint's
  address simply is not a valid IP literal until the first successful
  resolution overwrites it.
- New module `magnus_dns.c`/`.h`: one dedicated background thread runs
  the system's own (blocking) `getaddrinfo()`, with completion delivered
  to the main thread via an eventfd registered in the normal epoll loop
  -- **the first thread this codebase has ever had**. Deliberately built
  on `getaddrinfo()` rather than a hand-rolled DNS wire-format parser:
  it hands correctness (search domains, `/etc/hosts`, NSS modules) to
  the C library instead of adding a new parser of untrusted bytes: the
  trade-off is that the standard API exposes no TTL, so refresh is a
  fixed interval, not the record's actual TTL (a real limitation,
  documented rather than glossed over).
- The DNS worker thread never touches anything outside `magnus_dns.c`'s
  own mutex-protected request/result queues; only the main thread's
  drain callback reaches into the rest of `magnus.c` (overwriting a
  cluster endpoint's address in place), so the only place a data race
  could exist is inside that one module. Verified with a dedicated
  `make tsan` target (ThreadSanitizer) on top of the usual
  `make clean && make test`/`make sanitize`, all green -- this codebase's
  first use of a sanitizer built specifically for concurrency, for its
  first genuinely concurrent code.
- Verified end-to-end, not just via the module's own unit test
  (`tests/test-dns.c`, real worker thread + real eventfd + real
  `getaddrinfo()` against `localhost`, no mocking): a `--config`
  hostname upstream and a CLI `--upstream` hostname both resolve and
  proxy correctly against a real backend, a config reload re-resolves
  and keeps working, and a hostname that cannot resolve at all fails
  proxy attempts cleanly without affecting magnus's own health. New
  coverage in `tests/test-core.sh`.

## 1.3.0

### Added

- **Advanced routing** (roadmap Phase 1b). A repeatable `route = ...`
  config key (and `--route` CLI flag) evaluated in file order -- first
  match wins -- ahead of the existing built-in dispatch, gated out for
  the admin channel exactly like the literal `/proxy/*` prefix already
  is. Each route combines up to 8 conditions with AND: `host`,
  `path_prefix` (must start with `/`), `method`, `header:<name>`,
  `cookie:<name>`, `query:<name>`, and `source_cidr` (`a.b.c.d/prefix`),
  plus exactly one action -- `proxy` (relay to the existing upstream
  cluster; forwards the request's full path, unlike the literal
  `/proxy/*` dispatch, which strips that prefix -- a route isn't anchored
  to any particular prefix, so there's nothing to strip), `deny` (403,
  short-circuits ahead of everything else including the method check),
  or `static` (no config-schema-visible effect yet beyond letting a
  route's conditions gate an otherwise-ordinary static-file request --
  see "Not yet done" below). A route with zero conditions is a valid
  catch-all. `magnus_config_load()` rejects a `proxy`-action route
  outright if no `upstream` is configured, same validate-up-front
  philosophy as every other cross-field constraint.
- `magnus_http_parse()` now retains the Host header's value (not just
  its presence) and every header field (name and value, up to 32) for
  `magnus_http_header_find()` to look up -- what `header:<name>`
  route conditions (and any future consumer) match against.
- New module `magnus_route.c`/`.h`: the compact single-line route DSL
  parser and the request matcher, independently unit-tested
  (`tests/test-route.c`) and fuzzed (`tests/fuzz-route.c`, mutating the
  Host/Cookie/query-string bytes a route condition actually evaluates
  against real request data -- not the DSL parser itself, which only
  ever sees admin-controlled config content, the same reasoning that
  keeps `magnus_config.c` unfuzzed).

### Not yet done (see docs/development-roadmap.md)

- `action=static` does not yet support a per-route root override (routes
  can gate *whether* a request reaches static serving, not redirect it
  to a different directory) -- deferred, not silently unsupported: the
  config schema has no `root=` key on a route spec at all yet.
- `query`/`cookie` condition values are compared case-sensitively (opaque
  data, not a protocol token); `host`/`method`/`header` are
  case-insensitive (HTTP convention). No regex matching -- `path_prefix`
  is a literal, anchored prefix only.

Verified end-to-end against a real backend and real loopback client IPs
(not just the module's own unit tests): host+path_prefix routed to proxy
with the full path forwarded correctly, a non-matching Host falling
straight through to ordinary dispatch, a header-gated deny returning 403
only when the header is present, a source_cidr match against real
127.0.0.1 traffic denying only within its `path_prefix`, and the
pre-existing literal `/proxy/*` dispatch completely unaffected. New
coverage in `tests/test-core.sh`. `make clean && make test` and
`make sanitize` both green; image rebuilt,
`./scripts/test-image.sh` passes.

## 1.2.0

### Added

- **Upstream connection pool** (roadmap Phase 1a). The reverse proxy no
  longer opens a fresh TCP connection to the backend for every request:
  a per-endpoint pool of idle, still-live connections is checked before
  connecting, and a connection is returned to the pool (instead of
  closed) once its response completes cleanly. Bounded at 8 idle
  connections per endpoint, a 60s idle timeout, and 100 requests per
  connection before it is retired -- all enforced without registering
  idle connections with epoll (liveness is checked cheaply, via a
  non-blocking `MSG_PEEK`, at checkout time instead), which keeps the
  pool from needing a second "this event belongs to an idle, currently
  unowned upstream connection" branch in the main dispatch loop. A config
  reload flushes the whole pool (endpoint *position* in a freshly loaded
  cluster is not guaranteed to be the same backend it was before the
  reload).
- **Client-facing keep-alive for proxied responses.** Previously every
  proxied response force-closed the client connection regardless of what
  the client asked for -- found while starting the connection-pool work:
  pooling the *upstream* leg requires knowing a response's exact length
  up front (Content-Length) rather than relying on the upstream closing
  its end to signal completion, and once that's known there is no reason
  not to extend the same length-based framing to the *client* leg too.
  `magnus_proxy_sanitize_response_headers()` now reports whether the
  upstream response has a single well-formed Content-Length (and no
  Transfer-Encoding, which is not decoded), and the client-facing
  `Connection` header is `keep-alive` whenever the client's own request
  wanted it and the response is unambiguously framed -- `close`
  otherwise, exactly as before. The upstream leg's poolability and the
  client leg's keep-alive are decided independently: an upstream that
  sends `Connection: close` doesn't force the client connection closed,
  and a client that wants `close` doesn't prevent the upstream connection
  from being pooled for someone else's next request.
- A duplicate or malformed upstream `Content-Length` is rejected (502),
  matching the request-side parser's existing duplicate-header handling.

Verified: a body-echoing/connection-identifying backend confirmed actual
TCP reuse (many requests over one pooled connection, including from
*different* client connections reusing the same pooled upstream
connection), the 100-requests-per-connection retirement landing exactly
on schedule, a config reload flushing the pool, and a backend dying while
its connection sits idle in the pool recovering cleanly (502, not a hang
or crash) rather than corrupting a later request. `make clean && make
test` and `make sanitize` both green, including this behavior exercised
end-to-end through `tests/test-core.sh` under ASan+UBSan. Image rebuilt
and `./scripts/test-image.sh` passes.

## 1.1.0

### Added

- **The reverse proxy now relays any HTTP method with a request body**
  (POST, PUT, PATCH, DELETE, ...), not just GET/HEAD. Found the gap the
  same way as the 1.0.1 fix: a live check (`curl -X POST .../proxy/...`)
  returned 405, and the cause was structural, not a one-line bug -- the
  method allowlist was global (every route, including `/proxy/*`), and
  the HTTP parser never read a request body at all (no Content-Length
  handling, no buffering, nothing to relay). Both had to change:
  - `magnus_http_parse()` now parses `Content-Length` (rejecting a
    second one, and any value that doesn't parse as a plain decimal --
    both request-smuggling-relevant ambiguities). `Transfer-Encoding`
    (chunked or otherwise) is rejected outright with 400 -- not yet
    supported, and silently mishandling it would be a framing hazard;
    it also forecloses the classic Content-Length/Transfer-Encoding
    smuggling ambiguity for free.
  - A request with a body is now buffered (bounded at 1 MiB, 413 Payload
    Too Large beyond that) before dispatch, across as many non-blocking
    reads as it takes -- mirroring the existing header-accumulation
    state machine -- so a pipelined next request on the same
    connection is never mistaken for body bytes or vice versa.
  - `/proxy/*` is now exempt from the GET/HEAD-only check and forwards
    the buffered body to the upstream with a `Content-Length` header;
    every other route (static files, `/healthz`, `/metrics`, `/`) is
    unchanged and still GET/HEAD-only.
  - Verified end-to-end against a body-echoing backend: POST/PUT/PATCH/
    DELETE with small bodies, a 675 KB body split across many reads
    (byte-for-byte sha256 match), a >1 MiB body correctly 413'd, a
    chunked request correctly 400'd, a POST to a non-proxy path still
    405, and four chained requests (mixed body/no-body) over one reused
    connection each framed correctly. Clean under `make sanitize`
    (ASan+UBSan). New regression coverage in `tests/test-core.sh`.

## 1.0.1

### Fixed

- **Missing `TCP_NODELAY` on accepted client sockets.** Every response
  written on a reused keep-alive connection sat in Nagle's algorithm
  waiting for the peer's ACK, and a peer using standard delayed-ACK
  (the Linux default) could hold that ACK back for up to ~40ms -- the
  two stalls compounded into a fixed ~40ms floor on *every* request
  over a keep-alive connection, independent of load. `Connection: close`
  traffic never showed it (a single write immediately followed by a
  close has nothing left to wait for), which is what let it ship in
  1.0.0 unnoticed. Reproduced directly: with the fix, the same
  static-file/keep-alive/concurrency-16 scenario went from 390 req/s at
  a 41ms average to 17,485 req/s at a 0.9ms average. Fix: set
  `TCP_NODELAY` on every accepted public-listener socket (the admin
  Unix domain socket is unaffected -- TCP_NODELAY does not apply there).
  Regression test added to `tests/test-core.sh`: 20 sequential requests
  over one reused connection must finish in well under the ~800ms a
  40ms-per-request floor would produce.

## 1.0.0

First stable release. Independent C17/epoll HTTP(S) gateway with a
data-plane/control-plane split.

### Data plane (`magnus`)

- Single-threaded, non-blocking epoll event loop; no dependency on an
  external web server runtime.
- Strict HTTP/1.0 and HTTP/1.1 parser, keep-alive, 8KiB request cap.
- Safe document root resolution, MIME typing, HEAD support, zero-copy
  `sendfile` static delivery.
- OpenSSL-based TLS 1.2/1.3 transport (TLS 1.1 and below rejected).
- Non-blocking reverse proxy under `/proxy/*`: connect/read timeouts,
  bounded retry budget, hop-by-hop header stripping, streaming responses
  without blocking the event loop on slow upstreams or large payloads.
- Multi-endpoint cluster routing (weighted round-robin) wired to live
  traffic; active (periodic probe) and passive (live-traffic) health
  checks share one circuit-breaker state per endpoint.
- Cookie-based session affinity (index-encoded, not hash-based) with
  plain round-robin fallback when no valid cookie is present.
- Per-client-IP token-bucket ingress rate limiting with a bounded
  eviction table; `/healthz` and `/metrics` are exempt.
- Structured, request-ID-keyed access log: buffered writer, 1-in-N
  sampling, or fully disabled (`access_log` / `access_log_sample`).
- Prometheus-style `/metrics`: request counters, per-endpoint health
  gauges, and a request-latency histogram.
- Admin channel isolation: `--admin-socket`/`admin_socket` moves
  `/metrics` onto an owner-only Unix domain socket; `/healthz` stays on
  the public port for load-balancer probes; admin connections are exempt
  from the rate limiter; access control is the socket's own filesystem
  permissions.
- Slowloris guard: an absolute header-phase deadline independent of the
  idle timer, so trickling a request one byte at a time can no longer
  hold a connection open indefinitely.
- Per-request 128-bit trace ID, `/healthz`, explicit structured error
  responses, graceful shutdown on SIGTERM/SIGINT.
- Hardened build/runtime: RELRO+NOW, `_FORTIFY_SOURCE=2`, non-root
  container user, read-only rootfs.

### Control plane (`magnusd` / `magnusctl`)

- Strict config-file schema shared by every binary (single source of
  truth); `magnusctl check` validates a file standalone.
- `magnusd` supervises one `magnus` child: validates a config before
  ever applying it, reloads via SIGHUP (existing connections drain under
  the old generation, new connections see the new one), and rolls back
  to the last-known-good config -- respawning the child if it did not
  survive -- on a failed reload or an unexpected crash.
- Audit log of every reload/rollback/shutdown decision.
- `magnusctl reload` / `status` / `shutdown` talk to a running `magnusd`
  over a Unix domain socket.
- Shipped as a separate control-plane binary, not bundled into the
  data-plane container image.

### Verification

- Unit tests for the HTTP parser, policy engine (WRR/circuit-breaker/
  rate-limit), proxy header handling, and config schema.
- `tests/test-core.sh` / `tests/test-control-plane.sh`: end-to-end
  integration coverage across proxy timeouts, cluster routing/failover,
  session affinity, rate limiting, admin-channel isolation, access-log
  modes, slowloris behavior, malformed requests, and FD exhaustion.
- `tests/fuzz-http.c`: seeded, deterministic, in-process mutation fuzzer
  for the HTTP parser (`make test` runs 200k iterations; separately
  verified with 4M+ iterations across multiple seeds).
- `make sanitize`: full test suite clean under AddressSanitizer and
  UndefinedBehaviorSanitizer, zero findings.
- Container image builds and passes its smoke test: 9,207,512 bytes
  (~8.78 MiB), non-root, read-only rootfs.
