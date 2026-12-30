#!/usr/bin/env bash
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
binary="$project_dir/build/magnus"
magnusctl_bin="$project_dir/build/magnusctl"
port=${MAGNUS_TEST_PORT:-19080}
log=$(mktemp)
web_root=$(mktemp -d)

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    cp "$log" /tmp/magnus-test-core-failure.log 2>/dev/null || true
    echo "test-core.sh failed; magnus stderr preserved at /tmp/magnus-test-core-failure.log" >&2
  fi
  if [ -n "${server_pid:-}" ]; then
    kill -TERM "$server_pid" >/dev/null 2>&1 || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if [ -n "${backend_pid:-}" ]; then
    kill -TERM "$backend_pid" >/dev/null 2>&1 || true
    wait "$backend_pid" 2>/dev/null || true
  fi
  if [ -n "${backend2_pid:-}" ]; then
    kill -TERM "$backend2_pid" >/dev/null 2>&1 || true
    wait "$backend2_pid" 2>/dev/null || true
  fi
  if [ -n "${backend3_pid:-}" ]; then
    kill -TERM "$backend3_pid" >/dev/null 2>&1 || true
    wait "$backend3_pid" 2>/dev/null || true
  fi
  if [ -n "${backend4_pid:-}" ]; then
    kill -TERM "$backend4_pid" >/dev/null 2>&1 || true
    wait "$backend4_pid" 2>/dev/null || true
  fi
  if [ -n "${backend5_pid:-}" ]; then
    kill -TERM "$backend5_pid" >/dev/null 2>&1 || true
    wait "$backend5_pid" 2>/dev/null || true
  fi
  if [ -n "${backend6_pid:-}" ]; then
    kill -TERM "$backend6_pid" >/dev/null 2>&1 || true
    wait "$backend6_pid" 2>/dev/null || true
  fi
  if [ -n "${backend7_pid:-}" ]; then
    kill -TERM "$backend7_pid" >/dev/null 2>&1 || true
    wait "$backend7_pid" 2>/dev/null || true
  fi
  if [ -n "${backend8_pid:-}" ]; then
    kill -TERM "$backend8_pid" >/dev/null 2>&1 || true
    wait "$backend8_pid" 2>/dev/null || true
  fi
  if [ -n "${backend9_pid:-}" ]; then
    kill -TERM "$backend9_pid" >/dev/null 2>&1 || true
    wait "$backend9_pid" 2>/dev/null || true
  fi
  if [ -n "${backend10_pid:-}" ]; then
    kill -TERM "$backend10_pid" >/dev/null 2>&1 || true
    wait "$backend10_pid" 2>/dev/null || true
  fi
  if [ -n "${backend11_pid:-}" ]; then
    kill -TERM "$backend11_pid" >/dev/null 2>&1 || true
    wait "$backend11_pid" 2>/dev/null || true
  fi
  if [ -n "${backend12_pid:-}" ]; then
    kill -TERM "$backend12_pid" >/dev/null 2>&1 || true
    wait "$backend12_pid" 2>/dev/null || true
  fi
  if [ -n "${backend13_pid:-}" ]; then
    kill -TERM "$backend13_pid" >/dev/null 2>&1 || true
    wait "$backend13_pid" 2>/dev/null || true
  fi
  if [ -n "${backend14_pid:-}" ]; then
    kill -TERM "$backend14_pid" >/dev/null 2>&1 || true
    wait "$backend14_pid" 2>/dev/null || true
  fi
  if [ -n "${backend15_pid:-}" ]; then
    kill -TERM "$backend15_pid" >/dev/null 2>&1 || true
    wait "$backend15_pid" 2>/dev/null || true
  fi
  if [ -n "${backend16_pid:-}" ]; then
    kill -TERM "$backend16_pid" >/dev/null 2>&1 || true
    wait "$backend16_pid" 2>/dev/null || true
  fi
  if [ -n "${backend17_pid:-}" ]; then
    kill -TERM "$backend17_pid" >/dev/null 2>&1 || true
    wait "$backend17_pid" 2>/dev/null || true
  fi
  if [ -n "${backend18_pid:-}" ]; then
    kill -TERM "$backend18_pid" >/dev/null 2>&1 || true
    wait "$backend18_pid" 2>/dev/null || true
  fi
  if [ -n "${backend19_pid:-}" ]; then
    kill -TERM "$backend19_pid" >/dev/null 2>&1 || true
    wait "$backend19_pid" 2>/dev/null || true
  fi
  if [ -n "${backend20_pid:-}" ]; then
    kill -TERM "$backend20_pid" >/dev/null 2>&1 || true
    wait "$backend20_pid" 2>/dev/null || true
  fi
  if [ -n "${backend21_pid:-}" ]; then
    kill -TERM "$backend21_pid" >/dev/null 2>&1 || true
    wait "$backend21_pid" 2>/dev/null || true
  fi
  # cycle1431 W-1: same backstop as tests/test-control-plane.sh. Every
  # magnus/backend this script starts carries $web_root in its argv (its
  # root, or a config file under it), so whichever path ends this script
  # -- success, a failed assertion under `set -e`, or a signal -- nothing
  # survives it holding the test port, this tmpdir or any fd inherited
  # from the harness (a serialized `make test` passes its flock(1) lock
  # fd down, and a survivor holding it blocks the next run). A product
  # process that must be killed here is a lifecycle bug, not a test
  # artefact; tests/test-workers-lifecycle.sh is what asserts that.
  local stragglers
  stragglers=$(ps -eo pid=,args= \
                 | root="$web_root" awk 'index($0, ENVIRON["root"]) > 0 { print $1 }')
  if [ -n "$stragglers" ]; then
    kill -TERM $stragglers >/dev/null 2>&1 || true
    sleep 0.3
    stragglers=$(ps -eo pid=,args= \
                   | root="$web_root" awk 'index($0, ENVIRON["root"]) > 0 { print $1 }')
    [ -n "$stragglers" ] && { kill -KILL $stragglers >/dev/null 2>&1 || true; }
  fi
  rm -f "$log"
  rm -rf "$web_root"
}
trap cleanup EXIT

# Reload must reject aliases before truncating the staging input.
(
  cd "$web_root"
  printf 'port = 19080\nroot = %s\n' "$web_root" > expected.conf
  cp expected.conf live.conf
  ln live.conf stage.conf
  for candidate in live.conf stage.conf; do
    if "$magnusctl_bin" reload --socket missing.sock --config live.conf "$candidate" 2>reload.err; then
      exit 1
    fi
    grep -q 'same file' reload.err
    cmp expected.conf live.conf
    cmp expected.conf stage.conf
  done
  unlink live.conf
  unlink stage.conf
  unlink expected.conf
  unlink reload.err
)

"$binary" --version | grep -q 'native C17/epoll'
printf '%s\n' 'magnus static file' >"$web_root/hello.txt"
mkdir -p "$web_root/assets"
printf '%s\n' '<svg>magnus</svg>' >"$web_root/assets/logo.svg"
ln -s /etc/passwd "$web_root/passwd-link"
upstream_port=$((port + 2))
python3 -m http.server "$upstream_port" --bind 127.0.0.1 \
  --directory "$web_root" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$upstream_port/hello.txt" >/dev/null \
    && break
  sleep 1
done
"$binary" --port "$port" --root "$web_root" \
  --upstream "127.0.0.1:$upstream_port" 2>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port/healthz" >/dev/null && break
  sleep 1
done

headers=$(curl --fail --silent --dump-header - --output /dev/null \
  "http://127.0.0.1:$port/")
printf '%s' "$headers" | grep -qi '^Server: Magnus[[:space:]]*$'
printf '%s' "$headers" | grep -qi '^X-Magnus-Engine: native-c17/0.1'
first=$(printf '%s' "$headers" | sed -n 's/^X-Magnus-Request-Id: \([0-9a-f]*\).*/\1/ip')
second=$(curl --fail --silent --dump-header - --output /dev/null \
  "http://127.0.0.1:$port/" | sed -n 's/^X-Magnus-Request-Id: \([0-9a-f]*\).*/\1/ip')
test "${#first}" -eq 32
test "${#second}" -eq 32
test "$first" != "$second"

# Regression test for a missing-TCP_NODELAY bug: without it, each response
# on a reused keep-alive connection sat in Nagle's algorithm waiting on the
# peer's delayed ACK, adding a fixed ~40ms to every request regardless of
# load (Connection: close traffic never showed it, which is what let it
# hide). 20 sequential requests over one reused connection must finish
# nowhere near 20 * 40ms; give a generous 400ms ceiling so this stays
# reliable on a loaded host while still catching the regression, which
# would blow past a full second.
keepalive_urls=()
for _ in $(seq 1 20); do keepalive_urls+=("http://127.0.0.1:$port/hello.txt"); done
keepalive_start=$(date +%s%3N)
curl --fail --silent "${keepalive_urls[@]}" >/dev/null
keepalive_elapsed=$(( $(date +%s%3N) - keepalive_start ))
test "$keepalive_elapsed" -lt 400

test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port/missing")" = 404
test "$(curl --silent --request POST --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port/")" = 405
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'magnus static file'
curl --fail --silent --head "http://127.0.0.1:$port/assets/logo.svg" \
  | grep -qi '^Content-Type: image/svg+xml'
# 400, not the pre-cycle1930 404: a ".." that climbs above the root has
# no canonical meaning at all, so it is now refused as a malformed
# request target at the head of every protocol's dispatch
# (magnus_http_normalize_target(), src/magnus_http.h) rather than
# wandering as far as the static-file resolver and coming back as "no
# such file". See the dedicated path-normalization block near the end of
# this file for the full policy.
test "$(curl --path-as-is --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port/../etc/passwd")" = 400
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port/passwd-link")" = 404
test "$(curl --fail --silent "http://127.0.0.1:$port/proxy/hello.txt")" \
  = 'magnus static file'
curl --fail --silent "http://127.0.0.1:$port/metrics" \
  | grep -Eq '^magnus_connections_active [0-9]+'

# M2: upstream response headers are sanitized -- hop-by-hop headers
# dropped, exactly one Connection header, marker present. This backend's
# response carries a Content-Length and the client (curl, default) wants
# keep-alive, so as of the 1a connection-pool work Connection is
# "keep-alive" here, not the M2-era hardcoded "close" -- see the
# keep-alive/no-Content-Length cases further down for both directions.
proxy_headers=$(curl --fail --silent --dump-header - --output /dev/null \
  "http://127.0.0.1:$port/proxy/hello.txt")
test "$(printf '%s' "$proxy_headers" | grep -ic '^Connection:')" = 1
printf '%s' "$proxy_headers" | grep -qi '^Connection: keep-alive'
printf '%s' "$proxy_headers" | grep -qi '^X-Magnus-Via: magnus-proxy/0.1'

# M2: large body relayed through the bounded proxy buffer across multiple
# recv/flush cycles must be byte-for-byte identical to a direct fetch.
head -c 2000000 /dev/urandom >"$web_root/big.bin"
direct_sha=$(curl --fail --silent "http://127.0.0.1:$upstream_port/big.bin" \
  | sha256sum | cut -d' ' -f1)
proxy_sha=$(curl --fail --silent "http://127.0.0.1:$port/proxy/big.bin" \
  | sha256sum | cut -d' ' -f1)
test "$proxy_sha" = "$direct_sha"

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
grep -q 'magnus: stopped' "$log"
grep -Eq 'access request_id=[0-9a-f]{32} method=GET target=/hello.txt status=200' "$log"

# M2: connect() failure surfaces as a clean 502, not a dropped connection.
port_502=$((port + 3))
upstream_502=$((port + 4))
"$binary" --port "$port_502" --root "$web_root" \
  --upstream "127.0.0.1:$upstream_502" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_502/healthz" >/dev/null && break
  sleep 1
done
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port_502/proxy/hello.txt")" = 502
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# M2: an upstream that accepts but never answers surfaces as 504 once the
# proxy read timeout elapses, instead of hanging the connection forever.
port_504=$((port + 5))
upstream_504=$((port + 6))
python3 -c "
import socket, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', $upstream_504))
s.listen(1)
while True:
    conn, _ = s.accept()
    time.sleep(30)
    conn.close()
" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  python3 -c "import socket; socket.create_connection(('127.0.0.1', $upstream_504), timeout=1).close()" \
    >/dev/null 2>&1 && break
  sleep 1
done
"$binary" --port "$port_504" --root "$web_root" \
  --upstream "127.0.0.1:$upstream_504" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_504/healthz" >/dev/null && break
  sleep 1
done
test "$(curl --silent --max-time 15 --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port_504/proxy/hello.txt")" = 504
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# M3: multi-endpoint cluster -- smooth weighted round-robin (equal weight 1)
# alternates strictly between two live endpoints, so two requests are enough
# to prove both are actually reachable through the cluster, not just the
# first one configured.
mkdir -p "$web_root/cluster-a" "$web_root/cluster-b"
printf '%s\n' 'endpoint-a' >"$web_root/cluster-a/id.txt"
printf '%s\n' 'endpoint-b' >"$web_root/cluster-b/id.txt"
upstream_a=$((port + 7))
upstream_b=$((port + 8))
python3 -m http.server "$upstream_a" --bind 127.0.0.1 \
  --directory "$web_root/cluster-a" >/dev/null 2>&1 &
backend_pid=$!
python3 -m http.server "$upstream_b" --bind 127.0.0.1 \
  --directory "$web_root/cluster-b" >/dev/null 2>&1 &
backend2_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$upstream_a/id.txt" >/dev/null \
    && curl --fail --silent "http://127.0.0.1:$upstream_b/id.txt" >/dev/null \
    && break
  sleep 1
done
port_cluster=$((port + 9))
"$binary" --port "$port_cluster" --root "$web_root/cluster-a" \
  --upstream "127.0.0.1:$upstream_a" --upstream "127.0.0.1:$upstream_b" \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_cluster/healthz" >/dev/null && break
  sleep 1
done
curl --fail --silent "http://127.0.0.1:$port_cluster/metrics" \
  | grep -Eq '^magnus_upstream_endpoints_total 2$'
first_endpoint=$(curl --fail --silent "http://127.0.0.1:$port_cluster/proxy/id.txt")
second_endpoint=$(curl --fail --silent "http://127.0.0.1:$port_cluster/proxy/id.txt")
test "$first_endpoint" != "$second_endpoint"
case "$first_endpoint" in endpoint-a|endpoint-b) : ;; *) exit 1 ;; esac
case "$second_endpoint" in endpoint-a|endpoint-b) : ;; *) exit 1 ;; esac
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# M3: retry budget -- the first endpoint refuses every connection, so a
# request must transparently retry against the second (live) endpoint and
# still complete successfully instead of surfacing 502.
port_retry=$((port + 10))
dead_upstream=$((port + 11))
"$binary" --port "$port_retry" --root "$web_root/cluster-a" \
  --upstream "127.0.0.1:$dead_upstream" --upstream "127.0.0.1:$upstream_a" \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_retry/healthz" >/dev/null && break
  sleep 1
done
retried_ok=0
for attempt in 1 2 3 4; do
  code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    "http://127.0.0.1:$port_retry/proxy/id.txt")
  test "$code" = 200 && retried_ok=$((retried_ok + 1))
done
test "$retried_ok" -ge 1
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
kill -TERM "$backend2_pid"
wait "$backend2_pid" 2>/dev/null || true
backend2_pid=

# M3: active health check finds a dead endpoint, and recovers it, purely in
# the background -- no proxy traffic is sent at all during this block, so
# only the periodic probe (independent of live requests) can move the
# metric.
port_health=$((port + 12))
probe_upstream=$((port + 13))
"$binary" --port "$port_health" --root "$web_root/cluster-a" \
  --upstream "127.0.0.1:$probe_upstream" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_health/healthz" >/dev/null && break
  sleep 1
done
# three consecutive failed probes (~5s apart, failure_threshold=3) are
# needed before the shared passive/active health state flips unhealthy --
# give it comfortable margin over the ~11-15s that takes.
unhealthy_seen=0
for attempt in $(seq 1 18); do
  sleep 1
  if curl --fail --silent "http://127.0.0.1:$port_health/metrics" \
      | grep -Eq '^magnus_upstream_endpoints_healthy 0$'; then
    unhealthy_seen=1
    break
  fi
done
test "$unhealthy_seen" = 1

python3 -m http.server "$probe_upstream" --bind 127.0.0.1 \
  --directory "$web_root/cluster-a" >/dev/null 2>&1 &
backend_pid=$!
recovered=0
for attempt in $(seq 1 10); do
  sleep 1
  if curl --fail --silent "http://127.0.0.1:$port_health/metrics" \
      | grep -Eq '^magnus_upstream_endpoints_healthy 1$'; then
    recovered=1
    break
  fi
done
test "$recovered" = 1
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# M4: cookie-based session affinity -- a client with no MAGNUS_AFFINITY
# cookie gets round-robined and issued one; presenting that cookie back
# keeps every subsequent request on the same endpoint.
python3 -m http.server "$upstream_a" --bind 127.0.0.1 \
  --directory "$web_root/cluster-a" >/dev/null 2>&1 &
backend_pid=$!
python3 -m http.server "$upstream_b" --bind 127.0.0.1 \
  --directory "$web_root/cluster-b" >/dev/null 2>&1 &
backend2_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$upstream_a/id.txt" >/dev/null \
    && curl --fail --silent "http://127.0.0.1:$upstream_b/id.txt" >/dev/null \
    && break
  sleep 1
done
port_affinity=$((port + 14))
"$binary" --port "$port_affinity" --root "$web_root/cluster-a" \
  --upstream "127.0.0.1:$upstream_a" --upstream "127.0.0.1:$upstream_b" \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_affinity/healthz" >/dev/null \
    && break
  sleep 1
done

jar=$(mktemp)
sticky_endpoint=$(curl --fail --silent --cookie-jar "$jar" \
  "http://127.0.0.1:$port_affinity/proxy/id.txt")
grep -qi 'MAGNUS_AFFINITY' "$jar"
for attempt in 1 2 3; do
  test "$(curl --fail --silent --cookie "$jar" \
    "http://127.0.0.1:$port_affinity/proxy/id.txt")" = "$sticky_endpoint"
done

# M4: affinity + circuit breaker together -- once the sticky endpoint's
# backend is gone, the very same cookie must fail over to the surviving
# endpoint (via the connect-stage retry budget) instead of the request
# failing, and the response must issue a refreshed cookie for it.
if [ "$sticky_endpoint" = "endpoint-a" ]; then
  kill -TERM "$backend_pid"
  wait "$backend_pid" 2>/dev/null || true
  backend_pid=
  expect_after=endpoint-b
else
  kill -TERM "$backend2_pid"
  wait "$backend2_pid" 2>/dev/null || true
  backend2_pid=
  expect_after=endpoint-a
fi
failover_body_file=$(mktemp)
failover_headers=$(curl --fail --silent --cookie "$jar" --dump-header - \
  --output "$failover_body_file" \
  "http://127.0.0.1:$port_affinity/proxy/id.txt")
test "$(cat "$failover_body_file")" = "$expect_after"
printf '%s' "$failover_headers" | grep -qi '^Set-Cookie: MAGNUS_AFFINITY='
rm -f "$failover_body_file" "$jar"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
if [ -n "${backend_pid:-}" ]; then
  kill -TERM "$backend_pid"
  wait "$backend_pid" 2>/dev/null || true
  backend_pid=
fi
if [ -n "${backend2_pid:-}" ]; then
  kill -TERM "$backend2_pid"
  wait "$backend2_pid" 2>/dev/null || true
  backend2_pid=
fi

# --- Deterministic ingress-rate-limit probes --------------------------
# Shared by the M4 HTTP/1.1 block just below and by the HTTP/2
# operational parity block further down, which deliberately drive the
# identical --rate-limit 0.5:2 shape so that a protocol divergence shows
# up as a divergence from one established baseline.
#
# The product's bucket is fed a CLOCK_MONOTONIC *second*
# (magnus_rate_check() in src/magnus.c hands magnus_rate_allow() in
# src/magnus_policy.c a `now` of whole seconds), so it refills in
# one-second steps of `rate` tokens rather than smoothly: at 0.5:2 every
# monotonic second boundary that falls inside a burst credits 0.5 of a
# token back. One boundary is harmless -- 0.5 < 1, so the third request
# of a burst-of-2 is still refused -- but two hand a whole token back and
# turn the expected 429 into a 200. Two boundaries need a window that
# spans a full second, which is exactly what a loaded host does to a
# burst issued as three separate curl spawns (the h2 block paid a fresh
# TLS handshake per spawn on top, and its cross-protocol check sat five
# spawns past the burst). cycle0431 reproduced both blocks as a hard
# failure by stalling every curl spawn: 0.9 s/spawn failed M4 10/10 at
# `test 200 = 429`, and 0.3 s/spawn failed the h2 block 3/5 at its
# HTTP/1.1 cross-protocol 429.
#
# Nothing below relaxes an assertion. Instead:
#   1. magnus_rl_second_edge() parks until just past a monotonic second
#      boundary, so a burst starts with a nearly full second of
#      boundary-free budget (two boundaries now need a ~2 s window),
#   2. each burst is handed to curl as ONE invocation -- several URLs in
#      one transfer set, and `--next` where a request needs different
#      options (a different protocol, or a body to keep) -- so the whole
#      sequence goes out back-to-back from a single process (~10 ms,
#      versus ~200 ms of per-spawn process and handshake setup, and
#      versus a host stall that can land between two spawns), and every
#      status code of the sequence is compared in a single assertion
#      instead of one at a time, and
#   3. magnus_rl_probe() brackets the burst with the same integer
#      monotonic seconds the server itself reads, and only treats a
#      MISMATCH as a failure when at most one boundary fell inside that
#      window -- the regime in which the expected sequence is mandatory.
#      A window that really was stretched across two boundaries is not
#      evidence either way, so it is retried from a refilled bucket, and
#      a run that never gets a usable window fails rather than passing.
# A match is always accepted immediately: boundaries only ever *add*
# tokens, so a stretched window can turn an expected 429 into a 200 but
# can never manufacture one -- the retry can excuse a stalled host, never
# a server that stopped rate limiting.

# Parks until just past the next CLOCK_MONOTONIC second boundary and
# prints the integer second it landed in -- the same value
# magnus_steady_seconds() would hand the bucket at that instant.
magnus_rl_second_edge() {
  python3 -c '
import time
now = time.clock_gettime(time.CLOCK_MONOTONIC)
time.sleep(1.008 - (now % 1.0))
print(int(time.clock_gettime(time.CLOCK_MONOTONIC)))
'
}

magnus_rl_steady_second() {
  python3 -c 'import time; print(int(time.clock_gettime(time.CLOCK_MONOTONIC)))'
}

# magnus_rl_probe <burst-function> <expected-status-sequence>
magnus_rl_probe() {
  local burst=$1 expected=$2
  local attempt codes first_second last_second crossed
  for attempt in 1 2 3 4 5; do
    first_second=$(magnus_rl_second_edge)
    codes=$("$burst")
    last_second=$(magnus_rl_steady_second)
    [ "$codes" = "$expected" ] && return 0
    crossed=$((last_second - first_second))
    if [ "$crossed" -le 1 ]; then
      printf '%s: expected [%s], got [%s] across %d second boundaries\n' \
        "$burst" "$expected" "$codes" "$crossed" >&2
      return 1
    fi
    printf '%s: window crossed %d second boundaries, inconclusive; retry\n' \
      "$burst" "$crossed" >&2
    # A burst of 2 tokens at 0.5/s needs 4 s to refill from empty; 5 s
    # puts the next attempt back at a known-full bucket.
    sleep 5
  done
  printf '%s: no boundary-free window in 5 attempts\n' "$burst" >&2
  return 1
}
# --- end rate-limit probes ---

# M4: per-client-IP ingress rate limiting -- a burst above the configured
# rate is rejected with 429 and recovers once tokens refill.
port_rl=$((port + 15))
"$binary" --port "$port_rl" --root "$web_root" --rate-limit 0.5:2 \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_rl/healthz" >/dev/null && break
  sleep 1
done
# /healthz is exempt from rate limiting, so the full burst of 2 is still
# available: the first two requests succeed and the third is rejected --
# and /healthz and /metrics keep answering mid-exhaustion, because the
# exemption is decided before the bucket is consulted. One curl spawn,
# five URLs, one connection: see the probe helpers above.
rl_burst() {
  curl --silent --write-out '' \
    --output "$web_root/rl-before" "http://127.0.0.1:$port_rl/metrics" \
    --next --silent --write-out '%{http_code};' \
    --output /dev/null "http://127.0.0.1:$port_rl/hello.txt" \
    --output /dev/null "http://127.0.0.1:$port_rl/hello.txt" \
    --output /dev/null "http://127.0.0.1:$port_rl/hello.txt" \
    --output /dev/null "http://127.0.0.1:$port_rl/healthz" \
    --output /dev/null "http://127.0.0.1:$port_rl/metrics"
}
magnus_rl_probe rl_burst '200;200;429;200;200;'
# Exactly one request of that burst was refused and the counter saw it
# -- stronger than "some request has ever been refused", and it pins the
# two exempt endpoints in the same window as not having cost a token.
rl_metrics=$(curl --fail --silent "http://127.0.0.1:$port_rl/metrics")
printf '%s\n' "$rl_metrics" \
  | grep -Eq '^magnus_rate_limited_total [1-9][0-9]*$'
rl_limited=$(printf '%s\n' "$rl_metrics" \
  | sed -n 's/^magnus_rate_limited_total //p')
test "$rl_limited" = "$(( $(sed -n 's/^magnus_rate_limited_total //p' \
  "$web_root/rl-before") + 1 ))"
rm -f "$web_root/rl-before"
sleep 3
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port_rl/hello.txt")" = 200
# ...and that recovery really was a refill, not a reset of the counter
# or a request that was quietly refused and served from somewhere else.
test "$(curl --fail --silent "http://127.0.0.1:$port_rl/metrics" \
  | sed -n 's/^magnus_rate_limited_total //p')" = "$rl_limited"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# M6: admin channel isolation -- /metrics is withdrawn from the main (TCP)
# listener once --admin-socket is configured, but /healthz stays; the
# Unix socket serves /metrics (with the latency histogram) but rejects
# anything else, and is created with owner-only permissions.
port_admin=$((port + 16))
admin_socket="$web_root/admin.sock"
"$binary" --port "$port_admin" --root "$web_root" \
  --admin-socket "$admin_socket" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_admin/healthz" >/dev/null \
    && break
  sleep 1
done
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port_admin/metrics")" = 404
test "$(curl --fail --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port_admin/healthz")" = 200
test "$(curl --unix-socket "$admin_socket" --silent --output /dev/null \
  --write-out '%{http_code}' http://localhost/metrics)" = 200
curl --unix-socket "$admin_socket" --fail --silent http://localhost/metrics \
  | grep -q '^magnus_request_duration_milliseconds_bucket{le="1"}'
test "$(curl --unix-socket "$admin_socket" --silent --output /dev/null \
  --write-out '%{http_code}' http://localhost/hello.txt)" = 404
stat -c '%a' "$admin_socket" | grep -q '^700$'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# M6: access log off and 1-in-N sampling.
port_noaccess=$((port + 17))
"$binary" --port "$port_noaccess" --root "$web_root" --access-log off \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_noaccess/healthz" >/dev/null \
    && break
  sleep 1
done
before_lines=$(wc -l < "$log")
curl --fail --silent -o /dev/null "http://127.0.0.1:$port_noaccess/hello.txt"
curl --fail --silent -o /dev/null "http://127.0.0.1:$port_noaccess/hello.txt"
sleep 2
after_lines=$(wc -l < "$log")
test "$before_lines" = "$after_lines"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

port_sample=$((port + 18))
sample_log=$(mktemp)
"$binary" --port "$port_sample" --root "$web_root" --access-log-sample 3 \
  2>"$sample_log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_sample/healthz" >/dev/null \
    && break
  sleep 1
done
for attempt in 1 2 3 4 5 6; do
  curl --fail --silent -o /dev/null "http://127.0.0.1:$port_sample/hello.txt"
done
sleep 2
test "$(grep -c '^access ' "$sample_log")" = 2
rm -f "$sample_log"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Roadmap 6a-3: the same slowloris principle as M6 below, but for the
# body-reading phase instead of the header phase -- a "slow POST"/RUDY
# attack. header_deadline's own guard explicitly stops applying the
# instant headers finish (header_phase goes false from then on -- it was
# request_started_ms, which never returned to 0, until cycle 2040's own
# vulnerability 1-5 fix), which
# is exactly when body-reading starts, so a client that sends complete
# headers quickly and then trickles the body one byte at a time,
# staying under MAGNUS_IDLE_SECONDS between each byte, was previously
# bounded by nothing at all. A real bug this codebase found and fixed
# during Phase 6's own cross-cutting audit -- see CHANGELOG.md 1.62.0.
port_slowbody=$((port + 135))
"$binary" --port "$port_slowbody" --root "$web_root" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_slowbody/healthz" >/dev/null \
    && break
  sleep 1
done
slowbody_start=$(date +%s)
python3 -c "
import socket, time

s = socket.create_connection(('127.0.0.1', $port_slowbody), timeout=45)
s.sendall(b'POST /hello.txt HTTP/1.1\r\nHost: a\r\nContent-Length: 20\r\n'
          b'Connection: keep-alive\r\n\r\n')
sent = 0
closed_at = None
start = time.time()
try:
    for _ in range(6):
        time.sleep(8)
        s.sendall(b'x')
        sent += 1
except (BrokenPipeError, ConnectionResetError, OSError):
    closed_at = time.time() - start
print('sent=%d closed_at=%s' % (sent, closed_at))
"  > "$web_root/slowbody-response.txt" 2>&1 || true
cat "$web_root/slowbody-response.txt"
slowbody_elapsed=$(( $(date +%s) - slowbody_start ))
# Must have been cut off well before all 6 trickled bytes (48s of
# steady, sub-idle-timeout trickling) went out -- MAGNUS_BODY_TIMEOUT_
# SECONDS (30s, fixed from when body-reading started) is what ends it,
# not idle expiry (which this trickle pattern is deliberately designed
# to never trip) and not simply the test's own 48s loop finishing.
grep -q '^sent=[0-5] ' "$web_root/slowbody-response.txt"
test "$slowbody_elapsed" -lt 48
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# M6: slowloris -- a client that trickles request bytes one at a time,
# never idling long enough to trip MAGNUS_IDLE_SECONDS, must still be cut
# off by the header-phase deadline instead of holding the connection (and
# its fd) open indefinitely.
port_slow=$((port + 19))
"$binary" --port "$port_slow" --root "$web_root" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_slow/healthz" >/dev/null \
    && break
  sleep 1
done
slowloris_start=$(date +%s)
python3 -c "
import socket, time
s = socket.create_connection(('127.0.0.1', $port_slow), timeout=15)
line = b'GET /hello.txt HTTP/1.1\r\n'
for byte in line:
    s.send(bytes([byte]))
    time.sleep(0.3)
try:
    s.settimeout(15)
    remaining = s.recv(4096)
except socket.timeout:
    remaining = b''
s.close()
import sys
sys.stdout.write(remaining.decode('latin1'))
" > "$web_root/slowloris-response.txt" 2>&1 || true
slowloris_elapsed=$(( $(date +%s) - slowloris_start ))
# the connection must have been closed (headers never completed) well
# under the 30s idle timeout, proving the header-phase deadline -- not
# idle expiry -- is what ended it.
test "$slowloris_elapsed" -lt 20
test ! -s "$web_root/slowloris-response.txt"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# M6: malformed request handling -- raw garbage bytes over the wire (never
# something curl itself would ever construct) must not crash the server,
# and it must keep serving legitimate requests afterward.
port_malformed=$((port + 20))
"$binary" --port "$port_malformed" --root "$web_root" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_malformed/healthz" >/dev/null \
    && break
  sleep 1
done
python3 -c "
import socket
payloads = [
    bytes(range(256)) * 4,
    b'GET ' + b'A' * 5000 + b' HTTP/1.1\r\n\r\n',
    b'GET / HTTP/9.9\r\n\r\n',
    b'\r\n\r\n\r\n\r\n',
    b'not even close to http',
    b'GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n',
    b'G\x00T / HTTP/1.1\r\nHost: a\r\n\r\n',
]
for payload in payloads:
    s = socket.create_connection(('127.0.0.1', $port_malformed), timeout=5)
    s.sendall(payload)
    try:
        s.settimeout(2)
        s.recv(4096)
    except socket.timeout:
        pass
    s.close()
print('sent', len(payloads), 'malformed payloads')
"
test "$(curl --fail --silent "http://127.0.0.1:$port_malformed/healthz")" \
  = 'magnus: ok'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
grep -q 'magnus: stopped' "$log"

# M6: fd exhaustion -- under a tight per-process fd limit, magnus must
# keep running (not crash) and recover once connections close, even
# though it cannot accept everything while the limit is being hit.
#
# Roadmap 6a-4 also extended this block to prove the accept()-EMFILE fix
# itself, not just eventual recovery: hold the fd-pressure window open
# for several real seconds (instead of closing every socket immediately)
# and sample magnus's own CPU time (from /proc/$pid/stat, utime+stime,
# in clock ticks) at the start and end of that window. Before the fix,
# accept4() failing EMFILE/ENFILE with the listener still readable
# (level-triggered, and its own backlog still holding unaccepted
# connections) span a tight loop pinning one core at ~100% for as long as
# the pressure lasted -- which this same test's own prior form (close
# every socket within the same python3 call, no window to sample) could
# not have caught, since a busy loop still "recovers" once the pressure
# ends, exactly like a correctly idle process would. A generous
# clock_ticks_per_sec threshold (half a second of CPU time over the
# multi-second hold window) comfortably separates "genuinely idle in
# epoll_wait()" from "spinning" without being sensitive to ordinary
# CI scheduling noise.
port_fdlimit=$((port + 21))
(
  ulimit -n 40
  exec "$binary" --port "$port_fdlimit" --root "$web_root"
) 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_fdlimit/healthz" >/dev/null \
    && break
  sleep 1
done
python3 -c "
import socket, subprocess, time

def cpu_ticks(pid):
    with open('/proc/%d/stat' % pid) as f:
        fields = f.read().split(')')[-1].split()
    # After the ')' that closes the (comm) field, utime is field 12 and
    # stime is field 13 in the space-separated remainder (1-indexed from
    # 'state' as field 1) -- see proc(5).
    return int(fields[11]) + int(fields[12])

clk_tck = int(subprocess.check_output(['getconf', 'CLK_TCK']))
socks = []
try:
    for _ in range(80):
        s = socket.create_connection(('127.0.0.1', $port_fdlimit), timeout=2)
        socks.append(s)
except OSError:
    pass
print('opened', len(socks), 'connections under fd pressure')
before = cpu_ticks($server_pid)
time.sleep(3)
after = cpu_ticks($server_pid)
for s in socks:
    s.close()
spent = after - before
print('cpu ticks spent while held open:', spent, '(clk_tck=%d)' % clk_tck)
if spent > clk_tck // 2:
    raise SystemExit(
        'accept() EMFILE busy-loop suspected: %d ticks (%.2fs of CPU) '
        'spent over a 3s idle-pressure window' % (spent, spent / clk_tck))
"
sleep 1
test "$(curl --fail --silent "http://127.0.0.1:$port_fdlimit/healthz")" \
  = 'magnus: ok'
grep -q 'pausing new connections' "$log"
grep -q 'resuming accept' "$log"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

tls_port=$((port + 1))
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$web_root/server.key" -out "$web_root/server.crt" >/dev/null 2>&1
"$binary" --port "$tls_port" --root "$web_root" \
  --tls-cert "$web_root/server.crt" --tls-key "$web_root/server.key" \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --tlsv1.3 --insecure --fail --silent \
    "https://127.0.0.1:$tls_port/healthz" >/dev/null && break
  sleep 1
done
test "$(curl --tls-max 1.2 --tlsv1.2 --insecure --fail --silent \
  "https://127.0.0.1:$tls_port/hello.txt")" = 'magnus static file'
if curl --tls-max 1.1 --insecure --silent \
  "https://127.0.0.1:$tls_port/healthz" >/dev/null 2>&1; then
  exit 1
fi
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Request bodies through the proxy: /proxy/* must relay any method (not
# just GET/HEAD) and forward the client's body to the upstream intact,
# while every other route stays GET/HEAD-only exactly as before. A plain
# http.server backend 501s on POST/PUT, which is only useful for proving a
# method got relayed at all -- a tiny echo backend is needed to also prove
# the body bytes themselves arrived correctly.
port_body=$((port + 22))
upstream_echo=$((port + 23))
python3 -c "
import http.server

class Handler(http.server.BaseHTTPRequestHandler):
    def _handle(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length) if length else b''
        payload = ('method=' + self.command + ' path=' + self.path
                   + ' len=' + str(len(body)) + ' body='
                   + body.decode('utf-8', 'replace')).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle
    def log_message(self, *a): pass

http.server.HTTPServer(('127.0.0.1', $upstream_echo), Handler).serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$upstream_echo/ping" >/dev/null && break
  sleep 1
done
"$binary" --port "$port_body" --root "$web_root" \
  --upstream "127.0.0.1:$upstream_echo" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_body/healthz" >/dev/null && break
  sleep 1
done

test "$(curl --fail --silent --request POST --data 'hello=world' \
  "http://127.0.0.1:$port_body/proxy/echo")" \
  = 'method=POST path=/echo len=11 body=hello=world'
test "$(curl --fail --silent --request PUT --data '{"a":1}' \
  "http://127.0.0.1:$port_body/proxy/thing/1")" \
  = 'method=PUT path=/thing/1 len=7 body={"a":1}'
test "$(curl --fail --silent --request DELETE \
  "http://127.0.0.1:$port_body/proxy/thing/1")" \
  = 'method=DELETE path=/thing/1 len=0 body='

# A body split across many reads (larger than one TCP segment/the header
# buffer) must still arrive byte-for-byte intact. The echoed response is
# "<prefix>body=<the body verbatim>" and the body itself is multi-line
# (base64-wrapped), so extraction has to be byte-offset based (tail -c),
# not sed/grep, which only ever match within a single line.
head -c 500000 /dev/urandom | base64 >"$web_root/large_body.txt"
large_len=$(wc -c <"$web_root/large_body.txt")
large_sha=$(sha256sum "$web_root/large_body.txt" | cut -d' ' -f1)
echo_prefix="method=POST path=/big len=$large_len body="
prefix_len=$(printf '%s' "$echo_prefix" | wc -c)
relayed_sha=$(curl --fail --silent --request POST \
  --data-binary "@$web_root/large_body.txt" \
  "http://127.0.0.1:$port_body/proxy/big" \
  | tail -c "+$((prefix_len + 1))" | sha256sum | cut -d' ' -f1)
test "$relayed_sha" = "$large_sha"

# A body over the 1MiB cap is rejected before it is ever forwarded.
head -c 1500000 /dev/urandom | base64 >"$web_root/huge_body.txt"
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --request POST --data-binary "@$web_root/huge_body.txt" \
  "http://127.0.0.1:$port_body/proxy/huge")" = 413

# cycle2231 RT-132: a chunked request body is de-framed and relayed with a
# Content-Length recomputed from the decoded bytes. This assertion read
# `= 400` until RT-132 -- every Transfer-Encoding was refused outright, this
# one included, which is the defect RT-132 fixes. curl frames the body as
# chunked on its own here (that is what the header makes it do), so the
# echoed `len=`/`body=` is the proof the de-framer handed the upstream the
# exact content with the right length.
test "$(curl --fail --silent --request POST \
  --header 'Transfer-Encoding: chunked' --data hello \
  "http://127.0.0.1:$port_body/proxy/chunked")" \
  = 'method=POST path=/chunked len=5 body=hello'

# ...and a chunked body split well past one TCP segment arrives intact too,
# since the de-framer has to reassemble content across reads rather than
# across one buffer (the Content-Length path above never had to).
chunked_sha=$(curl --fail --silent --request POST \
  --header 'Transfer-Encoding: chunked' \
  --data-binary "@$web_root/large_body.txt" \
  "http://127.0.0.1:$port_body/proxy/big" \
  | tail -c "+$((prefix_len + 1))" | sha256sum | cut -d' ' -f1)
test "$chunked_sha" = "$large_sha"

# The coding is the only one accepted, and the framing headers may not be
# combined: every other spelling stays the 400 the blanket refusal gave.
for te_case in 'identity' 'gzip' 'gzip, chunked' 'chunked, chunked' 'chunked '; do
  test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
    --request POST --header "Transfer-Encoding: $te_case" --data hello \
    "http://127.0.0.1:$port_body/proxy/chunked")" = 400
done
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --request POST --header 'Transfer-Encoding: chunked' \
  --header 'Content-Length: 5' --data hello \
  "http://127.0.0.1:$port_body/proxy/chunked")" = 400

# A chunked body over the 1MiB cap is 413, exactly as a declared one is --
# the ceiling a chunked body has no header to announce.
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --request POST --header 'Transfer-Encoding: chunked' \
  --data-binary "@$web_root/huge_body.txt" \
  "http://127.0.0.1:$port_body/proxy/huge")" = 413

# Everything that is not /proxy/* is still GET/HEAD-only.
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --request POST --data 'x=1' "http://127.0.0.1:$port_body/hello.txt")" = 405

# Multiple body-bearing requests, plus a bodyless one, chained over one
# reused connection must each be framed correctly -- no request's body
# bleeding into the next request's headers.
chained=$(curl --fail --silent \
  --request POST --data 'first=1' "http://127.0.0.1:$port_body/proxy/a" \
  --next \
  --request POST --data 'second=22' "http://127.0.0.1:$port_body/proxy/b" \
  --next \
  "http://127.0.0.1:$port_body/proxy/c" \
  --next \
  --request POST --data 'fourth=4444' "http://127.0.0.1:$port_body/proxy/d")
test "$chained" = 'method=POST path=/a len=7 body=first=1method=POST path=/b len=9 body=second=22method=GET path=/c len=0 body=method=POST path=/d len=11 body=fourth=4444'

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# Upstream connection pool (1a): a backend that reports which specific
# TCP connection (by identity, assigned once per accept) each request
# arrived on, fronted by a Content-Length-only response so both legs
# qualify for reuse. Deliberately *not* a running "connections accepted so
# far" counter compared for equality across requests -- magnus's own
# active health checker (independent of anything under test here) opens
# its own periodic probe connections to this same backend in the
# background, which would otherwise intermix with and inflate any such
# counter. Comparing *which* id a request landed on, rather than counting
# how many accepts happened in between, is immune to that: a health probe
# consumes an id that simply never appears in any of these responses.
port_pool=$((port + 24))
upstream_pool=$((port + 25))
python3 -c "
import http.server, threading

lock = threading.Lock()
next_id = [0]

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def setup(self):
        super().setup()
        with lock:
            next_id[0] += 1
            self.conn_id = next_id[0]
    def do_GET(self):
        chdr = self.headers.get('Connection', '?')
        payload = ('id=' + str(self.conn_id) + ';chdr=' + chdr).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *a): pass

http.server.ThreadingHTTPServer(('127.0.0.1', $upstream_pool), Handler).serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
sleep 1
# --config, not plain flags: SIGHUP reload is a documented no-op in plain
# --port/--root/... mode (nothing to reload from), and the pool-flush
# check below needs a reload that actually happens.
pool_config="$web_root/pool.conf"
printf 'port = %s\nroot = %s\nupstream = 127.0.0.1:%s:1\n' \
  "$port_pool" "$web_root" "$upstream_pool" > "$pool_config"
"$binary" --config "$pool_config" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_pool/healthz" >/dev/null && break
  sleep 1
done

# Content-Length known, client wants keep-alive (curl's default) -> both
# legs get to stay open, matching magnus_proxy_response_info_t's contract.
# This is also the pool's first real request, establishing the baseline
# connection id.
headers=$(curl --fail --silent --dump-header - --output /dev/null \
  "http://127.0.0.1:$port_pool/proxy/x")
printf '%s' "$headers" | grep -qi '^Connection: keep-alive'
baseline=$(curl --fail --silent "http://127.0.0.1:$port_pool/proxy/x")
baseline_id=$(printf '%s' "$baseline" | grep -o 'id=[0-9]*')

# 10 requests over one reused *client* connection must all land on that
# same pooled upstream connection id.
pooled_ten=$(curl --fail --silent \
  "http://127.0.0.1:$port_pool/proxy/x" "http://127.0.0.1:$port_pool/proxy/x" \
  "http://127.0.0.1:$port_pool/proxy/x" "http://127.0.0.1:$port_pool/proxy/x" \
  "http://127.0.0.1:$port_pool/proxy/x" "http://127.0.0.1:$port_pool/proxy/x" \
  "http://127.0.0.1:$port_pool/proxy/x" "http://127.0.0.1:$port_pool/proxy/x" \
  "http://127.0.0.1:$port_pool/proxy/x" "http://127.0.0.1:$port_pool/proxy/x")
test "$(printf '%s' "$pooled_ten" | grep -o 'id=[0-9]*' | sort -u)" = "$baseline_id"

# A brand-new *client* connection reusing that same pooled *upstream*
# connection id is the actual point of a pool scoped to the endpoint
# rather than to one client connection.
eleventh=$(curl --fail --silent "http://127.0.0.1:$port_pool/proxy/x")
test "$(printf '%s' "$eleventh" | grep -o 'id=[0-9]*')" = "$baseline_id"

# MAGNUS_POOL_MAX_REQUESTS_PER_CONNECTION (100) retires a connection right
# on schedule. 13 requests have gone through the baseline connection so
# far (the two that set `headers`/`baseline`, the 10-batch, and the
# eleventh); 85 more brings it to 98, leaving exactly #99 and #100 to
# capture explicitly before the rollover request.
for _ in $(seq 1 85); do
  curl --fail --silent "http://127.0.0.1:$port_pool/proxy/x" >/dev/null
done

# Connection draining (roadmap 1a's other remaining gap, closed in 2.4.0):
# magnus used to always offer "Connection: keep-alive" to the upstream and
# only passively decline to re-pool a connection once its budget was
# already spent, never telling the backend in advance. #100 is this
# connection's last permitted request -- it must now proactively carry
# "Connection: close" so the backend can tear down immediately instead of
# being surprised by an abrupt close, while #99 (still budget to spare)
# is unaffected and stays "keep-alive".
req99=$(curl --fail --silent "http://127.0.0.1:$port_pool/proxy/x")
req100=$(curl --fail --silent "http://127.0.0.1:$port_pool/proxy/x")
test "$(printf '%s' "$req99" | grep -o 'id=[0-9]*')" = "$baseline_id"
test "$(printf '%s' "$req100" | grep -o 'id=[0-9]*')" = "$baseline_id"
printf '%s' "$req99" | grep -q 'chdr=keep-alive'
printf '%s' "$req100" | grep -q 'chdr=close'

rollover=$(curl --fail --silent "http://127.0.0.1:$port_pool/proxy/x")
rollover_id=$(printf '%s' "$rollover" | grep -o 'id=[0-9]*')
test "$rollover_id" != "$baseline_id"

# A config reload must flush the pool: reused connections are indexed by
# endpoint *position*, and a reload does not guarantee position N is still
# the same backend, even against this identical single-upstream config.
kill -HUP "$server_pid"
sleep 0.5
after_reload=$(curl --fail --silent "http://127.0.0.1:$port_pool/proxy/x")
after_reload_id=$(printf '%s' "$after_reload" | grep -o 'id=[0-9]*')
test "$after_reload_id" != "$baseline_id" && test "$after_reload_id" != "$rollover_id"

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# A backend that dies while its connection sits idle in the pool: the next
# request must recover with a clean 502 (dead connection detected at
# checkout, fresh connect attempted, fails since nothing is listening),
# not hang or crash magnus itself.
port_pooldead=$((port + 26))
upstream_pooldead=$((port + 27))
python3 -m http.server "$upstream_pooldead" --bind 127.0.0.1 \
  --directory "$web_root" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$upstream_pooldead/hello.txt" >/dev/null \
    && break
  sleep 1
done
"$binary" --port "$port_pooldead" --root "$web_root" \
  --upstream "127.0.0.1:$upstream_pooldead" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_pooldead/healthz" >/dev/null && break
  sleep 1
done
test "$(curl --fail --silent "http://127.0.0.1:$port_pooldead/proxy/hello.txt")" \
  = 'magnus static file'
kill -KILL "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
sleep 0.5
test "$(curl --silent --max-time 5 --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port_pooldead/proxy/hello.txt")" = 502
test "$(curl --fail --silent "http://127.0.0.1:$port_pooldead/healthz")" = 'magnus: ok'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Advanced routing (1b): host/path_prefix/header/source_cidr conditions,
# each combined with an action. A route with action=proxy forwards the
# request's *full* path (not the literal-"/proxy"-prefix-stripped one the
# hardcoded /proxy/* dispatch uses -- routes are not anchored to that
# prefix, so there is nothing to strip), a deny match short-circuits to
# 403 ahead of everything else, and neither disturbs a request that
# matches no route at all, including the pre-existing literal /proxy/*
# dispatch.
port_route=$((port + 28))
upstream_route=$((port + 29))
python3 -c "
import http.server
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = ('backend saw path=' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *a): pass
http.server.HTTPServer(('127.0.0.1', $upstream_route), Handler).serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
sleep 1
# action=static root override (roadmap 1b): a route matched under a
# path_prefix serves out of its own root=<dir> instead of the process's
# global --root/`root=` document root -- a *different* file at the same
# request path than the global root's own copy, so a passing test can
# only mean the override is actually taking effect, not just that some
# static file (any file) got served. Like action=proxy, a route's
# path_prefix condition only *gates* the match -- it never strips the
# matched prefix from the path actually resolved (only the literal
# hardcoded "/proxy" shortcut does that), so /alt/hello.txt resolves
# against <root>/alt/hello.txt, not <root>/hello.txt.
route_static_root="$web_root/route-static-root"
mkdir -p "$route_static_root/alt"
printf '%s' 'alt root hello' > "$route_static_root/alt/hello.txt"
route_config="$web_root/route.conf"
cat > "$route_config" <<EOF
port = $port_route
root = $web_root
upstream = 127.0.0.1:$upstream_route:1
route = host=api.internal; path_prefix=/v1; action=proxy
route = header:X-Blocked=1; action=deny
route = source_cidr=127.0.0.0/8; path_prefix=/blocked-by-cidr; action=deny
route = path_prefix=/alt; action=static; root=$route_static_root
EOF
"$binary" --config "$route_config" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_route/healthz" >/dev/null && break
  sleep 1
done

# host+path_prefix match -> proxy, full path forwarded unchanged.
test "$(curl --fail --silent --header 'Host: api.internal' \
  "http://127.0.0.1:$port_route/v1/widgets")" \
  = 'backend saw path=/v1/widgets'

# Same path, non-matching Host -> no route matches, falls through to the
# ordinary (here, 404 -- ordinary static dispatch, no such file) path.
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'Host: other.internal' "http://127.0.0.1:$port_route/v1/widgets")" \
  = 404

# header: condition -> deny short-circuits to 403.
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'X-Blocked: 1' "http://127.0.0.1:$port_route/hello.txt")" = 403
# Without the header, the very same request is unaffected.
test "$(curl --fail --silent "http://127.0.0.1:$port_route/hello.txt")" \
  = 'magnus static file'

# source_cidr matches real loopback traffic (127.0.0.1/8) on the
# path_prefix-gated path -> denied; the same CIDR condition does not fire
# outside that path_prefix, so unrelated requests are unaffected.
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port_route/blocked-by-cidr/x")" = 403
test "$(curl --fail --silent "http://127.0.0.1:$port_route/hello.txt")" \
  = 'magnus static file'

# The pre-existing literal /proxy/* dispatch is completely unaffected by
# any of the above: still strips the "/proxy" prefix before forwarding.
test "$(curl --fail --silent "http://127.0.0.1:$port_route/proxy/x")" \
  = 'backend saw path=/x'

# action=static root= override: /alt/hello.txt resolves against the
# route's own root, not the global one -- same filename, different
# content proves it actually switched document roots rather than just
# happening to find *a* file.
test "$(curl --fail --silent "http://127.0.0.1:$port_route/alt/hello.txt")" \
  = 'alt root hello'
# The global root's own copy is reachable as always, unaffected by the
# route-level override existing at all.
test "$(curl --fail --silent "http://127.0.0.1:$port_route/hello.txt")" \
  = 'magnus static file'
# A file that only exists under the global root (big.bin, created near
# the top of this script), not the alt one, 404s under the /alt prefix --
# the override is a real substitution, not an additional search path
# layered on top of the global root.
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port_route/alt/big.bin")" = 404

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# DNS-resolved upstream (1c): "localhost" instead of a literal IP, in
# both --config mode and plain --upstream CLI-flag mode, actually
# resolves asynchronously and proxies successfully -- not just accepted
# by config parsing. A config reload re-resolves and keeps working. An
# upstream hostname that cannot resolve at all fails proxy attempts
# cleanly (502), not a hang or crash, and does not stop magnus itself
# from staying healthy.
port_dns=$((port + 30))
upstream_dns=$((port + 31))
printf '%s\n' 'dns-resolved backend' >"$web_root/dns-backend.txt"
python3 -m http.server "$upstream_dns" --bind 127.0.0.1 \
  --directory "$web_root" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$upstream_dns/dns-backend.txt" \
    >/dev/null && break
  sleep 1
done
dns_config="$web_root/dns.conf"
cat > "$dns_config" <<EOF
port = $port_dns
root = $web_root
upstream = localhost:$upstream_dns:1
EOF
"$binary" --config "$dns_config" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_dns/healthz" >/dev/null && break
  sleep 1
done
resolved=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  test "$(curl --silent "http://127.0.0.1:$port_dns/proxy/dns-backend.txt")" \
    = 'dns-resolved backend' && resolved=1 && break
  sleep 1
done
test "$resolved" = 1
curl --fail --silent "http://127.0.0.1:$port_dns/metrics" \
  | grep -Eq '^magnus_upstream_healthy\{endpoint="127\.0\.0\.1:'"$upstream_dns"'"\} 1$'

# Reload re-resolves (a fresh cluster after reload starts unresolved
# again -- see magnus_dns_apply_upstreams()) and keeps working.
kill -HUP "$server_pid"
sleep 1
test "$(curl --fail --silent "http://127.0.0.1:$port_dns/proxy/dns-backend.txt")" \
  = 'dns-resolved backend'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# A hostname that cannot resolve at all: proxy attempts fail cleanly, and
# magnus itself is unaffected.
port_dnsbad=$((port + 32))
bad_config="$web_root/dns-bad.conf"
cat > "$bad_config" <<EOF
port = $port_dnsbad
root = $web_root
upstream = this-name-should-not-resolve.invalid:1:1
EOF
"$binary" --config "$bad_config" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_dnsbad/healthz" >/dev/null && break
  sleep 1
done
sleep 1
test "$(curl --silent --max-time 5 --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port_dnsbad/proxy/dns-backend.txt")" = 502
test "$(curl --fail --silent "http://127.0.0.1:$port_dnsbad/healthz")" = 'magnus: ok'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# CLI --upstream also accepts and resolves a hostname, not just --config.
port_dnscli=$((port + 33))
upstream_dnscli=$((port + 34))
python3 -m http.server "$upstream_dnscli" --bind 127.0.0.1 \
  --directory "$web_root" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$upstream_dnscli/dns-backend.txt" \
    >/dev/null && break
  sleep 1
done
"$binary" --port "$port_dnscli" --root "$web_root" \
  --upstream "localhost:$upstream_dnscli:1" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_dnscli/healthz" >/dev/null && break
  sleep 1
done
resolved=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  test "$(curl --silent "http://127.0.0.1:$port_dnscli/proxy/dns-backend.txt")" \
    = 'dns-resolved backend' && resolved=1 && break
  sleep 1
done
test "$resolved" = 1
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# WebSocket (1d): a plain-stdlib (no extra dependency, unlike a real
# WebSocket client library) raw-socket backend and client -- the backend
# computes a real Sec-WebSocket-Accept from the actual request's key and
# then echoes whatever raw bytes arrive after the handshake, so this
# verifies both that the handshake relay is byte-exact in each direction
# (a wrong Accept value would mean magnus corrupted or recomputed
# something it must only relay) and that the post-handshake connection is
# a correct raw bidirectional pipe, including a payload well over one
# relay buffer's worth (MAGNUS_PROXY_BUFFER, 16 KiB) to exercise the
# multi-chunk path, not just a single small echo.
port_ws=$((port + 35))
upstream_ws=$((port + 36))
python3 -c "
import socket, hashlib, base64

GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', $upstream_ws))
srv.listen(5)
while True:
    conn, _ = srv.accept()
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    header_text = data.split(b'\r\n\r\n', 1)[0].decode()
    key = ''
    for line in header_text.split('\r\n')[1:]:
        if line.lower().startswith('sec-websocket-key:'):
            key = line.split(':', 1)[1].strip()
    accept = base64.b64encode(
        hashlib.sha1((key + GUID).encode()).digest()).decode()
    conn.sendall((
        'HTTP/1.1 101 Switching Protocols\r\n'
        'Upgrade: websocket\r\n'
        'Connection: Upgrade\r\n'
        'Sec-WebSocket-Accept: ' + accept + '\r\n'
        '\r\n'
    ).encode())
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            break
        conn.sendall(chunk)
    conn.close()
" >/dev/null 2>&1 &
backend_pid=$!
sleep 1
ws_config="$web_root/ws.conf"
cat > "$ws_config" <<EOF
port = $port_ws
root = $web_root
upstream = 127.0.0.1:$upstream_ws:1
EOF
"$binary" --config "$ws_config" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_ws/healthz" >/dev/null && break
  sleep 1
done

python3 -c "
import socket, base64, os, hashlib

GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
key = base64.b64encode(os.urandom(16)).decode()
req = (
    'GET /proxy/echo HTTP/1.1\r\n'
    'Host: example\r\n'
    'Upgrade: websocket\r\n'
    'Connection: Upgrade\r\n'
    'Sec-WebSocket-Key: ' + key + '\r\n'
    'Sec-WebSocket-Version: 13\r\n'
    '\r\n'
)
s = socket.create_connection(('127.0.0.1', $port_ws), timeout=5)
s.sendall(req.encode())
s.settimeout(5)
resp = b''
while b'\r\n\r\n' not in resp:
    resp += s.recv(4096)
header_text = resp.split(b'\r\n\r\n', 1)[0]
assert header_text.startswith(b'HTTP/1.1 101'), header_text
expected_accept = base64.b64encode(
    hashlib.sha1((key + GUID).encode()).digest()).decode()
assert ('Sec-WebSocket-Accept: ' + expected_accept).encode() in header_text, (
    'Sec-WebSocket-Accept mismatch -- handshake was not relayed byte-exact')

def echo_check(payload, chunk_size):
    s.sendall(payload)
    received = b''
    while len(received) < len(payload):
        chunk = s.recv(chunk_size)
        if not chunk:
            raise AssertionError('connection closed early')
        received += chunk
    assert received == payload, 'echo mismatch for %d-byte payload' % len(payload)

echo_check(os.urandom(1000), 4096)
echo_check(os.urandom(50000), 65536)  # over one MAGNUS_PROXY_BUFFER (16 KiB)
s.close()
print('ws ok')
"

# Non-WebSocket traffic through the very same magnus instance -- proxying
# a WebSocket upgrade must not disturb ordinary proxied requests.
printf '%s\n' 'still ordinary' >"$web_root/still-ordinary.txt"
test "$(curl --fail --silent "http://127.0.0.1:$port_ws/still-ordinary.txt")" \
  = 'still ordinary'

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# HTTP/2 (1e-1): ALPN-negotiated "h2", static files only -- curl is real,
# independent tooling here exactly like the `websockets` PyPI client was
# for 1d, not code that shares any implementation with magnus itself.
# Exercises: ALPN actually lands on h2 (curl reports http_version 2, not
# 1.1), a small file, a file well over one MAGNUS_PROXY_BUFFER-worth
# (exercises the pread()-chunked data-provider path across several
# read-callback invocations, not just a single one), byte-exact bodies,
# HEAD (no body, correct Content-Length still), 404 for a missing file, a
# client that never offers h2 at all still gets ordinary HTTP/1.1 (ALPN is
# additive, not a mode switch on the listener), and that concurrent
# streams multiplexed over one connection all come back correct --
# proving real stream-id bookkeeping, not just "one request at a time
# happens to work".
port_h2=$((port + 37))
h2_web_root="$web_root/h2"
mkdir -p "$h2_web_root"
printf '%s\n' 'magnus h2 static file' >"$h2_web_root/hello.txt"
head -c 50000 /dev/urandom | base64 >"$h2_web_root/large.txt"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$web_root/h2-server.key" -out "$web_root/h2-server.crt" \
  >/dev/null 2>&1
"$binary" --port "$port_h2" --root "$h2_web_root" \
  --tls-cert "$web_root/h2-server.crt" --tls-key "$web_root/h2-server.key" \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2 --insecure --fail --silent \
    "https://127.0.0.1:$port_h2/healthz" >/dev/null && break
  sleep 1
done

version=$(curl --http2 --insecure --silent --output /dev/null \
  --write-out '%{http_version}' "https://127.0.0.1:$port_h2/hello.txt")
test "$version" = '2'
test "$(curl --http2 --insecure --fail --silent \
  "https://127.0.0.1:$port_h2/hello.txt")" = 'magnus h2 static file'
diff <(curl --http2 --insecure --fail --silent \
  "https://127.0.0.1:$port_h2/large.txt") "$h2_web_root/large.txt"

head_status=$(curl --http2 --insecure --silent --output /dev/null \
  --write-out '%{http_code}' --head "https://127.0.0.1:$port_h2/hello.txt")
test "$head_status" = '200'
head_length=$(curl --http2 --insecure --silent --head \
  "https://127.0.0.1:$port_h2/hello.txt" | tr -d '\r' \
  | sed -n 's/^content-length: //ip')
test "$head_length" = '22'

not_found=$(curl --http2 --insecure --silent --output /dev/null \
  --write-out '%{http_code}' "https://127.0.0.1:$port_h2/missing.txt")
test "$not_found" = '404'

# ALPN is additive, not a mode switch: a client that never offers h2 at
# all is served ordinary HTTP/1.1 exactly as before this phase existed.
version_h1=$(curl --http1.1 --insecure --silent --output /dev/null \
  --write-out '%{http_version}' "https://127.0.0.1:$port_h2/hello.txt")
test "$version_h1" = '1.1'

# Real multiplexing: several requests over one h2 connection, all
# correct -- not just one request happening to round-trip. curl only
# honors --output/--write-out for the *first* URL of a multi-URL command
# line unless each subsequent URL is separated with --next, so that is
# used here rather than three bare URLs (which would otherwise dump the
# 2nd/3rd bodies to stdout ahead of their %{http_code} lines).
mapfile -t multi_status < <(curl --http2 --insecure --silent \
  --output /dev/null --write-out '%{http_code}\n' \
  "https://127.0.0.1:$port_h2/hello.txt" \
  --next --http2 --insecure --silent --output /dev/null \
  --write-out '%{http_code}\n' "https://127.0.0.1:$port_h2/large.txt" \
  --next --http2 --insecure --silent --output /dev/null \
  --write-out '%{http_code}\n' "https://127.0.0.1:$port_h2/hello.txt")
test "${#multi_status[@]}" = 3
for status in "${multi_status[@]}"; do test "$status" = '200'; done

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# HTTP/2 proxy dispatch + H2<->H1 upstream translation (1e-2): an h2
# stream matched to a proxy route is relayed to an ordinary HTTP/1.1
# upstream and the response translated back into h2 response headers +
# DATA frames. The backend below is the same connection-identity-
# tracking shape as the 1a pool test above (id assigned once per
# accept()), reused here for the same reason: it lets "did this land on
# the pooled connection" be checked by *which* id came back rather than
# a running accept count, immune to magnus's own background health
# probes hitting the same backend. Exercises: GET and a POST with a body
# (crossing multiple relay-buffer chunks) both proxy correctly and reuse
# one pooled upstream connection across many h2 streams -- including
# genuinely concurrent ones, proving this is real per-stream upstream
# state, not serialized under the hood; HEAD; an action=deny route still
# denies over h2; a request body over MAGNUS_MAX_BODY (1 MiB) still 413s
# instead of hanging or crashing; ordinary (non-proxy) h2 static-file
# serving keeps working on the same connection a proxy route also
# matches on.
port_h2proxy=$((port + 40))
upstream_h2proxy=$((port + 41))
python3 -c "
import http.server, threading, json

lock = threading.Lock()
next_id = [0]

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def setup(self):
        super().setup()
        with lock:
            next_id[0] += 1
            self.conn_id = next_id[0]
    def _handle(self):
        length = int(self.headers.get('Content-Length', '0'))
        body = self.rfile.read(length) if length > 0 else b''
        payload = json.dumps({'method': self.command, 'path': self.path,
            'body_len': len(body), 'conn_id': self.conn_id}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(payload)
    def do_GET(self): self._handle()
    def do_POST(self): self._handle()
    def do_HEAD(self): self._handle()
    def log_message(self, *a): pass

http.server.ThreadingHTTPServer(('127.0.0.1', $upstream_h2proxy), Handler).serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
sleep 1
h2proxy_root="$web_root/h2proxy"
mkdir -p "$h2proxy_root"
printf '%s\n' 'still static' >"$h2proxy_root/still-static.txt"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$web_root/h2proxy-server.key" -out "$web_root/h2proxy-server.crt" \
  >/dev/null 2>&1
h2proxy_config="$web_root/h2proxy.conf"
cat > "$h2proxy_config" <<EOF
port = $port_h2proxy
root = $h2proxy_root
tls_cert = $web_root/h2proxy-server.crt
tls_key = $web_root/h2proxy-server.key
upstream = 127.0.0.1:$upstream_h2proxy:1
route = path_prefix=/blocked; action=deny
route = path_prefix=/api; action=proxy
EOF
"$binary" --config "$h2proxy_config" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2 --insecure --fail --silent \
    "https://127.0.0.1:$port_h2proxy/healthz" >/dev/null && break
  sleep 1
done

get_body=$(curl --http2 --insecure --fail --silent \
  "https://127.0.0.1:$port_h2proxy/api/foo?x=1")
printf '%s' "$get_body" | grep -q '"method": "GET"'
printf '%s' "$get_body" | grep -q '"path": "/api/foo?x=1"'
baseline_conn=$(printf '%s' "$get_body" \
  | sed -n 's/.*"conn_id": \([0-9]*\).*/\1/p')

post_payload=$(head -c 90000 /dev/urandom | base64)
post_payload_length=$(printf '%s' "$post_payload" | wc -c)
post_body=$(curl --http2 --insecure --fail --silent -X POST \
  --data-binary "$post_payload" "https://127.0.0.1:$port_h2proxy/api/echo")
printf '%s' "$post_body" | grep -q '"method": "POST"'
printf '%s' "$post_body" | grep -q "\"body_len\": $post_payload_length"

head_status=$(curl --http2 --insecure --silent --output /dev/null \
  --write-out '%{http_code}' --head "https://127.0.0.1:$port_h2proxy/api/foo")
test "$head_status" = '200'

# 15 genuinely concurrent proxy requests (separate h2 connections, same
# magnus instance/backend): every response must be correct (right path
# echoed back to the right request) -- proving real per-request upstream
# state under concurrency, with no cross-request corruption, rather than
# something that only happens to work one request at a time. Not a pool-
# reuse assertion: genuine concurrency beyond however many idle pooled
# connections exist at that instant legitimately opens fresh ones (pool
# reuse itself is already proven above by the sequential GET/POST/HEAD
# baseline requests all landing on the same conn_id).
mux_dir=$(mktemp -d)
mux_pids=()
for i in $(seq 1 15); do
  curl --http2 --insecure --fail --silent \
    "https://127.0.0.1:$port_h2proxy/api/mux$i" \
    -o "$mux_dir/$i.json" &
  mux_pids+=($!)
done
for pid in "${mux_pids[@]}"; do wait "$pid"; done
for i in $(seq 1 15); do
  grep -q "\"path\": \"/api/mux$i\"" "$mux_dir/$i.json"
done
rm -rf "$mux_dir"

# action=deny still denies over h2.
denied_status=$(curl --http2 --insecure --silent --output /dev/null \
  --write-out '%{http_code}' "https://127.0.0.1:$port_h2proxy/blocked/x")
test "$denied_status" = '403'

# A request body over MAGNUS_MAX_BODY (1 MiB) 413s rather than hanging
# or crashing the connection.
oversized_status=$(head -c 1200000 /dev/urandom | curl --http2 --insecure \
  --silent --output /dev/null --write-out '%{http_code}' -X POST \
  --data-binary @/dev/stdin "https://127.0.0.1:$port_h2proxy/api/big")
test "$oversized_status" = '413'

# Ordinary static-file serving (1e-1) still works on the very same
# connection a proxy route also matches on.
test "$(curl --http2 --insecure --fail --silent \
  "https://127.0.0.1:$port_h2proxy/still-static.txt")" = 'still static'

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# Rapid-Reset-class abuse hardening (1e-3): a raw, stdlib-only (no h2/
# hyperframe pip dependency, matching the 1d WebSocket test's own
# stdlib-first precedent -- curl has no way to emit a bare RST_STREAM or
# skip HPACK, which is exactly what this needs to control directly) h2
# client that hand-encodes just enough of the wire format (the fixed
# connection preface, an empty initial SETTINGS frame, and HPACK's
# plain "literal header field without indexing -- new name"
# representation for a handful of short pseudo-headers, no Huffman or
# dynamic-table indexing needed) to drive real HEADERS/RST_STREAM frames
# at magnus directly. Exercises: a legitimate handful of sequential
# requests is never affected by either cap; a client that opens a
# stream and immediately RST_STREAMs it in a tight loop (the Rapid Reset
# / CVE-2023-44487 shape) gets its connection cut off well before
# reaching MAGNUS_H2_MAX_RESETS_PER_SECOND-many, let alone the full
# attempted count; a client that just opens streams as fast as possible
# (no resets at all) is independently capped by
# MAGNUS_H2_MAX_NEW_STREAMS_PER_SECOND the same way.
port_h2abuse=$((port + 43))
h2abuse_root="$web_root/h2abuse"
mkdir -p "$h2abuse_root"
printf '%s\n' 'h2abuse ok' >"$h2abuse_root/index.html"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$web_root/h2abuse-server.key" -out "$web_root/h2abuse-server.crt" \
  >/dev/null 2>&1
"$binary" --port "$port_h2abuse" --root "$h2abuse_root" \
  --tls-cert "$web_root/h2abuse-server.crt" --tls-key "$web_root/h2abuse-server.key" \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2 --insecure --fail --silent \
    "https://127.0.0.1:$port_h2abuse/healthz" >/dev/null && break
  sleep 1
done

python3 -c "
import socket, ssl, sys, time

HOST = '127.0.0.1'
PORT = $port_h2abuse
PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

def hpack_string(s):
    assert len(s) < 127
    return bytes([len(s)]) + s

def hpack_literal_new_name(name, value):
    return b'\x00' + hpack_string(name) + hpack_string(value)

def build_headers_block(pairs):
    return b''.join(hpack_literal_new_name(k, v) for k, v in pairs)

def frame(frame_type, flags, stream_id, payload=b''):
    length = len(payload)
    header = bytes([(length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff,
        frame_type, flags]) + stream_id.to_bytes(4, 'big')
    return header + payload

PAIRS = [(b':method', b'GET'), (b':path', b'/index.html'),
    (b':scheme', b'https'), (b':authority', b'localhost')]

def headers_frame(stream_id, end_stream):
    flags = 0x04 | (0x01 if end_stream else 0)
    return frame(0x1, flags, stream_id, build_headers_block(PAIRS))

def rst_stream_frame(stream_id):
    return frame(0x3, 0, stream_id, (8).to_bytes(4, 'big'))  # CANCEL

def connect():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # TLS verification ON by default: fixture CA via
    # MAGNUS_TEST_CA_FILE; unverified only on explicit
    # MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
    if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
        ctx.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
    else:
        ctx.load_default_certs()
    ctx.set_alpn_protocols(['h2'])
    raw = socket.create_connection((HOST, PORT), timeout=5)
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
    tls = ctx.wrap_socket(raw, server_hostname='localhost')
    assert tls.selected_alpn_protocol() == 'h2'
    tls.sendall(PREFACE + frame(0x4, 0, 0, b''))  # preface + empty SETTINGS
    return tls

def probe_alive(tls):
    # Drain any responses buffered before the server's cutoff; only a
    # timeout with no EOF/reset means the connection stayed alive.
    deadline = time.monotonic() + 2.0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return True
        tls.settimeout(remaining)
        try:
            chunk = tls.recv(4096)
            if chunk == b'':
                return False
        except socket.timeout:
            return True
        except OSError:
            return False

def run(mode, count):
    tls = connect()
    stream_id = 1
    sent = 0
    died = False
    for _ in range(count):
        try:
            if mode == 'reset':
                tls.sendall(headers_frame(stream_id, False))
                tls.sendall(rst_stream_frame(stream_id))
            else:
                tls.sendall(headers_frame(stream_id, True))
            sent += 1
            stream_id += 2
        except OSError:
            died = True
            break
    if not died:
        died = not probe_alive(tls)
    tls.close()
    return died, sent

# Legitimate: 10 sequential ordinary requests, each waited out fully --
# neither cap has any effect on traffic this ordinary.
tls = connect()
stream_id = 1
completed = 0
for _ in range(10):
    tls.sendall(headers_frame(stream_id, True))
    tls.settimeout(3)
    try:
        data = tls.recv(65536)
        if data:
            completed += 1
    except OSError:
        pass
    stream_id += 2
tls.close()
assert completed == 10, 'legitimate traffic affected: %d/10 completed' % completed
print('legitimate ok: %d/10' % completed)

died, sent = run('reset', 1000)
assert died, 'rapid-reset attack was not cut off at all'
assert sent < 1000, 'rapid-reset attack sent all 1000 without being cut off'
print('rapid-reset cut off after %d resets' % sent)

died, sent = run('flood', 5000)
assert died, 'new-stream flood was not cut off at all'
assert sent < 5000, 'new-stream flood sent all 5000 without being cut off'
print('stream-flood cut off after %d streams' % sent)
"

# Ordinary h2 traffic through the very same magnus instance, after both
# attack connections above: proves the caps are per-*connection*, not a
# global circuit-breaker that an attacker could use to deny service to
# every other client.
test "$(curl --http2 --insecure --fail --silent \
  "https://127.0.0.1:$port_h2abuse/index.html")" = 'h2abuse ok'

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Graceful GOAWAY on shutdown (1e-3): a still-open h2 connection gets an
# actual GOAWAY frame (type 0x7) before the process exits on SIGTERM,
# not just an abrupt close -- parsed here at the bare frame-header level
# (3-byte length + 1-byte type + ...), which is all a well-behaved
# client needs to at least recognize what happened, without needing this
# test to also decode the GOAWAY payload itself.
port_h2goaway=$((port + 44))
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$web_root/h2goaway-server.key" -out "$web_root/h2goaway-server.crt" \
  >/dev/null 2>&1
"$binary" --port "$port_h2goaway" --root "$h2abuse_root" \
  --tls-cert "$web_root/h2goaway-server.crt" --tls-key "$web_root/h2goaway-server.key" \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2 --insecure --fail --silent \
    "https://127.0.0.1:$port_h2goaway/healthz" >/dev/null && break
  sleep 1
done

goaway_out="$web_root/goaway-client.out"
python3 -c "
import socket, ssl, time

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
# TLS verification ON by default: fixture CA via
# MAGNUS_TEST_CA_FILE; unverified only on explicit
# MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
    ctx.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
else:
    ctx.load_default_certs()
ctx.set_alpn_protocols(['h2'])
raw = socket.create_connection(('127.0.0.1', $port_h2goaway), timeout=5)
tls = ctx.wrap_socket(raw, server_hostname='localhost')
assert tls.selected_alpn_protocol() == 'h2'
tls.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + bytes([0,0,0, 0x4,0, 0,0,0,0]))
print('READY', flush=True)

tls.settimeout(10)
buf = b''
goaway_seen = False
deadline = time.time() + 10
while time.time() < deadline:
    try:
        chunk = tls.recv(4096)
    except socket.timeout:
        continue
    if not chunk:
        break
    buf += chunk
    while len(buf) >= 9:
        length = (buf[0] << 16) | (buf[1] << 8) | buf[2]
        frame_type = buf[3]
        if len(buf) < 9 + length:
            break
        if frame_type == 0x7:
            goaway_seen = True
        buf = buf[9 + length:]
    if goaway_seen:
        break
print('GOAWAY_SEEN=%s' % goaway_seen)
" >"$goaway_out" 2>&1 &
goaway_client_pid=$!
for attempt in $(seq 1 20); do
  grep -q READY "$goaway_out" 2>/dev/null && break
  sleep 0.2
done
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
wait "$goaway_client_pid"
grep -q '^GOAWAY_SEEN=True$' "$goaway_out"

# HTTP/2 operational parity (1e-4): /healthz, /metrics, and per-client-IP
# rate limiting all now work the same way over h2 as they already do over
# HTTP/1.1 -- exercised with the exact same --rate-limit 0.5:2 shape (and
# the same burst-of-2-then-429-then-refill sequence) as the pre-existing
# M4 HTTP/1.1 rate-limit block above, so any behavioral drift between the
# two protocols would show up as a divergence from that established
# baseline, not just a fresh assumption about what "should" happen.
port_h2ops=$((port + 45))
h2ops_root="$web_root/h2ops"
mkdir -p "$h2ops_root"
printf '%s\n' 'h2ops static' >"$h2ops_root/hello.txt"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$web_root/h2ops-server.key" -out "$web_root/h2ops-server.crt" \
  >/dev/null 2>&1
"$binary" --port "$port_h2ops" --root "$h2ops_root" \
  --tls-cert "$web_root/h2ops-server.crt" --tls-key "$web_root/h2ops-server.key" \
  --rate-limit 0.5:2 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2 --insecure --fail --silent \
    "https://127.0.0.1:$port_h2ops/healthz" >/dev/null && break
  sleep 1
done

healthz_body=$(curl --http2 --insecure --fail --silent \
  "https://127.0.0.1:$port_h2ops/healthz")
test "$healthz_body" = 'magnus: ok'
head_healthz=$(curl --http2 --insecure --silent --output /dev/null \
  --write-out '%{http_code}' --head "https://127.0.0.1:$port_h2ops/healthz")
test "$head_healthz" = '200'

curl --http2 --insecure --fail --silent \
  "https://127.0.0.1:$port_h2ops/metrics" \
  | grep -Eq '^magnus_rate_limited_total [0-9]+$'

# /healthz and /metrics stay exempt from rate limiting over h2 too, so
# the full burst of 2 is still available for ordinary traffic: the first
# two requests to an ordinary static file succeed and the third is
# rejected -- and /healthz/metrics themselves keep answering throughout,
# even mid-exhaustion.
#
# The rate-limit bucket is also genuinely shared across protocols, keyed
# by client IP alone: an HTTP/1.1 request from the same client, while
# the bucket is still exhausted, is rejected too -- not a separate
# h2-only limiter that a client could bypass by only ever using one
# protocol for its throttled traffic and the other for everything else.
#
# Both claims are made inside ONE measured window (the probe helpers
# above M4): the h2 sequence and the cross-protocol HTTP/1.1 request
# that follows it are a single curl invocation (`--next` switches
# protocol in-process), where they used to be six curl spawns paying six
# TLS handshakes -- so "while the bucket is still exhausted" is now
# something the window itself establishes rather than something the
# host's scheduler decides. The /metrics read that opens the burst is
# exempt, so it costs no token, and capturing it inside the window is
# what lets the counter delta below be an exact count for *this*
# attempt.
h2ops_rl_burst() {
  curl --http2 --insecure --silent --write-out '' \
    --output "$web_root/h2ops-rl-before" \
      "https://127.0.0.1:$port_h2ops/metrics" \
    --next --http2 --insecure --silent --write-out '%{http_code};' \
    --output /dev/null "https://127.0.0.1:$port_h2ops/hello.txt" \
    --output /dev/null "https://127.0.0.1:$port_h2ops/hello.txt" \
    --output /dev/null "https://127.0.0.1:$port_h2ops/hello.txt" \
    --output /dev/null "https://127.0.0.1:$port_h2ops/healthz" \
    --output /dev/null "https://127.0.0.1:$port_h2ops/metrics" \
    --next --http1.1 --insecure --silent --write-out '%{http_code};' \
    --output /dev/null "https://127.0.0.1:$port_h2ops/hello.txt"
}
magnus_rl_probe h2ops_rl_burst '200;200;429;200;200;429;'
# Exactly two refusals were counted in that window: the h2 one and the
# cross-protocol HTTP/1.1 one -- so neither the exempt endpoints nor the
# h2 200s cost a token, and the HTTP/1.1 429 really was the shared
# bucket refusing rather than some unrelated HTTP/1.1 rejection.
h2ops_metrics=$(curl --http2 --insecure --fail --silent \
  "https://127.0.0.1:$port_h2ops/metrics")
printf '%s\n' "$h2ops_metrics" \
  | grep -Eq '^magnus_rate_limited_total [1-9][0-9]*$'
h2ops_rl_after=$(printf '%s\n' "$h2ops_metrics" \
  | sed -n 's/^magnus_rate_limited_total //p')
test "$h2ops_rl_after" = "$(( $(sed -n 's/^magnus_rate_limited_total //p' \
  "$web_root/h2ops-rl-before") + 2 ))"
rm -f "$web_root/h2ops-rl-before"

sleep 3
test "$(curl --http2 --insecure --silent --output /dev/null \
  --write-out '%{http_code}' "https://127.0.0.1:$port_h2ops/hello.txt")" = '200'
test "$(curl --http2 --insecure --fail --silent \
  "https://127.0.0.1:$port_h2ops/metrics" \
  | sed -n 's/^magnus_rate_limited_total //p')" = "$h2ops_rl_after"

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# h2c: cleartext HTTP/2 (1e-5), plain listener only -- the existing
# TLS+ALPN h2 path above is completely separate. Both RFC 9113 3.2/3.4
# entry points, via curl's own real support for each: prior knowledge
# (--http2-prior-knowledge, no HTTP/1.1 exchange at all) and Upgrade:
# h2c (--http2 against a plain http:// URL, which curl negotiates via
# the Upgrade header itself -- real independent verification that
# magnus's 101 response and the immediately-following h2 session are
# both actually well-formed, not just self-consistent with this
# project's own code). Reuses the exact same static/proxy/healthz/
# rate-limit dispatch already proven for TLS+ALPN h2 above, so this
# block only needs to prove the two *entry points* work, plus a handful
# of the most load-bearing behaviors end to end (a route match, HEAD,
# 404, ordinary HTTP/1.1 unaffected on the very same plain listener).
port_h2c=$((port + 46))
upstream_h2c=$((port + 47))
h2c_root="$web_root/h2c"
mkdir -p "$h2c_root"
printf '%s\n' 'h2c ok' >"$h2c_root/hello.txt"
python3 -c "
import http.server
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_GET(self):
        payload = b'h2c proxied'
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(('127.0.0.1', $upstream_h2c), Handler).serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
sleep 1
h2c_config="$web_root/h2c.conf"
cat > "$h2c_config" <<EOF
port = $port_h2c
root = $h2c_root
upstream = 127.0.0.1:$upstream_h2c:1
route = path_prefix=/api; action=proxy
EOF
"$binary" --config "$h2c_config" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2-prior-knowledge --fail --silent \
    "http://127.0.0.1:$port_h2c/healthz" >/dev/null && break
  sleep 1
done

# Prior knowledge: no HTTP/1.1 exchange at all.
version_pk=$(curl --http2-prior-knowledge --silent --output /dev/null \
  --write-out '%{http_version}' "http://127.0.0.1:$port_h2c/hello.txt")
test "$version_pk" = '2'
test "$(curl --http2-prior-knowledge --fail --silent \
  "http://127.0.0.1:$port_h2c/hello.txt")" = 'h2c ok'

# Upgrade: h2c -- curl itself negotiates the 101 handshake; a real
# HTTP/2 response must follow on the very same connection.
version_up=$(curl --http2 --silent --output /dev/null \
  --write-out '%{http_version}' "http://127.0.0.1:$port_h2c/hello.txt")
test "$version_up" = '2'
test "$(curl --http2 --fail --silent \
  "http://127.0.0.1:$port_h2c/hello.txt")" = 'h2c ok'

head_status=$(curl --http2-prior-knowledge --silent --output /dev/null \
  --write-out '%{http_code}' --head "http://127.0.0.1:$port_h2c/hello.txt")
test "$head_status" = '200'
not_found=$(curl --http2-prior-knowledge --silent --output /dev/null \
  --write-out '%{http_code}' "http://127.0.0.1:$port_h2c/missing.txt")
test "$not_found" = '404'

# Proxy dispatch (1e-2) reachable over both h2c entry points.
test "$(curl --http2-prior-knowledge --fail --silent \
  "http://127.0.0.1:$port_h2c/api/foo")" = 'h2c proxied'
test "$(curl --http2 --fail --silent \
  "http://127.0.0.1:$port_h2c/api/foo")" = 'h2c proxied'

# ALPN is unaffected: an ordinary HTTP/1.1 client on the very same plain
# listener works exactly as before h2c existed.
version_h1=$(curl --http1.1 --silent --output /dev/null \
  --write-out '%{http_version}' "http://127.0.0.1:$port_h2c/hello.txt")
test "$version_h1" = '1.1'

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# Static response gzip: the same bounded, pre-compressed representation is
# negotiated independently for HTTP/1.1 and HTTP/2. Binary types and clients
# that do not offer gzip remain on their existing paths.
port_compression=$((port + 48))
compression_root="$web_root/compression"
mkdir -p "$compression_root"
for line in $(seq 1 200); do
  printf '<p>Magnus compression regression line %s</p>\n' "$line"
done >"$compression_root/page.html"
printf '\211PNG\r\n\032\nnot-really-an-image-but-a-binary-mime-type\n' \
  >"$compression_root/image.png"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$web_root/compression-server.key" \
  -out "$web_root/compression-server.crt" >/dev/null 2>&1
"$binary" --port "$port_compression" --root "$compression_root" \
  --tls-cert "$web_root/compression-server.crt" \
  --tls-key "$web_root/compression-server.key" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --insecure --fail --silent \
    "https://127.0.0.1:$port_compression/healthz" >/dev/null && break
  sleep 1
done

for protocol in --http1.1 --http2; do
  plain_headers="$web_root/plain-${protocol#--}.headers"
  gzip_headers="$web_root/gzip-${protocol#--}.headers"
  decoded_body="$web_root/decoded-${protocol#--}.html"
  curl "$protocol" --insecure --fail --silent --dump-header "$plain_headers" \
    --output "$decoded_body" \
    "https://127.0.0.1:$port_compression/page.html"
  ! grep -qi '^content-encoding: gzip' "$plain_headers"
  cmp "$compression_root/page.html" "$decoded_body"

  # Explicit -H rather than --compressed (which would now negotiate
  # Brotli, not gzip, against this curl build -- see the roadmap 2a-6
  # block below): decoded manually with the gzip CLI instead of relying
  # on libcurl's own transparent decompression, the same shape zstd's
  # own block already needs (its own decoder has no libcurl integration
  # at all) so all three encodings are verified identically here.
  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: gzip' \
    --dump-header "$gzip_headers" --output "$web_root/gzip-${protocol#--}.out" \
    "https://127.0.0.1:$port_compression/page.html"
  grep -qi '^content-encoding: gzip' "$gzip_headers"
  grep -qi '^vary: Accept-Encoding' "$gzip_headers"
  gzip -dc "$web_root/gzip-${protocol#--}.out" | cmp "$compression_root/page.html" -

  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: gzip' \
    --dump-header "$gzip_headers" --output /dev/null \
    "https://127.0.0.1:$port_compression/image.png"
  ! grep -qi '^content-encoding: gzip' "$gzip_headers"

  # Roadmap 2a-5: zstd is a second negotiable encoding, preferred over
  # gzip whenever a client offers both -- curl's own libcurl here has no
  # built-in zstd decoder, so the request/response is driven explicitly
  # and decoded with the zstd CLI instead, the same shape the gzip block
  # above now uses too.
  zstd_headers="$web_root/zstd-${protocol#--}.headers"
  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: zstd' \
    --dump-header "$zstd_headers" --output "$web_root/zstd-${protocol#--}.out" \
    "https://127.0.0.1:$port_compression/page.html"
  grep -qi '^content-encoding: zstd' "$zstd_headers"
  grep -qi '^vary: Accept-Encoding' "$zstd_headers"
  zstd -dc "$web_root/zstd-${protocol#--}.out" | cmp "$compression_root/page.html" -

  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: gzip, zstd' \
    --dump-header "$zstd_headers" --output /dev/null \
    "https://127.0.0.1:$port_compression/page.html"
  grep -qi '^content-encoding: zstd' "$zstd_headers"

  # Roadmap 2a-6: Brotli ("br"), preferred over gzip but not over zstd,
  # whenever a client offers it. This curl build negotiates Brotli
  # transparently via --compressed (libcurl was built with brotli
  # support -- confirmed via `curl --version`), which doubles as live
  # confirmation that magnus's own preference-over-gzip behavior matches
  # what a real, unmodified browser/client would actually get back.
  brotli_headers="$web_root/brotli-${protocol#--}.headers"
  curl "$protocol" --insecure --fail --silent --compressed \
    --dump-header "$brotli_headers" --output "$decoded_body" \
    "https://127.0.0.1:$port_compression/page.html"
  grep -qi '^content-encoding: br' "$brotli_headers"
  grep -qi '^vary: Accept-Encoding' "$brotli_headers"
  cmp "$compression_root/page.html" "$decoded_body"

  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: gzip, zstd, br' \
    --dump-header "$brotli_headers" --output /dev/null \
    "https://127.0.0.1:$port_compression/page.html"
  grep -qi '^content-encoding: zstd' "$brotli_headers"
done

curl --http1.1 --insecure --fail --silent -H 'Accept-Encoding: gzip' \
  "https://127.0.0.1:$port_compression/page.html" \
  | gzip -dc | cmp "$compression_root/page.html" -

# Roadmap 2a-7: streaming compression for a static file past
# MAGNUS_COMPRESSION_MAX_SIZE (8 MiB) -- magnus_compress_static()'s own
# buffer-then-compress shape refuses this file outright (same gate the
# plain/no-Accept-Encoding and HEAD checks below still exercise), so a
# GET offering a real encoding takes the new streaming path instead.
# Random content (not html-shaped like page.html above) is fine here --
# this block is about the framing/plumbing being correct at this size,
# not about ratio, which the ordinary compression blocks already cover.
# HTTP/1.1 only -- see magnus_prepare_streaming_compressed_file_
# response()'s own doc comment for why this first cut stops there.
head -c 9000000 /dev/urandom | base64 >"$compression_root/streaming.html"
stream_size=$(wc -c <"$compression_root/streaming.html")
test "$stream_size" -gt $((8 * 1024 * 1024))

# Roadmap 2a-13: a real Transfer-Encoding: chunked writer means this
# response keeps the connection alive afterward now, same as any other
# response here -- proven below via curl's own --next reusing the same
# connection for a second, ordinary request right after the streamed
# one (num_connects reported as 0 for that second request), the same
# proof 2a-8's own h2 streaming block already uses.
stream_gzip_headers="$web_root/stream-gzip.headers"
stream_reuse_status=$(curl --http1.1 --insecure --fail --silent \
  -H 'Accept-Encoding: gzip' --dump-header "$stream_gzip_headers" \
  --output "$web_root/stream.out.gz" \
  "https://127.0.0.1:$port_compression/streaming.html" \
  --next --insecure --fail --silent --output /dev/null \
  --write-out '%{num_connects}' \
  "https://127.0.0.1:$port_compression/healthz")
test "$stream_reuse_status" = '0'
grep -qi '^content-encoding: gzip' "$stream_gzip_headers"
grep -qi '^vary: Accept-Encoding' "$stream_gzip_headers"
grep -qi '^transfer-encoding: chunked' "$stream_gzip_headers"
grep -qi '^connection: keep-alive' "$stream_gzip_headers"
! grep -qi '^content-length:' "$stream_gzip_headers"
gzip -dc "$web_root/stream.out.gz" | cmp "$compression_root/streaming.html" -

# An explicit client-requested close is still honored (not silently
# forced to keep-alive regardless of what the client asked for).
stream_close_headers="$web_root/stream-close.headers"
curl --http1.1 --insecure --fail --silent -H 'Accept-Encoding: gzip' \
  -H 'Connection: close' --dump-header "$stream_close_headers" \
  --output /dev/null "https://127.0.0.1:$port_compression/streaming.html"
grep -qi '^connection: close' "$stream_close_headers"

stream_zstd_headers="$web_root/stream-zstd.headers"
curl --http1.1 --insecure --fail --silent -H 'Accept-Encoding: zstd' \
  --dump-header "$stream_zstd_headers" \
  --output "$web_root/stream.out.zst" \
  "https://127.0.0.1:$port_compression/streaming.html"
grep -qi '^content-encoding: zstd' "$stream_zstd_headers"
grep -qi '^transfer-encoding: chunked' "$stream_zstd_headers"
! grep -qi '^content-length:' "$stream_zstd_headers"
zstd -dc "$web_root/stream.out.zst" | cmp "$compression_root/streaming.html" -

stream_brotli_headers="$web_root/stream-brotli.headers"
curl --http1.1 --insecure --fail --silent -H 'Accept-Encoding: br' \
  --dump-header "$stream_brotli_headers" \
  --output "$web_root/stream.out.br" \
  "https://127.0.0.1:$port_compression/streaming.html"
grep -qi '^content-encoding: br' "$stream_brotli_headers"
grep -qi '^transfer-encoding: chunked' "$stream_brotli_headers"
! grep -qi '^content-length:' "$stream_brotli_headers"
brotli -dc "$web_root/stream.out.br" | cmp "$compression_root/streaming.html" -

# No Accept-Encoding: the ordinary uncompressed relay handles a file
# this large exactly like it always has -- a real Content-Length, kept
# alive, completely unaffected by the streaming path existing now.
stream_plain_headers="$web_root/stream-plain.headers"
curl --http1.1 --insecure --fail --silent --dump-header "$stream_plain_headers" \
  --output "$web_root/stream.out.plain" \
  "https://127.0.0.1:$port_compression/streaming.html"
! grep -qi '^content-encoding:' "$stream_plain_headers"
grep -qi "^content-length: $stream_size" "$stream_plain_headers"
grep -qi '^connection: keep-alive' "$stream_plain_headers"
cmp "$compression_root/streaming.html" "$web_root/stream.out.plain"
# Release verified large responses before the next group on small tmpfs.
rm "$web_root/stream.out.gz" "$web_root/stream.out.zst" \
   "$web_root/stream.out.br" "$web_root/stream.out.plain"

# HEAD deliberately never takes the streaming path (see that function's
# own doc comment) -- still answers with the file's real, uncompressed
# Content-Length, same as any other HEAD on a static file.
stream_head_headers="$web_root/stream-head.headers"
curl --http1.1 --insecure --fail --silent --head -H 'Accept-Encoding: gzip' \
  --dump-header "$stream_head_headers" --output /dev/null \
  "https://127.0.0.1:$port_compression/streaming.html"
! grep -qi '^content-encoding:' "$stream_head_headers"
grep -qi "^content-length: $stream_size" "$stream_head_headers"

# Roadmap 2a-8: the same streaming compression, over HTTP/2 --
# magnus_h2_dispatch_static_streaming()'s own doc comment explains why
# it never needed a workaround at all to keep the connection alive
# afterward, unlike HTTP/1.1's own 2a-7 (no protocol requires a
# Content-Length ahead of a DATA-frame response -- 2a-13 is what later
# let HTTP/1.1 catch up, via a real Transfer-Encoding: chunked writer),
# confirmed below by reusing the same connection for a second, ordinary
# request right after the streamed one via curl's own --next. Reuses
# streaming.html from the HTTP/1.1 block above --
# same fixture, same server instance, still running.
h2_stream_headers="$web_root/h2-stream.headers"
curl --http2 --insecure --fail --silent -H 'Accept-Encoding: gzip' \
  --dump-header "$h2_stream_headers" --output "$web_root/h2-stream.out.gz" \
  "https://127.0.0.1:$port_compression/streaming.html"
grep -qi '^content-encoding: gzip' "$h2_stream_headers"
grep -qi '^vary: Accept-Encoding' "$h2_stream_headers"
! grep -qi '^content-length:' "$h2_stream_headers"
gzip -dc "$web_root/h2-stream.out.gz" | cmp "$compression_root/streaming.html" -

h2_stream_headers2="$web_root/h2-stream2.headers"
curl --http2 --insecure --fail --silent -H 'Accept-Encoding: zstd' \
  --dump-header "$h2_stream_headers2" --output "$web_root/h2-stream.out.zst" \
  "https://127.0.0.1:$port_compression/streaming.html"
grep -qi '^content-encoding: zstd' "$h2_stream_headers2"
! grep -qi '^content-length:' "$h2_stream_headers2"
zstd -dc "$web_root/h2-stream.out.zst" | cmp "$compression_root/streaming.html" -

h2_stream_headers3="$web_root/h2-stream3.headers"
curl --http2 --insecure --fail --silent -H 'Accept-Encoding: br' \
  --dump-header "$h2_stream_headers3" --output "$web_root/h2-stream.out.br" \
  "https://127.0.0.1:$port_compression/streaming.html"
grep -qi '^content-encoding: br' "$h2_stream_headers3"
! grep -qi '^content-length:' "$h2_stream_headers3"
brotli -dc "$web_root/h2-stream.out.br" | cmp "$compression_root/streaming.html" -

# Plain (no Accept-Encoding) and HEAD over h2 stay on the unmodified,
# unaffected relay -- same shape as the HTTP/1.1 checks above.
h2_stream_plain_headers="$web_root/h2-stream-plain.headers"
curl --http2 --insecure --fail --silent --dump-header "$h2_stream_plain_headers" \
  --output "$web_root/h2-stream.out.plain" \
  "https://127.0.0.1:$port_compression/streaming.html"
! grep -qi '^content-encoding:' "$h2_stream_plain_headers"
grep -qi "^content-length: $stream_size" "$h2_stream_plain_headers"
cmp "$compression_root/streaming.html" "$web_root/h2-stream.out.plain"
# Release verified large responses before the next group on small tmpfs.
rm "$web_root/h2-stream.out.gz" "$web_root/h2-stream.out.zst" \
   "$web_root/h2-stream.out.br" "$web_root/h2-stream.out.plain"

h2_stream_head_headers="$web_root/h2-stream-head.headers"
curl --http2 --insecure --fail --silent --head -H 'Accept-Encoding: gzip' \
  --dump-header "$h2_stream_head_headers" \
  "https://127.0.0.1:$port_compression/streaming.html"
! grep -qi '^content-encoding:' "$h2_stream_head_headers"
grep -qi "^content-length: $stream_size" "$h2_stream_head_headers"

# The connection survives a streamed response and serves a second,
# ordinary request right after -- proving h2 needed no close-after-
# write workaround the way HTTP/1.1 does.
h2_reuse_headers="$web_root/h2-reuse.headers"
curl --http2 --insecure --fail --silent \
  -H 'Accept-Encoding: gzip' -o "$web_root/h2-reuse1.gz" \
  "https://127.0.0.1:$port_compression/streaming.html" \
  --next --http2 --insecure --fail --silent \
  --dump-header "$h2_reuse_headers" -o /dev/null \
  "https://127.0.0.1:$port_compression/page.html"
grep -qE '^HTTP/2 200' "$h2_reuse_headers"
gzip -dc "$web_root/h2-reuse1.gz" | cmp "$compression_root/streaming.html" -

# Shared raw HTTP/2 frame builder + HPACK decoder + large-window & open-loop
# probe helpers: reused by both the global compression yield-budget
# regression tests below (static H2/H1 and proxy H2) and the raw-H2 gRPC
# trailer check further down (zero pip dependencies; HPACK inflate uses the
# system libnghttp2 Magnus already links).
cat > "$web_root/h2_raw.py" <<'PYEOF'
import ctypes as c
from ctypes.util import find_library
import math
import socket
import ssl
import struct
import time

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def hpack_string(s):
    b = s.encode() if isinstance(s, str) else s
    assert len(b) < 127
    return bytes([len(b)]) + b


def hpack_literal_new_name(name, value):
    return b"\x00" + hpack_string(name) + hpack_string(value)


def build_headers_block(pairs):
    return b"".join(hpack_literal_new_name(k, v) for k, v in pairs)


def frame(frame_type, flags, stream_id, payload=b""):
    length = len(payload)
    header = bytes([(length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff,
                    frame_type, flags]) + stream_id.to_bytes(4, "big")
    return header + payload


def settings_initial_window(win_bytes):
    # SETTINGS_INITIAL_WINDOW_SIZE (0x4): raises per-stream initial window.
    return frame(0x4, 0x0, 0, struct.pack("!HI", 0x4, win_bytes))


def window_update(stream_id, increment):
    # Stream 0 raises connection-level flow-control window; >0 raises stream's.
    return frame(0x8, 0x0, stream_id, struct.pack("!I", increment))


def exact_recv(sock, n):
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError("unexpected EOF before %d bytes" % n)
        data.extend(part)
    return bytes(data)


def read_frame(sock):
    h = exact_recv(sock, 9)
    length = int.from_bytes(h[:3], "big")
    kind, flags = h[3], h[4]
    sid = int.from_bytes(h[5:], "big") & 0x7fffffff
    payload = exact_recv(sock, length) if length else b""
    return kind, flags, sid, payload


class _NV(c.Structure):
    _fields_ = [("name", c.c_void_p), ("value", c.c_void_p),
                ("namelen", c.c_size_t), ("valuelen", c.c_size_t),
                ("flags", c.c_uint8)]


class HpackDecoder:
    def __init__(self):
        self._lib = c.CDLL(find_library("nghttp2") or "libnghttp2.so.14")
        self._lib.nghttp2_hd_inflate_hd2.restype = c.c_ssize_t
        self._ctx = c.c_void_p()
        if self._lib.nghttp2_hd_inflate_new(c.byref(self._ctx)) != 0:
            raise RuntimeError("HPACK initialization failed")

    def decode(self, block):
        fields = []
        while True:
            nv, flags = _NV(), c.c_int()
            n = self._lib.nghttp2_hd_inflate_hd2(
                self._ctx, c.byref(nv), c.byref(flags),
                block, c.c_size_t(len(block)), 1)
            assert n >= 0, n
            block = block[n:]
            if flags.value & 2:  # NGHTTP2_HD_INFLATE_EMIT
                fields.append((c.string_at(nv.name, nv.namelen),
                               c.string_at(nv.value, nv.valuelen)))
            if flags.value & 1:  # NGHTTP2_HD_INFLATE_FINAL
                assert not block
                self._lib.nghttp2_hd_inflate_end_headers(self._ctx)
                return fields
            assert n or flags.value

    def close(self):
        if self._ctx:
            self._lib.nghttp2_hd_inflate_del(self._ctx)
            self._ctx = c.c_void_p()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def open_h2_tls(port, win_bytes=4 * 1024 * 1024, timeout=15.0):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # TLS verification ON by default: fixture CA via
    # MAGNUS_TEST_CA_FILE; unverified only on explicit
    # MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
    if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
        ctx.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
    else:
        ctx.load_default_certs()
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, win_bytes)
    except OSError:
        pass
    tls = ctx.wrap_socket(raw, server_hostname="localhost")
    assert tls.selected_alpn_protocol() == "h2", "ALPN h2 failed"
    # Send preface + INITIAL_WINDOW_SIZE + connection WINDOW_UPDATE, then
    # settle server SETTINGS and SETTINGS ACK before any timed request so
    # handshake jitter never leaks into latency/fairness measurements.
    tls.sendall(
        PREFACE
        + settings_initial_window(win_bytes)
        + window_update(0, win_bytes - 65535)
    )
    got_srv_settings = False
    got_settings_ack = False
    while not (got_srv_settings and got_settings_ack):
        kind, flags, _sid, payload = read_frame(tls)
        if kind == 0x4:
            if flags & 0x1:
                got_settings_ack = True
            else:
                tls.sendall(frame(0x4, 0x1, 0))
                got_srv_settings = True
        elif kind == 0x6 and not (flags & 0x1):
            tls.sendall(frame(0x6, 0x1, 0, payload))
        elif kind in (0x3, 0x7):
            raise RuntimeError("unexpected frame during H2 handshake: %d" % kind)
    return tls


def fetch_h2_stream(port, path, encoding, win_bytes=4 * 1024 * 1024,
                    barrier=None, timeout=20.0):
    tls = open_h2_tls(port, win_bytes=win_bytes, timeout=timeout)
    req = build_headers_block([
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "localhost"),
        (":path", path),
        ("accept-encoding", encoding),
    ])
    chunks = []
    headers_blocks = []
    conn_credit = 0
    stream_credit = 0
    refill = win_bytes // 2
    t_first_data = None
    try:
        if barrier is not None:
            barrier.wait()
        t_start = time.monotonic()
        tls.sendall(frame(0x1, 0x4 | 0x1, 1, req))  # END_HEADERS | END_STREAM
        while True:
            kind, flags, sid, payload = read_frame(tls)
            if kind == 0x4 and not (flags & 0x1):
                tls.sendall(frame(0x4, 0x1, 0))
            elif kind == 0x6 and not (flags & 0x1):
                tls.sendall(frame(0x6, 0x1, 0, payload))
            elif kind in (0x3, 0x7):
                raise RuntimeError("H2 error frame kind=%d payload=%r" % (kind, payload))
            elif sid == 1 and kind == 0x1:
                headers_blocks.append(payload)
                if flags & 0x1:
                    break
            elif sid == 1 and kind == 0x0:
                if t_first_data is None and payload:
                    t_first_data = time.monotonic() - t_start
                if payload:
                    chunks.append(payload)
                n = len(payload)
                conn_credit += n
                stream_credit += n
                if conn_credit >= refill:
                    tls.sendall(window_update(0, conn_credit))
                    conn_credit = 0
                if stream_credit >= refill:
                    tls.sendall(window_update(1, stream_credit))
                    stream_credit = 0
                if flags & 0x1:
                    break
        t_end = time.monotonic() - t_start
    finally:
        tls.close()
    assert headers_blocks, "missing response HEADERS frame"
    with HpackDecoder() as dec:
        initial = dec.decode(headers_blocks[0])
    assert (b":status", b"200") in initial, initial
    assert (b"content-encoding", encoding.encode()) in initial, initial
    assert not any(k == b"content-length" for k, _ in initial), initial
    assert t_first_data is not None, "no DATA frames received"
    return chunks, t_first_data, t_end


def run_healthz_probe(port, ready_evt, start_evt, stop_evt, samples, errors,
                      interval_s=0.005):
    tls = None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # TLS verification ON by default: fixture CA via
        # MAGNUS_TEST_CA_FILE; unverified only on explicit
        # MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
        if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
            ctx.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
        else:
            ctx.load_default_certs()
        ctx.set_alpn_protocols(["http/1.1"])
        raw = socket.create_connection(("127.0.0.1", port), timeout=10.0)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        tls = ctx.wrap_socket(raw, server_hostname="localhost")
        req = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"

        def one_probe():
            tls.sendall(req)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = tls.recv(4096)
                if not chunk:
                    raise EOFError("healthz connection closed")
                buf += chunk
            head, rest = buf.split(b"\r\n\r\n", 1)
            cl = 0
            for line in head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"content-length:"):
                    cl = int(line.split(b":", 1)[1].strip())
            while len(rest) < cl:
                chunk = tls.recv(4096)
                if not chunk:
                    raise EOFError("healthz body truncated")
                rest += chunk
            assert rest[:cl] == b"magnus: ok\n", rest[:cl]

        one_probe()  # warm up TLS/socket before timed window
        ready_evt.set()
        start_evt.wait()
        next_t = time.monotonic()
        while not stop_evt.is_set():
            now = time.monotonic()
            if now < next_t:
                time.sleep(next_t - now)
            if stop_evt.is_set():
                break
            sched = next_t
            one_probe()
            done = time.monotonic()
            # Open-loop coordinated-omission accounting: if one probe was
            # stalled across multiple schedule ticks, record the missed ticks
            # too so a single turn-long blackout is faithfully reflected in p95.
            samples.append((done - sched) * 1000.0)
            missed = sched + interval_s
            while missed < done:
                samples.append((done - missed) * 1000.0)
                missed += interval_s
            next_t = max(next_t + interval_s, done)
    except BaseException as exc:
        errors.append(exc)
        ready_evt.set()
    finally:
        if tls is not None:
            tls.close()


def percentile(values, p):
    assert values, "empty sample set"
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil(len(s) * p / 100.0)) - 1))
    return s[idx]
PYEOF

# Global compression yield budget (128 KiB input bytes/turn since 2.16.0)
# & cursor-rotation regressions: reuses the running port_compression instance and streaming.html
# (~12 MiB) directly. Plain curl uses default/small H2 flow-control windows
# that mask unbounded single-turn compression; driving raw H2 with a 4 MiB
# stream+connection window (SETTINGS INITIAL_WINDOW_SIZE + WINDOW_UPDATE)
# reproduces the worst-case stall condition deterministically.
# - T1a/T1b (H2 static C=1, C=4 gzip): concurrent open-loop /healthz p95 stays
#   bounded relative to total transfer time (catches raising the turn budget).
# - T2 (H2 static C=8 br): all 8 independent connections progress and finish
#   fairly without events[0] starvation, and every Brotli stream decodes
#   losslessly across NGHTTP2_ERR_PAUSE yields (catches removing cursor rotation).
# - T4 (H1 static C=4 gzip): H1 streaming path shares the same global budget.
PYTHONPATH="$web_root" python3 - "$port_compression" \
  "$compression_root/streaming.html" <<'PYEOF'
import hashlib
import socket
import ssl
import subprocess
import sys
import threading
import time
import zlib

from h2_raw import fetch_h2_stream, percentile, run_healthz_probe

port = int(sys.argv[1])
fixture_path = sys.argv[2]
with open(fixture_path, "rb") as f:
    expected_sha = hashlib.sha256(f.read()).hexdigest()


def verify_gzip(chunks):
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    h = hashlib.sha256()
    for ch in chunks:
        h.update(dec.decompress(ch))
    h.update(dec.flush())
    assert h.hexdigest() == expected_sha, "gzip sha256 mismatch"


def verify_brotli(chunks):
    proc = subprocess.Popen(
        ["brotli", "-dc"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )
    out, _ = proc.communicate(b"".join(chunks))
    assert proc.returncode == 0, "brotli -dc failed: %d" % proc.returncode
    assert hashlib.sha256(out).hexdigest() == expected_sha, "brotli sha256 mismatch"


def run_latency_case(label, concurrency, fetch_fn, min_samples, floor_ms, frac_limit):
    samples, probe_errors, errors = [], [], []
    ready_evt = threading.Event()
    start_evt = threading.Event()
    stop_evt = threading.Event()
    probe = threading.Thread(
        target=run_healthz_probe,
        args=(port, ready_evt, start_evt, stop_evt, samples, probe_errors),
    )
    probe.start()
    assert ready_evt.wait(timeout=10.0), "%s probe warm-up timed out" % label
    assert not probe_errors, "%s probe warm-up failed: %r" % (label, probe_errors)

    barrier = threading.Barrier(concurrency, action=start_evt.set, timeout=15.0)
    results = [None] * concurrency

    def worker(idx):
        try:
            results[idx] = fetch_fn(barrier)
        except BaseException as exc:
            errors.append(exc)
            barrier.abort()
            start_evt.set()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(concurrency)]
    try:
        for t in threads:
            t.start()
        start_evt.wait(timeout=15.0)
        t0 = time.monotonic()
        for t in threads:
            t.join()
        t_total_ms = (time.monotonic() - t0) * 1000.0
    finally:
        stop_evt.set()
        start_evt.set()
        probe.join(timeout=10.0)

    assert not errors, "%s worker errors: %r" % (label, errors)
    assert not probe_errors, "%s probe errors: %r" % (label, probe_errors)
    for chunks in results:
        verify_gzip(chunks)
    p95 = percentile(samples, 95)
    limit = max(floor_ms, frac_limit * t_total_ms)
    assert len(samples) >= min_samples, "%s too few probes: %d" % (label, len(samples))
    assert p95 <= limit, (
        "%s /healthz p95=%.1fms exceeded limit=%.1fms "
        "(t_total=%.1fms, n=%d, max=%.1fms)"
        % (label, p95, limit, t_total_ms, len(samples), max(samples))
    )


# T1a: C=1 raw-H2 4 MiB window latency bound + integrity
run_latency_case(
    "h2-static-c1", 1,
    lambda b: fetch_h2_stream(port, "/streaming.html", "gzip", 4 * 1024 * 1024, b)[0],
    min_samples=20, floor_ms=25.0, frac_limit=0.08,
)

# T1b: C=4 raw-H2 4 MiB window global budget latency bound + integrity
run_latency_case(
    "h2-static-c4", 4,
    lambda b: fetch_h2_stream(port, "/streaming.html", "gzip", 4 * 1024 * 1024, b)[0],
    min_samples=50, floor_ms=25.0, frac_limit=0.05,
)

# T2: C=8 cross-connection fairness (event cursor rotation) + Brotli integrity
C_FAIR = 8
barrier = threading.Barrier(C_FAIR, timeout=15.0)
fair_results = [None] * C_FAIR
fair_errors = []


def fair_worker(idx):
    try:
        fair_results[idx] = fetch_h2_stream(
            port, "/streaming.html", "br",
            win_bytes=4 * 1024 * 1024, barrier=barrier
        )
    except BaseException as exc:
        fair_errors.append(exc)
        barrier.abort()


threads = [threading.Thread(target=fair_worker, args=(i,)) for i in range(C_FAIR)]
for t in threads:
    t.start()
for t in threads:
    t.join()
assert not fair_errors, "h2-fairness worker errors: %r" % (fair_errors,)
for chunks, _, _ in fair_results:
    verify_brotli(chunks)

firsts = [r[1] for r in fair_results]
ends = [r[2] for r in fair_results]
spread = max(ends) / min(ends)
assert spread <= 2.5, (
    "h2-fairness completion spread=%.2fx > 2.5x (min=%.3fs max=%.3fs)"
    % (spread, min(ends), max(ends))
)
assert max(firsts) < min(ends) * 0.5, (
    "h2-fairness convoy starvation: max(t_first)=%.3fs >= 0.5 * min(t_end)=%.3fs"
    % (max(firsts), min(ends))
)


# T4: C=4 H1 static streaming compression shares the global turn budget
def fetch_h1_chunked_gzip(b):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # TLS verification ON by default: fixture CA via
    # MAGNUS_TEST_CA_FILE; unverified only on explicit
    # MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
    if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
        ctx.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
    else:
        ctx.load_default_certs()
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection(("127.0.0.1", port), timeout=20.0)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    except OSError:
        pass
    tls = ctx.wrap_socket(raw, server_hostname="localhost")
    req = (
        b"GET /streaming.html HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Accept-Encoding: gzip\r\n"
        b"Connection: close\r\n\r\n"
    )
    chunks = []
    try:
        b.wait()
        tls.sendall(req)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            part = tls.recv(65536)
            if not part:
                raise EOFError("H1 headers truncated")
            buf.extend(part)
        sep = buf.index(b"\r\n\r\n")
        head = bytes(buf[:sep]).lower()
        assert b"200 ok" in head and b"content-encoding: gzip" in head
        assert b"transfer-encoding: chunked" in head
        del buf[:sep + 4]
        while True:
            while b"\r\n" not in buf:
                part = tls.recv(65536)
                if not part:
                    raise EOFError("H1 chunk size truncated")
                buf.extend(part)
            nl = buf.index(b"\r\n")
            size = int(bytes(buf[:nl]).split(b";", 1)[0].strip(), 16)
            del buf[:nl + 2]
            if size == 0:
                break
            need = size + 2
            while len(buf) < need:
                part = tls.recv(65536)
                if not part:
                    raise EOFError("H1 chunk body truncated")
                buf.extend(part)
            chunks.append(bytes(buf[:size]))
            del buf[:need]
    finally:
        tls.close()
    return chunks


run_latency_case(
    "h1-static-c4", 4, fetch_h1_chunked_gzip,
    min_samples=50, floor_ms=35.0, frac_limit=0.05,
)
PYEOF

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Proxy dispatch response compression, HTTP/1.1 and HTTP/2 (roadmap
# 2a-2/2a-3): unlike the static-file gzip block just above, this must go
# all the way through a real upstream fetch -- the compressed bytes come
# from a body that only exists once relayed through magnus_proxy_
# finish_compression()'s (h1) or magnus_h2_proxy_finish_compression()'s
# (h2) own buffer-then-compress path, not an mmap'd file. A response the
# client never asked to compress (no Accept-Encoding), a non-compressible
# content-type (image/png, gated exactly like the static-file path
# already is), and a body under MAGNUS_COMPRESSION_MIN_SIZE all stay on
# the ordinary streaming relay -- only the one eligible case takes the
# buffered path. TLS is needed here (unlike the plain-HTTP block this
# one replaces) purely so curl can negotiate --http2 against the same
# running instance the --http1.1 pass already covers.
port_compress_proxy_upstream=$((port + 128))
port_compress_proxy=$((port + 129))
compress_proxy_root="$web_root/compress-proxy"
mkdir -p "$compress_proxy_root"
for line in $(seq 1 200); do
  printf '<p>Magnus proxy compression regression line %s</p>\n' "$line"
done >"$compress_proxy_root/page.html"
printf '\211PNG\r\n\032\nnot-really-an-image-but-a-binary-mime-type\n' \
  >"$compress_proxy_root/image.png"
printf '<html>tiny</html>' >"$compress_proxy_root/tiny.html"
python3 -m http.server "$port_compress_proxy_upstream" --bind 127.0.0.1 \
  --directory "$compress_proxy_root" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent \
    "http://127.0.0.1:$port_compress_proxy_upstream/page.html" >/dev/null \
    && break
  sleep 1
done
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$web_root/compress-proxy-server.key" \
  -out "$web_root/compress-proxy-server.crt" >/dev/null 2>&1
"$binary" --port "$port_compress_proxy" --root "$web_root" \
  --tls-cert "$web_root/compress-proxy-server.crt" \
  --tls-key "$web_root/compress-proxy-server.key" \
  --upstream "127.0.0.1:$port_compress_proxy_upstream" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --insecure --fail --silent \
    "https://127.0.0.1:$port_compress_proxy/healthz" >/dev/null && break
  sleep 1
done

for protocol in --http1.1 --http2; do
  plain_headers="$web_root/compress-proxy-plain-${protocol#--}.headers"
  gzip_headers="$web_root/compress-proxy-gzip-${protocol#--}.headers"
  decoded_body="$web_root/compress-proxy-decoded-${protocol#--}.html"

  curl "$protocol" --insecure --fail --silent --dump-header "$plain_headers" \
    --output "$decoded_body" \
    "https://127.0.0.1:$port_compress_proxy/proxy/page.html"
  ! grep -qi '^content-encoding: gzip' "$plain_headers"
  cmp "$compress_proxy_root/page.html" "$decoded_body"

  # Explicit -H rather than --compressed (which would now negotiate
  # Brotli against this curl build -- see the roadmap 2a-6 block below),
  # decoded manually with the gzip CLI, the same reasoning as the
  # static-file compression block above.
  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: gzip' \
    --dump-header "$gzip_headers" \
    --output "$web_root/compress-proxy-gzip-${protocol#--}.out" \
    "https://127.0.0.1:$port_compress_proxy/proxy/page.html"
  grep -qi '^content-encoding: gzip' "$gzip_headers"
  grep -qi '^vary: Accept-Encoding' "$gzip_headers"
  gzip -dc "$web_root/compress-proxy-gzip-${protocol#--}.out" \
    | cmp "$compress_proxy_root/page.html" -

  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: gzip' \
    --dump-header "$gzip_headers" --output /dev/null \
    "https://127.0.0.1:$port_compress_proxy/proxy/image.png"
  ! grep -qi '^content-encoding: gzip' "$gzip_headers"

  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: gzip' \
    --dump-header "$gzip_headers" --output /dev/null \
    "https://127.0.0.1:$port_compress_proxy/proxy/tiny.html"
  ! grep -qi '^content-encoding: gzip' "$gzip_headers"

  # Roadmap 2a-5: zstd through the proxy dispatch path -- the same
  # buffer-then-compress machinery as gzip above, just a different
  # encoder/Content-Encoding, and (again) preferred over gzip when a
  # client offers both.
  zstd_headers="$web_root/compress-proxy-zstd-${protocol#--}.headers"
  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: zstd' \
    --dump-header "$zstd_headers" \
    --output "$web_root/compress-proxy-zstd-${protocol#--}.out" \
    "https://127.0.0.1:$port_compress_proxy/proxy/page.html"
  grep -qi '^content-encoding: zstd' "$zstd_headers"
  grep -qi '^vary: Accept-Encoding' "$zstd_headers"
  zstd -dc "$web_root/compress-proxy-zstd-${protocol#--}.out" \
    | cmp "$compress_proxy_root/page.html" -

  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: gzip, zstd' \
    --dump-header "$zstd_headers" --output /dev/null \
    "https://127.0.0.1:$port_compress_proxy/proxy/page.html"
  grep -qi '^content-encoding: zstd' "$zstd_headers"

  # Roadmap 2a-6: Brotli through the proxy dispatch path -- --compressed
  # here doubles as live confirmation that a real client sees the same
  # preference-over-gzip the static-file block above already proved.
  brotli_headers="$web_root/compress-proxy-brotli-${protocol#--}.headers"
  curl "$protocol" --insecure --fail --silent --compressed \
    --dump-header "$brotli_headers" --output "$decoded_body" \
    "https://127.0.0.1:$port_compress_proxy/proxy/page.html"
  grep -qi '^content-encoding: br' "$brotli_headers"
  grep -qi '^vary: Accept-Encoding' "$brotli_headers"
  cmp "$compress_proxy_root/page.html" "$decoded_body"

  curl "$protocol" --insecure --fail --silent -H 'Accept-Encoding: gzip, zstd, br' \
    --dump-header "$brotli_headers" --output /dev/null \
    "https://127.0.0.1:$port_compress_proxy/proxy/page.html"
  grep -qi '^content-encoding: zstd' "$brotli_headers"
done

curl --http1.1 --insecure --fail --silent -H 'Accept-Encoding: gzip' \
  "https://127.0.0.1:$port_compress_proxy/proxy/page.html" \
  | gzip -dc | cmp "$compress_proxy_root/page.html" -

# Streaming proxy dispatch response compression, HTTP/1.1 (roadmap
# 2a-10, chunked-encoded since 2a-14): the streaming analogue of the
# buffer-then-compress block above, for exactly the one case its own
# MAGNUS_COMPRESSION_MAX_SIZE bound excludes -- an upstream response
# too large to buffer whole before compressing once. Reuses this same
# already-running upstream/proxy pair; http1.1 only so far -- h2/h3
# streaming proxy dispatch compression (2a-11/2a-12) never needed
# chunked encoding in the first place (see src/magnus_quic.h's own
# scope comment on why). --next proves the connection survives a
# streamed proxy response and stays alive afterward, exactly like
# 2a-13's own static-file streaming-compression test already proves.
head -c 9000000 /dev/urandom | base64 >"$compress_proxy_root/stream.html"
proxy_stream_size=$(wc -c <"$compress_proxy_root/stream.html")
test "$proxy_stream_size" -gt $((8 * 1024 * 1024))

stream_headers="$web_root/compress-proxy-stream.headers"

stream_reuse_status=$(curl --http1.1 --insecure --fail --silent \
  -H 'Accept-Encoding: gzip' --dump-header "$stream_headers" \
  --output "$web_root/compress-proxy-stream.gz" \
  "https://127.0.0.1:$port_compress_proxy/proxy/stream.html" \
  --next --insecure --fail --silent --output /dev/null \
  --write-out '%{num_connects}' \
  "https://127.0.0.1:$port_compress_proxy/healthz")
test "$stream_reuse_status" = '0'
grep -qi '^content-encoding: gzip' "$stream_headers"
grep -qi '^vary: Accept-Encoding' "$stream_headers"
grep -qi '^transfer-encoding: chunked' "$stream_headers"
grep -qi '^connection: keep-alive' "$stream_headers"
! grep -qi '^content-length:' "$stream_headers"
gzip -dc "$web_root/compress-proxy-stream.gz" \
  | cmp "$compress_proxy_root/stream.html" -

# An explicit client-requested close is still honored.
stream_close_headers="$web_root/compress-proxy-stream-close.headers"
curl --http1.1 --insecure --fail --silent -H 'Accept-Encoding: gzip' \
  -H 'Connection: close' --dump-header "$stream_close_headers" \
  --output /dev/null "https://127.0.0.1:$port_compress_proxy/proxy/stream.html"
grep -qi '^connection: close' "$stream_close_headers"

curl --http1.1 --insecure --fail --silent -H 'Accept-Encoding: zstd' \
  --dump-header "$stream_headers" \
  --output "$web_root/compress-proxy-stream.zst" \
  "https://127.0.0.1:$port_compress_proxy/proxy/stream.html"
grep -qi '^content-encoding: zstd' "$stream_headers"
grep -qi '^transfer-encoding: chunked' "$stream_headers"
! grep -qi '^content-length:' "$stream_headers"
zstd -dc "$web_root/compress-proxy-stream.zst" \
  | cmp "$compress_proxy_root/stream.html" -

curl --http1.1 --insecure --fail --silent --compressed \
  --dump-header "$stream_headers" \
  --output "$web_root/compress-proxy-stream.dec" \
  "https://127.0.0.1:$port_compress_proxy/proxy/stream.html"
grep -qi '^content-encoding: br' "$stream_headers"
grep -qi '^transfer-encoding: chunked' "$stream_headers"
! grep -qi '^content-length:' "$stream_headers"
cmp "$compress_proxy_root/stream.html" "$web_root/compress-proxy-stream.dec"

# Streaming proxy dispatch response compression, HTTP/2 (roadmap 2a-11):
# the second protocol slice, confirming the same prediction 2a-8's own
# static-file streaming compression already did -- h2 needs none of
# HTTP/1.1's close-delimited-framing workaround, since no protocol
# requires a Content-Length ahead of a DATA-frame response, so this
# reuses stream.html/$stream_headers from the HTTP/1.1 block above.
# --next proves the connection survives a streamed proxy response and
# stays multiplexed afterward, exactly like 2a-8's own h2 static-file
# streaming test already proved for that case.
curl --http2 --insecure --fail --silent -H 'Accept-Encoding: gzip' \
  --dump-header "$stream_headers" \
  --output "$web_root/compress-proxy-h2-stream.gz" \
  "https://127.0.0.1:$port_compress_proxy/proxy/stream.html" \
  --next --insecure --fail --silent \
  "https://127.0.0.1:$port_compress_proxy/healthz" --output /dev/null
grep -qi '^content-encoding: gzip' "$stream_headers"
grep -qi '^vary: Accept-Encoding' "$stream_headers"
! grep -qi '^content-length:' "$stream_headers"
gzip -dc "$web_root/compress-proxy-h2-stream.gz" \
  | cmp "$compress_proxy_root/stream.html" -

curl --http2 --insecure --fail --silent -H 'Accept-Encoding: zstd' \
  --dump-header "$stream_headers" \
  --output "$web_root/compress-proxy-h2-stream.zst" \
  "https://127.0.0.1:$port_compress_proxy/proxy/stream.html"
grep -qi '^content-encoding: zstd' "$stream_headers"
! grep -qi '^content-length:' "$stream_headers"
zstd -dc "$web_root/compress-proxy-h2-stream.zst" \
  | cmp "$compress_proxy_root/stream.html" -

curl --http2 --insecure --fail --silent --compressed \
  --dump-header "$stream_headers" \
  --output "$web_root/compress-proxy-h2-stream.dec" \
  "https://127.0.0.1:$port_compress_proxy/proxy/stream.html"
grep -qi '^content-encoding: br' "$stream_headers"
! grep -qi '^content-length:' "$stream_headers"
cmp "$compress_proxy_root/stream.html" "$web_root/compress-proxy-h2-stream.dec"

# T3: H2 proxy streaming compression with a 4 MiB raw-H2 window (reuses the
# running port_compress_proxy instance and stream.html). C=1 avoids serializing
# on the single-threaded python3 http.server upstream while still exercising
# magnus_h2_proxy_stream_compress_response()'s yield budget (gzip latency bound)
# and the EOF/zero-output NGHTTP2_ERR_PAUSE resume path (br deadlock/integrity).
PYTHONPATH="$web_root" python3 - "$port_compress_proxy" \
  "$compress_proxy_root/stream.html" <<'PYEOF'
import hashlib
import subprocess
import sys
import threading
import time
import zlib

from h2_raw import fetch_h2_stream, percentile, run_healthz_probe

port = int(sys.argv[1])
fixture_path = sys.argv[2]
with open(fixture_path, "rb") as f:
    expected_sha = hashlib.sha256(f.read()).hexdigest()

samples, probe_errors, errors, result = [], [], [], []
ready_evt = threading.Event()
start_evt = threading.Event()
stop_evt = threading.Event()
probe = threading.Thread(
    target=run_healthz_probe,
    args=(port, ready_evt, start_evt, stop_evt, samples, probe_errors),
)
probe.start()
assert ready_evt.wait(timeout=10.0), "h2-proxy-c1 probe warm-up timed out"
assert not probe_errors, "h2-proxy-c1 probe warm-up failed: %r" % (probe_errors,)
barrier = threading.Barrier(1, action=start_evt.set, timeout=15.0)


def worker():
    try:
        result.append(fetch_h2_stream(
            port, "/proxy/stream.html", "gzip",
            win_bytes=4 * 1024 * 1024, barrier=barrier
        ))
    except BaseException as exc:
        errors.append(exc)
        barrier.abort()
        start_evt.set()


t = threading.Thread(target=worker)
try:
    t.start()
    start_evt.wait(timeout=15.0)
    start_t = time.monotonic()
    t.join()
    t_total_ms = (time.monotonic() - start_t) * 1000.0
finally:
    stop_evt.set()
    start_evt.set()
    probe.join(timeout=10.0)

assert not errors, "h2-proxy-c1 error: %r" % (errors,)
assert not probe_errors, "h2-proxy-c1 probe errors: %r" % (probe_errors,)
chunks, _, _ = result[0]
dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
h = hashlib.sha256()
for ch in chunks:
    h.update(dec.decompress(ch))
h.update(dec.flush())
assert h.hexdigest() == expected_sha, "h2-proxy gzip sha256 mismatch"
p95 = percentile(samples, 95)
limit = max(25.0, 0.08 * t_total_ms)
assert len(samples) >= 20, "h2-proxy-c1 too few probes: %d" % len(samples)
assert p95 <= limit, (
    "h2-proxy-c1 /healthz p95=%.1fms exceeded limit=%.1fms "
    "(t_total=%.1fms, n=%d, max=%.1fms)"
    % (p95, limit, t_total_ms, len(samples), max(samples))
)

# Brotli pass over 4 MiB raw-H2 window: verifies zero-output buffering +
# EOF-adjacent NGHTTP2_ERR_PAUSE resume completes without deadlock or truncation.
br_chunks, _, _ = fetch_h2_stream(
    port, "/proxy/stream.html", "br", win_bytes=4 * 1024 * 1024
)
proc = subprocess.Popen(
    ["brotli", "-dc"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
)
out, _ = proc.communicate(b"".join(br_chunks))
assert proc.returncode == 0, "h2-proxy brotli -dc failed: %d" % proc.returncode
assert hashlib.sha256(out).hexdigest() == expected_sha, "h2-proxy br sha256 mismatch"
PYEOF

kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Real IP (roadmap 2b): PROXY protocol v1/v2 and Forwarded/X-Forwarded-For
# resolution, gated on trusted_proxies -- exercised via config-file mode
# (proving the config key, not just the CLI flag equivalent) with the
# resolved address fed into a source_cidr route so this proves the
# resolution actually reaches routing, not just access-log cosmetics.
port_realip=$((port + 49))
realip_root="$web_root/realip"
mkdir -p "$realip_root"
printf '%s\n' 'realip ok' >"$realip_root/hello.txt"
realip_config="$web_root/realip.conf"
cat > "$realip_config" <<EOF
port = $port_realip
root = $realip_root
trusted_proxies = 127.0.0.1/32
route = source_cidr=9.9.9.0/24; action=deny
EOF
"$binary" --config "$realip_config" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_realip/healthz" >/dev/null && break
  sleep 1
done

# X-Forwarded-For from a trusted peer resolves and reaches routing: a
# denied source_cidr becomes reachable through the header, proving this is
# real request-time resolution, not just an access-log cosmetic.
xff_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  -H 'X-Forwarded-For: 9.9.9.9' "http://127.0.0.1:$port_realip/hello.txt")
test "$xff_status" = '403'
test "$(curl --fail --silent -H 'X-Forwarded-For: 1.2.3.4' \
  "http://127.0.0.1:$port_realip/hello.txt")" = 'realip ok'

# Forwarded takes precedence over X-Forwarded-For when both are present.
forwarded_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  -H 'Forwarded: for=9.9.9.9' -H 'X-Forwarded-For: 1.2.3.4' \
  "http://127.0.0.1:$port_realip/hello.txt")
test "$forwarded_status" = '403'

python3 - "$port_realip" <<'PYEOF'
import socket
import struct
import sys

port = int(sys.argv[1])

def expect(status_code, *sends):
    s = socket.create_connection(("127.0.0.1", port))
    for chunk in sends:
        s.sendall(chunk)
    data = b""
    try:
        while b"\r\n\r\n" not in data:
            more = s.recv(4096)
            if not more:
                break
            data += more
    finally:
        s.close()
    line = data.split(b"\r\n", 1)[0]
    assert status_code.encode() in line, "expected %s, got %r" % (status_code, line)

# PROXY v1 TCP4: resolved source 9.9.9.9 matches the deny route.
expect("403", b"PROXY TCP4 9.9.9.9 1.1.1.1 11111 " + str(port).encode() + b"\r\n",
       b"GET /hello.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")

# PROXY v1 TCP4: an address outside the deny route's CIDR still works.
expect("200", b"PROXY TCP4 1.2.3.4 1.1.1.1 11111 " + str(port).encode() + b"\r\n",
       b"GET /hello.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")

# PROXY v2 binary, AF_INET: same resolved-address enforcement.
sig = bytes([0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A])
addr_block = (socket.inet_aton("9.9.9.9") + socket.inet_aton("1.1.1.1")
              + struct.pack("!H", 22222) + struct.pack("!H", port))
header = sig + bytes([0x21, 0x11]) + struct.pack("!H", len(addr_block)) + addr_block
expect("403", header,
       b"GET /hello.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")

# A connection that never speaks PROXY protocol at all is unaffected --
# NOT_PROXY falls through to ordinary HTTP/1.1 processing of the exact
# same bytes.
expect("200", b"GET /hello.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")

# A malformed preamble from a trusted peer is fatal: the connection is
# reset rather than misinterpreted as an HTTP request.
s = socket.create_connection(("127.0.0.1", port))
s.sendall(b"PROXY GARBAGE_NOT_VALID\r\n")
try:
    data = s.recv(4096)
    assert data == b"", "expected connection reset/EOF, got %r" % data
except ConnectionResetError:
    pass
finally:
    s.close()

print("realip: proxy-protocol ok")
PYEOF

# The server must still be alive and serving normally after all of the
# above, including the malformed-preamble abuse case.
test "$(curl --fail --silent "http://127.0.0.1:$port_realip/hello.txt")" = 'realip ok'

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# gRPC (roadmap 2c-1): a client h2 stream matched to action=grpc relays to
# an HTTP/2-native upstream over magnus's own second, client-role nghttp2
# session -- verified against a raw, stdlib-only (no h2/hyperframe pip
# dependency, matching 1e-3's own precedent) hand-rolled h2 "upstream"
# that only ever *encodes* frames, never decodes any (it does not need to
# understand magnus's own HPACK-compressed request to answer), so no
# hand-rolled HPACK decoder is needed either -- the actual gRPC semantics
# (grpc-status/grpc-message trailers, custom trailing metadata, RPC-level
# vs. gateway-level failure) were independently verified live against a
# real grpcio client and server (not part of this permanent suite, per
# the same no-new-pip-dependency precedent); this block instead proves
# the wire-level plumbing a curl-only regression *can* check: status,
# content-type, and the upstream's exact response bytes relayed
# byte-for-byte, an HTTP/1.1 request to the same route answered with an
# explicit error rather than silently mis-served, and the "always
# :status 200, even on total gateway failure" contract from a completely
# unreachable upstream.
port_grpc_fake_upstream=$((port + 50))
port_grpc=$((port + 51))
port_grpc_bad=$((port + 52))
port_grpc_stream_fake_upstream=$((port + 53))
port_grpc_stream=$((port + 54))
port_grpc_slow_fake_upstream=$((port + 55))
port_grpc_slow=$((port + 56))
port_grpc_multi_a=$((port + 57))
port_grpc_multi_b=$((port + 58))
port_grpc_multi=$((port + 59))

python3 - "$port_grpc_fake_upstream" >"$web_root/grpc-fake-upstream.log" 2>&1 <<'PYEOF' &
import socket
import sys
import threading

PORT = int(sys.argv[1])
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def hpack_string(s):
    b = s.encode() if isinstance(s, str) else s
    assert len(b) < 127
    return bytes([len(b)]) + b


def hpack_literal_new_name(name, value):
    return b"\x00" + hpack_string(name) + hpack_string(value)


def build_headers_block(pairs):
    return b"".join(hpack_literal_new_name(k, v) for k, v in pairs)


def frame(frame_type, flags, stream_id, payload=b""):
    length = len(payload)
    header = bytes([(length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff,
                     frame_type, flags]) + stream_id.to_bytes(4, "big")
    return header + payload


def read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("peer closed early")
        data += chunk
    return data


def handle(conn):
    read_exact(conn, len(PREFACE))  # client connection preface
    stream_id = None
    end_stream_seen = False
    while not end_stream_seen:
        header = read_exact(conn, 9)
        length = (header[0] << 16) | (header[1] << 8) | header[2]
        frame_type = header[3]
        flags = header[4]
        sid = int.from_bytes(header[5:9], "big") & 0x7fffffff
        payload = read_exact(conn, length) if length else b""
        if frame_type == 0x1:  # HEADERS
            stream_id = sid
            if flags & 0x1:
                end_stream_seen = True
        elif frame_type == 0x0:  # DATA
            if flags & 0x1:
                end_stream_seen = True

    conn.sendall(frame(0x4, 0x0, 0))  # SETTINGS (empty)
    conn.sendall(frame(0x4, 0x1, 0))  # SETTINGS ACK

    resp_headers = build_headers_block([
        (":status", "200"),
        ("content-type", "application/grpc"),
    ])
    conn.sendall(frame(0x1, 0x4, stream_id, resp_headers))  # HEADERS, END_HEADERS

    grpc_payload = b"fake-upstream-payload"
    grpc_frame = bytes([0]) + len(grpc_payload).to_bytes(4, "big") + grpc_payload
    conn.sendall(frame(0x0, 0x0, stream_id, grpc_frame))  # DATA, no END_STREAM

    trailer = build_headers_block([
        ("grpc-status", "0"),
        ("grpc-message", ""),
    ])
    conn.sendall(frame(0x1, 0x4 | 0x1, stream_id, trailer))  # trailer HEADERS, END_STREAM


srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", PORT))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PYEOF
backend_pid=$!
sleep 1

"$binary" --port "$port_grpc" --grpc-upstream "127.0.0.1:$port_grpc_fake_upstream" \
  --route "path_prefix=/; action=grpc" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2-prior-knowledge --fail --silent \
    "http://127.0.0.1:$port_grpc/healthz" >/dev/null && break
  sleep 1
done

# Raw H2 frame check instead of curl --dump-header: curl 7.76.1 drops
# trailers from its header dump when the final HEADERS frame arrives
# in a separate recv from the DATA payload (verified with an
# LD_PRELOAD recv trace: the grpc-status: 0 HEADERS frame was on the
# wire in 30/30 runs, present in the dump only when coalesced), which
# made this section flaky under full-suite scheduling. Decoding the
# frames directly (HPACK via the system libnghttp2 Magnus already
# links) asserts what magnus actually sent.
PYTHONPATH="$web_root" python3 - "$port_grpc" <<'PYEOF'
import socket
import sys

from h2_raw import HpackDecoder, PREFACE, build_headers_block, frame, read_frame

port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(PREFACE)
s.sendall(frame(0x4, 0x0, 0))  # client SETTINGS (empty)
req_headers = build_headers_block([
    (":method", "POST"), (":scheme", "http"), (":authority", "x"),
    (":path", "/echo.Echo/SayHello"),
])
s.sendall(frame(0x1, 0x4 | 0x1, 1, req_headers))  # END_HEADERS|END_STREAM, no body

headers, body = [], bytearray()
try:
    with HpackDecoder() as dec:
        while True:
            kind, flags, sid, payload = read_frame(s)
            if kind == 4 and not flags & 1:
                s.sendall(frame(4, 1, 0))
            assert kind not in (3, 7), (kind, payload)
            if sid != 1 or kind == 8:
                continue
            if kind == 1:
                assert flags in (4, 5), flags
                headers.append(dec.decode(payload))
            else:
                assert kind == 0 and flags == 0 and len(headers) == 1
                body.extend(payload)
            if flags & 1:
                break
    initial, trailers = headers
    assert (b":status", b"200") in initial, initial
    assert (b"content-type", b"application/grpc") in initial, initial
    assert [v for k, v in trailers if k == b"grpc-status"] == [b"0"], trailers
    assert body == bytes([0, 0, 0, 0, 21]) + b"fake-upstream-payload", body
finally:
    s.close()
PYEOF

# HTTP/1.1 against the same action=grpc route: an explicit error, never
# silently mis-served as static/proxy.
h1_status=$(curl --http1.1 --silent --output /dev/null --write-out '%{http_code}' \
  -X POST "http://127.0.0.1:$port_grpc/echo.Echo/SayHello")
test "$h1_status" = '505'

"$binary" --port "$port_grpc_bad" --grpc-upstream "127.0.0.1:$((port_grpc_fake_upstream + 500))" \
  --route "path_prefix=/; action=grpc" 2>>"$log" &
backend2_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2-prior-knowledge --fail --silent \
    "http://127.0.0.1:$port_grpc_bad/healthz" >/dev/null && break
  sleep 1
done
# Total gateway failure (no reachable upstream at all) is still answered
# with :status 200 -- a real gRPC client treats any other :status as a
# *transport* failure, not the RPC-level outcome grpc-status conveys, so
# magnus must never send a raw 502/504 here (see magnus_h2_grpc_fail()'s
# own comment).
bad_status=$(curl --http2-prior-knowledge --silent --output /dev/null \
  --write-out '%{http_code}' -X POST \
  "http://127.0.0.1:$port_grpc_bad/echo.Echo/SayHello")
test "$bad_status" = '200'

# Streaming (roadmap 2c-2): the upstream leg sends its response DATA in
# two separately-timed chunks (a real sleep in between) before its
# trailer; a raw socket client (stdlib-only, reading the SAME connection
# it sent the request on) observes two separate recv()s with a
# measurable gap between them, proving magnus relayed each chunk to the
# real client as it arrived rather than buffering the whole response
# first (2c-1's own shape) -- the deeper RPC-level semantics of
# client-/server-streaming and bidi (multiple messages each direction,
# genuinely interleaved over time) were verified live against a real
# grpcio client and server, not part of this permanent suite, per the
# same no-new-pip-dependency precedent 2c-1 already established.
python3 - "$port_grpc_stream_fake_upstream" >"$web_root/grpc-stream-fake-upstream.log" 2>&1 <<'PYEOF' &
import socket
import sys
import threading
import time

PORT = int(sys.argv[1])
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def hpack_string(s):
    b = s.encode() if isinstance(s, str) else s
    assert len(b) < 127
    return bytes([len(b)]) + b


def hpack_literal_new_name(name, value):
    return b"\x00" + hpack_string(name) + hpack_string(value)


def build_headers_block(pairs):
    return b"".join(hpack_literal_new_name(k, v) for k, v in pairs)


def frame(frame_type, flags, stream_id, payload=b""):
    length = len(payload)
    header = bytes([(length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff,
                     frame_type, flags]) + stream_id.to_bytes(4, "big")
    return header + payload


def read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("peer closed early")
        data += chunk
    return data


def handle(conn):
    read_exact(conn, len(PREFACE))
    stream_id = None
    end_stream_seen = False
    while not end_stream_seen:
        header = read_exact(conn, 9)
        length = (header[0] << 16) | (header[1] << 8) | header[2]
        frame_type = header[3]
        flags = header[4]
        sid = int.from_bytes(header[5:9], "big") & 0x7fffffff
        read_exact(conn, length) if length else b""
        if frame_type == 0x1:
            stream_id = sid
            if flags & 0x1:
                end_stream_seen = True
        elif frame_type == 0x0:
            if flags & 0x1:
                end_stream_seen = True

    conn.sendall(frame(0x4, 0x0, 0))
    conn.sendall(frame(0x4, 0x1, 0))

    resp_headers = build_headers_block([
        (":status", "200"),
        ("content-type", "application/grpc"),
    ])
    conn.sendall(frame(0x1, 0x4, stream_id, resp_headers))

    for chunk_text in ("first-chunk", "second-chunk"):
        payload = chunk_text.encode()
        grpc_frame = bytes([0]) + len(payload).to_bytes(4, "big") + payload
        conn.sendall(frame(0x0, 0x0, stream_id, grpc_frame))
        time.sleep(0.2)

    trailer = build_headers_block([("grpc-status", "0"), ("grpc-message", "")])
    conn.sendall(frame(0x1, 0x4 | 0x1, stream_id, trailer))


srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", PORT))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PYEOF
backend3_pid=$!
sleep 1

"$binary" --port "$port_grpc_stream" \
  --grpc-upstream "127.0.0.1:$port_grpc_stream_fake_upstream" \
  --route "path_prefix=/; action=grpc" 2>>"$log" &
backend4_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2-prior-knowledge --fail --silent \
    "http://127.0.0.1:$port_grpc_stream/healthz" >/dev/null && break
  sleep 1
done

python3 - "$port_grpc_stream" <<'PYEOF'
import socket
import sys
import time

port = int(sys.argv[1])
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def hpack_string(s):
    b = s.encode() if isinstance(s, str) else s
    assert len(b) < 127
    return bytes([len(b)]) + b


def hpack_literal_new_name(name, value):
    return b"\x00" + hpack_string(name) + hpack_string(value)


def build_headers_block(pairs):
    return b"".join(hpack_literal_new_name(k, v) for k, v in pairs)


def frame(frame_type, flags, stream_id, payload=b""):
    length = len(payload)
    header = bytes([(length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff,
                     frame_type, flags]) + stream_id.to_bytes(4, "big")
    return header + payload


s = socket.create_connection(("127.0.0.1", port))
s.sendall(PREFACE)
s.sendall(frame(0x4, 0x0, 0))  # client SETTINGS (empty)
req_headers = build_headers_block([
    (":method", "POST"), (":scheme", "http"), (":authority", "x"),
    (":path", "/stream.Test/Chunks"), ("te", "trailers"),
    ("content-type", "application/grpc"),
])
s.sendall(frame(0x1, 0x4 | 0x1, 1, req_headers))  # END_HEADERS|END_STREAM, no body

arrivals = []
start = time.monotonic()
buf = b""


def recv_frame():
    global buf
    while len(buf) < 9:
        more = s.recv(4096)
        assert more, "connection closed early"
        buf += more
    length = (buf[0] << 16) | (buf[1] << 8) | buf[2]
    frame_type = buf[3]
    while len(buf) < 9 + length:
        more = s.recv(4096)
        assert more, "connection closed early"
        buf += more
    payload = buf[9:9 + length]
    buf = buf[9 + length:]
    return frame_type, payload


data_chunks = 0
while data_chunks < 2:
    frame_type, payload = recv_frame()
    if frame_type == 0x0:  # DATA
        data_chunks += 1
        arrivals.append(time.monotonic() - start)

gap = arrivals[1] - arrivals[0]
# The two chunks were sent 0.2s apart by the fake upstream; a generous
# floor (0.1s) comfortably separates genuine incremental relay from a
# buffer-then-send implementation, which would deliver both back-to-back
# (gap near zero) regardless of the upstream's own timing.
assert gap > 0.1, "response chunks arrived back-to-back, not streamed incrementally: gap=%r" % gap
print("grpc: response streaming gap=%.3fs (incremental, not buffered)" % gap)
PYEOF

kill -TERM "$backend4_pid" 2>/dev/null
wait "$backend4_pid" 2>/dev/null || true
backend4_pid=
kill -TERM "$backend3_pid" 2>/dev/null
wait "$backend3_pid" 2>/dev/null || true
backend3_pid=

# grpc-timeout deadline propagation (roadmap 2c-3): the upstream leg
# takes 3 real seconds to answer at all; a raw socket client (no
# grpc-python, no client-side timer of its own -- see this block's own
# comment on why that matters) sends grpc-timeout: 500m and asserts a
# response arrives well under 3s, proving magnus's own periodic sweep
# (magnus_expire_proxies()) enforced the client-supplied deadline rather
# than ever waiting on the (much later) upstream response. The deeper
# semantic content (a real client library decoding the response as
# DEADLINE_EXCEEDED, and an ample timeout letting the same slow-but-
# within-budget RPC succeed normally) was verified live against a real
# grpcio client, not part of this permanent suite, per the same
# no-new-pip-dependency precedent 2c-1 already established.
python3 - "$port_grpc_slow_fake_upstream" >"$web_root/grpc-slow-fake-upstream.log" 2>&1 <<'PYEOF' &
import socket
import sys
import threading
import time

PORT = int(sys.argv[1])
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def hpack_string(s):
    b = s.encode() if isinstance(s, str) else s
    assert len(b) < 127
    return bytes([len(b)]) + b


def hpack_literal_new_name(name, value):
    return b"\x00" + hpack_string(name) + hpack_string(value)


def build_headers_block(pairs):
    return b"".join(hpack_literal_new_name(k, v) for k, v in pairs)


def frame(frame_type, flags, stream_id, payload=b""):
    length = len(payload)
    header = bytes([(length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff,
                     frame_type, flags]) + stream_id.to_bytes(4, "big")
    return header + payload


def read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("peer closed early")
        data += chunk
    return data


def handle(conn):
    read_exact(conn, len(PREFACE))
    stream_id = None
    end_stream_seen = False
    while not end_stream_seen:
        header = read_exact(conn, 9)
        length = (header[0] << 16) | (header[1] << 8) | header[2]
        frame_type = header[3]
        flags = header[4]
        sid = int.from_bytes(header[5:9], "big") & 0x7fffffff
        read_exact(conn, length) if length else b""
        if frame_type == 0x1:
            stream_id = sid
            if flags & 0x1:
                end_stream_seen = True
        elif frame_type == 0x0:
            if flags & 0x1:
                end_stream_seen = True

    conn.sendall(frame(0x4, 0x0, 0))
    conn.sendall(frame(0x4, 0x1, 0))
    time.sleep(3.0)
    try:
        resp_headers = build_headers_block([
            (":status", "200"), ("content-type", "application/grpc"),
        ])
        conn.sendall(frame(0x1, 0x4, stream_id, resp_headers))
        payload = b"too-late"
        grpc_frame = bytes([0]) + len(payload).to_bytes(4, "big") + payload
        conn.sendall(frame(0x0, 0x0, stream_id, grpc_frame))
        trailer = build_headers_block([("grpc-status", "0"), ("grpc-message", "")])
        conn.sendall(frame(0x1, 0x4 | 0x1, stream_id, trailer))
    except OSError:
        pass  # client (magnus) already gave up and closed -- expected


srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", PORT))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PYEOF
backend3_pid=$!
sleep 1

"$binary" --port "$port_grpc_slow" \
  --grpc-upstream "127.0.0.1:$port_grpc_slow_fake_upstream" \
  --route "path_prefix=/; action=grpc" 2>>"$log" &
backend4_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2-prior-knowledge --fail --silent \
    "http://127.0.0.1:$port_grpc_slow/healthz" >/dev/null && break
  sleep 1
done

python3 - "$port_grpc_slow" <<'PYEOF'
import socket
import sys
import time

port = int(sys.argv[1])
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def hpack_string(s):
    b = s.encode() if isinstance(s, str) else s
    assert len(b) < 127
    return bytes([len(b)]) + b


def hpack_literal_new_name(name, value):
    return b"\x00" + hpack_string(name) + hpack_string(value)


def build_headers_block(pairs):
    return b"".join(hpack_literal_new_name(k, v) for k, v in pairs)


def frame(frame_type, flags, stream_id, payload=b""):
    length = len(payload)
    header = bytes([(length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff,
                     frame_type, flags]) + stream_id.to_bytes(4, "big")
    return header + payload


def read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        assert chunk, "connection closed early"
        data += chunk
    return data


s = socket.create_connection(("127.0.0.1", port))
s.sendall(PREFACE)
s.sendall(frame(0x4, 0x0, 0))
req_headers = build_headers_block([
    (":method", "POST"), (":scheme", "http"), (":authority", "x"),
    (":path", "/slow.Test/Wait"), ("te", "trailers"),
    ("content-type", "application/grpc"), ("grpc-timeout", "500m"),
])
s.sendall(frame(0x1, 0x4 | 0x1, 1, req_headers))

start = time.monotonic()
# Read frames (ignoring the two SETTINGS-shaped ones nghttp2 sends first)
# until something HEADERS/RST_STREAM-shaped for our stream arrives.
while True:
    header = read_exact(s, 9)
    length = (header[0] << 16) | (header[1] << 8) | header[2]
    frame_type = header[3]
    read_exact(s, length) if length else b""
    if frame_type in (0x1, 0x3):  # HEADERS or RST_STREAM
        break

elapsed = time.monotonic() - start
print("grpc: deadline response at t=%.3fs (upstream answers at 3.0s)" % elapsed)
assert elapsed < 2.0, (
    "response took %.3fs -- grpc-timeout: 500m was not enforced by magnus's "
    "own sweep (it waited for the slow upstream instead)" % elapsed)
PYEOF

kill -TERM "$backend4_pid" 2>/dev/null
wait "$backend4_pid" 2>/dev/null || true
backend4_pid=
kill -TERM "$backend3_pid" 2>/dev/null
wait "$backend3_pid" 2>/dev/null || true
backend3_pid=

# Routing/observability/affinity polish (roadmap 2c-4): two distinguishable
# fake upstreams (each answers with its own endpoint id in the response
# body) behind one magnus instance with two grpc_upstream entries and a
# route matched by `header_prefix:content-type=application/grpc` instead
# of a catch-all path_prefix -- proving the new condition actually gates
# dispatch, not just that action=grpc still works once matched.
magnus_grpc_multi_fake_upstream() {
  python3 - "$1" "$2" >>"$web_root/grpc-multi-upstream.log" 2>&1 <<'PYEOF' &
import socket
import sys
import threading

PORT = int(sys.argv[1])
ENDPOINT_ID = sys.argv[2]
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def hpack_string(s):
    b = s.encode() if isinstance(s, str) else s
    assert len(b) < 127
    return bytes([len(b)]) + b


def hpack_literal_new_name(name, value):
    return b"\x00" + hpack_string(name) + hpack_string(value)


def build_headers_block(pairs):
    return b"".join(hpack_literal_new_name(k, v) for k, v in pairs)


def frame(frame_type, flags, stream_id, payload=b""):
    length = len(payload)
    header = bytes([(length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff,
                     frame_type, flags]) + stream_id.to_bytes(4, "big")
    return header + payload


def read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("peer closed early")
        data += chunk
    return data


def handle(conn):
    # Loops for as many RPCs as arrive on this one connection, not just
    # one -- magnus pools/multiplexes its upstream gRPC connections
    # (roadmap 2c-5) rather than opening a fresh one per RPC, so the
    # affinity test below (repeat calls carrying the same sticky cookie)
    # genuinely exercises connection *reuse*, exactly like a real gRPC
    # server would ever expect. Sends its own initial SETTINGS once, right
    # after the connection preface, not per-RPC.
    read_exact(conn, len(PREFACE))
    conn.sendall(frame(0x4, 0x0, 0))
    conn.sendall(frame(0x4, 0x1, 0))
    while True:
        stream_id = None
        end_stream_seen = False
        while not end_stream_seen:
            header = read_exact(conn, 9)
            length = (header[0] << 16) | (header[1] << 8) | header[2]
            frame_type = header[3]
            flags = header[4]
            sid = int.from_bytes(header[5:9], "big") & 0x7fffffff
            read_exact(conn, length) if length else b""
            if frame_type == 0x1:
                stream_id = sid
                if flags & 0x1:
                    end_stream_seen = True
            elif frame_type == 0x0:
                if flags & 0x1:
                    end_stream_seen = True

        resp_headers = build_headers_block([
            (":status", "200"), ("content-type", "application/grpc"),
        ])
        conn.sendall(frame(0x1, 0x4, stream_id, resp_headers))
        payload = ("endpoint-" + ENDPOINT_ID).encode()
        grpc_frame = bytes([0]) + len(payload).to_bytes(4, "big") + payload
        conn.sendall(frame(0x0, 0x0, stream_id, grpc_frame))
        trailer = build_headers_block([("grpc-status", "0"), ("grpc-message", "")])
        conn.sendall(frame(0x1, 0x4 | 0x1, stream_id, trailer))


srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", PORT))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PYEOF
}
magnus_grpc_multi_fake_upstream "$port_grpc_multi_a" A
backend4_pid=$!
magnus_grpc_multi_fake_upstream "$port_grpc_multi_b" B
backend5_pid=$!
sleep 1

"$binary" --port "$port_grpc_multi" \
  --grpc-upstream "127.0.0.1:$port_grpc_multi_a:1" \
  --grpc-upstream "127.0.0.1:$port_grpc_multi_b:1" \
  --route "header_prefix:content-type=application/grpc; action=grpc" \
  --access-log on 2>>"$log" &
backend3_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2-prior-knowledge --fail --silent \
    "http://127.0.0.1:$port_grpc_multi/healthz" >/dev/null && break
  sleep 1
done

# header_prefix actually gates dispatch: a content-type carrying a codec
# suffix (never an exact match for "application/grpc") still matches, and
# a request with no grpc-shaped content-type at all falls through to
# ordinary (here: 404, no root configured) dispatch instead.
prefix_status=$(curl --http2-prior-knowledge --silent --output /dev/null \
  --write-out '%{http_code}' -X POST -H 'content-type: application/grpc+proto' \
  -H 'te: trailers' "http://127.0.0.1:$port_grpc_multi/echo.Echo/SayHello")
test "$prefix_status" = '200'
no_match_status=$(curl --http2-prior-knowledge --silent --output /dev/null \
  --write-out '%{http_code}' "http://127.0.0.1:$port_grpc_multi/echo.Echo/SayHello")
test "$no_match_status" = '404'

# Session affinity: capture the Set-Cookie magnus issues on a first call
# (no cookie jar yet), then confirm every subsequent call carrying it
# sticks to the exact same endpoint rather than round-robining -- proven
# by the response body itself naming which fake upstream answered.
cookie_jar="$web_root/grpc-affinity-cookies.txt"
first_body=$(curl --http2-prior-knowledge --fail --silent -X POST \
  -H 'content-type: application/grpc' -H 'te: trailers' \
  --data-binary $'\x00\x00\x00\x00\x00' -c "$cookie_jar" \
  "http://127.0.0.1:$port_grpc_multi/echo.Echo/SayHello" | tail -c 10)
for attempt in 1 2 3 4; do
  sticky_body=$(curl --http2-prior-knowledge --fail --silent -X POST \
    -H 'content-type: application/grpc' -H 'te: trailers' \
    --data-binary $'\x00\x00\x00\x00\x00' -b "$cookie_jar" \
    "http://127.0.0.1:$port_grpc_multi/echo.Echo/SayHello" | tail -c 10)
  test "$sticky_body" = "$first_body"
done

# grpc-status-aware access logging and /metrics: the access log line for
# a successful gRPC call carries a real grpc_status=0 field, and /metrics
# reports the same outcome under magnus_grpc_status_total{code="0"} --
# neither of which existed before 2c-4 (every gRPC response's wire
# :status is always 200, so status= alone could never distinguish success
# from failure for this traffic).
grep -q 'target=/echo\.Echo/SayHello.*grpc_status=0' "$log"
metrics_body=$(curl --silent "http://127.0.0.1:$port_grpc_multi/metrics")
echo "$metrics_body" | grep -q '^magnus_grpc_status_total{code="0"} [1-9][0-9]*$'
echo "grpc: routing/affinity/observability ok"

kill -TERM "$backend3_pid" 2>/dev/null
wait "$backend3_pid" 2>/dev/null || true
backend3_pid=
kill -TERM "$backend5_pid" 2>/dev/null
wait "$backend5_pid" 2>/dev/null || true
backend5_pid=
kill -TERM "$backend4_pid" 2>/dev/null
wait "$backend4_pid" 2>/dev/null || true
backend4_pid=

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend2_pid" 2>/dev/null
wait "$backend2_pid" 2>/dev/null || true
backend2_pid=
kill -TERM "$backend_pid" 2>/dev/null
wait "$backend_pid" 2>/dev/null || true
backend_pid=
echo "grpc: ok"

# Reverse-proxy cache (roadmap 2d-1): opt-in per route via
# `action=proxy; cache=on`. hits.txt below is a plain byte-counter file
# the fake upstream appends to on every request it actually receives --
# the simplest possible way to prove a HIT/REVALIDATED response never
# touched the upstream at all, without needing a stateful protocol of its
# own.
port_cache=$((port + 60))
upstream_cache=$((port + 61))
port_cache_off=$((port + 62))
hits_file="$web_root/cache-hits.txt"
: > "$hits_file"
python3 -c "
import http.server, threading

HITS_FILE = '$hits_file'
STATE = {'body': b'hello-v1', 'changed': False}
LOCK = threading.Lock()

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def _record(self):
        with LOCK, open(HITS_FILE, 'a') as f:
            f.write('x')

    def do_GET(self):
        # The active-health probe GETs '/' once at startup; when it
        # lands is a race against the exact-hit-count assertions
        # below, so it must not be recorded as a cache-test hit.
        if self.path != '/':
            self._record()
        with LOCK:
            body = STATE['body']
            changed = STATE['changed']
        if self.path == '/cacheable':
            self.send_response(200)
            self.send_header('Cache-Control', 'max-age=60')
            self.send_header('ETag', '\"v1\"')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/no-store':
            self.send_response(200)
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/with-cookie':
            self.send_response(200)
            self.send_header('Cache-Control', 'max-age=60')
            self.send_header('Set-Cookie', 'sess=abc')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/revalidate':
            inm = self.headers.get('If-None-Match')
            if changed:
                newbody = b'hello-v2'
                self.send_response(200)
                self.send_header('Cache-Control', 'max-age=60')
                self.send_header('ETag', '\"v2\"')
                self.send_header('Content-Length', str(len(newbody)))
                self.end_headers()
                self.wfile.write(newbody)
            elif inm == '\"v1\"':
                self.send_response(304)
                self.send_header('Cache-Control', 'max-age=1')
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header('Cache-Control', 'max-age=1')
                self.send_header('ETag', '\"v1\"')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        elif self.path == '/change':
            with LOCK:
                STATE['changed'] = True
            self.send_response(200)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'ok')
        elif self.path in (
            # cycle0431 RT-134: the non-canonical spellings below used to
            # be answered from the canonical entry's cache slot and so
            # never reached an origin at all. They are cache BYPASSES now
            # -- relayed verbatim -- so the origin has to have an answer
            # for each, and the body is the raw target it received, which
            # is what makes 'the key named the URI that was fetched'
            # measurable from the client side.
            # NOTE: a LEADING '//' cannot appear in this list, because
            # http.server resolves self.path with urlsplit(), which reads
            # `//a/./x` as an authority and reports it as `/a/./x`. That is
            # this fixture's URL parser, not magnus's relay -- the wire-
            # verbatim claim for that spelling is carried by
            # tests/test-pentest.sh RT-134, whose origin is a raw socket.
            # `/a/./x?k=1` below is what this origin reports for the
            # `//a/./x?k=1` probe.
            '/a/../a/x?k=1', '/%61/x?k=1', '/a//x?k=1', '/a%2fx?k=1',
            '/a/./x?k=1',
            '/dir/.', '/dir/sub/..',
            '/a/%2e%2e/x', '/a/./%252e%252e/x', '/%2561//x',
        ):
            payload = b'raw:' + self.path.encode()
            self.send_response(200)
            self.send_header('Cache-Control', 'max-age=60')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path in (
            '/a/x?k=1', '/a/x?k=2', '/dir/', '/dir',
            '/a%3Fb', '/a?b', '/x', '/a/%252e%252e/x', '/%2561/x',
        ):
            bodies = {
                '/a/x?k=1': b'ax-k1',
                '/a/x?k=2': b'ax-k2',
                '/dir/': b'dir-slash',
                '/dir': b'dir-plain',
                '/a%3Fb': b'path-qmark',
                '/a?b': b'real-query',
                '/x': b'root-x',
                '/a/%252e%252e/x': b'double-enc-dotdot',
                '/%2561/x': b'double-enc-a',
            }
            payload = bodies[self.path]
            self.send_response(200)
            self.send_header('Cache-Control', 'max-age=60')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()

    def log_message(self, *a): pass

http.server.ThreadingHTTPServer(('127.0.0.1', $upstream_cache), Handler).serve_forever()
" >/dev/null 2>&1 &
backend6_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$upstream_cache/cacheable" >/dev/null && break
  sleep 1
done

# --health-check-interval is pushed out to effectively "never, within this
# test's runtime": roadmap 2f's active probe is now a real HTTP GET that
# reaches this fake upstream's own request handler (unlike the pre-2f
# bare TCP connect(), which never did), so an unthrottled default would
# increment hits_file in the background and corrupt the exact-hit-count
# assertions below.
"$binary" --port "$port_cache" --upstream "127.0.0.1:$upstream_cache" \
  --route "path_prefix=/; action=proxy; cache=on" \
  --health-check-interval 3600 \
  --access-log on 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --http2-prior-knowledge --fail --silent \
    "http://127.0.0.1:$port_cache/healthz" >/dev/null && break
  sleep 1
done

# A fresh GET goes to the upstream and gets stored; a repeat GET is
# answered entirely from the cache -- X-Cache: HIT, identical body, and
# critically zero additional bytes in hits_file (the fake upstream's own
# per-request marker).
cache_body1="$web_root/cache-body1"
cache_hdrs1="$web_root/cache-hdrs1"
curl --silent --dump-header "$cache_hdrs1" --output "$cache_body1" \
  "http://127.0.0.1:$port_cache/cacheable"
grep -qi '^HTTP/1.1 200' "$cache_hdrs1"
! grep -qi '^X-Cache:' "$cache_hdrs1"
hits_after_first=$(wc -c < "$hits_file")

cache_body2="$web_root/cache-body2"
cache_hdrs2="$web_root/cache-hdrs2"
curl --silent --dump-header "$cache_hdrs2" --output "$cache_body2" \
  "http://127.0.0.1:$port_cache/cacheable"
grep -qi '^X-Cache: HIT' "$cache_hdrs2"
diff "$cache_body1" "$cache_body2"
test "$(wc -c < "$hits_file")" = "$hits_after_first"

# Same entry served to an HTTP/2 client too -- one shared cache, not one
# per protocol.
h2_hdrs="$web_root/cache-h2-hdrs"
h2_body="$web_root/cache-h2-body"
curl --http2-prior-knowledge --silent --dump-header "$h2_hdrs" \
  --output "$h2_body" "http://127.0.0.1:$port_cache/cacheable"
grep -qi '^x-cache: HIT' "$h2_hdrs"
diff "$cache_body1" "$h2_body"
test "$(wc -c < "$hits_file")" = "$hits_after_first"

# Cache key normalization and the RT-134 key-vs-fetched-URI gate (H1 + H2).
#
# The key still folds exactly the two things it can fold without ever
# disagreeing with the URI the gateway actually fetched: the Host's ASCII
# case (RFC 9110 4.2.3 makes it insensitive, and route matching already
# folds it) and nothing else about the query string, which rides into the
# key byte for byte because it rides onto the upstream request line byte
# for byte.
#
# Every *path* spelling that normalization would have to CHANGE is now a
# cache bypass instead of a shared slot. cycle0431 RT-134 measured the
# 2.72.0 baseline computing the key from the normalized path while handing
# the origin the raw request-target: `/evil/../x` was fetched from the
# origin as `/evil/../x` and stored under the key for `/x`, then served to
# the next client who asked for `/x` as an `X-Cache: HIT` -- 12 of 12
# probes poisoned on H1, cleartext h2, TLS h2 and H3. A non-canonical
# target is therefore relayed verbatim, is never answered from the cache,
# and is never stored in it, so the key can only ever name the URI that
# was fetched. Normalization itself is untouched (the key FORM, including
# the single-pass decode and the %3F unit separator, is pinned by
# tests/test-cache.c); what changed is which requests may use the cache.
norm_hdrs="$web_root/cache-norm-hdrs"
norm_body="$web_root/cache-norm-body"
curl --path-as-is --silent -H "Host: Example.Test:8080" \
  --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/a/x?k=1"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "ax-k1"
norm_hits=$(wc -c < "$hits_file")

# Host case folding survives, on H1 and H2, for the canonical spelling --
# which is also what keeps 'the variants below do not hit' a measurement
# rather than a dead route.
curl --path-as-is --silent -H "Host: example.test:8080" \
  --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/a/x?k=1"
grep -qi '^X-Cache: HIT' "$norm_hdrs"
test "$(cat "$norm_body")" = "ax-k1"
test "$(wc -c < "$hits_file")" = "$norm_hits"
curl --http2-prior-knowledge --path-as-is --silent \
  -H "Host: EXAMPLE.TEST:8080" \
  --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/a/x?k=1"
grep -qi '^x-cache: HIT' "$norm_hdrs"
test "$(cat "$norm_body")" = "ax-k1"
test "$(wc -c < "$hits_file")" = "$norm_hits"

# RT-134: each non-canonical spelling of that very resource reaches the
# origin as itself (the body echoes the raw target), carries no X-Cache at
# all, and is not stored either -- a second identical request is a second
# origin fetch, not a hit on the first.
variant_hits=$norm_hits
for variant in '/a/../a/x?k=1' '/%61/x?k=1' '/a//x?k=1' '/a%2fx?k=1'; do
  for proto in h1 h2; do
    if [ "$proto" = h1 ]; then
      curl --path-as-is --silent -H "Host: example.test:8080" \
        --dump-header "$norm_hdrs" --output "$norm_body" \
        "http://127.0.0.1:$port_cache$variant"
    else
      curl --http2-prior-knowledge --path-as-is --silent \
        -H "Host: EXAMPLE.TEST:8080" \
        --dump-header "$norm_hdrs" --output "$norm_body" \
        "http://127.0.0.1:$port_cache$variant"
    fi
    ! grep -qi '^X-Cache:' "$norm_hdrs"
    test "$(cat "$norm_body")" = "raw:$variant"
    variant_hits=$((variant_hits + 1))
    test "$(wc -c < "$hits_file")" = "$variant_hits"
  done
done

# A LEADING duplicate slash is the same rule, kept as its own probe
# because this fixture's origin cannot echo it: http.server's urlsplit()
# reads `//a/./x` as an authority and reports `/a/./x`, so the body names
# the folded spelling. What is still decisive here is the pair that does
# not depend on the origin's URL parser -- no X-Cache at all, and one more
# origin fetch -- i.e. it was relayed rather than answered from the
# canonical entry. tests/test-pentest.sh RT-134 carries the byte-verbatim
# half of this family against a raw-socket origin.
curl --path-as-is --silent -H "Host: example.test:8080" \
  --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache//a/./x?k=1"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "raw:/a/./x?k=1"
variant_hits=$((variant_hits + 1))
test "$(wc -c < "$hits_file")" = "$variant_hits"

# ...and the canonical entry those probes normalize onto is undisturbed.
curl --path-as-is --silent -H "Host: example.test:8080" \
  --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/a/x?k=1"
grep -qi '^X-Cache: HIT' "$norm_hdrs"
test "$(cat "$norm_body")" = "ax-k1"
test "$(wc -c < "$hits_file")" = "$variant_hits"
norm_hits=$variant_hits

# Query string is preserved in key (distinct query -> miss, distinct body).
curl --path-as-is --silent -H "Host: example.test:8080" \
  --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/a/x?k=2"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "ax-k2"
test "$(wc -c < "$hits_file")" = "$((norm_hits + 1))"

# Trailing dot-segments still NORMALIZE to a trailing '/' (so the key for
# `/dir/.` is the key for `/dir/`, which is what test-cache.c pins), but
# RT-134 makes them bypasses rather than shared slots: the origin sees the
# dot-segment spelling it was actually asked for. `/dir/` and `/dir` remain
# two distinct cacheable resources.
curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/dir/"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "dir-slash"
dir_hits=$(wc -c < "$hits_file")
for variant in '/dir/.' '/dir/sub/..'; do
  curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
    "http://127.0.0.1:$port_cache$variant"
  ! grep -qi '^X-Cache:' "$norm_hdrs"
  test "$(cat "$norm_body")" = "raw:$variant"
  dir_hits=$((dir_hits + 1))
  test "$(wc -c < "$hits_file")" = "$dir_hits"
done
curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/dir/"
grep -qi '^X-Cache: HIT' "$norm_hdrs"
test "$(cat "$norm_body")" = "dir-slash"
test "$(wc -c < "$hits_file")" = "$dir_hits"
curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/dir"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "dir-plain"

# Encoded '?' (%3F) in path must not collide with query delimiter '?' --
# the key's own 0x1F unit separator (src/magnus_cache.h) is what keeps the
# two apart, and since RT-134 the `%3F` spelling is additionally a bypass
# (a percent-escape is never canonical), so BOTH sides are a miss here and
# the two bodies prove they were never the same resource.
curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/a%3Fb"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "path-qmark"
curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/a?b"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "real-query"

# Double-encoding policy: percent-decoding is still strictly single-pass,
# so `/a/%252e%252e/x` normalizes to the literal `/a/%2e%2e/x` and never
# collapses into `/x` -- that key form is pinned byte-exactly by
# tests/test-cache.c. From the wire, RT-134 makes the whole family a
# bypass: a path carrying ANY percent-escape is non-canonical by
# definition, so each spelling reaches the origin as itself and nothing in
# this family is served from or stored in the cache. That is the same
# conclusion the single-decode rule reached (no collapse into `/x`),
# reached one layer earlier and without a cache slot in between -- and it
# is what makes `/x` below provably untouched by any of them.
curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/x"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "root-x"
dbl_hits=$(wc -c < "$hits_file")

curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/a/%2e%2e/x"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "raw:/a/%2e%2e/x"
dbl_hits=$((dbl_hits + 1))
test "$(wc -c < "$hits_file")" = "$dbl_hits"

curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/a/%252e%252e/x"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "double-enc-dotdot"
dbl_hits2=$(wc -c < "$hits_file")
test "$dbl_hits2" = "$((dbl_hits + 1))"

curl --http2-prior-knowledge --path-as-is --silent \
  --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/a/./%252e%252e/x"
! grep -qi '^x-cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "raw:/a/./%252e%252e/x"
dbl_hits2=$((dbl_hits2 + 1))
test "$(wc -c < "$hits_file")" = "$dbl_hits2"

curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/%2561/x"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "double-enc-a"
dbl_hits3=$(wc -c < "$hits_file")
curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/%2561//x"
! grep -qi '^X-Cache:' "$norm_hdrs"
test "$(cat "$norm_body")" = "raw:/%2561//x"
dbl_hits3=$((dbl_hits3 + 1))
test "$(wc -c < "$hits_file")" = "$dbl_hits3"

# `/x` itself -- the canonical spelling the whole family normalizes onto --
# is still exactly where it was, served from the slot it was stored in and
# never touched by any of the probes above.
curl --path-as-is --silent --dump-header "$norm_hdrs" --output "$norm_body" \
  "http://127.0.0.1:$port_cache/x"
grep -qi '^X-Cache: HIT' "$norm_hdrs"
test "$(cat "$norm_body")" = "root-x"
test "$(wc -c < "$hits_file")" = "$dbl_hits3"

# Gate 400 policy for non-normalizable targets remains intact on H1 and H2.
test "$(curl --path-as-is --silent --output /dev/null -w '%{http_code}' \
  "http://127.0.0.1:$port_cache/../x")" = "400"
test "$(curl --http2-prior-knowledge --path-as-is --silent --output /dev/null \
  -w '%{http_code}' "http://127.0.0.1:$port_cache/%2e%2e/x")" = "400"

# no-store, and a response carrying Set-Cookie, are never cached even
# though both are otherwise ordinary 200s -- every call reaches the
# upstream.
before=$(wc -c < "$hits_file")
curl --silent --output /dev/null "http://127.0.0.1:$port_cache/no-store"
curl --silent --output /dev/null "http://127.0.0.1:$port_cache/no-store"
curl --silent --output /dev/null "http://127.0.0.1:$port_cache/with-cookie"
curl --silent --output /dev/null "http://127.0.0.1:$port_cache/with-cookie"
test "$(wc -c < "$hits_file")" = "$((before + 4))"

# Revalidation: a stale entry with an ETag is revalidated via a
# conditional GET (If-None-Match) rather than re-fetched in full -- a 304
# from the origin refreshes freshness and is answered from the *cached*
# body (X-Cache: REVALIDATED), never a second full transfer.
curl --silent --output /dev/null "http://127.0.0.1:$port_cache/revalidate"
sleep 1.2
reval_hdrs="$web_root/cache-reval-hdrs"
reval_body="$web_root/cache-reval-body"
curl --silent --dump-header "$reval_hdrs" --output "$reval_body" \
  "http://127.0.0.1:$port_cache/revalidate"
grep -qi '^X-Cache: REVALIDATED' "$reval_hdrs"
test "$(cat "$reval_body")" = "hello-v1"

# If the origin decides to send fresh content instead of confirming a
# 304, that is treated as an ordinary fetch -- the new content replaces
# the stale entry, and a follow-up call now hits the *new* body.
curl --silent --output /dev/null "http://127.0.0.1:$port_cache/change"
sleep 1.2
curl --silent --output /dev/null "http://127.0.0.1:$port_cache/revalidate"
changed_hdrs="$web_root/cache-changed-hdrs"
changed_body="$web_root/cache-changed-body"
curl --silent --dump-header "$changed_hdrs" --output "$changed_body" \
  "http://127.0.0.1:$port_cache/revalidate"
grep -qi '^X-Cache: HIT' "$changed_hdrs"
test "$(cat "$changed_body")" = "hello-v2"

# /metrics reports real hit/miss/revalidation counters.
cache_metrics=$(curl --silent "http://127.0.0.1:$port_cache/metrics")
echo "$cache_metrics" | grep -qE '^magnus_cache_hits_total [1-9][0-9]*$'
echo "$cache_metrics" | grep -qE '^magnus_cache_revalidated_total [1-9][0-9]*$'

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# A route that never opts in (no cache= at all) never touches the cache,
# even for an otherwise-identical upstream/path -- opt-in is per route,
# never a global default.
"$binary" --port "$port_cache_off" --upstream "127.0.0.1:$upstream_cache" \
  --route "path_prefix=/; action=proxy" --health-check-interval 3600 \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_cache_off/healthz" >/dev/null && break
  sleep 1
done
before=$(wc -c < "$hits_file")
off_hdrs="$web_root/cache-off-hdrs"
curl --silent --dump-header "$off_hdrs" --output /dev/null \
  "http://127.0.0.1:$port_cache_off/cacheable"
curl --silent --dump-header "$off_hdrs" --output /dev/null \
  "http://127.0.0.1:$port_cache_off/cacheable"
! grep -qi '^X-Cache:' "$off_hdrs"
test "$(wc -c < "$hits_file")" = "$((before + 2))"

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend6_pid" 2>/dev/null
wait "$backend6_pid" 2>/dev/null || true
backend6_pid=
echo "cache: hit/miss/revalidate/opt-in ok"

# Advanced load balancing (roadmap 2e-1): `--lb-policy least_conn|ip_hash`,
# both selected only for a *fresh* (non-sticky-cookie) pick -- see
# magnus_policy.h's own top comment. Three backends, labelled A/B/C by
# response body, with A alone answering /slow after a deliberate 2s delay
# so it can be driven "busy" on demand; B and C answer everything
# instantly. Endpoint order (A, B, C) is significant: with every endpoint
# idle, least_conn's own lowest-index tie-break always picks A first.
portA=$((port + 63))
portB=$((port + 64))
portC=$((port + 65))
for spec in "A:$portA" "B:$portB" "C:$portC"; do
  label=${spec%%:*}
  lb_port=${spec##*:}
  python3 -c "
import http.server, time

LABEL = b'$label'

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_GET(self):
        if self.path == '/slow':
            time.sleep(2)
        self.send_response(200)
        self.send_header('Content-Length', str(len(LABEL)))
        self.end_headers()
        self.wfile.write(LABEL)
    def log_message(self, *a): pass

http.server.ThreadingHTTPServer(('127.0.0.1', $lb_port), Handler).serve_forever()
" >/dev/null 2>&1 &
  case "$label" in
    A) backend7_pid=$! ;;
    B) backend8_pid=$! ;;
    C) backend9_pid=$! ;;
  esac
done
for lb_port in "$portA" "$portB" "$portC"; do
  for attempt in 1 2 3 4 5; do
    curl --fail --silent "http://127.0.0.1:$lb_port/" >/dev/null && break
    sleep 1
  done
done

# least_conn: drive A busy via /slow in the background, wait (via /metrics'
# own magnus_upstream_active_requests gauge) until magnus itself has
# actually counted that request as in flight against A -- not a fixed
# sleep -- then two fresh requests must both avoid A, landing on B and C
# instead.
port_lc=$((port + 66))
"$binary" --port "$port_lc" --upstream "127.0.0.1:$portA" \
  --upstream "127.0.0.1:$portB" --upstream "127.0.0.1:$portC" \
  --lb-policy least_conn 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_lc/healthz" >/dev/null && break
  sleep 1
done
slow_body="$web_root/lb-slow-body"
curl --silent --output "$slow_body" "http://127.0.0.1:$port_lc/proxy/slow" &
slow_curl_pid=$!
busy=0
for attempt in $(seq 1 30); do
  if curl --fail --silent "http://127.0.0.1:$port_lc/metrics" \
      | grep -qE "^magnus_upstream_active_requests\{endpoint=\"127\.0\.0\.1:$portA\"\} [1-9]"; then
    busy=1
    break
  fi
  sleep 0.1
done
test "$busy" = 1
first=$(curl --fail --silent "http://127.0.0.1:$port_lc/proxy/")
second=$(curl --fail --silent "http://127.0.0.1:$port_lc/proxy/")
test "$first" != "A"
test "$second" != "A"
case "$first" in B|C) : ;; *) exit 1 ;; esac
case "$second" in B|C) : ;; *) exit 1 ;; esac
wait "$slow_curl_pid"
test "$(cat "$slow_body")" = "A"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# ip_hash: fresh (no MAGNUS_AFFINITY cookie, since each curl invocation
# here is cookie-jar-free) selections from the same source IP must all
# land on the same endpoint, consistently across both HTTP/1.1 and
# HTTP/2 -- one shared rendezvous-hash decision, not one per protocol.
port_ih=$((port + 67))
"$binary" --port "$port_ih" --upstream "127.0.0.1:$portA" \
  --upstream "127.0.0.1:$portB" --upstream "127.0.0.1:$portC" \
  --lb-policy ip_hash 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_ih/healthz" >/dev/null && break
  sleep 1
done
ih_h1a=$(curl --fail --silent "http://127.0.0.1:$port_ih/proxy/1")
ih_h1b=$(curl --fail --silent "http://127.0.0.1:$port_ih/proxy/2")
ih_h2a=$(curl --http2-prior-knowledge --fail --silent "http://127.0.0.1:$port_ih/proxy/3")
ih_h2b=$(curl --http2-prior-knowledge --fail --silent "http://127.0.0.1:$port_ih/proxy/4")
test "$ih_h1a" = "$ih_h1b"
test "$ih_h1a" = "$ih_h2a"
test "$ih_h1a" = "$ih_h2b"
case "$ih_h1a" in A|B|C) : ;; *) exit 1 ;; esac
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

kill -TERM "$backend7_pid" 2>/dev/null
wait "$backend7_pid" 2>/dev/null || true
backend7_pid=
kill -TERM "$backend8_pid" 2>/dev/null
wait "$backend8_pid" 2>/dev/null || true
backend8_pid=
kill -TERM "$backend9_pid" 2>/dev/null
wait "$backend9_pid" 2>/dev/null || true
backend9_pid=
echo "lb: least_conn/ip_hash ok"

# Active health check expansion (roadmap 2f): the `upstream` cluster's
# active probe is now a real HTTP/1.1 GET (health_check_path, success iff
# the response status equals health_check_expected_status) instead of a
# bare TCP connect() -- this backend accepts every connection but always
# answers 500 on "/" and 200 on "/ok", something a bare connect() probe
# could never have told apart. --health-check-interval/--timeout/
# --failure-threshold are all tightened for a fast, deterministic test
# instead of waiting out the multi-second defaults.
port_hc_backend=$((port + 68))
python3 -c "
import http.server

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_GET(self):
        status = 200 if self.path == '/ok' else 500
        self.send_response(status)
        self.send_header('Content-Length', '0')
        self.end_headers()
    def log_message(self, *a): pass

http.server.ThreadingHTTPServer(('127.0.0.1', $port_hc_backend), Handler).serve_forever()
" >/dev/null 2>&1 &
backend10_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_hc_backend/ok" >/dev/null && break
  sleep 1
done

# Default health_check_path ("/") hits the always-500 branch: active
# checking alone (no proxy traffic sent at all, same M3 discipline) must
# find this endpoint unhealthy even though it accepts every TCP connect.
port_hc_default=$((port + 69))
"$binary" --port "$port_hc_default" --upstream "127.0.0.1:$port_hc_backend" \
  --health-check-interval 1 --health-check-timeout 1 \
  --health-check-failure-threshold 2 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_hc_default/healthz" >/dev/null && break
  sleep 1
done
hc_unhealthy_seen=0
for attempt in $(seq 1 10); do
  sleep 1
  if curl --fail --silent "http://127.0.0.1:$port_hc_default/metrics" \
      | grep -Eq '^magnus_upstream_endpoints_healthy 0$'; then
    hc_unhealthy_seen=1
    break
  fi
done
test "$hc_unhealthy_seen" = 1
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Same backend, --health-check-path pointed at the 200-answering branch
# instead: the endpoint must stay healthy the whole time, proving the
# path/expected-status knobs actually reach the probe rather than the
# default silently winning.
port_hc_ok=$((port + 70))
"$binary" --port "$port_hc_ok" --upstream "127.0.0.1:$port_hc_backend" \
  --health-check-path /ok --health-check-interval 1 --health-check-timeout 1 \
  --health-check-failure-threshold 2 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_hc_ok/healthz" >/dev/null && break
  sleep 1
done
sleep 4
curl --fail --silent "http://127.0.0.1:$port_hc_ok/metrics" \
  | grep -Eq '^magnus_upstream_endpoints_healthy 1$'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend10_pid" 2>/dev/null
wait "$backend10_pid" 2>/dev/null || true
backend10_pid=

# The gRPC cluster gets active health checking too (TCP-connect only, no
# HTTP GET -- see magnus_health_tick()'s own comment on why): before this
# increment it had none at all, only whatever live traffic happened to
# reveal. Same M3 discipline -- no gRPC traffic sent, only the background
# probe can move magnus_grpc_upstream_healthy.
port_grpc_hc_backend=$((port + 71))
port_grpc_hc=$((port + 72))
"$binary" --port "$port_grpc_hc" \
  --grpc-upstream "127.0.0.1:$port_grpc_hc_backend" \
  --route "path_prefix=/; action=grpc" \
  --health-check-interval 1 --health-check-timeout 1 \
  --health-check-failure-threshold 2 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_grpc_hc/healthz" >/dev/null && break
  sleep 1
done
grpc_hc_unhealthy_seen=0
for attempt in $(seq 1 10); do
  sleep 1
  if curl --fail --silent "http://127.0.0.1:$port_grpc_hc/metrics" \
      | grep -Eq "^magnus_grpc_upstream_healthy\{endpoint=\"127\.0\.0\.1:$port_grpc_hc_backend\"\} 0\$"; then
    grpc_hc_unhealthy_seen=1
    break
  fi
done
test "$grpc_hc_unhealthy_seen" = 1

# Bringing up a plain listener on that port (not a real gRPC server --
# this cluster's active probe is TCP-connect-only, so a bare accept()
# loop is exactly what it is testing) flips it back to healthy purely via
# the background probe.
python3 -m http.server "$port_grpc_hc_backend" --bind 127.0.0.1 \
  --directory "$web_root" >/dev/null 2>&1 &
backend11_pid=$!
grpc_hc_recovered=0
for attempt in $(seq 1 10); do
  sleep 1
  if curl --fail --silent "http://127.0.0.1:$port_grpc_hc/metrics" \
      | grep -Eq "^magnus_grpc_upstream_healthy\{endpoint=\"127\.0\.0\.1:$port_grpc_hc_backend\"\} 1\$"; then
    grpc_hc_recovered=1
    break
  fi
done
test "$grpc_hc_recovered" = 1
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend11_pid" 2>/dev/null
wait "$backend11_pid" 2>/dev/null || true
backend11_pid=
echo "health-check: http-mode/path/expected-status/grpc-coverage ok"

# L4 TCP passthrough (roadmap 3a): a new listener type that never goes
# through magnus_http_parse() at all. portA/portB run a tiny labelled
# echo backend (sends "WELCOME:<label>\n" then echoes "<label>:<data>"
# per chunk received -- good enough to identify which endpoint served a
# given connection, but NOT byte-exact for a payload split across many
# chunks, which is what portPlain -- a true byte-for-byte echo, no
# label -- is for instead).
portA=$((port + 73))
portB=$((port + 74))
portPlain=$((port + 75))
# A and B are deliberately two separate processes, not two threads in one
# -- the health-check portion of this test later kills A on its own to
# simulate a dead backend, which must never take B down with it.
labelled_backend() {
  # exec, not a plain call: the health-check portion of this test kills
  # this backend by PID to simulate it going down, and $! after
  # backgrounding a function call is the subshell running the function,
  # not (without this) the python3 process underneath it -- TERM-ing the
  # subshell alone would leave python3 as an orphaned child still holding
  # the port open, exactly the kind of gap this test is meant to catch
  # elsewhere, not fall into itself.
  exec python3 -c "
import socket, threading

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', $1))
s.listen(50)
def handle(conn):
    conn.sendall(b'WELCOME:$2\n')
    while True:
        data = conn.recv(4096)
        if not data:
            break
        conn.sendall(b'$2:' + data)
    conn.close()
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"
}
labelled_backend "$portA" A >/dev/null 2>&1 &
backend12_pid=$!
labelled_backend "$portB" B >/dev/null 2>&1 &
backend13_pid=$!
python3 -c "
import socket, threading

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', $portPlain))
s.listen(50)
def handle(conn):
    while True:
        data = conn.recv(65536)
        if not data:
            break
        conn.sendall(data)
    conn.close()
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
" >/dev/null 2>&1 &
backend14_pid=$!
for stream_port in "$portA" "$portB" "$portPlain"; do
  for attempt in 1 2 3 4 5; do
    python3 -c "
import socket
s = socket.create_connection(('127.0.0.1', $stream_port), timeout=1)
s.close()
" 2>/dev/null && break
    sleep 1
  done
done

# round_robin (the default): two fresh connections against a two-endpoint
# stream cluster land on both endpoints, and a persistent connection stays
# on the one it was matched to for its whole lifetime (LB decides once
# per connection, not per message -- there is no per-message routing at
# L4 the way there is an HTTP request boundary at L7).
port_rr=$((port + 76))
port_rr_stream=$((port + 77))
"$binary" --port "$port_rr" --stream-listen "$port_rr_stream" \
  --stream-upstream "127.0.0.1:$portA" --stream-upstream "127.0.0.1:$portB" \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_rr/healthz" >/dev/null && break
  sleep 1
done
python3 -c "
import socket

def welcome(port):
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.settimeout(3)
    label = s.recv(4096).decode().strip().split(':')[1]
    return s, label

s1, l1 = welcome($port_rr_stream)
s2, l2 = welcome($port_rr_stream)
assert {l1, l2} == {'A', 'B'}, (l1, l2)
# persistent connection: 5 messages all served by the same endpoint
s1.sendall(b'ping1')
r1 = s1.recv(4096).decode()
s1.sendall(b'ping2')
r2 = s1.recv(4096).decode()
assert r1.startswith(l1 + ':') and r2.startswith(l1 + ':'), (r1, r2)
s1.close()
s2.close()
print('stream: round_robin alternation + persistent-connection stickiness ok')
"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# ip_hash: fresh connections from the same client IP all land on the same
# endpoint (rendezvous hashing, same primitive roadmap 2e-1 already gave
# the h1/h2 proxy cluster -- reused unmodified here, no new LB code).
port_ih=$((port + 78))
port_ih_stream=$((port + 79))
"$binary" --port "$port_ih" --stream-listen "$port_ih_stream" \
  --stream-upstream "127.0.0.1:$portA" --stream-upstream "127.0.0.1:$portB" \
  --stream-lb-policy ip_hash 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_ih/healthz" >/dev/null && break
  sleep 1
done
python3 -c "
import socket

def welcome(port):
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.settimeout(3)
    label = s.recv(4096).decode().strip().split(':')[1]
    s.close()
    return label

labels = [welcome($port_ih_stream) for _ in range(4)]
assert len(set(labels)) == 1, labels
print('stream: ip_hash same-client determinism ok')
"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Byte-exact relay across many MAGNUS_PROXY_BUFFER (16KiB) refills, plus a
# half-close (client shuts its write side down mid-response) still
# delivering the rest of the response before a clean EOF -- the standard
# L4-proxy half-close semantics, not something HTTP has an equivalent of.
port_plain=$((port + 80))
port_plain_stream=$((port + 81))
"$binary" --port "$port_plain" --stream-listen "$port_plain_stream" \
  --stream-upstream "127.0.0.1:$portPlain" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_plain/healthz" >/dev/null && break
  sleep 1
done
python3 -c "
import socket, hashlib, os

s = socket.create_connection(('127.0.0.1', $port_plain_stream), timeout=10)
s.settimeout(10)
payload = os.urandom(300 * 1024)
s.sendall(payload)
s.shutdown(socket.SHUT_WR)
received = b''
while True:
    chunk = s.recv(65536)
    if not chunk:
        break
    received += chunk
s.close()
assert len(received) == len(payload), (len(received), len(payload))
assert hashlib.sha256(received).digest() == hashlib.sha256(payload).digest()
print('stream: byte-exact large-payload relay + half-close ok')
"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Active health check (roadmap 2f, extended to this cluster): killing
# backend A must be found by background probing alone -- no stream
# traffic sent at all, same M3/2f-1 discipline -- and a fresh listener on
# that port must be found again the same way. Also regression-covers the
# MAGNUS_OUTPUT_LIMIT/MAGNUS_METRICS_BUFFER bug this increment's own live
# testing found: a real deployment with the upstream+stream clusters both
# populated pushed /metrics' rendered body past the old 2048-byte ceiling,
# silently emptying the *entire* response rather than just truncating it
# -- checking that the response's own last-ever-emitted line
# (magnus_cache_bytes, cache always being the final block) is present and
# well-formed catches that regression directly.
port_hc_stream=$((port + 82))
port_hc_stream_listen=$((port + 83))
"$binary" --port "$port_hc_stream" --stream-listen "$port_hc_stream_listen" \
  --stream-upstream "127.0.0.1:$portA" --stream-upstream "127.0.0.1:$portB" \
  --health-check-interval 1 --health-check-timeout 1 \
  --health-check-failure-threshold 2 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_hc_stream/healthz" >/dev/null \
    && break
  sleep 1
done
kill -TERM "$backend12_pid"
wait "$backend12_pid" 2>/dev/null || true
backend12_pid=
stream_unhealthy_seen=0
for attempt in $(seq 1 10); do
  sleep 1
  if curl --fail --silent "http://127.0.0.1:$port_hc_stream/metrics" \
      | grep -qE "^magnus_stream_upstream_healthy\{endpoint=\"127\.0\.0\.1:$portA\"\} 0\$"; then
    stream_unhealthy_seen=1
    break
  fi
done
test "$stream_unhealthy_seen" = 1
metrics_intact=$(curl --fail --silent "http://127.0.0.1:$port_hc_stream/metrics")
echo "$metrics_intact" | grep -qE '^magnus_cache_bytes [0-9]+$'
labelled_backend "$portA" A >/dev/null 2>&1 &
backend12_pid=$!
stream_recovered_seen=0
for attempt in $(seq 1 10); do
  sleep 1
  if curl --fail --silent "http://127.0.0.1:$port_hc_stream/metrics" \
      | grep -qE "^magnus_stream_upstream_healthy\{endpoint=\"127\.0\.0\.1:$portA\"\} 1\$"; then
    stream_recovered_seen=1
    break
  fi
done
test "$stream_recovered_seen" = 1
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend12_pid" 2>/dev/null
wait "$backend12_pid" 2>/dev/null || true
backend12_pid=
kill -TERM "$backend13_pid" 2>/dev/null
wait "$backend13_pid" 2>/dev/null || true
backend13_pid=
kill -TERM "$backend14_pid" 2>/dev/null
wait "$backend14_pid" 2>/dev/null || true
backend14_pid=
echo "stream: TCP passthrough (round_robin/ip_hash/byte-exact/health-check) ok"

# TLS passthrough / SNI routing (roadmap 3b): a real TLS ClientHello,
# captured from Python's own ssl module (not hand-typed), is peeked at
# and routed by SNI without magnus ever terminating TLS -- the labelled
# backend's own "WELCOME:<label>\n" banner, followed by the raw
# ClientHello bytes echoed straight back, proves both which endpoint was
# picked *and* that the original ClientHello prefix reached it byte-for-
# byte unmodified (true passthrough, not a translation).
portSniA=$((port + 84))
portSniB=$((port + 85))
portSniDefault=$((port + 86))
labelled_backend "$portSniA" A >/dev/null 2>&1 &
backend15_pid=$!
labelled_backend "$portSniB" B >/dev/null 2>&1 &
backend16_pid=$!
labelled_backend "$portSniDefault" DEFAULT >/dev/null 2>&1 &
backend17_pid=$!
for sni_backend_port in "$portSniA" "$portSniB" "$portSniDefault"; do
  for attempt in 1 2 3 4 5; do
    python3 -c "
import socket
s = socket.create_connection(('127.0.0.1', $sni_backend_port), timeout=1)
s.close()
" 2>/dev/null && break
    sleep 1
  done
done

port_sni=$((port + 87))
port_sni_stream=$((port + 88))
"$binary" --port "$port_sni" --stream-listen "$port_sni_stream" \
  --stream-upstream "127.0.0.1:$portSniDefault" \
  --stream-sni-route "site-a.test 127.0.0.1:$portSniA" \
  --stream-sni-route "*.wild.test 127.0.0.1:$portSniB" \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_sni/healthz" >/dev/null && break
  sleep 1
done
python3 -c "
import socket, ssl, threading

def capture_clienthello(hostname):
    captured = {}
    ready = threading.Event()
    def server():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        captured['port'] = srv.getsockname()[1]
        srv.listen(1)
        ready.set()
        conn, _ = srv.accept()
        captured['bytes'] = conn.recv(65536)
        conn.close()
        srv.close()
    t = threading.Thread(target=server)
    t.start()
    ready.wait()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # TLS verification ON by default: fixture CA via
    # MAGNUS_TEST_CA_FILE; unverified only on explicit
    # MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
    if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
        ctx.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
    else:
        ctx.load_default_certs()
    raw = socket.create_connection(('127.0.0.1', captured['port']), timeout=3)
    try:
        ctx.wrap_socket(raw, server_hostname=hostname)
    except Exception:
        pass
    t.join(timeout=3)
    return captured['bytes']

def send_and_read(payload, target):
    # A single recv() is not guaranteed to capture a large multi-part
    # response in one call -- loop until 'target' bytes have arrived (the
    # labelled backend's own two separate sendall()s: the welcome banner,
    # then the echoed payload) or the connection closes/times out.
    s = socket.create_connection(('127.0.0.1', $port_sni_stream), timeout=5)
    s.settimeout(5)
    s.sendall(payload)
    received = b''
    while len(received) < target:
        chunk = s.recv(65536)
        if not chunk:
            break
        received += chunk
    s.close()
    return received

ch_a = capture_clienthello('site-a.test')
resp_a = send_and_read(ch_a, len(b'WELCOME:A\nA:') + len(ch_a))
assert resp_a.startswith(b'WELCOME:A\n'), resp_a[:40]
assert resp_a[len(b'WELCOME:A\n'):] == b'A:' + ch_a, 'ClientHello not relayed byte-for-byte'

ch_wild = capture_clienthello('foo.wild.test')
resp_wild = send_and_read(ch_wild, len(b'WELCOME:B\n'))
assert resp_wild.startswith(b'WELCOME:B\n'), resp_wild[:40]

# The bare wildcard domain itself must NOT match '*.wild.test' (needs a
# label before the dot -- see magnus_sni_pattern_matches()'s own
# comment), and an unrelated hostname matches nothing either: both fall
# back to the default stream_upstream cluster.
ch_bare = capture_clienthello('wild.test')
resp_bare = send_and_read(ch_bare, len(b'WELCOME:DEFAULT\n'))
assert resp_bare.startswith(b'WELCOME:DEFAULT\n'), resp_bare[:40]

ch_other = capture_clienthello('unrelated.example.org')
resp_other = send_and_read(ch_other, len(b'WELCOME:DEFAULT\n'))
assert resp_other.startswith(b'WELCOME:DEFAULT\n'), resp_other[:40]

# Plain non-TLS traffic (MAGNUS_SNI_NOT_TLS) falls back the same way.
resp_http = send_and_read(b'GET / HTTP/1.1\r\nHost: site-a.test\r\n\r\n',
                          len(b'WELCOME:DEFAULT\n'))
assert resp_http.startswith(b'WELCOME:DEFAULT\n'), resp_http[:40]

print('stream: SNI exact/wildcard/no-match/non-TLS routing ok')
"
curl --fail --silent "http://127.0.0.1:$port_sni/metrics" \
  | grep -qE '^magnus_stream_sni_upstream_healthy\{pattern="site-a\.test",endpoint="127\.0\.0\.1:'"$portSniA"'"\} 1$'
curl --fail --silent "http://127.0.0.1:$port_sni/metrics" \
  | grep -qE '^magnus_stream_sni_upstream_healthy\{pattern="\*\.wild\.test",endpoint="127\.0\.0\.1:'"$portSniB"'"\} 1$'

# A client that never sends enough to resolve SNI at all (nothing sent,
# ever) is not held open forever -- MAGNUS_STREAM_PEEK_TIMEOUT_SECONDS
# gives up and falls back to the default cluster the same way an
# unmatched or malformed ClientHello does.
python3 -c "
import socket, time
s = socket.create_connection(('127.0.0.1', $port_sni_stream), timeout=15)
s.settimeout(15)
start = time.time()
banner = s.recv(4096)
elapsed = time.time() - start
assert banner.startswith(b'WELCOME:DEFAULT\n'), banner[:40]
assert 3 <= elapsed <= 10, elapsed
s.close()
print('stream: SNI peek-timeout fallback ok')
"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend15_pid" 2>/dev/null
wait "$backend15_pid" 2>/dev/null || true
backend15_pid=
kill -TERM "$backend16_pid" 2>/dev/null
wait "$backend16_pid" 2>/dev/null || true
backend16_pid=
kill -TERM "$backend17_pid" 2>/dev/null
wait "$backend17_pid" 2>/dev/null || true
backend17_pid=
echo "stream: TLS passthrough / SNI routing ok"

# PROXY protocol emission: the "PROXY protocol" line item from Phase 3's
# own roadmap headline, not covered by TCP passthrough (3a), TLS
# passthrough (3b), or UDP passthrough (3d) -- magnus here is the
# *emitter*, prefixing its own outbound connection to a backend with a
# preamble identifying the real (source IP, source port) a plain TCP
# relay would otherwise never reveal. Exercised against both the plain
# default stream cluster and an SNI-routed one (roadmap 3b combo), for
# both wire formats.
proxy_protocol_backend() {
  # Same exec discipline as labelled_backend above, for the same PID-kill
  # reason. Parses a PROXY protocol v1 (text) or v2 (binary) preamble off
  # the front of each connection -- if present -- and reports what it
  # found as a single "HDR:<mode>:<src_ip>:<src_port>\n" line (or
  # "HDR:none\n" when no recognizable preamble was present at all, the
  # off-by-default case), followed by the labelled echo of whatever bytes
  # came after the preamble -- same "<label>:<payload>" shape
  # labelled_backend's own plain echo already uses, so a passthrough
  # payload's byte-exactness is checked the same way.
  exec python3 -c "
import socket, threading

V2_SIG = bytes([0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
                0x55, 0x49, 0x54, 0x0A])

def recv_exact(conn, n, buf):
    while len(buf) < n:
        chunk = conn.recv(4096)
        if not chunk:
            raise EOFError
        buf += chunk
    return buf

def handle(conn):
    try:
        buf = recv_exact(conn, 16, b'')
        if buf[:6] == b'PROXY ':
            while b'\r\n' not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    raise EOFError
                buf += chunk
            idx = buf.index(b'\r\n')
            parts = buf[:idx].decode().split()
            remainder = buf[idx + 2:]
            desc = 'v1:%s:%s' % (parts[2], parts[4])
        elif buf[:12] == V2_SIG:
            buf = recv_exact(conn, 16, buf)
            addr_len = (buf[14] << 8) | buf[15]
            buf = recv_exact(conn, 16 + addr_len, buf)
            src_addr = socket.inet_ntoa(buf[16:20])
            src_port = int.from_bytes(buf[24:26], 'big')
            remainder = buf[16 + addr_len:]
            desc = 'v2:%s:%s' % (src_addr, src_port)
        else:
            remainder = buf
            desc = 'none'
        conn.sendall(('HDR:%s\n' % desc).encode())
        if remainder:
            conn.sendall(b'$2:' + remainder)
        while True:
            data = conn.recv(4096)
            if not data:
                break
            conn.sendall(b'$2:' + data)
    except EOFError:
        pass
    except OSError:
        pass
    finally:
        conn.close()

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', $1))
s.listen(50)
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"
}
portPpDefault=$((port + 97))
portPpA=$((port + 98))
proxy_protocol_backend "$portPpDefault" DEFAULT >/dev/null 2>&1 &
backend20_pid=$!
proxy_protocol_backend "$portPpA" A >/dev/null 2>&1 &
backend21_pid=$!
for pp_backend_port in "$portPpDefault" "$portPpA"; do
  for attempt in 1 2 3 4 5; do
    python3 -c "
import socket
s = socket.create_connection(('127.0.0.1', $pp_backend_port), timeout=1)
s.close()
" 2>/dev/null && break
    sleep 1
  done
done

port_pp_v1=$((port + 99))
port_pp_v1_stream=$((port + 100))
"$binary" --port "$port_pp_v1" --stream-listen "$port_pp_v1_stream" \
  --stream-upstream "127.0.0.1:$portPpDefault" \
  --stream-sni-route "site-a.test 127.0.0.1:$portPpA" \
  --stream-proxy-protocol v1 \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_pp_v1/healthz" >/dev/null && break
  sleep 1
done
python3 -c "
import socket, ssl, threading, time

def capture_clienthello(hostname):
    captured = {}
    ready = threading.Event()
    def server():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        captured['port'] = srv.getsockname()[1]
        srv.listen(1)
        ready.set()
        conn, _ = srv.accept()
        captured['bytes'] = conn.recv(65536)
        conn.close()
        srv.close()
    t = threading.Thread(target=server)
    t.start()
    ready.wait()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # TLS verification ON by default: fixture CA via
    # MAGNUS_TEST_CA_FILE; unverified only on explicit
    # MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
    if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
        ctx.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
    else:
        ctx.load_default_certs()
    raw = socket.create_connection(('127.0.0.1', captured['port']), timeout=3)
    try:
        ctx.wrap_socket(raw, server_hostname=hostname)
    except Exception:
        pass
    t.join(timeout=3)
    return captured['bytes']

def send_and_read(payload):
    # A single recv() is not guaranteed to capture the backend's two
    # separate sendall()s (the HDR line, then the labelled echo) in one
    # call -- poll with a short per-call timeout until the connection
    # goes quiet, same reasoning as the SNI test's own send_and_read.
    s = socket.create_connection(('127.0.0.1', $port_pp_v1_stream), timeout=5)
    s.settimeout(0.5)
    local_port = s.getsockname()[1]
    s.sendall(payload)
    received = b''
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            chunk = s.recv(65536)
        except socket.timeout:
            if received:
                break
            continue
        if not chunk:
            break
        received += chunk
    s.close()
    return local_port, received

# Plain non-TLS traffic falls back to the default stream_upstream cluster
# (no stream_sni_route matched a non-TLS payload) -- the preamble must
# still be the literal first bytes on the wire, ahead of the payload.
port1, resp1 = send_and_read(b'GET / HTTP/1.1\r\nHost: site-a.test\r\n\r\n')
expect_hdr1 = ('HDR:v1:127.0.0.1:%d\n' % port1).encode()
assert resp1.startswith(expect_hdr1), (expect_hdr1, resp1[:60])
assert resp1[len(expect_hdr1):] == b'DEFAULT:GET / HTTP/1.1\r\nHost: site-a.test\r\n\r\n', resp1

# SNI-matched traffic (roadmap 3b combo): a real captured TLS ClientHello
# routes to the A cluster, and still gets the PROXY preamble first,
# followed by the exact ClientHello bytes, unmodified, right after it.
ch_a = capture_clienthello('site-a.test')
port2, resp2 = send_and_read(ch_a)
expect_hdr2 = ('HDR:v1:127.0.0.1:%d\n' % port2).encode()
assert resp2.startswith(expect_hdr2), (expect_hdr2, resp2[:60])
assert resp2[len(expect_hdr2):] == b'A:' + ch_a, 'ClientHello not relayed byte-for-byte after PROXY header'

print('stream: PROXY protocol v1 emission (default + SNI-routed clusters, byte-exact) ok')
"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

port_pp_v2=$((port + 101))
port_pp_v2_stream=$((port + 102))
"$binary" --port "$port_pp_v2" --stream-listen "$port_pp_v2_stream" \
  --stream-upstream "127.0.0.1:$portPpDefault" \
  --stream-proxy-protocol v2 \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_pp_v2/healthz" >/dev/null && break
  sleep 1
done
python3 -c "
import socket, time

s = socket.create_connection(('127.0.0.1', $port_pp_v2_stream), timeout=5)
s.settimeout(0.5)
local_port = s.getsockname()[1]
payload = b'v2-emission-byte-exact-payload'
s.sendall(payload)
received = b''
deadline = time.time() + 5
while time.time() < deadline:
    try:
        chunk = s.recv(65536)
    except socket.timeout:
        if received:
            break
        continue
    if not chunk:
        break
    received += chunk
s.close()
expect_hdr = ('HDR:v2:127.0.0.1:%d\n' % local_port).encode()
assert received.startswith(expect_hdr), (expect_hdr, received[:60])
assert received[len(expect_hdr):] == b'DEFAULT:' + payload, received
print('stream: PROXY protocol v2 emission (binary preamble, byte-exact) ok')
"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend20_pid" 2>/dev/null
wait "$backend20_pid" 2>/dev/null || true
backend20_pid=
kill -TERM "$backend21_pid" 2>/dev/null
wait "$backend21_pid" 2>/dev/null || true
backend21_pid=
echo "stream: PROXY protocol emission ok"

# UDP passthrough (roadmap 3d): a NAT-style session per (source IP,
# source port) tuple, no HTTP/TCP machinery involved at all. A tiny
# labelled UDP echo backend (send back "<label>:<payload>") identifies
# which endpoint served a given exchange, same idea as the TCP stream
# tests' own labelled_backend, just SOCK_DGRAM.
udp_backend() {
  exec python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', $1))
while True:
    data, addr = s.recvfrom(65536)
    s.sendto(b'$2:' + data, addr)
"
}
portUdpA=$((port + 89))
portUdpB=$((port + 90))
udp_backend "$portUdpA" A >/dev/null 2>&1 &
backend18_pid=$!
udp_backend "$portUdpB" B >/dev/null 2>&1 &
backend19_pid=$!
for udp_backend_port in "$portUdpA" "$portUdpB"; do
  for attempt in 1 2 3 4 5; do
    python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
s.sendto(b'ping', ('127.0.0.1', $udp_backend_port))
s.recvfrom(4096)
" 2>/dev/null && break
    sleep 1
  done
done

# round_robin + session stickiness: two distinct clients (separate source
# ports) land on both endpoints, and repeated messages from the SAME
# client always land on whichever endpoint its first packet picked.
port_udp_rr=$((port + 91))
port_udp_rr_listen=$((port + 92))
"$binary" --port "$port_udp_rr" --udp-listen "$port_udp_rr_listen" \
  --udp-upstream "127.0.0.1:$portUdpA" --udp-upstream "127.0.0.1:$portUdpB" \
  --udp-session-idle 3 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_udp_rr/healthz" >/dev/null && break
  sleep 1
done
python3 -c "
import socket

def roundtrip(sock, payload):
    sock.settimeout(3)
    sock.sendto(payload, ('127.0.0.1', $port_udp_rr_listen))
    data, _ = sock.recvfrom(4096)
    return data

s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
r1 = roundtrip(s1, b'hello-1')
r2 = roundtrip(s2, b'hello-2')
assert {r1, r2} == {b'A:hello-1', b'B:hello-2'}, (r1, r2)
r1b = roundtrip(s1, b'hello-1b')
r1c = roundtrip(s1, b'hello-1c')
label1 = r1.split(b':')[0]
assert r1b == label1 + b':hello-1b' and r1c == label1 + b':hello-1c', (r1b, r1c)
s1.close()
s2.close()
print('udp: round_robin across clients + per-session stickiness ok')
"
curl --fail --silent "http://127.0.0.1:$port_udp_rr/metrics" \
  | grep -qE '^magnus_udp_sessions_total [1-9][0-9]*$'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# ip_hash: fresh sessions (separate sockets, same source IP) all land on
# the same endpoint -- keyed on client IP alone, same rendezvous-hashing
# primitive every other cluster in this file already reuses.
port_udp_ih=$((port + 93))
port_udp_ih_listen=$((port + 94))
"$binary" --port "$port_udp_ih" --udp-listen "$port_udp_ih_listen" \
  --udp-upstream "127.0.0.1:$portUdpA" --udp-upstream "127.0.0.1:$portUdpB" \
  --udp-lb-policy ip_hash 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_udp_ih/healthz" >/dev/null && break
  sleep 1
done
python3 -c "
import socket

def once():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(b'probe', ('127.0.0.1', $port_udp_ih_listen))
    data, _ = s.recvfrom(4096)
    s.close()
    return data.split(b':')[0]

labels = {once() for _ in range(4)}
assert len(labels) == 1, labels
print('udp: ip_hash same-client determinism ok')
"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Session cap (roadmap 3d's own "Section 12" memory bound): with
# udp-max-sessions capped at 2, a 3rd and 4th distinct client are simply
# dropped -- never evicting an already-active session to make room (see
# magnus_udp_session_t's own comment on why eviction itself would be a
# denial-of-service primitive against a trivially source-spoofable
# protocol).
port_udp_cap=$((port + 95))
port_udp_cap_listen=$((port + 96))
"$binary" --port "$port_udp_cap" --udp-listen "$port_udp_cap_listen" \
  --udp-upstream "127.0.0.1:$portUdpA" --udp-max-sessions 2 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_udp_cap/healthz" >/dev/null && break
  sleep 1
done
python3 -c "
import socket

ok = 0
dropped = 0
for i in range(4):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    s.sendto(f'client{i}'.encode(), ('127.0.0.1', $port_udp_cap_listen))
    try:
        s.recvfrom(4096)
        ok += 1
    except socket.timeout:
        dropped += 1
    s.close()
assert ok == 2, ok
assert dropped == 2, dropped
print('udp: max-sessions cap (drop, never evict) ok')
"
curl --fail --silent "http://127.0.0.1:$port_udp_cap/metrics" \
  | grep -qE '^magnus_udp_sessions_active 2$'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend18_pid" 2>/dev/null
wait "$backend18_pid" 2>/dev/null || true
backend18_pid=
kill -TERM "$backend19_pid" 2>/dev/null
wait "$backend19_pid" 2>/dev/null || true
backend19_pid=
echo "udp: UDP passthrough (round_robin/stickiness/ip_hash/session-cap) ok"

# Phase 4 (roadmap): a real ngtcp2 handshake, then real HTTP/3 requests
# against magnus's own QUIC listener's static-file (4b) and /healthz//
# /metrics (4c) dispatch, using the in-repo tests/quic-handshake-check.c
# client (see its own file header, and docs/phase4-spike-results.md for
# the external-reference-client verification this automated version
# followed up on). No proxy dispatch or compression over h3 yet -- see
# src/magnus_quic.h.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -days 1 -subj '/CN=localhost' \
  -keyout "$web_root/quic-server.key" -out "$web_root/quic-server.crt" \
  2>>"$log"
if http3_enabled; then
printf '%s\n' 'magnus quic static file' >"$web_root/quic-hello.txt"
# Position-dependent content, not a repeated byte -- this is the exact
# shape that caught a real bug the hard way (magnus_quic.c's own
# magnus_quic_stream_t comment): a chunked read_data callback let bytes
# get silently skipped/reordered while the total length stayed correct,
# which a same-byte-repeated fixture could never have caught since any
# reordering of identical bytes is indistinguishable. seq 1 5000 is
# ~150 KB, comfortably more than one packet and more than
# src/magnus_quic.c's own former per-chunk buffer size was.
for line_number in $(seq 1 5000); do
  printf 'line-%05d-abcdefghijklmnopqrstuvwxyz\n' "$line_number"
done >"$web_root/quic-large.txt"
# Phase 4e fixtures: a compressible (text/html) file well above the
# 256-byte minimum, and a binary (image/png) one of the same rough
# size -- the same shape the existing h1/h2 compression test above
# uses, so all three protocols are exercised against comparable
# fixtures.
for line_number in $(seq 1 200); do
  printf '<p>magnus quic compression regression line %s</p>\n' "$line_number"
done >"$web_root/quic-compress.html"
printf '\211PNG\r\n\032\nnot-really-an-image-but-a-binary-mime-type\n' \
  >"$web_root/quic-compress.png"
port_quic=$((port + 100))
port_quic_udp=$((port + 101))
"$binary" --port "$port_quic" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_udp" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_quic/healthz" >/dev/null && break
  sleep 1
done
quic_small_out=$("$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_udp" /quic-hello.txt)
printf '%s\n' "$quic_small_out" | grep -qE '^status: 200$'
# RT-130: identity responses also declare Vary. The fixture prints it
# after status and body length, before the byte-exact payload.
printf "%s\n" "$quic_small_out" | sed -n "3p" | grep -qiE "^vary: Accept-Encoding$"
printf '%s\n' "$quic_small_out" | tail -n +4 \
  | diff - "$web_root/quic-hello.txt"
# The large-file, byte-exact regression check for the bug described
# above.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-large.txt | tail -n +4 | diff - "$web_root/quic-large.txt"
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-does-not-exist.txt | grep -qE '^status: 404$'
# Phase 4c: /healthz and /metrics, sharing magnus_build_metrics() with
# the HTTP/1.1 and HTTP/2 paths (magnus_static.h) -- checked for real
# content, not just status, so a future change that made this endpoint
# return the *wrong* body without erroring would still fail here.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /healthz > "$web_root/quic-healthz-out"
grep -qE '^status: 200$' "$web_root/quic-healthz-out"
tail -n +3 "$web_root/quic-healthz-out" | grep -qE '^magnus: ok$'
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /metrics > "$web_root/quic-metrics-out"
grep -qE '^status: 200$' "$web_root/quic-metrics-out"
tail -n +3 "$web_root/quic-metrics-out" \
  | grep -qE '^magnus_requests_total [0-9]+$'
# A second, independent connection after the first's already been torn
# down exercises the listener handling that cleanly, not just a
# first-ever accept path.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-hello.txt | grep -qE '^status: 200$'
# Phase 4e: HTTP/3 static-file gzip compression, sharing
# magnus_accepts_gzip()/magnus_content_type_compressible()/
# magnus_gzip_compress() (src/magnus_compression.h) with the HTTP/1.1
# and HTTP/2 static paths -- same 256B..8MiB eligibility window, same
# compressible-MIME-type gate, same Vary: Accept-Encoding.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-compress.html gzip > "$web_root/quic-compress-gzip-out"
grep -qE '^status: 200$' "$web_root/quic-compress-gzip-out"
grep -qE '^content-encoding: gzip$' "$web_root/quic-compress-gzip-out"
grep -qiE '^vary: Accept-Encoding$' "$web_root/quic-compress-gzip-out"
tail -n +5 "$web_root/quic-compress-gzip-out" | gunzip \
  | diff - "$web_root/quic-compress.html"
# Without Accept-Encoding: gzip, the same resource comes back
# uncompressed -- negotiation actually depends on the request, not a
# blanket "always compress compressible types."
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-compress.html > "$web_root/quic-compress-plain-out"
grep -qE '^status: 200$' "$web_root/quic-compress-plain-out"
! grep -q '^content-encoding:' "$web_root/quic-compress-plain-out"
tail -n +4 "$web_root/quic-compress-plain-out" \
  | diff - "$web_root/quic-compress.html"
# A binary MIME type stays uncompressed even when the client offers
# gzip -- the content-type gate, not just the Accept-Encoding one.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-compress.png gzip > "$web_root/quic-compress-png-out"
grep -qE '^status: 200$' "$web_root/quic-compress-png-out"
! grep -q '^content-encoding:' "$web_root/quic-compress-png-out"
# Roadmap 2a-5: zstd, negotiated identically to gzip above -- same
# eligibility window/gate, just a different encoder/Content-Encoding.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-compress.html zstd > "$web_root/quic-compress-zstd-out"
grep -qE '^status: 200$' "$web_root/quic-compress-zstd-out"
grep -qE '^content-encoding: zstd$' "$web_root/quic-compress-zstd-out"
grep -qiE '^vary: Accept-Encoding$' "$web_root/quic-compress-zstd-out"
tail -n +5 "$web_root/quic-compress-zstd-out" | zstd -dc \
  | diff - "$web_root/quic-compress.html"
# Roadmap 2a-6: Brotli ("br"), same eligibility window/gate again.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-compress.html br > "$web_root/quic-compress-brotli-out"
grep -qE '^status: 200$' "$web_root/quic-compress-brotli-out"
grep -qE '^content-encoding: br$' "$web_root/quic-compress-brotli-out"
grep -qiE '^vary: Accept-Encoding$' "$web_root/quic-compress-brotli-out"
tail -n +5 "$web_root/quic-compress-brotli-out" | brotli -dc \
  | diff - "$web_root/quic-compress.html"

# Roadmap 2a-9: streaming compression for an HTTP/3 static file past
# MAGNUS_COMPRESSION_MAX_SIZE (8 MiB) -- the third slice, after 2a-7
# (HTTP/1.1) and 2a-8 (HTTP/2). Random content is fine here for the
# same reason it is in the h1/h2 blocks: this is about the framing/
# plumbing at this size, not ratio. quic-handshake-check's own
# QUIC_HANDSHAKE_CHECK_MAX_BODY was bumped past 8 MiB specifically so
# it can hold a whole response this size (its "content-length" line is
# always a synthetic received-byte count, never a real header value --
# see its own comment -- so it is not asserted against here the way the
# h1/h2 blocks assert an *absent* Content-Length header; the framing
# guarantee itself is exercised by construction, since the tool has no
# way to know the body length ahead of receiving all of it either).
head -c 9000000 /dev/urandom | base64 >"$web_root/quic-stream.html"
quic_stream_size=$(wc -c <"$web_root/quic-stream.html")
test "$quic_stream_size" -gt $((8 * 1024 * 1024))

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-stream.html gzip > "$web_root/quic-stream-gzip-out"
grep -qE '^status: 200$' "$web_root/quic-stream-gzip-out"
grep -qE '^content-encoding: gzip$' "$web_root/quic-stream-gzip-out"
grep -qiE '^vary: Accept-Encoding$' "$web_root/quic-stream-gzip-out"
tail -n +5 "$web_root/quic-stream-gzip-out" | gzip -dc \
  | cmp "$web_root/quic-stream.html" -

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-stream.html zstd > "$web_root/quic-stream-zstd-out"
grep -qE '^status: 200$' "$web_root/quic-stream-zstd-out"
grep -qE '^content-encoding: zstd$' "$web_root/quic-stream-zstd-out"
tail -n +5 "$web_root/quic-stream-zstd-out" | zstd -dc \
  | cmp "$web_root/quic-stream.html" -

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-stream.html br > "$web_root/quic-stream-brotli-out"
grep -qE '^status: 200$' "$web_root/quic-stream-brotli-out"
grep -qE '^content-encoding: br$' "$web_root/quic-stream-brotli-out"
tail -n +5 "$web_root/quic-stream-brotli-out" | brotli -dc \
  | cmp "$web_root/quic-stream.html" -

# Plain (no Accept-Encoding) stays on the unmodified relay -- a real
# Content-Length, completely unaffected by the streaming path existing
# now.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /quic-stream.html > "$web_root/quic-stream-plain-out"
grep -qE '^status: 200$' "$web_root/quic-stream-plain-out"
! grep -q '^content-encoding:' "$web_root/quic-stream-plain-out"
grep -qE "^content-length: $quic_stream_size\$" "$web_root/quic-stream-plain-out"
tail -n +4 "$web_root/quic-stream-plain-out" | cmp "$web_root/quic-stream.html" -

# A second, independent request against the same server right after a
# streamed one still gets served normally -- unlike the HTTP/1.1 case
# (roadmap 2a-7), h3 never had a per-connection close-after-write
# workaround that could leave the *server side* in a bad state either
# (quic-handshake-check itself opens one connection per invocation, so
# this does not exercise a *single* connection surviving the way h2's
# curl --next check does -- see magnus_quic_http_dispatch_static_
# streaming()'s own doc comment for why h3 needed no such workaround at
# all, proven structurally rather than by this particular check).
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_udp" \
  /healthz > "$web_root/quic-stream-followup"
grep -qE '^status: 200$' "$web_root/quic-stream-followup"

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Phase 4c: admin channel isolation extended to the QUIC listener, same
# access-control boundary the main TCP listener already applies
# (roadmap 1e-4) -- /metrics withdrawn (falls through to the static
# path, 404s the same as any other nonexistent path), /healthz stays
# public.
port_quic_admin=$((port + 102))
port_quic_admin_udp=$((port + 103))
"$binary" --port "$port_quic_admin" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_admin_udp" \
  --admin-socket "$web_root/quic-admin.sock" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_quic_admin/healthz" >/dev/null \
    && break
  sleep 1
done
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_admin_udp" \
  /metrics | grep -qE '^status: 404$'
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_admin_udp" \
  /healthz | grep -qE '^status: 200$'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Phase 4d: HTTP/3 "/proxy" dispatch relayed to a real HTTP/1.1
# upstream -- the literal "/proxy" prefix stripped before forwarding
# (magnus_quic_proxy_start()'s own documented contract, matching
# magnus_proxy_pick_and_start()'s identical one for h1/h2), a
# byte-exact large streamed response (the same shape of fixture that
# caught 4b's own real bug, exercising this increment's backpressure/
# resume_stream path under real load), the backend's own 404 relayed
# through unmodified, and a clean 502 (plus the passive-health signal
# it feeds) when no backend is reachable at all.
port_quic_proxy_upstream=$((port + 104))
python3 -c "
import http.server

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/':
            # magnus's own active health check (magnus_health_tick(),
            # default path "/", expected status 200) probes this backend
            # on its own schedule, independent of and concurrent with
            # this script's own proxy requests -- answering it here
            # keeps that probe passing so it cannot spuriously flip the
            # endpoint unhealthy (magnus_cluster_result()'s own
            # failure_threshold counts active-check failures and this
            # script's own deliberate 502 case together) and race the
            # explicit backend-kill/502 assertion below.
            body = b'ok\n'
        elif self.path == '/quic-proxy-small.txt':
            body = b'magnus quic proxy file\n'
        elif self.path == '/quic-proxy-large.txt':
            body = b''.join(
                f'proxy-line-{n:05d}-abcdefghijklmnopqrstuvwxyz\n'.encode()
                for n in range(1, 5001))
        else:
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

http.server.HTTPServer(('127.0.0.1', $port_quic_proxy_upstream), Handler) \
    .serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent \
    "http://127.0.0.1:$port_quic_proxy_upstream/quic-proxy-small.txt" \
    >/dev/null && break
  sleep 1
done
port_quic_proxy=$((port + 105))
port_quic_proxy_udp=$((port + 106))
"$binary" --port "$port_quic_proxy" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_proxy_udp" \
  --upstream "127.0.0.1:$port_quic_proxy_upstream" \
  --health-check-failure-threshold 1 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_quic_proxy/healthz" >/dev/null \
    && break
  sleep 1
done
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_proxy_udp" \
  /proxy/quic-proxy-small.txt > "$web_root/quic-proxy-small-out"
grep -qE '^status: 200$' "$web_root/quic-proxy-small-out"
# tail -n +4, not +3: no client-presented cookie means a proxy-dispatched
# response now always issues one (roadmap 4h), adding a set-cookie
# line ahead of the body.
tail -n +4 "$web_root/quic-proxy-small-out" \
  | grep -qE '^magnus quic proxy file$'
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_proxy_udp" \
  /proxy/quic-proxy-large.txt > "$web_root/quic-proxy-large-out"
grep -qE '^status: 200$' "$web_root/quic-proxy-large-out"
python3 -c "
for n in range(1, 5001):
    print(f'proxy-line-{n:05d}-abcdefghijklmnopqrstuvwxyz')
" > "$web_root/quic-proxy-large-expected"
tail -n +4 "$web_root/quic-proxy-large-out" \
  | diff - "$web_root/quic-proxy-large-expected"
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_proxy_udp" \
  /proxy/quic-proxy-does-not-exist.txt | grep -qE '^status: 404$'
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_proxy_udp" \
  /proxy/quic-proxy-small.txt | grep -qE '^status: 502$'
curl -k --fail --silent "https://127.0.0.1:$port_quic_proxy/metrics" \
  | grep -qE '^magnus_upstream_healthy\{endpoint="127\.0\.0\.1:'"$port_quic_proxy_upstream"'"\} 0$'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Phase 4f: the `route` table (host/path-prefix/method/header/
# header_prefix/cookie/query/source-CIDR matching, src/magnus_route.h)
# over HTTP/3, sharing magnus_route_matches() and magnus_routes[]/
# magnus_route_count (src/magnus_static.h) with HTTP/1.1 and HTTP/2 --
# condition-kind coverage itself (header/cookie/query/source_cidr, each
# already exercised for h1/h2 above and unit-tested directly in
# tests/test-route.c) is not re-proven per protocol; this block proves
# the *wiring*: a multi-condition route reaches the shared upstream
# cluster with the correct (unstripped) forward path, action=deny
# still denies, and action=grpc still answers its explicit 505 rather
# than silently falling through to static/proxy.
port_quic_route_upstream=$((port + 107))
python3 -c "
import http.server

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ('route-matched path=' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

http.server.HTTPServer(('127.0.0.1', $port_quic_route_upstream), Handler) \
    .serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent \
    "http://127.0.0.1:$port_quic_route_upstream/route-target" >/dev/null \
    && break
  sleep 1
done
port_quic_route=$((port + 108))
port_quic_route_udp=$((port + 109))
"$binary" --port "$port_quic_route" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_route_udp" \
  --upstream "127.0.0.1:$port_quic_route_upstream" \
  --grpc-upstream "127.0.0.1:$((port_quic_route_upstream + 500))" \
  --route "host=localhost; path_prefix=/route-target; action=proxy" \
  --route "path_prefix=/blocked; action=deny" \
  --route "path_prefix=/grpc-test; action=grpc" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_quic_route/healthz" \
    >/dev/null && break
  sleep 1
done
# The route-matched request carries no literal "/proxy" prefix at all --
# only a matched route's own action=proxy gets it there, and with the
# *whole* target forwarded unstripped (matching
# magnus_proxy_pick_and_start()'s documented h1/h2 precedent), not a
# "/route-target"-with-something-stripped path.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_route_udp" \
  /route-target > "$web_root/quic-route-proxy-out"
grep -qE '^status: 200$' "$web_root/quic-route-proxy-out"
# tail -n +4, not +3 -- see the identical +4 note on the 4d proxy tests
# above (roadmap 4h's own unconditional set-cookie line).
tail -n +4 "$web_root/quic-route-proxy-out" \
  | grep -qE '^route-matched path=/route-target$'
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_route_udp" \
  /blocked | grep -qE '^status: 403$'
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_route_udp" \
  /grpc-test | grep -qE '^status: 505$'
# A path matching none of the three routes above still falls through to
# ordinary static dispatch, exactly as if the route table were empty.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_route_udp" \
  /quic-route-does-not-exist.txt | grep -qE '^status: 404$'
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Phase 4g: retry-on-connect-failure -- the first endpoint refuses
# every connection, so a request must transparently retry against the
# second (live) endpoint and still complete successfully instead of
# surfacing 502, mirroring M3's own identical h1/h2 retry budget
# (magnus_proxy_connect_failed()/magnus_h2_proxy_connect_failed(), same
# MAGNUS_PROXY_MAX_ATTEMPTS=2 -- see magnus_quic_proxy_start()'s and
# magnus_quic_proxy_fail()'s own comments for the synchronous/
# asynchronous split this mirrors).
port_quic_retry_upstream=$((port + 110))
port_quic_retry_dead=$((port + 111))
python3 -c "
import http.server

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'good backend'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

http.server.HTTPServer(('127.0.0.1', $port_quic_retry_upstream), Handler) \
    .serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_quic_retry_upstream/" \
    >/dev/null && break
  sleep 1
done
port_quic_retry=$((port + 112))
port_quic_retry_udp=$((port + 113))
"$binary" --port "$port_quic_retry" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_retry_udp" \
  --upstream "127.0.0.1:$port_quic_retry_dead" \
  --upstream "127.0.0.1:$port_quic_retry_upstream" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_quic_retry/healthz" \
    >/dev/null && break
  sleep 1
done
retried_ok=0
for attempt in 1 2 3 4; do
  "$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_retry_udp" \
    /proxy/anything | grep -qE '^status: 200$' && retried_ok=$((retried_ok + 1))
done
test "$retried_ok" -ge 1
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Phase 4h: cookie-based session affinity -- a client with no
# MAGNUS_AFFINITY cookie gets round-robined and issued one over HTTP/3
# too; presenting that cookie back keeps every subsequent request on
# the same endpoint, and a killed sticky endpoint still fails over via
# the same connect-stage retry budget (roadmap 4g) with a refreshed
# cookie for the survivor -- mirroring M4's own identical h1/h2 test
# exactly.
port_quic_affinity_a=$((port + 114))
port_quic_affinity_b=$((port + 115))
mkdir -p "$web_root/quic-affinity-a" "$web_root/quic-affinity-b"
printf 'endpoint-a' > "$web_root/quic-affinity-a/id.txt"
printf 'endpoint-b' > "$web_root/quic-affinity-b/id.txt"
python3 -m http.server "$port_quic_affinity_a" --bind 127.0.0.1 \
  --directory "$web_root/quic-affinity-a" >/dev/null 2>&1 &
backend_pid=$!
python3 -m http.server "$port_quic_affinity_b" --bind 127.0.0.1 \
  --directory "$web_root/quic-affinity-b" >/dev/null 2>&1 &
backend2_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_quic_affinity_a/id.txt" \
    >/dev/null \
    && curl --fail --silent "http://127.0.0.1:$port_quic_affinity_b/id.txt" \
    >/dev/null && break
  sleep 1
done
port_quic_affinity=$((port + 116))
port_quic_affinity_udp=$((port + 117))
"$binary" --port "$port_quic_affinity" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_affinity_udp" \
  --upstream "127.0.0.1:$port_quic_affinity_a" \
  --upstream "127.0.0.1:$port_quic_affinity_b" \
  --health-check-failure-threshold 1 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_quic_affinity/healthz" \
    >/dev/null && break
  sleep 1
done

"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_affinity_udp" /proxy/id.txt - \
  > "$web_root/quic-affinity-first-out"
sticky_cookie=$(sed -n 's/^set-cookie: \(MAGNUS_AFFINITY=[^;]*\);.*/\1/p' \
  "$web_root/quic-affinity-first-out")
test -n "$sticky_cookie"
sticky_endpoint=$(tail -1 "$web_root/quic-affinity-first-out")
for attempt in 1 2 3; do
  test "$("$project_dir/build/quic-handshake-check" 127.0.0.1 \
    "$port_quic_affinity_udp" /proxy/id.txt - "$sticky_cookie" \
    | tail -1)" = "$sticky_endpoint"
done

# Affinity + retry budget together (roadmap 4g/4h): once the sticky
# endpoint's own backend is gone, the very same cookie must fail over
# to the surviving endpoint instead of the request failing, and the
# response must issue a refreshed cookie for it.
if [ "$sticky_endpoint" = "endpoint-a" ]; then
  kill -TERM "$backend_pid"
  wait "$backend_pid" 2>/dev/null || true
  backend_pid=
  expect_after=endpoint-b
else
  kill -TERM "$backend2_pid"
  wait "$backend2_pid" 2>/dev/null || true
  backend2_pid=
  expect_after=endpoint-a
fi
"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_affinity_udp" /proxy/id.txt - "$sticky_cookie" \
  > "$web_root/quic-affinity-failover-out"
grep -qE '^status: 200$' "$web_root/quic-affinity-failover-out"
grep -qE '^set-cookie: MAGNUS_AFFINITY=' "$web_root/quic-affinity-failover-out"
test "$(tail -1 "$web_root/quic-affinity-failover-out")" = "$expect_after"
[ -n "$backend_pid" ] && { kill -TERM "$backend_pid"
  wait "$backend_pid" 2>/dev/null || true; backend_pid=; }
[ -n "$backend2_pid" ] && { kill -TERM "$backend2_pid"
  wait "$backend2_pid" 2>/dev/null || true; backend2_pid=; }
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Phase 4i: reverse-proxy response caching for HTTP/3 proxy dispatch,
# sharing magnus_cache_lookup()/_store()/_revalidated() (src/magnus_cache.h)
# with HTTP/1.1 and HTTP/2 -- one cache, not one per protocol (proven
# below by an ordinary curl also seeing the entry an HTTP/3 request
# stored). Same fixture and same shape as the earlier M-series h1/h2
# cache test: a fresh GET goes to the upstream and gets stored, a
# repeat GET is answered entirely from the cache (X-Cache: HIT, zero
# additional hits against the fake upstream's own per-request marker),
# no-store/Set-Cookie responses are never cached, and a stale entry
# with an ETag revalidates via conditional GET (X-Cache: REVALIDATED
# on a 304, a fresh uncached response when the upstream's own content
# actually changed).
port_quic_cache_upstream=$((port + 118))
quic_cache_hits_file="$web_root/quic-cache-hits.txt"
: > "$quic_cache_hits_file"
python3 -c "
import http.server, threading

HITS_FILE = '$quic_cache_hits_file'
STATE = {'body': b'hello-v1', 'changed': False}
LOCK = threading.Lock()

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def _record(self):
        with LOCK, open(HITS_FILE, 'a') as f:
            f.write('x')

    def do_GET(self):
        self._record()
        with LOCK:
            body = STATE['body']
            changed = STATE['changed']
        if self.path == '/quic-cacheable':
            self.send_response(200)
            self.send_header('Cache-Control', 'max-age=60')
            self.send_header('ETag', '\"v1\"')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/quic-no-store':
            self.send_response(200)
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/quic-with-cookie':
            self.send_response(200)
            self.send_header('Cache-Control', 'max-age=60')
            self.send_header('Set-Cookie', 'sess=abc')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/quic-revalidate':
            inm = self.headers.get('If-None-Match')
            if changed:
                newbody = b'hello-v2'
                self.send_response(200)
                self.send_header('Cache-Control', 'max-age=60')
                self.send_header('ETag', '\"v2\"')
                self.send_header('Content-Length', str(len(newbody)))
                self.end_headers()
                self.wfile.write(newbody)
            elif inm == '\"v1\"':
                self.send_response(304)
                self.send_header('Cache-Control', 'max-age=1')
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header('Cache-Control', 'max-age=1')
                self.send_header('ETag', '\"v1\"')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        elif self.path == '/quic-change':
            with LOCK:
                STATE['changed'] = True
            self.send_response(200)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'ok')
        elif self.path in (
            # cycle0431 RT-134, HTTP/3's half: a non-canonical spelling is
            # a cache bypass, so the origin is asked for it verbatim and
            # answers with the raw target it received.
            # A LEADING '//' is absent on purpose: http.server's urlsplit()
            # reports `//quic-cacheable` as `/quic-cacheable`, so this
            # origin cannot echo that spelling. The probe below therefore
            # asserts the two things that do not depend on the fixture's
            # URL parser (no X-Cache, one more origin fetch).
            '/%71uic-cacheable', '/x/../quic-cacheable',
            '/x/../quic-cacheable?k=1', '/a/./%252e%252e/quic-cacheable',
        ):
            payload = b'raw:' + self.path.encode()
            self.send_response(200)
            self.send_header('Cache-Control', 'max-age=60')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path in (
            '/quic-cacheable?k=1', '/quic-cacheable?k=2',
            '/a/%252e%252e/quic-cacheable',
        ):
            bodies = {
                '/quic-cacheable?k=1': b'quic-q1',
                '/quic-cacheable?k=2': b'quic-q2',
                '/a/%252e%252e/quic-cacheable': b'quic-double-enc',
            }
            payload = bodies[self.path]
            self.send_response(200)
            self.send_header('Cache-Control', 'max-age=60')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()

    def log_message(self, *a): pass

http.server.ThreadingHTTPServer(('127.0.0.1', $port_quic_cache_upstream), \
    Handler).serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent \
    "http://127.0.0.1:$port_quic_cache_upstream/quic-cacheable" >/dev/null \
    && break
  sleep 1
done
port_quic_cache=$((port + 119))
port_quic_cache_udp=$((port + 120))
# --health-check-interval pushed out to effectively "never, within this
# test's runtime" -- see the earlier h1/h2 cache block's own identical
# comment on why an unthrottled default corrupts the exact-hit-count
# assertions below.
"$binary" --port "$port_quic_cache" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_cache_udp" \
  --upstream "127.0.0.1:$port_quic_cache_upstream" \
  --route "path_prefix=/; action=proxy; cache=on" \
  --health-check-interval 3600 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_quic_cache/healthz" \
    >/dev/null && break
  sleep 1
done

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-cacheable > "$web_root/quic-cache-out1"
grep -qE '^status: 200$' "$web_root/quic-cache-out1"
! grep -q '^x-cache:' "$web_root/quic-cache-out1"
quic_cache_hits_after_first=$(wc -c < "$quic_cache_hits_file")

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-cacheable > "$web_root/quic-cache-out2"
grep -qE '^x-cache: HIT$' "$web_root/quic-cache-out2"
test "$(tail -1 "$web_root/quic-cache-out1")" \
  = "$(tail -1 "$web_root/quic-cache-out2")"
test "$(wc -c < "$quic_cache_hits_file")" = "$quic_cache_hits_after_first"

# One shared cache, not one per protocol: an ordinary HTTP/1.1 request
# against the same running magnus instance also sees the entry HTTP/3
# just stored -- explicit Host: localhost (magnus_cache_lookup()'s own
# key is (host, target) exact match, and quic-handshake-check.c always
# sends :authority: localhost, not this connection's own 127.0.0.1:port)
# and --http1.1 (curl negotiates h2 over TLS by default when the server
# offers it, which would exercise the same cache from a different,
# already-covered protocol instead of the HTTP/1.1 this comment means).
curl -k --http1.1 --fail --silent -H "Host: localhost" \
  --dump-header "$web_root/quic-cache-h1-hdrs" --output /dev/null \
  "https://127.0.0.1:$port_quic_cache/quic-cacheable"
grep -qi '^X-Cache: HIT' "$web_root/quic-cache-h1-hdrs"
test "$(wc -c < "$quic_cache_hits_file")" = "$quic_cache_hits_after_first"

# H3 cache key: a case-folded :authority still shares the cached entry
# across H3/H1/H2 (Host is case-insensitive, RFC 9110 4.2.3), query strings
# and double-encoded paths stay distinct, a non-normalizable target still
# 400s -- and cycle0431 RT-134's gate holds on this protocol too: a path
# spelling normalization would have to change is relayed to the origin
# verbatim rather than answered from the canonical entry's slot, because
# the key would otherwise have named a URI this gateway never fetched.
quic_norm_hits=$quic_cache_hits_after_first
for h3_variant in '/%71uic-cacheable' '/x/../quic-cacheable'; do
  "$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
    "$h3_variant" > "$web_root/quic-cache-norm-out"
  grep -qE '^status: 200$' "$web_root/quic-cache-norm-out"
  ! grep -q '^x-cache:' "$web_root/quic-cache-norm-out"
  test "$(tail -1 "$web_root/quic-cache-norm-out")" = "raw:$h3_variant"
  quic_norm_hits=$((quic_norm_hits + 1))
  test "$(wc -c < "$quic_cache_hits_file")" = "$quic_norm_hits"
done
# The leading-'//' spelling, without the body assertion the fixture origin
# cannot support (see its handler's own note): what still settles it is
# that no X-Cache came back and the origin was fetched one more time, so
# the request was relayed rather than answered from the canonical entry.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  '//quic-cacheable' > "$web_root/quic-cache-norm-dbl"
grep -qE '^status: 200$' "$web_root/quic-cache-norm-dbl"
! grep -q '^x-cache:' "$web_root/quic-cache-norm-dbl"
quic_norm_hits=$((quic_norm_hits + 1))
test "$(wc -c < "$quic_cache_hits_file")" = "$quic_norm_hits"
quic_cache_hits_after_first=$quic_norm_hits

QUIC_AUTHORITY=LOCALHOST "$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_cache_udp" /quic-cacheable > "$web_root/quic-cache-norm-host"
grep -qE '^x-cache: HIT$' "$web_root/quic-cache-norm-host"
test "$(tail -1 "$web_root/quic-cache-norm-host")" = "hello-v1"
test "$(wc -c < "$quic_cache_hits_file")" = "$quic_cache_hits_after_first"

# The cross-protocol half of the same control: the entry HTTP/3 stored is
# still reachable from HTTP/1.1 and HTTP/2 under a case-folded Host, on
# the CANONICAL spelling -- which is what keeps the three bypass results
# above a measurement of RT-134 and not of a cache that simply stopped
# working.
curl -k --http1.1 --path-as-is --fail --silent -H "Host: LOCALHOST" \
  --dump-header "$web_root/quic-cache-h1-norm" --output /dev/null \
  "https://127.0.0.1:$port_quic_cache/quic-cacheable"
grep -qi '^X-Cache: HIT' "$web_root/quic-cache-h1-norm"
test "$(wc -c < "$quic_cache_hits_file")" = "$quic_cache_hits_after_first"

curl -k --http2 --path-as-is --fail --silent -H "Host: LOCALHOST" \
  --dump-header "$web_root/quic-cache-h2-norm" --output /dev/null \
  "https://127.0.0.1:$port_quic_cache/quic-cacheable"
grep -qi '^x-cache: HIT' "$web_root/quic-cache-h2-norm"
test "$(wc -c < "$quic_cache_hits_file")" = "$quic_cache_hits_after_first"

# ...and the same two non-canonical spellings bypass on H1 and H2 as well,
# so the gate is one rule on three protocols rather than three.
curl -k --http1.1 --path-as-is --fail --silent -H "Host: LOCALHOST" \
  --dump-header "$web_root/quic-cache-h1-bypass" --output "$web_root/quic-cache-h1-bb" \
  "https://127.0.0.1:$port_quic_cache/x/../quic-cacheable"
! grep -qi '^X-Cache:' "$web_root/quic-cache-h1-bypass"
test "$(cat "$web_root/quic-cache-h1-bb")" = "raw:/x/../quic-cacheable"
quic_cache_hits_after_first=$((quic_cache_hits_after_first + 1))
test "$(wc -c < "$quic_cache_hits_file")" = "$quic_cache_hits_after_first"

curl -k --http2 --path-as-is --fail --silent -H "Host: LOCALHOST" \
  --dump-header "$web_root/quic-cache-h2-bypass" --output "$web_root/quic-cache-h2-bb" \
  "https://127.0.0.1:$port_quic_cache/%71uic-cacheable"
! grep -qi '^x-cache:' "$web_root/quic-cache-h2-bypass"
test "$(cat "$web_root/quic-cache-h2-bb")" = "raw:/%71uic-cacheable"
quic_cache_hits_after_first=$((quic_cache_hits_after_first + 1))
test "$(wc -c < "$quic_cache_hits_file")" = "$quic_cache_hits_after_first"

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  '/quic-cacheable?k=1' > "$web_root/quic-cache-q1"
! grep -q '^x-cache:' "$web_root/quic-cache-q1"
test "$(tail -1 "$web_root/quic-cache-q1")" = "quic-q1"
quic_q1_hits=$(wc -c < "$quic_cache_hits_file")

# RT-134: a dot-segment spelling of that same query-bearing resource is a
# bypass, and leaves the entry `?k=1` stored under untouched.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  '/x/../quic-cacheable?k=1' > "$web_root/quic-cache-q1-hit"
! grep -q '^x-cache:' "$web_root/quic-cache-q1-hit"
test "$(tail -1 "$web_root/quic-cache-q1-hit")" = "raw:/x/../quic-cacheable?k=1"
quic_q1_hits=$((quic_q1_hits + 1))
test "$(wc -c < "$quic_cache_hits_file")" = "$quic_q1_hits"

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  '/quic-cacheable?k=1' > "$web_root/quic-cache-q1-again"
grep -qE '^x-cache: HIT$' "$web_root/quic-cache-q1-again"
test "$(tail -1 "$web_root/quic-cache-q1-again")" = "quic-q1"
test "$(wc -c < "$quic_cache_hits_file")" = "$quic_q1_hits"

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  '/quic-cacheable?k=2' > "$web_root/quic-cache-q2"
! grep -q '^x-cache:' "$web_root/quic-cache-q2"
test "$(tail -1 "$web_root/quic-cache-q2")" = "quic-q2"

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  '/a/%252e%252e/quic-cacheable' > "$web_root/quic-cache-dbl1"
! grep -q '^x-cache:' "$web_root/quic-cache-dbl1"
test "$(tail -1 "$web_root/quic-cache-dbl1")" = "quic-double-enc"
quic_dbl_hits=$(wc -c < "$quic_cache_hits_file")

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  '/a/./%252e%252e/quic-cacheable' > "$web_root/quic-cache-dbl2"
! grep -q '^x-cache:' "$web_root/quic-cache-dbl2"
test "$(tail -1 "$web_root/quic-cache-dbl2")" = "raw:/a/./%252e%252e/quic-cacheable"
test "$(wc -c < "$quic_cache_hits_file")" = "$((quic_dbl_hits + 1))"

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  '/../quic-cacheable' > "$web_root/quic-cache-bad"
grep -qE '^status: 400$' "$web_root/quic-cache-bad"
quic_cache_hits_after_first=$(wc -c < "$quic_cache_hits_file")

# H3 Authorization and Cookie requests must bypass the shared cache (matching
# HTTP/1.1 and HTTP/2) rather than serving a cached entry.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-cacheable - "session=secret" > "$web_root/quic-cache-bypass-cookie"
grep -qE '^status: 200$' "$web_root/quic-cache-bypass-cookie"
! grep -q '^x-cache:' "$web_root/quic-cache-bypass-cookie"
quic_cache_hits_after_cookie=$(wc -c < "$quic_cache_hits_file")
test "$quic_cache_hits_after_cookie" -gt "$quic_cache_hits_after_first"

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-cacheable - - - - "Bearer secret-token" \
  > "$web_root/quic-cache-bypass-auth"
grep -qE '^status: 200$' "$web_root/quic-cache-bypass-auth"
! grep -q '^x-cache:' "$web_root/quic-cache-bypass-auth"
test "$(wc -c < "$quic_cache_hits_file")" -gt "$quic_cache_hits_after_cookie"

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-no-store > "$web_root/quic-cache-no-store-1"
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-no-store > "$web_root/quic-cache-no-store-2"
! grep -q '^x-cache:' "$web_root/quic-cache-no-store-1"
! grep -q '^x-cache:' "$web_root/quic-cache-no-store-2"

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-with-cookie > "$web_root/quic-cache-with-cookie-1"
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-with-cookie > "$web_root/quic-cache-with-cookie-2"
! grep -q '^x-cache:' "$web_root/quic-cache-with-cookie-1"
! grep -q '^x-cache:' "$web_root/quic-cache-with-cookie-2"

# Revalidation: a stale entry with an ETag is revalidated via a
# conditional GET rather than re-fetched wholesale -- X-Cache:
# REVALIDATED, identical body, on a 304; a genuinely changed upstream
# still gets a fresh, uncached response instead.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-revalidate > "$web_root/quic-cache-reval-out1"
sleep 2
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-revalidate > "$web_root/quic-cache-reval-out2"
grep -qE '^x-cache: REVALIDATED$' "$web_root/quic-cache-reval-out2"
test "$(tail -1 "$web_root/quic-cache-reval-out1")" \
  = "$(tail -1 "$web_root/quic-cache-reval-out2")"

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-change > /dev/null
sleep 2
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_cache_udp" \
  /quic-revalidate > "$web_root/quic-cache-reval-out3"
! grep -q '^x-cache:' "$web_root/quic-cache-reval-out3"
test "$(tail -1 "$web_root/quic-cache-reval-out3")" = "hello-v2"

kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Phase 4j: upstream connection pooling for HTTP/3 proxy dispatch,
# sharing magnus_pool_checkout()/_checkin() (src/magnus_static.h) --
# the one shared, endpoint-keyed pool 1a already built -- with HTTP/1.1
# and HTTP/2, not a QUIC-local one. Same fixture-shape as 1a's own
# identical pool test: a backend that reports which specific TCP
# connection (by identity, assigned once per accept) each request
# arrived on. Several separate HTTP/3 requests all landing on the same
# connection id proves reuse; a plain HTTP/1.1 request landing on that
# *same* id afterward proves it is genuinely the one shared pool, not a
# second, QUIC-only one.
port_quic_pool_upstream=$((port + 121))
python3 -c "
import http.server, threading

lock = threading.Lock()
next_id = [0]

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def setup(self):
        super().setup()
        with lock:
            next_id[0] += 1
            self.conn_id = next_id[0]
    def do_GET(self):
        payload = ('id=' + str(self.conn_id)).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *a): pass

http.server.ThreadingHTTPServer(('127.0.0.1', $port_quic_pool_upstream), \
    Handler).serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent \
    "http://127.0.0.1:$port_quic_pool_upstream/quic-pool-x" >/dev/null && break
  sleep 1
done
port_quic_pool=$((port + 122))
port_quic_pool_udp=$((port + 123))
# --health-check-interval pushed out to effectively "never, within this
# test's runtime": magnus's own active health checker opens its own
# periodic probe connections to this same backend independent of
# anything under test here, which would otherwise consume a connection
# id that simply never appears in any of these responses -- harmless in
# principle (see 1a's own identical comment on this), but pushed out
# anyway to keep this block's own timing predictable.
"$binary" --port "$port_quic_pool" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_pool_udp" \
  --upstream "127.0.0.1:$port_quic_pool_upstream" \
  --health-check-interval 3600 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_quic_pool/healthz" \
    >/dev/null && break
  sleep 1
done

quic_pool_baseline=$("$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_pool_udp" /proxy/quic-pool-x | tail -1)
for _ in 1 2 3 4 5; do
  test "$("$project_dir/build/quic-handshake-check" 127.0.0.1 \
    "$port_quic_pool_udp" /proxy/quic-pool-x | tail -1)" \
    = "$quic_pool_baseline"
done

# One shared pool, not one per protocol: an ordinary HTTP/1.1 request
# against the same running magnus instance lands on that same pooled
# upstream connection id (-k https:// and --http1.1, not http:// --
# this instance's own --tls-cert/--tls-key make the main --port
# listener HTTPS-only, and curl negotiates h2 over TLS by default when
# the server offers it).
h1_pool_id=$(curl -k --http1.1 --fail --silent \
  "https://127.0.0.1:$port_quic_pool/proxy/quic-pool-x")
test "$h1_pool_id" = "$quic_pool_baseline"

kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Phase 4k: retry-based stateless address validation (RFC 9000 8.1.2)
# -- every QUIC connection above (4a through 4j) already went through
# a Retry round-trip transparently on every one of its own requests;
# this block is the one explicit assertion that a Retry is actually
# what happened, not merely that the requests still worked despite it.
# magnus_quic_retry_total (roadmap 4k's own new /metrics counter, see
# magnus_quic_send_retry() in src/magnus_quic.c) is incremented once
# per Retry packet actually sent, and read by the exact same
# magnus_build_metrics() every protocol's own /metrics already shares
# -- so it must read 0 before any QUIC connection has ever been
# attempted against this fresh instance, and it must have gone up by
# the time an HTTP/1.1 request reads it back afterward, proving it is
# one shared counter, not a QUIC-only one, same "one shared thing, not
# per-protocol" shape 4j's own pooling block above already proved for
# the connection pool.
port_quic_retry=$((port + 124))
port_quic_retry_udp=$((port + 125))
"$binary" --port "$port_quic_retry" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_retry_udp" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_quic_retry/healthz" \
    >/dev/null && break
  sleep 1
done

retry_before=$(curl -k --http1.1 --fail --silent \
  "https://127.0.0.1:$port_quic_retry/metrics" \
  | sed -n 's/^magnus_quic_retry_total //p')
test "$retry_before" = 0

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_quic_retry_udp" \
  /healthz >/dev/null

retry_after=$(curl -k --http1.1 --fail --silent \
  "https://127.0.0.1:$port_quic_retry/metrics" \
  | sed -n 's/^magnus_quic_retry_total //p')
test "$retry_after" -gt "$retry_before"

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Phase 4l: connection migration / reactive path validation (RFC 9000
# 9.3). quic-handshake-check's own "migrate" mode (see its file header)
# completes one request, then rebinds to a fresh local UDP port and
# completes a SECOND, independent request over the SAME QUIC connection
# from there -- proving the read-path fix in
# magnus_quic_listener_service() (feed the packet's own actual
# recvfrom() path, not the connection's last-known one) actually lets
# ngtcp2's own PATH_CHALLENGE/PATH_RESPONSE validation run, not just
# that it compiles. magnus_quic_migration_total (the new /metrics
# counter magnus_quic_path_validation() increments) reads 0 before any
# path change and increases by the time the migrated request completes
# -- the same "shared counter, read back over HTTP/1.1" proof 4k's own
# block above already established for its own counter, applied to this
# one instead.
port_quic_migrate=$((port + 126))
port_quic_migrate_udp=$((port + 127))
"$binary" --port "$port_quic_migrate" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_migrate_udp" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_quic_migrate/healthz" \
    >/dev/null && break
  sleep 1
done

migration_before=$(curl -k --http1.1 --fail --silent \
  "https://127.0.0.1:$port_quic_migrate/metrics" \
  | sed -n 's/^magnus_quic_migration_total //p')
test "$migration_before" = 0

migrate_status=$("$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_migrate_udp" /healthz - - migrate | head -1)
test "$migrate_status" = "status: 200"

migration_after=$(curl -k --http1.1 --fail --silent \
  "https://127.0.0.1:$port_quic_migrate/metrics" \
  | sed -n 's/^magnus_quic_migration_total //p')
test "$migration_after" -gt "$migration_before"

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Proxy dispatch response compression, HTTP/3 (roadmap 2a-4): the third
# and final protocol -- same deferred-submission-until-compressed shape
# as h1 (2a-2)/h2 (2a-3), adapted to nghttp3's own frame-based,
# pull-driven response model (nghttp3_conn_submit_response(), deferred
# via stream->compress_pending exactly like h2's own submit_response2()
# is). Reuses compress_proxy_root's own fixture files (page.html/
# image.png/tiny.html) from the h1/h2 block above rather than
# recreating them.
port_quic_compress_proxy_upstream=$((port + 130))
port_quic_compress_proxy=$((port + 131))
port_quic_compress_proxy_udp=$((port + 132))
python3 -m http.server "$port_quic_compress_proxy_upstream" --bind 127.0.0.1 \
  --directory "$compress_proxy_root" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent \
    "http://127.0.0.1:$port_quic_compress_proxy_upstream/page.html" \
    >/dev/null && break
  sleep 1
done
"$binary" --port "$port_quic_compress_proxy" --root "$web_root" \
  --tls-cert "$web_root/quic-server.crt" --tls-key "$web_root/quic-server.key" \
  --quic-port "$port_quic_compress_proxy_udp" \
  --upstream "127.0.0.1:$port_quic_compress_proxy_upstream" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent \
    "https://127.0.0.1:$port_quic_compress_proxy/healthz" >/dev/null && break
  sleep 1
done

"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_compress_proxy_udp" /proxy/page.html gzip \
  > "$web_root/quic-compress-proxy-gzip-out"
grep -qE '^status: 200$' "$web_root/quic-compress-proxy-gzip-out"
grep -qE '^content-encoding: gzip$' "$web_root/quic-compress-proxy-gzip-out"
grep -qiE '^vary: Accept-Encoding$' "$web_root/quic-compress-proxy-gzip-out"
tail -n +6 "$web_root/quic-compress-proxy-gzip-out" | gunzip \
  | diff - "$compress_proxy_root/page.html"

"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_compress_proxy_udp" /proxy/page.html - \
  > "$web_root/quic-compress-proxy-plain-out"
grep -qE '^status: 200$' "$web_root/quic-compress-proxy-plain-out"
! grep -q '^content-encoding:' "$web_root/quic-compress-proxy-plain-out"
tail -n +4 "$web_root/quic-compress-proxy-plain-out" \
  | diff - "$compress_proxy_root/page.html"

"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_compress_proxy_udp" /proxy/image.png gzip \
  > "$web_root/quic-compress-proxy-png-out"
grep -qE '^status: 200$' "$web_root/quic-compress-proxy-png-out"
! grep -q '^content-encoding:' "$web_root/quic-compress-proxy-png-out"

"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_compress_proxy_udp" /proxy/tiny.html gzip \
  > "$web_root/quic-compress-proxy-tiny-out"
grep -qE '^status: 200$' "$web_root/quic-compress-proxy-tiny-out"
! grep -q '^content-encoding:' "$web_root/quic-compress-proxy-tiny-out"

# Roadmap 2a-5: zstd through the HTTP/3 proxy dispatch path -- same
# deferred-submission-until-compressed shape as gzip above, just a
# different encoder/Content-Encoding.
"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_compress_proxy_udp" /proxy/page.html zstd \
  > "$web_root/quic-compress-proxy-zstd-out"
grep -qE '^status: 200$' "$web_root/quic-compress-proxy-zstd-out"
grep -qE '^content-encoding: zstd$' "$web_root/quic-compress-proxy-zstd-out"
grep -qiE '^vary: Accept-Encoding$' "$web_root/quic-compress-proxy-zstd-out"
tail -n +6 "$web_root/quic-compress-proxy-zstd-out" | zstd -dc \
  | diff - "$compress_proxy_root/page.html"

# Roadmap 2a-6: Brotli through the HTTP/3 proxy dispatch path -- same
# deferred-submission-until-compressed shape as gzip/zstd above.
"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_compress_proxy_udp" /proxy/page.html br \
  > "$web_root/quic-compress-proxy-brotli-out"
grep -qE '^status: 200$' "$web_root/quic-compress-proxy-brotli-out"
grep -qE '^content-encoding: br$' "$web_root/quic-compress-proxy-brotli-out"
grep -qiE '^vary: Accept-Encoding$' "$web_root/quic-compress-proxy-brotli-out"
tail -n +6 "$web_root/quic-compress-proxy-brotli-out" | brotli -dc \
  | diff - "$compress_proxy_root/page.html"

# Streaming proxy dispatch response compression, HTTP/3 (roadmap 2a-12):
# the third and final protocol slice, closing out the whole "streaming/
# chunked compression above 8 MiB" thread that began with 2a-7's own
# static-file HTTP/1.1 increment. Like h2 (2a-11), no close-delimited-
# framing workaround was needed -- h3 never requires a Content-Length
# ahead of a DATA-frame response either. Reuses stream.html (already
# created past the 8 MiB bound by the HTTP/1.1 streaming-compress block
# above) from this same compress_proxy_root the upstream above serves.
python3 "$project_dir/tests/test-h3-budget.py" "$project_dir/build/quic-handshake-check" \
  "$port_quic_compress_proxy_udp" "$port_quic_compress_proxy" "$compress_proxy_root"
"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_compress_proxy_udp" /proxy/stream.html gzip \
  > "$web_root/quic-compress-proxy-stream-gzip-out"
grep -qE '^status: 200$' "$web_root/quic-compress-proxy-stream-gzip-out"
grep -qE '^content-encoding: gzip$' "$web_root/quic-compress-proxy-stream-gzip-out"
grep -qiE '^vary: Accept-Encoding$' "$web_root/quic-compress-proxy-stream-gzip-out"
! grep -q '^content-length:' "$web_root/quic-compress-proxy-stream-gzip-out"
tail -n +6 "$web_root/quic-compress-proxy-stream-gzip-out" | gunzip \
  | diff - "$compress_proxy_root/stream.html"

"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_compress_proxy_udp" /proxy/stream.html zstd \
  > "$web_root/quic-compress-proxy-stream-zstd-out"
grep -qE '^status: 200$' "$web_root/quic-compress-proxy-stream-zstd-out"
grep -qE '^content-encoding: zstd$' "$web_root/quic-compress-proxy-stream-zstd-out"
! grep -q '^content-length:' "$web_root/quic-compress-proxy-stream-zstd-out"
tail -n +6 "$web_root/quic-compress-proxy-stream-zstd-out" | zstd -dc \
  | diff - "$compress_proxy_root/stream.html"

"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_compress_proxy_udp" /proxy/stream.html br \
  > "$web_root/quic-compress-proxy-stream-brotli-out"
grep -qE '^status: 200$' "$web_root/quic-compress-proxy-stream-brotli-out"
grep -qE '^content-encoding: br$' "$web_root/quic-compress-proxy-stream-brotli-out"
! grep -q '^content-length:' "$web_root/quic-compress-proxy-stream-brotli-out"
tail -n +6 "$web_root/quic-compress-proxy-stream-brotli-out" | brotli -dc \
  | diff - "$compress_proxy_root/stream.html"

# A follow-up plain request confirms the server keeps answering normally
# right after a streamed proxy response, the same stability check every
# earlier streaming-compression block in this file already runs (see
# 2a-9's own h3 static-file block for the caveat on what this does and
# does not prove about connection reuse over QUIC).
"$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_compress_proxy_udp" /healthz - \
  > "$web_root/quic-compress-proxy-stream-healthz-out"
grep -qE '^status: 200$' "$web_root/quic-compress-proxy-stream-healthz-out"

kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Real IP, HTTP/3 (roadmap 2b, extended here): Forwarded/X-Forwarded-For
# resolution reaching source_cidr route matching over QUIC -- the exact
# same config-file-mode proof (a resolved address makes a denied
# source_cidr reachable/unreachable) the HTTP/1.1 realip block above
# already gives, now for HTTP/3. PROXY protocol v1/v2 has no QUIC
# analogue and stays untested here for that same reason (see
# magnus_quic_stream_t's own effective_client_address comment).
port_quic_realip=$((port + 133))
port_quic_realip_udp=$((port + 134))
quic_realip_root="$web_root/quic-realip"
mkdir -p "$quic_realip_root"
printf '%s\n' 'quic realip ok' >"$quic_realip_root/hello.txt"
quic_realip_config="$web_root/quic-realip.conf"
cat > "$quic_realip_config" <<EOF
port = $port_quic_realip
root = $quic_realip_root
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
quic_listen = $port_quic_realip_udp
trusted_proxies = 127.0.0.1/32
route = source_cidr=9.9.9.0/24; action=deny
EOF
"$binary" --config "$quic_realip_config" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_quic_realip/healthz" \
    >/dev/null && break
  sleep 1
done

# X-Forwarded-For from a trusted peer resolves and reaches routing: a
# denied source_cidr becomes reachable through the header, proving this
# is real request-time resolution over QUIC, not just an access-log
# cosmetic.
test "$("$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_realip_udp" /hello.txt - - - 9.9.9.9 | head -1)" \
  = "status: 403"
test "$("$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_realip_udp" /hello.txt - - - 1.2.3.4 | tail -1)" \
  = "quic realip ok"
# No X-Forwarded-For at all: routes against the raw QUIC peer address
# (127.0.0.1 here), which the deny CIDR does not match either.
test "$("$project_dir/build/quic-handshake-check" 127.0.0.1 \
  "$port_quic_realip_udp" /hello.txt | tail -1)" = "quic realip ok"

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
echo "quic: handshake + HTTP/3 static/healthz/metrics GET/404, admin isolation, proxy dispatch GET/404/502 + byte-exact streamed payloads, static-file gzip compression, route table proxy/deny/grpc-505 dispatch, connect-failure retry, cookie-based session affinity, reverse-proxy response caching, upstream connection pooling, retry-based stateless address validation, connection migration/reactive path validation, proxy dispatch response compression, Real-IP-aware source_cidr matching ok (Phase 4b/4c/4d/4e/4f/4g/4h/4i/4j/4k/4l/2a-4/2b, see src/magnus_quic.h)"
else
  echo "SKIP QUIC (HTTP3=off)"
fi

# TLS-upstream connections (1a-2): Magnus originating TLS itself while
# proxying to a "https://"-marked upstream endpoint, not merely
# terminating TLS on the client-facing side the way every other https://
# reference in this file does. Exercises all three configurable
# outcomes: verification off entirely, verification on against an
# untrusted self-signed certificate (must be rejected, a clean 502, not
# a hang or crash), and verification on with that same certificate
# explicitly trusted via upstream_tls_ca_file (must succeed). This is a
# real, previously-uncovered gap: no prior version of this file ever
# exercised Magnus originating a TLS connection outward, and doing so
# for the first time here caught a genuine bug during development (see
# CHANGELOG.md's 2.2.0 entry) -- magnus_upstream_tls_new() built the
# client-side SSL* correctly (SNI/hostname or IP verification armed as
# appropriate) but never called SSL_set_fd(), leaving it with no
# transport to actually speak over; SSL_connect() failed immediately,
# before a single byte reached the network, regardless of
# upstream_tls_verify -- a defect purely static review of the otherwise
# fully-correct-looking connect/handshake code missed twice over.
# health_check_interval_seconds is pushed out to keep roadmap 2f's own
# active health-check prober (HTTP/1.1 plaintext only, see
# magnus_health_tick()'s own comment) from ever firing during this short
# test: probing a TLS-only endpoint in plaintext is itself a known,
# documented scope gap of 2f, not something 1a-2 fixes.
tls_upstream_root="$web_root/tls-upstream"
mkdir -p "$tls_upstream_root"
printf '%s\n' 'tls upstream backend ok' >"$tls_upstream_root/hello.txt"
# -addext subjectAltName is required, not cosmetic: magnus_upstream_tls_new()
# verifies a literal-IP endpoint via X509_VERIFY_PARAM_set1_ip_asc(), which
# (RFC 6125) checks the certificate's IP SAN entry only -- it never falls
# back to CN the way legacy hostname checking sometimes does -- so a cert
# with a matching CN but no IP SAN still fails verification even against
# its own trusted CA. Case 3 below exists specifically to prove
# upstream_tls_ca_file's trust actually gets exercised, so this SAN is
# what makes that case meaningful rather than accidentally always-502.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=127.0.0.1' \
  -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$web_root/tls-upstream-server.key" \
  -out "$web_root/tls-upstream-server.crt" >/dev/null 2>&1
upstream_tls=$((port + 136))
cat > "$web_root/tls-upstream-backend.py" <<PYEOF
import http.server, ssl, sys, os
os.chdir(sys.argv[2])
httpd = http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])),
                               http.server.SimpleHTTPRequestHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=sys.argv[3], keyfile=sys.argv[4])
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
PYEOF
python3 "$web_root/tls-upstream-backend.py" "$upstream_tls" \
  "$tls_upstream_root" "$web_root/tls-upstream-server.crt" \
  "$web_root/tls-upstream-server.key" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$upstream_tls/hello.txt" \
    >/dev/null && break
  sleep 1
done

# Case 1: upstream_tls_verify = off -- the self-signed cert is accepted
# without question.
port_tls_upstream_off=$((port + 137))
cat > "$web_root/tls-upstream-off.conf" <<EOF
port = $port_tls_upstream_off
root = $tls_upstream_root
upstream = https://127.0.0.1:$upstream_tls
upstream_tls_verify = off
health_check_interval_seconds = 3600
EOF
"$binary" --config "$web_root/tls-upstream-off.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_tls_upstream_off/healthz" \
    >/dev/null && break
  sleep 1
done
test "$(curl --fail --silent \
  "http://127.0.0.1:$port_tls_upstream_off/proxy/hello.txt")" \
  = 'tls upstream backend ok'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Case 2: verification on (the default), no CA configured -- the
# self-signed cert is untrusted and the handshake must fail, surfacing
# as a clean 502.
port_tls_upstream_untrusted=$((port + 138))
cat > "$web_root/tls-upstream-untrusted.conf" <<EOF
port = $port_tls_upstream_untrusted
root = $tls_upstream_root
upstream = https://127.0.0.1:$upstream_tls
health_check_interval_seconds = 3600
EOF
"$binary" --config "$web_root/tls-upstream-untrusted.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent \
    "http://127.0.0.1:$port_tls_upstream_untrusted/healthz" \
    >/dev/null && break
  sleep 1
done
test "$(curl --silent --max-time 5 --output /dev/null \
  --write-out '%{http_code}' \
  "http://127.0.0.1:$port_tls_upstream_untrusted/proxy/hello.txt")" = 502
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Case 3: verification on, upstream_tls_ca_file explicitly trusts this
# self-signed certificate -- must succeed, proving upstream_tls_ca_file
# is actually wired into the handshake, not just accepted by the config
# parser (tests/test-config.c already covers the parser side alone).
port_tls_upstream_cafile=$((port + 139))
cat > "$web_root/tls-upstream-cafile.conf" <<EOF
port = $port_tls_upstream_cafile
root = $tls_upstream_root
upstream = https://127.0.0.1:$upstream_tls
upstream_tls_ca_file = $web_root/tls-upstream-server.crt
health_check_interval_seconds = 3600
EOF
"$binary" --config "$web_root/tls-upstream-cafile.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent \
    "http://127.0.0.1:$port_tls_upstream_cafile/healthz" \
    >/dev/null && break
  sleep 1
done
test "$(curl --fail --silent \
  "http://127.0.0.1:$port_tls_upstream_cafile/proxy/hello.txt")" \
  = 'tls upstream backend ok'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
echo "tls-upstream: verify=off accepts self-signed, verify=on rejects untrusted (502), verify=on+upstream_tls_ca_file trusts it (1a-2, see CHANGELOG.md 2.2.0)"

# Active health checking (2f) against a TLS-marked upstream endpoint: closes
# a gap documented (not fixed) alongside 1a-2 above and now fixed in the
# same 2.2.0 line -- magnus_health_tick()'s probe used to always speak
# plaintext HTTP/1.1, so it got no further than a garbled handshake against
# a TLS-only backend and every probe simply failed, forever, regardless of
# how healthy that backend actually was. Mirrors the existing M3 "active
# health check finds a dead endpoint, and recovers it, purely in the
# background" test above exactly -- no proxy traffic sent at all during
# this block, so only the periodic active probe (not passive,
# traffic-driven health) can move magnus_upstream_endpoints_healthy -- the
# one difference being the endpoint this points at is `https://`, and the
# backend that eventually comes up speaks TLS only. Reuses this file's own
# tls-upstream-server.crt/.key (SAN already covers 127.0.0.1) generated
# above; default health_check_interval_seconds/health_check_failure_threshold
# (5s/3), same ~11-15s margin as M3.
probe_upstream_tls_health=$((port + 140))
port_health_tls=$((port + 141))
cat > "$web_root/health-tls.conf" <<EOF
port = $port_health_tls
root = $tls_upstream_root
upstream = https://127.0.0.1:$probe_upstream_tls_health
upstream_tls_ca_file = $web_root/tls-upstream-server.crt
EOF
"$binary" --config "$web_root/health-tls.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_health_tls/healthz" \
    >/dev/null && break
  sleep 1
done
unhealthy_seen=0
for attempt in $(seq 1 18); do
  sleep 1
  if curl --fail --silent "http://127.0.0.1:$port_health_tls/metrics" \
      | grep -Eq '^magnus_upstream_endpoints_healthy 0$'; then
    unhealthy_seen=1
    break
  fi
done
test "$unhealthy_seen" = 1

python3 "$web_root/tls-upstream-backend.py" "$probe_upstream_tls_health" \
  "$tls_upstream_root" "$web_root/tls-upstream-server.crt" \
  "$web_root/tls-upstream-server.key" >/dev/null 2>&1 &
backend_pid=$!
recovered=0
for attempt in $(seq 1 10); do
  sleep 1
  if curl --fail --silent "http://127.0.0.1:$port_health_tls/metrics" \
      | grep -Eq '^magnus_upstream_endpoints_healthy 1$'; then
    recovered=1
    break
  fi
done
test "$recovered" = 1
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
echo "health-check tls-awareness: active probe against a TLS-marked upstream finds it dead, then recovers it, purely via periodic probing (2f, see CHANGELOG.md 2.2.0)"

if http3_enabled; then
# H3 parity regression: action=deny precedes /metrics and /healthz, shared
# H1/H3 rate-limit bucket (429, /healthz exempt), draining /healthz 503,
# H3 access logs + request/4xx/5xx/rate-limit counters, and TLS-marked
# upstream enforcement (no plaintext fallback).
port_h3_parity=$((port + 142))
port_h3_parity_udp=$((port + 143))
h3_parity_log="$web_root/h3-parity.log"
: > "$h3_parity_log"
cat > "$web_root/h3-parity.conf" <<EOF
port = $port_h3_parity
root = $tls_upstream_root
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
quic_listen = $port_h3_parity_udp
# cycle0231: 0.001 rps instead of 1 rps -- see the shared-bucket step
# below. burst stays 2: the bucket is now drained once, in a single
# no-refill window, rather than refilled between steps.
rate_limit_rps = 0.001
rate_limit_burst = 2
route = path_prefix=/metrics; action=deny
route = path_prefix=/healthz; cookie:deny_hz=1; action=deny
EOF
"$binary" --config "$web_root/h3-parity.conf" 2>"$h3_parity_log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_h3_parity/healthz" \
    >/dev/null && break
  sleep 1
done

# 1) action=deny must precede /metrics and /healthz on HTTP/3.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_h3_parity_udp" \
  /metrics > "$web_root/h3-deny-metrics"
grep -qE '^status: 403$' "$web_root/h3-deny-metrics"

"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_h3_parity_udp" \
  /healthz - "deny_hz=1" > "$web_root/h3-deny-healthz"
grep -qE '^status: 403$' "$web_root/h3-deny-healthz"

# 2) Shared rate-limit bucket across H1 and H3 (burst=2, rps=0.001):
# consume 1 token via H1 and 1 via H3, so the next H3 request in the same
# window must get 429, while /healthz remains exempt (200) even with the
# bucket at zero.
#
# This used to be `sleep 3` + a 1 rps bucket. Two things were wrong with
# that. (a) The sleep was justified as letting "tokens from the two deny
# checks above" refill, but those checks target /metrics and /healthz,
# which are rate-limit EXEMPT -- the exemption is evaluated before the
# limiter, so an action=deny 403 on either path costs no token and there
# was nothing to refill. (b) The limiter is fed a whole monotonic second
# (magnus_steady_seconds() * 1000 -> magnus_rate_allow(),
# src/magnus_policy.c), so the bucket gains `rps` tokens whenever a
# CLOCK_MONOTONIC second boundary falls between two requests. At 1 rps one
# such crossing was a full refill, so "the 3rd request is 429" held only
# while no tick landed inside the H1 request plus two QUIC handshakes
# below. Under suite load one did: the 3rd request found a fresh token,
# answered 200, and the block failed intermittently. At 0.001 rps a tick
# is worth 0.001 tokens, so no step below depends on how long the
# preceding ones took.
test "$(curl -k --http1.1 --silent --output /dev/null --write-out '%{http_code}' \
  "https://127.0.0.1:$port_h3_parity/hello.txt")" = 200
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_h3_parity_udp" \
  /hello.txt > "$web_root/h3-rate-ok"
grep -qE '^status: 200$' "$web_root/h3-rate-ok"
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_h3_parity_udp" \
  /hello.txt > "$web_root/h3-rate-429"
grep -qE '^status: 429$' "$web_root/h3-rate-429"
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_h3_parity_udp" \
  /healthz > "$web_root/h3-healthz-ok"
grep -qE '^status: 200$' "$web_root/h3-healthz-ok"

# 3) Draining mode (SIGUSR1): establish an H3 connection BEFORE drain,
# send SIGUSR1, verify new H3 connections are refused during drain (F-4),
# verify the ALREADY-ESTABLISHED H3 connection sees /healthz flip to 503
# "magnus: draining", and verify magnus exits once active sessions close.
python3 - "$port_h3_parity" "$port_h3_parity_udp" "$server_pid" \
  "$project_dir/build/quic-handshake-check" <<'PYEOF'
import os, signal, socket, ssl, subprocess, sys, time

tcp_port = int(sys.argv[1])
udp_port = sys.argv[2]
srv_pid = int(sys.argv[3])
checker = sys.argv[4]

# TLS verification ON by default (see MAGNUS_TEST_CA_FILE /
# MAGNUS_TEST_INSECURE=1 explicit-exception convention).
ctx = (ssl._create_unverified_context()
       if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1"
       else ssl.create_default_context(
           cafile=__import__("os").environ.get("MAGNUS_TEST_CA_FILE") or None))
raw = socket.create_connection(("127.0.0.1", tcp_port), timeout=5)
tls_sock = ctx.wrap_socket(raw, server_hostname="localhost")
tls_sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
before = tls_sock.recv(4096)
assert before.startswith(b"HTTP/1.1 200 OK"), before

# Establish a persistent H3 connection BEFORE drain starts.
h3_env = os.environ.copy()
h3_env["QUIC_RECHECK_WAIT_STDIN"] = "/healthz"
h3_proc = subprocess.Popen(
    [checker, "127.0.0.1", udp_port, "/healthz"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    text=True, env=h3_env,
)
ready_line = h3_proc.stdout.readline()
assert ready_line.strip() == "ready: 200", (ready_line, h3_proc.stderr.read())

os.kill(srv_pid, signal.SIGUSR1)
time.sleep(0.5)

# A brand-new H3 connection during drain must be rejected (F-4).
refuse_env = os.environ.copy()
refuse_env["QUIC_DEADLINE_SECONDS"] = "2"
refused = subprocess.run(
    [checker, "127.0.0.1", udp_port, "/healthz"],
    capture_output=True, text=True, env=refuse_env,
)
assert refused.returncode != 0, ("new H3 connection unexpectedly succeeded during drain", refused.stdout)

# The already-established H3 connection still sees /healthz -> 503.
h3_out, h3_err = h3_proc.communicate("go\n", timeout=8)
assert h3_proc.returncode == 0, (h3_proc.returncode, h3_out, h3_err)
assert "status: 503\n" in h3_out, h3_out
assert "magnus: draining" in h3_out, h3_out

tls_sock.close()
PYEOF

# Once the held TCP connection closes, draining magnus exits on its own.
for attempt in 1 2 3 4 5; do
  kill -0 "$server_pid" 2>/dev/null || break
  sleep 1
done
kill -TERM "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
server_pid=

# Verify H3 access log lines were emitted for 403, 429, 200, and 503.
grep -q 'target=/metrics status=403' "$h3_parity_log"
grep -q 'target=/hello.txt status=429' "$h3_parity_log"
grep -q 'target=/healthz status=503' "$h3_parity_log"

# 4) H3 TLS-upstream parity: untrusted self-signed cert rejected (502, no
# plaintext fallback), trusted CA succeeds (200), plaintext backend behind
# https:// rejected (502), and H3 requests increment magnus_requests_total.
port_h3_tls_backend=$((port + 144))
port_h3_tls_srv=$((port + 145))
port_h3_tls_udp=$((port + 146))
python3 "$web_root/tls-upstream-backend.py" "$port_h3_tls_backend" \
  "$tls_upstream_root" "$web_root/tls-upstream-server.crt" \
  "$web_root/tls-upstream-server.key" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_h3_tls_backend/hello.txt" \
    >/dev/null && break
  sleep 1
done

# 4a) Untrusted cert with default upstream_tls_verify=on -> 502.
cat > "$web_root/h3-tls-untrusted.conf" <<EOF
port = $port_h3_tls_srv
root = $tls_upstream_root
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
quic_listen = $port_h3_tls_udp
upstream = https://127.0.0.1:$port_h3_tls_backend
health_check_interval_seconds = 3600
EOF
"$binary" --config "$web_root/h3-tls-untrusted.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_h3_tls_srv/healthz" \
    >/dev/null && break
  sleep 1
done
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_h3_tls_udp" \
  /proxy/hello.txt > "$web_root/h3-tls-untrusted-out"
grep -qE '^status: 502$' "$web_root/h3-tls-untrusted-out"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# 4b) Trusted CA -> 200 over TLS, and magnus_requests_total increments on H3.
cat > "$web_root/h3-tls-trusted.conf" <<EOF
port = $port_h3_tls_srv
root = $tls_upstream_root
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
quic_listen = $port_h3_tls_udp
upstream = https://127.0.0.1:$port_h3_tls_backend
upstream_tls_ca_file = $web_root/tls-upstream-server.crt
health_check_interval_seconds = 3600
EOF
"$binary" --config "$web_root/h3-tls-trusted.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_h3_tls_srv/healthz" \
    >/dev/null && break
  sleep 1
done
h3_req_before=$(curl -k --http1.1 --fail --silent \
  "https://127.0.0.1:$port_h3_tls_srv/metrics" \
  | sed -n 's/^magnus_requests_total //p')
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_h3_tls_udp" \
  /proxy/hello.txt > "$web_root/h3-tls-trusted-out"
grep -qE '^status: 200$' "$web_root/h3-tls-trusted-out"
grep -q 'tls upstream backend ok' "$web_root/h3-tls-trusted-out"
h3_req_after=$(curl -k --http1.1 --fail --silent \
  "https://127.0.0.1:$port_h3_tls_srv/metrics" \
  | sed -n 's/^magnus_requests_total //p')
# h3_req_after includes the /metrics scrape + at least the 1 H3 proxy request.
test "$h3_req_after" -ge $((h3_req_before + 2))
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# 4c) Plaintext backend behind https:// upstream must be rejected (502),
# never contacted in plaintext.
python3 -m http.server "$port_h3_tls_backend" --bind 127.0.0.1 \
  --directory "$tls_upstream_root" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_h3_tls_backend/hello.txt" \
    >/dev/null && break
  sleep 1
done
"$binary" --config "$web_root/h3-tls-trusted.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_h3_tls_srv/healthz" \
    >/dev/null && break
  sleep 1
done
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_h3_tls_udp" \
  /proxy/hello.txt > "$web_root/h3-tls-plain-reject-out"
grep -qE '^status: 502$' "$web_root/h3-tls-plain-reject-out"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
echo "h3-parity: deny-before-metrics/healthz, shared rate-limit 429, drain 503, access-log/counters, and TLS-upstream enforcement ok"
else
  echo "SKIP H3 parity (HTTP3=off)"
fi

# =============================================================================
# cycle1930: route/dispatch path-security regressions
# (cycle1906-claude-core-vuln.md findings 1-1 and 1-2,
#  cycle1906-agy-core-checklist.md P0 #2 / PT-04)
# =============================================================================

# ---------------------------------------------------------------------------
# (1/3) Route path_prefix matching is normalization-aware, so action=deny
# cannot be bypassed by an equivalent-but-differently-spelled path
# (finding 1-2). Every variant below reaches an upstream or application
# framework as "/admin/..." -- before this fix each one missed the deny
# route's byte-prefix comparison and fell through to the catch-all/static
# dispatch instead.
#
# Policy proven here, in two halves:
#   * permissive half -- "//", "/./", an inside-the-root "/x/../" and
#     "%XX" are *normalized*, not rejected: they still route (and still
#     forward their raw, unmodified target upstream), because legitimate
#     clients genuinely send them;
#   * strict half -- a target with no canonical meaning at all (malformed
#     or truncated "%XX", an escape decoding to a control byte, a ".."
#     climbing above the root) is refused with 400 at the head of
#     dispatch on all three protocols, because there is no safe way to
#     pick between Magnus's reading of it and the upstream's.
# Every request here uses curl --path-as-is: without it curl itself
# resolves "/./" and "/../" client-side and the server never sees the
# variant under test.
pathsec_upstream=$((port + 150))
port_pathsec=$((port + 151))
port_pathsec_udp=$((port + 152))
pathsec_root=$(mktemp -d)
mkdir -p "$pathsec_root/admin"
printf '%s\n' 'pathsec static ok' >"$pathsec_root/hello.txt"
printf '%s\n' 'ADMIN-SECRET-SHOULD-NEVER-BE-SERVED' >"$pathsec_root/admin/users.txt"
python3 -c "
import http.server

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ('upstream-saw path=' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

http.server.HTTPServer(('127.0.0.1', $pathsec_upstream), Handler).serve_forever()
" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$pathsec_upstream/ping" >/dev/null \
    && break
  sleep 1
done
cat > "$web_root/pathsec.conf" <<EOF
port = $port_pathsec
root = $pathsec_root
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
$(quic_config "$port_pathsec_udp")
upstream = 127.0.0.1:$pathsec_upstream
route = path_prefix=/admin/; action=deny
route = path_prefix=/proxy/admin; action=deny
route = path_prefix=/proxy/raw; action=proxy
route = path_prefix=/api; action=proxy
EOF
"$binary" --config "$web_root/pathsec.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_pathsec/healthz" >/dev/null \
    && break
  sleep 1
done

pathsec_status() {
  curl -k --path-as-is --http1.1 --silent --output /dev/null \
    --write-out '%{http_code}' "https://127.0.0.1:$port_pathsec$1"
}

# HTTP/1.1: the protected path and all seven bypass spellings of it.
for variant in \
  '/admin/users.txt' \
  '/%61dmin/users.txt' \
  '/./admin/users.txt' \
  '//admin/users.txt' \
  '/x/../admin/users.txt' \
  '/%2e/admin/users.txt' \
  '/x/%2e%2e/admin/users.txt' \
  '/admin%2fusers.txt' ; do
  test "$(pathsec_status "$variant")" = '403'
done
# ...and none of them ever produced the file's contents, over any route.
for variant in '/%61dmin/users.txt' '//admin/users.txt' \
               '/x/../admin/users.txt' ; do
  ! curl -k --path-as-is --http1.1 --silent \
    "https://127.0.0.1:$port_pathsec$variant" \
    | grep -q 'ADMIN-SECRET-SHOULD-NEVER-BE-SERVED'
done

# Strict half: no canonical meaning -> 400, on HTTP/1.1.
for bad in '/../etc/passwd' '/%2e%2e/etc/passwd' '/a/../../etc/passwd' \
           '/%zz' '/%4' '/%00' '/%0a' ; do
  test "$(pathsec_status "$bad")" = '400'
done

# Permissive half: ordinary traffic is untouched. A normal static file, a
# normal proxied request (raw target forwarded through unmodified, query
# string and percent-escapes intact), and the "//"/"/./"/inside-the-root
# "/../" spellings of that same proxy route -- all of which normalize to
# "/api/..." and therefore still match it rather than being refused.
test "$(curl -k --path-as-is --http1.1 --fail --silent \
  "https://127.0.0.1:$port_pathsec/hello.txt")" = 'pathsec static ok'
curl -k --path-as-is --http1.1 --fail --silent \
  "https://127.0.0.1:$port_pathsec/api/foo?x=1" \
  | grep -q '^upstream-saw path=/api/foo?x=1$'
curl -k --path-as-is --http1.1 --fail --silent \
  "https://127.0.0.1:$port_pathsec/api/a%20b" \
  | grep -q '^upstream-saw path=/api/a%20b$'
curl -k --path-as-is --http1.1 --fail --silent \
  "https://127.0.0.1:$port_pathsec/api//foo" \
  | grep -q '^upstream-saw path=/api//foo$'
curl -k --path-as-is --http1.1 --fail --silent \
  "https://127.0.0.1:$port_pathsec/api/./foo" \
  | grep -q '^upstream-saw path=/api/./foo$'
curl -k --path-as-is --http1.1 --fail --silent \
  "https://127.0.0.1:$port_pathsec/api/x/../foo" \
  | grep -q '^upstream-saw path=/api/x/../foo$'
# A query string is exempt from the whole policy -- it never becomes a
# path, and "//" or "../" inside a query *value* is ordinary traffic.
curl -k --path-as-is --http1.1 --fail --silent \
  "https://127.0.0.1:$port_pathsec/api/foo?next=http://x//y&p=../z" \
  | grep -q '^upstream-saw path=/api/foo?next=http://x//y&p=../z$'

# HTTP/2 (TLS ALPN h2): identical answers -- magnus_h2_dispatch() runs the
# same admission check and shares magnus_route_matches().
pathsec_h2_status() {
  curl -k --path-as-is --http2 --silent --output /dev/null \
    --write-out '%{http_code}' "https://127.0.0.1:$port_pathsec$1"
}
for variant in '/admin/users.txt' '/%61dmin/users.txt' '/./admin/users.txt' \
               '//admin/users.txt' '/x/../admin/users.txt' \
               '/admin%2fusers.txt' ; do
  test "$(pathsec_h2_status "$variant")" = '403'
done
for bad in '/../etc/passwd' '/%zz' '/%00' ; do
  test "$(pathsec_h2_status "$bad")" = '400'
done
test "$(curl -k --path-as-is --http2 --fail --silent \
  "https://127.0.0.1:$port_pathsec/hello.txt")" = 'pathsec static ok'

if http3_enabled; then
# HTTP/3 (QUIC): same again, via this repo's own HTTP/3 client -- the
# matcher and the admission check are shared across all three protocols,
# so a bypass can never be reopened by switching protocol.
for variant in '/admin/users.txt' '/%61dmin/users.txt' '/./admin/users.txt' \
               '//admin/users.txt' '/x/../admin/users.txt' \
               '/admin%2fusers.txt' ; do
  "$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_pathsec_udp" \
    "$variant" | grep -qE '^status: 403$'
done
for bad in '/../etc/passwd' '/%zz' '/%00' ; do
  "$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_pathsec_udp" \
    "$bad" | grep -qE '^status: 400$'
done
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_pathsec_udp" \
  /hello.txt | grep -qE '^status: 200$'
fi

# Literal mount admission and directory-prefix matching on all transports.
pathsec_check() {
  test "$(pathsec_status "$1")" = "$2"
  test "$(pathsec_h2_status "$1")" = "$2"
  if http3_enabled; then
  response=$("$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_pathsec_udp" "$1")
  printf '%s\n' "$response" | grep -Fxq "status: $2"
  fi
  if test "$#" = 3; then
    if http3_enabled; then
      printf '%s\n' "$response" | grep -Fxq "upstream-saw path=$3"
    fi
    for protocol in --http1.1 --http2; do
      test "$(curl -ks --path-as-is "$protocol" "https://127.0.0.1:$port_pathsec$1")" = "upstream-saw path=$3"
    done
  fi
}
for bad in /proxy/../admin/secret /proxy/..%2fadmin%2fsecret /proxy/a/../../etc /proxy/../proxy/foo; do
  pathsec_check "$bad" 400
done
for denied in /admin/. /admin/%2e /admin/x/.. /proxy/x/../admin/secret; do
  pathsec_check "$denied" 403
done
pathsec_check /proxy 200 /
pathsec_check '/proxy?x=1' 200 '/?x=1'
pathsec_check /proxy/foo 200 /foo
pathsec_check '/proxy/x/../a%20b%3F?q=%2f' 200 '/a%20b%3F?q=%2f'
pathsec_check /proxy/raw/./foo 200 /proxy/raw/./foo

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid"
wait "$backend_pid" 2>/dev/null || true
backend_pid=
rm -rf "$pathsec_root"
echo "path-security: path_prefix deny cannot be bypassed by %XX//./../%2f spellings on h1/h2/h3; un-normalizable targets 400; normal static/proxy traffic (incl. query strings) unaffected (cycle1906 finding 1-2)"

# ---------------------------------------------------------------------------
# (2/3) FastCGI/SCGI/uwsgi dispatch applies the same traversal rules static
# serving does, via one shared function (finding 1-1). The upstream here is
# a port nothing listens on: a request that *passes* the gate therefore
# comes back 502 (it got as far as trying to connect), while a request the
# gate rejects comes back 400 without any upstream contact at all -- which
# is what distinguishes "blocked by the gate" from "blanket-failing every
# FastCGI request".
fcgi_dead=$((port + 153))
port_fcgi_sec=$((port + 154))
fcgi_root=$(mktemp -d)
cat > "$web_root/fcgi-sec.conf" <<EOF
port = $port_fcgi_sec
root = $web_root
fastcgi_upstream = 127.0.0.1:$fcgi_dead
fastcgi_root = $fcgi_root
scgi_upstream = 127.0.0.1:$fcgi_dead
scgi_root = $fcgi_root
uwsgi_upstream = 127.0.0.1:$fcgi_dead
uwsgi_root = $fcgi_root
route = path_prefix=/app; action=fastcgi
route = path_prefix=/sapp; action=scgi
route = path_prefix=/uapp; action=uwsgi
EOF
"$binary" --config "$web_root/fcgi-sec.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_fcgi_sec/healthz" >/dev/null \
    && break
  sleep 1
done
fcgi_sec_status() {
  curl --path-as-is --silent --output /dev/null --write-out '%{http_code}' \
    "http://127.0.0.1:$port_fcgi_sec$1"
}
# Control: a traversal-free script path reaches the (dead) upstream.
for ok_path in '/app/index.php' '/sapp/index.py' '/uapp/index.py' \
               '/app/index.php/extra/path/info' '/app/index.php?a=b//c' ; do
  test "$(fcgi_sec_status "$ok_path")" = '502'
done
# Rejected before any upstream connection: the spellings that make a
# synthesized SCRIPT_FILENAME (or a DOCUMENT_ROOT + SCRIPT_NAME/PATH_INFO
# pair the application server joins itself) ambiguous. "/app/x/../y.php"
# in particular stays inside fastcgi_root once php-fpm resolves it, so
# normalization alone would wave it through -- this is the stricter,
# filesystem-path-specific rule doing the work.
for bad_path in '/app/x/../y.php' '/app/a//b.php' '/app/./b.php' \
                '/app/%61.php' '/app/b.php/.' \
                '/sapp/x/../y.py' '/sapp/a//b.py' '/sapp/%61.py' \
                '/uapp/x/../y.py' '/uapp/a//b.py' '/uapp/%61.py' ; do
  test "$(fcgi_sec_status "$bad_path")" = '400'
done
# The headline PoC from the report: a path that escapes fastcgi_root
# entirely is refused as a malformed target before routing even runs, so
# SCRIPT_FILENAME=/var/www/app/app/../../../../tmp/evil.php can no longer
# be produced at all.
test "$(fcgi_sec_status '/app/../../../../tmp/evil.php')" = '400'
# ...and a route-less absolute path is still just a 404 from static
# dispatch, never a SCRIPT_FILENAME of its own.
test "$(fcgi_sec_status '/etc/passwd')" = '404'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
rm -rf "$fcgi_root"

# An action=fastcgi/scgi/uwsgi route with no (or a relative) document root
# is refused at startup, not at the first request: with an empty
# fastcgi_root the synthesized SCRIPT_FILENAME is the request path itself
# as an absolute path ("GET /etc/passwd" -> SCRIPT_FILENAME=/etc/passwd),
# so an unset root is an arbitrary-file-execution configuration, not a
# merely degraded one.
startup_refusal() {
  local expect_fragment=$1
  shift
  local out
  set +e
  out=$("$binary" --port $((port + 155)) --root "$web_root" "$@" 2>&1)
  local rc=$?
  set -e
  test "$rc" = 2
  printf '%s' "$out" | grep -q -- "$expect_fragment"
}
startup_refusal 'absolute --fastcgi-root' \
  --fastcgi-upstream "127.0.0.1:$fcgi_dead" \
  --route 'path_prefix=/app; action=fastcgi'
# A *relative* root is refused for the same reason: containment of the
# synthesized SCRIPT_FILENAME cannot be anchored against a relative
# prefix. Run from inside a directory where the relative name really
# resolves, so this exercises the new check rather than --fastcgi-root's
# own pre-existing "must be an existing directory" rejection.
mkdir -p "$web_root/relapp"
set +e
relroot_out=$(cd "$web_root" && "$binary" --port $((port + 155)) \
  --root "$web_root" --fastcgi-upstream "127.0.0.1:$fcgi_dead" \
  --fastcgi-root relapp --route 'path_prefix=/app; action=fastcgi' 2>&1)
relroot_rc=$?
set -e
test "$relroot_rc" = 2
printf '%s' "$relroot_out" | grep -q -- 'absolute --fastcgi-root'
startup_refusal 'absolute --scgi-root' \
  --scgi-upstream "127.0.0.1:$fcgi_dead" \
  --route 'path_prefix=/sapp; action=scgi'
startup_refusal 'absolute --uwsgi-root' \
  --uwsgi-upstream "127.0.0.1:$fcgi_dead" \
  --route 'path_prefix=/uapp; action=uwsgi'
echo "path-security: fastcgi/scgi/uwsgi dispatch shares static serving's traversal rules (400 before any upstream connect, 502 for traversal-free paths), and a root-less action=fastcgi|scgi|uwsgi route is refused at startup (cycle1906 finding 1-1)"

# ---------------------------------------------------------------------------
# cycle2031 F-3 / F-7: the fastcgi/scgi/uwsgi document-root gate must reach
# the *same* verdict in --config mode as it does for the CLI flags, and "/"
# must be refused in both.
#
# F-3: "/" is an absolute path, so the original "root[0] == '/'" gate let it
# through -- and a root of "/" makes SCRIPT_FILENAME degenerate to "/" plus
# the request path, i.e. exactly the arbitrary-file-execution configuration
# the root-less case is refused for, while magnus_path_within_root() turns
# into a tautology that defends nothing.
#
# F-7: the per-route gate above lives in magnus_parse_options()'s CLI flag
# path, which the --config branch returns long before reaching -- and
# magnus_config_load() asked only for "non-empty, and a directory on disk".
# magnusd always spawns its children with --config, so in the mode operators
# actually run, none of the gate executed. Both modes now share
# magnus_config_cgi_root_acceptable().
cgi_gate_dead=$((port + 177))
cgi_gate_port=$((port + 178))
cgi_gate_dir=$(mktemp -d)
mkdir -p "$cgi_gate_dir/srv/app" "$cgi_gate_dir/relsrv"
printf '%s\n' 'cgi gate static ok' >"$cgi_gate_dir/plain.txt"

# Writes a config whose $1_root is $2, then asserts magnus refuses to start
# from it (rc 2) *and* that `magnusctl check` -- the pre-deployment path over
# the identical magnus_config_load() -- refuses it too, with the same reason.
cgi_root_config_refusal() {
  local kind=$1 root_value=$2
  local conf="$cgi_gate_dir/$kind-gate.conf"
  cat > "$conf" <<EOF
port = $cgi_gate_port
root = $cgi_gate_dir
${kind}_upstream = 127.0.0.1:$cgi_gate_dead
${kind}_root = $root_value
route = path_prefix=/app; action=$kind
EOF
  local out rc
  set +e
  # cd into the config dir so a *relative* root really names an existing
  # directory: this must trip the new absolute/segment rule, not the
  # pre-existing "is not a directory" one.
  out=$(cd "$cgi_gate_dir" && "$binary" --config "$conf" 2>&1)
  rc=$?
  set -e
  test "$rc" = 2
  printf '%s' "$out" | grep -q -- "'${kind}_root' must be an absolute path"
  set +e
  out=$(cd "$cgi_gate_dir" && "$magnusctl_bin" check "$conf" 2>&1)
  rc=$?
  set -e
  test "$rc" != 0
  printf '%s' "$out" | grep -q -- "'${kind}_root' must be an absolute path"
}

# (a) root = "/" itself -- the F-3 headline -- for all three CGI families.
cgi_root_config_refusal fastcgi '/'
cgi_root_config_refusal scgi '/'
cgi_root_config_refusal uwsgi '/'
# A run of slashes is the same path spelled differently and is refused too.
cgi_root_config_refusal fastcgi '//'
# (b) a relative root, which the CLI gate already refused but --config mode
# accepted (F-7) -- silently turning every CGI request into a 502.
cgi_root_config_refusal fastcgi 'relsrv'
cgi_root_config_refusal scgi 'relsrv'
cgi_root_config_refusal uwsgi 'relsrv'

# (c) A legitimate absolute sub-root still starts and serves: the gate is a
# gate, not a ban on fastcgi_root. Static dispatch answers, and a matched
# action=fastcgi path reaches the (dead) upstream -- a 502, which is only
# reachable past the gate.
cat > "$cgi_gate_dir/ok-gate.conf" <<EOF
port = $cgi_gate_port
root = $cgi_gate_dir
fastcgi_upstream = 127.0.0.1:$cgi_gate_dead
fastcgi_root = $cgi_gate_dir/srv
route = path_prefix=/app; action=fastcgi
EOF
"$magnusctl_bin" check "$cgi_gate_dir/ok-gate.conf" | grep -q '^OK:'
"$binary" --config "$cgi_gate_dir/ok-gate.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$cgi_gate_port/plain.txt" >/dev/null \
    && break
  sleep 1
done
test "$(curl --silent "http://127.0.0.1:$cgi_gate_port/plain.txt")" \
  = 'cgi gate static ok'
test "$(curl --path-as-is --silent --output /dev/null \
  --write-out '%{http_code}' \
  "http://127.0.0.1:$cgi_gate_port/app/index.php")" = '502'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# (d) CLI-flag parity for the F-3 case specifically: "/" was accepted there
# as well, since it passed the old absolute-path test.
startup_refusal "absolute --fastcgi-root naming at least one segment" \
  --fastcgi-upstream "127.0.0.1:$cgi_gate_dead" --fastcgi-root / \
  --route 'path_prefix=/app; action=fastcgi'
startup_refusal "absolute --scgi-root naming at least one segment" \
  --scgi-upstream "127.0.0.1:$cgi_gate_dead" --scgi-root / \
  --route 'path_prefix=/app; action=scgi'
startup_refusal "absolute --uwsgi-root naming at least one segment" \
  --uwsgi-upstream "127.0.0.1:$cgi_gate_dead" --uwsgi-root / \
  --route 'path_prefix=/app; action=uwsgi'

rm -rf "$cgi_gate_dir"
echo "cgi-root gate: fastcgi/scgi/uwsgi roots of '/' and relative roots are refused identically by --config startup, magnusctl check and the CLI flags, while an absolute sub-root still starts and serves (cycle2031 F-3/F-7)"

# ---------------------------------------------------------------------------
# (3/3) HTTP/2 and HTTP/3 never fall through to static dispatch for a
# matched fastcgi/scgi/uwsgi route (checklist P0 #2 / PT-04). Those three
# dispatch paths are HTTP/1.1-only, and before this fix an h2/h3 request
# for a matched script simply skipped them and served the file -- so
# "GET /app/config.php", which HTTP/1.1 *executes*, came back over h2/h3
# as its own plaintext source, credentials and all, with a 200.
fallthrough_dead=$((port + 156))
port_fallthrough=$((port + 157))
port_fallthrough_udp=$((port + 158))
fallthrough_root=$(mktemp -d)
fallthrough_cgi_root=$(mktemp -d)
mkdir -p "$fallthrough_root/app" "$fallthrough_root/sapp" \
         "$fallthrough_root/uapp"
printf '%s\n' '<?php $db_password = "FALLTHROUGH-LEAKED-SECRET"; ?>' \
  >"$fallthrough_root/app/config.php"
cp "$fallthrough_root/app/config.php" "$fallthrough_root/sapp/config.php"
cp "$fallthrough_root/app/config.php" "$fallthrough_root/uapp/config.php"
printf '%s\n' 'fallthrough static ok' >"$fallthrough_root/plain.txt"
cat > "$web_root/fallthrough.conf" <<EOF
port = $port_fallthrough
root = $fallthrough_root
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
$(quic_config "$port_fallthrough_udp")
fastcgi_upstream = 127.0.0.1:$fallthrough_dead
fastcgi_root = $fallthrough_cgi_root
scgi_upstream = 127.0.0.1:$fallthrough_dead
scgi_root = $fallthrough_cgi_root
uwsgi_upstream = 127.0.0.1:$fallthrough_dead
uwsgi_root = $fallthrough_cgi_root
route = path_prefix=/app; action=fastcgi
route = path_prefix=/sapp; action=scgi
route = path_prefix=/uapp; action=uwsgi
EOF
"$binary" --config "$web_root/fallthrough.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_fallthrough/healthz" \
    >/dev/null && break
  sleep 1
done
# Each file really is sitting in the document root, reachable by static
# dispatch -- so these assertions prove the route branch wins, not that
# the file happens to be missing.
test -f "$fallthrough_root/app/config.php"
for script in /app/config.php /sapp/config.php /uapp/config.php ; do
  # HTTP/1.1: the real dispatch path, which tries the (dead) upstream.
  test "$(curl -k --path-as-is --http1.1 --silent --output /dev/null \
    --write-out '%{http_code}' \
    "https://127.0.0.1:$port_fallthrough$script")" = '502'
  h1_body=$(curl -k --path-as-is --http1.1 --silent \
    "https://127.0.0.1:$port_fallthrough$script")
  ! printf '%s' "$h1_body" | grep -q 'FALLTHROUGH-LEAKED-SECRET'
  # HTTP/2: explicit 505, never the file.
  test "$(curl -k --path-as-is --http2 --silent --output /dev/null \
    --write-out '%{http_code}' \
    "https://127.0.0.1:$port_fallthrough$script")" = '505'
  h2_body=$(curl -k --path-as-is --http2 --silent \
    "https://127.0.0.1:$port_fallthrough$script")
  ! printf '%s' "$h2_body" | grep -q 'FALLTHROUGH-LEAKED-SECRET'
  printf '%s' "$h2_body" | grep -q 'require HTTP/1.1'
  if http3_enabled; then
  # HTTP/3: likewise.
  h3_out=$("$project_dir/build/quic-handshake-check" 127.0.0.1 \
    "$port_fallthrough_udp" "$script")
  printf '%s' "$h3_out" | grep -qE '^status: 505$'
  ! printf '%s' "$h3_out" | grep -q 'FALLTHROUGH-LEAKED-SECRET'
  fi
done
# The 505 is scoped to matched routes: a path matching none of them still
# gets ordinary static dispatch on both protocols.
test "$(curl -k --path-as-is --http2 --fail --silent \
  "https://127.0.0.1:$port_fallthrough/plain.txt")" = 'fallthrough static ok'
if http3_enabled; then
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_fallthrough_udp" \
  /plain.txt | grep -qE '^status: 200$'
fi
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
rm -rf "$fallthrough_root" "$fallthrough_cgi_root"
echo "path-security: h2/h3 answer matched fastcgi/scgi/uwsgi routes with an explicit 505 instead of leaking the script's source via static fall-through (checklist P0 #2 / PT-04)"

# Cycle 2040, vulnerability 1-3: response header injection amplification
# via a bare LF in an upstream response header value. magnus_proxy_
# sanitize_response_headers() split the upstream's header block with
# strtok_r(raw, "\r\n", ...), which treats CR and LF as two independent
# single-byte delimiters, so a bare LF sitting *inside* a header value
# became a field boundary and each resulting line was re-emitted
# terminated by a proper CRLF -- laundering an upstream's non-compliant
# byte into complete, well-formed extra header fields as far as the
# client is concerned (session fixation via Set-Cookie, X-Frame-Options/
# CSP neutralization, Content-Type overwrite). Magnus's own request
# parser already rejected CR/LF inside a header value, so the asymmetry
# was the whole bug. Such a response is now failed closed (502), never
# relayed in any form.
barelf_upstream=$((port + 160))
port_barelf=$((port + 161))
python3 -c "
import socket, threading

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', $barelf_upstream))
srv.listen(16)

# Byte-for-byte what an upstream reflecting user input into a header
# value while filtering only the two-byte '\r\n' sequence emits.
INJECTED = (b'HTTP/1.1 200 OK\r\n'
            b'Content-Length: 2\r\n'
            b'X-Echo: a\nSet-Cookie: session=attacker\n'
            b'X-Frame-Options: ALLOWALL\r\n'
            b'\r\n'
            b'hi')
BARE_CR = (b'HTTP/1.1 200 OK\r\n'
           b'Content-Length: 2\r\n'
           b'X-Echo: a\rSet-Cookie: session=attacker\r\n'
           b'\r\n'
           b'hi')
NOT_HTTP = b'* OK 200 IMAP4rev1 Service Ready\r\n\r\n'
CLEAN = (b'HTTP/1.1 200 OK\r\n'
         b'Content-Length: 6\r\n'
         b'X-Echo: clean\r\n'
         b'\r\n'
         b'clean\n')

def serve(conn):
    data = b''
    try:
        while b'\r\n\r\n' not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        target = data.split(b'\r\n')[0]
        if b'/inject-lf' in target:
            conn.sendall(INJECTED)
        elif b'/inject-cr' in target:
            conn.sendall(BARE_CR)
        elif b'/not-http' in target:
            conn.sendall(NOT_HTTP)
        else:
            conn.sendall(CLEAN)
    finally:
        conn.close()

while True:
    client, _ = srv.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
" >/dev/null 2>&1 &
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$barelf_upstream/clean" >/dev/null \
    && break
  sleep 1
done
# --health-check-failure-threshold: each rejected upstream response below
# counts as an endpoint failure, and the default threshold (3) would eject
# the single configured endpoint part-way through, turning the later
# assertions into "no healthy upstream" 502s that prove nothing about the
# header parsing they are meant to be testing.
"$binary" --port "$port_barelf" --root "$web_root" \
  --upstream "127.0.0.1:$barelf_upstream" \
  --route "path_prefix=/; action=proxy" --health-check-interval 3600 \
  --health-check-failure-threshold 100 \
  2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_barelf/healthz" >/dev/null \
    && break
  sleep 1
done
barelf_hdrs="$web_root/barelf-hdrs"
# Precondition: this proxy route really does reach the mock upstream and
# relay an ordinary, well-formed response -- so every 502 below is the
# header check firing, not a broken test fixture.
test "$(curl --fail --silent "http://127.0.0.1:$port_barelf/clean")" = 'clean'
test "$(curl --silent --dump-header "$barelf_hdrs" --output /dev/null \
  --write-out '%{http_code}' "http://127.0.0.1:$port_barelf/inject-lf")" = '502'
# The decisive assertions: neither injected field reaches the client in
# any form, as a header or as body text.
! grep -qi 'session=attacker' "$barelf_hdrs"
! grep -qi 'ALLOWALL' "$barelf_hdrs"
! curl --silent "http://127.0.0.1:$port_barelf/inject-lf" \
  | grep -qi 'session=attacker'
# A bare CR is rejected the same way.
test "$(curl --silent --dump-header "$barelf_hdrs" --output /dev/null \
  --write-out '%{http_code}' "http://127.0.0.1:$port_barelf/inject-cr")" = '502'
! grep -qi 'session=attacker' "$barelf_hdrs"
# Same item's "additional observation": a non-HTTP service reachable via
# SSRF whose greeting carries a space and three digits is no longer
# promoted to a 200 OK and relayed.
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$port_barelf/not-http")" = '502'
# ...while an ordinary, well-formed upstream response is untouched.
test "$(curl --fail --silent "http://127.0.0.1:$port_barelf/clean")" = 'clean'
curl --silent --dump-header "$barelf_hdrs" --output /dev/null \
  "http://127.0.0.1:$port_barelf/clean"
grep -qi '^X-Echo: clean' "$barelf_hdrs"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid" 2>/dev/null || true
wait "$backend_pid" 2>/dev/null || true
backend_pid=
echo "proxy-security: an upstream response carrying a bare LF (or CR) inside a header value is failed closed with 502 instead of being laundered into injected client-visible headers (cycle 2040 #1-3)"

# Cycle 2040, vulnerability 1-5: the header-phase slowloris deadline used
# to be gated on `request_started_ms == 0`, a field that never returns to
# 0 -- so from the *second* request on a keep-alive connection onward the
# guard was gone entirely. A client that completed one cheap request (the
# rate-limit-exempt /healthz) and then trickled one byte at a time, each
# byte resetting last_active and so never tripping MAGNUS_IDLE_SECONDS,
# held its fd and input buffer for roughly MAGNUS_INPUT_LIMIT x the
# trickle interval (~2.3 days at 25s) with no connection-count ceiling
# above it. Every request on the connection now gets the same
# MAGNUS_HEADER_TIMEOUT_SECONDS bound as the first.
port_ka_slow=$((port + 162))
"$binary" --port "$port_ka_slow" --root "$web_root" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_ka_slow/healthz" >/dev/null \
    && break
  sleep 1
done
ka_slow_start=$(date +%s)
python3 -c "
import socket, time

s = socket.create_connection(('127.0.0.1', $port_ka_slow), timeout=45)
s.sendall(b'GET /healthz HTTP/1.1\r\nHost: v\r\nConnection: keep-alive\r\n\r\n')
first = s.recv(65536)
start = time.time()
sent = 0
closed_at = None
try:
    for _ in range(9):
        time.sleep(3)
        s.sendall(b'X')
        sent += 1
        s.settimeout(0.3)
        try:
            if s.recv(4096) == b'':
                closed_at = time.time() - start
                break
        except socket.timeout:
            pass
except (BrokenPipeError, ConnectionResetError, OSError):
    closed_at = time.time() - start
print('first=%d sent=%d closed_at=%s' % (b'200' in first, sent, closed_at))
" > "$web_root/ka-slowloris.txt" 2>&1 || true
cat "$web_root/ka-slowloris.txt"
ka_slow_elapsed=$(( $(date +%s) - ka_slow_start ))
# The first, complete request really did succeed (so this is the
# *second*-request guard being exercised, not the first-request one),
# and the trickle was cut off well before its 27s loop finished --
# MAGNUS_HEADER_TIMEOUT_SECONDS from the first trickled byte, not
# MAGNUS_IDLE_SECONDS (30s, which this pattern never trips) and not the
# 8KiB input cap (which at 3s/byte would take ~7 hours).
grep -q '^first=1 ' "$web_root/ka-slowloris.txt"
grep -qE '^first=1 sent=[0-8] closed_at=[0-9]' "$web_root/ka-slowloris.txt"
test "$ka_slow_elapsed" -lt 27
# Non-regression, and the whole reason the deadline is armed per request
# rather than simply re-armed when a response finishes: a *legitimate*
# keep-alive client that idles longer than MAGNUS_HEADER_TIMEOUT_SECONDS
# (but under MAGNUS_IDLE_SECONDS) between two complete requests must
# still have its second request served on the same connection.
python3 -c "
import socket, time

s = socket.create_connection(('127.0.0.1', $port_ka_slow), timeout=45)
req = b'GET /healthz HTTP/1.1\r\nHost: v\r\nConnection: keep-alive\r\n\r\n'
s.sendall(req)
first = s.recv(65536)
time.sleep(14)
s.sendall(req)
s.settimeout(10)
try:
    second = s.recv(65536)
except OSError:
    second = b''
print('first=%d second=%d' % (b'200' in first, b'200' in second))
" > "$web_root/ka-idle.txt" 2>&1 || true
cat "$web_root/ka-idle.txt"
grep -q '^first=1 second=1$' "$web_root/ka-idle.txt"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
echo "slowloris: the header-phase deadline now applies to every request on a keep-alive connection, not just the first, while ordinary keep-alive idling is still bounded only by MAGNUS_IDLE_SECONDS (cycle 2040 #1-5)"

# Cycle 2040, vulnerability 1-5 (side finding, found while reworking that
# guard): magnus_process_input() -- the only place that ever set
# request_started_ms -- never runs on an h2 session, so request_started_ms
# stayed 0 for an h2 connection's whole life and the old
# `request_started_ms == 0` gate closed *every* h2 connection exactly
# MAGNUS_HEADER_TIMEOUT_SECONDS after accept, whatever was flowing on it.
# An h2 session has no HTTP/1.1 header block to finish, so it is not in
# header_phase at all; MAGNUS_IDLE_SECONDS and nghttp2's own frame and
# stream limits bound it like any other connection.
port_h2_idle=$((port + 163))
"$binary" --port "$port_h2_idle" --root "$web_root" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_h2_idle/healthz" >/dev/null \
    && break
  sleep 1
done
python3 -c "
import socket, struct, time

PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

def frame(ftype, flags, stream_id, payload=b''):
    return (struct.pack('>I', len(payload))[1:] + bytes([ftype, flags])
            + struct.pack('>I', stream_id) + payload)

def literal(name, value):
    # HPACK 6.2.2: literal header field without indexing, new name.
    return bytes([0x00, len(name)]) + name + bytes([len(value)]) + value

# h2c with prior knowledge (no Upgrade dance): preface + SETTINGS, idle
# well past MAGNUS_HEADER_TIMEOUT_SECONDS, then a real request.
s = socket.create_connection(('127.0.0.1', $port_h2_idle), timeout=30)
s.sendall(PREFACE + frame(0x4, 0, 0))
time.sleep(14)
headers = (bytes([0x82])                        # :method: GET (indexed)
           + literal(b':path', b'/healthz')
           + bytes([0x86])                      # :scheme: http (indexed)
           + literal(b':authority', b'127.0.0.1'))
served = 0
try:
    s.sendall(frame(0x1, 0x5, 1, headers))
    s.settimeout(10)
    got = b''
    while b'magnus: ok' not in got and len(got) < 65536:
        chunk = s.recv(65536)
        if not chunk:
            break
        got += chunk
    served = int(b'magnus: ok' in got)
except OSError:
    served = 0
print('served_after_idle=%d' % served)
" > "$web_root/h2-idle.txt" 2>&1 || true
cat "$web_root/h2-idle.txt"
grep -q '^served_after_idle=1$' "$web_root/h2-idle.txt"
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
echo "h2: an h2 session idle past MAGNUS_HEADER_TIMEOUT_SECONDS is no longer closed by the HTTP/1.1 header-phase slowloris guard (cycle 2040 #1-5 side finding)"

# =============================================================================
# cycle2231: drain completeness (F-4) and observability parity (F-5, F-6)
# =============================================================================

if http3_enabled; then
# ---------------------------------------------------------------------------
# F-4a: HTTP/3 (QUIC) drain completeness -- in-flight slow H3 request finishes
# even with zero TCP connections, new H3 connections are refused during drain,
# and magnus exits cleanly once the in-flight H3 session closes.
# ---------------------------------------------------------------------------
port_f4_h3_up=$((port + 164))
port_f4_h3_srv=$((port + 165))
port_f4_h3_udp=$((port + 166))
f4_h3_seen="$web_root/f4-h3-seen"
rm -f "$f4_h3_seen"
python3 - "$port_f4_h3_up" "$f4_h3_seen" <<'PYEOF' >/dev/null 2>&1 &
import http.server, sys, time

up_port = int(sys.argv[1])
seen_file = sys.argv[2]

class SlowHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ping":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        with open(seen_file, "w") as f:
            f.write("started\n")
        time.sleep(2.5)
        body = b"slow-h3-completed\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

http.server.ThreadingHTTPServer(("127.0.0.1", up_port), SlowHandler).serve_forever()
PYEOF
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_f4_h3_up/ping" >/dev/null && break
  sleep 1
done
cat > "$web_root/f4-h3.conf" <<EOF
port = $port_f4_h3_srv
root = $web_root
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
quic_listen = $port_f4_h3_udp
upstream = 127.0.0.1:$port_f4_h3_up
route = path_prefix=/slow; action=proxy
drain_timeout_seconds = 10
EOF
"$binary" --config "$web_root/f4-h3.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_f4_h3_srv/healthz" >/dev/null && break
  sleep 1
done

# Launch slow H3 request (0 TCP connections held open).
QUIC_DEADLINE_SECONDS=10 "$project_dir/build/quic-handshake-check" \
  127.0.0.1 "$port_f4_h3_udp" /slow/work > "$web_root/f4-h3-inflight.out" 2>&1 &
h3_client_pid=$!

# Wait until upstream has received the H3 request so it is genuinely in flight.
for attempt in $(seq 1 40); do
  [ -f "$f4_h3_seen" ] && break
  sleep 0.1
done
test -f "$f4_h3_seen"

# Confirm magnus_quic_connections_active reports 1 while the H3 request is live.
curl -k --http1.1 --fail --silent "https://127.0.0.1:$port_f4_h3_srv/metrics" \
  | grep -q '^magnus_quic_connections_active 1$'

# Trigger drain with zero TCP connections open.
kill -USR1 "$server_pid"
sleep 0.5
# Server MUST still be alive waiting for the in-flight H3 session.
kill -0 "$server_pid"

# A brand-new H3 connection during drain MUST be refused.
if QUIC_DEADLINE_SECONDS=2 "$project_dir/build/quic-handshake-check" \
     127.0.0.1 "$port_f4_h3_udp" /healthz >/dev/null 2>&1; then
  echo "FAIL: new H3 connection was accepted during drain" >&2
  exit 1
fi

# In-flight H3 request must complete cleanly with 200 and full body.
wait "$h3_client_pid"
grep -qE '^status: 200$' "$web_root/f4-h3-inflight.out"
grep -q 'slow-h3-completed' "$web_root/f4-h3-inflight.out"

# Once the H3 client finishes and closes, draining magnus exits on its own.
for attempt in $(seq 1 40); do
  kill -0 "$server_pid" 2>/dev/null || break
  sleep 0.1
done
! kill -0 "$server_pid" 2>/dev/null
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid" 2>/dev/null || true
wait "$backend_pid" 2>/dev/null || true
backend_pid=
echo "drain-completeness (F-4a): in-flight H3 completes across SIGUSR1 with 0 TCP clients, new H3 refused, active gauge accurate, clean exit ok"
else
  echo "SKIP H3 drain (HTTP3=off)"
fi

# ---------------------------------------------------------------------------
# F-4b: L4 TCP stream drain completeness -- active L4 stream keeps magnus
# alive during drain, new L4 stream connections are refused, active stream
# continues relaying, and magnus exits cleanly once the L4 stream closes.
# ---------------------------------------------------------------------------
port_f4_l4_up=$((port + 167))
port_f4_l4_http=$((port + 168))
port_f4_l4_stream=$((port + 169))
python3 - "$port_f4_l4_up" <<'PYEOF' >/dev/null 2>&1 &
import socket, sys, threading

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[1])))
srv.listen(16)

def echo(conn):
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            conn.sendall(data)
    finally:
        conn.close()

while True:
    c, _ = srv.accept()
    threading.Thread(target=echo, args=(c,), daemon=True).start()
PYEOF
backend_pid=$!
for attempt in 1 2 3 4 5; do
  python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$port_f4_l4_up),1); s.close()" 2>/dev/null && break
  sleep 0.5
done
cat > "$web_root/f4-l4.conf" <<EOF
port = $port_f4_l4_http
root = $web_root
stream_listen = $port_f4_l4_stream
stream_upstream = 127.0.0.1:$port_f4_l4_up
drain_timeout_seconds = 10
EOF
"$binary" --config "$web_root/f4-l4.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_f4_l4_http/healthz" >/dev/null && break
  sleep 1
done

python3 - "$port_f4_l4_http" "$port_f4_l4_stream" "$server_pid" <<'PYEOF'
import os, signal, socket, sys, time, urllib.request

http_port = int(sys.argv[1])
stream_port = int(sys.argv[2])
srv_pid = int(sys.argv[3])

c1 = socket.create_connection(("127.0.0.1", stream_port), timeout=5)
c1.sendall(b"before-drain")
assert c1.recv(64) == b"before-drain"

with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/metrics", timeout=5) as r:
    metrics = r.read().decode()
assert "magnus_stream_connections_active 1\n" in metrics, metrics

os.kill(srv_pid, signal.SIGUSR1)
time.sleep(0.5)

# Server must still be alive because c1 is active.
os.kill(srv_pid, 0)

# New L4 stream connection must be refused immediately during drain.
try:
    c2 = socket.create_connection(("127.0.0.1", stream_port), timeout=2)
    c2.close()
    assert False, "new L4 stream connection unexpectedly accepted during drain"
except (ConnectionRefusedError, OSError):
    pass

# Existing L4 session must still relay cleanly during drain.
c1.sendall(b"during-drain")
assert c1.recv(64) == b"during-drain"
c1.close()
PYEOF

for attempt in $(seq 1 40); do
  kill -0 "$server_pid" 2>/dev/null || break
  sleep 0.1
done
! kill -0 "$server_pid" 2>/dev/null
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid" 2>/dev/null || true
wait "$backend_pid" 2>/dev/null || true
backend_pid=
echo "drain-completeness (F-4b): active L4 stream survives SIGUSR1, new L4 refused, clean exit on close ok"

# ---------------------------------------------------------------------------
# F-4c: UDP drain completeness + drain_timeout_seconds bound -- existing UDP
# session keeps relaying during drain, new UDP tuples are dropped, and
# drain_timeout_seconds forces clean exit when UDP session stays active.
# ---------------------------------------------------------------------------
port_f4_udp_up=$((port + 170))
port_f4_udp_http=$((port + 171))
port_f4_udp_listen=$((port + 172))
python3 - "$port_f4_udp_up" <<'PYEOF' >/dev/null 2>&1 &
import socket, sys

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(sys.argv[1])))
while True:
    data, addr = s.recvfrom(4096)
    s.sendto(data, addr)
PYEOF
backend_pid=$!
sleep 0.3
cat > "$web_root/f4-udp.conf" <<EOF
port = $port_f4_udp_http
root = $web_root
udp_listen = $port_f4_udp_listen
udp_upstream = 127.0.0.1:$port_f4_udp_up
udp_session_idle_seconds = 30
drain_timeout_seconds = 2
EOF
"$binary" --config "$web_root/f4-udp.conf" 2>>"$log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_f4_udp_http/healthz" >/dev/null && break
  sleep 1
done

python3 - "$port_f4_udp_http" "$port_f4_udp_listen" "$server_pid" <<'PYEOF'
import os, signal, socket, sys, time, urllib.request

http_port = int(sys.argv[1])
udp_port = int(sys.argv[2])
srv_pid = int(sys.argv[3])

u1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u1.settimeout(3)
u1.sendto(b"udp-before", ("127.0.0.1", udp_port))
assert u1.recvfrom(64)[0] == b"udp-before"

with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/metrics", timeout=5) as r:
    metrics = r.read().decode()
assert "magnus_udp_sessions_active 1\n" in metrics, metrics

os.kill(srv_pid, signal.SIGUSR1)
time.sleep(0.4)
# Still alive while UDP session is active and within drain_timeout_seconds=2.
os.kill(srv_pid, 0)

# Existing UDP session still relays during drain.
u1.sendto(b"udp-during", ("127.0.0.1", udp_port))
assert u1.recvfrom(64)[0] == b"udp-during"

# Brand-new UDP client tuple must NOT be accepted during drain.
u2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u2.settimeout(0.5)
u2.sendto(b"udp-new", ("127.0.0.1", udp_port))
try:
    got, _ = u2.recvfrom(64)
    assert False, f"new UDP session unexpectedly answered during drain: {got!r}"
except socket.timeout:
    pass
u2.close()
u1.close()
PYEOF

# drain_timeout_seconds=2 must force clean exit even though udp_session_idle_seconds=30.
for attempt in $(seq 1 50); do
  kill -0 "$server_pid" 2>/dev/null || break
  sleep 0.1
done
! kill -0 "$server_pid" 2>/dev/null
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid" 2>/dev/null || true
wait "$backend_pid" 2>/dev/null || true
backend_pid=
echo "drain-completeness (F-4c): UDP session relays during drain, new UDP tuple dropped, drain_timeout_seconds cleanly bounds shutdown ok"

# ---------------------------------------------------------------------------
# F-5: HTTP/2 observability parity -- deny 403, rate-limit 429, static 200,
# static 404, and proxy 200 all increment magnus_requests_total / 4xx once
# (no double-recording) and emit access log lines with request_id.
# ---------------------------------------------------------------------------
port_f5_up=$((port + 173))
port_f5_srv=$((port + 174))
f5_log="$web_root/f5-h2.log"
: > "$f5_log"
python3 - "$port_f5_up" <<'PYEOF' >/dev/null 2>&1 &
import http.server, sys

class EchoHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("echo:" + self.path).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), EchoHandler).serve_forever()
PYEOF
backend_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_f5_up/ping" >/dev/null && break
  sleep 1
done
cat > "$web_root/f5-h2.conf" <<EOF
port = $port_f5_srv
root = $tls_upstream_root
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
upstream = 127.0.0.1:$port_f5_up
access_log = on
# cycle0231: 0.001 rps / burst=4 instead of 1 rps / burst=3. The limiter
# is fed a whole monotonic second (magnus_steady_seconds() * 1000 ->
# magnus_rate_allow(), src/magnus_policy.c), so the bucket gains rps
# tokens whenever a CLOCK_MONOTONIC second boundary falls between two
# requests. At 1 rps that single crossing refilled the whole burst, so
# "the 4th request of this burst is 429" held only while no tick landed
# inside four TLS+h2 handshakes -- under suite load one did, and the block
# failed intermittently. At 0.001 rps a tick is worth 0.001 tokens, so the
# five requests below are one no-refill window however long they take:
# four admissions spend burst=4, the fifth is denied. burst is 4 (not 3)
# because the 404 case moved INTO the window -- it used to sit behind a
# 'sleep 2' refill, which was the other half of the timing dependency.
rate_limit_rps = 0.001
rate_limit_burst = 4
route = path_prefix=/admin; action=deny
route = path_prefix=/api; action=proxy
EOF
"$binary" --config "$web_root/f5-h2.conf" 2>"$f5_log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_f5_srv/healthz" >/dev/null && break
  sleep 1
done

f5_metrics_before=$(curl -k --http1.1 --fail --silent \
  "https://127.0.0.1:$port_f5_srv/metrics")
f5_req_before=$(printf '%s\n' "$f5_metrics_before" | sed -n 's/^magnus_requests_total //p')
f5_4xx_before=$(printf '%s\n' "$f5_metrics_before" | sed -n 's/^magnus_responses_4xx_total //p')
f5_rl_before=$(printf '%s\n' "$f5_metrics_before" | sed -n 's/^magnus_rate_limited_total //p')

# 5 H2 requests in one no-refill window (burst=4): static 200, deny 403,
# proxy 200 and static 404 are admitted and spend the four tokens (a
# denied 403 and a missing-file 404 both pass the limiter first, so both
# cost a token), and the fifth request is rate-limited 429.
test "$(curl -k --http2 --silent --dump-header "$web_root/f5-h2-200.hdr" \
  --output /dev/null --write-out '%{http_code}' \
  "https://127.0.0.1:$port_f5_srv/hello.txt")" = '200'
grep -qiE '^x-magnus-request-id: [0-9a-f]{32}' "$web_root/f5-h2-200.hdr"

test "$(curl -k --http2 --silent --dump-header "$web_root/f5-h2-403.hdr" \
  --output /dev/null --write-out '%{http_code}' \
  "https://127.0.0.1:$port_f5_srv/admin/secret")" = '403'
grep -qiE '^x-magnus-request-id: [0-9a-f]{32}' "$web_root/f5-h2-403.hdr"

test "$(curl -k --http2 --silent --output "$web_root/f5-h2-proxy.body" \
  --write-out '%{http_code}' \
  "https://127.0.0.1:$port_f5_srv/api/echo")" = '200'
grep -q '^echo:/api/echo$' "$web_root/f5-h2-proxy.body"

test "$(curl -k --http2 --silent --output /dev/null --write-out '%{http_code}' \
  "https://127.0.0.1:$port_f5_srv/no-such-h2-file.txt")" = '404'

# Bucket empty: the next H2 request is rate-limited, and still carries a
# request id of its own.
test "$(curl -k --http2 --silent --dump-header "$web_root/f5-h2-429.hdr" \
  --output /dev/null --write-out '%{http_code}' \
  "https://127.0.0.1:$port_f5_srv/hello.txt")" = '429'
grep -qiE '^x-magnus-request-id: [0-9a-f]{32}' "$web_root/f5-h2-429.hdr"

f5_metrics_after=$(curl -k --http1.1 --fail --silent \
  "https://127.0.0.1:$port_f5_srv/metrics")
f5_req_after=$(printf '%s\n' "$f5_metrics_after" | sed -n 's/^magnus_requests_total //p')
f5_4xx_after=$(printf '%s\n' "$f5_metrics_after" | sed -n 's/^magnus_responses_4xx_total //p')
f5_rl_after=$(printf '%s\n' "$f5_metrics_after" | sed -n 's/^magnus_rate_limited_total //p')

# +1 for the previous /metrics scrape itself + exactly 5 H2 requests (no double-recording).
test "$f5_req_after" -eq $((f5_req_before + 6))
test "$f5_4xx_after" -eq $((f5_4xx_before + 3))
test "$f5_rl_after" -eq $((f5_rl_before + 1))

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
kill -TERM "$backend_pid" 2>/dev/null || true
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# Every H2 response must appear once in the access log with a valid request_id.
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/hello\.txt status=200 ' "$f5_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/admin/secret status=403 ' "$f5_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/api/echo status=200 ' "$f5_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/hello\.txt status=429 ' "$f5_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/no-such-h2-file\.txt status=404 ' "$f5_log")" -eq 1
echo "h2-observability (F-5): H2 200/403/429/404/proxy all increment counters exactly once and emit access logs with request_id ok"

# ---------------------------------------------------------------------------
# F-6: Ingress gate 400 observability -- un-normalizable targets pass through
# rate-limiting, emit non-empty X-Magnus-Request-Id, increment counters, and
# record access log lines across HTTP/1.1, HTTP/2, and HTTP/3 while keeping
# 400 rejection semantics intact.
#
# cycle0231: this block used to run as two bursts separated by `sleep 5`,
# at rate_limit_rps=0.5/burst=2, relying on the second burst finding a
# refilled bucket. The limiter is fed a WHOLE monotonic second
# (magnus_rate_allow_client_steady() -> magnus_steady_seconds() * 1000 ->
# magnus_rate_allow(), src/magnus_policy.c), so the bucket gains `rps`
# tokens every time a CLOCK_MONOTONIC second boundary happens to fall
# between two requests -- regardless of where the burst starts. "The
# third request of a burst is denied" therefore held only while no second
# boundary landed inside the burst, which across three TLS handshakes is
# a coin flip under suite load. When one did land, the third request was
# admitted with 400 instead of 429 and only the 429/rate-limit assertions
# failed (4xx stayed 6 either way, which is why the symptom read as flaky
# rather than broken).
# The sequence is now a SINGLE no-refill window: burst=4 admits the four
# gate-400 requests and every later request in the window is denied. At
# 0.001 rps a second boundary credits 0.001 tokens, so ~1000 of them
# (~1000 s) would have to pass before the bucket hands back one -- how
# long the burst takes, and where it falls relative to a tick, no longer
# change any outcome. That also makes the shared-bucket claim stronger
# than the old shape could: the H1, H2 and H3 admissions are what exhaust
# the bucket that then denies H1, H2 and H3 in turn, inside one window,
# instead of H1 exhausting a bucket that H2/H3 only met after a refill.
# ---------------------------------------------------------------------------
trap 'echo "F-6 failed at line $LINENO: $BASH_COMMAND" >&2; cat "$f6_log" >&2' ERR
port_f6_srv=$((port + 175))
port_f6_udp=$((port + 176))
f6_log="$web_root/f6-gate400.log"
: > "$f6_log"
cat > "$web_root/f6-gate400.conf" <<EOF
port = $port_f6_srv
root = $tls_upstream_root
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
$(quic_config "$port_f6_udp")
access_log = on
# 0.001 rps = one token per ~1000 whole-second ticks, i.e. no refill
# within any plausible runtime of this block; burst=4 is what the four
# admissions below spend.
# /healthz and /metrics are rate-limit exempt, so the readiness probe
# above and the scrape below never touch the bucket.
rate_limit_rps = 0.001
rate_limit_burst = 4
EOF
"$binary" --config "$web_root/f6-gate400.conf" 2>"$f6_log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_f6_srv/healthz" >/dev/null && break
  sleep 1
done

# Phase 1 -- the four admitted gate-400 requests, one per protocol entry
# point (H1 twice: malformed escape and ".." climb), each spending one of
# the four burst tokens. Order within the phase is irrelevant; what
# matters is that all four are admitted and together leave the bucket at
# zero for phase 2.
test "$(curl -k --http1.1 --path-as-is --silent --dump-header "$web_root/f6-h1-1.hdr" \
  --output /dev/null --write-out '%{http_code}' \
  "https://127.0.0.1:$port_f6_srv/%zz")" = '400'
grep -qiE '^X-Magnus-Request-Id: [0-9a-f]{32}' "$web_root/f6-h1-1.hdr"

test "$(curl -k --http1.1 --path-as-is --silent --dump-header "$web_root/f6-h1-2.hdr" \
  --output /dev/null --write-out '%{http_code}' \
  "https://127.0.0.1:$port_f6_srv/../etc/passwd")" = '400'
grep -qiE '^X-Magnus-Request-Id: [0-9a-f]{32}' "$web_root/f6-h1-2.hdr"

test "$(curl -k --http2 --path-as-is --silent --dump-header "$web_root/f6-h2-1.hdr" \
  --output /dev/null --write-out '%{http_code}' \
  "https://127.0.0.1:$port_f6_srv/%zz")" = '400'
grep -qiE '^x-magnus-request-id: [0-9a-f]{32}' "$web_root/f6-h2-1.hdr"

if http3_enabled; then
  "$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_f6_udp" \
    '/%zz' | grep -qE '^status: 400$'
else
  # Same request count and the same log/counter checks over H2 instead.
  test "$(curl -k --http2 --path-as-is --silent --output /dev/null \
    --write-out '%{http_code}' "https://127.0.0.1:$port_f6_srv/%zz")" = '400'
fi

# Phase 2 -- the bucket is empty and cannot refill, so the SAME gate-400
# target is now rate-limited on all three entry points. This is the
# shared-bucket assertion: H1/H2/H3 admissions above drained one bucket,
# so each protocol is denied here regardless of which protocol spent the
# tokens.
test "$(curl -k --http1.1 --path-as-is --silent --dump-header "$web_root/f6-h1-3.hdr" \
  --output /dev/null --write-out '%{http_code}' \
  "https://127.0.0.1:$port_f6_srv/%zz")" = '429'
grep -qiE '^X-Magnus-Request-Id: [0-9a-f]{32}' "$web_root/f6-h1-3.hdr"

test "$(curl -k --http2 --path-as-is --silent --dump-header "$web_root/f6-h2-2.hdr" \
  --output /dev/null --write-out '%{http_code}' \
  "https://127.0.0.1:$port_f6_srv/%zz")" = '429'
grep -qiE '^x-magnus-request-id: [0-9a-f]{32}' "$web_root/f6-h2-2.hdr"

if http3_enabled; then
  "$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_f6_udp" \
    '/%zz' | grep -qE '^status: 429$'
else
  test "$(curl -k --http2 --path-as-is --silent --output /dev/null \
    --write-out '%{http_code}' "https://127.0.0.1:$port_f6_srv/%zz")" = '429'
fi

f6_metrics=$(curl -k --http1.1 --fail --silent "https://127.0.0.1:$port_f6_srv/metrics")
f6_4xx=$(printf '%s\n' "$f6_metrics" | sed -n 's/^magnus_responses_4xx_total //p')
f6_rl=$(printf '%s\n' "$f6_metrics" | sed -n 's/^magnus_rate_limited_total //p')
test "$f6_4xx" -eq 7
test "$f6_rl" -eq 3

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Verify gate 400 and rate-limited 429 access log lines with non-empty request_id.
# Three 400s for /%zz (H1, H2, H3) + one for the ".." climb, then three
# 429s for /%zz (H1, H2, H3) -- identical counts in the HTTP3=off
# fallback, which swaps the two H3 slots for H2 requests.
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/%zz status=400 ' "$f6_log")" -eq 3
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/\.\./etc/passwd status=400 ' "$f6_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/%zz status=429 ' "$f6_log")" -eq 3
trap - ERR
echo "gate400-observability (F-6): ingress gate 400 enforces rate-limit, emits X-Magnus-Request-Id, increments counters, and writes access logs across H1/H2/H3 ok"

# ---------------------------------------------------------------------------
# F-8: Upgrade socket non-blocking handoff -- silent same-UID peers attached
# to --upgrade-socket must never stall the single-threaded reactor: ordinary
# HTTP GETs keep responding immediately, legitimate SCM_RIGHTS handoff peers
# (both fast-path and delayed-sender EAGAIN->EPOLLIN path) still receive the
# live listener fd while silent peers are held open, and silent peers are
# reaped once their idle deadline expires.
# ---------------------------------------------------------------------------
port_f8_srv=$((port + 177))
f8_sock="$web_root/f8-up.sock"
f8_log="$web_root/f8-upgrade.log"
: > "$f8_log"
"$binary" --port "$port_f8_srv" --root "$tls_upstream_root" \
  --upgrade-socket "$f8_sock" 2>"$f8_log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_f8_srv/healthz" >/dev/null \
    && [ -S "$f8_sock" ] && break
  sleep 1
done

python3 - "$f8_sock" "$port_f8_srv" <<'PY'
import array
import os
import socket
import sys
import time
import urllib.request

sock_path = sys.argv[1]
http_port = int(sys.argv[2])

def get_hello(timeout=1.0):
    t0 = time.monotonic()
    with urllib.request.urlopen(
        f"http://127.0.0.1:{http_port}/hello.txt", timeout=timeout
    ) as r:
        body = r.read()
        return r.status, body, time.monotonic() - t0

def recv_listener_fd(delay_before_send):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(sock_path)
    if delay_before_send > 0:
        time.sleep(delay_before_send)
    s.sendall(b"F")
    fds = array.array("i")
    msg, ancdata, _flags, _addr = s.recvmsg(1, socket.CMSG_SPACE(fds.itemsize))
    s.close()
    assert msg == b"F", f"unexpected handoff reply: {msg!r}"
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
            fds.frombytes(cmsg_data[: len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
    assert len(fds) == 1, f"expected 1 fd via SCM_RIGHTS, got {len(fds)}"
    inherited = socket.fromfd(fds[0], socket.AF_INET, socket.SOCK_STREAM)
    os.close(fds[0])
    try:
        bound_port = inherited.getsockname()[1]
        assert bound_port == http_port, f"expected port {http_port}, got {bound_port}"
    finally:
        inherited.close()

# Baseline GET before attaching silent peers.
status, body, _ = get_hello()
assert status == 200 and body, f"baseline failed: {status} {body!r}"

# Attach 3 silent same-UID peers and keep them open without sending any bytes.
silent_peers = []
for _ in range(3):
    p = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    p.settimeout(2.0)
    p.connect(sock_path)
    silent_peers.append(p)

# Give the reactor a moment to accept all 3 silent peers.
time.sleep(0.05)

# Ordinary HTTP GET must still respond promptly while silent peers stay open.
for i in range(5):
    status, body, elapsed = get_hello(timeout=1.0)
    assert status == 200 and body, f"GET #{i} failed: {status} {body!r}"
    assert elapsed < 0.8, f"GET #{i} stalled for {elapsed:.3f}s with silent peers attached"

# Legitimate SCM_RIGHTS handoff must still succeed while silent peers stay open,
# both when 'F' is sent immediately and when 'F' arrives after accept (EAGAIN path).
recv_listener_fd(0.0)
recv_listener_fd(0.08)

# Silent peers must be reaped after the server's 2s idle timeout (no fd leak).
time.sleep(3.2)
for idx, p in enumerate(silent_peers):
    p.settimeout(1.0)
    try:
        data = p.recv(1)
    except ConnectionResetError:
        data = b""
    assert data == b"", f"silent peer #{idx} was not closed after idle timeout: {data!r}"
    p.close()

# Server remains healthy after silent peers are reaped.
status, body, _ = get_hello(timeout=1.0)
assert status == 200 and body
PY

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
echo "upgrade-socket-nonblocking (F-8): silent peers do not stall HTTP GET or SCM_RIGHTS handoff and are reaped on idle timeout ok"

# ---------------------------------------------------------------------------
# F-9: Upstream EPOLLIN|EPOLLHUP parity -- immediate-write-and-close upstreams
# across HTTP/1.1 proxy, HTTP/2 proxy, SCGI, uwsgi, and FastCGI must drain
# buffered response bytes instead of turning EPOLLIN|EPOLLHUP into a 502.
# ---------------------------------------------------------------------------
port_f9_srv=$((port + 178))
port_f9_http=$((port + 179))
port_f9_scgi=$((port + 180))
port_f9_uwsgi=$((port + 181))
port_f9_fcgi=$((port + 182))
f9_cgi_root="$web_root/f9-cgi"
mkdir -p "$f9_cgi_root/f" "$f9_cgi_root/s" "$f9_cgi_root/u"
printf 'ok\n' > "$f9_cgi_root/f/app"
printf 'ok\n' > "$f9_cgi_root/s/app"
printf 'ok\n' > "$f9_cgi_root/u/app"
f9_log="$web_root/f9-parity.log"
: > "$f9_log"

python3 - "$port_f9_http" "$port_f9_scgi" "$port_f9_uwsgi" "$port_f9_fcgi" "$web_root/f9.ready" <<'PY' &
import pathlib
import socket
import struct
import sys
import threading

p_http, p_scgi, p_uwsgi, p_fcgi = (int(x) for x in sys.argv[1:5])
ready_file = pathlib.Path(sys.argv[5])

def fcgi_record(rtype, req_id, content):
    return struct.pack("!BBHHBB", 1, rtype, req_id, len(content), 0, 0) + content

def bind_listener(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    return srv

def serve_one(srv, handler):
    while True:
        conn, _ = srv.accept()
        try:
            conn.settimeout(2.0)
            handler(conn)
        except Exception:
            pass
        finally:
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            conn.close()

def handle_http(conn):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nproxy-f9-ok")

def handle_scgi(conn):
    buf = b""
    while b":" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    n = int(buf.split(b":", 1)[0])
    need = len(buf.split(b":", 1)[0]) + 1 + n + 1
    while len(buf) < need:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    conn.sendall(b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nscgi-f9-ok")

def handle_uwsgi(conn):
    hdr = b""
    while len(hdr) < 4:
        chunk = conn.recv(4 - len(hdr))
        if not chunk:
            break
        hdr += chunk
    if len(hdr) == 4:
        dlen = struct.unpack("<H", hdr[1:3])[0]
        got = 0
        while got < dlen:
            chunk = conn.recv(dlen - got)
            if not chunk:
                break
            got += len(chunk)
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nuwsgi-f9-ok")

def handle_fcgi(conn):
    req_id = 1
    while True:
        hdr = b""
        while len(hdr) < 8:
            chunk = conn.recv(8 - len(hdr))
            if not chunk:
                return
            hdr += chunk
        _ver, rtype, rid, clen, plen, _res = struct.unpack("!BBHHBB", hdr)
        req_id = rid
        rem = clen + plen
        while rem > 0:
            chunk = conn.recv(rem)
            if not chunk:
                return
            rem -= len(chunk)
        if rtype == 5 and clen == 0:  # FCGI_STDIN EOF
            break
    payload = b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nfcgi-f9-ok"
    end_body = struct.pack("!IBBBB", 0, 0, 0, 0, 0)
    conn.sendall(
        fcgi_record(6, req_id, payload)
        + fcgi_record(6, req_id, b"")
        + fcgi_record(3, req_id, end_body)
    )

listeners = [
    (bind_listener(p_http), handle_http),
    (bind_listener(p_scgi), handle_scgi),
    (bind_listener(p_uwsgi), handle_uwsgi),
    (bind_listener(p_fcgi), handle_fcgi),
]
ready_file.write_text("ready\n")
threads = [
    threading.Thread(target=serve_one, args=(srv, fn), daemon=True)
    for srv, fn in listeners
]
for t in threads:
    t.start()
for t in threads:
    t.join()
PY
backend_pid=$!
for attempt in 1 2 3 4 5; do
  [ -f "$web_root/f9.ready" ] && break
  sleep 0.2
done
test -f "$web_root/f9.ready"

cat > "$web_root/f9-parity.conf" <<EOF
port = $port_f9_srv
root = $tls_upstream_root
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
upstream = 127.0.0.1:$port_f9_http
fastcgi_upstream = 127.0.0.1:$port_f9_fcgi
fastcgi_root = $f9_cgi_root
scgi_upstream = 127.0.0.1:$port_f9_scgi
scgi_root = $f9_cgi_root
uwsgi_upstream = 127.0.0.1:$port_f9_uwsgi
uwsgi_root = $f9_cgi_root
route = path_prefix=/p; action=proxy
route = path_prefix=/f; action=fastcgi
route = path_prefix=/s; action=scgi
route = path_prefix=/u; action=uwsgi
EOF
"$binary" --config "$web_root/f9-parity.conf" 2>"$f9_log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl -k --fail --silent "https://127.0.0.1:$port_f9_srv/healthz" >/dev/null && break
  sleep 1
done

for i in $(seq 1 20); do
  test "$(curl -k --http1.1 --fail --silent "https://127.0.0.1:$port_f9_srv/p/r$i")" = 'proxy-f9-ok'
  test "$(curl -k --http2 --fail --silent "https://127.0.0.1:$port_f9_srv/p/r$i")" = 'proxy-f9-ok'
  test "$(curl -k --http1.1 --fail --silent "https://127.0.0.1:$port_f9_srv/f/app")" = 'fcgi-f9-ok'
  test "$(curl -k --http1.1 --fail --silent "https://127.0.0.1:$port_f9_srv/s/app")" = 'scgi-f9-ok'
  test "$(curl -k --http1.1 --fail --silent "https://127.0.0.1:$port_f9_srv/u/app")" = 'uwsgi-f9-ok'
done

kill -TERM "$server_pid" "$backend_pid"
wait "$server_pid"
wait "$backend_pid" 2>/dev/null || true
server_pid=
backend_pid=
echo "upstream-epollhup-parity (F-9): immediate-close responses across H1 proxy, H2 proxy, FastCGI, SCGI, and uwsgi all drain cleanly (20/20 each) ok"

# ---------------------------------------------------------------------------
# F-13: HTTP/2 pseudo-header byte validation parity with HTTP/1.1 & HTTP/3 --
# SP/HTAB/CR/LF/NUL inside :path (including query) and other pseudo-headers
# must be rejected with 400 (never served, even if a static file with a space
# in its name exists), while valid requests on the same connection succeed.
# ---------------------------------------------------------------------------
port_f13=$((port + 183))
f13_root="$web_root/f13"
mkdir -p "$f13_root"
printf 'hello-f13\n' > "$f13_root/hello.txt"
printf 'space-file\n' > "$f13_root/a b"
f13_log="$web_root/f13.log"
: > "$f13_log"

cat > "$web_root/f13.conf" <<EOF
port = $port_f13
root = $f13_root
access_log = on
EOF
"$binary" --config "$web_root/f13.conf" 2>"$f13_log" &
server_pid=$!
for attempt in 1 2 3 4 5; do
  curl --fail --silent "http://127.0.0.1:$port_f13/healthz" >/dev/null && break
  sleep 1
done

python3 - "$port_f13" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

STATIC_STATUS = {
    8: 200, 9: 204, 10: 206, 11: 304, 12: 400, 13: 404, 14: 500,
}

def frame(ftype, flags, sid, payload):
    return struct.pack("!I", len(payload))[1:] + struct.pack("!BBI", ftype, flags, sid) + payload

def hpack_literal(name, value):
    nb = name.encode("latin1")
    vb = value.encode("latin1")
    assert len(nb) < 127 and len(vb) < 127
    return b"\x00" + bytes([len(nb)]) + nb + bytes([len(vb)]) + vb

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf += chunk
    return buf

def read_frame(sock):
    hdr = recv_exact(sock, 9)
    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype, flags, sid = struct.unpack("!BBI", hdr[3:9])
    sid &= 0x7FFFFFFF
    payload = recv_exact(sock, length) if length else b""
    return ftype, flags, sid, payload

def decode_status(block):
    i = 0
    while i < len(block):
        b = block[i]
        if b & 0x80:
            idx = b & 0x7F
            i += 1
            if idx in STATIC_STATUS:
                return STATIC_STATUS[idx]
        elif (b & 0xC0) == 0x40:
            idx = b & 0x3F
            i += 1
            if idx == 0:
                nlen = block[i] & 0x7F
                name = block[i + 1 : i + 1 + nlen]
                i += 1 + nlen
            else:
                name = b":status" if idx == 8 else b""
            vlen = block[i] & 0x7F
            val = block[i + 1 : i + 1 + vlen]
            i += 1 + vlen
            if name == b":status":
                return int(val.decode("ascii"))
        elif (b & 0xF0) in (0x00, 0x10):
            idx = b & 0x0F
            i += 1
            if idx == 0:
                nlen = block[i] & 0x7F
                name = block[i + 1 : i + 1 + nlen]
                i += 1 + nlen
            else:
                name = b":status" if idx == 8 else b""
            vlen = block[i] & 0x7F
            val = block[i + 1 : i + 1 + vlen]
            i += 1 + vlen
            if name == b":status":
                return int(val.decode("ascii"))
        else:
            break
    raise AssertionError(f"could not decode :status from HPACK block {block!r}")

def send_h2_request(headers):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.settimeout(5)
    try:
        sock.sendall(PREFACE + frame(4, 0, 0, b""))
        block = b"".join(hpack_literal(k, v) for k, v in headers)
        sock.sendall(frame(1, 0x05, 1, block))
        while True:
            ftype, flags, sid, payload = read_frame(sock)
            if ftype == 4 and not (flags & 0x01):
                sock.sendall(frame(4, 0x01, 0, b""))
            elif ftype == 1 and sid == 1:
                return ("status", decode_status(payload))
            elif ftype == 3 and sid == 1:
                err = struct.unpack("!I", payload[:4])[0]
                return ("rst", err)
            elif ftype == 7:
                err = struct.unpack("!I", payload[4:8])[0]
                return ("goaway", err)
    finally:
        sock.close()

# Control request over h2c succeeds with 200.
res = send_h2_request([
    (":method", "GET"),
    (":scheme", "http"),
    (":authority", f"127.0.0.1:{port}"),
    (":path", "/hello.txt"),
])
assert res == ("status", 200), f"control H2 request failed: {res}"

# :path containing SP must be rejected (either HTTP 400 from Magnus's
# magnus_h2_on_header byte validation or RST_STREAM PROTOCOL_ERROR from
# nghttp2 >= 1.50's RFC 9113 validator -- never 200, even though a file
# named "a b" exists in document root).
res = send_h2_request([
    (":method", "GET"),
    (":scheme", "http"),
    (":authority", f"127.0.0.1:{port}"),
    (":path", "/a b"),
])
assert res in (("status", 400), ("rst", 1)), f"H2 :path with SP not rejected: {res}"

# :path path/query containing SP or HTAB must also be rejected.
for bad_path in ("/hello.txt?x=1 2", "/hello.txt?x=1\t2", "/a\tb"):
    res = send_h2_request([
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", f"127.0.0.1:{port}"),
        (":path", bad_path),
    ])
    assert res in (("status", 400), ("rst", 1)), f"H2 bad :path {bad_path!r} not rejected: {res}"

# Other pseudo-headers containing SP must also be rejected (never 200).
for desc, hdrs in [
    (":authority SP", [(":method", "GET"), (":scheme", "http"), (":authority", "bad host"), (":path", "/hello.txt")]),
    (":method SP", [(":method", "G ET"), (":scheme", "http"), (":authority", f"127.0.0.1:{port}"), (":path", "/hello.txt")]),
    (":scheme SP", [(":method", "GET"), (":scheme", "ht tp"), (":authority", f"127.0.0.1:{port}"), (":path", "/hello.txt")]),
]:
    res = send_h2_request(hdrs)
    assert res in (("status", 400), ("rst", 1)) or res[0] == "goaway", f"H2 {desc} unexpectedly accepted: {res}"

# Connection/server stays healthy for ordinary requests afterwards.
res = send_h2_request([
    (":method", "GET"),
    (":scheme", "http"),
    (":authority", f"127.0.0.1:{port}"),
    (":path", "/hello.txt"),
])
assert res == ("status", 200), f"post-rejection H2 request failed: {res}"

# HTTP/1.1 rejects the same SP/HTAB targets (never 200).
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(f"GET /a b HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("latin1"))
resp = s.recv(4096)
s.close()
assert not resp.startswith(b"HTTP/1.1 200"), f"H1 accepted SP target: {resp!r}"

s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(f"GET /hello.txt?x=1\t2 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("latin1"))
resp = s.recv(4096)
s.close()
assert resp.startswith(b"HTTP/1.1 400"), f"H1 did not 400 HTAB target: {resp!r}"
PY

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
echo "h2-pseudo-header-parity (F-13): H2 :path SP/HTAB and pseudo-header whitespace rejected identically to H1/H3 ok"

# ---------------------------------------------------------------------------
# H-2 + M-4: Authority/Host length ceiling parity (>=256 bytes -> 400 on
# HTTP/1.1, HTTP/2, and HTTP/3 for both static and proxy routes) and HTTP/3
# :authority-absent `host` header fallback parity with HTTP/2.
# ---------------------------------------------------------------------------
port_h2m4=$((port + 184))
port_h2m4_udp=$((port + 185))
port_h2m4_up=$((port + 186))
h2m4_root="$web_root/h2m4"
mkdir -p "$h2m4_root"
printf 'hello-h2m4\n' > "$h2m4_root/hello.txt"
h2m4_log="$web_root/h2m4.log"
: > "$h2m4_log"

python3 - "$port_h2m4_up" <<'PY' &
import http.server, socketserver, sys

class EchoHostHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.headers.get("Host", "")
        body = f"upstream-host={host}\n".encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

class ReusableServer(socketserver.TCPServer):
    allow_reuse_address = True

with ReusableServer(("127.0.0.1", int(sys.argv[1])), EchoHostHandler) as srv:
    srv.serve_forever()
PY
backend_pid=$!

cat > "$web_root/h2m4.conf" <<EOF
port = $port_h2m4
$(quic_config "$port_h2m4_udp")
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
root = $h2m4_root
upstream = 127.0.0.1:$port_h2m4_up
access_log = on

route = host=denied.example; action=deny
# cycle1031 H-2: deny conditions on a header and a cookie, the two shapes
# a client used to be able to evade by sending the field twice, splitting
# its cookies, or padding the field past the retained-field limit.
route = header:x-admin=1; action=deny
route = cookie:role=admin; action=deny
route = path_prefix=/api/; action=proxy
EOF

"$binary" --config "$web_root/h2m4.conf" 2>"$h2m4_log" &
server_pid=$!
h2m4_ready=0
for attempt in 1 2 3 4 5; do
  if curl -k --fail --silent "https://127.0.0.1:$port_h2m4/healthz" >/dev/null; then
    h2m4_ready=1
    break
  fi
  sleep 1
done
test "$h2m4_ready" = 1 || { cat "$h2m4_log" >&2; exit 1; }

python3 - "$port_h2m4" "$port_h2m4_udp" "$project_dir/build/quic-handshake-check" <<'PY'
import os
import socket
import ssl
import struct
import subprocess
import sys

tls_port = int(sys.argv[1])
udp_port = int(sys.argv[2])
h3_client = sys.argv[3]
http3 = os.environ["MAGNUS_TEST_HTTP3"] == "on"

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
STATIC_STATUS = {
    8: 200, 9: 204, 10: 206, 11: 304, 12: 400, 13: 404, 14: 500,
}

def hpack_int(n, prefix_bits=7):
    max_prefix = (1 << prefix_bits) - 1
    if n < max_prefix:
        return bytes([n])
    out = bytearray([max_prefix])
    n -= max_prefix
    while n >= 128:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)

def hpack_literal(name, value):
    nb = name.encode("latin1")
    vb = value.encode("latin1")
    return b"\x00" + hpack_int(len(nb)) + nb + hpack_int(len(vb)) + vb

def h2_frame(ftype, flags, sid, payload):
    return struct.pack("!I", len(payload))[1:] + struct.pack("!BBI", ftype, flags, sid) + payload

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf += chunk
    return buf

def read_h2_frame(sock):
    hdr = recv_exact(sock, 9)
    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype, flags, sid = struct.unpack("!BBI", hdr[3:9])
    sid &= 0x7FFFFFFF
    payload = recv_exact(sock, length) if length else b""
    return ftype, flags, sid, payload

def decode_hpack_int(block, i, prefix_bits=7):
    mask = (1 << prefix_bits) - 1
    val = block[i] & mask
    i += 1
    if val < mask:
        return val, i
    shift = 0
    while True:
        b = block[i]
        i += 1
        val += (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, i
        shift += 7

def decode_status(block):
    i = 0
    while i < len(block):
        b = block[i]
        if b & 0x80:
            idx, i = decode_hpack_int(block, i, 7)
            if idx in STATIC_STATUS:
                return STATIC_STATUS[idx]
        elif (b & 0xC0) == 0x40:
            idx, i = decode_hpack_int(block, i, 6)
            if idx == 0:
                nlen, i = decode_hpack_int(block, i, 7)
                name = block[i : i + nlen]
                i += nlen
            else:
                name = b":status" if idx == 8 else b""
            vlen, i = decode_hpack_int(block, i, 7)
            val = block[i : i + vlen]
            i += vlen
            if name == b":status":
                return int(val.decode("ascii"))
        elif (b & 0xF0) in (0x00, 0x10):
            idx, i = decode_hpack_int(block, i, 4)
            if idx == 0:
                nlen, i = decode_hpack_int(block, i, 7)
                name = block[i : i + nlen]
                i += nlen
            else:
                name = b":status" if idx == 8 else b""
            vlen, i = decode_hpack_int(block, i, 7)
            val = block[i : i + vlen]
            i += vlen
            if name == b":status":
                return int(val.decode("ascii"))
        else:
            break
    raise AssertionError(f"could not decode :status from HPACK block {block!r}")

def send_h1_raw(req):
    # TLS verification ON by default (see MAGNUS_TEST_CA_FILE /
    # MAGNUS_TEST_INSECURE=1 explicit-exception convention).
    ctx = (ssl._create_unverified_context()
           if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1"
           else ssl.create_default_context(
               cafile=__import__("os").environ.get("MAGNUS_TEST_CA_FILE") or None))
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection(("127.0.0.1", tls_port), timeout=5)
    sock = ctx.wrap_socket(raw, server_hostname="localhost")
    try:
        sock.sendall(req.encode("latin1"))
        chunks = []
        while True:
            part = sock.recv(4096)
            if not part:
                break
            chunks.append(part)
        resp = b"".join(chunks)
        head, _, body = resp.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("latin1")
        return int(status_line.split()[1]), body.decode("latin1")
    finally:
        sock.close()

def send_h1(path, host_value):
    # TLS verification ON by default (see MAGNUS_TEST_CA_FILE /
    # MAGNUS_TEST_INSECURE=1 explicit-exception convention).
    ctx = (ssl._create_unverified_context()
           if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1"
           else ssl.create_default_context(
               cafile=__import__("os").environ.get("MAGNUS_TEST_CA_FILE") or None))
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection(("127.0.0.1", tls_port), timeout=5)
    sock = ctx.wrap_socket(raw, server_hostname="localhost")
    try:
        req = f"GET {path} HTTP/1.1\r\nHost: {host_value}\r\nConnection: close\r\n\r\n"
        sock.sendall(req.encode("latin1"))
        chunks = []
        while True:
            part = sock.recv(4096)
            if not part:
                break
            chunks.append(part)
        resp = b"".join(chunks)
        head, _, body = resp.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("latin1")
        code = int(status_line.split()[1])
        return code, body.decode("latin1")
    finally:
        sock.close()

def send_h2(headers):
    # TLS verification ON by default (see MAGNUS_TEST_CA_FILE /
    # MAGNUS_TEST_INSECURE=1 explicit-exception convention).
    ctx = (ssl._create_unverified_context()
           if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1"
           else ssl.create_default_context(
               cafile=__import__("os").environ.get("MAGNUS_TEST_CA_FILE") or None))
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection(("127.0.0.1", tls_port), timeout=5)
    sock = ctx.wrap_socket(raw, server_hostname="localhost")
    sock.settimeout(5)
    try:
        sock.sendall(PREFACE + h2_frame(4, 0, 0, b""))
        block = b"".join(hpack_literal(k, v) for k, v in headers)
        sock.sendall(h2_frame(1, 0x05, 1, block))
        status = None
        body = bytearray()
        while True:
            ftype, flags, sid, payload = read_h2_frame(sock)
            if ftype == 4 and not (flags & 0x01):
                sock.sendall(h2_frame(4, 0x01, 0, b""))
            elif ftype == 1 and sid == 1:
                status = decode_status(payload)
                if flags & 0x01:
                    return status, body.decode("latin1")
            elif ftype == 0 and sid == 1:
                body.extend(payload)
                if flags & 0x01:
                    return status, body.decode("latin1")
            elif ftype == 3 and sid == 1:
                err = struct.unpack("!I", payload[:4])[0]
                return ("rst", err), ""
            elif ftype == 7:
                err = struct.unpack("!I", payload[4:8])[0]
                return ("goaway", err), ""
    finally:
        sock.close()

def send_h3(path, authority=None, omit_authority=False, host=None,
            fill_headers=None, allow_error=False):
    env = os.environ.copy()
    env.pop("QUIC_AUTHORITY", None)
    env.pop("QUIC_OMIT_AUTHORITY", None)
    env.pop("QUIC_HOST", None)
    env.pop("QUIC_FILL_HEADERS", None)
    if authority is not None:
        env["QUIC_AUTHORITY"] = authority
    if omit_authority:
        env["QUIC_OMIT_AUTHORITY"] = "1"
    if host is not None:
        env["QUIC_HOST"] = host
    if fill_headers is not None:
        env["QUIC_FILL_HEADERS"] = str(fill_headers)
    res = subprocess.run(
        [h3_client, "127.0.0.1", str(udp_port), path],
        env=env, capture_output=True, text=True, timeout=10,
        check=not allow_error,
    )
    if allow_error and res.returncode != 0:
        return ("error", res.returncode), ""
    status = None
    body_lines = []
    for line in res.stdout.splitlines():
        if status is None and line.startswith("status: "):
            status = int(line.split(": ", 1)[1])
        elif line.startswith(("content-length: ", "content-encoding: ", "vary: ", "set-cookie: ", "x-cache: ")):
            continue
        else:
            body_lines.append(line)
    return status, "\n".join(body_lines)

def rejected(st):
    """True for any fail-closed outcome to a malformed-authority request:
    magnus's own 400, or -- on h2/h3 -- a stream/connection error raised by
    nghttp2/nghttp3 themselves. Both libraries enforce parts of RFC 9113 8.3 /
    RFC 9114 4.3 (duplicate pseudo-headers, and a `host` that disagrees with
    or duplicates `:authority`) in their own decoders, so for some of these
    cases the request never reaches magnus_http_set_authority() at all. Which
    layer refuses is an implementation detail; that none of them is *served*
    is the property under test, and magnus's own half of it is pinned
    precisely by tests/test-http.c's magnus_http_set_authority() cases."""
    return st == 400 or isinstance(st, tuple)

host_255 = "a" * 255
host_256 = "a" * 256
host_300 = "a" * 300

# 1. 255-byte authority/Host succeeds (200) across H1, H2, and H3 on both
#    static and proxy routes.
for path in ("/hello.txt", "/api/ok"):
    st, body = send_h1(path, host_255)
    assert st == 200, f"H1 255-byte host on {path}: got {st}"
    if path.startswith("/api/"):
        assert f"upstream-host={host_255}" in body, body

    st, body = send_h2([
        (":method", "GET"), (":scheme", "https"),
        (":authority", host_255), (":path", path),
    ])
    assert st == 200, f"H2 255-byte :authority on {path}: got {st}"
    if path.startswith("/api/"):
        assert f"upstream-host={host_255}" in body, body

    if http3:
        st, body = send_h3(path, authority=host_255)
        assert st == 200, f"H3 255-byte :authority on {path}: got {st}"
    if path.startswith("/api/"):
        assert f"upstream-host={host_255}" in body, body

# 2. 256-byte and 300-byte authority/Host are identically rejected with 400
#    across H1, H2, and H3 on BOTH static and proxy routes (H-2).
for bad_host in (host_256, host_300):
    for path in ("/hello.txt", "/api/ok"):
        st, _ = send_h1(path, bad_host)
        assert st == 400, f"H1 {len(bad_host)}-byte Host on {path}: got {st}"

        st, _ = send_h2([
            (":method", "GET"), (":scheme", "https"),
            (":authority", bad_host), (":path", path),
        ])
        assert st == 400, f"H2 {len(bad_host)}-byte :authority on {path}: got {st}"

        st, _ = send_h2([
            (":method", "GET"), (":scheme", "https"),
            (":path", path), ("host", bad_host),
        ])
        assert st == 400, f"H2 {len(bad_host)}-byte host fallback on {path}: got {st}"

        if http3:
            st, _ = send_h3(path, authority=bad_host)
            assert st == 400, f"H3 {len(bad_host)}-byte :authority on {path}: got {st}"

            st, _ = send_h3(path, omit_authority=True, host=bad_host)
            assert st == 400, f"H3 {len(bad_host)}-byte host fallback on {path}: got {st}"

# 3. H3 :authority-absent `host` header fallback matches H2 identically (M-4):
#    host-based deny routes cannot be bypassed, proxy forwards the host
#    header verbatim, and :authority takes precedence when present.
for path in ("/hello.txt", "/api/secret"):
    st, _ = send_h2([
        (":method", "GET"), (":scheme", "https"),
        (":path", path), ("host", "denied.example"),
    ])
    assert st == 403, f"H2 host fallback deny on {path}: got {st}"

    if http3:
        st, _ = send_h3(path, omit_authority=True, host="denied.example")
        assert st == 403, f"H3 host fallback deny on {path}: got {st}"

st, body = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":path", "/api/echo"), ("host", "allowed.example"),
])
assert st == 200 and "upstream-host=allowed.example" in body, (st, body)

if http3:
    st, body = send_h3("/api/echo", omit_authority=True, host="allowed.example")
    assert st == 200 and "upstream-host=allowed.example" in body, (st, body)

# 4. cycle1031 H-3: an :authority that DISAGREES with a `host` field is a
#    host-confusion primitive (route on one, upstream reads the other), so
#    it is now 400 on both H2 and H3 rather than resolved by precedence --
#    `host: denied.example` can no longer ride along behind an allowed
#    :authority. Agreement (including a pure letter-case difference) is
#    still served, and :authority still supplies the spelling.
# Neither nghttp2 nor nghttp3 polices this one, so the 400 asserted here is
# magnus_http_set_authority()'s own -- exactly the gap cycle1031 H-3 closed.
st, _ = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "primary.example"), (":path", "/hello.txt"),
    ("host", "denied.example"),
])
assert st == 400, f"H2 :authority/host conflict not rejected: {st}"

if http3:
    st, _ = send_h3("/hello.txt", authority="primary.example",
                    host="denied.example", allow_error=True)
    assert st == 400, f"H3 :authority/host conflict not rejected: {st}"

st, _ = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "allowed.example"), (":path", "/hello.txt"),
    ("host", "Allowed.Example"),
])
assert st == 200, f"H2 agreeing :authority/host rejected: {st}"

if http3:
    st, _ = send_h3("/hello.txt", authority="allowed.example", host="Allowed.Example")
    assert st == 200, f"H3 agreeing :authority/host rejected: {st}"

st, body = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "allowed.example"), (":path", "/api/echo"),
    ("host", "allowed.example"),
])
assert st == 200 and "upstream-host=allowed.example" in body, (st, body)

# 5. cycle1031 H-3: a duplicated regular `host` field is rejected on every
#    protocol (nghttp2/nghttp3 already police a duplicated :authority
#    pseudo-header themselves, as RFC 9113 8.3 requires), and interior
#    whitespace / control bytes are forbidden in Host and :authority alike
#    -- H1's `Host` used to be exempt from that check entirely.
st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: allowed.example\r\n"
    "Host: allowed.example\r\nConnection: close\r\n\r\n")
assert st == 400, f"H1 duplicate Host not rejected: {st}"

st, _ = send_h2([
    (":method", "GET"), (":scheme", "https"), (":path", "/hello.txt"),
    ("host", "allowed.example"), ("host", "allowed.example"),
])
assert rejected(st), f"H2 duplicate host not rejected: {st}"

if http3:
    st, _ = send_h3("/hello.txt", omit_authority=True, host="allowed.example",
                    allow_error=True)
    assert st == 200, f"H3 single host fallback regressed: {st}"

st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: bad host\r\n"
    "Connection: close\r\n\r\n")
assert st == 400, f"H1 Host with interior space not rejected: {st}"

st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: bad\thost\r\n"
    "Connection: close\r\n\r\n")
assert st == 400, f"H1 Host with interior tab not rejected: {st}"

st, _ = send_h2([
    (":method", "GET"), (":scheme", "https"), (":path", "/hello.txt"),
    ("host", "bad host"),
])
assert rejected(st), f"H2 host with interior space not rejected: {st}"

if http3:
    st, _ = send_h3("/hello.txt", omit_authority=True, host="bad host",
                    allow_error=True)
    assert rejected(st), f"H3 host with interior space not rejected: {st}"

# Leading/trailing OWS is framing, not value (RFC 9110 5.5): still served,
# so the interior-whitespace rejection above cannot misfire.
st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: \tallowed.example \t\r\n"
    "Connection: close\r\n\r\n")
assert st == 200, f"H1 Host with surrounding OWS rejected: {st}"

# 6. cycle1031 H-2: more request header fields than the gateway can retain
#    is 431 on all three protocols, not a request served with everything
#    past the cutoff invisible to route matching. The `x-fill-*` padding
#    below is exactly the shape that used to push a header a route
#    condition tests on out of sight.
fill_ok = [("x-fill-%d" % i, "v") for i in range(20)]
st, _ = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "allowed.example"), (":path", "/hello.txt"),
] + fill_ok)
assert st == 200, f"H2 20 extra fields should still be served: {st}"

fill_too_many = [("x-fill-%d" % i, "v") for i in range(64)]
st, _ = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "allowed.example"), (":path", "/hello.txt"),
] + fill_too_many)
assert st == 431, f"H2 field-count overflow: expected 431, got {st}"

h1_fill = "".join("X-Fill-%d: v\r\n" % i for i in range(64))
st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: allowed.example\r\n"
    + h1_fill + "Connection: close\r\n\r\n")
assert st == 431, f"H1 field-count overflow: expected 431, got {st}"

h1_fill_ok = "".join("X-Fill-%d: v\r\n" % i for i in range(20))
st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: allowed.example\r\n"
    + h1_fill_ok + "Connection: close\r\n\r\n")
assert st == 200, f"H1 20 extra fields should still be served: {st}"

if http3:
    st, _ = send_h3("/hello.txt", authority="allowed.example", fill_headers=20)
    assert st == 200, f"H3 20 extra fields should still be served: {st}"

    st, _ = send_h3("/hello.txt", authority="allowed.example", fill_headers=64)
    assert st == 431, f"H3 field-count overflow: expected 431, got {st}"

# 7. cycle1031 H-2: a route condition on a header cannot be evaded by
#    sending that header a second time -- `header:x-admin=1; action=deny`
#    holds if ANY occurrence matches -- nor by padding it past the
#    retained field limit, which is 431 rather than a silent bypass.
st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: allowed.example\r\n"
    "X-Admin: 0\r\nX-Admin: 1\r\nConnection: close\r\n\r\n")
assert st == 403, f"H1 duplicate-header deny bypass: got {st}"

st, _ = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "allowed.example"), (":path", "/hello.txt"),
    ("x-admin", "0"), ("x-admin", "1"),
])
assert st == 403, f"H2 duplicate-header deny bypass: got {st}"

st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: allowed.example\r\n"
    + h1_fill + "X-Admin: 1\r\nConnection: close\r\n\r\n")
assert st == 431, f"H1 padded-out deny bypass: expected 431, got {st}"

# A single X-Admin: 1 is of course still denied, and a request without it
# is still served -- the condition itself did not change.
st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: allowed.example\r\n"
    "X-Admin: 1\r\nConnection: close\r\n\r\n")
assert st == 403, f"H1 single X-Admin deny: got {st}"

st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: allowed.example\r\n"
    "X-Admin: 0\r\nConnection: close\r\n\r\n")
assert st == 200, f"H1 non-matching X-Admin should be served: {st}"

# 8. cycle1031 H-2: several `cookie` fields -- which h2/h3 clients produce
#    routinely -- are one combined value, so a `cookie:` deny condition
#    sees a pair wherever the client put it, and ordinary multi-cookie
#    traffic keeps working.
st, _ = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "allowed.example"), (":path", "/hello.txt"),
    ("cookie", "a=1; b=2"), ("cookie", "role=admin"),
])
assert st == 403, f"H2 split-cookie deny bypass: got {st}"

st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: allowed.example\r\n"
    "Cookie: a=1; b=2\r\nCookie: role=admin\r\nConnection: close\r\n\r\n")
assert st == 403, f"H1 split-cookie deny bypass: got {st}"

st, _ = send_h1_raw(
    "GET /hello.txt HTTP/1.1\r\nHost: allowed.example\r\n"
    "Cookie: a=1; b=2\r\nCookie: role=user\r\nConnection: close\r\n\r\n")
assert st == 200, f"H1 ordinary multi-cookie traffic broke: {st}"
PY

kill -TERM "$server_pid" "$backend_pid"
wait "$server_pid"
wait "$backend_pid" 2>/dev/null || true
server_pid=
backend_pid=
echo "authority-parity (H-2+M-4, cycle1031 H-2+H-3): 256B authority/Host 400, :authority/host conflict + duplicate host + interior-whitespace 400, 431 field-count overflow, and duplicate-header/split-cookie deny bypasses closed across H1/H2/H3"

# ---------------------------------------------------------------------------
# cycle1031 M-1 + M-2 + M-4 + M-5:
#   - RT-131: all proxy legs speak HTTP/1.1 and decode chunked bodies.
#   - M-2: H3 and H2 both forward Host: magnus-upstream (never Host: localhost)
#          when both :authority and host are absent.
#   - M-4: Multiple Cache-Control / Vary headers are merged (never overwritten)
#          and capture-buffer overflow fails closed (uncacheable). Since
#          cycle1831 RT-125 the merged-Vary row is asserted as UNCACHEABLE
#          rather than cacheable -- any non-empty Vary now excludes a
#          response, Accept-Encoding included -- and the merged-Cache-Control
#          positive control moved to /c1031-cache/multi-ok-novary.
#   - M-5: SCGI / uWSGI response translators fail closed (502) on
#          Transfer-Encoding and strip other hop-by-hop headers.
# ---------------------------------------------------------------------------
port_c1031=$((port + 187))
port_c1031_udp=$((port + 188))
port_c1031_up=$((port + 189))
port_c1031_scgi=$((port + 190))
port_c1031_uwsgi=$((port + 191))
c1031_root="$web_root/c1031"
mkdir -p "$c1031_root"
printf 'hello-c1031\n' > "$c1031_root/hello.txt"
c1031_log="$web_root/c1031.log"
: > "$c1031_log"

python3 - "$port_c1031_up" "$port_c1031_scgi" "$port_c1031_uwsgi" <<'PY' &
import socket, sys, threading

up_port, scgi_port, uwsgi_port = map(int, sys.argv[1:4])
hit_counts = {}
lock = threading.Lock()

def bump(path):
    with lock:
        hit_counts[path] = hit_counts.get(path, 0) + 1
        return hit_counts[path]

def handle_http(conn):
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin1")
        lines = head.split("\r\n")
        parts = lines[0].split(" ")
        path = parts[1] if len(parts) > 1 else "/"
        version = parts[2] if len(parts) > 2 else ""
        host = ""
        for ln in lines[1:]:
            if ln.lower().startswith("host:"):
                host = ln.split(":", 1)[1].strip()
        if path == "/c1031-api/proto":
            body = f"version={version} host={host}\n".encode("ascii")
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + body
            conn.sendall(resp)
        elif path == "/c1031-api/trailers":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc\r\n"
                         b"Transfer-Encoding: chunked\r\n\r\n"
                         b"5\r\nhello\r\n0\r\ngrpc-status: 7\r\nKeep-Alive: secret\r\n\r\n")
        elif path == "/c1031-api/eof":
            conn.sendall(b"HTTP/1.0 200 OK\r\n\r\nhello")
        elif path == "/c1031-api/chunked":
            resp = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                b"5\r\nhello\r\n0\r\n\r\n"
            )
            conn.sendall(resp)
        elif path in ("/c1031-cache/eof", "/c1031-cache/chunks"):
            body = str(bump(path)).encode("ascii")
            headers = b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\n"
            if path.endswith("/chunks"):
                headers += b"Transfer-Encoding: chunked\r\n"
                body = b"1\r\n" + body + b"\r\n0\r\n\r\n"
            conn.sendall(headers + b"Connection: close\r\n\r\n" + body)
        elif path == "/c1031-cache/multi-nostore":
            n = bump(path)
            body = f"nostore-{n}".encode("ascii")
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                f"Cache-Control: no-store\r\n"
                f"Cache-Control: max-age=60\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + body
            conn.sendall(resp)
        elif path == "/c1031-cache/multi-private":
            n = bump(path)
            body = f"private-{n}".encode("ascii")
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                f"Cache-Control: private\r\n"
                f"Cache-Control: max-age=60\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + body
            conn.sendall(resp)
        elif path == "/c1031-cache/multi-vary":
            n = bump(path)
            body = f"vary-{n}".encode("ascii")
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                f"Cache-Control: max-age=60\r\n"
                f"Vary: *\r\n"
                f"Vary: Accept-Encoding\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + body
            conn.sendall(resp)
        elif path == "/c1031-cache/overflow-cc":
            n = bump(path)
            body = f"overflow-{n}".encode("ascii")
            pad = "a" * 260
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                f"Cache-Control: max-age=60, x={pad}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + body
            conn.sendall(resp)
        elif path == "/c1031-cache/multi-ok":
            n = bump(path)
            body = f"ok-{n}".encode("ascii")
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                f"Cache-Control: public\r\n"
                f"Cache-Control: max-age=60\r\n"
                f"Vary: Accept-Encoding\r\n"
                f"Vary: accept-encoding\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + body
            conn.sendall(resp)
        elif path == "/c1031-cache/multi-ok-novary":
            # cycle1831 RT-125: the Cache-Control half of M-4's merge, with
            # no Vary at all -- this is now the positive control for "a
            # valid merged Cache-Control still caches", since any non-empty
            # Vary (Accept-Encoding included) makes a response uncacheable.
            n = bump(path)
            body = f"novary-{n}".encode("ascii")
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                f"Cache-Control: public\r\n"
                f"Cache-Control: max-age=60\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + body
            conn.sendall(resp)
        else:
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    finally:
        conn.close()

def handle_scgi(conn):
    try:
        buf = b""
        while b":" not in buf:
            c = conn.recv(4096)
            if not c:
                return
            buf += c
        colon = buf.index(b":")
        length = int(buf[:colon])
        need = colon + 1 + length + 1
        while len(buf) < need:
            c = conn.recv(4096)
            if not c:
                return
            buf += c
        hdr_blob = buf[colon + 1 : colon + 1 + length]
        parts = hdr_blob.split(b"\x00")
        env = {parts[i].decode("latin1"): parts[i + 1].decode("latin1")
               for i in range(0, len(parts) - 1, 2) if parts[i]}
        uri = env.get("REQUEST_URI", "")
        if uri.endswith("/te"):
            conn.sendall(
                b"Status: 200 OK\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Content-Type: text/plain\r\n\r\n"
                b"5\r\nhello\r\n0\r\n\r\n"
            )
        else:
            conn.sendall(
                b"Status: 200 OK\r\n"
                b"Keep-Alive: timeout=5\r\n"
                b"Upgrade: h2c\r\n"
                b"Content-Type: text/plain\r\n\r\n"
                b"scgi-clean"
            )
    finally:
        conn.close()

def handle_uwsgi(conn):
    try:
        hdr = b""
        while len(hdr) < 4:
            c = conn.recv(4 - len(hdr))
            if not c:
                return
            hdr += c
        vlen = hdr[1] | (hdr[2] << 8)
        vars_buf = b""
        while len(vars_buf) < vlen:
            c = conn.recv(vlen - len(vars_buf))
            if not c:
                return
            vars_buf += c
        i = 0
        env = {}
        while i + 2 <= len(vars_buf):
            kl = vars_buf[i] | (vars_buf[i + 1] << 8)
            i += 2
            k = vars_buf[i : i + kl].decode("latin1")
            i += kl
            vl = vars_buf[i] | (vars_buf[i + 1] << 8)
            i += 2
            v = vars_buf[i : i + vl].decode("latin1")
            i += vl
            env[k] = v
        uri = env.get("REQUEST_URI", "")
        if uri.endswith("/te"):
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Content-Type: text/plain\r\n\r\n"
                b"5\r\nhello\r\n0\r\n\r\n"
            )
        else:
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Keep-Alive: timeout=5\r\n"
                b"Content-Type: text/plain\r\n\r\n"
                b"uwsgi-clean"
            )
    finally:
        conn.close()

def serve(port_num, handler):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port_num))
    s.listen(32)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handler, args=(c,), daemon=True).start()

for p, fn in ((up_port, handle_http), (scgi_port, handle_scgi), (uwsgi_port, handle_uwsgi)):
    threading.Thread(target=serve, args=(p, fn), daemon=True).start()

threading.Event().wait()
PY
backend_pid=$!

cat > "$web_root/c1031.conf" <<EOF
port = $port_c1031
$(quic_config "$port_c1031_udp")
tls_cert = $web_root/quic-server.crt
tls_key = $web_root/quic-server.key
root = $c1031_root
upstream = 127.0.0.1:$port_c1031_up
scgi_upstream = 127.0.0.1:$port_c1031_scgi
scgi_root = $c1031_root
uwsgi_upstream = 127.0.0.1:$port_c1031_uwsgi
uwsgi_root = $c1031_root
access_log = on

route = path_prefix=/c1031-cache/; action=proxy; cache=on
route = path_prefix=/c1031-api/; action=proxy
route = path_prefix=/c1031-scgi/; action=scgi
route = path_prefix=/c1031-uwsgi/; action=uwsgi
EOF

"$binary" --config "$web_root/c1031.conf" 2>"$c1031_log" &
server_pid=$!
c1031_ready=0
for attempt in 1 2 3 4 5; do
  if curl -k --fail --silent "https://127.0.0.1:$port_c1031/healthz" >/dev/null; then
    c1031_ready=1
    break
  fi
  sleep 1
done
test "$c1031_ready" = 1 || { cat "$c1031_log" >&2; exit 1; }

PYTHONPATH="$web_root" python3 - "$port_c1031" "$port_c1031_udp" "$project_dir/build/quic-handshake-check" <<'PY'
import os, socket, ssl, struct, subprocess, sys

tls_port = int(sys.argv[1])
udp_port = int(sys.argv[2])
h3_client = sys.argv[3]
http3 = os.environ["MAGNUS_TEST_HTTP3"] == "on"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
STATIC_STATUS = {8: 200, 9: 204, 10: 206, 11: 304, 12: 400, 13: 404, 14: 500}

def hpack_int(n, prefix_bits=7):
    max_prefix = (1 << prefix_bits) - 1
    if n < max_prefix:
        return bytes([n])
    out = bytearray([max_prefix])
    n -= max_prefix
    while n >= 128:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)

def hpack_literal(name, value):
    nb, vb = name.encode("latin1"), value.encode("latin1")
    return b"\x00" + hpack_int(len(nb)) + nb + hpack_int(len(vb)) + vb

def h2_frame(ftype, flags, sid, payload):
    return struct.pack("!I", len(payload))[1:] + struct.pack("!BBI", ftype, flags, sid) + payload

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            raise EOFError("unexpected EOF")
        buf += c
    return buf

def read_h2_frame(sock):
    hdr = recv_exact(sock, 9)
    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype, flags, sid = struct.unpack("!BBI", hdr[3:9])
    payload = recv_exact(sock, length) if length else b""
    return ftype, flags, sid & 0x7FFFFFFF, payload

def decode_hpack_int(block, i, prefix_bits=7):
    mask = (1 << prefix_bits) - 1
    val = block[i] & mask
    i += 1
    if val < mask:
        return val, i
    shift = 0
    while True:
        b = block[i]; i += 1
        val += (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, i
        shift += 7

def decode_status(block):
    i = 0
    while i < len(block):
        b = block[i]
        if b & 0x80:
            idx, i = decode_hpack_int(block, i, 7)
            if idx in STATIC_STATUS:
                return STATIC_STATUS[idx]
        elif (b & 0xC0) == 0x40:
            idx, i = decode_hpack_int(block, i, 6)
            if idx == 0:
                nlen, i = decode_hpack_int(block, i, 7); name = block[i:i+nlen]; i += nlen
            else:
                name = b":status" if idx == 8 else b""
            vlen, i = decode_hpack_int(block, i, 7); val = block[i:i+vlen]; i += vlen
            if name == b":status": return int(val.decode("ascii"))
        elif (b & 0xF0) in (0x00, 0x10):
            idx, i = decode_hpack_int(block, i, 4)
            if idx == 0:
                nlen, i = decode_hpack_int(block, i, 7); name = block[i:i+nlen]; i += nlen
            else:
                name = b":status" if idx == 8 else b""
            vlen, i = decode_hpack_int(block, i, 7); val = block[i:i+vlen]; i += vlen
            if name == b":status": return int(val.decode("ascii"))
        else:
            break
    raise AssertionError(f"no :status in {block!r}")

def send_h2(headers):
    # TLS verification ON by default (see MAGNUS_TEST_CA_FILE /
    # MAGNUS_TEST_INSECURE=1 explicit-exception convention).
    ctx = (ssl._create_unverified_context()
           if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1"
           else ssl.create_default_context(
               cafile=__import__("os").environ.get("MAGNUS_TEST_CA_FILE") or None))
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection(("127.0.0.1", tls_port), timeout=5)
    sock = ctx.wrap_socket(raw, server_hostname="localhost")
    try:
        sock.sendall(PREFACE + h2_frame(4, 0, 0, b"")
                     + h2_frame(1, 0x05, 1, b"".join(hpack_literal(k, v) for k, v in headers)))
        status = None
        body = bytearray()
        while True:
            ftype, flags, sid, payload = read_h2_frame(sock)
            if ftype == 4 and not (flags & 1):
                sock.sendall(h2_frame(4, 1, 0, b""))
            elif ftype == 1 and sid == 1:
                status = decode_status(payload)
                if flags & 1:
                    return status, body.decode("latin1")
            elif ftype == 0 and sid == 1:
                body.extend(payload)
                if flags & 1:
                    return status, body.decode("latin1")
            elif ftype == 3 and sid == 1:
                err = struct.unpack("!I", payload[:4])[0]
                return ("rst", err), ""
            elif ftype == 7:
                err = struct.unpack("!I", payload[4:8])[0]
                return ("goaway", err), ""
    finally:
        sock.close()

def send_h3(path, authority=None, omit_authority=False, host=None):
    env = os.environ.copy()
    env.pop("QUIC_AUTHORITY", None)
    env.pop("QUIC_OMIT_AUTHORITY", None)
    env.pop("QUIC_HOST", None)
    if authority is not None:
        env["QUIC_AUTHORITY"] = authority
    if omit_authority:
        env["QUIC_OMIT_AUTHORITY"] = "1"
    if host is not None:
        env["QUIC_HOST"] = host
    res = subprocess.run([h3_client, "127.0.0.1", str(udp_port), path],
                         env=env, capture_output=True, text=True, timeout=10, check=True)
    if path == "/c1031-api/trailers":
        assert "trailer: grpc-status: 7" in res.stderr and "secret" not in res.stderr, res
    status = None
    lines = []
    for ln in res.stdout.splitlines():
        if status is None and ln.startswith("status: "):
            status = int(ln.split(": ", 1)[1])
        elif ln.startswith(("content-length: ", "content-encoding: ", "vary: ", "set-cookie: ", "x-cache: ")):
            continue
        else:
            lines.append(ln)
    return status, "\n".join(lines)

def send_h1(path, raw_request=None):
    # TLS verification ON by default (see MAGNUS_TEST_CA_FILE /
    # MAGNUS_TEST_INSECURE=1 explicit-exception convention).
    ctx = (ssl._create_unverified_context()
           if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1"
           else ssl.create_default_context(
               cafile=__import__("os").environ.get("MAGNUS_TEST_CA_FILE") or None))
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection(("127.0.0.1", tls_port), timeout=5)
    sock = ctx.wrap_socket(raw, server_hostname="localhost")
    try:
        req = raw_request if raw_request is not None else (
            f"GET {path} HTTP/1.1\r\nHost: cache.test\r\nConnection: close\r\n\r\n".encode("ascii")
        )
        sock.sendall(req)
        chunks = []
        while True:
            c = sock.recv(4096)
            if not c:
                break
            chunks.append(c)
        raw_resp = b"".join(chunks).decode("latin1")
        head, _, body = raw_resp.partition("\r\n\r\n")
        status = int(head.splitlines()[0].split(" ")[1])
        return status, head, body
    finally:
        sock.close()

# RT-131: HTTP/1.1 upstream, including when Host needs a fallback.
from h2_raw import HpackDecoder, build_headers_block, frame, open_h2_tls, read_frame
with open_h2_tls(tls_port, timeout=5) as tls, HpackDecoder() as decoder:
    request = build_headers_block([(":method", "GET"), (":scheme", "https"),
                                   (":authority", "localhost"),
                                   (":path", "/c1031-api/trailers")])
    tls.sendall(frame(1, 5, 1, request))
    blocks, data = [], bytearray()
    while True:
        kind, flags, sid, payload = read_frame(tls)
        assert kind not in (3, 7), (kind, payload)
        if sid != 1:
            continue
        if kind == 1:
            blocks.append(decoder.decode(payload))
        elif kind == 0:
            data.extend(payload)
        if flags & 1:
            break
    initial, trailers = blocks
    assert (b":status", b"200") in initial and data == b"hello", (initial, data)
    assert trailers == [(b"grpc-status", b"7")], trailers
if http3:
    assert send_h3("/c1031-api/trailers") == (200, "hello")
for framing in ("chunked", "eof"):
    assert send_h2([(":method", "GET"), (":scheme", "https"),
                    (":authority", "h2.example"),
                    (":path", "/c1031-api/" + framing)]) == (200, "hello")
    if http3:
        assert send_h3("/c1031-api/" + framing) == (200, "hello")
st_h1_nohost, _, body_h1_nohost = send_h1(
    "/c1031-api/proto", raw_request=b"GET /c1031-api/proto HTTP/1.0\r\n\r\n"
)
assert st_h1_nohost == 200 and "version=HTTP/1.1 host=magnus-upstream" in body_h1_nohost, (st_h1_nohost, body_h1_nohost)

st_h2_ok, body_h2_ok = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "h2.example"), (":path", "/c1031-api/proto"),
])
assert st_h2_ok == 200 and "version=HTTP/1.1 host=h2.example" in body_h2_ok, (st_h2_ok, body_h2_ok)

# Missing both :authority and host on H2 is rejected at framing layer (RST_STREAM).
st_h2_missing, _ = send_h2([(":method", "GET"), (":scheme", "https"), (":path", "/c1031-api/proto")])
assert st_h2_missing == ("rst", 1), st_h2_missing

if http3:
    st_h3_ok, body_h3_ok = send_h3("/c1031-api/proto", authority="h3.example")
    assert st_h3_ok == 200 and "version=HTTP/1.1 host=h3.example" in body_h3_ok, (st_h3_ok, body_h3_ok)

    st_h3_host, body_h3_host = send_h3("/c1031-api/proto", omit_authority=True, host="fallback.example")
    assert st_h3_host == 200 and "version=HTTP/1.1 host=fallback.example" in body_h3_host, (st_h3_host, body_h3_host)
    assert "host=localhost" not in body_h3_host, body_h3_host

# Even explicitly fresh responses need a declared length for storage.
for path in ("/c1031-cache/eof", "/c1031-cache/chunks"):
    for expected in ("1", "2"):
        assert send_h2([(":method", "GET"), (":scheme", "https"),
                        (":authority", "cache.test"), (":path", path)]) == (200, expected)

# M-4: multiple Cache-Control / Vary headers and overflow never poison cache.
for uncacheable in (
    "/c1031-cache/multi-nostore",
    "/c1031-cache/multi-private",
    "/c1031-cache/multi-vary",
    "/c1031-cache/overflow-cc",
):
    st1, h1, b1 = send_h1(uncacheable)
    st2, h2, b2 = send_h1(uncacheable)
    assert st1 == 200 and st2 == 200, (uncacheable, st1, st2)
    assert "x-cache: hit" not in h2.lower(), (uncacheable, h2)
    assert b1.endswith("-1") and b2.endswith("-2"), (uncacheable, b1, b2)

# A valid merged Cache-Control (public + max-age=60) still caches -- with no
# Vary at all. cycle1831 RT-125 moved the positive control onto this path:
# the cache now stores nothing that declares a variation axis, because it
# keys on (host, target) alone and has no secondary key to match one
# against (RFC 9111 4.1).
st1, h1, b1 = send_h1("/c1031-cache/multi-ok-novary")
st2, h2, b2 = send_h1("/c1031-cache/multi-ok-novary")
assert st1 == 200 and st2 == 200, (st1, st2)
assert "x-cache: hit" in h2.lower(), h2
assert b1 == "novary-1" and b2 == "novary-1", (b1, b2)

# ...and the same merged Cache-Control alongside a duplicate
# `Vary: Accept-Encoding` is NOT cached (cycle1831 RT-125 / F4). Until
# 2.68.0 Accept-Encoding was admitted here as a degenerate axis, on the
# strength of magnus_proxy_pick_and_start()'s own fixed outbound request
# never negotiating an encoding -- an invariant of a different module that
# the cache can neither see nor re-check, while the stored entry still
# replayed `Vary: Accept-Encoding` to clients that negotiated nothing.
# M-4's own property is unchanged and still asserted by this line: the two
# Vary field lines are merged rather than overwritten, so the response is
# refused on the axis they name instead of being stored.
st1, h1, b1 = send_h1("/c1031-cache/multi-ok")
st2, h2, b2 = send_h1("/c1031-cache/multi-ok")
assert st1 == 200 and st2 == 200, (st1, st2)
assert "x-cache: hit" not in h2.lower(), h2
assert b1 == "ok-1" and b2 == "ok-2", (b1, b2)
assert "vary: accept-encoding" in h1.lower(), h1

# M-5: SCGI and uWSGI Transfer-Encoding responses fail closed with 502;
# other hop-by-hop headers (Keep-Alive, Upgrade) are stripped.
for bad_cgi in ("/c1031-scgi/te", "/c1031-uwsgi/te"):
    st, hdrs, body = send_h1(bad_cgi)
    assert st == 502, (bad_cgi, st, hdrs, body)
    assert "transfer-encoding" not in hdrs.lower(), (bad_cgi, hdrs)

st, hdrs, body = send_h1("/c1031-scgi/ok")
assert st == 200 and body == "scgi-clean", (st, hdrs, body)
assert "keep-alive:" not in hdrs.lower() and "upgrade:" not in hdrs.lower(), hdrs

st, hdrs, body = send_h1("/c1031-uwsgi/ok")
assert st == 200 and body == "uwsgi-clean", (st, hdrs, body)
assert "keep-alive:" not in hdrs.lower(), hdrs
PY

kill -TERM "$server_pid" "$backend_pid"
wait "$server_pid"
wait "$backend_pid" 2>/dev/null || true
server_pid=
backend_pid=
echo "cycle1031 (M-1+M-2+M-4+M-5): H3 HTTP/1.1+chunked, absent-authority magnus-upstream, multi Cache-Control/Vary+overflow, SCGI/uWSGI TE-502 ok"

# ---------------------------------------------------------------------------
# cycle1231 M-3 + M-6:
#   - M-3: H3 single-connection bidi stream credit replenishment (>100
#          requests on one QUIC connection) paired with per-second new-stream
#          (100/s) and rapid-reset/stop-sending (50/s) limits closing with
#          CONNECTION_CLOSE (0x1D, H3_EXCESSIVE_LOAD = 0x0107).
#   - M-6(1): proxy_invalid unified to 400 across H1/H2/H3 (never 502).
#   - M-6(2): H1 parse-stage 400/414/505/413/431 use the common rate-limit
#             and access-log observability tail.
#   - M-6(3): H2 MAGNUS_AFFINITY extraction reads the combined cookie set
#             (honoring a pin carried in a second `cookie` header).
# ---------------------------------------------------------------------------
port_m36_tls=$((port + 192))
port_m36_udp=$((port + 193))
port_m36_up0=$((port + 194))
port_m36_up1=$((port + 195))
port_m36_rl=$((port + 196))
m36_root="$web_root/m36"
mkdir -p "$m36_root"
printf 'hello-m36\n' > "$m36_root/hello.txt"
m36_hits_file="$web_root/m36-hits.log"
: > "$m36_hits_file"

python3 - "$port_m36_up0" "$port_m36_up1" "$m36_hits_file" <<'PY' &
import socket, sys, threading

p0, p1, hits_file = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()

def serve(port, tag):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(32)
    while True:
        conn, _ = srv.accept()
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                c = conn.recv(4096)
                if not c:
                    break
                data += c
            if data:
                line = data.split(b"\r\n", 1)[0].decode("latin1")
                with lock:
                    with open(hits_file, "a") as f:
                        f.write(f"{tag} {line}\n")
                body = f"backend={tag}\n".encode("ascii")
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                    .encode("ascii") + body
                )
        finally:
            conn.close()

t0 = threading.Thread(target=serve, args=(p0, "up0"), daemon=True)
t1 = threading.Thread(target=serve, args=(p1, "up1"), daemon=True)
t0.start(); t1.start()
t0.join(); t1.join()
PY
backend_pid=$!

for p in "$port_m36_up0" "$port_m36_up1"; do
  for _ in $(seq 1 40); do
    python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$p),0.1); s.close()" 2>/dev/null && break
    sleep 0.05
  done
done

set_quic_args "$port_m36_udp"
"$binary" --port "$port_m36_tls" --root "$m36_root" \
  --tls-cert "$web_root/server.crt" --tls-key "$web_root/server.key" \
  "${quic_args[@]}" \
  --upstream "127.0.0.1:$port_m36_up0" \
  --upstream "127.0.0.1:$port_m36_up1" \
  --route 'path_prefix=/m36-api; action=proxy' 2>>"$log" &
server_pid=$!

for _ in $(seq 1 40); do
  curl -k --silent --output /dev/null "https://127.0.0.1:$port_m36_tls/healthz" && break
  sleep 0.05
done

if http3_enabled; then
# M-3a: single QUIC/H3 connection completes 110 requests (>100 initial_max_streams_bidi),
# pausing once at 60 to stay under MAGNUS_H3_MAX_NEW_STREAMS_PER_SECOND=100.
m3a_out=$(QUIC_REPEAT=110 QUIC_PAUSE_AT=60 QUIC_PAUSE_MS=1100 QUIC_DEADLINE_SECONDS=10 \
  "$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_m36_udp" /healthz)
printf '%s\n' "$m3a_out" | grep -qE '^completed: 110$'
printf '%s\n' "$m3a_out" | grep -qE '^status: 200$'

# M-3b: bursting >100 new streams within 1s on one H3 connection triggers
# CONNECTION_CLOSE (0x1D) with H3_EXCESSIVE_LOAD (0x0107).
m3b_out=$(QUIC_REPEAT=115 QUIC_EXPECT_CLOSE_APP=0x107 QUIC_DEADLINE_SECONDS=10 \
  "$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_m36_udp" /healthz)
printf '%s\n' "$m3b_out" | grep -qE '^closed: app 0x107$'

# M-3c: bursting >50 RESET_STREAM frames OR >50 STOP_SENDING cancellations
# within 1s triggers CONNECTION_CLOSE (0x1D) with H3_EXCESSIVE_LOAD (0x0107).
m3c_rst=$(QUIC_RAPID_RESET=60 QUIC_EXPECT_CLOSE_APP=0x107 QUIC_DEADLINE_SECONDS=10 \
  "$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_m36_udp" /healthz)
printf '%s\n' "$m3c_rst" | grep -qE '^closed: app 0x107$'

m3c_stop=$(QUIC_RAPID_STOP_SENDING=60 QUIC_EXPECT_CLOSE_APP=0x107 QUIC_DEADLINE_SECONDS=10 \
  "$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_m36_udp" /healthz)
printf '%s\n' "$m3c_stop" | grep -qE '^closed: app 0x107$'

# Server stays healthy after abuse terminations.
"$project_dir/build/quic-handshake-check" 127.0.0.1 "$port_m36_udp" /healthz \
  | grep -qE '^status: 200$'

# ---------------------------------------------------------------------------
# Cycle0431: HTTP/3 GET/HEAD + DATA is refused at the FIRST non-empty DATA
# byte, not at END_STREAM.
#
# Through 2.33.0 the 400 for a GET/HEAD carrying DATA (RFC 9110 9.3.1/9.3.2)
# was only submitted from the end_stream callback, so a client that kept
# sending DATA and simply never sent FIN was never answered at all: its
# request stream stayed open -- and kept being granted fresh flow-control
# credit for a body that could only ever be discarded -- until the QUIC idle
# timeout. Measured against 2.33.0 before the fix: 16 MiB of un-FINed GET
# DATA accepted, zero responses, the stream held for the client's entire
# 10-second deadline.
#
# `QUIC_BODY_NO_FIN=<kib>` (tests/quic-handshake-check.c) is what reproduces
# that shape: it streams <kib> KiB of request DATA and then blocks forever
# without ever setting NGHTTP3_DATA_FLAG_EOF, so FIN never arrives. The byte
# budget is bounded and the client's own QUIC_DEADLINE_SECONDS bounds every
# wait, so nothing here can hang or flake -- an unfixed server fails these by
# timing out (rc 1), never by running long.
#
# The assertions below deliberately cover the accounting as well as the
# status, because the server answers these streams by aborting their read
# side (STOP_SENDING, H3_NO_ERROR) and the peer answers THAT with
# RESET_STREAM: without the matching exclusions in magnus_quic_stream_reset()
# /magnus_quic_stream_close(), 110 such requests on one connection trip
# MAGNUS_H3_MAX_RESETS_PER_SECOND (50/s, H3_EXCESSIVE_LOAD) or run out of
# bidi stream credit. Verified by ablation: with those exclusions removed the
# `completed: 110` case below dies after 51 requests.
# ---------------------------------------------------------------------------
c0431_client="$project_dir/build/quic-handshake-check"
c0431_timed() {
  # Runs the H3 client and prints "<elapsed_ms> <stdout...>" so a caller can
  # assert both the status and that it came back promptly rather than after a
  # stream-occupancy stall.
  local start_ns end_ns out
  start_ns=$(date +%s%N)
  out=$("$@" 2>/dev/null)
  end_ns=$(date +%s%N)
  printf 'elapsed-ms: %s\n%s\n' "$(( (end_ns - start_ns) / 1000000 ))" "$out"
}
c0431_prompt() {
  # Fails unless the response arrived well inside the client deadline: an
  # un-FINed stream that is NOT refused early cannot possibly satisfy this.
  local ms
  ms=$(printf '%s\n' "$1" | sed -n 's/^elapsed-ms: //p')
  test "$ms" -lt 4000
}

# (a) GET with 16 MiB of un-FINed DATA: answered 400 immediately, and only a
#     small prefix of the flood is ever accepted (the client reports exactly
#     how much on stderr as `no-fin-body-sent:`; it stops being granted credit
#     the moment the read side is aborted).
c0431_get=$(c0431_timed env QUIC_BODY_NO_FIN=16384 QUIC_DEADLINE_SECONDS=10 \
  "$c0431_client" 127.0.0.1 "$port_m36_udp" /hello.txt)
printf '%s\n' "$c0431_get" | grep -qE '^status: 400$'
c0431_prompt "$c0431_get"

# (b) HEAD is refused on exactly the same terms as GET.
c0431_head=$(c0431_timed env QUIC_METHOD=HEAD QUIC_BODY_NO_FIN=16384 \
  QUIC_DEADLINE_SECONDS=10 "$c0431_client" 127.0.0.1 "$port_m36_udp" /hello.txt)
printf '%s\n' "$c0431_head" | grep -qE '^status: 400$'
c0431_prompt "$c0431_head"

# (c) Same on a proxy route, and nothing reaches the upstream.
c0431_proxy=$(c0431_timed env QUIC_BODY_NO_FIN=1024 QUIC_DEADLINE_SECONDS=10 \
  "$c0431_client" 127.0.0.1 "$port_m36_udp" /m36-api/no-fin)
printf '%s\n' "$c0431_proxy" | grep -qE '^status: 400$'
c0431_prompt "$c0431_proxy"
! grep -q 'no-fin' "$m36_hits_file"

# (d) /healthz is not exempt from the body rejection either.
c0431_health=$(c0431_timed env QUIC_BODY_NO_FIN=64 QUIC_DEADLINE_SECONDS=10 \
  "$c0431_client" 127.0.0.1 "$port_m36_udp" /healthz)
printf '%s\n' "$c0431_health" | grep -qE '^status: 400$'
c0431_prompt "$c0431_health"

# (e) Cycle0431 risk 4: a GET declaring `content-length: > 0` is refused at
#     the HEADER stage, before any DATA at all has to arrive -- the same point
#     HTTP/1.1's magnus_http_parse() refuses it.
c0431_cl=$(c0431_timed env QUIC_CONTENT_LENGTH=5 QUIC_BODY_NO_FIN=16 \
  QUIC_DEADLINE_SECONDS=10 "$c0431_client" 127.0.0.1 "$port_m36_udp" /hello.txt)
printf '%s\n' "$c0431_cl" | grep -qE '^status: 400$'
c0431_prompt "$c0431_cl"

# (f) A FIN-terminated GET body is still 400 (unchanged), and `content-length:
#     0` plus a zero-length DATA frame both stay perfectly legal.
env QUIC_BODY=hello "$c0431_client" 127.0.0.1 "$port_m36_udp" /hello.txt \
  | grep -qE '^status: 400$'
env QUIC_CONTENT_LENGTH=0 "$c0431_client" 127.0.0.1 "$port_m36_udp" /hello.txt \
  | grep -qE '^status: 200$'
env QUIC_BODY= "$c0431_client" 127.0.0.1 "$port_m36_udp" /hello.txt \
  | grep -qE '^status: 200$'

# (g) POST keeps its existing behaviour exactly: dispatched at END_STREAM,
#     answered 405 (no method on this protocol accepts a body), with the
#     connection and its stream credits left healthy for a follow-up GET.
c0431_post=$(env QUIC_METHOD=POST QUIC_BODY=hello \
  QUIC_AFTER_GET_PATH=/hello.txt "$c0431_client" 127.0.0.1 "$port_m36_udp" \
  /hello.txt)
printf '%s\n' "$c0431_post" | grep -qE '^status: 405$'
printf '%s\n' "$c0431_post" | grep -qE '^after-status: 200$'

# (h) A sibling request on the SAME QUIC connection, issued after an un-FINed
#     GET body was refused, still succeeds: the rejection is strictly
#     stream-level, never a connection teardown.
c0431_after=$(env QUIC_BODY_NO_FIN=64 QUIC_AFTER_GET_PATH=/hello.txt \
  QUIC_DEADLINE_SECONDS=10 "$c0431_client" 127.0.0.1 "$port_m36_udp" /hello.txt)
printf '%s\n' "$c0431_after" | grep -qE '^status: 400$'
printf '%s\n' "$c0431_after" | grep -qE '^after-status: 200$'

# (i) The accounting itself: 110 un-FINed GET bodies on ONE connection, past
#     the 100-stream initial window (so bidi stream credit must be replenished
#     for server-read-aborted streams) and more than 50 of them inside the
#     first second (so the RESET_STREAMs the peer sends in answer to our
#     STOP_SENDING must not be charged to the Rapid-Reset budget). Paused once
#     at 60, exactly like M-3a above, to stay under the 100 new-streams/second
#     limit, which this must NOT bypass.
c0431_burst=$(QUIC_REPEAT=110 QUIC_PAUSE_AT=60 QUIC_PAUSE_MS=1100 \
  QUIC_BODY_NO_FIN=16 QUIC_DEADLINE_SECONDS=20 \
  "$c0431_client" 127.0.0.1 "$port_m36_udp" /hello.txt)
printf '%s\n' "$c0431_burst" | grep -qE '^completed: 110$'
printf '%s\n' "$c0431_burst" | grep -qE '^status: 400$'

# (j) ... and >100 new streams within one second still terminates the
#     connection with H3_EXCESSIVE_LOAD even when every one of them is an
#     un-FINed GET body (the new-stream budget is not weakened by the read
#     aborts).
c0431_flood=$(QUIC_REPEAT=115 QUIC_BODY_NO_FIN=16 QUIC_EXPECT_CLOSE_APP=0x107 \
  QUIC_DEADLINE_SECONDS=20 "$c0431_client" 127.0.0.1 "$port_m36_udp" /hello.txt)
printf '%s\n' "$c0431_flood" | grep -qE '^closed: app 0x107$'

# (k) The listener is still healthy after all of the above.
"$c0431_client" 127.0.0.1 "$port_m36_udp" /healthz | grep -qE '^status: 200$'
else
  echo "SKIP H3 stream limits and request bodies (HTTP3=off)"
fi

# M-6(1) proxy_invalid -> 400 across H1/H2/H3 + M-6(3) H2 second cookie affinity.
python3 - "$port_m36_tls" "$port_m36_udp" "$project_dir/build/quic-handshake-check" "$m36_hits_file" <<'PY'
import os, socket, ssl, struct, subprocess, sys

tls_port = int(sys.argv[1])
udp_port = int(sys.argv[2])
h3_client = sys.argv[3]
http3 = os.environ["MAGNUS_TEST_HTTP3"] == "on"
hits_file = sys.argv[4]

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
STATIC_STATUS = {8: 200, 9: 204, 10: 206, 11: 304, 12: 400, 13: 404, 14: 500}
STATIC_NAMES = {
    8: b":status", 9: b":status", 10: b":status", 11: b":status",
    12: b":status", 13: b":status", 14: b":status",
    55: b"set-cookie",
}

def hpack_int(n, prefix_bits=7):
    mask = (1 << prefix_bits) - 1
    if n < mask:
        return bytes([n])
    out = [mask]
    n -= mask
    while n >= 128:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)

def hpack_literal(name, value):
    nb, vb = name.encode("latin1"), value.encode("latin1")
    return b"\x00" + hpack_int(len(nb)) + nb + hpack_int(len(vb)) + vb

def h2_frame(ftype, flags, sid, payload):
    return struct.pack("!I", len(payload))[1:] + struct.pack("!BBI", ftype, flags, sid) + payload

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            raise EOFError("unexpected EOF")
        buf += c
    return buf

def read_h2_frame(sock):
    hdr = recv_exact(sock, 9)
    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype, flags, sid = struct.unpack("!BBI", hdr[3:9])
    payload = recv_exact(sock, length) if length else b""
    return ftype, flags, sid & 0x7FFFFFFF, payload

def decode_hpack_int(block, i, prefix_bits=7):
    mask = (1 << prefix_bits) - 1
    val = block[i] & mask
    i += 1
    if val < mask:
        return val, i
    shift = 0
    while True:
        b = block[i]; i += 1
        val += (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, i
        shift += 7

# Minimal Huffman table not needed because nghttp2 sends literal or static
# for :status and we also handle Huffman-coded strings by checking bit 7.
def decode_hpack_headers(block):
    status = None
    headers = []
    i = 0
    while i < len(block):
        b = block[i]
        if b & 0x80:
            idx, i = decode_hpack_int(block, i, 7)
            if idx in STATIC_STATUS:
                status = STATIC_STATUS[idx]
        elif (b & 0xC0) == 0x40 or (b & 0xF0) in (0x00, 0x10):
            prefix = 6 if (b & 0xC0) == 0x40 else 4
            idx, i = decode_hpack_int(block, i, prefix)
            if idx == 0:
                nh = (block[i] & 0x80) != 0
                nlen, i = decode_hpack_int(block, i, 7)
                name = block[i:i+nlen]; i += nlen
                if nh: name = b""
            else:
                name = STATIC_NAMES.get(idx, b"")
            vh = (block[i] & 0x80) != 0
            vlen, i = decode_hpack_int(block, i, 7)
            val = block[i:i+vlen]; i += vlen
            if name == b":status" and not vh:
                status = int(val.decode("ascii"))
            elif name == b"set-cookie":
                headers.append(("set-cookie", val, vh))
        elif (b & 0xE0) == 0x20:
            _, i = decode_hpack_int(block, i, 5)
        else:
            break
    return status, headers

def send_h2(req_headers):
    # TLS verification ON by default (see MAGNUS_TEST_CA_FILE /
    # MAGNUS_TEST_INSECURE=1 explicit-exception convention).
    ctx = (ssl._create_unverified_context()
           if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1"
           else ssl.create_default_context(
               cafile=__import__("os").environ.get("MAGNUS_TEST_CA_FILE") or None))
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection(("127.0.0.1", tls_port), timeout=5)
    sock = ctx.wrap_socket(raw, server_hostname="localhost")
    try:
        sock.sendall(
            PREFACE
            + h2_frame(4, 0, 0, b"")
            + h2_frame(1, 0x05, 1, b"".join(hpack_literal(k, v) for k, v in req_headers))
        )
        status = None
        resp_headers = []
        body = bytearray()
        while True:
            ftype, flags, sid, payload = read_h2_frame(sock)
            if ftype == 4 and not (flags & 1):
                sock.sendall(h2_frame(4, 1, 0, b""))
            elif ftype == 1 and sid == 1:
                status, resp_headers = decode_hpack_headers(payload)
                if flags & 1:
                    return status, resp_headers, body.decode("latin1")
            elif ftype == 0 and sid == 1:
                body.extend(payload)
                if flags & 1:
                    return status, resp_headers, body.decode("latin1")
            elif ftype == 3 and sid == 1:
                err = struct.unpack("!I", payload[:4])[0]
                return ("rst", err), [], ""
    finally:
        sock.close()

def send_h1(raw_req):
    # TLS verification ON by default (see MAGNUS_TEST_CA_FILE /
    # MAGNUS_TEST_INSECURE=1 explicit-exception convention).
    ctx = (ssl._create_unverified_context()
           if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1"
           else ssl.create_default_context(
               cafile=__import__("os").environ.get("MAGNUS_TEST_CA_FILE") or None))
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection(("127.0.0.1", tls_port), timeout=5)
    sock = ctx.wrap_socket(raw, server_hostname="localhost")
    try:
        sock.sendall(raw_req)
        chunks = []
        while True:
            c = sock.recv(4096)
            if not c:
                break
            chunks.append(c)
        resp = b"".join(chunks).decode("latin1")
        head, _, body = resp.partition("\r\n\r\n")
        return int(head.splitlines()[0].split(" ")[1]), head, body
    finally:
        sock.close()

def send_h3(path, extra_env=None, auth=None):
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    args = [h3_client, "127.0.0.1", str(udp_port), path]
    if auth is not None:
        args += ["-", "-", "-", "-", auth]
    res = subprocess.run(args, env=env, capture_output=True, text=True, timeout=10, check=True)
    for ln in res.stdout.splitlines():
        if ln.startswith("status: "):
            return int(ln.split(": ", 1)[1])
    raise AssertionError(f"no status in {res.stdout!r}")

# --- M-6(1): proxy_invalid unified to 400 across H1, H2, H3 ---
with open(hits_file) as f:
    hits_before = len(f.readlines())

# Duplicate Authorization on H1 / H2 / H3
st_h1_auth, _, _ = send_h1(
    b"GET /m36-api/dup-auth HTTP/1.1\r\nHost: m36.test\r\n"
    b"Authorization: Bearer a\r\nAuthorization: Bearer b\r\nConnection: close\r\n\r\n"
)
assert st_h1_auth == 400, f"H1 dup Authorization expected 400, got {st_h1_auth}"

st_h2_auth, _, _ = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "m36.test"), (":path", "/m36-api/dup-auth"),
    ("authorization", "Bearer a"), ("authorization", "Bearer b"),
])
assert st_h2_auth == 400, f"H2 dup Authorization expected 400, got {st_h2_auth}"

if http3:
    st_h3_auth = send_h3("/m36-api/dup-auth", extra_env={"QUIC_DUP_AUTH": "1"}, auth="Bearer a")
    assert st_h3_auth == 400, f"H3 dup Authorization expected 400, got {st_h3_auth}"

# Duplicate Content-Type on H1 / H2 / H3
st_h1_ct, _, _ = send_h1(
    b"GET /m36-api/dup-ct HTTP/1.1\r\nHost: m36.test\r\n"
    b"Content-Type: text/plain\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
)
assert st_h1_ct == 400, f"H1 dup Content-Type expected 400, got {st_h1_ct}"

st_h2_ct, _, _ = send_h2([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "m36.test"), (":path", "/m36-api/dup-ct"),
    ("content-type", "text/plain"), ("content-type", "application/json"),
])
assert st_h2_ct == 400, f"H2 dup Content-Type expected 400, got {st_h2_ct}"

if http3:
    st_h3_ct = send_h3("/m36-api/dup-ct", extra_env={"QUIC_DUP_CONTENT_TYPE": "1"})
    assert st_h3_ct == 400, f"H3 dup Content-Type expected 400, got {st_h3_ct}"

# None of the proxy_invalid requests may touch an upstream or bump 5xx!
with open(hits_file) as f:
    hits_after = len(f.readlines())
assert hits_after == hits_before, f"proxy_invalid touched upstream: {hits_before} -> {hits_after}"
st_m, _, metrics_body = send_h1(b"GET /metrics HTTP/1.1\r\nHost: m36.test\r\nConnection: close\r\n\r\n")
assert st_m == 200 and "magnus_responses_5xx_total 0\n" in metrics_body, metrics_body

# --- M-6(3): H2 MAGNUS_AFFINITY in a second `cookie` header ---
# Obtain a valid pin for up1 via H1 Set-Cookie (round-robin picks up0 then up1).
pin_up1 = None
for _ in range(4):
    st, hdrs, body = send_h1(b"GET /m36-api/seed HTTP/1.1\r\nHost: m36.test\r\nConnection: close\r\n\r\n")
    assert st == 200, (st, body)
    if "backend=up1" in body:
        for ln in hdrs.splitlines():
            if ln.lower().startswith("set-cookie:") and "MAGNUS_AFFINITY=" in ln:
                pin_up1 = ln.split("MAGNUS_AFFINITY=", 1)[1].split(";", 1)[0].strip()
                break
        if pin_up1:
            break
assert pin_up1 is not None, "failed to obtain up1 MAGNUS_AFFINITY pin"

# Send 6 H2 requests carrying two separate `cookie` headers where the second
# holds MAGNUS_AFFINITY=<pin_up1>. Every request must pin to up1 and emit no
# replacement Set-Cookie header.
for i in range(6):
    st, rhdrs, body = send_h2([
        (":method", "GET"), (":scheme", "https"),
        (":authority", "m36.test"), (":path", f"/m36-api/pin-{i}"),
        ("cookie", "other=first; pad=12345"),
        ("cookie", f"MAGNUS_AFFINITY={pin_up1}"),
    ])
    assert st == 200, (i, st, body)
    assert body.strip() == "backend=up1", f"H2 2nd-cookie affinity missed on req {i}: {body!r}"
    assert not any(k == "set-cookie" for k, _, _ in rhdrs), f"unexpected Set-Cookie on sticky H2 req {i}: {rhdrs}"
PY

kill -TERM "$server_pid" "$backend_pid"
wait "$server_pid"
wait "$backend_pid" 2>/dev/null || true
server_pid=
backend_pid=

# --- M-6(2): H1 parse-stage 400/414/505/413/431 rate-limit & access-log tail ---
m36_rl_log="$web_root/m36-rl.log"
: > "$m36_rl_log"
# cycle0231: 0.001:5 keeps burst=5 (the five parse-stage rejections below
# each spend one token) but drops the refill rate so far that no run of
# this block can earn a token back. With the old `--rate-limit 5`, a
# single CLOCK_MONOTONIC second boundary falling inside the burst credited
# 5 tokens -- a whole fresh burst -- and the 6th request answered 413/400
# instead of 429. Measured: 7 requests spread 100 ms apart (0.6 s total)
# already fail that way. Same refill-tick dependency as F-5/F-6, with the
# least slack of the three.
"$binary" --port "$port_m36_rl" --root "$m36_root" \
  --rate-limit 0.001:5 --access-log on 2>"$m36_rl_log" &
server_pid=$!

for _ in $(seq 1 40); do
  curl --silent --output /dev/null "http://127.0.0.1:$port_m36_rl/healthz" && break
  sleep 0.05
done

python3 - "$port_m36_rl" <<'PY'
import socket, sys

port = int(sys.argv[1])

def raw_h1(payload):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        s.sendall(payload)
        chunks = []
        while True:
            c = s.recv(4096)
            if not c:
                break
            chunks.append(c)
        resp = b"".join(chunks).decode("latin1")
        head = resp.split("\r\n\r\n", 1)[0]
        status = int(head.splitlines()[0].split(" ")[1])
        req_id = ""
        for ln in head.splitlines()[1:]:
            if ln.lower().startswith("x-magnus-request-id:"):
                req_id = ln.split(":", 1)[1].strip()
        return status, req_id
    finally:
        s.close()

# cycle0231: no clock alignment any more. The alignment this used to do
# was aimed at a real effect -- the bucket is fed whole CLOCK_MONOTONIC
# seconds (magnus_rate_allow_client_steady(); cycle1031 removed the last
# wall-clock caller), so starting just after a tick bought the burst most
# of a second before the next one credited 5 fresh tokens -- but it only
# ever widened the window, and it was aligning to the *wall* clock while
# the ticks that matter belong to the monotonic clock, whose phase is
# unrelated. Running at 0.001 rps removes the window instead: all 7
# requests are in one no-refill bucket no matter how long they take or
# when they start.

# 1. 400 parse error
st, rid = raw_h1(b"BAD\r\n\r\n")
assert st == 400 and len(rid) == 32, (st, rid)
# 2. 414 URI Too Long
st, rid = raw_h1(b"GET /" + b"a" * 300 + b" HTTP/1.1\r\nHost: x\r\n\r\n")
assert st == 414 and len(rid) == 32, (st, rid)
# 3. 505 HTTP Version Not Supported
st, rid = raw_h1(b"GET / HTTP/2.0\r\nHost: x\r\n\r\n")
assert st == 505 and len(rid) == 32, (st, rid)
# 4. 413 Payload Too Large (>default 1 MiB max_body)
st, rid = raw_h1(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 2000000\r\n\r\n")
assert st == 413 and len(rid) == 32, (st, rid)
# 5. 431 Header Fields Too Large (>48 headers)
hdrs = "".join(f"X-F-{i}: v\r\n" for i in range(60)).encode("ascii")
st, rid = raw_h1(b"GET / HTTP/1.1\r\nHost: x\r\n" + hdrs + b"\r\n")
assert st == 431 and len(rid) == 32, (st, rid)

# Bucket of 5 is now exhausted and cannot refill: subsequent parse-stage
# 400 and 413 must 429.
st, rid = raw_h1(b"BAD\r\n\r\n")
assert st == 429 and len(rid) == 32, f"expected 429 for 6th req (400), got {st}"
st, rid = raw_h1(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 2000000\r\n\r\n")
assert st == 429 and len(rid) == 32, f"expected 429 for 7th req (413), got {st}"
PY

kill -TERM "$server_pid"
wait "$server_pid"
server_pid=

# Verify every parse-stage rejection and rate-limited 429 emitted an access-log line.
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=- target=- status=400 ' "$m36_rl_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=- target=- status=414 ' "$m36_rl_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=- target=- status=505 ' "$m36_rl_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=POST target=/upload status=413 ' "$m36_rl_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=- target=- status=431 ' "$m36_rl_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=- target=- status=429 ' "$m36_rl_log")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=POST target=/upload status=429 ' "$m36_rl_log")" -eq 1

if http3_enabled; then
echo "cycle1231 (M-3+M-6): H3 110-req single-conn credit replenishment + 100/s stream & 50/s reset/stop-sending H3_EXCESSIVE_LOAD close, proxy_invalid 400 parity (H1/H2/H3), H1 parse-stage 400/414/505/413/431 rate-limit+access-log, H2 second-cookie affinity ok"
echo "cycle0431 (H3 un-FINed GET/HEAD body): 400 at the first non-empty DATA byte and at header-stage content-length>0, request read aborted (STOP_SENDING), 0-byte DATA/content-length:0/POST 405 unchanged, 110-req credit replenishment + 115-req 100/s H3_EXCESSIVE_LOAD intact ok"
fi

# cycle0231 (RT-98..RT-100, HTTP3=off half): the off axis's own coverage.
# `make test` skips tests/test-pentest.sh, test-h3-connection-close.sh and
# test-h3-shadow-qpack.sh entirely when HTTP3=off (each needs a real QUIC
# listener), which left the drain/shutdown/metrics/reload/magnusd behaviour of
# a build with NO QUIC in it asserted nowhere beyond one `--quic-port`
# rejection in the Makefile's own off branch. Driven from here rather than
# from the Makefile because the Makefile is owned by a parallel change this
# cycle; tests/test-http3-off.sh also runs standalone and skips itself (rc 0)
# if build/http3.stamp does not say "off", so this invocation is safe to move
# into the Makefile's off branch later without touching the script.
if ! http3_enabled; then
  "$project_dir/tests/test-http3-off.sh"
fi
