#!/usr/bin/env bash
# Cycle1231 held item (b): the /metrics rate-limit exemption is scoped to
# "this listener actually serves /metrics".
#
# What was wrong
# --------------
# All three protocols exempted /healthz AND /metrics from the per-client-IP
# rate-limit bucket unconditionally (clean bodyless GET/HEAD only, since
# cycle0831). But /metrics is withdrawn from the regular (TCP/QUIC) listener
# the moment an --admin-socket is configured -- the dispatch branch in
# magnus_dispatch_request() (H1), magnus_h2_dispatch() (H2) and
# magnus_quic_http_dispatch() (H3) is gated on `!magnus_admin_enabled`, and
# the request then falls through to ordinary routing, normally a 404.
#
# So in the admin-socket configuration the exemption covered a path that
# answers nothing an operator can use: a free, unmetered, unauthenticated
# request slot per client IP, available at any depth of throttling, on all
# three protocols. The justification the exemption rests on ("an operator
# must be able to see *why* traffic is being throttled") does not apply
# there at all, because the answer does not come from this listener.
#
# /healthz keeps its unconditional exemption: it IS answered on the regular
# listener in both configurations, and an external load balancer's readiness
# probe must keep working while real traffic is being shed.
#
# What is asserted (admin socket configured, bucket drained to empty)
# ------------------------------------------------------------------
#   A) HTTP/1.1  GET /metrics  -> 429   GET /healthz -> 200
#   B) h2c (HTTP/2 prior knowledge, same shared bucket) -> same pair
#   C) HTTP/3 over QUIC (separate process, TLS+--quic-port) -> same pair
#   D) the admin channel itself still answers /metrics 200 while the public
#      listener is at 429 -- the exemption that was removed is the public
#      one, not the admin socket's own outright exemption (its access is
#      gated by the socket's 0700 permissions).
#   E) control: with the bucket still full, a public-listener /metrics
#      answers 404 on every protocol, which is what makes the 429 above a
#      rate-limit decision and not the withdrawal 404 itself.
#   F) control: with NO --admin-socket, /metrics stays exempt -- a drained
#      bucket still answers 200 with real counter text on H1 and h2c. This
#      is the half of the behaviour that must NOT change, and the reason
#      the condition is `!magnus_admin_enabled` and not a flat removal.
#
# The bucket is drained with ordinary *static* traffic (drain_h1/drain_h3
# below), never with /metrics requests, so the drained state is reached
# identically on a pre-fix and a post-fix binary and assertions A/B/C are
# actually reached on both.
#
# Negative control (2.37.0 tree, before this cycle's src change)
# -------------------------------------------------------------
# A/B/C each fail on their /metrics assertion with 404 instead of 429: the
# request was exempted, skipped the drained bucket, reached ordinary routing
# and 404'd. The /healthz assertions, D, E and F all pass unchanged on the
# pre-fix tree -- i.e. this test isolates exactly the one condition that
# changed.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
binary="$project_dir/build/magnus"
h3_client="$project_dir/build/quic-handshake-check"
base_port=${MAGNUS_METRICS_EXEMPTION_PORT:-${MAGNUS_TEST_PORT:-19080}}

plain_port=$((base_port + 230))
tls_port=$((base_port + 231))
udp_port=$((base_port + 232))
open_port=$((base_port + 233))

work_dir=$(mktemp -d)
log_plain="$work_dir/plain.log"
log_quic="$work_dir/quic.log"
log_open="$work_dir/open.log"
pids=()

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    for f in "$log_plain" "$log_quic" "$log_open"; do
      [ -f "$f" ] && cp "$f" "/tmp/magnus-test-metrics-exemption-$(basename "$f")" \
        2>/dev/null || true
    done
    echo "test-metrics-exemption.sh failed; logs copied to" \
         "/tmp/magnus-test-metrics-exemption-*.log" >&2
  fi
  for pid in "${pids[@]:-}"; do
    [ -n "$pid" ] && { kill -TERM "$pid" >/dev/null 2>&1 || true; \
                       wait "$pid" 2>/dev/null || true; }
  done
  rm -rf "$work_dir"
}
trap cleanup EXIT

stop_all() {
  for pid in "${pids[@]:-}"; do
    [ -n "$pid" ] && { kill -TERM "$pid" >/dev/null 2>&1 || true; \
                       wait "$pid" 2>/dev/null || true; }
  done
  pids=()
}

printf '%s\n' 'metrics exemption fixture' >"$work_dir/hello.txt"

# Burst 4, refill 0.01 req/s = one token per 100 s: once the burst is
# spent the bucket stays empty for the whole run, so every assertion
# below sees the same drained state regardless of ordering or of how long
# the QUIC handshakes take. The burst is 4 rather than 2 only so that the
# E control's /metrics probes (which consume a token on a fixed binary and
# none on a pre-fix one) cannot change how many static requests the drain
# loop below needs.
rate_spec='0.01:4'

code_h1() {  # code_h1 <port> <path>
  curl --silent --output /dev/null --write-out '%{http_code}' \
    "http://127.0.0.1:$1$2"
}
code_h2c() { # code_h2c <port> <path>
  curl --silent --http2-prior-knowledge --output /dev/null \
    --write-out '%{http_code}' "http://127.0.0.1:$1$2"
}
code_h3() {  # code_h3 <udp port> <path>
  "$h3_client" 127.0.0.1 "$1" "$2" | sed -n 's/^status: //p'
}

expect() {   # expect <label> <expected> <actual>
  if [ "$2" != "$3" ]; then
    echo "test-metrics-exemption.sh: $1: expected $2, got $3" >&2
    return 1
  fi
}

# Spend whatever is left of the burst on ordinary static requests until
# one is refused, so the bucket is empty no matter how many tokens the
# controls above happened to consume. Bounded well above the configured
# burst; a binary that never answers 429 fails here rather than hanging.
drain_h1() {  # drain_h1 <port>
  local attempt
  for attempt in $(seq 1 12); do
    [ "$(code_h1 "$1" /hello.txt)" = 429 ] && return 0
  done
  echo "test-metrics-exemption.sh: bucket never drained on port $1" >&2
  return 1
}
drain_h3() {  # drain_h3 <udp port>
  local attempt
  for attempt in $(seq 1 12); do
    [ "$(code_h3 "$1" /hello.txt)" = 429 ] && return 0
  done
  echo "test-metrics-exemption.sh: bucket never drained on udp port $1" >&2
  return 1
}

# ---------------------------------------------------------------------
# 1) Plain listener + admin socket: H1 and h2c (same per-client-IP bucket)
# ---------------------------------------------------------------------
admin_socket="$work_dir/admin.sock"
: >"$log_plain"
"$binary" --port "$plain_port" --root "$work_dir" \
  --admin-socket "$admin_socket" --rate-limit "$rate_spec" 2>"$log_plain" &
pids+=($!)
for _ in $(seq 1 60); do
  curl --silent --fail --output /dev/null \
    "http://127.0.0.1:$plain_port/healthz" && break
  sleep 0.1
done
curl --silent --fail --output /dev/null "http://127.0.0.1:$plain_port/healthz"

# E) Control, bucket still full: /metrics is withdrawn from the public
#    listener, so it 404s -- on both protocols. This is what makes the 429
#    asserted afterwards a rate-limit decision rather than the withdrawal.
expect 'E/h1 metrics withdrawn (404)'  404 "$(code_h1  "$plain_port" /metrics)"
expect 'E/h2c metrics withdrawn (404)' 404 "$(code_h2c "$plain_port" /metrics)"

# Drain with static traffic only -- see drain_h1()'s comment.
drain_h1 "$plain_port"

# A) HTTP/1.1
expect 'A/h1 metrics rate limited' 429 "$(code_h1 "$plain_port" /metrics)"
expect 'A/h1 healthz still exempt' 200 "$(code_h1 "$plain_port" /healthz)"
# HEAD takes the same branch as GET.
expect 'A/h1 metrics rate limited (HEAD)' 429 \
  "$(curl --silent --head --output /dev/null --write-out '%{http_code}' \
     "http://127.0.0.1:$plain_port/metrics")"

# B) h2c -- cleartext HTTP/2 over the same listener and the same bucket
expect 'B/h2c metrics rate limited' 429 "$(code_h2c "$plain_port" /metrics)"
expect 'B/h2c healthz still exempt' 200 "$(code_h2c "$plain_port" /healthz)"

# D) the admin channel's own outright exemption is untouched
expect 'D/admin socket metrics served' 200 \
  "$(curl --unix-socket "$admin_socket" --silent --output /dev/null \
     --write-out '%{http_code}' http://localhost/metrics)"
curl --unix-socket "$admin_socket" --fail --silent http://localhost/metrics \
  | grep -Eq '^magnus_rate_limited_total [1-9][0-9]*$'
stop_all

# ---------------------------------------------------------------------
# 2) HTTP/3 over QUIC: the same condition, spelled in magnus_quic.c
# ---------------------------------------------------------------------
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work_dir/server.key" -out "$work_dir/server.crt" >/dev/null 2>&1
if http3_enabled; then
admin_socket_quic="$work_dir/admin-quic.sock"
: >"$log_quic"
"$binary" --port "$tls_port" --root "$work_dir" \
  --tls-cert "$work_dir/server.crt" --tls-key "$work_dir/server.key" \
  --quic-port "$udp_port" --admin-socket "$admin_socket_quic" \
  --rate-limit "$rate_spec" 2>"$log_quic" &
pids+=($!)
for _ in $(seq 1 60); do
  [ "$(code_h3 "$udp_port" /healthz 2>/dev/null || true)" = 200 ] && break
  sleep 0.1
done
expect 'C/h3 ready' 200 "$(code_h3 "$udp_port" /healthz)"

# E) control + drain, over H3 this time
expect 'E/h3 metrics withdrawn (404)' 404 "$(code_h3 "$udp_port" /metrics)"
drain_h3 "$udp_port"

# C) HTTP/3
expect 'C/h3 metrics rate limited' 429 "$(code_h3 "$udp_port" /metrics)"
expect 'C/h3 healthz still exempt' 200 "$(code_h3 "$udp_port" /healthz)"
stop_all
fi

# ---------------------------------------------------------------------
# 3) F) No admin socket: /metrics IS served here, so it stays exempt.
#    This is the behaviour the change must preserve, and the reason the
#    condition is `!magnus_admin_enabled` rather than a flat removal.
# ---------------------------------------------------------------------
: >"$log_open"
"$binary" --port "$open_port" --root "$work_dir" \
  --rate-limit "$rate_spec" 2>"$log_open" &
pids+=($!)
for _ in $(seq 1 60); do
  curl --silent --fail --output /dev/null \
    "http://127.0.0.1:$open_port/healthz" && break
  sleep 0.1
done
# Drain the burst with ordinary static traffic.
expect 'F drain 1' 200 "$(code_h1 "$open_port" /hello.txt)"
drain_h1 "$open_port"
# ...and /metrics still answers, with real counter text, on both protocols.
expect 'F/h1 metrics still exempt' 200 "$(code_h1 "$open_port" /metrics)"
curl --fail --silent "http://127.0.0.1:$open_port/metrics" \
  | grep -Eq '^magnus_rate_limited_total [1-9][0-9]*$'
expect 'F/h2c metrics still exempt' 200 "$(code_h2c "$open_port" /metrics)"
expect 'F/h1 healthz still exempt' 200 "$(code_h1 "$open_port" /healthz)"
stop_all

echo "metrics-exemption: /metrics rate-limit exemption scoped to !admin_enabled on H1/H2/H3 ok"
