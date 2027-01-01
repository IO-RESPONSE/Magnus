#!/usr/bin/env bash
# cycle0631: a forwarded IPv6 hop is adopted as the client identity, end
# to end, on every protocol that can carry one.
#
# Background. cycle2231 gave the engine a family-tagged client identity
# (magnus_client_ip_t) and cycle0031 gave `trusted_proxies` and route
# `source_cidr=` IPv6 prefixes -- but the Real-IP resolver still handed
# back a 4-byte `struct in_addr`, so a trusted L7 proxy forwarding
# `Forwarded: for="[2001:db8::1]"` had that hop thrown away for want of
# somewhere to put it. The request was attributed to the *proxy*: one
# rate-limit bucket, one `ip_hash` upstream, one `source_cidr`
# evaluation, one access-log `client_ip=` and one AUTH `client_address`
# shared by every IPv6 client behind it. It was counted as
# `magnus_forwarded_unresolved_total` and nothing else.
#
# cycle0631 widens magnus_realip_resolve_headers() to
# magnus_client_ip_t, which is the last piece. The trust boundary is
# untouched: a hop is still only read when the connection's own base
# identity is a configured trusted proxy, and the right-to-left walk
# still judges every hop before stepping past it.
#
# Measured on the pre-change tree (baseline 2.46.0, see the cycle report):
#   Forwarded: for="[2001:db8::1]"   -> client_ip=127.0.0.1,
#                                       forwarded_unresolved=1
# After: client_ip=2001:db8::1, and the counter does not move.
#
# What is asserted, as negative/positive pairs throughout:
#   1. ADOPTION, per protocol (H1, h2c, h2, HTTP/3): the access log's
#      `client_ip=` is the forwarded IPv6 address, in `Forwarded` and in
#      X-Forwarded-For, bare and bracketed, with and without a port,
#      compressed and fully expanded, and with the proxy's own trusted
#      hop appended on the right. Paired with the zone-indexed spelling,
#      which still resolves nothing and leaves `client_ip=` at the peer
#      -- so "adopted" cannot pass merely because the log line always
#      shows whatever the header said.
#   2. ::ffff:a.b.c.d is adopted as the IPv4 client it denotes, not as an
#      IPv6 one, so a dual-stack proxy's real IPv4 client keeps IPv4
#      semantics.
#   3. TRUST BOUNDARY (the negative that matters): an UNTRUSTED peer --
#      revealed by a PROXY v1 preamble declaring a source outside
#      `trusted_proxies` -- forging the very same IPv6 hop has it
#      ignored; `client_ip=` stays that untrusted source. Paired with
#      the identical request from a trusted source, which is adopted.
#   4. An IPv6 hop that is itself inside a configured IPv6
#      `trusted_proxies` prefix is a *proxy*: the walk steps past it onto
#      the client to its left. Paired with one just outside the prefix,
#      which is the client.
#   5. Route `source_cidr=` with an IPv6 prefix fires on an adopted IPv6
#      client (403) and not on one outside the prefix (200) -- i.e. the
#      identity reaches routing, not only the log.
#   6. `magnus_forwarded_unresolved_total` does NOT move for a resolvable
#      IPv6 hop (it was this counter's commonest member) and still moves
#      for a zone-indexed one.
#   7. Rate limiting keys an adopted IPv6 client on its /64: two clients
#      in one /64 share a bucket, a third /64 gets its own, and none of
#      them spends the proxy's.
#
# tests/test-realip.c sections 3b/3e and tests/test-ipv6-identity.c
# section 4 are this file's unit-level siblings and carry the exhaustive
# spelling enumeration. Keep new *parsing* cases there and new *wiring*
# cases here. tests/test-forwarded-unresolved.sh owns the counter's own
# matrix; only the one IPv6-specific delta pair lives here.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
binary="$project_dir/build/magnus"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_IPV6_HOP_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

plain_port=$((port + 360))
tls_port=$((port + 361))
quic_port=$((port + 362))
set_quic_args "$quic_port"
rate_port=$((port + 363))

work=$(mktemp -d)
web_root="$work/root"
mkdir -p "$web_root/v6deny"
printf 'ready\n' >"$web_root/hello.txt"
printf 'DENY-BODY\n' >"$web_root/v6deny/x.txt"

plain_pid=
tls_pid=
rate_pid=

cleanup() {
  local status=$?
  local pid_var pid
  for pid_var in plain_pid tls_pid rate_pid; do
    pid="${!pid_var:-}"
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [ "$status" -ne 0 ]; then
    cat "$work"/magnus-*.log >/tmp/magnus-test-forwarded-ipv6-hop-failure.log \
      2>/dev/null || true
    echo "test-forwarded-ipv6-hop.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-forwarded-ipv6-hop-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1

# One target per assertion: the access log is keyed by target, so a
# unique one per case is what makes each grep unambiguous. An admitted
# request also has to find a real file or the 200 arrives as a 404.
# The counter lives in a file rather than a shell variable because every
# call site is a `$(new_target)` command substitution, i.e. a subshell: a
# variable incremented there would never reach the parent and every case
# would reuse one target, silently grepping the previous case's log line.
printf '0\n' >"$work/target-seq"
new_target() { # -> a fresh, unique, existing target
  local next
  next=$(( $(cat "$work/target-seq") + 1 ))
  printf '%s\n' "$next" >"$work/target-seq"
  printf 'BODY\n' >"$web_root/t$next.txt"
  printf '/t%s.txt' "$next"
}

# ---- magnus ----------------------------------------------------------
# Loopback is a trusted proxy (so forwarded fields are read at all) and
# so is one IPv6 prefix -- 2001:db8:ffff::/48, the tier in section 4.
# 2001:db8::/32 deliberately contains both the trusted tier and the
# untrusted clients, so "trusted" can only come from the /48 and never
# from the enclosing /32.
route_args=(
  --trusted-proxies 127.0.0.1/32,2001:db8:ffff::/48
  --route 'path_prefix=/v6deny; source_cidr=2001:db8:dead::/48; action=deny'
)
: >"$work/magnus-plain.log"
: >"$work/magnus-tls.log"
"$binary" --port "$plain_port" --root "$web_root" "${route_args[@]}" \
  2>>"$work/magnus-plain.log" &
plain_pid=$!
"$binary" --port "$tls_port" --root "$web_root" \
  --tls-cert "$work/server.crt" --tls-key "$work/server.key" \
  "${quic_args[@]}" "${route_args[@]}" 2>>"$work/magnus-tls.log" &
tls_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
  plain_code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    "http://127.0.0.1:$plain_port/hello.txt" || true)
  tls_code=$(curl --insecure --silent --output /dev/null \
    --write-out '%{http_code}' "https://127.0.0.1:$tls_port/hello.txt" || true)
  [ "$plain_code" = 200 ] && [ "$tls_code" = 200 ] && break
  sleep 1
done
test "${plain_code:-}" = 200 && test "${tls_code:-}" = 200 \
  || { echo "magnus did not become ready on $plain_port/$tls_port" >&2; exit 1; }

# ---- the clients -----------------------------------------------------
# "$1" is the Forwarded value ("" for none), "$2" the X-Forwarded-For
# value ("" for none), "$3" the target.
send_h1() {
  local hdrs=()
  [ -z "$1" ] || hdrs+=(-H "Forwarded: $1")
  [ -z "$2" ] || hdrs+=(-H "X-Forwarded-For: $2")
  curl --silent --output /dev/null --write-out '%{http_code}' --http1.1 \
    "${hdrs[@]}" "http://127.0.0.1:$plain_port$3"
}
send_h2c() {
  local hdrs=()
  [ -z "$1" ] || hdrs+=(-H "Forwarded: $1")
  [ -z "$2" ] || hdrs+=(-H "X-Forwarded-For: $2")
  curl --silent --output /dev/null --write-out '%{http_code}' \
    --http2-prior-knowledge "${hdrs[@]}" "http://127.0.0.1:$plain_port$3"
}
send_h2() {
  local hdrs=()
  [ -z "$1" ] || hdrs+=(-H "Forwarded: $1")
  [ -z "$2" ] || hdrs+=(-H "X-Forwarded-For: $2")
  curl --insecure --silent --output /dev/null --write-out '%{http_code}' \
    --http2 "${hdrs[@]}" "https://127.0.0.1:$tls_port$3"
}
# HTTP/3 has no curl here; the suite's own client carries both fields
# (X-Forwarded-For as argv[7], `Forwarded` through QUIC_FORWARDED).
send_h3() {
  local xff="${2:--}" status
  [ -n "$xff" ] || xff=-
  # QUIC_FORWARDED is tested with getenv() != NULL, so exporting it empty
  # would send a present-but-empty `forwarded` field -- which latches
  # `forwarded_seen` and suppresses X-Forwarded-For outright. "No
  # Forwarded field" has to mean "the variable is not in the
  # environment", not "the variable is empty".
  if [ -z "$1" ]; then
    status=$(QUIC_AUTHORITY=localhost "$h3_client" \
      127.0.0.1 "$quic_port" "$3" - - - "$xff" - \
      | awk '/^status: /{ print $2 }')
  else
    status=$(QUIC_AUTHORITY=localhost QUIC_FORWARDED="$1" "$h3_client" \
      127.0.0.1 "$quic_port" "$3" - - - "$xff" - \
      | awk '/^status: /{ print $2 }')
  fi
  printf '%s' "${status:-000}"
}

log_of() { # <proto>
  case "$1" in
    h1|h2c) printf '%s' "$work/magnus-plain.log" ;;
    *)      printf '%s' "$work/magnus-tls.log" ;;
  esac
}

# Waits for this target's own access-log line (flushed by the event
# loop's once-a-second sweep) and returns its `client_ip=`.
log_client_ip() { # <logfile> <target>
  local attempt line
  for attempt in $(seq 1 40); do
    line=$(grep -o "target=$2 status=[0-9]* latency_ms=[0-9.]* client_ip=[^ ]*" \
             "$1" | tail -1 || true)
    [ -n "$line" ] && { printf '%s' "${line##*client_ip=}"; return 0; }
    sleep 0.25
  done
  printf ''
}

# ---- 1./2. adoption, per protocol ------------------------------------
# <label> <forwarded> <xff> <expected client_ip>, asserted on all four
# protocols so no protocol's dispatcher can quietly keep the old
# behaviour (H1, h2c and h2 each resolve in a different function, and
# HTTP/3 in a different translation unit entirely).
# Two granularities, because an access-log assertion costs a request
# plus the event loop's once-a-second log flush and HTTP/3 costs a
# handshake on top: running every spelling on every protocol would make
# this file the slowest thing in the suite for no extra coverage.
#
#   expect_client_ip_on -- a named protocol list. The *spelling* matrix
#     runs on HTTP/1.1 alone, since the hop parser is one function shared
#     by all four and the unit siblings enumerate it exhaustively.
#   expect_client_ip    -- all four protocols. Used for the handful of
#     cases that are really about *wiring*: each protocol resolves in its
#     own dispatcher (and HTTP/3 in its own translation unit), so one
#     adoption case and one non-adoption case per protocol is what proves
#     none of them kept the old behaviour.
expect_client_ip_on() { # <protos> <label> <forwarded> <xff> <want>
  local protos="$1" label="$2" fwd="$3" xff="$4" want="$5" proto target got
  for proto in $protos; do
    if [[ $proto == h3 ]] && ! http3_enabled; then continue; fi
    target=$(new_target)
    "send_$proto" "$fwd" "$xff" "$target" >/dev/null || true
    got=$(log_client_ip "$(log_of "$proto")" "$target")
    test "$got" = "$want" || {
      echo "$label [$proto]: expected client_ip=$want, got '${got:-no log line}'" \
           "(Forwarded='$fwd' XFF='$xff' target=$target)" >&2
      exit 1
    }
  done
}
expect_client_ip() { # <label> <forwarded> <xff> <want>
  expect_client_ip_on "h1 h2c h2 h3" "$@"
}
expect_client_ip_h1() { # <label> <forwarded> <xff> <want>
  expect_client_ip_on h1 "$@"
}

# NEGATIVE first, so every adoption below is only meaningful because the
# log demonstrably reports the *peer* when nothing resolves: a
# zone-indexed literal is the IPv6 shape that still yields no address.
# PROTOCOL PARITY, all four: one adoption and one non-adoption each, in
# both header fields. Every protocol resolves in its own dispatcher
# (magnus_dispatch_request(), magnus_h2_dispatch(),
# magnus_quic_http_dispatch()), so this pair is what proves none of them
# kept the old behaviour.
expect_client_ip "negative: zone-indexed Forwarded hop" \
  'for="[fe80::1%eth0]"' '' 127.0.0.1
expect_client_ip "negative: zone-indexed XFF hop" \
  '' 'fe80::1%eth0' 127.0.0.1
expect_client_ip "adopt: Forwarded bracketed" \
  'for="[2001:db8::1]"' '' 2001:db8::1
expect_client_ip "adopt: XFF bare" '' '2001:db8::1' 2001:db8::1

# THE SPELLING MATRIX, on HTTP/1.1 (one hop parser serves all four).
expect_client_ip_h1 "negative: percent-encoded zone" \
  'for="[fe80::1%25eth0]"' '' 127.0.0.1
expect_client_ip_h1 "negative: v6 bracket tail garbage" \
  'for="[2001:db8::1]zzz"' '' 127.0.0.1
expect_client_ip_h1 "negative: v6 out-of-range port" \
  'for="[2001:db8::1]:0"' '' 127.0.0.1
expect_client_ip_h1 "negative: bare IPv6 in Forwarded is not a token" \
  'for=2001:db8::1' '' 127.0.0.1

expect_client_ip_h1 "adopt: Forwarded bracketed + port" \
  'for="[2001:db8::1]:443"' '' 2001:db8::1
expect_client_ip_h1 "adopt: Forwarded upper-case hex" \
  'for="[2001:DB8::1]"' '' 2001:db8::1
expect_client_ip_h1 "adopt: Forwarded fully expanded" \
  'for="[2001:0db8:0000:0000:0000:0000:0000:0001]"' '' 2001:db8::1
expect_client_ip_h1 "adopt: XFF bracketed + port" \
  '' '[2001:db8::1]:443' 2001:db8::1
# The shape a real proxy actually produces: the client, then the proxy's
# own trusted hop appended on the right.
expect_client_ip_h1 "adopt: XFF chain, trusted v4 tail" \
  '' '2001:db8::1, 127.0.0.1' 2001:db8::1
expect_client_ip_h1 "adopt: Forwarded chain, trusted v4 tail" \
  'for="[2001:db8::1]", for=127.0.0.1' '' 2001:db8::1
# A client-forged left-hand hop is still never reached: the right-most
# untrusted hop wins, and here that is the IPv6 one.
expect_client_ip_h1 "adopt: forged left-hand hop not reached" \
  '' '203.0.113.9, 2001:db8::1, 127.0.0.1' 2001:db8::1
# `Forwarded` still takes X-Forwarded-For out of the question entirely
# (cycle0231): the IPv6 hop is adopted and the client's own IPv4 XFF is
# not even consulted.
expect_client_ip_h1 "adopt: Forwarded wins over client XFF" \
  'for="[2001:db8::1]"' '203.0.113.9' 2001:db8::1
# ...and ::ffff:a.b.c.d is the IPv4 client it denotes, not an IPv6 one.
expect_client_ip_h1 "adopt: v4-mapped is IPv4" \
  'for="[::ffff:198.51.100.7]"' '' 198.51.100.7
expect_client_ip_h1 "adopt: v4-mapped bare in XFF" \
  '' '::ffff:198.51.100.7' 198.51.100.7

# ---- 4. trusted IPv6 tier in the hop walk ----------------------------
# 2001:db8:ffff::/48 is configured as a trusted proxy, so a hop inside it
# is a proxy to be stepped past; 2001:db8:fffe::5 is one bit outside and
# is the client. Both chains are otherwise identical, which is what makes
# this a test of the prefix rather than of the walk.
expect_client_ip_h1 "trusted v6 tier stepped past" \
  '' '2001:db8::1, 2001:db8:ffff::5, 127.0.0.1' 2001:db8::1
expect_client_ip_h1 "untrusted v6 hop is the client" \
  '' '2001:db8::1, 2001:db8:fffe::5, 127.0.0.1' 2001:db8:fffe::5
expect_client_ip_h1 "all-trusted v6 chain returns its left-most hop" \
  '' '2001:db8:ffff::1, 2001:db8:ffff::5, 127.0.0.1' 2001:db8:ffff::1

# ---- 3. the trust boundary -------------------------------------------
# A PROXY v1 preamble from the trusted loopback declaring an UNTRUSTED
# source is what makes the connection's base identity untrusted, which is
# the exact question magnus_realip_headers_trusted() asks. The forged
# IPv6 hop is then never read at all.
preamble_request() { # <src> <forwarded> <target>
  MAGNUS_SRC="$1" MAGNUS_FWD="$2" MAGNUS_PATH="$3" MAGNUS_PORT="$plain_port" \
  python3 -I -c '
import os, socket

src = os.environ["MAGNUS_SRC"]
fwd = os.environ["MAGNUS_FWD"]
path = os.environ["MAGNUS_PATH"]
port = int(os.environ["MAGNUS_PORT"])

sock = socket.create_connection(("127.0.0.1", port), timeout=5)
sock.sendall(("PROXY TCP4 %s 127.0.0.1 51000 443\r\n" % src).encode())
req = "GET %s HTTP/1.1\r\nHost: t.example\r\n" % path
if fwd:
    req += "Forwarded: %s\r\n" % fwd
req += "X-Forwarded-For: 2001:db8::9\r\nConnection: close\r\n\r\n"
sock.sendall(req.encode())
sock.settimeout(3)
try:
    while sock.recv(65536):
        pass
except Exception:
    pass
sock.close()
'
}

target=$(new_target)
preamble_request 198.51.100.77 'for="[2001:db8::1]"' "$target"
got=$(log_client_ip "$work/magnus-plain.log" "$target")
test "$got" = 198.51.100.77 || {
  echo "untrusted peer: a forged IPv6 hop was adopted (client_ip='$got'," \
       "expected 198.51.100.77)" >&2
  exit 1
}
# ...and the same hop with no `Forwarded` at all, i.e. forged purely in
# X-Forwarded-For, is equally ignored.
target=$(new_target)
preamble_request 198.51.100.77 '' "$target"
got=$(log_client_ip "$work/magnus-plain.log" "$target")
test "$got" = 198.51.100.77 || {
  echo "untrusted peer: a forged IPv6 XFF was adopted (client_ip='$got'," \
       "expected 198.51.100.77)" >&2
  exit 1
}
# The direction control: the identical request from a TRUSTED source is
# adopted, so the two negatives above cannot pass by the preamble itself
# suppressing resolution.
target=$(new_target)
preamble_request 127.0.0.1 'for="[2001:db8::1]"' "$target"
got=$(log_client_ip "$work/magnus-plain.log" "$target")
test "$got" = 2001:db8::1 || {
  echo "trusted PROXY v1 source: expected client_ip=2001:db8::1, got '$got'" >&2
  exit 1
}

# ---- 5. route source_cidr over an adopted IPv6 client ----------------
# The identity has to reach *routing*, not only the log: an IPv6
# `source_cidr=` deny fires for a client inside the prefix and not for
# one outside it.
for case in "h1 2001:db8:dead::1 403" "h1 2001:db8:beef::1 200" \
            "h2c 2001:db8:dead::1 403" "h2c 2001:db8:beef::1 200" \
            "h2 2001:db8:dead::1 403" "h2 2001:db8:beef::1 200" \
            "h3 2001:db8:dead::1 403" "h3 2001:db8:beef::1 200"; do
  set -- $case
  if [[ $1 == h3 ]] && ! http3_enabled; then continue; fi
  got=$("send_$1" "for=\"[$2]\"" '' /v6deny/x.txt)
  test "$got" = "$3" || {
    echo "source_cidr [$1]: client $2 expected $3, got $got" >&2
    exit 1
  }
done
# ...and the deny does not fire for the proxy itself, which is what the
# pre-cycle0631 build would have evaluated for every one of the clients
# above.
got=$(send_h1 '' '' /v6deny/x.txt)
test "$got" = 200 || {
  echo "source_cidr: the loopback proxy itself should not be denied, got $got" >&2
  exit 1
}

# ---- 6. the forwarded_unresolved counter -----------------------------
# A resolvable IPv6 hop was this counter's commonest member and must not
# move it any more; a zone-indexed one still must. (The counter's full
# matrix lives in tests/test-forwarded-unresolved.sh.)
metric_plain() {
  curl --silent "http://127.0.0.1:$plain_port/metrics" \
    | awk '/^magnus_forwarded_unresolved_total /{ print $2 }'
}
before=$(metric_plain)
send_h1 'for="[2001:db8::1]"' '' /hello.txt >/dev/null
after=$(metric_plain)
test "$((after - before))" = 0 || {
  echo "a resolvable IPv6 hop moved forwarded_unresolved_total by" \
       "$((after - before)); it resolves now and must not count" >&2
  exit 1
}
before=$(metric_plain)
send_h1 'for="[fe80::1%eth0]"' '' /hello.txt >/dev/null
after=$(metric_plain)
test "$((after - before))" = 1 || {
  echo "a zone-indexed IPv6 hop should still count +1, got" \
       "+$((after - before))" >&2
  exit 1
}

# ---- 7. rate-limit bucket keying -------------------------------------
# A listener of its own, because the bucket table is global state and the
# matrix above must not spend its tokens. `--rate-limit 0.2:1` is one
# token per bucket refilling every five seconds, so "this bucket is
# already spent" is unambiguous for the whole section.
#
# The readiness probe comes from the proxy's own address (no forwarded
# header) and leaves *its* bucket empty. The first forwarded IPv6 client
# then has to be admitted on a bucket of its own -- which is the
# assertion that fails before cycle0631, where every such client was
# keyed on the proxy and would arrive at an already-empty bucket.
: >"$work/magnus-rate.log"
"$binary" --port "$rate_port" --root "$web_root" \
  --trusted-proxies 127.0.0.1/32 --rate-limit 0.2:1 --realip-source forwarded \
  2>>"$work/magnus-rate.log" &
rate_pid=$!
rate_ready=
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  rate_code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    "http://127.0.0.1:$rate_port/hello.txt" || true)
  if [ "$rate_code" = 200 ] || [ "$rate_code" = 429 ]; then
    rate_ready=yes
    break
  fi
  sleep 1
done
test -n "$rate_ready" \
  || { echo "rate-limited magnus did not become ready on $rate_port" >&2
       exit 1; }
rate_get() { # <forwarded-value>
  curl --silent --output /dev/null --write-out '%{http_code}' --http1.1 \
    -H "Forwarded: $1" "http://127.0.0.1:$rate_port/hello.txt"
}
# Drain the proxy's own bucket for certain.
curl --silent --output /dev/null "http://127.0.0.1:$rate_port/hello.txt" || true
proxy_again=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$rate_port/hello.txt" || true)
test "$proxy_again" = 429 \
  || { echo "rate: the proxy's own bucket was expected to be empty (429)," \
            "got $proxy_again" >&2; exit 1; }
first=$(rate_get 'for="[2001:db8:1::1]"')
sibling=$(rate_get 'for="[2001:db8:1::2]"')
other64=$(rate_get 'for="[2001:db8:2::1]"')
test "$first" = 200 \
  || { echo "rate: an adopted IPv6 client expected its own bucket (200)," \
            "got $first -- it is still keyed on the proxy" >&2; exit 1; }
test "$sibling" = 429 \
  || { echo "rate: a same-/64 sibling expected 429 (shared bucket), got" \
            "$sibling" >&2; exit 1; }
test "$other64" = 200 \
  || { echo "rate: a different /64 expected its own bucket (200), got" \
            "$other64" >&2; exit 1; }

echo "forwarded-ipv6-hop: IPv6 for=/XFF hops adopted as client identity" \
     "(H1/h2c/h2/H3: access log, trust boundary, trusted v6 tier," \
     "source_cidr, counter, /64 buckets) ok (cycle0631, see" \
     "src/magnus_realip.h)"
