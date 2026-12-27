#!/usr/bin/env bash
# cycle0431: `magnus_forwarded_unresolved_total` -- the one operator-facing
# signal for the 2.45.0 `Forwarded` fail-closed transition.
#
# cycle0631 update. The IPv6 `for=` hop used to be this counter's
# headline member and is now its headline *positive* control: a
# well-formed `for="[2001:db8::1]"` resolves the client it names, so it
# no longer counts, and the cases below that used to be spelled with one
# are spelled with a zone-indexed `for="[fe80::1%eth0]"` instead -- the
# IPv6 shape that genuinely still yields no address. An IPv4-mapped
# `for="[::ffff:127.0.0.1]"` likewise resolves now (it IS the trusted
# loopback proxy, written the other way round) and has moved to the
# positives. What the counter means is unchanged: "this request lost its
# client address".
#
# Background. 2.45.0 stopped reading `X-Forwarded-For` whenever a
# `Forwarded` field is present, with no fallback when `Forwarded` yields
# no `for=` hop (tests/test-forwarded-xff-fallback.sh pins that
# behaviour; src/magnus_realip.h carries the contract). The change closes
# a real spoofing hole, but it also silently takes the client address
# away from a legitimate deployment shape -- a proxy that emits
# `Forwarded: proto=https;host=...` for scheme/host while carrying the
# client in a separate `X-Forwarded-For`. Every such request is now
# attributed to the proxy itself, which collapses its rate-limit bucket,
# its `source_cidr` evaluation, its `ip_hash` key and its access-log
# `client_ip=` onto one address. The cycle0231 report filed exactly one
# residual risk about it: nothing counted those requests, so an operator
# had no way to tell whether their deployment was in the blast radius.
#
# What is asserted here, as negative/positive pairs on every protocol
# that can carry a `Forwarded` field (HTTP/1.1, h2c, h2, HTTP/3):
#
#   NEGATIVE -- a trusted peer sends a `Forwarded` field that yields no
#     hop: the counter rises by exactly one per request, and that
#     request's access-log line carries `forwarded_unresolved=1`.
#   POSITIVE (the counter must NOT move) --
#     (a) a `Forwarded` that resolves a hop;
#     (b) no `Forwarded` field at all, X-Forwarded-For resolving: the
#         overwhelmingly common deployment, which must read a flat zero;
#     (c) no `Forwarded` field, X-Forwarded-For resolving *nothing*
#         either -- the counter reports `Forwarded` suppression, not
#         "resolution failed", so a bad XFF must not inflate it;
#     (d) a plain request carrying neither header;
#     (e) an UNTRUSTED peer (revealed by a PROXY v1 preamble declaring a
#         source outside `trusted_proxies`) sending the very same
#         non-yielding `Forwarded`: its headers were never going to be
#         believed, so there is nothing for the transition to have taken
#         away and nothing to count.
#
# The positives run first, so no "counter did not move" below can pass
# merely because the counter is broken off entirely: the negatives prove
# it moves, the positives prove it does not move for the wrong reasons.
#
# Access-log format compatibility is asserted too: the new field is
# appended *after* `client_ip=` (see magnus_access_log() in
# src/magnus.c), so this file checks both that a flagged line still
# matches the fixed `latency_ms=<n> client_ip=<addr>` tail every existing
# reader anchors on -- tests/test-ipv6-realip.sh's log_client_ip() helper
# being the one in this suite -- and that an unflagged line ends there.
#
# tests/test-realip.c section 3d is the unit-level sibling: keep new
# *shape* enumeration there and new *wiring* cases (protocol, trust gate,
# /metrics, access log) here.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
binary="$project_dir/build/magnus"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_FWD_UNRESOLVED_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

plain_port=$((port + 350))
tls_port=$((port + 351))
quic_port=$((port + 352))
set_quic_args "$quic_port"

work=$(mktemp -d)
web_root="$work/root"
mkdir -p "$web_root"
printf 'ready\n' >"$web_root/hello.txt"
for name in pos-h1 pos-h2c pos-h2 pos-h3 neg-h1 neg-h2c neg-h2 neg-h3; do
  printf 'BODY\n' >"$web_root/fu-$name.txt"
done

plain_pid=
tls_pid=

cleanup() {
  local status=$?
  local pid_var pid
  for pid_var in plain_pid tls_pid; do
    pid="${!pid_var:-}"
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [ "$status" -ne 0 ]; then
    cat "$work"/magnus-*.log >/tmp/magnus-test-forwarded-unresolved-failure.log \
      2>/dev/null || true
    echo "test-forwarded-unresolved.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-forwarded-unresolved-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1

# ---- magnus ----------------------------------------------------------
# Loopback is the trusted proxy, so forwarded headers are read at all.
# No --admin-socket, so /metrics stays on the public listener and the
# counter can be scraped over each protocol's own port. The stock binary
# is enough here: unlike the sibling fallback test, nothing needs a phase
# hook -- /metrics and the access log *are* the assertion.
: >"$work/magnus-plain.log"
: >"$work/magnus-tls.log"
"$binary" --port "$plain_port" --root "$web_root" \
  --trusted-proxies 127.0.0.1/32 2>>"$work/magnus-plain.log" &
plain_pid=$!
"$binary" --port "$tls_port" --root "$web_root" \
  --tls-cert "$work/server.crt" --tls-key "$work/server.key" \
  "${quic_args[@]}" --trusted-proxies 127.0.0.1/32 \
  2>>"$work/magnus-tls.log" &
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

# ---- scraping the counter --------------------------------------------
# Two listeners means two processes, hence two independent counters: H1
# and h2c land on the plain one, h2 and HTTP/3 on the TLS one. Each
# protocol's counter is read from its own process.
metric_plain() {
  curl --silent "http://127.0.0.1:$plain_port/metrics" \
    | awk '/^magnus_forwarded_unresolved_total /{ print $2 }'
}
metric_tls() {
  curl --insecure --silent "https://127.0.0.1:$tls_port/metrics" \
    | awk '/^magnus_forwarded_unresolved_total /{ print $2 }'
}
counter_for() { # <proto>
  case "$1" in
    h1|h2c) metric_plain ;;
    *)      metric_tls ;;
  esac
}

# The metric must exist, be typed, and start at zero.
curl --silent "http://127.0.0.1:$plain_port/metrics" \
  | grep -qx '# TYPE magnus_forwarded_unresolved_total counter' \
  || { echo "/metrics is missing the counter's own # TYPE line" >&2; exit 1; }
test "$(metric_plain)" = 0 \
  || { echo "counter did not start at 0 on the plain listener" >&2; exit 1; }
test "$(metric_tls)" = 0 \
  || { echo "counter did not start at 0 on the TLS listener" >&2; exit 1; }
# Scraping /metrics is itself a request; it must not feed the counter.
test "$(metric_plain)" = 0 \
  || { echo "scraping /metrics moved the counter" >&2; exit 1; }

# ---- the clients -----------------------------------------------------
# "$1" is the Forwarded field value, "" for "send no Forwarded field at
# all", or the literal EMPTY for a present-but-empty `Forwarded:` field
# (curl's `-H 'name;'` form). "$2" is the X-Forwarded-For value, "" for
# none. "$3" is the request target.
curl_headers() { # <forwarded> <xff> <out-array-name>
  local -n out=$3
  out=()
  case "$1" in
    "")     ;;
    EMPTY)  out+=(-H 'Forwarded;') ;;
    *)      out+=(-H "Forwarded: $1") ;;
  esac
  [ -z "$2" ] || out+=(-H "X-Forwarded-For: $2")
}

send_h1() { # <forwarded> <xff> <target>
  local hdrs
  curl_headers "$1" "$2" hdrs
  curl --silent --output /dev/null --http1.1 "${hdrs[@]}" \
    "http://127.0.0.1:$plain_port$3"
}

send_h2c() {
  local hdrs
  curl_headers "$1" "$2" hdrs
  curl --silent --output /dev/null --http2-prior-knowledge "${hdrs[@]}" \
    "http://127.0.0.1:$plain_port$3"
}

send_h2() {
  local hdrs
  curl_headers "$1" "$2" hdrs
  curl --insecure --silent --output /dev/null --http2 "${hdrs[@]}" \
    "https://127.0.0.1:$tls_port$3"
}

# HTTP/3 has no curl here; the suite's own client carries the pair (the
# X-Forwarded-For value is argv[7], QUIC_FORWARDED adds the `forwarded`
# field beside it -- the cycle0231 addition to that client).
send_h3() {
  local xff="${2:--}"
  if [ -z "$1" ]; then
    QUIC_AUTHORITY=localhost "$h3_client" 127.0.0.1 "$quic_port" "$3" \
      - - - "$xff" - >/dev/null
  else
    QUIC_AUTHORITY=localhost QUIC_FORWARDED="$1" "$h3_client" 127.0.0.1 \
      "$quic_port" "$3" - - - "$xff" - >/dev/null
  fi
}

# One request on one protocol, asserting the counter's delta exactly.
check_delta() { # <label> <forwarded> <xff> <want-delta> [target]
  local label="$1" fwd="$2" xff="$3" want="$4" target="${5:-/hello.txt}"
  local proto before after got
  for proto in h1 h2c h2 h3; do
    if [[ $proto == h3 ]] && ! http3_enabled; then continue; fi
    before=$(counter_for "$proto")
    "send_$proto" "$fwd" "$xff" "$target" || true
    after=$(counter_for "$proto")
    got=$((after - before))
    test "$got" = "$want" || {
      echo "$label [$proto]: expected counter +$want, got +$got" \
           "(Forwarded='$fwd' XFF='$xff')" >&2
      exit 1
    }
  done
}

# ---- 1. POSITIVE CONTROLS: the counter must not move -----------------

# (a) A `Forwarded` that resolves a hop.
check_delta "positive: Forwarded for= resolves" 'for=203.0.113.9' '' 0

# (b) No `Forwarded` field, X-Forwarded-For resolving -- the common
#     deployment, which must read a flat zero.
check_delta "positive: bare XFF resolves" '' '203.0.113.9' 0

# (c) No `Forwarded` field, X-Forwarded-For resolving nothing either.
#     This is the case a naive "resolution failed" counter gets wrong.
check_delta "positive: XFF-only, IPv6 chain" '' '2001:db8::1' 0
check_delta "positive: XFF-only, garbage"    '' 'zzzz' 0
check_delta "positive: XFF-only, all trusted" '' '127.0.0.1' 0

# (d) Neither header.
check_delta "positive: no forwarding headers" '' '' 0

# (e) ...and a `Forwarded` that resolves while an unusable XFF sits
#     beside it: still resolved, still not counted.
check_delta "positive: Forwarded wins over bad XFF" \
  'for=203.0.113.9' 'zzzz' 0

# (f) cycle0631: a well-formed IPv6 `for=` hop resolves, so it is a
#     positive control now. These three lines were the file's loudest
#     *negatives* until this round; a regression that stops adopting
#     IPv6 hops shows up here as a counter that moved.
check_delta "positive: IPv6 for= hop resolves" 'for="[2001:db8::1]"' \
  '203.0.113.9' 0
check_delta "positive: IPv6 for= hop, no XFF" 'for="[2001:db8::1]"' '' 0
check_delta "positive: IPv6 for= hop with port" 'for="[2001:db8::1]:443"' \
  '203.0.113.9' 0
check_delta "positive: bare IPv6 in XFF, no Forwarded" '' '2001:db8::1' 0
#     ...and the IPv4-mapped spelling, which normalises onto the trusted
#     loopback proxy itself and so resolves as an all-trusted chain.
check_delta "positive: IPv4-mapped spelling" 'for="[::ffff:127.0.0.1]"' \
  '203.0.113.9' 0

# ---- 2. NEGATIVE: Forwarded present, no hop resolved -----------------
# Exactly one count per request, on every protocol.
# A zone-indexed IPv6 literal is the IPv6 shape that still yields
# nothing: a scoped address is meaningless off-link, so it can be
# neither a client identity nor a CIDR match. Both the raw `%eth0` and
# the percent-encoded `%25eth0` spelling.
check_delta "negative: zone-indexed IPv6 hop" 'for="[fe80::1%eth0]"' \
  '203.0.113.9' 1
check_delta "negative: zone-indexed IPv6 hop, no XFF" \
  'for="[fe80::1%eth0]"' '' 1
check_delta "negative: percent-encoded zone" 'for="[fe80::1%25eth0]"' \
  '203.0.113.9' 1
check_delta "negative: IPv6 bracket tail garbage" 'for="[2001:db8::1]zzz"' \
  '203.0.113.9' 1
check_delta "negative: IPv6 out-of-range port" 'for="[2001:db8::1]:0"' \
  '203.0.113.9' 1
check_delta "negative: no for= parameter" 'proto=https;by=127.0.0.1' \
  '203.0.113.9' 1
check_delta "negative: host/proto only" 'proto=https;host=a.example' \
  '203.0.113.9' 1
check_delta "negative: obfuscated _hidden" 'for=_hidden' '203.0.113.9' 1
check_delta "negative: unknown" 'for=unknown' '203.0.113.9' 1
check_delta "negative: out-of-range port" 'for="198.51.100.1:0"' \
  '203.0.113.9' 1
check_delta "negative: garbage" 'zzzz' '203.0.113.9' 1
# Unbalanced quote: fail-closed since cycle0031, and counted all the
# same -- `forwarded_invalid` latches `forwarded_seen` too, so the
# counter agrees with the suppression it reports on.
check_delta "negative: unbalanced quote" 'for="198.51.100.1' \
  '203.0.113.9' 1
# Present but empty: presence is the test, not the combined value. (The
# HTTP/3 client sends the literal value instead of an empty field, which
# is a garbage element -- equally non-yielding, equally counted.)
check_delta "negative: empty Forwarded field" EMPTY '203.0.113.9' 1

# ---- 3. the trust gate -----------------------------------------------
# An untrusted direct peer must not count. A PROXY v1 preamble from the
# trusted loopback declaring a source outside `trusted_proxies` is what
# makes the connection's *base* identity untrusted, which is the exact
# question magnus_realip_headers_trusted() asks -- the forged
# `Forwarded` is then never read at all, so there is nothing for the
# transition to have taken away.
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
req += "Forwarded: %s\r\n" % fwd
req += "X-Forwarded-For: 203.0.113.9\r\nConnection: close\r\n\r\n"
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

before=$(metric_plain)
preamble_request 198.51.100.77 'for="[fe80::1%eth0]"' /hello.txt
after=$(metric_plain)
test "$((after - before))" = 0 || {
  echo "untrusted peer (PROXY v1 198.51.100.77) moved the counter by" \
       "$((after - before)); an unread Forwarded must never count" >&2
  exit 1
}

# ...and the same preamble naming a trusted source *does* count, which
# pins the direction of the control above: the preamble itself is not
# what suppresses the count.
before=$(metric_plain)
preamble_request 127.0.0.1 'for="[fe80::1%eth0]"' /hello.txt
after=$(metric_plain)
test "$((after - before))" = 1 || {
  echo "trusted PROXY v1 source: expected counter +1, got" \
       "+$((after - before))" >&2
  exit 1
}

# ---- 4. the access-log field -----------------------------------------
# One flagged and one unflagged request per protocol, on targets unique
# to each, so the grep is unambiguous.
send_h1  'for="[fe80::1%eth0]"' '203.0.113.9' /fu-neg-h1.txt
send_h2c 'for="[fe80::1%eth0]"' '203.0.113.9' /fu-neg-h2c.txt
send_h2  'for="[fe80::1%eth0]"' '203.0.113.9' /fu-neg-h2.txt
if http3_enabled; then
  send_h3  'for="[fe80::1%eth0]"' '203.0.113.9' /fu-neg-h3.txt
fi
send_h1  '' '203.0.113.9' /fu-pos-h1.txt
send_h2c '' '203.0.113.9' /fu-pos-h2c.txt
send_h2  '' '203.0.113.9' /fu-pos-h2.txt
if http3_enabled; then
  send_h3  '' '203.0.113.9' /fu-pos-h3.txt
fi
# The access log is flushed from the event loop's once-a-second sweep
# (magnus_access_log_flush()), so wait for two lines per active protocol.
tls_expected=2
if http3_enabled; then tls_expected=4; fi
for attempt in $(seq 1 40); do
  plain_lines=$(grep -cF '/fu-' "$work/magnus-plain.log" || true)
  tls_lines=$(grep -cF '/fu-' "$work/magnus-tls.log" || true)
  [ "$plain_lines" -ge 4 ] && [ "$tls_lines" -ge "$tls_expected" ] && break
  sleep 0.25
done
test "${plain_lines:-0}" -ge 4 && test "${tls_lines:-0}" -ge "$tls_expected" || {
  echo "access log did not receive all expected lines (plain=$plain_lines" \
       "tls=$tls_lines)" >&2
  exit 1
}

for case in "plain neg-h1 127.0.0.1" "plain neg-h2c 127.0.0.1" \
            "tls neg-h2 127.0.0.1" "tls neg-h3 127.0.0.1"; do
  set -- $case
  if [[ $2 == *-h3 ]] && ! http3_enabled; then continue; fi
  log="$work/magnus-$1.log"
  # The flag is present, and the line still ends in the fixed
  # `latency_ms=<n> client_ip=<addr>` tail every existing reader anchors
  # on -- the whole reason the field is appended rather than inserted.
  grep -qE "^access request_id=[0-9a-f]{32} method=GET target=/fu-$2\.txt status=200 latency_ms=[0-9.]+ client_ip=$3 forwarded_unresolved=1$" \
    "$log" || {
    echo "access log: no forwarded_unresolved=1 line for /fu-$2.txt" >&2
    grep -F "/fu-$2.txt" "$log" >&2 || true
    exit 1
  }
  # ...and the existing helper's own extraction still yields the address
  # and nothing else on a flagged line.
  got=$(grep -o "target=/fu-$2\.txt status=[0-9]* latency_ms=[0-9.]* client_ip=[^ ]*" \
          "$log" | tail -1 | sed 's/.*client_ip=//')
  test "$got" = "$3" || {
    echo "access log: client_ip extraction broke on a flagged line" \
         "(/fu-$2.txt gave '${got:-none}')" >&2
    exit 1
  }
done

for case in "plain pos-h1 203.0.113.9" "plain pos-h2c 203.0.113.9" \
            "tls pos-h2 203.0.113.9" "tls pos-h3 203.0.113.9"; do
  set -- $case
  if [[ $2 == *-h3 ]] && ! http3_enabled; then continue; fi
  log="$work/magnus-$1.log"
  # An unflagged line ends at client_ip, byte-identical to 2.45.0.
  grep -qE "^access request_id=[0-9a-f]{32} method=GET target=/fu-$2\.txt status=200 latency_ms=[0-9.]+ client_ip=$3$" \
    "$log" || {
    echo "access log: /fu-$2.txt line is not the unflagged 2.45.0 shape" >&2
    grep -F "/fu-$2.txt" "$log" >&2 || true
    exit 1
  }
  grep -F "/fu-$2.txt" "$log" | grep -q forwarded_unresolved && {
    echo "access log: /fu-$2.txt was flagged but resolved a hop" >&2
    exit 1
  }
done

# ---- 5. one number per process, whatever protocol reports it ---------
# /metrics is rendered by the shared magnus_build_metrics(), so h2 and
# HTTP/3 on the TLS listener must report the identical total.
h2_total=$(curl --insecure --silent --http2 \
  "https://127.0.0.1:$tls_port/metrics" \
  | awk '/^magnus_forwarded_unresolved_total /{ print $2 }')
if http3_enabled; then
h3_total=$(QUIC_AUTHORITY=localhost "$h3_client" 127.0.0.1 "$quic_port" \
  /metrics - - - - - \
  | awk '/^magnus_forwarded_unresolved_total /{ print $2 }')
test -n "$h2_total" && test "$h2_total" = "$h3_total" || {
  echo "h2 and HTTP/3 disagree on the counter: '$h2_total' vs '$h3_total'" >&2
  exit 1
}
fi
test "$h2_total" -gt 0 || {
  echo "TLS listener counter is still 0 after the negative cases" >&2
  exit 1
}

echo "forwarded-unresolved: magnus_forwarded_unresolved_total +" \
     "access-log flag (H1/h2c/h2/H3, negative + positive controls," \
     "trust gate, cycle0631 IPv6-hop positives) ok" \
     "(cycle0431, see src/magnus_realip.h)"
