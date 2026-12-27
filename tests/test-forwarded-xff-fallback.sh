#!/usr/bin/env bash
# cycle0231: `Forwarded` present => `X-Forwarded-For` is never read for
# client identification, on every protocol that can carry both.
#
# Background. Until 2.44.0 `Forwarded` merely took *precedence* over
# `X-Forwarded-For`: when it was present but yielded no IPv4 `for=` hop,
# resolution fell back to X-Forwarded-For. The cycle0031 red team filed
# that fallback as residual risk 1, and the shape that makes it bite is
# ordinary rather than exotic -- an L7 proxy that adds RFC 7239
# `Forwarded` and does *not* strip the client's own `X-Forwarded-For`.
# `Forwarded` then fails to yield an IPv4 hop for entirely innocent
# reasons, the commonest at the time being an IPv6 client: the resolver
# returned a 4-byte `struct in_addr`, so a `for="[2001:db8::1]"` hop was
# never adopted. The fallback then read X-Forwarded-For -- which in that
# deployment is whatever the client wrote. An IPv6 client could name any
# IPv4 address it liked as itself and be believed.
#
# cycle0631 note. That IPv6 premise no longer holds: an IPv6 `for=` hop
# IS adopted now (magnus_realip_resolve_headers() returns a
# magnus_client_ip_t, and tests/test-forwarded-ipv6-hop.sh pins the
# adoption end to end). The IPv6 cases kept below therefore assert
# something slightly different from what they asserted when they were
# written -- not "nothing resolved" but "the IPv6 hop resolved and the
# client's forged X-Forwarded-For was still never read" -- and the
# no-fallback rule they guard is unchanged either way. Shapes that
# genuinely yield nothing (no `for=` at all, `_hidden`, `unknown`, a bad
# port, garbage) remain the fallback's real population.
#
# Measured on the pre-change tree (see the cycle report), per protocol:
#   Forwarded: for="[2001:db8::1]"  +  X-Forwarded-For: 203.0.113.9
#     -> 403, i.e. the forged address was adopted as client_address and
#        reached the AUTH peer-deny hook.
# After: 200 on H1, h2c, h2 and H3 alike.
#
# What is asserted, as a negative/positive pair on each protocol so
# "not adopted" can never pass merely because the hook stopped running:
#   NEGATIVE -- a `Forwarded` field that is present, paired with an
#     `X-Forwarded-For: 203.0.113.9`: 200, the forged address is not
#     adopted. Either because the field yields no hop at all (no `for=`,
#     obfuscated `_hidden`, `unknown`, bad port, garbage, unbalanced
#     quote, empty field) or because it yields a hop that is not the
#     forged one (an IPv6 client, since cycle0631). Both are the same
#     assertion: X-Forwarded-For was not read.
#   POSITIVE -- (a) the same blocked address carried properly *inside*
#     `Forwarded` as `for=203.0.113.9`: 403, so `Forwarded` itself is
#     still fully resolved; (b) `X-Forwarded-For: 203.0.113.9` with no
#     `Forwarded` field anywhere: 403, so the common XFF-only deployment
#     is untouched; (c) a yielding `Forwarded` naming a *different*
#     address beside a forged XFF: 200, precedence intact.
#
# OPERATOR-VISIBLE BEHAVIOUR CHANGE. The "no `for=` at all" negative
# below is not only an attack shape -- it is also a legitimate
# deployment (a proxy emitting `Forwarded: proto=https;host=...` for
# scheme/host while carrying the client in a separate
# `X-Forwarded-For`). Such a deployment now resolves no client address
# at all and every request is attributed to the proxy. The fix is on
# the proxy: carry the client as `for=` inside `Forwarded`, or stop
# emitting `Forwarded` and keep `X-Forwarded-For` alone. Nothing in a
# header distinguishes a proxy's `X-Forwarded-For` from a client's, so
# the fallback and the guarantee cannot both be kept.
#
# tests/test-realip.c section 3c is this file's unit-level sibling and
# carries the exhaustive input enumeration (every non-yielding
# `Forwarded` shape x 3 header orderings, plus the positive controls).
# Keep new *parsing* cases there and new *wiring* cases here.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
blocking_binary="$project_dir/build/magnus-phase-block"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_FWD_XFF_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

plain_port=$((port + 340))
tls_port=$((port + 341))
quic_port=$((port + 342))
set_quic_args "$quic_port"

work=$(mktemp -d)
web_root="$work/root"
mkdir -p "$web_root/phase-deny-auth-peer"
printf 'PEER-BODY\n' >"$web_root/phase-deny-auth-peer/x.txt"
printf 'ready\n' >"$web_root/hello.txt"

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
    cat "$work"/magnus-*.log >/tmp/magnus-test-forwarded-xff-failure.log 2>/dev/null \
      || true
    echo "test-forwarded-xff-fallback.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-forwarded-xff-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1

# ---- magnus ----------------------------------------------------------
# The peer-deny hook in build/magnus-phase-block answers 403 whenever the
# *effective* client address is 203.0.113.9 -- that is the whole probe:
# 403 means the address was adopted, 200 means it was not. Loopback is
# the trusted proxy, so forwarded headers are read at all.
route_args=(
  --trusted-proxies 127.0.0.1/32
  --route "path_prefix=/phase-deny-auth-peer; action=static"
)
: >"$work/magnus-plain.log"
: >"$work/magnus-tls.log"
"$blocking_binary" --port "$plain_port" --root "$web_root" \
  "${route_args[@]}" 2>>"$work/magnus-plain.log" &
plain_pid=$!
"$blocking_binary" --port "$tls_port" --root "$web_root" \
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

target=/phase-deny-auth-peer/x.txt

# ---- the clients -----------------------------------------------------
# curl here is linked against nghttp2, so h2c (prior knowledge) and
# TLS+ALPN h2 need no hand-rolled HPACK: only the *request* headers
# matter and curl emits them verbatim. Each helper echoes the status.
#
# "$1" is the Forwarded field value, or the empty string for "send no
# Forwarded field at all"; "$2" is the X-Forwarded-For value, or the
# empty string for none. The literal string "EMPTY" as "$1" asks for a
# present-but-empty `Forwarded:` field (curl's `-H 'name;'` form), which
# is the shape that proves presence is tracked independently of whether
# the combined buffer ended up non-empty.
curl_headers() { # <forwarded> <xff>
  local -n out=$3
  out=()
  case "$1" in
    "")     ;;
    EMPTY)  out+=(-H 'Forwarded;') ;;
    *)      out+=(-H "Forwarded: $1") ;;
  esac
  [ -z "$2" ] || out+=(-H "X-Forwarded-For: $2")
}

status_h1() { # <forwarded> <xff>
  local hdrs
  curl_headers "$1" "$2" hdrs
  curl --silent --output /dev/null --write-out '%{http_code}' \
    --http1.1 "${hdrs[@]}" "http://127.0.0.1:$plain_port$target"
}

status_h2c() { # <forwarded> <xff>
  local hdrs
  curl_headers "$1" "$2" hdrs
  curl --silent --output /dev/null --write-out '%{http_code}' \
    --http2-prior-knowledge "${hdrs[@]}" \
    "http://127.0.0.1:$plain_port$target"
}

status_h2() { # <forwarded> <xff>
  local hdrs
  curl_headers "$1" "$2" hdrs
  curl --insecure --silent --output /dev/null --write-out '%{http_code}' \
    --http2 "${hdrs[@]}" "https://127.0.0.1:$tls_port$target"
}

# HTTP/3 has no curl here, so the suite's own h3 client carries the pair:
# the X-Forwarded-For value is argv[7] and QUIC_FORWARDED adds the
# `forwarded` field beside it (cycle0231 addition to that client).
status_h3() { # <forwarded> <xff>
  local xff="${2:--}"
  if [ -z "$1" ]; then
    QUIC_AUTHORITY=localhost "$h3_client" 127.0.0.1 "$quic_port" "$target" \
      - - - "$xff" - | awk '/^status: /{ print $2 }'
  elif [ "$1" = "EMPTY" ]; then
    QUIC_AUTHORITY=localhost QUIC_FORWARDED="" "$h3_client" 127.0.0.1 \
      "$quic_port" "$target" - - - "$xff" - | awk '/^status: /{ print $2 }'
  else
    QUIC_AUTHORITY=localhost QUIC_FORWARDED="$1" "$h3_client" 127.0.0.1 \
      "$quic_port" "$target" - - - "$xff" - | awk '/^status: /{ print $2 }'
  fi
}

check() { # <label> <forwarded> <xff> <want>
  local label="$1" fwd="$2" xff="$3" want="$4" proto got
  for proto in h1 h2c h2 h3; do
    if [[ $proto == h3 ]] && ! http3_enabled; then continue; fi
    got=$("status_$proto" "$fwd" "$xff")
    test "$got" = "$want" || {
      echo "$label [$proto]: expected $want, got '${got:-no status}'" \
           "(Forwarded='$fwd' XFF='$xff')" >&2
      exit 1
    }
  done
}

# ---- 1. POSITIVE CONTROLS -------------------------------------------
# These run first: every 200 asserted below is only meaningful because
# the hook demonstrably still fires on this build, on all four protocols.

# (a) The blocked address carried properly inside `Forwarded`.
check "positive: Forwarded for= resolves" 'for=203.0.113.9' '' 403

# (b) X-Forwarded-For with no `Forwarded` field at all -- the common
#     deployment, and the one this change must not move.
check "positive: bare XFF still resolves" '' '203.0.113.9' 403

# (c) ...including behind a proxy-appended trusted right-hand hop.
check "positive: XFF chain still resolves" '' '203.0.113.9, 127.0.0.1' 403

# (d) A yielding `Forwarded` still wins outright over a forged XFF: the
#     resolved address is the Forwarded one, so the hook does not fire.
check "positive: Forwarded precedence intact" \
  'for=198.51.100.1' '203.0.113.9' 200

# (e) ...and the hook *does* fire when the Forwarded hop is the blocked
#     one and the XFF disagrees, which pins the direction of (d).
check "positive: Forwarded wins, XFF ignored" \
  'for=203.0.113.9' '198.51.100.1' 403

# ---- 2. NEGATIVE: Forwarded present, XFF never read ------------------
# Every one of these answered 403 before the change (except the
# unbalanced-quote shape, fail-closed since cycle0031 and kept here as a
# regression guard). The XFF is the attacker's injected IPv4 throughout.

# risk 1 verbatim: an IPv6 client behind a Forwarded-emitting L7 proxy.
# Since cycle0631 these resolve the IPv6 client itself rather than
# nothing; what they still pin here is that the forged X-Forwarded-For is
# not what got adopted.
check "negative: IPv6 for= hop"            'for="[2001:db8::1]"' '203.0.113.9' 200
check "negative: IPv6 for= hop + port"     'for="[2001:db8::1]:443"' '203.0.113.9' 200
check "negative: IPv6 right-most hop" \
  'for=198.51.100.1, for="[2001:db8::1]"' '203.0.113.9' 200
# ...and with the proxy's own trusted hop appended to the XFF, the shape
# a real proxy actually produces.
check "negative: IPv6 for= hop, XFF chain" \
  'for="[2001:db8::1]"' '203.0.113.9, 127.0.0.1' 200

# The legitimate-deployment casualty: `Forwarded` with no `for=` at all.
check "negative: no for= parameter"        'proto=https;by=127.0.0.1' '203.0.113.9' 200
check "negative: host/proto only"          'proto=https;host=a.example' '203.0.113.9' 200

# Deliberately unresolvable identifiers.
check "negative: obfuscated _hidden"       'for=_hidden' '203.0.113.9' 200
check "negative: unknown"                  'for=unknown' '203.0.113.9' 200
# ::ffff:127.0.0.1 normalises onto the trusted loopback proxy itself, so
# since cycle0631 this is an all-trusted chain that resolves 127.0.0.1 --
# still not the forged address.
check "negative: IPv4-mapped spelling"     'for="[::ffff:127.0.0.1]"' '203.0.113.9' 200
# A zone-indexed literal is the IPv6 shape that still yields no address
# at all, i.e. the one that exercises the no-fallback rule itself.
check "negative: zone-indexed IPv6 hop"    'for="[fe80::1%eth0]"' '203.0.113.9' 200

# Malformed shapes that already failed the Forwarded walk.
check "negative: out-of-range port"        'for="198.51.100.1:0"' '203.0.113.9' 200
check "negative: duplicate for="           'for=198.51.100.1; for=198.51.100.2' '203.0.113.9' 200
check "negative: garbage"                  'zzzz' '203.0.113.9' 200
check "negative: unbalanced quote"         'for="198.51.100.1' '203.0.113.9' 200

# Present but empty: presence is the test, not the combined value.
check "negative: empty Forwarded field"    EMPTY '203.0.113.9' 200

echo "forwarded-xff: Forwarded present suppresses X-Forwarded-For (H1/h2c/h2/H3," \
     "negative + positive controls) ok (cycle0231, see src/magnus_realip.h)"
