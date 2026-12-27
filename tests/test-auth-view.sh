#!/usr/bin/env bash
# Auth-0 follow-up (roadmap R5, second half): the shared AUTH request
# view must carry the *decision inputs* an authentication/policy hook
# actually needs -- the request's authority, its effective client
# address and the identifier of the route that matched -- and must carry
# them identically on HTTP/1.1, cleartext h2c, TLS+ALPN h2 and HTTP/3.
#
# Background. 2.40.0 wired MAGNUS_PHASE_AUTH into all three dispatchers,
# but the view a hook sees held only method, path, status, protocol,
# request_id and a has_credential bit. A real Auth cell decides on more
# than that: "which tenant is this host", "is this source allowed", "what
# does the matched route require". Those three values exist in every
# dispatcher already -- magnus_http_request_t::host, the stream's/
# connection's effective (real-IP-resolved) client address, and the
# shared magnus_route_decide() decision -- so the only question was
# whether they reach the hook, and whether they reach it the *same way*
# on every protocol. This test is that question.
#
# The credential value itself is deliberately NOT in the view and so is
# deliberately not tested for here: the view is copied into every
# registered hook on every phase, log and trace hooks included, so a
# bearer token in it is one hook away from the access log. Only the
# presence bit is carried (tests/test-auth-phase.sh covers that half),
# and the Makefile's own source guard forbids a credential/cookie field
# from being added to magnus_request_t.
#
# tests/test-auth-phase.sh is this file's sibling and deliberately
# untouched by it: that one proves AUTH exists, blocks, and denies
# identically on every protocol. This one proves the hook had something
# to decide *on*.
#
# Both drive build/magnus-phase-block -- build/magnus compiled with
# -DMAGNUS_PHASE_BLOCK_TEST. The four paths this file uses
# (magnus_phase_block_test_auth(), src/magnus.c):
#
#   /phase-deny-auth-host*         403 iff the authority is exactly
#                                  "deny.example"
#   /phase-deny-auth-peer*         403 iff the effective client address
#                                  is 203.0.113.9
#   /phase-deny-auth-route*        403 iff the matched route is route 0
#   /phase-deny-auth-view*         503 iff ANY of the three is unset
#
# and the routes below are mounted in a fixed order so that
# "/phase-deny-auth-route/first" is route 0 and
# "/phase-deny-auth-route/second" is route 1 -- the assertion is "which
# route matched", not merely "some route did".
#
# What is asserted, per protocol:
#   1. Authority. Host/:authority "deny.example" -> 403; any other
#      authority -> 200 and the file's own body. The two requests differ
#      in nothing but that header, so a protocol that never seeds `host`
#      fails the 403 half with a 200.
#   2. Effective client address. A plain loopback request -> 200; the
#      same request with X-Forwarded-For: 203.0.113.9 through a
#      --trusted-proxies 127.0.0.1/32 listener -> 403. Keyed on the
#      *forwarded* address on purpose: it pins that the view carries the
#      real-IP-resolved client -- the same one rate limiting and route
#      `source_cidr=` see -- and not the TCP/QUIC peer.
#   3. Matched route identifier. /phase-deny-auth-route/first.txt
#      (route 0) -> 403; /phase-deny-auth-route/second.txt (route 1) ->
#      200. Both match the hook's path key, so only the identifier
#      distinguishes them.
#   4. Nothing is empty anywhere -- the fail-open detector.
#      /phase-deny-auth-view/ok.txt matches a configured route and
#      carries an authority and an address, so the hook that denies 503
#      on any missing value must admit it: 200. This is the assertion
#      that fails, on one protocol alone, if that protocol's dispatcher
#      drops magnus_phase_request_context(): the host-, peer- and
#      route-keyed hooks above would all read their value as "" / "no
#      route" and *admit*, i.e. fail open, which from outside is
#      indistinguishable from a legitimately allowed request. Here it is
#      a 503 instead.
#   5. ...and MAGNUS_PHASE_ROUTE_NONE really is reported for a request
#      no configured route matched: /phase-deny-auth-view/none.txt is a
#      real file served by the global root with no route of its own, so
#      the same hook denies it 503 while the plain build serves it 200.
#      Without this, a route_index that defaulted to 0 ("route 0
#      matched") would pass assertion 3's 403 for the wrong reason.
#   6. No denial ever carries the file's body.
# and, against the UNMODIFIED build/magnus (no AUTH hook at all):
#   7. every one of those paths is served exactly as it was before the
#      view grew these fields -- 200 on all four entry points.
#
# Negative control (verified by hand, see the cycle report): dropping
# the magnus_phase_request_context() call from any one of the three
# dispatchers turns assertions 1-3 into 200s and assertion 4 into a 503
# for that protocol alone -- the H-1 shape exactly, one layer up.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
blocking_binary="$project_dir/build/magnus-phase-block"
plain_binary="$project_dir/build/magnus"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_AUTH_VIEW_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

plain_port=$((port + 270))
tls_port=$((port + 271))
quic_port=$((port + 272))
set_quic_args "$quic_port"

work=$(mktemp -d)
web_root="$work/root"
mkdir -p "$web_root/phase-deny-auth-route" "$web_root/phase-deny-auth-host" \
  "$web_root/phase-deny-auth-peer" "$web_root/phase-deny-auth-view"
printf 'auth view static\n' >"$web_root/hello.txt"
printf 'ROUTE-FIRST-BODY\n' >"$web_root/phase-deny-auth-route/first.txt"
printf 'ROUTE-SECOND-BODY\n' >"$web_root/phase-deny-auth-route/second.txt"
printf 'HOST-BODY\n' >"$web_root/phase-deny-auth-host/x.txt"
printf 'PEER-BODY\n' >"$web_root/phase-deny-auth-peer/x.txt"
printf 'VIEW-OK-BODY\n' >"$web_root/phase-deny-auth-view/ok.txt"
printf 'VIEW-NONE-BODY\n' >"$web_root/phase-deny-auth-view/none.txt"

plain_pid=
tls_pid=

cleanup() {
  local status=$?
  for pid_var in plain_pid tls_pid; do
    local pid="${!pid_var:-}"
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [ "$status" -ne 0 ]; then
    cat "$work"/magnus-*.log >/tmp/magnus-test-auth-view-failure.log 2>/dev/null \
      || true
    echo "test-auth-view.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-auth-view-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1

# ---- magnus, two listeners ------------------------------------------
# Same binary, same hooks, same routes on both; h2c/HTTP-1.1 only exist
# on the non-TLS listener and ALPN h2/HTTP/3 only on the TLS one.
#
# Route order is load-bearing: the first two routes are what assertion 3
# distinguishes by index, so they must stay first and in this order.
# Every route here is action=static, so nothing in this file needs an
# upstream at all -- "did the hook decide on the right value?" is a
# status code, not a hit count (tests/test-auth-phase.sh already owns
# the "a denial reaches no upstream" half).
start_pair() {
  local binary="$1"
  shift
  local route_args=(
    --trusted-proxies 127.0.0.1/32
    --route "path_prefix=/phase-deny-auth-route/first; action=static"
    --route "path_prefix=/phase-deny-auth-route/second; action=static"
    --route "path_prefix=/phase-deny-auth-host; action=static"
    --route "path_prefix=/phase-deny-auth-peer; action=static"
    --route "path_prefix=/phase-deny-auth-view/ok; action=static"
  )
  : >"$work/magnus-plain.log"
  : >"$work/magnus-tls.log"
  env "$@" "$binary" --port "$plain_port" --root "$web_root" \
    "${route_args[@]}" 2>>"$work/magnus-plain.log" &
  plain_pid=$!
  env "$@" "$binary" --port "$tls_port" --root "$web_root" \
    --tls-cert "$work/server.crt" --tls-key "$work/server.key" \
    "${quic_args[@]}" "${route_args[@]}" 2>>"$work/magnus-tls.log" &
  tls_pid=$!
  local attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
    local plain_code tls_code
    plain_code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
      "http://127.0.0.1:$plain_port/hello.txt" || true)
    tls_code=$(curl --insecure --silent --output /dev/null \
      --write-out '%{http_code}' "https://127.0.0.1:$tls_port/hello.txt" \
      || true)
    if [ "$plain_code" = 200 ] && [ "$tls_code" = 200 ]; then
      return 0
    fi
    sleep 1
  done
  echo "magnus did not become ready on $plain_port/$tls_port" >&2
  return 1
}

stop_pair() {
  kill -TERM "$plain_pid" >/dev/null 2>&1 || true
  wait "$plain_pid" 2>/dev/null || true
  plain_pid=
  kill -TERM "$tls_pid" >/dev/null 2>&1 || true
  wait "$tls_pid" 2>/dev/null || true
  tls_pid=
}

# ---- one request, four protocols ------------------------------------
# Each takes a path, an authority ("-" for the default) and an
# X-Forwarded-For value ("-" for none), and prints "<status> <body>" on
# one line. The authority is how assertion 1 is driven; on HTTP/1.1 and
# HTTP/2 curl's own -H 'Host:' override becomes the request's Host /
# :authority respectively, and on HTTP/3 quic-handshake-check reads
# QUIC_AUTHORITY.
reply_h1() {
  local extra=()
  [ "$2" = "-" ] || extra+=(-H "Host: $2")
  [ "$3" = "-" ] || extra+=(-H "X-Forwarded-For: $3")
  curl --silent --http1.1 --write-out '\n%{http_code}' \
    "${extra[@]}" "http://127.0.0.1:$plain_port$1" \
    | tr '\n' ' ' | awk '{ st = $NF; $NF = ""; print st, $0 }'
}

reply_h2c() {
  local extra=()
  [ "$2" = "-" ] || extra+=(-H "Host: $2")
  [ "$3" = "-" ] || extra+=(-H "X-Forwarded-For: $3")
  curl --silent --http2-prior-knowledge --write-out '\n%{http_code}' \
    "${extra[@]}" "http://127.0.0.1:$plain_port$1" \
    | tr '\n' ' ' | awk '{ st = $NF; $NF = ""; print st, $0 }'
}

reply_h2() {
  local extra=()
  [ "$2" = "-" ] || extra+=(-H "Host: $2")
  [ "$3" = "-" ] || extra+=(-H "X-Forwarded-For: $3")
  curl --silent --insecure --http2 --write-out '\n%{http_code}' \
    "${extra[@]}" "https://127.0.0.1:$tls_port$1" \
    | tr '\n' ' ' | awk '{ st = $NF; $NF = ""; print st, $0 }'
}

reply_h3() {
  # argv 4..6 are unrelated knobs this test does not use; argv 7 is the
  # X-Forwarded-For value and argv 8 the Authorization one ("-" = none
  # for both). The authority travels in the environment.
  local authority="$2"
  [ "$authority" = "-" ] && authority=localhost
  QUIC_AUTHORITY="$authority" "$h3_client" 127.0.0.1 "$quic_port" "$1" \
    - - - "$3" - \
    | awk '/^status: /{ status = $2; next } { body = body $0 " " }
           END { print status, body }'
}

expect() {
  local label="$1" fn="$2" path="$3" authority="$4" xff="$5"
  local want="$6" want_body="$7"
  local reply got body
  reply=$("$fn" "$path" "$authority" "$xff")
  got=${reply%% *}
  body=${reply#* }
  test "$got" = "$want" \
    || { echo "$label $path (authority=$authority xff=$xff):" \
              "expected $want, got $got" >&2; exit 1; }
  case "$body" in
    *"$want_body"*) ;;
    *) echo "$label $path: expected body '$want_body', got '$body'" >&2
       exit 1;;
  esac
}

check_protocol() {
  local label="$1" fn="$2"

  # (1) authority: the only difference between these two is the header.
  expect "$label" "$fn" /phase-deny-auth-host/x.txt deny.example - \
    403 forbidden
  expect "$label" "$fn" /phase-deny-auth-host/x.txt allow.example - \
    200 HOST-BODY
  # (6) ...and the denial carried no file body.
  test -z "$(printf '%s' "$("$fn" /phase-deny-auth-host/x.txt deny.example -)" \
    | grep -o HOST-BODY || true)" \
    || { echo "$label denial carried the file body" >&2; exit 1; }

  # (2) effective client address: loopback admits, the forwarded
  # address the trusted proxy declares denies.
  expect "$label" "$fn" /phase-deny-auth-peer/x.txt - - 200 PEER-BODY
  expect "$label" "$fn" /phase-deny-auth-peer/x.txt - 203.0.113.9 \
    403 forbidden

  # (3) matched route identifier: route 0 denies, route 1 admits.
  expect "$label" "$fn" /phase-deny-auth-route/first.txt - - 403 forbidden
  expect "$label" "$fn" /phase-deny-auth-route/second.txt - - \
    200 ROUTE-SECOND-BODY

  # (4) the fail-open detector: every value present -> admitted.
  expect "$label" "$fn" /phase-deny-auth-view/ok.txt - - 200 VIEW-OK-BODY

  # (5) ...and "no configured route" is reported as such, not as route 0.
  expect "$label" "$fn" /phase-deny-auth-view/none.txt - - \
    503 "service unavailable"

  # Ordinary traffic right after a denial is unaffected.
  expect "$label" "$fn" /hello.txt - - 200 'auth view static'
}

# ---- 1) blocking build: the view reaches every protocol --------------
start_pair "$blocking_binary"

# Negotiation preconditions, so a curl that silently downgraded cannot
# make the h2/h2c assertions pass by testing HTTP/1.1 a second time.
test "$(curl --silent --insecure --output /dev/null \
  --write-out '%{http_version}' --http2 \
  "https://127.0.0.1:$tls_port/hello.txt")" = 2
test "$(curl --silent --output /dev/null --write-out '%{http_version}' \
  --http2-prior-knowledge "http://127.0.0.1:$plain_port/hello.txt")" = 2
if http3_enabled; then
  test "$(reply_h3 /hello.txt - - | awk '{ print $1 }')" = 200
fi

check_protocol 'H1' reply_h1
check_protocol 'h2c' reply_h2c
check_protocol 'h2' reply_h2
if http3_enabled; then
  check_protocol 'H3' reply_h3
fi
stop_pair

# ---- 2) shipped build: the new fields change nothing by default ------
# No AUTH hook is registered, so the phase runs zero hooks and admits
# unconditionally whatever the view holds: every path above is served
# exactly as it was before these fields existed.
start_pair "$plain_binary"
for fn in reply_h1 reply_h2c reply_h2 reply_h3; do
  if [[ $fn == *h3 ]] && ! http3_enabled; then continue; fi
  for spec in "/phase-deny-auth-host/x.txt deny.example - HOST-BODY" \
              "/phase-deny-auth-peer/x.txt - 203.0.113.9 PEER-BODY" \
              "/phase-deny-auth-route/first.txt - - ROUTE-FIRST-BODY" \
              "/phase-deny-auth-route/second.txt - - ROUTE-SECOND-BODY" \
              "/phase-deny-auth-view/ok.txt - - VIEW-OK-BODY" \
              "/phase-deny-auth-view/none.txt - - VIEW-NONE-BODY"; do
    # shellcheck disable=SC2086
    set -- $spec
    expect "shipped/$fn" "$fn" "$1" "$2" "$3" 200 "$4"
  done
done
stop_pair

echo "test-auth-view.sh: ok"
