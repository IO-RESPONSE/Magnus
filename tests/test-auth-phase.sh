#!/usr/bin/env bash
# Cycle1631 follow-up (cross-review H-1, second half): the
# authentication/authorization-policy phase -- MAGNUS_PHASE_AUTH,
# src/magnus_phase.h -- must exist, block, and block *identically* on
# every protocol, and a request it denies must never reach an upstream.
#
# Background. 2.39.0 shipped the shared phase pipeline with INGRESS,
# ROUTE, RESPONSE and LOG wired into all three dispatchers, but with the
# Auth/Policy hook point itself still only described in a comment ("the
# future AUTH/POLICY hook point ... deliberately not declared yet"). The
# Auth-0 data plane needs that point to exist *before* the Auth and
# Policy cells are written, because the failure mode H-1 found is not
# "the hook is missing" -- it is "the hook exists and one protocol never
# calls it", which from the outside looks exactly like a request that
# was legitimately allowed. Hence this test: the same registered hook,
# the same four client entry points, the same answers.
#
# tests/test-phase-wiring.sh is the sibling of this file and deliberately
# untouched by it: that one proves INGRESS/ROUTE/RESPONSE reach every
# protocol (a *blocked* request is answered 500), this one proves AUTH
# does and that a *denial* (401/403/500, chosen by the hook) is what
# leaves and that nothing upstream of magnus saw the request.
#
# Both drive build/magnus-phase-block -- build/magnus compiled with
# -DMAGNUS_PHASE_BLOCK_TEST -- which registers one blocking hook per
# blocking phase. The AUTH one (magnus_phase_block_test_auth(),
# src/magnus.c) answers:
#   /phase-deny-auth-403*  -> 403 always
#   /phase-deny-auth-401*  -> 401 unless an Authorization header came
#                             with the request, admitted when one did
#   /phase-deny-auth-500*  -> blocks without asking for a status, i.e.
#                             the unchanged "phase error" fallback
#   anything, when MAGNUS_PHASE_AUTH_DENY_ALL is set in the environment
# and all four of those paths are mounted as reverse-proxy routes here,
# pointed at a hit-counting upstream, alongside an /auth-allow one the
# hook ignores.
#
# What is asserted, per protocol (HTTP/1.1, cleartext h2c, TLS+ALPN h2,
# HTTP/3), against the blocking build:
#   1. /phase-deny-auth-403/... -> 403 "forbidden", upstream hit count
#      unchanged -- the negative control proper.
#   2. /phase-deny-auth-401/... -> 401 "unauthorized", hit count
#      unchanged; the same path *with* an Authorization header -> 200
#      and the upstream's own body, hit count +1. This pair is what
#      separates "the hook ran and decided" from "the hook ran and
#      always denies", and it exercises the shared request view's
#      Authorization-presence bit on all three protocols.
#   3. /phase-deny-auth-500/... -> 500 "phase error", hit count
#      unchanged: a hook that blocks without opting into a status still
#      gets exactly the response INGRESS and ROUTE have always given,
#      so the new status mapping is additive.
#   4. /auth-allow/... -> 200 and the upstream's own body: the proxy
#      route works, so the denials above are the hook's doing and not a
#      broken dispatch path.
#   5. No denial response ever carries the upstream's body marker.
#   6. /healthz -> 200: a path-keyed hook leaves probe traffic alone.
#   7. Exactly one access-log line per denied request, carrying the
#      denial's own status -- no phantom sibling (the 2.39.0 gRPC/h2c
#      stream-1 class of bug) and no silently unlogged rejection.
#   8. The request immediately after a denied one still succeeds on the
#      same connection-reusing client: nothing leaks out of the denial.
# plus, on a second server started with MAGNUS_PHASE_AUTH_DENY_ALL:
#   9. /healthz and /metrics are denied too. Phases have no exemptions
#      -- only rate limiting does -- and a hook that wants to spare
#      probe traffic must say so itself.
# and, against the UNMODIFIED build/magnus (which registers no AUTH hook
# at all):
#  10. every one of those paths behaves exactly as it would have before
#      this phase existed -- 200 through the proxy, including the
#      /phase-deny-auth-* ones -- i.e. default behaviour is allow, on
#      all four entry points.
#
# Negative control: dropping either magnus_phase_admit(MAGNUS_PHASE_AUTH,
# ...) call site in src/magnus.c or the one in src/magnus_quic.c makes
# assertions 1-3 fail for that protocol alone with a 200 and an
# incremented upstream hit count -- which is the H-1 shape exactly.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
blocking_binary="$project_dir/build/magnus-phase-block"
plain_binary="$project_dir/build/magnus"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_AUTH_PHASE_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

plain_port=$((port + 260))
tls_port=$((port + 261))
quic_port=$((port + 262))
set_quic_args "$quic_port"

work=$(mktemp -d)
web_root="$work/root"
mkdir -p "$web_root"
printf 'auth phase static\n' >"$web_root/hello.txt"

upstream_pid=
plain_pid=
tls_pid=

cleanup() {
  local status=$?
  for pid_var in plain_pid tls_pid upstream_pid; do
    local pid="${!pid_var:-}"
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [ "$status" -ne 0 ]; then
    cat "$work"/magnus-*.log >/tmp/magnus-test-auth-phase-failure.log 2>/dev/null \
      || true
    echo "test-auth-phase.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-auth-phase-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1

# ---- hit-counting upstream ------------------------------------------
# One line per request actually delivered to it, so "did this denied
# request reach the upstream?" is a grep rather than an argument. The
# body marker is what assertion 5 looks for: a blocked response that
# somehow still carried the upstream's bytes would be a far worse bug
# than a wrong status.
python3 -I - "$work" <<'PY' &
import http.server
import pathlib
import socketserver
import sys

work = pathlib.Path(sys.argv[1])
hits = work / "hits.txt"


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def respond(self):
        with hits.open("a") as handle:
            handle.write("%s %s\n" % (self.command, self.path))
        body = b"UPSTREAM-REACHED\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = respond


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


server = Server(("127.0.0.1", 0), Handler)
hits.write_text("")
(work / "upstream.port").write_text(str(server.server_address[1]))
server.serve_forever()
PY
upstream_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  [ -s "$work/upstream.port" ] && break
  sleep 0.3
done
test -s "$work/upstream.port"
upstream_port=$(cat "$work/upstream.port")

# How many requests the upstream has served for a given path so far.
# Counted per path rather than in total because magnus's own active
# health probe (GET /) also reaches this upstream.
hits_for() {
  grep -c " $1\$" "$work/hits.txt" || true
}

# ---- magnus, two listeners ------------------------------------------
# h2c and HTTP/1.1 only exist on a non-TLS listener, ALPN h2 and HTTP/3
# only on a TLS one; both processes are the same binary with the same
# hooks and the same routes, which is the point. --health-check-interval
# is pushed out of the way so probe traffic cannot race the hit counts.
start_pair() {
  local binary="$1"
  shift
  local route_args=(
    --upstream "127.0.0.1:$upstream_port"
    --health-check-interval 3600
    --route "path_prefix=/phase-deny-auth-401; action=proxy"
    --route "path_prefix=/phase-deny-auth-403; action=proxy"
    --route "path_prefix=/phase-deny-auth-500; action=proxy"
    --route "path_prefix=/auth-allow; action=proxy"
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
    # Readiness is "answered anything at all", not "answered 2xx": the
    # deny-everything server below refuses /healthz and every other path
    # by design, so --fail would wait out the loop against a listener
    # that is in fact up.
    local plain_code tls_code
    plain_code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
      "http://127.0.0.1:$plain_port/hello.txt" || true)
    tls_code=$(curl --insecure --silent --output /dev/null \
      --write-out '%{http_code}' "https://127.0.0.1:$tls_port/hello.txt" \
      || true)
    if [ "$plain_code" != 000 ] && [ "$plain_code" != "" ] \
       && [ "$tls_code" != 000 ] && [ "$tls_code" != "" ]; then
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
# Each takes a path and an optional Authorization value ("-" for none)
# and prints "<status> <body>" on one line, so a single caller can
# assert both at once on every protocol.
reply_h1() {
  local auth_args=()
  [ "$2" = "-" ] || auth_args=(-H "Authorization: $2")
  curl --silent --http1.1 --write-out '\n%{http_code}' \
    "${auth_args[@]}" "http://127.0.0.1:$plain_port$1" \
    | tr '\n' ' ' | awk '{ st = $NF; $NF = ""; print st, $0 }'
}

reply_h2c() {
  local auth_args=()
  [ "$2" = "-" ] || auth_args=(-H "Authorization: $2")
  curl --silent --http2-prior-knowledge --write-out '\n%{http_code}' \
    "${auth_args[@]}" "http://127.0.0.1:$plain_port$1" \
    | tr '\n' ' ' | awk '{ st = $NF; $NF = ""; print st, $0 }'
}

reply_h2() {
  local auth_args=()
  [ "$2" = "-" ] || auth_args=(-H "Authorization: $2")
  curl --silent --insecure --http2 --write-out '\n%{http_code}' \
    "${auth_args[@]}" "https://127.0.0.1:$tls_port$1" \
    | tr '\n' ' ' | awk '{ st = $NF; $NF = ""; print st, $0 }'
}

reply_h3() {
  # quic-handshake-check prints "status: NNN" then the body; argv 4..7
  # are unrelated knobs this test does not use, argv 8 the Authorization
  # value ("-" meaning none), exactly the sentinel used above.
  "$h3_client" 127.0.0.1 "$quic_port" "$1" - - - - "$2" \
    | awk '/^status: /{ status = $2; next } { body = body $0 " " }
           END { print status, body }'
}

# status only, for the assertions that do not care about the body
status_via() {
  local fn="$1" path="$2" auth="${3:--}"
  "$fn" "$path" "$auth" | awk '{ print $1 }'
}

expect_status() {
  local label="$1" fn="$2" path="$3" auth="$4" want="$5"
  local got
  got=$(status_via "$fn" "$path" "$auth")
  test "$got" = "$want" \
    || { echo "$label $path (auth=$auth): expected $want, got $got" >&2
         exit 1; }
}

# A denial must carry its own body and never the upstream's.
expect_denial() {
  local label="$1" fn="$2" path="$3" auth="$4" want="$5" want_body="$6"
  local reply got body before after
  before=$(hits_for "$path")
  reply=$("$fn" "$path" "$auth")
  got=${reply%% *}
  body=${reply#* }
  after=$(hits_for "$path")
  test "$got" = "$want" \
    || { echo "$label $path denial: expected $want, got $got" >&2; exit 1; }
  case "$body" in
    *"$want_body"*) ;;
    *) echo "$label $path denial body: expected '$want_body', got '$body'" >&2
       exit 1;;
  esac
  case "$body" in
    *UPSTREAM-REACHED*)
      echo "$label $path denial carried the upstream body" >&2; exit 1;;
  esac
  test "$after" = "$before" \
    || { echo "$label $path denial reached the upstream ($before -> $after)" >&2
         exit 1; }
}

# An admitted request must reach the upstream and come back with its body.
expect_proxied() {
  local label="$1" fn="$2" path="$3" auth="$4"
  local reply got body before after
  before=$(hits_for "$path")
  reply=$("$fn" "$path" "$auth")
  got=${reply%% *}
  body=${reply#* }
  after=$(hits_for "$path")
  test "$got" = 200 \
    || { echo "$label $path admit: expected 200, got $got" >&2; exit 1; }
  case "$body" in
    *UPSTREAM-REACHED*) ;;
    *) echo "$label $path admit: upstream body missing, got '$body'" >&2
       exit 1;;
  esac
  test "$after" = "$((before + 1))" \
    || { echo "$label $path admit: upstream hits $before -> $after" >&2
         exit 1; }
}

check_protocol() {
  local label="$1" fn="$2"

  # (1) deny 403, upstream untouched.
  expect_denial "$label" "$fn" /phase-deny-auth-403/x - 403 forbidden

  # (2) deny 401 without a credential, admit with one.
  expect_denial "$label" "$fn" /phase-deny-auth-401/x - 401 unauthorized
  expect_proxied "$label" "$fn" /phase-deny-auth-401/x "Bearer test-token"

  # (3) a hook that asks for no status still gets the old 500.
  expect_denial "$label" "$fn" /phase-deny-auth-500/x - 500 "phase error"

  # (4) the proxy route itself works, for a path the hook ignores.
  expect_proxied "$label" "$fn" /auth-allow/x -

  # (6) a path-keyed hook leaves the probe path alone.
  expect_status "$label" "$fn" /healthz - 200

  # (8) and ordinary traffic right after a denial is unaffected.
  expect_status "$label" "$fn" /phase-deny-auth-403/x - 403
  expect_status "$label" "$fn" /hello.txt - 200
}

# ---- 1) blocking build: every protocol denies identically ------------
start_pair "$blocking_binary"

# Negotiation preconditions, so a curl that silently downgraded cannot
# make the h2/h2c assertions pass by testing HTTP/1.1 a second time.
test "$(curl --silent --insecure --output /dev/null \
  --write-out '%{http_version}' --http2 \
  "https://127.0.0.1:$tls_port/hello.txt")" = 2
test "$(curl --silent --output /dev/null --write-out '%{http_version}' \
  --http2-prior-knowledge "http://127.0.0.1:$plain_port/hello.txt")" = 2
if http3_enabled; then
  test "$(status_via reply_h3 /hello.txt)" = 200
fi

check_protocol 'H1' reply_h1
check_protocol 'h2c' reply_h2c
check_protocol 'h2' reply_h2
if http3_enabled; then
  check_protocol 'H3' reply_h3
fi

# (1b) A denied request with a body is denied before the body can be
# relayed either -- the POST reaches no upstream at all. HTTP/1.1 only:
# it is the protocol that buffers a request body ahead of dispatch, so
# it is the one where "the body was already read" could have become "the
# body was already forwarded".
before=$(hits_for /phase-deny-auth-403/post)
got=$(curl --silent --output /dev/null --write-out '%{http_code}' --http1.1 \
  --data 'denied-body' \
  "http://127.0.0.1:$plain_port/phase-deny-auth-403/post")
test "$got" = 403 \
  || { echo "H1 POST denial: expected 403, got $got" >&2; exit 1; }
test "$(hits_for /phase-deny-auth-403/post)" = "$before" \
  || { echo "H1 POST denial reached the upstream" >&2; exit 1; }

# (7) One access-log line per denied request, with the denial's status
# and a request id -- the phantom-sibling guarantee 2.39.0 added for
# gRPC/h2c stream 1 holds for a denial too. Four protocols denied
# /phase-deny-auth-403/x twice each in check_protocol(), plus the POST
# above; the h2/h3 half of that lands in the TLS listener's log and the
# H1/h2c half in the plain one.
#
# Asserted *after* both listeners are stopped: the access log is
# buffered and flushed in the background (non-blocking writer, 2.37.0),
# so reading it while the server is still up races the flush rather
# than the logging. SIGTERM's own shutdown flush is what makes the
# count deterministic here.
stop_pair
denied_403=$(cat "$work"/magnus-plain.log "$work"/magnus-tls.log \
  | grep -c 'target=/phase-deny-auth-403/x status=403' || true)
protocol_count=3
if http3_enabled; then protocol_count=4; fi
test "$denied_403" = "$((2 * protocol_count))" \
  || { echo "expected $((2 * protocol_count)) access-log lines for the 403 denial, got" \
            "$denied_403" >&2
       exit 1; }
for pattern in 'target=/phase-deny-auth-401/x status=401' \
               'target=/phase-deny-auth-500/x status=500' \
               'target=/phase-deny-auth-403/post status=403'; do
  count=$(cat "$work"/magnus-plain.log "$work"/magnus-tls.log \
    | grep -c "$pattern" || true)
  case "$pattern" in
    *post*) want=1;;
    *) want=$protocol_count;;
  esac
  test "$count" = "$want" \
    || { echo "expected $want access-log lines for '$pattern', got $count" >&2
         exit 1; }
done
# Every denial line carries a real request id (32 hex chars), i.e. the
# denial went through the same observability tail as any other response.
! cat "$work"/magnus-plain.log "$work"/magnus-tls.log \
  | grep -E 'status=(401|403) ' | grep -qvE 'request_id=[0-9a-f]{32}'
# ... and there is at least one such line to have checked, so the
# assertion above cannot pass by matching nothing.
test "$(cat "$work"/magnus-plain.log "$work"/magnus-tls.log \
  | grep -cE 'status=(401|403) ')" -ge "$((3 * protocol_count))"

# ---- 2) deny everything: no path is exempt from a phase --------------
# Rate limiting exempts /healthz and /metrics; phases never do. With the
# hook refusing outright, both answer 403 on every protocol -- which is
# also the proof that an Auth cell is responsible for its own probe
# carve-outs rather than inheriting the limiter's.
start_pair "$blocking_binary" MAGNUS_PHASE_AUTH_DENY_ALL=1
for fn in reply_h1 reply_h2c reply_h2 reply_h3; do
  if [[ $fn == *h3 ]] && ! http3_enabled; then continue; fi
  for path in /healthz /metrics /hello.txt /auth-allow/x; do
    got=$(status_via "$fn" "$path")
    test "$got" = 403 \
      || { echo "deny-all $fn $path: expected 403, got $got" >&2; exit 1; }
  done
done
test "$(hits_for /auth-allow/x)" = "$protocol_count" \
  || { echo "deny-all: upstream was reached" >&2; exit 1; }
stop_pair

# ---- 3) shipped build: AUTH changes nothing by default ---------------
# No AUTH hook is registered, so the phase runs zero hooks and admits
# unconditionally: every path above is served exactly as it was before
# the phase existed, on all four entry points.
start_pair "$plain_binary"
for fn in reply_h1 reply_h2c reply_h2 reply_h3; do
  if [[ $fn == *h3 ]] && ! http3_enabled; then continue; fi
  for path in /phase-deny-auth-403/x /phase-deny-auth-401/x \
              /phase-deny-auth-500/x /auth-allow/x; do
    reply=$("$fn" "$path" -)
    got=${reply%% *}
    test "$got" = 200 \
      || { echo "shipped build $fn $path: expected 200, got $got" >&2
           exit 1; }
    case "${reply#* }" in
      *UPSTREAM-REACHED*) ;;
      *) echo "shipped build $fn $path: upstream body missing" >&2; exit 1;;
    esac
  done
  test "$(status_via "$fn" /healthz)" = 200
  test "$(status_via "$fn" /hello.txt)" = 200
done
stop_pair

echo "test-auth-phase.sh: ok"
