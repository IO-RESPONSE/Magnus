#!/usr/bin/env bash
# Cycle1831 regression: MAGNUS_PHASE_RESPONSE must gate the FastCGI,
# SCGI and uwsgi response paths, not just static/proxy/cache ones.
#
# 2.28.0 promoted RESPONSE to a blocking gate on every protocol, but
# explicitly left these three ungated ("FastCGI/SCGI/uwsgi finish paths
# are not yet gated", CHANGELOG 2.28.0): each of magnus_fastcgi_finish(),
# magnus_scgi_finish() and magnus_uwsgi_finish() built and installed its
# own response head, so there was no single pre-submit point a hook could
# be run at -- the same shape of problem h2/h3 had before
# magnus_h2_submit_response()/magnus_quic_submit_response() existed.
# Cycle1831 funnels all three through magnus_gateway_submit_response()
# and runs the gate there, exactly once per request, before the
# translated head is installed for magnus_handle_write()'s own drain.
#
# Only the *success* path was ever the gap: every gateway error path
# (502 bad gateway, 504 gateway timeout, malformed-response decode
# failures) already answers through magnus_prepare_response(), which has
# run the gate since 2.28.0. This test therefore targets the 200 path on
# all three protocols, with real stub application servers.
#
# What is asserted, per gateway protocol (FastCGI, SCGI, uwsgi), against
# build/magnus-phase-block (build/magnus plus the test-only blocking
# hooks, RESPONSE keyed on the path prefix "/phase-block-response"):
#   1. a matched gateway route whose path the RESPONSE hook blocks
#      answers 500 "phase error" ...
#   2. ... and the upstream's own body never appears in it (the blocked
#      head must not be framed with the response it replaced);
#   3. a matched gateway route the hook does NOT block still answers 200
#      with the application's own body (so the 500s above are the hook's
#      doing, not a broken gateway path);
#   4. the request immediately after a blocked one succeeds -- no
#      upstream connection, pooled FastCGI leg, or staged response body
#      leaks from the blocked request into the next one;
#   5. the access log carries exactly one status=500 line for the blocked
#      target and status=200 for the unblocked one.
# and, against the UNMODIFIED build/magnus, that the very same blocked
# paths answer 200 with the application's body -- i.e. a shipped build,
# which registers no RESPONSE hook, is unaffected.
#
# Negative control: on pre-cycle1831 code assertions 1/2/5 fail (the
# blocked path answers 200 and serves the upstream body, since the finish
# paths never ran the hook) while everything else passes.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
blocking_binary="$project_dir/build/magnus-phase-block"
plain_binary="$project_dir/build/magnus"
port=${MAGNUS_GATEWAY_PHASE_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

srv_port=$((port + 190))
fcgi_port=$((port + 191))
scgi_port=$((port + 192))
uwsgi_port=$((port + 193))

work=$(mktemp -d)
web_root="$work/root"
cgi_root="$work/cgi"
mkdir -p "$web_root" "$cgi_root"
printf 'gateway phase static\n' >"$web_root/hello.txt"

server_pid=
backend_pid=

cleanup() {
  local status=$?
  for pid_var in server_pid backend_pid; do
    local pid="${!pid_var:-}"
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [ "$status" -ne 0 ]; then
    cp "$work/magnus.log" /tmp/magnus-test-gateway-phase-failure.log 2>/dev/null \
      || true
    echo "test-gateway-phase.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-gateway-phase-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# ---- stub application servers ---------------------------------------
# One process, three listeners: a FastCGI responder (record-framed, and
# deliberately FCGI_KEEP_CONN-capable so magnus's own connection pool
# really does reuse the leg across requests -- that is what makes
# assertion 4 meaningful for FastCGI), an SCGI one and a uwsgi one. The
# bodies are distinct per protocol so a response can never be mistaken
# for another protocol's.
python3 -I - "$fcgi_port" "$scgi_port" "$uwsgi_port" "$work/backend.ready" \
    <<'PY' &
import pathlib
import socket
import struct
import sys
import threading

p_fcgi, p_scgi, p_uwsgi = (int(a) for a in sys.argv[1:4])
ready_file = pathlib.Path(sys.argv[4])


def bind_listener(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    return srv


def serve(srv, handler):
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=run_one, args=(conn, handler),
                         daemon=True).start()


def run_one(conn, handler):
    try:
        conn.settimeout(5.0)
        handler(conn)
    except Exception:
        pass
    finally:
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        conn.close()


def fcgi_record(rtype, req_id, payload):
    return struct.pack("!BBHHBB", 1, rtype, req_id, len(payload), 0, 0) + payload


def handle_fcgi(conn):
    # Loops rather than answering once: magnus always asks for
    # FCGI_KEEP_CONN and checks a cleanly finished leg into its pool, so
    # a stub that hung up after one request would never exercise reuse.
    while True:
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
        payload = (b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                   b"fcgi-phase-body")
        end_body = struct.pack("!IBBBB", 0, 0, 0, 0, 0)
        conn.sendall(fcgi_record(6, req_id, payload)
                     + fcgi_record(6, req_id, b"")
                     + fcgi_record(3, req_id, end_body))


def handle_scgi(conn):
    buf = b""
    while b":" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    if b":" not in buf:
        return
    n = int(buf.split(b":", 1)[0])
    need = len(buf.split(b":", 1)[0]) + 1 + n + 1
    while len(buf) < need:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    conn.sendall(b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                 b"scgi-phase-body")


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
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                 b"uwsgi-phase-body")


listeners = [
    (bind_listener(p_fcgi), handle_fcgi),
    (bind_listener(p_scgi), handle_scgi),
    (bind_listener(p_uwsgi), handle_uwsgi),
]
ready_file.write_text("ready\n")
threads = [threading.Thread(target=serve, args=(s, fn), daemon=True)
           for s, fn in listeners]
for t in threads:
    t.start()
for t in threads:
    t.join()
PY
backend_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  [ -f "$work/backend.ready" ] && break
  sleep 0.2
done
test -f "$work/backend.ready"

# Blocked and unblocked route pairs for each gateway protocol. The
# blocked ones start with "/phase-block-response" purely because that is
# the prefix the test-only RESPONSE hook matches on -- the route action
# is what decides which dispatch path answers them.
cat >"$work/gateway-phase.conf" <<EOF
port = $srv_port
root = $web_root
access_log = on
fastcgi_upstream = 127.0.0.1:$fcgi_port
fastcgi_root = $cgi_root
scgi_upstream = 127.0.0.1:$scgi_port
scgi_root = $cgi_root
uwsgi_upstream = 127.0.0.1:$uwsgi_port
uwsgi_root = $cgi_root
route = path_prefix=/phase-block-response-fcgi; action=fastcgi
route = path_prefix=/phase-block-response-scgi; action=scgi
route = path_prefix=/phase-block-response-uwsgi; action=uwsgi
route = path_prefix=/gw-fcgi; action=fastcgi
route = path_prefix=/gw-scgi; action=scgi
route = path_prefix=/gw-uwsgi; action=uwsgi
EOF

start_magnus() {
  local binary="$1"
  : >"$work/magnus.log"
  "$binary" --config "$work/gateway-phase.conf" 2>>"$work/magnus.log" &
  server_pid=$!
  local attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if curl --fail --silent "http://127.0.0.1:$srv_port/healthz" >/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "magnus did not become ready on $srv_port" >&2
  return 1
}

stop_magnus() {
  kill -TERM "$server_pid" >/dev/null 2>&1 || true
  wait "$server_pid" 2>/dev/null || true
  server_pid=
}

status_of() {
  curl --silent --output /dev/null --write-out '%{http_code}' \
    --http1.1 "http://127.0.0.1:$srv_port$1"
}

body_of() {
  curl --silent --http1.1 "http://127.0.0.1:$srv_port$1"
}

# ---- 1) blocking build: every gateway protocol must block ------------
start_magnus "$blocking_binary"

check_gateway() {
  local label="$1" blocked_path="$2" open_path="$3" upstream_body="$4"
  local got body

  # (3) the unblocked route of the same protocol works at all.
  body=$(body_of "$open_path")
  test "$body" = "$upstream_body" \
    || { echo "$label unblocked route: expected '$upstream_body', got '$body'" >&2
         exit 1; }

  # (1) the blocked route answers 500 ...
  got=$(status_of "$blocked_path")
  test "$got" = 500 \
    || { echo "$label RESPONSE block: expected 500, got $got" >&2; exit 1; }

  # (2) ... and never carries the application's own body.
  body=$(body_of "$blocked_path")
  case "$body" in
    *"$upstream_body"*)
      echo "$label blocked response leaked the upstream body: '$body'" >&2
      exit 1;;
  esac
  printf '%s' "$body" | grep -q 'phase error' \
    || { echo "$label blocked response body: expected 'phase error', got" \
              "'$body'" >&2
         exit 1; }

  # (4) the request right after a block is unaffected -- for FastCGI this
  # is specifically the pooled upstream leg being reused after the
  # blocked request gave it back.
  body=$(body_of "$open_path")
  test "$body" = "$upstream_body" \
    || { echo "$label request after a block: expected '$upstream_body'," \
              "got '$body'" >&2
         exit 1; }
  got=$(status_of "$open_path")
  test "$got" = 200 \
    || { echo "$label status after a block: expected 200, got $got" >&2
         exit 1; }
}

check_gateway 'FastCGI' /phase-block-response-fcgi/app /gw-fcgi/app \
  fcgi-phase-body
check_gateway 'SCGI' /phase-block-response-scgi/app /gw-scgi/app \
  scgi-phase-body
check_gateway 'uwsgi' /phase-block-response-uwsgi/app /gw-uwsgi/app \
  uwsgi-phase-body

# Ordinary non-gateway dispatch on the same build is untouched.
test "$(status_of /healthz)" = 200
test "$(status_of /hello.txt)" = 200

# The access log is buffered in-process and flushed on SIGTERM, so it is
# only complete once the server is down.
stop_magnus

# (5) the access log agrees with the wire: the blocked targets are logged
# 500 (two requests each above: one status probe, one body probe), never
# 200, and the unblocked ones 200 (three requests each above) -- with the
# gateway dispatch path's own log fields, so method/target really are the
# request's and not "-".
for proto in fcgi scgi uwsgi; do
  blocked_re="^access request_id=[0-9a-f]{32} method=GET"
  blocked_re="$blocked_re target=/phase-block-response-$proto/app"
  open_re="^access request_id=[0-9a-f]{32} method=GET target=/gw-$proto/app"
  test "$(grep -cE "$blocked_re status=500 " "$work/magnus.log")" -eq 2
  test "$(grep -cE "$blocked_re status=200 " "$work/magnus.log")" -eq 0
  test "$(grep -cE "$open_re status=200 " "$work/magnus.log")" -eq 3
done

# ---- 2) shipped build: unchanged behaviour ---------------------------
# No RESPONSE hook is registered in a shipped build, so the very paths
# that 500 above must serve the application's body normally -- which is
# what proves those 500s came from the hook and not from the path.
start_magnus "$plain_binary"
test "$(body_of /phase-block-response-fcgi/app)" = fcgi-phase-body
test "$(body_of /phase-block-response-scgi/app)" = scgi-phase-body
test "$(body_of /phase-block-response-uwsgi/app)" = uwsgi-phase-body
test "$(body_of /gw-fcgi/app)" = fcgi-phase-body
test "$(body_of /gw-scgi/app)" = scgi-phase-body
test "$(body_of /gw-uwsgi/app)" = uwsgi-phase-body
test "$(status_of /hello.txt)" = 200
stop_magnus

kill -TERM "$backend_pid" >/dev/null 2>&1 || true
wait "$backend_pid" 2>/dev/null || true
backend_pid=

# ---- 3) gateway _fail() error paths: RESPONSE & LOG hooks see real
# method/target/status (matching magnus_proxy_fail()) ------------------
# With the backend stopped above, every FastCGI/SCGI/uwsgi route hits
# magnus_{fastcgi,scgi,uwsgi}_fail() (502). Previously request.method
# and request.path were left empty ("") and MAGNUS_PHASE_LOG never ran,
# so path-keyed RESPONSE hooks were bypassed on 502/504 and LOG hooks
# saw nothing.
MAGNUS_PHASE_LOG_TRACE=1 start_magnus "$blocking_binary"

raw_probe_gw() {
  python3 -I - "$srv_port" "$1" "$2" <<'PY'
import socket, sys
port, method, path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
buf = b""
while True:
    d = s.recv(65536)
    if not d:
        break
    buf += d
s.close()
head, _, body = buf.partition(b"\r\n\r\n")
st = head.split(b"\r\n", 1)[0].split(b" ")[1].decode()
print(f"{st} {len(body)} {body.decode('latin1').strip()}")
PY
}

for proto in fcgi scgi uwsgi; do
  got_get=$(raw_probe_gw GET "/phase-block-response-$proto/fail")
  test "$got_get" = "500 12 phase error" \
    || { echo "$proto _fail() RESPONSE block GET: got '$got_get'" >&2; exit 1; }
  got_head=$(raw_probe_gw HEAD "/phase-block-response-$proto/fail")
  test "$got_head" = "500 0 " \
    || { echo "$proto _fail() RESPONSE block HEAD: got '$got_head'" >&2; exit 1; }

  open_get=$(raw_probe_gw GET "/gw-$proto/fail")
  test "$open_get" = "502 12 bad gateway" \
    || { echo "$proto _fail() unblocked GET: got '$open_get'" >&2; exit 1; }
  open_head=$(raw_probe_gw HEAD "/gw-$proto/fail")
  test "$open_head" = "502 0 " \
    || { echo "$proto _fail() unblocked HEAD: got '$open_head'" >&2; exit 1; }
done

stop_magnus

# Both access log and MAGNUS_PHASE_LOG hook (phase-log ...) must record
# the real method, target, and final status (500 when RESPONSE blocked
# the 502; 502 when unblocked) for all three gateway protocols.
for proto in fcgi scgi uwsgi; do
  for m in GET HEAD; do
    test "$(grep -cE "^access request_id=[0-9a-f]{32} method=$m target=/phase-block-response-$proto/fail status=500 " "$work/magnus.log")" -eq 1
    test "$(grep -cE "^access request_id=[0-9a-f]{32} method=$m target=/gw-$proto/fail status=502 " "$work/magnus.log")" -eq 1
    test "$(grep -cE "^phase-log method=$m path=/phase-block-response-$proto/fail status=500 request_id=[0-9a-f]{32}$" "$work/magnus.log")" -eq 1
    test "$(grep -cE "^phase-log method=$m path=/gw-$proto/fail status=502 request_id=[0-9a-f]{32}$" "$work/magnus.log")" -eq 1
  done
done
! grep -E '^phase-log method=( |-|$).*path=( |-|$)' "$work/magnus.log"

echo 'test-gateway-phase: ok'
