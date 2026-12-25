#!/usr/bin/env bash
# Cycle2031 regression: FastCGI/SCGI/uwsgi (the three "gateway" upstream
# protocols) must agree with every other dispatch path on
#   (a) the magnus_responses_4xx_total / magnus_responses_5xx_total
#       status counters, and
#   (b) HEAD semantics -- no response body on the wire, a Content-Length
#       identical to the GET of the same resource, and a connection that
#       is still usable for the next request afterwards.
#
# Why this exists
# ---------------
# 2.29.0 funnelled all three gateway finish paths through
# magnus_gateway_submit_response() so MAGNUS_PHASE_RESPONSE could gate
# them (tests/test-gateway-phase.sh covers that). Two observability
# items were left open there:
#
#   1. Counter asymmetry on the gateway SUCCESS path. Every other place
#      that finishes a request bumps magnus_responses_4xx/5xx next to
#      magnus_requests_total -- magnus_prepare_response() (static,
#      /healthz, /metrics, 404/405/403/5xx, and every gateway *error*
#      path, which all route through it), magnus_proxy_receive_headers()
#      (HTTP/1.1 reverse proxy), and magnus_record_request_result()
#      (the single h2 and h3 funnels, magnus_h2_record_response() /
#      magnus_quic_record_response()). magnus_gateway_submit_response()
#      bumped only magnus_requests_total, so an application server's own
#      404 or 500 relayed verbatim counted as a request but never landed
#      in a status bucket -- /metrics under-reported exactly the errors
#      an operator watches for, and only for gateway routes.
#
#   2. HEAD was never verified on the gateway paths at all. A CGI-family
#      application server does not generally suppress its own body for a
#      HEAD request (RFC 3875 leaves the body out of the request
#      metadata the script sees, and the stub below, like real-world
#      PHP-FPM/uWSGI apps, answers HEAD with the same bytes it answers
#      GET with) -- it is the *gateway* that must not relay it. Nothing
#      stripped it, so the body went out behind a correct
#      Content-Length: on a keep-alive connection the next request on
#      that same connection then read the leaked body as its own
#      response.
#
# What is asserted
# ----------------
# A) Counter parity, one request at a time, measured as a real /metrics
#    delta, for backend statuses 200, 404 and 500 across every dispatch
#    path that can produce them: static (HTTP/1.1), reverse proxy
#    (HTTP/1.1), reverse proxy over h2c (the h2 funnel), FastCGI, SCGI
#    and uwsgi. Each must bump requests_total by exactly 1 and put the
#    response in exactly the right status bucket (404 -> 4xx+1/5xx+0,
#    500 -> 4xx+0/5xx+1, 200 -> neither).
# B) The access log agrees with the counters: one line per request with
#    the status actually served and a 32-hex request id (not "-"), on
#    every gateway protocol and for every one of the three statuses.
# C) HEAD on each gateway protocol: zero body bytes on the wire, a
#    Content-Length byte-identical to the GET of the same path, and a
#    following GET on the SAME connection that returns its own complete,
#    uncontaminated 200 -- i.e. nothing of the suppressed body was left
#    staged for the next request.
#
# HTTP/3 is deliberately not re-measured here: it shares h2's funnel
# (magnus_record_request_result) and tests/test-core.sh's own
# "H3 parity regression" block already measures its 4xx/5xx counters
# live over QUIC, which would cost this test a second TLS+QUIC harness
# for no additional coverage.
#
# Negative control (pre-fix 2.29.0 tree): A) fails on the first gateway
# 404 (responses_4xx delta 0, expected 1) and C) fails on the first
# gateway HEAD (body bytes on the wire). Static/proxy/h2c assertions and
# B) pass unchanged.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary="$project_dir/build/magnus"
port=${MAGNUS_GATEWAY_OBS_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

srv_port=$((port + 210))
fcgi_port=$((port + 211))
scgi_port=$((port + 212))
uwsgi_port=$((port + 213))
http_port=$((port + 214))

work=$(mktemp -d)
web_root="$work/root"
cgi_root="$work/cgi"
mkdir -p "$web_root" "$cgi_root"
printf 'gateway obs static\n' >"$web_root/hello.txt"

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
    cp "$work/magnus.log" /tmp/magnus-test-gateway-obs-failure.log 2>/dev/null \
      || true
    echo "test-gateway-observability.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-gateway-obs-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# ---- stub application servers ---------------------------------------
# One process, four listeners: FastCGI (record-framed, FCGI_KEEP_CONN
# capable so magnus's pool really reuses the leg), SCGI, uwsgi, and a
# plain HTTP/1.1 origin for the reverse-proxy comparison. All four read
# the requested status out of the path ("/404" / "/500" suffix, default
# 200) and answer with a body whose text names both the protocol and the
# status, so a response can never be mistaken for another one's.
#
# Deliberately, all four answer a HEAD request with exactly the same
# headers AND body bytes they answer GET with. For the HTTP origin that
# is unusual, but harmless: it is the gateway under test that has to
# strip it. The GET/HEAD Content-Length parity assertion in (C) only
# holds because of this -- a stub that suppressed its own body would
# make the test pass for the wrong reason.
python3 -I - "$fcgi_port" "$scgi_port" "$uwsgi_port" "$http_port" \
    "$work/backend.ready" <<'PY' &
import pathlib
import socket
import struct
import sys
import threading

p_fcgi, p_scgi, p_uwsgi, p_http = (int(a) for a in sys.argv[1:5])
ready_file = pathlib.Path(sys.argv[5])

REASON = {200: "OK", 404: "Not Found", 500: "Internal Server Error"}


def status_from(blob):
    if b"/500" in blob:
        return 500
    if b"/404" in blob:
        return 404
    return 200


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
        conn.settimeout(10.0)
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
    while True:
        req_id = 1
        params = b""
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
            payload = b""
            while rem > 0:
                chunk = conn.recv(rem)
                if not chunk:
                    return
                rem -= len(chunk)
                payload += chunk
            if rtype == 4:  # FCGI_PARAMS
                params += payload
            if rtype == 5 and clen == 0:  # FCGI_STDIN EOF
                break
        status = status_from(params)
        body = ("fcgi-body-%d" % status).encode()
        payload = (("Status: %d %s\r\nContent-Type: text/plain\r\n\r\n"
                    % (status, REASON[status])).encode() + body)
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
    status = status_from(buf)
    body = ("scgi-body-%d" % status).encode()
    conn.sendall(("Status: %d %s\r\nContent-Type: text/plain\r\n\r\n"
                  % (status, REASON[status])).encode() + body)


def handle_uwsgi(conn):
    hdr = b""
    while len(hdr) < 4:
        chunk = conn.recv(4 - len(hdr))
        if not chunk:
            break
        hdr += chunk
    vars_blob = b""
    if len(hdr) == 4:
        dlen = struct.unpack("<H", hdr[1:3])[0]
        while len(vars_blob) < dlen:
            chunk = conn.recv(dlen - len(vars_blob))
            if not chunk:
                break
            vars_blob += chunk
    status = status_from(vars_blob)
    body = ("uwsgi-body-%d" % status).encode()
    conn.sendall(("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n\r\n"
                  % (status, REASON[status])).encode() + body)


def handle_http(conn):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return
        buf += chunk
    request_line = buf.split(b"\r\n", 1)[0]
    status = status_from(request_line)
    body = ("http-body-%d" % status).encode()
    conn.sendall(("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n"
                  "Content-Length: %d\r\nConnection: close\r\n\r\n"
                  % (status, REASON[status], len(body))).encode() + body)


listeners = [
    (bind_listener(p_fcgi), handle_fcgi),
    (bind_listener(p_scgi), handle_scgi),
    (bind_listener(p_uwsgi), handle_uwsgi),
    (bind_listener(p_http), handle_http),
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

cat >"$work/gateway-obs.conf" <<EOF
port = $srv_port
root = $web_root
access_log = on
upstream = 127.0.0.1:$http_port:1
fastcgi_upstream = 127.0.0.1:$fcgi_port
fastcgi_root = $cgi_root
scgi_upstream = 127.0.0.1:$scgi_port
scgi_root = $cgi_root
uwsgi_upstream = 127.0.0.1:$uwsgi_port
uwsgi_root = $cgi_root
route = path_prefix=/gw-fcgi; action=fastcgi
route = path_prefix=/gw-scgi; action=scgi
route = path_prefix=/gw-uwsgi; action=uwsgi
route = path_prefix=/px; action=proxy
EOF

: >"$work/magnus.log"
"$binary" --config "$work/gateway-obs.conf" 2>>"$work/magnus.log" &
server_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if curl --fail --silent "http://127.0.0.1:$srv_port/healthz" >/dev/null; then
    break
  fi
  sleep 1
done
curl --fail --silent "http://127.0.0.1:$srv_port/healthz" >/dev/null \
  || { echo "magnus did not become ready on $srv_port" >&2; exit 1; }

# ---- A) counter parity ----------------------------------------------
# metric_of reads one counter out of /metrics. The read is itself a
# request, so it bumps magnus_requests_total by 1 -- which is why the
# requests_total delta below is compared against 1 + 1 (the probe that
# opened the window, plus the measured request) rather than 1. The
# /metrics probe always answers 200, so it never perturbs the 4xx/5xx
# counters the parity check is really about.
# One /metrics fetch per window, all three counters parsed out of that
# single snapshot -- fetching each counter separately would make the
# probes themselves most of the requests_total delta.
snapshot() {
  curl --silent --http1.1 --output "$work/obs-metrics" \
    "http://127.0.0.1:$srv_port/metrics"
}

metric_of() {
  awk -v k="$1" '$1 == k { print $2 }' "$work/obs-metrics"
}

# $1 label, $2 expected status, $3 expected body, $4 curl protocol flag,
# $5 path
check_counters() {
  local label="$1" want_status="$2" want_body="$3" proto_flag="$4" path="$5"
  local before_total before_4xx before_5xx
  local after_total after_4xx after_5xx
  local got_status got_body
  local d_total d_4xx d_5xx want_4xx want_5xx

  snapshot
  before_total=$(metric_of magnus_requests_total)
  before_4xx=$(metric_of magnus_responses_4xx_total)
  before_5xx=$(metric_of magnus_responses_5xx_total)

  # Body to a file, status via --write-out: one request, both values,
  # and no in-band delimiter to disentangle from a body that may itself
  # end in a newline.
  got_status=$(curl --silent "$proto_flag" --output "$work/obs-body" \
    --write-out '%{http_code}' "http://127.0.0.1:$srv_port$path")
  got_body=$(cat "$work/obs-body")

  snapshot
  after_total=$(metric_of magnus_requests_total)
  after_4xx=$(metric_of magnus_responses_4xx_total)
  after_5xx=$(metric_of magnus_responses_5xx_total)

  test "$got_status" = "$want_status" \
    || { echo "$label: expected status $want_status, got $got_status" >&2
         exit 1; }
  if [ -n "$want_body" ]; then
    test "$got_body" = "$want_body" \
      || { echo "$label: expected body '$want_body', got '$got_body'" >&2
           exit 1; }
  fi

  want_4xx=0; want_5xx=0
  [ "$want_status" -ge 400 ] && [ "$want_status" -lt 500 ] && want_4xx=1
  [ "$want_status" -ge 500 ] && want_5xx=1

  d_total=$((after_total - before_total))
  d_4xx=$((after_4xx - before_4xx))
  d_5xx=$((after_5xx - before_5xx))

  # 2 = the /metrics probe that closed the "before" window + the request
  # under test. The probe that opens the "after" window has not been
  # counted yet when it renders its own body.
  test "$d_total" -eq 2 \
    || { echo "$label: magnus_requests_total delta $d_total, expected 2" \
              "(1 probe + 1 request)" >&2; exit 1; }
  test "$d_4xx" -eq "$want_4xx" \
    || { echo "$label: magnus_responses_4xx_total delta $d_4xx, expected" \
              "$want_4xx (status $want_status)" >&2; exit 1; }
  test "$d_5xx" -eq "$want_5xx" \
    || { echo "$label: magnus_responses_5xx_total delta $d_5xx, expected" \
              "$want_5xx (status $want_status)" >&2; exit 1; }
}

h1=--http1.1
h2c=--http2-prior-knowledge

# Reference paths first: if any of these disagree, the "parity" the
# gateway rows are compared against is itself broken and the gateway
# numbers below mean nothing.
check_counters 'static/h1 200' 200 'gateway obs static' "$h1" /hello.txt
check_counters 'static/h1 404' 404 'not found' "$h1" /no-such-file.txt
check_counters 'proxy/h1 200' 200 'http-body-200' "$h1" /px/ok
check_counters 'proxy/h1 404' 404 'http-body-404' "$h1" /px/404
check_counters 'proxy/h1 500' 500 'http-body-500' "$h1" /px/500
check_counters 'static/h2c 404' 404 '' "$h2c" /no-such-file.txt
check_counters 'proxy/h2c 200' 200 'http-body-200' "$h2c" /px/ok
check_counters 'proxy/h2c 404' 404 'http-body-404' "$h2c" /px/404
check_counters 'proxy/h2c 500' 500 'http-body-500' "$h2c" /px/500

# The gateway rows: identical expectations, identical measurement.
for proto in fcgi scgi uwsgi; do
  check_counters "$proto 200" 200 "$proto-body-200" "$h1" "/gw-$proto/ok"
  check_counters "$proto 404" 404 "$proto-body-404" "$h1" "/gw-$proto/404"
  check_counters "$proto 500" 500 "$proto-body-500" "$h1" "/gw-$proto/500"
done

# ---- C) HEAD on the gateway paths -----------------------------------
# Driven over a raw socket rather than curl: what has to be proven is
# that NO body bytes follow the HEAD response head on the wire, and that
# the very next request on the SAME connection reads its own response
# and not leftovers -- neither of which a client that transparently
# hides a short read can show.
head_check() {
  local label="$1" path="$2" want_status="$3" want_body="$4"
  python3 -I - "$srv_port" "$path" "$want_status" "$want_body" "$label" <<'PY'
import socket
import sys

port, path, want_status, want_body, label = sys.argv[1:6]
want_status = int(want_status)
want_body = want_body.encode()


def fail(msg):
    sys.stderr.write("%s: %s\n" % (label, msg))
    raise SystemExit(1)


def read_head(sock, buf):
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            fail("connection closed before response head completed")
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head.decode("latin-1"), rest


def status_of(head):
    return int(head.split("\r\n", 1)[0].split(" ")[1])


def content_length_of(head):
    for line in head.split("\r\n")[1:]:
        if line.lower().startswith("content-length:"):
            return int(line.split(":", 1)[1])
    fail("no Content-Length in response head:\n%s" % head)


sock = socket.create_connection(("127.0.0.1", int(port)), timeout=10)
sock.settimeout(10)

# 1) HEAD, on a keep-alive connection.
sock.sendall(("HEAD %s HTTP/1.1\r\nHost: 127.0.0.1\r\n"
              "Connection: keep-alive\r\n\r\n" % path).encode())
head, rest = read_head(sock, b"")
if status_of(head) != want_status:
    fail("HEAD status %d, expected %d\n%s" % (status_of(head), want_status,
                                              head))
head_cl = content_length_of(head)

# 2) No body may follow. `rest` is whatever already arrived in the same
# read as the head; anything there is a leak outright. Then give the
# server a real chance to send more: a short-timeout recv that must time
# out (nothing more coming) rather than return bytes.
if rest:
    fail("HEAD leaked %d body byte(s) after the head: %r"
         % (len(rest), rest[:64]))
sock.settimeout(0.75)
try:
    extra = sock.recv(4096)
except socket.timeout:
    extra = b""
sock.settimeout(10)
if extra:
    fail("HEAD leaked %d body byte(s) after the head: %r"
         % (len(extra), extra[:64]))

# 3) The next request on the SAME connection must be clean: its own
# complete response, nothing inherited from the suppressed body.
sock.sendall(("GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\n"
              "Connection: close\r\n\r\n" % path).encode())
head2, body = read_head(sock, b"")
if status_of(head2) != want_status:
    fail("GET after HEAD: status %d, expected %d (connection contaminated)\n%s"
         % (status_of(head2), want_status, head2))
get_cl = content_length_of(head2)
while len(body) < get_cl:
    chunk = sock.recv(4096)
    if not chunk:
        break
    body += chunk
sock.close()

# 4) HEAD's Content-Length must be the GET's.
if head_cl != get_cl:
    fail("HEAD Content-Length %d != GET Content-Length %d" % (head_cl, get_cl))
if body != want_body:
    fail("GET after HEAD body %r, expected %r" % (body, want_body))
PY
}

for proto in fcgi scgi uwsgi; do
  head_check "$proto HEAD 200" "/gw-$proto/ok" 200 "$proto-body-200"
  head_check "$proto HEAD 404" "/gw-$proto/404" 404 "$proto-body-404"
  head_check "$proto HEAD 500" "/gw-$proto/500" 500 "$proto-body-500"
done

# Static HEAD is the reference shape the three above have to match.
head_check 'static HEAD 200' /hello.txt 200 $'gateway obs static\n'

# ---- B) access log agrees with the wire -----------------------------
# Buffered in-process and flushed on SIGTERM, so it is only complete
# once the server is down.
kill -TERM "$server_pid" >/dev/null 2>&1 || true
wait "$server_pid" 2>/dev/null || true
server_pid=

for proto in fcgi scgi uwsgi; do
  # One GET (counter check) + one HEAD + one GET (HEAD reuse check) per
  # status, each logged once, with this protocol's own dispatch-path log
  # fields -- so method/target are the request's and the request id is a
  # real 32-hex token rather than "-".
  for status in 200 404 500; do
    case $status in
      200) target="/gw-$proto/ok";;
      *) target="/gw-$proto/$status";;
    esac
    get_re="^access request_id=[0-9a-f]{32} method=GET target=$target"
    head_re="^access request_id=[0-9a-f]{32} method=HEAD target=$target"
    got=$(grep -cE "$get_re status=$status " "$work/magnus.log" || true)
    test "$got" -eq 2 \
      || { echo "$proto $status: expected 2 GET access-log lines, got $got" >&2
           exit 1; }
    got=$(grep -cE "$head_re status=$status " "$work/magnus.log" || true)
    test "$got" -eq 1 \
      || { echo "$proto $status: expected 1 HEAD access-log line, got $got" >&2
           exit 1; }
    # No line for this target carries any other status.
    got=$(grep -cE "target=$target status=" "$work/magnus.log" || true)
    test "$got" -eq 3 \
      || { echo "$proto $status: expected 3 access-log lines for $target," \
                "got $got" >&2; exit 1; }
  done
done

kill -TERM "$backend_pid" >/dev/null 2>&1 || true
wait "$backend_pid" 2>/dev/null || true
backend_pid=

echo 'test-gateway-observability: ok'
