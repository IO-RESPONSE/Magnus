#!/usr/bin/env bash
# Cycle0031 regression: a response to HEAD must never carry content.
#
# RFC 9110 9.3.2 -- "the server MUST NOT send content in the response"
# to a HEAD request -- holds for *every* status a response can carry,
# not just the successful ones, and for every dispatch path magnus has.
# Cycle2031 closed the FastCGI/SCGI/uwsgi *success* path (the
# application server's own body, withheld in the drain so the declared
# Content-Length still matches the same resource's GET). Three paths
# were still emitting content behind a HEAD after that, all of them
# synthesized by magnus itself rather than relayed:
#
#   1. the gateway MAGNUS_PHASE_RESPONSE block -- 500 "phase error\n",
#      because magnus_gateway_submit_response() passed a hardcoded
#      `false` for head_only to magnus_prepare_response() a dozen lines
#      above its own correct HEAD handling for the admitted path;
#   2. the gateway give-up paths -- 502 "bad gateway\n" / 504 "gateway
#      timeout\n" from magnus_fastcgi_fail()/magnus_scgi_fail()/
#      magnus_uwsgi_fail(), which passed the same hardcoded `false`
#      even though magnus_proxy_fail() has always derived head_only
#      from its own recorded log method;
#   3. (latent, unreachable today) the reverse-proxy cache serve paths
#      on all three protocols, which had no head_only handling at all.
#      Both call sites of each gate the cache on `method == "GET"`, so
#      no HEAD ever reaches a cached response -- assertion group D
#      below pins that gate, because it is the only thing that makes
#      the latent case unreachable.
#
# What is asserted (every "body" count below is raw bytes on the wire
# after the header terminator, not curl's idea of a body):
#   A. gateway RESPONSE block, HEAD, all three protocols: 500, zero body
#      bytes, and Content-Length still declared (12) -- the blocked GET
#      on the same path still carries its 12-byte "phase error" body, so
#      the difference really is the method and not a lost response.
#   B. gateway success, HEAD, all three protocols: 200, zero body bytes,
#      Content-Length equal to the same path's GET body length; and a
#      HEAD followed by a GET on one keep-alive connection answers two
#      responses, in order -- the desynchronization cycle2031 fixed.
#   C. gateway give-up (502, upstream port with nothing listening),
#      HEAD, all three protocols: 502, zero body bytes; the GET on the
#      same path still carries "bad gateway\n".
#   D. reverse-proxy cache route: a GET primes the entry (X-Cache: HIT
#      on the second one) and a HEAD on the same target carries zero
#      body bytes and NO X-Cache at all -- the GET-only cache gate -- on
#      HTTP/1.1, HTTP/2 and HTTP/3 alike. A future HEAD cache lookup
#      must flip the X-Cache assertion here, and must keep the
#      zero-body one; see the head_only handling in
#      magnus_serve_cached_response(), magnus_h2_submit_cached_response()
#      and magnus_quic_submit_cached_response().
#   E. reverse-proxy give-up (502), HEAD: zero body bytes -- the path
#      that was already correct, pinned so the gateway fix above cannot
#      drift away from it.
#
# Negative control: on 2.31.0 as shipped, A fails on all three gateway
# protocols (500 arrives with "phase error\n" attached) and C fails on
# all three (502 arrives with "bad gateway\n" attached); B, D and E
# pass unchanged.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
blocking_binary="$project_dir/build/magnus-phase-block"
plain_binary="$project_dir/build/magnus"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_HEAD_BODY_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

srv_port=$((port + 210))
fcgi_port=$((port + 211))
scgi_port=$((port + 212))
uwsgi_port=$((port + 213))
origin_port=$((port + 214))
dead_port=$((port + 215))
tls_port=$((port + 216))
quic_udp_port=$((port + 217))

work=$(mktemp -d)
web_root="$work/root"
cgi_root="$work/cgi"
mkdir -p "$web_root" "$cgi_root"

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
    cp "$work/magnus.log" /tmp/magnus-test-head-body-failure.log 2>/dev/null || true
    echo "test-head-body.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-head-body-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# ---- the wire probe --------------------------------------------------
# curl cannot answer "how many body bytes actually arrived behind this
# HEAD": it knows a HEAD has no body and stops reading. So every
# assertion below goes through a raw socket instead and reports, on one
# line, "<status> <declared-content-length> <actual-body-bytes>" -- with
# the actual count taken as everything after the first CRLFCRLF, which
# is exactly the thing RFC 9110 9.3.2 forbids being non-empty.
cat >"$work/probe.py" <<'PY'
import os
import socket
import ssl
import sys

host, port, method, path = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
extra_method = sys.argv[5] if len(sys.argv) > 5 else None
# PROBE_TLS: same probe over TLS, ALPN pinned to http/1.1 so the server
# does not offer h2 instead. PROBE_HEADER: also report that response
# header's value (or "-" when absent), for assertions like "a HEAD on a
# cache route carries no X-Cache at all".
use_tls = os.environ.get("PROBE_TLS") == "1"
report_header = os.environ.get("PROBE_HEADER", "").lower().encode()

def request_bytes(m, p, close):
    return (f"{m} {p} HTTP/1.1\r\nHost: localhost\r\n"
            f"Connection: {'close' if close else 'keep-alive'}\r\n\r\n").encode()


def parse_head(head):
    lines = head.split(b"\r\n")
    status = lines[0].split(b" ")[1].decode()
    declared = "-"
    extra = "-"
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        name = name.strip().lower()
        if name == b"content-length":
            declared = value.strip().decode()
        if report_header and name == report_header:
            extra = value.strip().decode()
    return status, declared, extra


def suffix(extra):
    return f" {extra}" if report_header else ""


def drain(sock, buf):
    while True:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
    return buf


s = socket.create_connection((host, port), timeout=10)
if use_tls:
    # TLS verification ON by default (see MAGNUS_TEST_CA_FILE /
    # MAGNUS_TEST_INSECURE=1 explicit-exception convention).
    context = (ssl._create_unverified_context()
           if __import__('os').environ.get('MAGNUS_TEST_INSECURE') == '1'
           else ssl.create_default_context(
               cafile=__import__('os').environ.get('MAGNUS_TEST_CA_FILE') or None))
    context.set_alpn_protocols(["http/1.1"])
    s = context.wrap_socket(s, server_hostname="localhost")
s.settimeout(10)

if extra_method is None:
    s.sendall(request_bytes(method, path, True))
    buf = drain(s, b"")
    s.close()
    head, _, rest = buf.partition(b"\r\n\r\n")
    status, declared, extra = parse_head(head)
    print(f"{status} {declared} {len(rest)}" + suffix(extra))
else:
    # The keep-alive desynchronization check, done the way a real client
    # does it: first request, read its response to completion, THEN the
    # second request on the same connection. (Not pipelined -- magnus
    # answers one request per read cycle, so two requests written back
    # to back is a different, unsupported shape and would prove nothing
    # about HEAD framing.) If the first response leaks a body behind a
    # HEAD, those bytes are still queued here and get read as the start
    # of the second response.
    s.sendall(request_bytes(method, path, False))
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    status, declared, extra = parse_head(head)
    # Anything beyond the header terminator is content magnus must not
    # have sent; give it a moment to show up rather than racing it.
    s.settimeout(0.5)
    rest = drain(s, rest)
    s.settimeout(10)
    s.sendall(request_bytes(extra_method, path, True))
    second = drain(s, b"")
    s.close()
    second_head, _, second_rest = second.partition(b"\r\n\r\n")
    if second.startswith(b"HTTP/1.1 "):
        second_status, _, _ = parse_head(second_head)
    else:
        second_status = "MISSING"
    print(f"{status} {declared} {len(rest)} {second_status} {len(second_rest)}")
PY

probe() { python3 -I "$work/probe.py" 127.0.0.1 "$1" "$2" "$3" ${4:+"$4"}; }
probe_tls() { PROBE_TLS=1 probe "$@"; }

expect() {
  local label="$1" got="$2" want="$3"
  test "$got" = "$want" \
    || { echo "$label: expected '$want', got '$got'" >&2; exit 1; }
}

# ---- stub application servers ---------------------------------------
# The three gateway protocols (same stubs test-gateway-phase.sh uses)
# plus a plain HTTP/1.1 origin for the reverse-proxy and cache routes.
# Every body is distinct per protocol so one can never be mistaken for
# another's, and each is a different length so an assertion on
# Content-Length is really an assertion about that protocol's own
# response.
python3 -I - "$fcgi_port" "$scgi_port" "$uwsgi_port" "$origin_port" \
    "$work/backend.ready" <<'PY' &
import pathlib
import socket
import struct
import sys
import threading

p_fcgi, p_scgi, p_uwsgi, p_origin = (int(a) for a in sys.argv[1:5])
ready_file = pathlib.Path(sys.argv[5])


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
        # Deliberately NOT suppressed for HEAD: a CGI-family application
        # server is given REQUEST_METHOD and nothing obliging it to act
        # on it (RFC 3875), so the gateway is what must withhold this.
        payload = (b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                   b"fcgi-head-body-0123456789")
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
                 b"scgi-head-body-01234567")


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
                 b"uwsgi-head-body-0123456789012")


def handle_origin(conn):
    # One request per connection, answered with a cacheable body. Like
    # the gateway stubs, it answers a HEAD with content too -- magnus is
    # what must withhold it.
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    body = b"origin-head-body-0123456789"
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                 b"Cache-Control: max-age=60\r\nContent-Length: "
                 + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n"
                 + body)


listeners = [
    (bind_listener(p_fcgi), handle_fcgi),
    (bind_listener(p_scgi), handle_scgi),
    (bind_listener(p_uwsgi), handle_uwsgi),
    (bind_listener(p_origin), handle_origin),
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

start_magnus() {
  local binary="$1" conf="$2" ready_port="$3" scheme="${4:-http}"
  : >"$work/magnus.log"
  "$binary" --config "$conf" 2>>"$work/magnus.log" &
  server_pid=$!
  local attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if curl -k --fail --silent \
        "$scheme://127.0.0.1:$ready_port/healthz" >/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "magnus did not become ready on $ready_port" >&2
  return 1
}

stop_magnus() {
  kill -TERM "$server_pid" >/dev/null 2>&1 || true
  wait "$server_pid" 2>/dev/null || true
  server_pid=
}

# ---- A + B: gateway block and gateway success ------------------------
# "/phase-block-response" is the prefix build/magnus-phase-block's
# test-only RESPONSE hook matches on; the route action decides which
# dispatch path answers.
cat >"$work/head-gateway.conf" <<EOF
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

start_magnus "$blocking_binary" "$work/head-gateway.conf" "$srv_port"

# A) The blocked GET proves the hook fires and what its body is; the
# blocked HEAD must declare the same Content-Length and send none of it.
for proto in fcgi scgi uwsgi; do
  expect "A/$proto blocked GET" \
    "$(probe "$srv_port" GET "/phase-block-response-$proto/app")" \
    "500 12 12"
  expect "A/$proto blocked HEAD" \
    "$(probe "$srv_port" HEAD "/phase-block-response-$proto/app")" \
    "500 12 0"
done

# B) The admitted path: the application server's own body on a GET, its
# length still declared on the HEAD, none of its bytes sent.
expect 'B/fcgi GET'  "$(probe "$srv_port" GET  /gw-fcgi/app)"  "200 25 25"
expect 'B/fcgi HEAD' "$(probe "$srv_port" HEAD /gw-fcgi/app)"  "200 25 0"
expect 'B/scgi GET'  "$(probe "$srv_port" GET  /gw-scgi/app)"  "200 23 23"
expect 'B/scgi HEAD' "$(probe "$srv_port" HEAD /gw-scgi/app)"  "200 23 0"
expect 'B/uwsgi GET'  "$(probe "$srv_port" GET  /gw-uwsgi/app)" "200 29 29"
expect 'B/uwsgi HEAD' "$(probe "$srv_port" HEAD /gw-uwsgi/app)" "200 29 0"

# B) ... and no keep-alive desynchronization: a HEAD, read to
# completion, then a GET on the same connection answers a real 200 with
# its own body -- not the HEAD's withheld bytes misread as a status line.
for proto in fcgi scgi uwsgi; do
  case "$proto" in
    fcgi) want='200 25 0 200 25';;
    scgi) want='200 23 0 200 23';;
    uwsgi) want='200 29 0 200 29';;
  esac
  expect "B/$proto HEAD then GET, one connection" \
    "$(probe "$srv_port" HEAD "/gw-$proto/app" GET)" "$want"
done

stop_magnus

# ---- C: gateway give-up (502) ----------------------------------------
# Nothing is listening on $dead_port, so every gateway route fails its
# connect and lands on this protocol's own magnus_*_fail().
cat >"$work/head-gateway-down.conf" <<EOF
port = $srv_port
root = $web_root
access_log = on
fastcgi_upstream = 127.0.0.1:$dead_port
fastcgi_root = $cgi_root
scgi_upstream = 127.0.0.1:$dead_port
scgi_root = $cgi_root
uwsgi_upstream = 127.0.0.1:$dead_port
uwsgi_root = $cgi_root
route = path_prefix=/gw-fcgi; action=fastcgi
route = path_prefix=/gw-scgi; action=scgi
route = path_prefix=/gw-uwsgi; action=uwsgi
EOF

start_magnus "$plain_binary" "$work/head-gateway-down.conf" "$srv_port"
for proto in fcgi scgi uwsgi; do
  expect "C/$proto 502 GET" "$(probe "$srv_port" GET "/gw-$proto/app")" \
    "502 12 12"
  expect "C/$proto 502 HEAD" "$(probe "$srv_port" HEAD "/gw-$proto/app")" \
    "502 12 0"
done
stop_magnus

# ---- D + E: reverse proxy and its cache ------------------------------
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -days 1 -subj '/CN=localhost' \
  -keyout "$work/head.key" -out "$work/head.crt" 2>>"$work/magnus.log"

# --health-check-interval pushed out past this test's runtime, the same
# reason test-core.sh's own cache blocks do it: an unthrottled default
# would issue its own upstream requests and perturb the entry.
cat >"$work/head-proxy.conf" <<EOF
port = $tls_port
root = $web_root
access_log = on
tls_cert = $work/head.crt
tls_key = $work/head.key
$(quic_config "$quic_udp_port")
upstream = 127.0.0.1:$origin_port
health_check_interval_seconds = 3600
route = path_prefix=/cached; action=proxy; cache=on
EOF

start_magnus "$plain_binary" "$work/head-proxy.conf" "$tls_port" https

# Two GETs: the first stores the entry, the second is served from it.
# Only then is a cache HIT actually on the table for the HEAD that
# follows. The 4th field of each line below is X-Cache's own value
# ("-" when the response carried no such header), via PROBE_HEADER.
export PROBE_HEADER=x-cache
expect 'D/h1 first GET (store)' \
  "$(probe_tls "$tls_port" GET /cached/doc)" "200 27 27 -"
expect 'D/h1 second GET (hit)' \
  "$(probe_tls "$tls_port" GET /cached/doc)" "200 27 27 HIT"

# D/h1: the HEAD. Content-Length still declared, zero body bytes, and no
# X-Cache -- the cache is gated on GET, which is what keeps the
# cached-response paths' own head_only handling unreachable (see this
# file's own header).
expect 'D/h1 HEAD' "$(probe_tls "$tls_port" HEAD /cached/doc)" "200 27 0 -"
unset PROBE_HEADER

# D/h2: curl, since a raw h2 client is not worth writing here -- but
# never `curl --head`, which writes the response head into the body
# stream and would make a "no body bytes" assertion meaningless.
# %{size_download} is curl's own count of received body bytes, which for
# h2 is exactly the DATA frames' payload.
h2_get=$(curl -k --silent --http2 --dump-header "$work/h2-hdr" \
  --output /dev/null -H 'Host: localhost' \
  "https://127.0.0.1:$tls_port/cached/doc" --write-out '%{size_download}')
expect 'D/h2 GET body bytes' "$h2_get" 27
grep -qi '^x-cache: HIT' "$work/h2-hdr"
# --head, not --request HEAD: the latter leaves curl expecting content
# it is then told not to read, which it reports as a partial transfer
# (exit 18). With --head curl knows the shape, writes the response head
# into the output stream (hence /dev/null here, and why the separate
# --dump-header file is what gets asserted on) and keeps
# %{size_download} as a true count of DATA payload.
h2_head=$(curl -k --silent --http2 --head \
  --dump-header "$work/h2-hdr" --output /dev/null \
  -H 'Host: localhost' "https://127.0.0.1:$tls_port/cached/doc" \
  --write-out '%{size_download}')
expect 'D/h2 HEAD body bytes' "$h2_head" 0
grep -qi '^content-length: 27' "$work/h2-hdr"
! grep -qi '^x-cache:' "$work/h2-hdr"

# D/h3: quic-handshake-check prints the body length it actually
# received, which is the assertion that matters here, and x-cache only
# when the response carried one.
if http3_enabled; then
"$h3_client" 127.0.0.1 "$quic_udp_port" /cached/doc >"$work/h3-get"
grep -qE '^status: 200$' "$work/h3-get"
grep -qE '^x-cache: HIT$' "$work/h3-get"
QUIC_METHOD=HEAD "$h3_client" 127.0.0.1 "$quic_udp_port" /cached/doc \
  >"$work/h3-head"
grep -qE '^status: 200$' "$work/h3-head"
grep -qE '^content-length: 0$' "$work/h3-head"
! grep -qE '^x-cache:' "$work/h3-head"
fi

stop_magnus

# E: the reverse proxy's own give-up, which magnus_proxy_fail() has
# always got right -- pinned here so the gateway fix above stays in step
# with it.
cat >"$work/head-proxy-down.conf" <<EOF
port = $srv_port
root = $web_root
access_log = on
upstream = 127.0.0.1:$dead_port
health_check_interval_seconds = 3600
route = path_prefix=/down; action=proxy
EOF
start_magnus "$plain_binary" "$work/head-proxy-down.conf" "$srv_port"
expect 'E proxy 502 GET'  "$(probe "$srv_port" GET  /down/doc)" "502 12 12"
expect 'E proxy 502 HEAD' "$(probe "$srv_port" HEAD /down/doc)" "502 12 0"
stop_magnus

kill -TERM "$backend_pid" >/dev/null 2>&1 || true
wait "$backend_pid" 2>/dev/null || true
backend_pid=

echo 'test-head-body: ok'
