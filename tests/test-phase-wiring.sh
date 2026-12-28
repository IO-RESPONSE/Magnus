#!/usr/bin/env bash
# Cross-review H-1 regression: the request-processing phase pipeline
# (src/magnus_phase.h) must run on EVERY protocol, not just HTTP/1.1.
#
# magnus_phase_run() used to be wired only into magnus_dispatch_request()
# (HTTP/1.1), so the moment an Auth/Policy hook were registered, h2
# (TLS+ALPN), h2c (cleartext) and h3 (QUIC) would bypass it 100% of the
# time -- every request on those three protocols silently unauthorized.
# The one hook a shipped build registers (request-trace) never blocks, so
# that gap is invisible from the outside: this test therefore drives
# build/magnus-phase-block, which is build/magnus compiled with
# -DMAGNUS_PHASE_BLOCK_TEST and so carries three deliberately blocking
# hooks (INGRESS on /phase-block-ingress, ROUTE on /phase-block-route,
# RESPONSE on /phase-block-response*).
#
# Cycle1631 added the RESPONSE half. Through 2.27.0 RESPONSE was
# observational and wired on HTTP/1.1 only -- its hooks' return value
# was ignored outright, and h2/h2c/h3 never ran it at all, because
# neither protocol had a single point at which the response head was
# fully decided and not yet handed to nghttp2/nghttp3. Both now do
# (magnus_h2_submit_response() / magnus_quic_submit_response()), so a
# RESPONSE hook blocks a response identically on all four entry points.
#
# What is asserted, per protocol (HTTP/1.1, TLS+ALPN h2, cleartext h2c,
# HTTP/3):
#   1. /phase-block-ingress     -> 500  (the INGRESS hook blocked)
#   2. /phase-block-route       -> 500  (the ROUTE hook blocked)
#   3. /phase-block-response    -> 500  (the RESPONSE hook blocked an
#                                        *error* response -- this path
#                                        has no file, so it is the 404
#                                        submit path that gets blocked)
#   4. /phase-block-response.txt-> 500  (the RESPONSE hook blocked a
#                                        *successful static* response --
#                                        the file really exists in the
#                                        test root and is served 200 by
#                                        the shipped build below. This
#                                        is the assertion that actually
#                                        fails on pre-cycle1631 code on
#                                        every protocol: H1 ignored the
#                                        return value, h2/h2c/h3 never
#                                        ran the hook.)
#   5. /healthz                 -> 200  (a phase ran, decided not to
#                                        block, and the exemption policy
#                                        is intact)
#   6. a real static file       -> 200  (ordinary dispatch still works)
# and, against the UNMODIFIED build/magnus, that none of those paths is
# a 500 -- i.e. a shipped build's behaviour is unchanged, which is the
# other half of what H-1's fix had to guarantee. The one blocked-
# response body/framing detail worth naming: on h2/h2c/h3 the blocked
# 500 is status-only (no body), because by the time the funnel runs some
# callers have already moved their real body into the stream -- framing
# the blocked response with *that* is exactly what must not happen.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
blocking_binary="$project_dir/build/magnus-phase-block"
plain_binary="$project_dir/build/magnus"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_PHASE_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}
log=$(mktemp)
web_root=$(mktemp -d)

plain_port=$((port + 180))
tls_port=$((port + 181))
quic_port=$((port + 182))
set_quic_args "$quic_port"

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    cp "$log" /tmp/magnus-test-phase-wiring-failure.log 2>/dev/null || true
    echo "test-phase-wiring.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-phase-wiring-failure.log" >&2
  fi
  for pid_var in plain_pid tls_pid; do
    local pid="${!pid_var:-}"
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -f "$log"
  rm -rf "$web_root"
}
trap cleanup EXIT

printf '%s\n' 'phase wiring static file' >"$web_root/hello.txt"
# A real, servable file whose path the RESPONSE hook matches (prefix
# match on "/phase-block-response"): the shipped build serves it 200,
# the blocking build must answer 500 instead on every protocol. Made
# large enough to be worth compressing so it is not only the smallest
# of the several static-response shapes that gets exercised.
{ printf '%s\n' 'phase wiring blocked static response'
  head -c 4096 /dev/zero | tr '\0' 'x'; } >"$web_root/phase-block-response.txt"
printf '%s\n' 'status-200 fixture' >"$web_root/phase-block-status-200.txt"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$web_root/server.key" -out "$web_root/server.crt" >/dev/null 2>&1

# Two listeners are needed: h2c and plain HTTP/1.1 only exist on a
# non-TLS listener, h2 (ALPN) and h3 (QUIC) only on a TLS one. Both are
# the same binary with the same hooks registered, which is the point.
start_pair() {
  local binary="$1"
  "$binary" --port "$plain_port" --root "$web_root" 2>>"$log" &
  plain_pid=$!
  "$binary" --port "$tls_port" --root "$web_root" \
    --tls-cert "$web_root/server.crt" --tls-key "$web_root/server.key" \
    "${quic_args[@]}" 2>>"$log" &
  tls_pid=$!
  local attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if curl --fail --silent "http://127.0.0.1:$plain_port/healthz" >/dev/null \
       && curl -k --fail --silent "https://127.0.0.1:$tls_port/healthz" \
            >/dev/null; then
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

status_h1() {
  curl --silent --output /dev/null --write-out '%{http_code}' \
    --http1.1 "http://127.0.0.1:$plain_port$1"
}

# Cleartext HTTP/2 with no HTTP/1.1 exchange at all -- the "prior
# knowledge" h2c entry point (RFC 9113 3.4), distinct from the
# Upgrade: h2c one and from TLS+ALPN h2 below.
status_h2c() {
  curl --silent --output /dev/null --write-out '%{http_code}' \
    --http2-prior-knowledge "http://127.0.0.1:$plain_port$1"
}

status_h2() {
  curl --silent --insecure --output /dev/null --write-out '%{http_code}' \
    --http2 "https://127.0.0.1:$tls_port$1"
}

status_h3() {
  "$h3_client" 127.0.0.1 "$quic_port" "$1" \
    | sed -n 's/^status: \([0-9][0-9]*\)$/\1/p' | head -n 1
}

check_protocol() {
  local label="$1" fn="$2" expect_block="$3"
  local got

  got=$("$fn" /phase-block-ingress)
  test "$got" = "$expect_block" \
    || { echo "$label INGRESS block: expected $expect_block, got $got" >&2
         exit 1; }

  got=$("$fn" /phase-block-route)
  test "$got" = "$expect_block" \
    || { echo "$label ROUTE block: expected $expect_block, got $got" >&2
         exit 1; }

  # cycle1631: RESPONSE blocks an error response (no such file -> the
  # 404 submit path) ...
  got=$("$fn" /phase-block-response)
  test "$got" = "$expect_block" \
    || { echo "$label RESPONSE block (error path): expected" \
              "$expect_block, got $got" >&2
         exit 1; }

  # ... and a successful static one. $expect_block is 500 for the
  # blocking build; the shipped build serves this file 200, which is
  # asserted directly in part 2 rather than through this helper.
  got=$("$fn" /phase-block-response.txt)
  test "$got" = "$expect_block" \
    || { echo "$label RESPONSE block (static 200 path): expected" \
              "$expect_block, got $got" >&2
         exit 1; }

  # Status-aware RESPONSE hook parity: request->status must reflect the
  # decided HTTP status (200 / 404), not 0, on every protocol.
  got=$("$fn" /phase-block-status-200.txt)
  test "$got" = "$expect_block" \
    || { echo "$label RESPONSE status==200 block: expected" \
              "$expect_block, got $got" >&2
         exit 1; }
  got=$("$fn" /phase-block-status-200-missing)
  test "$got" = 404 \
    || { echo "$label RESPONSE status==200 non-match: expected 404," \
              "got $got" >&2
         exit 1; }
  got=$("$fn" /phase-block-status-404)
  test "$got" = "$expect_block" \
    || { echo "$label RESPONSE status==404 block: expected" \
              "$expect_block, got $got" >&2
         exit 1; }

  got=$("$fn" /healthz)
  test "$got" = 200 \
    || { echo "$label /healthz: expected 200, got $got" >&2; exit 1; }

  got=$("$fn" /hello.txt)
  test "$got" = 200 \
    || { echo "$label /hello.txt: expected 200, got $got" >&2; exit 1; }
}

# ---- 1) blocking build: every protocol must block identically --------
start_pair "$blocking_binary"
# Negotiation preconditions, so a curl that silently downgraded cannot
# make the h2/h2c assertions pass by testing HTTP/1.1 a second time.
test "$(curl --silent --insecure --output /dev/null \
  --write-out '%{http_version}' --http2 \
  "https://127.0.0.1:$tls_port/healthz")" = 2
test "$(curl --silent --output /dev/null --write-out '%{http_version}' \
  --http2-prior-knowledge "http://127.0.0.1:$plain_port/healthz")" = 2
if http3_enabled; then
  test "$(status_h3 /healthz)" = 200
fi

check_protocol 'H1' status_h1 500
check_protocol 'h2c' status_h2c 500
check_protocol 'h2' status_h2 500
if http3_enabled; then
  check_protocol 'H3' status_h3 500
fi
stop_pair

# ---- 2) shipped build: unchanged behaviour on all four ---------------
# Requirement (4) of the H-1 brief: with only the request-trace hook
# registered, normal traffic must behave exactly as before -- in
# particular /phase-block-* are just ordinary unmatched paths (404 from
# static dispatch), never a 500.
start_pair "$plain_binary"
for fn in status_h1 status_h2c status_h2 status_h3; do
  if [[ $fn == *h3 ]] && ! http3_enabled; then continue; fi
  for path in /phase-block-ingress /phase-block-route /phase-block-response; do
    got=$("$fn" "$path")
    test "$got" = 404 \
      || { echo "shipped build $fn $path: expected 404, got $got" >&2
           exit 1; }
  done
  # The file the RESPONSE hook matches is an ordinary static file to a
  # shipped build -- proving the 500s asserted above really came from
  # the hook and not from the path being unservable.
  got=$("$fn" /phase-block-response.txt)
  test "$got" = 200 \
    || { echo "shipped build $fn /phase-block-response.txt: expected 200," \
              "got $got" >&2
         exit 1; }
  got=$("$fn" /phase-block-status-200.txt)
  test "$got" = 200 \
    || { echo "shipped build $fn /phase-block-status-200.txt: expected 200," \
              "got $got" >&2
         exit 1; }
  got=$("$fn" /phase-block-status-404)
  test "$got" = 404 \
    || { echo "shipped build $fn /phase-block-status-404: expected 404," \
              "got $got" >&2
         exit 1; }
  test "$("$fn" /healthz)" = 200
  test "$("$fn" /hello.txt)" = 200
done
stop_pair

# ---- 3) Red-team regression: body parity, H2 delayed-compress log/5xx,
#         H1 proxy_fail gate/log, H2/H3 cache non-poisoning, redirect,
#         keep-alive latch reset, rate-limit tail, gRPC retiring-conn UAF ----
python3 - "$blocking_binary" "$h3_client" "$web_root" "$port" <<'PY'
import http.server, os, re, socket, socketserver, struct, subprocess, sys, threading, time

bin_block = sys.argv[1]
h3_client = sys.argv[2]
http3 = os.environ["MAGNUS_TEST_HTTP3"] == "on"
web_root = sys.argv[3]
base_port = int(sys.argv[4])

tls_port = base_port + 183
quic_port = base_port + 184
plain_port = base_port + 185
dead_plain_port = base_port + 186
dead_tls_port = base_port + 187
dead_quic_port = base_port + 188
rl_plain_port = base_port + 189

procs = []
logs = {}

class UpstreamHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.endswith("/redir"):
            self.send_response(302)
            self.send_header("Location", "https://example.invalid/leaked")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.endswith("/stream"):
            body = (f"stream-secret:{self.path}\n" + "S" * 300000).encode()
        else:
            body = (f"upstream-secret:{self.path}\n" + "A" * 4096).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "max-age=60")
        self.end_headers()
        self.wfile.write(body)

class ReusableTCP(socketserver.TCPServer):
    allow_reuse_address = True

# Minimal cleartext HTTP/2 gRPC fake upstream that immediately sends GOAWAY
# followed by response HEADERS (:status 200, content-type: application/grpc)
# + DATA, exercising the retiring-connection callback path in
# magnus_h2_grpc_client_on_frame_recv().
def h2_frame(ftype, flags, sid, payload):
    n = len(payload)
    return bytes([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff, ftype, flags]) + struct.pack("!I", sid & 0x7fffffff) + payload

grpc_hits = [0]
def run_grpc_upstream(srv):
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            break
        try:
            conn.settimeout(2.0)
            buf = b""
            preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
            while len(buf) < len(preface):
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            # Send server SETTINGS
            conn.sendall(h2_frame(0x4, 0x0, 0, b""))
            buf = buf[len(preface):]
            req_sid = None
            deadline = time.time() + 2.0
            while req_sid is None and time.time() < deadline:
                while len(buf) >= 9:
                    flen = (buf[0] << 16) | (buf[1] << 8) | buf[2]
                    ftype = buf[3]
                    fflags = buf[4]
                    sid = struct.unpack("!I", buf[5:9])[0] & 0x7fffffff
                    if len(buf) < 9 + flen:
                        break
                    buf = buf[9 + flen:]
                    if ftype == 0x4 and (fflags & 0x1) == 0:
                        conn.sendall(h2_frame(0x4, 0x1, 0, b""))
                    elif ftype == 0x1 and sid != 0:
                        req_sid = sid
                        break
                if req_sid is None:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
            if req_sid is not None:
                grpc_hits[0] += 1
                # HPACK: :status 200 (0x88), content-type: application/grpc
                ct = b"application/grpc"
                hblock = bytes([0x88, 0x0f, 0x10, len(ct)]) + ct
                # Send GOAWAY(last_stream_id=req_sid, NO_ERROR) + response HEADERS + DATA in one burst
                goaway = h2_frame(0x7, 0x0, 0, struct.pack("!II", req_sid, 0))
                hdrs = h2_frame(0x1, 0x4, req_sid, hblock)
                data = h2_frame(0x0, 0x0, req_sid, b"\x00\x00\x00\x00\x02hi")
                conn.sendall(goaway + hdrs + data)
                time.sleep(0.1)
        except Exception:
            pass
        finally:
            try: conn.close()
            except Exception: pass

up = ReusableTCP(("127.0.0.1", 0), UpstreamHandler)
up_port = up.server_address[1]
threading.Thread(target=up.serve_forever, daemon=True).start()

grpc_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
grpc_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
grpc_srv.bind(("127.0.0.1", 0))
grpc_srv.listen(8)
grpc_port = grpc_srv.getsockname()[1]
threading.Thread(target=run_grpc_upstream, args=(grpc_srv,), daemon=True).start()

def start_magnus(name, args):
    log_path = os.path.join(web_root, f"redteam-{name}.log")
    f = open(log_path, "w")
    p = subprocess.Popen([bin_block] + args, stderr=f)
    procs.append((p, f))
    logs[name] = log_path
    return p

def wait_ready(url, extra=()):
    for _ in range(60):
        r = subprocess.run(["curl", "-s", "-f", *extra, url], stdout=subprocess.DEVNULL)
        if r.returncode == 0:
            return
        time.sleep(0.05)
    raise RuntimeError(f"magnus not ready: {url}")

def get_metrics(url, extra=()):
    out = subprocess.check_output(["curl", "-s", *extra, url]).decode()
    m = {}
    for line in out.splitlines():
        if not line.startswith("#") and " " in line:
            k, v = line.split(" ", 1)
            m[k] = int(v) if v.isdigit() else v
    return m

def parse_http_resp(raw):
    head, _, body = raw.partition("\r\n\r\n")
    lines = head.split("\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return status, hdrs, body

def parse_h3_resp(out):
    lines = out.splitlines(True)
    hdrs = {}
    idx = 0
    while idx < len(lines):
        m = re.match(r"^(status|content-length|content-encoding|vary|set-cookie|x-cache|x-magnus-request-id): (.*)\n$", lines[idx])
        if not m:
            break
        hdrs[m.group(1)] = m.group(2)
        idx += 1
    body = "".join(lines[idx:])
    return int(hdrs["status"]), hdrs, body

env_h3 = os.environ.copy()
env_h3["QUIC_PRINT_REQUEST_ID"] = "1"

try:
    start_magnus("tls", [
        "--port", str(tls_port), "--root", web_root,
        "--tls-cert", f"{web_root}/server.crt", "--tls-key", f"{web_root}/server.key",
        *(["--quic-port", str(quic_port)] if http3 else []), "--access-log", "on",
        "--upstream", f"127.0.0.1:{up_port}",
        "--grpc-upstream", f"127.0.0.1:{grpc_port}",
        "--route", "path_prefix=/phase-block-response/grpc; action=grpc",
        "--route", "path_prefix=/phase-block-response/proxy; action=proxy; cache=on",
        "--route", "path_prefix=/x/; action=proxy; cache=on",
    ])
    start_magnus("plain", [
        "--port", str(plain_port), "--root", web_root, "--access-log", "on",
        "--upstream", f"127.0.0.1:{up_port}",
        "--route", "path_prefix=/phase-block-response/proxy; action=proxy; cache=on",
        "--route", "path_prefix=/x/; action=proxy; cache=on",
    ])
    start_magnus("dead_plain", [
        "--port", str(dead_plain_port), "--root", web_root, "--access-log", "on",
        "--upstream", "127.0.0.1:1",
        "--route", "path_prefix=/phase-block-response/dead; action=proxy",
    ])
    start_magnus("dead_tls", [
        "--port", str(dead_tls_port), "--root", web_root,
        "--tls-cert", f"{web_root}/server.crt", "--tls-key", f"{web_root}/server.key",
        *(["--quic-port", str(dead_quic_port)] if http3 else []), "--access-log", "on",
        "--upstream", "127.0.0.1:1",
        "--route", "path_prefix=/phase-block-response/dead; action=proxy",
    ])
    start_magnus("rl", [
        "--port", str(rl_plain_port), "--root", web_root, "--access-log", "on",
        # cycle0231: rps is deliberately far below 1 instead of the
        # "--rate-limit 1" this block used through 2.63.0. The limiter
        # is fed a WHOLE monotonic second (magnus.c's
        # magnus_rate_allow_client_steady() -> magnus_steady_seconds() *
        # 1000 -> magnus_rate_allow(), src/magnus_policy.c), so the
        # bucket gains `rps` tokens every time a CLOCK_MONOTONIC second
        # boundary falls between two requests. At 1 rps / burst=1 one
        # such crossing restored the entire burst: if a tick landed
        # between the two curl spawns below -- a coin flip once the
        # suite is loaded enough to stretch them apart -- request 2 was
        # admitted, the rate-limit assertion silently measured nothing,
        # and the block failed intermittently. burst=1 keeps the bucket
        # exactly one request deep (so the first request is still
        # admitted and the sequence below is unchanged in kind), while
        # 0.001 rps makes each tick worth 0.001 tokens: ~1000 of them
        # would have to pass before that token came back, so the denial
        # of every request after the first no longer depends on how fast
        # this test runs.
        "--rate-limit", "0.001:1",
    ])

    wait_ready(f"https://127.0.0.1:{tls_port}/healthz", ("-k",))
    wait_ready(f"http://127.0.0.1:{plain_port}/healthz")
    wait_ready(f"http://127.0.0.1:{dead_plain_port}/healthz")
    wait_ready(f"https://127.0.0.1:{dead_tls_port}/healthz", ("-k",))
    wait_ready(f"http://127.0.0.1:{rl_plain_port}/healthz")

    # (A) Blocked body + headers parity on H1, h2c, h2, H3 (GET + HEAD)
    for label, cmd in [
        ("H1", ["curl", "-s", "--http1.1", "-i", f"http://127.0.0.1:{plain_port}/phase-block-response.txt"]),
        ("h2c", ["curl", "-s", "--http2-prior-knowledge", "-i", f"http://127.0.0.1:{plain_port}/phase-block-response.txt"]),
        ("h2", ["curl", "-s", "-k", "--http2", "-i", f"https://127.0.0.1:{tls_port}/phase-block-response.txt"]),
    ]:
        st, hdrs, body = parse_http_resp(subprocess.check_output(cmd).decode())
        assert st == 500, f"{label} expected 500, got {st}"
        assert body == "phase error\n", f"{label} expected 'phase error\\n', got {body!r}"
        assert hdrs.get("content-type") == "text/plain", f"{label} content-type={hdrs.get('content-type')}"
        assert hdrs.get("content-length") == "12", f"{label} content-length={hdrs.get('content-length')}"
        assert len(hdrs.get("x-magnus-request-id", "")) == 32, f"{label} missing request-id"

    for label, cmd in [
        ("H1-HEAD", ["curl", "-s", "--http1.1", "-I", f"http://127.0.0.1:{plain_port}/phase-block-response.txt"]),
        ("h2-HEAD", ["curl", "-s", "-k", "--http2", "-I", f"https://127.0.0.1:{tls_port}/phase-block-response.txt"]),
    ]:
        st, hdrs, body = parse_http_resp(subprocess.check_output(cmd).decode())
        assert st == 500 and body == "", f"{label} st={st} body={body!r}"

    if http3:
        st, hdrs, body = parse_h3_resp(
            subprocess.check_output([h3_client, "127.0.0.1", str(quic_port), "/phase-block-response.txt"], env=env_h3).decode()
        )
        assert st == 500 and hdrs.get("content-length") == "12" and body == "phase error\n", (st, hdrs, body)
        assert len(hdrs.get("x-magnus-request-id", "")) == 32

    # (B) H2 delayed proxy compression block -> 500 body + 5xx counter + access-log status=500 + no cache poison
    m0 = get_metrics(f"https://127.0.0.1:{tls_port}/metrics", ("-k",))
    st, hdrs, body = parse_http_resp(subprocess.check_output([
        "curl", "-s", "-k", "--http2", "-i",
        "-H", "Accept-Encoding: gzip",
        f"https://127.0.0.1:{tls_port}/phase-block-response/proxy/delayed"
    ]).decode())
    m1 = get_metrics(f"https://127.0.0.1:{tls_port}/metrics", ("-k",))
    assert st == 500 and body == "phase error\n", (st, hdrs, body)
    h2_delayed_rid = hdrs.get("x-magnus-request-id", "")
    assert len(h2_delayed_rid) == 32
    assert m1["magnus_responses_5xx_total"] == m0["magnus_responses_5xx_total"] + 1, (m0, m1)

    # Cache non-poisoning on H2 (same normalized key via /x/../phase-block-response/proxy/delayed)
    st_f, hdrs_f, _ = parse_http_resp(subprocess.check_output([
        "curl", "-s", "-k", "--http1.1", "-i", "--path-as-is",
        f"https://127.0.0.1:{tls_port}/x/../phase-block-response/proxy/delayed"
    ]).decode())
    assert st_f == 200 and "x-cache" not in hdrs_f, f"H2 blocked response poisoned cache: {hdrs_f}"

    if http3:
        # (C) H3 delayed proxy compression block -> 500 body + 5xx counter + no cache poison
        m2 = get_metrics(f"https://127.0.0.1:{tls_port}/metrics", ("-k",))
        st, hdrs, body = parse_h3_resp(subprocess.check_output(
            [h3_client, "127.0.0.1", str(quic_port), "/phase-block-response/proxy/h3delayed", "gzip"], env=env_h3
        ).decode())
        m3 = get_metrics(f"https://127.0.0.1:{tls_port}/metrics", ("-k",))
        assert st == 500 and hdrs.get("content-length") == "12" and body == "phase error\n", (st, hdrs, body)
        h3_delayed_rid = hdrs.get("x-magnus-request-id", "")
        assert len(h3_delayed_rid) == 32
        assert m3["magnus_responses_5xx_total"] == m2["magnus_responses_5xx_total"] + 1, (m2, m3)

        st_f3, hdrs_f3, _ = parse_h3_resp(subprocess.check_output(
            [h3_client, "127.0.0.1", str(quic_port), "/x/../phase-block-response/proxy/h3delayed"], env=env_h3
        ).decode())
        assert st_f3 == 200 and "x-cache" not in hdrs_f3, f"H3 blocked response poisoned cache: {hdrs_f3}"

    # (C2) Streaming-compression proxy (>256 KiB) blocked cleanly on H1, H2, H3
    st, hdrs, body = parse_http_resp(subprocess.check_output([
        "curl", "-s", "--http1.1", "-i", "-H", "Accept-Encoding: gzip",
        f"http://127.0.0.1:{plain_port}/phase-block-response/proxy/stream"
    ]).decode())
    assert st == 500 and body == "phase error\n", (st, hdrs, body)
    st, hdrs, body = parse_http_resp(subprocess.check_output([
        "curl", "-s", "-k", "--http2", "-i", "-H", "Accept-Encoding: gzip",
        f"https://127.0.0.1:{tls_port}/phase-block-response/proxy/stream"
    ]).decode())
    assert st == 500 and body == "phase error\n", (st, hdrs, body)
    h2_stream_rid = hdrs["x-magnus-request-id"]
    if http3:
        st, hdrs, body = parse_h3_resp(subprocess.check_output(
            [h3_client, "127.0.0.1", str(quic_port), "/phase-block-response/proxy/stream", "gzip"], env=env_h3
        ).decode())
        assert st == 500 and hdrs.get("content-length") == "12" and body == "phase error\n", (st, hdrs, body)
        h3_stream_rid = hdrs["x-magnus-request-id"]

    # (D) Upstream 302 redirect blocked on H1, H2, H3 (never leaks Location/302)
    for label, cmd in [
        ("H1-redir", ["curl", "-s", "--http1.1", "-i", f"http://127.0.0.1:{plain_port}/phase-block-response/proxy/redir"]),
        ("H2-redir", ["curl", "-s", "-k", "--http2", "-i", f"https://127.0.0.1:{tls_port}/phase-block-response/proxy/redir"]),
    ]:
        st, hdrs, body = parse_http_resp(subprocess.check_output(cmd).decode())
        assert st == 500 and body == "phase error\n" and "location" not in hdrs, (label, st, hdrs, body)
    if http3:
        st, hdrs, body = parse_h3_resp(subprocess.check_output(
            [h3_client, "127.0.0.1", str(quic_port), "/phase-block-response/proxy/redir"], env=env_h3
        ).decode())
        assert st == 500 and body == "phase error\n", (st, hdrs, body)

    # (E) Pre-header proxy failure (dead upstream) blocked on H1, h2c, h2, H3 + HEAD
    dead_rids = {}
    for label, cmd in [
        ("H1-dead", ["curl", "-s", "--http1.1", "-i", f"http://127.0.0.1:{dead_plain_port}/phase-block-response/dead"]),
        ("h2c-dead", ["curl", "-s", "--http2-prior-knowledge", "-i", f"http://127.0.0.1:{dead_plain_port}/phase-block-response/dead"]),
        ("H2-dead", ["curl", "-s", "-k", "--http2", "-i", f"https://127.0.0.1:{dead_tls_port}/phase-block-response/dead"]),
    ]:
        st, hdrs, body = parse_http_resp(subprocess.check_output(cmd).decode())
        assert st == 500 and body == "phase error\n", (label, st, hdrs, body)
        dead_rids[label] = hdrs["x-magnus-request-id"]
    st, hdrs, body = parse_http_resp(subprocess.check_output([
        "curl", "-s", "--http1.1", "-I", f"http://127.0.0.1:{dead_plain_port}/phase-block-response/dead"
    ]).decode())
    assert st == 500 and body == "", (st, hdrs, body)
    if http3:
        st, hdrs, body = parse_h3_resp(subprocess.check_output(
            [h3_client, "127.0.0.1", str(dead_quic_port), "/phase-block-response/dead"], env=env_h3
        ).decode())
        assert st == 500 and body == "phase error\n", (st, hdrs, body)
        dead_rids["H3-dead"] = hdrs["x-magnus-request-id"]

    # (F) H1 keep-alive latch reset: admitted req 1 followed by blocked req 2 on same TCP socket
    s = socket.create_connection(("127.0.0.1", plain_port), timeout=3)
    s.sendall(
        b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
    )
    resp1 = b""
    while b"phase wiring static file\n" not in resp1:
        chunk = s.recv(4096)
        if not chunk: break
        resp1 += chunk
    assert resp1.startswith(b"HTTP/1.1 200 OK\r\n"), resp1
    s.sendall(
        b"GET /phase-block-response.txt HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
    )
    resp2 = b""
    while True:
        chunk = s.recv(4096)
        if not chunk: break
        resp2 += chunk
    s.close()
    st2, _, body2 = parse_http_resp(resp2.decode())
    assert st2 == 500 and body2 == "phase error\n", (st2, body2)

    # (G) Rate-limit + RESPONSE block observability (500 in log + 5xx counter, not 4xx)
    # /metrics is rate-limit exempt, so the two scrapes below do not touch
    # the bucket: with burst=1 the first request consumes the only token and
    # EVERY later one is rate-limited. The counter deltas are therefore
    # exact, not ">= 1" -- a rate-limited request whose response the
    # RESPONSE hook blocks must be counted once as 5xx (the status the
    # client really saw) and never as 4xx, even though the 429 decision was
    # reached first. Three requests rather than two so the rate-limit
    # counter is pinned to rise once PER denied request, which a ">= 1"
    # assertion over a single denial could not distinguish from a counter
    # that saturates.
    m_rl0 = get_metrics(f"http://127.0.0.1:{rl_plain_port}/metrics")
    rl_rids = []
    for _ in range(3):
        st, hdrs, body = parse_http_resp(subprocess.check_output([
            "curl", "-s", "--http1.1", "-i", f"http://127.0.0.1:{rl_plain_port}/phase-block-response.txt"
        ]).decode())
        assert st == 500 and body == "phase error\n", (st, hdrs, body)
        rl_rids.append(hdrs["x-magnus-request-id"])
    assert len(set(rl_rids)) == 3, rl_rids
    m_rl1 = get_metrics(f"http://127.0.0.1:{rl_plain_port}/metrics")
    assert m_rl1["magnus_rate_limited_total"] == m_rl0["magnus_rate_limited_total"] + 2, (m_rl0, m_rl1)
    assert m_rl1["magnus_responses_5xx_total"] == m_rl0["magnus_responses_5xx_total"] + 3, (m_rl0, m_rl1)
    assert m_rl1["magnus_responses_4xx_total"] == m_rl0["magnus_responses_4xx_total"], (m_rl0, m_rl1)

    # (H) H2 gRPC RESPONSE block on retiring upstream (GOAWAY + response HEADERS)
    m_g0 = get_metrics(f"https://127.0.0.1:{tls_port}/metrics", ("-k",))
    st, hdrs, body = parse_http_resp(subprocess.check_output([
        "curl", "-s", "-k", "--http2", "-i", "-X", "POST",
        "-H", "Content-Type: application/grpc",
        "--data-binary", "@-",
        f"https://127.0.0.1:{tls_port}/phase-block-response/grpc"
    ], input=b"\x00\x00\x00\x00\x00").decode())
    m_g1 = get_metrics(f"https://127.0.0.1:{tls_port}/metrics", ("-k",))
    assert grpc_hits[0] == 1, f"fake gRPC upstream was not reached: {grpc_hits}"
    assert st == 500 and body == "phase error\n", (st, hdrs, body)
    grpc_rid = hdrs.get("x-magnus-request-id", "")
    assert len(grpc_rid) == 32
    assert m_g1["magnus_responses_5xx_total"] == m_g0["magnus_responses_5xx_total"] + 1, (m_g0, m_g1)
    # Process survived retiring-session teardown cleanly
    assert subprocess.run(["curl", "-s", "-k", "-f", f"https://127.0.0.1:{tls_port}/healthz"], stdout=subprocess.DEVNULL).returncode == 0

finally:
    for p, f in procs:
        p.terminate()
        try: p.wait(timeout=3)
        except Exception: p.kill()
        f.close()
    up.shutdown()
    up.server_close()
    grpc_srv.close()

# Verify flushed access logs match client status (500) and request_id exactly once
def assert_logged(log_name, rid, expect_status):
    text = open(logs[log_name]).read()
    matches = [ln for ln in text.splitlines() if f"request_id={rid} " in ln]
    assert len(matches) == 1, f"{log_name}: expected 1 line for {rid}, got {matches}"
    assert f" status={expect_status} " in matches[0], f"{log_name}: expected status={expect_status}, got {matches[0]}"

assert_logged("tls", h2_delayed_rid, 500)
if http3:
    assert_logged("tls", h3_delayed_rid, 500)
assert_logged("tls", h2_stream_rid, 500)
if http3:
    assert_logged("tls", h3_stream_rid, 500)
assert_logged("tls", grpc_rid, 500)
assert_logged("dead_plain", dead_rids["H1-dead"], 500)
assert_logged("dead_plain", dead_rids["h2c-dead"], 500)
assert_logged("dead_tls", dead_rids["H2-dead"], 500)
if http3:
    assert_logged("dead_tls", dead_rids["H3-dead"], 500)
for rid in rl_rids:
    assert_logged("rl", rid, 500)
PY

echo 'test-phase-wiring: ok'
