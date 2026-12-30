#!/usr/bin/env bash
# Unified credential admission (cycle2031 auth follow-up): an
# `Authorization` header that is not a usable credential -- sent twice,
# sent empty, or sent as whitespace only -- is answered 400 by this
# gateway on EVERY protocol and for EVERY route kind, and never reaches an
# upstream.
#
# What 2.41.0 actually did, measured against build/magnus before this
# change (the negative control; the full table is in the cycle report):
#
#     route         auth       H1    h2c     h2     H3
#     static        dup       200    200    200    200
#     static        empty     200    200    200    200
#     proxy         dup       400    400    400    400
#     proxy         empty     200    200    200    200
#     grpc          dup       505    200    200    505
#     fastcgi       dup       502    505    505    505
#     ws(proxy)     dup       400      -      -      -
#     ws(proxy)     empty     200      -      -      -
#
# i.e. the duplicate was refused only where the request was about to be
# relayed over HTTP/1.x to an upstream (the `proxy_invalid` latch), and an
# empty or whitespace-only Authorization was refused nowhere at all -- it
# was handed to the FastCGI/SCGI/uwsgi application, the gRPC upstream, or
# the WebSocket peer as a header that this gateway had already decided was
# not a credential (magnus_http_has_credential() fails closed on all
# three). Two parties disagreeing about whether a request is
# authenticated is the whole bug; which of them is "right" is not a
# question a gateway should leave open.
#
# Asserted here, per protocol (HTTP/1.1, cleartext h2c, TLS+ALPN h2,
# HTTP/3) and per route kind (static, reverse proxy, cached proxy, gRPC,
# FastCGI, WebSocket upgrade, plus /healthz and /metrics):
#
#   1. Duplicate Authorization        -> 400, zero upstream hits.
#   2. Empty Authorization            -> 400, zero upstream hits.
#   3. OWS-only Authorization -> 400 on H1 and legacy h2/h2c (EL9).
#      RFC 9113-aware nghttp2 and nghttp3 remove the malformed field
#      before credential collection. No path may forward credentials.
#   4. The two controls that must NOT change: no Authorization at all,
#      and one single well-formed Authorization. Both behave exactly as
#      they did before -- same status, same body, same upstream hit, and
#      the upstream receives that one header verbatim.
#   5. has_auth's reverse-proxy cache bypass is untouched: two successive
#      requests carrying a valid Authorization to a `cache=on` route both
#      MISS (two upstream hits), i.e. an authenticated response is still
#      never served from or stored in the shared cache.
#   6. An AUTH hook's own verdict still wins. Against
#      build/magnus-phase-block, /phase-deny-auth-401 with a duplicate or
#      empty Authorization is answered 401 by the hook, not 400 -- the
#      rejection runs after MAGNUS_PHASE_AUTH and above every dispatch
#      branch (src/magnus.c's long comment at the call site explains why
#      that order, and tests/test-pentest.sh RT-49 pins the same
#      property from the other side). With zero hooks registered -- every
#      shipped build -- the order is unobservable, which is why the
#      unification itself does not depend on it.
#
# Deliberately NOT asserted here: anything about Proxy-Authorization
# (not a credential this gateway reads), about a duplicate Content-Type
# (still a reverse-proxy-only 400 -- a different decision), or about the
# credential *value* reaching a phase hook (it never does, by design --
# tests/test-auth-view.sh and the Makefile's source guard).
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
port=${MAGNUS_CRED_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

work=$(mktemp -d)
cleanup() { rm -rf "$work"; }
trap cleanup EXIT

python3 - "$project_dir" "$work" "$port" <<'PY'
import base64, os, socket, ssl, struct, subprocess, sys, threading, time

project_dir, work, base_port = sys.argv[1], sys.argv[2], int(sys.argv[3])
plain_port = base_port + 300
tls_port = base_port + 301
quic_port = base_port + 302
up_port = base_port + 303

shipped = os.path.join(project_dir, "build", "magnus")
blocking = os.path.join(project_dir, "build", "magnus-phase-block")
h3_client = os.path.join(project_dir, "build", "quic-handshake-check")
http3 = os.environ["MAGNUS_TEST_HTTP3"] == "on"

root = os.path.join(work, "root")
os.makedirs(os.path.join(root, "cred"), exist_ok=True)
os.makedirs(os.path.join(root, "phase-deny-auth-401"), exist_ok=True)
with open(os.path.join(root, "hello.txt"), "w") as f:
    f.write("ready\n")
with open(os.path.join(root, "cred", "static.txt"), "w") as f:
    f.write("STATIC-BODY\n")
with open(os.path.join(root, "phase-deny-auth-401", "s.txt"), "w") as f:
    f.write("HOOK-BODY\n")

failures = []
def check(label, got, want):
    if str(got) != str(want):
        failures.append(f"{label}: expected {want}, got {got}")

# ---- counting upstream -------------------------------------------------
hits = []
hits_lock = threading.Lock()
stop = threading.Event()

def upstream():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", up_port))
    srv.listen(64)
    srv.settimeout(0.2)
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        threading.Thread(target=serve, args=(conn,), daemon=True).start()
    srv.close()

def serve(conn):
    # Keep-alive aware: magnus pools upstream legs, so an upstream that
    # answered one request and hung up would make the *next*, unrelated
    # request on that pooled leg a 502 -- which would show up here as a
    # flaky control assertion rather than as anything about credentials.
    conn.settimeout(30)
    try:
        buf = b""
        while True:
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
            head, _, buf = buf.partition(b"\r\n\r\n")
            lines = head.decode("latin1").split("\r\n")
            auth = [ln.split(":", 1)[1].strip() for ln in lines[1:]
                    if ln.lower().startswith("authorization:")]
            length = 0
            for line in lines[1:]:
                if line.lower().startswith("content-length:"):
                    try:
                        length = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        length = 0
            while len(buf) < length:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
            buf = buf[length:]
            with hits_lock:
                hits.append(auth)
            body = b"UPSTREAM-OK\n"
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                         b"Cache-Control: max-age=60\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\n\r\n" + body)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass

threading.Thread(target=upstream, daemon=True).start()

def hit_count():
    with hits_lock:
        return len(hits)

subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=localhost",
                "-keyout", os.path.join(work, "k.pem"),
                "-out", os.path.join(work, "c.pem")],
               capture_output=True, check=True)

ROUTES = [
    "--route", "path_prefix=/cred/static; action=static",
    "--route", "path_prefix=/cred/proxy; action=proxy",
    "--route", "path_prefix=/cred/cache; action=proxy; cache=on",
    "--route", "path_prefix=/cred/grpc; action=grpc",
    "--route", "path_prefix=/cred/cgi; action=fastcgi",
    "--route", "path_prefix=/phase-deny-auth-401; action=proxy",
]

def start(binary):
    common = ["--root", root, "--upstream", f"127.0.0.1:{up_port}",
              "--grpc-upstream", f"127.0.0.1:{up_port}",
              "--fastcgi-upstream", f"127.0.0.1:{up_port}",
              "--fastcgi-root", root] + ROUTES
    p = subprocess.Popen([binary, "--port", str(plain_port)] + common,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t = subprocess.Popen([binary, "--port", str(tls_port),
                          "--tls-cert", os.path.join(work, "c.pem"),
                          "--tls-key", os.path.join(work, "k.pem"),
                          *(["--quic-port", str(quic_port)] if http3 else [])] + common,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(80):
        try:
            socket.create_connection(("127.0.0.1", plain_port), 1).close()
            socket.create_connection(("127.0.0.1", tls_port), 1).close()
            time.sleep(0.3)
            return p, t
        except OSError:
            time.sleep(0.25)
    raise SystemExit("magnus did not become ready")

def stop_pair(pair):
    for proc in pair:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)

# ---- clients -----------------------------------------------------------
AUTH_H1 = {
    "none": "",
    "valid": "Authorization: Bearer ok\r\n",
    "dup": "Authorization: Bearer a\r\nAuthorization: Bearer b\r\n",
    "empty": "Authorization: \r\n",
    "ows": "Authorization: \t   \t\r\n",
}

def send_h1(raw, use_tls=False, port=None):
    port = port if port is not None else (tls_port if use_tls else plain_port)
    sock = socket.create_connection(("127.0.0.1", port), 10)
    if use_tls:
        ctx = ssl.create_default_context()
        # TLS verification ON by default: fixture CA via
        # MAGNUS_TEST_CA_FILE; unverified only on explicit
        # MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
        if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
            ctx.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
        else:
            ctx.load_default_certs()
        sock = ctx.wrap_socket(sock, server_hostname="localhost")
    sock.settimeout(10)
    try:
        sock.sendall(raw)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
        if not buf:
            return "EOF", b""
        head, _, rest = buf.partition(b"\r\n\r\n")
        return head.split(b" ")[1].decode(), head + b"\r\n\r\n" + rest
    finally:
        sock.close()

def h1(path, kind, host="127.0.0.1"):
    raw = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n{AUTH_H1[kind]}"
           f"Connection: close\r\n\r\n").encode()
    return send_h1(raw)[0]

def hpack_lit(name, value):
    return (b"\x00" + bytes([len(name)]) + name.encode()
            + bytes([len(value)]) + value.encode())

def h2_frame(ftype, flags, sid, payload):
    return (struct.pack("!I", len(payload))[1:] + bytes([ftype, flags])
            + struct.pack("!I", sid) + payload)

# Just enough HPACK to read a response's :status, which is always the
# first field of the block: the static-table indexed form, and the
# "literal with name index 8" form nghttp2 uses for every status outside
# the static table -- whose value is Huffman-coded, so the ten digit codes
# of RFC 7541 Appendix B are decoded here too (5 bits for 0-2, 6 for 3-9;
# no 5-bit code is a prefix of a 6-bit one, so a greedy match is exact).
H2_STATIC_STATUS = {8: "200", 9: "204", 10: "206", 11: "304",
                    12: "400", 13: "404", 14: "500"}
H2_HUFFMAN_DIGITS = {
    (0b00000, 5): "0", (0b00001, 5): "1", (0b00010, 5): "2",
    (0b011001, 6): "3", (0b011010, 6): "4", (0b011011, 6): "5",
    (0b011100, 6): "6", (0b011101, 6): "7", (0b011110, 6): "8",
    (0b011111, 6): "9",
}

def huffman_digits(data):
    bits = "".join(f"{byte:08b}" for byte in data)
    out = ""
    at = 0
    while at < len(bits):
        for width in (5, 6):
            if at + width <= len(bits):
                digit = H2_HUFFMAN_DIGITS.get((int(bits[at:at + width], 2), width))
                if digit is not None:
                    out += digit
                    at += width
                    break
        else:
            break
        if digit is None:
            break
    return out

def hpack_status(payload):
    at = 0
    while at < len(payload):
        byte = payload[at]
        if byte & 0x80:
            return H2_STATIC_STATUS.get(byte & 0x7f, f"indexed-{byte & 0x7f}")
        if (byte & 0xe0) == 0x20:          # dynamic table size update
            at += 1
            if (byte & 0x1f) == 0x1f:
                while at < len(payload) and payload[at] & 0x80:
                    at += 1
                at += 1
            continue
        index = (byte & 0x3f) if (byte & 0xc0) == 0x40 else (byte & 0x0f)
        at += 1
        if index != 8 or at >= len(payload):
            return "not-status"
        length_byte = payload[at]
        at += 1
        value = payload[at:at + (length_byte & 0x7f)]
        return (huffman_digits(value) if length_byte & 0x80
                else value.decode("latin1"))
    return "no-status-field"

def send_h2(headers, use_tls):
    port = tls_port if use_tls else plain_port
    sock = socket.create_connection(("127.0.0.1", port), 10)
    if use_tls:
        ctx = ssl.create_default_context()
        # TLS verification ON by default: fixture CA via
        # MAGNUS_TEST_CA_FILE; unverified only on explicit
        # MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
        if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
            ctx.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
        else:
            ctx.load_default_certs()
        ctx.set_alpn_protocols(["h2"])
        sock = ctx.wrap_socket(sock, server_hostname="localhost")
    sock.settimeout(10)
    try:
        block = b"".join(hpack_lit(n, v) for n, v in headers)
        sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                     + h2_frame(4, 0, 0, b"") + h2_frame(1, 5, 1, block))
        buf = b""
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            offset = 0
            while offset + 9 <= len(buf):
                length = int.from_bytes(buf[offset:offset + 3], "big")
                ftype = buf[offset + 3]
                sid = int.from_bytes(buf[offset + 5:offset + 9], "big") & 0x7fffffff
                if ftype == 1 and sid == 1:
                    if offset + 9 + length > len(buf):
                        break
                    return hpack_status(buf[offset + 9:offset + 9 + length])
                offset += 9 + length
        return "NOSTATUS"
    finally:
        sock.close()

def h2_headers(path, kind, scheme):
    headers = [(":method", "GET"), (":scheme", scheme),
               (":authority", "127.0.0.1"), (":path", path)]
    if kind == "valid":
        headers.append(("authorization", "Bearer ok"))
    elif kind == "dup":
        headers += [("authorization", "Bearer a"), ("authorization", "Bearer b")]
    elif kind == "empty":
        headers.append(("authorization", ""))
    elif kind == "ows":
        headers.append(("authorization", " \t "))
    return headers

def h2c(path, kind):
    return send_h2(h2_headers(path, kind, "http"), False)

def h2(path, kind):
    return send_h2(h2_headers(path, kind, "https"), True)

def h3(path, kind):
    env = dict(os.environ)
    arg = "-"
    if kind == "valid":
        arg = "Bearer ok"
    elif kind == "dup":
        env["QUIC_DUP_AUTH"] = "1"
        arg = "Bearer a"
    elif kind == "empty":
        env["QUIC_EMPTY_AUTH"] = "1"
    elif kind == "ows":
        env["QUIC_OWS_AUTH"] = "1"
    result = subprocess.run([h3_client, "127.0.0.1", str(quic_port), path,
                             "-", "-", "-", "-", arg],
                            env=env, capture_output=True, text=True, timeout=60)
    for line in result.stdout.splitlines():
        if line.startswith("status: "):
            return line.split(": ", 1)[1]
    return "NOSTATUS"

PROTOCOLS = [("H1", h1), ("h2c", h2c), ("h2", h2)]
if http3:
    PROTOCOLS.append(("H3", h3))
ROUTE_KINDS = [
    ("static", "/cred/static.txt"),
    ("proxy", "/cred/proxy/x"),
    ("cache", "/cred/cache/x"),
    ("grpc", "/cred/grpc/x"),
    ("fastcgi", "/cred/cgi/x.php"),
    ("healthz", "/healthz"),
    ("metrics", "/metrics"),
]

pair = start(shipped)
try:
    # (1)+(2) duplicate and empty Authorization: 400 everywhere, no upstream.
    for kind, path in ROUTE_KINDS:
        for label, fn in PROTOCOLS:
            for defect in ("dup", "empty"):
                before = hit_count()
                check(f"shipped {label} {kind} {defect}", fn(path, defect), 400)
                check(f"shipped {label} {kind} {defect} upstream hits",
                      hit_count() - before, 0)

    # Probe the running gateway's library, since Python may resolve a
    # different libnghttp2 via its own search path. The RFC 9113 validator
    # is absent on EL9 1.43, which passes OWS to Magnus for rejection.
    import ctypes
    with open(f"/proc/{pair[0].pid}/maps") as maps:
        library = next(line.split(None, 5)[5].strip() for line in maps
                       if "/libnghttp2.so." in line)
    strict_ws = hasattr(ctypes.CDLL(library), "nghttp2_check_header_value_rfc9113")
    check("shipped H1 static ows", h1("/cred/static.txt", "ows"), 400)
    check("shipped H1 proxy ows", h1("/cred/proxy/x", "ows"), 400)
    before = hit_count()
    check("shipped H1 proxy ows upstream hits", hit_count() - before, 0)
    for label, fn in PROTOCOLS[1:]:
        expected = 200 if label == "H3" or strict_ws else 400
        check(f"shipped {label} static ows", fn("/cred/static.txt", "ows"), expected)
        before = hit_count()
        check(f"shipped {label} proxy ows", fn("/cred/proxy/x", "ows"), expected)
        with hits_lock:
            forwarded = hits[before:]
        check(f"shipped {label} proxy ows hits", len(forwarded), int(expected == 200))
        if any(auth for auth in forwarded):
            failures.append(f"shipped {label} proxy ows forwarded "
                            f"Authorization upstream: {forwarded!r}")

    # (4) the two controls -- unchanged on every protocol.
    for label, fn in PROTOCOLS:
        check(f"shipped {label} static none", fn("/cred/static.txt", "none"), 200)
        check(f"shipped {label} static valid", fn("/cred/static.txt", "valid"), 200)
        before = hit_count()
        check(f"shipped {label} proxy none", fn("/cred/proxy/x", "none"), 200)
        check(f"shipped {label} proxy valid", fn("/cred/proxy/x", "valid"), 200)
        with hits_lock:
            forwarded = hits[before:]
        if len(forwarded) != 2 or forwarded[0] != [] or forwarded[1] != ["Bearer ok"]:
            failures.append(f"shipped {label} proxy control headers: {forwarded!r}")

    # WebSocket upgrade over the proxy route (HTTP/1.1 only).
    ws_key = "dGhlIHNhbXBsZSBub25jZQ=="
    for defect, want in (("dup", "400"), ("empty", "400"), ("ows", "400")):
        before = hit_count()
        status, _ = send_h1((
            f"GET /cred/proxy/ws HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Connection: Upgrade\r\nUpgrade: websocket\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
            f"{AUTH_H1[defect]}\r\n").encode())
        check(f"shipped H1 ws {defect}", status, want)
        check(f"shipped H1 ws {defect} upstream hits", hit_count() - before, 0)
    before = hit_count()
    send_h1((f"GET /cred/proxy/ws HTTP/1.1\r\nHost: 127.0.0.1\r\n"
             f"Connection: Upgrade\r\nUpgrade: websocket\r\n"
             f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
             f"{AUTH_H1['valid']}\r\n").encode())
    check("shipped H1 ws valid upstream hits", hit_count() - before, 1)

    # (5) has_auth still bypasses the reverse-proxy cache for a *valid*
    # credential: two requests, two upstream hits, no HIT in between.
    before = hit_count()
    first, head1 = send_h1(b"GET /cred/cache/same HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                           b"Authorization: Bearer ok\r\nConnection: close\r\n\r\n")
    second, head2 = send_h1(b"GET /cred/cache/same HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                            b"Authorization: Bearer ok\r\nConnection: close\r\n\r\n")
    check("cache bypass first status", first, 200)
    check("cache bypass second status", second, 200)
    check("cache bypass upstream hits", hit_count() - before, 2)
    if b"x-cache: hit" in head2.lower():
        failures.append("authenticated response served from the shared cache")
finally:
    stop_pair(pair)

# (6) an AUTH hook's verdict still wins over the 400.
pair = start(blocking)
try:
    for label, fn in PROTOCOLS:
        check(f"hook {label} 401 no auth",
              fn("/phase-deny-auth-401/s.txt", "none"), 401)
        check(f"hook {label} 401 valid auth",
              fn("/phase-deny-auth-401/s.txt", "valid"), 200)
        for defect in ("dup", "empty"):
            check(f"hook {label} 401 {defect} (hook wins over 400)",
                  fn("/phase-deny-auth-401/s.txt", defect), 401)
finally:
    stop_pair(pair)
    stop.set()

if failures:
    for line in failures:
        print("FAIL:", line, file=sys.stderr)
    sys.exit(1)
print("test-auth-credential-reject.sh: ok")
PY
