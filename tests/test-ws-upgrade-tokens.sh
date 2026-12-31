#!/usr/bin/env bash
# Cycle1431 held item (a), sibling half: the WebSocket upgrade path's own
# Upgrade/Connection header checks are RFC 9110 token-list checks, and they
# behave IDENTICALLY to the h2c path's checks
# (tests/test-h2c-upgrade-tokens.sh) now that both go through the one
# magnus_http_header_has_token() helper.
#
# Why this file exists
# --------------------
# Cycle1431's held item (a) was that magnus_h2c_upgrade_eligible() tested
# its Upgrade field with strcasecmp(value, "h2c") -- a whole-value equality
# test that declined every RFC 9110 7.8 preference list (`Upgrade: h2c,
# h2`). The obvious follow-up question is whether the sibling upgrade path
# -- the WebSocket opening handshake in magnus_proxy_pick_and_start() --
# carried the same shape.
#
# It did not: that path has used
#   magnus_http_header_has_token(parsed, "upgrade", "websocket")
#   && magnus_http_header_has_token(parsed, "connection", "upgrade")
# since cycle1231, i.e. the token helper on BOTH fields all along; h2c was
# the one path still on a whole-value test for Upgrade (and, before
# cycle1231, the one path still on strcasestr for Connection). So no source
# change was needed here -- but "no change needed" is only worth as much as
# the evidence behind it, and nothing pinned the LIST half of the WebSocket
# behaviour: tests/test-pentest.sh RT-28/RT-31 cover the substring and
# truncated-token spoofs (`Connection: not-upgrade`, a padded
# ", websocket_evil" tail) but never a legitimate multi-token Upgrade
# field. This file pins that half, so the two upgrade paths cannot drift
# apart again in the direction cycle1431 found h2c in.
#
# Fixture
# -------
# A tiny HTTP/1.1 upstream (python3) that answers `101 Switching Protocols`
# when it is handed a WebSocket upgrade and `200 OK NO-WS-UPGRADE`
# otherwise -- the same discriminator tests/test-pentest.sh uses. magnus
# proxies /api to it. magnus rewrites the upstream-facing request to a
# canonical single-token `Upgrade: websocket` whatever the client sent, so
# the upstream's answer reflects exactly one thing: whether magnus itself
# classified the client request as a WebSocket handshake.
#
# What is asserted
# ----------------
#   A) Accepted (101 + Sec-WebSocket-Accept): websocket as any member of a
#      preference list, in any case, with/without OWS, leading/trailing
#      comma, split "Upgrade:" header lines in either order, and a token
#      followed by a ',' delimiter in a value long enough to be truncated.
#   B) Declined (200 NO-WS-UPGRADE): websocketx / xwebsocket /
#      websocket-13 / websocket_evil / x-websocket-hint / a list of only
#      spoofs / a value the 191-byte header slot cut exactly after
#      "websocket" / no Upgrade field at all.
#   C) A listed websocket token alone never upgrades: the Connection
#      `upgrade` token, a single canonical Sec-WebSocket-Key and a single
#      Sec-WebSocket-Version: 13 are all still required, and a spoofed
#      Connection token still declines.
#
# This file asserts behaviour that is identical before and after cycle1431
# -- it is a pin, not a regression test for a fix. Run against the 2.38.0
# tree it passes unchanged, which is the point: it is the evidence that the
# sibling path needed no change.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary="$project_dir/build/magnus"
base_port=${MAGNUS_WS_TOKEN_PORT:-${MAGNUS_TEST_PORT:-19080}}
port=$((base_port + 250))
backend_port=$((base_port + 251))

work_dir=$(mktemp -d)
log="$work_dir/magnus.log"
backend_log="$work_dir/backend.log"
server_pid=
backend_pid=

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    for f in "$log" "$backend_log"; do
      [ -f "$f" ] && cp "$f" "/tmp/magnus-test-ws-upgrade-tokens-$(basename "$f")" \
        2>/dev/null || true
    done
    echo "test-ws-upgrade-tokens.sh failed; logs copied to" \
         "/tmp/magnus-test-ws-upgrade-tokens-*.log" >&2
  fi
  for pid in "$server_pid" "$backend_pid"; do
    [ -n "$pid" ] && { kill -TERM "$pid" >/dev/null 2>&1 || true; \
                       wait "$pid" 2>/dev/null || true; }
  done
  rm -rf "$work_dir"
}
trap cleanup EXIT

printf '%s\n' 'ws token fixture' >"$work_dir/hello.txt"

# ---- upstream: 101 on a WebSocket upgrade, 200 NO-WS-UPGRADE otherwise --
cat >"$work_dir/backend.py" <<'PY'
import socket, sys, threading, hashlib, base64

port = int(sys.argv[1])

def serve(conn):
    try:
        conn.settimeout(5)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf += chunk
        head = buf.split(b"\r\n\r\n", 1)[0].decode("latin1").split("\r\n")
        headers = {}
        for line in head[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if headers.get("upgrade", "").lower() == "websocket":
            case = head[0].split()[1].split("/")[-1]
            key = headers["sec-websocket-key"].encode()
            accept = base64.b64encode(hashlib.sha1(
                key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            fields = {
                "upgrade": b"Upgrade: WebSocket",
                "connection": b"Connection: keep-alive, Upgrade",
                "accept": b"Sec-WebSocket-Accept: " + accept,
            }
            if case.startswith("missing-"):
                del fields[case[8:]]
            if case == "bad":
                fields["accept"] = b"Sec-WebSocket-Accept: " + accept.swapcase()
            if case == "duplicate":
                fields["extra"] = fields["accept"]
            if case == "length":
                fields["extra"] = b"Content-Length: 0"
            if case == "transfer":
                fields["extra"] = b"Transfer-Encoding: chunked"
            if case == "spoof":
                fields["connection"] = b"Connection: not-upgrade"
            if case.startswith("proto"):
                fields["extra"] = b"Sec-WebSocket-Protocol: Chat"
            greeting = b"\x81\x14GREETING_FROM_SERVER" if case in ("greet", "both") else b""
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                         + b"\r\n".join(fields.values()) + b"\r\n\r\n" + greeting)
            if case == "control":
                # Masked Ping("p"), then Close(1000). Verify both wire images.
                if conn.recv(7, socket.MSG_WAITALL) == bytes.fromhex("89811234567862"):
                    conn.sendall(b"\x8a\x01p")
                if conn.recv(8, socket.MSG_WAITALL) == bytes.fromhex("88821234567811dc"):
                    conn.sendall(b"\x88\x02\x03\xe8")
            if case in ("early", "both"):
                conn.settimeout(1)
                frame = conn.recv(11, socket.MSG_WAITALL)
                if frame == bytes.fromhex("818512345678775524146b"):
                    conn.sendall(b"\x81\x0aECHO:early")
            return
        body = b"NO-WS-UPGRADE"
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n" + body
        )
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", port))
listener.listen(64)
sys.stderr.write("backend ready\n")
sys.stderr.flush()
while True:
    conn, _ = listener.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
PY

python3 -I "$work_dir/backend.py" "$backend_port" 2>"$backend_log" &
backend_pid=$!
for _ in $(seq 1 60); do
  grep -q 'backend ready' "$backend_log" 2>/dev/null && break
  sleep 0.1
done
grep -q 'backend ready' "$backend_log"

cat >"$work_dir/magnus.conf" <<EOF
port = $port
root = $work_dir
upstream = 127.0.0.1:$backend_port
health_check_interval_seconds = 3600
health_check_failure_threshold = 100
route = path_prefix=/api; action=proxy
EOF

"$binary" --config "$work_dir/magnus.conf" 2>"$log" &
server_pid=$!
for _ in $(seq 1 60); do
  curl --silent --fail --output /dev/null "http://127.0.0.1:$port/healthz" \
    && break
  sleep 0.1
done
curl --silent --fail --output /dev/null "http://127.0.0.1:$port/healthz"

python3 -I - "$port" <<'PY'
import socket, sys

port = int(sys.argv[1])
KEY = "dGhlIHNhbXBsZSBub25jZQ=="

# RT-160. Read upgraded streams through EOF to catch duplicate frames.
errors = []
for case in ("control", "greet", "early", "both", "proto-ok", "bad", "missing-accept", "duplicate",
             "missing-upgrade", "missing-connection", "spoof", "length",
             "transfer", "proto", "proto-case"):
    offer = {"proto-case": b"chat", "proto-ok": b"other, Chat"}.get(case)
    req = (f"GET /api/{case} HTTP/1.1\r\nHost: localhost\r\n"
           "Connection: Upgrade\r\nUpgrade: websocket\r\n"
           "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
           "Sec-WebSocket-Version: 13\r\n").encode()
    if offer:
        req += b"Sec-WebSocket-Protocol: " + offer + b"\r\n"
    req += b"\r\n"
    expected = b""
    if case in ("greet", "both"):
        expected += b"\x81\x14GREETING_FROM_SERVER"
    if case in ("early", "both"):
        mask = bytes.fromhex("12345678")
        req += b"\x81\x85" + mask + bytes(b ^ mask[i % 4] for i,b in enumerate(b"early"))
        expected += b"\x81\x0aECHO:early"
    with socket.create_connection(("127.0.0.1", port), timeout=4) as sock:
        sock.sendall(req)
        raw = sock.makefile("rb")
        with raw:
            head = raw.readline()
            while raw.readline() not in (b"\r\n", b""):
                pass
            if case == "control":
                assert b" 101 " in head, head
                sock.sendall(bytes.fromhex("89811234567862"))
                assert raw.read(3) == b"\x8a\x01p"
                sock.sendall(bytes.fromhex("88821234567811dc"))
                expected = b"\x88\x02\x03\xe8"
            ok = bool(expected) or case == "proto-ok"
            tail = raw.read() if b" 101 " in head else b""
            print("RT-160", case, head.strip(), tail)
            if (b" 101 " if ok else b" 502 ") not in head or tail != expected:
                errors.append(case)
assert not errors, errors

def status(upgrade, extra=("Connection: Upgrade",),
           key=KEY, version="13"):
    """One raw HTTP/1.1 GET /api/ws; returns (status code, lowered head)."""
    req = ["GET /api/ws HTTP/1.1", "Host: 127.0.0.1"]
    if upgrade is not None:
        req.append("Upgrade: " + upgrade)
    req.extend(extra)
    if key is not None:
        req.append("Sec-WebSocket-Key: " + key)
    if version is not None:
        req.append("Sec-WebSocket-Version: " + version)
    blob = ("\r\n".join(req) + "\r\n\r\n").encode("ascii")
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        s.sendall(blob)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        head = buf.split(b"\r\n\r\n", 1)[0].decode("latin1")
        line = head.split("\r\n", 1)[0]
        parts = line.split(" ")
        assert parts[0].startswith("HTTP/1."), "not an HTTP/1.x response: %r" % line
        return parts[1], head.lower()
    finally:
        s.close()

failures = []
def check(label, expected, actual):
    if actual != expected:
        failures.append("%s: expected %s, got %s" % (label, expected, actual))

# ---- A) websocket as a member of a token list is accepted ---------------
accept = [
    ("exact",             "websocket"),
    ("uppercase",         "WebSocket"),
    ("websocket first",   "websocket, h2c"),
    ("no OWS",            "websocket,h2c"),
    ("websocket last",    "h2c, websocket"),
    ("after HTTP/1.1",    "HTTP/1.1, websocket"),
    ("OWS around member", "h2c ,  websocket"),
    ("trailing comma",    "websocket,"),
    ("leading comma",     ", websocket"),
    ("tab OWS",           "h2c,\twebsocket"),
    # Followed by a ',' delimiter, so the 191-byte header slot cutting the
    # tail cannot shorten this token into a different one.
    ("before a truncating tail", "websocket, " + "x" * 300),
]
for label, upgrade in accept:
    code, head = status(upgrade)
    check("A/" + label, "101", code)
    if code == "101" and "sec-websocket-accept:" not in head:
        failures.append("A/%s: 101 without Sec-WebSocket-Accept" % label)

# RFC 9110 5.3: repeated field == comma-joined single field, both orders.
code, _ = status("websocket", extra=("Upgrade: h2c", "Connection: Upgrade"))
check("A/split websocket then h2c", "101", code)
code, _ = status("h2c", extra=("Upgrade: websocket", "Connection: Upgrade"))
check("A/split h2c then websocket", "101", code)

# ---- B) truncated / extended / embedded token spoofs are declined -------
decline = [
    ("extended right",    "websocketx"),
    ("extended left",     "xwebsocket"),
    ("hyphen suffix",     "websocket-13"),
    ("underscore suffix", "websocket_evil"),
    ("embedded",          "x-websocket-hint"),
    ("list of spoofs",    "awebsocket, websocketx"),
    ("h2c only",          "h2c"),
    # "a"*180 + ", websocket" is exactly 191 stored bytes, so the real
    # field continued past the slot: magnus_http_header_has_token()'s
    # value_truncated branch must refuse the cut trailing token.
    ("truncated to websocket", "a" * 180 + ", websocketEVILEVIL"),
    ("no upgrade field",  None),
]
for label, upgrade in decline:
    code, _ = status(upgrade)
    check("B/" + label, "200", code)

# ---- C) the rest of the handshake rule still gates a listed token -------
check("C/list, no connection token", "200",
      status("websocket, h2c", extra=("Connection: keep-alive",))[0])
check("C/list, spoofed connection token", "200",
      status("websocket, h2c", extra=("Connection: not-upgrade",))[0])
check("C/list, no key", "200", status("websocket, h2c", key=None)[0])
check("C/list, bad key", "200",
      status("websocket, h2c", key="not-base64")[0])
check("C/list, no version", "200", status("websocket, h2c", version=None)[0])
check("C/list, version 8", "200", status("websocket, h2c", version="8")[0])

if failures:
    for line in failures:
        print("test-ws-upgrade-tokens.sh: " + line, file=sys.stderr)
    sys.exit(1)
print("ws-upgrade-tokens: Upgrade/Connection token checks ok "
      "(%d accept, %d decline)" % (len(accept) + 2, len(decline) + 6))
PY
