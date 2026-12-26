#!/usr/bin/env bash
# Cycle1231 held item (c) + cycle1431 held item (a):
# magnus_h2c_upgrade_eligible()'s BOTH header checks -- Connection and
# Upgrade -- are RFC 9110 token-list checks (magnus_http_header_has_token),
# not a substring search and not a whole-value equality test.
#
# Part 2 -- cycle1431 held item (a): the Upgrade check
# ----------------------------------------------------
# The Upgrade check was a whole-value equality test:
#
#     upgrade_header = magnus_http_header_find(parsed, "upgrade");
#     if (upgrade_header == NULL || strcasecmp(upgrade_header, "h2c") != 0)
#         return false;
#
# RFC 9110 7.8 makes Upgrade a comma-separated list of protocol names in
# descending preference order, so every spec-legal priority list a real
# client may send was declined: `Upgrade: h2c, h2`, `Upgrade: HTTP/1.1,
# h2c`, `Upgrade: h2c , websocket`, and -- because
# magnus_http_header_find() returns only the FIRST occurrence -- the split
# form RFC 9110 5.3 permits (`Upgrade: h2c` + `Upgrade: websocket` as two
# header lines). Those requests were silently served as ordinary HTTP/1.1.
#
# Unlike the Connection half above this is a false-NEGATIVE-only bug:
# equality is strictly narrower than a token match, so nothing that should
# have been refused was ever accepted. The fix must therefore not widen
# acceptance beyond the token: the truncated/extended spoofs (`h2cx`,
# `xh2c`, `h2c-draft`, and an over-long value the 191-byte header slot cut
# right after "h2c") stay declined, and 101 still additionally requires
# the Connection `upgrade` token AND an HTTP2-Settings header that really
# base64url-decodes. Section D below pins all three halves.
#
# The sibling upgrade path (WebSocket) already used the token helper for
# BOTH its Upgrade and Connection checks, so nothing there changed --
# tests/test-ws-upgrade-tokens.sh pins that it behaves identically.
#
# Part 1 -- cycle1231 held item (c): the Connection check
# -------------------------------------------------------
# What was wrong
# --------------
# The Connection check was:
#
#     connection_header = magnus_http_header_find(parsed, "connection");
#     if (connection_header == NULL
#         || strcasestr(connection_header, "upgrade") == NULL) return false;
#
# which is wrong in both directions:
#
#   * False positive -- any value merely CONTAINING the seven characters
#     "upgrade" satisfied it: `Connection: upgraded`, `Connection:
#     not-upgrade`, `Connection: x-upgrade-hint`. Such a request does not
#     request a protocol upgrade at all, yet magnus answered `101 Switching
#     Protocols` and switched the connection to cleartext HTTP/2. The client
#     is then talking HTTP/1.1 to a server that has stopped speaking it --
#     protocol state nobody asked for, reachable by any client on the plain
#     listener with a single header. The same truncated-token shape the
#     WebSocket handshake was hardened against earlier
#     (magnus_proxy_pick_and_start(), which has used the token helper all
#     along -- this was the one upgrade path left on strcasestr).
#   * False negative -- magnus_http_header_find() returns only the FIRST
#     occurrence of the field, so the split form RFC 9110 5.3 explicitly
#     permits ("Connection: keep-alive" and "Connection: Upgrade" as two
#     separate header lines, which is what several HTTP/1.1 clients emit)
#     was not recognized and the upgrade was silently declined.
#
# What is asserted
# ----------------
#   A) Accepted (101 Switching Protocols):
#        Connection: Upgrade
#        Connection: UPGRADE                 (token match is case-insensitive)
#        Connection: keep-alive, Upgrade     (comma list)
#        Connection: keep-alive ,  upgrade   (OWS around the list member)
#        Connection: keep-alive / Connection: Upgrade   (split header lines)
#   B) Declined -- ordinary HTTP/1.1 200, never 101:
#        Connection: upgraded                (token extended on the right)
#        Connection: not-upgrade             (token extended on the left)
#        Connection: x-upgrade-hint          (token embedded)
#        Connection: upgrade-insecure-requests
#        Connection: keep-alive              (no upgrade token at all)
#        (and: no Connection header at all)
#   C) The non-Connection parts of the eligibility rule are unchanged --
#      a correct Connection: Upgrade with a missing or undecodable
#      HTTP2-Settings, or with a non-h2c Upgrade token, still declines.
#   D) (cycle1431) The Upgrade field is itself a token list:
#        D1 accepted (101): h2c anywhere in a preference list, in any case,
#           with/without OWS, with a leading/trailing comma, and before a
#           tail long enough to truncate the stored value.
#        D2 accepted (101): split "Upgrade:" header lines, either order.
#        D3 declined (200): h2cx / xh2c / h2c-draft / h2c_evil / x-h2c-hint
#           / h2 / a list of only spoofs / a value the 191-byte slot cut
#           exactly after "h2c".
#        D4 declined (200): a legitimate h2c LIST that is missing the
#           Connection token, missing HTTP2-Settings, carries undecodable
#           HTTP2-Settings, or spoofs the Connection token.
#
# Negative control for part 2 (2.38.0 tree, before cycle1431's src change)
# -----------------------------------------------------------------------
# Measured: exactly 10 assertions fail, every one of them a D1/D2 accept
# case whose Upgrade field is not literally the single token "h2c":
#   D1/h2c first, D1/no OWS, D1/h2c last, D1/after HTTP/1.1,
#   D1/OWS around member, D1/trailing comma, D1/leading comma, D1/tab OWS,
#   D1/h2c before a truncating tail      expected 101, got 200
#   D2/split websocket then h2c          expected 101, got 200
# D1/exact and D1/uppercase pass (strcasecmp is case-insensitive too), and
# so does D2/split h2c then websocket -- there the h2c line happens to be
# the first occurrence, the only one magnus_http_header_find() ever saw.
# Every D3 decline and every D4 decline passes unchanged on the pre-fix
# tree, which is what makes this a false-negative-only widening.
#
# Negative control for part 1 (2.37.0 tree, before cycle1231's src change)
# -----------------------------------------------------------------------
# Exactly 7 assertions fail, all of them the ones that change was about:
#   A/split headers       expected 101, got 200   (false negative)
#   B/upgraded            expected 200, got 101   (false positive)
#   B/not-upgrade         expected 200, got 101
#   B/embedded            expected 200, got 101
#   B/upgrade-insecure    expected 200, got 101
#   B/upgraded in a list  expected 200, got 101
#   B/split, all spoofed  expected 200, got 101
# Everything else -- A's other six forms (including "split reversed", which
# the old code happened to accept because the upgrade token came first) and
# all of C -- passes unchanged on the pre-fix tree.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary="$project_dir/build/magnus"
base_port=${MAGNUS_H2C_TOKEN_PORT:-${MAGNUS_TEST_PORT:-19080}}
port=$((base_port + 240))

work_dir=$(mktemp -d)
log="$work_dir/magnus.log"
server_pid=

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ] && [ -f "$log" ]; then
    cp "$log" /tmp/magnus-test-h2c-upgrade-tokens.log 2>/dev/null || true
    echo "test-h2c-upgrade-tokens.sh failed; log copied to" \
         "/tmp/magnus-test-h2c-upgrade-tokens.log" >&2
  fi
  if [ -n "$server_pid" ]; then
    kill -TERM "$server_pid" >/dev/null 2>&1 || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work_dir"
}
trap cleanup EXIT

printf '%s\n' 'h2c token fixture' >"$work_dir/hello.txt"

"$binary" --port "$port" --root "$work_dir" 2>"$log" &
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

# A real, decodable HTTP2-Settings payload (base64url, unpadded): three
# SETTINGS entries. Only its decodability matters here -- the Connection
# header is what each case varies.
SETTINGS = "AAMAAABkAAQAoAAAAAIAAAAA"

def status_line(headers, settings=SETTINGS, upgrade="h2c"):
    """Send one HTTP/1.1 GET with the given raw header lines and return
    the status line of the first response byte-for-byte."""
    req = ["GET /hello.txt HTTP/1.1", "Host: 127.0.0.1"]
    if upgrade is not None:
        req.append("Upgrade: " + upgrade)
    req.extend(headers)
    if settings is not None:
        req.append("HTTP2-Settings: " + settings)
    blob = ("\r\n".join(req) + "\r\n\r\n").encode("ascii")
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        s.sendall(blob)
        buf = b""
        while b"\r\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf.split(b"\r\n", 1)[0].decode("latin1")
    finally:
        s.close()

def code(headers, **kw):
    line = status_line(headers, **kw)
    parts = line.split(" ")
    assert parts[0].startswith("HTTP/1."), "not an HTTP/1.x response: %r" % line
    return parts[1]

failures = []
def check(label, expected, actual):
    if actual != expected:
        failures.append("%s: expected %s, got %s" % (label, expected, actual))

# ---- A) legitimate forms are accepted ------------------------------------
accept = [
    ("plain",            ["Connection: Upgrade"]),
    ("uppercase",        ["Connection: UPGRADE"]),
    ("comma list",       ["Connection: keep-alive, Upgrade"]),
    ("comma list + OWS", ["Connection: keep-alive ,  upgrade"]),
    ("trailing comma",   ["Connection: Upgrade,"]),
    # RFC 9110 5.3: a field present more than once is the same as the
    # comma-joined single field. magnus_http_header_find() saw only the
    # first line, so this was the false-negative half of the old bug.
    ("split headers",    ["Connection: keep-alive", "Connection: Upgrade"]),
    ("split reversed",   ["Connection: Upgrade", "Connection: keep-alive"]),
]
for label, headers in accept:
    check("A/" + label, "101", code(headers))

# ---- B) truncated / extended / embedded token spoofs are declined --------
decline = [
    ("upgraded",            ["Connection: upgraded"]),
    ("not-upgrade",         ["Connection: not-upgrade"]),
    ("embedded",            ["Connection: x-upgrade-hint"]),
    ("upgrade-insecure",    ["Connection: upgrade-insecure-requests"]),
    ("upgraded in a list",  ["Connection: keep-alive, upgraded"]),
    ("split, all spoofed",  ["Connection: upgraded", "Connection: not-upgrade"]),
    ("keep-alive only",     ["Connection: keep-alive"]),
    ("no connection field", []),
]
for label, headers in decline:
    check("B/" + label, "200", code(headers))

# ---- C) the rest of the eligibility rule is unchanged --------------------
check("C/no settings header", "200",
      code(["Connection: Upgrade"], settings=None))
check("C/empty settings header", "200",
      code(["Connection: Upgrade"], settings=""))
check("C/undecodable settings", "200",
      code(["Connection: Upgrade"], settings="!!!not-base64url!!!"))
check("C/non-h2c upgrade token", "200",
      code(["Connection: Upgrade"], upgrade="websocket"))
check("C/no upgrade header", "200",
      code(["Connection: Upgrade"], upgrade=None))

# ---- D) cycle1431 held item (a): the Upgrade field is a token LIST ------
# D1) h2c anywhere in a spec-legal preference list is accepted. Every one
#     of these answered 200 before the fix (strcasecmp whole-value test).
upgrade_accept = [
    ("exact",              "h2c"),
    ("uppercase",          "H2C"),
    ("h2c first",          "h2c, h2"),
    ("no OWS",             "h2c,h2"),
    ("h2c last",           "h2, h2c"),
    ("after HTTP/1.1",     "HTTP/1.1, h2c"),
    ("OWS around member",  "h2c ,  websocket"),
    ("trailing comma",     "h2c,"),
    ("leading comma",      ", h2c"),
    ("tab OWS",            "h2,\th2c"),
    # A token that is followed by a ',' delimiter was not cut by the
    # 191-byte header slot, so it still matches even in a truncated value.
    ("h2c before a truncating tail", "h2c, " + "x" * 300),
]
for label, upgrade in upgrade_accept:
    check("D1/" + label, "101", code(["Connection: Upgrade"], upgrade=upgrade))

# D2) split Upgrade header lines -- RFC 9110 5.3 says a repeated field is
#     the comma-joined single field; magnus_http_header_find() saw only the
#     first line, so this was declined before the fix in both orders.
check("D2/split h2c then websocket", "101",
      code(["Upgrade: websocket", "Connection: Upgrade"], upgrade="h2c"))
check("D2/split websocket then h2c", "101",
      code(["Upgrade: h2c", "Connection: Upgrade"], upgrade="websocket"))

# D3) truncated / extended / embedded token spoofs stay declined -- the
#     half of the behaviour the widening must NOT break. "a"*186 + ", h2c"
#     is exactly 191 stored bytes: the value_truncated fail-closed branch
#     in magnus_http_header_has_token() is what refuses the last one, since
#     the real field continued past the slot with "EVILEVILEVIL".
upgrade_decline = [
    ("extended right",   "h2cx"),
    ("extended left",    "xh2c"),
    ("hyphen suffix",    "h2c-draft"),
    ("underscore suffix","h2c_evil"),
    ("embedded",         "x-h2c-hint"),
    ("h2 only",          "h2"),
    ("list of spoofs",   "ah2c, bh2c, h2cx"),
    ("truncated to h2c", "a" * 186 + ", h2cEVILEVILEVIL"),
]
for label, upgrade in upgrade_decline:
    check("D3/" + label, "200", code(["Connection: Upgrade"], upgrade=upgrade))

# D4) a listed h2c token alone never switches protocol: the Connection
#     token and a decodable HTTP2-Settings are still both required.
check("D4/list, no connection token", "200",
      code(["Connection: keep-alive"], upgrade="h2c, h2"))
check("D4/list, no settings", "200",
      code(["Connection: Upgrade"], upgrade="h2c, h2", settings=None))
check("D4/list, undecodable settings", "200",
      code(["Connection: Upgrade"], upgrade="h2c, h2",
           settings="!!!not-base64url!!!"))
check("D4/list, spoofed connection token", "200",
      code(["Connection: not-upgrade"], upgrade="h2c, h2"))

if failures:
    for line in failures:
        print("test-h2c-upgrade-tokens.sh: " + line, file=sys.stderr)
    sys.exit(1)
print("h2c-upgrade-tokens: Connection+Upgrade token checks ok "
      "(%d accept, %d decline)"
      % (len(accept) + len(upgrade_accept) + 2,
         len(decline) + 5 + len(upgrade_decline) + 4))
PY
