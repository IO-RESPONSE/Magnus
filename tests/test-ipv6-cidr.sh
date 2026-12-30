#!/usr/bin/env bash
# cycle0031: IPv6 `source_cidr` and `trusted_proxies`, end to end on
# every protocol, with the negative control beside every positive one.
#
# Background. cycle2231 gave the engine an honest, family-tagged client
# identity, so a `PROXY TCP6` client is no longer silently recorded as
# the balancer. It left both *configuration* surfaces IPv4-only, though:
# magnus_route_parse_cidr() rejected an IPv6 prefix outright, so
#
#   - `source_cidr=2001:db8::/32; action=deny` could not be written at
#     all -- an IPv6 source denial had to live on the balancer; and
#   - `trusted_proxies` could not name an IPv6 load balancer, so an
#     IPv6 balancer's `X-Forwarded-For` was never believed.
#
# cycle0031 tags the configured range too (magnus_cidr_t,
# src/magnus_ipaddr.h). This file asserts the wire consequences.
#
# Why each assertion comes in a pair. "Does not match" is the easiest
# result in the world to produce by accident -- a route that never
# matched anything, a hook that never ran, a listener that answered 404
# -- so every negative here sits next to a positive that differs in one
# input only. Specifically:
#
#   1. An IPv6 `source_cidr` deny fires for an IPv6 client inside the
#      prefix (403) and not for one outside it (200), on HTTP/1.1, h2c
#      and TLS h2.
#   2. Cross-family never matches: the same IPv6 deny route does not
#      fire for the IPv4 loopback peer, and `::/0` does not either --
#      while an IPv4 deny route on the same listener still answers 403
#      for that same peer. (That last one is the IPv4-invariance control:
#      if family tagging had broken the IPv4 path, this is where it
#      shows.)
#   3. `::ffff:a.b.c.d/N` normalizes to the IPv4 range it denotes, on
#      the wire: a `::ffff:127.0.0.0/104` route denies the loopback peer
#      exactly as `127.0.0.0/8` does.
#   4. A /128 host route denies that one address and its neighbour's
#      request succeeds.
#   5. `trusted_proxies` may now name an IPv6 balancer: a forwarded
#      `X-Forwarded-For` behind a `PROXY TCP6 <in-prefix>` preamble is
#      adopted (403 from the AUTH hook keyed on 203.0.113.9), and behind
#      an out-of-prefix one it is still ignored (200) -- i.e. the
#      cycle2231 fix is not loosened for clients nobody named.
#   6. HTTP/3: no PROXY protocol exists for QUIC, so the peer is the
#      IPv4 loopback. Asserted as the cross-family pair over H3 (IPv6
#      and `::/0` routes do not fire; the IPv4 and mapped-normalized
#      routes do), which proves the route table is live over H3 and that
#      an IPv6 prefix still does not reach an IPv4 client there.
#   7. Malformed spellings are configuration errors, not truncated
#      prefixes: magnus refuses to start, on `--trusted-proxies`, on
#      `--route source_cidr=`, and in the config file.
#
# tests/test-ipv6-cidr.c is this file's unit-level sibling (parsing
# grammar, every prefix boundary, the randomized differential). Keep new
# *parsing* cases there and new *wiring* cases here.
# tests/test-ipv6-realip.sh owns the cycle2231 identity matrix and is
# deliberately untouched.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
binary="$project_dir/build/magnus"
blocking_binary="$project_dir/build/magnus-phase-block"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_IPV6_CIDR_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

plain_port=$((port + 330))
tls_port=$((port + 331))
quic_port=$((port + 332))
set_quic_args "$quic_port"
reject_port=$((port + 333))

work=$(mktemp -d)
web_root="$work/root"
peer=/phase-deny-auth-peer
mkdir -p "$web_root/deny-v6" "$web_root/deny-v6-host" "$web_root/deny-v6-any" \
         "$web_root/deny-v4" "$web_root/deny-mapped" "$web_root$peer"
for dir in deny-v6 deny-v6-host deny-v6-any deny-v4 deny-mapped \
           phase-deny-auth-peer; do
  # One file per case: an *admitted* request has to find a real file or
  # the 200 it should get arrives as a 404, and the h2/h2c assertions
  # read their status out of the access log keyed by target, so each one
  # needs a target of its own.
  for case_file in x h2c-a h2c-b h2c-c h2-a h2-b h2-c; do
    printf 'BODY\n' >"$web_root/$dir/$case_file.txt"
  done
done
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
    cat "$work"/magnus-*.log >/tmp/magnus-test-ipv6-cidr-failure.log 2>/dev/null \
      || true
    echo "test-ipv6-cidr.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-ipv6-cidr-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1

# ---- the client ------------------------------------------------------
# Lifted from tests/test-ipv6-realip.sh, which needs it for the same
# reason: curl cannot prepend a PROXY preamble to its own connection, so
# HTTP/1.1 and prior-knowledge h2c are spoken by hand. h2c's HPACK is
# literal header fields with a literal (never-indexed) name; only the
# request side needs encoding, since the h2/h2c status is read back out
# of the access log keyed by this request's own unique target.
client() { # <mode h1|h2c|h2> <preamble-spec> <path> <xff> [port]
  local mode="$1" preamble="$2" path="$3" xff="$4" use_port="${5:-$plain_port}"
  [ "$mode" = h2 ] && use_port="${5:-$tls_port}"
  MAGNUS_MODE="$mode" MAGNUS_PREAMBLE="$preamble" MAGNUS_PATH="$path" \
  MAGNUS_XFF="$xff" MAGNUS_PORT="$use_port" \
  python3 -I -c '
import os, socket, struct, sys

mode = os.environ["MAGNUS_MODE"]
spec = os.environ["MAGNUS_PREAMBLE"]
path = os.environ["MAGNUS_PATH"]
xff = os.environ["MAGNUS_XFF"]
port = int(os.environ["MAGNUS_PORT"])

def v6(text):
    return socket.inet_pton(socket.AF_INET6, text)

def preamble(spec):
    """none | v1:<SRC>|<DST> | v2-6:<SRC> | v2-4:<SRC>"""
    if spec == "none":
        return b""
    kind, rest = spec.split(":", 1)
    if kind == "v1":
        src, dst = rest.split("|")
        family = "TCP6" if ":" in src else "TCP4"
        return ("PROXY %s %s %s 51000 443\r\n" % (family, src, dst)).encode()
    sig = bytes([0x0D,0x0A,0x0D,0x0A,0x00,0x0D,0x0A,0x51,0x55,0x49,0x54,0x0A])
    if kind == "v2-6":
        body = v6(rest) + v6("2001:db8::ffff") + struct.pack("!HH", 51000, 443)
        return sig + bytes([0x21, 0x21]) + struct.pack("!H", len(body)) + body
    if kind == "v2-4":
        body = (socket.inet_aton(rest) + socket.inet_aton("127.0.0.1")
                + struct.pack("!HH", 51000, 443))
        return sig + bytes([0x21, 0x11]) + struct.pack("!H", len(body)) + body
    raise SystemExit("bad preamble spec " + spec)

def hpack(name, value):
    name = name.encode(); value = value.encode()
    return (b"\x00" + bytes([len(name)]) + name
            + bytes([len(value)]) + value)

sock = socket.create_connection(("127.0.0.1", port), timeout=5)
# The preamble is plaintext ahead of the TLS ClientHello, which is the
# whole point of the PROXY protocol peek running before SSL_accept().
sock.sendall(preamble(spec))
if mode == "h2":
    import ssl
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # TLS verification ON by default: fixture CA via
    # MAGNUS_TEST_CA_FILE; unverified only on explicit
    # MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
    if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
        context.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
    else:
        context.load_default_certs()
    context.set_alpn_protocols(["h2"])
    sock = context.wrap_socket(sock, server_hostname="localhost")
    if sock.selected_alpn_protocol() != "h2":
        raise SystemExit("ALPN did not negotiate h2")
scheme = "https" if mode == "h2" else "http"

if mode == "h1":
    req = "GET %s HTTP/1.1\r\nHost: t.example\r\n" % path
    if xff != "-":
        req += "x-forwarded-for: %s\r\n" % xff
    req += "Connection: close\r\n\r\n"
    sock.sendall(req.encode())
else:
    fields = [(":method", "GET"), (":scheme", scheme), (":path", path),
              (":authority", "t.example")]
    if xff != "-":
        fields.append(("x-forwarded-for", xff))
    block = b"".join(hpack(n, v) for n, v in fields)
    sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    sock.sendall(struct.pack("!I", 0)[1:] + bytes([0x04, 0x00])
                 + struct.pack("!I", 0))
    sock.sendall(struct.pack("!I", len(block))[1:] + bytes([0x01, 0x05])
                 + struct.pack("!I", 1) + block)

sock.settimeout(3)
chunks = []
try:
    while True:
        data = sock.recv(65536)
        if not data:
            break
        chunks.append(data)
except Exception:
    pass
sock.close()
raw = b"".join(chunks)
if mode == "h1":
    first = raw.split(b"\r\n", 1)[0].decode("latin1")
    sys.stdout.write(first.split(" ")[1] if " " in first else "000")
else:
    sys.stdout.write("h2c" if raw else "000")
'
}

log_status() { # <logfile> <target>
  grep -o "target=$2 status=[0-9]*" "$1" | tail -1 | grep -o '[0-9]*$' || true
}

expect_h1() { # <label> <preamble> <target> <xff> <want-status>
  local got
  got=$(client h1 "$2" "$3" "$4")
  test "$got" = "$5" || {
    echo "$1: expected $5, got $got (preamble=$2 target=$3 xff=$4)" >&2
    exit 1
  }
}

expect_h2c() { # <label> <preamble> <target> <xff> <want-status>
  local got
  client h2c "$2" "$3" "$4" >/dev/null
  sleep 0.3
  got=$(log_status "$work/magnus-plain.log" "$3")
  test "$got" = "$5" || {
    echo "$1: expected $5, got '${got:-no log line}'" \
         "(preamble=$2 target=$3 xff=$4)" >&2
    exit 1
  }
}

expect_h2() { # <label> <preamble> <target> <xff> <want-status>
  local got
  client h2 "$2" "$3" "$4" >/dev/null
  sleep 0.3
  got=$(log_status "$work/magnus-tls.log" "$3")
  test "$got" = "$5" || {
    echo "$1: expected $5, got '${got:-no log line}'" \
         "(preamble=$2 target=$3 xff=$4)" >&2
    exit 1
  }
}

# ---- magnus ----------------------------------------------------------
# `trusted_proxies` names the loopback balancer (without it no PROXY
# preamble is read at all) *and* an IPv6 prefix -- the entry cycle2231
# could not express. The deny routes each own a path prefix of their
# own, so one target maps to exactly one condition.
route_args=(
  --trusted-proxies "127.0.0.1/32,2001:db8:ffff::/48"
  --route "path_prefix=$peer; action=static"
  --route "path_prefix=/deny-v6/; source_cidr=2001:db8::/32; action=deny"
  --route "path_prefix=/deny-v6-host/; source_cidr=2001:db8:1::1/128; action=deny"
  --route "path_prefix=/deny-v6-any/; source_cidr=::/0; action=deny"
  --route "path_prefix=/deny-v4/; source_cidr=127.0.0.0/8; action=deny"
  --route "path_prefix=/deny-mapped/; source_cidr=::ffff:127.0.0.0/104; action=deny"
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
  || { echo "magnus did not become ready on $plain_port/$tls_port" >&2
       cat "$work/magnus-plain.log" >&2 || true
       exit 1; }
# Starting at all is itself the first assertion: an IPv6 `trusted_proxies`
# entry and five IPv6/mapped `source_cidr` routes are accepted by config
# validation, where cycle2231 exited 2 on any of them.

# ---- 1-2. IPv6 source_cidr deny, and cross-family ---------------------
# 2001:db8::/32 on /deny-v6/.
expect_h1 "v6 deny inside"       'v1:2001:db8::1|2001:db8::2'    /deny-v6/x.txt - 403
expect_h1 "v6 deny inside edge"  'v1:2001:db8:ffff::ffff|2001:db8::2' /deny-v6/x.txt - 403
expect_h1 "v6 deny v2 inside"    'v2-6:2001:db8::1'              /deny-v6/x.txt - 403
# ...and one bit outside it is admitted, which is what makes the 403
# above a prefix match rather than "any IPv6 client".
expect_h1 "v6 deny outside"      'v1:2001:db9::1|2001:db8::2'    /deny-v6/x.txt - 200
expect_h1 "v6 deny far outside"  'v1:fe80::1|fe80::2'            /deny-v6/x.txt - 200
# Cross-family: the IPv4 loopback peer is not inside any IPv6 prefix.
expect_h1 "v6 deny vs v4 peer"   none                            /deny-v6/x.txt - 200
expect_h1 "v6 deny vs v4 client" 'v1:198.51.100.77|127.0.0.1'    /deny-v6/x.txt - 200
# ...nor is a v4-mapped source, which *is* the IPv4 client it denotes.
expect_h1 "v6 deny vs mapped"    'v1:::ffff:127.0.0.9|::ffff:127.0.0.1' \
  /deny-v6/x.txt - 200

# ::/0 matches every IPv6 client and no IPv4 one.
expect_h1 "v6 any inside"        'v1:2001:db8::1|2001:db8::2' /deny-v6-any/x.txt - 403
expect_h1 "v6 any link-local"    'v1:fe80::1|fe80::2'         /deny-v6-any/x.txt - 403
expect_h1 "v6 any unspecified"   'v1:::|2001:db8::2'          /deny-v6-any/x.txt - 403
expect_h1 "v6 any vs v4 peer"    none                         /deny-v6-any/x.txt - 200
expect_h1 "v6 any vs v4 client"  'v1:198.51.100.77|127.0.0.1' /deny-v6-any/x.txt - 200

# IPv4 invariance: the same listener's IPv4 deny route behaves exactly
# as it did before family tagging.
expect_h1 "v4 deny loopback"     none                         /deny-v4/x.txt - 403
expect_h1 "v4 deny inside"       'v1:127.0.0.9|127.0.0.1'     /deny-v4/x.txt - 403
expect_h1 "v4 deny outside"      'v1:198.51.100.77|127.0.0.1' /deny-v4/x.txt - 200
expect_h1 "v4 deny vs v6 client" 'v1:2001:db8::1|2001:db8::2' /deny-v4/x.txt - 200

# ---- 3. ::ffff:a.b.c.d/N normalizes to the IPv4 range it denotes ------
# `::ffff:127.0.0.0/104` is `127.0.0.0/8`, so it denies the loopback peer
# and the mapped spelling of it, and no IPv6 client.
expect_h1 "mapped deny loopback" none                         /deny-mapped/x.txt - 403
expect_h1 "mapped deny mapped"   'v1:::ffff:127.0.0.9|::ffff:127.0.0.1' \
  /deny-mapped/x.txt - 403
expect_h1 "mapped deny plain v4" 'v1:127.0.0.9|127.0.0.1'     /deny-mapped/x.txt - 403
expect_h1 "mapped deny outside"  'v1:198.51.100.77|127.0.0.1' /deny-mapped/x.txt - 200
expect_h1 "mapped deny vs v6"    'v1:2001:db8::1|2001:db8::2' /deny-mapped/x.txt - 200

# ---- 4. a /128 host route ---------------------------------------------
expect_h1 "v6 /128 exact"        'v1:2001:db8:1::1|2001:db8::2' \
  /deny-v6-host/x.txt - 403
expect_h1 "v6 /128 neighbour"    'v1:2001:db8:1::2|2001:db8::2' \
  /deny-v6-host/x.txt - 200

# ---- 5. trusted_proxies may name an IPv6 balancer ---------------------
# The AUTH hook on $peer answers 403 when the *effective* client address
# is 203.0.113.9, which only happens if this connection's forwarded
# header was believed. The connection's base identity is the IPv6 source
# the loopback balancer declared, so the question is whether that IPv6
# address is in `trusted_proxies` -- 2001:db8:ffff::/48 is, and nothing
# else here is.
expect_h1 "v6 trusted balancer"  'v1:2001:db8:ffff::9|2001:db8::2' \
  "$peer/x.txt" 203.0.113.9 403
expect_h1 "v6 trusted v2"        'v2-6:2001:db8:ffff::9' \
  "$peer/x.txt" 203.0.113.9 403
# One /48 over: still untrusted, header still ignored. This is the
# cycle2231 guarantee, and it has to survive the new capability.
expect_h1 "v6 untrusted sibling" 'v1:2001:db8:fffe::9|2001:db8::2' \
  "$peer/x.txt" 203.0.113.9 200
expect_h1 "v6 untrusted far"     'v1:2001:db8::1|2001:db8::2' \
  "$peer/x.txt" 203.0.113.9 200
# The IPv4 controls, unchanged: the trusted loopback peer's own header
# is adopted, an untrusted IPv4 client's is not.
expect_h1 "v4 trusted loopback"  none                         "$peer/x.txt" 203.0.113.9 403
expect_h1 "v4 untrusted client"  'v1:198.51.100.77|127.0.0.1' "$peer/x.txt" 203.0.113.9 200

# ---- h2c and TLS h2: the same decisions, per stream -------------------
# The PROXY peek runs ahead of both the h2 preface and the TLS
# ClientHello, and resolution happens per *stream* there rather than per
# connection, so each pair is re-asserted on both.
expect_h2c "h2c v6 deny inside"  'v1:2001:db8::1|2001:db8::2' /deny-v6/h2c-a.txt - 403
expect_h2c "h2c v6 deny outside" 'v1:2001:db9::1|2001:db8::2' /deny-v6/h2c-b.txt - 200
expect_h2c "h2c v6 deny v4 peer" none                         /deny-v6/h2c-c.txt - 200
expect_h2c "h2c v4 deny loopback" none                        /deny-v4/h2c-a.txt - 403
expect_h2c "h2c v6 trusted"      'v1:2001:db8:ffff::9|2001:db8::2' \
  "$peer/h2c-a.txt" 203.0.113.9 403
expect_h2c "h2c v6 untrusted"    'v1:2001:db8:fffe::9|2001:db8::2' \
  "$peer/h2c-b.txt" 203.0.113.9 200

expect_h2 "h2 v6 deny inside"    'v1:2001:db8::1|2001:db8::2' /deny-v6/h2-a.txt - 403
expect_h2 "h2 v6 deny outside"   'v1:2001:db9::1|2001:db8::2' /deny-v6/h2-b.txt - 200
expect_h2 "h2 v6 deny v4 peer"   none                         /deny-v6/h2-c.txt - 200
expect_h2 "h2 v4 deny loopback"  none                         /deny-v4/h2-a.txt - 403
expect_h2 "h2 v6 trusted"        'v1:2001:db8:ffff::9|2001:db8::2' \
  "$peer/h2-a.txt" 203.0.113.9 403
expect_h2 "h2 v6 untrusted"      'v1:2001:db8:fffe::9|2001:db8::2' \
  "$peer/h2-b.txt" 203.0.113.9 200

# ---- 6. HTTP/3 --------------------------------------------------------
# There is no PROXY protocol for QUIC, so the peer here is always the
# IPv4 loopback. The pair below is therefore the cross-family half: the
# IPv6 and `::/0` routes must not fire for it, while the IPv4 and
# mapped-normalized routes on the same listener must -- which is what
# rules out "the route table simply is not consulted over H3".
h3_status() { # <path>
  QUIC_AUTHORITY=localhost "$h3_client" 127.0.0.1 "$quic_port" "$1" \
    - - - - - | awk '/^status: /{ print $2 }'
}
expect_h3() { # <label> <path> <want>
  local got
  got=$(h3_status "$2")
  test "$got" = "$3" || {
    echo "$1: expected $3 over h3, got '${got:-none}' (path=$2)" >&2
    exit 1
  }
}
if http3_enabled; then
expect_h3 "h3 v4 deny loopback"  /deny-v4/x.txt     403
expect_h3 "h3 mapped deny"       /deny-mapped/x.txt 403
expect_h3 "h3 v6 deny vs v4"     /deny-v6/x.txt     200
expect_h3 "h3 v6 any vs v4"      /deny-v6-any/x.txt 200
fi

# ---- 7. malformed spellings are startup errors ------------------------
# Not truncated, not silently unmatchable: magnus refuses to start, and
# says which value it refused. Each of these would otherwise become a
# trust or deny decision over a range nobody wrote.
reject() { # <label> <expect-in-stderr> <args...>
  local label="$1" needle="$2"
  shift 2
  local out rc=0
  out=$(timeout 10 "$binary" --port "$reject_port" --root "$web_root" "$@" \
    2>&1) || rc=$?
  test "$rc" -ne 0 || {
    echo "$label: expected a non-zero exit, got 0 (and it started)" >&2
    exit 1
  }
  case "$out" in
    *"$needle"*) ;;
    *) echo "$label: expected stderr to mention '$needle', got: $out" >&2
       exit 1 ;;
  esac
}
reject "trusted /129"      "invalid CIDR" --trusted-proxies "2001:db8::/129"
reject "trusted zone"      "invalid CIDR" --trusted-proxies "fe80::1%eth0/64"
reject "trusted bracketed" "invalid CIDR" --trusted-proxies "[2001:db8::]/32"
reject "trusted colons"    "invalid CIDR" --trusted-proxies "2001:db8:::/32"
reject "trusted mapped/95" "invalid CIDR" --trusted-proxies "::ffff:10.0.0.0/95"
reject "trusted no prefix" "invalid CIDR" --trusted-proxies "2001:db8::"
reject "trusted v4 /33"    "invalid CIDR" --trusted-proxies "10.0.0.0/33"
reject "trusted mixed bad" "invalid CIDR" \
  --trusted-proxies "127.0.0.1/32,2001:db8::/129"
reject "route /129"        "source_cidr" \
  --route "source_cidr=2001:db8::/129; action=deny"
reject "route zone"        "source_cidr" \
  --route "source_cidr=fe80::1%eth0/64; action=deny"
reject "route bracketed"   "source_cidr" \
  --route "source_cidr=[2001:db8::]/32; action=deny"
reject "route mapped/95"   "source_cidr" \
  --route "source_cidr=::ffff:10.0.0.0/95; action=deny"

# The config-file path validates the same way (a separate parser entry
# point in src/magnus_config.c, sharing the one validator).
cat >"$work/bad.conf" <<EOF
port = $reject_port
root = $web_root
trusted_proxies = 127.0.0.1/32, 2001:db8::/129
EOF
rc=0
out=$(timeout 10 "$binary" --config "$work/bad.conf" 2>&1) || rc=$?
test "$rc" -ne 0 \
  || { echo "config-file /129: expected a non-zero exit, got 0" >&2; exit 1; }
case "$out" in
  *"invalid CIDR"*) ;;
  *) echo "config-file /129: expected 'invalid CIDR', got: $out" >&2; exit 1 ;;
esac

cat >"$work/bad-route.conf" <<EOF
port = $reject_port
root = $web_root
route = source_cidr=2001:db8:::/32; action=deny
EOF
rc=0
out=$(timeout 10 "$binary" --config "$work/bad-route.conf" 2>&1) || rc=$?
test "$rc" -ne 0 \
  || { echo "config-file bad route: expected a non-zero exit, got 0" >&2
       exit 1; }
case "$out" in
  *source_cidr*) ;;
  *) echo "config-file bad route: expected 'source_cidr', got: $out" >&2
     exit 1 ;;
esac

# ...and the accepted IPv6 spellings really are accepted by the
# config-file path too, so the rejections above are not simply "the
# config file refuses every IPv6 prefix".
cat >"$work/good.conf" <<EOF
port = $reject_port
root = $web_root
trusted_proxies = 127.0.0.1/32, 2001:0DB8:FFFF::/48, ::ffff:10.0.0.0/104, ::/0
route = source_cidr=2001:db8::/32; action=deny
route = source_cidr=::1/128; action=deny
EOF
good_log="$work/good.log"
timeout 10 "$binary" --config "$work/good.conf" >"$good_log" 2>&1 &
good_pid=$!
good_ready=
for attempt in 1 2 3 4 5 6 7 8; do
  good_code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    "http://127.0.0.1:$reject_port/hello.txt" || true)
  [ "$good_code" = 200 ] && { good_ready=yes; break; }
  sleep 1
done
kill -TERM "$good_pid" >/dev/null 2>&1 || true
wait "$good_pid" 2>/dev/null || true
test -n "$good_ready" \
  || { echo "config-file good: magnus did not start with IPv6 prefixes" >&2
       cat "$good_log" >&2 || true
       exit 1; }

echo "test-ipv6-cidr.sh: ok"
