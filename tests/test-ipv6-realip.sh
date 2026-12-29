#!/usr/bin/env bash
# cycle2231: IPv6 client identity, end to end, on every protocol that
# can carry one.
#
# Background. This build binds IPv4 listeners only, so an IPv6 client
# reaches magnus by exactly one route: a trusted L4 balancer declaring
# one over the PROXY protocol (`PROXY TCP6 ...`, or v2 AF_INET6) on an
# otherwise ordinary IPv4 connection. Until cycle2231 that declaration
# was validated and then discarded, which left the *balancer's* own
# address standing as the connection's client identity -- and since a
# PROXY preamble is only ever read from a peer already in
# `trusted_proxies`, the IPv6 client inherited the balancer's trusted-
# proxy standing and could forge `client_address` with a single
# `X-Forwarded-For:` header. 2.42.0 closed exactly this hole for an
# untrusted *IPv4* client behind the same balancer; this file is the
# IPv6 twin, plus the attribution and keying that follow from it.
#
# Measured before the fix (baseline 2.42.0, see the cycle report):
#   PROXY TCP6 2001:db8::1 + X-Forwarded-For: 203.0.113.9  -> 403
# i.e. the AUTH view adopted the forged address, exactly as if the
# balancer itself had been the client. After the fix: 200, and the
# access log shows client_ip=2001:db8::1.
#
# What is asserted:
#   1. HTTP/1.1 forgery matrix. A forged XFF behind a TCP6/AF_INET6
#      preamble is ignored (200), while the two legitimate shapes still
#      behave exactly as before: a trusted IPv4 tier's XFF is adopted
#      (403) and a plain trusted loopback peer's XFF is adopted (403).
#      The v2 AF_INET6 binary preamble is checked beside the v1 text one,
#      and ::ffff:a.b.c.d is checked as the IPv4 client it denotes.
#   2. The same matrix over prior-knowledge h2c and over TLS+ALPN h2,
#      because the PROXY peek runs ahead of both TLS and the h2 preface
#      and the resolution happens per *stream* there, not per connection.
#   3. HTTP/3: no PROXY protocol exists for QUIC, so the only IPv6 input
#      is a forwarded hop. Asserted as the pair (IPv6 right-most hop ->
#      the forged IPv4 left-hand hop is not adopted; plain IPv4 hop ->
#      adopted), so "not adopted" cannot pass by the hook never running.
#      Since cycle0631 the IPv6 hop itself IS adopted as the client --
#      tests/test-forwarded-ipv6-hop.sh is where that is asserted
#      positively, by access-log `client_ip=`; what stays pinned here is
#      only that the attacker's left-hand hop never is.
#   4. Access-log attribution: client_ip= is the IPv6 literal, not the
#      balancer's address, on H1 and h2c alike.
#   5. Route source_cidr: an IPv4 `action=deny` condition fires for a
#      loopback and for an in-prefix IPv4 client, and does not fire for
#      an IPv6 client -- a family never matches across (cycle0031's
#      magnus_cidr_contains()); an IPv6 deny rule is written as an IPv6
#      prefix, which tests/test-ipv6-cidr.sh and
#      tests/test-forwarded-ipv6-hop.sh cover.
#   6. Rate limiting: two IPv6 clients in one /64 share a bucket (a
#      rotating host cannot mint a fresh bucket per request, nor churn
#      the bounded table), a different /64 gets its own, and neither
#      shares the balancer's.
#
# tests/test-ipv6-identity.c is this file's unit-level sibling: parsing
# and judgement (every IPv6 spelling of a forwarded hop, PROXY framing
# errors, source_cidr, ip_hash, the AUTH view's rendering). Keep new
# *parsing* cases there and new *wiring* cases here.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
blocking_binary="$project_dir/build/magnus-phase-block"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_IPV6_REALIP_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

plain_port=$((port + 320))
tls_port=$((port + 321))
quic_port=$((port + 322))
set_quic_args "$quic_port"

work=$(mktemp -d)
web_root="$work/root"
mkdir -p "$web_root/phase-deny-auth-peer" "$web_root/cidr"
printf 'PEER-BODY\n' >"$web_root/phase-deny-auth-peer/x.txt"
# One file per h2c/log case: the access log is keyed by target, so each
# assertion needs a target of its own, and an *admitted* request has to
# find a real file or the 200 it should get arrives as a 404.
for case_file in h2c-a h2c-b h2c-c h2c-d h2-a h2-b h2-c h2-d \
                 log-v1 log-v2 log-v4 log-h2c; do
  printf 'PEER-BODY\n' >"$web_root/phase-deny-auth-peer/$case_file.txt"
done
printf 'CIDR-BODY\n' >"$web_root/cidr/x.txt"
printf 'ready\n' >"$web_root/hello.txt"

plain_pid=
tls_pid=
rate_pid=

cleanup() {
  local status=$?
  local pid_var pid
  for pid_var in plain_pid tls_pid rate_pid; do
    pid="${!pid_var:-}"
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [ "$status" -ne 0 ]; then
    cat "$work"/magnus-*.log >/tmp/magnus-test-ipv6-realip-failure.log 2>/dev/null \
      || true
    echo "test-ipv6-realip.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-ipv6-realip-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1

# ---- the client ------------------------------------------------------
# One request, optionally prefixed with a PROXY protocol preamble, over
# either HTTP/1.1 or prior-knowledge h2c. curl cannot prepend a preamble
# to its own connection, which is the whole reason this speaks the two
# protocols by hand. h2c is hand-rolled down to HPACK -- literal header
# fields with a literal (never-indexed) name, which nghttp2 accepts
# verbatim -- because only the *request* side needs encoding: the status
# is read back out of the access log, keyed by this request's own unique
# target, rather than by decoding an HPACK response.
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
    """none | v1:<SRC>:<DST> | v2-6:<SRC> | v2-4:<SRC>"""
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
    if __import__('os').environ.get('MAGNUS_TEST_INSECURE') == '1':
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    elif __import__('os').environ.get('MAGNUS_TEST_CA_FILE'):
        context.load_verify_locations(cafile=__import__('os').environ['MAGNUS_TEST_CA_FILE'])
    else:
        context.load_default_certs()
    context.set_alpn_protocols(["h2"])
    sock = context.wrap_socket(sock, server_hostname="localhost")
    if sock.selected_alpn_protocol() != "h2":
        raise SystemExit("ALPN did not negotiate h2")
# "fwd:<value>" sends an RFC 7239 Forwarded field instead of
# X-Forwarded-For; everything else is an X-Forwarded-For value.
field = "x-forwarded-for"
if xff.startswith("fwd:"):
    field, xff = "forwarded", xff[4:]

scheme = "https" if mode == "h2" else "http"

if mode == "h1":
    req = "GET %s HTTP/1.1\r\nHost: t.example\r\n" % path
    if xff != "-":
        req += "%s: %s\r\n" % (field, xff)
    req += "Connection: close\r\n\r\n"
    sock.sendall(req.encode())
else:
    fields = [(":method", "GET"), (":scheme", scheme), (":path", path),
              (":authority", "t.example")]
    if xff != "-":
        fields.append((field, xff))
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
    # The status comes from the access log; this only reports that the
    # connection produced frames at all.
    sys.stdout.write("h2c" if raw else "000")
'
}

# Pulls `status=` for one target out of an access log, newest last. The
# target is unique per case, which is what makes this unambiguous.
log_status() { # <logfile> <target>
  grep -o "target=$2 status=[0-9]*" "$1" | tail -1 | grep -o '[0-9]*$' || true
}
log_client_ip() { # <logfile> <target>
  grep -o "target=$2 status=[0-9]* latency_ms=[0-9.]* client_ip=[^ ]*" "$1" \
    | tail -1 | sed 's/.*client_ip=//' || true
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

# The same over TLS+ALPN h2, whose only difference is that the preamble
# precedes the ClientHello rather than the preface.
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
# One plain listener (HTTP/1.1 + h2c, where the PROXY preamble lives) and
# one TLS listener carrying HTTP/3 for the forwarded-hop half. Route
# order matters only in that the source_cidr deny route must precede
# nothing else that matches /cidr.
route_args=(
  --trusted-proxies 127.0.0.1/32
  --route "path_prefix=/phase-deny-auth-peer; action=static"
  --route "path_prefix=/cidr; source_cidr=127.0.0.0/8; action=deny"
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
  || { echo "magnus did not become ready on $plain_port/$tls_port" >&2; exit 1; }

peer=/phase-deny-auth-peer

# ---- 1. HTTP/1.1 forgery matrix --------------------------------------
# The three controls first: without any preamble the trusted loopback
# peer's XFF *is* adopted (403), an untrusted IPv4 client revealed by the
# preamble cannot forge (200, the 2.42.0 fix), and a trusted IPv4 tier
# behind the balancer still can (403, the legitimate multi-tier shape).
expect_h1 "h1 loopback xff"        none                        "$peer/x.txt" 203.0.113.9 403
expect_h1 "h1 v1 untrusted v4"     'v1:198.51.100.77|127.0.0.1' "$peer/x.txt" 203.0.113.9 200
expect_h1 "h1 v1 trusted v4"       'v1:127.0.0.1|127.0.0.1'     "$peer/x.txt" 203.0.113.9 403
# ...and the IPv6 cases: forgery ignored on v1 TCP6 and v2 AF_INET6.
expect_h1 "h1 v1 tcp6"             'v1:2001:db8::1|2001:db8::2' "$peer/x.txt" 203.0.113.9 200
expect_h1 "h1 v2 af_inet6"         'v2-6:2001:db8::1'           "$peer/x.txt" 203.0.113.9 200
expect_h1 "h1 v1 tcp6 link-local"  'v1:fe80::1|fe80::2'         "$peer/x.txt" 203.0.113.9 200
# An IPv4-mapped source is the IPv4 client it denotes, so it behaves
# exactly like the plain IPv4 cases above -- untrusted cannot forge,
# trusted can.
expect_h1 "h1 v1 mapped untrusted" 'v1:::ffff:198.51.100.77|::ffff:127.0.0.1' \
  "$peer/x.txt" 203.0.113.9 200
expect_h1 "h1 v2 mapped trusted"   'v2-6:::ffff:127.0.0.1'      "$peer/x.txt" 203.0.113.9 403
# A forged *Forwarded* (RFC 7239) element behind the same preamble is
# ignored too -- the gate is the connection's base identity, not which
# header spells the hop.
expect_h1 "h1 v1 tcp6 forwarded" 'v1:2001:db8::1|2001:db8::2' "$peer/x.txt" \
  'fwd:for=203.0.113.9' 200
expect_h1 "h1 loopback forwarded"  none "$peer/x.txt" 'fwd:for=203.0.113.9' 403

# ---- 2. the same over prior-knowledge h2c ----------------------------
expect_h2c "h2c loopback xff"   none                        "$peer/h2c-a.txt" 203.0.113.9 403
expect_h2c "h2c v1 trusted v4"  'v1:127.0.0.1|127.0.0.1'    "$peer/h2c-b.txt" 203.0.113.9 403
expect_h2c "h2c v1 tcp6"        'v1:2001:db8::1|2001:db8::2' "$peer/h2c-c.txt" 203.0.113.9 200
expect_h2c "h2c v2 af_inet6"    'v2-6:2001:db8::1'           "$peer/h2c-d.txt" 203.0.113.9 200
expect_h2  "h2 tls loopback xff"  none                        "$peer/h2-a.txt" 203.0.113.9 403
expect_h2  "h2 tls v1 trusted v4" 'v1:127.0.0.1|127.0.0.1'    "$peer/h2-b.txt" 203.0.113.9 403
expect_h2  "h2 tls v1 tcp6"       'v1:2001:db8::1|2001:db8::2' "$peer/h2-c.txt" 203.0.113.9 200
expect_h2  "h2 tls v2 af_inet6"   'v2-6:2001:db8::1'          "$peer/h2-d.txt" 203.0.113.9 200

# ---- 3. HTTP/3: forwarded hops only ----------------------------------
h3_status() { # <path> <xff>
  QUIC_AUTHORITY=localhost "$h3_client" 127.0.0.1 "$quic_port" "$1" \
    - - - "$2" - | awk '/^status: /{ print $2 }'
}
if http3_enabled; then
got=$(h3_status "$peer/x.txt" 203.0.113.9)
test "$got" = 403 || { echo "h3 plain xff: expected 403, got $got" >&2; exit 1; }
# An IPv6 right-most hop means the *forged* 203.0.113.9 to its left is
# never reached: 200 either way, whether the IPv6 hop resolves (it does,
# since cycle0631) or stops the walk (it did before).
got=$(h3_status "$peer/x.txt" '203.0.113.9, 2001:db8::1')
test "$got" = 200 \
  || { echo "h3 ipv6 right-most hop: expected 200, got $got" >&2; exit 1; }
got=$(h3_status "$peer/x.txt" '203.0.113.9, [2001:db8::1]:443')
test "$got" = 200 \
  || { echo "h3 bracketed ipv6 hop: expected 200, got $got" >&2; exit 1; }
fi
# ...and the same two on HTTP/1.1, so the rule is protocol-independent.
expect_h1 "h1 ipv6 right-most hop" none "$peer/x.txt" '203.0.113.9, 2001:db8::1' 200
expect_h1 "h1 v4-mapped hop"       none "$peer/x.txt" '203.0.113.9, ::ffff:198.51.100.77' 200
# The direction control the pair above needs: with the forged hop as the
# *right-most* one it IS adopted, so a 200 above means "the walk stopped
# or resolved elsewhere", never "the hook is not running on this
# protocol".
expect_h1 "h1 forged hop right-most" none "$peer/x.txt" '2001:db8::1, 203.0.113.9' 403

# ---- 4. access-log attribution ---------------------------------------
client h1 'v1:2001:db8::1|2001:db8::2' "$peer/log-v1.txt" - >/dev/null
client h1 'v2-6:2001:db8::2' "$peer/log-v2.txt" - >/dev/null
client h1 'v1:127.0.0.1|127.0.0.1' "$peer/log-v4.txt" 203.0.113.9 >/dev/null
client h2c 'v1:2001:db8::1|2001:db8::2' "$peer/log-h2c.txt" - >/dev/null
sleep 0.4
for pair in "log-v1.txt 2001:db8::1" "log-v2.txt 2001:db8::2" \
            "log-v4.txt 203.0.113.9" "log-h2c.txt 2001:db8::1"; do
  set -- $pair
  got=$(log_client_ip "$work/magnus-plain.log" "$peer/$1")
  test "$got" = "$2" \
    || { echo "access log $1: expected client_ip=$2, got '${got:-none}'" >&2
         exit 1; }
done

# ---- 5. route source_cidr --------------------------------------------
# The deny condition is an IPv4 prefix: it fires for the loopback peer
# and for an in-prefix client the balancer declares, and does not fire
# for an IPv6 client -- which is why an IPv6-facing deployment enforces
# source denials at the balancer (docs/ARCHITECTURE.md).
expect_h1 "cidr loopback"   none                         /cidr/x.txt - 403
expect_h1 "cidr v4 inside"  'v1:127.0.0.9|127.0.0.1'     /cidr/x.txt - 403
expect_h1 "cidr v4 outside" 'v1:198.51.100.77|127.0.0.1' /cidr/x.txt - 200
expect_h1 "cidr v6"         'v1:2001:db8::1|2001:db8::2' /cidr/x.txt - 200
# ...and an IPv6 client adopted from a *forwarded hop* is judged exactly
# the same way, which is the cycle0631 addition to this assertion: the
# IPv4 prefix does not match it either.
expect_h1 "cidr v6 forwarded hop" none /cidr/x.txt '2001:db8::1' 200
expect_h1 "cidr v6 mapped"  'v1:::ffff:127.0.0.9|::ffff:127.0.0.1' /cidr/x.txt - 403

# ---- 6. rate-limit bucket keying -------------------------------------
# A separate listener, because the bucket table is global state and the
# matrix above must not spend its tokens. `--rate-limit 0.2:1` is one
# token per bucket refilling every five seconds, so "the bucket already
# spent its token" is unambiguous for the whole length of this section
# rather than a race against the refill.
#
# The readiness probes below come from the balancer's own address
# (127.0.0.1, no preamble) and leave *its* bucket empty. The first IPv6
# request then has to be admitted on a bucket of its own -- which is the
# assertion that fails before the fix: a TCP6 client used to be keyed on
# the balancer's address, so it would arrive at an already-empty bucket
# and be answered 429.
rate_port=$((port + 323))
: >"$work/magnus-rate.log"
"$blocking_binary" --port "$rate_port" --root "$web_root" \
  --trusted-proxies 127.0.0.1/32 --rate-limit 0.2:1 \
  2>>"$work/magnus-rate.log" &
rate_pid=$!
rate_ready=
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  rate_code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    "http://127.0.0.1:$rate_port/hello.txt" || true)
  if [ "$rate_code" = 200 ] || [ "$rate_code" = 429 ]; then
    rate_ready=yes
    break
  fi
  sleep 1
done
test -n "$rate_ready" \
  || { echo "rate-limited magnus did not become ready on $rate_port" >&2
       exit 1; }
# Drain the loopback bucket for certain (the probe above may have been
# the request that filled it).
curl --silent --output /dev/null "http://127.0.0.1:$rate_port/hello.txt" || true
loopback_again=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$rate_port/hello.txt" || true)
test "$loopback_again" = 429 \
  || { echo "rate: loopback bucket expected to be empty (429), got" \
            "$loopback_again" >&2; exit 1; }

rate_get() { # <preamble>
  client h1 "$1" /hello.txt - "$rate_port"
}
first=$(rate_get 'v1:2001:db8:1::1|2001:db8::2')
second=$(rate_get 'v1:2001:db8:1::2|2001:db8::2')
other64=$(rate_get 'v1:2001:db8:2::1|2001:db8::2')
test "$first" = 200 \
  || { echo "rate: first IPv6 request expected its own bucket (200), got" \
            "$first" >&2; exit 1; }
test "$second" = 429 \
  || { echo "rate: same-/64 sibling expected 429 (shared bucket), got" \
            "$second" >&2; exit 1; }
test "$other64" = 200 \
  || { echo "rate: different /64 expected its own bucket (200), got" \
            "$other64" >&2; exit 1; }

echo "test-ipv6-realip.sh: ok"
