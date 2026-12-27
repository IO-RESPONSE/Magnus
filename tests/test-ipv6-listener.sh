#!/usr/bin/env bash
# cycle0831: the direct IPv6 listener, end to end, with the negative
# control beside every positive one.
#
# Background. Through 2.47.0 every network socket() in the engine was
# AF_INET, so an IPv6 client could only reach Magnus through a trusted
# balancer's PROXY preamble -- the limitation docs/ARCHITECTURE.md
# recorded. `listen_address` binds the HTTP/HTTPS listener to an IPv6
# address directly. This file asserts the wire consequences; its
# unit-level sibling tests/test-ipv6-listener.c owns the bind-address
# grammar and the peer-identity conversion.
#
# Why each assertion comes in a pair. "Refused" and "not matched" are the
# two easiest results in the world to produce by accident -- a listener
# that never bound, a route that never matched, a server that died at
# startup -- so every negative here sits beside a positive differing in
# one input only:
#
#   1. A `listen_address = ::` listener answers 200 over IPv6, on
#      HTTP/1.1, cleartext h2c and TLS h2, and the access log attributes
#      the request to the IPv6 peer (`client_ip=::1`), not to 0.0.0.0 or
#      to the IPv4 loopback.
#   2. Dual-stack is the default and is explicit: the same `::` listener
#      also answers 200 to an IPv4 peer, logged as `client_ip=127.0.0.1`
#      -- the mapped-peer normalization rule -- while
#      `listen_v6only = on` on an otherwise identical listener refuses
#      that same IPv4 connection outright. Neither outcome may depend on
#      the host's net.ipv6.bindv6only sysctl, which is what setting
#      IPV6_V6ONLY unconditionally buys.
#   3. `source_cidr` judges the *direct* IPv6 peer: an IPv6 deny route
#      fires for the IPv6 loopback peer (403) and the IPv4 peer on the
#      same dual-stack listener is admitted (200), while an IPv4 deny
#      route on that same listener does the exact opposite. That second
#      half is the IPv4-invariance control: if mapped normalization had
#      broken, `127.0.0.0/8` would have stopped matching the moment
#      `listen_address = ::` was set.
#   4. Forgery: an untrusted *direct* IPv6 peer's `X-Forwarded-For` and
#      `Forwarded` are ignored (the AUTH hook keyed on 203.0.113.9
#      admits -> 200), and the same request from a peer whose address
#      IS in `trusted_proxies` is adopted (403). This is the pair that
#      proves the accept-time trust gate really asks the family-tagged
#      question: before cycle0831 an IPv6 peer's identity reached that
#      gate as 0.0.0.0, so a `0.0.0.0/0` trusted_proxies entry would have
#      trusted every IPv6 client on the box.
#   5. A specific literal is a scope, not a decoration:
#      `listen_address = 127.0.0.1` refuses IPv6, `listen_address = ::1`
#      refuses IPv4, and a config with no `listen_address` at all still
#      answers IPv4 exactly as it always did.
#   6. Malformed values are startup errors, not listeners on INADDR_ANY
#      -- on the CLI flag and in the config file.
#   7. Restart-only: a SIGHUP whose config changes `listen_address` is
#      refused and the running listener is untouched, because the socket
#      is bound once and a reload cannot rebind it.
#   8. Under magnusd: a supervised child bound to `[::1]` passes its
#      supervisor's health probe. The probe was an unconditional
#      127.0.0.1 connect() before this cycle, which would have read a
#      perfectly healthy IPv6-only child as "startup failed".
#
# Out of scope here, deliberately, and recorded as such: the QUIC/H3 UDP
# listener, the L4 TCP stream listener and the UDP passthrough listener
# are all still AF_INET, so there is no IPv6 H3/stream/UDP case to
# assert -- tests/test-ipv6-cidr.sh section 6 already covers H3's
# IPv4-peer behaviour.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary="$project_dir/build/magnus"
blocking_binary="$project_dir/build/magnus-phase-block"
magnusd_binary="$project_dir/build/magnusd"
port=${MAGNUS_IPV6_LISTENER_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

dual_port=$((port + 340))
tls_port=$((port + 341))
v6only_port=$((port + 342))
trusted_port=$((port + 343))
v4only_port=$((port + 344))
v6host_port=$((port + 345))
legacy_port=$((port + 346))
reject_port=$((port + 347))
reload_port=$((port + 348))
magnusd_port=$((port + 349))

# A host with IPv6 disabled outright cannot run any of this. Skipping is
# the honest outcome there: failing would report a product defect for a
# kernel configuration.
if ! python3 -I -c '
import socket, sys
try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.bind(("::1", 0))
    s.close()
except OSError:
    sys.exit(1)
' 2>/dev/null; then
  echo "test-ipv6-listener.sh: skipped (host has no usable IPv6 loopback)"
  exit 0
fi

work=$(mktemp -d)
web_root="$work/root"
peer=/phase-deny-auth-peer
mkdir -p "$web_root/deny-v6" "$web_root/deny-v4" "$web_root$peer"
for dir in deny-v6 deny-v4 phase-deny-auth-peer; do
  # One file per case: an admitted request must find a real file or the
  # 200 it should get arrives as a 404.
  for case_file in x y z h2c h2; do
    printf 'BODY\n' >"$web_root/$dir/$case_file.txt"
  done
done
printf 'ready\n' >"$web_root/hello.txt"

pids=()

# Section 8 runs a real magnusd, which owns a tree of its own (a magnus
# child plus three cells). SIGKILLing the supervisor orphans that tree to
# init, where it outlives this script holding ports and the harness's own
# flock fd -- exactly hole 1 of tests/test-workers-lifecycle.sh. So the
# teardown sweeps by argv instead of by remembered pid: every process in
# the tree carries $work in its command line (config, socket, audit,
# rollback and cell paths all live there), and the path is passed through
# the environment so the awk invocation itself never matches.
tree_pids() {
  ps -eo pid=,args= \
    | work="$work" awk 'index($0, ENVIRON["work"]) > 0 { print $1 }'
}

cleanup() {
  local status=$?
  local pid
  for pid in ${pids[@]+"${pids[@]}"}; do
    kill -TERM "$pid" >/dev/null 2>&1 || true
  done
  for pid in $(tree_pids); do
    [ "$pid" = "$$" ] && continue
    kill -TERM "$pid" >/dev/null 2>&1 || true
  done
  # A supervisor needs a moment to drain its own tree before being shot.
  sleep 1
  for pid in $(tree_pids); do
    [ "$pid" = "$$" ] && continue
    kill -KILL "$pid" >/dev/null 2>&1 || true
  done
  for pid in ${pids[@]+"${pids[@]}"}; do
    kill -KILL "$pid" >/dev/null 2>&1 || true
    wait "$pid" 2>/dev/null || true
  done
  if [ "$status" -ne 0 ]; then
    cat "$work"/*.log >/tmp/magnus-test-ipv6-listener-failure.log 2>/dev/null \
      || true
    echo "test-ipv6-listener.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-ipv6-listener-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1

wait_ready() { # <url> [curl-args...]
  local url="$1"; shift
  local attempt code
  for attempt in $(seq 1 25); do
    code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
      "$@" "$url" 2>/dev/null || true)
    [ "$code" = 200 ] && return 0
    sleep 0.4
  done
  return 1
}

status_of() { # <url> [curl-args...]
  local url="$1"; shift
  curl --silent --max-time 5 --output /dev/null --write-out '%{http_code}' \
    "$@" "$url" 2>/dev/null || true
}

expect() { # <label> <want> <url> [curl-args...]
  local label="$1" want="$2" url="$3"; shift 3
  local got
  got=$(status_of "$url" "$@")
  test "$got" = "$want" || {
    echo "$label: expected $want, got '${got:-none}' ($url $*)" >&2
    exit 1
  }
}

log_client_ip() { # <logfile> <target>
  grep -o "target=$2 status=[0-9]* latency_ms=[0-9.]* client_ip=[^ ]*" "$1" \
    | tail -1 | sed 's/.*client_ip=//' || true
}

# The access log is buffered and flushed by the engine's own 1 Hz sweep
# (and by the log cell when one is configured), so the line is polled for
# rather than read once after a fixed sleep.
expect_client_ip() { # <label> <logfile> <target> <want>
  local got attempt
  for attempt in $(seq 1 30); do
    got=$(log_client_ip "$2" "$3")
    [ -n "$got" ] && break
    sleep 0.2
  done
  test "$got" = "$4" || {
    echo "$1: expected client_ip=$4, got '${got:-no log line}'" >&2
    exit 1
  }
}

# ---- the servers -----------------------------------------------------
# `trusted_proxies` on the dual-stack listener names an IPv6 prefix that
# the loopback peer is deliberately NOT in, so section 4's negative half
# is a genuinely untrusted *direct IPv6* peer. The $trusted_port server is
# the same configuration with ::1/128 added, i.e. the positive half,
# differing in that one value alone.
routes=(
  --route "path_prefix=$peer; action=static"
  --route "path_prefix=/deny-v6/; source_cidr=::1/128; action=deny"
  --route "path_prefix=/deny-v4/; source_cidr=127.0.0.0/8; action=deny"
)

start() { # <logfile> <args...>
  local log="$1"; shift
  : >"$work/$log"
  "$blocking_binary" "$@" 2>>"$work/$log" &
  pids+=($!)
}

start dual.log --port "$dual_port" --root "$web_root" \
  --listen-address '::' --trusted-proxies "2001:db8:ffff::/48" "${routes[@]}"
start tls.log --port "$tls_port" --root "$web_root" \
  --listen-address '[::]' --tls-cert "$work/server.crt" \
  --tls-key "$work/server.key" \
  --trusted-proxies "2001:db8:ffff::/48" "${routes[@]}"
start v6only.log --port "$v6only_port" --root "$web_root" \
  --listen-address '::' --listen-v6only on "${routes[@]}"
start trusted.log --port "$trusted_port" --root "$web_root" \
  --listen-address '::' --trusted-proxies "::1/128" "${routes[@]}"
start v4only.log --port "$v4only_port" --root "$web_root" \
  --listen-address '127.0.0.1' "${routes[@]}"
start v6host.log --port "$v6host_port" --root "$web_root" \
  --listen-address '[::1]' "${routes[@]}"
start legacy.log --port "$legacy_port" --root "$web_root" "${routes[@]}"

wait_ready "http://[::1]:$dual_port/hello.txt" \
  || { echo "dual-stack listener never came up" >&2
       cat "$work/dual.log" >&2; exit 1; }
wait_ready "https://[::1]:$tls_port/hello.txt" --insecure \
  || { echo "TLS IPv6 listener never came up" >&2
       cat "$work/tls.log" >&2; exit 1; }
wait_ready "http://[::1]:$v6only_port/hello.txt" \
  || { echo "v6only listener never came up" >&2
       cat "$work/v6only.log" >&2; exit 1; }
wait_ready "http://[::1]:$trusted_port/hello.txt" \
  || { echo "trusted-IPv6 listener never came up" >&2
       cat "$work/trusted.log" >&2; exit 1; }
wait_ready "http://127.0.0.1:$v4only_port/hello.txt" \
  || { echo "IPv4-scoped listener never came up" >&2
       cat "$work/v4only.log" >&2; exit 1; }
wait_ready "http://[::1]:$v6host_port/hello.txt" \
  || { echo "::1-scoped listener never came up" >&2
       cat "$work/v6host.log" >&2; exit 1; }
wait_ready "http://127.0.0.1:$legacy_port/hello.txt" \
  || { echo "listener with no listen_address never came up" >&2
       cat "$work/legacy.log" >&2; exit 1; }

# Starting at all is the first assertion: before cycle0831 every one of
# the IPv6 invocations above was a usage error.

# ---- 1. IPv6 reaches the listener on every HTTP version --------------
expect "h1 over IPv6"  200 "http://[::1]:$dual_port/hello.txt"
expect "h2c over IPv6" 200 "http://[::1]:$dual_port/deny-v4/h2c.txt" \
  --http2-prior-knowledge
expect "h2 over IPv6"  200 "https://[::1]:$tls_port/hello.txt" \
  --insecure --http2
# ...and the request is attributed to the IPv6 peer itself.
expect_client_ip "h1 IPv6 client_ip" "$work/dual.log" /hello.txt '::1'
expect_client_ip "h2 IPv6 client_ip" "$work/tls.log" /hello.txt '::1'

# The banner reports what was actually bound, so an operator can tell a
# working IPv6 bind from a silently-ignored key.
grep -q "listening on \[::\]:$dual_port (dual-stack)" "$work/dual.log" \
  || { echo "dual-stack banner missing" >&2; cat "$work/dual.log" >&2
       exit 1; }
grep -q "listening on \[::\]:$v6only_port (IPv6 only)" "$work/v6only.log" \
  || { echo "v6only banner missing" >&2; cat "$work/v6only.log" >&2; exit 1; }
grep -q "listening on \[::1\]:$v6host_port$" "$work/v6host.log" \
  || { echo "::1 banner missing or wrongly annotated" >&2
       cat "$work/v6host.log" >&2; exit 1; }

# ---- 2. dual-stack vs. v6only ----------------------------------------
# The same listener serves IPv4 too, and that peer is an IPv4 identity.
expect "v4 on dual-stack"   200 "http://127.0.0.1:$dual_port/deny-v6/x.txt"
expect_client_ip "v4 on dual-stack client_ip" "$work/dual.log" \
  /deny-v6/x.txt '127.0.0.1'
# One setsockopt apart, the same listener refuses it. `000` is curl's
# "no HTTP response at all" -- here, connection refused.
expect "v4 on v6only"       000 "http://127.0.0.1:$v6only_port/hello.txt"
expect "v6 on v6only"       200 "http://[::1]:$v6only_port/hello.txt"

# ---- 3. source_cidr judges the direct peer, both families ------------
# ::1/128 denies the IPv6 peer and admits the IPv4 one...
expect "v6 deny, v6 peer"   403 "http://[::1]:$dual_port/deny-v6/y.txt"
expect "v6 deny, v4 peer"   200 "http://127.0.0.1:$dual_port/deny-v6/y.txt"
# ...and 127.0.0.0/8 on the very same listener does the exact opposite,
# which is the IPv4-invariance control for mapped normalization.
expect "v4 deny, v4 peer"   403 "http://127.0.0.1:$dual_port/deny-v4/y.txt"
expect "v4 deny, v6 peer"   200 "http://[::1]:$dual_port/deny-v4/y.txt"
# The same pair over h2c and TLS h2, since route matching is per request
# and the peer identity is per connection on both.
expect "h2c v6 deny"        403 "http://[::1]:$dual_port/deny-v6/h2c.txt" \
  --http2-prior-knowledge
expect "h2c v4 deny"        403 "http://127.0.0.1:$dual_port/deny-v4/h2c.txt" \
  --http2-prior-knowledge
expect "h2 v6 deny"         403 "https://[::1]:$tls_port/deny-v6/h2.txt" \
  --insecure --http2
expect "h2 v4 deny"         403 "https://127.0.0.1:$tls_port/deny-v4/h2.txt" \
  --insecure --http2

# ---- 4. an untrusted direct IPv6 peer cannot forge a client ----------
# The AUTH hook on $peer answers 403 only when the *effective* client
# address is 203.0.113.9, i.e. only when this connection's forwarded
# header was believed. On $dual_port the IPv6 loopback peer is in no
# trusted prefix, so it is not.
expect "XFF from untrusted v6" 200 "http://[::1]:$dual_port$peer/x.txt" \
  --header 'X-Forwarded-For: 203.0.113.9'
expect "Forwarded from untrusted v6" 200 \
  "http://[::1]:$dual_port$peer/y.txt" \
  --header 'Forwarded: for=203.0.113.9'
expect "bracketed Forwarded from untrusted v6" 200 \
  "http://[::1]:$dual_port$peer/z.txt" \
  --header 'Forwarded: for="[2001:db8::1]"'
# ...and the request is still attributed to the real peer, not to the
# address it tried to claim.
expect_client_ip "forgery attributed to peer" "$work/dual.log" \
  "$peer/x.txt" '::1'
# The positive control: ::1/128 in trusted_proxies and nothing else
# changed. Now the header IS adopted, which is what rules out "the
# forwarded machinery simply never runs for an IPv6 peer".
expect "XFF from trusted v6" 403 "http://[::1]:$trusted_port$peer/x.txt" \
  --header 'X-Forwarded-For: 203.0.113.9'
expect "Forwarded from trusted v6" 403 \
  "http://[::1]:$trusted_port$peer/y.txt" \
  --header 'Forwarded: for=203.0.113.9'
# ...and without any forwarded header that trusted peer is still itself.
expect "trusted v6, no header" 200 "http://[::1]:$trusted_port$peer/z.txt"
# An IPv4 peer on that same listener is NOT in ::1/128 -- cross-family
# never matches -- so its header is ignored.
expect "XFF from v4 peer, v6 trust" 200 \
  "http://127.0.0.1:$trusted_port$peer/x.txt" \
  --header 'X-Forwarded-For: 203.0.113.9'

# ---- 5. a specific literal is a scope --------------------------------
expect "v6 on IPv4-scoped"  000 "http://[::1]:$v4only_port/hello.txt"
expect "v4 on IPv4-scoped"  200 "http://127.0.0.1:$v4only_port/hello.txt"
expect "v4 on ::1-scoped"   000 "http://127.0.0.1:$v6host_port/hello.txt"
expect "v6 on ::1-scoped"   200 "http://[::1]:$v6host_port/hello.txt"
# No listen_address at all: the historical listener, unchanged.
expect "legacy v4"          200 "http://127.0.0.1:$legacy_port/hello.txt"
expect "legacy v6"          000 "http://[::1]:$legacy_port/hello.txt"
expect "legacy v4 deny"     403 "http://127.0.0.1:$legacy_port/deny-v4/x.txt"

# ---- 6. malformed values are startup errors --------------------------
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
reject "hostname"      "--listen-address" --listen-address localhost
reject "zone index"    "--listen-address" --listen-address 'fe80::1%eth0'
reject "host:port"     "--listen-address" --listen-address '[::1]:8080'
reject "v4 host:port"  "--listen-address" --listen-address '127.0.0.1:8080'
reject "half bracket"  "--listen-address" --listen-address '[::1'
reject "bracketed v4"  "--listen-address" --listen-address '[127.0.0.1]'
reject "cidr"          "--listen-address" --listen-address '2001:db8::/32'
reject "malformed v6"  "--listen-address" --listen-address '2001:db8:::1'
reject "v6only word"   "--listen-v6only"  --listen-address '::' \
  --listen-v6only maybe

config_reject() { # <label> <expect-in-stderr> <body>
  local label="$1" needle="$2" body="$3"
  local out rc=0
  printf 'port = %s\nroot = %s\n%s\n' "$reject_port" "$web_root" "$body" \
    >"$work/bad.conf"
  out=$(timeout 10 "$binary" --config "$work/bad.conf" 2>&1) || rc=$?
  test "$rc" -ne 0 || {
    echo "$label: expected a non-zero exit, got 0" >&2; exit 1; }
  case "$out" in
    *"$needle"*) ;;
    *) echo "$label: expected stderr to mention '$needle', got: $out" >&2
       exit 1 ;;
  esac
}
config_reject "config hostname" "listen_address" "listen_address = localhost"
config_reject "config zoned"    "listen_address" \
  "listen_address = fe80::1%eth0"
config_reject "config composite" "listen_address" \
  "listen_address = [::1]:8080"
config_reject "config empty"    "listen_address" "listen_address ="
config_reject "config v6only"   "listen_v6only" \
  "listen_address = ::
listen_v6only = sometimes"

# ...and the accepted spellings really are accepted by the config-file
# path, so the rejections above are not "the config file refuses every
# IPv6 value".
cat >"$work/good.conf" <<EOF
port = $reject_port
root = $web_root
listen_address = [::1]
listen_v6only = on
EOF
timeout 20 "$binary" --config "$work/good.conf" >"$work/good.log" 2>&1 &
pids+=($!)
wait_ready "http://[::1]:$reject_port/hello.txt" \
  || { echo "config-file listen_address did not bind" >&2
       cat "$work/good.log" >&2; exit 1; }
expect "config-file v4 refused" 000 "http://127.0.0.1:$reject_port/hello.txt"

# ---- 7. restart-only: SIGHUP cannot rebind ---------------------------
cat >"$work/reload.conf" <<EOF
port = $reload_port
root = $web_root
listen_address = [::1]
EOF
timeout 30 "$binary" --config "$work/reload.conf" >"$work/reload.log" 2>&1 &
reload_pid=$!
pids+=($reload_pid)
wait_ready "http://[::1]:$reload_port/hello.txt" \
  || { echo "reload listener did not bind" >&2
       cat "$work/reload.log" >&2; exit 1; }
cat >"$work/reload.conf" <<EOF
port = $reload_port
root = $web_root
listen_address = 127.0.0.1
EOF
kill -HUP "$reload_pid"
sleep 1
grep -q "reload rejected: changing listen_address" "$work/reload.log" \
  || { echo "SIGHUP with a changed listen_address was not rejected" >&2
       cat "$work/reload.log" >&2; exit 1; }
# The running listener is untouched: still IPv6, still not IPv4.
expect "post-reload v6" 200 "http://[::1]:$reload_port/hello.txt"
expect "post-reload v4" 000 "http://127.0.0.1:$reload_port/hello.txt"
# ...and a SIGHUP that does NOT change it is still accepted, so the gate
# above is a gate and not a blanket refusal.
cat >"$work/reload.conf" <<EOF
port = $reload_port
root = $web_root
listen_address = [::1]
access_log = on
EOF
kill -HUP "$reload_pid"
sleep 1
expect "post-accepted-reload v6" 200 "http://[::1]:$reload_port/hello.txt"

# ---- 8. supervised by magnusd ----------------------------------------
# magnusd health-probes its child before declaring it up. That probe was
# an unconditional 127.0.0.1 connect(); against an IPv6-only child it now
# follows listen_address instead.
cat >"$work/magnusd.conf" <<EOF
port = $magnusd_port
root = $web_root
listen_address = [::1]
EOF
"$magnusd_binary" --config "$work/magnusd.conf" \
  --magnus-binary "$binary" --socket "$work/d.sock" \
  --audit-log "$work/d-audit.log" --rollback-path "$work/d-rollback.conf" \
  >"$work/magnusd.log" 2>&1 &
magnusd_pid=$!
pids+=($magnusd_pid)
wait_ready "http://[::1]:$magnusd_port/hello.txt" \
  || { echo "magnusd never brought up an IPv6-bound child" >&2
       cat "$work/magnusd.log" >&2; cat "$work/d-audit.log" >&2 || true
       exit 1; }
# The supervisor must not be looping on a failed probe: no restart/backoff
# line, and the child it started is the one answering.
if grep -qiE 'startup failed|unhealthy|restarting' "$work/magnusd.log"; then
  echo "magnusd reported a health failure for a healthy IPv6 child:" >&2
  cat "$work/magnusd.log" >&2
  exit 1
fi
# ---- 8b. the zero-downtime handoff over an IPv6 listener -------------
# The successor inherits the already-bound listening socket over
# SCM_RIGHTS, so the handoff path is family-agnostic by construction --
# which is exactly the kind of claim worth checking rather than
# asserting. A `magnusctl upgrade` must produce a new generation still
# serving the same IPv6 address, and a `reload` whose staged config
# changes `listen_address` must be REJECTED (the inherited socket cannot
# be rebound, so applying it would silently not take effect).
ctl() { "$project_dir/build/magnusctl" "$@" --socket "$work/d.sock"; }
current_pid() { ctl status | sed -n 's/.*pid=\([0-9]*\).*/\1/p'; }

# The control socket is bound by the supervisor itself, independently of
# the child answering requests, so it is waited for separately.
for attempt in $(seq 1 50); do
  [ -S "$work/d.sock" ] && break
  sleep 0.2
done
test -S "$work/d.sock" \
  || { echo "magnusd never bound its control socket" >&2
       cat "$work/magnusd.log" >&2; ls -la "$work" >&2; exit 1; }

before_pid=$(current_pid)
test -n "$before_pid" || { echo "magnusd reported no child pid" >&2
                           cat "$work/magnusd.log" >&2; exit 1; }
upgrade_out=$(ctl upgrade)
printf '%s\n' "$upgrade_out" | grep -q '^OK ' \
  || { echo "upgrade of an IPv6-bound child failed: $upgrade_out" >&2
       cat "$work/magnusd.log" >&2; exit 1; }
after_pid=$(current_pid)
test "$after_pid" != "$before_pid" \
  || { echo "upgrade did not replace the child (pid $after_pid)" >&2
       exit 1; }
expect "post-upgrade v6" 200 "http://[::1]:$magnusd_port/hello.txt"
expect "post-upgrade v4" 000 "http://127.0.0.1:$magnusd_port/hello.txt"

# A staged config identical but for the bind address: refused, with the
# live config file reverted to what is actually running.
printf 'port = %s\nroot = %s\nlisten_address = 127.0.0.1\n' \
  "$magnusd_port" "$web_root" >"$work/staged-rebind.conf"
rebind_out=$(ctl reload --config "$work/magnusd.conf" \
  "$work/staged-rebind.conf" || true)
printf '%s\n' "$rebind_out" | grep -q '^REJECTED' \
  || { echo "magnusd accepted a listen_address change on reload:" \
            "$rebind_out" >&2; exit 1; }
printf '%s\n' "$rebind_out" | grep -q 'listen_address' \
  || { echo "magnusd rejected the rebind for the wrong reason:" \
            "$rebind_out" >&2; exit 1; }
grep -q 'listen_address = \[::1\]' "$work/magnusd.conf" \
  || { echo "rejected reload left the staged bind address on disk" >&2
       cat "$work/magnusd.conf" >&2; exit 1; }
expect "post-rejected-reload v6" 200 "http://[::1]:$magnusd_port/hello.txt"
# ...and a staged config that does NOT touch the bind address still
# applies, so the refusal above is a gate and not a blanket one.
mkdir -p "$work/root-v2"
printf 'root-v2\n' >"$work/root-v2/hello.txt"
printf 'port = %s\nroot = %s\nlisten_address = [::1]\n' \
  "$magnusd_port" "$work/root-v2" >"$work/staged-ok.conf"
ctl reload --config "$work/magnusd.conf" "$work/staged-ok.conf" \
  | grep -q '^OK ' \
  || { echo "an IPv6 listener refused a legitimate reload" >&2
       cat "$work/magnusd.log" >&2; exit 1; }
body=""
for attempt in $(seq 1 10); do
  body=$(curl --fail --silent --max-time 5 \
    "http://[::1]:$magnusd_port/hello.txt" || true)
  [ "$body" = 'root-v2' ] && break
  sleep 1
done
test "$body" = 'root-v2' \
  || { echo "post-reload body was '$body', expected root-v2" >&2
       cat "$work/magnusd.log" >&2; exit 1; }

# Settle before signalling. A SIGTERM delivered in the same instant the
# child first answers leaves magnusd's cells and its magnus child
# reparented to init -- reproduced on the pre-cycle0831 tree with an
# IPv4-only config too, i.e. a pre-existing supervisor teardown race with
# nothing to do with the bind address, so this file deliberately does not
# pin it (it would fail for a reason this cycle neither introduced nor
# owns). The residue assertion below is kept, against the ordinary
# "running, then told to stop" path it is actually about.
sleep 2
kill -TERM "$magnusd_pid" >/dev/null 2>&1 || true
wait "$magnusd_pid" 2>/dev/null || true
# ...and the supervisor takes its whole tree with it: its magnus child and
# its three cells, every one of which carries the "$work/d.sock" endpoint
# prefix in its argv (the plain magnus servers started further up carry
# $work but not that prefix, so this matches magnusd's tree alone).
# Asserted here, not left to the trap: the trap is a backstop against a
# failed assertion above it, never a substitute for the product actually
# tearing down.
magnusd_tree() {
  ps -eo pid=,args= \
    | prefix="$work/d.sock" \
      awk 'index($0, ENVIRON["prefix"]) > 0 { print $1 }'
}
for attempt in $(seq 1 30); do
  residue=$(magnusd_tree || true)
  [ -z "$residue" ] && break
  sleep 0.2
done
if [ -n "${residue:-}" ]; then
  echo "magnusd left processes behind after SIGTERM:" >&2
  ps -eo pid=,ppid=,args= | grep -F "$work/d.sock" | grep -v grep >&2 || true
  exit 1
fi

echo "test-ipv6-listener.sh: ok"
