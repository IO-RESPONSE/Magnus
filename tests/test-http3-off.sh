#!/usr/bin/env bash
# HTTP3=off build-axis verification (cycle0231, RT-98..RT-100 off-mode half).
#
# Why a separate script. tests/test-pentest.sh -- where this cycle's RT-98 and
# RT-99 live -- starts a shared QUIC listener in its own fixture and is
# therefore SKIPped in its entirety by `make HTTP3=off test`. So is
# test-h3-connection-close.sh, so is test-h3-shadow-qpack.sh, and every mixed
# protocol script drops its H3 cases via tests/http3-mode.sh. The off axis's
# only dedicated coverage in the Makefile's own `ifeq ($(HTTP3),off)` branch is
# a single `--quic-port` rejection, which leaves everything the absence of QUIC
# actually touches at runtime -- the drain accounting, the shutdown path, the
# /metrics surface, SIGHUP reload, and magnusd's own startup/rolling-replace/
# crash-rollback gates -- asserted nowhere at all. This script is that
# coverage. It is driven by tests/test-core.sh's own HTTP3=off branch (the
# Makefile is owned by a parallel change this cycle and is deliberately not
# touched), and also runs standalone:
#
#     make HTTP3=off all && ./tests/test-http3-off.sh
#
# Every case here has a positive control in the HTTP3=on build: RT-98's
# stub/real/header symbol parity, the compile-time TU/macro coupling and
# magnus_http3_supported 1 are asserted by tests/test-pentest.sh test_rt_98(),
# and RT-99's "the identical config file, keys and flags are ACCEPTED by an
# HTTP3=on build" negative control by test_rt_99(). Neither half means much
# without the other: an off-only test that merely watched `quic_listen` be
# rejected would keep passing if the key vanished from the schema outright.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary="$project_dir/build/magnus"
magnusd_bin="$project_dir/build/magnusd"
magnusctl_bin="$project_dir/build/magnusctl"
stamp="$project_dir/build/http3.stamp"

# Read the build stamp directly rather than sourcing tests/http3-mode.sh: that
# helper prints its own "SKIP ... HTTP/3 cases" banner for every sourcing
# script, which would be actively misleading here -- HTTP3=off is this
# script's whole subject, not a reason to skip anything.
if [ ! -f "$stamp" ]; then
  echo "test-http3-off.sh: $stamp missing; build first" >&2
  exit 1
fi
if [ "$(cat "$stamp")" != "off" ]; then
  echo "SKIP test-http3-off.sh (requires HTTP3=off; stamp says $(cat "$stamp"))"
  exit 0
fi

base=${MAGNUS_HTTP3_OFF_PORT:-${MAGNUS_TEST_PORT:-19080}}
# Offsets 200..206: tests/test-core.sh uses +0..+196 and tests/test-pentest.sh
# +240..+301 off the same base, so this window collides with neither even when
# a serialized `make test` runs them back to back in one tree.
port_metrics=$((base + 200))
port_reload=$((base + 201))
port_drain=$((base + 202))
port_md=$((base + 203))
quic_decoy=$((base + 204))

work=$(mktemp -d)
srv_pid=
md_pid=

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    cp "$work/last.log" /tmp/magnus-test-http3-off-failure.log 2>/dev/null || true
    echo "test-http3-off.sh failed; last server stderr preserved at" \
         "/tmp/magnus-test-http3-off-failure.log" >&2
  fi
  for pid_var in srv_pid md_pid; do
    local pid="${!pid_var:-}"
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    fi
  done
  # Same backstop tests/test-control-plane.sh carries: nothing may outlive this
  # script holding this tmpdir (or the flock fd a serialized `make test` owns).
  # Anything swept here is a product bug the assertions below are meant to
  # catch, not an expected leftover.
  local stragglers
  stragglers=$(ps -eo pid=,args= \
                 | work="$work" awk 'index($0, ENVIRON["work"]) > 0 { print $1 }')
  if [ -n "$stragglers" ]; then
    echo "test-http3-off.sh: residual processes referencing $work: $stragglers" >&2
    kill -KILL $stragglers >/dev/null 2>&1 || true
    status=1
  fi
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

mkdir -p "$work/root"
printf 'off-root-ok\n' >"$work/root/hello.txt"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -days 1 -subj '/CN=localhost' \
  -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null

wait_for_port() { # <port>
  local i
  for i in $(seq 1 60); do
    if curl --fail --silent --max-time 1 \
         "http://127.0.0.1:$1/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

# magnusd binds its control socket only after the startup health gate has
# passed, i.e. strictly after the worker is already answering /healthz -- so
# waiting on the port alone races the socket into existence.
wait_for_ctl() { # <socket>
  local i
  for i in $(seq 1 100); do
    if "$magnusctl_bin" status --socket "$1" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

# ============================================================================
# RT-98 (off half): the stub's observable surface -- no QUIC linkage, and a
# /metrics body that says so instead of a flat zero indistinguishable from an
# HTTP3=on build whose clients are simply not using HTTP/3.
# ============================================================================
for bin in "$binary" "$magnusd_bin" "$magnusctl_bin"; do
  if readelf -d "$bin" | grep -Eq 'NEEDED.*(ngtcp2|nghttp3)'; then
    echo "RT-98 $bin links QUIC libraries in an HTTP3=off build" >&2
    exit 1
  fi
done

"$binary" --port "$port_metrics" --root "$work/root" >"$work/last.log" 2>&1 &
srv_pid=$!
wait_for_port "$port_metrics" || { cat "$work/last.log" >&2; exit 1; }
curl --fail --silent "http://127.0.0.1:$port_metrics/metrics" >"$work/metrics.txt"
grep -qx '# TYPE magnus_http3_supported gauge' "$work/metrics.txt"
grep -qx 'magnus_http3_supported 0' "$work/metrics.txt"
# The three QUIC series stay published (a scraper that already graphs them must
# not start seeing gaps) and stay at zero -- the gauge above is what tells the
# two cases apart, not their absence.
grep -qx 'magnus_quic_retry_total 0' "$work/metrics.txt"
grep -qx 'magnus_quic_migration_total 0' "$work/metrics.txt"
grep -qx 'magnus_quic_connections_active 0' "$work/metrics.txt"
# /healthz is unconditionally the built-in handler's answer: QUIC's absence is
# a build property and must not leak into readiness either way.
test "$(curl --silent "http://127.0.0.1:$port_metrics/healthz")" = "magnus: ok"
kill -TERM "$srv_pid"
wait "$srv_pid"
srv_pid=
grep -q '^magnus: stopped$' "$work/last.log"

# ============================================================================
# RT-99 (off half): every way of asking an HTTP3=off build for QUIC is refused,
# at every entry point, and the refusal names the axis so an operator reading a
# journal knows it is the binary and not the config that is wrong.
# ============================================================================
cat >"$work/plain.conf" <<EOF
port = $port_reload
root = $work/root
EOF

refuse_config() { # <key> <value>
  local key="$1" value="$2" conf="$work/refuse-$1.conf" out rc
  cat >"$conf" <<EOF
port = $port_reload
root = $work/root
tls_cert = $work/tls.crt
tls_key = $work/tls.key
$key = $value
EOF
  rc=0; out=$("$magnusctl_bin" check "$conf" 2>&1) || rc=$?
  test "$rc" -ne 0
  # Line 5, the key by name, and the axis: all three, because "rejected" alone
  # is also what a typo, a bad port or an unknown key produces.
  grep -Fq "line 5: '$key' unsupported in this build (HTTP3=off)" <<<"$out"
  rc=0; out=$("$binary" --config "$conf" 2>&1 </dev/null) || rc=$?
  test "$rc" -eq 2
  grep -Fq "line 5: '$key' unsupported in this build (HTTP3=off)" <<<"$out"
}
refuse_config quic_listen "$quic_decoy"
refuse_config quic_max_connections 64

# --quic-port, plain-CLI mode and --config mode (a different rejection path:
# --config accepts only a fixed extra-flag list, so the flag never reaches the
# HTTP3 guard at all and must still fail).
rc=0; out=$("$binary" --port "$port_reload" --quic-port "$quic_decoy" 2>&1 </dev/null) || rc=$?
test "$rc" -eq 2
grep -Fq -- '--quic-port unsupported in this build (HTTP3=off)' <<<"$out"
rc=0; out=$("$binary" --config "$work/plain.conf" --quic-port "$quic_decoy" 2>&1 </dev/null) || rc=$?
test "$rc" -eq 2
grep -Fq -- "got '--quic-port'" <<<"$out"

# A live worker whose config file grows a QUIC key underneath it: SIGHUP must
# refuse the reload, keep serving on the already-applied generation, and say
# which line and key.
cp "$work/plain.conf" "$work/live.conf"
"$binary" --config "$work/live.conf" >"$work/last.log" 2>&1 &
srv_pid=$!
wait_for_port "$port_reload" || { cat "$work/last.log" >&2; exit 1; }
test "$(curl --silent "http://127.0.0.1:$port_reload/hello.txt")" = "off-root-ok"
cat >"$work/live.conf" <<EOF
port = $port_reload
root = $work/root
tls_cert = $work/tls.crt
tls_key = $work/tls.key
quic_listen = $quic_decoy
EOF
kill -HUP "$srv_pid"
for _ in $(seq 1 50); do
  grep -q 'reload rejected' "$work/last.log" && break
  sleep 0.1
done
grep -Fq "magnus: reload rejected: line 5: 'quic_listen' unsupported in this build (HTTP3=off)" \
  "$work/last.log"
! grep -q 'reload applied' "$work/last.log"
# Still the pre-SIGHUP generation, still serving, still no QUIC anything.
test "$(curl --silent "http://127.0.0.1:$port_reload/hello.txt")" = "off-root-ok"
curl --fail --silent "http://127.0.0.1:$port_reload/metrics" \
  | grep -qx 'magnus_http3_supported 0'
kill -TERM "$srv_pid"
wait "$srv_pid"
srv_pid=

# ============================================================================
# RT-100 (off half): drain, shutdown and supervision with no QUIC listener in
# the process at all.
#
# The drain loop sums magnus_connections_active + stream + udp sessions +
# magnus_quic_active_connections() and exits the moment the total is 0, having
# first detached every listener whose own work has drained. Under the stub that
# last term is a constant 0, so both directions have to be pinned: a drain must
# not finish early while a real connection is still being served (which a
# wrongly-signed or sentinel return would not catch), and it must not hang
# forever waiting on QUIC work that can never exist.
# ============================================================================
"$binary" --port "$port_drain" --root "$work/root" >"$work/last.log" 2>&1 &
srv_pid=$!
wait_for_port "$port_drain" || { cat "$work/last.log" >&2; exit 1; }
python3 -I - "$port_drain" "$srv_pid" <<'PY'
import os, signal, socket, sys, time

port, pid = int(sys.argv[1]), int(sys.argv[2])

def alive():
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True

s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.settimeout(5)
s.sendall(b"GET /hello.txt HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
assert b"200 OK" in s.recv(65536), "keep-alive request before drain failed"

os.kill(pid, signal.SIGUSR1)   # SIGUSR1 == begin draining
time.sleep(1.2)
assert alive(), (
    "RT-100 the drain finished while a keep-alive connection was still open: "
    "the drain's active-work total is not counting real connections")

# The listener is detached first thing in the drain, so a new connection must
# no longer be accepted even though the process is deliberately still up.
try:
    extra = socket.create_connection(("127.0.0.1", port), timeout=1)
    extra.close()
    raise AssertionError("RT-100 a new connection was accepted while draining")
except (ConnectionRefusedError, socket.timeout, OSError) as exc:
    if isinstance(exc, AssertionError):
        raise

s.close()
for _ in range(100):
    if not alive():
        break
    time.sleep(0.1)
assert not alive(), (
    "RT-100 the drain never completed after the last connection closed: an "
    "HTTP3=off build is waiting on QUIC work that cannot exist")
PY
wait "$srv_pid"
srv_pid=
grep -q '^magnus: stopped$' "$work/last.log"
! grep -qi 'quic' "$work/last.log"

# magnusd supervising an HTTP3=off worker: the startup gate, STATUS, a no-op
# rolling reload, then the two control-plane paths that re-read the config file
# from disk (RELOAD and UPGRADE) with a QUIC key planted in it behind
# magnusctl's own client-side check -- each must be REJECTED by magnusd itself
# and audited as such, with the running worker untouched throughout.
cat >"$work/md.conf" <<EOF
port = $port_md
root = $work/root
EOF
"$magnusd_bin" --config "$work/md.conf" --magnus-binary "$binary" \
  --socket "$work/md.sock" --audit-log "$work/audit.log" \
  --rollback-path "$work/last-good.conf" >"$work/last.log" 2>&1 &
md_pid=$!
wait_for_ctl "$work/md.sock" || { cat "$work/last.log" >&2; exit 1; }
wait_for_port "$port_md" || { cat "$work/last.log" >&2; exit 1; }
"$magnusctl_bin" status --socket "$work/md.sock" | grep -q 'state=RUNNING'
# A no-op rolling reload: the off worker has to pass magnusd's own gate (the
# config-hash handshake over the per-spawn SOCK_SEQPACKET pair, then the
# health probe over "<socket>.gate.<pid>"), which is the "off 워커가 게이트를
# 통과한다" half of this scenario. It replaces the worker, so the pid this
# case pins is read AFTER it, not before.
"$magnusctl_bin" reload --socket "$work/md.sock" --config "$work/md.conf" \
  | grep -q '^OK '
worker_before=$("$magnusctl_bin" status --socket "$work/md.sock" \
                 | sed -n 's/.*pid=\([0-9]\{1,\}\) .*/\1/p')
test -n "$worker_before"
kill -0 "$worker_before"
# The HTTP3=off magnusctl refuses to even stage a quic config (it links the
# same parser), so drive magnusd's own control socket directly for the half
# that matters: the daemon re-reading a config file an operator edited.
cat >"$work/md.conf" <<EOF
port = $port_md
root = $work/root
tls_cert = $work/tls.crt
tls_key = $work/tls.key
quic_listen = $quic_decoy
EOF
rc=0
out=$("$magnusctl_bin" reload --socket "$work/md.sock" --config "$work/md.conf" \
        "$work/md.conf" 2>&1) || rc=$?
test "$rc" -ne 0
grep -Fq "'quic_listen' unsupported in this build (HTTP3=off)" <<<"$out"
for cmd in RELOAD UPGRADE; do
  out=$(python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n")
sys.stdout.write(s.recv(4096).decode())
s.close()' "$work/md.sock" "$cmd")
  grep -Fq "REJECTED line 5: 'quic_listen' unsupported in this build (HTTP3=off)" \
    <<<"$out"
done
grep -q 'action=reload config_hash=0000000000000000 result=rejected .*HTTP3=off' \
  "$work/audit.log"
grep -q 'action=upgrade config_hash=0000000000000000 result=rejected .*HTTP3=off' \
  "$work/audit.log"
# The worker never moved and is still serving the generation magnusd applied.
test "$("$magnusctl_bin" status --socket "$work/md.sock" \
          | sed -n 's/.*pid=\([0-9]\{1,\}\) .*/\1/p')" = "$worker_before"
test "$(curl --silent "http://127.0.0.1:$port_md/hello.txt")" = "off-root-ok"

# Crash rollback with the same planted key still on disk: magnusd restores the
# last-good snapshot over the edited config BEFORE respawning (it validates the
# snapshot against the applied hash first), so a QUIC key an operator left in
# an HTTP3=off deployment cannot turn one worker crash into a permanently
# unstartable service.
kill -KILL "$worker_before"
restored=0
for _ in $(seq 1 100); do
  if grep -q 'result=ok detail="restarted after crash"' "$work/audit.log"; then
    restored=1
    break
  fi
  sleep 0.1
done
test "$restored" -eq 1
! grep -q 'quic_listen' "$work/md.conf"
grep -q "^port = $port_md$" "$work/md.conf"
test "$(curl --silent "http://127.0.0.1:$port_md/hello.txt")" = "off-root-ok"
curl --fail --silent "http://127.0.0.1:$port_md/metrics" \
  | grep -qx 'magnus_http3_supported 0'
worker_after=$("$magnusctl_bin" status --socket "$work/md.sock" \
                 | sed -n 's/.*pid=\([0-9]\{1,\}\) .*/\1/p')
test "$worker_after" != "$worker_before"

kill -TERM "$md_pid"
wait "$md_pid"
md_pid=
grep -q '^magnusd: stopped$' "$work/last.log"
# Nothing QUIC-shaped was ever reported by the supervisor or its worker.
! grep -qi 'quic' "$work/last.log"

echo "cycle0231 RT-98..RT-100 (HTTP3=off): no ngtcp2/nghttp3 linkage, magnus_http3_supported 0 with the three QUIC series still published at 0, quic_listen/quic_max_connections/--quic-port refused on CLI, --config, magnusctl check, SIGHUP reload and magnusd RELOAD/UPGRADE (audited), drain neither early-exits nor hangs, crash rollback clears a planted QUIC key, no residual processes ok"
