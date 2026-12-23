#!/usr/bin/env bash
# Integration coverage for the M5 control plane: magnusd supervising one
# magnus child, driven by magnusctl over the Unix control socket.
# tests/test-config.c already covers magnus_config.c's schema/validation
# in isolation; this script covers the parts that only exist once magnusd
# and a real magnus process are both running.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
magnus_bin="$project_dir/build/magnus"
magnusd_bin="$project_dir/build/magnusd"
magnusctl_bin="$project_dir/build/magnusctl"
port=${MAGNUS_CP_TEST_PORT:-19500}
work=$(mktemp -d)
config="$work/magnus.conf"
socket="$work/magnusd.sock"
audit="$work/audit.log"
log="$work/magnusd.log"

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    cp "$log" /tmp/magnus-test-control-plane-failure.log 2>/dev/null || true
    echo "test-control-plane.sh failed; magnusd stderr preserved at" \
         "/tmp/magnus-test-control-plane-failure.log" >&2
  fi
  if [ -n "${magnusd_pid:-}" ]; then
    kill -TERM "$magnusd_pid" >/dev/null 2>&1 || true
    wait "$magnusd_pid" 2>/dev/null || true
  fi
  # No trailing \$ any more (roadmap 5e-1): magnusd_spawn_child_from()
  # always appends --upgrade-socket (and, for an upgrade's own new
  # child, --inherit-fd) after --config <path>, so a leftover child from
  # a failed run mid-script no longer has this exact bare invocation.
  pkill -f "^$magnus_bin --config $config" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/root"
printf 'root-v1\n' > "$work/root/hello.txt"
cat > "$config" <<EOF
port = $port
root = $work/root
EOF

ctl() { "$magnusctl_bin" "$@" --socket "$socket"; }

# magnusctl check works standalone, without any daemon running at all.
"$magnusctl_bin" check "$config" | grep -q '^OK:'
bad_config="$work/bad.conf"
printf 'port = %s\nbogus_key = x\n' "$port" > "$bad_config"
if "$magnusctl_bin" check "$bad_config" 2>/dev/null; then
  echo "expected magnusctl check to reject an unknown key" >&2
  exit 1
fi

"$magnusd_bin" --config "$config" --magnus-binary "$magnus_bin" \
  --socket "$socket" --audit-log "$audit" 2>"$log" &
magnusd_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  [ -S "$socket" ] && break
  sleep 1
done
test -S "$socket"

status1=$(ctl status)
printf '%s\n' "$status1" | grep -q '^OK '
printf '%s\n' "$status1" | grep -q 'last_action=start last_result=ok'
child_pid=$(printf '%s' "$status1" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
test -n "$child_pid"

test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v1'

# A live upgrade: root changes, request must reflect it after reload, and
# magnus is reloaded in place (SIGHUP), not respawned -- same pid.
mkdir -p "$work/root-v2"
printf 'root-v2\n' > "$work/root-v2/hello.txt"
staged="$work/staged.conf"
printf 'port = %s\nroot = %s\n' "$port" "$work/root-v2" > "$staged"
reload_out=$(ctl reload --config "$config" "$staged")
printf '%s\n' "$reload_out" | grep -q '^OK '
body=""
for attempt in 1 2 3 4 5; do
  body=$(curl --fail --silent "http://127.0.0.1:$port/hello.txt" || true)
  [ "$body" = 'root-v2' ] && break
  sleep 1
done
test "$body" = 'root-v2'
status2=$(ctl status)
test "$(printf '%s' "$status2" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')" = "$child_pid"

# Rejected reload (unknown key, caught locally by magnusctl -- no daemon
# round trip at all) must leave both the live config file and the running
# server untouched.
if ctl reload --config "$config" "$bad_config" 2>/dev/null; then
  echo "expected reload with an invalid staged config to fail" >&2
  exit 1
fi
grep -q "root = $work/root-v2" "$config"
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v2'

# Rejected reload (port change -- valid config, but magnusd itself refuses
# it) must revert the config file back to what is actually running, not
# leave the rejected content in place.
bad_port_config="$work/badport.conf"
printf 'port = %s\nroot = %s\n' "$((port + 1))" "$work/root-v2" > "$bad_port_config"
reload_bad=$(ctl reload --config "$config" "$bad_port_config" || true)
printf '%s\n' "$reload_bad" | grep -q '^REJECTED'
grep -q "port = $port$" "$config"
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v2'

# Crash detection: killing the supervised child must be noticed and
# repaired automatically, from the last successfully-applied config (so
# root-v2 survives the restart), without magnusctl's help.
kill -9 "$child_pid"
restarted_pid=""
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  status3=$(ctl status 2>/dev/null || true)
  candidate=$(printf '%s' "$status3" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
  if [ -n "$candidate" ] && [ "$candidate" != "$child_pid" ] \
      && kill -0 "$candidate" 2>/dev/null; then
    restarted_pid=$candidate
    break
  fi
done
test -n "$restarted_pid"
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v2'
grep -q 'action=supervise config_hash=.* result=crashed' "$audit"
grep -q 'action=supervise config_hash=.* result=ok detail="restarted after crash"' "$audit"

# Audit log must have a complete, honest trail: the start, the successful
# reload, and the crash/restart pair. The two rejected reloads above were
# caught before ever reaching magnusd (one locally by magnusctl, one by
# magnusd without touching the child), so they are correctly absent from
# audit here -- only the port-change rejection reaches magnusd itself.
grep -q '^ts=[0-9]* actor=[^ ]* action=start .* result=ok$' "$audit"
grep -q 'action=reload .* result=ok$' "$audit"
grep -q 'action=reload .* result=rejected detail="port change' "$audit"

# Drain (roadmap 5d-1, Runtime API expansion): distinct from both
# reload (config swap, keeps accepting) and shutdown (unconditional) --
# stops accepting *new* connections while an already-open one keeps
# being served normally, and /healthz on that already-open connection
# flips to 503 so an external load balancer's own readiness probe (not
# just this process's own listener backlog) also stops routing new
# traffic here. Verified with a raw socket (not curl) specifically so
# the same TCP connection can be reused across the before/after check --
# curl's own short-lived-by-default connections cannot observe this.
python3 -c "
import socket, subprocess, time, sys

port = $port
sock_path = '$socket'
ctl_bin = '$magnusctl_bin'

s = socket.create_connection(('127.0.0.1', port), timeout=5)
s.sendall(b'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n')
before = s.recv(4096)
assert before.split(b'\r\n')[0] == b'HTTP/1.1 200 OK', before

out = subprocess.run([ctl_bin, 'drain', '--socket', sock_path],
                     capture_output=True, text=True, check=True)
assert out.stdout.startswith('OK'), out.stdout
time.sleep(1)

# same already-open connection now sees 503
s.sendall(b'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n')
after = s.recv(4096)
assert after.split(b'\r\n')[0] == b'HTTP/1.1 503 Service Unavailable', after
s.close()

# a brand-new connection is refused/times out at the listener itself
try:
    s2 = socket.create_connection(('127.0.0.1', port), timeout=2)
    s2.sendall(b'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
    s2.settimeout(2)
    data = s2.recv(4096)
    assert False, 'new connection during drain unexpectedly got: %r' % data
except (socket.timeout, ConnectionRefusedError, OSError):
    pass

print('drain: persistent-connection 503 + new-connection refusal ok')
"
status4=$(ctl status)
printf '%s\n' "$status4" | grep -q 'last_action=drain last_result=ok'
grep -q 'action=drain .* result=ok$' "$audit"

# The drained child is no longer reachable at all (confirmed above) --
# not itself a useful state to leave running, and it would make the
# final "magnus no longer answers after shutdown" check below
# meaningless (it already wouldn't answer, drained or not). Killing it
# lets magnusd's own crash detection (already proven above) respawn a
# fresh, non-draining child, so that final check still actually proves
# something. Capture the currently-live pid via STATUS itself here --
# not the $child_pid/$restarted_pid captured earlier in this script,
# either of which may already be stale by this point.
drained_pid=$(printf '%s' "$status4" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
test -n "$drained_pid"
kill -9 "$drained_pid" >/dev/null 2>&1 || true
respawned_pid=""
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  status5=$(ctl status 2>/dev/null || true)
  candidate=$(printf '%s' "$status5" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
  if [ -n "$candidate" ] && [ "$candidate" != "$drained_pid" ] \
      && kill -0 "$candidate" 2>/dev/null; then
    respawned_pid=$candidate
    break
  fi
done
test -n "$respawned_pid"
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v2'

# Zero-downtime binary upgrade (roadmap 5e-1): a new magnus child
# inherits the live listener fd from the old one (src/magnus.c's own
# --upgrade-socket/--inherit-fd SCM_RIGHTS handoff) and is only ever
# committed to -- old told to drain via the exact same SIGUSR1 `drain`
# already uses -- once it is *proven* healthy; a broken new binary must
# leave the old one completely untouched and still serving throughout.
# Continuous traffic spanning the whole upgrade window, not just a
# before/after snapshot, is what actually proves "zero-downtime" rather
# than merely "eventually works again".
traffic_out="$work/upgrade-traffic.json"
python3 -c "
import json, time, urllib.request

results = []
deadline = time.time() + 10
while time.time() < deadline:
    try:
        with urllib.request.urlopen('http://127.0.0.1:$port/hello.txt', timeout=2) as r:
            results.append(r.status)
    except Exception as e:
        results.append('ERR:' + type(e).__name__)
    time.sleep(0.05)
with open('$traffic_out', 'w') as f:
    json.dump(results, f)
" &
traffic_pid=$!
sleep 3
upgrade_out=$(ctl upgrade)
printf '%s\n' "$upgrade_out" | grep -q '^OK '
printf '%s\n' "$upgrade_out" | grep -q "old_pid=$respawned_pid "
wait "$traffic_pid"
python3 -c "
import json, sys
results = json.load(open('$traffic_out'))
bad = [r for r in results if r != 200]
assert len(results) > 20, 'too few samples: %d' % len(results)
assert not bad, 'non-200/failed requests during upgrade: %r' % bad[:10]
print('upgrade: %d/%d requests succeeded across the handoff window' %
      (len(results) - len(bad), len(results)))
"

status6=$(ctl status)
printf '%s\n' "$status6" | grep -q 'last_action=upgrade last_result=ok'
upgraded_pid=$(printf '%s' "$status6" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
test -n "$upgraded_pid"
test "$upgraded_pid" != "$respawned_pid"
grep -q "action=upgrade .* result=ok detail=\"old_pid=$respawned_pid new_pid=$upgraded_pid\"" "$audit"

# The old pid must be gone *and* not left behind as a zombie -- magnusd
# itself has to reap it (SIGCHLD fires for any child, not just the one
# currently supervised), not just stop tracking it.
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  kill -0 "$respawned_pid" 2>/dev/null || break
  sleep 1
done
if kill -0 "$respawned_pid" 2>/dev/null; then
  echo "old pid $respawned_pid still running after a successful upgrade" >&2
  exit 1
fi
if ps -o stat= -p "$respawned_pid" 2>/dev/null | grep -q 'Z'; then
  echo "old pid $respawned_pid was left behind as a zombie" >&2
  exit 1
fi

# A broken upgrade (binary path does not exist) must leave the
# now-current child completely untouched and still serving -- never
# committed to until the new one is proven healthy.
upgrade_bad=$(ctl upgrade /nonexistent/magnus-binary || true)
printf '%s\n' "$upgrade_bad" | grep -q '^REJECTED'
status7=$(ctl status)
test "$(printf '%s' "$status7" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')" = "$upgraded_pid"
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v2'


# Log cell (honeycomb phase 1): magnusd supervises a separate log-cell
# process that owns the access-log sink. Killing it with SIGKILL must
# cost zero 5xx (magnus drops and counts log bytes, reconnects after
# magnusd respawns the cell), and access lines must resume in the log.
status_log=$(ctl status)
log_cell_pid=$(printf '%s' "$status_log" | sed -n 's/.*log_cell=\([0-9]*\).*/\1/p')
test -n "$log_cell_pid"
test "$log_cell_pid" -gt 0
kill -9 "$log_cell_pid"
python3 - "$port" <<'PYEOF'
import http.client, sys
codes = {}
for _ in range(200):
    c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=5)
    c.request("GET", "/hello.txt")
    r = c.getresponse(); r.read(); c.close()
    codes[r.status] = codes.get(r.status, 0) + 1
assert codes == {200: 200}, codes
print("log-cell: 200/200 ok across kill -9")
PYEOF
new_log_cell_pid=
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  candidate=$(ctl status | sed -n 's/.*log_cell=\([0-9]*\).*/\1/p')
  if [ -n "$candidate" ] && [ "$candidate" != "$log_cell_pid" ] \
     && [ "$candidate" -gt 0 ]; then
    new_log_cell_pid=$candidate
    break
  fi
  sleep 1
done
test -n "$new_log_cell_pid"
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v2'
sleep 2
grep -q 'access request_id' "$log"
curl --fail --silent "http://127.0.0.1:$port/metrics" \
  | grep -Eq '^magnus_access_log_dropped_bytes_total [0-9]+'

# DNS cell (honeycomb phase 2, first half): under magnusd, hostname
# resolution runs in a supervised dns-cell process, not a thread in
# magnus. A hostname upstream must resolve through the cell and proxy;
# killing the cell with SIGKILL must cost zero 5xx (last known address
# keeps serving) and magnusd must respawn it.
dns_backend_port=$((port + 5))
python3 -m http.server "$dns_backend_port" --bind 127.0.0.1 \
  --directory "$work/root-v2" >/dev/null 2>&1 &
dns_backend_pid=$!
dns_staged="$work/dns-staged.conf"
printf 'port = %s\nroot = %s\nupstream = localhost:%s:1\n' \
  "$port" "$work/root-v2" "$dns_backend_port" > "$dns_staged"
ctl reload --config "$config" "$dns_staged" | grep -q '^OK '
resolved=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if [ "$(curl --silent "http://127.0.0.1:$port/proxy/hello.txt")" \
       = 'root-v2' ]; then
    resolved=1
    break
  fi
  sleep 1
done
test "$resolved" = 1
curl --fail --silent "http://127.0.0.1:$port/metrics" \
  | grep -Eq '^magnus_upstream_healthy\{endpoint="127\.0\.0\.1:'"$dns_backend_port"'"\} 1$'
status_dns=$(ctl status)
dns_cell_pid=$(printf '%s' "$status_dns" | sed -n 's/.*dns_cell=\([0-9]*\).*/\1/p')
test -n "$dns_cell_pid"
test "$dns_cell_pid" -gt 0
kill -9 "$dns_cell_pid"
python3 - "$port" <<'PYEOF'
import http.client, sys
codes = {}
for i in range(200):
    path = "/proxy/hello.txt" if i % 2 else "/hello.txt"
    c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=5)
    c.request("GET", path)
    r = c.getresponse(); r.read(); c.close()
    codes[r.status] = codes.get(r.status, 0) + 1
assert codes == {200: 200}, codes
print("dns-cell: 200/200 ok across kill -9")
PYEOF
new_dns_cell_pid=
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  candidate=$(ctl status | sed -n 's/.*dns_cell=\([0-9]*\).*/\1/p')
  if [ -n "$candidate" ] && [ "$candidate" != "$dns_cell_pid" ] \
     && [ "$candidate" -gt 0 ]; then
    new_dns_cell_pid=$candidate
    break
  fi
  sleep 1
done
test -n "$new_dns_cell_pid"
test "$(curl --fail --silent "http://127.0.0.1:$port/proxy/hello.txt")" \
  = 'root-v2'
curl --fail --silent "http://127.0.0.1:$port/metrics" \
  | grep -Eq '^magnus_dns_cell_failures_total [0-9]+'
kill -TERM "$dns_backend_pid" 2>/dev/null || true
wait "$dns_backend_pid" 2>/dev/null || true

# Health cell (honeycomb phase 2, second half): under magnusd, active
# health probes execute in a supervised health-cell process; magnus
# keeps scheduling and endpoint state. A backend that dies must flip
# magnus_upstream_healthy to 0 with no proxy traffic at all (pure
# active probe), recover to 1 when it returns, and killing the cell
# with SIGKILL must cost zero 5xx, respawn, and resume probing.
health_backend_port=$((port + 6))
python3 -m http.server "$health_backend_port" --bind 127.0.0.1 \
  --directory "$work/root-v2" >/dev/null 2>&1 &
health_backend_pid=$!
health_staged="$work/health-staged.conf"
# grpc_upstream on the same backend exercises the mode-0 (TCP-connect)
# probe through the cell: it sends "-" as the path field, which the
# cell once rejected outright, answering ok=0 and marking every
# gRPC/stream endpoint permanently false-unhealthy under magnusd.
printf 'port = %s\nroot = %s\nupstream = 127.0.0.1:%s:1\ngrpc_upstream = 127.0.0.1:%s\nhealth_check_interval_seconds = 1\nhealth_check_timeout_seconds = 1\nhealth_check_failure_threshold = 1\n' \
  "$port" "$work/root-v2" "$health_backend_port" "$health_backend_port" > "$health_staged"
ctl reload --config "$config" "$health_staged" | grep -q '^OK '
health_healthy() {
  curl --fail --silent "http://127.0.0.1:$port/metrics" \
    | sed -n 's/^magnus_upstream_healthy{endpoint="127\.0\.0\.1:'"$health_backend_port"'"} //p'
}
grpc_health_healthy() {
  curl --fail --silent "http://127.0.0.1:$port/metrics" \
    | sed -n 's/^magnus_grpc_upstream_healthy{endpoint="127\.0\.0\.1:'"$health_backend_port"'"} //p'
}
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  [ "$(health_healthy)" = 1 ] && break
  sleep 1
done
test "$(health_healthy)" = 1
# Mode-0 probe through the cell must also see the live backend as
# healthy (regression: it once answered ok=0 for every such probe).
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  [ "$(grpc_health_healthy)" = 1 ] && break
  sleep 1
done
test "$(grpc_health_healthy)" = 1
# Cell sockets are capabilities (health connects/GETs on request):
# same-uid only, never umask-default.
for cell_suffix in log dns health; do
  test "$(stat -c %a "$socket.$cell_suffix")" = 700
done
status_health=$(ctl status)
health_cell_pid=$(printf '%s' "$status_health" | sed -n 's/.*health_cell=\([0-9]*\).*/\1/p')
test -n "$health_cell_pid"
test "$health_cell_pid" -gt 0
# Backend dies: active probe alone (no proxy traffic) must mark it 0.
kill -TERM "$health_backend_pid" 2>/dev/null || true
wait "$health_backend_pid" 2>/dev/null || true
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  [ "$(health_healthy)" = 0 ] && break
  sleep 1
done
test "$(health_healthy)" = 0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  [ "$(grpc_health_healthy)" = 0 ] && break
  sleep 1
done
test "$(grpc_health_healthy)" = 0
# Backend returns: probe recovers it to 1.
python3 -m http.server "$health_backend_port" --bind 127.0.0.1 \
  --directory "$work/root-v2" >/dev/null 2>&1 &
health_backend_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  [ "$(health_healthy)" = 1 ] && break
  sleep 1
done
test "$(health_healthy)" = 1
# Kill the cell mid-traffic: zero 5xx, respawn, probing resumes.
kill -9 "$health_cell_pid"
python3 - "$port" <<'PYEOF'
import http.client, sys
codes = {}
for i in range(200):
    path = "/proxy/hello.txt" if i % 2 else "/hello.txt"
    c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=5)
    c.request("GET", path)
    r = c.getresponse(); r.read(); c.close()
    codes[r.status] = codes.get(r.status, 0) + 1
assert codes == {200: 200}, codes
print("health-cell: 200/200 ok across kill -9")
PYEOF
new_health_cell_pid=
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  candidate=$(ctl status | sed -n 's/.*health_cell=\([0-9]*\).*/\1/p')
  if [ -n "$candidate" ] && [ "$candidate" != "$health_cell_pid" ] \
     && [ "$candidate" -gt 0 ]; then
    new_health_cell_pid=$candidate
    break
  fi
  sleep 1
done
test -n "$new_health_cell_pid"
curl --fail --silent "http://127.0.0.1:$port/metrics" \
  | grep -Eq '^magnus_health_cell_failures_total [0-9]+'
# Respawned cell actually probes: backend death flips healthy to 0.
kill -TERM "$health_backend_pid" 2>/dev/null || true
wait "$health_backend_pid" 2>/dev/null || true
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  [ "$(health_healthy)" = 0 ] && break
  sleep 1
done
test "$(health_healthy)" = 0
# Wedge watchdog: a SIGSTOPped (alive but silent) health cell must be
# killed and respawned by magnusd within the 15s heartbeat window,
# with traffic unaffected.
kill -STOP "$new_health_cell_pid"
wedge_cell_pid=
for attempt in $(seq 1 30); do
  candidate=$(ctl status | sed -n 's/.*health_cell=\([0-9]*\).*/\1/p')
  if [ -n "$candidate" ] && [ "$candidate" != "$new_health_cell_pid" ] \
     && [ "$candidate" -gt 0 ]; then
    wedge_cell_pid=$candidate
    break
  fi
  sleep 1
done
test -n "$wedge_cell_pid"
curl --fail --silent "http://127.0.0.1:$port/hello.txt" >/dev/null
echo "health-cell: wedge watchdog respawned SIGSTOPped cell"

ctl shutdown | grep -q '^OK'
for attempt in 1 2 3 4 5; do
  kill -0 "$magnusd_pid" 2>/dev/null || break
  sleep 1
done
if kill -0 "$magnusd_pid" 2>/dev/null; then
  echo "magnusd did not stop after shutdown" >&2
  exit 1
fi
magnusd_pid=
if curl --silent --max-time 1 -o /dev/null "http://127.0.0.1:$port/healthz" 2>/dev/null; then
  echo "magnus is still answering after magnusd shutdown" >&2
  exit 1
fi
