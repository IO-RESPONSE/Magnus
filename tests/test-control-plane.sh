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
  # cycle0631 M-1 fixture: the deliberately-live pid whose endpoints the
  # startup sweep must leave alone. Reaped here too so a mid-script
  # failure cannot leave it behind.
  if [ -n "${live_pid:-}" ]; then
    kill "$live_pid" >/dev/null 2>&1 || true
    wait "$live_pid" 2>/dev/null || true
  fi
  # No trailing \$ any more (roadmap 5e-1): magnusd_spawn_child_from()
  # always appends --upgrade-socket (and, for an upgrade's own new
  # child, --inherit-fd) after --config <path>, so a leftover child from
  # a failed run mid-script no longer has this exact bare invocation.
  pkill -f "^$magnus_bin --config $config" >/dev/null 2>&1 || true
  # cycle1431 W-1: the pattern above only ever matched the single-child
  # fixture's own magnus. It never matched this script's other trees --
  # the --workers launcher's worker magnusd instances, their magnus
  # children (started against "$work/workers.conf", not "$config") or any
  # of the log/dns/health cells, which are magnusd processes. Whichever
  # path ends this script -- success, a failed assertion under `set -e`,
  # or a signal -- nothing may be left referencing this tmpdir: a
  # survivor keeps the test port and every fd it inherited (notably the
  # flock(1) lock fd a serialized `make test` holds, which used to block
  # the following run for as long as the survivor lived), and `rm -rf`
  # below would otherwise unlink the tree out from under it.
  #
  # This is a backstop, not the fix: the launcher itself is what must not
  # leak (src/magnusd.c's per-worker process group + subreaper sweep,
  # asserted by tests/test-workers-lifecycle.sh). Anything killed here
  # beyond the deliberately-abandoned fixtures above is a product bug
  # that test fails on.
  local stragglers
  stragglers=$(ps -eo pid=,args= \
                 | work="$work" awk 'index($0, ENVIRON["work"]) > 0 { print $1 }')
  if [ -n "$stragglers" ]; then
    kill -TERM $stragglers >/dev/null 2>&1 || true
    sleep 0.3
    stragglers=$(ps -eo pid=,args= \
                   | work="$work" awk 'index($0, ENVIRON["work"]) > 0 { print $1 }')
    [ -n "$stragglers" ] && { kill -KILL $stragglers >/dev/null 2>&1 || true; }
  fi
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

# cycle0431 H-1: magnusd derives pid-suffixed endpoints from the control
# socket path -- the rolling-replacement gate "<socket>.gate.<pid>" and
# the worker handoff endpoint "<socket>.upgrade.<pid>". Those are 16..20
# bytes longer than the control socket itself, so a path that binds
# perfectly well can still make every reload/upgrade impossible, and the
# failure surfaces as "REJECTED candidate startup/hash failed" with no
# mention of path length anywhere. The bound is now derived from
# sockaddr_un.sun_path against the widest value "%d" can render, so
# magnusd refuses such a path at startup and names both the offending
# derivation and the budget.
#
# 91 is the interesting length: the previous guard (a hardcoded
# "+ 8", i.e. "." plus a 7-digit pid) let it through, leaving the
# upgrade endpoint one byte inside sun_path and relying on the kernel's
# pid_max ceiling to stay there. 100 is long enough that the gate
# derivation is the first to overflow.
gate_leaf="magnusd.sock"
check_long_socket() { # <total length> <expected offender substring>
  local target="$1" want="$2" pad dir sock err status
  pad=$(( target - ${#work} - 2 - ${#gate_leaf} ))
  [ "$pad" -ge 1 ] || return 0
  dir="$work/$(printf 'l%.0s' $(seq 1 "$pad"))"
  mkdir -p "$dir"
  sock="$dir/$gate_leaf"
  test "${#sock}" -eq "$target"
  err="$work/long-socket-$target.err"
  status=0
  "$magnusd_bin" --config "$config" --magnus-binary "$magnus_bin" \
    --socket "$sock" --audit-log "$audit" 2>"$err" || status=$?
  test "$status" -eq 2
  grep -q -- '--socket path too long' "$err"
  grep -q -- "$want" "$err"
  grep -q 'keep --socket at most 88 characters' "$err"
  # Refused before anything was created, not half-started.
  test ! -e "$sock"
  rm -rf "$dir"
}
check_long_socket 91 'worker handoff endpoint'
check_long_socket 100 'rolling-replacement gate socket'

# The bound is not over-strict: 108 - 1 (NUL) - 10 (widest %d) - 9
# (".upgrade.") = 88 characters must still get past the length check and
# reach the config load.
ok_pad=$(( 88 - ${#work} - 2 - ${#gate_leaf} ))
if [ "$ok_pad" -ge 1 ]; then
  ok_dir="$work/$(printf 'k%.0s' $(seq 1 "$ok_pad"))"
  mkdir -p "$ok_dir"
  ok_err="$work/ok-socket.err"
  ok_status=0
  "$magnusd_bin" --config "$work/does-not-exist.conf" \
    --magnus-binary "$magnus_bin" --socket "$ok_dir/$gate_leaf" \
    --audit-log "$audit" 2>"$ok_err" || ok_status=$?
  test "$ok_status" -eq 2
  grep -q 'initial config invalid' "$ok_err"
  ! grep -q 'path too long' "$ok_err"
  rm -rf "$ok_dir"
fi

# cycle0431 L-3: --gate-socket is validated against sockaddr_un.sun_path
# (108) at parse time, not against the 256-byte buffer it is copied
# into. A 108..255-byte path used to parse fine and then make main()
# return 1 with no output whatsoever, which is exactly the case magnusd
# reports as a candidate startup failure.
gate_err="$work/gate-socket.err"
gate_status=0
"$magnus_bin" --config "$config" --gate-fd 3 --gate-socket \
  "/tmp/$(printf 'g%.0s' $(seq 1 120))" 2>"$gate_err" || gate_status=$?
test "$gate_status" -eq 2
grep -q -- '--gate-socket: path too long' "$gate_err"
grep -q 'sockaddr_un limit is 108' "$gate_err"

# cycle0631 M-5: a refused gate commit must leave through main()'s single
# cleanup tail, not a bare `return 1` out of the dispatch loop. The
# observable difference is the <upgrade> socket: the cleanup tail closes
# and unlinks it (and the gate socket, and flushes the access log), while
# the old early return left that inode behind for the next generation.
# Drive the gate protocol directly -- magnusd's own UPGRADE path only
# ever sends 'C', so the refusal branch is unreachable through magnusctl.
m5_gate="$work/m5-gate.sock"
m5_upgrade="$work/m5-upgrade.sock"
m5_status=0
python3 -I - "$magnus_bin" "$config" "$m5_gate" "$m5_upgrade" <<'PYEOF' || m5_status=$?
import os, signal, socket, sys

magnus, config, gate_path, upgrade_path = sys.argv[1:5]
# fork/exec by hand rather than through subprocess: magnus accepts the
# gate only on fd 3 exactly, and subprocess's own child-side fd cleanup
# runs *after* preexec_fn and would close a descriptor dup2()'d there.
parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
pid = os.fork()
if pid == 0:
    try:
        parent.close()
        os.dup2(child.fileno(), 3)
        os.set_inheritable(3, True)   # dup2(3, 3) is a no-op, flags included
        os.dup2(os.open(os.devnull, os.O_WRONLY), 2)
        os.execv(magnus, [magnus, "--config", config, "--gate-fd", "3",
                          "--gate-socket", gate_path,
                          "--upgrade-socket", upgrade_path])
    finally:
        os._exit(127)
child.close()


def give_up(message):
    try:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    except OSError:
        pass
    raise SystemExit(message)


def on_alarm(signum, frame):
    give_up("timed out driving the gate handshake")


signal.signal(signal.SIGALRM, on_alarm)
signal.alarm(30)
# The generation's hello: its own config hash, 8 bytes.
hello = b""
while len(hello) < 8:
    chunk = parent.recv(8 - len(hello))
    if not chunk:
        give_up("magnus closed the gate before sending its hello")
    hello += chunk
if not os.path.exists(gate_path):
    give_up("gate socket %s was never bound" % gate_path)
if not os.path.exists(upgrade_path):
    give_up("upgrade socket %s was never bound" % upgrade_path)
# Anything but 'C' is a refused commit: fatal for this generation.
parent.send(b"X")
_, status = os.waitpid(pid, 0)
signal.alarm(0)
parent.close()

if not os.WIFEXITED(status):
    raise SystemExit("magnus died on signal %d instead of exiting"
                     % os.WTERMSIG(status))
if os.WEXITSTATUS(status) != 1:
    raise SystemExit("expected exit status 1 from a refused gate commit, "
                     "got %d" % os.WEXITSTATUS(status))
if os.path.exists(gate_path):
    raise SystemExit("gate socket %s left behind" % gate_path)
if os.path.exists(upgrade_path):
    raise SystemExit("upgrade socket %s left behind: the refused gate "
                     "commit skipped main()'s cleanup tail" % upgrade_path)
PYEOF
test "$m5_status" -eq 0

# cycle0631 M-1: magnusd sweeps *only* provably-dead pid-suffixed
# endpoints at startup. "<socket>.gate.<pid>" (rolling replacement) and
# "<socket>.upgrade.<pid>" (worker handoff) are unlinked by pid-specific
# code that never runs when magnusd is SIGKILLed, so they used to pile
# up in the control-socket directory forever. Lay out one of every case
# before magnusd starts and assert the classification below.
#
# dead_gate_pid: a child that has already been reaped. Linux hands out
# pids monotonically, so this one cannot come back inside this test.
# dead_upgrade_pid: pid_max itself, which the kernel never allocates
# (pids run 1..pid_max-1) -- guaranteed ESRCH, with no reuse race at all.
sh -c 'exit 0' &
dead_gate_pid=$!
wait "$dead_gate_pid" 2>/dev/null || true
dead_upgrade_pid=$(cat /proc/sys/kernel/pid_max 2>/dev/null || echo 4194304)
sleep 300 &
live_pid=$!
kill -0 "$live_pid"

# Real AF_UNIX inodes, not plain files: the sweep's S_ISSOCK check is
# one of the four conditions under test.
bind_socket() { # <path>
  python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[1])
s.close()
' "$1"
  test -S "$1"
}

sweep_dead_gate="$socket.gate.$dead_gate_pid"
sweep_live_gate="$socket.gate.$live_pid"
sweep_dead_upgrade="$socket.upgrade.$dead_upgrade_pid"
sweep_live_upgrade="$socket.upgrade.$live_pid"
sweep_nonnumeric="$socket.gate.notapid"
sweep_plain_file="$socket.gate.$dead_upgrade_pid"
sweep_unrelated="$socket.keep-me"
bind_socket "$sweep_dead_gate"
bind_socket "$sweep_live_gate"
bind_socket "$sweep_dead_upgrade"
bind_socket "$sweep_live_upgrade"
bind_socket "$sweep_nonnumeric"
# Same pid as a swept socket, but a regular file: must survive, because
# magnusd never created it and must not delete operator data.
printf 'not a socket\n' > "$sweep_plain_file"
printf 'keep\n' > "$sweep_unrelated"

"$magnusd_bin" --config "$config" --magnus-binary "$magnus_bin" \
  --socket "$socket" --audit-log "$audit" 2>"$log" &
magnusd_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  [ -S "$socket" ] && break
  sleep 1
done
test -S "$socket"

# cycle0631 M-1 assertions, taken once magnusd is up (the sweep runs
# before it binds the control socket).
if [ -e "$sweep_dead_gate" ]; then
  echo "expected stale gate socket for dead pid $dead_gate_pid to be swept" >&2
  exit 1
fi
if [ -e "$sweep_dead_upgrade" ]; then
  echo "expected stale upgrade socket for dead pid $dead_upgrade_pid" \
       "to be swept" >&2
  exit 1
fi
# A live pid's endpoints are in active use by whoever owns them.
test -S "$sweep_live_gate"
test -S "$sweep_live_upgrade"
# Non-numeric suffix: not a name magnusd derives, so not magnusd's to remove.
test -S "$sweep_nonnumeric"
# A regular file is never unlinked, even at a swept pid's exact name.
test -f "$sweep_plain_file"
test "$(cat "$sweep_plain_file")" = 'not a socket'
# Neither is the control socket itself or any unrelated neighbour.
test -S "$socket"
test -f "$sweep_unrelated"
grep -q "swept stale endpoint $sweep_dead_gate" "$log"
grep -q "swept stale endpoint $sweep_dead_upgrade" "$log"
kill "$live_pid" >/dev/null 2>&1 || true
wait "$live_pid" 2>/dev/null || true
rm -f "$sweep_live_gate" "$sweep_live_upgrade" "$sweep_nonnumeric" \
      "$sweep_plain_file" "$sweep_unrelated"

# Control socket is a high-privilege capability (UPGRADE/RELOAD/SHUTDOWN):
# must be 0700 owner-only, consistent with cell and admin sockets.
test "$(stat -c %a "$socket")" = 700

status1=$(ctl status)
printf '%s\n' "$status1" | grep -q '^OK '
printf '%s\n' "$status1" | grep -q 'last_action=start last_result=ok'
child_pid=$(printf '%s' "$status1" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
test -n "$child_pid"

test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v1'

# A live upgrade: root changes, request must reflect it after reload, and
# the validated successor takes over the inherited listener.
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
current_pid() { ctl status | sed -n 's/.*pid=\([0-9]*\).*/\1/p'; }
test "$(current_pid)" != "$child_pid"
child_pid=$(current_pid)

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

for attempt in $(seq 1 100); do
  ctl status | grep -q 'state=DRAINED' && break
  sleep .1
done
ctl status | grep -q 'pid=-1 .*state=DRAINED'
ctl drain | grep -q '^OK'
crashes=$(grep -c 'result=crashed' "$audit")
cell=$(ctl status | sed -n 's/.*dns_cell=\([0-9]*\).*/\1/p')
kill -9 "$cell"
for attempt in $(seq 1 100); do
  new=$(ctl status | sed -n 's/.*dns_cell=\([0-9]*\).*/\1/p')
  if [ -n "$new" ] && [ "$new" != "$cell" ]; then break; fi
  sleep .1
done
test -n "$new"
test "$new" != "$cell"
ctl status | grep -q 'pid=-1 .*state=DRAINED'
test "$(grep -c 'result=crashed' "$audit")" = "$crashes"
if curl -s --max-time 1 "http://127.0.0.1:$port/healthz"; then exit 1; fi
ctl reload --config "$config" "$staged" | grep -q '^OK '
ctl status | grep -q 'state=RUNNING'
respawned_pid=$(current_pid)
test "$(curl -fsS "http://127.0.0.1:$port/hello.txt")" = root-v2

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

# Log cell C1 policy (cycle0631): the access log quotes the request
# target verbatim, and magnus_http_parse() rejects only bytes < 0x20 and
# 0x7f in one -- so before this cycle a raw 0x9B (8-bit CSI) in a request
# target travelled through magnus, through the log-cell socket, and out
# of the cell's stderr unchanged, where a terminal or log viewer acts on
# it exactly as it acts on "ESC [". Measured end-to-end here, through the
# real magnusd-supervised log cell rather than in isolation, because that
# relay is the whole point: the formatter escapes (so magnus's own batch
# stays acceptable) and the cell rejects (so a batch carrying a C1 came
# from something that is not magnus). Hangul must survive byte for byte
# in the same pass -- 0x80..0x9F is also UTF-8's continuation-byte range,
# so a byte-range ban would have broken every non-ASCII target.
log_before=$(wc -c < "$log")
python3 - "$port" <<'PYINNER'
import socket, sys, time
port = int(sys.argv[1])
# A raw 0x9B, its well-formed UTF-8 encoding C2 9B, and "/검색?q=한글".
for target in (b"/\x9b2J", b"/\xc2\x9b2J",
               "/검색?q=한글".encode("utf-8")):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(b"GET " + target + b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    while s.recv(65536):
        pass
    s.close()
time.sleep(2)
print("c1: three targets sent")
PYINNER
sleep 2
python3 - "$log" "$log_before" <<'PYINNER'
import sys
path, before = sys.argv[1], int(sys.argv[2])
with open(path, "rb") as handle:
    handle.seek(before)
    tail = handle.read()
lines = [l for l in tail.split(b"\n") if l.startswith(b"access ")]
assert lines, "no access lines relayed by the log cell"
# 1. Nothing that decodes to a C1 control came out of the cell. Note
#    that this is deliberately NOT "no byte in 0x80..0x9F": the Hangul
#    line below legitimately contains 0x80 twice (검 = EA B2 80,
#    글 = EA B8 80), which is exactly why the policy is a code-point
#    rule and not a byte-range one. Decoded the same way
#    magnus_cell_proto_check_log_batch() walks a batch -- a byte that
#    starts no well-formed sequence stands on its own.
def has_c1(data):
    i = 0
    while i < len(data):
        b = data[i]
        if b < 0x80:
            i += 1
            continue
        if 0xC2 <= b <= 0xDF:
            width, code = 2, b & 0x1F
        elif 0xE0 <= b <= 0xEF:
            width, code = 3, b & 0x0F
        elif 0xF0 <= b <= 0xF4:
            width, code = 4, b & 0x07
        else:
            if b <= 0x9F:
                return True
            i += 1
            continue
        ok = i + width <= len(data)
        if ok:
            for k in range(1, width):
                if not 0x80 <= data[i + k] <= 0xBF:
                    ok = False
                    break
                code = (code << 6) | (data[i + k] & 0x3F)
            if ok and ((width == 3 and code < 0x800)
                       or (width == 4 and code < 0x10000)
                       or 0xD800 <= code <= 0xDFFF or code > 0x10FFFF):
                ok = False
        if not ok:
            if b <= 0x9F:
                return True
            i += 1
            continue
        if 0x80 <= code <= 0x9F:
            return True
        i += width
    return False

for line in lines:
    assert not has_c1(line), "C1 control relayed: %r" % (line,)
# 2. The two hostile targets arrived percent-escaped, not dropped: one
#    bad request must not cost a whole batch of other requests' lines.
joined = b"\n".join(lines)
assert b"target=/%9B2J" in joined, joined
assert b"target=/%C2%9B2J" in joined, joined
# 3. ...and the Hangul target is byte-for-byte intact.
assert "target=/검색?q=한글".encode("utf-8") in joined, joined
print("c1: 0x9B -> %9B, C2 9B -> %C2%9B, Hangul intact, nothing dropped")
PYINNER
# The cell never had to reject a batch, i.e. the sender-side escape held.
! grep -q 'log cell: dropped' "$log"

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

# Start from TLS on the same nonstandard port, rotate the pinned leaf,
# and prove crash recovery uses the new credentials.
for id in a b; do
  openssl req -newkey rsa:2048 -nodes -x509 -days 1 -subj /CN=localhost \
    -keyout "$work/$id.key" -out "$work/$id.pem" 2>/dev/null
  cat "$staged" > "$work/$id.conf"
  printf 'tls_cert = %s\ntls_key = %s\n' "$work/$id.pem" "$work/$id.key" >> "$work/$id.conf"
done
cp "$work/a.conf" "$config"
"$magnusd_bin" --config "$config" --magnus-binary "$magnus_bin" \
  --socket "$socket" --audit-log "$audit" 2>>"$log" &
magnusd_pid=$!
for attempt in $(seq 1 100); do
  [ -S "$socket" ] && break
  sleep .1
done
tls_body() {
  curl --noproxy '*' --max-time 2 -fsS --cacert "$work/$1.pem" \
    "https://localhost:$port/hello.txt"
}
test "$(tls_body a)" = root-v2
ctl reload --config "$config" "$work/b.conf" | grep -q '^OK '
test "$(tls_body b)" = root-v2
old=$(current_pid)
kill -9 "$old"
for attempt in $(seq 1 100); do
  candidate=$(current_pid)
  if [ -n "$candidate" ] && [ "$candidate" != "$old" ]; then break; fi
  sleep .1
done
test "$candidate" != "$old"
test "$(tls_body b)" = root-v2

# A valid schema with mismatched key must not be masked by old /healthz.
sed 's/b.key/a.key/' "$work/b.conf" > "$work/mismatch"
out=$(ctl reload --config "$config" "$work/mismatch" || true)
grep -q '^ROLLED_BACK' <<<"$out"
cmp "$work/b.conf" "$config"
test "$(current_pid)" = "$candidate"
test "$(tls_body b)" = root-v2

# A live but unhealthy candidate must never receive the commit command.
hash=$(ctl status | sed -n 's/.*config_hash=\([^ ]*\).*/\1/p')
cat > "$work/fake" <<EOF
#!/usr/bin/env python3
import os, socket, ssl, struct, sys, pathlib, time
path = pathlib.Path('$work')
(path/'pid').write_text(str(os.getpid()))
gate_sock_path = sys.argv[sys.argv.index('--gate-socket') + 1]
gate = socket.socket(fileno=3)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(gate_sock_path)
os.chmod(gate_sock_path, 0o700)
srv.listen()
gate.send(struct.pack('Q', 0x$hash))
c,_ = srv.accept()
assert c.recv(1,socket.MSG_PEEK) == bytes([22])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
mode = (path/'mode').read_text().strip()
leaf = 'a' if mode == 'wrong' else 'b'
ctx.load_cert_chain(path/(leaf+'.pem'), path/(leaf+'.key'))
c = ctx.wrap_socket(c, server_side=True)
if mode == 'wrong':
    if c.recv(4096): (path/'unverified-request').touch()
    time.sleep(10)
assert mode == 'wrong' or c.recv(4096).startswith(b'GET /healthz ')
(path/'tls').touch()
if mode == 'silent': time.sleep(10)
c.sendall(b'HTTP/1.1 20')
if mode == 'split':
    c.sendall(b'0 OK\\r\\n\\r\\n')
    assert gate.recv(1) == b'C'
    (path/'split-ok').touch()
    gate.send(b'N')  # simulate activation failure after successful probe
    time.sleep(10)
c.sendall(b'00 Bad\\r\\n\\r\\n')
if gate.recv(1) == b'C':
    (path/'commit').touch()
    gate.send(b'A')
EOF
chmod +x "$work/fake"
for mode in malformed wrong silent; do
  echo "$mode" > "$work/mode"
  out=$(timeout 8 "$magnusctl_bin" upgrade "$work/fake" --socket "$socket" || true)
  grep -q '^REJECTED candidate health' <<<"$out"
  test ! -e "$work/commit"
  if kill -0 "$(cat "$work/pid")" 2>/dev/null; then exit 1; fi
  test "$(current_pid)" = "$candidate"
  test "$(tls_body b)" = root-v2
done
test -f "$work/tls"
test ! -e "$work/unverified-request"
echo split > "$work/mode"
out=$(ctl upgrade "$work/fake" || true)
grep -q '^REJECTED activation' <<<"$out"
test -f "$work/split-ok"
if kill -0 "$(cat "$work/pid")" 2>/dev/null; then exit 1; fi
test "$(current_pid)" = "$candidate"
test "$(tls_body b)" = root-v2
ctl upgrade | grep -q '^OK '
test "$(tls_body b)" = root-v2
# No stale gate Unix sockets may linger after failed or committed replacements.
if ls "$socket".gate.* >/dev/null 2>&1; then
  echo "stale gate sockets left behind after replacement" >&2
  exit 1
fi
ctl shutdown | grep -q '^OK'
wait "$magnusd_pid"
magnusd_pid=

# F-10 regression: replacement-candidate gate listener must be a 0700 +
# SO_PEERCRED (uid == euid && pid == ppid) Unix socket rather than a
# loopback TCP port; unauthorized local peers must be rejected, and even
# an authorized supervisor probe may only reach /healthz (never /metrics
# or the new route table) over both plaintext and TLS gates.
gate_port=$((port + 7))
python3 - "$magnus_bin" "$work" "$gate_port" <<'PYEOF'
import os, socket, ssl, stat, struct, subprocess, sys, time

magnus_bin, work, gate_port = sys.argv[1], sys.argv[2], int(sys.argv[3])

def run_gate_case(use_tls):
    tag = "tls" if use_tls else "plain"
    cfg = os.path.join(work, f"gate-{tag}.conf")
    upg = os.path.join(work, f"gate-{tag}.upgrade")
    gate_sock = os.path.join(work, f"gate-{tag}.sock")
    with open(cfg, "w") as f:
        f.write(f"port = {gate_port}\nroot = {work}/root-v2\n")
        if use_tls:
            f.write(f"tls_cert = {work}/b.pem\ntls_key = {work}/b.key\n")
    parent_fd, child_fd = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pid = None
    try:
        pid = os.fork()
        if pid == 0:
            parent_fd.close()
            if child_fd.fileno() != 3:
                os.dup2(child_fd.fileno(), 3)
                child_fd.close()
            os.set_inheritable(3, True)
            devnull = os.open(os.devnull, os.O_RDWR)
            os.dup2(devnull, 1)
            os.dup2(devnull, 2)
            if devnull > 3:
                os.close(devnull)
            os.execv(magnus_bin, [
                magnus_bin, "--config", cfg, "--upgrade-socket", upg,
                "--gate-fd", "3", "--gate-socket", gate_sock,
            ])
            os._exit(127)
        child_fd.close()
        parent_fd.settimeout(5)
        hello = parent_fd.recv(64)
        assert len(hello) == 8, f"expected 8-byte gate hello, got {len(hello)}"

        st = os.stat(gate_sock)
        assert stat.S_ISSOCK(st.st_mode), "gate path is not a Unix socket"
        assert stat.S_IMODE(st.st_mode) == 0o700, oct(stat.S_IMODE(st.st_mode))

        # Public TCP port must NOT be bound during gate phase.
        try:
            s_tcp = socket.create_connection(("127.0.0.1", gate_port), timeout=1)
            s_tcp.close()
            assert False, "public TCP port unexpectedly open during gate phase"
        except (ConnectionRefusedError, OSError):
            pass

        # Unauthorized local peer (same UID, different PID != getppid()):
        # must be rejected by SO_PEERCRED before receiving any HTTP response.
        probe_code = """
import socket, ssl, sys
path, use_tls, target = sys.argv[1], sys.argv[2] == "1", sys.argv[3]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(path)
    if use_tls:
        ctx = ssl.create_default_context(cafile=sys.argv[4])
        ctx.check_hostname = False
        s = ctx.wrap_socket(s, server_hostname='localhost')
    s.sendall(f'GET {target} HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n'.encode())
    data = s.recv(4096)
    sys.stdout.buffer.write(data)
except (ConnectionResetError, BrokenPipeError, ssl.SSLError, OSError):
    pass
finally:
    s.close()
"""
        for target in ("/healthz", "/metrics", "/hello.txt"):
            res = subprocess.run(
                [sys.executable, "-c", probe_code, gate_sock,
                 "1" if use_tls else "0", target, os.path.join(work, "b.pem")],
                capture_output=True, timeout=5
            )
            assert res.stdout == b"", (
                f"unauthorized local peer got data on {tag} {target}: {res.stdout!r}"
            )

        # Authorized supervisor (this parent PID == candidate's getppid()):
        # /healthz must return 200 OK; /metrics and route targets must be 403.
        def authorized_req(target):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect(gate_sock)
            if use_tls:
                ctx = ssl.create_default_context(cafile=os.path.join(work, "b.pem"))
                ctx.check_hostname = False
                ctx.set_alpn_protocols(["http/1.1"])
                s = ctx.wrap_socket(s, server_hostname="localhost")
            s.sendall(f"GET {target} HTTP/1.1\r\nHost: magnusd\r\nConnection: close\r\n\r\n".encode())
            chunks = []
            while True:
                part = s.recv(4096)
                if not part:
                    break
                chunks.append(part)
            s.close()
            return b"".join(chunks)

        r_health = authorized_req("/healthz")
        assert r_health.startswith(b"HTTP/1.1 200 OK\r\n"), r_health
        assert b"magnus: ok\n" in r_health, r_health

        r_metrics = authorized_req("/metrics")
        assert r_metrics.startswith(b"HTTP/1.1 403 Forbidden\r\n"), r_metrics
        assert b"magnus_requests_total" not in r_metrics, r_metrics

        r_static = authorized_req("/hello.txt")
        assert r_static.startswith(b"HTTP/1.1 403 Forbidden\r\n"), r_static
        assert b"root-v2" not in r_static, r_static

        # Commit ('C' -> 'A'): gate socket unlinked, real TCP listener active.
        parent_fd.send(b"C")
        assert parent_fd.recv(1) == b"A"
        assert not os.path.exists(gate_sock), "gate socket not unlinked after commit"

        s_live = socket.create_connection(("127.0.0.1", gate_port), timeout=3)
        if use_tls:
            ctx = ssl.create_default_context(cafile=os.path.join(work, "b.pem"))
            ctx.check_hostname = False
            s_live = ctx.wrap_socket(s_live, server_hostname="localhost")
        s_live.sendall(b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        live_chunks = []
        while True:
            part = s_live.recv(4096)
            if not part:
                break
            live_chunks.append(part)
        live_resp = b"".join(live_chunks)
        s_live.close()
        assert live_resp.startswith(b"HTTP/1.1 200 OK\r\n") and b"root-v2" in live_resp, live_resp
    finally:
        parent_fd.close()
        if pid is not None:
            try:
                os.kill(pid, 15)
            except ProcessLookupError:
                pass
            for _ in range(50):
                wpid, _ = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    pid = None
                    break
                time.sleep(0.1)
            if pid is not None:
                try:
                    os.kill(pid, 9)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
        for p in (upg, gate_sock):
            if os.path.exists(p):
                os.unlink(p)

def run_gate_orphan_case():
    """cycle0831 L-1 regression: the supervising magnusd's pid is
    snapshotted once at candidate startup, so a candidate that outlives
    its supervisor still authenticates gate peers against the pid that
    actually spawned it -- not against whatever getppid() returns after
    the kernel reparents it (1, or a subreaper). The old per-accept
    getppid() meant a dead magnusd silently turned the gate into
    "refuse everyone" (and, running as root, could even start admitting
    a pid-1 peer instead). Every refusal must now also report the uid/pid
    it saw and the pair it expected, which is what this asserts: the
    expected pid is the spawner's, proving the snapshot survived
    reparenting, and there is a diagnostic at all.

    The candidate is spawned by a middle process that exits immediately,
    which is what makes the candidate an orphan while leaving us a known
    "supervisor pid" to assert against."""
    cfg = os.path.join(work, "gate-orphan.conf")
    upg = os.path.join(work, "gate-orphan.upgrade")
    gate_sock = os.path.join(work, "gate-orphan.sock")
    err_path = os.path.join(work, "gate-orphan.err")
    pid_path = os.path.join(work, "gate-orphan.pid")
    for stale in (err_path, pid_path, upg, gate_sock):
        if os.path.exists(stale):
            os.unlink(stale)
    with open(cfg, "w") as f:
        f.write(f"port = {gate_port}\nroot = {work}/root-v2\n")

    parent_fd, child_fd = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    middle = os.fork()
    if middle == 0:
        parent_fd.close()
        candidate = os.fork()
        if candidate == 0:
            if child_fd.fileno() != 3:
                os.dup2(child_fd.fileno(), 3)
                child_fd.close()
            os.set_inheritable(3, True)
            err_fd = os.open(err_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            devnull = os.open(os.devnull, os.O_RDWR)
            os.dup2(devnull, 1)
            os.dup2(err_fd, 2)
            if devnull > 3:
                os.close(devnull)
            if err_fd > 3:
                os.close(err_fd)
            os.execv(magnus_bin, [
                magnus_bin, "--config", cfg, "--upgrade-socket", upg,
                "--gate-fd", "3", "--gate-socket", gate_sock,
            ])
            os._exit(127)
        with open(pid_path, "w") as f:
            f.write(str(candidate))
        # Stay alive until the candidate has actually started: the pid
        # snapshot is taken at the top of its main(), and the gate socket
        # is bound well after that, so a bound socket proves the snapshot
        # already happened. Exiting before then would hand the candidate a
        # getppid() of 1 at startup and test nothing (which is exactly
        # what the first run of this test did).
        for _ in range(100):
            if os.path.exists(gate_sock):
                break
            time.sleep(0.05)
        os._exit(0)
    child_fd.close()
    os.waitpid(middle, 0)  # the "supervisor" is gone; the candidate is an orphan

    candidate = None
    try:
        parent_fd.settimeout(5)
        hello = parent_fd.recv(64)
        assert len(hello) == 8, f"expected 8-byte gate hello, got {len(hello)}"
        candidate = int(open(pid_path).read())
        assert os.getpid() != middle

        # Same uid, wrong pid: refused before any HTTP response, exactly
        # as in the supervised case above.
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(2)
        try:
            probe.connect(gate_sock)
            probe.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n"
                          b"Connection: close\r\n\r\n")
            data = probe.recv(4096)
        except OSError:
            data = b""
        finally:
            probe.close()
        assert data == b"", f"orphaned gate served an unauthorized peer: {data!r}"

        want_expected = f"expected uid={os.geteuid()} pid={middle}"
        want_seen = f"refused peer uid={os.geteuid()} pid={os.getpid()}"
        deadline = time.time() + 5
        errtext = ""
        while time.time() < deadline:
            if os.path.exists(err_path):
                with open(err_path) as f:
                    errtext = f.read()
            if want_expected in errtext and want_seen in errtext:
                break
            time.sleep(0.1)
        assert want_expected in errtext, (
            f"gate refusal did not name the snapshotted supervisor pid "
            f"{middle} (getppid() is now {os.getppid()}-style reparented): "
            f"{errtext!r}")
        assert want_seen in errtext, errtext
    finally:
        parent_fd.close()
        if candidate:
            try:
                os.kill(candidate, 9)
            except ProcessLookupError:
                pass
        for p in (upg, gate_sock):
            if os.path.exists(p):
                os.unlink(p)

run_gate_case(False)
run_gate_case(True)
run_gate_orphan_case()
print("f10-gate-isolation: plain + tls 0700/SO_PEERCRED/healthz-only ok")
print("l1-gate-supervisor-snapshot: orphaned candidate still authenticates "
      "against the spawning magnusd pid and reports every refusal ok")
PYEOF

# F-11(a)(b) regression: magnusctl restores staged config on ERROR and any
# non-OK/non-ROLLED_BACK reply (while respecting ROLLED_BACK), and refuses
# to stage when the existing config reaches or exceeds the 64 KiB snapshot
# limit instead of silently truncating previous_content.
python3 - "$magnusctl_bin" "$work" "$port" <<'PYEOF'
import os, socket, subprocess, sys, threading

ctl_bin, work, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
orig_cfg = f"port = {port}\nroot = {work}/root\n"
staged_cfg = f"port = {port}\nroot = {work}/root-v2\n"
staged_path = os.path.join(work, "f11-staged.conf")
with open(staged_path, "w") as f:
    f.write(staged_cfg)

def run_mock_reply(cfg_path, reply_line, daemon_rewrite=None):
    sock_path = os.path.join(work, "f11-mock.sock")
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    hit = [False]
    def serve():
        srv.settimeout(5)
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            return
        hit[0] = True
        conn.recv(256)
        if daemon_rewrite is not None:
            with open(cfg_path, "w") as f:
                f.write(daemon_rewrite)
        conn.sendall(reply_line)
        conn.close()
    t = threading.Thread(target=serve)
    t.start()
    res = subprocess.run(
        [ctl_bin, "reload", "--socket", sock_path, "--config", cfg_path, staged_path],
        capture_output=True, text=True, timeout=5
    )
    t.join()
    srv.close()
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    return res, hit[0]

cfg_path = os.path.join(work, "f11-live.conf")

# 1. ERROR reply must trigger local restore of previous_content.
with open(cfg_path, "w") as f:
    f.write(orig_cfg)
res, hit = run_mock_reply(cfg_path, b"ERROR snapshot restore failed\n")
assert hit and res.returncode != 0
assert open(cfg_path).read() == orig_cfg, "config not restored after ERROR"

# 2. Unexpected non-OK/non-ROLLED_BACK reply must also restore.
with open(cfg_path, "w") as f:
    f.write(orig_cfg)
res, hit = run_mock_reply(cfg_path, b"UNEXPECTED reply\n")
assert hit and res.returncode != 0
assert open(cfg_path).read() == orig_cfg, "config not restored after unexpected reply"

# 3. ROLLED_BACK must preserve the daemon's own atomic restore without clobbering.
daemon_ver = f"# daemon-atomic-restore\n{orig_cfg}"
with open(cfg_path, "w") as f:
    f.write(orig_cfg)
res, hit = run_mock_reply(cfg_path, b"ROLLED_BACK candidate health failed\n",
                          daemon_rewrite=daemon_ver)
assert hit and res.returncode != 0
assert open(cfg_path).read() == daemon_ver, "magnusctl clobbered ROLLED_BACK restore"

# 4. 64 KiB boundary: exact 65536 bytes and 65537 bytes must error BEFORE
#    touching config_path or contacting the daemon; 65535 bytes must work
#    with zero truncation on restore.
def make_padded_config(target_size):
    base = orig_cfg
    assert len(base) < target_size
    pad_needed = target_size - len(base)
    lines = []
    while pad_needed > 0:
        if pad_needed >= 64:
            lines.append("#" + ("a" * 62) + "\n")
            pad_needed -= 64
        elif pad_needed == 1:
            lines.append("\n")
            pad_needed -= 1
        else:
            lines.append("#" + ("a" * (pad_needed - 2)) + "\n")
            pad_needed = 0
    content = base + "".join(lines)
    assert len(content) == target_size
    return content

for bad_size in (65536, 65537):
    big = make_padded_config(bad_size)
    with open(cfg_path, "w") as f:
        f.write(big)
    res, hit = run_mock_reply(cfg_path, b"OK 0000000000000000\n")
    assert res.returncode != 0, f"expected error for {bad_size}-byte config"
    assert not hit, f"daemon should not be contacted for {bad_size}-byte config"
    assert open(cfg_path).read() == big, f"{bad_size}-byte config was modified"

ok_65535 = make_padded_config(65535)
with open(cfg_path, "w") as f:
    f.write(ok_65535)
res, hit = run_mock_reply(cfg_path, b"ERROR forced rollback\n")
assert hit and res.returncode != 0
assert open(cfg_path).read() == ok_65535, "65535-byte config truncated on restore"

# 5. M-3 atomic restore: successful restore replaces config_path via rename
#    (new inode, mode preserved, no leftover .tmp-* files), and a mid-write
#    failure (RLIMIT_FSIZE -> EFBIG) or unwritable directory (EACCES) leaves
#    the existing file completely intact instead of truncating it in place.
import glob, resource, signal, stat

m3_dir = os.path.join(work, "m3-atomic")
os.makedirs(m3_dir, exist_ok=True)
m3_cfg = os.path.join(m3_dir, "live.conf")

# 5a. Normal atomic restore: inode changes on rename, mode preserved, clean dir.
with open(m3_cfg, "w") as f:
    f.write(orig_cfg)
os.chmod(m3_cfg, 0o644)
staged_ino = [None]
sock_path = os.path.join(work, "m3-mock.sock")
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(1)
def serve_record_ino():
    srv.settimeout(5)
    conn, _ = srv.accept()
    conn.recv(256)
    staged_ino[0] = os.stat(m3_cfg).st_ino
    conn.sendall(b"ERROR trigger atomic restore\n")
    conn.close()
t = threading.Thread(target=serve_record_ino)
t.start()
res = subprocess.run(
    [ctl_bin, "reload", "--socket", sock_path, "--config", m3_cfg, staged_path],
    capture_output=True, text=True, timeout=5
)
t.join()
srv.close()
os.unlink(sock_path)
assert res.returncode != 0
assert open(m3_cfg).read() == orig_cfg
st_after = os.stat(m3_cfg)
assert st_after.st_ino != staged_ino[0], "restore did not replace via atomic rename"
assert stat.S_IMODE(st_after.st_mode) == 0o644, oct(st_after.st_mode)
assert not glob.glob(os.path.join(m3_dir, "*.tmp-*")), "leftover temp file after restore"

# 5b. Mid-write failure (RLIMIT_FSIZE = 2048, orig = 8192B, staged < 2048B):
#     staging succeeds, restore hits EFBIG on temp file, unlinks temp file,
#     and leaves m3_cfg intact (NOT truncated to 0 or partial bytes).
orig_8k = make_padded_config(8192)
with open(m3_cfg, "w") as f:
    f.write(orig_8k)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(1)
def serve_error():
    srv.settimeout(5)
    conn, _ = srv.accept()
    conn.recv(256)
    conn.sendall(b"ERROR force restore under fsize limit\n")
    conn.close()
t = threading.Thread(target=serve_error)
t.start()
def apply_fsize_limit():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (2048, 2048))
res = subprocess.run(
    [ctl_bin, "reload", "--socket", sock_path, "--config", m3_cfg, staged_path],
    capture_output=True, text=True, timeout=5, preexec_fn=apply_fsize_limit
)
t.join()
srv.close()
os.unlink(sock_path)
assert res.returncode != 0
assert "warning: could not restore" in res.stderr, res.stderr
assert open(m3_cfg).read() == staged_cfg, "live config was truncated on failed atomic restore"
assert not glob.glob(os.path.join(m3_dir, "*.tmp-*")), "leftover temp file after failed restore"

# 5c. Unwritable directory during restore (EACCES on mkstemp) leaves m3_cfg intact.
with open(m3_cfg, "w") as f:
    f.write(orig_cfg)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(1)
def serve_ro_dir():
    srv.settimeout(5)
    conn, _ = srv.accept()
    conn.recv(256)
    os.chmod(m3_dir, 0o555)
    conn.sendall(b"ERROR force restore in ro dir\n")
    conn.close()
t = threading.Thread(target=serve_ro_dir)
t.start()
try:
    res = subprocess.run(
        [ctl_bin, "reload", "--socket", sock_path, "--config", m3_cfg, staged_path],
        capture_output=True, text=True, timeout=5
    )
finally:
    os.chmod(m3_dir, 0o755)
t.join()
srv.close()
os.unlink(sock_path)
assert res.returncode != 0
assert "warning: could not restore" in res.stderr, res.stderr
assert open(m3_cfg).read() == staged_cfg, "live config damaged when restore mkstemp failed"
assert not glob.glob(os.path.join(m3_dir, "*.tmp-*")), "leftover temp file in ro dir case"

print("f11-magnusctl: ERROR restore + ROLLED_BACK guard + 64KiB boundary + M-3 atomic restore ok")
PYEOF

# F-11(c) regression: old worker health probe uses retries + raised
# timeout (surviving a 2.5s transient stall that previously exceeded the
# 2s single-shot timeout), explicitly restarts a permanently wedged old
# worker on failed replacement, and explicitly transitions to DRAINED
# when restart recovery also fails.
f11_bin="$work/magnus-f11-bin"
cp "$magnus_bin" "$f11_bin"
chmod +x "$f11_bin"
f11_config="$work/f11-daemon.conf"
f11_socket="$work/f11-daemon.sock"
f11_audit="$work/f11-audit.log"
f11_log="$work/f11-daemon.log"
printf 'port = %s\nroot = %s\n' "$port" "$work/root" > "$f11_config"
"$magnusd_bin" --config "$f11_config" --magnus-binary "$f11_bin" \
  --socket "$f11_socket" --audit-log "$f11_audit" 2>"$f11_log" &
magnusd_pid=$!
for attempt in $(seq 1 100); do
  [ -S "$f11_socket" ] && break
  sleep .1
done
test -S "$f11_socket"
f11_ctl() { "$magnusctl_bin" "$@" --socket "$f11_socket"; }
f11_pid() { f11_ctl status | sed -n 's/.*pid=\([0-9]*\).*/\1/p'; }

# 1. Transient 2.5s stall on old worker during a failed upgrade must NOT
#    falsely trip "previous worker unavailable" or kill the worker.
old_p=$(f11_pid)
test -n "$old_p"
kill -STOP "$old_p"
(sleep 2.5; kill -CONT "$old_p" 2>/dev/null || true) &
cont_helper=$!
out=$(f11_ctl upgrade /nonexistent/magnus-binary || true)
wait "$cont_helper"
printf '%s\n' "$out" | grep -q '^REJECTED'
test "$(f11_pid)" = "$old_p"
f11_ctl status | grep -q 'state=RUNNING'
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v1'

# 2. Permanently wedged old worker during a failed reload must be stopped
#    and explicitly restarted into a fresh healthy RUNNING worker.
#
#    cycle0831 L-6 rides along on the same wedge: with the old worker
#    SIGSTOPped, magnusd spends the full old-worker re-check window
#    (3 attempts x 3s plus 2 x 200ms of backoff, ~9.4s) inside
#    magnusd_check_old_worker_health(). Cell supervision used to stop
#    dead for all of it; now each retry delay runs one supervision tick.
#    The log cell is killed just after the reload starts and must be
#    respawned *while the reload is still running* -- i.e. before the
#    main loop gets its next tick back -- which is what distinguishes
#    "supervised inside the window" from "supervised once it closed".
f11_bad_reload="$work/f11-bad-tls.conf"
printf 'port = %s\nroot = %s\ntls_cert = %s\ntls_key = %s\n' \
  "$port" "$work/root-v2" "$work/b.pem" "$work/a.key" > "$f11_bad_reload"
l6_log_cell() {
  # awk last in the pipeline on purpose: under `set -o pipefail` a ps
  # that reports nothing must not fail the whole command substitution.
  { ps -o pid=,args= --ppid "$magnusd_pid" 2>/dev/null || true; } \
    | awk '/--log-cell/ { print $1; exit }'
}
l6_before=$(l6_log_cell)
test -n "$l6_before"
old_p=$(f11_pid)
kill -STOP "$old_p"
f11_ctl reload --config "$f11_config" "$f11_bad_reload" > "$work/l6-reload.out" 2>&1 &
l6_reload=$!
sleep 0.3
kill -9 "$l6_before"
l6_after=
for attempt in $(seq 1 90); do
  kill -0 "$l6_reload" 2>/dev/null || break
  l6_now=$(l6_log_cell)
  if [ -n "$l6_now" ] && [ "$l6_now" != "$l6_before" ]; then
    l6_after=$l6_now
    break
  fi
  sleep .1
done
if [ -z "$l6_after" ]; then
  echo "log cell was not respawned while magnusd sat in the old-worker" \
       "re-check window (cycle0831 L-6)" >&2
  exit 1
fi
wait "$l6_reload" || true
grep -qF "log-cell (re)spawned pid=$l6_after" "$f11_log"
out=$(cat "$work/l6-reload.out")
echo "l6-cell-supervision: log cell respawned ($l6_before -> $l6_after)" \
     "during the ~9.4s old-worker re-check window ok"
printf '%s\n' "$out" | grep -q 'previous worker restarted'
new_p=$(f11_pid)
test -n "$new_p"
test "$new_p" != "$old_p"
if kill -0 "$old_p" 2>/dev/null; then
  echo "wedged old worker $old_p was not terminated during recovery" >&2
  exit 1
fi
f11_ctl status | grep -q 'state=RUNNING'
grep -q 'detail="previous worker unavailable"' "$f11_audit"
grep -q 'detail="previous worker restarted after rollback"' "$f11_audit"
grep -q "root = $work/root$" "$f11_config"
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v1'

# 3. Permanently wedged old worker when restart ALSO fails must transition
#    explicitly to state=DRAINED (pid=-1), return ERROR, and restore the
#    staged config back to the last-good content.
old_p=$(f11_pid)
kill -STOP "$old_p"
printf '#!/bin/sh\nexit 1\n' > "$f11_bin.tmp"
chmod +x "$f11_bin.tmp"
mv -f "$f11_bin.tmp" "$f11_bin"
out=$(f11_ctl reload --config "$f11_config" "$staged" || true)
printf '%s\n' "$out" | grep -q '^ERROR .*worker drained'
f11_ctl status | grep -q 'pid=-1 .*state=DRAINED'
if kill -0 "$old_p" 2>/dev/null; then
  echo "wedged old worker $old_p survived failed recovery" >&2
  exit 1
fi
grep -q 'detail="previous worker recovery failed; state=DRAINED"' "$f11_audit"
grep -q "root = $work/root$" "$f11_config"

# Restoring a working binary lets the operator bring the drained supervisor
# cleanly back to RUNNING via reload.
cp "$magnus_bin" "$f11_bin.tmp"
chmod +x "$f11_bin.tmp"
mv -f "$f11_bin.tmp" "$f11_bin"
f11_ctl reload --config "$f11_config" "$staged" | grep -q '^OK '
f11_ctl status | grep -q 'state=RUNNING'
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v2'
echo "f11-magnusd: retry-tolerance + wedged-restart + drained-fallback ok"

f11_ctl shutdown | grep -q '^OK'
wait "$magnusd_pid"
magnusd_pid=

# ---------------------------------------------------------------------------
# cycle1031 H-4: magnusd --workers N launcher --socket length validation
# (accounting for the widest ".w<N-1>" sub-worker suffix), per-worker
# exponential restart backoff (1s -> 2s, no EINTR fork storm), and immediate
# exit(2) startup-error storm prevention.
# ---------------------------------------------------------------------------
check_workers_long_socket() { # <workers> <total_len> <expected_budget>
  local workers="$1" target="$2" budget="$3" pad dir sock err status
  pad=$(( target - ${#work} - 2 - ${#gate_leaf} ))
  [ "$pad" -ge 1 ] || return 0
  dir="$work/$(printf 'w%.0s' $(seq 1 "$pad"))"
  mkdir -p "$dir"
  sock="$dir/$gate_leaf"
  test "${#sock}" -eq "$target"
  err="$work/workers-long-$workers-$target.err"
  status=0
  "$magnusd_bin" --workers "$workers" --config "$config" \
    --magnus-binary "$magnus_bin" --socket "$sock" --audit-log "$audit" \
    2>"$err" || status=$?
  test "$status" -eq 2
  grep -q -- '--socket path too long' "$err"
  grep -q -- "keep --socket at most $budget characters" "$err"
  test ! -e "$sock"
  test ! -e "$sock.w0"
  rm -rf "$dir"
}
# Single-worker budget is 88; --workers 2 appends ".w1" (3 bytes -> budget 85);
# --workers 11 appends ".w10" (4 bytes -> budget 84).
check_workers_long_socket 2 86 85
check_workers_long_socket 11 85 84

# Exact boundary for --workers 2 (85 chars) passes the length check and reaches
# config load (same pattern as the 88-char single-worker boundary check above).
w_ok_pad=$(( 85 - ${#work} - 2 - ${#gate_leaf} ))
if [ "$w_ok_pad" -ge 1 ]; then
  w_ok_dir="$work/$(printf 'm%.0s' $(seq 1 "$w_ok_pad"))"
  mkdir -p "$w_ok_dir"
  w_ok_err="$work/workers-ok-socket.err"
  w_ok_status=0
  "$magnusd_bin" --workers 2 --config "$work/does-not-exist.conf" \
    --magnus-binary "$magnus_bin" --socket "$w_ok_dir/$gate_leaf" \
    --audit-log "$audit" 2>"$w_ok_err" || w_ok_status=$?
  test "$w_ok_status" -eq 2
  grep -q 'initial config invalid' "$w_ok_err"
  ! grep -q 'path too long' "$w_ok_err"
  rm -rf "$w_ok_dir"
fi

# Live 2-worker launcher: per-worker exponential backoff (1s -> 2s) and
# immediate exit(2) storm prevention when config becomes invalid.
w_cfg="$work/workers.conf"
w_sock="$work/w.sock"
w_audit="$work/w-audit.log"
w_rollback="$work/w-rollback.conf"
w_log="$work/w-launcher.log"
cat > "$w_cfg" <<EOF
port = $port
root = $work/root
EOF

"$magnusd_bin" --workers 2 --config "$w_cfg" --magnus-binary "$magnus_bin" \
  --socket "$w_sock" --audit-log "$w_audit" --rollback-path "$w_rollback" \
  2>"$w_log" &
magnusd_pid=$!

for attempt in $(seq 1 80); do
  [ -S "$w_sock.w0" ] && [ -S "$w_sock.w1" ] && break
  sleep 0.1
done
test -S "$w_sock.w0"
test -S "$w_sock.w1"
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v1'

worker_pid() { # <index>
  { ps -o pid=,args= --ppid "$magnusd_pid" 2>/dev/null || true; } \
    | awk -v s="$w_sock.w$1" 'index($0, s) > 0 { print $1; exit }'
}

w0_p1=$(worker_pid 0)
w1_p1=$(worker_pid 1)
test -n "$w0_p1"
test -n "$w1_p1"
test "$w0_p1" != "$w1_p1"

# First crash of worker 0: must NOT respawn immediately (<400ms, proving
# SIGCHLD EINTR no longer triggers an unbounded fork storm), must schedule
# 1000ms backoff, and must come back cleanly after ~1s.
kill -9 "$w0_p1"
sleep 0.4
w0_early=$(worker_pid 0)
if [ -n "$w0_early" ] && [ "$w0_early" != "$w0_p1" ]; then
  echo "worker 0 respawned immediately without 1s backoff ($w0_p1 -> $w0_early)" >&2
  cat "$w_log" >&2
  exit 1
fi
grep -qE 'worker 0 .*restarting in 1000ms' "$w_log"
w0_p2=
for attempt in $(seq 1 50); do
  cand=$(worker_pid 0)
  if [ -n "$cand" ] && [ "$cand" != "$w0_p1" ]; then
    w0_p2=$cand
    break
  fi
  sleep 0.1
done
test -n "$w0_p2"

# Second rapid crash of worker 0: backoff must double to 2000ms.
kill -9 "$w0_p2"
sleep 1.1
w0_early2=$(worker_pid 0)
if [ -n "$w0_early2" ] && [ "$w0_early2" != "$w0_p2" ]; then
  echo "worker 0 did not honor 2000ms exponential backoff ($w0_p2 -> $w0_early2)" >&2
  cat "$w_log" >&2
  exit 1
fi
grep -qE 'worker 0 .*restarting in 2000ms' "$w_log"
w0_p3=
for attempt in $(seq 1 50); do
  cand=$(worker_pid 0)
  if [ -n "$cand" ] && [ "$cand" != "$w0_p2" ]; then
    w0_p3=$cand
    break
  fi
  sleep 0.1
done
test -n "$w0_p3"
# Worker 1 remained undisturbed throughout worker 0's restarts.
test "$(worker_pid 1)" = "$w1_p1"

# Immediate exit(2) storm protection: invalidate the shared config file and
# kill worker 1; after its 1000ms backoff respawn, the new sub-worker exits(2)
# immediately on startup and must NOT be respawned again.
printf 'port = %s\nbogus_key = bad\n' "$port" > "$w_cfg"
kill -9 "$w1_p1"
fatal_seen=0
for attempt in $(seq 1 50); do
  if grep -qE 'worker 1 .*exited with fatal startup code 2.*not restarting' "$w_log"; then
    fatal_seen=1
    break
  fi
  sleep 0.1
done
test "$fatal_seen" = 1
sleep 2.2
fatal_count=$(grep -cE 'worker 1 .*exited with fatal startup code 2' "$w_log")
test "$fatal_count" -eq 1
test -z "$(worker_pid 1)"

kill -TERM "$magnusd_pid"
wait "$magnusd_pid"
magnusd_pid=
echo "h4-workers-launcher: length-guard (.wN) + backoff (1s->2s) + exit(2)-storm-block ok"

# RT-126: a same-uid listener can accept a command and never finish a line.
python3 - "$magnusctl_bin" "$work" <<'PY'
import contextlib
import socket
import subprocess
import sys
import time

ctl, work = sys.argv[1:]
path = work + "/rt126.sock"
with contextlib.ExitStack() as stack:
    server = stack.enter_context(socket.socket(socket.AF_UNIX))
    server.bind(path)
    server.listen()
    server.settimeout(3)

    def request(*args):
        proc = stack.enter_context(subprocess.Popen(
            [ctl, *args, "--socket", path], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE))
        stack.callback(proc.kill)
        peer = stack.enter_context(server.accept()[0])
        peer.settimeout(2)
        assert peer.recv(128) == " ".join([args[0].upper(), *args[1:]]).encode() + b"\n"
        return proc, peer

    silent, _ = request("status")
    partial, stream = request("drain")
    truncated, end = request("shutdown")
    end.sendall(b"OK")
    end.close()
    assert truncated.wait(timeout=2) == 1
    slow = [request("reload"), request("upgrade"), request("upgrade", "/candidate")]
    stream.sendall(b"OK")
    time.sleep(3)
    stream.sendall(b" ")
    for proc, verb, count in [(silent, b"STATUS", b"0"), (partial, b"DRAIN", b"3")]:
        out, err = proc.communicate(timeout=3.5)
        assert proc.returncode == 1 and not out, (out, err)
        assert verb + b" timed out after 5000 ms" in err, err
        assert count + b" bytes received" in err, err
    for proc, peer in slow:
        peer.sendall(b"O")
        time.sleep(0.05)
        peer.sendall(b"K done\n")
        out, err = proc.communicate(timeout=2)
        assert proc.returncode == 0 and out == b"OK done\n", (out, err)
print("RT-126: silent, partial, truncated and delayed replacement replies ok")
PY

# RT-127: real replacement, silent relay, production 90s deadline.
config="$work/rt127.conf"
socket="$work/rt127.sock"
staged="$work/rt127-next.conf"
mkdir -p "$work/rt127-v1" "$work/rt127-v2"
for v in 1 2; do echo "root-v$v" > "$work/rt127-v$v/hello.txt"; done
printf 'port = %s\nroot = %s\n' "$port" "$work/rt127-v1" > "$config"
printf 'port = %s\nroot = %s\n' "$port" "$work/rt127-v2" > "$staged"
cp "$config" "$work/rt127-original"
"$magnusd_bin" --config "$config" --magnus-binary "$magnus_bin" \
  --socket "$socket" --audit-log "$work/rt127.audit" 2>>"$log" &
magnusd_pid=$!
for attempt in $(seq 1 100); do
  [ -S "$socket" ] && break
  sleep .1
done
ctl status --config "$config" | grep -q 'config_match=yes$'
python3 - "$magnusctl_bin" "$socket" "$config" "$staged" <<'PY'
import socket, subprocess, sys, time
ctl, real, config, staged = sys.argv[1:]
with socket.socket(socket.AF_UNIX) as proxy:
    proxy.bind(real + ".silent")
    proxy.listen()
    proxy.settimeout(10)
    start = time.monotonic()
    with subprocess.Popen([ctl, "reload", "--socket", real + ".silent",
                           "--config", config, staged], stderr=subprocess.PIPE,
                          text=True) as client:
        with proxy.accept()[0] as conn, socket.socket(socket.AF_UNIX) as daemon:
            daemon.settimeout(15)
            daemon.connect(real)
            daemon.sendall(conn.makefile("rb").readline())
            reply = daemon.makefile("rb").readline()
            print("RT-127 daemon", reply, flush=True)
            assert reply.startswith(b"OK ")
            # Withhold the successful response until the client restores v1.
            err = client.communicate(timeout=100)[1]
            print("RT-127", time.monotonic()-start, client.returncode, err)
            assert client.returncode == 1 and "timed out" in err
            assert "does not cancel" in err and "local restore" in err
            assert "status --socket" in err and config in err
PY
cmp "$config" "$work/rt127-original"
test "$(curl -fsS "http://127.0.0.1:$port/hello.txt")" = root-v2
ctl status | grep -q 'last_action=reload last_result=ok'
rc=0
comparison=$(ctl status --config "$config") || rc=$?
test "$rc" = 1
echo "$comparison" | grep -q 'config_match=no$'
ctl status --config "$staged" | grep -q 'config_match=yes$'
ctl shutdown
wait "$magnusd_pid"
magnusd_pid=
echo "RT-127: applied reload and restored file divergence detected"
