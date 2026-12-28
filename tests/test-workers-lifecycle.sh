#!/usr/bin/env bash
# cycle1431 W-1 regression: the `magnusd --workers N` launcher must not
# leave anything behind.
#
# The launcher forks N ordinary magnusd instances, and each of those
# spawns a magnus child plus three cells (log/dns/health) -- so a two-worker
# launcher owns a tree of 1 + 2 * (1 + 1 + 3) = 11 processes. Two holes used
# to leak most of that tree past the launcher's own exit:
#
#   1. A worker magnusd that dies *abnormally* (SIGKILL/segfault -- the very
#      case the H-4 backoff path exists for) never runs its own teardown, so
#      its magnus child and its three cells were orphaned to init. The
#      launcher tracked only worker pids, so nothing ever signalled or
#      reaped them; they outlived the launcher holding the shared reuseport
#      port, the .wN cell sockets and every fd inherited from whoever
#      started the launcher.
#   2. Those inherited fds included the test harness's flock(1) lock fd
#      (flock deliberately does not set CLOEXEC), so one leaked grandchild
#      blocked the next serialized `make test` run for as long as it lived.
#      (cycle0631 RT-121 went further and now CLOSES the strays rather than
#      marking them CLOEXEC, so the launcher process itself no longer holds
#      them either; assertion 4 below was widened to cover it.)
#
# Asserted here, in order: a clean launcher SIGTERM leaves zero residue;
# an abnormal worker death has its magnus/cell grandchildren swept while
# H-4's 1s-backoff restart still happens; and no process in the tree holds
# a non-CLOEXEC fd inherited from this script.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
magnus_bin="$project_dir/build/magnus"
magnusd_bin="$project_dir/build/magnusd"
port=${MAGNUS_WL_TEST_PORT:-19560}
work=$(mktemp -d)

# Every process of this test's tree carries $work in its argv (config,
# socket, audit, rollback and cell paths all live there), which is the
# handle both the assertions and the cleanup trap use. The path is passed
# through the environment so the awk invocation itself never matches.
tree_pids() {
  ps -eo pid=,args= \
    | work="$work" awk 'index($0, ENVIRON["work"]) > 0 { print $1 }'
}
tree_lines() {
  ps -eo pid=,ppid=,args= \
    | work="$work" awk 'index($0, ENVIRON["work"]) > 0'
}

# Requirement: however this script ends -- success, a failed assertion
# under `set -e`, or a signal -- nothing that references this tmpdir may
# survive it. This is a backstop for the product fix below, never a
# substitute for it: the assertions run *before* it and fail loudly if the
# launcher itself leaked anything.
cleanup() {
  local status=$?
  local pid
  if [ -n "${launcher_pid:-}" ]; then
    kill -TERM "$launcher_pid" >/dev/null 2>&1 || true
    wait "$launcher_pid" 2>/dev/null || true
  fi
  for pid in $(tree_pids); do
    [ "$pid" = "$$" ] && continue
    kill -TERM "$pid" >/dev/null 2>&1 || true
  done
  sleep 0.3
  for pid in $(tree_pids); do
    [ "$pid" = "$$" ] && continue
    kill -KILL "$pid" >/dev/null 2>&1 || true
  done
  if [ "$status" -ne 0 ] && [ -f "$work/launcher.log" ]; then
    cp "$work/launcher.log" /tmp/magnus-test-workers-lifecycle-failure.log \
      2>/dev/null || true
    echo "test-workers-lifecycle.sh failed; launcher stderr preserved at" \
         "/tmp/magnus-test-workers-lifecycle-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/root"
printf 'root-v1\n' > "$work/root/hello.txt"
cat > "$work/workers.conf" <<EOF
port = $port
root = $work/root
EOF

# An inherited, deliberately non-CLOEXEC fd, exactly like the one flock(1)
# hands down when it serializes this suite. Nothing in the launcher tree
# may end up holding it.
lock_file="$work/harness.lock"
: > "$lock_file"
exec 9>"$lock_file"

start_launcher() { # <workers>
  "$magnusd_bin" --workers "$1" --config "$work/workers.conf" \
    --magnus-binary "$magnus_bin" --socket "$work/w.sock" \
    --audit-log "$work/w-audit.log" --rollback-path "$work/w-rollback.conf" \
    2>>"$work/launcher.log" &
  launcher_pid=$!
  local attempt
  for attempt in $(seq 1 100); do
    local ready=1
    local i
    for ((i = 0; i < $1; i++)); do
      [ -S "$work/w.sock.w$i" ] || ready=0
    done
    [ "$ready" = 1 ] && return 0
    sleep 0.1
  done
  echo "launcher workers did not come up" >&2
  cat "$work/launcher.log" >&2
  return 1
}

worker_pid() { # <index>
  { ps -o pid=,args= --ppid "$launcher_pid" 2>/dev/null || true; } \
    | awk -v s="--socket $work/w.sock.w$1 " 'index($0, s) > 0 { print $1; exit }'
}

# Pids of one worker's own grandchildren (its magnus child and its three
# cells), identified by the per-worker ".wN" socket paths they carry.
worker_tree_pids() { # <worker-magnusd-pid>
  { ps -o pid= --ppid "$1" 2>/dev/null || true; } | awk '{ print $1 }'
}

assert_no_residue() { # <label>
  local residue
  residue=$(tree_lines || true)
  if [ -n "$residue" ]; then
    echo "$1: processes still reference $work after the launcher exited:" >&2
    echo "$residue" >&2
    cat "$work/launcher.log" >&2
    return 1
  fi
}

###############################################################################
# 1. Clean shutdown of a healthy 2-worker launcher leaves nothing behind.
###############################################################################
start_launcher 2
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v1'

w0=$(worker_pid 0)
w1=$(worker_pid 1)
test -n "$w0"
test -n "$w1"
# 2 workers + 2 x (magnus child + log/dns/health cells) + the launcher.
tree_count=$(tree_pids | wc -l)
test "$tree_count" -eq 11

###############################################################################
# 4. No process in the launcher tree -- the launcher INCLUDED -- inherited
#    this script's non-CLOEXEC fd 9. (Checked while the tree is up, before
#    the shutdown assertions.)
#    cycle1431 W-1 only marked such strays CLOEXEC, which stopped the
#    propagation at the first exec below the launcher but deliberately left
#    the launcher itself holding them; cycle0631 RT-121 closes them instead,
#    at the top of main(), so the launcher is no longer an exception -- see
#    src/magnus_fdguard.h and tests/test-fd-inherit.sh, which carry that
#    change's own dedicated coverage. The launcher is kept in this loop
#    because it is the process a `flock -c` harness hands the lock to
#    directly, i.e. the one whose residue blocked the next run for 22
#    minutes.
###############################################################################
holders=
for pid in $(tree_pids); do
  [ "$pid" = "$$" ] && continue
  for fd in /proc/"$pid"/fd/*; do
    [ -e "$fd" ] || continue
    target=$(readlink "$fd" 2>/dev/null || true)
    if [ "$target" = "$lock_file" ]; then
      holders="$holders $pid:$(basename "$fd")"
    fi
  done
done
# Sanity check: this shell really does pass fd 9 on to its children
# un-CLOEXEC'd, so the assertion above is testing something real.
inherited_probe=$(bash -c 'readlink /proc/self/fd/9 2>/dev/null || true')
test "$inherited_probe" = "$lock_file"
if [ -n "$holders" ]; then
  echo "launcher tree inherited the harness lock fd:$holders" >&2
  exit 1
fi

kill -TERM "$launcher_pid"
wait "$launcher_pid"
launcher_pid=
assert_no_residue "clean shutdown"
echo "workers-lifecycle: clean SIGTERM of a 2-worker launcher leaves 0 residue ok"

###############################################################################
# 2+3. An abnormally killed worker's magnus child and cells are swept, the
#      H-4 backoff restart still happens, and the launcher's own shutdown
#      still ends with zero residue.
###############################################################################
: > "$work/launcher.log"
start_launcher 2
w0=$(worker_pid 0)
w1=$(worker_pid 1)
test -n "$w0"
test -n "$w1"
orphans=$(worker_tree_pids "$w0")
test "$(printf '%s\n' "$orphans" | grep -c .)" -eq 4

# SIGKILL: the worker magnusd never gets to run its own teardown, so only
# the launcher can clean up after it.
kill -9 "$w0"

# H-4 must be intact: no immediate respawn, a logged 1000ms backoff, then a
# new worker 0.
sleep 0.4
w0_early=$(worker_pid 0)
if [ -n "$w0_early" ] && [ "$w0_early" != "$w0" ]; then
  echo "worker 0 respawned without the H-4 1s backoff ($w0 -> $w0_early)" >&2
  cat "$work/launcher.log" >&2
  exit 1
fi
grep -qE 'worker 0 .*restarting in 1000ms' "$work/launcher.log"

# The dead worker's grandchildren must be gone -- promptly, and without
# waiting for the launcher to exit.
for attempt in $(seq 1 50); do
  left=
  for pid in $orphans; do
    kill -0 "$pid" 2>/dev/null && left="$left $pid"
  done
  [ -z "$left" ] && break
  sleep 0.1
done
if [ -n "$left" ]; then
  echo "killed worker 0's magnus/cell children survived it:$left" >&2
  ps -o pid=,ppid=,args= -p "$(echo $left | tr ' ' ',')" >&2 || true
  cat "$work/launcher.log" >&2
  exit 1
fi

w0_new=
for attempt in $(seq 1 60); do
  cand=$(worker_pid 0)
  if [ -n "$cand" ] && [ "$cand" != "$w0" ]; then
    w0_new=$cand
    break
  fi
  sleep 0.1
done
test -n "$w0_new"
# Worker 1 was never disturbed by worker 0's death and restart.
test "$(worker_pid 1)" = "$w1"
# The replacement worker rebuilt its own full tree and still serves traffic.
for attempt in $(seq 1 50); do
  [ "$(tree_pids | wc -l)" -eq 11 ] && break
  sleep 0.1
done
test "$(tree_pids | wc -l)" -eq 11
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v1'

kill -TERM "$launcher_pid"
wait "$launcher_pid"
launcher_pid=
assert_no_residue "shutdown after an abnormal worker death"
echo "workers-lifecycle: SIGKILLed worker's magnus+cells swept, H-4 backoff" \
     "restart intact, 0 residue after shutdown ok"
