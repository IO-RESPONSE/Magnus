#!/usr/bin/env bash
# cycle0631 RT-121: a gateway process closes the descriptors it was
# handed by accident, and keeps the ones it was handed on purpose.
#
# WHAT WENT WRONG, measured on the tree before this cycle. Whatever
# exec()s `magnus` or `magnusd` -- an interactive shell, a deploy script,
# a `flock(1)`-serialized CI step, a systemd unit -- hands it every
# descriptor that was open and not FD_CLOEXEC at the time. Both binaries
# simply kept them:
#
#   $ exec 9>/tmp/deploy.lock
#   $ magnus --port 8080 --root /srv/www &
#   $ ls -l /proc/<magnus>/fd
#   ... 9 -> /tmp/deploy.lock       <-- for the whole life of the process
#   ... 10 -> /dev/zero
#
# which means the resource is not released when its OWNER exits: an
# flock(2) reference lives in the open file description, and every process
# holding that description keeps it alive. Round 49 of this project paid
# for it directly -- five residual processes started under
# `flock -c 'make test'` kept the suite lock open and the next `make test`
# on the host blocked 22 minutes on a lock whose holder had already gone.
# In production the same shape is a deploy lock, a log file on a
# filesystem that then cannot be unmounted, or a listening socket the next
# release cannot rebind. cycle1431 W-1 marked those strays FD_CLOEXEC,
# which stopped them propagating to everything magnusd exec()s below
# itself but deliberately left the supervisor holding them, and never
# covered `magnus` started directly at all.
#
# WHAT IS ASSERTED, in order:
#   A. `magnus` standalone: an inherited lock-file fd 9 and an inherited
#      /dev/zero fd 10 are both gone from /proc/<pid>/fd once it is
#      serving -- and it still serves (200). The probe first proves this
#      shell really does pass fd 9 down un-CLOEXEC'd, so a false pass is
#      not possible.
#   B. `magnus --ready-fd <n>`: the deliberately-passed pipe write end
#      SURVIVES the sweep and the readiness byte arrives. This is the
#      half that makes A more than "close everything": the keep set is
#      derived from argv before the sweep (magnus_close_inherited_fds()),
#      because ordinary option parsing runs far later.
#   C. The round-49 scenario end to end: a subshell takes an exclusive
#      flock through fd 9, starts magnus, and exits. The orphaned magnus
#      must not be holding that lock -- `flock -n` from outside has to
#      succeed immediately while magnus is still serving. Before RT-121
#      this is the 22-minute wait.
#   D. magnusd's full tree (supervisor + magnus child + log/dns/health
#      cells): NO process in it holds the inherited fd, the supervisor
#      included -- that last part is what W-1's CLOEXEC marking did not
#      give -- while the tree serves traffic and answers `magnusctl
#      status`.
#   E. `magnusctl upgrade` against that same instance still succeeds.
#      The upgrade candidate is spawned with the supervision gate socket
#      dup2()ed onto fd 3 with FD_CLOEXEC cleared, i.e. the one
#      deliberately-inherited descriptor on magnusd's own spawn path; a
#      sweep that closed it would make every zero-downtime upgrade fail.
#   F. `magnusd --log-cell <path> <fd>` (the cell re-exec shape): the
#      heartbeat socketpair end named on the command line survives, so
#      the cell comes up and binds its socket, while an unrelated
#      inherited fd handed to the same process is closed.
#   G. `magnusd --workers 2`: no process in the launcher tree holds the
#      inherited fd either, launcher included.
#
# Negative control (how this test fails without the fix): with
# magnus_close_inherited_fds()/magnusd_close_inherited_fds() removed from
# main(), A, C, D and G all fail -- A and D report the held descriptor,
# C blocks until the flock timeout and G reports every worker-tree pid.
# With the sweep present but the argv pre-scan removed (an empty keep
# set), B, E and F fail instead: the readiness pipe, the gate socket and
# the cell heartbeat are closed under their owners.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
magnus_bin="$project_dir/build/magnus"
magnusd_bin="$project_dir/build/magnusd"
magnusctl_bin="$project_dir/build/magnusctl"
port=${MAGNUS_FDI_TEST_PORT:-19700}
work=$(mktemp -d)

pids=()
cleanup() {
  local status=$? pid
  for pid in "${pids[@]:-}"; do
    [ -n "$pid" ] || continue
    kill -TERM "$pid" >/dev/null 2>&1 || true
  done
  sleep 0.2
  for pid in $(ps -eo pid=,args= | work="$work" awk \
                 'index($0, ENVIRON["work"]) > 0 { print $1 }'); do
    [ "$pid" = "$$" ] && continue
    kill -KILL "$pid" >/dev/null 2>&1 || true
  done
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

mkdir -p "$work/root"
printf 'fd-inherit\n' >"$work/root/hello.txt"

# The inherited stray every section below hands down. A plain file rather
# than a socket on purpose: it is the exact shape flock(1) passes (see C).
lock_file="$work/harness.lock"
: >"$lock_file"
exec 9>"$lock_file"
exec 10</dev/zero

# Sanity check before anything is asserted: this shell really does pass
# fd 9 to its children with FD_CLOEXEC clear, so "the gateway does not
# have it" is a statement about the gateway and not about bash.
probe=$(bash -c 'readlink /proc/self/fd/9 2>/dev/null || true')
test "$probe" = "$lock_file" \
  || { echo "harness bug: fd 9 is not inherited by children at all" >&2
       exit 1; }

wait_http() { # <url>
  local attempt
  for attempt in $(seq 1 100); do
    curl --silent --fail --output /dev/null "$1" && return 0
    sleep 0.1
  done
  echo "nothing became ready at $1" >&2
  return 1
}

# Every descriptor of <pid> that points at one of this harness's own
# strays, printed as "<pid>:<fd> -> <target>" (empty when there are none).
held_strays() { # <pid>...
  local pid fd target
  for pid in "$@"; do
    [ -d "/proc/$pid/fd" ] || continue
    for fd in "/proc/$pid/fd"/*; do
      [ -e "$fd" ] || continue
      target=$(readlink "$fd" 2>/dev/null || true)
      case "$target" in
        "$lock_file"|/dev/zero) printf '%s:%s -> %s\n' \
          "$pid" "$(basename "$fd")" "$target" ;;
      esac
    done
  done
}

###############################################################################
# A. magnus standalone drops both strays and still serves.
###############################################################################
"$magnus_bin" --port "$port" --root "$work/root" \
  >"$work/a.log" 2>&1 &
a_pid=$!
pids+=("$a_pid")
wait_http "http://127.0.0.1:$port/hello.txt"
a_held=$(held_strays "$a_pid")
test -z "$a_held" \
  || { echo "A: magnus kept inherited descriptors:" >&2
       printf '%s\n' "$a_held" >&2
       ls -l "/proc/$a_pid/fd" >&2 || true
       exit 1; }
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'fd-inherit'
kill -TERM "$a_pid"; wait "$a_pid" 2>/dev/null || true
pids=()
echo "fd-inherit A: standalone magnus closed both inherited fds, still serves ok"

###############################################################################
# B. ...but --ready-fd, which IS passed on purpose, survives.
###############################################################################
# python3 is the only tool here that can hand a child a specific,
# inheritable fd number and read the other end; -I so nothing is imported
# from the work directory.
python3 -I - "$magnus_bin" "$((port + 1))" "$work/root" "$work/b.log" <<'PYEOF'
import os, subprocess, sys, time

magnus, port, root, log = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
read_fd, write_fd = os.pipe()
os.set_inheritable(write_fd, True)
# A second, UNWANTED inheritable fd handed to the same process: the sweep
# must take this one and leave the readiness pipe alone.
stray_fd = os.open(os.devnull, os.O_RDONLY)
os.set_inheritable(stray_fd, True)
with open(log, "wb") as sink:
    proc = subprocess.Popen(
        [magnus, "--port", port, "--root", root, "--ready-fd", str(write_fd)],
        pass_fds=(write_fd, stray_fd), stdout=sink, stderr=subprocess.STDOUT)
try:
    os.close(write_fd)
    os.close(stray_fd)
    deadline = time.time() + 10
    ready = b""
    while time.time() < deadline and not ready:
        ready = os.read(read_fd, 1)
    assert ready, "B: --ready-fd byte never arrived; the sweep closed it"
    held = []
    for name in os.listdir("/proc/%d/fd" % proc.pid):
        try:
            target = os.readlink("/proc/%d/fd/%s" % (proc.pid, name))
        except OSError:
            continue
        if target == os.devnull and int(name) > 2:
            held.append(name)
    # fd 0 is magnus's own pinned /dev/null (magnus_ensure_standard_fds);
    # anything above 2 pointing there is the stray we passed in.
    assert not held, "B: magnus kept the unwanted /dev/null stray on fd %s" % held
finally:
    proc.terminate()
    proc.wait(timeout=10)
    os.close(read_fd)
print("fd-inherit B: --ready-fd survives the sweep, an unwanted fd beside it does not ok")
PYEOF

###############################################################################
# C. The round-49 lock scenario: the starting shell's flock is released
#    when the shell exits, even though magnus is still running.
###############################################################################
flock_lock="$work/flock.lock"
: >"$flock_lock"
c_port=$((port + 2))
# The subshell takes the lock, starts magnus under it, prints the pid and
# exits -- exactly `flock -c 'make test'` with a residual child, except
# that here the child is deliberately left behind.
c_pid=$(
  {
    flock -x 9
    "$magnus_bin" --port "$c_port" --root "$work/root" \
      >"$work/c.log" 2>&1 &
    echo $!
  } 9>"$flock_lock"
)
if [ -z "${c_pid:-}" ]; then
  echo "C: could not start the flock-held magnus" >&2
  exit 1
fi
pids+=("$c_pid")
wait_http "http://127.0.0.1:$c_port/hello.txt"
# The subshell that held the lock is gone; magnus is not. If magnus
# inherited fd 9 the lock is still held and this blocks until the -w
# timeout, which is the round-49 failure.
if ! flock -w 3 -x "$flock_lock" -c true; then
  echo "C: the lock is STILL held after the holding shell exited" >&2
  held_strays "$c_pid" >&2 || true
  ls -l "/proc/$c_pid/fd" >&2 || true
  exit 1
fi
kill -0 "$c_pid" 2>/dev/null \
  || { echo "C: magnus died; the lock test proved nothing" >&2; exit 1; }
kill -TERM "$c_pid"; wait "$c_pid" 2>/dev/null || true
pids=()
echo "fd-inherit C: a residual magnus no longer pins the starting shell's flock ok"

###############################################################################
# D+E. The supervised tree, and the --gate-fd 3 upgrade path through it.
###############################################################################
d_port=$((port + 3))
cat >"$work/d.conf" <<EOF
port = $d_port
root = $work/root
EOF
"$magnusd_bin" --config "$work/d.conf" --magnus-binary "$magnus_bin" \
  --socket "$work/d.sock" --audit-log "$work/d-audit.log" \
  --rollback-path "$work/d-rollback.conf" 2>"$work/d.log" &
d_pid=$!
pids+=("$d_pid")
for attempt in $(seq 1 100); do
  [ -S "$work/d.sock" ] && break
  sleep 0.1
done
test -S "$work/d.sock" \
  || { echo "D: magnusd never bound its control socket" >&2
       cat "$work/d.log" >&2; exit 1; }
wait_http "http://127.0.0.1:$d_port/hello.txt"

tree_pids() {
  ps -eo pid=,args= \
    | work="$work" awk 'index($0, ENVIRON["work"]) > 0 { print $1 }'
}
# supervisor + magnus child + log/dns/health cells. Polled rather than
# sampled once: the cells are forked before the magnus child, so a tree
# that is already serving can still be one process short for a moment.
for attempt in $(seq 1 50); do
  d_tree=$(tree_pids | grep -v "^$$\$" || true)
  [ "$(printf '%s\n' "$d_tree" | grep -c .)" -eq 5 ] && break
  sleep 0.1
done
test "$(printf '%s\n' "$d_tree" | grep -c .)" -eq 5 \
  || { echo "D: unexpected tree shape:" >&2
       ps -eo pid=,ppid=,args= | grep -F "$work" | grep -v grep >&2
       exit 1; }
d_held=$(held_strays $d_tree)
test -z "$d_held" \
  || { echo "D: the supervised tree kept inherited descriptors:" >&2
       printf '%s\n' "$d_held" >&2; exit 1; }

ctl() { "$magnusctl_bin" "$@" --socket "$work/d.sock"; }
ctl status | grep -q 'pid=' \
  || { echo "D: magnusctl status answered nothing useful" >&2; exit 1; }
echo "fd-inherit D: no process of the supervised tree -- magnusd itself" \
     "included -- holds an inherited fd ok"

before_pid=$(ctl status | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
test -n "$before_pid"
upgrade_out=$(ctl upgrade)
printf '%s\n' "$upgrade_out" | grep -q '^OK ' \
  || { echo "E: magnusctl upgrade failed -- the gate fd 3 was swept:" \
            "$upgrade_out" >&2
       cat "$work/d.log" >&2; exit 1; }
after_pid=$(ctl status | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
test "$after_pid" != "$before_pid" \
  || { echo "E: upgrade did not replace the child" >&2; exit 1; }
test "$(curl --fail --silent "http://127.0.0.1:$d_port/hello.txt")" = 'fd-inherit'
# ...and the replacement generation is just as clean.
e_held=$(held_strays $(tree_pids | grep -v "^$$\$" || true))
test -z "$e_held" \
  || { echo "E: the post-upgrade tree kept inherited descriptors:" >&2
       printf '%s\n' "$e_held" >&2; exit 1; }
kill -TERM "$d_pid"; wait "$d_pid" 2>/dev/null || true
pids=()
echo "fd-inherit E: the --gate-fd 3 zero-downtime upgrade still works" \
     "through the sweep ok"

###############################################################################
# F. The cell re-exec shape keeps its heartbeat fd and nothing else.
###############################################################################
python3 -I - "$magnusd_bin" "$work/f.log" "$work/f.sock" <<'PYEOF'
import os, socket, subprocess, sys, time

magnusd, log_path, sock_path = sys.argv[1], sys.argv[2], sys.argv[3]
for stale in (log_path, sock_path):
    if os.path.exists(stale):
        os.unlink(stale)
beat, child_beat = socket.socketpair()
stray_fd = os.open(os.devnull, os.O_RDONLY)
os.set_inheritable(stray_fd, True)
proc = subprocess.Popen(
    [magnusd, "--log-cell", log_path, str(child_beat.fileno())],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    pass_fds=(child_beat.fileno(), stray_fd), start_new_session=True)
try:
    child_beat.close()
    os.close(stray_fd)
    # The cell only reaches the point of creating its sink after it has
    # accepted the heartbeat descriptor named on its command line, so the
    # file appearing at all is the keep-set assertion.
    deadline = time.time() + 10
    while time.time() < deadline and not os.path.exists(log_path):
        time.sleep(0.05)
    assert os.path.exists(log_path), (
        "F: the log cell never started; its heartbeat fd was swept")
    held = []
    for name in os.listdir("/proc/%d/fd" % proc.pid):
        try:
            target = os.readlink("/proc/%d/fd/%s" % (proc.pid, name))
        except OSError:
            continue
        if target == os.devnull and int(name) > 2:
            held.append(name)
    assert not held, "F: the cell kept the unwanted /dev/null stray on fd %s" % held
finally:
    proc.terminate()
    proc.wait(timeout=10)
    beat.close()
print("fd-inherit F: a cell re-exec keeps its heartbeat fd and drops the rest ok")
PYEOF

###############################################################################
# G. The --workers launcher tree, launcher process included.
###############################################################################
g_port=$((port + 4))
cat >"$work/g.conf" <<EOF
port = $g_port
root = $work/root
EOF
"$magnusd_bin" --workers 2 --config "$work/g.conf" \
  --magnus-binary "$magnus_bin" --socket "$work/g.sock" \
  --audit-log "$work/g-audit.log" --rollback-path "$work/g-rollback.conf" \
  2>"$work/g.log" &
g_pid=$!
pids+=("$g_pid")
for attempt in $(seq 1 100); do
  if [ -S "$work/g.sock.w0" ] && [ -S "$work/g.sock.w1" ]; then break; fi
  sleep 0.1
done
test -S "$work/g.sock.w0" && test -S "$work/g.sock.w1" \
  || { echo "G: the worker launcher never came up" >&2
       cat "$work/g.log" >&2; exit 1; }
wait_http "http://127.0.0.1:$g_port/hello.txt"
# launcher + 2 x (worker magnusd + magnus child + log/dns/health cells),
# polled for the same reason as D above.
for attempt in $(seq 1 50); do
  g_tree=$(ps -eo pid=,args= \
    | work="$work/g" awk 'index($0, ENVIRON["work"]) > 0 { print $1 }' \
    | grep -v "^$$\$" || true)
  [ "$(printf '%s\n' "$g_tree" | grep -c .)" -eq 11 ] && break
  sleep 0.1
done
test "$(printf '%s\n' "$g_tree" | grep -c .)" -eq 11 \
  || { echo "G: unexpected launcher tree shape:" >&2
       ps -eo pid=,ppid=,args= | grep -F "$work/g" | grep -v grep >&2
       exit 1; }
g_held=$(held_strays $g_tree)
test -z "$g_held" \
  || { echo "G: the launcher tree kept inherited descriptors:" >&2
       printf '%s\n' "$g_held" >&2; exit 1; }
kill -TERM "$g_pid"; wait "$g_pid" 2>/dev/null || true
pids=()
echo "fd-inherit G: no process of a 2-worker launcher tree -- the launcher" \
     "itself included -- holds an inherited fd ok"

exec 9>&-
exec 10<&-
echo "test-fd-inherit.sh: all sections ok"
