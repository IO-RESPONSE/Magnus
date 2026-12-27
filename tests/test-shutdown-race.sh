#!/usr/bin/env bash
# cycle1631: magnusd must never orphan its tree when SIGTERM/SIGINT lands
# *during startup*.
#
# The hole this regression test pins down (reported as a pre-existing
# defect in the cycle1531 review): magnusd installed its SIGINT/SIGTERM
# handlers only *after* it had already forked the three cells, forked the
# magnus child and waited out the whole startup health check -- and the
# `--workers N` launcher likewise only after it had forked every worker.
# For that entire window the default disposition was still in force, so a
# single `kill -TERM <magnusd>` (systemd stopping a just-started unit, an
# orchestrator cancelling a rollout, Ctrl-C in a terminal) killed magnusd
# instantly, while everything it had already forked -- log/dns/health
# cells, the magnus worker, whole worker trees -- survived, reparented to
# init, still holding the port, the cell socket paths and every inherited
# fd. Nothing ever reaped or signalled them again.
#
# What is asserted, per iteration, in both the single-instance and the
# `--workers 2` launcher shape:
#   * magnusd exits on its own within a bounded time (no hang), and
#   * once it has exited, *no* process whose argv still references this
#     iteration's private work directory is left anywhere on the box.
#
# The SIGTERM delay is swept across the whole startup sequence so every
# phase is hit: before the first cell fork, in the middle of the three
# cell forks, after the magnus child fork while the startup health check
# is still running, and after the supervision loop is up (the case that
# always worked, kept as the control). The sweep is repeated so a single
# lucky schedule cannot pass for a fix -- MAGNUS_SR_ITERS kills in total,
# default 60, i.e. well above the 50-run floor this fix is held to.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
# Overridable so the same sweep can be pointed at a known-bad build to
# measure the race it pins down, not just at the fixed one.
magnus_bin=${MAGNUS_SR_MAGNUS_BIN:-$project_dir/build/magnus}
magnusd_bin=${MAGNUS_SR_MAGNUSD_BIN:-$project_dir/build/magnusd}
magnusctl_bin="$project_dir/build/magnusctl"
port=${MAGNUS_SR_TEST_PORT:-19600}
iters=${MAGNUS_SR_ITERS:-60}
work=$(mktemp -d)

# Backstop only: the per-iteration assertions below run first and fail
# loudly if magnusd itself leaked anything. This exists so that a failing
# run cannot leave the box (or the next serialized `make test`) dirty.
cleanup() {
  local status=$?
  local pid
  for pid in $(ps -eo pid=,args= \
                 | work="$work" awk 'index($0, ENVIRON["work"]) > 0 { print $1 }'); do
    [ "$pid" = "$$" ] && continue
    kill -KILL "$pid" >/dev/null 2>&1 || true
  done
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

mkdir -p "$work/root"
printf 'root-v1\n' > "$work/root/hello.txt"

python3 -I - "$magnusd_bin" "$magnus_bin" "$work" "$port" "$iters" <<'PYEOF'
import os, signal, sys, time

magnusd, magnus, work, port, iters = sys.argv[1:6]
port = int(port)
iters = int(iters)

# The three startup phases, as wall-clock offsets from exec(). magnusd
# forks its first cell within a millisecond or two of exec() and the
# startup health check then runs for tens of milliseconds (magnus has to
# bind the port and answer /healthz), so this ladder brackets "before the
# first cell fork", "between the cell forks", "during the health wait"
# and "supervision loop up" -- which phase each kill actually landed in
# is classified afterwards from magnusd's own stderr plus what it left
# behind, and printed, so the sweep is a measurement and not a guess.
LADDER = [0.0, 0.0005, 0.001, 0.002, 0.003, 0.005, 0.008, 0.012, 0.020,
          0.035, 0.060, 0.100, 0.200, 0.400, 0.800]
# The launcher's own pre-handler window is far narrower than a single
# instance's: it is the bare fork() loop, with no health wait in it at
# all, so it closes within a millisecond or two of exec() (the four
# live-socket probes per worker that run before it are what the first
# rungs below land in). Hence a ladder concentrated there rather than
# the decade-wide one above -- and hence, too, the two deterministic
# SIGKILL cases at the end of this script, which do not depend on
# landing a signal inside a microsecond-wide window at all.
LAUNCHER_LADDER = [0.0, 0.0005, 0.001, 0.0015, 0.0018, 0.002, 0.0022,
                   0.0024, 0.0026, 0.0028, 0.003, 0.0035, 0.005, 0.020,
                   0.200]

def tree_pids(tag):
    """Every live pid whose argv mentions this iteration's work dir.

    Reads /proc directly rather than shelling out to ps: a child that has
    forked but not yet exec()ed still carries magnusd's own argv (which
    contains the tag), so it is counted too -- it is exactly as orphaned
    as the cell it is about to become."""
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid == os.getpid():
            continue
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as handle:
                argv = handle.read().decode("utf-8", "replace")
        except (IOError, OSError):
            continue
        if tag in argv:
            found.append((pid, argv.replace("\0", " ").strip()))
    return found

def classify(pid, argv):
    for flag, name in (("--log-cell", "log-cell"), ("--dns-cell", "dns-cell"),
                       ("--health-cell", "health-cell")):
        if flag in argv:
            return name
    if argv.startswith(magnus + " ") or " --upgrade-socket" in argv:
        return "magnus"
    return "magnusd"

def wait_exit(pid, deadline_s):
    """waitpid() the supervisor with a bound. Returns (status, waited_s)
    or (None, waited_s) if it never exited in time."""
    started = time.monotonic()
    while time.monotonic() - started < deadline_s:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            return status, time.monotonic() - started
        time.sleep(0.005)
    return None, time.monotonic() - started

def describe(status):
    if status is None:
        return "NO-EXIT"
    if os.WIFSIGNALED(status):
        return "sig%d" % os.WTERMSIG(status)
    return "exit%d" % os.WEXITSTATUS(status)

def run_case(index, delay, workers, sig):
    tag = os.path.join(work, "c%03d" % index)
    os.mkdir(tag)
    cfg = os.path.join(tag, "magnus.conf")
    with open(cfg, "w") as handle:
        handle.write("port = %d\nroot = %s\n" % (port, os.path.join(work, "root")))
    sock = os.path.join(tag, "d.sock")
    err_path = os.path.join(tag, "magnusd.err")
    argv = [magnusd, "--config", cfg, "--magnus-binary", magnus,
            "--socket", sock, "--audit-log", os.path.join(tag, "audit.log"),
            "--rollback-path", os.path.join(tag, "rollback.conf")]
    if workers:
        argv += ["--workers", str(workers)]
    pid = os.fork()
    if pid == 0:
        try:
            # Own session: the signal below must reach magnusd and nothing
            # else, and whatever magnusd leaks stays attributable to it.
            os.setsid()
            err = os.open(err_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            os.dup2(err, 1)
            os.dup2(err, 2)
            os.execv(magnusd, argv)
        finally:
            os._exit(127)
    time.sleep(delay)
    try:
        os.kill(pid, sig)
    except ProcessLookupError:
        pass
    # 25s: a clean teardown stops the magnus child and three cells with
    # SIGTERM and waits up to 2.5s for each before escalating to SIGKILL,
    # so a correct slow path still fits with room to spare.
    status, waited = wait_exit(pid, 25.0)
    if status is None:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)

    # Only now, with the supervisor provably gone, look for survivors.
    # Poll rather than sample once: a correct teardown may still have a
    # cell or two on their way out, while a genuine orphan never leaves.
    residue = []
    settle = time.monotonic()
    while time.monotonic() - settle < 2.0:
        residue = tree_pids(tag)
        if not residue:
            break
        time.sleep(0.05)

    try:
        with open(err_path) as handle:
            err = handle.read()
    except IOError:
        err = ""
    # Where the kill landed, read off what magnusd itself reported:
    #   startup-abort: it was mid-startup and handled it (the fix's path),
    #   loop-up:       the supervision loop was already running,
    #   mid-startup:   it was mid-startup and did *not* handle it -- the
    #                  bug, recognised by what it left behind,
    #   pre-spawn:     it died before forking anything, which is correct.
    if "shutdown signalled during startup" in err:
        phase = "startup-abort"
    elif "supervising pid=" in err or "launcher supervising" in err:
        phase = "loop-up"
    elif residue or os.path.exists(sock + ".log") or os.path.exists(sock + ".w0"):
        phase = "mid-startup"
    else:
        phase = "pre-spawn"

    kinds = {}
    for rpid, argv_text in residue:
        kinds[classify(rpid, argv_text)] = kinds.get(classify(rpid, argv_text), 0) + 1
    for rpid, _ in residue:
        try:
            os.kill(rpid, signal.SIGKILL)
        except OSError:
            pass
    # The next iteration reuses the same TCP port, so an orphaned magnus
    # must be provably gone (not merely signalled) before it starts.
    reaped = time.monotonic()
    while time.monotonic() - reaped < 5.0:
        alive = False
        for rpid, _ in residue:
            try:
                os.kill(rpid, 0)
                alive = True
            except OSError:
                pass
        if not alive:
            break
        time.sleep(0.02)
    return {
        "index": index, "delay": delay, "workers": workers,
        "status": describe(status), "waited": waited, "phase": phase,
        "orphans": len(residue),
        "kinds": ",".join("%s=%d" % kv for kv in sorted(kinds.items())),
        "residue": residue,
    }

results = []
failures = 0
single = (iters + 1) // 2
shapes = ([(0, signal.SIGTERM)] * single
          + [(2, signal.SIGTERM)] * (iters - single))
# One SIGINT per shape too: both signals share magnusd's handler, and a
# regression that reinstates the default disposition for only one of them
# must not slip through.
if len(shapes) >= 4:
    shapes[1] = (0, signal.SIGINT)
    shapes[-1] = (2, signal.SIGINT)

print("idx  shape      sig   delay_ms  magnusd    wait_s  phase        orphans")
for i, (workers, sig) in enumerate(shapes):
    ladder = LAUNCHER_LADDER if workers else LADDER
    delay = ladder[i % len(ladder)]
    row = run_case(i, delay, workers, sig)
    results.append(row)
    if row["orphans"] or row["status"] == "NO-EXIT":
        failures += 1
    print("%3d  %-9s  %-4s  %8.1f  %-9s  %5.2f  %-11s  %d %s"
          % (i, "workers=2" if workers else "single",
             "INT" if sig == signal.SIGINT else "TERM",
             delay * 1000.0, row["status"], row["waited"], row["phase"],
             row["orphans"], row["kinds"]))
    for rpid, argv_text in row["residue"]:
        print("      ORPHAN pid=%d %s" % (rpid, argv_text))

phases = {}
for row in results:
    phases.setdefault(row["phase"], [0, 0])
    phases[row["phase"]][0] += 1
    phases[row["phase"]][1] += row["orphans"]
print("\nsweep: %d kills (%d single-instance, %d launcher)"
      % (len(results), single, len(results) - single))
for phase in sorted(phases):
    print("  phase %-11s cases=%d orphaned_processes=%d"
          % (phase, phases[phase][0], phases[phase][1]))
total_orphans = sum(row["orphans"] for row in results)
print("  total orphaned processes: %d" % total_orphans)

if failures:
    raise SystemExit("shutdown-race: %d of %d startup kills left orphans or "
                     "hung (%d orphaned processes)"
                     % (failures, len(results), total_orphans))
PYEOF

###############################################################################
# The normal paths stay intact: a magnusd that fully came up still serves,
# still shuts down cleanly on SIGTERM, and a restart right after an
# aborted startup still binds everything it needs (an aborted startup that
# left a cell socket behind would break exactly this).
###############################################################################
serve_once() { # <label>
  local cfg="$work/live.conf"
  local sock="$work/live.sock"
  printf 'port = %s\nroot = %s\n' "$port" "$work/root" > "$cfg"
  "$magnusd_bin" --config "$cfg" --magnus-binary "$magnus_bin" \
    --socket "$sock" --audit-log "$work/live-audit.log" \
    --rollback-path "$work/live-rollback.conf" 2>>"$work/live.err" &
  local dpid=$!
  local attempt
  local up=0
  # Readiness here means the *supervision loop* is running, not merely
  # that magnus answers: a magnusd still inside its startup sequence is
  # what the sweep above covers, and conflating the two would make this
  # case race instead of pinning the ordinary lifecycle down. `magnusctl
  # status` is answered from the loop itself, so it is the only gate that
  # actually says so -- the control socket is bound immediately before it.
  for attempt in $(seq 1 150); do
    if "$magnusctl_bin" status --socket "$sock" >/dev/null 2>&1 \
        && curl --fail --silent "http://127.0.0.1:$port/hello.txt" >/dev/null 2>&1; then
      up=1
      break
    fi
    sleep 0.1
  done
  if [ "$up" != 1 ]; then
    echo "$1: magnusd never reached its supervision loop" >&2
    cat "$work/live.err" >&2
    return 1
  fi
  "$magnusctl_bin" status --socket "$sock" | grep -q 'state=RUNNING'
  test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v1'
  kill -TERM "$dpid"
  wait "$dpid" || { echo "$1: magnusd exited non-zero on SIGTERM" >&2; return 1; }
  local residue
  residue=$(ps -eo pid=,args= \
              | work="$work/live" awk 'index($0, ENVIRON["work"]) > 0' || true)
  if [ -n "$residue" ]; then
    echo "$1: residue after a clean shutdown:" >&2
    echo "$residue" >&2
    return 1
  fi
  # Nothing is left bound to the control socket or any derived cell socket.
  for suffix in '' .log .dns .health; do
    if [ -e "$sock$suffix" ]; then
      echo "$1: $sock$suffix left behind after a clean shutdown" >&2
      return 1
    fi
  done
}
serve_once "clean lifecycle"
serve_once "restart after the startup-kill sweep"

###############################################################################
# The deaths no shutdown path of ours can ever run for: SIGKILL. The sweep
# above covers every signal magnusd can see; these two cases cover the one
# it cannot, which is what PR_SET_PDEATHSIG is for. Both are deterministic
# -- no signal has to land inside a startup window -- and both fail on a
# build without it, so they are the launcher half's real regression guard.
###############################################################################
pids_under() { # <parent-pid>
  { ps -o pid= --ppid "$1" 2>/dev/null || true; } | awk '{ print $1 }'
}
wait_gone() { # <label> <pid>...
  local label=$1
  shift
  local attempt left pid
  for attempt in $(seq 1 60); do
    left=
    for pid in "$@"; do
      kill -0 "$pid" 2>/dev/null && left="$left $pid"
    done
    [ -z "$left" ] && return 0
    sleep 0.1
  done
  echo "$label: still alive after 6s:$left" >&2
  ps -o pid=,ppid=,args= -p "$(echo $left | tr ' ' ',')" >&2 || true
  return 1
}

# K1: a SIGKILLed `--workers 2` launcher. Every worker magnusd takes its
# own magnus child and three cells down with it, so the whole 10-process
# tree below the launcher must disappear on its own.
k1_cfg="$work/k1.conf"
printf 'port = %s\nroot = %s\n' "$port" "$work/root" > "$k1_cfg"
"$magnusd_bin" --workers 2 --config "$k1_cfg" --magnus-binary "$magnus_bin" \
  --socket "$work/k1.sock" --audit-log "$work/k1-audit.log" \
  --rollback-path "$work/k1-rollback.conf" 2>>"$work/k1.err" &
k1_launcher=$!
k1_up=0
for attempt in $(seq 1 100); do
  if "$magnusctl_bin" status --socket "$work/k1.sock.w0" >/dev/null 2>&1 \
      && "$magnusctl_bin" status --socket "$work/k1.sock.w1" >/dev/null 2>&1 \
      && curl --fail --silent "http://127.0.0.1:$port/hello.txt" >/dev/null 2>&1; then
    k1_up=1
    break
  fi
  sleep 0.1
done
if [ "$k1_up" != 1 ]; then
  echo "K1: the 2-worker pool never came up" >&2
  cat "$work/k1.err" >&2
  exit 1
fi
k1_workers=$(pids_under "$k1_launcher")
test "$(printf '%s\n' "$k1_workers" | grep -c .)" -eq 2
k1_tree=$k1_workers
for w in $k1_workers; do
  k1_tree="$k1_tree $(pids_under "$w" | tr '\n' ' ')"
done
# 2 workers + 2 x (magnus + log/dns/health cells).
test "$(printf '%s\n' $k1_tree | grep -c .)" -eq 10
kill -9 "$k1_launcher"
wait "$k1_launcher" 2>/dev/null || true
wait_gone "K1 (SIGKILLed launcher)" $k1_tree
echo "shutdown-race: SIGKILLed --workers 2 launcher takes its whole tree" \
     "(2 workers + 2 magnus + 6 cells) down with it ok"

# K2: a SIGKILLed single-instance magnusd. The three cells must go -- they
# are useless without it and keep owning the socket paths its replacement
# needs to bind. The magnus child deliberately does NOT: a supervisor
# crash must not take the data plane down with it, and magnusd's own
# restart path (plus the stale-endpoint sweep) is built around finding it
# still there. Asserted in both directions so neither half can drift.
k2_cfg="$work/k2.conf"
printf 'port = %s\nroot = %s\n' "$port" "$work/root" > "$k2_cfg"
"$magnusd_bin" --config "$k2_cfg" --magnus-binary "$magnus_bin" \
  --socket "$work/k2.sock" --audit-log "$work/k2-audit.log" \
  --rollback-path "$work/k2-rollback.conf" 2>>"$work/k2.err" &
k2_pid=$!
k2_up=0
for attempt in $(seq 1 150); do
  if "$magnusctl_bin" status --socket "$work/k2.sock" >/dev/null 2>&1 \
      && curl --fail --silent "http://127.0.0.1:$port/hello.txt" >/dev/null 2>&1; then
    k2_up=1
    break
  fi
  sleep 0.1
done
if [ "$k2_up" != 1 ]; then
  echo "K2: magnusd never reached its supervision loop" >&2
  cat "$work/k2.err" >&2
  exit 1
fi
k2_cells=$({ ps -o pid=,args= --ppid "$k2_pid" 2>/dev/null || true; } \
  | awk '/--log-cell|--dns-cell|--health-cell/ { print $1 }')
k2_magnus=$({ ps -o pid=,args= --ppid "$k2_pid" 2>/dev/null || true; } \
  | awk '/--upgrade-socket/ { print $1 }')
test "$(printf '%s\n' "$k2_cells" | grep -c .)" -eq 3
test -n "$k2_magnus"
kill -9 "$k2_pid"
wait "$k2_pid" 2>/dev/null || true
wait_gone "K2 (SIGKILLed magnusd)" $k2_cells
kill -0 "$k2_magnus" 2>/dev/null || {
  echo "K2: the magnus child died with its supervisor; a magnusd crash must" \
       "not take the data plane down" >&2
  exit 1
}
test "$(curl --fail --silent "http://127.0.0.1:$port/hello.txt")" = 'root-v1'
kill -TERM "$k2_magnus" 2>/dev/null || true
wait_gone "K2 cleanup" "$k2_magnus"
echo "shutdown-race: SIGKILLed magnusd reclaims its three cells and leaves" \
     "the magnus child serving ok"

echo "shutdown-race: startup SIGTERM/SIGINT sweep leaves 0 orphans;" \
     "clean start/serve/stop/restart intact ok"
