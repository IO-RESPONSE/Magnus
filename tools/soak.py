"""Long-run soak test: sustained load plus periodic resource sampling.

Run after building, like tools/bench.py:

    flock /tmp/magnus-test.lock -c 'python3 tools/soak.py --duration 1h' \
        > /tmp/soak.jsonl
    python3 tools/soak-summary.py < /tmp/soak.jsonl

stdout is JSON lines (one meta object, one sample object per interval, one
summary object); the human-readable verdict goes to stderr, so stdout stays
pipeable exactly like bench.py. Exit 0 = PASS/WARN, 1 = FAIL (or WARN with
--strict), 2 = usage/setup error. See tools/README.md and docs/soak-testing.md.

Modes:
  spawn (default)  start build/magnus (or $SOAK_BINARY / $BENCH_BINARY,
                   or --binary) on --port serving a seeded 1 KiB file,
                   the same fixture bench.py uses, and stop it at the end.
  --exec CMD       start an arbitrary server command instead; {port},
                   {host} and {root} placeholders are substituted. Useful
                   for soaking a reference server next to Magnus.
  --pid PID        attach to an already-running process; it is sampled
                   and loaded but never signalled.

Each sample records target RSS (smaps_rollup, as in bench.py's rss group),
open fd count, established TCP connections to --port, thread count, CPU
seconds, and the load generator's interval throughput, error count and
p50/p99/max latency. Samples taken during --warmup are marked and excluded
from the leak analysis.

Leak verdicts combine a least-squares slope over the post-warmup samples
with a robust first-third vs last-third median delta: a check FAILs only
when both agree, so a one-off step (cache fill, arena growth) or sampling
noise alone yields WARN, not FAIL. Thresholds are flags; the meta line
records them so soak-summary.py re-derives the identical verdict offline.

The load generator is one Python thread per keep-alive connection. That
caps achievable rate well below Magnus's ceiling; soak is for leak and
degradation detection over time, not peak throughput (that is bench.py).
"""

import argparse
import hashlib
import http.client as h
import json
import math
import os
import secrets
import shlex
import signal
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path
from statistics import median

HOST = os.getenv("SOAK_HOST", "127.0.0.1")
DEFAULT_PORT = 52231  # bench.py's reserved range is 52231-52233


# --------------------------------------------------------------------------
# Pure analysis helpers (exercised by --self-test and soak-summary.py)
# --------------------------------------------------------------------------

def slope_per_minute(points):
    """Least-squares slope of (t_seconds, value) points, per minute."""
    n = len(points)
    if n < 2:
        return 0.0
    mt = sum(p[0] for p in points) / n
    mv = sum(p[1] for p in points) / n
    den = sum((p[0] - mt) ** 2 for p in points)
    if den == 0:
        return 0.0
    return 60.0 * sum((p[0] - mt) * (p[1] - mv) for p in points) / den


def third_medians(values):
    """(first-third median, last-third median) of a non-empty list."""
    k = max(1, len(values) // 3)
    return median(values[:k]), median(values[-k:])


def percentile(sorted_values, q):
    """Nearest-rank percentile, matching bench.py/bench.js p99."""
    if not sorted_values:
        return 0.0
    return sorted_values[max(0, math.ceil(q * len(sorted_values)) - 1)]


def _growth_check(name, unit, samples, key, slope_limit, growth_limit):
    """Slope + net-growth leak check for one sampled resource."""
    values = [s[key] for s in samples if s.get(key) is not None]
    if len(values) < 5:
        return {"name": name, "status": "WARN",
                "detail": "inconclusive: %d post-warmup samples" % len(values)}
    points = [(s["t_s"], s[key]) for s in samples if s.get(key) is not None]
    slope = slope_per_minute(points)
    first, last = third_medians(values)
    growth = last - first
    over_slope = slope > slope_limit
    over_growth = growth > growth_limit
    if over_slope and over_growth:
        status = "FAIL"
    elif over_slope or over_growth:
        status = "WARN"
    else:
        status = "PASS"
    return {"name": name, "status": status,
            "slope_per_min": round(slope, 3),
            "growth": round(growth, 3),
            "first_median": first, "last_median": last,
            "detail": "slope %.3f %s/min (limit %.3f), net growth %.3f %s "
                      "(limit %.3f), median %.3f -> %.3f %s"
                      % (slope, unit, slope_limit, growth, unit,
                         growth_limit, first, last, unit)}


def analyze(samples, meta):
    """Verdict checks from post-warmup samples. Pure: no I/O.

    samples: sample dicts as emitted on stdout (warmup ones are ignored).
    meta: the meta dict, carrying concurrency and thresholds.
    Returns (checks, overall) with overall in PASS/WARN/FAIL.
    """
    th = meta["thresholds"]
    live = [s for s in samples if s.get("phase") != "warmup"]
    checks = []

    if any(not s.get("target_alive", True) for s in samples):
        checks.append({"name": "target_alive", "status": "FAIL",
                       "detail": "target process died during the run"})
    else:
        checks.append({"name": "target_alive", "status": "PASS",
                       "detail": "target alive for every sample"})

    checks.append(_growth_check(
        "rss_leak", "KiB", live, "rss_kib",
        th["max_rss_slope_kib_per_min"], th["max_rss_growth_kib"]))
    checks.append(_growth_check(
        "fd_leak", "fd", live, "fd",
        th["max_fd_slope_per_min"], th["max_fd_growth"]))

    if th.get("rss_cap_kib"):
        peak = max((s["rss_kib"] for s in samples
                    if s.get("rss_kib") is not None), default=0)
        checks.append({
            "name": "rss_cap",
            "status": "FAIL" if peak > th["rss_cap_kib"] else "PASS",
            "peak_kib": peak,
            "detail": "peak RSS %d KiB (cap %d KiB)"
                      % (peak, th["rss_cap_kib"])})

    conns = [s["conns"] for s in live if s.get("conns") is not None]
    if conns:
        _, last = third_medians(conns)
        limit = max(2 * meta["concurrency"], meta["concurrency"] + 32)
        checks.append({
            "name": "stuck_connections",
            "status": "FAIL" if last > limit else "PASS",
            "last_median": last,
            "detail": "established connections median (last third) %s "
                      "(limit %d at concurrency %d)"
                      % (last, limit, meta["concurrency"])})

    reqs = sum(s.get("reqs", 0) for s in live)
    errors = sum(s.get("errors", 0) for s in live)
    if reqs:
        rate = errors / reqs
        status = "FAIL" if rate > 0.01 else "WARN" if rate > 0.001 else "PASS"
        detail = "%d errors / %d requests (%.4f%%) post-warmup" % (
            errors, reqs, 100.0 * rate)
    else:
        status = "FAIL" if live else "WARN"
        detail = "no completed requests post-warmup (error rate undefined)"
    checks.append({"name": "error_rate", "status": status,
                   "reqs": reqs, "errors": errors, "detail": detail})

    # A stalled interval measures zero throughput. Dropping it can make
    # a complete stop in the last third look like steady service.
    rps = [s["rps"] for s in live if s.get("rps") is not None]
    if len(rps) >= 6:
        first, last = third_medians(rps)
        detail = "median rps %.1f -> %.1f" % (first, last)
        if first:
            ratio = last / first
            status = "FAIL" if ratio < 0.5 else "WARN" if ratio < 0.8 else "PASS"
            detail += " (%.1f%% of initial)" % (100.0 * ratio)
        else:
            status = "WARN"
            detail += " (zero baseline, ratio undefined)"
        checks.append({"name": "throughput_degradation", "status": status,
                       "detail": detail})

    p99 = [s["p99_ms"] for s in live if s.get("p99_ms")]
    if len(p99) >= 6:
        first, last = third_medians(p99)
        checks.append({
            "name": "latency_degradation",
            "status": "FAIL" if last > max(4 * first, first + 50)
                      else "WARN" if last > max(2 * first, first + 10)
                      else "PASS",
            "detail": "median interval p99 %.3f ms -> %.3f ms"
                      % (first, last)})

    overall = "PASS"
    for c in checks:
        if c["status"] == "FAIL":
            overall = "FAIL"
        elif c["status"] == "WARN" and overall == "PASS":
            overall = "WARN"
    return checks, overall


def format_summary(meta, samples, checks, overall):
    live = [s for s in samples if s.get("phase") != "warmup"]
    lines = ["soak verdict: %s  (duration %.0fs, %d samples, %d post-warmup, "
             "concurrency %d, path %s)"
             % (overall, meta["duration_s"], len(samples), len(live),
                meta["concurrency"], meta["path"])]
    for c in checks:
        lines.append("  %-24s %-4s %s" % (c["name"], c["status"], c["detail"]))
    if live:
        rss = [s["rss_kib"] for s in live if s.get("rss_kib") is not None]
        if rss:
            lines.append("  RSS KiB: start %d peak %d end %d"
                         % (rss[0], max(rss), rss[-1]))
        lines.append("  requests post-warmup: %d, errors %d, "
                     "median rps %.1f, median interval p99 %.3f ms"
                     % (sum(s.get("reqs", 0) for s in live),
                        sum(s.get("errors", 0) for s in live),
                        median([s["rps"] for s in live]) if live else 0,
                        median([s["p99_ms"] for s in live]) if live else 0))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# /proc sampling
# --------------------------------------------------------------------------

def sample_rss_kib(pid):
    """RSS KiB from smaps_rollup (bench.py's rss method), status fallback."""
    try:
        text = Path("/proc/%d/smaps_rollup" % pid).read_text()
        return int(text.split("Rss:")[1].split()[0])
    except (OSError, IndexError, ValueError):
        pass
    try:
        for line in Path("/proc/%d/status" % pid).read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, IndexError, ValueError):
        pass
    return None


def sample_fd_count(pid):
    try:
        return len(os.listdir("/proc/%d/fd" % pid))
    except OSError:
        return None


def sample_threads_and_cpu(pid):
    threads = cpu_s = None
    try:
        for line in Path("/proc/%d/status" % pid).read_text().splitlines():
            if line.startswith("Threads:"):
                threads = int(line.split()[1])
    except (OSError, IndexError, ValueError):
        pass
    try:
        stat = Path("/proc/%d/stat" % pid).read_text()
        fields = stat[stat.rindex(")") + 2:].split()
        ticks = int(fields[11]) + int(fields[12])  # utime + stime
        cpu_s = ticks / os.sysconf("SC_CLK_TCK")
    except (OSError, IndexError, ValueError):
        pass
    return threads, cpu_s


def sample_established_conns(port):
    """Established TCP sockets whose local port is the listen port."""
    count = 0
    seen = False
    for name in ("tcp", "tcp6"):
        try:
            lines = Path("/proc/net/" + name).read_text().splitlines()[1:]
        except OSError:
            continue
        seen = True
        for line in lines:
            fields = line.split()
            if len(fields) < 4:
                continue
            local, state = fields[1], fields[3]
            if state == "01" and int(local.rsplit(":", 1)[1], 16) == port:
                count += 1
    return count if seen else None


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # A zombie child still answers kill(pid, 0); check state.
    try:
        stat = Path("/proc/%d/stat" % pid).read_text()
        return stat[stat.rindex(")") + 2] != "Z"
    except OSError:
        return False


# --------------------------------------------------------------------------
# Load generation
# --------------------------------------------------------------------------

class WorkerStats:
    def __init__(self):
        self.lock = threading.Lock()
        self.reqs = 0
        self.errors = 0
        self.bytes_read = 0
        self.latencies_ms = []

    def record(self, latency_ms, nbytes, ok):
        with self.lock:
            self.reqs += 1
            if ok:
                self.bytes_read += nbytes
                self.latencies_ms.append(latency_ms)
            else:
                self.errors += 1

    def drain(self):
        with self.lock:
            out = (self.reqs, self.errors, self.bytes_read,
                   self.latencies_ms)
            self.reqs = self.errors = self.bytes_read = 0
            self.latencies_ms = []
            return out


def worker(args, stats, stop):
    ctx = None
    if args.tls:
        if args.insecure:
            # Explicit opt-in only, for self-signed test targets.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx = ssl.create_default_context(cafile=args.ca_file)
        ctx.set_alpn_protocols(["http/1.1"])
    conn = None
    since_connect = 0
    pace = args.concurrency / args.rate if args.rate else 0.0
    next_start = time.monotonic()
    while not stop.is_set():
        if pace:
            wait = next_start - time.monotonic()
            if wait > 0 and stop.wait(wait):
                break
            next_start = max(next_start + pace, time.monotonic())
        started = time.perf_counter()
        try:
            if conn is None:
                if ctx is not None:
                    conn = h.HTTPSConnection(HOST, args.port, context=ctx,
                                             timeout=10)
                else:
                    conn = h.HTTPConnection(HOST, args.port, timeout=10)
                since_connect = 0
            conn.request("GET", args.path,
                         headers={"Accept-Encoding": "identity"})
            resp = conn.getresponse()
            body = resp.read()
            ok = resp.status == 200
            if resp.will_close:
                conn.close()
                conn = None
        except Exception:
            ok, body = False, b""
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
            stop.wait(0.05)  # do not spin against a dead target
        stats.record(1000.0 * (time.perf_counter() - started), len(body), ok)
        since_connect += 1
        if (conn is not None and args.reconnect_every
                and since_connect >= args.reconnect_every):
            conn.close()
            conn = None
    if conn is not None:
        conn.close()


# --------------------------------------------------------------------------
# Target lifecycle
# --------------------------------------------------------------------------

def seed_root(root, seed):
    """The 1 KiB fixture bench.py serves for the same --seed."""
    www = Path(root) / "www"
    www.mkdir(parents=True, exist_ok=True)
    (www / "1.txt").write_bytes(
        hashlib.shake_256(str(seed).encode())
        .digest(1024)
        .translate(bytes(65 + i % 26 for i in range(256))))
    return str(www)


def wait_ready(args, proc, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            setup_error("target exited during startup (rc=%s)"
                        % proc.returncode)
        try:
            conn = h.HTTPConnection(HOST, args.port, timeout=2)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            return  # any HTTP answer means the listener is up
        except Exception:
            time.sleep(0.1)
    setup_error("target did not answer on port %d within %.0fs"
                % (args.port, timeout))


def parse_duration(text):
    units = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
    if text and text[-1] in units:
        return float(text[:-1]) * units[text[-1]]
    return float(text)


def build_parser():
    p = argparse.ArgumentParser(
        description="Soak test: sustained load + RSS/fd/connection "
                    "sampling + leak verdict. JSON lines on stdout, "
                    "human summary on stderr.")
    p.add_argument("--duration", type=parse_duration, default=3600.0,
                   help="total run length: seconds or 90s/30m/24h "
                        "(default 1h)")
    p.add_argument("--interval", type=parse_duration, default=5.0,
                   help="sampling interval (default 5s)")
    p.add_argument("--warmup", type=parse_duration, default=30.0,
                   help="initial period excluded from leak analysis "
                        "(default 30s)")
    p.add_argument("--concurrency", type=int, default=16,
                   help="keep-alive connections / load threads (default "
                        "16, bench.py's h1 case)")
    p.add_argument("--rate", type=float, default=0.0,
                   help="target aggregate requests/s, 0 = unpaced "
                        "(default 0)")
    p.add_argument("--path", default=None,
                   help="request path (default /1.txt when spawning, "
                        "/healthz when attaching)")
    p.add_argument("--reconnect-every", type=int, default=0,
                   help="close and reopen each connection after N "
                        "requests, 0 = keep alive (default 0); use to "
                        "exercise the accept/close path")
    p.add_argument("--port", type=int, default=DEFAULT_PORT,
                   help="listen/target port (default %d)" % DEFAULT_PORT)
    p.add_argument("--binary", default=None,
                   help="Magnus binary to spawn (default $SOAK_BINARY, "
                        "$BENCH_BINARY, or build/magnus)")
    p.add_argument("--server-arg", action="append", default=[],
                   help="extra argument for the spawned Magnus binary; "
                        "repeatable (e.g. --server-arg=--tls-cert ...)")
    p.add_argument("--exec", dest="exec_cmd", default=None,
                   help="spawn this command instead of Magnus; {port}, "
                        "{host}, {root} are substituted")
    p.add_argument("--pid", type=int, default=None,
                   help="attach to this running process instead of "
                        "spawning; it is never signalled")
    p.add_argument("--tls", action="store_true",
                   help="load over TLS (verified, ALPN http/1.1)")
    p.add_argument("--insecure", action="store_true",
                   help="with --tls, skip certificate verification "
                        "(self-signed test targets only)")
    p.add_argument("--ca-file", default=None,
                   help="with --tls, verify against this CA/certificate "
                        "file instead of the system trust store")
    p.add_argument("--seed", type=int,
                   default=(int(os.environ["SOAK_SEED"])
                            if os.getenv("SOAK_SEED") else None),
                   help="fixture seed for reproducibility (default "
                        "$SOAK_SEED, else drawn from secrets and "
                        "recorded in the meta line)")
    p.add_argument("--max-rss-slope-kib-per-min", type=float, default=256.0,
                   help="RSS leak slope limit (default 256 KiB/min)")
    p.add_argument("--max-rss-growth-kib", type=float, default=4096.0,
                   help="RSS net-growth limit, first vs last third "
                        "(default 4096 KiB)")
    p.add_argument("--rss-cap-kib", type=int, default=0,
                   help="hard RSS ceiling, 0 = off (default 0)")
    p.add_argument("--max-fd-slope-per-min", type=float, default=0.5,
                   help="fd leak slope limit (default 0.5/min)")
    p.add_argument("--max-fd-growth", type=float, default=16.0,
                   help="fd net-growth limit (default 16)")
    p.add_argument("--strict", action="store_true",
                   help="exit 1 on WARN as well as FAIL")
    p.add_argument("--self-test", action="store_true",
                   help="verify the verdict logic on synthetic series "
                        "and exit; needs no server")
    return p


def setup_error(message):
    print(message, file=sys.stderr)
    raise SystemExit(2)


def run(args):
    if args.duration <= 0 or args.interval <= 0 or args.concurrency < 1:
        setup_error("duration/interval must be > 0, concurrency >= 1")
    if args.warmup >= args.duration:
        setup_error("warmup must be shorter than duration")
    if args.pid and args.exec_cmd:
        setup_error("--pid and --exec are mutually exclusive")
    if args.insecure and args.ca_file:
        setup_error("--insecure and --ca-file are mutually exclusive")
    if args.seed is None:
        args.seed = secrets.randbits(64)
    if args.path is None:
        args.path = "/healthz" if args.pid else "/1.txt"

    tmp = None
    proc = None
    if args.pid:
        pid = args.pid
        if not pid_alive(pid):
            setup_error("no live process with pid %d" % pid)
        target = "pid %d" % pid
    else:
        tmp = tempfile.TemporaryDirectory(dir=Path.cwd())
        root = seed_root(tmp.name, args.seed)
        if args.exec_cmd:
            cmd = shlex.split(args.exec_cmd.format(
                port=args.port, host=HOST, root=root))
            target = args.exec_cmd
        else:
            binary = os.path.abspath(
                args.binary or os.getenv("SOAK_BINARY")
                or os.getenv("BENCH_BINARY", "build/magnus"))
            if not os.access(binary, os.X_OK):
                tmp.cleanup()
                setup_error(
                    "binary not executable: %s (build first, e.g. "
                    "make -j4, or pass --binary/--exec/--pid)" % binary)
            cmd = [binary, "--port", str(args.port), "--root", root,
                   "--access-log", "off"] + args.server_arg
            target = binary
        proc = sp.Popen(cmd, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        pid = proc.pid

    meta = {
        "type": "meta", "tool": "soak", "target": target, "pid": pid,
        "port": args.port, "path": args.path,
        "duration_s": args.duration, "interval_s": args.interval,
        "warmup_s": args.warmup, "concurrency": args.concurrency,
        "rate": args.rate, "reconnect_every": args.reconnect_every,
        "seed": args.seed, "tls": args.tls,
        "tls_insecure": bool(args.tls and args.insecure),
        "started_unix": time.time(),
        "thresholds": {
            "max_rss_slope_kib_per_min": args.max_rss_slope_kib_per_min,
            "max_rss_growth_kib": args.max_rss_growth_kib,
            "rss_cap_kib": args.rss_cap_kib,
            "max_fd_slope_per_min": args.max_fd_slope_per_min,
            "max_fd_growth": args.max_fd_growth,
        },
    }

    stop = threading.Event()
    interrupted = []

    def on_signal(signum, _frame):
        interrupted.append(signum)
        stop.set()

    old_handlers = {sig: signal.signal(sig, on_signal)
                    for sig in (signal.SIGINT, signal.SIGTERM)}
    samples = []
    try:
        wait_ready(args, proc)
        print(json.dumps(meta), flush=True)
        stats = [WorkerStats() for _ in range(args.concurrency)]
        threads = [threading.Thread(target=worker, args=(args, s, stop),
                                     daemon=True) for s in stats]
        for t in threads:
            t.start()
        start = time.monotonic()
        last_tick = start
        next_tick = start + args.interval
        while not stop.is_set():
            remaining = start + args.duration - time.monotonic()
            if remaining <= 0:
                break
            if stop.wait(min(next_tick - time.monotonic(), remaining)):
                break
            now = time.monotonic()
            elapsed = now - start
            window = now - last_tick
            last_tick = now
            next_tick += args.interval
            if next_tick <= now:  # fell behind; do not burst-sample
                next_tick = now + args.interval
            reqs = errors = nbytes = 0
            latencies = []
            for s in stats:
                r, e, b, lat = s.drain()
                reqs += r
                errors += e
                nbytes += b
                latencies.extend(lat)
            latencies.sort()
            alive = pid_alive(pid) and (proc is None or proc.poll() is None)
            threads_n, cpu_s = sample_threads_and_cpu(pid) if alive \
                else (None, None)
            sample = {
                "type": "sample",
                "t_s": round(elapsed, 3),
                "phase": "warmup" if elapsed <= args.warmup else "soak",
                "target_alive": alive,
                "rss_kib": sample_rss_kib(pid) if alive else None,
                "fd": sample_fd_count(pid) if alive else None,
                "conns": sample_established_conns(args.port),
                "threads": threads_n,
                "cpu_s": round(cpu_s, 3) if cpu_s is not None else None,
                "reqs": reqs, "errors": errors, "bytes": nbytes,
                "rps": round(reqs / window, 2) if window else 0.0,
                "p50_ms": round(percentile(latencies, 0.50), 3),
                "p99_ms": round(percentile(latencies, 0.99), 3),
                "max_ms": round(latencies[-1], 3) if latencies else 0.0,
            }
            samples.append(sample)
            print(json.dumps(sample), flush=True)
            if not alive:
                break
        stop.set()
        for t in threads:
            t.join(timeout=2)
    finally:
        stop.set()
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(2)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()
        if tmp is not None:
            tmp.cleanup()

    meta["duration_s"] = round(samples[-1]["t_s"], 3) if samples else 0.0
    if interrupted:
        meta["interrupted_by_signal"] = interrupted[0]
    checks, overall = analyze(samples, meta)
    print(json.dumps({"type": "summary", "verdict": overall,
                      "checks": checks}), flush=True)
    print(format_summary(meta, samples, checks, overall), file=sys.stderr)
    if overall == "FAIL" or (overall == "WARN" and args.strict):
        return 1
    return 0


# --------------------------------------------------------------------------
# Self-test on synthetic series (no server needed)
# --------------------------------------------------------------------------

def _synthetic(n, rss, fd, rps=1000.0, p99=1.0, errors=0, conns=16):
    return [{"type": "sample", "t_s": 30.0 + 5.0 * i, "phase": "soak",
             "target_alive": True, "rss_kib": rss(i), "fd": fd(i),
             "conns": conns, "reqs": 5000, "errors": errors,
             "rps": rps, "p50_ms": p99 / 2, "p99_ms": p99,
             "max_ms": p99 * 2} for i in range(n)]


def self_test():
    meta = {"concurrency": 16, "duration_s": 3600, "path": "/1.txt",
            "thresholds": {"max_rss_slope_kib_per_min": 256.0,
                           "max_rss_growth_kib": 4096.0, "rss_cap_kib": 0,
                           "max_fd_slope_per_min": 0.5,
                           "max_fd_growth": 16.0}}
    cases = []

    def expect(name, samples, want):
        checks, overall = analyze(samples, meta)
        by_name = {c["name"]: c["status"] for c in checks}
        cases.append((name, overall, want, by_name))

    # Flat RSS/fd with jitter: PASS.
    expect("flat", _synthetic(120, lambda i: 20000 + (i % 7) * 10,
                              lambda i: 40 + i % 2), "PASS")
    # Steady RSS leak: +512 KiB per 5 s sample = 6144 KiB/min: FAIL.
    expect("rss leak", _synthetic(120, lambda i: 20000 + 512 * i,
                                  lambda i: 40), "FAIL")
    # One-off step (cache fill) then flat: slope positive but net growth
    # is a single step; growth check alone must not FAIL.
    expect("rss step", _synthetic(
        120, lambda i: 20000 if i < 10 else 26000, lambda i: 40), "WARN")
    # fd leak: +1 fd per sample = 12/min, net +80: FAIL.
    expect("fd leak", _synthetic(120, lambda i: 20000,
                                 lambda i: 40 + i), "FAIL")
    # Slow RSS creep under both limits: PASS.
    expect("slow creep", _synthetic(120, lambda i: 20000 + 5 * i,
                                    lambda i: 40), "PASS")
    # Error storm: FAIL.
    expect("errors", _synthetic(120, lambda i: 20000, lambda i: 40,
                                errors=500), "FAIL")
    # RT-148: healthy process and flat resource use can mask a load stall.
    for name, idle, verdict in [
        ("RT-148 idle", slice(None), "FAIL"),
        ("RT-148 tail", slice(8, None), "FAIL"),
        ("RT-148 recovery", slice(0, 4), "WARN"),
    ]:
        stalled = _synthetic(12, lambda i: 20000, lambda i: 40)
        for sample in stalled[idle]:
            sample.update(reqs=0, rps=0.0, p50_ms=0.0, p99_ms=0.0, max_ms=0.0)
        expect(name, stalled, verdict)
    # Stuck connections far above concurrency: FAIL.
    expect("stuck conns", _synthetic(120, lambda i: 20000, lambda i: 40,
                                     conns=200), "FAIL")
    # Too few samples: inconclusive WARN, never a false PASS on leaks.
    expect("short", _synthetic(3, lambda i: 20000, lambda i: 40), "WARN")
    # Warmup samples are excluded: huge warmup RSS must not leak-flag.
    warm = _synthetic(120, lambda i: 20000, lambda i: 40)
    for i, s in enumerate(warm[:20]):
        s["phase"] = "warmup"
        s["rss_kib"] = 5000 + 500 * i
    expect("warmup excluded", warm, "PASS")

    failed = 0
    for name, got, want, by_name in cases:
        ok = got == want
        failed += not ok
        print("self-test %-16s verdict %-4s (want %-4s) %s  %s"
              % (name, got, want, "ok" if ok else "MISMATCH", by_name))
    # Slope helper sanity: +60 KiB per 60 s is exactly 60 KiB/min.
    assert abs(slope_per_minute([(0, 0), (60, 60), (120, 120)]) - 60) < 1e-9
    assert percentile([1, 2, 3, 4], 0.99) == 4
    print("self-test: %d/%d cases ok" % (len(cases) - failed, len(cases)))
    return 1 if failed else 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.self_test:
        return self_test()
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
