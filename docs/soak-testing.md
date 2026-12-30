# Soak testing (tools/soak.py)

bench.py measures how fast Magnus is for 1.5 s at a time. It cannot see
the failure mode that matters over a deployment's lifetime: a slow leak
or gradual degradation that only shows after millions of requests.
tools/soak.py holds load for minutes to hours, samples the target
process every interval, and ends with a leak verdict.

## Running

```sh
make -j4
flock /tmp/magnus-test.lock -c 'python3 tools/soak.py --duration 1h' \
    > /tmp/soak.jsonl
python3 tools/soak-summary.py < /tmp/soak.jsonl
```

Use the same disposable-host discipline as bench.py (tools/README.md):
isolated host, port 52231 by default, no unrelated load, keep the raw
JSON lines. stdout is JSON lines only — one `meta` object (config and
thresholds), one `sample` object per interval, one `summary` object —
and the human-readable verdict goes to stderr, so the run is pipeable
and re-analyzable exactly like a bench run. Exit codes: 0 PASS/WARN,
1 FAIL (WARN too with `--strict`), 2 usage error. SIGINT/SIGTERM stop
the load early and still emit a summary for the samples collected.

Modes:

- Default: spawn `build/magnus` (or `$SOAK_BINARY`, `$BENCH_BINARY`,
  `--binary`) serving the same seeded 1 KiB file bench.py uses, load
  `GET /1.txt`, terminate it at the end. Extra server flags go through
  repeatable `--server-arg` (e.g. TLS cert/key, `--upstream`).
- `--exec CMD`: spawn an arbitrary server instead; `{port}`, `{host}`
  and `{root}` (the seeded document root) are substituted. This is how
  a reference server is soaked next to Magnus under identical load.
- `--pid PID`: attach to an already-running process. It is loaded and
  sampled but never signalled; the default path becomes `/healthz`.

Load shape: `--concurrency` keep-alive connections (default 16, the
bench h1 case), unpaced unless `--rate` sets an aggregate req/s target.
`--reconnect-every N` closes and reopens each connection after N
requests, which exercises the accept/teardown path where fd and
connection-state leaks usually live; a keep-alive-only soak can miss
them entirely. `--tls` switches the load to TLS 1.3-style unverified
HTTPS with ALPN http/1.1. The generator is one Python thread per
connection, so achievable rate is far below Magnus's ceiling — soak is
for flatness over time, not peak throughput.

## What is sampled

Every `--interval` (default 5 s), after a `--warmup` (default 30 s)
whose samples are marked and excluded from analysis:

| field | source |
|---|---|
| `rss_kib` | `/proc/PID/smaps_rollup` `Rss:` (bench.py's rss method), `VmRSS` fallback |
| `fd` | entries in `/proc/PID/fd` |
| `conns` | established (`01`) sockets in `/proc/net/tcp{,6}` with local port = listen port |
| `threads`, `cpu_s` | `/proc/PID/status`, `/proc/PID/stat` utime+stime |
| `reqs`, `errors`, `bytes`, `rps` | load generator, per interval |
| `p50_ms`, `p99_ms`, `max_ms` | per-interval request latencies, nearest-rank |

Kernel socket storage is excluded from RSS, as in bench.py. Latencies
are aggregated per interval and discarded, so a 24 h run at 5 s
intervals is ~17k small JSON lines regardless of request rate.

## Verdict logic

Each check is PASS, WARN or FAIL; the overall verdict is the worst.

- **rss_leak / fd_leak** — a leak must show two independent signals:
  the least-squares slope over all post-warmup samples exceeds the
  slope limit (default RSS 256 KiB/min, fd 0.5/min) **and** the
  last-third median exceeds the first-third median by more than the
  growth limit (default RSS 4 MiB, fd 16). Both = FAIL, one = WARN.
  This split is deliberate: a one-off step (cache fill, allocator arena
  growth, first-touch pages) has net growth but a decaying slope, and
  sampling noise can tilt a slope without real growth. Neither alone
  is a leak. Fewer than five post-warmup samples is WARN
  ("inconclusive"), never a silent PASS.
- **rss_cap** — optional hard ceiling (`--rss-cap-kib`); any sample
  above it FAILs, warmup included.
- **stuck_connections** — last-third median established connections
  above `max(2×concurrency, concurrency+32)` FAILs: connections are
  accumulating instead of closing.
- **error_rate** — post-warmup errors/requests above 1% FAIL, above
  0.1% WARN. With post-warmup samples but no completed requests
  the run FAILs because the error rate is undefined. With only warmup
  samples this check reports WARN.
- **throughput_degradation / latency_degradation** — last-third vs
  first-third medians (including zero rps intervals). A zero initial
  median makes the throughput ratio undefined (WARN). Otherwise
  rps below 50% FAIL, below 80% WARN. For latency, interval
  p99 above max(4×, +50 ms) FAIL, above max(2×, +10 ms) WARN. Host
  contention can move these, as with bench.py's timing checks; treat a
  lone WARN here as "rerun on a quiet host", not a finding.
- **target_alive** — the target dying mid-run FAILs immediately and
  ends the run.

Thresholds are flags, recorded in the meta line. soak-summary.py reads
them back and recomputes the verdict from the samples alone, exiting 2
if the recorded summary disagrees — so an archived JSONL file stays
auditable. `python3 tools/soak.py --self-test` checks the verdict logic
against synthetic series (flat, leaking, step, fd leak, error storm,
stuck connections, warmup exclusion) with no server.

## Choosing duration and thresholds

Slope resolution improves with duration, not sampling rate: a
64 KiB/min leak is invisible in 10 minutes (640 KiB, inside allocator
noise) and unambiguous in 4 hours (15 MiB). Practical ladder:

- **Smoke (CI / pre-merge):** `--duration 10m --warmup 60s`. Catches
  gross leaks (≥ ~1 MiB/min, fd-per-request) and crashes. Keep default
  thresholds; do not tighten them to make a short run "more
  sensitive" — that only manufactures WARNs from noise.
- **Nightly:** `--duration 4h` or longer, default thresholds, plus
  `--reconnect-every 100` on alternate nights so both the keep-alive
  and churn paths get covered.
- **Pre-release:** `--duration 24h` with `--rss-cap-kib` set from the
  deployment's memory budget, and `--strict` if a human will read WARNs.

If a run FAILs rss_leak, the slope in the summary is the leak rate to
chase (KiB/min ÷ req/s ÷ 60 ≈ bytes per request). Reproduce shorter
with `--rate` raised or the path narrowed (`--path /healthz` isolates
the builtin-response path from static-file serving; a proxied path via
`--server-arg=--upstream ...` isolates the proxy path) before reaching
for a heap profiler.

## Limitations

- Linux only (reads `/proc`), like bench.py's split/rss groups.
- One target process: a magnusd-supervised deployment's cells are
  separate processes; soak the gateway process, or attach per cell
  with `--pid` (load still goes to `--port`).
- Plain HTTP/1.1 load. H2/H3 session churn is bench.py split-mode
  territory; extending the generator is future work, and the sampling
  and verdict halves would not change.
- RSS is residency, not live heap: allocator retention can look like
  growth until it plateaus, which is exactly what the slope+growth
  WARN/FAIL split is for. A FAIL means "grew steadily for the whole
  run", not a proof of unreachable memory.
