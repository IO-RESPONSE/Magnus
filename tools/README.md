# Loopback regression benchmark

Use a disposable Linux checkout on tmpfs with the normal optimized build,
Python 3.9+, Node 22.14.0 and OpenSSL. Reserve TCP 52231–52233 on an
isolated host. Magnus uses its default wildcard bind. The client connects
to 127.0.0.1. Share CPUs with the client and avoid unrelated load.

```sh
make -j4
BENCH_RUNS=5 bash tools/bench-repeat.sh > /tmp/magnus.jsonl 2> /tmp/magnus.log &&
    python3 tools/bench-summary.py --baseline 2.62.0 < /tmp/magnus.jsonl
```

bench-repeat.sh takes the test lock itself, for the whole sequence and
with `flock -o`, and writes provenance (date, kernel, load before each
run, binary SHA-256, reported version, Python/Node versions, BENCH_CPUS)
to stderr. Keep that log next to the raw JSON lines. To run bench.py
alone instead, wrap it the same way -- **`flock -o`, never plain
`flock`**: without `-o` the magnus children inherit the lock descriptor
and a leftover process holds the lock no live script owns.

```sh
flock -o /tmp/magnus-test.lock -c 'python3 tools/bench.py' > /tmp/magnus.jsonl
```

Set BENCH_BINARY to compare another compatible executable. Pass web, zip
or rss to collect selected groups. The summary requires complete runs:
the same positive multiple of three samples for every case, which is
what BENCH_RUNS consecutive bench.py invocations produce. It compares
per-column medians against the historical shared-CPU values in
bench-summary.py by default; `--baseline 2.55.0` selects the final round
40 medians and `--baseline 2.62.0` the final round 47 medians. Proxy
delta (57.16 us at the 2.55.0 baseline, 55.07 us at 2.62.0) and TLS idle
RSS (40.74 and 40.40 KiB/connection) are informational. Exit 1 indicates
a rate below 90% or p99 above 120% on any web route. These timing checks
are manual because host contention can change their outcome. Keep the
raw JSON lines.

The indented line under each case reports the sample count and the full
range of the rate and p99 columns as a percentage of the median. Read it
before reading a verdict. On a shared host that range routinely exceeds
the gate it is being compared against -- round 47's h1 case ran
13993.0/15645.9/15877.0 req/s within one run, a 12% range against a 10%
gate, and round 50 saw a 15-sample h1 set range 39% in rate and 478% in
p99 because a neighbouring test suite landed inside one window. The
median absorbs such a sample; a single trial does not. A difference
smaller than the reported range is not a finding, and the way to shrink
its influence is BENCH_RUNS, not a re-read of one run.

BENCH_CPUS is **not** that lever, which round 50 established by
measuring it: against the same tree and the same 15-sample shape,
pinning front/back/client to CPUs 0,1,2 of this four-CPU host left h1
rate dispersion about where it was (34.60% against 38.78%) and made the
other three worse -- h2 21.00% against 6.36%, direct 12.16% against
6.00%, proxy 12.83% against 7.32%. Pinning does not reserve a CPU, so
what it actually removes is the scheduler's freedom to migrate these
processes away from a neighbouring job, and with three of four CPUs
named there is nowhere left to migrate to. Use BENCH_CPUS for the
paired comparison below, where both variants are pinned identically and
the constraint cancels; do not reach for it to steady an absolute run.

* Web serves a seeded 1 KiB file. Each case warms up for 300 ms and runs
  three 1500 ms windows. H1 keeps 16 sockets busy. H2 opens a new h2c
  session per 64 concurrent streams. Session setup counts toward wall
  time but is outside request latency. Direct and proxied H1 use one
  socket each in succession. Delta subtracts median mean latencies.
* Zip measures /healthz on a second connection during 1.5 s of repeated
  256 KiB or 5 MiB downloads. Report both maximum and nearest-rank p99
  in ms. Only maxima were recorded historically.
* RSS samples smaps_rollup before and 400 ms after opening 200 TLS 1.3
  H1 connections and completing one health request each. A second request
  checks socket reuse. Kernel socket storage is excluded.

BENCH_CPUS applies to every section, not only to `split`. It names three
distinct available logical CPUs for front, back and client; the client
for web is the Node process, and for zip and rss it is the bench.py
interpreter, which moves itself. Affinity does not RESERVE those CPUs --
it only stops the scheduler from migrating these processes -- so a
neighbouring job still shows up in the numbers. Pinned numbers are a
separate series: every historical table in this tree is unpinned, and in
the zip section pinning puts the download loop and the /healthz probe
thread on one CPU where they previously had the machine, which moves
those probe latencies by construction. Do not compare across the two. Round 50 did the comparison by accident
and got h2 at 83.92% of the unpinned 2.62.0 baseline -- a FAIL from the
summary, with no product change behind it, because a single-threaded
Node client pinned to one CPU is the bottleneck in the 64-stream h2 case
and the baseline it was measured against had three CPUs for the same
work. A pinned run needs a pinned baseline, which this tree does not
have; `tools/pair.sh` exists so that the question can be asked without
one.

## Separate session and proxy costs

Run `flock /tmp/magnus-test.lock -c 'python3 tools/bench.py split'`
separately. This opt-in Linux diagnostic emits JSON objects outside the
bench-summary format. Each of four rounds reverses the previous order.
Each case warms up for 300 ms before one 1500 ms sample. Compare binaries
in both orders with BENCH_BINARY.

* n counts completed 1 KiB requests, rate is req/s and wall is elapsed
  microseconds per request. For h2c, hold concurrency c at 16 and vary
  streams per session from 16 to 96 (below the 100/s connection cap).
  c=64 reproduces the web batch size. setup measures microseconds per
  session from connect invocation through remoteSettings. active measures
  wall microseconds per request from settings through the final response
  of each batch, including client scheduling and draining. Neither measures
  individual latency. wall includes setup/streams and close dispatch.
  Asynchronous teardown can overlap the next session.
* client, front and back are main-thread CPU microseconds per request
  from /proc/PID/schedstat. Wait suffixes give runnable queue time in
  the same units when kernel accounting is enabled. Sampling has tick
  and boundary error. These clocks can overlap across processes.
  Pair proxy minus direct wall within each round at c=1. Compare CPU
  differences by role to distinguish extra processing from elapsed time.

### Pinned comparison (Linux)

From a disposable current checkout, run
`BENCH_CPUS=0,1,2 flock -o /tmp/magnus-test.lock bash tools/pair.sh /path/to/disposable/reference > pair.jsonl`,
then `python3 tools/pair-summary.py < pair.jsonl`.
Both trees undergo **make clean**. Use distinct source copies and the same
environment for both. The script exports a common CC and CFLAGS and inherits
CPPFLAGS and LDFLAGS. Check build logs for differences in project flags.
BENCH_CPUS lists distinct allowed logical CPUs for front, back and Node.
Affinity does not reserve those CPUs. The same variable works with standalone
`python3 tools/bench.py split` to retain the full session sweep.

The script runs reference/current/current/reference twice, and
BENCH_PAIR_REPEAT passes of that whole eight-group sequence (default 1,
builds stay outside the loop). Each process group emits four JSON lines
tagged by variant (round restarts at 1).

pair-summary.py does the pairing: it chunks the stream into one group
per invocation, checks each group is one variant's four cases, compares
front for H1 and H2 (both c=16, 64 streams/session for H2), back for
direct and front for proxy, and subtracts direct wall from proxy wall
**within** each group before taking medians -- front and back wall
clocks drift against each other between groups, so the subtraction
cannot cross one. It prints each variant's median with its full range
and the current/reference ratio, exits 2 on a stream it cannot pair, and
is informational unless `--tolerance PCT` is given, which fails a
current tree that exceeds the reference by more than PCT on a primary
CPU metric or on the proxy delta.

# Soak test (leak / degradation over time)

`tools/soak.py` holds sustained load against one Magnus process for
minutes to hours and samples it every interval: RSS (smaps_rollup, as in
the rss group above), open fd count, established connections to the
listen port, thread count, CPU seconds, plus interval throughput, error
count and p50/p99/max latency. It answers the question bench.py cannot:
does resource use stay flat, or does something leak slowly? Full guide:
docs/soak-testing.md.

```sh
make -j4
flock /tmp/magnus-test.lock -c 'python3 tools/soak.py --duration 1h' \
    > /tmp/soak.jsonl
python3 tools/soak-summary.py < /tmp/soak.jsonl
```

stdout is JSON lines (meta, one sample per interval, summary), the human
verdict is on stderr. Exit 0 = PASS/WARN, 1 = FAIL (`--strict` also fails
WARN), 2 = usage error. soak-summary.py re-derives the verdict from the
raw lines, like bench-summary.py; keep the raw JSON lines.

Defaults: port 52231 (the bench range), 16 keep-alive connections
(bench.py's h1 case) fetching a 1 KiB file (seed drawn from secrets
and recorded in the meta line; `--seed N`/`SOAK_SEED` replays it,
matching bench.py's `--seed`), 5 s sampling,
30 s warmup excluded from analysis, 1 h duration. SOAK_BINARY (falling
back to BENCH_BINARY) selects another binary. `--reconnect-every N`
churns connections to exercise accept/close; `--rate` paces aggregate
req/s; `--exec CMD` soaks an arbitrary server (`{port}`/`{host}`/`{root}`
substituted); `--pid PID` attaches to a running process without
signalling it; `--tls` loads over TLS with certificate verification
(`--ca-file` for a self-signed target's certificate, `--insecure`
only to skip verification explicitly).

A resource check FAILs only when both the least-squares slope and the
first-third vs last-third median growth exceed their limits (defaults:
RSS 256 KiB/min and 4 MiB, fd 0.5/min and 16), so a one-off step such as
cache fill is WARN, not FAIL. Error rate, stuck connections, throughput
and p99 degradation, an optional hard RSS cap, and target death are also
checked. `python3 tools/soak.py --self-test` verifies the verdict logic
on synthetic series with no server. The Python load generator caps rate
well below Magnus's ceiling; use bench.py for peak throughput.

## nginx vs Magnus topology comparison

`tools/bench-compare/` holds the Docker topology comparison harness:
nginx 1×(2 CPU/4 GiB) vs Magnus 2×(1 CPU/2 GiB) at equal total
resources, covering throughput, memory, fault isolation, rolling
replacement and certificate rotation. See its README for the fairness
rules; it needs a Docker host and has not produced numbers yet.

## Config example check

`magnusctl check` never sees the commented-out directives that make up
most of `packaging/magnus.conf`, so a renamed key there rots until an
operator uncomments it. This static check covers active and
commented-out `key = value` lines (syntax, unknown keys, required
`port` and pairings, simple value shapes, duplicate scalars), taking
the known-key set from `src/magnus_config.c` itself. It also checks the
config baked into the Dockerfile. No Magnus build needed:

```sh
python3 tools/check-config-examples.py            # shipped examples
python3 tools/check-config-examples.py --http3=off path/to/magnus.conf
python3 tools/test-check-config-examples.py       # tool tests
```

Path existence, route-spec grammar and CIDR/endpoint parsing remain
`magnusctl check` territory. Last run on the shipped examples:
`tools/config-examples-check-result.md`.
