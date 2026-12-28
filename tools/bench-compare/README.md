# Benchmark comparison: nginx 1×(2 CPU/4 GiB) vs Magnus 2×(1 CPU/2 GiB)

Reproducible harness for the post-core benchmark picture: at the **same
total resources**, does one nginx container or two Magnus containers
deliver more throughput, better fault isolation, better memory
efficiency, zero-downtime rolling replacement, and faster certificate
rotation?

This complements `tools/bench.py` (loopback regression of Magnus
against itself). This harness compares **topologies in Docker**, not
binaries on loopback.

## Status

Harness complete and validated by dry-run + mock + unit tests +
a loopback loadgen/backend self-test. **No comparison numbers exist
yet**: the authoring host (2026-12-27) had neither Docker nor nginx
installed (`docker: command not found`, `nginx: command not found`),
so no real run was attempted. Anything labelled MOCK is synthetic
pipeline validation and must never be quoted.

## Topology under test

| | nginx | Magnus |
|---|---|---|
| Containers | 1 | 2 |
| CPU limit each | 2.0 | 1.0 |
| Memory limit each (swap = same, no swap) | 4 GiB | 2 GiB |
| Workers | `worker_processes 2` | `magnusd --workers 1` per container |
| pids / nofile totals | 512 / 131072 | 2×(256 / 65536) — equal totals |
| Host ports | 127.0.0.1:18443 | 127.0.0.1:18444, 18445 |

`--workers 1` is pinned explicitly: the Magnus image default
(`--workers auto`) spawns host-core-count workers inside one
container, which would destroy the 1-CPU-per-container topology being
measured. Likewise nginx gets exactly 2 workers for its 2 CPUs.

Shared backend (outside the compared budget): one `python:3.13-slim`
container running `backend.py`, 2 CPU / 1 GiB, fixed IPs on a private
Docker network (172.31.77.0/24). It serves deterministic
`/payload/<bytes>` bodies with `Cache-Control: no-store`. The report
checks backend CPU and flags the run invalid if the backend saturates
(>160% of its 200% budget) — a saturated backend measures the backend,
not the front-ends.

## Fairness rules (enforced or recorded by the harness)

1. **Same total resources.** CPU, memory, pids and nofile totals are
   asserted equal in code (`Spec.validate`); a run refuses to start
   otherwise. Memory swap equals memory (no swap) on both sides.
2. **Same backend, same bytes.** Both proxy to the identical backend
   container. Magnus's built-in proxy strips `/proxy`, nginx passes
   `/payload/<n>` as-is; the backend sees the identical path and
   returns identical bytes either way.
3. **Same TLS conditions.** The identical self-signed RSA-2048
   certificate/key files are mounted into every front-end; TLS
   1.2–1.3 both sides; ALPN offers `http/1.1`; negotiated
   version/cipher is sampled and recorded. HTTP/2/3 are out of scope
   for this harness version and must not be inferred from results.
4. **Same client.** One stdlib asyncio load generator
   (`loadgen.py`, multiple worker processes), keep-alive HTTP/1.1,
   `Accept-Encoding: identity`, fixed concurrency. For Magnus it
   round-robins the two endpoints with health-aware retry — this
   models an L4 load balancer without spending compared resources on
   an LB container; nginx gets the same client with one endpoint.
   **Attempt errors and final (post-retry) errors are both reported**
   so retries cannot hide an outage.
5. **No side advantages.** Access log off both sides, compression
   neutralised (identity), proxy cache off / `no-store`, backend
   keep-alive pooling enabled both sides (nginx upstream `keepalive
   64`; Magnus native pool), no rate limiting configured.
6. **Warmup, repeats, median.** Each throughput measurement is
   preceded by a discarded warmup (default 10 s), measured 30 s,
   repeated 3 times with alternating order (nginx→Magnus, then
   Magnus→nginx, …) against host drift. The report shows medians;
   raw per-repeat and per-second buckets stay in `results.json`.
7. **Sequential topologies.** Only one topology runs at a time (plus
   the shared backend), so the idle side cannot steal CPU.
8. **Provenance.** `results.json` records image IDs/digests, config
   file hashes, certificate fingerprints, host platform, preflight
   output and the full spec. Quote numbers only with that context.
9. **Pinned images.** Defaults: `nginx:1.27-alpine`,
   `python:3.13-slim`, and `magnus-bench:local` — build Magnus from
   the exact tree being benchmarked
   (`docker build -t magnus-bench:local .`) rather than trusting a
   published tag to match the source.

## Scenarios

- **Throughput** — req/s, p50/p95/p99/max latency, errors, CPU and
  memory (`docker stats`, 1 s sampling), MiB per kreq/s. Sweep
  `--payload` (1024 default; try 16384, 262144) and `--concurrency`
  (64 default; try 16, 256) across separate runs.
- **Memory** — idle memory, then memory holding 500 idle TLS
  connections (one request each), KiB per idle connection.
- **Fault isolation** — under load, `docker kill` one container
  (nginx's only one; one of Magnus's two), restart after 10 s.
  Reports rps before / during outage window / after, final vs attempt
  errors, and kill→recovered time.
- **Rolling replacement** — under load: Magnus containers replaced
  one at a time (new `/version` content, wait healthy, then next).
  nginx is measured two ways, reported separately: SIGHUP reload
  (its native zero-downtime path) and full container replacement.
  Conflating reload with replacement would be unfair in both
  directions.
- **Certificate rotation** — under load, swap the mounted cert/key
  files for a second certificate and SIGHUP each instance
  (sequentially for Magnus), polling the served fingerprint every
  50 ms. Reports seconds-to-new-cert per instance and total, probe
  failures, and request errors during rotation. Directory mounts are
  used so file replacement is visible inside the container.

## Running it

```sh
cd tools/bench-compare
python3 bench_compare.py preflight          # docker/openssl/ports
docker build -t magnus-bench:local ../..    # Magnus image from this tree
docker pull nginx:1.27-alpine python:3.13-slim
python3 bench_compare.py dry-run --out /tmp/benchcmp   # plan only
python3 bench_compare.py run --out /tmp/benchcmp       # the real thing
python3 bench_compare.py report --out /tmp/benchcmp    # re-render report
```

Use a quiet, dedicated host with at least ~8 cores (2 compared +
2 backend + loadgen + OS). A full default run takes roughly
30–40 minutes. `--duration/--warmup/--repeats` shrink it for smoke
tests; do not quote smoke-test numbers.

Without Docker you can still validate the pipeline:

```sh
python3 bench_compare.py mock --out /tmp/benchcmp-mock
python3 -m unittest test_bench_compare -v
```

## Reading the results honestly

- A throughput win at 1 KiB does not imply a win at 256 KiB, and
  vice versa; report the sweep, not a point.
- Fault/rolling/cert scenarios run once per topology (not repeated);
  treat small error-count differences as noise, structural
  differences (full outage vs half capacity) as signal.
- The client-side LB model favours neither side's resources, but a
  production LB adds its own latency/CPU in front of Magnus's two
  containers — say so when presenting.
- `docker stats` memory includes page cache attributed to the
  container; it is a comparison metric, not an RSS measurement.
  `tools/bench.py rss` remains the per-connection RSS reference.
