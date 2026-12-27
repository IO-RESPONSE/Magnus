# Loopback regression benchmark

Use a disposable Linux checkout on tmpfs with the normal optimized build,
Python 3.9+, Node 22.14.0 and OpenSSL. Reserve TCP 52231–52233 on an
isolated host. Magnus uses its default wildcard bind. The client connects
to 127.0.0.1. Share CPUs with the client and avoid unrelated load.

```sh
make -j4
flock /tmp/magnus-test.lock -c 'python3 tools/bench.py' > /tmp/magnus.jsonl &&
    python3 tools/bench-summary.py < /tmp/magnus.jsonl
```

Set BENCH_BINARY to compare another compatible executable. Pass web, zip
or rss to collect selected groups. The summary requires a complete run.
It compares per-column medians of three trials against the historical
shared-CPU values in bench-summary.py. Exit 1 indicates a rate below 90%
or p99 above 120% on any web route. These timing checks are manual because
host contention can change their outcome. Keep the raw JSON lines.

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
