#!/usr/bin/env python3
"""Load generator for the nginx-vs-Magnus comparison harness.

Stdlib-only asyncio HTTP/1.1 keep-alive client over TLS (or plain HTTP
with --plain, used by the harness self-test). One process drives
--concurrency connections; bench_compare.py spawns several worker
processes and merges their output, so the client is not a single-core
bottleneck.

Endpoint model: requests round-robin over --endpoint host:port entries.
A failed attempt marks that endpoint down for --down-seconds and the
request is retried on another endpoint (idempotent GET only). This
models an L4 load balancer with health checks plus client retry, which
is how the two-container Magnus topology would be fronted in
production; the single nginx container gets exactly the same client.
Both first-attempt errors and final (post-retry) errors are counted so
retries never hide an outage.

Output: one JSON object on stdout (counters, per-second buckets keyed
by offset from --epoch, negotiated TLS sample) and, with
--latency-file, raw successful-request latencies in milliseconds as a
binary array('d') for exact percentile merging by the parent.
"""

import argparse
import array
import asyncio
import hashlib
import json
import ssl
import sys
import time


class Endpoint:
    def __init__(self, spec):
        host, _, port = spec.rpartition(":")
        self.host, self.port = host, int(port)
        self.down_until = 0.0
        self.attempts = 0
        self.errors = 0


class Stats:
    def __init__(self, epoch):
        self.epoch = epoch
        self.ok = 0
        self.final_errors = 0
        self.attempt_errors = 0
        self.retries = 0
        self.bytes_in = 0
        self.statuses = {}
        self.buckets = {}  # int second offset -> [ok, final_err, attempt_err]
        self.latencies = array.array("d")
        self.tls_sample = None

    def bucket(self):
        key = int(time.time() - self.epoch)
        return self.buckets.setdefault(key, [0, 0, 0])


def make_context(plain, insecure=False, ca_files=()):
    if plain:
        return None
    if insecure:
        # Explicit opt-in only, for self-signed test targets.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = ssl.create_default_context()
        for ca_file in ca_files:
            ctx.load_verify_locations(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


async def read_response(reader, stats):
    """Read one HTTP/1.1 response with Content-Length or chunked body."""
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.strip().lower()] = v.strip().lower()
    body = 0
    if headers.get(b"transfer-encoding") == b"chunked":
        while True:
            size = int((await reader.readline()).split(b";")[0], 16)
            if size == 0:
                await reader.readline()  # trailing CRLF / trailers end
                break
            await reader.readexactly(size + 2)
            body += size
    else:
        length = int(headers.get(b"content-length", b"0"))
        if length:
            await reader.readexactly(length)
        body = length
    stats.bytes_in += len(head) + body
    return status, headers.get(b"connection") == b"close"


async def connection_worker(args, endpoints, stats, deadline, counter):
    ctx = make_context(args.plain, args.insecure, args.ca_file)
    request = (
        f"GET {args.path} HTTP/1.1\r\nHost: bench\r\n"
        "Accept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n"
    ).encode()
    reader = writer = None
    current = None

    async def connect(ep):
        nonlocal reader, writer, current
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                ep.host, ep.port, ssl=ctx,
                server_hostname=None if args.plain else "bench.local",
            ),
            timeout=args.timeout,
        )
        current = ep
        if ctx is not None and stats.tls_sample is None:
            sslobj = writer.get_extra_info("ssl_object")
            if sslobj is not None:
                der = sslobj.getpeercert(binary_form=True) or b""
                stats.tls_sample = {
                    "version": sslobj.version(),
                    "cipher": sslobj.cipher()[0] if sslobj.cipher() else None,
                    "alpn": sslobj.selected_alpn_protocol(),
                    "cert_sha256": hashlib.sha256(der).hexdigest(),
                }

    def close():
        nonlocal reader, writer, current
        if writer is not None:
            writer.close()
        reader = writer = current = None

    while time.time() < deadline:
        # Pick the next endpoint that is not marked down; if all are
        # down, use the one whose down-window expires first.
        now = time.time()
        counter[0] += 1
        ordered = [endpoints[(counter[0] + i) % len(endpoints)]
                   for i in range(len(endpoints))]
        ep = next((e for e in ordered if e.down_until <= now),
                  min(ordered, key=lambda e: e.down_until))
        started = time.perf_counter()
        attempt = 0
        while True:
            attempt += 1
            ep.attempts += 1
            try:
                if writer is None or current is not ep:
                    close()
                    await connect(ep)
                writer.write(request)
                await writer.drain()
                status, must_close = await asyncio.wait_for(
                    read_response(reader, stats), timeout=args.timeout)
                if status != 200:
                    raise OSError(f"status {status}")
                stats.statuses[str(status)] = stats.statuses.get(str(status), 0) + 1
                stats.ok += 1
                stats.bucket()[0] += 1
                stats.latencies.append((time.perf_counter() - started) * 1000)
                if must_close:
                    close()
                break
            except Exception:
                close()
                ep.errors += 1
                ep.down_until = time.time() + args.down_seconds
                stats.attempt_errors += 1
                stats.bucket()[2] += 1
                if attempt > args.retries or time.time() >= deadline:
                    stats.final_errors += 1
                    stats.bucket()[1] += 1
                    break
                stats.retries += 1
                # Retry on a different endpoint when one exists.
                others = [e for e in endpoints if e is not ep]
                if others:
                    ep = min(others, key=lambda e: e.down_until)
                await asyncio.sleep(0.01)
    close()


async def run_load(args):
    endpoints = [Endpoint(s) for s in args.endpoint]
    epoch = args.epoch or time.time()
    stats = Stats(epoch)
    deadline = epoch + args.duration
    # Align all workers to the same start epoch.
    delay = epoch - time.time()
    if delay > 0:
        await asyncio.sleep(delay)
    counter = [args.worker_index]
    workers = [
        asyncio.create_task(
            connection_worker(args, endpoints, stats, deadline, counter))
        for _ in range(args.concurrency)
    ]
    await asyncio.gather(*workers, return_exceptions=True)
    return stats, endpoints


async def run_idle(args):
    """Open --concurrency TLS connections, one request each, then hold."""
    endpoints = [Endpoint(s) for s in args.endpoint]
    ctx = make_context(args.plain, args.insecure, args.ca_file)
    stats = Stats(args.epoch or time.time())
    conns = []

    async def one(i):
        ep = endpoints[i % len(endpoints)]
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                ep.host, ep.port, ssl=ctx,
                server_hostname=None if args.plain else "bench.local"),
            timeout=args.timeout)
        writer.write(b"GET /healthz HTTP/1.1\r\nHost: bench\r\n"
                     b"Connection: keep-alive\r\n\r\n")
        await writer.drain()
        status, _ = await asyncio.wait_for(
            read_response(reader, stats), timeout=args.timeout)
        assert status == 200, status
        conns.append(writer)

    await asyncio.gather(*(one(i) for i in range(args.concurrency)))
    print(json.dumps({"idle_ready": len(conns)}), flush=True)
    await asyncio.sleep(args.duration)
    for w in conns:
        w.close()
    return stats, endpoints


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--endpoint", action="append", required=True,
                   help="host:port, repeatable")
    p.add_argument("--path", default="/payload/1024")
    p.add_argument("--concurrency", type=int, default=64)
    p.add_argument("--duration", type=float, default=30.0)
    p.add_argument("--epoch", type=float, default=0.0,
                   help="shared start time (unix seconds); 0 = now")
    p.add_argument("--timeout", type=float, default=5.0)
    p.add_argument("--retries", type=int, default=2)
    p.add_argument("--down-seconds", type=float, default=1.0)
    p.add_argument("--worker-index", type=int, default=0)
    p.add_argument("--plain", action="store_true", help="plain HTTP (self-test)")
    p.add_argument("--insecure", action="store_true",
                   help="skip certificate verification (self-signed "
                        "test targets only)")
    p.add_argument("--ca-file", action="append", default=[],
                   help="verify against this CA/certificate file; "
                        "repeatable")
    p.add_argument("--idle", action="store_true",
                   help="hold idle connections instead of loading")
    p.add_argument("--latency-file")
    args = p.parse_args()

    stats, endpoints = asyncio.run(
        run_idle(args) if args.idle else run_load(args))
    if args.latency_file:
        with open(args.latency_file, "wb") as fh:
            stats.latencies.tofile(fh)
    print(json.dumps({
        "ok": stats.ok,
        "final_errors": stats.final_errors,
        "attempt_errors": stats.attempt_errors,
        "retries": stats.retries,
        "bytes_in": stats.bytes_in,
        "statuses": stats.statuses,
        "buckets": {str(k): v for k, v in sorted(stats.buckets.items())},
        "endpoints": [{"host": e.host, "port": e.port,
                       "attempts": e.attempts, "errors": e.errors}
                      for e in endpoints],
        "tls_sample": stats.tls_sample,
        "latency_count": len(stats.latencies),
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
