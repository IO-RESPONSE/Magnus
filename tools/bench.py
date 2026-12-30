"""Run python3 tools/bench.py [web zip rss | split] after building the copy.
See tools/README.md for split diagnostics. Default JSON lines, three per case in order.
web: protocol, KiB, concurrency, req/s, mean ms, p99 ms, count
zip: encoding, KiB, compressed responses, probes, maximum probe ms, p99 probe ms
rss: baseline KiB, idle KiB, delta KiB per connection

BENCH_CPUS pins front/back/client to three named logical CPUs. Round 50
widened it from `split` to every section so that tools/pair.sh is not
the only way to get a pinned measurement. It does NOT steady an absolute
run: affinity does not RESERVE those CPUs, it only stops the scheduler
from migrating these processes, and on this four-CPU host naming three
of them measured WORSE dispersion than no pinning at all (h2 rate range
21.00% against 6.36% over the same 15-sample shape). Pinned numbers are
also a SEPARATE series from the unpinned historical tables and must
never be compared across them -- doing so reported h2 at 83.92% of the
2.62.0 baseline with no product change behind it. What pinning is for is
the paired comparison, where both variants carry it and it cancels. In
the zip and rss sections the client is this Python process itself, so
pinning puts the download loop and the /healthz probe thread on one CPU
where they previously had the machine; those probe latencies therefore
shift under pinning by construction.
"""

import hashlib
import os
import subprocess as sp
import secrets
import time
import http.client as h
import ssl
import threading
import contextlib
import json
import sys
import tempfile
import math
from pathlib import Path

# Options: --seed N (or $BENCH_SEED) makes the fixture bytes
# reproducible; without it the seed is drawn from secrets and printed
# to stderr so the run can still be replayed. --insecure skips TLS
# verification in the rss section; by default the generated
# self-signed certificate is verified as its own trust anchor.
seed = None
insecure = False
argv = []
it = iter(sys.argv[1:])
for arg in it:
    if arg == "--seed":
        seed = next(it, None)
        if seed is None:
            sys.exit("--seed needs an integer value")
    elif arg.startswith("--seed="):
        seed = arg.split("=", 1)[1]
    elif arg == "--insecure":
        insecure = True
    else:
        argv.append(arg)
if seed is None:
    seed = os.getenv("BENCH_SEED")
if seed is not None and not str(seed).lstrip("-").isdecimal():
    sys.exit("--seed/$BENCH_SEED needs an integer")
seed = int(seed) if seed is not None else secrets.randbits(64)
print(f"bench seed: {seed}", file=sys.stderr)
sys.argv[1:] = argv
if not __debug__ or set(sys.argv[1:]) - {"web", "zip", "rss", "split"}:
    sys.exit("Run without -O and select web, zip, rss or split "
             "[--seed N] [--insecure]")
if len(sys.argv) == 1:
    sys.argv.extend(["web", "zip", "rss"])
js = Path(__file__).resolve().with_suffix(".js")
binary = os.path.abspath(os.getenv("BENCH_BINARY", "build/magnus"))
cpus = os.getenv("BENCH_CPUS", "").split(",") if os.getenv("BENCH_CPUS") else []
if cpus and (len(cpus) != 3
             or not all(x.isdecimal() for x in cpus)
             or len(set(map(int, cpus)) & os.sched_getaffinity(0)) != 3):
    sys.exit("BENCH_CPUS needs three distinct available CPU IDs")


def pin(index):
    return ["taskset", "-c", cpus[index]] if cpus else []


# The client for web is a node subprocess (pinned at its exec below);
# for zip and rss it is this interpreter, which has to move itself. Done
# before any server starts so that every child either inherits this mask
# or is given its own by taskset -- taskset sets an absolute mask, so the
# front/back pins below are unaffected by what is set here.
if cpus:
    os.sched_setaffinity(0, {int(cpus[2])})


tmp = tempfile.TemporaryDirectory(dir=Path.cwd())
os.chdir(tmp.name)
host = os.getenv("BENCH_HOST", "127.0.0.1")
a, b, t = 52231, 52232, 52233
os.mkdir("www")
for k in [1, 256, 5120]:
    Path(f'www/{k}.{"txt" if k == 1 else "html"}').write_bytes(
        hashlib.shake_256(str(seed).encode())
        .digest(k * 1024)
        .translate(bytes(65 + i % 26 for i in range(256)))
    )


@contextlib.contextmanager
def server(port, *args):
    p = sp.Popen(
        pin(int(port == b)) + [
            binary,
            "--port",
            str(port),
            "--root",
            os.path.abspath("www"),
            "--access-log",
            "off",
            *args,
        ],
        stdout=sp.DEVNULL,
    )
    try:
        time.sleep(0.15)
        assert p.poll() is None
        yield p
    finally:
        p.terminate()
        try:
            p.wait(1)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()


def fetch(conn, path, enc="identity"):
    conn.request("GET", path, headers={"Accept-Encoding": enc})
    r = conn.getresponse()
    assert r.status == 200 and r.getheader("Content-Encoding", "identity") == enc, (
        path,
        r.status,
        str(r.headers),
    )
    if enc != "identity":
        assert r.chunked == (path == "/5120.html"), r.headers
    return len(r.read())


def probe(k, e):
    x, y = [h.HTTPConnection(host, a, timeout=10) for _ in range(2)]
    path = f"/{k}.html"
    fetch(x, path, e)
    fetch(y, "/healthz")
    end = threading.Event()
    latencies = []

    def loop():
        while not end.is_set():
            z = time.perf_counter()
            fetch(y, "/healthz")
            latencies.append(1000 * (time.perf_counter() - z))

    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(loop)
        try:
            n = 0
            z = time.monotonic()
            while time.monotonic() - z < 1.5:
                fetch(x, path, e)
                n += 1
        finally:
            end.set()
        task.result()
    x.close()
    y.close()
    print(
        json.dumps(
            [
                e,
                k,
                n,
                len(latencies),
                max(latencies),
                sorted(latencies)[math.ceil(0.99 * len(latencies)) - 1],
            ]
        ),
        flush=True,
    )


if "split" in sys.argv:
    with server(b) as back, server(a, "--upstream", host + ":" + str(b)) as front:
        sp.run(pin(2) + ["node", js, "split", str(front.pid), str(back.pid)],
               check=True, timeout=120)
if "web" in sys.argv:
    with server(b), server(a, "--upstream", host + ":" + str(b)):
        sp.run(pin(2) + ["node", js, "h1", "h2", "direct", "proxy"],
               check=True, timeout=120)
if "zip" in sys.argv:
    with server(a):
        for k in (256, 5120):
            for e in ("gzip", "br", "zstd"):
                for i in range(3):
                    probe(k, e)
if "rss" in sys.argv:
    tls_cert = os.getenv("BENCH_TLS_CERT", "cert")
    tls_key = os.getenv("BENCH_TLS_KEY", "key")
    san = (f"IP:{host}" if all(part.isdecimal() for part in host.split("."))
           else f"DNS:{host}")
    sp.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", tls_key, "-out", tls_cert, "-subj", "/CN=localhost",
         "-days", "1", "-addext",
         f"subjectAltName={san},DNS:localhost"],
        stderr=sp.DEVNULL,
        check=True,
    )
    if insecure:
        # Explicit opt-in only: skip verification of the throwaway
        # self-signed certificate generated above.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = ssl.create_default_context(cafile=tls_cert)
    ctx.set_alpn_protocols(["http/1.1"])
    for i in range(3):
        with server(t, "--tls-cert", tls_cert, "--tls-key", tls_key) as p:

            def rss():
                return int(
                    Path(f"/proc/{p.pid}/smaps_rollup")
                    .read_text()
                    .split("Rss:")[1]
                    .split()[0]
                )

            before = rss()
            cs = []
            for j in range(200):
                c = h.HTTPSConnection(host, t, context=ctx, timeout=5)
                fetch(c, "/healthz")
                cs.append(c)
            time.sleep(0.4)
            after = rss()
            for c in cs:
                s = c.sock
                assert s and s.version() == "TLSv1.3"
                fetch(c, "/healthz")
                assert c.sock is s
                c.close()
            print([before, after, (after - before) / 200], flush=True)

os.chdir(js.parent.parent)
tmp.cleanup()
