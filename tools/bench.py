"""Run python3 tools/bench.py [web zip rss] after building the copy.
JSON lines, three per case in order.
web: protocol, KiB, concurrency, req/s, mean ms, p99 ms, count
zip: encoding, KiB, compressed responses, probes, maximum probe ms, p99 probe ms
rss: baseline KiB, idle KiB, delta KiB per connection
"""

import os
import subprocess as sp
import random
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

if not __debug__ or set(sys.argv[1:]) - {"web", "zip", "rss"}:
    sys.exit("Run without -O and select web, zip or rss")
if len(sys.argv) == 1:
    sys.argv.extend(["web", "zip", "rss"])
js = Path(__file__).resolve().with_suffix(".js")
binary = os.path.abspath(os.getenv("BENCH_BINARY", "build/magnus"))
tmp = tempfile.TemporaryDirectory(dir=Path.cwd())
os.chdir(tmp.name)
host = "127.0.0.1"
a, b, t = 52231, 52232, 52233
os.mkdir("www")
for k in [1, 256, 5120]:
    Path(f'www/{k}.{"txt" if k == 1 else "html"}').write_bytes(
        random.Random(2231)
        .randbytes(k * 1024)
        .translate(bytes(65 + i % 26 for i in range(256)))
    )


@contextlib.contextmanager
def server(port, *args):
    p = sp.Popen(
        [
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


if "web" in sys.argv:
    with server(b), server(a, "--upstream", host + ":" + str(b)):
        sp.run(["node", js, "h1", "h2", "direct", "proxy"], check=True, timeout=120)
if "zip" in sys.argv:
    with server(a):
        for k in (256, 5120):
            for e in ("gzip", "br", "zstd"):
                for i in range(3):
                    probe(k, e)
if "rss" in sys.argv:
    sp.run(
        "openssl req -x509 -newkey rsa:2048 -nodes -keyout key -out cert -subj /CN=localhost -days 1".split(),
        stderr=sp.DEVNULL,
        check=True,
    )
    ctx = ssl._create_unverified_context()
    ctx.set_alpn_protocols(["http/1.1"])
    for i in range(3):
        with server(t, "--tls-cert", "cert", "--tls-key", "key") as p:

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
