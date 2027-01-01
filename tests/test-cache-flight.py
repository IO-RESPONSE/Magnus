"""RT-197. Count actual origin calls and final cache outcomes."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import http.server
import socket
import os
import signal
import tempfile
import threading
import time
from collections import Counter

hits = Counter()

lock = threading.Lock()


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        with lock:
            hits[self.path] += 1
            first = hits[self.path] == 1
        time.sleep(.15)
        validated = self.headers.get("If-None-Match") == '"v1"'
        unchanged = validated and self.path in ("/stale", "/single")
        data = b"new" if validated and not unchanged else b"old"
        self.send_response(304 if unchanged else 200)
        stale = first and self.path != "/cold"
        if self.path == "/private":
            self.send_header("Cache-Control", "no-store")
        else:
            self.send_header("Cache-Control", "public, max-age=" + ("0" if stale else "60"))
        self.send_header("ETag", '"v1"' if data == b"old" else '"v2"')
        if not unchanged:
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not unchanged:
            self.wfile.write(data)


def metrics():
    with socket.socket(socket.AF_UNIX) as unix:
        unix.settimeout(5)
        unix.connect(admin)
        client = http.client.HTTPConnection("localhost")
        client.sock = unix
        try:
            client.request("GET", "/metrics")
            res = client.getresponse()
            assert res.status == 200
            values = dict(line.split() for line in res.read().decode().splitlines()
                          if line.startswith("magnus_cache_") and "{" not in line)
            return tuple(int(values["magnus_cache_" + k + "_total"])
                         for k in ("hits", "misses", "revalidated"))
        finally:
            client.close()


def check(path, count, expected, body=b"old"):
    gate = threading.Barrier(count, timeout=5)

    def fetch(_):
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=6)
        try:
            gate.wait()
            client.request("GET", path)
            res = client.getresponse()
            assert res.status == 200 and res.read() == body
        finally:
            client.close()

    before = metrics()
    calls = hits[path]
    with ThreadPoolExecutor(count) as pool:
        list(pool.map(fetch, range(count)))
    delta = tuple(a - b for a, b in zip(metrics(), before))
    observed = (hits[path] - calls, *delta)
    print(path, count, observed, flush=True)
    assert observed == expected, (observed, expected)


http.server.ThreadingHTTPServer.request_queue_size = 64
with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    admin = tmp + "/admin.sock"
    args = ["build/magnus", "--admin-socket", admin, "--port", str(port), "--upstream",
            "127.0.0.1:%d" % server.server_port, "--route",
            "path_prefix=/; action=proxy; cache=on"]
    gateway = os.posix_spawn(args[0], args, os.environ)
    try:
        for attempt in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 2).close()
                break
            except ConnectionRefusedError:
                time.sleep(.03)
        check("/single", 1, (1, 0, 1, 0))
        check("/single", 1, (1, 1, 0, 1))
        check("/replace", 1, (1, 0, 1, 0))
        check("/replace", 1, (1, 0, 1, 0), b"new")
        check("/stale", 1, (1, 0, 1, 0))
        check("/stale", 20, (1, 20, 0, 1))
        check("/cold", 20, (1, 19, 1, 0))
        check("/private", 8, (8, 0, 8, 0))
    finally:
        try:
            os.kill(gateway, signal.SIGTERM)
        finally:
            os.waitpid(gateway, 0)
        server.shutdown()
