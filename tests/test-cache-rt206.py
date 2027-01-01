"""RFC 9111 proxy cache regression tests."""
import http.client
import http.server
import socket
import os
import signal
import subprocess
import tempfile
import threading
import time
from collections import Counter

hits = Counter()


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.send_response(500 if self.path == "/fail" else 201)
        if self.path == "/foreign":
            self.send_header("Location", "//example.invalid/a")
            self.send_header("Content-Location", "https://" + self.headers["Host"] + "/b")
            self.end_headers()
            return
        self.send_header("Location", "/a")
        self.send_header("Content-Location", "http://" + self.headers["Host"] + "/b")
        self.end_headers()

    def do_GET(self):
        if self.headers.get("User-Agent") == "magnus-health-check/1":
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        hits[self.path] += 1
        conditional = self.headers.get("If-None-Match") == '"v1"'
        self.send_response(304 if conditional else 200)
        self.send_header("ETag", '"v1"')
        self.send_header("Cache-Control", {"/nc": "no-cache",
                         "/both": "max-age=300, no-cache"}.get(self.path, "max-age=300"))
        self.send_header("Content-Length", "1")
        self.end_headers()
        if not conditional:
            self.wfile.write(b"x")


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

        def call(path, cc="", method="GET"):
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                client.request(method, path, headers={"Cache-Control": cc} if cc else {})
                res = client.getresponse()
                if res.status == 200:
                    assert res.read() == b"x"
                else:
                    res.read()
                return res.status, res.getheader("X-Cache")
            finally:
                client.close()

        for path in ("/nc", "/both", "/a", "/b"):
            assert call(path)[0] == 200
        results = [call("/nc"), call("/both"), call("/missing", "Only-If-Cached"),
                   call("/both", "only-if-cached"), call("/a", "only-if-cached"),
                   call("/fail", method="POST"), call("/b"),
                   call("/write", method="POST"), call("/a"), call("/b")]
        extra = [call("/foreign", method="POST"), call("/a"), call("/b"),
                 call("/a", "no-cache, only-if-cached"),
                 call("/quoted", 'ext="x,only-if-cached,y"')]
        h2 = subprocess.check_output([
            "curl", "--http2-prior-knowledge", "--noproxy", "*", "-sS",
            "-o", os.devnull, "-w", "%{http_code}", "-H", "Cache-Control: only-if-cached",
            f"http://127.0.0.1:{port}/h2-missing"], timeout=5)
        print(results, extra, h2, hits)
        assert results == [(200, "REVALIDATED")] * 2 + [(504, None)] * 2 + [
            (200, "HIT"), (500, None), (200, "HIT"), (201, None),
            (200, None), (200, None)]
        assert extra == [(201, None), (200, "HIT"), (200, "HIT"), (504, None), (200, None)]
        assert h2 == b"504"
        assert hits == Counter({"/nc": 2, "/both": 2, "/a": 2, "/b": 2, "/quoted": 1})
    finally:
        try:
            os.kill(gateway, signal.SIGTERM)
        finally:
            os.waitpid(gateway, 0)
        server.shutdown()
