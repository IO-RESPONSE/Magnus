"""RT-164. Exercise real wire bodies and count origin requests."""
from contextlib import closing
import gzip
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
body = b"gateway test " * 159 + b"done"
fields = {"/ae": ["Accept-Encoding"], "/star": ["*"],
          "/dup": ["accept-encoding", "Accept-Encoding"],
          "/other": ["Accept-Language, accept-language", "Accept-Encoding"],
          "/encoded": ["Accept-Encoding"]}


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        hits[self.path] += 1
        if self.path in ("/validate", "/reset") and self.headers.get("If-None-Match") == '"v1"':
            self.send_response(304)
            if self.path == "/validate":
                self.send_header("Age", "3")
            self.send_header("Cache-Control", "max-age=60")
            self.end_headers()
            return
        data = gzip.compress(body) if self.path == "/encoded" else body
        self.send_response(500 if "Accept-Encoding" in self.headers else 200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        if self.path in ("/validate", "/reset"):
            self.send_header("ETag", '"v1"')
            self.send_header("Age", "17")
            self.send_header("Cache-Control", "max-age=0")
        else:
            self.send_header("Cache-Control", "max-age=60")
        if self.path.startswith("/tag") or self.path == "/encoded":
            self.send_header("eTaG", 'W/"v1"' if self.path == "/tagweak" else '"v1"')
        if self.path == "/ae":
            self.send_header("aGe", "7")
        if self.path == "/encoded":
            self.send_header("Content-Encoding", "gzip")
        if self.path == "/duplicate":
            self.send_header("Age", "11, 99")
            self.send_header("AGE", "42")
        if self.path == "/invalid":
            self.send_header("Age", "15x")
        for value in fields.get(self.path, []):
            self.send_header("Vary", value)
        self.end_headers()
        self.wfile.write(data)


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
        for method, code in [("GET", 200), ("POST", 405)]:
            client = http.client.HTTPConnection("localhost", timeout=5)
            with socket.socket(socket.AF_UNIX) as unix:
                unix.settimeout(5)
                unix.connect(admin)
                client.sock = unix
                client.request(method, "/metrics")
                res = client.getresponse()
                res.read()
                assert res.status == code
                assert res.headers.get_all("Allow", []) == (["GET, HEAD"] if code == 405 else [])
                client.close()
        for path, method, allow in [
                ("/healthz", "POST", "GET, HEAD"),
                ("/healthz", "L" * 32, "GET, HEAD"),
                ("/plain", "TRACE", "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS")]:
            for protocol in ("--http1.1", "--http2-prior-knowledge"):
                response = subprocess.check_output([
                    "curl", protocol, "--noproxy", "*", "-si", "-X", method,
                    f"http://127.0.0.1:{port}{path}"], timeout=5).lower()
                assert b" 405" in response.splitlines()[0], response
                assert response.splitlines().count(b"allow: " + allow.lower().encode()) == 1, response
        for path, base in [("/validate", 3), ("/reset", 0),
                           ("/duplicate", 11), ("/invalid", 0)]:
            validate = path in ("/validate", "/reset")
            statuses = [None, "REVALIDATED", "HIT"] if validate else [None, "HIT"]
            start = time.monotonic()
            for expected in statuses:
                client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                client.request("GET", path)
                res = client.getresponse()
                assert res.status == 200 and res.read() == body
                client.close()
                assert res.getheader("X-Cache") == expected, res.headers
                if expected:
                    ages = res.headers.get_all("Age", [])
                    assert len(ages) == 1
                    assert base <= int(ages[0]) <= base + int(time.monotonic() - start + .002)
                elif validate:
                    assert res.headers.get_all("Age") == ["17"]
            assert hits[path] == (2 if validate else 1)
        # RT-204. Warm identity, vary coding on HIT, then check the stored tag.
        for path in ("/tag", "/tagweak", "/tagmiss"):
            for index, ae in enumerate(("gzip" if path == "/tagmiss" else "identity",
                                        "gzip", "br", "zstd", "identity")):
                with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                    client.request("GET", path, headers={"Accept-Encoding": ae})
                    res = client.getresponse()
                    data = res.read()
                    assert res.status == 200 and data
                    assert res.getheader("Content-Encoding", "identity") == ae
                    assert res.getheader("X-Cache") == ("HIT" if index else None)
                    tags = res.headers.get_all("ETag", [])
                    expected = ['W/"v1"'] if path == "/tagweak" else (
                        ['"v1"'] if ae == "identity" else [])
                    print("RT-204", path, index, ae, tags)
                    assert tags == expected
            assert hits[path] == 1
        for ae in ("br", "identity"):
            wire = subprocess.check_output([
                "curl", "--http2-prior-knowledge", "--noproxy", "*", "-fsSi",
                "-H", "Accept-Encoding: " + ae, f"http://127.0.0.1:{port}/tag"
            ], timeout=10)
            head = wire.split(b"\r\n\r\n", 1)[0].lower()
            assert head.startswith(b"http/2 200") and b"x-cache: hit" in head
            assert (b"content-encoding: br" in head) == (ae == "br")
            assert (b"etag:" in head) == (ae == "identity")
        for path in ["/plain", *fields]:
            start = time.monotonic()
            for index, ae in enumerate(["gzip", "gzip", "identity", "gzip"]):
                client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                client.request("GET", path, headers={"Accept-Encoding": ae})
                res = client.getresponse()
                data = res.read()
                client.close()
                vary = res.headers.get_all("Vary", [])
                coding = res.getheader("Content-Encoding", "identity")
                hit = res.getheader("X-Cache") == "HIT"
                ages = res.headers.get_all("Age", [])
                if path == "/ae":
                    assert len(ages) == 1
                    assert (8 if index else 7) <= int(ages[0]) <= 7 + int(time.monotonic() - start + .002)
                    if index == 0:
                        ae_start = start
                        time.sleep(1.1)
                else:
                    assert len(ages) == int(hit)
                    if hit:
                        assert 0 <= int(ages[0]) <= int(time.monotonic() - start + .002)
                print(path, ae, hits[path], hit, coding, len(data), vary)
                assert res.status == 200
                cacheable = path in ("/plain", "/ae", "/dup")
                assert hit == (cacheable and index > 0)
                assert hits[path] == (1 if cacheable else index + 1)
                if path == "/encoded":
                    assert res.headers.get_all("ETag") == ['"v1"']
                assert coding == ("gzip" if path == "/encoded" else ae)
                expected = {"/star": "*", "/other": "Accept-Language, Accept-Encoding"}
                assert vary == [expected.get(path, "Accept-Encoding")]
                assert int(res.getheader("Content-Length")) == len(data)
                assert (gzip.decompress(data) if coding == "gzip" else data) == body
        # H2 reads the same stored identity after H1 and negotiates again.
        for ae in ("gzip", "gzip;q=0"):
            result = subprocess.run([
                "curl", "--http2-prior-knowledge", "--noproxy", "*", "-fsS",
                "-i", "-H", "Accept-Encoding: " + ae,
                f"http://127.0.0.1:{port}/ae"
            ], timeout=10, check=True, capture_output=True)
            headers, data = result.stdout.split(b"\r\n\r\n", 1)
            headers = headers.lower()
            assert headers.startswith(b"http/2 200") and b"x-cache: hit" in headers
            ages = [line[5:] for line in headers.splitlines() if line.startswith(b"age: ")]
            assert len(ages) == 1 and 8 <= int(ages[0]) <= 7 + int(time.monotonic() - ae_start + .002)
            assert headers.count(b"vary: accept-encoding") == 1
            assert (b"content-encoding: gzip" in headers) == (ae == "gzip")
            assert (gzip.decompress(data) if ae == "gzip" else data) == body
            assert hits["/ae"] == 1
    finally:
        try:
            os.kill(gateway, signal.SIGTERM)
        finally:
            os.waitpid(gateway, 0)
        server.shutdown()
