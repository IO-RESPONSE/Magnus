"""RT-185: cache hit/miss accounting on revalidation and RFC 5861 stale-if-error."""
import http.client
import http.server
import ipaddress
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import time


class ReusableHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def get_metrics(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", "/metrics")
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        assert resp.status == 200, resp.status
    finally:
        conn.close()
    out = {}
    for line in body.splitlines():
        if line.startswith("magnus_cache_"):
            k, v = line.split()
            out[k] = int(v)
    return out


def h1_get(port, path, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        hdrs = {"Host": host} if host else {}
        conn.request("GET", path, headers=hdrs)
        resp = conn.getresponse()
        body = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, body
    finally:
        conn.close()


def h2c_get(port, path):
    proc = subprocess.run(
        [
            "curl",
            "--http2-prior-knowledge",
            "--silent",
            "--show-error",
            "-i",
            f"http://127.0.0.1:{port}{path}",
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    raw = proc.stdout
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


def wait_ready(port):
    for _ in range(100):
        try:
            st, _, _ = h1_get(port, "/healthz")
            if st == 200:
                return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"magnus did not become ready on port {port}")


def make_origin_handler(state):
    class Origin(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):
            path = self.path
            self.close_connection = True
            if path == "/":
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                return
            mode = state["modes"].get(path, state["default_mode"])
            state["requests"].append((path, self.headers.get("If-None-Match"), mode))

            if mode == "populate":
                cfg = state["populate"][path]
                body = cfg["body"]
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Cache-Control", cfg["cc"])
                if cfg.get("etag"):
                    self.send_header("ETag", cfg["etag"])
                if cfg.get("lm"):
                    self.send_header("Last-Modified", cfg["lm"])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif mode == "200-v2":
                body = b"ORIGIN-V2"
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Cache-Control", "public, max-age=60")
                self.send_header("ETag", '"v2"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif mode == "304":
                cc = state.get("reval_cc", "public, max-age=1")
                self.send_response(304)
                self.send_header("Connection", "close")
                self.send_header("Cache-Control", cc)
                self.send_header("ETag", '"v1"')
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif mode in ("500", "502", "503", "504", "404"):
                code = int(mode)
                body = f"ORIGIN-{code}".encode("ascii")
                self.send_response(code)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(500)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", "0")
                self.end_headers()

    return Origin


def start_origin(port, state):
    srv = ReusableHTTPServer(("127.0.0.1", port), make_origin_handler(state))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def stop_origin(srv):
    srv.shutdown()
    srv.server_close()


def test_h1_and_h2():
    origin_port = get_free_port()
    proxy_port = get_free_port()

    state = {
        "default_mode": "populate",
        "modes": {},
        "requests": [],
        "reval_cc": "public, max-age=1",
        "populate": {
            "/cache/reval": {
                "cc": "public, max-age=1",
                "etag": '"v1"',
                "lm": "Wed, 30 Dec 2026 21:00:00 GMT",
                "body": b"ORIGIN-V1",
            },
            "/cache/sie": {
                "cc": "public, max-age=1, stale-if-error=15",
                "etag": '"v1"',
                "lm": "Wed, 30 Dec 2026 21:00:00 GMT",
                "body": b"SIE-BODY",
            },
            "/cache/sie-noval": {
                "cc": "public, max-age=1, stale-if-error=15",
                "body": b"SIE-NOVAL",
            },
            "/cache/short-sie": {
                "cc": "public, max-age=1, stale-if-error=1",
                "body": b"SHORT-SIE",
            },
            "/cache/must-reval": {
                "cc": "public, max-age=1, must-revalidate, stale-if-error=15",
                "etag": '"mr"',
                "body": b"MUST-REVAL",
            },
            "/cache/proxy-reval": {
                "cc": "public, max-age=1, proxy-revalidate, stale-if-error=15",
                "etag": '"pr"',
                "body": b"PROXY-REVAL",
            },
            "/cache/no-cache": {
                "cc": "public, max-age=1, no-cache, stale-if-error=15",
                "etag": '"nc"',
                "body": b"NO-CACHE",
            },
            "/cache/h2-reval": {
                "cc": "public, max-age=1",
                "etag": '"v1"',
                "body": b"H2-REVAL",
            },
            "/cache/h2-sie": {
                "cc": "public, max-age=1, stale-if-error=15",
                "body": b"H2-SIE",
            },
        },
    }

    origin = start_origin(origin_port, state)
    with tempfile.TemporaryDirectory() as tmp:
        conf = pathlib.Path(tmp) / "magnus.conf"
        conf.write_text(
            f"port = {proxy_port}\n"
            f"root = {tmp}\n"
            f"upstream = 127.0.0.1:{origin_port}\n"
            f"health_check_interval_seconds = 3600\n"
            f"route = path_prefix=/cache/; action=proxy; cache=on\n"
        )
        srv = subprocess.Popen(
            ["build/magnus", "--config", str(conf)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            wait_ready(proxy_port)

            # Populate all entries at once so one 1.25s sleep expires them together.
            for p in state["populate"]:
                st, hdrs, body = h1_get(proxy_port, p)
                assert st == 200, (p, st)
                assert body == state["populate"][p]["body"], (p, body)
                assert "x-cache" not in hdrs, (p, hdrs)

            m = get_metrics(proxy_port)
            assert m["magnus_cache_hits_total"] == 0, m
            assert m["magnus_cache_misses_total"] == len(state["populate"]), m
            assert m["magnus_cache_revalidated_total"] == 0, m
            assert m["magnus_cache_entries"] == len(state["populate"]), m

            # Fresh HIT on /cache/reval -> hits +1.
            st, hdrs, body = h1_get(proxy_port, "/cache/reval")
            assert st == 200 and hdrs.get("x-cache") == "HIT" and body == b"ORIGIN-V1"
            m = get_metrics(proxy_port)
            assert m["magnus_cache_hits_total"] == 1, m

            # Wait for max-age=1 to expire and 1 Hz sweep to run.
            time.sleep(1.3)

            # Validator-less entries WITH stale-if-error must survive sweep!
            m = get_metrics(proxy_port)
            assert m["magnus_cache_entries"] == len(state["populate"]), m

            # --- Group A: H1 revalidation WITHOUT stale-if-error ---
            # 1) Upstream 503 -> returns 503, hits MUST NOT increment, misses +1.
            hits_before = m["magnus_cache_hits_total"]
            misses_before = m["magnus_cache_misses_total"]
            state["modes"]["/cache/reval"] = "503"
            st, hdrs, body = h1_get(proxy_port, "/cache/reval")
            assert st == 503 and body == b"ORIGIN-503" and "x-cache" not in hdrs
            m = get_metrics(proxy_port)
            assert m["magnus_cache_hits_total"] == hits_before, m
            assert m["magnus_cache_misses_total"] == misses_before + 1, m

            # 2) Upstream 304 -> returns 200 REVALIDATED, hits +1 ONLY (not +2), revalidated +1.
            state["modes"]["/cache/reval"] = "304"
            st, hdrs, body = h1_get(proxy_port, "/cache/reval")
            assert st == 200 and hdrs.get("x-cache") == "REVALIDATED" and body == b"ORIGIN-V1"
            m = get_metrics(proxy_port)
            assert m["magnus_cache_hits_total"] == hits_before + 1, m
            assert m["magnus_cache_misses_total"] == misses_before + 1, m
            assert m["magnus_cache_revalidated_total"] == 1, m

            # --- Group B: H1 stale-if-error (with and without validator) ---
            # 500, 502, 503, 504 all serve STALE + increment hits +1.
            for code in ("500", "502", "503", "504"):
                m0 = get_metrics(proxy_port)
                state["modes"]["/cache/sie"] = code
                st, hdrs, body = h1_get(proxy_port, "/cache/sie")
                assert st == 200, (code, st, hdrs, body)
                assert hdrs.get("x-cache") == "STALE", (code, hdrs)
                assert int(hdrs.get("age", "0")) >= 1, (code, hdrs)
                assert body == b"SIE-BODY", (code, body)
                m1 = get_metrics(proxy_port)
                assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"] + 1, (code, m0, m1)
                assert m1["magnus_cache_misses_total"] == m0["magnus_cache_misses_total"], (code, m0, m1)

            # Validator-less /cache/sie-noval serves STALE on 503.
            m0 = get_metrics(proxy_port)
            state["modes"]["/cache/sie-noval"] = "503"
            st, hdrs, body = h1_get(proxy_port, "/cache/sie-noval")
            assert st == 200 and hdrs.get("x-cache") == "STALE" and body == b"SIE-NOVAL"
            m1 = get_metrics(proxy_port)
            assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"] + 1, m1
            assert m1["magnus_cache_misses_total"] == m0["magnus_cache_misses_total"], m1

            # 404 is NOT an RFC 5861 error -> must forward 404, hits unchanged, misses +1.
            m0 = get_metrics(proxy_port)
            state["modes"]["/cache/sie"] = "404"
            st, hdrs, body = h1_get(proxy_port, "/cache/sie")
            assert st == 404 and body == b"ORIGIN-404" and "x-cache" not in hdrs
            m1 = get_metrics(proxy_port)
            assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"], m1
            assert m1["magnus_cache_misses_total"] == m0["magnus_cache_misses_total"] + 1, m1

            # 304 on /cache/sie -> REVALIDATED, hits +1 only, revalidated +1.
            m0 = get_metrics(proxy_port)
            state["reval_cc"] = "public, max-age=1, stale-if-error=15"
            state["modes"]["/cache/sie"] = "304"
            st, hdrs, body = h1_get(proxy_port, "/cache/sie")
            assert st == 200 and hdrs.get("x-cache") == "REVALIDATED" and body == b"SIE-BODY"
            m1 = get_metrics(proxy_port)
            assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"] + 1, m1
            assert m1["magnus_cache_revalidated_total"] == m0["magnus_cache_revalidated_total"] + 1, m1

            # --- Group C: must-revalidate / proxy-revalidate / no-cache fail closed ---
            for p in ("/cache/must-reval", "/cache/proxy-reval", "/cache/no-cache"):
                m0 = get_metrics(proxy_port)
                state["modes"][p] = "503"
                st, hdrs, body = h1_get(proxy_port, p)
                assert st == 503 and body == b"ORIGIN-503" and "x-cache" not in hdrs, (p, st, hdrs)
                m1 = get_metrics(proxy_port)
                assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"], (p, m0, m1)
                assert m1["magnus_cache_misses_total"] == m0["magnus_cache_misses_total"] + 1, (p, m0, m1)

            # --- Group D: HTTP/2 (h2c) revalidation + stale-if-error ---
            m0 = get_metrics(proxy_port)
            state["modes"]["/cache/h2-reval"] = "503"
            st, hdrs, body = h2c_get(proxy_port, "/cache/h2-reval")
            assert st == 503 and body == b"ORIGIN-503" and "x-cache" not in hdrs, (st, hdrs)
            m1 = get_metrics(proxy_port)
            assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"], (m0, m1)
            assert m1["magnus_cache_misses_total"] == m0["magnus_cache_misses_total"] + 1, (m0, m1)

            state["modes"]["/cache/h2-reval"] = "304"
            st, hdrs, body = h2c_get(proxy_port, "/cache/h2-reval")
            assert st == 200 and hdrs.get("x-cache") == "REVALIDATED" and body == b"H2-REVAL"
            m2 = get_metrics(proxy_port)
            assert m2["magnus_cache_hits_total"] == m1["magnus_cache_hits_total"] + 1, (m1, m2)
            assert m2["magnus_cache_revalidated_total"] == m1["magnus_cache_revalidated_total"] + 1, (m1, m2)

            state["modes"]["/cache/h2-sie"] = "503"
            st, hdrs, body = h2c_get(proxy_port, "/cache/h2-sie")
            assert st == 200 and hdrs.get("x-cache") == "STALE" and body == b"H2-SIE", (st, hdrs, body)
            m3 = get_metrics(proxy_port)
            assert m3["magnus_cache_hits_total"] == m2["magnus_cache_hits_total"] + 1, (m2, m3)

            # Wait another 1.1s so /cache/reval (revalidated max-age=1), /cache/sie (revalidated max-age=1),
            # and /cache/short-sie (max-age=1 + stale-if-error=1 = 2s total) are all past expiry.
            time.sleep(1.15)

            # /cache/short-sie stale-if-error window has elapsed -> 503 forwarded, hits unchanged.
            m0 = get_metrics(proxy_port)
            state["modes"]["/cache/short-sie"] = "503"
            st, hdrs, body = h1_get(proxy_port, "/cache/short-sie")
            assert st == 503 and body == b"ORIGIN-503" and "x-cache" not in hdrs
            m1 = get_metrics(proxy_port)
            assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"], (m0, m1)
            assert m1["magnus_cache_misses_total"] == m0["magnus_cache_misses_total"] + 1, (m0, m1)

            # Revalidation superseded by 200 -> hits unchanged, misses +1, new body cached.
            m0 = get_metrics(proxy_port)
            state["modes"]["/cache/reval"] = "200-v2"
            st, hdrs, body = h1_get(proxy_port, "/cache/reval")
            assert st == 200 and body == b"ORIGIN-V2" and "x-cache" not in hdrs
            m1 = get_metrics(proxy_port)
            assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"], (m0, m1)
            assert m1["magnus_cache_misses_total"] == m0["magnus_cache_misses_total"] + 1, (m0, m1)

            # --- Group E: Backend DOWN (ECONNREFUSED + circuit-breaker fallback) ---
            stop_origin(origin)
            origin = None

            # 1) /cache/must-reval (stale, no stale-if-error allowed) -> 502, hits unchanged, misses +1.
            m0 = get_metrics(proxy_port)
            st, hdrs, body = h1_get(proxy_port, "/cache/must-reval")
            assert st == 502 and "x-cache" not in hdrs, (st, hdrs, body)
            m1 = get_metrics(proxy_port)
            assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"], (m0, m1)
            assert m1["magnus_cache_misses_total"] == m0["magnus_cache_misses_total"] + 1, (m0, m1)

            # 2) /cache/sie (validator + stale-if-error) & /cache/sie-noval (no validator) -> 200 STALE!
            for p, expected_body in (("/cache/sie", b"SIE-BODY"), ("/cache/sie-noval", b"SIE-NOVAL")):
                m0 = get_metrics(proxy_port)
                st, hdrs, body = h1_get(proxy_port, p)
                assert st == 200 and hdrs.get("x-cache") == "STALE" and body == expected_body, (p, st, hdrs, body)
                m1 = get_metrics(proxy_port)
                assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"] + 1, (p, m0, m1)
                assert m1["magnus_cache_misses_total"] == m0["magnus_cache_misses_total"], (p, m0, m1)

            # 3) HTTP/2 /cache/h2-sie with backend DOWN -> 200 STALE!
            m0 = get_metrics(proxy_port)
            st, hdrs, body = h2c_get(proxy_port, "/cache/h2-sie")
            assert st == 200 and hdrs.get("x-cache") == "STALE" and body == b"H2-SIE", (st, hdrs, body)
            m1 = get_metrics(proxy_port)
            assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"] + 1, (m0, m1)
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait(timeout=5)
            if origin is not None:
                stop_origin(origin)


def test_h3():
    quic_client = pathlib.Path("build/quic-handshake-check")
    if os.environ.get("HTTP3", "on") == "off" or not quic_client.exists():
        print("SKIP RT-185 H3 subtest (HTTP3=off)")
        return

    origin_port = get_free_port()
    tls_port = get_free_port()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        udp_port = s.getsockname()[1]

    state = {
        "default_mode": "populate",
        "modes": {},
        "requests": [],
        "reval_cc": "public, max-age=1",
        "populate": {
            "/cache/h3-reval": {
                "cc": "public, max-age=1",
                "etag": '"v1"',
                "body": b"H3-REVAL",
            },
            "/cache/h3-sie": {
                "cc": "public, max-age=1, stale-if-error=15",
                "etag": '"v1"',
                "body": b"H3-SIE",
            },
        },
    }

    def h3_get(path):
        env = dict(os.environ)
        env["QUIC_INSECURE"] = "1"
        proc = subprocess.run(
            [str(quic_client), "127.0.0.1", str(udp_port), path],
            check=True,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        text = proc.stdout.decode("latin1")
        headers = {}
        lines = text.splitlines()
        body = lines[-1] if lines else ""
        status = 0
        for line in lines[:-1]:
            if line.startswith("status: "):
                status = int(line.split(": ", 1)[1])
            elif ": " in line:
                k, v = line.split(": ", 1)
                headers[k.lower()] = v
        return status, headers, body

    def h3_metrics():
        proc = subprocess.run(
            ["curl", "-k", "--silent", f"https://127.0.0.1:{tls_port}/metrics"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        out = {}
        for line in proc.stdout.decode("utf-8").splitlines():
            if line.startswith("magnus_cache_"):
                k, v = line.split()
                out[k] = int(v)
        return out

    origin = start_origin(origin_port, state)
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost",
                "-keyout", str(key), "-out", str(cert),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        conf = root / "magnus.conf"
        conf.write_text(
            f"port = {tls_port}\n"
            f"quic_listen = {udp_port}\n"
            f"tls_cert = {cert}\n"
            f"tls_key = {key}\n"
            f"root = {tmp}\n"
            f"upstream = 127.0.0.1:{origin_port}\n"
            f"health_check_interval_seconds = 3600\n"
            f"route = path_prefix=/cache/; action=proxy; cache=on\n"
        )
        srv = subprocess.Popen(
            ["build/magnus", "--config", str(conf)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            for _ in range(100):
                if srv.poll() is not None:
                    raise RuntimeError(
                        f"magnus exited during H3 startup: {srv.stderr.read().decode()}"
                    )
                try:
                    m = h3_metrics()
                    if "magnus_cache_hits_total" in m:
                        break
                except Exception:
                    time.sleep(0.05)

            st, hdrs, body = h3_get("/cache/h3-reval")
            assert st == 200 and body == "H3-REVAL" and "x-cache" not in hdrs
            st, hdrs, body = h3_get("/cache/h3-sie")
            assert st == 200 and body == "H3-SIE" and "x-cache" not in hdrs
            time.sleep(1.3)

            # Expired + 503 without stale-if-error -> 503, hits unchanged, misses +1.
            m0 = h3_metrics()
            state["modes"]["/cache/h3-reval"] = "503"
            st, hdrs, body = h3_get("/cache/h3-reval")
            assert st == 503 and "x-cache" not in hdrs, (st, hdrs, body)
            m1 = h3_metrics()
            assert m1["magnus_cache_hits_total"] == m0["magnus_cache_hits_total"], (m0, m1)
            assert m1["magnus_cache_misses_total"] == m0["magnus_cache_misses_total"] + 1, (m0, m1)

            # Expired + 304 -> REVALIDATED, hits +1 only (not +2), revalidated +1.
            state["modes"]["/cache/h3-reval"] = "304"
            st, hdrs, body = h3_get("/cache/h3-reval")
            assert st == 200 and hdrs.get("x-cache") == "REVALIDATED" and body == "H3-REVAL", (st, hdrs, body)
            m2 = h3_metrics()
            assert m2["magnus_cache_hits_total"] == m1["magnus_cache_hits_total"] + 1, (m1, m2)
            assert m2["magnus_cache_revalidated_total"] == m1["magnus_cache_revalidated_total"] + 1, (m1, m2)

            # Expired + 503 WITH stale-if-error -> 200 STALE, hits +1.
            state["modes"]["/cache/h3-sie"] = "503"
            st, hdrs, body = h3_get("/cache/h3-sie")
            assert st == 200 and hdrs.get("x-cache") == "STALE" and body == "H3-SIE", (st, hdrs, body)
            m3 = h3_metrics()
            assert m3["magnus_cache_hits_total"] == m2["magnus_cache_hits_total"] + 1, (m2, m3)

            # Backend DOWN WITH stale-if-error -> 200 STALE, hits +1.
            stop_origin(origin)
            origin = None
            st, hdrs, body = h3_get("/cache/h3-sie")
            assert st == 200 and hdrs.get("x-cache") == "STALE" and body == "H3-SIE", (st, hdrs, body)
            m4 = h3_metrics()
            assert m4["magnus_cache_hits_total"] == m3["magnus_cache_hits_total"] + 1, (m3, m4)
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait(timeout=5)
            if origin is not None:
                stop_origin(origin)


assert ipaddress.ip_address("127.0.0.1").is_loopback
test_h1_and_h2()
test_h3()
print("RT-185 cache revalidation metrics & stale-if-error OK")
