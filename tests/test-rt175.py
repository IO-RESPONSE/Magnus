#!/usr/bin/env python3
"""RT-175 regression suite: fd exhaustion (RLIMIT_NOFILE) error classification.

Verifies across HTTP/1.1, HTTP/2 (h2c), and HTTP/3 (when built) that:
1. Static file opens (global root and route-level `root=`) hitting EMFILE at
   both LIMIT-1 (`openat()` fails) and LIMIT (`fcntl()`/`open()` fails) return
   503 Service Unavailable and increment `magnus_responses_5xx_total` while
   leaving `magnus_responses_4xx_total` untouched.
2. Non-static paths under EMFILE (`action=proxy`, cache MISS, `action=fastcgi`,
   `action=scgi`, `action=uwsgi`) consistently return 503 Service Unavailable
   without falsely tripping passive upstream health checks
   (`health_check_failure_threshold = 1`).
3. Negative controls:
   - Genuine absence (`ENOENT`, `ENOTDIR`), dotfile (`/.env`), percent-encoded
     path (`/hello%20world.txt`) continue returning 404 (4xx counter increments).
   - Existing directories continue returning 403.
   - In-memory reverse-proxy cache HITs continue returning 200 (`X-Cache: HIT`)
     even at 100% fd saturation (`LIMIT/LIMIT`).
   - Releasing filler fds immediately restores 200 on static, route-root
     static, and proxied paths (proving passive upstream health was not
     poisoned by local EMFILE).
   - Genuine upstream failures (connection refused with free fds) continue
     returning 502 Bad Gateway across proxy, FastCGI, SCGI, and uwsgi.
"""

import http.server
import os
import resource
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAGNUS_BIN = os.path.join(PROJECT_DIR, "build", "magnus")
H3_CLIENT = os.path.join(PROJECT_DIR, "build", "quic-handshake-check")
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

HPACK_INDEXED_STATUS = {
    0x88: "200", 0x89: "204", 0x8A: "206", 0x8B: "304",
    0x8C: "400", 0x8D: "404", 0x8E: "500",
}
HPACK_LITERAL_STATUS = (0x48, 0x08, 0x18)
# RFC 7541 Appendix B 5-bit Huffman codes for ASCII digits '0'..'9':
# '0'=0.. '9'=9 (5 bits each, padded with trailing 1s for 3 digits -> 16 bits).
HUFFMAN_DIGIT = {
    0b00000: "0", 0b00001: "1", 0b00010: "2", 0b00110: "3", 0b00111: "4",
    0b01000: "5", 0b01001: "6", 0b01010: "7", 0b01011: "8", 0b01100: "9",
}


def decode_huffman_status(raw):
    bits = "".join(f"{b:08b}" for b in raw)
    out = []
    i = 0
    while i + 5 <= len(bits) and len(out) < 3:
        code = int(bits[i:i + 5], 2)
        if code not in HUFFMAN_DIGIT:
            return None
        out.append(HUFFMAN_DIGIT[code])
        i += 5
    if len(out) == 3:
        return "".join(out)
    return None


def h2_frame(ftype, flags, sid, payload=b""):
    length = len(payload)
    return (
        bytes([(length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF,
               ftype, flags])
        + struct.pack("!I", sid)
        + payload
    )


def hpack_get(path):
    pb = path.encode("ascii")
    ab = b"localhost"
    return (
        bytes([0x82, 0x86, 0x04, len(pb)]) + pb
        + bytes([0x01, len(ab)]) + ab
    )


def h2_status(payload):
    i = 0
    # Skip leading HPACK Dynamic Table Size Update instructions (001xxxxx).
    while i < len(payload) and (payload[i] & 0xE0) == 0x20:
        if (payload[i] & 0x1F) == 0x1F:
            i += 1
            while i < len(payload) and (payload[i] & 0x80):
                i += 1
        i += 1
    if i >= len(payload):
        return None
    first = payload[i]
    if first in HPACK_INDEXED_STATUS:
        return HPACK_INDEXED_STATUS[first]
    if first in HPACK_LITERAL_STATUS and i + 2 <= len(payload):
        huffman = (payload[i + 1] & 0x80) != 0
        length = payload[i + 1] & 0x7F
        val = payload[i + 2:i + 2 + length]
        if len(val) != length:
            return None
        if not huffman:
            return val.decode("ascii", "replace")
        return decode_huffman_status(val)
    return None


class H2Client:
    """Minimal cleartext HTTP/2 (h2c) client keeping one connection open."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        self.sock.settimeout(3.0)
        self.buf = b""
        self.next_sid = 1
        # Disable dynamic header table (SETTINGS_HEADER_TABLE_SIZE=0) so every
        # `:status` field is encoded cleanly from static table or literal.
        settings = h2_frame(4, 0, 0, struct.pack("!HI", 1, 0))
        self.sock.sendall(H2_PREFACE + settings)
        self._drain_initial_settings()

    def _read_more(self):
        chunk = self.sock.recv(8192)
        if not chunk:
            raise AssertionError("H2 connection closed unexpectedly")
        self.buf += chunk

    def _next_frame(self):
        while len(self.buf) < 9:
            self._read_more()
        length = (self.buf[0] << 16) | (self.buf[1] << 8) | self.buf[2]
        ftype = self.buf[3]
        flags = self.buf[4]
        sid = struct.unpack("!I", self.buf[5:9])[0] & 0x7FFFFFFF
        while len(self.buf) < 9 + length:
            self._read_more()
        payload = self.buf[9:9 + length]
        self.buf = self.buf[9 + length:]
        return ftype, flags, sid, payload

    def _drain_initial_settings(self):
        got_server_settings = False
        got_ack = False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not (got_server_settings and got_ack):
            ftype, flags, sid, _payload = self._next_frame()
            if ftype == 4 and sid == 0:
                if flags & 1:
                    got_ack = True
                else:
                    got_server_settings = True
                    self.sock.sendall(h2_frame(4, 1, 0, b""))

    def get_status(self, path):
        sid = self.next_sid
        self.next_sid += 2
        self.sock.sendall(h2_frame(1, 0x05, sid, hpack_get(path)))
        status = None
        end_stream = False
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not end_stream:
            ftype, flags, fsid, payload = self._next_frame()
            if ftype == 4 and fsid == 0 and not (flags & 1):
                self.sock.sendall(h2_frame(4, 1, 0, b""))
                continue
            if fsid != sid:
                continue
            if ftype == 1:
                status = h2_status(payload)
                if flags & 0x01:
                    end_stream = True
            elif ftype == 0:
                if flags & 0x01:
                    end_stream = True
            elif ftype == 3:
                raise AssertionError(f"H2 stream {sid} reset for {path}")
        if status is None:
            raise AssertionError(f"H2 stream {sid} produced no status for {path}")
        return int(status)

    def close(self):
        self.sock.close()


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def get_free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def count_fds(pid):
    return len(os.listdir(f"/proc/{pid}/fd"))


def wait_tcp(port, proc, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", "replace")
            raise AssertionError(f"magnus exited early rc={proc.returncode}: {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"port {port} never opened")


def http_req(sock, path, host="localhost"):
    req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n".encode()
    sock.sendall(req)
    sock.settimeout(3.0)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(8192)
        if not chunk:
            break
        data += chunk
    if b"\r\n\r\n" not in data:
        raise AssertionError(f"incomplete HTTP response for {path}: {data!r}")
    head, body = data.split(b"\r\n\r\n", 1)
    headers = {}
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
    cl = int(headers.get("content-length", "0"))
    while len(body) < cl:
        chunk = sock.recv(8192)
        if not chunk:
            break
        body += chunk
    return status, headers, body


def parse_metrics(body):
    out = {}
    for line in body.decode("utf-8", "replace").splitlines():
        if line.startswith("magnus_responses_4xx_total "):
            out["4xx"] = int(line.split()[1])
        elif line.startswith("magnus_responses_5xx_total "):
            out["5xx"] = int(line.split()[1])
    return out


class UpstreamHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/cached/hit"):
            payload = b"cached-payload\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Cache-Control", "public, max-age=60")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
        else:
            payload = b"upstream-ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)


class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def fill_to_fds(port, pid, target_fds, fillers):
    deadline = time.monotonic() + 5.0
    while count_fds(pid) < target_fds:
        if time.monotonic() > deadline:
            raise AssertionError(f"could not fill fds to {target_fds}, stuck at {count_fds(pid)}")
        s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        st, _, _ = http_req(s, "/healthz")
        assert st == 200, f"filler /healthz returned {st}"
        fillers.append(s)


def wait_fd_count(pid, predicate, desc, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        n = count_fds(pid)
        if predicate(n):
            return n
        time.sleep(0.03)
    raise AssertionError(f"fd count did not satisfy {desc}, got {count_fds(pid)}")


def test_h1_h2_exhaustion_and_controls(work_dir):
    root = os.path.join(work_dir, "www")
    alt_root = os.path.join(work_dir, "alt")
    os.makedirs(os.path.join(root, "subdir"))
    os.makedirs(os.path.join(alt_root, "alt"))
    with open(os.path.join(root, "hello.txt"), "w", encoding="utf-8") as f:
        f.write("hello rt175\n")
    with open(os.path.join(root, "subdir", "nested.txt"), "w", encoding="utf-8") as f:
        f.write("nested rt175\n")
    with open(os.path.join(root, ".env"), "w", encoding="utf-8") as f:
        f.write("SECRET=1\n")
    with open(os.path.join(alt_root, "alt", "alt.txt"), "w", encoding="utf-8") as f:
        f.write("alt rt175\n")

    upstream = ReusableTCPServer(("127.0.0.1", 0), UpstreamHandler)
    upstream_port = upstream.server_address[1]
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    dummy_listeners = []
    cgi_ports = []
    for _ in range(3):
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", 0))
        ls.listen(16)
        dummy_listeners.append(ls)
        cgi_ports.append(ls.getsockname()[1])
    fcgi_port, scgi_port, uwsgi_port = cgi_ports

    port = get_free_port()
    conf = os.path.join(work_dir, "h1h2.conf")
    with open(conf, "w", encoding="utf-8") as f:
        f.write(f"""port = {port}
listen_address = 127.0.0.1
root = {root}
upstream = 127.0.0.1:{upstream_port}
health_check_failure_threshold = 1
fastcgi_upstream = 127.0.0.1:{fcgi_port}
fastcgi_root = {root}
scgi_upstream = 127.0.0.1:{scgi_port}
scgi_root = {root}
uwsgi_upstream = 127.0.0.1:{uwsgi_port}
uwsgi_root = {root}
route = path_prefix=/alt/; action=static; root={alt_root}
route = path_prefix=/cached/; action=proxy; cache=on
route = path_prefix=/fcgi/; action=fastcgi
route = path_prefix=/scgi/; action=scgi
route = path_prefix=/uwsgi/; action=uwsgi
""")

    LIMIT = 40

    def set_rlimit():
        resource.setrlimit(resource.RLIMIT_NOFILE, (LIMIT, LIMIT))

    proc = subprocess.Popen(
        [MAGNUS_BIN, "--config", conf],
        preexec_fn=set_rlimit,
        stderr=subprocess.PIPE,
    )
    fillers = []
    ctrl = None
    h2 = None
    try:
        wait_tcp(port, proc)

        # Pre-open persistent H1 control and H2 (h2c) client before fd exhaustion
        ctrl = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        h2 = H2Client(port)

        # 1. Pre-exhaustion controls (positive + negative)
        st, _, body = http_req(ctrl, "/hello.txt")
        assert st == 200 and body == b"hello rt175\n", (st, body)
        st, _, body = http_req(ctrl, "/alt/alt.txt")
        assert st == 200 and body == b"alt rt175\n", (st, body)
        st, _, _ = http_req(ctrl, "/no-such-file.txt")
        assert st == 404, f"ENOENT expected 404, got {st}"
        st, _, _ = http_req(ctrl, "/hello.txt/child")
        assert st == 404, f"ENOTDIR expected 404, got {st}"
        st, _, _ = http_req(ctrl, "/.env")
        assert st == 404, f"dotfile expected 404, got {st}"
        st, _, _ = http_req(ctrl, "/hello%20world.txt")
        assert st == 404, f"percent-encoded static target expected 404, got {st}"
        st, _, _ = http_req(ctrl, "/subdir")
        assert st == 403, f"directory expected 403, got {st}"

        # Populate reverse-proxy cache and verify HIT
        st, hdrs, body = http_req(ctrl, "/cached/hit")
        assert st == 200 and body == b"cached-payload\n", (st, hdrs, body)
        st, hdrs, body = http_req(ctrl, "/cached/hit")
        assert st == 200 and hdrs.get("x-cache") == "HIT", (st, hdrs)
        st, _, body = http_req(ctrl, "/proxy/ok")
        assert st == 200 and body == b"upstream-ok\n", (st, body)

        # H2 pre-exhaustion controls
        assert h2.get_status("/hello.txt") == 200
        assert h2.get_status("/no-such-file.txt") == 404
        assert h2.get_status("/subdir") == 403
        assert h2.get_status("/proxy/ok") == 200

        st, _, m_before_raw = http_req(ctrl, "/metrics")
        assert st == 200
        m_before = parse_metrics(m_before_raw)

        # 2. Fill to LIMIT - 1: fcntl(F_DUPFD_CLOEXEC) succeeds, openat() fails EMFILE
        fill_to_fds(port, proc.pid, LIMIT - 1, fillers)
        assert count_fds(proc.pid) == LIMIT - 1

        for path in ("/hello.txt", "/subdir/nested.txt", "/alt/alt.txt"):
            st, _, body = http_req(ctrl, path)
            assert st == 503, f"H1 {path} at LIMIT-1 expected 503, got {st} ({body!r})"
        assert h2.get_status("/hello.txt") == 503, "H2 /hello.txt at LIMIT-1 expected 503"
        assert h2.get_status("/alt/alt.txt") == 503, "H2 /alt/alt.txt at LIMIT-1 expected 503"

        st, _, m_mid_raw = http_req(ctrl, "/metrics")
        assert st == 200
        m_mid = parse_metrics(m_mid_raw)
        assert m_mid["4xx"] == m_before["4xx"], (
            f"EMFILE at LIMIT-1 must not increment 4xx: before={m_before} after={m_mid}"
        )
        assert m_mid["5xx"] == m_before["5xx"] + 5, (
            f"EMFILE at LIMIT-1 must increment 5xx by 5: before={m_before} after={m_mid}"
        )

        # 3. Fill to LIMIT (0 free fds): fcntl()/open()/socket() all fail EMFILE
        fill_to_fds(port, proc.pid, LIMIT, fillers)
        assert count_fds(proc.pid) == LIMIT

        # Static + route-root static at LIMIT (H1 + H2)
        st, _, _ = http_req(ctrl, "/hello.txt")
        assert st == 503, f"H1 /hello.txt at LIMIT expected 503, got {st}"
        st, _, _ = http_req(ctrl, "/alt/alt.txt")
        assert st == 503, f"H1 /alt/alt.txt at LIMIT expected 503, got {st}"
        assert h2.get_status("/hello.txt") == 503, "H2 /hello.txt at LIMIT expected 503"

        # Negative control under EMFILE: in-memory cache HIT needs 0 fds -> 200
        st, hdrs, body = http_req(ctrl, "/cached/hit")
        assert st == 200 and hdrs.get("x-cache") == "HIT" and body == b"cached-payload\n", (
            f"H1 cache HIT at LIMIT expected 200 HIT, got {st} {hdrs} {body!r}"
        )
        assert h2.get_status("/cached/hit") == 200, "H2 cache HIT at LIMIT expected 200"

        # H2 proxy & cache miss at LIMIT -> 503
        assert h2.get_status("/proxy/ok") == 503, "H2 /proxy/ok at LIMIT expected 503"
        assert h2.get_status("/cached/miss") == 503, "H2 /cached/miss at LIMIT expected 503"

        # H1 proxy, cache miss, FastCGI, SCGI, uwsgi at LIMIT -> 503
        # Each 503 closes that one connection (Connection: close), so top back up to LIMIT
        # before each probe.
        for path in ("/proxy/ok", "/cached/miss", "/fcgi/app.php", "/scgi/app", "/uwsgi/app"):
            fill_to_fds(port, proc.pid, LIMIT, fillers)
            assert count_fds(proc.pid) == LIMIT
            probe = fillers.pop()
            st, _, body = http_req(probe, path)
            probe.close()
            wait_fd_count(proc.pid, lambda n: n < LIMIT, f"fd drop after {path}")
            assert st == 503, f"H1 {path} at LIMIT expected 503, got {st} ({body!r})"

        st, _, m_after_raw = http_req(ctrl, "/metrics")
        assert st == 200
        m_after = parse_metrics(m_after_raw)
        assert m_after["4xx"] == m_before["4xx"], (
            f"EMFILE across static/proxy/cache/CGI must never increment 4xx: "
            f"before={m_before} after={m_after}"
        )
        # 5 from LIMIT-1 + 10 from LIMIT (2 H1 static + 1 H2 static + 2 H2 proxy/cache + 5 H1 proxy/cache/CGI)
        assert m_after["5xx"] == m_before["5xx"] + 15, (
            f"Expected +15 5xx responses, got before={m_before} after={m_after}"
        )

        # 4. Release all fillers -> recovery & upstream health preservation check
        for s in fillers:
            s.close()
        fillers.clear()
        wait_fd_count(proc.pid, lambda n: n <= 20, "fd recovery after releasing fillers")

        st, _, body = http_req(ctrl, "/hello.txt")
        assert st == 200 and body == b"hello rt175\n", f"H1 static recovery failed: {st}"
        st, _, body = http_req(ctrl, "/alt/alt.txt")
        assert st == 200 and body == b"alt rt175\n", f"H1 alt static recovery failed: {st}"
        st, _, body = http_req(ctrl, "/proxy/ok")
        assert st == 200 and body == b"upstream-ok\n", (
            f"H1 proxy recovery failed (local EMFILE must not trip health_check_failure_threshold=1): {st}"
        )
        assert h2.get_status("/hello.txt") == 200
        assert h2.get_status("/proxy/ok") == 200

        # Negative control after recovery: genuine ENOENT returns 404 and increments 4xx
        st, _, _ = http_req(ctrl, "/still-missing.txt")
        assert st == 404
        assert h2.get_status("/still-missing-h2.txt") == 404
        st, _, m_rec_raw = http_req(ctrl, "/metrics")
        assert st == 200
        m_rec = parse_metrics(m_rec_raw)
        assert m_rec["4xx"] == m_after["4xx"] + 2, (
            f"Post-recovery 404s must increment 4xx by 2: before={m_after} after={m_rec}"
        )
        assert m_rec["5xx"] == m_after["5xx"], (
            f"Post-recovery 200/404 must not increment 5xx: before={m_after} after={m_rec}"
        )
    finally:
        for s in fillers:
            try:
                s.close()
            except OSError:
                pass
        if ctrl is not None:
            ctrl.close()
        if h2 is not None:
            h2.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        upstream.shutdown()
        upstream.server_close()
        for ls in dummy_listeners:
            ls.close()

    print("RT-175 H1/H2 static+cache+proxy+CGI EMFILE -> 503 & controls: ok")


def test_negative_control_real_upstream_502(work_dir):
    """Negative control: genuine upstream ECONNREFUSED with ample fds stays 502."""
    root = os.path.join(work_dir, "www")
    dead_port = get_free_port()
    port = get_free_port()
    conf = os.path.join(work_dir, "dead_upstream.conf")
    with open(conf, "w", encoding="utf-8") as f:
        f.write(f"""port = {port}
listen_address = 127.0.0.1
root = {root}
upstream = 127.0.0.1:{dead_port}
fastcgi_upstream = 127.0.0.1:{dead_port}
fastcgi_root = {root}
scgi_upstream = 127.0.0.1:{dead_port}
scgi_root = {root}
uwsgi_upstream = 127.0.0.1:{dead_port}
uwsgi_root = {root}
route = path_prefix=/fcgi/; action=fastcgi
route = path_prefix=/scgi/; action=scgi
route = path_prefix=/uwsgi/; action=uwsgi
""")

    proc = subprocess.Popen([MAGNUS_BIN, "--config", conf], stderr=subprocess.PIPE)
    try:
        wait_tcp(port, proc)
        for path in ("/proxy/dead", "/fcgi/dead.php", "/scgi/dead", "/uwsgi/dead"):
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                st, _, _ = http_req(s, path)
                assert st == 502, f"Real refused upstream {path} expected 502, got {st}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    print("RT-175 negative control (refused upstream -> 502): ok")


def run_h3(udp_port, path):
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("QUIC_"):
            env.pop(k, None)
    env["QUIC_INSECURE"] = "1"
    env["QUIC_DEADLINE_SECONDS"] = "5"
    proc = subprocess.run(
        [H3_CLIENT, "127.0.0.1", str(udp_port), path],
        env=env, capture_output=True, text=True, timeout=15,
    )
    info = {}
    for ln in proc.stdout.splitlines():
        if ": " in ln:
            k, v = ln.split(": ", 1)
            info[k.strip()] = v.strip()
    return proc.returncode, info, proc.stdout, proc.stderr


def test_h3_exhaustion(work_dir):
    if not os.path.exists(H3_CLIENT):
        print("SKIP RT-175 H3 cases (HTTP/3 client not built)")
        return

    root = os.path.join(work_dir, "www")
    cert = os.path.join(work_dir, "cert.pem")
    key = os.path.join(work_dir, "key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    upstream = ReusableTCPServer(("127.0.0.1", 0), UpstreamHandler)
    upstream_port = upstream.server_address[1]
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    tcp_port = get_free_port()
    udp_port = get_free_udp_port()
    conf = os.path.join(work_dir, "h3.conf")
    with open(conf, "w", encoding="utf-8") as f:
        f.write(f"""port = {tcp_port}
listen_address = 127.0.0.1
root = {root}
upstream = 127.0.0.1:{upstream_port}
health_check_failure_threshold = 1
tls_cert = {cert}
tls_key = {key}
quic_listen = {udp_port}
""")

    # Plain HTTP filler connections don't work on TLS port; use raw TCP sockets
    # accepted by magnus (TLS listener accepts TCP fd before handshake completes,
    # consuming one fd per idle socket!).
    LIMIT = 44

    def set_rlimit():
        resource.setrlimit(resource.RLIMIT_NOFILE, (LIMIT, LIMIT))

    proc = subprocess.Popen(
        [MAGNUS_BIN, "--config", conf],
        preexec_fn=set_rlimit,
        stderr=subprocess.PIPE,
    )
    fillers = []
    try:
        wait_tcp(tcp_port, proc)
        # Wait for H3 readiness
        for _ in range(40):
            rc, info, _, _ = run_h3(udp_port, "/hello.txt")
            if rc == 0 and info.get("status") == "200":
                break
            time.sleep(0.05)
        else:
            raise AssertionError("H3 listener never became ready")

        rc, info, out, err = run_h3(udp_port, "/no-such-file.txt")
        assert rc == 0 and info.get("status") == "404", (rc, info, out, err)
        rc, info, out, err = run_h3(udp_port, "/proxy/ok")
        assert rc == 0 and info.get("status") == "200", (rc, info, out, err)

        # Fill TCP listener fds to LIMIT (accepted sockets sitting in TLS handshake)
        deadline = time.monotonic() + 5.0
        while count_fds(proc.pid) < LIMIT:
            if time.monotonic() > deadline:
                raise AssertionError(f"H3 fd fill stuck at {count_fds(proc.pid)}/{LIMIT}")
            s = socket.create_connection(("127.0.0.1", tcp_port), timeout=2.0)
            fillers.append(s)
            time.sleep(0.01)
        assert count_fds(proc.pid) == LIMIT

        # UDP QUIC socket needs zero new fds for client QUIC connection, so H3
        # reaches static open() and proxy socket() directly at EMFILE!
        rc, info, out, err = run_h3(udp_port, "/hello.txt")
        assert rc == 0 and info.get("status") == "503", (
            f"H3 /hello.txt at LIMIT expected 503, got rc={rc} info={info} err={err}"
        )
        rc, info, out, err = run_h3(udp_port, "/proxy/ok")
        assert rc == 0 and info.get("status") == "503", (
            f"H3 /proxy/ok at LIMIT expected 503, got rc={rc} info={info} err={err}"
        )

        # Release fillers -> H3 recovers 200 (and ENOENT stays 404)
        for s in fillers:
            s.close()
        fillers.clear()
        wait_fd_count(proc.pid, lambda n: n <= 20, "H3 fd recovery")

        rc, info, out, err = run_h3(udp_port, "/hello.txt")
        assert rc == 0 and info.get("status") == "200", (rc, info, out, err)
        rc, info, out, err = run_h3(udp_port, "/proxy/ok")
        assert rc == 0 and info.get("status") == "200", (rc, info, out, err)
        rc, info, out, err = run_h3(udp_port, "/no-such-file.txt")
        assert rc == 0 and info.get("status") == "404", (rc, info, out, err)
    finally:
        for s in fillers:
            try:
                s.close()
            except OSError:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        upstream.shutdown()
        upstream.server_close()

    print("RT-175 H3 static+proxy EMFILE -> 503 & controls: ok")


def main():
    work_dir = tempfile.mkdtemp(prefix="magnus-rt175-")
    try:
        test_h1_h2_exhaustion_and_controls(work_dir)
        test_negative_control_real_upstream_502(work_dir)
        test_h3_exhaustion(work_dir)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
    print("test-rt175: ALL PASS")


if __name__ == "__main__":
    main()
