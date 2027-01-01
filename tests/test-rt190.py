#!/usr/bin/env python3
"""RT-190 regression suite: HTTP/2 & HTTP/3 request trailer semantics with
DEF-04 / RT-182 chunked-extension and H1/H2-proxy trailer policy preserved.

Verifies in one isolated fixture:
  1. DEF-04 / H1 preserved: malformed chunk-ext -> 400, valid chunk-ext -> 200,
     H1 request trailers -> 400 (0 upstream hits).
  2. H2 action=proxy trailer policy preserved: valid or invalid trailing HEADERS
     fields (including after Expect: 100-continue and on GET proxy routes) ->
     RST_STREAM(PROTOCOL_ERROR) with 0 upstream hits and sibling stream alive;
     empty trailing HEADERS frame (0 fields, parity with H1 0\\r\\n\\r\\n) -> 200;
     body_overflow (413) and GET+body (400, 0 RST) take precedence.
  3. H2 static & Real-IP / on_invalid_header isolation restored: GET+trailers
     -> 200, GET+body+trailers -> 400 with 0 RST, invalid OWS/VT Forwarded in
     trailers does not RST or alter attribution (403).
  4. H2 MAGNUS_PHASE_AUTH semantics restored: authorization smuggled in
     trailers on action=proxy stays 401 (AUTH runs before proxy trailer reset,
     0 upstream hits); valid Authorization + invalid OWS authorization trailer
     on static stays 200.
  5. H2 action=grpc semantics restored: client DATA+TRAILERS echo -> 200,
     same-packet overflow+TRAILERS -> 413 (0 upstream), client DATA+TRAILERS
     with upstream Trailers-Only -> grpc-status=7 delivered intact.
  6. H3 trailer normal & isolation paths preserved (when HTTP3=on).
"""

import http.server
import os
import pathlib
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time

PROJECT = pathlib.Path(__file__).resolve().parent.parent
MAGNUS_BIN = PROJECT / "build" / "magnus"
PHASE_BIN = PROJECT / "build" / "magnus-phase-block"
H3_CLIENT = PROJECT / "build" / "quic-handshake-check"
HTTP3_ON = (PROJECT / "build" / "http3.stamp").read_text().strip() == "on"

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def hpack_lit(name, value):
    nb = name.encode("latin1") if isinstance(name, str) else name
    vb = value.encode("latin1") if isinstance(value, str) else value

    def enc_len(n):
        if n < 127:
            return bytes([n])
        out = bytearray([127])
        n -= 127
        while n >= 128:
            out.append((n & 0x7F) | 0x80)
            n >>= 7
        out.append(n)
        return bytes(out)

    return b"\x00" + enc_len(len(nb)) + nb + enc_len(len(vb)) + vb


def h2_frame(ftype, flags, sid, payload=b""):
    ln = len(payload)
    return (
        bytes([(ln >> 16) & 0xFF, (ln >> 8) & 0xFF, ln & 0xFF, ftype, flags])
        + struct.pack("!I", sid & 0x7FFFFFFF)
        + payload
    )


def h2_open(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=3.0)
    s.sendall(PREFACE + h2_frame(4, 0, 0, struct.pack("!HI", 1, 0)))
    s.settimeout(0.2)
    try:
        s.recv(4096)
    except socket.timeout:
        pass
    s.sendall(h2_frame(4, 1, 0, b""))
    return s


def h2_read_frames(s, timeout=1.0, quiet=0.25):
    s.settimeout(timeout)
    buf = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        s.settimeout(min(quiet, rem) if buf else rem)
        try:
            ch = s.recv(65536)
            if not ch:
                break
            buf += ch
        except socket.timeout:
            break
        except OSError:
            break
    frames = []
    pos = 0
    while pos + 9 <= len(buf):
        fln = (buf[pos] << 16) | (buf[pos + 1] << 8) | buf[pos + 2]
        if pos + 9 + fln > len(buf):
            break
        ft = buf[pos + 3]
        fl = buf[pos + 4]
        sid = struct.unpack("!I", buf[pos + 5 : pos + 9])[0] & 0x7FFFFFFF
        pl = buf[pos + 9 : pos + 9 + fln]
        frames.append((ft, fl, sid, pl))
        pos += 9 + fln
    return frames


def _hpack_huff_digits(data):
    # RFC 7541 Appendix B Huffman codes for ASCII '0'-'9' (5 or 6 bits).
    codes = {
        (0x00, 5): "0",
        (0x01, 5): "1",
        (0x02, 5): "2",
        (0x19, 6): "3",
        (0x1A, 6): "4",
        (0x1B, 6): "5",
        (0x1C, 6): "6",
        (0x1D, 6): "7",
        (0x1E, 6): "8",
        (0x1F, 6): "9",
    }
    bits = 0
    nbits = 0
    out = []
    for byte in data:
        bits = (bits << 8) | byte
        nbits += 8
        while nbits >= 5:
            top5 = (bits >> (nbits - 5)) & 0x1F
            if (top5, 5) in codes:
                out.append(codes[(top5, 5)])
                nbits -= 5
                bits &= (1 << nbits) - 1
            elif nbits >= 6:
                top6 = (bits >> (nbits - 6)) & 0x3F
                if (top6, 6) in codes:
                    out.append(codes[(top6, 6)])
                    nbits -= 6
                    bits &= (1 << nbits) - 1
                else:
                    return None
            else:
                break
    return "".join(out) if out else None


def h2_status(payload):
    if not payload:
        return None
    pos = 0
    while pos < len(payload):
        b = payload[pos]
        if (b & 0xE0) == 0x20:
            # Dynamic table size update (5-bit prefix integer)
            pos += 1
            if (b & 0x1F) == 0x1F:
                while pos < len(payload) and (payload[pos] & 0x80):
                    pos += 1
                pos += 1
            continue
        if b & 0x80:
            idx = b & 0x7F
            pos += 1
            if idx == 8:
                return "200"
            if idx == 9:
                return "204"
            if idx == 10:
                return "206"
            if idx == 11:
                return "304"
            if idx == 12:
                return "400"
            if idx == 13:
                return "404"
            if idx == 14:
                return "500"
            continue
        if (b & 0xC0) == 0x40:
            idx = b & 0x3F
            pos += 1
        elif (b & 0xF0) in (0x00, 0x10):
            idx = b & 0x0F
            pos += 1
        else:
            pos += 1
            continue
        if idx == 0:
            if pos >= len(payload):
                break
            nlen = payload[pos] & 0x7F
            pos += 1
            name = payload[pos : pos + nlen]
            pos += nlen
        else:
            name = b":status" if idx == 8 else b""
        if pos >= len(payload):
            break
        huff = (payload[pos] & 0x80) != 0
        vlen = payload[pos] & 0x7F
        pos += 1
        val = payload[pos : pos + vlen]
        pos += vlen
        if name == b":status":
            if huff:
                return _hpack_huff_digits(val)
            return val.decode("ascii", "replace")
    return None


def h2_rst_codes(frames, sid):
    return [
        struct.unpack("!I", pl)[0]
        for ft, _, fsid, pl in frames
        if ft == 3 and fsid == sid and len(pl) == 4
    ]


def h1_raw(port, data):
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.sendall(data)
        s.settimeout(1.0)
        out = b""
        while True:
            try:
                ch = s.recv(65536)
                if not ch:
                    break
                out += ch
            except socket.timeout:
                break
        head = out.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace")
        status = int(head.splitlines()[0].split()[1]) if head else 0
        return status, out


def wait_http_ready(port):
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            st, _ = h1_raw(
                port,
                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            if st > 0:
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"magnus on port {port} did not become ready")


def main():
    http_hits = []
    expect_aborted = threading.Event()
    grpc_hits = []
    grpc_mode = ["ECHO"]
    stop_ev = threading.Event()

    class HttpHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def handle_any(self):
            if self.path == "/rt190-health" and self.command in ("GET", "HEAD"):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            # RT-181 negotiates Expect before DATA. An unknown-length H2
            # upload uses chunked H1 framing. Require EOF before even the
            # first chunk size on cancellation, or a fully framed upload.
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                body = b""
                while True:
                    line = self.rfile.readline(64)
                    if not line and not body:
                        self.close_connection = True
                        expect_aborted.set()
                        return
                    assert line.endswith(b"\r\n"), line
                    size = int(line, 16)
                    assert 0 <= size <= 512 - len(body)
                    body += self.rfile.read(size)
                    assert self.rfile.read(2) == b"\r\n"
                    if not size:
                        break
            else:
                cl = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(cl) if cl > 0 else b""
                if cl and not body:
                    self.close_connection = True
                    return
            http_hits.append((self.command, self.path, body))
            resp = b"UP:" + body
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(resp)

        do_GET = do_POST = do_HEAD = handle_any

    class ReusableTCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    http_srv = ReusableTCP(("127.0.0.1", 0), HttpHandler)
    http_port = http_srv.server_address[1]
    t_http = threading.Thread(target=http_srv.serve_forever, daemon=True)
    t_http.start()

    grpc_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    grpc_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    grpc_srv.bind(("127.0.0.1", 0))
    grpc_port = grpc_srv.getsockname()[1]
    grpc_srv.listen(16)
    grpc_srv.settimeout(0.2)

    def grpc_loop():
        while not stop_ev.is_set():
            try:
                c, _ = grpc_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                c.settimeout(1.5)
                buf = b""
                while len(buf) < len(PREFACE):
                    ch = c.recv(4096)
                    if not ch:
                        break
                    buf += ch
                if not buf.startswith(PREFACE):
                    continue
                buf = buf[len(PREFACE) :]
                c.sendall(h2_frame(4, 0, 0, b""))
                stream_bodies = {}
                while not stop_ev.is_set():
                    while len(buf) >= 9:
                        fln = (buf[0] << 16) | (buf[1] << 8) | buf[2]
                        if len(buf) < 9 + fln:
                            break
                        ft, fl = buf[3], buf[4]
                        sid = struct.unpack("!I", buf[5:9])[0] & 0x7FFFFFFF
                        pl = buf[9 : 9 + fln]
                        buf = buf[9 + fln :]
                        if ft == 4 and (fl & 1) == 0:
                            c.sendall(h2_frame(4, 1, 0, b""))
                        elif ft == 1 and sid > 0:
                            grpc_hits.append(sid)
                            stream_bodies.setdefault(sid, b"")
                            if grpc_mode[0] == "TO":
                                to_hdr = (
                                    hpack_lit(":status", "200")
                                    + hpack_lit("content-type", "application/grpc")
                                    + hpack_lit("grpc-status", "7")
                                )
                                c.sendall(h2_frame(1, 5, sid, to_hdr))
                            elif (fl & 1) != 0:
                                rh = hpack_lit(":status", "200") + hpack_lit(
                                    "content-type", "application/grpc"
                                )
                                tr = hpack_lit("grpc-status", "0")
                                c.sendall(
                                    h2_frame(1, 4, sid, rh)
                                    + h2_frame(0, 0, sid, stream_bodies[sid])
                                    + h2_frame(1, 5, sid, tr)
                                )
                        elif ft == 0 and sid > 0:
                            stream_bodies[sid] = stream_bodies.get(sid, b"") + pl
                            if (fl & 1) != 0 and grpc_mode[0] == "ECHO":
                                rh = hpack_lit(":status", "200") + hpack_lit(
                                    "content-type", "application/grpc"
                                )
                                tr = hpack_lit("grpc-status", "0")
                                c.sendall(
                                    h2_frame(1, 4, sid, rh)
                                    + h2_frame(0, 0, sid, stream_bodies[sid])
                                    + h2_frame(1, 5, sid, tr)
                                )
                    ch = c.recv(4096)
                    if not ch:
                        break
                    buf += ch
            except Exception:
                pass
            finally:
                c.close()

    t_grpc = threading.Thread(target=grpc_loop, daemon=True)
    t_grpc.start()

    procs = []
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "hello.txt").write_text("static-hello-ok\n")
            (root / "phase-deny-auth-peer").mkdir()
            (root / "phase-deny-auth-peer" / "x.txt").write_text("PEER\n")
            (root / "phase-deny-auth-401").mkdir()
            (root / "phase-deny-auth-401" / "x.txt").write_text("AUTH\n")

            cert = root / "srv.crt"
            key = root / "srv.key"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-keyout",
                    str(key),
                    "-out",
                    str(cert),
                ],
                check=True,
                capture_output=True,
            )

            p_main = free_port()
            p_phase = free_port()
            p_h3_tls = free_port()
            p_h3_udp = free_port(socket.SOCK_DGRAM)

            conf_main = root / "main.conf"
            conf_main.write_text(
                f"port = {p_main}\n"
                f"root = {root}\n"
                f"max_body_bytes = 512\n"
                f"upstream = 127.0.0.1:{http_port}\n"
                f"grpc_upstream = 127.0.0.1:{grpc_port}\n"
                f"health_check_path = /rt190-health\n"
                f"health_check_interval_seconds = 3600\n"
                f"route = path_prefix=/proxy/; action=proxy\n"
                f"route = path_prefix=/grpc.; action=grpc\n"
            )

            conf_phase = root / "phase.conf"
            quic_cfg = (
                f"tls_cert = {cert}\ntls_key = {key}\nquic_listen = {p_h3_udp}\n"
                if HTTP3_ON
                else ""
            )
            conf_phase.write_text(
                f"port = {p_phase}\n"
                f"root = {root}\n"
                f"trusted_proxies = 127.0.0.1/32\n"
                f"upstream = 127.0.0.1:{http_port}\n"
                f"health_check_path = /rt190-health\n"
                f"health_check_interval_seconds = 3600\n"
                f"route = path_prefix=/phase-deny-auth-401/p; action=proxy\n"
            )

            conf_h3 = root / "h3.conf"
            conf_h3.write_text(
                f"port = {p_h3_tls}\n"
                f"root = {root}\n"
                f"trusted_proxies = 127.0.0.1/32\n"
                f"{quic_cfg}"
            )

            p1 = subprocess.Popen(
                [str(MAGNUS_BIN), "--config", str(conf_main)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(p1)
            p2 = subprocess.Popen(
                [str(PHASE_BIN), "--config", str(conf_phase)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(p2)
            if HTTP3_ON:
                p3 = subprocess.Popen(
                    [str(PHASE_BIN), "--config", str(conf_h3)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                procs.append(p3)

            wait_http_ready(p_main)
            wait_http_ready(p_phase)

            # 1. DEF-04 H1 chunk-ext & H1 request trailer policy preserved
            http_hits.clear()
            st, _ = h1_raw(
                p_main,
                b'POST /proxy/echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n'
                b'Transfer-Encoding: chunked\r\n\r\n5;ext="unclosed\r\nhello\r\n0\r\n\r\n',
            )
            assert st == 400 and len(http_hits) == 0, f"H1 bad chunk-ext: {st} {http_hits}"

            st, _ = h1_raw(
                p_main,
                b"POST /proxy/echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                b"Trailer: X-Check\r\nTransfer-Encoding: chunked\r\n\r\n"
                b"5\r\nhello\r\n0\r\nX-Check: abc123\r\n\r\n",
            )
            assert st == 400 and len(http_hits) == 0, f"H1 trailer: {st} {http_hits}"

            st, out = h1_raw(
                p_main,
                b'POST /proxy/echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n'
                b'Transfer-Encoding: chunked\r\n\r\n5;a=1;b="x;y"\r\nhello\r\n0\r\n\r\n',
            )
            assert st == 200 and b"UP:hello" in out, f"H1 valid chunk-ext: {st} {out!r}"
            assert len(http_hits) == 1

            # 2. H2 action=proxy trailer policy preserved (and sibling/empty/precedence)
            def req_hdr(method, path, extra=()):
                b = (
                    hpack_lit(":method", method)
                    + hpack_lit(":scheme", "http")
                    + hpack_lit(":authority", "localhost")
                    + hpack_lit(":path", path)
                )
                for k, v in extra:
                    b += hpack_lit(k, v)
                return b

            # 2a. POST proxy + valid trailer -> RST_STREAM(PROTOCOL_ERROR=1), 0 upstream, sibling ok
            http_hits.clear()
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, req_hdr("POST", "/proxy/echo", [("trailer", "x-check")]))
                    + h2_frame(0, 0, 1, b"hello")
                    + h2_frame(1, 5, 1, hpack_lit("x-check", "abc123"))
                    + h2_frame(1, 5, 3, req_hdr("GET", "/hello.txt"))
                )
                fr = h2_read_frames(s)
                assert h2_rst_codes(fr, 1) == [1], f"H2 proxy valid trailer rst: {fr}"
                assert not [p for ft, _, sid, p in fr if sid == 1 and ft == 1], fr
                d3 = b"".join(p for ft, _, sid, p in fr if sid == 3 and ft == 0)
                assert b"static-hello-ok" in d3, f"H2 sibling failed: {d3!r}"
                assert len(http_hits) == 0, f"H2 proxy trailer hit upstream: {http_hits}"
            finally:
                s.close()

            # 2b. POST proxy + invalid OWS trailer -> RST_STREAM(1), 0 upstream
            http_hits.clear()
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, req_hdr("POST", "/proxy/echo"))
                    + h2_frame(0, 0, 1, b"hello")
                    + h2_frame(1, 5, 1, hpack_lit("x-check", "   "))
                )
                fr = h2_read_frames(s)
                assert h2_rst_codes(fr, 1) == [1], f"H2 proxy invalid OWS trailer: {fr}"
                assert len(http_hits) == 0, http_hits
            finally:
                s.close()

            # 2c. POST proxy + Expect: 100-continue + DATA + trailer -> 100 then RST(1), 0 upstream
            http_hits.clear()
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, req_hdr("POST", "/proxy/echo", [("expect", "100-continue")]))
                )
                fr1 = h2_read_frames(s, timeout=0.3)
                h1_pl = [p for ft, _, sid, p in fr1 if sid == 1 and ft == 1]
                assert h1_pl and h2_status(h1_pl[0]) == "100", f"Expected 100 Continue: {fr1}"
                s.sendall(
                    h2_frame(0, 0, 1, b"hello")
                    + h2_frame(1, 5, 1, hpack_lit("x-check", "late"))
                )
                fr2 = h2_read_frames(s, timeout=0.3)
                assert h2_rst_codes(fr2, 1) == [1], f"H2 Expect+trailer rst: {fr2}"
                assert expect_aborted.wait(1), "origin did not receive clean cancellation"
                assert len(http_hits) == 0, http_hits
            finally:
                s.close()

            # A client can finish while the origin 100 is still pending.
            with h2_open(p_main) as s:
                fields = [("expect", "100-continue"), ("content-length", "5")]
                s.sendall(
                    h2_frame(1, 4, 1, req_hdr("POST", "/proxy/echo", fields))
                    + h2_frame(0, 0, 1, b"hello")
                    + h2_frame(1, 5, 1, hpack_lit("x-check", "early"))
                )
                fr = h2_read_frames(s)
                assert h2_rst_codes(fr, 1) == [1], fr
                assert len(http_hits) == 0, http_hits

            # 2c control: identical negotiation, DATA ends without trailers.
            with h2_open(p_main) as s:
                s.sendall(h2_frame(1, 4, 1, req_hdr("POST", "/proxy/echo", [("expect", "100-continue")])))
                fr = h2_read_frames(s, timeout=0.3)
                assert [h2_status(p) for ft, _, sid, p in fr if sid == 1 and ft == 1] == ["100"], fr
                s.sendall(h2_frame(0, 1, 1, b"hello"))
                fr = h2_read_frames(s)
                assert not h2_rst_codes(fr, 1), fr
                assert b"".join(p for ft, _, sid, p in fr if sid == 1 and ft == 0) == b"UP:hello", fr
                assert len(http_hits) == 1 and http_hits[0][2] == b"hello", http_hits

            # 2d. GET proxy + trailer -> RST(1), 0 upstream
            http_hits.clear()
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, req_hdr("GET", "/proxy/echo"))
                    + h2_frame(1, 5, 1, hpack_lit("x-check", "get-tr"))
                )
                fr = h2_read_frames(s)
                assert h2_rst_codes(fr, 1) == [1], f"H2 GET proxy trailer: {fr}"
                assert len(http_hits) == 0, http_hits
            finally:
                s.close()

            # 2e. POST proxy + empty trailing HEADERS (0 fields, ES) -> 200 (parity with H1 0\r\n\r\n)
            http_hits.clear()
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, req_hdr("POST", "/proxy/echo"))
                    + h2_frame(0, 0, 1, b"emptytr")
                    + h2_frame(1, 5, 1, b"")
                )
                fr = h2_read_frames(s)
                h_pl = [p for ft, _, sid, p in fr if sid == 1 and ft == 1]
                d1 = b"".join(p for ft, _, sid, p in fr if sid == 1 and ft == 0)
                assert h_pl and h2_status(h_pl[0]) == "200" and d1 == b"UP:emptytr", (fr, d1)
                assert len(http_hits) == 1
            finally:
                s.close()

            # 2f. POST proxy + >max_body + trailer -> 413 precedes proxy trailer reset
            http_hits.clear()
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, req_hdr("POST", "/proxy/echo"))
                    + h2_frame(0, 0, 1, b"A" * 600)
                    + h2_frame(1, 5, 1, hpack_lit("x-check", "over"))
                )
                fr = h2_read_frames(s)
                h_pl = [p for ft, _, sid, p in fr if sid == 1 and ft == 1]
                assert h_pl and h2_status(h_pl[0]) == "413", f"H2 proxy overflow+tr: {fr}"
                assert len(http_hits) == 0
            finally:
                s.close()

            # 2g. GET proxy + 5B DATA + trailer -> 400 with 0 RST precedes proxy trailer reset
            http_hits.clear()
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, req_hdr("GET", "/proxy/echo"))
                    + h2_frame(0, 0, 1, b"hello")
                    + h2_frame(1, 5, 1, hpack_lit("x-check", "1"))
                )
                fr = h2_read_frames(s)
                h_pl = [p for ft, _, sid, p in fr if sid == 1 and ft == 1]
                assert h_pl and h2_status(h_pl[0]) == "400" and not h2_rst_codes(fr, 1), fr
                assert len(http_hits) == 0
            finally:
                s.close()

            # 3. H2 static & Real-IP / on_invalid_header trailer isolation restored
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, req_hdr("GET", "/hello.txt"))
                    + h2_frame(1, 5, 1, hpack_lit("x-trailer", "1"))
                    + h2_frame(1, 4, 3, req_hdr("GET", "/hello.txt"))
                    + h2_frame(0, 0, 3, b"hello")
                    + h2_frame(1, 5, 3, hpack_lit("x-trailer", "1"))
                )
                fr = h2_read_frames(s)
                d1 = b"".join(p for ft, _, sid, p in fr if sid == 1 and ft == 0)
                h3 = [p for ft, _, sid, p in fr if sid == 3 and ft == 1]
                assert b"static-hello-ok" in d1, f"H2 static+trailer: {d1!r} {fr}"
                assert h3 and h2_status(h3[0]) == "400" and not h2_rst_codes(fr, 3), fr
            finally:
                s.close()

            for tr_val in (b" ", b"\x0b", b"for=198.51.100.1"):
                s = h2_open(p_phase)
                try:
                    s.sendall(
                        h2_frame(
                            1,
                            4,
                            1,
                            req_hdr(
                                "GET",
                                "/phase-deny-auth-peer/x.txt",
                                [("x-forwarded-for", "203.0.113.9")],
                            ),
                        )
                        + h2_frame(1, 5, 1, hpack_lit("forwarded", tr_val))
                    )
                    fr = h2_read_frames(s)
                    h_pl = [p for ft, _, sid, p in fr if sid == 1 and ft == 1]
                    assert h_pl and h2_status(h_pl[0]) == "403" and not h2_rst_codes(fr, 1), (
                        tr_val,
                        fr,
                    )
                finally:
                    s.close()

            # 4. H2 AUTH trailer semantics restored (proxy AUTH denial returns 401, not RST)
            http_hits.clear()
            s = h2_open(p_phase)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, req_hdr("POST", "/phase-deny-auth-401/p"))
                    + h2_frame(0, 0, 1, b"x")
                    + h2_frame(1, 5, 1, hpack_lit("authorization", "Bearer trailer-spoof"))
                )
                fr = h2_read_frames(s)
                h_pl = [p for ft, _, sid, p in fr if sid == 1 and ft == 1]
                assert h_pl and h2_status(h_pl[0]) == "401" and not h2_rst_codes(fr, 1), fr
                assert len(http_hits) == 0, http_hits
            finally:
                s.close()

            s = h2_open(p_phase)
            try:
                s.sendall(
                    h2_frame(
                        1,
                        4,
                        1,
                        req_hdr(
                            "GET",
                            "/phase-deny-auth-401/x.txt",
                            [("authorization", "Bearer ok")],
                        ),
                    )
                    + h2_frame(1, 5, 1, hpack_lit("authorization", " "))
                )
                fr = h2_read_frames(s)
                h_pl = [p for ft, _, sid, p in fr if sid == 1 and ft == 1]
                assert h_pl and h2_status(h_pl[0]) == "200" and not h2_rst_codes(fr, 1), fr
            finally:
                s.close()

            # 5. H2 gRPC trailer semantics restored
            def grpc_hdr(path):
                return req_hdr(
                    "POST",
                    path,
                    [("content-type", "application/grpc"), ("te", "trailers")],
                )

            # 5a. gRPC echo + client trailers -> 200 echo
            grpc_mode[0] = "ECHO"
            grpc_hits.clear()
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, grpc_hdr("/grpc.Svc/Echo"))
                    + h2_frame(0, 0, 1, b"grpc-ok")
                    + h2_frame(1, 5, 1, hpack_lit("x-tr", "1"))
                )
                fr = h2_read_frames(s)
                d1 = b"".join(p for ft, _, sid, p in fr if sid == 1 and ft == 0)
                assert d1 == b"grpc-ok" and not h2_rst_codes(fr, 1), (d1, fr)
            finally:
                s.close()

            # 5b. gRPC same-packet overflow + client trailers -> 413, 0 upstream
            grpc_hits.clear()
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, grpc_hdr("/grpc.Svc/Over"))
                    + h2_frame(0, 0, 1, b"Z" * 600)
                    + h2_frame(1, 5, 1, hpack_lit("x-tr", "1"))
                )
                fr = h2_read_frames(s)
                h_pl = [p for ft, _, sid, p in fr if sid == 1 and ft == 1]
                assert h_pl and h2_status(h_pl[0]) == "413" and len(grpc_hits) == 0, (
                    fr,
                    grpc_hits,
                )
            finally:
                s.close()

            # 5c. gRPC client DATA+TRAILERS + upstream Trailers-Only -> Trailers-Only delivered
            grpc_mode[0] = "TO"
            s = h2_open(p_main)
            try:
                s.sendall(
                    h2_frame(1, 4, 1, grpc_hdr("/grpc.Svc/EarlyTO"))
                    + h2_frame(0, 0, 1, b"D" * 64)
                    + h2_frame(1, 5, 1, hpack_lit("x-client-trailer", "done"))
                )
                fr = h2_read_frames(s)
                assert any(
                    ft == 1 and (fl & 1) != 0 and sid == 1 for ft, fl, sid, _ in fr
                ), f"gRPC Trailers-Only missing: {fr}"
                assert 1 not in h2_rst_codes(fr, 1) and 2 not in h2_rst_codes(fr, 1), fr
            finally:
                s.close()

            # 6. H3 trailer normal & isolation paths preserved
            if HTTP3_ON:
                env_h3 = dict(os.environ)
                env_h3["QUIC_INSECURE"] = "1"
                env_h3["QUIC_AUTHORITY"] = "localhost"
                env_h3["QUIC_DEADLINE_SECONDS"] = "5"
                env_h3["QUIC_TRAILERS"] = "1"
                for _ in range(30):
                    r = subprocess.run(
                        [str(H3_CLIENT), "127.0.0.1", str(p_h3_udp), "/hello.txt"],
                        env=env_h3,
                        capture_output=True,
                        text=True,
                        timeout=6,
                    )
                    if r.returncode == 0 and "status: 200" in r.stdout:
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError(
                        f"H3 static+trailers failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"
                    )

                env_iso = dict(env_h3)
                env_iso["QUIC_TRAILER_FORWARDED"] = " "
                r2 = subprocess.run(
                    [
                        str(H3_CLIENT),
                        "127.0.0.1",
                        str(p_h3_udp),
                        "/phase-deny-auth-peer/x.txt",
                        "-",
                        "-",
                        "-",
                        "203.0.113.9",
                        "-",
                    ],
                    env=env_iso,
                    capture_output=True,
                    text=True,
                    timeout=6,
                )
                assert r2.returncode == 0 and "status: 403" in r2.stdout, (
                    f"H3 trailer isolation failed: rc={r2.returncode} out={r2.stdout!r} err={r2.stderr!r}"
                )
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=5)
        stop_ev.set()
        http_srv.shutdown()
        http_srv.server_close()
        grpc_srv.close()
        t_http.join(timeout=2)
        t_grpc.join(timeout=2)

    print("RT-190 H1/H2/H3 trailer regression suite: PASS")


if __name__ == "__main__":
    main()
