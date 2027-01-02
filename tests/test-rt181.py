#!/usr/bin/env python3
"""RT-181 regression suite: Expect: 100-continue origin consistency,
417 rejection of unsupported Expect, and combined duplicate-Expect handling.

Covers DEF-03 across HTTP/1.1, HTTP/2 (h2c), and HTTP/3 (when built):
1. Proxy Expect: 100-continue (H1 CL & chunked, H2 CL & unknown-length):
   - Origin accept (100 Continue -> 200 OK): upstream receives Expect: 100-continue
     before body; client receives exactly one 100 Continue, then uploads body,
     then receives 200 OK with exact echoed payload.
   - Origin reject417 / reject401: upstream rejects before body; client receives
     417 / 401 directly with ZERO 100 Continue and without uploading body.
   - Origin double100 (coalesced 100+100 before body AND split 100 before + 100
     after body): client receives EXACTLY ONE 100 Continue, then 200 OK.
   - Silent non-100-aware origin: RFC 9110 10.1.1 wait fallback (~1s) solicits
     the client body and completes 200 OK instead of deadlocking.
   - Post-100 malformed/oversized H1 chunked upload: returns 400 / 413 and
     aborts the open upstream socket before sending any final chunk.
   - Duplicate valid Expect (100-continue + 100-Continue) and case variation.
   - Already-arrived body with Expect: 100-continue skips 100 and forwards
     without Expect.
2. Unsupported Expect -> 417 Expectation Failed & Duplicate Expect combined
   judgment (H1, H2, H3):
   - Static GET with Expect: 200-bogus -> 417 (not 200).
   - Proxy GET/POST with Expect: 200-bogus -> 417 with 0 upstream hits.
   - Duplicate Expect (bogus + 100-continue, 100-continue + bogus, comma-joined,
     empty Expect) on body-declaring requests without body -> immediate 417
     (no deadlock/timeout, no 100 Continue, 0 upstream hits).
   - OPTIONS * with Expect: 200-bogus -> 417.
3. Negative controls preserved:
   - HTTP/1.0 + Expect: 100-continue sends NO 100 Continue and succeeds 200.
   - Static POST + Expect: 100-continue returns immediate 405 without 100.
   - GET + Expect: 100-continue (no body) returns 200 without 100 or upstream
     Expect forwarding.
"""

import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

PROJECT = pathlib.Path(__file__).resolve().parent.parent
MAGNUS = PROJECT / "build" / "magnus"
H3_CLIENT = PROJECT / "build" / "quic-handshake-check"
HTTP3 = (PROJECT / "build" / "http3.stamp").read_text().strip() == "on"
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

HPACK_INDEXED_STATUS = {
    0x88: "200", 0x89: "204", 0x8A: "206", 0x8B: "304",
    0x8C: "400", 0x8D: "404", 0x8E: "500",
}
HPACK_LITERAL_STATUS = (0x48, 0x08, 0x18)
# RFC 7541 Appendix B Huffman codes for ASCII digits '0'..'9'.
HUFFMAN_DIGIT = {
    "00000": "0", "00001": "1", "00010": "2",
    "011001": "3", "011010": "4", "011011": "5", "011100": "6",
    "011101": "7", "011110": "8", "011111": "9",
}


def decode_huffman_status(raw):
    bits = "".join(f"{b:08b}" for b in raw)
    out = []
    i = 0
    while i < len(bits) and len(out) < 3:
        if i + 5 <= len(bits) and bits[i:i + 5] in HUFFMAN_DIGIT:
            out.append(HUFFMAN_DIGIT[bits[i:i + 5]])
            i += 5
        elif i + 6 <= len(bits) and bits[i:i + 6] in HUFFMAN_DIGIT:
            out.append(HUFFMAN_DIGIT[bits[i:i + 6]])
            i += 6
        else:
            return None
    return "".join(out) if len(out) == 3 else None


def h2_frame(ftype, flags, sid, payload=b""):
    n = len(payload)
    return (
        bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF, ftype, flags])
        + struct.pack("!I", sid & 0x7FFFFFFF)
        + payload
    )


def hpack_lit(name, value):
    nb = name.encode("ascii")
    vb = value.encode("ascii")
    return b"\x00" + bytes([len(nb)]) + nb + bytes([len(vb)]) + vb


def h2_decode_status(payload):
    i = 0
    while i < len(payload) and (payload[i] & 0xE0) == 0x20:
        if (payload[i] & 0x1F) == 0x1F:
            i += 1
            while i < len(payload) and (payload[i] & 0x80):
                i += 1
        i += 1
    if i >= len(payload):
        return None
    b0 = payload[i]
    if b0 in HPACK_INDEXED_STATUS:
        return HPACK_INDEXED_STATUS[b0]
    if b0 in HPACK_LITERAL_STATUS and i + 1 < len(payload):
        huff = (payload[i + 1] & 0x80) != 0
        vlen = payload[i + 1] & 0x7F
        val = payload[i + 2:i + 2 + vlen]
        return decode_huffman_status(val) if huff else val.decode("ascii", "replace")
    if b0 in (0x00, 0x10, 0x40) and i + 1 < len(payload):
        nlen = payload[i + 1] & 0x7F
        name = payload[i + 2:i + 2 + nlen]
        pos = i + 2 + nlen
        if name == b":status" and pos < len(payload):
            huff = (payload[pos] & 0x80) != 0
            vlen = payload[pos] & 0x7F
            val = payload[pos + 1:pos + 1 + vlen]
            return decode_huffman_status(val) if huff else val.decode("ascii", "replace")
    return None


def h2_open(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(H2_PREFACE + h2_frame(4, 0, 0, b""))
    return s


def h2_read_stream(s, sid=1, timeout=0.6, stop_on_end=False):
    """Read H2 frames for `sid` until timeout or END_STREAM (if stop_on_end)."""
    s.settimeout(0.15)
    buf = b""
    statuses = []
    body = bytearray()
    rst = None
    end_seen = False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            chunk = s.recv(8192)
            if not chunk:
                break
            buf += chunk
        except socket.timeout:
            if stop_on_end and end_seen:
                break
            continue
        while len(buf) >= 9:
            length = (buf[0] << 16) | (buf[1] << 8) | buf[2]
            ftype = buf[3]
            flags = buf[4]
            fsid = struct.unpack("!I", buf[5:9])[0] & 0x7FFFFFFF
            if len(buf) < 9 + length:
                break
            payload = buf[9:9 + length]
            buf = buf[9 + length:]
            if ftype == 4 and not (flags & 1):
                s.sendall(h2_frame(4, 1, 0, b""))
            elif ftype == 6 and not (flags & 1):
                s.sendall(h2_frame(6, 1, 0, payload))
            elif fsid == sid:
                if ftype == 1:
                    st = h2_decode_status(payload)
                    if st is not None:
                        statuses.append(st)
                    if flags & 1:
                        end_seen = True
                elif ftype == 0:
                    body.extend(payload)
                    if flags & 1:
                        end_seen = True
                elif ftype == 3 and len(payload) == 4:
                    rst = struct.unpack("!I", payload)[0]
                    end_seen = True
        if stop_on_end and end_seen:
            break
    return statuses, bytes(body), rst


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def decode_chunked_from_sock(conn, initial_buf):
    """Read and decode an HTTP/1.1 chunked body from `conn`."""
    buf = initial_buf
    out = bytearray()
    completed = False
    while True:
        while b"\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return bytes(out), False
            buf += chunk
        line, buf = buf.split(b"\r\n", 1)
        sz = int(line.split(b";", 1)[0].strip(), 16)
        if sz == 0:
            while b"\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return bytes(out), False
                buf += chunk
            completed = True
            return bytes(out), completed
        while len(buf) < sz + 2:
            chunk = conn.recv(4096)
            if not chunk:
                return bytes(out), False
            buf += chunk
        out.extend(buf[:sz])
        buf = buf[sz + 2:]


def start_origin():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port = srv.getsockname()[1]
    stop = threading.Event()
    lock = threading.Lock()
    records = []

    def handle(conn):
        try:
            conn.settimeout(4.0)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            idx = buf.index(b"\r\n\r\n")
            head = buf[:idx].decode("latin1")
            rest = buf[idx + 4:]
            lines = head.split("\r\n")
            parts = lines[0].split(" ")
            method = parts[0] if len(parts) > 0 else ""
            path = parts[1] if len(parts) > 1 else "/"
            hdrs = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()

            if path == "/healthz":
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                    b"Connection: close\r\n\r\nok"
                )
                return

            rec = {
                "method": method,
                "path": path,
                "expect": hdrs.get("expect", ""),
                "cl": hdrs.get("content-length", ""),
                "te": hdrs.get("transfer-encoding", ""),
                "body": b"",
                "completed": False,
            }

            if path == "/expect/reject417":
                with lock:
                    records.append(rec)
                conn.sendall(
                    b"HTTP/1.1 417 Expectation Failed\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: 10\r\n"
                    b"Connection: close\r\n\r\n"
                    b"reject-417"
                )
                return

            if path == "/expect/reject401":
                with lock:
                    records.append(rec)
                conn.sendall(
                    b"HTTP/1.1 401 Unauthorized\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: 10\r\n"
                    b"Connection: close\r\n\r\n"
                    b"reject-401"
                )
                return

            if path in ("/expect/accept", "/expect/double100",
                        "/expect/double100-split", "/expect/silent"):
                if path == "/expect/accept":
                    if hdrs.get("expect", "").lower() == "100-continue":
                        conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                elif path == "/expect/double100":
                    conn.sendall(
                        b"HTTP/1.1 100 Continue\r\n\r\n"
                        b"HTTP/1.1 100 Continue\r\n\r\n"
                    )
                elif path == "/expect/double100-split":
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                # /expect/silent intentionally sends NO 100 Continue!

                if "chunked" in hdrs.get("transfer-encoding", "").lower():
                    body, completed = decode_chunked_from_sock(conn, rest)
                else:
                    cl = int(hdrs["content-length"]) if hdrs.get("content-length", "").isdigit() else 0
                    body = rest
                    while len(body) < cl:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        body += chunk
                    completed = len(body) >= cl
                    body = body[:cl]

                rec["body"] = body
                rec["completed"] = completed
                with lock:
                    records.append(rec)
                if not completed:
                    return
                if path == "/expect/double100-split":
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                resp_body = (
                    f"expect={rec['expect']}|body={body.decode('latin1')}"
                ).encode("latin1")
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    f"Content-Length: {len(resp_body)}\r\n"
                    f"Connection: close\r\n\r\n".encode("ascii")
                    + resp_body
                )
                return

            with lock:
                records.append(rec)
            resp_body = f"expect={rec['expect']}|ok".encode("ascii")
            conn.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                f"Content-Length: {len(resp_body)}\r\n"
                f"Connection: close\r\n\r\n".encode("ascii")
                + resp_body
            )
        except Exception:
            pass
        finally:
            conn.close()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return srv, port, stop, lock, records


def read_all(sock, timeout=2.0):
    sock.settimeout(timeout)
    out = bytearray()
    while True:
        try:
            chunk = sock.recv(8192)
            if not chunk:
                break
            out.extend(chunk)
        except socket.timeout:
            break
    return bytes(out)


def read_exact_interim(sock, timeout=2.0):
    interim = b"HTTP/1.1 100 Continue\r\n\r\n"
    sock.settimeout(timeout)
    got = bytearray()
    while len(got) < len(interim):
        chunk = sock.recv(len(interim) - len(got))
        if not chunk:
            break
        got.extend(chunk)
    return bytes(got)


def make_self_signed_cert(tmp_dir):
    cert = tmp_dir / "cert.pem"
    key = tmp_dir / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(key), "-out", str(cert),
            "-days", "1", "-nodes", "-subj", "/CN=localhost",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return cert, key


def main():
    srv, origin_port, stop, rec_lock, records = start_origin()
    port = free_port()
    tls_port = free_port()
    interim = b"HTTP/1.1 100 Continue\r\n\r\n"

    def clear_records():
        with rec_lock:
            records.clear()

    def get_records():
        with rec_lock:
            return list(records)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        root = tmp_path / "www"
        root.mkdir()
        (root / "range100.txt").write_bytes(b"A" * 100)
        conf = tmp_path / "magnus.conf"
        conf.write_text(
            f"port = {port}\n"
            f"root = {root}\n"
            f"access_log = off\n"
            f"upstream = 127.0.0.1:{origin_port}\n"
            f"health_check_interval_seconds = 3600\n"
        )

        proc = subprocess.Popen(
            [str(MAGNUS), "--config", str(conf)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.02)
            else:
                raise RuntimeError("magnus failed to start")
            time.sleep(0.05)
            if sys.argv[1:] == ["--rt212"]:
                # No negotiation remains after the complete upload arrives.
                for suffix in ("double100", "double100-split"):
                    with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                        s.sendall(
                            f"POST /proxy/expect/{suffix} HTTP/1.1\r\n".encode()
                            + b"Host: example.com\r\nExpect: 100-continue\r\n"
                            b"Content-Length: 5\r\nConnection: close\r\n\r\nhello"
                        )
                        wire = read_all(s)
                    assert wire.startswith(b"HTTP/1.1 200 "), wire
                    assert b"expect=|body=hello" in wire, wire
                print("test-rt212: PASS")
                return


            # ---- Group 1: H1 Proxy Expect: 100-continue origin consistency ----
            # 1a. Proxy reject417 (CL & chunked): NO 100 Continue, immediate 417
            for framing in ("Content-Length: 5", "Transfer-Encoding: chunked"):
                clear_records()
                with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                    s.sendall(
                        f"POST /proxy/expect/reject417 HTTP/1.1\r\n"
                        f"Host: example.com\r\n"
                        f"Expect: 100-continue\r\n"
                        f"{framing}\r\n"
                        f"Connection: close\r\n\r\n".encode("ascii")
                    )
                    wire = read_all(s, timeout=1.5)
                assert wire.startswith(b"HTTP/1.1 417 "), (framing, wire)
                assert b"100 Continue" not in wire, (framing, wire)
                assert wire.endswith(b"reject-417"), (framing, wire)
                recs = get_records()
                assert len(recs) == 1 and recs[0]["expect"].lower() == "100-continue", recs

            # 1b. Proxy reject401 (CL & chunked): NO 100 Continue, immediate 401
            for framing in ("Content-Length: 5", "Transfer-Encoding: chunked"):
                clear_records()
                with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                    s.sendall(
                        f"POST /proxy/expect/reject401 HTTP/1.1\r\n"
                        f"Host: example.com\r\n"
                        f"Expect: 100-Continue\r\n"
                        f"{framing}\r\n"
                        f"Connection: close\r\n\r\n".encode("ascii")
                    )
                    wire = read_all(s, timeout=1.5)
                assert wire.startswith(b"HTTP/1.1 401 "), (framing, wire)
                assert b"100 Continue" not in wire, (framing, wire)
                assert wire.endswith(b"reject-401"), (framing, wire)
                recs = get_records()
                assert len(recs) == 1 and recs[0]["expect"].lower() == "100-continue", recs

            # 1c. Proxy accept (CL & chunked, including duplicate valid Expect)
            for hdrs, framing, payload, want_body in [
                ("Expect: 100-continue\r\n", "Content-Length: 5", b"hello", b"hello"),
                ("Expect: 100-Continue\r\nExpect: 100-continue\r\n",
                 "Content-Length: 5", b"world", b"world"),
                ("Expect: 100-continue\r\n", "Transfer-Encoding: chunked",
                 b"5\r\nchunk\r\n0\r\n\r\n", b"chunk"),
            ]:
                clear_records()
                with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                    s.sendall(
                        f"POST /proxy/expect/accept HTTP/1.1\r\n"
                        f"Host: example.com\r\n{hdrs}{framing}\r\n"
                        f"Connection: close\r\n\r\n".encode("ascii")
                    )
                    got_interim = read_exact_interim(s, timeout=1.5)
                    assert got_interim == interim, (framing, got_interim)
                    s.sendall(payload)
                    rest = read_all(s, timeout=1.5)
                assert rest.startswith(b"HTTP/1.1 200 "), (framing, rest)
                assert b"100 Continue" not in rest, (framing, rest)
                assert (b"expect=100-continue|body=" + want_body) in rest, (framing, rest)

            # 1d. Proxy double100 (coalesced AND split): client sees EXACTLY ONE 100
            for path in ("/proxy/expect/double100", "/proxy/expect/double100-split"):
                clear_records()
                with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                    s.sendall(
                        f"POST {path} HTTP/1.1\r\nHost: example.com\r\n"
                        f"Expect: 100-continue\r\nContent-Length: 5\r\n"
                        f"Connection: close\r\n\r\n".encode("ascii")
                    )
                    got_interim = read_exact_interim(s, timeout=1.5)
                    assert got_interim == interim, (path, got_interim)
                    s.sendall(b"hello")
                    rest = read_all(s, timeout=1.5)
                assert rest.startswith(b"HTTP/1.1 200 "), (path, rest)
                assert b"100 Continue" not in rest, (path, rest)
                assert b"body=hello" in rest, (path, rest)

            # 1e. Silent non-100-aware origin: RFC 9110 10.1.1 fallback (~1s)
            clear_records()
            with socket.create_connection(("127.0.0.1", port), timeout=4) as s:
                t0 = time.monotonic()
                s.sendall(
                    b"POST /proxy/expect/silent HTTP/1.1\r\nHost: example.com\r\n"
                    b"Expect: 100-continue\r\nContent-Length: 6\r\n"
                    b"Connection: close\r\n\r\n"
                )
                got_interim = read_exact_interim(s, timeout=3.5)
                elapsed = time.monotonic() - t0
                assert got_interim == interim, (elapsed, got_interim)
                assert elapsed >= 0.99, f"fallback fired too early: {elapsed:.2f}s"
                s.sendall(b"silent")
                rest = read_all(s, timeout=2.0)
            assert rest.startswith(b"HTTP/1.1 200 ") and b"body=silent" in rest, rest

            # 1f. Malformed / oversized chunk AFTER origin 100 Continue -> 400 / 413
            for bad_chunk, want_st in [(b"z\r\n", b"400"), (b"100001\r\n", b"413")]:
                clear_records()
                with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                    s.sendall(
                        b"POST /proxy/expect/accept HTTP/1.1\r\nHost: example.com\r\n"
                        b"Expect: 100-continue\r\nTransfer-Encoding: chunked\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                    assert read_exact_interim(s, timeout=1.5) == interim
                    s.sendall(bad_chunk)
                    rest = read_all(s, timeout=1.5)
                assert rest.startswith(b"HTTP/1.1 " + want_st + b" "), (bad_chunk, rest)
                time.sleep(0.05)
                recs = get_records()
                assert all(not r["completed"] for r in recs), recs

            # 1g. Body already sent with headers: skips 100, strips Expect
            clear_records()
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(
                    b"POST /proxy/expect/accept HTTP/1.1\r\nHost: example.com\r\n"
                    b"Expect: 100-continue\r\nContent-Length: 5\r\n"
                    b"Connection: close\r\n\r\nhello"
                )
                wire = read_all(s, timeout=1.5)
            assert wire.startswith(b"HTTP/1.1 200 ") and b"100 Continue" not in wire, wire
            assert b"expect=|body=hello" in wire, wire

            # ---- Group 2: Unsupported & duplicate Expect -> 417 (H1) ----
            h1_417_cases = [
                ("static GET bogus",
                 b"GET /range100.txt HTTP/1.1\r\nHost: example.com\r\n"
                 b"Expect: 200-bogus\r\nConnection: close\r\n\r\n"),
                ("proxy GET bogus",
                 b"GET /proxy/expect/accept HTTP/1.1\r\nHost: example.com\r\n"
                 b"Expect: 200-bogus\r\nConnection: close\r\n\r\n"),
                ("dup bogus+100 CL no-body",
                 b"POST /proxy/expect/accept HTTP/1.1\r\nHost: example.com\r\n"
                 b"Expect: bogus\r\nExpect: 100-continue\r\n"
                 b"Content-Length: 5\r\nConnection: close\r\n\r\n"),
                ("dup 100+bogus CL no-body",
                 b"POST /proxy/expect/accept HTTP/1.1\r\nHost: example.com\r\n"
                 b"Expect: 100-continue\r\nExpect: bogus\r\n"
                 b"Content-Length: 5\r\nConnection: close\r\n\r\n"),
                ("dup bogus+100 chunked no-body",
                 b"POST /proxy/expect/accept HTTP/1.1\r\nHost: example.com\r\n"
                 b"Expect: bogus\r\nExpect: 100-continue\r\n"
                 b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"),
                ("comma 100,bogus",
                 b"POST /proxy/expect/accept HTTP/1.1\r\nHost: example.com\r\n"
                 b"Expect: 100-continue, bogus\r\n"
                 b"Content-Length: 5\r\nConnection: close\r\n\r\n"),
                ("empty Expect",
                 b"GET /range100.txt HTTP/1.1\r\nHost: example.com\r\n"
                 b"Expect: \r\nConnection: close\r\n\r\n"),
                ("OPTIONS * bogus",
                 b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n"
                 b"Expect: 200-bogus\r\nConnection: close\r\n\r\n"),
            ]
            for label, req in h1_417_cases:
                clear_records()
                with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                    s.sendall(req)
                    wire = read_all(s, timeout=1.0)
                assert wire.startswith(b"HTTP/1.1 417 "), (label, wire)
                assert b"100 Continue" not in wire, (label, wire)
                assert get_records() == [], (label, get_records())

            # Negative controls on H1
            # HTTP/1.0 + Expect: 100-continue -> no 100 Continue, 200 OK
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(
                    b"GET /range100.txt HTTP/1.0\r\nHost: example.com\r\n"
                    b"Expect: 100-continue\r\n\r\n"
                )
                wire = read_all(s, timeout=1.5)
            assert wire.startswith(b"HTTP/1.1 200 ") and b"100 Continue" not in wire, wire

            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(
                    b"POST /proxy/expect/accept HTTP/1.0\r\nHost: example.com\r\n"
                    b"Expect: 100-continue\r\nContent-Length: 4\r\n\r\nbody"
                )
                wire = read_all(s, timeout=1.5)
            assert wire.startswith(b"HTTP/1.1 200 ") and b"100 Continue" not in wire, wire

            # Static POST + Expect: 100-continue -> immediate 405 without 100
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(
                    b"POST /range100.txt HTTP/1.1\r\nHost: example.com\r\n"
                    b"Expect: 100-continue\r\nContent-Length: 5\r\n"
                    b"Connection: close\r\n\r\n"
                )
                wire = read_all(s, timeout=1.5)
            assert wire.startswith(b"HTTP/1.1 405 ") and b"100 Continue" not in wire, wire

            # Bodyless GET + Expect: 100-continue -> 200, no 100, Expect stripped
            clear_records()
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(
                    b"GET /proxy/plain HTTP/1.1\r\nHost: example.com\r\n"
                    b"Expect: 100-continue\r\nConnection: close\r\n\r\n"
                )
                wire = read_all(s, timeout=1.5)
            assert wire.startswith(b"HTTP/1.1 200 ") and b"100 Continue" not in wire, wire
            assert b"expect=|ok" in wire, wire

            # ---- Group 3: HTTP/2 (h2c) Expect 100-continue & 417 ----
            # 3a. H2 proxy reject417 & reject401 (both with CL and without CL)
            for path, want in [
                ("/proxy/expect/reject417", "417"),
                ("/proxy/expect/reject401", "401"),
            ]:
                for cl_val in ("5", None):
                    clear_records()
                    fields = [
                        (":method", "POST"), (":scheme", "http"),
                        (":authority", "example.com"), (":path", path),
                        ("expect", "100-continue"),
                    ]
                    if cl_val is not None:
                        fields.append(("content-length", cl_val))
                    with h2_open(port) as s:
                        s.sendall(h2_frame(1, 4, 1, b"".join(hpack_lit(*kv) for kv in fields)))
                        sts, body, _ = h2_read_stream(s, sid=1, timeout=1.0, stop_on_end=True)
                    assert sts == [want], (path, cl_val, sts, body)
                    assert body == f"reject-{want}".encode("ascii"), (path, cl_val, body)
                    recs = get_records()
                    assert len(recs) == 1 and recs[0]["expect"].lower() == "100-continue", recs

            # 3b. H2 proxy accept & double100 (both with CL and without CL)
            for path in ("/proxy/expect/accept", "/proxy/expect/double100",
                         "/proxy/expect/double100-split"):
                for cl_val in ("5", None):
                    clear_records()
                    fields = [
                        (":method", "POST"), (":scheme", "http"),
                        (":authority", "example.com"), (":path", path),
                        ("expect", "100-continue"),
                    ]
                    if cl_val is not None:
                        fields.append(("content-length", cl_val))
                    with h2_open(port) as s:
                        s.sendall(h2_frame(1, 4, 1, b"".join(hpack_lit(*kv) for kv in fields)))
                        sts1, _, _ = h2_read_stream(s, sid=1, timeout=0.5)
                        assert sts1 == ["100"], (path, cl_val, sts1)
                        s.sendall(h2_frame(0, 1, 1, b"h2pay"))
                        sts2, body, _ = h2_read_stream(s, sid=1, timeout=1.5, stop_on_end=True)
                    assert sts2 == ["200"], (path, cl_val, sts2, body)
                    assert b"expect=100-continue|body=h2pay" in body, (path, cl_val, body)

            # 3c. H2 unsupported & duplicate Expect -> immediate 417
            h2_417_cases = [
                ("static GET bogus",
                 [(":method", "GET"), (":scheme", "http"),
                  (":authority", "example.com"), (":path", "/range100.txt"),
                  ("expect", "200-bogus")], 5),
                ("dup bogus+100 open POST",
                 [(":method", "POST"), (":scheme", "http"),
                  (":authority", "example.com"), (":path", "/proxy/expect/accept"),
                  ("expect", "bogus"), ("expect", "100-continue"),
                  ("content-length", "5")], 4),
                ("dup 100+bogus open POST",
                 [(":method", "POST"), (":scheme", "http"),
                  (":authority", "example.com"), (":path", "/proxy/expect/accept"),
                  ("expect", "100-continue"), ("expect", "bogus"),
                  ("content-length", "5")], 4),
            ]
            for label, fields, flags in h2_417_cases:
                clear_records()
                with h2_open(port) as s:
                    s.sendall(h2_frame(1, flags, 1, b"".join(hpack_lit(*kv) for kv in fields)))
                    sts, _, _ = h2_read_stream(s, sid=1, timeout=1.0, stop_on_end=True)
                assert sts == ["417"], (label, sts)
                assert get_records() == [], (label, get_records())

            # ---- Group 4: HTTP/3 unsupported Expect -> 417 (when built) ----
            if HTTP3 and H3_CLIENT.exists():
                cert, key = make_self_signed_cert(tmp_path)
                udp_port = free_udp_port()
                h3_conf = tmp_path / "h3.conf"
                h3_conf.write_text(
                    f"port = {tls_port}\n"
                    f"listen_address = 127.0.0.1\n"
                    f"root = {root}\n"
                    f"access_log = off\n"
                    f"upstream = 127.0.0.1:{origin_port}\n"
                    f"health_check_interval_seconds = 3600\n"
                    f"tls_cert = {cert}\n"
                    f"tls_key = {key}\n"
                    f"quic_listen = {udp_port}\n"
                )
                h3_proc = subprocess.Popen(
                    [str(MAGNUS), "--config", str(h3_conf)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                try:
                    for _ in range(100):
                        try:
                            with socket.create_connection(("127.0.0.1", tls_port), timeout=0.2):
                                break
                        except OSError:
                            time.sleep(0.02)
                    else:
                        raise RuntimeError("H3 magnus failed to start")
                    time.sleep(0.05)
                    for method, path, no_fin, val, want in [
                        ("GET", "/range100.txt", None, "200-bogus", "417"),
                        ("POST", "/proxy/expect/accept", "hold", "200-bogus", "417"),
                        ("POST", "/proxy/expect/accept", "hold", "100-continue", "405"),
                    ]:
                        env = os.environ.copy()
                        env["QUIC_INSECURE"] = "1"
                        env["QUIC_DEADLINE_SECONDS"] = "5"
                        env["QUIC_METHOD"] = method
                        env["QUIC_EXTRA_HEADER_NAME"] = "expect"
                        env["QUIC_EXTRA_HEADER_VALUE"] = val
                        if no_fin:
                            env["QUIC_NO_FIN"] = no_fin
                        else:
                            env.pop("QUIC_NO_FIN", None)
                        res = subprocess.run(
                            [str(H3_CLIENT), "127.0.0.1", str(udp_port), path],
                            env=env, capture_output=True, text=True, timeout=10,
                        )
                        assert res.returncode == 0, (method, path, val, res.stdout, res.stderr)
                        info = {}
                        for ln in res.stdout.splitlines():
                            if ": " in ln:
                                k, v = ln.split(": ", 1)
                                info[k.strip()] = v.strip()
                        assert info.get("status") == want, (method, path, val, info, res.stderr)
                finally:
                    h3_proc.terminate()
                    try:
                        h3_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        h3_proc.kill()
                        h3_proc.wait(timeout=5)

            print("test-rt181: PASS")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            stop.set()
            srv.close()


if __name__ == "__main__":
    main()
