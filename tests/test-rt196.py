"""RT-196. Long HTTP header names (>= 67B) must not be silently dropped on FastCGI/SCGI/uWSGI."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time

EXTRA_KEYS = ()
FCGI_BEGIN_REQUEST = 1
FCGI_END_REQUEST = 3
FCGI_PARAMS = 4
FCGI_STDIN = 5
FCGI_STDOUT = 6

BOUNDARY_LENGTHS = (66, 67, 122, 123, 128, 256, 1024, 4000)


def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf.extend(chunk)
    return bytes(buf)


def decode_fcgi_params(data):
    out = {}
    wire_widths = {}
    i = 0
    n = len(data)
    while i < n:
        if data[i] & 0x80:
            name_len = struct.unpack("!I", data[i:i + 4])[0] & 0x7fffffff
            name_width = 4
            i += 4
        else:
            name_len = data[i]
            name_width = 1
            i += 1
        if data[i] & 0x80:
            val_len = struct.unpack("!I", data[i:i + 4])[0] & 0x7fffffff
            i += 4
        else:
            val_len = data[i]
            i += 1
        name = data[i:i + name_len].decode("latin1")
        i += name_len
        val = data[i:i + val_len].decode("latin1")
        i += val_len
        out[name] = val
        wire_widths[name] = name_width
    return out, wire_widths


def fcgi_record(rec_type, req_id, payload):
    return struct.pack("!BBHHBB", 1, rec_type, req_id, len(payload), 0, 0) + payload


def serve_fcgi(sock, stop_event):
    sock.settimeout(0.2)
    while not stop_event.is_set():
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with conn:
            conn.settimeout(5)
            while True:
                try:
                    hdr = recv_exact(conn, 8)
                except (EOFError, OSError):
                    break
                _ver, rtype, req_id, clen, plen, _res = struct.unpack("!BBHHBB", hdr)
                if clen:
                    recv_exact(conn, clen)
                if plen:
                    recv_exact(conn, plen)
                if rtype != FCGI_BEGIN_REQUEST:
                    break
                params_buf = bytearray()
                while True:
                    hdr = recv_exact(conn, 8)
                    _v, rt, _rid, cl, pl, _r = struct.unpack("!BBHHBB", hdr)
                    content = recv_exact(conn, cl) if cl else b""
                    if pl:
                        recv_exact(conn, pl)
                    if rt == FCGI_PARAMS:
                        if cl == 0:
                            break
                        params_buf.extend(content)
                while True:
                    hdr = recv_exact(conn, 8)
                    _v, rt, _rid, cl, pl, _r = struct.unpack("!BBHHBB", hdr)
                    if cl:
                        recv_exact(conn, cl)
                    if pl:
                        recv_exact(conn, pl)
                    if rt == FCGI_STDIN and cl == 0:
                        break
                params, wire_widths = decode_fcgi_params(bytes(params_buf))
                matched = {
                    k: {"v": v, "w": wire_widths[k]}
                    for k, v in params.items()
                    if k.startswith("HTTP_X_") or k in EXTRA_KEYS
                }
                body = json.dumps(matched, sort_keys=True).encode("ascii")
                resp = b"Status: 200 OK\r\nContent-Type: application/json\r\n\r\n" + body
                conn.sendall(
                    fcgi_record(FCGI_STDOUT, req_id, resp)
                    + fcgi_record(FCGI_STDOUT, req_id, b"")
                    + fcgi_record(FCGI_END_REQUEST, req_id, struct.pack("!IBBBB", 0, 0, 0, 0, 0))
                )


def serve_scgi(sock, stop_event):
    sock.settimeout(0.2)
    while not stop_event.is_set():
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with conn:
            conn.settimeout(5)
            prefix = bytearray()
            while True:
                ch = conn.recv(1)
                if not ch:
                    break
                if ch == b":":
                    break
                prefix.extend(ch)
            if not prefix:
                continue
            hdr_len = int(prefix.decode("ascii"))
            raw_hdrs = recv_exact(conn, hdr_len)
            comma = recv_exact(conn, 1)
            if comma != b",":
                continue
            parts = raw_hdrs.split(b"\x00")
            matched = {}
            for i in range(0, len(parts) - 1, 2):
                k = parts[i].decode("latin1")
                v = parts[i + 1].decode("latin1")
                if k.startswith("HTTP_X_") or k in EXTRA_KEYS:
                    matched[k] = v
            body = json.dumps(matched, sort_keys=True).encode("ascii")
            conn.sendall(
                b"Status: 200 OK\r\nContent-Type: application/json\r\n\r\n" + body
            )


def serve_uwsgi(sock, stop_event):
    sock.settimeout(0.2)
    while not stop_event.is_set():
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with conn:
            conn.settimeout(5)
            hdr = recv_exact(conn, 4)
            _m1, vars_size, _m2 = struct.unpack("<BHB", hdr)
            raw_vars = recv_exact(conn, vars_size)
            matched = {}
            i = 0
            while i < len(raw_vars):
                klen = struct.unpack("<H", raw_vars[i:i + 2])[0]
                i += 2
                k = raw_vars[i:i + klen].decode("latin1")
                i += klen
                vlen = struct.unpack("<H", raw_vars[i:i + 2])[0]
                i += 2
                v = raw_vars[i:i + vlen].decode("latin1")
                i += vlen
                if k.startswith("HTTP_X_") or k in EXTRA_KEYS:
                    matched[k] = v
            body = json.dumps(matched, sort_keys=True).encode("ascii")
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body
            )


def send_http(port, path, headers, host=None):
    lines = [f"GET {path} HTTP/1.1", "Host: " + (host or f"127.0.0.1:{port}")]
    for k, v in headers:
        lines.append(f"{k}: {v}")
    lines.append("Connection: close")
    req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        conn.settimeout(5)
        conn.sendall(req)
        chunks = []
        while True:
            data = conn.recv(8192)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        raise AssertionError(("incomplete HTTP response", raw[:200]))
    status_line = head.split(b"\r\n", 1)[0].decode("latin1")
    status_code = int(status_line.split(" ", 2)[1])
    return status_code, body


def main(trusted=None):
    with ExitStack() as stack:
        def bind_listener():
            s = stack.enter_context(socket.socket())
            s.bind(("127.0.0.1", 0))
            s.listen(16)
            return s

        fcgi_sock = bind_listener()
        scgi_sock = bind_listener()
        uwsgi_sock = bind_listener()
        http_probe = bind_listener()
        http_port = http_probe.getsockname()[1]
        http_probe.close()

        stop = threading.Event()
        threads = [
            threading.Thread(target=serve_fcgi, args=(fcgi_sock, stop), daemon=True),
            threading.Thread(target=serve_scgi, args=(scgi_sock, stop), daemon=True),
            threading.Thread(target=serve_uwsgi, args=(uwsgi_sock, stop), daemon=True),
        ]
        for t in threads:
            t.start()

        tmpdir = stack.enter_context(tempfile.TemporaryDirectory())
        (Path(tmpdir) / "app.php").write_text("ok")

        args = [
            "build/magnus",
            "--port", str(http_port),
            "--fastcgi-upstream", f"127.0.0.1:{fcgi_sock.getsockname()[1]}",
            "--fastcgi-root", tmpdir,
            "--scgi-upstream", f"127.0.0.1:{scgi_sock.getsockname()[1]}",
            "--scgi-root", tmpdir,
            "--uwsgi-upstream", f"127.0.0.1:{uwsgi_sock.getsockname()[1]}",
            "--uwsgi-root", tmpdir,
            "--route", "path_prefix=/app.php; action=fastcgi",
            "--route", "path_prefix=/scgi; action=scgi",
            "--route", "path_prefix=/uwsgi; action=uwsgi",
        ]
        if trusted:
            args.extend(["--trusted-proxies", "127.0.0.1/32"])
        server = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 5
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", http_port), timeout=1):
                        break
                except OSError:
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(server.stderr.read().decode("latin1"))
                    time.sleep(0.05)

            if trusted is not None:
                failures = []
                for path in ("/app.php", "/scgi", "/uwsgi"):
                    for name in ("vhost.example", "[2001:db8::1]"):
                        host = name + ":8443"
                        code, body = send_http(http_port, path, [
                            ("X-Forwarded-For", "203.0.113.9, 198.51.100.42"),
                            ("X-Forwarded-Proto", "https"),
                            ("X-Forwarded-Host", "fake.example"),
                            ("X-Forwarded-Port", "9999"),
                            ("X-Forwarded-Prefix", "/fake"),
                        ], host)
                        got = json.loads(body)
                        if path == "/app.php":
                            got = {k: v["v"] for k, v in got.items()}
                        expected = {"HTTP_HOST": host, "SERVER_NAME": name,
                                    "REMOTE_ADDR": "198.51.100.42" if trusted else "127.0.0.1"}
                        if trusted:
                            expected.update(HTTP_X_FORWARDED_FOR="198.51.100.42",
                                            HTTP_X_FORWARDED_PROTO="https")
                        if code != 200 or got != expected:
                            failures.append((path, code, got, expected))
                    for extra in ([("X-Forwarded-Proto", "http")],
                                  [("Connection", "X-Forwarded-Proto")]):
                        code, body = send_http(http_port, path, [
                            ("X-Forwarded-Proto", "https"), *extra], "example.org")
                        got = json.loads(body)
                        if code != 200 or "HTTP_X_FORWARDED_PROTO" in got:
                            failures.append((path, extra, code, got))
                if failures:
                    raise AssertionError(failures)
                print("RT-202 ok, trusted =", trusted)
                return

            # 1. FastCGI boundary lengths including 66->67B and FastCGI 3.4
            #    1-byte->4-byte nameLength (122->123B -> HTTP_* 127->128B).
            for nlen in BOUNDARY_LENGTHS:
                hname = "X-" + "a" * (nlen - 2)
                expected_key = "HTTP_X_" + "A" * (nlen - 2)
                expected_val = f"fcgi-{nlen}"
                code, body = send_http(http_port, "/app.php", [(hname, expected_val)])
                if code != 200:
                    raise AssertionError(("fastcgi status", nlen, code, body))
                got = json.loads(body.decode("ascii"))
                if got.get(expected_key) is None or got[expected_key]["v"] != expected_val:
                    raise AssertionError(("fastcgi mismatch", nlen, got))
                expected_width = 1 if len(expected_key) < 128 else 4
                if got[expected_key]["w"] != expected_width:
                    raise AssertionError((
                        "fastcgi nameLength width", nlen, len(expected_key),
                        expected_width, got[expected_key]["w"],
                    ))

            # 2. SCGI and uWSGI share magnus_http_cgi_http_meta().
            for proto_path, tag in (("/scgi", "scgi"), ("/uwsgi", "uwsgi")):
                for nlen in (66, 67, 123, 256, 4000):
                    hname = "X-" + "b" * (nlen - 2)
                    expected_key = "HTTP_X_" + "B" * (nlen - 2)
                    expected_val = f"{tag}-{nlen}"
                    code, body = send_http(http_port, proto_path, [(hname, expected_val)])
                    if code != 200:
                        raise AssertionError((tag, nlen, code, body))
                    got = json.loads(body.decode("ascii"))
                    if got.get(expected_key) != expected_val:
                        raise AssertionError((tag, nlen, got))

            # 3. Duplicate 130B header names combine in wire order with ", ".
            dup_lo = "x-" + "c" * 128
            dup_hi = "X-" + "C" * 128
            dup_key = "HTTP_X_" + "C" * 128
            code, body = send_http(http_port, "/app.php", [(dup_lo, "one"), (dup_hi, "two")])
            if code != 200:
                raise AssertionError(("dup status", code, body))
            got = json.loads(body.decode("ascii"))
            if got.get(dup_key, {}).get("v") != "one, two":
                raise AssertionError(("dup combine", got))

            # 4. Underscore in long header name stays policy-skipped while
            #    a valid 70B sibling is forwarded intact.
            bad_hdr = "X_" + "d" * 68
            good_hdr = "X-" + "e" * 68
            good_key = "HTTP_X_" + "E" * 68
            code, body = send_http(
                http_port, "/app.php", [(bad_hdr, "skip"), (good_hdr, "keep")]
            )
            if code != 200:
                raise AssertionError(("underscore status", code, body))
            got = json.loads(body.decode("ascii"))
            if list(got.keys()) != [good_key] or got[good_key]["v"] != "keep":
                raise AssertionError(("underscore policy", got))

            # 5. Header name exceeding proxy_fields (4 KiB) fails explicitly
            #    with 431 rather than silently dropping with 200 OK.
            over_hdr = "X-" + "f" * 4090  # 4092B name -> > 4096B with ": v\r\n\0"
            for proto_path in ("/app.php", "/scgi", "/uwsgi"):
                code, body = send_http(http_port, proto_path, [(over_hdr, "v")])
                if code != 431:
                    raise AssertionError(("over-ceiling status", proto_path, code, body))

            print("test-rt196: ok")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
            stop.set()
            fcgi_sock.close()
            scgi_sock.close()
            uwsgi_sock.close()
            for t in threads:
                t.join(timeout=2)


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["--rt202"]:
        EXTRA_KEYS = ("HTTP_HOST", "REMOTE_ADDR", "SERVER_NAME")
        main(True)
        main(False)
    else:
        main()
