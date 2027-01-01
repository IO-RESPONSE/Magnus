"""RT-161. FastCGI/SCGI/uWSGI response anomaly handling (BB-63-03)."""

import http.client
import pathlib
import socket
import struct
import subprocess
import tempfile
import threading
import time


def fcgi_record(rtype, rid, content):
    return struct.pack("!BBHHBB", 1, rtype, rid, len(content), 0, 0) + content


def parse_fcgi_params(buf):
    params = {}
    i = 0
    while i < len(buf):
        if buf[i] & 0x80:
            nlen = struct.unpack("!I", buf[i:i + 4])[0] & 0x7FFFFFFF
            i += 4
        else:
            nlen = buf[i]
            i += 1
        if buf[i] & 0x80:
            vlen = struct.unpack("!I", buf[i:i + 4])[0] & 0x7FFFFFFF
            i += 4
        else:
            vlen = buf[i]
            i += 1
        name = buf[i:i + nlen].decode("latin1")
        i += nlen
        val = buf[i:i + vlen].decode("latin1")
        i += vlen
        params[name] = val
    return params


def cgi_payload(case):
    table = {
        "normal": (
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 5\r\n\r\nhello"
        ),
        "normal_no_cl": b"Content-Type: text/plain\r\n\r\nhello",
        "location_only": b"Location: https://example.test/next\r\n\r\n",
        "location_with_status": (
            b"Status: 301 Moved Permanently\r\n"
            b"Location: https://example.test/perm\r\n\r\n"
        ),
        "location_with_201": (
            b"Location: https://example.test/created\r\n"
            b"Status: 201 Created\r\n\r\n"
        ),
        "cl_short": (
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 100\r\n\r\nshort"
        ),
        "cl_over": (
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 2\r\n\r\nhello"
        ),
        "dup_cl": (
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 5\r\nContent-Length: 10\r\n\r\nhello"
        ),
        "dup_cl_same": (
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello"
        ),
        "cl_comma": (
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 5, 10\r\n\r\nhello"
        ),
        "cl_bad": (
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: abc\r\n\r\nhello"
        ),
        "head_zero_body": (
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 42\r\n\r\n"
        ),
        "head_mismatch_body": (
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 42\r\n\r\nhello"
        ),
        "status_304": (
            b"Status: 304 Not Modified\r\nContent-Length: 42\r\n\r\n"
        ),
        "te_chunked": (
            b"Status: 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ),
        "status_100": b"Status: 100 Continue\r\n\r\n",
        "dup_status": (
            b"Status: 200 OK\r\nStatus: 403 Forbidden\r\n\r\nhello"
        ),
    }
    return table[case]


def uwsgi_payload(case):
    table = {
        "normal": (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 5\r\n\r\nhello"
        ),
        "normal_no_cl": b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello",
        "http_10": (
            b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 5\r\n\r\nhello"
        ),
        "location_only": b"Location: https://example.test/next\r\n\r\n",
        "location_explicit_200": (
            b"HTTP/1.1 200 OK\r\nLocation: https://example.test/next\r\n\r\n"
        ),
        "uwsgi_cl_short": (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 100\r\n\r\nshort"
        ),
        "uwsgi_cl_over": (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 2\r\n\r\nhello"
        ),
        "uwsgi_dup_cl": (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 5\r\nContent-Length: 10\r\n\r\nhello"
        ),
        "uwsgi_dup_cl_same": (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello"
        ),
        "uwsgi_bad_http_ver": (
            b"HTTP/9.9 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
        ),
        "uwsgi_http_09": (
            b"HTTP/0.9 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
        ),
        "uwsgi_http_12": (
            b"HTTP/1.2 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
        ),
        "uwsgi_http_20": (
            b"HTTP/2.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
        ),
        "head_zero_body": (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 42\r\n\r\n"
        ),
        "head_mismatch_body": (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 42\r\n\r\nhello"
        ),
        "status_304": (
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n"
        ),
        "te_chunked": (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ),
        "te_truncated": (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"
        ),
        "status_101": b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        "cgi_status_only": b"Status: 403 Forbidden\r\n\r\n",
    }
    return table[case]


def handle_fcgi(conn):
    try:
        req_id = 1
        params_raw = b""
        while True:
            hdr = b""
            while len(hdr) < 8:
                c = conn.recv(8 - len(hdr))
                if not c:
                    return
                hdr += c
            _ver, rtype, rid, clen, plen, _res = struct.unpack("!BBHHBB", hdr)
            req_id = rid
            data = b""
            while len(data) < clen + plen:
                c = conn.recv(clen + plen - len(data))
                if not c:
                    return
                data += c
            if rtype == 4:
                params_raw += data[:clen]
            if rtype == 5 and clen == 0:
                break
        params = parse_fcgi_params(params_raw)
        case = params.get("REQUEST_URI", "/").rsplit("/", 1)[-1]
        payload = cgi_payload(case)
        end_body = struct.pack("!IBBBB", 0, 0, 0, 0, 0)
        conn.sendall(
            fcgi_record(6, req_id, payload)
            + fcgi_record(6, req_id, b"")
            + fcgi_record(3, req_id, end_body)
        )
    finally:
        conn.close()


def handle_scgi(conn):
    try:
        buf = b""
        while b":" not in buf:
            c = conn.recv(4096)
            if not c:
                return
            buf += c
        nlen_s, rest = buf.split(b":", 1)
        nlen = int(nlen_s)
        while len(rest) < nlen + 1:
            c = conn.recv(4096)
            if not c:
                return
            rest += c
        parts = rest[:nlen].split(b"\x00")
        params = {}
        for i in range(0, len(parts) - 1, 2):
            params[parts[i].decode("latin1")] = parts[i + 1].decode("latin1")
        case = params.get("REQUEST_URI", "/").rsplit("/", 1)[-1]
        conn.sendall(cgi_payload(case))
    finally:
        conn.close()


def handle_uwsgi(conn):
    try:
        buf = b""
        while len(buf) < 4:
            c = conn.recv(4 - len(buf))
            if not c:
                return
            buf += c
        _m1, dlen, _m2 = struct.unpack("<BHB", buf)
        rest = b""
        while len(rest) < dlen:
            c = conn.recv(dlen - len(rest))
            if not c:
                return
            rest += c
        params = {}
        i = 0
        while i + 2 <= len(rest):
            kl = struct.unpack("<H", rest[i:i + 2])[0]
            i += 2
            k = rest[i:i + kl].decode("latin1")
            i += kl
            vl = struct.unpack("<H", rest[i:i + 2])[0]
            i += 2
            v = rest[i:i + vl].decode("latin1")
            i += vl
            params[k] = v
        case = params.get("REQUEST_URI", "/").rsplit("/", 1)[-1]
        conn.sendall(uwsgi_payload(case))
    finally:
        conn.close()


def start_server(handler):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(32)
    port = s.getsockname()[1]

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                break
            threading.Thread(target=handler, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s, port


def raw_request(port, method, path):
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.settimeout(3.0)
        s.sendall(
            f"{method} {path} HTTP/1.1\r\nHost: alpha.test\r\n"
            f"Connection: close\r\n\r\n".encode()
        )
        out = b""
        while True:
            c = s.recv(4096)
            if not c:
                break
            out += c
    head, _, body = out.partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    return status, lines[0], headers, body


def main():
    fcgi_s, fcgi_p = start_server(handle_fcgi)
    scgi_s, scgi_p = start_server(handle_scgi)
    uwsgi_s, uwsgi_p = start_server(handle_uwsgi)
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp) / "root"
        root.mkdir()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        conf = pathlib.Path(tmp) / "rt161.conf"
        conf.write_text(
            f"port = {port}\n"
            f"root = {root}\n"
            "access_log = off\n"
            f"fastcgi_upstream = 127.0.0.1:{fcgi_p}\n"
            f"fastcgi_root = {root}\n"
            f"scgi_upstream = 127.0.0.1:{scgi_p}\n"
            f"scgi_root = {root}\n"
            f"uwsgi_upstream = 127.0.0.1:{uwsgi_p}\n"
            f"uwsgi_root = {root}\n"
            "route = path_prefix=/fcgi; action=fastcgi\n"
            "route = path_prefix=/scgi; action=scgi\n"
            "route = path_prefix=/uwsgi; action=uwsgi\n"
        )
        proc = subprocess.Popen(
            ["build/magnus", "--config", str(conf)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(100):
                try:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                    c.request("GET", "/healthz")
                    r = c.getresponse()
                    r.read()
                    c.close()
                    if r.status == 200:
                        break
                except OSError:
                    time.sleep(0.02)
            else:
                raise RuntimeError("Magnus startup timed out")

            # 1. Location-only without Status -> 302 Found (RFC 3875 6.2.3)
            for prefix in ("/fcgi", "/scgi", "/uwsgi"):
                st, line, hdrs, body = raw_request(port, "GET", f"{prefix}/location_only")
                assert st == 302, (prefix, line, hdrs, body)
                assert line == "HTTP/1.1 302 Found", (prefix, line)
                assert hdrs.get("location") == "https://example.test/next", hdrs
                assert hdrs.get("content-length") == "0" and body == b"", (hdrs, body)

            # Negative controls for Location: explicit status wins
            for prefix in ("/fcgi", "/scgi"):
                st, _, hdrs, _ = raw_request(port, "GET", f"{prefix}/location_with_status")
                assert st == 301 and hdrs.get("location") == "https://example.test/perm"
                st, _, hdrs, _ = raw_request(port, "GET", f"{prefix}/location_with_201")
                assert st == 201 and hdrs.get("location") == "https://example.test/created"
            st, _, hdrs, _ = raw_request(port, "GET", "/uwsgi/location_explicit_200")
            assert st == 200 and hdrs.get("location") == "https://example.test/next"

            # 2. Content-Length mismatch / duplicate / malformed -> 502 across all 3
            for prefix in ("/fcgi", "/scgi"):
                for case in ("cl_short", "cl_over", "dup_cl", "dup_cl_same",
                             "cl_comma", "cl_bad"):
                    st, line, _, body = raw_request(port, "GET", f"{prefix}/{case}")
                    assert st == 502, (prefix, case, line, body)
            for case in ("uwsgi_cl_short", "uwsgi_cl_over", "uwsgi_dup_cl",
                         "uwsgi_dup_cl_same"):
                st, line, _, body = raw_request(port, "GET", f"/uwsgi/{case}")
                assert st == 502, (case, line, body)

            # 3. uWSGI invalid HTTP versions -> 502; HTTP/1.0 & HTTP/1.1 -> 200
            for case in ("uwsgi_bad_http_ver", "uwsgi_http_09",
                         "uwsgi_http_12", "uwsgi_http_20"):
                st, line, _, _ = raw_request(port, "GET", f"/uwsgi/{case}")
                assert st == 502, (case, line)
            for case in ("normal", "normal_no_cl", "http_10"):
                st, _, hdrs, body = raw_request(port, "GET", f"/uwsgi/{case}")
                assert st == 200 and hdrs.get("content-length") == "5" and body == b"hello"

            # 4. Negative controls: normal CGI responses & RFC 9110 8.6 HEAD / 304
            for prefix in ("/fcgi", "/scgi"):
                for case in ("normal", "normal_no_cl"):
                    st, _, hdrs, body = raw_request(port, "GET", f"{prefix}/{case}")
                    assert st == 200 and hdrs.get("content-length") == "5" and body == b"hello"
            for prefix in ("/fcgi", "/scgi", "/uwsgi"):
                st, _, hdrs, body = raw_request(port, "HEAD", f"{prefix}/head_zero_body")
                assert st == 200 and hdrs.get("content-length") == "42" and body == b"", (
                    prefix, st, hdrs, body
                )
                st, _, _, _ = raw_request(port, "HEAD", f"{prefix}/head_mismatch_body")
                assert st == 502, (prefix, st)
                st, _, hdrs, body = raw_request(port, "GET", f"{prefix}/status_304")
                assert st == 304 and hdrs.get("content-length") == "42" and body == b"", (
                    prefix, st, hdrs, body
                )

            # 5. Existing 502 anomaly checks remain intact
            for prefix in ("/fcgi", "/scgi"):
                for case in ("te_chunked", "status_100", "dup_status"):
                    st, _, _, _ = raw_request(port, "GET", f"{prefix}/{case}")
                    assert st == 502, (prefix, case, st)
            # RT-201 accepts complete HTTP/1.1 chunks only on uWSGI.
            st, _, hdrs, body = raw_request(port, "GET", "/uwsgi/te_chunked")
            assert st == 200 and body == b"" and hdrs.get("content-length") == "0"
            assert "transfer-encoding" not in hdrs
            for case in ("te_truncated", "status_101", "cgi_status_only"):
                st, _, _, _ = raw_request(port, "GET", f"/uwsgi/{case}")
                assert st == 502, (case, st)

            print("test-rt161: ok")
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            fcgi_s.close()
            scgi_s.close()
            uwsgi_s.close()


if __name__ == "__main__":
    main()
