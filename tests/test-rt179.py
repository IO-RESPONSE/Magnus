"""TLS H1 static ranges must end at the advertised byte, even before EOF."""
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path


DATA = bytes(range(250)) * 40


def response(sock, stream, spec, start, end, keep=False, encoding="identity"):
    mode = "keep-alive" if keep else "close"
    sock.sendall((f"GET /big.txt HTTP/1.1\r\nHost: localhost\r\n"
                  f"Range: bytes={spec}\r\nAccept-Encoding: {encoding}\r\n"
                  f"Connection: {mode}\r\n\r\n").encode("ascii"))
    status = stream.readline(512)
    partial = (start, end) != (0, len(DATA))
    assert status.startswith(b"HTTP/1.1 206 " if partial else b"HTTP/1.1 200 "), status
    headers = {}
    while (line := stream.readline(8192)) != b"\r\n":
        name, value = line.split(b":", 1)
        headers[name.lower()] = value.strip()
    assert int(headers[b"content-length"]) == end - start
    assert b"content-encoding" not in headers
    if partial:
        expected = f"bytes {start}-{end - 1}/{len(DATA)}".encode("ascii")
        assert headers[b"content-range"] == expected
    else:
        assert b"content-range" not in headers
    # Read through EOF on close. On reuse the next status must follow immediately.
    body = stream.read(end - start) if keep else stream.read()
    assert body == DATA[start:end], (spec, end - start, len(body))


def check(addr, ctx):
    with socket.create_connection(addr, 5) as raw, \
            ctx.wrap_socket(raw, server_hostname="localhost") as sock, \
            sock.makefile("rb") as stream:
        assert sock.selected_alpn_protocol() == "http/1.1"
        response(sock, stream, "0-9", 0, 10)
    with socket.create_connection(addr, 5) as raw, \
            ctx.wrap_socket(raw, server_hostname="localhost") as sock, \
            sock.makefile("rb") as stream:
        response(sock, stream, "0-9", 0, 10, keep=True)
        response(sock, stream, "37-5036", 37, 5037, keep=True, encoding="gzip")
        response(sock, stream, "-17", 9983, 10000, keep=True)
        response(sock, stream, "0-1,5-6", 0, len(DATA))


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp) / "public"
    root.mkdir()
    (root / "big.txt").write_bytes(DATA)
    cert, key = Path(tmp) / "cert", Path(tmp) / "key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE)
    context = ssl.create_default_context(cafile=str(cert))
    context.set_alpn_protocols(["http/1.1"])
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        address = probe.getsockname()
    with subprocess.Popen(["build/magnus", "--listen-address", address[0],
                           "--port", str(address[1]), "--root", root,
                           "--tls-cert", cert, "--tls-key", key]) as server:
        try:
            for attempt in range(100):
                if server.poll() is not None:
                    raise RuntimeError("Magnus exited during startup")
                try:
                    with socket.create_connection(address, 2):
                        break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise TimeoutError("Magnus startup")
            check(address, context)
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                raise
print("RT-179 TLS HTTP/1.1 ranges OK")
