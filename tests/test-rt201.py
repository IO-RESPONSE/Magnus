"""RT-201. Exercise the buffered gateways over real loopback sockets."""
import pathlib
import socket
import subprocess
import tempfile
import time


def run(root, backend, port):
    config = root / "gateway.conf"
    config.write_text(f"port = {port}\nroot = {root}\nmax_body_bytes = 65536\n" +
                      "".join(f"{proto}_upstream = 127.0.0.1:{backend.getsockname()[1]}\n"
                              f"{proto}_root = {root}\n"
                              f"route = path_prefix=/{proto}/; action={proto}\n"
                              for proto in ("scgi", "uwsgi")))
    addr = ("127.0.0.1", port)
    failures = []
    with subprocess.Popen(["build/magnus", "--config", config]) as server:
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(addr, 2):
                        break
                except ConnectionRefusedError:
                    if server.poll() is not None:
                        raise RuntimeError("gateway exited")
                    time.sleep(.03)

            def check(proto, label, wire, expected):
                with socket.create_connection(addr, 4) as client:
                    client.sendall(f"GET /{proto}/app HTTP/1.1\r\nHost: localhost\r\n"
                                   "Connection: close\r\n\r\n".encode())
                    with backend.accept()[0] as app:
                        app.settimeout(4)
                        data = b""
                        while True:
                            part = app.recv(4096)
                            assert part
                            data += part
                            if proto == "scgi":
                                prefix, sep, rest = data.partition(b":")
                                if sep and len(rest) >= int(prefix) + 1:
                                    break
                            elif len(data) >= 4 + int.from_bytes(data[1:3], "little"):
                                break
                        app.sendall(wire)
                    with client.makefile("rb") as response:
                        headers, sep, body = response.read().partition(b"\r\n\r\n")
                status = int(headers.split()[1])
                print(proto, label, status, len(body))
                if expected is None:
                    ok = status == 502
                else:
                    fields = headers.lower().split(b"\r\n")
                    ok = (status == 200 and sep and body == expected and
                          [f for f in fields if f.startswith(b"content-length:")] ==
                          [f"content-length: {len(expected)}".encode()] and
                          not any(f.startswith((b"transfer-encoding:", b"trailer:",
                                                b"x-end:")) for f in fields))
                if not ok:
                    failures.append((proto, label))

            http = b"HTTP/1.1 200 OK\r\n"
            te = b"Transfer-Encoding: chunked\r\n"
            chunks = b"3;id=1\r\na\x00b\r\n2\r\ncd\r\n0\r\nX-End: yes\r\n\r\n"
            for proto, start in (("scgi", b"Status: 200 OK\r\n"), ("uwsgi", http)):
                for size in (65000, 65536, 131072):
                    payload = b"S" * size
                    check(proto, size, start + f"Content-Length: {size}\r\n\r\n".encode()
                          + payload, payload)
            check("uwsgi", "chunks", http + te + b"Trailer: X-End\r\n\r\n" + chunks, b"a\x00bcd")
            check("uwsgi", "large", http + te + b"\r\n20000\r\n" + b"L" * 131072
                  + b"\r\n0\r\n\r\n", b"L" * 131072)
            check("uwsgi", "empty", http + te + b"\r\n0\r\n\r\n", b"")
            check("uwsgi", "truncated", http + te + b"\r\n3\r\nabc\r\n", None)
            check("uwsgi", "duplicate", http + te + te + b"\r\n" + chunks, None)
            check("uwsgi", "mixed", http + te + b"Content-Length: 5\r\n\r\n" + chunks, None)
            check("scgi", "cgi", te + b"\r\n" + chunks, None)
            assert not failures, failures
        finally:
            server.terminate()
            server.wait(timeout=5)


with tempfile.TemporaryDirectory() as directory, socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(4)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        frontend = probe.getsockname()[1]
    run(pathlib.Path(directory), listener, frontend)
