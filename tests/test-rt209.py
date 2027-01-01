"""RT-209: resolve admin resources before checking methods."""
import http.client
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def check(address, method, path, expected, allow):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(address)
        client.sendall(f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n"
                       "Connection: close\r\n\r\n".encode("ascii"))
        with http.client.HTTPResponse(client, method=method) as response:
            response.begin()
            result = response.status, response.getheader("Allow")
            if result != (expected, allow):
                raise AssertionError(f"{method} {path}: {result}, expected {(expected, allow)}")


with tempfile.TemporaryDirectory() as root:
    address = str(Path(root) / "admin.sock")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = str(probe.getsockname()[1])
    with subprocess.Popen(["build/magnus", "--port", port, "--root", root,
                           "--admin-socket", address], stdout=subprocess.DEVNULL) as server:
        try:
            for attempt in range(100):
                if server.poll() is not None:
                    raise RuntimeError("admin server exited")
                if Path(address).is_socket():
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("admin socket")
            for method in ("POST", "DELETE", "OPTIONS", "TRACE", "GET", "HEAD"):
                check(address, method, "/missing", 404, None)
                check(address, method, "/metrics/extra", 404, None)
                for path in ("/healthz", "/metrics"):
                    if method in ("GET", "HEAD"):
                        check(address, method, path, 200, None)
                    else:
                        check(address, method, path, 405, "GET, HEAD")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                raise
