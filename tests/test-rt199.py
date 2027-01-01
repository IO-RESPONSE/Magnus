"""RT-199: observe actual HTTP probes across a three-second cooldown."""
import socket
import subprocess
import tempfile
import time
from pathlib import Path

with tempfile.TemporaryDirectory() as work, socket.socket() as backend:
    backend.bind(("127.0.0.1", 0))
    backend.listen()
    backend.settimeout(8)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    cfg = Path(work) / "gateway.conf"
    cfg.write_text(f"""port = {port}
root = {work}
upstream = 127.0.0.1:{backend.getsockname()[1]}:1
health_check_interval_seconds = 1
health_check_failure_threshold = 2
health_check_cooldown_seconds = 3
health_check_path = /hc
""")
    with subprocess.Popen(["./build/magnus", "--config", cfg],
                          stdout=subprocess.DEVNULL) as proc:
        try:
            for status in ("500 Error", "500 Error", "200 OK"):
                conn, _ = backend.accept()
                with conn:
                    conn.settimeout(2)
                    with conn.makefile("rb") as request:
                        assert request.readline(4096).startswith(b"GET /hc ")
                        while True:
                            line = request.readline(4096)
                            assert line
                            if line == b"\r\n":
                                break
                    now = time.monotonic()
                    if status == "200 OK":
                        gap = now - failed
                        print(f"RT-199 probe gap {gap:.3f}s", flush=True)
                        assert gap >= 2.999  # millisecond timestamp truncation
                    failed = now
                    conn.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
