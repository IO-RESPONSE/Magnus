"""RT-195. SIGUSR2 must preserve the connection and both access records."""
from http.client import HTTPConnection
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time


def request(client, name):
    client.request("GET", "/" + name)
    response = client.getresponse()
    if response.status != 200 or response.read() != b"ok":
        raise AssertionError((name, response.status))


def check(root, supervised):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    names = ("before195.txt", "after195.txt")
    for name in names:
        (root / name).write_bytes(b"ok")
    cfg = root / "server.conf"
    cfg.write_text(f"listen_address = 127.0.0.1\nport = {port}\nroot = {root}\naccess_log = on\n")
    binary = Path("build/magnus").resolve()
    args = [binary, "--config", cfg]
    if supervised:
        args[0] = binary.with_name("magnusd")
        args.extend(["--magnus-binary", binary, "--socket", root / "d.sock",
                     "--audit-log", root / "audit", "--rollback-path", root / "rollback"])
    log = root / "stderr"
    client = HTTPConnection("127.0.0.1", port, timeout=5)
    with log.open("wb") as out, subprocess.Popen(
            args, stderr=out, start_new_session=True) as server:
        try:
            deadline = time.monotonic() + 5
            while True:
                try:
                    client.connect()
                    break
                except ConnectionRefusedError:
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError(log.read_bytes())
                    time.sleep(0.02)
            client.auto_open = False
            request(client, names[0])
            # Include the supervisor, worker and log cell in one delivery.
            os.killpg(server.pid, signal.SIGUSR2)
            time.sleep(0.1)
            if server.poll() is not None:
                raise AssertionError((server.returncode, log.read_bytes()))
            request(client, names[1])
            deadline = time.monotonic() + 5
            while True:
                data = log.read_bytes()
                if all(name.encode() in data for name in names):
                    break
                if server.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError((server.returncode, data))
                time.sleep(0.02)
        finally:
            client.close()
            server.terminate()
            try:
                server.wait(timeout=8)
            except subprocess.TimeoutExpired:
                os.killpg(server.pid, signal.SIGKILL)
                raise
        if server.returncode != 0:
            raise AssertionError(server.returncode)
    print("RT-195 passed", args[0])


for mode in (False, True):
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory), mode)
