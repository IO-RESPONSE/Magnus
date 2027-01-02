"""RT-214 advisory permissions across check, start, reload and supervisor."""
import socket
import signal
import subprocess as sp
import tempfile
import time
from pathlib import Path


def wait_for(proc, path, token):
    for _ in range(250):
        if path.exists() and token in path.read_text():
            return
        if proc.poll() is not None:
            break
        time.sleep(0.04)
    raise RuntimeError((token, path, path.read_text() if path.exists() else ""))


def verify(log, conf_mode, key_mode):
    for path, mode, mask in [(conf, conf_mode, 0o022), (key, key_mode, 0o066)]:
        records = [line for line in log.splitlines()
                   if "unsafe permissions" in line and str(path) in line]
        if bool(records) != bool(mode & mask) or any(
                f"{mode:04o}" not in line for line in records):
            raise AssertionError((path, oct(mode), log))


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    conf, key, cert, err, audit = (root / n for n in
                                  ("conf", "key", "cert", "err", "audit"))
    sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=localhost", "-days", "365", "-keyout", key,
            "-out", cert], check=True, stderr=sp.PIPE)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    conf.write_text(f"port = {port}\ntls_cert = {cert}\ntls_key = {key}\n")
    for cm, km in [(0o666, 0o666), (0o600, 0o600), (0o644, 0o600),
                   (0o620, 0o640), (0o602, 0o604), (0o644, 0o620),
                   (0o644, 0o602)]:
        conf.chmod(cm)
        key.chmod(km)
        result = sp.run(["build/magnusctl", "check", conf], check=True,
                        capture_output=True, text=True)
        verify(result.stderr, cm, km)

    conf.chmod(0o666)
    key.chmod(0o644)
    with err.open("w") as stream, sp.Popen(
            ["build/magnus", "--config", conf], stderr=stream) as proc:
        try:
            wait_for(proc, err, "listening on")
            start = err.read_text()
            verify(start, 0o666, 0o644)
            conf.chmod(0o620)
            key.chmod(0o604)
            proc.send_signal(signal.SIGHUP)
            wait_for(proc, err, "reload applied")
            verify(err.read_text()[len(start):], 0o620, 0o604)
        finally:
            proc.terminate()
    with err.open("w") as stream, sp.Popen(
            ["build/magnusd", "--config", conf, "--magnus-binary",
             Path("build/magnus").resolve(), "--socket", root / "sock",
             "--audit-log", audit], stderr=stream) as proc:
        try:
            wait_for(proc, audit, "action=start")
            verify(audit.read_text(), 0o620, 0o604)
        finally:
            proc.terminate()
print("RT-214 permissions passed")
