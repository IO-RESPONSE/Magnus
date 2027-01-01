"""RT-194. Check stream routing by observing which listener gets ClientHello."""
from contextlib import ExitStack
import selectors
import socket
import ssl
import subprocess
import time


def hello(host):
    # IDNA rejects empty labels. Substitute equal-length ASCII bytes in
    # a valid SNI so all TLS record and extension lengths stay intact.
    marker = b"x" * len(host)
    if len(marker) > 63:
        marker = marker[:40] + b"." + marker[41:]
    output = ssl.MemoryBIO()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.maximum_version = ssl.TLSVersion.TLSv1_2
    client = tls.wrap_bio(ssl.MemoryBIO(), output, server_hostname=marker.decode())
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    data = output.read()
    if data.count(marker) != 1:
        raise AssertionError("expected one SNI marker")
    return data.replace(marker, host.encode("ascii"))


with ExitStack() as stack:
    def listener():
        sock = stack.enter_context(socket.socket())
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        sock.settimeout(5)
        return sock

    default, wildcard, http, stream = (listener() for _ in range(4))
    routes = stack.enter_context(selectors.DefaultSelector())
    for backend in (default, wildcard):
        routes.register(backend, selectors.EVENT_READ)
    address = stream.getsockname()
    args = ["build/magnus", "--port", str(http.getsockname()[1]),
            "--stream-listen", str(address[1]),
            "--stream-upstream", f"127.0.0.1:{default.getsockname()[1]}",
            "--stream-sni-route", f"*.beta.example 127.0.0.1:{wildcard.getsockname()[1]}"]
    http.close()
    stream.close()
    with subprocess.Popen(args) as server:
        try:
            for host, expected in [
                ("svc.beta.example", wildcard), ("beta.example", default),
                ("a.b.beta.example", default), ("x.y.z.beta.example", default),
                ("S.BETA.Example.", wildcard), ("A.B.BETA.example.", default),
                (".beta.example", default), ("a..beta.example", default),
                ("svc.beta.example..", default),
                ("x" * 63 + ".beta.example", wildcard),
                ("x" * 64 + ".beta.example", default),
            ]:
                payload = hello(host)
                deadline = time.monotonic() + 5
                while True:
                    try:
                        conn = socket.create_connection(address, timeout=5)
                        break
                    except ConnectionRefusedError:
                        if server.poll() is not None or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.05)
                with conn:
                    conn.sendall(payload)
                    # TCP health probes connect and close without sending.
                    deadline = time.monotonic() + 5
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise AssertionError((host, "no ClientHello"))
                        received = False
                        for key, _ in routes.select(remaining):
                            with key.fileobj.accept()[0] as peer:
                                peer.settimeout(5)
                                data = peer.recv(len(payload), socket.MSG_WAITALL)
                            if not data:
                                continue
                            if key.fileobj is not expected or data != payload:
                                raise AssertionError((host, key.fileobj, len(data)))
                            received = True
                        if received:
                            break
                    print(host, "B2" if expected is wildcard else "B1")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                raise
