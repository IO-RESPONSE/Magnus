"""RT-213. Observe the endpoint while requests overlap and after teardown."""
import http.client
import socket
import struct
import subprocess
import time
from contextlib import ExitStack

HOST = "127.0.0.1"


def gauge():
    conn = http.client.HTTPConnection(*address, timeout=3)
    try:
        conn.request("GET", "/metrics")
        lines = conn.getresponse().read().decode().splitlines()
        value, = [int(line.split()[-1]) for line in lines if line.startswith(key)]
        return value
    finally:
        conn.close()


def expect(label, count):
    deadline = time.monotonic() + 3
    while True:
        value = gauge()
        if value == count:
            print(label, value, flush=True)
            return
        if time.monotonic() >= deadline:
            raise AssertionError((label, value, count))
        time.sleep(0.02)


def frame(kind, flags, data):
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + struct.pack(">I", 1) + data


def start(h2=False):
    client = stack.enter_context(socket.create_connection(address, timeout=16))
    if h2:
        client.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes([0, 0, 0, 4]) +
                       bytes(5) + frame(1, 5, b"\x82\x86\x01\x09localhost\x04\x08/proxy/x"))
    else:
        client.sendall(b"GET /proxy/x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    while True:
        peer = stack.enter_context(listener.accept()[0])
        peer.settimeout(4)
        with peer.makefile("rb") as request:
            first = request.readline(8192)
            while True:
                line = request.readline(8192)
                if not line:
                    raise EOFError("upstream request")
                if line == b"\r\n":
                    break
        if first.startswith(b"GET /x "):
            break
        peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        peer.close()
    return client, peer


def finish(client, peer):
    peer.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
    response = http.client.HTTPResponse(client)
    response.begin()
    if response.read() != b"ok":
        raise AssertionError(response.status)


with ExitStack() as stack:
    listener = stack.enter_context(socket.socket())
    listener.bind((HOST, 0))
    listener.listen()
    listener.settimeout(4)
    endpoint = f"{HOST}:{listener.getsockname()[1]}"
    key = f'magnus_upstream_active_requests{{endpoint="{endpoint}"}} '
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        address = probe.getsockname()
    server = stack.enter_context(subprocess.Popen(
        ["./build/magnus", "--listen-address", HOST, "--port", str(address[1]),
         "--health-check-interval", "60", "--access-log", "off", "--upstream", endpoint], stdout=subprocess.DEVNULL))
    try:
        for _ in range(100):
            try:
                expect("idle", 0)
                break
            except ConnectionRefusedError:
                time.sleep(0.03)
        else:
            raise TimeoutError("startup")
        for case in ("success", "error", "timeout", "h2", "reset"):
            client, peer = start(case == "h2")
            expect(case + " active", 1)
            if case == "success":
                other = start()
                expect("normal overlap", 2)
                finish(client, peer)
                expect("normal survivor", 1)
                finish(*other)
            elif case in ("error", "timeout"):
                if case == "error":
                    peer.close()
                response = http.client.HTTPResponse(client)
                response.begin()
                print(case, response.status)
                if response.status < 500:
                    raise AssertionError(response.status)
                response.read()
            elif case == "h2":
                client.sendall(frame(3, 0, struct.pack(">I", 8)))
            else:
                other = start()
                expect("overlap", 2)
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                client.close()
                if peer.recv(1):
                    raise AssertionError("expected upstream EOF")
                expect("survivor", 1)
                finish(*other)
            expect(case + " done", 0)
            client.close()
            peer.close()
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            raise
