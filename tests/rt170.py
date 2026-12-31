"""RT-170 wire checks using the shadow QPACK fixture."""
import os
import socket
import ssl
import subprocess
import sys

tls, quic, client = sys.argv[1:]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["h2"])


def h2(name, value):
    def literal(data):
        return bytes([len(data)]) + data

    block = (b"\x82\x87\x01" + literal(b"localhost") + b"\x04"
             + literal(b"/hello.txt") + b"\0" + literal(name) + literal(value))
    with socket.create_connection(("127.0.0.1", int(tls)), 4) as sock, \
            ctx.wrap_socket(sock, server_hostname="localhost") as conn, \
            conn.makefile("rb") as reader:
        conn.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                     + b"\0\0\0\x04" + bytes(5) + len(block).to_bytes(3, "big")
                     + b"\x01\x05\0\0\0\x01" + block)
        while True:
            hdr = reader.read(9)
            assert len(hdr) == 9
            data = reader.read(int.from_bytes(hdr[:3], "big"))
            if hdr[5:] == b"\0\0\0\x01":
                if hdr[3] == 3:
                    return "reset" if data == b"\0\0\0\x01" else data.hex()
                if hdr[3] == 1:
                    return "200" if data.startswith(b"\x88") else data.hex()


def h3(name, value):
    env = dict(os.environ, QUIC_AUTHORITY="localhost", QUIC_HDR_ESCAPES="1", QUIC_REPORT_RESET="1",
               QUIC_EXTRA_HEADER_NAME=name.decode(), QUIC_DEADLINE_SECONDS="3",
               QUIC_EXTRA_HEADER_VALUE="".join("\\x%02x" % x for x in value))
    run = subprocess.run([client, "127.0.0.1", quic, "/hello.txt"],
                         env=env, capture_output=True, timeout=6)
    if b"reset-code: 270\n" in run.stdout and b"status: 200" not in run.stdout:
        return "reset"
    return "200" if b"status: 200\n" in run.stdout else repr((run.returncode, run.stderr, run.stdout))


errors = []
for probe in (h2, h3):
    for name in (b"x-test", b"cookie", b"user-agent", b"forwarded"):
        for byte in (0, 1, 10, 11, 12, 13, 31, 127, 9, 128, 255):
            got = probe(name, b"a=" + bytes([byte]) + b"b")
            if got != ("200" if byte in (9, 128, 255) else "reset"):
                errors.append((probe.__name__, name, byte, got))
assert not errors, errors
