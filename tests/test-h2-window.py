"""RT-193. Stall a real response after one byte until stream 3 is reset."""
import os
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

PORT = int(os.getenv("MAGNUS_TEST_PORT", "19080")) + 241
ADDR = ("127.0.0.1", PORT)
BODY = b"healthy stream"
# HPACK GET, http, :authority localhost, :path /ok.txt
GET = b"\x82\x86\x01\x09localhost\x04\x07/ok.txt"


def frame(kind, sid, data, flags=0):
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + sid.to_bytes(4, "big") + data


def update(sid, amount):
    return frame(8, sid, amount.to_bytes(4, "big"))


class WindowTest(unittest.TestCase):
    def receive(self, reader):
        header = reader.read(9)
        self.assertEqual(len(header), 9)
        size = int.from_bytes(header[:3], "big")
        payload = reader.read(size)
        self.assertEqual(len(payload), size)
        return header[3], header[4], int.from_bytes(header[5:], "big"), payload

    def check_window(self, sid, amount, error):
        with socket.create_connection(ADDR, timeout=3) as sock, sock.makefile("rb") as reader:
            sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
                         frame(4, 0, b"\x00\x04\0\0\0\1") +
                         frame(1, 1, GET, 5) + frame(1, 3, GET, 4))
            body = b""
            reset = False
            for _ in range(32):
                kind, flags, stream, data = self.receive(reader)
                if kind == 4 and not flags & 1:
                    sock.sendall(frame(4, 0, b"", 1))
                elif kind == 7:
                    code = int.from_bytes(data[4:8], "big")
                    self.assertEqual(sid, 0, f"unexpected GOAWAY {code} {data[8:]!r}")
                    self.assertEqual(code, error)
                    return
                elif kind == 3:
                    self.assertEqual((stream, data), (3, error.to_bytes(4, "big")))
                    self.assertEqual(sid, 3)
                    self.assertFalse(reset)
                    reset = True
                    sock.sendall(update(1, 100))
                elif kind == 0:
                    if stream == 1:
                        body += data
                        if flags & 1:
                            self.assertTrue(reset)
                            self.assertEqual(body, BODY)
                            return
                    if not reset:
                        self.assertEqual(data, BODY[:1])
                        self.assertEqual(stream, 1)
                        # Stream 3 is still awaiting request END_STREAM, so
                        # its full one-byte send window remains available.
                        bad = update(sid, amount)
                        sock.sendall(bad[:11])
                        time.sleep(0.02)
                        sock.sendall(bad[11:])
            self.fail("missing terminal frame")

    def test_scope(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "ok.txt").write_bytes(BODY)
            with subprocess.Popen(["build/magnus", "--port", str(PORT), "--root", root]) as server:
                try:
                    for _ in range(60):
                        try:
                            with socket.create_connection(ADDR, timeout=1):
                                break
                        except OSError:
                            time.sleep(0.05)
                    self.assertIsNone(server.poll())
                    for sid in (3, 0):
                        for amount, error in ((0, 1), (0x7fffffff, 3)):
                            with self.subTest(sid=sid, amount=amount):
                                self.check_window(sid, amount, error)
                finally:
                    server.terminate()


if __name__ == "__main__":
    unittest.main()
