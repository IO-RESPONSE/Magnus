"""RT-200. Check drain on live connections before the timeout can fire."""
import http.client
import http.server
import os
import pathlib
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

BIN = pathlib.Path(__file__).resolve().parents[1] / 'build' / 'magnus'


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith('/slow'):
            self.server.started.set()
            if not self.server.release.wait(6):
                return
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')

    def log_message(self, *args):
        pass


class Drain(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        (root / 'x.txt').write_bytes(b'ok')
        origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
        self.origin = origin
        origin.started = threading.Event()
        origin.release = threading.Event()
        self.addCleanup(origin.server_close)
        worker = threading.Thread(target=origin.serve_forever, args=(0.05,))
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(origin.shutdown)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            self.addr = probe.getsockname()
        self.addCleanup(origin.release.set)
        tls = ''
        if self._testMethodName == 'test_http3':
            with socket.socket(type=socket.SOCK_DGRAM) as udp:
                udp.bind(('127.0.0.1', 0))
                self.port = str(udp.getsockname()[1])
            key, cert = root / 'tls.key', root / 'tls.crt'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                            '-nodes', '-subj', '/CN=localhost', '-days', '1',
                            '-keyout', key, '-out', cert], check=True,
                           stderr=subprocess.PIPE, timeout=10)
            tls = f'tls_cert = {cert}\ntls_key = {key}\nquic_listen = {self.port}\n'
        conf = root / 'server.conf'
        conf.write_text(f'port = {self.addr[1]}\nroot = {root}\n'
                        f'upstream = 127.0.0.1:{origin.server_port}\n'
                        'route = path_prefix=/proxy/; action=proxy\n'
                        'drain_timeout_seconds = 10\n' + tls)
        self.proc = subprocess.Popen([BIN, '--config', conf],
                                     stdout=subprocess.DEVNULL)
        self.addCleanup(self.stop)
        for _ in range(150):
            self.assertIsNone(self.proc.poll())
            try:
                with socket.create_connection(self.addr, 2):
                    return
            except ConnectionRefusedError:
                time.sleep(.02)
        self.fail('listener startup')

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()

    def drain(self):
        self.proc.send_signal(signal.SIGUSR1)
        for _ in range(100):
            if self.proc.poll() == 0:
                return
            try:
                with socket.create_connection(self.addr, 1):
                    time.sleep(.01)
            except ConnectionResetError:
                # The listener closed during connect. Confirm refusal on retry.
                continue
            except ConnectionRefusedError:
                return
        self.fail('listener still open')

    def check_http(self, path):
        with socket.create_connection(self.addr, 2) as sock:
            for mode in ('keep-alive', 'close'):
                if mode == 'close':
                    self.drain()
                sock.sendall(f'GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n'.encode())
                with http.client.HTTPResponse(sock) as response:
                    response.begin()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read(), b'ok')
                    self.assertEqual(response.getheader('Connection'), mode)
            self.assertEqual(sock.recv(1), b'')
        self.assertEqual(self.proc.wait(3), 0)

    def test_static(self):
        self.check_http('/x.txt')

    def test_proxy(self):
        self.check_http('/proxy/x')

    def test_slow_proxy(self):
        with socket.create_connection(self.addr, 3) as sock:
            sock.sendall(b'GET /proxy/slow HTTP/1.1\r\nHost: localhost\r\n\r\n')
            self.assertTrue(self.origin.started.wait(3))
            self.drain()
            self.origin.release.set()
            with http.client.HTTPResponse(sock) as response:
                response.begin()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader('Connection'), 'close')
                self.assertEqual(response.read(), b'ok')
            self.assertEqual(sock.recv(1), b'')

    @unittest.skipUnless((BIN.parent / 'http3.stamp').read_text().strip() == 'on',
                         'HTTP/3 disabled')
    def test_http3(self):
        env = dict(os.environ, QUIC_INSECURE='1', QUIC_AUTHORITY='localhost',
                   QUIC_DEADLINE_SECONDS='8')
        with tempfile.TemporaryFile() as log, subprocess.Popen(
                [BIN.parent / 'quic-handshake-check', '127.0.0.1', self.port,
                 '/proxy/slow'], stdout=subprocess.PIPE, stderr=log, env=env) as client:
            try:
                self.assertTrue(self.origin.started.wait(3), os.pread(log.fileno(), 4096, 0))
                self.drain()
                for _ in range(200):
                    data = os.pread(log.fileno(), 8192, 0)
                    if b'HTTP/3 GOAWAY 4\n' in data:
                        break
                    time.sleep(.01)
                self.assertIn(b'HTTP/3 GOAWAY 4\n', data)
                self.origin.release.set()
                output, _ = client.communicate(timeout=4)
                self.assertEqual(client.returncode, 0)
                self.assertIn(b'status: 200', output)
            finally:
                if client.poll() is None:
                    client.kill()

    def test_goaway(self):
        self.check_h2(b'/x.txt', False)

    def test_slow_h2(self):
        self.check_h2(b'/proxy/slow', True)

    def check_h2(self, path, slow):
        with socket.create_connection(self.addr, 2) as sock, sock.makefile('rb') as reader:
            def frame():
                header = reader.read(9)
                self.assertEqual(len(header), 9)
                return header[3], header[4], reader.read(int.from_bytes(header[:3], 'big'))

            # Empty SETTINGS and a complete GET on stream 1.
            block = b'\x82\x86\x01\x09localhost\x04' + bytes([len(path)]) + path
            sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + bytes(3) +
                         b'\x04' + bytes(5) + len(block).to_bytes(3, 'big') +
                         b'\x01\x05\0\0\0\x01' + block)
            def read_body():
                result = bytearray()
                while True:
                    kind, flags, body = frame()
                    if kind == 0:
                        result.extend(body)
                        if flags & 1:
                            self.assertEqual(result, b'ok')
                            return

            if slow:
                self.assertTrue(self.origin.started.wait(3))
            else:
                read_body()
            self.drain()
            while True:
                kind, _, body = frame()
                if kind == 7:
                    self.assertEqual(body[:8], struct.pack('!II', 1, 0))
                    break
            if slow:
                self.origin.release.set()
                read_body()
            self.assertEqual(reader.read(1), b'')
        self.assertEqual(self.proc.wait(3), 0)


if __name__ == '__main__':
    unittest.main()
