"""RT-208. Observe both TCP legs independently."""
import http.client
import pathlib
import socket
import socketserver
import subprocess
import tempfile
import threading
import time


class Origin(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        first = True
        while line := self.rfile.readline():
            while self.rfile.readline() not in (b'', b'\r\n'):
                pass
            if line.startswith(b'GET / '):
                self.wfile.write(b'HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n')
                return
            limit = b'Keep-Alive: timeout=30, MaX = 2\r\n' if first else b''
            first = False
            self.wfile.write(b'HTTP/1.0 200 OK\r\nX-Local: secret\r\n'
                             b'Proxy-Connection: keep-alive\r\nTE: trailers\r\n'
                             b'Upgrade: demo\r\nTrailer: X-End\r\n'
                             b'Connection: keep-alive\r\nConnection: x-local, X-Late\r\n'
                             b'X-Late: secret\r\nX-Origin: %d\r\n' % self.client_address[1]
                             + limit + b'Content-Length: 2\r\n\r\nok')


def request(sock, options=b''):
    sock.sendall(b'GET /proxy/test HTTP/1.0\r\nHost: localhost\r\n' + options + b'\r\n')
    with http.client.HTTPResponse(sock) as response:
        response.begin()
        assert response.status == 200 and response.read() == b'ok'
        return dict((k.lower(), v) for k, v in response.getheaders())


with tempfile.TemporaryDirectory() as root, socketserver.ThreadingTCPServer(
        ('127.0.0.1', 0), Origin) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        addr = probe.getsockname()
    config = pathlib.Path(root) / 'gateway.conf'
    config.write_text(f'port = {addr[1]}\nroot = {root}\n'
                      f'upstream = 127.0.0.1:{server.server_address[1]}:1\n')
    with subprocess.Popen(['build/magnus', '--config', config]) as proc:
        try:
            for attempt in range(100):
                try:
                    client = socket.create_connection(addr, 3)
                    break
                except ConnectionRefusedError:
                    if attempt == 99:
                        raise
                    time.sleep(.05)
            with client:
                a = request(client)
                print('default', a, flush=True)
                assert a['connection'] == 'close' and client.recv(1) == b''
            with socket.create_connection(addr, 3) as client:
                b = request(client, b'Connection: Keep-Alive\r\n')
                assert b['connection'] == 'keep-alive'
                c = request(client, b'Connection: close\r\nConnection: keep-alive\r\n')
                assert c['connection'] == 'close' and client.recv(1) == b''
            ports = [h['x-origin'] for h in (a, b, c)]
            print('origin ports', ports)
            assert ports[0] == ports[1] != ports[2]
            for fields in (a, b, c):
                assert fields.keys().isdisjoint({
                    'keep-alive', 'proxy-connection', 'te', 'trailer',
                    'transfer-encoding', 'upgrade', 'x-local', 'x-late'})
        finally:
            proc.terminate()
            server.shutdown()
