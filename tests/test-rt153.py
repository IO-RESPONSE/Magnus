"""RT-153. Compare the target, sibling keys and related URIs."""

import http.client
import http.server
import pathlib
import socket
import subprocess
import tempfile
import threading
import time


class Origin(http.server.BaseHTTPRequestHandler):
    revision = 0

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header('Cache-Control', 'max-age=300')
        body = str(self.revision).encode()
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def mutate(self):
        status = int(self.headers['X-Status'])
        if status < 400:
            Origin.revision += 1
        self.send_response(status)
        self.send_header('Location', '/cached/location')
        self.send_header('Content-Location', '/cached/content')
        self.send_header('Content-Length', '0')
        self.end_headers()

    do_PUT = do_POST = do_DELETE = do_PATCH = mutate


with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(
        ('127.0.0.1', 0), Origin) as origin:
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    conf = pathlib.Path(tmp) / 'test.conf'
    conf.write_text(f"""port = {port}
root = {tmp}
access_log = off
upstream = 127.0.0.1:{origin.server_port}
health_check_interval_seconds = 3600
route = path_prefix=/cached; action=proxy; cache=on
""")
    server = subprocess.Popen(['build/magnus', '--config', conf])
    try:
        client = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
        for _ in range(100):
            try:
                client.connect()
                break
            except ConnectionRefusedError:
                time.sleep(.02)

        else:
            raise RuntimeError('Magnus startup timed out')

        def request(method, path, host, status=200):
            client.request(method, path, headers={'Host': host, 'X-Status': str(status)})
            response = client.getresponse()
            body = response.read()
            assert response.status == status, (method, path, status, response.status, body)
            return response.headers.get('X-Cache'), body

        keys = [('/cached/doc?q=1', 'a.test'), ('/cached/doc?q=2', 'a.test'),
                ('/cached/doc?q=1', 'b.test'), ('/cached/location', 'a.test'),
                ('/cached/content', 'a.test')]
        failures = []
        for method in ('PUT', 'POST', 'DELETE', 'PATCH'):
            for status in (200, 302, 400, 500):
                before = [request('GET', *key)[1] for key in keys]
                for key, body in zip(keys, before):
                    assert request('GET', *key) == ('HIT', body)
                request(method, *keys[0], status)
                after = [request('GET', *key) for key in keys]
                print('RT-153', method, status, after)
                # A cold origin response has no X-Cache header.
                expected = [('HIT', body) for body in before]
                if status < 400:
                    # RT-206 requires all three exact keys to return the new revision.
                    for index in (0, 3, 4):
                        expected[index] = (None, str(Origin.revision).encode())
                if after != expected:
                    failures.append((method, status, expected))
        assert not failures, failures
    finally:
        client.close()
        server.terminate()
        server.wait(timeout=5)
        origin.shutdown()
print('RT-153 unsafe method invalidation ok')
