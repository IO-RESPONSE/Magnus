"""RT-155. Request directives and HTTP/1 request targets."""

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
        if self.path.startswith("/cached"):
            Origin.revision += 1
        self.send_response(200)
        self.send_header('Cache-Control', 'max-age=300')
        body = str(self.revision).encode()
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)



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

        failures = []

        def check(path, status=200, hit=False, directive=None, method='GET'):
            headers = {'Host': 'a.test'}
            if directive:
                headers['Cache-Control'] = directive
            before = Origin.revision
            client.request(method, path, headers=headers)
            response = client.getresponse()
            body = response.read()
            actual = response.status, response.getheader('X-Cache'), Origin.revision - before
            print('RT-155', method, path, directive, actual)
            expected = status, 'HIT' if hit else None, int(
                method == 'GET' and status == 200 and not hit)
            if actual != expected or (method == 'OPTIONS' and status == 200 and
                                      (body or 'OPTIONS' not in response.getheader('Allow', ''))):
                failures.append((path, directive, expected, actual))

        doc = '/cached/doc?q=1'
        check(doc)
        check(doc, hit=True)
        for cc in ('no-cache', 'no-store', 'max-age=0', 'public, Max-Age = "00"'):
            check(doc, directive=cc)
        check(doc, hit=True)
        check('/cached/new', directive='no-store')
        check('/cached/new')
        check('*', method='OPTIONS')
        check('*', 400)
        check('http://a.test', method='OPTIONS')
        check('https://a.test' + doc, 400)
        check(doc, hit=True, directive='ext="x, no-cache"')
        check('http://A.TEST' + doc, hit=True)
        check('http://b.test' + doc, 400)
        assert not failures, failures
    finally:
        client.close()
        server.terminate()
        server.wait(timeout=5)
        origin.shutdown()
