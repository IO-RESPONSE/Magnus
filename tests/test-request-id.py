"""RT-187: compare wire IDs with the origin request and access log."""
import http.server
import pathlib
import re
import socket
import subprocess
import tempfile
import threading
import time


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(404 if self.path.endswith('/error') else 200)
        self.send_header('Content-Length', '2')
        if '/cached' in self.path:
            self.send_header('Cache-Control', 'max-age=60')
        else:
            self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Seen', self.headers['X-Magnus-Request-Id'])
        if not self.path.endswith('/normal'):
            self.send_header('X-Magnus-Request-Id', 'upstream-forged-id-999')
            self.send_header('x-MAGNUS-request-ID', '0' * 32)
        self.end_headers()
        self.wfile.write(b'ok')


def check(root, origin):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    log = root.parent / 'access'
    failures = []
    seen = set()
    with log.open('w') as output, subprocess.Popen([
            './build/magnus', '--root', root, '--port', str(port),
            '--tls-key', root.parent / 'key', '--tls-cert', root.parent / 'cert',
            '--route', 'path_prefix=/proxy/; action=proxy; cache=on',
            '--health-check-interval', '3600', '--upstream', f'127.0.0.1:{origin.server_port}'], stderr=output) as server:
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=1):
                        break
                except OSError:
                    time.sleep(.05)
            counts = {}
            for version in ('1.1', '2'):
                for path, status in [('/proxy/normal', 200), ('/proxy/forged', 200),
                                     ('/proxy/error', 404), ('/ok.txt', 200), ('/missing', 404),
                                     (f'/proxy/cached{version}', 200),
                                     (f'/proxy/cached{version}', 200)]:
                    counts[path] = counts.get(path, 0) + 1
                    hit = '/cached' in path and counts[path] == 2
                    headers = subprocess.check_output([
                        'curl', '-ksS', '--http' + version, '--max-time', '5',
                        '-D', '-', '-o', '/dev/null', f'https://127.0.0.1:{port}{path}'],
                        text=True)
                    if not headers.startswith(f'HTTP/{version} {status}'):
                        raise RuntimeError(headers)
                    ids = re.findall(r'(?im)^x-magnus-request-id:[ \t]*(.*)$', headers)
                    upstream = re.findall(r'(?im)^x-seen: (.*)$', headers)
                    pattern = rf'access request_id=([0-9a-f]{{32}}) method=GET target={re.escape(path)} status={status}\b'
                    for _ in range(100):
                        logged = re.findall(pattern, log.read_text())
                        if len(logged) == counts[path]:
                            break
                        time.sleep(.01)
                    else:
                        raise RuntimeError(log.read_text())
                    expected = logged[-1:]
                    if (ids != expected or logged[-1] in seen or
                            (hit and not re.search(r'(?im)^x-cache: HIT$', headers)) or
                            (path.startswith('/proxy/') and not hit and upstream != expected)):
                        failures.append((version, path, ids, upstream, expected))
                    seen.add(logged[-1])
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                raise
    if failures:
        raise RuntimeError(failures)


with tempfile.TemporaryDirectory() as directory, http.server.HTTPServer(
        ('127.0.0.1', 0), Origin) as backend:
    base = pathlib.Path(directory)
    root = base / 'www'
    root.mkdir()
    (root / 'ok.txt').write_text('ok')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-days', '1', '-subj', '/CN=localhost', '-keyout', base / 'key',
                    '-out', base / 'cert'], check=True, stderr=subprocess.PIPE)
    worker = threading.Thread(target=backend.serve_forever)
    worker.start()
    try:
        check(root, backend)
    finally:
        backend.shutdown()
        worker.join()
print('RT-187 request IDs OK')
