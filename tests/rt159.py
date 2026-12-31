"""HTTP/1.1 receive boundaries, using the RT-158 loopback fixture."""
import http.server
import socket
import time


class Echo(http.server.SimpleHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def check(addr, ctx):
    def connect():
        raw = socket.create_connection(addr, 4)
        return ctx.wrap_socket(raw, server_hostname='localhost') if ctx else raw

    head = (b'POST /proxy/id.txt HTTP/1.1\r\nHost: localhost\r\n'
            b'Connection: close\r\nContent-Length: %d\r\n\r\n')
    get = b'GET /id.txt HTTP/1.1\r\nHost: localhost\r\n'
    pipe = (get + b'\r\n') * 79 + get + b'Connection: close\r\n\r\n'
    for total in (2048, 2049, 16384, 'split', 'chunked', 'mixed', 'pipeline', 'limit', 'over'):
        n = {'limit': 1048576, 'over': 1048577}.get(total, 4096)
        if isinstance(total, int):
            n = total - len(head % (total - len(head % n)))
            assert len(head % n) + n == total
        body = b'a' * (n - 1) + b'z'
        req = pipe if total == 'pipeline' else head % n + (b'' if total == 'over' else body)
        if total == 'chunked':
            req = (head.split(b'Content-Length')[0] + b'Transfer-Encoding: chunked\r\n\r\n'
                   + b'1000\r\n' + body + b'\r\n0\r\n\r\n')
        if total == 'mixed':
            req = get + b'\r\n' + req
        data = bytearray()
        with connect() as sock:
            if total in ('split', 'mixed'):
                cut = 3000 if total == 'mixed' else 2048
                sock.sendall(req[:cut])
                time.sleep(.05)
                req = req[cut:]
            sock.sendall(req)
            while chunk := sock.recv(65536):
                data.extend(chunk)
        count = data.count(b'HTTP/1.1 200 ')
        print('RT159', bool(ctx), total, data[:12], count, flush=True)
        if total == 'pipeline':
            assert count == 80
        elif total == 'over':
            assert data.startswith(b'HTTP/1.1 413 ')
        else:
            assert count == (2 if total == 'mixed' else 1) and data.endswith(body)

    if ctx:
        # Leave a partial next header across the initial 2 KiB read.
        with connect() as sock:
            sock.settimeout(15)
            start = time.monotonic()
            sock.sendall(get + b'\r\n' + get + b'X-Pad: ' + b'a' * 2200)
            data = bytearray()
            while chunk := sock.recv(4096):
                data.extend(chunk)
            elapsed = time.monotonic() - start
            print('RT159 partial header EOF', elapsed, flush=True)
            assert data.count(b'HTTP/1.1 200 ') == 1 and 8 <= elapsed < 15
