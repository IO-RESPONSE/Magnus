"""RT-156. Informational responses."""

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
        code = self.path.split('/')[-1]
        if code == 'large':
            self.wfile.write(b'HTTP/1.1 103 Hints\r\nLink: ' + b'x' * 16384)
            return
        if code.isdigit():
            block = b'HTTP/1.1 ' + code.encode() + b' Interim\r\nLink: </a>\r\n\r\n'
            if code == '103':
                self.wfile.write(block[:9])
                time.sleep(.01)
                self.wfile.write(block[9:])
                time.sleep(.03)
            else:
                self.wfile.write(block * (17 if code == '198' else 1))
            if code == '198':
                return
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

        for code in (100, 102, 103, 199, 198):
            with socket.create_connection(('127.0.0.1', port), 3) as raw:
                raw.sendall(f'GET /cached/{code} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n'.encode())
                with raw.makefile('rb') as reader:
                    data = reader.read()
                count = 16 if code == 198 else 1
                head = f'HTTP/1.1 {code} Interim\r\nLink: </a>\r\n\r\n'.encode()
                final = b'502' if code == 198 else b'200'
                assert data.startswith(head * count + b'HTTP/1.1 ' + final), data
                if code != 198:
                    assert data.endswith(str(Origin.revision).encode())
        client.request('GET', '/cached/103', headers={'Host': 'a.test'})
        hit = client.getresponse()
        assert hit.status == 200 and hit.getheader('X-Cache') == 'HIT'
        assert hit.getheader('Link') is None and hit.read() == b'3'

        for path, expected in [('103', 200), ('large', 502)]:
            with socket.create_connection(('127.0.0.1', port), 3) as raw:
                raw.sendall(f'GET /cached/old/{path} HTTP/1.0\r\nHost: a.test\r\n\r\n'.encode())
                with raw.makefile('rb') as reader:
                    response = reader.read()
                assert int(response.split()[1]) == expected, response
                assert b'Link:' not in response

        subprocess.run(['node', '-e', """
const c = require('node:http2').connect('http://127.0.0.1:' + process.argv[1]);
const assert = require("node:assert/strict");
let pending = 5;
for (const code of [100,102,103,199,198]) {
    const r = c.request({':path':'/cached/h2/'+code});
    let seen = 0;
    r.on('headers', h => {
        assert.equal(h[':status'], code);
        assert.equal(h.link, '</a>');
        seen++;
    });
    r.on('response', h => {
        assert.equal(seen, code === 198 ? 16 : 1);
        assert.equal(h[':status'], code === 198 ? 502 : 200);
        assert.equal(h.link, undefined);
    });
    r.on('end', () => { if (--pending === 0) c.close(); });
    r.resume();
    r.end();
}
""", str(port)], timeout=8, check=True)
    finally:
        client.close()
        server.terminate()
        server.wait(timeout=5)
        origin.shutdown()
