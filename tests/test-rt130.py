import http.client, http.server, ipaddress, pathlib, socket, subprocess, tempfile, threading, time

date = 'Wed, 21 Oct 2015 07:28:00 GMT'


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('ETag', '"a,b"')
        self.send_header('Last-Modified', date)
        self.send_header('Cache-Control', 'max-age=300')
        self.send_header('Content-Length', '4')
        self.end_headers()
        self.wfile.write(b'data')


# Plaintext HTTP here is a loopback-only test fixture: origin,
# gateway and client all bind/connect 127.0.0.1 and nothing leaves
# the host. Any non-loopback variant must use TLS instead.
assert ipaddress.ip_address('127.0.0.1').is_loopback
with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(
        ('127.0.0.1', 0), Origin) as origin:
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    root = pathlib.Path(tmp)
    (root / 'file').write_bytes(b'data')
    conf = root / 'test.conf'
    conf.write_text(f"""port = {port}
root = {tmp}
access_log = on
upstream = 127.0.0.1:{origin.server_port}
health_check_interval_seconds = 3600
route = path_prefix=/cached; action=proxy; cache=on
""")
    log = root / 'access.log'
    with log.open('wb') as output:
        server = subprocess.Popen(['build/magnus', '--config', conf], shell=False, stderr=output)
    try:
        client = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
        for _ in range(100):
            try:
                client.connect()
                break
            except ConnectionRefusedError:
                time.sleep(.02)

        def probe(path, expected, headers=None, method='GET'):
            client.request(method, path, headers=headers or {})
            r = client.getresponse()
            body = r.read()
            assert r.status == expected, (path, headers, r.status)
            if expected != 404:
                assert body == (b'data' if expected == 200 and method == 'GET' else b'')
            if expected == 304:
                assert r.headers['Date']
                assert 'Content-Length' not in r.headers
                assert 'Transfer-Encoding' not in r.headers
                assert r.headers['ETag'] == tag
                assert r.headers['Last-Modified'] == modified
                if path == '/cached/doc':
                    assert r.headers['X-Cache'] == 'HIT'
                    assert r.headers['Cache-Control'] == 'max-age=300'
                else:
                    assert r.headers['Vary'] == 'Accept-Encoding'
            return r.headers

        for path in ['/cached/doc', '/file']:
            initial = probe(path, 200)
            tag, modified = initial['ETag'], initial['Last-Modified']
            assert tag and modified
            alternate = tag[2:] if tag.startswith('W/') else 'W/' + tag
            probe(path, 304, {'If-None-Match': '"miss", ' + alternate})
            probe(path, 304, {'If-None-Match': '*'})
            probe(path, 304, {'If-Modified-Since': modified})
            probe(path, 200, {'If-Modified-Since': modified + ' junk'})
            probe(path, 200, {'If-Modified-Since': 'Sun, 06 Nov 1994 08:49:37 GMT'})
            probe(path, 200, {'If-None-Match': '"MISS"', 'If-Modified-Since': modified})
            if path == '/file':
                probe(path, 304, {'If-None-Match': tag}, 'HEAD')
                probe(path, 200, {'If-None-Match': '"miss"'}, 'HEAD')
            probe(path, 200)
        probe('/missing', 404, {'If-None-Match': '*'})
        client.request('GET', '/metrics')
        metrics = client.getresponse().read().splitlines()
        assert b'magnus_cache_hits_total 7' in metrics, metrics
    finally:
        client.close()
        server.terminate()
        server.wait(timeout=5)
        origin.shutdown()
    lines = log.read_text()
    assert lines.count('target=/cached/doc status=304 ') == 3, lines
    assert lines.count('target=/file status=304 ') == 4, lines
print('RT-130 conditional responses ok')
