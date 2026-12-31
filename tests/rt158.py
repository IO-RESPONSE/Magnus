"""RT-158 listener regression. Times are seconds to first read and EOF."""
import rt159
import contextlib, functools, http.server, socket, ssl, subprocess, tempfile, threading, time
from pathlib import Path



def check(tls, upstream, root):
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        addr = probe.getsockname()
    args = ['build/magnus', '--listen-address', addr[0], '--port', str(addr[1]),
            '--root', root+'/public', '--upstream', upstream, '--upstream', upstream]
    if tls:
        args.extend(['--tls-cert', root+'/cert', '--tls-key', root+'/key'])
    with subprocess.Popen(args) as server:
        try:
            for malformed in (False, True):
                with contextlib.ExitStack() as stack:
                    for attempt in range(100):
                        if server.poll() is not None:
                            raise RuntimeError('gateway exited')
                        try:
                            sock = stack.enter_context(socket.create_connection(addr, 15))
                            break
                        except ConnectionRefusedError:
                            time.sleep(.05)
                    else:
                        raise TimeoutError()
                    if tls:
                        ctx = ssl.create_default_context(cafile=root+'/cert')
                        sock = stack.enter_context(ctx.wrap_socket(sock, server_hostname='localhost'))
                    req = b'GET /proxy/id.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'
                    start = time.monotonic()
                    sock.sendall(req.replace(b'\r', b'') if malformed else req)
                    data = sock.recv(4096)
                    first = time.monotonic()-start
                    while chunk := sock.recv(4096):
                        data += chunk
                    elapsed = time.monotonic()-start
                    cookies = [x for x in data.split(b'\r\n') if x.lower().startswith(b'set-cookie: magnus_affinity=')]
                    if malformed:
                        assert data.startswith(b'HTTP/1.1 400 ') and elapsed < 3
                    else:
                        assert data.startswith(b'HTTP/1.1 200 ') and len(cookies) == 1
                        attrs = cookies[0].split(b'; ')[1:]
                        assert attrs == [b'Path=/', b'HttpOnly', b'SameSite=Lax'] + ([b'Secure'] if tls else [])
                    print(tls, malformed, data[:20], first, elapsed, [x.split(b';')[1:] for x in cookies], flush=True)
            rt159.check(addr, ctx if tls else None)
        finally:
            if server.poll() is None:
                server.terminate()


with tempfile.TemporaryDirectory() as root, http.server.HTTPServer(
        ('127.0.0.1', 0), functools.partial(rt159.Echo,
                                          directory=root+'/public')) as backend:
    public = Path(root) / 'public'
    public.mkdir()
    (public / 'id.txt').write_text('backend')
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=localhost',
                    '-addext','subjectAltName=DNS:localhost','-keyout',root+'/key','-out',root+'/cert'],
                   check=True, stderr=subprocess.PIPE)
    thread = threading.Thread(target=backend.serve_forever)
    thread.start()
    try:
        for tls in (False, True):
            check(tls, f'127.0.0.1:{backend.server_port}', root)
    finally:
        backend.shutdown()
        thread.join()
