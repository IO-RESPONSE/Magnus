"""Inspect the actual listener sockets and backend wire bytes on Linux."""
from contextlib import ExitStack
import socket as s
import struct
import subprocess
import time
import unittest
from pathlib import Path


def bound(stack, host, kind):
    sock = stack.enter_context(s.socket(s.AF_INET6 if ':' in host else s.AF_INET, kind))
    sock.settimeout(3)
    sock.bind((host, 0))
    return sock


def port(sock):
    return str(sock.getsockname()[1])


class Listener(unittest.TestCase):
    def exercise(self, host, target, mode, conflict=None):
        with ExitStack() as stack:
            tcp = bound(stack, '127.0.0.1', s.SOCK_STREAM)
            tcp.listen()
            udp = bound(stack, '127.0.0.1', s.SOCK_DGRAM)
            http = bound(stack, host, s.SOCK_STREAM)
            a = bound(stack, host, s.SOCK_STREAM)
            b = bound(stack, host, s.SOCK_DGRAM)
            x, y = port(a), port(b)
            if conflict == 'stream':
                a.listen()
            else:
                a.close()
            if conflict == 'udp':
                b.setsockopt(s.SOL_SOCKET, s.SO_REUSEADDR, 1)
            else:
                b.close()
            args = ['build/magnus', '--port', port(http), '--listen-address', host,
                    '--stream-listen', x, '--udp-listen', y,
                    '--stream-upstream', '127.0.0.1:' + port(tcp),
                    '--udp-upstream', '127.0.0.1:' + port(udp),
                    '--stream-proxy-protocol', mode]
            if host == '::' and target == '::1':
                args.extend(['--listen-v6only', 'on'])
                # IPv4 owners can coexist only with true IPv6-only listeners.
                for kind, num in [(s.SOCK_STREAM, x), (s.SOCK_DGRAM, y)]:
                    owner = stack.enter_context(s.socket(s.AF_INET, kind))
                    owner.bind(('127.0.0.1', int(num)))
                    if kind == s.SOCK_STREAM:
                        owner.listen()
            http.close()
            with subprocess.Popen(args, stderr=subprocess.PIPE) as proc:
                try:
                    if conflict:
                        _, err = proc.communicate(timeout=3)
                        self.assertGreater(proc.returncode, 0)
                        self.assertIn((conflict + '-listen').encode(), err)
                        return
                    for _ in range(150):
                        if proc.poll() is not None:
                            self.fail(proc.stderr.read())
                        try:
                            client = stack.enter_context(s.create_connection((target, int(x)), 2))
                            break
                        except ConnectionRefusedError:
                            time.sleep(.02)
                    else:
                        self.fail('stream startup')
                    for proto, num in [('tcp', x), ('udp', y)]:
                        table = Path('/proc/net/' + proto + ('6' if ':' in host else ''))
                        rows = [r.split()[1].split(':')[0] for r in table.read_text().splitlines()[1:]
                                if r.split()[1].endswith(':%04X' % int(num))
                                and r.split()[3] == ('0A' if proto == 'tcp' else '07')]
                        raw = s.inet_pton(s.AF_INET6 if ':' in host else s.AF_INET, host)
                        expected = ''.join('%08X' % n for n, in struct.iter_unpack('=I', raw))
                        with self.subTest(proto=proto):
                            self.assertIn(expected, rows)
                    src, sp = client.getsockname()[:2]
                    v6 = ':' in target
                    if mode == 'v1':
                        header = f'PROXY TCP{6 if v6 else 4} {src} {target} {sp} {x}\r\n'.encode()
                    else:
                        header = (b'\r\n\r\n\0\r\nQUIT\n!' + (b'!\0$' if v6 else b'\x11\0\x0c')
                                  + s.inet_pton(client.family, src) + s.inet_pton(client.family, target)
                                  + struct.pack('!HH', sp, int(x)))
                    client.sendall(b'ping')
                    peer = stack.enter_context(tcp.accept()[0])
                    peer.settimeout(3)
                    with self.subTest(mode=mode):
                        with peer.makefile('rb') as wire:
                            self.assertEqual(wire.read(len(header) + 4), header + b'ping')
                    peer.sendall(b'pong')
                    self.assertEqual(client.recv(4, s.MSG_WAITALL), b'pong')
                    d = bound(stack, src, s.SOCK_DGRAM)
                    d.sendto(b'ping', (target, int(y)))
                    data, addr = udp.recvfrom(16)
                    self.assertEqual(data, b'ping')
                    udp.sendto(b'pong', addr)
                    self.assertEqual(d.recv(16), b'pong')
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_routes(self):
        for host, target in [('127.0.0.2', '127.0.0.2'), ('::1', '::1'),
                             ('::', '::1'), ('::', '127.0.0.1'), ('0.0.0.0', '127.0.0.2')]:
            for mode in ['v1', 'v2']:
                with self.subTest(host=host, version=mode):
                    self.exercise(host, target, mode)

    def test_conflict(self):
        for host in ['127.0.0.1', '::1']:
            for proto in ['stream', 'udp']:
                with self.subTest(host=host, proto=proto):
                    self.exercise(host, host, 'v1', proto)


if __name__ == '__main__':
    unittest.main()
