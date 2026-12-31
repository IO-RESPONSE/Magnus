"""RT-174: a full regular stderr must only cost access log records."""
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
import os
import re
import resource
import signal
import socket
import subprocess
import tempfile
import time
import unittest


class FileLimit(unittest.TestCase):
    def test_cell(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as log:
            path = str(Path(directory) / 'log.sock')

            def relay(record):
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
                    sock.settimeout(2)
                    sock.connect(path)
                    self.assertEqual(sock.send(record), len(record))
                    # EOF acknowledges that the cell drained this client.
                    sock.shutdown(socket.SHUT_WR)
                    self.assertEqual(sock.recv(1), b'')

            with subprocess.Popen(['build/magnusd', '--log-cell', path], stderr=log) as proc:
                try:
                    for _ in range(150):
                        self.assertIsNone(proc.poll())
                        if Path(path).is_socket():
                            break
                        time.sleep(.02)
                    relay(b'access before=1\n')
                    size = log.tell()
                    self.assertGreater(size, 0)
                    old = resource.prlimit(proc.pid, resource.RLIMIT_FSIZE)
                    resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (size, old[1]))
                    lost = b'access lost=1\n'
                    relay(lost)
                    self.assertEqual(log.tell(), size)
                    resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, old)
                    relay(b'access after=1\n')
                    output = os.pread(log.fileno(), 4096, 0)
                    self.assertIn(b'access before=1\n', output)
                    self.assertNotIn(lost, output)
                    self.assertIn(f'gave up on 1 batch(es) / {len(lost)} byte(s)'.encode(), output)
                    self.assertIn(b'access after=1\n', output)
                    print(f'RT-174 log cell dropped={len(lost)} recovered')
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        raise

    def test_tree(self):
        def children(pid):
            return Path(f'/proc/{pid}/task/{pid}/children').read_text().split()

        def check(pid):
            status = Path(f'/proc/{pid}/status').read_text()
            ignored = int(re.search(r'^SigIgn:\s+(\w+)', status, re.M)[1], 16)
            for sig in (signal.SIGXFSZ, signal.SIGPIPE):
                self.assertTrue(ignored & (1 << (sig - 1)), (pid, sig))

        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as log:
            root = Path(directory)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            config = root / 'server.conf'
            config.write_text(f'port = {port}\nroot = {root}\naccess_log = on\n')
            control = root / 'control'
            args = ['build/magnusd', '--workers', '2', '--config', config,
                    '--magnus-binary', Path('build/magnus').resolve(),
                    '--socket', control, '--audit-log', root / 'audit',
                    '--rollback-path', root / 'rollback']
            with subprocess.Popen(args, stderr=log) as proc:
                try:
                    for _ in range(250):
                        self.assertIsNone(proc.poll())
                        if all((root / f'control.w{i}').is_socket() for i in range(2)):
                            break
                        time.sleep(.04)
                    else:
                        self.fail('worker startup timeout')
                    supervisors = children(proc.pid)
                    self.assertEqual(len(supervisors), 2)
                    check(proc.pid)
                    for pid in supervisors:
                        check(pid)
                        group = children(pid)
                        self.assertEqual(len(group), 4)
                        for child in group:
                            check(child)
                    print('RT-174 SIGXFSZ + SIGPIPE ignored in 11 processes')
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        raise

    def test_access(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as log:
            root = Path(directory)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            config = root / 'server.conf'
            config.write_text(f'port = {port}\nroot = {root}\naccess_log = on\n')
            (root / 'probe').write_text('ok')

            def get(path):
                with closing(HTTPConnection('127.0.0.1', port, timeout=2)) as conn:
                    conn.request('GET', path, headers={'Connection': 'close'})
                    with conn.getresponse() as response:
                        self.assertEqual(response.status, 200)
                        return response.read()

            def drops():
                return int(re.search(rb'magnus_access_log_dropped_bytes_total (\d+)',
                                     get('/metrics'))[1])

            with subprocess.Popen(["build/magnus", '--config', config], stderr=log) as proc:
                try:
                    for _ in range(150):
                        self.assertIsNone(proc.poll())
                        try:
                            self.assertEqual(get('/probe'), b'ok')
                            break
                        except ConnectionRefusedError:
                            time.sleep(.02)
                    else:
                        self.fail('startup timeout')
                    time.sleep(1.2)
                    size = log.tell()
                    self.assertGreater(size, 0)
                    self.assertEqual(drops(), 0)
                    resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (size, size))
                    for _ in range(8):
                        self.assertEqual(get('/probe'), b'ok')
                    time.sleep(1.2)
                    self.assertIsNone(proc.poll())
                    count = drops()
                    self.assertGreater(count, 0)
                    self.assertEqual(log.tell(), size)
                    self.assertEqual(get('/probe'), b'ok')
                    print(f'RT-174 limit={size} dropped={count}')
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            raise


if __name__ == '__main__':
    unittest.main()
