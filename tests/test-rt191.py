"""RT-191: preserve complete UDP datagrams in both directions."""
import socket
import subprocess
import time
import unittest

HOST = '127.0.0.1'


class UDPRelay(unittest.TestCase):
    def test_boundaries(self):
        with socket.socket(type=socket.SOCK_DGRAM) as backend, \
                socket.socket(type=socket.SOCK_DGRAM) as client:
            for sock in (backend, client):
                sock.bind((HOST, 0))
                sock.settimeout(3)
            with socket.socket() as http, socket.socket(type=socket.SOCK_DGRAM) as udp:
                http.bind((HOST, 0))
                udp.bind((HOST, 0))
                listener = udp.getsockname()
                port = http.getsockname()[1]
            args = ['build/magnus', '--listen-address', HOST, '--port', str(port),
                    '--udp-listen', str(listener[1]), '--udp-max-sessions', '1',
                    '--udp-upstream', f'{HOST}:{backend.getsockname()[1]}']
            with subprocess.Popen(args) as proc:
                try:
                    for _ in range(250):
                        self.assertIsNone(proc.poll())
                        try:
                            with socket.create_connection((HOST, port), timeout=.2):
                                break
                        except OSError:
                            time.sleep(.02)
                    else:
                        self.fail('Magnus startup timeout')

                    for size in (16384, 16385, 32768, 60000, 65507, 0):
                        request = (bytes(range(256)) * 256)[:size]
                        reply = request[::-1]
                        self.assertEqual(client.sendto(request, listener), size)
                        data, peer = backend.recvfrom(65535)
                        with self.subTest(direction='client->upstream', size=size):
                            self.assertEqual(len(data), size)
                            self.assertEqual(data, request)
                        # Generate an independent reply even if the request was short.
                        self.assertEqual(backend.sendto(reply, peer), size)
                        data, sender = client.recvfrom(65535)
                        with self.subTest(direction='upstream->client', size=size):
                            self.assertEqual(sender, listener)
                            self.assertEqual(len(data), size)
                            self.assertEqual(data, reply)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                        raise


if __name__ == '__main__':
    unittest.main()
