"""Run under flock /tmp/magnus-test.lock. Linux, full H3 build required.

python3 tools/rt92-drain.py original|race|fixed|diff
race stops the plain worker before connect. fixed stops it after a response.
Only a temporary script in tools is executed. diff prints the proposed edit.
"""
import argparse
import difflib
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
path = 'tests/test-pentest.sh'
source = (root / path).read_text()
start = source.index('def test_rt_92():')
end = source.index('def test_rt_93()', start)
body = source[start:end]
connect = '        ka_adm = socket.create_connection('
signal = '            os.kill(pr_adm.pid, signal.SIGUSR1)'
check = '            time.sleep(0.15)\n'
for marker in (connect, signal, check):
    if body.count(marker) != 1:
        raise SystemExit(f'RT-92 changed near {marker!r}')

def barrier(insecure=False, ca_file=None):
    # Verified by default; --insecure is the explicit opt-in for the
    # pentest listener's self-signed certificate, --ca-file verifies
    # against that certificate instead.
    if insecure:
        ctx_lines = """            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
"""
    elif ca_file:
        ctx_lines = f"            ctx = ssl.create_default_context(cafile={ca_file!r})\n"
    else:
        ctx_lines = "            ctx = ssl.create_default_context()\n"
    return """            # TCP connect can finish before accept. Pin both workers before drain.
            import http.client
            import ssl
            ka_adm.sendall(b"HEAD /healthz HTTP/1.1\r\nHost: a\r\n\r\n")
            with http.client.HTTPResponse(ka_adm, method="HEAD") as reply:
                reply.begin()
                assert reply.status == 200 and not reply.will_close
                reply.read()
            # A completed TLS handshake proves acceptance on the TLS listener.
""" + ctx_lines + """            ka_h3a = ctx.wrap_socket(ka_h3a, server_hostname="localhost")
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('original', 'race', 'fixed', 'diff'))
    parser.add_argument('--insecure', action='store_true',
                        help='skip TLS verification in the injected '
                             'barrier (self-signed pentest cert only)')
    parser.add_argument('--ca-file', default=None,
                        help='verify the injected TLS handshake '
                             'against this CA/certificate file')
    args = parser.parse_args()
    if args.insecure and args.ca_file:
        parser.error('--insecure and --ca-file are mutually exclusive')
    mode = args.mode
    test = body
    if mode in ('fixed', 'diff'):
        test = test.replace(signal,
                            barrier(args.insecure, args.ca_file) + signal)
    if mode == 'diff':
        updated = source[:start] + test + source[end:]
        print(''.join(difflib.unified_diff(source.splitlines(True), updated.splitlines(True),
                                           'a/' + path, 'b/' + path)), end='')
        return 0
    if mode != 'original':
        # Resume even if the connection or signal fails.
        stopped = """            os.kill(pr_adm.pid, signal.SIGSTOP)
            try:
                _, status = os.waitpid(pr_adm.pid, os.WUNTRACED)
                assert os.WIFSTOPPED(status)
"""
        # Keep the original try/finally nesting by placing the stop inside
        # the existing try and moving the plain connect into it.
        if mode == 'race':
            a = test.index(connect)
            line = test[a:test.index('\n', a)+1]
            test = test.replace(line, '        ka_adm = None\n').replace(
                '            ka_adm.close()', '            if ka_adm: ka_adm.close()')
            stopped += '        ' + line
        test = test.replace(signal, stopped + '    ' + signal + '''
            finally:
                os.kill(pr_adm.pid, signal.SIGCONT)''')
        test = test.replace(check, check + '''            print("RT92 drain", adm_sock, "rc", pr_adm.poll(),
                  "exists", os.path.exists(adm_sock), "H3", pr_h3a.poll(),
                  os.path.exists(h3_adm_sock), flush=True)
''')
    with tempfile.NamedTemporaryFile('w', dir=root / 'tools', suffix='.sh') as script:
        script.write(source[:start] + test + source[end:])
        script.flush()
        result = subprocess.run(['bash', script.name], cwd=root,
                                env=dict(os.environ, MAGNUS_PENTEST_ONLY='RT-92'))
        return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
