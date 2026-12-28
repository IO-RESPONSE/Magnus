"""Run the trusted spec's install body and smoke-test staged units without root."""
from http.client import HTTPConnection
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

here = Path(__file__).resolve().parent
spec = (here / 'magnus.spec').read_text()
config = '/etc/magnus/magnus.conf'
control = '/run/magnus/magnusd.sock'
audit = '/var/log/magnus/audit.log'
snapshot = '/var/lib/magnus/magnus.conf.last-good'
html = '/usr/share/magnus/html'


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def smoke(root, unit, bindir, port):
    def staged(path):
        return root / path.lstrip('/')

    expected = {
        'ExecStartPre': [bindir + '/magnusctl', 'check', config],
        'ExecStart': [bindir + '/magnusd', '--config', config, '--magnus-binary',
                      bindir + '/magnus', '--socket', control, '--audit-log', audit,
                      '--rollback-path', snapshot],
        'ExecReload': [bindir + '/magnusctl', 'reload', '--socket', control,
                       '--config', config],
    }
    commands = {}
    for key, args in expected.items():
        entries = re.findall('^' + key + '=(.*)$', unit, re.M)
        if 'User=' not in unit:
            require(entries[:1] == [''], key + ' missing reset')
            entries = entries[1:]
        require(len(entries) == 1 and shlex.split(entries[0]) == args, entries)
        commands[key] = [str(staged(a)) if a.startswith('/') else a for a in args]

    def run(args):
        sp.run(args, check=True, timeout=15, umask=0o077)

    run(commands['ExecStartPre'])
    proc = sp.Popen(commands['ExecStart'], start_new_session=True, umask=0o077)
    try:
        ctl = commands['ExecReload'][0]
        for _ in range(200):
            if proc.poll() is not None or all(staged(control + s).is_socket()
                                               for s in ('', '.log', '.dns', '.health')):
                break
            time.sleep(.05)
        else:
            raise TimeoutError(control)
        require(proc.poll() is None, 'early exit')
        run([ctl, 'status', '--socket', str(staged(control))])
        conn = HTTPConnection('127.0.0.1', port, timeout=5)
        try:
            conn.request('GET', '/index.html')
            response = conn.getresponse()
            require(response.status == 200 and response.read() ==
                    staged(html + '/index.html').read_bytes(), 'default page')
        finally:
            conn.close()
        run(commands['ExecReload'])
        require(staged(snapshot).read_bytes() == staged(config).read_bytes(), snapshot)
        require(staged(audit).stat().st_mode & 0o777 == 0o600, audit)
        require(b'action=reload' in staged(audit).read_bytes(), audit)
        run([ctl, 'shutdown', '--socket', str(staged(control))])
        require(proc.wait(timeout=15) == 0, 'shutdown')
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()


def check(root, off, on, sbin):
    stage = root / 'stage'
    stage.mkdir()
    (stage / 'off').symlink_to(Path(off).resolve())
    if on:
        (stage / 'on').symlink_to(Path(on).resolve())
    macros = dict(buildroot=str(root), _sbindir=sbin, _unitdir='/usr/lib/systemd/system',
                  _libexecdir='/usr/libexec', _sysusersdir='/usr/lib/sysusers.d',
                  _tmpfilesdir='/usr/lib/tmpfiles.d', _sysconfdir='/etc',
                  _sharedstatedir='/var/lib', _localstatedir='/var', _datadir='/usr/share')
    for i, path in enumerate(['systemd/magnusd.service', 'sysusers.d/magnus.conf',
                              'tmpfiles.d/magnus.conf', 'magnus.conf',
                              'systemd/10-http3.conf', 'html/index.html'], 1):
        macros['SOURCE' + str(i)] = str(here / path)
    body = spec.split('\n%install\n')[1].split('\n%check\n')[0]
    body = re.sub(r'^%if %\{with http3\}\n(.*?)^%endif$', r'\1' if on else '', body,
                  flags=re.M | re.S)
    body = re.sub(r'%\{(\w+)\}', lambda m: shlex.quote(macros[m[1]]), body)
    sp.run(['bash', '-ec', body], cwd=root, check=True, umask=0o022)
    service = root / 'usr/lib/systemd/system/magnusd.service'

    def read(path):
        return re.sub(r'\\\n\s*', ' ', path.read_text())

    unit = read(service)
    for line in ['User=magnus', 'Group=magnus', 'UMask=0077', 'ReadWritePaths=/etc/magnus']:
        require(line in unit.splitlines(), line)
    require(re.search(r'^u magnus - ', (root / 'usr/lib/sysusers.d/magnus.conf').read_text(), re.M),
            'sysusers')
    tmpfiles = (root / 'usr/lib/tmpfiles.d/magnus.conf').read_text()
    for kind, path in [('Runtime', '/run/magnus'), ('State', '/var/lib/magnus'),
                       ('Logs', '/var/log/magnus')]:
        for suffix in ['=magnus', 'Mode=0750']:
            line = kind + 'Directory' + suffix
            require(line in unit.splitlines(), line)
        if kind == 'Runtime':
            (root / 'run/magnus').mkdir(parents=True, mode=0o750)
        else:
            require(f'd {path} 0750 magnus magnus -' in tmpfiles.splitlines(), path)
    # Unprivileged install cannot chown. Check RPM metadata separately.
    for path, mode, owner in [('/etc/magnus', '0770', 'root'), (config, '0640', 'root'),
                              ('/var/lib/magnus', '0750', 'magnus'),
                              ('/var/log/magnus', '0750', 'magnus')]:
        require((root / path[1:]).stat().st_mode & 0o777 == int(mode, 8), path)
        require(f'%attr({mode},{owner},magnus) {path}' in
                re.sub(r'%\{(_\w+)\}', lambda m: macros.get(m[1], m[0]), spec), path)
    conf = root / config[1:]
    original = conf.read_text()
    require(f'root = {html}' in original.splitlines() and 'port = 8080' in original.splitlines(),
            'default config')
    require((root / html[1:] / 'index.html').is_file(), html)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    conf.write_text(original.replace(html, str(root / html[1:])).replace(
        'port = 8080', f'port = {port}\nlisten_address = 127.0.0.1'))
    if not on:
        smoke(root, unit, sbin, port)
    else:
        smoke(root, read(Path(str(service) + '.d/10-http3.conf')), '/usr/libexec/magnus-http3', port)


if __name__ == '__main__':
    if len(sys.argv) not in (2, 3):
        sys.exit('usage: python3 check-start.py BIN_OFF_DIR [BIN_ON_DIR]')
    for directory in ['/usr/sbin', '/usr/bin']:
        for optional in [None] + sys.argv[2:]:
            with tempfile.TemporaryDirectory() as tmp:
                check(Path(tmp), sys.argv[1], optional, directory)
        print('PASS staged startup', directory)
