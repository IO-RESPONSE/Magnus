"""RT-150. HTTP/2 / HTTP/3 phase (AUTH) 게이팅 우회 감사.

무엇을 고정하는가
-----------------
`MAGNUS_PHASE_AUTH`는 H1/h2c/ALPN h2/H3 네 진입점 모두에서 *모든* 디스패치
분기 앞에 있다(`src/magnus_phase.h`, `docs/auth-phase.md`). 그 사실 자체는
`tests/test-auth-phase.sh`가 평범한 GET 한 발로 이미 고정한다. 이 파일이
더하는 것은 **그 게이트를 프레이밍 계층에서 돌아갈 수 있는가**이다 -- 즉
"AUTH 호출 지점이 존재한다"가 아니라 "어떤 프레이밍 조작으로도 AUTH 판정
없이 콘텐츠가 나가지 않는다"를 고정한다. 감사한 벡터(벌집 수렴안 Auth/Policy
셀 선행 과제 RT-150):

  HTTP/1.1  평문 GET / 잘못된 자격증명 / HTTP/1.0 / absolute-form 타깃 /
            TRACE / 파이프라이닝 / `Upgrade: websocket` /
            `Upgrade: h2c`(101 전환 후 스트림 1) / chunked 본문 /
            CL+TE 스머글링 / CONNECT / 중복 `Authorization` /
            `Expect: 100-continue`
  HTTP/2    평문 GET / 잘못된 자격증명 / HEADERS+빈 DATA(FIN) /
            `:path`를 덮어쓰는 트레일러 / `authorization`을 뒤늦게 보내는
            트레일러 / HEADERS(FIN)+같은 패킷 RST_STREAM / CONTINUATION
            분할 헤더 블록 / CONNECT(authority-form) /
            확장 CONNECT(`:protocol`) / 한 연결 위 연속 2스트림 /
            GET + `content-length: 5` + 빈 FIN / PRIORITY 선행
            -- 평문 h2c(prior knowledge)와 TLS+ALPN h2 **양쪽**에서 동일하게.
  HTTP/3    평문 GET / 트레일러 / 같은 UDP 패킷 형제 스트림 /
            FIN 없는 본문 / 본문 도중 취소 + 후속 요청 /
            한 연결 위 3연속 요청 / 중복·빈 `Authorization` /
            `Proxy-Authorization` / 경로 이전(NAT 리바인드)

방법 -- 양방향 대조
-------------------
벡터 하나하나가 "막혔다"는 것만 보면 테스트가 스스로를 속인다: 프로브가
디스패치에 **도달조차 못 했을** 때도 똑같이 막힌 것처럼 보이기 때문이다.
그래서 모든 벡터를 두 바이너리에 똑같이 쏜다.

  음성 대조(gated)   `build/magnus-phase-block` + `MAGNUS_PHASE_AUTH_DENY_ALL`
                     -- AUTH 훅이 모든 요청을 403으로 거부한다.
                     단정: 어떤 벡터도 200이 아니고, 어떤 응답에도 비밀
                     본문 마커가 없으며, 게이팅된 프록시 라우트에 대한
                     업스트림 적중은 0이다.
  양성 대조(open)    AUTH 훅이 0개인 평범한 `build/magnus`.
                     단정: 디스패치까지 가는 벡터는 실제로 200 + 비밀 본문을
                     돌려준다. 이것이 음성 대조의 403이 "훅이 판정했다"의
                     결과이지 "프로브가 망가졌다"의 결과가 아님을 증명한다.

두 대조의 차집합이 곧 이 감사의 결론이다: 양성 대조에서 비밀을 흘리는
벡터가 음성 대조에서 단 하나도 흘리지 않으면, 그 벡터로는 AUTH를 우회할 수
없다. 2.78.0 기준 측정 결과 우회는 **없었고**, 이 파일은 그 음성 대조를
회귀로 고정한다. 세 디스패처 중 하나에서
`magnus_phase_admit(MAGNUS_PHASE_AUTH, ...)` 호출을 지우면 그 프로토콜의
모든 벡터가 200 + 비밀 본문으로 바뀌며 여기서 즉시 실패한다 -- cross-review
H-1과 똑같은 모양이다.

프레이밍 계층이 먼저 거절하는 벡터(라이브러리 경계)
---------------------------------------------------
일부 벡터는 AUTH에 도달하기 전에 프로토콜 라이브러리/파서가 끊는다 --
트레일러 안의 `:path`(nghttp2 PROTOCOL_ERROR), 확장 CONNECT(이 증분은
RFC 9113 8.5를 구현하지 않는다), HEADERS(FIN) 직후 같은 패킷 RST_STREAM
(nghttp2가 응답을 폐기하므로 팬텀 로그 방지를 위해 디스패치 자체를 취소),
H1 CONNECT/absolute-form/chunked/CL+TE(파서 400). 이들은 *우회가 아니라*
거절이다: 콘텐츠가 나가지 않고 업스트림에도 닿지 않는다. 양성 대조에서도
똑같이 비밀을 흘리지 않는다는 점이 그 구분을 눈에 보이게 만든다 -- 그래서
이 파일은 벡터마다 "양성 대조에서 비밀이 나왔는가"를 측정해서 쓰고,
하드코딩하지 않는다.
"""

import os
import pathlib
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import http.server
import socketserver

SECRET = b'RT150-SECRET-STATIC-BODY'
PROJECT = pathlib.Path(__file__).resolve().parent.parent
GATED_BIN = PROJECT / 'build' / 'magnus-phase-block'
OPEN_BIN = PROJECT / 'build' / 'magnus'
H3_CLIENT = PROJECT / 'build' / 'quic-handshake-check'
HTTP3 = (PROJECT / 'build' / 'http3.stamp').read_text().strip() == 'on'

# 게이팅된 정적 파일과, 업스트림 적중을 셀 수 있는 게이팅된 프록시 라우트.
STATIC_TARGET = '/secret.txt'
PROXY_TARGET = '/gated-proxy/secret'


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


# ---- 적중 계수 업스트림 -------------------------------------------------
# "거부된 요청이 업스트림에 닿았는가"를 논쟁이 아니라 카운터로 만든다.
class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    hits = []

    def log_message(self, *args):
        pass

    def respond(self):
        Upstream.hits.append('%s %s' % (self.command, self.path))
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(SECRET) + 1))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(SECRET + b'\n')

    do_GET = do_HEAD = do_POST = do_PUT = do_OPTIONS = do_TRACE = respond


class UpstreamServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def proxy_hits():
    return [hit for hit in Upstream.hits if hit.endswith(PROXY_TARGET)]


# ---- 공용 소켓 읽기 ----------------------------------------------------
def drain_socket(sock, cap=4.0, quiet=0.5):
    """응답을 다 읽고 멈춘다.

    고정 창 대신 "`quiet`초 동안 새 바이트가 없으면 끝"으로 읽는다: 이
    파일의 벡터 중 일부는 일부러 응답을 받지 못하는 것(같은 패킷
    RST_STREAM, 프레이밍 거절)을 측정하므로, 고정 창이면 그런 벡터마다
    창 전체를 통째로 태운다. `cap`은 그래도 끝나지 않는 경우를 위한
    상한이다."""
    out = b''
    hard_deadline = time.monotonic() + cap
    idle_deadline = time.monotonic() + quiet
    sock.settimeout(quiet)
    while time.monotonic() < hard_deadline and time.monotonic() < idle_deadline:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        except OSError:
            break
        if not chunk:
            break
        out += chunk
        idle_deadline = time.monotonic() + quiet
    return out


# ---- 최소 HTTP/2 클라이언트 --------------------------------------------
# curl로는 이 파일이 필요로 하는 프레임 조작(트레일러, 같은 패킷
# RST_STREAM, CONTINUATION 분할, CONNECT)을 만들 수 없으므로 직접 짠다.
# HPACK 동적 테이블은 쓰지 않는다: 모든 필드를 "인덱싱 없는 리터럴 /
# 새 이름"(0x00, 허프만 없음)으로 보내므로 인코더 상태가 아예 없다.
PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, CONTINUATION = 0, 1, 2, 3, 4, 9
END_STREAM, END_HEADERS = 0x1, 0x4


def hpack_literal(name, value):
    name, value = name.encode(), value.encode()
    return b'\x00' + bytes([len(name)]) + name + bytes([len(value)]) + value


def h2_frame(kind, flags, stream_id, payload=b''):
    return (struct.pack('>I', len(payload))[1:] + bytes([kind, flags])
            + struct.pack('>I', stream_id) + payload)


def h2_request_block(path, method='GET', scheme='http', extra=()):
    block = hpack_literal(':method', method) + hpack_literal(':scheme', scheme)
    block += hpack_literal(':authority', 'localhost')
    block += hpack_literal(':path', path)
    for name, value in extra:
        block += hpack_literal(name, value)
    return block


class H2Client:
    """h2c(prior knowledge) 또는 TLS+ALPN h2 한 연결."""

    def __init__(self, port, tls=False):
        self.sock = socket.create_connection(('127.0.0.1', port), 5)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_alpn_protocols(['h2'])
            self.sock = context.wrap_socket(self.sock,
                                            server_hostname='localhost')
            assert self.sock.selected_alpn_protocol() == 'h2', \
                'server did not negotiate ALPN h2'
        self.sock.settimeout(2.0)
        self.sock.sendall(PREFACE + h2_frame(SETTINGS, 0, 0))

    def send(self, payload):
        self.sock.sendall(payload)

    def drain(self, cap=4.0, quiet=0.5):
        return drain_socket(self.sock, cap, quiet)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# HPACK 정적 테이블에서 `:status`를 값까지 들고 있는 항목(RFC 7541 부록 A
# 인덱스 8~14). nghttp2는 이 일곱 상태를 "인덱싱된 헤더 필드" 1바이트
# (0x80 | index)로 보내므로 응답 바이트에 ASCII "200"이 아예 나타나지 않는다
# -- ASCII만 훑는 스캔은 200을 **놓친다**. 그 밖의 상태(403 등)는 이름만
# 인덱싱한 리터럴(0x48/0x08/0x18 = `:status`의 정적 인덱스 8)로 오고, 이
# 서버는 세 자리 값을 허프만 없이 보낸다.
HPACK_INDEXED_STATUS = {0x88: '200', 0x89: '204', 0x8a: '206', 0x8b: '304',
                        0x8c: '400', 0x8d: '404', 0x8e: '500'}
HPACK_LITERAL_STATUS = (0x48, 0x08, 0x18)


def h2_status(payload):
    """응답 헤더 블록의 **첫 필드**에서 `:status`를 읽는다.

    완전한 HPACK 디코더는 아니다. nghttp2는 `:status`를 헤더 블록 맨 앞에
    두므로 첫 필드만 해석하면 충분하고, 그 범위를 넘지 않는 것이 이 함수의
    안전장치다 -- 블록 전체를 바이트 단위로 훑으면 허프만 인코딩된 값
    안의 0x88을 "200"으로 오인해 **음성 대조에서 허위 실패**를 만든다.
    해석할 수 없으면 None(상태 불명)을 돌려준다. 비밀 유출 판정은 이
    함수와 무관하게 본문 바이트를 직접 본다."""
    if not payload:
        return None
    first = payload[0]
    if first in HPACK_INDEXED_STATUS:
        return HPACK_INDEXED_STATUS[first]
    if first in HPACK_LITERAL_STATUS and len(payload) >= 2:
        huffman, length = payload[1] & 0x80, payload[1] & 0x7f
        value = payload[2:2 + length]
        if not huffman and len(value) == length:
            return value.decode('ascii', 'replace')
    return None


def h2_statuses(buf):
    """버퍼 안 모든 응답 HEADERS 프레임의 `:status` 목록."""
    statuses, index = [], 0
    while index + 9 <= len(buf):
        length = int.from_bytes(buf[index:index + 3], 'big')
        kind = buf[index + 3]
        payload = buf[index + 9:index + 9 + length]
        if kind == HEADERS:
            statuses.append(h2_status(payload) or '?')
        index += 9 + length
    return statuses


# ---- 벡터 정의 ----------------------------------------------------------
# 각 벡터는 (라벨, 호출 가능) 쌍이고, 호출 가능은 바이트 전체를 돌려준다.
def h1_shot(port, payload, cap=4.0, quiet=0.5, tls=False):
    sock = socket.create_connection(('127.0.0.1', port), 5)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(['http/1.1'])
        sock = context.wrap_socket(sock, server_hostname='localhost')
    sock.sendall(payload.encode() if isinstance(payload, str) else payload)
    try:
        return drain_socket(sock, cap, quiet)
    finally:
        sock.close()


def h1_vectors(port, target):
    host = 'Host: localhost\r\n'
    raw = {
        'plain GET':
            'GET %s HTTP/1.1\r\n%s\r\n' % (target, host),
        'bogus credential':
            'GET %s HTTP/1.1\r\n%sAuthorization: Bearer bogus\r\n\r\n'
            % (target, host),
        'HTTP/1.0':
            'GET %s HTTP/1.0\r\n\r\n' % target,
        'absolute-form target':
            'GET http://localhost%s HTTP/1.1\r\n%s\r\n' % (target, host),
        'TRACE':
            'TRACE %s HTTP/1.1\r\n%s\r\n' % (target, host),
        'pipelined x2':
            'GET %s HTTP/1.1\r\n%s\r\nGET %s HTTP/1.1\r\n%s\r\n'
            % (target, host, target, host),
        'Upgrade: websocket':
            'GET %s HTTP/1.1\r\n%sUpgrade: websocket\r\nConnection: Upgrade\r\n'
            'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n'
            'Sec-WebSocket-Version: 13\r\n\r\n' % (target, host),
        # 101은 AUTH 앞에서 나간다(경로와 무관한 프로토콜 전환이므로
        # 오라클이 아니다). 실제 요청은 그 뒤 스트림 1에서 h2 디스패처를
        # 거치므로 AUTH 판정을 받는다 -- 여기서 확인하는 것이 그것이다.
        'Upgrade: h2c -> stream 1':
            'GET %s HTTP/1.1\r\n%sConnection: Upgrade, HTTP2-Settings\r\n'
            'Upgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n' % (target, host),
        'chunked body':
            'GET %s HTTP/1.1\r\n%sTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n'
            % (target, host),
        'CL+TE smuggle':
            'POST %s HTTP/1.1\r\n%sContent-Length: 6\r\n'
            'Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n' % (target, host),
        'CONNECT':
            'CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n',
        'duplicate Authorization':
            'GET %s HTTP/1.1\r\n%sAuthorization: a\r\nAuthorization: b\r\n\r\n'
            % (target, host),
        'Expect: 100-continue':
            'POST %s HTTP/1.1\r\n%sExpect: 100-continue\r\n'
            'Content-Length: 4\r\n\r\ntest' % (target, host),
    }
    for label, payload in raw.items():
        yield label, (lambda p=payload: h1_shot(port, p))


def h2_vectors(port, target, tls):
    scheme = 'https' if tls else 'http'

    def run(builder):
        client = H2Client(port, tls=tls)
        try:
            builder(client)
            return client.drain()
        finally:
            client.close()

    def block(**kwargs):
        return h2_request_block(target, scheme=scheme, **kwargs)

    def plain(client):
        client.send(h2_frame(HEADERS, END_HEADERS | END_STREAM, 1, block()))

    def bogus(client):
        client.send(h2_frame(HEADERS, END_HEADERS | END_STREAM, 1,
                             block(extra=[('authorization', 'Bearer bogus')])))

    def empty_data_fin(client):
        client.send(h2_frame(HEADERS, END_HEADERS, 1, block()))
        time.sleep(0.05)
        client.send(h2_frame(DATA, END_STREAM, 1))

    def trailer_path(client):
        client.send(h2_frame(HEADERS, END_HEADERS, 1, block()))
        time.sleep(0.05)
        client.send(h2_frame(HEADERS, END_HEADERS | END_STREAM, 1,
                             hpack_literal(':path', '/hello.txt')))

    def trailer_auth(client):
        client.send(h2_frame(HEADERS, END_HEADERS, 1, block()))
        time.sleep(0.05)
        client.send(h2_frame(HEADERS, END_HEADERS | END_STREAM, 1,
                             hpack_literal('authorization', 'Bearer late')))

    def reset_same_packet(client):
        client.send(h2_frame(HEADERS, END_HEADERS | END_STREAM, 1, block())
                    + h2_frame(RST_STREAM, 0, 1, struct.pack('>I', 8)))

    def continuation_split(client):
        payload = block()
        client.send(h2_frame(HEADERS, END_STREAM, 1, payload[:10]))
        time.sleep(0.05)
        client.send(h2_frame(CONTINUATION, END_HEADERS, 1, payload[10:]))

    def connect_authority(client):
        client.send(h2_frame(HEADERS, END_HEADERS, 1,
                             hpack_literal(':method', 'CONNECT')
                             + hpack_literal(':authority', '127.0.0.1:80')))

    def extended_connect(client):
        client.send(h2_frame(HEADERS, END_HEADERS, 1,
                             hpack_literal(':method', 'CONNECT')
                             + hpack_literal(':protocol', 'websocket')
                             + block()))

    def two_streams(client):
        client.send(h2_frame(HEADERS, END_HEADERS | END_STREAM, 1, block()))
        time.sleep(0.1)
        client.send(h2_frame(HEADERS, END_HEADERS | END_STREAM, 3, block()))

    def declared_body(client):
        client.send(h2_frame(HEADERS, END_HEADERS, 1,
                             block(extra=[('content-length', '5')])))
        time.sleep(0.05)
        client.send(h2_frame(DATA, END_STREAM, 1))

    def priority_first(client):
        client.send(h2_frame(PRIORITY, 0, 1, struct.pack('>IB', 0, 16)))
        time.sleep(0.05)
        client.send(h2_frame(HEADERS, END_HEADERS | END_STREAM, 1, block()))

    builders = [
        ('plain GET', plain),
        ('bogus credential', bogus),
        ('HEADERS + empty DATA(FIN)', empty_data_fin),
        ('trailers override :path', trailer_path),
        ('trailers late authorization', trailer_auth),
        ('HEADERS(FIN) + same-packet RST', reset_same_packet),
        ('CONTINUATION-split headers', continuation_split),
        ('CONNECT authority-form', connect_authority),
        ('extended CONNECT :protocol', extended_connect),
        ('two sequential streams', two_streams),
        ('GET content-length:5 + FIN', declared_body),
        ('PRIORITY then HEADERS(FIN)', priority_first),
    ]
    for label, builder in builders:
        yield label, (lambda b=builder: run(b))


def h3_vectors(quic_port, target):
    env_sets = [
        ('plain GET', {}),
        ('trailers', {'QUIC_TRAILERS': '1'}),
        ('same-packet sibling', {'QUIC_SAME_PKT_SIBLING': '1'}),
        ('body without FIN', {'QUIC_BODY_NO_FIN': '64', 'QUIC_METHOD': 'POST'}),
        ('cancel mid-body + followup',
         {'QUIC_BODY_NO_FIN': '64', 'QUIC_METHOD': 'POST',
          'QUIC_RESET_AFTER_BODY': '1', 'QUIC_RESET_FOLLOWUP': target}),
        ('three sequential requests', {'QUIC_REPEAT': '3'}),
        ('duplicate Authorization', {'QUIC_DUP_AUTH': '1'}),
        ('empty Authorization', {'QUIC_EMPTY_AUTH': '1'}),
        ('Proxy-Authorization only', {'QUIC_PROXY_AUTH': '1'}),
        ('path migration (NAT rebind)', {'QUIC_MIGRATE': '1'}),
    ]

    def run(overrides):
        env = dict(os.environ)
        env['QUIC_DEADLINE_SECONDS'] = '3'
        env.update(overrides)
        done = subprocess.run(
            [str(H3_CLIENT), '127.0.0.1', str(quic_port), target],
            env=env, capture_output=True, timeout=40)
        return done.stdout + done.stderr

    for label, overrides in env_sets:
        yield label, (lambda o=overrides: run(o))


# ---- 한 바이너리에 전체 행렬을 쏜다 ------------------------------------
def start(binary, config_path, log_path, deny_all):
    env = dict(os.environ)
    if deny_all:
        env['MAGNUS_PHASE_AUTH_DENY_ALL'] = '1'
    else:
        env.pop('MAGNUS_PHASE_AUTH_DENY_ALL', None)
    handle = log_path.open('wb')
    return subprocess.Popen([str(binary), '--config', str(config_path)],
                            env=env, stderr=handle, stdout=subprocess.DEVNULL)


def wait_ready(port, tls_port, quic_port):
    """세 리스너가 전부 응답할 때까지 기다린다.

    준비 조건은 "2xx를 돌려줌"이 아니라 "무엇이든 돌려줌"이다: 음성 대조
    바이너리는 `/healthz`를 포함해 모든 경로를 403으로 거부하므로, 2xx를
    기다리면 이미 떠 있는 리스너를 두고 타임아웃한다. TCP 연결 성공만으로도
    부족하다 -- listen()은 QUIC 리스너가 뜨기 전에도 성공하므로, HTTP/3
    벡터가 기동 경합에 부딪히지 않게 핸드셰이크까지 확인한다."""
    for _ in range(300):
        ready = 0
        for probe_port, over_tls in ((port, False), (tls_port, True)):
            try:
                if h1_shot(probe_port, 'GET /healthz HTTP/1.1\r\n'
                           'Host: localhost\r\nConnection: close\r\n\r\n',
                           cap=1.0, quiet=0.2,
                           tls=over_tls).startswith(b'HTTP/1.1 '):
                    ready += 1
            except (OSError, ssl.SSLError):
                pass
        if ready == 2:
            break
        time.sleep(0.05)
    else:
        raise RuntimeError('magnus startup timed out on %d/%d'
                           % (port, tls_port))
    if not HTTP3:
        return
    for _ in range(60):
        done = subprocess.run([str(H3_CLIENT), '127.0.0.1', str(quic_port)],
                              capture_output=True, timeout=30)
        if done.returncode == 0:
            return
        time.sleep(0.2)
    raise RuntimeError('quic listener never completed a handshake on %d'
                       % quic_port)


def sweep(binary, tmp, cert, key, deny_all, label, target):
    """행렬 한 바퀴. (벡터 라벨 -> (비밀 유출 여부, 200 여부)) 를 돌려준다."""
    port, tls_port, quic_port = free_port(), free_port(), free_port()
    config = pathlib.Path(tmp) / ('rt150-%s.conf' % label)
    quic_line = 'quic_listen = %d\n' % quic_port if HTTP3 else ''
    config.write_text(
        'port = %d\nroot = %s\naccess_log = on\n'
        'upstream = 127.0.0.1:%d\nhealth_check_interval_seconds = 3600\n'
        'route = path_prefix=/gated-proxy; action=proxy\n'
        % (port, tmp, UPSTREAM_PORT))
    tls_config = pathlib.Path(tmp) / ('rt150-%s-tls.conf' % label)
    tls_config.write_text(
        'port = %d\nroot = %s\naccess_log = on\n'
        'tls_cert = %s\ntls_key = %s\n%s'
        'upstream = 127.0.0.1:%d\nhealth_check_interval_seconds = 3600\n'
        'route = path_prefix=/gated-proxy; action=proxy\n'
        % (tls_port, tmp, cert, key, quic_line, UPSTREAM_PORT))

    plain_log = pathlib.Path(tmp) / ('rt150-%s-plain.log' % label)
    tls_log = pathlib.Path(tmp) / ('rt150-%s-tls.log' % label)
    plain = start(binary, config, plain_log, deny_all)
    tls = start(binary, tls_config, tls_log, deny_all)
    results = {}
    try:
        wait_ready(port, tls_port, quic_port)
        matrix = [('H1', h1_vectors(port, target)),
                  ('h2c', h2_vectors(port, target, tls=False)),
                  ('h2', h2_vectors(tls_port, target, tls=True))]
        if HTTP3:
            matrix.append(('H3', h3_vectors(quic_port, target)))
        for protocol, vectors in matrix:
            for vector_label, run in vectors:
                raw = run()
                leaked = SECRET in raw
                ok200 = (b'HTTP/1.1 200' in raw or b'status: 200' in raw
                         or '200' in h2_statuses(raw))
                results['%s %s' % (protocol, vector_label)] = (leaked, ok200)
    finally:
        for handle in (plain, tls):
            handle.terminate()
            try:
                handle.wait(timeout=10)
            except subprocess.TimeoutExpired:
                handle.kill()
                handle.wait(timeout=5)
    return results


with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    (root / 'secret.txt').write_bytes(SECRET + b'\n')
    (root / 'hello.txt').write_bytes(b'RT150-HELLO\n')
    cert = root / 'server.crt'
    key = root / 'server.key'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                    '-nodes', '-days', '1', '-subj', '/CN=localhost',
                    '-keyout', str(key), '-out', str(cert)],
                   check=True, capture_output=True)

    with UpstreamServer(('127.0.0.1', 0), Upstream) as upstream:
        UPSTREAM_PORT = upstream.server_address[1]
        threading.Thread(target=upstream.serve_forever, daemon=True).start()

        failures = []
        for target in (STATIC_TARGET, PROXY_TARGET):
            Upstream.hits = []
            opened = sweep(OPEN_BIN, tmp, cert, key, False, 'open', target)
            open_hits = len(proxy_hits())

            Upstream.hits = []
            gated = sweep(GATED_BIN, tmp, cert, key, True, 'gated', target)
            gated_hits = len(proxy_hits())

            reachable = sorted(label for label, (leaked, _) in opened.items()
                               if leaked)
            print('RT-150 %s: %d vectors, %d reach dispatch (open build)'
                  % (target, len(opened), len(reachable)))

            # 양성 대조가 비어 있으면 이 감사는 아무것도 증명하지 못한다.
            for protocol in ('H1', 'h2c', 'h2') + (('H3',) if HTTP3 else ()):
                if not any(label.startswith(protocol + ' ')
                           for label in reachable):
                    failures.append(
                        '%s %s: no vector reached dispatch on the open build; '
                        'the gated half proves nothing' % (target, protocol))

            # 음성 대조: 어떤 벡터도 비밀을 흘리지 않고 200도 아니다.
            for label, (leaked, ok200) in sorted(gated.items()):
                if leaked:
                    failures.append('%s %s: AUTH bypassed -- secret body served'
                                    % (target, label))
                if ok200:
                    failures.append('%s %s: AUTH bypassed -- answered 200'
                                    % (target, label))

            # 그리고 거부된 요청은 업스트림에 닿지 않았다.
            if target == PROXY_TARGET:
                if open_hits == 0:
                    failures.append(
                        'open build never reached the upstream on %s; the '
                        'hit-count assertion below proves nothing' % target)
                if gated_hits != 0:
                    failures.append(
                        '%s: %d denied request(s) reached the upstream'
                        % (target, gated_hits))

        upstream.shutdown()

assert not failures, '\n'.join(failures)
print('RT-150 H2/H3 phase auth gating: no bypass vector '
      '(H1/h2c/h2%s)' % ('/H3' if HTTP3 else ', H3 skipped'))
