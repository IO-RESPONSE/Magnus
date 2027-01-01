# Architecture

```text
Operator / CI → magnusctl check → local config + TLS material validation
              → magnusctl → Unix socket → magnusd
                                            |
                                  validate / snapshot / reload
                                            |
                                     Magnus data plane
                                            |
                                    upstream applications
```

## RPM 설치와 업그레이드 시 확인할 경로 (2.61.0)

기본 유닛은 `magnus` 계정으로 `/etc/magnus/magnus.conf`를 검사한 뒤 같은
파일로 감독자를 기동한다. 기본 패키지는 RPM의 `%{_sbindir}`, HTTP/3
드롭인은 `/usr/libexec/magnus-http3`에서 감독자·워커·제어 도구를 모두
선택한다. 업그레이드 전에는 보존할 설정을 새 버전의 해당 `magnusctl check`로
검사한다. 설정과 `/var/lib/magnus/magnus.conf.last-good`, 헬스 프로브가
읽는 인증서는 일반 파일이어야 하며, 설정과 스냅샷은 1 MiB 이하,
인증서·체인·키는 64 KiB 이하, CA 번들은 1 MiB 이하여야 한다
(cycle0031 RT-118에서 분리된 상한 — 아래 항목). 키는 **암호화되지 않은**
PEM이어야 한다: magnus에는 패스프레이즈 소스가 없으므로 암호화된 키는
터미널을 읽지 않고 즉시 거부된다. `upstream_tls_ca_file`에는 CRL만이 아니라
**인증서 앵커가 최소 하나** 들어 있어야 한다. OpenSSL에 경로를 넘기는 로더는
이 트리에 더 이상 없다. 이 조건들은 전부 `magnusctl check`가 **직접 로드해**
확인한다(cycle0231 RT-119 — 아래 항목): 통과 줄의 `tls_material=`가 무엇을
로드했는지 밝히고, 설정됐지만 워커가 열지 않는 `upstream_tls_ca_file`(피어 검증이
꺼져 있거나 https 업스트림이 없는 경우)은 **검사되지 않았음**을 사유와 함께
알린다. 인증서 **유효 기간**은 거부가 아니라 **경고**다(cycle0431 RT-120 —
아래 항목): 만료·아직 유효하지 않은 인증서는 워커도 `check`도 막지 않고 그대로
서비스되지만, `check`가 제시 체인의 인증서마다 notBefore/notAfter와 경과/잔여
기간을 stderr에 경고하고 "magnus가 그대로 서비스한다"고 명시한다. cycle1231
RT-123부터는 **돌고 있는 워커도 같은 판정을 주기적으로 다시 내린다**(아래 항목):
`check`는 배포 전에 한 번 답할 뿐이고 인증서 창은 설정을 전혀 바꾸지 않아도
나빠지는 유일한 속성이므로, 워커가 1Hz 스윕에서 15초마다 제시 체인을 다시 읽어
진단 줄과 `/metrics` 게이지로 내보낸다 — 요청 경로 비용은 0이고, 동작은 여전히
바뀌지 않는다. 재료를 읽는
주체는 `check`를 실행한 사용자이므로 배포 유닛처럼 `User=magnus`로, 서비스
자신의 샌드박스 안에서 검사해야 판정이 일치한다.

기본 페이지는 `/index.html`로 요청한다. 설정 변경은 관리자가 검증한 파일을
`root:magnus 0640`으로 배치하고 `systemctl reload magnusd`로 적용한다.
후보 파일을 위치 인자로 주는 `magnusctl reload`는 기존 설정이 65,536바이트
이상이면 자체 복구 버퍼 한계로 거부하며 대상 파일에 쓰기 권한도 필요하다.
초기 설정에는 서비스 계정의 쓰기 권한이 없다. 유닛은 후보 인자를 생략한다.

기동 후 같은 UID로 `magnusctl status --socket /run/magnus/magnusd.sock`을
실행한다. 이 경로에 각각 `.log`, `.dns`, `.health`를 붙인 파일은 셀의
Unix SEQPACKET 소켓이다. 로그 회전 대상에서 제외한다. 액세스 로그는
저널로 가며 감사 파일은 `/var/log/magnus/audit.log`다. 감사 레코드의
actor와 detail 안의 제어 문자는 `%XX`로 기록된다. 느린 FIFO에서 200 ms
재시도 예산을 소진하면 레코드가 유실될 수 있어 저널 경고와 이후 감사
로그의 `action=audit result=warn` 누계를 함께 확인한다.
[패키지 기동 절차](../packaging/README.md)에서 실제 명령과 권한을 확인할 수 있다.


## Data plane

독립 C17/epoll 엔진으로 구성한다. 요청은 관리 데몬과 별도 프로세스에서 처리한다.

### Magnus Phase Engine

Magnus 모듈은 공통 SDK를 통해 ingress, route, auth, response, log phase에 handler를 등록한다.
handler는 priority 순서로 실행되며 event loop 안에서 blocking I/O 없이 동작해야
한다.

```text
request → ingress hooks → route hooks → auth hooks → content → response hooks → log hooks
```

일반 빌드는 INGRESS에 `request-trace`(priority 100)를 등록한다. 이 훅은
request ID가 비어 있을 때만 32자리 ID를 만든다. 응답 헤더는 응답 작성 코드가
구성한다. RESPONSE는 차단 가능한 단계이며 차단 훅은 테스트 빌드에서 등록한다.
FastCGI/SCGI/uwsgi 게이트웨이의 정상 응답과 502/504 실패 경로 모두
`magnus_phase_request_begin()`으로 실제 메서드·경로·request ID를 채운 뒤
`RESPONSE` 차단 게이트와 `LOG` 훅을 거친다.

### 프로토콜 패리티 원칙

- **HEAD 본문 금지 (RFC 9110 §9.3.2)**: 정적·프록시·캐시·게이트웨이 성공/차단/502/504 및 HTTP/1.1 조기 거부 경로(400/413/414/429/431/500/505) 전반에서 `HEAD` 응답은 본문 바이트를 송신하지 않는다. WebSocket 업그레이드(`Upgrade: websocket`)는 RFC 6455 §4.1/§4.2.1에 따라 HTTP/1.1 `GET` 요청에서 쉼표 구분 토큰(`Upgrade: websocket`, 모든 `Connection` 헤더 중 `upgrade` 토큰 — 헤더 값 저장 한도 191바이트(종단 NUL 제외) 절단 경계에 걸린 후행 토큰은 fail-closed 불일치 처리), 단일 정규 24문자 Base64(16바이트, 마지막 데이터 문자의 하위 4 패딩 비트 0 + `==`) `Sec-WebSocket-Key`, 단일 `Sec-WebSocket-Version: 13`이 모두 충족된 경우에만 허용되며, `HEAD`/HTTP/1.0/부분문자열(`Connection: not-upgrade`)/비정상 키/누락·비-13 버전 요청은 일반 프록시 경로를 거치고 비-101 응답에서는 클라이언트의 `Connection: close`가 보존된다. 또한 비-WebSocket 프록시 및 FastCGI/SCGI/uWSGI 게이트웨이 경로는 업스트림 `1xx`(100/101 등) 응답을 502로 fail-closed 차단한다. HTTP/1.1·HTTP/2·HTTP/3 프록시 모두 keep-alive 업스트림의 정상 `HEAD` 응답(헤더 후 0바이트 본문)에서 대기하지 않고 즉시 완료한다.
- **업스트림 조기 종료와 재시도 경계 (cycle2231 RT-133)**: 업스트림이 연결을 수락하고 요청을 끝까지 읽은 뒤 **응답 헤더를 한 바이트도 보내지 않고** 종료(FIN)하면 H1·H2·H3 모두 **즉시 502**다. 완전한 상태줄+헤더 블록이 없으면 중계할 응답 자체가 없으므로 **부분 헤더 후 종료**도 같은 즉시 502이며, **완전한 헤더 뒤 부분 본문**에서 끊긴 경우의 기존 처리(선언된 프레이밍과 짧은 본문을 그대로 중계하는 잘림 전파)는 바뀌지 않는다. 2.70.0 베이스라인 실측에서는 같은 조기 종료가 프로토콜마다 달랐다: H1·H3는 ~0.02s에 502였지만 H2는 `MAGNUS_PROXY_READ_TIMEOUT_SECONDS` 전체(실측 10.04s)를 보류한 뒤 504였다. 원인은 탐지가 아니라 **그 뒤의 재시도**다 — 세 프로토콜의 포기 경로가 모두 다른 엔드포인트로 재시도했고, `magnus_h2_proxy_attach_upstream()`만 실패한 시도의 시도별 상태를 하나도 초기화하지 않아 재시도 측이 `upstream_headers_sent`를 참으로 물려받은 채 **요청을 아예 보내지 않고** read 타임아웃 스윕까지 기다렸으며, H1·H3는 그 상태를 초기화한 덕에 멈추지는 않았지만 대신 요청을 **재전송**했다(클라이언트 요청 1건당 업스트림이 같은 요청을 2번 수신, H1의 `POST`까지 포함 — 본문 버퍼는 이미 해제된 뒤라 재전송은 `Content-Length`만 있고 본문이 없어 그 시도가 다시 10초를 소모했다). 재시도마다 패시브 헬스 실패가 1건씩 기록되므로 실패 요청 1건이 엔드포인트에 2건을 부과하기도 했다. 이제 세 경로가 하나의 규칙(`magnus_proxy_retry_permitted()`, `src/magnus_static.h`)을 묻는다: **요청이 업스트림에 한 바이트도 닿지 않은 동안**(connect 거부, TLS 핸드셰이크 실패, 엔드포인트 선택 실패)에는 종전과 똑같이 자유롭게 재시도하고, 이미 닿은 뒤에는 **풀링된 연결 + 멱등 메서드 + 본문 없음**인 경우에만 재시도한다. 그 하나는 원본이 요청을 처리했을 수 없는 유일한 형태(업스트림 자신의 유휴 타임아웃이 보낸 FIN이 요청보다 먼저 큐에 들어간 stale keep-alive 경쟁)이고, 그마저도 1차 방어는 `magnus_pool_checkout()`의 `MSG_PEEK` 생존 확인이라 재시도는 그 확인과 요청 쓰기 사이의 잔여 창만 덮는다. 그 외에는 즉시 502이며 실패 1건당 패시브 헬스 실패도 정확히 1건이다. **연결·요청 수신조차 없는 실패(connect 거부)의 즉시 502와, 연결된 채 응답도 종료도 없는 업스트림의 read 타임아웃 504(H1/H2 `magnus_expire_proxies()`, H3 `magnus_quic_proxy_tick()`)는 둘 다 그대로다** — RT-133이 없앤 것은 타임아웃 정책이 아니라 그 정책이 떠안고 있던, 성공할 수 없는 재시도의 대기다. `tests/test-pentest.sh` RT-133이 H1/H2/H3 각각에 대해 0바이트 종료·부분 헤더 종료의 즉시 502, 요청 1회 수신(`GET`·`POST`), 실패 1건당 헬스 실패 1건(임계 4에서 3건 생존·4번째에 강등)과 네 가지 음성 대조(2초 지연 업스트림의 200, 무응답 업스트림의 변함없는 504, 부분 본문의 잘림 전파, 풀 재사용 유지)를 고정한다.
- **업스트림 연결 풀 지속성(RFC 9112 §9.3)과 stale 풀 재시도 패시브 헬스 경계 (cycle1831 RT-145)**:
  - `magnus_proxy_sanitize_response_headers()`(`src/magnus_proxy.c`)는 `upstream_poolable`을 결정할 때 `Content-Length`와 `Connection: close` 부재뿐 아니라 응답의 HTTP 버전 지속성 규칙(RFC 9112 §9.3)을 함께 적용한다: `HTTP/1.1`은 `Connection: close` 토큰이 없으면 지속, `HTTP/1.0`은 `Connection: keep-alive` 토큰이 명시되고 `close` 토큰이 없을 때만 지속이다(`Connection` 토큰 매칭은 쉼표·OWS 경계 기준 정확 일치). 2.75.0 베이스라인에서는 `HTTP/1.0` 응답(`python3 -m http.server` 등)도 `Connection: close`가 없으면 풀에 반납되어, 원본이 본문 전송 직후 소켓을 닫기 전에 다음 요청의 `magnus_pool_checkout()` `MSG_PEEK`가 먼저 통과하는 서브밀리초 경쟁에서 이미 닫히는 소켓이 재사용됐다.
  - 또한 H1(`magnus_proxy_connect_failed()`), H2(`magnus_h2_proxy_connect_failed()`), H3(`magnus_quic_proxy_fail()`)는 `magnus_proxy_stale_pooled_retry()`(`src/magnus_static.h`)가 참인 경우 — 즉 재사용 풀 소켓(`requests_served > 0`)이 타임아웃이 아니고 응답 헤더를 한 바이트도 받기 전(`header_accum == 0`)에 끊겨 멱등·무본문 재시도가 허용된 경우 — 에 한해 첫 실패에서 패시브 헬스(`magnus_cluster_result(..., false)`)를 즉시 차감하지 않고 풀을 우회한 **신규 TCP 연결**(`allow_pool=false`)로 재시도한다. 이로써 `health_check_failure_threshold = 1` 단일 엔드포인트 구성에서 정상 keep-alive 유휴 종료 경쟁 1회가 재시도 선택(`magnus_cluster_select()`) 자체를 차단하고 쿨다운 기간 전체를 502로 블랙홀화하는 결함을 제거한다. 신규 연결 재시도가 실패하거나 선택 가능한 엔드포인트가 없으면 패시브 헬스 실패 1건이 정상 기록된다. `tests/test-proxy.c`와 `tests/test-rt145.sh`가 두 경로와 음성 대조(진짜 다운된 백엔드의 502·비건강 전환, `HTTP/1.0` + 명시적 `Connection: keep-alive` 풀 재사용)를 고정한다.
- **GET/HEAD 및 비소비 메서드 본문 즉시 거부**: HTTP/1.1(`Content-Length > 0`), HTTP/2(`DATA` 첫 바이트 / `content-length > 0`), HTTP/3(`DATA` 첫 바이트 / `content-length > 0`) 각각의 본문 거부 분기는 `GET`/`HEAD`에 400을 반환한다. H1은 파서에서 거부하며 H2·H3에서는 요청률 제한·훅 거부·결함 `Authorization` 400·라우트 거부 등이 앞설 수 있고 H2 `gate_only`는 본문 또는 `content-length > 0`을 동반한 `GET`/`HEAD`를 경로와 무관하게 400으로 거부하며, 본문 없는 `GET`/`HEAD /healthz`에 200(드레인 중 503), 나머지 경로/메서드에 403을 반환한다. `/healthz`·`/metrics`의 rate-limit 면제는 본문 없는 정상 `GET`/`HEAD` 프로브에만 한정되며, `/metrics`는 추가로 `--admin-socket` 미설정(= 그 리스너가 실제로 `/metrics`를 응답하는 구성)일 때만 면제된다(cycle1231, 아래 항목)(본문 동반 `GET`/`HEAD`, `POST`/`PUT`/`DELETE`/`TRACE` 등 비-GET/HEAD 메서드, 그리고 HTTP/1.1 `magnus_h1_reject_early()`의 413 포함 모든 조기 거부 경로는 면제 제외). HTTP/2에서도 본문을 소비하지 않는 모든 경로(`GET`/`HEAD`, 정적 파일, `action=deny`, 비허용 메서드, FastCGI/SCGI/uWSGI 505, `/healthz`, `/metrics`(`--admin-socket` 미설정 시))는 `END_STREAM`을 기다리지 않고 첫 비어 있지 않은 `DATA` 바이트 또는 `content-length > 0` 헤더 종료 시점에 본문을 버퍼링하지 않고 즉시 응답을 제출한 뒤, 응답 `END_STREAM` 송신 직후(`magnus_h2_on_frame_send()`) RFC 9113 §8.1에 따라 `RST_STREAM(NO_ERROR)`로 미종료 요청 스트림을 닫는다. 즉시 거부 및 스트림 디스패치 커밋(gRPC 스트리밍 경로 및 선행 프레임이 동시 도착한 `Upgrade: h2c` 스트림 1 포함)은 TLS+ALPN `h2`, `h2c` prior-knowledge, `Upgrade: h2c` 선행 프레임 세 진입점 모두에서 공통 `magnus_h2_mem_recv()`를 통해 `nghttp2_session_mem_recv2()` 반환 직후 `nghttp2`가 큐잉한 제어 프레임을 `magnus_h2_drain_send()`로 먼저 배출한 뒤 `nghttp2_session_want_read()`가 여전히 참인 경우에만 실행된다(반환 후 호출자가 다시 `magnus_h2_drain_send()`로 응답을 송신한다). 따라서 동일 TCP 패킷 내 `content-length > 0` + 0바이트 `DATA` + `TRAILERS(END_STREAM)`(조기 400/405/414/431 및 gRPC 경로 포함), 동시 `RST_STREAM`, `Upgrade: h2c` 뒤 손상된 프리페이스/`RST_STREAM(1)`/`SETTINGS(sid=1)`, `CONTINUATION` 분할 프로토콜 오류, 또는 형제 스트림의 손상된 HPACK 등으로 `nghttp2`가 스트림을 리셋하거나 연결 단위 `GOAWAY`를 큐잉해 응답이 송신되지 않는 경우에도 미송신 응답에 대한 선행 액세스 로그·카운터·레이트 리미트 차감이 남지 않는다. 정상 프록시/gRPC `POST` 본문(동일 패킷 내 첫 `DATA` 청크는 `stream->body`에 버퍼링 후 즉시 `magnus_grpc_stream_attach()`로 릴레이), 0바이트 `DATA`, `content-length: 0`, 트레일러만 있는 요청, 형제 스트림 및 연결 수준 흐름 제어 윈도는 그대로 유지된다.
- **HTTP/1.1 chunked 요청 본문 (cycle2231 RT-132)**: 2.70.0까지 `magnus_http_parse()`는 **모든** `Transfer-Encoding` 필드에 400을 반환했고, 유효한 `Transfer-Encoding: chunked` 요청 본문도 예외가 아니었다. 에코 업스트림으로 실측한 음성 대조: `POST /api/echo` + `Transfer-Encoding: chunked` + `5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n`은 400이고 업스트림에 **한 번도 닿지 않는** 반면, 길이를 선언하지 않은 **같은 논리적 요청**을 HTTP/2 `DATA` 프레임으로 보내면 200이고 업스트림은 `Content-Length: 11`로 받았다. HTTP/2·HTTP/3에는 전송 코딩 자체가 없으므로(RFC 9113 §8.2.2 / RFC 9114 §4.2가 `transfer-encoding`을 malformed로 규정한다) 길이 미상 본문의 HTTP/1.1 철자가 바로 chunked이고, 한 프로토콜에서 받는 요청을 다른 프로토콜에서 거부하던 것이 이 결함이다. **받아들이는 철자는 정확히 하나다**: HTTP/1.1 요청 라인에, `Transfer-Encoding` 필드가 **단 하나**, 그 값이 OWS 없이 `chunked` 토큰 하나뿐이고, `Content-Length`가 함께 오지 않으며, 본문 의미가 정의된 메서드일 때. 나머지는 전환 전과 똑같이 전부 400이다 — CL+TE(순서 무관), 중복 TE, `identity`/`gzip`/`gzip, chunked`/`chunked, chunked`/`chunked;q=1` 같은 비-`chunked`·중첩 코딩, 후행 OWS가 붙은 값(`Content-Length: 5 `를 400으로 두는 판단과 동일한 이유로 `line_end` 기준 비교), `Transfer-Encoding : chunked`/`Transfer-Encoding\x0b: chunked` 같은 난독 필드 이름(필드 이름 토큰 검사에서 이미 걸린다), HTTP/1.0 요청 라인의 chunked(1.0 수신자에겐 정의가 없고, 하류 1.0 홉에서 생기는 버전 의존 프레이밍 분기를 노리는 모양이다), 그리고 `GET`/`HEAD` + chunked. 마지막 항목에 `Content-Length: 0`에 해당하는 예외가 없는 이유는 **chunked 본문이 비어 있는지는 스머글링에 쓰일 바로 그 바이트를 소비해 보기 전에는 알 수 없기 때문**이다. 디프레이머는 `magnus_chunked_decode()`(`src/magnus.c`)이며 원시 바이트를 `connection->input`에서 읽어 `connection->body`로 푼다 — 종료 청크와 트레일러 섹션 **뒤**에 오는 바이트는 정의상 파이프라인된 다음 요청이고, `input`에 그대로 남아 `magnus_process_input()`이 이미 기대하는 자리에 놓인다. 모든 줄은 **진짜 CRLF**로 끝나야 한다: 맨 CR, 맨 LF, 상한 초과 줄은 모두 400이다(맨 LF를 청크 종결자로 받아들이는 수신자는 받아들이지 않는 수신자와 **다른 메시지를 프레이밍하며, 그 차이가 곧 요청 스머글링이다**). 청크 크기는 16진 숫자 전용 (부호·`0x`·공백 불가, `MAGNUS_CHUNK_SIZE_DIGITS_MAX`=16자리), 청크 크기 줄과 트레일러 종결 줄은 `MAGNUS_CHUNK_LINE_MAX`=256바이트이며, chunk-ext는 RFC 9112 §7.1.1 문법(`magnus_chunk_extensions_valid()`, RT-182)을 검증한 뒤 **폐기**된다. **상한은 `magnus_max_body`로 Content-Length 본문과 동일**하되, 선언된 크기와 누적 합계 **양쪽**에 대해 데이터 한 바이트를 받기 전에 검사하므로 작은 청크 다수로 쪼갠 본문도 큰 청크 하나와 정확히 같은 천장에 걸리고, 초과는 413이다. **요청 트레일러는 중계하지 않는다** — Content-Length로 재프레이밍된 업스트림 요청에는 둘 자리가 없고, 트레일러를 헤더 필드로 승격시키면 라우팅·ACL·AUTH 판정이 모두 끝난 요청을 본문 시점 바이트가 고쳐 쓰게 된다. RT-182부터 HTTP/1.1 chunked 요청에서는 빈 트레일러 섹션(`0\r\n\r\n`)만 허용하고 모든 요청 트레일러 필드를 **400으로 거부**한다. HTTP/2 요청 트레일러(`NGHTTP2_HCAT_HEADERS`)는 RT-190에서 프레임 수신 단계의 일괄 `RST_STREAM`을 제거하고 `stream->request_trailers_received`로 분리 기록한다: 트레일러 필드는 `stream->parsed`에 반영되지 않아 라우팅·Real-IP(`Forwarded`/`X-Forwarded-For`)·`MAGNUS_PHASE_AUTH`와 격리되고, 정적 파일·조기 거부·AUTH 거부·`action=grpc` 경로는 RFC 9113 및 gRPC 스트림 종료 의미를 유지하며, 실제로 HTTP/1.1 업스트림으로 중계되는 `action=proxy` 경로에서만(`magnus_h2_dispatch()`의 `INGRESS`/`ROUTE`/`AUTH`/메서드/본문 상한 검사 통과 후) `RST_STREAM(PROTOCOL_ERROR)`로 명시 거부한다. HTTP/3는 `nghttp3`가 요청 트레일러를 검증하되 `stream->parsed`와 Shadow QPACK 스캐너에 유입시키지 않는다. **업스트림으로는 디코드한 바이트에서 재계산한 `Content-Length`로 보내며 chunked로 중계하지 않는다** — ① 이 프록시가 쓰는 업스트림 요청 라인이 HTTP/1.0이라 chunked를 보낼 합법적 방법이 없고, ② 게이트웨이는 어느 프로토콜에서든 요청 본문을 디스패치 전에 **전부 버퍼링**하므로 업스트림 첫 바이트를 쓰는 시점에 정확한 길이를 이미 알고 있으며, ③ 같은 논리적 요청의 업스트림 요청이 H1·H2·H3에서 **바이트 동일**해지고, ④ **본문이 완성되기 전에는 업스트림 레그를 시작하지 않으므로** 클라이언트가 본문 도중 끊거나 멈춰도 풀링된 커넥션을 애초에 빌린 적이 없다(받다 만 요청 본문이 다음 클라이언트를 위해 풀 소켓에 남는 일 자체가 불가능하다 — cycle2231 R-3의 HEAD 본문 풀 오염과 같은 모양). `Transfer-Encoding`은 이미 `magnus_proxy_field_blocked()`의 홉-바이-홉 목록에, `Content-Length`는 게이트웨이 소유 목록에 있으므로 **클라이언트의 프레이밍 헤더는 어느 쪽이든 백엔드에 도달하지 않는다**: 이번 변경은 magnus가 **이해하는 범위**를 넓히지 **전달하는 범위**를 넓히지 않는다. 타임아웃은 선언된 크기가 없으므로 `magnus_chunked_body_deadline()`이 **지금까지 디코드한 바이트**에 같은 최저 처리율(`MAGNUS_BODY_MIN_THROUGHPUT_BYTES_PER_SEC`)을 적용해 매번 다시 계산한다 — 1바이트씩 흘리는 클라이언트는 느린 Content-Length POST와 똑같이 30초 바닥에서 잘리고(실측 32.0초), 청크 프레이밍 바이트는 시간을 벌어 주지 않으며, 총합은 최대 크기 Content-Length 본문과 같은 최악값으로 묶인다. 캐시는 두 겹으로 닫혀 있다 — `cache_enabled`는 `GET`에만 설정되고 `GET` + chunked는 애초에 400이다.

- **Expect 처리 (RT-137 / RT-181)**. RFC 9110 §10.1.1 / §5.3에 따라 `magnus_http_expect_evaluate()`(`src/magnus_http.c`)가 H1·H2·H3 모든 요청의 `Expect` 헤더 전체 출현과 쉼표 구분 항목을 결합 판정한다. 대소문자 무관 `100-continue` 이외의 미지원 값·빈 값·절단 값·중복 조합(`Expect: bogus` + `Expect: 100-continue` 등)은 `INGRESS`/`ROUTE`/`AUTH` 이후 모든 디스패치 분기 앞에서 본문 수신을 기다리지 않고 즉시 `417 Expectation Failed`로 거부한다(중복 `Expect` 교착 차단). HTTP/1.1에서 양수 Content-Length 또는 chunked가 있고 유효한 `Expect: 100-continue`가 오면 먼저 크기 선언과 라우팅·인증·메서드를 검사해 로컬 거부 시 100 없이 최종 상태로 답하고 연결을 닫는다. 로컬 수용 후 본문이 아직 도착하지 않은 **리버스 프록시** 업로드는 `100 Continue`를 선송신하지 않고 `Connection: close` + `Expect: 100-continue`(길이 확정 시 `Content-Length`, 길이 미상 시 `Transfer-Encoding: chunked`)로 오리진에 헤더를 먼저 전달한다. 오리진이 `417`/`401` 등 `>= 200` 최종 응답을 주면 `100 Continue` 없이 즉시 클라이언트로 중계하며, 오리진이 `100 Continue`를 주면(또는 비-100 오리진에 대해 RFC 9110 §10.1.1 1초 대기 폴백이 만료되면) `100 Continue`를 정확히 1회만 송신하고(오리진의 중복 `100 Continue`는 `MAGNUS_INTERIM_LIMIT` 계수를 유지한 채 억제) 기존 본문 데드라인 안에서 본문을 수신해 열린 업스트림 소켓으로 이어 보낸다. 청크 크기 초과나 문법 오류는 업스트림을 즉시 정리한 뒤 413·400으로 끝낸다. FastCGI/SCGI/uWSGI는 HTTP 100-continue 협상이 없으므로 로컬 100을 유지하고, HTTP/1.0·본문 없는 요청·이미 본문이 도착한 요청에서는 100을 생략한다.
- **느린 응답 수신(slow read) 쓰기 진행 데드라인 (RT-141)**: 응답 송신 단계에서 클라이언트가 TCP 수신을 멈추거나(zero-window/EAGAIN), HTTP/2 흐름 제어 윈도를 `0`으로 묶어 둔 채 `PING`·형제 스트림으로 연결 유휴 타이머(`MAGNUS_IDLE_SECONDS`, 30초)만 갱신하거나, 아주 낮은 속도로 조금씩 읽어(`WINDOW_UPDATE`·소량 TCP read) 업스트림 연결·`file_fd`·스트리밍 압축기·`io_buffer`를 무기한 점유하는 slow-read DoS를 닫는다. 단순 총 응답 시간 제한 대신 **쓰기 진행 기반 밀리초 예산(`magnus_write_budget_t`, `src/magnus_policy.{h,c}`, `CLOCK_MONOTONIC`)**을 HTTP/1.1 연결(정적·캐시·CGI·프록시), HTTP/2 연결 TCP 출력 버퍼(`h2_output`), HTTP/2 스트림별 흐름 제어(`stream->write_budget`)에 일관 적용한다. 클라이언트 백프레셔(소켓 `EAGAIN`/`EPOLLOUT` 대기, 또는 응답 데이터가 대기 중인 H2 스트림에서 `conn_win <= 0 || stream_win <= 0 || h2_output != NULL`) 구간에서만 예산이 차감되고, 실제 송신 바이트마다 `bytes * 1000 / MAGNUS_WRITE_MIN_THROUGHPUT_BYTES_PER_SEC`만큼 상한(`write_timeout_seconds * 1000`)까지 보충된다.
  - **정상 느린 클라이언트(모바일) 보호 기준**: 무진행 구간 상한 기본값은 **15초**(`write_timeout_seconds`, 5~6회 연속 TCP RTO 백오프 ~12.6초를 넘는 엘리베이터·터널·핸드오버 단절 허용), 내부 최소 지속 처리율 바닥은 **8 KiB/s(64 Kbps)**(`MAGNUS_WRITE_MIN_THROUGHPUT_BYTES_PER_SEC`)로 잡는다. 통신사 속도 제한(128~256 Kbps = 16~32 KiB/s)이나 느린 3G(50 KB/s) 모바일 클라이언트는 바닥의 2~6배 이상이므로 대용량 파일·프록시 응답을 수 분 이상 받아도 예산이 상한에 유지돼 끊기지 않으며(기존 H1 `sendfile`/`pread` 루프가 `last_active`를 갱신하지 않아 31초에 정상 대용량 다운로드를 끊던 결함도 함께 해소), 업스트림 대기(SSE·느린 백엔드) 구간은 `unblock`되어 클라이언트 예산을 깎지 않는다(단, 기존 잔여 예산은 리필하지 않아 16 KiB 프록시 버퍼 재충전 주기로 저속 트릭클이 우회하지 못한다).
  - **설정 노출 정책**: 운영자가 모바일·고지연 환경이나 API 게이트웨이 성격에 맞게 조정할 수 있도록 `write_timeout_seconds`(1~3600초, 기본 15초, SIGHUP 핫 리로드 지원)와 CLI `--write-timeout`만 노출하고, 최소 처리율 바닥(8 KiB/s)은 요청 측 `MAGNUS_BODY_MIN_THROUGHPUT_BYTES_PER_SEC`(64 KiB/s)과 동일하게 내부 상수로 고정한다(오설정으로 0을 넣어 방어를 무력화하거나 모바일 대역폭보다 높게 잡아 정상 클라이언트를 끊는 사고 방지).
  - **HTTP/3 본문 스트리밍과 ACK 백프레셔 (cycle0031 RT-147)**: H3 응답 본문은 **한 번에 한 청크**만 보유한다 — `stream->body_chunk`를 nghttp3에 넘기고 **클라이언트가 그 바이트를 ACK한 뒤에야** 해제하며, 그 사이에는 업스트림을 더 읽지 않는다(`magnus_quic_proxy_stream_response()`의 백프레셔 게이트). 그래서 수십 MiB 응답도 버퍼링되지 않는다(실측: 12 MiB 프록시 본문에 `RssAnon` +152 KiB, 정적 본문은 공유 `mmap`이라 +16 KiB). 2.77.0까지 **그 ACK 대기 동안 업스트림 fd가 레벨 트리거 `EPOLLIN`으로 무장한 채** 남아 있었다 — 업스트림에 읽을 바이트가 남아 있으면 매 리액터 턴이 깨어나 게이트에서 되돌아갔고, 클라이언트가 업스트림보다 느린 **모든** 실제 WAN 다운로드가 여기에 해당한다. 실측(2.77.0, 32 MiB 프록시 본문, 클라이언트 중단): 벽시계 3.00초당 CPU 3.00초 = **코어 1개의 99.9%**, 스트림 8개 동시에서도 같은 99.9%였고, 10초 업스트림 read 타임아웃이 스트림을 끊을 때까지 계속됐다. 스트리밍 **압축** 경로는 `proxy_step()`이 이미 fd를 떼고 진짜 `EAGAIN`에서만 다시 붙였기 때문에 영향이 없었다. 이제 평문 경로도 같은 규율을 따른다(`magnus_quic_proxy_pause_for_ack()`/`magnus_quic_proxy_resume_after_ack()`, 실측 0.0%). 다만 **CPU 대기와 ACK 대기는 구분**한다: `stream->paused`는 "업스트림 fd가 epoll에 없음"이라는 하나의 사실이어서 모든 detach/pool/teardown 지점이 그대로 쓰지만, ACK 대기에만 붙는 `ack_paused`는 `magnus_quic_proxy_tick()`이 그 스트림을 **계속 스윕하게** 해 `MAGNUS_QUIC_PROXY_READ_TIMEOUT_SECONDS`(10초) abort가 fd가 무장돼 있던 시절과 똑같은 시점에 그대로 발동한다(느린 리더의 DoS 상한 불변). 반대로 압축 스텝을 기다리는 CPU 대기는 업스트림 잘못이 아니므로 종전처럼 면제된다. 고정은 `tests/test-rt147.py` (대용량 다운로드 무버퍼링, 중단 클라이언트 1·8 스트림, 압축 경로 음성 대조, 업로드 경계, 본문 중간 취소 반복)이다.
  - **압축 yield 예산·백프레셔 상호작용**: 프록시 백프레셔 시 업스트림 fd의 `EPOLLIN`을 비활성화(`proxy_upstream_paused`/`stream->upstream_paused`)하고 버퍼가 비워질 때 재활성화(동시에 업스트림 읽기 활동 시각 갱신)해 레벨 트리거 epoll 100% CPU 스핀을 차단한다. 압축 턴 예산 소진(`!magnus_turn_compress_available()`)으로 `EPOLLOUT` 양보할 때는 직전 쓰기가 커널 송신 버퍼를 정확히 100% 채워 `EPOLLOUT`이 영구히 오지 않는 경계를 놓치지 않도록 연결 `write_budget`을 유지한다(정상 클라이언트는 바로 다음 이벤트 루프 턴 수 ms 뒤에 깨어나 64 KiB 압축 청크 송신으로 즉시 수 초치 예산을 보충한다). H2 스트림별 `NGHTTP2_ERR_PAUSE`는 원격 윈도가 양수이므로 스트림 윈도 정체로 오분류되지 않는다. 만료 시 H1은 연결 종료+업스트림 즉시 해제, H2 스트림 정체는 해당 스트림만 `RST_STREAM(CANCEL)`과 자원(`upstream_fd`/`file_fd`/압축기/`io_buffer`) 즉시 해제로 형제 스트림을 보존한다.
- H2에서도 `magnus_http_expect_evaluate()`로 `expect` 필드를 결합 판정해 미지원·중복 비정상 `expect`는 `END_STREAM`을 기다리지 않고 즉시 `:status: 417`로 거부한다. 유효한 `expect: 100-continue`가 열린 프록시 업로드 스트림에 오면 `END_STREAM`·`DATA` 도착 전에 `:status: 100`을 선송신하지 않고 오리진으로 `Expect: 100-continue`(`content-length` 선언 시 `Content-Length`, 미선언 시 `Transfer-Encoding: chunked`)를 먼저 전달해 오리진의 조기 거부(`417`/`401` 등)를 그대로 중계하거나, 오리진의 `100 Continue`(또는 1초 대기 폴백) 확인 후 `:status: 100`을 정확히 1회 보내고 기존 스트림별 시간 예산 안에서 `DATA`를 수신해 열린 업스트림 소켓으로 중계한다(중복 `100 Continue` 억제). 스트리밍 gRPC는 기존 RPC 기한을 따르고, H3에는 본문을 받는 경로가 없으므로 열린 `expect` 요청에 미지원 값은 `417`, `100-continue`는 `405` 등 최종 응답을 즉시 반환한다. `Expect`는 `magnus_proxy_field()`의 게이트웨이 소유 필드로 유지하며, 오리진 협상이 필요한 프록시 업로드에서만 빌더가 명시적으로 재발행한다.
- **HTTP/2 `PRIORITY(stream_id=0)` 연결 오류 강제 (RT-168)**: `libnghttp2` 1.60+는 RFC 7540 우선순위 처리를 제거해 5바이트 `PRIORITY` 프레임의 `stream_id == 0`을 검증하지 않고 무시한다. `magnus_h2_on_begin_frame()`에서 `hd->type == NGHTTP2_PRIORITY && hd->stream_id == 0`을 프레임 시작 시점에 검사해 RFC 9113 §6.3에 따라 `NGHTTP2_PROTOCOL_ERROR` `GOAWAY`로 연결을 종료하며(`magnus_h2_terminate()`), 동일 TCP 읽기에 병합된 후속/선행 스트림은 `h2_read_eof`로 차단해 팬텀 액세스 로그를 남기지 않는다. 유효한 비-0 스트림 ID의 5바이트 `PRIORITY` 프레임은 기존처럼 무해하게 무시된다.
- **HTTP/3 본문 즉시 거부 시점 및 `libnghttp3` 경계**: HTTP/3는 어떤 라우트에서도 요청 본문을 소비하지 않으므로 `END_STREAM`을 기다리지 않고 **첫 비어 있지 않은 `DATA` 바이트**(`magnus_quic_http_recv_data()`), 또는 본문이 뒤따라올 예정인 `content-length: > 0` 선언의 **필드 섹션 종료 시점**(`magnus_quic_http_end_headers()`)에 모든 메서드(`GET`/`HEAD` 400, `POST`/`PUT`/`DELETE`/`OPTIONS`/`TRACE` 등 405/505/403/429)를 즉시 디스패치하고, 그 스트림의 **요청 읽기 측만** RFC 9114 §4.1에 따라 중단한다(QUIC `STOP_SENDING`, `H3_NO_ERROR`). 응답 송신 측은 열려 있어 거부 응답이 그대로 전달되며, 본문은 어느 지점에서도 버퍼링하지 않는다. 하나의 QUIC `STREAM` 프레임에 `content-length` 불일치(`HEADERS(content-length > 0)` + 0바이트 `DATA` + `TRAILERS(FIN)`, `HEADERS(content-length > 0)` + 부족/초과 `DATA(FIN)`, 또는 `HEADERS(content-length > 0, FIN)`)가 동시 도착해 `libnghttp3`가 `NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING`을 반환하면, RT-168부터 `magnus_quic_recv_stream_data()`는 이를 RFC 9114 §4.1.2에 따라 **해당 요청 스트림만의 스트림 오류**(`H3_MESSAGE_ERROR`, 0x010e)로 처리해 `nghttp3_conn_shutdown_stream_read()`·`nghttp3_conn_shutdown_stream_write()`·`ngtcp2_conn_shutdown_stream(..., NGHTTP3_H3_MESSAGE_ERROR)`로 해당 스트림만 리셋하고 미적립 연결 흐름 제어 바이트를 보정하며, 해당 스트림의 지연 디스패치를 취소해 팬텀 액세스 로그를 막으면서 동일 UDP 데이터그램의 정상 형제 스트림과 QUIC 연결 자체는 유지한다(반면 `HEADERS(content-length > 0)`와 후속 `DATA`/`TRAILERS(FIN)`가 별도 `STREAM` 프레임이나 분리된 UDP 패킷으로 도착하면 첫 프레임 처리 직후 `STOP_SENDING`/`nghttp3_conn_shutdown_stream_read()`가 적용되어 400/405를 응답하고 연결과 형제 스트림이 유지된다). 실제 연결 수준 오류(제어·QPACK 스트림 종료, 예기치 않은 프레임, QPACK 디코딩 오류 등)는 여전히 `magnus_quic_arm_h3_error()`로 애플리케이션 `CONNECTION_CLOSE`를 송신하고 `magnus_quic_flush_pending_dispatches()`를 건너뛰어 동일 UDP 패킷 내 형제 스트림의 팬텀 액세스 로그·메트릭·`MAGNUS_PHASE_LOG`를 차단한다. 서버가 유발한 `RESET_STREAM`(`request_read_aborted`/`server_reset`)은 Rapid-Reset 예산(50/s)에 계산하지 않고, 정상 응답을 끝낸 스트림은 bidi 스트림 크레딧을 그대로 보충한다(신규 스트림 100/s 상한과 `H3_EXCESSIVE_LOAD`는 불변). 0바이트 `DATA`와 `content-length: 0` 및 트레일러만 있는 요청은 기존 동작을 유지한다.

- **셀 IPC 및 업스트림 경계 fail-closed**: `magnus_cell_proto` 파서는 거부 시 출력 구조체를 항상 0으로 유지하고 `health` 요청의 `mode`/`expected_status` 교차 규칙(mode 0→0, mode 1→100..599)을 강제한다. `magnusd` 셀 수신 버퍼는 프로토콜 상한 +1 바이트로 확보하여 `SOCK_SEQPACKET` 무음 절단을 차단하고, 데이터 플레인 응답 드레인 루프는 epoll 웨이크업당 64패킷으로 상한을 두며 거부 패킷을 실패 카운터에 기록한다. `Cache-Control`은 병합 전 개별 헤더 단위로 미종료 따옴표를 차단하고 파서에서도 RFC 9110 §5.6.4 따옴표 위치·후행 문자·중복 등호를 검사한다. 수명 계산 시 잘못된 `s-maxage`는 캐시 저장을 막고, 잘못된 `max-age`는 `s-maxage`가 없을 때 저장을 막는다. PROXY v1/v2 파서는 단일 SP·선행 0 금지·TCP6/v2 주소 길이 및 전송 프로토콜 니블 검증에 더해 v2 TLV 프레이밍(`addr_len - base_addr_len` 정확 소비, `PP2_TYPE_SSL` 5바이트 헤더+단일 깊이 서브-TLV(내부 중첩 `PP2_TYPE_SSL` `0x20` 및 `PP2_TYPE_CRC32C` `0x03` 거부), 최상위 단일 `PP2_TYPE_CRC32C` 4바이트 + 헤더 전체 `[0..total_len)`(체크섬 4바이트 0 치환) Castagnoli CRC-32C 실검증, `PP2_TYPE_UNIQUE_ID` ≤128바이트, 미지 TLV 안전 스킵)을 강제하며, 신뢰 프록시 프리앰블 대기 구간은 `EPOLLET`으로 등록해 부분 수신 `MSG_PEEK`의 레벨 트리거 CPU 스핀을 차단하고 완료 시 레벨 트리거(`EPOLLIN | EPOLLRDHUP`)로 복귀한다. FastCGI/SCGI/uWSGI 응답 번역기는 `1xx` 상태 코드, 상태 코드 뒤 탭(예: `Status: 200\tOK`, `HTTP/1.1 200\tOK`), 콜론 없는 줄·빈 헤더 이름, `HTTP/` 없는 uWSGI `Status:` 강등을 fail-closed 거부한다. 또한 RT-161에 따라 `Status:`(또는 uWSGI `HTTP/` 상태줄) 없이 비어 있지 않은 `Location:` 헤더가 오면 RFC 3875 §6.2.3에 따라 기본 상태를 `302 Found`로 결정하고(명시적 상태가 있으면 그대로 유지), 애플리케이션이 `Content-Length`를 보낸 경우 단일 10진 정수 여부와 실제 수신 본문 길이 일치를 검증해 조기 절단·초과·중복(상충 및 동일 중복)·비정수·오버플로를 모두 502로 fail-closed 차단한다(RFC 9110 §8.6의 0바이트 `HEAD`/`304` 선언 길이는 보존). uWSGI 상태줄은 `HTTP/1.0`과 `HTTP/1.1`만 허용하며 `HTTP/9.9`·`HTTP/0.9`·`HTTP/1.2`·`HTTP/2.0` 등 비정상 버전은 502로 거부한다. `--ready-fd`는 stdio(0..2) 및 `--gate-fd` 충돌을 거부하고, `fastcgi_root`/`scgi_root`/`uwsgi_root`는 어휘 정규화(`/.`, `/..`, `/tmp/..`)와 `realpath()`로 `/` 해석을 차단한다.

- **셀 IPC 단조 시계 (cycle0631)**: 로그·DNS·헬스 셀과 `magnusd` 감독 경로의 타임아웃·데드라인·재시도 간격은 `CLOCK_MONOTONIC`을 기준으로 한다. 셀은 `magnus_cell_now_ms()`와 `magnus_cell_now_seconds()`를 사용하고, `magnusd`의 감독 루프는 `magnusd_watch_ms()`로 밀리초를 읽는다. 벽시계는 NTP 스텝·`settimeofday()`·VM 스냅샷 복원으로 양방향 임의 이동하므로 **간격이 아니다**: 전환 전 실측에서 `+3600s` 스텝은 DNS 셀의 10초 요청 타임아웃을 1.7초에 발화시켰고(조기 만료), `-3600s` 스텝은 30초 넘게 억제했으며(무기한 연장), 헬스 셀 응답 창은 `(unsigned)(now - since)` 캐스팅 때문에 **양방향 모두** 1.3초에 발화했다. 셀의 `magnus_cell_steady_elapsed()`는 부호 있는 산술(오버플로/언더플로 가드 포함)을 쓰고, "아직 측정 없음"은 `MAGNUS_CELL_CLIENT_INIT.last_connect_ms` 및 `magnusd_cell_t.last_spawn_ms`/`killing_since_ms`까지 포함해 모두 `MAGNUS_CELL_STEADY_NEVER` 센티널로 표현한다(단조 시계에서 `0`은 1970년이 아니라 부팅 시각이므로 부팅 1초 미만 구간에서 첫 연결·스폰이 거절되는 문제를 차단). 사람이 읽는 벽시계 표기(`magnusd` 감사 로그 `ts=`, `applied_at`)는 날짜이지 기간이 아니므로 그대로 유지한다. `make test`가 `src/magnus_cell.c`에 `time(NULL)`/`gettimeofday`/`CLOCK_REALTIME`이 없는지, 두 tick이 스윕의 벽시계 `now`를 받지 않는지 소스 수준으로 검사한다.
- **데이터 플레인 단조 시계 (cycle0831)**: cycle0631이 셀 IPC에 적용한 규칙을 데이터 플레인 전체로 확장한다. HTTP/1.1·HTTP/2 커넥션 유휴(`MAGNUS_IDLE_SECONDS`), 헤더/본문 단계 슬로로리스 데드라인(`header_deadline`/`body_deadline`), HTTP/2 Rapid-Reset 남용 윈도(`h2_abuse_window_start`), 리버스 프록시·FastCGI·SCGI·uWSGI·gRPC의 connect/read 예산, L4 TCP 스트림 peek/connect/유휴, UDP 세션 유휴, 업스트림/FastCGI 커넥션 풀의 `idle_since`, 그리고 클라이언트 IP별 레이트 리미트 테이블은 모두 `magnus_steady_seconds()`(`magnus_cell_now_seconds()` 위임, `CLOCK_MONOTONIC`)를 읽으며, 유휴·데드라인·타임아웃 경과 판정은 부호 있는 `magnus_steady_elapsed()`로 통일하고 레이트 리미트 테이블은 단조 초를 밀리초로 환산해 `magnus_rate_allow()`에 전달한다. 전환 전 실측(`LD_PRELOAD` 벽시계 스텝 심, `CLOCK_MONOTONIC`은 통과): `+3600s` 스텝은 10초 헤더 예산 중 8초 지점의 커넥션을 즉시 절단했고(**조기 절단**), `-3600s` 스텝은 30초 유휴 예산을 넘긴 커넥션을 50초가 지나도 회수하지 않았다(**무기한 유지**). 전환 후 같은 스텝에서 각각 `200 OK` 정상 응답과 31.1초 정시 회수로 해소된다. 특히 레이트 리미트 토큰 버킷은 `uint64_t` 밀리초 차분이라 벽시계 역방향 스텝 한 번이 `~1.8e19 ms` 경과로 랩어라운드해 **테이블 내 모든 클라이언트의 버킷을 매 호출 full burst로 리필**(= 유입 레이트 리미팅 무력화)했으므로, 시계 전환과 함께 `magnus_rate_allow()`에 경과 0 하한과 high-water mark 유지를 심층 방어로 넣었다. 벽시계로 남는 것은 **기간이 아닌 값**뿐이다: 감사 로그 타임스탬프, HTTP `Date`/`Expires`와 캐시의 벽시계→단조 변환(`src/magnus_cache.c`), 그리고 (cycle1231까지) `main()`의 1Hz 스윕 **게이트**(`now != last_sweep`) — 게이트는 "1초가 지났는가"만 답하고 어떤 만료도 거기에 측정되지 않으므로 양방향 스텝의 최대 비용이 스윕 1회 추가/생략이었다(게이트 자체는 cycle1231에서 단조 시계로 옮겨 `src/magnus.c`의 벽시계 독자를 0으로 만들었다 — 아래 항목 참조). 회귀 방어는 `make test`의 소스 가드(=`src/magnus.c`에 `time(NULL)` 호출 0개, 타임아웃 필드의 벽시계 대입 금지, `(unsigned)(now - ...)` 형태 금지)와 `tests/test-policy.c`의 역방향 스텝 단위 테스트가 함께 맡는다.
- **HTTP/3 데이터 플레인 단조 시계 (cycle1031)**: cycle0831이 조사 범위로만 남겨 둔 마지막 벽시계 구간, 즉 `src/magnus_quic.c`의 기간/데드라인 판정을 `CLOCK_MONOTONIC`으로 옮겨 데이터 플레인 전체가 단 하나의 시계만 읽도록 마무리한다. 전환 대상은 세 가지다: HTTP/3 프록시 디스패치의 connect 예산(`stream->connect_started`, `MAGNUS_QUIC_PROXY_CONNECT_TIMEOUT_SECONDS` 5초)과 read 예산(`stream->last_activity`, `MAGNUS_QUIC_PROXY_READ_TIMEOUT_SECONDS` 10초, `magnus_quic_proxy_tick()`), 그리고 QUIC 커넥션 stale 백스톱(`connection->last_activity`, `MAGNUS_QUIC_STALE_SECONDS` 120초, `magnus_quic_tick()`). 셋 다 `magnus_quic_steady_seconds()`(= `magnus_cell_now_seconds()` 위임)를 읽고 경과 판정은 `magnus_cell_steady_elapsed()`로 통일하며, 백스톱의 `> 120`은 `elapsed >= 121`로 정수상 등가 변환했다. `magnus_quic_tick()`의 인자도 `time_t now` → `int64_t steady_now`로 바뀌어 `main()`이 1Hz 스윕 게이트의 벽시계 초 대신 다른 모든 만료 스윕과 같은 `steady_now`를 넘긴다(타입 변경 자체가 두 시간선 혼용을 컴파일 시점에 드러내기 위한 것이다). 함께 `magnus_rate_allow_client(addr, time_t)` 호환 shim — 인자를 받아서 버리기만 하던 cycle0831의 임시 API — 을 제거하고 모든 프로토콜이 `magnus_rate_allow_client_steady()`를 직접 호출한다. cycle1031 당시 `src/magnus.c`의 `time(NULL)` 호출은 1개(스윕 게이트)만 남고 `src/magnus_quic.c`에는 벽시계 독자가 하나도 남지 않는다(그 마지막 1개는 cycle1231에서 제거되었다 — 아래 항목). **이미 단조라 건드리지 않은 것**과 **날짜라서 벽시계로 남는 것**은 구분한다: 전자는 ngtcp2/nghttp3 타임스탬프(`magnus_quic_timestamp()` — RTT/PTO, QUIC 유휴 타임아웃, Retry 토큰 수명)와 거기서 파생된 H3 Rapid-Reset 남용 윈도, `magnus_now_ms_local()`(지연/클러스터 선택), `magnus_cache_now_ms()`(캐시 신선도)이고, 후자는 감사 로그 타임스탬프와 HTTP `Date`/`Expires` 처리로 모두 `src/magnus_quic.c` 밖에 있다. 전환 전 실측(`time()`만 스텝하고 `clock_gettime()`은 통과시키는 `LD_PRELOAD` 심, 요청 1초 뒤부터 1.5초마다 +30초): 백엔드가 8초(10초 read 예산 이내)에 응답하는 H3 프록시 요청이 전환 전에는 **3.0초 만에 조기 504**로 끊겼고(스텝 없는 동일 시나리오는 8.0초 200 OK), 전환 후에는 같은 스텝에서도 8.0초 200 OK로 정상 응답한다. 상시 회귀 방어는 `make test` 소스 가드(=`src/magnus_quic.c`에 `time(NULL)`/`gettimeofday`/`CLOCK_REALTIME` 금지, 두 타임아웃 필드의 벽시계 대입 금지, `magnus_quic_tick()`에 `now` 전달 금지 및 `steady_now` 전달 고정, shim 재도입 금지)와 `tests/test-cell.c`의 H3 세 예산 경계·`>` → `>= N+1` 변환 단위 테스트가 함께 맡는다.
- **로그 셀 C1 제어 문자 정책 (cycle0631)**: 전환 전 액세스 로그는 요청 타깃을 그대로 인용했고 `magnus_http_parse()`는 타깃에서 `< 0x20`과 `0x7f`만 거부하므로, 전환 전에는 `GET /<0x9B>2J`의 원시 0x9B(8비트 CSI)가 로그 셀 stderr까지 그대로 통과했다(실측 확인). 단순한 `0x80~0x9F` 바이트 범위 금지는 **불가능**하다 — 그 범위는 UTF-8 연속 바이트 범위 `0x80~0xBF`의 하위 절반과 정확히 같고 `한`=`EC 95 9C`, `글`=`EA B8 80`처럼 정상 UTF-8 타깃에도 이 범위의 바이트가 포함되기 때문이다. 대신 UTF-8은 자기동기화 접두 부호라는 성질(연속 바이트는 이를 선언한 선두 바이트 바로 뒤에서만 적법하고, 선두 바이트는 `0x80~0xBF`에 없다)을 이용해 **배치를 UTF-8로 주행하며 C1 코드포인트(U+0080~U+009F)로 디코드되는 것만** 거부한다: 어떤 적법 시퀀스에도 속하지 않는 단독 `0x80~0x9F` 바이트(레거시 8비트 C1)와, 같은 코드포인트의 적법 UTF-8 인코딩인 `C2 80 ~ C2 9F`(UTF-8 모드 터미널이 디코드해 CSI로 동작) 두 형태 모두. 제어를 유발할 수 없는 나머지 비정상 UTF-8(떠돌이 `0xA0~0xBF`, `0xC0`/`0xC1`, `0xF5~0xFF`, C1 바이트를 포함하지 않는 절단/서러게이트 시퀀스)은 종전 그대로 통과시킨다 — 규칙은 "C1 코드포인트 금지"이지 "유효한 UTF-8 강제"가 아니며, 후자는 오늘 기록되는 원시 Latin-1/Shift-JIS 타깃을 아무 이득 없이 버린다. 양쪽에서 강제하되 역할이 다르다: **송신자**(코어 `magnus_access_log()`)는 `magnus_cell_proto_escape_log_field()`로 해당 바이트만 퍼센트 인코딩해(`0x9B`→`%9B`, `C2 9B`→`%C2%9B`, 한글은 바이트 그대로) 자기 배치가 거부될 수 없게 하고 — 드롭이 아니라 이스케이프인 이유는 악성 요청 하나가 같은 배치의 다른 요청 로그 최대 8KiB를 날려서는 안 되고, 셀을 쓰지 않는 배포(직접 stderr/파일)도 같은 노출을 갖기 때문이다 — **수신자**(로그 셀)는 C0/DEL과 마찬가지로 배치 전체를 거부한다. 배치 거부만으로 송신자의 신원을 판단할 수는 없다.

- **액세스 로그 레코드 원자성 (cycle0631 RT-107)**: 액세스 로그 배치는 LF로 종결된 레코드의 바이트 스트림이고, `magnus_access_log_flush()`는 스윕당 **비차단 `write()` 한 번**으로 내보낸다. POSIX가 보장하는 파이프 원자성은 `PIPE_BUF`(4096)까지인 반면 배치 버퍼는 8KiB이므로, 여유 공간이 부분적으로만 남은 파이프는 앞부분만 받아들이고 짧은 바이트 수를 보고한다 — 느린 로그 소비자(journal 정체, `| tee` 지연)에서 일상적으로 발생한다. 전환 전에는 그 **잔여를 버렸고**, 절단 지점은 파이프의 여유 공간이 결정하므로 거의 항상 레코드 경계가 아니었다. 다음 플러시는 그 조각 바로 뒤부터 쓰기 때문에 소비자는 레코드 A의 머리에 레코드 B의 필드가 접합된 **한 줄**을 읽는다(실측: 8KiB 파이프를 1500B씩만 비우며 286줄 중 6줄 — `access request_id=dacfb80999512614c6access request_id=d527a779... status=414 ...`). A는 사라지고 살아남은 줄은 A의 id 접두를 단 위조 레코드이며, 어느 쪽에도 손상 표시가 없다. 전환 후에는 커널이 받지 않은 꼬리를 **버리지 않고 버퍼에 유지**하여 바이트 스트림이 정확한 순서로 보존되고, 절단된 레코드는 다음 플러시가 이어서 완성한다(작성자가 하나뿐이므로 그 틈에 다른 출력이 끼어들 수 없다). 하드 `write()` 오류도 동일하게 처리한다 — 버퍼를 떠난 바이트가 없으므로 온전한 레코드를 버릴 이유가 없고, 앞선 짧은 쓰기가 이미 절반 내보낸 레코드의 꼬리를 버리는 것이야말로 위의 접합이다. 비차단 무정지 계약은 불변이다(스윕당 `write()` 한 번, 재시도 루프 없음). 정체된 소비자에서 레코드 드롭은 그대로 일어나되, 이제 **필드 중간이 아니라 추가 지점에서 레코드 단위로** 일어나며 `magnus_access_log_dropped_bytes_total`에 계수된다(전환 전 `written >= sizeof(buffer)` 분기는 그런 레코드를 계수 없이 조용히 버렸다). 유일하게 남는 손상은 **스트림 끝의 미종결 조각**이다: 프로세스가 마지막 비차단 쓰기가 놓지 못한 바이트를 안은 채 종료한 경우이며, 커널이 이미 가져간 바이트는 회수할 수 없다. LF 부재로 구분 가능하고 뒤따르는 레코드가 없으므로 어떤 레코드도 흡수하지 못한다. 고정은 `tests/test-pentest.sh` RT-107(부분 배출 파이프에서 접합 0건 + 드롭 계수 > 0 양성 대조, 그리고 평문 H1·admin 소켓·H2·H3 네 경로의 `/metrics` 완결 행 패리티).

- **로그 셀 레코드 프레이밍 (cycle1031 RT-109)**: RT-107은 워커 자신의 stderr 플러시만 고쳤고, `magnusd`가 실제로 쓰는 **로그 셀 경로**는 덮지 않았다. 셀은 받은 배치를 자체 프레이밍 없이 stderr로 그대로 중계하는데 `magnus_cell_proto_check_log_batch()`는 **종결 LF를 요구하지 않았다** — `src/magnusd.c`의 주석이 초과 배치 거부 이유로 "미종결 행 조각을 중계하지 않기 위해"를 들고 있었는데도 정상 크기 배치에는 그 규칙이 없었다. 그래서 셀 소켓에 접근 가능한 동일 UID 피어(C0/이스케이프 시퀀스 주입을 막기 위해 cycle0231이 이미 상정한 바로 그 공격자) 하나가 LF 없는 조각을 심으면 **다음 클라이언트의 진짜 레코드가 그 뒤에 접합**된다(실측, rogue 피어 1 + 정상 워커 1): `access request_id=deadbeefdeadbeefaccess request_id=0123456789abcdef method=GET target=/admin/delete status=200 ... client_ip=10.0.0.9` — request_id 접두는 공격자가 고르고, 진짜 `/admin/delete` 요청은 자기 줄을 아예 잃는다. request_id로 키를 잡는 로그 파이프라인은 발급된 적 없는 id를 보고 발급된 id는 보지 못한다. RT-107이 워커 쪽에서 제거한 위조 레코드와 바이트 단위로 같은 형태다. 전환 후 배치의 마지막 바이트가 LF가 아니면 **배치 전체를 거부하고 계수**한다 — magnus의 포매터는 레코드를 항상 LF까지 통째로 추가하고 버퍼는 레코드 경계에서만 플러시하므로 미종결 배치를 만들 수 없고, 따라서 적법한 트래픽 비용은 0이다. 셀 자신의 중계 루프도 같은 결함을 갖고 있었다: 부분 `write()` 뒤의 오류에서 단순히 `break`로 배치 나머지를 버려 **셀이 직접 레코드를 반으로 자를 수** 있었다(배치는 최대 8KiB이고 POSIX 파이프 원자성은 `PIPE_BUF`=4096까지이며, 로그 파일이 ENOSPC를 맞았다가 로테이션으로 공간이 생기는 것처럼 그 오류는 영구적일 필요가 없다). 이제 절단 사실을 기억해 다음 중계 이전에 LF 한 바이트로 조각을 닫으므로, 손상은 그럴듯한 위조 레코드가 아니라 **눈에 보이는 절단 레코드**로 남는다. 고정은 `tests/test-pentest.sh` RT-109 B절.

- **stderr 폴백 무정지 계약 재설계 (cycle1231 RT-110)**: 액세스 로그의 stderr 폴백은 cycle0631이 실측으로 고정한 무정지 계약(정체된 소비자에서 **동결 없이** 유실 집계 — 전환 전에는 정지된 리더에서 567요청 만에 서비스가 얼어붙었다)을 `dup(STDERR_FILENO)` 위의 `O_NONBLOCK`로 지켰다. 그런데 `dup()`은 **open file description을 공유**하므로 그 플래그는 이 프로세스 전용이 아니다 — `STDERR_FILENO` 자신과 같은 description을 쥔 모든 프로세스(magnusd 아래에서는 magnusd와 양쪽 형제 셀, 맨손 실행에서는 `magnus 2>&1 | logger`의 파이프라인 전체)에 얹힌다. 그 작성자들은 요청한 적 없는 EAGAIN과 짧은 쓰기를 받고, stdio 작성자는 자기 행의 꼬리를 소리 없이 잃는다 — RT-107이 바로 이 경로에서 제거한 절단 레코드 결함을, 동의한 적 없는 작성자들에게 수출한 셈이다. cycle1031 RT-109 D는 **파이프**를 `/proc/self/fd/2` 재오픈(독립 description)으로 막았지만 그 수법은 파이프에만 통한다: 소켓은 그렇게 재오픈 자체가 불가능하고(ENXIO), 일반 파일과 tty는 의도적으로 `dup()` 경로에 남아 있었다. 2.56.0 트리 실측(stderr 종류별로 로깅 요청 1건 뒤, 부모가 **같은 description에 대한 자기 디스크립터**에서 `F_GETFL`): 파이프 clean, **AF_UNIX 스트림 소켓·SEQPACKET 소켓·일반 파일·tty 네 종류 모두 O_NONBLOCK 누출** — 즉 systemd 유닛이 워커에 넘기는 journald 소켓과 운영자의 터미널이 전부 포함된다. 전환 후에는 예외 목록을 넓히는 대신 **이 프로세스가 stderr의 description에 어떤 플래그도 더 이상 바꾸지 않는다** — 누출될 플래그 자체가 남지 않으므로 모든 fd 종류에서 구조적으로 닫힌다. 무정지 계약은 fd 종류별로 **플래그가 필요 없는** 기구로 지킨다. 파이프: `poll(POLLOUT, 0)` + `PIPE_BUF` 상한 쓰기 — Linux는 파이프에 `PIPE_BUF` 이상 여유가 있을 때만 POLLOUT을 세우고(실측: 65536B 파이프에서 61441B가 쌓인 시점, 즉 여유 **정확히 4095B**에서 POLLOUT이 꺼졌다) POSIX는 `PIPE_BUF` 이하 쓰기를 원자적으로 만들므로, poll이 방금 허가한 쓰기는 **차단도 짧은 쓰기도 불가능**하다(후자는 RT-107의 덤: 파이프에서는 접합의 원인이던 짧은 쓰기가 이제 도달 불가능해진다). 소켓: `send(MSG_DONTWAIT | MSG_NOSIGNAL)` — 호출 단위 비차단이라 description에 플래그가 전혀 필요 없고, 이것이 RT-109가 닿지 못한 소켓 케이스가 덮이는 이유다. 여기서 poll+상한은 **쓸 수 없다**: 소켓의 POLLOUT은 여유 바이트가 아니라 송신 버퍼 **메모리 회계**를 추적하므로(`unix_writable()`은 `sk_wmem_alloc * 4 <= sk_sndbuf`) `PIPE_BUF`보다 훨씬 적은 여유에서도 세워진다(실측: 1바이트 쓰기 기준 기본 `SO_SNDBUF`에서 70B, 2KiB에서 2B 만에 POLLOUT이 꺼졌고, poll+`PIPE_BUF`만 쓰는 워커는 정체된 2KiB-sndbuf 소켓에서 **70요청 만에 동결**됐다 — 계약을 지키려던 기구가 계약을 깬 것이다). 일반 파일: 평범한 `write()` — EAGAIN이 없고 POLLOUT이 항상 서므로 `O_NONBLOCK`는 애초에 무의미했고, 플래그를 떼는 것으로 누출만 사라지고 동작은 그대로다. 그 밖(tty·캐릭터 디바이스·`fstat()` 실패): `/proc/self/fd/2`를 `O_WRONLY|O_NONBLOCK|O_NOCTTY|O_CLOEXEC`로 재오픈한 **전용 description** — RT-109의 수법을, 필요 없던 종류 대신 필요한 종류에 적용한다. tty 라인 디시플린은 여유 1바이트에서도 POLLOUT을 세우므로 필요하다(실측: poll+`PIPE_BUF`만 쓰는 워커가 아무도 읽지 않는 pty 마스터에서 **210요청 만에 동결**). `O_NOCTTY`는 필수다 — 워커는 magnusd 아래에서 세션 리더이므로 없으면 그 터미널을 제어 터미널로 삼는다. 부분 write 시 커널이 받지 않은 꼬리를 버리지 않고 버퍼에 유지하는 RT-107 불변식은 네 경로 모두에서 그대로다. 고정은 `tests/test-pentest.sh` RT-110: A절(5종 stderr 전부에서 누출 0 + 종류별 양성 대조 — 로깅이 아예 일어나지 않은 워커가 통과하지 못하도록), B절(정체 소비자 — 파이프·2KiB-sndbuf 소켓·안 읽히는 pty 마스터 — 에서 800요청 전량 처리, 최악 단일 요청 지연 1.4~1.6ms, 유실 23,780/82,476/66,584B 집계), C절(부분 배출 소켓·tty에서 접합 0건, 비정상 레코드 0건). 남는 리스크: tty에서 재오픈이 실패하면 poll+상한으로 내려앉는다(그 경우에도 누출은 없다). 당시 함께 남겨 둔 나머지 — 진단 출력이 차단 쓰기라는 점(리스크 3), 모드를 첫 플러시에 한 번만 판정한다는 점(리스크 4), 쓸 수 없는 fd 2에서 드롭 카운터가 과소 계수된다는 점(리스크 5) — 은 아래 cycle1431 RT-111에서 전부 닫혔고, 이 문단이 설명하는 기구 자체도 그때 `src/magnus_diag.{h,c}`로 옮겨져 진단 경로와 한 벌로 공유된다.

- **진단 출력 무정지 계약과 stderr 판정 공유 (cycle1431 RT-111)**: 위 RT-110은 **액세스 로그**의 stderr 폴백만 덮었고, magnus 자신이 하는 말 — `magnus: stopped`, 리로드 판정, 드레인 타임아웃, magnusd의 감독 로그 전부, 각 셀의 자체 집계 한 줄 — 은 여전히 평범한 차단 `fprintf(stderr, ...)`였다. 2.57.0 트리에서 가득 찬 pty를 stderr로 물려 실측한 결과 다섯 경로가 전부 막혔다. 워커는 **SIGTERM 후 8초가 지나도 종료하지 않았고**(tty 쓰기에서 `wchan=wait_woken`, 소비자를 비우자 0.05초 만에 종료), SIGHUP 리로드 판정은 **이벤트 루프 안에서** 차단돼 그 뒤 요청이 응답되지 않았으며, 1초 드레인 타임아웃은 아예 발동하지 못했고, magnusd는 자기 시작 배너(`magnusd: supervising pid=... socket=...`)에서 막혀 **워커와 셀 셋을 통째로 붙든 채** 10초 넘게 SIGTERM을 무시했다. 가장 뾰족한 것은 로그 셀이다 — 셀의 **중계** 루프는 정체된 싱크를 1초 조각으로 기다리며 하트비트를 계속 쳐서 레코드도 kill도 잃지 않도록 일부러 그렇게 설계돼 있는데, 정작 셀 자신의 `magnusd: log cell: dropped N malformed batch(es)` 한 줄이 하트비트 없이 차단돼 magnusd의 15초 워치독이 그 셀을 SIGKILL했다(`magnusd: log-cell pid=N killed: watchdog: no loop heartbeat`). 소켓에 닿을 수 있는 피어가 그 줄이 나가는 시점을 고르고, HTTP/3에서는 불량 패킷이 워커의 QUIC 오류 줄이 나가는 시점을 고르므로 이론적 위험이 아니다.

  **고친 방식**은 액세스 로그의 계약을 진단에 그대로 적용하는 것이다(`src/magnus_diag.h`). 프로세스가 바깥 세상에 진행을 빚기 시작하는 지점 — 워커는 리스너가 바인드·epoll 등록을 마친 시점, magnusd는 첫 `fork()`, 각 셀은 자기 루프 진입 — 에서 `magnus_diag_set_bounded(true)`가 켜지고, 그 뒤의 진단은 **통째로 쓰이거나, 통째로 주차되거나, 통째로 드롭되고 계수된다**. 절대 기다리지 않고, 다음 메시지가 접합될 조각을 남기지 않는다(RT-107 불변식을 다른 출력 경로에 적용한 것). 그 지점 **이전**(인자 오류, 설정 거부, usage)은 여전히 완전 전달까지 차단한다 — 아직 바인드도 fork도 하지 않았으므로 이유를 잃는 쪽이 더 비싸다. 단 magnusd는 첫 fork 이후의 시작 실패 이유 여섯 줄(세 셀과 워커의 spawn 실패, `magnus did not become healthy at startup`, 제어 소켓 바인드 실패)도 무정지 계약 아래로 들어가는데, 이는 의도한 거래다: 그 여섯은 모두 직후 종료로 이어지고, **종료하지 못하는 감독자**(워커는 계속 서비스 중, 셀 셋은 감독 없이 running)가 어차피 읽히지 않을 한 줄 — 읽을 소비자가 배수를 멈췄다는 것이 전제다 — 보다 나쁘다. 드롭은 조용하지 않다: 워커는 `/metrics`에 `magnus_diag_dropped_total`/`magnus_diag_dropped_bytes_total`을 내보내고, `/metrics`가 없는 magnusd와 셀들은 싱크가 다시 바이트를 받는 순간 `magnus: diag: dropped N diagnostic message(s) / M byte(s) ...` 한 줄을 스스로 올린다.

  **공유**: RT-110의 fd 종류별 판정과 "절대 기다리지 않는" 쓰기 원시 연산이 `src/magnus_diag.c`로 옮겨져 액세스 로그 폴백과 진단이 같은 구현을 쓴다(`magnus_access_log_emit_stderr()`는 `magnus_stderr_try_write()` 호출 한 줄로 줄었고, 8KiB 배치가 여전히 한 번의 플러시로 비워진다는 것은 `_Static_assert`로 못박았다). 사본이 둘이면 경계 케이스도 둘이 되기 때문이고, 실제로 옮기면서 RT-110이 남긴 경계 두 개를 닫았다. **리스크 4(모드 재판정)**: 이제 emit마다 `fstat` 한 번으로 fd 2의 정체성(st_dev/st_ino/st_rdev/종류/접근 모드)을 다시 확인하고 바뀌었으면 재판정한다. 가장 날카로운 경우는 PRIVATE 모드다 — tty를 파이프로 바꿔 끼우면 예전에는 이후 모든 진단이 **이미 떨어져 나간 터미널**을 가리키는 낡은 사적 description으로 내려가고, 감독자가 읽는 파이프에는 아무것도 오지 않았다. **리스크 5(과소 계수)**: 쓸 수 없는 fd 2(닫힘, `O_RDONLY`, POLLNVAL, write EBADF)는 "느린 소비자"가 아니라 "소비자의 영구 부재"이므로 `MAGNUS_STDERR_DEAD`로 판정하고, 주차 규칙 대신 즉시 포기하고 계수한다. 닫힌 fd 2는 `magnus_ensure_standard_fds()`가 시작 시 /dev/null로 메우므로 실제로는 도달 불가였지만 `magnus 2</some/file` 한 번이면 같은 결함에 닿는다 — 2.57.0 실측으로 로깅 요청 10건이 레코드 1,160B를 버퍼에 주차한 채 `magnus_access_log_dropped_bytes_total`은 **0**이었다. 고정은 `tests/test-pentest.sh` RT-111(A절 워커 3경로, B절 magnusd + 로그 셀 워치독, C절 드롭 계수와 온전한 줄 프레이밍·복구 보고, D절 `O_RDONLY` stderr 집계)과 `tests/test-diag.c`(fd 2를 실행 중에 바꿔 끼워야만 닿는 것들 — 종류별 판정 6종, 재판정, 재오픈 실패 폴백, DEAD, 통째 드롭, errno 보존). 남는 리스크: 셀의 레코드 **중계** 경로는 설계상 그대로 차단형이고(정체된 싱크를 1초 조각으로 기다리며 하트비트를 친다), tty에서 재오픈이 실패해 poll+상한으로 내려앉은 경우 "배출 중인 느린 단말"에서는 쓰기가 ldisc를 기다릴 수 있다.

- **로그 셀 중계 쓰기의 하트비트 공백과 진단 길이 정적 상한 (cycle1631 RT-112)**: 위 RT-111은 셀 **자신의 진단 한 줄**만 무정지 계약으로 옮겼고, 셀이 존재하는 이유인 **레코드 중계** 쓰기는 "POLLOUT을 1초 조각으로 기다리며 하트비트를 친다"는 설명 그대로 남겨 두었다(RT-111 보고서 남은 리스크 1번). 문제는 POLLOUT이 "배치 전체가 들어간다"는 약속이 아니라는 점이다 — 리눅스는 파이프에 `PIPE_BUF`(4096)만 비어도 POLLOUT을 세우는데, 그 뒤에 이어지던 **차단 `write()`**는 들어가는 만큼만 복사하고 나머지는 **syscall 안에서 잠들어** 소비자가 자리를 낼 때까지 기다렸다. 그 대기 동안 루프는 돌지 않으므로 하트비트가 전혀 없고, magnusd는 로그 셀이 15초 침묵하면 SIGKILL한다. 2.58.0 트리에서 65536바이트 파이프를 셀의 stderr로 물리고 여유를 정확히 4096바이트만 남긴 채(`/proc/<pid>/fd/2`로 POLLOUT 확인) 8192바이트 배치 하나를 중계시켜 실측했다.

  | 싱크 여유 | 35초 창의 하트비트 | 최악 공백 |
  | --- | --- | --- |
  | 16384B (배치가 전부 들어감) | 8초에 8회 | 1.001초 |
  | 4096B (배치가 여유를 넘음) | **0회** | **35.047초 (소비자가 비울 때까지 무한)** |

  실제 감독자 아래에서도 같은 구성으로 셀이 약 18초 만에 죽었다(`result=killed detail="watchdog: no loop heartbeat"`). 즉 **정체된 싱크를 견디라고 만든 중계 루프가, 정체된 싱크 때문에 SIGKILL당하고 이미 받아 둔 레코드를 통째로 버렸다.**

  **고친 방식**은 잠들 수 있는 쓰기에 아예 들어가지 않는 것이다. 중계는 `magnus_stderr_try_write()`로 **지금 커널이 받아 주는 만큼만** 넘기고(fd 종류별 무정지 기구는 `src/magnus_diag.h`), 남은 바이트는 이미 돌고 있던 그 하트비트 poll 조각이 기다린다. **레코드 보존 계약은 그대로다** — 워커는 드롭·계수, 셀은 보존 — 따라서 달라진 것은 "한 배치가 여러 조각으로 나간다"는 사실뿐이고, 그 조각 경계가 **레코드 경계가 아니라는** 점이 핵심이다: 한 배치의 조각 사이에는 아무것도 끼어들 수 없고(다른 클라이언트의 배치도, 셀 자신의 진단 꼬리도 — `magnus_diag_parked()`가 후자를 막는다), 중간에 포기된 배치는 여전히 LF 한 개로만 닫힌다(cycle1031 RT-109의 위조 레코드 방지). poll이 여유를 보고했는데 커널이 한 바이트도 받지 않는 경우(송신 버퍼 회계로 POLLOUT을 세우는 소켓, 사이에 여유가 사라진 tty)는 회전이 아니라 20ms 백오프로 처리하고, 그 상태가 워치독 창(15초)을 넘기면 "느린 싱크"가 아니라 "고장난 싱크"로 보아 배치를 포기한다(이전 코드는 첫 오류에서 즉시 포기했으므로 보존은 오히려 강해졌다). POLLERR/POLLHUP/POLLNVAL과 쓰기 불가 fd 2(닫힘 또는 O_RDONLY)는 영원히 기다리지 않고 즉시 포기한다.

  **진단 길이 정적 상한**(RT-111 남은 리스크 4번): `magnus_diag_v()`는 `char[MAGNUS_DIAG_MAX]`(= `PIPE_BUF`, 4096)에 포맷하고 그보다 긴 메시지는 **차단 `vfprintf()`**로 폴백한다. 폴백 자체는 의도된 것이지만(잘린 줄을 내보내느니 차단), 긴 진단이 하나라도 추가되면 RT-111이 닫은 구멍이 그대로 다시 열린다 — 로그 셀에서는 그것이 곧 15초 워치독이다. `tests/check-diag-format.sh`가 그 천장을 빌드 트리 전체에 대해 정적으로 고정한다: `src/` 전체에서 `magnus_diag()`/`magnus_diag_v()` 호출 153곳의 포맷 인자가 **문자열 리터럴**임을 요구하고(리터럴이 아니면 길이를 애초에 알 수 없으므로 실패), 각 변환 지정자를 그 타입이 낼 수 있는 최대 폭으로 치환한 **최악 길이**가 4096을 넘지 않음을 확인한다. `%s`만은 타입이 길이를 주지 않으므로 1024바이트 예산을 **명시적 계약**으로 적어 둔다(이 트리의 모든 `%s` 인자는 `strerror()` 텍스트, `sun_path`(108B), 설정·제어 오류 버퍼(192/256B), 고정 파싱 버퍼에서 복사된 라우트·호스트·헤더 토큰으로 구조적으로 그 아래에 있다). 현재 최악값은 3126B/4096B(`src/magnus.c`의 `phase-log` 줄)다. `make test`가 이 스크립트를 돌리고, `tests/test-pentest.sh` RT-112 D는 같은 스크립트에 더해 **검사가 실제로 무는지**를 증명하는 변이 세 가지(4096 초과 리터럴, 비리터럴 포맷, 런타임 폭 `%*s`)를 돌린다.

- **포기한 레코드의 계수와 감사 로그 쓰기의 유한화 (cycle1831 RT-113/RT-115)**: 위 RT-112는 중계의 네 포기 지점(fd 2 DEAD, `poll()` 실패, POLLERR/POLLHUP/POLLNVAL, `REFUSE_MS`)을 전부 **유한**하게 만들고 손상이 "접합된 레코드"가 아니라 "눈에 보이게 잘린 레코드"로만 남게 했지만, 그 네 지점을 **말이 없는 채로** 두었다(RT-112 보고서 남은 리스크 4번). offset 0에서 포기된 배치 — `REFUSE_MS` 지점과 통상적인 DEAD/POLLERR 지점이 내는 모양 — 는 잘린 레코드조차 남기지 않으므로 **흔적이 전혀 없다**. 셀은 `/metrics`를 갖지 않고, 워커의 `magnus_access_log_dropped_bytes_total`은 워커가 **셀로 가는 길에** 버린 것만 세지 셀이 **싱크로 가는 길에** 버린 것은 세지 않는다. 즉 운영자는 구멍 난 로그를 보고도 "조용한 한 시간"과 "잃어버린 한 시간"을 구분할 수 없었다.

  고친 방식은 `magnus_diag`의 드롭 catch-up과 **같은 결**이다(`diag_report_drops()`, `src/magnus_diag.c`): 네 지점이 포기한 배치 수와 **싱크에 닿지 못한 레코드 바이트 수**를 누적하고, 싱크가 다시 바이트를 받는 순간 한 줄로 보고한다(`magnusd: log cell: gave up on N batch(es) / M byte(s) ... (cumulative N' / M')` — 직전 보고 이후의 **증분**과 프로세스 누계를 함께, `magnus_cell_accept_round()`의 throttle 줄과 같은 형태로). 동시에 지켜야 하는 세 가지가 있고, 그것이 보고를 포기 지점이 아니라 **중계 루프 맨 위**에서 내보내는 이유다. (1) **레코드를 접합하지 않는다** — 이 줄은 fd 2의 두 번째 작성자, 즉 RT-112의 `at_boundary`/`magnus_diag_parked()` 게이트가 존재하는 바로 그 대상이므로, 반쯤 쓰인 배치가 없고(`sink_cut` 거짓) 진단 꼬리도 주차돼 있지 않은 **레코드 경계에서만** 나간다. (2) **하트비트를 막지 않는다** — `magnus_stderr_try_write()`는 절대 기다리지 않고, 보고는 `magnusd_beat()` 뒤 루프 1회당 한 번만 시도되므로 한 시간 정체되면 한 시간 동안 박동하고 정체가 풀릴 때 보고한다. (3) **보고가 실패해도 계수를 잃지 않는다** — 공개 워터마크는 **완전한 쓰기에만** 전진하므로 못 나간 보고는 나중에 통째로 재시도되고, 부분 쓰기(SOCK_STREAM stderr에서만 도달 가능)가 남긴 조각은 잘린 레코드와 같은 `sink_cut` 빚으로 돌려받아 LF 하나로 닫는다. 실측 고정은 `tests/test-pentest.sh` RT-113: **여유를 보고하면서 한 바이트도 받지 않는 싱크**(SO_SNDBUF가 배치보다 작은 SOCK_SEQPACKET stderr — 회복 가능한 유일한 포기 지점이다. DEAD·POLLERR·`poll()` 실패는 모두 영구적이라 그 뒤에 보고가 따라올 수 없다)에서 15초 REFUSE 창 전체를 가로질러 18초에 19회 박동·최악 공백 1.34초·셀 생존, 포기 2건의 증분/누계 일치, 회복 후 보낸 8192B 레코드가 보고 줄 **뒤에** 통째로 도착하며 어느 줄도 둘을 함께 싣지 않음, 리더가 사라진 파이프(POLLERR→DEAD)에서 6배치 포기 동안 CPU 0ms·생존, 그리고 **건강한 싱크는 아무 말도 하지 않음**(음성 대조).

  **감사 로그 쓰기 (RT-115)**: 같은 모양이 감독자 자신에게도 남아 있었다. `magnusd_audit()`은 `fopen(path, "a")` + `fprintf()` + `fclose()`, 즉 **운영자가 이름을 정하는 경로**에 대한 무한 차단 연산 셋이었다. `--audit-log <fifo>`는 리더가 나타날 때까지 `open(2)` **안에서** 막히고(영원히 없으면 영원히), 읽기를 멈춘 FIFO·tty·캐릭터 디바이스는 `fprintf()`/`fclose()`를 `write(2)` 안에서 재운다. 셀보다 나쁜 이유는 magnusd가 **자식을 거두고, 15초 셀 워치독을 돌리고, 죽은 셀을 재스폰하고, 제어 소켓에 답하는** 그 프로세스이기 때문이고, 이 경로의 첫 호출자가 하필 `magnusd_kill_cell()`이라서 **정체된 감사 싱크가 셀이 막 정체로 판정된 바로 그 순간 감독자를 묶어 버리고, 워치독 판정 자체가 그것을 침묵시킨 원인이 된다**. 전환 후에는 로그 셀과 같은 방식이다: `O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC|O_NONBLOCK` 오픈(리더 없는 FIFO는 즉시 ENXIO. description을 이 호출이 만들고 닫으므로 stderr와 달리 **공유 description에 얹힐 플래그가 없다**), `MAGNUSD_AUDIT_LINE_MAX`(1024 ≤ `PIPE_BUF`) 이하의 **한 줄을 한 번의 `write(2)`로** — FIFO에서 O_NONBLOCK + `PIPE_BUF` 이하 쓰기는 POSIX가 전부 아니면 EAGAIN으로 보장하므로 느린 싱크가 레코드를 반으로 자를 수 없다 —, 그리고 `MAGNUSD_AUDIT_BUDGET_MS`(200ms, `MAGNUSD_AUDIT_SLICE_MS` 50ms 조각) 예산 안에서의 재시도. 예산을 넘기면 줄은 **통째로** 버려지고 계수되며, 무정지 진단 경로로 stderr에 초당 한 줄로 보고되고, 나중에 한 줄이 통과하는 순간 **감사 로그 자신에** `action=audit result=warn detail="dropped N audit line(s) / M byte(s) ..."`로 누계가 적힌다 — 감사 로그만 읽는 운영자도 구멍의 존재와 크기를 알 수 있어야 하기 때문이다. 포맷은 바이트 단위로 그대로다(actor와 detail에만 precision을 붙였는데 이 트리의 최대 detail 버퍼가 192B라 아무것도 잘리지 않는다). **DNS·헬스 셀의 응답/진단 경로**도 같이 전수 확인했다: 진단은 RT-111 이후 이미 무정지 계약(`magnus_diag_set_bounded(true)` + 루프 맨 위의 `magnus_diag_pump()`)이고, 응답 `send()`는 `magnus_cell_accept_round(..., nonblocking=true)`가 세운 `O_NONBLOCK` 덕에 이미 유한했다 — 다만 그 성질이 **세 프레임 떨어진 인자**에 달려 있었으므로, stderr 소켓을 `MSG_DONTWAIT`로 쓰는 `src/magnus_diag.h`의 원칙 그대로 두 응답 경로(및 `magnus_cell_client_send()`)에 `MSG_DONTWAIT`를 붙여 **호출 단위**로 만들었다. `tests/test-pentest.sh` RT-115가 네 절로 고정한다: A절 리더 없는 FIFO에서 magnusd가 감독 루프에 도달하고 magnusctl이 답함(**음성 대조**: `O_NONBLOCK`만 떼면 `magnusd: supervising` 전에서 영구히 멈춘다), B절 가득 찬 FIFO에서 reload가 완주하고 배출 후 catch-up이 감사 로그에 들어옴, C절 일반 파일에서 레코드 모양 불변, D절 응답을 전혀 읽지 않는 클라이언트에 40건을 쌓아도 두 셀 모두 두 번째 클라이언트에 즉시 답함.

  **감사 레코드의 한 줄 보장과 읽기 경로의 유한화 (cycle2031 RT-116)**: RT-115가 감사 **쓰기**를 유한하게 만들고 남긴 두 구멍을 닫는다.

  첫째, `detail=`은 그대로 따옴표 안에 들어갔다. 가장 넓은 호출자인 `replace_worker()`는 `magnus_config_load()`의 오류 버퍼를 통째로 넘기는데, 그 문자열은 **설정 파일의 `value` 토큰**("... got '<value>'", "'<key>' file not found: '<value>'")과 **운영자의 `--config` 경로**("cannot open '<path>': <strerror>")를 보간한다. 설정 값은 줄 단위로 잘리므로 LF만 불가능할 뿐 CR·HTAB·ESC·BEL은 그대로 살아남고, 경로는 리눅스에서 NUL과 '/' 외 **어떤 바이트도** 쓸 수 있어 **LF까지 들어간다**(`--config $'/tmp/a\nb'`). `detail`에 LF가 하나 들어가면 한 레코드가 **두 줄로 보이고** 둘째 줄은 `ts=`로 시작하지 않는다 — RT-109(로그 셀)와 RT-113(`sink_cut`)이 다른 싱크들에서 닫았던 위조 줄 모양 그대로다. 이제 이 프로세스가 **쓰는 것이 아니라 읽는** 두 필드(`detail`과 `getpwuid()`가 돌려주는 `actor`)는 액세스 로그의 이스케이프를 C0+DEL까지 넓힌 `magnus_cell_proto_escape_log_field_ctl()`을 통과한다: 0x20 미만과 0x7F, 그리고 C1로 디코딩되는 모든 시퀀스가 `%XX`가 되고 나머지는 — `%`와 `"`와 UTF-8 포함 — 바이트 그대로 복사된다. 이 트리가 실제로 내는 레코드는 전부 출력 가능한 ASCII라서 **파일은 바이트 단위로 그대로**이고 RT-115 C절의 모양 정규식도 그대로 맞는다. 512B precision은 **이스케이프 뒤에** 적용한다: 앞에 적용하면 512B가 1536B로 불어나 레코드가 `MAGNUSD_AUDIT_LINE_MAX`를 넘겨 **통째로 버려지기** 때문이고, 뒤에 적용하면 잘린 끝이 `%1`로 남을 뿐 한 줄이라는 성질은 유지된다.

  둘째, 읽기는 전부 `fopen()`+`fread()`, 즉 **차단 오픈 + 차단 읽기**였다. FIFO를 읽기로 여는 `open(2)`는 **라이터**가 나타날 때까지 막히고(영원히 없으면 영원히), 캐릭터 디바이스는 드라이버 안에서 막힐 수 있다. 해당 지점은 `magnusd_read_file()`(리로드 전후의 설정·롤백 스냅샷), `magnus_config_load()`(`--config` 자신), 그리고 헬스 프로브의 `tls_cert` 읽기 — **전부 감독자 위에서** 돈다 — 와, OpenSSL의 `fopen()` 기반 `SSL_CTX_use_certificate_chain_file()`/`use_PrivateKey_file()`/`load_verify_locations()`에 검증 없이 도달하던 `--tls-cert`/`--tls-key`/`upstream_tls_ca_file`이다. 이제 전자는 하나의 `magnus_config_read_file()`을 지난다: `O_RDONLY|O_CLOEXEC|O_NONBLOCK` 오픈(오픈 자체를 유한하게 만든다), **경로가 아니라 방금 연 fd**에 대한 `fstat`(stat/open 경쟁이 없다), **일반 파일이 아니면 거부**, 그리고 `MAGNUS_CONFIG_FILE_MAX`(1 MiB — 이 스키마가 표현할 수 있는 최대 설정의 ~800배, 상한이 **없던** 자리) 상한. 쓰기 쪽의 "한 줄 버리고 계수" 대신 **거부**인 이유는 명확하다: 시간 예산이 읽기 도중에 끝나면 남는 것은 오류가 아니라 **잘린 설정**, 즉 운영자의 것으로 적용되고 감사되는 다른 설정이기 때문이고, 스트림은 두 번 읽을 수 없는데 이 함수의 호출자들은 같은 경로를 기동·매 리로드·`magnusctl check`·`matches()` 해시 재확인에서 반복해 읽으므로 FIFO는 애초에 동작하는 설정 소스가 아니었다. 후자(OpenSSL이 직접 여는 세 경로)는 이 라운드에서 `magnus_config_readable_regular_file()` **사전 점검**으로만 막았다 — 오픈은 여전히 OpenSSL이 하므로 점검과 오픈 사이에 FIFO로 바뀌는 창이 남았고, 그 창은 cycle2231 RT-117이 세 경로를 전부 메모리 BIO 로드로 옮겨 닫았다(아래 항목; 사전 점검 자체는 그때 제거됐다). `tests/test-pentest.sh` RT-116이 네 절로 고정한다: A절 LF 경로와 제어문자 값이 둘 다 `detail=`에 도달해도 모든 레코드가 한 줄(`%0A`/`%1B`/`%0D`/`%07`/`%09`로 남고 성공 레코드는 이스케이프 흔적 없음), B절 FIFO·캐릭터 디바이스 `--config`와 살아 있는 감독자의 리로드와 FIFO `--tls-cert`가 전부 즉시 거부, C절 1 MiB 상한과 그 바로 아래 양성 대조, D절 아무것도 받지 않는 싱크에 대한 **감사 호출 1회의 실측 비용**(틱 단위 예산 보류 판단의 근거).

- **TLS 자료의 유한 읽기와 stat/open 창 제거 (cycle2231 RT-117)**: RT-116은 OpenSSL의 `SSL_CTX_use_certificate_chain_file()`/`use_PrivateKey_file()`/`load_verify_locations()` 앞에 `magnus_config_readable_regular_file()` **사전 점검**을 두는 데서 멈췄다. 점검은 자기 fd를 열고 **닫은 뒤** OpenSSL이 **경로를 다시 연다**. 그래서 "FIFO를 한 번 지정하는 것"은 깔끔한 `rc=2`가 됐지만, 두 오픈 **사이에** 그 경로를 FIFO로 바꿔 끼우면 여전히 `open(2)` 안에서 멈췄다 — 리스너가 생기기 전의 기동에서, 그리고 `magnus_apply_config()`(워커의 SIGHUP 리로드 경로)에서. 2.61.0 베이스라인 바이너리로 실측하면 인증서와 FIFO 사이를 `rename(2)`으로 오가는 경로에 대해 **60회 중 9회**가 `openat(2)`의 `wait_for_partner`에 묶였다(`/proc/<pid>/syscall`=257). 이번 라운드는 `src/magnus_tls_pem.c`를 두어 인증서·체인·키·CA 번들을 `magnus_config_read_file()`로 **한 번만** 유한하게 읽고(`O_NONBLOCK` 오픈, **경로가 아니라 연 fd**에 대한 `fstat`, 일반 파일이 아니면 거부, 당시엔 `MAGNUS_CONFIG_FILE_MAX` 상한 — cycle0031 RT-118에서 TLS 전용 상한으로 분리됐다, 아래 항목) 메모리 BIO에서 파싱한다. 따라서 **경쟁할 두 번째 오픈이 없다**. 세 함수는 각각 대체하는 OpenSSL 로더의 구현을 단계별로 그대로 따라간다: 체인은 첫 객체를 `PEM_read_bio_X509_AUX()`로 리프로 읽고 `SSL_CTX_clear_chain_certs()` 뒤에 나머지를 `SSL_CTX_add0_chain_cert()`로 **파일 순서대로** 덧붙이며 `PEM_R_NO_START_LINE`(= EOF)이 아닌 종료는 실패로 본다. 키는 `PEM_read_bio_PrivateKey()` + `SSL_CTX_use_PrivateKey()`이고 평문 사본은 `OPENSSL_cleanse()`한다. CA는 `PEM_X509_INFO_read_bio()` 전부를 `X509_STORE_add_cert()`/`_add_crl()`로 넣고 **객체가 하나도 없으면 실패**다(OpenSSL `by_file_ctrl()`의 count 0과 같은 선택 — 조용히 아무것도 신뢰하지 않는 저장소는 `SSL_VERIFY_PEER` 아래에서 모든 업스트림을 거부한다; CRL만 든 번들도 같은 이유로 거부되게 된 것은 cycle0031 RT-118이다, 아래 항목). 실패는 두 등급으로 나뉜다(cycle0031 RT-118이 `MAGNUS_TLS_PEM_ENCRYPTED`를 더해 셋이 됐다): `MAGNUS_TLS_PEM_FILE`(경로를 유한한 일반 파일로 읽지 못함 — 운영자에게 경로 문제로 보고, OpenSSL 오류 큐는 건드리지 않음)과 `MAGNUS_TLS_PEM_PARSE`(바이트는 읽었고 OpenSSL이 거부 — 큐에 상세가 남아 호출 지점의 `ERR_print_errors_fp()`/`ERR_error_string()`이 **예전과 같은 것**을 출력한다). 그래서 `--tls-cert <fifo>`는 여전히 `rc=2` + "readable regular file"이고, PEM 오류는 여전히 OpenSSL의 원문이다. 같은 결로 `magnusctl`의 스테이징 오픈 셋(롤백 스냅샷·스테이징 소스·스테이징 대상)도 `magnusctl_fopen_regular()` 하나로 모았다 — `O_NONBLOCK` 오픈, fd에 대한 `fstat`, 그 다음 `F_SETFL`로 플래그를 걷고 `fdopen()`이라 위에 얹힌 stdio 루프는 한 줄도 바뀌지 않는다. 쓰기는 `O_CREAT|O_TRUNC`를 유지하므로 심링크 설정 경로를 따라가는 성질(RT-109)과 끊어진 심링크가 가리키는 파일을 만드는 성질이 그대로다. 베이스라인에서 `magnusctl reload --config <fifo> <staged>`는 **스냅샷 오픈**에서, 짧은 설정을 흘려 넣어 그 오픈을 통과시키면 **대상 오픈**에서(스테이징 소스 fd가 열린 채로) `openat(2)`에 묶였고, 전환 후에는 둘 다 **0.00s**에 "cannot snapshot '<path>': not a regular file"로 돌아온다. 일반 파일의 성공 경로와 `strerror()` 렌더링은 바이트 동일하다. `Makefile`의 `test` 타깃이 정적으로 고정한다: `src/` 어디에도 OpenSSL `*_file()` 로더 호출이 없을 것, `src/magnusctl.c`에 `fopen(`이 없을 것, 그리고 세 로더가 전부 그 하나의 유한 리더 위에 있을 것. `tests/test-tls-pem.c`가 OpenSSL 로더와의 **동등성**(리프 동일, 체인 길이·순서·DER 동일, 키 쌍, 저장소 앵커 수)을, `tests/test-pentest.sh` RT-117이 네 절(A 구조 + 체인 순서, B 40회 경쟁 기동, C 로드 불가 리로드 7종에서 구 인증서 유지 + 양성 대조, D `magnusctl` 세 오픈)을 고정한다.

- **TLS 자료 로딩의 남은 세 구멍 (cycle0031 RT-118)**: RT-117은 세 로더를 메모리 BIO로 옮기면서 잔여 리스크 세 건을 **기록만** 하고 남겼다. 이번 라운드가 전부 닫는다. (이 항목이 아래에서 "`magnusctl check`가 CRL만 든 번들을 통과시킨다"고 적은 부분은 cycle0231 RT-119가 닫았다 — 그리고 그것이 혼자가 아니라 15가지 중 하나였다는 것도 거기서 실측됐다. 아래 RT-119 항목을 함께 읽을 것.) 각 항목은 2.62.0 베이스라인 바이너리 실측(음성 대조)을 먼저 뜬 뒤 고쳤고, `tests/test-pentest.sh` RT-118이 A/A2/B/C 네 절로, `tests/test-tls-pem.c`가 F/G/H 세 절로 고정한다.

  첫째, **암호화된 키가 터미널을 읽었다**. 세 로더는 전부 `SSL_CTX_get_default_passwd_cb()`를 그대로 넘겼는데 이 트리에서 그 값은 항상 `NULL`이고, `NULL`은 OpenSSL에서 `PEM_def_callback`으로 **해석된다** — `/dev/tty`를 열어 `read(2)`하는 함수다. 베이스라인 실측: 제어 터미널이 있는 상태에서 `--tls-key <암호화된 키>`는 `Enter PEM pass phrase:`를 찍고 fd 4의 `read(2)`에서 **무기한 정지**했다(기동에서도, 매 SIGHUP 리로드에서도 — 서비스하지도 종료하지도 않는 워커). 제어 터미널이 없으면 프롬프트 두 줄을 진단 스트림에 흘리고 키가 암호화됐다는 말은 한 마디도 없는 `UI_process` 오류로 실패했다. magnus에는 패스프레이즈 소스가 **전혀 없으므로**(설정 키도, 파일도, 에이전트도) 소스를 **설계하기 전까지** 정직한 답은 거부뿐이다. `magnus_tls_pem_passphrase()`가 컨텍스트에 콜백이 없을 때 **거부 콜백**을 끼우고(호출됐다는 사실을 호출자 스택의 플래그에 남긴 뒤 `-1` 반환 — I/O 없음), 실패는 `MAGNUS_TLS_PEM_ENCRYPTED`라는 **별도 등급**으로 보고된다. `_PARSE`와 구분하는 이유는 운영자 조치가 다르기 때문이다: 파일은 멀쩡하고 **잠겨** 있을 뿐이라 재발급이 아니라 복호화가 답이다. PKCS#8(`ENCRYPTED PRIVATE KEY`)과 전통 PEM(`Proc-Type: 4,ENCRYPTED` + `DEK-Info:`)은 OpenSSL 안에서 서로 다른 경로(디코더의 패스프레이즈 배선 대 `PEM_do_header()`)를 타므로 **둘 다** 고정한다. 인증서 + **암호화된** 키 결합 PEM은 그대로 로드된다 — 체인 리더는 복호화 **전에** PEM 타입을 보므로 키 블록을 묻지 않고 건너뛴다. 그리고 fail-closed는 **벽이 아니라 기본값**이다: `SSL_CTX_set_default_passwd_cb()`가 설정된 컨텍스트는 자기 콜백을 그대로 쓰므로, 훗날 패스프레이즈 소스가 생기면 이 로더들을 건드리지 않고 그 이음매에 얹으면 된다. `Makefile`의 `test` 타깃이 `src/` 어디에서도 `SSL_CTX_set_default_passwd_cb`를 호출하지 않을 것과 세 로더가 전부 `magnus_tls_pem_passphrase()`를 지날 것을 정적으로 고정한다.

  둘째, **앵커 없는 CA 번들이 수락됐다**. RT-117은 "객체가 하나도 없으면 실패"(OpenSSL `by_file_ctrl()`의 count 0)에서 멈췄는데, **CRL만** 든 번들은 비어 있지도 않고 형식도 완전하므로 그 선을 통과한다. 그런데 그것은 **신뢰 앵커가 없는 검증 저장소**라서 `X509_verify_cert()`가 경로를 만들 수 없고, `upstream_tls_verify`의 기본값인 `SSL_VERIFY_PEER` 아래에서 **모든 업스트림이 거부**된다. 베이스라인 실측: CRL만 든 `upstream_tls_ca_file`이 `magnusctl check`를 `rc=0`으로 통과하고, 워커가 기동하고, 프록시 요청이 **전부 502**였다 — 게이트웨이가 괜찮다고 말한 파일 하나가 만든 완전한 업스트림 장애를, 업스트림 쪽 결함으로 보고하면서. 이제 `anchors == 0`은 거부다(`added == 0` 게이트는 그대로 유지 — 둘은 다른 질문이다). CRL 자체는 여전히 환영한다: 앵커와 **함께** 든 번들은 수락되고 양쪽 다 저장소에 들어간다(`X509_load_cert_crl_file()`이 한 파일에서 두 종류를 읽는 이유가 그것이다). 등급은 `_PARSE`다 — 읽기도 파싱도 성공했고 **내용**이 일을 못 하는 것이라, 바로 위 "인증서가 아예 없음"과 같은 부류이기 때문이다.

  셋째, **설정·인증서·키·CA가 1 MiB 상한 하나를 공유했다**. 세 수량은 서로 무관하다 — 설정은 이 스키마가 표현할 수 있는 크기(1280바이트 줄 상한 × 32 라우트)로, 인증서 체인은 PKI 깊이로, CA 번들은 트러스트 스토어의 앵커 수로 묶인다. 한 숫자를 공유하면 설정 상한을 조이는 것이 **조용히** 로드 가능한 인증서를 조이고, 푸는 것이 `tls_cert` 경로가 요구할 수 있는 할당을 넓힌다. `magnus_config_read_file_limited(path, limit, ...)`로 상한을 **매개변수화**하고(`magnus_config_read_file()`은 `MAGNUS_CONFIG_FILE_MAX`를 넘기는 얇은 래퍼로 남아 기존 호출 지점은 한 글자도 바뀌지 않는다), TLS 쪽은 자기 숫자를 갖는다. `MAGNUS_TLS_PEM_MATERIAL_MAX` = **64 KiB**(인증서·체인·키): PEM 인증서는 RSA-4096 최소 확장에서 ~1.8 KiB(실측), SCT·AIA·CRLDP·긴 SAN까지 넣어도 ~3 KiB이고, 공개 PKI는 리프 + 중간 3단보다 깊게 발급하지 않으며, 일부러 터무니없이 잡은 RSA-4096 10단 체인도 ~30 KiB다. 가장 큰 키는 암호화된 RSA-4096 PKCS#8 ~3.4 KiB(실측). 즉 터무니없는 체인의 ~2배, 가장 큰 키의 ~19배이면서 운영자가 이름을 정하는 경로가 요구할 수 있는 할당은 **16배** 줄어든다. `MAGNUS_TLS_PEM_BUNDLE_MAX` = **1 MiB**(CA 번들): CA 번들은 합법적으로 커질 수 있는 유일한 TLS 입력이다 — 이 호스트의 공개 트러스트 스토어가 앵커 146개에 223752바이트(실측, 앵커당 ~1.5 KiB)이고, 기업 번들은 자기 앵커를 더하며, 같은 파일에 CRL이 함께 타는 형식이라 큰 CA 하나의 CRL만으로 수백 KiB가 될 수 있다. 공개 스토어의 ~4.7배이면서 여전히 단단한 상한이다. `MAGNUS_CONFIG_FILE_MAX`는 **1 MiB 그대로**이고 이제 설정 텍스트에만 적용된다. 두 숫자가 같은 것은 **독립된 두 논증의 우연**이지 공유가 아니다 — 각각 자기 자리에서 정의되고 정당화되므로 한쪽을 움직여도 다른 쪽은 움직이지 않는다. 감독자의 헬스 프로브가 읽는 `tls_cert`도 인증서 상한으로 옮겼다(감독자와 워커가 인증서 크기에 **우연히** 합의하던 것을 의도적 합의로 바꾼다).

- **`magnusctl check`와 워커의 판정 일치 (cycle0231 RT-119)**: RT-118은 잔여 리스크 1번으로 "`magnusctl check`는 여전히 CRL만 든 CA 번들을 통과시킨다"를 **기록만** 하고 남겼다. 전수 실측해 보니 구멍은 그 한 건이 아니었다. `magnus_config_load()`가 `tls_cert`/`tls_key`/`upstream_tls_ca_file`에 대해 하는 일은 `stat()` 하나(`magnus_config_file_exists()` — 존재하고 일반 파일인가)뿐이므로, **PEM 로더가 바이트에 대해 할 수 있는 말 전부**가 아직 기동하지 않은 프로세스에 맡겨져 있었다. 2.63.0 베이스라인 바이너리로 TLS 재료 설정 21가지를 `magnusctl check`와 워커 양쪽에 걸어 측정한 결과(음성 대조 — `tests/test-pentest.sh` RT-119 A가 같은 표를 양방향으로 돌린다), **15가지가 `check` `rc=0` 직후 워커 `rc=2`**였다: 암호화된 `tls_key`(PKCS#8·전통 PEM 양쪽), 비어 있거나·PEM이 아니거나·PEM 객체 종류가 틀린 `tls_cert`/`tls_key`/CA 번들, 각자의 상한을 1바이트 넘긴 재료(인증서/키 65537 B, 번들 1048577 B), **다른 인증서의 키**를 지정한 쌍, 그리고 RT-118의 CRL 전용 번들. 장애는 아니다(워커는 fail-closed이고 리로드는 구 설정을 살려 둔다) — 그러나 그 질문에 답하는 것이 유일한 존재 이유인 명령이 통과시킨 뒤, 기동하지 않는 서비스가 알려 주는 구조였고, 그 명령은 패키지가 배포하는 systemd 유닛의 `ExecStartPre=`다.

  **고친 방식은 설정 파서에 OpenSSL을 넣는 것이 아니다.** `src/magnus_config.c`는 여전히 crypto를 링크하지 않고 PEM에 대해 아무것도 판정하지 않는다 — RT-118이 기록한 경계는 그대로다. 재료 검사는 `magnus_config_load()`가 `MAGNUS_CONFIG_OK`를 돌려준 **뒤에** 파싱된 구조체 위에서 도는 **두 번째 패스**(`magnus_tls_pem_check_config()`, `src/magnus_tls_pem.c`)이고, 워커가 쓰는 것과 **같은 모듈의 같은 세 로더**를 같은 순서(인증서 → 키 → 쌍 맞춤 → CA 번들)와 같은 프로토콜 하한으로 호출한다. 따라서 둘째 의견이 아니라 **같은 판정**이다. 대가는 `magnusctl`이 `-lssl -lcrypto`를 링크하는 것인데, **패키지 비용은 0**이다: `build/magnus`와 `build/magnusd`가 이미 둘 다 링크하고 같은 RPM에 들어가며, RPM 의존성은 ELF `NEEDED`에서 생성되므로 새 런타임 요구도 새 `BuildRequires`도 없다(`packaging/magnus.spec`이 `magnusctl`에 거는 가드는 QUIC 라이브러리와 RPATH 두 가지인데 어느 쪽도 건드리지 않는다 — RT-119 C절이 `readelf`로 직접 고정한다).

  **어려운 쪽은 게이팅이다.** 워커는 설정된 경로를 전부 읽지 않는다. `upstream_tls_ca_file`은 **피어 검증이 켜져 있고 또한 어떤 업스트림이 실제로 https를 말할 때만** 열린다(`upstream_tls`라는 키는 없다 — `upstream = https://...` 항목의 존재가 그것을 켠다). 둘 중 하나라도 무시한 검사는 **워커가 기동하는 설정을 거부**했을 것이고, 그것은 늦게 알려 주는 것보다 **나쁜** 결함이다 — 동작하는 배포를 실패시키기 때문이다. 그래서 그 조건은 `magnus_tls_pem_config_loads_ca_bundle()` / `..._has_tls_upstream()` **하나의 술어**로 두고 `magnus_apply_config()`도 같은 것을 묻는다(`Makefile`의 `test` 타깃이 두 호출 지점의 존재와 인라인 재구현 금지를 정적으로 고정한다). 가정이 아니라 실측이다: 같은 CRL 전용 번들이 `upstream_tls_verify = off`에서도, https 업스트림이 하나도 없을 때도 워커를 기동시키므로 `check`도 둘 다 통과시켜야 한다(RT-119 A의 U6·U7 행이 그 음성 대조다).

  **출력도 바뀌었다.** 통과가 이제 "로드됐다"를 뜻하므로 OK 줄이 무엇을 로드했는지 밝히고(`tls_material=none|cert+key|ca_bundle|cert+key+ca_bundle`), 설정돼 있지만 워커가 결코 읽지 않는 번들은 **그 이유와 함께 "검사하지 않았다"고 보고**한다 — 침묵하면 운영자가 바이트까지 판정됐다고 믿게 되기 때문이다. 워커 쪽 진단도 같이 맞췄다: `MAGNUS_TLS_PEM_PARSE`는 `_FILE`/`_ENCRYPTED`와 달리 **사유를 아무 데도 출력하지 않고** 조용히 `-1`을 돌려줬으므로(빈 인증서나 PEM이 아닌 파일에 대해 운영자가 보던 것은 "a referenced root/tls resource could not be opened" 한 줄뿐이었다) 두 호출 경로(`magnus_apply_config()`와 `--tls-cert` 플래그 경로)에 `reason` 출력을 넣고, 쌍이 맞지 않는 인증서/키는 `SSL_CTX_check_private_key()` 조건에서 분리해 **자기 메시지**를 갖게 했다. 로더 자체도 한 군데 고쳤다: `SSL_CTX_use_PrivateKey()`는 쓸 수 없는 키와 **다른 인증서의 멀쩡한 키**를 같은 실패로 돌려주는데 이 둘은 운영자 조치가 정반대라, 이미 설치된 인증서에 `X509_check_private_key()`를 물어 "private key does not match the certificate"로 구분한다(오류 큐의 reason code에 의존하지 않으므로 OpenSSL 버전에 따라 답이 달라지지 않는다).

  **리로드 경로는 의도적으로 바꾸지 않았다.** `magnusctl reload <staged>`의 파서 검증도, `magnusd`의 `replace_worker()`도 재료를 미리 로드하지 않는다 — 스테이징된 리로드의 **권위는 후보 워커와 그 실패에 이어지는 롤백**이고, 그 복구 경로를 실제로 검증하는 것이 `tests/test-control-plane.sh` F-11/L-6이다(일부러 **쌍이 맞지 않는** `tls_cert`/`tls_key`로 리로드를 몰아 구 워커 재확인 창(~9.4s) 안의 셀 감독을 측정한다). 클라이언트에서 미리 판정하면 그 경로의 유일한 커버리지가 사라진다. 운영자 절차는 `check` 다음 `reload`이고, 이제 **`check`가 그 질문에 답하는 단계**다. RT-119 D절이 이 분담을 양쪽에서 고정한다: 살아 있는 워커가 SIGHUP에서 거부할 설정을 `check`가 **먼저** 거부하고, 워커는 여전히 같은 방식으로 거부하며 구 인증서가 계속 서비스하고, `src/magnusctl.c`의 재료 패스 호출은 **정확히 1회**(= `check`)여야 한다.

  **여전히 증명하지 못하는 것**(전부 워커도 증명하지 못한다 — 괴리가 아니라 동등이다): 번들의 앵커가 **그 업스트림에 맞는** 앵커인지(RT-118 잔여 리스크 3 — 업스트림의 인증서를 알아야 하므로 설정 시점 질문이 아니다), 호스트명/SNI 일치. 진짜로 맞출 수 없는 것은 **신원**이다: 재료를 읽는 주체가 `magnusctl check`를 실행한 사용자이므로 서비스와 다른 사용자로 검사하면 가독성 판정이 달라질 수 있다 — 배포 유닛이 `User=magnus`로 서비스 자신의 샌드박스 안에서 돌리는 이유가 그것이다. `tests/test-tls-pem.c` I절이 단위 수준(등급·사유 문자열·게이팅·NULL 안전성)을, `tests/test-pentest.sh` RT-119가 A~D 네 절로 실제 바이너리 수준을 고정한다. (이 목록에 있던 **인증서 유효 기간**은 cycle0431 RT-120이 — 거부가 아니라 경고로 — 닫았다. 아래 항목.)

- **인증서 유효 기간 경고 (cycle0431 RT-120)**: RT-119는 잔여 리스크 3번으로 "`check`도 워커도 notBefore/notAfter를 보지 않는다"를 **기록만** 하고 남겼다. 2.64.0 베이스라인 바이너리로 실측한 음성 대조(`tests/test-pentest.sh` RT-120 A가 같은 것을 양쪽 판정자에 돌린다): notAfter가 **2일 지난** 인증서와 notBefore가 **5일 남은** 인증서가 각각 `magnusctl check`를 `rc=0`과 아무 단서 없는 `OK: ... tls_material=cert+key` 줄로 통과하고, 워커를 기동시키고, **HTTPS 200을 서비스**했다 — 그리고 그 **같은 핸드셰이크**를 검증한 클라이언트는 X509 verify code **10(certificate has expired)**과 **9(certificate is not yet valid)**를 돌려줬다. 즉 세상의 모든 클라이언트가 거절하는 인증서에 대해, 배포 전에 그 질문에 답하는 것이 유일한 존재 이유인 명령이 "재료는 정상"이라고 말하고 있었다.

  **고친 방향은 경고이고, 거부가 아니다 — 이것이 이번 라운드의 핵심 설계 판단이다.** 워커가 만료 인증서를 거부하게 만들면 두 가지가 일어난다. (1) `check`도 함께 거부하지 않는 한 RT-119가 닫은 **`check`/워커 판정 괴리가 되살아난다**. (2) 그리고 양쪽 다 거부하게 만들면, 단지 **낡았을 뿐인** 인증서가 게이트웨이를 **죽이는** 사유가 된다 — 만료되는 그 순간에, 또는 다음 재시작·리로드에, 즉 만료가 이미 일으킨 장애 한복판에서. 만료 인증서를 서비스하는 것은 트래픽이 흐르는 채로 운영자가 고칠 수 있는 **열화 상태**지만, 거기서 fail-closed 하는 것은 **장애**다. 그래서 워커 동작은 의도적으로 그대로 두고(`Makefile`의 `test` 타깃이 `src/magnus.c`가 이 보고서를 아예 모른다는 것을 정적으로 고정한다), `check`는 **거부하지 않고 말한다**: `rc`는 0 그대로고 `OK:` 줄도 그대로 나간다. 시끄러운 쪽은 경고다.

  **어느 인증서를, 어떻게.** `tls_cert`가 **제시하는 체인 전부** — 리프와 각 중간 인증서 — 를 **각자의 창에 대해 독립적으로**, 파일 순서로 판정하고 위치로 호명한다(`leaf certificate`, `intermediate certificate 1`...). 체인의 실효 창은 전체의 교집합이지만, 교집합만 보고하면 **어느 인증서를 갈아야 하는지**가 사라진다 — 그리고 중간 인증서 만료는 리프 만료보다 가벼운 문제가 아니다: 그 중간 인증서를 다른 체인에서 미리 들고 있지 않은 클라이언트는 **똑같이** 핸드셰이크에 실패하고, 고쳐야 할 파일은 다른 파일이다. 날짜는 재료 패스가 방금 로드한 `SSL_CTX`에서 되읽는다(`SSL_CTX_get0_certificate()` + `SSL_CTX_get0_chain_certs()`) — 경로를 **두 번 읽지 않으므로** 보고된 날짜는 그 패스가 통과시킨 바로 그 바이트의 것임이 증명된다(RT-117의 "읽기는 정확히 3회" 가드가 그 예산을 그대로 묶고 있다).

  **임박 경고는 넣되, 조건이 둘이다.** 30일은 생태계가 이미 맞춰 돌아가는 갱신 지평이다(ACME 클라이언트는 90일 인증서를 잔여 30일에 갱신하고, 30일은 이 기능이 아니었으면 중복됐을 모든 모니터링 스택의 기본 만료 알람이다) — 그리고 수동 발급 인증서를 변경 티켓으로 교체해야 하는 사이트가 한 달 안에 움직일 수 있을 만큼은 길다. 그러나 **숫자보다 중요한 것은 수명 게이트**다: notAfter가 창 안에 들어왔다는 것만으로 경고하면 **수명이 창보다 짧은 모든 인증서가 발급 순간부터 만료까지 매 실행 경고**하고, 매번 경고를 보는 운영자는 경고 줄을 **건너뛰는 법을 배운다 — EXPIRED 줄까지 함께**. 단명 인증서는 가정이 아니다: ACME는 6일 프로파일을 표준화하는 중이고, 이 트리의 TLS 픽스처는 전부 `-days 1`이다. 그래서 임박 경고는 `notAfter - notBefore`가 **창보다 길 때만** 발동한다 — 수명이 통지 기간보다 짧은 인증서는 통지 기간보다 짧은 주기로 자동 갱신되는 것이고 사람이 할 일이 없다. `EXPIRED`/`NOT YET VALID`는 수명과 무관하게 항상 보고한다(그것은 예보가 아니라 지금의 사실이다). 20일 수명에 5일 남은 인증서가 **침묵**하고 90일 수명에 12일 남은 인증서가 **경고**하는 것이 그 차이다(RT-120 C절, `tests/test-tls-pem.c` J4/J5).

  **CA 번들 앵커는 범위 밖이고, 이유가 둘이다.** (1) 트러스트 스토어는 **제시 재료가 아니다** — 앵커는 피어에게 전송되지 않고, 번들은 교차 서명 때문에 **만료된 앵커를 일부러** 살아 있는 앵커 곁에 들고 있을 수 있다(이 호스트의 146앵커 공개 스토어가 그렇다). 앵커별 경고는 정상 동작 중인 번들에 대해 경고 벽을 쏟아낼 것이고, 그것이 바로 이 기능이 만들면 안 되는 소음이다. (2) 만료된 앵커가 실제로 무언가를 망가뜨리는지는 **어느 업스트림 인증서가 그것으로 체인을 만드는지**에 달려 있다 — 업스트림의 인증서를 알아야 하므로 위의 RT-118 잔여 리스크 3과 **같은 "설정 시점 질문이 아님"**이고, 그 목록에 그대로 남는다.

  **출력 계약.** 경고는 **stderr**로 나간다: `magnusctl check conf > /dev/null`에서 사라지는 경고는 쓸모가 없고, `OK:` 줄을 파싱하는 스크립트의 stdout에 산문이 섞여서도 안 되기 때문이다(stdout은 여전히 기계 판독용 한 줄 그대로다 — RT-120 E절이 양쪽을 고정한다). 다른 이유로 **거부되는** 설정도 유효 기간을 함께 보고한다(한 가지를 고쳐야 다음 것을 발견하는 일이 없도록) — 다만 그때는 "워커가 기동한다"는 문장을 붙이지 **않는다**. 쌍이 맞지 않는 키를 든 설정은 날짜가 어떻든 워커를 기동시키지 않으므로 그 문장은 거짓이 된다. 단위 수준은 `tests/test-tls-pem.c` J절(J1~J10: 등급·깊이·주체·렌더링된 절대 시각·크기, 침묵 세 종, 체인 중간 인증서, 키 거부와의 동시 보고, 선택성), 바이너리 수준은 `tests/test-pentest.sh` RT-120 A~E절이 고정한다.

- **서비스 중 인증서 만료 관측 (cycle1231 RT-123)**: RT-120은 유효 기간 질문에 **배포 전에 한 번** 답했다. 그런데 인증서 창은 **설정을 전혀 바꾸지 않아도 나빠지는 유일한 설정 속성**이므로, 정작 중요한 판정자는 **돌고 있는 워커**이고 RT-120은 그것(그리고 CA 앵커)을 범위 밖으로 남겼다. 2.66.0 베이스라인 바이너리로 실측(`tests/test-pentest.sh` RT-123이 그 측정을 자동화한다): 수명 25초짜리 인증서로 기동한 워커가 자기 notAfter를 **그대로 넘어가며 HTTPS 200을 계속 서비스**했고 — 같은 핸드셰이크를 검증한 피어의 X509 코드는 18(자체 서명, 픽스처의 바닥)에서 **10(certificate has expired)**으로 옮겨갔다 — 운영자가 볼 수 있는 **세 곳 모두에서 아무 말이 없었다**: stderr는 전체 실행 동안 `listening`/`stopped` 두 줄뿐, 액세스 로그는 만료 전후 필드 집합이 **바이트 단위로 동일**, `/metrics`는 만료 전후 스크레이프의 **이름 집합 자체가 동일**했다 — 값이 안 바뀐 게 아니라 그 주제의 계열이 **존재하지 않았다**. 세상의 모든 사전 점검은 이미 통과한 뒤였고, 그 상태를 볼 수 있는 위치에 있던 유일한 판정자가 침묵하고 있었다.

  **여전히 보고이고, 동작 변경이 아니다 — 워커에서는 더더욱.** RT-120의 논리가 여기서 더 강하게 적용된다: 서비스 **중에** 다시 판정하는 목적 자체가 트래픽이 흐르는 동안 일어난 만료를 알리는 것인데, 자기 발견에 대해 연결을 거부하는 워커는 "운영자가 트래픽을 흘린 채로 고칠 수 있는 열화 상태"를 **장애로 바꿔 버린다**. 그래서 이 라운드는 연결을 거부하지도, 요청을 떨구지도, 상태 코드를 바꾸지도, 리로드를 실패시키지도 않는다. 출력은 진단 줄과 `/metrics` 계열, 그 둘뿐이다(RT-123 A절이 경계 양쪽에서 200과 비종료를 고정한다).

  **요청 경로 비용은 구조적으로 0이다.** 요청 경로 어디에도 시계 조회도, OpenSSL 호출도, 분기도 없다. 스캔은 이미 프록시·풀·유휴 연결을 만료시키는 `main()`의 **기존 1Hz 스윕**에서 돌고, 거기서 `MAGNUS_TLS_WATCH_SCAN_SECONDS`(15초)로 다시 게이팅된다 — 요청을 하나도 안 받는 워커도 제때 자기 만료를 알아차리고, 백만 개를 받는 워커도 한 푼 더 내지 않는다. 스캔 사이에 캐시하는 것도 없으므로 요청이 참조할 상태 자체가 없다: `/metrics` 스크레이프는 이 스윕이 방금 써 놓은 정수를 읽을 뿐이다. `Makefile`의 `test` 타깃이 **호출 지점을 1개로 고정**한다(인자까지 — `magnus_tls_validity_scan(steady_now);`) — 같은 호출을 핸드셰이크나 디스패치 분기에 떨구는 것은 연결당 벽시계 조회와 ASN.1 순회를 추가하면서 **출력은 전혀 달라 보이지 않는** 퇴행이기 때문이다.

  **시계는 둘로 나뉘고, 그 분리가 설계다.** **주기**(얼마나 자주 물을지)는 **기간**이므로 이 파일의 다른 모든 간격과 똑같이 `CLOCK_MONOTONIC`에서 잰다. **창**(notBefore/notAfter)은 **날짜**이므로 날짜를 소유한 `src/magnus_tls_pem.c`에서 읽는다 — `src/magnus.c`는 cycle1231에 `time(NULL)` 호출 0으로 고정됐고(위 "스윕 게이트 단조 시계 전환" 항목), 그 불변식을 깨지 않기 위해 판정 함수가 **절대 notAfter를 Unix 시각으로 이미 해결해서** 돌려준다. 등급 규칙은 복제하지 않는다: 워커는 `check`가 쓰는 바로 그 `magnus_tls_pem_report_validity()`를 호출하므로, 두 판정자가 같은 바이트에 대해 다른 말을 하는 일이 **구조적으로** 불가능하다(RT-119가 산 동등성을 새 판정자까지 연장 — `tests/test-tls-pem.c` K9절이 필드 단위로 고정한다).

  **경고 간격 상한이 필요한 이유, 그리고 억제를 세는 이유.** 이 조건은 운영자가 파일을 교체할 때까지 — 몇 시간에서 며칠 — 지속된다. 매 스캔 경고하면 진단 스트림에 **분당 한 줄이 영원히** 쌓이는데, 이는 RT-120의 수명 게이트가 막으려던 바로 그 실패를 한 층 아래에서 되풀이하는 것이고, 더 나쁘다: 이 스트림은 소비자가 멈추면 워커가 메시지를 **버리는** 스트림이기 때문이다(`src/magnus_diag.h`). 그래서 **발견이 바뀌면 즉시**, 바뀌지 않으면 `MAGNUS_TLS_WATCH_WARN_SECONDS`(3600초)당 최대 한 번만 버스트를 내보내고, **내보내지 않은 것은 센다**(`magnus_tls_cert_warnings_suppressed_total`) — 아무도 볼 수 없는 억제야말로 상한을 나쁜 거래로 만드는 것이고, 이는 `magnus_diag_dropped_total`이 이미 따르는 규칙이다. 변경 판정은 **상태별 개수**만 키로 쓰고 크기(잔여 초)는 절대 쓰지 않는다 — 크기는 매 스캔 바뀌므로 그걸 키로 삼으면 "바뀌면 경고"가 다시 "항상 경고"가 된다. 상한은 **줄에만** 걸리고 **측정에는 걸리지 않는다**: 게이지는 억제 중에도 계속 만료를 보고한다(RT-123 D절).

  **`/metrics` 계열과 알람 규칙.** `magnus_tls_cert_examined`(제시 체인 중 창을 판정한 인증서 수) / `_expired` / `_not_yet_valid` / `_expiring` / `_window_unknown` 게이지, `_checks_total` / `_warnings_total` / `_warnings_suppressed_total` 카운터, 그리고 `_not_after_seconds`(체인의 **최초** notAfter, 절대 Unix 시각) / `_seconds_remaining`(같은 시점의 부호 있는 카운트다운)이다. 개수 계열은 TLS 설정 여부와 무관하게 **항상** 나온다 — 그리고 그것을 안전하게 만드는 것이 `_examined`다: `_expired 0`은 `_examined`가 0이 아닐 때만 "만료 없음"이고, 0 옆에서는 "아무것도 보지 않았다"는 뜻이다. 건강한 워커에서 계열이 **사라지는** 쪽을 택했다면 그 위에 세운 알람 규칙이 소리 없이 평가를 멈췄을 것이고, 그것이 바로 이 라운드가 다루는 실패 양식이다. `_checks_total`은 같은 보증의 한 단계 위다: 스캐너가 실제로 돌았음을 증명하므로 0 발견이 **측정된 0**이지 시작조차 못 한 스캐너가 아니다. 사전 알람은 `_not_after_seconds - time() < N*86400`으로 거는 것이 맞고(절대 시각이므로 스크레이퍼가 이 프로세스와 시계를 맞출 필요가 없다), `_expiring`으로 걸면 안 된다 — 그쪽은 RT-120의 수명 게이트를 그대로 들고 있어서 수명 30일 미만 인증서 전체에 대해 침묵한다. `_seconds_remaining`은 터미널에서 `curl /metrics`를 읽는 사람을 위한 같은 시점의 부호 있는 표현이고, notAfter를 지나면 **음수**가 된다. 두 시각 계열은 notAfter를 읽을 수 없을 때 오해를 부르는 0 대신 **아예 생략**된다.

  **CA 앵커는 — 경고가 아니라 수로 — 답한다.** RT-120이 기록하고 남긴 두 번째 구멍이다. 앵커별 경고를 거부한 RT-120의 논리는 **그대로 유효하다**: 트러스트 스토어는 제시 재료가 아니고, 번들은 교차 서명이 루트를 퇴역시키는 방식 때문에 **만료된 앵커를 일부러** 살아 있는 앵커 곁에 들고 있을 수 있다(이 호스트의 146앵커 공개 스토어가 그렇다) — 앵커별 경고는 정상 동작 중인 번들에 대해 경고 벽을 쏟아내고, 그것이 운영자에게 경고 줄 건너뛰기를 가르친다. 그러나 **수 두 개는 소음이 아니고**, 산문이 답하지 못한 질문에 답한다: `magnus_tls_ca_anchors_expired`를 `magnus_tls_ca_anchors`와 **견줄 수 있는** 운영자는 정말 중요한 규칙을 쓸 수 있다 — `expired == total`(총계가 0이 아닌 채로), 즉 **이 번들에 체인을 앵커할 수 있는 것이 하나도 남지 않았다**는, 평범한 교차 서명 잔재가 아닌 명백한 파손. `expired > 0`은 **알람 조건이 아니며** 메트릭을 내보내는 자리의 주석이 그렇게 못 박는다. 두 게이지는 **명시적 번들이 실제로 로드된 컨텍스트에만** 나온다 — `SSL_CTX_set_default_verify_paths()`로 남은 컨텍스트는 파일 조회와 해시 디렉터리 조회를 **둘 다** 걸고 그중 파일 쪽만 스토어에 미리 올라오므로(이 호스트에서는 `/etc/pki/tls/cert.pem`의 146개), 세어 봤자 **부분 트러스트 스토어를 총계로 발표**하는 것이 되고 인증서 디렉터리만 쓰는 빌드에서는 멀쩡한 스토어에 대해 평평한 0이 된다. 부분 집계는 집계하지 않느니만 못하다(`tests/test-tls-pem.c` K6/K7절).

  **여전히 범위 밖인 것.** 호스트명/SNI 일치와 "번들의 앵커가 그 업스트림에 맞는 앵커인지"는 그대로 남는다(RT-118 잔여 리스크 3 — 업스트림의 인증서를 알아야 하므로 설정 시점 질문도, 스윕 시점 질문도 아니다). QUIC/HTTP/3 리스너의 **별도** `SSL_CTX`는 이 스캔이 보지 않는다: 스캔은 `magnus_tls_context`(HTTPS 리스너가 제시하는 체인)만 읽으며, 이는 리로드가 QUIC 쪽 인증서를 갱신하지 않는다는 기존 Phase 4a 간극(`src/magnus_quic.h`)과 **같은 경계**이고 그 간극을 넓히지도 좁히지도 않는다. 단위 수준은 `tests/test-tls-pem.c` K절(K1~K9: 건강한 체인의 카운트다운, 음수 카운트다운, 수명 게이트가 측정에는 닿지 않음, 체인 최솟값, "보지 않았다"와 "발견 없음"의 구분, 앵커 수와 기본 검증 경로, 공유 기간 렌더러, 두 판정자 동등성), 바이너리 수준은 `tests/test-pentest.sh` RT-123 A~E절이 고정한다.

- **업스트림 CA 앵커 만료 판정 및 서비스 중 경고 통합 (RT-151)**: 2.77.0 베이스라인 실측에서 RT-120/RT-123 이후 남아 있던 세 가지 간극이 확인됐다. (1) **평문 HTTP 워커의 CA 앵커 스캔 누락**: `magnus_tls_validity_scan()`이 `magnus_tls_context == NULL`일 때 조기 `return`해 `magnus_tls_pem_count_anchors()`에 도달하지 못했으므로, `tls_cert` 없이 `https://` 업스트림과 `upstream_tls_ca_file`을 쓰는 워커에서는 `/metrics`가 `magnus_tls_ca_anchors 0`, `magnus_tls_ca_anchors_expired 0`을 영구 출력했고 서비스 중 CA 만료(200→502)에서도 완전히 침묵했다. (2) **CA 번들 판정의 `check`/워커 침묵과 not-yet-valid 누락**: 모든 앵커가 만료됐거나(`1/1 expired`) 아직 유효하지 않거나(`notBefore > now`, 업스트림 502) 모든 가용 앵커가 30일 이내 만료 임박인 CA 번들에 대해 `magnusctl check`와 워커 stderr 모두 아무 경고를 내지 않았으며, `magnus_tls_pem_count_anchors()`는 `notBefore`를 보지 않아 100% not-yet-valid 번들을 `expired=0`으로 보고했다. (3) **SIGHUP 리로드 시 동일 상태 개수의 다른 만료 인증서 억제 및 업스트림 TLS 검증 실패 무진단**: 만료 인증서 A에서 다른 만료 인증서 B로 SIGHUP 리로드하면 상태 개수(`{1,0,0,0}`)가 같아 3600초 상한에 억제됐고, `magnus_upstream_tls_handshake()`는 X.509 검증 실패(`X509_V_ERR_CERT_HAS_EXPIRED=10`·`X509_V_ERR_CERT_NOT_YET_VALID=9`)로 502를 돌려줄 때 진단 줄을 남기지 않았다.

  **수정과 판정 일관성.** `src/magnus_tls_pem.c`가 제시 인증서와 CA 앵커의 창 분류를 단일 헬퍼(`magnus_tls_pem_classify_window()`)로 공유하고, 번들 전체 판정 함수 `magnus_tls_pem_report_anchors()`를 `magnus_tls_pem_check_config()`(`magnusctl check`)와 `magnus_tls_validity_scan()`(워커) **양쪽이 그대로 호출**한다(비거부 경고, `rc=0`, 워커 기동·유지 — RT-119/RT-120/RT-123 동등성 유지). 교차 서명 번들(만료 루트 + 정상 앵커), 교체 진행 중인 번들(만료 임박 + 정상 앵커), 수명 30일 이하 단명 픽스처(RT-120 수명 게이트), 비활성 CA 번들(`upstream_tls_verify = off` 또는 `https://` 업스트림 없음)은 모두 **침묵(음성 대조)**하며, 가용 앵커가 **0개**(`EXPIRED`/`NOT_YET_VALID`/`UNKNOWN`)이거나 가용 앵커 **전부**가 30일 임박 창 안(`EXPIRING`, 수명 > 30일)일 때만 `upstream_tls_ca_file:` 경고를 낸다. `magnus_tls_validity_scan()`은 이제 `magnus_tls_context == NULL`인 평문 HTTP 워커에서도 CA 앵커 스캔·메트릭(`magnus_tls_ca_anchors_usable`·`_not_yet_valid`·`_expiring`·`_window_unknown`·`_warnings_total`·`_warnings_suppressed_total`·`_not_after_seconds`·`_seconds_remaining`)·경고·복구 줄을 동일하게 수행하고, `tls_cert` 변경 키에 `not_after_epoch`를 포함해 SIGHUP으로 다른 만료 인증서를 로드할 때 즉시 경고한다. `magnus_upstream_tls_handshake()`는 실패 경로에서만 `SSL_get_verify_result()`를 확인해 `magnus_upstream_tls_verify_errors_total`을 세고 단조 시계 60초 상한으로 `magnus: upstream_tls: peer certificate verification failed (...)`를 남긴다. 단위 수준은 `tests/test-tls-pem.c` L절(L1~L10), 바이너리 수준은 `tests/test-pentest.sh` RT-151(A~D)과 `Makefile` 정적 가드가 고정한다.

- **단기 인증서 임박 경고 및 `/metrics` 조회 시점 신선도 (RT-172, BB-66-03)**: 2.83.0 베이스라인 실측에서 두 가지 잔여 결함이 확인됐다. (A) **단기 인증서 임박 경고 완전 침묵**: `magnus_tls_pem_classify_window()`가 `span > 30일`인 인증서에만 `MAGNUS_TLS_PEM_VALIDITY_EXPIRING`을 허용해, 전체 수명이 30일 이하인 단기 인증서(1일 픽스처, 6일 ACME 단명 프로파일, 60초 인증서 등)는 만료 2~10초 전에도 `magnusctl check`·워커 경고·`/metrics` `magnus_tls_cert_expiring`이 전부 침묵한 채 만료로 직행했다. (B) **`/metrics` 기동 스냅샷 고착**: `magnus_tls_validity_scan()`이 `MAGNUS_TLS_WATCH_SCAN_SECONDS`(15초) 주기로만 게이지를 갱신하고 `magnus_format_metrics()`가 캐시된 정수만 출력했으므로, 런타임에 `notAfter`가 경과해도 다음 15초 스캔이 올 때까지 `/metrics`의 `magnus_tls_cert_expired`·`magnus_tls_cert_seconds_remaining`(및 CA 번들 동등 지표)이 기동 시점 스냅샷에 고착됐다.

  **단기 인증서 비례 임박 규칙과 `check`/워커 동등성.** `magnus_tls_pem_classify_window()`는 전체 수명(`notAfter - notBefore`)이 30일(`MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS`)을 초과하는 인증서에는 기존 30일 고정 창을 그대로 유지하고, 전체 수명이 2초 이상 30일 이하인 단기 인증서에는 **수명의 마지막 20%**(`MAGNUS_TLS_PEM_SHORT_EXPIRY_NOTICE_PERCENT`, 최소 1초)에 진입했을 때만 `MAGNUS_TLS_PEM_VALIDITY_EXPIRING`을 부여한다(`short_lived_notice = true`). 임박 창이 항상 전체 수명보다 엄격히 작으므로(`span >= 2`에서 `short_window < span`, `span <= 1`은 미경고) 신규 발급 직후의 1일 픽스처·6일 ACME 단기 인증서(2일 잔여)·20일 인증서(5일 잔여, 25%)는 여전히 침묵해 상시 경고 소음을 만들지 않으면서, 미갱신 단기 인증서가 만료 직전(예: 1일 인증서 마지막 4시간 48분, 60초 인증서 마지막 12초)에 도달하면 `magnusctl check`와 워커 stderr·`/metrics`가 동일한 문구(`inside the final 20% notice window for short-lived certificates`)로 경고한다. 또한 `now == notAfter` 경계 초에서 OpenSSL `X509_cmp_time()`이 이미 `EXPIRED`로 판정할 때 `not_after_epoch`는 정확한 만료 시각을 유지한 채 `remaining_seconds`만 `-1`로 정렬해 `expired > 0`과 `seconds_remaining < 0`의 1초 괴리를 없앴다.

  **조회 시점 갱신.** `src/magnus.c`의 스캔 본문을 `magnus_tls_validity_refresh(steady_now, periodic_sweep)`로 분리해 (1) `main()`의 1Hz 스윕(`magnus_tls_validity_scan()`, `periodic_sweep = true`)은 유휴 워커 감시·`checks_total` 증가·3600초 반복 억제 집계를 그대로 유지하고, (2) `magnus_format_metrics()`는 `/metrics` 응답 생성 시점(`periodic_sweep = false`, HTTP/1.1·HTTP/2·HTTP/3·관리 소켓 공통)에 제시 체인과 명시적 업스트림 CA 번들을 즉시 재판정해 `expired`·`expiring`·`seconds_remaining`과 전이 경고를 조회 시점 기준으로 갱신한다(단, 스크레이프 반복이 `checks_total`이나 `warnings_suppressed_total`을 부풀리지 않도록 주기 스윕에서만 집계한다). 일반 클라이언트 요청 경로에는 여전히 시계 조회나 OpenSSL 호출이 없고 `src/magnus.c`의 `time(NULL)` 0건 불변식도 그대로 유지된다. 단위 수준은 `tests/test-tls-pem.c` M절(M1~M8), 바이너리 수준은 `tests/test-rt172.py`와 `Makefile` 정적 가드가 고정한다.

- **자격 증명 헤더 OWS 정규화 (cycle0631 RT-108)**: RFC 9110 §5.5("필드 값은 앞뒤 공백을 포함하지 않는다")를 `magnus_proxy_field()`가 업스트림으로 다시 내보내는 모든 값에 적용한다. 전환 전 세 프로토콜은 OWS가 덧붙은 자격 증명의 의미에 합의하지 않았고, HTTP/1.1만 백엔드에 도달하는 방향으로 어긋나 있었다(바이트 단위 업스트림 실측): **HTTP/3**는 `nghttp3`가 필드를 통째로 버려 업스트림이 `authorization` 헤더를 아예 보지 못하고(200, 헤더 부재), **HTTP/2**는 `nghttp2`가 요청을 거부(400)하거나 마찬가지로 필드를 버려 결코 덧붙은 채 전달하지 않으며(RT-102가 버전 매트릭스를 고정), **HTTP/1.1**은 `magnus_http_parse()`가 **선행 OWS만** 제거했으므로 업스트림이 `Authorization: Bearer sample `를 후행 SP/HTAB가 붙은 채로 받았다 — 전달하는 유일한 프로토콜이, 같은 자격 증명의 정규 형태와 바이트가 다른 값을 전달한 것이다. 이는 게이트웨이와 그 뒤편이 두 요청이 같은 자격 증명인지에 대해 어긋날 수 있는 요청 정규화 분기다(원문 헤더를 정확히 비교하는 API 키 허용 목록, 자격 증명별 레이트 리밋이나 인증 캐시, 체인 상의 두 번째 프록시 중 한쪽만 제거하는 경우). 400이 아니라 **정규화**가 정답이다: HTTP/2·HTTP/3와 달리 HTTP/1.1에서 앞뒤 OWS는 값의 일부가 아니므로 덧붙은 자격 증명은 이해해야 할 적법한 요청이지 거부할 요청이 아니다. 세 프로토콜이 모두 이 함수를 통과하므로(`magnus_http_parse()`, `magnus.c`의 `magnus_h2_header_callback()`, `magnus_quic.c`의 `magnus_quic_http_header()`) 한 번의 트림이 전부를 덮는다 — 자격 증명 계약에 대한 "한 곳에서, 모든 프로토콜" 규칙 그대로다. `magnus_http_parse()` 자체에서 하지 **않는** 이유는 그러면 `Content-Length: 5 `까지 완화되기 때문이다. 이 제품은 그것을 스머글링 표면 판단으로 400 거부하며, RFC 9110이 용인하는 부분은 그 거부 중 후행 OWS뿐이다. 내부 공백은 건드리지 않고(`Bearer  sample`은 두 칸 그대로), OWS만 있는 값은 트림 후 길이 0이 되어 `magnus_http_has_credential()`이 이미 fail-closed로 처리하는 빈 값 상태가 되므로 `authorization: "   "`는 여전히 H1 400이다. `Proxy-Authorization`은 홉-바이-홉이라 덧붙든 아니든 업스트림으로 전달되지 않는다. 고정은 `tests/test-pentest.sh` RT-108.

- **라우트 조건 후행 OWS 정규화 (cycle1031 RT-109)**: RT-108은 magnus가 업스트림으로 **다시 내보내는** 값을 트림했다. magnus가 그 값으로 **판정하는** 쪽 — `request->headers[]`의 필드별 사본과 결합 `Cookie`/XFF/`Forwarded` 버퍼 — 은 후행 OWS를 그대로 들고 있었고, 라우트 매처는 그것을 정확히 비교한다. `src/magnus_route.h`가 "의미 있는 형태"로 직접 지목하는 규칙에서 실측: `route = header:x-admin=1; action=deny`에 대해 `X-Admin: 1`은 403, `X-Admin: 1 `과 `X-Admin: 1<HTAB>`는 **200**. `route = cookie:role=admin; action=deny`도 `Cookie: role=admin `에서 200이었다. 게이트웨이 뒤편에게 덧붙은 요청은 **같은 요청**이다(OWS는 값의 일부가 아니므로 업스트림도 애플리케이션 프레임워크도 `1`로 읽는다) — 즉 운영자의 deny 규칙이 공백 한 칸으로 회피됐다. RT-108이 서술한 바로 그 정규화 분기가, 전달하는 쪽이 아니라 **거부하는 쪽**에 있었던 것이다. 수정은 두 곳이다. (1) `magnus_http_parse()`가 선행 OWS와 **대칭으로** 후행 OWS를 떼어내고 그 값만 `headers[]`와 `magnus_http_collect_field()`에 넘긴다 — `Content-Length`/`Connection`/`Transfer-Encoding` 세 필드는 의도적으로 제외한다(`Content-Length: 5 `는 스머글링 표면 판단으로 계속 400, RT-108의 같은 결정). `Host`는 이미 `magnus_http_set_authority()`를 위해 자기 꼬리를 떼고 있었고 이제 이 하나를 공유한다. (2) `magnus_route_find_pair()`가 쿠키 쌍의 이름·값 양끝 SP/HTAB를 트림한다 — RFC 6265 §4.2.1의 `;` 주변 OWS는 모든 실제 파서가 용인하므로 `role=admin ; x=1`과 `role=admin; x=1`은 애플리케이션에게 같은 쿠키 항아리이며, 이 **값 내부** 형태는 필드 양끝 패딩이 malformed인 **HTTP/2·HTTP/3에서 유일하게 도달 가능한** 회피 표기이기도 하다. 이로써 이 함수는 언제나 쿠키 값 주변 OWS를 트림해 온 `magnus_http_extract_cookie()`와 일치하게 되어, affinity 쿠키와 `cookie:` 조건이 같은 항아리를 다르게 읽는 일이 없어진다. 쿼리 문자열은 **트림하지 않는다**(`trim_ows == false`): 쿼리 값의 공백은 RFC가 허용한 구문적 패딩이 아니라 애플리케이션 정의 데이터이고, `role=admin%20`과 `role=admin`을 하나로 접으면 `action=allow` 조건이 애플리케이션은 다르게 읽는 값에 발동하는 **반대 방향의 회피**가 된다. 고정은 `tests/test-pentest.sh` RT-109 C절(H1 13종 deny + 6종 음성 대조, H2·H3 쿠키 내부 OWS, 쿼리·`Content-Length` 음성 대조).

- **응답 압축 협상 (RT-180)**. H1·H2·H3 모두 일반 헤더 저장 전에 모든 `Accept-Encoding` 필드를 하나의 목록으로 해석한다. q는 0부터 1까지 소수점 이하 세 자리까지 허용하며 생략 시 1이다. 같은 코딩의 양수 중 최댓값을 쓰되 한 번이라도 0이나 잘못된 가중치가 나오면 해당 코딩을 제외한다. `x-gzip`은 `gzip`과 같은 항목이다. `*`는 명시되지 않은 압축 코딩에만 적용한다. 가중치가 높은 순서로 선택하고 동점이면 zstd, br, gzip 순이다. 명시한 identity 가중치가 더 높으면 압축하지 않는다. 압축할 수 없으면 기존처럼 406 없이 원문을 전송한다.
- **프록시와 캐시**. 업스트림의 `Cache-Control: no-transform`은 일괄·스트리밍 압축과 캐시 재압축을 모두 차단한다. 304에서 새로 금지한 경우에도 다음 본문 교체까지 금지를 유지한다. 캐시에는 원문을 저장하고 히트마다 요청별로 협상한다. 기존 턴별 압축 예산과 크기 제한을 적용한다.

- **프록시 응답 경계 (RT-131)** H1·H2·H3의 일반 프록시는 업스트림에 HTTP/1.1 요청을 보낸다. 단일 `Transfer-Encoding: chunked` 응답은 청크 단위로 디코딩한다. 길이와 전송 코딩이 모두 없으면 업스트림 EOF에서 끝난다. 두 경우 모두 업스트림 연결 재사용과 캐시 적재, 추가 압축을 생략한다. CL과 TE를 함께 선언하거나 지원하지 않는 코딩을 사용하면 502로 거부한다.
  H1.1에는 청크를 다시 만들어 보내고 H2·H3에는 DATA로 보낸다. H1.0은 연결 종료로 경계를 표시하고 트레일러를 생략한다. 마지막 청크와 트레일러가 끝나기 전에 EOF가 오면 진행 중인 응답을 중단한다. HEAD·204·304에는 본문을 보내지 않는다.

- **응답 트레일러 전파 (cycle0031 RT-146)**: 2.77.0까지 업스트림 chunked 응답의 트레일러 섹션에서 **숫자형 `grpc-status` 하나만** 전달되고 나머지는 전부 버려졌다 — `grpc-message`(gRPC 오류의 *이유* 절반)도, 서비스가 `set_trailing_metadata()`로 붙이는 사용자 정의 후행 메타데이터도 파싱된 뒤 폐기됐으며, H1 클라이언트 레그(`0\r\ngrpc-status: 5\r\n\r\n`)와 H2 레그(필드 하나짜리 트레일러 HEADERS 프레임) 양쪽에서 동일하게 실측됐다. `magnus_chunks_t`가 `char grpc_status[11]` 하나만 들고 있었으므로 전달할 것 자체가 남지 않았다. 동시에 `Trailer: grpc-status` 헤더가 **모든** chunked 프록시 응답에 주입됐다 — 트레일러 섹션이 아예 없는 응답에도, 업스트림이 `Connection: grpc-status`로 바로 그 이름을 전달 불가로 만든 응답에도 붙어서, **보내지 않을 것이 확실한 트레일러를 예고**했다. HTTP/2 업스트림(`action=grpc`) 경로는 후행 메타데이터를 전달하기는 했으나 **거르지 않아서**, 업스트림이 후행 메타데이터에 넣은 `content-length: 999`가 클라이언트 트레일러 섹션에 그대로 배달됐다 — 헤더 블록과 캐시 판정이 **이미 끝난 뒤**에 도착하는 응답 분할 프리미티브다.
  이제 디프레이머가 트레일러 섹션 **전체**를 와이어 순서대로 포획하고(`magnus_chunks_t::trailers`, `MAGNUS_PROXY_TRAILERS_MAX`=8개, 필드당 이름 63·값 191바이트, 섹션 총량은 기존 8KiB `trailer_bytes` 천장이 계속 묶는다), **하나의 공유 규칙**으로 거른 뒤 세 프로토콜 모두에 중계한다. 거르는 기준은 `magnus_proxy_trailer_relayable()`이며 ① 홉-바이-홉 전체, ② **이 응답 자신의 `Connection:`이 지목한 이름**(RFC 9110 §7.6.1 — 헤더에 적용되는 조항이 트레일러에도 똑같이 적용된다. 값이 192바이트 보존 슬롯을 넘으면 보이지 않는 꼬리가 무엇을 지목했는지 알 수 없으므로 **모든 트레일러를 전달하지 않는** fail-closed), ③ RFC 9110 §6.5.1이 트레일러 섹션에 두는 것 자체를 금지하는 전부 — 프레이밍(`Content-Length`), 라우팅(`Host`), 요청 수정자(조건부 필드·`Range`·`Expect`·`Max-Forwards`), 인증(`Authorization`·`WWW-Authenticate`), 콘텐츠 메타데이터(`Content-Type`/`-Encoding`/`-Range`), 응답 제어 데이터(`Cache-Control`·`Expires`·`Date`·`Location`·`Retry-After`·`Vary`·`Warning`), 그리고 RFC 6265가 트레일러에서 무시하도록 요구하는 쿠키 필드(`Set-Cookie`·`Cookie`). 단정함이 목적이 아니다 — 트레일러의 `Content-Length`는 클라이언트 레그의 **다음** 파서를 겨눈 응답 분할이고, `Cache-Control`/`Vary`는 이미 내려진 판정을 겨눈 캐시 포이즈닝이며, `Set-Cookie`는 오리진이 요청한 적 없는 세션 고정이다. 이름은 포획 시점에 **소문자로 정규화**한다 — HTTP/1.1 필드 이름은 대소문자 무관(RFC 9110 §5.1)이지만 H2·H3 와이어는 소문자만 허용하므로(RFC 9113 §8.2.1), 한 번 정규화해 두는 것이 `Grpc-Status: 4`를 보내는 업스트림이 H2 클라이언트 레그를 RST시키지 않게 하는 지점이다. 상한을 넘는 필드 수와 길이는 **잘라서가 아니라 통째로** 버리고 `trailer_overflow`에 기록한다.
  `Trailer` 헤더(H1.1 chunked 레그 전용 — H2·H3는 트레일러를 네이티브로 나르므로 예고가 필요 없다)는 **업스트림 자신의 선언을 같은 규칙으로 거른 것**이며, 선언이 없으면 아예 보내지 않는다. 본문이 스트리밍되기 전 시점에 다가올 트레일러 섹션에 대해 존재하는 지식은 업스트림의 선언뿐이므로, 그것을 지어내는 게이트웨이는 **있는지 알 수 없는 트레일러를 단언**하는 것이다. 선언된 이름이 전부 금지/연결 전용이거나, 전달 상한(8)보다 많거나, 보존 슬롯에 들어가지 않으면 **목록을 잘라 내보내는 대신 필드를 통째로 생략**한다 — `Trailer`는 권고(RFC 9110 §6.6.2)이므로 생략은 클라이언트에게 아무 비용도 아니지만 틀린 목록은 거짓 단언이다. 선언 없이 보내진 트레일러 섹션은 그대로 중계된다(권위 있는 목록은 선언이 아니라 섹션 자신이다). 음성 대조는 전부 `tests/test-pentest.sh` RT-146과 `tests/test-proxy.c`에 고정돼 있다: 트레일러 없는 응답·선언 없는 섹션·Content-Length 응답·HTTP/1.0·정적 디스패치에는 `Trailer`가 **없고**, H1.1 ↔ `action=grpc`는 여전히 505다(HTTP/1.1은 gRPC가 정의 기반으로 삼는 트레일러를 나를 수 없다).

- **H2/gRPC 응답 트레일러 상한 확대 및 초과 시 명시적 스트림 오류 (RT-189)**: 2.89.0 베이스라인에서 `action=grpc` 경로(`src/magnus.c`의 `magnus_h2_grpc_client_on_header()`)는 커스텀 응답 트레일러를 `magnus_http_header_t grpc_response_trailers[8]`(이름 64B·값 192B 고정 버퍼)에 저장하고 `grpc-message`를 `char[256]`에 담아, (a) 값 길이 192바이트 이상을 191바이트로 무음 절단(`grpc-status-details-bin` 320B base64/protobuf 손상), (b) 커스텀 트레일러 8개 초과분 무음 드롭, (c) 이름 길이 63바이트 이상(`sizeof(name) - 1`) 무음 드롭, (d) `grpc-message` 256바이트 이상 무음 드롭을 일으켰으며, Trailers-Only 응답의 `grpc-status-details-bin`도 동일하게 191바이트로 절단됐다. 이제 `action=grpc` 응답 트레일러와 `grpc-message`는 스트림별 동적 할당으로 전환해 실사용 범위 상한(커스텀 트레일러 최대 64개 `MAGNUS_GRPC_RESPONSE_TRAILERS_MAX`, 이름 최대 256B `MAGNUS_GRPC_TRAILER_NAME_MAX`, 값 최대 16 KiB `MAGNUS_GRPC_TRAILER_VALUE_MAX`, 총합 32 KiB `MAGNUS_GRPC_TRAILER_TOTAL_BYTES_MAX`)까지 무손실 전달하며, Trailers-Only 응답의 중계 가능 메타데이터도 같은 경로로 무손실 전달한다(기존 RT-146 금지/홉-바이-홉 트레일러 필터링은 유지). 어느 상한이라도 초과하거나 메모리 할당·`nghttp2_submit_trailer()`가 실패하면 잘린 트레일러를 내보내지 않고 즉시 `grpc_trailer_overflow`를 래치해 업스트림 스트림에는 `NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE`, 클라이언트 스트림에는 `RST_STREAM(NGHTTP2_INTERNAL_ERROR)`으로 명시적 스트림 오류를 반환한다(같은 연결의 형제 스트림과 풀링된 업스트림 연결은 유지). 회귀 고정은 `tests/test-rt189.mjs`.

- **프록시 요청 헤더 전달 (cycle2031 RT-128)**: 2.69.0까지 `magnus_proxy_field()`는 **허용목록**이었다. 바이트 정확 업스트림으로 H1·H2·H3 모두 동일하게 실측한 결과 업스트림에 도달하는 요청 헤더는 `Authorization`·`Cookie`·`Content-Type` 셋뿐이었고(`Host`는 각 프로토콜의 업스트림 요청 빌더가 요청의 유효 authority로 **다시 쓴다**), `Accept`·`Accept-Language`·`Accept-Charset`·`Range`·`If-None-Match`·`If-Modified-Since`·`If-Match`·`If-Unmodified-Since`·`If-Range`·`User-Agent`·`Referer`·`Origin`·`Cache-Control`·`Pragma`와 모든 애플리케이션 정의 필드는 **조용히 버려졌다**. 즉 프록시를 경유하는 순간 콘텐츠 협상·부분 응답·조건부 요청이 전부 무력화됐고(`Range: bytes=0-4`는 오리진에 평범한 GET으로 도착해 클라이언트는 200과 전체 본문을 받았다), 게이트웨이 뒤편의 어떤 애플리케이션도 자기 클라이언트를 볼 수 없었다. 보안 결함이 아니라 **기능의 전면 상실**이며, 그래서 블랙박스 레인이 찾아냈다.
  기본값을 **전달**로 뒤집되 네 부류를 규격대로 예외 처리한다. **(1) 홉-바이-홉(RFC 9110 §7.6.1)**: 업스트림 구간은 자체 HTTP/1.1 커넥션이므로 *클라이언트의* 커넥션을 기술하는 필드는 의미가 없고 일부는 프레이밍 위험이다 — `Connection`·`Keep-Alive`·`Proxy-Connection`·`Proxy-Authenticate`·`Proxy-Authorization`·`TE`·`Trailer`·`Transfer-Encoding`·`Upgrade`. 같은 조항의 나머지 절반, 즉 요청 자신의 `Connection`이 **지목한** 필드 이름들은 필드 하나씩 볼 때 판정할 수 없으므로(`Connection: x-thing`이 `X-Thing: 1` 뒤에 올 수 있다) 필드 섹션이 끝난 뒤 `magnus_http_proxy_finalize()`가 조립된 블록에서 제거한다 — H1은 `magnus_http_parse()`, H2는 `magnus_h2_dispatch()`, H3는 `magnus_quic_http_dispatch()`의 세 호출 지점. 191바이트 보존 슬롯을 넘는 `Connection` 값은 **보이지 않는 꼬리가 제거 대상 필드를 지목할 수 있으므로** fail-closed로 400이다. **(2) 게이트웨이 자신이 세팅하는 필드**: `Host`(유효 authority), `Content-Length`(실제 릴레이하는 본문에서 재계산), `X-Magnus-Request-Id`(클라이언트가 위조한 값이 게이트웨이의 상관 ID처럼 업스트림에 도달해서는 안 된다), `Expect`(요청 본문을 이미 수신했고 중간 응답을 중계하지 않는다). **`Accept-Encoding`도 이 부류이며 이것이 "기본 전달"의 유일한 의도적 축소다** — magnus는 콘텐츠 코딩 협상을 **스스로 종결한다**(`magnus_negotiate_encoding()`이 클라이언트의 `Accept-Encoding`을 읽고 `src/magnus_compression.c`가 **응답**을 압축한다). 전달하면 업스트림이 이미 인코딩된 본문을 돌려줄 수 있는데, 이 리버스 프록시 캐시의 키는 `(host, target)` 1차 키 **뿐이고**(`magnus_cache_normalize_key()`, 2차 키 없음) 그러면 인코딩을 언급하지 않는 키 아래 인코딩 의존 본문이 저장돼 아무것도 협상하지 않은 클라이언트에게 재생된다. cycle1831 RT-125(F4)가 응답 쪽에서 닫은 바로 그 결합이며(`magnus_cache_vary_ok()`는 `Vary`를 선언한 응답을 일절 저장하지 않는다), RT-125 주석이 "프록시가 업스트림 인코딩을 협상하기 시작하는 날 퇴화 축이 조용히 퇴화를 그친다"고 지목한 **요청 쪽**이 바로 여기다. `Accept-Encoding`을 게이트웨이에 남겨 두는 것은 저장되는 본문이 업스트림의 선의가 아니라 **구성상** identity 코딩임을 보장한다. **(3) 클라이언트가 위조 가능한 전달 체인**: `Forwarded`·`Via`·`X-Forwarded-For`·`X-Forwarded-Host`·`X-Forwarded-Port`·`X-Forwarded-Proto`·`X-Real-IP`. magnus는 이미 신뢰 프록시가 아닌 피어로부터 이들을 **믿지 않으며**(`src/magnus_realip.c`) 자신의 것을 내보내지도 않는다. 클라이언트가 작성한 체인을 릴레이하면 인그레스가 거부한 바로 그 위조 클라이언트 주소·스킴·authority를 백엔드에 건네는 셈이고, `tests/test-pentest.sh`의 캐시 포이즈닝 군(`X-Forwarded-Host` 격리)이 이들이 업스트림에 닿지 않는 데 의존한다. 53라운드의 불신 판단은 그대로 유지한다 — RT-128은 **전달하는 범위**를 넓히지 전 **믿는 범위**를 넓히지 않는다. **(4) 자기 분기를 가진 세 필드**(`Authorization` 트림·단일 출현·제어 바이트 거부·캐시 우회, `Cookie` 모든 출현을 `"; "`로 결합, `Content-Type` 단일 출현)는 기존 동작 그대로다.
  **선택한 의미론**: 필드 이름은 **소문자**로 내보낸다 — H2·H3는 이미 소문자로 도착하고(RFC 9113 §8.2.1 / RFC 9114 §4.2) HTTP/1.1은 클라이언트가 쓴 대소문자로 도착하며, 이 게이트웨이가 기존에 릴레이하던 필드들은 모두 클라이언트와 무관한 고정 표기를 쓴다. 소문자화는 같은 논리적 요청에 대해 H1·H2·H3의 업스트림 요청을 **바이트 동일**하게 만드는 유일한 선택이고, 백엔드에 도달하는 모든 것에 대한 이 코드베이스의 "한 곳에서, 모든 프로토콜" 규칙 그대로다. **중복 필드는 와이어 순서대로 별도 출현으로 릴레이하며 결합하지 않는다**(RFC 9110 §5.3은 수신자의 결합을 허용하지만, 결합 여부는 업스트림의 결정이지 게이트웨이의 결정이 아니다). 토큰이 아닌 필드 이름과 HTAB 외 CTL·DEL을 담은 값은 fail-closed(`proxy_invalid` → 모든 프로토콜에서 400)이며 obs-text(≥ 0x80)는 `magnus_http_parse()`가 와이어에서 받아들이는 것과 정확히 일치하게 허용한다 — 파서가 통과시킨 요청이 여기서만 거부되는 일은 없다. **개수·크기 상한**: 필드 개수는 `MAGNUS_HTTP_MAX_HEADERS`(48, 초과 시 431)가, 전달 블록은 `proxy_fields`(4 KiB, `Cookie`는 별도 2 KiB `proxy_cookie`)가 이미 경계 짓고, 들어가지 않는 블록은 **절단 릴레이가 아니라** `proxy_invalid` → 400으로 fail-closed한다. 4 KiB + 2 KiB + 요청 라인과 게이트웨이 필드는 세 프로토콜이 쓰는 8 KiB `proxy_request` 버퍼 안에 머물므로 여기에 들어가는 요청은 거기에도 반드시 들어간다.
  **캐시 상호작용**: `Range`와 다섯 조건부 필드는 전달하되, 이를 담은 요청은 리버스 프록시 캐시를 **양방향으로 우회한다**(`magnus_http_proxy_cache_bypass()` — H1·H2·H3가 각자 적어 두던 게이트를 한 정의로 합쳤다). 206·304는 애초에 저장 대상이 아니지만(200만 저장), 클라이언트 자신의 `If-None-Match`는 **이 프록시가 만료된 항목을 재검증할 때 스스로 주입하는 조건부 헤더와 같은 헤더를 공유**하므로 하나의 304 응답을 재검증 경로가 "내 저장 항목이 아직 유효하다"로 읽게 된다 — 서로 다른 두 질문이다. 고정은 `tests/test-pentest.sh` RT-128(A 전달 15종 × H1·H2·H3 바이트 정확, B 홉-바이-홉 8종 + 양성 대조, C 게이트웨이 소유 5종 + 위조 요청 ID, D 전달 체인 7종, E `Connection` 지목 제거 + 지목 없을 때 전달하는 음성 대조, F 중복 와이어 순서·소문자 표기·프로토콜 간 블록 동일성, G 블록 초과 400 및 과장 `Connection` 400 + 예산 내 양성 대조, H `Range`/조건부 우회가 평범한 GET의 miss→HIT 항목을 소비하지도 밀어내지도 않음 + `Accept-Encoding`은 우회하지 않고 업스트림에도 닿지 않음).

- **WebSocket 업그레이드 헤더 전달과 CGI 계열 `HTTP_*` 메타변수 (cycle0431 RT-135)**: RT-128이 일반 프록시 경로에서 끝낸 질문 — "게이트웨이 뒤편 애플리케이션이 자기 클라이언트를 볼 수 있는가" — 를 **업그레이드 경로(F3)와 FastCGI·SCGI·uWSGI 경로(F7)** 로 확장한다. 2.72.0 실측(캡처 백엔드 대상 바이트 정확): **(F3)** WebSocket 업그레이드는 `Host: magnus-upstream` 고정과 7개 고정 필드만 내보냈고 `parsed->proxy_fields`를 **한 번도 읽지 않았다** — 같은 리스너를 통과한 평범한 `GET /proxy/...`에는 그대로 도착한 `Origin`·`Cookie`·`Authorization`·`User-Agent`·`Accept-Language`·커스텀 필드가 업그레이드에서는 전부 사라졌다. `Origin`은 RFC 6455 §10.2 교차 출처 방어의 전부이므로, 드롭은 업그레이드된 모든 연결을 백엔드에 same-origin으로 보이게 했다. **(F7)** FastCGI PARAMS(및 SCGI 헤더 블록·uWSGI vars)에는 `HTTP_*` 메타변수가 **하나도 없었고**, FastCGI는 `PATH_INFO`를 분리하지 않아 `/app/index.php/extra/path`가 존재하지 않는 파일 `SCRIPT_FILENAME=<root>/app/index.php/extra/path`로 도착했다.
  **(F3) 수정**: 업그레이드 빌더는 다른 모든 프록시 요청과 **같은 블록**(`proxy_fields` + `proxy_cookie`)을 릴레이하고 `Host`는 요청의 유효 authority를 보존한다(Host 없는 HTTP/1.0 형태 요청에만 `magnus-upstream` 폴백 — 절대 `localhost`가 아니다, `tests/test-pentest.sh`의 캐시 포이즈닝 군 참조). RT-128의 네 예외 부류가 그대로 상속되므로 홉-바이-홉·게이트웨이 소유·위조 가능 전달 체인은 업그레이드에도 도달하지 않는다. `Sec-WebSocket-Protocol`/`-Extensions`는 전용 `snprintf`를 버리고 평범한 릴레이 필드로 올라타 191바이트 보존 슬롯이 아니라 **전체 값**이 전달된다(해석은 여전히 하지 않는다 — 업그레이드 후 연결은 원시 바이트 파이프다). 반대로 `Sec-WebSocket-Key`/`-Version`은 이 경로에서만 **게이트웨이 소유**이므로(검증된 24문자 키와 정규 `13`을 빌더가 직접 쓴다) `magnus_http_proxy_drop_upgrade_fields()`가 릴레이 블록에서 제거해 중복 송신을 막는다. 191바이트를 넘는 `Connection` 값에 대해서는 `magnus_http_proxy_finalize()`의 기존 fail-closed가 이제 업그레이드에도 적용된다 — 릴레이 필드 없이 게이트웨이 소유 핸드셰이크 필드만 도달한다.
  **(F7) 수정**: `magnus_http_cgi_http_meta()`가 **같은 `proxy_fields` 블록**을 RFC 3875 §4.1.18 `HTTP_*` 메타변수로 번역하며, 세 프로토콜의 빌더는 각자의 name-value 인코더만 sink로 넘긴다. 정책은 RT-128에서 **상속**하고 다시 판정하지 않는다. 다만 CGI 쪽 규격 차이 세 가지를 명시한다: **(a) `CONTENT_TYPE`·`CONTENT_LENGTH`는 접두사 없이**(RFC 3875 §4.1.2/§4.1.3) 각 빌더가 이미 정한 값으로 내보내고 `HTTP_` 접두사판을 **중복 생성하지 않는다**. **(b) 중복 필드는 결합한다** — `HTTP_*`는 이름당 메타변수 하나이므로 와이어 순서대로 RFC 9110 §5.3의 `", "`로 합치며(`Cookie`만 RFC 6265 §5.4의 `"; "`, `proxy_cookie`가 이미 그 형태다), 이는 중복을 별도 필드로 릴레이하는 프록시 블록과 다른 **유일한** 지점이다. **(c) `Authorization`은 전달한다**(`HTTP_AUTHORIZATION`) — Apache `CGIPassAuth`와 nginx는 기본적으로 withhold하지만 그 근거는 "서버가 소비한 자격증명을 로컬 스크립트에 넘기지 않는다"이고, Magnus는 자격증명을 소비하지 않으며(출하 빌드에 `MAGNUS_PHASE_AUTH` 훅 없음) 일반 프록시 경로에서는 이미 그대로 릴레이한다. 라우트 종류에 따라 자격증명을 보였다 감췄다 하는 쪽이 이 코드베이스의 "한 곳에서, 모든 프로토콜" 규칙을 깬다. 추가로 **`[A-Za-z0-9-]` 외 tchar를 담은 필드 이름은 이 집합에서 제외한다**: `_`는 CGI의 대시-언더스코어 접기가 주입이 되는 지점으로(`X_Custom_Trace`가 정당한 `X-Custom-Trace`와 동일한 `HTTP_X_CUSTOM_TRACE`로 접힌다) nginx `underscores_in_headers off` 기본값과 같은 판단이며, 프록시 경로는 HTTP 자체의 이름공간이 둘을 구분하므로 계속 그대로 릴레이한다. 그리고 `proxy_invalid` 래치가 이 세 경로에서도 **처음으로 의미를 갖는다** — 필드 조립이 중간에 멈춘 요청의 `proxy_fields`는 요청의 필드가 아니라 그 **접두사**이므로, 업스트림 연결 전에 400으로 fail-closed한다(프록시 분기의 M-6(1) 통일과 동일한 상태 코드; H2·H3는 CGI 계열 라우트를 505로 답하므로 해당 없음).
  **`PATH_INFO` 분리 결정**: **FastCGI만 분리한다.** 규칙은 "세그먼트 경계에서 끝나며 `fastcgi_root` 아래 **실재하는 정규 파일**을 가리키는 가장 긴 선행 접두사가 스크립트, 나머지가 `PATH_INFO`"이고, 가장 긴 쪽부터 `stat(2)`로 탐침하므로 압도적 다수인 "경로 전체가 스크립트" 경우는 `stat` 한 번으로 끝난다(Apache `AcceptPathInfo`의 해석 방식; nginx는 명시적 `fastcgi_split_path_info` 정규식을 요구하는데 이 코드베이스에는 그런 설정이 없다). **어떤 접두사도 정규 파일이 아니면 분리를 포기하고 RT-135 이전 형태**(`SCRIPT_NAME` = 경로 전체, `PATH_INFO` = 빈 문자열)를 유지한다 — 게이트웨이가 파일시스템을 볼 수 없는 원격 php-fpm 배포를 추측으로 깨뜨리지 않기 위한 의도적 폴백이다. `PATH_INFO`는 분리 여부와 무관하게 **항상 내보낸다**(RFC 3875 §4.1.5는 빈 값을 허용하며, 변수 존재 여부로 판단하는 응답기에게 "서버가 제공하지 않음"과 "이 요청에는 없음"은 다른 답이다). `PATH_TRANSLATED`(§4.1.16)는 **내보내지 않는다** — nginx도 설정하지 않고, 블록 안의 두 번째 루트 상대 파일시스템 경로는 응답기가 해석·개방할 수 있는 두 번째 표면이며 PHP SAPI는 역사적으로 이를 `SCRIPT_FILENAME` 대체로 사용해 왔다. **SCGI·uWSGI는 경로 변수 규약을 바꾸지 않는다**: SCGI는 "`DOCUMENT_ROOT` + `SCRIPT_NAME`을 애플리케이션 서버가 합친다"는 규약이고 파일 매핑을 하지 않을 수도 있어 파일시스템 탐침이 추측이 되며, uWSGI는 이미 관례적 WSGI 분할(`SCRIPT_NAME` 빈 값, `PATH_INFO` = 매칭된 경로 전체)을 따른다. 둘의 RT-135 범위는 `HTTP_*` 집합**만**이다.
  **범위 판단 근거(SCGI/uWSGI 포함)**: 세 경로의 빌더는 같은 코드 형태로 같은 CGI 메타변수 집합을 조립하고, 실측에서 **셋 모두** `HTTP_*`가 전무했다 — 같은 결함이다. SCGI 규격("그 외 CGI 1.1 헤더 … 표준 CGI 환경 변수")과 PEP 3333 §4("클라이언트가 보낸 HTTP 요청 헤더에 대응하는 `HTTP_` 변수")는 각각 이 집합을 응답기가 당연히 받는 것으로 규정하므로, 하나만 고치면 라우트 종류에 따라 애플리케이션이 쿠키·자격증명·커스텀 헤더를 보기도 하고 못 보기도 하게 된다. 고정은 `tests/test-pentest.sh` RT-135(A 업그레이드 Host 보존·전달 6종·차단 9종·게이트웨이 상관 ID·핸드셰이크 필드 1회·일반 프록시 경로와의 정책 동일성 교차 검증·`Connection` 지목 제거·`Connection` 절단 fail-closed, B FastCGI `HTTP_*` 집합·중복 결합·접두사 없는 `CONTENT_*`·전달 체인 음성 대조·언더스코어 충돌 음성 대조·`PATH_INFO` 분리·분리 불가 시 이전 형태 음성 대조·SCGI/uWSGI 동일성·`proxy_invalid` 400 음성 대조)와 `tests/test-http.c`의 단위 절반이다.
  **긴 헤더명 경계 보강 (RT-196)**: RT-135 초기 구현은 `magnus_http_cgi_http_meta()` 내부 이름 버퍼를 `headers[].name` 슬롯(64B)에 맞춘 `meta_name[72]`로 두고 `magnus_http_cgi_meta_name() == 0`을 모두 `continue`로 건너뛰어, `proxy_fields`(4 KiB)에는 정상 적재되는 **67바이트 이상** HTTP 헤더명(`HTTP_*` 72바이트 이상)을 오류 없이 무음 드롭했다. `meta_name`을 `sizeof(request->proxy_fields) + 6`으로 확장하고(컴파일 타임 `_Static_assert` 고정) 용량 초과는 정책 제외(`Proxy`/`Content-Type`/`Content-Length`/비 `[A-Za-z0-9-]`)와 분리해 `false`로 fail-closed하도록 고쳐, FastCGI §3.4의 1바이트→4바이트 `nameLength` 경계(HTTP 헤더명 122→123B, `HTTP_*` 127→128B)를 포함한 긴 `[A-Za-z0-9-]+` 헤더명이 FastCGI·SCGI·uWSGI에서 `proxy_fields` 상한(초과 시 입구 `431`)까지 무음 손실 없이 전달된다(`tests/test-rt196.py`, `tests/test-http.c`, `tests/test-fastcgi.c`).

- **ACL 경로 정규화 대 오리진 정규화 (cycle1831 RT-124)**: RT-108·RT-109가 헤더 값에서 끝낸 질문 — "magnus가 판정하는 대상과 게이트웨이 뒤편이 읽는 대상이 같은가" — 의 **경로판**이다. 2.68.0 실측: `route = path_prefix=/admin; action=deny`를 `cache=on` 프록시 라우트 앞에 둔 구성에서 `/ADMIN`·`/Admin`·`/aDmIn`(F1)과 `/\admin`·`/%5cadmin`·`/x/..\admin`(F2)이 각각 403이 아니라 **업스트림 200**을 받았다(H1·cleartext h2·TLS/h2·H3 동일, 업스트림에는 미정규화 원문이 전달되고 응답은 캐시에 적재). 대소문자 비구분 오리진(IIS, 대소문자를 접는 파일시스템, 소문자화하는 프레임워크 라우터)과 백슬래시를 구분자로 읽는 오리진(Windows/IIS, 서블릿 컨테이너)은 두 가족 모두를 **보호 대상 /admin 그 자체로** 되살린다.
  수정은 두 결함이 속한 **서로 다른 층**으로 나뉜다. **F2는 정규화다**: `magnus_http_normalize_target()`가 경로 구간에서 `\`를 `/`로 접는다(원시 바이트와 `%5C` 두 표기 모두, 쿼리 문자열은 제외 — 쿼리의 백슬래시는 구문이 아니라 애플리케이션 데이터다). `\`는 RFC 3986 경로 문법의 pchar가 아예 아니고, WHATWG URL 표준은 모든 special scheme에서 이를 접으며(그래서 브라우저는 애초에 접어서 보낸다), 그러니 경로를 지키는 정책도 그렇게 읽어야 한다 — `%2F`가 이미 짊어지고 있던 바로 그 판단이다. 한 곳에서 접으므로 세 프로토콜의 admission gate, 모든 매처, 캐시 키가 **하나의 읽기**를 상속한다. 같은 패치에서 `magnus_http_path_traversal_safe()`도 경로 안의 `\`를 거부한다: 이 함수의 호출자(정적 파일 서빙, FastCGI/SCGI/uwsgi의 `SCRIPT_FILENAME` 합성)는 `/`만으로 경로를 쪼개므로, 이 한 줄이 없으면 매처는 `/Assets\logo.txt`를 `/Assets/logo.txt`로, 파일 오프너는 `Assets\logo.txt`라는 **단일 컴포넌트**로 읽는 층간 불일치가 남는다. 이 함수가 원래 선언한 계약("이해하려면 정규화가 필요한 요청은 파일시스템 경로 합성이 받아들여서는 안 되는 요청이다")을 퍼센트 이스케이프뿐 아니라 **구분자에 대해서도** 참으로 유지하는 것이다.
  **F1은 정책 의미론이고, 의도적으로 비대칭이다**: `path_prefix`는 `action=proxy`/`static`/`grpc`/`fastcgi`/`scgi`/`uwsgi`에서 **바이트 정확·대소문자 구분** 비교를 그대로 유지하고(경로는 RFC 3986에서도 모든 POSIX 오리진에서도 대소문자를 구분하며, `/Assets`와 `/assets`를 서로 다른 업스트림으로 보내는 것은 운영자가 표현할 자격이 있는 실제 구분이다), `action=deny`에서만 ASCII 대소문자를 접는다(`magnus_route_path_prefix_equal_ci()`, locale 비의존, `'A'..'Z'`만, 0x80 이상 바이트는 정확 비교 — 그래야 멀티바이트 시퀀스가 절반만 접혀 다른 경로가 되는 일이 없다). 근거는 **두 방향의 오류가 대칭이 아니라는 것**이다: deny를 접으면 규칙이 **더 많은** 표기를 덮을 수밖에 없고(`path_prefix=/Admin; action=deny`가 `/admin`도 거부하게 된다) 이는 fail-closed인 반면, 접지 않으면 가드가 **Shift 키 하나로** 우회된다. 라우트 **우선순위**는 전혀 바뀌지 않는다 — 테이블은 여전히 파일 순서 first-match-wins이므로, 같은 요청에 매칭되는 라우트 뒤에 놓인 deny 규칙은 전과 똑같이 도달 불가다. 접기는 deny 규칙이 **무엇을 의미하는지**를 정할 뿐 **언제 참조되는지**는 건드리지 않는다. `query:` 조건은 deny 라우트에서도 대소문자를 구분한다(쿼리 값은 프로토콜 토큰이 아니라 불투명한 애플리케이션 데이터 — RT-109가 OWS에 대해 내린 것과 같은 결정).
  고정은 `tests/test-pentest.sh` RT-124(A절: 네 채널 × F1/F2/F1×F2 17종 403 + 업스트림 기록 0건, 음성 대조 5종 200 + 업스트림 원문 그대로, 네 채널 표기별 상태 일치 / B절: `cache=on`에서 도려낸 deny는 캐시에서 제공되지도 적재되지도 않으며 같은 라우트의 형제 경로는 여전히 miss→HIT / C절: `/Assets`·`/assets`의 두 정적 루트 분리 유지와 `/Assets\logo.txt`의 404), `tests/test-route.c`, `tests/test-http.c`.

- **캐시 키 대 오리진 fetch URI (cycle0431 RT-134)**: RT-124가 "매처가 판정하는 경로와 오리진이 읽는 경로가 같은가"를 닫았다면, 이것은 같은 질문의 **캐시판**이다. 2.72.0 실측(요청행 타깃을 그대로 되돌려 주는 오리진 + `action=proxy; cache=on`): 캐시 키는 `magnus_cache_normalize_key()` → `magnus_http_normalize_target()`로 **정규화한 경로**로 만들어지는데, 업스트림 요청행에는 `magnus_proxy_build_request()`(와 h2/h3 쌍둥이)가 **원시 요청타깃**을 그대로 싣는다. 그래서 `/evil/../uniq`를 요청한 공격자가 받은 **`/evil/../uniq`에 대한 오리진 응답이 `/uniq`의 키 아래 저장**되고, 다음에 정규 URL `/uniq`를 요청한 클라이언트에게 `X-Cache: HIT`로 제공됐다 — H1·cleartext h2·TLS h2·H3 × 닷세그먼트·중복 슬래시·퍼센트 인코딩 **12건 중 12건 포이즈닝**, 오리진 fetch는 공격자 표기로 **단 1회**.
  **수정은 '키가 가리키는 URI를 fetch한 URI와 같게 만든다'를 논증이 아니라 구성으로 참이 되게 한다**: `magnus_http_target_is_canonical()`이 세 프로토콜의 캐시 경로를 모두 게이트하므로, **정규화가 바꿔야 하는 타깃은 캐시 우회**다 — 원문 그대로 오리진에 릴레이되고, 캐시에서 제공되지도 캐시에 적재되지도 않는다. 게이트가 통과하면 키의 target은 업스트림 요청행의 타깃과 **바이트 동일**이고, 남는 차이는 Host의 ASCII 대소문자뿐인데 이는 RFC 9110 §4.2.3이 대소문자 무관으로 규정하고 매처(`MAGNUS_ROUTE_MATCH_HOST`)도 이미 접는 축이다.
  **버린 두 선택지**: (1) **키를 원시 타깃 기준으로** — 키와 URI는 같아지지만 정규 키 자체를 포기하는 것이라 `/a`·`//a`·`/a/.`·`/%61`·`/a%2fb`가 하나의 오리진 리소스에 **무한한 슬롯**을 갖는다(리소스 정체성에 없는 바이트로 하는 캐시 버스팅 — cycle1831 RT-125 F3가 fragment 표기에 대해 닫은 바로 그 절반의 역방향), 게다가 캐시와 매처가 "경로란 무엇인가"에 대해 더 이상 합의하지 않게 된다. (2) **업스트림 전달 타깃을 정규화** — 모든 표기가 캐시 가능해지지만 정규형은 **퍼센트 디코딩된** 형태라 `magnus_http_literal_proxy_target()`의 재인코딩 테이블이 필요하고, 캐시 여부와 무관하게 **모든 프록시 라우트·세 프로토콜 전체**에서 오리진에게 묻는 리소스가 바뀐다(`/a%2fb` → `/a/b`는 RFC 3986 §3.3상 다른 리소스다). 캐시 결함의 대가를 "모든 오리진에게 묻는 것"을 바꿔서 치를 수는 없다.
  **쿼리 비정규화는 유지한다**: 쿼리는 업스트림 요청행에 바이트 단위로 그대로 실리므로 키에도 바이트 단위로 그대로 들어가야 키와 URI가 같아진다. 정렬·디코딩·빈 파라미터 제거 같은 정규화는 RT-134를 **쿼리 차원에서 그대로 재현**하는 일이고, 그 대가(`?a=1&b=2`와 `?b=2&a=1`이 두 슬롯)는 정확성이 아니라 적중률이며 RFC 9111 §4.1도 제시된 그대로의 target URI로 키를 잡는다.
  **남는 비용**: 캐시 가능한 리소스의 비정규 표기에서 적중률을 잃는다(공격자가 우회를 강제할 수는 있으나 우회는 평범한 miss일 뿐이고, 오리진 부하를 제한하는 것은 캐시가 아니라 IP별 rate limiter다). fail-closed 방향이다 — 게이트웨이는 **이름 붙일 수 없는 응답에 키를 붙이기를 거부**한다. 정규화 자체는 손대지 않았으므로 RT-124의 deny/라우팅 읽기도 RT-125의 키 형태(단일 패스 디코드, `%3F`용 0x1F 단위 구분자)도 그대로다 — 바뀐 것은 **어떤 요청이 캐시를 쓸 수 있는가**이지 키가 무엇인가가 아니다.
  고정은 `tests/test-pentest.sh` RT-134(A절: 네 채널 × 5종 표기 계열 — 닷세그먼트·중복 슬래시·퍼센트 인코딩·RT-124 백슬래시 폴드·후행 `/.` — 피해자는 자기 본문을 받고 오리진은 두 타깃을 원문 그대로 기록 / B절: 우회된 타깃은 적재되지도 않는다(동일 요청 2회 = fetch 2회, 본문 2종) / C절: 우회는 정규 엔트리를 소비하지도 밀어내지도 않는다 / D절: 음성 대조 — 정규 경로 miss→HIT, Host 대소문자 폴드, 쿼리 원문 전달(쿼리 안의 퍼센트 이스케이프 포함, 게이트는 경로만 읽는다), `/d/`와 `/d`의 분리 / E절: RT-124 deny 폴드 403·오리진 기록 0, RT-125 raw `#` 400, RT-128의 Range·조건부·Authorization·Cookie 우회 불변)과 `tests/test-core.sh`의 h1/h2·H3 캐시 키 군(정규 표기는 여전히 공유 슬롯, 비정규 표기는 오리진이 받은 원문을 본문으로 되돌려 주는 우회)이 담당한다.

- **캐시 재검증 지표 계상 시점과 RFC 5861 `stale-if-error` (RT-185)**: 2.88.0까지 `magnus_cache_lookup_normalized()`가 조회 즉시 `magnus_cache_hits_total`을 선행 증가시켰기 때문에 만료 항목 재검증 중 업스트림 502/503 오류가 발생해도 히트가 +1 오계상되었고, 304 재검증 성공 시에는 초기 조회와 304 응답 시 재조회 두 번 모두 계상되어 요청 1건당 히트가 +2 이중 계상되었다. 또한 `Cache-Control: stale-if-error=<delta-seconds>`가 파싱·적용되지 않고 검증자 없는 만료 항목이 1 Hz 스윕에서 즉시 제거되었다.
  - **지표 계상 분리**: `magnus_cache_lookup_normalized()`/`magnus_cache_lookup()`은 카운터와 LRU를 건드리지 않는 순수 조회로 바꾸고, 실제로 캐시 응답이 클라이언트에 제출되는 지점(`magnus_serve_cached_response()`·`magnus_h2_submit_cached_response()`·`magnus_quic_submit_cached_response()`의 성공 경로)에서만 `magnus_cache_record_hit()`으로 히트 +1 및 LRU 승격을 수행한다(H1/H2/H3 모두 `MAGNUS_PHASE_RESPONSE` 차단이나 할당 실패 시 미계상). 만료 항목은 업스트림 결과가 결정될 때까지 `cache_miss_pending`으로 보류해 `304`(`X-Cache: REVALIDATED`)나 `stale-if-error`(`X-Cache: STALE`)로 실제 서빙되면 히트 +1만, 업스트림 200 갱신·4xx·미적용 오류 응답으로 캐시를 쓰지 못하면 `magnus_cache_record_miss()`로 미스 +1만 기록한다.
  - **RFC 5861 §4 `stale-if-error` 정책**: `magnus_cache_compute_freshness()`가 `stale-if-error=<delta-seconds>`를 엄격한 delta-seconds 문법(선택적 따옴표, 중복 시 최솟값, 오버플로 포화, 비정상 값 fail-closed)으로 파싱해 신선도 만료 시각(`expires_at_ms`, 공유 캐시 기준 `s-maxage` 우선)에 더해 `stale_if_error_until_ms`를 계산한다. RFC 9111 §5.2.2.2/§5.2.2.4에 따라 `no-cache`·`must-revalidate`·`proxy-revalidate`가 존재하면 오류 시에도 stale 재사용을 금지(fail-closed)한다. `magnus_cache_expire_sweep()`은 검증자가 없더라도 유효한 `stale-if-error` 구간 내 항목은 보존하고 구간 만료 후 회수한다. H1·H2·H3 모두 재시도 소진 후 500/502/503/504 오류(업스트림 상태 코드 또는 연결/전송/타임아웃 실패)에서만 `X-Cache: STALE`과 실제 `Age`로 만료 본문을 서빙하며, 4xx(예: 404)·501이나 `MAGNUS_PHASE_RESPONSE` 차단에는 적용하지 않는다. 업스트림 5xx를 stale로 대체할 때는 미소비 본문 오염을 막기 위해 업스트림 소켓을 풀에 반납하지 않고 즉시 종료한다. `stale-while-revalidate`는 여전히 범위 밖(fail-closed)이다. 고정은 `tests/test-cache.c`와 `tests/test-rt185.py`(H1·h2c·H3)가 담당한다.

- **스윕 게이트 단조 시계 전환 (cycle1231)**: cycle0831/cycle1031이 의도적으로 남겨 두었던 마지막 벽시계 독자, 즉 `main()` 이벤트 루프의 1Hz 스윕 **게이트**를 `steady_now`(= `magnus_steady_seconds()`, `CLOCK_MONOTONIC` 초)로 옮겨 `src/magnus.c`의 `time(NULL)` 호출 수를 **0**으로 만든다. 게이트 자체는 만료 판정에 쓰이지 않으므로 스텝 안전성 버그는 아니었지만, 루프 안에 벽시계 값 `now`가 존재한다는 사실 자체가 모든 만료 스윕 호출의 바로 옆에 잘못된 시간선을 한 글자 거리에 놓아두는 구조였다(cycle1031이 실제로 고친 `magnus_quic_tick(..., now)` 회귀가 정확히 그 형태였다). 이제 루프에서 읽는 시계는 턴당 한 번의 `steady_now` 하나뿐이라 넘길 벽시계 값 자체가 없다. **동등성**: ① 주기 — `CLOCK_MONOTONIC`의 `tv_sec`은 스텝 없는 호스트에서 `CLOCK_REALTIME`과 똑같이 1초에 1씩 증가하므로 "정수 초가 바뀌었는가" 게이트는 동일한 1Hz로 발화한다(실측: 버퍼가 차거나 종료되기 전에는 주기적 스윕에서 flush하므로 요청 완료→로그 출현 지연이 곧 다음 스윕까지의 시간이다. 전환 전 n=10 max 1.016s/mean 1.014s, 전환 후 n=10 max 1.019s/mean 1.014s). ② 첫 턴 — `last_sweep` 초기값이 `MAGNUS_STEADY_NEVER`(`INT64_MIN`)이고 `CLOCK_MONOTONIC`의 `tv_sec`은 음수가 될 수 없으므로 첫 턴은 cycle1031의 `(time_t) -1` 센티널과 동일하게 항상 스윕 1회를 실행한다(갓 기동한 워커의 빈 상태에서는 모두 no-op). 회귀 방어는 `make test` 소스 가드(=`src/magnus.c`에 `time(NULL)` 0개, 게이트 선언 `magnus_steady_t last_sweep = MAGNUS_STEADY_NEVER;`와 비교식 `if (steady_now != last_sweep)` 고정, 타임아웃 필드 벽시계 대입 금지)가 맡는다.
- **`/metrics` rate-limit 면제 범위 정합 (cycle1231) 및 내장 엔드포인트 메서드 경계 (2.47.0, RT-77)**: `--admin-socket`이 설정되면 일반(TCP/QUIC) 리스너에서 `/metrics`는 **철회**되어 일반 라우팅으로 떨어진다(보통 404). 그런데 rate-limit 면제는 `/healthz`와 `/metrics`를 무조건 면제했으므로, 그 구성에서는 *아무 답도 주지 않는 경로*에 대해 클라이언트 IP당 무제한·무인증 요청 슬롯이 하나 열려 있는 셈이었다. 면제의 근거("운영자가 스로틀링 원인을 보려면 `/metrics`에 닿아야 한다")가 성립하지 않는 구성이므로, H1(`magnus_dispatch_request()`)·H2(`magnus_h2_dispatch()`)·H3(`magnus_quic_http_dispatch()`) 세 경로 모두 `is_metrics_path && !magnus_admin_enabled`로 조건을 통일했다. `/healthz`는 두 구성 모두에서 일반 리스너가 실제로 응답하므로 본문 없는 정상 GET/HEAD 프로브의 면제를 유지한다(외부 LB의 readiness 프로브는 트래픽을 흘려보내는 중에도 동작해야 한다). admin 유닉스 소켓 자체의 전면 면제(`connection->admin_only`, 0700 퍼미션으로 보호)는 그대로다. 또한 2.47.0(RT-77)부터 내장 `/healthz`와 활성 상태인 내장 `/metrics`(관리 소켓 또는 `--admin-socket` 미설정 일반 리스너)는 포괄 `action=proxy`/`grpc`/`fastcgi`/`scgi`/`uwsgi` 라우트가 일치하더라도 H1·H2·H3 모두에서 읽기 전용으로 고정되어 선행 거부 없이 내장 메서드 검사에 도달한 비-GET/HEAD 요청에 405를 반환한다(`--admin-socket`으로 일반 리스너에서 `/metrics`가 철회된 경우에는 일반 라우팅 적용). `tests/test-metrics-exemption.sh`가 admin 활성 + 버킷 소진 상태에서 세 프로토콜 모두 `GET /metrics` → 429, `GET /healthz` → 200을, 그리고 admin 미설정 구성에서는 `/metrics`가 여전히 면제(200 + 실제 카운터 본문)임을 고정한다.
- **h2c `Connection` 헤더 토큰 검사 (cycle1231)**: `magnus_h2c_upgrade_eligible()`의 `Connection` 검사가 `strcasestr(value, "upgrade")` 부분 문자열 탐색이어서 양방향으로 틀렸다. **거짓 양성** — `Connection: upgraded` / `not-upgrade` / `x-upgrade-hint` / `upgrade-insecure-requests`처럼 업그레이드를 요청하지 않은 값도 통과해 `101 Switching Protocols`로 응답하고 커넥션을 cleartext HTTP/2로 전환했다(클라이언트가 요청한 적 없는 프로토콜 상태로, 평문 리스너의 누구나 헤더 한 줄로 도달 가능). **거짓 음성** — `magnus_http_header_find()`는 첫 occurrence만 반환하므로 RFC 9110 §5.3이 명시적으로 허용하는 분할 형식(`Connection: keep-alive` + `Connection: Upgrade` 두 줄)을 인식하지 못하고 업그레이드를 조용히 거절했다. WebSocket 핸드셰이크가 이미 쓰고 있던 `magnus_http_header_has_token()`(RFC 9110 §7.6.1 콤마 구분 토큰 리스트, 각 멤버의 OWS 트림, 모든 occurrence 순회)으로 통일해 평문 업그레이드 경로에 남아 있던 마지막 부분 문자열 검사를 제거했다. `tests/test-h2c-upgrade-tokens.sh`가 허용 7종(대소문자·콤마 리스트·OWS·분할 헤더 포함)과 거절 13종(절단/확장/내포 토큰 스푸핑, settings 미비/디코드 실패, 비-h2c 업그레이드 토큰)을 고정한다. cycle1431에는 HTTP/1.0 요청, 중복·절단 `HTTP2-Settings`, 디코드 길이가 6바이트 배수가 아닌 `HTTP2-Settings`(101 송신 직후 `nghttp2_session_upgrade2()` 실패 방지)도 업그레이드를 거절하도록 보강했다(후행 OWS는 트림, `tests/test-pentest.sh` RT-42 고정).
- **h2c `Upgrade` 헤더 토큰 리스트 검사 (cycle1431)**: `magnus_h2c_upgrade_eligible()`은 일반 평문 HTTP/1.1 연결에서만 업그레이드를 검토하며 TLS·admin·gate 연결과 양수 `Content-Length`를 제외한다. `magnus_http_header_has_token()`은 여러 줄과 쉼표 목록에서 `Upgrade`의 `h2c`와 `Connection`의 `upgrade`를 각각 찾는다. 단일 값도 일치하면 허용한다. 예전 첫 값 전체 비교는 두 번째 줄에만 `h2c`가 있으면 놓쳤다. `HTTP2-Settings`는 정확히 한 번 있어야 하며 절단되거나 후행 공백 제거 후 비어 있으면 거부한다. base64url 디코드에 성공하고 결과 길이가 6바이트의 배수여야 한다. `tests/test-h2c-upgrade-tokens.sh`의 D1~D4는 허용 13종과 거절 12종을 검사한다(전체 A~D 허용 20종, 거절 25종). `tests/test-ws-upgrade-tokens.sh`는 WebSocket 허용 13종과 거절 15종을 검사한다.
- **h2c 설정 검증**. 전환 전에 패딩과 디코드 길이 외에 `ENABLE_PUSH`(0 또는 1), `INITIAL_WINDOW_SIZE`(최대 2³¹−1), `MAX_FRAME_SIZE`(16384~16777215)를 검사한다. 같은 `HTTP2-Settings` 안에서 `ENABLE_CONNECT_PROTOCOL`과 `NO_RFC7540_PRIORITIES`는 각각 0 또는 1만 허용한다. 전자는 1 이후 0이 나오면, 후자는 앞선 값과 다르면 101을 보내지 않고 HTTP/1.1로 처리한다.

- **HTTP/3 연결 오류 및 스트림 오류**. 클라이언트 요청 스트림의 `Content-Length` 불일치(`NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING`)는 RT-168부터 RFC 9114 §4.1.2에 따라 해당 스트림만 `H3_MESSAGE_ERROR`(0x010e)로 리셋하고 연결과 형제 스트림을 유지한다. 그 외 연결 수준 libnghttp3 오류(제어·QPACK 스트림 종료 `H3_CLOSED_CRITICAL_STREAM`, 예기치 않은 프레임 `H3_FRAME_UNEXPECTED`, QPACK 오류 등)는 `magnus_quic_arm_h3_error()`가 먼저 설정된 종료 오류를 보존하며 `nghttp3_err_infer_quic_app_error_code()`로 변환한다(상대가 허용한 단방향 스트림이 3개 미만인 초기화 실패는 `H3_STREAM_CREATION_ERROR`). 수신·리셋이나 송신 중 `writev_stream`·`add_write_offset` 등에서 연결 종료 오류가 설정되면 `magnus_quic_close_pending_and_free()`가 슬롯 해제 전에 애플리케이션 `CONNECTION_CLOSE` 송신을 시도한다. libnghttp3 오류 사유는 `h3 stream error`이며 스트림·리셋 예산 초과는 별도 사유와 `H3_EXCESSIVE_LOAD`(0x0107)를 쓴다.

- **gRPC 조기 응답**. 클라이언트가 요청을 마치기 전에 업스트림이 응답을 끝내면 클라이언트 쪽 트레일러와 응답 집계를 바로 처리한다. 업스트림이 분리된 뒤 도착한 요청 DATA는 버린다. 액세스 로그 출력은 활성화와 샘플링 설정을 따르며 버퍼에 기록한 시점과 실제 출력 시점은 다를 수 있다.

- **H3 gRPC 라우트(2.48.0)**. `magnus_quic_http_dispatch()`는 허용 목록 밖의 메서드에 405, 본문이나 양수 길이 선언이 있는 GET/HEAD에 400을 반환한다. 활성 내장 경로는 먼저 처리한다. 일반 gRPC 라우트까지 도달하면 POST를 포함해 505를 반환한다. gRPC 중계에는 HTTP/2가 필요하다.
- **정적 파일 루트(2.50.0)**. 전역 `root`·CLI `--root`와 정적 라우트의 `root=`는 검증 시와 요청 시 모두 `magnus_config_open_root_dir()`로 경로를 구성 요소별로 연다. 중간 요소와 마지막 요소 모두 심볼릭 링크를 허용하지 않는다. 검증 후에도 접근 권한이나 경로가 바뀌면 요청 시 열기가 실패할 수 있다.
- **자원 고갈 오류 분류(RT-175)**. `RLIMIT_NOFILE` 한계나 `MAGNUS_MAX_FDS` 상한에서 발생하는 로컬 자원 고갈(`EMFILE`/`ENFILE`/`ENOMEM`/`ENOBUFS`, `magnus_errno_resource_exhausted()`, `src/magnus_static.h`)은 클라이언트 오류나 업스트림 장애와 분리해 **503 Service Unavailable**(5xx 카운터)로 통일 분류한다. 정적 파일 열기(`magnus_open_static()`)는 `fcntl(F_DUPFD_CLOEXEC)`·`magnus_config_open_root_dir()`·`openat()`·`fstat()` 실패 `errno`를 fd 정리 전 보존해 자원 고갈이면 `MAGNUS_STATIC_UNAVAILABLE` → H1/H2/H3 모두 503을 반환하며, 실제 부재(`ENOENT`/`ENOTDIR`/dotfile/트래버설 거부)만 `-1` → 404로 유지한다(디렉터리는 기존과 같이 `MAGNUS_STATIC_DIRECTORY` → 403). 비정적 경로인 역프록시·캐시 미스/재검증(H1/H2/H3)과 CGI 계열(FastCGI/SCGI/uwsgi)의 소켓 생성·연결도 동일한 `MAGNUS_CONNECT_UNAVAILABLE` 센티널로 503을 반환하며, 로컬 fd 고갈로 정상 업스트림의 수동 헬스체크(`magnus_cluster_result(..., false)`)를 오염시키지 않는다(gRPC 역시 수동 헬스체크 오염 없이 gRPC `UNAVAILABLE`(14)로 즉시 실패).
- **정적 서빙: 숨김 파일·바이트 범위·미디어 타입 (cycle2031 RT-129)**. 세 가지 모두 세 프로토콜이 **하나의 구현**을 공유한다 — 경로 해석은 `magnus_open_static()`, 범위 판정은 `magnus_static_range()`(`src/magnus_static.h`) + `magnus_http_parse_range()`(`src/magnus_http.c`), 미디어 타입은 `magnus_content_type()`. 사본이 셋이면 경계도 셋이 되기 때문이고, 2.69.0 실측에서 실제로 세 프로토콜의 답이 서로 달랐다(`Accept-Ranges`를 H1만 광고했다).
  - **숨김 파일은 공개하지 않는다**. 문서 루트 아래 경로 구성 요소는 어느 것도 `.`으로 시작할 수 없다. 2.69.0 실측: `GET /.secret`·`GET /.env`·`/.git/config`·하위 디렉터리 dotfile·`action=static` 라우트 `root=` 경유 모두 200과 **파일 내용 전부**를 돌려주었다. 문서 루트는 손으로 고른 파일 목록보다 체크아웃·빌드 산출물·릴리스 타르볼인 경우가 훨씬 많으므로, 그 안에 쌓이는 dotfile은 정확히 **아무도 열거하지 않았고 공개할 의도도 없던** 파일이다. 응답은 **403이 아니라 404**다: 403은 존재하는 파일만 낼 수 있는 답이라 가드를 **열거 오라클**로 바꾸고(읽지 못해도 "있다"는 것은 알아낼 수 있다), 404는 애초에 없던 경로의 답과 바이트 단위로 같으며 이 함수의 다른 모든 거부(-1 → 호출자 404)와도 같은 모양이라 어떤 프로토콜에도 새 응답 모양을 추가하지 않는다. **유일한 예외는 `.well-known`(RFC 8615)이고 첫 구성 요소일 때만**이다 — 그 접두사는 낯선 사람이 가져가라고 있는 것이라(ACME `http-01` 챌린지 토큰, `security.txt`) 막으면 인증서 갱신이 조용히 깨진다. 예외는 한 세그먼트 깊이로 한정되므로 `/.well-known/.env`는 여전히 거부되고, 쓰기 가능한 챌린지 디렉터리가 일반 숨김 파일 창구가 되지 않는다.
  - **바이트 범위(RFC 9110 §14)**. 만족 가능한 단일 범위는 206 + `Content-Range`와 정확히 그 바이트다(접미 범위 `bytes=-N`, 열린 범위 `bytes=N-`, 끝을 넘는 `last-byte-pos`는 클램프 — §14.1.2). 형식은 올바른데 표현 바깥인 범위는 416 + 표현 길이이며, 길이 0인 파일은 `bytes=0-`조차 돌려줄 0번 바이트가 없으므로 416이다. `Accept-Ranges: bytes`는 **모든** 정적 응답 모양(압축 스트리밍 포함)에 붙는다 — 그 자리의 바이트가 아니라 **리소스**에 대한 진술이고, 실제로 범위 요청이 오면 그 응답에 한해 압축을 끄고 identity 바이트로 206을 낸다. **206은 언제나 identity다**: 클라이언트가 요청한 적 없는 content coding 안의 오프셋은 리소스의 오프셋이 아니다. 반대로 **honor하지 않기로 한 것은 전부 평범한 완전 200으로 되돌아간다**(추측이 아니라) — `bytes` 아닌 range unit과 잘못된 문법(§14.2가 무시를 MUST로 규정), 다중 범위 집합(`multipart/byteranges`를 만들지 않는다; §14.2가 필드 무시를 허용), 중복 `Range` 필드, `HEAD`(§14.2는 범위 처리를 `GET`에만 정의), 그리고 **validator가 일치하지 않는** `If-Range`(§13.1.5 — 아래 RT-143 항목이 일치 판정을 소유한다; 평가할 수 없는 조건부에 206을 주는 쪽이 유일하게 위험한 해석이다).
  - **미디어 타입**. 확장자 표가 7개에서 흔한 웹 페이로드 전반(마크업·스크립트·JSON/XML·이미지·폰트·미디어·아카이브·`wasm`)으로 늘었고 텍스트 계열에는 `charset=utf-8`이 붙는다. 매칭은 ASCII 대소문자 접기(locale 비의존, `'A'..'Z'`만)라 `/LOGO.PNG`는 PNG다. 그리고 **쿼리 문자열을 읽지 않는다** — 2.69.0에서는 `strrchr(path, '.')`가 타깃 전체를 훑어 `/upload.txt?v=.html`이 `text/html`로 나갔다. 클라이언트가 제어하는 파라미터가 자신과 무관한 파일의 미디어 타입을 고르는 것이며, 업로드 가능한 `.txt`에 대해서는 그대로 저장형 XSS 원시 연산이다. 같은 수정으로 `/`마다 후보를 초기화하므로 `/archive.tar/notes`에는 확장자가 없다. 모르는 확장자·확장자 없음·디렉터리 이름의 `.`은 모두 `application/octet-stream`이며, 이는 **공백이 아니라 RFC 9110 §8.3이 정한 올바른 답**이다.
- **조건부 요청 완성 (cycle1831 RT-143)**. 2.75.0까지 정적 GET이 평가하는 조건부 필드는 다섯 중 **둘**(`If-None-Match`·`If-Modified-Since`, cycle2031 RT-130)뿐이었다. 블랙박스 실측 결과: (N-07) `Range`와 `If-Range`를 함께 보내면 **어떤 조합도 206을 만들지 못했다** — `magnus_static_range()`가 필드의 **존재만으로** 범위를 포기했고("정적 파일에 validator를 발행하지 않는다"는 주석 근거는 RT-130이 모든 정적 응답에 ETag·Last-Modified를 붙인 시점에 사실이 아니게 됐다), 서버가 **방금 보낸 그 `Last-Modified`를 그대로 되돌려준** 요청조차 200 + 전체 본문을 받았다. 40 MB 파일의 이어받기가 통째로 동작하지 않는다는 뜻이다. (F1) `If-Match`·`If-Unmodified-Since`는 **아예 평가되지 않아** 412 대신 200 + 표현이 나갔다 — 확인한 적 없는 선행조건에 답하는 게이트웨이 위에는 어떤 조건부 쓰기도 세울 수 없다.
  - **평가 순서는 RFC 9110 §13.2.2 그대로**다(`magnus_evaluate_preconditions()`, `src/magnus_http.h`): `If-Match` → (없을 때만) `If-Unmodified-Since` → `If-None-Match` → (없을 때만, GET/HEAD에서만) `If-Modified-Since` → (`Range`가 있을 때) `If-Range`. 순서가 구현 세부가 아니라 **요구사항**인 이유는 둘을 함께 보낸 클라이언트의 의도가 순서로만 표현되기 때문이다 — 실패한 `If-Match`는 일치하는 `If-None-Match`보다 **먼저** 결정되어 304가 아니라 412가 되고, 통과한 `If-Match: *`는 그 304를 **가리지 않는다**.
  - **실패 방향은 필드마다 다르고, 그것도 명세 그대로다**. `If-Match`는 **강한 비교**(§13.1.1의 MUST, §8.8.3.2)이므로 어느 쪽이든 weak tag면 일치할 수 없고, 파싱 불가·잘림도 포함해 **증명할 수 없는 선행조건은 실패**(412)다 — Magnus 자신의 정적 ETag가 weak이므로 **클라이언트가 그 태그를 그대로 되돌려줘도 412**이며, `*`만이 통과한다(§13.1.1의 `*`는 태그 비교가 아니라 "현재 표현이 존재하는가"만 묻는다). 반대로 `If-Unmodified-Since`는 값이 **단일한 유효 HTTP-date가 아니면 무시**해야 하므로(§13.1.4의 MUST — 날짜 목록처럼 보이는 값 포함) 깨진 날짜는 412가 아니라 200이다.
  - **`If-Range`는 상태가 아니라 표현을 고른다**(`magnus_if_range_matches()`). entity-tag 형식은 **강한 비교**라 weak tag로는 절대 일치하지 않는다 — 이건 현학이 아니라 **안전 장치**다: Magnus는 파일당 weak tag **하나**를 모든 content coding에 공유하고 206은 언제나 identity 바이트이므로, 그 태그로 범위를 honor하면 "같은 태그"의 gzip 다운로드를 이어받는 클라이언트의 파일에 identity 바이트를 끼워 넣어 **파일을 깨뜨린다**. 날짜 형식은 `Last-Modified`와 **정확히 같고**(신선도 비교가 아니라 validator 비교다) 그 날짜가 §8.8.2.1의 **강한 validator로 쓸 수 있을 때만** 범위를 honor한다 — Magnus는 이를 추정하지 않고 **판정한다**: 응답의 `Date`가 그 날짜보다 **엄격히 뒤**면 그 1초는 닫혔고(`magnus_file_validators_t::modified_strong`), 같은 1초 안에 일어난 쓰기라면 `st_mtim.tv_nsec`가 달라졌을 텐데 태그와 이 플래그는 **하나의 `stat(2)`**에서 나온다. 이번 초에 쓰인 파일과 mtime이 미래인 파일은 "알 수 없음"이 정직한 답이고, 그때는 범위를 무시하고 전체를 보낸다 — 잘못된 "예"는 클라이언트의 파일을 깨뜨리지만 잘못된 "아니오"는 재다운로드 비용에 그치므로 이쪽이 fail-safe 방향이다.
  - **깨지지 않은 것**: 캐시·프록시 경로는 손대지 않았다. RT-128 이후 `If-Match`·`If-Unmodified-Since`·`If-Range`·`Range`를 담은 요청은 리버스 프록시 캐시를 **양방향으로 우회**하므로 선행조건 판정은 애초에 **오리진의 일**이고, 게이트웨이가 자기가 고르지도 않은 표현에 412를 낼 자리가 없다. RT-130의 304 경로(정적·캐시 양쪽, H1/H2/H3)는 `magnus_not_modified()`가 바이트 단위로 그대로 남아 동일하다. `tests/test-pentest.sh` RT-143(A If-Match 12종 + 분할 리스트, B If-Unmodified-Since 7종 + 중복 필드 + validator 없는 `/healthz`, C §13.2.2 순서 7종, D If-Range 13종 + 중복 필드 + 맨 `If-Range` + HEAD + 일치/불일치 × 만족 불가 범위 + 미래 mtime 음성 대조, E 평범한 GET·맨 `Range`·keep-alive 412 비동기화·H2/H3 패리티·프록시 우회·캐시 miss→HIT→304)와 `tests/test-http.c`가 순수 함수 쪽 경계를 고정한다.

- **오류 응답의 내부 진단 헤더와 과대 요청 헤드 처리 (cycle1831 RT-142)**. 두 가지 모두 2.75.0 베이스라인 실측에서 재현되었고, 양쪽 수정 모두 세 프로토콜을 **하나의 규칙으로 수렴**시킨다.
  - **오류 응답은 내부 진단 헤더를 싣지 않는다**. 2.75.0에서는 HTTP/1.1의 모든 오류 응답이 `X-Magnus-Engine: native-c17/0.1`과 `X-Magnus-Phases: ingress,route,response`를 함께 내보냈다(416은 `magnus_prepare_range_not_satisfiable()`이 별도 `snprintf`를 쓰므로 Engine만). 실측 확인: 400/403/404/405/414/416/431/502/505 전부. 엔진 리비전과 이 빌드의 요청 단계 파이프라인 이름은 클라이언트가 쓸 데가 없고, **미인증 호출자가 언제든 유발할 수 있는 바로 그 응답**에 붙어 있었으므로 정찰 정보 그 자체였다. 이제 `magnus_response_diagnostic_headers()`(`src/magnus.c`) 한 곳이 규칙을 소유하고 `status >= 400`이면 빈 문자열을 돌려준다. 경계를 4xx가 아니라 **모든 오류**로 잡은 이유는 5xx가 더 많이 누설하기 때문이다 — 차단 훅의 500, 업스트림 실패의 502/503은 내부 실패 상태이고 그 옆의 `X-Magnus-Phases`는 "다음에 어느 파이프라인을 찔러 볼지"를 알려준다.
  - **유지하는 것과 그 이유**. (a) **성공 응답(2xx/3xx)은 그대로 둔다** — 권한이 있는 요청에 대한 답이라 같은 의미의 탐색 오라클이 아니고, Engine 헤더는 성공 경로에서 `tests/test-core.sh`와 `scripts/test-image.sh`가 핀으로 박아 둔 제품 식별 계약이다. 이를 벗기는 것은 `Server: Magnus/<version>`까지 포함하는 별도의 핑거프린팅 결정이지 이 결함의 범위가 아니다(남은 리스크로 기록). (b) **`X-Magnus-Request-Id`는 오류에도 유지한다** — 요청마다 난수로 발급되는 불투명한 128비트 값이라 빌드에 대해 아무것도 말하지 않고 요청 간 상관도 불가능하며, 지원 창구에 되읽어 줘야 하는 쪽이 바로 오류 응답이다. H1/H2/H3 조기 거부의 관측성 계약(`tests/test-early-reject.sh`)도 400/405/414/431에서 이 헤더를 요구한다. (c) **메트릭·액세스 로그·`magnus_diag()`는 손대지 않는다** — 운영자 통제 채널로 나가므로, 이 헤더가 애초에 그 열등한 사본이었을 뿐이다.
  - **프로토콜 패리티**. HTTP/2(`magnus_h2_*`)와 HTTP/3(`src/magnus_quic.c`)은 오류든 성공이든 두 헤더를 **한 번도** 내보낸 적이 없고 `x-magnus-request-id`만 찍는다. HTTP/1.1이 유일한 예외였으므로, H1 오류에서 이 둘을 빼는 것은 세 프로토콜의 수렴이다. `make test`가 소스 수준으로 고정한다(Engine 코드 리터럴 3개 = 정적 응답 빌더 2개 + 게이트 헬퍼, Phases 1개, h2/quic 소스에는 0개).
  - **과대 요청 헤드는 431로 답하고 질서 있게 닫는다**. HTTP/1.1 헤드 크기 상한은 `MAGNUS_INPUT_LIMIT` = **8192바이트**이고 경계는 실측으로 정확히 그 값이다 — 종단 CRLFCRLF 포함 **8192바이트 헤드는 정상 처리(200)**, **8193바이트부터 431**(수정 전후 동일, 천장은 움직이지 않았다). 2.75.0에서는 그 431이 클라이언트에 **도달하지 못했다**: 수신 큐에 헤드의 나머지가 남은 소켓을 `close()`하면 FIN이 아니라 RST가 나가고(RFC 1122 §4.2.2.13), RST는 상대 TCP에 **이미 버퍼에 들어온 응답까지 버리라고** 지시한다. 실측: 8193바이트 이상 모든 헤드에서 EOF까지 읽는 클라이언트는 `ECONNRESET`, 아직 쓰고 있던 클라이언트는 다음 write에서 `EPIPE`를 받았고 상태 코드를 아예 보지 못했다.
  - **처리 방식: 제한된 lingering close**. `magnus_h1_reject_early()`를 거치는 모든 조기 거부(400/405/413/414/429/431/500/505)는 "클라이언트가 아직 전송 중일 수 있는 요청에 대한 거부"로 표시되고, 응답이 소켓에 완전히 나간 뒤 `magnus_h1_begin_lingering_close()`가 ① TLS면 `close_notify`, ② `shutdown(SHUT_WR)`로 FIN, ③ 클라이언트의 FIN이 돌아올 때까지 read-and-discard 순으로 진행한다. 상한은 `MAGNUS_LINGER_TIMEOUT_SECONDS`(2초)와 `MAGNUS_LINGER_MAX_BYTES`(256KiB = `MAGNUS_INPUT_LIMIT`의 32배)이며, 이를 넘겨 계속 쏟아붓는 클라이언트는 원래 받았을 RST를 받는다. 바이트 예산이 "얼마나 큰 헤드까지 자기 431을 읽을 수 있는가"를 결정하고, 시간 상한이 고의적 플러드에 대한 실제 방벽이다(`magnus_expire_idle()`이 집행).
  - **keep-alive는 유지하지 않는다(H1)**. HTTP/1.1에는 절반만 읽은 헤드 뒤로 프레이밍을 재동기화할 방법이 없다 — 뒤이어 도착하는 바이트는 이미 거부된 요청의 꼬리이고, 새 요청의 시작과 구분되지 않는다. 그래서 모든 H1 조기 거부는 `Connection: close`로 답하며(`magnus_h1_reject_early()`가 `close_connection=true`를 강제), lingering close는 그 닫힘을 **리셋이 아닌 정상 종료**로 만드는 장치일 뿐이다. **H2/H3는 의도적으로 다르다**: 요청이 프레임으로 나뉘므로 431은 문제의 **스트림 하나**만 끝내고 연결과 형제 스트림은 살아남는다(`magnus_h2_reject_early()` / `magnus_quic_reject_early()`). 조기 거부가 아닌 일반 오류(예: keep-alive 404)는 전혀 영향받지 않고 연결을 계속 쓴다.
  - **TLS 헤드 지연(같은 결함의 두 번째 절반)**. 헤드 버퍼는 이제 `magnus_handle_read()`의 **읽기 루프 안에서** 자란다(`magnus_continue_chunked_body()`가 이미 쓰던 방식). 이전에는 epoll 이벤트당 한 번만 자랐기 때문에 한 이벤트가 현재 용량(새 연결은 `MAGNUS_INITIAL_INPUT` = 2KiB)을 넘겨 모을 수 없었다. 평문에서는 레벨 트리거 EPOLLIN이 커널 큐에 남은 바이트로 다시 떠서 단지 비효율일 뿐이었지만, **TLS에서는 교착**이었다: `SSL_read()`는 TLS 레코드 전체를 커널에서 꺼내 복호화하므로 8KiB 레코드의 앞 2KiB만 돌려준 뒤 나머지 평문은 OpenSSL 내부 버퍼에, 소켓 수신 큐는 **비어** 있게 되고(이 파일은 `SSL_pending()`을 호출하지 않는다) epoll은 다시 뜨지 않는다. 2.75.0 실측: 헤더 블록을 **단일 write**로 보낸 HTTPS 요청이 2.2KiB·3KiB·5KiB·8.4KiB 모두 **11.0초 동안 응답 0바이트** 뒤 종료되었고, 과대 헤드도 431을 받지 못했다(같은 헤드를 1KiB씩 나눠 보내면 레코드가 여러 개라 동작했다 — 그래서 기존 테스트·curl 호출에서 드러나지 않았다). 이제 한 이벤트가 **완전한 헤더 블록** 또는 **`MAGNUS_INPUT_LIMIT` 도달(→431)** 중 하나의 종착점까지 스스로 도달하므로 두 번째 이벤트에 대한 의존이 사라진다. 버퍼 성장은 여전히 수요 기반이라(버퍼가 실제로 가득 차고 헤더 끝이 없을 때만) 유휴 keep-alive 연결의 상주 크기는 그대로다.

### 클라이언트 주소와 IPv6 범위 (cycle2231, cycle0031, cycle0231, cycle0431, cycle0631, cycle0831)

**HTTP/HTTPS와 QUIC/H3는 같은 주소에 바인드한다**(RT-140).
QUIC의 UDP 포트만 `quic_listen` 또는 `--quic-port`로 따로 지정한다.
두 리스너 모두 파싱한 `listen_address`로 소켓 패밀리를 결정하고 IPv6에서는
`listen_v6only`를 명시적으로 적용한다. 주소를 생략하면 둘 다 `0.0.0.0`이다.
패밀리 미지원이나 불일치로 소켓 생성, 옵션 설정 또는 바인드가 실패하면
기동을 거부한다. QUIC은 실패한 단계(`quic socket`, `quic IPV6_V6ONLY`,
`quic bind`)와 OS 오류를 stderr에 기록한다. 다른 패밀리나 와일드카드로
재시도하지 않는다. L4 TCP 스트림과 UDP 패스스루는 IPv4 전용이다
(admin·gate·upgrade 등 로컬 제어 소켓은 `AF_UNIX`). 클라이언트 식별자는 유입
경로와 무관하게 `magnus_client_ip_t`(`src/magnus_ipaddr.h`) 하나로 통일하고
**family를 태그**한다.

- **IPv6 직접 수신**(cycle0831). 설정 키 `listen_address`(CLI
  `--listen-address`)가 주 HTTP 리스너의 바인드 주소다. IPv4 리터럴, IPv6
  리터럴, 대괄호 IPv6 리터럴(`[::1]`)을 받으며 호스트명·존 인덱스·`주소:포트`
  합성 표기는 받지 않는다. 키를 쓰지 않으면 종전과 **비트 단위로 동일한**
  `AF_INET`/`INADDR_ANY` 리스너다.
  - 포트는 계속 `port` 키다. 다른 리스너(`stream_listen`·`udp_listen`·
    `quic_listen`)가 모두 맨 포트 번호인 것과 같은 결이고, `listen = [::1]:8080`
    같은 합성 키는 포트의 진실 공급원을 둘로 만들어 우선순위·충돌 진단·리로드
    규칙을 추가로 요구하기 때문이다.
  - **듀얼스택 정책은 명시적으로 설정된다**. IPv6 리스너에는 항상
    `setsockopt(IPV6_V6ONLY)`를 호출하므로 호스트의
    `net.ipv6.bindv6only` sysctl이 결과를 바꾸지 못한다. 기본값은
    `listen_v6only = off`(듀얼스택) — `listen_address = ::` 하나로 두 family를
    모두 받는다. `listen_v6only = on`(CLI `--listen-v6only on`)이면 nginx 기본과 같은 IPv6 전용이다.
    비와일드카드 IPv6 주소에서는 플래그가 도달성을 바꾸지 않지만(그 주소는
    애초에 다른 family를 받을 수 없다) 동일하게 설정한다.
  - **mapped peer는 IPv4로 정규화된다**. 듀얼스택 리스너에 IPv4 피어가 붙으면
    `accept4()`가 `::ffff:a.b.c.d`를 돌려주고 `magnus_client_ip_from_v6()`가 그것을
    IPv4 식별자로 되돌린다. 따라서 `trusted_proxies`·`source_cidr`·rate
    limit·AUTH·액세스 로그가 종전 `AF_INET` 리스너와 똑같이 판정한다. 바인드
    주소 자체도 같은 규칙이다 — `listen_address = ::ffff:127.0.0.1`은
    `AF_INET` 127.0.0.1 리스너를 연다.
  - **직접 TCP peer도 이제 family 태그를 들고 다닌다**
    (`connection->raw_peer_address`). accept 시점의 PROXY protocol 신뢰 판정은
    family 태그 진입점(`magnus_realip_is_trusted_client()`)으로 묻는다. IPv4 전용
    진입점으로 물었다면 IPv6 피어의 비어 있는 `v4`(0.0.0.0)가 `0.0.0.0/0`
    항목에 걸려 **박스의 모든 IPv6 클라이언트를 신뢰 프록시로** 만들었을 것이다.
  - **재시작 전용**이다. `port`와 똑같이 리로드(SIGHUP)·magnusd
    reload/upgrade에서 거부된다. 무중단 교체는 이미 바인드된 리스너 fd를
    `SCM_RIGHTS`로 물려주므로(`--inherit-fd`) 새 바인드 주소는 적용될 수 없고,
    적용되지 않은 채 성공으로 보고되는 쪽이 더 나쁘다.
  - magnusd의 자식 헬스 프로브도 `listen_address`를 따라간다(IPv6 와일드카드는
    `::1`, 특정 리터럴은 그 리터럴). 종전의 무조건 127.0.0.1 프로브는 IPv6 전용
    자식을 "기동 실패"로 오판했을 것이다.
  - 고정: `tests/test-ipv6-listener.sh`(IPv6 200·듀얼스택·v6only·`source_cidr`
    IPv6 deny·비신뢰 IPv6 peer의 `Forwarded`/XFF 위조 차단·IPv4 회귀·설정 거부),
    `tests/test-ipv6-listener.c`(바인드 주소 문법·mapped 정규화·sockaddr 변환).

- **그래도 PROXY protocol 경로는 그대로다**. 신뢰 L4 밸런서가 PROXY protocol v1
  `TCP6` 또는 v2 `AF_INET6`로 실제 클라이언트를 알려 주는 구성은 IPv4 연결
  위에서도 계속 일어나며, 직접 IPv6 수신과 **같은 필드로** 귀결된다. v1
  `TCP6`/v2 `AF_INET6`가 알려 준 16바이트
  주소를 연결의 기준 주소(`base_client_address`)로 기록한다. 전환 전에는 이 주소를
  **검증만 하고 버려서** 밸런서 자신의 IPv4 주소가 클라이언트로 남았고, PROXY
  preamble은 애초에 `trusted_proxies`에 속한 peer에게서만 읽으므로 그 IPv6
  클라이언트가 **밸런서의 신뢰 등급을 물려받아** `X-Forwarded-For` 한 줄로
  `client_address`를 위조할 수 있었다(실측: `PROXY TCP6 2001:db8::1` + `XFF:
  203.0.113.9` → AUTH 뷰가 `203.0.113.9` 채택, 액세스 로그도 동일). 2.42.0이 비신뢰
  **IPv4** 클라이언트에 대해 막은 것과 같은 구멍의 IPv6 쌍이다. 이제 IPv6 기준
  주소도 다른 주소와 똑같이 `trusted_proxies`에 대해 판정되며(cycle2231에서는
  "IPv6면 무조건 비신뢰"였고 cycle0031이 실제 조회로 바꿨다 — 아래), 어떤
  접두에도 속하지 않으면 그 연결의 전달 헤더는 비신뢰 IPv4 클라이언트의 것과
  똑같이 무시된다. `::ffff:a.b.c.d`는 IPv4로 되돌린다
  (듀얼스택 밸런서가 실제 IPv4 클라이언트를 보고하는 형식이므로 IPv4 의미론을
  그대로 유지해야 한다). 폐기된 IPv4-compatible 표기(`::a.b.c.d`)는 되돌리지
  않는다 — IPv4 허용 목록에 두 번째 표기를 주는 셈이기 때문이다. v1 `TCP6`의 존
  인덱스(`fe80::1%eth0`)·대괄호 표기는 **연결 자체를 실패**시킨다(밸런서가 보낸
  malformed preamble이므로, 조용히 밸런서 주소로 되돌아가면 안 된다).
- **`trusted_proxies`와 `source_cidr`는 IPv4·IPv6 CIDR을 모두 받는다**
  (cycle0031). 두 값은 여전히 같은 검증기 `magnus_route_parse_cidr()` 하나를 쓰며,
  그 결과물인 `magnus_cidr_t`(`src/magnus_ipaddr.h`)가 클라이언트 식별자와 똑같이
  **family 태그**를 들고 다닌다. 판정은 `magnus_cidr_contains()` 한 곳이다.
  - 받는 표기: `a.b.c.d/0-32`, 그리고 `inet_pton(AF_INET6)`가 받는 모든 IPv6
    표기 `/0-128`(축약 `2001:db8::/32`·`::/0`·`::1/128`, 완전 전개, 대문자 hex —
    16바이트로 저장하므로 `2001:0DB8::`와 `2001:db8::`는 같은 범위다).
    `::ffff:a.b.c.d/N`(N≥96)은 **그것이 가리키는 IPv4 범위
    `a.b.c.d/(N-96)`으로 정규화**한다 — 클라이언트 쪽 `::ffff:` unmap과 같은
    정규화이므로 양쪽 표기가 서로 어긋나지 않는다.
  - 거부(= 기동 실패, 절대 잘라내지 않는다): 접두 길이 범위 초과(`/33`·`/129`),
    접두가 정규 10진 정수가 아닌 경우(`/+32`·`/0x20`·`/ 32`·`/-0`·`/00`·`/08`·`/032`·`/32x`·슬래시 없음),
    존 인덱스(`fe80::1%eth0`·`%25eth0`), 대괄호(`[2001:db8::]/32`),
    `inet_pton`이 거부하는 모든 표기(`2001:db8:::/32` 등), 64바이트 이상의 주소부,
    `/96`보다 짧은 IPv4-mapped 접두(`::ffff:0:0/95` — mapped 경계를 걸쳐 어느
    family로도 해석할 수 없다). 조용히 아무 것도 매칭하지 않는 규칙보다 기동 거부가
    낫다는 원칙은 그대로다 — 절대 발동하지 않는 `action=deny`는 보호처럼 보이지만
    보호가 아니다.
  - **family 불일치는 절대 일치하지 않는다**. IPv6 클라이언트는 어떤 IPv4
    접두와도(`0.0.0.0/0` 포함), IPv4 클라이언트는 어떤 IPv6 접두와도(`::/0` 포함)
    일치하지 않는다. 두 family가 공유하는 주소는 없으며(유일한 겹침인
    `::ffff:a.b.c.d`는 양쪽 모두에서 IPv4로 정규화된다) 따라서 "불일치"는
    보수적 폴백이 아니라 정답이다.
  - 기존 IPv4 설정·판정은 **비트 단위로 불변**이다. 파싱 문법과 마스크 비교가
    모두 그대로이며 `tests/test-ipv6-cidr.c` 1절이 cycle0031 이전 마스크 비교의
    독립 구현과 전수 대조해 고정한다.
  - cycle2231까지의 한계였던 "IPv6 출발지 차단은 밸런서의 몫"은 이것으로
    해소된다. 그 이전(2.43.0)에는 IPv6 CIDR이 설정 시점에 거부되어 allow-list는
    fail-closed로 닫히지만 **deny-list는 발동하지 않았고**, cycle2231 이전에는 더
    나아가 그런 클라이언트가 밸런서 주소로 판정되어
    `source_cidr=127.0.0.0/8; action=deny`가 IPv6 클라이언트에 **발동**했으며
    (실측 403) 내부 전용 allow-list는 모든 IPv6 클라이언트를 통과시켰다.
  - 운영 주의: `trusted_proxies`에 IPv6 접두를 넣으면 그 범위의 IPv6 클라이언트는
    **신뢰 프록시가 되어 전달 헤더가 채택된다**. `::/0`을 신뢰 목록에 넣는 것은
    `0.0.0.0/0`을 넣는 것과 같은 의미이다. cycle0831 이전에는 L4 밸런서가 PROXY
    preamble로 알려 주는 IPv6 주소에만 적용됐지만(직접 TCP peer가 항상 IPv4였다),
    이제 IPv6 `listen_address` 리스너의 **직접 TCP peer**도 그 판정 대상이다 —
    즉 `trusted_proxies`에 든 IPv6 접두에서 직접 접속한 클라이언트는 자기
    `X-Forwarded-For`/`Forwarded`가 채택된다.
  - 수용 한도 및 설정 파일 단일 행 패리티(2.46.0~2.47.0): `trusted_proxies`는
    최대 16개(`MAGNUS_CONFIG_MAX_TRUSTED_PROXIES`)까지 허용하며 17번째 항목은
    기동·검증 오류로 거부한다. 설정 파일 로더(`magnus_config_load()`,
    `magnus_config_read_line()`)는 1280바이트 행 버퍼를 사용하고, 설정 파일
    행 내 임의 위치의 내장 `NUL` 바이트(`\0`)를 무음 절단 대신 설정 오류
    (`invalid NUL byte`)로 거부한다(2.47.0, RT-78). 설정 파일 단일
    `trusted_proxies =` 행과 CLI `--trusted-proxies`, 그리고 2.47.0(RT-78)부터
    `magnus_route_parse()`(`route =` / CLI `--route`) 모두 1024바이트 목록·명세
    버퍼를 사용해 최대 길이(43바이트) IPv6 CIDR 16개(또는 48~49바이트
    IPv4-mapped IPv6 CIDR 16개)의 `trusted_proxies`와 최대 8개
    (`MAGNUS_ROUTE_MAX_CONDITIONS`)의 완전 길이 IPv6/mapped `source_cidr=`
    조건+`name=`/`root=`를 담은 단일 행 `route`를 1023바이트까지 한 번에
    수용한다(여러 `trusted_proxies =` 행으로 나누어 합산 16개까지 지정하는 것도
    가능하며, 1024바이트 이상 목록·라우트 명세는 `magnusctl check`·`magnusd`
    리로드·CLI 양쪽 모두 거부한다). 전역 `root =`/CLI `--root`와
    `action=static` 라우트의 `root=`는 모두 공통 오프너
    (`magnus_config_open_root_dir()`, 검증 래퍼
    `magnus_config_route_root_valid()`)를 사용한다. 절대 경로만 허용하며 상대 경로, `/`, `.`/`..`
    세그먼트 및 제어 문자를 거부하고 `/`부터 최종 디렉터리까지 모든 경로
    구성 요소를 `openat(..., O_DIRECTORY | O_NOFOLLOW)`로 단계별 검증·오픈
    (중간 디렉터리는 `O_PATH`, 최종 디렉터리는 `O_RDONLY`)해 중간 경로 심볼릭
    링크, 최종 심볼릭 링크, 후행 `/` 심볼릭 링크, 그리고 기동 후 디렉터리→
    심볼릭 교체(TOCTOU)를 `magnusctl check`·`magnus --config`·SIGHUP 리로드·
    CLI `--root`/`--route`·런타임 `magnus_open_static()` 전반에서 일관되게
    차단한다.
- **rate limit 키는 /64**. IPv6 클라이언트는 보통 /64 전체를 위임받아 요청마다 새
  주소를 쓸 수 있으므로, 주소 단위 버킷은 제한을 무력화할 뿐 아니라 512개 고정
  테이블(`MAGNUS_RATE_TABLE_SIZE`)을 휘저어 다른 클라이언트의 버킷을 축출한다. 따라서 하위 64비트를 0으로
  맞춘 /64 접두사를 키로 쓴다. IPv4 키는 전과 동일한 4바이트다. 전환 전에는 모든
  IPv6 클라이언트가 **밸런서의 단일 버킷**을 공유했다(실측: 밸런서 버킷을 비운
  직후 IPv6 요청이 429).
- **표기는 한 곳에서**. 액세스 로그 `client_ip=`, AUTH 뷰 `client_address`,
  FastCGI/SCGI/uwsgi `REMOTE_ADDR`는 모두 `magnus_client_ip_text()`를 거쳐
  `inet_ntop()` 정규형(소문자 축약, 대괄호 없음, 존 인덱스 없음)으로 쓴다. 버퍼는
  `INET6_ADDRSTRLEN`이므로 절단되지 않는다. `ip_hash` 업스트림 선택도 IPv6는 자기
  16바이트로 해시하므로 IPv6 트래픽 전체가 한 업스트림에 고정되지 않는다(IPv4 키는
  바이트 단위로 전과 동일하여 기존 배치가 움직이지 않는다).
- **전달 헤더의 IPv6 홉을 클라이언트 식별자로 채택한다**(cycle0631,
  **동작 변경**). 세 라운드에 걸친 같은 구멍의 마지막 조각이다: cycle2231이
  family 태그 식별자(`magnus_client_ip_t`)를, cycle0031이 IPv6
  `trusted_proxies`/`source_cidr` 접두를 만들었지만, Real IP 해석기
  (`magnus_realip_resolve_headers()`)의 반환형이 4바이트 `struct in_addr`라
  신뢰 L7 프록시가 넘긴 `for="[2001:db8::1]"` 홉은 **담을 곳이 없어 버려졌고**
  요청은 프록시로 귀속되었다(rate-limit 버킷·`ip_hash`·`source_cidr`·액세스 로그
  `client_ip=`·AUTH `client_address`를 그 프록시 뒤 모든 IPv6 클라이언트가
  공유했고, `magnus_forwarded_unresolved_total`로만 세어졌다). 이제 반환형이
  `magnus_client_ip_t`이므로 그 홉이 곧 클라이언트다.
  - **신뢰 경계는 그대로다**. 홉은 여전히 연결의 *기본* 식별자(생 TCP 피어 또는
    신뢰 밸런서의 PROXY preamble 출처)가 `trusted_proxies`에 속할 때만 읽히고
    (`magnus_realip_headers_trusted()`), 우측→좌측 주행은 여전히 홉마다 신뢰를
    판정한 뒤에만 그 홉을 지나친다. 비신뢰 피어가 위조한 IPv6 홉은 파싱조차
    되지 않는다. 넓어진 것은 엔진이 **표현할 수 있는 주소**이지 **믿는 피어**가
    아니다.
  - **IPv4 판정은 비트 단위로 불변**이다. 주행의 신뢰 질의가
    `magnus_realip_is_trusted()`에서 `magnus_realip_is_trusted_client()`로
    바뀌었지만, IPv4 식별자에 대해서는 둘 다 같은
    `magnus_cidr_contains_v4()` 마스크 비교에 도달한다.
  - **IPv6 홉도 홉이다**. 설정된 IPv6 `trusted_proxies` 접두 **안**이면 프록시로
    보아 지나치고, 어떤 접두에도 속하지 않으면 클라이언트로 보아 반환한다.
    family는 교차하지 않는다(`0.0.0.0/0`이 IPv6 홉을, `::/0`이 IPv4 홉을 신뢰하게
    만들 수 없다). 오른쪽 끝 비신뢰 홉이 답이라는 규칙과, 전부 신뢰 홉이면 가장
    왼쪽을 반환하는 규칙도 그대로다.
  - **파싱되지 않는 홉은 여전히 그 자리에서 멈춘다**(건너뛰지 않는다 — 2.42.0이
    막은 바로 그 동작). 존/스코프 인덱스(`fe80::1%eth0`, `%25eth0`), `unknown`,
    RFC 7239 난독화 식별자(`_hidden`), 빈 요소, 대괄호 꼬리, 범위 외 포트가
    그렇다. 존 인덱스는 링크 밖에서 의미가 없으므로 클라이언트 식별자도
    CIDR 일치 대상도 될 수 없어 명시적으로 거부한다.
  - **::ffff:a.b.c.d는 그것이 가리키는 IPv4 클라이언트로 정규화**된다(PROXY
    protocol 경로와 동일). 듀얼스택 프록시가 실제 IPv4 클라이언트를 그 표기로
    넘겨도 완전한 IPv4 의미를 유지하며, 한 클라이언트가 표기에 따라 두 식별자를
    갖는 일이 없다. 폐기된 IPv4-compatible `::1.2.3.4`는 의도적으로 정규화하지
    **않는다**(RFC 4291 4.2.1 — IPv4 allow-list에 두 번째 표기를 주지 않기 위해).
  - **하류는 전부 그대로 흐른다**: `source_cidr=`, /64 rate-limit 버킷, 16바이트
    `ip_hash` 키, AUTH `client_address`, 액세스 로그 `client_ip=`,
    FastCGI/SCGI/uwsgi `REMOTE_ADDR`. cycle2231 이후 PROXY 경로가 만들어 온 것과
    **같은** `magnus_client_ip_t`이므로 새 소비자 배선은 없다.
  - **운영자 영향**: L7 프록시 뒤 IPv6 클라이언트가 이제 자기 자신으로 귀속된다.
    그 프록시로 귀속되는 것을 전제한 집계·차단·요금 정책은 재검토가 필요하고,
    IPv6 출발지 차단은 IPv6 `source_cidr` 접두로 쓸 수 있다. `Forwarded`만으로
    IPv6를 넘기던 배포의 `magnus_forwarded_unresolved_total`은 **0으로 떨어진다**
    (아래 관측성 항목).
  - `Forwarded`는 RFC 7239의 대괄호+따옴표 표기(`for="[2001:db8::1]"`)가 정식
    형태다. 따옴표 없는 `for=2001:db8::1`은 비따옴표 값의 `tchar` 규칙에서
    `:`가 토큰 문자가 아니므로 계속 거부된다. 반면 `X-Forwarded-For`는 관례상
    맨 표기(`2001:db8::1`)를 쓰므로 받는다 — 홉 파서는 하나이므로 따옴표만
    통과한 `for="2001:db8::1"`도 받는다(의도된 관용, `tests/test-realip.c` 3b절이
    고정한다. 표기는 어떤 주소가 존재하는지도 어떤 피어를 믿는지도 바꾸지
    않는다).
  - 고정: `tests/test-realip.c` 3b·3e절, `tests/test-ipv6-identity.c` 4절,
    `tests/test-forwarded-ipv6-hop.sh`(H1/h2c/h2/H3 — 액세스 로그 `client_ip=`,
    신뢰 경계, 신뢰 IPv6 티어, `source_cidr`, 카운터, /64 버킷).
- **대괄호·포트 검증은 두 family에 동일하게 적용된다**. 대괄호 표기는
  `[1.2.3.4]`/`[1.2.3.4]:443`/`[2001:db8::1]`/`[2001:db8::1]:443`(포트 1~65535,
  선행 0 금지)만 허용하며 괄호 뒤 잔여
  문자(`[10.0.0.1]zzz`, `[2001:db8::1]zzz`)와 범위 외·선행 0 포트(`[10.0.0.1]:0`,
  `:080`, `:65536`)는
  거부한다 — 전환 전에는 꼬리나 대괄호 포트를 느슨하게 통과시켜 위조 홉이 신뢰
  프록시 홉을 **흉내**낼 수 있었다. 일반 `ip:port` 표기도 선행 0 없는 1~65535
  포트만 허용한다. 맨 IPv6 표기는 콜론이 둘 이상이라 `ip:port`일 수 없고 포트를
  구분할 구분자도 남지 않으므로 `2001:db8::1:443`은 주소 `2001:db8::1:443`
  자체다. 또한 분할된 `Forwarded`/`X-Forwarded-For`
  헤더의 빈/OWS 전용 줄은 RFC 9110 §5.3에 따라 빈 요소(`, `)로 보존해 우측-좌측
  주행이 그 자리에서 멈추며, 개별 `Forwarded` 헤더의 미종료 따옴표·후행 백슬래시,
  `=` 전후 공백·탭·비-토큰 파라미터 이름, 그리고 비따옴표 파라미터 값의 비-토큰
  문자(`/`, `()`, `@`, `?`, `:`, `[]`, C1 제어·UTF-8 공백 등 RFC 9110 `tchar` 외
  바이트)도 fail-closed로 차단한다. `Forwarded`
  헤더는 따옴표 인지(quote-aware) 분할과 파라미터 경계 검사를 적용해 따옴표 안의
  `,`/`for=` 주입, 단일 요소 내 중복 `for=`, 짝이 맞지 않거나 중첩·미종료된
  따옴표를 fail-closed로 차단한다.
- **`Forwarded`가 있으면 `X-Forwarded-For`는 읽지 않는다**(cycle0231, 2.45.0
  **동작 변경**). 이전 계약은 `Forwarded` **우선**이었다: 구문은 유효하지만 IPv4
  `for=` 홉을 산출하지 못하면 `X-Forwarded-For`로 **폴백**했다. 이제는 `Forwarded`
  필드가 요청에 **존재하기만 하면**(파싱 성공 여부·홉 산출 여부와 무관하게, 값이
  비었거나 OWS 전용이어도) `X-Forwarded-For`를 클라이언트 식별에 쓰지 않으며,
  `Forwarded`가 아무 홉도 산출하지 못하면 **아무것도 해석하지 않고** 호출자가
  연결의 기본 식별자(생 TCP 피어 또는 신뢰 밸런서의 PROXY preamble 출처)를
  유지한다. 닫은 구멍은 cycle0031 보고서 6절 리스크 1이다: L7 프록시가 RFC 7239
  `Forwarded`를 추가하면서 클라이언트가 보낸 `X-Forwarded-For`를 제거하지 않는
  흔한 구성에서, IPv6 클라이언트의 `for="[2001:db8::1]"`는 당시 해석기가
  채택할 수 없으므로 폴백이 발동했고 그 폴백이 읽는 값은 **클라이언트가
  쓴 바로 그 바이트**였다 — IPv6 클라이언트가 원하는 IPv4 주소를 자기 자신으로
  주장해 `source_cidr`·rate-limit 버킷·액세스 로그에 도달할 수 있었다.
  (cycle0631 이후 그 IPv6 전제 자체가 사라졌다 — 이제 IPv6 홉은 채택되므로 이
  구성은 애초에 폴백 대상이 아니다. 아래 18종 중 IPv6 표기 4종과 IPv4-mapped
  표기 1종은 더 이상 비산출이 아니며, 그 자리를 존 인덱스 표기가 대신한다.
  fail-closed 규칙 자체는 바뀌지 않았고 발동 모집단만 줄었다.) 폴백은
  신뢰할 수 있는 쪽이 비었을 때 **덜** 신뢰할 수 있는 쪽으로 손을 뻗는
  구조였다. 2.45.0 전환 전 트리에서 폴백을 발동시키던 `Forwarded` 입력은
  18종이었으며(2.47.0에서 잘 형성된 IPv6 4종과 IPv4-mapped 1종이 채택 대상으로
  이동해, 현재 `tests/test-realip.c` 3c절은 비산출 `non_yielding[]` 20종 —
  `for=` 부재, 따옴표 없는 맨 IPv6 `for=2001:db8::1`, 존 인덱스 IPv6 2종,
  IPv6 대괄호 꼬리/범위 외 포트/비-16진 3종, `_hidden`, `unknown`, IPv4 범위
  외 포트 2종, IPv4 대괄호 꼬리, 중복 `for=`, 비-토큰 파라미터 이름, `=` 뒤
  OWS, 비따옴표 공백 값, 후행 빈 요소, 순수 쓰레기값, 불균형 따옴표, 후행
  백슬래시 — 과 빈/OWS 전용 필드를 고정한다; 선행 0 포트와 비-토큰 값도
  동일하게 fail-closed), 전부 fail-closed로 바뀌었다. 따옴표 불균형·후행 백슬래시(`forwarded_invalid`)는 cycle0031부터 이미
  이렇게 동작했고 이번 전환으로 나머지 모든 비산출 형태가 그와 일치한다.
  - **운영자 영향(의도된 동작 변경)**: 프록시가 `Forwarded`에 `proto=`/`host=`/`by=`만
    담고 클라이언트 주소는 별도 `X-Forwarded-For`로 넘기는 배포는 이제 클라이언트
    주소를 전혀 해석하지 않으며, 그런 요청은 전부 **프록시 자신으로 귀속**된다
    (`source_cidr` 조건·rate-limit 버킷·액세스 로그 `client_ip=`가 모두 프록시
    주소가 된다). 해결은 프록시 쪽이다: 클라이언트를 `Forwarded` 안에 `for=`로
    담거나, `Forwarded`를 아예 보내지 않고 `X-Forwarded-For`만 쓰면 된다. 헤더만
    보고 프록시의 `X-Forwarded-For`와 클라이언트의 것을 구별할 방법이 없으므로
    폴백과 보장을 동시에 유지할 수는 없다. `X-Forwarded-For`만 쓰는 배포(절대
    다수)는 이 변경의 영향을 전혀 받지 않는다. 계약과 음성·양성 대조는
    `src/magnus_realip.h`, `tests/test-realip.c` 3c절,
    `tests/test-forwarded-xff-fallback.sh`(H1/h2c/h2/H3)에 있다.
  - **관측성(2.46.0~2.47.0)**: (1) 기준 피어가 `trusted_proxies`에 속하고,
    (2) `forwarded_seen`이 참(빈 값·OWS 전용 및
    `forwarded_invalid` 포함)하며, (3) 유효한 `for=` 홉(IPv4·IPv6 모두)이
    산출되지 않은 요청을 `/metrics`의 `magnus_forwarded_unresolved_total`
    카운터(프로세스 전역, H1/h2c/h2/H3 공용; 요청당 1회 래치)와 액세스 로그의
    `forwarded_unresolved=1` 필드로 센다(`client_ip=<addr>` 뒤에 추가해 미표시
    행의 2.45.0 형식 및 `latency_ms=<n> client_ip=<addr>` 파서 호환을 유지).
    2.47.0(RT-76)부터 HTTP/2(`magnus_h2_dispatch()`)는 `nghttp2_session_mem_recv2()`
    실행 중(`h2_in_mem_recv == true`)에는 `NULL` 래치를 넘겨 카운터를 올리지 않고
    스트림이 실제로 커밋될 때(`!h2_in_mem_recv`)만 `&stream->forwarded_unresolved`를
    관측하므로, 동일 TCP 읽기 안에서 `RST_STREAM`·`GOAWAY`·`PROTOCOL_ERROR`·미종료
    EOF로 취소되어 액세스 로그가 남지 않는 스트림의 팬텀 카운터 증가가 발생하지
    않는다. 비신뢰 피어, `forwarded_seen`이 거짓인 요청(`X-Forwarded-For` 단독 실패
    포함), HTTP/1.1 `admin_only`·파싱 단계 실패(`parsed == NULL`),
    HTTP/1.1·HTTP/2 `gate_only`, HTTP/2·HTTP/3 `headers_overflow`는 집계하지
    않는다. 억제된 `X-Forwarded-For` 값 자체는 로그에 남기지 않는다 — 하류
    집계기가 그 값을 주소로 재채택하면 닫은 구멍이 로그 파이프라인에서 재현되기
    때문이다(`tests/test-realip.c` 3d절, `tests/test-forwarded-unresolved.sh`,
    `tests/test-pentest.sh` RT-76).
  - **모집단 축소(2.47.0, cycle0631)**: 잘 형성된 IPv6 `for=` 홉은 — 위
    `magnus_forwarded_unresolved_total` 카운터의 가장 흔한 구성원이었다 — 이제
    해석되므로 그 자체로는 집계되지 않는다. `for=` 부재, 잘못된 포트·따옴표,
    빈 필드, H2·H3의 무효 `Forwarded` 등은 여전히 집계 대상이다. H3에서는
    Shadow 디코더 실패 시 실제 필드가 없어도 `forwarded_seen`과
    `forwarded_invalid`가 설정되므로 위 집계 조건에 해당할 수 있다.
  - **무효 헤더 경계(2.46.0)**: HTTP/2는 요청 `HEADERS` 프레임
    (`NGHTTP2_HCAT_REQUEST`, 트레일러 제외)에 `magnus_h2_on_invalid_header()`
    콜백을 등록해 ① RFC 9113 무효 `forwarded`(앞/뒤 SP·HTAB, OWS 전용,
    VT/FF/DEL 등 금지된 제어 바이트)를 `forwarded_seen`/`forwarded_invalid`로
    래치하고, ② RFC 9113 무효 `x-forwarded-for`는 `magnus_http_collect_field()`로
    빈 목록 요소(`""`)를 추가해(`headers_overflow` 포함) 분할 XFF 체인의
    우측-좌측 역추적을 해당 홉에서 중단시킴으로써(유효한 `Forwarded`는 방해하지
    않음) fail-closed를 유지한다(RT-72). 무관한 무효 필드(예: OWS 전용
    `authorization`)는 기존과 같이 폐기한다.
  - **HTTP/3 Shadow QPACK 전단 검증(2.50.0)**: `libnghttp3` 1.9.0에는
    `nghttp2`의 `on_invalid_header`에 해당하는 콜백도, 무음 폐기를 끄는 설정도
    없다(업스트림 `v1.20.0`까지 동일). RFC 9114 §4.2 / RFC 9110 §5.5 위반 일반
    필드(앞/뒤 SP·HTAB, OWS 전용, `0x00..0x08`/`0x0a..0x1f`/`0x7f` 제어 바이트)는
    `nghttp3_http_on_header()`가 `NGHTTP3_ERR_REMOVE_HTTP_HEADER`를 반환해
    `magnus_quic_http_recv_header()` **전에** 폐기되므로, 2.49.0까지 HTTP/3에서는
    무효 `Forwarded`의 존재(또는 분할 XFF의 무효 홉)를 알 수 없어 클라이언트가
    위조한 `X-Forwarded-For`가 채택될 수 있었다. cycle1831은 이 경계를
    **Shadow QPACK 디코더**로 닫는다: `libnghttp3` 1.9.0이 이미 공개 API로
    내보내는 동일 QPACK 디코더(`nghttp3_qpack_decoder_*`)를 연결마다 하나 더
    생성하고, `magnus_quic_recv_stream_data()`에서
    `nghttp3_conn_read_stream()`이 수락한 바이트를 **같은 순서로** 흘려 보낸다
    (`magnus_quic_shadow_observe()`, `src/magnus_quic.c`). 피어의 QPACK 인코더
    스트림(RFC 9114 §6.2.1 타입 `0x02`)은 `nghttp3_qpack_decoder_read_encoder()`로
    미러링해 동적 테이블을 실제 디코더와 동기화하고, 클라이언트 양방향
    스트림에서는 RFC 9114 §7.1 프레임 스캐너가 GREASE/미지 프레임을 건너뛴 뒤
    **첫 `HEADERS` 프레임만** `nghttp3_qpack_decoder_read_request()`로 디코딩한다
    (트레일러·`DATA`는 보지 않으므로 H2의 `NGHTTP2_HCAT_REQUEST` 격리와 동일).
    각 필드 값의 유·무효 판정은 `nghttp3_http_on_header()`가 쓰는 바로 그
    `nghttp3_check_header_value()`로 수행한다.
    결과는 `magnus_quic_http_dispatch()` 초입(`magnus_quic_shadow_apply()`)에서
    주소 해석 전에 병합된다. 무효 `forwarded`는
    `forwarded_seen`/`forwarded_invalid` 래치, 무효 `x-forwarded-for`는 와이어
    순서를 보존한 빈 목록 요소(`magnus_http_append_list_field()` 공유, 초과 시
    `headers_overflow` → 431). 이에 맞춰 `SETTINGS_QPACK_BLOCKED_STREAMS`는
    100 → **0**(RFC 9204 §5 초기값이자 `nghttp3_settings_default()` 기본값)으로
    내렸다: 블록된 스트림은 필드 섹션이 와이어 순서를 벗어나 나중에 재생되는
    것이라 단일 패스 Shadow가 미러링할 수 없다(동적 테이블 용량
    `qpack_max_dtable_capacity = 4096`은 그대로이며 삽입도 계속 동작한다).
    Shadow 측 예기치 못한 실패(OOM, 실제 디코더가 수락한 바이트에서의 QPACK
    오류, 디코더 스트림 오버플로)는 `shadow_failed`로 래치되어 그 연결의 이후
    모든 요청을 "해석 불가능한 `Forwarded`"로 취급한다 — 즉 XFF 폴백을 거부하고
    원시 QUIC 피어로 귀속시키는 2.45.0의 fail-closed 규칙 그대로다.
    비어 있는 `valuelen == 0` 또는 RFC 준수 `forwarded`는 종전대로 정상
    전달되어 XFF를 억제하고, 대문자 필드명과 `:forwarded`/`:protocol` 등 미지
    의사 헤더는 여전히 `libnghttp3`가 자체 거부한다. 무관한 무효 필드(OWS 전용
    `authorization` 등)는 Shadow가 `forwarded`/`x-forwarded-for` 외에는 아무것도
    래치하지 않으므로 종전대로 폐기된다(RT-60). 무효 XFF의 빈 요소는 유효한
    `Forwarded`의 우선순위를 바꾸지 않는다. 단, XFF 재구성 중 한도를 넘으면
    주소 해석을 건너뛴다. 회귀 검사는 `tests/test-h3-shadow-qpack.sh`에 있다.
    - **Shadow 관찰자의 단방향 스트림 슬롯(2.51.0, RT-93)**: 피어의 QPACK 인코더
      스트림을 식별하는 데 필요한 것은 스트림 오프셋 0의 스트림 타입 varint
      하나뿐이며, HTTP/3의 타입은 1바이트로 인코딩된다. 그러나 RFC 9000 §16은
      **비최소 인코딩**(같은 값을 2·4·8바이트로 적는 것)을 허용하므로, 그
      varint가 여러 STREAM 프레임에 걸쳐 도착하는 동안만 쓰이는 보류 슬롯
      `shadow_uni_pending[]`이 존재한다. 이 테이블이 가득 차면 `shadow_failed`가
      래치되어 그 연결의 Real-IP 해석이 원시 QUIC 피어로 영구 강등된다
      (fail-closed이므로 위조는 불가능하다). 2.50.0의 슬롯 수는 4였고 주석은
      "8스트림 상한 때문에 도달 불가"라고 적고 있었지만, **5개**의 단방향
      스트림을 열어 각각 8바이트 varint의 첫 1바이트만 보내면 실제로 도달했다
      (RT-93 실측). 강등 자체는 fail-closed지만 신뢰 HTTP/3 프록시의 정당한
      `Forwarded`까지 무시되어 `source_cidr`·레이트리밋·액세스 로그의
      `client_ip`가 전부 피어 주소로 바뀌므로, 2.51.0은 슬롯 수를
      `MAGNUS_QUIC_SHADOW_UNI_PENDING = MAGNUS_QUIC_MAX_UNI_STREAMS`로 묶어
      `initial_max_streams_uni`와 같은 상수에서 나오게 했다. 아홉 번째 단방향
      스트림은 ngtcp2의 스트림 상한이 Shadow에 닿기 전에 거부하므로, 이제
      "도달 불가"는 주석이 아니라 구조적 사실이다(비용: 연결당 +96바이트,
      `magnus_quic.o`의 `.bss` +393,216바이트 = 데맨드-제로 페이지이므로 유휴
      RSS 불변).
- **절단은 fail-closed**. IPv6 홉은 길다(대괄호+포트 포함 최대 47바이트). 결합
  버퍼 `MAGNUS_HTTP_FORWARDED_MAX`(512바이트)를 넘기면 431로 거부하며, 잘린 체인을
  해석하지 않는다. HTTP/2·HTTP/3도 `headers_overflow`로 같은 결론에 이른다.
- **HTTP/3**. QUIC은 PROXY protocol을 받지 않는다. 직접 피어의 IPv4 또는
  IPv6 주소를 사용하며 IPv4 매핑 주소는 IPv4로 정규화한다. 직접 IPv6 피어는
  IPv6 `source_cidr`과 일치할 수 있다. IPv4 피어는 IPv6 범위와 일치하지
  않는다(`tests/test-ipv6-cidr.sh` 6절). 신뢰 L7 프록시가 전달한 IPv6
  `Forwarded`/`X-Forwarded-For` 홉을 채택하면 그 주소로 경로를 판정한다
  (`tests/test-forwarded-ipv6-hop.sh` 5절).
- **PROXY protocol 송신은 IPv4 전용**. 유일한 호출자가 L4 스트림 프록시이고 그
  peer는 구조상 직접 IPv4 TCP peer이므로 `TCP6` 송신 경로는 도달 불가능한 코드가
  된다(`magnus_proxy_proto_build()` 주석 참조).

단위 고정은 `tests/test-ipv6-identity.c`(식별자 파싱·판정, 4절 전달 IPv6 홉
포함), `tests/test-ipv6-cidr.c`(CIDR 문법, 접두 경계 전수, family 교차,
무작위 차등 대조), `tests/test-realip.c`(3b·3e절 IPv6 홉 채택·신뢰 IPv6 티어
주행, 3c·3d절 `Forwarded` 폴백 차단 및 `forwarded_unresolved` 집계), 유선
고정은 `tests/test-ipv6-realip.sh`(H1/h2c/h2/H3 위조 매트릭스, 액세스 로그
귀속, rate limit 버킷), `tests/test-ipv6-cidr.sh`(H1/h2c/h2/H3 `source_cidr`
음성·양성 대조, IPv6 `trusted_proxies`, 잘못된 표기의 기동 거부),
`tests/test-forwarded-xff-fallback.sh`(H1/h2c/h2/H3 폴백 차단),
`tests/test-forwarded-unresolved.sh`(H1/h2c/h2/H3 `/metrics` 카운터·액세스 로그
플래그·신뢰 게이트·IPv6 양성 대조), `tests/test-forwarded-ipv6-hop.sh`(H1/h2c/
h2/H3 전달 IPv6 홉 채택, 신뢰 경계, 신뢰 IPv6 티어, `source_cidr`, 카운터,
`/64` 버킷)이다.

### HTTP/3 빌드 축 (`HTTP3=on|off`, 2.52.0 / cycle0231 RT-98)

`make HTTP3=off`는 `src/magnus_quic.c` 대신 fail-closed 스텁
`src/magnus_quic_stub.c`를 컴파일하고 `-DMAGNUS_NO_HTTP3`를 추가한다. 이
빌드에서 QUIC을 요구하는 모든 경로는 거부된다: `quic_listen`,
`quic_max_connections`(`magnus_config_load()`, 즉 `magnus`·`magnusd`·
`magnusctl check`가 공유하는 같은 파서 — 따라서 CLI·`--config`·SIGHUP
리로드·`magnusd`의 `RELOAD`/`UPGRADE` 전부 동일하게 거부되며 감사 로그에
`result=rejected`로 남는다)와 `--quic-port`(`main()`의 인자 파서, 평문 CLI는
축을 명시하는 전용 메시지로, `--config` 모드는 허용 플래그 목록에서 제외로).
드레인·종료 경로는 QUIC 항이 상수 0인 것 외에는 동일하며, 워커 크래시 시
`magnusd`는 적용된 해시와 대조한 last-good 스냅샷을 **먼저 복원한 뒤**
재기동하므로 운영자가 설정 파일에 남겨 둔 QUIC 키가 서비스를 영구히
기동 불가 상태로 만들지 않는다.

두 가지를 이 축에 명시적으로 고정한다.

- **번역 단위와 매크로는 하나의 결정이다.** 위의 모든 거부는 링크된 QUIC
  번역 단위가 아니라 `MAGNUS_NO_HTTP3` **매크로**를 본다. Makefile은 소스
  파일 선택과 `-D`를 서로 다른 두 줄에서 설정하므로 둘이 어긋난 트리는
  "ngtcp2/nghttp3 의존성을 전부 안고도 HTTP/3를 단 한 바이트도 못 내보내는
  빌드"(실물 TU + `-D`)이거나 "`quic_listen`을 받아들이고 자신을 HTTP/3
  가능으로 보고한 뒤 기동만 거부하는 빌드"(스텁 TU + `-D` 누락)가 된다.
  양쪽 모두 이제 **컴파일 오류**다(각 `.c` 상단의 `#error`).
- **`/metrics`의 `magnus_http3_supported`.** `magnus_quic_retry_total`,
  `magnus_quic_migration_total`, `magnus_quic_connections_active` 셋은
  HTTP3=off 빌드에서 평탄한 0이고, 이는 클라이언트가 HTTP/3를 쓰지 않는
  HTTP3=on 빌드의 출력과 바이트 단위로 동일하다. `packaging/`이 기본 패키지
  (HTTP3=off, `/usr/sbin`)와 `magnus-http3` 서브패키지(HTTP3=on,
  `/usr/libexec`)를 하나의 systemd 유닛 + drop-in으로 교체하도록 배포하면서
  "HTTP/3 트래픽이 0이 됐다"와 "HTTP/3 바이너리가 교체돼 사라졌다"를
  구별할 수단이 `/metrics`·`/healthz`·`magnusctl status`·`magnus --version`
  어디에도 없었다. `magnus_http3_supported`(on=1, off=0, `MAGNUS_HTTP3_
  SUPPORTED`, `src/magnus_quic.h`)가 그 구별이며, 런타임이 아닌 **빌드**
  속성이라 `quic_listen` 없이 기동한 HTTP3=on 바이너리에서도 1로 참이다.
- **스텁의 fail-closed 보고.** `magnus_quic_init()`/
  `magnus_quic_create_listener()`는 `errno = ENOTSUP`과 함께 `-1`을
  반환하면서 stderr에 축을 명시하는 진단을 출력한다(`magnus_quic.h`의
  "message already on stderr" 계약). 이전에는 init 스텁이 조용히 `-1`을
  반환했고 `main()`의 해당 분기에도 진단이 없어, 그 조합은 `magnusd`가
  이유 없이 "REJECTED candidate startup/hash failed"로 보고하는
  cycle0431 L-3과 같은 형태였다.

고정 테스트는 `tests/test-pentest.sh`의 RT-98(스텁/실물/헤더 심볼 집합 3중
일치, 양방향 컴파일 오류, 스텁 진단·`ENOTSUP`, `magnus_http3_supported 1`
양성 대조)과 RT-99(동일 설정·키·플래그를 HTTP3=on 빌드가 수락하고 실제로
UDP 리스너를 바인드한다는 음성 대조), 그리고 off 전용 반쪽인
`tests/test-http3-off.sh`(링커 의존성 부재, `magnus_http3_supported 0`,
거부 매트릭스 전수, 드레인 조기 종료·행 양방향, `magnusd` 게이트·롤링
교체·크래시 롤백, 잔류 프로세스 0)이다. 후자는 `make test`가 off에서
`test-pentest.sh`·`test-h3-connection-close.sh`·`test-h3-shadow-qpack.sh`를
전부 SKIP하기 때문에 필요하며 `tests/test-core.sh`의 off 분기가 구동한다.

### 인증과 정책 훅

정상 디스패치에서 H1은 요청률 제한 후 타깃 검증과 라우트 결정을 수행한다.
H2와 H3는 라우트 결정을 먼저 하고 요청률 제한을 검사한다. 세 경로 모두
`ROUTE` 훅이 통과하면 `AUTH`를 실행하고, `AUTH` 직후 모든 디스패치 분기
(`gate_only`, `route_denied`, 메서드 검사, `/healthz`, `/metrics`, admin,
gRPC, FastCGI/SCGI/uwsgi, 캐시, WebSocket, 역프록시) 앞에서 결함
`Authorization`(`magnus_http_auth_malformed()` — 중복·빈 값·OWS 전용·허용 외
바이트·길이 초과)을 공통 400으로 거부한 뒤 각 분기로 들어간다. 등록된 AUTH
훅이 먼저 거부 판정을 내린 경우에는 훅의 응답이 유지된다. 단, h2/h2c/H3에서
OWS 전용 `Authorization` 필드는 `nghttp2`/`nghttp3`가 일반 헤더 콜백 전에
제거하므로 헤더가 없는 요청으로 전달된다(H2의 `magnus_h2_on_invalid_header()`와
2.50.0의 H3 Shadow QPACK 관찰자는 둘 다 `forwarded`/`x-forwarded-for`만
래치하고 `authorization`은 의도적으로 폐기한다 — Shadow 도입 후에도 이 계약은
그대로다; HTTP/1.1과 `Upgrade: h2c` 스트림 1은 400).
조기 거부나 요청률 제한으로 이미 응답한 경우에는 `ROUTE`와 `AUTH` 두 훅을
실행하지 않는다. `/healthz`와 `/metrics`의 요청률 제한 면제는 AUTH에 적용되지
않는다. H1 admin 채널과 H1·H2의 `gate_only`는 설정 라우트 매칭을 생략해도
ROUTE와 AUTH를 거친다. H3에는 이 두 전용 채널이 없다.
`gate_only`의 GET/HEAD 본문 거부(400)는 경로와 무관하다. H1은 양수
`Content-Length`를 AUTH 전 파서에서 거부하고 H2는 AUTH와 자격증명 검사 후
게이트 분기에서 양수 길이 선언이나 본문 수신을 검사한다. 게이트에서 본문 없는 `GET`/`HEAD /healthz`에
200(드레인 중 503), 그 외에는 403을 반환한다.

AUTH 직전에 유효 호스트, 유효 클라이언트 주소(IPv4 또는 IPv6 리터럴 —
위 IPv6 절 참조), 설정 순서 기준 라우트 인덱스(`route_index`: 0부터 시작,
매칭 없음·매칭 생략은 −1), 매칭 라우트의 `name=`(`route_name`: 미지정·매칭
없음·매칭 생략은 `""`)을 주입한다. 라우트 식별자(`magnus_phase_route_identifier()`)는
`route_name`을 우선하고 이름이 없을 때만 `#<인덱스>`로 폴백한다(매칭 없음은 `-`).
`name=`은 1~63바이트(`[A-Za-z0-9][A-Za-z0-9_.-]*`)이며 잘못된 형식이나 설정
파일·`--route` 간 대소문자 구분 정확 일치 중복은 설정 오류로 거부한다.
리터럴 `/proxy`가 활성화되어도 설정 테이블을 검사하며 첫 일치 항목의 인덱스와
이름을 사용한다.
`has_credential`은 `Authorization`이 하나이고 값이 `proxy_fields` 전달 한도
내(최대 4078바이트)이며 SP·HTAB 외 바이트가 하나 이상 있고 ASCII 인쇄 가능
문자(`0x20..0x7E`)와 HTAB(`0x09`)만으로 구성(HTAB 외 C0, DEL, C1, 비-ASCII/유니코드
공백 차단)될 때 참이다. 앞선 다른 헤더의 `proxy_invalid`와 독립적으로 계산하며,
`has_auth`는 일반 헤더 처리에 도달한 모든 `Authorization` 출현에 대해 유지된다(캐시 우회). 토큰 유효성은
검사하지 않으며 자격 증명과 쿠키 값은 뷰에 담지 않는다.

AUTH 훅은 동기 셀 호출 없이 우선순위 순으로 실행한다. 첫 거부 시
`request->status`의 401·403·404·429·503을 사용하고 나머지는 500으로 처리한다.
`make PROFILE=default`와 `off`는 AUTH 훅이 없어도 기동하며 등록된 훅은 실행한다.
`required`는 AUTH 훅이 하나도 없으면 리스너·소켓 생성(`--port`, `--admin-socket`,
`--upgrade-socket`, `--gate-socket`, `--inherit-fd`)과 준비 완료 통지·리액터
진입 전에 기동을 거부하며(포트 바인드나 기존 Unix 소켓 unlink 없음), 미정의
프로필 열거값도 `magnus_phase_profile_check()`에서 fail-closed로 거부한다.
기본 제공 훅 집합에는 AUTH 훅이 없다. 세부 계약은 [인증 단계](auth-phase.md)를 참조한다.

## Control plane

`magnusd_ctl_execute_line()`/`magnusd_ctl_service_slot()`은 제어 명령 한 줄에서 NUL과 버퍼 초과(개행 제외 최대 `MAGNUS_CONFIG_PATH_MAX + 15`바이트)를 거부한다.
제어 연결은 `SO_PEERCRED` 조회에 성공하고 PID가 양수이며 피어 UID가 자신의 유효 UID와 같은 경우에만 처리한다.
`STATUS`, `RELOAD`, `DRAIN`, `SHUTDOWN`은 뒤에 공백만 붙어도 거부한다.
`UPGRADE`는 인자를 생략하거나 경로 하나를 지정할 수 있다. 빈 인자와 공백·탭·CR 및 제어 문자가 포함된 인자는 거부한다.

`magnusd`는 설정 파일을 검증하고 데이터 플레인 교체를 감독한다. 기동 시 제어
소켓이나 `.log`/`.dns`/`.health` 셀 소켓(다중 워커 `--workers N`에서는 각
워커의 `.w<번호>` 제어 소켓과 `.w<번호>.log`/`.dns`/`.health` 셀 소켓)에
이미 살아 있는 리스너가 있으면(`magnusd_unix_socket_live()`) 워커 포크·복구본
덮어쓰기·셀 기동·소켓 unlink 전에 기동을 거부한다. 제어 소켓 명령 수신
(`magnusd_ctl_accept_round()`/`magnusd_ctl_service_slot()`)은 비차단 다중
클라이언트 `poll()` 테이블(최대 32슬롯)로 동작하며, 제어 소켓의
`listen()` 백로그는 그 테이블을 **두 배로 덮는 64**다(`MAGNUSD_CTL_BACKLOG`,
`_Static_assert`로 `2 * MAGNUSD_CTL_MAX_CLIENTS` 이상을 강제). 백로그가
테이블보다 작으면 테이블이 흡수하도록 설계된 버스트를 커널이 먼저 거부해
아래의 축출 정책이 실행될 기회조차 없다 — 그리고 AF_UNIX에서 수락 큐 포화는
TCP의 "SYN 재전송" 같은 연성 조건이 아니다: `unix_stream_connect()`는
**비차단** 피어의 `connect()`를 즉시 `-EAGAIN`으로 실패시키고 **차단** 피어만
대기시킨다. `magnusctl`은 타임아웃 없는 차단 소켓으로 접속하므로
(`magnusctl_connect()`, `src/magnusctl.c`) 큐가 가득 차면 단지 기다릴 뿐이지만,
비차단 감독/모니터링 클라이언트는 실제 거부와 구분할 수 없는 `EAGAIN`을 받는다.
백로그 16(= 천장 17개)이던 cycle0631 이전에는 32슬롯 테이블을 겨냥한 34피어
버스트가 부하 없이도 25회 중 3회 `EAGAIN`에 걸렸다(`magnusd`를 `SIGSTOP`으로
멈춘 상태의 천장 실측: 17 → 64). 고정은 `tests/test-pentest.sh` RT-105. 각 슬롯은 개행(`\n`)으로
종결된 단일 행만 실행하고 내장 `NUL` 바이트·버퍼 초과(272바이트 이상)·단조
시계 기준 행 전체 2초 마감 초과·개행 전 EOF를 모두 오류
(`ERROR ...`)로 거부한다. 느린 명령 수신 중에도 다른 슬롯과 감독 틱을
처리한다. 32슬롯이 모두 사용 중이면 **수락 후** 250ms 이상 지난 연결 중
가장 오래된 것을 `ERROR command timeout`으로 종료한다. 해당 연결이 없으면
신규 연결에 `ERROR server busy`를 보낸다. 행 마감은 수락 시각 기준이며
부분 수신으로 연장되지 않는다. 응답 송신은 `MSG_DONTWAIT`를 쓴다. 감사 로그에
작업자, 작업과 설정 해시, 결과를 기록한다. 복구용 설정은 기본적으로 `<설정 경로>.last-good`에
임시 파일과 `rename()`으로 저장하며 `--rollback-path`로 위치를 지정할 수 있다. 다중 워커에서는 이 경로에 워커별 `.w<번호>` 접미사를 붙인다.

`magnusctl reload --config <라이브> <스테이징>`은 스테이징 내용을 라이브 설정
경로에 덮어쓴 뒤 `RELOAD`를 보내고, `OK`/`ROLLED_BACK`이 아닌 응답이나 응답
부재에서는 덮어쓰기 **직전에 떠 둔 스냅샷을 되돌린다**(cycle2031 F-11 — 되돌리지
않으면 디스크의 설정이 magnusd가 적용한 적 없는 설정을 주장해 실제 실행 중인
magnus와 어긋난다). 두 파일이 **같은 파일**이면(평범한 같은 경로, 어느 방향의
심볼릭 링크든, `../` 상대 경로 표기, 하드 링크 모두) 스테이징을 거부한다 —
비교는 이름이 아니라 **열린 기술자의 `dev`/`ino`** 로 하므로 표기법으로는
우회되지 않는다(실측 고정: `tests/test-pentest.sh` RT-109 A절).

cycle1031 RT-109은 그 거래의 나머지 절반을 맞췄다. 전환 전 스테이징 쓰기는
`fopen(config_path, "wb")`로 심볼릭 링크를 **따라가** 링크의 대상에 내용을
넣는(즉 `/etc/magnus/magnus.conf`를 버전 관리 파일에 링크해 둔 운영자가
기대하는 동작) 반면, 롤백은 임시 파일을 `rename()`으로 덮으므로 **링크 자체를
교체**했고 `has_previous == false` 분기의 `unlink()`도 대상이 아니라 링크를
지웠다. 그래서 **실패한 리로드** — 아무 일도 없어야 할 유일한 경우 — 가 두 가지
손상을 남겼다(실측: `live.conf -> real.conf`, 응답하지 않는 magnusd): `live.conf`가
예전 설정을 담은 **일반 파일**로 돌아오면서 운영자의 심볼릭 링크가 조용히
사라지고, `real.conf`에는 **거부된 스테이징 설정이 그대로 남았다**. 다음 리로드는
새로 생긴 일반 파일을 스냅샷하므로 그 어긋남은 영구적이고 보이지 않게 된다.
이제 롤백 대상 경로를 `realpath()`로 해석해(모든 경로 요소와 `../` 표기 포함,
`magnusctl_resolve_staged_target()`) 스테이징 쓰기와 **같은 파일**에 되돌리므로 두
동작이 구성상 대칭이다. 해석에 실패하면(파일 부재, `PATH_MAX` 초과) 운영자가 준
경로를 그대로 쓴다 — 전환 전 동작이며 더 나빠지지 않는다.


### 기동·리로드·재기동 중 종료 신호 (cycle1631 / cycle1831)

`magnusd`는 **첫 `fork()` 이전에** `SIGHUP`/`SIGINT`/`SIGTERM`/`SIGCHLD` 핸들러를 설치하고(단일 인스턴스는 셀 스폰 직전, `--workers N` 런처는 워커 스폰 루프 직전), 모든 `fork()` 창에서 세 종료 신호를 블록한 뒤 자식에서 기본 동작(`SIG_DFL`)으로 복원하고 해제한다. 첫 `fork()` 이후부터 감독 루프 진입까지는 각 단계가 `magnusd_running`을 다시 확인하고, 신호가 와 있으면 `magnusd_startup_abort()`(런처는 `fail:` 경로)로 **이미 스폰한 것만 정상 종료 순서대로 정리한 뒤 0으로 종료**한다. 감독 중에도 `wait_io()`·`magnusd_wait_healthy()`·`replace_worker()`·`magnusd_supervise_cell()`·크래시 재기동 경로 및 런처 리스폰 루프가 `!magnusd_running`을 즉시 확인해 종료 신호 이후 신규 셀·워커 스폰이나 5~14초 지연을 차단하며, 롤링 `RELOAD`/`UPGRADE`로 드레인 중인 이전 `magnus` 워커 PID도 `magnusd_draining_pids[]`로 추적해 `magnusd_stop_all()`에서 함께 정지·회수한다(종료 시 고아 `magnus` 잔류 방지). 이전에는 핸들러가 셀 3개와 magnus 자식을 모두 포크하고 헬스 대기까지 끝난 **뒤에** 설치되어, 그 창에 `kill -TERM` 하나면 `magnusd`만 즉시 죽고 포크된 셀·magnus·워커 트리가 포트와 셀 소켓 경로를 쥔 채 init의 고아로 남았다.

`magnusd`에서 `SIGHUP`은 `SIGINT`·`SIGTERM`과 마찬가지로 종료를 요청한다. 설정 교체는 제어 명령 `RELOAD`로 요청한다.

셀과 워커는 부모가 갑자기 종료될 때 SIGTERM을 받도록 `PR_SET_PDEATHSIG`를 설정한다. 설정 성공 직후 `getppid()`로 부모가 이미 바뀌었으면 즉시 종료한다. 데이터 플레인 `magnus`에는 이 설정을 적용하지 않는다. 회귀 방어는 `tests/test-shutdown-race.sh`(기동 중 `SIGTERM`/`SIGINT` 스윕 60회, 고아 0 고정)가 맡는다.

### 상속 파일 기술자 정리 (cycle0631 RT-121)

`magnus`와 `magnusd`는 **`main()`의 첫 동작으로** 자기가 직접 만들지 않은
fd 2 초과의 모든 기술자를 닫는다(`magnus_fdguard_close_inherited()`,
`src/magnus_fdguard.c`). 이전에는 둘 다 기동시킨 셸·배포 스크립트·CI 하네스가
`FD_CLOEXEC` 없이 열어 둔 것을 **프로세스 수명 내내** 그대로 쥐고 있었다.

실측(기동 전): `exec 9>/tmp/deploy.lock` 후 `magnus --port 8080 --root ...`를
띄우면 `/proc/<pid>/fd`에 `9 -> /tmp/deploy.lock`과 `10 -> /dev/zero`가 서비스
중에도 남아 있었고, `magnusd` 트리에서는 감독자 자신이 같은 두 기술자를 계속
쥐고 있었다. 결과는 **자원을 연 쪽이 죽어도 풀리지 않는다**는 것이다 —
`flock(2)` 참조는 열린 파일 서술자(open file description)에 있으므로 그 서술자를
가진 모든 프로세스가 잠금을 살려 둔다. 이 프로젝트의 49라운드 사고가 바로 그
형태다: `flock -c 'make test'` 아래에서 시작된 잔류 프로세스 5개가 스위트
잠금 파일을 쥔 채 남아, 이미 종료된 홀더의 잠금을 다음 `make test`가 22분간
기다렸다. 운영에서는 배포 스크립트의 잠금, 언마운트가 막히는 로그 파일,
다음 릴리스가 다시 바인드하지 못하는 소켓이 같은 부류다.

cycle1431 W-1은 이 문제의 **전파** 절반만 막았다 — 상속된 기술자에
`FD_CLOEXEC`를 찍어 `magnusd` 아래의 워커·magnus 자식·셀 3개로 번지는 것은
멈췄지만, 감독자 자신은 계속 쥐고 있었고 직접 기동한 `magnus`는 아예 대상이
아니었다. RT-121은 표시 대신 **닫는다**.

의도적으로 넘긴 기술자는 **argv에서 먼저** 식별해 유지한다(일반 옵션 파싱은
설정 파일을 읽고 첫 호스트명 해석까지 시작하므로, 그 시점이면 지켜야 할
기술자가 이미 닫혀 있다):

| 기술자 | 넘기는 쪽 | 유지 근거 |
| --- | --- | --- |
| `magnus --gate-fd <n>` | `magnusd_spawn_child_from()`이 감독 게이트 소켓을 fd 3에 `dup2()`하고 `FD_CLOEXEC`를 해제 | 닫으면 무중단 업그레이드(`magnusctl upgrade`)가 전부 실패 |
| `magnus --ready-fd <n>` | 외부 감독자의 준비 통지 파이프 쓰기단 | 닫으면 후보가 "준비됨"을 알릴 방법이 사라짐 |
| `magnusd --log-cell\|--dns-cell\|--health-cell <path> <n>` | 셀 하트비트 socketpair 한쪽 (`magnusd_spawn_cell()`) | 닫으면 셀이 기동하지 못함 |
| `magnusctl` — 없음 | 이 제품은 `magnusctl`에 번호로 fd를 넘기지 않는다 | 유지 집합이 비어 있는 것이 단순화가 아니라 계약이다 |

사전 스캔은 argv를 그대로 훑으므로 **과잉 일치**할 수 있고(경로 인자가
우연히 `--ready-fd`와 같은 문자열일 때), 과잉 일치는 "기술자 하나를 더
열어 둔다" = RT-121 이전 동작이므로 안전한 방향이다. 반대로 **과소 일치**는
감독자가 필요로 하는 기술자를 닫으므로 허용되지 않는다. cycle1231 RT-122가
고친 것은 전자가 후자로 뒤집히는 유일한 경로다: 유지 집합은 유한한데
`keep[]`를 **앞에서부터** 채우고 가득 차면 그 뒤의 일치를 전부 버렸으므로,
기술자 플래그가 `MAGNUS_FDGUARD_MAX_KEEP`(8)회를 넘겨 등장하는 명령줄은
**마지막 occurrence**를 닫았다 — 이 트리의 모든 옵션 파서가 반복된 플래그를
해석하는 바로 그 값이다. 2.66.0 실측: 진짜 `--ready-fd` 앞에 미끼 8개를 둔
`magnus`는 포트를 바인드하고 `200`을 서비스하면서 감독자의 준비 통지
파이프는 닫아 버려, 감독자는 준비 바이트 대신 EOF를 읽고 "기동 실패"로
결론지을 수밖에 없었고 — 동시에 미끼 8개는 프로세스 수명 내내 열린 채
남았다. 이제 중복은 접히고, 가득 찬 집합은 **가장 오래된** 항목을 밀어내며,
`magnus_fdguard_close_inherited()`의 정규화도 같은 규칙(뒤에서부터 삽입)으로
맞췄다.

`magnusctl`은 RT-121에서 빠져 있었다(제어 명령은 짧으니 문제없다는 판단).
그러나 `magnusctl_command()`는 한 줄을 보낸 뒤 `SO_RCVTIMEO` 없이
`recv(2)`에서 블로킹하므로, 응답을 영영 보내지 않는 제어 소켓 — 후보
헬스 대기 중에 멈춘 `magnusd`, `SIGSTOP`된 `magnusd`, 또는 그 경로를 쥔
같은 uid의 아무 프로세스(`magnusctl_connect()`의 `SO_PEERCRED` uid 검증은
이들을 모두 통과시킨다) — 앞에서 운영자가 명령을 띄워 둔 만큼 그대로 멈춰
있는다. 2.66.0 실측: 받기만 하고 답하지 않는 소켓에 건 `magnusctl status`가
4.5초 뒤에도 살아 있으면서 호출자의 배포 잠금을 fd 9에 쥐고 있었다 —
라운드 49와 정확히 같은 형태다. 게다가 `magnusctl`은 배포 스크립트,
systemd `ExecStartPre=`, 그리고 이 프로젝트 자신의
`flock -c 'make test'` 하네스가 **잠금 안쪽에서** 실행하는 바로 그
바이너리다. 이제 `main()` 첫 줄에서 빈 유지 집합으로 스윕한다.

**리스닝 소켓은 번호로 상속되지 않으므로 예외 대상이 아니다.** 무중단 핸드오프
(`--inherit-fd <path>`)는 후임이 스스로 접속한 Unix 소켓에서 `SCM_RIGHTS`로
받으므로 그 기술자는 이 정리 이후에 **이 프로세스 안에서** 만들어진다.
systemd 소켓 활성화도 없다 — `.socket` 유닛을 배포하지 않고 두 바이너리 어느
쪽도 `LISTEN_FDS`/`LISTEN_PID`를 읽지 않는다(`packaging/systemd/magnusd.service`는
`Type=simple`). 활성화를 도입한다면 fd `3..3+LISTEN_FDS-1`을 위 표에 추가해야
한다. 그 전까지 그 범위를 남겨 두는 것은 이 프로세스가 영원히 서비스하지 않을
소켓을 쥐고 있는 것과 같다.

구현은 `close_range(2)`(Linux 5.9+, glibc 2.34+)를 `syscall()`로 직접 호출해
유지 집합 사이의 구간마다 한 번씩 쓴다. **어떤 실패에서도** 폴백한다 —
`ENOSYS`만이 아니다: `packaging/systemd/magnusd.service`는
`SystemCallFilter=@system-service` + `SystemCallErrorNumber=EPERM`으로 동작하므로
`close_range`가 systemd 자신의 `@default` 집합에 들어가기 전 버전의 호스트는
`ENOSYS`가 아니라 `EPERM`을 돌려준다. 1차 폴백은 `/proc/self/fd` 순회(열린
기술자만 정확히 닫는다), 2차는 `RLIMIT_NOFILE`까지(상한 262144) 유계
`close()` 루프다. 세 경로 모두 멱등이므로 부분 성공 후 폴백해도 결과는 같다.
2차 폴백의 상한은 cycle1231 RT-122에서 **소프트 리밋이 아니라 하드 리밋**
기준으로 바뀌었다: `setrlimit(2)`는 이미 열린 기술자를 닫지 않으므로,
fd 5000을 연 뒤 자기 소프트 리밋을 1024로 낮추고 `exec()`한 부모는 그
기술자를 **열린 채 5000번 그대로** 물려주는데, `rlim_cur` 기준 상한은
`3..1023`만 훑고 그것을 쥔 채로 남겼다. 최악의 비용은 변하지 않는다
(`MAGNUS_FDGUARD_BRUTE_MAX`가 여전히 상한이고, 소프트 리밋이 이미 그
상한 이상인 호스트와 같은 횟수다).

같은 라운드의 CLOEXEC 감사에서 네 곳을 고쳤다. 모두 "fd는 멀쩡히 동작하다가
무언가가 `exec()`하는 순간에만 새는" 종류라 실행만으로는 보이지 않는다:
`dup(2)`는 `FD_CLOEXEC`를 **절대 복사하지 않으므로** 정적 파일 경로의
문서 루트 복제(`magnus.c`)를 `F_DUPFD_CLOEXEC`로, `mkstemp(3)`도 설정하지
않으므로 복구본·스테이징 임시 파일(`magnusd.c`/`magnusctl.c`) 두 곳을
`mkostemp(O_CLOEXEC)`로, `SOCK_CLOEXEC`가 빠져 있던 QUIC/HTTP/3 리스너
소켓(`magnus_quic.c`)을 나머지 전부와 같은 형태로 맞췄다. 회귀 방어는
`Makefile`의 `test` 타깃이 `dup(`/`mkstemp(`/CLOEXEC 없는 `socket(`를 금지하는
소스 검사로, 동작 쪽은 `tests/test-fd-inherit.sh`가 맡는다.
cycle1231 RT-122는 그 소스 검사가 `socket` 바로 뒤에 `(`를 요구하는 탓에
`socketpair(2)`를 **한 번도 보지 않았다**는 점을 추가로 막았다(현재 두
호출부는 모두 올바르지만, `socketpair()`가 만드는 것은 하필 `magnusd`가
의도적으로 **아래로 넘기는** 유일한 기술자다). `accept4()`는 호출부 5곳 중
3곳이 플래그를 다음 줄로 넘기므로 한 줄 `grep`으로는 거짓 양성 아니면
거짓말밖에 되지 않아 의도적으로 고정하지 않고, 동작 쪽(`tests/
test-fd-inherit.sh` D 구간이 살아 있는 감독 트리의 모든 프로세스에 대해
`/proc`를 훑는다)에 맡긴다.

cycle1231 RT-122가 추가한 테스트는 세 갈래다. `tests/test-pentest.sh`의
**RT-122** 한 케이스가 A/B(유지 집합 축출과 중복 접기), C(블로킹 중인
`magnusctl`), D(`close_range(2)`를 `EPERM`으로 답하는 seccomp 필터 아래에서
`/proc/self/fd` 폴백이 실제로 도는 것 — 배포되는 systemd 하드닝과 같은
형태다)를 모두 담고, 백서 쪽은 `tests/test-fdguard.c`가 두 폴백과 유지 집합
정규화를 직접 호출해 검증한다(RT-121 당시 두 폴백은 어떤 호스트의 어떤
테스트에서도 **한 번도 실행된 적이 없었다**). 음성 대조: 수정 전 트리에서
RT-122 A는 "준비 파이프가 바이트 없이 EOF", C는 "fd 6에 호출자의 잠금을
쥐고 있음"으로 실패하고, `tests/test-fdguard.c`는 과잉 유지 집합 구간과
소프트 리밋 상한 구간에서 각각 단언에 걸린다.

## 기본 보안 원칙과 배포 목표

- non-root worker와 읽기 전용 root filesystem
- 관리 API와 트래픽 listener 분리
- 관리 명령은 Unix 소켓으로 전달하고 `magnusctl check`는 로컬에서 검증
- 비밀값은 설정 문서에 저장하지 않고 참조만 저장
- 설정 재적용 시 후보 검증과 복구본 저장 후 활성화하고 결과를 감사 로그에 기록
- 모듈 ABI와 upstream 버전을 release manifest에 고정
