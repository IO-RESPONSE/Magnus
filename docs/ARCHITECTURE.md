# Architecture

```text
Operator / CI
     |
 magnusctl ------ Magnus Console
     |                 |
     +------ magnusd ---+
                |
       validate / render / reload
                |
         Magnus data plane
                |
       upstream applications
```

## Data plane

독립 C17/epoll 엔진으로 구성한다. 요청 처리는 관리 데몬과 분리하여 제어 영역
장애가 기존 트래픽 처리에 영향을 주지 않게 한다.

### Magnus Phase Engine

Magnus 모듈은 공통 SDK를 통해 ingress, response, log phase에 handler를 등록한다.
handler는 priority 순서로 실행되며 event loop 안에서 blocking I/O 없이 동작해야
한다.

```text
request → ingress hooks → route/content → response hooks → log hooks
```

첫 내장 hook은 32자리 request ID를 만들고 response에 engine과 phase 정보를
기록한다. 이후 admission, identity, cache, routing과 audit handler를 같은 chain에
추가한다. FastCGI/SCGI/uwsgi 게이트웨이의 정상 응답과 502/504 실패 경로 모두
`magnus_phase_request_begin()`으로 실제 메서드·경로·request ID를 채운 뒤
`RESPONSE` 차단 게이트와 `LOG` 훅을 거친다.

### 프로토콜 패리티 원칙

- **HEAD 본문 금지 (RFC 9110 §9.3.2)**: 정적·프록시·캐시·게이트웨이 성공/차단/502/504 및 HTTP/1.1 조기 거부 경로(400/413/414/429/431/500/505) 전반에서 `HEAD` 응답은 본문 바이트를 송신하지 않는다. WebSocket 업그레이드(`Upgrade: websocket`)는 RFC 6455 §4.1/§4.2.1에 따라 HTTP/1.1 `GET` 요청에서 쉼표 구분 토큰(`Upgrade: websocket`, 모든 `Connection` 헤더 중 `upgrade` 토큰), 단일 정규 24문자 Base64(16바이트, 마지막 데이터 문자의 하위 4 패딩 비트 0 + `==`) `Sec-WebSocket-Key`, 단일 `Sec-WebSocket-Version: 13`이 모두 충족된 경우에만 허용되며, `HEAD`/HTTP/1.0/부분문자열(`Connection: not-upgrade`)/비정상 키/누락·비-13 버전 요청은 일반 프록시 경로를 거치고 비-101 응답에서는 클라이언트의 `Connection: close`가 보존된다. 또한 비-WebSocket 프록시 및 FastCGI/SCGI/uWSGI 게이트웨이 경로는 업스트림 `1xx`(100/101 등) 응답을 502로 fail-closed 차단한다. HTTP/1.1·HTTP/2·HTTP/3 프록시 모두 keep-alive 업스트림의 정상 `HEAD` 응답(헤더 후 0바이트 본문)에서 대기하지 않고 즉시 완료한다.
- **GET/HEAD 및 비소비 메서드 본문 즉시 거부**: HTTP/1.1(`Content-Length > 0`), HTTP/2(`DATA` 첫 바이트 / `content-length > 0`), HTTP/3(`DATA` 첫 바이트 / `content-length > 0`) 모두 `GET`/`HEAD`에 비어 있지 않은 본문이 실리면 400으로 거부하며, `/healthz`·`/metrics`의 rate-limit 면제는 본문 없는 정상 `GET`/`HEAD` 프로브에만 한정된다(본문 동반 `GET`/`HEAD` 및 `POST`/`PUT`/`DELETE`/`TRACE` 등 비-GET/HEAD 메서드는 면제 제외). HTTP/2에서도 본문을 소비하지 않는 모든 경로(`GET`/`HEAD`, 정적 파일, `action=deny`, 비허용 메서드, FastCGI/SCGI/uWSGI 505, `/healthz`, `/metrics`)는 `END_STREAM`을 기다리지 않고 첫 비어 있지 않은 `DATA` 바이트 또는 `content-length > 0` 헤더 종료 시점에 본문을 버퍼링하지 않고 즉시 응답을 제출한 뒤, 응답 `END_STREAM` 송신 직후(`magnus_h2_on_frame_send()`) RFC 9113 §8.1에 따라 `RST_STREAM(NO_ERROR)`로 미종료 요청 스트림을 닫는다. 정상 프록시/gRPC `POST` 본문, 0바이트 `DATA`, `content-length: 0`, 트레일러만 있는 요청, 형제 스트림 및 연결 수준 흐름 제어 윈도는 그대로 유지된다.
- **HTTP/3 본문 즉시 거부 시점**: HTTP/3는 어떤 라우트에서도 요청 본문을 소비하지 않으므로 `END_STREAM`을 기다리지 않고 **첫 비어 있지 않은 `DATA` 바이트**(`magnus_quic_http_recv_data()`), 또는 본문이 뒤따라올 예정인 `content-length: > 0` 선언의 **필드 섹션 종료 시점**(`magnus_quic_http_end_headers()`)에 모든 메서드(`GET`/`HEAD` 400, `POST`/`PUT`/`DELETE`/`OPTIONS`/`TRACE` 등 405/505/403/429)를 즉시 디스패치하고, 그 스트림의 **요청 읽기 측만** RFC 9114 §4.1에 따라 중단한다(QUIC `STOP_SENDING`, `H3_NO_ERROR`). 응답 송신 측은 열려 있어 거부 응답이 그대로 전달되며, 본문은 어느 지점에서도 버퍼링하지 않는다. 서버가 유발한 `RESET_STREAM`(`request_read_aborted`/`server_reset`)은 Rapid-Reset 예산(50/s)에 계산하지 않고, 응답을 끝낸 스트림은 bidi 스트림 크레딧을 그대로 보충한다(신규 스트림 100/s 상한과 `H3_EXCESSIVE_LOAD`는 불변). 0바이트 `DATA`와 `content-length: 0` 및 트레일러만 있는 요청은 기존 동작을 유지한다.

- **셀 IPC 및 업스트림 경계 fail-closed**: `magnus_cell_proto` 파서는 거부 시 출력 구조체를 항상 0으로 유지하고 `health` 요청의 `mode`/`expected_status` 교차 규칙(mode 0→0, mode 1→100..599)을 강제한다. `magnusd` 셀 수신 버퍼는 프로토콜 상한 +1 바이트로 확보하여 `SOCK_SEQPACKET` 무음 절단을 차단하고, 데이터 플레인 응답 드레인 루프는 epoll 웨이크업당 64패킷으로 상한을 두며 거부 패킷을 실패 카운터에 기록한다. `Cache-Control`은 병합 전 개별 헤더 단위로 미종료 따옴표를 차단하고 파서에서도 RFC 9110 §5.6.4 따옴표 위치·후행 문자·중복 `=`·비정상 `s-maxage`/`max-age` 구문을 fail-closed 검증한다. PROXY v1/v2 파서는 단일 SP·선행 0 금지·TCP6/v2 주소 길이 및 전송 프로토콜 니블 검증에 더해 v2 TLV 프레이밍(`addr_len - base_addr_len` 정확 소비, `PP2_TYPE_SSL` 5바이트 헤더+단일 깊이 서브-TLV, 단일 `PP2_TYPE_CRC32C` 4바이트 + 헤더 전체 `[0..total_len)`(체크섬 4바이트 0 치환) Castagnoli CRC-32C 실검증, `PP2_TYPE_UNIQUE_ID` ≤128바이트, 미지 TLV 안전 스킵)을 강제하며, 신뢰 프록시 프리앰블 대기 구간은 `EPOLLET`으로 등록해 부분 수신 `MSG_PEEK`의 레벨 트리거 CPU 스핀을 차단하고 완료 시 레벨 트리거(`EPOLLIN | EPOLLRDHUP`)로 복귀한다. FastCGI/SCGI/uWSGI 응답 번역기는 `1xx` 상태 코드, `Status:` 뒤 탭, 콜론 없는 줄·빈 헤더 이름, `HTTP/` 없는 uWSGI `Status:` 강등을 fail-closed 거부한다. `--ready-fd`는 stdio(0..2) 및 `--gate-fd` 충돌을 거부하고, `fastcgi_root`/`scgi_root`/`uwsgi_root`는 어휘 정규화(`/.`, `/..`, `/tmp/..`)와 `realpath()`로 `/` 해석을 차단한다.

- **셀 IPC 단조 시계 (cycle0631)**: 로그·DNS·헬스 셀과 `magnusd` 감독 경로의 모든 타임아웃·데드라인·재시도 간격은 `magnus_cell_now_ms()` / `magnus_cell_now_seconds()`(둘 다 `CLOCK_MONOTONIC`)만 읽는다. 벽시계는 NTP 스텝·`settimeofday()`·VM 스냅샷 복원으로 양방향 임의 이동하므로 **간격이 아니다**: 전환 전 실측에서 `+3600s` 스텝은 DNS 셀의 10초 요청 타임아웃을 1.7초에 발화시켰고(조기 만료), `-3600s` 스텝은 30초 넘게 억제했으며(무기한 연장), 헬스 셀 응답 창은 `(unsigned)(now - since)` 캐스팅 때문에 **양방향 모두** 1.3초에 발화했다. 경과 판정은 `magnus_cell_steady_elapsed()`로 일원화해 부호 있는 산술(오버플로/언더플로 가드 포함)을 쓰고, "아직 측정 없음"은 `MAGNUS_CELL_CLIENT_INIT.last_connect_ms` 및 `magnusd_cell_t.last_spawn_ms`/`killing_since_ms`까지 포함해 모두 `MAGNUS_CELL_STEADY_NEVER` 센티널로 표현한다(단조 시계에서 `0`은 1970년이 아니라 부팅 시각이므로 부팅 1초 미만 구간에서 첫 연결·스폰이 거절되는 문제를 차단). 사람이 읽는 벽시계 표기(액세스 로그 타임스탬프, `magnusd` 감사 로그 `ts=`, `applied_at`)는 날짜이지 기간이 아니므로 그대로 유지한다. `make test`가 `src/magnus_cell.c`에 `time(NULL)`/`gettimeofday`/`CLOCK_REALTIME`이 없는지, 두 tick이 스윕의 벽시계 `now`를 받지 않는지 소스 수준으로 검사한다.
- **데이터 플레인 단조 시계 (cycle0831)**: cycle0631이 셀 IPC에 적용한 규칙을 데이터 플레인 전체로 확장한다. HTTP/1.1·HTTP/2 커넥션 유휴(`MAGNUS_IDLE_SECONDS`), 헤더/본문 단계 슬로로리스 데드라인(`header_deadline`/`body_deadline`), HTTP/2 Rapid-Reset 남용 윈도(`h2_abuse_window_start`), 리버스 프록시·FastCGI·SCGI·uWSGI·gRPC의 connect/read 예산, L4 TCP 스트림 peek/connect/유휴, UDP 세션 유휴, 업스트림/FastCGI 커넥션 풀의 `idle_since`, 그리고 클라이언트 IP별 레이트 리미트 테이블은 모두 `magnus_steady_seconds()`(`magnus_cell_now_seconds()` 위임, `CLOCK_MONOTONIC`)를 읽고 경과 판정은 부호 있는 `magnus_steady_elapsed()`로 통일한다. 전환 전 실측(`LD_PRELOAD` 벽시계 스텝 심, `CLOCK_MONOTONIC`은 통과): `+3600s` 스텝은 10초 헤더 예산 중 8초 지점의 커넥션을 즉시 절단했고(**조기 절단**), `-3600s` 스텝은 30초 유휴 예산을 넘긴 커넥션을 50초가 지나도 회수하지 않았다(**무기한 유지**). 전환 후 같은 스텝에서 각각 `200 OK` 정상 응답과 31.1초 정시 회수로 해소된다. 특히 레이트 리미트 토큰 버킷은 `uint64_t` 밀리초 차분이라 벽시계 역방향 스텝 한 번이 `~1.8e19 ms` 경과로 랩어라운드해 **테이블 내 모든 클라이언트의 버킷을 매 호출 full burst로 리필**(= 유입 레이트 리미팅 무력화)했으므로, 시계 전환과 함께 `magnus_rate_allow()`에 경과 0 하한과 high-water mark 유지를 심층 방어로 넣었다. 벽시계로 남는 것은 **기간이 아닌 값**뿐이다: 액세스 로그·감사 로그 타임스탬프, HTTP `Date`/`Expires`와 캐시의 벽시계→단조 변환(`src/magnus_cache.c`), 그리고 `main()`의 1Hz 스윕 **게이트**(`now != last_sweep`) — 게이트는 "1초가 지났는가"만 답하고 어떤 만료도 거기에 측정되지 않으므로 양방향 스텝의 최대 비용이 스윕 1회 추가/생략이다. `magnus_quic_tick()`에 넘기는 `now`도 벽시계인데, `src/magnus_quic.c` 자체 스트림/커넥션 장부가 아직 `time(NULL)` 기반이라 단조 초를 넘기면 두 시간선을 비교하게 되기 때문이다(HTTP/3 시계는 이번 사이클 조사 범위로만 남김). 회귀 방어는 `make test`의 소스 가드(=`src/magnus.c`의 `time(NULL)` 호출은 정확히 2개, 타임아웃 필드의 벽시계 대입 금지, `(unsigned)(now - ...)` 형태 금지)와 `tests/test-policy.c`의 역방향 스텝 단위 테스트가 함께 맡는다.
- **로그 셀 C1 제어 문자 정책 (cycle0631)**: 액세스 로그는 요청 타깃을 그대로 인용하고 `magnus_http_parse()`는 타깃에서 `< 0x20`과 `0x7f`만 거부하므로, 전환 전에는 `GET /<0x9B>2J`의 원시 0x9B(8비트 CSI)가 로그 셀 stderr까지 그대로 통과했다(실측 확인). 단순한 `0x80~0x9F` 바이트 범위 금지는 **불가능**하다 — 그 범위는 UTF-8 연속 바이트 범위 `0x80~0xBF`의 하위 절반과 정확히 같고 `한`=`EC 95 9C`, `글`=`EA B8 80`처럼 정상 한글·한자·키릴 타깃이 전부 그 바이트로 이루어지기 때문이다. 대신 UTF-8은 자기동기화 접두 부호라는 성질(연속 바이트는 이를 선언한 선두 바이트 바로 뒤에서만 적법하고, 선두 바이트는 `0x80~0xBF`에 없다)을 이용해 **배치를 UTF-8로 주행하며 C1 코드포인트(U+0080~U+009F)로 디코드되는 것만** 거부한다: 어떤 적법 시퀀스에도 속하지 않는 단독 `0x80~0x9F` 바이트(레거시 8비트 C1)와, 같은 코드포인트의 적법 UTF-8 인코딩인 `C2 80 ~ C2 9F`(UTF-8 모드 터미널이 디코드해 CSI로 동작) 두 형태 모두. 제어를 유발할 수 없는 나머지 비정상 UTF-8(떠돌이 `0xA0~0xBF`, `0xC0`/`0xC1`, `0xF5~0xFF`, C1 바이트를 포함하지 않는 절단/서러게이트 시퀀스)은 종전 그대로 통과시킨다 — 규칙은 "C1 코드포인트 금지"이지 "유효한 UTF-8 강제"가 아니며, 후자는 오늘 기록되는 원시 Latin-1/Shift-JIS 타깃을 아무 이득 없이 버린다. 양쪽에서 강제하되 역할이 다르다: **송신자**(코어 `magnus_access_log()`)는 `magnus_cell_proto_escape_log_field()`로 해당 바이트만 퍼센트 인코딩해(`0x9B`→`%9B`, `C2 9B`→`%C2%9B`, 한글은 바이트 그대로) 자기 배치가 거부될 수 없게 하고 — 드롭이 아니라 이스케이프인 이유는 악성 요청 하나가 같은 배치의 다른 요청 로그 최대 8KiB를 날려서는 안 되고, 셀을 쓰지 않는 배포(직접 stderr/파일)도 같은 노출을 갖기 때문이다 — **수신자**(로그 셀)는 C0/DEL과 마찬가지로 배치 전체를 거부한다. 따라서 거부는 여전히 "magnus가 아닌 피어"를 뜻한다.

## Control plane

`magnusd`는 선언형 설정을 받아 임시 파일에 렌더링하고 구문 검사 후 원자적으로
교체한다. 변경 이력, 작업자, 해시와 rollback 지점을 보존한다.

## 기본 보안 원칙

- non-root worker와 읽기 전용 root filesystem
- 관리 API와 트래픽 listener 분리
- Unix socket 우선, 원격 API는 mTLS 적용
- 비밀값은 설정 문서에 저장하지 않고 참조만 저장
- 모든 변경은 검증, 감사 기록, 원자적 반영 순서로 처리
- 모듈 ABI와 upstream 버전을 release manifest에 고정
