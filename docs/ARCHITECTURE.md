# Architecture

```text
Operator / CI → magnusctl check → local config validation
              → magnusctl → Unix socket → magnusd
                                            |
                                  validate / snapshot / reload
                                            |
                                     Magnus data plane
                                            |
                                    upstream applications
```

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
- **GET/HEAD 및 비소비 메서드 본문 즉시 거부**: HTTP/1.1(`Content-Length > 0`), HTTP/2(`DATA` 첫 바이트 / `content-length > 0`), HTTP/3(`DATA` 첫 바이트 / `content-length > 0`) 각각의 본문 거부 분기는 `GET`/`HEAD`에 400을 반환한다. H1은 파서에서 거부하며 H2·H3에서는 요청률 제한·훅 거부·결함 `Authorization` 400·라우트 거부 등이 앞설 수 있고 H2 `gate_only`는 본문 또는 `content-length > 0`을 동반한 `GET`/`HEAD`를 경로와 무관하게 400으로 거부하며, 본문 없는 `GET`/`HEAD /healthz`에 200(드레인 중 503), 나머지 경로/메서드에 403을 반환한다. `/healthz`·`/metrics`의 rate-limit 면제는 본문 없는 정상 `GET`/`HEAD` 프로브에만 한정되며, `/metrics`는 추가로 `--admin-socket` 미설정(= 그 리스너가 실제로 `/metrics`를 응답하는 구성)일 때만 면제된다(cycle1231, 아래 항목)(본문 동반 `GET`/`HEAD`, `POST`/`PUT`/`DELETE`/`TRACE` 등 비-GET/HEAD 메서드, 그리고 HTTP/1.1 `magnus_h1_reject_early()`의 413 포함 모든 조기 거부 경로는 면제 제외). HTTP/2에서도 본문을 소비하지 않는 모든 경로(`GET`/`HEAD`, 정적 파일, `action=deny`, 비허용 메서드, FastCGI/SCGI/uWSGI 505, `/healthz`, `/metrics`(`--admin-socket` 미설정 시))는 `END_STREAM`을 기다리지 않고 첫 비어 있지 않은 `DATA` 바이트 또는 `content-length > 0` 헤더 종료 시점에 본문을 버퍼링하지 않고 즉시 응답을 제출한 뒤, 응답 `END_STREAM` 송신 직후(`magnus_h2_on_frame_send()`) RFC 9113 §8.1에 따라 `RST_STREAM(NO_ERROR)`로 미종료 요청 스트림을 닫는다. 즉시 거부 및 스트림 디스패치 커밋(gRPC 스트리밍 경로 및 선행 프레임이 동시 도착한 `Upgrade: h2c` 스트림 1 포함)은 TLS+ALPN `h2`, `h2c` prior-knowledge, `Upgrade: h2c` 선행 프레임 세 진입점 모두에서 공통 `magnus_h2_mem_recv()`를 통해 `nghttp2_session_mem_recv2()` 반환 직후 `nghttp2`가 큐잉한 제어 프레임을 `magnus_h2_drain_send()`로 먼저 배출한 뒤 `nghttp2_session_want_read()`가 여전히 참인 경우에만 실행된다(반환 후 호출자가 다시 `magnus_h2_drain_send()`로 응답을 송신한다). 따라서 동일 TCP 패킷 내 `content-length > 0` + 0바이트 `DATA` + `TRAILERS(END_STREAM)`(조기 400/405/414/431 및 gRPC 경로 포함), 동시 `RST_STREAM`, `Upgrade: h2c` 뒤 손상된 프리페이스/`RST_STREAM(1)`/`SETTINGS(sid=1)`, `CONTINUATION` 분할 프로토콜 오류, 또는 형제 스트림의 손상된 HPACK 등으로 `nghttp2`가 스트림을 리셋하거나 연결 단위 `GOAWAY`를 큐잉해 응답이 송신되지 않는 경우에도 미송신 응답에 대한 선행 액세스 로그·카운터·레이트 리미트 차감이 남지 않는다. 정상 프록시/gRPC `POST` 본문(동일 패킷 내 첫 `DATA` 청크는 `stream->body`에 버퍼링 후 즉시 `magnus_grpc_stream_attach()`로 릴레이), 0바이트 `DATA`, `content-length: 0`, 트레일러만 있는 요청, 형제 스트림 및 연결 수준 흐름 제어 윈도는 그대로 유지된다.
- **HTTP/3 본문 즉시 거부 시점 및 `libnghttp3` 경계**: HTTP/3는 어떤 라우트에서도 요청 본문을 소비하지 않으므로 `END_STREAM`을 기다리지 않고 **첫 비어 있지 않은 `DATA` 바이트**(`magnus_quic_http_recv_data()`), 또는 본문이 뒤따라올 예정인 `content-length: > 0` 선언의 **필드 섹션 종료 시점**(`magnus_quic_http_end_headers()`)에 모든 메서드(`GET`/`HEAD` 400, `POST`/`PUT`/`DELETE`/`OPTIONS`/`TRACE` 등 405/505/403/429)를 즉시 디스패치하고, 그 스트림의 **요청 읽기 측만** RFC 9114 §4.1에 따라 중단한다(QUIC `STOP_SENDING`, `H3_NO_ERROR`). 응답 송신 측은 열려 있어 거부 응답이 그대로 전달되며, 본문은 어느 지점에서도 버퍼링하지 않는다. 단, `libnghttp3` 설계상 `nghttp3_conn_shutdown_stream_read()`는 진행 중인 `nghttp3_conn_read_stream()`의 동일 버퍼 내 잔여 프레임 루프를 즉시 중단시키지 않고 이후 호출부터 적용되므로, 하나의 QUIC `STREAM` 프레임에 `content-length` 불일치(`HEADERS(content-length > 0)` + 0바이트 `DATA` + `TRAILERS(FIN)`, `HEADERS(content-length > 0)` + 부족/초과 `DATA(FIN)`, 또는 `HEADERS(content-length > 0, FIN)`)가 동시 도착하면 `libnghttp3`가 `FIN` 시점의 길이 불일치를 감지해 연결 오류 `NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING`으로 연결을 종료한다(cycle1431부터 이 종료는 RFC 9114 §8.1 애플리케이션 `CONNECTION_CLOSE`를 **실제로 송신**한다 — 아래 항목)(반면 `HEADERS(content-length > 0)`와 후속 `DATA`/`TRAILERS(FIN)`가 별도 `STREAM` 프레임이나 분리된 UDP 패킷으로 도착하면 첫 프레임 처리 직후 `STOP_SENDING`/`nghttp3_conn_shutdown_stream_read()`가 적용되어 후속 프레임이 폐기되고 연결과 형제 스트림이 유지된다). 이에 대응해 읽기 측 중단(`STOP_SENDING`)은 `nghttp3_conn_read_stream() >= 0` 직후 실행하되 모든 스트림의 실제 HTTP 디스패치는 `ngtcp2_conn_read_pkt()`가 데이터그램 전체를 오류 없이 검증해 `0`으로 반환한 직후(`magnus_quic_flush_pending_dispatches()`, `magnus_quic_flush()` 직전)에 일괄 실행하여, 동시 패킷 길이 불일치나 동일 UDP 패킷 내 형제 스트림의 연결 치명 오류로 연결이 종료되는 경우 선행 스트림의 미송신 응답에 대한 팬텀 액세스 로그·메트릭·`MAGNUS_PHASE_LOG`가 남지 않도록 보장한다. 서버가 유발한 `RESET_STREAM`(`request_read_aborted`/`server_reset`)은 Rapid-Reset 예산(50/s)에 계산하지 않고, 응답을 끝낸 스트림은 bidi 스트림 크레딧을 그대로 보충한다(신규 스트림 100/s 상한과 `H3_EXCESSIVE_LOAD`는 불변). 0바이트 `DATA`와 `content-length: 0` 및 트레일러만 있는 요청은 기존 동작을 유지한다.

- **셀 IPC 및 업스트림 경계 fail-closed**: `magnus_cell_proto` 파서는 거부 시 출력 구조체를 항상 0으로 유지하고 `health` 요청의 `mode`/`expected_status` 교차 규칙(mode 0→0, mode 1→100..599)을 강제한다. `magnusd` 셀 수신 버퍼는 프로토콜 상한 +1 바이트로 확보하여 `SOCK_SEQPACKET` 무음 절단을 차단하고, 데이터 플레인 응답 드레인 루프는 epoll 웨이크업당 64패킷으로 상한을 두며 거부 패킷을 실패 카운터에 기록한다. `Cache-Control`은 병합 전 개별 헤더 단위로 미종료 따옴표를 차단하고 파서에서도 RFC 9110 §5.6.4 따옴표 위치·후행 문자·중복 등호를 검사한다. 수명 계산 시 잘못된 `s-maxage`는 캐시 저장을 막고, 잘못된 `max-age`는 `s-maxage`가 없을 때 저장을 막는다. PROXY v1/v2 파서는 단일 SP·선행 0 금지·TCP6/v2 주소 길이 및 전송 프로토콜 니블 검증에 더해 v2 TLV 프레이밍(`addr_len - base_addr_len` 정확 소비, `PP2_TYPE_SSL` 5바이트 헤더+단일 깊이 서브-TLV(내부 중첩 `PP2_TYPE_SSL` `0x20` 및 `PP2_TYPE_CRC32C` `0x03` 거부), 최상위 단일 `PP2_TYPE_CRC32C` 4바이트 + 헤더 전체 `[0..total_len)`(체크섬 4바이트 0 치환) Castagnoli CRC-32C 실검증, `PP2_TYPE_UNIQUE_ID` ≤128바이트, 미지 TLV 안전 스킵)을 강제하며, 신뢰 프록시 프리앰블 대기 구간은 `EPOLLET`으로 등록해 부분 수신 `MSG_PEEK`의 레벨 트리거 CPU 스핀을 차단하고 완료 시 레벨 트리거(`EPOLLIN | EPOLLRDHUP`)로 복귀한다. FastCGI/SCGI/uWSGI 응답 번역기는 `1xx` 상태 코드, 상태 코드 뒤 탭(예: `Status: 200\tOK`, `HTTP/1.1 200\tOK`), 콜론 없는 줄·빈 헤더 이름, `HTTP/` 없는 uWSGI `Status:` 강등을 fail-closed 거부한다. `--ready-fd`는 stdio(0..2) 및 `--gate-fd` 충돌을 거부하고, `fastcgi_root`/`scgi_root`/`uwsgi_root`는 어휘 정규화(`/.`, `/..`, `/tmp/..`)와 `realpath()`로 `/` 해석을 차단한다.

- **셀 IPC 단조 시계 (cycle0631)**: 로그·DNS·헬스 셀과 `magnusd` 감독 경로의 타임아웃·데드라인·재시도 간격은 `CLOCK_MONOTONIC`을 기준으로 한다. 셀은 `magnus_cell_now_ms()`와 `magnus_cell_now_seconds()`를 사용하고, `magnusd`의 감독 루프는 `magnusd_watch_ms()`로 밀리초를 읽는다. 벽시계는 NTP 스텝·`settimeofday()`·VM 스냅샷 복원으로 양방향 임의 이동하므로 **간격이 아니다**: 전환 전 실측에서 `+3600s` 스텝은 DNS 셀의 10초 요청 타임아웃을 1.7초에 발화시켰고(조기 만료), `-3600s` 스텝은 30초 넘게 억제했으며(무기한 연장), 헬스 셀 응답 창은 `(unsigned)(now - since)` 캐스팅 때문에 **양방향 모두** 1.3초에 발화했다. 셀의 `magnus_cell_steady_elapsed()`는 부호 있는 산술(오버플로/언더플로 가드 포함)을 쓰고, "아직 측정 없음"은 `MAGNUS_CELL_CLIENT_INIT.last_connect_ms` 및 `magnusd_cell_t.last_spawn_ms`/`killing_since_ms`까지 포함해 모두 `MAGNUS_CELL_STEADY_NEVER` 센티널로 표현한다(단조 시계에서 `0`은 1970년이 아니라 부팅 시각이므로 부팅 1초 미만 구간에서 첫 연결·스폰이 거절되는 문제를 차단). 사람이 읽는 벽시계 표기(`magnusd` 감사 로그 `ts=`, `applied_at`)는 날짜이지 기간이 아니므로 그대로 유지한다. `make test`가 `src/magnus_cell.c`에 `time(NULL)`/`gettimeofday`/`CLOCK_REALTIME`이 없는지, 두 tick이 스윕의 벽시계 `now`를 받지 않는지 소스 수준으로 검사한다.
- **데이터 플레인 단조 시계 (cycle0831)**: cycle0631이 셀 IPC에 적용한 규칙을 데이터 플레인 전체로 확장한다. HTTP/1.1·HTTP/2 커넥션 유휴(`MAGNUS_IDLE_SECONDS`), 헤더/본문 단계 슬로로리스 데드라인(`header_deadline`/`body_deadline`), HTTP/2 Rapid-Reset 남용 윈도(`h2_abuse_window_start`), 리버스 프록시·FastCGI·SCGI·uWSGI·gRPC의 connect/read 예산, L4 TCP 스트림 peek/connect/유휴, UDP 세션 유휴, 업스트림/FastCGI 커넥션 풀의 `idle_since`, 그리고 클라이언트 IP별 레이트 리미트 테이블은 모두 `magnus_steady_seconds()`(`magnus_cell_now_seconds()` 위임, `CLOCK_MONOTONIC`)를 읽으며, 유휴·데드라인·타임아웃 경과 판정은 부호 있는 `magnus_steady_elapsed()`로 통일하고 레이트 리미트 테이블은 단조 초를 밀리초로 환산해 `magnus_rate_allow()`에 전달한다. 전환 전 실측(`LD_PRELOAD` 벽시계 스텝 심, `CLOCK_MONOTONIC`은 통과): `+3600s` 스텝은 10초 헤더 예산 중 8초 지점의 커넥션을 즉시 절단했고(**조기 절단**), `-3600s` 스텝은 30초 유휴 예산을 넘긴 커넥션을 50초가 지나도 회수하지 않았다(**무기한 유지**). 전환 후 같은 스텝에서 각각 `200 OK` 정상 응답과 31.1초 정시 회수로 해소된다. 특히 레이트 리미트 토큰 버킷은 `uint64_t` 밀리초 차분이라 벽시계 역방향 스텝 한 번이 `~1.8e19 ms` 경과로 랩어라운드해 **테이블 내 모든 클라이언트의 버킷을 매 호출 full burst로 리필**(= 유입 레이트 리미팅 무력화)했으므로, 시계 전환과 함께 `magnus_rate_allow()`에 경과 0 하한과 high-water mark 유지를 심층 방어로 넣었다. 벽시계로 남는 것은 **기간이 아닌 값**뿐이다: 감사 로그 타임스탬프, HTTP `Date`/`Expires`와 캐시의 벽시계→단조 변환(`src/magnus_cache.c`), 그리고 (cycle1231까지) `main()`의 1Hz 스윕 **게이트**(`now != last_sweep`) — 게이트는 "1초가 지났는가"만 답하고 어떤 만료도 거기에 측정되지 않으므로 양방향 스텝의 최대 비용이 스윕 1회 추가/생략이었다(게이트 자체는 cycle1231에서 단조 시계로 옮겨 `src/magnus.c`의 벽시계 독자를 0으로 만들었다 — 아래 항목 참조). 회귀 방어는 `make test`의 소스 가드(=`src/magnus.c`에 `time(NULL)` 호출 0개, 타임아웃 필드의 벽시계 대입 금지, `(unsigned)(now - ...)` 형태 금지)와 `tests/test-policy.c`의 역방향 스텝 단위 테스트가 함께 맡는다.
- **HTTP/3 데이터 플레인 단조 시계 (cycle1031)**: cycle0831이 조사 범위로만 남겨 둔 마지막 벽시계 구간, 즉 `src/magnus_quic.c`의 기간/데드라인 판정을 `CLOCK_MONOTONIC`으로 옮겨 데이터 플레인 전체가 단 하나의 시계만 읽도록 마무리한다. 전환 대상은 세 가지다: HTTP/3 프록시 디스패치의 connect 예산(`stream->connect_started`, `MAGNUS_QUIC_PROXY_CONNECT_TIMEOUT_SECONDS` 5초)과 read 예산(`stream->last_activity`, `MAGNUS_QUIC_PROXY_READ_TIMEOUT_SECONDS` 10초, `magnus_quic_proxy_tick()`), 그리고 QUIC 커넥션 stale 백스톱(`connection->last_activity`, `MAGNUS_QUIC_STALE_SECONDS` 120초, `magnus_quic_tick()`). 셋 다 `magnus_quic_steady_seconds()`(= `magnus_cell_now_seconds()` 위임)를 읽고 경과 판정은 `magnus_cell_steady_elapsed()`로 통일하며, 백스톱의 `> 120`은 `elapsed >= 121`로 정수상 등가 변환했다. `magnus_quic_tick()`의 인자도 `time_t now` → `int64_t steady_now`로 바뀌어 `main()`이 1Hz 스윕 게이트의 벽시계 초 대신 다른 모든 만료 스윕과 같은 `steady_now`를 넘긴다(타입 변경 자체가 두 시간선 혼용을 컴파일 시점에 드러내기 위한 것이다). 함께 `magnus_rate_allow_client(addr, time_t)` 호환 shim — 인자를 받아서 버리기만 하던 cycle0831의 임시 API — 을 제거하고 모든 프로토콜이 `magnus_rate_allow_client_steady()`를 직접 호출한다. cycle1031 당시 `src/magnus.c`의 `time(NULL)` 호출은 1개(스윕 게이트)만 남고 `src/magnus_quic.c`에는 벽시계 독자가 하나도 남지 않는다(그 마지막 1개는 cycle1231에서 제거되었다 — 아래 항목). **이미 단조라 건드리지 않은 것**과 **날짜라서 벽시계로 남는 것**은 구분한다: 전자는 ngtcp2/nghttp3 타임스탬프(`magnus_quic_timestamp()` — RTT/PTO, QUIC 유휴 타임아웃, Retry 토큰 수명)와 거기서 파생된 H3 Rapid-Reset 남용 윈도, `magnus_now_ms_local()`(지연/클러스터 선택), `magnus_cache_now_ms()`(캐시 신선도)이고, 후자는 감사 로그 타임스탬프와 HTTP `Date`/`Expires` 처리로 모두 `src/magnus_quic.c` 밖에 있다. 전환 전 실측(`time()`만 스텝하고 `clock_gettime()`은 통과시키는 `LD_PRELOAD` 심, 요청 1초 뒤부터 1.5초마다 +30초): 백엔드가 8초(10초 read 예산 이내)에 응답하는 H3 프록시 요청이 전환 전에는 **3.0초 만에 조기 504**로 끊겼고(스텝 없는 동일 시나리오는 8.0초 200 OK), 전환 후에는 같은 스텝에서도 8.0초 200 OK로 정상 응답한다. 상시 회귀 방어는 `make test` 소스 가드(=`src/magnus_quic.c`에 `time(NULL)`/`gettimeofday`/`CLOCK_REALTIME` 금지, 두 타임아웃 필드의 벽시계 대입 금지, `magnus_quic_tick()`에 `now` 전달 금지 및 `steady_now` 전달 고정, shim 재도입 금지)와 `tests/test-cell.c`의 H3 세 예산 경계·`>` → `>= N+1` 변환 단위 테스트가 함께 맡는다.
- **로그 셀 C1 제어 문자 정책 (cycle0631)**: 전환 전 액세스 로그는 요청 타깃을 그대로 인용했고 `magnus_http_parse()`는 타깃에서 `< 0x20`과 `0x7f`만 거부하므로, 전환 전에는 `GET /<0x9B>2J`의 원시 0x9B(8비트 CSI)가 로그 셀 stderr까지 그대로 통과했다(실측 확인). 단순한 `0x80~0x9F` 바이트 범위 금지는 **불가능**하다 — 그 범위는 UTF-8 연속 바이트 범위 `0x80~0xBF`의 하위 절반과 정확히 같고 `한`=`EC 95 9C`, `글`=`EA B8 80`처럼 정상 UTF-8 타깃에도 이 범위의 바이트가 포함되기 때문이다. 대신 UTF-8은 자기동기화 접두 부호라는 성질(연속 바이트는 이를 선언한 선두 바이트 바로 뒤에서만 적법하고, 선두 바이트는 `0x80~0xBF`에 없다)을 이용해 **배치를 UTF-8로 주행하며 C1 코드포인트(U+0080~U+009F)로 디코드되는 것만** 거부한다: 어떤 적법 시퀀스에도 속하지 않는 단독 `0x80~0x9F` 바이트(레거시 8비트 C1)와, 같은 코드포인트의 적법 UTF-8 인코딩인 `C2 80 ~ C2 9F`(UTF-8 모드 터미널이 디코드해 CSI로 동작) 두 형태 모두. 제어를 유발할 수 없는 나머지 비정상 UTF-8(떠돌이 `0xA0~0xBF`, `0xC0`/`0xC1`, `0xF5~0xFF`, C1 바이트를 포함하지 않는 절단/서러게이트 시퀀스)은 종전 그대로 통과시킨다 — 규칙은 "C1 코드포인트 금지"이지 "유효한 UTF-8 강제"가 아니며, 후자는 오늘 기록되는 원시 Latin-1/Shift-JIS 타깃을 아무 이득 없이 버린다. 양쪽에서 강제하되 역할이 다르다: **송신자**(코어 `magnus_access_log()`)는 `magnus_cell_proto_escape_log_field()`로 해당 바이트만 퍼센트 인코딩해(`0x9B`→`%9B`, `C2 9B`→`%C2%9B`, 한글은 바이트 그대로) 자기 배치가 거부될 수 없게 하고 — 드롭이 아니라 이스케이프인 이유는 악성 요청 하나가 같은 배치의 다른 요청 로그 최대 8KiB를 날려서는 안 되고, 셀을 쓰지 않는 배포(직접 stderr/파일)도 같은 노출을 갖기 때문이다 — **수신자**(로그 셀)는 C0/DEL과 마찬가지로 배치 전체를 거부한다. 배치 거부만으로 송신자의 신원을 판단할 수는 없다.

- **액세스 로그 레코드 원자성 (cycle0631 RT-107)**: 액세스 로그 배치는 LF로 종결된 레코드의 바이트 스트림이고, `magnus_access_log_flush()`는 스윕당 **비차단 `write()` 한 번**으로 내보낸다. POSIX가 보장하는 파이프 원자성은 `PIPE_BUF`(4096)까지인 반면 배치 버퍼는 8KiB이므로, 여유 공간이 부분적으로만 남은 파이프는 앞부분만 받아들이고 짧은 바이트 수를 보고한다 — 느린 로그 소비자(journal 정체, `| tee` 지연)에서 일상적으로 발생한다. 전환 전에는 그 **잔여를 버렸고**, 절단 지점은 파이프의 여유 공간이 결정하므로 거의 항상 레코드 경계가 아니었다. 다음 플러시는 그 조각 바로 뒤부터 쓰기 때문에 소비자는 레코드 A의 머리에 레코드 B의 필드가 접합된 **한 줄**을 읽는다(실측: 8KiB 파이프를 1500B씩만 비우며 286줄 중 6줄 — `access request_id=dacfb80999512614c6access request_id=d527a779... status=414 ...`). A는 사라지고 살아남은 줄은 A의 id 접두를 단 위조 레코드이며, 어느 쪽에도 손상 표시가 없다. 전환 후에는 커널이 받지 않은 꼬리를 **버리지 않고 버퍼에 유지**하여 바이트 스트림이 정확한 순서로 보존되고, 절단된 레코드는 다음 플러시가 이어서 완성한다(작성자가 하나뿐이므로 그 틈에 다른 출력이 끼어들 수 없다). 하드 `write()` 오류도 동일하게 처리한다 — 버퍼를 떠난 바이트가 없으므로 온전한 레코드를 버릴 이유가 없고, 앞선 짧은 쓰기가 이미 절반 내보낸 레코드의 꼬리를 버리는 것이야말로 위의 접합이다. 비차단 무정지 계약은 불변이다(스윕당 `write()` 한 번, 재시도 루프 없음). 정체된 소비자에서 레코드 드롭은 그대로 일어나되, 이제 **필드 중간이 아니라 추가 지점에서 레코드 단위로** 일어나며 `magnus_access_log_dropped_bytes_total`에 계수된다(전환 전 `written >= sizeof(buffer)` 분기는 그런 레코드를 계수 없이 조용히 버렸다). 유일하게 남는 손상은 **스트림 끝의 미종결 조각**이다: 프로세스가 마지막 비차단 쓰기가 놓지 못한 바이트를 안은 채 종료한 경우이며, 커널이 이미 가져간 바이트는 회수할 수 없다. LF 부재로 구분 가능하고 뒤따르는 레코드가 없으므로 어떤 레코드도 흡수하지 못한다. 고정은 `tests/test-pentest.sh` RT-107(부분 배출 파이프에서 접합 0건 + 드롭 계수 > 0 양성 대조, 그리고 평문 H1·admin 소켓·H2·H3 네 경로의 `/metrics` 완결 행 패리티).

- **로그 셀 레코드 프레이밍 (cycle1031 RT-109)**: RT-107은 워커 자신의 stderr 플러시만 고쳤고, `magnusd`가 실제로 쓰는 **로그 셀 경로**는 덮지 않았다. 셀은 받은 배치를 자체 프레이밍 없이 stderr로 그대로 중계하는데 `magnus_cell_proto_check_log_batch()`는 **종결 LF를 요구하지 않았다** — `src/magnusd.c`의 주석이 초과 배치 거부 이유로 "미종결 행 조각을 중계하지 않기 위해"를 들고 있었는데도 정상 크기 배치에는 그 규칙이 없었다. 그래서 셀 소켓에 접근 가능한 동일 UID 피어(C0/이스케이프 시퀀스 주입을 막기 위해 cycle0231이 이미 상정한 바로 그 공격자) 하나가 LF 없는 조각을 심으면 **다음 클라이언트의 진짜 레코드가 그 뒤에 접합**된다(실측, rogue 피어 1 + 정상 워커 1): `access request_id=deadbeefdeadbeefaccess request_id=0123456789abcdef method=GET target=/admin/delete status=200 ... client_ip=10.0.0.9` — request_id 접두는 공격자가 고르고, 진짜 `/admin/delete` 요청은 자기 줄을 아예 잃는다. request_id로 키를 잡는 로그 파이프라인은 발급된 적 없는 id를 보고 발급된 id는 보지 못한다. RT-107이 워커 쪽에서 제거한 위조 레코드와 바이트 단위로 같은 형태다. 전환 후 배치의 마지막 바이트가 LF가 아니면 **배치 전체를 거부하고 계수**한다 — magnus의 포매터는 레코드를 항상 LF까지 통째로 추가하고 버퍼는 레코드 경계에서만 플러시하므로 미종결 배치를 만들 수 없고, 따라서 적법한 트래픽 비용은 0이다. 셀 자신의 중계 루프도 같은 결함을 갖고 있었다: 부분 `write()` 뒤의 오류에서 단순히 `break`로 배치 나머지를 버려 **셀이 직접 레코드를 반으로 자를 수** 있었다(배치는 최대 8KiB이고 POSIX 파이프 원자성은 `PIPE_BUF`=4096까지이며, 로그 파일이 ENOSPC를 맞았다가 로테이션으로 공간이 생기는 것처럼 그 오류는 영구적일 필요가 없다). 이제 절단 사실을 기억해 다음 중계 이전에 LF 한 바이트로 조각을 닫으므로, 손상은 그럴듯한 위조 레코드가 아니라 **눈에 보이는 절단 레코드**로 남는다. 고정은 `tests/test-pentest.sh` RT-109 B절.

- **자격 증명 헤더 OWS 정규화 (cycle0631 RT-108)**: RFC 9110 §5.5("필드 값은 앞뒤 공백을 포함하지 않는다")를 `magnus_proxy_field()`가 업스트림으로 다시 내보내는 모든 값에 적용한다. 전환 전 세 프로토콜은 OWS가 덧붙은 자격 증명의 의미에 합의하지 않았고, HTTP/1.1만 백엔드에 도달하는 방향으로 어긋나 있었다(바이트 단위 업스트림 실측): **HTTP/3**는 `nghttp3`가 필드를 통째로 버려 업스트림이 `authorization` 헤더를 아예 보지 못하고(200, 헤더 부재), **HTTP/2**는 `nghttp2`가 요청을 거부(400)하거나 마찬가지로 필드를 버려 결코 덧붙은 채 전달하지 않으며(RT-102가 버전 매트릭스를 고정), **HTTP/1.1**은 `magnus_http_parse()`가 **선행 OWS만** 제거했으므로 업스트림이 `Authorization: Bearer sample `를 후행 SP/HTAB가 붙은 채로 받았다 — 전달하는 유일한 프로토콜이, 같은 자격 증명의 정규 형태와 바이트가 다른 값을 전달한 것이다. 이는 게이트웨이와 그 뒤편이 두 요청이 같은 자격 증명인지에 대해 어긋날 수 있는 요청 정규화 분기다(원문 헤더를 정확히 비교하는 API 키 허용 목록, 자격 증명별 레이트 리밋이나 인증 캐시, 체인 상의 두 번째 프록시 중 한쪽만 제거하는 경우). 400이 아니라 **정규화**가 정답이다: HTTP/2·HTTP/3와 달리 HTTP/1.1에서 앞뒤 OWS는 값의 일부가 아니므로 덧붙은 자격 증명은 이해해야 할 적법한 요청이지 거부할 요청이 아니다. 세 프로토콜이 모두 이 함수를 통과하므로(`magnus_http_parse()`, `magnus.c`의 `magnus_h2_header_callback()`, `magnus_quic.c`의 `magnus_quic_http_header()`) 한 번의 트림이 전부를 덮는다 — 자격 증명 계약에 대한 "한 곳에서, 모든 프로토콜" 규칙 그대로다. `magnus_http_parse()` 자체에서 하지 **않는** 이유는 그러면 `Content-Length: 5 `까지 완화되기 때문이다. 이 제품은 그것을 스머글링 표면 판단으로 400 거부하며, RFC 9110이 용인하는 부분은 그 거부 중 후행 OWS뿐이다. 내부 공백은 건드리지 않고(`Bearer  sample`은 두 칸 그대로), OWS만 있는 값은 트림 후 길이 0이 되어 `magnus_http_has_credential()`이 이미 fail-closed로 처리하는 빈 값 상태가 되므로 `authorization: "   "`는 여전히 H1 400이다. `Proxy-Authorization`은 홉-바이-홉이라 덧붙든 아니든 업스트림으로 전달되지 않는다. 고정은 `tests/test-pentest.sh` RT-108.

- **라우트 조건 후행 OWS 정규화 (cycle1031 RT-109)**: RT-108은 magnus가 업스트림으로 **다시 내보내는** 값을 트림했다. magnus가 그 값으로 **판정하는** 쪽 — `request->headers[]`의 필드별 사본과 결합 `Cookie`/XFF/`Forwarded` 버퍼 — 은 후행 OWS를 그대로 들고 있었고, 라우트 매처는 그것을 정확히 비교한다. `src/magnus_route.h`가 "의미 있는 형태"로 직접 지목하는 규칙에서 실측: `route = header:x-admin=1; action=deny`에 대해 `X-Admin: 1`은 403, `X-Admin: 1 `과 `X-Admin: 1<HTAB>`는 **200**. `route = cookie:role=admin; action=deny`도 `Cookie: role=admin `에서 200이었다. 게이트웨이 뒤편에게 덧붙은 요청은 **같은 요청**이다(OWS는 값의 일부가 아니므로 업스트림도 애플리케이션 프레임워크도 `1`로 읽는다) — 즉 운영자의 deny 규칙이 공백 한 칸으로 회피됐다. RT-108이 서술한 바로 그 정규화 분기가, 전달하는 쪽이 아니라 **거부하는 쪽**에 있었던 것이다. 수정은 두 곳이다. (1) `magnus_http_parse()`가 선행 OWS와 **대칭으로** 후행 OWS를 떼어내고 그 값만 `headers[]`와 `magnus_http_collect_field()`에 넘긴다 — `Content-Length`/`Connection`/`Transfer-Encoding` 세 필드는 의도적으로 제외한다(`Content-Length: 5 `는 스머글링 표면 판단으로 계속 400, RT-108의 같은 결정). `Host`는 이미 `magnus_http_set_authority()`를 위해 자기 꼬리를 떼고 있었고 이제 이 하나를 공유한다. (2) `magnus_route_find_pair()`가 쿠키 쌍의 이름·값 양끝 SP/HTAB를 트림한다 — RFC 6265 §4.2.1의 `;` 주변 OWS는 모든 실제 파서가 용인하므로 `role=admin ; x=1`과 `role=admin; x=1`은 애플리케이션에게 같은 쿠키 항아리이며, 이 **값 내부** 형태는 필드 양끝 패딩이 malformed인 **HTTP/2·HTTP/3에서 유일하게 도달 가능한** 회피 표기이기도 하다. 이로써 이 함수는 언제나 쿠키 값 주변 OWS를 트림해 온 `magnus_http_extract_cookie()`와 일치하게 되어, affinity 쿠키와 `cookie:` 조건이 같은 항아리를 다르게 읽는 일이 없어진다. 쿼리 문자열은 **트림하지 않는다**(`trim_ows == false`): 쿼리 값의 공백은 RFC가 허용한 구문적 패딩이 아니라 애플리케이션 정의 데이터이고, `role=admin%20`과 `role=admin`을 하나로 접으면 `action=allow` 조건이 애플리케이션은 다르게 읽는 값에 발동하는 **반대 방향의 회피**가 된다. 고정은 `tests/test-pentest.sh` RT-109 C절(H1 13종 deny + 6종 음성 대조, H2·H3 쿠키 내부 OWS, 쿼리·`Content-Length` 음성 대조).

- **스윕 게이트 단조 시계 전환 (cycle1231)**: cycle0831/cycle1031이 의도적으로 남겨 두었던 마지막 벽시계 독자, 즉 `main()` 이벤트 루프의 1Hz 스윕 **게이트**를 `steady_now`(= `magnus_steady_seconds()`, `CLOCK_MONOTONIC` 초)로 옮겨 `src/magnus.c`의 `time(NULL)` 호출 수를 **0**으로 만든다. 게이트 자체는 만료 판정에 쓰이지 않으므로 스텝 안전성 버그는 아니었지만, 루프 안에 벽시계 값 `now`가 존재한다는 사실 자체가 모든 만료 스윕 호출의 바로 옆에 잘못된 시간선을 한 글자 거리에 놓아두는 구조였다(cycle1031이 실제로 고친 `magnus_quic_tick(..., now)` 회귀가 정확히 그 형태였다). 이제 루프에서 읽는 시계는 턴당 한 번의 `steady_now` 하나뿐이라 넘길 벽시계 값 자체가 없다. **동등성**: ① 주기 — `CLOCK_MONOTONIC`의 `tv_sec`은 스텝 없는 호스트에서 `CLOCK_REALTIME`과 똑같이 1초에 1씩 증가하므로 "정수 초가 바뀌었는가" 게이트는 동일한 1Hz로 발화한다(실측: 버퍼가 차거나 종료되기 전에는 주기적 스윕에서 flush하므로 요청 완료→로그 출현 지연이 곧 다음 스윕까지의 시간이다. 전환 전 n=10 max 1.016s/mean 1.014s, 전환 후 n=10 max 1.019s/mean 1.014s). ② 첫 턴 — `last_sweep` 초기값이 `MAGNUS_STEADY_NEVER`(`INT64_MIN`)이고 `CLOCK_MONOTONIC`의 `tv_sec`은 음수가 될 수 없으므로 첫 턴은 cycle1031의 `(time_t) -1` 센티널과 동일하게 항상 스윕 1회를 실행한다(갓 기동한 워커의 빈 상태에서는 모두 no-op). 회귀 방어는 `make test` 소스 가드(=`src/magnus.c`에 `time(NULL)` 0개, 게이트 선언 `magnus_steady_t last_sweep = MAGNUS_STEADY_NEVER;`와 비교식 `if (steady_now != last_sweep)` 고정, 타임아웃 필드 벽시계 대입 금지)가 맡는다.
- **`/metrics` rate-limit 면제 범위 정합 (cycle1231) 및 내장 엔드포인트 메서드 경계 (2.47.0, RT-77)**: `--admin-socket`이 설정되면 일반(TCP/QUIC) 리스너에서 `/metrics`는 **철회**되어 일반 라우팅으로 떨어진다(보통 404). 그런데 rate-limit 면제는 `/healthz`와 `/metrics`를 무조건 면제했으므로, 그 구성에서는 *아무 답도 주지 않는 경로*에 대해 클라이언트 IP당 무제한·무인증 요청 슬롯이 하나 열려 있는 셈이었다. 면제의 근거("운영자가 스로틀링 원인을 보려면 `/metrics`에 닿아야 한다")가 성립하지 않는 구성이므로, H1(`magnus_dispatch_request()`)·H2(`magnus_h2_dispatch()`)·H3(`magnus_quic_http_dispatch()`) 세 경로 모두 `is_metrics_path && !magnus_admin_enabled`로 조건을 통일했다. `/healthz`는 두 구성 모두에서 일반 리스너가 실제로 응답하므로 본문 없는 정상 GET/HEAD 프로브의 면제를 유지한다(외부 LB의 readiness 프로브는 트래픽을 흘려보내는 중에도 동작해야 한다). admin 유닉스 소켓 자체의 전면 면제(`connection->admin_only`, 0700 퍼미션으로 보호)는 그대로다. 또한 2.47.0(RT-77)부터 내장 `/healthz`와 활성 상태인 내장 `/metrics`(관리 소켓 또는 `--admin-socket` 미설정 일반 리스너)는 포괄 `action=proxy`/`grpc`/`fastcgi`/`scgi`/`uwsgi` 라우트가 일치하더라도 H1·H2·H3 모두에서 읽기 전용으로 고정되어 선행 거부 없이 내장 메서드 검사에 도달한 비-GET/HEAD 요청에 405를 반환한다(`--admin-socket`으로 일반 리스너에서 `/metrics`가 철회된 경우에는 일반 라우팅 적용). `tests/test-metrics-exemption.sh`가 admin 활성 + 버킷 소진 상태에서 세 프로토콜 모두 `GET /metrics` → 429, `GET /healthz` → 200을, 그리고 admin 미설정 구성에서는 `/metrics`가 여전히 면제(200 + 실제 카운터 본문)임을 고정한다.
- **h2c `Connection` 헤더 토큰 검사 (cycle1231)**: `magnus_h2c_upgrade_eligible()`의 `Connection` 검사가 `strcasestr(value, "upgrade")` 부분 문자열 탐색이어서 양방향으로 틀렸다. **거짓 양성** — `Connection: upgraded` / `not-upgrade` / `x-upgrade-hint` / `upgrade-insecure-requests`처럼 업그레이드를 요청하지 않은 값도 통과해 `101 Switching Protocols`로 응답하고 커넥션을 cleartext HTTP/2로 전환했다(클라이언트가 요청한 적 없는 프로토콜 상태로, 평문 리스너의 누구나 헤더 한 줄로 도달 가능). **거짓 음성** — `magnus_http_header_find()`는 첫 occurrence만 반환하므로 RFC 9110 §5.3이 명시적으로 허용하는 분할 형식(`Connection: keep-alive` + `Connection: Upgrade` 두 줄)을 인식하지 못하고 업그레이드를 조용히 거절했다. WebSocket 핸드셰이크가 이미 쓰고 있던 `magnus_http_header_has_token()`(RFC 9110 §7.6.1 콤마 구분 토큰 리스트, 각 멤버의 OWS 트림, 모든 occurrence 순회)으로 통일해 평문 업그레이드 경로에 남아 있던 마지막 부분 문자열 검사를 제거했다. `tests/test-h2c-upgrade-tokens.sh`가 허용 7종(대소문자·콤마 리스트·OWS·분할 헤더 포함)과 거절 13종(절단/확장/내포 토큰 스푸핑, settings 미비/디코드 실패, 비-h2c 업그레이드 토큰)을 고정한다. cycle1431에는 HTTP/1.0 요청, 중복·절단 `HTTP2-Settings`, 디코드 길이가 6바이트 배수가 아닌 `HTTP2-Settings`(101 송신 직후 `nghttp2_session_upgrade2()` 실패 방지)도 업그레이드를 거절하도록 보강했다(후행 OWS는 트림, `tests/test-pentest.sh` RT-42 고정).
- **h2c `Upgrade` 헤더 토큰 리스트 검사 (cycle1431)**: `magnus_h2c_upgrade_eligible()`은 일반 평문 HTTP/1.1 연결에서만 업그레이드를 검토하며 TLS·admin·gate 연결과 양수 `Content-Length`를 제외한다. `magnus_http_header_has_token()`은 여러 줄과 쉼표 목록에서 `Upgrade`의 `h2c`와 `Connection`의 `upgrade`를 각각 찾는다. 단일 값도 일치하면 허용한다. 예전 첫 값 전체 비교는 두 번째 줄에만 `h2c`가 있으면 놓쳤다. `HTTP2-Settings`는 정확히 한 번 있어야 하며 절단되거나 후행 공백 제거 후 비어 있으면 거부한다. base64url 디코드에 성공하고 결과 길이가 6바이트의 배수여야 한다. `tests/test-h2c-upgrade-tokens.sh`의 D1~D4는 허용 13종과 거절 12종을 검사한다(전체 A~D 허용 20종, 거절 25종). `tests/test-ws-upgrade-tokens.sh`는 WebSocket 허용 13종과 거절 15종을 검사한다.
- **h2c 설정 검증**. 전환 전에 패딩과 디코드 길이 외에 `ENABLE_PUSH`(0 또는 1), `INITIAL_WINDOW_SIZE`(최대 2³¹−1), `MAX_FRAME_SIZE`(16384~16777215)를 검사한다. 같은 `HTTP2-Settings` 안에서 `ENABLE_CONNECT_PROTOCOL`과 `NO_RFC7540_PRIORITIES`는 각각 0 또는 1만 허용한다. 전자는 1 이후 0이 나오면, 후자는 앞선 값과 다르면 101을 보내지 않고 HTTP/1.1로 처리한다.

- **HTTP/3 연결 오류**. `magnus_quic_arm_h3_error()`는 먼저 설정된 종료 오류를 보존하며 libnghttp3 오류를 `nghttp3_err_infer_quic_app_error_code()`로 변환한다. 메시지 길이 불일치는 `H3_MESSAGE_ERROR`(0x010e), 상대가 허용한 단방향 스트림이 3개 미만인 초기화 실패는 `H3_STREAM_CREATION_ERROR`다. 수신·리셋이나 송신 중 `writev_stream`·`add_write_offset` 등에서 연결 종료 오류가 설정되면 `magnus_quic_close_pending_and_free()`가 슬롯 해제 전에 애플리케이션 `CONNECTION_CLOSE` 송신을 시도한다. libnghttp3 오류 사유는 `h3 stream error`이며 스트림·리셋 예산 초과는 별도 사유와 `H3_EXCESSIVE_LOAD`(0x0107)를 쓴다.

- **gRPC 조기 응답**. 클라이언트가 요청을 마치기 전에 업스트림이 응답을 끝내면 클라이언트 쪽 트레일러와 응답 집계를 바로 처리한다. 업스트림이 분리된 뒤 도착한 요청 DATA는 버린다. 액세스 로그 출력은 활성화와 샘플링 설정을 따르며 버퍼에 기록한 시점과 실제 출력 시점은 다를 수 있다.

- **H3 gRPC 라우트(2.48.0)**. `magnus_quic_http_dispatch()`는 허용 목록 밖의 메서드에 405, 본문이나 양수 길이 선언이 있는 GET/HEAD에 400을 반환한다. 활성 내장 경로는 먼저 처리한다. 일반 gRPC 라우트까지 도달하면 POST를 포함해 505를 반환한다. gRPC 중계에는 HTTP/2가 필요하다.
- **정적 파일 루트(2.50.0)**. 전역 `root`·CLI `--root`와 정적 라우트의 `root=`는 검증 시와 요청 시 모두 `magnus_config_open_root_dir()`로 경로를 구성 요소별로 연다. 중간 요소와 마지막 요소 모두 심볼릭 링크를 허용하지 않는다. 검증 후에도 접근 권한이나 경로가 바뀌면 요청 시 열기가 실패할 수 있다.

### 클라이언트 주소와 IPv6 범위 (cycle2231, cycle0031, cycle0231, cycle0431, cycle0631, cycle0831)

**HTTP/HTTPS 리스너는 IPv6 주소에 직접 바인드할 수 있다**(2.48.0). 그 외
네트워크 리스너 — L4 TCP 스트림(`stream_listen`)·UDP 패스스루(`udp_listen`)·
QUIC/H3(`quic_listen`) — 는 여전히 **IPv4 전용**(`AF_INET`)이다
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
- **HTTP/3**. QUIC에는 PROXY protocol 유사물이 없고 리스너도 `AF_INET`이므로 H3
  *피어*는 항상 IPv4다. 다만 cycle0631 이후 H3의 **유효 클라이언트 식별자**는
  IPv6일 수 있다 — 신뢰 L7 프록시가 H3로 중계하며 `for="[2001:db8::1]"`를 넘기면
  그 홉이 채택된다. 전달 헤더 IPv6 홉 규칙은 H1/H2와 Magnus에 전달된 유효 필드에 대해 동일하다
  (`tests/test-ipv6-realip.sh`와 `tests/test-forwarded-ipv6-hop.sh`가
  H1/h2c/h2/H3 네 프로토콜 모두에서 고정한다). `magnus_quic_client_ip()`는 `AF_INET6` peer를 받으면 실제 IPv6 주소를 보고한다 — 예전의
  "AF_INET이 아니면 0.0.0.0" 폴백은 중립 자리표시자가 아니라 `0.0.0.0/0`에 들어가고
  모든 그런 peer가 공유하는 *주소*였다. 따라서 전달 헤더가 없는 **직접 H3 피어**에
  대해서는 IPv6 `source_cidr`이 발동하지 않으며 같은 리스너의 IPv4·mapped
  `source_cidr`은 정상 발동한다(`tests/test-ipv6-cidr.sh` 6절이 이 쌍을 대조한다
  — 양성 대조가 없으면 "라우트 테이블이 H3에서 아예 조회되지 않는 것"과 구분되지
  않기 때문이다). 반면 신뢰 L7 프록시가 IPv6 `Forwarded`/`X-Forwarded-For` 홉을
  전달한 H3 요청에서는 채택된 IPv6 유효 클라이언트에 대해 IPv6 `source_cidr`이
  정상 발동한다(`tests/test-forwarded-ipv6-hop.sh` 5절).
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

## 기본 보안 원칙과 배포 목표

- non-root worker와 읽기 전용 root filesystem
- 관리 API와 트래픽 listener 분리
- 관리 명령은 Unix 소켓으로 전달하고 `magnusctl check`는 로컬에서 검증
- 비밀값은 설정 문서에 저장하지 않고 참조만 저장
- 설정 재적용 시 후보 검증과 복구본 저장 후 활성화하고 결과를 감사 로그에 기록
- 모듈 ABI와 upstream 버전을 release manifest에 고정
