# 인증/정책 phase 지점 (MAGNUS_PHASE_AUTH)

Auth-0 데이터 플레인의 공통 인증/정책 훅 지점에 대한 참조 문서다. 구현은
`src/magnus_phase.h` / `src/magnus_phase.c`와 세 디스패처(`magnus_dispatch_request()`,
`magnus_h2_dispatch()` — 둘 다 `src/magnus.c` —, `magnus_quic_http_dispatch()` —
`src/magnus_quic.c`)에 있고, 동작 고정은 `tests/test-auth-phase.sh`,
`tests/test-auth-view.sh`, `tests/test-auth-profile.sh`,
`tests/test-auth-credential-reject.sh`, `tests/test-auth-route-name.sh`,
`tests/test-phase.c`, `tests/test-auth-profile.c`가 맡는다.

## 1. phase 순서

```text
INGRESS → [rate limit / admission gate / route decision]
        → ROUTE → AUTH → [credential admission]
        → dispatch (incl. H1 admin / H1·H2 gate_only) → RESPONSE → LOG
```

세 프로토콜의 5개 phase 순서(`INGRESS → ROUTE → AUTH → RESPONSE → LOG`)와
`AUTH → [credential admission] → dispatch` 위치는 **동일**하다. 다만 `INGRESS`와
`ROUTE` 사이의 내부 순서는 프로토콜별 차이가 있다: HTTP/1.1
(`magnus_dispatch_request()`)은 `rate limit → normalize_target → route decision`
순서로 실행하고, HTTP/2(`magnus_h2_dispatch()`)와 HTTP/3
(`magnus_quic_http_dispatch()`)은 스트림 단위 조기 거부(`405`/`414`/`431`/`400`,
`normalize_target`, `route decision` — 실패 시 각자 rate limit 적용)를 먼저
수행한 뒤 (HTTP/2의 본문 소비 비-gRPC 경로는 `END_STREAM` 대기 후) 정상
`rate limit`을 거쳐 `ROUTE`로 들어간다. 또한 `admin` 채널은 HTTP/1.1 전용,
`gate_only` 채널은 HTTP/1.1·HTTP/2 전용이며 HTTP/3에는 두 전용 채널이 없다.

`AUTH`는 세 프로토콜 모두 라우팅 결정이 끝난 뒤, 그리고 **모든 디스패치
분기보다 앞**이다. 즉 `AUTH`에서 거부된 요청은 업스트림 소켓·풀링된 레그·캐시
조회·게이트웨이 변환 중 어느 것에도 닿지 않는다. 이 성질은 분기별로 지켜야 하는
규약이 아니라 호출 위치가 보장하는 구조적 속성이다.

| phase | 성격 | H1 | H2(h2/h2c) | H3 | 차단 시 응답 |
| --- | --- | --- | --- | --- | --- |
| `INGRESS` | 차단 | `magnus_dispatch_request()`, `magnus_h1_reject_early()` | `magnus_h2_dispatch()` | `magnus_quic_http_dispatch()` | 500 `phase error` |
| `ROUTE` | 차단 | `magnus_dispatch_request()` | `magnus_h2_dispatch()` | `magnus_quic_http_dispatch()` | 500 `phase error` |
| `AUTH` | 차단 | `magnus_dispatch_request()` | `magnus_h2_dispatch()` | `magnus_quic_http_dispatch()` | 훅이 고른 401/403/404/429/503, 미지정 시 500 `phase error` |
| `RESPONSE` | 차단(1회 래치) | `magnus_h1_response_admit()` | `magnus_h2_submit_response()` | `magnus_quic_submit_response()` | 500 `phase error` |
| `LOG` | 관측 | 공통 관측 tail | `magnus_h2_record_response()` | `magnus_quic_record_response()` | — (응답 판정에는 반환값 무시; 단, `magnus_phase_run()` 내부에서 비-0 반환 시 후속 `LOG` 훅 중단 및 `LOG` 완료 비트 미설정) |

조기 거부(`magnus_h1_reject_early()` / `magnus_h2_reject_early()` /
`magnus_quic_reject_early()`)는 라우팅 이전에 응답을 확정하므로 `ROUTE`/`AUTH`에
도달하지 않는다. 세 프로토콜 모두 동일하다 — 조기 거부가 인증을 우회하는 것이
아니라, 조기 거부된 요청은 어떤 라우트에도 매칭되지 않았고 업스트림에도 닿지
않는다.

## 2. 훅 계약

```c
int my_auth_hook(magnus_request_t *request, void *data);
```

* `0` 반환 → 통과. `MAGNUS_PHASE_AUTH`에 등록된 모든 훅이 `0`을 반환해야 요청이
  디스패치된다.
* 비-`0` 반환 → 거부. 같은 phase의 후속 훅은 실행되지 않는다.
* 거부 시 상태 코드는 반환 **전에** `request->status`에 적어서 고른다. 지원 집합은
  401 / 403 / 404 / 429 / 503이며, 그 밖의 값(미지정 `0` 포함)은 기존
  `INGRESS`/`ROUTE`와 동일하게 500 `phase error`로 해석된다
  (`magnus_phase_denial()`). 따라서 상태를 고르지 않는 훅의 동작은 기존 계약과
  완전히 같다.
* 등록은 `magnus_phase_register(&magnus_phase_engine, MAGNUS_PHASE_AUTH,
  <priority>, ...)`. 인증과 정책은 phase를 나누지 않고 `priority`로 순서를
  정한다(낮은 priority의 인증 훅 → 높은 priority의 정책 훅, 먼저 거부한 쪽이
  이긴다).

훅이 보는 요청 뷰(`magnus_request_t`)는 프로토콜 독립이다. 전체 필드는 다음과
같고, 세 프로토콜이 **같은 소스에서 같은 방식으로** 채운다.

| 필드 | 내용 | 주입 지점 | 비어 있는 경우 |
| --- | --- | --- | --- |
| `method` / `path` | 요청 메서드·타깃 | `magnus_phase_request_begin()` | `""` |
| `request_id` | 트레이스 id (32 hex) | `magnus_phase_request_begin()` / INGRESS `request-trace` 훅 | 아직 발급 전 |
| `status` | 지금까지 결정된 상태 코드. 거부 시 훅이 **여기에 적어서** 응답을 고른다 | 프로토콜별 | `0` |
| `protocol` | `HTTP1` / `HTTP2`(h2+h2c) / `HTTP3` | `magnus_phase_request_begin()` | — |
| `phases` | 완료·시도 비트 | 엔진 | — |
| `has_credential` | `Authorization` 헤더 **유무** | `magnus_phase_request_credential()` (AUTH 직전) | `false` |
| `host` | 유효 authority (H1의 `Host`, h2/h3의 `:authority` — 비어 있거나 없으면 일반 `host` 헤더 폴백) | `magnus_phase_request_context()` (AUTH 직전) | `""` |
| `client_address` | **유효** 클라이언트 주소 문자열 (real-IP 해석 후) | `magnus_phase_request_context()` (AUTH 직전) | `""` |
| `route_index` | 매칭된 라우트 식별자의 **폴백** = `magnus_routes[]` 인덱스 | `magnus_phase_request_context()` (AUTH 직전) | `MAGNUS_PHASE_ROUTE_NONE` (-1) |
| `route_name` | 매칭된 라우트의 `name=` — 식별자의 **우선** 값 | `magnus_phase_request_context()` (AUTH 직전) | `""` (이름 없음 또는 매칭 없음) |

**뷰 수명 및 초기화 참고:** `has_credential`, `host`, `client_address`,
`route_index`, `route_name`은 `AUTH` 직전 주입되어 `AUTH` 시점에 보장된다.
HTTP/2·HTTP/3의 `RESPONSE`·`LOG`(`magnus_h2_submit_response()`,
`magnus_h2_record_response()`, `magnus_quic_submit_response()`,
`magnus_quic_record_response()`)와 HTTP/1.1 비동기 완료 경로(역프록시·게이트웨이
응답 콜백)는 `magnus_phase_request_begin()`으로 새 `magnus_request_t`를
초기화하므로 `AUTH` 직전 주입 필드가 후속 `RESPONSE`·`LOG` 단계로 유지되지
않는다. 또한 HTTP/1.1 조기 거부(`magnus_h1_reject_early()`)는
`magnus_phase_request_begin()` 대신 `magnus_request_t request = {0};`으로
초기화하므로, 조기 거부 시 `INGRESS`·`LOG` 훅이 보는 `request.route_index`는
`-1`이 아니라 `0`이다.

뒤의 네 필드 중 `host`, `client_address`, `route_index`가 Auth-0 후속
라운드(R5, 2.41)에서, `route_name`이 2.42(`cycle2031`)에서 추가된 결정 입력이다.

* `host`는 `magnus_http_request_t::host`, 즉 세 프로토콜이 모두
  `magnus_http_set_authority()` 하나로 검증·확정한 그 값이다. HTTP/2·HTTP/3에서는
  비어 있지 않은 `:authority`가 우선하고 비어 있거나 없으면 일반 `host` 헤더로
  폴백하며, 양쪽이 비어 있지 않으면서 불일치하거나 중복 출현하면 400으로 거부한다.
  실제 Auth 판정은 경로보다 호스트 단위인 경우가 더 많다(게이트웨이 하나, 테넌트 여럿).
* `client_address`는 **real-IP 해석을 마친** 유효 주소다 — rate limit, 라우트
  `source_cidr=` 매칭, `ip_hash`, 액세스 로그 `client_ip=`, FastCGI/SCGI/uWSGI
  `REMOTE_ADDR`가 쓰는 것과 같은 주소이며, 생 TCP/QUIC peer가 아니다.
  2.45.0(`cycle0231`)부터 신뢰 프록시(`trusted_proxies`) 뒤에서 온 요청에
  **`Forwarded` 헤더가 존재하기만 하면(`forwarded_seen`)** — 파싱 성공·홉 산출
  여부와 무관하게, 빈 값·공백(OWS) 전용 값, `for=` 없는 `proto=`/`host=`/`by=`,
  따옴표 없는 맨 IPv6(`for=2001:db8::1`), 존 인덱스 IPv6(`fe80::1%eth0`/
  `%25eth0`), `_hidden`/`unknown`, `forwarded_invalid`, 그리고 HTTP/2의
  `magnus_h2_on_invalid_header()` 및 HTTP/3 Shadow QPACK이 감지한 무효 `forwarded`까지 모두
  포함하여 — **`X-Forwarded-For`를 클라이언트 식별에 전혀 읽지 않는다
  (fail-closed, 폴백 없음)**. `Forwarded`에서 유효한 `for=` 홉(**IPv4 또는
  2.47.0부터 IPv6**; `::ffff:a.b.c.d`는 IPv4로 정규화)을 얻지 못하면 아무
  주소도 해석하지 않고 연결의 기준 피어 주소(`base_client_address`, 직접
  TCP/QUIC peer 또는 신뢰 L4 밸런서의 검증된 PROXY protocol 출처)가 그대로
  유지된다. `X-Forwarded-For`는 요청에 `Forwarded` 필드가 **전혀 없을 때만**
  참조한다.
  - 2.46.0(`cycle0431`)부터 신뢰 피어의 `Forwarded`가 유효한 홉을 산출하지 못해
    `base_client_address`가 유지된 요청은 `/metrics`의
    `magnus_forwarded_unresolved_total` 카운터(요청당 1회, HTTP/2 재진입
    래치)와 액세스 로그의 후행 `forwarded_unresolved=1` 필드(`client_ip=`
    뒤에 추가, 억제된 `X-Forwarded-For` 값은 기록하지 않음)로 관측할 수 있다.
    비신뢰 피어나 `forwarded_seen`이 거짓인 요청(`X-Forwarded-For` 해석 실패 포함)은
    집계하지 않는다. 2.47.0(`cycle0631`)부터는 잘 형성된 IPv6 `for=` 홉이
    유효 클라이언트로 채택되므로 카운터와 `forwarded_unresolved=1`의 모집단에서
    빠진다. 존 인덱스·`for=` 누락·`_hidden`/`unknown`·형식 오류·빈 필드·
    H2 및 H3 무효 `Forwarded` 등은 여전히 집계 대상이다. 또한
    2.47.0(`RT-76`)부터 HTTP/2(`magnus_h2_dispatch()`)는
    `nghttp2_session_mem_recv2()` 실행 중(`h2_in_mem_recv == true`)에는
    `NULL` 래치를 넘겨 카운터를 올리지 않고 스트림이 실제 커밋될 때만 관측해
    동일 패킷 내 `RST_STREAM`/`GOAWAY`/`PROTOCOL_ERROR`/미종료 EOF 취소
    스트림의 팬텀 카운터 증가를 차단한다.
  - 2.46.0의 무효 헤더 경계: HTTP/2(h2/h2c)는 요청 `HEADERS` 프레임의
    `magnus_h2_on_invalid_header()` 콜백으로 앞/뒤 SP·HTAB, OWS 전용, 금지된
    제어 바이트(VT/FF/DEL 등)가 포함된 RFC 9113 무효 `forwarded`를
    `forwarded_seen`/`forwarded_invalid`로 래치하고, 무효 `x-forwarded-for`는
    빈 요소(`""`)를 추가해(`headers_overflow` 포함) 분할 체인의 우측-좌측
    역추적을 중단시켜 fail-closed를 유지한다.
  - 2.50.0부터는 HTTP/3 연결별 Shadow QPACK 디코더가 각 요청의 첫 HEADERS를 관찰한다.
    `magnus_quic_shadow_apply()`는 주소 해석 전에 무효 `forwarded`를
    `forwarded_seen`·`forwarded_invalid`로 표시하고 무효 XFF를 원래 위치의
    빈 요소로 복원한다. 재구성 한도 초과는 `headers_overflow`로 처리한다.
    `shadow_failed`가 설정되면 해당 연결에서 이후 디스패치되는 요청은 실제
    필드가 없어도 무효 `Forwarded`로 처리되어 XFF 폴백이 막힌다. 신뢰 피어의
    요청이 주소 해석에 도달하면 이 경우도 `forwarded_unresolved`에 포함된다.
  - 해석되지 않거나 기준 피어가 `trusted_proxies`에 속하지 않은 경우, 그리고
    HTTP/1.1 `admin_only`, HTTP/1.1·HTTP/2 `gate_only`, HTTP/1.1 파싱 단계
    431 및 HTTP/2·HTTP/3 `headers_overflow`(AUTH 도달 전 431 조기 거부)에서는
    기준 피어 주소(`base_client_address`)가 유지된다. HTTP/1.1 keep-alive
    연결에서는 매 요청마다 `client_address`를 연결 기준 주소
    (`base_client_address`)로 초기화하고 `forwarded_unresolved` 플래그도 함께
    리셋한 뒤 신뢰 경계를 판정하므로, 이전 요청의 `X-Forwarded-For` 잔류나 L4
    PROXY protocol 뒤 비신뢰 클라이언트의 헤더 위조, 파싱 불가 우측 홉(예:
    `unknown`, `_hidden`, 존 인덱스 IPv6, 빈 요소 등) 건너뛰기로 위조할 수
    없다(계약·고정: `src/magnus_realip.h`,
    `tests/test-forwarded-xff-fallback.sh`,
    `tests/test-forwarded-unresolved.sh`,
    `tests/test-forwarded-ipv6-hop.sh`).
* `client_address`는 **IPv6 리터럴일 수 있다**(cycle2231, cycle0631). 유입
  경로는 세 가지다. (1) 신뢰 L4 밸런서가 PROXY protocol v1 `TCP6` 또는 v2
  `AF_INET6`로 IPv6 클라이언트를 연결 기준 주소(`base_client_address`)로 알려
  준 연결, (2) 2.47.0(`cycle0631`)부터 신뢰 L7 프록시(`trusted_proxies`)가
  `Forwarded`(예: `for="[2001:db8::1]"`, `for="[2001:db8::1]:443"`,
  `for="2001:db8::1"`) 또는 `X-Forwarded-For`(예: `2001:db8::1`,
  `[2001:db8::1]:443`)로 IPv6 홉을 전달한 HTTP/1.1·h2c·h2·HTTP/3 요청,
  (3) 2.48.0부터 `listen_address`로 IPv6에 바인드한 주 HTTP/HTTPS 리스너에
  직접 접속한 IPv6 피어다.
  표기는 `inet_ntop()` 정규형(소문자 축약, 대괄호 없음, 존 인덱스 없음 — 예:
  `2001:db8::1`)이다. 버퍼는 `MAGNUS_PHASE_ADDRESS_MAX`(46 =
  `INET6_ADDRSTRLEN`)이므로 가장 긴 표기도 잘리지 않는다. `::ffff:a.b.c.d`는
  직접 연결·PROXY protocol·전달 헤더 모두에서 **IPv4로 되돌려** 채우므로(듀얼스택
  밸런서·프록시가 실제 IPv4 클라이언트를 보고하는 형식) IPv4 클라이언트는 표기도
  판정도 전과 동일하다(폐기된 `::a.b.c.d`는 IPv6로 유지). 따라서 IPv4 리터럴
  비교로 판정하는 훅은 IPv6 클라이언트에 대해 **일치하지 않는다** — 전환 전에는
  그런 연결의 `client_address`가 *밸런서·프록시의* IPv4 주소였으므로 조용히
  일치했고, PROXY protocol 경로에서는 같은 이유로 그 클라이언트의
  `X-Forwarded-For`가 신뢰되어 `client_address` 위조가 가능했다.
  2.44.0(cycle0031)부터 `trusted_proxies`와 라우트 `source_cidr=`는 IPv4 CIDR뿐
  아니라 IPv6 CIDR(`<ipv6>/0-128`, `::ffff:a.b.c.d/96-128`은 대응 IPv4 CIDR로
  정규화; 존 인덱스·대괄호·`/129+`·`/96` 미만 `::ffff:`·선행 0 접두 길이
  `/00`/`/08`/`/032` 등 비정규 형식은 설정 오류로 거부; 2.46.0~2.47.0에서 설정
  파일 단일 `trusted_proxies =`·`route =` 행과 CLI `--trusted-proxies`·`--route`
  모두 1024바이트 목록·명세 버퍼 패리티를 유지하며 설정 파일의 내장 `NUL` 바이트는
  거부)도 받으며, family 불일치는 양방향 모두 일치하지 않는다. 따라서 직접 연결 또는 PROXY
  protocol로 얻은 IPv6 기준 주소와 전달 헤더 안의 IPv6 홉 모두
  `magnus_realip_is_trusted_client()`로 `trusted_proxies`와 대조된다 — 기준
  주소가 어떤 `trusted_proxies` 접두에도 속하지 않으면 그 연결의 전달 헤더는
  무시되고, 신뢰 프록시에서 전달된 체인의 우측-좌측 주행에서는 설정된 IPv6
  `trusted_proxies` 접두 안의 IPv6 홉을 프록시로 보아 지나치고 접두 밖의 우측
  끝 IPv6 홉을 유효 클라이언트(`client_address`)로 채택한다. 주 리스너는 기본 IPv4이며 `listen_address = ::`와
  기본값 `listen_v6only = off` 조합은 두 주소 계열을 받는다. QUIC 리스너는
  IPv4 전용이지만 신뢰 프록시의 전달 헤더로 H3에서도 유효 주소가 IPv6가 될 수
  있다(`docs/ARCHITECTURE.md`의 IPv6 절).
* `Forwarded` 헤더는 따옴표 인지(quote-aware) 분할과 RFC 7239 파라미터 경계
  검사를 적용해 따옴표 안의 `,` / `for=` 주입, 단일 요소 내 중복 `for=`,
  짝이 맞지 않거나 중첩된 따옴표, `=` 전후 공백·탭, 비-토큰 파라미터 이름 및
  비따옴표 비-토큰 파라미터 값(RFC 9110 `tchar` 외 구분자·C1·비-ASCII 등 —
  따옴표 없는 `for=2001:db8::1` 포함), 256요소 상한 초과, 분할된 `Forwarded`
  헤더 간 미종료 따옴표·후행 백슬래시 스머글링, 분할된 빈
  `Forwarded`/`X-Forwarded-For` 헤더 누락, IPv6 존 인덱스(`fe80::1%eth0`/
  `%25eth0`), IPv4·IPv6 대괄호 `[ip]` 뒤 잔여 문자, 그리고 일반 `ip:port` 및
  대괄호 `[ip]:port` 양쪽의 1~65535 범위 외·선행 0 포트(`:0`, `:080`,
  `:65536` 등)를 모두 fail-closed로 차단하며, 어느 실패에서도 `X-Forwarded-For`로
  폴백하지 않는다.
* 매칭 라우트 **식별자**는 `route_name`(라우트의 `name=`)이 우선이고, 이름이
  없을 때만 `route_index`(설정 파일 순서 인덱스)로 떨어진다. 둘을 한 문자열로
  합치는 결정은 `magnus_phase_route_identifier()` 한 곳에만 있다 — 이름이 있으면
  그 이름, 없으면 `#<인덱스>`, 매칭 자체가 없으면 `-`. 인덱스가 폴백인 이유는
  단순하다: 위에 라우트 하나를 끼워 넣으면 그 아래 모든 인덱스가 한 칸씩
  밀리므로, "라우트 3"에 건 정책이 아무 경고 없이 옆 라우트에 대한 정책이 된다.
  이름은 움직이지 않는다.
  `route_index`의 `0`은 **첫 번째 라우트**라는 유효한 값이므로 "매칭 없음"은
  `-1`로 따로 표현한다. 라우팅 자체를 건너뛰는(`skip_routing = true`) HTTP/1.1
  admin 채널과 HTTP/1.1·HTTP/2 `gate_only` 채널은 `-1`이며 `route_name`은 `""`다.
  반면 리터럴 `/proxy` 마운트가 활성화된 경우에도 `magnus_route_decide()`는
  `magnus_routes[]` 테이블을 계속 검사하므로, 일치하는 설정 라우트가 없을 때만
  `-1`/`""`이고 일치하는 설정 라우트가 있으면 첫 매칭 라우트의 `route_index`와
  `route_name`을 기록한다.
  `name=`은 설정 파서(`magnus_route_parse()`)가 받는 수식어이며 모든
  `action=`과 함께 쓸 수 있다. 검증은 1~63바이트, 첫 바이트는 `[A-Za-z0-9]`,
  나머지는 `[A-Za-z0-9_.-]`이고, 어긋나면 **잘라내지 않고 설정 오류로 거부**한다.
  라우트 간 이름 중복은 파서가 볼 수 없으므로 `magnus_config.c`(설정 파일)와
  `--route` 플래그 처리가 각각 같은 규칙으로 거부한다(byte-exact 비교이므로
  `api`와 `API`는 서로 다른 이름이다). `name=`을 한 번도 쓰지 않은 설정은
  식별자가 전과 동일하게 인덱스이며, 동작이 한 군데도 달라지지 않는다.

네 필드(`host`, `client_address`, `route_index`, `route_name`) 모두 세 디스패처의
**같은 한 지점**(`magnus_phase_admit(MAGNUS_PHASE_AUTH, ...)` 바로 앞)에서
`magnus_phase_request_context()` 한 번으로 주입된다. AUTH·RESPONSE·LOG 훅이
하나도 없으면 이 네 필드를 읽을 훅이 없어 복사와 주소 변환을 생략한다.
훅 등록은 디스패치 전에 완료되며 INGRESS·ROUTE는 이 지점보다 앞선다.
해당 필드를 읽는 훅이 있는데 한 프로토콜에서 이 호출이
빠지면 host/route 기반 훅이 `""`/`-1`을 보고 **통과**시키는 fail-open이 되고,
바깥에서는 정상 허용과 구분되지 않는다 — Makefile의 호출 지점 카운트와
`tests/test-auth-view.sh`·`tests/test-auth-route-name.sh`가 그것을 고정한다
(`tests/test-auth-view.sh`는 `host`/`client_address`/`route_index` 중 하나라도
비면 503으로 거부하는 탐지용 훅을 포함한다).

**생략 조건의 교차 검증 (cycle1831 RT-114).** 생략 여부는
`magnus_phase_engine.needs_context` 한 개의 불리언이며, 이것이 틀리는 방향은
두 가지뿐인데 둘 다 소리 없이 틀린다 — 게이트는 남고 호출이 빠지면 해당
프로토콜만 fail-open이 되고(위 문단의 모양), 호출은 남고 게이트가 빠지면
최적화만 조용히 사라진다. 그래서 Makefile은 게이트 수(magnus.c 2, magnus_quic.c
1)에 더해 **게이트 바로 다음 줄이 그 호출 자신임**(`grep -A1`)까지 고정하고,
`tests/test-phase.c`는 다섯 단계의 **32개 부분집합 × 등록 순서 정·역방향**과
네 가지 등록 실패 경로(핸들러 NULL, 이름 NULL, 범위 밖 단계, 테이블 포화)를
전부 확인한다. 등록 실패는 훅을 테이블에 넣지 않으므로 플래그도 올리지 않아야
하고, 한 번 올라간 플래그는 이후 INGRESS/ROUTE 훅 등록으로 다시 내려가지
않아야 한다(단조). `tests/test-pentest.sh` RT-114가 실측 쪽을 맡는다: 훅이
있을 때 네 필드가 H1·h2c·H3에서 **동일한 판정**을 내는지(각 거부마다 값 하나만
다른 허용 쌍을 붙여, "훅이 그 값으로 판정했다"와 "훅이 아예 호출되지 않았다"를
구분한다), `PROFILE=required` 빌드에서도 동일한지, 그리고 훅이 없을 때
`source_cidr=` 거부·액세스 로그 `client_ip=`·프록시 레그(authority, 자격증명,
request id)가 전혀 달라지지 않는지.

`gate_only` 채널에서는 `route_index`가 정상적으로 `MAGNUS_PHASE_ROUTE_NONE`이다
— 게이트 연결은 라우트 매칭 자체를 건너뛰므로(admin 채널, `/proxy` 마운트와
같은 취급) "매칭된 설정 라우트 없음"이 맞는 값이고, 따라서 위 503 탐지 훅은
게이트에서 **503을 답하는 것이 정상**이다. 같은 채널에서 `host`는 정상 주입되며
(호스트 키 거부가 게이트 자신의 403보다 먼저 나온다), AF_UNIX 피어에는
`trusted_proxies`가 매칭할 IPv4 주소가 없으므로 게이트로 들어온
`X-Forwarded-For`는 채택되지 않는다 — RT-114 C절이 이 셋을 모두 고정한다.

자격증명 **값**과 쿠키 **값**은 의도적으로 뷰에 담지 않는다 — 뷰는 등록된 모든
훅에 그대로 전달되므로, 토큰이 들어 있으면 로그/트레이스 훅 하나로 액세스 로그에
새어나간다. 값 자체가 필요한 판정은 Auth 셀의 요청 경로가 맡는다(아래 7절).
Makefile의 `! grep` 소스 체크는 `src/magnus_phase.h`에 6개 접두사
(`authorization`, `credential`, `cookie`, `token`, `bearer`, `secret`)로
시작하는 `char` 필드 선언이 추가되는 것을 막는다(포인터·구조체나 다른 이름까지
포괄하는 검사는 아니다).

`has_credential`은 세 프로토콜 모두 `magnus_http_has_credential()`로 계산한다:
단일 비어 있지 않은 비-OWS, ASCII 인쇄 가능 문자(SP/HTAB 허용, C0·DEL·C1·비-ASCII/유니코드 공백 차단)로만 이루어지고 단일 값 최대 4078바이트(`len >= 4079` 거부) 한도 내의 `Authorization` 헤더가 있을 때만
`true`이며, 빈 값·공백 전용·중복 `Authorization`·제어 바이트·C1·비-ASCII/유니코드 공백·4078바이트 초과는 fail-closed로
`false`다. 앞선 무관한 `proxy_invalid` 헤더는 유효한 `Authorization`을 가리지
않으며, 역프록시 캐시 우회용 `has_auth`는 일반 헤더 처리에 도달한 모든 `Authorization` 출현에 대해
유지된다(참고: 유효한 4078바이트 이하 `Authorization`과 `Content-Type`이 합쳐져
4096바이트 `proxy_fields` 버퍼를 넘길 때는 `proxy_invalid`만 세워져 프록시 경로가
400이 되며 `auth_invalid`는 세워지지 않아 `has_credential`은 `true`로 유지된다).
이 fail-closed 판정은 그대로 남아 있지만, 6절의 자격증명 admission이 AUTH 직후에
`auth_malformed` 결함들을 400으로 거부하므로 `has_auth && !has_credential`
상태로 디스패치까지 가는 요청은 더 이상 없다(훅이 직접 401을 고른 경우는 제외 —
6절).


## 3. 동기 IPC 0회

`AUTH`는 등록된 훅을 이벤트 루프 안에서 직접 호출할 뿐이다. 일반 요청 경로에
셀 IPC·소켓·`poll()`이 추가되지 않으며, `AUTH` 훅이 0개인 출시 빌드(전체
등록 훅은 `INGRESS`의 `request-trace`, priority 100 한 개)에서는
`magnus_phase_run()`이 정렬된 훅 배열을 phase로 필터링하며 한 번 훑고 끝난다.
Auth/Policy 셀이 도입되더라도 이 지점에서 **동기** 요청을 보내서는 안 된다
(이벤트 루프 blocking 금지는 phase 엔진의 기존 규약이다). 캐시된 판정을 메모리에서
읽고, 미스는 비동기로 처리하는 형태가 전제다.

## 4. 면제·조기 거부·팬텀 로그와의 관계

* **`/healthz`·`/metrics` 면제**: rate limit만의 정책이다. phase 훅에는 어떤 면제도
  없고 `/healthz`, `/metrics`, admin 채널, `gate_only` 후보까지 전부 `AUTH`를 거친다.
  프로브 트래픽을 통과시키고 싶은 훅은 `request->path`를 보고 스스로 결정한다
  ("조용히 호출되지 않는" 대신 "호출된 뒤 통과시킨다").
  `tests/test-auth-phase.sh`가 `MAGNUS_PHASE_AUTH_DENY_ALL` 모드로 네 진입점 모두에서
  `/healthz`·`/metrics`가 403으로 거부되는 것을 고정한다.
* **게이트 진입 조건(2.50.0)**. `--config` 기동 시 `--gate-fd`와
  `--gate-socket`은 함께 지정하고 `--upgrade-socket`도 제공해야 한다.
  누락 시 소켓 생성 전에 종료 코드 2로 거부한다. 게이트는 `SO_PEERCRED`로
  유효 UID와 기동 시 저장한 감독 부모 PID를 모두 확인한다. 이 검사는 요청 AUTH보다 앞선다.
* **게이트 본문 검사(2.49.0)**. `gate_only`의 GET/HEAD는 경로와 무관하게
  양수 Content-Length가 있으면 H1에서 AUTH 전에 파서가 400으로 거부한다.
  TLS H2는 양수 길이 선언 또는 첫 비어 있지 않은 DATA로 디스패치한다.
  AUTH와 자격증명 검사를 통과하면 게이트 분기에서 경로 검사보다 먼저
  본문이 있는 GET/HEAD(양수 길이 선언 포함)에 400을 반환한다.
  본문 없는 GET/HEAD `/healthz`는 200(드레인 중 503), 나머지는 403이다.
* **조기 거부**: 1절 참조. 라우팅 이전 거부는 `AUTH`에 도달하지 않는다(HTTP/1.1
  `magnus_h1_reject_early()`는 `INGRESS`·`LOG`를 직접 실행하며 2절 참고처럼
  `request = {0}`으로 초기화해 `route_index`가 `0`이다).
* **팬텀 로그 보장**: 거부 응답은 각 프로토콜의 기존 응답 funnel
  (`magnus_prepare_response()` / `magnus_h2_submit_text()` /
  `magnus_quic_http_submit_text()`)로 나가므로, 요청당 `magnus_access_log()`
  호출 1회 · 카운터 1회 · 레이턴시 샘플 1회 · `MAGNUS_PHASE_LOG` 1회라는 기존
  보장이 그대로 적용된다. 거부가 로그 호출을 누락시키지도, 형제 줄을 만들지도
  않는다(실제 액세스 로그 1줄 출력 여부는 로그 활성화 `magnus_access_log_enabled`,
  샘플링 `magnus_access_log_sample`, 비블로킹 버퍼/stderr/로그 셀 드롭 정책
  `magnus_access_log_dropped_bytes`에 따른다).
* **`RESPONSE`와의 관계**: 거부 응답도 응답이므로 `RESPONSE` 게이트를 거친다
  (`magnus_phase_admit_once()`의 래치가 재진입을 막는다).

## 5. 빌드 프로필 (`make PROFILE=...`)

"이 바이너리는 Auth 훅이 보지 않은 요청을 절대 처리하지 않는다"는 성질은 설정
키가 아니라 **빌드 속성**으로 둔다. 운영자가 배포하는 산출물의 성질이고, 장비에서
편집·리로드되는 파일(오타 한 번)이 그것을 깰 수 있으면 안 되기 때문이다.
`magnus_auth_profile_t`(`src/magnus_phase.h`) 참조.

| `PROFILE=` | 추가되는 `-D` | AUTH 훅 0개일 때 | 비고 |
| --- | --- | --- | --- |
| `default` (기본값) | 없음 | 정상 기동, 무조건 통과 | 프로필 도입 이전과 **완전히 동일**. 기동 출력도 한 줄도 늘지 않는다 |
| `off` | `-DMAGNUS_AUTH_PROFILE=MAGNUS_AUTH_PROFILE_OFF` | 정상 기동, 무조건 통과 | `default`와 동작이 같다. 선택을 "물려받는" 대신 명시하고 싶을 때 |
| `required` | `-DMAGNUS_AUTH_PROFILE=MAGNUS_AUTH_PROFILE_REQUIRED` | **기동 거부** (rc≠0) | 훅이 1개 이상이면 정상 기동하며 기동 시 프로필 한 줄을 출력한다 |

* 그 외 값은 `make` 파싱 단계에서 `$(error)`로 실패한다. 오타난 프로필이 조용히
  기본 빌드를 만들어내면 안 된다.
* 매크로를 읽는 번역 단위는 `src/magnus.c` **하나**(main()의 기동 게이트)뿐이다.
  판정 함수 `magnus_phase_profile_check()`는 프로필을 인자로 받으므로
  `src/magnus_phase.c`는 프로필과 무관하게 한 번만 컴파일되고,
  `tests/test-auth-profile.c`가 한 프로세스에서 두 프로필을 모두 검증할 수 있다.
* `required`가 거부하는 것은 "AUTH 훅 0개"다. 특정 이름의 훅을 요구하지 않는다 —
  엔진은 Auth 셀의 훅과 다른 훅을 구별할 방법이 없고, 이름 규약을 만들면 조용히
  틀릴 수 있는 지점이 하나 더 늘 뿐이다.
* 거부는 `main()`이 옵션·설정을 파싱하고 phase 훅을 등록한 직후, **리스너·소켓
  생성(`--port`, `--admin-socket`, `--upgrade-socket`, `--gate-socket`,
  `--inherit-fd`)과 `listening` 출력·readiness 바이트·리액터 진입 앞**에서
  일어난다. 따라서 거부된 바이너리는 포트를 바인드하거나 기존 Unix 소켓
  (admin/upgrade/gate/셀 소켓)을 덮어쓰거나 unlink하지 않으며 요청은 단 한 건도
  처리되지 않고 영구 기동 거부 코드(rc=2)로 종료한다. `magnusd` 역시 단일
  인스턴스와 `--workers N` 런처 모두 제어 소켓이나 `.log`/`.dns`/`.health`
  (및 `.wN*`) 셀 소켓에 이미 살아 있는 리스너가 있으면 워커 포크·롤백 스냅샷
  덮어쓰기·셀 기동·unlink 전에 기동을 거부하며, 워커가 영구 기동 거부(rc=2)로
  종료하면 `--workers N` 런처가 무한 재시작 루프에 빠지지 않고 즉시 종료한다.
  미정의 프로필 열거값도 `magnus_phase_profile_check()`에서 fail-closed로
  거부한다.
* `PROFILE`을 바꾸면 `build/profile.stamp`를 통해 `build/magnus.o`가 다시
  컴파일된다(매크로는 전처리기까지만 닿으므로 `.d` 의존성만으로는 stale이 된다).
* `make test`는 `default`/`off`에서만 동작한다. `PROFILE=required`는 출시 훅
  집합으로는 의도적으로 기동하지 않는 바이너리를 만들기 때문에, 서버를 쓰는 모든
  테스트가 같은 한 가지 이유로 실패하며 아무것도 알려주지 않는다. required
  프로필 자체는 `make test`가 직접 빌드하는 `build/magnus-profile-*` /
  `build/magnus-phase-block-required` 바이너리로 `tests/test-auth-profile.sh`가
  검증한다.

프로필이 요청 경로를 바꾸는 일은 없다. 등록된 AUTH 훅을 건너뛰는 프로필은
존재하지 않으며, 요청당 비용은 두 프로필에서 동일하다.

## 6. 자격증명 admission (결함 `Authorization` 400 통일)

`Authorization` 헤더가 **있는데 자격증명이 아닌** 요청 — 두 번 보냈거나, 빈
값이거나, 공백(OWS) 뿐이거나, 허용 외 바이트(HTAB 외 C0 제어 바이트, DEL `0x7F`,
C1 제어 바이트 `0x80..0x9F`, 그 밖의 비-ASCII/유니코드 공백 `>= 0x80`)가 있거나,
단일 값이 4078바이트를 초과(`len >= 4079`)한 경우 —
(`magnus_http_auth_malformed()`, `src/magnus_http.h`)은 프로토콜과 라우트 종류에
무관하게 **400**이다. 판정 함수는 `magnus_http_has_credential()`의 여집합으로
정의되어 있어, 모든 요청에 대해
`has_auth == (has_credential || auth_malformed)`이고 둘이 동시에 참일 수 없다.

### 6.1 2.41.0에서 무엇이 달랐나 (음성 대조 실측)

| route | auth | H1 | h2c | h2 | H3 |
| --- | --- | --- | --- | --- | --- |
| static | dup / empty / ows | 200 | 200 | 200 | 200 |
| proxy | dup | 400 | 400 | 400 | 400 |
| proxy | empty / ows | 200 | 200 | 200 | 200 |
| grpc | dup / empty | 505(H2 전용 라우트) | 200 | 200 | 505 |
| fastcgi | dup / empty | 502(업스트림 도달) | 505 | 505 | 505 |
| ws(proxy) | dup | 400 | — | — | — |
| ws(proxy) | empty / ows | 200 | — | — | — |

즉 중복은 **HTTP/1.x로 업스트림에 중계되기 직전인 프록시 라우트에서만**
거부됐고(`proxy_invalid` 래치), 빈 값·공백 전용은 **어디에서도** 거부되지 않아
FastCGI 애플리케이션·gRPC 업스트림·WebSocket 피어에게 그대로 전달됐다. 이
게이트웨이는 이미 그것을 자격증명으로 치지 않기로(`has_credential == false`)
결정한 헤더인데도 그랬다. 한 요청을 두고 두 쪽이 "인증됐는가"에 서로 다르게
답하는 상태 자체가 문제이지, 둘 중 누가 옳은지는 게이트웨이가 열어둘 질문이
아니다. 같은 이유로 이 코드베이스는 이미 중복 `Content-Length`와 정규화 불가
요청 타깃을 admission 단계에서 400으로 거부한다.

### 6.2 지금 동작

세 디스패처(`magnus_dispatch_request()`, `magnus_h2_dispatch()`,
`magnus_quic_http_dispatch()`)에서 **AUTH 직후, 모든 디스패치 분기 앞**에 같은
검사가 한 번씩 있다. gate_only·route_denied·메서드 검사·`/healthz`·`/metrics`·
admin 404·gRPC·FastCGI/SCGI/uwsgi·캐시 조회·WebSocket 업그레이드·역프록시가 전부
그 아래이므로, 결함 있는 자격증명을 들고 온 요청은 업스트림 소켓·풀링된 레그·
캐시 엔트리 어디에도 닿지 않는다(AUTH 거부와 같은 성질).

* **AUTH '이후'인 이유.** 2.40.0이 세운 "AUTH 훅의 명시적 판정이 최종"이라는
  성질을 유지하기 위해서다(`tests/test-pentest.sh` RT-49가 반대편에서 고정한다).
  자격증명이 없는 요청에 401을 고르는 정책 훅은 계속 401을 답하고, 400으로
  바뀌지 않는다. **AUTH 훅이 0개인 빌드(= 모든 출시 빌드)에서는 AUTH 앞/뒤가
  바깥에서 구분되지 않으므로** 통일 자체는 이 순서 선택에 의존하지 않는다.
  순서를 AUTH 앞으로 옮기려면 세 호출 지점을 `magnus_phase_admit()` 위로
  올리기만 하면 되지만, 그 순간 위 성질이 깨지고 RT-49의 401 단정들이 400이
  된다 — 정책 합의가 먼저 필요한 변경이다.
* **바뀌지 않는 것.** 캐시 우회용 `has_auth`는 여전히 일반 헤더 처리에 도달한 모든 `Authorization`
  출현에 대해 참이고, `magnus_http_has_credential()`의 fail-closed도 그대로다
  (이제는 둘 다 단일 방어선이 아니라 이중 방어다). 정상적인 단일
  `Authorization` 요청은 모든 경로에서 전과 동일하다 — 상태·본문·업스트림
  도달·업스트림이 받는 헤더까지.
* **프로토콜 라이브러리 경계(알려진 비대칭).** h2/h2c/H3에서 값이 공백 전용인
  `Authorization` 필드는 RFC 9113 8.2.1 / RFC 9114 4.1.2·4.2상 malformed이며
  nghttp2/nghttp3가 **일반 헤더 콜백 전에 그 필드를 제거한다**
  (`NGHTTP3_ERR_REMOVE_HTTP_HEADER`, nghttp2의 invalid-header 경로). 따라서
  그 세 경로에서 OWS 전용 `Authorization`은 "헤더가 아예 없는 요청"으로 도착해
  400이 아니라 정상 처리되며, 게이트웨이도 업스트림도 자격증명을 보지 않는다.
  HTTP/1.1과 HTTP/1.1 요청을 그대로 이어받는 `Upgrade: h2c` 스트림 1은
  400이다(후자는 101 전환 뒤 스트림 1이 `:status: 400`으로 응답).
  2.46.0에서 HTTP/2에 추가된 `magnus_h2_on_invalid_header()` 콜백은 Real-IP
  fail-closed 불변량을 지키기 위해 `forwarded`와 `x-forwarded-for`만 래치하며,
  OWS 전용 `authorization`은 래치하지 않는다. 2.50.0의 H3 Shadow QPACK도
  같은 두 전달 헤더만 반영하므로 이 필드로 `has_auth`나 `auth_malformed`를
  설정하지 않는다. 이 동작은 `tests/test-auth-credential-reject.sh` 및
  `tests/test-pentest.sh` RT-60에서 확인한다.
* **`Proxy-Authorization`은 대상이 아니다.** 이 게이트웨이가 읽는 자격증명
  헤더가 아니므로 단독 `Proxy-Authorization`은 `has_auth`도 `auth_malformed`도
  아니며 `has_credential`을 참으로 만들지 않는다. 다만 `Proxy-Authorization`과
  결함 `Authorization`을 함께 보낸 요청은 그대로 400이다.
* **캐시·`gate_only`·`admin` 일관성.** 예열된 `cache=on` 라우트에 결함
  `Authorization`을 보내도 캐시 적중·적재 없이 400으로 차단되며, `gate_only`와
  `admin_socket` 채널 역시 AUTH 직후 동일하게 400으로 거부한다(훅의 명시적
  거부 판정이 있으면 훅 판정이 우선).
* **중복 `Content-Type`은 그대로 프록시 전용 400이다.** `proxy_invalid`에는
  "업스트림으로 중계될 때만 문제인" 결함(과대 헤더 블록, 중복 Content-Type)도
  섞여 있고, 그것까지 모든 라우트 종류로 넓히는 것은 별개의 결정이다.

## 7. 프레이밍 계층 우회 감사 (RT-150)

AUTH 호출 지점이 세 디스패처에 **존재한다**는 것과, 그 게이트를 **프레이밍
계층에서 돌아갈 수 없다**는 것은 다른 명제다. 전자는 1절·2절과
`tests/test-auth-phase.sh`(평범한 GET 한 발, 네 진입점)가 고정한다. 후자를
H2/H3 경로에 대해 실측한 것이 RT-150이며, 결과를
`tests/test-rt150.py`가 회귀로 고정한다.

### 7.1 측정 방법 (양방향 대조)

"막혔다"만 보면 감사가 스스로를 속인다 -- 프로브가 디스패치에 도달조차 못
했을 때도 똑같이 막힌 것처럼 보이기 때문이다. 그래서 같은 벡터 행렬을 두
바이너리에 동일하게 쏜다.

* **음성 대조(gated)** -- `build/magnus-phase-block` +
  `MAGNUS_PHASE_AUTH_DENY_ALL`. AUTH 훅이 모든 요청을 403으로 거부한다.
  단정: 어떤 벡터도 200이 아니고, 어떤 응답 바이트에도 비밀 정적 본문 마커가
  없으며, 게이팅된 `action=proxy` 라우트에 대한 업스트림 적중이 0이다.
* **양성 대조(open)** -- AUTH 훅이 0개인 평범한 `build/magnus`. 단정:
  디스패치까지 도달하는 벡터는 실제로 200 + 비밀 본문을 돌려준다.

두 대조의 차집합이 결론이다. 양성 대조에서 비밀을 흘리는 벡터가 음성
대조에서 단 하나도 흘리지 않으면, 그 벡터로는 AUTH를 우회할 수 없다. 2.78.0
기준 측정에서 정적 타깃·프록시 타깃 각각 **47벡터 중 26벡터가 디스패치에
도달**(양성 대조에서 비밀 유출)했고, 음성 대조에서는 **47벡터 전부 비유출 ·
비200 · 업스트림 적중 0**이었다. 즉 우회는 없다.

양성 대조가 비어 있으면(어떤 프로토콜에서 단 하나의 벡터도 디스패치에
도달하지 못하면) 테스트는 그 자체로 실패한다 -- 음성 대조가 아무것도 증명하지
못하는 상태를 통과로 기록하지 않기 위해서다.

### 7.2 감사한 벡터

| 프로토콜 | 벡터 |
| --- | --- |
| HTTP/1.1 | 평문 GET · 잘못된 자격증명 · HTTP/1.0 · absolute-form 타깃 · `TRACE` · 파이프라이닝 · `Upgrade: websocket` · `Upgrade: h2c`(101 전환 후 스트림 1) · chunked 본문 · CL+TE 스머글링 · `CONNECT` · 중복 `Authorization` · `Expect: 100-continue` |
| HTTP/2 (h2c prior knowledge **및** TLS+ALPN h2 양쪽) | 평문 GET · 잘못된 자격증명 · HEADERS + 빈 DATA(FIN) · `:path`를 덮어쓰는 트레일러 · `authorization`을 뒤늦게 보내는 트레일러 · HEADERS(FIN) + 같은 패킷 RST_STREAM · CONTINUATION 분할 헤더 블록 · `CONNECT`(authority-form) · 확장 `CONNECT`(`:protocol`) · 한 연결 위 연속 2스트림 · GET + `content-length: 5` + 빈 FIN · PRIORITY 선행 |
| HTTP/3 | 평문 GET · 트레일러 · 같은 UDP 패킷 형제 스트림 · FIN 없는 본문 · 본문 도중 취소 + 후속 요청 · 한 연결 위 3연속 요청 · 중복/빈 `Authorization` · `Proxy-Authorization` 단독 · 경로 이전(NAT 리바인드) |

### 7.3 왜 우회가 성립하지 않는가 (구조적 이유)

* **트레일러는 요청 뷰를 바꾸지 못한다.** H2는 `magnus_h2_on_header()`가
  `frame->headers.cat != NGHTTP2_HCAT_REQUEST`를 먼저 거르므로 트레일러
  필드가 `stream->parsed`에 들어가지 않는다. `:path`를 담은 트레일러는
  nghttp2 자신이 PROTOCOL_ERROR로 스트림을 리셋한다. H3도 같은 결과다
  (`QUIC_TRAILERS` 벡터, 양쪽 대조 모두에서 상태가 헤더 섹션의 것과 동일).
* **스트림 리셋은 디스패치를 앞당기지 않는다.** HEADERS(FIN) 직후 같은
  패킷에 RST_STREAM이 오면 `magnus_h2_on_invalid_frame_recv()`가
  `stream->dispatched = true`로 디스패치를 **취소**한다(팬텀 로그 방지).
  H3는 `magnus_quic_flush_pending_dispatches()`가 `ngtcp2_conn_read_pkt()`
  성공 이후에만 돌므로 같은 성질을 갖는다. 어느 쪽도 "AUTH를 건너뛴 응답"이
  아니라 "응답 자체가 없음"이다.
* **`CONNECT`는 디스패치 분기에 도달하지 않는다.** 이 증분은 RFC 9113 8.5 /
  RFC 9220의 확장 `CONNECT`를 구현하지 않는다. H2의 authority-form
  `CONNECT`는 `:path`가 없으므로 `stream->parsed.target[0] == '\0'`
  조기 거부(400)에 걸리고, `:protocol`을 단 확장형은 nghttp2가 리셋한다.
  H1은 파서가 400이다. 어느 경우도 콘텐츠를 내보내지 않는다.
* **`Upgrade: h2c`의 101은 AUTH 앞에서 나가지만 오라클이 아니다.**
  `magnus_process_request()`는 `magnus_h2c_upgrade_eligible()`을
  `magnus_dispatch_request()`보다 먼저 보므로, 업그레이드 요청 자체는 H1의
  INGRESS/ROUTE/AUTH를 거치지 않고 101을 받는다. 그러나 `101`의 조건은
  `Upgrade`/`Connection`/`HTTP2-Settings` 세 헤더뿐이고 **요청 타깃을 전혀
  보지 않으므로**, 존재하는 경로든 없는 경로든 게이팅된 경로든 답이 같다 --
  즉 상태로 경로를 구분할 수 없다. 실제 요청은 101이 플러시된 뒤
  `magnus_h2c_activate()`가 여는 스트림 1에서 `magnus_h2_dispatch()`를 거치며,
  거기서 INGRESS -> rate limit -> ROUTE -> AUTH를 전부 받는다. 요청당
  액세스 로그 1줄과 rate-limit 토큰 1개도 그 스트림 1 쪽에서 소비된다
  (요청 1건 = 로그 1줄 = 토큰 1개, 4절의 보장 그대로).
* **조기 거부는 우회가 아니다.** 1절·4절대로 라우팅 이전 거부(405/414/431/
  400/429)는 AUTH에 도달하지 않는다. 그 응답들은 모두 고정 문자열이며 어떤
  경로의 존재도, 어떤 콘텐츠도 노출하지 않는다. 양성 대조에서도 똑같이 비밀을
  흘리지 않는다는 점이 "거절"과 "우회"의 구분을 눈에 보이게 만든다.
* **라이브러리 경계에서 끊기는 요청.** `:authority`를 뺀 H3 요청, 요청
  스트림 위의 SETTINGS, 예약된 H2 프레임, QPACK 오류 등은 nghttp3가
  malformed로 판정해 스트림/연결을 끊는다(`magnus_quic_arm_h3_error()`가
  RFC 9114 8.1 응용 오류 코드로 CONNECTION_CLOSE를 보낸다). 응답이 없으므로
  AUTH 판정도 필요 없다.

### 7.4 이 감사가 덮지 않는 것

* Auth 훅이 **실제 자격증명 값**으로 판정하는 경우의 우회(토큰 위조, 재생,
  `Authorization` 파싱). 현재 뷰는 유무 비트만 전달하므로(2절) 그 표면 자체가
  아직 없다 -- Auth/Policy 셀이 생길 때 별도 감사가 필요하다.
* 0-RTT/early data 상의 재생. 현재 QUIC 리스너는 0-RTT를 수락하지 않으며
  이 행렬의 H3 벡터는 전부 1-RTT 핸드셰이크 확정 후에 나간다.
* `magnusd` 감독 경로와 셀 IPC. 데이터 평면 밖이다.

## 8. 아직 없는 것

* Auth/Policy 셀 자체(요청 경로, 캐시, 비동기 조회)와 그 설정 키.
* 헤더 값 기반 판정. 현재 뷰는 `Authorization` **유무**만 전달한다.
* 런타임 프로필 전환. 프로필은 빌드 속성이며 설정 리로드로 바뀌지 않는다.
* 자격증명 admission을 AUTH **앞**으로 옮기는 것(6.2의 순서 논의).
* h2/H3에서 라이브러리가 제거한 OWS 전용 `Authorization`을 근거로 한 거부.
  H2 무효 헤더 콜백과 H3 Shadow QPACK 모두 이 필드를 인증 판정에 반영하지
  않는다(2절·6.2절).
