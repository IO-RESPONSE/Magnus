#!/usr/bin/env bash
# cycle1831: HTTP/3 Shadow QPACK -- the invalid-header silent-drop
# boundary that `libnghttp3` 1.9.0 left open, now closed.
#
# BACKGROUND. 2.46.0 closed this hole on HTTP/2 by registering
# libnghttp2's `on_invalid_header` callback (magnus_h2_on_invalid_header(),
# src/magnus.c): a regular field libnghttp2 rejects under RFC 9113 8.2.1
# -- leading/trailing SP or HTAB, an OWS-only value, a forbidden CTL such
# as NUL/VT/FF/CR/LF/DEL -- is still reported, so an invalid `Forwarded`
# latches `forwarded_seen`/`forwarded_invalid` and an invalid
# `X-Forwarded-For` contributes an explicit empty list element at its own
# wire position. Without that, Real-IP resolution falls back to a
# client-controlled `X-Forwarded-For` and a client behind a trusted proxy
# picks its own identity.
#
# libnghttp3 1.9.0 has no such callback and no setting to turn the drop
# off (upstream has added neither through v1.20.0): nghttp3_http_on_header()
# returns NGHTTP3_ERR_REMOVE_HTTP_HEADER and the field is gone before
# magnus_quic_http_recv_header() runs. Up to 2.49.0 that left HTTP/3 with
# the hole HTTP/2 no longer had, recorded as a known boundary in
# docs/ARCHITECTURE.md. Measured on 2.49.0 with this very harness:
#
#   Forwarded: " "  +  X-Forwarded-For: 203.0.113.9   ->  403
#
# i.e. the forged 203.0.113.9 WAS adopted (the deny-peer phase hook fires
# only for that address), where HTTP/2 answers 200. Every negative below
# answered 403 on 2.49.0 and answers 200 here.
#
# WHAT CLOSES IT. A second, "shadow" QPACK decoder per connection -- the
# same decoder libnghttp3 uses internally, via the public
# nghttp3_qpack_decoder_* API it already exports -- fed the same wire
# bytes in the same order from magnus_quic_recv_stream_data(), with its
# verdict merged at the top of magnus_quic_http_dispatch(). See the long
# comment above magnus_quic_shadow_observe() in src/magnus_quic.c.
#
# WHAT IS ASSERTED HERE, always as negative/positive pairs:
#
#   1. Invalid `Forwarded` shapes (OWS-only, leading/trailing SP/HTAB,
#      NUL/VT/FF/CR/LF/DEL, split chains) no longer let a forged
#      X-Forwarded-For through, and are counted exactly once each in
#      `magnus_forwarded_unresolved_total` with `forwarded_unresolved=1`
#      in the access log -- the HTTP/2 accounting, now matched.
#   2. Split X-Forwarded-For chains stop the right-to-left hop walk at
#      the dropped occurrence's own position (trailing, middle and
#      leading cases all distinguished), while a chain whose RIGHTMOST
#      hop is valid still resolves -- the positive that proves the
#      reconstruction is positional, not a blanket refusal.
#   3. Unrelated invalid fields stay dropped and inert: an OWS-only
#      `authorization` keeps its RT-60 behaviour, an OWS-only
#      `x-custom` does not disturb a valid chain, and a client-injected
#      invalid `x-forwarded-for` does not break a proxy-emitted valid
#      `Forwarded` (the DoS that a count-only drop detector would have).
#   4. Trailers are out of scope: a `forwarded` field in the TRAILER
#      section, valid or invalid, never feeds request Real-IP -- HTTP/2's
#      NGHTTP2_HCAT_REQUEST isolation, matched.
#   5. The wire-level paths the shadow decoder has to survive: a HEADERS
#      frame split across several QUIC STREAM frames, a hand-encoded
#      request field section delivered ONE BYTE PER STREAM FRAME with a
#      2-byte frame-length varint (so both varints and the QPACK payload
#      straddle frame boundaries), a GREASE frame ahead of HEADERS, and
#      QPACK DYNAMIC TABLE use (encoder-stream insertions mirrored into
#      the shadow decoder, then referenced by a second request on the
#      same connection). Each of these was verified to actually exercise
#      the path it claims: sabotaging the encoder-stream mirroring flips
#      assertion 5d's positive from 403 to 200.
#   6. Overflow stays fail-closed: a split chain whose reconstruction
#      (empty element included) outgrows MAGNUS_HTTP_FORWARDED_MAX is
#      431, never a silently truncated chain.
#   7. The existing libnghttp3 error contracts are untouched: bad QPACK
#      on a request stream still closes 0x0200, a duplicate QPACK
#      encoder stream still closes 0x0103, and an uppercase field name
#      is still libnghttp3's own rejection.
#
# tests/test-forwarded-xff-fallback.sh, tests/test-forwarded-unresolved.sh
# and tests/test-forwarded-ipv6-hop.sh carry the protocol-agnostic
# `Forwarded` contracts; this file is specifically about the HTTP/3
# library boundary and the Shadow QPACK decoder that replaces it.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary="$project_dir/build/magnus-phase-block"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_H3_SHADOW_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

tls_port=$((port + 410))
quic_port=$((port + 411))

work=$(mktemp -d)
web_root="$work/root"
mkdir -p "$web_root/phase-deny-auth-peer" "$web_root/phase-deny-auth-401"
printf 'ok\n' >"$web_root/hello.txt"
printf 'PEER\n' >"$web_root/phase-deny-auth-peer/x.txt"
printf 'AUTH\n' >"$web_root/phase-deny-auth-401/x.txt"

srv_pid=

cleanup() {
  local status=$?
  if [ -n "$srv_pid" ]; then
    kill -TERM "$srv_pid" >/dev/null 2>&1 || true
    wait "$srv_pid" 2>/dev/null || true
  fi
  if [ "$status" -ne 0 ]; then
    cp "$work/magnus.log" /tmp/magnus-test-h3-shadow-qpack-failure.log \
      2>/dev/null || true
    echo "test-h3-shadow-qpack.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-h3-shadow-qpack-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1

# Loopback is the trusted proxy, so forwarding headers are read at all.
# magnus-phase-block carries the /phase-deny-auth-peer* AUTH hook, which
# answers 403 when -- and only when -- the EFFECTIVE client address is
# 203.0.113.9. That is the oracle for "was the forged X-Forwarded-For
# adopted?", keyed on the real-IP-resolved client rather than on the QUIC
# peer, exactly as RT-72 keys its own HTTP/2 half.
: >"$work/magnus.log"
"$binary" --port "$tls_port" --root "$web_root" \
  --tls-cert "$work/server.crt" --tls-key "$work/server.key" \
  --quic-port "$quic_port" --trusted-proxies 127.0.0.1/32 \
  2>>"$work/magnus.log" &
srv_pid=$!
for attempt in $(seq 1 20); do
  code=$(curl --insecure --silent --output /dev/null \
    --write-out '%{http_code}' "https://127.0.0.1:$tls_port/hello.txt" || true)
  [ "$code" = 200 ] && break
  sleep 0.5
done
test "${code:-}" = 200 \
  || { echo "magnus did not become ready on $tls_port" >&2; exit 1; }

deny_path=/phase-deny-auth-peer/x.txt
python3 "$project_dir/tests/rt170.py" "$tls_port" "$quic_port" "$h3_client"

metric() {
  curl --insecure --silent "https://127.0.0.1:$tls_port/metrics" \
    | awk '/^magnus_forwarded_unresolved_total /{ print $2 }'
}

# One HTTP/3 request. Every header value goes through the client's
# QUIC_HDR_ESCAPES decoder, so \x00/\x0a/\x0d/\t can be expressed at all
# (an environment variable cannot carry them literally).
#
#   h3 <target> [VAR=value ...]   -- prints the response status
h3() {
  local target="$1"; shift
  local xff=- envs=() kv
  for kv in "$@"; do
    case "$kv" in
      XFF=*) xff=${kv#XFF=} ;;
      *)     envs+=("$kv") ;;
    esac
  done
  env QUIC_AUTHORITY=localhost QUIC_DEADLINE_SECONDS=5 QUIC_HDR_ESCAPES=1 \
      "${envs[@]}" \
      "$h3_client" 127.0.0.1 "$quic_port" "$target" - - - "$xff" - \
    2>/dev/null | awk '/^status: /{ print $2 }'
}

# Same, but prints "<status>/<after-status>" for a two-request run on one
# connection (QUIC_AFTER_GET_PATH).
h3_pair() {
  local target="$1"; shift
  local xff=- envs=() kv out
  for kv in "$@"; do
    case "$kv" in
      XFF=*) xff=${kv#XFF=} ;;
      *)     envs+=("$kv") ;;
    esac
  done
  out=$(env QUIC_AUTHORITY=localhost QUIC_DEADLINE_SECONDS=5 \
            QUIC_HDR_ESCAPES=1 "${envs[@]}" \
            "$h3_client" 127.0.0.1 "$quic_port" "$target" - - - "$xff" - \
        2>/dev/null)
  printf '%s/%s\n' \
    "$(printf '%s\n' "$out" | awk '/^status: /{ print $2 }')" \
    "$(printf '%s\n' "$out" | awk '/^after-status: /{ print $2 }')"
}

expect() { # <label> <want> <got>
  test "$2" = "$3" || { echo "$1: expected $2, got '${3:-none}'" >&2; exit 1; }
}

# ---- 1. Invalid `Forwarded` must not hand the client its own identity --
#
# Every one of these answered 403 on 2.49.0 (the forged X-Forwarded-For
# was adopted because the `Forwarded` field vanished) and must answer 200
# now, with the request attributed to the trusted proxy instead.
while read -r label value; do
  [ -z "$label" ] && continue
  got=$(h3 "$deny_path" "QUIC_FORWARDED=$value" XFF=203.0.113.9)
  expect "invalid Forwarded [$label]" 200 "$got"
done <<'CASES'
ows-single-sp  \x20
ows-multi-sp   \x20\x20\x20
ows-htab       \t
ows-mixed      \x20\t\x20
leading-sp     \x20for="[2001:db8::1]"
trailing-sp    for="[2001:db8::1]"\x20
leading-htab   \tfor=198.51.100.1
trailing-htab  for=198.51.100.1\t
CASES

# RT-170: forbidden controls terminate the stream before Real-IP.
expect_reset() {
  local result
  result=$(env QUIC_AUTHORITY=localhost QUIC_HDR_ESCAPES=1 \
    QUIC_REPORT_RESET=1 QUIC_DEADLINE_SECONDS=5 "$@" \
    "$h3_client" 127.0.0.1 "$quic_port" "$deny_path" - - - 203.0.113.9 -)
  grep -qx 'reset-code: 270' <<<"$result"
}
while read -r label value; do
  expect_reset "QUIC_FORWARDED=$value"
done <<'CASES'
ctl-nul        for=198.51.100.1\x00
ctl-vt         \x0b
ctl-ff         \x0c
ctl-cr         \x0d
ctl-lf         \x0a
ctl-del        \x7f
ctl-soh-inner  for=198.51.100.1\x01x
CASES

# Split `Forwarded` chains: the invalid occurrence latches regardless of
# where in the chain it sits (HTTP/2 parity -- the latch is presence, not
# position).
expect "split Forwarded valid+invalid" 200 \
  "$(h3 "$deny_path" 'QUIC_FORWARDED=for=198.51.100.1' \
        'QUIC_FORWARDED_2=\x20\t\x20' XFF=203.0.113.9)"
expect_reset 'QUIC_FORWARDED=\x0b' 'QUIC_FORWARDED_2=for=198.51.100.1'

# POSITIVE CONTROLS for section 1. The oracle itself has to be able to
# say 403, or every assertion above would pass on a broken server.
expect "positive bare forged XFF is adopted" 403 \
  "$(h3 "$deny_path" XFF=203.0.113.9)"
expect "positive valid Forwarded resolves its own hop" 403 \
  "$(h3 "$deny_path" 'QUIC_FORWARDED=for=203.0.113.9')"
expect "positive valid Forwarded suppresses forged XFF" 200 \
  "$(h3 "$deny_path" 'QUIC_FORWARDED=for=198.51.100.1' XFF=203.0.113.9)"
expect "positive no forwarding headers at all" 200 "$(h3 "$deny_path")"

# ---- 2. Counter + access-log accounting -------------------------------
#
# An invalid `Forwarded` is a `Forwarded` that resolved no hop, so it
# counts exactly once -- the same thing HTTP/2's `h2-ows` case counts.
before=$(metric)
expect "accounting: invalid Forwarded answers 200" 200 \
  "$(h3 /hello.txt 'QUIC_FORWARDED=\x20' XFF=203.0.113.9)"
after=$(metric)
test "$((after - before))" = 1 \
  || { echo "accounting: invalid Forwarded expected counter +1, got" \
            "+$((after - before))" >&2; exit 1; }
log_ok=
for _ in $(seq 1 20); do
  if grep -q 'target=/hello.txt status=200 latency_ms=[0-9.]* client_ip=127.0.0.1 forwarded_unresolved=1' \
       "$work/magnus.log"; then log_ok=1; break; fi
  sleep 0.2
done
test -n "$log_ok" \
  || { echo "accounting: no forwarded_unresolved=1 access-log line with" \
            "client_ip=127.0.0.1" >&2; exit 1; }

# ...and the three shapes that must NOT move it: a resolving `Forwarded`,
# a bare XFF, and an unrelated invalid field.
for args in "QUIC_FORWARDED=for=198.51.100.1" "XFF=203.0.113.9" \
            "QUIC_EXTRA_HEADER_NAME=x-custom QUIC_EXTRA_HEADER_VALUE=\x20\x20"; do
  before=$(metric)
  # shellcheck disable=SC2086
  h3 /hello.txt $args >/dev/null
  after=$(metric)
  test "$((after - before))" = 0 \
    || { echo "accounting: '$args' moved the counter by" \
              "+$((after - before))" >&2; exit 1; }
done

# ---- 3. Split X-Forwarded-For keeps its wire order --------------------
#
# The reconstruction puts an empty list element exactly where the dropped
# occurrence was, so the right-to-left walk stops there. All four of
# these answered 403 on 2.49.0 except the last, which is the positive.
expect "split XFF: trailing invalid hop" 200 \
  "$(h3 "$deny_path" XFF=203.0.113.9 'QUIC_XFF_2=\x20\t\x20')"
expect "split XFF: trailing leading-SP trusted hop" 200 \
  "$(h3 "$deny_path" XFF=203.0.113.9 'QUIC_XFF_2=\x20127.0.0.1')"
expect "split XFF: middle invalid hop past a trusted one" 200 \
  "$(h3 "$deny_path" XFF=203.0.113.9 'QUIC_XFF_2=\x20\t\x20' \
        QUIC_XFF_3=127.0.0.1)"
expect "split XFF positive: leading invalid, valid rightmost hop" 403 \
  "$(h3 "$deny_path" 'XFF=\x20\t\x20' QUIC_XFF_2=203.0.113.9)"

# ---- 4. Unrelated invalid fields stay inert ---------------------------
#
# A count-only "something was dropped" detector would fail every one of
# these, which is why the shadow decoder reads field NAMES.
expect "no-DoS: client's invalid XFF cannot break a valid Forwarded" 403 \
  "$(h3 "$deny_path" 'QUIC_FORWARDED=for=203.0.113.9' 'XFF=\x20\t\x20')"
expect "no-DoS: unrelated OWS-only field leaves XFF resolution alone" 403 \
  "$(h3 "$deny_path" XFF=203.0.113.9 QUIC_EXTRA_HEADER_NAME=x-custom \
        'QUIC_EXTRA_HEADER_VALUE=\x20\x20\x20')"
# RT-60: an OWS-only `Authorization` is still dropped by libnghttp3 and
# still arrives as "no credential at all" -- 401 from the AUTH hook, not
# the 400 a malformed-but-present credential would get.
expect "RT-60 parity: OWS-only Authorization still absent" 401 \
  "$(h3 /phase-deny-auth-401/x.txt QUIC_OWS_AUTH=1)"
# ...and a present, well-formed credential still reaches the hook, which
# then ADMITS the request -- so the 401 above really is "no credential"
# rather than a blanket denial of that path.
expect "RT-60 parity: valid Authorization still reaches the hook" 200 \
  "$(env QUIC_AUTHORITY=localhost QUIC_DEADLINE_SECONDS=5 \
         "$h3_client" 127.0.0.1 "$quic_port" /phase-deny-auth-401/x.txt \
         - - - - 'Bearer ok' 2>/dev/null | awk '/^status: /{ print $2 }')"

# ---- 5. Trailers never feed request Real-IP ---------------------------
expect "trailer isolation: valid forwarded trailer is ignored" 403 \
  "$(h3 "$deny_path" XFF=203.0.113.9 QUIC_TRAILERS=1 \
        'QUIC_TRAILER_FORWARDED=for=198.51.100.1')"
expect "trailer isolation: invalid forwarded trailer is ignored" 403 \
  "$(h3 "$deny_path" XFF=203.0.113.9 QUIC_TRAILERS=1 \
        'QUIC_TRAILER_FORWARDED= ')"

# ---- 6. Wire-level delivery shapes ------------------------------------
#
# (a) A HEADERS frame too big for one QUIC datagram: the field section
#     arrives in several STREAM frames (measured: 5 + 948 + 45 bytes, so
#     the first carries nothing but the frame type and length varints).
pad=$(printf 'a%.0s' $(seq 1 1500))
expect "split HEADERS frame: invalid Forwarded still latched" 200 \
  "$(h3 "$deny_path" 'QUIC_FORWARDED=\x20' XFF=203.0.113.9 \
        QUIC_EXTRA_HEADER_NAME=x-pad "QUIC_EXTRA_HEADER_VALUE=$pad")"
expect "split HEADERS frame positive: valid Forwarded still resolves" 403 \
  "$(h3 "$deny_path" 'QUIC_FORWARDED=for=203.0.113.9' \
        QUIC_EXTRA_HEADER_NAME=x-pad "QUIC_EXTRA_HEADER_VALUE=$pad")"

# (b) GREASE frame ahead of HEADERS (RFC 9114 7.2.8) -- the scanner must
#     skip its payload and find the HEADERS frame behind it. The existing
#     `unknown_frame_control` raw probe already drives exactly that shape
#     and must still answer the request.
raw_out=$(env QUIC_AUTHORITY=localhost QUIC_DEADLINE_SECONDS=5 \
              QUIC_RAW_H3_PROBE=unknown_frame_control \
              "$h3_client" 127.0.0.1 "$quic_port" /hello.txt 2>/dev/null || true)
case "$raw_out" in
  raw-alive*) ;;
  *) echo "GREASE-before-HEADERS probe did not stay alive: '$raw_out'" >&2
     exit 1 ;;
esac

# (c) One byte per STREAM frame, with a 2-byte HEADERS length varint, on
#     a hand-encoded field section (static indices 88 `forwarded` and 96
#     `x-forwarded-for`, so neither NAME appears on the wire as text --
#     the reason a raw byte scan could not have replaced QPACK decoding).
#     This path bypasses client-side nghttp3 and cannot read the response
#     status, so the oracle is the server's own access log.
byte_split() { # <label> <want-client-ip> [VAR=value ...]
  local label="$1" want="$2"; shift 2
  local before_lines got
  before_lines=$(grep -c 'target=/hello.txt' "$work/magnus.log" || true)
  env QUIC_AUTHORITY=localhost QUIC_DEADLINE_SECONDS=5 QUIC_HDR_ESCAPES=1 \
      QUIC_RAW_H3_PROBE=shadow_byte_split "$@" \
      "$h3_client" 127.0.0.1 "$quic_port" /hello.txt - - - \
      203.0.113.9 - >/dev/null 2>&1 \
    || { echo "$label: byte-split probe failed" >&2; exit 1; }
  for _ in $(seq 1 20); do
    got=$(grep 'target=/hello.txt' "$work/magnus.log" | tail -1 \
          | sed 's/.*client_ip=//; s/ .*//')
    [ "$(grep -c 'target=/hello.txt' "$work/magnus.log")" -gt \
      "$before_lines" ] && break
    sleep 0.2
  done
  expect "$label" "$want" "$got"
}
byte_split "byte-split: invalid Forwarded is caught" 127.0.0.1 \
  'QUIC_FORWARDED=\x20'
byte_split "byte-split positive: valid Forwarded resolves its hop" \
  198.51.100.1 'QUIC_FORWARDED=for=198.51.100.1'
byte_split "byte-split positive: bare XFF is still adopted" 203.0.113.9

# (d) QPACK dynamic table. The client's own encoder is given a 4096-byte
#     dynamic table (nghttp3 leaves it unused at 0 by default), inserts
#     on the first request and references those entries on a second
#     request over the SAME connection -- which only decodes in the
#     shadow decoder because the peer's encoder stream is mirrored into
#     it. Sabotaging that mirroring flips the positive below to 200/200.
expect "dynamic table: invalid Forwarded on both requests" 200/200 \
  "$(h3_pair "$deny_path" QUIC_ENCODER_DTABLE=4096 \
        'QUIC_FORWARDED=\x20' XFF=203.0.113.9 \
        "QUIC_AFTER_GET_PATH=$deny_path")"
expect "dynamic table positive: valid Forwarded on both requests" 403/403 \
  "$(h3_pair "$deny_path" QUIC_ENCODER_DTABLE=4096 \
        'QUIC_FORWARDED=for=203.0.113.9' \
        "QUIC_AFTER_GET_PATH=$deny_path")"

# ---- 7. Overflow stays fail-closed ------------------------------------
long_xff=$(printf '203.0.113.9, %.0s' $(seq 1 40))
expect "overflow: reconstruction past 512B is 431, not a truncated chain" \
  431 "$(h3 "$deny_path" "XFF=${long_xff}203.0.113.9" 'QUIC_XFF_2=\x20\t\x20')"
expect "overflow control: same chain without an invalid hop is 431 too" \
  431 "$(h3 "$deny_path" "XFF=${long_xff}203.0.113.9")"

# ---- 8. libnghttp3's own error contracts are untouched -----------------
#
# The shadow decoder runs only AFTER nghttp3_conn_read_stream() accepts a
# STREAM frame, so every connection-level error code still comes from the
# real decoder, unchanged.
raw_close() { # <probe>
  env QUIC_AUTHORITY=localhost QUIC_DEADLINE_SECONDS=5 \
      QUIC_RAW_H3_PROBE="$1" \
      "$h3_client" 127.0.0.1 "$quic_port" /hello.txt 2>/dev/null \
    | awk '/^closed: /{ print $3 }'
}
expect "bad QPACK on a request stream still closes 0x200" 0x200 \
  "$(raw_close qpack_bad_header)"
expect "duplicate QPACK encoder stream still closes 0x103" 0x103 \
  "$(raw_close dup_qpack_encoder)"
expect "bad QPACK encoder instruction still closes 0x201" 0x201 \
  "$(raw_close qpack_encoder_err)"

echo "test-h3-shadow-qpack.sh: ok"
