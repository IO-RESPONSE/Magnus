#!/usr/bin/env bash
# Cycle1431 held item (b): a libnghttp3 CONNECTION-level error on an
# HTTP/3 request stream now sends the peer an RFC 9114 application
# CONNECTION_CLOSE instead of silently dropping the connection.
#
# What was wrong
# --------------
# magnus_quic_recv_stream_data() handled a failing nghttp3_conn_read_stream()
# as:
#
#     if (consumed < 0) {
#         if (connection->pending_app_close_error == 0)
#             fprintf(stderr, "magnus: quic nghttp3_conn_read_stream: %s\n",
#                     nghttp3_strerror((int) consumed));
#         return NGTCP2_ERR_CALLBACK_FAILURE;
#     }
#
# NGTCP2_ERR_CALLBACK_FAILURE makes ngtcp2_conn_read_pkt() fail, and
# magnus_quic_service()'s error branch then freed the connection slot. With
# nothing armed in pending_app_close_error that branch took its `else`
# path -- one `magnus: quic read_pkt: ERR_CALLBACK_FAILURE` diagnostic to
# the operator and NOT ONE BYTE to the client. The peer, whose request
# nghttp3 had just rejected as a connection-level HTTP/3 error, was left
# waiting for a response that could never arrive until its own idle
# timeout expired. The connection-close machinery was already there and
# already wired to this exact branch -- the H3_EXCESSIVE_LOAD (0x0107)
# Rapid-Reset defence uses it -- nothing armed it for libnghttp3's own
# errors.
#
# Measured on the 2.38.0 tree, GET with Content-Length: 5 and a FIN
# carrying no body (-> NGHTTP3_ERR_MALFORMED_HTTP_MESSAGING):
#   before: client gave up after its full deadline  (4.142s of a 4s budget)
#   after:  client observed CONNECTION_CLOSE in     (0.007s)
#
# The fix
# -------
# Arm pending_app_close_error from nghttp3's own library-error -> H3
# error-code mapping, nghttp3_err_infer_quic_app_error_code(), so the
# existing branch sends the close:
#   MALFORMED_HTTP_HEADER / MALFORMED_HTTP_MESSAGING -> H3_MESSAGE_ERROR 0x010e
#   H3_FRAME_UNEXPECTED 0x0105, H3_FRAME_ERROR 0x0106,
#   H3_MISSING_SETTINGS 0x010a, QPACK_DECOMPRESSION_FAILED 0x0200,
#   unclassified -> H3_INTERNAL_ERROR 0x0102
# Only the first of those classes is reachable from this test harness
# (the client speaks HTTP/3 through nghttp3 itself and so cannot emit a
# bad frame sequence or a corrupt QPACK block); the rest come from
# nghttp3's own table rather than a hand-maintained one here, which is
# exactly why the mapping is delegated to it.
#
# What is asserted
# ----------------
#   A) All three malformed-messaging shapes tests/test-pentest.sh RT-40
#      already drives produce an APPLICATION CONNECTION_CLOSE with error
#      code 0x010e (H3_MESSAGE_ERROR) and reason "h3 stream error",
#      observed by the client rather than inferred from the server log.
#   B) It arrives promptly -- each case completes in well under the
#      client's deadline. This is the half that actually distinguishes
#      the fix from the bug: the pre-fix tree reaches the same "no
#      response" end state, only by timeout.
#   C) No phantom observability: with a clean sibling stream in the SAME
#      UDP datagram (QUIC_SAME_PKT_SIBLING), the connection still closes
#      with 0x010e and the access log still contains ZERO entries for
#      that sibling. Arming an error code must not dispatch anything.
#   D) The Rapid-Reset budget is untouched: a 55-reset burst still closes
#      with H3_EXCESSIVE_LOAD (0x0107), not with a libnghttp3 code.
#   E) Controls -- connections that must NOT be closed are not: a clean
#      GET still answers 200, and the split-UDP-packet shape (where
#      STOP_SENDING lands between packets, so nghttp3 never reports a
#      connection error) still answers 400 and then serves a further 200
#      on the SAME connection.
#   F) The operator log still carries exactly one
#      `nghttp3_conn_read_stream: <libnghttp3 error>` diagnostic per
#      event. The CONNECTION_CLOSE reason phrase is deliberately a fixed
#      string and not nghttp3_strerror(), so the library symbol is not
#      duplicated into the log (which would also double
#      tests/test-pentest.sh RT-40's ERR_MALFORMED_HTTP_MESSAGING count)
#      nor put on the wire.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary="$project_dir/build/magnus"
h3_client="$project_dir/build/quic-handshake-check"
base_port=${MAGNUS_H3_CLOSE_PORT:-${MAGNUS_TEST_PORT:-19080}}
tls_port=$((base_port + 252))
udp_port=$((base_port + 253))

work_dir=$(mktemp -d)
log="$work_dir/magnus.log"
server_pid=

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ] && [ -f "$log" ]; then
    cp "$log" /tmp/magnus-test-h3-connection-close.log 2>/dev/null || true
    echo "test-h3-connection-close.sh failed; log copied to" \
         "/tmp/magnus-test-h3-connection-close.log" >&2
  fi
  if [ -n "$server_pid" ]; then
    kill -TERM "$server_pid" >/dev/null 2>&1 || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work_dir"
}
trap cleanup EXIT

fail() { echo "test-h3-connection-close.sh: $*" >&2; exit 1; }

printf '%s\n' 'h3 close fixture' >"$work_dir/hello.txt"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work_dir/server.key" -out "$work_dir/server.crt" >/dev/null 2>&1

cat >"$work_dir/magnus.conf" <<EOF
port = $tls_port
root = $work_dir
tls_cert = $work_dir/server.crt
tls_key = $work_dir/server.key
quic_listen = $udp_port
access_log = on
EOF

"$binary" --config "$work_dir/magnus.conf" 2>"$log" &
server_pid=$!
for _ in $(seq 1 60); do
  curl --silent --fail --insecure --output /dev/null \
    "https://127.0.0.1:$tls_port/healthz" && break
  sleep 0.1
done
curl --silent --fail --insecure --output /dev/null \
  "https://127.0.0.1:$tls_port/healthz"
for _ in $(seq 1 60); do
  [ "$("$h3_client" 127.0.0.1 "$udp_port" /healthz 2>/dev/null \
       | sed -n 's/^status: //p')" = 200 ] && break
  sleep 0.1
done
[ "$("$h3_client" 127.0.0.1 "$udp_port" /healthz | sed -n 's/^status: //p')" \
  = 200 ] || fail "H3 listener never became ready"

# ---------------------------------------------------------------------
# A + B) each malformed shape: application CONNECTION_CLOSE 0x010e,
#        promptly, with the fixed reason phrase.
# ---------------------------------------------------------------------
# A 20 s client deadline against a 2 s wall-clock budget: a pre-fix binary
# cannot pass this by timing out, because the timeout it would take is ten
# times the budget asserted. (The pre-fix measurement is the client's own
# deadline, whatever it is set to -- the client is not woken by anything
# else at all.)
deadline=20
budget_ms=2000

expect_close() { # expect_close <label> <env...>
  local label="$1"; shift
  local started elapsed_ms out
  started=$(date +%s%N)
  out=$(env "$@" QUIC_DEADLINE_SECONDS="$deadline" \
          QUIC_EXPECT_CLOSE_AFTER_REQUEST=0x10e \
          "$h3_client" 127.0.0.1 "$udp_port" /hello.txt 2>&1) \
    || fail "$label: expected CONNECTION_CLOSE 0x10e, client said: $out"
  elapsed_ms=$(( ($(date +%s%N) - started) / 1000000 ))
  printf '%s\n' "$out" | grep -qx 'closed: app 0x10e' \
    || fail "$label: missing 'closed: app 0x10e' in: $out"
  printf '%s\n' "$out" | grep -qx 'reason: h3 stream error' \
    || fail "$label: missing fixed reason phrase in: $out"
  [ "$elapsed_ms" -lt "$budget_ms" ] \
    || fail "$label: close took ${elapsed_ms}ms, budget ${budget_ms}ms \
(deadline was ${deadline}s -- a timeout, not a close)"
  echo "  A/$label: app 0x10e in ${elapsed_ms}ms"
}

expect_close 'HEADERS(CL=5,FIN) no body' \
  QUIC_METHOD=GET QUIC_CONTENT_LENGTH=5
expect_close 'vec4 CL=5 + 2B(FIN)' \
  QUIC_METHOD=GET QUIC_CONTENT_LENGTH=5 QUIC_BODY=hi QUIC_VEC4=1
expect_close 'vec4 CL=5 + 8B(FIN)' \
  QUIC_METHOD=GET QUIC_CONTENT_LENGTH=5 QUIC_BODY=12345678 QUIC_VEC4=1

# ---------------------------------------------------------------------
# C) clean sibling stream in the SAME UDP datagram -> still 0x010e, and
#    still zero access-log entries for that sibling.
# ---------------------------------------------------------------------
before_hello=$(grep -c 'target=/hello.txt' "$log" || true)
expect_close 'same-UDP-packet clean sibling' \
  QUIC_METHOD=GET QUIC_CONTENT_LENGTH=5 QUIC_SAME_PKT_SIBLING=1
sleep 1
after_hello=$(grep -c 'target=/hello.txt' "$log" || true)
[ "$before_hello" = "$after_hello" ] \
  || fail "C: phantom access log for the clean sibling \
($before_hello -> $after_hello entries for /hello.txt)"
echo "  C/no phantom access log for the same-packet sibling (still \
$after_hello entries)"

# ---------------------------------------------------------------------
# D) Rapid-Reset budget still closes with its own code, not a libnghttp3 one
# ---------------------------------------------------------------------
out=$(QUIC_RAPID_STOP_SENDING=55 QUIC_EXPECT_CLOSE_APP=0x107 \
      QUIC_DEADLINE_SECONDS=10 \
      "$h3_client" 127.0.0.1 "$udp_port" /hello.txt 2>&1) \
  || fail "D: Rapid-Reset burst did not close with 0x107: $out"
printf '%s\n' "$out" | grep -qx 'closed: app 0x107' \
  || fail "D: expected H3_EXCESSIVE_LOAD 0x107, got: $out"
grep -q 'closing connection: excessive stream reset rate (0x107)' "$log" \
  || fail "D: H3_EXCESSIVE_LOAD close missing from the server log"
echo "  D/Rapid-Reset budget still closes with 0x107"

# ---------------------------------------------------------------------
# E) controls -- connections that must NOT be closed are not
# ---------------------------------------------------------------------
[ "$("$h3_client" 127.0.0.1 "$udp_port" /hello.txt \
     | sed -n 's/^status: //p')" = 200 ] \
  || fail "E: a clean H3 GET no longer answers 200"
out=$(QUIC_METHOD=GET QUIC_CONTENT_LENGTH=5 QUIC_BODY=hi \
      QUIC_SPLIT_BODY_MS=40 QUIC_AFTER_GET_PATH=/hello.txt \
      QUIC_DEADLINE_SECONDS=10 \
      "$h3_client" 127.0.0.1 "$udp_port" /hello.txt 2>&1) \
  || fail "E: split-packet case failed: $out"
printf '%s\n' "$out" | grep -qx 'status: 400' \
  || fail "E: split-packet case expected 400, got: $out"
printf '%s\n' "$out" | grep -qx 'after-status: 200' \
  || fail "E: split-packet connection did not survive: $out"
echo "  E/clean GET 200; split-packet 400 then 200 on the same connection"

# ---------------------------------------------------------------------
# F) one libnghttp3 diagnostic per event, reason phrase not duplicated
# ---------------------------------------------------------------------
sleep 1
diag=$(grep -c 'nghttp3_conn_read_stream: ERR_MALFORMED_HTTP_MESSAGING' "$log" \
       || true)
closes=$(grep -c 'closing connection: h3 stream error (0x10e)' "$log" || true)
[ "$diag" = 4 ] || fail "F: expected 4 read_stream diagnostics, got $diag"
[ "$closes" = 4 ] || fail "F: expected 4 h3-stream-error closes, got $closes"
total=$(grep -c 'ERR_MALFORMED_HTTP_MESSAGING' "$log" || true)
[ "$total" = 4 ] \
  || fail "F: the libnghttp3 symbol appears $total times for 4 events -- \
the close reason phrase must not repeat it"
! grep -q 'read_pkt: ERR_CALLBACK_FAILURE' "$log" \
  || fail "F: a connection-level nghttp3 error still fell through to the \
silent read_pkt branch"
echo "  F/4 events, 4 diagnostics, 4 closes, no silent read_pkt fallthrough"

echo "h3-connection-close: application CONNECTION_CLOSE ok \
(4x H3_MESSAGE_ERROR 0x010e, 1x H3_EXCESSIVE_LOAD 0x0107, 3 controls)"
