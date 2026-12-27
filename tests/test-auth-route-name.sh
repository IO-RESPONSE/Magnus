#!/usr/bin/env bash
# Route `name=` (cycle2031 auth follow-up): the matched-route identifier
# the shared AUTH view hands a policy hook is the route's *name* when it
# has one, and its file-order index only as a fallback -- identically on
# HTTP/1.1, cleartext h2c, TLS+ALPN h2 and HTTP/3.
#
# Why. 2.41.0's view carried `route_index` alone, the route's position in
# the configured list. That is a perfectly good identifier right up until
# somebody inserts a route above it: every index below the insertion point
# shifts by one, so a policy that said "route 3 may skip authentication"
# silently starts saying it about route 3's former neighbour. Nothing in
# the request changes, nothing in the policy changes, and nothing warns.
# A name does not move.
#
# What is asserted:
#   1. A named route is identified by its name. /phase-deny-auth-name/named
#      matches a route carrying `name=deny-route`, and the hook that denies
#      exactly that identifier answers 403 -- on all four entry points.
#   2. An unnamed route is identified by its index, as before.
#      /phase-deny-auth-name/unnamed matches route #1, and the hook that
#      denies the identifier "#1" answers 404 (a different status from the
#      name half on purpose, so a failure says which half broke).
#   3. A *differently* named route is admitted: 200 with the file's body.
#      So the hook is deciding on the identifier, not merely on the path.
#   4. The point of the whole exercise: inserting an unrelated route at the
#      TOP of the list and re-running changes nothing for the named route
#      (still 403) while the unnamed one is admitted (it is "#2" now, not
#      "#1"). Same binary, same hook, same requests -- only the file order
#      moved.
#   5. The shipped build (no AUTH hook at all) serves every one of those
#      paths 200, i.e. naming a route has no effect of its own on routing,
#      matching, or dispatch.
#   6. Configuration errors: two routes sharing a name, and a
#      syntactically invalid name, are refused at startup (rc 2) in both
#      config-file and plain-flag mode -- never accepted with one of them
#      silently winning. And a configuration that mentions no `name=` at
#      all loads and serves exactly as it did before the modifier existed.
#
# tests/test-route.c and tests/test-config.c carry the parser-level half
# (character class, duplicate modifier, uniqueness, every action); this
# file is the end-to-end one.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
blocking_binary="$project_dir/build/magnus-phase-block"
plain_binary="$project_dir/build/magnus"
h3_client="$project_dir/build/quic-handshake-check"
port=${MAGNUS_ROUTE_NAME_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}

plain_port=$((port + 310))
tls_port=$((port + 311))
quic_port=$((port + 312))
set_quic_args "$quic_port"

work=$(mktemp -d)
web_root="$work/root"
mkdir -p "$web_root/phase-deny-auth-name"
printf 'route name ready\n' >"$web_root/hello.txt"
printf 'NAMED-BODY\n' >"$web_root/phase-deny-auth-name/named.txt"
printf 'UNNAMED-BODY\n' >"$web_root/phase-deny-auth-name/unnamed.txt"
printf 'OTHER-BODY\n' >"$web_root/phase-deny-auth-name/other.txt"
printf 'INSERTED-BODY\n' >"$web_root/phase-deny-auth-name/inserted.txt"

plain_pid=
tls_pid=

cleanup() {
  local status=$?
  for pid_var in plain_pid tls_pid; do
    local pid="${!pid_var:-}"
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [ "$status" -ne 0 ]; then
    cat "$work"/magnus-*.log >/tmp/magnus-test-auth-route-name-failure.log 2>/dev/null \
      || true
    echo "test-auth-route-name.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-auth-route-name-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1

# The two route orders assertion 4 compares. ORDER_A puts the named route
# first and the unnamed one second (so its index is 1); ORDER_B inserts an
# unrelated route above both, which moves the unnamed route's index to 2
# and leaves the named route's identifier exactly where it was.
order_a=(
  --route "path_prefix=/phase-deny-auth-name/named; action=static; name=deny-route"
  --route "path_prefix=/phase-deny-auth-name/unnamed; action=static"
  --route "path_prefix=/phase-deny-auth-name/other; action=static; name=allow-route"
)
order_b=(
  --route "path_prefix=/phase-deny-auth-name/inserted; action=static; name=inserted-route"
  --route "path_prefix=/phase-deny-auth-name/named; action=static; name=deny-route"
  --route "path_prefix=/phase-deny-auth-name/unnamed; action=static"
  --route "path_prefix=/phase-deny-auth-name/other; action=static; name=allow-route"
)

start_pair() {
  local binary="$1"
  shift
  local route_args=("$@")
  : >"$work/magnus-plain.log"
  : >"$work/magnus-tls.log"
  "$binary" --port "$plain_port" --root "$web_root" "${route_args[@]}" \
    2>>"$work/magnus-plain.log" &
  plain_pid=$!
  "$binary" --port "$tls_port" --root "$web_root" \
    --tls-cert "$work/server.crt" --tls-key "$work/server.key" \
    "${quic_args[@]}" "${route_args[@]}" 2>>"$work/magnus-tls.log" &
  tls_pid=$!
  local attempt
  for attempt in $(seq 1 15); do
    local plain_code tls_code
    plain_code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
      "http://127.0.0.1:$plain_port/hello.txt" || true)
    tls_code=$(curl --insecure --silent --output /dev/null \
      --write-out '%{http_code}' "https://127.0.0.1:$tls_port/hello.txt" \
      || true)
    if [ "$plain_code" = 200 ] && [ "$tls_code" = 200 ]; then
      return 0
    fi
    sleep 1
  done
  echo "magnus did not become ready on $plain_port/$tls_port" >&2
  return 1
}

stop_pair() {
  kill -TERM "$plain_pid" >/dev/null 2>&1 || true
  wait "$plain_pid" 2>/dev/null || true
  plain_pid=
  kill -TERM "$tls_pid" >/dev/null 2>&1 || true
  wait "$tls_pid" 2>/dev/null || true
  tls_pid=
}

reply_h1() {
  curl --silent --http1.1 --write-out '\n%{http_code}' \
    "http://127.0.0.1:$plain_port$1" \
    | tr '\n' ' ' | awk '{ st = $NF; $NF = ""; print st, $0 }'
}

reply_h2c() {
  curl --silent --http2-prior-knowledge --write-out '\n%{http_code}' \
    "http://127.0.0.1:$plain_port$1" \
    | tr '\n' ' ' | awk '{ st = $NF; $NF = ""; print st, $0 }'
}

reply_h2() {
  curl --silent --insecure --http2 --write-out '\n%{http_code}' \
    "https://127.0.0.1:$tls_port$1" \
    | tr '\n' ' ' | awk '{ st = $NF; $NF = ""; print st, $0 }'
}

reply_h3() {
  "$h3_client" 127.0.0.1 "$quic_port" "$1" \
    | awk '/^status: /{ status = $2; next } { body = body $0 " " }
           END { print status, body }'
}

expect() {
  local label="$1" fn="$2" path="$3" want="$4" want_body="$5"
  local reply got body
  reply=$("$fn" "$path")
  got=${reply%% *}
  body=${reply#* }
  test "$got" = "$want" \
    || { echo "$label $path: expected $want, got $got" >&2; exit 1; }
  case "$body" in
    *"$want_body"*) ;;
    *) echo "$label $path: expected body '$want_body', got '$body'" >&2
       exit 1;;
  esac
}

protocols=(reply_h1 reply_h2c reply_h2)
if http3_enabled; then protocols+=(reply_h3); fi

# ---- 1-3) order A: the name decides, the index is the fallback -------
start_pair "$blocking_binary" "${order_a[@]}"
test "$(curl --silent --insecure --output /dev/null \
  --write-out '%{http_version}' --http2 \
  "https://127.0.0.1:$tls_port/hello.txt")" = 2
test "$(curl --silent --output /dev/null --write-out '%{http_version}' \
  --http2-prior-knowledge "http://127.0.0.1:$plain_port/hello.txt")" = 2
if http3_enabled; then
  test "$(reply_h3 /hello.txt | awk '{ print $1 }')" = 200
fi

for fn in "${protocols[@]}"; do
  expect "A/$fn" "$fn" /phase-deny-auth-name/named.txt 403 forbidden
  expect "A/$fn" "$fn" /phase-deny-auth-name/unnamed.txt 404 "not found"
  expect "A/$fn" "$fn" /phase-deny-auth-name/other.txt 200 OTHER-BODY
  # No denial ever carries the file's body.
  test -z "$("$fn" /phase-deny-auth-name/named.txt | grep -o NAMED-BODY || true)" \
    || { echo "A/$fn denial carried the file body" >&2; exit 1; }
done
stop_pair

# ---- 4) order B: one route inserted above, nothing else changed ------
start_pair "$blocking_binary" "${order_b[@]}"
for fn in "${protocols[@]}"; do
  # The named route's identifier did not move: still denied.
  expect "B/$fn" "$fn" /phase-deny-auth-name/named.txt 403 forbidden
  # The unnamed route's identifier DID move (#1 -> #2): now admitted,
  # which is precisely the fragility `name=` exists to remove.
  expect "B/$fn" "$fn" /phase-deny-auth-name/unnamed.txt 200 UNNAMED-BODY
  expect "B/$fn" "$fn" /phase-deny-auth-name/other.txt 200 OTHER-BODY
  expect "B/$fn" "$fn" /phase-deny-auth-name/inserted.txt 200 INSERTED-BODY
done
stop_pair

# ---- 5) shipped build: naming a route changes nothing by itself ------
start_pair "$plain_binary" "${order_a[@]}"
for fn in "${protocols[@]}"; do
  expect "shipped/$fn" "$fn" /phase-deny-auth-name/named.txt 200 NAMED-BODY
  expect "shipped/$fn" "$fn" /phase-deny-auth-name/unnamed.txt 200 UNNAMED-BODY
  expect "shipped/$fn" "$fn" /phase-deny-auth-name/other.txt 200 OTHER-BODY
done
stop_pair

# ---- 6) configuration errors, both entry points ----------------------
reject_config() {
  local label="$1" body="$2"
  printf 'port = %s\nroot = %s\n%s' "$plain_port" "$web_root" "$body" \
    >"$work/bad.conf"
  local rc=0
  "$plain_binary" --config "$work/bad.conf" >/dev/null 2>"$work/bad.err" || rc=$?
  test "$rc" = 2 \
    || { echo "$label: expected rc 2, got $rc (config accepted?)" >&2; exit 1; }
  grep -q "route" "$work/bad.err" \
    || { echo "$label: error does not mention 'route':" \
              "$(cat "$work/bad.err")" >&2; exit 1; }
}

reject_config "duplicate name" \
  "route = path_prefix=/a; action=static; name=same
route = path_prefix=/b; action=static; name=same
"
reject_config "invalid name (leading dash)" \
  "route = path_prefix=/a; action=static; name=-bad
"
reject_config "invalid name (empty)" \
  "route = path_prefix=/a; action=static; name=
"
reject_config "duplicate name modifier" \
  "route = path_prefix=/a; action=static; name=a; name=b
"

# ...and the same two rejections in plain-flag mode.
if "$plain_binary" --port "$plain_port" --root "$web_root" \
    --route "path_prefix=/a; action=static; name=same" \
    --route "path_prefix=/b; action=static; name=same" \
    >/dev/null 2>"$work/flag.err"; then
  echo "--route duplicate name accepted but must be refused" >&2
  exit 1
fi
grep -q "duplicate 'name'" "$work/flag.err" \
  || { echo "--route duplicate name error missing: $(cat "$work/flag.err")" >&2
       exit 1; }

if "$plain_binary" --port "$plain_port" --root "$web_root" \
    --route "path_prefix=/a; action=static; name=bad name" \
    >/dev/null 2>"$work/flag2.err"; then
  echo "--route invalid name accepted but must be refused" >&2
  exit 1
fi
grep -q "'name'" "$work/flag2.err" \
  || { echo "--route invalid name error missing: $(cat "$work/flag2.err")" >&2
       exit 1; }

# A configuration that never mentions name= is loaded and served exactly
# as it was before the modifier existed -- the compatibility half.
printf 'port = %s\nroot = %s\nroute = path_prefix=/phase-deny-auth-name; action=static\n' \
  "$plain_port" "$web_root" >"$work/legacy.conf"
"$plain_binary" --config "$work/legacy.conf" 2>>"$work/magnus-plain.log" &
plain_pid=$!
for attempt in $(seq 1 15); do
  code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    "http://127.0.0.1:$plain_port/hello.txt" || true)
  [ "$code" = 200 ] && break
  sleep 1
done
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  "http://127.0.0.1:$plain_port/phase-deny-auth-name/named.txt")" = 200
kill -TERM "$plain_pid" >/dev/null 2>&1 || true
wait "$plain_pid" 2>/dev/null || true
plain_pid=

echo "test-auth-route-name.sh: ok"
