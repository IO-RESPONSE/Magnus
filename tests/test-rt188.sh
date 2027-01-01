#!/bin/sh
set -eu
work=$(mktemp -d)
pid=
stop_server() {
    if [ -n "$pid" ]; then
        kill "$pid"
        wait "$pid" || test "$?" = 143
        pid=
    fi
}
trap 'stop_server; rm -rf "$work"' EXIT
port=$(python3 -c 'import socket
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])')
echo ok > "$work/index.html"
printf 'port = %s\nroot = %s\nrate_limit_rps = 0.5\n' "$port" "$work" > "$work/conf"
url=http://127.0.0.1:$port
request() {
    curl --noproxy '*' -sS --max-time 3 -D "$work/headers" -o /dev/null -w '%{http_code}' "$url/"
    tr -d '\r' < "$work/headers" | awk 'tolower($1)=="retry-after:" {printf "/%s", $2}'
}
recover() {
    build/magnus "$@" &
    pid=$!
    curl --noproxy '*' -fs --retry 5 --retry-connrefused --retry-delay 1 --max-time 3 "$url/healthz" >/dev/null
    first=$(request)
    next=$(request)
    sleep 2.5
    refill=$(request)
    stop_server
    echo "$* $first $next $refill"
    test "$first $next $refill" = "200 429/2 200"
}
reject() {
    rc=0
    timeout 5 build/magnus "$@" 2>"$work/error" || rc=$?
    test "$rc" = 2
}
recover --port "$port" --root "$work" --rate-limit 0.5
recover --config "$work/conf"
echo 'rate_limit_burst = 0.5' >> "$work/conf"
reject --config "$work/conf"
grep -q rate_limit_burst "$work/error"
reject --port "$port" --rate-limit 1:0.5
echo 'test-rt188: ok'
