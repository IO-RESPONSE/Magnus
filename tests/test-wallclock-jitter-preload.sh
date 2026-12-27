#!/usr/bin/env bash
# Cycle2042 (ASan/UBSan sweep): the monotonic-clock invariant, re-asserted
# in a form that survives an instrumented build.
#
# tests/test-pentest.sh RT-37 and RT-44 pin the property that matters --
# every duration and deadline in the data plane is measured on
# CLOCK_MONOTONIC, so a wall clock that jumps +/-3600s (NTP step, manual
# set, VM resume) neither expires live connections nor parks idle ones.
# Both drive it with an LD_PRELOAD shim that perturbs time() and
# CLOCK_REALTIME while leaving CLOCK_MONOTONIC alone, and both set
# LD_PRELOAD to that shim alone.
#
# That is exactly the one thing an AddressSanitizer build cannot tolerate.
# ASan's runtime must be the first entry in the process's initial library
# list; a non-instrumented .so preloaded ahead of it makes the runtime
# abort at startup with
#
#   ASan runtime does not come first in initial library list; you should
#   either link runtime to your application or manually preload it with
#   LD_PRELOAD.
#
# magnus then never binds its port and every assertion downstream fails
# as "Connection refused" -- which looks like a clock bug and is not one.
# Under `make sanitize` this cycle it cost RT-37 and RT-44 outright: 2 of
# 117 pentest cases, the only two that reach the clock paths at all.
#
# The fix is purely in how the shim is preloaded: put the sanitizer
# runtime first, ahead of the shim, and ASan is satisfied while the shim
# still interposes on everything loaded after it. This file does that,
# deriving the runtime's path from the binary under test rather than
# hard-coding one, so the same script covers the plain build (no
# sanitizer libraries, shim alone) and any instrumented build.
#
# What is asserted:
#   A. Under +/-3600s wall-clock jitter, magnus serves a static request,
#      survives more than two 1 Hz sweep ticks (the sweep that reaps idle
#      connections and expired cache entries is gated on a monotonic
#      second), and still serves on the SAME keep-alive connection
#      afterwards -- a connection the jitter must not have reaped.
#   B. The shim really was in magnus's symbol resolution path: it counts
#      its own interceptions to a file, split by clock, and magnus must
#      have taken at least one CLOCK_MONOTONIC reading through it.
#      Without this, a shim that silently failed to load -- which is the
#      exact failure mode the preload ordering above causes -- would make
#      A pass for the wrong reason.
#   B2. ...and the count of *wall-clock* reads is zero. With no access
#      log and no TLS configured, a serving magnus reads time() and
#      CLOCK_REALTIME not at all; this is the behavioural half of the
#      `! grep time(NULL)` source checks the Makefile already runs over
#      src/magnus.c and src/magnus_quic.c, and it is what makes clause A
#      trustworthy rather than vacuous.
#   C. Sanitizer builds only -- the naive preload form (shim alone, no
#      runtime ahead of it) is what fails, and fails at startup rather
#      than serving wrong answers. This is the negative control for the
#      ordering fix itself; on a plain build there is no runtime to put
#      first and the clause is skipped.
#
# Negative control for A, verified this cycle: reverting any data-plane
# deadline to the wall clock (the shape `last_activity = time(NULL)`,
# which Makefile's own source checks also forbid) makes the keep-alive
# request after the sweep window fail -- the -3600s half of the jitter
# parks the connection an hour past its budget, the +3600s half expires
# it immediately.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary="$project_dir/build/magnus"
port=${MAGNUS_WALLCLOCK_JITTER_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}
srv_port=$((port + 250))

work=$(mktemp -d)
web_root="$work/root"
mkdir -p "$web_root"
printf 'jitter-ok\n' >"$web_root/hello.txt"

server_pid=

cleanup() {
  local status=$?
  if [ -n "$server_pid" ]; then
    kill -TERM "$server_pid" >/dev/null 2>&1 || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if [ "$status" -ne 0 ]; then
    cp "$work/magnus.log" /tmp/magnus-test-wallclock-jitter-failure.log 2>/dev/null || true
    echo "test-wallclock-jitter-preload.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-wallclock-jitter-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# ---- the shim --------------------------------------------------------
# Same perturbation RT-37/RT-44 use (+/-3600s, alternating, on time() and
# CLOCK_REALTIME only), plus a counter so clause B can prove it ran.
# CLOCK_MONOTONIC is passed through untouched: that is the whole point.
cat >"$work/jitter.c" <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static atomic_int flip = 0;
static atomic_int wall_hits = 0;      /* time() + CLOCK_REALTIME */
static atomic_int monotonic_hits = 0; /* CLOCK_MONOTONIC, passed through */

static void
jitter_report(void)
{
    const char *path = getenv("MAGNUS_JITTER_COUNT_FILE");
    FILE *f;
    if (path == NULL) return;
    f = fopen(path, "w");
    if (f == NULL) return;
    fprintf(f, "wall=%d monotonic=%d\n", atomic_load(&wall_hits),
            atomic_load(&monotonic_hits));
    fclose(f);
}

__attribute__((constructor)) static void
jitter_init(void)
{
    atexit(jitter_report);
}

time_t
time(time_t *tloc)
{
    static time_t (*real_time)(time_t *) = NULL;
    time_t base, v;
    int n;
    if (!real_time) real_time = dlsym(RTLD_NEXT, "time");
    base = real_time(NULL);
    n = atomic_fetch_add(&flip, 1);
    atomic_fetch_add(&wall_hits, 1);
    v = base + ((n & 1) ? 3600 : -3600);
    if (tloc) *tloc = v;
    return v;
}

int
clock_gettime(clockid_t clk_id, struct timespec *tp)
{
    static int (*real_cg)(clockid_t, struct timespec *) = NULL;
    int r;
    if (!real_cg) real_cg = dlsym(RTLD_NEXT, "clock_gettime");
    r = real_cg(clk_id, tp);
    if (r != 0) return r;
    if (clk_id == CLOCK_REALTIME) {
        int n = atomic_fetch_add(&flip, 1);
        atomic_fetch_add(&wall_hits, 1);
        tp->tv_sec += ((n & 1) ? 3600 : -3600);
    } else if (clk_id == CLOCK_MONOTONIC) {
        atomic_fetch_add(&monotonic_hits, 1);
    }
    return r;
}
C
"${CC:-cc}" -shared -fPIC -O2 "$work/jitter.c" -ldl -o "$work/jitter.so"

# ---- preload ordering ------------------------------------------------
# An instrumented binary names its runtime in its own dynamic dependency
# list; take the resolved path from there so this works with the
# runtime installed system-wide or injected via -rpath, and so a
# -fsanitize=thread or -fsanitize=memory build is handled by the same
# rule without naming any library by hand here.
sanitizer_runtime=$(
  ldd "$binary" 2>/dev/null \
    | sed -n 's/^[[:space:]]*lib\(a\|t\|m\)san\.so[^ ]* => \([^ ]*\).*$/\2/p' \
    | head -n 1
)
if [ -n "$sanitizer_runtime" ]; then
  preload="$sanitizer_runtime:$work/jitter.so"
  echo "  sanitizer build: preloading $(basename "$sanitizer_runtime") ahead of the shim"
else
  preload="$work/jitter.so"
  echo "  plain build: no sanitizer runtime to order ahead of the shim"
fi

# ---- A + B -----------------------------------------------------------
count_file="$work/jitter.count"
LD_PRELOAD="$preload" MAGNUS_JITTER_COUNT_FILE="$count_file" \
  "$binary" --port "$srv_port" --root "$web_root" >"$work/magnus.log" 2>&1 &
server_pid=$!

ready=
for _ in $(seq 1 100); do
  if curl -sf -o /dev/null "http://127.0.0.1:$srv_port/hello.txt" 2>/dev/null; then
    ready=1
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
  sleep 0.1
done
if [ -z "$ready" ]; then
  echo "magnus did not come up under the wall-clock jitter shim; stderr:" >&2
  sed -n '1,20p' "$work/magnus.log" >&2
  exit 1
fi

# One keep-alive connection that spans >2 of the 1 Hz sweep ticks, with a
# request at each end. The second request is the assertion: a wall clock
# stepping +/-3600s under it must not have reaped the connection, and
# must not have expired anything the response depends on.
keepalive=$(python3 -I - "$srv_port" <<'PY'
import socket
import sys

port = int(sys.argv[1])
req = b"GET /hello.txt HTTP/1.1\r\nHost: ex\r\nConnection: keep-alive\r\n\r\n"


def read_response(sock):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            return None, b""
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].split(b" ")[1].decode()
    return status, rest


s = socket.create_connection(("127.0.0.1", port), timeout=10)
s.settimeout(10)
try:
    s.sendall(req)
    first, body = read_response(s)
    if first is None:
        print("first-request-failed")
        raise SystemExit(0)
    # Span more than two monotonic sweep seconds with the connection idle.
    import time as _t
    _t.sleep(2.5)
    s.sendall(req)
    second, _ = read_response(s)
    print(f"{first} {second if second is not None else 'reaped'}")
finally:
    s.close()
PY
)
if [ "$keepalive" != "200 200" ]; then
  echo "keep-alive across the sweep window under +/-3600s wall-clock jitter:" \
    "expected '200 200', got '$keepalive'" >&2
  exit 1
fi
echo "  A: static 200 + keep-alive 200 across a >2s sweep window under +/-3600s jitter ok"

kill -TERM "$server_pid"
wait "$server_pid" 2>/dev/null || true
server_pid=

if [ ! -s "$count_file" ]; then
  echo "the jitter shim never reported: it did not load, so clause A passed" \
    "without any wall-clock perturbation at all" >&2
  exit 1
fi
read -r wall_hits monotonic_hits < <(
  sed -n 's/^wall=\([0-9]*\) monotonic=\([0-9]*\)$/\1 \2/p' "$count_file"
)
if [ -z "${wall_hits:-}" ] || [ -z "${monotonic_hits:-}" ]; then
  echo "unparsable shim report: $(cat "$count_file")" >&2
  exit 1
fi
if [ "$monotonic_hits" -lt 1 ]; then
  echo "the jitter shim loaded but saw no clock_gettime() at all" \
    "(monotonic=$monotonic_hits): it is not in magnus's symbol resolution" \
    "path, so clause A proved nothing" >&2
  exit 1
fi
echo "  B: shim interposed, magnus took $monotonic_hits CLOCK_MONOTONIC readings ok"

# The behavioural half of Makefile's own `! grep time(NULL)` source checks
# over src/magnus.c and src/magnus_quic.c: with no access log and no TLS
# configured, a serving magnus reads the wall clock ZERO times. Every
# duration it measured above came off CLOCK_MONOTONIC. A non-zero count
# here is the regression those greps exist to prevent, caught on the wire
# instead of in the source -- and it is why clause A can be trusted: the
# jitter had nothing to perturb because there was nothing reading it.
if [ "$wall_hits" -ne 0 ]; then
  echo "magnus read the wall clock $wall_hits time(s) while serving" \
    "(time() or CLOCK_REALTIME). Every data-plane duration and deadline" \
    "must come off CLOCK_MONOTONIC -- see Makefile's own source checks" \
    "over src/magnus.c and src/magnus_quic.c." >&2
  sed -n '1,20p' "$work/magnus.log" >&2
  exit 1
fi
echo "  B2: zero wall-clock reads while serving (time()/CLOCK_REALTIME) ok"

# ---- C ---------------------------------------------------------------
# Only meaningful where there is a runtime to mis-order.
if [ -n "$sanitizer_runtime" ]; then
  naive_log="$work/naive.log"
  set +e
  LD_PRELOAD="$work/jitter.so" timeout 10 \
    "$binary" --port "$srv_port" --root "$web_root" >"$naive_log" 2>&1
  naive_rc=$?
  set -e
  if ! grep -q 'runtime does not come first in initial library list' "$naive_log"; then
    echo "expected the naive preload form (shim ahead of the sanitizer runtime)" \
      "to be refused at startup; it was not. rc=$naive_rc, stderr:" >&2
    sed -n '1,10p' "$naive_log" >&2
    exit 1
  fi
  echo "  C: naive preload (shim before the sanitizer runtime) refused at startup, as expected ok"
else
  echo "  C: skipped (plain build has no sanitizer runtime to order)"
fi

echo 'test-wallclock-jitter-preload: ok'
