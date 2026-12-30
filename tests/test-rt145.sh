#!/usr/bin/env bash
# Cycle1831 RT-145 regression test:
#   1. HTTP/1.0 upstream responses without Connection: keep-alive must NOT be
#      pooled (RFC 9112 9.3). A slow-FIN HTTP/1.0 backend deterministically
#      triggers the pre-fix stale-pool 502 burst under
#      health_check_failure_threshold = 1; post-fix every request opens a fresh
#      socket and succeeds with 200 OK.
#   2. HTTP/1.1 keep-alive upstream whose pooled socket closes asynchronously
#      before sending any response byte (normal keep-alive idle race) must NOT
#      charge passive health before retrying on a fresh TCP socket under
#      health_check_failure_threshold = 1: the retry succeeds (200 OK) and the
#      endpoint stays healthy.
#   3. Negative control: when the backend is genuinely dead after a stale
#      pooled socket closes, the fresh retry fails with 502 and passive health
#      still marks the endpoint unhealthy (0).
#   4. Negative control: HTTP/1.0 with explicit Connection: keep-alive still
#      pools and reuses one TCP connection across sequential requests.
set -euo pipefail

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
magnus_bin="$project_dir/build/magnus"
work=$(mktemp -d)

cleanup() {
  local stragglers
  stragglers=$(ps -eo pid=,args= \
                 | work="$work" awk 'index($0, ENVIRON["work"]) > 0 { print $1 }')
  if [ -n "$stragglers" ]; then
    kill -TERM $stragglers >/dev/null 2>&1 || true
    sleep 0.2
    stragglers=$(ps -eo pid=,args= \
                   | work="$work" awk 'index($0, ENVIRON["work"]) > 0 { print $1 }')
    [ -n "$stragglers" ] && { kill -KILL $stragglers >/dev/null 2>&1 || true; }
  fi
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/root"
printf 'static-ok\n' > "$work/root/hello.txt"

python3 -I - "$magnus_bin" "$work" <<'PYEOF'
import http.client
import os
import socket
import subprocess
import sys
import threading
import time

magnus_bin, work = sys.argv[1], sys.argv[2]


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def read_request(conn, timeout=3.0):
    conn.settimeout(timeout)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            return None
        data += chunk
    return data


def start_magnus(port, backend_port, tag):
    cfg = os.path.join(work, f"{tag}.conf")
    with open(cfg, "w") as f:
        f.write(
            f"port = {port}\n"
            f"root = {work}/root\n"
            f"upstream = 127.0.0.1:{backend_port}:1\n"
            "health_check_interval_seconds = 60\n"
            "health_check_timeout_seconds = 1\n"
            "health_check_failure_threshold = 1\n"
            "health_check_cooldown_seconds = 30\n"
        )
    proc = subprocess.Popen(
        [magnus_bin, "--config", cfg],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            c.request("GET", "/healthz")
            r = c.getresponse()
            r.read()
            c.close()
            if r.status == 200:
                return proc
        except OSError:
            time.sleep(0.05)
    proc.terminate()
    raise RuntimeError(f"magnus ({tag}) did not become ready on port {port}")


def get_req(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, body


def upstream_healthy(port, backend_port):
    st, body = get_req(port, "/metrics")
    assert st == 200, st
    prefix = f'magnus_upstream_healthy{{endpoint="127.0.0.1:{backend_port}"}} '
    for line in body.decode().splitlines():
        if line.startswith(prefix):
            return int(line[len(prefix):].strip())
    raise AssertionError(f"metric {prefix!r} not found")


# ---- Case 1: HTTP/1.0 without Connection: keep-alive + slow FIN ----
# Deterministically holds the accepted socket open for 50ms after sending the
# HTTP/1.0 response body before closing, exposing any attempt to pool it.
def test_http10_not_pooled():
    bport = free_port()
    mport = free_port()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", bport))
    srv.listen(64)
    srv.settimeout(0.2)
    stop = threading.Event()
    conns_seen = 0
    lock = threading.Lock()

    def handle(c):
        nonlocal conns_seen
        with lock:
            conns_seen += 1
        try:
            req = read_request(c)
            if req is not None:
                c.sendall(
                    b"HTTP/1.0 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: 8\r\n\r\n"
                    b"root-v2\n"
                )
                # Hold open 50ms before closing so MSG_PEEK would return EAGAIN
                # if magnus wrongly checked this HTTP/1.0 fd into the pool.
                time.sleep(0.05)
        except OSError:
            pass
        finally:
            c.close()

    def accept_loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    proc = start_magnus(mport, bport, "case1")
    try:
        for i in range(20):
            st, body = get_req(mport, "/proxy/hello.txt")
            assert st == 200 and body == b"root-v2\n", (i, st, body)
        assert upstream_healthy(mport, bport) == 1
        # Wait briefly for any initial active health probe + requests
        assert conns_seen >= 20, f"expected >=20 fresh connections, got {conns_seen}"
        print(f"rt145 case1 ok: 20/20 HTTP/1.0 slow-FIN requests 200, conns={conns_seen}")
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        stop.set()
        srv.close()
        t.join(timeout=2)


# ---- Case 2: HTTP/1.1 stale pooled keep-alive close + threshold=1 ----
# Connection 1 serves request 1 (HTTP/1.1 keep-alive -> pooled), then closes
# with 0 bytes on request 2 (simulating an idle keep-alive close racing
# MSG_PEEK). Connection 2 serves the retry + request 3 on the same connection.
def test_http11_stale_pooled_retry():
    bport = free_port()
    mport = free_port()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", bport))
    srv.listen(64)
    srv.settimeout(0.2)
    stop = threading.Event()
    proxy_conns = 0
    lock = threading.Lock()

    def handle(c):
        nonlocal proxy_conns
        try:
            first = read_request(c)
            if first is None:
                return
            # Ignore active health probe on "/"
            if first.startswith(b"GET / "):
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                return
            with lock:
                proxy_conns += 1
                cid = proxy_conns
            if cid == 1:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                # Wait for magnus to reuse this pooled socket, then close with
                # 0 response bytes (stale keep-alive close race).
                second = read_request(c, timeout=3.0)
                if second is not None:
                    return
            else:
                # Fresh retry socket: answer request 2 and keep alive for request 3.
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                second = read_request(c, timeout=3.0)
                if second is not None:
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        except OSError:
            pass
        finally:
            c.close()

    def accept_loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    proc = start_magnus(mport, bport, "case2")
    try:
        st1, b1 = get_req(mport, "/proxy/a")
        assert st1 == 200 and b1 == b"ok", (st1, b1)
        st2, b2 = get_req(mport, "/proxy/b")
        assert st2 == 200 and b2 == b"ok", f"stale pooled retry failed: {st2} {b2!r}"
        assert upstream_healthy(mport, bport) == 1, "healthy endpoint was falsely tripped"
        st3, b3 = get_req(mport, "/proxy/c")
        assert st3 == 200 and b3 == b"ok", (st3, b3)
        assert proxy_conns == 2, f"expected 2 proxy connections (1 stale + 1 reused), got {proxy_conns}"
        print("rt145 case2 ok: HTTP/1.1 stale pooled close retried on fresh socket (200) with threshold=1")
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        stop.set()
        srv.close()
        t.join(timeout=2)


# ---- Case 3: Negative control -- dead backend after stale pooled socket ----
def test_dead_backend_still_marks_unhealthy():
    bport = free_port()
    mport = free_port()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", bport))
    srv.listen(64)
    srv.settimeout(0.2)
    stop = threading.Event()
    active_conn = []

    def handle(c):
        try:
            first = read_request(c)
            if first is None:
                c.close()
                return
            if first.startswith(b"GET / "):
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                c.close()
                return
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            active_conn.append(c)
            # Keep open until second request arrives, then close (while listener
            # is already closed -> fresh retry gets ECONNREFUSED).
            read_request(c, timeout=3.0)
        except OSError:
            pass
        finally:
            c.close()

    def accept_loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    proc = start_magnus(mport, bport, "case3")
    try:
        st1, b1 = get_req(mport, "/proxy/a")
        assert st1 == 200 and b1 == b"ok", (st1, b1)
        # Kill the listener so any fresh connect() fails with ECONNREFUSED,
        # while the pooled socket stays open until request 2 hits it.
        stop.set()
        srv.close()
        t.join(timeout=2)
        st2, _ = get_req(mport, "/proxy/b")
        assert st2 == 502, f"dead backend should return 502, got {st2}"
        assert upstream_healthy(mport, bport) == 0, "dead backend must flip healthy to 0"
        print("rt145 case3 ok: truly dead backend still returns 502 and marks endpoint unhealthy")
    finally:
        for c in active_conn:
            try:
                c.close()
            except OSError:
                pass
        proc.terminate()
        proc.wait(timeout=5)


# ---- Case 4: Negative control -- HTTP/1.0 explicit Connection: keep-alive ----
def test_http10_explicit_keepalive_pools():
    bport = free_port()
    mport = free_port()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", bport))
    srv.listen(64)
    srv.settimeout(0.2)
    stop = threading.Event()
    proxy_conns = 0
    lock = threading.Lock()

    def handle(c):
        nonlocal proxy_conns
        try:
            first = read_request(c)
            if first is None:
                return
            if first.startswith(b"GET / "):
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                return
            with lock:
                proxy_conns += 1
            c.sendall(
                b"HTTP/1.0 200 OK\r\n"
                b"Connection: keep-alive\r\n"
                b"Content-Length: 2\r\n\r\n"
                b"ok"
            )
            second = read_request(c, timeout=3.0)
            if second is not None:
                c.sendall(
                    b"HTTP/1.0 200 OK\r\n"
                    b"Connection: keep-alive\r\n"
                    b"Content-Length: 2\r\n\r\n"
                    b"ok"
                )
        except OSError:
            pass
        finally:
            c.close()

    def accept_loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    proc = start_magnus(mport, bport, "case4")
    try:
        st1, b1 = get_req(mport, "/proxy/a")
        st2, b2 = get_req(mport, "/proxy/b")
        assert st1 == 200 and b1 == b"ok", (st1, b1)
        assert st2 == 200 and b2 == b"ok", (st2, b2)
        assert proxy_conns == 1, f"HTTP/1.0 Connection: keep-alive should reuse 1 conn, got {proxy_conns}"
        print("rt145 case4 ok: HTTP/1.0 with explicit Connection: keep-alive reused 1 connection")
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        stop.set()
        srv.close()
        t.join(timeout=2)


test_http10_not_pooled()
test_http11_stale_pooled_retry()
test_dead_backend_still_marks_unhealthy()
test_http10_explicit_keepalive_pools()
PYEOF
