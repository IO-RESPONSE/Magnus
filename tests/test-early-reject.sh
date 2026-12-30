#!/usr/bin/env bash
# Cycle1431 regression: H2 (TLS+ALPN h2 and cleartext h2c) and H3 (QUIC)
# early rejections (431 header overflow, 414 path overflow, 405 method
# overflow, 400 authority/host mismatch & oversized authority, 400
# proxy_invalid) must share the HTTP/1.1 rate-limit, access-log, counter,
# x-magnus-request-id, and MAGNUS_PHASE_INGRESS tail:
#   1. Stream-level rejection keeps multiplexed H2/H3 connections alive.
#   2. Rate-limit bucket is consumed (even when :path is /healthz on a 431
#      overflow) and triggers 429 + magnus_rate_limited_total once exhausted,
#      shared across H2 and H3.
#   3. Counters (/metrics) and access logs count every early-rejected request
#      EXACTLY once (zero double counting / zero duplicate request_ids).
#   4. MAGNUS_PHASE_INGRESS runs BEFORE early rejection: against
#      build/magnus-phase-block, /phase-block-ingress with 431 overflow or
#      400 authority mismatch is blocked as 500 (never 431/400, never counted
#      twice), while /hello.txt with 431 overflow still answers 431.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source "$project_dir/tests/http3-mode.sh"
plain_binary="$project_dir/build/magnus"
blocking_binary="$project_dir/build/magnus-phase-block"
h3_client="$project_dir/build/quic-handshake-check"
base_port=${MAGNUS_EARLY_REJECT_PORT:-${MAGNUS_TEST_PORT:-19080}}

h2_tls_port=$((base_port + 190))
h3_udp_port=$((base_port + 191))
h2c_port=$((base_port + 192))
phase_plain_port=$((base_port + 193))
phase_tls_port=$((base_port + 194))
phase_udp_port=$((base_port + 195))

work_dir=$(mktemp -d)
log_rl="$work_dir/rl.log"
log_h2c="$work_dir/h2c.log"
log_phase_plain="$work_dir/phase-plain.log"
log_phase_tls="$work_dir/phase-tls.log"
pids=()

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    for f in "$log_rl" "$log_h2c" "$log_phase_plain" "$log_phase_tls"; do
      if [ -f "$f" ]; then
        cp "$f" "/tmp/magnus-test-early-reject-$(basename "$f")" 2>/dev/null || true
      fi
    done
    echo "test-early-reject.sh failed; logs copied to /tmp/magnus-test-early-reject-*.log" >&2
  fi
  for pid in "${pids[@]:-}"; do
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$work_dir"
}
trap cleanup EXIT

printf '%s\n' 'early reject static fixture' >"$work_dir/hello.txt"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$work_dir/server.key" -out "$work_dir/server.crt" >/dev/null 2>&1

wait_http() {
  local url="$1" extra="${2:-}"
  for _ in $(seq 1 40); do
    if curl --silent --fail $extra --output /dev/null "$url"; then
      return 0
    fi
    sleep 0.05
  done
  echo "magnus did not become ready at $url" >&2
  return 1
}

stop_all() {
  for pid in "${pids[@]:-}"; do
    if [ -n "$pid" ]; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  pids=()
}

set_quic_args "$h3_udp_port"
# ---- 1) H2 (TLS+ALPN) & H3 (QUIC) rate-limit, observability, stream isolation ----
# Shared server with rate-limit 4 req/s + access-log on (both TLS/H2 and QUIC/H3
# share the exact same per-IP rate-limit table and metrics counters).
: >"$log_rl"
"$plain_binary" --port "$h2_tls_port" --root "$work_dir" \
  --tls-cert "$work_dir/server.crt" --tls-key "$work_dir/server.key" \
  "${quic_args[@]}" --upstream 127.0.0.1:1 \
  --rate-limit 4 --access-log on 2>"$log_rl" &
pids+=($!)
wait_http "https://127.0.0.1:$h2_tls_port/healthz" "-k"

python3 - "$h2_tls_port" "$h3_udp_port" "$h3_client" "$log_rl" <<'PY'
import os, re, socket, ssl, struct, subprocess, sys, time

tls_port = int(sys.argv[1])
udp_port = int(sys.argv[2])
h3_client = sys.argv[3]
log_path = sys.argv[4]

# RFC 7541 Appendix B static Huffman codes (for decoding nghttp2 response headers)
HUFF_CODES = [
    (0x1ff8,13),(0x7fffd8,23),(0xfffffe2,28),(0xfffffe3,28),(0xfffffe4,28),(0xfffffe5,28),(0xfffffe6,28),(0xfffffe7,28),
    (0xfffffe8,28),(0xffffea,24),(0x3ffffffc,30),(0xfffffe9,28),(0xfffffea,28),(0x3ffffffd,30),(0xfffffeb,28),(0xfffffec,28),
    (0xfffffed,28),(0xfffffee,28),(0xfffffef,28),(0xffffff0,28),(0xffffff1,28),(0xffffff2,28),(0x3ffffffe,30),(0xffffff3,28),
    (0xffffff4,28),(0xffffff5,28),(0xffffff6,28),(0xffffff7,28),(0xffffff8,28),(0xffffff9,28),(0xffffffa,28),(0xffffffb,28),
    (0x14,6),(0x3f8,10),(0x3f9,10),(0xffa,12),(0x1ff9,13),(0x15,6),(0xf8,8),(0x7fa,11),
    (0x3fa,10),(0x3fb,10),(0xf9,8),(0x7fb,11),(0xfa,8),(0x16,6),(0x17,6),(0x18,6),
    (0x0,5),(0x1,5),(0x2,5),(0x19,6),(0x1a,6),(0x1b,6),(0x1c,6),(0x1d,6),
    (0x1e,6),(0x1f,6),(0x5c,7),(0xfb,8),(0x7ffc,15),(0x20,6),(0xffb,12),(0x3fc,10),
    (0x1ffa,13),(0x21,6),(0x5d,7),(0x5e,7),(0x5f,7),(0x60,7),(0x61,7),(0x62,7),
    (0x63,7),(0x64,7),(0x65,7),(0x66,7),(0x67,7),(0x68,7),(0x69,7),(0x6a,7),
    (0x6b,7),(0x6c,7),(0x6d,7),(0x6e,7),(0x6f,7),(0x70,7),(0x71,7),(0x72,7),
    (0xfc,8),(0x73,7),(0xfd,8),(0x1ffb,13),(0x7fff0,19),(0x1ffc,13),(0x3ffc,14),(0x22,6),
    (0x7ffd,15),(0x3,5),(0x23,6),(0x4,5),(0x24,6),(0x5,5),(0x25,6),(0x26,6),
    (0x27,6),(0x6,5),(0x74,7),(0x75,7),(0x28,6),(0x29,6),(0x2a,6),(0x7,5),
    (0x2b,6),(0x76,7),(0x2c,6),(0x8,5),(0x9,5),(0x2d,6),(0x77,7),(0x78,7),
    (0x79,7),(0x7a,7),(0x7b,7),(0x7ffe,15),(0x7fc,11),(0x3ffd,14),(0x1ffd,13),(0xffffffc,28),
    (0xfffe6,20),(0x3fffd2,22),(0xfffe7,20),(0xfffe8,20),(0x3fffd3,22),(0x3fffd4,22),(0x3fffd5,22),(0x7fffd9,23),
    (0x3fffd6,22),(0x7fffda,23),(0x7fffdb,23),(0x7fffdc,23),(0x7fffdd,23),(0x7fffde,23),(0xffffeb,24),(0x7fffdf,23),
    (0xffffec,24),(0xffffed,24),(0x3fffd7,22),(0x7fffe0,23),(0xffffee,24),(0x7fffe1,23),(0x7fffe2,23),(0x7fffe3,23),
    (0x7fffe4,23),(0x1fffdc,21),(0x3fffd8,22),(0x7fffe5,23),(0x3fffd9,22),(0x7fffe6,23),(0x7fffe7,23),(0xffffef,24),
    (0x3fffda,22),(0x1fffdd,21),(0xfffe9,20),(0x3fffdb,22),(0x3fffdc,22),(0x7fffe8,23),(0x7fffe9,23),(0x1fffde,21),
    (0x7fffea,23),(0x3fffdd,22),(0x3fffde,22),(0xfffff0,24),(0x1fffdf,21),(0x3fffdf,22),(0x7fffeb,23),(0x7fffec,23),
    (0x1fffe0,21),(0x1fffe1,21),(0x3fffe0,22),(0x1fffe2,21),(0x7fffed,23),(0x3fffe1,22),(0x7fffee,23),(0x7fffef,23),
    (0xfffea,20),(0x3fffe2,22),(0x3fffe3,22),(0x3fffe4,22),(0x7ffff0,23),(0x3fffe5,22),(0x3fffe6,22),(0x7ffff1,23),
    (0x3ffffe0,26),(0x3ffffe1,26),(0xfffeb,20),(0x7fff1,19),(0x3fffe7,22),(0x7ffff2,23),(0x3fffe8,22),(0x1ffffec,25),
    (0x3ffffe2,26),(0x3ffffe3,26),(0x3ffffe4,26),(0x7ffffde,27),(0x7ffffdf,27),(0x3ffffe5,26),(0xfffff1,24),(0x1ffffed,25),
    (0x7fff2,19),(0x1fffe3,21),(0x3ffffe6,26),(0x7ffffe0,27),(0x7ffffe1,27),(0x3ffffe7,26),(0x7ffffe2,27),(0xfffff2,24),
    (0x1fffe4,21),(0x1fffe5,21),(0x3ffffe8,26),(0x3ffffe9,26),(0xffffffd,28),(0x7ffffe3,27),(0x7ffffe4,27),(0x7ffffe5,27),
    (0xfffec,20),(0xfffff3,24),(0xfffed,20),(0x1fffe6,21),(0x3fffe9,22),(0x1fffe7,21),(0x1fffe8,21),(0x7ffff3,23),
    (0x3fffea,22),(0x3fffeb,22),(0x1ffffee,25),(0x1ffffef,25),(0xfffff4,24),(0xfffff5,24),(0x3ffffea,26),(0x7ffff4,23),
    (0x3ffffeb,26),(0x7ffffe6,27),(0x3ffffec,26),(0x3ffffed,26),(0x7ffffe7,27),(0x7ffffe8,27),(0x7ffffe9,27),(0x7ffffea,27),
    (0x7ffffeb,27),(0xffffffe,28),(0x7ffffec,27),(0x7ffffed,27),(0x7ffffee,27),(0x7ffffef,27),(0x7fffff0,27),(0x3ffffee,26),
]

HUFF_ROOT = {}
for sym, (code, nbits) in enumerate(HUFF_CODES):
    node = HUFF_ROOT
    for b in range(nbits - 1, -1, -1):
        bit = (code >> b) & 1
        node = node.setdefault(bit, {})
    node["s"] = sym

def huff_decode(data):
    out = bytearray()
    node = HUFF_ROOT
    for byte in data:
        for b in range(7, -1, -1):
            node = node[(byte >> b) & 1]
            if "s" in node:
                out.append(node["s"])
                node = HUFF_ROOT
    return out.decode("latin1")

STATIC_TABLE = [
    None,
    (":authority",""),(":method","GET"),(":method","POST"),(":path","/"),(":path","/index.html"),
    (":scheme","http"),(":scheme","https"),(":status","200"),(":status","204"),(":status","206"),
    (":status","304"),(":status","400"),(":status","404"),(":status","500"),("accept-charset",""),
    ("accept-encoding","gzip, deflate"),("accept-language",""),("accept-ranges",""),("accept",""),
    ("access-control-allow-origin",""),("age",""),("allow",""),("authorization",""),
    ("cache-control",""),("content-disposition",""),("content-encoding",""),("content-language",""),
    ("content-length",""),("content-location",""),("content-range",""),("content-type",""),
    ("cookie",""),("date",""),("etag",""),("expect",""),("expires",""),("from",""),("host",""),
    ("if-match",""),("if-modified-since",""),("if-none-match",""),("if-range",""),
    ("if-unmodified-since",""),("last-modified",""),("link",""),("location",""),("max-forwards",""),
    ("proxy-authenticate",""),("proxy-authorization",""),("range",""),("referer",""),("refresh",""),
    ("retry-after",""),("server",""),("set-cookie",""),("strict-transport-security",""),
    ("transfer-encoding",""),("user-agent",""),("vary",""),("via",""),("www-authenticate",""),
]

class H2Conn:
    def __init__(self, port, use_tls=True):
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        if use_tls:
            ctx = ssl.create_default_context()
            # TLS verification ON by default: fixture CA via
            # MAGNUS_TEST_CA_FILE; unverified only on explicit
            # MAGNUS_TEST_INSECURE=1 (self-signed fixture runs).
            if __import__("os").environ.get("MAGNUS_TEST_INSECURE") == "1":
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            elif __import__("os").environ.get("MAGNUS_TEST_CA_FILE"):
                ctx.load_verify_locations(cafile=__import__("os").environ["MAGNUS_TEST_CA_FILE"])
            else:
                ctx.load_default_certs()
            ctx.set_alpn_protocols(["h2"])
            self.sock = ctx.wrap_socket(raw, server_hostname="localhost")
            assert self.sock.selected_alpn_protocol() == "h2"
        else:
            self.sock = raw
        self.dyn = []
        self.next_sid = 1
        # Client preface + empty SETTINGS
        self.sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + self._frame(4, 0, 0, b""))
        # Read server SETTINGS and ACK it
        while True:
            ft, fl, sid, pl = self._read_frame()
            if ft == 4 and not (fl & 1):
                self.sock.sendall(self._frame(4, 1, 0, b""))
                break

    def _frame(self, ftype, flags, sid, payload=b""):
        ln = len(payload)
        return bytes([(ln >> 16) & 0xff, (ln >> 8) & 0xff, ln & 0xff,
                      ftype, flags]) + struct.pack("!I", sid & 0x7fffffff) + payload

    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            c = self.sock.recv(n - len(buf))
            if not c:
                raise EOFError("h2 connection closed unexpectedly")
            buf.extend(c)
        return bytes(buf)

    def _read_frame(self):
        hdr = self._recv_exact(9)
        ln = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
        ftype, flags = hdr[3], hdr[4]
        sid = struct.unpack("!I", hdr[5:9])[0] & 0x7fffffff
        pl = self._recv_exact(ln) if ln else b""
        return ftype, flags, sid, pl

    def _enc_int(self, val, pbits, first):
        mp = (1 << pbits) - 1
        if val < mp:
            return bytes([first | val])
        out = bytearray([first | mp])
        val -= mp
        while val >= 128:
            out.append((val & 0x7f) | 0x80)
            val >>= 7
        out.append(val)
        return bytes(out)

    def _enc_headers(self, hdrs):
        out = bytearray()
        for k, v in hdrs:
            kb = k.encode("latin1")
            vb = v.encode("latin1")
            out.append(0x00)
            out.extend(self._enc_int(len(kb), 7, 0))
            out.extend(kb)
            out.extend(self._enc_int(len(vb), 7, 0))
            out.extend(vb)
        return bytes(out)

    def _dec_int(self, block, idx, pbits):
        mp = (1 << pbits) - 1
        val = block[idx] & mp
        idx += 1
        if val < mp:
            return val, idx
        m = 0
        while True:
            b = block[idx]
            idx += 1
            val += (b & 0x7f) << m
            if not (b & 0x80):
                return val, idx
            m += 7

    def _dec_str(self, block, idx):
        huff = (block[idx] & 0x80) != 0
        ln, idx = self._dec_int(block, idx, 7)
        raw = block[idx:idx+ln]
        idx += ln
        return (huff_decode(raw) if huff else raw.decode("latin1")), idx

    def _get_idx(self, i):
        if i < len(STATIC_TABLE):
            return STATIC_TABLE[i]
        return self.dyn[i - len(STATIC_TABLE)]

    def _dec_headers(self, block):
        res = {}
        idx = 0
        n = len(block)
        while idx < n:
            b = block[idx]
            if b & 0x80:
                i, idx = self._dec_int(block, idx, 7)
                k, v = self._get_idx(i)
            elif b & 0x40:
                i, idx = self._dec_int(block, idx, 6)
                k = self._get_idx(i)[0] if i else None
                if k is None:
                    k, idx = self._dec_str(block, idx)
                v, idx = self._dec_str(block, idx)
                self.dyn.insert(0, (k, v))
            elif b & 0x20:
                _, idx = self._dec_int(block, idx, 5)
                continue
            else:
                i, idx = self._dec_int(block, idx, 4)
                k = self._get_idx(i)[0] if i else None
                if k is None:
                    k, idx = self._dec_str(block, idx)
                v, idx = self._dec_str(block, idx)
            res[k] = v
        return res

    def request(self, hdrs, body_bytes=None):
        sid = self.next_sid
        self.next_sid += 2
        block = self._enc_headers(hdrs)
        # Split into 16384-byte HEADERS + CONTINUATION if needed
        chunk_sz = 16384
        pos = 0
        first = True
        has_body = body_bytes is not None
        while pos < len(block):
            part = block[pos:pos+chunk_sz]
            pos += len(part)
            is_last = pos >= len(block)
            if first:
                flags = (0x0 if has_body else 0x1) | (0x4 if is_last else 0x0)
                self.sock.sendall(self._frame(1, flags, sid, part))
                first = False
            else:
                flags = 0x4 if is_last else 0x0
                self.sock.sendall(self._frame(9, flags, sid, part))
        if has_body:
            # Send DATA with END_STREAM after HEADERS (exercises deferred-frame
            # re-entry guard so early-rejected HEADERS never double-count).
            self.sock.sendall(self._frame(0, 0x1, sid, body_bytes))
        resp_hdrs = {}
        body = bytearray()
        hblock = bytearray()
        while True:
            ft, fl, rsid, pl = self._read_frame()
            if ft == 4 and not (fl & 1):
                self.sock.sendall(self._frame(4, 1, 0, b""))
                continue
            if ft == 6 and not (fl & 1):
                self.sock.sendall(self._frame(6, 1, 0, pl))
                continue
            if rsid != sid:
                if ft == 7:
                    raise RuntimeError(f"unexpected GOAWAY on stream {sid}")
                continue
            if ft == 1:
                hblock.extend(pl)
                if fl & 0x4:
                    resp_hdrs.update(self._dec_headers(bytes(hblock)))
                    hblock.clear()
                if fl & 0x1:
                    break
            elif ft == 9:
                hblock.extend(pl)
                if fl & 0x4:
                    resp_hdrs.update(self._dec_headers(bytes(hblock)))
                    hblock.clear()
            elif ft == 0:
                body.extend(pl)
                if fl & 0x1:
                    break
            elif ft == 3:
                raise RuntimeError(f"unexpected RST_STREAM on stream {sid}")
        return int(resp_hdrs[":status"]), resp_hdrs.get("x-magnus-request-id", ""), body.decode("latin1")

    def close(self):
        self.sock.close()

def align_window():
    # Wait for the start of a fresh second so all requests land in one
    # rate-limit window. The bucket itself refills in milliseconds off
    # CLOCK_MONOTONIC (magnus_rate_allow_client_steady(); cycle1031
    # removed the last wall-clock caller), so the boundary this aligns
    # to only has to be *a* second boundary, not the bucket's own.
    now = time.time()
    time.sleep(1.05 - (now - int(now)))

def fetch_metrics(h2conn):
    st, _, body = h2conn.request([
        (":method", "GET"), (":scheme", "https"),
        (":authority", "localhost"), (":path", "/metrics"),
    ])
    assert st == 200, st
    m = {}
    for ln in body.splitlines():
        if ln.startswith("magnus_"):
            k, v = ln.split(" ", 1)
            m[k] = float(v) if "." in v else int(v)
    return m

def run_h3(path, authority="localhost", host=None, fill_headers=None,
           method=None, cookie="-", auth="-", dup_auth=False):
    env = os.environ.copy()
    for k in ("QUIC_AUTHORITY", "QUIC_OMIT_AUTHORITY", "QUIC_HOST",
              "QUIC_FILL_HEADERS", "QUIC_METHOD", "QUIC_REPEAT",
              "QUIC_PRINT_EACH_STATUS", "QUIC_DUP_AUTH"):
        env.pop(k, None)
    env["QUIC_PRINT_REQUEST_ID"] = "1"
    if authority is not None:
        env["QUIC_AUTHORITY"] = authority
    if host is not None:
        env["QUIC_HOST"] = host
    if fill_headers is not None:
        env["QUIC_FILL_HEADERS"] = str(fill_headers)
    if method is not None:
        env["QUIC_METHOD"] = method
    if dup_auth:
        env["QUIC_DUP_AUTH"] = "1"
    res = subprocess.run(
        [h3_client, "127.0.0.1", str(udp_port), path, "-", cookie, "-", "-", auth],
        env=env, capture_output=True, text=True, timeout=10, check=True,
    )
    st = None
    rid = ""
    for ln in res.stdout.splitlines():
        if ln.startswith("status: "):
            st = int(ln.split(": ", 1)[1])
        elif ln.startswith("x-magnus-request-id: "):
            rid = ln.split(": ", 1)[1].strip()
    return st, rid

HEX32 = re.compile(r"^[0-9a-f]{32}$")
recorded = []  # list of (status, rid)
http3 = os.environ["MAGNUS_TEST_HTTP3"] == "on"

# ---- Phase A: H2 single-connection stream-level early rejections + rate limit ----
h2 = H2Conn(tls_port, use_tls=True)
align_window()
before = fetch_metrics(h2)  # /metrics is exempt from rate-limit, counts as 1 request
# Note: /metrics itself adds 1 to magnus_requests_total (200)

fill60 = [(f"x-fill-{i}", "v") for i in range(60)]

# 1. 431 header count overflow on /healthz (proves /healthz does NOT bypass rate-limit on 431!)
st, rid, _ = h2.request([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "localhost"), (":path", "/healthz"),
] + fill60)
assert st == 431 and HEX32.match(rid), f"H2 #1 431 on /healthz failed: {st} {rid}"
recorded.append((st, rid))

# 2. 414 path overflow on SAME connection (proves stream-level isolation!)
st, rid, _ = h2.request([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "localhost"), (":path", "/" + "a" * 300),
])
assert st == 414 and HEX32.match(rid), f"H2 #2 414 failed: {st} {rid}"
recorded.append((st, rid))

# 3. 405 method overflow on SAME connection
st, rid, _ = h2.request([
    (":method", "OVERFLOWM"), (":scheme", "https"),
    (":authority", "localhost"), (":path", "/hello.txt"),
])
assert st == 405 and HEX32.match(rid), f"H2 #3 405 failed: {st} {rid}"
recorded.append((st, rid))

# 4. 400 :authority/host mismatch on SAME connection
st, rid, _ = h2.request([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "a.example"), (":path", "/hello.txt"),
    ("host", "b.example"),
])
assert st == 400 and HEX32.match(rid), f"H2 #4 400 mismatch failed: {st} {rid}"
recorded.append((st, rid))

# Bucket of 4 is now exhausted in this 1-second window!
# 5. 431 overflow must now be rate-limited to 429 on SAME connection!
st, rid, _ = h2.request([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "localhost"), (":path", "/hello.txt"),
] + fill60)
assert st == 429 and HEX32.match(rid), f"H2 #5 expected 429, got {st} {rid}"
recorded.append((st, rid))

# 6. Cross-protocol shared bucket: H3 431 overflow in SAME second must ALSO hit 429!
if http3:
    st, rid = run_h3("/hello.txt", fill_headers=60)
else:
    # Keep the same bucket and counter expectations without QUIC.
    st, rid, _ = h2.request([
        (":method", "GET"), (":scheme", "https"),
        (":authority", "localhost"), (":path", "/hello.txt"),
    ] + fill60)
assert st == 429 and HEX32.match(rid), f"shared bucket expected 429, got {st} {rid}"
recorded.append((st, rid))

# Connection still alive for /healthz (exempt) on SAME H2 connection!
st, rid, _ = h2.request([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "localhost"), (":path", "/healthz"),
])
assert st == 200 and HEX32.match(rid), f"H2 post-reject /healthz failed: {st}"

after_h2 = fetch_metrics(h2)
# Requests between before and after_h2: 6 early/rl + 1 /healthz + 1 /metrics = 8
assert after_h2["magnus_requests_total"] - before["magnus_requests_total"] == 8, (before, after_h2)
assert after_h2["magnus_responses_4xx_total"] - before["magnus_responses_4xx_total"] == 6, (before, after_h2)
assert after_h2["magnus_rate_limited_total"] - before["magnus_rate_limited_total"] == 2, (before, after_h2)

if http3:
    # ---- Phase B: H3 early rejections (431, 414, 405, 400) + rate-limit (429) ----
    align_window()
    before_h3 = fetch_metrics(h2)

    # 1. H3 431 header overflow on /healthz (must NOT bypass rate-limit)
    st, rid = run_h3("/healthz", fill_headers=60)
    assert st == 431 and HEX32.match(rid), f"H3 #1 431 on /healthz failed: {st} {rid}"
    recorded.append((st, rid))

    # 2. H3 414 path overflow
    st, rid = run_h3("/" + "b" * 300)
    assert st == 414 and HEX32.match(rid), f"H3 #2 414 failed: {st} {rid}"
    recorded.append((st, rid))

    # 3. H3 405 method overflow
    st, rid = run_h3("/hello.txt", method="OVERFLOWM")
    assert st == 405 and HEX32.match(rid), f"H3 #3 405 failed: {st} {rid}"
    recorded.append((st, rid))

    # 4. H3 400 :authority/host mismatch
    st, rid = run_h3("/hello.txt", authority="a.example", host="b.example")
    assert st == 400 and HEX32.match(rid), f"H3 #4 400 mismatch failed: {st} {rid}"
    recorded.append((st, rid))

    # Bucket of 4 exhausted -> 5th & 6th H3 early rejects MUST be 429!
    st, rid = run_h3("/hello.txt", fill_headers=60)
    assert st == 429 and HEX32.match(rid), f"H3 #5 expected 429, got {st} {rid}"
    recorded.append((st, rid))

    st, rid = run_h3("/hello.txt", cookie="c=" + "x" * 5000)
    assert st == 429 and HEX32.match(rid), f"H3 #6 cookie overflow expected 429, got {st} {rid}"
    recorded.append((st, rid))

    after_h3 = fetch_metrics(h2)
    # 6 H3 requests + 1 /metrics = 7
    assert after_h3["magnus_requests_total"] - before_h3["magnus_requests_total"] == 7, (before_h3, after_h3)
    assert after_h3["magnus_responses_4xx_total"] - before_h3["magnus_responses_4xx_total"] == 6, (before_h3, after_h3)
    assert after_h3["magnus_rate_limited_total"] - before_h3["magnus_rate_limited_total"] == 2, (before_h3, after_h3)

    # ---- Phase C: H3 single-connection multi-stream 431 -> 429 isolation ----
    # Proves a single QUIC connection stays alive across stream-level 431s and
    # transitions cleanly from 431 (streams 1..4) to 429 (streams 5..6).
    align_window()
    before_h3_multi = fetch_metrics(h2)

    env = os.environ.copy()
    env["QUIC_FILL_HEADERS"] = "60"
    env["QUIC_REPEAT"] = "6"
    env["QUIC_PRINT_EACH_STATUS"] = "1"
    res = subprocess.run(
        [h3_client, "127.0.0.1", str(udp_port), "/hello.txt"],
        env=env, capture_output=True, text=True, timeout=10, check=True,
    )
    multi_rows = []
    for ln in res.stdout.splitlines():
        m = re.match(r"^req: (\d+) status=(\d+) request_id=([0-9a-f]{32})$", ln)
        if m:
            multi_rows.append((int(m.group(1)), int(m.group(2)), m.group(3)))
    assert len(multi_rows) == 6, res.stdout
    assert [r[1] for r in multi_rows] == [431, 431, 431, 431, 429, 429], multi_rows
    for _, st, rid in multi_rows:
        recorded.append((st, rid))

    after_h3_multi = fetch_metrics(h2)
    assert after_h3_multi["magnus_requests_total"] - before_h3_multi["magnus_requests_total"] == 7, (before_h3_multi, after_h3_multi)
    assert after_h3_multi["magnus_responses_4xx_total"] - before_h3_multi["magnus_responses_4xx_total"] == 6, (before_h3_multi, after_h3_multi)
    assert after_h3_multi["magnus_rate_limited_total"] - before_h3_multi["magnus_rate_limited_total"] == 2, (before_h3_multi, after_h3_multi)

# ---- Phase D: H2 cookie-overflow (431), HEADERS(no END_STREAM)+DATA(END_STREAM)
#      no-double-count, and H2/H3 proxy_invalid (400) + rate-limit (429) ----
align_window()
before_d = fetch_metrics(h2)

# 1. H2 combined Cookie overflow -> 431
st, rid, _ = h2.request([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "localhost"), (":path", "/hello.txt"),
    ("cookie", "a=" + "x" * 2500), ("cookie", "b=" + "y" * 2500),
])
assert st == 431 and HEX32.match(rid), f"H2 cookie overflow failed: {st} {rid}"
recorded.append((st, rid))

# 2. H2 HEADERS without END_STREAM (60 headers) followed by DATA+END_STREAM ->
#    single 431, single rate-limit token, single log line (zero double count!)
st, rid, _ = h2.request([
    (":method", "POST"), (":scheme", "https"),
    (":authority", "localhost"), (":path", "/hello.txt"),
] + fill60, body_bytes=b"trailing-body")
assert st == 431 and HEX32.match(rid), f"H2 no-END_STREAM 431 failed: {st} {rid}"
recorded.append((st, rid))

# 3. H2 proxy_invalid (duplicate authorization on /proxy/x) -> 400
st, rid, _ = h2.request([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "localhost"), (":path", "/proxy/x"),
    ("authorization", "Bearer one"), ("authorization", "Bearer two"),
])
assert st == 400 and HEX32.match(rid), f"H2 proxy_invalid failed: {st} {rid}"
recorded.append((st, rid))

# 4. H3 proxy_invalid (duplicate authorization on /proxy/x) -> 400
if http3:
    st, rid = run_h3("/proxy/x", auth="Bearer one", dup_auth=True)
else:
    # Keep the same bucket and counter expectations without QUIC.
    st, rid, _ = h2.request([
        (":method", "GET"), (":scheme", "https"),
        (":authority", "localhost"), (":path", "/proxy/x"),
        ("authorization", "Bearer one"), ("authorization", "Bearer two"),
    ])
assert st == 400 and HEX32.match(rid), f"proxy_invalid failed: {st} {rid}"
recorded.append((st, rid))

# 5. Bucket of 4 exhausted -> H2 proxy_invalid MUST now hit 429!
st, rid, _ = h2.request([
    (":method", "GET"), (":scheme", "https"),
    (":authority", "localhost"), (":path", "/proxy/x"),
    ("authorization", "Bearer one"), ("authorization", "Bearer two"),
])
assert st == 429 and HEX32.match(rid), f"H2 proxy_invalid rate-limit expected 429, got {st} {rid}"
recorded.append((st, rid))

after_d = fetch_metrics(h2)
assert after_d["magnus_requests_total"] - before_d["magnus_requests_total"] == 6, (before_d, after_d)
assert after_d["magnus_responses_4xx_total"] - before_d["magnus_responses_4xx_total"] == 5, (before_d, after_d)
assert after_d["magnus_rate_limited_total"] - before_d["magnus_rate_limited_total"] == 1, (before_d, after_d)

h2.close()

# Give server a moment to flush access log buffer (it flushes on shutdown too,
# checked below after SIGTERM).
with open(log_path + ".expected", "w") as f:
    for st, rid in recorded:
        f.write(f"{st} {rid}\n")
PY

stop_all

# Verify access log: every single recorded request_id appears EXACTLY ONCE with
# its exact status (proves zero double logging / zero double counting).
python3 - "$log_rl" "$log_rl.expected" <<'PY'
import os, re, sys

log_path, exp_path = sys.argv[1], sys.argv[2]
with open(log_path) as f:
    lines = f.readlines()

by_rid = {}
for ln in lines:
    m = re.match(r"^access request_id=([0-9a-f]{32}) method=\S+ target=\S+ status=(\d+) ", ln)
    if m:
        rid, st = m.group(1), int(m.group(2))
        by_rid.setdefault(rid, []).append(st)

with open(exp_path) as f:
    expected = [tuple(ln.split()) for ln in f if ln.strip()]

expected_count = 23 if os.environ["MAGNUS_TEST_HTTP3"] == "on" else 11
assert len(expected) == expected_count, len(expected)
for st_s, rid in expected:
    st = int(st_s)
    got = by_rid.get(rid, [])
    assert got == [st], f"request_id={rid}: expected single log [{st}], got {got}"
PY

# ---- 2) Cleartext h2c early-reject + rate-limit + zero double counting ----
: >"$log_h2c"
"$plain_binary" --port "$h2c_port" --root "$work_dir" \
  --rate-limit 2 --access-log on 2>"$log_h2c" &
pids+=($!)
wait_http "http://127.0.0.1:$h2c_port/healthz"

python3 - "$h2c_port" "$log_h2c" <<'PY'
import re, socket, struct, sys, time

port = int(sys.argv[1])
log_path = sys.argv[2]

def enc_int(val, pbits, first):
    mp = (1 << pbits) - 1
    if val < mp:
        return bytes([first | val])
    out = bytearray([first | mp])
    val -= mp
    while val >= 128:
        out.append((val & 0x7f) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)

def enc_hdrs(hdrs):
    out = bytearray()
    for k, v in hdrs:
        kb, vb = k.encode("latin1"), v.encode("latin1")
        out.append(0x00)
        out.extend(enc_int(len(kb), 7, 0)); out.extend(kb)
        out.extend(enc_int(len(vb), 7, 0)); out.extend(vb)
    return bytes(out)

def frame(ft, fl, sid, pl=b""):
    ln = len(pl)
    return bytes([(ln >> 16) & 0xff, (ln >> 8) & 0xff, ln & 0xff, ft, fl]) + struct.pack("!I", sid) + pl

def recv_exact(s, n):
    b = bytearray()
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError("h2c EOF")
        b.extend(c)
    return bytes(b)

def read_frame(s):
    h = recv_exact(s, 9)
    ln = (h[0] << 16) | (h[1] << 8) | h[2]
    return h[3], h[4], struct.unpack("!I", h[5:9])[0] & 0x7fffffff, (recv_exact(s, ln) if ln else b"")

now = time.time()
time.sleep(1.05 - (now - int(now)))

s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b""))
while True:
    ft, fl, sid, pl = read_frame(s)
    if ft == 4 and not (fl & 1):
        s.sendall(frame(4, 1, 0, b""))
        break

fill60 = [(f"x-fill-{i}", "v") for i in range(60)]
# Send 3 overflowing requests on the SAME h2c connection (limit=2 -> 431, 431, 429)
for idx, sid in enumerate((1, 3, 5)):
    blk = enc_hdrs([
        (":method", "GET"), (":scheme", "http"),
        (":authority", "localhost"), (":path", "/hello.txt"),
    ] + fill60)
    s.sendall(frame(1, 0x5, sid, blk))
    while True:
        ft, fl, rsid, pl = read_frame(s)
        if ft == 4 and not (fl & 1):
            s.sendall(frame(4, 1, 0, b""))
            continue
        if rsid == sid and (fl & 0x1):
            break
s.close()
PY

stop_all

test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/hello\.txt status=431 ' "$log_h2c")" -eq 2
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/hello\.txt status=429 ' "$log_h2c")" -eq 1

# ---- 3) Phase INGRESS blocking BEFORE early rejection (H2, h2c, H3) ----
: >"$log_phase_plain"
: >"$log_phase_tls"
"$blocking_binary" --port "$phase_plain_port" --root "$work_dir" \
  --access-log on 2>"$log_phase_plain" &
pids+=($!)
set_quic_args "$phase_udp_port"
h3=0
if http3_enabled; then h3=1; fi
"$blocking_binary" --port "$phase_tls_port" --root "$work_dir" \
  --tls-cert "$work_dir/server.crt" --tls-key "$work_dir/server.key" \
  "${quic_args[@]}" --access-log on 2>"$log_phase_tls" &
pids+=($!)
wait_http "http://127.0.0.1:$phase_plain_port/healthz"
wait_http "https://127.0.0.1:$phase_tls_port/healthz" "-k"

python3 - "$phase_plain_port" "$phase_tls_port" "$phase_udp_port" "$h3_client" <<'PY'
import os, socket, ssl, struct, subprocess, sys

plain_port, tls_port, udp_port = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
h3_client = sys.argv[4]
http3 = os.environ["MAGNUS_TEST_HTTP3"] == "on"

def h3_status(path, authority="localhost", host=None, fill_headers=None):
    env = os.environ.copy()
    for k in ("QUIC_AUTHORITY", "QUIC_HOST", "QUIC_FILL_HEADERS"):
        env.pop(k, None)
    env["QUIC_AUTHORITY"] = authority
    if host is not None:
        env["QUIC_HOST"] = host
    if fill_headers is not None:
        env["QUIC_FILL_HEADERS"] = str(fill_headers)
    res = subprocess.run(
        [h3_client, "127.0.0.1", str(udp_port), path],
        env=env, capture_output=True, text=True, timeout=10, check=True,
    )
    for ln in res.stdout.splitlines():
        if ln.startswith("status: "):
            return int(ln.split(": ", 1)[1])
    raise AssertionError(res.stdout)

# H3: INGRESS block (/phase-block-ingress) MUST beat both 431 and 400!
if http3:
    assert h3_status("/phase-block-ingress", fill_headers=60) == 500
    assert h3_status("/phase-block-ingress", authority="a.example", host="b.example") == 500
    # Non-blocked path still returns 431 / 400
    assert h3_status("/hello.txt", fill_headers=60) == 431
    assert h3_status("/hello.txt", authority="a.example", host="b.example") == 400

# H2 (TLS) and h2c (plain) via curl --http2 / --http2-prior-knowledge with 60 headers
hdr_args = []
for i in range(60):
    hdr_args += ["-H", f"X-Fill-{i}: v"]

def curl_code(proto_flag, url, extra=()):
    res = subprocess.run(
        ["curl", "--silent", "--insecure", "--output", "/dev/null",
         "--write-out", "%{http_code}", proto_flag, *extra, url],
        capture_output=True, text=True, timeout=10, check=True,
    )
    return int(res.stdout.strip())

# h2c
assert curl_code("--http2-prior-knowledge", f"http://127.0.0.1:{plain_port}/phase-block-ingress", hdr_args) == 500
assert curl_code("--http2-prior-knowledge", f"http://127.0.0.1:{plain_port}/hello.txt", hdr_args) == 431
# h2 (TLS)
assert curl_code("--http2", f"https://127.0.0.1:{tls_port}/phase-block-ingress", hdr_args) == 500
assert curl_code("--http2", f"https://127.0.0.1:{tls_port}/hello.txt", hdr_args) == 431
PY

stop_all

# Verify exact single-line logging on INGRESS-blocked early-reject requests (no double logging!)
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/phase-block-ingress status=500 ' "$log_phase_plain")" -eq 1
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/phase-block-ingress status=431 ' "$log_phase_plain")" -eq 0
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/hello\.txt status=431 ' "$log_phase_plain")" -eq 1

# TLS+QUIC server handled: H3(500,500,431,400) + H2(500,431) => 3x500, 2x431, 1x400
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/phase-block-ingress status=500 ' "$log_phase_tls")" -eq $((1 + 2 * h3))
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/phase-block-ingress status=(431|400) ' "$log_phase_tls")" -eq 0
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/hello\.txt status=431 ' "$log_phase_tls")" -eq $((1 + h3))
test "$(grep -cE '^access request_id=[0-9a-f]{32} method=GET target=/hello\.txt status=400 ' "$log_phase_tls")" -eq $((h3))

echo "test-early-reject: ok"
