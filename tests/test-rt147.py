"""cycle0031 RT-147 -- HTTP/3 request/response body streaming.

WHAT THIS PINS. The HTTP/3 data plane must move a multi-MiB body without
ever holding it: one bounded chunk in flight, handed to nghttp3 and freed
only once the client acknowledges it. Four properties are measured here,
each against the shape that would break it:

  A. DOWNLOAD, NO BUFFERING. A 12 MiB proxied body arrives byte-exact
     while the worker's RSS grows by a small fraction of it. A buffering
     relay would grow by the whole body.

  B. SLOW CLIENT, NO SPIN. With the client stopped mid-download (SIGSTOP:
     it stops acknowledging and stops reading its socket, which is what a
     slow or congested real client looks like to the server), the worker
     must go quiet. Up to 2.77.0 it did not: the plain, uncompressed proxy
     relay left a level-triggered EPOLLIN armed on an upstream socket that
     still had readable bytes, so every reactor turn woke, hit the
     backpressure gate, and returned with no work done. Measured on the
     2.77.0 baseline with this very harness: 3.00s of CPU per 3.00s of
     wall clock -- 99.9% of one core for ONE stalled stream, and the same
     99.9% with eight. Fixed by magnus_quic_proxy_pause_for_ack()
     (src/magnus_quic.c); measured after it: 0.0%.

     The stall must not cost correctness either: the transfer resumes and
     completes, byte-exact, once the client runs again.

  C. NEGATIVE CONTROL. The streaming-COMPRESSION relay already had this
     discipline (proxy_step() detaches the fd and re-attaches only on a
     genuine EAGAIN), so the same stall was always quiet there. It is
     measured here with the same probe and the same threshold, so a future
     change that reintroduces the spin on one path is caught whichever
     path it lands on, and so the leg in B is demonstrably about the plain
     path specifically and not about the measurement.

  D. UPLOAD. No HTTP/3 dispatch path in this server accepts a request
     body (cycle0431/cycle0631/RT-137): the first non-empty DATA byte is
     answered -- 405 for POST/PUT -- and the request read side is aborted
     with STOP_SENDING. A "large HTTP/3 upload" is therefore not buffered
     because it never happens at all: the probe below offers 64 MiB and
     pins both halves of that boundary -- only one 16 KiB DATA frame ever
     reaches the wire, and RSS does not move. Recorded as the measured
     boundary it is, not as a defect.

  E. MID-BODY CANCELLATION. A client that resets a download it no longer
     wants (RESET_STREAM + STOP_SENDING, H3_REQUEST_CANCELLED) must have
     its upstream socket, mmap and relay chunk released, and the SAME QUIC
     connection must keep answering. Repeated, so a per-cancellation leak
     of an fd, a mapping or a chunk would show up as drift. Both body
     sources are covered: the proxy relay (upstream socket + malloc'ed
     chunk) and the static mmap path.

Needs the HTTP/3 build; the Makefile skips it under HTTP3=off.
"""
import hashlib
import http.client
import http.server
import ssl
import os
import pathlib
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

BODY = 12 * 1024 * 1024          # fits the client's own 16 MiB capture cap
STALL_SECONDS = 2.0
# Generous by design: the defect this bounds measured 99.9%, the fix 0.0%,
# and `make test` shares the machine, so only a real spin can cross it.
CPU_SHARE_LIMIT = 0.25
HZ = os.sysconf("SC_CLK_TCK")
CLIENT = "build/quic-handshake-check"

random_body = os.urandom(BODY)                       # incompressible
# Compressible, but only about 2:1 -- hex text, so the streaming-compression
# negative control still has a multi-MiB response on the wire to be stalled
# in the middle of, rather than one that is over before it starts.
text_body = os.urandom(BODY // 2).hex().encode()
digests = {"/random.bin": hashlib.sha256(random_body).hexdigest(),
           "/text.html": hashlib.sha256(text_body).hexdigest()}


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _body(self):
        if self.path.startswith("/text"):
            return text_body, "text/html"
        return random_body, "application/octet-stream"

    def do_GET(self):
        payload, content_type = self._body()
        try:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            # Leg E cancels mid-body on purpose; the origin losing its
            # peer is the expected consequence, not a test failure.
            pass

    do_POST = do_PUT = do_GET


class Threaded(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def memory_kib(pid):
    """(VmRSS, RssAnon). RssAnon is the one that answers "is this body being
    BUFFERED": a static HTTP/3 body is served straight out of a shared,
    read-only mmap of the file (magnus_quic_http_read_file(), one vec, no
    copy), so VmRSS legitimately tracks the whole file while not one byte of
    it is a buffer this server allocated. The proxy relay has no mapping at
    all, so for it the two move together."""
    total = anon = None
    for line in open(f"/proc/{pid}/status"):
        if line.startswith("VmRSS:"):
            total = int(line.split()[1])
        elif line.startswith("RssAnon:"):
            anon = int(line.split()[1])
    assert total is not None and anon is not None
    return total, anon


def rss_kib(pid):
    return memory_kib(pid)[0]


def anon_kib(pid):
    return memory_kib(pid)[1]


def cpu_seconds(pid):
    raw = open(f"/proc/{pid}/stat").read()
    fields = raw[raw.rindex(")") + 2:].split()
    return (int(fields[11]) + int(fields[12])) / HZ


def open_fds(pid):
    return len(os.listdir(f"/proc/{pid}/fd"))


def mappings(pid):
    return sum(1 for _ in open(f"/proc/{pid}/maps"))


def client_env(**extra):
    env = dict(os.environ, QUIC_DEADLINE_SECONDS="60")
    env.update({k: str(v) for k, v in extra.items()})
    return env


def spawn(path, encoding="-", stdout=subprocess.DEVNULL, **extra):
    """`stdout` is a file, never a pipe, for every leg that keeps the body:
    these responses are MiB-sized and a pipe's own 64 KiB buffer would stop
    the client dead long before this process got round to draining it."""
    return subprocess.Popen([CLIENT, "127.0.0.1", str(udp), path, encoding],
                            stdout=stdout, stderr=subprocess.PIPE,
                            env=client_env(**extra))


def capture():
    return tempfile.TemporaryFile(dir=tmp)


def cancel_once(path):
    """One mid-body cancellation + one follow-up request on the same QUIC
    connection, asserted to be answered."""
    sink = capture()
    child = spawn(path, stdout=sink, QUIC_RESET_AFTER_BODY=512 * 1024,
                  QUIC_RESET_FOLLOWUP="/healthz")
    assert child.wait(timeout=90) == 0, (path, child.stderr.read())
    raw = readback(sink)
    assert b"reset-after-body: " in raw, (path, raw[:160])
    assert b"followup-status: 200\n" in raw, (path, raw[:240])


def await_first_data(child, sink, label, limit=30.0):
    """Block until the client has taken its first response-body byte.

    QUIC_REPORT_FIRST_DATA makes build/quic-handshake-check print (and
    flush) one line at that moment -- the body itself is only written out
    when it exits, so the file growing at all IS that signal. This is the
    only point at which stopping the client reproduces the condition the
    legs below are about: headers submitted, one chunk offered and
    unacknowledged, more of the body still readable on the upstream
    socket. A fixed sleep cannot find it -- on loopback a 12 MiB body is
    delivered in well under a second."""
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if os.fstat(sink.fileno()).st_size >= len(FIRST_DATA):
            return
        assert child.poll() is None, \
            f"{label}: the response finished before its first-data report"
        time.sleep(.001)
    raise AssertionError(f"{label}: no first-data within {limit:.0f}s")


def readback(handle):
    handle.seek(0)
    raw = handle.read()
    handle.close()
    return raw


# Every `name: value` line build/quic-handshake-check can print ahead of a
# body. Parsing against this fixed set (rather than counting lines) is what
# keeps the split correct when an optional one -- `set-cookie` from session
# affinity, say -- appears or does not, and keeps it from being fooled by a
# random body whose own first bytes happen to contain a colon.
FIRST_DATA = b"first-data\n"
HEADER_NAMES = (b"status", b"content-length", b"content-encoding", b"vary",
                b"set-cookie", b"x-cache", b"x-magnus-request-id",
                b"content-type", b"accept-ranges", b"content-range",
                b"reset-after-body", b"followup-status", b"first-data",
                b"completed", b"after-status")


def split_output(raw):
    """-> ({header: value}, body). The client appends one `\n` of its own
    after an uncompressed body that does not already end in one, so the body
    is trimmed to the length the response itself declared."""
    headers = {}
    offset = len(FIRST_DATA) if raw.startswith(FIRST_DATA) else 0
    while True:
        end = raw.find(b"\n", offset)
        if end < 0:
            break
        name, sep, value = raw[offset:end].partition(b": ")
        if not sep or name not in HEADER_NAMES:
            break
        headers[name.decode()] = value.decode()
        offset = end + 1
    body = raw[offset:]
    declared = headers.get("content-length")
    if declared is not None:
        declared = int(declared)
        assert len(body) in (declared, declared + 1), (len(body), declared)
        body = body[:declared]
    return headers, body


udp = free_port()

with tempfile.TemporaryDirectory() as tmp, Threaded(("127.0.0.1", 0),
                                                    Origin) as origin:
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    root = pathlib.Path(tmp)
    (root / "index.html").write_bytes(b"rt147\n")
    (root / "static.bin").write_bytes(random_body)
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec",
         "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-keyout", str(root / "s.key"),
         "-out", str(root / "s.crt"),
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        check=True, capture_output=True)
    tcp = free_port()
    conf = root / "rt147.conf"
    conf.write_text(f"""port = {tcp}
listen_address = 127.0.0.1
root = {tmp}
tls_cert = {root / "s.crt"}
tls_key = {root / "s.key"}
quic_listen = {udp}
upstream = 127.0.0.1:{origin.server_port}
health_check_interval_seconds = 3600
""")
    log = (root / "magnus.log").open("wb")
    server = subprocess.Popen(["build/magnus", "--config", str(conf)],
                              stderr=log, stdout=log)
    results = []
    try:
        for _ in range(200):
            with socket.socket() as probe:
                probe.settimeout(.2)
                try:
                    probe.connect(("127.0.0.1", tcp))
                    break
                except OSError:
                    time.sleep(.025)
        else:
            raise AssertionError("magnus did not start")
        assert server.poll() is None, "magnus exited during startup"
        pid = server.pid
        time.sleep(.3)

        # --- A. a 12 MiB download arrives whole, without being held ------
        for path, encoding in (("/proxy/random.bin", "-"),
                               ("/static.bin", "-")):
            before, before_anon = memory_kib(pid)
            peak, peak_anon = before, before_anon
            sink = capture()
            child = spawn(path, encoding, stdout=sink)
            while child.poll() is None:
                total, anon = memory_kib(pid)
                peak, peak_anon = max(peak, total), max(peak_anon, anon)
                time.sleep(.01)
            assert child.returncode == 0, (path, child.stderr.read())
            headers, body = split_output(readback(sink))
            assert headers.get("status") == "200", (path, headers)
            assert len(body) == BODY, (path, len(body), headers)
            got = hashlib.sha256(body).hexdigest()
            assert got == digests["/random.bin"], f"{path} body differs"
            growth, anon_growth = peak - before, peak_anon - before_anon
            # The bound that matters: no part of the body was buffered. A
            # relay that held it would show anon growth of ~BODY.
            assert anon_growth < BODY // 1024 // 8, (path, before_anon,
                                                     peak_anon)
            results.append(f"A {path:20s} {BODY >> 20} MiB byte-exact, "
                           f"RssAnon +{anon_growth} KiB / VmRSS +{growth} KiB "
                           f"(body is {BODY >> 10} KiB)")

        # --- B/C. a stopped client must not make the worker spin ---------
        for label, path, encoding in (("plain   ", "/proxy/random.bin", "-"),
                                      ("gzip    ", "/proxy/text.html", "gzip"),
                                      ("static  ", "/static.bin", "-")):
            sink = capture()
            child = spawn(path, encoding, stdout=sink,
                          QUIC_REPORT_FIRST_DATA=1)
            await_first_data(child, sink, label)
            os.kill(child.pid, signal.SIGSTOP)
            cpu_before, anon_before, wall = cpu_seconds(pid), anon_kib(pid), \
                time.monotonic()
            time.sleep(STALL_SECONDS)
            burned = cpu_seconds(pid) - cpu_before
            grown = anon_kib(pid) - anon_before
            elapsed = time.monotonic() - wall
            os.kill(child.pid, signal.SIGCONT)
            child.wait(timeout=90)
            assert child.returncode == 0, (label, child.stderr.read())
            raw = readback(sink)
            share = burned / elapsed
            assert share < CPU_SHARE_LIMIT, (
                f"{label} stalled client burned {burned:.2f}s CPU in "
                f"{elapsed:.2f}s ({100 * share:.1f}% of one core) -- the "
                f"RT-147 reactor spin is back")
            assert grown < 2048, (label, grown)
            headers, body = split_output(raw)
            assert headers.get("status") == "200", (label, headers)
            if encoding == "-":
                assert hashlib.sha256(body).hexdigest() \
                    == digests["/random.bin"], f"{label} resumed body differs"
            results.append(f"B {label} stalled {elapsed:.2f}s -> CPU "
                           f"{burned:.2f}s ({100 * share:.1f}% of one core), "
                           f"RssAnon +{grown} KiB, resumed and completed")

        # --- B2. the same, eight streams at once -------------------------
        sinks = [capture() for _ in range(8)]
        children = [spawn("/proxy/random.bin", stdout=sink,
                          QUIC_REPORT_FIRST_DATA=1) for sink in sinks]
        stopped = []
        for child, sink in zip(children, sinks):
            await_first_data(child, sink, "concurrent")
            os.kill(child.pid, signal.SIGSTOP)
            stopped.append(child)
        cpu_before, anon_before, wall = cpu_seconds(pid), anon_kib(pid), \
            time.monotonic()
        time.sleep(STALL_SECONDS)
        burned = cpu_seconds(pid) - cpu_before
        grown = anon_kib(pid) - anon_before
        elapsed = time.monotonic() - wall
        for c in stopped:
            os.kill(c.pid, signal.SIGCONT)
        for c in children:
            assert c.wait(timeout=120) == 0, c.stderr.read()
        share = burned / elapsed
        assert share < CPU_SHARE_LIMIT, (
            f"{len(stopped)} stalled streams burned {burned:.2f}s CPU in "
            f"{elapsed:.2f}s ({100 * share:.1f}% of one core)")
        assert grown < 8192, grown
        for sink in sinks:
            sink.close()
        results.append(f"B {len(stopped)} concurrent stalled {elapsed:.2f}s -> "
                       f"CPU {burned:.2f}s ({100 * share:.1f}% of one core), "
                       f"RssAnon +{grown} KiB, 8/8 completed")

        # --- D. an upload is refused at its first DATA byte --------------
        for method in ("POST", "PUT"):
            before = anon_kib(pid)
            sink = capture()
            child = spawn("/proxy/random.bin", stdout=sink,
                          QUIC_METHOD=method, QUIC_BODY_NO_FIN=65536,
                          QUIC_BODY_BYTES=1)
            err = child.stderr.read().decode()
            assert child.wait(timeout=90) == 0, (method, err)
            raw = readback(sink)
            assert raw.startswith(b"status: 405\n"), (method, raw[:80])
            assert b"content-length: 0\n" in raw, (method, raw[:120])
            sent = int(err.split("no-fin-body-sent: ")[1].split("\n")[0])
            assert sent <= 64 * 1024, (method, sent)
            growth = anon_kib(pid) - before
            assert growth < 512, (method, growth)
            results.append(f"D {method} 64 MiB offered -> 405 after "
                           f"{sent} B on the wire, RssAnon +{growth} KiB")

        # --- E. mid-body cancellation releases everything -----------------
        CANCELLATIONS = 5
        for path in ("/proxy/random.bin", "/static.bin"):
            # One warm-up cancellation first, THEN the snapshot: the legs
            # above leave idle pooled upstream sockets and draining QUIC
            # connections behind, so an absolute fd/mapping count taken cold
            # measures those, not this leg. What is asserted is drift across
            # repetitions -- a per-cancellation leak of a socket, a mapping
            # or a chunk compounds, and the slack below is far smaller than
            # the CANCELLATIONS it would compound over.
            cancel_once(path)
            time.sleep(.5)
            fds, maps, before = open_fds(pid), mappings(pid), anon_kib(pid)
            for _ in range(CANCELLATIONS):
                cancel_once(path)
            time.sleep(.5)
            fds_after, maps_after = open_fds(pid), mappings(pid)
            anon_after = anon_kib(pid)
            assert fds_after <= fds + 2, (path, fds, fds_after)
            assert maps_after <= maps + 2, (path, maps, maps_after)
            assert anon_after - before < 2048, (path, before, anon_after)
            results.append(f"E {path:20s} {CANCELLATIONS} mid-body "
                           f"cancellations -> fds {fds}->{fds_after}, "
                           f"mappings {maps}->{maps_after}, RssAnon "
                           f"+{anon_after - before} KiB, same connection "
                           f"kept answering 200")
            if path.startswith("/proxy/"):
                context = ssl.create_default_context(cafile=str(root / "s.crt"))
                probe = http.client.HTTPSConnection("127.0.0.1", tcp, timeout=3,
                                                    context=context)
                try:
                    probe.request("GET", "/metrics")
                    lines = probe.getresponse().read().decode().splitlines()
                    values = [int(line.split()[-1]) for line in lines
                              if line.startswith("magnus_upstream_active_requests{")]
                    if values != [0]:
                        raise AssertionError(("RT-213 H3 cancellation", values))
                    results.append("RT-213 H3 cancellation active=0")
                finally:
                    probe.close()
        assert server.poll() is None, "magnus died during RT-147"
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
        log.close()
        origin.shutdown()

for line in results:
    print("RT-147", line)
print("RT-147 ok", file=sys.stderr)
