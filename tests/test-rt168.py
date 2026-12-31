#!/usr/bin/env python3
"""RT-168 regression suite (BB-64-01 / BB-64-02):
1. HTTP/3 Content-Length vs actual DATA mismatch (RFC 9114 §4.1.2) must be
   handled as a per-stream H3_MESSAGE_ERROR (0x010e) reset while keeping
   sibling streams and the QUIC connection alive, with zero phantom access logs.
   Negative controls: true connection-level HTTP/3 errors (critical stream
   reset, QPACK error) still emit application CONNECTION_CLOSE; valid matching
   Content-Length behaves normally (CL=0 -> 200; GET CL=5 + 5B -> 400).
2. HTTP/2 PRIORITY frame with stream_id == 0 (RFC 9113 §6.3) must be treated
   as a connection error (GOAWAY PROTOCOL_ERROR = 0x1) across h2c prior
   knowledge, TLS+ALPN h2, and Upgrade: h2c, with zero phantom access logs for
   coalesced streams.
   Negative controls: PRIORITY with non-zero stream_id (len=5) succeeds and
   keeps the connection alive; PRIORITY with invalid length (!= 5) still yields
   GOAWAY(FRAME_SIZE_ERROR = 0x6).
"""

import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAGNUS_BIN = os.path.join(PROJECT_DIR, "build", "magnus")
H3_CLIENT = os.path.join(PROJECT_DIR, "build", "quic-handshake-check")
BASE_PORT = int(os.environ.get("MAGNUS_RT168_PORT",
                os.environ.get("MAGNUS_TEST_PORT", "19080"))) + 290

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def h2_frame(ftype, flags, sid, payload=b""):
    length = len(payload)
    return (
        bytes([(length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF,
               ftype, flags])
        + struct.pack("!I", sid)
        + payload
    )


def hpack_get(path="/hello.txt", scheme_idx=0x86):
    # :method GET (0x82), :scheme http (0x86) or https (0x87),
    # :path literal (index 4), :authority literal (index 1)
    pb = path.encode("ascii")
    ab = b"localhost"
    return (
        bytes([0x82, scheme_idx, 0x04, len(pb)]) + pb
        + bytes([0x01, len(ab)]) + ab
    )


def parse_h2_frames(buf):
    frames = []
    i = 0
    while i + 9 <= len(buf):
        length = (buf[i] << 16) | (buf[i + 1] << 8) | buf[i + 2]
        ftype = buf[i + 3]
        flags = buf[i + 4]
        sid = struct.unpack("!I", buf[i + 5:i + 9])[0] & 0x7FFFFFFF
        if i + 9 + length > len(buf):
            break
        payload = buf[i + 9:i + 9 + length]
        frames.append((ftype, flags, sid, payload))
        i += 9 + length
    return frames


def recv_all_h2(sock, wait=0.45):
    sock.settimeout(wait)
    buf = b""
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            chunk = sock.recv(8192)
            if not chunk:
                break
            buf += chunk
        except (socket.timeout, ssl.SSLWantReadError):
            break
        except OSError:
            break
    return buf


def find_goaway_errors(frames):
    errs = []
    for ftype, _flags, sid, payload in frames:
        if ftype == 7 and sid == 0 and len(payload) >= 8:
            _last_sid, err_code = struct.unpack("!II", payload[:8])
            errs.append(err_code)
    return errs


def wait_tcp(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"port {port} never opened")


def run_h3(udp_port, path, extra_env=None, deadline=5):
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("QUIC_"):
            env.pop(k, None)
    env["QUIC_INSECURE"] = "1"
    env["QUIC_DEADLINE_SECONDS"] = str(deadline)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [H3_CLIENT, "127.0.0.1", str(udp_port), path],
        env=env, capture_output=True, text=True, timeout=20,
    )
    info = {}
    for ln in proc.stdout.splitlines():
        if ": " in ln:
            k, v = ln.split(": ", 1)
            info[k.strip()] = v.strip()
    return proc.returncode, info, proc.stdout, proc.stderr


def test_h2_priority(h2c_port, tls_port, h2c_log_path, tls_log_path):
    prio_sid0 = h2_frame(2, 0, 0, struct.pack("!IB", 1, 16))
    prio_sid1 = h2_frame(2, 0, 1, struct.pack("!IB", 0, 16))
    prio_badlen_sid0 = h2_frame(2, 0, 0, b"\x00\x01\x10")
    prio_badlen_sid1 = h2_frame(2, 0, 1, b"\x00\x01\x10")
    client_settings = h2_frame(4, 0, 0, b"")
    ping = h2_frame(6, 0, 0, b"RT168PNG")

    # 1. h2c prior-knowledge: PRIORITY(sid=0, len=5) -> GOAWAY(PROTOCOL_ERROR=1), no PING ACK
    with socket.create_connection(("127.0.0.1", h2c_port), timeout=2) as s:
        s.sendall(H2_PREFACE + client_settings + prio_sid0 + ping)
        frames = parse_h2_frames(recv_all_h2(s))
    goaways = find_goaway_errors(frames)
    assert 1 in goaways, f"h2c PRIORITY(sid=0) expected GOAWAY PROTOCOL_ERROR(1), got {frames!r}"
    assert not any(t == 6 and (fl & 1) for t, fl, _, _ in frames), (
        f"h2c PRIORITY(sid=0) must not ACK trailing PING: {frames!r}"
    )

    # 2. TLS+ALPN h2: PRIORITY(sid=0, len=5) -> GOAWAY(PROTOCOL_ERROR=1), no PING ACK
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection(("127.0.0.1", tls_port), timeout=2) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as ss:
            assert ss.selected_alpn_protocol() == "h2"
            ss.sendall(H2_PREFACE + client_settings + prio_sid0 + ping)
            frames = parse_h2_frames(recv_all_h2(ss))
    goaways = find_goaway_errors(frames)
    assert 1 in goaways, f"TLS h2 PRIORITY(sid=0) expected GOAWAY PROTOCOL_ERROR(1), got {frames!r}"
    assert not any(t == 6 and (fl & 1) for t, fl, _, _ in frames), (
        f"TLS h2 PRIORITY(sid=0) must not ACK trailing PING: {frames!r}"
    )

    # 3. Coalesced PRIORITY(sid=0) + HEADERS(sid=1) and HEADERS(sid=1) + PRIORITY(sid=0)
    #    Both must emit GOAWAY(1) and ZERO HEADERS responses / ZERO phantom access logs.
    get_s1 = h2_frame(1, 0x05, 1, hpack_get("/hello.txt", 0x86))
    for label, wire in (
        ("PRIORITY(sid=0) before HEADERS(sid=1)", H2_PREFACE + client_settings + prio_sid0 + get_s1),
        ("HEADERS(sid=1) before PRIORITY(sid=0)", H2_PREFACE + client_settings + get_s1 + prio_sid0),
    ):
        with socket.create_connection(("127.0.0.1", h2c_port), timeout=2) as s:
            s.sendall(wire)
            frames = parse_h2_frames(recv_all_h2(s))
        goaways = find_goaway_errors(frames)
        assert 1 in goaways, f"{label}: expected GOAWAY(1), got {frames!r}"
        assert not any(t == 1 for t, _, _, _ in frames), (
            f"{label}: unexpected HEADERS response after GOAWAY: {frames!r}"
        )

    # 4. Upgrade: h2c with coalesced PRIORITY(sid=0) -> 101 + GOAWAY(1), 0 phantom stream-1 log
    upg = (
        b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n"
        b"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n"
        b"HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n"
    )
    with socket.create_connection(("127.0.0.1", h2c_port), timeout=2) as s:
        s.sendall(upg + H2_PREFACE + client_settings + prio_sid0)
        raw_out = recv_all_h2(s)
    sep = raw_out.find(b"\r\n\r\n")
    assert sep > 0 and raw_out.startswith(b"HTTP/1.1 101"), f"Upgrade h2c failed: {raw_out!r}"
    frames = parse_h2_frames(raw_out[sep + 4:])
    goaways = find_goaway_errors(frames)
    assert 1 in goaways, f"Upgrade h2c PRIORITY(sid=0) expected GOAWAY(1), got {frames!r}"
    assert not any(t == 1 for t, _, _, _ in frames), (
        f"Upgrade h2c PRIORITY(sid=0) must not answer stream 1: {frames!r}"
    )

    # 5. PRIORITY(sid=0, len=3) -> connection GOAWAY (FRAME_SIZE_ERROR=6 or PROTOCOL_ERROR=1)
    with socket.create_connection(("127.0.0.1", h2c_port), timeout=2) as s:
        s.sendall(H2_PREFACE + client_settings + prio_badlen_sid0 + ping)
        frames = parse_h2_frames(recv_all_h2(s))
    goaways = find_goaway_errors(frames)
    assert any(c in (1, 6) for c in goaways), (
        f"h2c PRIORITY(sid=0, len=3) expected GOAWAY(1 or 6), got {frames!r}"
    )

    # 6. Negative control (h2c + TLS): valid PRIORITY(sid=1, len=5) + HEADERS(sid=1) + PING
    #    MUST NOT emit GOAWAY; must answer HEADERS + DATA + PING ACK.
    with socket.create_connection(("127.0.0.1", h2c_port), timeout=2) as s:
        s.sendall(H2_PREFACE + client_settings + prio_sid1 + get_s1 + ping)
        frames = parse_h2_frames(recv_all_h2(s))
    assert not find_goaway_errors(frames), f"valid PRIORITY(sid=1) triggered GOAWAY: {frames!r}"
    assert any(t == 1 and sid == 1 for t, _, sid, _ in frames), (
        f"valid PRIORITY(sid=1) did not answer stream 1: {frames!r}"
    )
    assert any(t == 6 and (fl & 1) and p == b"RT168PNG" for t, fl, _, p in frames), (
        f"valid PRIORITY(sid=1) did not ACK PING: {frames!r}"
    )

    get_s1_tls = h2_frame(1, 0x05, 1, hpack_get("/hello.txt", 0x87))
    with socket.create_connection(("127.0.0.1", tls_port), timeout=2) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as ss:
            ss.sendall(H2_PREFACE + client_settings + prio_sid1 + get_s1_tls + ping)
            frames = parse_h2_frames(recv_all_h2(ss))
    assert not find_goaway_errors(frames), f"TLS valid PRIORITY(sid=1) triggered GOAWAY: {frames!r}"
    assert any(t == 1 and sid == 1 for t, _, sid, _ in frames), (
        f"TLS valid PRIORITY(sid=1) did not answer stream 1: {frames!r}"
    )
    assert any(t == 6 and (fl & 1) and p == b"RT168PNG" for t, fl, _, p in frames), (
        f"TLS valid PRIORITY(sid=1) did not ACK PING: {frames!r}"
    )

    # 7. Negative control: PRIORITY(sid=1, len=3) -> GOAWAY(FRAME_SIZE_ERROR=6)
    with socket.create_connection(("127.0.0.1", h2c_port), timeout=2) as s:
        s.sendall(H2_PREFACE + client_settings + prio_badlen_sid1)
        frames = parse_h2_frames(recv_all_h2(s))
    assert 6 in find_goaway_errors(frames), (
        f"PRIORITY(sid=1, len=3) expected GOAWAY(FRAME_SIZE_ERROR=6), got {frames!r}"
    )

    print("RT-168 H2 PRIORITY: ok (7 positive/negative cases passed)")


def test_h3_cl_mismatch(udp_port):
    # Positive cases: CL mismatch resets ONLY the malformed stream with 0x10e;
    # sibling streams and subsequent requests on the SAME QUIC connection succeed.
    cases = [
        ("GET HEADERS(CL=5,FIN)", {
            "QUIC_METHOD": "GET", "QUIC_CONTENT_LENGTH": "5",
            "QUIC_EXPECT_STREAM_RESET": "0x10e", "QUIC_AFTER_GET_PATH": "/hello.txt",
        }),
        ("GET vec4 CL=5 + 2B(FIN) short", {
            "QUIC_METHOD": "GET", "QUIC_CONTENT_LENGTH": "5", "QUIC_BODY": "hi",
            "QUIC_VEC4": "1", "QUIC_EXPECT_STREAM_RESET": "0x10e",
            "QUIC_AFTER_GET_PATH": "/hello.txt",
        }),
        ("GET vec4 CL=5 + 8B(FIN) excess", {
            "QUIC_METHOD": "GET", "QUIC_CONTENT_LENGTH": "5", "QUIC_BODY": "12345678",
            "QUIC_VEC4": "1", "QUIC_EXPECT_STREAM_RESET": "0x10e",
            "QUIC_AFTER_GET_PATH": "/hello.txt",
        }),
        ("POST vec4 CL=5 + 2B(FIN) short", {
            "QUIC_METHOD": "POST", "QUIC_CONTENT_LENGTH": "5", "QUIC_BODY": "hi",
            "QUIC_VEC4": "1", "QUIC_EXPECT_STREAM_RESET": "0x10e",
            "QUIC_AFTER_GET_PATH": "/hello.txt",
        }),
        ("POST vec4 CL=5 + 8B(FIN) excess", {
            "QUIC_METHOD": "POST", "QUIC_CONTENT_LENGTH": "5", "QUIC_BODY": "12345678",
            "QUIC_VEC4": "1", "QUIC_EXPECT_STREAM_RESET": "0x10e",
            "QUIC_AFTER_GET_PATH": "/hello.txt",
        }),
        ("POST CL=5 + 1KiB(no FIN) excess", {
            "QUIC_METHOD": "POST", "QUIC_CONTENT_LENGTH": "5", "QUIC_BODY_NO_FIN": "1",
            "QUIC_VEC4": "1", "QUIC_EXPECT_STREAM_RESET": "0x10e",
            "QUIC_AFTER_GET_PATH": "/hello.txt",
        }),
        ("GET CL=5 + 0B + TRAILERS(FIN)", {
            "QUIC_METHOD": "GET", "QUIC_CONTENT_LENGTH": "5", "QUIC_BODY": "",
            "QUIC_TRAILERS": "1", "QUIC_EXPECT_STREAM_RESET": "0x10e",
            "QUIC_AFTER_GET_PATH": "/hello.txt",
        }),
    ]
    for label, env in cases:
        rc, info, out, err = run_h3(udp_port, "/hello.txt", env)
        assert rc == 0 and info.get("stream-reset") == "0x10e" and info.get("after-status") == "200", (
            f"H3 {label} failed: rc={rc} info={info!r} out={out!r} err={err!r}"
        )

    # Same-UDP-datagram clean sibling in BOTH orders (clean before bad, bad before clean)
    for order_label, sib_val in (("clean-before-bad", "1"), ("bad-before-clean", "after")):
        rc, info, out, err = run_h3(udp_port, "/hello.txt", {
            "QUIC_METHOD": "GET", "QUIC_CONTENT_LENGTH": "5",
            "QUIC_SAME_PKT_SIBLING": sib_val,
            "QUIC_EXPECT_STREAM_RESET": "0x10e",
            "QUIC_AFTER_GET_PATH": "/hello.txt",
        })
        assert (rc == 0 and info.get("stream-reset") == "0x10e"
                and info.get("sibling-status") == "200"
                and info.get("after-status") == "200"), (
            f"H3 sibling {order_label} failed: rc={rc} info={info!r} out={out!r} err={err!r}"
        )

    # Negative controls:
    # (a) True connection-level H3 errors MUST still close with application CONNECTION_CLOSE
    for label, probe, code in (
        ("reset_control_stream", "reset_control_stream", "0x104"),
        ("qpack_bad_header", "qpack_bad_header", "0x200"),
    ):
        rc, info, out, err = run_h3(udp_port, "/hello.txt", {
            "QUIC_RAW_H3_PROBE": probe,
            "QUIC_EXPECT_CLOSE_APP": code,
        })
        assert rc == 0 and info.get("closed") == f"app {code}", (
            f"H3 neg ctrl {label} failed: rc={rc} info={info!r} out={out!r} err={err!r}"
        )

    # (b) Valid matching Content-Length: CL=0 -> 200; GET CL=5 + 5B -> 400 (not stream reset)
    rc, info, out, err = run_h3(udp_port, "/hello.txt", {
        "QUIC_METHOD": "GET", "QUIC_CONTENT_LENGTH": "0",
    })
    assert rc == 0 and info.get("status") == "200", (
        f"H3 neg ctrl GET CL=0 failed: rc={rc} info={info!r} err={err!r}"
    )

    rc, info, out, err = run_h3(udp_port, "/hello.txt", {
        "QUIC_METHOD": "GET", "QUIC_CONTENT_LENGTH": "5", "QUIC_BODY": "hello",
        "QUIC_AFTER_GET_PATH": "/hello.txt",
    })
    assert rc == 0 and info.get("status") == "400" and info.get("after-status") == "200", (
        f"H3 neg ctrl GET CL=5+5B failed: rc={rc} info={info!r} err={err!r}"
    )

    print("RT-168 H3 CL mismatch: ok (9 stream-isolation + 4 negative controls passed)")


def main():
    work_dir = tempfile.mkdtemp(prefix="magnus-rt168-")
    proc_h2c = None
    proc_tls = None
    lf_h2c = None
    lf_tls = None
    try:
        with open(os.path.join(work_dir, "hello.txt"), "w", encoding="utf-8") as f:
            f.write("rt168 fixture\n")
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost",
            "-keyout", os.path.join(work_dir, "server.key"),
            "-out", os.path.join(work_dir, "server.crt"),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        h2c_port = BASE_PORT
        tls_port = BASE_PORT + 1
        udp_port = BASE_PORT + 2
        has_h3 = os.path.exists(H3_CLIENT)

        h2c_conf = os.path.join(work_dir, "h2c.conf")
        h2c_log = os.path.join(work_dir, "h2c.log")
        with open(h2c_conf, "w", encoding="utf-8") as f:
            f.write(f"port = {h2c_port}\nroot = {work_dir}\naccess_log = on\n")

        tls_conf = os.path.join(work_dir, "tls.conf")
        tls_log = os.path.join(work_dir, "tls.log")
        with open(tls_conf, "w", encoding="utf-8") as f:
            f.write(
                f"port = {tls_port}\nroot = {work_dir}\n"
                f"tls_cert = {work_dir}/server.crt\ntls_key = {work_dir}/server.key\n"
                + (f"quic_listen = {udp_port}\n" if has_h3 else "")
                + "access_log = on\n"
            )

        lf_h2c = open(h2c_log, "wb")
        lf_tls = open(tls_log, "wb")
        proc_h2c = subprocess.Popen([MAGNUS_BIN, "--config", h2c_conf],
                                    stdout=subprocess.DEVNULL, stderr=lf_h2c)
        proc_tls = subprocess.Popen([MAGNUS_BIN, "--config", tls_conf],
                                    stdout=subprocess.DEVNULL, stderr=lf_tls)

        wait_tcp(h2c_port)
        wait_tcp(tls_port)
        if has_h3:
            for _ in range(60):
                rc, info, _, _ = run_h3(udp_port, "/healthz", deadline=2)
                if rc == 0 and info.get("status") == "200":
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("H3 listener never became ready")

        test_h2_priority(h2c_port, tls_port, h2c_log, tls_log)
        if has_h3:
            test_h3_cl_mismatch(udp_port)
        else:
            print("SKIP RT-168 H3 cases (HTTP/3 client not built)")
    finally:
        for p in (proc_h2c, proc_tls):
            if p is not None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=5)
        for lf in (lf_h2c, lf_tls):
            if lf is not None:
                lf.close()

        # Verify zero phantom access logs after clean shutdown
        if os.path.exists(os.path.join(work_dir, "h2c.log")):
            h2c_text = open(os.path.join(work_dir, "h2c.log"), encoding="utf-8", errors="replace").read()
            h2c_acc = [ln for ln in h2c_text.splitlines()
                       if ln.startswith("access ") and "target=/hello.txt" in ln]
            if len(h2c_acc) != 1 or "status=200" not in h2c_acc[0]:
                shutil.rmtree(work_dir, ignore_errors=True)
                raise AssertionError(f"RT-168 h2c access log mismatch (expect exactly 1x 200): {h2c_acc!r}")

        if os.path.exists(os.path.join(work_dir, "tls.log")):
            tls_text = open(os.path.join(work_dir, "tls.log"), encoding="utf-8", errors="replace").read()
            tls_acc = [ln for ln in tls_text.splitlines()
                       if ln.startswith("access ") and "target=/hello.txt" in ln]
            h3_400 = [ln for ln in tls_acc if "status=400" in ln]
            h3_405 = [ln for ln in tls_acc if "status=405" in ln]
            h3_200 = [ln for ln in tls_acc if "status=200" in ln]
            if os.path.exists(H3_CLIENT):
                # Expect 1x 400 (neg ctrl GET CL=5+5B), 0x 405,
                # 14x 200 (1 TLS h2 neg ctrl + 7 CL after + 2x2 sibling+after + 1 CL=0 + 1 CL=5+5B after)
                if len(h3_400) != 1 or len(h3_405) != 0 or len(h3_200) != 14:
                    shutil.rmtree(work_dir, ignore_errors=True)
                    raise AssertionError(
                        f"RT-168 tls/h3 access log mismatch (expect 1x400, 0x405, 14x200): "
                        f"400={len(h3_400)} 405={len(h3_405)} 200={len(h3_200)}"
                    )
                if "closing connection: h3 stream error (0x10e)" in tls_text:
                    shutil.rmtree(work_dir, ignore_errors=True)
                    raise AssertionError("RT-168 unexpected 0x10e CONNECTION_CLOSE in server log")
            else:
                if len(h3_200) != 1:
                    shutil.rmtree(work_dir, ignore_errors=True)
                    raise AssertionError(f"RT-168 tls access log mismatch: {tls_acc!r}")

        shutil.rmtree(work_dir, ignore_errors=True)

    print("test-rt168: ALL PASS")


if __name__ == "__main__":
    main()
