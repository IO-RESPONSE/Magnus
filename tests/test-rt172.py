"""RT-172 (BB-66-03): short-lived certificate expiring notice & query-time /metrics freshness.

Verifies:
  A. Short-lived certificates (<= 30 days) warn in magnusctl check and
     the running worker when entering the final 20% of their lifetime
     (e.g. 2~10s before expiry on 1-day or 60s certs), with identical
     wording across check/worker and tls_cert/upstream_tls_ca_file,
     while long-lived (> 30d) certs keep the 30-day wording and
     negative controls (fresh 1d, 60s@30s, 6d@2d, 20d@5d, 365d) stay
     completely silent.
  B. Runtime /metrics refreshes expired, expiring, and seconds_remaining
     at query time -- well before the 15-second periodic scan interval --
     without inflating checks_total or warnings_suppressed_total, and
     synchronizes transition warnings on stderr while keeping HTTPS 200
     serving alive.
  C. Explicit upstream_tls_ca_file short-lived CA anchors exhibit the
     exact same query-time /metrics freshness and expiring -> expired
     transition before the 15-second periodic scan interval.
  D. Negative control on a live worker: a short-lived certificate outside
     its final 20% (60s lifetime, 45s left) stays silent while its
     /metrics seconds_remaining counts down in real time.
"""
import datetime
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest


MAGNUS_BIN = os.path.abspath("build/magnus")
MAGNUSCTL_BIN = os.path.abspath("build/magnusctl")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def utc_stamp(offset_seconds):
    when = (datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(seconds=offset_seconds))
    return when.strftime("%Y%m%d%H%M%SZ")


def run_openssl(*args):
    result = subprocess.run(
        ["openssl", *args], capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0:
        raise RuntimeError(f"openssl {args[0]} failed: {result.stderr[-400:]}")
    return result


def make_self_signed(work, name, cn, before_s, after_s, ca=False):
    key = os.path.join(work, f"{name}.key")
    crt = os.path.join(work, f"{name}.crt")
    args = [
        "req", "-x509", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:prime256v1", "-nodes", "-subj", f"/CN={cn}",
        "-keyout", key, "-out", crt,
        "-not_before", utc_stamp(before_s),
        "-not_after", utc_stamp(after_s),
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ]
    if ca:
        args += [
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ]
    run_openssl(*args)
    return key, crt


def make_leaf(work, name, cn, ca_key, ca_crt, before_s, after_s):
    key = os.path.join(work, f"{name}.key")
    csr = os.path.join(work, f"{name}.csr")
    crt = os.path.join(work, f"{name}.crt")
    ext = os.path.join(work, f"{name}.ext")
    with open(ext, "w", encoding="utf-8") as handle:
        handle.write(
            "basicConstraints=critical,CA:FALSE\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        )
    run_openssl(
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-subj", f"/CN={cn}", "-keyout", key, "-out", csr
    )
    run_openssl(
        "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key,
        "-CAcreateserial", "-out", crt,
        "-not_before", utc_stamp(before_s),
        "-not_after", utc_stamp(after_s),
        "-extfile", ext
    )
    return key, crt


def scrape_metrics(port, tls=True):
    scheme = "https" if tls else "http"
    result = subprocess.run(
        ["curl", "-k", "--silent", "--max-time", "5",
         f"{scheme}://127.0.0.1:{port}/metrics"],
        capture_output=True, text=True, timeout=15
    )
    values = {}
    for line in result.stdout.splitlines():
        if not line or line.startswith("#"):
            continue
        name, _, val = line.partition(" ")
        values[name] = val
    return values


def http_status(port, path, tls=True):
    scheme = "https" if tls else "http"
    result = subprocess.run(
        ["curl", "-k", "--silent", "--max-time", "5",
         "-o", "/dev/null", "-w", "%{http_code}",
         f"{scheme}://127.0.0.1:{port}{path}"],
        capture_output=True, text=True, timeout=15
    )
    return result.stdout.strip()


def wait_for_first_scan(proc, port, tls=True, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f"magnus exited early rc={proc.returncode}")
        metrics = scrape_metrics(port, tls=tls)
        if int(metrics.get("magnus_tls_cert_checks_total", "0")) >= 1:
            return metrics
        time.sleep(0.1)
    raise AssertionError("timed out waiting for first validity scan")


def stop_proc(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


class TLSBackend:
    def __init__(self, cert, key):
        self.port = free_port()
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.stop_flag = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_flag:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with self.ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(2.0)
                    tls.recv(4096)
                    tls.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n"
                        b"Connection: close\r\n\r\nUP\n"
                    )
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass

    def close(self):
        self.stop_flag = True
        self.sock.close()
        self.thread.join(timeout=3)


class TestRT172(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="magnus-rt172-", dir="/tmp")
        self.root = os.path.join(self.work, "root")
        os.makedirs(self.root)
        with open(os.path.join(self.root, "ok.txt"), "w", encoding="utf-8") as f:
            f.write("rt172\n")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def write_conf(self, name, port, body):
        path = os.path.join(self.work, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(
                f"port = {port}\n"
                f"root = {self.root}\n"
                f"access_log = off\n"
                f"health_check_interval_seconds = 3600\n"
                + body
            )
        return path

    def run_check(self, conf_path):
        result = subprocess.run(
            [MAGNUSCTL_BIN, "check", conf_path],
            capture_output=True, text=True, timeout=15
        )
        return result.returncode, result.stdout, result.stderr

    def test_a_short_lived_check_positive_and_negative_controls(self):
        # Positive controls: short-lived certs in final 20% must warn.
        k_1d, c_1d = make_self_signed(self.work, "s1d", "rt172-1d-5s", -86395, 5)
        k_60s, c_60s = make_self_signed(self.work, "s60", "rt172-60s-8s", -52, 8)
        k_90d, c_90d = make_self_signed(
            self.work, "l90", "rt172-90d-12d", -78 * 86400, 12 * 86400
        )

        for label, key, crt in (("1d@5s", k_1d, c_1d), ("60s@8s", k_60s, c_60s)):
            conf = self.write_conf(
                f"pos_{label}.conf", free_port(),
                f"tls_cert = {crt}\ntls_key = {key}\n"
            )
            rc, out, err = self.run_check(conf)
            self.assertEqual(rc, 0, (label, out, err))
            self.assertTrue(out.strip().startswith("OK:"), (label, out))
            self.assertNotIn("warning", out)
            self.assertIn("tls_cert:", err)
            self.assertIn("expires in", err)
            self.assertIn(
                "final 20% notice window for short-lived certificates", err
            )
            self.assertNotIn("not a refusal", err)

        # Long-lived (> 30d) keeps existing 30-day wording.
        conf_90 = self.write_conf(
            "pos_90d.conf", free_port(),
            f"tls_cert = {c_90d}\ntls_key = {k_90d}\n"
        )
        rc, out, err = self.run_check(conf_90)
        self.assertEqual(rc, 0)
        self.assertIn("30-day notice window", err)
        self.assertNotIn("short-lived", err)

        # Negative controls: newly issued / outside final 20% stay silent.
        neg_fixtures = [
            ("fresh1d", 0, 86400),
            ("60s_at_30s", -30, 30),
            ("6d_at_2d", -4 * 86400, 2 * 86400),
            ("20d_at_5d", -15 * 86400, 5 * 86400),
            ("healthy365d", -86400, 364 * 86400),
        ]
        for name, before_s, after_s in neg_fixtures:
            key, crt = make_self_signed(
                self.work, f"neg_{name}", f"rt172-{name}", before_s, after_s
            )
            conf = self.write_conf(
                f"neg_{name}.conf", free_port(),
                f"tls_cert = {crt}\ntls_key = {key}\n"
            )
            rc, out, err = self.run_check(conf)
            self.assertEqual(rc, 0, (name, out, err))
            self.assertTrue(out.strip().startswith("OK:"), (name, out))
            self.assertEqual(err.strip(), "", (name, err))

        # Short-lived CA bundle parity in magnusctl check.
        ca_k, ca_c = make_self_signed(
            self.work, "ca60s", "rt172-ca-60s", -54, 6, ca=True
        )
        _ = ca_k
        conf_ca = self.write_conf(
            "pos_ca.conf", free_port(),
            f"upstream = https://127.0.0.1:443\n"
            f"upstream_tls_verify = on\n"
            f"upstream_tls_ca_file = {ca_c}\n"
            f"route = path_prefix=/api; action=proxy\n"
        )
        rc, out, err = self.run_check(conf_ca)
        self.assertEqual(rc, 0, (out, err))
        self.assertIn("upstream_tls_ca_file:", err)
        self.assertIn(
            "final 20% notice window for short-lived certificates", err
        )

    def test_b_runtime_metrics_freshness_before_periodic_scan(self):
        port = free_port()
        key, crt = make_self_signed(self.work, "live4s", "rt172-live4s", -56, 4)
        conf = self.write_conf(
            "live4s.conf", port, f"tls_cert = {crt}\ntls_key = {key}\n"
        )
        err_path = os.path.join(self.work, "live4s.stderr")
        with open(err_path, "wb") as ef:
            proc = subprocess.Popen(
                [MAGNUS_BIN, "--config", conf],
                stdout=subprocess.DEVNULL, stderr=ef, start_new_session=True
            )
        try:
            t_start = time.monotonic()
            m0 = wait_for_first_scan(proc, port, tls=True)
            self.assertEqual(m0["magnus_tls_cert_examined"], "1")
            self.assertEqual(m0["magnus_tls_cert_expired"], "0")
            self.assertEqual(m0["magnus_tls_cert_expiring"], "1")
            self.assertEqual(m0["magnus_tls_cert_warnings_total"], "1")
            rem0 = int(m0["magnus_tls_cert_seconds_remaining"])
            self.assertGreater(rem0, 0)
            not_after = int(m0["magnus_tls_cert_not_after_seconds"])
            self.assertEqual(http_status(port, "/ok.txt", tls=True), "200")

            # Wait 2.1s (still well under the 15s scan cadence): remaining
            # must strictly decrease at scrape time.
            time.sleep(2.1)
            m_mid = scrape_metrics(port, tls=True)
            self.assertLess(
                int(m_mid["magnus_tls_cert_seconds_remaining"]), rem0
            )
            self.assertEqual(
                int(m_mid["magnus_tls_cert_not_after_seconds"]), not_after
            )

            # Wait until past notAfter (still well under the 15s scan cadence!).
            deadline = time.monotonic() + 8.0
            m_exp = None
            while time.monotonic() < deadline:
                m_now = scrape_metrics(port, tls=True)
                if m_now.get("magnus_tls_cert_expired") == "1":
                    m_exp = m_now
                    break
                time.sleep(0.25)
            elapsed = time.monotonic() - t_start
            self.assertIsNotNone(m_exp, "expired did not flip past notAfter")
            self.assertLess(
                elapsed, 13.0,
                f"took {elapsed:.1f}s -- waited for periodic scan instead of "
                f"refreshing at query time"
            )
            self.assertEqual(m_exp["magnus_tls_cert_checks_total"], "1")
            self.assertEqual(m_exp["magnus_tls_cert_expired"], "1")
            self.assertEqual(m_exp["magnus_tls_cert_expiring"], "0")
            self.assertLess(int(m_exp["magnus_tls_cert_seconds_remaining"]), 0)
            self.assertEqual(
                int(m_exp["magnus_tls_cert_not_after_seconds"]), not_after
            )
            self.assertEqual(m_exp["magnus_tls_cert_warnings_total"], "2")
            self.assertEqual(
                m_exp["magnus_tls_cert_warnings_suppressed_total"], "0"
            )
            # Worker keeps serving HTTPS 200 after expiry.
            self.assertEqual(http_status(port, "/ok.txt", tls=True), "200")

            # Another scrape 2.1s later (still < 15s): countdown continues
            # moving downward without emitting duplicate warnings or inflating
            # checks_total / warnings_suppressed_total.
            rem_exp = int(m_exp["magnus_tls_cert_seconds_remaining"])
            time.sleep(2.1)
            m_later = scrape_metrics(port, tls=True)
            self.assertLess(
                int(m_later["magnus_tls_cert_seconds_remaining"]), rem_exp
            )
            self.assertEqual(m_later["magnus_tls_cert_warnings_total"], "2")
            self.assertEqual(
                m_later["magnus_tls_cert_warnings_suppressed_total"], "0"
            )
            self.assertEqual(m_later["magnus_tls_cert_checks_total"], "1")
        finally:
            stop_proc(proc)

        with open(err_path, encoding="utf-8", errors="replace") as handle:
            err_text = handle.read()
        self.assertIn(
            "final 20% notice window for short-lived certificates", err_text
        )
        self.assertIn("EXPIRED", err_text)
        self.assertIn("SERVING", err_text)

    def test_c_runtime_ca_anchor_freshness_before_periodic_scan(self):
        ca_k, ca_c = make_self_signed(
            self.work, "camid", "rt172-ca-4s", -56, 4, ca=True
        )
        up_k, up_c = make_leaf(
            self.work, "upmid", "localhost", ca_k, ca_c, -86400, 30 * 86400
        )
        backend = TLSBackend(up_c, up_k)
        port = free_port()
        conf = self.write_conf(
            "ca4s.conf", port,
            f"upstream = https://127.0.0.1:{backend.port}\n"
            f"upstream_tls_verify = on\n"
            f"upstream_tls_ca_file = {ca_c}\n"
            f"route = path_prefix=/api; action=proxy\n"
        )
        err_path = os.path.join(self.work, "ca4s.stderr")
        with open(err_path, "wb") as ef:
            proc = subprocess.Popen(
                [MAGNUS_BIN, "--config", conf],
                stdout=subprocess.DEVNULL, stderr=ef, start_new_session=True
            )
        try:
            t_start = time.monotonic()
            m0 = wait_for_first_scan(proc, port, tls=False)
            self.assertEqual(m0["magnus_tls_ca_anchors"], "1")
            self.assertEqual(m0["magnus_tls_ca_anchors_usable"], "1")
            self.assertEqual(m0["magnus_tls_ca_anchors_expiring"], "1")
            self.assertEqual(m0["magnus_tls_ca_anchors_expired"], "0")
            self.assertGreater(int(m0["magnus_tls_ca_seconds_remaining"]), 0)
            self.assertEqual(m0["magnus_tls_ca_warnings_total"], "1")

            deadline = time.monotonic() + 8.0
            m_exp = None
            while time.monotonic() < deadline:
                m_now = scrape_metrics(port, tls=False)
                if m_now.get("magnus_tls_ca_anchors_expired") == "1":
                    m_exp = m_now
                    break
                time.sleep(0.25)
            elapsed = time.monotonic() - t_start
            self.assertIsNotNone(m_exp, "CA anchor did not flip expired")
            self.assertLess(elapsed, 13.0)
            self.assertEqual(m_exp["magnus_tls_cert_checks_total"], "1")
            self.assertEqual(m_exp["magnus_tls_ca_anchors_usable"], "0")
            self.assertEqual(m_exp["magnus_tls_ca_anchors_expiring"], "0")
            self.assertLess(int(m_exp["magnus_tls_ca_seconds_remaining"]), 0)
            self.assertEqual(m_exp["magnus_tls_ca_warnings_total"], "2")
        finally:
            stop_proc(proc)
            backend.close()

        with open(err_path, encoding="utf-8", errors="replace") as handle:
            err_text = handle.read()
        self.assertIn(
            "final 20% notice window for short-lived certificates", err_text
        )
        self.assertIn("EXPIRED", err_text)

    def test_d_live_short_lived_negative_control_silent_while_counting_down(self):
        port = free_port()
        key, crt = make_self_signed(self.work, "quiet45s", "rt172-quiet", -15, 45)
        conf = self.write_conf(
            "quiet45s.conf", port, f"tls_cert = {crt}\ntls_key = {key}\n"
        )
        err_path = os.path.join(self.work, "quiet45s.stderr")
        with open(err_path, "wb") as ef:
            proc = subprocess.Popen(
                [MAGNUS_BIN, "--config", conf],
                stdout=subprocess.DEVNULL, stderr=ef, start_new_session=True
            )
        try:
            m0 = wait_for_first_scan(proc, port, tls=True)
            self.assertEqual(m0["magnus_tls_cert_expired"], "0")
            self.assertEqual(m0["magnus_tls_cert_expiring"], "0")
            self.assertEqual(m0["magnus_tls_cert_warnings_total"], "0")
            rem0 = int(m0["magnus_tls_cert_seconds_remaining"])
            self.assertGreater(rem0, 20)

            time.sleep(2.2)
            m1 = scrape_metrics(port, tls=True)
            self.assertLess(int(m1["magnus_tls_cert_seconds_remaining"]), rem0)
            self.assertEqual(m1["magnus_tls_cert_expired"], "0")
            self.assertEqual(m1["magnus_tls_cert_expiring"], "0")
            self.assertEqual(m1["magnus_tls_cert_warnings_total"], "0")
            self.assertEqual(m1["magnus_tls_cert_checks_total"], "1")
        finally:
            stop_proc(proc)

        with open(err_path, encoding="utf-8", errors="replace") as handle:
            err_text = handle.read()
        self.assertNotIn("tls_cert:", err_text)


if __name__ == "__main__":
    unittest.main()
