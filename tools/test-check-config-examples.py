#!/usr/bin/env python3
"""Tests for tools/check-config-examples.py. Run directly:

    python3 tools/test-check-config-examples.py

No Magnus build needed (that is the point of the tool). The last test
class runs the checker against this repository's real shipped examples,
so a rotting commented-out directive fails here even though
`magnusctl check` would never see it.
"""

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "check_config_examples", ROOT / "tools" / "check-config-examples.py")
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

KEYS = checker.known_keys(ROOT / "src" / "magnus_config.c")
VALID = "port = 8080\nroot = /var/www\naccess_log = on\n"


def errors(text, http3="any"):
    findings, _ = checker.check_text("test.conf", text, KEYS, http3=http3)
    return [str(f) for f in findings if f.severity == "error"]


class KnownKeysTest(unittest.TestCase):
    def test_extracted_from_parser_source(self):
        # Spot-check across the file, including the HTTP3-only pair that
        # is rejected under MAGNUS_NO_HTTP3 but still a real key.
        for key in ("port", "root", "route", "trusted_proxies",
                    "quic_listen", "quic_max_connections", "admin_socket"):
            self.assertIn(key, KEYS)
        self.assertGreaterEqual(len(KEYS), 40)

    def test_value_maps_only_name_real_keys(self):
        named = (set(checker.UINT_RANGES) | checker.ON_OFF
                 | set(checker.ENUMS) | checker.POSITIVE_DOUBLE
                 | checker.ABSOLUTE_PATH | checker.REPEATABLE)
        self.assertEqual(named - KEYS, set())


class SyntaxTest(unittest.TestCase):
    def test_valid_minimal(self):
        self.assertEqual(errors(VALID), [])

    def test_missing_equals(self):
        self.assertTrue(any("expected 'key = value'" in e
                            for e in errors("port 8080\n")))

    def test_empty_key_and_value(self):
        self.assertTrue(any("empty key" in e
                            for e in errors("= 8080\nport = 8080\n")))
        self.assertTrue(any("empty value" in e
                            for e in errors("port =\n")))

    def test_nul_and_long_line(self):
        self.assertTrue(any("NUL" in e for e in errors(VALID + "\x00\n")))
        long_line = "port = 8080\n# " + "x" * 2000 + "\n"
        self.assertTrue(any("byte limit" in e for e in errors(long_line)))

    def test_inline_comment_flagged(self):
        # The C parser does not strip inline comments; '8080 # http'
        # would fail its integer parse.
        found = errors("port = 8080 # http\n")
        self.assertTrue(any("inline comments" in e for e in found))


class KeyTest(unittest.TestCase):
    def test_unknown_active_key(self):
        found = errors(VALID + "prot = 8081\n")
        self.assertTrue(any("unknown key 'prot'" in e for e in found))

    def test_unknown_commented_key(self):
        # The whole point: magnusctl check cannot see this line.
        found = errors(VALID + "#prot = 8081\n")
        self.assertTrue(any("commented-out example uses unknown key 'prot'"
                            in e for e in found))

    def test_prose_comment_is_not_a_directive(self):
        text = VALID + "# Both keys are required together\n# port is 8080\n"
        self.assertEqual(errors(text), [])

    def test_commented_bad_value(self):
        found = errors(VALID + "#port = notaport\n")
        self.assertTrue(any("commented-out example" in e for e in found))

    def test_duplicate_scalar_rejected_repeatable_allowed(self):
        self.assertTrue(any("duplicate 'port'" in e
                            for e in errors(VALID + "port = 8081\n")))
        text = VALID + "upstream = 127.0.0.1:9000\nupstream = 127.0.0.1:9001\n"
        self.assertEqual(errors(text), [])


class RequiredAndPairingTest(unittest.TestCase):
    def test_port_required(self):
        self.assertTrue(any("'port' is required" in e
                            for e in errors("root = /var/www\n")))

    def test_tls_pair(self):
        found = errors(VALID + "tls_cert = /etc/pki/tls/certs/magnus.crt\n")
        self.assertTrue(any("must be given together" in e for e in found))

    def test_rate_limit_burst_needs_rps(self):
        found = errors(VALID + "rate_limit_burst = 400\n")
        self.assertTrue(any("requires 'rate_limit_rps'" in e for e in found))

    def test_fastcgi_upstream_needs_root(self):
        found = errors(VALID + "fastcgi_upstream = 127.0.0.1:9000\n")
        self.assertTrue(any("requires 'fastcgi_root'" in e for e in found))

    def test_stream_and_udp_pairs(self):
        self.assertTrue(any("stream_upstream" in e
                            for e in errors(VALID + "stream_listen = 8443\n")))
        self.assertTrue(any("udp_listen" in e
                            for e in errors(VALID + "udp_upstream = 127.0.0.1:53\n")))

    def test_stream_listen_must_differ_from_port(self):
        text = VALID + "stream_listen = 8080\nstream_upstream = 127.0.0.1:9000\n"
        self.assertTrue(any("must differ from 'port'" in e
                            for e in errors(text)))

    def test_quic_needs_tls_and_http3_build(self):
        text = VALID + "quic_listen = 443\n"
        self.assertTrue(any("needs 'tls_cert'/'tls_key'" in e
                            for e in errors(text)))
        with_tls = (VALID + "tls_cert = /etc/pki/tls/certs/magnus.crt\n"
                    "tls_key = /etc/pki/tls/private/magnus.key\n"
                    "quic_listen = 443\n")
        self.assertEqual(errors(with_tls), [])
        self.assertTrue(any("HTTP3=off" in e
                            for e in errors(with_tls, http3="off")))


class ValueTest(unittest.TestCase):
    def test_port_range(self):
        for bad in ("0", "65536", "-1", "80x"):
            self.assertTrue(errors(f"port = {bad}\n"), bad)

    def test_on_off_and_enums(self):
        self.assertTrue(errors(VALID + "access_log = yes\n"))
        self.assertTrue(errors(VALID + "lb_policy = random\n"))
        self.assertEqual(errors(VALID + "lb_policy = least_conn\n"), [])
        self.assertTrue(errors(VALID + "stream_proxy_protocol = v3\n"))

    def test_rate_limit_positive(self):
        self.assertTrue(errors(VALID + "rate_limit_rps = 0\n"))
        self.assertTrue(errors(VALID + "rate_limit_rps = fast\n"))
        self.assertEqual(errors(VALID + "rate_limit_rps = 12.5\n"), [])

    def test_absolute_paths(self):
        self.assertTrue(errors("port = 8080\nroot = relative/www\n"))
        # Existence is deliberately not checked: example paths need not
        # exist on the machine running this tool.
        self.assertEqual(errors("port = 8080\nroot = /no/such/dir\n"), [])


class DiscoveryTest(unittest.TestCase):
    def test_dockerfile_baked_config_extracted(self):
        baked = checker.dockerfile_config(ROOT)
        self.assertIsNotNone(baked)
        where, text = baked
        self.assertIn("Dockerfile", where)
        self.assertEqual(errors(text), [])

    def test_discovery_excludes_systemd_formats(self):
        # sysusers.d/tmpfiles.d/systemd *.conf are not Magnus config and
        # must never be fed to this checker.
        wheres = [where for where, _ in checker.discover(ROOT)]
        self.assertIn("packaging/magnus.conf", wheres)
        for where in wheres:
            self.assertNotIn("sysusers.d", where)
            self.assertNotIn("tmpfiles.d", where)
            self.assertNotIn("systemd", where)


class ShippedExamplesTest(unittest.TestCase):
    def test_repository_examples_are_clean(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "check-config-examples.py")],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("packaging/magnus.conf: ok", result.stdout)
        self.assertIn("errors: 0", result.stdout)

    def test_cli_rejects_mutated_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "magnus.conf"
            shipped = (ROOT / "packaging" / "magnus.conf").read_text()
            bad.write_text(shipped + "\n#renamed_key = 1\n")
            result = subprocess.run(
                [sys.executable,
                 str(ROOT / "tools" / "check-config-examples.py"),
                 str(bad)],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("unknown key 'renamed_key'", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
