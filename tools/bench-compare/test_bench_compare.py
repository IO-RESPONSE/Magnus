#!/usr/bin/env python3
"""Unit tests + loopback self-test for the bench-compare harness.

Run: python3 -m unittest test_bench_compare -v   (from this directory)
The loopback test exercises backend.py + loadgen.py over plain HTTP
with two endpoints and one killed mid-run, validating health-aware
retry without Docker.
"""

import argparse
import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import bench_compare as bc

HERE = Path(__file__).resolve().parent


def make_spec(**overrides):
    args = argparse.Namespace(
        nginx_image="nginx:1.27-alpine", magnus_image="magnus-bench:local",
        backend_image="python:3.13-slim", payload=1024, concurrency=64,
        warmup=10, duration=30, repeats=3, loadgen_workers=4,
        idle_conns=500)
    for key, value in overrides.items():
        setattr(args, key, value)
    return bc.Spec(args)


class FairnessTest(unittest.TestCase):
    def test_equal_totals(self):
        fairness = make_spec().validate()
        self.assertTrue(fairness["equal_totals"])
        self.assertEqual(fairness["nginx"]["cpus"], 2.0)
        self.assertEqual(fairness["magnus"]["mem_mib"], 4096)

    def test_unfair_spec_rejected(self):
        spec = make_spec()
        spec.topologies["magnus"] = (2, 1.0, 1024, 256, 65536)
        with self.assertRaises(AssertionError):
            spec.validate()

    def test_docker_plan_resource_limits(self):
        spec = make_spec()
        with tempfile.TemporaryDirectory() as tmp:
            plan = bc.full_plan(spec, Path(tmp))
        nginx = " ".join(plan["nginx"])
        magnus = " ".join(plan["magnus-1"])
        self.assertIn("--cpus 2.0", nginx)
        self.assertIn("--memory 4096m", nginx)
        self.assertIn("--cpus 1.0", magnus)
        self.assertIn("--memory 2048m", magnus)
        self.assertIn("--workers 1", magnus)
        self.assertIn("--memory-swap 2048m", magnus)

    def test_configs_share_backend_and_tls(self):
        nginx, magnus = bc.nginx_conf(), bc.magnus_conf()
        self.assertIn(f"{bc.IPS['backend']}:{bc.BACKEND_PORT}", nginx)
        self.assertIn(f"{bc.IPS['backend']}:{bc.BACKEND_PORT}", magnus)
        self.assertIn("worker_processes 2", nginx)
        self.assertIn("access_log off", nginx)
        self.assertIn("access_log = off", magnus)
        self.assertIn("tls/cert.pem", nginx)
        self.assertIn("tls/cert.pem", magnus)


class HelpersTest(unittest.TestCase):
    def test_percentile(self):
        values = list(range(1, 101))
        self.assertEqual(bc.percentile(values, 50), 50)
        self.assertEqual(bc.percentile(values, 99), 99)
        self.assertIsNone(bc.percentile([], 99))

    def test_parse_mem(self):
        self.assertEqual(bc.parse_mem("512KiB"), 512 * 1024)
        self.assertAlmostEqual(bc.parse_mem("1.5GiB"), 1.5 * 1024**3)
        with self.assertRaises(ValueError):
            bc.parse_mem("lots")

    def test_window_counts(self):
        load = {"buckets": {"0": [10, 0, 0], "5": [4, 2, 3],
                            "9": [10, 0, 0]}}
        window = bc.window_counts(load, 5, 9)
        self.assertEqual(window["ok"], 4)
        self.assertEqual(window["final_errors"], 2)
        self.assertEqual(window["attempt_errors"], 3)

    def test_gen_files_and_cert_rotation_files(self):
        spec = make_spec()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            manifest = bc.gen_files(spec, out)
            self.assertIn("cert_a_sha256", manifest)
            self.assertNotEqual(manifest["cert_a_sha256"],
                                manifest["cert_b_sha256"])
            gen = out / "generated"
            for name in ("nginx", "magnus-1", "magnus-2"):
                cert = gen / name / "tls" / "cert.pem"
                self.assertEqual(bc.cert_fingerprint(cert),
                                 manifest["cert_a_sha256"])
            bc.install_cert(gen, "b")
            self.assertEqual(
                bc.cert_fingerprint(gen / "magnus-1/tls/cert.pem"),
                manifest["cert_b_sha256"])

    def test_mock_report_is_watermarked(self):
        results = bc.mock_results(make_spec())
        self.assertTrue(results["mock"])
        report = bc.render_report(results)
        self.assertIn("MOCK DATA", report)
        self.assertIn("Throughput", report)
        self.assertIn("Fault isolation", report)
        self.assertIn("Certificate rotation", report)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LoopbackSelfTest(unittest.TestCase):
    """backend.py + loadgen.py, two endpoints, one dies mid-run."""

    def test_load_and_retry(self):
        ports = [free_port(), free_port()]
        backends = [
            subprocess.Popen(
                [sys.executable, str(HERE / "backend.py"),
                 "--bind", "127.0.0.1", "--port", str(port)],
                stdout=subprocess.DEVNULL)
            for port in ports]
        try:
            time.sleep(0.5)
            loadgen = subprocess.Popen(
                [sys.executable, str(HERE / "loadgen.py"), "--plain",
                 "--endpoint", f"127.0.0.1:{ports[0]}",
                 "--endpoint", f"127.0.0.1:{ports[1]}",
                 "--path", "/payload/1024", "--concurrency", "16",
                 "--duration", "4"],
                stdout=subprocess.PIPE, text=True)
            time.sleep(2)
            backends[1].terminate()  # one endpoint dies mid-run
            out, _ = loadgen.communicate(timeout=30)
            row = json.loads(out.strip().splitlines()[-1])
            self.assertGreater(row["ok"], 100)
            # Retries must absorb the dead endpoint: attempt errors
            # happen, final errors stay (near) zero.
            self.assertGreater(row["attempt_errors"], 0)
            self.assertLessEqual(row["final_errors"],
                                 max(2, row["ok"] // 100))
            self.assertEqual(row["statuses"].get("200"), row["ok"])
        finally:
            for proc in backends:
                proc.terminate()
                proc.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
