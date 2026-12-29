"""Exercise the real H3 proxy reader while probing the shared TLS listener."""
import gzip
import http.client
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import time

client, udp, tcp, root = sys.argv[1:]
path = pathlib.Path(root) / "budget.html"
body = os.urandom(5 * 1024 * 1024)
path.write_bytes(body)
# Certificate verification is ON by default: MAGNUS_TEST_CA_FILE
# trusts the fixture certificate, and only the explicit
# MAGNUS_TEST_INSECURE=1 opt-out skips verification.
if os.environ.get("MAGNUS_TEST_INSECURE") == "1":
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls_context.check_hostname = False
    tls_context.verify_mode = ssl.CERT_NONE
else:
    tls_context = ssl.create_default_context(
        cafile=os.environ.get("MAGNUS_TEST_CA_FILE") or None)
probe = http.client.HTTPSConnection("127.0.0.1", int(tcp), timeout=1,
                                    context=tls_context)
samples = []
try:
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen([client, "127.0.0.1", udp, "/proxy/budget.html", "gzip"], shell=False,
                              stdout=output, env=dict(os.environ, QUIC_DEADLINE_SECONDS="20",
                                                      QUIC_REPORT_FIRST_DATA="1")) as child:
            start = time.monotonic()
            while child.poll() is None:
                t = time.monotonic()
                receiving = os.fstat(output.fileno()).st_size > 0
                probe.request("GET", "/healthz")
                response = probe.getresponse()
                response.read()
                assert response.status == 200
                if receiving:
                    samples.append(time.monotonic() - t)
                time.sleep(.002)
            elapsed = time.monotonic() - start
            assert child.returncode == 0
        output.seek(0)
        assert output.readline() == b"first-data\n"
        headers = [output.readline().strip() for _ in range(5)]
        assert b"status: 200" in headers and b"content-encoding: gzip" in headers
        assert gzip.decompress(output.read()) == body
    samples.sort()
    assert len(samples) >= 2 and max(samples) < .5, samples
    print(f"H3 budget 5 MiB {5/elapsed:.2f} MiB/s, {len(samples)} probes "
          f"p50/p99/max ms {1000*samples[len(samples)//2]:.2f}/"
          f"{1000*samples[len(samples)*99//100]:.2f}/{1000*max(samples):.2f}")
finally:
    probe.close()
    path.unlink()
