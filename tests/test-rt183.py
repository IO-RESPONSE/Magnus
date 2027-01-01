"""RT-183. Reject duplicate TLS paths before attempting PEM decoding."""
import subprocess
import tempfile
from pathlib import Path


def reject(args, diagnostic):
    result = subprocess.run(["build/magnus", *args], capture_output=True,
                            text=True, timeout=10, check=False)
    if result.returncode != 2 or diagnostic not in result.stderr:
        raise AssertionError((args, result.returncode, result.stderr))


with tempfile.TemporaryDirectory() as directory:
    config = Path(directory) / "magnus.conf"
    first = "port = 8080\ntls_cert = README.md\ntls_key = LICENSE\n"
    config.write_text(first + "tls_cert = LICENSE\ntls_key = README.md\n"
                      "tls_cert = Makefile\ntls_key = LICENSE\n")
    reject(["--config", str(config)], "duplicate 'tls_cert'")
    for key in ("tls_cert", "tls_key"):
        config.write_text(first + f"{key} = Makefile\n")
        reject(["--config", str(config)], f"duplicate '{key}'")
        option = "--" + key.replace("_", "-")
        reject(["--port", "8080", "--tls-cert", "README.md",
                "--tls-key", "LICENSE", option, "Makefile"], "duplicate " + option)

print("test-rt183: ok")
