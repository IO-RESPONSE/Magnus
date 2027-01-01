"""RT-198: DNS aliases must retain separate samples on both HTTP gauges."""
import http.client
import socket
import subprocess
import time


def scrape():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    alias = "localhost4" if resolves_locally("localhost4") else "LOCALHOST"
    args = ["./build/magnus", "--listen-address", "127.0.0.1", "--port", str(port),
            "--upstream", "localhost:39030", "--upstream", alias + ":39030",
            "--upstream", "127.0.0.1:39031"]
    with subprocess.Popen(args, stdout=subprocess.DEVNULL) as server:
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("gateway exited during startup")
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("GET", "/metrics")
                    response = conn.getresponse()
                    if response.status != 200:
                        raise RuntimeError(response.status)
                    return response.read().decode().splitlines()
                except ConnectionRefusedError:
                    time.sleep(0.05)
                finally:
                    conn.close()
            raise TimeoutError("gateway startup")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                raise


def resolves_locally(name):
    try:
        return socket.gethostbyname(name) == "127.0.0.1"
    except socket.gaierror:
        return False


lines = scrape()
errors = []
for metric in ("magnus_upstream_healthy", "magnus_upstream_active_requests"):
    keys = [line.split()[0] for line in lines if line.startswith(metric + "{")]
    expected = {metric + '{endpoint="127.0.0.1:39031"}'}
    for index in range(2):
        expected.add(metric + '{endpoint="127.0.0.1:39030",endpoint_index="%d"}' % index)
    if len(keys) != len(set(keys)) or set(keys) != expected:
        errors.append(keys)
if errors:
    raise SystemExit(f"RT-198 unexpected series: {errors}")
print("RT-198 metrics aliases passed")
