#!/usr/bin/env python3
"""Shared benchmark backend: identical for both topologies.

Stdlib-only. Serves deterministic payloads so response bytes are the
same no matter which front-end proxies them:
  GET /healthz          -> 200 "ok"
  GET /payload/<bytes>  -> 200, exactly <bytes> of a fixed pattern
Cache-Control: no-store on everything; neither front-end may cache.
Runs in its own container with fixed, generous resources outside the
compared budget (see README fairness rules); bench_compare.py checks
its CPU during runs and invalidates results if it saturates.
"""

import argparse
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PATTERN = bytes(65 + i % 26 for i in range(4096))


def payload(size):
    reps, rem = divmod(size, len(PATTERN))
    return PATTERN * reps + PATTERN[:rem]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/healthz":
            body = b"ok\n"
        elif self.path.startswith("/payload/"):
            try:
                size = int(self.path.rsplit("/", 1)[1])
            except ValueError:
                size = -1
            if not 0 <= size <= 16 * 1024 * 1024:
                self.send_error(400)
                return
            body = payload(size)
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, default=9000)
    p.add_argument("--bind", default="0.0.0.0")
    args = p.parse_args()
    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    server.daemon_threads = True
    print(f"backend listening on {args.bind}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
