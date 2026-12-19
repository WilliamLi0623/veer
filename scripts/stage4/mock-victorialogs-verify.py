#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Lightweight VictoriaLogs-compatible /insert/jsonline receiver for Stage 4 verification."""

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

RECEIVED = []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        recv_ms = int(time.time() * 1000)
        for line in body.splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            ts = obj.get("ts_unix_ms", recv_ms)
            obj["recv_unix_ms"] = recv_ms
            obj["ingest_latency_ms"] = recv_ms - ts
            obj["has_old_new_sid_stack"] = ("old_sid_stack" in obj and "new_sid_stack" in obj)
            RECEIVED.append(obj)
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/debug/events"):
            payload = json.dumps(RECEIVED, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok\n")

    def log_message(self, format, *args):
        return


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="127.0.0.1:9428")
    args = ap.parse_args()
    host, port = args.bind.rsplit(":", 1)
    srv = HTTPServer((host, int(port)), Handler)
    print(f"mock-victorialogs listening on {args.bind}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
