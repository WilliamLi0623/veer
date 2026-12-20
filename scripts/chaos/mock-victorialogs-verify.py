#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""VictoriaLogs-compatible /insert/jsonline verifier (bounded buffer, checks query params & real switches)."""

import argparse
import json
import sys
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

RECEIVED = deque(maxlen=256)
BAD_QUERIES = 0


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        global BAD_QUERIES
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        has_stream = "_stream_fields" in qs
        has_time = qs.get("_time_field") == ["ts_unix_ms"]
        if not (has_stream and has_time):
            BAD_QUERIES += 1
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        recv_ms = int(time.time() * 1000)
        for line in body.splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            ts = obj.get("ts_unix_ms", recv_ms)
            old_s = obj.get("old_sid_stack", "")
            new_s = obj.get("new_sid_stack", "")
            obj["recv_unix_ms"] = recv_ms
            obj["ingest_latency_ms"] = recv_ms - ts
            obj["query_ok"] = has_stream and has_time
            obj["is_valid_switch"] = (
                obj.get("reason") != "initial"
                and bool(old_s)
                and bool(new_s)
                and old_s != new_s
            )
            RECEIVED.append(obj)
        self.send_response(204 if (has_stream and has_time) else 400)
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/debug/events"):
            payload = json.dumps({"bad_queries": BAD_QUERIES, "events": list(RECEIVED)}, indent=2).encode("utf-8")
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
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
