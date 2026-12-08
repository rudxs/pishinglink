"""
Phishing URL Detection System - web server.

Pure Python standard library (no pip installs needed).

    python3 app.py            -> http://127.0.0.1:8000
    python3 app.py 9000       -> custom port

Endpoints
    GET  /                         web interface
    GET  /api/analyze?url=<url>    analyse one URL (JSON)
    POST /api/analyze  {"url": ..} analyse one URL (JSON)
    POST /api/batch    {"urls": [..]} analyse many URLs (JSON)
    GET  /api/samples              labelled sample URLs used for evaluation
"""

import csv
import json
import os
import sys
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs

from detector import analyze, InvalidURLError

BASE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(BASE, "static")
SAMPLES = os.path.join(BASE, "data", "sample_urls.csv")
MAX_BATCH = 100


def load_samples():
    with open(SAMPLES, newline="", encoding="utf-8") as fh:
        return [{"url": r["url"], "label": r["label"]} for r in csv.DictReader(fh)]


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=STATIC, **kwargs)

    # ---- helpers -------------------------------------------------------
    def _json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 1_000_000:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def _analyze_one(self, url):
        try:
            self._json(200, analyze(url))
        except InvalidURLError as err:
            self._json(400, {"error": str(err)})

    # ---- routes --------------------------------------------------------
    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/api/analyze":
            url = parse_qs(parts.query).get("url", [""])[0]
            return self._analyze_one(url)
        if parts.path == "/api/samples":
            return self._json(200, {"samples": load_samples()})
        return super().do_GET()

    def do_POST(self):
        path = urlsplit(self.path).path
        data = self._read_json()
        if path == "/api/analyze":
            return self._analyze_one(data.get("url", ""))
        if path == "/api/batch":
            urls = [u for u in (data.get("urls") or []) if isinstance(u, str) and u.strip()]
            results = []
            for u in urls[:MAX_BATCH]:
                try:
                    r = analyze(u)
                    results.append({"url": u, "verdict": r["verdict"], "risk_level": r["risk_level"],
                                    "score": r["score"], "flagged_count": r["flagged_count"],
                                    "top_reason": (r["top_reasons"] or ["-"])[0]})
                except InvalidURLError as err:
                    results.append({"url": u, "error": str(err)})
            return self._json(200, {"results": results})
        self._json(404, {"error": "Not found"})

    def log_message(self, fmt, *args):
        sys.stderr.write("[server] " + (fmt % args) + "\n")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("Phishing URL Detection System running at http://127.0.0.1:{}".format(port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
