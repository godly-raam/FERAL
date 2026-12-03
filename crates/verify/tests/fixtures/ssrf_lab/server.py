"""Deliberately vulnerable lab target for the callback/SSRF verifier.

`/fetch` retrieves whatever URL the caller supplies, server-side, exactly like a
naive "import image from link" feature. `/safe` is the sanitised equivalent:
it accepts the same parameter and never fetches it.
"""

import json
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

OK = b'{"status":"ok"}'
PARAMETERS = ("url", "uri", "link", "target", "image", "callback")


def first_parameter(value: str) -> str:
    if not value:
        return ""
    for key in PARAMETERS:
        if key in value:
            return value[key][0]
    return ""


class Handler(BaseHTTPRequestHandler):
    def _ok(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(OK)))
        self.end_headers()
        self.wfile.write(OK)

    def _fetch(self, url: str):
        if not url:
            self._ok()
            return
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                response.read(4096)
        except Exception:
            pass
        self._ok()

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        params = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/fetch":
            self._fetch(first_parameter(params))
        elif parsed.path in ("/", "/safe"):
            self._ok()
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if parsed.path != "/fetch":
            self.send_response(404)
            self.end_headers()
            return
        url = ""
        content_type = (self.headers.get("Content-Type") or "").lower()
        try:
            if "json" in content_type:
                body = json.loads(raw or b"{}")
                if isinstance(body, dict):
                    for key in PARAMETERS:
                        value = body.get(key)
                        if isinstance(value, str) and value:
                            url = value
                            break
            else:
                params = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
                url = first_parameter(params)
        except Exception:
            url = ""
        self._fetch(url)

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
