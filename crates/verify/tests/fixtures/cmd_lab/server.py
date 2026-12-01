"""Deliberately vulnerable lab target for the code-execution verifier.

`/run` executes whatever the `cmd` parameter says, exactly like a naive
command wrapper. `/safe` is the sanitised equivalent: it ignores the parameter,
which is what a correctly written handler does.
"""

import subprocess
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

OK = b'{"status":"ok"}'


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        params = urllib.parse.parse_qs(parsed.query)
        cmd = params.get("cmd", [""])[0]

        if parsed.path == "/run":
            # Naive wrapper: the caller's value is spliced onto a base command,
            # which is exactly what makes `; cmd` / `| cmd` injections work.
            subprocess.run(f"echo {cmd}", shell=True, timeout=10, capture_output=True)
            self._ok()
        elif parsed.path == "/safe":
            self._ok()
        elif parsed.path == "/":
            self._ok()
        else:
            self.send_response(404)
            self.end_headers()

    def _ok(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(OK)))
        self.end_headers()
        self.wfile.write(OK)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
