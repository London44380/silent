#!/usr/bin/env python3
"""Deliberately vulnerable demo site for Silent's README GIF. Binds to
127.0.0.1 ONLY. Never expose it."""
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18820


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        v = q.get("id", "1")
        if u.path == "/":
            body = (b'<h1>Demo shop</h1><a href="/product?id=1">product</a> '
                     b'<a href="/category?id=1">category (parameterized, safe)</a>')
        elif u.path == "/product":
            if "'" in v or '"' in v:
                body = ("<p>Error: You have an error in your SQL syntax near '"
                         + v + "'</p>").encode()
            else:
                m = re.search(r"SLEEP\((\d+)\)", v, re.I)
                if m:
                    time.sleep(min(int(m.group(1)), 8))
                body = f"<h1>Product #{v}</h1>".encode()
        elif u.path == "/category":
            body = f"<h1>Category #{v}</h1>".encode()  # parameterized query, never errors or sleeps
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
