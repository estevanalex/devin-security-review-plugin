"""
Minimal HTTP service. Configuration is read from config.settings.
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from config import settings


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = json.dumps({"status": "ok"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt, *args):
        pass  # suppress default access log to stderr


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", settings.PORT), Handler)
    print(f"Listening on :{settings.PORT}")
    server.serve_forever()
