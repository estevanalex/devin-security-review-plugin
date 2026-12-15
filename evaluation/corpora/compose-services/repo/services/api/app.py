"""api: minimal JSON API backed by Postgres."""
import http.server
import json
import os

DATABASE_URL = os.environ.get("DATABASE_URL", "")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"service": "api", "db": bool(DATABASE_URL)}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    http.server.HTTPServer(("", 8000), Handler).serve_forever()
