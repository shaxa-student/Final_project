"""Offline HTTP responder inside the network-none sandbox container. Never forwards requests."""

import hashlib
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

BODY = b"{}\n"


class Simulator:
    def __init__(self, port=8181):
        self.events: list[dict] = []
        events = self.events

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                super().setup()
                self.connection.settimeout(2)

            def log_message(self, *args):
                pass

            def respond(self):
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = -1
                if length < 0 or length > 4096 or self.headers.get("Transfer-Encoding"):
                    self.send_error(413)
                    return
                body = self.rfile.read(length) if length else b""
                code = 501 if self.command == "CONNECT" else 200
                if len(events) < 100:
                    events.append(
                        {
                            "method": self.command,
                            "target": self.path[:1500],
                            "request_body_sha256": hashlib.sha256(body).hexdigest(),
                            "request_body_bytes": len(body),
                            "response_status": code,
                            "response_sha256": hashlib.sha256(BODY).hexdigest(),
                            "provenance": "synthetic_response",
                        }
                    )
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(BODY)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(BODY)
                self.close_connection = True

            do_GET = do_POST = do_PUT = do_HEAD = do_OPTIONS = do_CONNECT = respond

        self.server = HTTPServer(("127.0.0.1", port), Handler)
        self.server.timeout = 2
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def result(self):
        return {
            "status": "completed",
            "events": self.events,
            "outbound_forwarding": False,
            "response_body": BODY.decode(),
            "limitations": [
                "Only proxy-aware plain HTTP requests receive synthetic empty JSON; TLS CONNECT is rejected.",
                "No DNS impersonation, internet access, payload retrieval or real server keys/configuration. Requests are not confirmed C2.",
                "This scenario changes app input and must not be confused with baseline behavior.",
            ],
        }
