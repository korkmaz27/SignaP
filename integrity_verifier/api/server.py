"""
Lightweight Standard Library HTTP API Server.
Zero pip dependencies (built on Python's http.server).
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import json
import urllib.parse
from typing import Optional
from integrity_verifier.api.router import APIRouter


class APIHTTPRequestHandler(BaseHTTPRequestHandler):
    router: Optional[APIRouter] = None

    def log_message(self, format, *args):
        # Suppress noisy standard request logging in tests
        pass

    def _dispatch(self, method: str):
        if not self.router:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b'{"error": "Router not initialized"}')
            return

        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path

        # Read body if present
        body = None
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 0:
            body = self.rfile.read(content_length)

        # Convert headers to lowercase dict
        headers_dict = {k.lower(): v for k, v in self.headers.items()}

        status_code, resp_headers, resp_bytes = self.router.handle_request(
            method=method,
            path=path,
            headers=headers_dict,
            body=body
        )

        self.send_response(status_code)
        for k, v in resp_headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(resp_bytes)))
        self.end_headers()
        self.wfile.write(resp_bytes)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_HEAD(self):
        # Dispatch GET to get headers, but do not send body bytes
        if not self.router:
            self.send_response(500)
            self.end_headers()
            return

        import urllib.parse
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        headers_dict = {k.lower(): v for k, v in self.headers.items()}
        status_code, resp_headers, resp_bytes = self.router.handle_request(
            method="GET",
            path=path,
            headers=headers_dict,
            body=None
        )
        self.send_response(status_code)
        for k, v in resp_headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(resp_bytes)))
        self.end_headers()


def run_api_server(
    router: APIRouter,
    host: str = "127.0.0.1",
    port: int = 8080,
    ssl_cert: Optional[str] = None,
    ssl_key: Optional[str] = None,
) -> HTTPServer:
    """Instantiates and starts HTTP / HTTPS API Server."""
    import os
    handler_class = APIHTTPRequestHandler
    handler_class.router = router
    server = HTTPServer((host, port), handler_class)
    if ssl_cert and ssl_key and os.path.exists(ssl_cert) and os.path.exists(ssl_key):
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=ssl_cert, keyfile=ssl_key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server
