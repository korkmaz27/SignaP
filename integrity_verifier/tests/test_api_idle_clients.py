"""One idle or half-open client must not block the web UI / API for everyone else."""

import os
import shutil
import socket
import ssl
import tempfile
import threading
import unittest
import urllib.request

from integrity_verifier.api.server import run_api_server
from integrity_verifier.sealer.shard import ensure_listener_certificate


class FakeRouter:
    def handle_request(self, method, path, headers, body):
        return 200, {"Content-Type": "text/plain"}, b"ok"


class TestIdleClients(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def check(self, scheme, **tls):
        srv = run_api_server(FakeRouter(), "127.0.0.1", 0, **tls)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        idle = [socket.create_connection(("127.0.0.1", port)) for _ in range(20)]
        try:
            ctx = ssl._create_unverified_context() if tls else None
            with urllib.request.urlopen(f"{scheme}://127.0.0.1:{port}/", timeout=5, context=ctx) as r:
                self.assertEqual(r.read(), b"ok")
        finally:
            for s in idle:
                s.close()
            srv.shutdown()
            srv.server_close()

    def test_https(self):
        crt, key = ensure_listener_certificate(os.path.join(self.tmp, "tls"))
        self.check("https", ssl_cert=crt, ssl_key=key)

    def test_http(self):
        self.check("http")


if __name__ == "__main__":
    unittest.main()
