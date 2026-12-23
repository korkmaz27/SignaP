"""Proxy: Kamu SM goes through it (with arguments the client accepts), internal targets never do."""

import http.server
import json
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

from integrity_verifier.engine.es_client import ElasticsearchClient
from integrity_verifier.engine.kamusm_manager import KamuSMManager
from integrity_verifier.engine.proxy_manager import ProxyManager


class TestProxyRouting(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ)
        self.env.start()
        self.pm = ProxyManager(os.path.join(self.tmp, "proxy"))
        self.pm.update_config({"enabled": True, "host": "127.0.0.1", "port": 9, "username": "u", "password": "p"})

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_kamusm_proxy_arguments_come_before_digest(self):
        km = KamuSMManager(os.path.join(self.tmp, "k"))
        km.config.update(customer_no="123", customer_pass="parola1234")
        epoch = os.path.join(self.tmp, "e.json")
        with open(epoch, "w") as f:
            f.write("{}")
        with mock.patch("integrity_verifier.engine.kamusm_manager.subprocess.run") as run:
            km.sign_epoch_file(epoch, proxy_manager=self.pm, max_retries=1)
        self.assertEqual(run.call_args[0][0][-7:], ["123", "parola1234", "127.0.0.1", "9", "u", "p", "sha-256"])

    def test_internal_elasticsearch_is_reached_directly(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({"ok": 1}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            es = ElasticsearchClient(f"http://127.0.0.1:{srv.server_address[1]}", proxy_manager=self.pm)
            self.assertEqual(es._http_request("GET", ""), {"ok": 1})     # proxy port 9 would refuse
        finally:
            srv.shutdown()
            srv.server_close()

    def test_internal_and_external_hosts(self):
        for h in ("10.72.146.201", "192.168.1.5", "localhost"):
            self.assertEqual(self.pm.urllib_handler(f"https://{h}:9200").proxies, {}, h)
        self.assertIn("http", self.pm.urllib_handler("http://8.8.8.8").proxies)


if __name__ == "__main__":
    unittest.main()
