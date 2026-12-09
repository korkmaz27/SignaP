"""
Unit Tests for NTP Client, Manager, and REST API Endpoints.
Zero external pip dependencies.
"""

from datetime import datetime, timezone
import json
import os
import shutil
import socket
import struct
import tempfile
import threading
import time
import unittest

from integrity_verifier.reports.ntp_client import NTPManager, query_sntp, PRESET_NTP_SERVERS, STANDARD_TIMEZONES
from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.api.router import APIRouter
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.engine.es_client import MockElasticsearchCluster
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder


class TestNTPClient(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_ntp_")
        self.mgr = NTPManager(self.test_dir)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_default_config(self):
        cfg = self.mgr.get_config()
        self.assertTrue(cfg["enabled"])
        self.assertEqual(cfg["primary_server"], "pool.ntp.org")
        self.assertEqual(cfg["port"], 123)
        self.assertEqual(cfg["timezone"], "Europe/Istanbul")
        self.assertGreaterEqual(len(cfg["preset_servers"]), 5)
        self.assertGreaterEqual(len(cfg["timezones"]), 5)

        time_info = self.mgr.get_time_info()
        self.assertIn("utc_time", time_info)
        self.assertIn("local_time", time_info)
        self.assertEqual(time_info["timezone"], "Europe/Istanbul")

    def test_update_config_persists(self):
        updated = self.mgr.update_config({
            "enabled": False,
            "primary_server": "time.cloudflare.com",
            "port": 1123,
            "preset_id": "time.cloudflare.com",
            "timezone": "UTC",
            "max_drift_threshold_ms": 500
        })
        self.assertFalse(updated["enabled"])
        self.assertEqual(updated["primary_server"], "time.cloudflare.com")
        self.assertEqual(updated["port"], 1123)
        self.assertEqual(updated["timezone"], "UTC")
        self.assertEqual(updated["max_drift_threshold_ms"], 500)

        # Reload manager from same disk directory to verify persistence
        mgr2 = NTPManager(self.test_dir)
        cfg2 = mgr2.get_config()
        self.assertFalse(cfg2["enabled"])
        self.assertEqual(cfg2["primary_server"], "time.cloudflare.com")
        self.assertEqual(cfg2["port"], 1123)
        self.assertEqual(cfg2["timezone"], "UTC")
        self.assertEqual(cfg2["max_drift_threshold_ms"], 500)

    def test_mock_sntp_server_query(self):
        """Spins up a lightweight UDP server on 127.0.0.1 to simulate an SNTP response."""
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server_sock.bind(("127.0.0.1", 0))
        _, port = server_sock.getsockname()

        stop_server = threading.Event()

        def run_mock_ntp():
            server_sock.settimeout(2.0)
            while not stop_server.is_set():
                try:
                    data, addr = server_sock.recvfrom(1024)
                except socket.timeout:
                    continue
                except OSError:
                    break

                # Prepare 48-byte NTP response
                resp = bytearray(48)
                resp[0] = 0x24  # LI=0, VN=4, Mode=4 (Server)
                resp[1] = 2     # Stratum 2
                resp[2] = 6     # Poll
                struct.pack_into('!b', resp, 3, -6)  # Precision (-6)


                # Root delay & dispersion
                struct.pack_into('!II', resp, 4, 0, 0)
                # Ref ID (127.0.0.1)
                resp[12:16] = bytes([127, 0, 0, 1])

                now_sec = int(time.time()) + 2208988800
                # Transmit timestamp (bytes 40:48)
                struct.pack_into('!II', resp, 40, now_sec, 0)
                # Receive timestamp (bytes 32:40)
                struct.pack_into('!II', resp, 32, now_sec, 0)

                server_sock.sendto(resp, addr)

        th = threading.Thread(target=run_mock_ntp, daemon=True)
        th.start()

        try:
            res = query_sntp("127.0.0.1", port=port, timeout=1.5)
            self.assertTrue(res["success"])
            self.assertEqual(res["stratum"], 2)
            self.assertIsInstance(res["offset_ms"], (int, float))
            self.assertEqual(res["ref_id"], "127.0.0.1")
        finally:
            stop_server.set()
            server_sock.close()
            th.join(timeout=1.0)

    def test_query_sntp_timeout_handling(self):
        # Querying an unused port should timeout gracefully without unhandled exceptions
        res = query_sntp("127.0.0.1", port=59999, timeout=0.1)
        self.assertFalse(res["success"])
        self.assertIn("error", res)

    def test_empty_host_handling(self):
        res = query_sntp("", port=123)
        self.assertFalse(res["success"])
        self.assertIn("boş", res["error"])


class TestNTPRouterIntegration(unittest.TestCase):
    def setUp(self):
        from integrity_verifier.core.crypto import generate_keypair
        self.test_dir = tempfile.mkdtemp(prefix="test_ntp_router_")
        auth_dir = os.path.join(self.test_dir, "auth")
        local_store_dir = os.path.join(self.test_dir, "store")
        audit_dir = os.path.join(self.test_dir, "audit")
        ntp_dir = os.path.join(self.test_dir, "ntp")

        self.auth_mgr = AuthManager(auth_dir)
        self.ntp_mgr = NTPManager(ntp_dir)

        priv_key, pub_key = generate_keypair("ecdsa-secp256r1-sha256")
        store = LocalStore(local_store_dir)
        es = MockElasticsearchCluster()
        audit = AuditLogger(audit_dir)
        builder = EvidencePackBuilder(priv_key, pub_key)
        engine = RangeVerificationEngine(store, es, platform_pub_key_pem=pub_key)

        job_mgr = JobManager(engine, store, audit, builder, self.test_dir)
        self.router = APIRouter(self.auth_mgr, job_mgr, ntp_manager=self.ntp_mgr)

        status, _, body = self.router.handle_request(
            method="POST",
            path="/api/auth/login",
            headers={"content-type": "application/json"},
            body=json.dumps({"username": "admin", "password": "Admin123!"}).encode("utf-8")
        )
        self.assertEqual(status, 200)
        login_res = json.loads(body.decode("utf-8"))
        self.token = login_res["token"]
        self.auth_header = {"authorization": f"Bearer {self.token}", "content-type": "application/json"}

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_get_ntp_settings_endpoint(self):
        code, headers, body = self.router.handle_request("GET", "/api/settings/ntp", self.auth_header)
        self.assertEqual(code, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["primary_server"], "pool.ntp.org")
        self.assertEqual(data["timezone"], "Europe/Istanbul")
        self.assertIn("current_time", data)

    def test_update_ntp_settings_endpoint(self):
        payload = json.dumps({
            "enabled": True,
            "primary_server": "time.google.com",
            "port": 123,
            "timezone": "Europe/London",
            "max_drift_threshold_ms": 800
        }).encode("utf-8")

        code, headers, body = self.router.handle_request("POST", "/api/settings/ntp", self.auth_header, body=payload)
        self.assertEqual(code, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["primary_server"], "time.google.com")
        self.assertEqual(data["timezone"], "Europe/London")
        self.assertEqual(data["max_drift_threshold_ms"], 800)

    def test_sync_test_endpoint_unauthorized(self):
        code, _, _ = self.router.handle_request("POST", "/api/settings/ntp/sync-test", {})
        self.assertEqual(code, 401)


if __name__ == "__main__":
    unittest.main()
