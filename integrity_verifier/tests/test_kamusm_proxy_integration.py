"""
Tests for Kamu SM (TÜBİTAK UEKAE TSS RFC 3161) and Corporate Proxy Integration.
Tests cover:
- ProxyManager: config persistence, env var injection, Kamu SM CLI argument generation, test connectivity.
- KamuSmManager: config persistence, credit queries, epoch timestamp signing, verification, tamper detection.
- Router endpoints: proxy & kamusm settings, test endpoints, credit refresh, and auth_status payload.
"""

import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch, MagicMock

from integrity_verifier.engine.proxy_manager import ProxyManager
from integrity_verifier.engine.kamusm_manager import KamuSmManager
from integrity_verifier.api.router import APIRouter
from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.job_manager import JobManager


class TestProxyManager(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.proxy_mgr = ProxyManager(storage_dir=self.test_dir)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)
        # Clear env vars if set
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            os.environ.pop(k, None)

    def test_default_config_disabled(self):
        config = self.proxy_mgr.get_config()
        self.assertFalse(config["enabled"])
        self.assertFalse(self.proxy_mgr.is_enabled())
        self.assertEqual(self.proxy_mgr.get_kamusm_proxy_args(), [])

    def test_update_config_and_env_vars(self):
        cfg = {
            "enabled": True,
            "protocol": "http",
            "host": "192.168.1.50",
            "port": 8080,
            "username": "testuser",
            "password": "testpassword"
        }
        self.proxy_mgr.update_config(cfg)
        self.assertTrue(self.proxy_mgr.is_enabled())

        # Check persistence
        loaded_mgr = ProxyManager(storage_dir=self.test_dir)
        self.assertTrue(loaded_mgr.is_enabled())
        self.assertEqual(loaded_mgr.get_config()["host"], "192.168.1.50")
        self.assertEqual(loaded_mgr.get_config()["port"], 8080)

        # Check environment variables
        self.assertIn("HTTP_PROXY", os.environ)
        self.assertEqual(os.environ["HTTP_PROXY"], "http://testuser:testpassword@192.168.1.50:8080")

        # Check Kamu SM CLI proxy arguments
        kamu_args = self.proxy_mgr.get_kamusm_proxy_args()
        self.assertEqual(kamu_args, ["192.168.1.50", "8080", "testuser", "testpassword"])

    def test_disable_clears_env_vars(self):
        cfg = {"enabled": True, "host": "proxy.local", "port": 3128}
        self.proxy_mgr.update_config(cfg)
        self.assertIn("HTTP_PROXY", os.environ)

        # Disable
        cfg_disabled = {"enabled": False}
        self.proxy_mgr.update_config(cfg_disabled)
        self.assertFalse(self.proxy_mgr.is_enabled())
        self.assertNotIn("HTTP_PROXY", os.environ)
        self.assertNotIn("HTTPS_PROXY", os.environ)

    @patch("urllib.request.build_opener")
    def test_test_connectivity_success(self, mock_build_opener):
        mock_opener = MagicMock()
        mock_resp = MagicMock()
        mock_resp.getcode.return_value = 200
        mock_opener.open.return_value.__enter__.return_value = mock_resp
        mock_build_opener.return_value = mock_opener

        res = self.proxy_mgr.test_connection("http://zd.kamusm.gov.tr")
        self.assertTrue(res["success"])
        self.assertIn("basarili", res["message"].lower())

    @patch("urllib.request.build_opener")
    def test_test_connectivity_failure(self, mock_build_opener):
        mock_opener = MagicMock()
        mock_opener.open.side_effect = Exception("Connection refused")
        mock_build_opener.return_value = mock_opener

        res = self.proxy_mgr.test_connection("http://zd.kamusm.gov.tr")
        self.assertFalse(res["success"])
        self.assertIn("Connection refused", res["error"])


class TestKamuSmManager(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.kamusm_dir = os.path.join(self.test_dir, "kamusm")
        self.proxy_dir = os.path.join(self.test_dir, "proxy")
        self.proxy_mgr = ProxyManager(storage_dir=self.proxy_dir)
        self.kamusm_mgr = KamuSmManager(
            storage_dir=self.kamusm_dir,
            default_lib_jar="/root/kamusm/lib/tss-client-console-2.0.2.jar"
        )

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_default_config(self):
        self.assertFalse(self.kamusm_mgr.is_enabled())
        cfg = self.kamusm_mgr.get_config()
        self.assertEqual(cfg["tss_url"], "http://zd.kamusm.gov.tr")
        self.assertEqual(cfg["tss_port"], 80)
        self.assertEqual(cfg["hash_algo"], "sha-256")

    def test_mock_balance_query(self):
        cfg = {
            "enabled": True,
            "customer_no": "1001",
            "customer_pass": "secret1234"
        }
        self.kamusm_mgr.update_config(cfg)
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="4850\n", stderr="")
            res = self.kamusm_mgr.query_credit(self.proxy_mgr)
            self.assertTrue(res["success"])
            self.assertEqual(res["credit"], 4850)

    def test_invalid_credentials_balance_query(self):
        cfg = {
            "enabled": True,
            "customer_no": "1001",
            "customer_pass": "wrong"
        }
        self.kamusm_mgr.update_config(cfg)
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                returncode=1,
                stdout="",
                stderr="Password uzunlugu en az 8 karakter olmali\nZaman damgasi kredisi sorgulanamadi."
            )
            res = self.kamusm_mgr.query_credit(self.proxy_mgr)
            self.assertFalse(res["success"])
            self.assertIsNone(res["credit"])
            self.assertIn("en az 8 karakter", res["error"])

    def test_mock_timestamp_epoch_file(self):
        cfg = {
            "enabled": True,
            "customer_no": "1001",
            "customer_pass": "secret1234"
        }
        self.kamusm_mgr.update_config(cfg)

        # Create dummy epoch file
        epoch_file = os.path.join(self.test_dir, "epoch_1234.json")
        with open(epoch_file, "w") as f:
            f.write('{"epoch_id": "1234", "root_hash": "abcdef"}')

        res = self.kamusm_mgr.sign_epoch_file(epoch_file, proxy_manager=self.proxy_mgr, _mock_for_test=True)
        self.assertTrue(res["success"])
        zd_path = res["zd_file"]
        self.assertTrue(os.path.exists(zd_path))
        self.assertTrue(zd_path.endswith(".zd"))

        # Verify timestamp
        ver_res = self.kamusm_mgr.verify_epoch_file(epoch_file)
        self.assertTrue(ver_res.get("valid"))
        self.assertEqual(ver_res.get("status"), "VERIFIED")

        # Corrupt epoch file and test tamper detection
        with open(epoch_file, "a") as f:
            f.write("\ncorrupted extra line")

        res_corrupt = self.kamusm_mgr.verify_epoch_file(epoch_file)
        self.assertFalse(res_corrupt.get("valid"))
        self.assertEqual(res_corrupt.get("status"), "TAMPERED")

    def test_missing_zd_file_detection(self):
        cfg = {"enabled": True, "customer_no": "1001", "customer_pass": "secret1234"}
        self.kamusm_mgr.update_config(cfg)

        epoch_file = os.path.join(self.test_dir, "epoch_nomark.json")
        with open(epoch_file, "w") as f:
            f.write('{"epoch_id": "nomark"}')

        res = self.kamusm_mgr.verify_epoch_file(epoch_file)
        self.assertFalse(res.get("valid"))
        self.assertEqual(res.get("status"), "PENDING_OR_MISSING")


class TestKamuSmRouterEndpoints(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.auth_dir = os.path.join(self.test_dir, "auth")
        self.proxy_dir = os.path.join(self.test_dir, "proxy")
        self.kamusm_dir = os.path.join(self.test_dir, "kamusm")

        self.auth_manager = AuthManager(storage_dir=self.auth_dir)
        self.proxy_manager = ProxyManager(storage_dir=self.proxy_dir)
        self.kamusm_manager = KamuSmManager(
            storage_dir=self.kamusm_dir
        )
        self.job_manager = MagicMock()

        # Login to get admin token
        _, self.admin_token, _ = self.auth_manager.authenticate("admin", "Admin123!")

        self.router = APIRouter(
            auth_manager=self.auth_manager,
            job_manager=self.job_manager,
            proxy_manager=self.proxy_manager,
            kamusm_manager=self.kamusm_manager
        )

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_get_and_post_proxy_settings(self):
        headers = {"authorization": f"Bearer {self.admin_token}", "content-type": "application/json"}
        # GET default
        status, _, body = self.router.handle_request("GET", "/api/settings/proxy", headers)
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["config"]["enabled"])

        # POST update
        payload = {
            "enabled": True,
            "protocol": "http",
            "host": "10.10.10.10",
            "port": 8888,
            "username": "user",
            "password": "pass"
        }
        status, _, body = self.router.handle_request("POST", "/api/settings/proxy", headers, json.dumps(payload).encode("utf-8"))
        self.assertEqual(status, 200)
        self.assertTrue(self.proxy_manager.is_enabled())

    def test_get_and_post_kamusm_settings(self):
        headers = {"authorization": f"Bearer {self.admin_token}", "content-type": "application/json"}
        # GET default
        status, _, body = self.router.handle_request("GET", "/api/settings/kamusm", headers)
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["config"]["enabled"])

        # POST update
        payload = {
            "enabled": True,
            "tss_url": "http://zd.kamusm.gov.tr",
            "tss_port": 80,
            "customer_no": "demo_100",
            "customer_pass": "pass",
            "hash_algo": "sha-256",
            "lib_jar_path": "/root/kamusm/lib/tss-client-console-2.0.2.jar"
        }
        status, _, body = self.router.handle_request("POST", "/api/settings/kamusm", headers, json.dumps(payload).encode("utf-8"))
        self.assertEqual(status, 200)
        self.assertTrue(self.kamusm_manager.is_enabled())

    def test_kamusm_credit_refresh_endpoint(self):
        headers = {"authorization": f"Bearer {self.admin_token}", "content-type": "application/json"}
        self.kamusm_manager.update_config({"enabled": True, "customer_no": "1001", "customer_pass": "pass1234"})

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="3500\n", stderr="")
            status, _, body = self.router.handle_request("POST", "/api/kamusm/refresh-credit", headers)
            self.assertEqual(status, 200)
            data = json.loads(body.decode("utf-8"))
            self.assertTrue(data["enabled"])
            self.assertEqual(data["remaining_credit"], 3500)

    def test_auth_status_includes_kamusm(self):
        self.kamusm_manager.update_config({"enabled": True, "customer_no": "1001", "customer_pass": "pass1234"})
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="3500\n", stderr="")
            self.kamusm_manager.query_credit(self.proxy_manager)

        status, _, body = self.router.handle_request("GET", "/api/system/auth_status", {})
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data.get("kamusm_enabled"))
        self.assertEqual(data.get("kamusm_credit"), 3500)


if __name__ == "__main__":
    unittest.main()
