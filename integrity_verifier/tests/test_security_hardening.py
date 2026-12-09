"""
Security Hardening Unit Tests for SignaP.
Covers Critical and High remediations:
- Arbitrary JAR execution prevention in Kamu SM (update & test endpoints).
- RBAC admin-only enforcement on privileged settings, unlock, and connection test routes.
- Elasticsearch secret (api_key & password) masking and preservation on save.
- Outbound URL scheme and link-local / cloud metadata SSRF protection.
"""

import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import MagicMock

from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.api.router import APIRouter
from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.engine.es_client import MockElasticsearchCluster, validate_outbound_http_url
from integrity_verifier.engine.kamusm_manager import KamuSmManager, is_allowed_kamusm_jar, find_bundled_kamusm_jar
from integrity_verifier.engine.proxy_manager import ProxyManager
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.storage.local_store import LocalStore


class TestSecurityHardening(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_sec_hardening_")
        self.store = LocalStore(os.path.join(self.test_dir, "local"))
        self.es = MockElasticsearchCluster()
        self.audit = AuditLogger(os.path.join(self.test_dir, "audit"))
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")
        self.builder = EvidencePackBuilder(self.priv, self.pub)

        self.engine = RangeVerificationEngine(
            local_store=self.store,
            es_client=self.es,
            platform_pub_key_pem=self.pub
        )
        self.jm = JobManager(
            engine=self.engine,
            local_store=self.store,
            audit_logger=self.audit,
            evidence_pack_builder=self.builder,
            artifacts_dir=os.path.join(self.test_dir, "artifacts")
        )
        self.auth = AuthManager(os.path.join(self.test_dir, "auth"))
        self.proxy = ProxyManager(os.path.join(self.test_dir, "proxy"))
        self.kamusm = KamuSmManager(os.path.join(self.test_dir, "kamusm"))
        self.router = APIRouter(
            self.auth,
            self.jm,
            es_client=self.es,
            proxy_manager=self.proxy,
            kamusm_manager=self.kamusm
        )

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _login(self, username, password):
        status, _, body = self.router.handle_request(
            method="POST",
            path="/api/auth/login",
            headers={"content-type": "application/json"},
            body=json.dumps({"username": username, "password": password}).encode("utf-8")
        )
        self.assertEqual(status, 200)
        return json.loads(body.decode("utf-8"))["token"]

    def test_kamusm_arbitrary_jar_path_blocked(self):
        admin_token = self._login("admin", "Admin123!")
        headers = {"authorization": f"Bearer {admin_token}", "content-type": "application/json"}

        # Bundled JAR is allowed
        self.assertTrue(is_allowed_kamusm_jar(find_bundled_kamusm_jar()))
        # External or traversal JARs are blocked
        self.assertFalse(is_allowed_kamusm_jar("/tmp/evil.jar"))
        self.assertFalse(is_allowed_kamusm_jar("/opt/signap/integrity_verifier/kamusm/../../evil.jar"))
        self.assertFalse(is_allowed_kamusm_jar("/etc/passwd"))

        # Update endpoint rejects arbitrary JAR path
        status, _, body = self.router.handle_request(
            method="POST",
            path="/api/settings/kamusm",
            headers=headers,
            body=json.dumps({
                "enabled": False,
                "lib_jar_path": "/tmp/untrusted.jar"
            }).encode("utf-8")
        )
        self.assertEqual(status, 400)
        self.assertIn("Güvenlik politikası", body.decode("utf-8"))

        # Test endpoint rejects arbitrary JAR path
        status, _, body = self.router.handle_request(
            method="POST",
            path="/api/settings/kamusm/test",
            headers=headers,
            body=json.dumps({
                "tss_url": "http://zd.kamusm.gov.tr",
                "tss_port": 80,
                "customer_no": "123",
                "customer_pass": "12345678",
                "jar_path": "/tmp/untrusted.jar"
            }).encode("utf-8")
        )
        self.assertEqual(status, 400)
        self.assertIn("Güvenlik politikası", body.decode("utf-8"))

    def test_non_admin_blocked_from_privileged_routes(self):
        restricted_token = self._login("restricted_user", "Restricted123!")
        headers = {"authorization": f"Bearer {restricted_token}", "content-type": "application/json"}

        privileged_calls = [
            ("POST", "/api/users/admin/unlock", {}),
            ("POST", "/api/settings/auth", {"max_failed_attempts": 100}),
            ("POST", "/api/settings/auth/providers/test", {"provider": "ldap"}),
            ("POST", "/api/settings/s3", {"enabled": False}),
            ("POST", "/api/settings/s3/test", {"endpoint": "https://s3.local", "bucket": "b"}),
            ("POST", "/api/settings/elasticsearch/test", {"endpoint": "https://es.local:9200"}),
            ("POST", "/api/settings/syslog", {"enabled": False}),
            ("POST", "/api/settings/syslog/test", {}),
            ("POST", "/api/settings/ntp", {"enabled": False}),
            ("POST", "/api/settings/ntp/sync-test", {}),
            ("POST", "/api/settings/ingestion/kafka/test", {"host": "127.0.0.1", "port": 9092}),
            ("POST", "/api/settings/ingestion/logstash/test", {}),
            ("POST", "/api/settings/proxy/test", {"test_url": "http://zd.kamusm.gov.tr"}),
            ("POST", "/api/settings/kamusm/test", {"tss_url": "http://zd.kamusm.gov.tr"}),
        ]

        for method, path, payload in privileged_calls:
            status, _, _ = self.router.handle_request(
                method=method,
                path=path,
                headers=headers,
                body=json.dumps(payload).encode("utf-8")
            )
            self.assertEqual(status, 403, f"Expected 403 for non-admin on {method} {path}, got {status}")

    def test_elasticsearch_secrets_masked_and_preserved_on_save(self):
        admin_token = self._login("admin", "Admin123!")
        restricted_token = self._login("restricted_user", "Restricted123!")
        admin_headers = {"authorization": f"Bearer {admin_token}", "content-type": "application/json"}
        restricted_headers = {"authorization": f"Bearer {restricted_token}"}

        # Save ES settings with secrets
        status, _, body = self.router.handle_request(
            method="POST",
            path="/api/settings/elasticsearch",
            headers=admin_headers,
            body=json.dumps({
                "enabled": False,
                "endpoint": "https://es.internal.local:9200",
                "auth_type": "api_key",
                "api_key": "super_secret_api_key_xyz",
                "username": "elastic",
                "password": "super_secret_password_123"
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        saved_resp = json.loads(body.decode("utf-8"))
        self.assertEqual(saved_resp["api_key"], "********")
        self.assertEqual(saved_resp["password"], "********")
        self.assertTrue(saved_resp["has_api_key"])
        self.assertTrue(saved_resp["has_password"])

        # GET must not leak plaintext secrets to any user
        status, _, body = self.router.handle_request(
            method="GET",
            path="/api/settings/elasticsearch",
            headers=restricted_headers
        )
        self.assertEqual(status, 200)
        get_resp = json.loads(body.decode("utf-8"))
        self.assertEqual(get_resp["api_key"], "********")
        self.assertEqual(get_resp["password"], "********")
        self.assertNotIn("super_secret_api_key_xyz", body.decode("utf-8"))
        self.assertNotIn("super_secret_password_123", body.decode("utf-8"))

        # Saving again with masked placeholders must preserve original secrets
        status, _, _ = self.router.handle_request(
            method="POST",
            path="/api/settings/elasticsearch",
            headers=admin_headers,
            body=json.dumps({
                "enabled": False,
                "endpoint": "https://es.internal.local:9200",
                "api_key": "********",
                "password": "********",
                "index_pattern": "logs-*"
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.router.es_settings["api_key"], "super_secret_api_key_xyz")
        self.assertEqual(self.router.es_settings["password"], "super_secret_password_123")
        self.assertEqual(self.router.es_settings["index_pattern"], "logs-*")

    def test_outbound_url_ssrf_and_scheme_validation(self):
        # Unsafe schemes and cloud metadata blocked
        for bad_url in [
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "ftp://example.com/file",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/"
        ]:
            ok, err = validate_outbound_http_url(bad_url)
            self.assertFalse(ok, f"URL should have been blocked: {bad_url}")
            self.assertTrue(bool(err))

        # Legitimate enterprise & local HTTP/HTTPS endpoints remain allowed
        for good_url in [
            "https://192.168.5.15:9200",
            "http://10.0.0.10:9200",
            "https://es.kurum.local:9200",
            "http://zd.kamusm.gov.tr"
        ]:
            ok, err = validate_outbound_http_url(good_url)
            self.assertTrue(ok, f"Legitimate URL should be allowed: {good_url} (err={err})")

        admin_token = self._login("admin", "Admin123!")
        headers = {"authorization": f"Bearer {admin_token}", "content-type": "application/json"}

        # S3 test blocks file:// and metadata IP
        status, _, body = self.router.handle_request(
            method="POST",
            path="/api/settings/s3/test",
            headers=headers,
            body=json.dumps({"endpoint": "file:///etc/passwd", "bucket": "worm"}).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["success"])
        self.assertIn("http://", data["error"])

        # ES test blocks metadata IP
        status, _, body = self.router.handle_request(
            method="POST",
            path="/api/settings/elasticsearch/test",
            headers=headers,
            body=json.dumps({"endpoint": "http://169.254.169.254"}).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["success"])
        self.assertIn("Güvenlik politikası", data["error"])

        # Proxy test blocks file://
        status, _, body = self.router.handle_request(
            method="POST",
            path="/api/settings/proxy/test",
            headers=headers,
            body=json.dumps({"test_url": "file:///etc/shadow"}).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["success"])
        self.assertIn("http://", data["error"])


if __name__ == "__main__":
    unittest.main()
