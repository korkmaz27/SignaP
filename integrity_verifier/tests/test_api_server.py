"""
Unit tests for REST APIRouter and Controller Handlers.
"""

import json
import os
import shutil
import tempfile
import time
import unittest

from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.api.router import APIRouter
from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.engine.es_client import MockElasticsearchCluster
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.storage.local_store import LocalStore


class TestAPIServer(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_api_")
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
        self.router = APIRouter(self.auth, self.jm)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def _login(self, username="admin", password="Admin123!"):
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/auth/login",
            headers={"content-type": "application/json"},
            body=json.dumps({"username": username, "password": password}).encode("utf-8")
        )
        self.assertEqual(status, 200)
        resp = json.loads(body.decode("utf-8"))
        return resp["token"]

    def test_auth_status_endpoint(self):
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/api/system/auth_status",
            headers={}
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertIn("risk_notice", data)
        self.assertIsNone(data["risk_notice"])

    def test_job_validation_and_lifecycle(self):
        token = self._login()

        # 1. Validation failure: missing mandatory time range
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/verification/jobs",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=b'{"source": "firewall"}'
        )
        self.assertEqual(status, 400)
        self.assertIn("zorunlu alanlardir", body.decode("utf-8"))

        # 2. Valid job creation (Search screen button / Standalone mode)
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/verification/jobs",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "source": "firewall",
                "partition": 0,
                "start_time": "2026-09-22T10:00:00Z",
                "end_time": "2026-09-22T10:05:00Z"
            }).encode("utf-8")
        )
        self.assertEqual(status, 201)
        job_info = json.loads(body.decode("utf-8"))
        job_id = job_info["job_id"]

        # 3. Poll progress
        status, headers, body = self.router.handle_request(
            method="GET",
            path=f"/api/verification/jobs/{job_id}",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)

        # Wait for completion
        for _ in range(50):
            job = self.jm.get_job(job_id)
            if job and job.status in ["COMPLETED", "FAILED"]:
                break
            time.sleep(0.05)

        # 4. Download PDF
        status, headers, body = self.router.handle_request(
            method="GET",
            path=f"/api/verification/jobs/{job_id}/report.pdf",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/pdf")
        self.assertTrue(body.startswith(b"%PDF-1.4"))

        # 5. Download Evidence ZIP
        status, headers, body = self.router.handle_request(
            method="GET",
            path=f"/api/verification/jobs/{job_id}/evidence_pack.zip",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/zip")
        self.assertTrue(len(body) > 100)

    def test_static_assets_serving(self):
        # 1. index.html
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/",
            headers={}
        )
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["Content-Type"])
        self.assertIn(b"SignaP", body)

        # 2. app.css
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/app.css",
            headers={}
        )
        self.assertEqual(status, 200)
        self.assertIn("text/css", headers["Content-Type"])

        # 3. app.js
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/app.js",
            headers={}
        )
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers["Content-Type"])

    def test_user_management_and_password_change(self):
        token = self._login()

        # 1. List users
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/api/users",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)
        users = json.loads(body.decode("utf-8"))
        self.assertTrue(any(u["username"] == "admin" for u in users))

        # 2. Create new user
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/users",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "username": "new_auditor",
                "password": "AuditorPassword123!",
                "roles": ["auditor"]
            }).encode("utf-8")
        )
        self.assertEqual(status, 201)

        # 3. Change password
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/auth/change-password",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "old_password": "Admin123!",
                "new_password": "NewAdminPassword123!"
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)

        # Verify old password fails and new password works
        status_old, _, _ = self.router.handle_request(
            method="POST",
            path="/api/auth/login",
            headers={"content-type": "application/json"},
            body=b'{"username": "admin", "password": "Admin123!"}'
        )
        self.assertEqual(status_old, 401)

        status_new, _, body_new = self.router.handle_request(
            method="POST",
            path="/api/auth/login",
            headers={"content-type": "application/json"},
            body=b'{"username": "admin", "password": "NewAdminPassword123!"}'
        )
        self.assertEqual(status_new, 200)

        # 4. Edit user (PUT /api/users/<username>)
        status, headers, body = self.router.handle_request(
            method="PUT",
            path="/api/users/new_auditor",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "roles": ["analyst"],
                "elastic_user": "elastic_auditor_01",
                "new_password": "UpdatedPassword123!"
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)

        # 5. Prevent deleting self
        status, headers, body = self.router.handle_request(
            method="DELETE",
            path="/api/users/admin",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 400)
        self.assertIn("kendi kullanıcı hesabınızı silemezsiniz", body.decode("utf-8"))

        # 6. Delete other user (DELETE /api/users/<username>)
        status, headers, body = self.router.handle_request(
            method="DELETE",
            path="/api/users/new_auditor",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)

    def test_settings_and_audit_endpoints(self):
        token = self._login()

        # 1. Auth settings GET and POST (Configurable parameters)
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/api/settings/auth",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)
        auth_data = json.loads(body.decode("utf-8"))
        self.assertEqual(auth_data["max_failed_attempts"], 5)

        # Update auth settings
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/settings/auth",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "elastic_mapping_enabled": True,
                "max_failed_attempts": 3,
                "session_duration_hours": 8,
                "min_password_length": 8
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        updated_auth = json.loads(body.decode("utf-8"))
        self.assertEqual(updated_auth["max_failed_attempts"], 3)
        self.assertEqual(updated_auth["session_duration_hours"], 8)
        self.assertTrue(updated_auth["elastic_mapping_enabled"])

        # 2. S3 settings
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/api/settings/s3",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)
        s3_data = json.loads(body.decode("utf-8"))
        self.assertEqual(s3_data["status"], "DISCONNECTED")

        # Test S3 update
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/settings/s3",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "enabled": True,
                "endpoint": "https://s3.eu-central-1.amazonaws.com",
                "bucket": "test-vault"
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        s3_updated = json.loads(body.decode("utf-8"))
        self.assertTrue(s3_updated["enabled"])
        self.assertEqual(s3_updated["status"], "CONNECTED")

        # Test S3 test endpoint with mock
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/settings/s3/test",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "endpoint": "https://s3.eu-central-1.amazonaws.com",
                "bucket": "test-vault",
                "_test_mock": True
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        s3_test_res = json.loads(body.decode("utf-8"))
        self.assertTrue(s3_test_res["success"])

        # 3. Syslog settings and test
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/api/settings/syslog",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)

        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/settings/syslog",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "enabled": True,
                "targets": [
                    {
                        "name": "SIEM Server 1",
                        "host": "127.0.0.1",
                        "port": 514,
                        "protocol": "UDP",
                        "facility": "AUTH"
                    }
                ]
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        syslog_data = json.loads(body.decode("utf-8"))
        self.assertTrue(syslog_data["enabled"])
        self.assertEqual(len(syslog_data["targets"]), 1)

        # 4. Audit logs
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/api/audit/logs",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)

        # 5. Jobs list
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/api/verification/jobs",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()


