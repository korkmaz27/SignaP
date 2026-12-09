"""
Unit Tests for Data Ingestion Module (Kafka Consumer & Logstash Listener).
Zero external pip dependencies.
"""

import json
import os
import shutil
import tempfile
import unittest

from integrity_verifier.engine.ingestion_manager import IngestionManager
from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.api.router import APIRouter
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.engine.es_client import MockElasticsearchCluster
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.core.crypto import generate_keypair


class TestIngestionManager(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_ingest_")
        # Do not auto start listener on 5044 during unit test setUp to avoid port collisions
        self.mgr = IngestionManager(self.test_dir, auto_start_logstash=False)

    def tearDown(self):
        self.mgr.stop_logstash_listener()
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_default_config(self):
        status = self.mgr.get_status()
        self.assertIn("kafka", status)
        self.assertIn("logstash", status)

        # Kafka defaults
        k = status["kafka"]
        self.assertTrue(k["enabled"])
        self.assertEqual(k["broker_port"], 9093)
        self.assertEqual(k["timestamp_type"], "LogAppendTime")
        self.assertEqual(k["status"], "CONNECTED")

        # Logstash defaults
        ls = status["logstash"]
        self.assertTrue(ls["enabled"])
        self.assertEqual(ls["listener_port"], 5044)
        self.assertEqual(ls["status"], "LISTENING")

    def test_admin_only_permission_check(self):
        # Auditor should NOT be able to change ingestion settings
        ok, err, _ = self.mgr.update_config(
            {"kafka": {"broker_port": 9095}},
            user_roles=["auditor"]
        )
        self.assertFalse(ok)
        self.assertIn("sadece sistem yöneticileri", err)

        # Restricted should NOT be able to change ingestion settings
        ok, err, _ = self.mgr.update_config(
            {"kafka": {"broker_port": 9095}},
            user_roles=["restricted"]
        )
        self.assertFalse(ok)

        # Admin CAN change settings
        ok, err, updated = self.mgr.update_config(
            {
                "kafka": {"broker_port": 9095, "topic": "custom-audit-topic"},
                "logstash": {"listener_port": 15044}
            },
            user_roles=["admin"]
        )
        self.assertTrue(ok)
        self.assertIsNone(err)
        self.assertEqual(updated["kafka"]["broker_port"], 9095)
        self.assertEqual(updated["kafka"]["topic"], "custom-audit-topic")
        self.assertEqual(updated["logstash"]["listener_port"], 15044)

    def test_logstash_listener_lifecycle_and_probe(self):
        # Bind to a high unprivileged test port
        self.mgr.logstash_port = 15892
        self.mgr.logstash_host = "127.0.0.1"
        ok, msg = self.mgr.start_logstash_listener()
        self.assertTrue(ok)
        self.assertEqual(self.mgr.logstash_status, "LISTENING")

        # Test probe
        res = self.mgr.test_logstash_listener(timeout=1.0)
        self.assertTrue(res["success"])
        self.assertEqual(res["status"], "LISTENING")

        # Record events
        self.mgr.record_logstash_events(25)
        status = self.mgr.get_status()
        self.assertGreaterEqual(status["logstash"]["events_received"], 25)

        # Stop listener
        self.mgr.stop_logstash_listener()
        self.mgr.logstash_enabled = False
        status_after = self.mgr.get_status()
        self.assertEqual(status_after["logstash"]["status"], "DISABLED")


class TestIngestionRouterIntegration(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_ingest_router_")
        auth_dir = os.path.join(self.test_dir, "auth")
        local_store_dir = os.path.join(self.test_dir, "store")
        audit_dir = os.path.join(self.test_dir, "audit")
        ingest_dir = os.path.join(self.test_dir, "ingest")

        self.auth_mgr = AuthManager(auth_dir)
        self.ingest_mgr = IngestionManager(ingest_dir, auto_start_logstash=False)

        priv_key, pub_key = generate_keypair("ecdsa-secp256r1-sha256")
        store = LocalStore(local_store_dir)
        es = MockElasticsearchCluster()
        audit = AuditLogger(audit_dir)
        builder = EvidencePackBuilder(priv_key, pub_key)
        engine = RangeVerificationEngine(store, es, platform_pub_key_pem=pub_key)

        job_mgr = JobManager(engine, store, audit, builder, self.test_dir)
        self.router = APIRouter(self.auth_mgr, job_mgr, ingestion_manager=self.ingest_mgr)

        # Admin login
        status, _, body = self.router.handle_request(
            method="POST",
            path="/api/auth/login",
            headers={"content-type": "application/json"},
            body=json.dumps({"username": "admin", "password": "Admin123!"}).encode("utf-8")
        )
        self.assertEqual(status, 200)
        admin_res = json.loads(body.decode("utf-8"))
        self.admin_token = admin_res["token"]
        self.admin_header = {"authorization": f"Bearer {self.admin_token}", "content-type": "application/json"}

        # Auditor login
        status, _, body = self.router.handle_request(
            method="POST",
            path="/api/auth/login",
            headers={"content-type": "application/json"},
            body=json.dumps({"username": "auditor", "password": "Auditor123!"}).encode("utf-8")
        )
        self.assertEqual(status, 200)
        auditor_res = json.loads(body.decode("utf-8"))
        self.auditor_token = auditor_res["token"]
        self.auditor_header = {"authorization": f"Bearer {self.auditor_token}", "content-type": "application/json"}

    def tearDown(self):
        self.ingest_mgr.stop_logstash_listener()
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_get_ingestion_settings_endpoint(self):
        code, headers, body = self.router.handle_request("GET", "/api/settings/ingestion", self.admin_header)
        self.assertEqual(code, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertIn("kafka", data)
        self.assertIn("logstash", data)
        self.assertEqual(data["kafka"]["broker_port"], 9093)

    def test_update_ingestion_forbidden_for_auditor(self):
        payload = json.dumps({
            "kafka": {"enabled": False}
        }).encode("utf-8")

        code, _, body = self.router.handle_request("POST", "/api/settings/ingestion", self.auditor_header, body=payload)
        self.assertEqual(code, 403)
        res = json.loads(body.decode("utf-8"))
        self.assertIn("error", res)

    def test_update_ingestion_allowed_for_admin(self):
        payload = json.dumps({
            "kafka": {"enabled": True, "broker_port": 9094},
            "logstash": {"enabled": True, "listener_port": 5045}
        }).encode("utf-8")

        code, _, body = self.router.handle_request("POST", "/api/settings/ingestion", self.admin_header, body=payload)
        self.assertEqual(code, 200)
        res = json.loads(body.decode("utf-8"))
        self.assertEqual(res["kafka"]["broker_port"], 9094)
        self.assertEqual(res["logstash"]["listener_port"], 5045)

    def test_multi_integration_crud_and_health_sla(self):
        # 1. Health SLA calculation test
        from integrity_verifier.engine.ingestion_manager import compute_health
        import time

        now = 1000000.0
        # Disabled
        h_dis = compute_health({"enabled": False, "last_event_timestamp": now - 10}, current_time=now)
        self.assertEqual(h_dis["health_level"], "disabled")
        self.assertEqual(h_dis["health_status"], "⚪ Pasif")

        # < 3 minutes (e.g. 50s ago) -> Green / Healthy
        h_green = compute_health({"enabled": True, "last_event_timestamp": now - 50}, current_time=now)
        self.assertEqual(h_green["health_level"], "healthy")
        self.assertIn("Sağlıklı", h_green["health_status"])
        self.assertEqual(h_green["health_badge_class"], "badge-success")

        # 3 to 10 minutes (e.g. 350s ago) -> Yellow / Delayed
        h_yellow = compute_health({"enabled": True, "last_event_timestamp": now - 350}, current_time=now)
        self.assertEqual(h_yellow["health_level"], "delayed")
        self.assertIn("Gecikme Var", h_yellow["health_status"])
        self.assertEqual(h_yellow["health_badge_class"], "badge-warning")

        # >= 10 minutes (e.g. 700s ago) -> Red / Critical
        h_red = compute_health({"enabled": True, "last_event_timestamp": now - 700}, current_time=now)
        self.assertEqual(h_red["health_level"], "critical")
        self.assertIn("Kritik", h_red["health_status"])
        self.assertEqual(h_red["health_badge_class"], "badge-danger")

        # 2. Add 3rd Integration via API (Kafka secondary)
        add_kafka_payload = json.dumps({
            "type": "kafka",
            "name": "Sec-Ops Kafka Cluster",
            "broker_host": "10.0.0.50",
            "broker_port": 9094,
            "topic": "secops-audit",
            "security_protocol": "SASL_SSL",
            "enabled": True
        }).encode("utf-8")

        # Auditor forbidden
        c_fail, _, _ = self.router.handle_request("POST", "/api/settings/ingestion/integrations", self.auditor_header, body=add_kafka_payload)
        self.assertEqual(c_fail, 403)

        # Admin allowed
        c_ok, _, b_add = self.router.handle_request("POST", "/api/settings/ingestion/integrations", self.admin_header, body=add_kafka_payload)
        self.assertEqual(c_ok, 201)
        res_add = json.loads(b_add.decode("utf-8"))
        self.assertTrue(res_add["success"])
        added_id = res_add["integration"]["id"]
        self.assertEqual(res_add["integration"]["name"], "Sec-Ops Kafka Cluster")

        # 3. Add 4th Integration via API (Logstash secondary)
        add_ls_payload = json.dumps({
            "type": "logstash",
            "name": "Edge Gateway Logstash",
            "listener_host": "0.0.0.0",
            "listener_port": 5046,
            "protocol": "TCP_RAW",
            "enabled": True
        }).encode("utf-8")
        c_ls, _, b_ls = self.router.handle_request("POST", "/api/settings/ingestion/integrations", self.admin_header, body=add_ls_payload)
        self.assertEqual(c_ls, 201)
        res_ls = json.loads(b_ls.decode("utf-8"))
        added_ls_id = res_ls["integration"]["id"]

        # 4. GET status: should have at least 4 integrations (> 2 integrations requirement)
        c_get, _, b_get = self.router.handle_request("GET", "/api/settings/ingestion", self.admin_header)
        self.assertEqual(c_get, 200)
        data_get = json.loads(b_get.decode("utf-8"))
        self.assertGreaterEqual(len(data_get["integrations"]), 4)

        # 5. Toggle integration
        toggle_payload = json.dumps({"enabled": False}).encode("utf-8")
        c_tog, _, b_tog = self.router.handle_request("POST", f"/api/settings/ingestion/integrations/{added_id}/toggle", self.admin_header, body=toggle_payload)
        self.assertEqual(c_tog, 200)
        data_tog = json.loads(b_tog.decode("utf-8"))
        self.assertFalse(data_tog["integration"]["enabled"])

        # 6. Test integration endpoint
        c_test, _, b_test = self.router.handle_request("POST", f"/api/settings/ingestion/integrations/{added_ls_id}/test", self.admin_header)
        self.assertEqual(c_test, 200)

        # 7. Delete integration
        c_del, _, b_del = self.router.handle_request("DELETE", f"/api/settings/ingestion/integrations/{added_ls_id}", self.admin_header)
        self.assertEqual(c_del, 200)
        del_data = json.loads(b_del.decode("utf-8"))
        self.assertTrue(del_data["success"])


if __name__ == "__main__":
    unittest.main()
