"""
Unit Tests for Elasticsearch Integration and Search API.
Covers single target configuration, REST API settings, test connection,
and KQL / free-text search functionality used by 'Arama & Kısayol'.
"""

from datetime import datetime, timezone
import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.api.router import APIRouter
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.engine.es_client import ElasticsearchAccessException, MockElasticsearchCluster, ElasticsearchClient
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.core.crypto import generate_keypair


class TestElasticsearchIntegration(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_es_integ_")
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
        self.router = APIRouter(self.auth, self.jm, es_client=self.es)

        # Populate sample documents in mock ES
        for i in range(10):
            ts = f"2026-09-22T10:0{i}:00Z"
            self.es.add_document({
                "@timestamp": ts,
                "logappend_time": ts,
                "_offset": i,
                "integrity": {
                    "source": "audit-events:0",
                    "seq": i,
                    "ingested": ts
                },
                "event": {
                    "original": f"User sys_admin logged in action_code_{i} status SUCCESS at offset {i}"
                }
            })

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
        return json.loads(body.decode("utf-8"))["token"]

    def test_get_elasticsearch_settings(self):
        token = self._login()
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/api/settings/elasticsearch",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["enabled"])
        self.assertEqual(data["auth_type"], "api_key")
        self.assertIn("endpoint", data)
        self.assertIn("index_pattern", data)
        self.assertEqual(data["status"], "DISCONNECTED")

    def test_update_elasticsearch_settings_admin_only(self):
        # Create non-admin auditor user
        self.auth.create_user("auditor1", "AuditorPass1!", roles=["auditor"])
        auditor_token = self._login("auditor1", "AuditorPass1!")

        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/settings/elasticsearch",
            headers={"authorization": f"Bearer {auditor_token}", "content-type": "application/json"},
            body=json.dumps({"enabled": False}).encode("utf-8")
        )
        self.assertEqual(status, 403)

        # Admin can update
        admin_token = self._login()
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/settings/elasticsearch",
            headers={"authorization": f"Bearer {admin_token}", "content-type": "application/json"},
            body=json.dumps({
                "enabled": False,
                "endpoint": "https://es-prod.kurum.local:9200",
                "auth_type": "api_key",
                "api_key": "custom_api_key_secret",
                "index_pattern": "prod-logs*"
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["enabled"])
        self.assertEqual(data["endpoint"], "https://es-prod.kurum.local:9200")
        self.assertEqual(data["status"], "DISABLED")

    def test_test_connection_endpoint(self):
        token = self._login()
        # 1. Invalid unreachable endpoint must fail (real connection test)
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/settings/elasticsearch/test",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "endpoint": "http://127.0.0.1:59999",
                "auth_type": "api_key",
                "api_key": "wrong_key"
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["success"])
        self.assertEqual(data["status"], "DISCONNECTED")
        self.assertIn("error", data)

        # 2. Empty endpoint must fail
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/settings/elasticsearch/test",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "endpoint": "",
                "auth_type": "api_key"
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["success"])

        # 3. Mock test flag returns mock connection
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/settings/elasticsearch/test",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "endpoint": "mock://cluster",
                "_test_mock": True
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertEqual(data["status"], "CONNECTED")

    def test_search_query_success_and_filtering(self):
        token = self._login()
        # Enable ES for query testing
        self.router.es_settings["enabled"] = True
        # Search all
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/elasticsearch/search",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "source": "audit-events",
                "query": "status: SUCCESS",
                "size": 20
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertEqual(data["total"], 10)
        self.assertEqual(len(data["hits"]), 10)

        # Search specific term
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/elasticsearch/search",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "source": "audit-events",
                "query": "action_code_3",
                "size": 20
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["hits"][0]["offset"], 3)
        self.assertIn("action_code_3", data["hits"][0]["payload"])

    def test_search_when_elasticsearch_disabled(self):
        admin_token = self._login()
        # Disable ES
        self.router.handle_request(
            method="POST",
            path="/api/settings/elasticsearch",
            headers={"authorization": f"Bearer {admin_token}", "content-type": "application/json"},
            body=json.dumps({"enabled": False}).encode("utf-8")
        )

        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/elasticsearch/search",
            headers={"authorization": f"Bearer {admin_token}", "content-type": "application/json"},
            body=json.dumps({"source": "audit-events", "query": ""}).encode("utf-8")
        )
        self.assertEqual(status, 400)
        data = json.loads(body.decode("utf-8"))
        self.assertIn("devre disidir", data["error"])

    def test_list_indices_endpoint_disabled_and_enabled(self):
        token = self._login()
        # Disabled by default
        status, headers, body = self.router.handle_request(
            method="GET",
            path="/api/elasticsearch/indices",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["success"])
        self.assertFalse(data["enabled"])
        self.assertEqual(data["indices"], [])

        # Enable and add docs across multiple indices
        self.router.es_settings["enabled"] = True
        self.es.add_document({
            "_index": "firewall-2026.12",
            "@timestamp": "2026-12-04T10:00:00Z",
            "_offset": 100,
            "integrity": {"source": "firewall:0", "seq": 100},
            "event": {"original": "DENY TCP 10.0.0.5:443"}
        })
        self.es.add_document({
            "_index": ".kibana_system",
            "@timestamp": "2026-12-04T10:01:00Z",
            "_offset": 101,
            "event": {"original": "internal doc"}
        })

        status, headers, body = self.router.handle_request(
            method="GET",
            path="/api/elasticsearch/indices",
            headers={"authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertTrue(data["enabled"])
        names = [item["name"] for item in data["indices"]]
        self.assertIn("audit-events", names)
        self.assertIn("firewall-2026.12", names)
        self.assertNotIn(".kibana_system", names)

    def test_search_with_selected_index_and_wildcard_source(self):
        token = self._login()
        self.router.es_settings["enabled"] = True
        self.es.add_document({
            "_index": "nginx-access-2026.12",
            "@timestamp": "2026-12-04T11:00:00Z",
            "_offset": 200,
            "integrity": {"source": "nginx:0", "seq": 200},
            "event": {"original": "GET /health 200 OK"}
        })

        # Query specifically on nginx-access-2026.12 with wildcard source
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/elasticsearch/search",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "index": "nginx-access-2026.12",
                "source": "*",
                "query": "health",
                "size": 20
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertEqual(data["index"], "nginx-access-2026.12")
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["hits"][0]["index"], "nginx-access-2026.12")
        self.assertIn("GET /health", data["hits"][0]["payload"])

        # Querying another index should not return nginx doc
        status, headers, body = self.router.handle_request(
            method="POST",
            path="/api/elasticsearch/search",
            headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
            body=json.dumps({
                "index": "audit-events*",
                "source": "*",
                "query": "health",
                "size": 20
            }).encode("utf-8")
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["total"], 0)

    def test_http_es_client_list_indices_and_search_target_encoding(self):
        from unittest.mock import patch

        client = ElasticsearchClient(endpoint_url="https://es.example.local:9200", api_key="testkey")

        def fake_request(method, path, body=None, timeout=None):
            if path.startswith("_cat/indices"):
                return [
                    {"index": ".internal-meta", "health": "green", "status": "open", "docs.count": "5", "store.size": "10kb"},
                    {"index": "logs-app-2026", "health": "green", "status": "open", "docs.count": "420", "store.size": "1.5mb"},
                    {"index": "security-2026", "health": "yellow", "status": "open", "docs.count": "12", "store.size": "64kb"}
                ]
            if path == "_data_stream":
                return {
                    "data_streams": [
                        {"name": ".logs-deprecation", "status": "GREEN", "system": True},
                        {"name": "logs-generic-default", "status": "GREEN", "system": False}
                    ]
                }
            if path.endswith("/_search"):
                return {
                    "hits": {
                        "total": {"value": 1},
                        "hits": [{"_index": "logs-app-2026", "_source": {"@timestamp": "2026-12-04T12:00:00Z"}}]
                    }
                }
            return {}

        with patch.object(client, "_http_request", side_effect=fake_request) as mock_req:
            indices = client.list_indices()
            names = [i["name"] for i in indices]
            self.assertEqual(names, ["logs-app-2026", "logs-generic-default", "security-2026"])
            by_name = {i["name"]: i for i in indices}
            self.assertEqual(by_name["logs-app-2026"]["docs_count"], 420)
            self.assertEqual(by_name["logs-generic-default"]["type"], "data_stream")

            res = client.search_query(target="logs-app-*, security-2026", query_text="error", source_filter="*")
            self.assertEqual(res["total"], 1)
            last_call = mock_req.call_args_list[-1]
            self.assertEqual(last_call.args[0], "POST")
            self.assertEqual(last_call.args[1], "logs-app-*,security-2026/_search")
            self.assertEqual(last_call.args[2]["sort"], [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}])

    def test_search_text_is_kql_with_lucene_fallback(self):
        client = ElasticsearchClient(endpoint_url="http://127.0.0.1:9200")
        q = 'agent.name : "fleet-01 and co" and data_stream.dataset : ("a" or "b") and not integrity.seq : *'
        sent = []

        def old_es(method, path, body=None, timeout=None):
            sent.append(json.loads(json.dumps(body)))
            if "kql" in json.dumps(body):
                raise ElasticsearchAccessException("Elasticsearch Hatası (HTTP 400): unknown query [kql]")
            return {"hits": {"total": {"value": 10000, "relation": "gte"}, "hits": []}}

        with patch.object(client, "_http_request", side_effect=old_es):
            res = client.search_query(query_text=q)
        self.assertTrue(res["total_is_lower_bound"])
        self.assertEqual(sent[0]["query"]["bool"]["must"][0]["kql"]["query"], q)
        self.assertEqual(sent[1]["query"]["bool"]["must"][0]["query_string"], {
            "query": 'agent.name:"fleet-01 and co" AND data_stream.dataset:("a" OR "b") AND NOT integrity.seq:*',
            "default_operator": "AND"})

        with patch.object(client, "_http_request", side_effect=ElasticsearchAccessException("line 1:3: syntax")):
            with self.assertRaises(ElasticsearchAccessException):
                client.search_query(query_text="a :")


if __name__ == "__main__":
    unittest.main()
