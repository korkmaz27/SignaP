"""Outside demo mode a missing or broken Elasticsearch connection must never yield a successful verification."""

import json
import os
import shutil
import tempfile
import unittest

from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.api.router import APIRouter
from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.engine.es_client import (
    ElasticsearchAccessException, ElasticsearchClient, MockElasticsearchCluster, UnconfiguredElasticsearchClient)
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.tests.test_live_sealer import Clock, SRC, T0, iso, make_events
from integrity_verifier.sealer.live import LiveSealer


class TestFailClosed(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")
        self.store = LocalStore(os.path.join(self.tmp, "store"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _router(self, es, demo_mode):
        engine = RangeVerificationEngine(local_store=self.store, es_client=es, platform_pub_key_pem=self.pub)
        jm = JobManager(engine=engine, local_store=self.store, audit_logger=AuditLogger(os.path.join(self.tmp, "audit")),
                        evidence_pack_builder=EvidencePackBuilder(self.priv, self.pub),
                        artifacts_dir=os.path.join(self.tmp, "art"))
        return APIRouter(AuthManager(os.path.join(self.tmp, "auth")), jm, es_client=es, demo_mode=demo_mode), engine

    def test_unconfigured_client_makes_verification_fail(self):
        clock = Clock(T0 + 10)
        s = LiveSealer(os.path.join(self.tmp, "store"), os.path.join(self.tmp, "st"), self.priv, self.pub, clock=clock)
        s.ingest(make_events(0, 0, 100))
        clock.t = T0 + 310
        s.tick()
        engine = RangeVerificationEngine(local_store=self.store, es_client=UnconfiguredElasticsearchClient(),
                                         platform_pub_key_pem=self.pub)
        with self.assertRaises(ElasticsearchAccessException):
            engine.verify_range(SRC, 0, iso(T0), iso(T0 + 300))

    def test_production_router_without_es_uses_unconfigured_client(self):
        router, engine = self._router(UnconfiguredElasticsearchClient(), demo_mode=False)
        self.assertEqual(router.es_client_mode(), "unconfigured")
        self.assertIsInstance(engine.es_client, UnconfiguredElasticsearchClient)
        code, _, body = router._handle_get_elasticsearch_settings()
        self.assertEqual(json.loads(body)["active_client"], "unconfigured")

    def test_disabling_es_in_production_does_not_fall_back_to_mock(self):
        router, engine = self._router(UnconfiguredElasticsearchClient(), demo_mode=False)
        router.es_settings.update({"enabled": True, "endpoint": "https://127.0.0.1:1", "auth_type": "api_key", "api_key": "x"})
        router._sync_es_client_from_settings()
        self.assertIsInstance(engine.es_client, ElasticsearchClient)
        router.es_settings["enabled"] = False
        router._sync_es_client_from_settings()
        self.assertIsInstance(engine.es_client, UnconfiguredElasticsearchClient)
        self.assertNotIsInstance(engine.es_client, MockElasticsearchCluster)

    def test_demo_mode_keeps_mock(self):
        router, engine = self._router(MockElasticsearchCluster(), demo_mode=None)
        self.assertTrue(router.demo_mode)
        self.assertEqual(router.es_client_mode(), "demo-mock")


if __name__ == "__main__":
    unittest.main()
