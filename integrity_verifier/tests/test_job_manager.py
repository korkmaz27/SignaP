"""
Unit tests for JobManager asynchronous lifecycle, cancellation, and throttling.
"""

import os
import shutil
import tempfile
import time
import unittest

from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.engine.es_client import MockElasticsearchCluster
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.storage.local_store import LocalStore


class TestJobManager(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_jobs_")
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
            artifacts_dir=os.path.join(self.test_dir, "artifacts"),
            max_concurrent_jobs=2
        )

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_scope_estimation_and_warning(self):
        # Short range: no warning
        est_small = self.jm.estimate_scope(
            "audit", 0, "2026-09-22T10:00:00Z", "2026-09-22T10:15:00Z"
        )
        self.assertFalse(est_small["requires_warning"])
        self.assertIsNone(est_small["warning_message"])

        # Huge range (10 days = 2880 windows): triggers warning
        est_large = self.jm.estimate_scope(
            "audit", 0, "2026-09-01T00:00:00Z", "2026-09-11T00:00:00Z"
        )
        self.assertTrue(est_large["requires_warning"])
        self.assertIn("Frozen/Cold tier okuma süresi uzayabilir", est_large["warning_message"])

    def test_job_async_execution_and_completion(self):
        job = self.jm.create_job(
            username="analyst_bob",
            source="audit",
            partition=0,
            start_time="2026-09-22T10:00:00Z",
            end_time="2026-09-22T10:05:00Z"
        )
        self.assertIn(job.status, ["QUEUED", "RUNNING", "COMPLETED"])

        # Wait for completion
        for _ in range(50):
            if job.status in ["COMPLETED", "FAILED"]:
                break
            time.sleep(0.05)

        self.assertEqual(job.status, "COMPLETED")
        self.assertEqual(job.progress_percent, 100.0)
        self.assertIsNotNone(job.pdf_path)
        self.assertTrue(os.path.exists(job.pdf_path))
        self.assertIsNotNone(job.zip_path)
        self.assertTrue(os.path.exists(job.zip_path))

    def test_job_cancellation(self):
        job = self.jm.create_job(
            username="analyst_carol",
            source="audit",
            partition=0,
            start_time="2026-09-22T10:00:00Z",
            end_time="2026-09-22T10:20:00Z"
        )
        # Cancel immediately
        cancelled = self.jm.cancel_job(job.job_id, "analyst_carol")
        self.assertTrue(cancelled)
        self.assertEqual(job.status, "CANCELLED")

        # Confirm in audit log
        entries = self.audit.list_entries()
        self.assertTrue(any(e["event_type"] == "VERIFICATION_CANCELLED" for e in entries))


if __name__ == "__main__":
    unittest.main()
