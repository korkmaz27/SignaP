"""
Unit tests for AuditLogger.
"""

import os
import shutil
import tempfile
import unittest
from integrity_verifier.reports.audit_logger import AuditLogger


class TestAuditLogger(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_audit_")
        self.logger = AuditLogger(self.test_dir)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_log_verification_completed(self):
        entry = self.logger.log_verification_completed(
            username="analyst1",
            source="audit-stream",
            partition=0,
            requested_range={"start_time": "2026-09-22T10:00:00Z", "end_time": "2026-09-22T11:00:00Z"},
            actual_range={"start_time": "2026-09-22T10:00:00Z", "end_time": "2026-09-22T11:00:00Z"},
            result_status="DOĞRULANDI",
            artifacts=["report.pdf", "evidence_pack.zip"]
        )
        self.assertEqual(entry["event_type"], "VERIFICATION_COMPLETED")
        self.assertEqual(len(entry["downloaded_artifacts"]), 2)

        entries = self.logger.list_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["username"], "analyst1")

    def test_log_verification_cancelled_has_no_artifacts(self):
        # Cancelled jobs must produce no artifacts
        entry = self.logger.log_verification_cancelled(
            username="analyst2",
            source="audit-stream",
            partition=1,
            requested_range={"start_time": "2026-09-22T10:00:00Z", "end_time": "2026-09-22T11:00:00Z"},
            reason="User aborted"
        )
        self.assertEqual(entry["event_type"], "VERIFICATION_CANCELLED")
        self.assertEqual(entry["downloaded_artifacts"], [])

        entries = self.logger.list_entries()
        self.assertEqual(entries[-1]["result_status"], "CANCELLED")

    def test_log_authorized_alteration(self):
        entry = self.logger.log_authorized_alteration(
            username="dpo_officer",
            alteration_id="alt-099",
            alteration_type="KVKK_ANONYMIZATION",
            group_id="group-1",
            affected_event_count=5,
            justification="GDPR Article 17 Erasure"
        )
        self.assertEqual(entry["event_type"], "AUTHORIZED_ALTERATION_RECORDED")
        self.assertEqual(entry["affected_event_count"], 5)


if __name__ == "__main__":
    unittest.main()
