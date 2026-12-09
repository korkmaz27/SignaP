"""
Unit tests for AuditReportPDFGenerator.
"""

import os
import shutil
import tempfile
import unittest

from integrity_verifier.core.crypto import generate_keypair, verify_signature
from integrity_verifier.engine.range_verifier import RangeVerificationResult, WindowVerificationDetail
from integrity_verifier.reports.pdf_generator import AuditReportPDFGenerator


class TestPDFGenerator(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_pdf_")
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")
        self.gen = AuditReportPDFGenerator(self.priv, self.pub)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_pdf_generation_and_signature(self):
        res = RangeVerificationResult(
            status="DOĞRULANDI",
            source="firewall-logs",
            partition=0,
            requested_range={"start_time": "2026-09-22T10:00:00Z", "end_time": "2026-09-22T10:15:00Z"},
            actual_verified_range={"start_time": "2026-09-22T10:00:00Z", "end_time": "2026-09-22T10:15:00Z"},
            total_windows=3,
            verified_windows_count=3,
            awaiting_seal_count=0,
            expired_retention_count=0,
            out_of_scope_periods_count=0,
            out_of_scope_events_count=0,
            authorized_alterations_count=0,
            corruption_count=0,
            access_error_count=0,
            has_critical_worm_alarm=False,
            windows=[
                WindowVerificationDetail("win-0", "firewall-logs", 0, 0, "2026-09-22T10:00:00Z", "2026-09-22T10:05:00Z", "DOĞRULANDI", 50, 1, "MATCH"),
                WindowVerificationDetail("win-1", "firewall-logs", 0, 1, "2026-09-22T10:05:00Z", "2026-09-22T10:10:00Z", "DOĞRULANDI", 75, 1, "MATCH"),
                WindowVerificationDetail("win-2", "firewall-logs", 0, 2, "2026-09-22T10:10:00Z", "2026-09-22T10:15:00Z", "DOĞRULANDI", 60, 1, "MATCH")
            ]
        )

        pdf_path = os.path.join(self.test_dir, "report.pdf")
        pdf_bytes, sig_hex = self.gen.generate_report_pdf(res, "sec_officer", pdf_path)

        self.assertTrue(os.path.exists(pdf_path))
        self.assertTrue(os.path.exists(pdf_path + ".sig"))

        # Must start with standard PDF header
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", pdf_bytes)

        # Verify platform signature over PDF bytes
        valid = verify_signature(pdf_bytes, sig_hex, self.pub, "ecdsa-secp256r1-sha256")
        self.assertTrue(valid)


if __name__ == "__main__":
    unittest.main()
