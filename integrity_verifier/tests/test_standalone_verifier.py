"""
Integration & Scenario Tests for Standalone Offline Verifier (verify.py).
Tests all acceptance criteria for Phase 1.
"""

import os
import shutil
import tempfile
import unittest
from integrity_verifier.tests.builder import create_synthetic_pack
from integrity_verifier.verifier.verify import EvidencePackVerifier


class TestStandaloneVerifier(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_pack_")

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_valid_pack_raw_mode(self):
        pack_dir = os.path.join(self.test_dir, "valid_raw")
        create_synthetic_pack(pack_dir, dataset_mode="raw", event_count=15)

        verifier = EvidencePackVerifier(pack_dir)
        res = verifier.verify_all()
        self.assertEqual(res["status"], "DOĞRULANDI")
        self.assertEqual(res["details"]["error_count"], 0)

    def test_valid_pack_fields_mode(self):
        pack_dir = os.path.join(self.test_dir, "valid_fields")
        create_synthetic_pack(pack_dir, dataset_mode="fields", event_count=20)

        verifier = EvidencePackVerifier(pack_dir)
        res = verifier.verify_all()
        self.assertEqual(res["status"], "DOĞRULANDI")
        self.assertEqual(res["details"]["error_count"], 0)

    def test_kafka_transaction_offset_gaps(self):
        # Transaction aborts cause offset gaps (e.g. 1004 -> 1008).
        # System must NOT report corruption because event_ids_hash and event_count match!
        pack_dir = os.path.join(self.test_dir, "offset_gap")
        create_synthetic_pack(pack_dir, dataset_mode="raw", event_count=10, offset_gap=True)

        verifier = EvidencePackVerifier(pack_dir)
        res = verifier.verify_all()
        self.assertEqual(res["status"], "DOĞRULANDI")
        self.assertEqual(res["details"]["error_count"], 0)

    def test_tampered_event_detected(self):
        # A single event payload changed -> Group Merkle root mismatch -> BOZULMA TESPİT EDİLDİ
        pack_dir = os.path.join(self.test_dir, "tampered_event")
        create_synthetic_pack(pack_dir, dataset_mode="raw", event_count=10, tamper_event=True)

        verifier = EvidencePackVerifier(pack_dir)
        res = verifier.verify_all()
        self.assertEqual(res["status"], "BOZULMA TESPİT EDİLDİ")
        self.assertGreater(res["details"]["error_count"], 0)
        self.assertTrue(any("Merkle kökü uyuşmazlığı" in err for err in res["errors"]))

    def test_tampered_window_chain_detected(self):
        # Window chain broken (prev_window_root altered) -> BOZULMA TESPİT EDİLDİ
        pack_dir = os.path.join(self.test_dir, "tampered_chain")
        create_synthetic_pack(pack_dir, dataset_mode="raw", event_count=10, tamper_chain=True)

        verifier = EvidencePackVerifier(pack_dir)
        res = verifier.verify_all()
        self.assertEqual(res["status"], "BOZULMA TESPİT EDİLDİ")
        self.assertTrue(any("zincir kopukluğu" in err for err in res["errors"]))

    def test_tampered_signature_detected(self):
        # Platform signature corrupted -> BOZULMA TESPİT EDİLDİ
        pack_dir = os.path.join(self.test_dir, "tampered_sig")
        create_synthetic_pack(pack_dir, dataset_mode="raw", event_count=10, tamper_signature=True)

        verifier = EvidencePackVerifier(pack_dir)
        res = verifier.verify_all()
        self.assertEqual(res["status"], "BOZULMA TESPİT EDİLDİ")
        self.assertTrue(any("İmza" in err or "İMZASI" in err for err in res["errors"]))

    def test_authorized_alteration(self):
        # Legally authorized alteration present and signed -> "DOĞRULANDI (Yetkili Değişiklikler İçeriyor)"
        pack_dir = os.path.join(self.test_dir, "authorized_alt")
        create_synthetic_pack(
            pack_dir,
            dataset_mode="raw",
            event_count=10,
            include_authorized_alteration=True
        )

        verifier = EvidencePackVerifier(pack_dir)
        res = verifier.verify_all()
        self.assertEqual(res["status"], "DOĞRULANDI (Yetkili Değişiklikler İçeriyor)")
        self.assertEqual(res["details"]["authorized_alterations_count"], 1)
        self.assertEqual(res["details"]["error_count"], 0)


if __name__ == "__main__":
    unittest.main()
