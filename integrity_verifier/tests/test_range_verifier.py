"""
Unit and Scenario tests for RangeVerificationEngine.
"""

from datetime import datetime, timezone
import json
import os
import shutil
import tempfile
import unittest

from integrity_verifier.core.crypto import generate_keypair, sign_bytes
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import (
    GroupRecord, WindowRecord, AuthorizedAlterationRecord,
    GENESIS_WINDOW_ROOT, compute_window_root
)
from integrity_verifier.engine.es_client import MockElasticsearchCluster
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.storage.worm_store import MockWORMStore


class TestRangeVerifier(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_range_")
        self.store = LocalStore(os.path.join(self.test_dir, "local"))
        self.worm = MockWORMStore()
        self.es = MockElasticsearchCluster()
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")

        self.engine = RangeVerificationEngine(
            local_store=self.store,
            es_client=self.es,
            platform_pub_key_pem=self.pub,
            worm_store=self.worm,
            window_duration_seconds=300.0 # 5 minutes
        )

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def _setup_sealed_window(self, source="audit", partition=0, win_idx=0, start_iso="2026-09-22T10:00:00Z", end_iso="2026-09-22T10:05:00Z", count=10):
        # Generate events
        events = []
        tree = MerkleTree()
        for i in range(count):
            seq = 1000 + i
            ev_doc = {
                "@timestamp": start_iso,
                "integrity": {"source": f"{source}:{partition}", "seq": seq, "ingested": start_iso},
                "event": {"original": f"login event {i}"}
            }
            self.es.add_document(ev_doc)
            tree.add_leaf(ev_doc["event"]["original"].encode("utf-8"))

        event_ids = [str(1000 + i) for i in range(count)]
        from integrity_verifier.core.canonical import canonicalize
        from integrity_verifier.core.crypto import compute_hash
        ids_hash = compute_hash(canonicalize(event_ids), "sha256")

        grp = GroupRecord(
            group_id=f"{source}-{partition}-grp{win_idx}",
            source=source,
            partition=partition,
            first_offset=1000,
            last_offset=1000 + count - 1,
            event_count=count,
            event_ids_hash=ids_hash,
            group_merkle_root=tree.root_hex,
            created_at=start_iso
        )
        self.store.save_group(grp)

        # Store in WORM
        worm_key = f"groups/{source}/{partition}/{grp.group_id}.json"
        self.worm.put_object(worm_key, json.dumps(grp.to_dict()).encode("utf-8"))

        # Window
        win_tree = MerkleTree()
        win_tree.add_leaf(bytes.fromhex(grp.group_merkle_root))
        groups_root = win_tree.root_hex

        meta = {
            "source": source,
            "partition": partition,
            "window_index": win_idx,
            "start_time": start_iso,
            "end_time": end_iso,
            "first_offset": 1000,
            "last_offset": 1000 + count - 1,
            "event_count": count,
            "group_count": 1,
            "hash_algo": "sha256",
            "param_version": 1
        }
        wroot = compute_window_root(groups_root, GENESIS_WINDOW_ROOT, meta)
        sig = sign_bytes(bytes.fromhex(wroot), self.priv, "ecdsa-secp256r1-sha256")

        win = WindowRecord(
            window_id=f"{source}-{partition}-win{win_idx}",
            source=source,
            partition=partition,
            window_index=win_idx,
            start_time=start_iso,
            end_time=end_iso,
            first_offset=1000,
            last_offset=1000 + count - 1,
            event_count=count,
            group_count=1,
            group_roots=[grp.group_merkle_root],
            groups_merkle_root=groups_root,
            prev_window_root=GENESIS_WINDOW_ROOT,
            window_root=wroot,
            platform_signature=sig
        )
        self.store.save_window(win)
        return grp, win

    def test_range_alignment(self):
        # 10:02 to 10:08 must expand to 10:00:00 to 10:10:00
        aligned_s, aligned_e = self.engine.align_range_to_windows(
            "2026-09-22T10:02:00Z",
            "2026-09-22T10:08:00Z"
        )
        self.assertEqual(aligned_s.strftime("%Y-%m-%dT%H:%M:%SZ"), "2026-09-22T10:00:00Z")
        self.assertEqual(aligned_e.strftime("%Y-%m-%dT%H:%M:%SZ"), "2026-09-22T10:10:00Z")

    def test_clean_range_verification(self):
        self._setup_sealed_window()

        res = self.engine.verify_range(
            source="audit",
            partition=0,
            requested_start_time="2026-09-22T10:01:00Z",
            requested_end_time="2026-09-22T10:04:00Z"
        )
        self.assertEqual(res.status, "DOĞRULANDI")
        self.assertEqual(res.corruption_count, 0)
        self.assertEqual(res.verified_windows_count, 1)

    def test_worm_mismatch_critical_alarm(self):
        grp, _ = self._setup_sealed_window()

        # Tamper local group record in platform DB
        grp.group_merkle_root = "0" * 64
        self.store.save_group(grp)

        res = self.engine.verify_range(
            source="audit",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        self.assertEqual(res.status, "BOZULMA TESPİT EDİLDİ")
        self.assertTrue(res.has_critical_worm_alarm)

    def test_authorized_alteration_reconciliation(self):
        grp, _ = self._setup_sealed_window()

        # Register authorized alteration
        orig_msg = self.es.documents[0]["event"]["original"]
        self.es.documents[0]["event"]["original"] = "REDACTED_BY_KVKK"

        alt = AuthorizedAlterationRecord(
            alteration_id="alt-001",
            author="dpo@company.com",
            timestamp="2026-09-22T10:04:00Z",
            affected_event_ids=["audit:0:1000"],
            alteration_type="KVKK_ANONYMIZATION",
            legal_or_operational_justification="Art. 17 GDPR Erasure",
            group_id=grp.group_id,
            platform_signature="",
            original_event_hashes={"audit:0:1000": orig_msg.encode().hex()}
        )
        alt.platform_signature = sign_bytes(alt.get_signable_data(), self.priv, "ecdsa-secp256r1-sha256")
        self.store.save_alteration(alt)

        res = self.engine.verify_range(
            source="audit",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        self.assertEqual(res.status, "DOĞRULANDI (YETKİLİ DEĞİŞİKLİKLER İÇERİYOR)")
        self.assertEqual(res.authorized_alterations_count, 1)
        self.assertEqual(res.corruption_count, 0)

    def test_unauthorized_tampering_fails(self):
        self._setup_sealed_window()

        # Tamper event in Elastic without authorized alteration record
        self.es.documents[0]["event"]["original"] = "TAMPERED_BY_ATTACKER"

        res = self.engine.verify_range(
            source="audit",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        self.assertEqual(res.status, "BOZULMA TESPİT EDİLDİ")
        self.assertGreater(res.corruption_count, 0)

    def test_downtime_period_and_out_of_scope_events(self):
        # Add out-of-scope event (without integrity field)
        self.es.add_document({
            "@timestamp": "2026-09-22T10:03:00Z",
            "message": "untracked log directly into elastic"
        })

        # Don't create window record in store for [10:05 - 10:10) -> simulates platform downtime
        res = self.engine.verify_range(
            source="audit",
            partition=0,
            requested_start_time="2026-09-22T10:05:00Z",
            requested_end_time="2026-09-22T10:10:00Z"
        )
        # Should be KISMEN DOĞRULANDI because of out of scope period
        self.assertEqual(res.status, "KISMEN DOĞRULANDI")
        self.assertEqual(res.out_of_scope_periods_count, 1)

    def test_future_range_is_not_reported_as_verified(self):
        res = self.engine.verify_range(
            source="audit", partition=0,
            requested_start_time="2099-01-01T13:00:00Z",
            requested_end_time="2099-01-01T13:15:00Z"
        )
        self.assertEqual(res.awaiting_seal_count, 3)
        self.assertEqual(res.status, "DOĞRULANACAK MÜHÜR YOK")


if __name__ == "__main__":
    unittest.main()
