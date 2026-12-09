"""
Unit tests for Domain Data Models and Chaining Formulas.
"""

import unittest
from integrity_verifier.core.models import (
    GroupRecord, WindowRecord, EpochRecord, AuthorizedAlterationRecord,
    GENESIS_WINDOW_ROOT, GENESIS_EPOCH_ROOT, compute_window_root, compute_epoch_root
)


class TestModels(unittest.TestCase):

    def test_group_record_serialization(self):
        grp = GroupRecord(
            group_id="topic-0-grp1",
            source="topic",
            partition=0,
            first_offset=0,
            last_offset=999,
            event_count=1000,
            event_ids_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            group_merkle_root="a" * 64,
            created_at="2026-09-22T10:00:00Z"
        )
        d = grp.to_dict()
        self.assertEqual(d["group_id"], "topic-0-grp1")
        grp2 = GroupRecord.from_dict(d)
        self.assertEqual(grp, grp2)

    def test_window_record_chaining(self):
        w1 = WindowRecord(
            window_id="w-0",
            source="topic",
            partition=0,
            window_index=0,
            start_time="2026-09-22T10:00:00Z",
            end_time="2026-09-22T10:05:00Z",
            first_offset=0,
            last_offset=100,
            event_count=101,
            group_count=1,
            group_roots=["a" * 64],
            groups_merkle_root="b" * 64,
            prev_window_root=GENESIS_WINDOW_ROOT,
            window_root=""
        )
        w1.window_root = w1.compute_root()
        self.assertTrue(len(w1.window_root) == 64)

        # Window 2 chains to Window 1
        w2 = WindowRecord(
            window_id="w-1",
            source="topic",
            partition=0,
            window_index=1,
            start_time="2026-09-22T10:05:00Z",
            end_time="2026-09-22T10:10:00Z",
            first_offset=101,
            last_offset=200,
            event_count=100,
            group_count=1,
            group_roots=["c" * 64],
            groups_merkle_root="d" * 64,
            prev_window_root=w1.window_root,
            window_root=""
        )
        w2.window_root = w2.compute_root()
        self.assertEqual(w2.prev_window_root, w1.window_root)

    def test_epoch_record_chaining(self):
        ep1 = EpochRecord(
            epoch_id="epoch-0",
            epoch_index=0,
            start_time="2026-09-22T10:00:00Z",
            end_time="2026-09-22T11:00:00Z",
            window_roots=["wroot1" * 8],
            epoch_merkle_root="emerkle1" * 8,
            prev_epoch_root=GENESIS_EPOCH_ROOT,
            epoch_root="",
            platform_signature="sig1"
        )
        ep1.epoch_root = ep1.compute_root()
        self.assertTrue(len(ep1.epoch_root) == 64)

    def test_authorized_alteration_signable_data(self):
        alt = AuthorizedAlterationRecord(
            alteration_id="alt-1",
            author="admin",
            timestamp="2026-09-22T10:00:00Z",
            affected_event_ids=["topic:0:100"],
            alteration_type="KVKK_ANONYMIZATION",
            legal_or_operational_justification="Art. 17 GDPR",
            group_id="grp-1",
            platform_signature="sig"
        )
        signable = alt.get_signable_data()
        self.assertIsInstance(signable, bytes)
        self.assertIn(b"KVKK_ANONYMIZATION", signable)


if __name__ == "__main__":
    unittest.main()
