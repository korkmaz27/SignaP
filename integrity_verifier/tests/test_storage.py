"""
Unit tests for LocalStore and PersistentSyncQueue.
"""

import os
import shutil
import tempfile
import time
import unittest
from integrity_verifier.core.models import GroupRecord, WindowRecord, EpochRecord, GENESIS_WINDOW_ROOT, GENESIS_EPOCH_ROOT
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.storage.sync_queue import PersistentSyncQueue


class TestStorage(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_storage_")
        self.store = LocalStore(os.path.join(self.test_dir, "local"))
        self.queue = PersistentSyncQueue(os.path.join(self.test_dir, "queue"))

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_local_store_atomic_operations(self):
        grp = GroupRecord(
            group_id="grp-1",
            source="audit",
            partition=0,
            first_offset=10,
            last_offset=20,
            event_count=11,
            event_ids_hash="e3b0c442",
            group_merkle_root="a" * 64,
            created_at="2026-09-22T10:00:00Z"
        )
        saved_path = self.store.save_group(grp)
        self.assertTrue(os.path.exists(saved_path))

        # Retrieve
        loaded = self.store.get_group("audit", 0, "grp-1")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.group_id, "grp-1")
        self.assertEqual(loaded.event_count, 11)

    def test_sync_queue_fifo_order(self):
        # Enqueue 5 items
        for i in range(5):
            self.queue.enqueue(
                key=f"item_{i}.json",
                data=f"data_{i}".encode("utf-8"),
                item_type="test",
                item_id=f"id_{i}"
            )
            time.sleep(0.005) # small sleep to ensure strictly increasing timestamps

        self.assertEqual(self.queue.get_queue_length(), 5)

        pending = self.queue.list_pending(limit=10)
        self.assertEqual(len(pending), 5)
        self.assertEqual([p.item_id for p in pending], [f"id_{i}" for i in range(5)])

        # Remove first two
        self.queue.remove(pending[0])
        self.queue.remove(pending[1])
        self.assertEqual(self.queue.get_queue_length(), 3)

        remaining = self.queue.list_pending(limit=10)
        self.assertEqual([p.item_id for p in remaining], ["id_2", "id_3", "id_4"])

    def test_queue_alert_conditions(self):
        # Enqueue items
        for i in range(3):
            self.queue.enqueue(
                key=f"item_{i}.json",
                data=b"test",
                item_type="test",
                item_id=f"id_{i}"
            )

        # 1. No alert when thresholds not exceeded
        has_alert, msg = self.queue.check_alert_conditions(max_length=5, max_age_seconds=60)
        self.assertFalse(has_alert)
        self.assertIsNone(msg)

        # 2. Length threshold exceeded
        has_alert, msg = self.queue.check_alert_conditions(max_length=2, max_age_seconds=60)
        self.assertTrue(has_alert)
        self.assertIn("bekleyen kayıt sayısı eşiği aştı", msg)

        # 3. Age threshold exceeded
        has_alert, msg = self.queue.check_alert_conditions(max_length=10, max_age_seconds=0.0)
        self.assertTrue(has_alert)
        self.assertIn("en eski kaydın yaşı eşiği aştı", msg)


if __name__ == "__main__":
    unittest.main()
