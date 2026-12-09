"""
Unit tests for S3 WORM storage, compliance locks, and offline queue recovery.
"""

import os
import shutil
import tempfile
import unittest
from integrity_verifier.storage.worm_store import MockWORMStore
from integrity_verifier.storage.sync_queue import PersistentSyncQueue, S3SyncWorker


class TestS3Sync(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_s3_sync_")
        self.queue = PersistentSyncQueue(os.path.join(self.test_dir, "queue"))
        self.worm = MockWORMStore()
        self.worker = S3SyncWorker(self.queue, self.worm)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_successful_worm_sync(self):
        # Enqueue 3 records
        self.queue.enqueue("groups/grp1.json", b'{"id":"grp1"}', "group", "grp1")
        self.queue.enqueue("windows/win1.json", b'{"id":"win1"}', "window", "win1")
        self.queue.enqueue("epochs/ep1.json", b'{"id":"ep1"}', "epoch", "ep1")

        self.assertEqual(self.queue.get_queue_length(), 3)

        # Worker syncs
        synced = self.worker.sync_batch(max_items=10)
        self.assertEqual(synced, 3)
        self.assertEqual(self.queue.get_queue_length(), 0)

        # Verify objects exist in WORM
        self.assertTrue(self.worm.exists("groups/grp1.json"))
        self.assertEqual(self.worm.get_object("groups/grp1.json"), b'{"id":"grp1"}')

    def test_worm_compliance_immutability(self):
        # Put an object once
        self.worm.put_object("groups/grp1.json", b"original")

        # Attempting to overwrite MUST raise PermissionError (compliance mode lock)
        with self.assertRaises(PermissionError):
            self.worm.put_object("groups/grp1.json", b"tampered")

    def test_offline_queueing_and_recovery(self):
        # Simulate S3 network outage
        self.worm.set_network_failure(True)

        # Enqueue records while S3 is unreachable
        self.queue.enqueue("groups/offline1.json", b"data1", "group", "offline1")
        self.queue.enqueue("groups/offline2.json", b"data2", "group", "offline2")

        # Worker tries to sync, fails gracefully, leaves items in queue
        synced = self.worker.sync_batch(max_items=10)
        self.assertEqual(synced, 0)
        self.assertEqual(self.queue.get_queue_length(), 2)

        # Network connection restored
        self.worm.set_network_failure(False)

        # Next sync batch successfully drains the queue
        synced_after = self.worker.sync_batch(max_items=10)
        self.assertEqual(synced_after, 2)
        self.assertEqual(self.queue.get_queue_length(), 0)
        self.assertTrue(self.worm.exists("groups/offline1.json"))
        self.assertTrue(self.worm.exists("groups/offline2.json"))


if __name__ == "__main__":
    unittest.main()
