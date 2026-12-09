"""
Integration and Unit tests for SealerService and its managers.
"""

import json
import os
import shutil
import tempfile
import time
import unittest
from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.core.models import GENESIS_WINDOW_ROOT, GENESIS_EPOCH_ROOT
from integrity_verifier.sealer.config import SealerConfig, VersionedConfigManager
from integrity_verifier.sealer.consumer import KafkaRecord, ReplayKafkaConsumer
from integrity_verifier.sealer.service import SealerService
from integrity_verifier.storage.local_store import LocalStore


class TestSealer(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_sealer_")
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_group_count_limit_sealing(self):
        # Configure group max events = 5
        config = SealerConfig(
            group_max_events=5,
            group_max_duration_seconds=300.0,
            window_duration_seconds=600.0
        )
        service = SealerService(
            base_storage_dir=os.path.join(self.test_dir, "store1"),
            initial_config=config,
            platform_priv_key_pem=self.priv,
            platform_pub_key_pem=self.pub
        )

        base_ts = 1700000000.0
        # Ingest 12 events -> should seal 2 groups of 5, and leave 2 open
        for i in range(12):
            rec = KafkaRecord(
                topic="test-topic",
                partition=0,
                offset=100 + i,
                timestamp_ms=int((base_ts + i) * 1000),
                value=json.dumps({"event": {"original": f"log message {i}"}}).encode("utf-8")
            )
            service.process_record(rec)

        metrics = service.get_metrics()
        self.assertEqual(metrics["sealed_groups"], 2)

        # Force flush to seal the remaining 2 events
        service.flush_partition("test-topic", 0, base_ts + 12)
        metrics2 = service.get_metrics()
        self.assertEqual(metrics2["sealed_groups"], 3)

        # Check in local store
        groups = service.local_store.list_groups("test-topic", 0)
        self.assertEqual(len(groups), 3)
        self.assertEqual(groups[0].event_count, 5)
        self.assertEqual(groups[1].event_count, 5)
        self.assertEqual(groups[2].event_count, 2)

    def test_group_duration_limit_sealing(self):
        # Configure group max duration = 10.0 seconds
        config = SealerConfig(
            group_max_events=1000,
            group_max_duration_seconds=10.0,
            window_duration_seconds=600.0
        )
        service = SealerService(
            base_storage_dir=os.path.join(self.test_dir, "store2"),
            initial_config=config,
            platform_priv_key_pem=self.priv,
            platform_pub_key_pem=self.pub
        )

        base_ts = 1700000000.0
        # Event 1 at t=0
        service.process_record(KafkaRecord(
            topic="test-topic", partition=0, offset=1,
            timestamp_ms=int(base_ts * 1000),
            value=b"msg 1"
        ))

        # Event 2 at t=5 (duration=5s < 10s, stays in same group)
        service.process_record(KafkaRecord(
            topic="test-topic", partition=0, offset=2,
            timestamp_ms=int((base_ts + 5) * 1000),
            value=b"msg 2"
        ))
        self.assertEqual(service.get_metrics()["sealed_groups"], 0)

        # Event 3 at t=15 (duration=15s >= 10s -> seals first group of 2, starts new group)
        service.process_record(KafkaRecord(
            topic="test-topic", partition=0, offset=3,
            timestamp_ms=int((base_ts + 15) * 1000),
            value=b"msg 3"
        ))
        self.assertEqual(service.get_metrics()["sealed_groups"], 1)

    def test_empty_window_handling_and_chaining(self):
        # Window duration = 60s
        config = SealerConfig(
            group_max_events=100,
            group_max_duration_seconds=60.0,
            window_duration_seconds=60.0,
            epoch_duration_seconds=3600.0
        )
        service = SealerService(
            base_storage_dir=os.path.join(self.test_dir, "store3"),
            initial_config=config,
            platform_priv_key_pem=self.priv,
            platform_pub_key_pem=self.pub
        )

        base_ts = 1700000000.0
        # Event 1 at t=10
        service.process_record(KafkaRecord(
            topic="test-topic", partition=0, offset=10,
            timestamp_ms=int((base_ts + 10) * 1000),
            value=b"event in window 0"
        ))

        # Jump forward 185 seconds (t = +195s)
        # Windows: [0..60) has 1 event.
        # Window [60..120) is EMPTY.
        # Window [120..180) is EMPTY.
        # Window [180..240) has this new event.
        service.process_record(KafkaRecord(
            topic="test-topic", partition=0, offset=20,
            timestamp_ms=int((base_ts + 195) * 1000),
            value=b"event in window 3"
        ))

        windows = service.local_store.list_windows("test-topic", 0)
        # Windows 0, 1, 2 should be sealed
        self.assertEqual(len(windows), 3)

        win0 = windows[0]
        win1 = windows[1]
        win2 = windows[2]

        # Verify Window 0 has events and starts with Genesis
        self.assertEqual(win0.event_count, 1)
        self.assertEqual(win0.prev_window_root, GENESIS_WINDOW_ROOT)
        self.assertEqual(win0.status, "SEALED")

        # Verify Window 1 is EMPTY (0 events), and chained to win0
        self.assertEqual(win1.event_count, 0)
        self.assertEqual(win1.status, "EMPTY")
        self.assertEqual(win1.prev_window_root, win0.window_root)

        # Verify Window 2 is EMPTY (0 events), and chained to win1
        self.assertEqual(win2.event_count, 0)
        self.assertEqual(win2.status, "EMPTY")
        self.assertEqual(win2.prev_window_root, win1.window_root)

    def test_epoch_sealing_and_chaining(self):
        # Epoch duration = 120s, Window duration = 30s
        config = SealerConfig(
            group_max_events=10,
            window_duration_seconds=30.0,
            epoch_duration_seconds=120.0
        )
        service = SealerService(
            base_storage_dir=os.path.join(self.test_dir, "store4"),
            initial_config=config,
            platform_priv_key_pem=self.priv,
            platform_pub_key_pem=self.pub
        )

        base_ts = 1700000000.0
        # Ingest events spanning 260 seconds (across 2 full epochs)
        for step in [0, 40, 80, 130, 170, 210, 250]:
            service.process_record(KafkaRecord(
                topic="topic-a", partition=0, offset=step,
                timestamp_ms=int((base_ts + step) * 1000),
                value=f"message {step}".encode("utf-8")
            ))

        epochs = service.local_store.list_epochs()
        self.assertGreaterEqual(len(epochs), 2)

        ep0 = epochs[0]
        ep1 = epochs[1]

        # Epoch 0 starts with Genesis
        self.assertEqual(ep0.prev_epoch_root, GENESIS_EPOCH_ROOT)
        self.assertIsNotNone(ep0.platform_signature)

        # Epoch 1 chains to Epoch 0
        self.assertEqual(ep1.prev_epoch_root, ep0.epoch_root)
        self.assertIsNotNone(ep1.platform_signature)

    def test_versioned_config_update_boundary(self):
        # Parameter changes only apply starting from the next epoch
        config_v1 = SealerConfig(epoch_duration_seconds=100.0, param_version=1)
        mgr = VersionedConfigManager(config_v1)

        config_v2 = SealerConfig(epoch_duration_seconds=200.0, param_version=1)
        mgr.stage_config_update(config_v2)

        # Still v1 before epoch transition
        self.assertEqual(mgr.active_config.param_version, 1)

        # Transition happens
        active = mgr.apply_pending_config_if_any()
        self.assertEqual(active.param_version, 2)
        self.assertEqual(active.epoch_duration_seconds, 200.0)


if __name__ == "__main__":
    unittest.main()
