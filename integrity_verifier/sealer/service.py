"""
Sealer Service Daemon.
Coordinates Kafka consumption, Group aggregation, Window sealing,
Epoch signing, and Asynchronous WORM replication.
"""

from typing import Optional, Dict, Any, List
from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.core.models import GroupRecord, WindowRecord, EpochRecord
from integrity_verifier.core.trust_provider import IExternalTrustProvider
from integrity_verifier.sealer.config import SealerConfig, VersionedConfigManager
from integrity_verifier.sealer.consumer import KafkaRecord, IKafkaConsumer
from integrity_verifier.sealer.group_manager import GroupManager
from integrity_verifier.sealer.window_manager import WindowManager
from integrity_verifier.sealer.epoch_manager import EpochManager
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.storage.sync_queue import PersistentSyncQueue, S3SyncWorker
from integrity_verifier.storage.worm_store import IWORMStore


class SealerService:
    def __init__(
        self,
        base_storage_dir: str,
        initial_config: Optional[SealerConfig] = None,
        platform_priv_key_pem: Optional[str] = None,
        platform_pub_key_pem: Optional[str] = None,
        worm_store: Optional[IWORMStore] = None,
        trust_provider: Optional[IExternalTrustProvider] = None
    ):
        self.config_manager = VersionedConfigManager(initial_config or SealerConfig())
        self.local_store = LocalStore(base_storage_dir)
        self.sync_queue = PersistentSyncQueue(f"{base_storage_dir}/s3_queue")
        self.worm_store = worm_store
        self.sync_worker = S3SyncWorker(self.sync_queue, self.worm_store)

        if not platform_priv_key_pem or not platform_pub_key_pem:
            priv, pub = generate_keypair(self.config_manager.active_config.signature_algo)
            self.platform_priv_key_pem = priv
            self.platform_pub_key_pem = pub
        else:
            self.platform_priv_key_pem = platform_priv_key_pem
            self.platform_pub_key_pem = platform_pub_key_pem

        self.group_manager = GroupManager(self.local_store, self.sync_queue)
        self.window_manager = WindowManager(
            self.local_store,
            self.group_manager,
            self.platform_priv_key_pem,
            self.sync_queue
        )
        self.epoch_manager = EpochManager(
            self.local_store,
            self.platform_priv_key_pem,
            self.config_manager,
            trust_provider,
            self.sync_queue
        )

        self._latest_seen_timestamp: float = 0.0
        self._sealed_groups_count: int = 0
        self._sealed_windows_count: int = 0
        self._sealed_epochs_count: int = 0

    @property
    def config(self) -> SealerConfig:
        return self.config_manager.active_config

    def process_record(self, record: KafkaRecord) -> None:
        """Processes a single Kafka record through the integrity pipeline."""
        rec_time = record.timestamp_seconds
        self._latest_seen_timestamp = max(self._latest_seen_timestamp, rec_time)

        # 1. Advance windows if timestamp crossed window boundary
        sealed_wins = self.window_manager.check_and_seal_windows(
            record.topic,
            record.partition,
            rec_time,
            self.config
        )
        for win in sealed_wins:
            self._sealed_windows_count += 1
            self.epoch_manager.record_sealed_window(win)

        # 2. Advance epochs if timestamp crossed epoch boundary
        sealed_epochs = self.epoch_manager.check_and_seal_epochs(rec_time)
        self._sealed_epochs_count += len(sealed_epochs)

        # 3. Add record to group
        sealed_group = self.group_manager.add_record(record, self.config)
        if sealed_group:
            self._sealed_groups_count += 1
            self.window_manager.record_sealed_group(sealed_group)

    def process_stream(self, consumer: IKafkaConsumer, max_records: Optional[int] = None) -> int:
        """Pulls and processes batches of records from consumer."""
        processed = 0
        while max_records is None or processed < max_records:
            batch = consumer.poll(max_records=100)
            if not batch:
                break
            for rec in batch:
                self.process_record(rec)
                processed += 1
                if max_records and processed >= max_records:
                    break

        # Process asynchronous S3 sync batch
        self.sync_worker.sync_batch(max_items=100)
        return processed

    def flush_partition(self, source: str, partition: int, up_to_time: Optional[float] = None) -> None:
        """Forces sealing of open group and window for given partition."""
        t = up_to_time or self._latest_seen_timestamp
        if self.group_manager.has_open_group(source, partition):
            grp = self.group_manager.seal_group(source, partition, self.config)
            if grp:
                self._sealed_groups_count += 1
                self.window_manager.record_sealed_group(grp)

        # Force window progression up to t + window_duration to close current window
        force_time = t + self.config.window_duration_seconds
        sealed_wins = self.window_manager.check_and_seal_windows(source, partition, force_time, self.config)
        for win in sealed_wins:
            self._sealed_windows_count += 1
            self.epoch_manager.record_sealed_window(win)

    def flush_all(self, up_to_time: Optional[float] = None) -> None:
        """Forces sealing of all open groups, windows, and epochs."""
        t = up_to_time or self._latest_seen_timestamp
        for (source, partition) in list(self.group_manager._open_groups.keys()):
            self.flush_partition(source, partition, t)

        force_epoch_time = t + self.config.epoch_duration_seconds
        sealed_epochs = self.epoch_manager.check_and_seal_epochs(force_epoch_time)
        self._sealed_epochs_count += len(sealed_epochs)

        self.sync_worker.sync_batch(max_items=500)

    def get_metrics(self) -> Dict[str, Any]:
        """Returns runtime metrics and operational alert status."""
        has_alert, alert_msg = self.sync_queue.check_alert_conditions(
            max_length=self.config.s3_queue_max_length,
            max_age_seconds=self.config.s3_queue_max_age_seconds
        )
        return {
            "sealed_groups": self._sealed_groups_count,
            "sealed_windows": self._sealed_windows_count,
            "sealed_epochs": self._sealed_epochs_count,
            "s3_queue_length": self.sync_queue.get_queue_length(),
            "s3_oldest_item_age_seconds": self.sync_queue.get_oldest_item_age_seconds(),
            "has_operational_alert": has_alert,
            "alert_message": alert_msg,
            "active_param_version": self.config.param_version
        }
