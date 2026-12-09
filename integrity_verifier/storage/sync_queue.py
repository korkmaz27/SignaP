"""
Persistent Asynchronous S3 / WORM Sync Queue and Worker.
Ensures that secondary cloud storage never blocks primary local sealing.
Tracks queue length and age of oldest item to trigger operational alarms.
"""

from dataclasses import dataclass, asdict
import json
import os
import tempfile
import time
from typing import Optional, List, Tuple
from integrity_verifier.storage.worm_store import IWORMStore


@dataclass
class SyncItem:
    file_path: str
    item_id: str
    key: str
    data_hex: str
    item_type: str
    created_at_ts: float
    retry_count: int = 0
    last_error: Optional[str] = None

    @property
    def data_bytes(self) -> bytes:
        return bytes.fromhex(self.data_hex)


class PersistentSyncQueue:
    def __init__(self, queue_dir: str):
        self.queue_dir = os.path.abspath(queue_dir)
        os.makedirs(self.queue_dir, exist_ok=True)
        self._seq = 0

    def enqueue(self, key: str, data: bytes, item_type: str, item_id: str) -> SyncItem:
        now = time.time()
        self._seq = (self._seq + 1) % 1_000_000
        # Prefix with timestamp and counter to enforce strict FIFO sort order on disk
        filename = f"{int(now * 1000):014d}_{self._seq:06d}_{item_id}.json"
        target_path = os.path.join(self.queue_dir, filename)

        item = SyncItem(
            file_path=target_path,
            item_id=item_id,
            key=key,
            data_hex=data.hex(),
            item_type=item_type,
            created_at_ts=now,
            retry_count=0
        )

        fd, tmp_path = tempfile.mkstemp(dir=self.queue_dir, prefix=".tmp_")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(asdict(item), f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target_path)

        return item

    def list_pending(self, limit: int = 100) -> List[SyncItem]:
        items = []
        files = sorted(os.listdir(self.queue_dir))
        for fn in files:
            if fn.endswith(".json") and not fn.startswith(".tmp_"):
                path = os.path.join(self.queue_dir, fn)
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        data["file_path"] = path
                        items.append(SyncItem(**data))
                except (IOError, json.JSONDecodeError):
                    continue
                if len(items) >= limit:
                    break
        return items

    def remove(self, item: SyncItem) -> None:
        if os.path.exists(item.file_path):
            try:
                os.remove(item.file_path)
            except OSError:
                pass

    def update_retry(self, item: SyncItem, error_msg: str) -> None:
        item.retry_count += 1
        item.last_error = error_msg
        if os.path.exists(item.file_path):
            fd, tmp_path = tempfile.mkstemp(dir=self.queue_dir, prefix=".tmp_")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(asdict(item), f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, item.file_path)

    def get_queue_length(self) -> int:
        return len([f for f in os.listdir(self.queue_dir) if f.endswith(".json") and not f.startswith(".tmp_")])

    def get_oldest_item_age_seconds(self) -> float:
        files = sorted(os.listdir(self.queue_dir))
        for fn in files:
            if fn.endswith(".json") and not fn.startswith(".tmp_"):
                path = os.path.join(self.queue_dir, fn)
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        return max(0.0, time.time() - data.get("created_at_ts", time.time()))
                except Exception:
                    continue
        return 0.0

    def check_alert_conditions(
        self,
        max_length: int = 5000,
        max_age_seconds: float = 3600.0
    ) -> Tuple[bool, Optional[str]]:
        """
        Monitors queue health. If queue length or oldest item age exceeds thresholds,
        returns (True, alarm_message).
        """
        length = self.get_queue_length()
        oldest_age = self.get_oldest_item_age_seconds()

        if length > max_length:
            return True, f"KRİTİK ALARM: S3 kuyruğundaki bekleyen kayıt sayısı eşiği aştı! ({length} > {max_length})"
        if oldest_age > max_age_seconds:
            return True, f"KRİTİK ALARM: S3 kuyruğundaki en eski kaydın yaşı eşiği aştı! ({oldest_age:.1f}s > {max_age_seconds:.1f}s)"

        return False, None


class S3SyncWorker:
    def __init__(self, queue: PersistentSyncQueue, worm_store: Optional[IWORMStore] = None):
        self.queue = queue
        self.worm_store = worm_store

    def sync_batch(self, max_items: int = 50) -> int:
        """
        Processes a batch of items from queue and uploads to WORM store.
        Returns the number of successfully synchronized items.
        """
        if not self.worm_store:
            return 0

        pending = self.queue.list_pending(limit=max_items)
        synced_count = 0

        for item in pending:
            try:
                success = self.worm_store.put_object(item.key, item.data_bytes)
                if success:
                    self.queue.remove(item)
                    synced_count += 1
                else:
                    self.queue.update_retry(item, "WORM put returned False")
            except Exception as e:
                self.queue.update_retry(item, str(e))
                # Stop batch on network/connection failure to avoid rapid spinning
                break

        return synced_count
