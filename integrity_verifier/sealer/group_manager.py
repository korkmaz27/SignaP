"""
Group Manager Module.
Aggregates consecutive partition Kafka records into sealed Groups.
Enforces event count and duration limits.
Generates group Merkle trees and deletion-resistant event ID hashes.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from typing import Dict, List, Optional, Tuple, Any
from integrity_verifier.core.canonical import canonicalize, canonicalize_raw, canonicalize_fields
from integrity_verifier.core.crypto import compute_hash
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import GroupRecord
from integrity_verifier.sealer.config import SealerConfig
from integrity_verifier.sealer.consumer import KafkaRecord
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.storage.sync_queue import PersistentSyncQueue


@dataclass
class OpenGroupState:
    source: str
    partition: int
    first_offset: int
    last_offset: int
    start_time_seconds: float
    records: List[KafkaRecord] = field(default_factory=list)


class GroupManager:
    def __init__(self, local_store: LocalStore, sync_queue: Optional[PersistentSyncQueue] = None):
        self.local_store = local_store
        self.sync_queue = sync_queue
        # (source, partition) -> OpenGroupState
        self._open_groups: Dict[Tuple[str, int], OpenGroupState] = {}

    def has_open_group(self, source: str, partition: int) -> bool:
        state = self._open_groups.get((source, partition))
        return state is not None and len(state.records) > 0

    def add_record(self, record: KafkaRecord, config: SealerConfig) -> Optional[GroupRecord]:
        """
        Appends record to open group for (topic, partition).
        If event count or duration limits are reached, seals the group and returns GroupRecord.
        """
        key = (record.topic, record.partition)
        state = self._open_groups.get(key)

        sealed_group: Optional[GroupRecord] = None

        if state is not None and len(state.records) > 0:
            # Check duration limit
            duration = record.timestamp_seconds - state.start_time_seconds
            count = len(state.records)
            if count >= config.group_max_events or duration >= config.group_max_duration_seconds:
                sealed_group = self.seal_group(record.topic, record.partition, config)
                state = None

        if state is None:
            state = OpenGroupState(
                source=record.topic,
                partition=record.partition,
                first_offset=record.offset,
                last_offset=record.offset,
                start_time_seconds=record.timestamp_seconds,
                records=[]
            )
            self._open_groups[key] = state

        state.records.append(record)
        state.last_offset = record.offset

        # Check if new addition reached max count immediately
        if len(state.records) >= config.group_max_events:
            sealed_group = self.seal_group(record.topic, record.partition, config)

        return sealed_group

    def seal_group(self, source: str, partition: int, config: SealerConfig) -> Optional[GroupRecord]:
        """
        Closes and seals the open group for (source, partition).
        Persists to LocalStore and enqueues to S3 sync queue.
        """
        key = (source, partition)
        state = self._open_groups.pop(key, None)
        if state is None or not state.records:
            return None

        records = state.records
        first_offset = state.first_offset
        last_offset = state.last_offset
        event_count = len(records)

        # 1. Build Merkle tree from event data
        tree = MerkleTree(algo=config.hash_algo)
        for rec in records:
            if config.dataset_mode == "raw":
                # Check if JSON contains event.original, else raw bytes
                doc = rec.value_as_json()
                if doc and "event" in doc and "original" in doc["event"]:
                    raw_val = doc["event"]["original"]
                    leaf_bytes = raw_val.encode("utf-8") if isinstance(raw_val, str) else canonicalize(raw_val)
                else:
                    leaf_bytes = rec.value
            else:
                doc = rec.value_as_json() or {"raw": rec.value.decode("utf-8", errors="replace")}
                leaf_bytes = canonicalize_fields(doc, config.field_list)

            tree.add_leaf(leaf_bytes)

        # 2. Compute event_ids_hash to detect deletion across transaction offset gaps
        event_ids = [str(r.offset) for r in records]
        canonical_ids = canonicalize(event_ids)
        event_ids_hash = compute_hash(canonical_ids, config.hash_algo)

        # 3. Create GroupRecord
        group_id = f"{source}-{partition}-{first_offset:012d}-{last_offset:012d}"
        created_at = datetime.fromtimestamp(state.start_time_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        group = GroupRecord(
            group_id=group_id,
            source=source,
            partition=partition,
            first_offset=first_offset,
            last_offset=last_offset,
            event_count=event_count,
            event_ids_hash=event_ids_hash,
            group_merkle_root=tree.root_hex,
            created_at=created_at,
            dataset_mode=config.dataset_mode,
            field_list=list(config.field_list),
            hash_algo=config.hash_algo,
            param_version=config.param_version
        )

        # 4. Atomic persistence to local disk
        self.local_store.save_group(group)

        # 5. Asynchronous WORM queueing
        if self.sync_queue:
            sync_key = f"groups/{source}/{partition}/{group_id}.json"
            self.sync_queue.enqueue(
                key=sync_key,
                data=canonicalize(group.to_dict()),
                item_type="group",
                item_id=group_id
            )

        return group
