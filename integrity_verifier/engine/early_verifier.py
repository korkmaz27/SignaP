"""
Early Verification Module (Erken Doğrulama).
Automatically verifies sealed groups while data is fresh in the Hot Tier:
- Reads data back from Elasticsearch immediately after sealing.
- Checks event count consistency between Kafka ingestion and Elasticsearch.
- Recomputes group Merkle root to confirm initial integrity.
- Updates GroupRecord with early verification timestamp and status.
- Generates early alert if any count mismatch or hash discrepancy is detected.
"""

from datetime import datetime, timezone
from typing import Tuple, Optional
from integrity_verifier.core.raw_text import raw_event_text
from integrity_verifier.core.canonical import canonicalize, canonicalize_raw, canonicalize_fields
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import GroupRecord
from integrity_verifier.engine.es_client import (
    IElasticsearchClient, ElasticsearchAccessException, fetch_window_events_robust
)
from integrity_verifier.storage.local_store import LocalStore


class EarlyVerificationRunner:
    def __init__(self, local_store: LocalStore, es_client: IElasticsearchClient, enabled: bool = True):
        self.local_store = local_store
        self.es_client = es_client
        self.enabled = enabled

    def verify_group_early(self, group: GroupRecord, es_target: Optional[str] = None) -> Tuple[bool, str]:
        """
        Runs early verification for a freshly sealed group in the Hot Tier.
        Returns (is_valid, message_or_alarm).
        """
        if not self.enabled:
            return True, "Erken doğrulama devre dışı"

        target = es_target or group.source
        source_filter = f"{group.source}:{group.partition}"

        try:
            es_events = fetch_window_events_robust(
                client=self.es_client,
                target=target,
                source_filter=source_filter,
                first_offset=group.first_offset,
                last_offset=group.last_offset
            )
        except ElasticsearchAccessException as e:
            return False, f"Erken doğrulama erişim hatası: {str(e)}"

        actual_count = len(es_events)
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # 1. Check event count consistency
        if actual_count != group.event_count:
            group.early_verification_status = "COUNT_MISMATCH"
            group.early_verification_time = now_iso
            self.local_store.save_group(group)
            alarm = (
                f"KRİTİK ALARM: Erken doğrulamada olay sayısı tutarsızlığı! "
                f"Kafka/Mühürleyici: {group.event_count}, Elasticsearch: {actual_count} "
                f"(Grup: {group.group_id})"
            )
            return False, alarm

        # 2. Recompute Merkle root
        tree = MerkleTree(algo=group.hash_algo)
        for ev in es_events:
            if group.dataset_mode == "raw":
                raw_val = raw_event_text(ev)
                leaf_bytes = raw_val.encode("utf-8") if isinstance(raw_val, str) else canonicalize(raw_val)
            else:
                leaf_bytes = canonicalize_fields(ev, group.field_list)
            tree.add_leaf(leaf_bytes)

        computed_root = tree.root_hex
        if computed_root.lower() != group.group_merkle_root.lower():
            group.early_verification_status = "TAMPERED"
            group.early_verification_time = now_iso
            self.local_store.save_group(group)
            alarm = (
                f"KRİTİK ALARM: Erken doğrulamada veri bozulması tespit edildi! "
                f"Beklenen Merkle: {group.group_merkle_root}, Elasticsearch: {computed_root} "
                f"(Grup: {group.group_id})"
            )
            return False, alarm

        # Verification successful
        group.early_verification_status = "VERIFIED"
        group.early_verification_time = now_iso
        self.local_store.save_group(group)
        return True, "Erken doğrulama başarılı (Hot Tier)"
