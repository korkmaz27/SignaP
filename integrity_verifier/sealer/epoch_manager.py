"""
Epoch Manager Module.
Manages cross-partition time-based Epochs (default 1 hour).
Gathers all window roots across all partitions, calculates the epoch Merkle root,
chains to prev_epoch_root, signs with mandatory platform private key,
integrates with External Trust Provider interface,
and applies staged configuration updates on epoch boundaries.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any
from integrity_verifier.core.canonical import canonicalize
from integrity_verifier.core.crypto import sign_bytes, DEFAULT_HASH_ALGO, DEFAULT_SIG_ALGO
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import (
    EpochRecord, WindowRecord, GENESIS_EPOCH_ROOT, compute_epoch_root
)
from integrity_verifier.core.trust_provider import (
    IExternalTrustProvider, NoOpTrustProvider, compute_timestamp_target_digest
)
from integrity_verifier.sealer.config import SealerConfig, VersionedConfigManager
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.storage.sync_queue import PersistentSyncQueue


@dataclass
class OpenEpochState:
    epoch_index: int
    start_time_seconds: float
    end_time_seconds: float
    window_roots: List[str] = field(default_factory=list)


class EpochManager:
    def __init__(
        self,
        local_store: LocalStore,
        platform_priv_key_pem: str,
        config_manager: VersionedConfigManager,
        trust_provider: Optional[IExternalTrustProvider] = None,
        sync_queue: Optional[PersistentSyncQueue] = None
    ):
        self.local_store = local_store
        self.platform_priv_key_pem = platform_priv_key_pem
        self.config_manager = config_manager
        self.trust_provider = trust_provider or NoOpTrustProvider()
        self.sync_queue = sync_queue
        self._open_epoch: Optional[OpenEpochState] = None

    def _init_epoch_state(self, reference_time: float) -> OpenEpochState:
        latest_epoch = self.local_store.get_latest_epoch()
        config = self.config_manager.active_config
        if latest_epoch is not None:
            next_idx = latest_epoch.epoch_index + 1
            dt = datetime.strptime(latest_epoch.end_time, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            start_ts = dt.timestamp()
        else:
            next_idx = 0
            start_ts = (reference_time // config.epoch_duration_seconds) * config.epoch_duration_seconds

        end_ts = start_ts + config.epoch_duration_seconds
        self._open_epoch = OpenEpochState(
            epoch_index=next_idx,
            start_time_seconds=start_ts,
            end_time_seconds=end_ts,
            window_roots=[]
        )
        return self._open_epoch

    def record_sealed_window(self, window: WindowRecord) -> None:
        """Adds a newly sealed window root to the current open epoch."""
        if self._open_epoch is None:
            dt = datetime.strptime(window.end_time, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            self._init_epoch_state(dt.timestamp())
        self._open_epoch.window_roots.append(window.window_root)

    def check_and_seal_epochs(self, current_time_seconds: float) -> List[EpochRecord]:
        """
        Advances and seals epochs up to current_time_seconds.
        Applies any staged configuration updates upon boundary transition.
        """
        if self._open_epoch is None:
            self._init_epoch_state(current_time_seconds)

        sealed_epochs: List[EpochRecord] = []

        while current_time_seconds >= self._open_epoch.end_time_seconds:
            epoch_rec = self._seal_open_epoch()
            sealed_epochs.append(epoch_rec)

            # Apply pending config update if any (as per requirements, active only from next epoch)
            active_config = self.config_manager.apply_pending_config_if_any()

            next_start = self._open_epoch.end_time_seconds
            next_end = next_start + active_config.epoch_duration_seconds
            self._open_epoch = OpenEpochState(
                epoch_index=self._open_epoch.epoch_index + 1,
                start_time_seconds=next_start,
                end_time_seconds=next_end,
                window_roots=[]
            )

        return sealed_epochs

    def _seal_open_epoch(self) -> EpochRecord:
        state = self._open_epoch
        config = self.config_manager.active_config
        epoch_id = f"epoch-{state.epoch_index:08d}"

        start_iso = datetime.fromtimestamp(state.start_time_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        end_iso = datetime.fromtimestamp(state.end_time_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # 1. Compute Merkle root of all window roots
        tree = MerkleTree(algo=config.hash_algo)
        for wr in state.window_roots:
            tree.add_leaf(bytes.fromhex(wr))
        epoch_merkle_root = tree.root_hex

        # 2. Retrieve previous epoch root
        latest = self.local_store.get_latest_epoch()
        if latest is not None and latest.epoch_index == state.epoch_index - 1:
            prev_epoch_root = latest.epoch_root
        else:
            prev_epoch_root = GENESIS_EPOCH_ROOT

        # 3. Construct metadata & compute epoch_root
        metadata = {
            "epoch_id": epoch_id,
            "epoch_index": state.epoch_index,
            "start_time": start_iso,
            "end_time": end_iso,
            "window_count": len(state.window_roots),
            "hash_algo": config.hash_algo,
            "signature_algo": config.signature_algo,
            "key_id": config.key_id,
            "param_version": config.param_version
        }
        epoch_root = compute_epoch_root(
            epoch_merkle_root,
            prev_epoch_root,
            metadata,
            config.hash_algo
        )

        # 4. Mandatory Platform Signature
        sig = sign_bytes(
            bytes.fromhex(epoch_root),
            self.platform_priv_key_pem,
            config.signature_algo
        )

        # 5. External Trust Provider Timestamp Hook (Digest = Hash(epoch_root || sig))
        ts_token_hex: Optional[str] = None
        provider_name: Optional[str] = None

        if self.trust_provider and self.trust_provider.provider_id != "none":
            target_digest = compute_timestamp_target_digest(epoch_root, sig, config.hash_algo)
            token_bytes = self.trust_provider.request_timestamp(target_digest, config.hash_algo)
            if token_bytes:
                ts_token_hex = token_bytes.hex()
                provider_name = self.trust_provider.provider_id

        epoch_rec = EpochRecord(
            epoch_id=epoch_id,
            epoch_index=state.epoch_index,
            start_time=start_iso,
            end_time=end_iso,
            window_roots=list(state.window_roots),
            epoch_merkle_root=epoch_merkle_root,
            prev_epoch_root=prev_epoch_root,
            epoch_root=epoch_root,
            platform_signature=sig,
            signature_algo=config.signature_algo,
            key_id=config.key_id,
            hash_algo=config.hash_algo,
            param_version=config.param_version,
            external_timestamp_token=ts_token_hex,
            external_trust_provider=provider_name
        )

        # 6. Atomic persistence to local disk
        self.local_store.save_epoch(epoch_rec)

        # 7. Asynchronous WORM queueing
        if self.sync_queue:
            sync_key = f"epochs/{epoch_id}.json"
            self.sync_queue.enqueue(
                key=sync_key,
                data=canonicalize(epoch_rec.to_dict()),
                item_type="epoch",
                item_id=epoch_id
            )

        return epoch_rec
