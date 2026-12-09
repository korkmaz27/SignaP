"""
Window Manager Module.
Manages partition-scoped time-based Windows (default 5 minutes).
Enforces window boundaries, seals open groups before window transitions,
handles empty windows (0-event records), chains to prev_window_root,
and signs window roots upon sealing with the platform private key.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple, Any
from integrity_verifier.core.canonical import canonicalize
from integrity_verifier.core.crypto import sign_bytes, DEFAULT_HASH_ALGO, DEFAULT_SIG_ALGO
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import (
    WindowRecord, GroupRecord, GENESIS_WINDOW_ROOT, compute_window_root
)
from integrity_verifier.sealer.config import SealerConfig
from integrity_verifier.sealer.group_manager import GroupManager
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.storage.sync_queue import PersistentSyncQueue


@dataclass
class OpenWindowState:
    source: str
    partition: int
    window_index: int
    start_time_seconds: float
    end_time_seconds: float
    group_roots: List[str] = field(default_factory=list)
    event_count: int = 0
    first_offset: Optional[int] = None
    last_offset: Optional[int] = None


class WindowManager:
    def __init__(
        self,
        local_store: LocalStore,
        group_manager: GroupManager,
        platform_priv_key_pem: str,
        sync_queue: Optional[PersistentSyncQueue] = None
    ):
        self.local_store = local_store
        self.group_manager = group_manager
        self.platform_priv_key_pem = platform_priv_key_pem
        self.sync_queue = sync_queue
        # (source, partition) -> OpenWindowState
        self._open_windows: Dict[Tuple[str, int], OpenWindowState] = {}

    def _init_window_state(self, source: str, partition: int, reference_time: float, config: SealerConfig) -> OpenWindowState:
        latest_win = self.local_store.get_latest_window(source, partition)
        if latest_win is not None:
            next_idx = latest_win.window_index + 1
            # Parse ISO end_time to timestamp
            dt = datetime.strptime(latest_win.end_time, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            start_ts = dt.timestamp()
        else:
            next_idx = 0
            # Align start_ts to clean window duration boundary
            start_ts = (reference_time // config.window_duration_seconds) * config.window_duration_seconds

        end_ts = start_ts + config.window_duration_seconds
        state = OpenWindowState(
            source=source,
            partition=partition,
            window_index=next_idx,
            start_time_seconds=start_ts,
            end_time_seconds=end_ts,
            group_roots=[],
            event_count=0,
            first_offset=None,
            last_offset=None
        )
        self._open_windows[(source, partition)] = state
        return state

    def record_sealed_group(self, group: GroupRecord) -> None:
        """Associates a newly sealed group with the current open window."""
        key = (group.source, group.partition)
        state = self._open_windows.get(key)
        if state is None:
            # Fallback init if not yet initialized
            created_dt = datetime.strptime(group.created_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            state = self._init_window_state(group.source, group.partition, created_dt.timestamp(), SealerConfig())

        state.group_roots.append(group.group_merkle_root)
        state.event_count += group.event_count
        if state.first_offset is None:
            state.first_offset = group.first_offset
        state.last_offset = group.last_offset

    def check_and_seal_windows(
        self,
        source: str,
        partition: int,
        current_time_seconds: float,
        config: SealerConfig
    ) -> List[WindowRecord]:
        """
        Advances windows up to current_time_seconds.
        Handles empty windows if no events arrived in interval.
        Returns all WindowRecords sealed during the progression.
        """
        key = (source, partition)
        state = self._open_windows.get(key)
        if state is None:
            state = self._init_window_state(source, partition, current_time_seconds, config)

        sealed_windows: List[WindowRecord] = []

        while current_time_seconds >= state.end_time_seconds:
            # 1. Groups never cross window boundaries: seal any open group before closing window
            if self.group_manager.has_open_group(source, partition):
                flushed_group = self.group_manager.seal_group(source, partition, config)
                if flushed_group:
                    self.record_sealed_group(flushed_group)

            # 2. Seal the current window
            win_rec = self._seal_open_window(state, config)
            sealed_windows.append(win_rec)

            # 3. Advance to subsequent window
            next_start = state.end_time_seconds
            next_end = next_start + config.window_duration_seconds
            state = OpenWindowState(
                source=source,
                partition=partition,
                window_index=state.window_index + 1,
                start_time_seconds=next_start,
                end_time_seconds=next_end,
                group_roots=[],
                event_count=0,
                first_offset=None,
                last_offset=None
            )
            self._open_windows[key] = state

        return sealed_windows

    def _seal_open_window(self, state: OpenWindowState, config: SealerConfig) -> WindowRecord:
        start_iso = datetime.fromtimestamp(state.start_time_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        end_iso = datetime.fromtimestamp(state.end_time_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        window_id = f"{state.source}-{state.partition}-win{state.window_index:08d}"

        # 1. Compute Merkle root of groups (or empty root)
        if state.group_roots:
            tree = MerkleTree(algo=config.hash_algo)
            for gr in state.group_roots:
                tree.add_leaf(bytes.fromhex(gr))
            groups_merkle_root = tree.root_hex
            status = "SEALED"
        else:
            # Empty window (0 events)
            tree = MerkleTree(algo=config.hash_algo)
            groups_merkle_root = tree.root_hex
            status = "EMPTY"

        # 2. Retrieve previous window root in this partition
        latest = self.local_store.get_latest_window(state.source, state.partition)
        if latest is not None and latest.window_index == state.window_index - 1:
            prev_window_root = latest.window_root
        else:
            prev_window_root = GENESIS_WINDOW_ROOT

        # 3. Construct metadata & compute window_root
        metadata = {
            "source": state.source,
            "partition": state.partition,
            "window_index": state.window_index,
            "start_time": start_iso,
            "end_time": end_iso,
            "first_offset": state.first_offset,
            "last_offset": state.last_offset,
            "event_count": state.event_count,
            "group_count": len(state.group_roots),
            "hash_algo": config.hash_algo,
            "param_version": config.param_version
        }
        window_root = compute_window_root(
            groups_merkle_root,
            prev_window_root,
            metadata,
            config.hash_algo
        )

        # 4. Sign window root with platform private key
        sig = sign_bytes(
            bytes.fromhex(window_root),
            self.platform_priv_key_pem,
            config.signature_algo
        )

        window_rec = WindowRecord(
            window_id=window_id,
            source=state.source,
            partition=state.partition,
            window_index=state.window_index,
            start_time=start_iso,
            end_time=end_iso,
            first_offset=state.first_offset,
            last_offset=state.last_offset,
            event_count=state.event_count,
            group_count=len(state.group_roots),
            group_roots=list(state.group_roots),
            groups_merkle_root=groups_merkle_root,
            prev_window_root=prev_window_root,
            window_root=window_root,
            platform_signature=sig,
            signature_algo=config.signature_algo,
            key_id=config.key_id,
            hash_algo=config.hash_algo,
            param_version=config.param_version,
            status=status
        )

        # 5. Atomic persistence to local disk
        self.local_store.save_window(window_rec)

        # 6. Asynchronous WORM queueing
        if self.sync_queue:
            sync_key = f"windows/{state.source}/{state.partition}/{window_id}.json"
            self.sync_queue.enqueue(
                key=sync_key,
                data=canonicalize(window_rec.to_dict()),
                item_type="window",
                item_id=window_id
            )

        return window_rec
