"""
Primary Local Storage Engine.
Handles atomic on-disk persistence for Groups, Windows, Epochs, and Authorized Alterations.
Guarantees crash-consistency via atomic write-and-rename (write -> fsync -> os.replace).
"""

import json
import os
import tempfile
from typing import Dict, Any, List, Optional
from integrity_verifier.core.models import (
    GroupRecord, WindowRecord, EpochRecord, AuthorizedAlterationRecord
)


class LocalStore:
    def __init__(self, base_dir: str):
        self.base_dir = os.path.abspath(base_dir)
        self.groups_dir = os.path.join(self.base_dir, "groups")
        self.windows_dir = os.path.join(self.base_dir, "windows")
        self.epochs_dir = os.path.join(self.base_dir, "epochs")
        self.alterations_dir = os.path.join(self.base_dir, "alterations")

        for d in [self.groups_dir, self.windows_dir, self.epochs_dir, self.alterations_dir]:
            os.makedirs(d, exist_ok=True)

    def _atomic_write_json(self, file_path: str, data: Dict[str, Any]) -> None:
        """Writes JSON to disk atomically using temporary file and atomic rename."""
        target_dir = os.path.dirname(file_path)
        os.makedirs(target_dir, exist_ok=True)

        fd, tmp_path = tempfile.mkstemp(dir=target_dir, prefix=".tmp_", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, file_path)
        except Exception:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            raise

    # --------------------------------------------------------------------------
    # Group Operations
    # --------------------------------------------------------------------------

    def _get_group_path(self, source: str, partition: int, group_id: str) -> str:
        return os.path.join(self.groups_dir, source, str(partition), f"{group_id}.json")

    def save_group(self, group: GroupRecord) -> str:
        path = self._get_group_path(group.source, group.partition, group.group_id)
        self._atomic_write_json(path, group.to_dict())
        return path

    def get_group(self, source: str, partition: int, group_id: str) -> Optional[GroupRecord]:
        path = self._get_group_path(source, partition, group_id)
        if not os.path.exists(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            return GroupRecord.from_dict(json.load(f))

    def list_groups(self, source: str, partition: int) -> List[GroupRecord]:
        p_dir = os.path.join(self.groups_dir, source, str(partition))
        if not os.path.exists(p_dir):
            return []
        records = []
        for fn in sorted(os.listdir(p_dir)):
            if fn.endswith(".json") and not fn.startswith(".tmp_"):
                with open(os.path.join(p_dir, fn), "r", encoding="utf-8") as f:
                    records.append(GroupRecord.from_dict(json.load(f)))
        records.sort(key=lambda g: g.first_offset)
        return records

    def group_index(self, source: str, partition: int) -> List[tuple]:
        """
        Sorted [(first_offset, last_offset, path)] built from file names only
        (<source>-<partition>-<first:012d>-<last:012d>.json), without opening the files.
        """
        p_dir = os.path.join(self.groups_dir, source, str(partition))
        if not os.path.exists(p_dir):
            return []
        out = []
        with os.scandir(p_dir) as it:
            for e in it:
                fn = e.name
                if not fn.endswith(".json") or fn.startswith(".tmp_"):
                    continue
                parts = fn[:-5].rsplit("-", 2)
                try:
                    out.append((int(parts[1]), int(parts[2]), e.path))
                except (IndexError, ValueError):
                    with open(e.path, "r", encoding="utf-8") as f:
                        g = json.load(f)
                    out.append((g["first_offset"], g["last_offset"], e.path))
        out.sort()
        return out

    def groups_in_range(self, index: List[tuple], first_offset: int, last_offset: int) -> List[GroupRecord]:
        """Loads only the groups of a group_index() overlapping [first_offset, last_offset]."""
        import bisect
        # groups are disjoint and sorted: start one before the first group starting after first_offset
        i = max(0, bisect.bisect_right(index, (first_offset, float("inf"), "")) - 1)
        out = []
        while i < len(index) and index[i][0] <= last_offset:
            if index[i][1] >= first_offset:
                with open(index[i][2], "r", encoding="utf-8") as f:
                    out.append(GroupRecord.from_dict(json.load(f)))
            i += 1
        return out

    # --------------------------------------------------------------------------
    # Window Operations
    # --------------------------------------------------------------------------

    def _get_window_path(self, source: str, partition: int, window_id: str) -> str:
        return os.path.join(self.windows_dir, source, str(partition), f"{window_id}.json")

    def save_window(self, window: WindowRecord) -> str:
        path = self._get_window_path(window.source, window.partition, window.window_id)
        self._atomic_write_json(path, window.to_dict())
        return path

    def get_window(self, source: str, partition: int, window_id: str) -> Optional[WindowRecord]:
        path = self._get_window_path(source, partition, window_id)
        if not os.path.exists(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            return WindowRecord.from_dict(json.load(f))

    def list_windows(self, source: str, partition: int) -> List[WindowRecord]:
        p_dir = os.path.join(self.windows_dir, source, str(partition))
        if not os.path.exists(p_dir):
            return []
        records = []
        for fn in sorted(os.listdir(p_dir)):
            if fn.endswith(".json") and not fn.startswith(".tmp_"):
                with open(os.path.join(p_dir, fn), "r", encoding="utf-8") as f:
                    records.append(WindowRecord.from_dict(json.load(f)))
        records.sort(key=lambda w: w.window_index)
        return records

    def list_sources(self) -> Dict[str, List[int]]:
        """Returns {source: [partitions]} for every source that has sealed windows on disk."""
        result: Dict[str, List[int]] = {}
        if not os.path.isdir(self.windows_dir):
            return result
        for source in sorted(os.listdir(self.windows_dir)):
            s_dir = os.path.join(self.windows_dir, source)
            if not os.path.isdir(s_dir):
                continue
            parts = sorted(int(p) for p in os.listdir(s_dir)
                           if p.isdigit() and os.path.isdir(os.path.join(s_dir, p)))
            if parts:
                result[source] = parts
        return result

    def get_latest_window(self, source: str, partition: int) -> Optional[WindowRecord]:
        wins = self.list_windows(source, partition)
        return wins[-1] if wins else None

    # --------------------------------------------------------------------------
    # Epoch Operations
    # --------------------------------------------------------------------------

    def _get_epoch_path(self, epoch_id: str) -> str:
        return os.path.join(self.epochs_dir, f"{epoch_id}.json")

    def save_epoch(self, epoch: EpochRecord) -> str:
        path = self._get_epoch_path(epoch.epoch_id)
        self._atomic_write_json(path, epoch.to_dict())
        return path

    def get_epoch(self, epoch_id: str) -> Optional[EpochRecord]:
        path = self._get_epoch_path(epoch_id)
        if not os.path.exists(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            return EpochRecord.from_dict(json.load(f))

    def list_epochs(self) -> List[EpochRecord]:
        records = []
        for fn in sorted(os.listdir(self.epochs_dir)):
            if fn.endswith(".json") and not fn.startswith(".tmp_"):
                with open(os.path.join(self.epochs_dir, fn), "r", encoding="utf-8") as f:
                    records.append(EpochRecord.from_dict(json.load(f)))
        records.sort(key=lambda e: e.epoch_index)
        return records

    def get_latest_epoch(self) -> Optional[EpochRecord]:
        # epoch-%08d.json sorts by index: read only the last file, not every epoch
        names = sorted(fn for fn in os.listdir(self.epochs_dir)
                       if fn.endswith(".json") and not fn.startswith(".tmp_"))
        if not names:
            return None
        with open(os.path.join(self.epochs_dir, names[-1]), "r", encoding="utf-8") as f:
            return EpochRecord.from_dict(json.load(f))

    # --------------------------------------------------------------------------
    # Authorized Alteration Operations
    # --------------------------------------------------------------------------

    def save_alteration(self, alt: AuthorizedAlterationRecord) -> str:
        path = os.path.join(self.alterations_dir, f"{alt.alteration_id}.json")
        self._atomic_write_json(path, alt.to_dict())
        return path

    def list_alterations(self) -> List[AuthorizedAlterationRecord]:
        records = []
        for fn in sorted(os.listdir(self.alterations_dir)):
            if fn.endswith(".json") and not fn.startswith(".tmp_"):
                with open(os.path.join(self.alterations_dir, fn), "r", encoding="utf-8") as f:
                    records.append(AuthorizedAlterationRecord.from_dict(json.load(f)))
        return records
