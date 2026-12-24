"""
Seal and Kamu SM state of single events for the search page, read from the seal store:
event number -> group -> window -> hourly epoch -> .zd timestamp file.

"Mühürlü" means a seal record covers the event's number. Whether the stored text is still the
sealed text is what range verification checks; the search page never claims that.
"""

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from integrity_verifier.core.models import EpochRecord, WindowRecord
from integrity_verifier.engine.kamusm_manager import inspect_token
from integrity_verifier.reports.pdf_generator import tr_time

SEALED, UNSEALED, SEAL_PENDING = "Mühürlü", "Mühürsüz", "Mühür Bekliyor"


class SealStatusLookup:
    """One instance per request: directory listings and records are read once and reused."""

    def __init__(self, store: Any, kamusm_manager: Any = None):
        self.store, self.kamusm = store, kamusm_manager
        self._groups: Dict[tuple, list] = {}
        self._names: Dict[str, List[str]] = {}
        self._records: Dict[str, dict] = {}
        self._stamps: Dict[str, Tuple[str, str]] = {}

    def _list(self, folder: str) -> List[str]:
        if folder not in self._names:
            names = [n for n in os.listdir(folder) if n.endswith(".json") and not n.startswith(".tmp_")] if os.path.isdir(folder) else []
            self._names[folder] = sorted(names, key=lambda n: int((re.findall(r"\d+", n) or ["0"])[-1]))
        return self._names[folder]

    def _load(self, path: str) -> dict:
        if path not in self._records:
            with open(path, encoding="utf-8") as f:
                self._records[path] = json.load(f)
        return self._records[path]

    def _window(self, source: str, partition: int, seq: int) -> Optional[WindowRecord]:
        folder = os.path.join(self.store.windows_dir, source, str(partition))
        names = self._list(folder)
        lo, hi = 0, len(names) - 1
        while lo <= hi:                         # numbers grow with the window index; empty windows carry none
            mid = i = (lo + hi) // 2
            while i <= hi and self._load(os.path.join(folder, names[i])).get("first_offset") is None:
                i += 1
            if i > hi:
                hi = mid - 1
                continue
            w = self._load(os.path.join(folder, names[i]))
            if seq < w["first_offset"]:
                hi = mid - 1
            elif seq > w["last_offset"]:
                lo = i + 1
            else:
                return WindowRecord.from_dict(w)
        return None

    def _epoch(self, w: WindowRecord) -> Optional[EpochRecord]:
        folder = self.store.epochs_dir
        names = self._list(folder)
        lo, hi = 0, len(names)
        while lo < hi:                          # first epoch ending after the window started
            mid = (lo + hi) // 2
            if self._load(os.path.join(folder, names[mid]))["end_time"] <= w.start_time:
                lo = mid + 1
            else:
                hi = mid
        for n in names[max(0, lo - 1):lo + 3]:  # a late window can land in a neighbouring epoch
            ep = self._load(os.path.join(folder, n))
            if w.window_root in ep["window_roots"]:
                return EpochRecord.from_dict(ep)
        return None

    def _stamp(self, epoch_id: str) -> Tuple[str, str]:
        if epoch_id not in self._stamps:
            path = self.store._get_epoch_path(epoch_id)
            if not os.path.exists(path + ".zd"):
                newer = any(os.path.exists(os.path.join(self.store.epochs_dir, n) + ".zd")
                            for n in self._list(self.store.epochs_dir) if n > os.path.basename(path))
                res = ("Damgasız (Kapsam Dışı)", f"{epoch_id}: damgalama açılmadan önceki dönem") if newer \
                    else ("Damga Bekliyor", f"{epoch_id}: Kamu SM damgası henüz alınmadı")
            else:
                tok = inspect_token(path, path + ".zd")
                if tok.get("parsed"):
                    res = ("Damgalı", f"{epoch_id} · Kamu SM damga zamanı: {tok.get('time')}") if tok.get("imprint_ok") \
                        else ("Damga Bozulma", f"{epoch_id}: damga bu dönem kaydına ait değil")
                else:                           # not an RFC 3161 token (e.g. a test stamp): ask the full check
                    v = self.kamusm.verify_epoch_file(path) if self.kamusm else {}
                    res = ("Damgalı (TEST)" if v.get("test_token") else "Damgalı", epoch_id) if v.get("valid") \
                        else ("Damga Bozulma", f"{epoch_id}: {v.get('details') or 'damga okunamadı'}")
            self._stamps[epoch_id] = res
        return self._stamps[epoch_id]

    def status(self, integrity: Any) -> Dict[str, str]:
        """{'status', 'kamusm_status', 'seal_detail'} for one event's "integrity" object."""
        try:
            raw_source, seq = str(integrity["source"]), int(integrity["seq"])
            source, _, part = raw_source.rpartition(":")
            if not source or not part.isdigit():
                source, part = raw_source, integrity.get("partition", 0)
            part = int(part)
        except (KeyError, TypeError, ValueError):
            return {"status": UNSEALED, "kamusm_status": UNSEALED, "seal_detail": "Kayıt SignaP'tan geçmemiş (integrity alanı yok)"}
        if "/" in source or os.sep in source or source in ("", ".", ".."):
            return {"status": UNSEALED, "kamusm_status": UNSEALED, "seal_detail": "Geçersiz kaynak adı"}
        if (source, part) not in self._groups:
            self._groups[(source, part)] = self.store.group_index(source, part)
        groups = self.store.groups_in_range(self._groups[(source, part)], seq, seq)
        if not groups:
            return {"status": SEAL_PENDING, "kamusm_status": "Mühür Bekliyor",
                    "seal_detail": f"{source} bölüm {part}, sıra {seq}: henüz mühür kaydı yok"}
        where = f"Grup {groups[0].group_id}"
        w = self._window(source, part, seq)
        if w is None or groups[0].group_merkle_root not in w.group_roots:
            return {"status": SEALED, "kamusm_status": "Damga Bekliyor", "seal_detail": f"{where}: 5 dakikalık pencere henüz kapanmadı"}
        # Old logs read late are sealed when they ARRIVE: range verification needs this time, not the log's own
        where += f" · Mühür penceresi: {tr_time(w.start_time)} - {tr_time(w.end_time, True)} (doğrulamada bu saati seçin)"
        ep = self._epoch(w)
        if ep is None:
            return {"status": SEALED, "kamusm_status": "Damga Bekliyor", "seal_detail": f"{where}: saatlik dönem henüz kapanmadı"}
        stamp, detail = self._stamp(ep.epoch_id)
        return {"status": SEALED, "kamusm_status": stamp, "seal_detail": f"{where} · {detail}"}
