"""
Live sealer for events pushed by Logstash (http output, format => json_batch).

Each event must carry:
    integrity.source     data stream name, optionally suffixed with ":<partition>"
    integrity.partition  (optional) partition number; defaults to the suffix above or 0
    integrity.seq        monotonically increasing sequence number per (source, partition)
    event.original       the raw log line exactly as it is stored in Elasticsearch

The same event (same seq, same event.original) must be written to Elasticsearch with
integrity.source = "<source>:<partition>" so the range verifier can find it.

Durability model (at-least-once from Logstash, exactly-once sealing):
  1. accepted events are appended to a write-ahead log (WAL) and fsync'ed,
  2. they are fed to SealerService (groups / windows / epochs written atomically),
  3. a small state file (last seq, last sealed seq, open window and epoch) is saved.
Logstash only gets HTTP 200 after step 1, so a crash never loses an acknowledged event.
On restart the open window/epoch are restored and WAL events after the last sealed
group are replayed; group and window ids are deterministic, so replays overwrite
identical files.  Duplicate deliveries (seq <= last seq) are ignored.

Window time is the time SignaP received the batch, so windows close on a timer even
when no traffic arrives (empty windows are sealed and chained as "EMPTY").
"""

import json
import os
import tempfile
import threading
import time
from dataclasses import asdict
from typing import Any, Dict, List, Optional, Tuple

from integrity_verifier.sealer.config import SealerConfig
from integrity_verifier.sealer.consumer import KafkaRecord
from integrity_verifier.sealer.epoch_manager import OpenEpochState
from integrity_verifier.sealer.service import SealerService
from integrity_verifier.sealer.window_manager import OpenWindowState


class LiveRecord(KafkaRecord):
    """KafkaRecord whose leaf is always event.original (no JSON re-parsing of the raw line)."""

    def __init__(self, source: str, partition: int, seq: int, ts: float, original: str):
        super().__init__(topic=source, partition=partition, offset=seq,
                         timestamp_ms=int(ts * 1000), value=b"")
        self.original = original
        self.ts = ts

    def value_as_json(self) -> Optional[Dict[str, Any]]:
        return {"event": {"original": self.original}}


class IngestError(ValueError):
    pass


def parse_event(ev: Dict[str, Any]) -> Tuple[str, int, int, str]:
    """Returns (source, partition, seq, original) or raises IngestError."""
    if not isinstance(ev, dict):
        raise IngestError("olay bir JSON nesnesi değil")
    integ = ev.get("integrity")
    if not isinstance(integ, dict):
        # tolerate flattened field names
        integ = {k.split(".", 1)[1]: v for k, v in ev.items() if k.startswith("integrity.")}
    src = integ.get("source")
    if not isinstance(src, str) or not src.strip():
        raise IngestError("integrity.source eksik")
    src = src.strip()
    part = integ.get("partition")
    if ":" in src:
        base, _, suffix = src.rpartition(":")
        if suffix.isdigit():
            src = base
            if part is None:
                part = int(suffix)
    try:
        part = int(part) if part is not None else 0
        seq = int(integ.get("seq"))
    except (TypeError, ValueError):
        raise IngestError("integrity.seq / integrity.partition sayı değil")
    if part < 0 or seq < 0:
        raise IngestError("negatif seq / partition")
    if "/" in src or src.startswith("."):
        raise IngestError("geçersiz kaynak adı")

    original = None
    evd = ev.get("event")
    if isinstance(evd, dict):
        original = evd.get("original")
    if original is None:
        original = ev.get("event.original")
    if not isinstance(original, str):
        raise IngestError("event.original eksik")
    return src, part, seq, original


class LiveSealer:
    def __init__(self, store_dir: str, state_dir: str, priv_pem: str, pub_pem: str,
                 config: Optional[SealerConfig] = None, tick_seconds: float = 2.0,
                 wal_compact_bytes: int = 64 * 1024 * 1024, clock=time.time,
                 seal_epochs: bool = True, owner_id: Optional[str] = None,
                 owners_dir: Optional[str] = None):
        self.state_dir = os.path.abspath(state_dir)
        os.makedirs(self.state_dir, exist_ok=True)
        self.state_file = os.path.join(self.state_dir, "live_sealer_state.json")
        self.wal_file = os.path.join(self.state_dir, "live_sealer.wal")
        self.clock = clock
        self.tick_seconds = tick_seconds
        self.wal_compact_bytes = wal_compact_bytes
        self._wal_compact_at = wal_compact_bytes   # next compaction size, see _compact_wal
        self._state_saved_at = 0.0
        self._state_mark: Any = None

        # seal_epochs=False: this sealer is one shard of several; epochs (cross-partition)
        # are sealed by a single EpochAggregator in the main process instead.
        self.seal_epochs = seal_epochs
        # owner_id/owners_dir: each (source, partition) may be sealed by exactly one shard.
        self.owner_id = owner_id
        self.owners_dir = owners_dir
        self._owned: Dict[Tuple[str, int], bool] = {}
        if owners_dir:
            os.makedirs(owners_dir, exist_ok=True)
        self.service = SealerService(store_dir, initial_config=config or SealerConfig(group_max_events=50000),
                                     platform_priv_key_pem=priv_pem, platform_pub_key_pem=pub_pem)
        self._lock = threading.RLock()
        self._last_seq: Dict[Tuple[str, int], int] = {}
        self._sealed_upto: Dict[Tuple[str, int], int] = {}
        self._last_ts = 0.0
        self.stats = {"accepted": 0, "duplicates": 0, "gaps": 0, "rejected": 0,
                      "batches": 0, "last_error": None, "last_batch_at": None}

        # No WORM store is wired to the live path yet: do not pile up an unsynced queue on disk.
        for mgr in (self.service.group_manager, self.service.window_manager, self.service.epoch_manager):
            mgr.sync_queue = None

        gm = self.service.group_manager
        orig_seal_group = gm.seal_group

        def _seal_group_tracking(source, partition, cfg):
            grp = orig_seal_group(source, partition, cfg)
            if grp is not None:
                self._sealed_upto[(source, partition)] = grp.last_offset
            return grp

        gm.seal_group = _seal_group_tracking

        self._restore()
        self._wal = open(self.wal_file, "a", encoding="utf-8")
        self._stop = threading.Event()
        self._timer: Optional[threading.Thread] = None

    # ------------------------------------------------------------------ state

    def _now(self) -> float:
        t = self.clock()
        if t < self._last_ts:
            t = self._last_ts
        self._last_ts = t
        return t

    def _save_state(self) -> None:
        wm = self.service.window_manager
        em = self.service.epoch_manager
        parts = []
        for key in sorted(set(self._last_seq) | set(wm._open_windows)):
            ow = wm._open_windows.get(key)
            parts.append({
                "source": key[0], "partition": key[1],
                "last_seq": self._last_seq.get(key, -1),
                "sealed_upto": self._sealed_upto.get(key, -1),
                "open_window": asdict(ow) if ow else None,
            })
        data = {
            "version": 1,
            "last_ts": self._last_ts,
            "partitions": parts,
            "open_epoch": asdict(em._open_epoch) if em._open_epoch else None,
            "stats": self.stats,
        }
        fd, tmp = tempfile.mkstemp(dir=self.state_dir, prefix=".state_", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.state_file)
        self._state_saved_at = time.monotonic()
        self._state_mark = self._progress_mark()

    def _progress_mark(self) -> Tuple:
        """Changes when something the WAL cannot rebuild has changed (sealed group/window/epoch, new partition)."""
        svc = self.service
        return (svc._sealed_groups_count, svc._sealed_windows_count, svc._sealed_epochs_count,
                len(self._last_seq), len(svc.window_manager._open_windows))

    def _restore(self) -> None:
        wm = self.service.window_manager
        em = self.service.epoch_manager
        store = self.service.local_store
        cfg = self.service.config
        if os.path.exists(self.state_file):
            with open(self.state_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            self._last_ts = float(data.get("last_ts", 0.0))
            self.stats.update(data.get("stats") or {})
            for p in data.get("partitions", []):
                key = (p["source"], int(p["partition"]))
                self._last_seq[key] = int(p.get("last_seq", -1))
                self._sealed_upto[key] = int(p.get("sealed_upto", -1))
                ow = p.get("open_window")
                latest = store.get_latest_window(*key)
                if ow and (latest is None or latest.window_index < ow["window_index"]):
                    wm._open_windows[key] = OpenWindowState(**ow)
                elif latest is not None:
                    # crashed after a window was written but before state was saved
                    if latest.last_offset is not None:
                        self._sealed_upto[key] = max(self._sealed_upto[key], latest.last_offset)
                    wm._init_window_state(key[0], key[1], self._last_ts, cfg)
            oe = data.get("open_epoch")
            latest_ep = store.get_latest_epoch()
            if oe and (latest_ep is None or latest_ep.epoch_index < oe["epoch_index"]):
                em._open_epoch = OpenEpochState(**oe)

        # replay WAL events that were acknowledged but not yet in a sealed group
        replayed = 0
        self._last_seq_replayed: Dict[Tuple[str, int], int] = {}
        if os.path.exists(self.wal_file):
            with open(self.wal_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        r = json.loads(line)
                    except ValueError:
                        break  # torn last line: it was never acknowledged
                    rows = r["e"] if "e" in r else [[r["s"], r["p"], r["q"], r["o"]]]
                    ts = float(r["t"])
                    recs = []
                    for src, part, seq, original in rows:
                        key = (src, int(part))
                        seq = int(seq)
                        if seq <= self._sealed_upto.get(key, -1) or seq <= self._last_seq_replayed.get(key, -1):
                            continue
                        recs.append(LiveRecord(key[0], key[1], seq, ts, original))
                        self._last_seq[key] = max(self._last_seq.get(key, -1), seq)
                        self._last_seq_replayed[key] = seq
                    if recs:
                        self._last_ts = max(self._last_ts, ts)
                        self._process_batch(recs, ts)
                        replayed += len(recs)
        self.replayed_on_start = replayed
        self._compact_wal()
        self._save_state()

    def _compact_wal(self) -> None:
        """
        Rewrites the WAL keeping only events of still-open groups. The next compaction happens only after the
        file has doubled: with many partitions or long events the open groups alone can exceed
        wal_compact_bytes, and a fixed limit would rewrite the whole file on every batch.
        """
        gm = self.service.group_manager
        fd, tmp = tempfile.mkstemp(dir=self.state_dir, prefix=".wal_", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            by_ts: Dict[float, list] = {}
            for st in gm._open_groups.values():
                for rec in st.records:
                    by_ts.setdefault(rec.ts, []).append(
                        [rec.topic, rec.partition, rec.offset, rec.original])
            for t in sorted(by_ts):
                f.write(json.dumps({"t": t, "e": by_ts[t]}, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
            self._wal_compact_at = max(self.wal_compact_bytes, 2 * f.tell())
        old = getattr(self, "_wal", None)
        os.replace(tmp, self.wal_file)
        if old is not None:
            old.close()
            self._wal = open(self.wal_file, "a", encoding="utf-8")

    # ------------------------------------------------------------------ ingest

    def _owns(self, key: Tuple[str, int]) -> bool:
        """Claims (source, partition) for this shard on first use; False if another shard owns it."""
        if not self.owners_dir or not self.owner_id:
            return True
        cached = self._owned.get(key)
        if cached is not None:
            return cached
        path = os.path.join(self.owners_dir, f"{key[0]}__{key[1]}")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "w") as f:
                f.write(self.owner_id)
            owner = self.owner_id
        except FileExistsError:
            with open(path, "r") as f:
                owner = f.read().strip()
        ok = owner == self.owner_id
        self._owned[key] = ok
        return ok

    def _process_batch(self, records: List[LiveRecord], ts: float) -> None:
        """Same result as SealerService.process_record per record, with window/epoch checks once per batch."""
        svc = self.service
        cfg = svc.config
        for key in {(r.topic, r.partition) for r in records}:
            for w in svc.window_manager.check_and_seal_windows(key[0], key[1], ts, cfg):
                svc._sealed_windows_count += 1
                if self.seal_epochs:
                    svc.epoch_manager.record_sealed_window(w)
        if self.seal_epochs:
            svc._sealed_epochs_count += len(svc.epoch_manager.check_and_seal_epochs(ts))
        svc._latest_seen_timestamp = max(svc._latest_seen_timestamp, ts)
        add = svc.group_manager.add_record
        record_group = svc.window_manager.record_sealed_group
        for rec in records:
            grp = add(rec, cfg)
            if grp is not None:
                svc._sealed_groups_count += 1
                record_group(grp)

    def ingest(self, events: List[Any]) -> Dict[str, Any]:
        """Seals a batch. Returns counts; raises nothing for bad events (they are counted)."""
        res = {"accepted": 0, "duplicates": 0, "gaps": 0, "rejected": 0, "errors": []}
        with self._lock:
            ts = self._now()
            accepted: List[LiveRecord] = []
            wal_rows: List[list] = []
            batch_last: Dict[Tuple[str, int], int] = {}
            for ev in events:
                try:
                    src, part, seq, original = parse_event(ev)
                except IngestError as e:
                    res["rejected"] += 1
                    if len(res["errors"]) < 5:
                        res["errors"].append(str(e))
                    continue
                key = (src, part)
                if not self._owns(key):
                    res["rejected"] += 1
                    if len(res["errors"]) < 5:
                        res["errors"].append(f"{src}:{part} başka bir dinleyiciye (shard) ait")
                    continue
                last = batch_last.get(key, self._last_seq.get(key, -1))
                if seq <= last:
                    res["duplicates"] += 1
                    continue
                if seq != last + 1 and last >= 0:
                    res["gaps"] += 1
                batch_last[key] = seq
                accepted.append(LiveRecord(src, part, seq, ts, original))
                wal_rows.append([src, part, seq, original])

            if accepted:
                # one JSON line per batch: a torn last line was never acknowledged
                self._wal.write(json.dumps({"t": ts, "e": wal_rows}, ensure_ascii=False) + "\n")
                self._wal.flush()
                os.fsync(self._wal.fileno())
                self._process_batch(accepted, ts)
                self._last_seq.update(batch_last)

            res["accepted"] = len(accepted)
            for k in ("accepted", "duplicates", "gaps", "rejected"):
                self.stats[k] += res[k]
            self.stats["batches"] += 1
            self.stats["last_batch_at"] = ts
            if res["errors"]:
                self.stats["last_error"] = res["errors"][0]
            # Accepted events are already durable in the WAL; the state file is needed only when a group,
            # window or partition changed (plus every few seconds for the counters).
            if self._progress_mark() != self._state_mark or time.monotonic() - self._state_saved_at > 5:
                self._save_state()
            if self._wal.tell() > self._wal_compact_at:
                self._save_state()   # sealed positions must be on disk before their events leave the WAL
                self._compact_wal()
        return res

    def tick(self) -> None:
        """Closes due windows/epochs for every known partition, also without traffic."""
        with self._lock:
            now = self._now()
            sealed_any = False
            for (src, part) in list(self.service.window_manager._open_windows.keys()):
                wins = self.service.window_manager.check_and_seal_windows(src, part, now, self.service.config)
                for w in wins:
                    self.service._sealed_windows_count += 1
                    if self.seal_epochs:
                        self.service.epoch_manager.record_sealed_window(w)
                    sealed_any = True
            eps = self.service.epoch_manager.check_and_seal_epochs(now) if self.seal_epochs else []
            if eps:
                self.service._sealed_epochs_count += len(eps)
                sealed_any = True
            if sealed_any:
                self._save_state()
                self._compact_wal()

    # ------------------------------------------------------------------ lifecycle

    def start(self) -> None:
        if self._timer and self._timer.is_alive():
            return
        self._stop.clear()

        def loop():
            while not self._stop.wait(self.tick_seconds):
                try:
                    self.tick()
                except Exception as exc:  # keep the timer alive, surface the error
                    self.stats["last_error"] = f"tick: {exc}"

        self._timer = threading.Thread(target=loop, daemon=True, name="LiveSealerTimer")
        self._timer.start()

    def stop(self) -> None:
        self._stop.set()
        if self._timer:
            self._timer.join(timeout=5)
        with self._lock:
            try:
                self._save_state()
                self._wal.close()
            except Exception:
                pass

    def status(self) -> Dict[str, Any]:
        with self._lock:
            wm = self.service.window_manager
            parts = []
            for key in sorted(set(self._last_seq) | set(wm._open_windows)):
                ow = wm._open_windows.get(key)
                parts.append({
                    "source": key[0], "partition": key[1],
                    "last_seq": self._last_seq.get(key, -1),
                    "sealed_upto": self._sealed_upto.get(key, -1),
                    "open_window_index": ow.window_index if ow else None,
                    "open_window_end": ow.end_time_seconds if ow else None,
                })
            m = self.service.get_metrics()
            return {
                "enabled": True,
                "partitions": parts,
                "stats": dict(self.stats),
                "sealed_groups": m["sealed_groups"],
                "sealed_windows": m["sealed_windows"],
                "sealed_epochs": m["sealed_epochs"],
                "window_seconds": self.service.config.window_duration_seconds,
                "replayed_on_start": self.replayed_on_start,
            }
