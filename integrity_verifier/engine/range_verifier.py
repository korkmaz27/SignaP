"""
Core Range Batch Verification Engine (Aralık Toplu Doğrulama Motoru).
Executes range verification across Elasticsearch 9.5 and Platform Storage:
- Range window boundary expansion (requested vs actual verified).
- Unsealed window handling ("mühür bekleniyor").
- ILM retention policy inspection ("saklama süresi doldu").
- Platform downtime tracking ("kapsam dışı dönem").
- Unindexed / direct ingest detection ("kapsam dışı olay").
- WORM cross-checking and critical alarm generation.
- Authorized alteration (KVKK/reindex) reconciliation.
- Read-only PIT + search_after fetching with ILM tier retry.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
import json
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Any, Tuple

from integrity_verifier.core.canonical import canonicalize, canonicalize_raw, canonicalize_fields
from integrity_verifier.core.crypto import verify_signature, compute_hash, DEFAULT_HASH_ALGO
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import (
    WindowRecord, GroupRecord, AuthorizedAlterationRecord,
    GENESIS_WINDOW_ROOT, compute_window_root
)
from integrity_verifier.engine.es_client import (
    IElasticsearchClient, ElasticsearchAccessException, fetch_window_events_robust
)
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.storage.worm_store import IWORMStore

# Raw mode only needs these fields back from Elasticsearch (not the whole document).
RAW_SOURCE_FIELDS = ["event.original", "raw_message", "integrity.seq", "integrity.source", "_offset"]


@dataclass
class WindowVerificationDetail:
    window_id: str
    source: str
    partition: int
    window_index: int
    start_time: str
    end_time: str
    status: str                 # "DOĞRULANDI", "YETKİLİ DEĞİŞİKLİK", "BOZULMA TESPİT EDİLDİ",
                                # "DOĞRULANAMADI (ERİŞİM HATASI)", "MÜHÜR BEKLENİYOR",
                                # "SAKLAMA SÜRESİ DOLDU", "KAPSAM DIŞI DÖNEM"
    event_count: int
    group_count: int
    worm_status: str            # "MATCH", "SENKRON BEKLENİYOR", "MISMATCH_ALARM", "NOT_CONFIGURED"
    groups: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class RangeVerificationResult:
    status: str                 # "DOĞRULANDI", "DOĞRULANDI (YETKİLİ DEĞİŞİKLİKLER İÇERİYOR)",
                                # "KISMEN DOĞRULANDI", "BOZULMA TESPİT EDİLDİ", "DOĞRULANAMADI (ERİŞİM HATASI)"
    source: str
    partition: int
    requested_range: Dict[str, str]
    actual_verified_range: Dict[str, str]
    total_windows: int
    verified_windows_count: int
    awaiting_seal_count: int
    expired_retention_count: int
    out_of_scope_periods_count: int
    out_of_scope_events_count: int
    authorized_alterations_count: int
    corruption_count: int
    access_error_count: int
    has_critical_worm_alarm: bool
    windows: List[WindowVerificationDetail] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    verified_at: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    kamusm_enabled: bool = False
    kamusm_status: Optional[str] = None
    kamusm_details: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


STATUS_NOTHING_SEALED = "DOĞRULANACAK MÜHÜR YOK"


class RangeVerificationEngine:
    def __init__(
        self,
        local_store: LocalStore,
        es_client: IElasticsearchClient,
        platform_pub_key_pem: str,
        worm_store: Optional[IWORMStore] = None,
        window_duration_seconds: float = 300.0,
        kamusm_manager: Optional[Any] = None,
        fetch_parallelism: int = 8,
        fetch_batch_size: int = 5000
    ):
        # Groups are fetched from Elasticsearch concurrently (bounded: at most
        # fetch_parallelism groups in memory at once), then verified in order.
        self.fetch_parallelism = max(1, fetch_parallelism)
        self.fetch_batch_size = fetch_batch_size
        self._pool = ThreadPoolExecutor(max_workers=self.fetch_parallelism, thread_name_prefix="verify-fetch")
        self.local_store = local_store
        self.es_client = es_client
        self.platform_pub_key_pem = platform_pub_key_pem
        self.worm_store = worm_store
        self.window_duration_seconds = window_duration_seconds
        self.kamusm_manager = kamusm_manager

    def _parse_iso(self, iso_str: str) -> datetime:
        return datetime.strptime(iso_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)

    def _to_iso(self, dt: datetime) -> str:
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    def align_range_to_windows(self, start_iso: str, end_iso: str) -> Tuple[datetime, datetime]:
        """
        Expands requested range boundaries to encompass full window intervals.
        """
        start_dt = self._parse_iso(start_iso)
        end_dt = self._parse_iso(end_iso)

        dur = self.window_duration_seconds
        start_ts = (start_dt.timestamp() // dur) * dur
        end_ts = math_ceil_duration(end_dt.timestamp(), dur)

        return (
            datetime.fromtimestamp(start_ts, tz=timezone.utc),
            datetime.fromtimestamp(end_ts, tz=timezone.utc)
        )

    def verify_range(
        self,
        source: str,
        partition: int,
        requested_start_time: str,
        requested_end_time: str,
        es_target: Optional[str] = None
    ) -> RangeVerificationResult:
        es_target = es_target or source

        aligned_start, aligned_end = self.align_range_to_windows(requested_start_time, requested_end_time)
        actual_start_iso = self._to_iso(aligned_start)
        actual_end_iso = self._to_iso(aligned_end)

        now = datetime.now(timezone.utc)

        # 1. Inspect ILM Retention Policy for this stream
        ilm_retention_days = self.es_client.get_ilm_retention_days(es_target)
        ilm_cutoff_dt = now - timedelta(days=ilm_retention_days) if ilm_retention_days else None

        # 2. Check for out-of-scope events in Elasticsearch (events bypassing ingest layer)
        count_error = None
        try:
            out_of_scope_events = self.es_client.count_out_of_scope_events(
                es_target, actual_start_iso, actual_end_iso
            )
        except ElasticsearchAccessException as e:
            out_of_scope_events, count_error = 0, f"Mühürsüz kayıt sayımı yapılamadı: {e}"

        # 3. Load authorized alterations
        all_alts = self.local_store.list_alterations()
        valid_alts_by_group: Dict[str, List[AuthorizedAlterationRecord]] = {}
        for alt in all_alts:
            # Verify signature on alteration record
            if verify_signature(alt.get_signable_data(), alt.platform_signature, self.platform_pub_key_pem, alt.signature_algo):
                valid_alts_by_group.setdefault(alt.group_id, []).append(alt)

        # 4. Enumerate expected window intervals
        cur_ts = aligned_start.timestamp()
        end_ts = aligned_end.timestamp()

        window_details: List[WindowVerificationDetail] = []
        # roots of the sealed windows checked in this run (for the Kamu SM coverage check)
        range_window_roots: List[str] = []
        corruption_count = 0
        access_error_count = 0
        awaiting_seal_count = 0
        expired_retention_count = 0
        out_of_scope_periods_count = 0
        authorized_alterations_count = 0
        has_critical_worm_alarm = False
        all_errors: List[str] = []
        if count_error:                         # unknown is not zero: the result can not be "fully verified"
            access_error_count += 1
            all_errors.append(count_error)

        group_index = None
        all_stored_windows = self.local_store.list_windows(source, partition)
        stored_windows_by_start = {w.start_time: w for w in all_stored_windows}

        prev_expected_window_root = None

        while cur_ts < end_ts:
            w_start_dt = datetime.fromtimestamp(cur_ts, tz=timezone.utc)
            w_end_dt = w_start_dt + timedelta(seconds=self.window_duration_seconds)
            w_start_iso = self._to_iso(w_start_dt)
            w_end_iso = self._to_iso(w_end_dt)
            cur_ts += self.window_duration_seconds

            # Case A: Window is in the future or currently open -> MÜHÜR BEKLENİYOR
            if w_end_dt > now:
                awaiting_seal_count += 1
                window_details.append(WindowVerificationDetail(
                    window_id=f"{source}-{partition}-inflight",
                    source=source,
                    partition=partition,
                    window_index=-1,
                    start_time=w_start_iso,
                    end_time=w_end_iso,
                    status="MÜHÜR BEKLENİYOR",
                    event_count=0,
                    group_count=0,
                    worm_status="NOT_CONFIGURED"
                ))
                continue

            # Case B: Window is expired per ILM delete policy -> SAKLAMA SÜRESİ DOLDU
            if ilm_cutoff_dt and w_end_dt < ilm_cutoff_dt:
                expired_retention_count += 1
                window_details.append(WindowVerificationDetail(
                    window_id=f"{source}-{partition}-expired",
                    source=source,
                    partition=partition,
                    window_index=-1,
                    start_time=w_start_iso,
                    end_time=w_end_iso,
                    status="SAKLAMA SÜRESİ DOLDU",
                    event_count=0,
                    group_count=0,
                    worm_status="NOT_CONFIGURED"
                ))
                continue

            # Case C: Check if window record exists in local store
            w_rec = stored_windows_by_start.get(w_start_iso)
            if w_rec is None:
                # Platform downtime / missed window -> KAPSAM DIŞI DÖNEM
                out_of_scope_periods_count += 1
                window_details.append(WindowVerificationDetail(
                    window_id=f"{source}-{partition}-untracked",
                    source=source,
                    partition=partition,
                    window_index=-1,
                    start_time=w_start_iso,
                    end_time=w_end_iso,
                    status="KAPSAM DIŞI DÖNEM",
                    event_count=0,
                    group_count=0,
                    worm_status="NOT_CONFIGURED"
                ))
                continue

            # Case D: Sealed Window Verification
            win_errors = []
            win_status = "DOĞRULANDI"
            worm_status = "MATCH" if self.worm_store else "NOT_CONFIGURED"

            # Check window signature
            if w_rec.platform_signature:
                if not verify_signature(
                    bytes.fromhex(w_rec.window_root),
                    w_rec.platform_signature,
                    self.platform_pub_key_pem,
                    w_rec.signature_algo
                ):
                    win_errors.append(f"Pencere {w_rec.window_id} platform imzası GEÇERSİZ!")
                    win_status = "BOZULMA TESPİT EDİLDİ"
                    corruption_count += 1

            # Check chain continuity
            if prev_expected_window_root is not None:
                if w_rec.prev_window_root.lower() != prev_expected_window_root.lower():
                    win_errors.append(f"Pencere {w_rec.window_id} zincir kopukluğu! prev_window_root uyuşmuyor")
                    win_status = "BOZULMA TESPİT EDİLDİ"
                    corruption_count += 1
            prev_expected_window_root = w_rec.window_root

            # If empty window
            if w_rec.status == "EMPTY" or w_rec.event_count == 0:
                range_window_roots.append(w_rec.window_root)
                window_details.append(WindowVerificationDetail(
                    window_id=w_rec.window_id,
                    source=source,
                    partition=partition,
                    window_index=w_rec.window_index,
                    start_time=w_rec.start_time,
                    end_time=w_rec.end_time,
                    status=win_status,
                    event_count=0,
                    group_count=0,
                    worm_status=worm_status,
                    errors=win_errors
                ))
                continue

            # Verify groups in window (group files located by name, only this window's are read)
            group_details = []
            if group_index is None:
                group_index = self.local_store.group_index(source, partition)
            matching_groups = []
            if w_rec.first_offset is not None and w_rec.last_offset is not None:
                matching_groups = self.local_store.groups_in_range(group_index, w_rec.first_offset, w_rec.last_offset)

            # Fetch the groups' events from Elasticsearch in parallel; verified in order below.
            raw_mode = all(g.dataset_mode == "raw" for g in matching_groups)
            futures: Dict[int, Any] = {}

            def _submit(i: int) -> None:
                if i < len(matching_groups) and i not in futures:
                    g = matching_groups[i]
                    futures[i] = self._pool.submit(
                        fetch_window_events_robust, client=self.es_client, target=es_target,
                        source_filter=f"{source}:{partition}", first_offset=g.first_offset,
                        last_offset=g.last_offset, batch_size=self.fetch_batch_size,
                        source_includes=RAW_SOURCE_FIELDS if raw_mode else None)

            for i in range(self.fetch_parallelism):
                _submit(i)

            if not matching_groups and w_rec.group_roots:
                win_errors.append(f"Pencere {w_rec.window_id} için yerel depoda grup kayıtları bulunamadı!")
                win_status = "BOZULMA TESPİT EDİLDİ"
                corruption_count += 1

            for gi, matched_grp in enumerate(matching_groups):
                # 1. WORM Cross-Check
                if self.worm_store:
                    worm_key = f"groups/{source}/{partition}/{matched_grp.group_id}.json"
                    worm_data = self.worm_store.get_object(worm_key)
                    if worm_data is None:
                        worm_status = "SENKRON BEKLENİYOR"
                    else:
                        worm_group_dict = json.loads(worm_data.decode("utf-8"))
                        if worm_group_dict.get("group_merkle_root", "").lower() != matched_grp.group_merkle_root.lower():
                            worm_status = "MISMATCH_ALARM"
                            has_critical_worm_alarm = True
                            win_status = "BOZULMA TESPİT EDİLDİ"
                            corruption_count += 1
                            win_errors.append(
                                f"KRİTİK GÜVENLİK ALARMI: Yerel grup hash'i ile WORM kopyası uyuşmuyor! (Grup: {matched_grp.group_id})"
                            )

                # Check if group root is in window's recorded group_roots
                if matched_grp.group_merkle_root not in w_rec.group_roots:
                    win_errors.append(
                        f"Pencere {w_rec.window_id}: Grup {matched_grp.group_id} Merkle kökü pencere kaydında bulunmuyor!"
                    )
                    win_status = "BOZULMA TESPİT EDİLDİ"
                    corruption_count += 1

                # 2. Fetch events from Elasticsearch (started in parallel above)
                try:
                    _submit(gi + self.fetch_parallelism)
                    es_events = futures.pop(gi).result()
                except ElasticsearchAccessException as e:
                    win_status = "DOĞRULANAMADI (ERİŞİM HATASI)"
                    access_error_count += 1
                    win_errors.append(f"Elasticsearch erişim hatası: {str(e)}")
                    break

                # 3. Verify event count & Merkle root
                tree = MerkleTree(algo=matched_grp.hash_algo)
                for ev in es_events:
                    if matched_grp.dataset_mode == "raw":
                        raw_val = ev.get("event", {}).get("original", ev.get("raw_message", ""))
                        leaf_bytes = raw_val.encode("utf-8") if isinstance(raw_val, str) else canonicalize(raw_val)
                    else:
                        leaf_bytes = canonicalize_fields(ev, matched_grp.field_list)
                    tree.add_leaf(leaf_bytes)

                computed_root = tree.root_hex
                computed_count = len(es_events)

                # Check event_ids_hash
                es_ids = [str(ev.get("integrity", {}).get("seq", ev.get("_offset", ""))) for ev in es_events]
                computed_ids_hash = compute_hash(canonicalize(es_ids), matched_grp.hash_algo)

                group_ok = (
                    computed_root.lower() == matched_grp.group_merkle_root.lower() and
                    computed_count == matched_grp.event_count and
                    computed_ids_hash.lower() == matched_grp.event_ids_hash.lower()
                )

                if group_ok:
                    group_details.append({
                        "group_id": matched_grp.group_id,
                        "status": "DOĞRULANDI",
                        "events": computed_count,
                        "es_root_hash": computed_root,
                        "sealed_root_hash": matched_grp.group_merkle_root,
                        "sealed_events": matched_grp.event_count,
                    })
                else:
                    # Reconciliation with authorized alterations
                    # Mathematical proof: If we revert the authorized events back to their original signed hashes,
                    # does the recomputed group Merkle root match the recorded group_merkle_root?
                    alts = valid_alts_by_group.get(matched_grp.group_id, [])
                    fully_explained = False

                    if alts:
                        # Collect all authorized original event hashes
                        revert_hashes = {}
                        for a in alts:
                            revert_hashes.update(a.original_event_hashes)

                        # Rebuild tree with authorized leaves reverted
                        reconstructed_tree = MerkleTree(algo=matched_grp.hash_algo)
                        for ev in es_events:
                            seq = ev.get("integrity", {}).get("seq", ev.get("_offset"))
                            eid = f"{matched_grp.source}:{matched_grp.partition}:{seq}"
                            if eid in revert_hashes:
                                reconstructed_tree.add_leaf(bytes.fromhex(revert_hashes[eid]))
                            else:
                                if matched_grp.dataset_mode == "raw":
                                    raw_val = ev.get("event", {}).get("original", ev.get("raw_message", ""))
                                    leaf_bytes = raw_val.encode("utf-8") if isinstance(raw_val, str) else canonicalize(raw_val)
                                else:
                                    leaf_bytes = canonicalize_fields(ev, matched_grp.field_list)
                                reconstructed_tree.add_leaf(leaf_bytes)

                        if reconstructed_tree.root_hex.lower() == matched_grp.group_merkle_root.lower():
                            fully_explained = True

                    if fully_explained:
                        # Legally altered and fully explains the discrepancy
                        authorized_alterations_count += 1
                        win_status = "YETKİLİ DEĞİŞİKLİK"
                        group_details.append({
                            "group_id": matched_grp.group_id,
                            "status": "YETKİLİ DEĞİŞİKLİK",
                            "alteration_id": alts[0].alteration_id,
                            "events": computed_count,
                            "es_root_hash": computed_root,
                            "sealed_root_hash": matched_grp.group_merkle_root,
                            "sealed_events": matched_grp.event_count,
                        })
                    else:
                        # Either unauthorized alteration or authorized alteration does not fully explain mismatch
                        win_status = "BOZULMA TESPİT EDİLDİ"
                        corruption_count += 1
                        win_errors.append(
                            f"Grup {matched_grp.group_id} bozulma: Yetkili değişiklik kaydı uyuşmazlığı tam olarak açıklamıyor!"
                        )
                        group_details.append({
                            "group_id": matched_grp.group_id,
                            "status": "BOZULMA TESPİT EDİLDİ",
                            "events": computed_count,
                            "es_root_hash": computed_root,
                            "sealed_root_hash": matched_grp.group_merkle_root,
                            "sealed_events": matched_grp.event_count,
                        })

            # Every group root recorded (and signed) in the window must have been checked.
            # A group record missing from the local store would otherwise be skipped silently.
            if win_status != "DOĞRULANAMADI (ERİŞİM HATASI)":
                checked_roots = {g.group_merkle_root.lower() for g in matching_groups}
                missing_roots = [r for r in w_rec.group_roots if r.lower() not in checked_roots]
                for r in missing_roots:
                    win_status = "BOZULMA TESPİT EDİLDİ"
                    corruption_count += 1
                    win_errors.append(
                        f"Pencere {w_rec.window_id}: imzalı pencere kaydındaki grup (kök {r[:16]}...) "
                        f"yerel mühür deposunda bulunamadı; bu grubun olayları doğrulanamadı!"
                    )
                    group_details.append({
                        "group_id": "(mühür kaydı eksik)",
                        "status": "BOZULMA TESPİT EDİLDİ",
                        "events": 0,
                        "es_root_hash": None,
                        "sealed_root_hash": r,
                        "sealed_events": None,
                    })

            if win_errors:
                all_errors.extend(win_errors)
            range_window_roots.append(w_rec.window_root)

            window_details.append(WindowVerificationDetail(
                window_id=w_rec.window_id,
                source=source,
                partition=partition,
                window_index=w_rec.window_index,
                start_time=w_rec.start_time,
                end_time=w_rec.end_time,
                status=win_status,
                event_count=w_rec.event_count,
                group_count=w_rec.group_count,
                worm_status=worm_status,
                groups=group_details,
                errors=win_errors
            ))

        # 5. Compute overall result according to strict specification rules:
        if corruption_count > 0 or has_critical_worm_alarm:
            overall_status = "BOZULMA TESPİT EDİLDİ"
        elif access_error_count > 0 and len([w for w in window_details if w.status == "DOĞRULANDI"]) == 0:
            overall_status = "DOĞRULANAMADI (ERİŞİM HATASI)"
        elif (access_error_count == 0 and not range_window_roots
              and out_of_scope_periods_count == 0 and out_of_scope_events == 0):
            # Not a single sealed window was checked (future/open or expired range):
            # reporting "verified" here would vouch for data nobody looked at.
            overall_status = STATUS_NOTHING_SEALED
        elif access_error_count > 0 or out_of_scope_periods_count > 0 or out_of_scope_events > 0:
            overall_status = "KISMEN DOĞRULANDI"
        elif authorized_alterations_count > 0:
            overall_status = "DOĞRULANDI (YETKİLİ DEĞİŞİKLİKLER İÇERİYOR)"
        else:
            overall_status = "DOĞRULANDI"

        verified_windows = len([w for w in window_details if "DOĞRULANDI" in w.status or w.status == "YETKİLİ DEĞİŞİKLİK"])

        # 5.5 Optional Kamu SM verification
        kamusm_enabled = bool(self.kamusm_manager and self.kamusm_manager.is_enabled())
        kamusm_status = None
        kamusm_details = None
        if kamusm_enabled:
            # Only epochs overlapping the verified range, and every verified window must be
            # covered by a timestamped epoch (an epoch's window_roots).
            epochs = [ep for ep in self.local_store.list_epochs()
                      if ep.start_time < actual_end_iso and ep.end_time > actual_start_iso]
            covered_roots = set()
            any_tampered = False
            stamped, test_stamps = 0, 0
            for ep in epochs:
                ep_path = self.local_store._get_epoch_path(ep.epoch_id)
                res = self.kamusm_manager.verify_epoch_file(ep_path)
                if res.get("status") == "TAMPERED":
                    any_tampered = True
                    kamusm_details = f"{ep.epoch_id}: {res.get('details')}"
                    break
                if res.get("valid"):
                    stamped += 1
                    test_stamps += 1 if res.get("test_token") else 0
                    covered_roots.update(ep.window_roots)
            uncovered = [r for r in range_window_roots if r not in covered_roots]
            if any_tampered:
                kamusm_status = "BOZULMA TESPİT EDİLDİ"
            elif range_window_roots and not uncovered:
                kamusm_status = "DOĞRULANDI"
                kamusm_details = (f"{len(range_window_roots)} pencerenin tamamı {stamped} Kamu SM zaman damgalı "
                                  f"dönemde yer alıyor.")
                if test_stamps:
                    kamusm_details += f" UYARI: {test_stamps} damga TEST damgasıdır (gerçek Kamu SM değil)."
            else:
                kamusm_status = "DAMGA BEKLİYOR"
                kamusm_details = (f"{len(uncovered)}/{len(range_window_roots)} pencere henüz damgalı bir dönemde değil "
                                  f"(dönem kapanmadı, damga alınamadı ya da damgalama sonradan açıldı).")

        return RangeVerificationResult(
            status=overall_status,
            source=source,
            partition=partition,
            requested_range={"start_time": requested_start_time, "end_time": requested_end_time},
            actual_verified_range={"start_time": actual_start_iso, "end_time": actual_end_iso},
            total_windows=len(window_details),
            verified_windows_count=verified_windows,
            awaiting_seal_count=awaiting_seal_count,
            expired_retention_count=expired_retention_count,
            out_of_scope_periods_count=out_of_scope_periods_count,
            out_of_scope_events_count=out_of_scope_events,
            authorized_alterations_count=authorized_alterations_count,
            corruption_count=corruption_count,
            access_error_count=access_error_count,
            has_critical_worm_alarm=has_critical_worm_alarm,
            windows=window_details,
            errors=all_errors,
            kamusm_enabled=kamusm_enabled,
            kamusm_status=kamusm_status,
            kamusm_details=kamusm_details
        )


def math_ceil_duration(ts: float, dur: float) -> float:
    remainder = ts % dur
    if remainder == 0:
        return ts
    return ts + (dur - remainder)
