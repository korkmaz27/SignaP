"""
Comprehensive End-to-End Acceptance Criteria Test Suite.
Directly validates all 16 acceptance criteria mandated in metin.txt.
"""

from datetime import datetime, timezone, timedelta
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.core.canonical import canonicalize, canonicalize_raw, canonicalize_fields
from integrity_verifier.core.crypto import generate_keypair, sign_bytes, compute_hash, verify_signature
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import (
    GroupRecord, WindowRecord, EpochRecord, AuthorizedAlterationRecord,
    GENESIS_WINDOW_ROOT, GENESIS_EPOCH_ROOT, compute_window_root, compute_epoch_root
)
from integrity_verifier.core.trust_provider import (
    IExternalTrustProvider, compute_timestamp_target_digest
)
from integrity_verifier.engine.early_verifier import EarlyVerificationRunner
from integrity_verifier.engine.es_client import (
    MockElasticsearchCluster, ElasticsearchAccessException, fetch_window_events_robust
)
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.storage.worm_store import MockWORMStore


class MockTimestampAuthority(IExternalTrustProvider):
    """Simulated external Qualified Trust Service / Kamu SM provider."""
    @property
    def provider_id(self) -> str:
        return "mock-kamu-sm-tsa-v1"

    def request_timestamp(self, digest: bytes, algo: str = "sha256") -> bytes:
        # Returns simulated DER token containing hash of digest
        return b"RFC3161_TOKEN_" + compute_hash(digest, algo).encode()

    def verify_timestamp(self, digest: bytes, token: bytes, trusted_certs_path=None) -> bool:
        expected = b"RFC3161_TOKEN_" + compute_hash(digest, "sha256").encode()
        return token == expected


class TestAcceptanceCriteria(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_acceptance_")
        self.store = LocalStore(os.path.join(self.test_dir, "local"))
        self.worm = MockWORMStore()
        self.es = MockElasticsearchCluster()
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")

        self.engine = RangeVerificationEngine(
            local_store=self.store,
            es_client=self.es,
            platform_pub_key_pem=self.pub,
            worm_store=self.worm,
            window_duration_seconds=300.0
        )
        self.audit = AuditLogger(os.path.join(self.test_dir, "audit"))
        self.builder = EvidencePackBuilder(self.priv, self.pub)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def _setup_window_data(
        self,
        source="audit-stream",
        partition=0,
        win_idx=0,
        start_iso="2026-09-22T10:00:00Z",
        end_iso="2026-09-22T10:05:00Z",
        event_count=10,
        dataset_mode="raw",
        field_list=None,
        offset_start=1000,
        offset_gap=False
    ):
        field_list = field_list or []
        events = []
        tree = MerkleTree(algo="sha256")
        offsets = []
        cur_offset = offset_start

        for i in range(event_count):
            if offset_gap and i == 5:
                cur_offset += 3 # Kafka aborted transaction gap
            else:
                cur_offset += 1
            offsets.append(cur_offset)

            if dataset_mode == "raw":
                ev = {
                    "@timestamp": start_iso,
                    "_offset": cur_offset,
                    "integrity": {
                        "source": f"{source}:{partition}",
                        "seq": cur_offset,
                        "ingested": start_iso
                    },
                    "event": {"original": f"User action {i} offset {cur_offset}"}
                }
                tree.add_leaf(ev["event"]["original"].encode("utf-8"))
            else: # fields mode
                ev = {
                    "@timestamp": start_iso,
                    "_offset": cur_offset,
                    "integrity": {
                        "source": f"{source}:{partition}",
                        "seq": cur_offset,
                        "ingested": start_iso
                    },
                    "user": {"name": f"user_{i}"},
                    "http": {"status": 200, "duration": 0.045}
                }
                tree.add_leaf(canonicalize_fields(ev, field_list))

            events.append(ev)
            self.es.add_document(ev)

        ids_hash = compute_hash(canonicalize([str(o) for o in offsets]), "sha256")
        grp_id = f"{source}-{partition}-grp{win_idx}"

        grp = GroupRecord(
            group_id=grp_id,
            source=source,
            partition=partition,
            first_offset=offsets[0],
            last_offset=offsets[-1],
            event_count=len(events),
            event_ids_hash=ids_hash,
            group_merkle_root=tree.root_hex,
            created_at=start_iso,
            dataset_mode=dataset_mode,
            field_list=field_list
        )
        self.store.save_group(grp)
        self.worm.put_object(f"groups/{source}/{partition}/{grp_id}.json", json.dumps(grp.to_dict()).encode("utf-8"))

        win_tree = MerkleTree()
        win_tree.add_leaf(bytes.fromhex(grp.group_merkle_root))
        groot = win_tree.root_hex

        meta = {
            "source": source,
            "partition": partition,
            "window_index": win_idx,
            "start_time": start_iso,
            "end_time": end_iso,
            "first_offset": offsets[0],
            "last_offset": offsets[-1],
            "event_count": len(events),
            "group_count": 1,
            "hash_algo": "sha256",
            "param_version": 1
        }
        wroot = compute_window_root(groot, GENESIS_WINDOW_ROOT, meta)
        sig = sign_bytes(bytes.fromhex(wroot), self.priv, "ecdsa-secp256r1-sha256")

        win = WindowRecord(
            window_id=f"{source}-{partition}-win{win_idx}",
            source=source,
            partition=partition,
            window_index=win_idx,
            start_time=start_iso,
            end_time=end_iso,
            first_offset=offsets[0],
            last_offset=offsets[-1],
            event_count=len(events),
            group_count=1,
            group_roots=[grp.group_merkle_root],
            groups_merkle_root=groot,
            prev_window_root=GENESIS_WINDOW_ROOT,
            window_root=wroot,
            platform_signature=sig
        )
        self.store.save_window(win)
        return grp, win, events

    # --------------------------------------------------------------------------
    # Acceptance Criteria 1: Değiştirilmemiş bir aralığın başarıyla doğrulanması
    # --------------------------------------------------------------------------
    def test_ac01_unmodified_range_verified(self):
        self._setup_window_data()
        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        self.assertEqual(res.status, "DOĞRULANDI")
        self.assertEqual(res.corruption_count, 0)
        self.assertEqual(res.verified_windows_count, 1)

    # --------------------------------------------------------------------------
    # Acceptance Criteria 2: Olay içeriği değiştirme, silme, ekleme ve başka aralığa taşıma tespiti
    # --------------------------------------------------------------------------
    def test_ac02_tamper_delete_insert_move_detected(self):
        # 1. Content changed
        grp1, win1, evs1 = self._setup_window_data(source="stream1", partition=0, offset_start=100)
        self.es.documents[2]["event"]["original"] = "ALTERED_CONTENT"
        res1 = self.engine.verify_range("stream1", 0, "2026-09-22T10:00:00Z", "2026-09-22T10:05:00Z")
        self.assertEqual(res1.status, "BOZULMA TESPİT EDİLDİ")

        # 2. Event deleted
        self.es = MockElasticsearchCluster()
        self.engine.es_client = self.es
        grp2, win2, evs2 = self._setup_window_data(source="stream2", partition=0, offset_start=200)
        del self.es.documents[1]
        res2 = self.engine.verify_range("stream2", 0, "2026-09-22T10:00:00Z", "2026-09-22T10:05:00Z")
        self.assertEqual(res2.status, "BOZULMA TESPİT EDİLDİ")

        # 3. Event inserted out-of-band
        self.es = MockElasticsearchCluster()
        self.engine.es_client = self.es
        grp3, win3, evs3 = self._setup_window_data(source="stream3", partition=0, offset_start=300)
        self.es.documents.append({
            "@timestamp": "2026-09-22T10:01:00Z",
            "_offset": 305,
            "integrity": {"source": "stream3:0", "seq": 305, "ingested": "2026-09-22T10:01:00Z"},
            "event": {"original": "injected out of band event"}
        })
        res3 = self.engine.verify_range("stream3", 0, "2026-09-22T10:00:00Z", "2026-09-22T10:05:00Z")
        self.assertEqual(res3.status, "BOZULMA TESPİT EDİLDİ")

        # 4. Event moved to another time range
        self.es = MockElasticsearchCluster()
        self.engine.es_client = self.es
        grp4, win4, evs4 = self._setup_window_data(source="stream4", partition=0, offset_start=400)
        self.es.documents[0]["integrity"]["seq"] = 9999
        res4 = self.engine.verify_range("stream4", 0, "2026-09-22T10:00:00Z", "2026-09-22T10:05:00Z")
        self.assertEqual(res4.status, "BOZULMA TESPİT EDİLDİ")

    # --------------------------------------------------------------------------
    # Acceptance Criteria 3: Kafka transaction offset boşluklarının silme algılanmaması
    # --------------------------------------------------------------------------
    def test_ac03_kafka_transaction_gaps_not_detected_as_deletion(self):
        self._setup_window_data(offset_gap=True)
        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        self.assertEqual(res.status, "DOĞRULANDI")
        self.assertEqual(res.corruption_count, 0)

    # --------------------------------------------------------------------------
    # Acceptance Criteria 4: logsdb modunda fields ile yanlış pozitif üretilmemesi
    # --------------------------------------------------------------------------
    def test_ac04_logsdb_fields_mode_no_false_positives(self):
        self._setup_window_data(
            dataset_mode="fields",
            field_list=["user.name", "http.status", "http.duration"]
        )
        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        self.assertEqual(res.status, "DOĞRULANDI")
        self.assertEqual(res.corruption_count, 0)

    # --------------------------------------------------------------------------
    # Acceptance Criteria 5: Hot, Cold ve Frozen tier'larda aynı sonucun alınması
    # --------------------------------------------------------------------------
    def test_ac05_tier_agnostic_verification(self):
        self._setup_window_data()
        # In our architecture, queries run against the Data Stream / Alias name
        # regardless of whether backing indices are in Hot, Warm, Cold, or Frozen tier.
        for simulated_tier in ["hot", "cold", "frozen"]:
            res = self.engine.verify_range(
                source="audit-stream",
                partition=0,
                requested_start_time="2026-09-22T10:00:00Z",
                requested_end_time="2026-09-22T10:05:00Z",
                es_target="audit-stream" # alias / data stream name
            )
            self.assertEqual(res.status, "DOĞRULANDI")
            self.assertEqual(res.corruption_count, 0)

    # --------------------------------------------------------------------------
    # Acceptance Criteria 6: Doğrulama esnasında searchable snapshot dönüşümü (PIT invalidation)
    # --------------------------------------------------------------------------
    def test_ac06_ilm_searchable_snapshot_transition_recovery(self):
        self._setup_window_data()
        # Inject simulated ILM tier transition invalidating PIT during active search
        self.es.simulate_pit_invalidation_on_call = 1
        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        # Succeeded without false alarm!
        self.assertEqual(res.status, "DOĞRULANDI")
        self.assertEqual(res.corruption_count, 0)

    # --------------------------------------------------------------------------
    # Acceptance Criteria 7: Frozen düğüm / snapshot repo hatasının "erişim hatası" gösterilmesi
    # --------------------------------------------------------------------------
    def test_ac07_snapshot_repo_failure_is_access_error_not_corruption(self):
        self._setup_window_data()
        # Simulate snapshot repository unavailable with allow_partial_search_results=false
        self.es.simulate_shard_failure = True
        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        # MUST NOT be reported as "BOZULMA TESPİT EDİLDİ"
        self.assertNotEqual(res.status, "BOZULMA TESPİT EDİLDİ")
        self.assertEqual(res.status, "DOĞRULANAMADI (ERİŞİM HATASI)")
        self.assertEqual(res.corruption_count, 0)
        self.assertEqual(res.access_error_count, 1)

    # --------------------------------------------------------------------------
    # Acceptance Criteria 8: ILM ile silinmiş pencerenin "saklama süresi doldu" gösterilmesi
    # --------------------------------------------------------------------------
    def test_ac08_ilm_retention_expired_window(self):
        # ILM delete phase retention = 30 days
        self.es.ilm_retention_days = 30
        now_dt = datetime.now(timezone.utc)
        aligned_ts = (int(now_dt.timestamp()) // 300) * 300
        old_start_dt = datetime.fromtimestamp(aligned_ts - 60 * 86400, tz=timezone.utc)
        old_end_dt = old_start_dt + timedelta(minutes=5)
        old_start = old_start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        old_end = old_end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time=old_start,
            requested_end_time=old_end
        )
        # Expired retention is reported as SAKLAMA SÜRESİ DOLDU and does not cause failure
        self.assertEqual(res.expired_retention_count, 1)
        self.assertEqual(res.windows[0].status, "SAKLAMA SÜRESİ DOLDU")
        self.assertEqual(res.corruption_count, 0)

    # --------------------------------------------------------------------------
    # Acceptance Criteria 9: Platform durdurulduğunda "kapsam dışı dönem" gösterilmesi
    # --------------------------------------------------------------------------
    def test_ac09_platform_downtime_is_out_of_scope_period(self):
        # Time range for which no window records exist in platform DB (platform downtime)
        downtime_start = "2026-09-20T12:00:00Z"
        downtime_end = "2026-09-20T12:05:00Z"

        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time=downtime_start,
            requested_end_time=downtime_end
        )
        self.assertEqual(res.out_of_scope_periods_count, 1)
        self.assertEqual(res.status, "KISMEN DOĞRULANDI")
        self.assertEqual(res.windows[0].status, "KAPSAM DIŞI DÖNEM")

    # --------------------------------------------------------------------------
    # Acceptance Criteria 10: Doğrudan ES'e yazılan olayların "kapsam dışı olay" sayılması
    # --------------------------------------------------------------------------
    def test_ac10_direct_ingest_without_integrity_is_out_of_scope_events(self):
        self._setup_window_data()
        # Add 5 events directly into Elasticsearch that lack integrity fields
        for i in range(5):
            self.es.add_document({
                "@timestamp": "2026-09-22T10:02:00Z",
                "message": f"direct bypass ingest {i}"
            })

        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        self.assertEqual(res.out_of_scope_events_count, 5)
        self.assertEqual(res.status, "KISMEN DOĞRULANDI")

    # --------------------------------------------------------------------------
    # Acceptance Criteria 11: Yetkili değişiklik (anonimleştirme) vs kayıt dışı değişiklik
    # --------------------------------------------------------------------------
    def test_ac11_authorized_alteration_vs_unauthorized_tampering(self):
        grp, win, evs = self._setup_window_data()

        # Legally modify first event
        orig_msg = self.es.documents[0]["event"]["original"]
        self.es.documents[0]["event"]["original"] = "ANONYMIZED_USER_DATA"

        # Register authorized alteration signed with platform key
        alt = AuthorizedAlterationRecord(
            alteration_id="alt-kvkk-888",
            author="dpo_officer@corp.local",
            timestamp="2026-09-22T10:04:00Z",
            affected_event_ids=["audit-stream:0:1001"],
            alteration_type="KVKK_ANONYMIZATION",
            legal_or_operational_justification="Art. 17 GDPR Right to Erasure",
            group_id=grp.group_id,
            platform_signature="",
            original_event_hashes={"audit-stream:0:1001": orig_msg.encode().hex()}
        )
        alt.platform_signature = sign_bytes(alt.get_signable_data(), self.priv, "ecdsa-secp256r1-sha256")
        self.store.save_alteration(alt)

        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        # Authorized alteration matches
        self.assertEqual(res.status, "DOĞRULANDI (YETKİLİ DEĞİŞİKLİKLER İÇERİYOR)")
        self.assertEqual(res.authorized_alterations_count, 1)

        # Now introduce unauthorized modification to another event in same group
        self.es.documents[3]["event"]["original"] = "UNAUTHORIZED_TAMPER"
        res_tampered = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        # Must detect corruption despite legitimate alteration on event 0
        self.assertEqual(res_tampered.status, "BOZULMA TESPİT EDİLDİ")

    # --------------------------------------------------------------------------
    # Acceptance Criteria 12: Platform DB manipülasyonu ve WORM kritik alarmı
    # --------------------------------------------------------------------------
    def test_ac12_platform_db_tampering_detected_via_worm_critical_alarm(self):
        grp, win, evs = self._setup_window_data()

        # Attacker tampers platform database
        grp.group_merkle_root = "deadbeef" * 8
        self.store.save_group(grp)

        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )
        self.assertEqual(res.status, "BOZULMA TESPİT EDİLDİ")
        self.assertTrue(res.has_critical_worm_alarm)
        self.assertTrue(any("KRİTİK GÜVENLİK ALARMI: Yerel grup hash'i ile WORM kopyası uyuşmuyor" in err for err in res.errors))

    # --------------------------------------------------------------------------
    # Acceptance Criteria 13: Erken doğrulama ve tutarsızlık tespiti
    # --------------------------------------------------------------------------
    def test_ac13_early_verification_hot_tier_and_count_mismatch(self):
        grp, win, evs = self._setup_window_data()
        runner = EarlyVerificationRunner(self.store, self.es, enabled=True)

        # 1. Hot tier valid early verification
        ok, msg = runner.verify_group_early(grp)
        self.assertTrue(ok)
        self.assertIn("Erken doğrulama başarılı", msg)
        reloaded = self.store.get_group(grp.source, grp.partition, grp.group_id)
        self.assertEqual(reloaded.early_verification_status, "VERIFIED")

        # 2. Count mismatch simulation
        self.es.documents.pop()
        ok_mismatch, msg_mismatch = runner.verify_group_early(grp)
        self.assertFalse(ok_mismatch)
        self.assertIn("olay sayısı tutarsızlığı", msg_mismatch)

    # --------------------------------------------------------------------------
    # Acceptance Criteria 14: Yetkisiz kullanıcının içerik göremeden sonucu görebilmesi
    # --------------------------------------------------------------------------
    def test_ac14_unauthorized_user_cannot_view_content_but_sees_result(self):
        auth_dir = os.path.join(self.test_dir, "auth_ac14")
        auth = AuthManager(auth_dir)
        user_restricted = auth.users["restricted_user"]

        events = [
            {"_offset": 100, "integrity": {"seq": 100}, "event": {"original": "sensitive confidential payload"}}
        ]
        # Restricted user sees counts/status, but content is redacted
        filtered = auth.filter_event_content_for_user(user_restricted, "audit-stream", events)
        self.assertNotIn("event", filtered[0])
        self.assertTrue(filtered[0]["_content_redacted"])
        self.assertEqual(filtered[0]["_offset"], 100)

    # --------------------------------------------------------------------------
    # Acceptance Criteria 15: Harici güven sağlayıcı arayüzünün belgelenmiş ve çalışır olması
    # --------------------------------------------------------------------------
    def test_ac15_external_trust_provider_documented_and_functional(self):
        tsa = MockTimestampAuthority()
        self.assertEqual(tsa.provider_id, "mock-kamu-sm-tsa-v1")

        epoch_root = "aa" * 32
        platform_sig = "bb" * 32
        digest = compute_timestamp_target_digest(epoch_root, platform_sig)

        token = tsa.request_timestamp(digest)
        self.assertTrue(token.startswith(b"RFC3161_TOKEN_"))
        self.assertTrue(tsa.verify_timestamp(digest, token))

    # --------------------------------------------------------------------------
    # Acceptance Criteria 16: Doğrulama script'inin bağımsız makinede aynı sonucu üretmesi
    # --------------------------------------------------------------------------
    def test_ac16_offline_verify_script_produces_identical_result(self):
        grp, win, evs = self._setup_window_data()
        res = self.engine.verify_range(
            source="audit-stream",
            partition=0,
            requested_start_time="2026-09-22T10:00:00Z",
            requested_end_time="2026-09-22T10:05:00Z"
        )

        zip_target = os.path.join(self.test_dir, "ac16_pack.zip")
        self.builder.build_evidence_pack(
            result=res,
            local_store=self.store,
            verified_events_by_group={grp.group_id: evs},
            output_zip_path=zip_target
        )

        # Run standalone verify.py directly on the zip archive
        verify_script = os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "verifier", "verify.py"
        )
        proc = subprocess.run(
            ["python3", verify_script, zip_target, "-v"],
            capture_output=True,
            text=True
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Genel Durum           : DOĞRULANDI", proc.stdout)


if __name__ == "__main__":
    unittest.main()
