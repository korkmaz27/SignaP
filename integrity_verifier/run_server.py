"""
SignaP - Production / Demonstration Server Entry Point.
Runs the HTTPS API and Web Application on custom port 9443.
Zero external pip dependencies.
"""

from datetime import datetime, timezone, timedelta
import json
import atexit
import os
import sys

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.dirname(os.path.dirname(__file__))))

from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.api.router import APIRouter
from integrity_verifier.api.server import run_api_server
from integrity_verifier.core.canonical import canonicalize, canonicalize_raw
from integrity_verifier.core.crypto import generate_keypair, sign_bytes, compute_hash
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import (
    GroupRecord, WindowRecord, GENESIS_WINDOW_ROOT, compute_window_root
)
from integrity_verifier.engine.es_client import MockElasticsearchCluster, UnconfiguredElasticsearchClient
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.reports.syslog_forwarder import SyslogForwarder
from integrity_verifier.reports.ntp_client import NTPManager
from integrity_verifier.engine.ingestion_manager import IngestionManager
from integrity_verifier.engine.proxy_manager import ProxyManager
from integrity_verifier.engine.kamusm_manager import KamuSmManager
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.sealer.shard import ShardSupervisor, EpochAggregator, migrate_inprocess_state


def setup_sample_data(store: LocalStore, es: MockElasticsearchCluster, priv_key: str, pub_key: str, audit: AuditLogger):
    """Pre-populates demonstration data for immediate UI verification testing."""
    now = datetime.now(timezone.utc)
    base_time = now - timedelta(hours=2)

    source = "audit-events"
    partition = 0
    prev_root = GENESIS_WINDOW_ROOT

    # Create 3 consecutive 5-minute sealed windows
    for w_idx in range(3):
        win_start_dt = base_time + timedelta(minutes=5 * w_idx)
        win_end_dt = win_start_dt + timedelta(minutes=5)

        win_start_str = win_start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        win_end_str = win_end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        group_id = f"{source}-{partition}-grp{w_idx}"
        window_id = f"{source}-{partition}-win{w_idx}"

        events = []
        tree = MerkleTree()
        offsets = []

        for e_idx in range(10):
            cur_offset = w_idx * 10 + e_idx
            offsets.append(cur_offset)
            ev_time = (win_start_dt + timedelta(seconds=e_idx * 25)).strftime("%Y-%m-%dT%H:%M:%SZ")
            ev = {
                "@timestamp": ev_time,
                "logappend_time": ev_time,
                "_offset": cur_offset,
                "integrity": {
                    "source": f"{source}:{partition}",
                    "seq": cur_offset,
                    "ingested": ev_time
                },
                "event": {
                    "original": f"User sys_admin logged in action_code_{e_idx} status SUCCESS at offset {cur_offset}"
                }
            }
            tree.add_leaf(ev["event"]["original"].encode("utf-8"))
            events.append(ev)
            es.add_document(ev)

        ids_hash = compute_hash(canonicalize([str(o) for o in offsets]), "sha256")
        group_root = tree.root_hex

        # Seal Group in LocalStore
        grp = GroupRecord(
            group_id=group_id,
            source=source,
            partition=partition,
            first_offset=offsets[0],
            last_offset=offsets[-1],
            event_count=len(events),
            event_ids_hash=ids_hash,
            group_merkle_root=group_root,
            created_at=win_start_str,
            dataset_mode="raw",
            field_list=[]
        )
        store.save_group(grp)

        # Build Window Record
        win_tree = MerkleTree()
        win_tree.add_leaf(bytes.fromhex(group_root))
        groot = win_tree.root_hex

        meta = {
            "source": source,
            "partition": partition,
            "window_index": w_idx,
            "start_time": win_start_str,
            "end_time": win_end_str,
            "first_offset": offsets[0],
            "last_offset": offsets[-1],
            "event_count": len(events),
            "group_count": 1,
            "hash_algo": "sha256",
            "param_version": 1
        }
        wroot = compute_window_root(groot, prev_root, meta)
        sig = sign_bytes(bytes.fromhex(wroot), priv_key, "ecdsa-secp256r1-sha256")

        win = WindowRecord(
            window_id=window_id,
            source=source,
            partition=partition,
            window_index=w_idx,
            start_time=win_start_str,
            end_time=win_end_str,
            first_offset=offsets[0],
            last_offset=offsets[-1],
            event_count=len(events),
            group_count=1,
            group_roots=[grp.group_merkle_root],
            groups_merkle_root=groot,
            prev_window_root=prev_root,
            window_root=wroot,
            platform_signature=sig
        )
        store.save_window(win)
        prev_root = wroot

    # Add sample audit record
    audit.log_verification_completed(
        username="admin",
        source=source,
        partition=partition,
        requested_range={
            "start_time": base_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "end_time": (base_time + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
        },
        actual_range={
            "start_time": base_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "end_time": (base_time + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
        },
        result_status="VERIFIED",
        artifacts=["report.pdf", "evidence_pack.zip"]
    )


def load_or_create_platform_keypair(keys_dir: str, algo: str = "ecdsa-secp256r1-sha256"):
    """
    Returns the platform signing keypair (private_pem, public_pem).
    The pair is generated once and stored under keys_dir; later starts reuse it.
    """
    priv_path = os.path.join(keys_dir, "platform_private.pem")
    pub_path = os.path.join(keys_dir, "platform_public.pem")

    if os.path.exists(priv_path) and os.path.exists(pub_path):
        with open(priv_path, "r") as f:
            priv_pem = f.read()
        with open(pub_path, "r") as f:
            pub_pem = f.read()
        if priv_pem.strip() and pub_pem.strip():
            return priv_pem, pub_pem

    priv_pem, pub_pem = generate_keypair(algo)
    os.makedirs(keys_dir, mode=0o700, exist_ok=True)
    os.chmod(keys_dir, 0o700)
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(priv_pem)
    with open(pub_path, "w") as f:
        f.write(pub_pem)
    return priv_pem, pub_pem


def main():
    base_dir = os.path.abspath(os.path.dirname(__file__))
    data_dir = os.path.join(base_dir, "data")
    certs_dir = os.path.join(base_dir, "certs")
    frontend_dir = os.path.join(base_dir, "frontend")

    cert_file = os.path.join(certs_dir, "cert.pem")
    key_file = os.path.join(certs_dir, "key.pem")

    os.makedirs(data_dir, exist_ok=True)
    local_store_dir = os.path.join(data_dir, "local_store")
    artifacts_dir = os.path.join(data_dir, "artifacts")
    audit_dir = os.path.join(data_dir, "audit")
    auth_dir = os.path.join(data_dir, "auth")

    # Cryptographic keys (persisted: seals signed before a restart must stay verifiable)
    priv_key, pub_key = load_or_create_platform_keypair(os.path.join(data_dir, "keys"))

    # Storage and Engine
    store = LocalStore(local_store_dir)
    audit = AuditLogger(audit_dir)
    builder = EvidencePackBuilder(priv_key, pub_key)

    # Demo mode (SIGNAP_DEMO=1): in-memory Elasticsearch and sample seals for a quick look.
    # Default (production): no sample data; until a real Elasticsearch connection is
    # configured every verification fails with an access error instead of using fake data.
    demo_mode = os.environ.get("SIGNAP_DEMO", "").strip().lower() in ("1", "true", "yes")
    if demo_mode:
        es = MockElasticsearchCluster()
        setup_sample_data(store, es, priv_key, pub_key, audit)
    else:
        es = UnconfiguredElasticsearchClient()

    proxy_dir = os.path.join(data_dir, "proxy")
    proxy_manager = ProxyManager(proxy_dir)

    kamusm_dir = os.path.join(data_dir, "kamusm")
    kamusm_manager = KamuSmManager(kamusm_dir)

    engine = RangeVerificationEngine(
        local_store=store,
        es_client=es,
        platform_pub_key_pem=pub_key,
        kamusm_manager=kamusm_manager
    )

    job_manager = JobManager(
        engine=engine,
        local_store=store,
        audit_logger=audit,
        evidence_pack_builder=builder,
        artifacts_dir=artifacts_dir
    )

    syslog_dir = os.path.join(data_dir, "syslog")
    syslog_forwarder = SyslogForwarder(syslog_dir)

    ntp_dir = os.path.join(data_dir, "ntp")
    ntp_manager = NTPManager(ntp_dir)

    ingestion_dir = os.path.join(data_dir, "ingestion")
    # Live sealing of events pushed by Logstash: one sealing process per Logstash integration
    # (port), all writing into the local store the verifier reads; epochs sealed here.
    keys_dir = os.path.join(data_dir, "keys")
    msg = migrate_inprocess_state(os.path.join(data_dir, "live_sealer"), local_store_dir, priv_key, pub_key)
    if msg:
        print(f"Canlı mühürleyici geçişi: {msg}")
    shard_supervisor = ShardSupervisor(
        store_dir=local_store_dir,
        state_root=os.path.join(data_dir, "sealer"),
        priv_key_path=os.path.join(keys_dir, "platform_private.pem"),
        pub_key_path=os.path.join(keys_dir, "platform_public.pem"),
    )
    atexit.register(shard_supervisor.stop_all)
    # SIGNAP_KAMUSM_TEST=1: lab only, writes clearly marked TEST timestamps instead of calling Kamu SM.
    kamusm_test = os.environ.get("SIGNAP_KAMUSM_TEST", "").strip().lower() in ("1", "true", "yes")
    epoch_aggregator = EpochAggregator(local_store_dir, priv_key, kamusm_manager=kamusm_manager,
                                       proxy_manager=proxy_manager, kamusm_test_mode=kamusm_test)
    epoch_aggregator.start()
    ingestion_manager = IngestionManager(ingestion_dir, shard_supervisor=shard_supervisor,
                                         demo_defaults=demo_mode)

    auth_manager = AuthManager(auth_dir, syslog_forwarder=syslog_forwarder)
    router = APIRouter(
        auth_manager,
        job_manager,
        frontend_dir=frontend_dir,
        syslog_forwarder=syslog_forwarder,
        ntp_manager=ntp_manager,
        ingestion_manager=ingestion_manager,
        es_client=es,
        proxy_manager=proxy_manager,
        kamusm_manager=kamusm_manager,
        demo_mode=demo_mode
    )
    print(f"Elasticsearch istemcisi: {router.es_client_mode()}"
          + (f" ({router.es_client_error})" if router.es_client_error else "")
          + ("  [DEMO MODU]" if demo_mode else ""))

    port = 9443
    host = "0.0.0.0"

    print("=" * 70)
    print("🛡️   SignaP - Log Bütünlük ve Aralık Toplu Doğrulama Platformu")
    print("=" * 70)
    print(f"🔒 HTTPS Sunucusu Başlatılıyor: https://127.0.0.1:{port}")
    print(f"📂 Web Frontend Dizini:        {frontend_dir}")
    print(f"🔑 SSL Sertifikası:             {cert_file}")
    print("-" * 70)
    print("👤 Varsayılan Giriş Bilgileri:")
    print("   1. Yönetici (Admin):         admin / Admin123!            (Rol: admin)")
    print("   2. Denetçi (Auditor):        auditor / Auditor123!        (Rol: auditor)")
    print("   3. Kısıtlı (Restricted):     restricted_user / Restricted123! (Rol: restricted)")
    print("=" * 70)
    print("Sunucu dinlemede. Durdurmak için Ctrl+C tuşlayın.\n")

    server = run_api_server(
        router=router,
        host=host,
        port=port,
        ssl_cert=cert_file,
        ssl_key=key_file
    )

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nSunucu kapatılıyor...")
        server.server_close()


if __name__ == "__main__":
    main()
