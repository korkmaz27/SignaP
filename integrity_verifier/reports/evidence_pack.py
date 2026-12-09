"""
Machine-Readable Evidence Pack (ZIP) Builder.
Generates a complete, self-contained, offline-verifiable audit bundle.
Contains the signed PDF report, standalone verify.py, signatures,
public key, Merkle roots, and raw event data without re-querying Elasticsearch.
"""

from datetime import datetime, timezone
import json
import os
import shutil
import tempfile
import zipfile
from typing import Dict, Any, List, Optional

from integrity_verifier.core.crypto import sign_bytes, DEFAULT_SIG_ALGO
from integrity_verifier.engine.range_verifier import RangeVerificationResult
from integrity_verifier.reports.pdf_generator import AuditReportPDFGenerator
from integrity_verifier.storage.local_store import LocalStore


README_TEMPLATE = """# Log Bütünlük ve Aralık Toplu Doğrulama Kanıt Paketi
Bu paket, platformdan bağımsız olarak doğrulanabilen kriptografik kanıtları ve ham verileri içerir.

## Paket İçeriği:
1. `report.pdf` & `report.pdf.sig`: Platform anahtarıyla imzalanmış resmi denetçi PDF raporu ve imzası.
2. `public_key.pem`: Platform açık anahtarı (ECDSA secp256r1).
3. `verify.py` & `verify.py.sig`: Hiçbir harici kütüphane gerektirmeyen bağımsız doğrulama script'i ve platform imzası.
4. `manifest.json`: Doğrulama görevi meta verileri ve kriptografik parametreler.
5. `windows.json`: Doğrulanan pencereler, Merkle kökleri ve zincir bilgileri.
6. `groups.json`: Gruplar, olay kimlik hash'leri ve Merkle kökleri.
7. `epochs.json`: Dönem kökleri ve Merkle ağaçları.
8. `authorized_alterations.json`: İmzalı KVKK ve reindex yetkili değişiklik kayıtları.
9. `data/`: Doğrulanan gruplara ait olay kayıtları (.jsonl).

## Bağımsız Doğrulama Nasıl Yapılır?

### 1. Doğrulama Script'inin İmzalanmış Olduğunu Doğrulama:
```bash
openssl dgst -sha256 -verify public_key.pem -signature verify.py.sig verify.py
```
Çıktı: `Verified OK`

### 2. PDF Raporunun İmzalanmış Olduğunu Doğrulama:
```bash
openssl dgst -sha256 -verify public_key.pem -signature report.pdf.sig report.pdf
```
Çıktı: `Verified OK`

### 3. Tüm Verileri ve Merkle Zincirini Bağımsız Olarak Doğrulama:
```bash
python3 verify.py . -v
```
Script; ham olayları RFC 8785'e göre kanonikleştirir, yaprak hash'lerini üretir,
grup Merkle ağaçlarını ve offset kesintisizliğini kontrol eder,
pencere ve dönem zincirlerini genesis köklerine kadar izler ve platform imzalarını doğrular.
"""


class EvidencePackBuilder:
    def __init__(self, platform_priv_key_pem: str, platform_pub_key_pem: str):
        self.platform_priv_key_pem = platform_priv_key_pem
        self.platform_pub_key_pem = platform_pub_key_pem
        self.pdf_generator = AuditReportPDFGenerator(
            platform_priv_key_pem, platform_pub_key_pem
        )

    def build_evidence_pack(
        self,
        result: RangeVerificationResult,
        local_store: LocalStore,
        verified_events_by_group: Dict[str, List[Dict[str, Any]]],
        username: str = "security_auditor",
        output_zip_path: Optional[str] = None
    ) -> str:
        """
        Builds the complete evidence pack ZIP archive.
        Returns the absolute path to the generated ZIP archive.
        """
        if not output_zip_path:
            out_dir = tempfile.mkdtemp(prefix="evidence_pack_")
            output_zip_path = os.path.join(out_dir, f"evidence_pack_{result.source}_{result.partition}.zip")

        staging_dir = tempfile.mkdtemp(prefix="staging_pack_")
        data_dir = os.path.join(staging_dir, "data")
        os.makedirs(data_dir, exist_ok=True)

        try:
            # 1. Generate Signed PDF Report
            pdf_path = os.path.join(staging_dir, "report.pdf")
            pdf_bytes, pdf_sig_hex = self.pdf_generator.generate_report_pdf(
                result, username=username, output_path=pdf_path
            )

            # 2. Public Key PEM
            pub_key_path = os.path.join(staging_dir, "public_key.pem")
            with open(pub_key_path, "w", encoding="utf-8") as f:
                f.write(self.platform_pub_key_pem)

            # 3. Copy and Sign verify.py
            verify_script_source = os.path.join(
                os.path.dirname(os.path.dirname(__file__)), "verifier", "verify.py"
            )
            target_verify_script = os.path.join(staging_dir, "verify.py")
            with open(verify_script_source, "rb") as f:
                script_bytes = f.read()
            with open(target_verify_script, "wb") as f:
                f.write(script_bytes)

            # Sign verify.py
            script_sig_hex = sign_bytes(script_bytes, self.platform_priv_key_pem, DEFAULT_SIG_ALGO)
            with open(os.path.join(staging_dir, "verify.py.sig"), "wb") as f:
                f.write(bytes.fromhex(script_sig_hex))

            # 4. Export Windows, Groups, Epochs, Authorized Alterations
            window_records = [w.to_dict() for w in local_store.list_windows(result.source, result.partition)]
            group_records = [g.to_dict() for g in local_store.list_groups(result.source, result.partition)]
            epoch_records = [e.to_dict() for e in local_store.list_epochs()]
            alteration_records = [a.to_dict() for a in local_store.list_alterations()]

            with open(os.path.join(staging_dir, "windows.json"), "w", encoding="utf-8") as f:
                json.dump(window_records, f, indent=2, ensure_ascii=False)

            with open(os.path.join(staging_dir, "groups.json"), "w", encoding="utf-8") as f:
                json.dump(group_records, f, indent=2, ensure_ascii=False)

            with open(os.path.join(staging_dir, "epochs.json"), "w", encoding="utf-8") as f:
                json.dump(epoch_records, f, indent=2, ensure_ascii=False)

            with open(os.path.join(staging_dir, "authorized_alterations.json"), "w", encoding="utf-8") as f:
                json.dump(alteration_records, f, indent=2, ensure_ascii=False)

            # 4.5 Export Kamu SM Timestamps (.zd) if present
            kamusm_dir = os.path.join(staging_dir, "kamusm_timestamps")
            os.makedirs(kamusm_dir, exist_ok=True)
            has_kamusm_files = False
            if hasattr(local_store, "epochs_dir") and os.path.exists(local_store.epochs_dir):
                for fn in os.listdir(local_store.epochs_dir):
                    if fn.endswith(".zd"):
                        shutil.copy2(os.path.join(local_store.epochs_dir, fn), os.path.join(kamusm_dir, fn))
                        has_kamusm_files = True

            # 5. Export Verified Events into data/<group_id>.jsonl
            # Note: Derived strictly from verified data without re-querying Elasticsearch
            for group_id, events in verified_events_by_group.items():
                event_file = os.path.join(data_dir, f"{group_id}.jsonl")
                with open(event_file, "w", encoding="utf-8") as f:
                    for ev in events:
                        f.write(json.dumps(ev, ensure_ascii=False) + "\n")

            # 6. README Documentation
            with open(os.path.join(staging_dir, "README.md"), "w", encoding="utf-8") as f:
                f.write(README_TEMPLATE)

            # 7. Manifest JSON
            manifest = {
                "manifest_version": "1.0",
                "platform": "SignaP Enterprise Integrity Verification Engine",
                "reference_elasticsearch_version": "9.5.x",
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "verified_by_user": username,
                "overall_status": result.status,
                "kamusm_verification": {
                    "enabled": getattr(result, "kamusm_enabled", False),
                    "status": getattr(result, "kamusm_status", "N/A"),
                    "details": getattr(result, "kamusm_details", "")
                },
                "scope": {
                    "source": result.source,
                    "partition": result.partition,
                    "requested_range": result.requested_range,
                    "actual_verified_range": result.actual_verified_range
                },
                "summary": {
                    "total_windows": result.total_windows,
                    "verified_windows": result.verified_windows_count,
                    "awaiting_seal_windows": result.awaiting_seal_count,
                    "expired_retention_windows": result.expired_retention_count,
                    "out_of_scope_periods": result.out_of_scope_periods_count,
                    "out_of_scope_events": result.out_of_scope_events_count,
                    "authorized_alterations": result.authorized_alterations_count,
                    "corruptions_detected": result.corruption_count,
                    "access_errors": result.access_error_count
                },
                "cryptography": {
                    "hash_algorithm": "SHA-256",
                    "signature_algorithm": "ECDSA-secp256r1-SHA256",
                    "canonicalization": "RFC 8785 JSON Canonicalization Scheme (JCS)",
                    "merkle_domain_separation": "RFC 6962",
                    "key_id": "platform-key-primary"
                },
                "files": [
                    "report.pdf",
                    "report.pdf.sig",
                    "public_key.pem",
                    "verify.py",
                    "verify.py.sig",
                    "README.md",
                    "windows.json",
                    "groups.json",
                    "epochs.json",
                    "authorized_alterations.json"
                ]
            }
            if has_kamusm_files:
                manifest["files"].append("kamusm_timestamps/")

            with open(os.path.join(staging_dir, "manifest.json"), "w", encoding="utf-8") as f:
                json.dump(manifest, f, indent=2, ensure_ascii=False)

            # 8. Create ZIP Archive
            os.makedirs(os.path.dirname(os.path.abspath(output_zip_path)), exist_ok=True)
            with zipfile.ZipFile(output_zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                for root, _, files in os.walk(staging_dir):
                    for file in files:
                        full_path = os.path.join(root, file)
                        rel_path = os.path.relpath(full_path, staging_dir)
                        zf.write(full_path, rel_path)

            return output_zip_path

        finally:
            shutil.rmtree(staging_dir)
