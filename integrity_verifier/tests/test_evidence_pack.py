"""
Unit and Integration tests for EvidencePackBuilder.
Validates that generated ZIP archives can be verified independently with verify.py.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from integrity_verifier.core.crypto import generate_keypair, verify_signature
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import (
    GroupRecord, WindowRecord, EpochRecord, GENESIS_WINDOW_ROOT, GENESIS_EPOCH_ROOT, compute_window_root
)
from integrity_verifier.engine.range_verifier import RangeVerificationResult, WindowVerificationDetail
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.storage.local_store import LocalStore


class TestEvidencePack(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_pack_")
        self.store = LocalStore(os.path.join(self.test_dir, "local"))
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")
        self.builder = EvidencePackBuilder(self.priv, self.pub)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_evidence_pack_generation_and_offline_verification(self):
        source = "vpn-audit"
        partition = 0
        grp_id = f"{source}-{partition}-grp0"

        # 1. Create simulated events
        events = []
        tree = MerkleTree()
        for i in range(10):
            seq = 100 + i
            ev = {
                "_offset": seq,
                "integrity": {"source": f"{source}:{partition}", "seq": seq, "ingested": "2026-09-22T10:00:00Z"},
                "event": {"original": f"vpn connection from 10.0.0.{i}"}
            }
            events.append(ev)
            tree.add_leaf(ev["event"]["original"].encode("utf-8"))

        from integrity_verifier.core.canonical import canonicalize
        from integrity_verifier.core.crypto import compute_hash, sign_bytes
        ids_hash = compute_hash(canonicalize([str(100 + i) for i in range(10)]), "sha256")

        grp = GroupRecord(
            group_id=grp_id,
            source=source,
            partition=partition,
            first_offset=100,
            last_offset=109,
            event_count=10,
            event_ids_hash=ids_hash,
            group_merkle_root=tree.root_hex,
            created_at="2026-09-22T10:00:00Z"
        )
        self.store.save_group(grp)

        win_tree = MerkleTree()
        win_tree.add_leaf(bytes.fromhex(grp.group_merkle_root))
        groot = win_tree.root_hex

        meta = {
            "source": source,
            "partition": partition,
            "window_index": 0,
            "start_time": "2026-09-22T10:00:00Z",
            "end_time": "2026-09-22T10:05:00Z",
            "first_offset": 100,
            "last_offset": 109,
            "event_count": 10,
            "group_count": 1,
            "hash_algo": "sha256",
            "param_version": 1
        }
        wroot = compute_window_root(groot, GENESIS_WINDOW_ROOT, meta)
        sig = sign_bytes(bytes.fromhex(wroot), self.priv, "ecdsa-secp256r1-sha256")

        win = WindowRecord(
            window_id=f"{source}-{partition}-win0",
            source=source,
            partition=partition,
            window_index=0,
            start_time="2026-09-22T10:00:00Z",
            end_time="2026-09-22T10:05:00Z",
            first_offset=100,
            last_offset=109,
            event_count=10,
            group_count=1,
            group_roots=[grp.group_merkle_root],
            groups_merkle_root=groot,
            prev_window_root=GENESIS_WINDOW_ROOT,
            window_root=wroot,
            platform_signature=sig
        )
        self.store.save_window(win)

        res = RangeVerificationResult(
            status="DOĞRULANDI",
            source=source,
            partition=partition,
            requested_range={"start_time": "2026-09-22T10:00:00Z", "end_time": "2026-09-22T10:05:00Z"},
            actual_verified_range={"start_time": "2026-09-22T10:00:00Z", "end_time": "2026-09-22T10:05:00Z"},
            total_windows=1,
            verified_windows_count=1,
            awaiting_seal_count=0,
            expired_retention_count=0,
            out_of_scope_periods_count=0,
            out_of_scope_events_count=0,
            authorized_alterations_count=0,
            corruption_count=0,
            access_error_count=0,
            has_critical_worm_alarm=False,
            windows=[
                WindowVerificationDetail(win.window_id, source, partition, 0, win.start_time, win.end_time, "DOĞRULANDI", 10, 1, "MATCH")
            ]
        )

        zip_target = os.path.join(self.test_dir, "pack.zip")
        zip_path = self.builder.build_evidence_pack(
            result=res,
            local_store=self.store,
            verified_events_by_group={grp_id: events},
            username="test_auditor",
            output_zip_path=zip_target
        )

        self.assertTrue(os.path.exists(zip_path))

        # Check files inside zip
        with zipfile.ZipFile(zip_path, "r") as zf:
            namelist = zf.namelist()
            self.assertIn("manifest.json", namelist)
            self.assertIn("report.pdf", namelist)
            self.assertIn("report.pdf.sig", namelist)
            self.assertIn("verify.py", namelist)
            self.assertIn("verify.py.sig", namelist)
            self.assertIn("public_key.pem", namelist)
            self.assertIn("README.md", namelist)
            self.assertIn("windows.json", namelist)
            self.assertIn("groups.json", namelist)
            self.assertIn(f"data/{grp_id}.jsonl", namelist)

        # Unpack and verify verify.py.sig
        extract_dir = os.path.join(self.test_dir, "unpacked")
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extract_dir)

        with open(os.path.join(extract_dir, "verify.py"), "rb") as f:
            script_bytes = f.read()
        with open(os.path.join(extract_dir, "verify.py.sig"), "rb") as f:
            sig_bytes = f.read()

        # Verify script signature using OpenSSL
        self.assertTrue(verify_signature(script_bytes, sig_bytes.hex(), self.pub))

        # Run verify.py from inside the unpacked package
        proc = subprocess.run(
            ["python3", os.path.join(extract_dir, "verify.py"), extract_dir],
            capture_output=True,
            text=True
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("DOĞRULANDI", proc.stdout)


if __name__ == "__main__":
    unittest.main()
