"""
Unit tests for EarlyVerificationRunner in Hot Tier.
"""

import os
import shutil
import tempfile
import unittest

from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import GroupRecord
from integrity_verifier.engine.early_verifier import EarlyVerificationRunner
from integrity_verifier.engine.es_client import MockElasticsearchCluster
from integrity_verifier.storage.local_store import LocalStore


class TestEarlyVerifier(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_early_")
        self.store = LocalStore(os.path.join(self.test_dir, "local"))
        self.es = MockElasticsearchCluster()
        self.runner = EarlyVerificationRunner(self.store, self.es, enabled=True)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def _setup_group(self, count=10, source="app", partition=0):
        tree = MerkleTree()
        for i in range(count):
            seq = 500 + i
            doc = {
                "@timestamp": "2026-09-22T10:00:00Z",
                "integrity": {"source": f"{source}:{partition}", "seq": seq},
                "event": {"original": f"log entry {i}"}
            }
            self.es.add_document(doc)
            tree.add_leaf(doc["event"]["original"].encode("utf-8"))

        from integrity_verifier.core.canonical import canonicalize
        from integrity_verifier.core.crypto import compute_hash
        ids_hash = compute_hash(canonicalize([str(500 + i) for i in range(count)]), "sha256")

        grp = GroupRecord(
            group_id=f"{source}-{partition}-grp0",
            source=source,
            partition=partition,
            first_offset=500,
            last_offset=500 + count - 1,
            event_count=count,
            event_ids_hash=ids_hash,
            group_merkle_root=tree.root_hex,
            created_at="2026-09-22T10:00:00Z"
        )
        self.store.save_group(grp)
        return grp

    def test_early_verification_success(self):
        grp = self._setup_group()
        ok, msg = self.runner.verify_group_early(grp)
        self.assertTrue(ok)
        self.assertIn("Erken doğrulama başarılı", msg)

        # Verify status in local store
        reloaded = self.store.get_group(grp.source, grp.partition, grp.group_id)
        self.assertEqual(reloaded.early_verification_status, "VERIFIED")
        self.assertIsNotNone(reloaded.early_verification_time)

    def test_early_verification_count_mismatch(self):
        grp = self._setup_group(count=10)

        # Delete one doc from Elasticsearch
        self.es.documents.pop()

        ok, msg = self.runner.verify_group_early(grp)
        self.assertFalse(ok)
        self.assertIn("olay sayısı tutarsızlığı", msg)

        reloaded = self.store.get_group(grp.source, grp.partition, grp.group_id)
        self.assertEqual(reloaded.early_verification_status, "COUNT_MISMATCH")

    def test_early_verification_tampered_data(self):
        grp = self._setup_group(count=10)

        # Modify document payload in Elasticsearch
        self.es.documents[0]["event"]["original"] = "ALTERED_CONTENT"

        ok, msg = self.runner.verify_group_early(grp)
        self.assertFalse(ok)
        self.assertIn("veri bozulması tespit edildi", msg)

        reloaded = self.store.get_group(grp.source, grp.partition, grp.group_id)
        self.assertEqual(reloaded.early_verification_status, "TAMPERED")


if __name__ == "__main__":
    unittest.main()
