"""
Unit tests for RFC 6962 Merkle Tree and Audit Proofs.
"""

import unittest
from integrity_verifier.core.merkle import MerkleTree, largest_power_of_2_less_than


class TestMerkleTree(unittest.TestCase):

    def test_power_of_2_calc(self):
        self.assertEqual(largest_power_of_2_less_than(2), 1)
        self.assertEqual(largest_power_of_2_less_than(3), 2)
        self.assertEqual(largest_power_of_2_less_than(4), 2)
        self.assertEqual(largest_power_of_2_less_than(5), 4)
        self.assertEqual(largest_power_of_2_less_than(7), 4)
        self.assertEqual(largest_power_of_2_less_than(8), 4)
        self.assertEqual(largest_power_of_2_less_than(9), 8)

    def test_empty_and_single_leaf(self):
        t0 = MerkleTree()
        self.assertIsNotNone(t0.root_hex)

        t1 = MerkleTree([b"leaf-data"])
        self.assertIsNotNone(t1.root_hex)

    def test_various_leaf_counts_and_proofs(self):
        for count in [1, 2, 3, 5, 8, 13, 20]:
            leaves = [f"leaf-{i}".encode("utf-8") for i in range(count)]
            tree = MerkleTree(leaves, algo="sha256")
            root_hex = tree.root_hex

            for i in range(count):
                proof = tree.get_proof(i)
                # Verify valid proof
                valid = MerkleTree.verify_proof(leaves[i], proof, root_hex, algo="sha256")
                self.assertTrue(valid, f"Proof verification failed for count={count}, idx={i}")

                # Verify tampered leaf fails
                tampered = MerkleTree.verify_proof(b"fake-leaf", proof, root_hex, algo="sha256")
                self.assertFalse(tampered)

    def test_domain_separation(self):
        # A single leaf hash must not collide with interior node hash
        t1 = MerkleTree([b"abc"])
        # t1 root is sha256(0x00 + b"abc")
        import hashlib
        expected = hashlib.sha256(b"\x00abc").hexdigest()
        self.assertEqual(t1.root_hex, expected)


if __name__ == "__main__":
    unittest.main()
