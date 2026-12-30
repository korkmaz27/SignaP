"""
RFC 6962 Compliant Merkle Tree Implementation.
Includes domain separation:
- Leaf hash: H(0x00 || leaf_data)
- Interior node hash: H(0x01 || left_hash || right_hash)
Supports arbitrary leaf counts, deterministic power-of-2 subtrees,
cryptographic agility (SHA-256, SHA-384, SHA-512),
and audit path (Merkle proof) generation and verification.
"""

import hashlib
from typing import List, Dict, Any, Tuple, Optional
from integrity_verifier.core.crypto import compute_hash_bytes, DEFAULT_HASH_ALGO

_HASHES = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}


def _rfc6962_root(leaves: List[bytes], algo: str) -> bytes:
    """
    Iterative RFC 6962 Merkle tree hash.  Pairing level by level and promoting an odd
    last node unchanged gives exactly MTH() of RFC 6962 (split at the largest power of
    two smaller than n), without recursion or list slicing.
    """
    h = _HASHES.get(algo.lower().replace("-", ""))
    if h is None:
        raise ValueError(f"Unsupported hash algorithm: {algo}")
    if not leaves:
        return h(b"").digest()
    level = [h(b"\x00" + leaf).digest() for leaf in leaves]
    while len(level) > 1:
        nxt = [h(b"\x01" + level[i] + level[i + 1]).digest() for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def largest_power_of_2_less_than(n: int) -> int:
    """Returns the largest power of 2 strictly less than n (for n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


class MerkleTree:
    def __init__(self, leaves: Optional[List[bytes]] = None, algo: str = DEFAULT_HASH_ALGO):
        self.algo = algo
        self.leaves: List[bytes] = leaves or []
        self._root: Optional[bytes] = None

    def add_leaf(self, leaf_data: bytes) -> None:
        self.leaves.append(leaf_data)
        self._root = None

    def _hash_leaf(self, data: bytes) -> bytes:
        return compute_hash_bytes(b"\x00" + data, self.algo)

    def _hash_children(self, left: bytes, right: bytes) -> bytes:
        return compute_hash_bytes(b"\x01" + left + right, self.algo)

    def _build_tree_recursive(self, leaf_slice: List[bytes]) -> bytes:
        n = len(leaf_slice)
        if n == 0:
            return compute_hash_bytes(b"", self.algo)
        if n == 1:
            return self._hash_leaf(leaf_slice[0])
        k = largest_power_of_2_less_than(n)
        left_root = self._build_tree_recursive(leaf_slice[:k])
        right_root = self._build_tree_recursive(leaf_slice[k:])
        return self._hash_children(left_root, right_root)

    @property
    def root(self) -> bytes:
        if self._root is None:
            self._root = _rfc6962_root(self.leaves, self.algo)
        return self._root

    @property
    def root_hex(self) -> str:
        return self.root.hex()

    def get_proof(self, index: int) -> List[Dict[str, str]]:
        """
        Generates Merkle audit proof for leaf at index.
        Returns a list of dicts: [{"position": "left" | "right", "hash": "<hex_string>"}, ...]
        """
        n = len(self.leaves)
        if index < 0 or index >= n:
            raise IndexError(f"Leaf index {index} out of range [0, {n})")

        proof_raw: List[Tuple[str, bytes]] = []

        def _get_proof_rec(leaf_slice: List[bytes], idx: int) -> None:
            count = len(leaf_slice)
            if count <= 1:
                return
            k = largest_power_of_2_less_than(count)
            if idx < k:
                right_root = self._build_tree_recursive(leaf_slice[k:])
                _get_proof_rec(leaf_slice[:k], idx)
                proof_raw.append(("right", right_root))
            else:
                left_root = self._build_tree_recursive(leaf_slice[:k])
                _get_proof_rec(leaf_slice[k:], idx - k)
                proof_raw.append(("left", left_root))

        _get_proof_rec(self.leaves, index)

        return [{"position": pos, "hash": h.hex()} for pos, h in proof_raw]

    @classmethod
    def verify_proof(
        cls,
        leaf_data: bytes,
        proof: List[Dict[str, str]],
        expected_root_hex: str,
        algo: str = DEFAULT_HASH_ALGO
    ) -> bool:
        """
        Verifies that leaf_data is part of tree with expected_root_hex given proof.
        """
        curr = compute_hash_bytes(b"\x00" + leaf_data, algo)
        for step in proof:
            pos = step["position"]
            sibling = bytes.fromhex(step["hash"])
            if pos == "right":
                curr = compute_hash_bytes(b"\x01" + curr + sibling, algo)
            elif pos == "left":
                curr = compute_hash_bytes(b"\x01" + sibling + curr, algo)
            else:
                raise ValueError(f"Invalid proof position: {pos}")

        return curr.hex().lower() == expected_root_hex.lower()
