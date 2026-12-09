"""
Domain Data Models for Log Integrity Verification Platform.
Defines GroupRecord, WindowRecord, EpochRecord, and AuthorizedAlterationRecord.
Deterministic metadata hashing and chaining functions.
"""

from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Any
from integrity_verifier.core.canonical import canonicalize
from integrity_verifier.core.crypto import compute_hash, DEFAULT_HASH_ALGO, DEFAULT_SIG_ALGO

# Fixed documented genesis constants for the root of hash chains
GENESIS_WINDOW_ROOT = "0" * 64
GENESIS_EPOCH_ROOT = "0" * 64


def compute_window_root(
    groups_merkle_root: str,
    prev_window_root: str,
    metadata: Dict[str, Any],
    algo: str = DEFAULT_HASH_ALGO
) -> str:
    """
    Deterministically computes the Window Root:
    Hash( groups_merkle_root || prev_window_root || RFC8785(metadata) )
    """
    canonical_meta = canonicalize(metadata)
    data = (groups_merkle_root + prev_window_root).encode("utf-8") + canonical_meta
    return compute_hash(data, algo)


def compute_epoch_root(
    epoch_merkle_root: str,
    prev_epoch_root: str,
    metadata: Dict[str, Any],
    algo: str = DEFAULT_HASH_ALGO
) -> str:
    """
    Deterministically computes the Epoch Root:
    Hash( epoch_merkle_root || prev_epoch_root || RFC8785(metadata) )
    """
    canonical_meta = canonicalize(metadata)
    data = (epoch_merkle_root + prev_epoch_root).encode("utf-8") + canonical_meta
    return compute_hash(data, algo)


@dataclass
class GroupRecord:
    group_id: str
    source: str                 # topic name e.g. "syslog"
    partition: int              # partition number
    first_offset: int
    last_offset: int
    event_count: int
    event_ids_hash: str         # Hash of canonical list of event sequence offsets to detect deletions
    group_merkle_root: str      # Root of events Merkle tree in this group
    created_at: str             # ISO 8601 string
    dataset_mode: str = "raw"   # "raw" or "fields"
    field_list: List[str] = field(default_factory=list)
    hash_algo: str = DEFAULT_HASH_ALGO
    param_version: int = 1
    early_verification_status: Optional[str] = None  # e.g. "VERIFIED", "FAILED", "PENDING"
    early_verification_time: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GroupRecord":
        return cls(**data)


@dataclass
class WindowRecord:
    window_id: str
    source: str                 # topic name
    partition: int              # partition number
    window_index: int
    start_time: str             # ISO 8601 string
    end_time: str               # ISO 8601 string
    first_offset: Optional[int] # None if empty window
    last_offset: Optional[int]  # None if empty window
    event_count: int            # 0 if empty window
    group_count: int            # Number of groups in window
    group_roots: List[str]      # List of group Merkle roots
    groups_merkle_root: str     # Merkle root of group roots
    prev_window_root: str       # Previous window root in this partition or GENESIS_WINDOW_ROOT
    window_root: str            # Computed window root
    platform_signature: Optional[str] = None # Platform signature over window_root
    signature_algo: str = DEFAULT_SIG_ALGO
    key_id: str = "key-default"
    hash_algo: str = DEFAULT_HASH_ALGO
    param_version: int = 1
    status: str = "SEALED"      # "SEALED", "WAITING_SEAL", "EMPTY", "EXPIRED", "UNSEALED"

    def get_metadata(self) -> Dict[str, Any]:
        """Returns deterministic dictionary of window metadata for root computation."""
        return {
            "source": self.source,
            "partition": self.partition,
            "window_index": self.window_index,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "first_offset": self.first_offset,
            "last_offset": self.last_offset,
            "event_count": self.event_count,
            "group_count": self.group_count,
            "hash_algo": self.hash_algo,
            "param_version": self.param_version
        }

    def compute_root(self) -> str:
        """Computes window_root deterministically using its metadata."""
        return compute_window_root(
            self.groups_merkle_root,
            self.prev_window_root,
            self.get_metadata(),
            self.hash_algo
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WindowRecord":
        return cls(**data)


@dataclass
class EpochRecord:
    epoch_id: str
    epoch_index: int
    start_time: str
    end_time: str
    window_roots: List[str]     # All window roots closed in this epoch across all partitions
    epoch_merkle_root: str      # Merkle root of window roots
    prev_epoch_root: str        # Previous epoch root or GENESIS_EPOCH_ROOT
    epoch_root: str             # Computed epoch root
    platform_signature: str     # Platform signature over epoch_root
    signature_algo: str = DEFAULT_SIG_ALGO
    key_id: str = "key-default"
    hash_algo: str = DEFAULT_HASH_ALGO
    param_version: int = 1
    external_timestamp_token: Optional[str] = None  # Future Kamu SM / RFC 3161 token placeholder
    external_trust_provider: Optional[str] = None   # Future provider name

    def get_metadata(self) -> Dict[str, Any]:
        """Returns deterministic dictionary of epoch metadata for root computation."""
        return {
            "epoch_id": self.epoch_id,
            "epoch_index": self.epoch_index,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "window_count": len(self.window_roots),
            "hash_algo": self.hash_algo,
            "signature_algo": self.signature_algo,
            "key_id": self.key_id,
            "param_version": self.param_version
        }

    def compute_root(self) -> str:
        """Computes epoch_root deterministically using its metadata."""
        return compute_epoch_root(
            self.epoch_merkle_root,
            self.prev_epoch_root,
            self.get_metadata(),
            self.hash_algo
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EpochRecord":
        return cls(**data)


@dataclass
class AuthorizedAlterationRecord:
    alteration_id: str
    author: str                                 # Operator / admin identity
    timestamp: str                              # ISO 8601
    affected_event_ids: List[str]               # e.g. ["topic:0:10452", "topic:0:10453"]
    alteration_type: str                        # "KVKK_ANONYMIZATION", "KVKK_DELETION", "REINDEX_MAPPING_FIX"
    legal_or_operational_justification: str     # Justification description or legal ticket ref
    group_id: str                               # Affected group
    platform_signature: str                     # Signed by platform key
    key_id: str = "key-default"
    signature_algo: str = DEFAULT_SIG_ALGO
    original_event_hashes: Dict[str, str] = field(default_factory=dict) # event_id -> original_hash
    new_event_hashes: Dict[str, str] = field(default_factory=dict)      # event_id -> new_hash (or empty if deleted)

    def get_signable_data(self) -> bytes:
        """Returns canonical signable representation of the alteration record."""
        payload = {
            "alteration_id": self.alteration_id,
            "author": self.author,
            "timestamp": self.timestamp,
            "affected_event_ids": sorted(self.affected_event_ids),
            "alteration_type": self.alteration_type,
            "legal_or_operational_justification": self.legal_or_operational_justification,
            "group_id": self.group_id,
            "original_event_hashes": self.original_event_hashes,
            "new_event_hashes": self.new_event_hashes,
            "key_id": self.key_id
        }
        return canonicalize(payload)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuthorizedAlterationRecord":
        return cls(**data)
