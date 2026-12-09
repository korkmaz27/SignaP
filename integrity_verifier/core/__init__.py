"""
Integrity Verifier Core Package
"""

from integrity_verifier.core.canonical import canonicalize, canonicalize_raw, canonicalize_fields
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.crypto import (
    compute_hash,
    compute_hash_bytes,
    generate_keypair,
    sign_bytes,
    verify_signature,
    DEFAULT_HASH_ALGO,
    DEFAULT_SIG_ALGO
)
from integrity_verifier.core.models import (
    GroupRecord,
    WindowRecord,
    EpochRecord,
    AuthorizedAlterationRecord,
    GENESIS_WINDOW_ROOT,
    GENESIS_EPOCH_ROOT,
    compute_window_root,
    compute_epoch_root
)
from integrity_verifier.core.trust_provider import (
    IExternalTrustProvider,
    NoOpTrustProvider,
    compute_timestamp_target_digest
)

__all__ = [
    "canonicalize",
    "canonicalize_raw",
    "canonicalize_fields",
    "MerkleTree",
    "compute_hash",
    "compute_hash_bytes",
    "generate_keypair",
    "sign_bytes",
    "verify_signature",
    "DEFAULT_HASH_ALGO",
    "DEFAULT_SIG_ALGO",
    "GroupRecord",
    "WindowRecord",
    "EpochRecord",
    "AuthorizedAlterationRecord",
    "GENESIS_WINDOW_ROOT",
    "GENESIS_EPOCH_ROOT",
    "compute_window_root",
    "compute_epoch_root",
    "IExternalTrustProvider",
    "NoOpTrustProvider",
    "compute_timestamp_target_digest"
]
