"""
External Trust Provider Interface (Harici Güven Sağlayıcı Arayüzü).

Architecture and Extension Contract:
This module defines the abstract contract for integrating third-party timestamping
and trust authorities (e.g. Kamu SM, RFC 3161 TSA, Qualified Electronic Trust Services).

Signing & Timestamping Ordering Specification:
1. Epoch Merkle Root is calculated from sealed window roots.
2. Epoch Root is calculated: Hash(epoch_merkle_root || prev_epoch_root || Canonical(metadata)).
3. Platform Signature is computed over the Epoch Root bytes:
       platform_sig = Sign(epoch_root, platform_private_key)
4. Trust Authority Digest is computed over the Epoch Root and Platform Signature:
       trust_digest = Hash(epoch_root || platform_sig)
5. External Trust Provider receives `trust_digest` and issues a cryptographically
   verifiable timestamp token (RFC 3161 / Kamu SM token):
       ts_token = provider.request_timestamp(trust_digest)
6. Token and provider ID are stored alongside EpochRecord in `external_timestamp_token`
   and `external_trust_provider`.

In v1, provider integration is disabled/mocked while the data model and ordering pipeline
strictly follow this specification.
"""

from abc import ABC, abstractmethod
from typing import Optional, Dict, Any
from integrity_verifier.core.crypto import compute_hash_bytes, DEFAULT_HASH_ALGO


class IExternalTrustProvider(ABC):
    """
    General interface for external trust providers and RFC 3161 Timestamping Authorities.
    """

    @property
    @abstractmethod
    def provider_id(self) -> str:
        """Unique identifier for the trust provider (e.g. 'kamu-sm-tsa-v1')."""
        pass

    @abstractmethod
    def request_timestamp(self, digest: bytes, algo: str = DEFAULT_HASH_ALGO) -> bytes:
        """
        Submits a cryptographic digest to the external TSA and retrieves a timestamp token.
        
        :param digest: Binary hash digest to be timestamped (Hash(epoch_root || platform_sig)).
        :param algo: Hash algorithm used for the digest.
        :return: Raw timestamp token (e.g., ASN.1 DER-encoded RFC 3161 TimeStampToken).
        """
        pass

    @abstractmethod
    def verify_timestamp(
        self,
        digest: bytes,
        token: bytes,
        trusted_certs_path: Optional[str] = None
    ) -> bool:
        """
        Verifies that the timestamp token is authentic and matches the supplied digest.
        
        :param digest: Expected digest that was originally submitted.
        :param token: Raw timestamp token to verify.
        :param trusted_certs_path: Optional path to trusted CA certificates.
        :return: True if valid, False otherwise.
        """
        pass


def compute_timestamp_target_digest(
    epoch_root_hex: str,
    platform_signature_hex: str,
    algo: str = DEFAULT_HASH_ALGO
) -> bytes:
    """
    Computes the standard digest that is submitted to the external timestamp provider:
    Digest = Hash(epoch_root_bytes || platform_sig_bytes)
    """
    combined = bytes.fromhex(epoch_root_hex) + bytes.fromhex(platform_signature_hex)
    return compute_hash_bytes(combined, algo)


class NoOpTrustProvider(IExternalTrustProvider):
    """
    Default provider for systems without active external TSA subscription.
    Leaves timestamp token empty while preserving architectural hooks.
    """

    @property
    def provider_id(self) -> str:
        return "none"

    def request_timestamp(self, digest: bytes, algo: str = DEFAULT_HASH_ALGO) -> bytes:
        return b""

    def verify_timestamp(
        self,
        digest: bytes,
        token: bytes,
        trusted_certs_path: Optional[str] = None
    ) -> bool:
        return True
