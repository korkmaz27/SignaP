"""
Cryptographic Agility and Signature Verification Module.
Supports SHA-256, SHA-384, SHA-512 for hashing.
Supports ECDSA (secp256r1/prime256v1) and Ed25519 for signatures.
Uses Python hashlib and standard OpenSSL CLI (via subprocess) for zero-dependency execution.
"""

import hashlib
import os
import subprocess
import tempfile
from typing import Optional, Tuple


SUPPORTED_HASH_ALGOS = ["sha256", "sha384", "sha512"]
SUPPORTED_SIG_ALGOS = ["ecdsa-secp256r1-sha256", "ed25519"]

DEFAULT_HASH_ALGO = "sha256"
DEFAULT_SIG_ALGO = "ecdsa-secp256r1-sha256"


def compute_hash_bytes(data: bytes, algo: str = DEFAULT_HASH_ALGO) -> bytes:
    """Computes binary hash digest of data using specified algorithm."""
    algo_lower = algo.lower().replace("-", "")
    if algo_lower == "sha256":
        return hashlib.sha256(data).digest()
    elif algo_lower == "sha384":
        return hashlib.sha384(data).digest()
    elif algo_lower == "sha512":
        return hashlib.sha512(data).digest()
    else:
        raise ValueError(f"Unsupported hash algorithm: {algo}. Supported: {SUPPORTED_HASH_ALGOS}")


def compute_hash(data: bytes, algo: str = DEFAULT_HASH_ALGO) -> str:
    """Computes hexadecimal hash string of data using specified algorithm."""
    return compute_hash_bytes(data, algo).hex()


def generate_keypair(algo: str = DEFAULT_SIG_ALGO, output_dir: Optional[str] = None) -> Tuple[str, str]:
    """
    Generates a private and public key pair using OpenSSL CLI.
    Returns (private_key_pem, public_key_pem).
    If output_dir is provided, also saves private.pem and public.pem in that directory.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        priv_file = os.path.join(tmpdir, "priv.pem")
        pub_file = os.path.join(tmpdir, "pub.pem")

        if algo == "ecdsa-secp256r1-sha256":
            cmd_gen = ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", priv_file]
        elif algo == "ed25519":
            cmd_gen = ["openssl", "genpkey", "-algorithm", "ED25519", "-out", priv_file]
        else:
            raise ValueError(f"Unsupported signature algorithm for generation: {algo}")

        res = subprocess.run(cmd_gen, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Key generation failed: {res.stderr}")

        cmd_pub = ["openssl", "pkey", "-in", priv_file, "-pubout", "-out", pub_file]
        res = subprocess.run(cmd_pub, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Public key extraction failed: {res.stderr}")

        with open(priv_file, "r") as f:
            priv_pem = f.read()
        with open(pub_file, "r") as f:
            pub_pem = f.read()

        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
            with open(os.path.join(output_dir, "private.pem"), "w") as f:
                f.write(priv_pem)
            with open(os.path.join(output_dir, "public.pem"), "w") as f:
                f.write(pub_pem)

        return priv_pem, pub_pem


def sign_bytes(data: bytes, priv_key_pem_or_path: str, algo: str = DEFAULT_SIG_ALGO) -> str:
    """
    Signs data using private key PEM or file path with OpenSSL CLI.
    Returns hexadecimal signature string.
    """
    is_path = os.path.exists(priv_key_pem_or_path)

    with tempfile.TemporaryDirectory() as tmpdir:
        if is_path:
            key_file = priv_key_pem_or_path
        else:
            key_file = os.path.join(tmpdir, "priv.pem")
            with open(key_file, "w") as f:
                f.write(priv_key_pem_or_path)

        data_file = os.path.join(tmpdir, "data.bin")
        sig_file = os.path.join(tmpdir, "sig.bin")

        with open(data_file, "wb") as f:
            f.write(data)

        if algo == "ecdsa-secp256r1-sha256":
            cmd = ["openssl", "dgst", "-sha256", "-sign", key_file, "-out", sig_file, data_file]
        elif algo == "ed25519":
            cmd = ["openssl", "pkeyutl", "-sign", "-inkey", key_file, "-rawin", "-in", data_file, "-out", sig_file]
        else:
            raise ValueError(f"Unsupported signature algorithm for signing: {algo}")

        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"OpenSSL signing error: {res.stderr}")

        with open(sig_file, "rb") as f:
            sig_bytes = f.read()

        return sig_bytes.hex()


def verify_signature(data: bytes, signature_hex: str, pub_key_pem_or_path: str, algo: str = DEFAULT_SIG_ALGO) -> bool:
    """
    Verifies signature of data against public key PEM or file path using OpenSSL CLI.
    Returns True if valid, False otherwise.
    """
    try:
        sig_bytes = bytes.fromhex(signature_hex)
    except Exception:
        return False

    is_path = os.path.exists(pub_key_pem_or_path)

    with tempfile.TemporaryDirectory() as tmpdir:
        if is_path:
            pub_file = pub_key_pem_or_path
        else:
            pub_file = os.path.join(tmpdir, "pub.pem")
            with open(pub_file, "w") as f:
                f.write(pub_key_pem_or_path)

        data_file = os.path.join(tmpdir, "data.bin")
        sig_file = os.path.join(tmpdir, "sig.bin")

        with open(data_file, "wb") as f:
            f.write(data)
        with open(sig_file, "wb") as f:
            f.write(sig_bytes)

        if algo == "ecdsa-secp256r1-sha256":
            cmd = ["openssl", "dgst", "-sha256", "-verify", pub_file, "-signature", sig_file, data_file]
        elif algo == "ed25519":
            cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub_file, "-rawin", "-in", data_file, "-sigfile", sig_file]
        else:
            raise ValueError(f"Unsupported signature algorithm for verification: {algo}")

        res = subprocess.run(cmd, capture_output=True, text=True)
        return res.returncode == 0
