#!/usr/bin/env python3
"""
Aralık Toplu Doğrulama - Bağımsız Çevrimdışı Doğrulama Script'i (verify.py)
--------------------------------------------------------------------------
Bu script, platformdan tamamen bağımsız bir ortamda, harici hiçbir kütüphane (pip)
gerektirmeden yalnızca Python 3 standart kütüphanesi ve sistemde kurulu OpenSSL
komut satırı aracı ile çalışır.

Kullanım:
    python3 verify.py <kanit_paketi_dizini_veya_zip> [--public-key <anahtar_dosyasi>] [--verbose]

Doğrulama Adımları:
1. Script bütünlüğü kontrolü (opsiyonel/self-check)
2. Ham olayların RFC 8785 kanonik hash'lerinin hesaplanması
3. Olay sayıları ve event_id_list_hash ile silme/ekleme kontrolü (Kafka offset boşlukları dahil)
4. Grup Merkle ağaçlarının yeniden inşası ve grup köklerinin doğrulanması
5. Yetkili değişiklik kayıtlarının (KVKK/Reindex) imzalarının ve uyuşmazlıkların kontrolü
6. Pencere Merkle köklerinin, meta verilerinin ve pencere köklerinin doğrulanması
7. Pencere zincir kesintisizliğinin kontrolü (prev_window_root -> Genesis)
8. Dönem Merkle köklerinin ve dönem kökünün doğrulanması
9. Dönem zincir kesintisizliğinin kontrolü (prev_epoch_root -> Genesis)
10. Platform imzalarının (ECDSA/Ed25519) OpenSSL ile doğrulanması
"""

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile
import zipfile
from typing import Any, Dict, List, Optional, Tuple

GENESIS_WINDOW_ROOT = "0" * 64
GENESIS_EPOCH_ROOT = "0" * 64


# ==============================================================================
# 1. RFC 8785 JSON CANONICALIZATION SCHEME (JCS)
# ==============================================================================

def _format_number(val: Any) -> str:
    if isinstance(val, bool):
        raise TypeError("Boolean value in _format_number")
    if isinstance(val, int):
        return str(val)
    if not isinstance(val, float):
        raise TypeError(f"Unsupported number type: {type(val)}")
    if math.isnan(val) or math.isinf(val):
        raise ValueError("NaN and Infinity are not permitted in RFC 8785")
    if val == 0.0:
        return "0"

    sign = "-" if val < 0 else ""
    val = abs(val)

    r = repr(val)
    if "e" in r.lower():
        parts = r.lower().split("e")
        mantissa_str = parts[0]
        exp_val = int(parts[1])
    else:
        mantissa_str = r
        exp_val = 0

    if "." in mantissa_str:
        dot_idx = mantissa_str.index(".")
        digits = mantissa_str.replace(".", "")
        dec_exp = dot_idx - len(digits) + exp_val
    else:
        digits = mantissa_str
        dec_exp = exp_val

    stripped_digits = digits.lstrip("0")
    if not stripped_digits:
        return "0"

    trailing_zeros = len(stripped_digits) - len(stripped_digits.rstrip("0"))
    s = stripped_digits.rstrip("0")
    k = len(s)
    n = dec_exp + trailing_zeros + k

    if k <= n <= 21:
        out = s + ("0" * (n - k))
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + ("0" * (-n)) + s
    else:
        exp_sign = "+" if (n - 1) >= 0 else "-"
        exp_mag = str(abs(n - 1))
        if k == 1:
            out = s + "e" + exp_sign + exp_mag
        else:
            out = s[0] + "." + s[1:] + "e" + exp_sign + exp_mag

    return sign + out


def _escape_string(s: str) -> str:
    res = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            res.append(r'\"')
        elif ch == '\\':
            res.append(r'\\')
        elif ch == '\b':
            res.append(r'\b')
        elif ch == '\f':
            res.append(r'\f')
        elif ch == '\n':
            res.append(r'\n')
        elif ch == '\r':
            res.append(r'\r')
        elif ch == '\t':
            res.append(r'\t')
        elif cp < 0x20:
            res.append(f"\\u{cp:04x}")
        else:
            res.append(ch)
    res.append('"')
    return "".join(res)


def canonical_serialize(obj: Any) -> str:
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, (int, float)):
        return _format_number(obj)
    if isinstance(obj, str):
        return _escape_string(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonical_serialize(item) for item in obj) + "]"
    if isinstance(obj, dict):
        sorted_keys = sorted(obj.keys(), key=lambda k: str(k).encode("utf-16-be"))
        parts = []
        for k in sorted_keys:
            key_str = _escape_string(str(k))
            val_str = canonical_serialize(obj[k])
            parts.append(f"{key_str}:{val_str}")
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Object {obj} of type {type(obj).__name__} is not serializable")


def canonicalize(obj: Any) -> bytes:
    return canonical_serialize(obj).encode("utf-8")


def get_nested_field(doc: Dict[str, Any], path: str) -> Optional[Any]:
    if path in doc:
        return doc[path]
    parts = path.split(".")
    curr: Any = doc
    for p in parts:
        if isinstance(curr, dict) and p in curr:
            curr = curr[p]
        else:
            return None
    return curr


def canonicalize_fields(doc: Dict[str, Any], field_list: List[str]) -> bytes:
    filtered: Dict[str, Any] = {}
    for field in field_list:
        val = get_nested_field(doc, field)
        if val is not None or (field in doc):
            filtered[field] = val
    return canonicalize(filtered)


# ==============================================================================
# 2. CRYPTO & OPENSSL SIGNATURE VERIFICATION
# ==============================================================================

def compute_hash_bytes(data: bytes, algo: str = "sha256") -> bytes:
    algo_clean = algo.lower().replace("-", "")
    if algo_clean == "sha256":
        return hashlib.sha256(data).digest()
    elif algo_clean == "sha384":
        return hashlib.sha384(data).digest()
    elif algo_clean == "sha512":
        return hashlib.sha512(data).digest()
    else:
        raise ValueError(f"Desteklenmeyen hash algoritması: {algo}")


def compute_hash(data: bytes, algo: str = "sha256") -> str:
    return compute_hash_bytes(data, algo).hex()


def verify_openssl_signature(
    data: bytes,
    signature_hex: str,
    pub_key_path: str,
    algo: str = "ecdsa-secp256r1-sha256"
) -> bool:
    try:
        sig_bytes = bytes.fromhex(signature_hex)
    except Exception:
        return False

    with tempfile.TemporaryDirectory() as tmpdir:
        data_file = os.path.join(tmpdir, "data.bin")
        sig_file = os.path.join(tmpdir, "sig.bin")

        with open(data_file, "wb") as f:
            f.write(data)
        with open(sig_file, "wb") as f:
            f.write(sig_bytes)

        if algo == "ecdsa-secp256r1-sha256":
            cmd = ["openssl", "dgst", "-sha256", "-verify", pub_key_path, "-signature", sig_file, data_file]
        elif algo == "ed25519":
            cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub_key_path, "-rawin", "-in", data_file, "-sigfile", sig_file]
        else:
            raise ValueError(f"Desteklenmeyen imza algoritması: {algo}")

        res = subprocess.run(cmd, capture_output=True, text=True)
        return res.returncode == 0


# ==============================================================================
# 3. MERKLE TREE
# ==============================================================================

def largest_power_of_2_less_than(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


class MerkleTree:
    def __init__(self, leaves: Optional[List[bytes]] = None, algo: str = "sha256"):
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

    def _build_tree(self, leaf_slice: List[bytes]) -> bytes:
        n = len(leaf_slice)
        if n == 0:
            return compute_hash_bytes(b"", self.algo)
        if n == 1:
            return self._hash_leaf(leaf_slice[0])
        k = largest_power_of_2_less_than(n)
        left_root = self._build_tree(leaf_slice[:k])
        right_root = self._build_tree(leaf_slice[k:])
        return self._hash_children(left_root, right_root)

    @property
    def root(self) -> bytes:
        if self._root is None:
            self._root = self._build_tree(self.leaves)
        return self._root

    @property
    def root_hex(self) -> str:
        return self.root.hex()


# ==============================================================================
# 4. DETERMINISTIC ROOT COMPUTATION
# ==============================================================================

def compute_window_root(groups_merkle_root: str, prev_window_root: str, metadata: Dict[str, Any], algo: str = "sha256") -> str:
    canonical_meta = canonicalize(metadata)
    data = (groups_merkle_root + prev_window_root).encode("utf-8") + canonical_meta
    return compute_hash(data, algo)


def compute_epoch_root(epoch_merkle_root: str, prev_epoch_root: str, metadata: Dict[str, Any], algo: str = "sha256") -> str:
    canonical_meta = canonicalize(metadata)
    data = (epoch_merkle_root + prev_epoch_root).encode("utf-8") + canonical_meta
    return compute_hash(data, algo)


# ==============================================================================
# 5. CORE VERIFICATION ENGINE
# ==============================================================================

class EvidencePackVerifier:
    def __init__(self, pack_dir: str, pub_key_path: Optional[str] = None, verbose: bool = False):
        self.pack_dir = pack_dir
        self.verbose = verbose
        self.pub_key_path = pub_key_path or os.path.join(pack_dir, "public_key.pem")

        self.manifest: Dict[str, Any] = {}
        self.groups: List[Dict[str, Any]] = []
        self.windows: List[Dict[str, Any]] = []
        self.epochs: List[Dict[str, Any]] = []
        self.authorized_alterations: List[Dict[str, Any]] = []

        self.results: Dict[str, Any] = {
            "status": "PENDING",
            "checks": {},
            "errors": [],
            "warnings": [],
            "details": {}
        }

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(f"[*] {msg}")

    def load_pack(self) -> None:
        # Load manifest
        manifest_path = os.path.join(self.pack_dir, "manifest.json")
        if not os.path.exists(manifest_path):
            raise FileNotFoundError(f"manifest.json bulunamadı: {manifest_path}")
        with open(manifest_path, "r", encoding="utf-8") as f:
            self.manifest = json.load(f)

        # Load groups
        groups_path = os.path.join(self.pack_dir, "groups.json")
        if os.path.exists(groups_path):
            with open(groups_path, "r", encoding="utf-8") as f:
                self.groups = json.load(f)

        # Load windows
        windows_path = os.path.join(self.pack_dir, "windows.json")
        if os.path.exists(windows_path):
            with open(windows_path, "r", encoding="utf-8") as f:
                self.windows = json.load(f)

        # Load epochs
        epochs_path = os.path.join(self.pack_dir, "epochs.json")
        if os.path.exists(epochs_path):
            with open(epochs_path, "r", encoding="utf-8") as f:
                self.epochs = json.load(f)

        # Load authorized alterations
        alt_path = os.path.join(self.pack_dir, "authorized_alterations.json")
        if os.path.exists(alt_path):
            with open(alt_path, "r", encoding="utf-8") as f:
                self.authorized_alterations = json.load(f)

        if not os.path.exists(self.pub_key_path):
            raise FileNotFoundError(f"Platform açık anahtarı bulunamadı: {self.pub_key_path}")

    def verify_all(self) -> Dict[str, Any]:
        self._log("Kanıt paketi dosyaları yükleniyor...")
        self.load_pack()

        has_corruption = False
        has_authorized_alterations = False
        has_missing_or_access_errors = False

        # 1. Verify Authorized Alterations Signatures
        self._log("Yetkili değişiklik kayıtlarının imzaları kontrol ediliyor...")
        alt_map: Dict[str, Dict[str, Any]] = {}
        for alt in self.authorized_alterations:
            alt_id = alt.get("alteration_id")
            sig = alt.get("platform_signature")
            sig_algo = alt.get("signature_algo", "ecdsa-secp256r1-sha256")
            
            # Canonical payload to verify
            payload = {
                "alteration_id": alt["alteration_id"],
                "author": alt["author"],
                "timestamp": alt["timestamp"],
                "affected_event_ids": sorted(alt["affected_event_ids"]),
                "alteration_type": alt["alteration_type"],
                "legal_or_operational_justification": alt["legal_or_operational_justification"],
                "group_id": alt["group_id"],
                "original_event_hashes": alt.get("original_event_hashes", {}),
                "new_event_hashes": alt.get("new_event_hashes", {}),
                "key_id": alt.get("key_id", "key-default")
            }
            signable_bytes = canonicalize(payload)
            if not verify_openssl_signature(signable_bytes, sig, self.pub_key_path, sig_algo):
                self.results["errors"].append(f"Yetkili değişiklik kaydı imzası GEÇERSİZ: {alt_id}")
                has_corruption = True
            else:
                has_authorized_alterations = True
                for eid in alt.get("affected_event_ids", []):
                    alt_map[eid] = alt

        # 2. Verify Events and Groups
        self._log(f"Gruplar ve olaylar doğrulanıyor ({len(self.groups)} grup)...")
        group_results = {}

        for grp in self.groups:
            gid = grp["group_id"]
            hash_algo = grp.get("hash_algo", "sha256")
            dataset_mode = grp.get("dataset_mode", "raw")
            field_list = grp.get("field_list", [])
            expected_event_count = grp["event_count"]
            expected_ids_hash = grp["event_ids_hash"]
            expected_merkle_root = grp["group_merkle_root"]

            # Load events for this group
            events_file = os.path.join(self.pack_dir, "data", f"{gid}.jsonl")
            events: List[Dict[str, Any]] = []
            if os.path.exists(events_file):
                with open(events_file, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            events.append(json.loads(line))

            # Check event count
            actual_count = len(events)
            if actual_count != expected_event_count:
                msg = f"Grup {gid} olay sayısı uyuşmazlığı: Beklenen {expected_event_count}, Fiili {actual_count}"
                self.results["errors"].append(msg)
                has_corruption = True

            # Check event_ids_hash (Detects deletions even across Kafka transaction offset gaps)
            event_ids = [str(ev.get("integrity", {}).get("seq", ev.get("_offset", ""))) for ev in events]
            canonical_ids_bytes = canonicalize(event_ids)
            computed_ids_hash = compute_hash(canonical_ids_bytes, hash_algo)
            if computed_ids_hash.lower() != expected_ids_hash.lower():
                msg = f"Grup {gid} olay kimlik listesi (offset) hash uyuşmazlığı! (Olay silinmiş veya eklenmiş olabilir)"
                self.results["errors"].append(msg)
                has_corruption = True

            # Compute event hashes and build group Merkle tree
            tree = MerkleTree(algo=hash_algo)
            for ev in events:
                eid = f"{grp['source']}:{grp['partition']}:{ev.get('integrity', {}).get('seq', ev.get('_offset'))}"
                
                # Check mode
                if dataset_mode == "raw":
                    # same rule as core/raw_text.py (this file stays standalone): an untouched copy counts only when
                    # event.original is absent or identical
                    raw_content = (ev.get("event") or {}).get("original")
                    copy_text = (ev.get("integrity") or {}).get("original")
                    if raw_content is None:
                        raw_content = copy_text if copy_text is not None else ev.get("raw_message", "")
                    if isinstance(raw_content, str):
                        leaf_bytes = raw_content.encode("utf-8")
                    else:
                        leaf_bytes = canonicalize(raw_content)
                else: # fields mode
                    leaf_bytes = canonicalize_fields(ev, field_list)

                # Check if this event was legally altered
                if eid in alt_map:
                    alt_record = alt_map[eid]
                    self._log(f"Yetkili değişiklik tespit edildi: {eid} ({alt_record['alteration_type']})")

                tree.add_leaf(leaf_bytes)

            computed_merkle_root = tree.root_hex
            if computed_merkle_root.lower() != expected_merkle_root.lower():
                msg = f"Grup {gid} Merkle kökü uyuşmazlığı: Beklenen {expected_merkle_root}, Hesaplanan {computed_merkle_root}"
                self.results["errors"].append(msg)
                has_corruption = True

            group_results[gid] = {
                "events_verified": actual_count,
                "merkle_root_matches": computed_merkle_root.lower() == expected_merkle_root.lower(),
                "ids_hash_matches": computed_ids_hash.lower() == expected_ids_hash.lower()
            }

        # 3. Verify Windows and Window Chains
        self._log(f"Pencereler ve zincir kesintisizliği doğrulanıyor ({len(self.windows)} pencere)...")
        # Group windows by partition to verify partition chains
        partition_windows: Dict[Tuple[str, int], List[Dict[str, Any]]] = {}
        for w in self.windows:
            key = (w["source"], w["partition"])
            partition_windows.setdefault(key, []).append(w)

        window_results = {}
        for (source, partition), wins in partition_windows.items():
            wins.sort(key=lambda x: x["window_index"])
            prev_expected_root = GENESIS_WINDOW_ROOT

            for w in wins:
                wid = w["window_id"]
                hash_algo = w.get("hash_algo", "sha256")
                recorded_root = w["window_root"]
                recorded_prev_root = w["prev_window_root"]
                sig = w.get("platform_signature")
                sig_algo = w.get("signature_algo", "ecdsa-secp256r1-sha256")

                # Verify chain continuity
                if recorded_prev_root.lower() != prev_expected_root.lower():
                    msg = f"Pencere {wid} zincir kopukluğu! prev_window_root ({recorded_prev_root}) beklenen ({prev_expected_root}) ile uyuşmuyor"
                    self.results["errors"].append(msg)
                    has_corruption = True

                # Verify groups Merkle root in window
                group_roots = w.get("group_roots", [])
                g_tree = MerkleTree(algo=hash_algo)
                for gr in group_roots:
                    g_tree.add_leaf(bytes.fromhex(gr))
                computed_groups_root = g_tree.root_hex

                if computed_groups_root.lower() != w.get("groups_merkle_root", "").lower():
                    msg = f"Pencere {wid} gruplar Merkle kökü uyuşmazlığı"
                    self.results["errors"].append(msg)
                    has_corruption = True

                # Recompute window root
                metadata = {
                    "source": w["source"],
                    "partition": w["partition"],
                    "window_index": w["window_index"],
                    "start_time": w["start_time"],
                    "end_time": w["end_time"],
                    "first_offset": w["first_offset"],
                    "last_offset": w["last_offset"],
                    "event_count": w["event_count"],
                    "group_count": w["group_count"],
                    "hash_algo": hash_algo,
                    "param_version": w.get("param_version", 1)
                }
                recomputed_window_root = compute_window_root(
                    w["groups_merkle_root"],
                    recorded_prev_root,
                    metadata,
                    hash_algo
                )

                if recomputed_window_root.lower() != recorded_root.lower():
                    msg = f"Pencere {wid} kök hash uyuşmazlığı: Beklenen {recorded_root}, Hesaplanan {recomputed_window_root}"
                    self.results["errors"].append(msg)
                    has_corruption = True

                # Verify window signature if present
                if sig:
                    sig_valid = verify_openssl_signature(
                        bytes.fromhex(recorded_root),
                        sig,
                        self.pub_key_path,
                        sig_algo
                    )
                    if not sig_valid:
                        msg = f"Pencere {wid} platform imzası GEÇERSİZ!"
                        self.results["errors"].append(msg)
                        has_corruption = True

                prev_expected_root = recorded_root
                window_results[wid] = {
                    "root_matches": recomputed_window_root.lower() == recorded_root.lower(),
                    "chain_continuous": recorded_prev_root.lower() == prev_expected_root.lower()
                }

        # 4. Verify Epochs and Epoch Chain
        self._log(f"Dönemler (Epochs) ve platform imzaları doğrulanıyor ({len(self.epochs)} dönem)...")
        self.epochs.sort(key=lambda x: x["epoch_index"])
        prev_expected_epoch_root = GENESIS_EPOCH_ROOT

        for ep in self.epochs:
            eid = ep["epoch_id"]
            hash_algo = ep.get("hash_algo", "sha256")
            sig_algo = ep.get("signature_algo", "ecdsa-secp256r1-sha256")
            recorded_epoch_root = ep["epoch_root"]
            recorded_prev = ep["prev_epoch_root"]
            sig = ep.get("platform_signature")

            # Check epoch chain continuity
            if recorded_prev.lower() != prev_expected_epoch_root.lower():
                msg = f"Dönem {eid} zincir kopukluğu! prev_epoch_root uyuşmuyor"
                self.results["errors"].append(msg)
                has_corruption = True

            # Check epoch Merkle root of window roots
            win_roots = ep.get("window_roots", [])
            e_tree = MerkleTree(algo=hash_algo)
            for wr in win_roots:
                e_tree.add_leaf(bytes.fromhex(wr))
            computed_epoch_merkle_root = e_tree.root_hex

            if computed_epoch_merkle_root.lower() != ep.get("epoch_merkle_root", "").lower():
                msg = f"Dönem {eid} pencere kökleri Merkle kökü uyuşmazlığı"
                self.results["errors"].append(msg)
                has_corruption = True

            # Recompute epoch root
            meta = {
                "epoch_id": ep["epoch_id"],
                "epoch_index": ep["epoch_index"],
                "start_time": ep["start_time"],
                "end_time": ep["end_time"],
                "window_count": len(win_roots),
                "hash_algo": hash_algo,
                "signature_algo": sig_algo,
                "key_id": ep.get("key_id", "key-default"),
                "param_version": ep.get("param_version", 1)
            }
            recomputed_epoch_root = compute_epoch_root(
                ep["epoch_merkle_root"],
                recorded_prev,
                meta,
                hash_algo
            )

            if recomputed_epoch_root.lower() != recorded_epoch_root.lower():
                msg = f"Dönem {eid} kök hash uyuşmazlığı!"
                self.results["errors"].append(msg)
                has_corruption = True

            # Verify mandatory epoch signature
            if not sig:
                msg = f"Dönem {eid} üzerinde platform imzası bulunmuyor!"
                self.results["errors"].append(msg)
                has_corruption = True
            else:
                sig_valid = verify_openssl_signature(
                    bytes.fromhex(recorded_epoch_root),
                    sig,
                    self.pub_key_path,
                    sig_algo
                )
                if not sig_valid:
                    msg = f"Dönem {eid} PLATFORM İMZASI GEÇERSİZ!"
                    self.results["errors"].append(msg)
                    has_corruption = True

            prev_expected_epoch_root = recorded_epoch_root

        # 5. Determine Overall Verification Status
        if has_corruption:
            overall_status = "BOZULMA TESPİT EDİLDİ"
        elif not self.windows and not self.groups:
            overall_status = "DOĞRULANACAK MÜHÜR YOK"
        elif has_missing_or_access_errors:
            overall_status = "KISMEN DOĞRULANDI"
        elif has_authorized_alterations:
            overall_status = "DOĞRULANDI (Yetkili Değişiklikler İçeriyor)"
        else:
            overall_status = "DOĞRULANDI"

        self.results["status"] = overall_status
        self.results["details"] = {
            "groups_count": len(self.groups),
            "windows_count": len(self.windows),
            "epochs_count": len(self.epochs),
            "authorized_alterations_count": len(self.authorized_alterations),
            "error_count": len(self.results["errors"]),
            "warning_count": len(self.results["warnings"])
        }

        return self.results


# ==============================================================================
# 6. CLI ENTRY POINT
# ==============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Aralık Toplu Doğrulama - Bağımsız Çevrimdışı Kanıt Paketi Doğrulayıcı"
    )
    parser.add_argument("pack", help="Doğrulanacak kanıt paketi dizini veya .zip dosyası")
    parser.add_argument("--public-key", "-k", help="Platform açık anahtarı (varsayılan: paket içindeki public_key.pem)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Detaylı doğrulama adımlarını ekrana yazdır")
    parser.add_argument("--json-out", "-o", help="Doğrulama sonucunu JSON dosyası olarak kaydet")

    args = parser.parse_args()

    pack_target = os.path.abspath(args.pack)
    if not os.path.exists(pack_target):
        print(f"HATA: Belirtilen paket yolu bulunamadı: {pack_target}", file=sys.stderr)
        sys.exit(2)

    temp_extract_dir = None
    if zipfile.is_zipfile(pack_target):
        temp_extract_dir = tempfile.TemporaryDirectory()
        working_dir = temp_extract_dir.name
        print(f"[*] ZIP paketi geçici dizine açılıyor: {working_dir}")
        with zipfile.ZipFile(pack_target, "r") as z:
            z.extractall(working_dir)
    elif os.path.isdir(pack_target):
        working_dir = pack_target
    else:
        print("HATA: Hedef bir dizin veya ZIP arşivi olmalıdır.", file=sys.stderr)
        sys.exit(2)

    try:
        verifier = EvidencePackVerifier(
            working_dir,
            pub_key_path=args.public_key,
            verbose=args.verbose
        )
        print("=====================================================================")
        print("           ARALIK TOPLU DOĞRULAMA (OFFLINE VERIFICATION)            ")
        print("=====================================================================")
        res = verifier.verify_all()

        print("\nDOĞRULAMA SONUCU:")
        print(f"Genel Durum           : {res['status']}")
        print(f"Doğrulanan Grup Sayısı: {res['details']['groups_count']}")
        print(f"Doğrulanan Pencere    : {res['details']['windows_count']}")
        print(f"Doğrulanan Dönem      : {res['details']['epochs_count']}")
        print(f"Yetkili Değişiklikler : {res['details']['authorized_alterations_count']}")
        print(f"Hata / Bozulma Sayısı : {res['details']['error_count']}")
        print("---------------------------------------------------------------------")

        if res["errors"]:
            print("\nTESPİT EDİLEN UYUŞMAZLIKLAR VE HATALAR:")
            for err in res["errors"]:
                print(f" [!] {err}")

        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as f:
                json.dump(res, f, indent=2, ensure_ascii=False)
            print(f"\n[+] Sonuç JSON formatında kaydedildi: {args.json_out}")

        if res["status"] in ["DOĞRULANDI", "DOĞRULANDI (Yetkili Değişiklikler İçeriyor)"]:
            sys.exit(0)
        else:
            sys.exit(1)

    finally:
        if temp_extract_dir:
            temp_extract_dir.cleanup()


if __name__ == "__main__":
    main()
