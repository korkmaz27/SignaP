"""
Synthetic Evidence Pack Generator for Testing.
Creates fully valid or intentionally corrupted evidence pack directories and ZIP archives.
"""

import json
import os
import shutil
import zipfile
from typing import Dict, Any, List, Optional
from integrity_verifier.core.canonical import canonicalize, canonicalize_raw, canonicalize_fields
from integrity_verifier.core.crypto import generate_keypair, sign_bytes, compute_hash
from integrity_verifier.core.merkle import MerkleTree
from integrity_verifier.core.models import (
    GroupRecord, WindowRecord, EpochRecord, AuthorizedAlterationRecord,
    GENESIS_WINDOW_ROOT, GENESIS_EPOCH_ROOT, compute_window_root, compute_epoch_root
)


def create_synthetic_pack(
    output_dir: str,
    as_zip: bool = False,
    dataset_mode: str = "raw",
    event_count: int = 10,
    offset_gap: bool = False,
    include_authorized_alteration: bool = False,
    tamper_event: bool = False,
    tamper_chain: bool = False,
    tamper_signature: bool = False,
    priv_key_pem: Optional[str] = None,
    pub_key_pem: Optional[str] = None
) -> str:
    """Generates a complete synthetic evidence pack."""
    os.makedirs(output_dir, exist_ok=True)
    data_dir = os.path.join(output_dir, "data")
    os.makedirs(data_dir, exist_ok=True)

    if not priv_key_pem or not pub_key_pem:
        priv_key_pem, pub_key_pem = generate_keypair("ecdsa-secp256r1-sha256")

    # Save public key in pack
    with open(os.path.join(output_dir, "public_key.pem"), "w") as f:
        f.write(pub_key_pem)

    source = "security-audit"
    partition = 0
    group_id = f"{source}-{partition}-grp0"

    # Generate events
    events = []
    offsets = []
    curr_offset = 1000
    for i in range(event_count):
        if offset_gap and i == 5:
            # Simulate Kafka aborted transaction: jump offset by 3
            curr_offset += 3
        else:
            curr_offset += 1
        offsets.append(curr_offset)

        if dataset_mode == "raw":
            ev = {
                "_offset": curr_offset,
                "integrity": {
                    "source": f"{source}:{partition}",
                    "seq": curr_offset,
                    "ingested": "2026-09-22T10:00:00Z"
                },
                "event": {
                    "original": f"User admin logged in from 192.168.1.{i} at offset {curr_offset}"
                }
            }
        else:
            ev = {
                "_offset": curr_offset,
                "integrity": {
                    "source": f"{source}:{partition}",
                    "seq": curr_offset,
                    "ingested": "2026-09-22T10:00:00Z"
                },
                "user": {"name": f"user_{i}"},
                "http": {"status": 200, "response_time": 0.015}
            }
        events.append(ev)

    # Group computation on genuine events
    field_list = ["user.name", "http.status"] if dataset_mode == "fields" else []
    tree = MerkleTree(algo="sha256")
    for ev in events:
        if dataset_mode == "raw":
            tree.add_leaf(ev["event"]["original"].encode("utf-8"))
        else:
            tree.add_leaf(canonicalize_fields(ev, field_list))

    event_ids = [str(o) for o in offsets]
    event_ids_hash = compute_hash(canonicalize(event_ids), "sha256")

    # Intentionally tamper event in disk file if requested (post-sealing tampering)
    events_to_write = [dict(ev) for ev in events]
    if tamper_event and len(events_to_write) > 2:
        if dataset_mode == "raw":
            events_to_write[2]["event"] = {"original": "TAMPERED MESSAGE POST SEALING"}
        else:
            events_to_write[2]["user"] = {"name": "malicious_hacker"}

    # Write events to jsonl
    events_file = os.path.join(data_dir, f"{group_id}.jsonl")
    with open(events_file, "w", encoding="utf-8") as f:
        for ev in events_to_write:
            f.write(json.dumps(ev) + "\n")

    group = GroupRecord(
        group_id=group_id,
        source=source,
        partition=partition,
        first_offset=offsets[0],
        last_offset=offsets[-1],
        event_count=len(events),
        event_ids_hash=event_ids_hash,
        group_merkle_root=tree.root_hex,
        created_at="2026-09-22T10:01:00Z",
        dataset_mode=dataset_mode,
        field_list=field_list
    )

    # Window computation
    window_id = f"{source}-{partition}-win0"
    win_tree = MerkleTree(algo="sha256")
    win_tree.add_leaf(bytes.fromhex(group.group_merkle_root))

    prev_win_root = "ffff" * 16 if tamper_chain else GENESIS_WINDOW_ROOT
    window = WindowRecord(
        window_id=window_id,
        source=source,
        partition=partition,
        window_index=0,
        start_time="2026-09-22T10:00:00Z",
        end_time="2026-09-22T10:05:00Z",
        first_offset=offsets[0],
        last_offset=offsets[-1],
        event_count=len(events),
        group_count=1,
        group_roots=[group.group_merkle_root],
        groups_merkle_root=win_tree.root_hex,
        prev_window_root=prev_win_root,
        window_root=""
    )
    window.window_root = window.compute_root()
    window.platform_signature = sign_bytes(
        bytes.fromhex(window.window_root),
        priv_key_pem,
        "ecdsa-secp256r1-sha256"
    )

    # Epoch computation
    epoch_id = "epoch-00001"
    ep_tree = MerkleTree(algo="sha256")
    ep_tree.add_leaf(bytes.fromhex(window.window_root))

    epoch = EpochRecord(
        epoch_id=epoch_id,
        epoch_index=0,
        start_time="2026-09-22T10:00:00Z",
        end_time="2026-09-22T11:00:00Z",
        window_roots=[window.window_root],
        epoch_merkle_root=ep_tree.root_hex,
        prev_epoch_root=GENESIS_EPOCH_ROOT,
        epoch_root="",
        platform_signature=""
    )
    epoch.epoch_root = epoch.compute_root()
    sig_to_save = sign_bytes(bytes.fromhex(epoch.epoch_root), priv_key_pem, "ecdsa-secp256r1-sha256")
    if tamper_signature:
        # Corrupt signature
        sig_to_save = sig_to_save[:-8] + "00000000"
    epoch.platform_signature = sig_to_save

    # Authorized Alteration
    authorized_alts = []
    if include_authorized_alteration:
        alt_ev_id = f"{source}:{partition}:{offsets[0]}"
        alt = AuthorizedAlterationRecord(
            alteration_id="alt-kvkk-001",
            author="dpo_officer@company.com",
            timestamp="2026-09-22T10:02:00Z",
            affected_event_ids=[alt_ev_id],
            alteration_type="KVKK_ANONYMIZATION",
            legal_or_operational_justification="Art. 17 Right to Erasure Request #12948",
            group_id=group_id,
            platform_signature=""
        )
        alt.platform_signature = sign_bytes(alt.get_signable_data(), priv_key_pem, "ecdsa-secp256r1-sha256")
        authorized_alts.append(alt.to_dict())

    # Save JSON files
    with open(os.path.join(output_dir, "groups.json"), "w", encoding="utf-8") as f:
        json.dump([group.to_dict()], f, indent=2)
    with open(os.path.join(output_dir, "windows.json"), "w", encoding="utf-8") as f:
        json.dump([window.to_dict()], f, indent=2)
    with open(os.path.join(output_dir, "epochs.json"), "w", encoding="utf-8") as f:
        json.dump([epoch.to_dict()], f, indent=2)
    with open(os.path.join(output_dir, "authorized_alterations.json"), "w", encoding="utf-8") as f:
        json.dump(authorized_alts, f, indent=2)

    manifest = {
        "manifest_version": 1,
        "platform_version": "1.0.0",
        "reference_es_version": "9.5.x",
        "created_at": "2026-09-22T10:10:00Z",
        "requested_range": {
            "source": source,
            "start_time": "2026-09-22T10:00:00Z",
            "end_time": "2026-09-22T10:05:00Z"
        },
        "key_id": "key-default",
        "hash_algo": "sha256",
        "signature_algo": "ecdsa-secp256r1-sha256"
    }
    with open(os.path.join(output_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    if as_zip:
        zip_path = output_dir.rstrip("/") + ".zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
            for root, _, files in os.walk(output_dir):
                for f in files:
                    full_path = os.path.join(root, f)
                    rel_path = os.path.relpath(full_path, output_dir)
                    z.write(full_path, rel_path)
        shutil.rmtree(output_dir)
        return zip_path

    return output_dir
