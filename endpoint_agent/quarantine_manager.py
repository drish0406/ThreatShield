"""
Secure File Quarantine Manager.
Isolates detected malicious files into a restricted quarantine vault,
stripping execution capabilities and persisting forensic metadata sidecars.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import time
from typing import Any, Dict, List, Optional
import uuid

logger = logging.getLogger("QuarantineManager")


class QuarantineManager:
    """
    Handles file isolation, metadata recording, restoration, and deletion.
    """

    def __init__(self, vault_dir: Optional[str] = None):
        if vault_dir is None:
            base_dir = os.path.dirname(os.path.abspath(__file__))
            vault_dir = os.path.join(base_dir, "quarantine_vault")
        self.vault_dir = os.path.abspath(vault_dir)
        os.makedirs(self.vault_dir, exist_ok=True)

    def quarantine_file(
        self,
        file_path: str,
        sha256_hash: str,
        threat_info: Dict[str, Any],
        origin_url: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Atomically relocates malicious binary to vault and generates forensic metadata.
        """
        if not os.path.exists(file_path):
            logger.error("Target file does not exist: %s", file_path)
            return None

        threat_info = threat_info or {}
        quarantine_id = f"quar_{uuid.uuid4().hex[:12]}"
        orig_filename = os.path.basename(file_path)
        orig_dir = os.path.dirname(os.path.abspath(file_path))
        file_size = os.path.getsize(file_path)

        # Disarm file by changing extension to .quarantined
        safe_vault_filename = f"{quarantine_id}_{orig_filename}.quarantined"
        target_path = os.path.join(self.vault_dir, safe_vault_filename)
        meta_path = os.path.join(self.vault_dir, f"{quarantine_id}.meta.json")

        try:
            # Atomic file move
            shutil.move(file_path, target_path)

            # Strip write/execute permissions where possible (read-only 0o400)
            try:
                os.chmod(target_path, 0o400)
            except Exception:
                pass

            # Post-quarantine cryptographic integrity audit (TOCTOU defense)
            hasher_md5 = hashlib.md5()
            hasher_sha = hashlib.sha256()
            with open(target_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hasher_md5.update(chunk)
                    hasher_sha.update(chunk)
            
            post_move_sha256 = hasher_sha.hexdigest()
            md5_hash = hasher_md5.hexdigest()
            integrity_match = (post_move_sha256.lower() == sha256_hash.lower())

            timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
            iso_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

            event_record = {
                "quarantine_id": quarantine_id,
                "status": "ISOLATED",
                "original_path": os.path.abspath(file_path),
                "original_filename": orig_filename,
                "quarantined_path": target_path,
                "file_size_bytes": file_size,
                "sha256": sha256_hash,
                "md5": md5_hash,
                "integrity_verified": integrity_match,
                "threat_name": threat_info.get("threat_name", "Unknown-Threat"),
                "threat_type": threat_info.get("threat_type", "Malware"),
                "severity": threat_info.get("severity", "High"),
                "origin_url": origin_url or "Unknown",
                "timestamp": timestamp,
                "iso_timestamp": iso_time,
                "mitre_technique": "T1204.002 (Malicious File Execution Prevented)",
            }

            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump(event_record, f, indent=2)

            logger.info("Successfully quarantined %s -> %s (ID: %s)", orig_filename, target_path, quarantine_id)
            return event_record

        except Exception as e:
            logger.error("Failed to quarantine file %s: %s", file_path, e)
            return None

    def list_quarantine(self) -> List[Dict[str, Any]]:
        """Returns all currently isolated items with metadata."""
        records = []
        if not os.path.exists(self.vault_dir):
            return records

        for item in os.listdir(self.vault_dir):
            if item.endswith(".meta.json"):
                meta_path = os.path.join(self.vault_dir, item)
                try:
                    with open(meta_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    records.append(data)
                except Exception as e:
                    logger.error("Corrupted metadata in %s: %s", item, e)

        # Sort descending by timestamp
        records.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        return records

    def restore_file(self, quarantine_id: str) -> Dict[str, Any]:
        """Restores a quarantined file back to its original path (for false positive mitigation)."""
        meta_path = os.path.join(self.vault_dir, f"{quarantine_id}.meta.json")
        if not os.path.exists(meta_path):
            return {"success": False, "error": f"Quarantine ID {quarantine_id} not found"}

        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)

        vault_file = meta["quarantined_path"]
        orig_file = meta["original_path"]

        if not os.path.exists(vault_file):
            return {"success": False, "error": f"Quarantined payload file {vault_file} missing"}

        try:
            # Re-enable write permissions before moving
            os.chmod(vault_file, 0o666)
            os.makedirs(os.path.dirname(orig_file), exist_ok=True)
            shutil.move(vault_file, orig_file)
            os.remove(meta_path)
            logger.info("Restored %s to original location: %s", quarantine_id, orig_file)
            return {"success": True, "restored_path": orig_file, "quarantine_id": quarantine_id}
        except Exception as e:
            logger.error("Failed to restore file %s: %s", quarantine_id, e)
            return {"success": False, "error": str(e)}

    def delete_permanently(self, quarantine_id: str) -> Dict[str, Any]:
        """Permanently purges a malicious payload from the quarantine vault."""
        meta_path = os.path.join(self.vault_dir, f"{quarantine_id}.meta.json")
        if not os.path.exists(meta_path):
            return {"success": False, "error": f"Quarantine ID {quarantine_id} not found"}

        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)

        vault_file = meta.get("quarantined_path")
        try:
            if vault_file and os.path.exists(vault_file):
                os.chmod(vault_file, 0o666)
                os.remove(vault_file)
            if os.path.exists(meta_path):
                os.remove(meta_path)
            logger.info("Permanently deleted quarantined payload %s", quarantine_id)
            return {"success": True, "quarantine_id": quarantine_id}
        except Exception as e:
            logger.error("Failed to delete quarantined item %s: %s", quarantine_id, e)
            return {"success": False, "error": str(e)}
