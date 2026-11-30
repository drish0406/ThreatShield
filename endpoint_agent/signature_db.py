"""
Signature Database Manager for Host Endpoint Defense.
Maintains in-memory lookup sets and supports hot-reloading and synchronization with the update server.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import urllib.request
from typing import Any, Dict, Optional, Set

logger = logging.getLogger("SignatureDB")


class SignatureDatabase:
    """
    Manages local malware signatures with constant-time O(1) SHA-256 lookup complexity.
    """

    def __init__(self, local_path: Optional[str] = None):
        if local_path is None:
            # Default to backend data signatures path or local fallback
            base_dir = os.path.dirname(os.path.abspath(__file__))
            local_path = os.path.abspath(
                os.path.join(base_dir, "..", "backend", "data", "signatures", "signatures.json")
            )
        self.local_path = local_path
        self._signatures: Dict[str, Dict[str, Any]] = {}
        self._hash_set: Set[str] = set()
        self.version = 1
        self.load()

    def load(self) -> None:
        """Loads signatures from JSON storage into memory."""
        if not os.path.exists(self.local_path):
            logger.warning("Signature file not found at %s. Initializing empty database.", self.local_path)
            self._signatures = {}
            self._hash_set = set()
            return

        try:
            with open(self.local_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            self._signatures = {}
            self._hash_set = set()

            for entry in data:
                sha = entry.get("sha256", "").strip().lower()
                if sha:
                    self._signatures[sha] = entry
                    self._hash_set.add(sha)

            logger.info("Loaded %d signatures into memory.", len(self._hash_set))
        except Exception as e:
            logger.error("Failed to load signatures from %s: %s", self.local_path, e)

    def lookup(self, sha256_hash: str) -> Optional[Dict[str, Any]]:
        """O(1) hash membership check."""
        if not sha256_hash:
            return None
        return self._signatures.get(sha256_hash.lower())

    def is_known_malware(self, sha256_hash: str) -> bool:
        """Boolean check for malware signature match."""
        if not sha256_hash:
            return False
        return sha256_hash.lower() in self._hash_set

    def add_signature(self, sha256: str, threat_name: str, threat_type: str = "Custom", severity: str = "High") -> bool:
        """Adds a new signature and persists to disk."""
        sha_clean = sha256.strip().lower()
        if not sha_clean:
            return False

        entry = {
            "sha256": sha_clean,
            "threat_name": threat_name,
            "threat_type": threat_type,
            "severity": severity,
            "date_added": "manual",
        }
        self._signatures[sha_clean] = entry
        self._hash_set.add(sha_clean)

        try:
            with open(self.local_path, "w", encoding="utf-8") as f:
                json.dump(list(self._signatures.values()), f, indent=2)
            return True
        except Exception as e:
            logger.error("Failed to save updated signatures: %s", e)
            return False

    def sync_with_remote_server(self, server_url: str) -> bool:
        """
        Synchronizes signature database with the remote Flask/FastAPI update server.
        """
        try:
            req = urllib.request.Request(server_url, headers={"User-Agent": "mArUnGuard-Agent/1.0"})
            with urllib.request.urlopen(req, timeout=5) as response:
                if response.status == 200:
                    remote_data = json.loads(response.read().decode("utf-8"))
                    signatures_list = remote_data if isinstance(remote_data, list) else remote_data.get("signatures", [])
                    with open(self.local_path, "w", encoding="utf-8") as f:
                        json.dump(signatures_list, f, indent=2)
                    self.load()
                    logger.info("Signatures synchronized successfully from %s", server_url)
                    return True
        except Exception as e:
            logger.error("Signature synchronization failed: %s", e)
            return False
        return False
