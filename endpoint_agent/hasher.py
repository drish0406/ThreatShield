"""
Cryptographic File Hashing Service.
Computes streaming SHA-256 hashes in 4096-byte chunks with file lock resilience.
"""

from __future__ import annotations

import hashlib
import os
import time
from typing import Optional


class FileHasher:
    """
    Computes cryptographic digests of local files.
    Employs chunked stream processing to maintain minimal memory footprint on large files.
    """

    CHUNK_SIZE: int = 4096  # 4KB chunk size as specified in thesis methodology

    @classmethod
    def compute_sha256(
        cls,
        file_path: str,
        max_retries: int = 5,
        retry_delay_seconds: float = 0.5,
    ) -> Optional[str]:
        """
        Computes SHA-256 hex digest for a file.
        Includes retry logic for files currently held open by browser download processes.
        """
        if not os.path.exists(file_path):
            return None

        sha256_hash = hashlib.sha256()

        for attempt in range(max_retries):
            try:
                # Wait briefly if file size is still 0 (browser just touched the file)
                current_size = os.path.getsize(file_path)
                if current_size == 0 and attempt < max_retries - 1:
                    time.sleep(retry_delay_seconds)
                    continue

                with open(file_path, "rb") as f:
                    for byte_block in iter(lambda: f.read(cls.CHUNK_SIZE), b""):
                        sha256_hash.update(byte_block)
                return sha256_hash.hexdigest().lower()

            except (PermissionError, IOError):
                # File is locked by another process (e.g., active browser download stream)
                if attempt < max_retries - 1:
                    time.sleep(retry_delay_seconds)
                else:
                    return None

        return None
