"""
On-Demand File & Directory Malware Scanner.
Performs recursive file system traversal, SHA-256 chunked hashing,
signature matching, and automated quarantine isolation.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Any, Dict, List, Optional

current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from hasher import FileHasher
from signature_db import SignatureDatabase
from quarantine_manager import QuarantineManager


class FileScanner:
    """
    On-demand signature scanner for files and directories.
    """

    def __init__(self, sig_db: Optional[SignatureDatabase] = None, quarantine_mgr: Optional[QuarantineManager] = None):
        self.sig_db = sig_db or SignatureDatabase()
        self.quarantine_mgr = quarantine_mgr or QuarantineManager()

    def scan_file(self, file_path: str, auto_quarantine: bool = True) -> Dict[str, Any]:
        """Scans a single file against the active signature database."""
        if not os.path.exists(file_path):
            return {"file_path": file_path, "status": "ERROR", "error": "File does not exist"}

        sha256 = FileHasher.compute_sha256(file_path)
        if not sha256:
            return {"file_path": file_path, "status": "LOCKED", "error": "Cannot read/locked file"}

        threat_info = self.sig_db.lookup(sha256)
        is_threat = threat_info is not None

        res = {
            "file_path": os.path.abspath(file_path),
            "file_name": os.path.basename(file_path),
            "file_size": os.path.getsize(file_path),
            "sha256": sha256,
            "is_threat": is_threat,
            "threat_info": threat_info,
            "quarantined": False,
            "quarantine_id": None,
        }

        if is_threat and auto_quarantine:
            q_record = self.quarantine_mgr.quarantine_file(
                file_path=file_path,
                sha256_hash=sha256,
                threat_info=threat_info,
            )
            if q_record:
                res["quarantined"] = True
                res["quarantine_id"] = q_record["quarantine_id"]

        return res

    def scan_directory(self, dir_path: str, auto_quarantine: bool = True) -> Dict[str, Any]:
        """Recursively scans all files in a directory."""
        if not os.path.isdir(dir_path):
            return {"status": "ERROR", "error": "Invalid directory path"}

        start_time = time.time()
        scanned_count = 0
        threats_found: List[Dict[str, Any]] = []

        for root, _, files in os.walk(dir_path):
            # Skip the quarantine vault itself to avoid scanning isolated malware
            if os.path.abspath(root).startswith(self.quarantine_mgr.vault_dir):
                continue

            for file in files:
                full_path = os.path.join(root, file)
                result = self.scan_file(full_path, auto_quarantine=auto_quarantine)
                scanned_count += 1
                if result.get("is_threat"):
                    threats_found.append(result)

        duration = round(time.time() - start_time, 3)
        return {
            "status": "COMPLETED",
            "directory": os.path.abspath(dir_path),
            "total_files_scanned": scanned_count,
            "threats_count": len(threats_found),
            "threats": threats_found,
            "scan_duration_seconds": duration,
        }


def main():
    parser = argparse.ArgumentParser(description="mArUnGuard On-Demand File & Directory Scanner")
    parser.add_argument("path", help="File or directory path to scan")
    parser.add_argument("--no-quarantine", action="store_true", help="Report threats without automatically isolating")
    args = parser.parse_args()

    scanner = FileScanner()
    target = os.path.abspath(args.path)

    print("=" * 60)
    print(" >>> mArUnGuard Host Antivirus Scanner <<<")
    print(f"[*] Target: {target}")
    print(f"[*] Active Signatures: {len(scanner.sig_db._hash_set)}")
    print("=" * 60)

    if os.path.isfile(target):
        res = scanner.scan_file(target, auto_quarantine=not args.no_quarantine)
        if res["is_threat"]:
            print(f"[!] THREAT FOUND: {res['threat_info']['threat_name']}")
            print(f"[!] SHA-256:     {res['sha256']}")
            if res.get("quarantined"):
                print(f"[+] QUARANTINED into vault (ID: {res['quarantine_id']})")
        else:
            print("[✓] File is clean.")
    elif os.path.isdir(target):
        summary = scanner.scan_directory(target, auto_quarantine=not args.no_quarantine)
        print(f"[✓] Files Scanned: {summary['total_files_scanned']}")
        print(f"[!] Threats Found: {summary['threats_count']}")
        print(f"[*] Duration:      {summary['scan_duration_seconds']}s")
        for t in summary["threats"]:
            print(f"   • {t['file_name']} -> {t['threat_info']['threat_name']} (Quarantined: {t['quarantined']})")
    else:
        print("[ERROR] Path not found.")


if __name__ == "__main__":
    main()
