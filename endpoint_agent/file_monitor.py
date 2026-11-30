"""
Real-time Endpoint File System Monitor & Automated Quarantine Daemon.
Utilizes Watchdog OS events to intercept new file system writes, calculate SHA-256 digests,
and isolate malicious files instantly.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from typing import Any, Dict, List, Optional
import urllib.request

from watchdog.events import FileSystemEventHandler, FileCreatedEvent, FileMovedEvent, FileModifiedEvent
from watchdog.observers import Observer

current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from hasher import FileHasher
from signature_db import SignatureDatabase
from quarantine_manager import QuarantineManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [HostAgent] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("HostAgent")


class MalwareDetectionHandler(FileSystemEventHandler):
    """
    Event listener intercepting file writes and downloads.
    """

    def __init__(
        self,
        sig_db: SignatureDatabase,
        quarantine_mgr: QuarantineManager,
        host_log_path: str,
        backend_notify_url: Optional[str] = "http://127.0.0.1:8000/api/v1/telemetry/host-event",
    ):
        super().__init__()
        self.sig_db = sig_db
        self.quarantine_mgr = quarantine_mgr
        self.host_log_path = host_log_path
        self.backend_notify_url = backend_notify_url
        self._processed_hashes: set[str] = set()
        self._lock = threading.Lock()

    def _process_file(self, file_path: str) -> None:
        """Inspects, hashes, and handles threats on a target file."""
        if not os.path.exists(file_path) or os.path.isdir(file_path):
            return

        # Ignore temporary browser download extensions and quarantine directory files
        filename = os.path.basename(file_path)
        if (
            filename.endswith(".crdownload")
            or filename.endswith(".tmp")
            or filename.endswith(".quarantined")
            or filename.endswith(".meta.json")
        ):
            return

        logger.info("New file detected for inspection: %s", filename)

        # 1. Compute SHA-256
        sha256 = FileHasher.compute_sha256(file_path)
        if not sha256:
            logger.warning("Could not calculate hash (file locked or inaccessible): %s", filename)
            return

        logger.info("File SHA-256: %s (%s)", sha256, filename)

        # 2. Signature match lookup
        threat_info = self.sig_db.lookup(sha256)

        event_entry = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "file_name": filename,
            "file_path": os.path.abspath(file_path),
            "file_size": os.path.getsize(file_path) if os.path.exists(file_path) else 0,
            "sha256": sha256,
            "is_threat": False,
            "action": "ALLOWED",
        }

        if threat_info:
            logger.critical(
                "MALWARE SIGNATURE MATCH DETECTED! Threat: %s | Severity: %s",
                threat_info.get("threat_name"),
                threat_info.get("severity"),
            )
            # 3. Quarantine immediately
            quarantine_record = self.quarantine_mgr.quarantine_file(
                file_path=file_path,
                sha256_hash=sha256,
                threat_info=threat_info,
            )

            event_entry.update({
                "is_threat": True,
                "threat_name": threat_info.get("threat_name"),
                "threat_type": threat_info.get("threat_type"),
                "severity": threat_info.get("severity"),
                "action": "QUARANTINED",
                "quarantine_id": quarantine_record.get("quarantine_id") if quarantine_record else None,
            })
        else:
            logger.info("File clean against active signature database. Allowed.")

        # 4. Write to local structured log
        self._log_event(event_entry)

        # 5. Notify backend correlation engine asynchronously
        if self.backend_notify_url:
            threading.Thread(target=self._send_backend_notification, args=(event_entry,), daemon=True).start()

    def _log_event(self, entry: Dict[str, Any]) -> None:
        """Appends event entry to JSONL and legacy txt format."""
        try:
            os.makedirs(os.path.dirname(self.host_log_path), exist_ok=True)
            with open(self.host_log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")

            # Also maintain legacy av_log.txt for backwards compatibility
            legacy_path = os.path.join(os.path.dirname(self.host_log_path), "av_log.txt")
            with open(legacy_path, "a", encoding="utf-8") as f:
                f.write(
                    f"[{entry['timestamp']}] ACTION={entry['action']} FILE={entry['file_name']} "
                    f"SHA256={entry['sha256']} THREAT={entry.get('threat_name', 'None')}\n"
                )
        except Exception as e:
            logger.error("Failed to write host event log: %s", e)

    def _send_backend_notification(self, entry: Dict[str, Any]) -> None:
        """Notifies the backend correlation engine via HTTP POST."""
        try:
            data = json.dumps(entry).encode("utf-8")
            req = urllib.request.Request(
                self.backend_notify_url,
                data=data,
                headers={"Content-Type": "application/json", "User-Agent": "HostAgent/1.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=2) as resp:
                pass
        except Exception:
            # Backend might not be running yet; fails silently
            pass

    def on_created(self, event: FileCreatedEvent) -> None:
        if not event.is_directory:
            # Small delay to allow file stream buffering
            time.sleep(0.3)
            self._process_file(event.src_path)

    def on_moved(self, event: FileMovedEvent) -> None:
        # Browser finishes downloading by renaming .crdownload -> final filename
        if not event.is_directory:
            time.sleep(0.3)
            self._process_file(event.dest_path)


class EndpointAgentDaemon:
    """
    Main manager for running the background file monitoring daemon.
    """

    def __init__(self, watch_directory: Optional[str] = None):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        if watch_directory is None:
            # Default to user's Downloads directory or a local test downloads folder
            user_downloads = os.path.expanduser("~/Downloads")
            watch_directory = user_downloads if os.path.exists(user_downloads) else os.path.join(base_dir, "downloads")

        self.watch_directory = os.path.abspath(watch_directory)
        os.makedirs(self.watch_directory, exist_ok=True)

        self.sig_db = SignatureDatabase()
        self.quarantine_mgr = QuarantineManager()
        self.host_log_path = os.path.abspath(
            os.path.join(base_dir, "..", "backend", "data", "logs", "host_events.jsonl")
        )

        self.event_handler = MalwareDetectionHandler(
            sig_db=self.sig_db,
            quarantine_mgr=self.quarantine_mgr,
            host_log_path=self.host_log_path,
        )
        self.observer = Observer()

    def start(self, blocking: bool = True) -> None:
        """Starts the file monitoring daemon."""
        logger.info("Initializing Endpoint File Quarantine Agent (mArUnGuard)...")
        logger.info("Monitoring Directory: %s", self.watch_directory)
        logger.info("Active Signatures Loaded: %d", len(self.sig_db._hash_set))
        logger.info("Quarantine Vault: %s", self.quarantine_mgr.vault_dir)

        self.observer.schedule(self.event_handler, self.watch_directory, recursive=False)
        self.observer.start()
        logger.info("Active real-time file defense running. Press Ctrl+C to stop.")

        if blocking:
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                self.stop()

    def stop(self) -> None:
        """Stops the observer safely."""
        logger.info("Stopping endpoint file monitor...")
        self.observer.stop()
        self.observer.join()
        logger.info("Endpoint monitor terminated cleanly.")


if __name__ == "__main__":
    agent = EndpointAgentDaemon()
    agent.start()
