"""
Real-time Multi-Path Endpoint File System Monitor & Automated Quarantine Daemon.
Utilizes Watchdog OS events to intercept file writes across high-risk user directories,
computes chunked SHA-256 digests, hot-syncs malware signatures from the central server,
isolates threats atomically, and dispatches native desktop alerts.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
import threading
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from watchdog.events import FileCreatedEvent, FileMovedEvent, FileSystemEventHandler
from watchdog.observers import Observer

current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from hasher import FileHasher
from host_alert import notify_threat_quarantined
from quarantine_manager import QuarantineManager
from signature_db import SignatureDatabase

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [HostAgent] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("HostAgent")


def get_default_watch_directories() -> List[Tuple[str, bool]]:
    """
    Returns default host directories to monitor as (path, recursive) tuples.
    Can be overridden via THREATSHIELD_WATCH_DIRS (os.pathsep-delimited).
    """
    env_dirs = os.environ.get("THREATSHIELD_WATCH_DIRS", "").strip()
    if env_dirs:
        return [(os.path.abspath(p), True) for p in env_dirs.split(os.pathsep) if p.strip()]

    candidates: List[Tuple[str, bool]] = []
    home = os.path.expanduser("~")
    for folder, rec in [("Downloads", True), ("Desktop", True), ("Documents", False)]:
        full_path = os.path.join(home, folder)
        if os.path.exists(full_path):
            candidates.append((os.path.abspath(full_path), rec))

    temp_dir = os.path.abspath(tempfile.gettempdir())
    if os.path.exists(temp_dir):
        candidates.append((temp_dir, False))

    # Fallback local test downloads directory if none of the standard folders exist
    if not candidates:
        candidates.append((os.path.join(current_dir, "downloads"), True))

    return candidates


class MalwareDetectionHandler(FileSystemEventHandler):
    """
    Event listener intercepting file writes and downloads across host directories.
    """

    IGNORED_EXTENSIONS = (
        ".crdownload",
        ".part",
        ".tmp",
        ".quarantined",
        ".meta.json",
        ".jsonl",
        ".log",
    )

    def __init__(
        self,
        sig_db: SignatureDatabase,
        quarantine_mgr: QuarantineManager,
        host_log_path: str,
        backend_notify_url: Optional[str] = "http://127.0.0.1:8000/api/v1/telemetry/host-event",
        excluded_dirs: Optional[List[str]] = None,
    ):
        super().__init__()
        self.sig_db = sig_db
        self.quarantine_mgr = quarantine_mgr
        self.host_log_path = host_log_path
        self.backend_notify_url = backend_notify_url
        self._recently_processed: Dict[str, float] = {}
        self._lock = threading.Lock()

        project_root = os.path.abspath(os.path.join(current_dir, ".."))
        default_excluded = [
            self.quarantine_mgr.vault_dir,
            os.path.join(project_root, "backend", "data"),
            os.path.join(project_root, ".git"),
        ]
        self.excluded_dirs = [
            os.path.normcase(os.path.abspath(p)) for p in (excluded_dirs or default_excluded)
        ]

    def _should_ignore_path(self, file_path: str) -> bool:
        """Filters out internal vault/log paths and transient download/temp files."""
        abs_norm = os.path.normcase(os.path.abspath(file_path))
        for excl in self.excluded_dirs:
            if abs_norm == excl or abs_norm.startswith(excl + os.sep):
                return True

        lower_name = os.path.basename(file_path).lower()
        if lower_name.endswith(self.IGNORED_EXTENSIONS) or lower_name.startswith("~$"):
            return True
        return False

    def _is_duplicate_event(self, file_path: str, cooldown_seconds: float = 2.0) -> bool:
        """Debounces duplicate filesystem creation/rename bursts for the same path."""
        now = time.time()
        norm_path = os.path.normcase(os.path.abspath(file_path))
        with self._lock:
            # Prune stale entries periodically
            if len(self._recently_processed) > 512:
                self._recently_processed = {
                    k: ts for k, ts in self._recently_processed.items() if now - ts < 30.0
                }
            last_ts = self._recently_processed.get(norm_path)
            if last_ts is not None and (now - last_ts) < cooldown_seconds:
                return True
            self._recently_processed[norm_path] = now
        return False

    def _process_file(self, file_path: str) -> None:
        """Inspects, hashes, and handles threats on a target file."""
        if self._should_ignore_path(file_path):
            return
        if not os.path.exists(file_path) or os.path.isdir(file_path):
            return
        if self._is_duplicate_event(file_path):
            return

        filename = os.path.basename(file_path)
        logger.info("New file detected for inspection: %s", file_path)

        # 1. Compute SHA-256
        sha256 = FileHasher.compute_sha256(file_path)
        if not sha256:
            logger.warning("Could not calculate hash (file locked or inaccessible): %s", filename)
            return

        logger.info("File SHA-256: %s (%s)", sha256, filename)

        # 2. Signature match lookup (thread-safe snapshot lookup)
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
            threat_name = threat_info.get("threat_name", "Unknown-Threat")
            severity = threat_info.get("severity", "High")
            logger.critical(
                "MALWARE SIGNATURE MATCH DETECTED! Threat: %s | Severity: %s",
                threat_name,
                severity,
            )
            # 3. Quarantine immediately
            quarantine_record = self.quarantine_mgr.quarantine_file(
                file_path=file_path,
                sha256_hash=sha256,
                threat_info=threat_info,
            )
            qid = quarantine_record.get("quarantine_id") if quarantine_record else "N/A"

            event_entry.update({
                "is_threat": True,
                "threat_name": threat_name,
                "threat_type": threat_info.get("threat_type"),
                "severity": severity,
                "action": "QUARANTINED",
                "quarantine_id": qid if quarantine_record else None,
            })

            notify_threat_quarantined(
                threat_name=threat_name,
                filename=filename,
                quarantine_id=qid,
                severity=severity,
            )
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
            with urllib.request.urlopen(req, timeout=2):
                pass
        except Exception:
            pass

    def on_created(self, event: FileCreatedEvent) -> None:
        if not event.is_directory:
            time.sleep(0.3)
            self._process_file(event.src_path)

    def on_moved(self, event: FileMovedEvent) -> None:
        # Browser finishes downloading by renaming .crdownload -> final filename
        if not event.is_directory:
            time.sleep(0.3)
            self._process_file(event.dest_path)


class EndpointAgentDaemon:
    """
    Main manager for running the multi-directory background file monitoring daemon
    with automatic live signature synchronization.
    """

    def __init__(
        self,
        watch_directory: Optional[str] = None,
        watch_directories: Optional[List[Tuple[str, bool]]] = None,
        signature_sync_url: Optional[str] = "http://127.0.0.1:8000/api/v1/signatures",
        sync_interval_seconds: float = 10.0,
    ):
        base_dir = os.path.dirname(os.path.abspath(__file__))

        if watch_directories is not None:
            self.watch_targets = [(os.path.abspath(p), rec) for p, rec in watch_directories]
        elif watch_directory is not None:
            self.watch_targets = [(os.path.abspath(watch_directory), False)]
        else:
            self.watch_targets = get_default_watch_directories()

        self.watch_directory = self.watch_targets[0][0]
        for path, _ in self.watch_targets:
            os.makedirs(path, exist_ok=True)

        self.sig_db = SignatureDatabase()
        self.quarantine_mgr = QuarantineManager()
        self.host_log_path = os.path.abspath(
            os.path.join(base_dir, "..", "backend", "data", "logs", "host_events.jsonl")
        )
        self.signature_sync_url = signature_sync_url
        self.sync_interval_seconds = sync_interval_seconds
        self._last_sig_mtime: float = (
            os.path.getmtime(self.sig_db.local_path) if os.path.exists(self.sig_db.local_path) else 0.0
        )
        self._stop_event = threading.Event()
        self._sync_thread: Optional[threading.Thread] = None

        notify_url = None
        if signature_sync_url:
            parsed = urlparse(signature_sync_url)
            notify_url = f"{parsed.scheme}://{parsed.netloc}/api/v1/telemetry/host-event"

        self.event_handler = MalwareDetectionHandler(
            sig_db=self.sig_db,
            quarantine_mgr=self.quarantine_mgr,
            host_log_path=self.host_log_path,
            backend_notify_url=notify_url or "http://127.0.0.1:8000/api/v1/telemetry/host-event",
        )
        self.observer = Observer()

    def sync_signatures_once(self) -> bool:
        """
        Checks local signature file mtime and remote backend for newly deployed rules.
        Returns True if active in-memory signatures were refreshed.
        """
        refreshed = False
        if os.path.exists(self.sig_db.local_path):
            mtime = os.path.getmtime(self.sig_db.local_path)
            if mtime > self._last_sig_mtime:
                self.sig_db.load()
                self._last_sig_mtime = mtime
                refreshed = True
                logger.info("Hot-reloaded local signature DB (%d signatures).", len(self.sig_db._hash_set))

        if self.signature_sync_url:
            prev_count = len(self.sig_db._hash_set)
            if self.sig_db.sync_with_remote_server(self.signature_sync_url):
                if os.path.exists(self.sig_db.local_path):
                    self._last_sig_mtime = os.path.getmtime(self.sig_db.local_path)
                if len(self.sig_db._hash_set) != prev_count:
                    refreshed = True
                    logger.info("Synchronized remote signatures (%d active).", len(self.sig_db._hash_set))

        return refreshed

    def _signature_sync_loop(self) -> None:
        """Background loop keeping host agent signatures aligned with the backend API."""
        while not self._stop_event.wait(self.sync_interval_seconds):
            try:
                self.sync_signatures_once()
            except Exception as exc:
                logger.debug("Signature hot-sync cycle skipped: %s", exc)

    def start(self, blocking: bool = True) -> None:
        """Starts the multi-path file monitoring daemon and signature sync thread."""
        logger.info("Initializing Endpoint File Quarantine Agent (mArUnGuard)...")
        for path, rec in self.watch_targets:
            logger.info("Monitoring Directory: %s (recursive=%s)", path, rec)
            self.observer.schedule(self.event_handler, path, recursive=rec)

        logger.info("Active Signatures Loaded: %d", len(self.sig_db._hash_set))
        logger.info("Quarantine Vault: %s", self.quarantine_mgr.vault_dir)

        self._stop_event.clear()
        self.observer.start()

        if self.sync_interval_seconds > 0:
            self._sync_thread = threading.Thread(target=self._signature_sync_loop, daemon=True)
            self._sync_thread.start()

        logger.info("Active real-time host file defense running. Press Ctrl+C to stop.")

        if blocking:
            try:
                while not self._stop_event.is_set():
                    time.sleep(1)
            except KeyboardInterrupt:
                self.stop()

    def stop(self) -> None:
        """Stops the observer and signature sync thread safely."""
        logger.info("Stopping endpoint file monitor...")
        self._stop_event.set()
        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join(timeout=5)
        if self._sync_thread and self._sync_thread.is_alive():
            self._sync_thread.join(timeout=2)
        logger.info("Endpoint monitor terminated cleanly.")


if __name__ == "__main__":
    agent = EndpointAgentDaemon()
    agent.start()
