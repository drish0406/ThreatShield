"""
Windows Explorer Context-Menu ("Scan with ThreatShield") CLI Entrypoint.
Scans a user-selected file or directory, quarantines confirmed malware,
notifies the backend correlation engine, and pops a native host toast alert.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request
from typing import Any, Dict

current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from host_alert import notify_threat_quarantined, send_host_alert
from scanner import FileScanner


BACKEND_HOST_EVENT_URL = "http://127.0.0.1:8000/api/v1/telemetry/host-event"


def _post_telemetry(entry: Dict[str, Any]) -> None:
    """Best-effort telemetry post to local backend correlation engine."""
    try:
        data = json.dumps(entry).encode("utf-8")
        req = urllib.request.Request(
            BACKEND_HOST_EVENT_URL,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "ThreatShield-ContextScan/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2):
            pass
    except Exception:
        pass


def scan_target(
    target_path: str,
    auto_quarantine: bool = True,
    sig_db: Any = None,
    quarantine_mgr: Any = None,
) -> Dict[str, Any]:
    """Scans a file or directory and dispatches alerts/telemetry for any threats."""
    scanner = FileScanner(sig_db=sig_db, quarantine_mgr=quarantine_mgr)
    abs_target = os.path.abspath(target_path)

    if os.path.isfile(abs_target):
        res = scanner.scan_file(abs_target, auto_quarantine=auto_quarantine)
        if res.get("is_threat"):
            threat_info = res.get("threat_info") or {}
            threat_name = threat_info.get("threat_name", "Unknown-Threat")
            qid = res.get("quarantine_id") or "UNQUARANTINED"
            _post_telemetry({
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "file_name": res["file_name"],
                "file_path": res["file_path"],
                "file_size": res.get("file_size", 0),
                "sha256": res["sha256"],
                "is_threat": True,
                "threat_name": threat_name,
                "threat_type": threat_info.get("threat_type", "Malware"),
                "severity": threat_info.get("severity", "High"),
                "action": "QUARANTINED" if res.get("quarantined") else "DETECTED",
                "quarantine_id": res.get("quarantine_id"),
            })
            notify_threat_quarantined(
                threat_name=threat_name,
                filename=res["file_name"],
                quarantine_id=qid,
                severity=threat_info.get("severity", "High"),
            )
        else:
            send_host_alert(
                "ThreatShield Scan Clean",
                f"No known malware found in '{os.path.basename(abs_target)}'.",
            )
        return {"mode": "file", "result": res}

    if os.path.isdir(abs_target):
        summary = scanner.scan_directory(abs_target, auto_quarantine=auto_quarantine)
        for item in summary.get("threats", []):
            threat_info = item.get("threat_info") or {}
            _post_telemetry({
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "file_name": item["file_name"],
                "file_path": item["file_path"],
                "file_size": item.get("file_size", 0),
                "sha256": item["sha256"],
                "is_threat": True,
                "threat_name": threat_info.get("threat_name", "Unknown-Threat"),
                "threat_type": threat_info.get("threat_type", "Malware"),
                "severity": threat_info.get("severity", "High"),
                "action": "QUARANTINED" if item.get("quarantined") else "DETECTED",
                "quarantine_id": item.get("quarantine_id"),
            })

        if summary.get("threats_count", 0) > 0:
            send_host_alert(
                "ThreatShield Directory Scan Alert",
                f"Detected {summary['threats_count']} threat(s) across {summary['total_files_scanned']} files.",
                force=True,
            )
        else:
            send_host_alert(
                "ThreatShield Scan Clean",
                f"Scanned {summary.get('total_files_scanned', 0)} file(s) in '{os.path.basename(abs_target)}'. No threats detected.",
            )
        return {"mode": "directory", "result": summary}

    return {"mode": "error", "result": {"status": "ERROR", "error": f"Path not found: {abs_target}"}}


def main() -> int:
    parser = argparse.ArgumentParser(description="ThreatShield Windows Explorer Context-Menu Scanner")
    parser.add_argument("target", help="File or directory path selected in Windows Explorer")
    parser.add_argument("--no-quarantine", action="store_true", help="Scan without auto-quarantining")
    parser.add_argument("--pause", action="store_true", help="Pause terminal after scan completion")
    args = parser.parse_args()

    print("=" * 68)
    print("  THREATSHIELD HOST SCANNER (Explorer Integration)")
    print("=" * 68)
    print(f"[*] Target Path: {os.path.abspath(args.target)}")

    report = scan_target(args.target, auto_quarantine=not args.no_quarantine)
    mode = report["mode"]
    res = report["result"]

    if mode == "file":
        if res.get("is_threat"):
            tinfo = res.get("threat_info") or {}
            print(f"[!] THREAT DETECTED: {tinfo.get('threat_name')} ({tinfo.get('severity')})")
            print(f"[!] SHA-256:         {res.get('sha256')}")
            print(f"[+] Quarantined:     {res.get('quarantined')} (ID: {res.get('quarantine_id')})")
        elif res.get("status") in ("ERROR", "LOCKED"):
            print(f"[-] Scan Status: {res.get('status')} ({res.get('error')})")
        else:
            print(f"[+] Clean: {res.get('file_name')} (SHA-256: {res.get('sha256')})")
    elif mode == "directory":
        print(f"[*] Files Scanned:   {res.get('total_files_scanned', 0)}")
        print(f"[*] Duration:        {res.get('scan_duration_seconds', 0)}s")
        print(f"[!] Threats Found:   {res.get('threats_count', 0)}")
        for t in res.get("threats", []):
            tinfo = t.get("threat_info") or {}
            print(f"    - {t['file_name']} -> {tinfo.get('threat_name')} (ID: {t.get('quarantine_id')})")
    else:
        print(f"[ERROR] {res.get('error')}")

    print("=" * 68)
    if args.pause:
        input("\nPress Enter to close...")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
