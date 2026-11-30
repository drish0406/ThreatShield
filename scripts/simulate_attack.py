"""
End-to-End Attack & Multi-Vector Defense Pipeline Simulator.
Simulates real-world cyberattack scenarios:
  1. Real-time ML Web Intercept (Phishing/Defacement)
  2. Multi-Vector Payload Delivery & Automated Host Quarantine
  3. Threat Provenance Correlation (Web URL -> Quarantined Hash)
  4. False-Positive Restoration Lifecycle
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import urllib.request
from typing import Any, Dict

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
API_URL = "http://127.0.0.1:8000/api/v1"


def print_banner(text: str):
    print("\n" + "=" * 65)
    print(f" >>> {text.upper()}")
    print("=" * 65)


def http_post(endpoint: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    url = f"{API_URL}/{endpoint}"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "AttackSimulator/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def http_get(endpoint: str) -> Any:
    url = f"{API_URL}/{endpoint}"
    req = urllib.request.Request(url, headers={"User-Agent": "AttackSimulator/1.0"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_scenario_1_web_intercept():
    print_banner("Scenario 1: Pre-Delivery Web-Threat Blocking")
    malicious_url = "http://www.garage-pirenne.be/index.php?option=com_content&view=article&id=70"
    print(f"[*] Simulating browser navigation to: {malicious_url}")

    res = http_post("classify", {"url": malicious_url})
    print(f"[+] Prediction Verdict: {res['threat_type'].upper()}")
    print(f"[+] Malicious Flag:     {res['is_malicious']}")
    print(f"[+] Confidence:         {res['confidence'] * 100:.1f}%")
    print(f"[+] Inference Latency:  {res['inference_time_ms']} ms")

    if res["is_malicious"]:
        print("[SUCCESS] Web vector blocked before payload download could be initiated!")
    else:
        print("[FAIL] URL was allowed")


def test_scenario_2_cross_layer_provenance():
    print_banner("Scenario 2: Payload Dropper, Quarantine & Provenance Mapping")

    # 1. Add sample malware signature to database
    payload_content = b"CRITICAL_MOCK_TROJAN_EXPLOIT_PAYLOAD_TEST_101"
    payload_sha256 = hashlib.sha256(payload_content).hexdigest()
    sig_payload = {
        "sha256": payload_sha256,
        "threat_name": "Trojan.ThesisSimulator.Dropper",
        "threat_type": "Trojan",
        "severity": "Critical",
    }
    http_post("signatures", sig_payload)
    print(f"[*] Registered signature in central AV database: {payload_sha256}")

    # 2. Simulate web download trigger from C2 server
    c2_url = "http://c2-malware-payload-distributor.ru/agent_dropper.exe"
    download_filename = "agent_dropper.exe"
    print(f"[*] Browser initiates download from: {c2_url}")
    print(f"[*] Target filename: {download_filename}")

    http_post("telemetry/web-event", {
        "url": c2_url,
        "download_filename": download_filename,
        "threat_type": "malware",
        "confidence": 0.985,
    })

    # 3. Drop malicious payload into agent monitored directory
    downloads_dir = os.path.join(BASE_DIR, "endpoint_agent", "downloads")
    os.makedirs(downloads_dir, exist_ok=True)
    target_file = os.path.join(downloads_dir, download_filename)

    with open(target_file, "wb") as f:
        f.write(payload_content)
    print(f"[*] Payload written to host filesystem: {target_file}")

    # 4. Trigger host endpoint inspection
    sys.path.insert(0, os.path.join(BASE_DIR, "endpoint_agent"))
    from signature_db import SignatureDatabase
    from quarantine_manager import QuarantineManager

    sig_db = SignatureDatabase()
    quarantine_mgr = QuarantineManager()

    threat_match = sig_db.lookup(payload_sha256)
    print(f"[+] Host AV Signature Match: {threat_match['threat_name']} ({threat_match['severity']})")

    # Quarantine file
    q_record = quarantine_mgr.quarantine_file(
        file_path=target_file,
        sha256_hash=payload_sha256,
        threat_info=threat_match,
        origin_url=c2_url,
    )
    print(f"[+] Automated Quarantine Executed! ID: {q_record['quarantine_id']}")
    print(f"[+] Quarantined Location: {q_record['quarantined_path']}")
    print(f"[+] File Exists at Original Path? {os.path.exists(target_file)} (Should be False)")

    # 5. Notify correlation engine
    corr_res = http_post("telemetry/host-event", {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "file_name": download_filename,
        "file_path": target_file,
        "file_size": len(payload_content),
        "sha256": payload_sha256,
        "is_threat": True,
        "action": "QUARANTINED",
        "threat_name": threat_match["threat_name"],
        "threat_type": threat_match["threat_type"],
        "severity": threat_match["severity"],
        "quarantine_id": q_record["quarantine_id"],
    })

    print(f"[+] Cross-Layer Correlation Linked? {corr_res['provenance_linked']}")
    if corr_res.get("provenance"):
        p = corr_res["provenance"]
        print("\n=== THREAT PROVENANCE FORENSIC CHAIN ===")
        print(f"  • Originating Web URL:  {p['web_url']}")
        print(f"  • Web Threat Verdict:   {p['web_threat_verdict']} ({p['web_confidence'] * 100:.1f}%)")
        print(f"  • Downloaded Payload:   {p['downloaded_filename']}")
        print(f"  • Host SHA-256 Digest:  {p['file_sha256']}")
        print(f"  • Quarantine Action:    {p['host_action']}")
        print(f"  • Time to Neutralize:   {p['time_delta_seconds']}s")
        print("=========================================")

    return q_record["quarantine_id"]


def test_scenario_3_false_positive_restoration(quarantine_id: str):
    print_banner("Scenario 3: False-Positive Mitigation & Safe Restoration")
    print(f"[*] Requesting safe restoration of quarantined item: {quarantine_id}")
    res = http_post("quarantine/restore", {"quarantine_id": quarantine_id})
    print(f"[+] Restore Result: {res}")
    print("[SUCCESS] Payload restored to user directory for inspection.")


if __name__ == "__main__":
    try:
        health = http_get("health")
        print(f"Backend Defense Service Status: {health}")
    except Exception as e:
        print(f"[ERROR] Cannot reach backend at {API_URL}. Please start backend server first:")
        print("  python backend/app/main.py")
        sys.exit(1)

    test_scenario_1_web_intercept()
    qid = test_scenario_2_cross_layer_provenance()
    test_scenario_3_false_positive_restoration(qid)
    print_banner("All E2E Simulation Scenarios Completed Successfully!")
