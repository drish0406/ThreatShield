"""
ThreatShield - Humanized Interactive Master CLI.
Provides an intuitive, pedagogical, single-point interface for assessors, examiners,
researchers, and students to demonstrate and inspect the full multi-vector defense pipeline.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

sys.path.insert(0, os.path.join(PROJECT_ROOT, "ml_engine", "src"))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "endpoint_agent"))

from inference import URLThreatPredictor
from quarantine_manager import QuarantineManager


class ThreatShieldCLI:
    def __init__(self):
        self.predictor = None
        self.quarantine_mgr = QuarantineManager()

    def _ensure_predictor(self):
        if self.predictor is None:
            print("\n[*] Initializing ThreatShield ML Engine (Random Forest + TF-IDF)...")
            self.predictor = URLThreatPredictor()
            self.predictor.load_artifacts()
            print("[+] ML URL Classifier loaded successfully (Ready for live scoring).")

    def print_banner(self):
        print("\n" + "=" * 76)
        print("   🛡️   T H R E A T S H I E L D  ::  M U L T I - V E C T O R   D E F E N S E")
        print("   Integrated Web-Threat Classification & Real-Time Endpoint Quarantine")
        print("   MSc Cybersecurity Research & Engineering Implementation")
        print("=" * 76)

    def print_menu(self):
        print("\nAvailable Demonstration & Inspection Modules:")
        print("  [1]  Automated Multi-Vector Attack Simulation (E2E Test Harness)")
        print("  [2]  Academic Benchmark Suite (Precision, Recall, Latency & LaTeX Export)")
        print("  [3]  Live URL Threat Scanner with Explainable AI (XAI) & MITRE ATT&CK")
        print("  [4]  Quarantine Isolation Vault Inspector (Forensic Sidecar Metadata)")
        print("  [5]  Launch Standalone Host Antivirus Desktop GUI (mArUnGuard Tkinter)")
        print("  [6]  Start Full Platform Background Services (FastAPI + Proxy + Watchdog)")
        print("  [7]  Windows Host-Level Integration Manager (Auto-Start, Explorer Menu, Proxy)")
        print("  [0]  Exit")
        print("-" * 76)

    def run_e2e_simulation(self):
        print("\n[*] Executing End-to-End Multi-Vector Attack Simulator...")
        script_path = os.path.join(PROJECT_ROOT, "tests", "run_e2e_test.py")
        subprocess.run([sys.executable, script_path])

    def run_academic_benchmarks(self):
        print("\n[*] Running Academic Evaluation & Empirical Latency Suite...")
        script_path = os.path.join(PROJECT_ROOT, "scripts", "evaluate_benchmarks.py")
        subprocess.run([sys.executable, script_path])

    def run_interactive_scanner(self):
        self._ensure_predictor()
        print("\n" + "=" * 76)
        print("  LIVE THREAT SCANNER WITH EXPLAINABLE AI (XAI)")
        print("=" * 76)
        print("Test with your own URL or choose a preset sample:")
        print("  (A) http://paypal-security-account.com/login.php  [Phishing Sample]")
        print("  (B) http://c2-malware-payload-distributor.ru/agent_dropper.exe [Malware Dropper]")
        print("  (C) http://www.garage-pirenne.be/index.php?option=com_content [Defacement Sample]")
        print("  (D) https://www.google.com  [Benign Whitelist Sample]")
        print("  (Or type any URL string directly)")
        print("-" * 76)

        user_input = input("Enter URL or preset (A/B/C/D) [Press Enter to return]: ").strip()
        if not user_input:
            return

        presets = {
            "a": "http://paypal-security-account.com/login.php",
            "b": "http://c2-malware-payload-distributor.ru/agent_dropper.exe",
            "c": "http://www.garage-pirenne.be/index.php?option=com_content",
            "d": "https://www.google.com",
        }
        target_url = presets.get(user_input.lower(), user_input)

        print(f"\n[*] Analyzing target: {target_url}")
        t0 = time.perf_counter()
        result = self.predictor.predict(target_url)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        print("\n" + "-" * 76)
        print(f"  TARGET URL:        {result['url']}")
        print(f"  PREDICTED VERDICT: {result['threat_type'].upper()}")
        print(f"  CONFIDENCE SCORE:  {result['confidence'] * 100:.1f}%")
        print(f"  RISK LEVEL:        {result.get('risk_level', 'Medium')}")
        print(f"  INFERENCE LATENCY: {elapsed_ms:.2f} ms")
        if result.get("whitelist_bypassed"):
            print("  AUTHORITY BYPASS:  Verified Trusted Root Domain (Sub-millisecond)")

        print("\n  CLASS PROBABILITY DISTRIBUTION:")
        for cls_name, prob in result["class_probabilities"].items():
            bar_len = int(prob * 30)
            bar = "█" * bar_len + "░" * (30 - bar_len)
            print(f"    {cls_name.capitalize():<12} [{bar}] {prob*100:>5.1f}%")

        explanation = result.get("explanation", {})
        print("\n  HUMANIZED FORENSIC EXPLANATION (XAI):")
        print(f"    \"{explanation.get('human_summary', 'No summary generated.')}\"")

        signals = explanation.get("primary_signals", [])
        if signals:
            print("\n  PRIMARY ANOMALOUS STRUCTURAL SIGNALS:")
            for s in signals:
                print(f"    • {s['factor']} [{s['severity']}]: {s['rationale']} (Measured: {s['measured_value']})")

        mitre = explanation.get("mitre_attack_techniques", [])
        if mitre:
            print("\n  CORRELATED MITRE ATT&CK TECHNIQUES:")
            for m in mitre:
                print(f"    • [{m['id']}] {m['name']} ({m['tactic']}): {m['description']}")

        print("-" * 76)
        input("\nPress Enter to return to menu...")

    def inspect_quarantine_vault(self):
        print("\n" + "=" * 76)
        print("  QUARANTINE ISOLATION VAULT INSPECTOR")
        print("=" * 76)

        records = self.quarantine_mgr.list_quarantine()
        if not records:
            print("Quarantine Vault is currently empty. No quarantined payloads stored.")
            input("\nPress Enter to return to menu...")
            return

        print(f"Total Isolated Files: {len(records)}\n")
        print(f"{'Quarantine ID':<18} | {'Filename':<22} | {'Threat Name':<20} | {'Integrity'}")
        print("-" * 76)
        for r in records:
            ver = "VERIFIED" if r.get("integrity_verified", True) else "FAILED"
            print(f"{r['quarantine_id']:<18} | {r['original_filename'][:20]:<22} | {r.get('threat_name', 'Threat')[:18]:<20} | {ver}")

        print("\nOptions: [ID] Enter full Quarantine ID to view forensic JSON sidecar, or [R] to return.")
        sel = input("Selection: ").strip()
        if sel.lower() != "r" and sel:
            match = next((item for item in records if item["quarantine_id"] == sel), None)
            if match:
                print("\n" + json.dumps(match, indent=2))
            else:
                print(f"[-] Quarantine ID '{sel}' not found.")
            input("\nPress Enter to return to menu...")

    def launch_av_gui(self):
        print("\n[*] Launching standalone mArUnGuard Desktop GUI (Tkinter)...")
        script_path = os.path.join(PROJECT_ROOT, "endpoint_agent", "av_gui.py")
        subprocess.Popen([sys.executable, script_path])
        print("[+] GUI launched in separate window.")
        time.sleep(1)

    def start_full_platform(self):
        print("\n[*] Starting ThreatShield Full Platform Services...")
        script_path = os.path.join(PROJECT_ROOT, "run_system.py")
        subprocess.Popen([sys.executable, script_path])
        print("[+] Services launched in background:")
        print("    - REST API Gateway & Swagger Docs: http://127.0.0.1:8000/docs")
        print("    - SecOps Telemetry Dashboard:      http://127.0.0.1:8000/dashboard/")
        print("    - System-Wide Inspection Proxy:    http://127.0.0.1:8888")
        print("    - Multi-Path Endpoint Daemon:      Monitoring Downloads, Desktop, Documents & Temp")
        time.sleep(1)

    def manage_host_integration(self):
        ps_script = os.path.join(PROJECT_ROOT, "scripts", "windows_host_integration.ps1")
        while True:
            print("\n" + "=" * 76)
            print("  WINDOWS HOST-LEVEL INTEGRATION MANAGER")
            print("=" * 76)
            subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_script, "-Status"])
            print("Actions:")
            print("  [1] Install All Host Integrations (Auto-Start + Explorer Menu + System Proxy)")
            print("  [2] Install Windows Logon Auto-Start Service Only")
            print("  [3] Register Explorer Right-Click Menu ('Scan with ThreatShield')")
            print("  [4] Enable System-Wide Inspection Proxy (127.0.0.1:8888)")
            print("  [5] Disable System-Wide Proxy")
            print("  [6] Uninstall All Host Integrations")
            print("  [0] Return to Main Menu")
            sub = input("Select host action [0-6]: ").strip()

            flag_map = {
                "1": "-InstallAll",
                "2": "-InstallService",
                "3": "-InstallContextMenu",
                "4": "-EnableProxy",
                "5": "-DisableProxy",
                "6": "-UninstallAll",
            }
            if sub == "0" or not sub:
                break
            flag = flag_map.get(sub)
            if flag:
                subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_script, flag])
                input("\nPress Enter to continue...")
            else:
                print("[-] Invalid option.")

    def run(self):
        while True:
            self.print_banner()
            self.print_menu()
            choice = input("Select an option [0-7]: ").strip()

            if choice == "1":
                self.run_e2e_simulation()
            elif choice == "2":
                self.run_academic_benchmarks()
            elif choice == "3":
                self.run_interactive_scanner()
            elif choice == "4":
                self.inspect_quarantine_vault()
            elif choice == "5":
                self.launch_av_gui()
            elif choice == "6":
                self.start_full_platform()
            elif choice == "7":
                self.manage_host_integration()
            elif choice == "0":
                print("\n[+] Exiting ThreatShield. Keep your endpoints secure!\n")
                break
            else:
                print("\n[-] Invalid selection. Please enter a number between 0 and 7.")


def main():
    cli = ThreatShieldCLI()
    cli.run()


if __name__ == "__main__":
    main()
