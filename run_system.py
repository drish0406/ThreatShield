"""
Unified Launcher for the Integrated Defense Platform.
Starts the FastAPI Backend Service and the Host Endpoint Monitoring Agent simultaneously.
"""

import argparse
import os
import subprocess
import sys
import time
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PYTHON_EXE = sys.executable


def main():
    parser = argparse.ArgumentParser(description="ThreatShield Unified Host & Web Defense Launcher")
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run silently without opening a browser window (used for Windows service/auto-start)",
    )
    args = parser.parse_args()

    print("=" * 65)
    print(" >>> STARTING MULTI-VECTOR ENDPOINT DEFENSE SYSTEM <<<")
    print("=" * 65)
    print(f"[*] Python Runtime: {PYTHON_EXE}")
    print(f"[*] Project Root:   {BASE_DIR}")

    # 1. Start Backend FastAPI Server (includes System-Wide Inspection Proxy on Port 8888)
    print("\n[1/2] Launching Defense API Server (Port 8000) & Host Proxy (Port 8888)...")
    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.join(BASE_DIR, "backend") + os.pathsep + env.get("PYTHONPATH", "")

    backend_proc = subprocess.Popen(
        [PYTHON_EXE, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=os.path.join(BASE_DIR, "backend"),
        env=env,
    )

    # Wait for backend initialization
    time.sleep(2.5)

    # 2. Start Multi-Path Host File System Agent (mArUnGuard)
    agent_script = os.path.join(BASE_DIR, "endpoint_agent", "file_monitor.py")
    print("\n[2/2] Launching Multi-Path Host File Quarantine Agent (mArUnGuard)...")
    agent_proc = subprocess.Popen(
        [PYTHON_EXE, agent_script],
        cwd=os.path.join(BASE_DIR, "endpoint_agent"),
    )

    dash_url = "http://127.0.0.1:8000/dashboard/"
    print("\n" + "=" * 65)
    print(" [✓] SYSTEM ACTIVE AND DEFENSE PIPELINE OPERATIONAL")
    print(f" [✓] SecOps Dashboard UI:   {dash_url}")
    print(" [✓] API Swagger Docs:     http://127.0.0.1:8000/docs")
    print(" [✓] System-Wide Proxy:    http://127.0.0.1:8888")
    print(" [✓] Chrome Extension:     Load unpacked 'extension_malguard'")
    print("=" * 65)
    print("\nPress Ctrl+C to terminate all services...\n")

    if not args.headless:
        try:
            webbrowser.open(dash_url)
        except Exception:
            pass

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Terminating defense processes...")
        backend_proc.terminate()
        agent_proc.terminate()
        backend_proc.wait()
        agent_proc.wait()
        print("[✓] All defense processes terminated cleanly.")


if __name__ == "__main__":
    main()
