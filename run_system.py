"""
Unified Launcher for the Integrated Defense Platform.
Starts the FastAPI Backend Service and the Host Endpoint Monitoring Agent simultaneously.
"""

import os
import subprocess
import sys
import time
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PYTHON_EXE = sys.executable


def main():
    print("=" * 65)
    print(" >>> STARTING MULTI-VECTOR ENDPOINT DEFENSE SYSTEM <<<")
    print("=" * 65)
    print(f"[*] Python Runtime: {PYTHON_EXE}")
    print(f"[*] Project Root:   {BASE_DIR}")

    # 1. Start Backend FastAPI Server
    backend_script = os.path.join(BASE_DIR, "backend", "app", "main.py")
    print("\n[1/2] Launching Defense API Server (Port 8000)...")
    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.join(BASE_DIR, "backend") + os.pathsep + env.get("PYTHONPATH", "")

    backend_proc = subprocess.Popen(
        [PYTHON_EXE, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=os.path.join(BASE_DIR, "backend"),
        env=env,
    )

    # Wait for backend initialization
    time.sleep(2.5)

    # 2. Start Host File System Agent (mArUnGuard)
    agent_script = os.path.join(BASE_DIR, "endpoint_agent", "file_monitor.py")
    print("\n[2/2] Launching Host File Quarantine Agent (mArUnGuard)...")
    agent_proc = subprocess.Popen(
        [PYTHON_EXE, agent_script],
        cwd=os.path.join(BASE_DIR, "endpoint_agent"),
    )

    dash_url = "http://127.0.0.1:8000/dashboard/"
    print("\n" + "=" * 65)
    print(" [✓] SYSTEM ACTIVE AND DEFENSE PIPELINE OPERATIONAL")
    print(f" [✓] SecOps Dashboard UI: {dash_url}")
    print(" [✓] API Swagger Docs:   http://127.0.0.1:8000/docs")
    print(" [✓] Chrome Extension:   Load unpacked 'extension_malguard'")
    print("=" * 65)
    print("\nPress Ctrl+C to terminate all services...\n")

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
