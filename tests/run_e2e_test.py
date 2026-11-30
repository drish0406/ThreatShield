"""
Automated End-to-End Test Harness.
Spawns Uvicorn via subprocess, executes the complete simulation suite, and verifies threat correlation.
"""

import os
import subprocess
import sys
import time

base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
backend_dir = os.path.join(base_dir, "backend")
sys.path.insert(0, backend_dir)
sys.path.insert(0, os.path.join(base_dir, "scripts"))

import simulate_attack


def wait_for_server(timeout_sec: float = 20.0):
    start = time.time()
    while time.time() - start < timeout_sec:
        try:
            h = simulate_attack.http_get("health")
            if h.get("status") == "healthy":
                return h
        except Exception:
            time.sleep(0.5)
    raise TimeoutError("Backend failed to start within timeout window.")


def main():
    proc = None
    try:
        try:
            health = simulate_attack.http_get("health")
            if health.get("status") == "healthy":
                print(f"[✓] Existing backend detected and healthy: {health}")
        except Exception:
            print("[*] Spawning Uvicorn backend subprocess...")
            env = os.environ.copy()
            env["PYTHONPATH"] = backend_dir + os.pathsep + env.get("PYTHONPATH", "")
            proc = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"],
                cwd=backend_dir,
                env=env,
            )
            print("[*] Waiting for backend readiness on http://127.0.0.1:8000 ...")
            health = wait_for_server()
            print(f"[✓] Backend health verified: {health}")

        assert health["status"] == "healthy"

        # Scenario 1: Web Intercept
        simulate_attack.test_scenario_1_web_intercept()

        # Scenario 2: Cross-Layer Dropper & Provenance
        qid = simulate_attack.test_scenario_2_cross_layer_provenance()
        assert qid.startswith("quar_")

        # Scenario 3: Quarantine Restoration
        simulate_attack.test_scenario_3_false_positive_restoration(qid)

        print("\n" + "=" * 65)
        print(" [✓] ALL E2E THREAT PIPELINE TESTS PASSED SUCCESSFULLY!")
        print("=" * 65)

    finally:
        if proc is not None:
            print("[*] Terminating backend subprocess...")
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            print("[✓] Backend terminated cleanly.")


if __name__ == "__main__":
    main()
