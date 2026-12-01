"""
Unit and Integration Tests for ThreatShield Host-Level Integrations:
  1. Multi-path file monitor exclusion filters & live signature hot-reload
  2. Explorer context-menu scanner (clean + malicious quarantine lifecycle)
  3. System-wide HTTP & CONNECT inspection proxy blocking & forwarding
"""

import asyncio
import hashlib
import json
import os
import shutil
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

# Disable Windows desktop popups during automated test runs
os.environ["THREATSHIELD_DISABLE_ALERTS"] = "1"

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(PROJECT_ROOT, "backend")
AGENT_DIR = os.path.join(PROJECT_ROOT, "endpoint_agent")
ML_SRC_DIR = os.path.join(PROJECT_ROOT, "ml_engine", "src")

for p in (PROJECT_ROOT, BACKEND_DIR, AGENT_DIR, ML_SRC_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from endpoint_agent.context_scan import scan_target
from endpoint_agent.file_monitor import EndpointAgentDaemon, MalwareDetectionHandler
from endpoint_agent.quarantine_manager import QuarantineManager
from endpoint_agent.signature_db import SignatureDatabase
from app.services.proxy_service import ThreatInspectionProxy


class _MockPredictor:
    is_loaded = True

    def predict(self, url: str):
        lower = url.lower()
        if "evil-malware" in lower or "phish-test" in lower:
            return {
                "url": url,
                "threat_type": "malware",
                "is_malicious": True,
                "confidence": 0.97,
                "risk_level": "Critical",
                "explanation": {"human_summary": "Mock malicious signature blocked."},
            }
        return {
            "url": url,
            "threat_type": "benign",
            "is_malicious": False,
            "confidence": 0.99,
            "risk_level": "Low",
            "explanation": {"human_summary": "Clean target."},
        }


class _DummyUpstreamHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"CLEAN_UPSTREAM_OK"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


class TestHostLevelIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = os.path.join(os.path.dirname(__file__), "tmp_host_test")
        os.makedirs(self.tmp_dir, exist_ok=True)
        self.vault_dir = os.path.join(self.tmp_dir, "vault")
        self.sig_file = os.path.join(self.tmp_dir, "signatures.json")
        with open(self.sig_file, "w", encoding="utf-8") as f:
            json.dump([], f)

    def tearDown(self):
        def _unlock_and_retry(func, path, exc_info):
            os.chmod(path, 0o600)
            func(path)

        if os.path.exists(self.tmp_dir):
            shutil.rmtree(self.tmp_dir, onerror=_unlock_and_retry)

    def test_multipath_exclusions_and_hot_reload(self):
        sig_db = SignatureDatabase(local_path=self.sig_file)
        mgr = QuarantineManager(vault_dir=self.vault_dir)
        log_path = os.path.join(self.tmp_dir, "host_events.jsonl")
        handler = MalwareDetectionHandler(
            sig_db=sig_db,
            quarantine_mgr=mgr,
            host_log_path=log_path,
            backend_notify_url=None,
        )

        # Transient and internal paths must be ignored
        self.assertTrue(handler._should_ignore_path(os.path.join(self.vault_dir, "sample.exe")))
        self.assertTrue(handler._should_ignore_path(os.path.join(self.tmp_dir, "download.crdownload")))
        self.assertTrue(handler._should_ignore_path(os.path.join(self.tmp_dir, "payload.quarantined")))
        self.assertFalse(handler._should_ignore_path(os.path.join(self.tmp_dir, "real_payload.exe")))

        # Verify duplicate event debouncing
        sample_file = os.path.join(self.tmp_dir, "real_payload.exe")
        self.assertFalse(handler._is_duplicate_event(sample_file, cooldown_seconds=5.0))
        self.assertTrue(handler._is_duplicate_event(sample_file, cooldown_seconds=5.0))

        # Verify live hot-reload when signature DB changes on disk
        watch_a = os.path.join(self.tmp_dir, "watch_a")
        watch_b = os.path.join(self.tmp_dir, "watch_b")
        daemon = EndpointAgentDaemon(
            watch_directories=[(watch_a, True), (watch_b, False)],
            signature_sync_url=None,
            sync_interval_seconds=0,
        )
        daemon.sig_db = sig_db
        daemon._last_sig_mtime = os.path.getmtime(self.sig_file) - 5.0

        test_sha = hashlib.sha256(b"HOT_RELOAD_SAMPLE").hexdigest()
        with open(self.sig_file, "w", encoding="utf-8") as f:
            json.dump([{"sha256": test_sha, "threat_name": "HotSync.Test", "severity": "High"}], f)

        self.assertTrue(daemon.sync_signatures_once())
        self.assertTrue(daemon.sig_db.is_known_malware(test_sha))

    def test_context_scan_clean_and_threat(self):
        clean_file = os.path.join(self.tmp_dir, "notes.txt")
        with open(clean_file, "wb") as f:
            f.write(b"Benign host document content.")

        clean_report = scan_target(clean_file, auto_quarantine=False)
        self.assertEqual(clean_report["mode"], "file")
        self.assertFalse(clean_report["result"]["is_threat"])

        # Test threat detection + quarantine using an isolated signature DB (avoids OS AV race on EICAR)
        custom_bytes = b"THREATSHIELD_SYNTHETIC_HOST_CONTEXT_SCAN_SAMPLE"
        custom_sha = hashlib.sha256(custom_bytes).hexdigest()
        sig_db = SignatureDatabase(local_path=self.sig_file)
        sig_db.add_signature(custom_sha, "ThreatShield.ContextTest.Dropper", "Trojan", "Critical")
        mgr = QuarantineManager(vault_dir=self.vault_dir)

        threat_file = os.path.join(self.tmp_dir, "context_dropper.exe")
        with open(threat_file, "wb") as f:
            f.write(custom_bytes)

        report = scan_target(threat_file, auto_quarantine=True, sig_db=sig_db, quarantine_mgr=mgr)
        self.assertEqual(report["mode"], "file")
        self.assertTrue(report["result"]["is_threat"])
        self.assertTrue(report["result"]["quarantined"])
        self.assertFalse(os.path.exists(threat_file))
        self.assertTrue(os.path.exists(os.path.join(self.vault_dir, f"{report['result']['quarantine_id']}.meta.json")))

    def test_inspection_proxy_blocking_and_forwarding(self):
        async def run_proxy_checks():
            proxy = ThreatInspectionProxy(predictor=_MockPredictor(), host="127.0.0.1", port=0)
            await proxy.start()
            self.assertTrue(proxy.running)
            proxy_port = proxy.port

            # 1. Malicious plain HTTP request must return 403 Forbidden
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
            writer.write(
                b"GET http://evil-malware.example.com/drop.exe HTTP/1.1\r\n"
                b"Host: evil-malware.example.com\r\n\r\n"
            )
            await writer.drain()
            resp = await asyncio.wait_for(reader.read(4096), timeout=5.0)
            writer.close()
            self.assertIn(b"403 Forbidden", resp)
            self.assertIn(b"X-ThreatShield-Blocked: true", resp)

            # 2. Malicious HTTPS CONNECT tunnel must return 403 Forbidden
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
            writer.write(
                b"CONNECT phish-test.example.org:443 HTTP/1.1\r\n"
                b"Host: phish-test.example.org:443\r\n\r\n"
            )
            await writer.drain()
            resp_connect = await asyncio.wait_for(reader.read(4096), timeout=5.0)
            writer.close()
            self.assertIn(b"403 Forbidden", resp_connect)
            self.assertIn(b"X-ThreatShield-Verdict: malware", resp_connect)

            # 3. Clean HTTP forwarding through a local dummy upstream server
            upstream = HTTPServer(("127.0.0.1", 0), _DummyUpstreamHandler)
            upstream_port = upstream.server_address[1]
            t = threading.Thread(target=upstream.serve_forever, daemon=True)
            t.start()
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                req = (
                    f"GET http://127.0.0.1:{upstream_port}/hello HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{upstream_port}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(req)
                await writer.drain()
                forwarded = await asyncio.wait_for(reader.read(-1), timeout=5.0)
                writer.close()
                self.assertIn(b"200 OK", forwarded)
                self.assertIn(b"CLEAN_UPSTREAM_OK", forwarded)
            finally:
                upstream.shutdown()
                upstream.server_close()

            snap = proxy.status_snapshot()
            self.assertEqual(snap["threats_blocked"], 2)
            await proxy.stop()

        asyncio.run(run_proxy_checks())


if __name__ == "__main__":
    unittest.main()
