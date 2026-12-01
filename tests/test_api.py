"""
Integration Tests for FastAPI Backend Service.
Tests endpoints using FastAPI TestClient without needing network port binding.
"""

import os
import sys
import unittest

from fastapi.testclient import TestClient

# Add backend to path
backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from app.main import app


class TestDefenseAPI(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_root_and_health(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "online")

        health = self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "healthy")

    def test_url_classification_benign(self):
        resp = self.client.post("/api/v1/classify", json={"url": "https://www.google.com"})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["threat_type"], "benign")
        self.assertFalse(data["is_malicious"])
        self.assertIn("inference_time_ms", data)

    def test_url_classification_malicious(self):
        resp = self.client.post(
            "/api/v1/classify",
            json={"url": "http://www.garage-pirenne.be/index.php?option=com_content&view=article&id=70"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["threat_type"], "defacement")
        self.assertTrue(data["is_malicious"])

    def test_signatures_endpoints(self):
        get_res = self.client.get("/api/v1/signatures")
        self.assertEqual(get_res.status_code, 200)
        sigs = get_res.json()
        self.assertIsInstance(sigs, list)
        self.assertGreater(len(sigs), 0)

    def test_analytics_endpoint(self):
        res = self.client.get("/api/v1/analytics/model")
        self.assertEqual(res.status_code, 200)
        metrics = res.json()
        self.assertIn("accuracy", metrics)
        self.assertIn("classification_report", metrics)
        self.assertGreater(metrics["accuracy"], 0.8)

    def test_proxy_status_endpoint(self):
        res = self.client.get("/api/v1/proxy/status")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("listen_address", data)
        self.assertIn("requests_inspected", data)
        self.assertIn("threats_blocked", data)


if __name__ == "__main__":
    unittest.main()
