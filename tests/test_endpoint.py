"""
Unit and Integration Tests for Host Endpoint Defense System.
"""

import os
import sys
import unittest
import shutil

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from endpoint_agent.hasher import FileHasher
from endpoint_agent.signature_db import SignatureDatabase
from endpoint_agent.quarantine_manager import QuarantineManager


class TestEndpointDefense(unittest.TestCase):
    def setUp(self):
        self.test_dir = os.path.join(os.path.dirname(__file__), "tmp_test_env")
        os.makedirs(self.test_dir, exist_ok=True)
        self.vault_dir = os.path.join(self.test_dir, "vault")
        self.mgr = QuarantineManager(vault_dir=self.vault_dir)
        self.sig_db = SignatureDatabase()

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_hash_calculation_and_quarantine_cycle(self):
        test_file = os.path.join(self.test_dir, "malicious_payload.exe")
        payload_bytes = b"THESIS_MOCK_MALWARE_PAYLOAD_BINARY_TEST"
        with open(test_file, "wb") as f:
            f.write(payload_bytes)

        # 1. Compute SHA-256
        sha256 = FileHasher.compute_sha256(test_file)
        self.assertIsNotNone(sha256)
        self.assertEqual(len(sha256), 64)

        # 2. Add signature dynamically
        self.sig_db.add_signature(
            sha256=sha256,
            threat_name="Trojan.MockThesis.Payload",
            threat_type="Trojan",
            severity="Critical",
        )
        self.assertTrue(self.sig_db.is_known_malware(sha256))
        threat = self.sig_db.lookup(sha256)
        self.assertEqual(threat["threat_name"], "Trojan.MockThesis.Payload")

        # 3. Quarantine file
        record = self.mgr.quarantine_file(
            file_path=test_file,
            sha256_hash=sha256,
            threat_info=threat,
            origin_url="http://malicious-dropper.ru/payload.exe",
        )
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "ISOLATED")
        self.assertFalse(os.path.exists(test_file))
        self.assertTrue(os.path.exists(record["quarantined_path"]))

        # 4. List quarantine
        items = self.mgr.list_quarantine()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["sha256"], sha256)

        # 5. Restore file
        restore_res = self.mgr.restore_file(record["quarantine_id"])
        self.assertTrue(restore_res["success"])
        self.assertTrue(os.path.exists(test_file))
        self.assertEqual(len(self.mgr.list_quarantine()), 0)

        # 6. Re-quarantine and delete
        record2 = self.mgr.quarantine_file(test_file, sha256, threat)
        delete_res = self.mgr.delete_permanently(record2["quarantine_id"])
        self.assertTrue(delete_res["success"])
        self.assertFalse(os.path.exists(record2["quarantined_path"]))


if __name__ == "__main__":
    unittest.main()
