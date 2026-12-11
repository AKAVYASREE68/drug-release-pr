"""Unit and Flask API integration tests for AI Hybrid IDS/IPS."""

import io
import json
import re
import unittest

import app as flask_app
from ids_ips import TRAFFIC_PRESETS
from ml_engine import SAMPLE_CSV_PATH, load_bundle


class HybridIDSIPSTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = load_bundle()
        cls.client = flask_app.app.test_client()
        home_html = cls.client.get("/").get_data(as_text=True)
        match = re.search(r'<meta name="csrf-token" content="([^"]*)"', home_html)
        cls.csrf_headers = {"X-CSRF-Token": match.group(1) if match else ""}

    def test_trained_models_metrics(self) -> None:
        metrics = self.bundle["metrics"]
        self.assertGreaterEqual(metrics["hybrid"]["accuracy"], 90.0)
        self.assertGreaterEqual(metrics["hybrid"]["f1"], 90.0)
        self.assertIn("Random Forest", metrics["models"])
        self.assertIn("SVM (RBF)", metrics["models"])
        self.assertIn("Neural Net (ANN)", metrics["models"])
        self.assertIn("Autoencoder (Binary)", metrics["models"])

    def test_dashboard_renders(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("AI-Based Hybrid IDS/IPS", html)
        self.assertIn("Live Flow &amp; Encrypted TLS Inspector", html)
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")

    def test_unauthenticated_api_rejected(self) -> None:
        anon = flask_app.app.test_client()
        self.assertEqual(anon.get("/api/dashboard").status_code, 401)
        self.assertEqual(anon.post("/api/ips/block", json={"ip": "203.0.113.10"}).status_code, 401)

    def test_analyze_presets_and_ips_actions(self) -> None:
        expectations = {
            "normal_https": ("Normal", "ALLOW"),
            "ddos_flood": ("DDoS", "AUTO_BLOCK"),
            "brute_force": ("BruteForce", "AUTO_BLOCK"),
            "port_scan": ("PortScan", "RATE_LIMIT"),
            "encrypted_c2": ("EncryptedMalware", "AUTO_BLOCK"),
        }
        for preset_key, (expected_label, action_substr) in expectations.items():
            payload = dict(TRAFFIC_PRESETS[preset_key])
            payload["src_ip"] = f"10.99.0.{list(expectations).index(preset_key) + 10}"
            resp = self.client.post(
                "/api/analyze",
                data=json.dumps(payload),
                content_type="application/json",
                headers=self.csrf_headers,
            )
            self.assertEqual(resp.status_code, 200)
            body = resp.get_json()
            ev = body["event"]
            self.assertEqual(ev["final_label"], expected_label, msg=f"Failed preset {preset_key}")
            self.assertIn(action_substr, ev["ips_action"], msg=f"Action mismatch for {preset_key}")

    def test_manual_block_and_unblock(self) -> None:
        ip = "203.0.113.77"
        res_block = self.client.post(
            "/api/ips/block",
            data=json.dumps({"ip": ip, "reason": "Test block"}),
            content_type="application/json",
            headers=self.csrf_headers,
        )
        self.assertEqual(res_block.status_code, 200)
        blocked_ips = [x["ip"] for x in res_block.get_json()["snapshot"]["blocklist"]]
        self.assertIn(ip, blocked_ips)

        res_unblock = self.client.post(
            "/api/ips/unblock",
            data=json.dumps({"ip": ip}),
            content_type="application/json",
            headers=self.csrf_headers,
        )
        self.assertEqual(res_unblock.status_code, 200)
        self.assertTrue(res_unblock.get_json()["unblocked"])

    def test_simulate_and_csv_upload(self) -> None:
        sim = self.client.post(
            "/api/simulate",
            data=json.dumps({"count": 3}),
            content_type="application/json",
            headers=self.csrf_headers,
        )
        self.assertEqual(sim.status_code, 200)
        self.assertEqual(len(sim.get_json()["events"]), 3)

        csv_bytes = SAMPLE_CSV_PATH.read_bytes()
        upload = self.client.post(
            "/api/upload-csv",
            data={"file": (io.BytesIO(csv_bytes), "sample_traffic.csv")},
            content_type="multipart/form-data",
            headers=self.csrf_headers,
        )
        self.assertEqual(upload.status_code, 200)
        up_json = upload.get_json()
        self.assertEqual(up_json["total_rows"], 60)
        self.assertGreater(up_json["threats_found"], 0)


if __name__ == "__main__":
    unittest.main()
