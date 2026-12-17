import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

from quantumshield.discovery import CryptoScanner
from quantumshield.recommender import MigrationRecommender
from quantumshield.refactor import CodeRefactorer
from quantumshield.web import QuantumWebHandler


class TestWebAPIAndRefactor(unittest.TestCase):
    def test_scan_content_python_rsa_and_ecdsa(self):
        code = (
            "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
            "k1 = rsa." + "generate_private_key(public_exponent=65537, key_size=2048)\n"
            "k2 = ec." + "generate_private_key(ec." + "SECP256R1())\n"
        )
        findings = CryptoScanner.scan_content(code, filename="vault.py")
        self.assertEqual(len(findings), 2)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("QS-PY-HAZMAT-RSA", rule_ids)
        self.assertIn("QS-PY-ECDSA", rule_ids)

    def test_refactor_with_details_and_instructions(self):
        code = 'privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n'
        result = CodeRefactorer.refactor_with_details(code, filename="auth.go", mode="pqc")
        self.assertEqual(result["changes_count"], 1)
        self.assertIn("mldsa65.GenerateKey", result["fixed_code"])
        self.assertEqual(len(result["applied_fixes"]), 1)

        findings = CryptoScanner.scan_content(code, filename="auth.go")
        guide = MigrationRecommender.get_migration_instructions("auth.go", findings, mode="pqc")
        self.assertEqual(guide["language"], "Go")
        self.assertGreaterEqual(len(guide["steps"]), 3)

    def test_live_http_api_scan_and_health(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), QuantumWebHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/health")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            health = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(health["status"], "ok")
            conn.close()

            payload = json.dumps({
                "filename": "Payment.java",
                "content": 'KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");',
                "exposure": "public",
                "retention": "10+",
                "compliance": "cnsa",
                "mode": "hybrid"
            })
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/api/scan", body=payload, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(len(data["findings"]), 1)
            self.assertGreaterEqual(data["risk"]["overall_score"], 75)
            self.assertIn("ML-KEM", data["refactor"]["fixed_code"])
            self.assertEqual(data["instructions"]["language"], "Java")
            self.assertEqual(data["cbom"]["bomFormat"], "CycloneDX")
            conn.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
