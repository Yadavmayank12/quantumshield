import unittest
import os
import tempfile
from quantumshield.discovery import CryptoScanner

class TestCryptoScanner(unittest.TestCase):
    def test_java_rsa_detection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sample_java = os.path.join(tmpdir, "Test.java")
            with open(sample_java, "w", encoding="utf-8") as f:
                f.write('KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");')
            
            scanner = CryptoScanner(tmpdir)
            findings = scanner.scan()
            
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, "CRITICAL")
            self.assertIn("RSA", findings[0].algorithm)

    def test_go_ecdsa_detection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sample_go = os.path.join(tmpdir, "main.go")
            with open(sample_go, "w", encoding="utf-8") as f:
                f.write('privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)')
            
            scanner = CryptoScanner(tmpdir)
            findings = scanner.scan()
            
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, "CRITICAL")
            self.assertEqual(findings[0].category, "Digital Signature")

if __name__ == "__main__":
    unittest.main()
