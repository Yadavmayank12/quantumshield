import unittest
from quantumshield.discovery import Finding
from quantumshield.risk import RiskCalculator
from quantumshield.refactor import CodeRefactorer

class TestRiskCalculator(unittest.TestCase):
    def test_risk_evaluation(self):
        finding = Finding(
            file_path="Payment.java",
            line_number=10,
            line_content='Cipher.getInstance("RSA");',
            algorithm="RSA Cipher Instantiation",
            category="Asymmetric Encryption",
            severity="CRITICAL",
            recommendation="Migrate to ML-KEM-768",
            rule_id="QS-JAVA-RSA-CIPHER"
        )
        calculator = RiskCalculator(exposure="public", retention="10+", compliance="cnsa")
        res = calculator.evaluate([finding])
        self.assertGreaterEqual(res["overall_score"], 75)
        self.assertEqual(res["risk_level"], "CRITICAL")

class TestCodeRefactorer(unittest.TestCase):
    def test_java_refactoring(self):
        legacy = 'KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");'
        refactored, count = CodeRefactorer.refactor_content(legacy)
        self.assertEqual(count, 1)
        self.assertIn("ML-KEM", refactored)

if __name__ == "__main__":
    unittest.main()
