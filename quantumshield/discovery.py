import os
import re
from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Optional

@dataclass
class Finding:
    file_path: str
    line_number: int
    line_content: str
    algorithm: str
    category: str  # Asymmetric Encryption, Key Exchange, Digital Signature, Padding
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    recommendation: str
    rule_id: str

class CryptoScanner:
    """Scans codebases for quantum-vulnerable cryptography usages."""
    
    RULES = [
        {
            "id": "QS-JAVA-RSA-01",
            "language": ".java",
            "pattern": r'KeyPairGenerator\.getInstance\s*\(\s*["\']RSA["\']',
            "algorithm": "RSA KeyPair Generator",
            "category": "Asymmetric Encryption",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 203 (ML-KEM-768) or Hybrid X25519+ML-KEM-768."
        },
        {
            "id": "QS-JAVA-RSA-CIPHER",
            "language": ".java",
            "pattern": r'Cipher\.getInstance\s*\(\s*["\']RSA[/\w]*["\']',
            "algorithm": "RSA Cipher Instantiation",
            "category": "Asymmetric Encryption",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 203 (ML-KEM-768)."
        },
        {
            "id": "QS-GO-ECDSA",
            "language": ".go",
            "pattern": r'ecdsa\.GenerateKey|elliptic\.P256|elliptic\.P384',
            "algorithm": "ECDSA P-256/P-384",
            "category": "Digital Signature",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 204 (ML-DSA-6528) or Hybrid ECDSA+ML-DSA."
        },
        {
            "id": "QS-GO-TLS-ECDH",
            "language": ".go",
            "pattern": r'tls\.CurveP256|tls\.CurveP384|tls\.X25519',
            "algorithm": "Classical ECDH Key Exchange",
            "category": "Key Exchange",
            "severity": "HIGH",
            "recommendation": "Enable hybrid PQC cipher suite: X25519_MLKEM768."
        },
        {
            "id": "QS-PY-HAZMAT-RSA",
            "language": ".py",
            "pattern": r'rsa\.generate_private_key|padding\.PKCS1v15',
            "algorithm": "Python Hazmat RSA / PKCS1v15",
            "category": "Asymmetric Encryption",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 203 ML-KEM or PyKEM wrapper."
        },
        {
            "id": "QS-PY-ECDSA",
            "language": ".py",
            "pattern": r'ec\.generate_private_key|ec\.SECP256R1',
            "algorithm": "Python Hazmat Elliptic Curve",
            "category": "Digital Signature / Key Exchange",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 204 ML-DSA or FIPS 203 ML-KEM."
        },
        {
            "id": "QS-CPP-OPENSSL-RSA",
            "language": [".c", ".cpp", ".cc", ".h", ".hpp"],
            "pattern": r'RSA_generate_key_ex|EVP_PKEY_RSA|EVP_PKEY_EC',
            "algorithm": "OpenSSL Classical Public Key",
            "category": "Asymmetric Encryption / Signing",
            "severity": "CRITICAL",
            "recommendation": "Upgrade to OpenSSL 3.4+ liboqs provider for ML-KEM / ML-DSA."
        },
        {
            "id": "QS-CERT-PEM-RSA",
            "language": [".pem", ".crt", ".key"],
            "pattern": r'BEGIN RSA PRIVATE KEY|BEGIN EC PRIVATE KEY',
            "algorithm": "PEM Stored Classical Key Pair",
            "category": "Key Management",
            "severity": "HIGH",
            "recommendation": "Re-issue certificate with ML-DSA signature."
        }
    ]

    def __init__(self, target_dir: str):
        self.target_dir = os.path.abspath(target_dir)

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        if not os.path.exists(self.target_dir):
            return findings

        for root, _, files in os.walk(self.target_dir):
            for file in files:
                file_path = os.path.join(root, file)
                file_ext = os.path.splitext(file)[1].lower()
                
                # Filter rules by file extension
                relevant_rules = []
                for rule in self.RULES:
                    langs = rule["language"]
                    if isinstance(langs, str):
                        langs = [langs]
                    if file_ext in langs:
                        relevant_rules.append(rule)

                if not relevant_rules:
                    continue

                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        lines = f.readlines()

                    for idx, line in enumerate(lines, 1):
                        for rule in relevant_rules:
                            if re.search(rule["pattern"], line):
                                findings.append(Finding(
                                    file_path=os.path.relpath(file_path, self.target_dir),
                                    line_number=idx,
                                    line_content=line.strip(),
                                    algorithm=rule["algorithm"],
                                    category=rule["category"],
                                    severity=rule["severity"],
                                    recommendation=rule["recommendation"],
                                    rule_id=rule["id"]
                                ))
                except Exception as e:
                    # Skip unreadable files
                    pass

        return findings
