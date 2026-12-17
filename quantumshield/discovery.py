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
    category: str  # Asymmetric Encryption, Key Exchange, Digital Signature, Key Management
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    recommendation: str
    rule_id: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class CryptoScanner:
    """Scans codebases and individual files for quantum-vulnerable cryptography usages."""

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
            "id": "QS-JAVA-ECDSA",
            "language": ".java",
            "pattern": r'KeyPairGenerator\.getInstance\s*\(\s*["\']EC["\']|ECGenParameterSpec|Signature\.getInstance\s*\(\s*["\']SHA\d+with(?:RSA|ECDSA)["\']',
            "algorithm": "Java Classical ECDSA / RSA Signature",
            "category": "Digital Signature",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 204 (ML-DSA-65) via BouncyCastle PQC provider."
        },
        {
            "id": "QS-JAVA-DH",
            "language": ".java",
            "pattern": r'KeyAgreement\.getInstance\s*\(\s*["\'](?:DH|DiffieHellman|ECDH)["\']',
            "algorithm": "Java Classical Diffie-Hellman / ECDH",
            "category": "Key Exchange",
            "severity": "HIGH",
            "recommendation": "Migrate to Hybrid X25519 + ML-KEM-768 key encapsulation."
        },
        {
            "id": "QS-GO-ECDSA",
            "language": ".go",
            "pattern": r'ecdsa\.GenerateKey|elliptic\.P256|elliptic\.P384',
            "algorithm": "ECDSA P-256/P-384",
            "category": "Digital Signature",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 204 (ML-DSA-65) or Hybrid ECDSA+ML-DSA."
        },
        {
            "id": "QS-GO-RSA",
            "language": ".go",
            "pattern": r'rsa\.GenerateKey|rsa\.EncryptPKCS1v15|rsa\.SignPKCS1v15|rsa\.EncryptOAEP',
            "algorithm": "Go Classical RSA",
            "category": "Asymmetric Encryption",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 203 (ML-KEM-768) using Go crypto/mlkem or Cloudflare CIRCL."
        },
        {
            "id": "QS-GO-TLS-ECDH",
            "language": ".go",
            "pattern": r'tls\.CurveP256|tls\.CurveP384|tls\.X25519',
            "algorithm": "Classical ECDH Key Exchange",
            "category": "Key Exchange",
            "severity": "HIGH",
            "recommendation": "Enable hybrid PQC cipher suite: tls.X25519MLKEM768 (Go 1.24+)."
        },
        {
            "id": "QS-PY-HAZMAT-RSA",
            "language": ".py",
            "pattern": r'rsa\.generate_private_key|padding\.PKCS1v15|Crypto\.PublicKey\.RSA|PKCS1[_]OAEP',
            "algorithm": "Python RSA / PKCS1v15",
            "category": "Asymmetric Encryption",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 203 ML-KEM-768 via liboqs-python or pqcrypto."
        },
        {
            "id": "QS-PY-ECDSA",
            "language": ".py",
            "pattern": r'ec\.generate_private_key|ec\.SECP256R1|ec\.SECP384R1|Crypto\.PublicKey\.ECC',
            "algorithm": "Python Classical Elliptic Curve",
            "category": "Digital Signature",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 204 ML-DSA-65 or Hybrid ECDSA+ML-DSA."
        },
        {
            "id": "QS-PY-DH",
            "language": ".py",
            "pattern": r'dh\.generate_parameters|ec\.ECDH\(',
            "algorithm": "Python Classical Diffie-Hellman / ECDH",
            "category": "Key Exchange",
            "severity": "HIGH",
            "recommendation": "Migrate to Hybrid X25519 + ML-KEM-768 key exchange."
        },
        {
            "id": "QS-JS-CRYPTO",
            "language": [".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"],
            "pattern": r'generateKeyPair(?:Sync)?\s*\(\s*["\'](?:rsa|ec|dh)["\']|createSign\s*\(\s*["\']RSA-SHA|RSASSA-PKCS1-v1_5|RSA-OAEP|name:\s*["\']ECDSA["\']',
            "algorithm": "Node.js / WebCrypto Classical RSA/ECDSA",
            "category": "Asymmetric Encryption",
            "severity": "CRITICAL",
            "recommendation": "Migrate to NIST FIPS 203 (ML-KEM-768) / FIPS 204 (ML-DSA-65) via mlkem / @noble/post-quantum."
        },
        {
            "id": "QS-RUST-CRYPTO",
            "language": ".rs",
            "pattern": r'RsaPrivateKey::new|RsaPublicKey|p256::ecdsa|k256::ecdsa|rsa::Pkcs1v15Encrypt',
            "algorithm": "Rust Classical RSA / ECDSA",
            "category": "Asymmetric Encryption",
            "severity": "CRITICAL",
            "recommendation": "Migrate to RustCrypto ml-kem / ml-dsa or pqcrypto-mlkem crates."
        },
        {
            "id": "QS-CPP-OPENSSL-RSA",
            "language": [".c", ".cpp", ".cc", ".h", ".hpp"],
            "pattern": r'RSA_generate_key_ex|EVP_PKEY_RSA|EVP_PKEY_EC|DH_generate_key|EC_KEY_new_by_curve_name',
            "algorithm": "OpenSSL Classical Public Key",
            "category": "Asymmetric Encryption",
            "severity": "CRITICAL",
            "recommendation": "Upgrade to OpenSSL 3.5+ native ML-KEM/ML-DSA or oqs-provider."
        },
        {
            "id": "QS-CERT-PEM-RSA",
            "language": [".pem", ".crt", ".key"],
            "pattern": r'BEGIN RSA PRIVATE KEY|BEGIN EC PRIVATE KEY|BEGIN PUBLIC KEY',
            "algorithm": "PEM Stored Classical Key Pair",
            "category": "Key Management",
            "severity": "HIGH",
            "recommendation": "Re-issue certificate and private key with ML-DSA-65 signature."
        }
    ]

    SUPPORTED_EXTENSIONS = sorted({
        lang
        for rule in RULES
        for lang in ([rule["language"]] if isinstance(rule["language"], str) else rule["language"])
    })

    def __init__(self, target_dir: str):
        self.target_dir = os.path.abspath(target_dir)

    @classmethod
    def _rules_for_extension(cls, file_ext: str) -> List[Dict[str, Any]]:
        if not file_ext or file_ext not in cls.SUPPORTED_EXTENSIONS:
            # Fallback for pasted snippets or .txt files: run all code rules (skip generic PEM PUBLIC KEY)
            return [r for r in cls.RULES if r["id"] != "QS-CERT-PEM-RSA"]

        relevant_rules = []
        for rule in cls.RULES:
            langs = rule["language"]
            if isinstance(langs, str):
                langs = [langs]
            if file_ext in langs:
                relevant_rules.append(rule)
        return relevant_rules

    @classmethod
    def scan_content(cls, content: str, filename: str = "uploaded_file.txt", use_extension_filter: bool = True) -> List[Finding]:
        findings: List[Finding] = []
        file_ext = os.path.splitext(filename)[1].lower()
        relevant_rules = cls._rules_for_extension(file_ext) if use_extension_filter else cls.RULES

        lines = content.splitlines()
        for idx, line in enumerate(lines, 1):
            if "quantumshield-ignore" in line:
                continue
            for rule in relevant_rules:
                if re.search(rule["pattern"], line):
                    findings.append(Finding(
                        file_path=filename,
                        line_number=idx,
                        line_content=line.strip(),
                        algorithm=rule["algorithm"],
                        category=rule["category"],
                        severity=rule["severity"],
                        recommendation=rule["recommendation"],
                        rule_id=rule["id"]
                    ))
        return findings

    def scan(self) -> List[Finding]:
        findings: List[Finding] = []
        if not os.path.exists(self.target_dir):
            return findings

        if os.path.isfile(self.target_dir):
            file_ext = os.path.splitext(self.target_dir)[1].lower()
            if file_ext not in self.SUPPORTED_EXTENSIONS:
                return findings
            try:
                with open(self.target_dir, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                return self.scan_content(content, os.path.basename(self.target_dir), use_extension_filter=True)
            except Exception:
                return findings

        for root, dirs, files in os.walk(self.target_dir):
            dirs[:] = [d for d in dirs if d not in {'.git', '__pycache__', 'node_modules', '.venv', 'venv', 'dist', 'build'}]
            for file in files:
                file_path = os.path.join(root, file)
                file_ext = os.path.splitext(file)[1].lower()
                if file_ext not in self.SUPPORTED_EXTENSIONS:
                    continue

                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    rel_path = os.path.relpath(file_path, self.target_dir)
                    findings.extend(self.scan_content(content, rel_path, use_extension_filter=True))
                except Exception:
                    pass

        return findings
