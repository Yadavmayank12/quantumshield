from typing import Dict, Any
from .discovery import Finding

class MigrationRecommender:
    """Provides specific NIST 2024 PQC or Hybrid replacement strategies."""

    MAPPING = {
        "Asymmetric Encryption": {
            "pqc": "NIST FIPS 203 (ML-KEM-768)",
            "hybrid": "X25519 + ML-KEM-768 Hybrid",
            "notes": "Replaces RSA-2048/4096. Provides Category 3 (~AES-192) quantum security with fast execution."
        },
        "Key Exchange": {
            "pqc": "NIST FIPS 203 (ML-KEM-768 / ML-KEM-1024)",
            "hybrid": "ECDH (X25519/P-256) + ML-KEM-768 Hybrid TLS Extension",
            "notes": "Enables graceful fallback to classical ECDH if new PQC implementation issues arise."
        },
        "Digital Signature": {
            "pqc": "NIST FIPS 204 (ML-DSA-6528)",
            "hybrid": "Dual Signature X.509 Certificate (ECDSA P-256 + ML-DSA-6528)",
            "notes": "Primary digital signature standard. Replaces RSA-PSS, RSA-PKCS1v15, and ECDSA."
        },
        "Key Management": {
            "pqc": "NIST FIPS 205 (SLH-DSA-128f) / FIPS 204 (ML-DSA)",
            "hybrid": "Hybrid PKI Certificate Chain",
            "notes": "Stateless hash-based signature backup for conservative key management and firmware signing."
        }
    }

    @classmethod
    def get_recommendation(cls, finding: Finding) -> Dict[str, Any]:
        category_info = cls.MAPPING.get(finding.category, {
            "pqc": "NIST FIPS 203 (ML-KEM-768)",
            "hybrid": "Classical-PQC Hybrid Scheme",
            "notes": "Upgrade cryptographic primitives to NIST-compliant post-quantum standards."
        })

        return {
            "rule_id": finding.rule_id,
            "current_algorithm": finding.algorithm,
            "category": finding.category,
            "recommended_pqc": category_info["pqc"],
            "recommended_hybrid": category_info["hybrid"],
            "architectural_notes": category_info["notes"]
        }
