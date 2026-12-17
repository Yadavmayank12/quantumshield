import os
from typing import Dict, Any, List
from .discovery import Finding


class MigrationRecommender:
    """Provides specific NIST 2024 PQC or Hybrid replacement strategies and step-by-step instructions."""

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
            "pqc": "NIST FIPS 204 (ML-DSA-65)",
            "hybrid": "Dual Signature (ECDSA P-256 + ML-DSA-65)",
            "notes": "Primary digital signature standard. Replaces RSA-PSS, RSA-PKCS1v15, and ECDSA."
        },
        "Key Management": {
            "pqc": "NIST FIPS 205 (SLH-DSA-128f) / FIPS 204 (ML-DSA)",
            "hybrid": "Hybrid PKI Certificate Chain",
            "notes": "Stateless hash-based signature backup for conservative key management and firmware signing."
        }
    }

    LANGUAGE_GUIDES = {
        ".py": {
            "language": "Python",
            "packages": [
                "pip install liboqs-python",
                "pip install pqcrypto  # pure wheel alternative for ML-KEM / ML-DSA"
            ],
            "steps": [
                "Install a NIST FIPS 203/204 Python binding such as `liboqs-python` or `pqcrypto`.",
                "Replace `rsa.generate_private_key()` and `padding.PKCS1v15()` with ML-KEM-768 key encapsulation + AES-256-GCM.",  # quantumshield-ignore
                "Replace `ec.generate_private_key(ec.SECP256R1())` signatures with ML-DSA-65 (`oqs.Signature('ML-DSA-65')`).",  # quantumshield-ignore
                "Store public keys and ciphertexts using larger buffers (ML-KEM-768 public key = 1,184 bytes; ML-DSA-65 signature = 3,293 bytes).",
                "Re-run `quantumshield scan <file> --fail-on-critical` to verify zero legacy crypto remains."
            ]
        },
        ".java": {
            "language": "Java",
            "packages": [
                "org.bouncycastle:bcprov-jdk18on:1.79+",
                "Java 21+ (or JDK 24 native JEP 496/497 ML-KEM & ML-DSA)"
            ],
            "steps": [
                "Add BouncyCastle `bcprov-jdk18on` (v1.79+) or upgrade to JDK 24+ which natively includes ML-KEM and ML-DSA.",
                "Register `Security.addProvider(new BouncyCastleProvider());` at application startup.",
                "Replace `KeyPairGenerator.getInstance(\"RSA\")` with `KeyPairGenerator.getInstance(\"ML-KEM\", \"BC\")` initialized with `MLKEMParameterSpec.ml_kem_768`.",
                "Replace `Cipher.getInstance(\"RSA/ECB/PKCS1Padding\")` with KEM encapsulation + `AES/GCM/NoPadding` (256-bit key).",
                "Replace ECDSA/RSA `Signature` calls with `Signature.getInstance(\"ML-DSA-65\", \"BC\")`."
            ]
        },
        ".go": {
            "language": "Go",
            "packages": [
                "Go 1.24+ standard library (`crypto/mlkem`, `tls.X25519MLKEM768`)",
                "go get github.com/cloudflare/circl"
            ],
            "steps": [
                "Upgrade to Go 1.24+ for built-in `crypto/mlkem` and `tls.X25519MLKEM768` support.",
                "Add `github.com/cloudflare/circl/sign/mldsa/mldsa65` for NIST FIPS 204 ML-DSA-65 digital signatures.",
                "Replace `ecdsa.GenerateKey(elliptic.P256(), rand.Reader)` with `mldsa65.GenerateKey(rand.Reader)`.",
                "Update TLS `CurvePreferences` to prefer `tls.X25519MLKEM768` for hybrid quantum-safe key exchange.",
                "Run `go test ./...` and verify key/signature serialization handles the new byte sizes."
            ]
        },
        ".js": {
            "language": "JavaScript / TypeScript",
            "packages": [
                "npm install @noble/post-quantum",
                "npm install mlkem"
            ],
            "steps": [
                "Install `@noble/post-quantum` (audited, zero-dependency JS/TS implementation of FIPS 203/204/205).",
                "Replace `crypto.generateKeyPairSync('rsa', ...)` or `ec` with `ml_kem768.keygen()` / `ml_dsa65.keygen()`.",
                "Use `ml_kem768.encapsulate(publicKey)` to derive a 32-byte shared secret, then encrypt payloads with AES-256-GCM.",
                "If migrating TLS/JWT tokens, upgrade signing keys to ML-DSA-65 or hybrid ECDSA+ML-DSA."
            ]
        },
        ".c": {
            "language": "C / C++ (OpenSSL)",
            "packages": [
                "OpenSSL 3.5+ (native ML-KEM / ML-DSA)",
                "or OpenSSL 3.x + open-quantum-safe/oqs-provider"
            ],
            "steps": [
                "Upgrade OpenSSL to 3.5+ (native PQC) or load the `oqsprovider` shared library alongside OpenSSL 3.x.",
                "Replace `RSA_generate_key_ex` and `EVP_PKEY_RSA` with `EVP_PKEY_CTX_new_from_name(NULL, \"ML-KEM-768\", NULL)`.",
                "Replace `EVP_PKEY_EC` / `EC_KEY_new_by_curve_name` with `EVP_PKEY_CTX_new_from_name(NULL, \"ML-DSA-65\", NULL)`.",
                "Use the OpenSSL `EVP_PKEY_encapsulate` / `EVP_PKEY_decapsulate` APIs for key exchange."
            ]
        },
        ".rs": {
            "language": "Rust",
            "packages": [
                "cargo add ml-kem",
                "cargo add ml-dsa"
            ],
            "steps": [
                "Add the RustCrypto `ml-kem` (FIPS 203) and `ml-dsa` (FIPS 204) crates to `Cargo.toml`.",
                "Replace `RsaPrivateKey::new` with `MlKem768::generate(&mut OsRng)`.",
                "Replace `p256::ecdsa::SigningKey` with `MlDsa65::key_gen(&mut OsRng)`.",
                "Verify `cargo test` passes and zeroize sensitive key material after use."
            ]
        },
        ".pem": {
            "language": "X.509 / PEM Certificate",
            "packages": [
                "OpenSSL 3.5+ CLI or OQS-OpenSSL",
                "cert-manager / HashiCorp Vault PQC plugin"
            ],
            "steps": [
                "Do not reuse legacy RSA/ECDSA private keys (`BEGIN RSA PRIVATE KEY` / `BEGIN EC PRIVATE KEY`).",
                "Generate a new ML-DSA-65 key pair: `openssl genpkey -algorithm ML-DSA-65 -out pqc_key.pem`.",
                "Create a new CSR and sign the X.509 certificate with ML-DSA-65 or a dual-signature hybrid CA.",
                "Rotate the certificate in your TLS termination proxy (Nginx, Envoy, or cloud load balancer) and revoke the old key."
            ]
        }
    }

    # Alias extensions to the base guide
    EXT_ALIASES = {
        ".ts": ".js",
        ".mjs": ".js",
        ".cjs": ".js",
        ".jsx": ".js",
        ".tsx": ".js",
        ".cpp": ".c",
        ".cc": ".c",
        ".h": ".c",
        ".hpp": ".c",
        ".crt": ".pem",
        ".key": ".pem",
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

    @classmethod
    def get_migration_instructions(cls, filename: str, findings: List[Finding], mode: str = "hybrid") -> Dict[str, Any]:
        ext = os.path.splitext(filename)[1].lower()
        canonical_ext = cls.EXT_ALIASES.get(ext, ext)

        # Infer language from findings if filename has unknown extension
        if canonical_ext not in cls.LANGUAGE_GUIDES and findings:
            rule_id = findings[0].rule_id
            if "JAVA" in rule_id:
                canonical_ext = ".java"
            elif "GO" in rule_id:
                canonical_ext = ".go"
            elif "PY" in rule_id:
                canonical_ext = ".py"
            elif "JS" in rule_id:
                canonical_ext = ".js"
            elif "RUST" in rule_id:
                canonical_ext = ".rs"
            elif "CPP" in rule_id:
                canonical_ext = ".c"
            elif "CERT" in rule_id:
                canonical_ext = ".pem"

        guide = cls.LANGUAGE_GUIDES.get(canonical_ext, {
            "language": "Multi-Language / Generic",
            "packages": ["NIST FIPS 203 (ML-KEM-768)", "NIST FIPS 204 (ML-DSA-65)"],
            "steps": [
                "Identify all RSA, ECDSA, ECDH, and Diffie-Hellman primitives in the file.",
                "For key encapsulation / encryption, migrate to NIST FIPS 203 (ML-KEM-768) or Hybrid X25519+ML-KEM-768.",
                "For digital signatures, migrate to NIST FIPS 204 (ML-DSA-65) or Hybrid ECDSA+ML-DSA-65.",
                "Keep AES-256 and SHA-256/SHA-384 (both remain quantum-safe against Grover's algorithm).",
                "Verify the updated file with QuantumShield CI/CD before merging."
            ]
        })

        mode_note = (
            "Hybrid Mode (Recommended for 2025-2027 transition): Combines classical X25519/ECDSA with NIST PQC (ML-KEM/ML-DSA) so security holds even if either layer is weakened."
            if mode == "hybrid"
            else "Direct PQC Mode: Uses pure NIST FIPS 203 (ML-KEM-768) and FIPS 204 (ML-DSA-65) without classical fallback."
        )

        return {
            "language": guide["language"],
            "mode": mode,
            "mode_note": mode_note,
            "packages": guide["packages"],
            "steps": guide["steps"]
        }
