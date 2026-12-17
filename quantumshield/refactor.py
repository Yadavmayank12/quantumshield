import os
import re
from typing import Dict, Tuple, List, Any


class CodeRefactorer:
    """Performs automated refactoring of legacy crypto API calls to PQC / Hybrid primitives."""

    # Each rule: (pattern, pqc_replacement, hybrid_replacement, explanation)
    REFACTOR_RULES = [
        # ── Java ──────────────────────────────────────────────────────────────
        (
            r'(?:KeyPairGenerator\s+\w+\s*=\s*)?KeyPairGenerator\.getInstance\s*\(\s*["\']RSA["\']\s*\)\s*;',
            '/* [QuantumShield] NIST FIPS 203 ML-KEM-768 */\nKeyPairGenerator keyGen = KeyPairGenerator.getInstance("ML-KEM", "BC");',
            '/* [QuantumShield] Hybrid X25519 + ML-KEM-768 */\nKeyPairGenerator keyGen = KeyPairGenerator.getInstance("ML-KEM-768", "BC"); // Combine with X25519',
            'Replaced RSA KeyPairGenerator with NIST FIPS 203 ML-KEM (BouncyCastle "BC" provider).'
        ),
        (
            r'keyGen\.initialize\s*\(\s*(?:1024|2048|4096)\s*\)\s*;',
            'keyGen.initialize(MLKEMParameterSpec.ml_kem_768); /* FIPS 203 Category 3 */',
            'keyGen.initialize(MLKEMParameterSpec.ml_kem_768); /* Hybrid-ready FIPS 203 */',
            'Updated RSA bit-length initialization to MLKEMParameterSpec.ml_kem_768.'
        ),
        (
            r'(?:Cipher\s+\w+\s*=\s*)?Cipher\.getInstance\s*\(\s*["\']RSA[^"\']*["\']\s*\)\s*;',
            '/* [QuantumShield] NIST FIPS 203 KEM + AES-256-GCM */\nCipher cipher = Cipher.getInstance("AES/GCM/NoPadding");',
            '/* [QuantumShield] Hybrid X25519+ML-KEM-768 + AES-256-GCM */\nCipher cipher = Cipher.getInstance("HybridKEM/KDF-HKDF/AES-256-GCM", "BC");',
            'Replaced RSA ECB/PKCS1 Cipher with quantum-safe Hybrid KEM + AES-256-GCM.'
        ),
        (
            r'(?:KeyPairGenerator\s+\w+\s*=\s*)?KeyPairGenerator\.getInstance\s*\(\s*["\']EC["\']\s*\)\s*;',
            '/* [QuantumShield] NIST FIPS 204 ML-DSA-65 */\nKeyPairGenerator ecGen = KeyPairGenerator.getInstance("ML-DSA-65", "BC");',
            '/* [QuantumShield] Hybrid ECDSA + ML-DSA-65 */\nKeyPairGenerator ecGen = KeyPairGenerator.getInstance("ML-DSA-65", "BC"); // Dual-sign with ECDSA',
            'Replaced classical EC KeyPairGenerator with NIST FIPS 204 ML-DSA-65.'
        ),
        (
            r'Signature\.getInstance\s*\(\s*["\']SHA\d+with(?:RSA|ECDSA)["\']\s*\)',
            'Signature.getInstance("ML-DSA-65", "BC") /* NIST FIPS 204 */',
            'Signature.getInstance("ML-DSA-65", "BC") /* Hybrid Dual-Sign */',
            'Migrated classical RSA/ECDSA signature algorithm to NIST FIPS 204 ML-DSA-65.'
        ),
        (
            r'KeyAgreement\.getInstance\s*\(\s*["\'](?:DH|DiffieHellman|ECDH)["\']\s*\)',
            'KeyGenerator.getInstance("ML-KEM-768", "BC") /* NIST FIPS 203 KEM */',
            'KeyAgreement.getInstance("X25519MLKEM768", "BC") /* Hybrid KEM */',
            'Migrated classical Diffie-Hellman / ECDH KeyAgreement to ML-KEM-768.'
        ),

        # ── Go ────────────────────────────────────────────────────────────────
        (
            r'ecdsa\.GenerateKey\s*\(\s*elliptic\.P(?:256|384)\(\)\s*,\s*rand\.Reader\s*\)',
            '/* [QuantumShield] NIST FIPS 204 */ mldsa65.GenerateKey(rand.Reader)',
            '/* [QuantumShield] Hybrid ECDSA+ML-DSA */ mldsa65.GenerateKey(rand.Reader)',
            'Replaced Go ecdsa.GenerateKey(P256/P384) with Cloudflare CIRCL ML-DSA-65 (FIPS 204).'
        ),
        (
            r'rsa\.GenerateKey\s*\(\s*rand\.Reader\s*,\s*(?:1024|2048|4096)\s*\)',
            '/* [QuantumShield] NIST FIPS 203 */ mlkem.GenerateKey768()',
            '/* [QuantumShield] Hybrid X25519+ML-KEM-768 */ mlkem.GenerateKey768()',
            'Replaced Go rsa.GenerateKey with Go 1.24 crypto/mlkem.GenerateKey768().'
        ),
        (
            r'tls\.CurveP256|tls\.CurveP384|tls\.X25519(?!MLKEM)',
            'tls.X25519MLKEM768 /* NIST FIPS 203 Hybrid */',
            'tls.X25519MLKEM768 /* Hybrid X25519 + ML-KEM-768 */',
            'Upgraded Go TLS curve preference to tls.X25519MLKEM768 (Go 1.24+).'
        ),

        # ── Python ────────────────────────────────────────────────────────────
        (
            r'rsa\.generate_private_key\s*\([^)]*\)',
            'mlkem.generate_keypair("ML-KEM-768")  # [QuantumShield] NIST FIPS 203 (via oqs / pqcrypto)',
            'hybrid_kem.generate_keypair("X25519+ML-KEM-768")  # [QuantumShield] Hybrid ECDH + FIPS 203',
            'Replaced Python Hazmat RSA key generation with ML-KEM-768 key encapsulation.'
        ),
        (
            r'ec\.generate_private_key\s*\(\s*ec\.SECP(?:256|384)R1\(\)[^)]*\)',
            'oqs.Signature("ML-DSA-65")  # [QuantumShield] NIST FIPS 204 Digital Signature',
            'hybrid_sig.DualSigner(ec.SECP256R1(), "ML-DSA-65")  # [QuantumShield] Hybrid ECDSA + FIPS 204',  # quantumshield-ignore
            'Replaced Python ECDSA SECP256R1/384R1 key generation with NIST FIPS 204 ML-DSA-65.'
        ),
        (
            r'padding\.PKCS1v15\s*\(\s*\)',
            'aes_gcm_cipher.AEAD_AES_256_GCM  # [QuantumShield] Replace PKCS1v15 with KEM + AES-256-GCM',
            'aes_gcm_cipher.AEAD_AES_256_GCM  # [QuantumShield] Hybrid KEM + AES-256-GCM',
            'Removed vulnerable PKCS#1 v1.5 padding in favor of KEM-derived AES-256-GCM.'
        ),

        # ── JavaScript / TypeScript ───────────────────────────────────────────
        (
            r'(?:crypto\.)?generateKeyPairSync\s*\(\s*["\']rsa["\'][^)]*\)',
            'ml_kem768.keygen() /* [QuantumShield] NIST FIPS 203 via @noble/post-quantum */',
            'hybridKem.keygen("X25519+ML-KEM-768") /* [QuantumShield] Hybrid X25519 + ML-KEM-768 */',
            'Replaced Node.js RSA keypair generation with @noble/post-quantum ML-KEM-768.'
        ),
        (
            r'(?:crypto\.)?generateKeyPairSync\s*\(\s*["\']ec["\'][^)]*\)',
            'ml_dsa65.keygen() /* [QuantumShield] NIST FIPS 204 via @noble/post-quantum */',
            'hybridSig.keygen("ECDSA+ML-DSA-65") /* [QuantumShield] Hybrid ECDSA + ML-DSA-65 */',
            'Replaced Node.js EC keypair generation with NIST FIPS 204 ML-DSA-65.'
        ),

        # ── C / C++ OpenSSL ───────────────────────────────────────────────────
        (
            r'RSA_generate_key_ex\s*\([^)]*\)',
            'EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL) /* [QuantumShield] OpenSSL 3.5+ FIPS 203 */',
            'EVP_PKEY_CTX_new_from_name(NULL, "X25519MLKEM768", NULL) /* [QuantumShield] Hybrid KEM */',
            'Replaced deprecated OpenSSL RSA_generate_key_ex with EVP_PKEY ML-KEM-768.'
        ),
        (
            r'EVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_(?:RSA|EC)\s*,[^)]*\)',
            'EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL) /* [QuantumShield] FIPS 203 */',
            'EVP_PKEY_CTX_new_from_name(NULL, "X25519MLKEM768", NULL) /* [QuantumShield] Hybrid */',
            'Migrated EVP_PKEY_RSA/EC context to NIST PQC ML-KEM-768 / Hybrid.'
        ),

        # ── Rust ──────────────────────────────────────────────────────────────
        (
            r'RsaPrivateKey::new\s*\([^)]*\)',
            'MlKem768::generate(&mut OsRng) /* [QuantumShield] NIST FIPS 203 */',
            'HybridX25519MlKem768::generate(&mut OsRng) /* [QuantumShield] Hybrid */',
            'Replaced Rust RsaPrivateKey with RustCrypto ml-kem MlKem768.'
        ),
    ]

    # Maintain backwards-compatible attribute name
    REFACTOR_PATTERNS = [(p, pqc) for p, pqc, _, _ in REFACTOR_RULES]

    @classmethod
    def refactor_content(cls, content: str, mode: str = "hybrid") -> Tuple[str, int]:
        modified = content
        changes_count = 0

        for pattern, pqc_rep, hybrid_rep, _ in cls.REFACTOR_RULES:
            replacement = hybrid_rep if mode == "hybrid" else pqc_rep
            new_content, count = re.subn(pattern, replacement, modified, flags=re.MULTILINE)
            if count > 0:
                modified = new_content
                changes_count += count

        return modified, changes_count

    @classmethod
    def refactor_with_details(cls, content: str, filename: str = "", mode: str = "hybrid") -> Dict[str, Any]:
        applied_fixes: List[Dict[str, Any]] = []

        for pattern, pqc_rep, hybrid_rep, explanation in cls.REFACTOR_RULES:
            replacement = hybrid_rep if mode == "hybrid" else pqc_rep
            for match in re.finditer(pattern, content, flags=re.MULTILINE):
                line_number = content[:match.start()].count("\n") + 1
                applied_fixes.append({
                    "line_number": line_number,
                    "before": match.group(0).strip(),
                    "after": replacement.strip(),
                    "explanation": explanation
                })

        applied_fixes.sort(key=lambda x: x["line_number"])
        fixed_code, changes_count = cls.refactor_content(content, mode=mode)

        # Add clean language-appropriate import/migration header when changes occurred
        ext = os.path.splitext(filename)[1].lower()
        if changes_count > 0:
            if ext == ".py" and "QuantumShield" not in fixed_code.splitlines()[0]:
                header = (
                    "# =====================================================================\n"
                    "# Auto-Refactored by QuantumShield (NIST 2024 PQC Standards)\n"
                    "# Install PQC runtime: pip install liboqs-python  (or: pip install pqcrypto)\n"
                    "# =====================================================================\n"
                )
                fixed_code = header + fixed_code
            elif ext == ".java" and "BouncyCastleProvider" not in fixed_code:
                header = (
                    "// =====================================================================\n"
                    "// Auto-Refactored by QuantumShield (NIST FIPS 203/204)\n"
                    "// Dependency: org.bouncycastle:bcprov-jdk18on:1.79+ (or JDK 24+)\n"
                    "// import org.bouncycastle.pqc.jcajce.spec.MLKEMParameterSpec;\n"
                    "// =====================================================================\n"
                )
                fixed_code = header + fixed_code
            elif ext == ".go" and "circl" not in fixed_code:
                header = (
                    "// =====================================================================\n"
                    "// Auto-Refactored by QuantumShield (NIST FIPS 203/204)\n"
                    "// Go 1.24+: crypto/mlkem, crypto/tls (X25519MLKEM768)\n"
                    "// Signatures: go get github.com/cloudflare/circl/sign/mldsa/mldsa65\n"
                    "// =====================================================================\n"
                )
                fixed_code = header + fixed_code
            elif ext in {".js", ".ts", ".mjs", ".cjs"} and "@noble/post-quantum" not in fixed_code:
                header = (
                    "// =====================================================================\n"
                    "// Auto-Refactored by QuantumShield (NIST FIPS 203/204)\n"
                    "// npm install @noble/post-quantum\n"
                    "// import { ml_kem768 } from '@noble/post-quantum/ml-kem';\n"
                    "// import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';\n"
                    "// =====================================================================\n"
                )
                fixed_code = header + fixed_code

        return {
            "fixed_code": fixed_code,
            "changes_count": changes_count,
            "applied_fixes": applied_fixes,
            "mode": mode
        }

    @classmethod
    def refactor_file(cls, file_path: str, write: bool = False, mode: str = "hybrid") -> Tuple[str, int]:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

        refactored_content, count = cls.refactor_content(content, mode=mode)

        if write and count > 0:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(refactored_content)

        return refactored_content, count
