import os
import re
from typing import Dict, Tuple

class CodeRefactorer:
    """Performs automated refactoring of legacy crypto API calls to PQC / Hybrid primitives."""

    REFACTOR_PATTERNS = [
        # Java RSA -> ML-KEM / Hybrid
        (
            r'KeyPairGenerator\.getInstance\s*\(\s*["\']RSA["\']\s*\);',
            '// Refactored by QuantumShield\nKeyPairGenerator keyGen = KeyPairGenerator.getInstance("ML-KEM", "BC");'
        ),
        (
            r'Cipher\.getInstance\s*\(\s*["\']RSA/ECB/PKCS1Padding["\']\s*\);',
            '// Refactored by QuantumShield\nCipher cipher = Cipher.getInstance("HybridKEM/KDF-HKDF/AES-256-GCM");'
        ),
        # Go ECDSA -> ML-DSA / Hybrid
        (
            r'ecdsa\.GenerateKey\s*\(\s*elliptic\.P256\(\)\s*,\s*rand\.Reader\s*\)',
            '/* Refactored by QuantumShield */ mldsa.GenerateKey(mldsa.MLDSA6528, rand.Reader)'
        ),
        # Python Hazmat RSA -> PQC wrapper
        (
            r'rsa\.generate_private_key\s*\(\s*public_exponent=65537\s*,\s*key_size=2048\s*\)',
            '# Refactored by QuantumShield\nmlkem.generate_private_key(parameter_set=mlkem.MLKEM768)'
        )
    ]

    @classmethod
    def refactor_content(cls, content: str) -> Tuple[str, int]:
        modified = content
        changes_count = 0

        for pattern, replacement in cls.REFACTOR_PATTERNS:
            new_content, count = re.subn(pattern, replacement, modified)
            if count > 0:
                modified = new_content
                changes_count += count

        return modified, changes_count

    @classmethod
    def refactor_file(cls, file_path: str, write: bool = False) -> Tuple[str, int]:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

        refactored_content, count = cls.refactor_content(content)

        if write and count > 0:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(refactored_content)

        return refactored_content, count
