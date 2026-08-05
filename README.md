# QuantumShield 🛡️
> **Post-Quantum Cryptography (PQC) Migration Toolkit**

QuantumShield is a unified open-source tool to discover, assess, risk-score, prioritize, and automate the refactoring of quantum-vulnerable cryptography across codebases and infrastructure.

It supports the finalized **NIST 2024 PQC Standards**:
- **FIPS 203**: ML-KEM (Module-Lattice Key Encapsulation Mechanism)
- **FIPS 204**: ML-DSA (Module-Lattice Digital Signature Algorithm)
- **FIPS 205**: SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)

---

## Key Features

- 🔍 **Crypto Discovery Engine**: Scans Java, Go, Python, C/C++, Rust, X.509 certs, and configs for vulnerable primitives (RSA, ECC, Diffie-Hellman).
- 📜 **CBOM Generator**: Outputs standard CycloneDX 1.6 Cryptographic Bill of Materials in JSON.
- 🧮 **PQC Risk Calculator**: Dynamic risk scoring based on network exposure, data retention shelf-life (Harvest-Now-Decrypt-Later risk), and compliance mandates.
- 🛠️ **Automated AST Code Refactorer**: Rewrites legacy cryptographic API invocations to NIST PQC or Classical-PQC Hybrid primitives (`X25519 + ML-KEM-768`).
- 🛑 **CI/CD Guardrails**: Enforces zero quantum-vulnerable cryptography merges with `--fail-on-critical`.
- 🌐 **Web Dashboard UI**: Serves an interactive visual dashboard for management and security teams.

---

## Quickstart

### Installation
```bash
pip install -e .
```

### 1. Scan a Codebase & Generate CBOM
```bash
quantumshield scan ./src --output cbom.json
```

### 2. Assess Vulnerability Risk
```bash
quantumshield risk ./src --exposure public --retention 10
```

### 3. Automatically Refactor Legacy Crypto
```bash
quantumshield refactor ./src --mode hybrid --write
```

### 4. Launch Interactive Web UI
```bash
quantumshield ui --port 8080
```

---

## ⚙️ CI/CD & Guardrails Integration

### GitHub Actions Workflow
QuantumShield includes a pre-configured GitHub Action located at [`.github/workflows/quantumshield-ci.yml`](file:///C:/Users/mayan/.gemini/antigravity/scratch/quantumshield/.github/workflows/quantumshield-ci.yml).

It automatically:
1. Scans incoming Pull Requests for quantum-vulnerable cryptography (RSA, ECDSA, DH).
2. Fails the build if **CRITICAL** findings are introduced.
3. Generates and uploads a CycloneDX 1.6 **Cryptographic Bill of Materials (CBOM)** build artifact.

### Git Pre-Commit Hook Setup
To block vulnerable crypto locally before commits are saved:
```bash
cp .github/pre-commit-hook.sh .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```
