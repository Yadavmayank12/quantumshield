#!/bin/bash
# QuantumShield Pre-Commit Hook
# Place in .git/hooks/pre-commit and make executable: chmod +x .git/hooks/pre-commit

echo "🛡️ Running QuantumShield Post-Quantum Cryptography Guardrail..."

# Run scan on staged changes
python3 -m quantumshield scan . --fail-on-critical

if [ $? -ne 0 ]; then
  echo ""
  echo "❌ [QuantumShield] Commit blocked! Found critical quantum-vulnerable cryptography."
  echo "💡 Tip: Run 'quantumshield refactor <file> --write' to migrate legacy primitives to NIST PQC standards."
  exit 1
fi

echo "✅ [QuantumShield] No critical PQC vulnerabilities found. Proceeding with commit."
exit 0
