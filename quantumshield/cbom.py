import json
from datetime import datetime, timezone
from typing import List, Dict, Any
from .discovery import Finding

class CBOMGenerator:
    """Generates CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) from scanner findings."""

    def __init__(self, project_name: str = "QuantumShield Scan"):
        self.project_name = project_name

    def generate(self, findings: List[Finding]) -> Dict[str, Any]:
        components = []

        for finding in findings:
            component = {
                "type": "cryptographic",
                "name": finding.algorithm,
                "bom-ref": f"cbom-{finding.rule_id}-{finding.file_path}:{finding.line_number}",
                "evidence": {
                    "occurrences": [
                        {
                            "location": f"{finding.file_path}#L{finding.line_number}",
                            "line": finding.line_number,
                            "offset": 0,
                            "symbol": finding.line_content
                        }
                    ]
                },
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": finding.category.lower().replace(" ", "-"),
                        "parameterSetIdentifier": finding.algorithm,
                        "executionEnvironment": "software",
                        "quantumSecurityLevel": "vulnerable" if finding.severity in ["CRITICAL", "HIGH"] else "safe"
                    }
                }
            }
            components.append(component)

        bom = {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tool": {
                    "vendor": "QuantumShield Project",
                    "name": "QuantumShield CBOM Engine",
                    "version": "0.1.0"
                },
                "component": {
                    "type": "application",
                    "name": self.project_name
                }
            },
            "components": components
        }

        return bom

    def export_json(self, findings: List[Finding], file_path: str):
        bom = self.generate(findings)
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(bom, f, indent=2)
