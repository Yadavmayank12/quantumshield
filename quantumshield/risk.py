from typing import List, Dict, Any
from .discovery import Finding

class RiskCalculator:
    """Calculates Quantum Risk Scores based on algorithm severity, exposure, retention, and compliance."""

    EXPOSURE_WEIGHTS = {
        "public": 10,
        "internal": 6,
        "offline": 2
    }

    RETENTION_WEIGHTS = {
        "10+": 10,
        "5-10": 7,
        "1-5": 4,
        "<1": 1
    }

    COMPLIANCE_WEIGHTS = {
        "cnsa": 10,
        "pci": 7,
        "internal": 3
    }

    SEVERITY_SCORES = {
        "CRITICAL": 10,
        "HIGH": 7,
        "MEDIUM": 4,
        "LOW": 1
    }

    def __init__(self, exposure: str = "public", retention: str = "10+", compliance: str = "cnsa"):
        self.exposure_weight = self.EXPOSURE_WEIGHTS.get(exposure.lower(), 10)
        self.retention_weight = self.RETENTION_WEIGHTS.get(retention, 10)
        self.compliance_weight = self.COMPLIANCE_WEIGHTS.get(compliance.lower(), 10)

    def evaluate(self, findings: List[Finding]) -> Dict[str, Any]:
        if not findings:
            return {
                "overall_score": 0,
                "risk_level": "LOW",
                "hndl_exposure": "None",
                "total_findings": 0,
                "summary": "No quantum-vulnerable cryptographic assets found."
            }

        max_severity_score = max(self.SEVERITY_SCORES.get(f.severity, 5) for f in findings)
        
        # Risk formula: Weighted sum normalized to 0-100
        raw_score = (
            (max_severity_score * 3.5) +
            (self.retention_weight * 2.5) +
            (self.exposure_weight * 2.5) +
            (self.compliance_weight * 1.5)
        )
        
        overall_score = min(99, round(raw_score))

        if overall_score >= 75:
            risk_level = "CRITICAL"
            hndl_exposure = "EXTREME - High Harvest-Now-Decrypt-Later Risk"
        elif overall_score >= 45:
            risk_level = "HIGH"
            hndl_exposure = "MODERATE - Data longevity requires PQC planning"
        else:
            risk_level = "MEDIUM"
            hndl_exposure = "LOW - Short retention or low exposure"

        return {
            "overall_score": overall_score,
            "risk_level": risk_level,
            "hndl_exposure": hndl_exposure,
            "total_findings": len(findings),
            "critical_count": sum(1 for f in findings if f.severity == "CRITICAL"),
            "high_count": sum(1 for f in findings if f.severity == "HIGH"),
            "summary": f"Found {len(findings)} vulnerable cryptographic usages. Highest risk level: {risk_level} (Score: {overall_score}/100)."
        }
