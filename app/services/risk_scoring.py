from __future__ import annotations

from collections import Counter

from app.core.models import FindingRecord, Severity


class RiskScoringService:
    base_scores = {
        Severity.CRITICAL: 95.0,
        Severity.HIGH: 80.0,
        Severity.MEDIUM: 60.0,
        Severity.LOW: 35.0,
        Severity.INFO: 10.0,
    }

    tag_weights = {
        "external exposure": 6.0,
        "remote administration": 7.0,
        "rdp": 7.0,
        "logging": 5.0,
        "tls": 4.0,
        "iac": 6.0,
        "cve": 5.0,
    }

    def score_finding(self, finding: FindingRecord) -> float:
        score = self.base_scores[finding.severity]
        score += min(len(finding.cves) * 4.0, 12.0)
        for tag in finding.tags:
            score += self.tag_weights.get(tag.lower(), 0.0)
        if finding.mitre_techniques:
            score += 2.0
        return min(score, 100.0)

    def prioritize(self, findings: list[FindingRecord]) -> list[FindingRecord]:
        for finding in findings:
            finding.risk_score = self.score_finding(finding)
        return sorted(findings, key=lambda item: item.risk_score, reverse=True)

    def summarize(self, findings: list[FindingRecord]) -> dict[str, object]:
        ordered = self.prioritize(findings)
        counts = Counter(item.severity.value for item in ordered)
        top = [
            {
                "finding_id": item.finding_id,
                "title": item.title,
                "severity": item.severity.value,
                "risk_score": item.risk_score,
                "affected_asset": item.affected_asset,
            }
            for item in ordered[:5]
        ]
        return {"counts": dict(counts), "top_findings": top}
