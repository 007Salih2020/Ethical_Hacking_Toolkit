from __future__ import annotations

import asyncio

from app.core.azure_openai import AzureOpenAIClient
from app.core.logging import audit_event, get_logger
from app.core.models import FindingRecord, ThreatContext


class ThreatAgent:
    def __init__(self, azure_client: AzureOpenAIClient | None = None) -> None:
        self.azure_client = azure_client or AzureOpenAIClient()
        self.logger = get_logger(self.__class__.__name__)

    async def enrich(self, findings: list[FindingRecord]) -> tuple[list[FindingRecord], str]:
        if not findings:
            return findings, "No findings were available for threat enrichment."

        remediation_tasks = [
            self.azure_client.generate_remediation(finding.model_dump(mode="json")) for finding in findings
        ]
        remediation_results = await asyncio.gather(*remediation_tasks)

        for finding, remediation in zip(findings, remediation_results, strict=True):
            finding.threat_context = ThreatContext(
                exposure_category=self._exposure_category(finding),
                narrative=self._narrative(finding),
                business_impact=self._business_impact(finding),
                likely_attack_path=self._attack_path(finding),
                probable_techniques=self._probable_techniques(finding),
                cve_context=finding.cves or self._inferred_cves(finding),
                remediation_priority=str(remediation.get("operational_priority", "High within the next change window.")),
                ai_generated=bool(remediation.get("ai_generated", False)),
            )
            if remediation.get("technical_remediation"):
                finding.recommendation = str(remediation["technical_remediation"])
            finding.mitre_techniques = sorted(
                set(finding.mitre_techniques + finding.threat_context.probable_techniques)
            )

        narrative = await self.azure_client.generate_risk_narrative(
            [finding.model_dump(mode="json") for finding in findings]
        )
        threat_overview = (
            f"{narrative.get('executive_summary', '')}\n\n"
            f"Business impact: {narrative.get('business_impact', '')}\n\n"
            f"Likely attack path: {', '.join(narrative.get('attack_path', []))}\n\n"
            f"Remediation priorities: {', '.join(narrative.get('priorities', []))}"
        ).strip()
        audit_event(self.logger, "threat_enrichment_completed", finding_count=len(findings))
        return findings, threat_overview

    @staticmethod
    def _exposure_category(finding: FindingRecord) -> str:
        text = f"{finding.title} {' '.join(finding.tags)}".lower()
        if "rdp" in text or "remote" in text:
            return "External remote access exposure"
        if "tls" in text or "cipher" in text:
            return "Transport security weakness"
        if "log" in text:
            return "Detection and monitoring gap"
        if "apache" in text or "outdated" in text or finding.cves:
            return "Patch and vulnerability management gap"
        return "General security exposure"

    @staticmethod
    def _narrative(finding: FindingRecord) -> str:
        if "remote" in finding.title.lower():
            return "An attacker could target exposed remote administration to gain an authenticated foothold."
        if "tls" in finding.title.lower():
            return "Weak transport security lowers the barrier for interception and exploitation of public-facing traffic."
        if "log" in finding.title.lower():
            return "Monitoring gaps can delay detection and increase dwell time during an incident."
        return "The issue increases the chance of unauthorized access, service compromise, or reduced detection fidelity."

    @staticmethod
    def _business_impact(finding: FindingRecord) -> str:
        if finding.severity.value in {"critical", "high"}:
            return "Potential impact includes unauthorized access, regulatory exposure, and loss of stakeholder confidence."
        return "The issue degrades defensive posture and should be addressed before broader production deployment."

    @staticmethod
    def _attack_path(finding: FindingRecord) -> list[str]:
        if "remote" in finding.title.lower():
            return ["Identify exposed remote service", "Attempt credential access", "Establish interactive access"]
        if "tls" in finding.title.lower() or "apache" in finding.title.lower():
            return ["Enumerate public-facing service", "Exploit weak or outdated application surface", "Pivot to internal assets"]
        if "log" in finding.title.lower():
            return ["Compromise asset", "Operate with reduced detection", "Delay incident response"]
        return ["Enumerate service", "Exploit weakness", "Expand access"]

    @staticmethod
    def _probable_techniques(finding: FindingRecord) -> list[str]:
        title = finding.title.lower()
        if "remote" in title:
            return ["T1021.001"]
        if "apache" in title or "tls" in title or "header" in title:
            return ["T1190"]
        if "log" in title:
            return ["T1562"]
        return []

    @staticmethod
    def _inferred_cves(finding: FindingRecord) -> list[str]:
        if "apache" in finding.title.lower():
            return ["CVE-2021-41773"]
        if "rdp" in finding.title.lower():
            return ["CVE-2019-0708"]
        return []
