from __future__ import annotations

from app.agents.compliance_agent import ComplianceAgent
from app.agents.recon_agent import ReconAgent
from app.agents.report_agent import ReportAgent
from app.agents.threat_agent import ThreatAgent
from app.agents.vuln_agent import VulnAgent
from app.core.azure_openai import AzureOpenAIClient
from app.core.models import PipelineRun, ScanType


class SecurityPipeline:
    def __init__(self) -> None:
        self.azure_client = AzureOpenAIClient()
        self.recon_agent = ReconAgent(self.azure_client)
        self.vuln_agent = VulnAgent()
        self.threat_agent = ThreatAgent(self.azure_client)
        self.compliance_agent = ComplianceAgent()
        self.report_agent = ReportAgent(self.azure_client)

    async def run(self, target: str, scan_type: ScanType = ScanType.FULL) -> PipelineRun:
        recon = await self.recon_agent.run(target=target)
        assessment = await self.vuln_agent.run(target=target, scan_type=scan_type)
        enriched_findings, threat_overview = await self.threat_agent.enrich(assessment.findings)
        assessment.findings = enriched_findings
        compliance = self.compliance_agent.assess(assessment.findings)
        return await self.report_agent.build_pipeline_run(
            target=target,
            recon=recon,
            assessment=assessment,
            compliance=compliance,
            threat_overview=threat_overview,
        )

    async def run_and_report(self, target: str, scan_type: ScanType = ScanType.FULL) -> PipelineRun:
        run = await self.run(target=target, scan_type=scan_type)
        artifacts = self.report_agent.generate_reports(run)
        run.report_artifacts = artifacts
        return run
