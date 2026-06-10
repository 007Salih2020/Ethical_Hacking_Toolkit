from __future__ import annotations

import json
from pathlib import Path

from app.core.azure_openai import AzureOpenAIClient
from app.core.logging import audit_event, get_logger
from app.core.models import ComplianceAssessment, FindingRecord, PipelineRun, ReconResult, ReportArtifact, ScanResult
from app.services.report_generator import ReportGenerator


class ReportAgent:
    def __init__(self, azure_client: AzureOpenAIClient | None = None) -> None:
        self.azure_client = azure_client or AzureOpenAIClient()
        self.generator = ReportGenerator()
        self.logger = get_logger(self.__class__.__name__)

    async def build_pipeline_run(
        self,
        *,
        target: str,
        recon: ReconResult,
        assessment: ScanResult,
        compliance: ComplianceAssessment,
        threat_overview: str,
    ) -> PipelineRun:
        summary = await self.azure_client.generate_executive_summary(
            {
                "target": target,
                "recon_summary": recon.summary,
                "assessment_summary": assessment.summary,
                "finding_count": len(assessment.findings),
                "top_findings": [item.model_dump(mode="json") for item in assessment.findings[:3]],
                "compliance_summary": compliance.gap_summary,
            }
        )
        executive_summary = str(summary.get("executive_summary", "Executive summary unavailable."))
        run = PipelineRun(
            target=target,
            recon=recon,
            assessment=assessment,
            compliance=compliance,
            executive_summary=executive_summary,
            threat_overview=threat_overview,
        )
        audit_event(self.logger, "pipeline_run_built", target=target, finding_count=len(assessment.findings))
        return run

    def generate_reports(self, run: PipelineRun, formats: list[str] | None = None) -> list[ReportArtifact]:
        artifacts = self.generator.generate_reports(run, formats=formats)
        audit_event(self.logger, "reports_generated", artifact_count=len(artifacts), target=run.target)
        return artifacts

    def generate_from_findings(self, findings: list[FindingRecord], target: str = "imported-findings") -> PipelineRun:
        assessment = ScanResult(
            target=target,
            scan_type="full",
            findings=findings,
            summary=f"Imported {len(findings)} findings from serialized input.",
        )
        compliance = ComplianceAssessment(
            framework="ad-hoc",
            control_results=[],
            status_counts={},
            gap_summary="Compliance assessment was not re-run for the imported finding set.",
        )
        return PipelineRun(
            target=target,
            assessment=assessment,
            compliance=compliance,
            executive_summary="Report generated from existing findings input.",
            threat_overview="Threat enrichment was not re-run for the imported findings set.",
        )

    def load_run(self, path: str | Path) -> PipelineRun:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if isinstance(raw, dict) and "target" in raw:
            return PipelineRun.model_validate(raw)
        findings = [FindingRecord.model_validate(item) for item in raw]
        return self.generate_from_findings(findings)
