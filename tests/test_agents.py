from __future__ import annotations

import pytest

from app.agents.compliance_agent import ComplianceAgent
from app.agents.recon_agent import ReconAgent
from app.agents.threat_agent import ThreatAgent
from app.agents.vuln_agent import VulnAgent
from app.core.models import ScanType
from app.services.pipeline import SecurityPipeline


@pytest.mark.asyncio
async def test_agents_produce_recon_and_findings(demo_settings) -> None:
    recon = await ReconAgent().run(target="demo.internal")
    assessment = await VulnAgent().run(target="demo.internal", scan_type=ScanType.FULL)

    assert recon.assets
    assert assessment.findings
    assert assessment.findings[0].risk_score >= assessment.findings[-1].risk_score


@pytest.mark.asyncio
async def test_threat_and_compliance_enrichment(demo_settings) -> None:
    assessment = await VulnAgent().run(target="demo.internal", scan_type=ScanType.FULL)
    findings, overview = await ThreatAgent().enrich(assessment.findings)
    compliance = ComplianceAgent().assess(findings)

    assert overview
    assert all(item.threat_context is not None for item in findings)
    assert compliance.control_results


@pytest.mark.asyncio
async def test_full_pipeline_generates_report_artifacts(demo_settings) -> None:
    run = await SecurityPipeline().run_and_report("demo.internal", ScanType.FULL)

    assert run.executive_summary
    assert run.assessment is not None
    assert run.compliance is not None
    assert any(item.report_type == "pdf" for item in run.report_artifacts)
