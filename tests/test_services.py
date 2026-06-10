from __future__ import annotations

import json

from app.agents.report_agent import ReportAgent
from app.core.config import get_settings
from app.core.models import FindingRecord
from app.services.mapper import ControlMapper
from app.services.report_generator import ReportGenerator
from app.services.risk_scoring import RiskScoringService


def test_control_mapper_matches_sample_findings(demo_settings) -> None:
    settings = get_settings()
    findings = [
        FindingRecord.model_validate(item)
        for item in json.loads(settings.sample_findings_path.read_text(encoding="utf-8"))
    ]
    assessment = ControlMapper().assess(findings)

    assert any(item.control_id == "A.12.4" for item in assessment.control_results)
    assert any(item.control_id == "A.8.20" for item in assessment.control_results)


def test_risk_scoring_orders_findings(demo_settings) -> None:
    settings = get_settings()
    findings = [
        FindingRecord.model_validate(item)
        for item in json.loads(settings.sample_findings_path.read_text(encoding="utf-8"))
    ]
    scored = RiskScoringService().prioritize(findings)

    assert scored[0].risk_score >= scored[-1].risk_score
    assert scored[0].severity.value in {"critical", "high"}


def test_report_generator_writes_expected_files(demo_settings) -> None:
    settings = get_settings()
    report_agent = ReportAgent()
    findings = [
        FindingRecord.model_validate(item)
        for item in json.loads(settings.sample_findings_path.read_text(encoding="utf-8"))
    ]
    run = report_agent.generate_from_findings(findings)
    artifacts = ReportGenerator().generate_reports(run)
    paths = {item.report_type: item.path for item in artifacts}

    assert "json" in paths
    assert "html" in paths
    assert "pdf" in paths
