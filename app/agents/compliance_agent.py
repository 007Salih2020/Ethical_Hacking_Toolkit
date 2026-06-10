from __future__ import annotations

from app.core.logging import audit_event, get_logger
from app.core.models import ComplianceAssessment, FindingRecord
from app.services.mapper import ControlMapper


class ComplianceAgent:
    def __init__(self) -> None:
        self.mapper = ControlMapper()
        self.logger = get_logger(self.__class__.__name__)

    def assess(self, findings: list[FindingRecord], framework: str | None = None) -> ComplianceAssessment:
        assessment = self.mapper.assess(findings, framework=framework)
        audit_event(
            self.logger,
            "compliance_assessment_completed",
            framework=assessment.framework,
            control_count=len(assessment.control_results),
        )
        return assessment
