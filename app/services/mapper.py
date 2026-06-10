from __future__ import annotations

import json
from collections import Counter

from app.core.config import Settings, get_settings
from app.core.models import ComplianceAssessment, ComplianceMapping, ControlStatus, FindingRecord, Framework


class ControlMapper:
    status_order = {
        ControlStatus.FAIL: 4,
        ControlStatus.PARTIAL: 3,
        ControlStatus.PASS: 2,
        ControlStatus.NOT_ASSESSED: 1,
    }

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        with self.settings.control_mapping_path.open("r", encoding="utf-8") as handle:
            self.rulebook = json.load(handle)

    def map_finding(self, finding: FindingRecord) -> list[ComplianceMapping]:
        haystack = " ".join(
            [
                finding.title.lower(),
                finding.description.lower(),
                " ".join(tag.lower() for tag in finding.tags),
            ]
        )
        mappings: list[ComplianceMapping] = []
        for rule in self.rulebook.get("rules", []):
            if not any(keyword.lower() in haystack for keyword in rule.get("keywords", [])):
                continue
            for mapping in rule.get("mappings", []):
                mappings.append(
                    ComplianceMapping(
                        framework=Framework(mapping["framework"]),
                        control_id=mapping["control_id"],
                        control_title=mapping["control_title"],
                        status=ControlStatus(mapping["status"]),
                        rationale=mapping["rationale"],
                        remediation=mapping["remediation"],
                        evidence_links=[finding.finding_id],
                    )
                )
        finding.compliance_mappings = mappings
        finding.mitre_techniques = sorted(
            set(
                finding.mitre_techniques
                + [mapping.control_id for mapping in mappings if mapping.framework == Framework.MITRE]
            )
        )
        return mappings

    def assess(self, findings: list[FindingRecord], framework: str | None = None) -> ComplianceAssessment:
        aggregated: dict[tuple[Framework, str], ComplianceMapping] = {}

        for finding in findings:
            mappings = self.map_finding(finding)
            for mapping in mappings:
                if framework and mapping.framework.value != framework:
                    continue
                key = (mapping.framework, mapping.control_id)
                if key not in aggregated:
                    aggregated[key] = mapping
                    continue
                current = aggregated[key]
                if self.status_order[mapping.status] > self.status_order[current.status]:
                    current.status = mapping.status
                current.evidence_links = sorted(set(current.evidence_links + mapping.evidence_links))

        control_results = sorted(
            aggregated.values(),
            key=lambda item: (item.framework.value, item.control_id),
        )
        counts = Counter(result.status.value for result in control_results)
        selected_framework = framework or "all"
        gap_summary = (
            f"Control assessment for {selected_framework} produced {len(control_results)} mapped controls with "
            f"{counts.get('Fail', 0)} failures, {counts.get('Partial', 0)} partial results, and "
            f"{counts.get('Pass', 0)} passes."
        )
        return ComplianceAssessment(
            framework=selected_framework,
            control_results=control_results,
            status_counts=dict(counts),
            gap_summary=gap_summary,
        )
