from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from jinja2 import Template
from markdown import markdown
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.config import Settings, get_settings
from app.core.models import PipelineRun, ReportArtifact


HTML_TEMPLATE = Template(
    """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{{ title }}</title>
  <style>
    body { font-family: "Segoe UI", sans-serif; margin: 0; background: #0d1825; color: #f4f7fa; }
    .container { max-width: 1080px; margin: 0 auto; padding: 40px; }
    .hero { background: linear-gradient(135deg, #11263a, #1b3d59); padding: 24px; border-radius: 16px; margin-bottom: 24px; }
    .card { background: #11263a; border: 1px solid #22415b; border-radius: 16px; padding: 20px; margin-bottom: 20px; }
    h1, h2, h3 { color: #f9c76a; }
    table { border-collapse: collapse; width: 100%; margin: 16px 0; }
    th, td { border: 1px solid #36526a; padding: 10px; text-align: left; vertical-align: top; }
    th { background: #183149; }
    code { background: #0a111a; padding: 2px 6px; border-radius: 6px; }
    .footer { color: #b2bfd0; margin-top: 32px; font-size: 0.9rem; }
    a { color: #9ad6ff; }
  </style>
</head>
<body>
  <div class="container">
    <div class="hero">
      <h1>{{ title }}</h1>
      <p>{{ executive_summary }}</p>
    </div>
    <div class="card">{{ body | safe }}</div>
    <div class="footer">Authorized use only. Defensive security and compliance purposes only.</div>
  </div>
</body>
</html>
"""
)


class ReportGenerator:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.settings.ensure_runtime_dirs()

    def generate_reports(self, run: PipelineRun, formats: Iterable[str] | None = None) -> list[ReportArtifact]:
        requested = {item.lower() for item in (formats or ["all"])}
        if "all" in requested:
            requested = {"json", "markdown", "html", "pdf"}

        artifacts: list[ReportArtifact] = []
        findings_path = self.settings.report_output_dir / "findings.json"
        latest_run_path = self.settings.report_output_dir / "latest_run.json"
        findings = run.assessment.findings if run.assessment else []

        findings_path.write_text(
            json.dumps([item.model_dump(mode="json") for item in findings], indent=2),
            encoding="utf-8",
        )
        artifacts.append(ReportArtifact(report_type="json", path=str(findings_path)))

        markdown_text = self._build_markdown(run)
        if "markdown" in requested:
            markdown_path = self.settings.report_output_dir / "security_report.md"
            markdown_path.write_text(markdown_text, encoding="utf-8")
            artifacts.append(ReportArtifact(report_type="markdown", path=str(markdown_path)))

        html_text = self._build_html(run, markdown_text)
        if "html" in requested:
            html_path = self.settings.report_output_dir / "security_report.html"
            html_path.write_text(html_text, encoding="utf-8")
            artifacts.append(ReportArtifact(report_type="html", path=str(html_path)))

        if "pdf" in requested:
            pdf_path = self.settings.report_output_dir / "security_report.pdf"
            self._build_pdf(run, pdf_path)
            artifacts.append(ReportArtifact(report_type="pdf", path=str(pdf_path)))

        artifacts.append(ReportArtifact(report_type="run_json", path=str(latest_run_path)))
        run.report_artifacts = artifacts
        latest_run_path.write_text(json.dumps(run.model_dump(mode="json"), indent=2), encoding="utf-8")
        return artifacts

    def _build_markdown(self, run: PipelineRun) -> str:
        findings = run.assessment.findings if run.assessment else []
        compliance = run.compliance.control_results if run.compliance else []
        risk_lines = "\n".join(
            f"- `{finding.finding_id}` {finding.title} on `{finding.affected_asset}` "
            f"({finding.severity.value}, score {finding.risk_score:.1f})"
            for finding in findings
        )
        compliance_lines = "\n".join(
            f"- `{mapping.framework.value}` {mapping.control_id} {mapping.control_title}: "
            f"{mapping.status.value} - {mapping.rationale}"
            for mapping in compliance
        )
        appendix = "\n".join(
            f"### {finding.finding_id} - {finding.title}\n"
            f"- Severity: {finding.severity.value}\n"
            f"- Asset: `{finding.affected_asset}`\n"
            f"- Description: {finding.description}\n"
            f"- Recommendation: {finding.recommendation}\n"
            for finding in findings
        )
        return f"""# AegisAI Security Report

## Executive Summary

{run.executive_summary}

## Scope

- Target: `{run.target}`
- Generated At: `{run.generated_at.isoformat()}`
- Assessment Mode: safe orchestration with deterministic mock fallback

## Methodology

{run.methodology}

## Key Findings

{risk_lines or "- No findings recorded."}

## Threat Context

{run.threat_overview or "Threat narrative was not available."}

## Compliance Gaps

{compliance_lines or "- No compliance mappings were generated."}

## Recommended Actions

1. Restrict exposed remote administration paths and validate access control.
2. Patch or harden public-facing application services.
3. Centralize logs and prove monitoring coverage for high-risk assets.
4. Track remediation evidence and rerun validation scans.

## Appendix / Raw Findings

{appendix or "No appendix entries generated."}

## Disclaimer

Authorized use only. Defensive security and compliance purposes only.
"""

    def _build_html(self, run: PipelineRun, markdown_text: str) -> str:
        body = markdown(markdown_text, extensions=["tables", "fenced_code"])
        return HTML_TEMPLATE.render(
            title="AegisAI Security Report",
            executive_summary=run.executive_summary,
            body=body,
        )

    def _build_pdf(self, run: PipelineRun, output_path: Path) -> None:
        doc = SimpleDocTemplate(str(output_path), pagesize=A4)
        styles = getSampleStyleSheet()
        title_style = styles["Heading1"]
        heading_style = styles["Heading2"]
        body_style = styles["BodyText"]
        body_style.leading = 16
        bullet_style = ParagraphStyle(
            "BulletBody",
            parent=styles["BodyText"],
            leftIndent=12,
            bulletIndent=0,
            spaceAfter=8,
        )

        story = [
            Paragraph("AegisAI Security Report", title_style),
            Spacer(1, 12),
            Paragraph(run.executive_summary, body_style),
            Spacer(1, 18),
            Paragraph("Scope", heading_style),
            Paragraph(f"Target: {run.target}", body_style),
            Paragraph(f"Generated At: {run.generated_at.isoformat()}", body_style),
            Spacer(1, 18),
            Paragraph("Methodology", heading_style),
            Paragraph(run.methodology, body_style),
            Spacer(1, 18),
            Paragraph("Key Findings", heading_style),
        ]

        findings = run.assessment.findings if run.assessment else []
        if findings:
            data = [["ID", "Severity", "Asset", "Title", "Score"]]
            for finding in findings:
                data.append(
                    [
                        finding.finding_id,
                        finding.severity.value,
                        finding.affected_asset,
                        finding.title,
                        f"{finding.risk_score:.1f}",
                    ]
                )
            table = Table(data, repeatRows=1)
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#183149")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#36526A")),
                        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F6F9FC")),
                    ]
                )
            )
            story.append(table)
        else:
            story.append(Paragraph("No findings recorded.", body_style))

        story.extend(
            [
                Spacer(1, 18),
                Paragraph("Threat Context", heading_style),
                Paragraph(run.threat_overview or "Threat narrative unavailable.", body_style),
                Spacer(1, 18),
                Paragraph("Compliance Gaps", heading_style),
            ]
        )

        if run.compliance and run.compliance.control_results:
            for mapping in run.compliance.control_results:
                story.append(
                    Paragraph(
                        f"{mapping.framework.value} {mapping.control_id} {mapping.control_title}: "
                        f"{mapping.status.value}",
                        bullet_style,
                    )
                )
        else:
            story.append(Paragraph("No compliance mappings recorded.", body_style))

        story.extend(
            [
                Spacer(1, 18),
                Paragraph("Recommended Actions", heading_style),
                Paragraph("1. Restrict exposed remote administration services.", bullet_style),
                Paragraph("2. Patch and harden public-facing application services.", bullet_style),
                Paragraph("3. Centralize and review high-value security logs.", bullet_style),
                Paragraph("4. Validate remediation with repeat assessment.", bullet_style),
                Spacer(1, 18),
                Paragraph("Disclaimer", heading_style),
                Paragraph(
                    "Authorized use only. Defensive security and compliance purposes only.",
                    body_style,
                ),
            ]
        )
        doc.build(story)
