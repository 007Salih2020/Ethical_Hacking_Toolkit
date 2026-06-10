from __future__ import annotations

import asyncio
import json
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from app.agents.compliance_agent import ComplianceAgent
from app.agents.recon_agent import ReconAgent
from app.agents.report_agent import ReportAgent
from app.agents.threat_agent import ThreatAgent
from app.agents.vuln_agent import VulnAgent
from app.core.logging import setup_logging
from app.core.models import ComplianceAssessment, FindingRecord, PipelineRun, ScanType
from app.services.pipeline import SecurityPipeline

DISCLAIMER = (
    "Authorized use only. Defensive security and compliance workflows only. "
    "Run only against assets you own or are explicitly permitted to assess."
)

app = typer.Typer(
    help=f"{DISCLAIMER}\n\nAegisAI-SecOps-Orchestrator CLI",
    no_args_is_help=True,
    rich_markup_mode="rich",
)
console = Console()


def _load_findings(path: Path) -> list[FindingRecord]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [FindingRecord.model_validate(item) for item in data]


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


def _findings_table(findings: list[FindingRecord]) -> Table:
    table = Table(title="Normalized Findings", show_lines=False)
    table.add_column("ID")
    table.add_column("Severity")
    table.add_column("Asset")
    table.add_column("Title")
    table.add_column("Score", justify="right")
    for finding in findings:
        table.add_row(
            finding.finding_id,
            finding.severity.value,
            finding.affected_asset,
            finding.title,
            f"{finding.risk_score:.1f}",
        )
    return table


def _compliance_table(assessment: ComplianceAssessment) -> Table:
    table = Table(title=f"Compliance Mapping ({assessment.framework})", show_lines=False)
    table.add_column("Framework")
    table.add_column("Control")
    table.add_column("Title")
    table.add_column("Status")
    table.add_column("Evidence")
    for mapping in assessment.control_results:
        table.add_row(
            mapping.framework.value,
            mapping.control_id,
            mapping.control_title,
            mapping.status.value,
            ", ".join(mapping.evidence_links),
        )
    return table


def _artifact_table(run: PipelineRun) -> Table:
    table = Table(title="Generated Artifacts")
    table.add_column("Type")
    table.add_column("Path")
    for artifact in run.report_artifacts:
        table.add_row(artifact.report_type, artifact.path)
    return table


@app.callback()
def main() -> None:
    setup_logging()


@app.command()
def recon(
    domain: str | None = typer.Option(None, "--domain", help="Target domain."),
    ip: str | None = typer.Option(None, "--ip", help="Target IP or CIDR."),
    output: str = typer.Option("json", "--output", help="Output format: json or table."),
) -> None:
    """Run safe discovery modules with simulated fallback support."""
    target = domain or ip
    if not target:
        raise typer.BadParameter("Provide either --domain or --ip.")

    console.print(Panel(DISCLAIMER, title="Use Restriction"))
    with console.status("[bold cyan]Running recon modules...[/bold cyan]"):
        result = asyncio.run(ReconAgent().run(target=target))

    output_path = Path("outputs/recon.json")
    _write_json(output_path, result.model_dump(mode="json"))
    console.print(Panel(result.summary, title="Recon Summary"))

    assets_table = Table(title="Discovered Assets")
    assets_table.add_column("Asset")
    assets_table.add_column("Type")
    assets_table.add_column("IPs")
    assets_table.add_column("Subdomains")
    for asset in result.assets:
        assets_table.add_row(
            asset.primary_identifier,
            asset.asset_type.value,
            ", ".join(asset.ip_addresses),
            ", ".join(asset.subdomains[:5]),
        )
    console.print(assets_table)
    if output.lower() == "json":
        console.print(f"[green]Saved recon output to[/green] {output_path}")


@app.command()
def scan(
    target: str = typer.Option(..., "--target", help="Target host, URL, network, or local path."),
    type: ScanType = typer.Option(ScanType.FULL, "--type", help="Scan type."),
) -> None:
    """Run safe authorized assessment orchestration."""
    console.print(Panel(DISCLAIMER, title="Use Restriction"))
    with console.status("[bold cyan]Running assessment modules...[/bold cyan]"):
        result = asyncio.run(VulnAgent().run(target=target, scan_type=type))

    output_path = Path("outputs/findings.json")
    _write_json(output_path, [item.model_dump(mode="json") for item in result.findings])
    console.print(Panel(result.summary, title="Assessment Summary"))
    console.print(_findings_table(result.findings))
    console.print(f"[green]Saved findings to[/green] {output_path}")


@app.command("threat-intel")
def threat_intel(
    input: Path = typer.Option(..., "--input", exists=True, file_okay=True, dir_okay=False),
) -> None:
    """Enrich normalized findings with CTI-style narrative and attack interpretation."""
    findings = _load_findings(input)
    with console.status("[bold cyan]Enriching findings with threat context...[/bold cyan]"):
        enriched, narrative = asyncio.run(ThreatAgent().enrich(findings))

    output_path = Path("outputs/threat_enriched_findings.json")
    _write_json(output_path, [item.model_dump(mode="json") for item in enriched])
    console.print(Panel(narrative, title="Threat Overview"))
    console.print(_findings_table(enriched))
    console.print(f"[green]Saved enriched findings to[/green] {output_path}")


@app.command()
def compliance(
    input: Path = typer.Option(..., "--input", exists=True, file_okay=True, dir_okay=False),
    framework: str = typer.Option("iso27001", "--framework", help="Framework: iso27001, nist80053, cis, or all."),
) -> None:
    """Map findings to control frameworks and produce a gap summary."""
    findings = _load_findings(input)
    selected_framework = None if framework.lower() == "all" else framework.lower()
    assessment = ComplianceAgent().assess(findings, framework=selected_framework)
    output_path = Path(f"outputs/compliance_{framework.lower()}.json")
    _write_json(output_path, assessment.model_dump(mode="json"))
    console.print(Panel(assessment.gap_summary, title="Compliance Summary"))
    console.print(_compliance_table(assessment))
    console.print(f"[green]Saved compliance output to[/green] {output_path}")


@app.command()
def report(
    input: Path = typer.Option(..., "--input", exists=True, file_okay=True, dir_okay=False),
    format: str = typer.Option("all", "--format", help="json, markdown, html, pdf, or all."),
) -> None:
    """Generate reporting artifacts from an existing run file or findings set."""
    agent = ReportAgent()
    run = agent.load_run(input)
    formats = [format.lower()]
    run.report_artifacts = agent.generate_reports(run, formats=formats)
    console.print(_artifact_table(run))


@app.command()
def pipeline(
    target: str = typer.Option("demo.internal", "--target", help="Target host, domain, network, or path."),
    type: ScanType = typer.Option(ScanType.FULL, "--type", help="Pipeline assessment type."),
    report_format: str = typer.Option("all", "--report-format", help="all, markdown, html, pdf, or json."),
) -> None:
    """Run recon, assessment, threat enrichment, compliance mapping, and report generation."""
    console.print(Panel(DISCLAIMER, title="Use Restriction"))

    recon_agent = ReconAgent()
    vuln_agent = VulnAgent()
    threat_agent = ThreatAgent()
    compliance_agent = ComplianceAgent()
    report_agent = ReportAgent()

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as progress:
        task = progress.add_task("Starting pipeline", total=5)
        recon = asyncio.run(recon_agent.run(target=target))
        progress.update(task, advance=1, description="Recon complete")

        assessment = asyncio.run(vuln_agent.run(target=target, scan_type=type))
        progress.update(task, advance=1, description="Assessment complete")

        enriched_findings, threat_overview = asyncio.run(threat_agent.enrich(assessment.findings))
        assessment.findings = enriched_findings
        progress.update(task, advance=1, description="Threat enrichment complete")

        compliance_assessment = compliance_agent.assess(assessment.findings)
        progress.update(task, advance=1, description="Compliance mapping complete")

        run = asyncio.run(
            report_agent.build_pipeline_run(
                target=target,
                recon=recon,
                assessment=assessment,
                compliance=compliance_assessment,
                threat_overview=threat_overview,
            )
        )
        formats = [report_format.lower()]
        run.report_artifacts = report_agent.generate_reports(run, formats=formats)
        progress.update(task, advance=1, description="Reports generated")

    console.print(Panel(run.executive_summary, title="Executive Summary"))
    console.print(_findings_table(run.assessment.findings if run.assessment else []))
    if run.compliance:
        console.print(_compliance_table(run.compliance))
    console.print(_artifact_table(run))


@app.command()
def web_demo() -> None:
    """Generate a demo run so the Streamlit UI has fresh content."""
    run = asyncio.run(SecurityPipeline().run_and_report("demo.internal", ScanType.FULL))
    console.print(Panel(run.executive_summary, title="Demo Run Ready"))
    console.print(_artifact_table(run))


if __name__ == "__main__":
    app()
