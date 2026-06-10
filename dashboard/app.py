from __future__ import annotations

import asyncio
from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from app.agents.report_agent import ReportAgent
from app.core.config import get_settings
from app.core.models import PipelineRun, ScanType
from app.services.pipeline import SecurityPipeline


settings = get_settings()


def _inject_styles() -> None:
    st.markdown(
        """
        <style>
            .hero-card {
                background: linear-gradient(135deg, rgba(18, 38, 58, 0.95), rgba(27, 61, 89, 0.95));
                border: 1px solid rgba(231, 179, 74, 0.25);
                border-radius: 18px;
                padding: 1.5rem;
                margin-bottom: 1rem;
            }
            .metric-card {
                background: rgba(17, 38, 58, 0.9);
                border: 1px solid rgba(54, 82, 106, 0.8);
                border-radius: 18px;
                padding: 1rem;
            }
            .disclaimer {
                background: rgba(231, 179, 74, 0.12);
                border-left: 4px solid #E7B34A;
                padding: 0.85rem 1rem;
                border-radius: 12px;
                margin-bottom: 1rem;
            }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _load_latest_run() -> PipelineRun | None:
    latest_path = settings.report_output_dir / "latest_run.json"
    if latest_path.exists():
        return ReportAgent().load_run(latest_path)
    return None


def _run_pipeline(target: str, scan_type: ScanType) -> PipelineRun:
    return asyncio.run(SecurityPipeline().run_and_report(target, scan_type))


def _bootstrap_demo() -> None:
    if "current_run" not in st.session_state:
        existing = _load_latest_run()
        if existing:
            st.session_state["current_run"] = existing
            return
        with st.spinner("Generating demo dataset for first launch..."):
            st.session_state["current_run"] = _run_pipeline("demo.internal", ScanType.FULL)


def _render_overview(run: PipelineRun) -> None:
    findings = run.assessment.findings if run.assessment else []
    critical_high = [item for item in findings if item.severity.value in {"critical", "high"}]
    controls_failed = run.compliance.status_counts.get("Fail", 0) if run.compliance else 0

    st.markdown('<div class="hero-card">', unsafe_allow_html=True)
    st.title("AegisAI SecOps Orchestrator")
    st.write(run.executive_summary)
    st.markdown("</div>", unsafe_allow_html=True)

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Findings", len(findings))
    col2.metric("Critical / High", len(critical_high))
    col3.metric("Failed Controls", controls_failed)
    col4.metric("Artifacts", len(run.report_artifacts))

    left, right = st.columns([1.2, 1.0])
    with left:
        st.subheader("Threat Overview")
        st.write(run.threat_overview or "No threat overview available.")
    with right:
        st.subheader("Assessment Summary")
        st.write(run.assessment.summary if run.assessment else "No assessment summary available.")
        st.subheader("Recon Summary")
        st.write(run.recon.summary if run.recon else "No recon summary available.")


def _render_run_assessment(run: PipelineRun | None) -> None:
    st.subheader("Launch Assessment")
    with st.form("run_assessment_form", clear_on_submit=False):
        target = st.text_input("Target", value=run.target if run else "demo.internal")
        scan_type = st.selectbox(
            "Scan Type",
            options=[item.value for item in ScanType],
            index=3,
        )
        submitted = st.form_submit_button("Run Pipeline")
    if submitted:
        with st.spinner("Running full defensive pipeline..."):
            st.session_state["current_run"] = _run_pipeline(target, ScanType(scan_type))
        st.success("Pipeline completed.")
        st.rerun()


def _render_findings(run: PipelineRun) -> None:
    st.subheader("Findings")
    findings = run.assessment.findings if run.assessment else []
    if not findings:
        st.info("No findings are available.")
        return

    severity_filter = st.multiselect(
        "Severity Filter",
        options=sorted({item.severity.value for item in findings}),
        default=sorted({item.severity.value for item in findings}),
    )
    filtered = [item for item in findings if item.severity.value in severity_filter]
    frame = pd.DataFrame(
        [
            {
                "ID": item.finding_id,
                "Severity": item.severity.value,
                "Asset": item.affected_asset,
                "Title": item.title,
                "Risk Score": item.risk_score,
                "Category": item.category,
            }
            for item in filtered
        ]
    )
    st.dataframe(frame, use_container_width=True, hide_index=True)

    selected_id = st.selectbox("Inspect Finding", options=[item.finding_id for item in filtered])
    selected = next(item for item in filtered if item.finding_id == selected_id)
    st.markdown(f"### {selected.title}")
    st.write(selected.description)
    st.write(f"Recommendation: {selected.recommendation}")
    if selected.threat_context:
        st.write(f"Threat narrative: {selected.threat_context.narrative}")


def _render_compliance(run: PipelineRun) -> None:
    st.subheader("Compliance Mapping")
    if not run.compliance or not run.compliance.control_results:
        st.info("Compliance mappings are not available.")
        return
    st.write(run.compliance.gap_summary)
    frame = pd.DataFrame(
        [
            {
                "Framework": item.framework.value,
                "Control ID": item.control_id,
                "Title": item.control_title,
                "Status": item.status.value,
                "Evidence": ", ".join(item.evidence_links),
            }
            for item in run.compliance.control_results
        ]
    )
    st.dataframe(frame, use_container_width=True, hide_index=True)


def _render_reports(run: PipelineRun) -> None:
    st.subheader("Reports")
    if not run.report_artifacts:
        st.info("No report artifacts are available yet.")
        return

    for artifact in run.report_artifacts:
        artifact_path = Path(artifact.path)
        if artifact_path.exists():
            st.download_button(
                label=f"Download {artifact.report_type}",
                data=artifact_path.read_bytes(),
                file_name=artifact_path.name,
                mime="application/octet-stream",
            )

    html_artifact = next((item for item in run.report_artifacts if item.report_type == "html"), None)
    if html_artifact and Path(html_artifact.path).exists():
        html_body = Path(html_artifact.path).read_text(encoding="utf-8")
        components.html(html_body, height=900, scrolling=True)
    else:
        st.info("HTML report not generated yet.")


def main() -> None:
    st.set_page_config(page_title="AegisAI SecOps Orchestrator", layout="wide")
    _inject_styles()
    _bootstrap_demo()

    current_run: PipelineRun = st.session_state["current_run"]
    st.sidebar.markdown(
        '<div class="disclaimer">Authorized use only. Defensive security and compliance purposes only.</div>',
        unsafe_allow_html=True,
    )
    st.sidebar.write(f"Output directory: `{settings.report_output_dir}`")
    if st.sidebar.button("Reload latest output from disk"):
        latest = _load_latest_run()
        if latest:
            st.session_state["current_run"] = latest
            st.rerun()

    page = st.sidebar.radio("Page", ["Overview", "Run Assessment", "Findings", "Compliance", "Reports"])

    if page == "Overview":
        _render_overview(current_run)
    elif page == "Run Assessment":
        _render_run_assessment(current_run)
    elif page == "Findings":
        _render_findings(current_run)
    elif page == "Compliance":
        _render_compliance(current_run)
    else:
        _render_reports(current_run)


if __name__ == "__main__":
    main()
