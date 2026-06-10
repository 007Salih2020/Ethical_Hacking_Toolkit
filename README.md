# AegisAI-SecOps-Orchestrator

AegisAI-SecOps-Orchestrator is a defensive security orchestration platform for authorized internal security assessments. It combines discovery, safe scanning wrappers, CTI-style enrichment, compliance mapping, executive reporting, and Azure OpenAI-assisted narrative generation in a single Python 3.11 codebase with a Typer CLI and Streamlit web UI.

## Authorized Use Only

This repository is for defensive security and compliance purposes only.

- Only run it against assets you own or are explicitly authorized to assess.
- It is intended for lab, internal, and sanctioned enterprise environments.
- It does not implement exploit chains, payload delivery, credential theft, or unauthorized intrusion workflows.

## What It Demonstrates

- Attack surface visibility with structured discovery outputs
- Safe orchestration around common security tools with deterministic simulation mode
- Azure OpenAI integration for executive summaries, risk narratives, and remediation guidance
- Compliance mapping across ISO/IEC 27001, NIST 800-53, CIS Controls, and MITRE ATT&CK
- CISO-ready reporting in JSON, Markdown, HTML, and PDF
- Docker, CI, tests, and a Streamlit UI suitable for local demo and later Azure hosting

## Architecture

```mermaid
flowchart TD
    A[CLI / Streamlit UI] --> B[Security Pipeline Orchestrator]
    B --> C[Discovery Layer]
    B --> D[Assessment Layer]
    B --> E[Threat Context Layer]
    B --> F[Compliance Mapping Layer]
    B --> G[Reporting Layer]
    C --> H[theHarvester / Amass / Nmap / Shodan / Censys]
    D --> I[Nmap / Nuclei / ZAP / Lynis / Checkov]
    E --> J[Heuristic CVE + MITRE + Azure OpenAI Narrative]
    F --> K[ISO 27001 / NIST 800-53 / CIS / MITRE]
    G --> L[findings.json / Markdown / HTML / PDF / UI]
```

## Quick Start

### Local Python

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python cli.py pipeline --target demo.internal --type full
./start.sh
```

### Docker Compose

```bash
docker-compose up --build
```

Then open `http://localhost:8501`.

The Streamlit UI auto-loads a demo dataset on first launch in `DEMO_MODE=true`, so the project is runnable without external scanners or Azure credentials.

## CLI Examples

```bash
python cli.py recon --domain demo.internal --output json
python cli.py scan --target 10.10.20.0/24 --type full
python cli.py threat-intel --input outputs/findings.json
python cli.py compliance --input outputs/findings.json --framework iso27001
python cli.py report --format pdf --input outputs/latest_run.json
python cli.py pipeline --target demo.internal --type full
```

## Streamlit Web App

The web UI is exposed through `ui.py` and backed by `dashboard/app.py`.

- `./start.sh` clears Python and Streamlit caches, frees the target port when possible, and starts Streamlit.
- The UI can launch a full simulated assessment, review findings, inspect compliance gaps, and render the latest HTML report.
- This structure is intentionally ready for later Azure App Service, Azure Container Apps, or Azure Container Registry deployment.

## Why Direct Azure OpenAI Instead of LangChain

This implementation uses the direct `openai` Azure client on purpose.

- The workflow is tool-light and deterministic, so LangChain would add abstraction without much benefit at this stage.
- Direct SDK use is easier to audit for enterprise security reviews and aligns better with controlled prompts, structured JSON responses, and explicit retry behavior.
- If you later add document retrieval, memory, or multi-step agent routing, LangChain or Semantic Kernel becomes more compelling. For the current platform, the direct client is the lower-risk choice.

## Azure Integration Notes

Live Azure tenant integration is environment-specific. Where tenant-specific configuration would otherwise be required, this repository uses realistic abstractions and mock-safe fallbacks:

- Azure OpenAI calls are real when the required environment variables are present.
- If Azure OpenAI is not configured, the application returns deterministic simulated reasoning and explicitly labels it as AI-generated mock output.
- External scanners and APIs fall back to recorded mock outputs when unavailable or when `DEMO_MODE=true`.

## CISO Walkthrough

### Problem This Solves

A new CISO usually wants to know whether a platform can do more than produce raw findings. This project demonstrates that the security team can:

- identify exposed services and configuration issues
- explain business impact in plain language
- map technical issues to control obligations
- keep an auditable record of what the platform did and why

### ISO/IEC 27001 A.12.4 Logging and Monitoring

For exact control language context: ISO/IEC 27001:2013 Annex A.12.4 is the logging and monitoring control family.

This project supports that objective in concrete ways:

- Every module execution is logged with tool name, execution mode, command intent, and success state through structured application logging.
- Simulated runs are clearly labeled, which prevents false assurance during demos and preserves audit integrity.
- Findings and reports preserve evidence lineage so an auditor can trace a conclusion back to the tool output or simulated artifact that produced it.
- The reporting layer produces JSON and human-readable reports that can be retained as security monitoring evidence.
- The included Lynis and config-style mock findings explicitly surface logging gaps such as absent forwarding or inadequate monitoring coverage.

### ISO/IEC 27001 A.5.1 Policies for Information Security Applied to AI Governance

For exact control language context: ISO/IEC 27001:2022 Annex A.5.1 is `Policies for information security`. In this repository, that control is used to demonstrate enterprise policy enforcement for AI usage in security operations.

This project supports that objective by design:

- The README, CLI help, and UI repeatedly state authorized-use boundaries for defensive security only.
- AI-generated outputs are labeled as AI-assisted, not authoritative fact, which supports safe operating procedures and review requirements.
- Prompts and Azure OpenAI behavior are centralized in code, allowing policy review instead of uncontrolled prompt sprawl.
- Secrets are sourced from environment variables only, supporting policy-based handling of AI service credentials.
- The compliance mapper includes governance-oriented mappings so teams can show how AI usage expectations are tied back to a formal policy control.

### Why That Matters to a CISO

The platform does not stop at “we scanned a host.” It shows:

- what was observed
- why it matters
- which control families are implicated
- what to do next
- what evidence exists for audit and leadership review

## Output Artifacts

The reporting pipeline generates:

- `outputs/findings.json`
- `outputs/latest_run.json`
- `outputs/security_report.md`
- `outputs/security_report.html`
- `outputs/security_report.pdf`

## Repo Layout

```text
.
├── README.md
├── .env.example
├── .env
├── requirements.txt
├── Makefile
├── Dockerfile
├── docker-compose.yml
├── cli.py
├── ui.py
├── start.sh
├── app/
├── dashboard/
├── outputs/
├── tests/
└── .github/workflows/secops-ci.yml
```

## Demo Workflow

1. Run `python cli.py pipeline --target demo.internal --type full`.
2. Review the generated findings table and exported artifacts.
3. Launch `./start.sh` and open the dashboard.
4. Walk the CISO through exposure, threat narrative, compliance impact, and the final PDF report.

## Example Screenshots

Add screenshots here after running the app locally:

- CLI summary
- Findings dashboard
- Compliance page
- Rendered HTML report

## Testing and Quality

```bash
make lint
make security
make test
```

The CI workflow runs Ruff, Bandit, pytest, and Docker build validation.
