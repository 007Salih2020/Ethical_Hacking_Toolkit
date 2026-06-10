from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ExecutionMode(str, Enum):
    REAL = "real"
    SIMULATED = "simulated"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ScanType(str, Enum):
    PORTS = "ports"
    WEB = "web"
    CONFIG = "config"
    FULL = "full"


class AssetType(str, Enum):
    DOMAIN = "domain"
    IP = "ip"
    URL = "url"
    NETWORK = "network"
    HOST = "host"


class Framework(str, Enum):
    ISO27001 = "iso27001"
    NIST80053 = "nist80053"
    CIS = "cis"
    MITRE = "mitre"


class ControlStatus(str, Enum):
    PASS = "Pass"  # nosec B105 - control status label, not a credential
    FAIL = "Fail"
    PARTIAL = "Partial"
    NOT_ASSESSED = "Not Assessed"


class ToolExecution(BaseModel):
    tool_name: str
    mode: ExecutionMode
    command: list[str] = Field(default_factory=list)
    success: bool = True
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime = Field(default_factory=utc_now)
    metadata: dict[str, Any] = Field(default_factory=dict)
    stdout_excerpt: str | None = None
    stderr_excerpt: str | None = None


class ModuleRunResult(BaseModel):
    tool: ToolExecution
    payload: dict[str, Any] = Field(default_factory=dict)


class ServiceRecord(BaseModel):
    host: str
    port: int
    protocol: str = "tcp"
    service: str
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    tls_enabled: bool | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssetRecord(BaseModel):
    asset_type: AssetType
    primary_identifier: str
    ip_addresses: list[str] = Field(default_factory=list)
    subdomains: list[str] = Field(default_factory=list)
    services: list[ServiceRecord] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvidenceRecord(BaseModel):
    source: str
    description: str
    raw: dict[str, Any] = Field(default_factory=dict)


class ComplianceMapping(BaseModel):
    framework: Framework
    control_id: str
    control_title: str
    status: ControlStatus
    rationale: str
    remediation: str
    evidence_links: list[str] = Field(default_factory=list)
    mapping_confidence: float = 0.8


class ThreatContext(BaseModel):
    exposure_category: str
    narrative: str
    business_impact: str
    likely_attack_path: list[str] = Field(default_factory=list)
    probable_techniques: list[str] = Field(default_factory=list)
    cve_context: list[str] = Field(default_factory=list)
    remediation_priority: str
    ai_generated: bool = False


class FindingRecord(BaseModel):
    finding_id: str
    title: str
    severity: Severity
    category: str
    affected_asset: str
    description: str
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    recommendation: str
    source_tools: list[str] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    compliance_mappings: list[ComplianceMapping] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    threat_context: ThreatContext | None = None
    confidence: float = 0.8
    risk_score: float = 0.0


class ReconResult(BaseModel):
    target: str
    objective: str
    requested_modules: list[str] = Field(default_factory=list)
    executed_at: datetime = Field(default_factory=utc_now)
    tools: list[ToolExecution] = Field(default_factory=list)
    assets: list[AssetRecord] = Field(default_factory=list)
    services: list[ServiceRecord] = Field(default_factory=list)
    summary: str
    ai_recommendations: list[str] = Field(default_factory=list)


class ScanResult(BaseModel):
    target: str
    scan_type: ScanType
    executed_at: datetime = Field(default_factory=utc_now)
    tools: list[ToolExecution] = Field(default_factory=list)
    findings: list[FindingRecord] = Field(default_factory=list)
    summary: str


class ComplianceAssessment(BaseModel):
    framework: str
    control_results: list[ComplianceMapping] = Field(default_factory=list)
    status_counts: dict[str, int] = Field(default_factory=dict)
    gap_summary: str


class ReportArtifact(BaseModel):
    report_type: str
    path: str
    generated_at: datetime = Field(default_factory=utc_now)


class PipelineRun(BaseModel):
    target: str
    recon: ReconResult | None = None
    assessment: ScanResult | None = None
    compliance: ComplianceAssessment | None = None
    executive_summary: str = ""
    threat_overview: str = ""
    methodology: str = (
        "Safe orchestration of discovery, assessment, threat enrichment, control mapping, "
        "and reporting using real tools when available and deterministic mock outputs otherwise."
    )
    report_artifacts: list[ReportArtifact] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=utc_now)
