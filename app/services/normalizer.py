from __future__ import annotations

from collections import defaultdict
from typing import Any

from app.core.models import (
    AssetRecord,
    AssetType,
    EvidenceRecord,
    FindingRecord,
    ModuleRunResult,
    ReconResult,
    ScanResult,
    ScanType,
    ServiceRecord,
    Severity,
)


class NormalizerService:
    def normalize_recon(
        self,
        *,
        target: str,
        objective: str,
        requested_modules: list[str],
        module_results: list[ModuleRunResult],
        ai_recommendations: list[str] | None = None,
    ) -> ReconResult:
        subdomains: set[str] = set()
        ip_addresses: set[str] = set()
        host_map: dict[str, set[str]] = defaultdict(set)
        services: list[ServiceRecord] = []

        for result in module_results:
            payload = result.payload
            if result.tool.tool_name == "theHarvester":
                subdomains.update(payload.get("subdomains", []))
                for host in payload.get("hosts", []):
                    hostname = host.get("host", "")
                    ip = host.get("ip", "")
                    if hostname:
                        host_map[hostname].add(ip)
                    if ip:
                        ip_addresses.add(ip)
            elif result.tool.tool_name == "amass":
                subdomains.update(payload.get("subdomains", []))
            elif result.tool.tool_name == "nmap":
                for service in payload.get("services", []):
                    service_record = ServiceRecord(**service)
                    services.append(service_record)
                    ip_addresses.add(service_record.host)
            elif result.tool.tool_name == "shodan":
                for match in payload.get("matches", []):
                    ip = match.get("ip_str")
                    if ip:
                        ip_addresses.add(ip)
                    for host in match.get("hostnames", []):
                        if ip:
                            host_map[host].add(ip)
                        subdomains.add(host)
            elif result.tool.tool_name == "censys":
                for host in payload.get("hosts", []):
                    ip = host.get("ip")
                    if ip:
                        ip_addresses.add(ip)

        assets: list[AssetRecord] = []
        if any(char.isalpha() for char in target):
            assets.append(
                AssetRecord(
                    asset_type=AssetType.DOMAIN,
                    primary_identifier=target,
                    ip_addresses=sorted(ip_addresses),
                    subdomains=sorted(subdomains),
                    services=[service for service in services if service.host in ip_addresses],
                    metadata={"objective": objective},
                )
            )

        for host, ips in sorted(host_map.items()):
            assets.append(
                AssetRecord(
                    asset_type=AssetType.HOST,
                    primary_identifier=host,
                    ip_addresses=sorted(ip for ip in ips if ip),
                    services=[service for service in services if service.host in ips],
                )
            )

        summary = (
            f"Recon completed for {target}. Identified {len(subdomains)} subdomains, "
            f"{len(ip_addresses)} IPs, and {len(services)} observed services."
        )
        return ReconResult(
            target=target,
            objective=objective,
            requested_modules=requested_modules,
            tools=[result.tool for result in module_results],
            assets=assets,
            services=services,
            summary=summary,
            ai_recommendations=ai_recommendations or [],
        )

    def normalize_scan(
        self,
        *,
        target: str,
        scan_type: ScanType,
        module_results: list[ModuleRunResult],
    ) -> ScanResult:
        findings: list[FindingRecord] = []
        sequence = 1

        for result in module_results:
            if result.tool.tool_name == "nmap":
                for service in result.payload.get("services", []):
                    finding = self._nmap_service_to_finding(service, sequence)
                    if finding:
                        findings.append(finding)
                        sequence += 1
            elif result.tool.tool_name == "nuclei":
                for item in result.payload.get("findings", []):
                    findings.append(self._web_finding_to_record(item, sequence, "nuclei"))
                    sequence += 1
            elif result.tool.tool_name == "zap":
                for alert in result.payload.get("alerts", []):
                    findings.append(self._zap_alert_to_record(alert, sequence))
                    sequence += 1
            elif result.tool.tool_name == "lynis":
                for item in result.payload.get("findings", []):
                    findings.append(self._config_finding_to_record(item, sequence, "lynis"))
                    sequence += 1
            elif result.tool.tool_name == "checkov":
                for item in result.payload.get("findings", []):
                    findings.append(self._config_finding_to_record(item, sequence, "checkov"))
                    sequence += 1

        findings = self._deduplicate_findings(findings)
        summary = f"Assessment completed for {target} with {len(findings)} normalized findings."
        return ScanResult(
            target=target,
            scan_type=scan_type,
            tools=[result.tool for result in module_results],
            findings=findings,
            summary=summary,
        )

    @staticmethod
    def _severity(value: str) -> Severity:
        normalized = value.strip().lower()
        if normalized not in Severity._value2member_map_:
            return Severity.MEDIUM
        return Severity(normalized)

    def _nmap_service_to_finding(self, service: dict[str, Any], sequence: int) -> FindingRecord | None:
        port = int(service.get("port", 0))
        service_name = str(service.get("service", "")).lower()
        if port == 3389 or "wbt" in service_name or "rdp" in service_name:
            return FindingRecord(
                finding_id=f"FND-{sequence:04d}",
                title="Exposed Remote Desktop Service",
                severity=Severity.HIGH,
                category="network",
                affected_asset=f"{service.get('host')}:{port}",
                description=(
                    "Remote Desktop exposure increases the likelihood of credential attack and lateral movement "
                    "if not strictly restricted."
                ),
                evidence=[
                    EvidenceRecord(
                        source="nmap",
                        description="Detected open remote administration service.",
                        raw=service,
                    )
                ],
                recommendation="Restrict remote administration to bastion or VPN access and require MFA and logging.",
                source_tools=["nmap"],
                tags=["rdp", "remote administration", "external exposure"],
                references=["https://attack.mitre.org/techniques/T1021/001/"],
                mitre_techniques=["T1021.001"],
            )
        return None

    def _web_finding_to_record(self, item: dict[str, Any], sequence: int, source: str) -> FindingRecord:
        title = str(item.get("title", "Web Finding"))
        severity = self._severity(str(item.get("severity", "medium")))
        return FindingRecord(
            finding_id=f"FND-{sequence:04d}",
            title=title,
            severity=severity,
            category="web" if "tls" in title.lower() or "header" in title.lower() else "patching",
            affected_asset=str(item.get("asset", "unknown")),
            description=str(item.get("description", "Web security issue detected.")),
            evidence=[
                EvidenceRecord(
                    source=source,
                    description=f"{source} identified the issue.",
                    raw=item,
                )
            ],
            recommendation=self._recommendation_from_title(title),
            source_tools=[source],
            cves=[str(cve) for cve in item.get("cves", [])],
            references=[str(reference) for reference in item.get("references", [])],
            tags=[str(tag) for tag in item.get("tags", [])],
            mitre_techniques=["T1190"] if source == "nuclei" else [],
        )

    def _zap_alert_to_record(self, alert: dict[str, Any], sequence: int) -> FindingRecord:
        title = str(alert.get("alert", "ZAP Alert"))
        risk = str(alert.get("risk", "Medium")).lower()
        severity = self._severity(risk)
        return FindingRecord(
            finding_id=f"FND-{sequence:04d}",
            title=title,
            severity=severity,
            category="web",
            affected_asset=str(alert.get("url", "unknown")),
            description=str(alert.get("description", "Web application issue detected by ZAP.")),
            evidence=[EvidenceRecord(source="zap", description="ZAP alert record.", raw=alert)],
            recommendation=self._recommendation_from_title(title),
            source_tools=["zap"],
            tags=["security headers", "web hardening"],
        )

    def _config_finding_to_record(self, item: dict[str, Any], sequence: int, source: str) -> FindingRecord:
        title = str(item.get("title", "Configuration Finding"))
        severity = self._severity(str(item.get("severity", "high")))
        category = "logging" if "log" in title.lower() or "log" in str(item.get("description", "")).lower() else "config"
        return FindingRecord(
            finding_id=f"FND-{sequence:04d}",
            title=title,
            severity=severity,
            category=category,
            affected_asset=str(item.get("asset", "unknown")),
            description=str(item.get("description", "Configuration issue detected.")),
            evidence=[EvidenceRecord(source=source, description=f"{source} reported the issue.", raw=item)],
            recommendation=str(item.get("recommendation", self._recommendation_from_title(title))),
            source_tools=[source],
            tags=self._tags_from_text(title, str(item.get("description", ""))),
        )

    @staticmethod
    def _recommendation_from_title(title: str) -> str:
        lowered = title.lower()
        if "tls" in lowered or "cipher" in lowered:
            return "Disable weak ciphers and older TLS versions, then validate with a transport security scan."
        if "apache" in lowered or "outdated" in lowered:
            return "Upgrade the affected service to a supported version and validate the final package level."
        if "header" in lowered:
            return "Apply a hardened header baseline and verify browser protections in a follow-up scan."
        if "log" in lowered:
            return "Enable centralized logging and verify monitoring ownership, retention, and alert coverage."
        if "rdp" in lowered or "remote desktop" in lowered:
            return "Restrict access to approved administrative pathways and enforce MFA."
        return "Review the finding, apply compensating controls or remediation, and validate closure with rescanning."

    @staticmethod
    def _tags_from_text(title: str, description: str) -> list[str]:
        text = f"{title} {description}".lower()
        tags: list[str] = []
        for tag, keywords in {
            "logging": ["log", "siem", "monitoring"],
            "ai": ["ai", "llm", "model"],
            "rdp": ["rdp", "remote desktop"],
            "iac": ["terraform", "iac", "security group"],
            "tls": ["tls", "cipher", "ssl"],
        }.items():
            if any(keyword in text for keyword in keywords):
                tags.append(tag)
        return tags

    @staticmethod
    def _deduplicate_findings(findings: list[FindingRecord]) -> list[FindingRecord]:
        seen: set[tuple[str, str]] = set()
        deduplicated: list[FindingRecord] = []
        for finding in findings:
            key = (finding.title, finding.affected_asset)
            if key not in seen:
                seen.add(key)
                deduplicated.append(finding)
        return deduplicated
