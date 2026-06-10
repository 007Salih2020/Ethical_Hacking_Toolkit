from __future__ import annotations

import asyncio

from app.core.logging import audit_event, get_logger
from app.core.models import ScanResult, ScanType
from app.modules.checkov_parser import CheckovParserModule
from app.modules.common import is_safe_target
from app.modules.lynis_parser import LynisParserModule
from app.modules.nmap_scan import NmapScanModule
from app.modules.nuclei_scan import NucleiScanModule
from app.modules.zap_api import ZAPApiModule
from app.services.normalizer import NormalizerService
from app.services.risk_scoring import RiskScoringService


class VulnAgent:
    def __init__(self) -> None:
        self.nmap = NmapScanModule()
        self.nuclei = NucleiScanModule()
        self.zap = ZAPApiModule()
        self.lynis = LynisParserModule()
        self.checkov = CheckovParserModule()
        self.normalizer = NormalizerService()
        self.risk_scoring = RiskScoringService()
        self.logger = get_logger(self.__class__.__name__)

    async def run(self, *, target: str, scan_type: ScanType = ScanType.FULL) -> ScanResult:
        if not is_safe_target(target):
            raise ValueError("Target contains unsupported shell characters.")

        tasks = []
        modules = self._module_plan(scan_type)
        if "nmap" in modules:
            tasks.append(self.nmap.run(target))
        if "nuclei" in modules:
            tasks.append(self.nuclei.run(target))
        if "zap" in modules:
            tasks.append(self.zap.run(target))
        if "lynis" in modules:
            local_target = "localhost" if target in {"localhost", "127.0.0.1", "local"} else target
            tasks.append(self.lynis.run(local_target))
        if "checkov" in modules:
            tasks.append(self.checkov.run(target))

        audit_event(self.logger, "scan_started", target=target, scan_type=scan_type.value, modules=modules)
        results = list(await asyncio.gather(*tasks))
        assessment = self.normalizer.normalize_scan(target=target, scan_type=scan_type, module_results=results)
        assessment.findings = self.risk_scoring.prioritize(assessment.findings)
        assessment.summary = (
            f"{assessment.summary} Highest risk score: "
            f"{assessment.findings[0].risk_score:.1f}" if assessment.findings else assessment.summary
        )
        audit_event(
            self.logger,
            "scan_completed",
            target=target,
            scan_type=scan_type.value,
            finding_count=len(assessment.findings),
        )
        return assessment

    @staticmethod
    def _module_plan(scan_type: ScanType) -> list[str]:
        if scan_type == ScanType.PORTS:
            return ["nmap"]
        if scan_type == ScanType.WEB:
            return ["nuclei", "zap"]
        if scan_type == ScanType.CONFIG:
            return ["lynis", "checkov"]
        return ["nmap", "nuclei", "zap", "lynis", "checkov"]
