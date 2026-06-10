from __future__ import annotations

import asyncio
import ipaddress

from app.core.azure_openai import AzureOpenAIClient
from app.core.logging import audit_event, get_logger
from app.core.models import ModuleRunResult, ReconResult
from app.modules.amass import AmassModule
from app.modules.censys_lookup import CensysLookupModule
from app.modules.harvester import HarvesterModule
from app.modules.nmap_scan import NmapScanModule
from app.modules.shodan_lookup import ShodanLookupModule
from app.modules.common import is_safe_target
from app.services.normalizer import NormalizerService


class ReconAgent:
    def __init__(self, azure_client: AzureOpenAIClient | None = None) -> None:
        self.azure_client = azure_client or AzureOpenAIClient()
        self.harvester = HarvesterModule()
        self.amass = AmassModule()
        self.nmap = NmapScanModule()
        self.shodan = ShodanLookupModule()
        self.censys = CensysLookupModule()
        self.normalizer = NormalizerService()
        self.logger = get_logger(self.__class__.__name__)

    async def run(
        self,
        *,
        target: str,
        objective: str = "Authorized defensive discovery and attack surface review.",
        requested_modules: list[str] | None = None,
    ) -> ReconResult:
        if not is_safe_target(target):
            raise ValueError("Target contains unsupported shell characters.")

        available_modules = self._available_modules_for_target(target)
        selected_modules = requested_modules or await self.azure_client.suggest_recon_modules(
            target=target,
            objective=objective,
            available_modules=available_modules,
        )
        audit_event(self.logger, "recon_started", target=target, modules=selected_modules)

        primary_results: list[ModuleRunResult] = []
        tasks = []
        if "harvester" in selected_modules:
            tasks.append(self.harvester.run(target))
        if "amass" in selected_modules:
            tasks.append(self.amass.run(target))
        if "nmap" in selected_modules:
            tasks.append(self.nmap.run(target))

        if tasks:
            primary_results = list(await asyncio.gather(*tasks))

        enrichment_results: list[ModuleRunResult] = []
        candidate_ip = self._extract_candidate_ip(target, primary_results)
        if candidate_ip and "shodan" in selected_modules:
            enrichment_results.append(await self.shodan.run(candidate_ip))
        if candidate_ip and "censys" in selected_modules:
            enrichment_results.append(await self.censys.run(candidate_ip))

        all_results = primary_results + enrichment_results
        recon_result = self.normalizer.normalize_recon(
            target=target,
            objective=objective,
            requested_modules=selected_modules,
            module_results=all_results,
            ai_recommendations=selected_modules,
        )
        audit_event(
            self.logger,
            "recon_completed",
            target=target,
            tool_count=len(recon_result.tools),
            asset_count=len(recon_result.assets),
        )
        return recon_result

    @staticmethod
    def _available_modules_for_target(target: str) -> list[str]:
        try:
            ipaddress.ip_network(target, strict=False)
            return ["nmap", "shodan", "censys"]
        except ValueError:
            return ["harvester", "amass", "nmap", "shodan", "censys"]

    @staticmethod
    def _extract_candidate_ip(target: str, results: list[ModuleRunResult]) -> str | None:
        try:
            return str(ipaddress.ip_network(target, strict=False).network_address)
        except ValueError:
            pass

        for result in results:
            if result.tool.tool_name == "theHarvester":
                for host in result.payload.get("hosts", []):
                    ip = host.get("ip")
                    if ip:
                        return ip
            if result.tool.tool_name == "nmap":
                services = result.payload.get("services", [])
                if services:
                    return str(services[0].get("host"))
        return None
