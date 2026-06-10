from __future__ import annotations

import pytest

from app.core.models import ExecutionMode
from app.modules.amass import AmassModule
from app.modules.harvester import HarvesterModule
from app.modules.nmap_scan import NmapScanModule
from app.modules.nuclei_scan import NucleiScanModule


@pytest.mark.asyncio
async def test_recon_modules_use_mock_data_in_demo_mode(demo_settings) -> None:
    harvester = HarvesterModule()
    amass = AmassModule()

    harvester_result = await harvester.run("demo.internal")
    amass_result = await amass.run("demo.internal")

    assert harvester_result.tool.mode == ExecutionMode.SIMULATED
    assert "portal.demo.internal" in harvester_result.payload["subdomains"]
    assert amass_result.tool.mode == ExecutionMode.SIMULATED
    assert "api.demo.internal" in amass_result.payload["subdomains"]


@pytest.mark.asyncio
async def test_scan_modules_return_structured_results(demo_settings) -> None:
    nmap = NmapScanModule()
    nuclei = NucleiScanModule()

    nmap_result = await nmap.run("demo.internal")
    nuclei_result = await nuclei.run("https://portal.demo.internal")

    assert nmap_result.tool.mode == ExecutionMode.SIMULATED
    assert any(item["port"] == 3389 for item in nmap_result.payload["services"])
    assert nuclei_result.tool.mode == ExecutionMode.SIMULATED
    assert any(item["severity"] == "high" for item in nuclei_result.payload["findings"])
