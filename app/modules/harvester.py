from __future__ import annotations

import re
from typing import Any

from app.core.models import ExecutionMode, ModuleRunResult
from app.modules.common import SafeToolRunner, deduplicate_strings, is_safe_target


class HarvesterModule(SafeToolRunner):
    def __init__(self) -> None:
        super().__init__("theHarvester")

    async def run(self, domain: str) -> ModuleRunResult:
        command = ["theHarvester", "-d", domain, "-b", "all"]
        if self.settings.demo_mode or not self.tool_available("theHarvester") or not is_safe_target(domain):
            payload = self.load_mock("harvester.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                metadata={"target": domain, "reason": "demo_mode_or_tool_unavailable"},
            )

        success, stdout, stderr = await self.run_command(command)
        if not success:
            payload = self.load_mock("harvester.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                success=False,
                stdout_excerpt=stdout,
                stderr_excerpt=stderr,
                metadata={"target": domain, "fallback": "mock"},
            )

        subdomains = deduplicate_strings(re.findall(rf"([A-Za-z0-9._-]+\.{re.escape(domain)})", stdout))
        emails = deduplicate_strings(re.findall(rf"[A-Za-z0-9._%+-]+@{re.escape(domain)}", stdout))
        hosts: list[dict[str, Any]] = [{"host": entry, "ip": ""} for entry in subdomains]
        payload = {"subdomains": subdomains, "emails": emails, "hosts": hosts}
        return self.build_result(
            mode=ExecutionMode.REAL,
            command=command,
            payload=payload,
            stdout_excerpt=stdout,
            stderr_excerpt=stderr,
            metadata={"target": domain},
        )
