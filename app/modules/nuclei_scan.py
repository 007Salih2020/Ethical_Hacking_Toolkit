from __future__ import annotations

import json

from app.core.models import ExecutionMode, ModuleRunResult
from app.modules.common import SafeToolRunner, is_safe_target


class NucleiScanModule(SafeToolRunner):
    def __init__(self) -> None:
        super().__init__("nuclei")

    async def run(self, target: str) -> ModuleRunResult:
        command = ["nuclei", "-u", target, "-jsonl", "-silent"]
        if self.settings.demo_mode or not self.tool_available("nuclei") or not is_safe_target(target):
            payload = self.load_mock("nuclei.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                metadata={"target": target, "reason": "demo_mode_or_tool_unavailable"},
            )

        success, stdout, stderr = await self.run_command(command)
        if not success:
            payload = self.load_mock("nuclei.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                success=False,
                stdout_excerpt=stdout,
                stderr_excerpt=stderr,
                metadata={"target": target, "fallback": "mock"},
            )

        findings: list[dict[str, object]] = []
        for line in stdout.splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = item.get("info", {})
            references = info.get("reference", [])
            if isinstance(references, str):
                references = [references]
            findings.append(
                {
                    "title": info.get("name", item.get("template-id", "Nuclei Finding")),
                    "severity": info.get("severity", "medium"),
                    "asset": item.get("matched-at", target),
                    "description": info.get("description", "Nuclei identified a web finding."),
                    "references": references,
                    "cves": [tag for tag in info.get("tags", []) if str(tag).startswith("cve")],
                    "tags": info.get("tags", []),
                }
            )
        payload = {"findings": findings}
        return self.build_result(
            mode=ExecutionMode.REAL,
            command=command,
            payload=payload,
            stdout_excerpt=stdout,
            stderr_excerpt=stderr,
            metadata={"target": target},
        )
