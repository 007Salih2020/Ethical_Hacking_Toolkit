from __future__ import annotations

import json
from pathlib import Path

from app.core.models import ExecutionMode, ModuleRunResult
from app.modules.common import SafeToolRunner, ensure_path


class CheckovParserModule(SafeToolRunner):
    def __init__(self) -> None:
        super().__init__("checkov")

    async def run(self, target: str) -> ModuleRunResult:
        target_path = Path(target)
        command = ["checkov", "--directory", target]
        if self.settings.demo_mode or not self.tool_available("checkov") or not target_path.exists():
            payload = self.load_mock("checkov.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                metadata={"target": target, "reason": "demo_mode_tool_missing_or_path_absent"},
            )

        resolved = ensure_path(target)
        if resolved.is_file():
            command = ["checkov", "--file", str(resolved), "-o", "json"]
        else:
            command = ["checkov", "--directory", str(resolved), "-o", "json"]

        success, stdout, stderr = await self.run_command(command)
        if not success:
            payload = self.load_mock("checkov.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                success=False,
                stdout_excerpt=stdout,
                stderr_excerpt=stderr,
                metadata={"target": target, "fallback": "mock"},
            )

        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            parsed = {}
        findings: list[dict[str, str]] = []
        for item in parsed.get("results", {}).get("failed_checks", []):
            findings.append(
                {
                    "check_id": item.get("check_id", "CHECKOV"),
                    "title": item.get("check_name", "Checkov finding"),
                    "severity": str(item.get("severity", "medium")).lower(),
                    "asset": item.get("file_path", target),
                    "description": item.get("guideline", "Infrastructure configuration issue detected."),
                    "recommendation": item.get("guideline", "Review the failing Checkov rule and remediate the misconfiguration."),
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
