from __future__ import annotations

import tempfile
from pathlib import Path

from app.core.models import ExecutionMode, ModuleRunResult
from app.modules.common import SafeToolRunner


class LynisParserModule(SafeToolRunner):
    def __init__(self) -> None:
        super().__init__("lynis")

    async def run(self, target: str) -> ModuleRunResult:
        command = ["lynis", "audit", "system", "--quick", "--quiet"]
        if self.settings.demo_mode or not self.tool_available("lynis") or target not in {"localhost", "127.0.0.1", "local"}:
            payload = self.load_mock("lynis.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                metadata={"target": target, "reason": "demo_mode_tool_missing_or_nonlocal_target"},
            )

        with tempfile.NamedTemporaryFile(delete=False) as tmp_file:
            report_path = Path(tmp_file.name)
        full_command = command + ["--report-file", str(report_path)]
        success, stdout, stderr = await self.run_command(full_command)
        if not success:
            payload = self.load_mock("lynis.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=full_command,
                payload=payload,
                success=False,
                stdout_excerpt=stdout,
                stderr_excerpt=stderr,
                metadata={"target": target, "fallback": "mock"},
            )

        findings: list[dict[str, str]] = []
        for line in report_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("warning[]="):
                findings.append(
                    {
                        "control": "LYNIS-WARNING",
                        "status": "warning",
                        "title": "Lynis Warning",
                        "asset": "localhost",
                        "description": line.replace("warning[]=", "", 1),
                        "recommendation": "Review the Lynis warning and apply the recommended hardening action.",
                    }
                )
        payload = {"findings": findings}
        return self.build_result(
            mode=ExecutionMode.REAL,
            command=full_command,
            payload=payload,
            stdout_excerpt=stdout,
            stderr_excerpt=stderr,
            metadata={"target": target},
        )
