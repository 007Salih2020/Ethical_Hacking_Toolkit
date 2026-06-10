from __future__ import annotations

import asyncio
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import Settings, get_settings
from app.core.logging import audit_event, get_logger
from app.core.models import ExecutionMode, ModuleRunResult, ToolExecution


class SafeToolRunner:
    def __init__(self, tool_name: str, settings: Settings | None = None) -> None:
        self.tool_name = tool_name
        self.settings = settings or get_settings()
        self.logger = get_logger(f"module.{tool_name}")

    def tool_available(self, executable: str | None = None) -> bool:
        return shutil.which(executable or self.tool_name) is not None

    def load_mock(self, filename: str) -> dict[str, Any]:
        path = self.settings.mock_data_dir / filename
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)

    async def run_command(self, command: list[str]) -> tuple[bool, str, str]:
        audit_event(self.logger, "tool_command", tool=self.tool_name, command=command)
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_bytes, stderr_bytes = await process.communicate()
        stdout = stdout_bytes.decode("utf-8", errors="ignore")
        stderr = stderr_bytes.decode("utf-8", errors="ignore")
        return process.returncode == 0, stdout, stderr

    def build_result(
        self,
        *,
        mode: ExecutionMode,
        command: list[str],
        payload: dict[str, Any],
        success: bool = True,
        stdout_excerpt: str | None = None,
        stderr_excerpt: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ModuleRunResult:
        now = datetime.now(timezone.utc)
        return ModuleRunResult(
            tool=ToolExecution(
                tool_name=self.tool_name,
                mode=mode,
                command=command,
                success=success,
                started_at=now,
                completed_at=now,
                metadata=metadata or {},
                stdout_excerpt=(stdout_excerpt or "")[:500],
                stderr_excerpt=(stderr_excerpt or "")[:500],
            ),
            payload=payload,
        )


def deduplicate_strings(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def is_safe_target(target: str) -> bool:
    return not any(char in target for char in [";", "&", "|", "`", "$", ">", "<"])


def ensure_path(path_like: str) -> Path:
    return Path(path_like).expanduser().resolve()
