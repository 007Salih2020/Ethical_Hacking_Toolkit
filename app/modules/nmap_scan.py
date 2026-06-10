from __future__ import annotations

from app.core.models import ExecutionMode, ModuleRunResult
from app.modules.common import SafeToolRunner, is_safe_target


class NmapScanModule(SafeToolRunner):
    def __init__(self) -> None:
        super().__init__("nmap")

    async def run(self, target: str) -> ModuleRunResult:
        command = ["nmap", "-sV", "-Pn", "-oG", "-", target]
        if self.settings.demo_mode or not self.tool_available("nmap") or not is_safe_target(target):
            payload = self.load_mock("nmap.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                metadata={"target": target, "reason": "demo_mode_or_tool_unavailable"},
            )

        success, stdout, stderr = await self.run_command(command)
        if not success:
            payload = self.load_mock("nmap.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                success=False,
                stdout_excerpt=stdout,
                stderr_excerpt=stderr,
                metadata={"target": target, "fallback": "mock"},
            )

        services: list[dict[str, object]] = []
        for line in stdout.splitlines():
            if "Ports:" not in line or not line.startswith("Host:"):
                continue
            host = line.split()[1]
            ports_segment = line.split("Ports:", maxsplit=1)[1]
            for entry in ports_segment.split(","):
                parts = [part.strip() for part in entry.strip().split("/")]
                if len(parts) < 5 or parts[1] != "open":
                    continue
                services.append(
                    {
                        "host": host,
                        "port": int(parts[0]),
                        "protocol": parts[2],
                        "service": parts[4] or "unknown",
                        "product": parts[5] if len(parts) > 5 else None,
                        "version": parts[6] if len(parts) > 6 else None,
                        "banner": entry.strip(),
                        "tls_enabled": parts[4] in {"https", "ssl", "ms-wbt-server"},
                    }
                )
        payload = {"services": services}
        return self.build_result(
            mode=ExecutionMode.REAL,
            command=command,
            payload=payload,
            stdout_excerpt=stdout,
            stderr_excerpt=stderr,
            metadata={"target": target},
        )
