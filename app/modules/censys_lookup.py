from __future__ import annotations

import httpx

from app.core.models import ExecutionMode, ModuleRunResult
from app.modules.common import SafeToolRunner


class CensysLookupModule(SafeToolRunner):
    def __init__(self) -> None:
        super().__init__("censys")

    async def run(self, target: str) -> ModuleRunResult:
        command = ["censys", "host", target]
        if self.settings.demo_mode or not self.settings.censys_configured:
            payload = self.load_mock("censys.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                metadata={"target": target, "reason": "demo_mode_or_api_unavailable"},
            )

        url = f"https://search.censys.io/api/v2/hosts/{target}"
        auth = (
            self.settings.censys_api_id.get_secret_value(),
            self.settings.censys_api_secret.get_secret_value(),
        )
        try:
            async with httpx.AsyncClient(timeout=self.settings.request_timeout_seconds, auth=auth) as client:
                response = await client.get(url)
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # pragma: no cover - live API failure only
            payload = self.load_mock("censys.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                success=False,
                stderr_excerpt=str(exc),
                metadata={"target": target, "fallback": "mock"},
            )

        host = data.get("result", {})
        payload = {"hosts": [host]}
        return self.build_result(
            mode=ExecutionMode.REAL,
            command=command,
            payload=payload,
            metadata={"target": target, "source": "censys_api"},
        )
