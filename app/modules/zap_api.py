from __future__ import annotations

import httpx

from app.core.models import ExecutionMode, ModuleRunResult
from app.modules.common import SafeToolRunner


class ZAPApiModule(SafeToolRunner):
    def __init__(self) -> None:
        super().__init__("zap")

    async def run(self, target: str) -> ModuleRunResult:
        command = ["zap-api", target]
        if self.settings.demo_mode:
            payload = self.load_mock("zap.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                metadata={"target": target, "reason": "demo_mode_enabled"},
            )

        api_url = f"{self.settings.zap_base_url.rstrip('/')}/JSON/alert/view/alerts/"
        params = {"baseurl": target}
        if self.settings.zap_api_key and self.settings.zap_api_key.get_secret_value():
            params["apikey"] = self.settings.zap_api_key.get_secret_value()
        try:
            async with httpx.AsyncClient(timeout=self.settings.request_timeout_seconds) as client:
                response = await client.get(api_url, params=params)
                response.raise_for_status()
                data = response.json()
                payload = {"alerts": data.get("alerts", [])}
                return self.build_result(
                    mode=ExecutionMode.REAL,
                    command=command,
                    payload=payload,
                    metadata={"target": target, "source": "zap_api"},
                )
        except Exception as exc:  # pragma: no cover - live API failure only
            payload = self.load_mock("zap.json")
            return self.build_result(
                mode=ExecutionMode.SIMULATED,
                command=command,
                payload=payload,
                success=False,
                stderr_excerpt=str(exc),
                metadata={"target": target, "fallback": "mock"},
            )
