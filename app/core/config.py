from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    app_name: str = Field(default="AegisAI-SecOps-Orchestrator", validation_alias="APP_NAME")
    app_env: str = Field(default="local", validation_alias="APP_ENV")
    app_host: str = Field(default="127.0.0.1", validation_alias="APP_HOST")
    streamlit_port: int = Field(default=8501, validation_alias="STREAMLIT_PORT")

    azure_openai_api_key: SecretStr | None = Field(default=None, validation_alias="AZURE_OPENAI_API_KEY")
    azure_openai_endpoint: str | None = Field(default=None, validation_alias="AZURE_OPENAI_ENDPOINT")
    azure_openai_deployment_name: str = Field(default="gpt-4o", validation_alias="AZURE_OPENAI_DEPLOYMENT_NAME")
    azure_openai_api_version: str = Field(default="2024-02-01", validation_alias="AZURE_OPENAI_API_VERSION")

    shodan_api_key: SecretStr | None = Field(default=None, validation_alias="SHODAN_API_KEY")
    censys_api_id: SecretStr | None = Field(default=None, validation_alias="CENSYS_API_ID")
    censys_api_secret: SecretStr | None = Field(default=None, validation_alias="CENSYS_API_SECRET")
    virustotal_api_key: SecretStr | None = Field(default=None, validation_alias="VIRUSTOTAL_API_KEY")

    zap_api_key: SecretStr | None = Field(default=None, validation_alias="ZAP_API_KEY")
    zap_base_url: str = Field(default="http://localhost:8080", validation_alias="ZAP_BASE_URL")

    report_output_dir: Path = Field(default=ROOT_DIR / "outputs", validation_alias="REPORT_OUTPUT_DIR")
    log_level: str = Field(default="INFO", validation_alias="LOG_LEVEL")
    default_framework: str = Field(default="iso27001", validation_alias="DEFAULT_FRAMEWORK")
    demo_mode: bool = Field(default=True, validation_alias="DEMO_MODE")
    request_timeout_seconds: int = Field(default=30, validation_alias="REQUEST_TIMEOUT_SECONDS")
    cache_dir: Path = Field(default=ROOT_DIR / ".cache", validation_alias="CACHE_DIR")
    redis_url: str = Field(default="redis://redis:6379/0", validation_alias="REDIS_URL")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        populate_by_name=True,
    )

    @property
    def azure_openai_configured(self) -> bool:
        return bool(
            self.azure_openai_endpoint
            and self.azure_openai_api_key
            and self.azure_openai_api_key.get_secret_value().strip()
        )

    @property
    def shodan_configured(self) -> bool:
        return bool(self.shodan_api_key and self.shodan_api_key.get_secret_value().strip())

    @property
    def censys_configured(self) -> bool:
        return bool(
            self.censys_api_id
            and self.censys_api_secret
            and self.censys_api_id.get_secret_value().strip()
            and self.censys_api_secret.get_secret_value().strip()
        )

    @property
    def mock_data_dir(self) -> Path:
        return ROOT_DIR / "app" / "data" / "mock_outputs"

    @property
    def control_mapping_path(self) -> Path:
        return ROOT_DIR / "app" / "data" / "control_mappings.json"

    @property
    def sample_findings_path(self) -> Path:
        return ROOT_DIR / "app" / "data" / "sample_findings.json"

    @property
    def authorized_use_banner(self) -> str:
        return (
            "Authorized use only. Defensive security and compliance workflows only. "
            "Run only against assets you own or are explicitly permitted to assess."
        )

    def ensure_runtime_dirs(self) -> None:
        self.report_output_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_runtime_dirs()
    return settings
