##///////////////////////////////////////////////////////////////////////
##
## © University of Southampton
## Digital Health and Biomedical Engineering (DHBE),
## IT Innovation Centre, 2026
##
## Copyright in this software belongs to University of Southampton,
## Digital Health and Biomedical Engineering (DHBE), IT Innovation Centre,
## Highfield Campus, SO17 1BJ, UK.
##
## This software may not be used, sold, licensed, transferred, copied,
## or reproduced in whole or in part in any manner or form or on any media
## by any person other than in accordance with the terms of the Licence
## Agreement supplied with the software, or otherwise without the prior
## written consent of the copyright owners.
##
## This software is distributed WITHOUT ANY WARRANTY, without even the
## implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE,
## except where stated in the Licence Agreement supplied with the software.
##
##      Created By :            Panos Melas
##      Created Date :          2026-11-19
##      Created for Project :   FAITH
##
##///////////////////////////////////////////////////////////////////////

from functools import lru_cache
from pathlib import Path
from pydantic import Field, AnyUrl, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Base directory for the package
BASE_DIR = Path(__file__).resolve().parent.parent
# os.path.join(os.path.dirname(__file__), ".env")


class Settings(BaseSettings):

    auth_enabled: bool = False
    token: str = ""

    dev_mode: bool = False
    dry_run: bool = True

    app_name: str = "FAITH Adaptor"

    project_name: str = "SSM Adaptor Microservice"
    version: str = "0.1.0"
    description: str = (
        "This API mediates the communication between the Spyderisk "
        "SSM system and Security Information Systems."
    )

    redis_url: str = "redis://redis:6379/0"

    # Redis lock TTL in seconds — task must finish within this window
    resource_lock_ttl: int = 600

    # TrustGuard service (part of the SSO portal)
    trustguard_url: AnyUrl = Field(default="http://trustguard-mock:8200", validation_alias="TRUSTGUARD_URL")
    trustguard_timeout: float = 10.0
    # When true, calls to TrustGuard carry a bearer token obtained with the
    # OAuth2 client-credentials grant from TrustGuard's token endpoint.
    trustguard_auth_enabled: bool = False
    trustguard_token_url: str | None = None
    trustguard_client_id: str | None = None
    trustguard_client_secret: str | None = None
    # Optional: OAuth2 scope to request with the TrustGuard token.
    trustguard_token_scope: str | None = None

    # API
    root_path: str = ""
    api_prefix: str = "/api"

    # Celery / Redis
    celery_broker_url: str = "redis://redis:6379/0"
    celery_result_backend: str = "redis://redis:6379/0"

    # SSM service
    ssm_url: AnyUrl = Field(default="http://localhost:8089/system-modeller", validation_alias="SSM_URL")
    ssm_kc_username: str | None = None
    ssm_kc_password: str | None = None

    # Risk / processing
    max_risks: int = -1

    polling_delay_1: int = 4
    polling_delay_2: int = 2

    # Adaptor Keycloak client: validates incoming user tokens (auth_enabled).
    KEYCLOAK_SERVER_URL: str | None = None
    KEYCLOAK_CLIENT_ID: str | None = None
    KEYCLOAK_REALM_NAME: str | None = None
    KEYCLOAK_CLIENT_SECRET_KEY: str | None = None

    # Static resources
    cwec_path: Path = BASE_DIR / "static" / "mappings" / "cwec.csv"

    # Runtime
    environment: str = "development"
    debug: bool = False

    # Pydantic config
    model_config = SettingsConfigDict(
        # env_file=BASE_DIR / ".env",
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @model_validator(mode="after")
    def _require_auth_settings_when_used(self):
        required = []
        if self.auth_enabled:
            required += ["KEYCLOAK_SERVER_URL", "KEYCLOAK_CLIENT_ID",
                         "KEYCLOAK_REALM_NAME", "KEYCLOAK_CLIENT_SECRET_KEY"]
        if self.trustguard_auth_enabled:
            required += ["trustguard_token_url", "trustguard_client_id", "trustguard_client_secret"]
        missing = [name.upper() for name in required if not getattr(self, name)]
        if missing:
            raise ValueError(f"auth is enabled but settings are missing: {', '.join(missing)}")
        return self

    @property
    def base_ssm_url(self) -> str:
        return str(self.ssm_url)


# Cached settings instance
@lru_cache
def get_settings() -> Settings:
    """Cached settings instance (safe for FastAPI, Celery, workers)."""
    return Settings()

# settings = get_settings()


class _SettingsProxy:
    def __getattr__(self, name):
        return getattr(get_settings(), name)


settings = _SettingsProxy()
