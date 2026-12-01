"""
Global Application Configuration for Cyber Defense Pipeline Backend.
"""

from __future__ import annotations

import os
from pydantic import BaseModel


class Settings(BaseModel):
    APP_NAME: str = "Integrated Endpoint & Web Defense Platform"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    PORT: int = 8000
    HOST: str = "127.0.0.1"

    # Base Paths
    BASE_DIR: str = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    PROJECT_ROOT: str = os.path.abspath(os.path.join(BASE_DIR, ".."))
    DATA_DIR: str = os.path.join(BASE_DIR, "data")
    LOGS_DIR: str = os.path.join(DATA_DIR, "logs")
    SIGNATURES_FILE: str = os.path.join(DATA_DIR, "signatures", "signatures.json")
    MODELS_DIR: str = os.path.join(PROJECT_ROOT, "ml_engine", "models")
    QUARANTINE_DIR: str = os.path.join(PROJECT_ROOT, "endpoint_agent", "quarantine_vault")

    # Correlation Window Settings (seconds)
    CORRELATION_WINDOW_SECONDS: float = 60.0

    # System-Wide Inspection Proxy Settings
    PROXY_ENABLED: bool = True
    PROXY_HOST: str = "127.0.0.1"
    PROXY_PORT: int = 8888
    THREAT_BLOCK_THRESHOLD: float = 0.70

    # CORS Allowed Origins
    CORS_ORIGINS: list[str] = ["*"]


settings = Settings()
os.makedirs(settings.LOGS_DIR, exist_ok=True)
os.makedirs(os.path.dirname(settings.SIGNATURES_FILE), exist_ok=True)
os.makedirs(settings.QUARANTINE_DIR, exist_ok=True)
