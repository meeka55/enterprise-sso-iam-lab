import os
from pathlib import Path

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(ROOT_DIR / ".env")


class Settings:
    KEYCLOAK_BASE_URL = os.getenv(
        "KEYCLOAK_BASE_URL",
        "http://localhost:8080",
    )
    KEYCLOAK_INTERNAL_URL = os.getenv(
        "KEYCLOAK_INTERNAL_URL",
        "http://localhost:8080",
    ).rstrip("/")
    KEYCLOAK_REALM = os.getenv(
        "KEYCLOAK_REALM",
        "enterprise-iam",
    )
    OIDC_CLIENT_ID = os.getenv(
        "OIDC_CLIENT_ID",
        "iam-demo-app",
    )
    OIDC_CLIENT_SECRET = os.getenv("OIDC_CLIENT_SECRET", "")
    APP_BASE_URL = os.getenv(
        "APP_BASE_URL",
        "http://localhost:8000",
    )
    SESSION_SECRET = os.getenv("SESSION_SECRET", "")

    AUDIT_DB = os.getenv("AUDIT_DB", "iam_audit")
    POSTGRES_HOST = os.getenv("POSTGRES_HOST", "127.0.0.1")
    POSTGRES_PORT = int(os.getenv("POSTGRES_PORT", "5432"))
    POSTGRES_USER = os.getenv("POSTGRES_USER", "keycloak")
    POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD", "")

    @property
    def issuer(self):
        return (
            f"{self.KEYCLOAK_BASE_URL}/realms/"
            f"{self.KEYCLOAK_REALM}"
        )

    @property
    def internal_issuer(self):
        return (
            f"{self.KEYCLOAK_INTERNAL_URL}/realms/"
            f"{self.KEYCLOAK_REALM}"
        )

    @property
    def redirect_uri(self):
        return f"{self.APP_BASE_URL}/auth/callback"


settings = Settings()
