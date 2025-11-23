import os
from datetime import timedelta

class Settings:
    """
    Central configuration for the ImageModify backend.
    Values are read from environment variables (set in Supervisor or shell).
    """

    # Database
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "sqlite:///./imagemodify.db",
    )

    # JWT / auth
    JWT_SECRET_KEY: str = os.getenv(
        "JWT_SECRET_KEY",
        "change-me-in-production",
    )
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")

    # Access token lifetime (minutes)
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(
        os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60")
    )
    access_token_expires: timedelta = timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    # Google OAuth
    GOOGLE_CLIENT_ID: str = os.getenv("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET: str = os.getenv("GOOGLE_CLIENT_SECRET", "")

    # Correct field name expected by main.py
    GOOGLE_REDIRECT_URI: str = os.getenv(
        "GOOGLE_REDIRECT_URI",
        "https://api.thedesigndynasty.com/auth/google/callback",
    )

    # Frontend URL where token is sent after login
    FRONTEND_URL: str = os.getenv(
        "FRONTEND_URL",
        "https://imagemodify.thedesigndynasty.com",
    )

    # API key / automation
    API_KEY_SECRET: str = os.getenv(
        "API_KEY_SECRET",
        "change-me-api-key-secret",
    )

    # Automation server URL (used by automation_client)
    AUTOMATION_API_URL: str = (
        os.getenv("AUTOMATION_API_URL")
        or os.getenv("AUTOMATION_SERVER_URL", "http://127.0.0.1:9001/process")
    )

settings = Settings()
