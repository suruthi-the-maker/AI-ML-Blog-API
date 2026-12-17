import os
import secrets
import warnings
from pathlib import Path


class Settings:
    def __init__(self) -> None:
        self.database_url = os.getenv("DATABASE_URL", "sqlite:///./blog.db")
        self.upload_dir = Path(os.getenv("UPLOAD_DIR", "./uploads"))
        self.access_token_minutes = int(os.getenv("ACCESS_TOKEN_MINUTES", "30"))
        self.max_avatar_bytes = int(os.getenv("MAX_AVATAR_BYTES", str(2 * 1024 * 1024)))
        self.jwt_algorithm = "HS256"

        key = os.getenv("SECRET_KEY")
        if not key:
            warnings.warn(
                "SECRET_KEY not set: using a random key. Tokens will be invalid after restart.",
                stacklevel=2,
            )
            key = secrets.token_urlsafe(48)
        elif len(key) < 32:
            raise RuntimeError("SECRET_KEY must be at least 32 characters")
        self.secret_key = key

        # Optional first admin, created at startup if it doesn't exist.
        self.admin_username = os.getenv("ADMIN_USERNAME")
        self.admin_password = os.getenv("ADMIN_PASSWORD")
        self.admin_email = os.getenv("ADMIN_EMAIL", "admin@example.com")


settings = Settings()
