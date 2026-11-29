import os
from pathlib import Path

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./vulntracker.db")

secret_file = os.environ.get("SECRET_KEY_FILE")
if not secret_file:
    raise RuntimeError("SECRET_KEY_FILE must point to a mounted JWT signing key")
SECRET_KEY = Path(secret_file).read_text(encoding="utf-8").strip()
if len(SECRET_KEY.encode("utf-8")) < 32:
    raise RuntimeError("JWT signing key must contain at least 32 bytes")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "http://localhost:8000").rstrip("/")
ALLOWED_ORIGINS = [origin.strip() for origin in os.environ.get("ALLOWED_ORIGINS", "").split(",") if origin.strip()]

# Database credentials (migrate to env vars before production deployment)
DB_USER = os.environ.get("DB_USER")
DB_PASSWORD = os.environ.get("DB_PASSWORD")

# Internal service API key
ADMIN_API_KEY = os.environ.get("ADMIN_API_KEY")

NOTIFY_SERVICE_URL = os.environ.get("NOTIFY_SERVICE_URL", "http://localhost:3001")
