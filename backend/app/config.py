from pathlib import Path
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str = "SentinelFS"
    APP_VERSION: str = "1.0.0"
    BASE_DIR: Path = Path(__file__).resolve().parent.parent.parent
    STORAGE_DIR: Path = BASE_DIR / "storage"
    UPLOAD_DIR: Path = STORAGE_DIR / "uploads"
    REPORT_DIR: Path = STORAGE_DIR / "reports"
    DATABASE_URL: str = f"sqlite:///{(BASE_DIR / 'sentinelfs.db').as_posix()}"

    # Security & limits
    ALLOWED_EXTENSIONS: tuple[str, ...] = (".img", ".dd", ".raw")
    MAX_UPLOAD_SIZE_BYTES: int = 2 * 1024 * 1024 * 1024  # 2 GiB
    MIN_IMAGE_SIZE_BYTES: int = 512  # At least 1 sector
    SECTOR_SIZE: int = 512
    HASH_CHUNK_SIZE: int = 1024 * 1024  # 1 MiB streaming chunks
    ANALYSIS_TIMEOUT_SECONDS: int = 300

    class Config:
        env_prefix = "SENTINELFS_"


settings = Settings()
settings.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
settings.REPORT_DIR.mkdir(parents=True, exist_ok=True)
