from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", extra="ignore")
    app_name: str = "DroidLens"
    database_url: str = "postgresql+psycopg://aegis:aegis@127.0.0.1:5432/aegis"
    redis_url: str = "redis://127.0.0.1:6379/0"
    storage_root: Path = ROOT / "var/quarantine"
    report_root: Path = ROOT / "var/reports"
    max_upload_bytes: int = 134217728
    max_apk_expanded_bytes: int = 268435456
    max_apk_entries: int = 20000
    workspace_quota_bytes: int = 10737418240
    max_pending_jobs: int = 20
    session_cookie_name: str = "aegis_session"
    session_hours: int = 12
    secure_cookies: bool = False
    web_origin: str = "http://localhost:3000"
    registration_enabled: bool = True
    offline_mode: bool = True
    vt_api_key: str = ""
    malwarebazaar_api_key: str = ""
    provider_cache_hours: int = 24
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen3:4b"
    ollama_timeout: int = 360
    ollama_context: int = 8192
    ollama_max_tokens: int = 2048
    ollama_temperature: float = 0.1
    agent_max_steps: int = 6
    automatic_ai: bool = True
    # Start the static AI summary immediately instead of waiting for the automatic VM run.
    early_static_ai: bool = False
    # Hold automatic AI while an Android VM job runs. Needed when Ollama uses an integrated
    # GPU: under full CPU load from parallel emulators the iGPU misses driver fence deadlines
    # and is reset (observed i915 GPU hang, Vulkan device lost).
    ai_defer_during_sandbox: bool = False
    automatic_android_sandbox: bool = False
    analyzer_timeout: int = 180
    android_deep_enabled: bool = False
    android_deep_tools: Path = ROOT / "var/tools"
    android_deep_cache: Path = ROOT / "var/cache/android-deep"
    android_deep_timeout: int = 120
    clamav_database: Path = ROOT / "var/tools/clamav"
    clamav_max_signature_age_hours: int = 72
    yara_rules_root: Path = ROOT / "rules/yara"
    local_sandbox_url: str = ""
    local_sandbox_token: str = ""
    android_reputation_db: Path = ROOT / "var/tools/reputation/android-malware.sqlite"
    android_model_root: Path = ROOT / "rules/android-model"
    # Additional models combined with the primary one: an alert from any model raises the
    # learned signal. The 2024 model adds recent-malware coverage (see docs/IMPROVEMENTS_2026-11-10.md).
    android_model_extra_roots: list[Path] = [ROOT / "rules/android-model-recent"]
    quark_rules: Path = ROOT / "var/tools/quark-rules/rules"
    retention_days: int = 90
    # Hours an uploaded APK is kept at most; it is deleted earlier once its check is finished.
    # 0 keeps files until the manual retention purge (scripts/retention.py).
    sample_file_hours: int = 24
    # Telegram bot (services/telegram/bot.py); it runs only when the token is set.
    telegram_bot_token: str = ""
    telegram_admin_ids: str = ""  # comma-separated Telegram user IDs allowed to /ban and /unban
    telegram_daily_limit: int = 5  # new files per user per 24 h; already-checked files are free
    telegram_queue_limit: int = 20  # files being checked at once, all users together
    telegram_max_file_mb: int = 20  # Telegram's limit for files a bot can download
    eager_tasks: bool = False


@lru_cache
def settings() -> Settings:
    return Settings()
