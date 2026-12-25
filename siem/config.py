"""Configuration loader combining defaults, YAML config, and environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SEVERITY_ORDER: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass
class WatchTarget:
    path: str
    parser: str = "auto"


@dataclass
class SiemConfig:
    host: str = "127.0.0.1"
    port: int = 8080
    max_body_bytes: int = 2 * 1024 * 1024
    db_path: str = "data/siem.db"
    retention_days: int = 30
    prune_interval_minutes: int = 60
    prod_mode: bool = False
    secure_cookies: bool = False
    session_ttl_hours: int = 24
    login_max_attempts: int = 8
    login_window_seconds: int = 300
    admin_bootstrap_user: str = ""
    admin_bootstrap_password: str = ""
    rules_dir: str = "rules"
    default_cooldown_seconds: int = 120
    max_window_seconds: int = 3600
    console_alerts: bool = True
    jsonl_alerts: bool = True
    jsonl_path: str = "data/alerts.jsonl"
    min_alert_severity: str = "low"
    webhook_timeout_seconds: float = 5.0
    webhook_max_retries: int = 2
    dry_run_when_unconfigured: bool = True
    discord_webhook_url: str = ""
    slack_webhook_url: str = ""
    teams_webhook_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    generic_webhook_url: str = ""
    generic_webhook_secret: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_to: str = ""
    smtp_use_tls: bool = True
    abuseipdb_api_key: str = ""
    stale_source_minutes: int = 0  # 0 disables dead-man alert until operator enables
    api_key: str = ""
    poll_interval_seconds: float = 1.0
    offsets_path: str = "data/tailer_offsets.json"
    start_at_end: bool = True
    watch_files: list[WatchTarget] = field(default_factory=list)
    syslog_enabled: bool = False
    syslog_host: str = "127.0.0.1"
    syslog_port: int = 1514
    base_dir: Path = field(default_factory=lambda: Path.cwd())

    def resolve_path(self, value: str) -> Path:
        p = Path(value)
        return p if p.is_absolute() else (self.base_dir / p)


def _load_dotenv(env_path: Path) -> None:
    """Minimal .env loader (only sets keys not already set in os.environ)."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _get_nested(data: dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = data
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def load_config(config_path: str | Path | None = None, base_dir: Path | None = None) -> SiemConfig:
    root = (base_dir or Path(__file__).resolve().parent.parent).resolve()
    _load_dotenv(root / ".env")

    cfg_path_str = str(config_path or os.getenv("SIEM_CONFIG_PATH") or "config/siem.yaml")
    cfg_file = Path(cfg_path_str)
    if not cfg_file.is_absolute():
        cfg_file = root / cfg_file

    raw: dict[str, Any] = {}
    if cfg_file.is_file():
        loaded = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            raw = loaded

    watch_files: list[WatchTarget] = []
    for item in _get_nested(raw, "collector", "watch_files", default=[]) or []:
        if isinstance(item, str):
            watch_files.append(WatchTarget(path=item, parser="auto"))
        elif isinstance(item, dict) and item.get("path"):
            watch_files.append(WatchTarget(path=str(item["path"]), parser=str(item.get("parser", "auto"))))

    env_watch = os.getenv("SIEM_WATCH_FILES", "").strip()
    if env_watch:
        for entry in env_watch.split(","):
            entry = entry.strip()
            if not entry:
                continue
            if "::" in entry:
                p, parser = entry.split("::", 1)
                watch_files.append(WatchTarget(path=p.strip(), parser=parser.strip() or "auto"))
            else:
                watch_files.append(WatchTarget(path=entry, parser="auto"))

    min_sev = str(
        os.getenv("SIEM_MIN_ALERT_SEVERITY")
        or _get_nested(raw, "alerting", "min_severity", default="low")
    ).lower()
    if min_sev not in SEVERITY_ORDER:
        min_sev = "low"

    def _bool_env(name: str, fallback: bool) -> bool:
        val = os.getenv(name)
        if val is None or val == "":
            return fallback
        return val.strip().lower() in {"1", "true", "yes", "on"}

    return SiemConfig(
        host=os.getenv("SIEM_HOST") or str(_get_nested(raw, "server", "host", default="127.0.0.1")),
        port=int(os.getenv("SIEM_PORT") or _get_nested(raw, "server", "port", default=8080)),
        max_body_bytes=int(_get_nested(raw, "server", "max_body_bytes", default=2 * 1024 * 1024)),
        prod_mode=_bool_env("SIEM_PROD_MODE", bool(_get_nested(raw, "server", "prod_mode", default=False))),
        secure_cookies=_bool_env("SIEM_SECURE_COOKIES", bool(_get_nested(raw, "server", "secure_cookies", default=False))),
        session_ttl_hours=max(1, int(os.getenv("SIEM_SESSION_TTL_HOURS") or _get_nested(raw, "auth", "session_ttl_hours", default=24))),
        login_max_attempts=max(3, int(_get_nested(raw, "auth", "login_max_attempts", default=8))),
        login_window_seconds=max(30, int(_get_nested(raw, "auth", "login_window_seconds", default=300))),
        admin_bootstrap_user=os.getenv("SIEM_ADMIN_USER", "").strip(),
        admin_bootstrap_password=os.getenv("SIEM_ADMIN_PASSWORD", ""),
        db_path=os.getenv("SIEM_DB_PATH") or str(_get_nested(raw, "storage", "db_path", default="data/siem.db")),
        retention_days=int(
            os.getenv("SIEM_RETENTION_DAYS") or _get_nested(raw, "storage", "retention_days", default=30)
        ),
        prune_interval_minutes=max(
            1,
            int(os.getenv("SIEM_PRUNE_INTERVAL_MINUTES") or _get_nested(raw, "storage", "prune_interval_minutes", default=60)),
        ),
        rules_dir=os.getenv("SIEM_RULES_DIR") or str(_get_nested(raw, "detection", "rules_dir", default="rules")),
        default_cooldown_seconds=int(_get_nested(raw, "detection", "default_cooldown_seconds", default=120)),
        max_window_seconds=int(_get_nested(raw, "detection", "max_window_seconds", default=3600)),
        console_alerts=bool(_get_nested(raw, "alerting", "console", default=True)),
        jsonl_alerts=bool(_get_nested(raw, "alerting", "jsonl_enabled", default=True)),
        jsonl_path=os.getenv("SIEM_ALERTS_JSONL")
        or str(_get_nested(raw, "alerting", "jsonl_path", default="data/alerts.jsonl")),
        min_alert_severity=min_sev,
        webhook_timeout_seconds=float(_get_nested(raw, "alerting", "webhooks", "timeout_seconds", default=5.0)),
        webhook_max_retries=int(_get_nested(raw, "alerting", "webhooks", "max_retries", default=2)),
        dry_run_when_unconfigured=bool(
            _get_nested(raw, "alerting", "webhooks", "dry_run_when_unconfigured", default=True)
        ),
        discord_webhook_url=os.getenv("DISCORD_WEBHOOK_URL", "").strip(),
        slack_webhook_url=os.getenv("SLACK_WEBHOOK_URL", "").strip(),
        teams_webhook_url=os.getenv("TEAMS_WEBHOOK_URL", "").strip(),
        telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
        telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
        generic_webhook_url=os.getenv("GENERIC_WEBHOOK_URL", "").strip(),
        generic_webhook_secret=os.getenv("GENERIC_WEBHOOK_SECRET", "").strip(),
        smtp_host=os.getenv("SMTP_HOST", "").strip(),
        smtp_port=int(os.getenv("SMTP_PORT") or 587),
        smtp_user=os.getenv("SMTP_USER", "").strip(),
        smtp_password=os.getenv("SMTP_PASSWORD", ""),
        smtp_from=os.getenv("SMTP_FROM", "").strip(),
        smtp_to=os.getenv("SMTP_TO", "").strip(),
        smtp_use_tls=_bool_env("SMTP_USE_TLS", True),
        abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY", "").strip(),
        stale_source_minutes=max(0, int(os.getenv("SIEM_STALE_SOURCE_MINUTES") or 0)),
        api_key=os.getenv("SIEM_API_KEY", "").strip(),
        poll_interval_seconds=float(_get_nested(raw, "collector", "poll_interval_seconds", default=1.0)),
        offsets_path=os.getenv("SIEM_OFFSETS_PATH")
        or str(_get_nested(raw, "collector", "offsets_path", default="data/tailer_offsets.json")),
        start_at_end=_bool_env("SIEM_TAIL_START_AT_END", bool(_get_nested(raw, "collector", "start_at_end", default=True))),
        watch_files=watch_files,
        syslog_enabled=os.getenv("SIEM_SYSLOG_ENABLED", "").lower() in {"1", "true", "yes"}
        or bool(_get_nested(raw, "collector", "syslog_udp", "enabled", default=False)),
        syslog_host=os.getenv("SIEM_SYSLOG_HOST")
        or str(_get_nested(raw, "collector", "syslog_udp", "host", default="127.0.0.1")),
        syslog_port=int(
            os.getenv("SIEM_SYSLOG_PORT") or _get_nested(raw, "collector", "syslog_udp", "port", default=1514)
        ),
        base_dir=root,
    )
