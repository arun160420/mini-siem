"""Normalized ECS-inspired data models for events, rules, and alerts."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_iso_timestamp(value: str | None) -> float:
    """Parse an ISO-8601 timestamp into POSIX seconds, defaulting to now."""
    if not value:
        return datetime.now(timezone.utc).timestamp()
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return datetime.now(timezone.utc).timestamp()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


@dataclass
class NormalizedEvent:
    timestamp: str
    source_type: str  # auth | web | suricata | dns | network | system | custom
    event_action: str  # e.g., ssh_login_failed, http_request, ids_alert, dns_query
    outcome: str = "unknown"  # success | failure | blocked | alert | unknown
    severity: str = "info"
    host: str = "lab-host"
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    user: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_status: int | None = None
    user_agent: str | None = None
    dns_query: str | None = None
    signature: str | None = None
    message: str = ""
    raw: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    id: int | None = None

    def get_field(self, dotted: str) -> Any:
        """Resolve a top-level attribute or metadata.<key> path for rule matching."""
        if dotted.startswith("metadata."):
            cur: Any = self.metadata
            for part in dotted.split(".")[1:]:
                if not isinstance(cur, dict) or part not in cur:
                    return None
                cur = cur[part]
            return cur
        if hasattr(self, dotted):
            return getattr(self, dotted)
        return self.metadata.get(dotted)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AlertRecord:
    rule_id: str
    title: str
    description: str
    severity: str
    status: str  # new | investigating | resolved | false_positive
    group_key: str
    entity: str
    mitre_tactic: str
    mitre_technique: str
    first_seen: str
    last_seen: str
    hit_count: int = 1
    src_ip: str | None = None
    user: str | None = None
    host: str | None = None
    source_type: str | None = None
    evidence_event_ids: list[int] = field(default_factory=list)
    sample_message: str = ""
    analyst_note: str = ""
    tags: list[str] = field(default_factory=list)
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
