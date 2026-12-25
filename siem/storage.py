"""Thread-safe SQLite WAL storage layer for normalized events, alerts, and delivery logs."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .models import AlertRecord, NormalizedEvent, utc_now_iso

VALID_ALERT_STATUSES = {"new", "investigating", "resolved", "false_positive"}
VALID_ROLES = {"admin", "analyst", "viewer"}
VALID_API_SCOPES = {"ingest", "read", "admin"}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_type TEXT NOT NULL,
    event_action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    severity TEXT NOT NULL,
    host TEXT NOT NULL,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    user TEXT,
    http_method TEXT,
    http_path TEXT,
    http_status INTEGER,
    user_agent TEXT,
    dns_query TEXT,
    signature TEXT,
    message TEXT NOT NULL,
    raw TEXT NOT NULL,
    metadata_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_source_action ON events(source_type, event_action);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    group_key TEXT NOT NULL,
    entity TEXT NOT NULL,
    mitre_tactic TEXT NOT NULL,
    mitre_technique TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1,
    src_ip TEXT,
    user TEXT,
    host TEXT,
    source_type TEXT,
    evidence_event_ids_json TEXT NOT NULL,
    sample_message TEXT NOT NULL,
    analyst_note TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status_sev ON alerts(status, severity);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_group ON alerts(rule_id, group_key);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER,
    channel TEXT NOT NULL,
    status TEXT NOT NULL,  -- sent | dry_run | failed
    http_status INTEGER,
    attempts INTEGER NOT NULL DEFAULT 1,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    payload_preview TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deliveries_created ON webhook_deliveries(created_at DESC);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'analyst', 'viewer')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ip_address TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_ip TEXT,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS allowlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr TEXT NOT NULL,
    rule_id TEXT NOT NULL DEFAULT '*',
    reason TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rule_overrides (
    rule_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_heartbeats (
    source_key TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    source_type TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 1,
    stale_alerted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ip_intel_cache (
    ip TEXT PRIMARY KEY,
    ip_scope TEXT NOT NULL,
    country TEXT,
    isp TEXT,
    abuse_score INTEGER,
    total_reports INTEGER,
    provider TEXT NOT NULL,
    checked_at TEXT NOT NULL
);
"""


class SiemStore:
    """Lightweight SQLite store configured with WAL mode for concurrent reads and writes."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def insert_event(self, event: NormalizedEvent) -> NormalizedEvent:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO events (
                    timestamp, source_type, event_action, outcome, severity, host,
                    src_ip, src_port, dst_ip, dst_port, user, http_method, http_path,
                    http_status, user_agent, dns_query, signature, message, raw, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.timestamp,
                    event.source_type,
                    event.event_action,
                    event.outcome,
                    event.severity,
                    event.host,
                    event.src_ip,
                    event.src_port,
                    event.dst_ip,
                    event.dst_port,
                    event.user,
                    event.http_method,
                    event.http_path,
                    event.http_status,
                    event.user_agent,
                    event.dns_query,
                    event.signature,
                    event.message,
                    event.raw,
                    json.dumps(event.metadata, ensure_ascii=False),
                ),
            )
            self._conn.commit()
            event.id = int(cur.lastrowid)
        return event

    def insert_alert(self, alert: AlertRecord) -> AlertRecord:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO alerts (
                    rule_id, title, description, severity, status, group_key, entity,
                    mitre_tactic, mitre_technique, first_seen, last_seen, hit_count,
                    src_ip, user, host, source_type, evidence_event_ids_json,
                    sample_message, analyst_note, tags_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.rule_id,
                    alert.title,
                    alert.description,
                    alert.severity,
                    alert.status,
                    alert.group_key,
                    alert.entity,
                    alert.mitre_tactic,
                    alert.mitre_technique,
                    alert.first_seen,
                    alert.last_seen,
                    alert.hit_count,
                    alert.src_ip,
                    alert.user,
                    alert.host,
                    alert.source_type,
                    json.dumps(alert.evidence_event_ids),
                    alert.sample_message,
                    alert.analyst_note,
                    json.dumps(alert.tags),
                ),
            )
            self._conn.commit()
            alert.id = int(cur.lastrowid)
        return alert

    def update_alert_hit(
        self, alert_id: int, last_seen: str, new_evidence_ids: list[int], sample_message: str
    ) -> AlertRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                return None
            existing_ids = json.loads(row["evidence_event_ids_json"])
            merged = list(dict.fromkeys([*existing_ids, *new_evidence_ids]))[-25:]
            hit_count = int(row["hit_count"]) + 1
            self._conn.execute(
                """
                UPDATE alerts
                SET last_seen = ?, hit_count = ?, evidence_event_ids_json = ?, sample_message = ?
                WHERE id = ?
                """,
                (last_seen, hit_count, json.dumps(merged), sample_message, alert_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            return self._row_to_alert(updated) if updated else None

    def get_alert(self, alert_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                return None
            alert = self._row_to_alert(row).to_dict()
            ev_ids = alert["evidence_event_ids"]
            if ev_ids:
                placeholders = ",".join("?" for _ in ev_ids)
                ev_rows = self._conn.execute(
                    f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY id ASC",
                    ev_ids,
                ).fetchall()
                alert["evidence_events"] = [self._row_to_event(r) for r in ev_rows]
            else:
                alert["evidence_events"] = []
            return alert

    def update_alert_triage(
        self, alert_id: int, status: str | None = None, analyst_note: str | None = None
    ) -> dict[str, Any] | None:
        if status is not None and status not in VALID_ALERT_STATUSES:
            raise ValueError(f"Invalid status '{status}'. Must be one of {sorted(VALID_ALERT_STATUSES)}.")
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                return None
            new_status = status if status is not None else row["status"]
            new_note = analyst_note if analyst_note is not None else row["analyst_note"]
            self._conn.execute(
                "UPDATE alerts SET status = ?, analyst_note = ? WHERE id = ?",
                (new_status, new_note[:2000], alert_id),
            )
            self._conn.commit()
        return self.get_alert(alert_id)

    def query_events(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        search: str = "",
        source_type: str = "",
        src_ip: str = "",
        outcome: str = "",
        since: str = "",
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 5000))
        offset = max(0, int(offset))
        clauses: list[str] = []
        params: list[Any] = []
        if source_type:
            clauses.append("source_type = ?")
            params.append(source_type)
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        if outcome:
            clauses.append("outcome = ?")
            params.append(outcome)
        if since:
            clauses.append("timestamp >= ?")
            params.append(since)
        if search:
            like = f"%{search}%"
            clauses.append(
                "(message LIKE ? OR raw LIKE ? OR COALESCE(user,'') LIKE ? OR "
                "COALESCE(src_ip,'') LIKE ? OR COALESCE(http_path,'') LIKE ? OR "
                "COALESCE(dns_query,'') LIKE ? OR event_action LIKE ?)"
            )
            params.extend([like] * 7)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            total = int(self._conn.execute(f"SELECT COUNT(*) FROM events {where}", params).fetchone()[0])
            rows = self._conn.execute(
                f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [self._row_to_event(r) for r in rows], total

    def query_alerts(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        severity: str = "",
        status: str = "",
        search: str = "",
        rule_id: str = "",
        src_ip: str = "",
        since: str = "",
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 5000))
        offset = max(0, int(offset))
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if status:
            clauses.append("status = ?")
            params.append(status.lower())
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        if since:
            clauses.append("last_seen >= ?")
            params.append(since)
        if search:
            like = f"%{search}%"
            clauses.append(
                "(title LIKE ? OR description LIKE ? OR entity LIKE ? OR "
                "sample_message LIKE ? OR mitre_technique LIKE ? OR COALESCE(src_ip,'') LIKE ?)"
            )
            params.extend([like] * 6)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            total = int(self._conn.execute(f"SELECT COUNT(*) FROM alerts {where}", params).fetchone()[0])
            rows = self._conn.execute(
                f"SELECT * FROM alerts {where} ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [self._row_to_alert(r).to_dict() for r in rows], total

    def record_delivery(
        self,
        *,
        alert_id: int | None,
        channel: str,
        status: str,
        payload_preview: str,
        http_status: int | None = None,
        attempts: int = 1,
        latency_ms: int = 0,
        error_message: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO webhook_deliveries (
                    alert_id, channel, status, http_status, attempts, latency_ms,
                    error_message, payload_preview, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    channel,
                    status,
                    http_status,
                    attempts,
                    latency_ms,
                    error_message,
                    payload_preview[:4000],
                    utc_now_iso(),
                ),
            )
            self._conn.commit()

    def list_deliveries(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM webhook_deliveries ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def get_summary_metrics(self) -> dict[str, Any]:
        with self._lock:
            total_events = int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            total_alerts = int(self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
            open_alerts = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status IN ('new', 'investigating')"
                ).fetchone()[0]
            )
            critical_open = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status IN ('new', 'investigating') AND severity = 'critical'"
                ).fetchone()[0]
            )
            high_open = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status IN ('new', 'investigating') AND severity = 'high'"
                ).fetchone()[0]
            )
            unique_ips = int(
                self._conn.execute("SELECT COUNT(DISTINCT src_ip) FROM events WHERE src_ip IS NOT NULL").fetchone()[0]
            )

            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity"
            ).fetchall()
            alerts_by_severity = {k: 0 for k in ("critical", "high", "medium", "low")}
            for r in sev_rows:
                alerts_by_severity[r["severity"]] = int(r["cnt"])

            status_rows = self._conn.execute(
                "SELECT status, COUNT(*) as cnt FROM alerts GROUP BY status"
            ).fetchall()
            alerts_by_status = {k: 0 for k in sorted(VALID_ALERT_STATUSES)}
            for r in status_rows:
                alerts_by_status[r["status"]] = int(r["cnt"])

            src_rows = self._conn.execute(
                "SELECT source_type, COUNT(*) as cnt FROM events GROUP BY source_type ORDER BY cnt DESC"
            ).fetchall()
            events_by_source = [{"source_type": r["source_type"], "count": int(r["cnt"])} for r in src_rows]

            top_ip_rows = self._conn.execute(
                """
                SELECT src_ip, COUNT(*) as cnt
                FROM alerts
                WHERE src_ip IS NOT NULL AND src_ip != ''
                GROUP BY src_ip
                ORDER BY cnt DESC
                LIMIT 6
                """
            ).fetchall()
            top_attackers = [{"src_ip": r["src_ip"], "alert_count": int(r["cnt"])} for r in top_ip_rows]

            mitre_rows = self._conn.execute(
                """
                SELECT mitre_technique, mitre_tactic, COUNT(*) as cnt
                FROM alerts
                GROUP BY mitre_technique, mitre_tactic
                ORDER BY cnt DESC
                LIMIT 8
                """
            ).fetchall()
            top_mitre = [
                {"technique": r["mitre_technique"], "tactic": r["mitre_tactic"], "count": int(r["cnt"])}
                for r in mitre_rows
            ]

            rule_hit_rows = self._conn.execute(
                "SELECT rule_id, COUNT(*) as alerts, SUM(hit_count) as hits FROM alerts GROUP BY rule_id"
            ).fetchall()
            rule_hits = {
                r["rule_id"]: {"alerts": int(r["alerts"]), "hits": int(r["hits"] or 0)} for r in rule_hit_rows
            }

            # Last 24 recent minute buckets based on stored events (last 20 minutes of activity or clock)
            ev_ts_rows = self._conn.execute(
                "SELECT substr(timestamp, 1, 16) as bucket, COUNT(*) as cnt "
                "FROM events GROUP BY bucket ORDER BY bucket DESC LIMIT 20"
            ).fetchall()
            al_ts_rows = self._conn.execute(
                "SELECT substr(last_seen, 1, 16) as bucket, COUNT(*) as cnt "
                "FROM alerts GROUP BY bucket ORDER BY bucket DESC LIMIT 20"
            ).fetchall()

            ev_map = {r["bucket"]: int(r["cnt"]) for r in ev_ts_rows}
            al_map = {r["bucket"]: int(r["cnt"]) for r in al_ts_rows}
            buckets = sorted(set(ev_map) | set(al_map))[-16:]
            timeline = [
                {"bucket": b.replace("T", " "), "events": ev_map.get(b, 0), "alerts": al_map.get(b, 0)}
                for b in buckets
            ]

            delivery_rows = self._conn.execute(
                "SELECT status, COUNT(*) as cnt FROM webhook_deliveries GROUP BY status"
            ).fetchall()
            delivery_stats = {"sent": 0, "dry_run": 0, "failed": 0}
            for r in delivery_rows:
                delivery_stats[r["status"]] = int(r["cnt"])

        return {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "critical_open": critical_open,
            "high_open": high_open,
            "unique_src_ips": unique_ips,
            "alerts_by_severity": alerts_by_severity,
            "alerts_by_status": alerts_by_status,
            "events_by_source": events_by_source,
            "top_attackers": top_attackers,
            "top_mitre": top_mitre,
            "rule_hits": rule_hits,
            "timeline": timeline,
            "delivery_stats": delivery_stats,
        }

    def prune_old_events(self, retention_days: int) -> int:
        if retention_days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat().replace("+00:00", "Z")
        with self._lock:
            cur = self._conn.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,))
            self._conn.commit()
            return int(cur.rowcount)

    # --- Users & Sessions ---

    def count_users(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    def create_user(self, username: str, password_hash: str, role: str) -> dict[str, Any]:
        if role not in VALID_ROLES:
            raise ValueError(f"Invalid role '{role}'")
        now = utc_now_iso()
        with self._lock:
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO users (username, password_hash, role, is_active, created_at)
                    VALUES (?, ?, ?, 1, ?)
                    """,
                    (username.strip(), password_hash, role, now),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Username '{username}' already exists") from exc
            row = self._conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
        return self._row_to_user(row, include_secret=False)

    def get_user_by_username(self, username: str, *, include_secret: bool = False) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE username = ?", (username.strip(),)).fetchone()
        return self._row_to_user(row, include_secret=include_secret) if row else None

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._row_to_user(row, include_secret=False) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
        return [self._row_to_user(r, include_secret=False) for r in rows]

    def update_user(
        self,
        user_id: int,
        *,
        role: str | None = None,
        is_active: bool | None = None,
        password_hash: str | None = None,
    ) -> dict[str, Any] | None:
        if role is not None and role not in VALID_ROLES:
            raise ValueError(f"Invalid role '{role}'")
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                return None
            new_role = role if role is not None else row["role"]
            new_active = int(is_active) if is_active is not None else int(row["is_active"])
            new_hash = password_hash if password_hash is not None else row["password_hash"]
            self._conn.execute(
                "UPDATE users SET role = ?, is_active = ?, password_hash = ? WHERE id = ?",
                (new_role, new_active, new_hash, user_id),
            )
            if not new_active:
                self._conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._row_to_user(updated, include_secret=False)

    def delete_user(self, user_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            self._conn.commit()
            return int(cur.rowcount) > 0

    def count_active_admins(self) -> int:
        with self._lock:
            return int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
                ).fetchone()[0]
            )

    def create_session(self, token_hash: str, user_id: int, expires_at: str, ip_address: str | None) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, ip_address) VALUES (?, ?, ?, ?, ?)",
                (token_hash, user_id, now, expires_at, ip_address),
            )
            self._conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, user_id))
            self._conn.commit()

    def get_session_user(self, token_hash: str) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT u.*, s.expires_at
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND u.is_active = 1
                """,
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            if str(row["expires_at"]) <= now:
                self._conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                self._conn.commit()
                return None
        return self._row_to_user(row, include_secret=False)

    def delete_session(self, token_hash: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            self._conn.commit()

    def prune_expired_sessions(self) -> int:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            self._conn.commit()
            return int(cur.rowcount)

    # --- Scoped API Keys ---

    def create_api_key(
        self, *, name: str, key_prefix: str, key_hash: str, scopes: list[str], created_by: str
    ) -> dict[str, Any]:
        clean_scopes = sorted(set(s.lower() for s in scopes))
        if not clean_scopes or not set(clean_scopes).issubset(VALID_API_SCOPES):
            raise ValueError(f"Scopes must be a non-empty subset of {sorted(VALID_API_SCOPES)}")
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO api_keys (name, key_prefix, key_hash, scopes_json, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (name.strip()[:80], key_prefix, key_hash, json.dumps(clean_scopes), created_by, now),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM api_keys WHERE id = ?", (cur.lastrowid,)).fetchone()
        return self._row_to_api_key(row)

    def lookup_api_key(self, key_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL", (key_hash,)
            ).fetchone()
            if not row:
                return None
            self._conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (utc_now_iso(), row["id"]))
            self._conn.commit()
        return self._row_to_api_key(row)

    def list_api_keys(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM api_keys ORDER BY id DESC").fetchall()
        return [self._row_to_api_key(r) for r in rows]

    def revoke_api_key(self, key_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
            if not row:
                return None
            if row["revoked_at"] is None:
                self._conn.execute("UPDATE api_keys SET revoked_at = ? WHERE id = ?", (utc_now_iso(), key_id))
                self._conn.commit()
            updated = self._conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        return self._row_to_api_key(updated)

    # --- Audit Trail ---

    def append_audit_log(
        self, *, actor: str, action: str, target: str, actor_ip: str | None = None, details: dict[str, Any] | None = None
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_logs (created_at, actor, actor_ip, action, target, details_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    utc_now_iso(),
                    actor[:120],
                    actor_ip,
                    action[:100],
                    target[:200],
                    json.dumps(details or {}, ensure_ascii=False)[:2000],
                ),
            )
            self._conn.commit()

    # --- Settings, Allowlist & Rule Overrides ---

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value_json"])
        except Exception:
            return default

    def set_setting(self, key: str, value: Any, updated_by: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO settings (key, value_json, updated_at, updated_by)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at,
                    updated_by = excluded.updated_by
                """,
                (key, json.dumps(value, ensure_ascii=False), utc_now_iso(), updated_by[:120]),
            )
            self._conn.commit()

    def list_allowlist(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM allowlist ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def add_allowlist_entry(self, *, cidr: str, rule_id: str, reason: str, created_by: str) -> dict[str, Any]:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO allowlist (cidr, rule_id, reason, created_by, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (cidr, rule_id or "*", reason.strip()[:240], created_by[:120], utc_now_iso()),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM allowlist WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)

    def delete_allowlist_entry(self, entry_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM allowlist WHERE id = ?", (entry_id,)).fetchone()
            if not row:
                return None
            self._conn.execute("DELETE FROM allowlist WHERE id = ?", (entry_id,))
            self._conn.commit()
        return dict(row)

    def get_rule_overrides(self) -> dict[str, bool]:
        with self._lock:
            rows = self._conn.execute("SELECT rule_id, enabled FROM rule_overrides").fetchall()
        return {r["rule_id"]: bool(r["enabled"]) for r in rows}

    def set_rule_override(self, rule_id: str, enabled: bool, updated_by: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO rule_overrides (rule_id, enabled, updated_at, updated_by)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(rule_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    updated_at = excluded.updated_at,
                    updated_by = excluded.updated_by
                """,
                (rule_id, int(enabled), utc_now_iso(), updated_by[:120]),
            )
            self._conn.commit()

    def delete_rule_override(self, rule_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM rule_overrides WHERE rule_id = ?", (rule_id,))
            self._conn.commit()

    def list_audit_logs(self, limit: int = 100, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with self._lock:
            total = int(self._conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0])
            rows = self._conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
        items = [
            {
                "id": int(r["id"]),
                "created_at": r["created_at"],
                "actor": r["actor"],
                "actor_ip": r["actor_ip"],
                "action": r["action"],
                "target": r["target"],
                "details": json.loads(r["details_json"]),
            }
            for r in rows
        ]
        return items, total

    @staticmethod
    def _row_to_user(row: sqlite3.Row, *, include_secret: bool) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": int(row["id"]),
            "username": row["username"],
            "role": row["role"],
            "is_active": bool(row["is_active"]),
            "created_at": row["created_at"],
            "last_login_at": row["last_login_at"],
        }
        if include_secret:
            out["password_hash"] = row["password_hash"]
        return out

    @staticmethod
    def _row_to_api_key(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "name": row["name"],
            "key_prefix": row["key_prefix"],
            "scopes": json.loads(row["scopes_json"]),
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "last_used_at": row["last_used_at"],
            "revoked_at": row["revoked_at"],
            "active": row["revoked_at"] is None,
        }

    # --- Source Heartbeats, IP Intel Cache & Safe Online Backup ---

    def touch_source_heartbeat(self, host: str, source_type: str, seen_at: str | None = None) -> None:
        now = utc_now_iso()
        key = f"{host or 'unknown'}::{source_type or 'custom'}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO source_heartbeats (source_key, host, source_type, last_seen_at, event_count, stale_alerted)
                VALUES (?, ?, ?, ?, 1, 0)
                ON CONFLICT(source_key) DO UPDATE SET
                    last_seen_at = excluded.last_seen_at,
                    event_count = event_count + 1,
                    stale_alerted = 0
                """,
                (key[:160], (host or "unknown")[:100], (source_type or "custom")[:40], now),
            )
            self._conn.commit()

    def list_source_heartbeats(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM source_heartbeats ORDER BY last_seen_at DESC").fetchall()
        return [dict(r) for r in rows]

    def mark_heartbeat_stale_alerted(self, source_key: str, alerted: bool = True) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE source_heartbeats SET stale_alerted = ? WHERE source_key = ?",
                (int(alerted), source_key),
            )
            self._conn.commit()

    def get_ip_intel(self, ip: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM ip_intel_cache WHERE ip = ?", (ip,)).fetchone()
        return dict(row) if row else None

    def put_ip_intel(self, record: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ip_intel_cache (ip, ip_scope, country, isp, abuse_score, total_reports, provider, checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    ip_scope = excluded.ip_scope,
                    country = excluded.country,
                    isp = excluded.isp,
                    abuse_score = excluded.abuse_score,
                    total_reports = excluded.total_reports,
                    provider = excluded.provider,
                    checked_at = excluded.checked_at
                """,
                (
                    record["ip"],
                    record["ip_scope"],
                    record.get("country"),
                    record.get("isp"),
                    record.get("abuse_score"),
                    record.get("total_reports"),
                    record["provider"],
                    record.get("checked_at") or utc_now_iso(),
                ),
            )
            self._conn.commit()
        return record

    def backup_database(self, dest_path: Path) -> int:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            dest = sqlite3.connect(str(dest_path))
            try:
                self._conn.backup(dest)
            finally:
                dest.close()
        return int(dest_path.stat().st_size)

    def clear_all_data(self) -> None:
        """Reset lab tables (useful for re-running demo scenarios cleanly)."""
        with self._lock:
            self._conn.execute("DELETE FROM webhook_deliveries")
            self._conn.execute("DELETE FROM alerts")
            self._conn.execute("DELETE FROM events")
            self._conn.execute("DELETE FROM source_heartbeats")
            self._conn.commit()

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "timestamp": row["timestamp"],
            "source_type": row["source_type"],
            "event_action": row["event_action"],
            "outcome": row["outcome"],
            "severity": row["severity"],
            "host": row["host"],
            "src_ip": row["src_ip"],
            "src_port": row["src_port"],
            "dst_ip": row["dst_ip"],
            "dst_port": row["dst_port"],
            "user": row["user"],
            "http_method": row["http_method"],
            "http_path": row["http_path"],
            "http_status": row["http_status"],
            "user_agent": row["user_agent"],
            "dns_query": row["dns_query"],
            "signature": row["signature"],
            "message": row["message"],
            "raw": row["raw"],
            "metadata": json.loads(row["metadata_json"]),
        }

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> AlertRecord:
        return AlertRecord(
            id=int(row["id"]),
            rule_id=row["rule_id"],
            title=row["title"],
            description=row["description"],
            severity=row["severity"],
            status=row["status"],
            group_key=row["group_key"],
            entity=row["entity"],
            mitre_tactic=row["mitre_tactic"],
            mitre_technique=row["mitre_technique"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            hit_count=int(row["hit_count"]),
            src_ip=row["src_ip"],
            user=row["user"],
            host=row["host"],
            source_type=row["source_type"],
            evidence_event_ids=json.loads(row["evidence_event_ids_json"]),
            sample_message=row["sample_message"],
            analyst_note=row["analyst_note"],
            tags=json.loads(row["tags_json"]),
        )
