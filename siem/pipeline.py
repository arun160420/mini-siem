"""Central event ingestion pipeline connecting parsers, SQLite store, detection engine, alerting, and SSE stream."""

from __future__ import annotations

import json
import queue
import threading
from typing import Any

from .alerting import AlertDispatcher
from .auth import AuthManager
from .config import SiemConfig
from .engine import DetectionEngine
from .models import AlertRecord, NormalizedEvent, utc_now_iso
from .parsers import parse_json_event, parse_line
from .storage import SiemStore


class EventBroadcaster:
    """In-memory pub/sub fan-out for Server-Sent Events (SSE) clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[queue.Queue[str]] = []

    def subscribe(self) -> queue.Queue[str]:
        q: queue.Queue[str] = queue.Queue(maxsize=100)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[str]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def publish(self, event_name: str, payload: dict[str, Any]) -> None:
        frame = f"event: {event_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
        with self._lock:
            dead: list[queue.Queue[str]] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(frame)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.remove(q)


class SiemPipeline:
    """End-to-end SIEM orchestration facade."""

    def __init__(self, config: SiemConfig) -> None:
        self.config = config
        self.store = SiemStore(config.resolve_path(config.db_path))
        self.engine = DetectionEngine(
            config.resolve_path(config.rules_dir),
            self.store,
            default_cooldown_seconds=config.default_cooldown_seconds,
            max_window_seconds=config.max_window_seconds,
        )
        self.dispatcher = AlertDispatcher(config, self.store)
        self.dispatcher.apply_settings(self.store.get_setting("webhooks"))
        self.auth = AuthManager(config, self.store)
        self.broadcaster = EventBroadcaster()
        self.started_at = utc_now_iso()

    def update_webhook_settings(self, payload: dict[str, Any], actor: str) -> dict[str, Any]:
        from .alerting import _is_valid_webhook_url
        from .config import SEVERITY_ORDER

        current = self.store.get_setting("webhooks", {}) or {}
        updated: dict[str, Any] = {
            "discord_webhook_url": current.get("discord_webhook_url", self.config.discord_webhook_url),
            "slack_webhook_url": current.get("slack_webhook_url", self.config.slack_webhook_url),
            "teams_webhook_url": current.get("teams_webhook_url", self.config.teams_webhook_url),
            "telegram_bot_token": current.get("telegram_bot_token", self.config.telegram_bot_token),
            "telegram_chat_id": current.get("telegram_chat_id", self.config.telegram_chat_id),
            "generic_webhook_url": current.get("generic_webhook_url", self.config.generic_webhook_url),
            "generic_webhook_secret": current.get("generic_webhook_secret", self.config.generic_webhook_secret),
            "smtp_host": current.get("smtp_host", self.config.smtp_host),
            "smtp_port": current.get("smtp_port", self.config.smtp_port),
            "smtp_user": current.get("smtp_user", self.config.smtp_user),
            "smtp_password": current.get("smtp_password", self.config.smtp_password),
            "smtp_from": current.get("smtp_from", self.config.smtp_from),
            "smtp_to": current.get("smtp_to", self.config.smtp_to),
            "smtp_use_tls": current.get("smtp_use_tls", self.config.smtp_use_tls),
            "min_alert_severity": current.get("min_alert_severity", self.config.min_alert_severity),
            "dry_run_when_unconfigured": current.get(
                "dry_run_when_unconfigured", self.config.dry_run_when_unconfigured
            ),
        }

        for url_field in ("discord_webhook_url", "slack_webhook_url", "teams_webhook_url", "generic_webhook_url"):
            clear_flag = f"clear_{url_field.split('_')[0]}"
            if payload.get(clear_flag):
                updated[url_field] = ""
            elif payload.get(url_field):
                candidate = str(payload[url_field]).strip()
                if not _is_valid_webhook_url(candidate):
                    raise ValueError(f"Invalid URL for {url_field} (must start with http:// or https://)")
                updated[url_field] = candidate

        for key in ("telegram_bot_token", "telegram_chat_id", "smtp_host", "smtp_user", "smtp_password", "smtp_from", "smtp_to"):
            if payload.get(f"clear_{key}"):
                updated[key] = ""
            elif key in payload and str(payload[key]).strip():
                updated[key] = str(payload[key]).strip()
        if payload.get("clear_telegram"):
            updated["telegram_bot_token"] = ""
            updated["telegram_chat_id"] = ""
        if payload.get("clear_smtp"):
            for sk in ("smtp_host", "smtp_user", "smtp_password", "smtp_from", "smtp_to"):
                updated[sk] = ""
        if "smtp_port" in payload and payload["smtp_port"]:
            updated["smtp_port"] = int(payload["smtp_port"])
        if "smtp_use_tls" in payload:
            updated["smtp_use_tls"] = bool(payload["smtp_use_tls"])

        if payload.get("clear_generic_secret"):
            updated["generic_webhook_secret"] = ""
        elif payload.get("generic_webhook_secret"):
            updated["generic_webhook_secret"] = str(payload["generic_webhook_secret"]).strip()

        if "min_alert_severity" in payload and payload["min_alert_severity"]:
            sev = str(payload["min_alert_severity"]).lower()
            if sev not in SEVERITY_ORDER or sev == "info":
                raise ValueError("min_alert_severity must be low, medium, high, or critical")
            updated["min_alert_severity"] = sev

        if "dry_run_when_unconfigured" in payload:
            updated["dry_run_when_unconfigured"] = bool(payload["dry_run_when_unconfigured"])

        self.store.set_setting("webhooks", updated, actor)
        self.dispatcher.apply_settings(updated)
        return self.dispatcher.get_public_settings()

    def add_allowlist(self, *, cidr: str, rule_id: str, reason: str, actor: str) -> dict[str, Any]:
        import ipaddress

        raw_cidr = (cidr or "").strip()
        if not raw_cidr:
            raise ValueError("IP address or CIDR range is required")
        normalized = str(ipaddress.ip_network(raw_cidr, strict=False))
        scoped = (rule_id or "*").strip() or "*"
        entry = self.store.add_allowlist_entry(cidr=normalized, rule_id=scoped, reason=reason, created_by=actor)
        self.engine.reload_allowlist()
        return entry

    def delete_allowlist(self, entry_id: int) -> dict[str, Any]:
        removed = self.store.delete_allowlist_entry(entry_id)
        if not removed:
            raise LookupError("Allowlist entry not found")
        self.engine.reload_allowlist()
        return removed

    def start(self) -> None:
        self.dispatcher.start()

    def stop(self) -> None:
        self.dispatcher.stop()
        self.store.close()

    def ingest_event(self, event: NormalizedEvent) -> dict[str, Any]:
        saved_event = self.store.insert_event(event)
        self.store.touch_source_heartbeat(saved_event.host, saved_event.source_type, saved_event.timestamp)
        emissions = self.engine.evaluate(saved_event)
        new_alerts: list[dict[str, Any]] = []
        updated_alerts: list[dict[str, Any]] = []

        for emission in emissions:
            alert_dict = emission.alert.to_dict()
            if emission.is_new:
                new_alerts.append(alert_dict)
                self.dispatcher.enqueue(emission.alert)
                self.broadcaster.publish("alert", {"kind": "new", "alert": alert_dict})
            else:
                updated_alerts.append(alert_dict)
                self.broadcaster.publish("alert", {"kind": "updated", "alert": alert_dict})

        self.broadcaster.publish("event", saved_event.to_dict())
        return {
            "event": saved_event.to_dict(),
            "new_alerts": new_alerts,
            "updated_alerts": updated_alerts,
        }

    def ingest_line(self, line: str, parser_hint: str = "auto") -> dict[str, Any] | None:
        event = parse_line(line, parser_hint=parser_hint)
        if event is None:
            return None
        return self.ingest_event(event)

    def ingest_json_obj(self, obj: dict[str, Any]) -> dict[str, Any]:
        return self.ingest_event(parse_json_event(obj))

    def ingest_file(self, path: str, parser_hint: str = "auto") -> dict[str, int]:
        from pathlib import Path

        file_path = Path(path)
        events_ingested = 0
        alerts_created = 0
        alerts_updated = 0
        skipped = 0

        with file_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                res = self.ingest_line(line, parser_hint=parser_hint)
                if res is None:
                    skipped += 1
                    continue
                events_ingested += 1
                alerts_created += len(res["new_alerts"])
                alerts_updated += len(res["updated_alerts"])

        return {
            "events_ingested": events_ingested,
            "alerts_created": alerts_created,
            "alerts_updated": alerts_updated,
            "skipped_lines": skipped,
        }

    def send_test_alert(self) -> dict[str, Any]:
        test_alert = AlertRecord(
            id=None,
            rule_id="pipeline_self_test",
            title="Pipeline Health Verification Alert",
            description="Synthetic alert sent from the Mini-SIEM Pipeline panel to validate sinks and webhook formatting.",
            severity="low",
            status="resolved",
            group_key="lab-selftest",
            entity="host=siem-core",
            mitre_tactic="Validation",
            mitre_technique="Pipeline Test",
            first_seen=utc_now_iso(),
            last_seen=utc_now_iso(),
            hit_count=1,
            src_ip="127.0.0.1",
            host="siem-core",
            source_type="system",
            sample_message="Synthetic connectivity test triggered by operator.",
            tags=["selftest", "pipeline"],
        )
        results = self.dispatcher.dispatch_sync(test_alert)
        return {"status": "ok", "results": results}

    def prometheus_metrics(self) -> str:
        s = self.store.get_summary_metrics()
        lines = [
            "# HELP mini_siem_events_total Total normalized events stored.",
            "# TYPE mini_siem_events_total gauge",
            f"mini_siem_events_total {s['total_events']}",
            "# HELP mini_siem_alerts_total Total alerts stored by severity.",
            "# TYPE mini_siem_alerts_total gauge",
        ]
        for sev, cnt in s["alerts_by_severity"].items():
            lines.append(f'mini_siem_alerts_total{{severity="{sev}"}} {cnt}')
        lines.extend([
            "# HELP mini_siem_alerts_open Open alerts requiring attention.",
            "# TYPE mini_siem_alerts_open gauge",
            f"mini_siem_alerts_open {s['open_alerts']}",
            "# HELP mini_siem_alerts_suppressed_total Alerts suppressed by CIDR allowlist.",
            "# TYPE mini_siem_alerts_suppressed_total counter",
            f"mini_siem_alerts_suppressed_total {self.engine.suppressed_count}",
            "# HELP mini_siem_rules_loaded Loaded YAML detection rules.",
            "# TYPE mini_siem_rules_loaded gauge",
            f"mini_siem_rules_loaded {len(self.engine.rules)}",
            "# HELP mini_siem_webhook_deliveries_total Webhook deliveries by status.",
            "# TYPE mini_siem_webhook_deliveries_total gauge",
        ])
        for st, cnt in s["delivery_stats"].items():
            lines.append(f'mini_siem_webhook_deliveries_total{{status="{st}"}} {cnt}')
        lines.extend([
            "# HELP mini_siem_sources_tracked Tracked log source heartbeats.",
            "# TYPE mini_siem_sources_tracked gauge",
            f"mini_siem_sources_tracked {len(self.store.list_source_heartbeats())}",
        ])
        return "\n".join(lines) + "\n"

    def reset_lab_data(self) -> None:
        self.engine.reset_state()
        self.store.clear_all_data()
        self.broadcaster.publish("reset", {"timestamp": utc_now_iso()})
