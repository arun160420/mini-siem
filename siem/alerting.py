"""Alert pipeline supporting console, JSONL audit file, Discord, Slack, and HMAC-signed webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import queue
import smtplib
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from .config import SEVERITY_ORDER, SiemConfig
from .models import AlertRecord, utc_now_iso
from .storage import SiemStore

DISCORD_COLORS = {
    "critical": 0xEF4444,
    "high": 0xF97316,
    "medium": 0xEAB308,
    "low": 0x38BDF8,
}

SLACK_ICONS = {
    "critical": ":rotating_light:",
    "high": ":warning:",
    "medium": ":large_orange_diamond:",
    "low": ":information_source:",
}


def format_discord_payload(alert: AlertRecord) -> dict[str, Any]:
    return {
        "username": "Mini-SIEM Alert Pipeline",
        "embeds": [
            {
                "title": f"[{alert.severity.upper()}] {alert.title}",
                "description": alert.description[:400],
                "color": DISCORD_COLORS.get(alert.severity, 0x94A3B8),
                "fields": [
                    {"name": "Entity", "value": f"`{alert.entity}`", "inline": True},
                    {"name": "Rule ID", "value": f"`{alert.rule_id}`", "inline": True},
                    {"name": "Hits", "value": str(alert.hit_count), "inline": True},
                    {"name": "MITRE Tactic", "value": alert.mitre_tactic, "inline": True},
                    {"name": "MITRE Technique", "value": alert.mitre_technique, "inline": True},
                    {"name": "Host", "value": alert.host or "unknown", "inline": True},
                    {"name": "Evidence Sample", "value": f"```{(alert.sample_message or 'n/a')[:500]}```", "inline": False},
                ],
                "footer": {"text": f"Alert #{alert.id or 'test'} | Status: {alert.status}"},
                "timestamp": alert.last_seen,
            }
        ],
    }


def format_slack_payload(alert: AlertRecord) -> dict[str, Any]:
    icon = SLACK_ICONS.get(alert.severity, ":bell:")
    return {
        "text": f"[{alert.severity.upper()}] {alert.title} ({alert.entity})",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"{alert.severity.upper()} | {alert.title}"[:150]},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"{icon} {alert.description}"},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Entity:*\n`{alert.entity}`"},
                    {"type": "mrkdwn", "text": f"*Rule:*\n`{alert.rule_id}`"},
                    {"type": "mrkdwn", "text": f"*MITRE:*\n{alert.mitre_technique}"},
                    {"type": "mrkdwn", "text": f"*Host:*\n{alert.host or 'unknown'}"},
                ],
            },
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"Sample: `{(alert.sample_message or 'n/a')[:300]}` | Last seen: {alert.last_seen}"},
                ],
            },
        ],
    }


def format_generic_payload(alert: AlertRecord) -> dict[str, Any]:
    return {
        "event": "siem.alert",
        "version": "1.0",
        "dispatched_at": utc_now_iso(),
        "alert": alert.to_dict(),
    }


def format_teams_payload(alert: AlertRecord) -> dict[str, Any]:
    color = {"critical": "EF4444", "high": "F97316", "medium": "EAB308", "low": "38BDF8"}.get(alert.severity, "64748B")
    return {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": color,
        "summary": f"[{alert.severity.upper()}] {alert.title}",
        "sections": [
            {
                "activityTitle": f"[{alert.severity.upper()}] {alert.title}",
                "activitySubtitle": alert.mitre_technique,
                "text": alert.description,
                "facts": [
                    {"name": "Entity", "value": alert.entity},
                    {"name": "Rule ID", "value": alert.rule_id},
                    {"name": "Host", "value": alert.host or "unknown"},
                    {"name": "Hits", "value": str(alert.hit_count)},
                    {"name": "Sample", "value": (alert.sample_message or "n/a")[:280]},
                ],
            }
        ],
    }


def format_telegram_payload(alert: AlertRecord, chat_id: str) -> dict[str, Any]:
    text = (
        f"[{alert.severity.upper()}] {alert.title}\n"
        f"Entity: {alert.entity}\n"
        f"Rule: {alert.rule_id}\n"
        f"MITRE: {alert.mitre_technique}\n"
        f"Sample: {(alert.sample_message or 'n/a')[:300]}"
    )
    return {"chat_id": chat_id, "text": text, "disable_web_page_preview": True}


def sign_hmac_sha256(secret: str, body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _is_valid_webhook_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


class AlertDispatcher:
    """Delivers triggered alerts to local sinks and external webhooks with retry and delivery logging."""

    def __init__(self, config: SiemConfig, store: SiemStore) -> None:
        self.config = config
        self.store = store
        self.jsonl_path: Path = config.resolve_path(config.jsonl_path)
        self._file_lock = threading.Lock()
        self._queue: queue.Queue[AlertRecord | None] = queue.Queue(maxsize=500)
        self._worker: threading.Thread | None = None
        self._running = False

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._worker = threading.Thread(target=self._run_worker, name="siem-alert-dispatcher", daemon=True)
        self._worker.start()

    def stop(self, timeout: float = 2.0) -> None:
        if not self._running:
            return
        self._running = False
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        if self._worker:
            self._worker.join(timeout=timeout)

    def _run_worker(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                break
            try:
                self.dispatch_sync(item)
            except Exception as exc:
                print(f"[SIEM][ALERT-ERROR] {exc}", flush=True)
            finally:
                self._queue.task_done()

    def should_dispatch(self, alert: AlertRecord) -> bool:
        return SEVERITY_ORDER.get(alert.severity, 0) >= SEVERITY_ORDER.get(self.config.min_alert_severity, 1)

    def enqueue(self, alert: AlertRecord) -> None:
        if not self.should_dispatch(alert):
            return
        if self._running:
            try:
                self._queue.put_nowait(alert)
                return
            except queue.Full:
                pass
        self.dispatch_sync(alert)

    def dispatch_sync(self, alert: AlertRecord) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        if not self.should_dispatch(alert):
            return results

        if self.config.console_alerts:
            print(
                f"[SIEM][{alert.severity.upper()}] {alert.title} | {alert.entity} | "
                f"mitre={alert.mitre_technique} | sample={alert.sample_message[:140]}",
                flush=True,
            )

        if self.config.jsonl_alerts:
            self._write_jsonl(alert)

        channels = [
            ("discord", self.config.discord_webhook_url, format_discord_payload(alert), ""),
            ("slack", self.config.slack_webhook_url, format_slack_payload(alert), ""),
            ("teams", self.config.teams_webhook_url, format_teams_payload(alert), ""),
            (
                "generic",
                self.config.generic_webhook_url,
                format_generic_payload(alert),
                self.config.generic_webhook_secret,
            ),
        ]
        for channel, url, payload, secret in channels:
            if url:
                results.append(self._send_webhook(alert, channel, url, payload, secret))
            elif self.config.dry_run_when_unconfigured and channel in {"discord", "slack", "generic"}:
                preview = json.dumps(payload, ensure_ascii=False)
                self.store.record_delivery(
                    alert_id=alert.id,
                    channel=channel,
                    status="dry_run",
                    http_status=None,
                    attempts=0,
                    latency_ms=0,
                    error_message="Webhook URL not configured (dry-run preview logged)",
                    payload_preview=preview,
                )
                results.append({"channel": channel, "status": "dry_run"})

        if self.config.telegram_bot_token and self.config.telegram_chat_id:
            tg_url = f"https://api.telegram.org/bot{self.config.telegram_bot_token}/sendMessage"
            results.append(
                self._send_webhook(alert, "telegram", tg_url, format_telegram_payload(alert, self.config.telegram_chat_id), "")
            )

        if self.config.smtp_host and self.config.smtp_to:
            results.append(self._send_smtp(alert))
        return results

    def _send_smtp(self, alert: AlertRecord) -> dict[str, Any]:
        msg = EmailMessage()
        msg["Subject"] = f"[Mini-SIEM][{alert.severity.upper()}] {alert.title}"
        msg["From"] = self.config.smtp_from or self.config.smtp_user or "mini-siem@localhost"
        msg["To"] = self.config.smtp_to
        body = (
            f"Severity: {alert.severity.upper()}\nRule: {alert.rule_id}\nEntity: {alert.entity}\n"
            f"MITRE: {alert.mitre_tactic} / {alert.mitre_technique}\nLast seen: {alert.last_seen}\n\n"
            f"{alert.description}\n\nSample:\n{alert.sample_message}\n"
        )
        msg.set_content(body)
        start = time.monotonic()
        try:
            with smtplib.SMTP(self.config.smtp_host, self.config.smtp_port, timeout=self.config.webhook_timeout_seconds) as smtp:
                if self.config.smtp_use_tls:
                    smtp.starttls()
                if self.config.smtp_user:
                    smtp.login(self.config.smtp_user, self.config.smtp_password)
                smtp.send_message(msg)
            latency = int((time.monotonic() - start) * 1000)
            self.store.record_delivery(
                alert_id=alert.id,
                channel="smtp",
                status="sent",
                http_status=250,
                attempts=1,
                latency_ms=latency,
                payload_preview=json.dumps({"to": self.config.smtp_to, "subject": msg["Subject"]}),
            )
            return {"channel": "smtp", "status": "sent"}
        except Exception as exc:
            latency = int((time.monotonic() - start) * 1000)
            self.store.record_delivery(
                alert_id=alert.id,
                channel="smtp",
                status="failed",
                attempts=1,
                latency_ms=latency,
                error_message=str(exc),
                payload_preview=json.dumps({"to": self.config.smtp_to, "subject": msg["Subject"]}),
            )
            return {"channel": "smtp", "status": "failed", "error": str(exc)}

    def apply_settings(self, stored: dict[str, Any] | None) -> None:
        if not stored or not isinstance(stored, dict):
            return
        for key in (
            "discord_webhook_url",
            "slack_webhook_url",
            "teams_webhook_url",
            "telegram_bot_token",
            "telegram_chat_id",
            "generic_webhook_url",
            "generic_webhook_secret",
            "smtp_host",
            "smtp_user",
            "smtp_password",
            "smtp_from",
            "smtp_to",
        ):
            if key in stored:
                setattr(self.config, key, str(stored[key] or "").strip())
        if "smtp_port" in stored:
            try:
                self.config.smtp_port = int(stored["smtp_port"])
            except (TypeError, ValueError):
                pass
        if "smtp_use_tls" in stored:
            self.config.smtp_use_tls = bool(stored["smtp_use_tls"])
        if "min_alert_severity" in stored and str(stored["min_alert_severity"]).lower() in SEVERITY_ORDER:
            self.config.min_alert_severity = str(stored["min_alert_severity"]).lower()
        if "dry_run_when_unconfigured" in stored:
            self.config.dry_run_when_unconfigured = bool(stored["dry_run_when_unconfigured"])

    def get_public_settings(self) -> dict[str, Any]:
        def _mask(url: str) -> str:
            if not url:
                return ""
            parsed = urllib.parse.urlparse(url)
            tail = parsed.path[-6:] if len(parsed.path) > 6 else ""
            return f"{parsed.scheme}://{parsed.netloc}/...{tail}"

        return {
            "discord_configured": bool(self.config.discord_webhook_url),
            "discord_preview": _mask(self.config.discord_webhook_url),
            "slack_configured": bool(self.config.slack_webhook_url),
            "slack_preview": _mask(self.config.slack_webhook_url),
            "teams_configured": bool(self.config.teams_webhook_url),
            "teams_preview": _mask(self.config.teams_webhook_url),
            "telegram_configured": bool(self.config.telegram_bot_token and self.config.telegram_chat_id),
            "telegram_chat_id": self.config.telegram_chat_id,
            "generic_configured": bool(self.config.generic_webhook_url),
            "generic_preview": _mask(self.config.generic_webhook_url),
            "generic_secret_configured": bool(self.config.generic_webhook_secret),
            "smtp_configured": bool(self.config.smtp_host and self.config.smtp_to),
            "smtp_host": self.config.smtp_host,
            "smtp_port": self.config.smtp_port,
            "smtp_to": self.config.smtp_to,
            "smtp_from": self.config.smtp_from,
            "smtp_user": self.config.smtp_user,
            "smtp_use_tls": self.config.smtp_use_tls,
            "min_alert_severity": self.config.min_alert_severity,
            "dry_run_when_unconfigured": self.config.dry_run_when_unconfigured,
        }

    def channel_status(self) -> list[dict[str, Any]]:
        return [
            {
                "channel": "console",
                "configured": True,
                "enabled": self.config.console_alerts,
                "mode": "live" if self.config.console_alerts else "disabled",
            },
            {
                "channel": "jsonl_audit_log",
                "configured": True,
                "enabled": self.config.jsonl_alerts,
                "target": str(self.config.jsonl_path),
                "mode": "live" if self.config.jsonl_alerts else "disabled",
            },
            {
                "channel": "discord",
                "configured": bool(self.config.discord_webhook_url),
                "enabled": bool(self.config.discord_webhook_url) or self.config.dry_run_when_unconfigured,
                "mode": "live" if self.config.discord_webhook_url else ("dry_run" if self.config.dry_run_when_unconfigured else "disabled"),
            },
            {
                "channel": "slack",
                "configured": bool(self.config.slack_webhook_url),
                "enabled": bool(self.config.slack_webhook_url) or self.config.dry_run_when_unconfigured,
                "mode": "live" if self.config.slack_webhook_url else ("dry_run" if self.config.dry_run_when_unconfigured else "disabled"),
            },
            {
                "channel": "teams",
                "configured": bool(self.config.teams_webhook_url),
                "enabled": bool(self.config.teams_webhook_url),
                "mode": "live" if self.config.teams_webhook_url else "disabled",
            },
            {
                "channel": "telegram",
                "configured": bool(self.config.telegram_bot_token and self.config.telegram_chat_id),
                "enabled": bool(self.config.telegram_bot_token and self.config.telegram_chat_id),
                "mode": "live" if (self.config.telegram_bot_token and self.config.telegram_chat_id) else "disabled",
            },
            {
                "channel": "smtp",
                "configured": bool(self.config.smtp_host and self.config.smtp_to),
                "enabled": bool(self.config.smtp_host and self.config.smtp_to),
                "mode": "live" if (self.config.smtp_host and self.config.smtp_to) else "disabled",
            },
            {
                "channel": "generic",
                "configured": bool(self.config.generic_webhook_url),
                "hmac_signed": bool(self.config.generic_webhook_secret),
                "enabled": bool(self.config.generic_webhook_url) or self.config.dry_run_when_unconfigured,
                "mode": "live" if self.config.generic_webhook_url else ("dry_run" if self.config.dry_run_when_unconfigured else "disabled"),
            },
        ]

    def _write_jsonl(self, alert: AlertRecord) -> None:
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(alert.to_dict(), ensure_ascii=False) + "\n"
        with self._file_lock:
            with self.jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(line)

    def _send_webhook(
        self, alert: AlertRecord, channel: str, url: str, payload: dict[str, Any], secret: str
    ) -> dict[str, Any]:
        preview = json.dumps(payload, ensure_ascii=False)
        if not _is_valid_webhook_url(url):
            err = "Invalid webhook URL scheme (only http/https allowed)"
            self.store.record_delivery(
                alert_id=alert.id,
                channel=channel,
                status="failed",
                error_message=err,
                payload_preview=preview,
            )
            return {"channel": channel, "status": "failed", "error": err}

        body = preview.encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Mini-SIEM-Alert-Pipeline/1.0",
        }
        if secret:
            headers["X-SIEM-Signature-256"] = sign_hmac_sha256(secret, body)

        max_attempts = max(1, self.config.webhook_max_retries + 1)
        last_status: int | None = None
        last_err: str | None = None
        start = time.monotonic()

        for attempt in range(1, max_attempts + 1):
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.config.webhook_timeout_seconds) as resp:
                    last_status = int(resp.getcode())
                    latency = int((time.monotonic() - start) * 1000)
                    self.store.record_delivery(
                        alert_id=alert.id,
                        channel=channel,
                        status="sent",
                        http_status=last_status,
                        attempts=attempt,
                        latency_ms=latency,
                        payload_preview=preview,
                    )
                    return {"channel": channel, "status": "sent", "http_status": last_status, "attempts": attempt}
            except urllib.error.HTTPError as exc:
                last_status = int(exc.code)
                last_err = f"HTTP {exc.code}: {exc.reason}"
                if last_status < 500 and last_status != 429:
                    break
            except Exception as exc:
                last_err = str(exc)

            if attempt < max_attempts:
                time.sleep(0.25 * attempt)

        latency = int((time.monotonic() - start) * 1000)
        self.store.record_delivery(
            alert_id=alert.id,
            channel=channel,
            status="failed",
            http_status=last_status,
            attempts=max_attempts,
            latency_ms=latency,
            error_message=last_err,
            payload_preview=preview,
        )
        return {"channel": channel, "status": "failed", "http_status": last_status, "error": last_err}
