"""Integration tests for UI webhook settings, CIDR allowlist suppression, rule CRUD/toggles, and Windows rules."""

from __future__ import annotations

import http.cookiejar
import json
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from siem.config import SiemConfig
from siem.models import NormalizedEvent
from siem.pipeline import SiemPipeline
from siem.server import create_server

ROOT = Path(__file__).resolve().parent.parent


class _Client:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def req(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers={"Content-Type": "application/json"},
            method=method,
        )
        try:
            with self.opener.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))


class TestStage2Features(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        # Copy rules into temp dir so custom rule tests never pollute the real repo.
        self.rules_dir = self.tmp_dir / "rules"
        shutil.copytree(ROOT / "rules", self.rules_dir)

        self.cfg = SiemConfig(
            base_dir=self.tmp_dir,
            host="127.0.0.1",
            port=0,
            db_path=str(self.tmp_dir / "stage2.db"),
            rules_dir=str(self.rules_dir),
            console_alerts=False,
            jsonl_alerts=False,
            dry_run_when_unconfigured=False,
        )
        self.pipeline = SiemPipeline(self.cfg)
        self.pipeline.start()
        self.server = create_server(self.pipeline, self.cfg)
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        self.client = _Client(f"http://127.0.0.1:{self.server.server_address[1]}")

        st, _ = self.client.req("POST", "/api/auth/setup", {"username": "admin", "password": "AdminPassword123!"})
        self.assertEqual(st, 201)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.pipeline.stop()
        self._tmp.cleanup()

    def test_webhook_settings_masking_and_clear(self) -> None:
        st, saved = self.client.req(
            "POST",
            "/api/admin/settings/webhooks",
            {
                "discord_webhook_url": "https://discord.com/api/webhooks/123456/secretABCDEF",
                "generic_webhook_url": "https://hooks.example.com/siem",
                "generic_webhook_secret": "supersecretkey",
                "min_alert_severity": "high",
            },
        )
        self.assertEqual(st, 200)
        self.assertTrue(saved["discord_configured"])
        self.assertNotIn("secretABCDEF", json.dumps(saved))
        self.assertTrue(saved["generic_secret_configured"])
        self.assertEqual(saved["min_alert_severity"], "high")

        # Updating min_alert_severity with blank URL preserves existing webhook
        st, kept = self.client.req(
            "POST", "/api/admin/settings/webhooks", {"min_alert_severity": "medium", "discord_webhook_url": ""}
        )
        self.assertEqual(st, 200)
        self.assertTrue(kept["discord_configured"])
        self.assertEqual(kept["min_alert_severity"], "medium")

        # Clearing discord removes it
        st, cleared = self.client.req("POST", "/api/admin/settings/webhooks", {"clear_discord": True})
        self.assertEqual(st, 200)
        self.assertFalse(cleared["discord_configured"])

        # Reject invalid URL scheme
        st, _ = self.client.req(
            "POST", "/api/admin/settings/webhooks", {"discord_webhook_url": "file:///etc/passwd"}
        )
        self.assertEqual(st, 400)

    def test_cidr_allowlist_suppresses_and_restores_alerts(self) -> None:
        st, entry = self.client.req(
            "POST",
            "/api/admin/allowlist",
            {"cidr": "198.51.100.0/24", "rule_id": "web_sqli_probe", "reason": "Authorized scanner"},
        )
        self.assertEqual(st, 201)
        self.assertEqual(entry["cidr"], "198.51.100.0/24")

        sqli_line = '198.51.100.55 - - [26/Dec/2026:12:00:00 +0000] "GET /s?q=%27%20UNION%20SELECT%201-- HTTP/1.1" 500 50 "-" "Mozilla/5.0"'
        st, res = self.client.req("POST", "/api/ingest/raw", {"parser": "nginx", "line": sqli_line})
        self.assertEqual(st, 201)
        self.assertEqual(res["alerts_created"], 0)
        self.assertEqual(self.pipeline.engine.suppressed_count, 1)

        # Removing suppression restores alerting
        st, _ = self.client.req("DELETE", f"/api/admin/allowlist/{entry['id']}")
        self.assertEqual(st, 200)
        st, res2 = self.client.req("POST", "/api/ingest/raw", {"parser": "nginx", "line": sqli_line})
        self.assertEqual(st, 201)
        self.assertEqual(res2["alerts_created"], 1)

    def test_rule_toggle_and_custom_rule_crud(self) -> None:
        # Disable built-in XSS rule and confirm it stays disabled after reload
        st, toggled = self.client.req("PATCH", "/api/admin/rules/web_xss_probe", {"enabled": False})
        self.assertEqual(st, 200)
        self.assertFalse(toggled["enabled"])
        self.pipeline.engine.reload_rules()
        self.assertFalse(self.pipeline.engine.get_rule("web_xss_probe")["enabled"])

        # Cannot delete built-in rule
        st, _ = self.client.req("DELETE", "/api/admin/rules/web_xss_probe")
        self.assertEqual(st, 400)

        # Cannot overwrite built-in rule via custom endpoint
        st, _ = self.client.req(
            "POST",
            "/api/admin/rules",
            {
                "yaml": "id: web_xss_probe\ntitle: Hijack\ntype: match\nseverity: high\nconditions:\n  - field: message\n    op: contains\n    value: x\n"
            },
        )
        self.assertEqual(st, 400)

        # Create valid custom rule and verify it fires
        custom_yaml = """id: custom_actuator_probe
title: Spring Actuator Probe
description: Flags /actuator/env requests.
severity: high
type: match
enabled: true
group_by: src_ip
mitre:
  tactic: Discovery
  technique: T1083
conditions:
  - field: source_type
    op: equals
    value: web
  - field: http_path
    op: contains
    value: /actuator/env
"""
        st, created = self.client.req("POST", "/api/admin/rules", {"yaml": custom_yaml})
        self.assertEqual(st, 201)
        self.assertTrue(created["custom"])

        st, ingest = self.client.req(
            "POST",
            "/api/ingest/raw",
            {
                "parser": "nginx",
                "line": '203.0.113.10 - - [26/Dec/2026:12:00:00 +0000] "GET /actuator/env HTTP/1.1" 403 10 "-" "curl/8.0"',
            },
        )
        self.assertEqual(st, 201)
        self.assertEqual(ingest["alerts_created"], 1)

        # Delete custom rule cleanly
        st, _ = self.client.req("DELETE", "/api/admin/rules/custom_actuator_probe")
        self.assertEqual(st, 200)
        self.assertIsNone(self.pipeline.engine.get_rule("custom_actuator_probe"))

    def test_windows_detection_rules_fire(self) -> None:
        # 5x Event 4625 failed logon -> win_logon_bruteforce
        for i in range(5):
            self.client.req(
                "POST",
                "/api/ingest/event",
                {
                    "timestamp": f"2026-12-26T10:00:0{i}Z",
                    "source_type": "windows",
                    "event_action": "win_logon_failed",
                    "outcome": "failure",
                    "host": "win-dc-01",
                    "src_ip": "203.0.113.70",
                    "user": "Administrator",
                },
            )
        # Suspicious PowerShell 4104
        self.client.req(
            "POST",
            "/api/ingest/event",
            {
                "timestamp": "2026-12-26T10:01:00Z",
                "source_type": "windows",
                "event_action": "win_powershell_script",
                "host": "win-ws-02",
                "metadata": {"script": "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQ=="},
            },
        )
        # Suspicious Service 7045
        self.client.req(
            "POST",
            "/api/ingest/event",
            {
                "timestamp": "2026-12-26T10:01:05Z",
                "source_type": "windows",
                "event_action": "win_service_installed",
                "host": "win-ws-02",
                "metadata": {"image_path": "C:\\Windows\\Temp\\update.exe"},
            },
        )

        _, alerts = self.client.req("GET", "/api/alerts?limit=20")
        rule_ids = {a["rule_id"] for a in alerts["items"]}
        self.assertIn("win_logon_bruteforce", rule_ids)
        self.assertIn("win_suspicious_powershell", rule_ids)
        self.assertIn("win_new_service", rule_ids)


if __name__ == "__main__":
    unittest.main()
