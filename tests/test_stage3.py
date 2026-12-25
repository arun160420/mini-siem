"""Integration & unit tests for cloud parsers/rules, backtesting, exports, reports, intel, heartbeats, metrics, and backups."""

from __future__ import annotations

import http.cookiejar
import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from siem.alerting import format_teams_payload, format_telegram_payload
from siem.collector import HeartbeatMonitor
from siem.config import SiemConfig
from siem.models import AlertRecord
from siem.pipeline import SiemPipeline
from siem.reports import alerts_to_csv
from siem.server import create_server

ROOT = Path(__file__).resolve().parent.parent


class _Client:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def req_raw(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict[str, str], str]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers={"Content-Type": "application/json"},
            method=method,
        )
        try:
            with self.opener.open(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8")

    def req(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        st, _hdrs, text = self.req_raw(method, path, body)
        return st, json.loads(text)


class TestStage3Features(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.cfg = SiemConfig(
            base_dir=self.tmp_dir,
            host="127.0.0.1",
            port=0,
            db_path=str(self.tmp_dir / "stage3.db"),
            rules_dir=str(ROOT / "rules"),
            console_alerts=False,
            jsonl_alerts=False,
            dry_run_when_unconfigured=False,
            stale_source_minutes=15,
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

    def test_cloud_parsers_and_rules(self) -> None:
        # CloudTrail IAM key creation + Root console login
        self.client.req(
            "POST",
            "/api/ingest/event",
            [
                {
                    "eventTime": "2026-12-26T11:00:00Z",
                    "eventSource": "iam.amazonaws.com",
                    "eventName": "CreateAccessKey",
                    "awsRegion": "us-east-1",
                    "sourceIPAddress": "203.0.113.20",
                    "userIdentity": {"type": "IAMUser", "userName": "deploy"},
                },
                {
                    "eventTime": "2026-12-26T11:00:10Z",
                    "eventSource": "signin.amazonaws.com",
                    "eventName": "ConsoleLogin",
                    "awsRegion": "us-east-1",
                    "sourceIPAddress": "203.0.113.21",
                    "userIdentity": {"type": "Root"},
                },
                {
                    "@timestamp": 1766746815000,
                    "action": "protected_branch.destroy",
                    "actor": "alice",
                    "actor_ip": "198.51.100.12",
                    "org": "acme",
                    "repo": "acme/web",
                },
            ],
        )
        # Cloudflare 10x 403 block burst
        cf_batch = [
            {
                "EdgeStartTimestamp": f"2026-12-26T11:01:0{i}Z",
                "ClientIP": "198.51.100.99",
                "ClientRequestHost": "app.example.com",
                "ClientRequestMethod": "GET",
                "ClientRequestURI": "/wp-login.php",
                "EdgeResponseStatus": 403,
                "ClientCountry": "XX",
            }
            for i in range(10)
        ]
        self.client.req("POST", "/api/ingest/event", cf_batch)

        _, alerts = self.client.req("GET", "/api/alerts?limit=50")
        rule_ids = {a["rule_id"] for a in alerts["items"]}
        self.assertIn("cloud_iam_priv_esc", rule_ids)
        self.assertIn("cloud_root_console_login", rule_ids)
        self.assertIn("github_audit_risky_action", rule_ids)
        self.assertIn("cloudflare_waf_block_burst", rule_ids)

    def test_backtest_exports_reports_intel_metrics_and_backup(self) -> None:
        # Inject literal XSS payload in nginx path to verify HTML escaping in reports
        self.client.req(
            "POST",
            "/api/ingest/raw",
            {
                "parser": "nginx",
                "line": '203.0.113.55 - - [26/Dec/2026:12:00:00 +0000] "GET /x?q=<script>alert(1)</script> HTTP/1.1" 400 10 "-" "Mozilla/5.0"',
            },
        )
        before_count = self.pipeline.store.get_summary_metrics()["total_alerts"]

        # Backtest dry-run must NOT insert new alert rows
        bt_yaml = """id: bt_probe
title: Backtest Probe
severity: low
type: match
conditions:
  - field: source_type
    op: equals
    value: web
  - field: http_status
    op: equals
    value: 400
"""
        st, bt = self.client.req("POST", "/api/admin/rules/backtest", {"yaml": bt_yaml})
        self.assertEqual(st, 200)
        self.assertEqual(bt["alerts_would_fire"], 1)
        self.assertEqual(self.pipeline.store.get_summary_metrics()["total_alerts"], before_count)

        # CSV formula neutralization unit check
        csv_text = alerts_to_csv([{"title": "=cmd|'/C calc'!A0", "severity": "high"}])
        self.assertIn("'=cmd|", csv_text)

        # Exports & reports
        st, hdrs, csv_out = self.client.req_raw("GET", "/api/export/alerts?format=csv")
        self.assertEqual(st, 200)
        self.assertIn("text/csv", hdrs.get("Content-Type", ""))
        self.assertIn("web_xss_probe", csv_out)

        _, alerts = self.client.req("GET", "/api/alerts?limit=5")
        alert_id = alerts["items"][0]["id"]
        st, _, html_rep = self.client.req_raw("GET", f"/api/alerts/{alert_id}/report?format=html")
        self.assertEqual(st, 200)
        self.assertNotIn("<script>alert(1)</script>", html_rep)
        self.assertIn("&lt;script&gt;", html_rep)

        st, _, md_rep = self.client.req_raw("GET", f"/api/alerts/{alert_id}/report?format=md")
        self.assertEqual(st, 200)
        self.assertIn("# Incident Report", md_rep)

        # Offline IP intel + cache hit
        st, intel1 = self.client.req("GET", "/api/intel/203.0.113.55")
        self.assertEqual(st, 200)
        self.assertEqual(intel1["ip_scope"], "documentation")
        self.assertFalse(intel1["cached"])
        st, intel2 = self.client.req("GET", "/api/intel/203.0.113.55")
        self.assertTrue(intel2["cached"])

        # Prometheus metrics
        st, _, metrics = self.client.req_raw("GET", "/metrics")
        self.assertEqual(st, 200)
        self.assertIn("mini_siem_events_total", metrics)
        self.assertIn("mini_siem_rules_loaded 18", metrics)

        # Online SQLite backup creates a readable DB snapshot
        st, backup = self.client.req("POST", "/api/admin/backup", {})
        self.assertEqual(st, 201)
        backup_path = Path(backup["path"])
        self.assertTrue(backup_path.is_file())
        conn = sqlite3.connect(str(backup_path))
        try:
            cnt = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            self.assertGreaterEqual(cnt, 1)
        finally:
            conn.close()

    def test_heartbeat_monitor_and_teams_telegram_formatters(self) -> None:
        old_seen = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
        with self.pipeline.store._lock:
            self.pipeline.store._conn.execute(
                "INSERT INTO source_heartbeats (source_key, host, source_type, last_seen_at, event_count, stale_alerted) VALUES (?, ?, ?, ?, 5, 0)",
                ("edge-01::nginx", "edge-01", "nginx", old_seen),
            )
            self.pipeline.store._conn.commit()

        hb = HeartbeatMonitor(self.pipeline, stale_minutes=15)
        self.assertEqual(hb.check_once(), 1)
        # Second run does not duplicate the stale alert
        self.assertEqual(hb.check_once(), 0)

        sample = AlertRecord(
            rule_id="test",
            title="Test Alert",
            description="desc",
            severity="high",
            status="new",
            group_key="1",
            entity="host=a",
            mitre_tactic="T",
            mitre_technique="T1",
            first_seen=old_seen,
            last_seen=old_seen,
        )
        teams = format_teams_payload(sample)
        self.assertEqual(teams["@type"], "MessageCard")
        tg = format_telegram_payload(sample, "12345")
        self.assertEqual(tg["chat_id"], "12345")


if __name__ == "__main__":
    unittest.main()
