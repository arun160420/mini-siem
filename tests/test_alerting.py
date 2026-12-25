"""Unit tests for alert formatting, HMAC signing, dry-run logging, and live webhook delivery."""

from __future__ import annotations

import hmac
import hashlib
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from siem.alerting import (
    AlertDispatcher,
    format_discord_payload,
    format_slack_payload,
    sign_hmac_sha256,
)
from siem.config import SiemConfig
from siem.models import AlertRecord
from siem.storage import SiemStore


class TestAlerting(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.store = SiemStore(self.tmp_dir / "test.db")
        self.alert = AlertRecord(
            id=1,
            rule_id="web_sqli_probe",
            title="Web SQL Injection Probe",
            description="SQLi test",
            severity="high",
            status="new",
            group_key="198.51.100.24",
            entity="src_ip=198.51.100.24",
            mitre_tactic="Initial Access (TA0001)",
            mitre_technique="T1190",
            first_seen="2026-12-25T10:00:00Z",
            last_seen="2026-12-25T10:00:00Z",
            sample_message="GET /search?q=UNION SELECT",
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_payload_formatters_and_hmac(self) -> None:
        discord = format_discord_payload(self.alert)
        self.assertIn("embeds", discord)
        self.assertEqual(discord["embeds"][0]["title"], "[HIGH] Web SQL Injection Probe")

        slack = format_slack_payload(self.alert)
        self.assertIn("blocks", slack)

        body = b'{"ok":true}'
        sig = sign_hmac_sha256("topsecret", body)
        expected = "sha256=" + hmac.new(b"topsecret", body, hashlib.sha256).hexdigest()
        self.assertEqual(sig, expected)

    def test_dry_run_and_jsonl_audit(self) -> None:
        jsonl = self.tmp_dir / "alerts.jsonl"
        cfg = SiemConfig(
            base_dir=self.tmp_dir,
            console_alerts=False,
            jsonl_alerts=True,
            jsonl_path=str(jsonl),
            dry_run_when_unconfigured=True,
        )
        dispatcher = AlertDispatcher(cfg, self.store)
        res = dispatcher.dispatch_sync(self.alert)
        self.assertEqual(len(res), 3)
        self.assertTrue(all(r["status"] == "dry_run" for r in res))
        self.assertTrue(jsonl.is_file())
        parsed = json.loads(jsonl.read_text(encoding="utf-8").strip())
        self.assertEqual(parsed["rule_id"], "web_sqli_probe")

    def test_live_generic_webhook_with_hmac_signature(self) -> None:
        captured: dict[str, object] = {}

        class Receiver(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                captured["sig"] = self.headers.get("X-SIEM-Signature-256")
                captured["body"] = body
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

        httpd = HTTPServer(("127.0.0.1", 0), Receiver)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            cfg = SiemConfig(
                base_dir=self.tmp_dir,
                console_alerts=False,
                jsonl_alerts=False,
                dry_run_when_unconfigured=False,
                generic_webhook_url=f"http://127.0.0.1:{port}/hook",
                generic_webhook_secret="my-signing-secret",
            )
            dispatcher = AlertDispatcher(cfg, self.store)
            res = dispatcher.dispatch_sync(self.alert)
            self.assertEqual(res[0]["status"], "sent")
            self.assertEqual(res[0]["http_status"], 200)
            body_bytes = captured["body"]
            assert isinstance(body_bytes, bytes)
            self.assertEqual(captured["sig"], sign_hmac_sha256("my-signing-secret", body_bytes))
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
