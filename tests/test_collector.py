"""Unit tests for persistent FileTailer offsets, log rotation recovery, and RetentionWorker pruning."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from siem.collector import FileTailer, RetentionWorker
from siem.config import SiemConfig, WatchTarget
from siem.models import NormalizedEvent
from siem.pipeline import SiemPipeline

ROOT = Path(__file__).resolve().parent.parent


class TestCollectorAndRetention(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.cfg = SiemConfig(
            base_dir=self.tmp_dir,
            db_path=str(self.tmp_dir / "collector.db"),
            rules_dir=str(ROOT / "rules"),
            console_alerts=False,
            jsonl_alerts=False,
            dry_run_when_unconfigured=False,
        )
        self.pipeline = SiemPipeline(self.cfg)

    def tearDown(self) -> None:
        self.pipeline.stop()
        self._tmp.cleanup()

    def test_persistent_offsets_survive_restart_and_truncation(self) -> None:
        log_file = self.tmp_dir / "auth.log"
        offsets_file = self.tmp_dir / "offsets.json"
        line1 = "2026-12-25T10:00:00Z web-01 sshd[1]: Accepted publickey for alice from 192.0.2.1 port 50000 ssh2\n"
        line2 = "2026-12-25T10:00:05Z web-01 sshd[2]: Accepted publickey for bob from 192.0.2.2 port 50001 ssh2\n"
        line3 = "2026-12-25T10:00:10Z web-01 sshd[3]: Accepted publickey for carol from 192.0.2.3 port 50002 ssh2\n"

        log_file.write_text(line1, encoding="utf-8")

        # First tailer starts from beginning (start_at_end=False) and records offset
        t1 = FileTailer(
            self.pipeline,
            [WatchTarget(path=str(log_file), parser="auth")],
            offsets_path=offsets_file,
            start_at_end=False,
        )
        self.assertEqual(t1.poll_once(), 1)
        self.assertTrue(offsets_file.is_file())
        saved = json.loads(offsets_file.read_text(encoding="utf-8"))
        self.assertEqual(saved[str(log_file.resolve())]["offset"], log_file.stat().st_size)

        # Append line2 while tailer is "stopped", then start a brand-new tailer instance
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write(line2)

        t2 = FileTailer(
            self.pipeline,
            [WatchTarget(path=str(log_file), parser="auth")],
            offsets_path=offsets_file,
            start_at_end=True,  # Must still honor saved offset, NOT skip line2!
        )
        self.assertEqual(t2.poll_once(), 1)

        # Simulate copytruncate rotation (file shrinks)
        log_file.write_text(line3, encoding="utf-8")
        self.assertEqual(t2.poll_once(), 1)

        events, total = self.pipeline.store.query_events(limit=10)
        self.assertEqual(total, 3)
        users = sorted(e["user"] for e in events)
        self.assertEqual(users, ["alice", "bob", "carol"])

    def test_retention_worker_prunes_old_events_and_expired_sessions(self) -> None:
        old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat().replace("+00:00", "Z")
        fresh_ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        self.pipeline.store.insert_event(
            NormalizedEvent(timestamp=old_ts, source_type="auth", event_action="old_ev", message="old")
        )
        self.pipeline.store.insert_event(
            NormalizedEvent(timestamp=fresh_ts, source_type="auth", event_action="fresh_ev", message="fresh")
        )
        user = self.pipeline.auth.create_user(
            username="opsuser", password="StrongPassword123!", role="viewer", actor="system", actor_ip="127.0.0.1"
        )
        expired_iso = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
        self.pipeline.store.create_session("dead-token-hash", int(user["id"]), expired_iso, "127.0.0.1")

        worker = RetentionWorker(self.pipeline, retention_days=30, interval_minutes=60)
        stats = worker.run_once()
        self.assertEqual(stats["pruned_events"], 1)
        self.assertEqual(stats["pruned_sessions"], 1)

        remaining, total = self.pipeline.store.query_events(limit=10)
        self.assertEqual(total, 1)
        self.assertEqual(remaining[0]["event_action"], "fresh_ev")


if __name__ == "__main__":
    unittest.main()
