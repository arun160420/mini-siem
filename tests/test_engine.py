"""Unit tests for the detection engine, correlation rules, cooldowns, and baseline false positives."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from siem.engine import DetectionEngine, shannon_entropy
from siem.models import NormalizedEvent
from siem.parsers import parse_line
from siem.storage import SiemStore

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


class TestDetectionEngine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.store = SiemStore(Path(self._tmp.name) / "test.db")
        self.engine = DetectionEngine(RULES_DIR, self.store)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _ingest(self, ev: NormalizedEvent):
        saved = self.store.insert_event(ev)
        return self.engine.evaluate(saved)

    def test_all_shipped_rules_load_without_errors(self) -> None:
        self.assertEqual(self.engine.load_errors, [])
        self.assertGreaterEqual(len(self.engine.rules), 11)

    def test_benign_baseline_produces_zero_alerts(self) -> None:
        samples = [
            ("auth", "2026-12-25T10:00:00Z app-01 sshd[1]: Accepted publickey for deploy from 192.0.2.10 port 51200 ssh2"),
            ("auth", "2026-12-25T10:00:05Z app-01 sudo[2]: deploy : USER=root ; COMMAND=/usr/bin/systemctl status nginx"),
            ("nginx", '192.0.2.10 - - [25/Dec/2026:10:00:10 +0000] "GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0"'),
            ("nginx", '192.0.2.10 - - [25/Dec/2026:10:00:12 +0000] "GET /favicon.ico HTTP/1.1" 404 12 "-" "Mozilla/5.0"'),
            ("suricata", '{"timestamp":"2026-12-25T10:00:15Z","event_type":"dns","src_ip":"192.0.2.10","dns":{"type":"query","rrname":"docs.python.org"}}'),
        ]
        for hint, line in samples:
            ev = parse_line(line, parser_hint=hint)
            assert ev is not None
            self.assertEqual(self._ingest(ev), [], f"Unexpected alert for benign line: {line}")

    def test_ssh_bruteforce_and_compromise_sequence(self) -> None:
        rule_ids: list[str] = []
        for i in range(6):
            ev = parse_line(
                f"2026-12-25T10:01:0{i}Z b1 sshd[{i}]: Failed password for invalid user root from 203.0.113.9 port {4000+i} ssh2",
                parser_hint="auth",
            )
            assert ev is not None
            for em in self._ingest(ev):
                if em.is_new:
                    rule_ids.append(em.alert.rule_id)

        # 5th failure triggers brute force; 6th is deduplicated under cooldown
        self.assertEqual(rule_ids, ["auth_ssh_bruteforce"])

        # Successful login after brute force triggers sequence correlation
        ev_ok = parse_line(
            "2026-12-25T10:01:20Z b1 sshd[99]: Accepted password for ops from 203.0.113.9 port 4099 ssh2",
            parser_hint="auth",
        )
        assert ev_ok is not None
        emissions = self._ingest(ev_ok)
        self.assertEqual([e.alert.rule_id for e in emissions], ["auth_ssh_success_after_fail"])
        self.assertEqual(emissions[0].alert.severity, "critical")
        self.assertGreaterEqual(len(emissions[0].alert.evidence_event_ids), 7)

    def test_distinct_path_dir_bruteforce(self) -> None:
        fired = False
        # Repeated 404 on the SAME path must not trigger distinct_field threshold=8
        for i in range(10):
            ev = NormalizedEvent(
                timestamp=f"2026-12-25T10:05:0{i}Z",
                source_type="web",
                event_action="http_request",
                outcome="failure",
                src_ip="198.51.100.5",
                http_path="/missing",
                http_status=404,
            )
            if self._ingest(ev):
                fired = True
        self.assertFalse(fired)

        # 8 distinct 404 paths should trigger web_dir_bruteforce
        hits = []
        for i in range(8):
            ev = NormalizedEvent(
                timestamp=f"2026-12-25T10:06:0{i}Z",
                source_type="web",
                event_action="http_request",
                outcome="failure",
                src_ip="198.51.100.6",
                http_path=f"/secret-{i}",
                http_status=404,
            )
            hits.extend(self._ingest(ev))
        self.assertIn("web_dir_bruteforce", [h.alert.rule_id for h in hits])

    def test_dns_entropy_detection(self) -> None:
        self.assertLess(shannon_entropy("github"), 3.0)
        high_ent = "a7f9c2e8b4d10653k9m2p4q7r8s1t3"
        self.assertGreater(shannon_entropy(high_ent), 3.7)
        ev = NormalizedEvent(
            timestamp="2026-12-25T10:10:00Z",
            source_type="dns",
            event_action="dns_query",
            src_ip="192.0.2.99",
            dns_query=f"{high_ent}.example.test",
        )
        emissions = self._ingest(ev)
        self.assertEqual([e.alert.rule_id for e in emissions], ["net_dns_beacon"])


if __name__ == "__main__":
    unittest.main()
