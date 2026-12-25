"""Unit tests for log parsers."""

from __future__ import annotations

import json
import unittest

from siem.parsers import parse_auth_line, parse_line, parse_nginx_line, parse_suricata_eve


class TestParsers(unittest.TestCase):
    def test_parse_ssh_failed_iso(self) -> None:
        line = "2026-12-25T17:51:01Z bastion-01 sshd[2101]: Failed password for invalid user admin from 203.0.113.45 port 42001 ssh2"
        ev = parse_auth_line(line)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev.source_type, "auth")
        self.assertEqual(ev.event_action, "ssh_login_failed")
        self.assertEqual(ev.outcome, "failure")
        self.assertEqual(ev.user, "admin")
        self.assertEqual(ev.src_ip, "203.0.113.45")
        self.assertEqual(ev.dst_port, 22)
        self.assertTrue(ev.metadata["invalid_user"])

    def test_parse_ssh_accepted_bsd_syslog(self) -> None:
        line = "Dec 25 18:10:02 web-01 sshd[1234]: Accepted publickey for ops from 192.0.2.10 port 54322 ssh2"
        ev = parse_auth_line(line)
        assert ev is not None
        self.assertEqual(ev.event_action, "ssh_login_success")
        self.assertEqual(ev.outcome, "success")
        self.assertEqual(ev.user, "ops")

    def test_parse_sudo_command(self) -> None:
        line = "2026-12-25T17:51:35Z bastion-01 sudo[2210]: ops : TTY=pts/1 ; PWD=/home/ops ; USER=root ; COMMAND=/bin/cat /etc/shadow"
        ev = parse_auth_line(line)
        assert ev is not None
        self.assertEqual(ev.event_action, "sudo_command")
        self.assertEqual(ev.metadata["command"], "/bin/cat /etc/shadow")

    def test_parse_nginx_decodes_url(self) -> None:
        line = '198.51.100.24 - - [25/Dec/2026:17:52:01 +0000] "GET /search?q=%27%20UNION%20SELECT%201-- HTTP/1.1" 500 512 "-" "sqlmap/1.8"'
        ev = parse_nginx_line(line)
        assert ev is not None
        self.assertEqual(ev.source_type, "web")
        self.assertEqual(ev.http_status, 500)
        self.assertEqual(ev.user_agent, "sqlmap/1.8")
        self.assertIn("UNION SELECT", ev.http_path or "")

    def test_parse_suricata_alert_and_dns(self) -> None:
        alert_obj = {
            "timestamp": "2026-12-25T17:53:01.000Z",
            "event_type": "alert",
            "src_ip": "198.51.100.77",
            "dest_ip": "192.0.2.5",
            "dest_port": 22,
            "alert": {"signature": "LAB Test Sig", "severity": 2, "signature_id": 9000001},
        }
        ev = parse_suricata_eve(alert_obj)
        self.assertEqual(ev.source_type, "suricata")
        self.assertEqual(ev.event_action, "ids_alert")
        self.assertEqual(ev.severity, "high")

        dns_line = json.dumps({
            "timestamp": "2026-12-25T17:50:20.000Z",
            "event_type": "dns",
            "src_ip": "192.0.2.10",
            "dns": {"type": "query", "rrname": "github.com", "rrtype": "A"},
        })
        ev_dns = parse_line(dns_line, parser_hint="auto")
        assert ev_dns is not None
        self.assertEqual(ev_dns.source_type, "dns")
        self.assertEqual(ev_dns.dns_query, "github.com")


if __name__ == "__main__":
    unittest.main()
