"""Safe local attack & benign-baseline simulator.

Generates realistic telemetry strictly inside the local lab pipeline using RFC 5737
documentation IP ranges (192.0.2.x, 198.51.100.x, 203.0.113.x) — never sends traffic
to external systems.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .pipeline import SiemPipeline

SCENARIOS: dict[str, dict[str, str]] = {
    "baseline": {
        "name": "Benign Baseline Traffic",
        "description": "Normal SSH logins, web browsing, and DNS lookups. Expect 0 alerts (false-positive check).",
        "mitre": "Baseline",
        "severity": "info",
    },
    "ssh_compromise": {
        "name": "SSH Brute Force → Compromise",
        "description": "7 failed SSH password guesses from 203.0.113.45 followed by a valid login and sudo shadow read.",
        "mitre": "T1110.001 + T1078 + T1548.003",
        "severity": "critical",
    },
    "web_attacks": {
        "name": "OWASP Web Attack Burst",
        "description": "SQLi, XSS (with harmless script tag to prove dashboard escaping!), path traversal, scanner UA, and 404 dir busting.",
        "mitre": "T1190 + T1083 + T1595.003",
        "severity": "high",
    },
    "port_scan": {
        "name": "Network Port Scan & Suricata IDS",
        "description": "Sequential probes across 8 TCP ports plus a Suricata EVE JSON alert from 198.51.100.77.",
        "mitre": "T1046",
        "severity": "high",
    },
    "dns_beacon": {
        "name": "DNS Tunneling / C2 Beacon",
        "description": "High-entropy base32-style DNS queries mimicking covert exfiltration over port 53.",
        "mitre": "T1071.004",
        "severity": "high",
    },
    "full_chain": {
        "name": "Full Multi-Stage Demo",
        "description": "Runs benign baseline followed by all 4 attack scenarios to populate a rich SOC timeline.",
        "mitre": "Multiple Tactics",
        "severity": "critical",
    },
}


def _ts(offset_seconds: float = 0.0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_scenario_lines(scenario: str) -> list[tuple[str, str]]:
    """Return list of (parser_hint, raw_line) tuples for safe lab replay."""
    items: list[tuple[str, str]] = []

    if scenario in {"baseline", "full_chain"}:
        items.extend([
            ("auth", f"{_ts(-90)} app-01 sshd[1041]: Accepted publickey for deploy from 192.0.2.10 port 51200 ssh2"),
            ("auth", f"{_ts(-80)} app-01 sudo[1055]: deploy : TTY=pts/0 ; PWD=/srv/app ; USER=root ; COMMAND=/usr/bin/systemctl status nginx"),
            ("nginx", '192.0.2.10 - - [' + datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000") + '] "GET / HTTP/1.1" 200 4120 "-" "Mozilla/5.0"'),
            ("nginx", '192.0.2.11 - - [' + datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000") + '] "GET /assets/app.css HTTP/1.1" 200 980 "http://lab.local/" "Mozilla/5.0"'),
            ("nginx", '192.0.2.12 - - [' + datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000") + '] "GET /api/health HTTP/1.1" 200 54 "-" "kube-probe/1.30"'),
            ("nginx", '192.0.2.12 - - [' + datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000") + '] "GET /missing-favicon.ico HTTP/1.1" 404 142 "-" "Mozilla/5.0"'),
            ("suricata", '{"timestamp":"' + _ts(-70) + '","event_type":"dns","src_ip":"192.0.2.10","dest_ip":"192.0.2.53","dest_port":53,"proto":"UDP","dns":{"type":"query","rrname":"github.com","rrtype":"A"}}'),
            ("suricata", '{"timestamp":"' + _ts(-68) + '","event_type":"dns","src_ip":"192.0.2.11","dest_ip":"192.0.2.53","dest_port":53,"proto":"UDP","dns":{"type":"query","rrname":"docs.python.org","rrtype":"A"}}'),
        ])

    if scenario in {"ssh_compromise", "full_chain"}:
        attacker = "203.0.113.45"
        users = ["admin", "root", "ubuntu", "postgres", "oracle", "git", "ops"]
        for i, user in enumerate(users):
            items.append(
                ("auth", f"{_ts(-50 + i * 3)} bastion-01 sshd[{2100+i}]: Failed password for invalid user {user} from {attacker} port {42000+i} ssh2")
            )
        items.append(("auth", f"{_ts(-25)} bastion-01 sshd[2199]: Accepted password for ops from {attacker} port 42088 ssh2"))
        items.append(("auth", f"{_ts(-20)} bastion-01 sudo[2210]: ops : TTY=pts/1 ; PWD=/home/ops ; USER=root ; COMMAND=/bin/cat /etc/shadow"))

    if scenario in {"web_attacks", "full_chain"}:
        attacker = "198.51.100.24"
        now_nginx = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        items.extend([
            ("nginx", f'{attacker} - - [{now_nginx}] "GET /search?q=%27%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 500 512 "-" "sqlmap/1.8"'),
            ("nginx", f'{attacker} - - [{now_nginx}] "GET /comment?msg=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 400 245 "-" "Mozilla/5.0"'),
            ("nginx", f'{attacker} - - [{now_nginx}] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 198 "-" "curl/8.5"'),
        ])
        for p in ["/admin", "/wp-login.php", "/.env.bak", "/backup.sql", "/phpmyadmin", "/server-status", "/api/debug", "/config.old", "/secrets.yaml"]:
            items.append(("nginx", f'{attacker} - - [{now_nginx}] "GET {p} HTTP/1.1" 404 162 "-" "gobuster/3.6"'))

    if scenario in {"port_scan", "full_chain"}:
        attacker = "198.51.100.77"
        for i, port in enumerate([21, 22, 23, 25, 80, 443, 3306, 8080]):
            items.append(
                (
                    "jsonl",
                    '{"timestamp":"' + _ts(-15 + i * 0.5) + '","source_type":"network","event_action":"tcp_syn","outcome":"blocked","severity":"low","host":"fw-edge-01","src_ip":"' + attacker + '","dst_ip":"192.0.2.5","dst_port":' + str(port) + ',"message":"Inbound TCP SYN dropped to port ' + str(port) + '"}',
                )
            )
        items.append(
            (
                "suricata",
                '{"timestamp":"' + _ts(-10) + '","event_type":"alert","host":"suricata-01","src_ip":"' + attacker + '","dest_ip":"192.0.2.5","dest_port":22,"proto":"TCP","alert":{"signature":"LAB SSH Brute Force Inbound","category":"Attempted Information Leak","signature_id":9000001,"severity":2}}',
            )
        )

    if scenario in {"dns_beacon", "full_chain"}:
        attacker = "192.0.2.99"
        for i, sub in enumerate([
            "a7f9c2e8b4d10653k9m2p4q7r8s1t3",
            "x8v3n6m1z4c7b2k9f5g8h1j4l7p2q6",
        ]):
            items.append(
                (
                    "suricata",
                    '{"timestamp":"' + _ts(-8 + i * 2) + '","event_type":"dns","host":"dns-sensor-01","src_ip":"' + attacker + '","dest_ip":"192.0.2.53","dest_port":53,"proto":"UDP","dns":{"type":"query","rrname":"' + sub + '.telemetry-sync.example","rrtype":"TXT"}}',
                )
            )

    return items


def run_scenario(pipeline: SiemPipeline, scenario: str) -> dict[str, Any]:
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario '{scenario}'. Valid: {sorted(SCENARIOS)}")
    lines = build_scenario_lines(scenario)
    events_ingested = 0
    alerts_created = 0
    alerts_updated = 0

    for hint, raw_line in lines:
        res = pipeline.ingest_line(raw_line, parser_hint=hint)
        if res is None:
            continue
        events_ingested += 1
        alerts_created += len(res["new_alerts"])
        alerts_updated += len(res["updated_alerts"])

    return {
        "scenario": scenario,
        "name": SCENARIOS[scenario]["name"],
        "events_ingested": events_ingested,
        "alerts_created": alerts_created,
        "alerts_updated": alerts_updated,
    }
