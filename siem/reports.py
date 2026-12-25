"""CSV export and escaped Markdown/HTML incident report generators."""

from __future__ import annotations

import csv
import html
import io
from typing import Any


def _csv_safe(value: Any) -> str:
    """Prevent CSV formula injection (=, +, -, @) when opened in Excel/Sheets."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def alerts_to_csv(alerts: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    cols = [
        "id", "severity", "status", "rule_id", "title", "entity",
        "mitre_tactic", "mitre_technique", "src_ip", "user", "host",
        "hit_count", "first_seen", "last_seen", "sample_message", "analyst_note",
    ]
    writer = csv.writer(buf)
    writer.writerow(cols)
    for row in alerts:
        writer.writerow([_csv_safe(row.get(c)) for c in cols])
    return buf.getvalue()


def events_to_csv(events: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    cols = [
        "id", "timestamp", "source_type", "event_action", "outcome", "severity",
        "host", "src_ip", "dst_ip", "dst_port", "user", "http_method",
        "http_path", "http_status", "dns_query", "message",
    ]
    writer = csv.writer(buf)
    writer.writerow(cols)
    for row in events:
        writer.writerow([_csv_safe(row.get(c)) for c in cols])
    return buf.getvalue()


def render_incident_markdown(alert: dict[str, Any]) -> str:
    lines = [
        f"# Incident Report — Alert #{alert.get('id')}: {alert.get('title')}",
        "",
        f"- **Severity:** {str(alert.get('severity', '')).upper()}",
        f"- **Status:** {alert.get('status')}",
        f"- **Rule ID:** `{alert.get('rule_id')}`",
        f"- **Entity:** `{alert.get('entity')}`",
        f"- **MITRE Tactic:** {alert.get('mitre_tactic')}",
        f"- **MITRE Technique:** {alert.get('mitre_technique')}",
        f"- **First Seen:** {alert.get('first_seen')}",
        f"- **Last Seen:** {alert.get('last_seen')} ({alert.get('hit_count')} hit(s))",
        "",
        "## Summary",
        str(alert.get("description") or ""),
        "",
        "## Analyst Notes",
        str(alert.get("analyst_note") or "_No investigation notes recorded yet._"),
        "",
        f"## Correlated Evidence Events ({len(alert.get('evidence_events') or [])})",
        "",
    ]
    for ev in alert.get("evidence_events") or []:
        lines.append(f"### Event #{ev.get('id')} — `{ev.get('timestamp')}` ({ev.get('source_type')} / {ev.get('event_action')})")
        lines.append("```text")
        lines.append(str(ev.get("raw") or ev.get("message") or ""))
        lines.append("```")
        lines.append("")
    return "\n".join(lines)


def render_incident_html(alert: dict[str, Any]) -> str:
    e = html.escape
    ev_blocks = []
    for ev in alert.get("evidence_events") or []:
        ev_blocks.append(
            f"<div class='ev'><div class='ev-h'>Event #{e(str(ev.get('id')))} · {e(str(ev.get('timestamp')))} · "
            f"{e(str(ev.get('source_type')))}/{e(str(ev.get('event_action')))}</div>"
            f"<pre>{e(str(ev.get('raw') or ev.get('message') or ''))}</pre></div>"
        )
    ev_html = "\n".join(ev_blocks) or "<p>No correlated raw events.</p>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Incident Report #{e(str(alert.get('id')))}</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 20px;color:#0f172a;line-height:1.5}}
h1{{margin-bottom:6px}} .meta{{background:#f1f5f9;padding:14px;border-radius:8px;display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:13px}}
.ev{{border:1px solid #cbd5e1;border-radius:6px;margin:10px 0;padding:10px}} .ev-h{{font-weight:700;font-size:12px;color:#334155;margin-bottom:6px}}
pre{{margin:0;white-space:pre-wrap;word-break:break-all;font-size:12px;background:#f8fafc;padding:8px;border-radius:4px}}
</style></head><body>
<h1>Incident Report — Alert #{e(str(alert.get('id')))}: {e(str(alert.get('title')))}</h1>
<div class="meta">
  <div><strong>Severity:</strong> {e(str(alert.get('severity','')).upper())}</div>
  <div><strong>Status:</strong> {e(str(alert.get('status')))}</div>
  <div><strong>Rule ID:</strong> {e(str(alert.get('rule_id')))}</div>
  <div><strong>Entity:</strong> {e(str(alert.get('entity')))}</div>
  <div><strong>MITRE Tactic:</strong> {e(str(alert.get('mitre_tactic')))}</div>
  <div><strong>MITRE Technique:</strong> {e(str(alert.get('mitre_technique')))}</div>
  <div><strong>First Seen:</strong> {e(str(alert.get('first_seen')))}</div>
  <div><strong>Last Seen:</strong> {e(str(alert.get('last_seen')))} ({e(str(alert.get('hit_count')))}x)</div>
</div>
<h2>Summary</h2><p>{e(str(alert.get('description')))}</p>
<h2>Analyst Notes</h2><p>{e(str(alert.get('analyst_note') or 'No investigation notes recorded yet.'))}</p>
<h2>Correlated Evidence Events ({len(alert.get('evidence_events') or [])})</h2>
{ev_html}
</body></html>"""
