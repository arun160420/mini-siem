"""Log parsers that normalize raw telemetry into ECS-inspired NormalizedEvent objects."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from .models import NormalizedEvent, utc_now_iso

# Standard Linux syslog line: "Dec 25 18:10:02 web-01 sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 54322 ssh2"
_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$"
)
# ISO-8601 syslog (rsyslog default): "2026-12-25T18:10:02Z web-01 sshd[1234]: ..."
_ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$"
)
_SSH_FAILED_RE = re.compile(
    r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
)
_SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*(?:(?P<err>[^;]+);\s*)?.*?(?:USER=(?P<run_as>\S+)\s*;\s*)?COMMAND=(?P<cmd>.+)$"
)

# Nginx / Apache Combined Log Format
_NGINX_RE = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _syslog_ts_to_iso(mon: str, day: str, time_str: str) -> str:
    now = datetime.now(timezone.utc)
    month = _MONTHS.get(mon, now.month)
    hour, minute, second = [int(x) for x in time_str.split(":")]
    dt = datetime(now.year, month, int(day), hour, minute, second, tzinfo=timezone.utc)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _nginx_ts_to_iso(ts_str: str) -> str:
    try:
        dt = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except ValueError:
        return utc_now_iso()


def _safe_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None and value != "-" else None
    except (TypeError, ValueError):
        return None


def _normalize_timestamp(value: Any) -> str:
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("+0000"):
            text = text[:-5] + "Z"
        return text
    return utc_now_iso()


def parse_auth_line(line: str) -> NormalizedEvent | None:
    raw = line.strip()
    if not raw:
        return None

    m = _ISO_SYSLOG_RE.match(raw)
    if m:
        ts = _normalize_timestamp(m.group("ts").replace(" ", "T"))
        host, proc, msg = m.group("host"), m.group("proc"), m.group("msg")
    else:
        m = _SYSLOG_RE.match(raw)
        if not m:
            return None
        ts = _syslog_ts_to_iso(m.group("mon"), m.group("day"), m.group("time"))
        host, proc, msg = m.group("host"), m.group("proc"), m.group("msg")

    proc_l = proc.lower()
    if "sshd" in proc_l:
        if fm := _SSH_FAILED_RE.search(msg):
            return NormalizedEvent(
                timestamp=ts,
                source_type="auth",
                event_action="ssh_login_failed",
                outcome="failure",
                severity="low",
                host=host,
                src_ip=fm.group("ip"),
                src_port=_safe_int(fm.group("port")),
                dst_port=22,
                user=fm.group("user"),
                message=msg,
                raw=raw,
                metadata={"process": proc, "auth_method": fm.group("method"), "invalid_user": bool(fm.group("invalid"))},
            )
        if im := _SSH_INVALID_USER_RE.search(msg):
            return NormalizedEvent(
                timestamp=ts,
                source_type="auth",
                event_action="ssh_invalid_user",
                outcome="failure",
                severity="low",
                host=host,
                src_ip=im.group("ip"),
                src_port=_safe_int(im.group("port")),
                dst_port=22,
                user=im.group("user"),
                message=msg,
                raw=raw,
                metadata={"process": proc, "invalid_user": True},
            )
        if am := _SSH_ACCEPTED_RE.search(msg):
            return NormalizedEvent(
                timestamp=ts,
                source_type="auth",
                event_action="ssh_login_success",
                outcome="success",
                severity="info",
                host=host,
                src_ip=am.group("ip"),
                src_port=_safe_int(am.group("port")),
                dst_port=22,
                user=am.group("user"),
                message=msg,
                raw=raw,
                metadata={"process": proc, "auth_method": am.group("method")},
            )

    if "sudo" in proc_l:
        if sm := _SUDO_RE.search(msg):
            err = (sm.group("err") or "").strip()
            outcome = "failure" if ("NOT in sudoers" in err or "incorrect password" in err) else "success"
            return NormalizedEvent(
                timestamp=ts,
                source_type="auth",
                event_action="sudo_command" if outcome == "success" else "sudo_failed",
                outcome=outcome,
                severity="medium" if outcome == "failure" else "low",
                host=host,
                user=sm.group("user"),
                message=msg,
                raw=raw,
                metadata={
                    "process": proc,
                    "run_as": sm.group("run_as") or "root",
                    "command": sm.group("cmd").strip(),
                    "error": err or None,
                },
            )

    return NormalizedEvent(
        timestamp=ts,
        source_type="system",
        event_action=f"{proc_l}_event",
        outcome="unknown",
        severity="info",
        host=host,
        message=msg,
        raw=raw,
        metadata={"process": proc},
    )


def parse_nginx_line(line: str) -> NormalizedEvent | None:
    raw = line.strip()
    if not raw:
        return None
    m = _NGINX_RE.match(raw)
    if not m:
        return None
    status = _safe_int(m.group("status")) or 0
    path = m.group("path")
    decoded_path = unquote(unquote(path))
    user = None if m.group("user") == "-" else m.group("user")
    return NormalizedEvent(
        timestamp=_nginx_ts_to_iso(m.group("ts")),
        source_type="web",
        event_action="http_request",
        outcome="failure" if status >= 400 else "success",
        severity="info",
        host="web-server",
        src_ip=m.group("ip"),
        dst_port=80,
        user=user,
        http_method=m.group("method"),
        http_path=decoded_path,
        http_status=status,
        user_agent=m.group("ua") or "",
        message=f'{m.group("method")} {path} -> {status}',
        raw=raw,
        metadata={
            "raw_path": path,
            "bytes": _safe_int(m.group("bytes")),
            "referer": m.group("referer") or "",
        },
    )


def parse_suricata_eve(obj: dict[str, Any], raw: str = "") -> NormalizedEvent:
    event_type = str(obj.get("event_type", "unknown"))
    ts = _normalize_timestamp(obj.get("timestamp"))
    src_ip = obj.get("src_ip")
    dst_ip = obj.get("dest_ip") or obj.get("dst_ip")
    src_port = _safe_int(obj.get("src_port"))
    dst_port = _safe_int(obj.get("dest_port") or obj.get("dst_port"))
    host = str(obj.get("host") or "suricata-sensor")

    if event_type == "alert":
        alert = obj.get("alert") or {}
        suricata_sev = _safe_int(alert.get("severity")) or 3
        sev_map = {1: "critical", 2: "high", 3: "medium", 4: "low"}
        sig = str(alert.get("signature") or "Suricata Alert")
        return NormalizedEvent(
            timestamp=ts,
            source_type="suricata",
            event_action="ids_alert",
            outcome="alert",
            severity=sev_map.get(suricata_sev, "medium"),
            host=host,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            signature=sig,
            message=sig,
            raw=raw or json.dumps(obj),
            metadata={
                "category": alert.get("category"),
                "signature_id": alert.get("signature_id"),
                "suricata_severity": suricata_sev,
                "proto": obj.get("proto"),
            },
        )

    if event_type == "dns":
        dns = obj.get("dns") or {}
        rrname = str(dns.get("rrname") or "")
        return NormalizedEvent(
            timestamp=ts,
            source_type="dns",
            event_action="dns_query",
            outcome="success",
            severity="info",
            host=host,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port or 53,
            dns_query=rrname,
            message=f"DNS {dns.get('type', 'query')} {rrname}",
            raw=raw or json.dumps(obj),
            metadata={"dns_type": dns.get("type"), "rrtype": dns.get("rrtype"), "proto": obj.get("proto")},
        )

    return NormalizedEvent(
        timestamp=ts,
        source_type="suricata",
        event_action=f"suricata_{event_type}",
        outcome="unknown",
        severity="info",
        host=host,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        message=f"Suricata {event_type} event",
        raw=raw or json.dumps(obj),
        metadata={"proto": obj.get("proto"), "app_proto": obj.get("app_proto")},
    )


def parse_cloudtrail_event(obj: dict[str, Any], raw: str = "") -> NormalizedEvent:
    identity = obj.get("userIdentity") if isinstance(obj.get("userIdentity"), dict) else {}
    user = identity.get("userName") or identity.get("type") or identity.get("arn")
    event_name = str(obj.get("eventName") or "cloudtrail_event")
    event_source = str(obj.get("eventSource") or "aws")
    err_code = obj.get("errorCode")
    return NormalizedEvent(
        timestamp=_normalize_timestamp(obj.get("eventTime") or obj.get("timestamp")),
        source_type="cloudtrail",
        event_action=event_name,
        outcome="failure" if err_code else "success",
        severity="medium" if err_code else "info",
        host=str(obj.get("awsRegion") or "aws"),
        src_ip=obj.get("sourceIPAddress"),
        user=str(user) if user else None,
        user_agent=str(obj.get("userAgent") or ""),
        message=f"AWS {event_source}:{event_name}" + (f" ({err_code})" if err_code else ""),
        raw=raw or json.dumps(obj),
        metadata={
            "event_source": event_source,
            "identity_type": identity.get("type"),
            "error_code": err_code,
            "mfa_used": (obj.get("additionalEventData") or {}).get("MFAUsed")
            if isinstance(obj.get("additionalEventData"), dict)
            else None,
            "response_elements": obj.get("responseElements"),
        },
    )


def parse_github_audit_event(obj: dict[str, Any], raw: str = "") -> NormalizedEvent:
    action = str(obj.get("action") or "github_audit")
    ts_val = obj.get("@timestamp") or obj.get("created_at") or obj.get("timestamp")
    if isinstance(ts_val, (int, float)):
        ts = datetime.fromtimestamp(ts_val / 1000.0 if ts_val > 1e12 else ts_val, tz=timezone.utc).isoformat(
            timespec="milliseconds"
        ).replace("+00:00", "Z")
    else:
        ts = _normalize_timestamp(ts_val)
    repo = obj.get("repo") or obj.get("org") or "github"
    return NormalizedEvent(
        timestamp=ts,
        source_type="github",
        event_action=action,
        outcome="success",
        severity="info",
        host=str(repo),
        src_ip=obj.get("actor_ip"),
        user=str(obj.get("actor")) if obj.get("actor") else None,
        message=f"GitHub {action} on {repo} by {obj.get('actor') or 'unknown'}",
        raw=raw or json.dumps(obj),
        metadata={"org": obj.get("org"), "repo": obj.get("repo"), "user": obj.get("user")},
    )


def parse_cloudflare_event(obj: dict[str, Any], raw: str = "") -> NormalizedEvent:
    status = _safe_int(obj.get("EdgeResponseStatus")) or 0
    uri = str(obj.get("ClientRequestURI") or "/")
    decoded_uri = unquote(unquote(uri))
    return NormalizedEvent(
        timestamp=_normalize_timestamp(obj.get("EdgeStartTimestamp") or obj.get("timestamp")),
        source_type="cloudflare",
        event_action="edge_http_request",
        outcome="blocked" if status in {403, 429} else ("failure" if status >= 400 else "success"),
        severity="low" if status in {403, 429} else "info",
        host=str(obj.get("ClientRequestHost") or "cloudflare-edge"),
        src_ip=obj.get("ClientIP"),
        http_method=obj.get("ClientRequestMethod"),
        http_path=decoded_uri,
        http_status=status,
        user_agent=str(obj.get("ClientRequestUserAgent") or ""),
        message=f"CF {obj.get('ClientRequestMethod', 'GET')} {uri} -> {status}",
        raw=raw or json.dumps(obj),
        metadata={
            "country": obj.get("ClientCountry"),
            "ray_id": obj.get("RayID"),
            "waf_action": obj.get("SecurityAction") or obj.get("WAFAction"),
        },
    )


def parse_json_event(obj: dict[str, Any], raw: str = "") -> NormalizedEvent:
    """Parse Suricata EVE JSON, AWS CloudTrail, GitHub Audit, Cloudflare, or normalized JSON."""
    if "event_type" in obj and ("alert" in obj or "dns" in obj or "dest_ip" in obj or "flow_id" in obj):
        return parse_suricata_eve(obj, raw=raw)
    if "eventSource" in obj and "eventName" in obj:
        return parse_cloudtrail_event(obj, raw=raw)
    if "ClientIP" in obj and ("EdgeResponseStatus" in obj or "ClientRequestURI" in obj):
        return parse_cloudflare_event(obj, raw=raw)
    if "action" in obj and ("actor" in obj or "actor_ip" in obj) and ("@timestamp" in obj or "org" in obj or "repo" in obj):
        return parse_github_audit_event(obj, raw=raw)

    http_path = obj.get("http_path")
    if isinstance(http_path, str):
        http_path = unquote(http_path)

    meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    return NormalizedEvent(
        timestamp=_normalize_timestamp(obj.get("timestamp")),
        source_type=str(obj.get("source_type") or "custom"),
        event_action=str(obj.get("event_action") or "generic_event"),
        outcome=str(obj.get("outcome") or "unknown"),
        severity=str(obj.get("severity") or "info").lower(),
        host=str(obj.get("host") or "lab-host"),
        src_ip=obj.get("src_ip"),
        src_port=_safe_int(obj.get("src_port")),
        dst_ip=obj.get("dst_ip"),
        dst_port=_safe_int(obj.get("dst_port")),
        user=obj.get("user"),
        http_method=obj.get("http_method"),
        http_path=http_path,
        http_status=_safe_int(obj.get("http_status")),
        user_agent=obj.get("user_agent"),
        dns_query=obj.get("dns_query"),
        signature=obj.get("signature"),
        message=str(obj.get("message") or ""),
        raw=raw or json.dumps(obj),
        metadata=meta,
    )


def parse_line(line: str, parser_hint: str = "auto") -> NormalizedEvent | None:
    """Parse a raw log line using an explicit parser hint or automatic detection."""
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    hint = (parser_hint or "auto").lower()
    if hint in {"suricata", "jsonl", "json"} or (hint == "auto" and raw.startswith("{")):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            if hint != "auto":
                return None
        else:
            if isinstance(obj, dict):
                return parse_suricata_eve(obj, raw=raw) if hint == "suricata" else parse_json_event(obj, raw=raw)

    if hint == "auth":
        return parse_auth_line(raw)
    if hint == "nginx":
        return parse_nginx_line(raw)

    # Auto fallback chain
    ev = parse_nginx_line(raw)
    if ev:
        return ev
    ev = parse_auth_line(raw)
    if ev:
        return ev

    return NormalizedEvent(
        timestamp=utc_now_iso(),
        source_type="custom",
        event_action="raw_log",
        outcome="unknown",
        severity="info",
        message=raw,
        raw=raw,
    )
