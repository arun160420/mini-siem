"""Offline IP classification and optional cached AbuseIPDB reputation enrichment."""

from __future__ import annotations

import ipaddress
import json
import urllib.parse
import urllib.request
from typing import Any

from .models import utc_now_iso
from .storage import SiemStore

_DOC_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def classify_ip(ip_str: str) -> str:
    addr = ipaddress.ip_address(ip_str.strip())
    if addr.is_loopback:
        return "loopback"
    if any(addr in net for net in _DOC_NETS):
        return "documentation"
    if addr.is_private:
        return "private"
    if addr.is_reserved or addr.is_multicast or addr.is_link_local:
        return "reserved"
    return "public"


def lookup_ip_intel(ip_str: str, store: SiemStore, *, abuseipdb_api_key: str = "") -> dict[str, Any]:
    clean = (ip_str or "").strip()
    scope = classify_ip(clean)  # raises ValueError on invalid IP

    cached = store.get_ip_intel(clean)
    if cached:
        return {**cached, "cached": True}

    if scope != "public":
        rec = {
            "ip": clean,
            "ip_scope": scope,
            "country": None,
            "isp": "RFC 5737 Documentation / Lab" if scope == "documentation" else "Internal / Non-routable",
            "abuse_score": 0,
            "total_reports": 0,
            "provider": "local-classifier",
            "checked_at": utc_now_iso(),
        }
        return {**store.put_ip_intel(rec), "cached": False}

    if not abuseipdb_api_key:
        rec = {
            "ip": clean,
            "ip_scope": scope,
            "country": None,
            "isp": None,
            "abuse_score": None,
            "total_reports": None,
            "provider": "local-classifier (set ABUSEIPDB_API_KEY for reputation)",
            "checked_at": utc_now_iso(),
        }
        return {**store.put_ip_intel(rec), "cached": False}

    qs = urllib.parse.urlencode({"ipAddress": clean, "maxAgeInDays": "90"})
    req = urllib.request.Request(
        f"https://api.abuseipdb.com/api/v2/check?{qs}",
        headers={"Key": abuseipdb_api_key, "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        data = payload.get("data") or {}
        rec = {
            "ip": clean,
            "ip_scope": scope,
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "abuse_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "provider": "abuseipdb",
            "checked_at": utc_now_iso(),
        }
        return {**store.put_ip_intel(rec), "cached": False}
    except Exception as exc:
        return {
            "ip": clean,
            "ip_scope": scope,
            "country": None,
            "isp": None,
            "abuse_score": None,
            "total_reports": None,
            "provider": f"abuseipdb-error: {exc}",
            "checked_at": utc_now_iso(),
            "cached": False,
        }
