"""Hardened ThreadingHTTPServer enforcing session auth, RBAC, scoped API keys, audit logging, and prod mode."""

from __future__ import annotations

import json
import mimetypes
import queue
import urllib.parse
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .auth import SESSION_COOKIE_NAME, Principal
from .config import SiemConfig
from .enrichment import lookup_ip_intel
from .pipeline import SiemPipeline
from .reports import alerts_to_csv, events_to_csv, render_incident_html, render_incident_markdown
from .simulator import SCENARIOS, run_scenario

STATIC_DIR = Path(__file__).resolve().parent / "static"

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'"
    ),
}


def _make_handler(pipeline: SiemPipeline, config: SiemConfig) -> type[BaseHTTPRequestHandler]:
    class SiemRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _client_ip(self) -> str:
            return str(self.client_address[0]) if self.client_address else "unknown"

        def _apply_security_headers(self) -> None:
            for key, value in _SECURITY_HEADERS.items():
                self.send_header(key, value)

        def _cookie_header(self, token: str, *, max_age: int) -> str:
            parts = [
                f"{SESSION_COOKIE_NAME}={token}",
                "Path=/",
                "HttpOnly",
                "SameSite=Lax",
                f"Max-Age={max_age}",
            ]
            if config.secure_cookies or self.headers.get("X-Forwarded-Proto", "").lower() == "https":
                parts.append("Secure")
            return "; ".join(parts)

        def _send_text(
            self,
            status: int,
            text: str,
            content_type: str,
            *,
            filename: str | None = None,
            csp_override: str | None = None,
        ) -> None:
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", f"{content_type}; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self._apply_security_headers()
            if csp_override:
                # Replace default CSP only for isolated standalone HTML reports (zero script execution).
                self.send_header("Content-Security-Policy", csp_override)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(
            self,
            status: int,
            payload: Any,
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self._apply_security_headers()
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any] | list[Any]:
            length_raw = self.headers.get("Content-Length")
            if not length_raw:
                return {}
            length = int(length_raw)
            if length < 0 or length > config.max_body_bytes:
                raise ValueError(f"Request body exceeds limit ({config.max_body_bytes} bytes)")
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8"))

        def _extract_session_cookie(self) -> str | None:
            raw_cookie = self.headers.get("Cookie", "")
            if not raw_cookie:
                return None
            cookie = SimpleCookie()
            try:
                cookie.load(raw_cookie)
            except Exception:
                return None
            morsel = cookie.get(SESSION_COOKIE_NAME)
            return morsel.value if morsel else None

        def _extract_api_key(self) -> str | None:
            auth_hdr = self.headers.get("Authorization", "")
            if auth_hdr.lower().startswith("bearer "):
                token = auth_hdr[7:].strip()
                if token:
                    return token
            x_key = self.headers.get("X-API-Key", "").strip()
            return x_key or None

        def _resolve_principal(self) -> Principal | None:
            api_key = self._extract_api_key()
            if api_key:
                p = pipeline.auth.authenticate_api_key(api_key)
                if p:
                    return p
            sess_tok = self._extract_session_cookie()
            return pipeline.auth.authenticate_session(sess_tok)

        def _require_permission(self, perm: str) -> Principal | None:
            principal = self._resolve_principal()
            if principal is None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required"})
                return None
            if not principal.has_permission(perm):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": f"Insufficient permissions (requires '{perm}')"},
                )
                return None
            return principal

        def _serve_static(self, rel_path: str) -> None:
            clean = "index.html" if rel_path in {"", "/"} else rel_path.lstrip("/")
            candidate = (STATIC_DIR / clean).resolve()
            if not candidate.is_relative_to(STATIC_DIR.resolve()) or not candidate.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            mime, _ = mimetypes.guess_type(str(candidate))
            data = candidate.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(data)))
            self._apply_security_headers()
            self.end_headers()
            self.wfile.write(data)

        def _handle_sse(self) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self._apply_security_headers()
            self.end_headers()

            sub = pipeline.broadcaster.subscribe()
            try:
                self.wfile.write(b"event: connected\ndata: {\"status\":\"live\"}\n\n")
                self.wfile.flush()
                while True:
                    try:
                        frame = sub.get(timeout=15.0)
                        self.wfile.write(frame.encode("utf-8"))
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            finally:
                pipeline.broadcaster.unsubscribe(sub)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            def qstr(name: str, default: str = "") -> str:
                return qs.get(name, [default])[0]

            def qint(name: str, default: int) -> int:
                try:
                    return int(qstr(name, str(default)))
                except ValueError:
                    return default

            if path == "/api/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "prod_mode": config.prod_mode,
                        "started_at": pipeline.started_at,
                        "rules_loaded": len(pipeline.engine.rules),
                        "rule_errors": len(pipeline.engine.load_errors),
                    },
                )
                return

            if path == "/api/auth/status":
                principal = self._resolve_principal()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "needs_setup": pipeline.auth.needs_setup(),
                        "authenticated": principal is not None,
                        "user": principal.to_public_dict() if principal else None,
                        "prod_mode": config.prod_mode,
                    },
                )
                return

            if path == "/api/stream":
                if not self._require_permission("read"):
                    return
                self._handle_sse()
                return

            if path == "/api/metrics/summary":
                if not self._require_permission("read"):
                    return
                summary = pipeline.store.get_summary_metrics()
                summary["rules_loaded"] = len(pipeline.engine.rules)
                summary["rule_errors"] = len(pipeline.engine.load_errors)
                summary["started_at"] = pipeline.started_at
                summary["prod_mode"] = config.prod_mode
                summary["suppressed_count"] = pipeline.engine.suppressed_count
                self._send_json(HTTPStatus.OK, summary)
                return

            if path == "/metrics":
                if not self._require_permission("read"):
                    return
                self._send_text(HTTPStatus.OK, pipeline.prometheus_metrics(), "text/plain")
                return

            if path == "/api/alerts":
                if not self._require_permission("read"):
                    return
                items, total = pipeline.store.query_alerts(
                    limit=qint("limit", 100),
                    offset=qint("offset", 0),
                    severity=qstr("severity"),
                    status=qstr("status"),
                    search=qstr("search"),
                    rule_id=qstr("rule_id"),
                    src_ip=qstr("src_ip"),
                    since=qstr("since"),
                )
                self._send_json(HTTPStatus.OK, {"items": items, "total": total})
                return

            if path.startswith("/api/alerts/") and path.endswith("/report"):
                if not self._require_permission("read"):
                    return
                parts = path.strip("/").split("/")
                try:
                    alert_id = int(parts[2])
                except (IndexError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid alert id"})
                    return
                alert = pipeline.store.get_alert(alert_id)
                if not alert:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Alert not found"})
                    return
                fmt = qstr("format", "md").lower()
                if fmt == "html":
                    body = render_incident_html(alert).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Content-Disposition", f'attachment; filename="incident-alert-{alert_id}.html"')
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Frame-Options", "DENY")
                    self.send_header("Referrer-Policy", "no-referrer")
                    # Strict zero-script sandbox for standalone printable HTML reports.
                    self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self._send_text(
                        HTTPStatus.OK,
                        render_incident_markdown(alert),
                        "text/markdown",
                        filename=f"incident-alert-{alert_id}.md",
                    )
                return

            if path.startswith("/api/alerts/"):
                if not self._require_permission("read"):
                    return
                raw_id = path.rsplit("/", 1)[-1]
                try:
                    alert_id = int(raw_id)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid alert id"})
                    return
                alert = pipeline.store.get_alert(alert_id)
                if not alert:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Alert not found"})
                    return
                self._send_json(HTTPStatus.OK, alert)
                return

            if path == "/api/events":
                if not self._require_permission("read"):
                    return
                items, total = pipeline.store.query_events(
                    limit=qint("limit", 100),
                    offset=qint("offset", 0),
                    search=qstr("search"),
                    source_type=qstr("source_type"),
                    src_ip=qstr("src_ip"),
                    outcome=qstr("outcome"),
                    since=qstr("since"),
                )
                self._send_json(HTTPStatus.OK, {"items": items, "total": total})
                return

            if path == "/api/export/alerts":
                if not self._require_permission("read"):
                    return
                items, _total = pipeline.store.query_alerts(
                    limit=qint("limit", 1000),
                    severity=qstr("severity"),
                    status=qstr("status"),
                    search=qstr("search"),
                    rule_id=qstr("rule_id"),
                    src_ip=qstr("src_ip"),
                    since=qstr("since"),
                )
                fmt = qstr("format", "csv").lower()
                if fmt == "json":
                    self._send_text(
                        HTTPStatus.OK,
                        json.dumps(items, indent=2, ensure_ascii=False),
                        "application/json",
                        filename="mini-siem-alerts.json",
                    )
                else:
                    self._send_text(HTTPStatus.OK, alerts_to_csv(items), "text/csv", filename="mini-siem-alerts.csv")
                return

            if path == "/api/export/events":
                if not self._require_permission("read"):
                    return
                items, _total = pipeline.store.query_events(
                    limit=qint("limit", 2000),
                    search=qstr("search"),
                    source_type=qstr("source_type"),
                    src_ip=qstr("src_ip"),
                    outcome=qstr("outcome"),
                    since=qstr("since"),
                )
                fmt = qstr("format", "csv").lower()
                if fmt == "json":
                    self._send_text(
                        HTTPStatus.OK,
                        json.dumps(items, indent=2, ensure_ascii=False),
                        "application/json",
                        filename="mini-siem-events.json",
                    )
                else:
                    self._send_text(HTTPStatus.OK, events_to_csv(items), "text/csv", filename="mini-siem-events.csv")
                return

            if path.startswith("/api/intel/"):
                if not self._require_permission("read"):
                    return
                ip_val = urllib.parse.unquote(path.rsplit("/", 1)[-1])
                try:
                    info = lookup_ip_intel(ip_val, pipeline.store, abuseipdb_api_key=config.abuseipdb_api_key)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid IP address"})
                    return
                self._send_json(HTTPStatus.OK, info)
                return

            if path == "/api/sources/heartbeats":
                if not self._require_permission("read"):
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "stale_source_minutes": config.stale_source_minutes,
                        "items": pipeline.store.list_source_heartbeats(),
                    },
                )
                return

            if path == "/api/rules":
                if not self._require_permission("read"):
                    return
                summary = pipeline.store.get_summary_metrics()
                hits = summary.get("rule_hits", {})
                rules = []
                for r in pipeline.engine.list_rules():
                    st = hits.get(r["id"], {"alerts": 0, "hits": 0})
                    r["alerts_fired"] = st["alerts"]
                    r["total_hits"] = st["hits"]
                    rules.append(r)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "items": rules,
                        "errors": pipeline.engine.load_errors,
                        "last_reloaded_at": pipeline.engine.last_reloaded_at,
                    },
                )
                return

            if path.startswith("/api/rules/"):
                if not self._require_permission("read"):
                    return
                rule_id = path.rsplit("/", 1)[-1]
                rule = pipeline.engine.get_rule(rule_id)
                if not rule:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Rule not found"})
                    return
                self._send_json(HTTPStatus.OK, rule)
                return

            if path == "/api/pipeline/status":
                if not self._require_permission("read"):
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "channels": pipeline.dispatcher.channel_status(),
                        "min_severity": config.min_alert_severity,
                        "deliveries": pipeline.store.list_deliveries(limit=50),
                        "watch_files": [{"path": w.path, "parser": w.parser} for w in config.watch_files],
                        "offsets_path": config.offsets_path,
                        "retention_days": config.retention_days,
                        "prune_interval_minutes": config.prune_interval_minutes,
                        "syslog_udp": {
                            "enabled": config.syslog_enabled,
                            "host": config.syslog_host,
                            "port": config.syslog_port,
                        },
                    },
                )
                return

            if path == "/api/simulator/scenarios":
                if not self._require_permission("read"):
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "enabled": not config.prod_mode,
                        "items": [] if config.prod_mode else [{"id": k, **v} for k, v in SCENARIOS.items()],
                    },
                )
                return

            if path == "/api/allowlist":
                if not self._require_permission("read"):
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "items": pipeline.store.list_allowlist(),
                        "suppressed_count": pipeline.engine.suppressed_count,
                    },
                )
                return

            if path == "/api/admin/settings/webhooks":
                if not self._require_permission("admin"):
                    return
                self._send_json(HTTPStatus.OK, pipeline.dispatcher.get_public_settings())
                return

            if path == "/api/admin/users":
                if not self._require_permission("admin"):
                    return
                self._send_json(HTTPStatus.OK, {"items": pipeline.store.list_users()})
                return

            if path == "/api/admin/api-keys":
                if not self._require_permission("admin"):
                    return
                self._send_json(HTTPStatus.OK, {"items": pipeline.store.list_api_keys()})
                return

            if path == "/api/admin/audit":
                if not self._require_permission("admin"):
                    return
                items, total = pipeline.store.list_audit_logs(
                    limit=qint("limit", 100), offset=qint("offset", 0)
                )
                self._send_json(HTTPStatus.OK, {"items": items, "total": total})
                return

            if path.startswith("/api/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "API route not found"})
                return

            self._serve_static(path)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc)})
                return
            except Exception:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON request body"})
                return

            # --- Public Auth Routes ---
            if path == "/api/auth/setup":
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                    return
                try:
                    user, token = pipeline.auth.setup_first_admin(
                        str(body.get("username") or ""),
                        str(body.get("password") or ""),
                        self._client_ip(),
                    )
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                max_age = config.session_ttl_hours * 3600
                self._send_json(
                    HTTPStatus.CREATED,
                    {"user": user},
                    extra_headers={"Set-Cookie": self._cookie_header(token, max_age=max_age)},
                )
                return

            if path == "/api/auth/login":
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                    return
                try:
                    user, token = pipeline.auth.login(
                        str(body.get("username") or ""),
                        str(body.get("password") or ""),
                        self._client_ip(),
                    )
                except RuntimeError as exc:
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": str(exc)})
                    return
                except PermissionError as exc:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
                    return
                max_age = config.session_ttl_hours * 3600
                self._send_json(
                    HTTPStatus.OK,
                    {"user": user},
                    extra_headers={"Set-Cookie": self._cookie_header(token, max_age=max_age)},
                )
                return

            if path == "/api/auth/logout":
                principal = self._resolve_principal()
                sess_tok = self._extract_session_cookie()
                if principal:
                    pipeline.auth.logout(sess_tok, principal.actor, self._client_ip())
                self._send_json(
                    HTTPStatus.OK,
                    {"status": "logged_out"},
                    extra_headers={"Set-Cookie": self._cookie_header("", max_age=0)},
                )
                return

            # --- Scoped Ingest Routes ---
            if path == "/api/ingest/raw":
                if not self._require_permission("ingest"):
                    return
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                    return
                hint = str(body.get("parser") or "auto")
                lines: list[str] = []
                if isinstance(body.get("line"), str):
                    lines.append(body["line"])
                if isinstance(body.get("lines"), list):
                    lines.extend(str(x) for x in body["lines"])
                if not lines:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide 'line' or 'lines'"})
                    return

                ingested = 0
                new_alerts = 0
                updated_alerts = 0
                for raw_line in lines[:500]:
                    res = pipeline.ingest_line(raw_line, parser_hint=hint)
                    if res:
                        ingested += 1
                        new_alerts += len(res["new_alerts"])
                        updated_alerts += len(res["updated_alerts"])
                self._send_json(
                    HTTPStatus.CREATED,
                    {
                        "events_ingested": ingested,
                        "alerts_created": new_alerts,
                        "alerts_updated": updated_alerts,
                    },
                )
                return

            if path == "/api/ingest/event":
                if not self._require_permission("ingest"):
                    return
                if isinstance(body, list):
                    items = body[:500]
                elif isinstance(body, dict):
                    items = [body]
                else:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object or array"})
                    return
                new_alerts = 0
                updated_alerts = 0
                for obj in items:
                    if not isinstance(obj, dict):
                        continue
                    res = pipeline.ingest_json_obj(obj)
                    new_alerts += len(res["new_alerts"])
                    updated_alerts += len(res["updated_alerts"])
                self._send_json(
                    HTTPStatus.CREATED,
                    {
                        "events_ingested": len(items),
                        "alerts_created": new_alerts,
                        "alerts_updated": updated_alerts,
                    },
                )
                return

            # --- Admin Operations ---
            if path == "/api/rules/reload":
                principal = self._require_permission("admin")
                if not principal:
                    return
                count, errors = pipeline.engine.reload_rules()
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="rules.reloaded",
                    target="rules",
                    details={"loaded": count, "errors": len(errors)},
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "rules_loaded": count,
                        "errors": errors,
                        "last_reloaded_at": pipeline.engine.last_reloaded_at,
                    },
                )
                return

            if path == "/api/pipeline/test":
                principal = self._require_permission("admin")
                if not principal:
                    return
                result = pipeline.send_test_alert()
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="pipeline.test_sent",
                    target="webhooks",
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/simulator/run":
                principal = self._require_permission("admin")
                if not principal:
                    return
                if config.prod_mode:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Simulator is disabled in production mode"})
                    return
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                    return
                scenario = str(body.get("scenario") or "").strip()
                try:
                    result = run_scenario(pipeline, scenario)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="simulator.run",
                    target=scenario,
                    details={"events": result["events_ingested"], "alerts": result["alerts_created"]},
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/lab/reset":
                principal = self._require_permission("admin")
                if not principal:
                    return
                if config.prod_mode:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Reset endpoint is disabled in production mode"})
                    return
                pipeline.reset_lab_data()
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="lab.reset",
                    target="telemetry_db",
                )
                self._send_json(HTTPStatus.OK, {"status": "reset"})
                return

            if path == "/api/admin/settings/webhooks":
                principal = self._require_permission("admin")
                if not principal:
                    return
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                    return
                try:
                    updated = pipeline.update_webhook_settings(body, principal.actor)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="settings.webhooks_updated",
                    target="webhooks",
                    details={
                        "discord": updated["discord_configured"],
                        "slack": updated["slack_configured"],
                        "generic": updated["generic_configured"],
                        "min_severity": updated["min_alert_severity"],
                    },
                )
                self._send_json(HTTPStatus.OK, updated)
                return

            if path == "/api/admin/allowlist":
                principal = self._require_permission("admin")
                if not principal:
                    return
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                    return
                try:
                    entry = pipeline.add_allowlist(
                        cidr=str(body.get("cidr") or ""),
                        rule_id=str(body.get("rule_id") or "*"),
                        reason=str(body.get("reason") or ""),
                        actor=principal.actor,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="allowlist.added",
                    target=entry["cidr"],
                    details={"rule_id": entry["rule_id"], "reason": entry["reason"]},
                )
                self._send_json(HTTPStatus.CREATED, entry)
                return

            if path == "/api/admin/rules/backtest":
                principal = self._require_permission("admin")
                if not principal:
                    return
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                    return
                raw_yaml = str(body.get("yaml") or "")
                if not raw_yaml.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Rule YAML is required"})
                    return
                try:
                    res = pipeline.engine.backtest_rule(raw_yaml, limit=int(body.get("limit", 2000)))
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/admin/backup":
                principal = self._require_permission("admin")
                if not principal:
                    return
                from datetime import datetime, timezone

                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                dest = config.resolve_path(f"data/backups/siem-backup-{stamp}.db")
                size_bytes = pipeline.store.backup_database(dest)
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="db.backup_created",
                    target=dest.name,
                    details={"size_bytes": size_bytes},
                )
                self._send_json(
                    HTTPStatus.CREATED,
                    {"filename": dest.name, "path": str(dest), "size_bytes": size_bytes},
                )
                return

            if path == "/api/admin/rules":
                principal = self._require_permission("admin")
                if not principal:
                    return
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                    return
                raw_yaml = str(body.get("yaml") or "")
                if not raw_yaml.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Rule YAML is required"})
                    return
                try:
                    saved = pipeline.engine.save_custom_rule(raw_yaml)
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="rule.saved",
                    target=saved["id"],
                    details={"severity": saved["severity"], "type": saved["type"]},
                )
                self._send_json(HTTPStatus.CREATED, saved)
                return

            if path == "/api/admin/users":
                principal = self._require_permission("admin")
                if not principal:
                    return
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                    return
                try:
                    user = pipeline.auth.create_user(
                        username=str(body.get("username") or ""),
                        password=str(body.get("password") or ""),
                        role=str(body.get("role") or "viewer").lower(),
                        actor=principal.actor,
                        actor_ip=self._client_ip(),
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.CREATED, user)
                return

            if path == "/api/admin/api-keys":
                principal = self._require_permission("admin")
                if not principal:
                    return
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                    return
                scopes_raw = body.get("scopes") or ["ingest"]
                if not isinstance(scopes_raw, list):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'scopes' must be a list"})
                    return
                try:
                    created = pipeline.auth.create_api_key(
                        name=str(body.get("name") or ""),
                        scopes=[str(s) for s in scopes_raw],
                        actor=principal.actor,
                        actor_ip=self._client_ip(),
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.CREATED, created)
                return

            if path.startswith("/api/admin/api-keys/") and path.endswith("/revoke"):
                principal = self._require_permission("admin")
                if not principal:
                    return
                raw_id = path.split("/")[-2]
                try:
                    key_id = int(raw_id)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid API key id"})
                    return
                try:
                    revoked = pipeline.auth.revoke_api_key(
                        key_id=key_id,
                        actor=principal.actor,
                        actor_ip=self._client_ip(),
                    )
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, revoked)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API route not found"})

        def do_PATCH(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()
            except Exception:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return
            if not isinstance(body, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                return

            if path.startswith("/api/alerts/"):
                principal = self._require_permission("triage")
                if not principal:
                    return
                raw_id = path.rsplit("/", 1)[-1]
                try:
                    alert_id = int(raw_id)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid alert id"})
                    return
                status = body.get("status")
                note = body.get("analyst_note")
                try:
                    updated = pipeline.store.update_alert_triage(
                        alert_id,
                        status=str(status) if status is not None else None,
                        analyst_note=str(note) if note is not None else None,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                if not updated:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Alert not found"})
                    return
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="alert.triaged",
                    target=f"alert#{alert_id}",
                    details={"status": updated["status"]},
                )
                pipeline.broadcaster.publish("alert", {"kind": "triaged", "alert": updated})
                self._send_json(HTTPStatus.OK, updated)
                return

            if path.startswith("/api/admin/rules/"):
                principal = self._require_permission("admin")
                if not principal:
                    return
                rule_id = path.rsplit("/", 1)[-1]
                if "enabled" not in body:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide boolean 'enabled'"})
                    return
                try:
                    updated = pipeline.engine.set_rule_enabled(rule_id, bool(body["enabled"]), principal.actor)
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="rule.toggled",
                    target=rule_id,
                    details={"enabled": updated["enabled"]},
                )
                self._send_json(HTTPStatus.OK, updated)
                return

            if path.startswith("/api/admin/users/"):
                principal = self._require_permission("admin")
                if not principal:
                    return
                raw_id = path.rsplit("/", 1)[-1]
                try:
                    user_id = int(raw_id)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid user id"})
                    return
                try:
                    updated = pipeline.auth.update_user(
                        user_id=user_id,
                        role=str(body["role"]).lower() if "role" in body and body["role"] is not None else None,
                        is_active=bool(body["is_active"]) if "is_active" in body else None,
                        password=str(body["password"]) if body.get("password") else None,
                        actor=principal.actor,
                        actor_ip=self._client_ip(),
                    )
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, updated)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API route not found"})

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path.startswith("/api/admin/allowlist/"):
                principal = self._require_permission("admin")
                if not principal:
                    return
                raw_id = path.rsplit("/", 1)[-1]
                try:
                    entry_id = int(raw_id)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid allowlist id"})
                    return
                try:
                    removed = pipeline.delete_allowlist(entry_id)
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="allowlist.deleted",
                    target=removed["cidr"],
                    details={"rule_id": removed["rule_id"]},
                )
                self._send_json(HTTPStatus.OK, {"status": "deleted", "id": entry_id})
                return

            if path.startswith("/api/admin/rules/"):
                principal = self._require_permission("admin")
                if not principal:
                    return
                rule_id = path.rsplit("/", 1)[-1]
                try:
                    pipeline.engine.delete_custom_rule(rule_id)
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                pipeline.store.append_audit_log(
                    actor=principal.actor,
                    actor_ip=self._client_ip(),
                    action="rule.deleted",
                    target=rule_id,
                )
                self._send_json(HTTPStatus.OK, {"status": "deleted", "id": rule_id})
                return

            if path.startswith("/api/admin/users/"):
                principal = self._require_permission("admin")
                if not principal:
                    return
                raw_id = path.rsplit("/", 1)[-1]
                try:
                    user_id = int(raw_id)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid user id"})
                    return
                try:
                    pipeline.auth.delete_user(
                        user_id=user_id,
                        actor=principal.actor,
                        actor_ip=self._client_ip(),
                    )
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"status": "deleted"})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API route not found"})

    return SiemRequestHandler


def create_server(pipeline: SiemPipeline, config: SiemConfig) -> ThreadingHTTPServer:
    handler_cls = _make_handler(pipeline, config)
    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((config.host, config.port), handler_cls)
