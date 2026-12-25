"""End-to-end integration tests for auth, RBAC, scoped API keys, rate limiting, audit log, and prod mode."""

from __future__ import annotations

import http.cookiejar
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from siem.config import SiemConfig
from siem.pipeline import SiemPipeline
from siem.server import create_server

ROOT = Path(__file__).resolve().parent.parent


class _SessionClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def req(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict]:
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            payload = json.loads(exc.read().decode("utf-8"))
            return exc.code, dict(exc.headers), payload


class TestSiemSecurityAndApi(unittest.TestCase):
    def _start_server(self, *, prod_mode: bool = False, login_max_attempts: int = 8):
        tmp = tempfile.TemporaryDirectory()
        tmp_dir = Path(tmp.name)
        cfg = SiemConfig(
            base_dir=tmp_dir,
            host="127.0.0.1",
            port=0,
            prod_mode=prod_mode,
            login_max_attempts=login_max_attempts,
            db_path=str(tmp_dir / "api.db"),
            rules_dir=str(ROOT / "rules"),
            console_alerts=False,
            jsonl_alerts=True,
            jsonl_path=str(tmp_dir / "alerts.jsonl"),
        )
        pipeline = SiemPipeline(cfg)
        pipeline.start()
        server = create_server(pipeline, cfg)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_address[1]}"

        def cleanup() -> None:
            server.shutdown()
            server.server_close()
            pipeline.stop()
            tmp.cleanup()

        return base_url, cleanup

    def test_auth_rbac_apikeys_triage_and_audit(self) -> None:
        base_url, cleanup = self._start_server(prod_mode=False)
        self.addCleanup(cleanup)

        anon = _SessionClient(base_url)
        st, headers, health = anon.req("GET", "/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(health["status"], "ok")
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))

        # Unauthenticated read MUST be rejected with 401
        st, _, _ = anon.req("GET", "/api/alerts")
        self.assertEqual(st, 401)
        st, _, _ = anon.req("GET", "/api/events")
        self.assertEqual(st, 401)

        # Static dashboard serves cleanly
        with urllib.request.urlopen(base_url + "/", timeout=5) as r:
            self.assertIn("Mini-SIEM", r.read().decode("utf-8"))

        # First-run setup creates admin and sets HttpOnly cookie
        admin = _SessionClient(base_url)
        st, hdrs, setup_res = admin.req(
            "POST", "/api/auth/setup", {"username": "alice", "password": "StrongAdminPassword!"}
        )
        self.assertEqual(st, 201)
        self.assertEqual(setup_res["user"]["role"], "admin")
        set_cookie = hdrs.get("Set-Cookie", "")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)

        # Setup cannot be run a second time
        st, _, _ = anon.req(
            "POST", "/api/auth/setup", {"username": "evil", "password": "EvilPassword123!"}
        )
        self.assertEqual(st, 403)

        # Admin runs baseline (0 alerts) then full_chain
        st, _, base_res = admin.req("POST", "/api/simulator/run", {"scenario": "baseline"})
        self.assertEqual(st, 200)
        self.assertEqual(base_res["alerts_created"], 0)
        st, _, sim_res = admin.req("POST", "/api/simulator/run", {"scenario": "full_chain"})
        self.assertEqual(st, 200)
        self.assertGreaterEqual(sim_res["alerts_created"], 8)

        # Admin creates viewer & analyst users
        st, _, _ = admin.req(
            "POST", "/api/admin/users", {"username": "bob", "password": "ViewerPassword1!", "role": "viewer"}
        )
        self.assertEqual(st, 201)
        st, _, _ = admin.req(
            "POST", "/api/admin/users", {"username": "carol", "password": "AnalystPassword1!", "role": "analyst"}
        )
        self.assertEqual(st, 201)

        # Viewer can read alerts, but CANNOT triage or access admin endpoints
        viewer = _SessionClient(base_url)
        st, _, _ = viewer.req("POST", "/api/auth/login", {"username": "bob", "password": "ViewerPassword1!"})
        self.assertEqual(st, 200)
        st, _, alerts = viewer.req("GET", "/api/alerts?limit=5")
        self.assertEqual(st, 200)
        first_id = alerts["items"][0]["id"]
        st, _, _ = viewer.req("PATCH", f"/api/alerts/{first_id}", {"status": "resolved"})
        self.assertEqual(st, 403)
        st, _, _ = viewer.req("GET", "/api/admin/users")
        self.assertEqual(st, 403)

        # Analyst can triage alerts, but CANNOT access admin endpoints
        analyst = _SessionClient(base_url)
        st, _, _ = analyst.req("POST", "/api/auth/login", {"username": "carol", "password": "AnalystPassword1!"})
        self.assertEqual(st, 200)
        st, _, triaged = analyst.req(
            "PATCH",
            f"/api/alerts/{first_id}",
            {"status": "investigating", "analyst_note": "Triaged by Carol."},
        )
        self.assertEqual(st, 200)
        self.assertEqual(triaged["status"], "investigating")
        st, _, _ = analyst.req("POST", "/api/admin/api-keys", {"name": "sneaky", "scopes": ["admin"]})
        self.assertEqual(st, 403)

        # Scoped ingest-only API key can ingest, CANNOT read alerts or admin, and stops working once revoked
        st, _, key_res = admin.req("POST", "/api/admin/api-keys", {"name": "nginx-01", "scopes": ["ingest"]})
        self.assertEqual(st, 201)
        ingest_key = key_res["key"]
        key_id = key_res["id"]

        shipper = _SessionClient(base_url)
        auth_hdr = {"Authorization": f"Bearer {ingest_key}"}
        st, _, raw_res = shipper.req(
            "POST",
            "/api/ingest/raw",
            {
                "parser": "nginx",
                "line": '198.51.100.88 - - [25/Dec/2026:18:00:00 +0000] "GET /login?user=%27%20OR%201=1-- HTTP/1.1" 500 50 "-" "curl/8.0"',
            },
            headers=auth_hdr,
        )
        self.assertEqual(st, 201)
        self.assertEqual(raw_res["events_ingested"], 1)

        st, _, _ = shipper.req("GET", "/api/alerts", headers=auth_hdr)
        self.assertEqual(st, 403)

        st, _, _ = admin.req("POST", f"/api/admin/api-keys/{key_id}/revoke", {})
        self.assertEqual(st, 200)
        st, _, _ = shipper.req(
            "POST", "/api/ingest/raw", {"parser": "nginx", "line": "bad"}, headers=auth_hdr
        )
        self.assertEqual(st, 401)

        # Audit log recorded setup, logins, user creations, triage, and API key lifecycle
        st, _, audit = admin.req("GET", "/api/admin/audit?limit=100")
        self.assertEqual(st, 200)
        actions = {row["action"] for row in audit["items"]}
        for expected in {
            "setup.admin_created",
            "auth.login_success",
            "user.created",
            "alert.triaged",
            "apikey.created",
            "apikey.revoked",
        }:
            self.assertIn(expected, actions)

        # Static path traversal still blocked
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(base_url + "/../config/siem.yaml", timeout=5)
        self.assertEqual(ctx.exception.code, 404)

    def test_prod_mode_disables_simulator_and_reset_and_login_rate_limits(self) -> None:
        base_url, cleanup = self._start_server(prod_mode=True, login_max_attempts=3)
        self.addCleanup(cleanup)

        admin = _SessionClient(base_url)
        st, _, _ = admin.req(
            "POST", "/api/auth/setup", {"username": "opsadmin", "password": "SuperStrongPassword!"}
        )
        self.assertEqual(st, 201)

        # Simulator and reset MUST return 403 in prod mode
        st, _, scen = admin.req("GET", "/api/simulator/scenarios")
        self.assertEqual(st, 200)
        self.assertFalse(scen["enabled"])
        st, _, _ = admin.req("POST", "/api/simulator/run", {"scenario": "full_chain"})
        self.assertEqual(st, 403)
        st, _, _ = admin.req("POST", "/api/lab/reset", {})
        self.assertEqual(st, 403)

        # Login brute-force rate limit triggers 429 after 3 bad attempts
        brute = _SessionClient(base_url)
        for _ in range(3):
            st, _, _ = brute.req("POST", "/api/auth/login", {"username": "opsadmin", "password": "wrong-password"})
            self.assertEqual(st, 401)
        st, _, _ = brute.req("POST", "/api/auth/login", {"username": "opsadmin", "password": "SuperStrongPassword!"})
        self.assertEqual(st, 429)


if __name__ == "__main__":
    unittest.main()
