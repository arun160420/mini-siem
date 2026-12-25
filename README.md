# Mini-SIEM (`v0.1.0` Beta) — Lightweight Open-Source SIEM & Alert Pipeline

A self-hosted, low-footprint **Security Information and Event Management (SIEM)** tool designed for **small teams, startups, self-hosters, and security labs**. Built with Python 3.12 + PyYAML + SQLite WAL (79 MB Docker image!), it runs comfortably in **~30–150 MB RAM** while offering real production foundations: authentication, RBAC, scoped ingestion API keys, immutable-style audit logs, persistent log tailing, scheduled retention, **18** MITRE ATT&CK rules, and Discord/Slack/Teams/Telegram/SMTP/HMAC webhooks.

> Think **"Uptime Kuma for security logs"** — wrapped in a warm, sunlit **Terracotta Courtyard** UI, deployable in minutes without babysitting an 8 GB Elasticsearch cluster.

## Screenshots

| Overview (Radial Gauges & Bento Cards) | Alert Triage Drawer (Correlated Evidence) |
| --- | --- |
| ![Mini-SIEM Overview](docs/screenshots/overview.png) | ![Mini-SIEM Alert Triage](docs/screenshots/alert-triage.png) |

| First-Run Admin Setup (No Default Password) | Pipeline, Settings & Multi-OS Shippers |
| --- | --- |
| ![Mini-SIEM Setup](docs/screenshots/setup.png) | ![Mini-SIEM Pipeline](docs/screenshots/pipeline.png) |

> **First-run credentials:** No default password is shipped in this repository. On first boot with an empty database, open `http://127.0.0.1:8080` to create your own Admin account via the setup wizard — or set `SIEM_ADMIN_USER` / `SIEM_ADMIN_PASSWORD` in `.env`. Once the first admin exists, `/api/auth/setup` permanently locks (`403`).

## Architecture

```mermaid
flowchart LR
    A["Log Sources\n(auth.log, access.log,\nSuricata eve.json, HTTPS agents)"] --> B["Auth / Scoped API Key Gate\n(ingest-only keys isolated)"]
    B --> C["Parsers & Normalizer\n(ECS-inspired schema)"]
    C --> D["SQLite WAL Store\n(events, alerts, users,\nsessions, api_keys, audit_logs)"]
    D --> E["Detection Engine\n(match, threshold, distinct,\nsequence + cooldown dedup)"]
    R["YAML Rules Library\n(rules/*.yaml · MITRE ATT&CK)"] --> E
    E --> F["Alert Dispatcher\n(Console, JSONL, Discord,\nSlack, HMAC Webhook)"]
    D --> G["RBAC REST API + SSE Stream"]
    G --> H["SOC Web Dashboard\n(Login, Triage, Rules, Admin Audit)"]
```

## Stage 1 Security & Production Features
- **Authentication & First-Run Setup** — `scrypt` password hashing with random per-user salts, server-side SHA-256–hashed sessions stored in SQLite, `HttpOnly; SameSite=Lax` cookies (`Secure` over HTTPS), login rate limiting (`8` failures / `5 min`), and an interactive first-run Admin Setup wizard (or headless `SIEM_ADMIN_USER` / `SIEM_ADMIN_PASSWORD` env vars).
- **Role-Based Access Control (RBAC)**:
  | Role | Permissions |
  | --- | --- |
  | `viewer` | Read-only dashboards, alerts, events, rules, pipeline status |
  | `analyst` | `viewer` + alert triage (`PATCH /api/alerts/:id`) + event ingestion |
  | `admin` | Full access: manage users, scoped API keys, audit log, reload rules, test alerts, lab controls |
- **Scoped API Keys (`msiem_...`)** — SHA-256 hashed at rest, plaintext shown **once** on generation, revocable immediately. Give a web server an `ingest`-only key so it can push logs without being able to read alerts or touch admin settings.
- **Security & Admin Audit Trail** — Logs admin bootstrap, logins/failures/rate limits, logouts, user changes, key creations/revocations, alert triage, rule reloads, test alerts, simulator runs, and resets.
- **Production Mode (`SIEM_PROD_MODE=true`)** — Hard-disables `Simulator`, `Reset Lab Data`, and `--seed` demo loading at the API and CLI layers.
- **Persistent Tailer Offsets & Scheduled Retention** — `FileTailer` atomically persists file offset + inode + size (`data/tailer_offsets.json`) so restarts don't drop lines written during downtime, handles rotation/`copytruncate`, and `RetentionWorker` periodically prunes expired raw events and dead sessions.
- **UI Settings, Suppression & Custom Rules** — Configure Discord/Slack/generic HMAC webhooks live in the browser (masked on read, zero restarts), suppress noisy IPs/CIDRs globally or per rule, toggle any rule on/off, and author validated custom YAML rules directly in the UI.
- **Multi-OS Log Shippers** — Ready-to-run forwarders for Linux (`auth.log`, `nginx`, `journald` + systemd unit), Windows (Event Log `4625`/`4624`/`4648`/`4672`/`7045`/`4104` with persistent bookmark), and Docker containers under [shippers/](shippers/README.md), all using scoped `ingest`-only API keys.
- **Cloud Telemetry, Backtesting & Reporting** — Built-in parsers & MITRE rules for **AWS CloudTrail**, **GitHub Audit Logs**, and **Cloudflare**, dry-run **Rule Backtesting**, CSV/JSON exports (formula-safe), escaped **Markdown/HTML incident reports**, optional cached **AbuseIPDB** IP intelligence, **MS Teams / Telegram / SMTP** alert sinks, **silent-source heartbeat** alerting, **Prometheus `/metrics`**, and one-click safe online SQLite backups.
- **Dashboard Self-Defense** — **Terracotta Courtyard** sunlit UI with zero external CDN dependencies, strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'`), zero inline styles, HTML escaping on every untrusted log field (XSS attack probes render literally), parameterized SQL, path-traversal protection, and non-root Docker execution.

## Built-In Detection Rules (MITRE ATT&CK)

| Rule ID | Type | Severity | MITRE Technique |
| --- | --- | --- | --- |
| `auth_ssh_bruteforce` | `threshold` | High | `T1110.001` Brute Force: Password Guessing |
| `auth_ssh_success_after_fail` | `sequence` | Critical | `T1078` Valid Accounts (Success After Brute Force) |
| `auth_sudo_privesc` | `match` | High | `T1548.003` Sudo and Sudo Caching |
| `web_sqli_probe` | `match` | High | `T1190` Exploit Public-Facing Application (SQLi) |
| `web_xss_probe` | `match` | Medium | `T1190` Cross-Site Scripting |
| `web_path_traversal` | `match` | High | `T1083` File and Directory Discovery |
| `web_dir_bruteforce` | `threshold` (`distinct_field`) | Medium | `T1595.003` Active Scanning: Wordlist Scanning |
| `web_suspicious_scanner` | `match` | Low | `T1595.002` Vulnerability Scanning |
| `net_port_scan` | `threshold` (`distinct_field`) | Medium | `T1046` Network Service Discovery |
| `net_dns_beacon` | `match` (`min_entropy`) | High | `T1071.004` Application Layer Protocol: DNS |
| `ids_suricata_alert` | `match` | High | `T1040` Suricata IDS Telemetry |
| `win_logon_bruteforce` | `threshold` | High | `T1110.001` Windows 4625 Failed Logon Burst |
| `win_suspicious_powershell` | `match` | High | `T1059.001` Suspicious PowerShell 4104 Script |
| `win_new_service` | `match` | Medium | `T1543.003` Suspicious Windows 7045 Service |
| `cloud_iam_priv_esc` | `match` | Critical | `T1098` AWS CloudTrail IAM / Logging Tamper |
| `cloud_root_console_login` | `match` | Critical | `T1078.004` AWS Root Console Login |
| `github_audit_risky_action` | `match` | High | `T1562` GitHub Risky Security Change |
| `cloudflare_waf_block_burst` | `threshold` | Medium | `T1190` Cloudflare WAF Block Burst |

## Quickstart (Local Lab)

```powershell
pip install -r requirements.txt
python run.py check-config
python run.py serve --seed
```

Open **http://127.0.0.1:8080** — create your first **Admin** account on the setup screen, then explore all views (including **Access & Audit**).

## Production Deployment (Docker + Automatic HTTPS via Caddy)

```bash
cp .env.example .env
# Edit .env: set SIEM_DOMAIN, webhooks, and optionally SIEM_ADMIN_USER / SIEM_ADMIN_PASSWORD
docker compose -f docker-compose.prod.yml up --build -d
```

`docker-compose.prod.yml` automatically sets:
- `SIEM_PROD_MODE=true` (Simulator & Reset disabled)
- `SIEM_SECURE_COOKIES=true` (HTTPS-only session cookies)
- Caddy reverse proxy terminating TLS with HSTS and streaming SSE (`flush_interval -1`)

### Cloud Docker Hosts (Persistent Disk)
Ready-to-use manifests are included for managed container hosts:
- **Railway:** [railway.json](railway.json) — connect this GitHub repo, attach a volume mounted at `/app/data`, and set `SIEM_PROD_MODE=true`, `SIEM_SECURE_COOKIES=true`.
- **Render:** [render.yaml](render.yaml) — create a new **Blueprint** from this GitHub repo (uses the **free tier** with HTTPS + healthcheck; ephemeral disk resets on sleep/redeploy — upgrade to `plan: starter` + a 1 GB disk at `/app/data` for persistent production logs).
- **Fly.io:** [fly.toml](fly.toml) — run `fly launch --no-deploy --copy-config`, `fly volumes create siem_data --size 1`, then `fly deploy`.

### Forwarding Logs with a Scoped `ingest` API Key
Generate an `ingest`-scoped key in **Access & Audit → Scoped API Keys**, then ship logs from any host over HTTPS:

```bash
curl -X POST https://siem.example.com/api/ingest/raw \
  -H "Authorization: Bearer msiem_YOUR_KEY_HERE" \
  -H "Content-Type: application/json" \
  -d '{"parser":"nginx","line":"198.51.100.42 - - [25/Dec/2026:18:00:00 +0000] \"GET /admin HTTP/1.1\" 404 120 \"-\" \"gobuster/3.6\""}'
```

An `ingest`-only key receives `403 Forbidden` if someone tries to read alerts, browse events, or call admin routes with it.

## Testing

```powershell
python -m unittest discover -s tests -v
```

## Scaling Beyond Small Teams
- See [docs/upgrading-to-wazuh-or-elk.md](docs/upgrading-to-wazuh-or-elk.md) for a 1:1 migration map to Wazuh or Elastic Stack.
- See [docs/stage3-saas-architecture.md](docs/stage3-saas-architecture.md) for the multi-tenant SaaS blueprint (PostgreSQL + ClickHouse/OpenSearch + queue + OIDC).
