# Security Policy

## Reporting a Vulnerability
Please **do not** open a public issue for security vulnerabilities (authentication bypass, XSS, injection, SSRF, privilege escalation, or secret leakage).

Report vulnerabilities privately via **GitHub Private Vulnerability Reporting** (under the repository's **Security → Advisories → Report a vulnerability** tab) — or privately to the repository maintainer — with:
- A concise description and affected version/commit
- Steps to reproduce or minimal proof of concept
- Potential impact

We aim to acknowledge reports within **72 hours** and release a fix promptly once verified.

## Deployment Security Checklist
- Set `SIEM_PROD_MODE=true` and `SIEM_SECURE_COOKIES=true` when exposing beyond localhost (see `docker-compose.prod.yml` + `Caddyfile.prod`).
- Always terminate TLS at a reverse proxy (Caddy/Nginx/Cloudflare).
- Use **scoped `ingest`-only API keys** (`msiem_...`) for log shippers — never deploy admin credentials to edge servers.
- Enable login rate limiting (on by default: 8 failures / 5 minutes) and review **Access & Audit** logs regularly.
- Keep `rules/` writable only by trusted administrators.
