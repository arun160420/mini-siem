# Multi-OS Log Shippers

All shippers authenticate with a **scoped `ingest`-only API key** created in **Access & Audit → Scoped API Keys**. Even if a shipper host is compromised, that key **cannot** read alerts, browse events, or touch admin endpoints (`403 Forbidden`).

## Linux (`auth.log`, `nginx`, or `journald`)
```bash
export SIEM_URL="https://siem.example.com"
export SIEM_API_KEY="msiem_YOUR_INGEST_KEY"

# Tail SSH / sudo auth.log
bash shippers/linux/ship_logs.sh auth /var/log/auth.log

# Tail Nginx access.log
bash shippers/linux/ship_logs.sh nginx /var/log/nginx/access.log

# Stream systemd journald for sshd
bash shippers/linux/ship_logs.sh journal ssh
```
For boot persistence, copy `ship_logs.sh` to `/usr/local/bin/`, store `SIEM_URL` and `SIEM_API_KEY` in `/etc/mini-siem-shipper.env` (`chmod 600`), and install `shippers/linux/mini-siem-shipper.service`.

## Windows (Event Log + PowerShell)
Run in an elevated PowerShell prompt so Windows permits reading the `Security` log:
```powershell
$env:SIEM_URL = "https://siem.example.com"
$env:SIEM_API_KEY = "msiem_YOUR_INGEST_KEY"
.\shippers\windows\ship_win_events.ps1
```
Bookmarks are persisted in `win_shipper_state.json`. Pairs out of the box with `rules/win_logon_bruteforce.yaml`, `rules/win_suspicious_powershell.yaml`, and `rules/win_new_service.yaml`.

## Docker Container Logs
Zero extra Python packages required:
```bash
SIEM_URL="https://siem.example.com" SIEM_API_KEY="msiem_YOUR_INGEST_KEY" \
  python3 shippers/docker/ship_docker_logs.py --container my-nginx --parser nginx
```
