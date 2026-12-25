# Contributing to Mini-SIEM

Thanks for helping make lightweight, self-hosted security monitoring accessible to small teams and labs!

## Local Setup
```bash
pip install -r requirements.txt
python run.py check-config
python -m unittest discover -s tests -v
```

## Guidelines
- **Keep dependencies minimal:** Python 3.12 stdlib + `PyYAML` only for the core server unless strongly justified.
- **No external CDNs or inline styles:** The web dashboard enforces strict CSP (`default-src 'self'; style-src 'self'`).
- **Escape all untrusted telemetry:** Every log field rendered in HTML must go through `esc()` (and CSV exports through `_csv_safe()`).
- **Add tests for every rule or parser:** Every new detection rule must pass `python run.py check-config` and avoid firing on benign baseline traffic.
- **Safe demos only:** Use RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) in samples, tests, and simulator scenarios.
