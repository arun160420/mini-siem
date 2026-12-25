#!/usr/bin/env python3
"""Zero-dependency Docker container log shipper for Mini-SIEM.

Streams stdout/stderr from a target container (`docker logs -f --since 0s <container>`)
and forwards batched lines to Mini-SIEM using a scoped `ingest`-only API key.

Example:
  SIEM_URL=https://siem.example.com SIEM_API_KEY=msiem_xxx \
    python ship_docker_logs.py --container my-nginx --parser nginx
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request


def flush_batch(endpoint: str, api_key: str, parser_hint: str, lines: list[str]) -> None:
    if not lines:
        return
    body = json.dumps({"parser": parser_hint, "lines": lines}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "Mini-SIEM-Docker-Shipper/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            if resp.status >= 300:
                print(f"[docker-shipper] Unexpected HTTP {resp.status}", file=sys.stderr, flush=True)
    except Exception as exc:
        print(f"[docker-shipper] Failed sending {len(lines)} line(s): {exc}", file=sys.stderr, flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Forward Docker container logs to Mini-SIEM")
    ap.add_argument("--url", default=os.getenv("SIEM_URL", ""), help="Mini-SIEM base URL")
    ap.add_argument("--api-key", default=os.getenv("SIEM_API_KEY", ""), help="Scoped ingest API key")
    ap.add_argument("--container", required=True, help="Docker container name or ID")
    ap.add_argument("--parser", default="auto", choices=["auto", "auth", "nginx", "suricata", "jsonl"])
    ap.add_argument("--batch-size", type=int, default=20)
    ap.add_argument("--flush-seconds", type=float, default=2.0)
    args = ap.parse_args()

    if not args.url or not args.api_key:
        ap.error("Provide --url / SIEM_URL and --api-key / SIEM_API_KEY")

    endpoint = args.url.rstrip("/") + "/api/ingest/raw"
    cmd = ["docker", "logs", "-f", "--since", "0s", args.container]
    print(f"[docker-shipper] Streaming '{args.container}' (parser={args.parser}) -> {endpoint}", flush=True)

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    buf: list[str] = []
    last_flush = time.monotonic()
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            clean = line.strip()
            if not clean:
                continue
            buf.append(clean)
            if len(buf) >= args.batch_size or (time.monotonic() - last_flush) >= args.flush_seconds:
                flush_batch(endpoint, args.api_key, args.parser, buf)
                buf.clear()
                last_flush = time.monotonic()
    except KeyboardInterrupt:
        pass
    finally:
        flush_batch(endpoint, args.api_key, args.parser, buf)
        proc.terminate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
