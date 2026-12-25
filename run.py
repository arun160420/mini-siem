#!/usr/bin/env python3
"""CLI entrypoint for Mini Home-Lab SIEM & Alert Pipeline."""

from __future__ import annotations

import argparse
import signal
import sys
from pathlib import Path

from siem.collector import start_collectors
from siem.config import load_config
from siem.pipeline import SiemPipeline
from siem.server import create_server
from siem.simulator import SCENARIOS, run_scenario


def cmd_serve(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.host:
        cfg.host = args.host
    if args.port:
        cfg.port = args.port
    if args.db:
        cfg.db_path = args.db

    pipeline = SiemPipeline(cfg)
    pipeline.start()
    if args.seed:
        if cfg.prod_mode:
            print("[SIEM] Ignoring --seed because SIEM_PROD_MODE=true.", flush=True)
        else:
            res = run_scenario(pipeline, "full_chain")
            print(
                f"[SIEM] Seeded '{res['scenario']}': {res['events_ingested']} events -> "
                f"{res['alerts_created']} alerts",
                flush=True,
            )

    stop_event, _threads = start_collectors(cfg, pipeline)
    server = create_server(pipeline, cfg)

    def _shutdown(_signum: int, _frame: object) -> None:
        stop_event.set()
        server.shutdown()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    mode = "PROD" if cfg.prod_mode else "LAB"
    auth_state = "setup-required" if pipeline.auth.needs_setup() else f"{pipeline.store.count_users()} user(s)"
    print(
        f"[SIEM] Mini-SIEM [{mode}] listening on http://{cfg.host}:{cfg.port} "
        f"({len(pipeline.engine.rules)} rules, auth={auth_state}, db={cfg.db_path})",
        flush=True,
    )
    if pipeline.engine.load_errors:
        print(f"[SIEM] Rule load warnings: {pipeline.engine.load_errors}", flush=True)

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        stop_event.set()
        server.server_close()
        pipeline.stop()
        print("[SIEM] Shutdown complete.", flush=True)
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.db:
        cfg.db_path = args.db
    pipeline = SiemPipeline(cfg)
    try:
        res = pipeline.ingest_file(args.file, parser_hint=args.parser)
        print(
            f"Ingested {res['events_ingested']} event(s) from {args.file} "
            f"-> {res['alerts_created']} new alert(s), {res['alerts_updated']} deduplicated hit(s), "
            f"{res['skipped_lines']} skipped line(s)."
        )
    finally:
        pipeline.stop()
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.db:
        cfg.db_path = args.db
    pipeline = SiemPipeline(cfg)
    try:
        res = run_scenario(pipeline, args.scenario)
        print(
            f"Scenario '{res['scenario']}' ({res['name']}): "
            f"{res['events_ingested']} events -> {res['alerts_created']} new alert(s), "
            f"{res['alerts_updated']} deduplicated hit(s)."
        )
    finally:
        pipeline.stop()
    return 0


def cmd_check_config(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    pipeline = SiemPipeline(cfg)
    try:
        loaded = len(pipeline.engine.rules)
        errors = pipeline.engine.load_errors
        print(f"Rules directory: {cfg.resolve_path(cfg.rules_dir)}")
        print(f"Valid rules loaded: {loaded}")
        if errors:
            print("Errors:")
            for err in errors:
                print(f"  - {err['file']}: {err['error']}")
            return 1
        for r in pipeline.engine.rules:
            print(f"  [OK] {r.id} ({r.severity}, {r.rule_type}) -> {r.mitre_technique}")
    finally:
        pipeline.stop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Mini Home-Lab SIEM & Alert Pipeline")
    p.add_argument("--config", default=None, help="Path to siem.yaml config file")
    sub = p.add_subparsers(dest="command", required=True)

    sp_serve = sub.add_parser("serve", help="Start SIEM dashboard, REST API, and SSE stream")
    sp_serve.add_argument("--host", default=None)
    sp_serve.add_argument("--port", type=int, default=None)
    sp_serve.add_argument("--db", default=None)
    sp_serve.add_argument("--seed", action="store_true", help="Seed DB with full multi-stage demo on startup")
    sp_serve.set_defaults(func=cmd_serve)

    sp_ingest = sub.add_parser("ingest", help="Ingest a static log file into SQLite and evaluate rules")
    sp_ingest.add_argument("file", help="Path to log file")
    sp_ingest.add_argument("--parser", default="auto", choices=["auto", "auth", "nginx", "suricata", "jsonl"])
    sp_ingest.add_argument("--db", default=None)
    sp_ingest.set_defaults(func=cmd_ingest)

    sp_sim = sub.add_parser("simulate", help="Run a safe synthetic attack or baseline scenario")
    sp_sim.add_argument("scenario", choices=sorted(SCENARIOS))
    sp_sim.add_argument("--db", default=None)
    sp_sim.set_defaults(func=cmd_simulate)

    sp_check = sub.add_parser("check-config", help="Validate YAML config and all detection rules")
    sp_check.set_defaults(func=cmd_check_config)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
