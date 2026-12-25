"""Background log-file tailer (persistent offsets + rotation handling), UDP syslog, and retention worker."""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any

from datetime import datetime, timedelta, timezone

from .config import SiemConfig, WatchTarget
from .models import AlertRecord, parse_iso_timestamp, utc_now_iso
from .pipeline import SiemPipeline


class FileTailer(threading.Thread):
    """Polling file tailer with atomic persisted offsets so restarts never lose appended lines."""

    def __init__(
        self,
        pipeline: SiemPipeline,
        targets: list[WatchTarget],
        *,
        poll_interval: float = 1.0,
        offsets_path: Path | None = None,
        start_at_end: bool = True,
        stop_event: threading.Event | None = None,
    ) -> None:
        super().__init__(name="siem-file-tailer", daemon=True)
        self.pipeline = pipeline
        self.targets = targets
        self.poll_interval = max(0.2, poll_interval)
        self.offsets_path = offsets_path
        self.start_at_end = start_at_end
        self.stop_event = stop_event or threading.Event()
        self._state: dict[str, dict[str, int]] = self._load_offsets()

    def _load_offsets(self) -> dict[str, dict[str, int]]:
        if not self.offsets_path or not self.offsets_path.is_file():
            return {}
        try:
            data = json.loads(self.offsets_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_offsets(self) -> None:
        if not self.offsets_path:
            return
        try:
            self.offsets_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.offsets_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
            os.replace(tmp, self.offsets_path)
        except OSError:
            pass

    def poll_once(self) -> int:
        ingested = 0
        dirty = False

        for target in self.targets:
            p = Path(target.path).resolve()
            if not p.is_file():
                continue
            key = str(p)
            try:
                st = p.stat()
                size = int(st.st_size)
                inode = int(getattr(st, "st_ino", 0))

                entry = self._state.get(key)
                if entry is None:
                    # First time observing this file.
                    offset = size if self.start_at_end else 0
                    self._state[key] = {"offset": offset, "inode": inode, "size": size}
                    dirty = True
                    if self.start_at_end:
                        continue
                else:
                    offset = int(entry.get("offset", 0))
                    prev_inode = int(entry.get("inode", 0))
                    # Detect log rotation (inode changed) or copytruncate (file shrank).
                    if (prev_inode and inode and prev_inode != inode) or size < offset:
                        offset = 0

                if size > offset:
                    with p.open("r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(offset)
                        for line in fh:
                            if self.pipeline.ingest_line(line, parser_hint=target.parser):
                                ingested += 1
                        new_offset = int(fh.tell())
                    self._state[key] = {"offset": new_offset, "inode": inode, "size": size}
                    dirty = True
            except OSError:
                continue

        if dirty:
            self._save_offsets()
        return ingested

    def run(self) -> None:
        while not self.stop_event.is_set():
            self.poll_once()
            self.stop_event.wait(self.poll_interval)


class RetentionWorker(threading.Thread):
    """Periodically prunes expired raw events and dead sessions from SQLite."""

    def __init__(
        self,
        pipeline: SiemPipeline,
        *,
        retention_days: int,
        interval_minutes: int = 60,
        stop_event: threading.Event | None = None,
    ) -> None:
        super().__init__(name="siem-retention-worker", daemon=True)
        self.pipeline = pipeline
        self.retention_days = retention_days
        self.interval_seconds = max(60.0, float(interval_minutes) * 60.0)
        self.stop_event = stop_event or threading.Event()
        self.last_run_stats: dict[str, Any] = {}

    def run_once(self) -> dict[str, int]:
        pruned_events = self.pipeline.store.prune_old_events(self.retention_days)
        pruned_sessions = self.pipeline.store.prune_expired_sessions()
        self.last_run_stats = {
            "pruned_events": pruned_events,
            "pruned_sessions": pruned_sessions,
        }
        if pruned_events or pruned_sessions:
            print(
                f"[SIEM][RETENTION] Pruned {pruned_events} expired event(s) and {pruned_sessions} session(s).",
                flush=True,
            )
        return self.last_run_stats

    def run(self) -> None:
        # Run a quick initial cleanup shortly after startup, then on schedule.
        if self.stop_event.wait(5.0):
            return
        while not self.stop_event.is_set():
            try:
                self.run_once()
            except Exception as exc:
                print(f"[SIEM][RETENTION-ERROR] {exc}", flush=True)
            self.stop_event.wait(self.interval_seconds)


class SyslogUdpListener(threading.Thread):
    """Optional unprivileged UDP syslog receiver (RFC 3164/5424 single-line messages)."""

    def __init__(
        self,
        pipeline: SiemPipeline,
        host: str = "127.0.0.1",
        port: int = 1514,
        stop_event: threading.Event | None = None,
    ) -> None:
        super().__init__(name="siem-syslog-udp", daemon=True)
        self.pipeline = pipeline
        self.host = host
        self.port = port
        self.stop_event = stop_event or threading.Event()

    def run(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        try:
            sock.bind((self.host, self.port))
            while not self.stop_event.is_set():
                try:
                    data, _addr = sock.recvfrom(8192)
                except socket.timeout:
                    continue
                except OSError:
                    break
                text = data.decode("utf-8", errors="replace").strip()
                if text.startswith("<") and ">" in text[:6]:
                    text = text.split(">", 1)[1].lstrip()
                self.pipeline.ingest_line(text, parser_hint="auto")
        finally:
            sock.close()


class HeartbeatMonitor(threading.Thread):
    """Alerts when a previously active log source goes silent past stale_source_minutes."""

    def __init__(
        self,
        pipeline: SiemPipeline,
        *,
        stale_minutes: int,
        stop_event: threading.Event | None = None,
    ) -> None:
        super().__init__(name="siem-heartbeat-monitor", daemon=True)
        self.pipeline = pipeline
        self.stale_seconds = max(60.0, float(stale_minutes) * 60.0)
        self.stop_event = stop_event or threading.Event()

    def check_once(self) -> int:
        now_epoch = datetime.now(timezone.utc).timestamp()
        fired = 0
        for row in self.pipeline.store.list_source_heartbeats():
            if row.get("stale_alerted"):
                continue
            last_epoch = parse_iso_timestamp(row.get("last_seen_at"))
            if (now_epoch - last_epoch) >= self.stale_seconds:
                mins = int((now_epoch - last_epoch) // 60)
                alert = AlertRecord(
                    rule_id="system_source_silent",
                    title=f"Log Source Silent: {row['host']} ({row['source_type']})",
                    description=f"No telemetry received from {row['host']} ({row['source_type']}) for {mins} minute(s). Possible crashed shipper or disabled logging.",
                    severity="high",
                    status="new",
                    group_key=row["source_key"],
                    entity=f"source={row['source_key']}",
                    mitre_tactic="Defense Evasion (TA0005)",
                    mitre_technique="T1562.002 - Disable Windows Event Logging / Telemetry",
                    first_seen=utc_now_iso(),
                    last_seen=utc_now_iso(),
                    hit_count=1,
                    host=row["host"],
                    source_type=row["source_type"],
                    sample_message=f"Last seen at {row['last_seen_at']} ({mins}m ago)",
                    tags=["heartbeat", "health"],
                )
                saved = self.pipeline.store.insert_alert(alert)
                self.pipeline.store.mark_heartbeat_stale_alerted(row["source_key"], True)
                self.pipeline.dispatcher.enqueue(saved)
                self.pipeline.broadcaster.publish("alert", {"kind": "new", "alert": saved.to_dict()})
                fired += 1
        return fired

    def run(self) -> None:
        while not self.stop_event.wait(60.0):
            try:
                self.check_once()
            except Exception as exc:
                print(f"[SIEM][HEARTBEAT-ERROR] {exc}", flush=True)


def start_collectors(config: SiemConfig, pipeline: SiemPipeline) -> tuple[threading.Event, list[threading.Thread]]:
    stop_event = threading.Event()
    threads: list[threading.Thread] = []
    if config.watch_files:
        tailer = FileTailer(
            pipeline,
            config.watch_files,
            poll_interval=config.poll_interval_seconds,
            offsets_path=config.resolve_path(config.offsets_path),
            start_at_end=config.start_at_end,
            stop_event=stop_event,
        )
        tailer.start()
        threads.append(tailer)
    if config.syslog_enabled:
        listener = SyslogUdpListener(pipeline, host=config.syslog_host, port=config.syslog_port, stop_event=stop_event)
        listener.start()
        threads.append(listener)
    retention = RetentionWorker(
        pipeline,
        retention_days=config.retention_days,
        interval_minutes=config.prune_interval_minutes,
        stop_event=stop_event,
    )
    retention.start()
    threads.append(retention)
    if config.stale_source_minutes > 0:
        hb = HeartbeatMonitor(pipeline, stale_minutes=config.stale_source_minutes, stop_event=stop_event)
        hb.start()
        threads.append(hb)
    return stop_event, threads
