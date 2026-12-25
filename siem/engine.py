"""Sigma-inspired YAML detection engine with threshold, distinct-count, and sequence correlation."""

from __future__ import annotations

import ipaddress
import math
import re
import threading
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .config import SEVERITY_ORDER
from .models import AlertRecord, NormalizedEvent, parse_iso_timestamp, utc_now_iso
from .storage import SiemStore

VALID_RULE_TYPES = {"match", "threshold", "sequence"}
_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,59}$")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits/character (useful for DGA/DNS tunneling detection)."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _leftmost_label(value: str) -> str:
    stripped = value.strip().rstrip(".")
    return stripped.split(".", 1)[0] if "." in stripped else stripped


@dataclass
class CompiledPredicate:
    field: str
    op: str
    value: Any
    case_sensitive: bool = False
    compiled_re: re.Pattern[str] | None = None

    def matches(self, event: NormalizedEvent) -> bool:
        actual = event.get_field(self.field)
        op = self.op

        if op == "exists":
            return (actual is not None and actual != "") == bool(self.value)

        if actual is None:
            return op in {"not_equals", "not_in", "not_contains"}

        if op == "regex":
            assert self.compiled_re is not None
            return bool(self.compiled_re.search(str(actual)))

        if op in {"gte", "lte"}:
            try:
                num_actual = float(actual)
                num_target = float(self.value)
            except (TypeError, ValueError):
                return False
            return num_actual >= num_target if op == "gte" else num_actual <= num_target

        if op == "min_entropy":
            target_str = str(actual)
            if self.field == "dns_query":
                target_str = _leftmost_label(target_str)
            return shannon_entropy(target_str) >= float(self.value)

        if op == "min_length":
            target_str = str(actual)
            if self.field == "dns_query":
                target_str = _leftmost_label(target_str)
            return len(target_str) >= int(self.value)

        actual_str = str(actual) if self.case_sensitive else str(actual).lower()
        if op == "equals":
            target = str(self.value) if self.case_sensitive else str(self.value).lower()
            return actual_str == target
        if op == "not_equals":
            target = str(self.value) if self.case_sensitive else str(self.value).lower()
            return actual_str != target
        if op == "contains":
            target = str(self.value) if self.case_sensitive else str(self.value).lower()
            return target in actual_str
        if op == "not_contains":
            target = str(self.value) if self.case_sensitive else str(self.value).lower()
            return target not in actual_str
        if op == "in":
            targets = [str(v) if self.case_sensitive else str(v).lower() for v in (self.value or [])]
            return actual_str in targets
        if op == "not_in":
            targets = [str(v) if self.case_sensitive else str(v).lower() for v in (self.value or [])]
            return actual_str not in targets
        return False


def _compile_predicates(raw_list: list[dict[str, Any]] | None) -> list[CompiledPredicate]:
    compiled: list[CompiledPredicate] = []
    if not raw_list:
        return compiled
    for spec in raw_list:
        if not isinstance(spec, dict) or "field" not in spec or "op" not in spec:
            raise ValueError(f"Each condition requires 'field' and 'op': {spec!r}")
        op = str(spec["op"]).lower()
        value = spec.get("value")
        cs = bool(spec.get("case_sensitive", False))
        regex_obj = None
        if op == "regex":
            flags = 0 if cs else re.IGNORECASE
            regex_obj = re.compile(str(value), flags)
        compiled.append(
            CompiledPredicate(
                field=str(spec["field"]),
                op=op,
                value=value,
                case_sensitive=cs,
                compiled_re=regex_obj,
            )
        )
    return compiled


@dataclass
class DetectionRule:
    id: str
    title: str
    description: str
    severity: str
    rule_type: str  # match | threshold | sequence
    enabled: bool
    mitre_tactic: str
    mitre_technique: str
    tags: list[str]
    cooldown_seconds: int
    group_by: str = "src_ip"
    window_seconds: int = 300
    threshold: int = 1
    distinct_field: str | None = None
    conditions: list[CompiledPredicate] = field(default_factory=list)
    any_conditions: list[CompiledPredicate] = field(default_factory=list)
    step_a_conditions: list[CompiledPredicate] = field(default_factory=list)
    step_a_min_count: int = 1
    step_b_conditions: list[CompiledPredicate] = field(default_factory=list)
    file_path: str = ""
    raw_yaml: str = ""

    def matches_primary(self, event: NormalizedEvent) -> bool:
        if self.conditions and not all(p.matches(event) for p in self.conditions):
            return False
        if self.any_conditions and not any(p.matches(event) for p in self.any_conditions):
            return False
        return bool(self.conditions or self.any_conditions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "type": self.rule_type,
            "enabled": self.enabled,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "tags": self.tags,
            "cooldown_seconds": self.cooldown_seconds,
            "group_by": self.group_by,
            "window_seconds": self.window_seconds,
            "threshold": self.threshold,
            "distinct_field": self.distinct_field,
            "step_a_min_count": self.step_a_min_count if self.rule_type == "sequence" else None,
            "file_path": self.file_path,
        }


def parse_rule_yaml(
    raw_text: str,
    file_label: str = "custom.yaml",
    default_cooldown: int = 120,
    max_window: int = 3600,
) -> DetectionRule:
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        raise ValueError("Rule YAML must be a mapping")

    rule_id = str(data.get("id") or "").strip()
    title = str(data.get("title") or "").strip()
    if not rule_id or not title:
        raise ValueError("Rule must define non-empty 'id' and 'title'")
    if not _RULE_ID_RE.match(rule_id):
        raise ValueError("Rule 'id' must be 3-60 lowercase letters, digits, '_' or '-'")

    rule_type = str(data.get("type") or "match").lower()
    if rule_type not in VALID_RULE_TYPES:
        raise ValueError(f"Unsupported rule type '{rule_type}'")

    severity = str(data.get("severity") or "medium").lower()
    if severity not in SEVERITY_ORDER or severity == "info":
        raise ValueError(f"Rule severity must be low, medium, high, or critical (got '{severity}')")

    mitre = data.get("mitre") or {}
    window = max(1, min(int(data.get("window_seconds", 300)), max_window))
    cooldown = max(0, int(data.get("cooldown_seconds", default_cooldown)))

    conditions = _compile_predicates(data.get("conditions"))
    any_conditions = _compile_predicates(data.get("any_conditions"))
    step_a = _compile_predicates(data.get("step_a", {}).get("conditions") if isinstance(data.get("step_a"), dict) else None)
    step_a_min = int(data.get("step_a", {}).get("min_count", 1)) if isinstance(data.get("step_a"), dict) else 1
    step_b = _compile_predicates(data.get("step_b", {}).get("conditions") if isinstance(data.get("step_b"), dict) else None)

    if rule_type in {"match", "threshold"} and not (conditions or any_conditions):
        raise ValueError("match/threshold rule requires 'conditions' or 'any_conditions'")
    if rule_type == "sequence" and not (step_a and step_b):
        raise ValueError("sequence rule requires both 'step_a.conditions' and 'step_b.conditions'")

    return DetectionRule(
        id=rule_id,
        title=title,
        description=str(data.get("description") or "").strip(),
        severity=severity,
        rule_type=rule_type,
        enabled=bool(data.get("enabled", True)),
        mitre_tactic=str(mitre.get("tactic") or "Unknown"),
        mitre_technique=str(mitre.get("technique") or "N/A"),
        tags=[str(t) for t in (data.get("tags") or [])],
        cooldown_seconds=cooldown,
        group_by=str(data.get("group_by") or "src_ip"),
        window_seconds=window,
        threshold=max(1, int(data.get("threshold", 1))),
        distinct_field=str(data["distinct_field"]) if data.get("distinct_field") else None,
        conditions=conditions,
        any_conditions=any_conditions,
        step_a_conditions=step_a,
        step_a_min_count=max(1, step_a_min),
        step_b_conditions=step_b,
        file_path=file_label,
        raw_yaml=raw_text,
    )


def parse_rule_file(path: Path, default_cooldown: int = 120, max_window: int = 3600) -> DetectionRule:
    return parse_rule_yaml(
        path.read_text(encoding="utf-8"),
        file_label=path.name,
        default_cooldown=default_cooldown,
        max_window=max_window,
    )


@dataclass
class AlertEmission:
    alert: AlertRecord
    is_new: bool


class DetectionEngine:
    """Evaluates incoming NormalizedEvent records against loaded YAML detection rules."""

    def __init__(
        self,
        rules_dir: Path,
        store: SiemStore,
        *,
        default_cooldown_seconds: int = 120,
        max_window_seconds: int = 3600,
    ) -> None:
        self.rules_dir = Path(rules_dir)
        self.store = store
        self.default_cooldown_seconds = default_cooldown_seconds
        self.max_window_seconds = max_window_seconds
        self._lock = threading.RLock()
        self.rules: list[DetectionRule] = []
        self.load_errors: list[dict[str, str]] = []
        self.last_reloaded_at: str = ""
        # Sliding-window state: rule_id -> group_key -> deque[(epoch_ts, event_id, distinct_val)]
        self._windows: dict[str, dict[str, deque[tuple[float, int | None, str | None]]]] = defaultdict(
            lambda: defaultdict(deque)
        )
        # Sequence state for Step A: rule_id -> group_key -> deque[(epoch_ts, event_id)]
        self._seq_a: dict[str, dict[str, deque[tuple[float, int | None]]]] = defaultdict(
            lambda: defaultdict(deque)
        )
        # Cooldown tracking: (rule_id, group_key) -> (last_epoch_ts, alert_id)
        self._cooldowns: dict[tuple[str, str], tuple[float, int]] = {}
        # Compiled IP/CIDR allowlist: list[(ip_network, rule_id)]
        self._allowlist: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
        self.suppressed_count = 0
        self.reload_allowlist()
        self.reload_rules()

    def reload_allowlist(self) -> int:
        compiled: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
        for entry in self.store.list_allowlist():
            try:
                net = ipaddress.ip_network(str(entry["cidr"]).strip(), strict=False)
                compiled.append((net, str(entry.get("rule_id") or "*")))
            except ValueError:
                continue
        with self._lock:
            self._allowlist = compiled
        return len(compiled)

    def _is_suppressed(self, rule_id: str, src_ip: str | None) -> bool:
        if not src_ip or not self._allowlist:
            return False
        try:
            addr = ipaddress.ip_address(src_ip.strip())
        except ValueError:
            return False
        for net, scoped_rule in self._allowlist:
            if scoped_rule in {"*", rule_id} and addr in net:
                return True
        return False

    def reload_rules(self) -> tuple[int, list[dict[str, str]]]:
        loaded: list[DetectionRule] = []
        errors: list[dict[str, str]] = []
        seen_ids: set[str] = set()
        overrides = self.store.get_rule_overrides()
        if self.rules_dir.is_dir():
            for path in sorted([*self.rules_dir.glob("*.yaml"), *self.rules_dir.glob("*.yml")]):
                try:
                    rule = parse_rule_file(path, self.default_cooldown_seconds, self.max_window_seconds)
                    if rule.id in seen_ids:
                        raise ValueError(f"Duplicate rule id '{rule.id}'")
                    if rule.id in overrides:
                        rule.enabled = overrides[rule.id]
                    seen_ids.add(rule.id)
                    loaded.append(rule)
                except Exception as exc:
                    errors.append({"file": path.name, "error": str(exc)})
        else:
            errors.append({"file": str(self.rules_dir), "error": "Rules directory not found"})

        with self._lock:
            self.rules = loaded
            self.load_errors = errors
            self.last_reloaded_at = utc_now_iso()
        return len(loaded), errors

    def set_rule_enabled(self, rule_id: str, enabled: bool, updated_by: str) -> dict[str, Any]:
        with self._lock:
            target = next((r for r in self.rules if r.id == rule_id), None)
            if not target:
                raise LookupError(f"Rule '{rule_id}' not found")
            target.enabled = bool(enabled)
        self.store.set_rule_override(rule_id, bool(enabled), updated_by)
        out = target.to_dict()
        out["custom"] = target.file_path.startswith("custom_")
        return out

    def save_custom_rule(self, raw_yaml: str) -> dict[str, Any]:
        parsed = parse_rule_yaml(
            raw_yaml,
            file_label="pending.yaml",
            default_cooldown=self.default_cooldown_seconds,
            max_window=self.max_window_seconds,
        )
        # Disallow overwriting a shipped built-in rule via custom endpoint.
        with self._lock:
            existing = next((r for r in self.rules if r.id == parsed.id), None)
            if existing and not existing.file_path.startswith("custom_"):
                raise ValueError(f"Rule id '{parsed.id}' belongs to a built-in rule; choose a different id")
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        dest = (self.rules_dir / f"custom_{parsed.id}.yaml").resolve()
        if not dest.is_relative_to(self.rules_dir.resolve()):
            raise ValueError("Invalid rule filename")
        dest.write_text(raw_yaml.strip() + "\n", encoding="utf-8")
        self.reload_rules()
        saved = self.get_rule(parsed.id)
        assert saved is not None
        saved["custom"] = True
        return saved

    def delete_custom_rule(self, rule_id: str) -> None:
        if not _RULE_ID_RE.match(rule_id):
            raise ValueError("Invalid rule id")
        with self._lock:
            existing = next((r for r in self.rules if r.id == rule_id), None)
            if not existing:
                raise LookupError(f"Rule '{rule_id}' not found")
            if not existing.file_path.startswith("custom_"):
                raise ValueError("Built-in rules cannot be deleted; disable them instead")
            target_path = (self.rules_dir / existing.file_path).resolve()
        if not target_path.is_relative_to(self.rules_dir.resolve()):
            raise ValueError("Invalid rule path")
        if target_path.is_file():
            target_path.unlink()
        self.store.delete_rule_override(rule_id)
        self.reload_rules()

    def backtest_rule(self, raw_yaml: str, *, limit: int = 2000) -> dict[str, Any]:
        """Dry-run a candidate YAML rule against stored historical events without emitting alerts."""
        rule = parse_rule_yaml(
            raw_yaml,
            file_label="backtest.yaml",
            default_cooldown=self.default_cooldown_seconds,
            max_window=self.max_window_seconds,
        )
        rows, _total = self.store.query_events(limit=min(max(1, limit), 5000))
        # Replay oldest -> newest so threshold/sequence windows match real-time ordering.
        rows.reverse()

        windows: dict[str, deque[tuple[float, int | None, str | None]]] = defaultdict(deque)
        seq_a: dict[str, deque[tuple[float, int | None]]] = defaultdict(deque)
        cooldowns: dict[str, float] = {}
        matches: list[dict[str, Any]] = []
        suppressed = 0

        for row in rows:
            ev = NormalizedEvent(
                id=row.get("id"),
                timestamp=row["timestamp"],
                source_type=row["source_type"],
                event_action=row["event_action"],
                outcome=row["outcome"],
                severity=row["severity"],
                host=row["host"],
                src_ip=row.get("src_ip"),
                src_port=row.get("src_port"),
                dst_ip=row.get("dst_ip"),
                dst_port=row.get("dst_port"),
                user=row.get("user"),
                http_method=row.get("http_method"),
                http_path=row.get("http_path"),
                http_status=row.get("http_status"),
                user_agent=row.get("user_agent"),
                dns_query=row.get("dns_query"),
                signature=row.get("signature"),
                message=row.get("message") or "",
                raw=row.get("raw") or "",
                metadata=row.get("metadata") or {},
            )
            ev_ts = parse_iso_timestamp(ev.timestamp)
            group_val = ev.get_field(rule.group_by)
            group_key = str(group_val) if group_val not in (None, "") else (ev.host or "unknown")

            fired = False
            if rule.rule_type == "match":
                fired = rule.matches_primary(ev)
            elif rule.rule_type == "threshold":
                if rule.matches_primary(ev):
                    dq = windows[group_key]
                    dv = str(ev.get_field(rule.distinct_field)) if rule.distinct_field and ev.get_field(rule.distinct_field) is not None else None
                    dq.append((ev_ts, ev.id, dv))
                    cutoff = ev_ts - rule.window_seconds
                    while dq and dq[0][0] < cutoff:
                        dq.popleft()
                    cnt = len({x[2] for x in dq if x[2] is not None}) if rule.distinct_field else len(dq)
                    fired = cnt >= rule.threshold
            elif rule.rule_type == "sequence":
                dq_a = seq_a[group_key]
                cutoff = ev_ts - rule.window_seconds
                while dq_a and dq_a[0][0] < cutoff:
                    dq_a.popleft()
                if all(p.matches(ev) for p in rule.step_a_conditions):
                    dq_a.append((ev_ts, ev.id))
                elif all(p.matches(ev) for p in rule.step_b_conditions) and len(dq_a) >= rule.step_a_min_count:
                    dq_a.clear()
                    fired = True

            if not fired:
                continue
            if self._is_suppressed(rule.id, ev.src_ip):
                suppressed += 1
                continue
            prev_ts = cooldowns.get(group_key)
            if prev_ts is not None and rule.cooldown_seconds > 0 and (ev_ts - prev_ts) < rule.cooldown_seconds:
                continue
            cooldowns[group_key] = ev_ts
            matches.append(
                {
                    "event_id": ev.id,
                    "timestamp": ev.timestamp,
                    "entity": f"{rule.group_by}={group_key}",
                    "src_ip": ev.src_ip,
                    "message": ev.message,
                }
            )

        return {
            "rule_id": rule.id,
            "title": rule.title,
            "type": rule.rule_type,
            "scanned_events": len(rows),
            "alerts_would_fire": len(matches),
            "suppressed_by_allowlist": suppressed,
            "sample_matches": matches[:15],
        }

    def reset_state(self) -> None:
        with self._lock:
            self._windows.clear()
            self._seq_a.clear()
            self._cooldowns.clear()

    def list_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            out = []
            for r in self.rules:
                d = r.to_dict()
                d["custom"] = r.file_path.startswith("custom_")
                out.append(d)
            return out

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        with self._lock:
            for r in self.rules:
                if r.id == rule_id:
                    out = r.to_dict()
                    out["custom"] = r.file_path.startswith("custom_")
                    out["raw_yaml"] = r.raw_yaml
                    return out
        return None

    def evaluate(self, event: NormalizedEvent) -> list[AlertEmission]:
        emissions: list[AlertEmission] = []
        ev_ts = parse_iso_timestamp(event.timestamp)

        with self._lock:
            for rule in self.rules:
                if not rule.enabled:
                    continue
                group_val = event.get_field(rule.group_by)
                group_key = str(group_val) if group_val not in (None, "") else (event.host or "unknown")

                if rule.rule_type == "match":
                    if rule.matches_primary(event):
                        ev_ids = [event.id] if event.id is not None else []
                        em = self._emit(rule, event, ev_ts, group_key, ev_ids)
                        if em is not None:
                            emissions.append(em)

                elif rule.rule_type == "threshold":
                    if not rule.matches_primary(event):
                        continue
                    dq = self._windows[rule.id][group_key]
                    distinct_val = (
                        str(event.get_field(rule.distinct_field))
                        if rule.distinct_field and event.get_field(rule.distinct_field) is not None
                        else None
                    )
                    dq.append((ev_ts, event.id, distinct_val))
                    cutoff = ev_ts - rule.window_seconds
                    while dq and dq[0][0] < cutoff:
                        dq.popleft()

                    count = (
                        len({item[2] for item in dq if item[2] is not None})
                        if rule.distinct_field
                        else len(dq)
                    )
                    if count >= rule.threshold:
                        ev_ids = [item[1] for item in dq if item[1] is not None][-25:]
                        em = self._emit(rule, event, ev_ts, group_key, ev_ids)
                        if em is not None:
                            emissions.append(em)

                elif rule.rule_type == "sequence":
                    dq_a = self._seq_a[rule.id][group_key]
                    cutoff = ev_ts - rule.window_seconds
                    while dq_a and dq_a[0][0] < cutoff:
                        dq_a.popleft()

                    if all(p.matches(event) for p in rule.step_a_conditions):
                        dq_a.append((ev_ts, event.id))
                    elif all(p.matches(event) for p in rule.step_b_conditions):
                        if len(dq_a) >= rule.step_a_min_count:
                            ev_ids = [item[1] for item in dq_a if item[1] is not None][-24:]
                            if event.id is not None:
                                ev_ids.append(event.id)
                            dq_a.clear()
                            em = self._emit(rule, event, ev_ts, group_key, ev_ids)
                            if em is not None:
                                emissions.append(em)

        return emissions

    def _emit(
        self,
        rule: DetectionRule,
        event: NormalizedEvent,
        ev_ts: float,
        group_key: str,
        evidence_ids: list[int],
    ) -> AlertEmission | None:
        if self._is_suppressed(rule.id, event.src_ip):
            self.suppressed_count += 1
            return None
        cd_key = (rule.id, group_key)
        prev = self._cooldowns.get(cd_key)
        if prev is not None and rule.cooldown_seconds > 0:
            last_ts, alert_id = prev
            if (ev_ts - last_ts) < rule.cooldown_seconds:
                updated = self.store.update_alert_hit(alert_id, event.timestamp, evidence_ids, event.message)
                if updated is not None:
                    self._cooldowns[cd_key] = (ev_ts, alert_id)
                    return AlertEmission(alert=updated, is_new=False)

        alert = AlertRecord(
            rule_id=rule.id,
            title=rule.title,
            description=rule.description,
            severity=rule.severity,
            status="new",
            group_key=group_key,
            entity=f"{rule.group_by}={group_key}",
            mitre_tactic=rule.mitre_tactic,
            mitre_technique=rule.mitre_technique,
            first_seen=event.timestamp,
            last_seen=event.timestamp,
            hit_count=1,
            src_ip=event.src_ip,
            user=event.user,
            host=event.host,
            source_type=event.source_type,
            evidence_event_ids=evidence_ids,
            sample_message=event.message,
            tags=list(rule.tags),
        )
        saved = self.store.insert_alert(alert)
        if saved.id is not None:
            self._cooldowns[cd_key] = (ev_ts, saved.id)
        return AlertEmission(alert=saved, is_new=True)
