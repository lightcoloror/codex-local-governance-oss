"""Offline quota circuit breaker and TTL priority override for configured providers."""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time

COOLDOWN = timedelta(hours=4)
PROBE_WINDOW = timedelta(minutes=15)
RECENT = timedelta(minutes=30)
OVERRIDE_KEY = "priority_override"
OVERRIDE_REQUIRED = (
    "order",
    "expires_at",
    "extend_while_exhausted",
    "clear_on_reset",
    "clear_when_all_exhausted",
    "reason",
)
OVERRIDE_OPTIONAL = ("cycle_resets_at",)
QUOTA = re.compile(
    r"quota[ _-]*(?:has been )?(?:reached|exceeded|exhausted)|"
    r"usage[ _-]*limit(?:[ _-]*exceeded)?|rateLimitExceeded|RESOURCE_EXHAUSTED|"
    r"(?:monthly|balance) (?:allowance |quota )?(?:reached|exhausted)|allowance exhausted|"
    r"resets? in\s+\d+\s*[hms]\b|resets? in\s+\d+[hms]\d",
    re.I,
)
RELATIVE = re.compile(r"\bresets? in\s+(?:(\d{1,5})\s*h\s*)?(?:(\d{1,5})\s*m\s*)?(?:(\d{1,5})\s*s\b)?", re.I)


def _claim_pattern(providers):
    names = "|".join(sorted(map(re.escape, providers), key=len, reverse=True))
    return re.compile(
        rf"(?:本轮|这轮|现在|我确认)?\s*(?:\x60(?P<quoted>{names})\x60|(?P<plain>{names}))"
        r"[ \t]*(?:的[ \t]*)?(?:订阅[ \t]*)?(?:额度|配额)[ \t]*(?:已|已经)?[ \t]*"
        r"(?P<status>耗尽|用完(?:了)?|重置(?:了)?|恢复(?:了)?)(?:[ \t]*(?:。|！|!|$))",
        re.I,
    )


def _family_reset_pattern(aliases):
    names = "|".join(sorted(map(re.escape, aliases), key=len, reverse=True))
    return re.compile(
        rf"(?:本轮|这轮|现在|我确认)?[ \t]*(?P<family>{names})[ \t]*"
        r"(?:的[ \t]*)?(?:订阅[ \t]*)?(?:(?:额度|配额)[ \t]*)?"
        r"(?:(?:已经|已)[ \t]*)?(?:重置|恢复)(?:了)?[ \t]*"
        r"(?:[。！!]|[，,][ \t]*现在(?=$|[ \t]|优先).*)?",
        re.I,
    )


def _provider_items(state):
    return ((key, value) for key, value in state.items() if key != OVERRIDE_KEY)


def timestamp(value):
    try:
        if type(value) in (int, float) or isinstance(value, str) and value.isascii() and value.isdigit():
            return datetime.fromtimestamp(float(value), timezone.utc)
        if isinstance(value, str) and value.endswith("Z"):
            value = value[:-1] + "+00:00"
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo is not None else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def limit_reset(message, observed, *, code=None, reset=None):
    if code != "usage_limit" and not QUOTA.search(f"{code or ''} {message or ''}"):
        return False, None
    parsed = timestamp(reset)
    if parsed is not None:
        return True, parsed
    match = RELATIVE.search(message or "")
    if match and any(match.groups()):
        hours, minutes, seconds = (int(value or 0) for value in match.groups())
        return True, observed + timedelta(hours=hours, minutes=minutes, seconds=seconds)
    return True, None


def declared(text, providers, *, family_aliases=None):
    """Only accept direct assertions on individual lines from a verified native user turn."""
    result = {}
    if not providers:
        return result
    pattern = _claim_pattern(providers)
    canonical = {name.lower(): name for name in providers}
    alias_map = {}
    if family_aliases:
        for alias, members in family_aliases.items():
            resolved = [canonical[m.lower()] for m in members if isinstance(m, str) and m.lower() in canonical]
            if isinstance(alias, str) and alias.strip() and resolved:
                alias_map[alias.lower()] = tuple(dict.fromkeys(resolved))
    family_pattern = _family_reset_pattern(alias_map) if alias_map else None
    fence = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(("```", "~~~")):
            if fence is None or line.startswith(fence):
                fence = None if fence else line[:3]
            continue
        if fence is None:
            if family_pattern is not None:
                fam_match = family_pattern.fullmatch(line)
                if fam_match:
                    for member in alias_map[fam_match["family"].lower()]:
                        result[member] = "ok"
                    continue
            match = pattern.fullmatch(line)
            if match:
                provider = canonical[(match["quoted"] or match["plain"]).lower()]
                result[provider] = "exhausted" if match["status"].startswith(("耗尽", "用完")) else "ok"
    return result


def entry(status, at, reset=None, *, source):
    return dict(
        status=status,
        observed_at=at.isoformat(),
        reset_at=reset.isoformat() if reset else None,
        source=source,
    )


def _valid_provider_name(name, allowed=None):
    if not isinstance(name, str) or not name.strip() or name == OVERRIDE_KEY:
        return False
    if allowed is not None and name not in allowed:
        return False
    return True


def validate_override(override, providers=None):
    if not isinstance(override, dict):
        raise ValueError("invalid priority_override")
    allowed_keys = set(OVERRIDE_REQUIRED) | set(OVERRIDE_OPTIONAL)
    if not set(OVERRIDE_REQUIRED) <= override.keys() <= allowed_keys:
        raise ValueError("invalid priority_override keys")
    allowed_providers = set(providers) if providers is not None else None
    order = override["order"]
    if not isinstance(order, list) or not order or any(not _valid_provider_name(p, allowed_providers) for p in order):
        raise ValueError("invalid priority_override order")
    if not isinstance(override["expires_at"], str) or not timestamp(override["expires_at"]):
        raise ValueError("invalid priority_override expires_at")
    for field in ("extend_while_exhausted", "clear_on_reset", "clear_when_all_exhausted"):
        values = override[field]
        if not isinstance(values, list) or any(not _valid_provider_name(p, allowed_providers) for p in values):
            raise ValueError(f"invalid priority_override {field}")
    if not isinstance(override["reason"], str) or not override["reason"].strip():
        raise ValueError("invalid priority_override reason")
    baselines = override.get("cycle_resets_at")
    if baselines is not None:
        if not isinstance(baselines, dict):
            raise ValueError("invalid priority_override cycle_resets_at")
        for provider, epoch in baselines.items():
            if (
                not _valid_provider_name(provider, allowed_providers)
                or isinstance(epoch, bool)
                or not isinstance(epoch, (int, float))
                or epoch <= 0
            ):
                raise ValueError("invalid priority_override cycle_resets_at")


def evaluate_override(state, now, *, reset_events=None, cycle_reset_providers=None):
    override = state.get(OVERRIDE_KEY)
    if override is None:
        return None
    reset_events = set(reset_events or ())
    cycle_reset_providers = set(cycle_reset_providers or ())
    all_exhausted = override.get("clear_when_all_exhausted") or []
    if all_exhausted and all(state.get(p, {}).get("status") == "exhausted" for p in all_exhausted):
        del state[OVERRIDE_KEY]
        return "all_exhausted"
    clear_on_reset = override.get("clear_on_reset") or []
    if any(p in reset_events for p in clear_on_reset):
        del state[OVERRIDE_KEY]
        return "clear_on_reset"
    if any(p in cycle_reset_providers for p in clear_on_reset):
        del state[OVERRIDE_KEY]
        return "rollout_cycle_reset"
    expires = timestamp(override["expires_at"])
    if expires and now >= expires:
        extend_on = override.get("extend_while_exhausted") or []
        if not any(state.get(p, {}).get("status") == "exhausted" for p in extend_on):
            del state[OVERRIDE_KEY]
            return "expired"
    return None


def override_active(state, now=None):
    override = state.get(OVERRIDE_KEY)
    if override is None:
        return False
    now = now or datetime.now(timezone.utc)
    all_exhausted = override.get("clear_when_all_exhausted") or []
    if all_exhausted and all(state.get(p, {}).get("status") == "exhausted" for p in all_exhausted):
        return False
    expires = timestamp(override["expires_at"])
    if expires and now >= expires:
        extend_on = override.get("extend_while_exhausted") or []
        return any(state.get(p, {}).get("status") == "exhausted" for p in extend_on)
    return True


def override_line(state, now=None, *, labels=None, display_tz=None):
    now = now or datetime.now(timezone.utc)
    if not override_active(state, now):
        return None
    override = state[OVERRIDE_KEY]
    expires = timestamp(override["expires_at"])
    label_map = labels or {}
    rendered = list(dict.fromkeys(label_map.get(p, p) for p in override["order"]))
    priority = " > ".join(rendered)
    constraint = (
        f"Temporary priority (`{priority}`) constrains online provider order only; "
        "always keep task-difficulty model routing intact."
    )
    target_tz = display_tz or (expires.tzinfo if expires else timezone.utc)
    exp_local = expires.astimezone(target_tz).strftime("%m-%d %H:%M") if expires else "?"
    clear_on = override.get("clear_on_reset") or []
    extend_on = override.get("extend_while_exhausted") or []
    if expires and now >= expires and any(
        state.get(p, {}).get("status") == "exhausted" for p in extend_on
    ):
        timing = f"extended until {'/'.join(extend_on)} reset; original {exp_local}"
    else:
        parts = [f"until {exp_local}"]
        if clear_on:
            parts.append(f"clears on {'/'.join(clear_on)} reset")
        if extend_on:
            parts.append("extends while exhausted")
        timing = "; ".join(parts)
    return f"[临时派单优先级] {priority} ({timing}) {constraint}"


def build_override(
    *,
    providers=None,
    order=None,
    ttl_hours=None,
    expires_at=None,
    extend_while_exhausted=None,
    clear_on_reset=None,
    clear_when_all_exhausted=None,
    reason=None,
    cycle_resets_at=None,
    existing=None,
    now=None,
):
    now = now or datetime.now(timezone.utc)
    base = existing if isinstance(existing, dict) else {}
    if ttl_hours is not None and expires_at is not None:
        raise ValueError("specify either ttl_hours or expires_at, not both")
    if ttl_hours is not None:
        if isinstance(ttl_hours, bool) or ttl_hours <= 0:
            raise ValueError("ttl_hours must be > 0")
        exp = (now + timedelta(hours=ttl_hours)).replace(microsecond=0).isoformat()
    elif expires_at is not None:
        if not isinstance(expires_at, str) or not timestamp(expires_at):
            raise ValueError("invalid expires_at")
        exp = expires_at
    else:
        raise ValueError("ttl_hours or expires_at is required")

    default_order = list(providers) if providers else []
    resolved_order = list(order) if order is not None else list(base.get("order", default_order))
    override = {
        "order": resolved_order,
        "expires_at": exp,
        "extend_while_exhausted": (
            list(extend_while_exhausted)
            if extend_while_exhausted is not None
            else list(base.get("extend_while_exhausted", ()))
        ),
        "clear_on_reset": (
            list(clear_on_reset)
            if clear_on_reset is not None
            else list(base.get("clear_on_reset", ()))
        ),
        "clear_when_all_exhausted": (
            list(clear_when_all_exhausted)
            if clear_when_all_exhausted is not None
            else list(base.get("clear_when_all_exhausted", ()))
        ),
        "reason": reason if reason is not None else base.get("reason", "temporary priority override"),
    }
    baselines = cycle_resets_at if cycle_resets_at is not None else base.get("cycle_resets_at")
    if baselines is not None:
        override["cycle_resets_at"] = dict(baselines)
    validate_override(override, providers=providers)
    return override


def advance(state, now):
    reset_events = set()
    for provider, value in _provider_items(state):
        reset = timestamp(value["reset_at"])
        if value["status"] == "exhausted":
            if reset and now >= reset:
                value["status"] = "ok"
                reset_events.add(provider)
            elif reset is None and now >= timestamp(value["observed_at"]) + COOLDOWN:
                value["status"] = "half_open"
        if value["status"] == "half_open":
            claimed = timestamp(value.get("probe_at"))
            if claimed and now >= claimed + PROBE_WINDOW:
                value.update(entry("exhausted", now, source="probe_unconfirmed"))
                del value["probe_at"]
    return reset_events


def apply_evidence(
    state,
    limits,
    successes,
    user,
    now,
    providers,
    *,
    cycle_reset_providers=None,
    family_aliases=None,
):
    reset_events = set()
    for provider, at, reset in sorted(limits, key=lambda item: item[1]):
        if provider in providers and at <= now and (
            provider not in state or at > timestamp(state[provider]["observed_at"])
        ):
            state[provider] = entry("exhausted", at, reset, source="t3")
    if user:
        text, at = user
        at = timestamp(at)
        if at and at <= now:
            for provider, status in declared(text, providers, family_aliases=family_aliases).items():
                if provider not in state or at > timestamp(state[provider]["observed_at"]):
                    state[provider] = entry(status, at, source="user_reset" if status == "ok" else "user")
                    if status == "ok":
                        reset_events.add(provider)
    for provider, started, finished in successes:
        value = state.get(provider, {})
        claimed = timestamp(value.get("probe_at"))
        if value.get("status") == "half_open" and claimed and claimed <= started <= finished <= now:
            state[provider] = entry("ok", finished, source="probe_completed")
            reset_events.add(provider)
    reset_events |= advance(state, now)
    evaluate_override(
        state,
        now,
        reset_events=reset_events,
        cycle_reset_providers=cycle_reset_providers,
    )
    return reset_events


@contextmanager
def locked(path):
    with path.with_name(path.name + ".lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            # Lock one byte, including an empty file. Process exit releases the lock.
            lock.seek(0)
            deadline = time.monotonic() + 0.5
            while True:
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def save(path, state):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        temp = Path(out.name)
        try:
            out.write((json.dumps(state, indent=2, ensure_ascii=True) + "\n").encode("utf-8"))
            out.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def load(path, providers=None):
    state = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(state, dict):
        raise ValueError("invalid quota state providers")
    for _, value in _provider_items(state):
        if (
            not isinstance(value, dict)
            or value.get("status") not in {"ok", "exhausted", "half_open"}
            or not timestamp(value.get("observed_at"))
            or "reset_at" not in value
            or any(
                value.get(key) is not None and timestamp(value[key]) is None
                for key in ("reset_at", "probe_at")
            )
        ):
            raise ValueError("invalid quota state entry")
    if OVERRIDE_KEY in state:
        validate_override(state[OVERRIDE_KEY], providers=providers)
    return state


def _recent_rollouts(root, max_files):
    # Walk YYYY/MM/DD directories newest-first when present; fall back to rglob for flat dirs.
    dated = [p for p in root.iterdir() if p.is_dir() and p.name.isdigit() and len(p.name) == 4] if root.is_dir() else []
    if dated:
        found = []
        for year in sorted(dated, reverse=True):
            for month in sorted((p for p in year.iterdir() if p.is_dir()), reverse=True):
                for day in sorted((p for p in month.iterdir() if p.is_dir()), reverse=True):
                    found.extend(day.glob("rollout-*.jsonl"))
                    if len(found) >= max_files * 3:
                        return sorted(found, key=lambda p: p.stat().st_mtime, reverse=True)[:max_files]
        return sorted(found, key=lambda p: p.stat().st_mtime, reverse=True)[:max_files]
    return sorted(root.rglob("rollout-*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)[:max_files]


def latest_rollout_reset_at(sessions_dir, *, limit_id="primary", max_files=8, tail_bytes=262144):
    """Return latest primary.resets_at epoch from recent rollout JSONL files in sessions_dir."""
    if sessions_dir is None:
        return None
    root = Path(sessions_dir)
    try:
        if not root.is_dir():
            return None
        files = _recent_rollouts(root, max_files)
    except OSError:
        return None
    best = None
    for path in files:
        try:
            size = path.stat().st_size
            with path.open("rb") as fh:
                if size > tail_bytes:
                    fh.seek(size - tail_bytes)
                    fh.readline()
                lines = fh.read().splitlines()
            for raw in reversed(lines):
                if b"rate_limits" not in raw:
                    continue
                data = json.loads(raw)
                rl = data.get("payload", {}).get("rate_limits")
                if not isinstance(rl, dict) or rl.get("limit_id") != limit_id:
                    continue
                primary = rl.get("primary")
                if not isinstance(primary, dict):
                    continue
                resets_at = primary.get("resets_at")
                if not isinstance(resets_at, bool) and isinstance(resets_at, (int, float)) and resets_at > 0:
                    ts = timestamp(data.get("timestamp"))
                    stamp = ts.timestamp() if ts else path.stat().st_mtime
                    if best is None or stamp > best[0]:
                        best = (stamp, float(resets_at))
                    break
        except (OSError, ValueError, TypeError):
            continue
    return best[1] if best else None


def evidence(path, now, monitored):
    """Read native typed errors and completed turns from checkpointed projection SQLite data."""
    limits, successes = [], []
    if path is None or not monitored:
        return limits, successes
    cutoff = (now - timedelta(days=30)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    recent = (now - RECENT).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    providers = ",".join("?" for _ in monitored)
    try:
        with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            # Bound each hook scan even on a cold or replaced multi-GB database.
            deadline = time.monotonic() + 0.8
            db.set_progress_handler(lambda: time.monotonic() >= deadline, 2000)
            rows = db.execute(f"""
                SELECT r.provider_instance_id, e.updated_at,
                       json_extract(e.payload_json,'$.failure.class'),
                       json_extract(e.payload_json,'$.failure.code'),
                       json_extract(e.payload_json,'$.failure.resetAt'),
                       substr(json_extract(e.payload_json,'$.failure.message'),1,1024)
                  FROM orchestration_v2_projection_turn_items e
                  JOIN orchestration_v2_projection_runs r ON r.run_id=e.run_id
                 WHERE e.type='error' AND e.status='failed'
                   AND CASE WHEN json_valid(e.payload_json) THEN
                       json_extract(e.payload_json,'$.failure.class')='usage_limit' ELSE 0 END
                   AND r.provider_instance_id IN ({providers}) AND e.updated_at >= ?
                 ORDER BY e.updated_at DESC LIMIT 96
            """, (*monitored, cutoff))
            for provider, at, kind, code, reset, message in rows:
                at = timestamp(at)
                if at:
                    hit, reset = limit_reset(message, at, code=kind or code, reset=reset)
                    if hit:
                        limits.append((provider, at, reset))
            for provider, started, finished in db.execute(f"""
                SELECT provider_instance_id, requested_at, completed_at
                  FROM orchestration_v2_projection_runs
                 WHERE provider_instance_id IN ({providers}) AND status='completed' AND completed_at >= ?
                 ORDER BY completed_at DESC LIMIT 96
            """, (*monitored, recent)):
                started, finished = timestamp(started), timestamp(finished)
                if started and finished:
                    successes.append((provider, started, finished))
    except (sqlite3.Error, OSError, ValueError):
        pass
    return limits, successes


def _validate_providers(providers):
    providers = tuple(providers)
    if not providers or any(not _valid_provider_name(name) for name in providers):
        raise ValueError("provider IDs must be nonempty strings")
    if len({name.lower() for name in providers}) != len(providers):
        raise ValueError("provider IDs must be unique, ignoring case")
    return providers


def update(
    *,
    path,
    providers,
    database=None,
    user=None,
    target=None,
    now=None,
    rollout_sessions=None,
    rollout_provider=None,
    rollout_limit_id="primary",
    family_aliases=None,
):
    """Update local quota state, evaluate TTL override, and reserve at most one half-open probe."""
    now = now or datetime.now(timezone.utc)
    path = Path(path)
    providers = _validate_providers(providers)
    path.parent.mkdir(parents=True, exist_ok=True)
    limits, successes = evidence(database, now, providers)
    with locked(path):
        try:
            state = load(path)
        except FileNotFoundError:
            state = {}
        before = json.dumps(state)
        cycle_reset_providers = set()
        override = state.get(OVERRIDE_KEY)
        if (
            override
            and rollout_sessions is not None
            and rollout_provider
            and rollout_provider in override.get("clear_on_reset", ())
        ):
            observed_reset = latest_rollout_reset_at(rollout_sessions, limit_id=rollout_limit_id)
            if observed_reset is not None:
                baselines = override.get("cycle_resets_at")
                if not isinstance(baselines, dict):
                    baselines = {}
                    override["cycle_resets_at"] = baselines
                baseline_reset = baselines.get(rollout_provider)
                if baseline_reset is None:
                    baselines[rollout_provider] = observed_reset
                elif observed_reset > float(baseline_reset):
                    cycle_reset_providers.add(rollout_provider)
        apply_evidence(
            state,
            limits,
            successes,
            user,
            now,
            providers,
            cycle_reset_providers=cycle_reset_providers,
            family_aliases=family_aliases,
        )
        for provider in providers:
            state.setdefault(provider, entry("ok", now, source="initial"))
        blocked = None
        if target in providers:
            value = state[target]
            if value["status"] == "exhausted" or value.get("probe_at"):
                blocked = "quota_exhausted" if value["status"] == "exhausted" else "quota_probe_pending"
            elif value["status"] == "half_open":
                value["probe_at"] = now.isoformat()
        if before != json.dumps(state):
            save(path, state)
        visible = {provider: state[provider] for provider in providers}
        if OVERRIDE_KEY in state:
            visible[OVERRIDE_KEY] = state[OVERRIDE_KEY]
    recent = {provider for provider, _, completed in successes if now - RECENT <= completed <= now}
    return visible, blocked, recent


def set_override(
    *,
    path,
    providers,
    order=None,
    ttl_hours=None,
    expires_at=None,
    extend_while_exhausted=None,
    clear_on_reset=None,
    clear_when_all_exhausted=None,
    reason=None,
    cycle_resets_at=None,
    rollout_sessions=None,
    rollout_provider=None,
    rollout_limit_id="primary",
    clear=False,
    now=None,
):
    """Atomically set or clear priority_override in the quota state file."""
    now = now or datetime.now(timezone.utc)
    path = Path(path)
    providers = _validate_providers(providers)
    path.parent.mkdir(parents=True, exist_ok=True)
    with locked(path):
        try:
            state = load(path)
        except FileNotFoundError:
            state = {provider: entry("ok", now, source="initial") for provider in providers}
        for provider in providers:
            state.setdefault(provider, entry("ok", now, source="initial"))
        if clear:
            state.pop(OVERRIDE_KEY, None)
        else:
            existing = state.get(OVERRIDE_KEY)
            baselines = dict(cycle_resets_at) if cycle_resets_at is not None else dict(
                (existing or {}).get("cycle_resets_at") or {}
            )
            if rollout_sessions is not None and rollout_provider and rollout_provider not in baselines:
                observed = latest_rollout_reset_at(rollout_sessions, limit_id=rollout_limit_id)
                if observed is not None:
                    baselines[rollout_provider] = observed
            state[OVERRIDE_KEY] = build_override(
                providers=providers,
                order=order,
                ttl_hours=ttl_hours,
                expires_at=expires_at,
                extend_while_exhausted=extend_while_exhausted,
                clear_on_reset=clear_on_reset,
                clear_when_all_exhausted=clear_when_all_exhausted,
                reason=reason,
                cycle_resets_at=baselines or None,
                existing=existing,
                now=now,
            )
        save(path, state)
        return state


def fallback(state, recent, pool, target):
    """Return the first enabled, recently successful alternate in caller order."""
    for candidate in pool:
        provider = candidate["providerInstanceId"]
        if (
            provider != target
            and provider in recent
            and candidate.get("enabled", True)
            and state.get(provider, {}).get("status") == "ok"
        ):
            return {key: candidate[key] for key in ("providerInstanceId", "model", "options") if key in candidate}
    return None


def board(state, now=None, *, labels=None, display_tz=None):
    def summarize(provider, value):
        deadline = value["reset_at"] if value["status"] == "exhausted" else None
        if value["status"] == "exhausted" and deadline is None:
            deadline = (timestamp(value["observed_at"]) + COOLDOWN).isoformat()
        note = f"({deadline})" if deadline else "(试探待回执)" if value.get("probe_at") else ""
        return f"{provider}={value['status']}{note}"

    line = "[实时额度] " + " · ".join(summarize(provider, value) for provider, value in _provider_items(state))
    override = override_line(state, now, labels=labels, display_tz=display_tz)
    return line + "\n" + override if override else line


def _csv(value):
    return [item.strip() for item in value.split(",") if item.strip()]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("init", "status", "set-override"))
    parser.add_argument("--state", required=True, type=Path, help="explicit writable quota state JSON path")
    parser.add_argument("--providers", required=True, type=_csv, help="comma-separated monitored provider IDs")
    parser.add_argument("--database", type=Path, help="optional checkpointed projection SQLite path")
    parser.add_argument("--rollout-sessions", type=Path, help="optional rollout JSONL directory for cycle-reset checks")
    parser.add_argument("--rollout-provider", help="provider ID associated with rollout-sessions cycle resets")
    parser.add_argument("--rollout-limit-id", default="primary", help="rate_limits.limit_id key in rollout JSONL")
    parser.add_argument("--ttl-hours", type=float, help="override TTL in hours from now (e.g. 25)")
    parser.add_argument("--expires-at", help="explicit timezone-aware ISO-8601 expiry")
    parser.add_argument("--order", type=_csv, help="comma-separated temporary provider priority order")
    parser.add_argument("--extend-while-exhausted", type=_csv, help="comma-separated providers that extend expiry")
    parser.add_argument("--clear-on-reset", type=_csv, help="comma-separated providers that clear override on reset")
    parser.add_argument(
        "--clear-when-all-exhausted",
        type=_csv,
        help="comma-separated providers that clear override when all exhausted",
    )
    parser.add_argument("--reason", help="override reason text")
    parser.add_argument("--clear", action="store_true", help="remove active priority_override")
    args = parser.parse_args(argv)

    providers = _validate_providers(args.providers)
    if args.command == "init":
        args.state.parent.mkdir(parents=True, exist_ok=True)
        with locked(args.state):
            if not args.state.exists():
                now = datetime.now(timezone.utc)
                save(args.state, {provider: entry("ok", now, source="initial") for provider in providers})
    elif args.command == "set-override":
        set_override(
            path=args.state,
            providers=providers,
            order=args.order,
            ttl_hours=args.ttl_hours,
            expires_at=args.expires_at,
            extend_while_exhausted=args.extend_while_exhausted,
            clear_on_reset=args.clear_on_reset,
            clear_when_all_exhausted=args.clear_when_all_exhausted,
            reason=args.reason,
            rollout_sessions=args.rollout_sessions,
            rollout_provider=args.rollout_provider,
            rollout_limit_id=args.rollout_limit_id,
            clear=args.clear,
        )
    state, _, _ = update(
        path=args.state,
        providers=providers,
        database=args.database,
        rollout_sessions=args.rollout_sessions,
        rollout_provider=args.rollout_provider,
        rollout_limit_id=args.rollout_limit_id,
    )
    print(board(state))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
