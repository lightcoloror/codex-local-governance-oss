"""Offline quota circuit breaker for explicitly configured provider instances."""
from __future__ import annotations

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
QUOTA = re.compile(
    r"quota[ _-]*(?:has been )?(?:reached|exceeded|exhausted)|"
    r"usage[ _-]*limit(?:[ _-]*exceeded)?|rateLimitExceeded|RESOURCE_EXHAUSTED|"
    r"(?:monthly|balance) (?:allowance |quota )?(?:reached|exhausted)|allowance exhausted|"
    r"resets? in\s+\d+\s*[hms]\b|resets? in\s+\d+[hms]\d", re.I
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


def declared(text, providers):
    """Only accept direct assertions on individual lines from a verified native user turn."""
    result = {}
    if not providers:
        return result
    pattern = _claim_pattern(providers)
    canonical = {name.lower(): name for name in providers}
    fence = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(("```", "~~~")):
            if fence is None or line.startswith(fence):
                fence = None if fence else line[:3]
            continue
        if fence is None:
            match = pattern.fullmatch(line)
            if match:
                provider = canonical[(match["quoted"] or match["plain"]).lower()]
                result[provider] = "exhausted" if match["status"].startswith(("耗尽", "用完")) else "ok"
    return result


def entry(status, at, reset=None, *, source):
    return dict(status=status, observed_at=at.isoformat(), reset_at=reset.isoformat() if reset else None,
                source=source)


def advance(state, now):
    for value in state.values():
        reset = timestamp(value["reset_at"])
        if value["status"] == "exhausted":
            if reset and now >= reset:
                value["status"] = "ok"
            elif reset is None and now >= timestamp(value["observed_at"]) + COOLDOWN:
                value["status"] = "half_open"
        if value["status"] == "half_open":
            claimed = timestamp(value.get("probe_at"))
            if claimed and now >= claimed + PROBE_WINDOW:
                value.update(entry("exhausted", now, source="probe_unconfirmed"))
                del value["probe_at"]


def apply_evidence(state, limits, successes, user, now, providers):
    for provider, at, reset in sorted(limits, key=lambda item: item[1]):
        if provider in providers and at <= now and (
                provider not in state or at > timestamp(state[provider]["observed_at"])):
            state[provider] = entry("exhausted", at, reset, source="t3")
    if user:
        text, at = user
        at = timestamp(at)
        if at and at <= now:
            for provider, status in declared(text, providers).items():
                if provider not in state or at > timestamp(state[provider]["observed_at"]):
                    state[provider] = entry(status, at, source="user")
    for provider, started, finished in successes:
        value = state.get(provider, {})
        claimed = timestamp(value.get("probe_at"))
        if value.get("status") == "half_open" and claimed and claimed <= started <= finished <= now:
            state[provider] = entry("ok", finished, source="probe_completed")
    advance(state, now)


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


def load(path):
    state = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(state, dict):
        raise ValueError("invalid quota state providers")
    for value in state.values():
        if (not isinstance(value, dict) or value.get("status") not in {"ok", "exhausted", "half_open"}
                or not timestamp(value.get("observed_at")) or "reset_at" not in value
                or any(value.get(key) is not None and timestamp(value[key]) is None
                       for key in ("reset_at", "probe_at"))):
            raise ValueError("invalid quota state entry")
    return state


def evidence(path, now, monitored):
    """Read native typed errors and completed turns from checkpointed T3 data."""
    limits, successes = [], []
    if path is None or not monitored:
        return limits, successes
    cutoff = (now - timedelta(days=30)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    recent = (now - RECENT).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    providers = ",".join("?" for _ in monitored)
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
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


def update(*, path, providers, database=None, user=None, target=None, now=None):
    """Update local quota state and reserve at most one half-open attempt."""
    now = now or datetime.now(timezone.utc)
    providers = tuple(providers)
    if any(not isinstance(name, str) or not name.strip() for name in providers):
        raise ValueError("provider IDs must be nonempty strings")
    if len({name.lower() for name in providers}) != len(providers):
        raise ValueError("provider IDs must be unique, ignoring case")
    path.parent.mkdir(parents=True, exist_ok=True)
    limits, successes = evidence(database, now, providers)
    with locked(path):
        try:
            state = load(path)
        except FileNotFoundError:
            state = {}
        before = json.dumps(state)
        apply_evidence(state, limits, successes, user, now, providers)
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
        state = {provider: state[provider] for provider in providers}
    recent = {provider for provider, _, completed in successes if now - RECENT <= completed <= now}
    return state, blocked, recent


def fallback(state, recent, pool, target):
    """Return the first enabled, recently successful alternate in caller order."""
    for candidate in pool:
        provider = candidate["providerInstanceId"]
        if (provider != target and provider in recent and candidate.get("enabled", True)
                and state.get(provider, {}).get("status") == "ok"):
            return {key: candidate[key] for key in ("providerInstanceId", "model", "options") if key in candidate}
    return None


def board(state):
    def summarize(provider, value):
        deadline = value["reset_at"] if value["status"] == "exhausted" else None
        if value["status"] == "exhausted" and deadline is None:
            deadline = (timestamp(value["observed_at"]) + COOLDOWN).isoformat()
        note = f"({deadline})" if deadline else "(试探待回执)" if value.get("probe_at") else ""
        return f"{provider}={value['status']}{note}"
    return "[实时额度] " + " · ".join(summarize(provider, value) for provider, value in state.items())
