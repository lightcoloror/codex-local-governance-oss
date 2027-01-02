"""Antigravity / supervisor-side hook composition for shared quota and TTL override state.

Combines a host policy decision with the offline quota circuit breaker and TTL
priority override layer from ``provider_quota_state.py``.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from provider_quota_state import OVERRIDE_KEY, board, fallback, override_active, update


def _update_kwargs(
    *,
    state_path,
    providers,
    database=None,
    verified_user=None,
    target=None,
    now=None,
    rollout_sessions=None,
    rollout_provider=None,
    rollout_limit_id="primary",
    family_aliases=None,
):
    kwargs = dict(path=state_path, providers=providers, database=database, user=verified_user)
    if target is not None:
        kwargs["target"] = target
    if now is not None:
        kwargs["now"] = now
    if rollout_sessions is not None:
        kwargs["rollout_sessions"] = rollout_sessions
    if rollout_provider is not None:
        kwargs["rollout_provider"] = rollout_provider
        kwargs["rollout_limit_id"] = rollout_limit_id
    if family_aliases is not None:
        kwargs["family_aliases"] = family_aliases
    return kwargs


def _override_fallback(state, fallback_pool, target, now):
    if not override_active(state, now):
        return None
    override_order = state.get(OVERRIDE_KEY, {}).get("order") or ()
    for provider in override_order:
        if provider == target or state.get(provider, {}).get("status") != "ok":
            continue
        match = next(
            (
                item
                for item in fallback_pool
                if item.get("providerInstanceId") == provider and item.get("enabled", True)
            ),
            None,
        )
        if match is not None:
            return {k: match[k] for k in ("providerInstanceId", "model", "options") if k in match}
        if not fallback_pool:
            return {"providerInstanceId": provider}
    return None


def pre_invocation(
    *,
    state_path,
    providers,
    database=None,
    verified_user=None,
    now=None,
    rollout_sessions=None,
    rollout_provider=None,
    rollout_limit_id="primary",
    family_aliases=None,
    labels=None,
):
    state, _, _ = update(
        **_update_kwargs(
            state_path=state_path,
            providers=providers,
            database=database,
            verified_user=verified_user,
            now=now,
            rollout_sessions=rollout_sessions,
            rollout_provider=rollout_provider,
            rollout_limit_id=rollout_limit_id,
            family_aliases=family_aliases,
        )
    )
    return board(state, now=now, labels=labels)


def pre_tool_use(
    prior_decision,
    *,
    target,
    state_path,
    providers,
    database=None,
    verified_user=None,
    fallback_pool=(),
    now=None,
    rollout_sessions=None,
    rollout_provider=None,
    rollout_limit_id="primary",
    family_aliases=None,
):
    """Pass the authorized provider ID extracted by the host, if applicable."""
    if prior_decision.get("decision") != "allow" or target not in providers:
        return prior_decision
    try:
        state, blocked, recent = update(
            **_update_kwargs(
                state_path=state_path,
                providers=providers,
                database=database,
                verified_user=verified_user,
                target=target,
                now=now,
                rollout_sessions=rollout_sessions,
                rollout_provider=rollout_provider,
                rollout_limit_id=rollout_limit_id,
                family_aliases=family_aliases,
            )
        )
    except (OSError, TypeError, ValueError):
        return {"decision": "deny", "reason": "quota_state_unavailable"}
    if blocked is None:
        return prior_decision
    result = {"decision": "deny", "reason": blocked}
    alternate = _override_fallback(state, fallback_pool, target, now)
    if alternate is None:
        alternate = fallback(state, recent, fallback_pool, target)
    if alternate is not None:
        result["suggested_target"] = alternate
    return result


def _extract_delegate_provider(tool_call: Any) -> str | None:
    if not isinstance(tool_call, dict):
        return None
    name = tool_call.get("name")
    args = tool_call.get("args")
    if not isinstance(name, str) or not isinstance(args, dict):
        return None
    normalized = name.strip().lower()
    if normalized.endswith("tool_call"):
        if str(args.get("name") or "").strip().lower() != "delegate_task":
            return None
        args = args.get("arguments")
        if not isinstance(args, dict):
            return None
    elif not normalized.endswith("delegate_task"):
        return None
    target = args.get("target")
    if not isinstance(target, dict):
        return None
    provider = target.get("providerInstanceId")
    return provider.strip() if isinstance(provider, str) and provider.strip() else None


def evaluate_antigravity_hook(
    payload: dict[str, Any] | None,
    *,
    state_path: Path,
    providers: tuple[str, ...],
    database: Path | None = None,
    verified_user: tuple[str, str] | None = None,
    fallback_pool: tuple[dict[str, Any], ...] = (),
    prior_decision: dict[str, Any] | None = None,
    now: datetime | None = None,
    rollout_sessions: Path | None = None,
    rollout_provider: str | None = None,
    rollout_limit_id: str = "primary",
    family_aliases: dict[str, tuple[str, ...]] | None = None,
    labels: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Evaluate a synthetic Antigravity PreInvocation or PreToolUse hook payload."""
    if not isinstance(payload, dict):
        return {}
    event = payload.get("hookEventName")
    resolved_now = now or datetime.now(timezone.utc)
    if event == "PreInvocation":
        message = pre_invocation(
            state_path=state_path,
            providers=providers,
            database=database,
            verified_user=verified_user,
            now=resolved_now,
            rollout_sessions=rollout_sessions,
            rollout_provider=rollout_provider,
            rollout_limit_id=rollout_limit_id,
            family_aliases=family_aliases,
            labels=labels,
        )
        return {"injectSteps": [{"systemMessage": {"systemMessage": message}}]}
    if event == "PreToolUse":
        target = _extract_delegate_provider(payload.get("toolCall"))
        decision = prior_decision or {"decision": "allow"}
        if not target:
            return decision
        return pre_tool_use(
            decision,
            target=target,
            state_path=state_path,
            providers=providers,
            database=database,
            verified_user=verified_user,
            fallback_pool=fallback_pool,
            now=resolved_now,
            rollout_sessions=rollout_sessions,
            rollout_provider=rollout_provider,
            rollout_limit_id=rollout_limit_id,
            family_aliases=family_aliases,
        )
    return {}


def main() -> int:
    try:
        raw = sys.stdin.buffer.read()
        payload = json.loads(raw.decode("utf-8")) if raw and raw.strip() else None
        state_env = os.environ.get("QUOTA_STATE_PATH", "").strip()
        providers_env = [p.strip() for p in os.environ.get("QUOTA_PROVIDERS", "").split(",") if p.strip()]
        if not state_env or not providers_env:
            result: dict[str, Any] = {}
        else:
            db_env = os.environ.get("QUOTA_DATABASE_PATH", "").strip()
            sessions_env = os.environ.get("QUOTA_ROLLOUT_SESSIONS_DIR", "").strip()
            result = evaluate_antigravity_hook(
                payload,
                state_path=Path(state_env),
                providers=tuple(providers_env),
                database=Path(db_env) if db_env else None,
                rollout_sessions=Path(sessions_env) if sessions_env else None,
                rollout_provider=os.environ.get("QUOTA_ROLLOUT_PROVIDER", "").strip() or None,
                rollout_limit_id=os.environ.get("QUOTA_ROLLOUT_LIMIT_ID", "primary").strip() or "primary",
            )
    except Exception:
        result = {}
    sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
