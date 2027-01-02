"""Portable Codex hook bridge for shared provider quota and TTL priority state.

Reads the shared quota state file maintained by ``provider_quota_state.py`` and
handles Codex ``UserPromptSubmit`` and ``PreToolUse`` hook payloads.
Fail-open on all errors so normal sessions are never stalled.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import provider_quota_state as quota

DELEGATE_TASK_RE = re.compile(r"^(?:mcp[_-]+t3[-_]code[_-]+)?delegate_task$", re.IGNORECASE)
TOOL_CALL_WRAPPER_RE = re.compile(r"^(?:mcp[_-]+t3[-_]code[_-]+)?tool_call$", re.IGNORECASE)
AUTOMATED_DELEGATE_PREFIX = "[T3 Code: the agent in T3 thread"
MODEL_ROUTING_RULE = (
    "Temporary priority constrains online provider order only; "
    "always preserve task-difficulty model routing."
)
PRIORITY_SUFFIX = (
    f" ({MODEL_ROUTING_RULE} Follow this order for delegate_task unless tool-specific or user-pinned.)"
)
EXHAUSTED_ONLY_SUFFIX = (
    f" (Never dispatch to exhausted providers. {MODEL_ROUTING_RULE})"
)


def _read_payload() -> dict[str, Any] | None:
    try:
        raw = sys.stdin.buffer.read()
        if not raw or not raw.strip():
            return None
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, ValueError, TypeError, RecursionError):
        return None


def _is_native_user_prompt(prompt: Any) -> bool:
    if not isinstance(prompt, str):
        return False
    stripped = prompt.lstrip()
    if not stripped:
        return False
    return not stripped.startswith(AUTOMATED_DELEGATE_PREFIX)


def _extract_delegate_target(tool_name: Any, tool_input: Any) -> tuple[str | None, str | None]:
    if not isinstance(tool_name, str) or not tool_name.strip():
        return None, None
    name = tool_name.strip()
    args = tool_input
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except (ValueError, TypeError):
            return None, None
    if not isinstance(args, dict):
        return None, None
    if TOOL_CALL_WRAPPER_RE.fullmatch(name):
        inner_name = args.get("name")
        if not isinstance(inner_name, str) or inner_name.strip().lower() != "delegate_task":
            return None, None
        args = args.get("arguments")
        if not isinstance(args, dict):
            return None, None
    elif not DELEGATE_TASK_RE.fullmatch(name):
        return None, None
    target = args.get("target")
    if not isinstance(target, dict):
        return None, None
    provider = target.get("providerInstanceId")
    if not isinstance(provider, str) or not provider.strip():
        return None, None
    model = target.get("model")
    resolved_model = model.strip() if isinstance(model, str) and model.strip() else None
    return provider.strip(), resolved_model


def _load_routing_config(routing_path: Path | None) -> dict[str, Any]:
    if routing_path is None:
        return {}
    try:
        data = json.loads(routing_path.read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _load_routing_fallback_pool(routing_config: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        pool = routing_config["role_routing_v2"]["quota_exhausted_fallback"]["fallback_pool"]
        return [item for item in pool if isinstance(item, dict) and isinstance(item.get("providerInstanceId"), str)]
    except (KeyError, TypeError):
        return []


def _priority_line(routing_config: dict[str, Any], providers: tuple[str, ...], labels: dict[str, str] | None) -> str:
    label_map = labels or {}
    try:
        role = routing_config["role_routing_v2"]["roles"]["routine_executor"]
        ordered = [candidate["providerInstanceId"] for candidate in role["active_baseline"]]
        rendered = list(dict.fromkeys(label_map.get(p, p) for p in ordered if isinstance(p, str) and p.strip()))
        if rendered:
            return "[派单优先级] " + " > ".join(rendered)
    except (KeyError, TypeError):
        pass
    rendered = list(dict.fromkeys(label_map.get(p, p) for p in providers))
    return "[派单优先级] " + " > ".join(rendered) if rendered else "[派单优先级] unavailable"


def _load_provider_instances(settings_path: Path | None) -> dict[str, dict[str, Any]] | None:
    if settings_path is None:
        return None
    try:
        data = json.loads(settings_path.read_text(encoding="utf-8-sig"))
        instances = data.get("providerInstances")
        return instances if isinstance(instances, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def _is_enabled(instances: dict[str, dict[str, Any]] | None, provider: str) -> bool:
    if instances is None:
        return True
    entry = instances.get(provider)
    if not isinstance(entry, dict):
        return False
    return entry.get("enabled", True) is not False


def _choose_next_ok_fallback(
    state: dict[str, Any],
    recent: set[str],
    target: str,
    now: datetime,
    *,
    providers: tuple[str, ...],
    requested_model: str | None = None,
    routing_config: dict[str, Any],
    settings_path: Path | None = None,
    restricted_providers: frozenset[str] = frozenset(),
    tier_preserving_fallbacks: dict[tuple[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    pool = _load_routing_fallback_pool(routing_config)
    instances = _load_provider_instances(settings_path)

    # 0) Optional tier-preserving rule (e.g., routine model on exhausted primary -> same tier on secondary).
    if tier_preserving_fallbacks and requested_model:
        preserved = tier_preserving_fallbacks.get((target, requested_model))
        if isinstance(preserved, dict):
            alt_provider = preserved.get("providerInstanceId")
            if (
                isinstance(alt_provider, str)
                and alt_provider != target
                and state.get(alt_provider, {}).get("status") == "ok"
                and _is_enabled(instances, alt_provider)
            ):
                return {k: preserved[k] for k in ("providerInstanceId", "model", "options") if k in preserved}

    # 1) Active priority_override order first if it points to an ok, enabled candidate.
    if quota.override_active(state, now):
        override_order = state.get(quota.OVERRIDE_KEY, {}).get("order") or []
        for provider in override_order:
            if (
                provider != target
                and state.get(provider, {}).get("status") == "ok"
                and _is_enabled(instances, provider)
            ):
                pool_match = next((c for c in pool if c.get("providerInstanceId") == provider), None)
                if pool_match is not None:
                    return {k: pool_match[k] for k in ("providerInstanceId", "model", "options") if k in pool_match}
                return {"providerInstanceId": provider}

    # 2) Recently successful, enabled, ok candidate from fallback_pool.
    if pool:
        enabled_pool = [
            {**item, "enabled": item.get("enabled", True) and _is_enabled(instances, item["providerInstanceId"])}
            for item in pool
        ]
        candidate = quota.fallback(state, recent, enabled_pool, target)
        if candidate:
            return candidate
        # 3) Cold-cache fallback: non-restricted ok enabled entry from fallback_pool.
        for item in pool:
            provider = item.get("providerInstanceId")
            if (
                provider != target
                and provider not in restricted_providers
                and state.get(provider, {}).get("status") == "ok"
                and _is_enabled(instances, provider)
            ):
                return {k: item[k] for k in ("providerInstanceId", "model", "options") if k in item}
        # 4) Remaining explicitly ok and enabled fallback_pool entry.
        for item in pool:
            provider = item.get("providerInstanceId")
            if (
                provider != target
                and state.get(provider, {}).get("status") == "ok"
                and _is_enabled(instances, provider)
            ):
                return {k: item[k] for k in ("providerInstanceId", "model", "options") if k in item}

    # 5) Final fallback: any other ok enabled provider from monitored providers.
    for provider in providers:
        if (
            provider != target
            and state.get(provider, {}).get("status") == "ok"
            and _is_enabled(instances, provider)
        ):
            return {"providerInstanceId": provider}
    return None


def _format_fallback_hint(candidate: dict[str, Any] | None) -> str:
    if not candidate:
        return "No verified ok fallback found; verify live capabilities before dispatching."
    provider = candidate["providerInstanceId"]
    model = candidate.get("model")
    if model:
        return f"Suggested ok fallback: {provider}/{model} (verify live capabilities and keep task-difficulty routing)."
    return f"Suggested ok fallback: {provider} (verify live capabilities and keep task-difficulty routing)."


def _handle_user_prompt_submit(
    payload: dict[str, Any],
    *,
    state_path: Path,
    providers: tuple[str, ...],
    database_path: Path | None,
    routing_config: dict[str, Any],
    rollout_sessions: Path | None,
    rollout_provider: str | None,
    rollout_limit_id: str,
    family_aliases: dict[str, tuple[str, ...]] | None,
    labels: dict[str, str] | None,
    now: datetime,
) -> dict[str, Any]:
    if not state_path.is_file():
        return {}
    prompt = payload.get("prompt")
    user = (prompt, now.isoformat()) if _is_native_user_prompt(prompt) else None
    state, _, _ = quota.update(
        path=state_path,
        providers=providers,
        database=database_path,
        user=user,
        target=None,
        now=now,
        rollout_sessions=rollout_sessions,
        rollout_provider=rollout_provider,
        rollout_limit_id=rollout_limit_id,
        family_aliases=family_aliases,
    )
    has_override = quota.override_active(state, now)
    has_exhausted = any(
        isinstance(val, dict) and val.get("status") == "exhausted"
        for key, val in state.items()
        if key != quota.OVERRIDE_KEY
    )
    if not has_override and not has_exhausted:
        return {}

    quota_line = quota.board(state, now, labels=labels).splitlines()[0]
    if has_override:
        ov_line = quota.override_line(state, now, labels=labels)
        second_line = f"{ov_line}{PRIORITY_SUFFIX}"
    else:
        second_line = f"{_priority_line(routing_config, providers, labels)}{EXHAUSTED_ONLY_SUFFIX}"
    return {
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "additionalContext": f"{quota_line}\n{second_line}",
        }
    }


def _handle_pre_tool_use(
    payload: dict[str, Any],
    *,
    state_path: Path,
    providers: tuple[str, ...],
    database_path: Path | None,
    routing_config: dict[str, Any],
    settings_path: Path | None,
    rollout_sessions: Path | None,
    rollout_provider: str | None,
    rollout_limit_id: str,
    restricted_providers: frozenset[str],
    tier_preserving_fallbacks: dict[tuple[str, str], dict[str, Any]] | None,
    now: datetime,
) -> dict[str, Any]:
    provider, requested_model = _extract_delegate_target(payload.get("tool_name"), payload.get("tool_input"))
    if not provider or provider not in providers or not state_path.is_file():
        return {}

    # Refresh state without mutating half_open probe_at (target=None).
    state, _, recent = quota.update(
        path=state_path,
        providers=providers,
        database=database_path,
        user=None,
        target=None,
        now=now,
        rollout_sessions=rollout_sessions,
        rollout_provider=rollout_provider,
        rollout_limit_id=rollout_limit_id,
    )
    entry = state.get(provider)
    if not isinstance(entry, dict) or entry.get("status") != "exhausted":
        return {}

    reset_at = entry.get("reset_at")
    if not reset_at:
        observed = quota.timestamp(entry.get("observed_at"))
        if observed is not None:
            reset_at = (observed + quota.COOLDOWN).isoformat()
    candidate = _choose_next_ok_fallback(
        state,
        recent,
        provider,
        now,
        providers=providers,
        requested_model=requested_model,
        routing_config=routing_config,
        settings_path=settings_path,
        restricted_providers=restricted_providers,
        tier_preserving_fallbacks=tier_preserving_fallbacks,
    )
    reset_note = f" (reset_at {reset_at})" if reset_at else ""
    reason = (
        f"PreToolUse quota gate: provider {provider} is exhausted{reset_note}; "
        "do not dispatch to an exhausted provider. "
        + _format_fallback_hint(candidate)
    )
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def evaluate_hook(
    payload: dict[str, Any] | None,
    *,
    state_path: Path | None = None,
    providers: tuple[str, ...] | None = None,
    database_path: Path | None = None,
    routing_path: Path | None = None,
    settings_path: Path | None = None,
    rollout_sessions: Path | None = None,
    rollout_provider: str | None = None,
    rollout_limit_id: str = "primary",
    family_aliases: dict[str, tuple[str, ...]] | None = None,
    labels: dict[str, str] | None = None,
    restricted_providers: frozenset[str] = frozenset(),
    tier_preserving_fallbacks: dict[tuple[str, str], dict[str, Any]] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    event = payload.get("hook_event_name")
    if event not in ("UserPromptSubmit", "PreToolUse"):
        return {}
    if state_path is None or not providers:
        return {}
    try:
        resolved_now = now or datetime.now(timezone.utc)
        resolved_providers = tuple(providers)
        routing_config = _load_routing_config(routing_path)
        if event == "UserPromptSubmit":
            return _handle_user_prompt_submit(
                payload,
                state_path=Path(state_path),
                providers=resolved_providers,
                database_path=database_path,
                routing_config=routing_config,
                rollout_sessions=rollout_sessions,
                rollout_provider=rollout_provider,
                rollout_limit_id=rollout_limit_id,
                family_aliases=family_aliases,
                labels=labels,
                now=resolved_now,
            )
        return _handle_pre_tool_use(
            payload,
            state_path=Path(state_path),
            providers=resolved_providers,
            database_path=database_path,
            routing_config=routing_config,
            settings_path=settings_path,
            rollout_sessions=rollout_sessions,
            rollout_provider=rollout_provider,
            rollout_limit_id=rollout_limit_id,
            restricted_providers=restricted_providers,
            tier_preserving_fallbacks=tier_preserving_fallbacks,
            now=resolved_now,
        )
    except Exception:
        return {}


def _env_path(name: str) -> Path | None:
    raw = os.environ.get(name, "").strip()
    return Path(raw) if raw else None


def main() -> int:
    try:
        providers_raw = os.environ.get("QUOTA_PROVIDERS", "")
        providers = tuple(p.strip() for p in providers_raw.split(",") if p.strip())
        result = evaluate_hook(
            _read_payload(),
            state_path=_env_path("QUOTA_STATE_PATH"),
            providers=providers or None,
            database_path=_env_path("QUOTA_DATABASE_PATH"),
            routing_path=_env_path("QUOTA_ROUTING_PATH"),
            settings_path=_env_path("QUOTA_SETTINGS_PATH"),
            rollout_sessions=_env_path("QUOTA_ROLLOUT_SESSIONS_DIR"),
            rollout_provider=os.environ.get("QUOTA_ROLLOUT_PROVIDER", "").strip() or None,
            rollout_limit_id=os.environ.get("QUOTA_ROLLOUT_LIMIT_ID", "primary").strip() or "primary",
        )
    except Exception:
        result = {}
    try:
        serialized = json.dumps(result, ensure_ascii=False) + "\n"
        if hasattr(sys.stdout, "buffer"):
            sys.stdout.buffer.write(serialized.encode("utf-8"))
            sys.stdout.buffer.flush()
        else:
            sys.stdout.write(serialized)
            sys.stdout.flush()
    except Exception:
        try:
            sys.stdout.write("{}\n")
            sys.stdout.flush()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
