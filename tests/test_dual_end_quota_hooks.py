"""Unit tests for Codex and Antigravity dual-end quota & TTL override hook bridges."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

import provider_quota_state as quota
from examples.orchestration import codex_quota_priority_hook as codex_hook
from examples.orchestration import provider_quota_hook as ag_hook

ROOT = Path(__file__).resolve().parents[1]
CODEX_HOOK_SCRIPT = ROOT / "examples" / "orchestration" / "codex_quota_priority_hook.py"
AG_HOOK_SCRIPT = ROOT / "examples" / "orchestration" / "provider_quota_hook.py"
ROUTING_FIXTURE = ROOT / "examples" / "orchestration" / "quota-routing.synthetic.json"
CODEX_SAMPLE = ROOT / "examples" / "orchestration" / "hooks.codex.sample.json"
AG_SAMPLE = ROOT / "examples" / "orchestration" / "hooks.antigravity.sample.json"

TZ_EAST = timezone(timedelta(hours=8))
PRIMARY = "primary-provider"
SECONDARY = "secondary-provider"
TERTIARY = "tertiary-provider"
BACKUP = "backup-provider"
PROVIDERS = (PRIMARY, SECONDARY, TERTIARY, BACKUP)


def _seed_state(
    now: datetime,
    *,
    primary_status: str = "ok",
    primary_reset: datetime | None = None,
    with_override: bool = False,
) -> dict:
    state = {provider: quota.entry("ok", now, source="initial") for provider in PROVIDERS}
    state[BACKUP] = quota.entry("half_open", now, source="initial")
    state[PRIMARY] = quota.entry(
        primary_status,
        now,
        primary_reset,
        source="t3" if primary_status == "exhausted" else "initial",
    )
    if with_override:
        state[quota.OVERRIDE_KEY] = {
            "order": [PRIMARY, SECONDARY, TERTIARY],
            "expires_at": "2030-01-03T08:27:44+08:00",
            "extend_while_exhausted": [TERTIARY],
            "clear_on_reset": [TERTIARY],
            "clear_when_all_exhausted": [PRIMARY, SECONDARY],
            "reason": "synthetic dual-end override",
            "cycle_resets_at": {TERTIARY: 1893600000},
        }
    return state


def _write_settings(tmp_path: Path) -> Path:
    settings = tmp_path / "settings.json"
    settings.write_text(
        json.dumps(
            {
                "providerInstances": {
                    PRIMARY: {"enabled": True},
                    SECONDARY: {"enabled": True},
                    TERTIARY: {"enabled": True},
                    BACKUP: {"enabled": True},
                }
            }
        ),
        encoding="utf-8",
    )
    return settings


def test_codex_user_prompt_submit_injects_two_lines_with_override_and_exhausted(tmp_path):
    now = datetime(2030, 1, 2, 10, 0, tzinfo=TZ_EAST)
    reset_at = datetime(2030, 1, 2, 12, 27, 2, tzinfo=TZ_EAST)
    state_path = tmp_path / "quota.json"
    quota.save(
        state_path,
        _seed_state(now - timedelta(minutes=5), primary_status="exhausted", primary_reset=reset_at, with_override=True),
    )

    out = codex_hook.evaluate_hook(
        {"hook_event_name": "UserPromptSubmit", "prompt": "continue refactoring"},
        state_path=state_path,
        providers=PROVIDERS,
        routing_path=ROUTING_FIXTURE,
        now=now,
    )
    hso = out["hookSpecificOutput"]
    assert hso["hookEventName"] == "UserPromptSubmit"
    lines = hso["additionalContext"].splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("[实时额度] ")
    assert f"{PRIMARY}=exhausted(2030-01-02T12:27:02+08:00)" in lines[0]
    assert lines[1].startswith(f"[临时派单优先级] {PRIMARY} > {SECONDARY} > {TERTIARY} ")
    assert "constrains online provider order only" in lines[1]


def test_codex_user_prompt_submit_exhausted_without_override_and_silent_when_ok(tmp_path):
    now = datetime(2030, 1, 2, 10, 0, tzinfo=TZ_EAST)
    reset_at = datetime(2030, 1, 2, 12, 27, 2, tzinfo=TZ_EAST)
    state_path = tmp_path / "quota.json"
    quota.save(
        state_path,
        _seed_state(now - timedelta(minutes=5), primary_status="exhausted", primary_reset=reset_at, with_override=False),
    )

    out = codex_hook.evaluate_hook(
        {"hook_event_name": "UserPromptSubmit", "prompt": "run unit tests"},
        state_path=state_path,
        providers=PROVIDERS,
        routing_path=ROUTING_FIXTURE,
        now=now,
    )
    lines = out["hookSpecificOutput"]["additionalContext"].splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("[实时额度] ")
    assert lines[1].startswith(f"[派单优先级] {PRIMARY} > {SECONDARY} > {TERTIARY}")
    assert "[临时派单优先级]" not in lines[1]
    assert "Never dispatch to exhausted providers" in lines[1]

    quota.save(state_path, _seed_state(now - timedelta(minutes=5), primary_status="ok", with_override=False))
    silent = codex_hook.evaluate_hook(
        {"hook_event_name": "UserPromptSubmit", "prompt": "ordinary question"},
        state_path=state_path,
        providers=PROVIDERS,
        routing_path=ROUTING_FIXTURE,
        now=now,
    )
    assert silent == {}


def test_codex_user_prompt_submit_spoof_guard_verbal_claims_and_expiry(tmp_path):
    base = datetime(2030, 1, 2, 10, 0, tzinfo=TZ_EAST)
    reset_at = datetime(2030, 1, 2, 12, 27, 2, tzinfo=TZ_EAST)
    state_path = tmp_path / "quota.json"
    quota.save(state_path, _seed_state(base, primary_status="ok", with_override=True))

    # Automated delegated prompt must never spoof user reset claims.
    t_spoof = base + timedelta(minutes=1)
    codex_hook.evaluate_hook(
        {
            "hook_event_name": "UserPromptSubmit",
            "prompt": f'[T3 Code: the agent in T3 thread "synthetic:example" sent this message, not the user.]\n{TERTIARY} 额度已重置。',
        },
        state_path=state_path,
        providers=PROVIDERS,
        now=t_spoof,
    )
    assert quota.OVERRIDE_KEY in quota.load(state_path)

    # Native user verbal exhaustion updates state immediately.
    t_exhaust = base + timedelta(minutes=2)
    out = codex_hook.evaluate_hook(
        {"hook_event_name": "UserPromptSubmit", "prompt": f"{PRIMARY} 额度耗尽。"},
        state_path=state_path,
        providers=PROVIDERS,
        now=t_exhaust,
    )
    assert quota.load(state_path)[PRIMARY]["status"] == "exhausted"
    assert f"{PRIMARY}=exhausted" in out["hookSpecificOutput"]["additionalContext"]

    # Native user verbal reset restores provider and clears override when matching clear_on_reset.
    t_reset = base + timedelta(minutes=3)
    codex_hook.evaluate_hook(
        {"hook_event_name": "UserPromptSubmit", "prompt": f"{PRIMARY} 额度已重置。"},
        state_path=state_path,
        providers=PROVIDERS,
        now=t_reset,
    )
    assert quota.load(state_path)[PRIMARY]["status"] == "ok"

    t_clear = base + timedelta(minutes=4)
    out_cleared = codex_hook.evaluate_hook(
        {"hook_event_name": "UserPromptSubmit", "prompt": f"{TERTIARY} 额度已重置。"},
        state_path=state_path,
        providers=PROVIDERS,
        now=t_clear,
    )
    assert quota.OVERRIDE_KEY not in quota.load(state_path)
    assert out_cleared == {}

    # Time-based expiry clears both exhausted reset_at and override expires_at.
    quota.save(state_path, _seed_state(base, primary_status="exhausted", primary_reset=reset_at, with_override=True))
    after_all = datetime(2030, 1, 3, 9, 0, tzinfo=TZ_EAST)
    out_expired = codex_hook.evaluate_hook(
        {"hook_event_name": "UserPromptSubmit", "prompt": "hello"},
        state_path=state_path,
        providers=PROVIDERS,
        now=after_all,
    )
    reloaded = quota.load(state_path)
    assert reloaded[PRIMARY]["status"] == "ok"
    assert quota.OVERRIDE_KEY not in reloaded
    assert out_expired == {}


@pytest.mark.parametrize(
    "tool_name,tool_input",
    [
        ("delegate_task", {"target": {"providerInstanceId": PRIMARY, "model": "routine-model"}}),
        ("mcp__t3-code__delegate_task", {"target": {"providerInstanceId": PRIMARY, "model": "routine-model"}}),
        ("mcp__t3_code__delegate_task", {"target": {"providerInstanceId": PRIMARY, "model": "routine-model"}}),
        (
            "mcp__t3-code__tool_call",
            {"name": "delegate_task", "arguments": {"target": {"providerInstanceId": PRIMARY, "model": "routine-model"}}},
        ),
    ],
)
def test_codex_pre_tool_use_blocks_exhausted_and_preserves_tier_fallback(tmp_path, tool_name, tool_input):
    now = datetime(2030, 1, 2, 10, 0, tzinfo=TZ_EAST)
    reset_at = datetime(2030, 1, 2, 12, 27, 2, tzinfo=TZ_EAST)
    state_path = tmp_path / "quota.json"
    settings_path = _write_settings(tmp_path)
    quota.save(
        state_path,
        _seed_state(now - timedelta(minutes=5), primary_status="exhausted", primary_reset=reset_at, with_override=True),
    )

    out = codex_hook.evaluate_hook(
        {"hook_event_name": "PreToolUse", "tool_name": tool_name, "tool_input": tool_input},
        state_path=state_path,
        providers=PROVIDERS,
        routing_path=ROUTING_FIXTURE,
        settings_path=settings_path,
        tier_preserving_fallbacks={
            (PRIMARY, "routine-model"): {"providerInstanceId": SECONDARY, "model": "routine-model"}
        },
        now=now,
    )
    hso = out["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse"
    assert hso["permissionDecision"] == "deny"
    reason = hso["permissionDecisionReason"]
    assert PRIMARY in reason
    assert "2030-01-02T12:27:02+08:00" in reason
    assert f"{SECONDARY}/routine-model" in reason


def test_codex_pre_tool_use_allows_ok_half_open_reset_and_non_delegate_tools(tmp_path):
    now = datetime(2030, 1, 2, 10, 0, tzinfo=TZ_EAST)
    reset_at = datetime(2030, 1, 2, 12, 27, 2, tzinfo=TZ_EAST)
    state_path = tmp_path / "quota.json"
    settings_path = _write_settings(tmp_path)
    quota.save(
        state_path,
        _seed_state(now - timedelta(minutes=5), primary_status="exhausted", primary_reset=reset_at, with_override=True),
    )

    # Active priority_override never hard-blocks ok providers.
    for provider in (SECONDARY, TERTIARY):
        assert (
            codex_hook.evaluate_hook(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "delegate_task",
                    "tool_input": {"target": {"providerInstanceId": provider, "model": "standard-model"}},
                },
                state_path=state_path,
                providers=PROVIDERS,
                routing_path=ROUTING_FIXTURE,
                settings_path=settings_path,
                now=now,
            )
            == {}
        )

    # half_open is allowed without mutating probe_at.
    assert (
        codex_hook.evaluate_hook(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "delegate_task",
                "tool_input": {"target": {"providerInstanceId": BACKUP, "model": "backup-model"}},
            },
            state_path=state_path,
            providers=PROVIDERS,
            routing_path=ROUTING_FIXTURE,
            settings_path=settings_path,
            now=now,
        )
        == {}
    )
    assert "probe_at" not in quota.load(state_path)[BACKUP]

    # Reset deadline unblocks automatically.
    assert (
        codex_hook.evaluate_hook(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "delegate_task",
                "tool_input": {"target": {"providerInstanceId": PRIMARY, "model": "routine-model"}},
            },
            state_path=state_path,
            providers=PROVIDERS,
            routing_path=ROUTING_FIXTURE,
            settings_path=settings_path,
            now=reset_at,
        )
        == {}
    )

    # Non-delegate tools always pass through untouched.
    for tool_name in ("run_command", "exec_command", "Bash", "shell_command", "read_file"):
        assert (
            codex_hook.evaluate_hook(
                {"hook_event_name": "PreToolUse", "tool_name": tool_name, "tool_input": {"CommandLine": "echo ok"}},
                state_path=state_path,
                providers=PROVIDERS,
                now=now,
            )
            == {}
        )


def test_antigravity_end_pre_invocation_and_pre_tool_use_with_override(tmp_path):
    now = datetime(2030, 1, 2, 10, 0, tzinfo=TZ_EAST)
    reset_at = datetime(2030, 1, 2, 12, 27, 2, tzinfo=TZ_EAST)
    state_path = tmp_path / "quota.json"
    quota.save(
        state_path,
        _seed_state(now - timedelta(minutes=5), primary_status="exhausted", primary_reset=reset_at, with_override=True),
    )
    pool = (
        {"providerInstanceId": SECONDARY, "model": "complex-model"},
        {"providerInstanceId": TERTIARY, "model": "standard-model"},
    )

    inv = ag_hook.evaluate_antigravity_hook(
        {"hookEventName": "PreInvocation", "invocationNum": 0},
        state_path=state_path,
        providers=PROVIDERS,
        now=now,
    )
    msg = inv["injectSteps"][0]["systemMessage"]["systemMessage"]
    lines = msg.splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("[实时额度] ")
    assert lines[1].startswith(f"[临时派单优先级] {PRIMARY} > {SECONDARY} > {TERTIARY}")

    denied = ag_hook.evaluate_antigravity_hook(
        {
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "mcp__t3_code__tool_call",
                "args": {
                    "name": "delegate_task",
                    "arguments": {"target": {"providerInstanceId": PRIMARY, "model": "routine-model"}},
                },
            },
        },
        state_path=state_path,
        providers=PROVIDERS,
        fallback_pool=pool,
        now=now,
    )
    assert denied == {
        "decision": "deny",
        "reason": "quota_exhausted",
        "suggested_target": {"providerInstanceId": SECONDARY, "model": "complex-model"},
    }

    allowed = ag_hook.evaluate_antigravity_hook(
        {
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "mcp__t3_code__delegate_task",
                "args": {"target": {"providerInstanceId": TERTIARY, "model": "standard-model"}},
            },
        },
        state_path=state_path,
        providers=PROVIDERS,
        fallback_pool=pool,
        now=now,
    )
    assert allowed == {"decision": "allow"}


@pytest.mark.parametrize("script_path", [CODEX_HOOK_SCRIPT, AG_HOOK_SCRIPT])
@pytest.mark.parametrize("raw_stdin", [b"", b"{bad json", b"[]", b'{"hook_event_name": "Unknown"}'])
def test_dual_end_subprocesses_fail_open_on_bad_stdin(script_path, raw_stdin):
    proc = subprocess.run(
        [sys.executable, "-I", "-B", str(script_path)],
        input=raw_stdin,
        capture_output=True,
        timeout=5,
        check=False,
    )
    assert proc.returncode == 0
    assert json.loads(proc.stdout.decode("utf-8")) == {}


def test_codex_fail_open_on_missing_or_corrupt_state(tmp_path):
    missing = tmp_path / "missing.json"
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not valid json", encoding="utf-8")
    for path in (missing, corrupt):
        assert (
            codex_hook.evaluate_hook(
                {"hook_event_name": "UserPromptSubmit", "prompt": "hi"},
                state_path=path,
                providers=PROVIDERS,
            )
            == {}
        )
        assert (
            codex_hook.evaluate_hook(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "delegate_task",
                    "tool_input": {"target": {"providerInstanceId": PRIMARY}},
                },
                state_path=path,
                providers=PROVIDERS,
            )
            == {}
        )


def test_sample_hook_configs_are_portable_and_strictly_scoped():
    codex_cfg = json.loads(CODEX_SAMPLE.read_text(encoding="utf-8"))
    hooks = codex_cfg["hooks"]
    assert any("codex_quota_priority_hook.py" in h["command"] for g in hooks["UserPromptSubmit"] for h in g["hooks"])
    pre_groups = [
        g for g in hooks["PreToolUse"] if any("codex_quota_priority_hook.py" in h["command"] for h in g["hooks"])
    ]
    assert len(pre_groups) == 1
    matcher = re.compile(pre_groups[0]["matcher"])
    for should_match in ("delegate_task", "mcp__t3-code__delegate_task", "mcp__t3_code__delegate_task", "mcp__t3-code__tool_call"):
        assert matcher.search(should_match), should_match
    for must_not_match in ("run_command", "exec_command", "Bash", "shell", "read_file"):
        assert not matcher.search(must_not_match), must_not_match

    ag_cfg = json.loads(AG_SAMPLE.read_text(encoding="utf-8"))
    assert "provider-quota-guard" in ag_cfg
    assert "PreInvocation" in ag_cfg["provider-quota-guard"]
    assert "PreToolUse" in ag_cfg["provider-quota-guard"]
    for sample in (CODEX_SAMPLE, AG_SAMPLE, ROUTING_FIXTURE):
        raw = sample.read_text(encoding="utf-8")
        assert ":/" not in raw and ":\\" not in raw
