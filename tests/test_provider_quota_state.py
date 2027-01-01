import json
from contextlib import closing
from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

import provider_quota_state as quota
from examples.orchestration.provider_quota_hook import pre_invocation, pre_tool_use


NOW = datetime(2030, 1, 1, 8, tzinfo=timezone.utc)
PRIMARY = "primary-provider"
SECONDARY = "secondary-provider"
PROVIDERS = (PRIMARY, SECONDARY)


@pytest.mark.parametrize("message, reset", [
    ("quota reached. Resets in 1h2m3s", NOW + timedelta(hours=1, minutes=2, seconds=3)),
    ("usage limit", None),
    ("Resets in 10m", NOW + timedelta(minutes=10)),
    ("ordinary error", None),
])
def test_parse(message, reset):
    assert quota.limit_reset(message, NOW) == (message != "ordinary error", reset)


def test_native_error_exhausts_and_exact_reset_restores(tmp_path):
    db_path = tmp_path / "projection.sqlite"
    state_path = tmp_path / "quota.json"
    observed = NOW + timedelta(minutes=1)
    reset = NOW + timedelta(weeks=1)
    with closing(sqlite3.connect(db_path)) as db, db:
        db.executescript("""
            CREATE TABLE orchestration_v2_projection_turn_items
                (run_id, type, status, updated_at, payload_json);
            CREATE TABLE orchestration_v2_projection_runs
                (run_id, provider_instance_id, status, requested_at, completed_at);
        """)
        db.execute("INSERT INTO orchestration_v2_projection_runs VALUES ('example',?,'failed',NULL,NULL)",
                   (PRIMARY,))
        payload = json.dumps({"failure": {"class": "usage_limit", "code": "RESOURCE_EXHAUSTED",
                                          "resetAt": reset.isoformat().replace("+00:00", "Z"),
                                          "message": "quota reached"}})
        db.execute("INSERT INTO orchestration_v2_projection_turn_items VALUES ('example','error','failed',?,?)",
                   (observed.isoformat(), payload))
        db.execute("INSERT INTO orchestration_v2_projection_turn_items VALUES ('example','assistant_message','failed',?,?)",
                   (observed.isoformat(), payload))
    limits, successes = quota.evidence(db_path, observed, PROVIDERS)
    assert limits == [(PRIMARY, observed, reset)]
    assert successes == []
    options = dict(path=state_path, providers=PROVIDERS, database=db_path, target=PRIMARY)
    state, blocked, _ = quota.update(**options, now=observed)
    assert blocked == "quota_exhausted"
    assert state[PRIMARY]["reset_at"] == reset.isoformat()
    assert quota.update(**options, now=reset - timedelta(microseconds=1))[1] == "quota_exhausted"
    assert quota.update(**options, now=reset)[1] is None
    assert quota.load(state_path)[PRIMARY]["status"] == "ok"


def test_user_claim_is_direct_and_stale_claim_cannot_override(tmp_path):
    text = f"例子：{PRIMARY} 额度耗尽。\n```\n{PRIMARY} 额度耗尽。\n```\n> {PRIMARY} 额度耗尽。"
    assert quota.declared(text, PROVIDERS) == {}
    options = dict(path=tmp_path / "quota.json", providers=PROVIDERS, target=PRIMARY)
    exhausted = (f"{PRIMARY} 的额度已用完了。", NOW.isoformat())
    assert quota.update(**options, user=exhausted, now=NOW)[1] == "quota_exhausted"
    recovered = NOW + timedelta(minutes=1)
    assert quota.update(**options, user=(f"{PRIMARY} 额度恢复。", recovered.isoformat()),
                        now=recovered)[1] is None
    assert quota.update(**options, user=exhausted, now=recovered)[1] is None


@pytest.mark.parametrize("fails", [False, True])
def test_half_open_single_probe_and_outcome(monkeypatch, tmp_path, fails):
    options = dict(path=tmp_path / "quota.json", providers=PROVIDERS, target=SECONDARY)
    exhausted = (f"{SECONDARY} 额度耗尽。", NOW.isoformat())
    assert quota.update(**options, now=NOW, user=exhausted)[1] == "quota_exhausted"
    probe_at = NOW + quota.COOLDOWN
    assert quota.update(**options, now=probe_at)[0][SECONDARY]["status"] == "half_open"
    assert quota.update(**options, now=probe_at)[1] == "quota_probe_pending"
    observed = probe_at + timedelta(seconds=10)
    finished = observed + timedelta(seconds=5)
    outcome = ([(SECONDARY, observed, None)], []) if fails else ([], [(SECONDARY, observed, finished)])
    monkeypatch.setattr(quota, "evidence", lambda *_: outcome)
    state, blocked, _ = quota.update(**options, now=finished)
    assert state[SECONDARY]["status"] == ("exhausted" if fails else "ok")
    assert blocked == ("quota_exhausted" if fails else None)


def test_probe_timeout_returns_to_cooldown(tmp_path):
    options = dict(path=tmp_path / "quota.json", providers=PROVIDERS, target=PRIMARY)
    quota.update(**options, user=(f"{PRIMARY} 额度耗尽。", NOW.isoformat()), now=NOW)
    probe_at = NOW + quota.COOLDOWN
    assert quota.update(**options, now=probe_at)[1] is None
    state, blocked, _ = quota.update(**options, now=probe_at + quota.PROBE_WINDOW)
    assert blocked == "quota_exhausted"
    assert "probe_at" not in state[PRIMARY]


def test_hook_runs_after_policy_and_injects_one_board(monkeypatch, tmp_path):
    from examples.orchestration import provider_quota_hook as hook

    now = NOW
    monkeypatch.setattr(hook, "update", lambda **kwargs: quota.update(**kwargs, now=now))
    monkeypatch.setattr(quota, "evidence", lambda *_: ([], [(SECONDARY, NOW, NOW)]))
    state_path = tmp_path / "quota.json"
    board_options = dict(state_path=state_path, providers=PROVIDERS)
    options = dict(**board_options, target=PRIMARY,
                   fallback_pool=[{"providerInstanceId": SECONDARY, "model": "example-model"}])
    denied = {"decision": "deny", "reason": "policy_blocked"}
    assert pre_tool_use(denied, **options) == denied
    assert not state_path.exists()
    allow = {"decision": "allow"}
    user = (f"{PRIMARY} 额度耗尽。", NOW.isoformat())
    assert pre_tool_use(allow, **options, verified_user=user) == {
        "decision": "deny",
        "reason": "quota_exhausted",
        "suggested_target": {"providerInstanceId": SECONDARY, "model": "example-model"},
    }
    now += timedelta(minutes=1)
    user = (f"{PRIMARY} 额度已重置。", now.isoformat())
    message = pre_invocation(**board_options, verified_user=user)
    assert len(message.splitlines()) == 1
    assert f"{PRIMARY}=ok" in message
    assert pre_tool_use(allow, **options) == allow
    state_path.write_text("{", encoding="utf-8")
    assert pre_tool_use(allow, **options)["reason"] == "quota_state_unavailable"


def test_fallback_requires_enabled_recent_and_ok():
    state = {PRIMARY: {"status": "ok"}, SECONDARY: {"status": "ok"}}
    pool = [{"providerInstanceId": PRIMARY, "model": "a", "enabled": False},
            {"providerInstanceId": SECONDARY, "model": "b"}]
    assert quota.fallback(state, {PRIMARY}, pool, "example-target") is None
    assert quota.fallback(state, {PRIMARY, SECONDARY}, pool, "example-target") == pool[1]
    state[SECONDARY]["status"] = "half_open"
    assert quota.fallback(state, {PRIMARY, SECONDARY}, pool, "example-target") is None
