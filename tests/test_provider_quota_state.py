import json
from contextlib import closing
from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

import provider_quota_state as quota
from examples.orchestration.provider_quota_hook import pre_invocation, pre_tool_use


NOW = datetime(2030, 1, 1, 8, tzinfo=timezone.utc)
TZ_EAST = timezone(timedelta(hours=8))
PRIMARY = "primary-provider"
SECONDARY = "secondary-provider"
TERTIARY = "tertiary-provider"
PROVIDERS = (PRIMARY, SECONDARY)
THREE_PROVIDERS = (PRIMARY, SECONDARY, TERTIARY)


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


def test_family_alias_reset_clears_configured_group(tmp_path):
    aliases = {"alpha-pool": (PRIMARY, SECONDARY)}
    state_path = tmp_path / "quota.json"
    t0 = NOW
    t1 = NOW + timedelta(minutes=2)
    quota.save(state_path, {
        PRIMARY: quota.entry("exhausted", t0, t0 + timedelta(days=1), source="t3"),
        SECONDARY: quota.entry("exhausted", t0, t0 + timedelta(days=1), source="t3"),
        TERTIARY: quota.entry("exhausted", t0, t0 + timedelta(days=1), source="t3"),
    })
    assert quota.declared("> alpha-pool 重置了", THREE_PROVIDERS, family_aliases=aliases) == {}
    assert quota.declared("alpha-pool 重置了吗？", THREE_PROVIDERS, family_aliases=aliases) == {}
    state, _, _ = quota.update(
        path=state_path,
        providers=THREE_PROVIDERS,
        user=("alpha-pool 重置了", t1.isoformat()),
        now=t1,
        family_aliases=aliases,
    )
    assert state[PRIMARY]["status"] == "ok"
    assert state[SECONDARY]["status"] == "ok"
    assert state[TERTIARY]["status"] == "exhausted"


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


def _make_override(cycle_resets_at=None):
    override = {
        "order": [PRIMARY, SECONDARY, TERTIARY],
        "expires_at": "2030-01-02T23:59:59+08:00",
        "extend_while_exhausted": [TERTIARY],
        "clear_on_reset": [TERTIARY],
        "clear_when_all_exhausted": [PRIMARY, SECONDARY],
        "reason": "temporary synthetic override",
    }
    if cycle_resets_at is not None:
        override["cycle_resets_at"] = cycle_resets_at
    return override


def _seed_override_state(base_time=None, tertiary_status="ok", tertiary_reset=None, cycle_resets_at=None):
    base_time = base_time or datetime(2030, 1, 2, 7, 0, tzinfo=TZ_EAST)
    state = {provider: quota.entry("ok", base_time, source="initial") for provider in THREE_PROVIDERS}
    state[TERTIARY] = quota.entry(tertiary_status, base_time, tertiary_reset, source="initial")
    state[quota.OVERRIDE_KEY] = _make_override(cycle_resets_at=cycle_resets_at)
    return state


def _write_rollout(folder, name, ts_iso, resets_at, limit_id="primary"):
    payload = {
        "timestamp": ts_iso,
        "payload": {"rate_limits": {"limit_id": limit_id, "primary": {"used_percent": 1.0, "resets_at": resets_at}}},
    }
    path = folder / name
    path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    return path


def test_priority_override_expires_when_watched_provider_ok(tmp_path):
    state_path = tmp_path / "quota.json"
    quota.save(state_path, _seed_override_state(tertiary_status="ok"))
    active_at = datetime(2030, 1, 2, 12, 0, tzinfo=TZ_EAST)
    state, _, _ = quota.update(path=state_path, providers=THREE_PROVIDERS, now=active_at)
    assert quota.OVERRIDE_KEY in state
    lines = quota.board(state, now=active_at).splitlines()
    assert len(lines) == 2
    assert lines[1].startswith(f"[临时派单优先级] {PRIMARY} > {SECONDARY} > {TERTIARY}")
    assert "until 01-02 23:59" in lines[1]

    expired_at = datetime(2030, 1, 2, 23, 59, 59, tzinfo=TZ_EAST)
    state, _, _ = quota.update(path=state_path, providers=THREE_PROVIDERS, now=expired_at)
    assert quota.OVERRIDE_KEY not in state
    assert quota.OVERRIDE_KEY not in quota.load(state_path)
    assert "[临时派单优先级]" not in quota.board(state, now=expired_at)


def test_priority_override_extends_while_exhausted_then_clears_on_reset(tmp_path):
    reset_at = datetime(2030, 1, 8, 9, 10, 22, tzinfo=TZ_EAST)
    state_path = tmp_path / "quota.json"
    quota.save(state_path, _seed_override_state(tertiary_status="exhausted", tertiary_reset=reset_at))

    after_expiry = datetime(2030, 1, 3, 0, 5, tzinfo=TZ_EAST)
    state, blocked, _ = quota.update(path=state_path, providers=THREE_PROVIDERS, now=after_expiry)
    assert blocked is None
    assert quota.OVERRIDE_KEY in state
    assert f"extended until {TERTIARY} reset; original 01-02 23:59" in quota.board(state, now=after_expiry)

    state, _, _ = quota.update(path=state_path, providers=THREE_PROVIDERS, now=reset_at)
    assert state[TERTIARY]["status"] == "ok"
    assert quota.OVERRIDE_KEY not in state
    assert "[临时派单优先级]" not in quota.board(state, now=reset_at)


def test_priority_override_clears_on_verified_user_reset_only(tmp_path):
    base = datetime(2030, 1, 2, 7, 0, tzinfo=TZ_EAST)
    at = base + timedelta(minutes=10)
    state_path = tmp_path / "quota.json"
    quota.save(state_path, _seed_override_state(base, tertiary_status="ok"))

    # Stale timestamp must not clear.
    state, _, _ = quota.update(
        path=state_path,
        providers=THREE_PROVIDERS,
        user=(f"{TERTIARY} 额度已重置。", (base - timedelta(seconds=1)).isoformat()),
        now=at,
    )
    assert quota.OVERRIDE_KEY in state

    # Fresh verified reset declaration clears immediately.
    state, _, _ = quota.update(
        path=state_path,
        providers=THREE_PROVIDERS,
        user=(f"{TERTIARY} 额度已重置。", at.isoformat()),
        now=at,
    )
    assert quota.OVERRIDE_KEY not in state


def test_priority_override_clears_on_rollout_cycle_reset(tmp_path):
    base = datetime(2030, 1, 2, 7, 0, tzinfo=TZ_EAST)
    now = base + timedelta(minutes=5)
    rollouts = tmp_path / "sessions"
    rollouts.mkdir()
    state_path = tmp_path / "quota.json"
    quota.save(state_path, _seed_override_state(base, cycle_resets_at={TERTIARY: 1893600000}))

    # Same cycle preserves override.
    _write_rollout(rollouts, "rollout-a.jsonl", "2030-01-02T00:00:00Z", 1893600000)
    state, _, _ = quota.update(
        path=state_path,
        providers=THREE_PROVIDERS,
        now=now,
        rollout_sessions=rollouts,
        rollout_provider=TERTIARY,
    )
    assert quota.OVERRIDE_KEY in state

    # Newer cycle clears immediately.
    _write_rollout(rollouts, "rollout-b.jsonl", "2030-01-02T00:05:00Z", 1894204800)
    state, _, _ = quota.update(
        path=state_path,
        providers=THREE_PROVIDERS,
        now=now,
        rollout_sessions=rollouts,
        rollout_provider=TERTIARY,
    )
    assert quota.OVERRIDE_KEY not in state

    # Missing baseline pins first observed epoch without false clear, then clears on jump.
    quota.save(state_path, _seed_override_state(base, cycle_resets_at=None))
    state, _, _ = quota.update(
        path=state_path,
        providers=THREE_PROVIDERS,
        now=now,
        rollout_sessions=rollouts,
        rollout_provider=TERTIARY,
    )
    assert quota.OVERRIDE_KEY in state
    assert state[quota.OVERRIDE_KEY]["cycle_resets_at"] == {TERTIARY: 1894204800.0}

    _write_rollout(rollouts, "rollout-c.jsonl", "2030-01-02T00:10:00Z", 1894809600)
    state, _, _ = quota.update(
        path=state_path,
        providers=THREE_PROVIDERS,
        now=now,
        rollout_sessions=rollouts,
        rollout_provider=TERTIARY,
    )
    assert quota.OVERRIDE_KEY not in state


def test_priority_override_clear_when_all_exhausted(monkeypatch, tmp_path):
    base = datetime(2030, 1, 2, 7, 0, tzinfo=TZ_EAST)
    t1 = base + timedelta(minutes=1)
    t2 = base + timedelta(minutes=2)
    state_path = tmp_path / "quota.json"
    quota.save(state_path, _seed_override_state(base))

    # Only primary exhausted keeps override active.
    monkeypatch.setattr(quota, "evidence", lambda *_: ([(PRIMARY, t1, None)], []))
    state, _, _ = quota.update(path=state_path, providers=THREE_PROVIDERS, now=t1)
    assert quota.OVERRIDE_KEY in state

    # Both primary and secondary exhausted clears override immediately.
    monkeypatch.setattr(quota, "evidence", lambda *_: ([(PRIMARY, t1, None), (SECONDARY, t2, None)], []))
    state, _, _ = quota.update(path=state_path, providers=THREE_PROVIDERS, now=t2)
    assert quota.OVERRIDE_KEY not in state


def test_priority_override_validation_rejects_bad_schema(tmp_path):
    base = _seed_override_state()
    bad_cases = [
        {k: v for k, v in _make_override().items() if k != "reason"},
        _make_override() | {"order": []},
        _make_override() | {"expires_at": "2030-01-02T23:59:59"},
        _make_override() | {"reason": "   "},
        _make_override() | {"cycle_resets_at": {TERTIARY: True}},
        _make_override() | {"cycle_resets_at": {TERTIARY: -5}},
        _make_override() | {"extra": 1},
    ]
    for bad in bad_cases:
        path = tmp_path / "bad.json"
        path.write_text(json.dumps(dict(base, priority_override=bad)), encoding="utf-8")
        with pytest.raises(ValueError):
            quota.load(path, providers=THREE_PROVIDERS)


def test_build_override_ttl_hours_25_and_cli_lifecycle(tmp_path, capsys):
    start = datetime(2030, 1, 2, 7, 27, 44, tzinfo=TZ_EAST)
    existing = _make_override(cycle_resets_at={TERTIARY: 1893600000})
    updated = quota.build_override(providers=THREE_PROVIDERS, ttl_hours=25, existing=existing, now=start)
    assert updated["expires_at"] == "2030-01-03T08:27:44+08:00"
    assert updated["cycle_resets_at"] == {TERTIARY: 1893600000}
    assert updated["order"] == existing["order"]
    assert updated["extend_while_exhausted"] == [TERTIARY]
    assert updated["clear_on_reset"] == [TERTIARY]
    assert updated["clear_when_all_exhausted"] == [PRIMARY, SECONDARY]

    with pytest.raises(ValueError):
        quota.build_override(providers=THREE_PROVIDERS, ttl_hours=0, now=start)
    with pytest.raises(ValueError):
        quota.build_override(
            providers=THREE_PROVIDERS,
            ttl_hours=25,
            expires_at="2030-01-03T08:27:44+08:00",
            now=start,
        )

    state_path = tmp_path / "cli-quota.json"
    providers_csv = ",".join(THREE_PROVIDERS)
    assert quota.main(["init", "--state", str(state_path), "--providers", providers_csv]) == 0
    out_init = capsys.readouterr().out
    assert "[实时额度]" in out_init
    assert "[临时派单优先级]" not in out_init

    assert (
        quota.main(
            [
                "set-override",
                "--state",
                str(state_path),
                "--providers",
                providers_csv,
                "--ttl-hours",
                "25",
                "--order",
                f"{PRIMARY},{SECONDARY},{TERTIARY}",
                "--extend-while-exhausted",
                TERTIARY,
                "--clear-on-reset",
                TERTIARY,
                "--clear-when-all-exhausted",
                f"{PRIMARY},{SECONDARY}",
                "--reason",
                "25h synthetic preference",
            ]
        )
        == 0
    )
    out_set = capsys.readouterr().out
    assert "[临时派单优先级]" in out_set
    assert quota.OVERRIDE_KEY in quota.load(state_path, providers=THREE_PROVIDERS)

    assert quota.main(["status", "--state", str(state_path), "--providers", providers_csv]) == 0
    assert "[临时派单优先级]" in capsys.readouterr().out

    assert quota.main(["set-override", "--state", str(state_path), "--providers", providers_csv, "--clear"]) == 0
    out_clear = capsys.readouterr().out
    assert "[临时派单优先级]" not in out_clear
    assert quota.OVERRIDE_KEY not in quota.load(state_path, providers=THREE_PROVIDERS)
