"""Fail-closed SHA-256 pipeline lock and short-lived stage-lease verification."""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import contract_integrity as integrity

PIPELINE_LOCK_SCHEMA = "local-pipeline.lock.v1"
STAGE_LEASE_SCHEMA = "local-pipeline.stage-lease.v1"
LEASE_DIGEST_KEYS = (
    "lease_id",
    "project_dir",
    "stage_id",
    "stage_index",
    "pipeline_sha256",
    "issued_at_utc",
    "expires_at_utc",
    "allowed_terminal_actions",
)


def compute_lease_digest(lease_payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest over bound stage-lease fields."""
    subset = {key: lease_payload.get(key) for key in LEASE_DIGEST_KEYS}
    return hashlib.sha256(integrity.canonical_bytes(subset)).hexdigest()


def write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write formatted UTF-8 JSON to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, path)


def append_audit_event(
    *,
    audit_log: Path | None,
    decision: str,
    rule_id: str,
    action: str,
    project_dir: Path | None = None,
    bypass_reason: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    """Append a structured JSONL governance audit record when an audit path is configured."""
    if audit_log is None:
        return
    record = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "decision": decision,
        "rule_id": rule_id,
        "action": action,
        "project_dir": project_dir.resolve().as_posix() if project_dir is not None else None,
        "bypass_reason": bypass_reason,
        "detail": detail or {},
        "pid": os.getpid(),
    }
    audit_log.parent.mkdir(parents=True, exist_ok=True)
    with audit_log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def issue_stage_lease(
    *,
    project_dir: Path,
    lock: dict[str, Any],
    stage: dict[str, Any],
    stage_index: int,
    ttl_sec: int | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Issue a short-lived signed lease under `<project_dir>/_pipeline/stage_lease.json`."""
    effective_ttl = int(ttl_sec or stage.get("ttl_sec") or 300)
    issued_dt = datetime.now(timezone.utc)
    expires_dt = issued_dt + timedelta(seconds=effective_ttl)
    lease_path = project_dir.resolve() / "_pipeline" / "stage_lease.json"
    payload: dict[str, Any] = {
        "schema_version": STAGE_LEASE_SCHEMA,
        "active": True,
        "lease_id": uuid.uuid4().hex,
        "project_dir": project_dir.resolve().as_posix(),
        "stage_id": stage["id"],
        "stage_index": stage_index,
        "pipeline_sha256": lock["pipeline_sha256"],
        "allowed_terminal_actions": list(stage.get("allowed_terminal_actions") or []),
        "issued_at_utc": issued_dt.isoformat(),
        "expires_at_utc": expires_dt.isoformat(),
    }
    payload["lease_digest"] = compute_lease_digest(payload)
    write_json_atomic(lease_path, payload)
    return lease_path, payload


def revoke_stage_lease(lease_path: Path, outcome: str) -> None:
    """Revoke an existing stage lease so completed or failed runs cannot be replayed."""
    if not lease_path.is_file():
        return
    try:
        payload = json.loads(lease_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            return
    except (OSError, ValueError):
        return
    payload["active"] = False
    payload["revoked_at_utc"] = datetime.now(timezone.utc).isoformat()
    payload["outcome"] = outcome
    write_json_atomic(lease_path, payload)


def _is_human_gate_stage(stage: dict[str, Any]) -> bool:
    worker = stage.get("worker") or {}
    return bool(stage.get("human_gate")) or worker.get("type") == "human_gate"


def _human_gate_min_quote(stage: dict[str, Any], default_min: int) -> int:
    worker = stage.get("worker") or {}
    raw = worker.get("min_quote_length", stage.get("min_quote_length", default_min))
    return max(1, int(raw))


def verify_lock_file(lock: dict[str, Any], project_dir: Path | None = None) -> tuple[bool, str]:
    """Verify locked pipeline spec hash matches on-disk bytes."""
    if not isinstance(lock, dict) or lock.get("schema_version") != PIPELINE_LOCK_SCHEMA:
        return False, "invalid_lock_schema"
    pipeline_rel_or_abs = str(lock.get("pipeline_rel_path") or lock.get("pipeline_path") or "").strip()
    if not pipeline_rel_or_abs:
        return False, "missing_pipeline_path"
    if project_dir is not None and lock.get("pipeline_rel_path"):
        candidate = (project_dir.resolve() / str(lock["pipeline_rel_path"])).resolve()
    else:
        candidate = Path(pipeline_rel_or_abs).resolve()
    if not candidate.is_file():
        return False, f"pipeline_spec_missing:{candidate.name}"
    actual = integrity.sha256_file(candidate)
    if actual != lock.get("pipeline_sha256"):
        return False, "pipeline_sha256_mismatch"
    stages = (lock.get("pipeline") or {}).get("stages")
    if not isinstance(stages, list) or not stages:
        return False, "missing_stages"
    return True, "ok"


def verify_stage_lease(
    *,
    project_dir: Path | None,
    action_id: str | None = None,
    allowed_stage_ids: list[str] | tuple[str, ...] | None = None,
    explicit_lease: Path | None = None,
    bypass_lease: bool = False,
    bypass_reason: str | None = None,
    audit_log: Path | None = None,
    default_min_quote_len: int = 4,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Verify pipeline lock integrity, signed stage lease, expiry, action binding, and prior gates."""

    def _deny(code: str, msg: str, **extra: Any) -> dict[str, Any]:
        append_audit_event(
            audit_log=audit_log,
            decision="blocked",
            rule_id=code,
            action=action_id or "stage_execution",
            project_dir=project_dir,
            detail=extra,
        )
        return {
            "allowed": False,
            "bypassed": False,
            "error_code": code,
            "message": msg,
            **extra,
        }

    if bypass_lease:
        reason = (bypass_reason or "").strip()
        if len(reason) < 6:
            return _deny(
                "pipeline_bypass_reason_required",
                "Bypass requires an explicit reason of at least 6 characters.",
            )
        append_audit_event(
            audit_log=audit_log,
            decision="bypassed",
            rule_id="explicit_audited_bypass",
            action=action_id or "stage_execution",
            project_dir=project_dir,
            bypass_reason=reason,
        )
        return {"allowed": True, "bypassed": True, "project_dir": None}

    if project_dir is None:
        return _deny(
            "pipeline_frontdoor_required",
            "Missing --project-dir containing initialized _pipeline/ state.",
        )

    proj_resolved = project_dir.resolve()
    pipe_dir = proj_resolved / "_pipeline"
    lock_path = pipe_dir / "pipeline.lock.json"
    state_path = pipe_dir / "run_state.json"

    if not lock_path.is_file():
        code = "pipeline_lock_tampered" if state_path.is_file() else "pipeline_frontdoor_required"
        return _deny(code, f"Missing pipeline.lock.json under {pipe_dir.name}.")

    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _deny("pipeline_lock_tampered", f"Unreadable pipeline.lock.json: {exc}")

    lock_ok, lock_reason = verify_lock_file(lock, proj_resolved)
    if not lock_ok:
        return _deny("pipeline_lock_tampered", f"Lock integrity check failed: {lock_reason}")

    if not state_path.is_file():
        return _deny("pipeline_state_invalid", "Missing run_state.json.")

    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _deny("pipeline_state_invalid", f"Unreadable run_state.json: {exc}")

    if (
        not isinstance(state, dict)
        or state.get("pipeline_sha256") != lock["pipeline_sha256"]
        or state.get("status") == "TAMPER_DETECTED"
        or not isinstance(state.get("stages"), dict)
    ):
        return _deny("pipeline_state_invalid", "Run state hash or integrity status is invalid.")

    lease_file = (explicit_lease or (pipe_dir / "stage_lease.json")).resolve()
    if not lease_file.is_file():
        return _deny("pipeline_stage_lease_required", "Missing active stage_lease.json.")

    try:
        lease = json.loads(lease_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _deny("pipeline_stage_lease_invalid", f"Unreadable stage_lease.json: {exc}")

    if not isinstance(lease, dict) or lease.get("schema_version") != STAGE_LEASE_SCHEMA:
        return _deny("pipeline_stage_lease_invalid", "Invalid stage_lease.json schema_version.")
    if lease.get("active") is not True:
        return _deny("pipeline_stage_lease_required", "Stage lease is inactive or revoked.")

    try:
        lease_proj = Path(str(lease.get("project_dir") or "")).resolve()
    except OSError:
        return _deny("pipeline_stage_lease_invalid", "Unresolvable project_dir in stage lease.")

    if (
        lease_proj != proj_resolved
        or lease.get("pipeline_sha256") != lock["pipeline_sha256"]
        or compute_lease_digest(lease) != lease.get("lease_digest")
    ):
        return _deny("pipeline_stage_lease_invalid", "Stage lease binding or digest mismatch.")

    try:
        exp_raw = str(lease.get("expires_at_utc") or "").replace("Z", "+00:00")
        exp_dt = datetime.fromisoformat(exp_raw)
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    except ValueError as exc:
        return _deny("pipeline_stage_lease_invalid", f"Invalid expires_at_utc: {exc}")

    current_dt = now_utc or datetime.now(timezone.utc)
    if current_dt > exp_dt:
        return _deny("pipeline_stage_lease_expired", f"Stage lease expired at {exp_dt.isoformat()}.")

    stages = lock["pipeline"]["stages"]
    stage_idx = lease.get("stage_index")
    if isinstance(stage_idx, bool) or not isinstance(stage_idx, int) or stage_idx < 0 or stage_idx >= len(stages):
        return _deny("pipeline_stage_lease_invalid", "Invalid stage_index in stage lease.")
    stage_def = stages[stage_idx]
    if stage_def.get("id") != lease.get("stage_id"):
        return _deny("pipeline_stage_lease_invalid", "Stage lease stage_id mismatches lock.")

    if allowed_stage_ids is not None and stage_def.get("id") not in allowed_stage_ids:
        return _deny(
            "pipeline_stage_not_allowed",
            f"Active stage '{stage_def.get('id')}' is not in allowed_stage_ids.",
            stage_id=stage_def.get("id"),
        )

    if action_id is not None:
        stage_actions = list(stage_def.get("allowed_terminal_actions") or [])
        lease_actions = list(lease.get("allowed_terminal_actions") or [])
        if action_id not in stage_actions or action_id not in lease_actions:
            return _deny(
                "pipeline_stage_action_not_allowed",
                f"Stage '{stage_def.get('id')}' does not authorize action '{action_id}'.",
                stage_id=stage_def.get("id"),
            )

    stage_states = state["stages"]
    for prev in stages[:stage_idx]:
        prev_id = str(prev.get("id") or "")
        prev_state = stage_states.get(prev_id)
        if not isinstance(prev_state, dict) or prev_state.get("status") != "PASSED":
            return _deny(
                "pipeline_prerequisite_stage_not_passed",
                f"Prerequisite stage '{prev_id}' has not PASSED.",
                missing_stage_id=prev_id,
            )
        if _is_human_gate_stage(prev):
            min_len = _human_gate_min_quote(prev, default_min_quote_len)
            worker = prev.get("worker") or {}
            require_quote = worker.get("require_user_quote", True)
            quote = str(prev_state.get("user_quote") or "").strip()
            if prev_state.get("approved") is not True or (require_quote and len(quote) < min_len):
                return _deny(
                    "pipeline_prerequisite_stage_not_passed",
                    f"Human gate '{prev_id}' lacks approved quote (>= {min_len} chars).",
                    missing_stage_id=prev_id,
                )

    append_audit_event(
        audit_log=audit_log,
        decision="allowed",
        rule_id="stage_lease_verified",
        action=action_id or "stage_execution",
        project_dir=proj_resolved,
        detail={"stage_id": stage_def.get("id"), "lease_id": lease.get("lease_id")},
    )
    return {
        "allowed": True,
        "bypassed": False,
        "project_dir": proj_resolved.as_posix(),
        "stage_id": stage_def.get("id"),
        "stage_index": stage_idx,
        "lease_id": lease.get("lease_id"),
    }
