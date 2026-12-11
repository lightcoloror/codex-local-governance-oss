"""Config-driven offline PreToolUse guard for wrapper enforcement, stage-lease front doors, and dangerous-flag blocking."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import contract_integrity as integrity
import pipeline_lease_guard as lease_guard

SEGMENT_SPLIT_RE = re.compile(r"(?:\r?\n|&&|\|\||;)")
BYPASS_FLAG_RE = re.compile(r"(?:^|\s)--bypass-pipeline-lease(?:=|\s|$)")
BYPASS_REASON_RE = re.compile(r"""(?:^|\s)--bypass-reason(?:=|\s+)(?:"([^"]+)"|'([^']+)'|(\S+))""")


def _extract_bypass_reason(segment: str) -> str | None:
    match = BYPASS_REASON_RE.search(segment)
    if not match:
        return None
    for grp in match.groups():
        if grp is not None:
            return grp.strip()
    return None


def _segment_wrapped(segment: str, watchdog_markers: list[str]) -> tuple[bool, str]:
    lowered = segment.lower()
    best_idx = -1
    for marker in watchdog_markers:
        idx = lowered.rfind(marker.lower())
        if idx > best_idx:
            best_idx = idx
    if best_idx == -1:
        return False, segment
    dash_idx = segment.find(" -- ", best_idx)
    if dash_idx != -1:
        return True, segment[dash_idx + 4 :].strip()
    return True, segment


def evaluate_event(
    *,
    event: dict[str, Any],
    policy: dict[str, Any],
    lease_root: Path | None = None,
    audit_log: Path | None = None,
) -> dict[str, Any]:
    """Evaluate a tool invocation event against a declarative PreToolUse policy."""
    if policy.get("schema_version") != "local-pretooluse-policy.v1":
        raise integrity.CapsuleError("POLICY_INVALID", "Unsupported policy schema_version.")

    tool_call = event.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    protected_tools = set(policy.get("protected_tools") or ["run_command"])
    if tool_name not in protected_tools:
        return {"decision": "allow", "rule_id": None, "reason": "tool_not_restricted", "bypassed": False}

    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
    cmd = str(args.get("CommandLine") or "")
    is_daemon = bool(args.get("IsDaemon", False))
    watchdog_markers = list(policy.get("watchdog_markers") or [])

    for raw_seg in SEGMENT_SPLIT_RE.split(cmd):
        seg = raw_seg.strip()
        if not seg:
            continue
        is_wrapped, inner_seg = _segment_wrapped(seg, watchdog_markers)

        # 1. Forbidden dangerous flags always block regardless of wrapper or lease.
        for rule in policy.get("forbidden_flag_rules") or []:
            if re.search(str(rule["pattern"]), inner_seg) or re.search(str(rule["pattern"]), seg):
                rule_id = str(rule["id"])
                reason = str(rule.get("message") or f"Blocked forbidden flag by rule '{rule_id}'.")
                lease_guard.append_audit_event(
                    audit_log=audit_log,
                    decision="deny",
                    rule_id=rule_id,
                    action=inner_seg[:120],
                    project_dir=lease_root,
                )
                return {"decision": "deny", "rule_id": rule_id, "reason": reason, "bypassed": False}

        # 2. Protected frontdoor rules require an active valid lease (matching allowed_stage_ids) or audited bypass.
        for rule in policy.get("protected_frontdoor_rules") or []:
            if not re.search(str(rule["pattern"]), inner_seg):
                continue
            rule_id = str(rule["id"])
            action_id = str(rule.get("action_id") or rule_id)
            allowed_stages = list(rule.get("allowed_stage_ids") or []) or None
            min_reason_len = max(6, int(rule.get("min_bypass_reason_len", 6)))

            has_bypass = bool(BYPASS_FLAG_RE.search(seg))
            bypass_reason = _extract_bypass_reason(seg) if has_bypass else None
            if has_bypass:
                if not bypass_reason or len(bypass_reason) < min_reason_len:
                    reason = f"Rule '{rule_id}': --bypass-pipeline-lease requires --bypass-reason (>= {min_reason_len} chars)."
                    lease_guard.append_audit_event(
                        audit_log=audit_log,
                        decision="deny",
                        rule_id=rule_id,
                        action=action_id,
                        project_dir=lease_root,
                    )
                    return {"decision": "deny", "rule_id": rule_id, "reason": reason, "bypassed": False}
                lease_guard.append_audit_event(
                    audit_log=audit_log,
                    decision="bypassed",
                    rule_id=rule_id,
                    action=action_id,
                    project_dir=lease_root,
                    bypass_reason=bypass_reason,
                )
                return {
                    "decision": "allow",
                    "rule_id": rule_id,
                    "reason": f"Audited bypass granted for '{action_id}'.",
                    "bypassed": True,
                }

            lease_check = lease_guard.verify_stage_lease(
                project_dir=lease_root,
                action_id=action_id,
                allowed_stage_ids=allowed_stages,
                audit_log=audit_log,
            )
            if not lease_check["allowed"]:
                return {
                    "decision": "deny",
                    "rule_id": rule_id,
                    "reason": f"Protected action '{action_id}' denied ({lease_check['error_code']}): {lease_check['message']}",
                    "bypassed": False,
                }

        # 3. Heavy commands require watchdog wrapper prefix unless exempt or daemon.
        if not is_daemon and not is_wrapped:
            for rule in policy.get("require_wrapper_rules") or []:
                allow_if = rule.get("allow_if_pattern")
                if allow_if and re.search(str(allow_if), seg):
                    continue
                if re.search(str(rule["pattern"]), seg):
                    rule_id = str(rule["id"])
                    reason = str(rule.get("message") or f"Unwrapped command blocked by rule '{rule_id}'.")
                    lease_guard.append_audit_event(
                        audit_log=audit_log,
                        decision="deny",
                        rule_id=rule_id,
                        action=seg[:120],
                        project_dir=lease_root,
                    )
                    return {"decision": "deny", "rule_id": rule_id, "reason": reason, "bypassed": False}

    return {"decision": "allow", "rule_id": None, "reason": "ok", "bypassed": False}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--policy", required=True, type=Path, help="Declarative PreToolUse policy JSON")
    p.add_argument("--event-file", type=Path, default=None, help="Event payload JSON (defaults to stdin)")
    p.add_argument("--lease-root", type=Path, default=None, help="Project dir holding _pipeline/stage_lease.json")
    p.add_argument("--audit-log", type=Path, default=None, help="Optional JSONL audit log path")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        policy = integrity.load_json(args.policy, error_code="POLICY_INVALID")
        if args.event_file is not None:
            event = integrity.load_json(args.event_file, error_code="EVENT_INVALID")
        else:
            raw = sys.stdin.read()
            event = json.loads(raw) if raw.strip() else {}
            if not isinstance(event, dict):
                raise integrity.CapsuleError("EVENT_INVALID", "Stdin event payload must be an object.")
        res = evaluate_event(
            event=event,
            policy=policy,
            lease_root=args.lease_root,
            audit_log=args.audit_log,
        )
    except integrity.CapsuleError as exc:
        print(json.dumps({"decision": "deny", "error": exc.code, "reason": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
