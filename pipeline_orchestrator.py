"""Offline declarative pipeline orchestrator with SHA-256 lock, stage leases, human gates, and host-agent handoffs."""
from __future__ import annotations

import argparse
import difflib
import html
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry

import contract_integrity as integrity
import pipeline_lease_guard as lease_guard

TEMPLATE_TOKEN_RE = re.compile(r"\{(project_dir|stage_id|stage_lease_path|inputs\.[a-z][a-z0-9_]*)\}")


def default_schema_path() -> Path:
    return Path(
        str(
            resources.files("governance_assets").joinpath(
                "orchestration/v1/schemas/local-pipeline.schema.v1.json"
            )
        )
    )


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_pipeline_doc(pipeline_path: Path) -> dict[str, Any]:
    raw = pipeline_path.read_text(encoding="utf-8")
    suffix = pipeline_path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise integrity.CapsuleError(
                "YAML_PARSER_UNAVAILABLE",
                "YAML pipeline files require PyYAML; use JSON specs or install PyYAML.",
            ) from exc
        data = yaml.safe_load(raw)
    else:
        data = json.loads(raw)
    if not isinstance(data, dict):
        raise integrity.CapsuleError("SCHEMA_INVALID", f"Pipeline root must be an object: {pipeline_path.name}")
    return data


def _parse_cli_inputs(raw_items: list[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_items or []:
        if "=" not in item:
            raise integrity.CapsuleError("INVALID_INPUT", f"Expected KEY=VALUE input syntax: {item}")
        k, v = item.split("=", 1)
        key = k.strip()
        if not key:
            raise integrity.CapsuleError("INVALID_INPUT", f"Empty input key in: {item}")
        parsed[key] = v
    return parsed


def _render_template(
    template: str,
    *,
    project_dir: Path,
    stage_id: str,
    lease_path: Path | None,
    inputs: dict[str, str],
) -> str:
    def _replace(match: re.Match[str]) -> str:
        token = match.group(1)
        if token == "project_dir":
            return project_dir.resolve().as_posix()
        if token == "stage_id":
            return stage_id
        if token == "stage_lease_path":
            return lease_path.resolve().as_posix() if lease_path is not None else ""
        if token.startswith("inputs."):
            key = token.split(".", 1)[1]
            if key not in inputs:
                raise integrity.CapsuleError("MISSING_INPUT", f"Template references missing input '{key}'.")
            return inputs[key]
        return match.group(0)

    return TEMPLATE_TOKEN_RE.sub(_replace, template)


def validate_pipeline_file(pipeline_path: Path, schema_path: Path | None = None) -> dict[str, Any]:
    resolved_schema = (schema_path or default_schema_path()).resolve()
    schema = integrity.load_json(resolved_schema)
    Draft202012Validator.check_schema(schema)
    data = _load_pipeline_doc(pipeline_path)
    errors = list(
        Draft202012Validator(schema, registry=Registry(), format_checker=FormatChecker()).iter_errors(data)
    )
    if errors:
        first = errors[0]
        loc = "/".join(str(part) for part in first.absolute_path) or "$"
        raise integrity.CapsuleError("SCHEMA_INVALID", f"{resolved_schema.name}:{loc}:{first.message}")

    seen_ids: set[str] = set()
    for stage in data["stages"]:
        sid = stage["id"]
        if sid in seen_ids:
            raise integrity.CapsuleError("DUPLICATE_STAGE_ID", f"Duplicate stage id: {sid}")
        seen_ids.add(sid)
    return data


def _resolve_project_output(project_dir: Path, raw_path: str) -> Path:
    proj_resolved = project_dir.resolve()
    candidate = Path(raw_path)
    if candidate.is_absolute():
        resolved = candidate.resolve()
        try:
            resolved.relative_to(proj_resolved)
        except ValueError as exc:
            raise integrity.CapsuleError("OUTPUT_PATH_VIOLATION", f"Output escapes project root: {raw_path}") from exc
        return resolved
    return integrity._resolve_inside(proj_resolved, raw_path, "OUTPUT_PATH_VIOLATION")


def _stage_kind(stage: dict[str, Any]) -> str:
    return str((stage.get("worker") or {}).get("type") or "")


def render_dashboard(lock: dict[str, Any], state: dict[str, Any], out_html: Path) -> None:
    """Render an offline, script-free static HTML pipeline DAG and status dashboard."""
    pipeline = lock["pipeline"]
    stages = pipeline["stages"]
    stage_states = state.get("stages", {})
    colors = {
        "PASSED": ("#15803d", "#dcfce7"),
        "COMPLETED": ("#15803d", "#dcfce7"),
        "AWAITING_HUMAN": ("#b45309", "#fef3c7"),
        "AWAITING_HOST_AGENT": ("#4338ca", "#e0e7ff"),
        "APPROVED_PENDING_RESUME": ("#0369a1", "#e0f2fe"),
        "FAILED": ("#b91c1c", "#fee2e2"),
        "TAMPER_DETECTED": ("#7f1d1d", "#fecaca"),
        "PENDING": ("#475569", "#f1f5f9"),
    }

    node_w, gap_x, pad_x = 180, 26, 16
    svg_w = pad_x * 2 + len(stages) * node_w + max(0, len(stages) - 1) * gap_x
    svg = [f'<svg width="100%" viewBox="0 0 {svg_w} 110">']
    cards: list[str] = []

    for i, st in enumerate(stages):
        sid = st["id"]
        info = stage_states.get(sid, {"status": "PENDING"})
        st_status = str(info.get("status", "PENDING"))
        fg, bg = colors.get(st_status, ("#334155", "#f8fafc"))
        x = pad_x + i * (node_w + gap_x)
        if i > 0:
            x0 = x - gap_x
            svg.append(
                f'<line x1="{x0}" y1="54" x2="{x}" y2="54" stroke="#94a3b8" stroke-width="2"/>'
                f'<polygon points="{x-6},49 {x},54 {x-6},59" fill="#94a3b8"/>'
            )
        svg.append(
            f'<rect x="{x}" y="10" width="{node_w}" height="88" rx="8" fill="{bg}" stroke="{fg}" stroke-width="1.8"/>'
            f'<text x="{x+10}" y="32" font-size="11.5" font-weight="700" fill="#0f172a">{html.escape(sid)}</text>'
            f'<text x="{x+10}" y="52" font-size="10.5" fill="#334155">{html.escape(_stage_kind(st))}</text>'
            f'<text x="{x+10}" y="72" font-size="10.5" font-weight="700" fill="{fg}">{html.escape(st_status)}</text>'
        )
        cards.append(
            f'<div class="card"><h4>{i+1}. {html.escape(st["title"])} '
            f'<span class="badge" style="color:{fg};background:{bg}">{html.escape(st_status)}</span></h4>'
            f'<p><b>ID:</b> <code>{html.escape(sid)}</code> | <b>Owner:</b> {html.escape(st["owner"])}</p>'
            f'<p><b>Worker:</b> {html.escape(_stage_kind(st))} | <b>Duration:</b> {info.get("duration_sec", "-")}s</p></div>'
        )
    svg.append("</svg>")

    overall = str(state.get("status", "INITIALIZED"))
    ofg, obg = colors.get(overall, ("#334155", "#f8fafc"))
    doc = (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<title>{html.escape(pipeline["name"])}</title>'
        f'<style>body{{font-family:system-ui,sans-serif;margin:20px;color:#0f172a;background:#f8fafc}}'
        f'.wrap{{max-width:1080px;margin:auto;background:#fff;padding:20px;border-radius:10px;border:1px solid #e2e8f0}}'
        f'.badge{{padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:700}}'
        f'.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-top:14px}}'
        f'.card{{border:1px solid #e2e8f0;border-radius:8px;padding:12px}}</style></head><body>'
        f'<div class="wrap"><h2>{html.escape(pipeline["name"])} '
        f'<span class="badge" style="color:{ofg};background:{obg}">{html.escape(overall)}</span></h2>'
        f'<p>Version: <code>{html.escape(pipeline["pipeline_version"])}</code> | '
        f'Lock SHA-256: <code>{lock["pipeline_sha256"][:16]}...</code></p>'
        f'<div>{"".join(svg)}</div><div class="grid">{"".join(cards)}</div></div></body></html>'
    )
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(doc, encoding="utf-8")


def _save_state(pipe_dir: Path, lock: dict[str, Any], state: dict[str, Any]) -> None:
    state["updated_at_utc"] = _utc_now()
    lease_guard.write_json_atomic(pipe_dir / "run_state.json", state)
    render_dashboard(lock, state, pipe_dir / "dashboard.html")


def init_pipeline(
    *,
    pipeline_path: Path,
    project_dir: Path,
    inputs: dict[str, str] | None = None,
    schema_path: Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    proj_resolved = project_dir.resolve()
    pipe_dir = proj_resolved / "_pipeline"
    lock_path = pipe_dir / "pipeline.lock.json"
    state_path = pipe_dir / "run_state.json"
    if state_path.exists() and not force:
        raise integrity.CapsuleError("ALREADY_INITIALIZED", f"Run state already exists in {pipe_dir}")

    resolved_pipeline = pipeline_path.resolve()
    data = validate_pipeline_file(resolved_pipeline, schema_path=schema_path)
    provided_inputs = dict(inputs or {})
    missing = [k for k in (data.get("required_inputs") or []) if not str(provided_inputs.get(k) or "").strip()]
    if missing:
        raise integrity.CapsuleError("MISSING_REQUIRED_INPUTS", ",".join(missing))

    try:
        rel_pipeline = resolved_pipeline.relative_to(proj_resolved).as_posix()
    except ValueError:
        rel_pipeline = None

    lock = {
        "schema_version": lease_guard.PIPELINE_LOCK_SCHEMA,
        "locked_at_utc": _utc_now(),
        "pipeline_path": resolved_pipeline.as_posix(),
        "pipeline_rel_path": rel_pipeline,
        "pipeline_sha256": integrity.sha256_file(resolved_pipeline),
        "inputs": provided_inputs,
        "pipeline": data,
    }
    state = {
        "schema_version": "local-pipeline.state.v1",
        "status": "INITIALIZED",
        "domain": str(data.get("domain") or "generic"),
        "project_dir": proj_resolved.as_posix(),
        "pipeline_sha256": lock["pipeline_sha256"],
        "inputs": provided_inputs,
        "stages": {
            st["id"]: {"status": "PENDING", "attempts": 0}
            for st in data["stages"]
        },
        "events": [{"at": _utc_now(), "event": "INITIALIZED", "pipeline_sha256": lock["pipeline_sha256"]}],
    }
    lease_guard.write_json_atomic(lock_path, lock)
    _save_state(pipe_dir, lock, state)
    return {
        "initialized": True,
        "project_dir": proj_resolved.as_posix(),
        "lock_path": lock_path.as_posix(),
        "state_path": state_path.as_posix(),
        "dashboard_html": (pipe_dir / "dashboard.html").as_posix(),
        "pipeline_sha256": lock["pipeline_sha256"],
    }


def approve_stage(
    *,
    project_dir: Path,
    stage_id: str,
    quote: str,
) -> dict[str, Any]:
    proj_resolved = project_dir.resolve()
    pipe_dir = proj_resolved / "_pipeline"
    lock_path = pipe_dir / "pipeline.lock.json"
    state_path = pipe_dir / "run_state.json"
    lock = integrity.load_json(lock_path, error_code="PIPELINE_LOCK_TAMPERED")
    state = integrity.load_json(state_path, error_code="PIPELINE_STATE_INVALID")

    stages = {st["id"]: st for st in (lock.get("pipeline") or {}).get("stages") or []}
    if stage_id not in stages or stage_id not in state.get("stages", {}):
        raise integrity.CapsuleError("UNKNOWN_STAGE", f"Unknown stage '{stage_id}'.")
    stage_def = stages[stage_id]
    if _stage_kind(stage_def) != "human_gate":
        raise integrity.CapsuleError("NOT_HUMAN_GATE", f"Stage '{stage_id}' is not a human_gate stage.")

    worker = stage_def["worker"]
    min_len = int(worker.get("min_quote_length", 4))
    cleaned_quote = quote.strip()
    if worker.get("require_user_quote", True) and len(cleaned_quote) < min_len:
        raise integrity.CapsuleError(
            "USER_QUOTE_TOO_SHORT",
            f"Approval quote must be at least {min_len} characters.",
        )

    st_state = state["stages"][stage_id]
    st_state["approved"] = True
    st_state["user_quote"] = cleaned_quote
    st_state["approved_at_utc"] = _utc_now()
    st_state["status"] = "APPROVED_PENDING_RESUME"
    state["events"].append({"at": _utc_now(), "stage": stage_id, "event": "HUMAN_APPROVED", "user_quote": cleaned_quote})
    _save_state(pipe_dir, lock, state)
    return {"approved": True, "stage": stage_id, "user_quote": cleaned_quote}


def submit_host_output(
    *,
    project_dir: Path,
    stage_id: str,
    output_json: Path,
    agent_name: str = "host-agent",
    model_id: str = "unspecified",
    audit_log: Path | None = None,
) -> dict[str, Any]:
    proj_resolved = project_dir.resolve()
    pipe_dir = proj_resolved / "_pipeline"
    lock = integrity.load_json(pipe_dir / "pipeline.lock.json", error_code="PIPELINE_LOCK_TAMPERED")
    state = integrity.load_json(pipe_dir / "run_state.json", error_code="PIPELINE_STATE_INVALID")

    stages = lock["pipeline"]["stages"]
    stage_map = {st["id"]: st for st in stages}
    if stage_id not in stage_map:
        raise integrity.CapsuleError("UNKNOWN_STAGE", f"Unknown stage '{stage_id}'.")
    stage_def = stage_map[stage_id]
    if _stage_kind(stage_def) != "host_agent":
        raise integrity.CapsuleError("NOT_HOST_AGENT_STAGE", f"Stage '{stage_id}' is not a host_agent stage.")

    # Resolve output path safely INSIDE project_dir BEFORE committing.
    raw_out = output_json.as_posix()
    resolved_out = _resolve_project_output(proj_resolved, raw_out)
    if not resolved_out.is_file():
        raise integrity.CapsuleError("HOST_OUTPUT_MISSING", f"Missing host output JSON: {resolved_out.name}")
    payload = integrity.load_json(resolved_out, error_code="HOST_OUTPUT_INVALID_JSON")

    lease_res = lease_guard.verify_stage_lease(
        project_dir=proj_resolved,
        allowed_stage_ids=[stage_id],
        audit_log=audit_log,
    )
    if not lease_res["allowed"]:
        raise integrity.CapsuleError(
            str(lease_res["error_code"]).upper(),
            str(lease_res["message"]),
        )

    for declared_out in stage_def.get("outputs") or []:
        out_p = _resolve_project_output(proj_resolved, declared_out)
        if not out_p.is_file():
            raise integrity.CapsuleError("STAGE_OUTPUT_MISSING", f"Missing declared output: {declared_out}")

    st_state = state["stages"][stage_id]
    st_state["status"] = "PASSED"
    st_state["host_output_rel"] = resolved_out.relative_to(proj_resolved).as_posix()
    st_state["host_output_sha256"] = integrity.sha256_file(resolved_out)
    st_state["agent_name"] = agent_name
    st_state["model_id"] = model_id
    st_state["completed_at_utc"] = _utc_now()
    state["events"].append(
        {
            "at": _utc_now(),
            "stage": stage_id,
            "event": "HOST_AGENT_OUTPUT_SUBMITTED",
            "agent_name": agent_name,
            "output_rel": st_state["host_output_rel"],
        }
    )

    lease_guard.revoke_stage_lease(pipe_dir / "stage_lease.json", "PASSED")
    all_passed = all(state["stages"].get(st["id"], {}).get("status") == "PASSED" for st in stages)
    if all_passed:
        state["status"] = "COMPLETED"
    _save_state(pipe_dir, lock, state)
    return {
        "status": state["status"],
        "stage": stage_id,
        "output_rel": st_state["host_output_rel"],
        "output_sha256": st_state["host_output_sha256"],
        "payload_keys": sorted(payload.keys()),
    }


def run_pipeline(
    *,
    project_dir: Path,
    audit_log: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    proj_resolved = project_dir.resolve()
    pipe_dir = proj_resolved / "_pipeline"
    lock_path = pipe_dir / "pipeline.lock.json"
    state_path = pipe_dir / "run_state.json"

    lock = integrity.load_json(lock_path, error_code="PIPELINE_LOCK_TAMPERED")
    state = integrity.load_json(state_path, error_code="PIPELINE_STATE_INVALID")
    inputs = {str(k): str(v) for k, v in (lock.get("inputs") or {}).items()}
    state["status"] = "RUNNING"

    stages = lock["pipeline"]["stages"]
    for idx, stage in enumerate(stages):
        sid = stage["id"]
        lock_ok, reason = lease_guard.verify_lock_file(lock, proj_resolved)
        if not lock_ok:
            state["status"] = "TAMPER_DETECTED"
            state["stages"].setdefault(sid, {})["status"] = "TAMPER_DETECTED"
            state["events"].append({"at": _utc_now(), "stage": sid, "event": "TAMPER_DETECTED", "detail": reason})
            _save_state(pipe_dir, lock, state)
            return 2, {"status": "TAMPER_DETECTED", "stage": sid, "detail": reason}

        st_state = state["stages"].setdefault(sid, {"status": "PENDING", "attempts": 0})
        if st_state.get("status") == "PASSED":
            continue

        worker = stage["worker"]
        wtype = worker["type"]

        if wtype == "human_gate":
            min_len = int(worker.get("min_quote_length", 4))
            quote = str(st_state.get("user_quote") or "").strip()
            req_quote = worker.get("require_user_quote", True)
            if st_state.get("approved") is True and (not req_quote or len(quote) >= min_len):
                st_state["status"] = "PASSED"
                st_state["duration_sec"] = 0.0
                state["events"].append({"at": _utc_now(), "stage": sid, "event": "HUMAN_GATE_PASSED"})
                _save_state(pipe_dir, lock, state)
                continue
            rendered_prompt = _render_template(
                worker["prompt"],
                project_dir=proj_resolved,
                stage_id=sid,
                lease_path=None,
                inputs=inputs,
            )
            st_state["status"] = "AWAITING_HUMAN"
            state["status"] = "AWAITING_HUMAN"
            state["events"].append({"at": _utc_now(), "stage": sid, "event": "AWAITING_HUMAN", "prompt": rendered_prompt})
            _save_state(pipe_dir, lock, state)
            return 10, {
                "status": "AWAITING_HUMAN",
                "stage": sid,
                "prompt": rendered_prompt,
            }

        lease_path, _ = lease_guard.issue_stage_lease(
            project_dir=proj_resolved,
            lock=lock,
            stage=stage,
            stage_index=idx,
            ttl_sec=stage.get("ttl_sec"),
        )
        t0 = time.perf_counter()

        if wtype == "host_agent":
            st_state["attempts"] = int(st_state.get("attempts", 0)) + 1
            prompt = _render_template(
                worker["prompt_template"],
                project_dir=proj_resolved,
                stage_id=sid,
                lease_path=lease_path,
                inputs=inputs,
            )
            ev_paths = [
                _render_template(p, project_dir=proj_resolved, stage_id=sid, lease_path=lease_path, inputs=inputs)
                for p in (worker.get("evidence_paths") or [])
            ]
            st_state["status"] = "AWAITING_HOST_AGENT"
            state["status"] = "AWAITING_HOST_AGENT"
            state["events"].append(
                {
                    "at": _utc_now(),
                    "stage": sid,
                    "event": "AWAITING_HOST_AGENT",
                    "lease_path": lease_path.as_posix(),
                }
            )
            _save_state(pipe_dir, lock, state)
            return 11, {
                "status": "AWAITING_HOST_AGENT",
                "stage": sid,
                "project_dir": proj_resolved.as_posix(),
                "stage_lease_path": lease_path.as_posix(),
                "allowed_terminal_actions": list(stage.get("allowed_terminal_actions") or []),
                "prompt": prompt,
                "evidence_paths": ev_paths,
            }

        passed = False
        error_detail = ""
        try:
            st_state["attempts"] = int(st_state.get("attempts", 0)) + 1
            argv = [
                _render_template(part, project_dir=proj_resolved, stage_id=sid, lease_path=lease_path, inputs=inputs)
                for part in worker["argv"]
            ]
            if argv[0] == "python":
                argv[0] = sys.executable
            proc = subprocess.run(
                argv,
                cwd=str(proj_resolved),
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=int(stage.get("ttl_sec") or 300),
                check=False,
            )
            if proc.returncode != 0:
                error_detail = (proc.stderr or proc.stdout).strip()[:400] or f"rc_{proc.returncode}"
            else:
                for rel_out in stage.get("outputs") or []:
                    resolved_out = _resolve_project_output(proj_resolved, rel_out)
                    if not resolved_out.is_file():
                        raise integrity.CapsuleError("STAGE_OUTPUT_MISSING", f"Declared output missing: {rel_out}")
                passed = True
        except Exception as exc:
            error_detail = str(exc)
        finally:
            lease_guard.revoke_stage_lease(lease_path, "PASSED" if passed else "FAILED")

        st_state["duration_sec"] = round(time.perf_counter() - t0, 3)
        if not passed:
            st_state["status"] = "FAILED"
            state["status"] = "FAILED"
            state["events"].append({"at": _utc_now(), "stage": sid, "event": "FAILED", "detail": error_detail[:240]})
            _save_state(pipe_dir, lock, state)
            return 2, {"status": "FAILED", "stage": sid, "detail": error_detail}

        st_state["status"] = "PASSED"
        state["events"].append({"at": _utc_now(), "stage": sid, "event": "PASSED"})
        _save_state(pipe_dir, lock, state)
        lease_guard.append_audit_event(
            audit_log=audit_log,
            decision="completed_stage",
            rule_id="command_stage_passed",
            action=sid,
            project_dir=proj_resolved,
        )

    state["status"] = "COMPLETED"
    _save_state(pipe_dir, lock, state)
    return 0, {
        "status": "COMPLETED",
        "stages": {k: v["status"] for k, v in state["stages"].items()},
    }


def diff_visual(old_path: Path, new_path: Path, out_html: Path) -> dict[str, Any]:
    old_lines = old_path.read_text(encoding="utf-8").splitlines()
    new_lines = new_path.read_text(encoding="utf-8").splitlines()
    diff = list(difflib.unified_diff(old_lines, new_lines, fromfile=old_path.name, tofile=new_path.name, lineterm=""))
    added = sum(1 for ln in diff if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff if ln.startswith("-") and not ln.startswith("---"))
    rows = []
    for ln in diff:
        cls = "add" if ln.startswith("+") and not ln.startswith("+++") else "del" if ln.startswith("-") and not ln.startswith("---") else "ctx"
        rows.append(f'<div class="line {cls}">{html.escape(ln)}</div>')
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Pipeline Diff</title>'
        f'<style>body{{font-family:system-ui,sans-serif;margin:20px;background:#f8fafc}}'
        f'.line{{font-family:monospace;white-space:pre-wrap;padding:2px 6px}}'
        f'.add{{background:#dcfce7;color:#14532d}}.del{{background:#fee2e2;color:#7f1d1d}}.ctx{{color:#475569}}</style>'
        f'</head><body><h3>Pipeline Diff (+{added} / -{removed})</h3><div>{"".join(rows)}</div></body></html>',
        encoding="utf-8",
    )
    return {"diff_html": out_html.as_posix(), "added_lines": added, "removed_lines": removed}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("validate")
    v.add_argument("--pipeline", required=True, type=Path)
    v.add_argument("--schema", type=Path, default=None)

    ini = sub.add_parser("init")
    ini.add_argument("--pipeline", required=True, type=Path)
    ini.add_argument("--project-dir", required=True, type=Path)
    ini.add_argument("--schema", type=Path, default=None)
    ini.add_argument("--input", action="append", default=[])
    ini.add_argument("--force", action="store_true")

    rn = sub.add_parser("run")
    rn.add_argument("--project-dir", required=True, type=Path)
    rn.add_argument("--audit-log", type=Path, default=None)

    ap = sub.add_parser("approve")
    ap.add_argument("--project-dir", type=Path, default=None)
    ap.add_argument("--state", type=Path, default=None)
    ap.add_argument("--stage", required=True)
    ap.add_argument("--quote", "--user-quote", dest="quote", required=True)

    sub_host = sub.add_parser("submit-host-output")
    sub_host.add_argument("--project-dir", required=True, type=Path)
    sub_host.add_argument("--stage", required=True)
    sub_host.add_argument("--output-json", required=True, type=Path)
    sub_host.add_argument("--agent-name", default="host-agent")
    sub_host.add_argument("--model-id", default="unspecified")
    sub_host.add_argument("--audit-log", type=Path, default=None)

    st = sub.add_parser("status")
    st.add_argument("--project-dir", required=True, type=Path)

    df = sub.add_parser("diff-visual")
    df.add_argument("--old", required=True, type=Path)
    df.add_argument("--new", required=True, type=Path)
    df.add_argument("--out", required=True, type=Path)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "validate":
            data = validate_pipeline_file(args.pipeline, schema_path=args.schema)
            print(json.dumps({"valid": True, "stages": [s["id"] for s in data["stages"]]}, ensure_ascii=False))
            return 0
        if args.cmd == "init":
            inputs = _parse_cli_inputs(args.input)
            res = init_pipeline(
                pipeline_path=args.pipeline,
                project_dir=args.project_dir,
                inputs=inputs,
                schema_path=args.schema,
                force=args.force,
            )
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "run":
            rc, res = run_pipeline(project_dir=args.project_dir, audit_log=args.audit_log)
            print(json.dumps(res, ensure_ascii=False))
            return rc
        if args.cmd == "approve":
            if args.project_dir is not None:
                proj = args.project_dir
            elif args.state is not None and args.state.parent.name == "_pipeline":
                proj = args.state.parent.parent
            else:
                raise integrity.CapsuleError("PROJECT_DIR_REQUIRED", "Provide --project-dir or _pipeline/run_state.json")
            res = approve_stage(project_dir=proj, stage_id=args.stage, quote=args.quote)
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "submit-host-output":
            res = submit_host_output(
                project_dir=args.project_dir,
                stage_id=args.stage,
                output_json=args.output_json,
                agent_name=args.agent_name,
                model_id=args.model_id,
                audit_log=args.audit_log,
            )
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "status":
            pipe_dir = args.project_dir.resolve() / "_pipeline"
            state = integrity.load_json(pipe_dir / "run_state.json", error_code="PIPELINE_STATE_INVALID")
            lease_active = False
            lease_path = pipe_dir / "stage_lease.json"
            if lease_path.is_file():
                lease_active = bool(integrity.load_json(lease_path).get("active"))
            print(
                json.dumps(
                    {
                        "status": state.get("status"),
                        "stages": {k: v.get("status") for k, v in state.get("stages", {}).items()},
                        "lease_active": lease_active,
                    },
                    ensure_ascii=False,
                )
            )
            return 0
        if args.cmd == "diff-visual":
            res = diff_visual(args.old, args.new, args.out)
            print(json.dumps(res, ensure_ascii=False))
            return 0
    except integrity.CapsuleError as exc:
        print(json.dumps({"status": "blocked", "error": exc.code, "detail": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    except Exception as exc:
        print(json.dumps({"status": "blocked", "error": "UNEXPECTED_ERROR", "detail": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
