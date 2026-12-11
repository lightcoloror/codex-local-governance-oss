"""Offline tests for v0.2.0 stage-lease orchestration, PreToolUse guard, and visual-coupling gate."""
from __future__ import annotations

import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

import pipeline_lease_guard as lease_guard
import pipeline_orchestrator as orchestrator
import pretooluse_guard as pguard
import visual_coupling_gate as vgate

ROOT = Path(__file__).resolve().parents[1]
ORCH_SCHEMAS = ROOT / "governance_assets" / "orchestration" / "v1" / "schemas"
ORCH_EXAMPLES = ROOT / "examples" / "orchestration"


def _local_refs(value):
    if isinstance(value, dict):
        for k, child in value.items():
            if k == "$ref":
                yield child
            yield from _local_refs(child)
    elif isinstance(value, list):
        for child in value:
            yield from _local_refs(child)


def test_orchestration_schemas_are_valid_and_local_refs_only():
    files = sorted(ORCH_SCHEMAS.glob("*.json"))
    assert [p.name for p in files] == [
        "local-pipeline.schema.v1.json",
        "visual-coupling-spec.schema.v1.json",
    ]
    for p in files:
        schema = json.loads(p.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        assert all(ref.startswith("#") for ref in _local_refs(schema)), p.name


def test_pipeline_end_to_end_human_and_host_agent_lifecycle(tmp_path: Path):
    proj = tmp_path / "run_e2e"
    spec_copy = tmp_path / "pipeline.v1.json"
    shutil.copy2(ORCH_EXAMPLES / "sample-hybrid-pipeline.v1.json", spec_copy)

    # Missing required input fails closed with RC=2
    assert orchestrator.main(
        ["init", "--pipeline", str(spec_copy), "--project-dir", str(proj)]
    ) == 2

    # Valid init succeeds
    assert orchestrator.main(
        [
            "init",
            "--pipeline",
            str(spec_copy),
            "--project-dir",
            str(proj),
            "--input",
            "topic=quarterly-ops",
        ]
    ) == 0
    assert (proj / "_pipeline" / "pipeline.lock.json").is_file()
    dash = (proj / "_pipeline" / "dashboard.html").read_text(encoding="utf-8")
    assert "<script" not in dash.lower()

    # Run stops at human_gate s2 with RC=10 and s1 output produced
    rc_pause = orchestrator.main(["run", "--project-dir", str(proj)])
    assert rc_pause == 10
    prep = json.loads((proj / "artifacts" / "prep.json").read_text(encoding="utf-8"))
    assert prep == {"topic": "quarterly-ops", "ready": True}
    state = json.loads((proj / "_pipeline" / "run_state.json").read_text(encoding="utf-8"))
    assert state["status"] == "AWAITING_HUMAN"

    # Short quote fails closed with RC=2
    assert (
        orchestrator.main(
            ["approve", "--project-dir", str(proj), "--stage", "s2_human_review", "--quote", "ok"]
        )
        == 2
    )

    # Valid verbatim quote approves s2
    assert (
        orchestrator.main(
            [
                "approve",
                "--project-dir",
                str(proj),
                "--stage",
                "s2_human_review",
                "--quote",
                "Confirmed topic quarterly-ops ready",
            ]
        )
        == 0
    )

    # Second run completes s2 and pauses at host_agent s3 with RC=11 + active stage_lease
    rc_host = orchestrator.main(["run", "--project-dir", str(proj)])
    assert rc_host == 11
    lease = json.loads((proj / "_pipeline" / "stage_lease.json").read_text(encoding="utf-8"))
    assert lease["active"] is True
    assert lease["stage_id"] == "s3_host_synthesis"

    # Host writes valid output inside project_dir and submits -> COMPLETED and lease revoked
    final_out = proj / "artifacts" / "final_summary.json"
    final_out.write_text(json.dumps({"summary": "Done", "topic": "quarterly-ops"}), encoding="utf-8")
    assert (
        orchestrator.main(
            [
                "submit-host-output",
                "--project-dir",
                str(proj),
                "--stage",
                "s3_host_synthesis",
                "--output-json",
                str(final_out),
                "--agent-name",
                "test-host",
                "--model-id",
                "unit-model",
            ]
        )
        == 0
    )

    final_state = json.loads((proj / "_pipeline" / "run_state.json").read_text(encoding="utf-8"))
    assert final_state["status"] == "COMPLETED"
    assert final_state["stages"]["s3_host_synthesis"]["status"] == "PASSED"
    revoked_lease = json.loads((proj / "_pipeline" / "stage_lease.json").read_text(encoding="utf-8"))
    assert revoked_lease["active"] is False

    # Re-submitting after completion fails closed because lease is inactive
    assert (
        orchestrator.main(
            [
                "submit-host-output",
                "--project-dir",
                str(proj),
                "--stage",
                "s3_host_synthesis",
                "--output-json",
                str(final_out),
            ]
        )
        == 2
    )


def test_pipeline_tamper_expired_lease_and_path_escape_fail_closed(tmp_path: Path):
    proj = tmp_path / "tamper_proj"
    spec_copy = tmp_path / "pipeline.v1.json"
    spec_obj = json.loads((ORCH_EXAMPLES / "sample-hybrid-pipeline.v1.json").read_text(encoding="utf-8"))
    # Keep single host_agent stage so we hit active lease immediately on run.
    spec_obj["stages"] = [spec_obj["stages"][2]]
    spec_copy.write_text(json.dumps(spec_obj, indent=2), encoding="utf-8")

    assert (
        orchestrator.main(
            [
                "init",
                "--pipeline",
                str(spec_copy),
                "--project-dir",
                str(proj),
                "--input",
                "topic=tamper-check",
            ]
        )
        == 0
    )
    assert orchestrator.main(["run", "--project-dir", str(proj)]) == 11

    valid_out = proj / "artifacts" / "final_summary.json"
    valid_out.parent.mkdir(parents=True, exist_ok=True)
    valid_out.write_text(json.dumps({"ok": True}), encoding="utf-8")

    # 1. Path escape outside project_dir blocked with RC=2
    outside_out = tmp_path / "outside.json"
    outside_out.write_text(json.dumps({"escape": True}), encoding="utf-8")
    assert (
        orchestrator.main(
            [
                "submit-host-output",
                "--project-dir",
                str(proj),
                "--stage",
                "s3_host_synthesis",
                "--output-json",
                "../outside.json",
            ]
        )
        == 2
    )
    assert (
        orchestrator.main(
            [
                "submit-host-output",
                "--project-dir",
                str(proj),
                "--stage",
                "s3_host_synthesis",
                "--output-json",
                str(outside_out),
            ]
        )
        == 2
    )

    # 2. Tampered digest in stage_lease.json blocks submit
    lease_path = proj / "_pipeline" / "stage_lease.json"
    orig_lease = json.loads(lease_path.read_text(encoding="utf-8"))
    bad_digest = dict(orig_lease)
    bad_digest["lease_digest"] = "0" * 64
    lease_path.write_text(json.dumps(bad_digest, indent=2), encoding="utf-8")
    assert (
        orchestrator.main(
            [
                "submit-host-output",
                "--project-dir",
                str(proj),
                "--stage",
                "s3_host_synthesis",
                "--output-json",
                str(valid_out),
            ]
        )
        == 2
    )

    # 3. Expired stage_lease.json blocks submit
    expired = dict(orig_lease)
    expired["expires_at_utc"] = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
    expired["lease_digest"] = lease_guard.compute_lease_digest(expired)
    lease_path.write_text(json.dumps(expired, indent=2), encoding="utf-8")
    assert (
        orchestrator.main(
            [
                "submit-host-output",
                "--project-dir",
                str(proj),
                "--stage",
                "s3_host_synthesis",
                "--output-json",
                str(valid_out),
            ]
        )
        == 2
    )

    # Restore valid lease then tamper locked pipeline spec -> run blocks with RC=2 & TAMPER_DETECTED
    lease_path.write_text(json.dumps(orig_lease, indent=2), encoding="utf-8")
    spec_obj["name"] = "Mutated After Lock"
    spec_copy.write_text(json.dumps(spec_obj, indent=2), encoding="utf-8")
    assert orchestrator.main(["run", "--project-dir", str(proj)]) == 2
    tamper_state = json.loads((proj / "_pipeline" / "run_state.json").read_text(encoding="utf-8"))
    assert tamper_state["status"] == "TAMPER_DETECTED"


def test_pipeline_diff_visual_generates_offline_html(tmp_path: Path):
    old_p = ORCH_EXAMPLES / "sample-hybrid-pipeline.v1.json"
    new_p = tmp_path / "new.json"
    doc = json.loads(old_p.read_text(encoding="utf-8"))
    doc["name"] = "Updated Pipeline Name"
    new_p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    out_html = tmp_path / "diff.html"
    assert orchestrator.main(["diff-visual", "--old", str(old_p), "--new", str(new_p), "--out", str(out_html)]) == 0
    html_text = out_html.read_text(encoding="utf-8")
    assert "<script" not in html_text.lower()
    assert "Updated Pipeline Name" in html_text


def test_pretooluse_guard_rules_lease_and_audited_bypass(tmp_path: Path):
    policy_path = ORCH_EXAMPLES / "pretooluse-policy.synthetic.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    audit_log = tmp_path / "guard-audit.jsonl"

    def eval_cmd(cmd: str, *, lease_root: Path | None = None, is_daemon: bool = False):
        return pguard.evaluate_event(
            event={"toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "IsDaemon": is_daemon}}},
            policy=policy,
            lease_root=lease_root,
            audit_log=audit_log,
        )

    # Bare heavy command denied; wrapped or daemon or --help allowed
    assert eval_cmd("python heavy_runner.py --input a.json")["decision"] == "deny"
    assert eval_cmd("pytest -q")["decision"] == "deny"
    assert eval_cmd("python heavy_runner.py --help")["decision"] == "allow"
    assert eval_cmd("python watchdog_runner.py -- python heavy_runner.py --input a.json")["decision"] == "allow"
    assert eval_cmd("python heavy_runner.py --input a.json", is_daemon=True)["decision"] == "allow"

    # Forbidden flag denied even when wrapped
    res_flag = eval_cmd("python watchdog_runner.py -- python tool.py --skip-all-checks")
    assert res_flag["decision"] == "deny"
    assert res_flag["rule_id"] == "forbid_skip_all_checks"

    # Protected frontdoor script denied without active lease
    res_no_lease = eval_cmd("python watchdog_runner.py -- python deploy_artifact.py --target prod")
    assert res_no_lease["decision"] == "deny"
    assert res_no_lease["rule_id"] == "protect_release_publisher"

    # Short bypass reason denied; valid audited bypass allowed and logged
    assert (
        eval_cmd(
            'python watchdog_runner.py -- python deploy_artifact.py --bypass-pipeline-lease --bypass-reason "bad"'
        )["decision"]
        == "deny"
    )
    res_bypass = eval_cmd(
        'python watchdog_runner.py -- python deploy_artifact.py --bypass-pipeline-lease --bypass-reason "verified emergency hotfix"'
    )
    assert res_bypass["decision"] == "allow"
    assert res_bypass["bypassed"] is True

    # Initialize active host_agent stage lease for s3_host_synthesis -> deploy_artifact.py allowed cleanly
    proj = tmp_path / "guarded_proj"
    spec_copy = tmp_path / "pipe.json"
    spec_obj = json.loads((ORCH_EXAMPLES / "sample-hybrid-pipeline.v1.json").read_text(encoding="utf-8"))
    spec_obj["stages"][2]["allowed_terminal_actions"] = ["submit_summary", "publish_release"]
    spec_copy.write_text(json.dumps(spec_obj, indent=2), encoding="utf-8")
    assert orchestrator.main(["init", "--pipeline", str(spec_copy), "--project-dir", str(proj), "--input", "topic=ops"]) == 0
    assert orchestrator.main(["run", "--project-dir", str(proj)]) == 10
    assert orchestrator.main(["approve", "--project-dir", str(proj), "--stage", "s2_human_review", "--quote", "Approved release stage"]) == 0
    assert orchestrator.main(["run", "--project-dir", str(proj)]) == 11

    res_leased = eval_cmd("python watchdog_runner.py -- python deploy_artifact.py --target staging", lease_root=proj)
    assert res_leased["decision"] == "allow"
    assert res_leased["bypassed"] is False

    # Audit log captured deny + bypassed + allow events
    audit_rows = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(row["decision"] == "bypassed" for row in audit_rows)
    assert any(row["decision"] == "allowed" for row in audit_rows)


def test_visual_coupling_gate_recommend_route_and_validate_spec(tmp_path: Path, capsys):
    routes = ORCH_EXAMPLES / "route-table.synthetic.json"
    spec = ORCH_EXAMPLES / "visual-spec.synthetic.json"

    # Valid route recommendation (match by alias)
    rc, payload = vgate.recommend_route(
        routes_path=routes,
        page_role="roadmap",
        platform="portrait_feed",
        profile="primary",
    )
    assert rc == 0
    assert payload["matched_role"] == "step_roadmap"
    assert payload["primary_route"] == "metaphor-scene"
    assert payload["recommended_styles"] == ["instruction-diagram", "transit-map"]

    # Unknown role fails closed with RC=2
    rc_bad, _ = vgate.recommend_route(
        routes_path=routes,
        page_role="nonexistent_role",
        platform="portrait_feed",
        profile="primary",
    )
    assert rc_bad == 2

    # Valid spec passes CLI
    assert vgate.main(["validate-spec", "--spec", str(spec), "--routes", str(routes)]) == 0
    assert '"status": "pass"' in capsys.readouterr().out

    # Broken anchor_id blocks
    bad_anchor = json.loads(spec.read_text(encoding="utf-8"))
    bad_anchor["pages"][0]["data_claims"][0]["anchor_id"] = "missing_visual"
    p_anchor = tmp_path / "bad_anchor.json"
    p_anchor.write_text(json.dumps(bad_anchor, indent=2), encoding="utf-8")
    rc_a, rep_a = vgate.validate_spec(spec_path=p_anchor, routes_path=routes)
    assert rc_a == 2
    assert any(d["rule_id"] == "GVL-CLAIM-ANCHOR-001" for d in rep_a["diagnostics"])

    # Forbidden cliche icon blocks
    bad_icon = json.loads(spec.read_text(encoding="utf-8"))
    bad_icon["pages"][0]["visual_elements"][1]["icon_id"] = "sparkles"
    p_icon = tmp_path / "bad_icon.json"
    p_icon.write_text(json.dumps(bad_icon, indent=2), encoding="utf-8")
    rc_i, rep_i = vgate.validate_spec(spec_path=p_icon, routes_path=routes)
    assert rc_i == 2
    assert any(d["rule_id"] == "GVL-ICON-001" for d in rep_i["diagnostics"])

    # Low canvas resolution blocks
    bad_canvas = json.loads(spec.read_text(encoding="utf-8"))
    bad_canvas["canvas"]["width"] = 300
    bad_canvas["canvas"]["height"] = 400
    p_canvas = tmp_path / "bad_canvas.json"
    p_canvas.write_text(json.dumps(bad_canvas, indent=2), encoding="utf-8")
    rc_c, rep_c = vgate.validate_spec(spec_path=p_canvas, routes_path=routes)
    assert rc_c == 2
    assert any(d["rule_id"] == "GVL-SCHEMA-001" for d in rep_c["diagnostics"])
