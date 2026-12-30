from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def scan_repo(tmp_path: Path) -> Path:
    if not shutil.which("git") or not shutil.which("gitleaks"):
        pytest.skip("Git and Gitleaks are required for the scan integration")
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    hook = hooks / "pre-commit"
    shutil.copyfile(ROOT / "examples/git-hooks/pre-commit", hook)
    hook.chmod(0o755)
    subprocess.run(["git", "config", "core.hooksPath", str(hooks)], cwd=tmp_path, check=True)
    return tmp_path


def test_commit_hook_scans_staged_content_only(scan_repo: Path) -> None:
    sample = scan_repo / "demo.txt"
    sample.write_text("public example\n", encoding="utf-8")
    subprocess.run(["git", "add", "demo.txt"], cwd=scan_repo, check=True)
    canary = "gh" + "p_" + hashlib.sha256(b"synthetic scan fixture").hexdigest()[:36]
    sample.write_text(f"candidate = {canary}\n", encoding="utf-8")

    run_hook = ["git", "hook", "run", "pre-commit"]
    clean = subprocess.run(run_hook, cwd=scan_repo, capture_output=True)
    assert clean.returncode == 0

    subprocess.run(["git", "add", "demo.txt"], cwd=scan_repo, check=True)
    blocked = subprocess.run(run_hook, cwd=scan_repo, capture_output=True)
    assert blocked.returncode == 1
    assert canary.encode() not in blocked.stdout + blocked.stderr
