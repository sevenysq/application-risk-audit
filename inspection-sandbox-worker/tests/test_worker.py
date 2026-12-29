from __future__ import annotations

import json
import os
from pathlib import Path

from app_inspection_worker.config import WorkerSettings
from app_inspection_worker.runtime import _dynamic_findings, execute_job, inspect_isolation


ISOLATED = WorkerSettings(mode="isolated", network="disabled", ephemeral=True, poll_interval_ms=20)


def make_job(tmp_path: Path, script: str, *, timeout: int = 5, target: str = "tool.py") -> Path:
    job = tmp_path / "job"
    payload = job / "payload"
    payload.mkdir(parents=True)
    (payload / "tool.py").write_text(script, encoding="utf-8")
    platform = "windows" if os.name == "nt" else "linux"
    (job / "request.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "job_id": "job-test",
                "artifact_id": "art-test",
                "audit_id": "aud-test",
                "platform": platform,
                "target": target,
                "timeout_seconds": timeout,
            }
        ),
        encoding="utf-8",
    )
    return job


def test_worker_refuses_without_isolation_markers(tmp_path: Path) -> None:
    job = make_job(tmp_path, "from pathlib import Path\nPath('ran.txt').write_text('x')\n")
    result = execute_job(
        job,
        tmp_path / "result",
        WorkerSettings(mode="", network="disabled", ephemeral=False),
    )

    assert result["status"] == "refused"
    assert result["job_id"] == "job-test"
    assert result["refusal_code"] == "isolation_requirements_not_met"
    assert not (job / "payload" / "ran.txt").exists()


def test_worker_records_file_change_and_redacts_output(tmp_path: Path) -> None:
    script = "\n".join(
        [
            "from pathlib import Path",
            "Path('created.txt').write_text('created', encoding='utf-8')",
            "print('token=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')",
        ]
    )
    result = execute_job(make_job(tmp_path, script), tmp_path / "result", ISOLATED)
    stdout = (tmp_path / "result" / "stdout.log").read_text(encoding="utf-8")

    assert result["status"] == "completed"
    assert result["exit_code"] == 0
    assert "created.txt" in result["file_changes"]["workspace"]["added"]
    assert "ghp_" not in stdout
    assert "<redacted" in stdout


def test_worker_terminates_timed_out_process_tree(tmp_path: Path) -> None:
    result = execute_job(
        make_job(tmp_path, "import time\ntime.sleep(20)\n", timeout=1),
        tmp_path / "result",
        ISOLATED,
    )

    assert result["status"] == "completed"
    assert result["timed_out"] is True
    assert result["duration_ms"] < 6_000


def test_worker_refuses_target_path_traversal(tmp_path: Path) -> None:
    job = make_job(tmp_path, "print('x')", target="../outside.py")
    result = execute_job(job, tmp_path / "result", ISOLATED)

    assert result["status"] == "failed"
    assert "safe relative path" in result["error"]


def test_isolation_report_and_dynamic_findings() -> None:
    report = inspect_isolation(ISOLATED)
    findings = _dynamic_findings(
        registry_changes=[{"key": "Run", "name": "tool", "action": "added", "value": "x"}],
        file_changes={"workspace": {"added": [], "modified": [], "deleted": []}},
        processes=[{"pid": 1, "name": "powershell.exe", "command_line": "..."}],
        connections=[
            {
                "pid": 1,
                "local_address": "127.0.0.1:50000",
                "remote_address": "203.0.113.10:443",
                "status": "ESTABLISHED",
            }
        ],
    )

    assert report["valid"] is True
    assert {item["rule_id"] for item in findings} == {"RUN-001", "RUN-002", "RUN-003"}
