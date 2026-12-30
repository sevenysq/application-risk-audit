from __future__ import annotations

import json
import os
import getpass
import subprocess
from pathlib import Path

import pytest

import app_inspection_worker.runtime as runtime_module
from app_inspection_worker.config import WorkerSettings
from app_inspection_worker.runtime import _dynamic_findings, execute_job, inspect_isolation, payload_digest


ISOLATED = WorkerSettings(
    mode="isolated",
    network="disabled",
    ephemeral=True,
    poll_interval_ms=20,
    target_user=getpass.getuser(),
    target_password="test-only-password",
)


def current_user_launcher(command, workspace, environment, stdout_path, stderr_path, *_):
    with stdout_path.open("wb") as stdout_handle, stderr_path.open("wb") as stderr_handle:
        return subprocess.Popen(
            command,
            cwd=workspace,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=stdout_handle,
            stderr=stderr_handle,
            shell=False,
        )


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
                "nonce": "a" * 64,
                "payload_digest": payload_digest(payload),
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


def test_worker_refuses_without_separate_target_identity(tmp_path: Path) -> None:
    job = make_job(tmp_path, "print('should not run')\n")
    result = execute_job(
        job,
        tmp_path / "result",
        WorkerSettings(mode="isolated", network="disabled", ephemeral=True),
    )

    assert result["status"] == "refused"
    assert "INSPECTION_SANDBOX_TARGET_USER is required" in result["error"]


def test_worker_refuses_payload_changed_after_request(tmp_path: Path) -> None:
    job = make_job(tmp_path, "print('original')\n")
    original_digest = payload_digest(job / "payload")
    (job / "payload" / "tool.py").write_text("print('replaced')\n", encoding="utf-8")
    request = json.loads((job / "request.json").read_text(encoding="utf-8"))
    request["payload_digest"] = original_digest
    (job / "request.json").write_text(json.dumps(request), encoding="utf-8")
    result = execute_job(job, tmp_path / "result", ISOLATED, launcher=current_user_launcher)

    assert result["status"] == "refused"
    assert result["refusal_code"] == "payload_digest_mismatch"
    assert not (tmp_path / "result" / "result.json").read_text(encoding="utf-8").count("replaced")


def test_worker_rechecks_private_copy_before_execution(tmp_path: Path, monkeypatch) -> None:
    job = make_job(tmp_path, "print('original')\n")
    original_copy = runtime_module._copy_tree_no_symlinks

    def tampering_copy(source: Path, target: Path) -> None:
        original_copy(source, target)
        (target / "tool.py").write_text("print('tampered during copy')\n", encoding="utf-8")

    monkeypatch.setattr(runtime_module, "_copy_tree_no_symlinks", tampering_copy)
    result = execute_job(job, tmp_path / "result", ISOLATED, launcher=current_user_launcher)

    assert result["status"] == "refused"
    assert result["refusal_code"] == "execution_payload_digest_mismatch"


def test_worker_records_file_change_and_redacts_output(tmp_path: Path) -> None:
    script = "\n".join(
        [
            "from pathlib import Path",
            "Path('created.txt').write_text('created', encoding='utf-8')",
            "print('token=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')",
        ]
    )
    result = execute_job(make_job(tmp_path, script), tmp_path / "result", ISOLATED, launcher=current_user_launcher)
    stdout = (tmp_path / "result" / "stdout.log").read_text(encoding="utf-8")

    assert result["status"] == "completed"
    assert result["exit_code"] == 0
    assert result["execution_payload_digest"] == result["payload_digest"]
    assert "created.txt" in result["file_changes"]["workspace"]["added"]
    assert "ghp_" not in stdout
    assert "<redacted" in stdout


def test_worker_terminates_timed_out_process_tree(tmp_path: Path) -> None:
    result = execute_job(
        make_job(tmp_path, "import time\ntime.sleep(20)\n", timeout=1),
        tmp_path / "result",
        ISOLATED,
        launcher=current_user_launcher,
    )

    assert result["status"] == "completed"
    assert result["timed_out"] is True
    assert result["duration_ms"] < 6_000


def test_worker_refuses_target_path_traversal(tmp_path: Path) -> None:
    job = make_job(tmp_path, "print('x')", target="../outside.py")
    result = execute_job(job, tmp_path / "result", ISOLATED, launcher=current_user_launcher)

    assert result["status"] == "failed"
    assert "safe relative path" in result["error"]


def test_isolation_report_and_dynamic_findings() -> None:
    report = inspect_isolation(ISOLATED, enforce_identity=False)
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


@pytest.mark.skipif(
    os.name == "nt" or os.geteuid() != 0,
    reason="Requires Linux root to switch the target to an unprivileged account.",
)
def test_linux_secure_launcher_uses_separate_identity(tmp_path: Path) -> None:
    import pwd

    pwd.getpwnam("nobody")
    settings = WorkerSettings(
        mode="isolated",
        network="disabled",
        ephemeral=True,
        poll_interval_ms=50,
        target_user="nobody",
    )
    script = "from pathlib import Path\nPath('identity.txt').write_text('ran', encoding='utf-8')\nprint('secure target')\n"
    result = execute_job(make_job(tmp_path, script), tmp_path / "result", settings)

    assert result["status"] == "completed"
    assert result["exit_code"] == 0
    assert result["isolation"]["target_identity"].startswith("uid:")
    assert result["isolation"]["target_identity"] != result["isolation"]["worker_identity"]
    assert "identity.txt" in result["file_changes"]["workspace"]["added"]
