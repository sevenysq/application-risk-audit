from __future__ import annotations

from pathlib import Path
import json

from app_inspection_mcp.config import Settings
from app_inspection_mcp.service import InspectionService


def test_end_to_end_static_audit_and_report(tmp_path: Path) -> None:
    source = tmp_path / "employee-tool"
    source.mkdir()
    password = "do-not-print-this-value"
    (source / "启动.ps1").write_text(
        "\n".join(
            [
                "$pwd = '" + password + "'",
                'powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand AAAA',
                'Invoke-WebRequest http://example.invalid/a',
            ]
        ),
        encoding="utf-8",
    )
    settings = Settings(data_dir=tmp_path / "mcp-data", allowed_roots=(tmp_path,), external_engines=())
    service = InspectionService(settings)

    artifact = service.register_artifact(
        str(source),
        name="员工自制工具",
        owner="测试部门",
        purpose="测试",
        ai_source="豆包",
        platform="windows",
    )
    inspection = service.inspect_artifact(artifact["artifact_id"])
    summary = service.run_static_audit(artifact["artifact_id"])
    findings = service.get_findings(summary["audit_id"])
    report = service.generate_report(summary["audit_id"])
    report_text = Path(report["report_path"]).read_text(encoding="utf-8")

    assert "启动.ps1" in inspection["categories"]["scripts"]
    assert summary["verdict"] == "remediation_required"
    assert findings["findings"]
    assert password not in report_text
    assert "静态" in report_text
    assert service.generate_sandbox_plan(artifact["artifact_id"])["execution_performed"] is False


def test_sandbox_job_queue_and_bounded_pass_report(tmp_path: Path) -> None:
    source = tmp_path / "safe-tool"
    source.mkdir()
    (source / "tool.py").write_text("print('ok')\n", encoding="utf-8")
    spool = tmp_path / "sandbox-spool"
    settings = Settings(
        data_dir=tmp_path / "mcp-data",
        allowed_roots=(tmp_path,),
        external_engines=(),
        sandbox_spool_dir=spool,
    )
    service = InspectionService(settings)
    artifact = service.register_artifact(
        str(source),
        name="safe tool",
        owner="test",
        purpose="sandbox test",
        ai_source="synthetic",
        platform="linux",
    )
    audit = service.run_static_audit(artifact["artifact_id"])
    job = service.submit_sandbox_run(
        audit["audit_id"],
        "tool.py",
        worker_platform="linux",
        timeout_seconds=10,
    )

    assert job["status"] == "queued"
    assert (spool / "inbox" / job["job_id"] / "request.json").exists()
    assert (spool / "inbox" / job["job_id"] / "payload" / "tool.py").exists()
    assert service.get_sandbox_run(job["job_id"])["status"] == "queued"

    outbox = spool / "outbox" / job["job_id"]
    outbox.mkdir(parents=True)
    (outbox / "result.json").write_text(
        json.dumps(
            {
                "job_id": job["job_id"],
                "artifact_id": artifact["artifact_id"],
                "audit_id": audit["audit_id"],
                "status": "completed",
                "platform": "linux",
                "target": "tool.py",
                "exit_code": 0,
                "timed_out": False,
                "isolation": {"valid": True},
                "processes": [],
                "connections": [],
                "open_files": [],
                "dynamic_findings": [],
            }
        ),
        encoding="utf-8",
    )

    combined = service.get_audit(audit["audit_id"])
    report = service.generate_report(audit["audit_id"])
    report_text = Path(report["report_path"]).read_text(encoding="utf-8")

    assert combined["verdict"] == "conditional_pass_bounded_scope"
    assert combined["dynamic_execution_performed"] is True
    assert job["job_id"] in report_text
    assert "conditional_pass_bounded_scope" in report_text


def test_sandbox_job_requires_configuration(tmp_path: Path) -> None:
    source = tmp_path / "tool"
    source.mkdir()
    (source / "tool.py").write_text("print('ok')\n", encoding="utf-8")
    service = InspectionService(
        Settings(data_dir=tmp_path / "mcp-data", allowed_roots=(tmp_path,), external_engines=())
    )
    artifact = service.register_artifact(
        str(source),
        name="tool",
        owner="test",
        purpose="test",
        ai_source="synthetic",
        platform="linux",
    )
    audit = service.run_static_audit(artifact["artifact_id"])

    from app_inspection_mcp.store import StoreError

    try:
        service.submit_sandbox_run(audit["audit_id"], "tool.py", worker_platform="linux")
    except StoreError as exc:
        assert "not configured" in str(exc)
    else:
        raise AssertionError("Sandbox queue accepted a job without a configured spool.")
