from __future__ import annotations

from pathlib import Path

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
    assert "未执行目标程序" in report_text
    assert service.generate_sandbox_plan(artifact["artifact_id"])["execution_performed"] is False
