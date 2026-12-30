from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app_inspection_mcp.config import Settings
from app_inspection_mcp.sandbox_protocol import canonical_bytes, sha256_bytes
from app_inspection_mcp.service import InspectionService


def create_sandbox_keys(tmp_path: Path) -> tuple[Path, Ed25519PrivateKey]:
    private_key = Ed25519PrivateKey.generate()
    public_path = tmp_path / "sandbox-public.pem"
    public_path.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return public_path, private_key


def sign_sandbox_result(
    result_dir: Path,
    result: dict,
    private_key: Ed25519PrivateKey,
) -> None:
    result_path = result_dir / "result.json"
    result_path.write_text(json.dumps(result), encoding="utf-8")
    unsigned = {
        "schema_version": 1,
        "algorithm": "Ed25519",
        "signer_id": "test-orchestrator",
        "job_id": result["job_id"],
        "nonce": result["nonce"],
        "request_digest": result["request_digest"],
        "payload_digest": result["payload_digest"],
        "result_sha256": sha256_bytes(result_path.read_bytes()),
        "signed_at": datetime.now(UTC).isoformat(),
    }
    signature = private_key.sign(canonical_bytes(unsigned))
    attestation = {**unsigned, "signature": base64.b64encode(signature).decode("ascii")}
    (result_dir / "attestation.json").write_text(json.dumps(attestation), encoding="utf-8")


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
    public_key_path, private_key = create_sandbox_keys(tmp_path)
    settings = Settings(
        data_dir=tmp_path / "mcp-data",
        allowed_roots=(tmp_path,),
        external_engines=(),
        sandbox_spool_dir=spool,
        sandbox_public_key_path=public_key_path,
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
    result_value = {
        "schema_version": 1,
        "job_id": job["job_id"],
        "artifact_id": artifact["artifact_id"],
        "audit_id": audit["audit_id"],
        "nonce": job["nonce"],
        "request_digest": job["request_digest"],
        "payload_digest": job["payload_digest"],
        "execution_payload_digest": job["payload_digest"],
        "status": "completed",
        "started_at": "2026-12-29T00:00:00+00:00",
        "finished_at": "2026-12-29T00:00:01+00:00",
        "duration_ms": 1000,
        "platform": "linux",
        "target": "tool.py",
        "command": ["python3", "-I", "tool.py"],
        "exit_code": 0,
        "timed_out": False,
        "orphan_pids_terminated": [],
        "isolation": {
            "valid": True,
            "mode": "isolated",
            "network": "disabled",
            "ephemeral": True,
            "error": None,
            "platform": "linux",
            "python": "3.12.10",
            "worker_version": "0.1.1",
        },
        "limits": {"timeout_seconds": 10},
        "processes": [],
        "connections": [],
        "open_files": [],
        "file_changes": {},
        "registry_changes": [],
        "dynamic_findings": [],
        "limitations": [],
        "evidence_files": ["stdout.log", "stderr.log"],
    }
    (outbox / "result.json").write_text(json.dumps(result_value), encoding="utf-8")
    unsigned_state = service.get_sandbox_run(job["job_id"])
    unsigned_audit = service.get_audit(audit["audit_id"])
    assert unsigned_state["status"] == "unverified"
    assert unsigned_state["verification"]["valid"] is False
    assert unsigned_audit["verdict"] == "insufficient_evidence_no_dynamic_test"

    sign_sandbox_result(outbox, result_value, private_key)
    signed_state = service.get_sandbox_run(job["job_id"])
    assert signed_state.get("verification", {}).get("valid") is True, signed_state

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
        assert "required" in str(exc)
    else:
        raise AssertionError("Sandbox queue accepted a job without a configured spool.")
