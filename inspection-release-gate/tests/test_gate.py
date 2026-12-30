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
from app_inspection_release_gate.gate import evaluate


def setup_audit(tmp_path: Path):
    private_key = Ed25519PrivateKey.generate()
    public_key = tmp_path / "public.pem"
    public_key.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    source = tmp_path / "source"
    source.mkdir()
    (source / "tool.py").write_text("print('ok')\n", encoding="utf-8")
    spool = tmp_path / "sandbox-spool"
    service = InspectionService(
        Settings(
            data_dir=tmp_path / "data",
            allowed_roots=(tmp_path,),
            sandbox_spool_dir=spool,
            sandbox_public_key_path=public_key,
        )
    )
    artifact = service.register_artifact(
        str(source),
        name="tool",
        owner="test",
        purpose="gate test",
        ai_source="synthetic",
        platform="linux",
    )
    audit = service.run_static_audit(artifact["artifact_id"])
    job = service.submit_sandbox_run(audit["audit_id"], "tool.py", "linux", 10)
    return tmp_path / "data", public_key, private_key, service, audit, job, spool


def signed_completed_result(tmp_path: Path, private_key, artifact, audit, job, spool):
    outbox = spool / "outbox" / job["job_id"]
    outbox.mkdir(parents=True)
    result = {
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
            "valid": True, "mode": "isolated", "network": "disabled", "ephemeral": True,
            "target_identity": "sandbox", "error": None, "platform": "linux",
            "python": "3.12", "worker_version": "0.2.0",
        },
        "limits": {"timeout_seconds": 10},
        "processes": [], "connections": [], "open_files": [],
        "file_changes": {}, "registry_changes": [], "dynamic_findings": [],
        "monitoring": {"coverage_complete": True, "registry_target_sid": None},
        "limitations": [], "evidence_files": ["stdout.log", "stderr.log"],
    }
    result_path = outbox / "result.json"
    result_path.write_text(json.dumps(result), encoding="utf-8")
    unsigned = {
        "schema_version": 1,
        "algorithm": "Ed25519",
        "signer_id": "orchestrator",
        "job_id": job["job_id"],
        "nonce": job["nonce"],
        "request_digest": job["request_digest"],
        "payload_digest": job["payload_digest"],
        "result_sha256": sha256_bytes(result_path.read_bytes()),
        "signed_at": datetime.now(UTC).isoformat(),
    }
    signature = private_key.sign(canonical_bytes(unsigned))
    (outbox / "attestation.json").write_text(
        json.dumps({**unsigned, "signature": base64.b64encode(signature).decode("ascii")}),
        encoding="utf-8",
    )


def test_gate_denies_missing_sandbox(tmp_path: Path) -> None:
    data, public_key, private_key, service, audit, job, spool = setup_audit(tmp_path)
    decision = evaluate(
        data_dir=data,
        allowed_roots=(tmp_path,),
        public_key_path=public_key,
        audit_id=audit["audit_id"],
        candidate_path=tmp_path / "source",
    )

    assert decision["decision"] == "deny"
    assert decision["automatic_release_authorized"] is False


def test_gate_allows_only_verified_zero_exit_evidence(tmp_path: Path) -> None:
    data, public_key, private_key, service, audit, job, spool = setup_audit(tmp_path)
    artifact = {"artifact_id": job["artifact_id"]}
    signed_completed_result(tmp_path, private_key, artifact, audit, job, spool)
    decision = evaluate(
        data_dir=data,
        allowed_roots=(tmp_path,),
        public_key_path=public_key,
        audit_id=audit["audit_id"],
        candidate_path=tmp_path / "source",
    )

    assert decision["decision"] == "allow"
    assert decision["automatic_release_authorized"] is True
    assert job["job_id"] in decision["verified_sandbox_runs"]


def test_gate_rejects_changed_release_candidate_bytes(tmp_path: Path) -> None:
    data, public_key, private_key, service, audit, job, spool = setup_audit(tmp_path)
    signed_completed_result(tmp_path, private_key, {"artifact_id": job["artifact_id"]}, audit, job, spool)
    (tmp_path / "source" / "tool.py").write_text("print('changed')\n", encoding="utf-8")
    decision = evaluate(
        data_dir=data,
        allowed_roots=(tmp_path,),
        public_key_path=public_key,
        audit_id=audit["audit_id"],
        candidate_path=tmp_path / "source",
    )

    assert decision["decision"] == "deny"
    assert any("does not match release candidate" in reason for reason in decision["reasons"])
