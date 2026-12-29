from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from app_inspection_attestor.crypto import (
    AttestationError,
    canonical_bytes,
    generate_keypair,
    load_public_key,
    payload_digest,
    sha256_json,
    sign_result,
)


def make_job(tmp_path: Path) -> tuple[Path, Path]:
    job = tmp_path / "job"
    payload = job / "payload"
    payload.mkdir(parents=True)
    (payload / "tool.py").write_text("print('ok')\n", encoding="utf-8")
    request = {
        "schema_version": 1,
        "job_id": "job-test",
        "artifact_id": "art-test",
        "audit_id": "aud-test",
        "nonce": "a" * 64,
        "payload_digest": payload_digest(payload),
        "target": "tool.py",
        "platform": "linux",
        "timeout_seconds": 30,
    }
    result = tmp_path / "result"
    result.mkdir()
    (job / "request.json").write_text(json.dumps(request), encoding="utf-8")
    result_value = {
        "schema_version": 1,
        **{key: request[key] for key in ("job_id", "artifact_id", "audit_id", "nonce", "payload_digest")},
        "request_digest": sha256_json(request),
        "status": "refused",
        "started_at": "2026-12-29T00:00:00+00:00",
        "finished_at": "2026-12-29T00:00:01+00:00",
        "error": "isolation gate",
        "dynamic_findings": [],
    }
    (result / "result.json").write_text(json.dumps(result_value), encoding="utf-8")
    return job, result


def test_sign_and_verify_result(tmp_path: Path) -> None:
    job, result = make_job(tmp_path)
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_keypair(private_key, public_key)

    attestation = sign_result(job, result, private_key, "test-orchestrator")
    unsigned = {key: value for key, value in attestation.items() if key != "signature"}
    load_public_key(public_key).verify(
        base64.b64decode(attestation["signature"]),
        canonical_bytes(unsigned),
    )

    assert attestation["job_id"] == "job-test"
    assert len(attestation["result_sha256"]) == 64


def test_tampered_result_binding_is_rejected(tmp_path: Path) -> None:
    job, result = make_job(tmp_path)
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    generate_keypair(private_key, public_key)
    value = json.loads((result / "result.json").read_text(encoding="utf-8"))
    value["nonce"] = "c" * 64
    (result / "result.json").write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(AttestationError, match="nonce"):
        sign_result(job, result, private_key, "test-orchestrator")
