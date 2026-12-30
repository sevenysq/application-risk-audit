from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


HEX64 = re.compile(r"^[0-9a-f]{64}$")


class AttestationError(ValueError):
    pass


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))


def payload_digest(payload_dir: Path) -> str:
    if not payload_dir.is_dir() or payload_dir.is_symlink():
        raise AttestationError("Exported payload directory is missing.")
    files = []
    for current, directories, names in os.walk(payload_dir, followlinks=False):
        directories.sort()
        current_path = Path(current)
        for name in directories:
            if (current_path / name).is_symlink():
                raise AttestationError("Exported payload contains a symlink.")
        for name in sorted(names):
            path = current_path / name
            if path.is_symlink() or not path.is_file():
                raise AttestationError("Exported payload contains a non-regular file.")
            relative = path.relative_to(payload_dir).as_posix()
            files.append(
                {
                    "path": relative,
                    "size": path.stat().st_size,
                    "sha256": sha256_bytes(path.read_bytes()),
                }
            )
    return sha256_json({"files": files})


def generate_keypair(private_key_path: Path, public_key_path: Path) -> None:
    private_key = Ed25519PrivateKey.generate()
    private_key_path.parent.mkdir(parents=True, exist_ok=True)
    public_key_path.parent.mkdir(parents=True, exist_ok=True)
    private_key_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    try:
        private_key_path.chmod(0o600)
    except OSError:
        pass
    public_key_path.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def load_private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise AttestationError("Private key must be Ed25519.")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise AttestationError("Public key must be Ed25519.")
    return key


def validate_request(request: dict[str, Any]) -> None:
    required = {
        "schema_version", "job_id", "artifact_id", "audit_id", "nonce",
        "payload_digest", "target", "platform", "timeout_seconds",
    }
    if set(request) != required:
        raise AttestationError("Request fields do not match the fixed protocol.")
    if request["schema_version"] != 1:
        raise AttestationError("Unsupported request schema_version.")
    if not HEX64.fullmatch(str(request["nonce"])):
        raise AttestationError("Request nonce must be 64 lowercase hex characters.")
    if not HEX64.fullmatch(str(request["payload_digest"])):
        raise AttestationError("Request payload_digest must be 64 lowercase hex characters.")
    if request["platform"] not in {"windows", "linux"}:
        raise AttestationError("Unsupported request platform.")
    if not isinstance(request["timeout_seconds"], int) or not 1 <= request["timeout_seconds"] <= 300:
        raise AttestationError("Invalid request timeout_seconds.")
    target = str(request["target"])
    if not target or target.startswith("/") or ".." in target.replace("\\", "/").split("/") or ":" in target:
        raise AttestationError("Unsafe request target.")


def validate_result_binding(request: dict[str, Any], result: dict[str, Any]) -> str:
    validate_request(request)
    request_digest = sha256_json(request)
    expected = {
        "job_id": request["job_id"],
        "artifact_id": request["artifact_id"],
        "audit_id": request["audit_id"],
        "nonce": request["nonce"],
        "request_digest": request_digest,
        "payload_digest": request["payload_digest"],
    }
    for field, value in expected.items():
        if result.get(field) != value:
            raise AttestationError(f"Result field does not match request: {field}")
    if result.get("schema_version") != 1:
        raise AttestationError("Unsupported result schema_version.")
    status = result.get("status")
    if status not in {"completed", "refused", "failed"}:
        raise AttestationError("Result status is invalid.")
    if status == "completed":
        isolation = result.get("isolation")
        if not isinstance(isolation, dict) or isolation.get("valid") is not True:
            raise AttestationError("Completed result lacks a valid isolation report.")
        for required in ("exit_code", "timed_out", "processes", "connections", "file_changes", "dynamic_findings"):
            if required not in result:
                raise AttestationError(f"Completed result is missing: {required}")
        if result.get("execution_payload_digest") != request["payload_digest"]:
            raise AttestationError("Execution payload digest does not match the request.")
    else:
        if not result.get("error"):
            raise AttestationError("Non-completed result must include an error.")
    return request_digest


def sign_result(
    job_dir: Path,
    result_dir: Path,
    private_key_path: Path,
    signer_id: str,
) -> dict[str, Any]:
    request_path = job_dir / "request.json"
    result_path = result_dir / "result.json"
    if not request_path.is_file() or not result_path.is_file():
        raise AttestationError("Request or result file is missing.")
    request = json.loads(request_path.read_text(encoding="utf-8"))
    result_bytes = result_path.read_bytes()
    result = json.loads(result_bytes.decode("utf-8"))
    request_digest = validate_result_binding(request, result)
    actual_payload_digest = payload_digest(job_dir / "payload")
    if actual_payload_digest != request["payload_digest"]:
        raise AttestationError("Exported payload bytes do not match the request digest.")
    unsigned = {
        "schema_version": 1,
        "algorithm": "Ed25519",
        "signer_id": signer_id,
        "job_id": request["job_id"],
        "nonce": request["nonce"],
        "request_digest": request_digest,
        "payload_digest": request["payload_digest"],
        "result_sha256": sha256_bytes(result_bytes),
        "signed_at": datetime.now(UTC).isoformat(),
    }
    private_key = load_private_key(private_key_path)
    signature = private_key.sign(canonical_bytes(unsigned))
    attestation = {
        **unsigned,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    temporary = result_dir / "attestation.json.tmp"
    temporary.write_text(json.dumps(attestation, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(result_dir / "attestation.json")
    return attestation
