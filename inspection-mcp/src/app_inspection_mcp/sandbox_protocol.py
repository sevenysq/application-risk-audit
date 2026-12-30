from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime
from typing import Any, Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, model_validator


class ProtocolError(ValueError):
    pass


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IsolationReport(StrictModel):
    valid: bool
    mode: str
    network: str
    ephemeral: bool
    worker_identity: str | None = None
    target_identity: str | None = None
    error: str | None
    platform: Literal["windows", "linux"]
    python: str
    worker_version: str


class DynamicFinding(StrictModel):
    rule_id: str
    severity: Literal["critical", "high", "medium", "low", "informational"]
    category: str
    confidence: str
    title: str
    description: str
    evidence: dict[str, Any]


class ProcessEvent(StrictModel):
    pid: int
    ppid: int | None
    name: str | None
    username: str | None
    executable: str | None
    command_line: str


class ConnectionEvent(StrictModel):
    pid: int | None
    local_address: str | None
    remote_address: str | None
    status: str
    family: str
    type: str


class OpenFileEvent(StrictModel):
    pid: int
    path: str


class FileChange(StrictModel):
    added: list[str] = Field(max_length=10_000)
    modified: list[str] = Field(max_length=10_000)
    deleted: list[str] = Field(max_length=10_000)


class RegistryChange(StrictModel):
    key: str
    name: str
    action: Literal["added", "modified", "deleted"]
    value: str | None = None


class SandboxResult(StrictModel):
    schema_version: Literal[1]
    job_id: str
    artifact_id: str
    audit_id: str
    nonce: str = Field(pattern=r"^[0-9a-f]{64}$")
    request_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    payload_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    execution_payload_digest: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    status: Literal["completed", "refused", "failed"]
    started_at: datetime
    finished_at: datetime
    duration_ms: int | None = Field(default=None, ge=0, le=86_400_000)
    platform: Literal["windows", "linux"] | None = None
    target: str | None = None
    command: list[str] = Field(default_factory=list, max_length=100)
    exit_code: int | None = None
    timed_out: bool | None = None
    orphan_pids_terminated: list[int] = Field(default_factory=list, max_length=10_000)
    isolation: IsolationReport
    limits: dict[str, int | bool | str] = Field(default_factory=dict)
    processes: list[ProcessEvent] = Field(default_factory=list, max_length=10_000)
    connections: list[ConnectionEvent] = Field(default_factory=list, max_length=10_000)
    open_files: list[OpenFileEvent] = Field(default_factory=list, max_length=10_000)
    file_changes: dict[str, FileChange] = Field(default_factory=dict)
    registry_changes: list[RegistryChange] = Field(default_factory=list, max_length=10_000)
    monitoring: dict[str, Any] = Field(default_factory=dict)
    dynamic_findings: list[DynamicFinding] = Field(default_factory=list, max_length=1_000)
    limitations: list[str] = Field(default_factory=list, max_length=100)
    evidence_files: list[str] = Field(default_factory=list, max_length=100)
    refusal_code: str | None = None
    error: str | None = None

    @model_validator(mode="after")
    def status_fields(self) -> "SandboxResult":
        if self.finished_at < self.started_at:
            raise ValueError("finished_at precedes started_at")
        if self.status == "completed":
            if not self.isolation.valid:
                raise ValueError("completed result requires valid isolation")
            if self.exit_code is None or self.timed_out is None or self.target is None or self.platform is None:
                raise ValueError("completed result lacks required runtime fields")
            if self.execution_payload_digest != self.payload_digest:
                raise ValueError("completed result execution payload digest mismatch")
        else:
            if not self.error:
                raise ValueError("non-completed result requires error")
        return self


class SandboxAttestation(StrictModel):
    schema_version: Literal[1]
    algorithm: Literal["Ed25519"]
    signer_id: str
    job_id: str
    nonce: str = Field(pattern=r"^[0-9a-f]{64}$")
    request_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    payload_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    result_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    signed_at: str
    signature: str


def load_public_key(path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ProtocolError("The configured sandbox public key is not Ed25519.")
    return key


def verify_attestation(
    attestation: SandboxAttestation,
    public_key: Ed25519PublicKey,
) -> None:
    unsigned = attestation.model_dump(exclude={"signature"}, mode="json")
    try:
        signature = base64.b64decode(attestation.signature.encode("ascii"), validate=True)
    except Exception as exc:
        raise ProtocolError("Attestation signature is not valid base64.") from exc
    try:
        public_key.verify(signature, canonical_bytes(unsigned))
    except Exception as exc:
        raise ProtocolError("Attestation signature verification failed.") from exc
