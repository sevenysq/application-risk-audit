from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from app_inspection_mcp.config import Settings
from app_inspection_mcp.service import InspectionService
from . import __version__


DEFAULT_POLICY = {
    "policy_id": "department-default",
    "version": 1,
    "required_static_engines": ["builtin"],
    "require_verified_sandbox": True,
    "minimum_verified_sandbox_runs": 1,
    "require_zero_exit_code": True,
    "require_complete_monitoring": True,
    "deny_severities": ["critical", "high", "medium"],
}


def evaluate(
    *,
    data_dir: Path,
    allowed_roots: tuple[Path, ...],
    public_key_path: Path,
    audit_id: str,
    candidate_path: Path,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    selected = {**DEFAULT_POLICY, **(policy or {})}
    reasons: list[str] = []
    service = InspectionService(
        Settings(
            data_dir=data_dir,
            allowed_roots=allowed_roots,
            sandbox_public_key_path=public_key_path,
            sandbox_spool_dir=data_dir.parent / "sandbox-spool",
        )
    )
    audit = service.get_audit(audit_id)
    static = service.get_findings(audit_id)["findings"]
    required_engines = set(selected["required_static_engines"])
    engines = {item["name"]: item for item in audit.get("engines", [])}
    for name in sorted(required_engines):
        if engines.get(name, {}).get("status") != "completed":
            reasons.append(f"required static engine not completed: {name}")
    denied = set(selected["deny_severities"])
    for finding in static:
        if finding["severity"] in denied:
            reasons.append(f"static finding {finding['rule_id']} has denied severity {finding['severity']}")
    sandbox_runs = audit.get("sandbox_runs", [])
    verified_runs = [
        run for run in sandbox_runs
        if run.get("status") == "completed"
        and (run.get("verification") or {}).get("valid") is True
        and (run.get("isolation") or {}).get("valid") is True
    ]
    if selected["require_verified_sandbox"] and len(verified_runs) < int(selected["minimum_verified_sandbox_runs"]):
        reasons.append("insufficient verified sandbox results")
    for run in sandbox_runs:
        if run.get("status") == "unverified":
            reasons.append(f"sandbox result unverified: {run.get('job_id')}")
        if run.get("status") == "completed":
            if (run.get("verification") or {}).get("valid") is not True:
                reasons.append(f"sandbox result lacks trusted verification: {run.get('job_id')}")
            if selected["require_zero_exit_code"] and run.get("exit_code") != 0:
                reasons.append(f"sandbox target exited non-zero or timed out: {run.get('job_id')}")
            for finding in run.get("dynamic_findings") or []:
                if finding["severity"] in denied:
                    reasons.append(
                        f"dynamic finding {finding['rule_id']} has denied severity {finding['severity']}"
                    )
    if audit.get("status") == "failed":
        reasons.append("static audit failed")
    candidate_digest = _candidate_digest(candidate_path)
    for run in verified_runs:
        if run.get("payload_digest") != candidate_digest:
            reasons.append(f"verified sandbox payload does not match release candidate: {run.get('job_id')}")
        if selected["require_complete_monitoring"] and (run.get("monitoring") or {}).get("coverage_complete") is not True:
            reasons.append(f"sandbox monitoring coverage is incomplete: {run.get('job_id')}")
    decision = {
        "schema_version": 1,
        "gate_version": __version__,
        "evaluated_at": datetime.now(UTC).isoformat(),
        "decision": "allow" if not reasons else "deny",
        "automatic_release_authorized": not reasons,
        "artifact_id": audit.get("artifact_id"),
        "audit_id": audit_id,
        "artifact_digest": candidate_digest,
        "candidate_path": str(candidate_path.resolve()),
        "policy": selected,
        "policy_digest": _digest(selected),
        "verified_sandbox_runs": [run.get("job_id") for run in verified_runs],
        "reasons": reasons,
    }
    decision["decision_digest"] = _digest({k: v for k, v in decision.items() if k != "decision_digest"})
    return decision


def _digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _file_entry(root: Path, path: Path) -> dict[str, int | str]:
    return {
        "path": path.relative_to(root).as_posix(),
        "size": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def _directory_digest(root: Path) -> str:
    files: list[dict[str, int | str]] = []
    total = 0
    for current, directories, names in os.walk(root, followlinks=False):
        directories.sort()
        current_path = Path(current)
        for name in directories:
            if (current_path / name).is_symlink():
                raise ValueError("Candidate directory contains a symlink.")
        for name in sorted(names):
            path = current_path / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("Candidate directory contains a non-regular file.")
            size = path.stat().st_size
            if len(files) >= 20_000 or total + size > 512 * 1024 * 1024 or size > 64 * 1024 * 1024:
                raise ValueError("Candidate directory exceeds protected Gate limits.")
            files.append(_file_entry(root, path))
            total += size
    return _digest({"files": files})


def _candidate_digest(path: Path) -> str:
    resolved = path.resolve()
    if not resolved.exists():
        raise ValueError("Release candidate does not exist.")
    if resolved.is_dir():
        return _directory_digest(resolved)
    if not resolved.is_file() or resolved.is_symlink():
        raise ValueError("Release candidate must be a regular file or directory.")
    if resolved.suffix.lower() != ".zip":
        return _digest({"files": [_file_entry(resolved.parent, resolved)]})
    with tempfile.TemporaryDirectory(prefix="inspection-release-candidate-") as temporary:
        target = Path(temporary)
        with zipfile.ZipFile(resolved) as archive:
            count = 0
            total = 0
            for member in archive.infolist():
                if member.is_dir():
                    continue
                if member.flag_bits & 0x1 or stat.S_ISLNK(member.external_attr >> 16):
                    raise ValueError("Candidate ZIP contains encrypted entries or symlinks.")
                relative = PurePosixPath(member.filename.replace("\\", "/"))
                if relative.is_absolute() or ".." in relative.parts or any(":" in part for part in relative.parts):
                    raise ValueError("Candidate ZIP contains an unsafe member path.")
                count += 1
                total += member.file_size
                if count > 20_000 or total > 512 * 1024 * 1024 or member.file_size > 64 * 1024 * 1024:
                    raise ValueError("Candidate ZIP exceeds protected Gate limits.")
                destination = target.joinpath(*relative.parts)
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as source, destination.open("wb") as output:
                    shutil.copyfileobj(source, output)
        return _directory_digest(target)
