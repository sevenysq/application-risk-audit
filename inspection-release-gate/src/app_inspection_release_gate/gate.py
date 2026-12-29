from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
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
    candidate_manifest: dict[str, Any],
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
    candidate_digest = _digest(
        {
            "files": sorted(
                [
                    {"path": item["path"], "size": item["size"], "sha256": item["sha256"]}
                    for item in candidate_manifest.get("files", [])
                ],
                key=lambda item: item["path"],
            )
        }
    )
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
