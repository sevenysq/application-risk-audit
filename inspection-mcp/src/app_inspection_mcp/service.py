from __future__ import annotations

import json
import secrets
import shutil
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from . import __version__
from .analyzer import BuiltInAnalyzer
from .config import Settings
from .external import ExternalEngines
from .models import SEVERITY_ORDER, EngineResult, Finding, Severity
from .sandbox_protocol import (
    ProtocolError,
    SandboxAttestation,
    SandboxResult,
    load_public_key,
    sha256_bytes,
    sha256_json,
    verify_attestation,
)
from .store import ArtifactStore, StoreError, read_json, utc_now, write_json


class InspectionService:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.store = ArtifactStore(settings)
        self.analyzer = BuiltInAnalyzer(settings)
        self.external = ExternalEngines(settings)
        self.sandbox_public_key = (
            load_public_key(settings.sandbox_public_key_path)
            if settings.sandbox_public_key_path is not None
            else None
        )

    def get_capabilities(self) -> dict[str, Any]:
        return {
            "server": {
                "name": "application-inspection-mcp",
                "version": __version__,
                "mode": "controlled-static-audit",
                "host_execution": False,
            },
            "data_dir": str(self.store.root),
            "allowed_source_roots": [str(path) for path in self.settings.allowed_roots],
            "limits": {
                "max_files": self.settings.max_files,
                "max_total_bytes": self.settings.max_total_bytes,
                "max_file_bytes": self.settings.max_file_bytes,
                "scanner_timeout_seconds": self.settings.scanner_timeout_seconds,
            },
            "builtin_analyzer": {"available": True, "enabled": True},
            "external_engines": self.external.capabilities(),
            "sandbox_worker": {
                "configured": self.settings.sandbox_spool_dir is not None and self.sandbox_public_key is not None,
                "spool_dir": str(self.settings.sandbox_spool_dir) if self.settings.sandbox_spool_dir else None,
                "attestation_public_key_configured": self.sandbox_public_key is not None,
                "execution_location": "external-isolated-worker",
                "release_authority": "none",
            },
            "tools_do_not_provide": [
                "arbitrary shell",
                "host process execution",
                "production network testing",
                "code modification",
            ],
        }

    def register_artifact(
        self,
        source_path: str,
        *,
        name: str,
        owner: str,
        purpose: str,
        ai_source: str,
        platform: str,
        notes: str = "",
    ) -> dict[str, Any]:
        if not name.strip() or not owner.strip() or not purpose.strip():
            raise StoreError("name, owner, and purpose are required.")
        return self.store.register(
            Path(source_path),
            name=name,
            owner=owner,
            purpose=purpose,
            ai_source=ai_source,
            platform=platform,
            notes=notes,
        )

    def list_artifacts(self) -> list[dict[str, Any]]:
        return self.store.list_artifacts()

    def inspect_artifact(self, artifact_id: str) -> dict[str, Any]:
        artifact = self.store.get_artifact(artifact_id)
        manifest = self.store.get_manifest(artifact_id)
        extension_counts: Counter[str] = Counter()
        categories: dict[str, list[str]] = {
            "source": [],
            "scripts": [],
            "executables_and_installers": [],
            "agent_or_mcp_configs": [],
            "model_artifacts": [],
            "dependency_manifests": [],
            "archives": [],
        }
        dependency_names = {
            "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
            "requirements.txt", "pyproject.toml", "pipfile", "poetry.lock",
            "pom.xml", "build.gradle", "go.mod", "cargo.toml", "composer.json",
        }
        script_exts = {".ps1", ".psm1", ".vbs", ".hta", ".bat", ".cmd", ".sh", ".py", ".js", ".ts"}
        executable_exts = {".exe", ".dll", ".msi", ".com", ".scr", ".lnk", ".sys"}
        model_exts = {".pkl", ".pickle", ".joblib", ".pt", ".pth", ".ckpt", ".h5", ".onnx", ".safetensors"}
        for entry in manifest["files"]:
            path = entry["path"]
            file_path = Path(path)
            suffix = file_path.suffix.lower()
            extension_counts[suffix or "[none]"] += 1
            lower_name = file_path.name.lower()
            if suffix in script_exts:
                categories["scripts"].append(path)
            if suffix in executable_exts:
                categories["executables_and_installers"].append(path)
            if lower_name in {"skill.md", "agents.md", "claude.md", ".cursorrules", "mcp.json", ".mcp.json"}:
                categories["agent_or_mcp_configs"].append(path)
            if suffix in model_exts:
                categories["model_artifacts"].append(path)
            if lower_name in dependency_names:
                categories["dependency_manifests"].append(path)
            if suffix in {".zip", ".7z", ".rar", ".tar", ".gz"}:
                categories["archives"].append(path)
            if suffix in {".py", ".js", ".ts", ".java", ".cs", ".go", ".rs", ".c", ".cc", ".cpp", ".php", ".rb"}:
                categories["source"].append(path)
        return {
            "artifact": artifact,
            "file_count": manifest["file_count"],
            "total_bytes": manifest["total_bytes"],
            "extension_counts": dict(extension_counts.most_common()),
            "categories": categories,
            "limits": {"max_text_file_bytes": self.settings.max_text_file_bytes},
            "note": "Inspection is inventory-only. It does not prove that a file is safe.",
        }

    def run_static_audit(self, artifact_id: str) -> dict[str, Any]:
        artifact = self.store.get_artifact(artifact_id)
        manifest = self.store.get_manifest(artifact_id)
        source_dir = self.store.source_directory(artifact_id)
        audit_id = "aud-" + datetime.now(UTC).strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:8]
        audit_dir = self.store.audits_root / audit_id
        audit_dir.mkdir(parents=True)

        engine_results: list[EngineResult] = []
        try:
            builtin_findings = self.analyzer.analyze(artifact_id, source_dir, manifest)
            engine_results.append(EngineResult(name="builtin", status="completed", version=__version__, findings=builtin_findings))
            engine_results.extend(self.external.run(artifact_id, source_dir, audit_dir / "engine-work"))
            findings = [finding for result in engine_results for finding in result.findings]
            findings = self._sort_and_deduplicate(findings)
            counts = Counter(finding.severity.value for finding in findings)
            verdict = self._verdict(findings)
            summary = {
                "audit_id": audit_id,
                "artifact_id": artifact_id,
                "artifact_name": artifact["name"],
                "created_at": utc_now(),
                "server_version": __version__,
                "verdict": verdict,
                "finding_count": len(findings),
                "severity_counts": {severity.value: counts.get(severity.value, 0) for severity in reversed(Severity)},
                "engines": [result.to_dict() for result in engine_results],
                "dynamic_execution_performed": False,
                "automatic_release_authorized": False,
                "release_authority": "none",
                "scope_note": "Static evidence only. A clean static result does not prove the artifact is safe.",
            }
            write_json(audit_dir / "findings.json", [finding.to_dict() for finding in findings])
            write_json(audit_dir / "summary.json", summary)
            return summary
        except Exception:
            write_json(
                audit_dir / "summary.json",
                {
                    "audit_id": audit_id,
                    "artifact_id": artifact_id,
                    "created_at": utc_now(),
                    "status": "failed",
                    "error": "Static audit failed before completion.",
                },
            )
            raise

    def submit_sandbox_run(
        self,
        audit_id: str,
        target: str,
        worker_platform: str = "windows",
        timeout_seconds: int = 60,
    ) -> dict[str, Any]:
        summary = self._get_audit(audit_id, include_sandbox=False)
        inbox, _ = self._sandbox_spool()
        platform_name = worker_platform.strip().lower()
        if platform_name not in {"windows", "linux"}:
            raise StoreError("worker_platform must be windows or linux.")
        if timeout_seconds < 1 or timeout_seconds > 300:
            raise StoreError("timeout_seconds must be between 1 and 300.")
        artifact_id = summary["artifact_id"]
        manifest = self.store.get_manifest(artifact_id)
        payload_digest = sha256_json(
            {
                "files": sorted(
                    [
                        {"path": item["path"], "size": item["size"], "sha256": item["sha256"]}
                        for item in manifest["files"]
                    ],
                    key=lambda item: item["path"],
                )
            }
        )
        normalized_target = target.replace("\\", "/").lstrip("./")
        if normalized_target not in {entry["path"] for entry in manifest["files"]}:
            raise StoreError("Target is not present in the registered artifact manifest.")
        job_id = "job-" + datetime.now(UTC).strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:8]
        temporary = inbox / (".tmp-" + job_id)
        destination = inbox / job_id
        temporary.mkdir(parents=True)
        try:
            shutil.copytree(self.store.source_directory(artifact_id), temporary / "payload")
            request = {
                "schema_version": 1,
                "job_id": job_id,
                "artifact_id": artifact_id,
                "audit_id": audit_id,
                "nonce": secrets.token_hex(32),
                "payload_digest": payload_digest,
                "target": normalized_target,
                "platform": platform_name,
                "timeout_seconds": timeout_seconds,
            }
            request_digest = sha256_json(request)
            write_json(temporary / "request.json", request)
            temporary.replace(destination)
        except Exception:
            shutil.rmtree(temporary, ignore_errors=True)
            raise
        index = {
            "job_id": job_id,
            "artifact_id": artifact_id,
            "audit_id": audit_id,
            "target": normalized_target,
            "platform": platform_name,
            "timeout_seconds": timeout_seconds,
            "nonce": request["nonce"],
            "payload_digest": payload_digest,
            "request_digest": request_digest,
            "created_at": utc_now(),
        }
        write_json(self.store.root / "sandbox-index" / (job_id + ".json"), index)
        return {**index, "status": "queued"}

    def get_sandbox_run(self, job_id: str) -> dict[str, Any]:
        if not job_id.startswith("job-") or not job_id.replace("-", "").isalnum():
            raise StoreError("Invalid sandbox job identifier.")
        inbox, outbox = self._sandbox_spool()
        result_path = outbox / job_id / "result.json"
        if result_path.exists():
            index_path = self.store.root / "sandbox-index" / (job_id + ".json")
            if not index_path.exists():
                return self._unverified(job_id, "Sandbox job index is missing.")
            try:
                return self._verified_sandbox_result(
                    job_id,
                    read_json(index_path),
                    inbox / job_id / "request.json",
                    result_path,
                    outbox / job_id / "attestation.json",
                )
            except (OSError, ValueError, ProtocolError, ValidationError) as exc:
                return self._unverified(job_id, str(exc))
        if (inbox / job_id / ".processing").exists():
            return {"job_id": job_id, "status": "running"}
        if (inbox / job_id / "request.json").exists():
            return {"job_id": job_id, "status": "queued"}
        raise StoreError("Sandbox job was not found.")

    def list_sandbox_runs(self, audit_id: str | None = None) -> list[dict[str, Any]]:
        index_dir = self.store.root / "sandbox-index"
        if not index_dir.exists():
            return []
        runs: list[dict[str, Any]] = []
        for path in sorted(index_dir.glob("*.json")):
            index = read_json(path)
            if audit_id is not None and index.get("audit_id") != audit_id:
                continue
            try:
                state = self.get_sandbox_run(index["job_id"])
                index = {**index, "status": state.get("status", "unknown")}
            except StoreError:
                index = {**index, "status": "unavailable"}
            runs.append(index)
        return runs

    def get_audit(self, audit_id: str) -> dict[str, Any]:
        return self._get_audit(audit_id, include_sandbox=True)

    def _get_audit(self, audit_id: str, *, include_sandbox: bool) -> dict[str, Any]:
        self._validate_audit_id(audit_id)
        path = self.store.audits_root / audit_id / "summary.json"
        if not path.exists():
            raise StoreError("Audit was not found.")
        summary = read_json(path)
        if not include_sandbox:
            return summary
        sandbox_results = self._sandbox_results_for_audit(audit_id)
        summary["sandbox_runs"] = sandbox_results
        if sandbox_results:
            static_findings = read_json(self.store.audits_root / audit_id / "findings.json")
            summary["static_verdict"] = summary.get("verdict")
            summary["verdict"] = self._combined_verdict(static_findings, sandbox_results)
            summary["dynamic_execution_performed"] = any(
                result.get("status") == "completed"
                and (result.get("verification") or {}).get("valid") is True
                for result in sandbox_results
            )
        summary["automatic_release_authorized"] = False
        summary["release_authority"] = "none"
        return summary

    def get_findings(
        self,
        audit_id: str,
        minimum_severity: str = "informational",
    ) -> dict[str, Any]:
        self._validate_audit_id(audit_id)
        try:
            threshold = Severity(minimum_severity.lower())
        except ValueError as exc:
            raise StoreError("Invalid minimum_severity.") from exc
        path = self.store.audits_root / audit_id / "findings.json"
        if not path.exists():
            raise StoreError("Findings were not found for this audit.")
        findings = [
            item for item in read_json(path)
            if SEVERITY_ORDER[Severity(item["severity"])] >= SEVERITY_ORDER[threshold]
        ]
        return {"audit_id": audit_id, "minimum_severity": threshold.value, "findings": findings}

    def generate_report(self, audit_id: str) -> dict[str, Any]:
        summary = self.get_audit(audit_id)
        findings = self.get_findings(audit_id)["findings"]
        sandbox_runs = summary.get("sandbox_runs", [])
        dynamic_completed = any(
            run.get("status") == "completed"
            and (run.get("verification") or {}).get("valid") is True
            for run in sandbox_runs
        )
        audit_dir = self.store.audits_root / audit_id
        report_path = audit_dir / "report.md"
        lines = [
            f"# 应用审查报告：{summary.get('artifact_name', summary['artifact_id'])}",
            "",
            f"- 审查 ID：`{audit_id}`",
            f"- 制品 ID：`{summary['artifact_id']}`",
            f"- 结论：`{summary.get('verdict', 'unknown')}`",
            f"- 静态发现数量：{len(findings)}",
            f"- 沙箱执行任务：{len(sandbox_runs)}",
            "",
            "> 静态检查未发现问题不代表程序安全。动态证据来自隔离 Worker 的有限观测，不等同于完整行为证明。",
            "",
            "## 优先发现",
            "",
        ]
        if not findings:
            lines.append("在本次已执行的静态范围内未发现规则命中。")
        for index, finding in enumerate(findings, 1):
            location = finding["path"] or "(artifact)"
            if finding.get("line"):
                location += f":{finding['line']}"
            lines.extend(
                [
                    f"### {index}. [{finding['severity'].upper()}] {finding['title']}",
                    "",
                    f"- 类别：`{finding['category']}`",
                    f"- 规则：`{finding['source_tool']}/{finding['rule_id']}`",
                    f"- 位置：`{location}`",
                    f"- 置信度：`{finding['confidence']}`",
                    f"- 说明：{finding['description']}",
                    f"- 建议：{finding['remediation']}",
                    "",
                ]
            )
        lines.extend(["## 沙箱 Worker 证据", ""])
        if not sandbox_runs:
            lines.append("本次审查没有已完成或排队的沙箱 Worker 任务。")
        for run in sandbox_runs:
            lines.extend(
                [
                    f"### `{run.get('job_id')}`",
                    "",
                    f"- 状态：`{run.get('status')}`",
                    f"- 验签状态：`{(run.get('verification') or {}).get('valid', False)}`",
                    f"- 平台：`{run.get('platform')}`",
                    f"- 目标：`{run.get('target')}`",
                    f"- 退出码：`{run.get('exit_code')}`",
                    f"- 超时：`{run.get('timed_out')}`",
                    f"- 隔离标记有效：`{(run.get('isolation') or {}).get('valid')}`",
                    f"- 进程事件：{len(run.get('processes') or [])}",
                    f"- 网络事件：{len(run.get('connections') or [])}",
                    f"- 打开文件事件：{len(run.get('open_files') or [])}",
                    "",
                ]
            )
            for dynamic in run.get("dynamic_findings") or []:
                lines.append(
                    f"- **[{dynamic['severity'].upper()}] {dynamic['title']}** "
                    f"(`{dynamic['rule_id']}`, {dynamic['confidence']})：{dynamic['description']}"
                )
            if run.get("dynamic_findings"):
                lines.append("")
        lines.extend(
            [
                "## 引擎执行情况",
                "",
            ]
        )
        for engine in summary.get("engines", []):
            error = f"；错误：{engine['error']}" if engine.get("error") else ""
            lines.append(f"- `{engine['name']}`：{engine['status']}，版本 `{engine.get('version') or 'unknown'}`{error}")
        lines.extend(
            [
                "",
                "## 尚未验证",
                "",
                "- 进程、连接和打开文件采用受限频率轮询，短时活动可能未被采集；"
                if dynamic_completed
                else "- 未在沙箱中运行目标程序；",
                "- 动态证据只覆盖隔离工作区、一次性用户目录和 Windows 用户启动项，不代表完整系统行为；",
                "- 未验证实际部署权限、数据访问范围和补偿控制。",
                "",
            ]
        )
        report_path.write_text("\n".join(lines), encoding="utf-8")
        return {"audit_id": audit_id, "report_path": str(report_path), "verdict": summary.get("verdict")}

    def generate_sandbox_plan(self, artifact_id: str, platform: str = "windows") -> dict[str, Any]:
        inspection = self.inspect_artifact(artifact_id)
        categories = inspection["categories"]
        required = {
            "windows": bool(categories["scripts"] or categories["executables_and_installers"]),
            "web": False,
            "binary": bool(categories["executables_and_installers"]),
            "agent": bool(categories["agent_or_mcp_configs"]),
        }
        return {
            "artifact_id": artifact_id,
            "requested_platform": platform.lower(),
            "execution_performed": False,
            "required_isolated_workers": [name for name, needed in required.items() if needed],
            "controls": [
                "Use a disposable VM or container snapshot with no employee credentials.",
                "Block production networks and record DNS, HTTP, HTTPS, and raw sockets.",
                "Use a clean non-administrator account unless the review explicitly requires elevation.",
                "Capture process tree, command lines, files, registry, services, drivers, and persistence.",
                "Set CPU, memory, wall-clock, file-count, and output quotas.",
                "Destroy or roll back the worker after evidence collection.",
            ],
            "restricted_execution_conditions": [
                "administrator execution",
                "internet or intranet access",
                "driver or service loading",
                "external hardware access",
                "production-like data",
            ],
            "note": "This MCP version does not execute the artifact from this tool on the host.",
        }

    def _sort_and_deduplicate(self, findings: list[Finding]) -> list[Finding]:
        findings.sort(
            key=lambda finding: (
                -SEVERITY_ORDER[finding.severity],
                finding.path,
                finding.line or 0,
                finding.rule_id,
            )
        )
        seen: set[tuple[str, str, str, int | None]] = set()
        result: list[Finding] = []
        for finding in findings:
            key = (finding.source_tool, finding.rule_id, finding.path, finding.line)
            if key not in seen:
                seen.add(key)
                result.append(finding)
        return result

    def _verdict(self, findings: list[Finding]) -> str:
        severities = {finding.severity for finding in findings}
        if Severity.CRITICAL in severities:
            return "blocked"
        if Severity.HIGH in severities:
            return "remediation_required"
        if Severity.MEDIUM in severities:
            return "manual_review_required"
        return "insufficient_evidence_no_dynamic_test"

    def _sandbox_spool(self) -> tuple[Path, Path]:
        if self.settings.sandbox_spool_dir is None or self.sandbox_public_key is None:
            raise StoreError("Sandbox worker spool and trusted public key are required.")
        root = self.settings.sandbox_spool_dir
        inbox = root / "inbox"
        outbox = root / "outbox"
        inbox.mkdir(parents=True, exist_ok=True)
        outbox.mkdir(parents=True, exist_ok=True)
        return inbox, outbox

    def _unverified(self, job_id: str, error: str) -> dict[str, Any]:
        return {
            "job_id": job_id,
            "status": "unverified",
            "verification": {"valid": False, "error": error[:1000]},
            "dynamic_findings": [],
        }

    def _verified_sandbox_result(
        self,
        job_id: str,
        index: dict[str, Any],
        request_path: Path,
        result_path: Path,
        attestation_path: Path,
    ) -> dict[str, Any]:
        if self.sandbox_public_key is None:
            raise ProtocolError("Trusted worker public key is not configured.")
        if not request_path.is_file() or not attestation_path.is_file():
            raise ProtocolError("Request or attestation file is missing.")
        request_bytes = request_path.read_bytes()
        result_bytes = result_path.read_bytes()
        if len(request_bytes) > 64 * 1024:
            raise ProtocolError("Sandbox request exceeds protocol size limit.")
        if len(result_bytes) > 20 * 1024 * 1024:
            raise ProtocolError("Sandbox result exceeds protocol size limit.")
        request = json.loads(request_bytes.decode("utf-8"))
        result = SandboxResult.model_validate_json(result_bytes)
        attestation = SandboxAttestation.model_validate_json(attestation_path.read_bytes())
        request_digest = sha256_json(request)
        expected = {
            "job_id": job_id,
            "artifact_id": index["artifact_id"],
            "audit_id": index["audit_id"],
            "nonce": index["nonce"],
            "payload_digest": index["payload_digest"],
            "request_digest": request_digest,
        }
        if request_digest != index.get("request_digest"):
            raise ProtocolError("Request digest does not match the control job index.")
        for field in ("job_id", "artifact_id", "audit_id", "nonce", "payload_digest"):
            value = expected[field]
            if request.get(field) != value:
                raise ProtocolError(f"Request field does not match job index: {field}")
            if getattr(result, field) != value:
                raise ProtocolError(f"Result field does not match job binding: {field}")
        if result.request_digest != request_digest:
            raise ProtocolError("Result request_digest does not match request content.")
        result_digest = sha256_bytes(result_bytes)
        if attestation.result_sha256 != result_digest:
            raise ProtocolError("Result digest does not match the signed attestation.")
        for field in ("job_id", "nonce", "request_digest", "payload_digest"):
            if getattr(attestation, field) != expected[field]:
                raise ProtocolError(f"Attestation binding mismatch: {field}")
        if result.status == "completed" and (
            result.target != index["target"] or result.platform != index["platform"]
        ):
            raise ProtocolError("Result target or platform does not match job index.")
        verify_attestation(attestation, self.sandbox_public_key)
        payload = result.model_dump(mode="json")
        payload["evidence_directory"] = str(result_path.parent)
        payload["verification"] = {
            "valid": True,
            "signer_id": attestation.signer_id,
            "signed_at": attestation.signed_at,
            "result_sha256": result_digest,
        }
        return payload

    def _sandbox_results_for_audit(self, audit_id: str) -> list[dict[str, Any]]:
        index_dir = self.store.root / "sandbox-index"
        if not index_dir.exists():
            return []
        results: list[dict[str, Any]] = []
        for path in sorted(index_dir.glob("*.json")):
            index = read_json(path)
            if index.get("audit_id") != audit_id:
                continue
            try:
                state = self.get_sandbox_run(index["job_id"])
            except StoreError as exc:
                state = {"status": "unavailable", "error": str(exc)}
            results.append({**index, **state})
        return results

    def _combined_verdict(
        self,
        static_findings: list[dict[str, Any]],
        sandbox_results: list[dict[str, Any]],
    ) -> str:
        severities = {Severity(item["severity"]) for item in static_findings}
        completed = False
        for result in sandbox_results:
            verified = (result.get("verification") or {}).get("valid") is True
            if result.get("status") == "completed" and verified:
                completed = True
                for item in result.get("dynamic_findings") or []:
                    severities.add(Severity(item["severity"]))
        if Severity.CRITICAL in severities:
            return "blocked"
        if Severity.HIGH in severities:
            return "remediation_required"
        if Severity.MEDIUM in severities:
            return "manual_review_required"
        if completed:
            return "conditional_pass_bounded_scope"
        return "insufficient_evidence_no_dynamic_test"

    def _validate_audit_id(self, audit_id: str) -> None:
        if not audit_id.startswith("aud-") or not audit_id.replace("-", "").isalnum():
            raise StoreError("Invalid audit identifier.")
