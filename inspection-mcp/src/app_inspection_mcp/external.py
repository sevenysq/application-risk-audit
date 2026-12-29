from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

from .config import Settings
from .models import EngineResult, Finding, Severity


SUPPORTED_ENGINES = ("gitleaks", "semgrep", "trivy", "osv-scanner", "jscpd")


def _safe_env() -> dict[str, str]:
    allowed = {"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "LANG", "LC_ALL", "NO_COLOR"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    env["NO_COLOR"] = "1"
    return env


def _severity(value: str | None, default: Severity = Severity.MEDIUM) -> Severity:
    normalized = (value or "").strip().lower()
    return {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "error": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "warning": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFORMATIONAL,
        "informational": Severity.INFORMATIONAL,
    }.get(normalized, default)


def _safe_error(value: str) -> str:
    text = value.replace("\x00", " ").strip()
    text = re.sub(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b", "<redacted-token>", text)
    text = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "<redacted-cloud-key>", text)
    text = re.sub(
        r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b(\s*[:=]\s*)[\"'][^\"'\r\n]*[\"']",
        r"\1\2<redacted>",
        text,
    )
    return text[:400]


def _finding(
    artifact_id: str,
    tool: str,
    rule_id: str,
    category: str,
    severity: Severity,
    title: str,
    path: str = "",
    line: int | None = None,
    description: str = "",
    remediation: str = "",
) -> Finding:
    return Finding(
        id="find-" + uuid.uuid4().hex[:12],
        artifact_id=artifact_id,
        source_tool=tool,
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence="medium",
        title=title,
        path=path,
        line=line,
        description=description,
        remediation=remediation,
        evidence={"match_redacted": True},
    )


class ExternalEngines:
    def __init__(self, settings: Settings):
        self.settings = settings
        unknown = sorted(set(settings.external_engines) - set(SUPPORTED_ENGINES))
        if unknown:
            raise ValueError("Unsupported external engines: " + ", ".join(unknown))

    def capabilities(self) -> dict[str, dict[str, Any]]:
        capabilities: dict[str, dict[str, Any]] = {}
        for name in SUPPORTED_ENGINES:
            executable = shutil.which(name)
            capabilities[name] = {
                "available": bool(executable),
                "enabled": name in self.settings.external_engines,
                "executable": executable,
                "version": self._version(name, executable) if executable else None,
            }
        if self.settings.semgrep_config:
            capabilities["semgrep"]["config_configured"] = True
        return capabilities

    def run(self, artifact_id: str, source_dir: Path, work_dir: Path) -> list[EngineResult]:
        results: list[EngineResult] = []
        for name in self.settings.external_engines:
            executable = shutil.which(name)
            version = self._version(name, executable) if executable else None
            if not executable:
                results.append(EngineResult(name=name, status="unavailable", error="Executable is not installed."))
                continue
            try:
                findings = getattr(self, "_run_" + name.replace("-", "_"))(
                    artifact_id, source_dir, work_dir / name, executable
                )
                results.append(EngineResult(name=name, status="completed", version=version, findings=findings))
            except Exception as exc:
                results.append(
                    EngineResult(
                        name=name,
                        status="failed",
                        version=version,
                        error=str(exc)[:500],
                    )
                )
        return results

    def _version(self, name: str, executable: str | None) -> str | None:
        if not executable:
            return None
        flag = "--version" if name in {"semgrep", "trivy", "osv-scanner", "jscpd"} else "version"
        try:
            completed = subprocess.run(
                [executable, flag],
                shell=False,
                capture_output=True,
                text=True,
                timeout=15,
                env=_safe_env(),
                check=False,
            )
            output = (completed.stdout or completed.stderr).strip().splitlines()
            return output[0][:200] if output else None
        except Exception:
            return None

    def _execute(self, args: list[str], work_dir: Path, timeout: int | None = None) -> None:
        work_dir.mkdir(parents=True, exist_ok=True)
        temp_dir = work_dir / "tmp"
        temp_dir.mkdir(exist_ok=True)
        env = _safe_env()
        env.update(
            {
                "TEMP": str(temp_dir),
                "TMP": str(temp_dir),
                "XDG_CACHE_HOME": str(work_dir / "cache"),
                "SEMGREP_SEND_METRICS": "off",
                "TRIVY_NO_PROGRESS": "true",
            }
        )
        completed = subprocess.run(
            args,
            cwd=work_dir,
            shell=False,
            capture_output=True,
            timeout=timeout or self.settings.scanner_timeout_seconds,
            env=env,
            check=False,
        )
        if completed.returncode not in {0}:
            detail = (completed.stderr or completed.stdout).decode("utf-8", errors="replace").strip()
            raise RuntimeError(_safe_error(detail) or f"Scanner exited with {completed.returncode}")

    def _load_json(self, path: Path) -> Any:
        if not path.exists():
            raise RuntimeError(f"Scanner did not create expected report: {path.name}")
        if path.stat().st_size > self.settings.max_total_bytes:
            raise RuntimeError("Scanner report exceeds configured size limit.")
        return json.loads(path.read_text(encoding="utf-8-sig"))

    def _run_gitleaks(self, artifact_id: str, source_dir: Path, work_dir: Path, executable: str) -> list[Finding]:
        report = work_dir / "gitleaks.json"
        args = [
            executable, "dir", str(source_dir), "--report-format", "json",
            "--report-path", str(report), "--redact", "--no-banner", "--exit-code", "0",
        ]
        self._execute(args, work_dir)
        data = self._load_json(report)
        findings: list[Finding] = []
        for item in data if isinstance(data, list) else []:
            findings.append(
                _finding(
                    artifact_id,
                    "gitleaks",
                    str(item.get("RuleID") or "secret"),
                    "secret",
                    Severity.HIGH,
                    str(item.get("Description") or "Potential secret detected"),
                    str(item.get("File") or ""),
                    item.get("StartLine"),
                    "Gitleaks detected a credential-like value. The matched value is omitted.",
                    "Validate whether the value is live, rotate it, and remove it from the artifact and history.",
                )
            )
        return findings

    def _run_semgrep(self, artifact_id: str, source_dir: Path, work_dir: Path, executable: str) -> list[Finding]:
        if not self.settings.semgrep_config:
            raise RuntimeError("INSPECTION_MCP_SEMGREP_CONFIG is required for Semgrep execution.")
        report = work_dir / "semgrep.json"
        args = [
            executable, "scan", "--json", "--metrics=off", "--disable-version-check",
            "--quiet", "--config", self.settings.semgrep_config,
            "--output", str(report), str(source_dir),
        ]
        self._execute(args, work_dir)
        data = self._load_json(report)
        findings: list[Finding] = []
        for item in data.get("results", []):
            extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
            metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
            start = item.get("start") if isinstance(item.get("start"), dict) else {}
            findings.append(
                _finding(
                    artifact_id,
                    "semgrep",
                    str(item.get("check_id") or "semgrep"),
                    str(metadata.get("category") or "static_analysis"),
                    _severity(str(extra.get("severity") or "")),
                    str(metadata.get("message") or item.get("check_id") or "Semgrep finding"),
                    str(item.get("path") or ""),
                    start.get("line"),
                    str(extra.get("message") or "Semgrep reported a potential issue."),
                    "Review data flow and reachability, then apply the narrowest fix and a regression test.",
                )
            )
        return findings

    def _run_trivy(self, artifact_id: str, source_dir: Path, work_dir: Path, executable: str) -> list[Finding]:
        report = work_dir / "trivy.json"
        args = [
            executable, "fs", "--format", "json", "--output", str(report),
            "--quiet", str(source_dir),
        ]
        self._execute(args, work_dir)
        data = self._load_json(report)
        findings: list[Finding] = []
        for result in data.get("Results", []):
            target = str(result.get("Target") or "")
            for item in result.get("Vulnerabilities") or []:
                findings.append(
                    _finding(
                        artifact_id,
                        "trivy",
                        str(item.get("VulnerabilityID") or "vulnerability"),
                        "dependency",
                        _severity(str(item.get("Severity") or "")),
                        str(item.get("Title") or item.get("VulnerabilityID") or "Known vulnerability"),
                        target,
                        None,
                        str(item.get("Description") or "Trivy matched a known vulnerability."),
                        "Confirm dependency reachability and upgrade or remove the affected component.",
                    )
                )
            for item in result.get("Misconfigurations") or []:
                findings.append(
                    _finding(
                        artifact_id,
                        "trivy",
                        str(item.get("ID") or "misconfiguration"),
                        "configuration",
                        _severity(str(item.get("Severity") or "")),
                        str(item.get("Title") or "Configuration issue"),
                        target,
                        None,
                        str(item.get("Message") or "Trivy matched a configuration issue."),
                        str(item.get("Resolution") or "Apply the recommended configuration fix."),
                    )
                )
            for item in result.get("Secrets") or []:
                findings.append(
                    _finding(
                        artifact_id,
                        "trivy",
                        str(item.get("RuleID") or "secret"),
                        "secret",
                        _severity(str(item.get("Severity") or "HIGH"), Severity.HIGH),
                        str(item.get("Title") or "Potential secret detected"),
                        target,
                        item.get("StartLine"),
                        "Trivy detected a credential-like value. The matched value is omitted.",
                        "Validate, rotate, and remove the credential from the artifact.",
                    )
                )
        return findings

    def _run_osv_scanner(self, artifact_id: str, source_dir: Path, work_dir: Path, executable: str) -> list[Finding]:
        report = work_dir / "osv.json"
        args = [
            executable, "scan", "source", "--recursive", "--format", "json",
            "--output", str(report), str(source_dir),
        ]
        self._execute(args, work_dir)
        data = self._load_json(report)
        findings: list[Finding] = []
        packages = data.get("results") if isinstance(data, dict) else data
        for result in packages or []:
            source = result.get("source") if isinstance(result, dict) else {}
            path = str(source.get("path") or "") if isinstance(source, dict) else ""
            for package in result.get("packages", []) if isinstance(result, dict) else []:
                package_info = package.get("package") or {}
                for item in package.get("vulnerabilities") or []:
                    findings.append(
                        _finding(
                            artifact_id,
                            "osv-scanner",
                            str(item.get("id") or "osv"),
                            "dependency",
                            _severity(str(item.get("database_specific", {}).get("severity") or ""), Severity.MEDIUM),
                            str(item.get("summary") or item.get("id") or "Known dependency vulnerability"),
                            path,
                            None,
                            f"{package_info.get('ecosystem', '')}:{package_info.get('name', '')}",
                            "Determine whether the package is used, then upgrade or remove it.",
                        )
                    )
        return findings

    def _run_jscpd(self, artifact_id: str, source_dir: Path, work_dir: Path, executable: str) -> list[Finding]:
        args = [
            executable, str(source_dir), "--reporters", "json", "--output", str(work_dir),
            "--report-name", "jscpd-report",
        ]
        self._execute(args, work_dir)
        candidates = list(work_dir.glob("*jscpd*.json"))
        if not candidates:
            raise RuntimeError("jscpd did not create a JSON report.")
        data = self._load_json(candidates[0])
        findings: list[Finding] = []
        for item in data.get("duplicates") or []:
            first = item.get("firstFile") or {}
            findings.append(
                _finding(
                    artifact_id,
                    "jscpd",
                    "JS-CPD-001",
                    "duplication",
                    Severity.LOW,
                    "Duplicated code block detected",
                    str(first.get("name") or ""),
                    first.get("start"),
                    f"jscpd reported {item.get('lines', 'an unknown number of')} duplicated lines.",
                    "Review semantic ownership and consolidate only after characterization tests.",
                )
            )
        return findings
