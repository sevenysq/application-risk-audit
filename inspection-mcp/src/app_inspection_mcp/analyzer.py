from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .config import Settings
from .models import Finding, Severity


TEXT_EXTENSIONS = {
    ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".mjs", ".cjs", ".ts",
    ".hta", ".html", ".htm", ".css", ".bat", ".cmd", ".sh", ".py", ".rb",
    ".php", ".java", ".cs", ".go", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp",
    ".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".xml", ".csproj", ".sln", ".sql", ".md", ".txt", ".env",
}

AI_TOOL_CONFIG_NAMES = {
    "skill.md", "agents.md", "claude.md", ".cursorrules", "mcp.json", ".mcp.json",
}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    severity: Severity
    confidence: str
    title: str
    pattern: re.Pattern[str]
    description: str
    remediation: str
    extensions: frozenset[str] | None = None
    names: frozenset[str] | None = None

    def applies(self, path: Path) -> bool:
        if self.extensions is not None and path.suffix.lower() not in self.extensions:
            return False
        if self.names is not None and path.name.lower() not in self.names:
            return False
        return True


def _rule(
    rule_id: str,
    category: str,
    severity: Severity,
    confidence: str,
    title: str,
    pattern: str,
    description: str,
    remediation: str,
    *,
    extensions: set[str] | None = None,
    names: set[str] | None = None,
    flags: int = re.I | re.M,
) -> Rule:
    return Rule(
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=confidence,
        title=title,
        pattern=re.compile(pattern, flags),
        description=description,
        remediation=remediation,
        extensions=frozenset(extensions) if extensions else None,
        names=frozenset(names) if names else None,
    )


RULES = (
    _rule(
        "SEC-001", "secret", Severity.HIGH, "high",
        "Private key material is present",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        "The artifact contains text consistent with a private key.",
        "Remove and rotate the key, then load secrets from a credential store.",
    ),
    _rule(
        "SEC-002", "secret", Severity.HIGH, "high",
        "GitHub token pattern is present",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
        "The artifact contains a token-shaped value that may authenticate to GitHub.",
        "Revoke the token and inject a replacement from the host credential store.",
    ),
    _rule(
        "SEC-003", "secret", Severity.HIGH, "medium",
        "Cloud access key pattern is present",
        r"\bAKIA[0-9A-Z]{16}\b",
        "The artifact contains a cloud access key identifier pattern.",
        "Validate and rotate the credential, then remove it from the artifact and history.",
    ),
    _rule(
        "SEC-004", "secret", Severity.MEDIUM, "medium",
        "Credential-like assignment is present",
        r"\b(?:password|passwd|pwd|secret|token|api[_-]?key)\b\s*[:=]\s*[\"'][^\"'\r\n]{4,}[\"']",
        "A literal value is assigned to a credential-like field.",
        "Replace literal credentials with runtime secret injection or a protected local store.",
    ),
    _rule(
        "EXEC-001", "dangerous_execution", Severity.HIGH, "high",
        "PowerShell dynamically evaluates an expression",
        r"\b(?:Invoke-Expression|IEX)\b|\b\[scriptblock\]::Create\s*\(",
        "Dynamic PowerShell evaluation can turn data into executable code.",
        "Use fixed commands and validated parameter values instead of dynamic evaluation.",
        extensions={".ps1", ".psm1", ".psd1"},
    ),
    _rule(
        "EXEC-002", "dangerous_execution", Severity.HIGH, "high",
        "PowerShell encoded command is used",
        r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,200}(?:-EncodedCommand|-enc)\b",
        "Encoded commands hide executable payloads from review.",
        "Replace encoded commands with a signed, reviewable script and explicit arguments.",
    ),
    _rule(
        "EXEC-003", "dangerous_execution", Severity.HIGH, "medium",
        "Script creates a shell object and executes commands",
        r"ActiveXObject\s*\(\s*[\"'](?:WScript\.Shell|Shell\.Application)[\"']\s*\)|CreateObject\s*\(\s*[\"'](?:WScript\.Shell|Shell\.Application)[\"']\s*\)",
        "The script can execute commands or files in the current user's context.",
        "Replace shell execution with a fixed native capability; validate and authorize every action.",
        extensions={".hta", ".html", ".htm", ".js", ".vbs", ".vbe"},
    ),
    _rule(
        "EXEC-004", "dangerous_execution", Severity.MEDIUM, "medium",
        "Script bypasses PowerShell execution policy",
        r"ExecutionPolicy\s+Bypass",
        "ExecutionPolicy Bypass weakens a defense-in-depth control.",
        "Use signed scripts with a controlled execution policy.",
    ),
    _rule(
        "EXEC-005", "dangerous_execution", Severity.MEDIUM, "medium",
        "Recursive deletion is present",
        r"\bRemove-Item\b[^\r\n]*-Recurse|\b(?:rm|del|rd|rmdir)\b[^\r\n]*(?:-rf|/s)\b",
        "Recursive deletion can destroy data if a path is wrong or attacker-controlled.",
        "Constrain deletion to an explicit workspace and require an allow-list and confirmation.",
    ),
    _rule(
        "NET-001", "network", Severity.LOW, "medium",
        "Non-loopback plaintext HTTP endpoint is present",
        r"http://(?!127\.0\.0\.1\b|localhost\b|\[::1\])[^\s\"'<>]+",
        "Plaintext HTTP does not protect credentials or response integrity.",
        "Use HTTPS with hostname and certificate validation, or an approved local transport.",
    ),
    _rule(
        "AUTO-001", "persistence", Severity.MEDIUM, "medium",
        "Script installs or references an automatic startup entry",
        r"SpecialFolders\s*\(\s*[\"']Startup[\"']\s*\)|CurrentVersion\\Run\b|Register-ScheduledTask\b|New-Service\b",
        "Automatic startup creates persistent execution and can run tampered code at login.",
        "Install code to a protected directory, sign it, and require a deliberate startup decision.",
    ),
    _rule(
        "DESER-001", "unsafe_deserialization", Severity.MEDIUM, "medium",
        "Unsafe native deserialization API is referenced",
        r"\b(?:pickle\.loads?|joblib\.load|yaml\.load)\s*\(",
        "Deserializing untrusted data can execute code or create unsafe objects.",
        "Use a data-only format and safe loaders; inspect model files only in isolation.",
        extensions={".py"},
    ),
    _rule(
        "MODEL-001", "model_file", Severity.MEDIUM, "medium",
        "Unsafe model serialization file extension is present",
        r".",
        "Pickle/joblib model files may execute code when loaded by an untrusted loader.",
        "Prefer safe tensor formats, verify digests, and inspect model artifacts in isolation.",
        extensions={".pkl", ".pickle", ".joblib"},
    ),
)


def _decode_text(data: bytes) -> str | None:
    if b"\x00" in data[:4096] and not (data[:2] in {b"\xff\xfe", b"\xfe\xff"}):
        return None
    for encoding in ("utf-8-sig", "utf-16", "utf-8"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", errors="replace")


def _finding(
    artifact_id: str,
    rule: Rule,
    path: str = "",
    line: int | None = None,
    *,
    evidence: dict | None = None,
) -> Finding:
    return Finding(
        id="find-" + uuid.uuid4().hex[:12],
        artifact_id=artifact_id,
        source_tool="builtin",
        rule_id=rule.rule_id,
        category=rule.category,
        severity=rule.severity,
        confidence=rule.confidence,
        title=rule.title,
        path=path,
        line=line,
        description=rule.description,
        remediation=rule.remediation,
        evidence=evidence or {},
    )


class BuiltInAnalyzer:
    def __init__(self, settings: Settings):
        self.settings = settings

    def analyze(self, artifact_id: str, source_dir: Path, manifest: dict) -> list[Finding]:
        findings: list[Finding] = []
        for entry in manifest["files"]:
            relative = entry["path"]
            path = source_dir / Path(*relative.split("/"))
            suffix = path.suffix.lower()
            if suffix in {".pkl", ".pickle", ".joblib"}:
                model_rule = next(rule for rule in RULES if rule.rule_id == "MODEL-001")
                findings.append(_finding(artifact_id, model_rule, relative))
                continue
            if not self._is_text_candidate(path, entry["size"]):
                continue
            text = _decode_text(path.read_bytes())
            if text is None:
                continue
            findings.extend(self._apply_rules(artifact_id, path, relative, text, {suffix}))
            findings.extend(self._context_findings(artifact_id, path, relative, text))
            if path.name.lower() == "package.json":
                findings.extend(self._package_hook_findings(artifact_id, relative, text))
            relative_parts = {part.lower() for part in relative.split("/")}
            if path.name.lower() in AI_TOOL_CONFIG_NAMES or ".codex" in relative_parts:
                findings.append(
                    _finding(
                        artifact_id,
                        Rule(
                            "AI-001", "ai_tool_config", Severity.INFORMATIONAL, "high",
                            "AI agent or MCP configuration is present", re.compile("."),
                            "Agent instructions, tools, or MCP configuration can affect model behavior and local execution.",
                            "Review declared tools, permissions, prompt provenance, and network access before activation.",
                        ),
                        relative,
                    )
                )
        return self._deduplicate(findings)

    def _is_text_candidate(self, path: Path, size: int) -> bool:
        if size > self.settings.max_text_file_bytes:
            return False
        if path.suffix.lower() in TEXT_EXTENSIONS or path.name.startswith("."):
            return True
        if path.name.lower() in {"dockerfile", "makefile", "jenkinsfile"}:
            return True
        try:
            sample = path.read_bytes()[:4096]
        except OSError:
            return False
        return bool(sample) and b"\x00" not in sample and sum(byte >= 9 for byte in sample) / len(sample) > 0.85

    def _apply_rules(
        self,
        artifact_id: str,
        path: Path,
        relative: str,
        text: str,
        extensions: set[str],
    ) -> list[Finding]:
        findings: list[Finding] = []
        for rule in RULES:
            if rule.extensions is not None and extensions.isdisjoint(rule.extensions):
                continue
            for match in rule.pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                evidence = {"match_redacted": True}
                findings.append(_finding(artifact_id, rule, relative, line, evidence=evidence))
                break
        return findings

    def _context_findings(self, artifact_id: str, path: Path, relative: str, text: str) -> list[Finding]:
        if path.suffix.lower() not in {".hta", ".html", ".htm", ".js"}:
            return []
        has_eval = re.search(r"\beval\s*\(|\bnew\s+Function\s*\(", text, re.I)
        has_network = re.search(
            r"XMLHttpRequest|ActiveXObject\s*\(\s*[\"'](?:MSXML2\.XMLHTTP|WinHttp\.WinHttpRequest)|fetch\s*\(",
            text,
            re.I,
        )
        if not has_eval or not has_network:
            return []
        line = text.count("\n", 0, has_eval.start()) + 1
        rule = Rule(
            "HTA-001", "dangerous_execution", Severity.HIGH, "high",
            "Script evaluates content in a network-capable HTA/browser context", re.compile("."),
            "Dynamic evaluation and network clients in the same script can turn a tampered response into code execution.",
            "Use JSON.parse, a strict Content Security Policy, and a modern WebView with no unnecessary ActiveX or host bridges.",
        )
        return [_finding(artifact_id, rule, relative, line, evidence={"match_redacted": True})]

    def _package_hook_findings(self, artifact_id: str, relative: str, text: str) -> list[Finding]:
        try:
            package = json.loads(text)
        except json.JSONDecodeError:
            return []
        scripts = package.get("scripts") if isinstance(package, dict) else None
        if not isinstance(scripts, dict):
            return []
        hooks = {"preinstall", "install", "postinstall", "prepare"}
        findings: list[Finding] = []
        for hook in sorted(hooks.intersection(scripts)):
            rule = Rule(
                "PKG-001", "install_hook", Severity.MEDIUM, "high",
                f"Package lifecycle hook '{hook}' is enabled", re.compile("."),
                "Installing this package can execute project-controlled code before review.",
                "Remove the hook or run package installation only in an isolated builder with pinned dependencies.",
            )
            findings.append(_finding(artifact_id, rule, relative, evidence={"hook": hook}))
        return findings

    def _deduplicate(self, findings: Iterable[Finding]) -> list[Finding]:
        seen: set[tuple[str, str, int | None]] = set()
        result: list[Finding] = []
        for finding in findings:
            key = (finding.rule_id, finding.path, finding.line)
            if key not in seen:
                seen.add(key)
                result.append(finding)
        return result
