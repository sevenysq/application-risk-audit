from __future__ import annotations

import hashlib
import json
import os
import platform as platform_module
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

import psutil

from . import __version__
from .config import IsolationError, WorkerSettings


MAX_RUNTIME_SECONDS = 300
MAX_REQUEST_BYTES = 64 * 1024
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def redact_text(value: str) -> str:
    text = value.replace("\x00", " ")
    text = re.sub(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
        "<redacted-token>",
        text,
    )
    text = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "<redacted-cloud-key>", text)
    text = re.sub(
        r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b(\s*[:=]\s*)[\"']?([^\"'\s,;]{4,})[\"']?",
        r"\1\2<redacted>",
        text,
    )
    return text


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_tree(root: Path) -> dict[str, dict[str, int | str]]:
    snapshot: dict[str, dict[str, int | str]] = {}
    if not root.exists():
        return snapshot
    for current, directories, files in os.walk(root, followlinks=False):
        directories.sort()
        for name in sorted(files):
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            snapshot[relative] = {"size": path.stat().st_size, "sha256": sha256_file(path)}
    return snapshot


def payload_digest(payload: Path) -> str:
    snapshot = snapshot_tree(payload)
    files = [
        {"path": path, "size": snapshot[path]["size"], "sha256": snapshot[path]["sha256"]}
        for path in sorted(snapshot)
    ]
    return sha256_json({"files": files})


def diff_snapshot(before: dict[str, Any], after: dict[str, Any]) -> dict[str, list[str]]:
    before_keys = set(before)
    after_keys = set(after)
    added = sorted(after_keys - before_keys)
    deleted = sorted(before_keys - after_keys)
    modified = sorted(
        key for key in before_keys.intersection(after_keys)
        if before[key]["sha256"] != after[key]["sha256"] or before[key]["size"] != after[key]["size"]
    )
    return {"added": added, "modified": modified, "deleted": deleted}


def _copy_tree_no_symlinks(source: Path, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=False)
    for current, directories, files in os.walk(source, followlinks=False):
        directories[:] = sorted(directories)
        current_path = Path(current)
        for directory in directories:
            if (current_path / directory).is_symlink():
                raise ValueError("Payload contains a symlink.")
        for filename in sorted(files):
            path = current_path / filename
            if path.is_symlink():
                raise ValueError("Payload contains a symlink.")
            relative = path.relative_to(source)
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, destination)


def _safe_relative_target(value: str) -> str:
    relative = PurePosixPath(value.replace("\\", "/"))
    if relative.is_absolute() or ".." in relative.parts or any(":" in part for part in relative.parts):
        raise ValueError("Target must be a safe relative path.")
    return relative.as_posix()


def _command_for_target(target: Path, requested_platform: str) -> list[str]:
    current = "windows" if os.name == "nt" else "linux"
    if requested_platform != current:
        raise ValueError(f"Worker platform is {current}, job requests {requested_platform}.")
    suffix = target.suffix.lower()
    if current == "windows":
        if suffix == ".ps1":
            executable = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
            if not executable:
                raise ValueError("PowerShell is not installed in the worker image.")
            return [executable, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(target)]
        if suffix == ".hta":
            executable = shutil.which("mshta.exe") or str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "mshta.exe")
            return [executable, str(target)]
        if suffix == ".vbs":
            executable = shutil.which("wscript.exe") or str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wscript.exe")
            return [executable, "//B", str(target)]
        if suffix in {".bat", ".cmd"}:
            if re.search(r"[&|<>^%!]", target.name):
                raise ValueError("Batch target name contains unsafe command-shell characters.")
            executable = os.environ.get("ComSpec") or str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe")
            return [executable, "/d", "/c", "call", str(target)]
        if suffix == ".msi":
            executable = shutil.which("msiexec.exe") or str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "msiexec.exe")
            return [executable, "/i", str(target), "/qn", "/norestart"]
        if suffix == ".exe":
            return [str(target)]
        if suffix == ".py":
            return [sys.executable, "-I", str(target)]
        if suffix in {".js", ".mjs", ".cjs"}:
            executable = shutil.which("node.exe")
            if not executable:
                raise ValueError("Node.js is not installed in the worker image.")
            return [executable, str(target)]
    else:
        if suffix == ".sh":
            return ["/bin/sh", str(target)]
        if suffix == ".py":
            executable = shutil.which("python3")
            if not executable:
                raise ValueError("python3 is not installed in the worker image.")
            return [executable, "-I", str(target)]
        if suffix in {".js", ".mjs", ".cjs"}:
            executable = shutil.which("node")
            if not executable:
                raise ValueError("Node.js is not installed in the worker image.")
            return [executable, str(target)]
        if os.access(target, os.X_OK):
            return [str(target)]
    raise ValueError(f"Unsupported target type for {current}: {target.name}")


def _sandbox_environment(workspace: Path, home: Path, temp: Path) -> dict[str, str]:
    if os.name == "nt":
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        env = {
            "SystemRoot": system_root,
            "WINDIR": system_root,
            "ComSpec": os.environ.get("ComSpec", str(Path(system_root) / "System32" / "cmd.exe")),
            "PATH": ";".join(
                [
                    str(Path(system_root) / "System32"),
                    system_root,
                    str(Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0"),
                    str(Path(sys.executable).parent),
                ]
            ),
            "PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
            "HOME": str(home),
            "USERPROFILE": str(home),
            "APPDATA": str(home / "AppData" / "Roaming"),
            "LOCALAPPDATA": str(home / "AppData" / "Local"),
            "TEMP": str(temp),
            "TMP": str(temp),
        }
    else:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "TMPDIR": str(temp),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
        }
    return env


def _prepare_target_directories(work_root: Path, settings: WorkerSettings) -> None:
    if os.name == "nt":
        icacls = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe")
        principal = settings.target_user if settings.target_domain in {"", "."} else f"{settings.target_domain}\\{settings.target_user}"
        completed = subprocess.run(
            [icacls, str(work_root), "/grant", principal + ":(OI)(CI)M", "/T", "/Q", "/C"],
            shell=False,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if completed.returncode != 0:
            raise IsolationError("Unable to grant the isolated target directory to the target identity.")
        return
    import pwd

    entry = pwd.getpwnam(settings.target_user)
    if os.geteuid() != 0 or entry.pw_uid == os.geteuid():
        raise IsolationError("Worker must run as root and use a different target UID on Linux.")
    if os.geteuid() == 0:
        os.chown(work_root, entry.pw_uid, entry.pw_gid)
        for current, directories, files in os.walk(work_root):
            os.chown(current, entry.pw_uid, entry.pw_gid)
            for name in directories:
                os.chown(Path(current) / name, entry.pw_uid, entry.pw_gid)
            for name in files:
                os.chown(Path(current) / name, entry.pw_uid, entry.pw_gid)


def _resolve_identity_pair(settings: WorkerSettings) -> tuple[str, str]:
    if os.name == "nt":
        principal = (
            settings.target_user
            if settings.target_domain in {"", "."}
            else f"{settings.target_domain}\\{settings.target_user}"
        )
        if not re.fullmatch(r"[A-Za-z0-9_.@\\-]{1,200}", principal):
            raise IsolationError("Target Windows account name contains unsupported characters.")
        whoami = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "whoami.exe")
        current = subprocess.run(
            [whoami, "/user", "/fo", "csv", "/nh"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        current_parts = [part.strip().strip('"') for part in current.stdout.strip().split(",")]
        if current.returncode != 0 or not current_parts or not current_parts[-1].startswith("S-"):
            raise IsolationError("Unable to resolve the Worker Windows SID.")
        powershell = str(
            Path(os.environ.get("SystemRoot", r"C:\Windows"))
            / "System32"
            / "WindowsPowerShell"
            / "v1.0"
            / "powershell.exe"
        )
        translated = subprocess.run(
            [
                powershell,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$args[0]; $a=[System.Security.Principal.NTAccount]::new($args[0]); $a.Translate([System.Security.Principal.SecurityIdentifier]).Value",
                principal,
            ],
            shell=False,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        target_sid = (translated.stdout or "").strip().splitlines()[-1:] or [""]
        target_sid_value = target_sid[0].strip()
        if translated.returncode != 0 or not target_sid_value.startswith("S-"):
            raise IsolationError("Unable to resolve the target Windows SID.")
        if target_sid_value.upper() == current_parts[-1].upper():
            raise IsolationError("Target Windows SID must differ from the Worker SID.")
        return f"sid:{current_parts[-1]}", f"sid:{target_sid_value}"
    import pwd

    try:
        entry = pwd.getpwnam(settings.target_user)
    except KeyError as exc:
        raise IsolationError("Configured Linux target user does not exist.") from exc
    current_uid = os.geteuid()
    if current_uid != 0:
        raise IsolationError("Linux Worker must run as root to use a separate target UID.")
    if entry.pw_uid == current_uid:
        raise IsolationError("Target Linux UID must differ from the Worker UID.")
    return f"uid:{current_uid}", f"uid:{entry.pw_uid}"


def _start_target_process(
    command: list[str],
    workspace: Path,
    environment: dict[str, str],
    stdout_path: Path,
    stderr_path: Path,
    settings: WorkerSettings,
    work_root: Path,
    control_root: Path,
) -> subprocess.Popen:
    if os.name == "nt":
        script = control_root / "launch-target.ps1"
        spec_path = control_root / "launch-spec.json"
        spec_path.write_text(
            json.dumps(
                {
                    "file": command[0],
                    "arguments": command[1:],
                    "cwd": str(workspace),
                    "stdout": str(stdout_path),
                    "stderr": str(stderr_path),
                    "domain": settings.target_domain,
                    "user": settings.target_user,
                }
            ),
            encoding="utf-8",
        )
        script.write_text(
            """
$spec = Get-Content -Raw -LiteralPath '__SPEC__' | ConvertFrom-Json
$secure = ConvertTo-SecureString $env:INSPECTION_SANDBOX_TARGET_PASSWORD -AsPlainText -Force
$principal = if ($spec.domain -and $spec.domain -ne '.') { "$($spec.domain)\\$($spec.user)" } else { $spec.user }
$credential = [System.Management.Automation.PSCredential]::new($principal, $secure)
Remove-Item Env:INSPECTION_SANDBOX_TARGET_PASSWORD -ErrorAction SilentlyContinue
$quoted = @()
foreach ($argument in @($spec.arguments)) {
    $quoted += '"' + ([string]$argument).Replace('"', '\\"') + '"'
}
$process = Start-Process -FilePath $spec.file -ArgumentList ($quoted -join ' ') `
    -WorkingDirectory $spec.cwd -Credential $credential `
    -RedirectStandardOutput $spec.stdout -RedirectStandardError $spec.stderr -PassThru
$process.WaitForExit()
exit $process.ExitCode
""".replace("__SPEC__", str(spec_path)),
            encoding="utf-8-sig",
        )
        helper_env = dict(environment)
        helper_env["INSPECTION_SANDBOX_TARGET_PASSWORD"] = settings.target_password
        powershell = str(
            Path(os.environ.get("SystemRoot", r"C:\Windows"))
            / "System32"
            / "WindowsPowerShell"
            / "v1.0"
            / "powershell.exe"
        )
        return subprocess.Popen(
            [powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
            cwd=control_root,
            env=helper_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            creationflags=0x08000000,
        )
    import pwd

    entry = pwd.getpwnam(settings.target_user)
    with stdout_path.open("wb") as stdout_handle, stderr_path.open("wb") as stderr_handle:
        return subprocess.Popen(
            command,
            cwd=workspace,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=stdout_handle,
            stderr=stderr_handle,
            shell=False,
            user=entry.pw_uid if os.geteuid() == 0 else None,
            group=entry.pw_gid if os.geteuid() == 0 else None,
            extra_groups=[] if os.geteuid() == 0 else None,
        )


def _registry_snapshot(target_identity: str | None) -> tuple[dict[str, dict[str, str]], bool, str | None]:
    if os.name != "nt":
        return {}, True, None
    if not target_identity or not target_identity.startswith("sid:"):
        return {}, False, "Target SID is unavailable for Windows registry monitoring."
    import winreg

    keys = [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ]
    result: dict[str, dict[str, str]] = {}
    available = True
    for key_path in keys:
        values: dict[str, str] = {}
        try:
            with winreg.OpenKey(winreg.HKEY_USERS, target_identity[4:] + "\\" + key_path, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, value, value_type = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    values[name] = redact_text(str(value))[:1000]
                    index += 1
        except OSError:
            available = False
        result[key_path] = values
    error = None if available else "Target SID registry hive is not loaded or not readable."
    return result, available, error


def _registry_diff(before: dict[str, dict[str, str]], after: dict[str, dict[str, str]]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for key in sorted(set(before).union(after)):
        old = before.get(key, {})
        new = after.get(key, {})
        for name in sorted(set(new) - set(old)):
            changes.append({"key": key, "name": name, "action": "added", "value": new[name]})
        for name in sorted(set(old) - set(new)):
            changes.append({"key": key, "name": name, "action": "deleted"})
        for name in sorted(set(old).intersection(new)):
            if old[name] != new[name]:
                changes.append({"key": key, "name": name, "action": "modified", "value": new[name]})
    return changes


class RuntimeMonitor:
    def __init__(
        self,
        root_pid: int,
        baseline: set[int],
        started: float,
        settings: WorkerSettings,
        ignored_pids: set[int] | None = None,
    ):
        self.root_pid = root_pid
        self.baseline = baseline
        self.started = started
        self.settings = settings
        self.ignored_pids = ignored_pids or set()
        self.processes: dict[int, dict[str, Any]] = {}
        self.connections: dict[tuple[Any, ...], dict[str, Any]] = {}
        self.open_files: dict[tuple[int, str], dict[str, Any]] = {}
        self.poll_count = 0

    def poll(self) -> None:
        self.poll_count += 1
        observed_pids = set(self.processes)
        for process in psutil.process_iter(attrs=["pid", "ppid", "name", "exe", "cmdline", "create_time", "username"]):
            try:
                info = process.info
                pid = int(info["pid"])
                created = float(info.get("create_time") or 0)
                if pid in self.ignored_pids:
                    observed_pids.add(pid)
                    continue
                if pid == os.getpid() or pid in self.baseline or created < self.started - 1.0:
                    continue
                if pid not in self.processes and len(self.processes) < self.settings.max_events:
                    cmdline = info.get("cmdline") or []
                    self.processes[pid] = {
                        "pid": pid,
                        "ppid": info.get("ppid"),
                        "name": info.get("name"),
                        "username": info.get("username"),
                        "executable": info.get("exe"),
                        "command_line": redact_text(" ".join(str(part) for part in cmdline))[:2000],
                    }
                observed_pids.add(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            connections = []
        for connection in connections:
            if connection.pid not in observed_pids and connection.pid != self.root_pid:
                continue
            key = (connection.pid, connection.laddr, connection.raddr, connection.status)
            if key not in self.connections and len(self.connections) < self.settings.max_events:
                self.connections[key] = {
                    "pid": connection.pid,
                    "local_address": _endpoint(connection.laddr),
                    "remote_address": _endpoint(connection.raddr),
                    "status": connection.status,
                    "family": str(connection.family),
                    "type": str(connection.type),
                }
        if self.poll_count % 5 == 0:
            for pid in sorted(observed_pids.union({self.root_pid})):
                try:
                    for opened in psutil.Process(pid).open_files():
                        key = (pid, opened.path)
                        if key not in self.open_files and len(self.open_files) < self.settings.max_events:
                            self.open_files[key] = {"pid": pid, "path": opened.path}
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    continue

    def terminate_new_processes(self) -> list[int]:
        pids = set(self.processes).union({self.root_pid})
        for pid in list(pids):
            try:
                pids.update(child.pid for child in psutil.Process(pid).children(recursive=True))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        terminated: list[int] = []
        for pid in sorted(pids, reverse=True):
            if pid in self.baseline or pid == os.getpid():
                continue
            try:
                process = psutil.Process(pid)
                process.terminate()
                terminated.append(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        if terminated:
            running = []
            for pid in terminated:
                try:
                    process = psutil.Process(pid)
                    if process.is_running() and process.status() != psutil.STATUS_ZOMBIE:
                        running.append(process)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
            _, alive = psutil.wait_procs(running, timeout=1.0)
            for process in alive:
                try:
                    process.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pass
        return terminated


def _endpoint(value: Any) -> str | None:
    if not value:
        return None
    if isinstance(value, tuple) and len(value) >= 2:
        return f"{value[0]}:{value[1]}"
    return str(value)


def _is_loopback(endpoint: str | None) -> bool:
    if not endpoint:
        return True
    host = endpoint.rsplit(":", 1)[0].strip("[]")
    return host.startswith("127.") or host in {"::1", "0.0.0.0", "::"} or host.lower() == "localhost"


def _dynamic_findings(
    registry_changes: list[dict[str, Any]],
    file_changes: dict[str, dict[str, list[str]]],
    processes: list[dict[str, Any]],
    connections: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    startup_added = [
        path
        for change in file_changes.values()
        for path in change["added"]
        if "start menu" in path.lower() and "startup" in path.lower()
    ]
    if registry_changes or startup_added:
        findings.append(
            {
                "rule_id": "RUN-001",
                "severity": "high",
                "category": "persistence",
                "confidence": "high",
                "title": "Runtime persistence change observed",
                "description": "The target added or changed an automatic startup entry.",
                "evidence": {"registry_changes": registry_changes, "startup_files": startup_added},
            }
        )
    remote_connections = [item for item in connections if not _is_loopback(item.get("remote_address"))]
    if remote_connections:
        findings.append(
            {
                "rule_id": "RUN-002",
                "severity": "medium",
                "category": "network",
                "confidence": "medium",
                "title": "Non-loopback runtime connection observed",
                "description": "A process launched by the target opened or attempted an external network connection.",
                "evidence": {"connections": remote_connections[:200]},
            }
        )
    suspicious = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe", "rundll32.exe", "regsvr32.exe", "schtasks.exe"}
    hits = [item for item in processes if str(item.get("name", "")).lower() in suspicious]
    if hits:
        findings.append(
            {
                "rule_id": "RUN-003",
                "severity": "medium",
                "category": "process_behavior",
                "confidence": "low",
                "title": "High-capability child process observed",
                "description": "The target launched an interpreter or system utility that requires context review.",
                "evidence": {"processes": hits[:100]},
            }
        )
    outside_workspace = []
    for label, change in file_changes.items():
        if label.startswith("workspace"):
            continue
        for action in ("added", "modified"):
            outside_workspace.extend(f"{label}:{action}:{path}" for path in change[action])
    if outside_workspace:
        findings.append(
            {
                "rule_id": "RUN-004",
                "severity": "low",
                "category": "file_behavior",
                "confidence": "high",
                "title": "Files changed outside the target workspace",
                "description": "The target wrote to its disposable home or temporary directory.",
                "evidence": {"paths": outside_workspace[:200]},
            }
        )
    return findings


def inspect_isolation(settings: WorkerSettings, *, enforce_identity: bool = True) -> dict[str, Any]:
    worker_identity = None
    target_identity = settings.target_user or None
    try:
        settings.assert_isolated()
        if enforce_identity:
            worker_identity, target_identity = _resolve_identity_pair(settings)
        valid = True
        error = None
    except IsolationError as exc:
        valid = False
        error = str(exc)
    return {
        "valid": valid,
        "mode": settings.mode,
        "network": settings.network,
        "ephemeral": settings.ephemeral,
        "worker_identity": worker_identity,
        "target_identity": target_identity,
        "error": error,
        "platform": "windows" if os.name == "nt" else "linux",
        "python": platform_module.python_version(),
        "worker_version": __version__,
    }


def execute_job(
    job_dir: Path,
    result_dir: Path,
    settings: WorkerSettings,
    *,
    launcher=None,
) -> dict[str, Any]:
    job_dir = job_dir.resolve()
    result_dir = result_dir.resolve()
    result_dir.mkdir(parents=True, exist_ok=True)
    request_path = job_dir / "request.json"
    request: dict[str, Any] = {}
    started_at = utc_now()
    work_root: Path | None = None
    control_root: Path | None = None
    try:
        if request_path.stat().st_size > MAX_REQUEST_BYTES:
            raise ValueError("Sandbox request exceeds maximum size.")
        request = json.loads(request_path.read_text(encoding="utf-8"))
        settings.assert_isolated()
        worker_identity = None
        target_identity = None
        if launcher is None:
            worker_identity, target_identity = _resolve_identity_pair(settings)
        job_id = str(request["job_id"])
        nonce = str(request["nonce"])
        expected_payload_digest = str(request["payload_digest"])
        if not HEX64.fullmatch(nonce) or not HEX64.fullmatch(expected_payload_digest):
            raise ValueError("Sandbox request binding digest is invalid.")
        request_digest = sha256_json(request)
        timeout = int(request.get("timeout_seconds", 60))
        if timeout < 1 or timeout > MAX_RUNTIME_SECONDS:
            raise ValueError(f"timeout_seconds must be between 1 and {MAX_RUNTIME_SECONDS}.")
        requested_platform = str(request["platform"]).lower()
        relative_target = _safe_relative_target(str(request["target"]))
        payload = job_dir / "payload"
        if not payload.is_dir() or payload.is_symlink():
            raise ValueError("Job payload directory is missing.")
        actual_payload_digest = payload_digest(payload)
        if actual_payload_digest != expected_payload_digest:
            refused = _refused_result(
                request,
                started_at,
                "payload_digest_mismatch",
                "The payload directory does not match the control request digest.",
                settings,
            )
            _write_result(result_dir, refused)
            return refused
        work_root = Path(tempfile.mkdtemp(prefix="inspection-sandbox-work-"))
        control_root = Path(tempfile.mkdtemp(prefix="inspection-sandbox-control-"))
        workspace = work_root / "workspace"
        home = work_root / "home"
        temp = work_root / "temp"
        target_io = work_root / "target-io"
        for directory in (home, temp, target_io):
            directory.mkdir(parents=True)
        _copy_tree_no_symlinks(payload, workspace)
        execution_payload_digest = payload_digest(workspace)
        if execution_payload_digest != expected_payload_digest:
            refused = _refused_result(
                request,
                started_at,
                "execution_payload_digest_mismatch",
                "The copied execution workspace does not match the expected payload digest.",
                settings,
            )
            _write_result(result_dir, refused)
            return refused
        if launcher is None:
            _prepare_target_directories(work_root, settings)
        target = (workspace / Path(*relative_target.split("/"))).resolve()
        if not target.is_file() or workspace not in target.parents:
            raise ValueError("Target file is not present in the job payload.")
        command = _command_for_target(target, requested_platform)
        environment = _sandbox_environment(workspace, home, temp)
        before = {
            "workspace": snapshot_tree(workspace),
            "home": snapshot_tree(home),
            "temp": snapshot_tree(temp),
        }
        registry_before, registry_before_available, registry_before_error = _registry_snapshot(target_identity)
        baseline = {process.pid for process in psutil.process_iter()}
        stdout_path = target_io / "stdout.log"
        stderr_path = target_io / "stderr.log"
        launch_time = time.time()
        start_monotonic = time.monotonic()
        timed_out = False
        orphan_pids: list[int] = []
        start = launcher or _start_target_process
        process = start(
            command,
            workspace,
            environment,
            stdout_path,
            stderr_path,
            settings,
            work_root,
            control_root,
        )
        ignored = {process.pid} if os.name == "nt" and launcher is None else set()
        monitor = RuntimeMonitor(process.pid, baseline, launch_time, settings, ignored)
        while process.poll() is None:
            monitor.poll()
            if time.monotonic() - start_monotonic >= timeout:
                timed_out = True
                monitor.terminate_new_processes()
                break
            time.sleep(max(settings.poll_interval_ms, 10) / 1000)
        monitor.poll()
        orphan_pids = monitor.terminate_new_processes()
        try:
            exit_code = process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            exit_code = None
        time.sleep(0.2)
        after = {
            "workspace": snapshot_tree(workspace),
            "home": snapshot_tree(home),
            "temp": snapshot_tree(temp),
        }
        file_changes = {label: diff_snapshot(before[label], after[label]) for label in before}
        registry_after, registry_after_available, registry_after_error = _registry_snapshot(target_identity)
        registry_changes = _registry_diff(registry_before, registry_after)
        processes = list(monitor.processes.values())
        connections = list(monitor.connections.values())
        open_files = list(monitor.open_files.values())
        stdout_text = _read_redacted(stdout_path, settings.max_output_bytes)
        stderr_text = _read_redacted(stderr_path, settings.max_output_bytes)
        (result_dir / "stdout.log").write_text(stdout_text, encoding="utf-8")
        (result_dir / "stderr.log").write_text(stderr_text, encoding="utf-8")
        dynamic_findings = _dynamic_findings(registry_changes, file_changes, processes, connections)
        result = {
            "schema_version": 1,
            "job_id": job_id,
            "artifact_id": request.get("artifact_id"),
            "audit_id": request.get("audit_id"),
            "nonce": nonce,
            "request_digest": request_digest,
            "payload_digest": expected_payload_digest,
            "execution_payload_digest": execution_payload_digest,
            "status": "completed",
            "started_at": started_at,
            "finished_at": utc_now(),
            "duration_ms": round((time.monotonic() - start_monotonic) * 1000),
            "platform": requested_platform,
            "target": relative_target,
            "command": [redact_text(str(part)) for part in command],
            "exit_code": exit_code,
            "timed_out": timed_out,
            "orphan_pids_terminated": orphan_pids,
            "isolation": inspect_isolation(settings, enforce_identity=launcher is None),
            "limits": {"timeout_seconds": timeout, "max_output_bytes": settings.max_output_bytes},
            "processes": processes[: settings.max_events],
            "connections": connections[: settings.max_events],
            "open_files": open_files[: settings.max_events],
            "file_changes": file_changes,
            "registry_changes": registry_changes,
            "monitoring": {
                "registry_target_sid": target_identity,
                "registry_available_before": registry_before_available,
                "registry_available_after": registry_after_available,
                "registry_error": registry_after_error or registry_before_error,
                "coverage_complete": registry_before_available and registry_after_available,
            },
            "dynamic_findings": dynamic_findings,
            "limitations": [
                "Process, connection, and open-file observation uses bounded polling and may miss short-lived activity.",
                "Only workspace, disposable home, disposable temp, and Windows user startup registry keys are diffed.",
                "VM image, firewall, snapshot, and host isolation must enforce the advertised disposable environment.",
            ],
            "evidence_files": ["stdout.log", "stderr.log"],
        }
        _write_result(result_dir, result)
        return result
    except IsolationError as exc:
        result = _refused_result(request, started_at, "isolation_requirements_not_met", str(exc), settings)
        _write_result(result_dir, result)
        return result
    except Exception as exc:
        result = {
            "schema_version": 1,
            "job_id": request.get("job_id"),
            "artifact_id": request.get("artifact_id"),
            "audit_id": request.get("audit_id"),
            "nonce": request.get("nonce"),
            "request_digest": sha256_json(request) if request else None,
            "payload_digest": request.get("payload_digest"),
            "status": "failed",
            "started_at": started_at,
            "finished_at": utc_now(),
            "error": redact_text(f"{type(exc).__name__}: {exc}")[:1000],
            "isolation": inspect_isolation(settings, enforce_identity=False),
            "dynamic_findings": [],
        }
        _write_result(result_dir, result)
        return result
    finally:
        if work_root is not None:
            shutil.rmtree(work_root, ignore_errors=True)
        if control_root is not None:
            shutil.rmtree(control_root, ignore_errors=True)


def _refused_result(
    request: dict[str, Any],
    started_at: str,
    code: str,
    message: str,
    settings: WorkerSettings,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "job_id": request.get("job_id"),
        "artifact_id": request.get("artifact_id"),
        "audit_id": request.get("audit_id"),
        "nonce": request.get("nonce"),
        "request_digest": sha256_json(request) if request else None,
        "payload_digest": request.get("payload_digest"),
        "status": "refused",
        "started_at": started_at,
        "finished_at": utc_now(),
        "refusal_code": code,
        "error": redact_text(message)[:1000],
        "isolation": inspect_isolation(settings, enforce_identity=False),
        "dynamic_findings": [],
    }


def _read_redacted(path: Path, limit: int) -> str:
    if not path.exists():
        return ""
    data = path.read_bytes()
    truncated = len(data) > limit
    text = data[:limit].decode("utf-8", errors="replace")
    text = redact_text(text)
    if truncated:
        text += "\n<output truncated by worker limit>"
    return text


def _write_result(result_dir: Path, result: dict[str, Any]) -> None:
    temporary = result_dir / "result.json.tmp"
    temporary.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(result_dir / "result.json")
