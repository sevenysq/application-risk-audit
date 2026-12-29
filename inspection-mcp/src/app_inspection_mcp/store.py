from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from .config import Settings


class StoreError(ValueError):
    pass


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(path)


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


class ArtifactStore:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.root = settings.data_dir.resolve()
        self.artifacts_root = self.root / "artifacts"
        self.audits_root = self.root / "audits"
        self.artifacts_root.mkdir(parents=True, exist_ok=True)
        self.audits_root.mkdir(parents=True, exist_ok=True)

    def _validate_source(self, source: Path) -> Path:
        resolved = source.expanduser().resolve()
        if not resolved.exists():
            raise StoreError("Source path does not exist.")
        if resolved == self.root or self.root in resolved.parents or resolved in self.root.parents:
            raise StoreError("Source path cannot be inside or contain the MCP data directory.")
        if not any(resolved == root or root in resolved.parents for root in self.settings.allowed_roots):
            raise StoreError("Source path is outside INSPECTION_MCP_ALLOWED_ROOTS.")
        return resolved

    def register(
        self,
        source: Path,
        *,
        name: str,
        owner: str,
        purpose: str,
        ai_source: str,
        platform: str,
        notes: str = "",
    ) -> dict[str, Any]:
        source = self._validate_source(source)
        artifact_id = "art-" + datetime.now(UTC).strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:8]
        artifact_dir = self.artifacts_root / artifact_id
        source_dir = artifact_dir / "source"
        artifact_dir.mkdir(parents=True)
        source_dir.mkdir()

        try:
            input_hash = sha256_file(source) if source.is_file() else None
            if source.is_file() and source.suffix.lower() == ".zip":
                files = self._extract_zip(source, source_dir)
                input_kind = "zip"
            elif source.is_dir():
                files = self._copy_directory(source, source_dir)
                input_kind = "directory"
            elif source.is_file():
                files = [self._copy_single_file(source, source_dir)]
                input_kind = "file"
            else:
                raise StoreError("Only regular files, directories, and ZIP archives are supported.")

            if not files:
                raise StoreError("Artifact contains no files.")

            manifest = {
                "artifact_id": artifact_id,
                "created_at": utc_now(),
                "input_kind": input_kind,
                "input_name": source.name,
                "input_sha256": input_hash,
                "file_count": len(files),
                "total_bytes": sum(item["size"] for item in files),
                "files": files,
            }
            record = {
                "artifact_id": artifact_id,
                "created_at": manifest["created_at"],
                "name": name.strip(),
                "owner": owner.strip(),
                "purpose": purpose.strip(),
                "ai_source": ai_source.strip(),
                "platform": platform.strip(),
                "notes": notes.strip(),
                "input_kind": input_kind,
                "input_name": source.name,
                "input_sha256": input_hash,
                "file_count": len(files),
                "total_bytes": manifest["total_bytes"],
            }
            write_json(artifact_dir / "artifact.json", record)
            write_json(artifact_dir / "manifest.json", manifest)
            return record
        except Exception:
            shutil.rmtree(artifact_dir, ignore_errors=True)
            raise

    def _copy_single_file(self, source: Path, source_dir: Path) -> dict[str, Any]:
        size = source.stat().st_size
        if size > self.settings.max_file_bytes:
            raise StoreError(f"File exceeds max_file_bytes: {source.name}")
        target = source_dir / source.name
        shutil.copy2(source, target)
        return {"path": source.name, "size": size, "sha256": sha256_file(target)}

    def _copy_directory(self, source: Path, source_dir: Path) -> list[dict[str, Any]]:
        files: list[dict[str, Any]] = []
        total = 0
        for current, directories, filenames in os.walk(source, followlinks=False):
            directories[:] = sorted(directory for directory in directories if directory != ".git")
            current_path = Path(current)
            for directory in directories:
                if (current_path / directory).is_symlink():
                    raise StoreError("Symlinks are not accepted in submitted artifacts.")
            for filename in sorted(filenames):
                path = current_path / filename
                if path.is_symlink():
                    raise StoreError("Symlinks are not accepted in submitted artifacts.")
                relative = path.relative_to(source)
                size = path.stat().st_size
                self._check_limits(len(files) + 1, total + size, size)
                target = source_dir / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
                files.append(
                    {
                        "path": relative.as_posix(),
                        "size": size,
                        "sha256": sha256_file(target),
                    }
                )
                total += size
        return files

    def _extract_zip(self, source: Path, source_dir: Path) -> list[dict[str, Any]]:
        files: list[dict[str, Any]] = []
        total = 0
        try:
            archive = zipfile.ZipFile(source)
        except zipfile.BadZipFile as exc:
            raise StoreError("Invalid ZIP archive.") from exc
        with archive:
            for member in archive.infolist():
                if member.is_dir():
                    continue
                if member.flag_bits & 0x1:
                    raise StoreError("Encrypted ZIP entries are not supported.")
                mode = member.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise StoreError("Symlinks are not accepted in ZIP archives.")
                relative = PurePosixPath(member.filename.replace("\\", "/"))
                if relative.is_absolute() or ".." in relative.parts or any(":" in part for part in relative.parts):
                    raise StoreError("Unsafe ZIP member path.")
                self._check_limits(len(files) + 1, total + member.file_size, member.file_size)
                target = source_dir.joinpath(*relative.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                with archive.open(member, "r") as reader, target.open("wb") as writer:
                    while chunk := reader.read(1024 * 1024):
                        written += len(chunk)
                        if written > member.file_size:
                            raise StoreError("ZIP member expanded beyond declared size.")
                        writer.write(chunk)
                files.append(
                    {
                        "path": relative.as_posix(),
                        "size": written,
                        "sha256": sha256_file(target),
                    }
                )
                total += written
        return files

    def _check_limits(self, file_count: int, total_bytes: int, file_bytes: int) -> None:
        if file_count > self.settings.max_files:
            raise StoreError("Artifact exceeds max_files.")
        if total_bytes > self.settings.max_total_bytes:
            raise StoreError("Artifact exceeds max_total_bytes.")
        if file_bytes > self.settings.max_file_bytes:
            raise StoreError("Artifact contains a file exceeding max_file_bytes.")

    def get_artifact(self, artifact_id: str) -> dict[str, Any]:
        self._validate_id(artifact_id, "art-")
        path = self.artifacts_root / artifact_id / "artifact.json"
        if not path.exists():
            raise StoreError("Artifact was not found.")
        return read_json(path)

    def get_manifest(self, artifact_id: str) -> dict[str, Any]:
        self._validate_id(artifact_id, "art-")
        path = self.artifacts_root / artifact_id / "manifest.json"
        if not path.exists():
            raise StoreError("Artifact manifest was not found.")
        return read_json(path)

    def source_directory(self, artifact_id: str) -> Path:
        self.get_artifact(artifact_id)
        path = (self.artifacts_root / artifact_id / "source").resolve()
        return path

    def list_artifacts(self) -> list[dict[str, Any]]:
        records = []
        for path in sorted(self.artifacts_root.glob("*/artifact.json")):
            records.append(read_json(path))
        return records

    def _validate_id(self, value: str, prefix: str) -> None:
        if not value.startswith(prefix) or not value.replace("-", "").isalnum():
            raise StoreError("Invalid identifier.")
