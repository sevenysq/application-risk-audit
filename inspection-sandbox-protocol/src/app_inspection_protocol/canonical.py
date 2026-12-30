from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Iterable


MAX_FILES = 20_000
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024


class ProtocolDigestError(ValueError):
    pass


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))


def _normalized_entries(entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized = [
        {
            "path": str(entry["path"]).replace("\\", "/"),
            "size": int(entry["size"]),
            "sha256": str(entry["sha256"]).lower(),
        }
        for entry in entries
    ]
    normalized.sort(key=lambda item: item["path"])
    if len({item["path"] for item in normalized}) != len(normalized):
        raise ProtocolDigestError("Payload digest input contains duplicate paths.")
    return normalized


def digest_manifest_entries(entries: Iterable[dict[str, Any]]) -> str:
    return sha256_json({"files": _normalized_entries(entries)})


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def payload_digest(
    root: Path,
    *,
    max_files: int = MAX_FILES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> str:
    root = root.resolve()
    if not root.is_dir() or root.is_symlink():
        raise ProtocolDigestError("Payload root must be a regular directory.")
    entries: list[dict[str, Any]] = []
    total = 0
    for current, directories, names in os.walk(root, followlinks=False):
        directories.sort()
        current_path = Path(current)
        for name in directories:
            if (current_path / name).is_symlink():
                raise ProtocolDigestError("Payload contains a symlink directory.")
        for name in sorted(names):
            path = current_path / name
            if path.is_symlink() or not path.is_file():
                raise ProtocolDigestError("Payload contains a non-regular file.")
            size = path.stat().st_size
            total += size
            if len(entries) + 1 > max_files or total > max_total_bytes or size > max_file_bytes:
                raise ProtocolDigestError("Payload exceeds canonical digest limits.")
            entries.append(
                {
                    "path": path.relative_to(root).as_posix(),
                    "size": size,
                    "sha256": _sha256_file(path),
                }
            )
    return digest_manifest_entries(entries)
