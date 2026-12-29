from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _split_paths(value: str | None) -> tuple[Path, ...]:
    if not value:
        return ()
    return tuple(Path(item).expanduser().resolve() for item in value.split(os.pathsep) if item)


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    allowed_roots: tuple[Path, ...]
    external_engines: tuple[str, ...] = ()
    sandbox_spool_dir: Path | None = None
    sandbox_public_key_path: Path | None = None
    max_files: int = 20_000
    max_total_bytes: int = 512 * 1024 * 1024
    max_file_bytes: int = 64 * 1024 * 1024
    max_text_file_bytes: int = 2 * 1024 * 1024
    scanner_timeout_seconds: int = 180
    semgrep_config: str | None = None

    @classmethod
    def from_env(cls) -> "Settings":
        cwd = Path.cwd().resolve()
        data_dir = Path(os.environ.get("INSPECTION_MCP_DATA_DIR", cwd / ".inspection-mcp-data")).resolve()
        roots = _split_paths(os.environ.get("INSPECTION_MCP_ALLOWED_ROOTS")) or (cwd,)
        engines = tuple(
            item.strip().lower()
            for item in os.environ.get("INSPECTION_MCP_ENGINES", "").split(",")
            if item.strip()
        )
        return cls(
            data_dir=data_dir,
            allowed_roots=roots,
            external_engines=engines,
            sandbox_spool_dir=Path(os.environ["INSPECTION_MCP_SANDBOX_SPOOL_DIR"]).resolve()
            if os.environ.get("INSPECTION_MCP_SANDBOX_SPOOL_DIR")
            else None,
            sandbox_public_key_path=Path(os.environ["INSPECTION_MCP_SANDBOX_PUBLIC_KEY_PATH"]).resolve()
            if os.environ.get("INSPECTION_MCP_SANDBOX_PUBLIC_KEY_PATH")
            else None,
            semgrep_config=os.environ.get("INSPECTION_MCP_SEMGREP_CONFIG") or None,
        )
