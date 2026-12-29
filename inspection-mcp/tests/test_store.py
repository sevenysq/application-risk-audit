from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from app_inspection_mcp.config import Settings
from app_inspection_mcp.store import ArtifactStore, StoreError


def settings(tmp_path: Path, *, allowed: Path | None = None) -> Settings:
    return Settings(
        data_dir=tmp_path / "mcp-data",
        allowed_roots=(allowed or tmp_path,),
        max_files=20,
        max_total_bytes=2_000_000,
        max_file_bytes=1_000_000,
    )


def test_register_directory_copies_and_hashes(tmp_path: Path) -> None:
    source = tmp_path / "tool"
    source.mkdir()
    (source / "run.ps1").write_text("Write-Output 'hello'", encoding="utf-8")
    store = ArtifactStore(settings(tmp_path))

    record = store.register(
        source,
        name="demo",
        owner="tester",
        purpose="test",
        ai_source="model",
        platform="windows",
    )

    assert record["file_count"] == 1
    assert record["input_kind"] == "directory"
    manifest = store.get_manifest(record["artifact_id"])
    assert manifest["files"][0]["path"] == "run.ps1"
    assert len(manifest["files"][0]["sha256"]) == 64
    assert store.source_directory(record["artifact_id"]).joinpath("run.ps1").exists()


def test_register_rejects_outside_allowed_root(tmp_path: Path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")
    store = ArtifactStore(settings(tmp_path, allowed=allowed))

    with pytest.raises(StoreError, match="outside"):
        store.register(
            outside,
            name="x",
            owner="x",
            purpose="x",
            ai_source="x",
            platform="windows",
        )


def test_register_rejects_source_that_contains_data_directory(tmp_path: Path) -> None:
    store = ArtifactStore(settings(tmp_path))

    with pytest.raises(StoreError, match="data directory"):
        store.register(
            tmp_path,
            name="x",
            owner="x",
            purpose="x",
            ai_source="x",
            platform="windows",
        )


def test_register_rejects_zip_path_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("../escape.txt", "bad")
    store = ArtifactStore(settings(tmp_path))

    with pytest.raises(StoreError, match="Unsafe ZIP"):
        store.register(
            archive,
            name="bad",
            owner="tester",
            purpose="test",
            ai_source="model",
            platform="windows",
        )


def test_register_rejects_symlinks(tmp_path: Path) -> None:
    source = tmp_path / "tool"
    source.mkdir()
    target = tmp_path / "outside.txt"
    target.write_text("x", encoding="utf-8")
    link = source / "link.txt"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("Symlink creation is not permitted in this environment.")
    store = ArtifactStore(settings(tmp_path))

    with pytest.raises(StoreError, match="Symlinks"):
        store.register(
            source,
            name="bad",
            owner="tester",
            purpose="test",
            ai_source="model",
            platform="windows",
        )
