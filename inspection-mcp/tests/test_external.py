from __future__ import annotations

import pytest

from app_inspection_mcp.config import Settings
from app_inspection_mcp.external import ExternalEngines, _safe_env, _safe_error


def test_scanner_error_redacts_secret_shapes() -> None:
    value = _safe_error(
        "failed token=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "
        "password='ordinary-secret-value'"
    )

    assert "ghp_" not in value
    assert "ordinary-secret-value" not in value
    assert "<redacted-token>" in value


def test_scanner_environment_removes_secret_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-pass")
    monkeypatch.setenv("INSPECTION_TEST_SECRET", "must-not-pass")

    env = _safe_env()

    assert "GITHUB_TOKEN" not in env
    assert "INSPECTION_TEST_SECRET" not in env


def test_unknown_external_engine_is_rejected(tmp_path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        allowed_roots=(tmp_path,),
        external_engines=("run-anything",),
    )

    with pytest.raises(ValueError, match="Unsupported"):
        ExternalEngines(settings)
