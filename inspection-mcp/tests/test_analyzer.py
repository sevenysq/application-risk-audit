from __future__ import annotations

import json
from pathlib import Path

from app_inspection_mcp.analyzer import BuiltInAnalyzer
from app_inspection_mcp.config import Settings


def test_hta_network_eval_and_secret_are_detected_without_exposing_secret(tmp_path: Path) -> None:
    source = tmp_path / "tool"
    source.mkdir()
    secret = "ordinary-secret-value"
    (source / "tool.hta").write_text(
        "\n".join(
            [
                'var fso = new ActiveXObject("Scripting.FileSystemObject");',
                'var sh = new ActiveXObject("WScript.Shell");',
                'var x = new ActiveXObject("MSXML2.XMLHTTP");',
                f'var password = "{secret}";',
                'var data = eval("(" + x.responseText + ")");',
            ]
        ),
        encoding="utf-8",
    )
    manifest = {
        "files": [{"path": "tool.hta", "size": (source / "tool.hta").stat().st_size}]
    }
    findings = BuiltInAnalyzer(Settings(data_dir=tmp_path / "data", allowed_roots=(tmp_path,))).analyze(
        "art-test", source, manifest
    )
    rule_ids = {finding.rule_id for finding in findings}

    assert {"SEC-004", "EXEC-003", "HTA-001"}.issubset(rule_ids)
    assert secret not in json.dumps([finding.to_dict() for finding in findings], ensure_ascii=False)


def test_package_install_hook_is_detected(tmp_path: Path) -> None:
    source = tmp_path / "node"
    source.mkdir()
    (source / "package.json").write_text(
        json.dumps({"name": "demo", "scripts": {"postinstall": "node install.js"}}),
        encoding="utf-8",
    )
    manifest = {
        "files": [{"path": "package.json", "size": (source / "package.json").stat().st_size}]
    }
    findings = BuiltInAnalyzer(Settings(data_dir=tmp_path / "data", allowed_roots=(tmp_path,))).analyze(
        "art-test", source, manifest
    )

    assert any(finding.rule_id == "PKG-001" for finding in findings)


def test_pickle_model_file_is_detected(tmp_path: Path) -> None:
    source = tmp_path / "models"
    source.mkdir()
    (source / "model.pkl").write_bytes(b"not-actually-loaded")
    manifest = {"files": [{"path": "model.pkl", "size": 20}]}
    findings = BuiltInAnalyzer(Settings(data_dir=tmp_path / "data", allowed_roots=(tmp_path,))).analyze(
        "art-test", source, manifest
    )

    assert any(finding.rule_id == "MODEL-001" for finding in findings)
