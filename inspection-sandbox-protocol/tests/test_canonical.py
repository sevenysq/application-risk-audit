from __future__ import annotations

from pathlib import Path

from app_inspection_protocol import digest_manifest_entries, payload_digest


def test_nested_paths_are_sorted_globally(tmp_path: Path) -> None:
    payload = tmp_path / "payload"
    (payload / "a").mkdir(parents=True)
    (payload / "root.txt").write_text("root", encoding="utf-8")
    (payload / "a" / "nested.txt").write_text("nested", encoding="utf-8")

    digest = payload_digest(payload)
    root_hash = __import__("hashlib").sha256(b"root").hexdigest()
    nested_hash = __import__("hashlib").sha256(b"nested").hexdigest()
    expected = digest_manifest_entries(
        [
            {"path": "a/nested.txt", "size": 6, "sha256": nested_hash},
            {"path": "root.txt", "size": 4, "sha256": root_hash},
        ]
    )

    assert digest == expected
