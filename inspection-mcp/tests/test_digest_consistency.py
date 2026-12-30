from __future__ import annotations

import zipfile
from pathlib import Path

from app_inspection_attestor.crypto import payload_digest as attestor_digest
from app_inspection_protocol import payload_digest as canonical_digest
from app_inspection_release_gate.gate import _candidate_digest
from app_inspection_worker.runtime import payload_digest as worker_digest


def test_nested_directory_and_zip_use_one_canonical_digest(tmp_path: Path) -> None:
    payload = tmp_path / "payload"
    (payload / "a").mkdir(parents=True)
    (payload / "root.txt").write_text("root", encoding="utf-8")
    (payload / "a" / "nested.txt").write_text("nested", encoding="utf-8")
    archive = tmp_path / "candidate.zip"
    with zipfile.ZipFile(archive, "w") as output:
        output.write(payload / "root.txt", "root.txt")
        output.write(payload / "a" / "nested.txt", "a/nested.txt")

    digests = {
        canonical_digest(payload),
        worker_digest(payload),
        attestor_digest(payload),
        _candidate_digest(payload),
        _candidate_digest(archive),
    }

    assert len(digests) == 1
