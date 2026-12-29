from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from app_inspection_worker.config import WorkerSettings
from app_inspection_worker.runtime import execute_job, payload_digest


def main() -> int:
    settings = WorkerSettings.from_env()
    settings.assert_isolated()
    with tempfile.TemporaryDirectory(prefix="inspection-vm-smoke-") as directory:
        root = Path(directory)
        job = root / "job"
        payload = job / "payload"
        payload.mkdir(parents=True)
        (payload / "tool.py").write_text(
            "from pathlib import Path\nPath('vm-smoke.txt').write_text('ok', encoding='utf-8')\n",
            encoding="utf-8",
        )
        request = {
            "schema_version": 1,
            "job_id": "job-vm-smoke",
            "artifact_id": "art-vm-smoke",
            "audit_id": "aud-vm-smoke",
            "nonce": "a" * 64,
            "payload_digest": payload_digest(payload),
            "target": "tool.py",
            "platform": "windows" if os.name == "nt" else "linux",
            "timeout_seconds": 30,
        }
        (job / "request.json").write_text(json.dumps(request), encoding="utf-8")
        result = execute_job(job, root / "result", settings)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if (
            result.get("status") == "completed"
            and result.get("exit_code") == 0
            and result.get("isolation", {}).get("valid") is True
            and "vm-smoke.txt" in result.get("file_changes", {}).get("workspace", {}).get("added", [])
        ) else 1


if __name__ == "__main__":
    raise SystemExit(main())
