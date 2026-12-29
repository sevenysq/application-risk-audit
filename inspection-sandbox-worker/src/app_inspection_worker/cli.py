from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from pathlib import Path

from .config import IsolationError, WorkerSettings
from .runtime import execute_job, inspect_isolation


def _job_directories(inbox: Path) -> list[Path]:
    if not inbox.exists():
        return []
    return sorted(
        path for path in inbox.iterdir()
        if path.is_dir() and (path / "request.json").is_file() and not path.name.startswith(".")
    )


def _serve_one(inbox: Path, outbox: Path, settings: WorkerSettings) -> int:
    settings.assert_isolated()
    inbox.mkdir(parents=True, exist_ok=True)
    outbox.mkdir(parents=True, exist_ok=True)
    while True:
        for job in _job_directories(inbox):
            destination = outbox / job.name
            if (destination / "result.json").exists():
                continue
            lock = job / ".processing"
            try:
                descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(descriptor)
            except FileExistsError:
                continue
            temporary = outbox / (".tmp-" + job.name + "-" + str(os.getpid()))
            try:
                execute_job(job, temporary, settings)
                if destination.exists():
                    shutil.rmtree(destination)
                temporary.replace(destination)
                return 0
            finally:
                try:
                    lock.unlink()
                except OSError:
                    pass
        time.sleep(0.5)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="application-inspection-sandbox-worker",
        description="Execute one inspection job inside an already-provisioned disposable VM.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("inspect", help="Validate worker isolation markers and print runtime information.")
    run = commands.add_parser("run-job", help="Execute one job directory and write evidence to a result directory.")
    run.add_argument("--job-dir", type=Path, required=True)
    run.add_argument("--result-dir", type=Path, required=True)
    watch = commands.add_parser("serve-one", help="Process exactly one job and exit for VM destruction.")
    watch.add_argument("--inbox", type=Path, required=True)
    watch.add_argument("--outbox", type=Path, required=True)
    alias = commands.add_parser("watch", help="Compatibility alias for serve-one; exits after one job.")
    alias.add_argument("--inbox", type=Path, required=True)
    alias.add_argument("--outbox", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = WorkerSettings.from_env()
    if args.command == "inspect":
        report = inspect_isolation(settings)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["valid"] else 2
    if args.command == "run-job":
        result = execute_job(args.job_dir, args.result_dir, settings)
        print(str((args.result_dir / "result.json").resolve()))
        if result["status"] == "completed":
            return 0
        if result["status"] == "refused":
            return 2
        return 1
    try:
        return _serve_one(args.inbox, args.outbox, settings)
    except IsolationError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
