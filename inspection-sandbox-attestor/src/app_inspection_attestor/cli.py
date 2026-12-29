from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .crypto import AttestationError, generate_keypair, sign_result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="application-inspection-sandbox-attestor",
        description="Sign validated Worker results from a trusted host outside the disposable Guest.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate-key")
    generate.add_argument("--private-key", type=Path, required=True)
    generate.add_argument("--public-key", type=Path, required=True)
    attest = commands.add_parser("attest")
    attest.add_argument("--job-dir", type=Path, required=True)
    attest.add_argument("--result-dir", type=Path, required=True)
    attest.add_argument("--private-key", type=Path, required=True)
    attest.add_argument("--signer-id", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "generate-key":
            generate_keypair(args.private_key, args.public_key)
            print(str(args.public_key))
            return 0
        attestation = sign_result(args.job_dir, args.result_dir, args.private_key, args.signer_id)
        print(json.dumps(attestation, ensure_ascii=False, indent=2))
        return 0
    except (AttestationError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
