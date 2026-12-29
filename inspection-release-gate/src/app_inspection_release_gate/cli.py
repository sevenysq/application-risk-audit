from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .gate import evaluate


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="application-inspection-release-gate")
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--allowed-root", type=Path, action="append", required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--audit-id", required=True)
    parser.add_argument("--candidate-manifest", type=Path, required=True)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--decision-key", type=Path)
    parser.add_argument("--signer-id", default="release-gate")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    policy = json.loads(args.policy.read_text(encoding="utf-8")) if args.policy else None
    candidate_manifest = json.loads(args.candidate_manifest.read_text(encoding="utf-8"))
    decision = evaluate(
        data_dir=args.data_dir,
        allowed_roots=tuple(path.resolve() for path in args.allowed_root),
        public_key_path=args.public_key,
        audit_id=args.audit_id,
        candidate_manifest=candidate_manifest,
        policy=policy,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(decision, ensure_ascii=False, indent=2).encode("utf-8")
    args.output.write_bytes(raw)
    if args.decision_key:
        key = serialization.load_pem_private_key(args.decision_key.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Decision key must be Ed25519.")
        envelope = {
            "schema_version": 1,
            "algorithm": "Ed25519",
            "signer_id": args.signer_id,
            "decision_sha256": hashlib.sha256(raw).hexdigest(),
            "signed_at": decision["evaluated_at"],
        }
        canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        envelope["signature"] = base64.b64encode(key.sign(canonical)).decode("ascii")
        args.output.with_suffix(args.output.suffix + ".sig").write_text(
            json.dumps(envelope, indent=2),
            encoding="utf-8",
        )
    print(decision["decision"])
    return 0 if decision["automatic_release_authorized"] else 3


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2)
