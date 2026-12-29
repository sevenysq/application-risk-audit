from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class WorkerSettings:
    mode: str
    network: str
    ephemeral: bool
    poll_interval_ms: int = 100
    max_output_bytes: int = 512 * 1024
    max_events: int = 10_000
    target_user: str = ""
    target_password: str = ""
    target_domain: str = "."

    @classmethod
    def from_env(cls) -> "WorkerSettings":
        return cls(
            mode=os.environ.get("INSPECTION_SANDBOX_MODE", "").strip().lower(),
            network=os.environ.get("INSPECTION_SANDBOX_NETWORK", "").strip().lower(),
            ephemeral=os.environ.get("INSPECTION_SANDBOX_EPHEMERAL", "").strip().lower() in {"1", "true", "yes"},
            poll_interval_ms=int(os.environ.get("INSPECTION_SANDBOX_POLL_INTERVAL_MS", "100")),
            target_user=os.environ.get("INSPECTION_SANDBOX_TARGET_USER", "").strip(),
            target_password=os.environ.get("INSPECTION_SANDBOX_TARGET_PASSWORD", ""),
            target_domain=os.environ.get("INSPECTION_SANDBOX_TARGET_DOMAIN", ".").strip() or ".",
        )

    def assert_isolated(self) -> None:
        failures = []
        if self.mode != "isolated":
            failures.append("INSPECTION_SANDBOX_MODE must be isolated")
        if self.network != "disabled":
            failures.append("INSPECTION_SANDBOX_NETWORK must be disabled")
        if not self.ephemeral:
            failures.append("INSPECTION_SANDBOX_EPHEMERAL must be true")
        if not self.target_user:
            failures.append("INSPECTION_SANDBOX_TARGET_USER is required")
        if os.name == "nt" and not self.target_password:
            failures.append("INSPECTION_SANDBOX_TARGET_PASSWORD is required on Windows")
        if failures:
            raise IsolationError("; ".join(failures))


class IsolationError(RuntimeError):
    pass
