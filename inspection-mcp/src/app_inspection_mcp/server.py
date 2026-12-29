from __future__ import annotations

from functools import lru_cache
from typing import Any

from mcp.server.fastmcp import FastMCP

from .config import Settings
from .service import InspectionService


@lru_cache(maxsize=1)
def get_service() -> InspectionService:
    return InspectionService(Settings.from_env())


def create_server(service: InspectionService | None = None) -> FastMCP:
    server = FastMCP(
        "application-inspection-mcp",
        instructions=(
            "Inspect AI-generated programs and internal tools with bounded, read-only evidence collection. "
            "Register artifacts before inspection. Never provide an arbitrary shell, execute submitted files "
            "on the host, modify the target, or report a static clean result as proof of safety."
        ),
    )
    resolved_service = service or get_service()

    @server.tool()
    def get_capabilities() -> dict[str, Any]:
        """Return configured roots, limits, analyzers, and unavailable capabilities."""
        return resolved_service.get_capabilities()

    @server.tool()
    def register_artifact(
        source_path: str,
        name: str,
        owner: str,
        purpose: str,
        ai_source: str,
        platform: str,
        notes: str = "",
    ) -> dict[str, Any]:
        """Copy a bounded file, directory, or ZIP into the MCP quarantine store."""
        return resolved_service.register_artifact(
            source_path,
            name=name,
            owner=owner,
            purpose=purpose,
            ai_source=ai_source,
            platform=platform,
            notes=notes,
        )

    @server.tool()
    def list_artifacts() -> list[dict[str, Any]]:
        """List artifacts registered with this MCP data directory."""
        return resolved_service.list_artifacts()

    @server.tool()
    def inspect_artifact(artifact_id: str) -> dict[str, Any]:
        """Inventory file types, scripts, executables, agent configs, models, and dependencies."""
        return resolved_service.inspect_artifact(artifact_id)

    @server.tool()
    def run_static_audit(artifact_id: str) -> dict[str, Any]:
        """Run the built-in analyzer and configured external engines without executing the artifact."""
        return resolved_service.run_static_audit(artifact_id)

    @server.tool()
    def get_audit(audit_id: str) -> dict[str, Any]:
        """Return an audit summary, engine statuses, severity counts, and verdict."""
        return resolved_service.get_audit(audit_id)

    @server.tool()
    def get_findings(audit_id: str, minimum_severity: str = "informational") -> dict[str, Any]:
        """Return normalized, redacted findings at or above a severity threshold."""
        return resolved_service.get_findings(audit_id, minimum_severity)

    @server.tool()
    def generate_report(audit_id: str) -> dict[str, Any]:
        """Write a Markdown audit report with evidence, engine status, limitations, and remediation."""
        return resolved_service.generate_report(audit_id)

    @server.tool()
    def generate_sandbox_plan(artifact_id: str, platform: str = "windows") -> dict[str, Any]:
        """Generate isolation controls without running the artifact."""
        return resolved_service.generate_sandbox_plan(artifact_id, platform)

    @server.tool()
    def submit_sandbox_run(
        audit_id: str,
        target: str,
        worker_platform: str = "windows",
        timeout_seconds: int = 60,
    ) -> dict[str, Any]:
        """Queue one fixed target for a separately deployed disposable VM worker."""
        return resolved_service.submit_sandbox_run(
            audit_id,
            target,
            worker_platform=worker_platform,
            timeout_seconds=timeout_seconds,
        )

    @server.tool()
    def get_sandbox_run(job_id: str) -> dict[str, Any]:
        """Read worker status and bounded runtime evidence without executing the target."""
        return resolved_service.get_sandbox_run(job_id)

    @server.tool()
    def list_sandbox_runs(audit_id: str | None = None) -> list[dict[str, Any]]:
        """List sandbox jobs, optionally filtered to one audit."""
        return resolved_service.list_sandbox_runs(audit_id)

    return server


mcp = create_server()


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
