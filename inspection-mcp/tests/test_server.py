from __future__ import annotations

import asyncio
from pathlib import Path

from app_inspection_mcp.config import Settings
from app_inspection_mcp.server import create_server
from app_inspection_mcp.service import InspectionService


def test_mcp_exposes_only_fixed_inspection_tools(tmp_path: Path) -> None:
    service = InspectionService(Settings(data_dir=tmp_path / "data", allowed_roots=(tmp_path,)))
    server = create_server(service)

    tools = asyncio.run(server.list_tools())
    names = {tool.name for tool in tools}

    assert names == {
        "get_capabilities",
        "register_artifact",
        "list_artifacts",
        "inspect_artifact",
        "run_static_audit",
        "get_audit",
        "get_findings",
        "generate_report",
        "generate_sandbox_plan",
        "submit_sandbox_run",
        "get_sandbox_run",
        "list_sandbox_runs",
    }
    assert "run_shell" not in names
    assert "execute_program" not in names
